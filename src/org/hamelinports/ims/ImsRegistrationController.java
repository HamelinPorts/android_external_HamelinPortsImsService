package org.hamelinports.ims;

import android.app.AlarmManager;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.PowerManager;
import android.os.SystemClock;
import android.system.ErrnoException;
import android.system.OsConstants;
import android.telephony.SubscriptionManager;
import android.telephony.TelephonyManager;
import android.telephony.ims.ImsReasonInfo;
import android.telephony.ims.stub.ImsRegistrationImplBase;
import android.util.Log;

import org.hamelinports.ims.config.IwlanFallbackPolicy;
import org.hamelinports.ims.modem.IImsModemBridge;
import org.hamelinports.ims.modem.ImsModemBridgeFactory;
import org.hamelinports.ims.net.IpsecHelper;
import org.hamelinports.ims.reg.AttemptReadiness;
import org.hamelinports.ims.reg.DeferredRequests;
import org.hamelinports.ims.reg.Deregistration;
import org.hamelinports.ims.reg.ImsPdnWatchdogPolicy;
import org.hamelinports.ims.reg.IwlanFallbackTracker;
import org.hamelinports.ims.reg.IwlanKeepaliveState;
import org.hamelinports.ims.reg.OutgoingGate;
import org.hamelinports.ims.reg.RefreshPolicy;
import org.hamelinports.ims.reg.RegistrationSnapshot;
import org.hamelinports.ims.reg.RegistrationState;
import org.hamelinports.ims.reg.SlotActivation;
import org.hamelinports.ims.sip.HamelinPortsAkaProviderImpl;
import org.hamelinports.ims.sip.HamelinPortsSipStack;
import org.hamelinports.ims.sip.RegistrationListener;
import org.hamelinports.ims.sip.SecurityClientOffer;
import org.hamelinports.ims.sip.SipClient;
import org.hamelinports.ims.sip.SipUserAgent;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NoRouteToHostException;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Drives the IMS REGISTER lifecycle of one SIM slot. The SIP work runs in
 * the native reSIProcate stack via HamelinPortsSipStack; this class supplies
 * the AKA provider, the IPsec offer and the framework callbacks.
 *
 * <p>Threading: one HandlerThread per slot owns all registration state.
 * Network and telephony callbacks, broadcasts, alarms and native upcalls are
 * posted onto it. Blocking work (probe connect, stack stop) runs there too,
 * never on the native DUM thread, because stopping the stack joins that thread.
 *
 * <p>Timing uses {@link SystemClock#elapsedRealtime()}, which keeps counting
 * in suspend; the network's registration expiry does too.
 */
public class ImsRegistrationController {
    private static final String TAG = HamelinPortsImsService.TAG;
    private static final int CONNECT_TIMEOUT_MS = 10000;
    private static final String CHECK_ALARM_TAG = "HamelinPortsIms:reg-check";
    private static final String WAKELOCK_TAG = "HamelinPortsIms:reg";
    private static final String DEFERRAL_ALARM_TAG = "HamelinPortsIms:mo-deferral";
    private static final long DEFERRAL_ALARM_WINDOW_MS = 1000;
    private static final String WATCHDOG_ALARM_TAG = "HamelinPortsIms:pdn-watchdog";
    /** Lets the in-flight SIP transactions drain before the stack is stopped. */
    private static final long STACK_DRAIN_MS = 2000;
    private static final int DEFAULT_REQUESTED_EXPIRES_SEC = 3600;
    private static final int MIN_REQUESTED_EXPIRES_SEC = 60;
    private static final long SA_RELEASE_DRAIN_MS = 3000;

    private final Context mContext;
    private final int mSlotId;
    private final ImsRegistrationImplBase mRegImpl = new ImsRegistrationImplBase();
    private final HamelinPortsSipStack mStack;
    private final ConnectivityManager mCm;
    private final AlarmManager mAlarmManager;
    private final PowerManager mPowerManager;
    private final PowerManager.WakeLock mWakeLock;
    private final PowerManager.WakeLock mKeepaliveWakeLock;
    private final IwlanKeepaliveState mKeepalive = new IwlanKeepaliveState();
    private final Handler mHandler;
    /** Token for delayed registration work that a teardown must cancel. */
    private final Object mDelayedRegWork = new Object();
    private final Object mRefreshSaRetireWork = new Object();
    private final Object mSaReleaseWork = new Object();
    /** Proxies IMS registration state to the modem so the EPC routes MT voice as IMS rather than CSFB. */
    private final IImsModemBridge mModemBridge;

    /* State owned by the registration thread. */
    private final RegistrationState mState = new RegistrationState();
    private ConnectivityManager.NetworkCallback mNetCallback;
    private android.telephony.TelephonyCallback mTelCallback;
    private boolean mWakeSignalsRegistered;
    private HamelinPortsAkaProviderImpl mAkaProvider;
    private final List<HamelinPortsAkaProviderImpl> mDrainingSaProviders = new ArrayList<>();
    /** What the framework was last told; it stays REGISTERED during a quick renewal. */
    private boolean mFrameworkRegistered;
    /** Loss publication held while an IWLAN dialog still needs the stack. */
    private int mDeferredIwlanLossGen = -1;
    private int mDeferredIwlanLossReason;
    private int mDeferredIwlanLossSipCode;
    private boolean mDeferredIwlanLossModem;
    private int mRequestedExpiresSec = DEFAULT_REQUESTED_EXPIRES_SEC;
    private int mReportedExpiresSec;
    /** Index into mPcscfs for the next REGISTER; bumped on a 408. */
    private int mPcscfAttempt;
    private long mWakeLockSinceMs;
    private int mLastWwanImsState = android.telephony.TelephonyManager.DATA_DISCONNECTED;
    private int mLastWlanImsState = android.telephony.TelephonyManager.DATA_DISCONNECTED;
    /** One watchdog alarm per episode without a CONNECTED IMS PDN. */
    private boolean mImsPdnWatchdogArmed;
    private long mImsPdnWatchdogSinceMs = -1;
    /** Numbers the episodes; each episode's alarm listener carries its own. */
    private int mImsPdnWatchdogEpisode;
    private AlarmManager.OnAlarmListener mImsPdnWatchdogAlarm;
    /** Transport failures on IWLAN and the pending report that hands IMS to cellular. */
    private final IwlanFallbackTracker mFallback = new IwlanFallbackTracker();
    /** Token for the end of a pending IWLAN fallback report. */
    private final Object mFallbackExpiry = new Object();
    /** The framework wants IMS on this slot (feature ready / enableImsForSubscription). */
    private boolean mImsEnabled;
    /** Subscription the machine runs for, or NO_SUBSCRIPTION while stopped. */
    private int mRunningSubId = SlotActivation.NO_SUBSCRIPTION;
    private boolean mIdleLogged;
    /** The last attempt found the SIM not ready; SIM_STATE_LOADED registers at once. */
    private boolean mWaitingForSim;
    /** When a subscription-driven STOP/RESTART was first seen, or -1. */
    private long mStopPendingSinceMs = -1;
    private SlotActivation.StopHold mStopHold = SlotActivation.StopHold.NONE;
    /** Token for the re-evaluation of a held STOP/RESTART. */
    private final Object mActivationRecheck = new Object();
    /** Security-Client offer of the last attempt, i.e. of the SAs in use once registered. */
    private SecurityClientOffer mSecurityOffer;
    private final RefreshPolicy.SecurityRetryBudget mSecurityRetries = new RefreshPolicy.SecurityRetryBudget();
    /** A deliberate stop: de-REGISTER, bounded wait, then the stack goes down. */
    private final Deregistration mDereg = new Deregistration(new DeregistrationSteps());
    /** Token for the end of the de-REGISTER wait. */
    private final Object mDeregTimeout = new Object();
    private long mDeregSinceMs;
    /** A stop runs: MT INVITEs are refused (read on the SIP stack thread). */
    private volatile boolean mRefusingIncomingCalls;

    /* Published by the registration thread for callers on other threads. */
    private volatile Network mImsNetwork;
    private volatile List<InetAddress> mPcscfs;
    /** Underlying iface of the IMS PDN; flips rmnetN <-> ipsecN on a WWAN <-> WLAN handover. */
    private volatile String mLastBoundIface;
    /** First P-Associated-URI from the last 200 OK; its host is the carrier's public domain. */
    private volatile String mAssociatedUri;
    private volatile HamelinPortsMmTelFeature mMmTelFeature;
    /** Published as one object: readers never pair values of two states. */
    private volatile RegistrationSnapshot mSnapshot = RegistrationSnapshot.NONE;
    private volatile String mStateSummary = "";
    private volatile String mFallbackSummary = "";
    /** MO lapse checks posted but not yet run; MO requests wait for them. */
    private final AtomicInteger mPendingOutgoingChecks = new AtomicInteger();
    private final DeferredRequests mDeferred = new DeferredRequests();
    private final RegistrationDiag mDiag = new RegistrationDiag();

    private final AlarmManager.OnAlarmListener mCheckAlarm =
            () -> checkRegistration("ALARM");
    /** Deadline the deferral alarm is armed for, or -1; registration thread only. */
    private long mDeferralAlarmAtMs = -1;
    private final AlarmManager.OnAlarmListener mDeferralAlarm = () -> {
        mDeferralAlarmAtMs = -1;   /* fired: re-arm for whatever is still queued */
        publishState();
    };

    private final BroadcastReceiver mWakeSignalReceiver = new BroadcastReceiver() {
        @Override
        public void onReceive(Context context, Intent intent) {
            String action = intent.getAction();
            if (Intent.ACTION_SCREEN_ON.equals(action)) {
                checkRegistration("SCREEN_ON");
            } else if (PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED.equals(action)) {
                if (!mPowerManager.isDeviceIdleMode()) checkRegistration("DOZE_EXIT");
            } else if (PowerManager.ACTION_DEVICE_LIGHT_IDLE_MODE_CHANGED.equals(action)) {
                if (!mPowerManager.isDeviceLightIdleMode()) checkRegistration("LIGHT_DOZE_EXIT");
            }
        }
    };

    /** SIM records loaded on this slot, e.g. after the PIN was entered. */
    private final BroadcastReceiver mSimStateReceiver = new BroadcastReceiver() {
        @Override
        public void onReceive(Context context, Intent intent) {
            int slot = intent.getIntExtra(SubscriptionManager.EXTRA_SLOT_INDEX,
                    SubscriptionManager.INVALID_SIM_SLOT_INDEX);
            int state = intent.getIntExtra(TelephonyManager.EXTRA_SIM_STATE,
                    TelephonyManager.SIM_STATE_UNKNOWN);
            if (slot == mSlotId && state == TelephonyManager.SIM_STATE_LOADED) {
                onSimLoaded();
            }
        }
    };

    /** SIM inserted, removed or swapped; the framework does not re-create the feature for it. */
    private final SubscriptionManager.OnSubscriptionsChangedListener mSubscriptionsListener =
            new SubscriptionManager.OnSubscriptionsChangedListener() {
                @Override
                public void onSubscriptionsChanged() {
                    evaluateActivation("SUBSCRIPTIONS_CHANGED");
                }
            };

    private enum RefreshSaOutcome {
        NONE, RESERVATION_FAILED, SWITCHED, INSTALL_FAILED, ABANDONED, RETIRED
    }

    /** Wall-clock history for dumpsys; it survives logcat rollover on overnight runs. */
    private static final class RegistrationDiag {
        volatile long mRegisteredAtMs;
        volatile int mRegisteredCount;
        volatile int mLastNegotiatedExpires;
        volatile long mDeregisteredAtMs;
        volatile int mDeregisteredCount;
        volatile int mLastDeregCode;
        volatile String mLastDeregReason = "";
        volatile long mLastRefreshAtMs;
        volatile int mRefreshesSent;
        volatile int mRefreshesNotSent;
        volatile int mFreshAttempts;
        volatile long mNextCheckElapsedMs = -1;
        volatile RefreshSaOutcome mLastRefreshSaOutcome = RefreshSaOutcome.NONE;
        volatile int mRefreshSaSwitched;
        volatile int mRefreshSaAbandoned;
        volatile int mRefreshSaRetired;

        void onRegistered(int expires) {
            mRegisteredAtMs = System.currentTimeMillis();
            mRegisteredCount++;
            mLastNegotiatedExpires = expires;
        }

        void onDeregistered(int code, String reason) {
            mDeregisteredAtMs = System.currentTimeMillis();
            mDeregisteredCount++;
            mLastDeregCode = code;
            mLastDeregReason = reason == null ? "" : reason;
        }

        void onRefresh(boolean sent) {
            mLastRefreshAtMs = System.currentTimeMillis();
            if (sent) mRefreshesSent++;
            else mRefreshesNotSent++;
        }
    }

    ImsRegistrationController(Context context, int slotId) {
        mContext = context;
        mSlotId = slotId;
        mCm = context.getSystemService(ConnectivityManager.class);
        mAlarmManager = context.getSystemService(AlarmManager.class);
        mPowerManager = context.getSystemService(PowerManager.class);
        mWakeLock = mPowerManager.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, WAKELOCK_TAG);
        /* Every acquire carries its own timeout; a counted lock could leak. */
        mWakeLock.setReferenceCounted(false);
        mKeepaliveWakeLock = mPowerManager.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, WAKELOCK_TAG + ":crlf");
        mKeepaliveWakeLock.setReferenceCounted(false);
        mModemBridge = ImsModemBridgeFactory.create(context, slotId);
        mStack = new HamelinPortsSipStack(slotId);
        HandlerThread thread = new HandlerThread("ims-reg-" + slotId);
        thread.start();
        mHandler = new Handler(thread.getLooper());
        SubscriptionManager sm = context.getSystemService(SubscriptionManager.class);
        if (sm != null) {
            sm.addOnSubscriptionsChangedListener(mHandler::post, mSubscriptionsListener);
        }
    }

    /** Per-slot SIP stack accessor for downstream call/SMS/MmTel code. */
    public HamelinPortsSipStack stack() { return mStack; }

    ImsRegistrationImplBase getRegistrationImpl() {
        return mRegImpl;
    }

    public void setMmTelFeature(HamelinPortsMmTelFeature feature) {
        mMmTelFeature = feature;
    }

    /**
     * True while the binding can carry a normal MO request: registered, not
     * about to lapse, and no fresh registration due (that would stop the
     * stack under the request).
     */
    public boolean isRegistered() {
        return mSnapshot.isUsable(SystemClock.elapsedRealtime());
    }

    /**
     * True while the binding itself is valid. For an emergency call, which
     * holds the stack from its creation, so a due fresh registration waits.
     */
    public boolean isBindingValid() {
        return mSnapshot.isBindingValid(SystemClock.elapsedRealtime());
    }

    /**
     * True while a deliberate stop runs: an MT INVITE gets
     * {@link Deregistration#INCOMING_CALL_REJECT_STATUS}, since its call
     * would die with the stack.
     */
    public boolean isRefusingIncomingCalls() {
        return mRefusingIncomingCalls;
    }

    /** True while a fresh registration runs or is due, so MO requests should wait for it. */
    public boolean isRetryInFlight() {
        return mSnapshot.isRenewalPending(SystemClock.elapsedRealtime())
                || mPendingOutgoingChecks.get() > 0;
    }

    /**
     * Holds an MO request until no renewal is pending ({@code onReady}) or
     * for at most {@link OutgoingGate#MAX_DEFERRAL_MS} ({@code onExpired}).
     * Both run on the registration thread; {@code onReady} should re-check
     * {@link #isRegistered()}. Cancel the entry when the request goes away.
     */
    public DeferredRequests.Entry deferUntilRegistered(Runnable onReady, Runnable onExpired) {
        DeferredRequests.Entry entry =
                mDeferred.add(onReady, onExpired, SystemClock.elapsedRealtime());
        /* Re-evaluate on the owning thread: an outcome that landed just before
         * the add releases this request, else the deadline alarm is armed. */
        mHandler.post(this::publishState);
        return entry;
    }

    /**
     * Re-checks the registration age before an MO call or SMS. If the binding
     * has lapsed, MO callers see {@link #isRetryInFlight()} until the
     * registration thread has started the fresh registration.
     */
    public void checkRegistrationBeforeOutgoing() {
        long until = mSnapshot.usableUntilMs();
        boolean lapsed = until > 0 && SystemClock.elapsedRealtime() >= until;
        if (lapsed) mPendingOutgoingChecks.incrementAndGet();
        mHandler.post(() -> {
            checkRegistration("MO");
            if (lapsed) mPendingOutgoingChecks.decrementAndGet();
            publishState();
        });
    }

    /** Posted after either MO or MT session removal, on the registration owner. */
    public void onCallEnded() {
        mHandler.post(this::handleCallEnded);
    }

    private void handleCallEnded() {
        if (isCallActive()) return;
        retireRefreshSas();
        if (isIwlanIface(mLastBoundIface)) {
            if (mDeferredIwlanLossGen == mState.generation()) {
                notifyDeregistered(mDeferredIwlanLossReason, mDeferredIwlanLossSipCode,
                        mDeferredIwlanLossModem);
            }
            mState.onCallEnded(SystemClock.elapsedRealtime());
            logIwlanPath(RegistrationState.PathEvent.CALL_ENDED);
        }
        mDeferredIwlanLossGen = -1;
        checkRegistration("CALL_ENDED");
    }

    public Context getContext() { return mContext; }
    /** The active subscription on this slot, or {@link SlotActivation#NO_SUBSCRIPTION}. */
    public int activeSubscriptionId() { return SipClient.activeSubscriptionId(mContext, mSlotId); }
    public Network getImsNetwork() { return mImsNetwork; }
    /** Last iface seen on the IMS PDN; picks the P-Access-Network-Info flavour (rmnet* vs ipsec*). */
    public String getLastBoundIface() { return mLastBoundIface; }

    /** REGISTRATION_TECH_* for the bound iface: ipsecN is the IWLAN tunnel, rmnetN cellular. */
    private int currentRegistrationTech() {
        String iface = mLastBoundIface;
        if (iface != null && iface.startsWith("ipsec")) {
            return ImsRegistrationImplBase.REGISTRATION_TECH_IWLAN;
        }
        return ImsRegistrationImplBase.REGISTRATION_TECH_LTE;
    }

    private int currentModemBridgeRat() {
        return currentRegistrationTech() == ImsRegistrationImplBase.REGISTRATION_TECH_IWLAN
                ? IImsModemBridge.RAT_IWLAN
                : IImsModemBridge.RAT_LTE;
    }

    /** Host part of the P-Associated-URI (e.g. "telefonica.de"), or null before the first 200 OK. */
    public String getPublicDomain() {
        String uri = mAssociatedUri;
        if (uri == null) return null;
        int at = uri.lastIndexOf('@');
        return at > 0 ? uri.substring(at + 1) : null;
    }

    /** SIM country ISO, upper-cased for PhoneNumberUtils (e.g. "DE"); null if unknown. */
    public String getCountryIso() {
        android.telephony.SubscriptionManager sm =
                mContext.getSystemService(android.telephony.SubscriptionManager.class);
        if (sm == null) return null;
        android.telephony.SubscriptionInfo info =
                sm.getActiveSubscriptionInfoForSimSlotIndex(mSlotId);
        if (info == null) return null;
        String iso = info.getCountryIso();
        return (iso == null || iso.isEmpty()) ? null : iso.toUpperCase();
    }

    /**
     * The framework enabled or disabled IMS on this slot. The machine runs
     * only while enabled and while the slot has an active subscription.
     */
    void setImsEnabled(boolean enabled, String reason) {
        mHandler.post(() -> {
            mImsEnabled = enabled;
            evaluateActivation(reason);
        });
    }

    /**
     * Starts, stops or restarts the machine for the slot's current
     * subscription. A STOP or RESTART waits out the subscription debounce and
     * any call that holds the stack, then this runs again.
     */
    private void evaluateActivation(String reason) {
        if (mDereg.latchActivation(reason)) {
            Log.i(TAG, "slot=" + mSlotId + " activation change reason=" + reason
                    + " imsEnabled=" + mImsEnabled + " decided after the de-REGISTER");
            return;
        }
        int activeSubId = SipClient.activeSubscriptionId(mContext, mSlotId);
        SlotActivation.Action action =
                SlotActivation.decide(mImsEnabled, activeSubId, mRunningSubId);
        if (SlotActivation.stopsMachine(action)) {
            long now = SystemClock.elapsedRealtime();
            boolean subscriptionDriven = mImsEnabled;
            if (subscriptionDriven && mStopPendingSinceMs < 0) mStopPendingSinceMs = now;
            SlotActivation.StopHold hold = SlotActivation.holdStop(subscriptionDriven,
                    mStopPendingSinceMs, now, isCallActive());
            if (hold != SlotActivation.StopHold.NONE) {
                if (hold != mStopHold) {
                    Log.i(TAG, "slot=" + mSlotId + " " + action + " held: " + hold
                            + " reason=" + reason + " subId=" + mRunningSubId + " -> " + activeSubId);
                }
                mStopHold = hold;
                mHandler.removeCallbacksAndMessages(mActivationRecheck);
                mHandler.postAtTime(() -> evaluateActivation("RECHECK"), mActivationRecheck,
                        SystemClock.uptimeMillis()
                                + SlotActivation.recheckDelayMs(hold, mStopPendingSinceMs, now));
                return;
            }
        }
        mStopPendingSinceMs = -1;
        mStopHold = SlotActivation.StopHold.NONE;
        mHandler.removeCallbacksAndMessages(mActivationRecheck);
        switch (action) {
            case START:
                startOnRegThread(activeSubId, reason);
                break;
            case RESTART:
                Log.i(TAG, "slot=" + mSlotId + " subscription changed subId=" + mRunningSubId
                        + " -> " + activeSubId + " — restarting registration");
                stopOnRegThread();
                /* The new subscription starts once the old one's de-REGISTER ended. */
                if (!mDereg.latchActivation(reason)) startOnRegThread(activeSubId, reason);
                break;
            case STOP:
                Log.i(TAG, "slot=" + mSlotId + " stop reason=" + reason
                        + " imsEnabled=" + mImsEnabled);
                stopOnRegThread();
                if (mImsEnabled) logIdle();
                break;
            case IDLE:
                logIdle();
                break;
            case NONE:
                break;
        }
    }

    private void logIdle() {
        if (mIdleLogged) return;
        mIdleLogged = true;
        Log.i(TAG, "slot=" + mSlotId + " registration idle: no active subscription");
    }

    /**
     * The subscription went away under a running attempt: stop without a
     * retry. The SIM is unreadable, so no de-REGISTER.
     */
    private void idleNoSubscription() {
        releaseRunState();
        tearDown();
        releaseImsNetwork();
        armNextCheck();
        publishState();
        logIdle();
    }

    private void startOnRegThread(int subId, String reason) {
        if (mState.isRunning()) return;
        mState.setRunning(true);
        mRunningSubId = subId;
        mIdleLogged = false;
        Log.i(TAG, "slot=" + mSlotId + " start subId=" + subId + " reason=" + reason
                + ": requesting IMS PDN");
        if (!requestImsNetwork()) {
            mState.setRunning(false);
            mRunningSubId = SlotActivation.NO_SUBSCRIPTION;
            return;
        }
        registerImsPdnWatchdog(subId);
        registerWakeSignals();
        publishState();
    }

    /**
     * Deliberate stop (IMS disabled, feature removed, subscription gone or
     * changed): the binding is de-REGISTERed before the stack goes down, see
     * {@link Deregistration}.
     */
    private void stopOnRegThread() {
        boolean bindingLive = mState.isRegistered() && mImsNetwork != null;
        releaseRunState();
        mDereg.stop(bindingLive);
        armNextCheck();
        publishState();
    }

    /** Ends the running state and the signals that would act on it. */
    private void releaseRunState() {
        mState.setRunning(false);
        mRunningSubId = SlotActivation.NO_SUBSCRIPTION;
        mWaitingForSim = false;
        cancelImsPdnWatchdog();
        mFallback.reset();
        mHandler.removeCallbacksAndMessages(mFallbackExpiry);
        if (mTelCallback != null) {
            try {
                android.telephony.TelephonyManager tm =
                        mContext.getSystemService(android.telephony.TelephonyManager.class);
                if (tm != null) tm.unregisterTelephonyCallback(mTelCallback);
            } catch (Exception e) {
                Log.w(TAG, "unregisterTelephonyCallback failed" + ": " + LogPrivacy.mask(String.valueOf(e)));
            }
            mTelCallback = null;
        }
        if (mWakeSignalsRegistered) {
            try { mContext.unregisterReceiver(mWakeSignalReceiver); } catch (Exception e) {}
            try { mContext.unregisterReceiver(mSimStateReceiver); } catch (Exception e) {}
            mWakeSignalsRegistered = false;
        }
    }

    /** Releases the IMS PDN request; last step of a stop, a de-REGISTER needs the PDN. */
    private void releaseImsNetwork() {
        if (mNetCallback == null) return;
        try { mCm.unregisterNetworkCallback(mNetCallback); } catch (Exception e) {}
        mNetCallback = null;
    }

    /** Lapse checks on the moments a sleeping device comes back, and the SIM load. */
    private void registerWakeSignals() {
        if (mWakeSignalsRegistered) return;
        IntentFilter filter = new IntentFilter();
        filter.addAction(Intent.ACTION_SCREEN_ON);
        filter.addAction(PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED);
        filter.addAction(PowerManager.ACTION_DEVICE_LIGHT_IDLE_MODE_CHANGED);
        mContext.registerReceiver(mWakeSignalReceiver, filter, null, mHandler,
                Context.RECEIVER_NOT_EXPORTED);
        /* Sent by the phone process, not by this UID, so the receiver must be
         * exported; the action is a protected broadcast and the sender must
         * also hold READ_PRIVILEGED_PHONE_STATE. */
        mContext.registerReceiver(mSimStateReceiver,
                new IntentFilter(TelephonyManager.ACTION_SIM_APPLICATION_STATE_CHANGED),
                android.Manifest.permission.READ_PRIVILEGED_PHONE_STATE, mHandler,
                Context.RECEIVER_EXPORTED);
        mWakeSignalsRegistered = true;
    }

    /**
     * The SIM became readable after an attempt found it not ready: register
     * now instead of after the retry or the long tail.
     */
    private void onSimLoaded() {
        if (!mWaitingForSim || !mState.isRunning()) return;
        mWaitingForSim = false;
        Log.i(TAG, "slot=" + mSlotId + " SIM loaded — registering without waiting for the retry");
        mState.clearRecovery();
        List<InetAddress> pcscfs = mPcscfs;
        if (pcscfs != null && !pcscfs.isEmpty() && mState.isIdle()) {
            startFreshRegistration("SIM_LOADED");
        }
        armNextCheck();
        publishState();
    }

    /**
     * Builds and registers the IMS NetworkCallback. Idempotent; the watchdog
     * calls it to make the framework re-evaluate a wedged IMS PDN handover.
     */
    private boolean requestImsNetwork() {
        if (mNetCallback != null) {
            try { mCm.unregisterNetworkCallback(mNetCallback); } catch (Exception e) {}
            mNetCallback = null;
        }
        NetworkRequest req = new NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_IMS)
                .addTransportType(NetworkCapabilities.TRANSPORT_CELLULAR)
                .build();

        mNetCallback = new ConnectivityManager.NetworkCallback() {
            @Override public void onAvailable(Network n) {
                Log.i(TAG, "IMS PDN onAvailable " + n);
            }
            @Override public void onLost(Network n) {
                onImsPdnLost(n);
            }
            @Override public void onLinkPropertiesChanged(Network n, LinkProperties lp) {
                onImsPdnLinkProperties(n, lp);
            }
        };

        try {
            mCm.requestNetwork(req, mNetCallback, mHandler);
            return true;
        } catch (Exception e) {
            Log.e(TAG, "requestNetwork failed" + ": " + LogPrivacy.mask(String.valueOf(e)));
            mNetCallback = null;
            return false;
        }
    }

    private void onImsPdnLost(Network n) {
        Log.w(TAG, "IMS PDN onLost " + n);
        if (!mState.isRunning()) {
            /* Stopping: the de-REGISTER has no path any more. */
            mImsNetwork = null;
            mPcscfs = null;
            if (mDereg.isWaiting()) {
                onDeregisterOutcome(mDereg.generation(), Deregistration.Outcome.PDN_LOST,
                        "IMS PDN lost");
            }
            return;
        }
        /* SRVCC is unreachable on this device (no IRadioIms), so a call on
         * the lost PDN is dropped locally instead of staying silent. */
        HamelinPortsMmTelFeature feature = mMmTelFeature;
        if (feature != null) {
            try {
                feature.onImsPdnLost();
            } catch (Exception e) {
                Log.w(TAG, "onImsPdnLost forwarding failed" + ": " + LogPrivacy.mask(String.valueOf(e)));
            }
        }
        mImsNetwork = null;
        mPcscfs = null;
        tearDown();
        armNextCheck();
        publishState();
    }

    private void onImsPdnLinkProperties(Network n, LinkProperties lp) {
        List<InetAddress> pcscfs = lp.getPcscfServers();
        String iface = lp.getInterfaceName();
        Log.i(TAG, "IMS PDN props: iface=" + iface + " pcscfCount=" + pcscfs.size());
        /* The callback outlives the running state while a de-REGISTER is
         * waited for; it must not start a registration then. */
        if (!mState.isRunning()) return;
        boolean ifaceSwapped = mLastBoundIface != null
                && iface != null
                && !iface.equals(mLastBoundIface);
        mImsNetwork = n;
        mPcscfs = pcscfs;
        if (ifaceSwapped) {
            boolean callActive = isCallActive();
            Log.i(TAG, "IMS PDN iface swap " + mLastBoundIface + " -> " + iface
                    + " (callActive=" + callActive + ")");
            if (mFallback.onIfaceChanged(SystemClock.elapsedRealtime(), isIwlanIface(iface))) {
                Log.i(TAG, "IWLAN fallback taken: IMS moved " + mLastBoundIface + " -> " + iface);
                endFallbackPending();
            }
            /* Latch now: the framework fires this callback twice in a row. */
            mLastBoundIface = iface;
            mPcscfAttempt = 0;
            if (callActive) {
                /* Stopping the stack would kill the active call's dialog. */
                mState.clearRecovery();
            } else {
                Log.i(TAG, "  idle swap — full tearDown + re-register");
                tearDown();
            }
        }
        if (!pcscfs.isEmpty() && mState.isIdle()) {
            mLastBoundIface = iface;
            startFreshRegistration("PDN");
        } else {
            checkRegistration("LINK_CHANGE");
        }
        armNextCheck();
        publishState();
    }

    private void registerImsPdnWatchdog(int subId) {
        android.telephony.TelephonyManager tm =
                mContext.getSystemService(android.telephony.TelephonyManager.class);
        if (tm == null) return;
        mTelCallback = new ImsPdnWatchdogCallback();
        try {
            tm.createForSubscriptionId(subId).registerTelephonyCallback(
                    mHandler::post, mTelCallback);
            Log.i(TAG, "IMS PDN watchdog registered for subId=" + subId);
        } catch (Exception e) {
            Log.w(TAG, "registerTelephonyCallback failed" + ": " + LogPrivacy.mask(String.valueOf(e)));
            mTelCallback = null;
        }
    }

    private final class ImsPdnWatchdogCallback
            extends android.telephony.TelephonyCallback
            implements android.telephony.TelephonyCallback.PreciseDataConnectionStateListener {
        @Override public void onPreciseDataConnectionStateChanged(
                android.telephony.PreciseDataConnectionState s) {
            onImsPdnState(s);
        }
    }

    private void onImsPdnState(android.telephony.PreciseDataConnectionState s) {
        android.telephony.data.ApnSetting apn = s.getApnSetting();
        if (apn == null) return;
        if ((apn.getApnTypeBitmask() & android.telephony.data.ApnSetting.TYPE_IMS) == 0) {
            return;
        }
        final int connected = android.telephony.TelephonyManager.DATA_CONNECTED;
        int t = s.getTransportType();
        int st = s.getState();
        boolean becameConnected = false;
        if (t == android.telephony.AccessNetworkConstants.TRANSPORT_TYPE_WWAN) {
            becameConnected = st == connected && mLastWwanImsState != connected;
            mLastWwanImsState = st;
        } else if (t == android.telephony.AccessNetworkConstants.TRANSPORT_TYPE_WLAN) {
            becameConnected = st == connected && mLastWlanImsState != connected;
            mLastWlanImsState = st;
        }
        if (isImsPdnConnected()) {
            cancelImsPdnWatchdog();
        } else {
            maybeArmImsPdnWatchdog();
        }
        if (becameConnected) {
            checkRegistration("PDN_CONNECTED");
        }
    }

    private boolean isImsPdnConnected() {
        final int connected = TelephonyManager.DATA_CONNECTED;
        return mLastWwanImsState == connected || mLastWlanImsState == connected;
    }

    /** A transport is still bringing the IMS PDN up or handing it over. */
    private boolean isImsPdnBringupRunning() {
        return isBringupState(mLastWwanImsState) || isBringupState(mLastWlanImsState);
    }

    private static boolean isBringupState(int state) {
        return state == TelephonyManager.DATA_CONNECTING
                || state == TelephonyManager.DATA_HANDOVER_IN_PROGRESS;
    }

    /** Starts the watchdog for this episode; an exact alarm, so it also runs in suspend. */
    private void maybeArmImsPdnWatchdog() {
        long now = SystemClock.elapsedRealtime();
        if (!mState.isRunning() || !ImsPdnWatchdogPolicy.shouldArm(isImsPdnConnected(),
                mImsPdnWatchdogArmed, mFallback.isPending(now))) {
            return;
        }
        mImsPdnWatchdogArmed = true;
        mImsPdnWatchdogSinceMs = now;
        final int episode = ++mImsPdnWatchdogEpisode;
        mImsPdnWatchdogAlarm = () -> onImsPdnWatchdogAlarm(episode);
        setImsPdnWatchdogAlarm(now + ImsPdnWatchdogPolicy.CHECK_MS);
    }

    private void setImsPdnWatchdogAlarm(long atMs) {
        /* UID 1000 is exempt from the exact-alarm permission and Doze deferral. */
        mAlarmManager.setExact(AlarmManager.ELAPSED_REALTIME_WAKEUP, atMs, WATCHDOG_ALARM_TAG,
                mImsPdnWatchdogAlarm, mHandler);
    }

    private void cancelImsPdnWatchdog() {
        if (!mImsPdnWatchdogArmed) return;
        mAlarmManager.cancel(mImsPdnWatchdogAlarm);
        mImsPdnWatchdogArmed = false;
        mImsPdnWatchdogSinceMs = -1;
    }

    /**
     * Runs when the IMS APN stays non-CONNECTED on both transports: a
     * handover that collided with a radio-state change can leave the PDN half
     * alive without onLost. A bring-up still in progress gets until the
     * bound; then tear down and re-request the network.
     */
    private void onImsPdnWatchdogAlarm(int episode) {
        /* A fire already queued on the handler survives cancel(), also into a later episode. */
        if (!ImsPdnWatchdogPolicy.isCurrentFire(mImsPdnWatchdogArmed, episode,
                mImsPdnWatchdogEpisode)) {
            return;
        }
        long now = SystemClock.elapsedRealtime();
        long since = mImsPdnWatchdogSinceMs;
        ImsPdnWatchdogPolicy.Verdict verdict = ImsPdnWatchdogPolicy.onFire(now, since,
                isImsPdnConnected(), isImsPdnBringupRunning(), mFallback.isPending(now));
        if (verdict == ImsPdnWatchdogPolicy.Verdict.RECHECK) {
            long at = ImsPdnWatchdogPolicy.recheckAtMs(now, since);
            Log.i(TAG, "IMS PDN watchdog: bring-up still running (wwan=" + mLastWwanImsState
                    + " wlan=" + mLastWlanImsState + ") after " + (now - since) / 1000
                    + " s — re-checking in " + (at - now) / 1000 + " s");
            setImsPdnWatchdogAlarm(at);
            return;
        }
        mImsPdnWatchdogArmed = false;
        mImsPdnWatchdogSinceMs = -1;
        if (verdict == ImsPdnWatchdogPolicy.Verdict.STAND_DOWN) {
            Log.i(TAG, "IMS PDN watchdog stands down (connected=" + isImsPdnConnected()
                    + " fallbackPending=" + mFallback.isPending(now) + ")");
            return;
        }
        Log.w(TAG, "IMS PDN stuck non-CONNECTED on both transports for "
                + (now - since) / 1000 + " s — forcing teardown");
        mImsNetwork = null;
        mPcscfs = null;
        tearDown();
        mPcscfAttempt = 0;
        armNextCheck();
        publishState();
        /* Unregister + request again is what makes DataNetworkController
         * pick a transport anew (WWAN if the cell is back, else ePDG). */
        if (mState.isRunning()) {
            requestImsNetwork();
        }
    }

    private static boolean isIwlanIface(String iface) {
        return iface != null && iface.startsWith("ipsec");
    }

    private void logIwlanPath(RegistrationState.PathEvent event) {
        if (isIwlanIface(mLastBoundIface)) {
            Log.i(TAG, "IWLAN_PATH health=" + mState.pathHealth() + " reason=" + event);
        }
    }

    private void markIwlanPathDead(RegistrationState.PathEvent event, int sipCode) {
        if (!mState.markIwlanPathDead(mState.generation(), isIwlanIface(mLastBoundIface))) return;
        logIwlanPath(event);
        publishSnapshot(SystemClock.elapsedRealtime());
        reportDeregistered(ImsReasonInfo.CODE_LOCAL_SERVICE_UNAVAILABLE, sipCode, true);
    }

    /**
     * A transport-class failure: a REGISTER failure the stack generated
     * itself, or a P-CSCF probe that timed out or found no route. On IWLAN
     * enough of them report the data path as failed (see
     * {@link IwlanFallbackTracker}); inert while {@value IwlanFallbackPolicy#PROPERTY}
     * is off.
     */
    private void onTransportFailure(String evidence) {
        long now = SystemClock.elapsedRealtime();
        IwlanFallbackPolicy policy = IwlanFallbackPolicy.fromProperty(
                android.os.SystemProperties.get(IwlanFallbackPolicy.PROPERTY));
        IwlanFallbackTracker.Decision decision = mFallback.onTransportFailure(now,
                policy.enabled(), isIwlanIface(mLastBoundIface),
                mLastWlanImsState == TelephonyManager.DATA_CONNECTED, isCallActive());
        switch (decision) {
            case IGNORED:
                return;
            case REPORT:
                reportIwlanFallback(evidence, now);
                return;
            default:
                Log.i(TAG, "IWLAN transport failure (" + evidence + "): " + decision
                        + " failures=" + mFallback.failures() + "/"
                        + IwlanFallbackTracker.FAILURES_TO_REPORT);
        }
    }

    /**
     * Reports the failed IWLAN data path as deregistration reason 1402 while
     * the IMS PDN is still up on WLAN; QNS then restricts Wi-Fi for IMS and
     * hands the PDN over to cellular, and the idle iface swap registers
     * there. Sent even if the framework already saw a deregistration: QNS
     * acts on the reason of each one. IWLAN retries and the PDN watchdog wait
     * while the report is pending, since a PDN disconnect would lift the
     * restriction.
     */
    private void reportIwlanFallback(String evidence, long now) {
        long pendingUntil = mFallback.pendingUntilMs();
        Log.w(TAG, "IWLAN data path failed (" + evidence + ", "
                + IwlanFallbackTracker.FAILURES_TO_REPORT + " transport failures on "
                + mLastBoundIface + ") — reporting deregistration reason "
                + IwlanFallbackPolicy.REASON_EPDG_TUNNEL_LOST_CONNECTION
                + " so QNS moves IMS to cellular; IWLAN retries held for "
                + (pendingUntil - now) / 1000 + " s");
        cancelImsPdnWatchdog();
        mState.deferFresh(pendingUntil);
        notifyDeregistered(IwlanFallbackPolicy.REASON_EPDG_TUNNEL_LOST_CONNECTION, 0, true);
        mHandler.removeCallbacksAndMessages(mFallbackExpiry);
        mHandler.postAtTime(() -> checkRegistration("FALLBACK_EXPIRED"), mFallbackExpiry,
                SystemClock.uptimeMillis() + (pendingUntil - now));
    }

    /** A pending report that ran out without the swap: log it once and resume retries. */
    private void expireFallbackPending(long now) {
        if (!mFallback.expirePending(now)) return;
        Log.w(TAG, "IWLAN fallback not taken: IMS still on " + mLastBoundIface + " "
                + IwlanFallbackTracker.PENDING_MS / 1000
                + " s after the report — resuming registration retries");
        endFallbackPending();
    }

    private void endFallbackPending() {
        mHandler.removeCallbacksAndMessages(mFallbackExpiry);
        maybeArmImsPdnWatchdog();
    }

    /**
     * Applies the registration age rule (see {@link RefreshPolicy#decide}).
     * Runs on the registration thread for every trigger: the check alarm,
     * screen on, Doze exit, PDN changes and MO requests.
     */
    private void checkRegistration(String trigger) {
        long now = SystemClock.elapsedRealtime();
        serviceKeepalive(now);
        expireFallbackPending(now);
        RefreshPolicy.Action action = RefreshPolicy.decide(mState, now);
        switch (action) {
            case REFRESH:
                startRefresh(trigger, now);
                break;
            case FRESH:
                if (isCallActive()) {
                    /* Stopping the stack would drop the call's dialog. */
                    mState.deferFresh(now + RefreshPolicy.ACTIVE_CALL_RECHECK_MS);
                    Log.i(TAG, "fresh registration deferred: call active trigger=" + trigger);
                    break;
                }
                if (mFallback.isPending(now)) {
                    mState.deferFresh(mFallback.pendingUntilMs());
                    Log.i(TAG, "fresh registration deferred: IWLAN fallback report pending"
                            + " trigger=" + trigger);
                    break;
                }
                logFreshReason(trigger, now);
                startFreshRegistration(trigger);
                break;
            case TIMED_OUT:
                handleOutcomeOverdue(trigger, now);
                break;
            case REARM:
            case NOOP:
                if ("ALARM".equals(trigger)) {
                    Log.i(TAG, "registration check trigger=ALARM action=" + action
                            + " " + mState.describe(now));
                }
                break;
        }
        armNextCheck();
        publishState();
    }

    private void logKeepalive(IwlanKeepaliveState.Event event) {
        if (!isIwlanIface(mLastBoundIface)) return;
        Log.i(TAG, "IWLAN_CRLF event=" + event + " mode=" + mKeepalive.mode()
                + " pings=" + mKeepalive.pings() + " pongs=" + mKeepalive.pongs()
                + " suspects=" + mKeepalive.suspects());
    }

    private void releaseKeepaliveWakeLock() {
        if (mKeepaliveWakeLock.isHeld()) mKeepaliveWakeLock.release();
    }

    private void serviceKeepalive(long now) {
        if (!isIwlanIface(mLastBoundIface) || !mKeepalive.active(mState, now)) {
            releaseKeepaliveWakeLock();
            return;
        }
        if (mKeepalive.timedOut(mState, now)) {
            mState.onKeepaliveSuspect(mState.generation(), now);
            logKeepalive(IwlanKeepaliveState.Event.SUSPECT);
            releaseKeepaliveWakeLock();
            return;
        }
        int sequence = mKeepalive.beginPing(mState, now);
        if (sequence == 0) return;
        mKeepaliveWakeLock.acquire(mKeepalive.expectsPong()
                ? IwlanKeepaliveState.PONG_TIMEOUT_MS : IwlanKeepaliveState.DISCOVERY_WAKELOCK_MS);
        if (!mStack.sendKeepalive(sequence)) {
            handleKeepalive(mState.generation(), sequence, IwlanKeepaliveState.NO_FLOW);
        }
    }

    private void handleKeepalive(int generation, int sequence, int event) {
        long now = SystemClock.elapsedRealtime();
        if (!mState.isCurrent(generation) || !isIwlanIface(mLastBoundIface)
                || !mKeepalive.active(mState, now)) return;
        if (event == IwlanKeepaliveState.SENT && mKeepalive.sent(generation, sequence, now)) {
            logKeepalive(IwlanKeepaliveState.Event.PING_SENT);
        } else if (event == IwlanKeepaliveState.PONG && mKeepalive.pong(generation, sequence, now)) {
            mState.onKeepalivePong(generation, now);
            mFallback.onPathProven();
            logKeepalive(IwlanKeepaliveState.Event.PONG_RECEIVED);
            releaseKeepaliveWakeLock();
        } else if (event == IwlanKeepaliveState.NO_FLOW && mKeepalive.unavailable(generation, sequence)) {
            mState.onKeepaliveSuspect(generation, now);
            logKeepalive(IwlanKeepaliveState.Event.FLOW_UNAVAILABLE);
            releaseKeepaliveWakeLock();
            checkRegistration("CRLF_FLOW_UNAVAILABLE");
        }
        armNextCheck();
        publishState();
    }

    /** A call that needs the current stack (an MO call waiting for registration does not). */
    private boolean isCallActive() {
        HamelinPortsMmTelFeature feature = mMmTelFeature;
        return feature != null && feature.hasCallOnStack();
    }

    /**
     * No final response within the wakelock bound: the transaction stalled
     * (in suspend, or the stack is stuck) and its connection and SA cannot
     * be trusted. A stale refresh goes through the retry budget; a stale
     * fresh attempt is terminal, so a stuck stack costs one attempt per
     * long-tail period instead of one per bound.
     */
    private void handleOutcomeOverdue(String trigger, long now) {
        RegistrationState.Op op = mState.inFlight();
        Log.w(TAG, "REGISTER outcome overdue trigger=" + trigger + " op=" + op
                + " ageS=" + (now - mState.inFlightSentMs()) / 1000);
        abandonRefresh(-1);
        releaseWakeLock("outcome overdue");
        markIwlanPathDead(RegistrationState.PathEvent.OUTCOME_TIMEOUT, 0);
        if (isIwlanIface(mLastBoundIface)) onTransportFailure("REGISTER outcome overdue");
        if (op == RegistrationState.Op.REFRESH && mState.isRegistered()
                && mState.scheduleRetry(now, 0, "refresh retry")) {
            Log.i(TAG, "refresh overdue — retry " + mState.retryCount() + "/"
                    + RefreshPolicy.REG_MAX_RETRIES + " in "
                    + (mState.retryAtMs() - now) / 1000 + " s");
            return;
        }
        failTerminally(0, "outcome overdue");
    }

    private void logFreshReason(String trigger, long now) {
        if (mState.retryAtMs() >= 0) {
            Log.i(TAG, mState.retryReason() + " firing trigger=" + trigger
                    + " lateS=" + (now - mState.retryAtMs()) / 1000
                    + " — fresh REGISTER cycle");
        } else {
            Log.w(TAG, "lapse detected trigger=" + trigger
                    + " ageS=" + mState.ageMs(now) / 1000
                    + " remainingS=" + mState.remainingMs(now) / 1000
                    + " — fresh REGISTER cycle");
        }
    }

    private void startRefresh(String trigger, long now) {
        RefreshPolicy.Window w = mState.renewalWindow();
        long lateMs = mState.ageMs(now) - w.endMs();
        Log.i(TAG, "refresh trigger=" + trigger + " gen=" + mState.generation()
                + " ageS=" + mState.ageMs(now) / 1000
                + " remainingS=" + mState.remainingMs(now) / 1000
                + " lateS=" + Math.max(0, lateMs) / 1000);
        mState.beginRefresh(now);
        logIwlanPath(RegistrationState.PathEvent.REFRESH_STARTED);
        acquireWakeLock(RefreshPolicy.REFRESH_WAKELOCK_MS, "refresh");
        SecurityClientOffer offer = null;
        try {
            if (mAkaProvider != null) {
                offer = mAkaProvider.beginRefresh(new java.security.SecureRandom());
            }
        } catch (Exception e) {
            // Reservation failures use the refresh retry budget.
        }
        boolean sent = false;
        if (offer == null) {
            mDiag.mLastRefreshSaOutcome = RefreshSaOutcome.RESERVATION_FAILED;
            Log.w(TAG, "SECURITY_SWITCH outcome=RESERVATION_FAILED");
        } else {
            Log.i(TAG, "SECURITY_OFFER outcome=REFRESH_NEW new_spis new_port_c same_port_s");
            sent = mStack.refreshRegister(offer.headerValue(), mState.isLivenessRefresh());
        }
        mDiag.onRefresh(sent);
        if (sent) return;
        Log.w(TAG, "refresh not sent");
        abandonRefresh(-1);
        releaseWakeLock("refresh not sent");
        /* A local SPI reservation failure says nothing about the IWLAN path. */
        if (offer != null) {
            markIwlanPathDead(RegistrationState.PathEvent.LOCAL_TRANSPORT_FAILURE, 0);
            if (isIwlanIface(mLastBoundIface)) onTransportFailure("REGISTER refresh not sent");
        }
        if (!mState.scheduleRetry(now, 0, "refresh retry")) {
            failTerminally(0, "refresh not sent");
        }
    }

    /** A negative status indicates there was no final response. */
    private void abandonRefresh(int statusCode) {
        if (mAkaProvider == null || !mAkaProvider.abandonRefresh()) return;
        recordRefreshAbandoned(statusCode);
    }

    private void recordRefreshAbandoned(int statusCode) {
        mDiag.mLastRefreshSaOutcome = RefreshSaOutcome.ABANDONED;
        mDiag.mRefreshSaAbandoned++;
        Log.i(TAG, "SECURITY_SWITCH outcome=ABANDONED"
                + (statusCode < 0 ? "" : " status=" + statusCode));
    }

    private void scheduleRefreshSaRetire() {
        mHandler.removeCallbacksAndMessages(mRefreshSaRetireWork);
        if (mAkaProvider == null) return;
        long at = mAkaProvider.nextRefreshRetireAtMs();
        if (at >= 0) {
            mHandler.postDelayed(this::retireRefreshSas, mRefreshSaRetireWork,
                    Math.max(0, at - SystemClock.elapsedRealtime()));
        }
    }

    private void retireRefreshSas() {
        if (mAkaProvider == null) return;
        boolean callActive = isCallActive();
        int count = mAkaProvider.retireRefreshSas(SystemClock.elapsedRealtime(), callActive);
        recordRefreshSaRetired(count);
        if (!callActive) scheduleRefreshSaRetire();
    }

    private void recordRefreshSaRetired(int count) {
        if (count <= 0) return;
        mDiag.mLastRefreshSaOutcome = RefreshSaOutcome.RETIRED;
        mDiag.mRefreshSaRetired += count;
        Log.i(TAG, "SECURITY_SWITCH outcome=RETIRED count=" + count);
    }

    /**
     * Starts a new security cycle. The framework keeps its registration state until
     * the outcome, so a quick renewal does not flip MT routing to CSFB.
     */
    private void startFreshRegistration(String reason) {
        SipClient.CredentialResult creds = SipClient.readSimCredentials(mContext, mSlotId);
        SlotActivation.NextStep next = SlotActivation.afterCredentialRead(creds.status);
        if (next == SlotActivation.NextStep.IDLE) {
            idleNoSubscription();
            return;
        }
        mWaitingForSim = next == SlotActivation.NextStep.RETRY;
        long now = SystemClock.elapsedRealtime();
        int gen = mState.beginFresh(now);
        /* Before the stack goes down: no MO request may still see a binding. */
        RegistrationSnapshot published = publishSnapshot(now);
        mDiag.mFreshAttempts++;
        mHandler.removeCallbacksAndMessages(mDelayedRegWork);
        acquireWakeLock(RefreshPolicy.FRESH_WAKELOCK_MS, "fresh registration");
        Log.i(TAG, "fresh registration gen=" + gen + " reason=" + reason
                + " published bindingValid=" + published.isBindingValid(now));
        stopStackAndReleaseSa();
        if (!attemptRegistration(gen, creds.credentials)) {
            Log.w(TAG, "fresh registration gen=" + gen + " not sent");
            stopStackAndReleaseSa();
            mState.endAttempt();
            releaseWakeLock("registration not sent");
            if (!mState.scheduleRetry(now, 0, "attempt retry")) {
                failTerminally(0, "registration not sent");
            }
        }
    }

    /** Keeps the old SAs and policies alive while TCP closes under ESP. */
    private void stopStackAndReleaseSa() {
        mHandler.removeCallbacksAndMessages(mRefreshSaRetireWork);
        releaseKeepaliveWakeLock();
        mStack.stop();
        HamelinPortsAkaProviderImpl provider = mAkaProvider;
        mAkaProvider = null;
        if (provider == null) return;
        if (provider.abandonRefresh()) recordRefreshAbandoned(-1);
        mDrainingSaProviders.add(provider);
        mHandler.postDelayed(() -> releaseDrainingSa(provider), mSaReleaseWork, SA_RELEASE_DRAIN_MS);
    }

    private void releaseDrainingSa(HamelinPortsAkaProviderImpl provider) {
        if (!mDrainingSaProviders.remove(provider)) return;
        boolean removeRoutingRule = mAkaProvider == null
                || !Objects.equals(provider.localIp(), mAkaProvider.localIp());
        provider.close(removeRoutingRule);
    }

    /**
     * Drops the registration and everything tied to the current stack. For a
     * transient loss (PDN lost, iface swap, stuck PDN) whose re-registration
     * follows: the modem is not told.
     */
    private void tearDown() {
        withdrawBinding(false);
        stopStackAndReleaseSa();
        releaseWakeLock("teardown");
    }

    /**
     * Ends the registration for MO requests and the framework and starts a
     * new generation, which drops every later callback of the current stack;
     * returns it. The stack itself keeps running.
     *
     * @param deliberate IMS stops on purpose: the modem is told too
     */
    private int withdrawBinding(boolean deliberate) {
        int gen = mState.invalidate();
        /* Before the stack goes down: no MO request may still see a binding. */
        publishSnapshot(SystemClock.elapsedRealtime());
        mHandler.removeCallbacksAndMessages(mDelayedRegWork);
        mAssociatedUri = null;
        if (deliberate) {
            reportStopped();
        } else {
            reportDeregistered(ImsReasonInfo.CODE_LOCAL_SERVICE_UNAVAILABLE, 0, false);
        }
        return gen;
    }

    /**
     * IMS stops on purpose. The modem is told even if the framework already
     * saw a deregistration: a transient tear-down leaves it at registered,
     * and with IMS gone it must stop preferring IMS for voice and SMS.
     */
    private void reportStopped() {
        if (mFrameworkRegistered) {
            mFrameworkRegistered = false;
            mRegImpl.onDeregistered(
                    new ImsReasonInfo(ImsReasonInfo.CODE_LOCAL_SERVICE_UNAVAILABLE, 0));
        }
        try {
            mModemBridge.sendRegistration(mSlotId, /*registered=*/ false,
                    currentModemBridgeRat(), /*volte=*/ false, /*smsIp=*/ false,
                    /*video=*/ false, /*impuUri=*/ null);
            mModemBridge.sendPreference(mSlotId, /*volte=*/ false, /*video=*/ false,
                    /*smsOverIms=*/ false);
        } catch (android.os.RemoteException e) {
            Log.w(TAG, "modem-bridge stop notify failed", e);
        }
    }

    /**
     * Queues the de-REGISTER of {@code gen}'s binding. Its listener replaces
     * the registration's before the request is queued, so every outcome is
     * tagged with {@code gen}.
     */
    private boolean sendDeregister(int gen) {
        mDeregSinceMs = SystemClock.elapsedRealtime();
        String securityClient = deregisterSecurityClient();
        mStack.setRegistrationListener(newDeregistrationListener(gen));
        boolean queued = mStack.removeRegistration(securityClient);
        Log.i(TAG, "de-REGISTER queued=" + queued + " gen=" + gen + " waitS="
                + Deregistration.TIMEOUT_MS / 1000);
        return queued;
    }

    /**
     * Security-Client of the de-REGISTER: new SPIs and port-c, same port-s
     * (TS 33.203 §7.4), as for a re-registration. Telefonica DE answers a
     * REGISTER that repeats the registration's offer with 503 but one with a
     * new offer with 200. The request still travels over the current SAs;
     * none is installed for the new offer.
     */
    private String deregisterSecurityClient() {
        SecurityClientOffer current = offerInUse();
        if (current == null) return null;
        SecurityClientOffer next = current.forReRegistration(new java.security.SecureRandom());
        Log.i(TAG, "SECURITY_OFFER outcome=DEREGISTER_NEW new_spis new_port_c same_port_s");
        return next.headerValue();
    }

    /**
     * The offer of the SAs in use: after a refresh that is the refresh pair's
     * (every refresh offers new SPIs and port-c), else the registration's.
     */
    private SecurityClientOffer offerInUse() {
        return mAkaProvider != null ? mAkaProvider.currentOffer() : mSecurityOffer;
    }

    private RegistrationListener newDeregistrationListener(int gen) {
        return new RegistrationListener() {
            @Override public void onRegistered(String associatedUri) {
                /* A refresh in flight when the de-REGISTER was queued; DUM
                 * sends the de-REGISTER after it. */
                mHandler.post(() -> Log.i(TAG, "refresh 200 OK during the de-REGISTER gen="
                        + gen + " ignored"));
            }
            @Override public void onDeregistered(int statusCode, String reason,
                                                 int retryAfterSec, boolean fromWire) {
                mHandler.post(() -> onDeregisterOutcome(gen,
                        Deregistration.outcomeOf(statusCode),
                        statusCode + " " + reason + " fromWire=" + fromWire));
            }
            @Override public void onRemoved(int statusCode, boolean fromWire) {
                mHandler.post(() -> onDeregisterOutcome(gen,
                        Deregistration.outcomeOf(statusCode),
                        "removed " + statusCode + " fromWire=" + fromWire));
            }
        };
    }

    /** Ends the de-REGISTER wait of {@code gen}; a late or repeated outcome is dropped. */
    private void onDeregisterOutcome(int gen, Deregistration.Outcome outcome, String detail) {
        if (!mDereg.isWaitingFor(gen)) {
            Log.i(TAG, "dropping de-REGISTER outcome " + outcome + " (" + detail
                    + ") of gen=" + gen);
            return;
        }
        Log.i(TAG, "de-REGISTER " + outcome + " (" + detail + ") gen=" + gen + " afterMs="
                + (SystemClock.elapsedRealtime() - mDeregSinceMs) + " — stopping the stack");
        mDereg.finish(gen, outcome);
        armNextCheck();
        publishState();
    }

    /** The controller's side of {@link Deregistration}; runs on the registration thread. */
    private final class DeregistrationSteps implements Deregistration.Steps {
        @Override public void refuseIncomingCalls(boolean refuse) {
            mRefusingIncomingCalls = refuse;
        }
        @Override public int withdrawBinding() {
            return ImsRegistrationController.this.withdrawBinding(true);
        }
        @Override public void holdWakeLock(long boundMs) {
            acquireWakeLock(boundMs, "de-REGISTER");
        }
        @Override public void armTimeout(int generation, long delayMs) {
            mHandler.postAtTime(() -> onDeregisterOutcome(generation,
                    Deregistration.Outcome.TIMED_OUT, "no answer"),
                    mDeregTimeout, SystemClock.uptimeMillis() + delayMs);
        }
        @Override public void cancelTimeout() {
            mHandler.removeCallbacksAndMessages(mDeregTimeout);
        }
        @Override public boolean sendDeregister(int generation) {
            return ImsRegistrationController.this.sendDeregister(generation);
        }
        @Override public void stopStackAndReleaseSa() {
            ImsRegistrationController.this.stopStackAndReleaseSa();
        }
        @Override public void releaseImsNetwork() {
            ImsRegistrationController.this.releaseImsNetwork();
        }
        @Override public void releaseWakeLock() {
            ImsRegistrationController.this.releaseWakeLock("stop");
        }
        @Override public void reevaluateActivation(String reason) {
            evaluateActivation(reason);
        }
    }

    private void reportDeregistered(int reasonCode, int sipCode, boolean notifyModem) {
        if (!mFrameworkRegistered) return;
        notifyDeregistered(reasonCode, sipCode, notifyModem);
    }

    /** Tells the framework (and optionally the modem) unconditionally. */
    private void notifyDeregistered(int reasonCode, int sipCode, boolean notifyModem) {
        if (isIwlanIface(mLastBoundIface) && isCallActive()) {
            mDeferredIwlanLossGen = mState.generation();
            mDeferredIwlanLossReason = reasonCode;
            mDeferredIwlanLossSipCode = sipCode;
            mDeferredIwlanLossModem = notifyModem;
            logIwlanPath(RegistrationState.PathEvent.LOSS_DEFERRED);
            return;
        }
        mFrameworkRegistered = false;
        mRegImpl.onDeregistered(new ImsReasonInfo(reasonCode, sipCode));
        if (!notifyModem) return;
        try {
            mModemBridge.sendRegistration(mSlotId, /*registered=*/ false,
                    currentModemBridgeRat(), /*volte=*/ false, /*smsIp=*/ false,
                    /*video=*/ false, /*impuUri=*/ null);
        } catch (android.os.RemoteException e) {
            Log.w(TAG, "modem-bridge dereg notify failed" + ": " + LogPrivacy.mask(String.valueOf(e)));
        }
    }

    /** Terminal failure: report it and try again after the long-tail wait. */
    private void failTerminally(int sipCode, String why) {
        long now = SystemClock.elapsedRealtime();
        if (isIwlanIface(mLastBoundIface) && isCallActive()) {
            reportDeregistered(ImsReasonInfo.CODE_LOCAL_SERVICE_UNAVAILABLE, sipCode, true);
            mState.deferRecoveryForCall(now);
            logIwlanPath(RegistrationState.PathEvent.RECOVERY_DEFERRED);
            return;
        }
        mAssociatedUri = null;
        reportDeregistered(ImsReasonInfo.CODE_LOCAL_SERVICE_UNAVAILABLE, sipCode, true);
        mState.scheduleLongTail(now);
        int gen = mState.generation();
        mHandler.postDelayed(() -> {
            /* An active call still needs the stack; the long-tail fresh
             * registration stops it later. */
            if (!mState.isCurrent(gen) || isCallActive()) return;
            Log.i(TAG, "trial tear-down: " + why);
            stopStackAndReleaseSa();
        }, mDelayedRegWork, STACK_DRAIN_MS);
        Log.i(TAG, "long-tail recovery armed at +"
                + (RefreshPolicy.LONG_TAIL_RETRY_MS / 1000) + " s");
    }

    private RegistrationListener newRegistrationListener(int gen) {
        return new RegistrationListener() {
            @Override public void onExpiresReported(int expires) {
                mHandler.post(() -> {
                    if (!mState.isCurrent(gen)) return;
                    mReportedExpiresSec = expires;
                    Log.i(TAG, "REGISTER Expires negotiated: " + expires + " s");
                });
            }
            @Override public void onRegistered(String associatedUri) {
                mHandler.post(() -> handleRegistered(gen, associatedUri));
            }
            @Override public void onKeepalive(int sequence, int event) {
                mHandler.post(() -> handleKeepalive(gen, sequence, event));
            }
            @Override public void onDeregistered(int statusCode, String reason,
                                                 int retryAfterSec, boolean fromWire) {
                mHandler.post(() -> handleDeregistered(gen, statusCode, reason, retryAfterSec,
                        fromWire));
            }
        };
    }

    private void handleRegistered(int gen, String associatedUri) {
        if (!mState.isCurrent(gen)) {
            Log.i(TAG, "dropping 200 OK of stale gen=" + gen);
            return;
        }
        boolean wasRefresh = mState.inFlight() == RegistrationState.Op.REFRESH;
        boolean wasLiveness = wasRefresh && mState.isLivenessRefresh();
        mFallback.onPathProven();
        mSecurityRetries.success();
        long now = SystemClock.elapsedRealtime();
        int expires = mReportedExpiresSec > 0 ? mReportedExpiresSec : mRequestedExpiresSec;
        Log.i(TAG, "*** IMS REGISTERED (native) *** gen=" + gen + " expiresS=" + expires);
        if (!OutgoingGate.isGrantedExpiresAcceptable(expires, mRequestedExpiresSec)) {
            Log.w(TAG, "granted Expires " + expires + " s is below "
                    + Math.min(OutgoingGate.MIN_GRANTED_EXPIRES_SEC, mRequestedExpiresSec)
                    + " s — treating the registration as failed");
            abandonRefresh(200);
            releaseWakeLock("Expires too short");
            failTerminally(0, "Expires too short");
            armNextCheck();
            publishState();
            return;
        }
        boolean switchFailed = false;
        if (wasRefresh) {
            int retired = mAkaProvider != null ? mAkaProvider.switchToRefresh(now) : -1;
            if (retired >= 0) {
                mDiag.mLastRefreshSaOutcome = RefreshSaOutcome.SWITCHED;
                mDiag.mRefreshSaSwitched++;
                Log.i(TAG, "SECURITY_SWITCH outcome=SWITCHED");
                recordRefreshSaRetired(retired);
                scheduleRefreshSaRetire();
            } else {
                switchFailed = true;
                mDiag.mLastRefreshSaOutcome = RefreshSaOutcome.INSTALL_FAILED;
                Log.w(TAG, "SECURITY_SWITCH outcome=INSTALL_FAILED");
            }
        } else {
            abandonRefresh(200);
        }
        mAssociatedUri = (associatedUri != null && !associatedUri.isEmpty())
                ? associatedUri : null;
        mState.onRegistered(now, expires, refreshOverrideSec(), isIwlanIface(mLastBoundIface));
        if (wasLiveness) Log.i(TAG, "liveness REGISTER 200: path proven, lease renewed");
        if (switchFailed) mState.scheduleRetry(now, 0, "refresh SA switch failed");
        releaseKeepaliveWakeLock();
        mKeepalive.registered(gen, isIwlanIface(mLastBoundIface), now);
        mDeferredIwlanLossGen = -1;
        logIwlanPath(RegistrationState.PathEvent.REGISTER_OK);
        releaseWakeLock("200 OK");
        mDiag.onRegistered(expires);
        mFrameworkRegistered = true;
        mRegImpl.onRegistered(currentRegistrationTech());
        HamelinPortsMmTelFeature feature = mMmTelFeature;
        if (feature != null) feature.onRegistered();
        try {
            mModemBridge.sendRegistration(mSlotId, /*registered=*/ true,
                    currentModemBridgeRat(), /*volte=*/ true, /*smsIp=*/ true,
                    /*video=*/ false, mAssociatedUri);
            /* Without the preference the modem may keep a CS-preferred voice
             * domain and route MT via CSFB even with IMS up. */
            mModemBridge.sendPreference(mSlotId, /*volte=*/ true, /*video=*/ false,
                    /*smsOverIms=*/ true);
        } catch (android.os.RemoteException e) {
            Log.w(TAG, "modem-bridge sendRegistration/Preference failed" + ": " + LogPrivacy.mask(String.valueOf(e)));
        }
        armNextCheck();
        publishState();
    }

    private void handleDeregistered(int gen, int statusCode, String reason, int retryAfterSec,
            boolean fromWire) {
        if (!mState.isCurrent(gen)) {
            Log.i(TAG, "dropping REGISTER failure " + statusCode + " of stale gen=" + gen);
            return;
        }
        abandonRefresh(statusCode);
        boolean wasRefresh = mState.inFlight() == RegistrationState.Op.REFRESH;
        long now = SystemClock.elapsedRealtime();
        if (IwlanFallbackTracker.isLocalTransportFailure(statusCode, fromWire)
                && mState.isDuplicateLocalFailure(gen, isIwlanIface(mLastBoundIface))) {
            logIwlanPath(RegistrationState.PathEvent.DUPLICATE_FAILURE);
            return;
        }
        Log.w(TAG, "REGISTER failed/removed: " + statusCode + " " + LogPrivacy.mask(reason)
                + " retryAfter=" + retryAfterSec + " fromWire=" + fromWire + " gen=" + gen);
        if (IwlanFallbackTracker.isLocalTransportFailure(statusCode, fromWire)) {
            markIwlanPathDead(RegistrationState.PathEvent.LOCAL_TRANSPORT_FAILURE, statusCode);
            onTransportFailure("local REGISTER " + statusCode);
        } else if (fromWire) {
            mFallback.onPathProven();
            if (mState.onPathResponse(gen, now)) logIwlanPath(RegistrationState.PathEvent.NETWORK_RESPONSE);
        }
        if (fromWire && statusCode != 401 && mState.onLivenessResponse(gen, now, retryAfterSec)) {
            releaseWakeLock("liveness response");
            armNextCheck();
            publishState();
            return;
        }
        mDiag.onDeregistered(statusCode, reason);
        if(!wasRefresh && statusCode==401 && "SECURITY_SERVER_INVALID".equals(reason) && !isCallActive()) {
            long delay=mSecurityRetries.next(now,retryAfterSec);
            if(delay>=0) {
                mHandler.removeCallbacksAndMessages(mDelayedRegWork);
                mState.invalidate();
                publishSnapshot(now);
                stopStackAndReleaseSa();
                reportDeregistered(ImsReasonInfo.CODE_LOCAL_SERVICE_UNAVAILABLE,401,false);
                mState.scheduleSecurityRetry(SystemClock.elapsedRealtime(),delay);
                releaseWakeLock("security retry");
                Log.w(TAG,"SECURITY_RETRY outcome=SCHEDULED attempt_count="+mSecurityRetries.attempts());
                armNextCheck();publishState();return;
            }
            Log.w(TAG,"SECURITY_RETRY outcome=EXHAUSTED attempt_count="+mSecurityRetries.attempts());
        }
        releaseWakeLock("final response " + statusCode);

        /* A failed renewal of a live binding is followed by a new initial
         * registration (TS 24.229 §5.1.1.4), after any Retry-After (RFC 3261
         * §21.5.4). The binding stays valid meanwhile, so the framework keeps
         * REGISTERED, and the retry waits for an active call to end. */
        boolean is5xx = statusCode >= 500 && statusCode <= 599;
        if (mState.isRegistered() && (is5xx || wasRefresh)) {
            String what = is5xx ? "5xx retry" : "refresh retry";
            if (mState.scheduleRetry(now, retryAfterSec, what)) {
                Log.i(TAG, (is5xx ? "5xx on active registration" : "refresh failed")
                        + " — retry " + mState.retryCount() + "/" + RefreshPolicy.REG_MAX_RETRIES
                        + " in " + (mState.retryAtMs() - now) / 1000 + " s");
                armNextCheck();
                publishState();
                return;
            }
            Log.w(TAG, "retry budget spent or Retry-After=" + retryAfterSec
                    + " s beyond cap — treating as terminal");
        }

        /* P-CSCF failover on timeout: the PDN carries up to three P-CSCFs
         * (TS 23.228 §5.1.1). Other codes would repeat on any of them. */
        List<InetAddress> pcscfs = mPcscfs;
        if (statusCode == 408 && pcscfs != null && mPcscfAttempt + 1 < pcscfs.size()
                && (!isIwlanIface(mLastBoundIface) || !isCallActive())) {
            final int next = mPcscfAttempt + 1;
            /* A pending IWLAN fallback report holds the failover until it
             * resolves; the swap to cellular drops it with the generation.
             * The failover wakelock outlasts the hold. */
            long delayMs = mFallback.isPending(now)
                    ? Math.max(STACK_DRAIN_MS, mFallback.pendingUntilMs() - now) : STACK_DRAIN_MS;
            Log.i(TAG, "P-CSCF failover after 408: trying " + (next + 1) + "/" + pcscfs.size()
                    + " in " + delayMs / 1000 + " s");
            /* Part of the same fresh cycle: MO requests keep waiting, and the
             * new generation drops late callbacks of the stack being replaced. */
            int failoverGen = mState.beginFresh(now);
            acquireWakeLock(RefreshPolicy.FRESH_WAKELOCK_MS, "P-CSCF failover");
            mHandler.postDelayed(() -> {
                if (!mState.isCurrent(failoverGen) || !mState.isRunning()) return;
                if (isIwlanIface(mLastBoundIface) && isCallActive()) {
                    failTerminally(statusCode, "P-CSCF failover held by active call");
                    armNextCheck();
                    publishState();
                    return;
                }
                mPcscfAttempt = next;
                startFreshRegistration("pcscf-failover");
                armNextCheck();
                publishState();
            }, mDelayedRegWork, delayMs);
        } else {
            failTerminally(statusCode, "post-failure " + statusCode);
        }
        armNextCheck();
        publishState();
    }

    private int refreshOverrideSec() {
        /* Test hook: `setprop persist.lineage.ims.refresh.sec N` (N >= 30)
         * moves the refresh point earlier. */
        return android.os.SystemProperties.getInt("persist.lineage.ims.refresh.sec", 0);
    }

    /** Arms the single wakeup alarm at the next point the state machine needs to run. */
    private void armNextCheck() {
        long now = SystemClock.elapsedRealtime();
        RefreshPolicy.Window w = RefreshPolicy.nextCheck(mState, now);
        long keepaliveAt = isIwlanIface(mLastBoundIface) ? mKeepalive.nextCheckMs(mState, now) : -1;
        if (keepaliveAt >= 0 && (w == null || keepaliveAt < w.startMs)) {
            mAlarmManager.setWindow(AlarmManager.ELAPSED_REALTIME_WAKEUP,
                    keepaliveAt, 0, CHECK_ALARM_TAG, mCheckAlarm, mHandler);
            mDiag.mNextCheckElapsedMs = keepaliveAt;
            return;
        }
        if (w == null) {
            mAlarmManager.cancel(mCheckAlarm);
            mDiag.mNextCheckElapsedMs = -1;
            return;
        }
        /* UID 1000 alarms are exempt from Doze deferral and from the
         * minimum window, so the window is honoured as given. */
        long windowMs = w.lengthMs;
        if (keepaliveAt >= 0) {
            windowMs = Math.min(windowMs, Math.max(0, keepaliveAt - w.startMs));
        }
        mAlarmManager.setWindow(AlarmManager.ELAPSED_REALTIME_WAKEUP,
                w.startMs, windowMs, CHECK_ALARM_TAG, mCheckAlarm, mHandler);
        mDiag.mNextCheckElapsedMs = w.startMs;
    }

    private void acquireWakeLock(long boundMs, String why) {
        if (!mWakeLock.isHeld()) mWakeLockSinceMs = SystemClock.elapsedRealtime();
        mWakeLock.acquire(boundMs);
        Log.i(TAG, "wakelock acquired boundMs=" + boundMs + " for " + why);
    }

    private void releaseWakeLock(String why) {
        if (!mWakeLock.isHeld()) return;
        mWakeLock.release();
        Log.i(TAG, "wakelock released heldMs="
                + (SystemClock.elapsedRealtime() - mWakeLockSinceMs) + " after " + why);
    }

    /** Publishes the state for other threads and releases or expires held MO requests. */
    private void publishState() {
        long now = SystemClock.elapsedRealtime();
        RegistrationSnapshot snapshot = publishSnapshot(now);
        boolean pending = snapshot.isRenewalPending(now) || mPendingOutgoingChecks.get() > 0;
        List<Runnable> due = mDeferred.takeDue(now, pending);
        if (!due.isEmpty()) {
            Log.i(TAG, "releasing " + due.size() + " deferred MO requests (renewalPending="
                    + pending + ")");
            for (Runnable r : due) {
                try { r.run(); } catch (Throwable t) { Log.w(TAG, "deferred MO request threw", t); }
            }
        }
        armDeferralDeadline();
    }

    /**
     * Publishes the MO view of the state only. Called on its own right after
     * a state change that is about to stop the stack, so no MO request can
     * still see a usable binding while the stack goes down.
     */
    private RegistrationSnapshot publishSnapshot(long now) {
        RegistrationSnapshot snapshot = mState.snapshot(now);
        mSnapshot = snapshot;
        mStateSummary = mState.describe(now);
        mFallbackSummary = mFallback.describe(now);
        return snapshot;
    }

    /**
     * Wakeup alarm at the earliest MO deferral deadline, so an expired request
     * is failed on time even if the device suspends meanwhile. Only touched
     * when that deadline changes.
     */
    private void armDeferralDeadline() {
        long next = mDeferred.nextDeadlineMs();
        if (next == mDeferralAlarmAtMs) return;
        mDeferralAlarmAtMs = next;
        if (next < 0) {
            mAlarmManager.cancel(mDeferralAlarm);
        } else {
            mAlarmManager.setWindow(AlarmManager.ELAPSED_REALTIME_WAKEUP, next,
                    DEFERRAL_ALARM_WINDOW_MS, DEFERRAL_ALARM_TAG, mDeferralAlarm, mHandler);
        }
    }

    private boolean attemptRegistration(int gen, SipClient.Credentials creds) {
        Network net = mImsNetwork;
        List<InetAddress> pcscfs = mPcscfs;
        long networkHandle = net == null
                ? AttemptReadiness.NO_NETWORK_HANDLE : net.getNetworkHandle();
        AttemptReadiness.Blocker blocker = AttemptReadiness.blocker(networkHandle,
                pcscfs == null ? 0 : pcscfs.size(), creds != null);
        if (blocker != AttemptReadiness.Blocker.NONE) {
            Log.w(TAG, "registration attempt gen=" + gen + " not sent: " + blocker);
            return false;
        }

        int pcscfIdx = Math.min(mPcscfAttempt, pcscfs.size() - 1);
        InetAddress pcscf = pcscfs.get(pcscfIdx);
        Log.i(TAG, "Attempting registration via reSIProcate to " + LogPrivacy.mask(pcscf.getHostAddress())
                + " (#" + (pcscfIdx + 1) + "/" + pcscfs.size() + ")");
        /* UE IPsec offer (TS 33.203 §7.2.1); its SPIs are replaced by the
         * reserved ones below. A refresh offers new parameters relative to it. */
        SecurityClientOffer previousOffer = mSecurityOffer;
        SecurityClientOffer ueSec = SecurityClientOffer.fresh(new java.security.SecureRandom(),previousOffer);

        /* The source address the IMS PDN gives a socket to the P-CSCF. */
        String localIp;
        InetAddress localAddr;
        try (Socket probe = new Socket()) {
            net.bindSocket(probe);
            probe.connect(new InetSocketAddress(pcscf, 5060), CONNECT_TIMEOUT_MS);
            localIp = stripScope(probe.getLocalAddress().getHostAddress());
            localAddr = probe.getLocalAddress();
        } catch (Exception e) {
            IwlanFallbackTracker.ProbeResult result = probeResultOf(e);
            Log.e(TAG, "couldn't determine local IP via P-CSCF probe (" + result + ")");
            if (result == IwlanFallbackTracker.ProbeResult.TIMED_OUT
                    || result == IwlanFallbackTracker.ProbeResult.UNREACHABLE
                    || result == IwlanFallbackTracker.ProbeResult.REFUSED) {
                mPcscfAttempt = (mPcscfAttempt + 1) % pcscfs.size();
                if (pcscfs.size() > 1) {
                    Log.i(TAG, "P-CSCF probe " + result + ": switch (#" + (pcscfIdx + 1)
                            + "/" + pcscfs.size() + ") -> (#" + (mPcscfAttempt + 1)
                            + "/" + pcscfs.size() + ") for next attempt");
                }
            }
            if (IwlanFallbackTracker.isTransportFailure(result)) {
                markIwlanPathDead(RegistrationState.PathEvent.LOCAL_TRANSPORT_FAILURE, 0);
                onTransportFailure("P-CSCF probe " + result);
            } else if (IwlanFallbackTracker.provesPath(result)) {
                mFallback.onPathProven();
            }
            return false;
        }
        mFallback.onPathProven();
        Log.i(TAG, "local IMS PDN address = " + LogPrivacy.mask(localIp));

        /* Inbound SPIs chosen by the kernel, so they cannot clash with another
         * SA on this host; the provider owns them from here, and every path
         * that drops it (stopStackAndReleaseSa) releases them. */
        IpsecHelper.IpsecResult reservation;
        try {
            reservation = IpsecHelper.reserveInbound(mContext, localAddr, previousOffer);
        } catch (Exception e) {
            Log.w(TAG, "SECURITY_OFFER outcome=RESERVATION_FAILED error="
                    + e.getClass().getSimpleName());
            return false;
        }
        try {
            ueSec = ueSec.withReservedSpis(reservation.inSpi.getSpi(), reservation.inSpiS.getSpi());
        } catch (RuntimeException e) {
            reservation.close();
            Log.w(TAG, "SECURITY_OFFER outcome=RESERVED_SPIS_REJECTED error="
                    + e.getClass().getSimpleName());
            return false;
        }
        mSecurityOffer = ueSec;
        mAkaProvider = new HamelinPortsAkaProviderImpl(
                mContext, mSlotId, ueSec, pcscf, localAddr, localIp, reservation);

        String securityClient = ueSec.headerValue();

        String impi = creds.imsi + "@" + creds.domain;
        String impu = "sip:" + impi;

        /* Order: stack -> transports -> AKA provider and listener -> REGISTER.
         * reSIProcate creates its sockets internally; its socket hook pins
         * each one to this network. */
        if (!mStack.start(networkHandle)) {
            Log.e(TAG, "HamelinPortsSipStack.start failed");
            return false;
        }
        if (!mStack.addSipTransports(localIp, ueSec.portC, ueSec.portS)) {
            Log.e(TAG, "addSipTransports failed");
            return false;
        }
        mStack.setAkaProvider(mAkaProvider);
        mReportedExpiresSec = 0;
        mStack.configureIwlanKeepalive(isIwlanIface(mLastBoundIface));
        mStack.setRegistrationListener(newRegistrationListener(gen));

        String pcscfHost = stripScope(pcscf.getHostAddress());
        /* Requested Expires; `setprop persist.lineage.ims.register.expires.sec N`
         * shortens it for tests. A 423 makes reSIProcate retry with Min-Expires. */
        int expiresSec = android.os.SystemProperties.getInt(
                "persist.lineage.ims.register.expires.sec", DEFAULT_REQUESTED_EXPIRES_SEC);
        if (expiresSec < MIN_REQUESTED_EXPIRES_SEC) expiresSec = MIN_REQUESTED_EXPIRES_SEC;
        mRequestedExpiresSec = expiresSec;
        Log.i(TAG, "REGISTER request Expires=" + expiresSec + " s");
        String userAgent = SipUserAgent.fromProperty(
                android.os.SystemProperties.get(SipUserAgent.PROPERTY));
        boolean queued = mStack.startRegister(
                impi, impu, creds.domain,
                expiresSec, creds.imeiUrn,
                pcscfHost, 5060, securityClient, userAgent);
        Log.i(TAG, "REGISTER 1 queued=" + queued + " gen=" + gen);
        return queued;
    }

    /** Diagnostic block for {@code dumpsys activity service org.hamelinports.ims/.HamelinPortsImsService}. */
    void dump(java.io.PrintWriter pw) {
        long nowWall = System.currentTimeMillis();
        long nowElapsed = SystemClock.elapsedRealtime();
        pw.println("  slot=" + mSlotId + " usable=" + isRegistered()
                + " renewalPending=" + isRetryInFlight());
        pw.println("  state: " + mStateSummary);
        pw.println("  pcscfs=" + mPcscfs);
        pw.println("  lastRegistered: " + fmtAgo(nowWall, mDiag.mRegisteredAtMs)
                + " count=" + mDiag.mRegisteredCount
                + " negotiatedExpires=" + mDiag.mLastNegotiatedExpires);
        pw.println("  lastDeregistered: " + fmtAgo(nowWall, mDiag.mDeregisteredAtMs)
                + " count=" + mDiag.mDeregisteredCount
                + " code=" + mDiag.mLastDeregCode
                + " reason=" + mDiag.mLastDeregReason);
        pw.println("  refreshes: sent=" + mDiag.mRefreshesSent
                + " notSent=" + mDiag.mRefreshesNotSent
                + " lastAt=" + fmtAgo(nowWall, mDiag.mLastRefreshAtMs)
                + " freshAttempts=" + mDiag.mFreshAttempts);
        long next = mDiag.mNextCheckElapsedMs;
        pw.println("  nextCheck: " + (next < 0 ? "none" : "in " + (next - nowElapsed) / 1000 + " s"));
        pw.println("  refreshSa: lastOutcome=" + mDiag.mLastRefreshSaOutcome
                + " switched=" + mDiag.mRefreshSaSwitched
                + " abandoned=" + mDiag.mRefreshSaAbandoned
                + " retired=" + mDiag.mRefreshSaRetired);
        IwlanFallbackPolicy fallback = IwlanFallbackPolicy.fromProperty(
                android.os.SystemProperties.get(IwlanFallbackPolicy.PROPERTY));
        pw.println("  iwlanFallback: enabled=" + fallback.enabled()
                + " holdS=" + fallback.seconds() + " " + mFallbackSummary);
    }

    /**
     * Classifies a failed P-CSCF probe. libcore throws SocketTimeoutException
     * for a timeout (also ETIMEDOUT), NoRouteToHostException for EHOSTUNREACH
     * and EADDRNOTAVAIL, and ConnectException carrying the ErrnoException
     * otherwise.
     */
    private static IwlanFallbackTracker.ProbeResult probeResultOf(Exception e) {
        if (e instanceof SocketTimeoutException) {
            return IwlanFallbackTracker.ProbeResult.TIMED_OUT;
        }
        if (e instanceof NoRouteToHostException) {
            return IwlanFallbackTracker.ProbeResult.UNREACHABLE;
        }
        for (Throwable t = e.getCause(); t != null; t = t.getCause()) {
            if (!(t instanceof ErrnoException)) continue;
            int errno = ((ErrnoException) t).errno;
            if (errno == OsConstants.ENETUNREACH || errno == OsConstants.EHOSTUNREACH) {
                return IwlanFallbackTracker.ProbeResult.UNREACHABLE;
            }
            if (errno == OsConstants.ECONNREFUSED) {
                return IwlanFallbackTracker.ProbeResult.REFUSED;
            }
            break;
        }
        return IwlanFallbackTracker.ProbeResult.OTHER;
    }

    private static String fmtAgo(long nowMs, long thenMs) {
        if (thenMs == 0) return "never";
        long deltaSec = (nowMs - thenMs) / 1000L;
        return thenMs + "ms (" + deltaSec + "s ago)";
    }

    private static String stripScope(String ip) {
        int i = ip.indexOf('%');
        return i > 0 ? ip.substring(0, i) : ip;
    }
}
