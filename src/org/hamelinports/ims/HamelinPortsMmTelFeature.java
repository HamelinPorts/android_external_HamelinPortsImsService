package org.hamelinports.ims;

import android.content.Context;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.telephony.PreciseCallState;
import android.telephony.TelephonyManager;
import android.telephony.ims.ImsCallProfile;
import android.telephony.ims.SrvccCall;
import android.telephony.ims.feature.CapabilityChangeRequest;
import android.telephony.ims.feature.MmTelFeature;
import android.telephony.ims.stub.ImsCallSessionImplBase;
import android.telephony.ims.stub.ImsSmsImplBase;
import android.util.Log;

import org.hamelinports.ims.reg.Deregistration;
import org.hamelinports.ims.reg.OutgoingGate;
import org.hamelinports.ims.call.CallCoordinator;
import org.hamelinports.ims.sip.IncomingCallListener;

import java.util.ArrayList;
import java.util.List;
import java.util.function.Consumer;

public class HamelinPortsMmTelFeature extends MmTelFeature implements IncomingCallListener {
    private static final String TAG = HamelinPortsImsService.TAG;

    private final Context mContext;
    private final int mSlotId;
    private final ImsRegistrationController mRegController;
    private final HamelinPortsSmsImpl mSmsImpl;
    private final SrvccMonitor mSrvcc;

    HamelinPortsMmTelFeature(Context context, int slotId,
                        ImsRegistrationController regController) {
        mContext = context;
        mSlotId = slotId;
        mRegController = regController;
        mCalls = new CallCoordinator(context.getMainExecutor());
        mSmsImpl = new HamelinPortsSmsImpl(regController);
        /* SrvccMonitor is observer-only now (Phase I.3): the framework
         * drives the authoritative SRVCC handling through the four
         * notifySrvcc* overrides on MmTelFeature, not through the
         * TelephonyCallback.SrvccStateListener path. The monitor stays
         * so we log the observer-side transitions too — useful for
         * correlating "when did the framework's state cache update"
         * against "when did the framework call our notifySrvcc*"
         * during a field post-mortem. */
        mSrvcc = new SrvccMonitor(context, slotId);
        /* MT INVITE listener is bound lazily in onRegistered() — the
         * native setter is process-global and last-writer-wins, so
         * binding here would make the later-created slot steal MT
         * from the slot that actually holds the SIM + registration.
         * Observed 2026-04-23: both slot 0 and slot 1 MmTelFeature
         * ran setIncomingCallListener in their ctor; slot 0 (no SIM,
         * subId -1) won and ImsPhoneCallTracker[0]'s takeCall() fell
         * back to "ImsCallSession is not alive" — phone never rang. */
        setFeatureState(STATE_READY);
        Log.i(TAG, "MmTelFeature created, STATE_READY set, SMS wired (MT bound lazily on register)");
    }

    @Override
    public void onFeatureReady() {
        Log.i(TAG, "onFeatureReady slotId=" + mSlotId);
        /* Registers only if the slot has an active subscription. */
        mRegController.setImsEnabled(true, "FEATURE_READY");
        /* Delay SRVCC subscription: the SubscriptionManager slot→sub
         * mapping isn't guaranteed until after SIM provisioning, which
         * may land slightly after onFeatureReady. If the subscription
         * isn't ready yet, SrvccMonitor logs and bails; revisit with
         * a retry on SubscriptionManager.OnSubscriptionsChangedListener
         * if we see missed registrations in practice. */
        mSrvcc.start();
    }

    @Override
    public void onFeatureRemoved() {
        Log.i(TAG, "onFeatureRemoved slotId=" + mSlotId);
        mMainHandler.post(() -> {
            cancelPendingFreeze();
            for (CallCoordinator.Session endpoint : mCalls.snapshot()) {
                ((ImsCallSessionImplBase) endpoint).close();
                mCalls.remove(endpoint);
            }
            mSrvcc.stop();
            mRegController.setImsEnabled(false, "FEATURE_REMOVED");
        });
    }

    @Override
    public void changeEnabledCapabilities(CapabilityChangeRequest request,
                                          CapabilityCallbackProxy c) {
        Log.i(TAG, "changeEnabledCapabilities: " + request);
        for (CapabilityChangeRequest.CapabilityPair pair : request.getCapabilitiesToEnable()) {
            Log.i(TAG, "enabling capability " + pair.getCapability()
                    + " on radioTech " + pair.getRadioTech());
        }
        /* No error signalled — framework treats any non-errored
         * request as effective. There's no success callback in
         * the @SystemApi CapabilityCallbackProxy, only error. */
    }

    @Override
    public boolean queryCapabilityConfiguration(int capability, int radioTech) {
        return capability == MmTelCapabilities.CAPABILITY_TYPE_VOICE
                || capability == MmTelCapabilities.CAPABILITY_TYPE_SMS
                || capability == MmTelCapabilities.CAPABILITY_TYPE_VIDEO;
    }

    @Override
    public ImsSmsImplBase getSmsImplementation() {
        return mSmsImpl;
    }

    @Override
    public ImsCallProfile createCallProfile(int callSessionType, int callType) {
        Log.i(TAG, "createCallProfile type=" + callSessionType + " callType=" + callType);
        return new ImsCallProfile(callSessionType, callType);
    }

    private final CallCoordinator mCalls;

    private HamelinPortsIncomingCallSession findIncoming(String callId) {
        for (CallCoordinator.Session session : mCalls.snapshot()) {
            if (session instanceof HamelinPortsIncomingCallSession) {
                HamelinPortsIncomingCallSession incoming = (HamelinPortsIncomingCallSession) session;
                if (callId.equals(incoming.getNativeCallId())) return incoming;
            }
        }
        return null;
    }

    @Override
    public void onIncomingInvite(String callId, String fromUri,
                                 String remoteIp, int remotePort, int rtcpPort,
                                 int payloadType, int clockRate,
                                 String codecName, String fmtp, byte[] originalOffer) {
        Log.i(TAG, "MT offer received");
        /* IMS is stopping: the call would die with the stack. A final
         * error lets the network reach the user over CS instead. The
         * reject is posted to the DUM thread, after this upcall. */
        if (mRegController.isRefusingIncomingCalls()) {
            int status = Deregistration.INCOMING_CALL_REJECT_STATUS;
            Log.w(TAG, "MT reject: IMS stopping — " + status);
            mRegController.stack().rejectIncomingCall(callId, status);
            return;
        }
        if (mCalls.snapshot().size() >= 2) {
            Log.w(TAG, "MT reject: session capacity reached");
            mRegController.stack().rejectIncomingCall(callId, 486);
            return;
        }
        HamelinPortsIncomingCallSession.RemoteAudio remote =
                new HamelinPortsIncomingCallSession.RemoteAudio(
                        remoteIp, remotePort, rtcpPort,
                        payloadType, clockRate, codecName, fmtp);
        /* Profile: voice-only audio service. The framework passes
         * this to the in-call UI; video MT is a Phase C follow-up.
         *
         * Extras required by ImsPhoneConnection at ring time:
         *  - EXTRA_OI: tel user-part → Connection.mAddress (else null,
         *    some dialers / CallScreening filters drop anonymous MT
         *    before the UI).
         *  - EXTRA_OIR: number presentation; NOT_RESTRICTED is the
         *    default carrier semantic for a non-anonymous caller.
         *  - EXTRA_CALL_RAT_TYPE: tells metrics + video stack the
         *    inbound RAT; LTE for IMS-over-EUTRAN. */
        ImsCallProfile profile = new ImsCallProfile(
                ImsCallProfile.SERVICE_TYPE_NORMAL,
                ImsCallProfile.CALL_TYPE_VOICE);
        /* Stamp the offered codec onto the profile so the dialer's
         * "HD" / "HD+" call badge renders correctly when the framework
         * fires callSessionInitiated after the user accepts. */
        android.telephony.ims.ImsStreamMediaProfile media = profile.getMediaProfile();
        if (media != null) {
            media.mAudioQuality = HamelinPortsCallSession.audioQualityFor(codecName, clockRate);
        }
        String telUser = extractTelUser(fromUri);
        if (telUser != null) {
            profile.setCallExtra(ImsCallProfile.EXTRA_OI, telUser);
        }
        profile.setCallExtraInt(ImsCallProfile.EXTRA_OIR,
                ImsCallProfile.OIR_PRESENTATION_NOT_RESTRICTED);
        profile.setCallExtraInt(ImsCallProfile.EXTRA_CALL_RAT_TYPE,
                TelephonyManager.NETWORK_TYPE_LTE);
        HamelinPortsIncomingCallSession s = new HamelinPortsIncomingCallSession(
                mRegController, profile, callId, fromUri, remote,
                this::onIncomingSessionGone, originalOffer);
        if (!mCalls.add(s)) {
            mRegController.stack().rejectIncomingCall(callId, 486);
            return;
        }
        s.attachCoordinator(mCalls);
        s.setLocalHoldAllowed(CarrierConfigInjector.isHoldAllowed(mContext, mSlotId));
        /* notifyIncomingCall is the AOSP hook that tells the
         * framework "there's a call — present it to the user". The
         * dialer starts ringing; when user taps answer, framework
         * calls s.accept(...). */
        try {
            notifyIncomingCall(s, s.getCallId(), new Bundle());
            Log.i(TAG, "MT notifyIncomingCall fired");
        } catch (Throwable t) {
            Log.e(TAG, "notifyIncomingCall failed", t);
            mCalls.remove(s);
            mRegController.stack().rejectIncomingCall(callId, 500);
        }
    }

    /** Extract tel user-part from a SIP From URI like
     *  {@code sip:+493012...@10.233.181.41;user=phone}. Returns the
     *  raw E.164 string (e.g. {@code +493012...}) or null if unparseable. */
    private static String extractTelUser(String fromUri) {
        if (fromUri == null) return null;
        int colon = fromUri.indexOf(':');
        if (colon < 0) return fromUri;
        int at = fromUri.indexOf('@', colon + 1);
        String user = at > 0 ? fromUri.substring(colon + 1, at)
                              : fromUri.substring(colon + 1);
        int semi = user.indexOf(';');
        if (semi >= 0) user = user.substring(0, semi);
        return user.isEmpty() ? null : user;
    }

    void onIncomingSessionGone(HamelinPortsIncomingCallSession s) {
        mCalls.remove(s);
        mRegController.onCallEnded();
    }

    /** Fired by the native stack when a server-side dialog terminates
     *  before our {@link ImsCallSessionImplBase#accept} runs — remote
     *  CANCEL, BYE, network dialog-timeout. Framework doesn't learn
     *  about the termination via any existing path (the MO call-session
     *  listener isn't installed yet on MT), so the dialer keeps
     *  ringing until we route the terminate ourselves. */
    /** Fired by the native stack when the incoming SDP offer included
     *  an accepted m=video block. Delivered AFTER
     *  {@link #onIncomingInvite}; the session is already created and
     *  retained in the call coordinator. We annotate it with the
     *  remote video params so a later {@link ImsCallSessionImplBase#accept}
     *  can build a matching SDP answer and open a video imsmedia
     *  session alongside audio. */
    @Override
    public void onIncomingInviteVideo(String callId, String remoteIp,
                                      int remotePort, int rtcpPort,
                                      int payloadType, int clockRate,
                                      String codecName, String fmtp) {
        HamelinPortsIncomingCallSession s = findIncoming(callId);
        if (s == null) {
            Log.w(TAG, "MT video annex for stale session");
            return;
        }
        s.setRemoteVideo(new HamelinPortsIncomingCallSession.RemoteAudio(
                remoteIp, remotePort, rtcpPort,
                payloadType, clockRate, codecName, fmtp));
    }

    @Override
    public void onIncomingCancelled(String callId, int reason) {
        HamelinPortsIncomingCallSession s = findIncoming(callId);
        if (s == null) {
            Log.w(TAG, "MT cancel for stale session");
            return;
        }
        s.handleRemoteCancel(reason);
    }

    @Override
    public ImsCallSessionImplBase createCallSession(ImsCallProfile profile) {
        Log.i(TAG, "createCallSession");
        HamelinPortsCallSession s = new HamelinPortsCallSession(mRegController, profile,
                this::onCallSessionGone);
        if (!mCalls.add(s)) {
            s.rejectForCapacity();
            return s;
        }
        s.attachCoordinator(mCalls);
        s.setLocalHoldAllowed(CarrierConfigInjector.isHoldAllowed(mContext, mSlotId));
        return s;
    }

    /** Invoked by {@link HamelinPortsCallSession} on terminal events
     *  ({@code onTerminated} / {@code onFailure}) so we drop the
     *  reference promptly instead of waiting for the next
     *  {@link #createCallSession} to do garbage-collection. */
    void onCallSessionGone(HamelinPortsCallSession s) {
        mCalls.remove(s);
        mRegController.onCallEnded();
    }

    /** Called by {@link ImsRegistrationController} when the IMS
     *  dedicated bearer disappears mid-call — typically on LTE→2G
     *  handover where the EDGE domain doesn't carry QCI=5. Without
     *  this, the dialer stays in "ACTIVE" state while our
     *  reSIProcate sockets quietly abort: user hears silence for
     *  minutes, has to manually hang up, and the hangup then crashes
     *  because mActive references a destroyed dialog. Fire a
     *  {@code callSessionTerminated} with a reason Telecom can
     *  render ("Lost service") so the call UI closes cleanly and
     *  the standard disconnect tone plays. */
    void onImsPdnLost() {
        mCalls.freeze(true);
        for (CallCoordinator.Session session : mCalls.snapshot()) {
            if (session instanceof HamelinPortsCallSession) {
                ((HamelinPortsCallSession) session).handleImsPdnLost();
            } else {
                ((HamelinPortsIncomingCallSession) session).handleImsPdnLost();
            }
        }
        mCalls.freeze(false);
    }

    /** True iff a call needs the current SIP stack: an MT session, an MO
     *  session that has sent its INVITE, or an emergency MO session from its
     *  creation. ImsRegistrationController keeps the stack for such a call
     *  (iface swap, policy-driven fresh registration). A normal MO session
     *  still waiting to send is excluded: it waits for that registration. */
    boolean hasCallOnStack() {
        for (CallCoordinator.Session session : mCalls.snapshot()) {
            if (session instanceof HamelinPortsIncomingCallSession) return true;
            HamelinPortsCallSession mo = (HamelinPortsCallSession) session;
            if (OutgoingGate.callHoldsStack(true, mo.hasSentInvite(), mo.isEmergency(), false)) {
                return true;
            }
        }
        return false;
    }

    /** Called by ImsRegistrationController after successful 200 OK. */
    void onRegistered() {
        MmTelCapabilities caps = new MmTelCapabilities();
        caps.addCapabilities(MmTelCapabilities.CAPABILITY_TYPE_VOICE);
        caps.addCapabilities(MmTelCapabilities.CAPABILITY_TYPE_SMS);
        /* Advertise video so the dialer's "Video call" action is
         * enabled. The full Phase C path (C.1–C.5) handles the
         * resulting CALL_TYPE_VT profile end-to-end. */
        caps.addCapabilities(MmTelCapabilities.CAPABILITY_TYPE_VIDEO);
        notifyCapabilitiesStatusChanged(caps);
        /* Bind MT listener now that we know this is the active
         * registered slot. The process-global listener setter is
         * last-writer-wins; whichever slot registers last owns MT
         * routing — which is correct because the active-SIM slot is
         * the only one that will ever register. */
        mRegController.stack().setIncomingCallListener(this);
        Log.i(TAG, "notified capabilities: VOICE + SMS; MT listener bound slot=" + mSlotId);
    }

    /** Called on deregistration. */
    void onDeregistered() {
        notifyCapabilitiesStatusChanged(new MmTelCapabilities());
        /* Only drop the listener if we are currently the bound one —
         * otherwise a race during slot handover could clear another
         * slot's active binding. */
        mRegController.stack().clearIncomingCallListenerIfSelf(this);
        Log.i(TAG, "notified capabilities: none; MT listener released slot=" + mSlotId);
    }

    /* ----- SRVCC Phase I.3 handlers -----
     *
     * Behaviour derived from 3GPP TS 23.216 / TS 24.237.
     *
     * STARTED:
     *   media: keep RTP/RTCP flowing — do NOT pause here, so FAILED
     *          can resume seamlessly.
     *   sip:   freeze dialog — no BYE / UPDATE / re-INVITE. Set
     *          CallSession.mSrvccStarted=true so any terminate()
     *          while HO is in-flight is suppressed.
     *   up:    no Telecom callback — call is still active on IMS.
     *          A 15 s watchdog recovers a missing framework result by
     *          thawing local IMS state; the exported call list is unchanged.
     *
     * COMPLETED:
     *   media: tear down RTP/RTCP + ImsMedia session.
     *   sip:   silently dispose the reSIProcate InviteSession — NO
     *          BYE on the wire (SCC-AS has released the IMS leg; a
     *          UE-originated BYE would race session transfer and can
     *          drop the freshly-handed-over CS call). Framework
     *          re-parents the Connection to GsmCdmaCallTracker.
     *   up:    fire callSessionTerminated(CODE_LOCAL_HO_NOT_FEASIBLE)
     *          via srvccSilentTerminate() so our state machine
     *          reaches a sink.
     *
     * FAILED / CANCELED:
     *   media: no-op (media was never paused in STARTED).
     *   sip:   clear CallSession.mSrvccStarted. TS 24.237 §12.2.4.2
     *          prescribes a SIP UPDATE with Reason: cause=487 +
     *          specific reason text to re-synchronise the IMS-AS;
     *          not implemented yet — needs a new JNI bridge to
     *          reSIProcate's InviteSession::targetRefresh(). Tracked
     *          as a TODO; the IMS session still recovers via the
     *          reg-refresh + natural re-dial if this UPDATE is
     *          absent.
     *   up:    no callback — call still active on IMS.
     * ---- */

    private static final String SRVCC_TAG = "SRVCC";
    private static final long SRVCC_STARTED_WATCHDOG_MS = 15_000L;

    private final Handler mMainHandler = new Handler(Looper.getMainLooper());
    private FreezeRequest mPendingFreeze;

    private final class FreezeRequest {
        final Consumer<List<SrvccCall>> consumer;
        final java.util.concurrent.atomic.AtomicBoolean delivered = new java.util.concurrent.atomic.AtomicBoolean();
        int remaining;
        final Runnable deadline = () -> {
            if (mPendingFreeze != this) return;
            complete(srvccSnapshot());
        };
        FreezeRequest(Consumer<List<SrvccCall>> consumer, int remaining) {
            this.consumer = consumer;
            this.remaining = remaining;
        }
        void complete(List<SrvccCall> calls) {
            if (!delivered.compareAndSet(false, true)) return;
            mMainHandler.removeCallbacks(deadline);
            if (mPendingFreeze == this) mPendingFreeze = null;
            try { consumer.accept(calls); }
            catch (RuntimeException e) { Log.w(SRVCC_TAG, "SRVCC consumer failed"); }
        }
    }

    private void cancelPendingFreeze() {
        if (mPendingFreeze != null) mPendingFreeze.complete(srvccSnapshot());
    }
    private volatile long mSrvccStartedNs = 0;
    private final Runnable mSrvccWatchdog = () -> {
        Log.w(SRVCC_TAG, "SRVCC_STARTED_TIMEOUT " + srvccDiagLine("TIMEOUT"));
        // Recover local IMS state without changing the exported modem call list.
        thawSrvccLocally();
    };

    private void thawSrvccLocally() {
        mCalls.freeze(false);
        mSrvccStartedNs = 0;
    }

    /** Build a single key=value log line with the diagnostic fields
     *  an SRVCC post-mortem needs. Tagged at the caller's level; this
     *  only builds the suffix. */
    private String srvccDiagLine(String event) {
        StringBuilder sb = new StringBuilder(256);
        sb.append("event=").append(event);
        sb.append(" ts_ns=").append(System.nanoTime());
        sb.append(" slot=").append(mSlotId);
        long startedNs = mSrvccStartedNs;
        long deltaMs = (startedNs > 0)
                ? (System.nanoTime() - startedNs) / 1_000_000L : -1;
        sb.append(" ms_since_started=").append(deltaMs);
        sb.append(" calls=").append(mCalls.snapshot().size());
        return sb.toString();
    }

    /** Export after DUM's freeze fence and preceding state callbacks reach the main executor. */
    @Override
    public void notifySrvccStarted(Consumer<List<SrvccCall>> consumer) {
        mMainHandler.post(() -> beginSrvccFreeze(consumer));
    }

    private void beginSrvccFreeze(Consumer<List<SrvccCall>> consumer) {
        cancelPendingFreeze();
        mSrvccStartedNs = System.nanoTime();
        mCalls.freeze(true);
        List<CallCoordinator.Session> sessions = mCalls.snapshot();
        FreezeRequest request = new FreezeRequest(consumer, sessions.size());
        mPendingFreeze = request;
        mMainHandler.postDelayed(request.deadline, 1000);
        mMainHandler.removeCallbacks(mSrvccWatchdog);
        mMainHandler.postDelayed(mSrvccWatchdog, SRVCC_STARTED_WATCHDOG_MS);
        if (sessions.isEmpty()) {
            request.complete(new ArrayList<>());
            return;
        }
        for (CallCoordinator.Session session : sessions) {
            java.util.concurrent.atomic.AtomicBoolean acknowledged = new java.util.concurrent.atomic.AtomicBoolean();
            session.awaitSrvccFreeze(() -> mMainHandler.post(() -> {
                if (mPendingFreeze != request || !acknowledged.compareAndSet(false, true)) return;
                if (--request.remaining == 0) request.complete(srvccSnapshot());
            }));
        }
    }

    private List<SrvccCall> srvccSnapshot() {
        List<SrvccCall> list = new ArrayList<>(2);
        for (CallCoordinator.Session endpoint : mCalls.snapshot()) {
            ImsCallSessionImplBase session = (ImsCallSessionImplBase) endpoint;
            String callId = session instanceof HamelinPortsCallSession
                    ? ((HamelinPortsCallSession) session).getSrvccCallId() : session.getCallId();
            int preciseState;
            if (endpoint.isHeld()) {
                preciseState = PreciseCallState.PRECISE_CALL_STATE_HOLDING;
            } else if (endpoint.isEstablished()) {
                preciseState = PreciseCallState.PRECISE_CALL_STATE_ACTIVE;
            } else if (session instanceof HamelinPortsIncomingCallSession) {
                preciseState = PreciseCallState.PRECISE_CALL_STATE_INCOMING;
            } else {
                preciseState = PreciseCallState.PRECISE_CALL_STATE_DIALING;
            }
            try {
                list.add(new SrvccCall(callId, preciseState, session.getCallProfile()));
            } catch (Throwable t) {
                Log.w(SRVCC_TAG, "SrvccCall build failed", t);
            }
        }

        Log.i(SRVCC_TAG, "SRVCC_HO_STARTED "
                + "srvcc_list_size=" + list.size() + " "
                + srvccDiagLine("STARTED"));

        return list;
    }

    @Override
    public void notifySrvccCompleted() {
        mMainHandler.post(this::srvccCompleted);
    }

    private void srvccCompleted() {
        cancelPendingFreeze();
        mMainHandler.removeCallbacks(mSrvccWatchdog);
        Log.i(SRVCC_TAG, "SRVCC_HO_SUCCESS " + srvccDiagLine("COMPLETED"));
        mCalls.handoverCompleted();
        mCalls.freeze(false);
        mSrvccStartedNs = 0;
    }

    @Override
    public void notifySrvccFailed() {
        mMainHandler.post(this::srvccFailed);
    }

    private void srvccFailed() {
        cancelPendingFreeze();
        mMainHandler.removeCallbacks(mSrvccWatchdog);
        Log.w(SRVCC_TAG, "SRVCC_HO_FAILED " + srvccDiagLine("FAILED"));
        mCalls.freeze(false);
        /* TODO Phase I.3.x: emit SIP UPDATE with
         *   Reason: SIP;cause=487;text="failure to transition to CS domain"
         * per TS 24.237 §12.2.4.2 to re-synchronise the IMS-AS. Needs
         * a new JNI entry into reSIProcate InviteSession::targetRefresh
         * / update. */
        mSrvccStartedNs = 0;
    }

    @Override
    public void notifySrvccCanceled() {
        mMainHandler.post(this::srvccCanceled);
    }

    private void srvccCanceled() {
        cancelPendingFreeze();
        mMainHandler.removeCallbacks(mSrvccWatchdog);
        Log.i(SRVCC_TAG, "SRVCC_HO_CANCELED " + srvccDiagLine("CANCELED"));
        mCalls.freeze(false);
        /* TODO Phase I.3.x: same as FAILED but with reason text
         * "handover cancelled". Deferred alongside the FAILED case. */
        mSrvccStartedNs = 0;
    }
}
