package org.hamelinports.ims;

import android.content.Context;
import android.os.Handler;
import android.os.Looper;
import android.telephony.AccessNetworkConstants.AccessNetworkType;
import android.telephony.CallQuality;
import android.telephony.imsmedia.AmrParams;
import android.telephony.imsmedia.AudioConfig;
import android.telephony.imsmedia.AudioSessionCallback;
import android.telephony.imsmedia.ImsAudioSession;
import android.telephony.imsmedia.ImsMediaManager;
import android.telephony.imsmedia.ImsMediaSession;
import android.telephony.imsmedia.MediaQualityStatus;
import android.telephony.imsmedia.MediaQualityThreshold;
import android.telephony.imsmedia.RtcpConfig;
import android.telephony.imsmedia.RtpConfig;
import android.util.Log;

import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.List;
import java.util.concurrent.Executor;

/**
 * Voice media session driven by AOSP's
 * {@link android.telephony.imsmedia} framework service. Binds to
 * {@code com.android.telephony.imsmedia}, opens an {@code ImsAudioSession}
 * against the negotiated RTP/RTCP endpoints, and hands the UDP sockets
 * over via {@link ImsMediaManager#openSession}. libimsmedia then runs
 * the AMR-WB codec + RTP/RTCP state machine in native, and drives the
 * voice-call audio HAL path.
 *
 * <p>The only media engine — {@code HamelinPortsMediaEngine} (hand-rolled
 * RTP/MediaCodec) was retired 2026-04-23 after imsmedia reached
 * feature parity for AMR-WB (both octet-aligned and bandwidth-efficient
 * packetisations).
 */
public final class HamelinPortsImsMediaSession {
    private static final String TAG = HamelinPortsImsService.TAG;

    private final Context mContext;
    private final DatagramSocket mRtpSocket;
    private final DatagramSocket mRtcpSocket;
    private String mRemoteIp;
    private int mRemoteRtpPort;
    private int mRemoteRtcpPort;
    private int mPayloadType;
    private int mClockRate;
    private String mCodecName;
    private String mFmtp;

    private final Executor mExecutor;
    private ImsMediaManager mManager;
    private volatile boolean mConnected;
    private ImsAudioSession mSession;
    /** True once start() has been called; clear on stop(). Gates
     *  the deferred openSession() that runs on onConnected. */
    private volatile boolean mStartRequested;
    private int mDesiredDirection = RtpConfig.MEDIA_DIRECTION_SEND_RECEIVE;
    private AudioConfig mConfig;
    private java.util.function.Consumer<Boolean> mDirectionResult;
    private boolean mInitialDirectionPending;
    private final Handler mHandler = new Handler(Looper.getMainLooper());
    private Runnable mDirectionDeadline;
    private boolean mModifyInFlight;
    private boolean mDirectionUncertain;
    private AudioConfig mSentConfig;
    private boolean mReplyDifferencesLogged;
    private boolean mUsageExpired;
    private ImsMediaManager mClosingManager;
    private Runnable mRetirementDeadline;
    private boolean mRetirementFailed;
    private int mDtmfPayload;
    private int mDtmfClockRate;
    private int mDtmfEventMask;

    public synchronized void setDtmfEventMask(int mask) { mDtmfEventMask = mask & 0xfff; }

    /** Submit one finite event to the existing RTP graph; never save it for a later graph. */
    public synchronized boolean sendDtmf(char digit) {
        int event = DtmfSend.event(digit);
        if (event < 0 || (mDtmfEventMask & (1 << event)) == 0 || mDtmfPayload == 0
                || !mStartRequested || mSession == null || mConfig == null
                || mClosingManager != null || mUsageExpired || mDirectionUncertain
                || mModifyInFlight || mDirectionResult != null
                || (mDesiredDirection & RtpConfig.MEDIA_DIRECTION_SEND_ONLY) == 0
                ) return false;
        try { mSession.sendDtmf(digit, 100); return true; }
        catch (RuntimeException e) { return false; }
    }

    public synchronized void setDtmfConfiguration(int payload, int clockRate) {
        mDtmfPayload = payload;
        mDtmfClockRate = clockRate;
    }

    public synchronized void setRemoteEndpoint(String ip, int rtp, int rtcp, int payload,
            int rate, String codec, String fmtp) {
        mRemoteIp = ip;
        mRemoteRtpPort = rtp;
        mRemoteRtcpPort = rtcp;
        mPayloadType = payload;
        mClockRate = rate;
        mCodecName = codec;
        mFmtp = fmtp;
    }

    /** Preserves sockets, RTCP and codec while changing the RTP graphs. */
    public void setDirection(int direction, java.util.function.Consumer<Boolean> result) {
        setDirection(direction, result, true);
    }

    /** Initial service binding/opening may outlast a mid-call modification deadline. */
    public void setInitialDirection(int direction, java.util.function.Consumer<Boolean> result) {
        setDirection(direction, result, false);
    }

    /** A soft initial deadline fences replies while preserving an already applied graph. */
    public synchronized void expireInitialDirection() {
        mUsageExpired = true;
        mModifyInFlight = false;
        mSentConfig = null;
        mInitialDirectionPending = false;
        mDirectionResult = null;
        if (mDirectionDeadline != null) mHandler.removeCallbacks(mDirectionDeadline);
        mDirectionDeadline = null;
    }

    /** Close uncertain capture before recovery; a later direction waits for its close ACK. */
    public synchronized boolean fenceForRecovery() {
        expireInitialDirection();
        if (mRetirementFailed) return false;
        if (mClosingManager != null) return true;
        return retireUsage(false);
    }

    private synchronized void setDirection(int direction, java.util.function.Consumer<Boolean> result,
            boolean bounded) {
        if (mDirectionResult != null) { result.accept(false); return; }
        mDesiredDirection = direction == 0 ? RtpConfig.MEDIA_DIRECTION_INACTIVE : direction;
        mDirectionResult = result;
        mInitialDirectionPending = !bounded;
        if (!mStartRequested || mRetirementFailed) { finishDirection(false); return; }
        if (bounded) {
            mDirectionDeadline = () -> { synchronized (HamelinPortsImsMediaSession.this) {
                mDirectionUncertain = true;
                mUsageExpired = true;
                finishDirection(false);
            } };
            mHandler.postDelayed(mDirectionDeadline, 3500);
        }
        if (mClosingManager != null) return;
        if (mUsageExpired) { retireUsageForRetry(); return; }
        if (mManager == null) { finishDirection(false); return; }
        if (mSession != null) {
            try {
                mConfig = buildAudioConfig();
                submitModificationLocked();
            } catch (Exception e) { finishDirection(false); }
        }
    }

    private void submitModificationLocked() {
        if (mModifyInFlight || mSession == null || mDirectionUncertain || mConfig == null) return;
        mSentConfig = mConfig;
        mModifyInFlight = true;
        try { mSession.modifySession(mSentConfig); }
        catch (RuntimeException e) { mModifyInFlight = false; mSentConfig = null; finishDirection(false); }
    }

    private void retireUsageForRetry() {
        retireUsage(true);
    }

    private boolean retireUsage(boolean reopen) {
        ImsMediaManager previous = mManager;
        ImsAudioSession previousSession = mSession;
        mManager = null;
        mSession = null;
        mConnected = false;
        mModifyInFlight = false;
        mSentConfig = null;
        mDirectionUncertain = false;
        mClosingManager = previousSession == null ? null : previous;
        try {
            if (previousSession != null) {
                // Unbinding clears the service listener before its asynchronous close ACK.
                mRetirementDeadline = () -> { synchronized (HamelinPortsImsMediaSession.this) {
                    if (mClosingManager != previous) return;
                    mClosingManager = null;
                    mRetirementDeadline = null;
                    mRetirementFailed = true;
                    releaseManager(previous);
                    finishDirection(false);
                } };
                mHandler.postDelayed(mRetirementDeadline, 3000);
                previous.closeSession(previousSession);
            } else releaseManager(previous);
        } catch (RuntimeException e) {
            cancelRetirementDeadline();
            mClosingManager = null;
            mManager = previous;
            mSession = previousSession;
            finishDirection(false);
            return false;
        }
        if (previousSession == null && reopen) { mUsageExpired = false; start(); }
        return true;
    }

    private void cancelRetirementDeadline() {
        if (mRetirementDeadline != null) mHandler.removeCallbacks(mRetirementDeadline);
        mRetirementDeadline = null;
    }

    private void releaseManager(ImsMediaManager manager) {
        if (manager == null) return;
        try { manager.release(); }
        catch (RuntimeException e) { Log.w(TAG, "Audio media release failed"); }
    }

    private void finishDirection(boolean success) {
        if (!success) {
            mModifyInFlight = false;
            mSentConfig = null;
            if (mStartRequested) mUsageExpired = true;
        }
        mInitialDirectionPending = false;
        if (mDirectionDeadline != null) mHandler.removeCallbacks(mDirectionDeadline);
        java.util.function.Consumer<Boolean> callback = mDirectionResult;
        mDirectionResult = null;
        if (callback != null) mExecutor.execute(() -> callback.accept(success));
    }

    public HamelinPortsImsMediaSession(Context context,
                                   DatagramSocket rtpSocket, DatagramSocket rtcpSocket,
                                   String remoteIp, int remoteRtpPort, int remoteRtcpPort,
                                   int payloadType, int clockRate,
                                   String codecName, String fmtp) {
        mContext = context;
        mRtpSocket = rtpSocket;
        mRtcpSocket = rtcpSocket;
        mRemoteIp = remoteIp;
        mRemoteRtpPort = remoteRtpPort;
        mRemoteRtcpPort = remoteRtcpPort;
        mPayloadType = payloadType;
        mClockRate = clockRate;
        mCodecName = codecName;
        mFmtp = fmtp;

        /* Run everything on the main looper. ImsMediaManager binds via
         * Context.bindService under the hood; the onServiceConnected
         * / onDisconnected hops land on the main thread by default.
         * Keeping our executor on the main looper avoids thread-
         * visibility races with the binder proxy. */
        final Handler h = new Handler(Looper.getMainLooper());
        mExecutor = h::post;
    }

    /** Bind to the ImsMediaService, then on connect open an
     *  {@link android.telephony.imsmedia.AudioSession} with the
     *  negotiated codec + remote endpoint. */
    public synchronized void start() {
        if (mManager != null || mClosingManager != null || mRetirementFailed) return;
        Log.i(TAG, "Audio media binding");
        mStartRequested = true;
        /* Audio mode is driven by Telecom's CallAudioModeStateMachine.
         * On A51 the device overlay sets config_use_voip_mode_for_ims
         * true so ImsPhoneConnection flags our call as VOIP, which
         * causes Telecom to pick MODE_IN_COMMUNICATION and route
         * mic/speaker through the userspace mixer (we don't have a
         * modem audio HAL). No manual setMode needed here. */
        try {
            final ImsMediaManager[] binding = new ImsMediaManager[1];
            binding[0] = new ImsMediaManager(mContext, mExecutor,
                    new ImsMediaManager.OnConnectedCallback() {
                        @Override public void onConnected() {
                            synchronized (HamelinPortsImsMediaSession.this) {
                                if (mManager != binding[0] || !mStartRequested || mUsageExpired) return;
                                mConnected = true;
                                openAudioSessionLocked();
                            }
                        }
                        @Override public void onDisconnected() {
                            synchronized (HamelinPortsImsMediaSession.this) {
                                if (mManager != binding[0]) return;
                                mConnected = false;
                                mSession = null;
                                finishDirection(false);
                            }
                            Log.w(TAG, "ImsMediaManager: onDisconnected");
                        }
                    });
            mManager = binding[0];
        } catch (Throwable t) {
            mManager = null;
            finishDirection(false);
            Log.i(TAG, "ImsMediaManager bind failed");
        }
    }

    public synchronized void stop() {
        Log.i(TAG, "HamelinPortsImsMediaSession.stop (connected=" + mConnected + ")");
        mStartRequested = false;
        mModifyInFlight = false;
        mDirectionUncertain = false;
        mUsageExpired = false;
        cancelRetirementDeadline();
        releaseManager(mClosingManager);
        mClosingManager = null;
        mRetirementFailed = false;
        finishDirection(false);
        if (mManager != null && mSession != null) {
            try { mManager.closeSession(mSession); }
            catch (Throwable t) { Log.i(TAG, "closeSession failed"); }
            mSession = null;
        }
        if (mManager != null) {
            try { mManager.release(); }
            catch (Throwable t) { Log.i(TAG, "release failed"); }
            mManager = null;
        }
    }

    /** Open the AudioSession now that the service is connected. Must
     *  be called with the HamelinPortsImsMediaSession lock held by the
     *  onConnected thread, but the ImsMediaManager call itself posts
     *  to our mExecutor so it's reentrant-safe. */
    private void openAudioSessionLocked() {
        if (!mStartRequested || mManager == null || mUsageExpired) return;
        if (mSession != null) return;

        mConfig = buildAudioConfig();
        if (mConfig == null) { finishDirection(false); return; }
        mConfig.setMediaDirection(RtpConfig.MEDIA_DIRECTION_INACTIVE);
        final ImsMediaManager manager = mManager;
        try { manager.openSession(mRtpSocket, mRtcpSocket,
                ImsMediaSession.SESSION_TYPE_AUDIO, mConfig, mExecutor,
                new AudioSessionCallback() {
                    @Override public void onOpenSessionSuccess(ImsMediaSession session) {
                        synchronized (HamelinPortsImsMediaSession.this) {
                            if (!mStartRequested || mManager != manager || mUsageExpired) {
                                try { manager.closeSession(session); } catch (Throwable ignored) {}
                                return;
                            }
                            if (!(session instanceof ImsAudioSession)) { finishDirection(false); return; }
                            mSession = (ImsAudioSession) session;
                            applyMediaQualityThreshold(mSession);
                            // Direction may have changed while openSession was in flight.
                            mConfig = buildAudioConfig();
                            submitModificationLocked();
                        }
                    }
                    @Override public void onOpenSessionFailure(int error) {
                        synchronized (HamelinPortsImsMediaSession.this) {
                            if (mManager == manager && mStartRequested) finishDirection(false);
                        }
                    }
                    @Override public void onSessionClosed() {
                        synchronized (HamelinPortsImsMediaSession.this) {
                            if (mClosingManager == manager) {
                                cancelRetirementDeadline();
                                mClosingManager = null;
                                releaseManager(manager);
                                if (mStartRequested && mDirectionResult != null) {
                                    mUsageExpired = false;
                                    start();
                                }
                            } else if (mManager == manager) {
                                mSession = null;
                                mModifyInFlight = false;
                                mSentConfig = null;
                                finishDirection(false);
                            }
                        }
                    }
                    @Override public void onModifySessionResponse(AudioConfig config, int result) {
                        synchronized (HamelinPortsImsMediaSession.this) {
                            if (!mStartRequested || mManager != manager || mUsageExpired || mDirectionUncertain
                                    || !mModifyInFlight || mSentConfig == null) return;
                            AudioConfig sent = mSentConfig;
                            mModifyInFlight = false;
                            mSentConfig = null;
                            if (!mReplyDifferencesLogged) {
                                String fields = MediaConfigDifferences.between(sent, config);
                                if (!fields.isEmpty()) {
                                    mReplyDifferencesLogged = true;
                                    Log.w(TAG, "Audio media reply fields=" + fields);
                                }
                            }
                            if (result != ImsMediaSession.RESULT_SUCCESS || config == null
                                    || config.getMediaDirection() != sent.getMediaDirection()) {
                                mUsageExpired = true;
                                finishDirection(false);
                                return;
                            }
                            if (!mConfig.equals(sent)) submitModificationLocked();
                            else finishDirection(true);
                        }
                    }
                }); } catch (RuntimeException e) { finishDirection(false); }
    }

    private AudioConfig buildAudioConfig() {

        final int amrMode = negotiatedAmrModes(mFmtp);
        if (amrMode == 0) return null;
        final boolean octetAligned = mFmtp != null
                && mFmtp.replaceAll("\\s", "").contains("octet-align=1");

        final AmrParams amr = new AmrParams.Builder()
                .setAmrMode(amrMode)
                .setOctetAligned(octetAligned)
                .setMaxRedundancyMillis(0)
                .build();

        /* RtcpConfig: 5-second interval per RFC 3550 §6.2 for typical
         * two-party audio. transmitPort=0 lets the service pick; we
         * still bound the local RTCP socket ourselves. */
        final RtcpConfig rtcp = new RtcpConfig.Builder()
                .setCanonicalName("lineageims")
                .setTransmitPort(mRemoteRtcpPort)
                .setIntervalSec(5)
                .setRtcpXrBlockTypes(RtcpConfig.FLAG_RTCPXR_NONE)
                .build();

        final InetAddress remote;
        try {
            remote = InetAddress.getByName(stripZoneId(mRemoteIp));
        } catch (Exception e) {
            Log.e(TAG, "bad remote media address");
            return null;
        }

        final AudioConfig audio = new AudioConfig.Builder()
                .setMediaDirection(mDesiredDirection)
                .setAccessNetwork(AccessNetworkType.EUTRAN)
                .setRemoteRtpAddress(new InetSocketAddress(remote, mRemoteRtpPort))
                .setRtcpConfig(rtcp)
                .setDscp((byte) 0)
                .setRxPayloadTypeNumber((byte) mPayloadType)
                .setTxPayloadTypeNumber((byte) mPayloadType)
                .setSamplingRateKHz((byte) (mClockRate / 1000))
                .setCodecType(AudioConfig.CODEC_AMR_WB)
                .setPtimeMillis((byte) 20)
                .setMaxPtimeMillis(240)
                .setDtxEnabled(true)
                .setAmrParams(amr)
                .setTxDtmfPayloadTypeNumber((byte) mDtmfPayload)
                .setRxDtmfPayloadTypeNumber((byte) mDtmfPayload)
                .setDtmfSamplingRateKHz((byte) (mDtmfClockRate / 1000))
                .build();

        return audio;
    }

    /** Phase B.7 — register MediaQualityThreshold so libimsmedia fires
     *  notifyMediaQualityStatus when one of the configured limits is
     *  crossed. Values are picked to detect classic bad-call symptoms
     *  without nagging on transient packet jitter:
     *   - 5 s of no inbound RTP (mic-up but UE→net cut)
     *   - 10 s of no inbound RTCP (full-duplex teardown)
     *   - 10% packet loss measured over a 1 s window
     *   - 60 ms relative jitter (AMR-WB ptime is 20 ms; 3× ptime is the
     *     point where the jitter buffer typically starts dropping). */
    private void applyMediaQualityThreshold(ImsAudioSession session) {
        try {
            MediaQualityThreshold t = new MediaQualityThreshold.Builder()
                    .setRtpInactivityTimerMillis(new int[] { 5000 })
                    .setRtcpInactivityTimerMillis(10000)
                    .setRtpHysteresisTimeInMillis(2000)
                    .setRtpPacketLossDurationMillis(1000)
                    .setRtpPacketLossRate(new int[] { 10 })
                    .setRtpJitterMillis(new int[] { 60 })
                    .setNotifyCurrentStatus(false)
                    .build();
            session.setMediaQualityThreshold(t);
            Log.i(TAG, "media-quality threshold set: " + t);
        } catch (Throwable e) {
            Log.i(TAG, "setMediaQualityThreshold failed");
        }
    }

    private static String stripZoneId(String ip) {
        int i = ip.indexOf('%');
        return i > 0 ? ip.substring(0, i) : ip;
    }

    private static int negotiatedAmrModes(String fmtp) {
        int modes = AmrParams.AMR_MODE_0 | AmrParams.AMR_MODE_1 | AmrParams.AMR_MODE_2;
        boolean found = false;
        if (fmtp == null) return modes;
        for (String parameter : fmtp.split(";")) {
            String[] pair = parameter.split("=", 2);
            if (!pair[0].trim().equalsIgnoreCase("mode-set")) continue;
            if (found || pair.length != 2) return 0;
            found = true;
            modes = 0;
            for (String mode : pair[1].split(",", -1)) {
                int value;
                try { value = Integer.parseInt(mode.trim()); }
                catch (NumberFormatException e) { return 0; }
                if (value < 0 || value > 8) return 0;
                modes |= 1 << value;
            }
        }
        return modes;
    }
}

/** Finite twelve-key submission only. Completion does not prove remote receipt. */
final class DtmfSend {
    static int event(char digit) {
        if (digit >= '0' && digit <= '9') return digit - '0';
        return digit == '*' ? 10 : digit == '#' ? 11 : -1;
    }
    static void send(char digit, android.os.Message result, boolean available,
            HamelinPortsImsMediaSession media) {
        try {
            if (available && media != null && event(digit) >= 0) media.sendDtmf(digit);
        } finally {
            // Messages cross Binder and may not have a local Handler target.
            if (result != null && result.replyTo != null) {
                try { result.replyTo.send(result); }
                catch (android.os.RemoteException ignored) { }
            }
        }
    }
}
