// SPDX-License-Identifier: Apache-2.0
package org.hamelinports.ims;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.Network;
import android.telephony.ims.ImsCallProfile;
import android.telephony.ims.ImsCallSessionListener;
import android.telephony.ims.ImsReasonInfo;
import android.telephony.ims.ImsStreamMediaProfile;
import android.telephony.ims.stub.ImsCallSessionImplBase;
import android.util.Log;

import org.hamelinports.ims.call.MtCallState;
import org.hamelinports.ims.sip.CallSessionListener;
import org.hamelinports.ims.sip.HamelinPortsSipStack;

import java.net.DatagramSocket;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;

/**
 * MT (incoming) IMS call session. Counterpart to {@link HamelinPortsCallSession}
 * (MO). Constructed by {@link HamelinPortsMmTelFeature} in response to the
 * native stack's {@code onIncomingInvite} callback, handed to the
 * telephony framework via
 * {@link android.telephony.ims.feature.MmTelFeature#notifyIncomingCall}.
 *
 * <p>State machine:
 * <ul>
 *   <li>Constructed → framework calls {@link #setListener} → fires
 *       180 Ringing on the wire so the caller hears ring-back
 *       ({@link HamelinPortsSipStack#progressRinging}).</li>
 *   <li>User answers → framework calls
 *       {@link #accept(int, ImsStreamMediaProfile)} → allocate local
 *       RTP/RTCP sockets, build SDP answer, invoke
 *       {@link HamelinPortsSipStack#acceptIncomingCall} → reSIProcate
 *       emits 200 OK with our SDP; remote ACKs; native
 *       {@code onConnected} fires → start media engine →
 *       {@link ImsCallSessionListener#callSessionInitiated}.</li>
 *   <li>User rejects / framework times out →
 *       {@link #reject(int)} → SIP 603/486 per reason code.</li>
 *   <li>Remote CANCEL before answer or BYE after → native
 *       {@code onTerminated} → we notify
 *       {@link ImsCallSessionListener#callSessionTerminated}.</li>
 * </ul>
 *
 * <p>Single-call-at-a-time: the session registers itself as the
 * CallSessionListener at {@code accept} time, same contract as MO.
 * Only one MT or MO is active at once; the {@code mActiveCall}
 * guard in {@link HamelinPortsMmTelFeature#createCallSession} plus the
 * native single-{@code mActive} handle enforce this.
 */
public class HamelinPortsIncomingCallSession extends ImsCallSessionImplBase implements org.hamelinports.ims.call.CallCoordinator.Session {
    private static final String TAG = HamelinPortsImsService.TAG;
    /** Stage 1: a tap submits one finite event; holding does not extend it. */
    @Override public synchronized void startDtmf(char digit) { sendDtmf(digit, null); }
    @Override public synchronized void sendDtmf(char digit, android.os.Message result) {
        DtmfSend.send(digit, result, mHold.canSendDtmf(), mImsMedia);
    }

    private org.hamelinports.ims.call.CallCoordinator mCoordinator;
    private int mNegotiatedVideoDirection;
    private boolean mNativeBound;
    private boolean mMediaStartDeferred;
    private boolean mFrozenAccept;
    private Runnable mFrozenActivation;
    private Integer mDeferredTerminateReason;
    private final android.os.Handler mCallbacks = new android.os.Handler(android.os.Looper.getMainLooper());
    private boolean mSrvccStarted;
    private final CallHoldController mHold = new CallHoldController(new CallHoldController.Host() {
        public HamelinPortsSipStack stack() { return mRegController.stack(); }
        public ImsCallProfile profile() { return mProfile; }
        public ImsCallSessionListener listener() { return mListener; }
        public void applyDirection(int direction, java.util.function.Consumer<Boolean> result) {
            if (mImsMedia == null) { result.accept(false); return; }
            int[] dtmf = org.hamelinports.ims.call.SdpNegotiation.telephoneEvent(mHold.sdp());
            mImsMedia.setDtmfConfiguration(dtmf[0], dtmf[1]);
            mImsMedia.setDtmfEventMask(org.hamelinports.ims.call.SdpNegotiation.telephoneEventMask(mHold.sdp()));
            mImsMedia.setDirection(direction, success -> {
                if (success && mImsMediaVideo != null) mImsMediaVideo.setDirection(direction & mNegotiatedVideoDirection, result);
                else result.accept(success);
            });
        }
        public void applyInitialDirection(int direction, java.util.function.Consumer<Boolean> result) {
            if (mImsMedia == null) { result.accept(false); return; }
            java.util.concurrent.atomic.AtomicInteger remaining = new java.util.concurrent.atomic.AtomicInteger(mImsMediaVideo == null ? 1 : 2);
            java.util.concurrent.atomic.AtomicBoolean reported = new java.util.concurrent.atomic.AtomicBoolean();
            java.util.function.Consumer<Boolean> completed = success -> {
                if (!success) {
                    if (reported.compareAndSet(false, true)) result.accept(false);
                } else if (remaining.decrementAndGet() == 0 && reported.compareAndSet(false, true)) result.accept(true);
            };
            int[] dtmf = org.hamelinports.ims.call.SdpNegotiation.telephoneEvent(mHold.sdp());
            mImsMedia.setDtmfConfiguration(dtmf[0], dtmf[1]);
            mImsMedia.setDtmfEventMask(org.hamelinports.ims.call.SdpNegotiation.telephoneEventMask(mHold.sdp()));
            mImsMedia.setInitialDirection(direction, completed);
            if (mImsMediaVideo != null) mImsMediaVideo.setInitialDirection(direction & mNegotiatedVideoDirection, completed);
        }
        public String localSdpForRemoteOffer(String offer, String local) {
            if (mRtpPort > 0) local = local.replaceAll("m=audio 0 ", "m=audio " + mRtpPort + " ");
            if (mRtpPortVideo > 0) local = local.replaceAll("m=video 0 ", "m=video " + mRtpPortVideo + " ");
            return local;
        }
        public boolean fenceMediaForRecovery() {
            boolean audio = mImsMedia == null || mImsMedia.fenceForRecovery();
            boolean video = mImsMediaVideo == null || mImsMediaVideo.fenceForRecovery();
            return audio && video;
        }
        public void expireInitialDirection() {
            if (mImsMedia != null) mImsMedia.expireInitialDirection();
            if (mImsMediaVideo != null) mImsMediaVideo.expireInitialDirection();
        }
        public void updateRoute(int direction) { CommunicationRoute.update(mRegController.getContext(), mHold.token, direction != 0); }
        public boolean hasNativeSession() { return mNativeBound; }
        public boolean hasMediaSession() { return mImsMedia != null; }
        public void mediaFailure() { terminate(ImsReasonInfo.CODE_LOCAL_INTERNAL_ERROR); }
        public void remoteOperationTimeout() {
            Log.w(TAG, "Remote negotiation timed out");
            terminate(ImsReasonInfo.CODE_SIP_REQUEST_TIMEOUT);
        }
    }, this);
    void attachCoordinator(org.hamelinports.ims.call.CallCoordinator coordinator) { mCoordinator = coordinator; }
    synchronized void setLocalHoldAllowed(boolean allowed) { mHold.setAllowed(allowed); }
    public boolean isEstablished() { return mState == State.ESTABLISHED; }
    public boolean isTerminated() { return mCall.isTerminated(); }
    @Override public synchronized void close() {
        boolean report = mCall.endLocally();
        if (mSrvccStarted) mRegController.stack().detachSession(mHold.token);
        else if (mCall.isAccepted()) mRegController.stack().endSession(mHold.token);
        else mRegController.stack().rejectIncomingCall(mCallId, 486);
        mState = State.TERMINATED;
        cleanup();
        if (report && mListener != null) {
            try { mListener.callSessionTerminated(new ImsReasonInfo(ImsReasonInfo.CODE_USER_TERMINATED, 0, "Session closed")); }
            catch (RuntimeException ignored) { }
        }
    }
    public boolean isHeld() { return mHold.held(); }
    public synchronized void awaitSrvccFreeze(Runnable callback) { mHold.whenFrozen(() -> mCallbacks.post(callback)); }
    public synchronized void awaitActivationReady(Runnable callback) { mHold.whenReady(() -> mCallbacks.post(callback)); }
    public synchronized void holdForSwap(java.util.function.Consumer<Boolean> result) { mHold.request(true, ok -> mCallbacks.post(() -> result.accept(ok))); }
    public synchronized void resumeForSwap(java.util.function.Consumer<Boolean> result) { mHold.request(false, ok -> mCallbacks.post(() -> result.accept(ok))); }
    public synchronized void freezeForSrvcc(boolean frozen) {
        mSrvccStarted = frozen;
        if (!frozen && mDeferredTerminateReason != null) {
            int reason = mDeferredTerminateReason;
            mDeferredTerminateReason = null;
            terminate(reason);
            mHold.freeze(false);
            return;
        }
        mHold.freeze(frozen);
        if (!frozen && mFrozenActivation != null && !mCall.isTerminated()) {
            Runnable activation = mFrozenActivation;
            mFrozenActivation = null;
            mCallbacks.post(activation);
        }
        if (!frozen && mFrozenAccept && !mCall.isTerminated()) {
            mFrozenAccept = false;
            startAcceptThread();
        }
        if (!frozen) startDeferredMediaIfReady();
    }
    public synchronized void silentHandover() {
        if (!mCall.endLocally()) return;
        mRegController.stack().detachSession(mHold.token);
        mState = State.TERMINATED;
        cleanup();
        if (mListener != null) mListener.callSessionTerminated(new ImsReasonInfo(ImsReasonInfo.CODE_LOCAL_HO_NOT_FEASIBLE, 0));
    }
    @Override public synchronized void hold(ImsStreamMediaProfile profile) { mHold.request(true, null); }
    @Override public synchronized void resume(ImsStreamMediaProfile profile) {
        if (mCoordinator == null) { mHold.request(false, null); return; }
        mCallbacks.post(() -> mCoordinator.beforeResume(this,
                () -> { synchronized (HamelinPortsIncomingCallSession.this) { mHold.request(false,
                        ok -> mCallbacks.post(() -> mCoordinator.answerCompleted(this, ok))); } },
                ok -> { synchronized (HamelinPortsIncomingCallSession.this) {
                    if (!ok && mListener != null) mListener.callSessionResumeFailed(new ImsReasonInfo(ImsReasonInfo.CODE_LOCAL_ILLEGAL_STATE, 0));
                }}));
    }


    private final ImsRegistrationController mRegController;
    private final ImsCallProfile mProfile;
    private final java.util.function.Consumer<HamelinPortsIncomingCallSession> mOnGone;
    private final String mCallId;
    private final String mFromUri;
    private RemoteAudio mRemote;
    private final byte[] mOriginalOffer;

    private ImsCallSessionListener mListener;
    private DatagramSocket mRtpSocket;
    private DatagramSocket mRtcpSocket;
    private int mRtpPort;
    private int mRtcpPort;
    private HamelinPortsImsMediaSession mImsMedia;
    /** Accepted / ended, and the one terminated report; see MtCallState. */
    private final MtCallState mCall = new MtCallState();
    private boolean mGoneFired = false;
    private boolean mCleanedUp;

    /* Video state — populated by {@link #setRemoteVideo} when the
     *  incoming SDP offer included an m=video block. Sockets are
     *  allocated in {@link #doAccept}; the imsmedia video session is
     *  opened once remote ACKs our 200 OK. */
    private RemoteAudio mRemoteVideo;
    private DatagramSocket mRtpSocketVideo;
    private DatagramSocket mRtcpSocketVideo;
    private int mRtpPortVideo;
    private int mRtcpPortVideo;
    private HamelinPortsImsMediaVideoSession mImsMediaVideo;

    /* Framework's ImsCall.isAlive() returns false for State.INVALID (-1),
     * the default. ImsManager.takeCall() → isAlive() gate throws
     * "ImsCallSession is not alive" before Telecom is notified, so the
     * phone never rings. Start at NEGOTIATING because we hold a received
     * SDP offer awaiting local answer. */
    private volatile int mState = ImsCallSessionImplBase.State.NEGOTIATING;

    static final class RemoteAudio {
        final String ip;
        final int rtpPort;
        final int rtcpPort;
        final int payloadType;
        final int clockRate;
        final String codecName;
        final String fmtp;
        RemoteAudio(String ip, int rtpPort, int rtcpPort,
                    int pt, int rate, String name, String fmtp) {
            this.ip = ip;
            this.rtpPort = rtpPort;
            this.rtcpPort = rtcpPort;
            this.payloadType = pt;
            this.clockRate = rate;
            this.codecName = name;
            this.fmtp = fmtp;
        }
    }

    HamelinPortsIncomingCallSession(ImsRegistrationController regController,
                               ImsCallProfile profile,
                               String callId, String fromUri,
                               RemoteAudio remote,
                               java.util.function.Consumer<HamelinPortsIncomingCallSession> onGone) {
        this(regController, profile, callId, fromUri, remote, onGone, null);
    }

    HamelinPortsIncomingCallSession(ImsRegistrationController regController, ImsCallProfile profile,
                               String callId, String fromUri, RemoteAudio remote,
                               java.util.function.Consumer<HamelinPortsIncomingCallSession> onGone,
                               byte[] originalOffer) {
        mRegController = regController;
        mProfile = profile;
        mCallId = callId;
        mFromUri = fromUri;
        mRemote = remote;
        mOnGone = onGone;
        mOriginalOffer = originalOffer == null ? null : originalOffer.clone();
    }

    String getFromUri() { return mFromUri; }

    /** Called by {@link HamelinPortsMmTelFeature#onIncomingInviteVideo}
     *  when the incoming SDP offer included a video m-line. Must
     *  arrive BEFORE {@link #accept} so the SDP answer can mirror
     *  video properly. */
    void setRemoteVideo(RemoteAudio video) {
        mRemoteVideo = video;
        Log.i(TAG, "MT video offer received");
    }

    /** AOSP {@link ImsCallSessionImplBase#getCallId()} returns null
     *  by default; the framework's ImsCall wrapper then renders the
     *  attachSession line as {@code callId:[UNINITIALIZED]} and
     *  ImsPhoneCallTracker silently drops the MT. We report the
     *  SIP Call-ID captured in {@code onIncomingInvite} so the
     *  framework can route the session end-to-end. */
    @Override
    public String getCallId() { return Long.toString(mHold.token); }
    String getNativeCallId() { return mCallId; }

    @Override
    public int getState() { return mState; }

    @Override
    public void setListener(ImsCallSessionListener listener) {
        mListener = listener;
        /* Fire 180 Ringing as soon as the framework has subscribed —
         * at that point the dialer has presented the incoming UI,
         * which is when IMS UE is supposed to alert the caller
         * (RFC 3261/3262 + TS 24.229 §5.1.3). Mavenir requires
         * 100rel which ReSIProcate handles; we wait for PRACK
         * before the framework's accept() call arrives. */
        if (mCallId != null) {
            boolean ok = mRegController.stack().progressRinging(mCallId);
            Log.i(TAG, "MT progressRinging queued=" + ok);
        }
    }

    @Override
    public ImsCallProfile getCallProfile() {
        return mProfile;
    }

    /** ImsPhoneConnection's HD-badge logic reads from the local /
     *  remote profile getters, not getCallProfile. Without overriding
     *  these, audioQuality stamped on mProfile is invisible to the
     *  framework's PROPERTY_HIGH_DEF_AUDIO computation. */
    @Override
    public ImsCallProfile getLocalCallProfile() {
        return mProfile;
    }

    @Override
    public ImsCallProfile getRemoteCallProfile() {
        return mProfile;
    }

    @Override
    public synchronized void accept(int callType, ImsStreamMediaProfile profile) {
        if (mCoordinator != null) {
            mCallbacks.post(() -> mCoordinator.beforeAnswer(this, this::acceptAllowed, ok -> { if (!ok) activationFailed(); }));
        } else acceptAllowed();
    }

    private synchronized void acceptAllowed() {
        if (mSrvccStarted) { mFrozenActivation = this::acceptAllowed; return; }
        Log.i(TAG, "MT accept");
        if (!mCall.accept()) return;
        mState = ImsCallSessionImplBase.State.ESTABLISHING;
        startAcceptThread();
    }

    private synchronized void activationFailed() {
        if (mSrvccStarted || mCall.isAccepted() || mCall.isTerminated()) return;
        reject(ImsReasonInfo.CODE_LOCAL_CALL_DECLINE);
    }

    private void startAcceptThread() {
        new Thread(() -> {
            try {
                doAccept();
            } catch (Exception e) {
                Log.i(TAG, "MT accept failed");
                if (!mCall.endLocally()) return;
                mState = ImsCallSessionImplBase.State.TERMINATED;
                mRegController.stack().rejectIncomingCall(mCallId, 488);
                cleanup();
                if (mListener != null) {
                    mListener.callSessionTerminated(new ImsReasonInfo(
                            ImsReasonInfo.CODE_LOCAL_INTERNAL_ERROR, 0, "Call setup failed"));
                }
            }
        }, "HamelinPortsIms-mt").start();
    }

    @Override
    public synchronized void reject(int reason) {
        Log.i(TAG, "MT reject reason");
        if (!mCall.endLocally()) {
            Log.i(TAG, "MT reject: call already ended — nothing to send or report");
            return;
        }
        mState = ImsCallSessionImplBase.State.TERMINATED;
        int sipCode = mapRejectReasonToSip(reason);
        if (mCallId != null) {
            mRegController.stack().rejectIncomingCall(mCallId, sipCode);
        }
        cleanup();
        if (mListener != null) {
            mListener.callSessionTerminated(new ImsReasonInfo(
                    ImsReasonInfo.CODE_USER_TERMINATED, sipCode, "MT rejected"));
        }
    }

    /** Called by {@link HamelinPortsMmTelFeature#onImsPdnLost} when the
     *  IMS bearer disappears during the MT call. Mirror MO semantics
     *  (see project_srvcc_not_wired memory): release media, fire
     *  {@code callSessionTerminated} with
     *  {@code CODE_LOCAL_NETWORK_NO_SERVICE}, skip the SIP BYE
     *  (sockets already dead). */
    synchronized void handleImsPdnLost() {
        if (!mCall.endLocally()) return;
        mState = ImsCallSessionImplBase.State.TERMINATED;
        Log.w(TAG, "MT handleImsPdnLost — terminating call locally");
        cleanup();
        if (mListener != null) {
            try {
                mListener.callSessionTerminated(new ImsReasonInfo(
                        ImsReasonInfo.CODE_LOCAL_NETWORK_NO_SERVICE, 0,
                        "IMS bearer lost mid-call"));
            } catch (Exception e) {
                Log.i(TAG, "callSessionTerminated threw");
            }
        }
    }

    /** Called when reSIProcate signals the server dialog terminated
     *  before our {@link #accept} ran — remote CANCEL or equivalent.
     *  Fires {@code callSessionTerminated} so the framework stops
     *  ringing and Telecom removes the ringing connection.
     *
     *  Post-accept termination (BYE after 200 OK/ACK) is handled by
     *  the per-call {@link CallSessionListener} wired in
     *  {@link #doAccept}; firing {@code callSessionTerminated} again
     *  from here would be a redundant notification. */
    synchronized void handleRemoteCancel(int nativeReason) {
        if (mCall.isTerminated()) return;
        if (mCall.isAccepted()) {
            Log.i(TAG, "MT handleRemoteCancel post-accept — deferring to"
                    + " CallSessionListener.onTerminated, nativeReason="
                    + nativeReason);
            return;
        }
        if (!mCall.endLocally()) return;
        mState = ImsCallSessionImplBase.State.TERMINATED;
        Log.i(TAG, "MT remote cancel");
        fireGoneOnce();
        if (mListener != null) {
            mListener.callSessionTerminated(new ImsReasonInfo(
                    ImsReasonInfo.CODE_SIP_REQUEST_CANCELLED,
                    487, "Remote canceled (native reason=" + nativeReason + ")"));
        }
    }

    @Override
    public synchronized void terminate(int reason) {
        if (mSrvccStarted) { mDeferredTerminateReason = reason; return; }
        Log.i(TAG, "MT terminate reason");
        if (!mCall.isAccepted()) {
            /* Pre-accept terminate = reject. Frameworks use this for
             * missed-call timeouts. */
            reject(reason);
            return;
        }
        if (!mCall.endLocally()) {
            Log.i(TAG, "MT terminate: call already ended — no BYE, no second report");
            cleanup();
            return;
        }
        /* Post-accept terminate = BYE on the MT server dialog. The
         * global endCall() acts on the MO {@code ClientInviteSession}
         * which is NotValid for MT → no BYE on the wire, and Mavenir
         * eventually times us out on RTCP silence (~8 s). Target this
         * dialog explicitly by Call-ID. */
        try {
            boolean sent = mRegController.stack().endSession(mHold.token);
            Log.i(TAG, "MT BYE queued=" + sent);
        } catch (Exception e) {
            Log.i(TAG, "endCallByCallId failed");
        }
        /* Fire callSessionTerminated synchronously so Telecom drops the
         * connection immediately — the SIP BYE goes in parallel but
         * the user-visible hangup UI transition shouldn't wait for the
         * network to round-trip. Mark state TERMINATED so the late
         * onTerminated upcall sees we already reported. */
        mState = ImsCallSessionImplBase.State.TERMINATED;
        cleanup();
        if (mListener != null) {
            try {
                mListener.callSessionTerminated(new ImsReasonInfo(
                        reason, 0, "Call terminated"));
            } catch (Exception e) {
                Log.i(TAG, "callSessionTerminated threw");
            }
        }
    }

    private synchronized void doAccept() throws Exception {
        if (mCall.isTerminated()) return;
        if (mSrvccStarted) { mFrozenAccept = true; return; }
        /* Allocate local RTP/RTCP on the IMS PDN's global IPv6.
         * Same pattern as HamelinPortsCallSession.doOutgoingCall — bind
         * explicitly (not :: wildcard) so the SDP c= line carries
         * a routable address. */
        Network imsNet = mRegController.getImsNetwork();
        InetAddress bindAddr = pickImsLocalIpv6(imsNet);
        if (bindAddr == null) {
            throw new IllegalStateException("no IMS-PDN global IPv6 for MT RTP bind");
        }
        AudioSocketPair audioPair = AudioSocketPair.allocate(imsNet, bindAddr);
        mRtpSocket = audioPair.rtp;
        mRtcpSocket = audioPair.rtcp;
        mRtpPort = mRtpSocket.getLocalPort();
        mRtcpPort = mRtcpSocket.getLocalPort();
        String localIp = stripScope(bindAddr.getHostAddress());
        Log.i(TAG, "MT RTP allocated");

        /* Allocate a second pair for video when the incoming offer
         * had a video m-line. Sockets get owned by the video
         * imsmedia session on startMediaEngine; they close via
         * cleanup() alongside the audio sockets. */
        if (mRemoteVideo != null) {
            mRtpSocketVideo  = new DatagramSocket(new InetSocketAddress(bindAddr, 0));
            mRtcpSocketVideo = new DatagramSocket(new InetSocketAddress(bindAddr, 0));
            if (imsNet != null) {
                imsNet.bindSocket(mRtpSocketVideo);
                imsNet.bindSocket(mRtcpSocketVideo);
            }
            mRtpPortVideo  = mRtpSocketVideo.getLocalPort();
            mRtcpPortVideo = mRtcpSocketVideo.getLocalPort();
            Log.i(TAG, "MT video RTP allocated: " + mRtpPortVideo
                    + " RTCP:" + mRtcpPortVideo);
        }

        /* Hook ourselves as the call-session listener for the live
         * dialog. Same global-listener pattern MO uses; safe because
         * only one call is active. */
        CallSessionListener nativeListener = new org.hamelinports.ims.sip.SerialCallSessionListener(mCallbacks::post, HamelinPortsIncomingCallSession.this, new CallSessionListener() {
            @Override public void onModificationResult(long op, int status, int direction) { mHold.result(op, status, direction); }
            @Override public void onModificationRecovery(long op, int status) { mHold.recoveryStarted(op, status); }
            @Override public void onRemoteOffer(long op, byte[] sdp) { mHold.remoteOffer(op, sdp); }
            @Override public void onRemoteCommitted(long op, int direction) { mHold.remoteCommitted(op, direction); }
            @Override public void onNegotiatedDirection(int direction) { mHold.negotiated(direction); }
            @Override public void onNegotiatedVideoDirection(int direction) { mNegotiatedVideoDirection = direction & 3; startDeferredMediaIfReady(); }
            @Override public void onSessionFrozen(long generation) { mHold.frozenAcknowledged(generation); }
            @Override public void onProvisional(int code, String reason) { /* MT doesn't receive these */ }
            @Override public void onAnswerWithEvents(String remoteIp, int remoteRtpPort,
                    int remoteRtcpPort, int pt, int clockRate, String codecName, String fmtp,
                    int eventPt, int eventRate, int eventMask) {
                if (mCall.isTerminated()) return;
                onAnswer(remoteIp, remoteRtpPort, remoteRtcpPort, pt, clockRate, codecName, fmtp);
                if (mHold.sdp() != null) mHold.setSdp(
                        org.hamelinports.ims.call.SdpNegotiation.withTelephoneEvent(
                                mHold.sdp(), eventPt, eventRate, eventMask));
                if (mImsMedia != null) mImsMedia.setDtmfEventMask(eventMask);
            }
            @Override public void onAnswer(String remoteIp, int remoteRtpPort,
                                           int remoteRtcpPort, int pt,
                                           int clockRate, String codecName,
                                           String fmtp) {
                if (mCall.isTerminated()) return;
                if ("0.0.0.0".equals(remoteIp) && mRemote != null && !"0.0.0.0".equals(mRemote.ip)) return;
                mRemote = new RemoteAudio(remoteIp, remoteRtpPort, remoteRtcpPort, pt, clockRate, codecName, fmtp);
                if (mImsMedia != null) mImsMedia.setRemoteEndpoint(remoteIp, remoteRtpPort, remoteRtcpPort, pt, clockRate, codecName, fmtp);
                if (mHold.sdp() != null) mHold.setSdp(HamelinPortsCallSession.negotiatedAudioSdp(mHold.sdp(), pt, clockRate, codecName, fmtp));
            }
            @Override public void onAnswerVideo(String ip, int port, int rtcp, int payload, int rate, String codec, String fmtp) {
                if (mCall.isTerminated()) return;
                mRemoteVideo = new RemoteAudio(ip, port, rtcp, payload, rate, codec, fmtp);
                if (mImsMediaVideo != null) mImsMediaVideo.setRemoteEndpoint(ip, port, rtcp, payload, rate, codec, fmtp);
            }
            @Override public void onConnected(int code, String reason) {
                MtCallState.Action action = mCall.onConnected();
                Log.i(TAG, "MT onConnected (our 200 OK sent) -> " + action);
                if (action != MtCallState.Action.ESTABLISH) return;
                mState = ImsCallSessionImplBase.State.ESTABLISHED;
                mHold.established();
                if (mListener != null) {
                    mListener.callSessionInitiated(mProfile);
                }
                startMediaEngine();
            }
            @Override public void onTerminated(int reasonCode, String reason) {
                MtCallState.Action action = mCall.onTerminated();
                Log.i(TAG, "MT onTerminated");
                if (action != MtCallState.Action.TERMINATE) return;
                mState = ImsCallSessionImplBase.State.TERMINATED;
                cleanup();
                if (mListener != null) {
                    mListener.callSessionTerminated(new ImsReasonInfo(
                            reasonCode == 408 ? ImsReasonInfo.CODE_SIP_REQUEST_TIMEOUT
                                    : reasonCode == 4 ? ImsReasonInfo.CODE_USER_TERMINATED_BY_REMOTE
                                    : ImsReasonInfo.CODE_USER_TERMINATED, reasonCode, reason));
                }
            }
            @Override public void onFailure(int code, String reason) {
                MtCallState.Action action = mCall.onFailure(code);
                if (action == MtCallState.Action.REFUSE) {
                    Log.i(TAG, "MT onFailure with non-failure status");
                    return;
                }
                Log.i(TAG, "MT onFailure");
                if (action == MtCallState.Action.NONE) return;
                if (action == MtCallState.Action.END_DIALOG_AND_TERMINATE) {
                    mRegController.stack().endSession(mHold.token);
                }
                mState = ImsCallSessionImplBase.State.TERMINATED;
                cleanup();
                if (mListener != null) {
                    mListener.callSessionTerminated(new ImsReasonInfo(
                            ImsReasonInfo.CODE_LOCAL_CALL_DECLINE, code, reason));
                }
            }
        });
        if (!mRegController.stack().bindIncomingCall(mHold.token, mCallId, nativeListener)) throw new IllegalStateException("incoming session unavailable");
        mNativeBound = true;

        String sdp = buildAnswerSdp(localIp, mRtpPort, mRtcpPort, mRemote,
                mRemoteVideo, mRtpPortVideo, mRtcpPortVideo,
                mOriginalOffer == null ? null : org.hamelinports.ims.call.SdpNegotiation.decodeUtf8(mOriginalOffer));
        if (mCall.isTerminated()) { cleanup(); return; }
        mHold.setSdp(sdp);
        sdp = mHold.sdp();
        boolean ok = mRegController.stack().acceptIncomingCall(mCallId, sdp);
        Log.i(TAG, "MT accept: acceptIncomingCall ok=" + ok);
        if (!ok) {
            throw new IllegalStateException("native acceptIncomingCall returned false");
        }
    }

    private synchronized void startDeferredMediaIfReady() {
        if (!mMediaStartDeferred || mSrvccStarted || mRemote == null || mCall.isTerminated()) return;
        mMediaStartDeferred = false;
        startMediaEngine();
    }

    private synchronized void startMediaEngine() {
        if (mCall.isTerminated()) return;
        if (mSrvccStarted) { mMediaStartDeferred = true; return; }
        if (mImsMedia != null) return;
        if (mRtpSocket == null || mRtpSocket.isClosed()) {
            Log.w(TAG, "MT onConnected but RTP socket is closed");
            terminate(ImsReasonInfo.CODE_LOCAL_INTERNAL_ERROR);
            return;
        }
        // AudioManager mode is owned by Telecom: with
        // config_use_voip_mode_for_ims=true (HPS framework-overlay),
        // ImsPhoneConnection.audioModeIsVoip is true, Telecom enters
        // VoipCallFocusState directly on call activation, and the
        // global mode is MODE_IN_COMMUNICATION before this point.
        //
        // CommunicationRoute retains process ownership and headset preference.
        try {
            mImsMedia = new HamelinPortsImsMediaSession(mRegController.getContext(),
                    mRtpSocket, mRtcpSocket,
                    mRemote.ip, mRemote.rtpPort, mRemote.rtcpPort,
                    mRemote.payloadType, mRemote.clockRate,
                    mRemote.codecName, mRemote.fmtp);
            mImsMedia.start();

        } catch (Exception e) {
            Log.i(TAG, "MT imsmedia audio engine start failed");
        }
        CommunicationRoute.update(mRegController.getContext(), mHold.token, mHold.direction() != 0);
        /* MT C.5 — when the incoming offer carried video, open a
         * parallel SESSION_TYPE_VIDEO imsmedia session using the
         * sockets allocated in doAccept. No VideoCallProvider yet
         * on MT; surfaces will be wired by Telecom via
         * {@code getImsVideoCallProvider()} (C.5.x). */
        if (mRemoteVideo != null && mRtpSocketVideo != null
                && !mRtpSocketVideo.isClosed()) {
            try {
                int dir = android.telephony.imsmedia.RtpConfig.MEDIA_DIRECTION_SEND_RECEIVE;
                mImsMediaVideo = new HamelinPortsImsMediaVideoSession(
                        mRegController.getContext(),
                        mRtpSocketVideo, mRtcpSocketVideo,
                        mRemoteVideo.ip, mRemoteVideo.rtpPort, mRemoteVideo.rtcpPort,
                        mRemoteVideo.payloadType, mRemoteVideo.clockRate,
                        mRemoteVideo.codecName, mRemoteVideo.fmtp,
                        dir);
                mImsMediaVideo.start();

                Log.i(TAG, "MT imsmedia video session started");
            } catch (Exception e) {
                Log.i(TAG, "MT imsmedia video engine start failed");
            }
        }
            mHold.initialMedia( ok -> mCallbacks.post(() -> {
                synchronized (HamelinPortsIncomingCallSession.this) {
                    if (mCall.isTerminated()) return;
                    if (ok == CallHoldController.InitialMediaResult.FAILED) terminate(ImsReasonInfo.CODE_LOCAL_INTERNAL_ERROR);
                    else {
                        if (ok == CallHoldController.InitialMediaResult.UNCONFIRMED) Log.w(TAG, "Initial media confirmation timed out");
                        if (mCoordinator != null) mCallbacks.post(() -> mCoordinator.answerCompleted(HamelinPortsIncomingCallSession.this, true));
                    }
                }
            }));
    }

    private synchronized void cleanup() {
        if (mCleanedUp) return;
        mCleanedUp = true;
        mDeferredTerminateReason = null;
        mMediaStartDeferred = false;
        mNativeBound = false;
        mFrozenAccept = false;
        mFrozenActivation = null;
        mHold.end();
        if (mCoordinator != null) mCallbacks.post(() -> mCoordinator.answerCompleted(this, false));
        if (mImsMedia != null) { mImsMedia.stop(); mImsMedia = null; }
        if (mImsMediaVideo != null) { mImsMediaVideo.stop(); mImsMediaVideo = null; }
        if (mRtpSocket != null) { mRtpSocket.close(); mRtpSocket = null; }
        if (mRtcpSocket != null) { mRtcpSocket.close(); mRtcpSocket = null; }
        if (mRtpSocketVideo != null) { mRtpSocketVideo.close(); mRtpSocketVideo = null; }
        if (mRtcpSocketVideo != null) { mRtcpSocketVideo.close(); mRtcpSocketVideo = null; }
        // Release any communication-device pin we installed in
        // CommunicationRoute on MT. Same rationale as in
        // HamelinPortsCallSession.cleanup.
        CommunicationRoute.release(mRegController.getContext(), mHold.token);
        fireGoneOnce();
    }

    private synchronized void fireGoneOnce() {
        if (mGoneFired) return;
        mGoneFired = true;
        if (mOnGone != null) {
            mCallbacks.post(() -> { try { mOnGone.accept(this); } catch (Throwable ignored) {} });
        }
    }

    /** Map {@link ImsReasonInfo} reject code to a SIP response code
     *  per TS 24.229 §5.1.3. Mirrors ImsPhoneCallTracker's choices. */
    private static int mapRejectReasonToSip(int reason) {
        switch (reason) {
            case ImsReasonInfo.CODE_USER_DECLINE:
                return 603;  /* Decline */
            case ImsReasonInfo.CODE_SIP_USER_MARKED_UNWANTED:
                return 607;  /* Unwanted */
            case ImsReasonInfo.CODE_USER_IGNORE:
            case ImsReasonInfo.CODE_USER_TERMINATED_BY_REMOTE:
                return 480;  /* Temporarily Unavailable */
            default:
                return 486;  /* Busy Here — default framework "reject" */
        }
    }

    /** Build the SDP answer: mirror the offer's audio m-line and —
     *  when {@code video != null} — also the video m-line. RFC 3264
     *  §5.1 requires same m-line count + order in the answer. */
    private static String buildAnswerSdp(String localIp,
                                         int rtpPort, int rtcpPort,
                                         RemoteAudio remote,
                                         RemoteAudio video,
                                         int videoRtpPort, int videoRtcpPort, String offeredSdp) {
        String addrType = localIp.contains(":") ? "IP6" : "IP4";
        StringBuilder sb = new StringBuilder();
        sb.append("v=0\r\n");
        sb.append("o=- 1 1 IN ").append(addrType).append(" ").append(localIp).append("\r\n");
        sb.append("s=-\r\n");
        sb.append("c=IN ").append(addrType).append(" ").append(localIp).append("\r\n");
        sb.append("t=0 0\r\n");
        sb.append("m=audio ").append(rtpPort)
                .append(" RTP/AVP ").append(remote.payloadType).append("\r\n");
        sb.append("a=rtcp:").append(rtcpPort).append("\r\n");
        sb.append("a=rtpmap:").append(remote.payloadType).append(" ")
                .append(remote.codecName).append("/").append(remote.clockRate).append("\r\n");
        if (remote.fmtp != null && !remote.fmtp.isEmpty()) {
            sb.append("a=fmtp:").append(remote.payloadType).append(" ")
                    .append(remote.fmtp).append("\r\n");
        }
        sb.append("a=sendrecv\r\n");
        sb.append("a=ptime:20\r\n");
        sb.append("a=maxptime:240\r\n");
        if (video != null) {
            /* Mirror the offer's video codec + PT + fmtp so the peer
             * can match its transmit path. sendrecv for bidirectional
             * video — the ImsCallProfile direction annex can narrow
             * this later via re-INVITE (C.4). */
            sb.append("m=video ").append(videoRtpPort)
                    .append(" RTP/AVP ").append(video.payloadType).append("\r\n");
            sb.append("a=rtcp:").append(videoRtcpPort).append("\r\n");
            sb.append("a=rtpmap:").append(video.payloadType).append(" ")
                    .append(video.codecName).append("/").append(video.clockRate).append("\r\n");
            if (video.fmtp != null && !video.fmtp.isEmpty()) {
                sb.append("a=fmtp:").append(video.payloadType).append(" ")
                        .append(video.fmtp).append("\r\n");
            }
            sb.append("a=sendrecv\r\n");
        }
        return org.hamelinports.ims.call.SdpNegotiation.withAudioCodecAndEvents(sb.toString(),
                remote.payloadType, remote.clockRate, remote.codecName, remote.fmtp, offeredSdp);
    }

    private static String stripScope(String ip) {
        int i = ip.indexOf('%');
        return i > 0 ? ip.substring(0, i) : ip;
    }

    private InetAddress pickImsLocalIpv6(Network net) {
        if (net == null) return null;
        try {
            ConnectivityManager cm = mRegController.getContext()
                    .getSystemService(ConnectivityManager.class);
            LinkProperties lp = cm.getLinkProperties(net);
            if (lp == null) return null;
            for (LinkAddress la : lp.getLinkAddresses()) {
                InetAddress a = la.getAddress();
                if (a instanceof Inet6Address
                        && !a.isLinkLocalAddress()
                        && !a.isLoopbackAddress()) {
                    return a;
                }
            }
        } catch (Exception e) {
            Log.i(TAG, "pickImsLocalIpv6 failed");
        }
        return null;
    }
}
