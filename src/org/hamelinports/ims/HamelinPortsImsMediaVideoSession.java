// SPDX-License-Identifier: Apache-2.0
package org.hamelinports.ims;

import android.content.Context;
import android.os.Handler;
import android.os.Looper;
import android.telephony.AccessNetworkConstants.AccessNetworkType;
import android.telephony.imsmedia.ImsMediaManager;
import android.telephony.imsmedia.ImsMediaSession;
import android.telephony.imsmedia.ImsVideoSession;
import android.telephony.imsmedia.RtcpConfig;
import android.telephony.imsmedia.RtpConfig;
import android.telephony.imsmedia.VideoConfig;
import android.telephony.imsmedia.VideoSessionCallback;
import android.util.Log;
import android.view.Surface;

import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.concurrent.Executor;

/**
 * Video counterpart to {@link HamelinPortsImsMediaSession}. Opens a
 * {@link android.telephony.imsmedia.ImsMediaSession#SESSION_TYPE_VIDEO}
 * imsmedia session against the negotiated H.264 endpoint — one per
 * call, running in parallel with the audio session.
 *
 * <p>Phase C.2: opens the session and wires RTP/RTCP. The
 * camera/display surfaces are supplied lazily by
 * {@link HamelinPortsVideoCallProvider} in Phase C.3 — until then the
 * session runs with no surfaces (decoder output is discarded, no
 * encoded output is produced). That still exercises the RTP graph
 * which is the focus of C.2 wire-level debugging.
 */
public final class HamelinPortsImsMediaVideoSession {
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
    private int mDirection;
    private final int mDirectionLimit;
    private VideoConfig mConfig;
    private VideoConfig mSentConfig;
    private boolean mModifyInFlight;
    private boolean mDirectionUncertain;
    private long mGeneration;
    private final Handler mHandler = new Handler(Looper.getMainLooper());
    private Runnable mDirectionDeadline;
    private java.util.function.Consumer<Boolean> mDirectionResult;
    private boolean mInitialDirectionPending;
    private boolean mReplyDifferencesLogged;
    private boolean mUsageExpired;
    private ImsMediaManager mClosingManager;
    private Runnable mRetirementDeadline;
    private boolean mRetirementFailed;

    /** Keep the existing sockets while the next modify applies negotiated transport changes. */
    public synchronized void setRemoteEndpoint(String ip, int rtp, int rtcp, int payload,
            int rate, String codec, String fmtp) {
        mRemoteIp = ip;
        mRemoteRtpPort = rtp;
        mRemoteRtcpPort = rtcp;
        mPayloadType = payload;
        mClockRate = rate;
        mCodecName = codec;
        mFmtp = fmtp;
        mConfig = buildVideoConfig(mDirection);
    }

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
        int effective = direction & mDirectionLimit;
        mDirection = effective == 0 ? RtpConfig.MEDIA_DIRECTION_INACTIVE : effective;
        mDirectionResult = result;
        mInitialDirectionPending = !bounded;
        if (!mStartRequested || mRetirementFailed) { finishDirection(false); return; }
        if (bounded) {
            mDirectionDeadline = () -> { synchronized (HamelinPortsImsMediaVideoSession.this) {
                mDirectionUncertain = true;
                mUsageExpired = true;
                finishDirection(false);
            }};
            mHandler.postDelayed(mDirectionDeadline, 3500);
        }
        if (mClosingManager != null) return;
        if (mUsageExpired) { retireUsageForRetry(); return; }
        submitDirectionLocked();
    }

    private void retireUsageForRetry() {
        retireUsage(true);
    }

    private boolean retireUsage(boolean reopen) {
        ImsMediaManager previous = mManager;
        ImsVideoSession previousSession = mSession;
        mManager = null;
        mSession = null;
        mConnected = false;
        ++mGeneration;
        mModifyInFlight = false;
        mSentConfig = null;
        mDirectionUncertain = false;
        mClosingManager = previousSession == null ? null : previous;
        try {
            if (previousSession != null) {
                // Unbinding clears the service listener before its asynchronous close ACK.
                mRetirementDeadline = () -> { synchronized (HamelinPortsImsMediaVideoSession.this) {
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
        catch (RuntimeException e) { Log.w(TAG, "Video media release failed"); }
    }
    private void finishDirection(boolean success) {
        if (!success) {
            mModifyInFlight = false;
            mSentConfig = null;
            if (mStartRequested) mUsageExpired = true;
        }
        mInitialDirectionPending = false;
        java.util.function.Consumer<Boolean> callback = mDirectionResult;
        mDirectionResult = null;
        if (mDirectionDeadline != null) mHandler.removeCallbacks(mDirectionDeadline);
        mDirectionDeadline = null;
        if (callback != null) mExecutor.execute(() -> callback.accept(success));
    }

    private final Executor mExecutor;
    private ImsMediaManager mManager;
    private volatile boolean mConnected;
    private ImsVideoSession mSession;
    private volatile boolean mStartRequested;

    /* Latched surfaces from the VideoCallProvider, if any. Applied on
     * session open (or re-applied synchronously once available). */
    private Surface mPreviewSurface;
    private Surface mDisplaySurface;

    public HamelinPortsImsMediaVideoSession(Context context,
                                        DatagramSocket rtpSocket, DatagramSocket rtcpSocket,
                                        String remoteIp, int remoteRtpPort, int remoteRtcpPort,
                                        int payloadType, int clockRate,
                                        String codecName, String fmtp,
                                        int direction) {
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
        mDirection = direction;
        mDirectionLimit = direction & 3;

        mExecutor = mHandler::post;
    }

    public synchronized void start() {
        if (mManager != null || mClosingManager != null || mRetirementFailed) return;
        Log.i(TAG, "Video media binding, direction=" + directionName(mDirection));
        mStartRequested = true;
        final long generation = ++mGeneration;
        try {
            mManager = new ImsMediaManager(mContext, mExecutor, new ImsMediaManager.OnConnectedCallback() {
                @Override public void onConnected() {
                    Log.i(TAG, "VideoImsMediaManager: onConnected — ready");
                    synchronized (HamelinPortsImsMediaVideoSession.this) {
                        if (generation != mGeneration || !mStartRequested || mUsageExpired) return;
                        mConnected = true;
                        openVideoSessionLocked();
                    }
                }
                @Override public void onDisconnected() {
                    Log.w(TAG, "VideoImsMediaManager: onDisconnected");
                    synchronized (HamelinPortsImsMediaVideoSession.this) {
                        if (generation != mGeneration) return;
                        mConnected = false;
                        mSession = null;
                        mModifyInFlight = false;
                        finishDirection(false);
                    }
                }
            });
        } catch (Throwable t) {
            Log.i(TAG, "VideoImsMediaManager bind failed");
            mManager = null;
            finishDirection(false);
        }
    }

    public synchronized void stop() {
        mStartRequested = false;
        ++mGeneration;
        finishDirection(false);
        mModifyInFlight = false;
        mDirectionUncertain = false;
        mUsageExpired = false;
        cancelRetirementDeadline();
        releaseManager(mClosingManager);
        mClosingManager = null;
        mRetirementFailed = false;
        if (mSession != null) {
            try { mManager.closeSession(mSession); }
            catch (Throwable t) { Log.i(TAG, "video closeSession failed"); }
            mSession = null;
        }
        if (mManager != null) {
            try { mManager.release(); }
            catch (Throwable t) { Log.i(TAG, "video release failed"); }
            mManager = null;
        }
        mPreviewSurface = null;
        mDisplaySurface = null;
    }

    /** Wire the camera preview surface. Safe to call any time — if
     *  the session isn't open yet we latch it and apply on
     *  onOpenSessionSuccess. Called from
     *  {@link HamelinPortsVideoCallProvider} (Phase C.3). */
    public synchronized void setPreviewSurface(Surface s) {
        mPreviewSurface = s;
        if (mSession != null && s != null) {
            Log.i(TAG, "video setPreviewSurface (session live)");
            try { mSession.setPreviewSurface(s); }
            catch (Throwable t) { Log.i(TAG, "setPreviewSurface threw"); }
        } else {
            Log.i(TAG, "video setPreviewSurface latched (session="
                    + (mSession != null) + ")");
        }
    }

    public synchronized void setDisplaySurface(Surface s) {
        mDisplaySurface = s;
        if (mSession != null && s != null) {
            Log.i(TAG, "video setDisplaySurface (session live)");
            try { mSession.setDisplaySurface(s); }
            catch (Throwable t) { Log.i(TAG, "setDisplaySurface threw"); }
        } else {
            Log.i(TAG, "video setDisplaySurface latched (session="
                    + (mSession != null) + ")");
        }
    }

    private void openVideoSessionLocked() {
        if (!mStartRequested || mManager == null || mUsageExpired) return;
        if (mSession != null) return;

        final VideoConfig video = buildVideoConfig(RtpConfig.MEDIA_DIRECTION_INACTIVE);
        if (video == null) { finishDirection(false); return; }
        final ImsMediaManager manager = mManager;
        final long generation = mGeneration;
        try { manager.openSession(mRtpSocket, mRtcpSocket,
                ImsMediaSession.SESSION_TYPE_VIDEO, video, mExecutor,
                new VideoSessionCallback() {
                    @Override public void onOpenSessionSuccess(ImsMediaSession session) {
                        synchronized (HamelinPortsImsMediaVideoSession.this) {
                            if (!mStartRequested || mManager != manager || generation != mGeneration || mUsageExpired) {
                                try { manager.closeSession(session); } catch (Throwable ignored) {}
                                return;
                            }
                            if (!(session instanceof ImsVideoSession)) { finishDirection(false); return; }
                            mSession = (ImsVideoSession) session;
                            submitDirectionLocked();
                            if (mPreviewSurface != null) {
                                try { mSession.setPreviewSurface(mPreviewSurface); } catch (Throwable ignored) {}
                            }
                            if (mDisplaySurface != null) {
                                try { mSession.setDisplaySurface(mDisplaySurface); } catch (Throwable ignored) {}
                            }
                        }
                    }
                    @Override public void onOpenSessionFailure(int error) {
                        synchronized (HamelinPortsImsMediaVideoSession.this) {
                            if (mManager == manager && generation == mGeneration) finishDirection(false);
                        }
                    }
                    @Override public void onSessionClosed() {
                        synchronized (HamelinPortsImsMediaVideoSession.this) {
                            if (mClosingManager == manager) {
                                cancelRetirementDeadline();
                                mClosingManager = null;
                                releaseManager(manager);
                                if (mStartRequested && mDirectionResult != null) {
                                    mUsageExpired = false;
                                    start();
                                }
                            } else if (mManager == manager && generation == mGeneration) {
                                mSession = null;
                                mModifyInFlight = false;
                                mSentConfig = null;
                                finishDirection(false);
                            }
                        }
                    }
                    @Override public void onModifySessionResponse(VideoConfig config, int result) {
                        synchronized (HamelinPortsImsMediaVideoSession.this) {
                            if (!mStartRequested || mManager != manager || generation != mGeneration || mUsageExpired || mDirectionUncertain
                                    || !mModifyInFlight || mSentConfig == null) return;
                            VideoConfig sent = mSentConfig;
                            mModifyInFlight = false;
                            mSentConfig = null;
                            if (!mReplyDifferencesLogged) {
                                String fields = MediaConfigDifferences.between(sent, config);
                                if (!fields.isEmpty()) {
                                    mReplyDifferencesLogged = true;
                                    Log.w(TAG, "Video media reply fields=" + fields);
                                }
                            }
                            if (result != ImsMediaSession.RESULT_SUCCESS || config == null
                                    || config.getMediaDirection() != sent.getMediaDirection()) {
                                mUsageExpired = true;
                                finishDirection(false);
                                return;
                            }
                            mConfig = buildVideoConfig(mDirection);
                            if (mConfig != null && !mConfig.equals(sent)) submitDirectionLocked();
                            else finishDirection(mConfig != null);
                        }
                    }
                }); } catch (RuntimeException e) { finishDirection(false); }
    }

    private void submitDirectionLocked() {
        if (mSession == null || mModifyInFlight || mDirectionUncertain) return;
        mConfig = buildVideoConfig(mDirection);
        if (mConfig == null) { finishDirection(false); return; }
        mSentConfig = mConfig;
        mModifyInFlight = true;
        try { mSession.modifySession(mSentConfig); }
        catch (RuntimeException e) { mModifyInFlight = false; finishDirection(false); }
    }

    private VideoConfig buildVideoConfig(int direction) {
        /* Parse resolution hints from fmtp if present (imageattr /
         * max-fs). GSMA PRD IR.94 §6.2.1 default is 480p (640x480)
         * at 30fps for the common MMTel-video profile. Carrier may
         * cap below this via max-mbps; we start at 480p and let
         * imsmedia renegotiate down on QoS feedback. */
        int width  = 640;
        int height = 480;
        int fps    = 30;
        int bitrateKbps = 384;

        final RtcpConfig rtcp = new RtcpConfig.Builder()
                .setCanonicalName("lineageims-video")
                .setTransmitPort(mRemoteRtcpPort)
                .setIntervalSec(5)
                .setRtcpXrBlockTypes(RtcpConfig.FLAG_RTCPXR_NONE)
                .build();

        final InetAddress remote;
        try {
            remote = InetAddress.getByName(stripZoneId(mRemoteIp));
        } catch (Exception e) {
            Log.i(TAG, "video bad remote IP");
            return null;
        }

        final VideoConfig video = new VideoConfig.Builder()
                .setMediaDirection(direction)
                .setAccessNetwork(AccessNetworkType.EUTRAN)
                .setRemoteRtpAddress(new InetSocketAddress(remote, mRemoteRtpPort))
                .setRtcpConfig(rtcp)
                .setDscp((byte) 0)
                .setRxPayloadTypeNumber((byte) mPayloadType)
                .setTxPayloadTypeNumber((byte) mPayloadType)
                .setSamplingRateKHz((byte) (mClockRate / 1000))
                .setCodecType(VideoConfig.VIDEO_CODEC_AVC)
                .setVideoMode(VideoConfig.VIDEO_MODE_RECORDING)
                .setResolutionWidth(width)
                .setResolutionHeight(height)
                .setFramerate(fps)
                .setBitrate(bitrateKbps)
                .build();
        return video;
    }

    private static String stripZoneId(String ip) {
        if (ip == null) return null;
        int pct = ip.indexOf('%');
        return pct > 0 ? ip.substring(0, pct) : ip;
    }

    private static String directionName(int d) {
        switch (d) {
            case RtpConfig.MEDIA_DIRECTION_SEND_RECEIVE: return "SENDRECV";
            case RtpConfig.MEDIA_DIRECTION_SEND_ONLY:    return "SENDONLY";
            case RtpConfig.MEDIA_DIRECTION_RECEIVE_ONLY: return "RECVONLY";
            case RtpConfig.MEDIA_DIRECTION_INACTIVE:     return "INACTIVE";
            case RtpConfig.MEDIA_DIRECTION_NO_FLOW:      return "NOFLOW";
            default:                                      return "?(" + d + ")";
        }
    }
}
