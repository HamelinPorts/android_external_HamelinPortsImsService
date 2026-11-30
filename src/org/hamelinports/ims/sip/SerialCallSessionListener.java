package org.hamelinports.ims.sip;

import java.util.concurrent.Executor;

/** Native callbacks join the same lifecycle lock as framework requests. */
public final class SerialCallSessionListener implements CallSessionListener {
    private final Executor executor;
    private final Object lock;
    private final CallSessionListener listener;
    public SerialCallSessionListener(Executor executor, Object lock, CallSessionListener listener) {
        this.executor = executor;
        this.lock = lock;
        this.listener = listener;
    }
    private void post(Runnable callback) {
        executor.execute(() -> {
            try { synchronized (lock) { callback.run(); } }
            catch (RuntimeException ignored) { }
        });
    }
    public void onProvisional(int code, String reason) { post(() -> listener.onProvisional(code, reason)); }
    public void onConnected(int code, String reason) { post(() -> listener.onConnected(code, reason)); }
    public void onTerminated(int code, String reason) { post(() -> listener.onTerminated(code, reason)); }
    public void onFailure(int code, String reason) { post(() -> listener.onFailure(code, reason)); }
    public void onAnswer(String ip, int rtp, int rtcp, int pt, int rate, String codec, String fmtp) {
        post(() -> listener.onAnswer(ip, rtp, rtcp, pt, rate, codec, fmtp));
    }
    public void onAnswerWithEvents(String ip, int rtp, int rtcp, int pt, int rate,
            String codec, String fmtp, int eventPt, int eventRate, int eventMask) {
        post(() -> listener.onAnswerWithEvents(ip, rtp, rtcp, pt, rate, codec, fmtp,
                eventPt, eventRate, eventMask));
    }
    public void onAnswerVideo(String ip, int rtp, int rtcp, int pt, int rate, String codec, String fmtp) {
        post(() -> listener.onAnswerVideo(ip, rtp, rtcp, pt, rate, codec, fmtp));
    }
    public void onRemoteReinvite(String ip, int rtp, int rtcp, int pt, int rate, String codec,
            String fmtp, String vip, int vrtp, int vrtcp, int vpt, int vrate, String vcodec, String vfmtp) {
        post(() -> listener.onRemoteReinvite(ip, rtp, rtcp, pt, rate, codec, fmtp,
                vip, vrtp, vrtcp, vpt, vrate, vcodec, vfmtp));
    }
    public void onModificationResult(long op, int status, int direction) {
        post(() -> listener.onModificationResult(op, status, direction));
    }
    public void onModificationRecovery(long op, int status) { post(() -> listener.onModificationRecovery(op, status)); }
    public void onRemoteOffer(long op, byte[] sdp) {
        byte[] captured = sdp == null ? null : sdp.clone();
        post(() -> listener.onRemoteOffer(op, captured));
    }
    public void onRemoteCommitted(long op, int direction) {
        post(() -> listener.onRemoteCommitted(op, direction));
    }
    public void onNegotiatedDirection(int direction) { post(() -> listener.onNegotiatedDirection(direction)); }
    public void onNegotiatedVideoDirection(int direction) { post(() -> listener.onNegotiatedVideoDirection(direction)); }
    public void onSessionFrozen(long generation) { post(() -> listener.onSessionFrozen(generation)); }
}
