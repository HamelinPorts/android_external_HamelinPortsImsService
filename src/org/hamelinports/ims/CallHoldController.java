package org.hamelinports.ims;

import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.util.Log;
import android.telephony.ims.ImsCallProfile;
import android.telephony.ims.ImsCallSessionListener;
import android.telephony.ims.ImsReasonInfo;
import android.telephony.ims.ImsStreamMediaProfile;
import org.hamelinports.ims.call.CallModification;
import org.hamelinports.ims.call.DirectionSdp;
import org.hamelinports.ims.call.SdpNegotiation;
import org.hamelinports.ims.sip.CallSessionListener;
import org.hamelinports.ims.sip.HamelinPortsSipStack;
import java.util.function.Consumer;

/** Called under the owning session's lifecycle lock. SIP success waits for media success. */
final class CallHoldController {
    enum InitialMediaResult { APPLIED, FAILED, UNCONFIRMED }
    interface Host {
        HamelinPortsSipStack stack();
        ImsCallProfile profile();
        ImsCallSessionListener listener();
        void applyDirection(int direction, Consumer<Boolean> result);
        default void applyInitialDirection(int direction, Consumer<Boolean> result) { applyDirection(direction, result); }
        default void expireInitialDirection() {}
        default boolean fenceMediaForRecovery() { return false; }
        default String localSdpForRemoteOffer(String offer, String local) { return local; }
        default void remoteMediaApplied() {}
        void updateRoute(int direction);
        boolean hasNativeSession();
        default boolean hasMediaSession() { return true; }
        void mediaFailure();
        default void remoteOperationTimeout() { mediaFailure(); }
    }
    final long token = CallModification.nextToken();
    private final Host host;
    private final Object lock;
    private final Handler handler = new Handler(Looper.getMainLooper());
    private String sdp;
    private long version = 1;
    private boolean established, ended, frozen, allowed;
    private volatile boolean held;
    private boolean remoteHeld;
    private int direction = 3;
    private int lastNegotiatedDirection = 3;
    private CallModification pending;
    private Consumer<Boolean> completion;
    private Runnable deadline;
    private boolean applying;
    private boolean mediaApplying;
    private Integer deferredDirection;
    private boolean videoChange;
    private String offeredSdp;
    private boolean priorHeld;
    private boolean mediaRecovery;
    private Runnable recoveryDeadline;
    private final java.util.List<Runnable> readyWaiters = new java.util.ArrayList<>();
    private long remoteOperation;
    private Runnable remoteDeadline;
    private long remoteDeadlineGeneration;
    private int remoteDirection;
    private boolean deferredRemoteNotification;
    private boolean frozenAcknowledged;
    private Runnable frozenWaiter;
    private long freezeGeneration;
    private long deferredRemoteOperation;
    private int deferredRemoteNegotiated;
    private String remoteTemplate;
    private Runnable initialMediaDeadline;
    private boolean committedMediaApplying;
    private DeferredOffer deferredOffer;

    private enum DeferredOfferReason { COMMITTED_MEDIA_APPLY, DRAINED, FROZEN, ENDED, EXPIRED }

    private static void logDeferredOffer(DeferredOfferReason reason, long durationMs) {
        Log.i("HamelinPortsIms", "reason=" + reason + " durationMs=" + durationMs);
    }

    private static final class DeferredOffer {
        final long startedMs = SystemClock.elapsedRealtime();
        final long operation;
        final String sdp;
        final Consumer<String> accepted;
        Runnable deadline;
        DeferredOffer(long operation, String sdp, Consumer<String> accepted) {
            this.operation = operation;
            this.sdp = sdp;
            this.accepted = accepted;
        }
    }

    CallHoldController(Host host, Object lock) { this.host = host; this.lock = lock; }
    void setAllowed(boolean value) { allowed = value; }
    boolean held() { return held; }
    boolean canSendDtmf() {
        return established && !ended && !held && ready() && (direction & 1) != 0;
    }
    void setSdp(String value) { sdp = origin(value); }
    private String origin(String value) {
        for (String line : value.split("\\r?\\n")) {
            if (!line.startsWith("o=")) continue;
            String[] fields = line.split(" +");
            if (fields.length != 6) throw new IllegalArgumentException("invalid origin");
            try { version = Math.max(version, Long.parseLong(fields[2])); }
            catch (NumberFormatException e) { throw new IllegalArgumentException("invalid origin"); }
            fields[1] = Long.toString(token);
            return value.replace(line, String.join(" ", fields));
        }
        throw new IllegalArgumentException("missing origin");
    }
    String sdp() { return sdp; }
    void established() { established = true; }
    void initialMedia(Consumer<InitialMediaResult> result) {
        apply(direction & (held ? 0 : 3), success -> result.accept(success
                ? InitialMediaResult.APPLIED : InitialMediaResult.FAILED), true,
                () -> result.accept(InitialMediaResult.UNCONFIRMED));
    }
    int direction() { return direction; }
    void negotiated(int value) {
        if (ended) return;
        lastNegotiatedDirection = value & 3;
        direction = lastNegotiatedDirection & (held ? 0 : 3);
        if (established && !frozen) restoreDirection();
    }
    void freeze(boolean value) {
        boolean wasFrozen = frozen;
        frozenAcknowledged = false;
        frozenWaiter = null;
        frozen = value;
        if (value) clearDeferredOffer(true, DeferredOfferReason.FROZEN);
        long generation = ++freezeGeneration;
        boolean queued = host.hasNativeSession() && host.stack().freezeSession(token, generation, value);
        // Native commit delivery is deferred during SRVCC; do not time out an ACK
        // that native has already received but cannot deliver until thaw.
        if (value) cancelRemoteDeadline();
        else if (wasFrozen && !ended && remoteOperation != 0) startRemoteDeadline(remoteOperation);
        if (value && !queued) frozenAcknowledged(generation);
        if (value) cancel(487);
        else if (established && !ended) restoreDirection();
        if (value && recoveryDeadline != null) handler.removeCallbacks(recoveryDeadline);
        if (value) recoveryDeadline = null;
        if (!value && mediaRecovery) startRecoveryDeadline();
        notifyReady();
    }
    void whenReady(Runnable callback) {
        if (ready()) callback.run();
        else readyWaiters.add(callback);
    }
    private boolean ready() {
        // A missing media wrapper cannot become ready later without another session event.
        // Release the waiter so holdForSwap can fail immediately through request's media guard.
        return ended || (!frozen && !mediaApplying && !mediaRecovery && pending == null
                && remoteOperation == 0 && deferredRemoteOperation == 0 && deferredDirection == null
                && deferredOffer == null);
    }
    private void notifyReady() {
        if (!ready()) return;
        java.util.List<Runnable> callbacks = new java.util.ArrayList<>(readyWaiters);
        readyWaiters.clear();
        for (Runnable callback : callbacks) callback.run();
    }
    void whenFrozen(Runnable callback) {
        if (frozenAcknowledged) callback.run();
        else frozenWaiter = callback;
    }
    void frozenAcknowledged(long generation) {
        if (!frozen || ended || generation != freezeGeneration) return;
        frozenAcknowledged = true;
        Runnable callback = frozenWaiter;
        frozenWaiter = null;
        if (callback != null) callback.run();
    }
    private void restoreDirection() {
        if (!host.hasMediaSession()) return;
        if (mediaApplying) { deferredDirection = direction; return; }
        apply(direction, success -> {
            if (!success) host.mediaFailure();
            else if (deferredRemoteNotification) {
                deferredRemoteNotification = false;
                notifyRemoteTransition();
            }
        });
    }
    void end() {
        ended = true;
        established = false;
        clearDeferredOffer(false, DeferredOfferReason.ENDED);
        committedMediaApplying = false;
        clearRemoteOperation();
        if (initialMediaDeadline != null) handler.removeCallbacks(initialMediaDeadline);
        initialMediaDeadline = null;
        if (recoveryDeadline != null) handler.removeCallbacks(recoveryDeadline);
        recoveryDeadline = null;
        mediaRecovery = false;
        cancel(487);
        notifyReady();
    }
    private void cancelRemoteDeadline() {
        ++remoteDeadlineGeneration;
        if (remoteDeadline != null) handler.removeCallbacks(remoteDeadline);
        remoteDeadline = null;
    }
    private void clearRemoteOperation() {
        cancelRemoteDeadline();
        remoteOperation = 0;
        deferredRemoteOperation = 0;
        remoteTemplate = null;
    }
    private void startRemoteDeadline(long operation) {
        cancelRemoteDeadline();
        long generation = remoteDeadlineGeneration;
        remoteDeadline = () -> { synchronized (lock) {
            if (ended || remoteOperation != operation || remoteDeadline == null
                    || remoteDeadlineGeneration != generation) return;
            // The native ACK timer normally settles this first. Fence uncertain media
            // and end locally even if the native command queue no longer progresses.
            direction = 0;
            end();
            try { host.fenceMediaForRecovery(); } catch (RuntimeException ignored) { }
            host.remoteOperationTimeout();
        }};
        handler.postDelayed(remoteDeadline, 34000);
    }
    private ImsReasonInfo failure(int status) {
        int reason = status == 408 ? ImsReasonInfo.CODE_SIP_REQUEST_TIMEOUT
                : status == 488 ? ImsReasonInfo.CODE_SIP_NOT_ACCEPTABLE
                : status == 503 ? ImsReasonInfo.CODE_SIP_SERVICE_UNAVAILABLE
                : status >= 500 ? ImsReasonInfo.CODE_SIP_SERVER_ERROR
                : ImsReasonInfo.CODE_LOCAL_ILLEGAL_STATE;
        return new ImsReasonInfo(reason, status, "Media modification failed");
    }
    void request(boolean hold, Consumer<Boolean> result) {
        if (!allowed || !established || ended || frozen || !host.hasMediaSession() || mediaRecovery || pending != null || mediaApplying || remoteOperation != 0
                || sdp == null || held == hold) {
            notifyFailure(hold, !host.hasMediaSession() || pending != null || mediaApplying || remoteOperation != 0 ? 491 : 0);
            if (result != null) result.accept(false);
            return;
        }
        pending = new CallModification(hold);
        priorHeld = held;
        applying = false;
        videoChange = false;
        completion = result;
        CallModification op = pending;
        String offer = DirectionSdp.withDirection(sdp, hold ? 0 : 3, ++version);
        begin(op, offer);
    }
    void requestVideo(String offer, Consumer<Boolean> result) {
        if (!established || ended || frozen || !host.hasMediaSession() || mediaRecovery || pending != null || mediaApplying || remoteOperation != 0 || held) {
            result.accept(false);
            return;
        }
        pending = new CallModification(held);
        priorHeld = held;
        applying = false;
        videoChange = true;
        completion = result;
        begin(pending, DirectionSdp.withDirection(origin(offer), direction, ++version));
    }
    private void begin(CallModification op, String offer) {
        offeredSdp = offer;
        deadline = () -> { synchronized (lock) {
            if (pending != op || op.isComplete()) return;
            host.stack().cancelModification(token, op.token);
            finish(op, false, 408);
            // Keep the operation reserved until DUM reconciles its outstanding offer.
        }};
        handler.postDelayed(deadline, 4200);
        if (!host.stack().modifySession(token, op.token, offer)) {
            finish(op, false, 500);
            pending = null;
            notifyReady();
        }
    }
    private void notifyFailure(boolean hold, int status) {
        ImsCallSessionListener listener = host.listener();
        if (listener == null) return;
        try {
            if (hold) listener.callSessionHoldFailed(failure(status));
            else listener.callSessionResumeFailed(failure(status));
        } catch (RuntimeException ignored) { }
    }
    private void finish(CallModification op, boolean success, int status) {
        if (!op.complete()) return;
        if (deadline != null) handler.removeCallbacks(deadline);
        Consumer<Boolean> done = completion;
        completion = null;
        if (success) {
            held = op.hold;
            ImsCallSessionListener listener = host.listener();
            if (listener != null) {
                if (!videoChange) {
                    try {
                        if (held) listener.callSessionHeld(host.profile());
                        else listener.callSessionResumed(host.profile());
                    } catch (RuntimeException ignored) { }
                }
            }
        } else if (!videoChange) notifyFailure(op.hold, status);
        if (done != null) done.accept(success);
    }
    private void cancel(int status) {
        if (pending == null) return;
        host.stack().cancelModification(token, pending.token);
        finish(pending, false, status);
    }
    void result(long operation, int status, int negotiated) {
        CallModification op = pending;
        if (op == null || op.token != operation || applying) return;
        if (status < 200 || status >= 300) {
            if (mediaRecovery && status != 408) { host.mediaFailure(); return; }
            int previousDirection = direction;
            held = priorHeld;
            direction = lastNegotiatedDirection & (held ? 0 : 3);
            finish(op, false, status);
            pending = null;
            if (direction != previousDirection && established && !frozen) restoreDirection();
            completeRecoveryIfReady();
            notifyReady();
            return;
        }
        cancelSipDeadline();
        if (ended) { pending = null; return; }
        if (!op.isComplete() || frozen) held = op.hold;
        lastNegotiatedDirection = negotiated & 3;
        direction = lastNegotiatedDirection & (held ? 0 : 3);
        if (frozen) return;
        if (op.isComplete()) { restoreDirection(); return; }
        applying = true;
        int effective = negotiated & (op.hold ? 0 : 3);
        apply(effective, success -> {
            if (ended) return;
            if (success) {
                held = op.hold;
                if (videoChange) sdp = offeredSdp;
                finish(op, true, status);
                pending = null;
            } else {
                startRecovery(op, 500, true);
            }
        });
    }
    private void cancelSipDeadline() {
        if (deadline != null) handler.removeCallbacks(deadline);
        deadline = null;
    }
    void recoveryStarted(long operation, int status) {
        if (ended || pending == null || pending.token != operation) return;
        cancelSipDeadline();
        startRecovery(pending, status, false);
    }
    private void startRecovery(CallModification op, int status, boolean requestNative) {
        if (ended || mediaRecovery) return;
        mediaRecovery = true;
        applying = false;
        held = priorHeld;
        direction = 0;
        boolean fenced = host.fenceMediaForRecovery();
        finish(op, false, status);
        if (!fenced || (requestNative && !host.stack().recoverModification(token, op.token))) {
            host.mediaFailure();
            return;
        }
        startRecoveryDeadline();
    }
    private void startRecoveryDeadline() {
        if (frozen || ended || recoveryDeadline != null) return;
        recoveryDeadline = () -> { synchronized (lock) {
            recoveryDeadline = null;
            if (!ended && mediaRecovery) host.mediaFailure();
        }};
        handler.postDelayed(recoveryDeadline, 8000);
    }
    private void completeRecoveryIfReady() {
        if (!mediaRecovery || pending != null || mediaApplying
                || deferredDirection != null || deferredRemoteOperation != 0) return;
        mediaRecovery = false;
        if (recoveryDeadline != null) handler.removeCallbacks(recoveryDeadline);
        recoveryDeadline = null;
    }
    private void apply(int value, Consumer<Boolean> result) {
        apply(value, result, false);
    }
    private void apply(int value, Consumer<Boolean> result, boolean initial) {
        apply(value, result, initial, () -> {});
    }
    private void apply(int value, Consumer<Boolean> result, boolean initial, Runnable unconfirmed) {
        if (mediaApplying) { result.accept(false); return; }
        mediaApplying = true;
        java.util.concurrent.atomic.AtomicBoolean completed = new java.util.concurrent.atomic.AtomicBoolean();
        Consumer<Boolean> applied = success -> { synchronized (lock) {
            if (!completed.compareAndSet(false, true)) return;
            if (initial && initialMediaDeadline != null) handler.removeCallbacks(initialMediaDeadline);
            if (initial) initialMediaDeadline = null;
            mediaApplying = false;
            if (ended) return;
            if (success) {
                direction = value;
                if (!frozen) host.updateRoute(value);
                ImsStreamMediaProfile media = host.profile().getMediaProfile();
                if (media != null) media.mAudioDirection = value == 0
                        ? ImsStreamMediaProfile.DIRECTION_INACTIVE
                        : value == 1 ? ImsStreamMediaProfile.DIRECTION_SEND
                        : value == 2 ? ImsStreamMediaProfile.DIRECTION_RECEIVE
                        : ImsStreamMediaProfile.DIRECTION_SEND_RECEIVE;
            }
            result.accept(success);
            drainDeferredMedia();
        }};
        if (initial) {
            initialMediaDeadline = () -> { synchronized (lock) {
                if (!completed.compareAndSet(false, true) || ended) return;
                initialMediaDeadline = null;
                host.expireInitialDirection();
                mediaApplying = false;
                unconfirmed.run();
                drainDeferredMedia();
            }};
            handler.postDelayed(initialMediaDeadline, 10000);
        }
        try {
            if (initial) host.applyInitialDirection(value, applied);
            else host.applyDirection(value, applied);
        } catch (RuntimeException e) { applied.accept(false); }
    }
    private void drainDeferredMedia() {
        if (deferredRemoteOperation != 0 && !ended) {
            long operation = deferredRemoteOperation;
            int negotiated = deferredRemoteNegotiated;
            deferredRemoteOperation = 0;
            remoteCommitted(operation, negotiated);
        } else if (deferredDirection != null && !ended && !frozen) {
            direction = deferredDirection;
            deferredDirection = null;
            restoreDirection();
        }
        if (deferredOffer != null && !mediaApplying && !ended) {
            DeferredOffer next = deferredOffer;
            clearDeferredOffer(false, DeferredOfferReason.DRAINED);
            remoteOffer(next.operation, next.sdp, next.accepted);
        }
        completeRecoveryIfReady();
        notifyReady();
    }
    private void clearDeferredOffer(boolean reject, DeferredOfferReason reason) {
        DeferredOffer next = deferredOffer;
        deferredOffer = null;
        if (next == null) return;
        logDeferredOffer(reason, SystemClock.elapsedRealtime() - next.startedMs);
        handler.removeCallbacks(next.deadline);
        if (reject) host.stack().rejectSessionOffer(token, next.operation, 488);
    }
    boolean remoteOffer(long operation, byte[] offer) { return remoteOffer(operation, offer, ignored -> {}); }
    boolean remoteOffer(long operation, byte[] offer, Consumer<String> accepted) {
        try {
            String decoded = SdpNegotiation.decodeUtf8(offer);
            return remoteOffer(operation, decoded, accepted);
        } catch (java.nio.charset.CharacterCodingException e) {
            host.stack().rejectSessionOffer(token, operation, 488);
            return false;
        }
    }
    boolean remoteOffer(long operation, String offer) {
        return remoteOffer(operation, offer, ignored -> {});
    }
    private boolean remoteOffer(long operation, String offer, Consumer<String> accepted) {
        if (operation == 0) {
            host.stack().rejectSessionOffer(token, operation, 488);
            return false;
        }
        // The preceding remote INVITE has already received 200/ACK. Waiting for
        // its bounded media apply is not an outgoing SIP offer/glare condition.
        // DUM owns this new pending INVITE and rejects any further overlap with
        // 500/Retry-After until we answer it. Never defer a genuine local offer.
        if (committedMediaApplying && mediaApplying && deferredOffer == null
                && !ended && !frozen && host.hasMediaSession() && !mediaRecovery
                && pending == null && sdp != null) {
            DeferredOffer next = new DeferredOffer(operation, offer, accepted);
            deferredOffer = next;
            logDeferredOffer(DeferredOfferReason.COMMITTED_MEDIA_APPLY, 0);
            next.deadline = () -> { synchronized (lock) {
                if (deferredOffer != next) return;
                clearDeferredOffer(true, DeferredOfferReason.EXPIRED);
                notifyReady();
            }};
            // Audio and video each have a 3.5 s media-apply deadline.
            handler.postDelayed(next.deadline, 8000);
            return true;
        }
        if (ended || frozen || !host.hasMediaSession() || mediaRecovery || pending != null || mediaApplying || remoteOperation != 0 || sdp == null) {
            host.stack().rejectSessionOffer(token, operation, 491);
            return false;
        }
        try {
            remoteDirection = DirectionSdp.reverse(DirectionSdp.audioDirection(offer));
            String local = host.localSdpForRemoteOffer(offer, sdp);
            String negotiatedTemplate = SdpNegotiation.localTemplate(local, offer);
            SdpNegotiation.telephoneEvent(negotiatedTemplate);
            remoteOperation = operation;
            remoteTemplate = negotiatedTemplate;
            String answer = DirectionSdp.withDirection(negotiatedTemplate, held ? 0 : remoteDirection, ++version);
            answer = DirectionSdp.remoteVideoDirection(answer, negotiatedTemplate, offer, held);
            if (offer.matches("(?s).*m=audio 0 +.*")) answer = answer.replaceAll("m=audio [0-9]+ ", "m=audio 0 ");
            startRemoteDeadline(operation);
            if (!host.stack().answerSession(token, operation, answer)) { clearRemoteOperation(); notifyReady(); return false; }
            accepted.accept(offer);
            return true;
        } catch (IllegalArgumentException e) {
            clearRemoteOperation();
            host.stack().answerSession(token, operation, "");
            notifyReady();
            return false;
        }
    }
    void remoteCommitted(long operation, int negotiated) {
        if (remoteOperation == operation && !ended) cancelRemoteDeadline();
        if (remoteOperation != operation || ended || mediaApplying) {
            if (remoteOperation == operation && !ended && mediaApplying) {
                deferredRemoteOperation = operation;
                deferredRemoteNegotiated = negotiated;
            }
            return;
        }
        boolean wasRemoteHeld = remoteHeld;
        if (remoteTemplate != null) sdp = origin(remoteTemplate);
        remoteHeld = remoteDirection != 3;
        lastNegotiatedDirection = negotiated & 3;
        direction = lastNegotiatedDirection & (held ? 0 : 3);
        if (frozen) {
            deferredRemoteNotification |= wasRemoteHeld != remoteHeld;
            remoteOperation = 0;
            notifyReady();
            return;
        }
        committedMediaApplying = true;
        apply(negotiated & (held ? 0 : 3), success -> {
            committedMediaApplying = false;
            remoteOperation = 0;
            if (!success) { host.mediaFailure(); return; }
            host.remoteMediaApplied();
            if (wasRemoteHeld == remoteHeld) return;
            notifyRemoteTransition();
        });
    }
    private void notifyRemoteTransition() {
        ImsCallSessionListener listener = host.listener();
        if (listener == null) return;
        try {
            if (remoteHeld) listener.callSessionHoldReceived(host.profile());
            else listener.callSessionResumeReceived(host.profile());
        } catch (RuntimeException ignored) { }
    }
}
