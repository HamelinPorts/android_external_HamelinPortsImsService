package org.hamelinports.ims.call;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.Executor;
import java.util.function.Consumer;

/** Owns at most two calls and reserves activation until its asynchronous result. */
public final class CallCoordinator {
    public interface Session {
        boolean isEstablished();
        boolean isHeld();
        default boolean isTerminated() { return false; }
        default boolean isOutgoingSetup() { return false; }
        default boolean endOutgoingForWaiting() {
            if (!isOutgoingSetup()) return false;
            close();
            return isTerminated();
        }
        default void awaitActivationReady(Runnable ready) { ready.run(); }
        default void close() { }
        void holdForSwap(Consumer<Boolean> completion);
        void resumeForSwap(Consumer<Boolean> completion);
        void freezeForSrvcc(boolean frozen);
        default void awaitSrvccFreeze(Runnable ready) { ready.run(); }
        void silentHandover();
    }

    private static final class Activation {
        final Session target;
        volatile Session previous;
        final Runnable action;
        final Consumer<Boolean> failure;
        final AtomicBoolean completed = new AtomicBoolean();
        boolean actionStarted;
        boolean preparing;
        boolean holdInFlight;
        boolean frozenOnce;
        boolean preempting;
        int attempt;
        int holdingAttempt;
        Boolean frozenResult;
        Activation(Session target, Runnable action, Consumer<Boolean> failure) {
            this.target = target;
            this.action = action;
            this.failure = failure;
        }
    }

    private final List<Session> mSessions = new ArrayList<>(2);
    private final Executor mDispatcher;
    private Activation mPending;
    private Activation mQueued;
    private Session mRollback;
    private boolean mFrozen;

    public CallCoordinator() { this(Runnable::run); }

    public CallCoordinator(Executor dispatcher) { mDispatcher = dispatcher; }

    public boolean add(Session session) {
        pruneTerminated();
        synchronized (this) {
            if (mSessions.contains(session)) return true;
            if (mFrozen || mSessions.size() == 2) return false;
            mSessions.add(session);
            return true;
        }
    }

    public void remove(Session session) {
        Activation canceled;
        Activation queued;
        synchronized (this) {
            mSessions.remove(session);
            if (mRollback == session) mRollback = null;
            canceled = mPending != null && mPending.target == session ? mPending : null;
            queued = mQueued != null && mQueued.target == session ? mQueued : null;
            if (queued != null) mQueued = null;
        }
        if (queued != null) queued.completed.compareAndSet(false, true);
        if (canceled != null) finish(canceled, false, false);
    }

    private synchronized List<Session> retainedSnapshot() {
        return new ArrayList<>(mSessions);
    }

    public void pruneTerminated() {
        for (Session session : retainedSnapshot()) if (session.isTerminated()) {
            remove(session);
            session.close();
        }
    }

    public List<Session> snapshot() {
        pruneTerminated();
        return retainedSnapshot();
    }

    public void beforeAnswer(Session target, Runnable answer, Consumer<Boolean> failure) {
        activate(target, answer, failure);
    }

    public void beforeResume(Session target, Runnable resume, Consumer<Boolean> failure) {
        activate(target, resume, failure);
    }

    private void activate(Session target, Runnable action, Consumer<Boolean> failure) {
        Activation op;
        synchronized (this) {
            if (!mSessions.contains(target) || (mPending != null && mPending.target == target)
                    || mQueued != null) {
                op = null;
            } else {
                op = new Activation(target, action, failure);
                if (mPending == null) mPending = op;
                else mQueued = op;
            }
        }
        if (op == null) {
            mDispatcher.execute(() -> failure.accept(false));
            return;
        }
        mDispatcher.execute(this::proceed);
    }

    private void prepare(Activation op) {
        final int attempt;
        synchronized (this) {
            if (mPending != op || mFrozen || op.completed.get() || op.actionStarted || op.preparing) return;
            op.preparing = true;
            attempt = ++op.attempt;
        }
        // Reserve before reading states: another activation may commit between two reads.
        Session previous = null;
        for (Session other : snapshot()) {
            if (other != op.target && other.isOutgoingSetup()) {
                try {
                    if (!other.endOutgoingForWaiting()) {
                        synchronized (this) { op.preparing = false; }
                        other.awaitActivationReady(() -> mDispatcher.execute(this::proceed));
                        return;
                    }
                    remove(other);
                } catch (RuntimeException e) { finish(op, false); return; }
            }
            if (other != op.target && other.isEstablished() && !other.isHeld()) previous = other;
        }
        if (previous != null) op.previous = previous;
        synchronized (this) {
            if (mPending != op || mFrozen || op.completed.get()) return;
        }
        if (previous == null) {
            perform(op);
        } else {
            Session active = previous;
            try {
                active.awaitActivationReady(() -> mDispatcher.execute(() -> holdPrevious(op, active, attempt)));
            } catch (RuntimeException e) {
                finish(op, false);
            }
        }
    }

    private void holdPrevious(Activation op, Session previous, int attempt) {
        synchronized (this) {
            if (mPending != op || mFrozen || op.completed.get() || op.attempt != attempt) return;
        }
        if (previous.isTerminated() || !previous.isEstablished() || previous.isHeld()) {
            synchronized (this) { op.preparing = false; }
            prepare(op);
            return;
        }
        AtomicBoolean resultDelivered = new AtomicBoolean();
        synchronized (this) { op.holdInFlight = true; op.holdingAttempt = attempt; }
        try {
            previous.holdForSwap(ok -> mDispatcher.execute(() -> {
                if (!resultDelivered.compareAndSet(false, true)) return;
                synchronized (CallCoordinator.this) {
                    if (op.holdingAttempt == attempt) op.holdInFlight = false;
                }
                if (op.completed.get()) {
                    if (ok) restorePrevious();
                    else synchronized (CallCoordinator.this) {
                        if (mRollback == previous) mRollback = null;
                    }
                    return;
                }
                synchronized (CallCoordinator.this) {
                    if (op.attempt != attempt) return;
                    op.preparing = false;
                    if (mFrozen) return;
                }
                if (ok) perform(op); else finish(op, false);
            }));
        } catch (RuntimeException e) { finish(op, false); }
    }

    private void perform(Activation op) {
        boolean allowed;
        synchronized (this) {
            allowed = mPending == op && !mFrozen && !op.completed.get() && !op.actionStarted;
            if (allowed) { op.actionStarted = true; op.preparing = false; }
        }
        if (!allowed) { restorePrevious(); return; }
        try {
            op.action.run();
        } catch (RuntimeException e) {
            finish(op, false);
        }
    }

    /** Called after connected/media success, or an answer/resume failure. */
    public void answerCompleted(Session target, boolean success) {
        Activation op;
        synchronized (this) {
            op = mPending != null && mPending.target == target ? mPending : null;
            if (op != null && mFrozen) {
                if (op.frozenResult == null) op.frozenResult = success;
                return;
            }
        }
        if (op != null) finish(op, success, !op.frozenOnce || !op.actionStarted);
    }

    private void finish(Activation op, boolean success) {
        finish(op, success, true);
    }

    private void finish(Activation op, boolean success, boolean reportFailure) {
        if (!op.completed.compareAndSet(false, true)) return;
        boolean held = op.previous != null && op.previous.isHeld();
        synchronized (this) {
            if (mPending != op) return;
            mPending = null;
            if (!success && op.previous != null && mSessions.contains(op.previous)
                    && (held || op.holdInFlight)) mRollback = op.previous;
            if (success && mRollback == op.target) mRollback = null;
        }
        mDispatcher.execute(this::proceed);
        if (!success && reportFailure) mDispatcher.execute(() -> op.failure.accept(false));
    }

    private void proceed() {
        pruneTerminated();
        Activation op;
        synchronized (this) {
            if (mFrozen) return;
            if (mPending == null && mQueued != null) {
                mPending = mQueued;
                mQueued = null;
            }
            op = mPending;
        }
        if (op == null) { restorePrevious(); return; }
        Activation queued;
        synchronized (this) { queued = mQueued; }
        if (queued != null && op.target.isOutgoingSetup()) {
            synchronized (this) {
                if (mFrozen || mPending != op || mQueued != queued || op.preempting) return;
                op.preempting = true;
            }
            try {
                if (op.target.endOutgoingForWaiting()) remove(op.target);
                else {
                    synchronized (this) { op.preempting = false; }
                    op.target.awaitActivationReady(() -> mDispatcher.execute(this::proceed));
                }
            } catch (RuntimeException e) {
                synchronized (this) { op.preempting = false; mQueued = null; }
                if (queued.completed.compareAndSet(false, true)) queued.failure.accept(false);
            }
            return;
        }
        Boolean result;
        synchronized (this) { result = op.frozenResult; op.frozenResult = null; }
        if (result != null) finish(op, result, !op.frozenOnce || !op.actionStarted);
        else if (!op.actionStarted) prepare(op);
    }

    private void restorePrevious() {
        Session previous;
        synchronized (this) {
            previous = mRollback;
            if (previous == null || mFrozen || mPending != null || mQueued != null) return;
        }
        if (!previous.isHeld()) return;
        for (Session session : snapshot()) {
            if (session != previous && session.isEstablished() && !session.isHeld()) return;
        }
        synchronized (this) {
            if (mRollback != previous || mFrozen || mPending != null) return;
            mRollback = null;
        }
        beforeResume(previous, () -> previous.resumeForSwap(
                ok -> answerCompleted(previous, ok)), ignored -> {});
    }

    public void freeze(boolean frozen) {
        synchronized (this) {
            mFrozen = frozen;
            if (frozen && mPending != null) {
                mPending.frozenOnce = true;
                mPending.attempt++;
                mPending.preparing = false;
            }
        }
        for (Session session : snapshot()) session.freezeForSrvcc(frozen);
        if (!frozen) mDispatcher.execute(this::proceed);
    }

    public void handoverCompleted() {
        freeze(true);
        for (Session session : snapshot()) session.silentHandover();
    }
}
