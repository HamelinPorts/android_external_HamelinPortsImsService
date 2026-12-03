package org.hamelinports.ims.reg;

/**
 * The deliberate stop of a slot's registration (IMS disabled, feature
 * removed, subscription gone or changed): de-REGISTER the binding, wait a
 * bounded time for the answer, then stop the stack.
 *
 * <p>Without the de-REGISTER the network keeps the binding until it expires
 * and routes MT SMS and calls to a contact that no longer answers. The wait
 * is bounded: any answer, a de-REGISTER that cannot be sent, the loss of the
 * IMS PDN or {@link #TIMEOUT_MS} end it the same way, so a stop never costs
 * more than the bound. A 401 ends it too; the stop does not run AKA again.
 *
 * <p>Order of a stop: withdraw the binding (no MO request sees it, the
 * framework and the modem learn it is gone), de-REGISTER, wait, stop the
 * stack and release the SAs, release the IMS network last (the de-REGISTER
 * needs it). An activation change during the wait is latched and decided
 * once the stop has finished, so a quick off/on never runs two stacks.
 *
 * <p>Not thread-safe: owned by the slot's registration thread. Pure Java, so
 * the host tests drive it directly.
 */
public final class Deregistration {

    /** How long a stop waits for the de-REGISTER's answer. */
    public static final long TIMEOUT_MS = 4_000;
    /** Wakelock bound of a stop: the wait plus stopping the stack. */
    public static final long WAKELOCK_MS = TIMEOUT_MS + 2_000;

    /**
     * Final response to an MT INVITE that arrives while a stop runs: the
     * call would die with the stack. 480 says this UE cannot take the call
     * now (RFC 3261 §21.4.18), which the terminating side treats like an
     * unreachable callee and can reroute to CS. 503 is unfit: a proxy
     * forwarding it turns it into 500 (RFC 3261 §16.7), which carries no
     * reachability meaning.
     */
    public static final int INCOMING_CALL_REJECT_STATUS = 480;

    /** How the wait for the de-REGISTER ended. */
    public enum Outcome {
        /** 2xx: the network dropped the binding. */
        REMOVED,
        /** Any final failure (401, 403, 408, 503, ...); the binding expires on its own. */
        FAILED,
        /** Nothing was sent: no live registration in the stack. */
        NOT_SENT,
        /** No answer within {@link #TIMEOUT_MS}. */
        TIMED_OUT,
        /** The IMS PDN went away during the wait. */
        PDN_LOST,
    }

    /** The controller's side of a stop; called on the registration thread only. */
    public interface Steps {
        /**
         * While true, MT INVITEs are answered with
         * {@link #INCOMING_CALL_REJECT_STATUS} instead of being presented.
         */
        void refuseIncomingCalls(boolean refuse);

        /**
         * Ends the registration for MO requests, the framework and the modem,
         * and starts a new generation; returns it. Callbacks of older
         * generations are dropped from then on.
         */
        int withdrawBinding();

        /** Keeps the device awake for at most {@code boundMs}. */
        void holdWakeLock(long boundMs);

        /**
         * Calls {@link #finish(int, Outcome)} with {@link Outcome#TIMED_OUT}
         * after {@code delayMs} unless {@link #cancelTimeout()} runs first.
         */
        void armTimeout(int generation, long delayMs);

        void cancelTimeout();

        /**
         * Queues the de-REGISTER; its outcome reaches {@link #finish} tagged
         * with {@code generation}. False if it cannot be sent.
         */
        boolean sendDeregister(int generation);

        /** Stops the SIP stack and releases the SAs. */
        void stopStackAndReleaseSa();

        /** Releases the IMS network request. */
        void releaseImsNetwork();

        void releaseWakeLock();

        /** Decides again on an activation change that arrived during the wait. */
        void reevaluateActivation(String reason);
    }

    private static final int NO_GENERATION = Integer.MIN_VALUE;

    private final Steps mSteps;
    private boolean mWaiting;
    private int mGeneration = NO_GENERATION;
    private String mLatchedReason;

    public Deregistration(Steps steps) {
        mSteps = steps;
    }

    /** True while a stop waits for the de-REGISTER's answer. */
    public boolean isWaiting() {
        return mWaiting;
    }

    /** Generation of the de-REGISTER being waited for. */
    public int generation() {
        return mGeneration;
    }

    /** True while a stop waits for the de-REGISTER of {@code generation}. */
    public boolean isWaitingFor(int generation) {
        return mWaiting && generation == mGeneration;
    }

    /** Outcome of a final response to the de-REGISTER; 0 means it was not sent. */
    public static Outcome outcomeOf(int statusCode) {
        if (statusCode == 0) {
            return Outcome.NOT_SENT;
        }
        return statusCode >= 200 && statusCode <= 299 ? Outcome.REMOVED : Outcome.FAILED;
    }

    /**
     * Stops the registration. With {@code bindingLive} (registered, with a
     * route to the P-CSCF) it de-REGISTERs and waits; otherwise it stops at
     * once.
     */
    public void stop(boolean bindingLive) {
        /* Before the framework hears of the stop: no new call may ring on a
         * stack that is going away. */
        mSteps.refuseIncomingCalls(true);
        int generation = mSteps.withdrawBinding();
        if (!bindingLive) {
            completeStop();
            return;
        }
        mWaiting = true;
        mGeneration = generation;
        mSteps.holdWakeLock(WAKELOCK_MS);
        /* Armed first: an outcome reported while sending must find it to cancel. */
        mSteps.armTimeout(generation, TIMEOUT_MS);
        if (!mSteps.sendDeregister(generation)) {
            finish(generation, Outcome.NOT_SENT);
        }
    }

    /**
     * Ends the wait for the de-REGISTER of {@code generation} and completes
     * the stop. Returns false for a late or repeated outcome, which changes
     * nothing.
     */
    public boolean finish(int generation, Outcome outcome) {
        if (!isWaitingFor(generation)) {
            return false;
        }
        mWaiting = false;
        mSteps.cancelTimeout();
        completeStop();
        return true;
    }

    /**
     * An activation change (enable, disable, subscription change) arrived.
     * During the wait it is latched and returns true; the caller then does
     * nothing now. Otherwise returns false and the caller decides at once.
     */
    public boolean latchActivation(String reason) {
        if (!mWaiting) {
            return false;
        }
        mLatchedReason = reason;
        return true;
    }

    private void completeStop() {
        mSteps.stopStackAndReleaseSa();
        /* The stopped stack delivers no INVITE any more; the next one is new. */
        mSteps.refuseIncomingCalls(false);
        mSteps.releaseImsNetwork();
        mSteps.releaseWakeLock();
        String latched = mLatchedReason;
        mLatchedReason = null;
        if (latched != null) {
            mSteps.reevaluateActivation(latched);
        }
    }
}
