package org.hamelinports.ims.reg;

/** Generation-owned CRLF cadence and observed-pong capability, on elapsed realtime. */
public final class IwlanKeepaliveState {
    public static final long INTERVAL_MS = 55_000;
    public static final long PONG_TIMEOUT_MS = 10_000;
    public static final long DISCOVERY_WAKELOCK_MS = 1_000;
    public static final int SENT = 1, PONG = 2, NO_FLOW = 3;
    public enum Event { PING_SENT, PONG_RECEIVED, SUSPECT, FLOW_UNAVAILABLE }
    public enum Mode { UNPROVEN, PROVEN, SUSPECT }
    private int mGeneration = -1, mSequence;
    private boolean mEnabled, mPending, mSent, mPongSeen, mSuspect;
    private long mNextPingMs, mDeadlineMs;
    private long mPings, mPongs, mSuspects;

    public void registered(int generation, boolean iwlan, long nowMs) {
        boolean sameFlowGeneration = generation == mGeneration && mEnabled && iwlan;
        if (generation != mGeneration) mPings = mPongs = mSuspects = 0;
        mGeneration = generation;
        mEnabled = iwlan;
        mPending = mSent = false;
        if (!sameFlowGeneration) mPongSeen = mSuspect = false;
        // Renewal keeps the existing cadence, including a ping that is already due.
        if (!sameFlowGeneration) mNextPingMs = nowMs + INTERVAL_MS;
    }

    public boolean active(RegistrationState state, long nowMs) {
        // A pending renewal or its backoff does not invalidate the registered flow.
        return mEnabled && state.isCurrent(mGeneration) && state.isRunning()
                && state.isRegistered() && !state.isLapsed(nowMs)
                && state.pathHealth() != RegistrationState.PathHealth.DEAD;
    }

    public boolean expectsPong() { return mPongSeen && !mSuspect; }
    public Mode mode() { return mSuspect ? Mode.SUSPECT : mPongSeen ? Mode.PROVEN : Mode.UNPROVEN; }
    public long pings() { return mPings; }
    public long pongs() { return mPongs; }
    public long suspects() { return mSuspects; }

    public long nextCheckMs(RegistrationState state, long nowMs) {
        if (!active(state, nowMs)) return -1;
        if (mPending && expectsPong()) return mDeadlineMs;
        return mNextPingMs;
    }

    public boolean timedOut(RegistrationState state, long nowMs) {
        if (!active(state, nowMs) || !mPending || !expectsPong() || nowMs < mDeadlineMs) return false;
        mPending = false;
        mSuspect = true;
        mSuspects++;
        return true;
    }

    public int beginPing(RegistrationState state, long nowMs) {
        if (!active(state, nowMs) || nowMs < mNextPingMs
                || (mPending && expectsPong())) return 0;
        mPending = true;
        mSent = false;
        mNextPingMs = nowMs + INTERVAL_MS;
        mDeadlineMs = nowMs + PONG_TIMEOUT_MS;
        // Sequence does not reset at generation changes: late queued callbacks cannot alias.
        if (++mSequence <= 0) mSequence = 1;
        return mSequence;
    }

    private boolean matches(int generation, int sequence) {
        return mEnabled && generation == mGeneration && mPending && sequence == mSequence;
    }

    public boolean sent(int generation, int sequence, long nowMs) {
        if (!matches(generation, sequence) || mSent) return false;
        mSent = true;
        mPings++;
        // A delayed DUM command never extends the original ten-second deadline.
        return true;
    }

    public boolean pong(int generation, int sequence, long nowMs) {
        if (!matches(generation, sequence) || !mSent || nowMs >= mDeadlineMs) return false;
        mPending = false;
        mPongSeen = true;
        mSuspect = false;
        mPongs++;
        return true;
    }

    public boolean unavailable(int generation, int sequence) {
        if (!matches(generation, sequence)) return false;
        mPending = false;
        if (mSuspect) return false;
        mSuspect = true;
        mSuspects++;
        return true;
    }
}
