package org.hamelinports.ims.call;

import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

/** One negotiated change, including retries and asynchronous media application. */
public final class CallModification {
    private static final AtomicLong TOKENS = new AtomicLong();
    public static long nextToken() { return TOKENS.incrementAndGet(); }
    public final long token = nextToken();
    public final boolean hold;
    private final AtomicBoolean completed = new AtomicBoolean();
    public CallModification(boolean hold) { this.hold = hold; }
    public boolean complete() { return completed.compareAndSet(false, true); }
    public boolean isComplete() { return completed.get(); }
}
