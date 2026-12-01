package org.hamelinports.ims.net;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Objects;

/**
 * The resources opened while building one SA set. Unless {@link #commit()} is
 * called, {@link #close()} closes them newest first, so a failure part-way
 * leaves no SPI or transform behind. A close that throws does not stop the
 * others.
 *
 * <p>Pure Java, so the host tests drive it directly.
 */
public final class SaTransaction implements AutoCloseable {
    private final Deque<AutoCloseable> mOpened = new ArrayDeque<>();
    private int mCloseFailures;

    /** Records {@code resource} as opened by this transaction and returns it. */
    public <T extends AutoCloseable> T add(T resource) {
        mOpened.push(Objects.requireNonNull(resource));
        return resource;
    }

    /** Hands every resource opened so far to the caller; close() releases nothing of them. */
    public void commit() {
        mOpened.clear();
    }

    /** Closes the resources not committed, newest first. A second call is a no-op. */
    @Override
    public void close() {
        while (!mOpened.isEmpty()) {
            mCloseFailures += closeAll(mOpened.pop());
        }
    }

    /** How many closes threw so far. */
    public int closeFailures() {
        return mCloseFailures;
    }

    /**
     * Closes each non-null resource in the given order, also after one threw.
     * Returns how many threw.
     */
    public static int closeAll(AutoCloseable... resources) {
        int failures = 0;
        for (AutoCloseable resource : resources) {
            if (resource == null) continue;
            try {
                resource.close();
            } catch (Exception e) {
                failures++;
            }
        }
        return failures;
    }
}
