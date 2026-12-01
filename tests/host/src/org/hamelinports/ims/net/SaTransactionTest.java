package org.hamelinports.ims.net;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.JUnit4;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

@RunWith(JUnit4.class)
public class SaTransactionTest {

    /** A resource that records its close in a shared log, optionally throwing. */
    private static final class Resource implements AutoCloseable {
        private final String mName;
        private final List<String> mLog;
        private final boolean mThrowOnClose;

        Resource(String name, List<String> log, boolean throwOnClose) {
            mName = name;
            mLog = log;
            mThrowOnClose = throwOnClose;
        }

        @Override
        public void close() throws Exception {
            mLog.add(mName);
            if (mThrowOnClose) throw new Exception("close " + mName);
        }
    }

    /** Opens step 1..4 as in an SA set-up and fails at step {@code failAt} (0: none). */
    private static List<String> buildFailingAt(int failAt, boolean commit) {
        List<String> closed = new ArrayList<>();
        try (SaTransaction tx = new SaTransaction()) {
            for (int step = 1; step <= 4; step++) {
                if (step == failAt) throw new IllegalStateException("step " + step);
                tx.add(new Resource("r" + step, closed, false));
            }
            if (commit) tx.commit();
        } catch (IllegalStateException expected) {
            assertEquals("step " + failAt, expected.getMessage());
        }
        return closed;
    }

    @Test
    public void aThrowClosesExactlyWhatWasOpenedNewestFirst() {
        assertEquals(Collections.emptyList(), buildFailingAt(1, true));
        assertEquals(Arrays.asList("r1"), buildFailingAt(2, true));
        assertEquals(Arrays.asList("r2", "r1"), buildFailingAt(3, true));
        assertEquals(Arrays.asList("r3", "r2", "r1"), buildFailingAt(4, true));
    }

    @Test
    public void aCommittedTransactionClosesNothing() {
        assertEquals(Collections.emptyList(), buildFailingAt(0, true));
    }

    @Test
    public void anUncommittedTransactionClosesEverything() {
        assertEquals(Arrays.asList("r4", "r3", "r2", "r1"), buildFailingAt(0, false));
    }

    @Test
    public void aThrowingCloseDoesNotSkipTheRest() {
        List<String> closed = new ArrayList<>();
        SaTransaction tx = new SaTransaction();
        tx.add(new Resource("r1", closed, true));
        tx.add(new Resource("r2", closed, false));
        tx.add(new Resource("r3", closed, true));
        tx.close();
        assertEquals(Arrays.asList("r3", "r2", "r1"), closed);
        assertEquals(2, tx.closeFailures());
    }

    @Test
    public void aSecondCloseIsANoOp() {
        List<String> closed = new ArrayList<>();
        SaTransaction tx = new SaTransaction();
        tx.add(new Resource("r1", closed, false));
        tx.close();
        tx.close();
        assertEquals(Arrays.asList("r1"), closed);
    }

    @Test
    public void commitKeepsOnlyWhatWasAddedBefore() {
        List<String> closed = new ArrayList<>();
        SaTransaction tx = new SaTransaction();
        tx.add(new Resource("r1", closed, false));
        tx.commit();
        tx.add(new Resource("r2", closed, false));
        tx.close();
        assertEquals(Arrays.asList("r2"), closed);
    }

    @Test
    public void closeAllClosesInOrderSkipsNullAndCountsFailures() {
        List<String> closed = new ArrayList<>();
        int failures = SaTransaction.closeAll(new Resource("a", closed, true), null,
                new Resource("b", closed, false), new Resource("c", closed, true));
        assertEquals(Arrays.asList("a", "b", "c"), closed);
        assertEquals(2, failures);
        assertEquals(0, SaTransaction.closeAll());
    }

    @Test
    public void addRejectsNull() {
        SaTransaction tx = new SaTransaction();
        assertThrows(NullPointerException.class, () -> tx.add(null));
        tx.close();
        assertEquals(0, tx.closeFailures());
    }
}
