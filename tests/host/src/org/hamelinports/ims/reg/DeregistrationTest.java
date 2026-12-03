package org.hamelinports.ims.reg;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.hamelinports.ims.reg.Deregistration.Outcome;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.JUnit4;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

@RunWith(JUnit4.class)
public class DeregistrationTest {
    private static final int GEN = 7;

    /** Records every step in order; the de-REGISTER is sent unless told otherwise. */
    private static final class RecordingSteps implements Deregistration.Steps {
        final List<String> log = new ArrayList<>();
        boolean sendSucceeds = true;
        long wakeLockBoundMs;
        long timeoutMs;
        int timeoutGeneration;
        int deregisterGeneration;

        @Override public void refuseIncomingCalls(boolean refuse) {
            log.add(refuse ? "refuseMt" : "acceptMt");
        }
        @Override public int withdrawBinding() { log.add("withdraw"); return GEN; }
        @Override public void holdWakeLock(long boundMs) {
            wakeLockBoundMs = boundMs;
            log.add("wakelock");
        }
        @Override public void armTimeout(int generation, long delayMs) {
            timeoutGeneration = generation;
            timeoutMs = delayMs;
            log.add("armTimeout");
        }
        @Override public void cancelTimeout() { log.add("cancelTimeout"); }
        @Override public boolean sendDeregister(int generation) {
            deregisterGeneration = generation;
            log.add("deregister");
            return sendSucceeds;
        }
        @Override public void stopStackAndReleaseSa() { log.add("stopStack"); }
        @Override public void releaseImsNetwork() { log.add("releaseNetwork"); }
        @Override public void releaseWakeLock() { log.add("releaseWakeLock"); }
        @Override public void reevaluateActivation(String reason) { log.add("reevaluate:" + reason); }

        int count(String step) {
            int n = 0;
            for (String s : log) n += s.equals(step) ? 1 : 0;
            return n;
        }
    }

    private RecordingSteps mSteps;
    private Deregistration mDereg;

    @Before
    public void setUp() {
        mSteps = new RecordingSteps();
        mDereg = new Deregistration(mSteps);
    }

    private static final List<String> WAIT = Arrays.asList(
            "refuseMt", "withdraw", "wakelock", "armTimeout", "deregister");
    private static final List<String> COMPLETE = Arrays.asList(
            "cancelTimeout", "stopStack", "acceptMt", "releaseNetwork", "releaseWakeLock");

    private static List<String> concat(List<String> a, List<String> b) {
        List<String> out = new ArrayList<>(a);
        out.addAll(b);
        return out;
    }

    @Test
    public void stopWithdrawsDeregistersAndWaits() {
        mDereg.stop(true);
        assertEquals(WAIT, mSteps.log);
        assertTrue(mDereg.isWaiting());
        assertEquals(GEN, mDereg.generation());
        assertEquals(GEN, mSteps.deregisterGeneration);
        assertEquals(GEN, mSteps.timeoutGeneration);
        assertEquals(Deregistration.TIMEOUT_MS, mSteps.timeoutMs);
        assertEquals(4_000, Deregistration.TIMEOUT_MS);
        assertTrue(mSteps.wakeLockBoundMs > Deregistration.TIMEOUT_MS);
    }

    @Test
    public void removedFinishesStopNetworkLast() {
        mDereg.stop(true);
        assertTrue(mDereg.finish(GEN, Deregistration.outcomeOf(200)));
        assertEquals(concat(WAIT, COMPLETE), mSteps.log);
        assertFalse(mDereg.isWaiting());
    }

    @Test
    public void everyFailureFinishesTheStopOnce() {
        for (int code : new int[] {401, 403, 408, 500, 503}) {
            setUp();
            mDereg.stop(true);
            assertEquals(Outcome.FAILED, Deregistration.outcomeOf(code));
            assertTrue(mDereg.finish(GEN, Deregistration.outcomeOf(code)));
            assertEquals("code " + code, concat(WAIT, COMPLETE), mSteps.log);
        }
    }

    /**
     * A 401 ends the stop and the policy asks for no second de-REGISTER.
     * That the stack itself runs no new AKA on it is the native one-AKA
     * guard's job (HamelinPortsImsAuthManager), not covered here.
     */
    @Test
    public void unauthorizedEndsTheStopWithoutASecondDeregister() {
        mDereg.stop(true);
        mDereg.finish(GEN, Deregistration.outcomeOf(401));
        assertFalse(mDereg.finish(GEN, Deregistration.outcomeOf(401)));
        assertEquals(1, mSteps.count("deregister"));
        assertEquals(1, mSteps.count("stopStack"));
    }

    @Test
    public void timeoutFinishesTheStop() {
        mDereg.stop(true);
        assertTrue(mDereg.finish(GEN, Outcome.TIMED_OUT));
        assertEquals(concat(WAIT, COMPLETE), mSteps.log);
    }

    @Test
    public void pdnLossFinishesTheStop() {
        mDereg.stop(true);
        assertTrue(mDereg.finish(mDereg.generation(), Outcome.PDN_LOST));
        assertEquals(concat(WAIT, COMPLETE), mSteps.log);
    }

    /** onDeregistered then onRemoved for one failed de-REGISTER, then the timer: one stop. */
    @Test
    public void lateAndRepeatedOutcomesChangeNothing() {
        mDereg.stop(true);
        assertTrue(mDereg.finish(GEN, Deregistration.outcomeOf(503)));
        assertFalse(mDereg.finish(GEN, Deregistration.outcomeOf(503)));
        assertFalse(mDereg.finish(GEN, Outcome.TIMED_OUT));
        assertEquals(1, mSteps.count("stopStack"));
        assertEquals(1, mSteps.count("releaseNetwork"));
    }

    @Test
    public void outcomeOfAnOlderGenerationIsDropped() {
        mDereg.stop(true);
        assertFalse(mDereg.isWaitingFor(GEN - 1));
        assertTrue(mDereg.isWaitingFor(GEN));
        assertFalse(mDereg.finish(GEN - 1, Outcome.REMOVED));
        assertTrue(mDereg.isWaiting());
        assertEquals(WAIT, mSteps.log);
    }

    @Test
    public void notSentStopsAtOnce() {
        mSteps.sendSucceeds = false;
        mDereg.stop(true);
        assertEquals(concat(WAIT, COMPLETE), mSteps.log);
        assertFalse(mDereg.isWaiting());
        assertEquals(Outcome.NOT_SENT, Deregistration.outcomeOf(0));
    }

    /** Not registered, or no route to the P-CSCF: no de-REGISTER, no wakelock. */
    @Test
    public void withoutLiveBindingStopsAtOnce() {
        mDereg.stop(false);
        assertEquals(Arrays.asList("refuseMt", "withdraw", "stopStack", "acceptMt",
                "releaseNetwork", "releaseWakeLock"), mSteps.log);
        assertFalse(mDereg.isWaiting());
    }

    @Test
    public void reEnableDuringTheWaitIsDecidedAfterTheStop() {
        mDereg.stop(true);
        assertTrue(mDereg.latchActivation("ENABLE_IMS"));
        assertEquals(WAIT, mSteps.log);
        mDereg.finish(GEN, Outcome.REMOVED);
        List<String> expected = concat(WAIT, COMPLETE);
        expected.add("reevaluate:ENABLE_IMS");
        assertEquals(expected, mSteps.log);
    }

    @Test
    public void latchFiresOnceAndOnlyDuringTheWait() {
        assertFalse(mDereg.latchActivation("ENABLE_IMS"));
        mDereg.stop(true);
        mDereg.latchActivation("ENABLE_IMS");
        mDereg.latchActivation("SUBSCRIPTIONS_CHANGED");
        mDereg.finish(GEN, Outcome.TIMED_OUT);
        assertEquals(1, mSteps.log.stream().filter(s -> s.startsWith("reevaluate:")).count());
        assertEquals("reevaluate:SUBSCRIPTIONS_CHANGED", mSteps.log.get(mSteps.log.size() - 1));
        mDereg.stop(false);
        assertEquals(1, mSteps.log.stream().filter(s -> s.startsWith("reevaluate:")).count());
    }

    /** MT calls are refused from before the withdraw until the stack is down, over every path. */
    @Test
    public void incomingCallsRefusedForTheWholeStop() {
        mDereg.stop(true);
        assertEquals("refuseMt", mSteps.log.get(0));
        assertEquals(0, mSteps.count("acceptMt"));
        mDereg.finish(GEN, Outcome.TIMED_OUT);
        assertTrue(mSteps.log.indexOf("acceptMt") > mSteps.log.indexOf("stopStack"));
        assertEquals(1, mSteps.count("acceptMt"));
        assertEquals(480, Deregistration.INCOMING_CALL_REJECT_STATUS);
    }

    /** A call holds a STOP before any of it runs (no withdraw, no de-REGISTER). */
    @Test
    public void callHoldsTheStop() {
        assertEquals(SlotActivation.StopHold.CALL,
                SlotActivation.holdStop(false, -1, 0, /*callHoldsStack=*/true));
        assertEquals(SlotActivation.StopHold.NONE,
                SlotActivation.holdStop(false, -1, 0, /*callHoldsStack=*/false));
    }
}
