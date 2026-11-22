package org.hamelinports.ims.call;

import java.util.function.Consumer;

/** Production coordinator, asynchronous session spies; no SIP or Android stand-ins. */
public final class CallCoordinatorProbe {
    static int checks;
    static void check(boolean value, String label) {
        checks++;
        if (!value) throw new AssertionError(label);
    }
    static final class Session implements CallCoordinator.Session {
        boolean established, held, frozen, handed, terminated, closed, outgoing, readinessBlocked;
        Runnable activationReady;
        Runnable beforeOutgoingEnd;
        int holds, resumes;
        Consumer<Boolean> pendingHold;
        Runnable beforeHeldRead;
        Session(boolean established) { this.established = established; }
        public boolean isEstablished() { return established; }
        public boolean isTerminated() { return terminated; }
        public boolean isOutgoingSetup() { return outgoing && !established && !terminated; }
        public void awaitActivationReady(Runnable ready) { if (readinessBlocked || frozen) activationReady = ready; else ready.run(); }
        private void endBarrier() { Runnable barrier=beforeOutgoingEnd;beforeOutgoingEnd=null;if(barrier!=null)barrier.run(); }
        public boolean endOutgoingForWaiting() {
            endBarrier();
            if(frozen||!isOutgoingSetup())return false;
            close();return isTerminated();
        }
        public void close() { endBarrier(); closed = true; terminated = true; }
        public boolean isHeld() {
            boolean value = held;
            Runnable hook = beforeHeldRead;
            beforeHeldRead = null;
            if (hook != null) hook.run();
            return value;
        }
        public void holdForSwap(Consumer<Boolean> cb) { holds++; pendingHold = cb; }
        void holdResult(boolean ok) { if (ok) held = true; pendingHold.accept(ok); }
        public void resumeForSwap(Consumer<Boolean> cb) { resumes++; held = false; cb.accept(true); }
        public void freezeForSrvcc(boolean value) { frozen = value; }
        public void silentHandover() { handed = true; }
    }
    static final class Pair {
        final CallCoordinator calls = new CallCoordinator();
        final Session active = new Session(true), waiting = new Session(false);
        int answers, failures;
        Pair() { calls.add(active); calls.add(waiting); }
        void answer() { calls.beforeAnswer(waiting, () -> answers++, ok -> failures++); }
    }

    public static void main(String[] args) {
        Pair p = new Pair();
        check(!p.calls.add(new Session(false)), "capacity");
        p.answer();
        check(p.active.holds == 1 && p.answers == 0, "hold before answer");
        p.active.holdResult(false);
        check(p.failures == 1 && p.answers == 0 && !p.active.held, "hold failure preserves active");
        p.answer();
        p.active.holdResult(true);
        check(p.answers == 1 && p.active.held, "answer after hold");
        p.active.holdResult(true);
        check(p.answers == 1, "duplicate hold callback");
        p.active.pendingHold.accept(false);
        check(p.failures == 1, "conflicting duplicate hold result ignored");
        p.calls.answerCompleted(p.waiting, false);
        check(p.active.resumes == 1 && !p.active.held, "answer rollback");
        check(p.failures == 2, "answer failure callback");
        p.calls.answerCompleted(p.waiting, false);
        check(p.failures == 2 && p.active.resumes == 1, "duplicate answer completion");

        Pair frozen = new Pair();
        frozen.answer();
        frozen.calls.freeze(true);
        check(frozen.active.frozen && frozen.waiting.frozen && frozen.failures == 0,
                "SRVCC preserves pending activation neutrally");
        frozen.active.holdResult(true);
        check(frozen.answers == 0 && frozen.active.resumes == 0, "SRVCC rejects late answer");
        frozen.calls.freeze(false);
        check(!frozen.active.frozen && frozen.active.resumes == 0 && frozen.answers == 1,
                "SRVCC thaw continues unstarted answer once");
        frozen.calls.handoverCompleted();
        check(frozen.active.handed && frozen.waiting.handed, "SRVCC transfers both directions");

        Pair ended = new Pair();
        ended.answer();
        ended.calls.remove(ended.waiting);
        ended.active.holdResult(true);
        check(ended.answers == 0 && ended.failures == 0 && ended.active.resumes == 1,
                "end while holding rolls back");
        check(ended.calls.snapshot().size() == 1, "remove only waiting call");
        ended.calls.beforeAnswer(ended.waiting, () -> ended.answers++, ok -> ended.failures++);
        check(ended.answers == 0 && ended.failures == 1, "stale target rejected");

        Pair overlap = new Pair();
        overlap.answer();
        overlap.answer();
        check(overlap.active.holds == 1 && overlap.failures == 1, "overlap rejected");
        overlap.active.holdResult(true);
        overlap.waiting.established = true;
        overlap.calls.answerCompleted(overlap.waiting, true);
        overlap.calls.beforeResume(overlap.active, () -> overlap.active.resumeForSwap(
                ok -> overlap.calls.answerCompleted(overlap.active, ok)), ok -> overlap.failures++);
        check(overlap.waiting.holds == 1 && overlap.active.held, "swap holds other leg");
        overlap.waiting.holdResult(true);
        check(!overlap.active.held && overlap.waiting.held, "swap single microphone");

        Pair rejected = new Pair();
        rejected.calls.remove(rejected.waiting);
        check(rejected.active.holds == 0 && rejected.active.resumes == 0
                && rejected.calls.snapshot().get(0) == rejected.active, "waiting rejection isolation");
        Pair concurrent = new Pair();
        concurrent.active.held = true;
        concurrent.waiting.established = true;
        concurrent.waiting.held = true;
        java.util.concurrent.CountDownLatch reading = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.CountDownLatch proceed = new java.util.concurrent.CountDownLatch(1);
        concurrent.waiting.beforeHeldRead = () -> { reading.countDown(); await(proceed); };
        Thread first = new Thread(() -> concurrent.calls.beforeResume(concurrent.active,
                () -> { concurrent.active.held = false;
                    concurrent.calls.answerCompleted(concurrent.active, true); }, ok -> {}));
        first.start();
        await(reading);
        concurrent.calls.beforeResume(concurrent.waiting,
                () -> { concurrent.waiting.held = false;
                    concurrent.calls.answerCompleted(concurrent.waiting, true); }, ok -> {});
        proceed.countDown();
        try { first.join(3000); } catch (InterruptedException e) { throw new AssertionError(e); }
        check(!first.isAlive() && !concurrent.active.held && concurrent.waiting.held,
                "reserve before inspecting states");
        java.util.ArrayDeque<Runnable> dispatched = new java.util.ArrayDeque<>();
        CallCoordinator queued = new CallCoordinator(dispatched::add);
        Session queuedActive = new Session(true), queuedWaiting = new Session(false);
        queued.add(queuedActive); queued.add(queuedWaiting);
        int[] delivered = {0, 0};
        queued.beforeAnswer(queuedWaiting, () -> delivered[0]++, ok -> delivered[1]++);
        check(queuedActive.holds == 0, "coordinator mutations leave caller monitor");
        while (queuedActive.pendingHold == null && !dispatched.isEmpty()) dispatched.remove().run();
        queuedActive.holdResult(true);
        check(delivered[0] == 0, "hold callbacks leave session monitor");
        dispatched.remove().run();
        check(delivered[0] == 1, "serialized answer delivery");
        queued.answerCompleted(queuedWaiting, false);
        check(queuedActive.resumes == 0 && delivered[1] == 0, "rollback leaves session monitor");
        while (!dispatched.isEmpty()) dispatched.remove().run();
        check(queuedActive.resumes == 1 && delivered[1] == 1, "serialized rollback delivery");
        Pair stale = new Pair();
        stale.waiting.terminated = true;
        Session replacement = new Session(false);
        check(stale.calls.add(replacement), "terminal sessions do not consume capacity");
        check(stale.calls.snapshot().size() == 2 && stale.calls.snapshot().contains(stale.active)
                && !stale.calls.snapshot().contains(stale.waiting), "prune only terminal ownership");
        check(stale.waiting.closed && !stale.active.closed, "release only terminal resources");
        CallCoordinator dialing = new CallCoordinator();Session mo = new Session(false), mt = new Session(false);mo.outgoing = true;
        dialing.add(mo);dialing.add(mt);int[] dialed={0},answered={0},failed={0};
        dialing.beforeAnswer(mo,()->dialed[0]++,ok->failed[0]++);
        dialing.freeze(true);check(dialed[0]==1&&failed[0]==0&&!mo.terminated,"freeze after outgoing action never fails or closes it");
        dialing.beforeAnswer(mt,()->answered[0]++,ok->failed[0]++);
        check(answered[0]==0&&!mo.closed&&failed[0]==0,"waiting answer cannot start during freeze");
        dialing.freeze(false);check(mo.closed&&answered[0]==1&&failed[0]==0,"waiting answer cancels dialing call before answering");
        dialing.answerCompleted(mo,true);check(answered[0]==1&&failed[0]==0,"old outgoing completion cannot settle waiting answer");
        dialing.answerCompleted(mt,true);
        CallCoordinator accepted = new CallCoordinator();Session incoming = new Session(true);accepted.add(incoming);int[] accept={0},reject={0};
        accepted.beforeAnswer(incoming,()->accept[0]++,ok->reject[0]++);accepted.freeze(true);accepted.answerCompleted(incoming,false);
        check(accept[0]==1&&reject[0]==0,"freeze during answered incoming setup never rejects it");accepted.freeze(false);
        check(accept[0]==1&&reject[0]==0,"thaw settles answered incoming unknown without repeat action");
        java.util.ArrayDeque<Runnable> reordered = new java.util.ArrayDeque<>();CallCoordinator ordering=new CallCoordinator(reordered::add);
        Session queuedMo=new Session(false),queuedMt=new Session(false);queuedMo.outgoing=true;ordering.add(queuedMo);ordering.add(queuedMt);
        int[] earlyDial={0},earlyAnswer={0},earlyFail={0};ordering.beforeAnswer(queuedMo,()->earlyDial[0]++,ok->earlyFail[0]++);
        ordering.beforeAnswer(queuedMt,()->earlyAnswer[0]++,ok->earlyFail[0]++);while(!reordered.isEmpty())reordered.removeLast().run();
        check(queuedMo.closed&&earlyDial[0]==0&&earlyAnswer[0]==1&&earlyFail[0]==0,"waiting answer handles reversed activation posts");
        Pair reconciliation=new Pair();reconciliation.answer();reconciliation.calls.freeze(true);reconciliation.active.holdResult(false);
        reconciliation.active.readinessBlocked=true;reconciliation.calls.freeze(false);
        check(reconciliation.answers==0&&reconciliation.failures==0&&reconciliation.active.holds==1,"thaw waits canceled hold reconciliation");
        reconciliation.active.readinessBlocked=false;reconciliation.active.activationReady.run();reconciliation.active.holdResult(true);
        check(reconciliation.answers==1&&reconciliation.failures==0,"reconciled hold continues waiting answer once");
        CallCoordinator waiting = new CallCoordinator();Session ringingMo=new Session(false),waitingMt=new Session(false);ringingMo.outgoing=true;
        waiting.add(ringingMo);waiting.add(waitingMt);int[] waitingResult={0,0,0};
        waiting.beforeAnswer(ringingMo,()->waitingResult[0]++,ok->waitingResult[2]++);
        waiting.beforeAnswer(waitingMt,()->waitingResult[1]++,ok->waitingResult[2]++);
        check(waitingResult[0]==1&&waitingResult[1]==1&&waitingResult[2]==0&&ringingMo.closed,
                "waiting incoming answer supersedes alerting outgoing activation");
        CallCoordinator unconfirmed = new CallCoordinator();Session liveSetup=new Session(false),nextIncoming=new Session(false);liveSetup.outgoing=true;
        unconfirmed.add(liveSetup);unconfirmed.add(nextIncoming);unconfirmed.beforeAnswer(liveSetup,()->{},ok->{});unconfirmed.answerCompleted(liveSetup,true);
        int[] nextAnswered={0};unconfirmed.beforeAnswer(nextIncoming,()->nextAnswered[0]++,ok->{});
        check(liveSetup.closed&&nextAnswered[0]==1,"waiting answer cancels unreserved outgoing setup");
        CallCoordinator freezeRace=new CallCoordinator();Session racingMo=new Session(false),racingMt=new Session(false);racingMo.outgoing=true;
        freezeRace.add(racingMo);freezeRace.add(racingMt);int[] raceAnswer={0},raceFailure={0};
        freezeRace.beforeAnswer(racingMo,()->{},ok->raceFailure[0]++);
        racingMo.beforeOutgoingEnd=()->freezeRace.freeze(true);
        freezeRace.beforeAnswer(racingMt,()->raceAnswer[0]++,ok->raceFailure[0]++);
        check(racingMo.frozen&&!racingMo.closed&&raceAnswer[0]==0&&raceFailure[0]==0,
                "freeze between preemption check and end leaves outgoing call intact");
        freezeRace.freeze(false);
        check(racingMo.closed&&raceAnswer[0]==1&&raceFailure[0]==0,"deferred outgoing preemption resumes once after thaw");
        CallCoordinator frozenRequest=new CallCoordinator();Session frozenIncoming=new Session(false);frozenRequest.add(frozenIncoming);
        int[] frozenAction={0},frozenFailure={0};frozenRequest.freeze(true);
        frozenRequest.beforeAnswer(frozenIncoming,()->frozenAction[0]++,ok->frozenFailure[0]++);
        check(frozenAction[0]==0&&frozenFailure[0]==0,"new incoming activation stays queued during freeze");
        frozenRequest.freeze(false);check(frozenAction[0]==1&&frozenFailure[0]==0,"new incoming activation runs once after thaw");
        CallCoordinator thawedResult=new CallCoordinator();Session thawedIncoming=new Session(false);thawedResult.add(thawedIncoming);
        int[] thawedAction={0},thawedFailure={0};
        thawedResult.beforeAnswer(thawedIncoming,()->thawedAction[0]++,ok->thawedFailure[0]++);
        thawedResult.freeze(true);thawedResult.freeze(false);
        thawedResult.answerCompleted(thawedIncoming,false);
        check(thawedAction[0]==1&&thawedFailure[0]==0,"failure delivered after thaw settles frozen activation neutrally");
        thawedResult.answerCompleted(thawedIncoming,false);
        thawedResult.beforeAnswer(thawedIncoming,()->thawedAction[0]++,ok->thawedFailure[0]++);
        check(thawedAction[0]==2&&thawedFailure[0]==0,"neutral completion releases activation exactly once");
        System.out.println("PASS CallCoordinator: " + checks + " assertions");
    }

    static void await(java.util.concurrent.CountDownLatch latch) {
        try {
            if (!latch.await(3, java.util.concurrent.TimeUnit.SECONDS)) throw new AssertionError("barrier timeout");
        } catch (InterruptedException e) { throw new AssertionError(e); }
    }
}
