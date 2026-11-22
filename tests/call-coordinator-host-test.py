#!/usr/bin/env python3
"""Compile the production coordinator; kill each named behavioral mutation."""
import pathlib
import subprocess
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'src/org/hamelinports/ims/call/CallCoordinator.java'
PROBE = ROOT / 'tests/host/src/org/hamelinports/ims/call/CallCoordinatorProbe.java'
MUTATIONS = {
    'capacity': ('mFrozen || mSessions.size() == 2', 'mFrozen'),
    'hold-before-answer': ('previous.holdForSwap(ok -> mDispatcher.execute(() -> {', 'op.action.run(); previous.holdForSwap(ok -> mDispatcher.execute(() -> {'),
    'hold-failure-callback': ('if (!success && reportFailure) mDispatcher.execute(() -> op.failure.accept(false));', 'if (false) mDispatcher.execute(() -> op.failure.accept(false));'),
    'completion-guard': ('if (!resultDelivered.compareAndSet(false, true)) return;', 'resultDelivered.set(true);'),
    'freeze-neutral-activation': ('for (Session session : snapshot()) session.freezeForSrvcc(frozen);', 'if (frozen && mPending != null) finish(mPending, false); for (Session session : snapshot()) session.freezeForSrvcc(frozen);'),
    'swap-rollback': ('if (!previous.isHeld()) return;', 'if (previous.isHeld()) return;'),
    'stale-target': ('!mSessions.contains(target)', 'false'),
    'waiting-isolation': ('mSessions.remove(session);', 'mSessions.clear();'),
    'serialized-dispatch': ('mDispatcher = dispatcher;', 'mDispatcher = Runnable::run;'),
    'terminal-prune': ('if (session.isTerminated()) {', 'if (false) {'),
    'terminal-release': ('session.close();', ''),
    'third-session-capacity': ('mSessions.size() == 2', 'mSessions.size() == 3'),
    'waiting-answer-queue': ('else mQueued = op;', 'else op = null;'),
    'waiting-answer-cancels-dialing': ('if (op.target.endOutgoingForWaiting()) remove(op.target);', 'if (op.target.endOutgoingForWaiting()) { }'),
    'waiting-answer-cancels-unreserved-setup': ('if (other != op.target && other.isOutgoingSetup()) {', 'if (false) {'),
    'outgoing-end-freeze-boundary': ('if (op.target.endOutgoingForWaiting()) remove(op.target);', 'op.target.close(); if (op.target.isTerminated()) remove(op.target);'),
    'frozen-work-stays-queued': ('mFrozen = frozen;', 'mFrozen = false;'),
    'thawed-activation-neutral-result': ('if (op != null) finish(op, success, !op.frozenOnce || !op.actionStarted);', 'if (op != null) finish(op, success);'),
}


def run(source):
    with tempfile.TemporaryDirectory(prefix='ims-call-coordinator-') as directory:
        work = pathlib.Path(directory)
        java = work / 'CallCoordinator.java'
        java.write_text(source)
        build = subprocess.run(['javac', '-d', str(work), str(java), str(PROBE)],
                               capture_output=True, text=True)
        if build.returncode:
            raise RuntimeError(build.stderr)
        return subprocess.run(['java', '-cp', str(work),
                               'org.hamelinports.ims.call.CallCoordinatorProbe'],
                              capture_output=True, text=True)


def main():
    source = SOURCE.read_text()
    baseline = run(source)
    if baseline.returncode:
        raise RuntimeError(baseline.stderr)
    print(baseline.stdout.strip())
    for name, (before, after) in MUTATIONS.items():
        assert source.count(before) == 1, name
        mutant = run(source.replace(before, after))
        assert mutant.returncode != 0 and 'AssertionError' in mutant.stderr, name
        print('CAUGHT', name, mutant.stderr.split('AssertionError: ')[1].splitlines()[0])
    print('PASS coordinator mutations: %d/%d' % (len(MUTATIONS), len(MUTATIONS)))


if __name__ == '__main__':
    main()
