#!/usr/bin/env python3
"""Exercise the production refresh callbacks with real registration policy and SA spies."""
import argparse
from pathlib import Path
import subprocess
import tempfile

APP = Path(__file__).resolve().parents[1]
SRC = APP / 'src/org/hamelinports/ims'
SOURCE = (SRC / 'ImsRegistrationController.java').read_text()


def fragment(marker):
    start = SOURCE.index(marker)
    end = SOURCE.index('{', start) + 1
    depth = 1
    while depth:
        depth += (SOURCE[end] == '{') - (SOURCE[end] == '}')
        end += 1
    return SOURCE[start:end]


MARKERS = (
    'private enum RefreshSaOutcome', 'private static final class RegistrationDiag',
    'private void startRefresh(', 'private void handleRegistered(',
    'private void handleDeregistered(', 'private void handleOutcomeOverdue(',
    'private void abandonRefresh(', 'private void recordRefreshAbandoned(',
    'private void scheduleRefreshSaRetire(', 'private void retireRefreshSas(',
    'private void handleCallEnded(', 'private void stopStackAndReleaseSa(',
    'private void releaseDrainingSa(',
)

PROGRAM = '''package org.hamelinports.ims;
import android.os.SystemClock;
import android.os.RemoteException;
import java.net.InetAddress;
import java.util.*;
import org.hamelinports.ims.reg.*;
import org.hamelinports.ims.sip.SecurityClientOffer;

public class RefreshSecurityTest {
    static final String TAG = "fixture";
    static final long STACK_DRAIN_MS = 2000, SA_RELEASE_DRAIN_MS = 3000, T0 = 5_000_000;
    static final long SA_RETIRE_MS = 32_000;
    static int scenarios;

    static class Log {
        static List<String> lines = new ArrayList<>();
        static void i(String tag, String message) { lines.add(message); }
        static void w(String tag, String message) { lines.add(message); }
    }
    static class LogPrivacy { static String mask(String value) { return "<redacted>"; } }
    static class ImsReasonInfo { static final int CODE_LOCAL_SERVICE_UNAVAILABLE = 1; }
    static class HamelinPortsMmTelFeature { void onRegistered() {} }
    static class Reg { void onRegistered(int tech) {} }
    static class Modem {
        void sendRegistration(int slot, boolean registered, int rat, boolean voice,
                boolean sms, boolean video, String uri) throws RemoteException {}
        void sendPreference(int slot, boolean voice, boolean video, boolean sms)
                throws RemoteException {}
    }

    static class Handler {
        record Work(Object token, long at, Runnable run) {}
        final List<Work> queue = new ArrayList<>();
        void removeCallbacksAndMessages(Object token) { queue.removeIf(w -> w.token == token); }
        void postDelayed(Runnable run, Object token, long delay) {
            queue.add(new Work(token, SystemClock.now + delay, run));
        }
        long next(Object token) {
            return queue.stream().filter(w -> w.token == token).mapToLong(w -> w.at).min().orElse(-1);
        }
        void runDue() {
            for (Work work : List.copyOf(queue)) {
                if (work.at <= SystemClock.now && queue.remove(work)) work.run.run();
            }
        }
    }

    class Stack {
        boolean sent = true, lastLiveness;
        int stops, sends;
        boolean refreshRegister(String header, boolean liveness) {
            check(mAkaProvider != null && mAkaProvider.pending, "reserve before sending");
            check(header.contains("spi-c="), "send refresh Security-Client");
            sends++;
            lastLiveness = liveness;
            return sent;
        }
        void stop() { stops++; }
    }

    static class HamelinPortsAkaProviderImpl {
        final String ip;
        boolean pending, active, installFails, reservationFails;
        int switched, abandoned, closed, retired;
        boolean removedRule;
        long retireAt = -1;
        HamelinPortsAkaProviderImpl(String ip) { this.ip = ip; }
        String localIp() { return ip; }
        SecurityClientOffer beginRefresh(Random random) {
            if (reservationFails) throw new IllegalStateException("fixture");
            check(!pending && closed == 0, "provider available");
            pending = true;
            return SecurityClientOffer.initial(random);
        }
        boolean abandonRefresh() {
            if (!pending) return false;
            pending = false;
            abandoned++;
            return true;
        }
        boolean switchToRefresh(long now) {
            check(pending, "switch with pending reservation");
            pending = false;
            if (installFails) return false;
            switched++;
            if (active) retireAt = now + SA_RETIRE_MS;
            active = true;
            return true;
        }
        long nextRefreshRetireAtMs() { return retireAt; }
        int retireRefreshSas(long now, boolean callActive) {
            if (callActive || retireAt < 0 || now < retireAt) return 0;
            retireAt = -1;
            retired++;
            return 1;
        }
        void close(boolean removeRule) {
            closed++;
            removedRule = removeRule;
            pending = active = false;
            retireAt = -1;
        }
        int open() { return (pending ? 1 : 0) + (active ? 1 : 0) + (retireAt >= 0 ? 1 : 0); }
    }

    final Object mDelayedRegWork = new Object(), mRefreshSaRetireWork = new Object();
    final Object mSaReleaseWork = new Object();
    final List<HamelinPortsAkaProviderImpl> mDrainingSaProviders = new ArrayList<>();
    final HamelinPortsAkaProviderImpl original = new HamelinPortsAkaProviderImpl("local-a");
    HamelinPortsAkaProviderImpl mAkaProvider = original;
    final RegistrationState mState = new RegistrationState();
    final IwlanKeepaliveState mKeepalive = new IwlanKeepaliveState();
    final RefreshPolicy.SecurityRetryBudget mSecurityRetries = new RefreshPolicy.SecurityRetryBudget();
    final IwlanFallbackTracker mFallback = new IwlanFallbackTracker();
    final RegistrationDiag mDiag = new RegistrationDiag();
    final Handler mHandler = new Handler();
    final Stack mStack = new Stack();
    final Modem mModemBridge = new Modem();
    final Reg mRegImpl = new Reg();
    final List<InetAddress> mPcscfs = List.of();
    HamelinPortsMmTelFeature mMmTelFeature;
    String mAssociatedUri, mLastBoundIface;
    int mPcscfAttempt, mSlotId, mReportedExpiresSec = 3600, mRequestedExpiresSec = 3600;
    int mDeferredIwlanLossGen = -1, mDeferredIwlanLossReason, mDeferredIwlanLossSipCode;
    boolean mDeferredIwlanLossModem, mFrameworkRegistered, call;
    int arms, terminal, rechecks, transportFailures;
    RegistrationSnapshot published;

    boolean isCallActive() { return call; }
    boolean isIwlanIface(String iface) { return "ipsec".equals(iface); }
    void markIwlanPathDead(RegistrationState.PathEvent event, int code) {}
    void onTransportFailure(String reason) { transportFailures++; }
    void logIwlanPath(RegistrationState.PathEvent event) {}
    void releaseWakeLock(String reason) {}
    void releaseKeepaliveWakeLock() {}
    void acquireWakeLock(long duration, String reason) {}
    void reportDeregistered(int code, int sip, boolean modem) {}
    void notifyDeregistered(int code, int sip, boolean modem) {}
    void startFreshRegistration(String reason) {}
    void failTerminally(int code, String reason) { terminal++; }
    void armNextCheck() { arms++; }
    void publishSnapshot(long now) { published = mState.snapshot(now); }
    void publishState() { publishSnapshot(SystemClock.now); }
    void checkRegistration(String trigger) { rechecks++; }
    int refreshOverrideSec() { return 0; }
    int currentRegistrationTech() { return 0; }
    int currentModemBridgeRat() { return 0; }

    // CONTROLLER METHODS

    static void check(boolean value, String label) {
        if (!value) throw new AssertionError(label);
    }

    RefreshSecurityTest(boolean liveness) {
        Log.lines.clear();
        mLastBoundIface = liveness ? "ipsec" : "rmnet";
        mState.setRunning(true);
        mState.beginFresh(T0 - 2000);
        mState.onRegistered(T0, 3600, 0, liveness);
        SystemClock.now = mState.nextRefreshWindow().startMs;
    }
    void send(boolean liveness) {
        startRefresh("test", SystemClock.now);
        check(mStack.lastLiveness == liveness, "liveness flag reaches stack");
        check(mState.inFlight() == RegistrationState.Op.REFRESH
                && !mState.isRenewalPending(SystemClock.now), "refresh does not hold MO");
    }
    void response(int status, String reason, int retryAfter) {
        handleDeregistered(mState.generation(), status, reason, retryAfter, true);
    }
    void ok() { handleRegistered(mState.generation(), null); }
    void checkRetry(String reason, long delay) {
        check(reason.equals(mState.retryReason()) && mState.retryCount() == 1
                && mState.retryAtMs() == SystemClock.now + delay, "retry reason and delay");
        check(mState.snapshot(SystemClock.now).isUsable(SystemClock.now), "binding usable");
        check(RefreshPolicy.decide(mState, mState.retryAtMs()) == RefreshPolicy.Action.FRESH,
                "retry creates fresh registration");
    }
    void checkAbandoned() {
        check(original.abandoned == 1 && original.open() == 0
                && mDiag.mRefreshSaAbandoned == 1, "pending pair released");
    }
    void finish() {
        check(!original.pending, "scenario left pending reservation");
        stopStackAndReleaseSa();
        SystemClock.now += SA_RELEASE_DRAIN_MS;
        mHandler.runDue();
        check(original.open() == 0 && mDrainingSaProviders.isEmpty(), "all reservations released");
        scenarios++;
    }

    static void success(boolean liveness) {
        var test = new RefreshSecurityTest(liveness);
        long oldLease = test.mState.usableUntilMs();
        if (liveness) test.mState.onKeepaliveSuspect(test.mState.generation(), SystemClock.now);
        test.send(liveness);
        test.handleRegistered(test.mState.generation()-1, null);
        check(test.original.pending && test.original.switched == 0, "stale 200 ignored");
        test.ok();
        check(test.original.switched == 1 && test.mDiag.mRefreshSaSwitched == 1
                && test.published.isUsable(SystemClock.now) && test.arms == 1, "switch on 200");
        check(test.mState.pathHealth() == RegistrationState.PathHealth.HEALTHY
                && test.mState.inFlight() == RegistrationState.Op.NONE
                && !test.mState.isLivenessRefresh() && test.mState.usableUntilMs() > oldLease,
                "200 proves path and renews lease");
        if (liveness) check(Log.lines.stream().anyMatch(s -> s.contains("liveness REGISTER 200")),
                "liveness proof logged");
        test.finish();
    }

    static void failure(boolean liveness, int code, String reason, int retryAfter) {
        var test = new RefreshSecurityTest(liveness);
        long lease = test.mState.usableUntilMs();
        test.send(liveness);
        test.handleDeregistered(test.mState.generation()-1, code, reason, retryAfter, true);
        check(test.original.pending && test.original.abandoned == 0, "stale failure ignored");
        test.response(code, reason, retryAfter);
        test.checkAbandoned();
        check(test.mState.usableUntilMs() == lease && test.terminal == 0, "unchanged lease");
        if (liveness && code == 503) {
            check(test.mDiag.mDeregisteredCount == 0 && test.mState.retryAtMs() == -1
                    && test.mState.inFlight() == RegistrationState.Op.NONE,
                    "liveness 503 short-circuits");
        } else {
            test.checkRetry(code == 503 ? "5xx retry" : "refresh retry",
                    retryAfter == 0 ? 30_000 : retryAfter * 1000L);
            check(test.mSecurityRetries.attempts() == 0, "refresh 401 skips AKA recovery");
        }
        test.finish();
    }

    static void localFailures() {
        var test = new RefreshSecurityTest(false);
        test.send(false);
        SystemClock.now += RefreshPolicy.REFRESH_WAKELOCK_MS;
        test.handleOutcomeOverdue("test", SystemClock.now);
        test.checkAbandoned();
        test.checkRetry("refresh retry", 30_000);
        test.finish();

        test = new RefreshSecurityTest(false);
        test.mStack.sent = false;
        test.startRefresh("test", SystemClock.now);
        test.checkAbandoned();
        test.checkRetry("refresh retry", 30_000);
        test.finish();

        for (boolean noProvider : new boolean[] {false, true}) {
            test = new RefreshSecurityTest(false);
            if (noProvider) test.mAkaProvider = null;
            else test.original.reservationFails = true;
            test.mLastBoundIface = "ipsec";
            test.startRefresh("test", SystemClock.now);
            check(test.transportFailures == 0, "reservation failure is not a transport failure");
            check(test.mStack.sends == 0 && test.original.open() == 0
                    && test.mDiag.mLastRefreshSaOutcome == RefreshSaOutcome.RESERVATION_FAILED,
                    "no send when reservation fails");
            test.checkRetry("refresh retry", 30_000);
            test.finish();
        }

        test = new RefreshSecurityTest(false);
        test.send(false);
        test.handleDeregistered(test.mState.generation(), 408, "timeout", 0, false);
        test.checkAbandoned();
        test.checkRetry("refresh retry", 30_000);
        test.finish();
    }

    static void failedSwitchAndShortLease() {
        var test = new RefreshSecurityTest(false);
        test.original.installFails = true;
        test.send(false);
        test.ok();
        check(test.mDiag.mLastRefreshSaOutcome == RefreshSaOutcome.INSTALL_FAILED
                && test.original.open() == 0, "failed switch releases pair");
        test.checkRetry("refresh SA switch failed", 30_000);
        test.finish();

        test = new RefreshSecurityTest(false);
        test.send(false);
        test.mReportedExpiresSec = 1;
        test.ok();
        test.checkAbandoned();
        check(test.terminal == 1 && test.original.switched == 0, "short lease cannot switch");
        test.finish();

        test = new RefreshSecurityTest(false);
        test.send(false);
        test.mState.beginFresh(SystemClock.now);
        test.ok();
        test.checkAbandoned();
        check(test.original.switched == 0, "fresh success abandons stale reservation");
        test.finish();
    }

    static void retirement() {
        var test = new RefreshSecurityTest(false);
        test.send(false);
        test.ok();
        SystemClock.now = test.mState.nextRefreshWindow().startMs;
        test.send(false);
        test.ok();
        long due = SystemClock.now + SA_RETIRE_MS;
        check(test.mHandler.next(test.mRefreshSaRetireWork) == due, "schedule retirement on 200");
        SystemClock.now = due - 1;
        test.mHandler.runDue();
        check(test.original.retired == 0, "retain during drain");
        test.call = true;
        SystemClock.now = due;
        test.mHandler.runDue();
        check(test.original.retired == 0 && test.mHandler.next(test.mRefreshSaRetireWork) == -1,
                "defer retirement during call");
        test.call = false;
        test.handleCallEnded();
        check(test.original.retired == 1 && test.mDiag.mRefreshSaRetired == 1 && test.rechecks == 1,
                "retire on call end");
        test.finish();
    }

    static void releaseAfterStackStop(String replacementIp) {
        var test = new RefreshSecurityTest(false);
        test.send(false);
        test.ok();
        SystemClock.now = test.mState.nextRefreshWindow().startMs;
        test.send(false);
        test.ok();
        test.send(false);
        test.stopStackAndReleaseSa();
        check(test.mStack.stops == 1 && test.mAkaProvider == null && !test.original.pending,
                "stop stack, detach provider, release pending pair");
        check(test.original.open() == 2 && test.mHandler.next(test.mRefreshSaRetireWork) == -1,
                "cancel retirement and preserve installed SAs");
        test.mAkaProvider = new HamelinPortsAkaProviderImpl(replacementIp);
        SystemClock.now += SA_RELEASE_DRAIN_MS - 1;
        test.mHandler.runDue();
        check(test.original.closed == 0, "keep SAs for TCP drain");
        SystemClock.now++;
        test.mHandler.runDue();
        test.releaseDrainingSa(test.original);
        check(test.original.closed == 1 && test.original.open() == 0
                && test.original.removedRule == !test.original.localIp().equals(replacementIp),
                "close once and keep shared rule");
        var replacement = test.mAkaProvider;
        test.finish();
        check(replacement.closed == 1 && replacement.removedRule && replacement.open() == 0,
                "release replacement and its rule");
    }

    public static void main(String[] args) {
        success(false);
        success(true);
        failure(false, 401, "Unauthorized", 0);
        failure(false, 503, "Unavailable", 90);
        failure(true, 503, "Unavailable", 90);
        failure(true, 401, "SECURITY_SERVER_INVALID", 0);
        localFailures();
        failedSwitchAndShortLease();
        retirement();
        releaseAfterStackStop("local-a");
        releaseAfterStackStop("local-b");
        System.out.println("PASS refresh_security scenarios=" + scenarios);
    }
}
'''


def run(methods):
    with tempfile.TemporaryDirectory(prefix='refresh-security-') as td:
        tmp = Path(td)
        files = {
            'RefreshSecurityTest.java': PROGRAM.replace('// CONTROLLER METHODS', methods),
            'SystemClock.java': ('package android.os; public class SystemClock {'
                                 'public static long now; public static long elapsedRealtime(){return now;}}'),
            'RemoteException.java': 'package android.os; public class RemoteException extends Exception {}',
        }
        for name, value in files.items():
            (tmp / name).write_text(value)
        production = [SRC / 'reg' / (name + '.java') for name in (
            'RegistrationState', 'RegistrationSnapshot', 'RefreshPolicy', 'OutgoingGate',
            'IwlanFallbackTracker', 'IwlanKeepaliveState')]
        production.append(SRC / 'sip/SecurityClientOffer.java')
        production.append(SRC / 'net/IntegrityAlgorithm.java')
        built = subprocess.run(['javac', '-d', td, *tmp.glob('*.java'), *production],
                               capture_output=True, text=True)
        assert built.returncode == 0, built.stderr
        return subprocess.run(['java', '-cp', td, 'org.hamelinports.ims.RefreshSecurityTest'],
                              capture_output=True, text=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--mutants', action='store_true')
    args = parser.parse_args()
    methods = '\n'.join(fragment(marker) for marker in MARKERS)
    result = run(methods)
    assert result.returncode == 0, result.stderr
    print(result.stdout, end='')
    if args.mutants:
        cases = [
            ('failure-leaks', 'abandonRefresh(statusCode);', '', 'pending pair released'),
            ('liveness-401-short-circuited', ' && statusCode != 401', '', 'retry reason and delay'),
            ('overdue-leaks', 'abandonRefresh(-1);\n        releaseWakeLock("outcome overdue");',
             'releaseWakeLock("outcome overdue");', 'pending pair released'),
            ('retire-during-call', 'SystemClock.elapsedRealtime(), callActive);',
             'SystemClock.elapsedRealtime(), false);', 'defer retirement during call'),
            ('no-retirement-scheduled', '                scheduleRefreshSaRetire();', '',
             'schedule retirement on 200'),
            ('immediate-release', 'mSaReleaseWork, SA_RELEASE_DRAIN_MS);',
             'mSaReleaseWork, 0);', 'keep SAs for TCP drain'),
            ('reservation-failure-as-transport', '        if (offer != null) {\n            markIwlanPathDead', '        if (true) {\n            markIwlanPathDead',
             'reservation failure is not a transport failure'),
            ('shared-rule-removed', 'provider.close(removeRoutingRule);', 'provider.close(true);',
             'close once and keep shared rule'),
        ]
        for label, before, after, assertion in cases:
            assert methods.count(before) == 1, label
            result = run(methods.replace(before, after))
            assert result.returncode != 0 and 'AssertionError: ' + assertion in result.stderr, (label, result.stderr)
        print(f'PASS refresh_security mutants_killed={len(cases)}')


if __name__ == '__main__':
    main()
