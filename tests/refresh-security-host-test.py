#!/usr/bin/env python3
"""Exercise the production refresh callbacks with real registration policy and SA spies."""
import argparse
from pathlib import Path
import runpy
import subprocess
import tempfile

APP = Path(__file__).resolve().parents[1]
SRC = APP / 'src/org/hamelinports/ims'
SOURCE = (SRC / 'ImsRegistrationController.java').read_text()
PROVIDER = 'sip/HamelinPortsAkaProviderImpl.java'
PROVIDER_SOURCE = (SRC / PROVIDER).read_text()
# This driver steers its own SystemClock.
IPSEC_SPIES = {name: body for name, body in
               runpy.run_path(str(APP / 'tests/security-registration-host-test.py'))['stubs'].items()
               if name != 'android/os/SystemClock.java'}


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
    'private void recordRefreshSaRetired(',
    'private void handleCallEnded(', 'private void stopStackAndReleaseSa(',
    'private void releaseDrainingSa(', 'private SecurityClientOffer offerInUse(',
)

PROGRAM = '''package org.hamelinports.ims;
import android.content.Context;
import android.net.IpSecManager;
import android.os.SystemClock;
import android.os.RemoteException;
import java.net.InetAddress;
import java.util.*;
import org.hamelinports.ims.net.IpsecHelper;
import org.hamelinports.ims.reg.*;
import org.hamelinports.ims.sip.SecurityClientOffer;

public class RefreshSecurityTest {
    static final String TAG = "fixture";
    static final long STACK_DRAIN_MS = 2000, SA_RELEASE_DRAIN_MS = 3000, T0 = 5_000_000;
    static final long SA_RETIRE_MS =
            org.hamelinports.ims.sip.HamelinPortsAkaProviderImpl.REFRESH_SA_DRAIN_MS;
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
        final Context context = new Context();
        final org.hamelinports.ims.sip.HamelinPortsAkaProviderImpl provider;
        boolean pending, installFails, reservationFails;
        int switched, abandoned, closed, retired;
        boolean removedRule;
        HamelinPortsAkaProviderImpl(String ip) {
            try {
                InetAddress local = InetAddress.getLoopbackAddress();
                var reserved = IpsecHelper.reserveInbound(context, local, null);
                var offer = SecurityClientOffer.initial(new Random(5))
                        .withReservedSpis(reserved.inSpi.getSpi(), reserved.inSpiS.getSpi());
                provider = new org.hamelinports.ims.sip.HamelinPortsAkaProviderImpl(
                        context, 0, offer, local, local, ip, reserved);
                check(provider.onAuthChallenge(new byte[16], new byte[16],
                        60000, 60001, 6200, 6201, "hmac-md5-96") != null, "install AKA set");
            } catch (Exception e) {
                throw new AssertionError(e);
            }
        }
        String localIp() { return provider.localIp(); }
        SecurityClientOffer beginRefresh(Random random) throws Exception {
            if (reservationFails) throw new IllegalStateException("fixture");
            check(!pending && closed == 0, "provider available");
            SecurityClientOffer offer = provider.beginRefresh(random);
            pending = true;
            return offer;
        }
        boolean abandonRefresh() {
            if (!provider.abandonRefresh()) return false;
            pending = false;
            abandoned++;
            return true;
        }
        int switchToRefresh(long now) {
            check(pending, "switch with pending reservation");
            pending = false;
            if (installFails) IpSecManager.failAt = IpSecManager.actions + 1;
            try {
                int count = provider.switchToRefresh(now);
                if (count >= 0) switched++;
                return count;
            } finally {
                IpSecManager.failAt = -1;
            }
        }
        SecurityClientOffer currentOffer() { return provider.currentOffer(); }
        long nextRefreshRetireAtMs() { return provider.nextRefreshRetireAtMs(); }
        int retireRefreshSas(long now, boolean callActive) {
            int count = provider.retireRefreshSas(now, callActive);
            retired += count;
            return count;
        }
        void close(boolean removeRule) {
            closed++;
            removedRule = removeRule;
            provider.close(removeRule);
        }
        long open() {
            long pairs = context.manager.ownedSpis.stream().filter(s -> s.inbound && !s.closed).count() / 2;
            return pairs - (closed == 0 ? 1 : 0); // Exclude the AKA pair.
        }
    }

    final Object mDelayedRegWork = new Object(), mRefreshSaRetireWork = new Object();
    final Object mSaReleaseWork = new Object();
    final List<HamelinPortsAkaProviderImpl> mDrainingSaProviders = new ArrayList<>();
    final HamelinPortsAkaProviderImpl original;
    HamelinPortsAkaProviderImpl mAkaProvider;
    /** Stands for the registration attempt's offer; never the provider's. */
    final SecurityClientOffer mSecurityOffer = SecurityClientOffer.initial(new Random(9));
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
        IpSecManager.reset();
        original = new HamelinPortsAkaProviderImpl("local-a");
        mAkaProvider = original;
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
        SecurityClientOffer registered = test.offerInUse();
        check(registered == test.original.currentOffer(), "de-REGISTER base is the AKA offer");
        test.send(liveness);
        test.handleRegistered(test.mState.generation()-1, null);
        check(test.original.pending && test.original.switched == 0, "stale 200 ignored");
        check(test.offerInUse() == registered, "pending refresh is not in use");
        test.ok();
        check(test.offerInUse() != registered && test.offerInUse() == test.original.currentOffer(),
                "de-REGISTER base follows the refresh pair");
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

    static void checkInboundPairs(int pairs) {
        check(IpSecManager.spis.stream().filter(s -> s.inbound && !s.closed).count() == 2 * pairs,
                "open inbound SPI count");
        check(IpSecManager.transforms.stream().filter(t -> t.inbound && !t.closed).count() == 2 * pairs,
                "open inbound transform count");
    }

    static void refreshDuringCall() {
        var test = new RefreshSecurityTest(false);
        test.call = true;
        for (int i = 0; i < 5; i++) {
            SystemClock.now = test.mState.nextRefreshWindow().startMs;
            test.mHandler.runDue();
            test.send(false);
            test.ok();
            checkInboundPairs(i == 0 ? 2 : 3);
            int early = Math.max(0, i - 1);
            check(test.original.retired == 0 && test.mDiag.mRefreshSaRetired == early,
                    "count early retirements during call");
            check(Log.lines.stream().filter(s -> s.equals("SECURITY_SWITCH outcome=RETIRED count=1"))
                    .count() == early, "log early retirements during call");
        }
        check(test.mDiag.mRefreshSaSwitched == 5, "five accepted refreshes");
        long due = SystemClock.now + SA_RETIRE_MS;
        test.call = false;
        test.handleCallEnded();
        checkInboundPairs(3);
        SystemClock.now = due;
        test.mHandler.runDue();
        checkInboundPairs(2);
        check(test.original.retired == 1 && test.mDiag.mRefreshSaRetired == 4,
                "drain the remaining previous pair");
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
        refreshDuringCall();
        releaseAfterStackStop("local-a");
        releaseAfterStackStop("local-b");
        System.out.println("PASS refresh_security scenarios=" + scenarios);
    }
}
'''


def run(methods, provider=PROVIDER_SOURCE):
    with tempfile.TemporaryDirectory(prefix='refresh-security-') as td:
        tmp = Path(td)
        files = {
            'RefreshSecurityTest.java': PROGRAM.replace('// CONTROLLER METHODS', methods),
            'SystemClock.java': ('package android.os; public class SystemClock {'
                                 'public static long now; public static long elapsedRealtime(){return now;}}'),
            'RemoteException.java': 'package android.os; public class RemoteException extends Exception {}',
            'org/hamelinports/ims/' + PROVIDER: provider,
            **IPSEC_SPIES,
        }
        for name, value in files.items():
            path = tmp / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(value)
        production = [SRC / 'reg' / (name + '.java') for name in (
            'RegistrationState', 'RegistrationSnapshot', 'RefreshPolicy', 'OutgoingGate',
            'IwlanFallbackTracker', 'IwlanKeepaliveState')]
        production += [SRC / name for name in ('sip/SecurityClientOffer.java', 'sip/AkaProvider.java',
                                               'sip/AkaResult.java', 'net/IpsecHelper.java',
                                               'net/IntegrityAlgorithm.java', 'net/SaParameters.java',
                                               'net/SaTransaction.java')]
        built = subprocess.run(['javac', '-d', td, *tmp.rglob('*.java'), *production],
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
            ('early-retirement-not-reported', '                recordRefreshSaRetired(retired);', '',
             'count early retirements during call'),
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
            ('deregister-registration-offer', 'mAkaProvider.currentOffer() : mSecurityOffer',
             'mSecurityOffer : mSecurityOffer', 'de-REGISTER base is the AKA offer'),
        ]
        for label, before, after, assertion in cases:
            assert methods.count(before) == 1, label
            result = run(methods.replace(before, after))
            assert result.returncode != 0 and 'AssertionError: ' + assertion in result.stderr, (label, result.stderr)
        limits = [('no-early-close', 'false && mRetiringRefreshes.size() > 1'),
                  ('keeps-two-previous-pairs', 'mRetiringRefreshes.size() > 2')]
        before = 'mRetiringRefreshes.size() > 1'
        assert PROVIDER_SOURCE.count(before) == 1
        for label, after in limits:
            result = run(methods, PROVIDER_SOURCE.replace(before, after))
            assert result.returncode != 0 and 'AssertionError: open inbound SPI count' in result.stderr, (label, result.stderr)
        print(f'PASS refresh_security mutants_killed={len(cases) + len(limits)}')


if __name__ == '__main__':
    main()
