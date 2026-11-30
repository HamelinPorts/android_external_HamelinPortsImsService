#!/usr/bin/env python3
"""Compatibility entry for current per-session terminal, CANCEL and REGISTER tests.

Literal fixtures remain available to call-terminal-regression-host-test.py.
The former global-call handler fragments predate per-session DUM ownership;
the complete current production handler is exercised by native-dialog instead.
"""
import argparse
from pathlib import Path
import subprocess,sys
local_end_program = r'''
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.CountDownLatch;
import org.hamelinports.ims.call.SipStatus;
public class LocalEndProbe {
    static final String TAG = "test";
    static class Log {
        static void i(String a, String b) {}
        static void w(String a, String b) {}
        static void w(String a, String b, Exception e) {}
        static void e(String a, String b) {}
        static void e(String a, String b, Exception e) {}
    }
    static class ImsReasonInfo {
        static final int CODE_USER_TERMINATED = 1, CODE_SIP_TEMPRARILY_UNAVAILABLE = 2;
        ImsReasonInfo(int a, int b, String c) {}
    }
    static class Listener {
        int ended, failed;
        void callSessionTerminated(ImsReasonInfo r) { ended++; }
        void callSessionInitiatedFailed(ImsReasonInfo r) { failed++; }
    }
    static class DeferredRequests { static class Entry { void cancel() {} } }
    class Stack {
        java.util.ArrayDeque<Runnable> queue = new java.util.ArrayDeque<>();
        boolean started, ended, failEnd;
        Runnable synchronousCallback;
        void enqueueStart() { queue.add(() -> started = true); }
        void endCall() {
            if (synchronousCallback != null) synchronousCallback.run();
            if (failEnd) throw new IllegalStateException();
            queue.add(() -> ended = started); // DUM may end without any Java callback.
        }
        void drain() { while (!queue.isEmpty()) queue.remove().run(); }
    }
    class Controller { Stack stack = new Stack(); Stack stack() { return stack; } }
    Controller mRegController = new Controller();
    Listener mListener = new Listener();
    AtomicBoolean mTerminated = new AtomicBoolean(), mTerminalReported = new AtomicBoolean();
    DeferredRequests.Entry mDeferredStart;
    boolean mSrvccStarted, failCleanup;
    int cleanups;
    void cleanup() { cleanups++; if (failCleanup) throw new IllegalStateException(); }
    TERMINATE
    TERMINATED
    FAILURE
    static int checks;
    static void check(boolean b) { checks++; if (!b) throw new AssertionError(); }
    static void await(CountDownLatch latch) {
        try { latch.await(); } catch (InterruptedException e) { throw new AssertionError(e); }
    }
    public static void main(String[] args) throws Exception {
        // No InviteSession exists for no-1xx or 100-only. Final responses destroy
        // DUM's set silently: deliberately never deliver a native callback here.
        for (boolean onlyTrying : new boolean[]{false, true}) {
            for (int finalCode : new int[]{487, 408, 486, 503}) {
                LocalEndProbe p = new LocalEndProbe();
                p.mRegController.stack.enqueueStart();
                if (onlyTrying) p.mRegController.stack.drain();
                p.terminate(0);
                check(p.mListener.ended == 1 && p.mListener.failed == 0);
                p.mRegController.stack.drain();
                check(p.mRegController.stack.ended && p.cleanups == 1);
                p.terminate(0);
                p.onTerminated(finalCode, "late");
                p.onFailure(finalCode, "late");
                check(p.mListener.ended == 1 && p.mListener.failed == 0 && p.cleanups == 1);
            }
        }
        for (boolean failure : new boolean[]{false, true}) {
            LocalEndProbe p = new LocalEndProbe();
            p.mRegController.stack.synchronousCallback = () -> {
                if (failure) p.onFailure(503, "racing end");
                else p.onTerminated(487, "racing end");
            };
            p.terminate(0);
            check(p.mListener.ended == 1 && p.mListener.failed == 0 && p.cleanups == 1);
        }
        LocalEndProbe failedEnd = new LocalEndProbe();
        failedEnd.mRegController.stack.failEnd = true;
        failedEnd.terminate(0);
        check(failedEnd.mListener.ended == 1 && failedEnd.cleanups == 1);
        LocalEndProbe failedCleanup = new LocalEndProbe();
        failedCleanup.failCleanup = true;
        try { failedCleanup.terminate(0); } catch (IllegalStateException expected) {}
        check(failedCleanup.mListener.ended == 1);
        for (int n = 0; n < 64; n++) {
            LocalEndProbe p = new LocalEndProbe();
            CountDownLatch gate = new CountDownLatch(1);
            Thread local = new Thread(() -> { await(gate); p.terminate(0); });
            Thread nativeEnd = new Thread(() -> { await(gate); p.onTerminated(487, "race"); });
            local.start(); nativeEnd.start(); gate.countDown(); local.join(); nativeEnd.join();
            check(p.mListener.ended == 1 && p.mListener.failed == 0 && p.cleanups == 1);
        }
        LocalEndProbe srvcc = new LocalEndProbe();
        srvcc.mSrvccStarted = true;
        srvcc.terminate(0);
        check(srvcc.mListener.ended == 0 && !srvcc.mTerminalReported.get());
        System.out.println("Java local-end terminal: " + checks + " checks PASS");
    }
}
'''
register_program = r'''
#include <cassert>
#include <iostream>
enum Method { REGISTER, INVITE, MESSAGE };
namespace resip { enum Header { h_RetryAfter }; struct Timer { static unsigned getTimeMs() { return 0; } }; }
struct Retry {
    unsigned retry;
    bool isWellFormed() const { return true; }
    unsigned value() const { return retry; }
};
struct Message {
    Method methodValue;
    unsigned retry;
    bool present;
    Method method() const { return methodValue; }
    bool exists(resip::Header) const { return present; }
    Retry const_header(resip::Header) const { return {retry}; }
};
struct Dns { int blacklisted = 0; void blacklistLast(unsigned) { blacklisted++; } };
void respond(Message* sipMsg, Dns* mDnsResult) { switch (503) { BRANCH } }
int main() {
    Dns dns;
    Message reg{REGISTER, 300, true}, invite{INVITE, 300, true}, sms{MESSAGE, 300, true};
    respond(&reg, &dns); assert(dns.blacklisted == 0);
    respond(&invite, &dns); assert(dns.blacklisted == 1);
    respond(&sms, &dns); assert(dns.blacklisted == 2);
    invite.retry = 0; respond(&invite, &dns); assert(dns.blacklisted == 2);
    invite.retry = 300; invite.present = false;
    respond(&invite, &dns); assert(dns.blacklisted == 2);
    std::cout << "REGISTER production 503 branch: 5 checks PASS (no wire test)\n";
}
'''

if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--root',type=Path,required=True);p.add_argument('--candidate',type=Path);a=p.parse_args()
 if a.candidate:p.error('Overlay mode retired; run current per-session test drivers from the candidate tree')
 tests=a.root/'packages/apps/HamelinPortsImsService/tests'
 for name in ['call-terminal-regression-host-test.py','native-dialog-host-test.py']:
  subprocess.run([sys.executable,str(tests/name)],check=True)
 print('PASS legacy_entry current_terminal_and_full_native_handler=VERIFIED')
