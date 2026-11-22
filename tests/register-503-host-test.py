#!/usr/bin/env python3
"""Compile the production REGISTER 503 DNS decision and its regression controls.

This probes policy with a DNS spy; it is not a SIP transport integration test.
"""
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[4]
source = (root / 'external/resiprocate/resip/stack/TransactionState.cxx').read_text()
start = source.index('         case 503:', source.index('TransactionState::sendToTU('))
branch = source[start:source.index('         case 408:', start)]
program = r'''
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
    std::cout << "REGISTER production 503 branch: 5 checks PASS (DNS spy)\n";
}
'''.replace('BRANCH', branch)
with tempfile.TemporaryDirectory(prefix='ims-register-') as tmp:
    tmp = Path(tmp)
    (tmp / 'probe.cpp').write_text(program)
    subprocess.run(['c++', '-std=c++17', '-Wall', '-Wextra', '-Werror', str(tmp / 'probe.cpp'), '-o', str(tmp / 'probe')], check=True)
    subprocess.run([str(tmp / 'probe')], check=True)
