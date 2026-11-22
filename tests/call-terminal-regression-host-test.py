#!/usr/bin/env python3
"""Exercise terminal/REGISTER controls with per-session command signatures."""
from pathlib import Path
import ast
import subprocess
import tempfile

APP = Path(__file__).resolve().parents[1]
ROOT = APP.parents[2]
java = (APP / 'src/org/hamelinports/ims/HamelinPortsCallSession.java').read_text()
old = ast.parse((APP / 'tests/call-cancel-host-test.py').read_text())


def fixture(name):
    for node in old.body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in node.targets):
            value = node.value
            if isinstance(value, ast.Call): value = value.func.value
            return ast.literal_eval(value)
    raise AssertionError('missing retained fixture')


def fragment(source, marker):
    start = source.index(marker)
    opening = source.index('{', start)
    end, depth = opening + 1, 1
    while depth:
        depth += (source[end] == '{') - (source[end] == '}')
        end += 1
    return source[start:end]


terminal = fragment(java, 'public synchronized void terminate(int reason)')
program = fixture('local_end_program').replace('void endCall()', 'void endSession(long token)')
program = program.replace('CODE_SIP_TEMPRARILY_UNAVAILABLE = 2;',
                          'CODE_SIP_TEMPRARILY_UNAVAILABLE = 2, CODE_SIP_REQUEST_TIMEOUT = 3, CODE_USER_TERMINATED_BY_REMOTE = 510;')
program = program.replace('Controller mRegController', 'Integer mDeferredTerminateReason;\n    class Hold { long token = 1; }\n    Hold mHold = new Hold();\n    Controller mRegController')
program = program.replace('TERMINATE\n', terminal + '\n')
program = program.replace('TERMINATED\n', fragment(java, '@Override public void onTerminated(').replace('@Override ', '') + '\n')
program = program.replace('FAILURE\n', fragment(java, '@Override public void onFailure(').replace('@Override ', '') + '\n')
program = program.replace('ImsReasonInfo(int a, int b, String c) {}',
                          'final int code; ImsReasonInfo(int a, int b, String c) { code = a; }')
program = program.replace('int ended, failed;', 'int ended, failed, reason;')
program = program.replace('void callSessionTerminated(ImsReasonInfo r) { ended++; }',
                          'void callSessionTerminated(ImsReasonInfo r) { ended++; reason = r.code; }')
reason_checks = '''LocalEndProbe internal = new LocalEndProbe();
        internal.terminate(17);
        check(internal.mListener.ended == 1 && internal.mListener.reason == 17);
        internal.terminate(ImsReasonInfo.CODE_USER_TERMINATED);
        check(internal.mListener.ended == 1 && internal.mListener.reason == 17);
        LocalEndProbe user = new LocalEndProbe();
        user.terminate(ImsReasonInfo.CODE_USER_TERMINATED);
        check(user.mListener.reason == ImsReasonInfo.CODE_USER_TERMINATED);
        LocalEndProbe nativeTimeout = new LocalEndProbe();
        nativeTimeout.onTerminated(408, "ACK timeout");
        check(nativeTimeout.mListener.reason == ImsReasonInfo.CODE_SIP_REQUEST_TIMEOUT);
        '''
program = program.replace('System.out.println("Java local-end terminal:',
                          reason_checks + 'System.out.println("Java local-end terminal:')
callback = 'mListener.callSessionTerminated(new ImsReasonInfo(\n                            reason, 0, "Call terminated"));'
cas = 'if (!mTerminalReported.compareAndSet(false, true)) return;'
assert program.count(callback) == 1 and cas in terminal
cases = [('production', program),
         ('local terminal removed', program.replace(callback, ';')),
         ('local CAS removed', program.replace(terminal, terminal.replace(cas, '', 1))),
         ('local reason overwritten', program.replace(callback,
              callback.replace('reason, 0', 'ImsReasonInfo.CODE_USER_TERMINATED, 0'))),
         ('native timeout reason overwritten', program.replace('reasonCode == 408 ?', 'false ?'))]
with tempfile.TemporaryDirectory(prefix='ims-367-terminal-') as directory:
    tmp = Path(directory)
    jdk = ROOT / 'prebuilts/jdk/jdk21/linux-x86/bin'
    for index, (name, candidate) in enumerate(cases):
        src = tmp / 'LocalEndProbe.java'
        src.write_text(candidate)
        subprocess.run([str(jdk / 'javac'), '-d', str(tmp), str(src),
                        str(APP / 'src/org/hamelinports/ims/call/SipStatus.java')], check=True)
        result = subprocess.run([str(jdk / 'java'), '-cp', str(tmp), 'LocalEndProbe'], capture_output=True, text=True)
        if index == 0:
            assert result.returncode == 0, result.stderr
            print(result.stdout.strip())
        else:
            assert result.returncode != 0 and 'AssertionError' in result.stderr, name
            print('CAUGHT at runtime:', name)
    resip = (ROOT / 'external/resiprocate/resip/stack/TransactionState.cxx').read_text()
    start = resip.index('         case 503:', resip.index('TransactionState::sendToTU('))
    end = resip.index('         case 408:', start)
    register = fixture('register_program').replace('BRANCH', resip[start:end])
    src = tmp / 'register.cpp'
    src.write_text(register)
    exe = tmp / 'register'
    subprocess.run(['g++', '-std=c++17', '-Wall', '-Wextra', '-Werror', str(src), '-o', str(exe)], check=True)
    subprocess.run([str(exe)], check=True)
print('Retained terminal mutations: 4/4 caught after compilation')
