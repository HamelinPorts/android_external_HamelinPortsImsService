#!/usr/bin/env python3
"""Compile the entire production invite handler with real DUM/SDP/UDP and JNI spies."""
from pathlib import Path
import argparse
import hashlib
import json
import resource
import subprocess
import tempfile

APP = Path(__file__).resolve().parents[1]
ROOT = APP.parents[2]
BUILD = Path('/tmp/hamelinports-367-dum-host')
RESIP = ROOT / 'external/resiprocate'
resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
source = (APP / 'jni/hamelinports_ims_jni.cpp').read_text()
p = argparse.ArgumentParser()
p.add_argument('--report-json', type=Path)
a = p.parse_args()

def fragment(text, marker):
    start = text.index(marker)
    opening = text.index('{', start)
    end, depth = opening + 1, 1
    while depth:
        depth += (text[end] == '{') - (text[end] == '}')
        end += 1
    return text[start:end]

def production(text):
    return '\n'.join(fragment(text, marker) + ';' for marker in (
        'class OutgoingCallDialogSet', 'class CallControlCommand', 'class HamelinPortsInviteHandler'))

mutations = {
    'terminal-log-omitted': (
        'LOGI("INVITE onTerminated reason=%d", (int)reason);',
        '', 'MO/MT terminal enum log missing or duplicated'),
    'incoming-notification-failure-unanswered': (
        'if (!notified) h->reject(500);', '',
        'unavailable incoming listener left INVITE unanswered'),
    'missing-incoming-listener-unanswered': (
        'if (!bridgeIncomingCallListener(mBridge).isSet() || !gIds.incomingInvite) {\n            h->reject(500);',
        'if (!bridgeIncomingCallListener(mBridge).isSet() || !gIds.incomingInvite) {',
        'unavailable incoming listener left INVITE unanswered'),
    'jni-unavailable-incoming-unanswered': (
        'if (!env) { h->reject(500); return; }', 'if (!env) return;',
        'unavailable incoming listener left INVITE unanswered'),
    'local-notification-failure-misclassified': (
        'if (!notified) h->reject(500);', 'if (!notified) h->reject(488);',
        'local notification failure used wrong SIP response'),
    'remote-commit-after-terminal-delivery': (
        'if (state.ended || !state.session.isValid() || state.session->isTerminated()) return;', '',
        'terminal endpoint delivery emitted remote commit'),
    'remote-commit-omits-media-delivery': (
        'if (remote) deliverAnswer(state.session, *remote, true);', '/* endpoint delivery omitted */',
        'remote commit lost answered codec'),
    'late-accept-reports-without-compensation': (
        'state->operation = operation;\n                recoverModification(*state);',
        'modificationResult(*state, operation, 408, direction);',
        'late accepted transaction was not compensated'),
    'remote-invite-commits-before-ack': (
        'state->remoteAwaitingAck = msg.method() == resip::INVITE;', 'state->remoteAwaitingAck = false;',
        'remote INVITE committed before ACK'),
    'frozen-offer-bypasses-fence': (
        '!state || state->frozen || state->remoteOperation || state->ended',
        '!state || state->remoteOperation || state->ended', 'frozen offer reached listener'),
    'frozen-answer-bypasses-fence': (
        'if (answer.empty() || state->frozen)', 'if (answer.empty())', 'frozen answer reached wire'),
    'frozen-commit-bypasses-fence': (
        'if (state.frozen) { state.remoteCommitDeferred = true; return; }', '', 'frozen commit reached listener'),
    'freeze-leaves-offer-unanswered': (
        fragment(source, 'if (state->remoteOperation && !state->remoteAnswered && state->session.isValid())'),
        '', 'freeze left remote offer unanswered'),
    'rejected-compensation-keeps-dialog-alive': (
        'if (state->recovering) { h->end(); return; }', 'if (state->recovering) return;',
        'rejected compensation did not end dialog'),
    'delivery-ignores-answered-payload-preference': (
        'negotiatedCodec(m, findMedium(localSdp, "audio"), remote, modification)',
        'negotiatedCodec(m, findMedium(localSdp, "audio"), remote, false)',
        'remote commit lost answered codec'),
    'frozen-accepted-answer-reaches-media': (
        fragment(source, 'if (state && state->frozen) {\n            state->answerDeferred'),
        '', 'initial dialog connected before thaw'),
    'frozen-accepted-transaction-forgotten': (
        fragment(source, 'if (state->answerDeferred && !state->answerDeferredRemote && state->operation == operation)'),
        '', 'frozen accepted transaction was forgotten'),
    'raw-offer-uses-string-jni': (
        'jbyteArray jSdp = sdpBytes(env, raw);', 'auto jSdp = env->NewStringUTF(raw.c_str());',
        'remote SDP was not a byte array'),
    'recovery-notification-follows-media-direction': (
        'if (!state->cancelled) modificationRecovery(*state, operation, 488);\n                negotiatedDirection(*state);',
        'negotiatedDirection(*state);\n                if (!state->cancelled) modificationRecovery(*state, operation, 488);',
        'recovery media fence was notified too late'),
    'format-string-uses-modified-utf8': (
        'jstring jFmtp  = sdpString(env, audioFmtp);',
        'jstring jFmtp  = env->NewStringUTF(audioFmtp.c_str());', 'non-ASCII bytes reached NewStringUTF'),
    'four-byte-unicode-loses-supplementary-scalar': (
        'scalar -= 0x10000;', 'scalar = 0;', 'valid Unicode fmtp was not preserved'),
    'initial-connected-bypasses-freeze': (
        'if (state.frozen) { state.connectedDeferred = true; return; }', '',
        'initial dialog connected before thaw'),
}
results = []
baseline = None
with tempfile.TemporaryDirectory(prefix='ims-native-dialog-') as directory:
    work = Path(directory)
    for name, mutation in [('production', None)] + list(mutations.items()):
        candidate = source
        if mutation:
            before, after, expected = mutation
            assert candidate.count(before) == 1, (name, candidate.count(before))
            candidate = candidate.replace(before, after)
        (work / 'production_invite_handler.inc').write_text(production(candidate))
        loop = fragment(candidate, 'while (mDumRun.load())')
        (work / 'production_dum_loop.inc').write_text(loop[loop.index('{') + 1:-1])
        exe = work / 'test'
        build = subprocess.run(['g++', '-std=c++17', '-DHAVE_CONFIG_H', '-I' + str(work),
            '-I' + str(BUILD), '-I' + str(RESIP), '-I' + str(APP / 'jni'), str(APP / 'tests/host/native/native_call_dialog_test.cpp'),
            str(BUILD / 'resip/dum/libdum.a'), str(BUILD / 'resip/stack/libresip.a'),
            str(BUILD / 'rutil/librutil.a'), str(BUILD / 'rutil/dns/ares/libresipares.a'),
            '-lpthread', '-ldl', '-o', str(exe)], capture_output=True, text=True)
        assert build.returncode == 0, name + ' compile failed\n' + build.stderr
        result = subprocess.run([str(exe)], capture_output=True, text=True, timeout=45)
        if mutation:
            assert result.returncode == 1 and 'native dialog assertion ' in result.stderr and expected in result.stderr, name + ' did not reach expected assertion: ' + result.stderr
            results.append({'mutation': name, 'compile_exit': build.returncode, 'exit': result.returncode,
                            'target': before, 'replacement': after, 'assertion': result.stderr.strip()})
            print('CAUGHT at runtime:', name, flush=True)
        else:
            assert result.returncode == 0, result.stdout + result.stderr
            baseline = {'compile_exit': build.returncode, 'exit': result.returncode,
                        'output': result.stdout.strip()}
            print(result.stdout.strip(), flush=True)
if a.report_json:
    a.report_json.write_text(json.dumps({'source_sha256': hashlib.sha256(source.encode()).hexdigest(),
        'fixture_sha256': hashlib.sha256((APP / 'tests/host/native/native_call_dialog_test.cpp').read_bytes()).hexdigest(),
        'baseline': baseline, 'controls': results}, indent=2) + '\n')
print(f'Native complete dialog mutations: {len(mutations)}/{len(mutations)} caught')
