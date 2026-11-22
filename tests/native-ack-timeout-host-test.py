#!/usr/bin/env python3
"""Drop real ACK packets with production threaded stack, DUM loop and invite handler."""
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
parser = argparse.ArgumentParser()
parser.add_argument('--report-json', type=Path)
parser.add_argument('--case')
parser.add_argument('--fast-baseline', action='store_true')
args = parser.parse_args()
source = (APP / 'jni/hamelinports_ims_jni.cpp').read_text()

def fragment(text, marker):
    start=text.index(marker);opening=text.index('{',start);end=opening+1;depth=1
    while depth:
        depth+=(text[end]=='{')-(text[end]=='}');end+=1
    return text[start:end]

cases = {
    'production': (None, None, False, None),
    'production-mt': (None, None, True, None),
    'production-frozen': (None, None, True, None),
    'production-detached': (None, None, True, None),
    'application-timer-pump-omitted': ('mStack->processTimers();', '', False,
        'missing ACK did not produce bounded BYE'),
    'ack-timeout-uses-default-reason': (fragment(source, 'void onAckNotReceived('), '', True,
        'ACK timeout BYE lost SIP cause'),
    'ack-timeout-status-lost': ('terminalState && terminalState->ackTimedOut ? 408 : (int)reason',
        '(int)reason', True, 'ACK timeout callback lost SIP cause'),
    'ack-timeout-bye-omitted': ('h->end(reasons);', '', True,
        'missing ACK did not produce bounded BYE'),
    'frozen-ack-timeout-sends-bye': ('if (state && state->frozen) return;', '', True,
        'frozen ACK timeout sent BYE or committed media'),
    'thaw-forgets-ack-timeout': (fragment(source,'if (state->ackTimedOut)'), '', True,
        'missing ACK did not produce bounded BYE'),
}
results=[]
for name,(before,after,fast,expected) in cases.items():
    if args.case and args.case!=name:continue
    fast=fast or args.fast_baseline
    candidate=source
    if before:
        assert source.count(before)==1,name
        candidate=candidate.replace(before,after)
    with tempfile.TemporaryDirectory(prefix='ims-ack-timeout-') as directory:
        work=Path(directory)
        production='\n'.join(fragment(candidate,marker)+';' for marker in (
            'class OutgoingCallDialogSet','class CallControlCommand','class HamelinPortsInviteHandler'))
        (work/'production_invite_handler.inc').write_text(production)
        loop=fragment(candidate,'while (mDumRun.load())')
        (work/'production_dum_loop.inc').write_text(loop[loop.index('{')+1:-1])
        exe=work/'probe'
        build=subprocess.run(['g++','-std=c++17','-DHAVE_CONFIG_H','-I'+str(work),
            '-I'+str(BUILD),'-I'+str(RESIP),'-I'+str(APP/'jni'),str(APP/'tests/host/native/native_call_dialog_test.cpp'),
            str(BUILD/'resip/dum/libdum.a'),str(BUILD/'resip/stack/libresip.a'),
            str(BUILD/'rutil/librutil.a'),str(BUILD/'rutil/dns/ares/libresipares.a'),
            '-lpthread','-ldl','-o',str(exe)],capture_output=True,text=True)
        assert build.returncode==0,name+' compile failed\n'+build.stderr
        mode='ack-timeout-fast' if fast else 'ack-timeout'
        if name=='production-mt':mode='ack-timeout-mt-fast'
        if name in ('production-frozen','frozen-ack-timeout-sends-bye','thaw-forgets-ack-timeout'):
            mode='ack-timeout-frozen'
        if name=='production-detached':mode='ack-timeout-detached'
        result=subprocess.run([str(exe),mode],
            capture_output=True,text=True,timeout=45)
        if expected:
            assert result.returncode==1 and expected in result.stderr,name+' wrong failure exit='+str(result.returncode)+': '+result.stdout+result.stderr
            if name=='application-timer-pump-omitted':
                assert 'terminal=0 peerEnded=0 discardedAcks=1 commits=0' in result.stdout, 'old loop did not reproduce stalled ACK wait'
            print('CAUGHT at runtime: '+name,flush=True)
        else:
            assert result.returncode==0,result.stdout+result.stderr
            print(result.stdout.strip(),flush=True)
        results.append({'case':name,'compile_exit':build.returncode,'exit':result.returncode,
            'output':result.stdout.strip(),'assertion':result.stderr.strip(),
            'target':before,'replacement':after,'production_timers':not fast})
        results[-1].update(source_sha256=hashlib.sha256(source.encode()).hexdigest(),
            fixture_sha256=hashlib.sha256((APP/'tests/host/native/native_call_dialog_test.cpp').read_bytes()).hexdigest(),
            loop_sha256=hashlib.sha256(loop.encode()).hexdigest())
if args.report_json:
    args.report_json.write_text(json.dumps(results,indent=2)+'\n')
caught=sum(result['exit']==1 for result in results)
print('Native ACK timeout controls: %d/%d caught'%(caught,caught))
