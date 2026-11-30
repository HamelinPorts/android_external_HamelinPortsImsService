#!/usr/bin/env python3
"""Offline all-kind transition regression; ASan/UBSan and isolated mutants."""
from pathlib import Path
import argparse,os,subprocess,tempfile,json,resource
resource.setrlimit(resource.RLIMIT_CORE,(0,0))
r=Path(__file__).resolve().parents[4];c=r/'packages/modules/ImsMedia/service/src/com/android/telephony/imsmedia/lib/libimsmedia/core'
p=argparse.ArgumentParser();p.add_argument('--sanitize',action='store_true');p.add_argument('--mutants',action='store_true');a=p.parse_args()
with tempfile.TemporaryDirectory(prefix='r24-transition-') as td:
 t=Path(td);source=(c/'include/AudioPlayout.h').read_text()
 def run():
  flags=['-fsanitize=address,undefined','-fno-omit-frame-pointer'] if a.sanitize else []
  subprocess.run(['g++','-std=c++17','-O1','-g',*flags,'-I'+str(t),str(r/'packages/apps/HamelinPortsImsService/tests/host/native/audio_transition_test.cpp'),'-o',str(t/'test')],check=True,capture_output=True)
  return subprocess.run([str(t/'test')],capture_output=True,env={**os.environ,'ASAN_OPTIONS':'detect_leaks=1','UBSAN_OPTIONS':'halt_on_error=1'})
 (t/'AudioPlayout.h').write_text(source);ok=run();assert ok.returncode==0,ok.stderr.decode();print(ok.stdout.decode(),end='')
 if a.mutants:
  cases=[
   ('stale-endpoint','previousOutput*(1-mix)','lastCng*(1-mix)'),
   ('switch-fade-removed','if (kind != previousKind)','if (false)'),
   ('plc-fades-missing','if (kind != previousKind)','if (kind != previousKind && kind == Cng)'),
   ('lf-filter-removed','highPass(quantum);','/* removed */'),
   ('cn-pre-cap-removed','if (kind==Cng) boundCng(quantum);','/* removed */'),
   ('cn-final-cap-removed','if (kind==Cng) capCng(quantum);','/* removed */'),
   ('switch-reset-removed','if (switched) resetHighPass();','/* removed */'),
   ('transition-cap-removed','if (switched) {','if (false) {'),
   ('speech-history-replayed','if (kind==Cng) { haveSpeech=false; history.fill(0); }','/* removed */'),
   ('old-hpf-domain-order','if (kind==Cng) boundCng(quantum);','/* removed */'),
  ]
  for label,before,after in cases:
   assert source.count(before)==1,label;mutated=source.replace(before,after)
   if label=='old-hpf-domain-order':mutated=mutated.replace('if (switched) resetHighPass();','/* old persistent state */').replace('highPass(quantum);','highPass(quantum); if (kind==Cng) boundCng(quantum);')
   (t/'AudioPlayout.h').write_text(mutated)
   assert run().returncode!=0,label
  print(json.dumps(dict(result='PASS',mutants_killed=len(cases))))
