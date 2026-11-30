#!/usr/bin/env python3
"""Actual jitter queue/analyser + WB decoder; only Android platform seams are stubbed."""
from pathlib import Path
import argparse,json,os,re,resource,subprocess,tempfile
resource.setrlimit(resource.RLIMIT_CORE,(0,0))
R=Path(__file__).resolve().parents[4];c=R/'packages/modules/ImsMedia/service/src/com/android/telephony/imsmedia/lib/libimsmedia/core';w=R/'frameworks/av/media/module/codecs/amrwb/dec'
p=argparse.ArgumentParser();p.add_argument('--sanitize',action='store_true');p.add_argument('--mutants',action='store_true');a=p.parse_args()
with tempfile.TemporaryDirectory(prefix='r22-jitter-') as name:
 t=Path(name)
 (t/'RtpConfig.h').write_text('#pragma once\n#include <cstdint>\n#include <cstring>\nnamespace android::telephony::imsmedia {}\n')
 (t/'AudioConfig.h').write_text('#pragma once\n')
 (t/'ImsMediaAudioUtil.h').write_text('#pragma once\nclass ImsMediaAudioUtil { public: static int CheckEVSPrimaryHeaderFullModeFromSize(unsigned){return 0;} };\n')
 (t/'ImsMediaTimer.h').write_text('#pragma once\nclass ImsMediaTimer {public: static unsigned GetTimeInMilliSeconds(){return 0;} };\n')
 trace='\n'.join('#define '+x+'(...) ((void)0)' for x in set(re.findall(r'\b(IMLOG\w+)\(',''.join((c/f).read_text() for f in ('audio/AudioJitterBuffer.cpp','JitterNetworkAnalyser.cpp','BaseJitterBuffer.cpp')))))
 (t/'ImsMediaTrace.h').write_text(trace+'\n')
 sources=re.findall(r'"(src/[^" ]+\.cpp)"',(w/'Android.bp').read_text())
 flags=['-fsanitize=address,undefined','-fno-omit-frame-pointer'] if a.sanitize else []
 common=['-std=c++17','-O1','-g','-pthread','-DOSCL_UNUSED_ARG(x)=(void)(x)','-DOSCL_IMPORT_REF=',*flags,
 '-I'+str(t),*['-I'+str(c/x) for x in ('include','include/audio','include/utils','audio/android/include')],'-I'+str(w/'include'),'-I'+str(w/'src')]
 legacy=['-fwrapv',*(['-fno-sanitize=shift'] if a.sanitize else [])]
 subprocess.run(['g++',*common,*legacy,'-c',*[str(w/x) for x in sources]],cwd=t,check=True)
 archive=t/'wb.a';subprocess.run(['ar','crs',str(archive),*[str(p) for p in t.glob('*.o')]],check=True)
 def build_and_run(source,quiet=False):
  subprocess.run(['g++',*common,str(R/'packages/apps/HamelinPortsImsService/tests/host/native/audio_jitter_playout_test.cpp'),
  str(source),*[str(c/x) for x in ('BaseJitterBuffer.cpp','utils/ImsMediaDataQueue.cpp','JitterNetworkAnalyser.cpp')],str(archive),'-o',str(t/'test')],check=True)
  return subprocess.run([str(t/'test')],capture_output=quiet,env={**os.environ,'ASAN_OPTIONS':'detect_leaks=1','UBSAN_OPTIONS':'halt_on_error=1'}).returncode
 source=c/'audio/AudioJitterBuffer.cpp'
 assert build_and_run(source)==0
 if a.mutants:
  original=source.read_text();killed=[]
  cases=[('resume-refill-clock', 'if (mWaiting && !mFirstFrameReceived && mDataQueue.GetCount()==0)', 'if (false)'),
         ('dtx-gap-classification', '(mDtxPlayed || !mFirstFrameReceived || mWaiting)', '(false)')]
  for label,before,after in cases:
   assert original.count(before)==1,label
   mutant=t/'AudioJitterBuffer.cpp';mutant.write_text(original.replace(before,after))
   assert build_and_run(mutant,True)!=0,label;killed.append(label)
  begin=original.index('void AudioJitterBuffer::Add(');end=original.index('bool AudioJitterBuffer::Get(',begin)
  part=original[begin:end];before='while (mDataQueue.GetCount()) mDataQueue.Delete();';assert part.count(before)==1
  mutant.write_text(original[:begin]+part.replace(before,'/* mutant: leave old epoch queued */')+original[end:])
  assert build_and_run(mutant,True)!=0,'epoch-queue-replay';killed.append('epoch-queue-replay')
  print(json.dumps(dict(result='PASS',mutants_killed=len(killed),killed=killed)))
