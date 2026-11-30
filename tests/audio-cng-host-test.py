#!/usr/bin/env python3
"""r23 real-SID decoder/fill test, full sanitizers on new code, isolated mutants."""
from pathlib import Path
import argparse,json,os,re,resource,subprocess,tempfile
resource.setrlimit(resource.RLIMIT_CORE,(0,0))
R=Path(__file__).resolve().parents[4];c=R/'packages/modules/ImsMedia/service/src/com/android/telephony/imsmedia/lib/libimsmedia/core';w=R/'frameworks/av/media/module/codecs/amrwb/dec'
p=argparse.ArgumentParser();p.add_argument('--sanitize',action='store_true');p.add_argument('--mutants',action='store_true');a=p.parse_args()
with tempfile.TemporaryDirectory(prefix='r23-cng-') as td:
 t=Path(td);fixture=json.loads((R/'packages/apps/HamelinPortsImsService/tests/fixtures/r23-encoder-sid.json').read_text())['frames']
 (t/'SidFixture.h').write_text('#include <cstdint>\nstatic const uint8_t sidFrames[][6]={'+','.join('{'+','.join(map(str,f))+'}' for f in fixture)+'};\nstatic const unsigned sidCount='+str(len(fixture))+';\n')
 san=['-fsanitize=address,undefined','-fno-omit-frame-pointer'] if a.sanitize else []
 flags=['-std=c++17','-O1','-g','-DOSCL_UNUSED_ARG(x)=(void)(x)','-DOSCL_IMPORT_REF=',*san,'-I'+str(t),'-I'+str(c/'include'),'-I'+str(c/'audio/android/include'),'-I'+str(w/'src'),'-I'+str(w/'include')]
 sources=re.findall(r'"(src/[^" ]+\.cpp)"',(w/'Android.bp').read_text())
 subprocess.run(['g++',*flags,'-fwrapv',*(['-fno-sanitize=shift'] if a.sanitize else []),'-c',*[str(w/x) for x in sources]],cwd=t,check=True)
 subprocess.run(['ar','crs',str(t/'wb.a'),*[str(p) for p in t.glob('*.o')]],check=True)
 headers={name:(c/folder/name).read_text() for name,folder in [('AudioDownlinkMeter.h','include'),('AudioPlayout.h','include'),('AmrWbPlayout.h','audio/android/include'),('RtpPlayoutEpoch.h','include')]}
 def run(quiet=False):
  subprocess.run(['g++',*flags,str(R/'packages/apps/HamelinPortsImsService/tests/host/native/audio_cng_test.cpp'),str(t/'wb.a'),'-o',str(t/'test')],check=True,capture_output=True)
  return subprocess.run([str(t/'test')],capture_output=quiet,env={**os.environ,'ASAN_OPTIONS':'detect_leaks=1','UBSAN_OPTIONS':'halt_on_error=1'}).returncode
 assert run()==0
 if a.mutants:
  cases=[('decoder-dtx-hidden','AmrWbPlayout.h','return handle && static_cast<const Decoder_State*>(handle)->dtx_decSt.dtxGlobalState != 0;','return false;'),('cng-peak-hidden','AudioDownlinkMeter.h','bin.cngPeak=std::max(bin.cngPeak,blockPeak)','bin.cngPeak=0'),('sid-tail-lost','AmrWbPlayout.h','if (ft == 9) {','if (false) {'),('cng-bound-lost','AudioPlayout.h','if (kind==Cng) capCng(quantum);','if (false) capCng(quantum);'),('speech-bound-lost','AudioPlayout.h','std::min(184.,double(speechPeak))','184.'),('retirement-lifetime','RtpPlayoutEpoch.h','uint32_t(arrival-retiredAt[i])<2000','true')]
  killed=[]
  for label,name,before,after in cases:
   assert headers[name].count(before)==1,label
   for n,text in headers.items():(t/n).write_text(text.replace(before,after) if n==name else text)
   assert run(True)!=0,label;killed.append(label)
  print(json.dumps(dict(result='PASS',mutants_killed=len(killed),killed=killed)))
