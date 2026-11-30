#!/usr/bin/env python3
"""Compile real playout mutations against the same real WB archive, no devices."""
from pathlib import Path
import json,re,resource,subprocess,tempfile
resource.setrlimit(resource.RLIMIT_CORE,(0,0))
R=Path(__file__).resolve().parents[4]
c=R/'packages/modules/ImsMedia/service/src/com/android/telephony/imsmedia/lib/libimsmedia/core';w=R/'frameworks/av/media/module/codecs/amrwb/dec'
headers={name:(c/sub/name).read_text() for name,sub in [('AudioEpochPayload.h','include'),('AudioPlayout.h','include'),('AudioDownlinkMeter.h','include'),('RtpPlayoutEpoch.h','include'),('AmrWbPlayout.h','audio/android/include')]}
cases=[('timestamp-epoch-bounce','RtpPlayoutEpoch.h','if (suppressBounce &&','if (false &&'),('epoch-ack-stale','AudioEpochPayload.h','epoch==borrowedEpoch','true'),('epoch-payload-alias','AudioEpochPayload.h','return copy.data()','return const_cast<uint8_t*>(data)'),('loss-empty','AudioPlayout.h','gain = gain * 27853 / 32768','return nullptr; gain = gain * 27853 / 32768'),
 ('attenuation-lost','AudioPlayout.h','gain * 27853 / 32768','gain * 32768 / 32768'),
 ('cng-silent','AudioPlayout.h','output[i] = int16_t(noiseMemory)','output[i] = 0'),
 ('sid-discarded','AmrWbPlayout.h','if (!lengths[ft]','if (ft == 9 || !lengths[ft]'),
 ('no-data-empty','AmrWbPlayout.h','if (!handle) return nullptr','if (!data || !handle) return nullptr'),
 ('bad-span','AmrWbPlayout.h','size != lengths[ft]','size > lengths[ft]'),
 ('epoch-reset-lost','RtpPlayoutEpoch.h','candidate=false;suppressBounce=true;resetArrival=arrival;update(seq,ts,arrival);return Reset','candidate=false;suppressBounce=true;resetArrival=arrival;update(seq,ts,arrival);return Continue'),
 ('retired-source-replay','RtpPlayoutEpoch.h','if (retired[i] == source && uint32_t(arrival-retiredAt[i])<2000) return Drop','if (retired[i] == source && uint32_t(arrival-retiredAt[i])<2000) return Continue'),
 ('plc-counter','AudioDownlinkMeter.h','else if (kind == 1) ++bin.plc','else if (kind == 1) ++bin.cng')]
with tempfile.TemporaryDirectory(prefix='r22-mutants-') as d:
 t=Path(d);sources=re.findall(r'"(src/[^" ]+\.cpp)"',(w/'Android.bp').read_text())
 flags=['-std=c++17','-O1','-fwrapv','-DOSCL_UNUSED_ARG(x)=(void)(x)','-DOSCL_IMPORT_REF=','-I'+str(w/'src'),'-I'+str(w/'include')]
 subprocess.run(['g++',*flags,'-c',*[str(w/x) for x in sources]],cwd=t,check=True)
 subprocess.run(['ar','crs',str(t/'wb.a'),*[str(p) for p in t.glob('*.o')]],check=True)
 def test(overrides={}):
  for name,body in headers.items():(t/name).write_text(overrides.get(name,body))
  subprocess.run(['g++',*flags,'-I'+str(t),str(R/'packages/apps/HamelinPortsImsService/tests/host/native/audio_playout_test.cpp'),str(t/'wb.a'),'-o',str(t/'test')],check=True,capture_output=True)
  return subprocess.run([str(t/'test')],capture_output=True).returncode
 assert test()==0
 killed=[]
 for name,header,old,new in cases:
  assert headers[header].count(old)==1,(name,old)
  assert test({header:headers[header].replace(old,new)})!=0,name
  killed.append(name)
 print(json.dumps(dict(result='PASS',killed=killed,mutants_killed=len(killed),hardware_access=False)))
