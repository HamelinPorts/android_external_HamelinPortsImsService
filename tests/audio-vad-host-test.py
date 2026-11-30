#!/usr/bin/env python3
"""Run the real AOSP AMR-WB encoder (including VAD, resampling and DTX) offline."""
from pathlib import Path
import ctypes as C,json,re,subprocess,sys,tempfile
import numpy as np
from scipy.signal import resample_poly
R=Path(__file__).resolve().parents[4];w=R/'frameworks/av/media/module/codecs/amrwb/enc'
sys.path.insert(0,str(R/'claude/scripts/bt-hfp-probe'))
from t15_audio import Program
import audio_probe as audio
with tempfile.TemporaryDirectory(prefix='r23-vad-') as td:
 t=Path(td);(t/'log').mkdir();(t/'log/log.h').write_text('#pragma once\n#define ALOGE(...) ((void)0)\n#define android_errorWriteLog(...) ((void)0)\n')
 sources=re.findall(r'"(src/[^" ]+\.c)"',(w/'Android.bp').read_text())
 subprocess.run(['gcc','-O2','-Wno-attributes','-shared','-fPIC','-fwrapv','-I'+str(t),'-I'+str(w/'inc'),'-I'+str(w/'src'),'-I'+str(R/'frameworks/av/media/module/codecs/common/include'),str(R/'packages/apps/HamelinPortsImsService/tests/host/native/amrwb_reference_encoder.c'),*[str(w/x) for x in sources],str(R/'frameworks/av/media/module/codecs/common/cmnMemory.c'),'-o',str(t/'encoder.so')],check=True,capture_output=True)
 lib=C.CDLL(str(t/'encoder.so'));lib.enc_new.argtypes=[C.c_int];lib.enc_new.restype=C.c_void_p;lib.enc_frame.argtypes=[C.c_void_p,C.c_void_p,C.c_void_p];lib.enc_free.argtypes=[C.c_void_p]
 c=R/'packages/modules/ImsMedia/service/src/com/android/telephony/imsmedia/lib/libimsmedia/core'
 wdec=R/'frameworks/av/media/module/codecs/amrwb/dec'
 dec_sources=re.findall(r'"(src/[^" ]+\.cpp)"',(wdec/'Android.bp').read_text())
 subprocess.run(['g++','-O2','-std=c++17','-shared','-fPIC','-fwrapv','-DOSCL_UNUSED_ARG(x)=(void)(x)','-DOSCL_IMPORT_REF=',
   '-I'+str(c/'audio/android/include'),'-I'+str(wdec/'src'),'-I'+str(wdec/'include'),
   str(R/'packages/apps/HamelinPortsImsService/tests/host/native/amrwb_reference_decoder.cpp'),
   *[str(wdec/x) for x in dec_sources],'-o',str(t/'decoder.so')],check=True,capture_output=True)
 dec=C.CDLL(str(t/'decoder.so'));dec.dec_new.restype=C.c_void_p
 dec.dec_frame.argtypes=[C.c_void_p,C.c_void_p,C.c_int,C.c_void_p];dec.dec_free.argtypes=[C.c_void_p]
 program=Program();rows=[]
 try:
  for mode in (0,2,8):
   handle=lib.enc_new(mode);out=(C.c_ubyte*64)();pcm=np.rint(resample_poly(program.samples['a71'],2,1)*32768).astype(np.int16);flags=[];sids=[]
   try:
    for i in range(len(pcm)//320):
     count=lib.enc_frame(handle,pcm[i*320:(i+1)*320].ctypes.data,out);assert 1<=count<=64
     ft=(out[0]>>3)&15;flags.append(ft<9)
     if mode==8 and ft==9:sids.append(list(out[:count]))
   finally:lib.enc_free(handle);pcm.fill(0)
   presence=float(np.mean(flags[150:250]));markers=float(np.mean(flags[250:1500]));assert presence>=.98 and markers>=.98
   rows.append(dict(mode=mode,presence_speech_fraction=presence,marker_window_speech_fraction=markers))
  # Real AMR-WB encode/decode roundtrip, both direction seeds, all 20 slots.
  roundtrips=[]
  import t15_stimulus
  from unittest.mock import patch
  with patch.object(t15_stimulus,'marker',lambda: t15_stimulus.voiced(.25,seed=31,amplitude=.14)+audio.chirp(.25,amplitude=.08)):
   legacy=Program()
  for signal_id,mp in [('VOICED_CARRIER_V1',legacy),('VOICED_CARRIER_V2',program)]:
   for role in ('a71','a51'):
    spec=next(x for x in mp.directions if x['source']==role)
    for mode in (0,2,8):
     enc=lib.enc_new(mode);dh=dec.dec_new();assert dh
     pcm=np.rint(resample_poly(mp.samples[role],2,1)*32768).astype(np.int16)
     recovered=np.zeros_like(pcm);out=(C.c_ubyte*64)()
     try:
      for i in range(len(pcm)//320):
       n=lib.enc_frame(enc,pcm[i*320:(i+1)*320].ctypes.data,out)
       assert dec.dec_frame(dh,out,n,recovered[i*320:(i+1)*320].ctypes.data)==320
      received=resample_poly(recovered.astype(float)/32768,1,2)
      estimates=[]
      for start in spec['markers']:
       off=round(start*8000)
       estimates.append(audio.estimate_latency(mp.samples[role][off:off+2000],received[off:off+10000],maximum_ms=1000))
      summary=audio.latency_summary(estimates)
      if signal_id=='VOICED_CARRIER_V2':assert summary['passed'],(role,mode,summary,[e['confidence'] for e in estimates])
      roundtrips.append(dict(signal=signal_id,role=role,mode=mode,invalid_indices=[i for i,e in enumerate(estimates) if not e['valid']],**summary,minimum_confidence=min(e['confidence'] for e in estimates)))
     finally:lib.enc_free(enc);dec.dec_free(dh);pcm.fill(0);recovered.fill(0);received.fill(0)
  legacy.close()
  # Stimulus-only oracle must identify a unique lag and refuse noise/CNG.
  reference=program.samples['a71'][40000:42000]
  candidate=np.zeros(10000);candidate[3440:5440]=reference
  match=audio.estimate_latency(reference,candidate,maximum_ms=1000)
  assert match['valid'] and match['confidence']>=.3 and abs(match['lag_samples']-3440)<=1,match
  noise=np.random.default_rng(301).normal(0,.0018,10000)
  false=audio.estimate_latency(reference,noise,maximum_ms=1000)
  assert false['confidence']<.3 or false['peak_correlation']<.3
 finally:program.close()
 # Mutation control: remove speech envelope/carrier and restore bare chirps.
 import t15_stimulus
 original=t15_stimulus.voiced;t15_stimulus.voiced=lambda seconds,**kwargs:np.zeros(round(seconds*8000))
 bad=Program();t15_stimulus.voiced=original
 handle=lib.enc_new(0);pcm=np.rint(resample_poly(bad.samples['a71'],2,1)*32768).astype(np.int16);flags=[]
 try:
  for i in range(len(pcm)//320):
   count=lib.enc_frame(handle,pcm[i*320:(i+1)*320].ctypes.data,out);assert count>0
   flags.append(((out[0]>>3)&15)<9)
  mutant_fraction=float(np.mean(flags[250:1500]));assert mutant_fraction<.98
 finally:lib.enc_free(handle);pcm.fill(0);bad.close()
 print(json.dumps(dict(result='PASS',mutants_killed=1,bare_chirp_speech_fraction=mutant_fraction,reference='AOSP VisualOn full AMR-WB encoder with DTX/VAD',modes=rows,marker_delay_ms=match['lag_samples']/8,marker_confidence=match['confidence'],cng_refused=True,real_sid_fixture_checked_in_native_suite=True,codec_roundtrips=roundtrips)))
