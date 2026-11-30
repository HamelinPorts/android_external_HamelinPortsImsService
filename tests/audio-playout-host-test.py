#!/usr/bin/env python3
"""Compile the real WB decoder with r22's bounded playout/epoch/meter, offline."""
from pathlib import Path
import argparse,json,re,subprocess,tempfile
ROOT=Path(__file__).resolve().parents[4]
p=argparse.ArgumentParser();p.add_argument('--sanitize',action='store_true');a=p.parse_args()
c=ROOT/'packages/modules/ImsMedia/service/src/com/android/telephony/imsmedia/lib/libimsmedia/core'
w=ROOT/'frameworks/av/media/module/codecs/amrwb/dec'
sources=re.findall(r'"(src/[^" ]+\.cpp)"', (w/'Android.bp').read_text())
with tempfile.TemporaryDirectory(prefix='r22-playout-') as td:
    exe=Path(td)/'test'
    sanitize=['-fsanitize=address,undefined','-fno-omit-frame-pointer'] if a.sanitize else []
    common=['-std=c++17','-O1','-g','-DOSCL_UNUSED_ARG(x)=(void)(x)','-DOSCL_IMPORT_REF=',*sanitize,
            '-I'+str(c/'include'),'-I'+str(c/'audio/android/include'),'-I'+str(w/'src'),'-I'+str(w/'include')]
    # OpenCORE alone uses the legacy fixed-point shift/wrap convention. r22 code gets full UBSan.
    legacy=['-fwrapv',*(['-fno-sanitize=shift'] if a.sanitize else [])]
    subprocess.run(['g++',*common,*legacy,'-c',*[str(w/x) for x in sources]],cwd=Path(td),check=True)
    archive=Path(td)/'wb.a'
    subprocess.run(['ar','crs',str(archive),*[str(p) for p in Path(td).glob('*.o')]],check=True)
    subprocess.run(['g++',*common,str(ROOT/'packages/apps/HamelinPortsImsService/tests/host/native/audio_playout_test.cpp'),str(archive),'-o',str(exe)],check=True)
    subprocess.run([str(exe)],check=True,env={**__import__('os').environ,'ASAN_OPTIONS':'detect_leaks=1','UBSAN_OPTIONS':'halt_on_error=1'})
