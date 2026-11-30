#!/usr/bin/env python3
"""Compile production numeric meter, stress SPSC ownership, and kill isolated mutants."""
from pathlib import Path
import json
import resource
import subprocess
import tempfile

resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
ROOT = Path(__file__).resolve().parents[4]
CORE = ROOT/'packages/modules/ImsMedia/service/src/com/android/telephony/imsmedia/lib/libimsmedia/core'
header = (CORE/'include/AudioDownlinkMeter.h').read_text()
test = Path(__file__).parent/'host/native/audio_downlink_meter_test.cpp'
mutants = []
with tempfile.TemporaryDirectory(prefix='r21-dl-test-') as directory:
    work = Path(directory)
    def run(body):
        (work/'AudioDownlinkMeter.h').write_text(body)
        built = subprocess.run(['g++','-std=c++17','-O1','-pthread','-Wall','-Wextra','-Werror',
                                '-I',str(work),str(test),'-o',str(work/'test')],capture_output=True,text=True)
        assert built.returncode == 0, built.stderr
        return subprocess.run([str(work/'test')],capture_output=True,timeout=45).returncode
    assert run(header) == 0
    for label, old, new in [
        ('energy','bin.energy += value * value','bin.energy += 0'),
        ('zero','bin.zeros += value == 0','bin.zeros += value != 0'),
        ('rate','1000. * b.rate / mean','500. * b.rate / mean'),
        ('written','bin.written += result','bin.written += 0'),
        ('short','bin.shortWrites += result != requested','bin.shortWrites += 0'),
        ('xrun','bin.underruns += xruns - lastXruns','bin.underruns += 0'),
        ('silence-tone','rms >= .001','rms >= 0'),
        ('valid','unsigned(!b.bad && b.frames != 0)','unsigned(b.frames != 0)'),
        ('generation','++generation','generation += 0'),
        ('consume','tail.store(t + 1','tail.store(t'),
    ]:
        assert header.count(old) == 1, label
        # Silence still needs crossings; this mutant tests both guards together.
        body = header.replace(old,new)
        if label == 'silence-tone':
            body = body.replace('b.periods >= 20 && mean > 2','true').replace('variance < .0225 * mean * mean','(variance >= 0)')
        assert run(body) != 0, label
        mutants.append(label)
player=(CORE/'audio/android/ImsMediaAudioPlayer.cpp').read_text()
assert player.index('mDownlinkMeter->pcm') < player.index('int written=AAudioStream_write')
assert 'info.offset==0' in player and 'bytes<=capacity' in player
assert 'AAudioStream_getXRunCount' in player and 'AAudioStream_getDeviceId' in player
producer=header[header.index('void pcm('):header.index('// Called by the RTCP timer')]
for forbidden in ['std::mutex','IMLOG','AudioSystem','new ','malloc','printf','ofstream']:
    assert forbidden not in producer
print(json.dumps(dict(result='PASS',mutants_killed=len(mutants),mutants=mutants,
                      stress='5000 concurrent bins',hardware_access=False)))
