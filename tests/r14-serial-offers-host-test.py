#!/usr/bin/env python3
"""Real DUM/UDP overlap checks, including response-code/header sabotage controls."""
from pathlib import Path
import resource
import subprocess
import tempfile

resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
APP = Path(__file__).resolve().parents[1]
ROOT = APP.parents[2]
RESIP = ROOT / 'external/resiprocate'
BUILD = Path('/tmp/hamelinports-367-dum-host')
source = (RESIP / 'resip/dum/InviteSession.cxx').read_text()
begin = source.index('InviteSession::dispatchReceivedUpdateOrReinvite(')
end = source.index('\nvoid\n', begin)
fragment = source[begin:end]
controls = {
    'incoming-overlap-wrong-491': ('mDialog.makeResponse(*response, msg, 500);',
                                   'mDialog.makeResponse(*response, msg, 491);'),
    'incoming-overlap-missing-retry-after':
        ('response->header(h_RetryAfter).value() = Random::getRandom() % 10;', ''),
}
with tempfile.TemporaryDirectory(prefix='ims-r14-overlap-') as directory:
    work = Path(directory)
    for name, control in [('production', None), *controls.items()]:
        candidate = fragment
        if control:
            old, new = control
            assert candidate.count(old) == 1
            candidate = candidate.replace(old, new)
        cpp = work / 'InviteSession.cxx'
        cpp.write_text(source[:begin] + candidate + source[end:])
        exe = work / 'test'
        built = subprocess.run(['g++', '-std=c++17', '-DHAVE_CONFIG_H',
            '-I' + str(BUILD), '-I' + str(RESIP), str(cpp),
            str(APP / 'tests/host/native/call_hold_dum_test.cpp'),
            *[str(BUILD / lib) for lib in ('resip/dum/libdum.a', 'resip/stack/libresip.a',
                                         'rutil/librutil.a', 'rutil/dns/ares/libresipares.a')],
            '-lpthread', '-ldl', '-o', str(exe)], capture_output=True, text=True)
        assert built.returncode == 0, name + '\n' + built.stderr
        result = subprocess.run([str(exe)], capture_output=True, text=True, timeout=45)
        if control:
            assert result.returncode == 1 and 'DUM integration assertion' in result.stderr, name
            print('CAUGHT at runtime:', name, flush=True)
        else:
            assert result.returncode == 0, result.stdout + result.stderr
            print(result.stdout.strip(), flush=True)
print('r14 DUM overlap controls: 2/2 caught')
