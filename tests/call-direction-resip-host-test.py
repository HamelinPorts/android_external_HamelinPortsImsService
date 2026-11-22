#!/usr/bin/env python3
"""Compile the JNI direction parser against real vendored SDP types and libraries."""
from pathlib import Path
import subprocess
import tempfile

APP = Path(__file__).resolve().parents[1]
ROOT = APP.parents[2]
BUILD = Path('/tmp/hamelinports-367-dum-host')
RESIP = ROOT / 'external/resiprocate'
source = (APP / 'jni/hamelinports_ims_jni.cpp').read_text()


def fragment(marker):
    start = source.index(marker)
    opening = source.index('{', start)
    end, depth = opening + 1, 1
    while depth:
        depth += (source[end] == '{') - (source[end] == '}')
        end += 1
    return source[start:end]


parser = '\n'.join(fragment(marker) for marker in (
    'static int mediaDirection(', 'static bool zeroAudioAddress(', 'static int audioDirection('))
program = r'''
#include "resip/stack/SdpContents.hxx"
#include "rutil/Log.hxx"
#include <iostream>
#include <algorithm>
#include <stdexcept>
#include <string>
PARSER
static int parsedDirection(const resip::SdpContents& sdp, const char* requested) {
    return std::string(requested) == "audio" ? audioDirection(sdp) : mediaDirection(sdp, requested);
}
static int checks;
void check(bool value) {
    ++checks;
    if (!value) throw std::runtime_error("native SDP assertion " + std::to_string(checks));
}
resip::SdpContents sdp(const char* sessionAttributes, const char* mediaAttributes,
                      const char* connection = "127.0.0.1", const char* mediaConnection = nullptr) {
    std::string body = "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=host\r\nc=IN IP4 ";
    body += connection;
    body += "\r\nt=0 0\r\n";
    body += sessionAttributes;
    body += "m=audio 19000 RTP/AVP 96\r\n";
    if (mediaConnection) { body += "c=IN IP4 "; body += mediaConnection; body += "\r\n"; }
    body += "a=rtpmap:96 AMR-WB/16000\r\n";
    body += mediaAttributes;
    resip::HeaderFieldValue value(body.data(), body.size());
    resip::SdpContents parsed(value, resip::Mime("application", "sdp"));
    parsed.session();
    resip::SdpContents owned(parsed);
    std::fill(body.begin(), body.end(), 'x');
    return owned;
}
int main() {
    resip::Log::initialize(resip::Log::Cout, resip::Log::None, "sdp-host");
    try {
        check(mediaDirection(sdp("", ""), "audio") == 3);
        check(mediaDirection(sdp("a=sendonly\r\n", ""), "audio") == 1);
        check(mediaDirection(sdp("a=sendonly\r\n", "a=recvonly\r\n"), "audio") == 2);
        check(mediaDirection(sdp("", "a=inactive\r\n"), "audio") == 0);
        check(mediaDirection(sdp("", "a=sendonly\r\na=sendrecv\r\n"), "audio") == -1);
        check(mediaDirection(sdp("a=sendonly\r\na=sendrecv\r\n", ""), "audio") == -1);
        check(mediaDirection(sdp("", "a=sendonly\r\na=sendonly\r\n"), "audio") == -1);
        check(mediaDirection(sdp("", "", "0.0.0.0"), "audio") == 0);
        check(mediaDirection(sdp("", "a=sendrecv\r\n", "127.0.0.1", "0.0.0.0"), "audio") == 0);
        check(mediaDirection(sdp("", "", "0.0.0.0", "127.0.0.1"), "audio") == 3);
        check(mediaDirection(sdp("", ""), "video") == -1);
        auto rejected = sdp("", "");
        rejected.session().media().front().port() = 0;
        check(mediaDirection(rejected, "audio") == 0);
        std::cout << "Native real SDP parser: " << checks << " checks PASS\n";
    } catch (const std::exception& error) { std::cerr << error.what() << '\n'; return 1; }
}
'''.replace('check(mediaDirection(', 'check(parsedDirection(')

# These controls affect real SDP parsing, not a duplicate stand-in parser.
mutations = {
    'legacy-connection-hold-removed': ('return direction >= 0 && zeroAudioAddress(sdp) ? 0 : direction;', 'return direction;'),
    'media-direction-precedence': ('if (count) return count == 1 ? direction : -1;', 'if (count) return 3;'),
    'duplicate-media-direction': ('if (mediaAttributes.getValues(name).size() != 1) return -1;', ''),
    'media-attributes-inherit-session': ('const auto mediaAttributes = media;', 'const auto& mediaAttributes = media;'),
}
with tempfile.TemporaryDirectory(prefix='ims-367-real-sdp-') as directory:
    work = Path(directory)
    fixture_mutations = {'owned-fixture-copy-removed': (
        'resip::SdpContents owned(parsed);', 'const resip::SdpContents& owned = parsed;')}
    for name, replacement in [('production', None)] + list(mutations.items()) + list(fixture_mutations.items()):
        candidate = parser
        candidate_program = program
        if replacement:
            before, after = replacement
            if name in fixture_mutations:
                assert candidate_program.count(before) == 1, 'fixture mutation must match exactly once'
                candidate_program = candidate_program.replace(before, after)
            else:
                assert candidate.count(before) == 1, 'mutation must match exactly once'
                candidate = candidate.replace(before, after)
        cpp = work / 'test.cpp'
        cpp.write_text(candidate_program.replace('PARSER', candidate))
        exe = work / 'test'
        build = subprocess.run(['g++', '-std=c++17', '-DHAVE_CONFIG_H', '-I' + str(BUILD),
            '-I' + str(RESIP), str(cpp), str(BUILD / 'resip/stack/libresip.a'),
            str(BUILD / 'rutil/librutil.a'), str(BUILD / 'rutil/dns/ares/libresipares.a'),
            '-lpthread', '-ldl', '-o', str(exe)], capture_output=True, text=True)
        assert build.returncode == 0, build.stderr
        result = subprocess.run([str(exe)], capture_output=True, text=True)
        if replacement:
            assert result.returncode == 1 and 'native SDP assertion' in result.stderr, 'mutation survived'
            print('CAUGHT at runtime:', name)
        else:
            assert result.returncode == 0, result.stderr
            print(result.stdout.strip())
count = len(mutations) + len(fixture_mutations)
print(f'Native real SDP mutations: {count}/{count} caught')
