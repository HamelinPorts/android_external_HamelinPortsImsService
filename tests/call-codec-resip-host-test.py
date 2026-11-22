#!/usr/bin/env python3
"""Real SDP negotiation probes and a bridge to the Java/media regression."""
from pathlib import Path
import argparse
import subprocess
import tempfile

APP = Path(__file__).resolve().parents[1]
ROOT = APP.parents[2]
BUILD = Path('/tmp/hamelinports-367-dum-host')
RESIP = ROOT / 'external/resiprocate'
p = argparse.ArgumentParser()
p.add_argument('--bridge-local-answer', type=Path)
p.add_argument('--bridge-remote-offer', type=Path)
p.add_argument('--bridge-mutation', choices=['first-match'])
a = p.parse_args()
assert bool(a.bridge_local_answer) == bool(a.bridge_remote_offer)
source = (APP / 'jni/hamelinports_ims_jni.cpp').read_text()

def fragment(text, marker):
    start = text.index(marker)
    opening = text.index('{', start)
    end, depth = opening + 1, 1
    while depth:
        depth += (text[end] == '{') - (text[end] == '}')
        end += 1
    return text[start:end]

helpers = '\n'.join(fragment(source, marker) + (';' if marker == 'struct NegotiatedCodec' else '')
    for marker in ('template <class Codecs> static const typename Codecs::value_type* selectCodec(',
                   'struct NegotiatedCodec', 'template <class Medium> static NegotiatedCodec negotiatedCodec(',
                   'static const resip::SdpContents::Session::Medium* findMedium('))
helpers += '\n' + '\n'.join(fragment(source, marker) + (';' if marker in ('enum class SdpEvent', 'struct SdpStamp') else '')
    for marker in ('static int mediaDirection(', 'static bool zeroAudioAddress(', 'static int audioDirection(',
                   'enum class SdpEvent', 'struct SdpStamp', 'static bool acceptSdpDiagnostic(',
                   'static std::string trimSdpNumber(', 'static int sdpDiagnosticNumber(',
                   'static int sdpDiagnosticParameter(', 'static const char* diagnosticCodecName(',
                   'static std::string diagnosticModes(', 'static std::string sdpSummary('))
exact = fragment(helpers, 'if (preferredPayload >= 0)')
mutations = {
    'first-match': (exact, ''),
    'offered-fmtp-replaces-negotiated-answer': (
        'remoteOffer && answered ? answered->parameters() : selected->parameters()', 'selected->parameters()'),
    'local-offer-fmtp-ignores-peer-answer': (
        'remoteOffer && answered ? answered->parameters() : selected->parameters()',
        'answered ? answered->parameters() : selected->parameters()'),
    'diagnostic-codec-name-not-whitelisted': ('return "other";', 'return name.c_str();'),
    'diagnostic-raw-fmtp-logged': ('diagnosticModes(modes)', 'std::string(codec.parameters().c_str())'),
    'diagnostic-invalid-payload-logged': ('payload >= 0 && payload <= 127 ? payload : -1', 'payload'),
    'diagnostic-numeric-range-not-validated': ('return number <= maximum ? number : -2;', 'return number;'),
    'diagnostic-zero-ptime-not-validated': ('if (ptime == 0) ptime = -2;', ''),
    'diagnostic-retransmission-dedupe-removed': (
        'if (stamp.valid && stamp.sequence == sequence && stamp.method == method\n                && stamp.status == status) return false;', ''),
}
program = r'''
#include "resip/stack/SdpContents.hxx"
#include "rutil/Log.hxx"
#include <fstream>
#include <array>
#include <algorithm>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
HELPERS
static int checks;
void check(bool value) {
    ++checks;
    if (!value) throw std::runtime_error("native codec assertion " + std::to_string(checks));
}
resip::SdpContents parse(const std::string& body) {
    std::string storage = body;
    resip::HeaderFieldValue value(storage.data(), storage.size());
    resip::SdpContents result(value, resip::Mime("application", "sdp"));
    result.session();
    resip::SdpContents owned(result);
    std::fill(storage.begin(), storage.end(), 'x');
    return owned;
}
std::string body(const std::string& payloads, const std::string& codecs, const char* direction = "sendrecv") {
    return "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=host\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n"
           "m=audio 19000 RTP/AVP " + payloads + "\r\na=" + direction + "\r\n" + codecs;
}
NegotiatedCodec negotiate(const resip::SdpContents& peer, const resip::SdpContents& local,
                          bool remoteOffer = true, bool preferLocal = true) {
    const auto* media = findMedium(&peer, "audio");
    if (!media) throw std::runtime_error("missing fixture audio");
    return negotiatedCodec(*media, findMedium(&local, "audio"), remoteOffer, preferLocal);
}
std::string read(const char* path) {
    std::ifstream file(path);
    if (!file) throw std::runtime_error("fixture unavailable");
    return {std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
}
void bridge(const NegotiatedCodec& codec) {
    const char* name = resip::isEqualNoCase(codec.name, "AMR-WB") ? "AMR-WB" :
                       resip::isEqualNoCase(codec.name, "AMR") ? "AMR" :
                       resip::isEqualNoCase(codec.name, "PCMA") ? "PCMA" :
                       resip::isEqualNoCase(codec.name, "PCMU") ? "PCMU" : nullptr;
    if (!name || codec.pt < 0 || codec.pt > 127 || codec.rate < 1 || codec.rate > 192000)
        throw std::runtime_error("invalid fixture metadata");
    // This bridge exposes controlled numeric AMR fixtures, never arbitrary peer text.
    std::string fmtp(codec.fmtp.c_str());
    std::istringstream fields(fmtp);
    for (std::string field; std::getline(fields, field, ';');) {
        const auto equal = field.find('=');
        if (equal == std::string::npos) throw std::runtime_error("unsafe fixture format");
        std::string key = field.substr(0, equal);
        key.erase(0, key.find_first_not_of(" \t"));
        key.erase(key.find_last_not_of(" \t") + 1);
        if (key != "octet-align" && key != "mode-set" && key != "crc" &&
            key != "robust-sorting" && key != "interleaving") throw std::runtime_error("unsafe fixture key");
        for (char c : field.substr(equal + 1))
            if ((c < '0' || c > '9') && c != ',' && c != ' ' && c != '\t')
                throw std::runtime_error("unsafe fixture value");
    }
    std::cout << "{\"pt\":" << codec.pt << ",\"rate\":" << codec.rate << ",\"name\":\"" << name
              << "\",\"fmtp\":\"" << fmtp << "\"}\n";
}
int main(int argc, char** argv) {
    resip::Log::initialize(resip::Log::Cout, resip::Log::None, "codec-host");
    try {
        if (argc == 3) { bridge(negotiate(parse(read(argv[2])), parse(read(argv[1])))); return 0; }
        const std::string offered =
            "a=rtpmap:104 AMR-WB/16000\r\na=fmtp:104 octet-align=0; mode-set=0,1,2,8\r\n"
            "a=rtpmap:111 AMR-WB/16000\r\na=fmtp:111 octet-align=1; mode-set=0,1,2,8\r\n";
        const auto offer = parse(body("104 111", offered, "sendonly"));
        check(findMedium(&offer, "audio") != nullptr);
        const auto answer = parse(body("111", "a=rtpmap:111 AMR-WB/16000\r\na=fmtp:111 octet-align=1; mode-set=1,2\r\n", "recvonly"));
        const auto held = negotiate(offer, answer);
        check(held.pt == 111); check(held.rate == 16000);
        check(resip::isEqualNoCase(held.name, "AMR-WB"));
        check(held.fmtp == "octet-align=1; mode-set=1,2");
        check(held.fmtp != findMedium(&offer, "audio")->codecs().front().parameters());
        const auto resumedOffer = parse(body("104 112",
            "a=rtpmap:104 AMR-WB/16000\r\na=fmtp:104 octet-align=0; mode-set=0,1,2,8\r\n"
            "a=rtpmap:112 AMR-WB/16000\r\na=fmtp:112 octet-align=1; mode-set=0,1,2,8\r\n"));
        const auto resumedAnswer = parse(body("112", "a=rtpmap:112 AMR-WB/16000\r\na=fmtp:112 octet-align=1; mode-set=1,2\r\n"));
        const auto resumed = negotiate(resumedOffer, resumedAnswer);
        check(resumed.pt == 112); check(resumed.fmtp == held.fmtp);
        const auto localOffer = parse(body("96", "a=rtpmap:96 AMR-WB/16000\r\na=fmtp:96 octet-align=1; mode-set=0,1,2\r\n"));
        const auto peerAnswer = parse(body("96", "a=rtpmap:96 AMR-WB/16000\r\na=fmtp:96 octet-align=1; mode-set=1\r\n"));
        const auto local = negotiate(peerAnswer, localOffer, false);
        check(local.pt == 96); check(local.fmtp == "octet-align=1; mode-set=1");
        const auto dualLocal = parse(body("104 96",
            "a=rtpmap:104 AMR-WB/16000\r\na=fmtp:104 octet-align=0; mode-set=0,1,2\r\n"
            "a=rtpmap:96 AMR-WB/16000\r\na=fmtp:96 octet-align=1; mode-set=0,1,2\r\n"));
        const auto efficientAnswer = parse(body("104", "a=rtpmap:104 AMR-WB/16000\r\na=fmtp:104 octet-align=0; mode-set=1,2\r\n"));
        const auto efficient = negotiate(efficientAnswer, dualLocal, false, false);
        check(efficient.pt == 104); check(efficient.fmtp == "octet-align=0; mode-set=1,2");
        const auto aligned = negotiate(peerAnswer, dualLocal, false, false);
        check(aligned.pt == 96); check(aligned.fmtp == "octet-align=1; mode-set=1");
        const auto fallbackOffer = parse(body("113", "a=rtpmap:113 amr-wb/16000\r\na=fmtp:113 octet-align=1; mode-set=1,2\r\n"));
        const auto fallback = negotiate(fallbackOffer, answer);
        check(fallback.pt == 113); check(fallback.fmtp == held.fmtp);
        const auto initialPeer = parse(body("8 111", "a=rtpmap:8 PCMA/8000\r\na=rtpmap:111 AMR-WB/16000\r\n"));
        check(negotiate(initialPeer, answer, false, false).pt == 8);
        const auto events = parse(body("113 111", "a=rtpmap:113 telephone-event/16000\r\na=rtpmap:111 AMR-WB/16000\r\na=fmtp:111 octet-align=1; mode-set=1,2\r\n"));
        check(negotiate(events, answer).pt == 111);
        const auto missing = parse(body("8", "a=rtpmap:8 PCMA/8000\r\n"));
        const auto absent = negotiate(missing, answer);
        check(absent.pt == -1);
        const auto wrongRate = parse(body("111", "a=rtpmap:111 AMR-WB/8000\r\n"));
        check(negotiate(wrongRate, answer).pt == -1);
        const auto wrongName = parse(body("111", "a=rtpmap:111 PCMA/16000\r\n"));
        check(negotiate(wrongName, answer).pt == -1);
        const auto summary = sdpSummary(SdpEvent::RemoteOffer, offer);
        check(summary.find("codec=AMR-WB pt=104 octet_align=0 mode_set=0,1,2,8") != std::string::npos);
        check(summary.find("codec=AMR-WB pt=111 octet_align=1 mode_set=0,1,2,8") != std::string::npos);
        const auto selectedSummary = sdpSummary(SdpEvent::LocalAnswer, answer);
        check(selectedSummary.find("mode_set=1,2") != std::string::npos);
        check(selectedSummary.find("19000") == std::string::npos);
        check(selectedSummary.find("127.0.0.1") == std::string::npos);
        const std::string hostile = std::string("untrusted-") + "si" + "p" + ":" + "probe" + "@invalid";
        auto unsafe = parse(body("111", "a=rtpmap:111 AMR-WB/16000\r\n"));
        auto& unsafeMedia = unsafe.session().media().front();
        unsafeMedia.codecs().clear();
        resip::SdpContents::Session::Codec unsafeCodec(resip::Data(hostile), 999, 16000);
        unsafeCodec.parameters() = resip::Data(std::string("octet-align=") + hostile + ";mode-set=" + hostile);
        unsafeMedia.codecs().push_back(unsafeCodec);
        unsafeMedia.addAttribute("ptime", resip::Data(std::string("20") + hostile));
        const auto safe = sdpSummary(SdpEvent::RemoteOffer, unsafe);
        check(safe.find(hostile) == std::string::npos);
        check(safe.find("codec=other pt=-1") != std::string::npos);
        check(safe.find("ptime=-2") != std::string::npos);
        unsafeMedia.codecs().front() = resip::SdpContents::Session::Codec("AMR-WB", 111, 16000);
        unsafeMedia.codecs().front().parameters() = "octet-align=9;mode-set=9";
        unsafeMedia.clearAttribute("ptime");
        unsafeMedia.addAttribute("ptime", "0");
        const auto invalid = sdpSummary(SdpEvent::RemoteAnswer, unsafe);
        check(invalid.find("octet_align=-2 mode_set=invalid ptime=-2") != std::string::npos);
        check(sdpDiagnosticNumber("9", 1) == -2);
        check(sdpDiagnosticNumber("241", 240) == -2);
        check(sdpDiagnosticNumber(" 20 ", 240) == 20);
        std::array<SdpStamp, 4> stamps{};
        check(acceptSdpDiagnostic(stamps, SdpEvent::RemoteOffer, 1, 1, 0));
        check(!acceptSdpDiagnostic(stamps, SdpEvent::RemoteOffer, 1, 1, 0));
        check(acceptSdpDiagnostic(stamps, SdpEvent::RemoteAnswer, 1, 1, 200));
        check(acceptSdpDiagnostic(stamps, SdpEvent::RemoteOffer, 2, 1, 0));
        check(!acceptSdpDiagnostic(stamps, SdpEvent::RemoteOffer, 2, 1, 0));
        std::cout << "Native real codec negotiation: " << checks << " checks PASS\n";
    } catch (const std::exception& error) {
        if (argc == 3) std::cerr << "codec bridge rejected fixture\n";
        else std::cerr << error.what() << '\n';
        return 1;
    }
}
'''

with tempfile.TemporaryDirectory(prefix='ims-367-real-codec-') as directory:
    work = Path(directory)
    fixture_mutations = {'owned-fixture-copy-removed': (
        'resip::SdpContents owned(result);', 'const resip::SdpContents& owned = result;')}
    cases = [('production', None)] if a.bridge_local_answer else [('production', None)] + list(mutations.items()) + list(fixture_mutations.items())
    if a.bridge_mutation:
        cases = [(a.bridge_mutation, mutations[a.bridge_mutation])]
    for name, mutation in cases:
        candidate = helpers
        candidate_program = program
        if mutation:
            before, after = mutation
            if name in fixture_mutations:
                assert candidate_program.count(before) == 1, name
                candidate_program = candidate_program.replace(before, after)
            else:
                assert candidate.count(before) == 1, name
                candidate = candidate.replace(before, after)
        cpp = work / 'test.cpp'
        cpp.write_text(candidate_program.replace('HELPERS', candidate))
        exe = work / 'test'
        build = subprocess.run(['g++', '-std=c++17', '-DHAVE_CONFIG_H', '-I' + str(BUILD),
            '-I' + str(RESIP), str(cpp), str(BUILD / 'resip/stack/libresip.a'),
            str(BUILD / 'rutil/librutil.a'), str(BUILD / 'rutil/dns/ares/libresipares.a'),
            '-lpthread', '-ldl', '-o', str(exe)], capture_output=True, text=True)
        assert build.returncode == 0, build.stderr
        command = [str(exe)]
        if a.bridge_local_answer:
            command += [str(a.bridge_local_answer), str(a.bridge_remote_offer)]
        result = subprocess.run(command, capture_output=True, text=True)
        if a.bridge_local_answer:
            assert result.returncode == 0, 'codec bridge failed'
            print(result.stdout.strip())
        elif mutation:
            assert result.returncode == 1 and 'native codec assertion' in result.stderr, 'mutation survived: ' + name
            print('CAUGHT at runtime:', name)
        else:
            assert result.returncode == 0, result.stderr
            print(result.stdout.strip())
if not a.bridge_local_answer:
    count = len(mutations) + len(fixture_mutations)
    print(f'Native real codec mutations: {count}/{count} caught')
