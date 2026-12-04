#!/usr/bin/env python3
"""A tel: To/From without angle brackets keeps its dialog tag on the header (RFC 3261 §20.10).

Builds reSIProcate's NameAddr.cxx from the tree against the host DUM build and
parses synthetic headers and an in-dialog BYE; --mutants drops the fix.
"""
from pathlib import Path
import argparse
import resource
import subprocess
import tempfile

resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
APP = Path(__file__).resolve().parents[1]
ROOT = APP.parents[2]
RESIP = ROOT / 'external/resiprocate'
BUILD = Path('/tmp/hamelinports-367-dum-host')
FIX = 'moveTelTagToHeader();\n         }'

PROBE = r'''
#include "resip/stack/NameAddr.hxx"
#include "resip/stack/SipMessage.hxx"
#include "resip/stack/ExtensionParameter.hxx"
#include "rutil/Data.hxx"
#include <iostream>
#include <memory>
#include <string>
using namespace resip;
static int checks;
static void check(bool ok, const char* label) {
    ++checks;
    if (!ok) { std::cerr << "AssertionError: " << label << "\n"; std::exit(1); }
}
/* The parsed header refers into its text, so both live together. */
struct Parsed {
    Data raw;
    HeaderFieldValue hfv;
    NameAddr na;
    explicit Parsed(const char* text)
        : raw(text), hfv(raw.data(), (unsigned int)raw.size()), na(hfv, Headers::To) {}
};
static std::unique_ptr<Parsed> parse(const char* text) {
    return std::unique_ptr<Parsed>(new Parsed(text));
}
static std::string encoded(const NameAddr& na) {
    Data out;
    { DataStream s(out); na.encode(s); }
    return std::string(out.c_str());
}
int main() {
    auto bareOwner = parse("tel:+15550100;tag=a1b2");
    NameAddr& bare = bareOwner->na;
    check(bare.exists(p_tag) && bare.param(p_tag) == "a1b2", "bare tel tag on the header");
    check(bare.uri().scheme() == "tel" && bare.uri().user() == "+15550100", "bare tel number kept");
    check(bare.uri().userParameters().empty(), "tag no longer a tel parameter");
    check(encoded(bare) == "<tel:+15550100>;tag=a1b2", "re-encoded with brackets");

    auto localOwner = parse("tel:5550100;phone-context=example.test;tag=c3");
    NameAddr& local = localOwner->na;
    check(local.exists(p_tag) && local.param(p_tag) == "c3", "tag after a tel parameter");
    check(local.uri().userParameters() == "phone-context=example.test", "tel parameter kept on the URI");

    auto firstOwner = parse("tel:5550100;TAG=d4;phone-context=example.test");
    NameAddr& first = firstOwner->na;
    check(first.exists(p_tag) && first.param(p_tag) == "d4", "tag name is case-insensitive");
    check(first.uri().userParameters() == "phone-context=example.test", "parameter order kept");

    auto untaggedOwner = parse("tel:5550100;phone-context=example.test");
    NameAddr& untagged = untaggedOwner->na;
    check(!untagged.exists(p_tag), "no tag invented");
    check(untagged.uri().userParameters() == "phone-context=example.test", "untagged tel unchanged");

    auto bracketedOwner = parse("<tel:5550100;phone-context=example.test>;tag=e5");
    NameAddr& bracketed = bracketedOwner->na;
    check(bracketed.exists(p_tag) && bracketed.param(p_tag) == "e5", "bracketed tag unchanged");
    check(bracketed.uri().userParameters() == "phone-context=example.test", "bracketed tel unchanged");

    auto sipOwner = parse("sip:user@example.test;tag=f6");
    NameAddr& sip = sipOwner->na;
    check(sip.exists(p_tag) && sip.param(p_tag) == "f6", "bare sip tag unchanged");

    const char* bye =
        "BYE sip:ue@192.0.2.10:5060 SIP/2.0\r\n"
        "Via: SIP/2.0/TCP 192.0.2.1:5060;branch=z9hG4bK-synthetic\r\n"
        "Max-Forwards: 70\r\n"
        "To: tel:+15550100;tag=ue-tag\r\n"
        "From: <sip:+15550199@example.test>;tag=far-tag\r\n"
        "Call-ID: synthetic-call\r\n"
        "CSeq: 2 BYE\r\n"
        "Content-Length: 0\r\n\r\n";
    std::unique_ptr<SipMessage> msg(SipMessage::make(Data(bye), false));
    check(msg != nullptr, "BYE parses");
    check(msg->header(h_To).exists(p_tag) && msg->header(h_To).param(p_tag) == "ue-tag",
          "BYE To-tag reaches dialog matching");
    check(!msg->header(h_To).uri().exists(ExtensionParameter("tag")), "no URI tag left");
    std::cout << "PASS tel_uri_tag checks=" << checks << "\n";
    return 0;
}
'''


def run(name_addr_source):
    with tempfile.TemporaryDirectory(prefix='tel-uri-tag-') as td:
        work = Path(td)
        (work / 'probe.cpp').write_text(PROBE)
        (work / 'NameAddr.cxx').write_text(name_addr_source)
        command = ['g++', '-std=c++17', '-DHAVE_CONFIG_H', '-I' + str(BUILD), '-I' + str(RESIP),
                   str(work / 'probe.cpp'), str(work / 'NameAddr.cxx'),
                   str(BUILD / 'resip/stack/libresip.a'), str(BUILD / 'rutil/librutil.a'),
                   str(BUILD / 'rutil/dns/ares/libresipares.a'), '-lpthread', '-ldl',
                   '-o', str(work / 'probe')]
        built = subprocess.run(command, capture_output=True, text=True)
        assert built.returncode == 0, built.stderr
        return subprocess.run([str(work / 'probe')], capture_output=True, text=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--mutants', action='store_true')
    args = parser.parse_args()
    assert (BUILD / 'resip/stack/libresip.a').exists(), 'host DUM build missing: ' + str(BUILD)
    source = (RESIP / 'resip/stack/NameAddr.cxx').read_text()
    result = run(source)
    assert result.returncode == 0, result.stderr
    print(result.stdout, end='')
    if args.mutants:
        assert source.count(FIX) == 1
        mutant = run(source.replace(FIX, '}', 1))
        assert mutant.returncode != 0 and 'AssertionError: bare tel tag on the header' in mutant.stderr, \
            mutant.stderr
        print('CAUGHT tel-tag-left-in-uri')
        print('PASS tel_uri_tag mutants_killed=1')


if __name__ == '__main__':
    main()
