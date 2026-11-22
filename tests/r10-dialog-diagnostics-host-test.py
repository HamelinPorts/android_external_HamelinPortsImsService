#!/usr/bin/env python3
"""Real DUM traffic + complete production JNI handler, no device access."""
from pathlib import Path
import subprocess
import tempfile
import resource
import shlex

resource.setrlimit(resource.RLIMIT_CORE, (0, 0))

APP = Path(__file__).resolve().parents[1]
ROOT = APP.parents[2]
BUILD = Path('/tmp/hamelinports-367-dum-host')
source = (APP / 'jni/hamelinports_ims_jni.cpp').read_text()
fixture = (APP / 'tests/host/native/native_call_dialog_test.cpp').read_text()


def fragment(text, marker):
    start = text.index(marker)
    opening = text.index('{', start)
    end, depth = opening + 1, 1
    while depth:
        depth += (text[end] == '{') - (text[end] == '}')
        end += 1
    return text[start:end]


probe = r'''
        if (argc == 2 && (std::string(argv[1]) == "r10" || std::string(argv[1]) == "r10-malformed")) {
            struct Diagnostics : ExternalLogger {
                std::vector<std::string> lines;
                int illegal = 0, malformed = 0;
                bool operator()(Log::Level, const Subsystem&, const Data&, const char*,
                        int, const Data&, const Data& body, const Data&) override {
                    std::string text(body.data(), body.size());
                    auto at = text.find("F0 RX ");
                    if (at != std::string::npos) lines.push_back(text.substr(at));
                    if (text.find("Illegal message rejected") != std::string::npos) ++illegal;
                    if (text.find("Malformed header in message") != std::string::npos) ++malformed;
                    return false;
                }
            } diagnostics;
            Log::initialize(Log::OnlyExternal, Log::Info, "r10-host", diagnostics);
            Pair p(true);
            p.local.getMasterProfile()->addSupportedMethod(PRACK);
            auto original = p.native.takeServer(p.record.incomingId);
            check(original.isValid(), "initial mapping missing");
            const auto originalId = original.getId();
            if (std::string(argv[1]) == "r10-malformed") {
                struct Wire : Transport::SipMessageLoggingHandler {
                    int responses = 0, badRequests = 0;
                    void outboundMessage(const Tuple&, const Tuple&, const SipMessage& msg) override {
                        if (msg.isResponse()) {
                            ++responses;
                            if (msg.header(h_StatusLine).statusCode() == 400) ++badRequests;
                        }
                    }
                    void inboundMessage(const Tuple&, const Tuple&, const SipMessage&) override {}
                };
                auto wire = std::make_shared<Wire>();
                p.localStack.setTransportSipMessageLoggingHandler(wire);
                struct ReplaceAfterChecks : DumFeature {
                    std::unique_ptr<SipMessage> next;
                    explicit ReplaceAfterChecks(DialogUsageManager& dum)
                        : DumFeature(dum, dum.dumIncomingTarget()) {}
                    ProcessingResult process(Message* message) override {
                        if (next) {
                            *dynamic_cast<SipMessage*>(message) = *next;
                            next.reset();
                        }
                        return FeatureDone;
                    }
                };
                auto replacement = std::make_shared<ReplaceAfterChecks>(p.local);
                p.local.addIncomingFeature(replacement);
                p.duration(40);
                struct BadHeader { const char* header; const char* value; bool stripFromTag; };
                for (const auto& bad : {
                        BadHeader{"To", "<ftp//x>;tag=t1", false},
                        BadHeader{"To", "<ftp//x>;tag=t1", true},
                        BadHeader{"To", "<sip:a@example.invalid>;tag=t1;bad=", true},
                        BadHeader{"From", "<ftp//x>;tag=f1", false},
                        BadHeader{"Call-ID", "broken;bad=", false},
                        BadHeader{"Call-ID", "broken;bad=", true}}) {
                    for (MethodTypes method : {INVITE, ACK, BYE}) {
                        SipMessage request(*p.peer.lastInvite);
                        request.header(h_RequestLine).method() = method;
                        request.header(h_CSeq).method() = method;
                        request.header(h_CSeq).sequence() += 300;
                        request.header(h_Vias).front().param(p_branch).reset();
                        request.header(h_Vias).front().transport() = "UDP";
                        request.header(h_Vias).front().sentHost() = "127.0.0.1";
                        request.header(h_Vias).front().sentPort() = p.peerPort;
                        request.setContents(static_cast<const Contents*>(nullptr));
                        request.remove(h_Accepts);
                        if (bad.stripFromTag) request.header(h_From).remove(p_tag);
                        std::ostringstream encoded; request.encode(encoded);
                        std::string raw = encoded.str();
                        const std::string valid = raw;
                        const std::string key = std::string("\r\n") + bad.header + ":";
                        auto begin = raw.find(key);
                        check(begin != std::string::npos, "malformed fixture header absent");
                        begin += key.size();
                        auto end = raw.find("\r\n", begin);
                        raw.replace(begin, end - begin, std::string(" ") + bad.value);
                        int offResponses[2] = {-1, -1};
                        for (bool afterFeature : {false, true}) for (bool enabled : {false, true}) {
                            p.local.setDialogDiagnosticPorts(enabled ? p.localPort : 0, enabled ? p.localPort : 0);
                            const int illegal = diagnostics.illegal;
                            const int earlyRejections = diagnostics.malformed;
                            const int responses = wire->responses;
                            const int badRequests = wire->badRequests;
                            const int newSessions = r10NewServerSessions;
                            const int notifications = p.record.incomingCount;
                            // Fresh lazy parser objects for each identical on/off input.
                            std::unique_ptr<SipMessage> malformed(SipMessage::make(Data(raw), true));
                            check(malformed != nullptr, "malformed SIP fixture failed scanning");
                            malformed->setReceivedTransportTuple(Tuple(p.address(p.localPort).uri().host(), p.localPort, UDP));
                            malformed->setSource(Tuple(p.address(p.peerPort).uri().host(), p.peerPort, UDP));
                            // Features can replace headers after the early isWellFormed gate.
                            // Feed fresh lazy headers there to exercise the reviewed boundary.
                            if (afterFeature) {
                                replacement->next = std::move(malformed);
                                std::unique_ptr<SipMessage> envelope(SipMessage::make(Data(valid), true));
                                envelope->setReceivedTransportTuple(Tuple(p.address(p.localPort).uri().host(), p.localPort, UDP));
                                envelope->setSource(Tuple(p.address(p.peerPort).uri().host(), p.peerPort, UDP));
                                p.local.post(envelope.release());
                            } else {
                                p.local.post(malformed.release());
                            }
                            p.duration(35);
                            const int early = afterFeature ? 0 : 1;
                            check(diagnostics.illegal == illegal + 1 - early &&
                                  diagnostics.malformed == earlyRejections + early,
                                  "malformed request was not dropped");
                            const int sent = wire->responses - responses;
                            check(sent == wire->badRequests - badRequests &&
                                  ((!afterFeature && method != ACK) || sent == 0),
                                  "malformed request generated an unexpected SIP response");
                            if (!enabled) offResponses[afterFeature] = sent;
                            else check(sent == offResponses[afterFeature], "diagnostic changed malformed response outcome");
                            check(r10NewServerSessions == newSessions && p.record.incomingCount == notifications,
                                  "malformed request created a new session/notification");
                            auto kept = p.native.takeServer(p.record.incomingId);
                            check(kept.isValid() && kept.getId() == originalId && !original->isTerminated()
                                  && p.record.terminal == 0, "malformed request changed existing call");
                        }
                    }
                }
                std::cout << "PASS malformed To/From/Call-ID: 72 identical on/off outcomes at ingress and after features; no new session or 481/491\n";
                return 0;
            }
            auto operation = p.offer();
            p.answer(operation);
            p.until([&] { return p.record.commits.size() == 1; });
            for (MethodTypes method : {INVITE, ACK, BYE, CANCEL, PRACK, UPDATE}) {
                auto request = std::make_unique<SipMessage>(*p.peer.lastInvite);
                request->header(h_RequestLine).method() = method;
                request->header(h_CSeq).method() = method;
                request->header(h_CSeq).sequence() += 50 + static_cast<int>(method);
                request->header(h_To).remove(p_tag);
                request->header(h_Vias).front().param(p_branch).reset();
                request->setContents(static_cast<const Contents*>(nullptr));
                request->remove(h_Accepts);
                if (method == CANCEL) {
                    // An unmatched CANCEL is consumed by TransactionController;
                    // exercise the DUM ingress explicitly without changing that policy.
                    request->setFromExternal();
                    request->setReceivedTransportTuple(Tuple(p.address(p.localPort).uri().host(), p.localPort, UDP));
                    request->setSource(Tuple(p.address(p.peerPort).uri().host(), p.peerPort, UDP));
                    p.local.post(request.release());
                } else {
                    p.peerStack.send(std::move(request), &p.sink);
                }
                p.duration(40);
                if (method == INVITE) p.until([&] { return p.sink.failures491 == 1; }, 600,
                                              "duplicate INVITE did not receive 491");
                const std::string prefix = std::string("F0 RX method=") + getMethodName(method).c_str();
                bool found = false;
                for (const auto& line : diagnostics.lines) if (line.find(prefix + " ") == 0) {
                    found |= line.find("hasToTag=0 callIdKnown=1 liveSession=1 fromTagMatches=1 dialogMatched=0") != std::string::npos;
                }
                std::string observed;
                for (const auto& line : diagnostics.lines) if (line.find(prefix + " ") == 0) observed += line;
                check(found, ("diagnostic fields missing or wrong for tagless " + prefix + ": " + observed).c_str());
                auto preserved = p.native.takeServer(p.record.incomingId);
                check(preserved.isValid() && preserved.getId() == originalId &&
                      !original->isTerminated() && p.record.terminal == 0,
                      "duplicate mapping guard failed");
            }
            auto mismatched = std::make_unique<SipMessage>(*p.peer.lastInvite);
            mismatched->header(h_RequestLine).method() = ACK;
            mismatched->header(h_CSeq).method() = ACK;
            mismatched->header(h_CSeq).sequence() += 200;
            mismatched->header(h_To).remove(p_tag);
            mismatched->header(h_From).param(p_tag) = "other-host-test-tag";
            mismatched->header(h_Vias).front().param(p_branch).reset();
            p.peerStack.send(std::move(mismatched), &p.sink);
            p.duration(40);
            bool ackMatched = false, firstUnknown = false, wrongFrom = false;
            for (const auto& line : diagnostics.lines) {
                ackMatched |= line.find("method=ACK hasToTag=1 callIdKnown=1 liveSession=1 fromTagMatches=1 dialogMatched=1") != std::string::npos;
                firstUnknown |= line.find("method=INVITE hasToTag=0 callIdKnown=0 liveSession=0 fromTagMatches=0 dialogMatched=0") != std::string::npos;
                wrongFrom |= line.find("method=ACK hasToTag=0 callIdKnown=1 liveSession=1 fromTagMatches=0 dialogMatched=0") != std::string::npos;
                check(line.find("protectedPort=1") != std::string::npos, "protected port diagnostic false");
                check(line.find("sip:") == std::string::npos && line.find("@") == std::string::npos &&
                      line.find("tid=") == std::string::npos && line.find("127.") == std::string::npos,
                      "diagnostic exposed an identity");
            }
            check(ackMatched && firstUnknown && wrongFrom, "initial INVITE/ACK or wrong-From diagnostics missing");
            std::cout << "PASS r10 real DUM diagnostics and duplicate-map preservation\n";
            return 0;
        }
'''
fixture = fixture.replace('    try {\n        if (argc == 2', '    try {\n' + probe + '        if (argc == 2', 1)
fixture = '#include "resip/dum/DumFeature.hxx"\n' + fixture
fixture = fixture.replace('#include "production_invite_handler.inc"',
                          'static int r10NewServerSessions = 0;\n#include "production_invite_handler.inc"')
fixture = fixture.replace('struct Recorder {', 'struct Recorder {\n    int incomingCount = 0;')
fixture = fixture.replace('out.incomingId = call->text;', '++out.incomingCount; out.incomingId = call->text;')
line = 'localPort = localStack.addTransport(UDP, 0, V4, StunDisabled, "127.0.0.1")->port();'
assert fixture.count(line) == 1
fixture = fixture.replace(line, line + '\n        local.setDialogDiagnosticPorts(localPort, localPort);')
fixture = fixture.replace('Data label{"host"}; int successes = 0;',
                          'Data label{"host"}; int successes = 0, failures491 = 0;')
success = 'if (sip && sip->isResponse() && sip->header(h_StatusLine).statusCode() == 200) ++successes;'
assert fixture.count(success) == 1
fixture = fixture.replace(success, success + '\n                if (sip && sip->isResponse() && '
                          'sip->header(h_StatusLine).statusCode() == 491) ++failures491;')
initial = 'remote.send(remote.makeInviteSession(address(localPort), &offer));'
assert fixture.count(initial) == 1
fixture = fixture.replace(initial, 'auto initialInvite = remote.makeInviteSession(address(localPort), &offer);\n'
                          '            peer.lastInvite.reset(new SipMessage(*initialInvite));\n'
                          '            remote.send(initialInvite);')

for case in ('production', 'guard-omitted', 'diagnostics-disabled', 'malformed', 'old-prevalidation-swallow'):
    candidate = source
    unit = fixture
    marker = 'LOGI("INVITE onNewSession (server)");'
    assert candidate.count(marker) == 1
    candidate = candidate.replace(marker, '++r10NewServerSessions; ' + marker)
    if case == 'guard-omitted':
        target = 'collision = it != mServerByCallId.end()'
        assert candidate.count(target) == 1
        candidate = candidate.replace(target, 'collision = false && it != mServerByCallId.end()')
    if case == 'diagnostics-disabled':
        unit = unit.replace('local.setDialogDiagnosticPorts(localPort, localPort);', '')
    with tempfile.TemporaryDirectory(prefix='ims-r10-') as directory:
        work = Path(directory)
        extra_objects = []
        if case == 'old-prevalidation-swallow':
            dum = (ROOT / 'external/resiprocate/resip/dum/DialogUsageManager.cxx').read_text()
            assert dum.count('            logIncomingDialogDiagnostic(*sipMsg);') == 1
            dum = dum.replace('            logIncomingDialogDiagnostic(*sipMsg);\n', '')
            dum = dum.replace('            // Validate Request URI',
                              '            logIncomingDialogDiagnostic(*sipMsg);\n            // Validate Request URI', 1)
            dum = dum.replace(fragment(dum, 'catch (const BaseException&)'), '')
            (work / 'old-dum.cxx').write_text(dum)
            flags = (BUILD / 'resip/dum/CMakeFiles/dum.dir/flags.make').read_text().splitlines()
            options = []
            for flag in flags:
                if flag.startswith(('CXX_DEFINES =', 'CXX_INCLUDES =', 'CXX_FLAGS =')):
                    options += shlex.split(flag.split('=', 1)[1])
            compiled = subprocess.run(['g++'] + options + ['-std=c++17', '-c', str(work / 'old-dum.cxx'),
                                      '-o', str(work / 'old-dum.o')], capture_output=True, text=True)
            assert compiled.returncode == 0, compiled.stderr
            extra_objects.append(str(work / 'old-dum.o'))
        (work / 'probe.cpp').write_text(unit)
        (work / 'production_invite_handler.inc').write_text('\n'.join(
            fragment(candidate, marker) + ';' for marker in
            ('class OutgoingCallDialogSet', 'class CallControlCommand', 'class HamelinPortsInviteHandler')))
        loop = fragment(candidate, 'while (mDumRun.load())')
        (work / 'production_dum_loop.inc').write_text(loop[loop.index('{') + 1:-1])
        binary = work / 'probe'
        command = ['g++', '-std=c++17', '-DHAVE_CONFIG_H', '-I' + str(work), '-I' + str(BUILD),
                   '-I' + str(ROOT / 'external/resiprocate'), '-I' + str(APP / 'jni'), str(work / 'probe.cpp')] + extra_objects + [
                   str(BUILD / 'resip/dum/libdum.a'), str(BUILD / 'resip/stack/libresip.a'),
                   str(BUILD / 'rutil/librutil.a'), str(BUILD / 'rutil/dns/ares/libresipares.a'),
                   '-lpthread', '-ldl', '-o', str(binary)]
        built = subprocess.run(command, capture_output=True, text=True)
        assert built.returncode == 0, built.stderr
        mode = 'r10-malformed' if case in ('malformed', 'old-prevalidation-swallow') else 'r10'
        result = subprocess.run([str(binary), mode], capture_output=True, text=True, timeout=15)
        if case in ('production', 'malformed'):
            assert result.returncode == 0, result.stderr
            print(result.stdout.strip())
        else:
            assert result.returncode == 1, case + ' did not fail at runtime'
            if case == 'old-prevalidation-swallow':
                assert 'malformed request was not dropped' in result.stderr, 'wrong sabotage failure'
            print('CAUGHT at runtime: ' + case)
