#!/usr/bin/env python3
"""Real DUM/UDP UAS interop, production JNI handler, synthetic identities only."""
from pathlib import Path
import resource
import shlex
import subprocess
import tempfile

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


globals_cpp = r'''
static bool r11Strip = false, r11UriTag = false, r11Early = false, r11ReliableEarly = false;
struct R11Log : ExternalLogger {
    std::vector<std::string> lines;
    bool operator()(Log::Level, const Subsystem&, const Data&, const char*, int,
                    const Data&, const Data& body, const Data&) override {
        std::string text(body.data(), body.size());
        auto at = text.find("F0 ");
        if (at == std::string::npos) at = text.find("F1 ");
        if (at != std::string::npos) lines.push_back(text.substr(at));
        return false;
    }
    int count(const std::string& needle) const {
        int n = 0; for (const auto& line : lines) n += line.find(needle) != std::string::npos;
        return n;
    }
} r11Log;
struct R11InviteHandler : HamelinPortsInviteHandler {
    std::unique_ptr<SipMessage> first;
    bool acceptExtra = false;
    ServerInviteSessionHandle extra;
    int infos = 0, pracks = 0;
    void onNewSession(ServerInviteSessionHandle h, InviteSession::OfferAnswerType oat, const SipMessage& msg) override {
        if (acceptExtra) { extra = h; return; }
        if (!first) first.reset(new SipMessage(msg));
        HamelinPortsInviteHandler::onNewSession(h, oat, msg);
    }
    bool isExtra(InviteSessionHandle h) { return extra.isValid() && h.getId() == extra.getId(); }
    void onOffer(InviteSessionHandle h, const SipMessage& msg, const SdpContents& sdp) override {
        if (!isExtra(h)) HamelinPortsInviteHandler::onOffer(h, msg, sdp);
    }
    void onConnected(InviteSessionHandle h, const SipMessage& msg) override {
        if (!isExtra(h)) HamelinPortsInviteHandler::onConnected(h, msg);
    }
    void onTerminated(InviteSessionHandle h, TerminatedReason reason, const SipMessage* msg) override {
        if (!isExtra(h)) HamelinPortsInviteHandler::onTerminated(h, reason, msg);
    }
    void onInfo(InviteSessionHandle h, const SipMessage& msg) override {
        ++infos; HamelinPortsInviteHandler::onInfo(h, msg);
    }
    void onPrack(ServerInviteSessionHandle h, const SipMessage& msg) override {
        ++pracks; HamelinPortsInviteHandler::onPrack(h, msg);
    }
};
'''
fixture = '#include "resip/stack/ExtensionParameter.hxx"\n' + fixture
fixture = fixture.replace('struct Peer :', globals_cpp + '\nstruct Peer :')
fixture = fixture.replace('HamelinPortsInviteHandler native;', 'R11InviteHandler native;')
peer_ready = '    void onReadyToSend(InviteSessionHandle, SipMessage& msg) override {'
assert fixture.count(peer_ready) == 1
fixture = fixture.replace(peer_ready, peer_ready + r'''
        if (r11Strip && msg.isRequest() && msg.header(h_To).exists(p_tag)) {
            const Data tag = msg.header(h_To).param(p_tag);
            msg.header(h_To).remove(p_tag);
            if (r11UriTag) msg.header(h_To).uri().param(ExtensionParameter("tag")) = tag;
        }
''')
profile = 'local.setMasterProfile(std::make_shared<MasterProfile>());'
assert fixture.count(profile) == 1
fixture = fixture.replace(profile, profile + '\n        local.setMissingToTagInterop(true);\n'
                          '        local.setDialogDiagnosticPorts(localPort, localPort);')
capabilities = 'local.getMasterProfile()->addSupportedMethod(UPDATE);'
fixture = fixture.replace(capabilities, capabilities + r'''
        local.getMasterProfile()->addSupportedMethod(INFO);
        local.getMasterProfile()->addSupportedMethod(PRACK);
        if (r11ReliableEarly) {
            local.getMasterProfile()->setUasReliableProvisionalMode(MasterProfile::Supported);
            remote.getMasterProfile()->setUacReliableProvisionalMode(MasterProfile::Supported);
        }
''')
initial = 'remote.send(remote.makeInviteSession(address(localPort), &offer));'
assert fixture.count(initial) == 1
fixture = fixture.replace(initial, 'auto initialInvite = remote.makeInviteSession(address(localPort), &offer);\n'
                          '            peer.lastInvite.reset(new SipMessage(*initialInvite));\n'
                          '            remote.send(initialInvite);')
bind = 'check(native.bindIncoming(token, record.incomingId, listener));'
assert fixture.count(bind) == 1
fixture = fixture.replace(bind, bind + '\n            if (r11Early) { native.takeServer(record.incomingId)->provisional(180); return; }')
fixture = fixture.replace('Data label{"host"}; int successes = 0;',
                          'Data label{"host"}; int successes = 0; std::vector<int> statuses;')
sink = 'if (sip && sip->isResponse() && sip->header(h_StatusLine).statusCode() == 200) ++successes;'
assert fixture.count(sink) == 1
fixture = fixture.replace(sink, sink + '\n                if (sip && sip->isResponse()) statuses.push_back(sip->header(h_StatusLine).statusCode());')

probe = r'''
        if (argc == 2 && std::string(argv[1]) == "r11") {
            Log::initialize(Log::OnlyExternal, Log::Info, "r11-host", r11Log);
            Timer::resetT1(10);
            for (bool uri : {false, true}) {
                r11Strip = true; r11UriTag = uri; r11Log.lines.clear();
                Pair p(true);
                p.duration(40);
                check(p.state().session->isConnected(), "tagless initial ACK was not handled");
                check(r11Log.count("F1 matched=1") >= 1 && r11Log.count("ack=0 reinvite=1") == 0,
                      "initial ACK did not use unique UAS fallback");
                check(r11Log.count("ack=1 reinvite=0") >= 1, "ACK diagnostic missing");
                check(r11Log.count("F0 DUM response200=1 beforeDecorator=1 toTagSetByDum=1 hasToTag=1 localTagMatches=1") >= 1,
                      "DUM did not set its tag before the decorator");
                const auto id = p.native.takeServer(p.record.incomingId).getId();
                auto operation = p.offer();
                p.answer(operation);
                p.until([&] { return p.record.commits.size() == 1; }, 600, "tagless hold did not commit after ACK");
                auto offers = p.record.offers.size();
                p.peer.session->provideOffer(makeSdp("sendrecv", 111, true));
                p.until([&] { return p.record.offers.size() == offers + 1; });
                p.answer(p.record.offers.back().first, "sendrecv");
                p.until([&] { return p.record.commits.size() == 2; }, 600, "tagless resume did not commit after ACK");
                check(p.native.takeServer(p.record.incomingId).getId() == id, "mapping changed during re-INVITE");
                p.duration(800); // beyond real accelerated 64*T1 missing-ACK deadline
                check(p.record.terminal == 0 && p.state().session->isConnected(), "ACK timeout survived successful matching");
                check(r11Log.count("ack=0 reinvite=1") >= 2, "re-INVITEs did not use fallback");
                p.peer.session->end();
                p.until([&] { return p.record.terminal == 1; }, 600, "tagless BYE did not end the call");
                check(p.record.terminalStatus != 408, "BYE was misclassified as timeout");
                for (const auto& line : r11Log.lines) {
                    check(line.find("sip:") == std::string::npos && line.find("@") == std::string::npos &&
                          line.find("127.") == std::string::npos && line.find("tid=") == std::string::npos,
                          "diagnostic leaked an identity");
                }
            }
            r11Strip = false; r11UriTag = false;
            // Normal RFC-tagged UAS and ordinary MO dialogs retain their dispatch paths.
            for (bool incoming : {false, true}) {
                r11Log.lines.clear(); Pair p(incoming); p.duration(40);
                const auto operation = p.offer(); p.answer(operation);
                p.until([&] { return p.record.commits.size() == 1; });
                check(r11Log.count("F1 matched=1") == 0, "normal tagged dialog used fallback");
            }
            // Use real encoded/scanned requests at DUM ingress for hostile and initial cases.
            auto rawRequest = [](Pair& p, MethodTypes method, const char* mode) {
                const std::string kind(mode);
                auto request = std::make_unique<SipMessage>(p.native.first ? *p.native.first : *p.peer.lastInvite);
                request->header(h_RequestLine).method() = method;
                request->header(h_CSeq).method() = method;
                request->header(h_CSeq).sequence() += 100;
                if (kind != "initial-branch") request->header(h_Vias).front().param(p_branch).reset();
                request->header(h_Vias).front().transport() = "UDP";
                request->header(h_Vias).front().sentHost() = "127.0.0.1";
                request->header(h_Vias).front().sentPort() = p.peerPort;
                request->header(h_To).remove(p_tag);
                request->setContents(static_cast<const Contents*>(nullptr));
                request->remove(h_Accepts);
                if (kind == "wrong-from") request->header(h_From).param(p_tag) = "other-synthetic-tag";
                if (kind == "missing-from") request->header(h_From).remove(p_tag);
                if (kind == "wrong-uri-tag") request->header(h_To).uri().param(ExtensionParameter("tag")) = "wrong-synthetic-tag";
                if (kind == "wrong-header-tag") request->header(h_To).param(p_tag) = "wrong-synthetic-tag";
                if (kind == "wrong-ack-cseq") request->header(h_CSeq).sequence() += 900;
                if (kind == "initial-cseq") request->header(h_CSeq).sequence() -= 100;
                std::ostringstream encoded; request->encode(encoded);
                std::string raw = encoded.str();
                if (kind == "multiple-to") {
                    const auto begin = raw.find("\r\nTo:"); check(begin != std::string::npos);
                    const auto end = raw.find("\r\n", begin + 2);
                    raw.insert(end, raw.substr(begin, end - begin));
                }
                std::unique_ptr<SipMessage> scanned(SipMessage::make(Data(raw), true));
                check(scanned != nullptr);
                scanned->setReceivedTransportTuple(Tuple("127.0.0.1", p.localPort, UDP));
                scanned->setSource(Tuple("127.0.0.1", p.peerPort, UDP));
                return scanned;
            };
            for (const char* mode : {"wrong-from", "missing-from", "wrong-uri-tag", "wrong-header-tag", "multiple-to", "disabled", "uac"}) {
                Pair p(std::string(mode) != "uac"); p.duration(40);
                // lastInvite is a remote request with the correct orientation even on MO.
                if (std::string(mode) == "uac") {
                    auto op = p.offer(); p.answer(op); p.until([&] { return p.record.commits.size() == 1; });
                }
                if (std::string(mode) == "disabled") p.local.setMissingToTagInterop(false);
                auto h = p.state().session; const auto id = h.getId();
                for (MethodTypes method : {ACK, BYE, INVITE, UPDATE, INFO, PRACK, CANCEL}) {
                    // An untagged INVITE toward a UAC takes the ordinary new-call path.
                    if (std::string(mode) == "uac" && method == INVITE) continue;
                    const auto offers = p.record.offers.size();
                    const int matches = r11Log.count("F1 matched=1");
                    p.local.post(rawRequest(p, method, mode).release()); p.duration(25);
                    check(r11Log.count("F1 matched=1") == matches, "negative request used tolerant dispatch");
                    check(h.isValid() && !h->isTerminated() && p.state().session.getId() == id &&
                          p.record.offers.size() == offers && p.record.terminal == 0,
                          (std::string("negative request changed live call: ") + mode + " " + getMethodName(method).c_str()).c_str());
                }
            }
            {
                Pair p(true); p.duration(40);
                for (auto test : {std::make_pair(ACK, "wrong-ack-cseq"), std::make_pair(INVITE, "initial-cseq"), std::make_pair(INVITE, "initial-branch"), std::make_pair(INFO, "initial-cseq")}) {
                    const int before = r11Log.count("F1 matched=1");
                    p.local.post(rawRequest(p, test.first, test.second).release()); p.duration(25);
                    check(r11Log.count("F1 matched=1") == before,
                          (std::string("initial transaction or unrelated ACK was matched: ") + test.second).c_str());
                    check(p.record.terminal == 0 && p.state().session->isConnected());
                }
            }
            {
                Pair p(true); p.duration(40);
                auto update = rawRequest(p, UPDATE, "plain");
                auto offer = makeSdp("sendonly", 111, true); update->setContents(&offer);
                const int before = r11Log.count("F1 matched=1");
                p.local.post(update.release());
                p.until([&] { return p.record.offers.size() == 1; }, 600, "tagless UPDATE was not dispatched");
                p.answer(p.record.offers.back().first);
                p.until([&] { return p.record.commits.size() == 1; }, 600, "UPDATE did not commit without an ACK");
                p.local.post(rawRequest(p, INFO, "plain").release());
                p.until([&] { return p.native.infos == 1; }, 600, "tagless INFO was not dispatched");
                check(r11Log.count("F1 matched=1") == before + 2, "UPDATE/INFO fallback missing");
                check(p.record.terminal == 0);
            }
            {
                r11Early = r11ReliableEarly = r11Strip = true;
                Pair p(true); r11Early = r11ReliableEarly = false;
                p.until([&] { return p.native.pracks == 1; }, 600, "tagless reliable PRACK was not dispatched");
                auto h = p.native.takeServer(p.record.incomingId);
                h->provideAnswer(makeSdp("sendrecv", 97)); h->accept();
                p.until([&] { return h->isConnected(); }, 600, "ACK after PRACK was not dispatched");
                r11Strip = false;
            }
            {
                r11Early = true; Pair p(true); r11Early = false;
                const int before = r11Log.count("F1 matched=1");
                p.until([&] { return p.peer.session.isValid(); }, 600, "early dialog did not reach caller");
                p.peer.session->end();
                p.until([&] { return p.record.terminal == 1; }, 600, "initial CANCEL did not terminate ringing call");
                check(r11Log.count("F1 matched=1") == before, "initial CANCEL used dialog fallback");
            }
            // T1: keep actual lifecycle states in DUM while inspecting hostile requests.
            // internalProcess is the public DUM ingress; no FIFO/network pumping here:
            // the real initial ACK or BYE response must not advance/delete the usage.
            auto stateIs = [](InviteSessionHandle h, const char* expected) {
                std::ostringstream state; h->dump(state);
                return state.str().find(std::string(" ") + expected + " ") != std::string::npos ||
                       state.str().find(std::string(" InviteSession::") + expected + " ") != std::string::npos;
            };
            for (bool waiting : {true, false}) {
                Pair p(true);
                auto h = p.native.takeServer(p.record.incomingId)->getSessionHandle();
                if (!waiting) p.duration(40); // real initial ACK -> Connected
                check(h.isValid() && (waiting ? !h->isConnected() && h->isAccepted() : h->isConnected()),
                      "T1 hangup fixture was not in the expected accepted/connected state");
                h->end();
                check(h.isValid() && h->isTerminated() &&
                      stateIs(h, waiting ? "UAS_WaitingToHangup" : "Terminated"),
                      (std::string("T1 hangup fixture did not retain stale UAS state: waiting=") + std::to_string(waiting) +
                       " valid=" + std::to_string(h.isValid()) + " terminated=" + std::to_string(h->isTerminated()) +
                       " waitingEnum=" + std::to_string(stateIs(h, "UAS_WaitingToHangup")) +
                       " terminatedEnum=" + std::to_string(stateIs(h, "Terminated"))).c_str());
                const int terminal = p.record.terminal;
                const auto offers = p.record.offers.size(), commits = p.record.commits.size();
                for (MethodTypes method : {ACK, BYE}) {
                    auto stale = rawRequest(p, method, "plain");
                    if (method == ACK) stale->header(h_CSeq).sequence() = p.native.first->header(h_CSeq).sequence();
                    const int before = r11Log.count("F1 matched=1");
                    const int knownStale = r11Log.count("callIdKnown=1 liveSession=0 fromTagMatches=0");
                    p.local.internalProcess(std::move(stale));
                    check(r11Log.count("callIdKnown=1 liveSession=0 fromTagMatches=0") == knownStale + 1,
                          "T1 stale request did not reach a retained known dialog");
                    check(r11Log.count("F1 matched=1") == before,
                          "stale/terminated dialog used tolerant dispatch");
                    check(h.isValid() && stateIs(h, waiting ? "UAS_WaitingToHangup" : "Terminated") &&
                          p.record.terminal == terminal && p.record.offers.size() == offers && p.record.commits.size() == commits,
                          "stale request changed state or emitted an application callback");
                }
            }
            {
                Pair p(true); // 200 was sent, but the real initial ACK is still queued.
                auto h = p.native.takeServer(p.record.incomingId);
                check(h->isAccepted() && !h->isConnected() && !h->isTerminated() && stateIs(h->getSessionHandle(), "UAS_Accepted"),
                      "T1 pre-ACK fixture already received the ACK");
                auto invite = rawRequest(p, INVITE, "plain");
                auto offer = makeSdp("sendonly", 111, true); invite->setContents(&offer);
                const int before = r11Log.count("F1 matched=1");
                p.local.internalProcess(std::move(invite));
                check(r11Log.count("F1 matched=1") == before,
                      "re-INVITE before initial ACK used tolerant dispatch");
                check(!h->isConnected() && !h->isTerminated() && p.record.offers.empty() && p.record.terminal == 0,
                      "pre-ACK re-INVITE changed the original call");
            }
            {
                r11Early = true; Pair p(true); r11Early = false;
                auto h = p.native.takeServer(p.record.incomingId);
                check(!h->isAccepted() && !h->isConnected() && !h->isTerminated(), "T1 180 fixture was not early");
                for (MethodTypes method : {BYE, UPDATE, INFO}) {
                    const int before = r11Log.count("F1 matched=1");
                    p.local.internalProcess(rawRequest(p, method, "plain"));
                    check(r11Log.count("F1 matched=1") == before,
                          "early dialog request used tolerant dispatch");
                    check(!h->isAccepted() && !h->isTerminated() && p.record.offers.empty() &&
                          p.record.terminal == 0 && p.native.infos == 0,
                          "early request changed state or emitted an application callback");
                }
            }
            {
                Pair p(true); p.duration(40);
                auto h = p.native.takeServer(p.record.incomingId);
                auto cancel = rawRequest(p, CANCEL, "plain");
                check(h->isConnected() && cancel->header(h_CSeq).sequence() > p.native.first->header(h_CSeq).sequence() &&
                      cancel->getTransactionId() != p.native.first->getTransactionId(),
                      "T1 CANCEL must pass the CSeq/branch guards independently");
                const int before = r11Log.count("F1 matched=1");
                p.local.internalProcess(std::move(cancel));
                check(r11Log.count("F1 matched=1") == before, "CANCEL exclusion bypassed tolerant dispatch");
                check(h->isConnected() && !h->isTerminated() && p.record.terminal == 0,
                      "unmatched CANCEL ended the established call");
            }
            std::cout << "PASS T1 retained WaitingToHangup/Terminated ACK+BYE, pre-ACK re-INVITE, early BYE/UPDATE/INFO, CANCEL exclusion\n";
            // Establish a second UAS usage with a generic handler, so the DUM ambiguity
            // check can be exercised independently of the production F2 map guard.
            {
                Pair p(true); p.duration(40);
                p.local.setMissingToTagInterop(false);
                p.native.acceptExtra = true;
                auto duplicate = rawRequest(p, INVITE, "plain");
                auto extraOffer = makeSdp("sendrecv", 111);
                duplicate->setContents(&extraOffer);
                p.local.post(duplicate.release());
                p.until([&] { return p.native.extra.isValid(); }, 600, "second UAS fixture was not created");
                p.native.extra->provideAnswer(makeSdp("sendrecv", 111)); p.native.extra->accept();
                p.native.acceptExtra = false;
                p.local.setMissingToTagInterop(true);
                const int before = r11Log.count("F1 matched=1");
                for (MethodTypes method : {ACK, BYE, INVITE, UPDATE}) {
                    p.local.post(rawRequest(p, method, "plain").release()); p.duration(20);
                    check(r11Log.count("F1 matched=1") == before, "ambiguous same Call-ID/From-tag matched");
                    check(!p.native.extra->isTerminated() && p.record.terminal == 0, "ambiguous request changed a call");
                }
                p.native.extra->end(); p.duration(30);
            }
            // Wire-only metadata survives copying, and clear() resets it.
            {
                Pair p(true); p.duration(40);
                const std::string prefix = "ACK sip:host.invalid SIP/2.0\r\nVia: SIP/2.0/UDP host.invalid;branch=z9hG4bK-synthetic\r\nFrom: <sip:peer.invalid>;tag=synthetic\r\nCall-ID: synthetic-fixture\r\nCSeq: 1 ACK\r\n";
                for (bool compact : {false, true}) for (bool multiple : {false, true}) {
                    std::string raw = prefix + (compact ? "t: " : "To: ") + "<sip:local.invalid;tag=synthetic>;x=one\r\n";
                    if (multiple) raw += "To: <sip:other.invalid>\r\n";
                    raw += "Route: <sip:route.invalid;lr>\r\nRecord-Route: <sip:route.invalid;lr>\r\nContent-Length: 0\r\n\r\n";
                    std::unique_ptr<SipMessage> request(SipMessage::make(Data(raw), true)); check(request != nullptr);
                    for (const auto* copy : {request.get(), new SipMessage(*request)}) {
                        check(copy->hasCompactToHeader() == compact && copy->hasMultipleToHeaders() == multiple,
                              "wire To metadata lost while copying");
                        check(copy->header(h_To).uri().exists(ExtensionParameter("tag")) &&
                              !copy->header(h_To).exists(p_tag), "URI tag fixture parsed as header tag");
                        if (copy != request.get()) delete copy;
                    }
                    const int before = r11Log.count("toUriTag=1 compactTo=" + std::to_string(compact) +
                        " multipleTo=" + std::to_string(multiple) + " toParams=1 hasRoute=1 hasRecordRoute=1");
                    p.local.post(new SipMessage(*request)); p.duration(15);
                    check(r11Log.count("toUriTag=1 compactTo=" + std::to_string(compact) +
                        " multipleTo=" + std::to_string(multiple) + " toParams=1 hasRoute=1 hasRecordRoute=1") == before + 1,
                        "F0 header-shape booleans missing or wrong");
                    *request = SipMessage(); check(!request->hasCompactToHeader() && !request->hasMultipleToHeaders());
                }
            }
            std::cout << "PASS r11 tagless/URI-tag ACK, hold/resume, BYE, UPDATE/INFO/PRACK, transaction CANCEL, timeout survival, tagged/MO controls, hostile/initial/ambiguous requests, wire metadata: " << checks << " checks\n";
            return 0;
        }
'''
fixture = fixture.replace('    try {\n        if (argc == 2', '    try {\n' + probe + '        if (argc == 2', 1)
mutations = {
    'disabled': ('if (!mMissingToTagInterop.load(std::memory_order_relaxed) ||',
                 'if (true || !mMissingToTagInterop.load(std::memory_order_relaxed) ||',
                 'tagless initial ACK was not handled'),
    'from-tag-omitted': ('dialog->getId().getRemoteTag() != fromTag', 'false',
                        'negative request used tolerant dispatch'),
    'ambiguity-omitted': ('if (match) return nullptr;', 'if (false) return nullptr;',
                         'ambiguous same Call-ID/From-tag matched'),
    'uri-tag-omitted': ('if (toUri.exists(uriTag) &&', 'if (false && toUri.exists(uriTag) &&',
                       'negative request used tolerant dispatch'),
    'ack-cseq-omitted': ('cseq != response.header(h_CSeq).sequence()', 'false',
                        'initial transaction or unrelated ACK was matched'),
    'initial-seq-omitted': ('cseq <= match->mRemoteCSeq', 'false',
                           'initial transaction or unrelated ACK was matched'),
    'initial-branch-omitted': ('request.getTransactionId() == match->mDialogSet.mCancelKey', 'false',
                              'initial transaction or unrelated ACK was matched'),
    'stale-terminated-omitted': ('dialog->isDestroying() || session->isTerminated() ||', '',
                                'stale/terminated dialog used tolerant dispatch'),
    'invite-connected-omitted': ('if (method == INVITE && !session->isConnected()) return nullptr;', '',
                                're-INVITE before initial ACK used tolerant dispatch'),
    'accepted-omitted': ('if (method != PRACK && !session->isAccepted()) return nullptr;', '',
                        'early dialog request used tolerant dispatch'),
    'cancel-allowed': ('method != INFO && method != PRACK) return nullptr;',
                       'method != INFO && method != PRACK && method != CANCEL) return nullptr;',
                       'CANCEL exclusion bypassed tolerant dispatch'),
}
for case in ['production'] + list(mutations):
    with tempfile.TemporaryDirectory(prefix='ims-r11-') as directory:
        work = Path(directory)
        objects = []
        if case != 'production':
            dum = (ROOT / 'external/resiprocate/resip/dum/DialogUsageManager.cxx').read_text()
            before, after, expected = mutations[case]
            assert dum.count(before) == 1, case
            (work / 'mutant.cxx').write_text(dum.replace(before, after))
            options = []
            for line in (BUILD / 'resip/dum/CMakeFiles/dum.dir/flags.make').read_text().splitlines():
                if line.startswith(('CXX_DEFINES =', 'CXX_INCLUDES =', 'CXX_FLAGS =')):
                    options += shlex.split(line.split('=', 1)[1])
            compiled = subprocess.run(['g++'] + options + ['-std=c++17', '-c', str(work / 'mutant.cxx'),
                                      '-o', str(work / 'mutant.o')], capture_output=True, text=True)
            assert compiled.returncode == 0, compiled.stderr
            objects = [str(work / 'mutant.o')]
        (work / 'probe.cpp').write_text(fixture)
        (work / 'production_invite_handler.inc').write_text('\n'.join(fragment(source, marker) + ';' for marker in
            ('class OutgoingCallDialogSet', 'class CallControlCommand', 'class HamelinPortsInviteHandler')))
        loop = fragment(source, 'while (mDumRun.load())')
        (work / 'production_dum_loop.inc').write_text(loop[loop.index('{') + 1:-1])
        binary = work / 'probe'
        command = ['g++', '-std=c++17', '-DHAVE_CONFIG_H', '-I' + str(work), '-I' + str(BUILD),
                   '-I' + str(ROOT / 'external/resiprocate'), '-I' + str(APP / 'jni'), str(work / 'probe.cpp')] + objects + [
                   str(BUILD / 'resip/dum/libdum.a'), str(BUILD / 'resip/stack/libresip.a'),
                   str(BUILD / 'rutil/librutil.a'), str(BUILD / 'rutil/dns/ares/libresipares.a'),
                   '-lpthread', '-ldl', '-o', str(binary)]
        built = subprocess.run(command, capture_output=True, text=True)
        assert built.returncode == 0, built.stderr
        result = subprocess.run([str(binary), 'r11'], capture_output=True, text=True, timeout=30)
        if case == 'production':
            assert result.returncode == 0, result.stderr
            print(result.stdout.strip(), flush=True)
        else:
            assert result.returncode == 1 and expected in result.stderr, case + ': ' + result.stderr
            print('CAUGHT at runtime: ' + case, flush=True)
