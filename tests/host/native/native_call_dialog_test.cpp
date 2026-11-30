// Complete production invite handler with real DUM/SDP/UDP and explicit JNI spies.
#include "resip/dum/ClientInviteSession.hxx"
#include "resip/dum/ServerInviteSession.hxx"
#include "resip/dum/DialogUsageManager.hxx"
#include "resip/dum/MasterProfile.hxx"
#include "resip/dum/AppDialogSet.hxx"
#include "resip/dum/DumCommand.hxx"
#include "resip/dum/test/TestDumHandlers.hxx"
#include "resip/stack/SdpContents.hxx"
#include "resip/stack/SipStack.hxx"
#include "resip/stack/SipMessage.hxx"
#include "resip/stack/Transport.hxx"
#include "resip/stack/BranchParameter.hxx"
#include "rutil/Log.hxx"
#include "rutil/Timer.hxx"
#include "sip_log_redact.h"
#include <array>
#include <cstdarg>
#include <cstdint>
#include <cstring>
#include <functional>
#include <iostream>
#include <limits>
#include <memory>
#include <mutex>
#include <sstream>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include <chrono>

static int checks;
static void check(bool value, const char* label = nullptr) {
    ++checks;
    if (!value) throw std::runtime_error("native dialog assertion " + std::to_string(checks)
            + (label ? std::string(": ") + label : ""));
}

using jint = int;
using jlong = long long;
using jsize = int;
using jbyte = signed char;
using jchar = uint16_t;
using jmethodID = int;
struct Recorder;
struct JRef {
    enum Kind { Listener, String, Bytes } kind;
    Recorder* recorder = nullptr;
    std::string text;
    std::vector<jbyte> bytes;
};
using jobject = JRef*;
using jstring = JRef*;
using jbyteArray = JRef*;
struct Event {
    jlong operation;
    int status, direction;
};
struct Endpoint {
    int pt, rate;
    std::string fmtp;
};
struct Recorder {
    int connected = 0, terminal = 0, failed = 0;
    int terminalStatus = 0;
    std::vector<Endpoint> audio;
    std::vector<Event> results, recoveries, commits;
    std::vector<int> directions;
    std::vector<std::string> timeline;
    std::vector<std::pair<jlong, std::string>> offers;
    std::string incomingId, incomingBody;
    std::function<void()> onAudio;
};
struct Ids {
    int callProvisional = 1, callConnected = 2, callTerminated = 3, callFailure = 4;
    int callAnswer = 5, callAnswerVideo = 6, callRemoteReinvite = 7;
    int callModificationResult = 8, callRemoteOffer = 9, callRemoteCommitted = 10;
    int callNegotiatedDirection = 11, callNegotiatedVideoDirection = 12, callSessionFrozen = 13;
    int incomingInvite = 14, incomingInviteVideo = 15, incomingCancelled = 16;
    int callModificationRecovery = 17;
} gIds;
struct JNIEnv {
    bool failBytes = false, exception = false, failIncoming = false, failAttach = false;
    int live = 0;
    jstring NewStringUTF(const char* value) {
        bool ascii = true;
        for (const unsigned char* p = reinterpret_cast<const unsigned char*>(value); *p; ++p)
            ascii = ascii && *p < 0x80;
        check(ascii, "non-ASCII bytes reached NewStringUTF");
        auto* result = new JRef{JRef::String}; result->text = value; ++live; return result;
    }
    jstring NewString(const jchar* chars, jsize size) {
        auto* result = new JRef{JRef::String}; ++live;
        bool wellFormed = true;
        for (int i = 0; i < size; ++i) {
            uint32_t scalar = chars[i];
            if (scalar >= 0xd800 && scalar <= 0xdbff) {
                if (i + 1 >= size || chars[i + 1] < 0xdc00 || chars[i + 1] > 0xdfff) { wellFormed = false; break; }
                scalar = 0x10000 + ((scalar - 0xd800) << 10) + chars[++i] - 0xdc00;
            } else if (scalar >= 0xdc00 && scalar <= 0xdfff) { wellFormed = false; break; }
            if (scalar < 0x80) result->text += char(scalar);
            else if (scalar < 0x800) { result->text += char(0xc0 | (scalar >> 6)); result->text += char(0x80 | (scalar & 63)); }
            else if (scalar < 0x10000) { result->text += char(0xe0 | (scalar >> 12)); result->text += char(0x80 | ((scalar >> 6) & 63)); result->text += char(0x80 | (scalar & 63)); }
            else { result->text += char(0xf0 | (scalar >> 18)); result->text += char(0x80 | ((scalar >> 12) & 63)); result->text += char(0x80 | ((scalar >> 6) & 63)); result->text += char(0x80 | (scalar & 63)); }
        }
        check(wellFormed, "invalid UTF-16 output");
        return result;
    }
    jbyteArray NewByteArray(jsize size) {
        if (failBytes) { failBytes = false; return nullptr; }
        auto* result = new JRef{JRef::Bytes}; result->bytes.resize(size); ++live; return result;
    }
    void SetByteArrayRegion(jbyteArray array, jsize offset, jsize size, const jbyte* bytes) {
        check(array && array->kind == JRef::Bytes && offset == 0 && size == static_cast<int>(array->bytes.size()));
        std::copy(bytes, bytes + size, array->bytes.begin());
    }
    void DeleteLocalRef(JRef* value) { if (value) { --live; delete value; } }
    bool ExceptionCheck() const { return exception; }
    void ExceptionClear() { exception = false; }
    void ExceptionDescribe() {}
    void CallVoidMethod(jobject object, jmethodID id, ...) {
        check(object && object->kind == JRef::Listener && object->recorder);
        Recorder& out = *object->recorder;
        va_list args; va_start(args, id);
        if (id == gIds.callConnected || id == gIds.callTerminated || id == gIds.callFailure || id == gIds.callProvisional) {
            int status = va_arg(args, jint); (void)va_arg(args, jstring);
            if (id == gIds.callConnected) ++out.connected;
            if (id == gIds.callTerminated) { ++out.terminal; out.terminalStatus = status; }
            if (id == gIds.callFailure) ++out.failed;
        } else if (id == gIds.callAnswer || id == gIds.callAnswerVideo) {
            (void)va_arg(args, jstring); (void)va_arg(args, jint); (void)va_arg(args, jint);
            int pt = va_arg(args, jint), rate = va_arg(args, jint);
            (void)va_arg(args, jstring); auto fmtp = va_arg(args, jstring);
            if (id == gIds.callAnswer) {
                out.audio.push_back({pt, rate, fmtp->text});
                if (out.onAudio) { auto action = std::move(out.onAudio); out.onAudio = {}; action(); }
            }
        } else if (id == gIds.callModificationResult) {
            jlong op = va_arg(args, jlong); int status = va_arg(args, jint), direction = va_arg(args, jint);
            out.results.push_back({op, status, direction});
        } else if (id == gIds.callModificationRecovery) {
            jlong op = va_arg(args, jlong); int status = va_arg(args, jint);
            out.recoveries.push_back({op, status, 0});
            out.timeline.push_back("recovery");
        } else if (id == gIds.callRemoteOffer) {
            jlong op = va_arg(args, jlong); auto bytes = va_arg(args, jbyteArray);
            check(bytes && bytes->kind == JRef::Bytes, "remote SDP was not a byte array");
            out.offers.emplace_back(op, std::string(bytes->bytes.begin(), bytes->bytes.end()));
        } else if (id == gIds.callRemoteCommitted) {
            jlong op = va_arg(args, jlong); int direction = va_arg(args, jint);
            out.commits.push_back({op, 200, direction});
        } else if (id == gIds.callNegotiatedDirection || id == gIds.callNegotiatedVideoDirection) {
            int direction = va_arg(args, jint);
            if (id == gIds.callNegotiatedDirection) { out.directions.push_back(direction); out.timeline.push_back("direction:" + std::to_string(direction)); }
        } else if (id == gIds.callSessionFrozen) (void)va_arg(args, jlong);
        else if (id == gIds.incomingInvite) {
            if (failIncoming) { exception = true; va_end(args); return; }
            auto call = va_arg(args, jstring); (void)va_arg(args, jstring); (void)va_arg(args, jstring);
            for (int i = 0; i < 4; ++i) (void)va_arg(args, jint);
            (void)va_arg(args, jstring); (void)va_arg(args, jstring);
            auto bytes = va_arg(args, jbyteArray);
            check(bytes && bytes->kind == JRef::Bytes);
            out.incomingId = call->text;
            out.incomingBody.assign(bytes->bytes.begin(), bytes->bytes.end());
        } else if (id == gIds.incomingCancelled) { (void)va_arg(args, jstring); (void)va_arg(args, jint); }
        else check(false);
        va_end(args);
    }
} env;
struct FakeVm { void DetachCurrentThread() {} } vm;
FakeVm* gJvm = &vm;
JNIEnv* attachJni(bool* attached) { *attached = false; return env.failAttach ? nullptr : &env; }
struct ListenerSlot {
    jobject object = nullptr;
    bool isSet() const { return object; }
};
struct ScopedListener {
    jobject object;
    ScopedListener(JNIEnv*, const ListenerSlot& slot) : object(slot.object) {}
    operator bool() const { return object; }
    jobject get() const { return object; }
};
struct Bridge { ListenerSlot call, incoming; };
ListenerSlot& bridgeCallListener(Bridge* bridge) { return bridge->call; }
ListenerSlot& bridgeIncomingCallListener(Bridge* bridge) { return bridge->incoming; }
static std::vector<int> terminalLogReasons;
static void recordInfo(const char* format, ...) {
    if (std::strcmp(format, "INVITE onTerminated reason=%d") != 0) return;
    va_list args;
    va_start(args, format);
    terminalLogReasons.push_back(va_arg(args, int));
    va_end(args);
}
#define LOGI(...) recordInfo(__VA_ARGS__)
#define LOGW(...) do {} while (0)
#define LOGE(...) do {} while (0)
#include "production_invite_handler.inc"

using namespace resip;
static SdpContents makeSdp(const char* direction, int pt = 96, bool dual = false, bool badUtf = false) {
    std::string body = "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=host\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n";
    body += "m=audio 19000 RTP/AVP ";
    if (dual) body += "104 ";
    body += std::to_string(pt) + " 105\r\na=rtpmap:105 telephone-event/16000\r\na=fmtp:105 0-15\r\n";
    if (dual) body += "a=rtpmap:104 AMR-WB/16000\r\na=fmtp:104 octet-align=0; mode-set=0,1,2,8\r\n";
    body += "a=rtpmap:" + std::to_string(pt) + " AMR-WB/16000\r\na=fmtp:" + std::to_string(pt)
            + (dual ? " octet-align=1; mode-set=0,1,2,8\r\na=" : " octet-align=1; mode-set=1,2\r\na=") + direction + "\r\n";
    if (badUtf) body += std::string("a=x-host:") + char(0xff) + "\r\n";
    HeaderFieldValue raw(body.data(), body.size());
    SdpContents parsed(raw, Mime("application", "sdp")); parsed.session();
    return SdpContents(parsed);
}
static std::string encoded(const SdpContents& sdp) { std::ostringstream out; sdp.encode(out); return out.str(); }

struct Peer : TestInviteSessionHandler {
    InviteSessionHandle session;
    ServerInviteSessionHandle incoming;
    bool initial = false, established = false, defer = false;
    bool badFmtp = false;
    bool tabFmtp = false, unicodeFmtp = false;
    int offers = 0, answers = 0, rejected = 0, ended = 0, rejectCode = 0, failureCode = 0;
    unsigned discardAckPort = 0;
    int discardedAcks = 0, byeCause = 0;
    std::string forcedDirection;
    std::unique_ptr<SipMessage> lastInvite;
    std::unique_ptr<SdpContents> offered;
    void onNewSession(ClientInviteSessionHandle h, InviteSession::OfferAnswerType, const SipMessage&) override { session = h->getSessionHandle(); }
    void onNewSession(ServerInviteSessionHandle h, InviteSession::OfferAnswerType, const SipMessage&) override { session = h->getSessionHandle(); incoming = h; initial = true; }
    void onConnected(ClientInviteSessionHandle h, const SipMessage&) override { session = h->getSessionHandle(); established = true; }
    void onConnected(InviteSessionHandle h, const SipMessage&) override { session = h; established = true; }
    void onReadyToSend(InviteSessionHandle, SipMessage& msg) override {
        if (msg.isRequest() && msg.method() == ACK && discardAckPort) {
            msg.header(h_RequestLine).uri().port() = discardAckPort;
            msg.header(h_Routes).clear();
            Tuple destination(msg.header(h_RequestLine).uri().host(), discardAckPort, UDP);
            destination.mFlowKey = 1; // Preserve the test's explicit destination through Dialog::send.
            msg.setDestination(destination);
            ++discardedAcks;
        }
        if (msg.isRequest() && msg.method() == INVITE) lastInvite.reset(new SipMessage(msg));
    }
    void onOffer(InviteSessionHandle h, const SipMessage&, const SdpContents& sdp) override {
        session = h; ++offers; offered.reset(new SdpContents(sdp));
        if (rejectCode) { h->reject(rejectCode); return; }
        if (!defer) answer();
    }
    void answer() {
        const int remote = HamelinPortsInviteHandler::audioDirection(*offered);
        const char* direction = forcedDirection.empty() ? (remote == 0 ? "inactive" : remote == 1 ? "recvonly" : remote == 2 ? "sendonly" : "sendrecv") : forcedDirection.c_str();
        auto response = makeSdp(direction);
        if (badFmtp) response.session().media().front().codecs().front().parameters() += Data(std::string(1, char(0xff)));
        if (unicodeFmtp) response.session().media().front().codecs().front().parameters() += Data("; x-note=" "\xf0\x9f\x98\x80");
        if (tabFmtp) response.session().media().front().codecs().front().parameters() = "octet-align=1;\tmode-set=1,2";
        session->provideAnswer(response);
        if (initial) { initial = false; incoming->accept(); }
    }
    void onAnswer(InviteSessionHandle h, const SipMessage&, const SdpContents&) override { session = h; ++answers; }
    void onOfferRejected(InviteSessionHandle, const SipMessage*) override { ++rejected; }
    void onFailure(ClientInviteSessionHandle, const SipMessage& msg) override { failureCode = msg.header(h_StatusLine).statusCode(); }
    void onTerminated(InviteSessionHandle, InviteSessionHandler::TerminatedReason, const SipMessage* msg) override {
        established = false; ++ended;
        if (msg && msg->isRequest() && msg->method() == BYE && msg->exists(h_Reasons)) {
            for (const auto& reason : msg->header(h_Reasons))
                if (reason.exists(p_cause)) byeCause = reason.param(p_cause);
        }
    }
    void onOfferRequired(InviteSessionHandle h, const SipMessage&) override { h->reject(488); }
    void onReferNoSub(InviteSessionHandle, const SipMessage&) override {}
};

struct Pair {
    struct Sink : TransactionUser {
        Data label{"host"}; int successes = 0;
        const Data& name() const override { return label; }
        bool isForMe(const SipMessage&) const override { return false; }
        void drain() {
            while (mFifo.messageAvailable()) {
                std::unique_ptr<Message> value(mFifo.getNext());
                auto* sip = dynamic_cast<SipMessage*>(value.get());
                if (sip && sip->isResponse() && sip->header(h_StatusLine).statusCode() == 200) ++successes;
            }
        }
    } sink;
    Recorder record;
    JRef receiver{JRef::Listener, &record};
    Bridge bridge;
    HamelinPortsInviteHandler native;
    Peer peer;
    SipStack localStack, peerStack, discardStack;
    bool threaded = false;
    DialogUsageManager local{localStack}, remote{peerStack};
    std::shared_ptr<ListenerSlot> listener = std::make_shared<ListenerSlot>();
    unsigned peerPort, localPort;
    int64_t token = 1;
    NameAddr address(unsigned port) {
        NameAddr value; value.uri().scheme() = "sip"; value.uri().host() = "127.0.0.1"; value.uri().port() = port; return value;
    }
    explicit Pair(bool incoming = false, bool freezeInitial = false, int notifyFailure = 0,
                  bool internalThreads = false) {
        threaded = internalThreads;
        env.failBytes = env.exception = env.failIncoming = env.failAttach = false;
        listener->object = &receiver; bridge.call = bridge.incoming = *listener; native.mBridge = &bridge;
        localPort = localStack.addTransport(UDP, 0, V4, StunDisabled, "127.0.0.1")->port();
        peerPort = peerStack.addTransport(UDP, 0, V4, StunDisabled, "127.0.0.1")->port();
        peerStack.registerTransactionUser(sink);
        local.setMasterProfile(std::make_shared<MasterProfile>()); remote.setMasterProfile(std::make_shared<MasterProfile>());
        local.getMasterProfile()->addSupportedMethod(UPDATE); remote.getMasterProfile()->addSupportedMethod(UPDATE);
        local.getMasterProfile()->setDefaultFrom(address(localPort)); remote.getMasterProfile()->setDefaultFrom(address(peerPort));
        local.setInviteSessionHandler(&native); remote.setInviteSessionHandler(&peer);
        if (threaded) localStack.run();
        auto offer = makeSdp("sendrecv", incoming ? 97 : 96);
        if (!incoming) {
            peer.defer = freezeInitial;
            auto* set = new OutgoingCallDialogSet(local, listener, token);
            auto invite = local.makeInviteSession(address(peerPort), &offer, set);
            native.beginOutgoing(*set); local.send(invite);
            if (freezeInitial) {
                until([&] { return peer.offers == 1; });
                command([&] { native.freezeSession(token, 1, true); });
                peer.answer();
            }
        } else {
            if (notifyFailure == 1) bridge.incoming.object = nullptr;
            if (notifyFailure == 2) gIds.incomingInvite = 0;
            if (notifyFailure == 3) env.failAttach = true;
            if (notifyFailure == 4) env.failBytes = true;
            if (notifyFailure == 5) env.failIncoming = true;
            remote.send(remote.makeInviteSession(address(localPort), &offer));
            if (notifyFailure) {
                until([&] { return peer.failureCode != 0; }, 600, "unavailable incoming listener left INVITE unanswered");
                check(peer.failureCode == 500, "local notification failure used wrong SIP response");
                check(record.incomingId.empty() && record.connected == 0 && record.audio.empty());
                gIds.incomingInvite = 14;
                env.failBytes = env.exception = env.failIncoming = env.failAttach = false;
                return;
            }
            until([&] { return !record.incomingId.empty(); });
            check(record.incomingBody.find("m=audio 19000 RTP/AVP 97 105") != std::string::npos);
            check(native.bindIncoming(token, record.incomingId, listener));
            if (freezeInitial) command([&] { native.freezeSession(token, 1, true); });
            auto h = native.takeServer(record.incomingId);
            check(h.isValid()); h->provideAnswer(offer); h->accept();
        }
        if (freezeInitial) {
            duration(50);
            check(record.connected == 0 && record.audio.empty(), "initial dialog connected before thaw");
        } else {
            until([&] { return record.connected == 1 && peer.established; });
            check(!record.audio.empty());
        }
    }
    // This call-only fixture owns no registration/subscription. The production
    // recovery implementation is exercised by subscription-race-host-test.py.
    void maintainRegSubscriptionOnDum() {}
    void localOnly() {
        if (threaded) {
            auto* mStack = &localStack;
            auto* mDum = &local;
            (void)mStack;
            #include "production_dum_loop.inc"
        } else { localStack.process(1); while (local.process()) {} }
    }
    void peerOnly() { peerStack.process(1); while (remote.process()) {} sink.drain(); }
    void pump() { localOnly(); peerOnly(); }
    void duration(int milliseconds) {
        auto end = std::chrono::steady_clock::now() + std::chrono::milliseconds(milliseconds);
        while (std::chrono::steady_clock::now() < end) pump();
    }
    void until(std::function<bool()> ready, int milliseconds = 1200, const char* label = nullptr) {
        auto end = std::chrono::steady_clock::now() + std::chrono::milliseconds(milliseconds);
        while (!ready() && std::chrono::steady_clock::now() < end) pump();
        check(ready(), label);
    }
    void command(std::function<void()> action) { local.post(new CallControlCommand(std::move(action))); localOnly(); }
    HamelinPortsInviteHandler::CallState& state() { auto* value = native.callForToken(token); check(value); return *value; }
    jlong offer(int pt = 111, bool badUtf = false) {
        auto before = record.offers.size(); peer.session->provideOffer(makeSdp("sendonly", pt, true, badUtf));
        until([&] { return record.offers.size() == before + 1; });
        return record.offers.back().first;
    }
    void answer(jlong operation, const char* direction = "recvonly", int pt = 111) {
        auto body = encoded(makeSdp(direction, pt));
        command([&, body, operation] { check(native.answerSession(token, operation, body)); });
    }
    void late(bool rejectedRecovery) {
        peer.defer = true;
        int before = peer.offers;
        auto hold = encoded(makeSdp("inactive"));
        command([&, hold] { check(native.modifySession(token, 50, hold)); });
        until([&] { return peer.offers == before + 1; });
        command([&] { native.cancelModification(token, 50); });
        check(state().cancelled);
        peer.answer();
        if (rejectedRecovery) { peer.rejectCode = 488; peer.defer = false; }
        until([&] { return peer.offers == before + 2; }, 600, "late accepted transaction was not compensated");
        if (rejectedRecovery) until([&] { return peer.ended == 1; }, 600, "rejected compensation did not end dialog");
        else {
            check(state().recovering);
            check(!record.directions.empty() && record.directions.back() == 0);
            peer.answer();
            until([&] { return !record.results.empty() && record.results.back().status == 408; });
            check(peer.established && record.terminal == 0 && state().operation == 0);
            check(record.results.back().operation == 50 && record.directions.back() == 3);
        }
    }
    ~Pair() {
        try { native.endSession(token); duration(20); } catch (...) {}
        // Transaction threads must stop posting before the DUM members die.
        localStack.shutdownAndJoinThreads();
        peerStack.shutdownAndJoinThreads();
        discardStack.shutdownAndJoinThreads();
    }
};

int main(int argc, char** argv) {
    Log::initialize(Log::Cout, Log::None, "native-dialog-host");
    try {
        if (argc == 2 && std::string(argv[1]).find("ack-timeout") == 0) {
            const std::string mode = argv[1];
            bool fast = mode != "ack-timeout";
            if (fast) Timer::resetT1(20);
            bool frozen = mode == "ack-timeout-frozen" || mode == "ack-timeout-detached";
            Pair p(mode == "ack-timeout-mt-fast", false, 0, true);
            p.peer.discardAckPort = p.discardStack.addTransport(UDP, 0, V4)->port();
            auto operation = p.offer();
            auto start = std::chrono::steady_clock::now();
            p.answer(operation);
            if (frozen) {
                p.command([&] { p.native.freezeSession(p.token, 1, true); });
                p.duration(Timer::TH + 400);
                check(p.record.terminal == 0 && p.peer.ended == 0 && p.record.commits.empty(),
                        "frozen ACK timeout sent BYE or committed media");
                check(p.state().ackTimedOut && p.state().remoteOperation == 0,
                        "frozen ACK timeout did not fence negotiation");
                if (mode == "ack-timeout-detached") {
                    p.command([&] { p.native.detachSession(p.token); });p.duration(400);
                    check(p.record.terminal == 0 && p.peer.ended == 0,
                            "takeover replayed ACK timeout");
                    std::cout << "Native frozen ACK timeout discard: " << checks << " checks PASS\n";
                    return 0;
                }
                p.command([&] { p.native.freezeSession(p.token, 2, false); });
            }
            try {
                p.until([&] { return p.record.terminal == 1 && p.peer.ended == 1; }, Timer::TH + 2000,
                        "missing ACK did not produce bounded BYE");
            } catch (...) {
                std::cout << "ACK wait diagnostic terminal=" << p.record.terminal
                          << " peerEnded=" << p.peer.ended << " discardedAcks=" << p.peer.discardedAcks
                          << " commits=" << p.record.commits.size() << '\n';
                throw;
            }
            auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - start).count();
            check(frozen || (elapsed >= Timer::TH - (fast ? 100 : 500)
                    && elapsed <= Timer::TH + 1500), "ACK timeout not at production 64*T1");
            check(p.peer.discardedAcks >= 3, "2xx retransmissions did not reach peer");
            check(p.peer.byeCause == 408, "ACK timeout BYE lost SIP cause");
            check(p.record.terminalStatus == 408, "ACK timeout callback lost SIP cause");
            check(p.record.commits.empty(), "unacknowledged hold committed media");
            p.duration(200);check(p.record.terminal == 1, "ACK timeout reported twice");
            std::cout << "Native ACK timeout: " << checks << " checks PASS elapsed_ms="
                      << elapsed << " retransmitted_answers=" << p.peer.discardedAcks - 1 << '\n';
            return 0;
        }
        for (bool incoming : {false, true}) {
            for (bool remoteEnd : {false, true}) {
                std::cout << "Termination case incoming=" << incoming << " remote=" << remoteEnd << '\n' << std::flush;
                Pair p(incoming);
                terminalLogReasons.clear();
                if (remoteEnd) p.peer.session->end();
                else p.command([&] { p.native.endSession(p.token); });
                const int reports = incoming || remoteEnd ? 1 : 0; // local MO is reported synchronously by Java
                p.until([&] { return p.record.terminal == reports && p.peer.ended == 1; }, 1200, "termination did not finish");
                const int expected = remoteEnd ? InviteSessionHandler::RemoteBye : InviteSessionHandler::LocalBye;
                if (reports) check(p.record.terminalStatus == expected, "MO/MT local/remote native reason changed");
                check(terminalLogReasons == std::vector<int>{expected}, "MO/MT terminal enum log missing or duplicated");
            }
        }
        for (int failure = 1; failure <= 5; ++failure) { Pair p(true, false, failure); }
        for (bool incoming : {false, true}) {
            Pair p(incoming, true);
            check(p.state().connectedDeferred && p.state().answerDeferred);
            p.command([&] { p.native.freezeSession(p.token, 2, false); });
            p.until([&] { return p.record.connected == 1; }, 600, "initial dialog did not connect after thaw");
            check(!p.record.audio.empty() && p.record.audio.back().pt == (incoming ? 97 : 96));
            p.command([&] { p.native.freezeSession(p.token, 3, false); });
            check(p.record.connected == 1);
        }
        for (bool incoming : {false, true}) {
            Pair p(incoming, true);
            p.command([&] { p.native.detachSession(p.token); }); p.duration(30);
            check(p.record.connected == 0 && p.record.audio.empty() && p.peer.ended == 0,
                  "takeover replayed deferred initial media");
            check(p.native.callForToken(p.token) == nullptr);
        }
        { Pair p(false, true); p.command([&] { p.native.endSession(p.token); });
          p.duration(30); check(p.record.connected == 0 && p.record.audio.empty(), "ended dialog replayed deferred initial media"); }
        { Pair p; auto op = p.offer(); auto initial = p.record.audio.size();
          p.answer(op); check(p.record.commits.empty() && p.record.audio.size() == initial, "remote INVITE committed before ACK");
          p.until([&] { return p.record.commits.size() == 1; });
          check(p.record.audio.back().pt == 111 && p.record.audio.back().fmtp == "octet-align=1; mode-set=1,2", "remote commit lost answered codec");
          check(p.record.commits.back().direction == 2); p.duration(30); check(p.record.commits.size() == 1); }
        { Pair p(true); auto op = p.offer(112); p.answer(op, "recvonly", 112);
          p.until([&] { return p.record.commits.size() == 1; }); check(p.record.audio.back().pt == 112); }
        { Pair p; p.command([&] { p.native.freezeSession(p.token, 1, true); });
          int rejected = p.peer.rejected; p.peer.session->provideOffer(makeSdp("sendonly", 111, true));
          p.duration(50); check(p.record.offers.empty(), "frozen offer reached listener"); check(p.peer.rejected == rejected + 1); }
        { Pair p; auto op = p.offer(); p.state().frozen = true;
          auto before = p.record.audio.size(); p.answer(op); p.duration(30);
          check(p.peer.rejected == 1 && p.record.commits.empty() && p.record.audio.size() == before, "frozen answer reached wire"); }
        { Pair p; auto op = p.offer(); p.answer(op); p.command([&] { p.native.freezeSession(p.token, 1, true); });
          p.duration(40); check(p.record.commits.empty() && p.state().remoteCommitDeferred, "frozen commit reached listener");
          p.command([&] { p.native.freezeSession(p.token, 2, false); });
          p.until([&] { return p.record.commits.size() == 1; }, 600, "thawed remote commit was not drained"); check(p.record.audio.back().pt == 111);
          p.duration(30); check(p.record.commits.size() == 1); }
        { Pair p; auto op = p.offer(); (void)op; p.command([&] { p.native.freezeSession(p.token, 1, true); });
          p.duration(50); check(p.peer.rejected == 1 && p.state().remoteOperation == 0, "freeze left remote offer unanswered"); }
        { Pair p; p.late(false); }
        { Pair p; p.late(true); check(p.record.terminal == 1); }
        { Pair p; p.peer.defer = true;
          auto hold = encoded(makeSdp("inactive")); auto before = p.record.audio.size(); int offered = p.peer.offers;
          p.command([&, hold] { check(p.native.modifySession(p.token, 40, hold)); });
          p.until([&] { return p.peer.offers == offered + 1; });
          p.command([&] { p.native.freezeSession(p.token, 1, true); });
          p.peer.answer(); p.duration(40);
          check(p.state().answerDeferred && p.record.audio.size() == before && p.record.results.empty(), "frozen accepted answer reached media");
          p.command([&] { p.native.cancelModification(p.token, 40); });
          check(p.state().operation == 40, "frozen accepted transaction was forgotten");
          p.command([&] { p.native.freezeSession(p.token, 2, false); });
          p.until([&] { return p.peer.offers == offered + 2; }, 600, "thawed accepted answer was not compensated"); p.peer.answer();
          p.until([&] { return !p.record.results.empty() && p.record.results.back().status == 408; });
          check(p.state().operation == 0 && p.record.terminal == 0); }
        { Pair p; p.peer.forcedDirection = "sendrecv";
          auto hold = encoded(makeSdp("inactive")); int before = p.peer.offers;
          p.command([&, hold] { check(p.native.modifySession(p.token, 60, hold)); });
          p.until([&] { return p.peer.offers == before + 2 && !p.record.results.empty(); });
          check(p.record.recoveries.size() == 1 && p.record.recoveries.front().status == 488);
          auto notice = std::find(p.record.timeline.begin(), p.record.timeline.end(), "recovery");
          check(notice != p.record.timeline.end() && ++notice != p.record.timeline.end() && *notice == "direction:0", "recovery media fence was notified too late");
          check(p.record.results.back().status == 408 && p.record.terminal == 0 && p.peer.established); }
        { Pair p; p.peer.rejectCode = 488; auto hold = encoded(makeSdp("inactive"));
          p.command([&, hold] { check(p.native.modifySession(p.token, 61, hold)); });
          p.until([&] { return !p.record.results.empty(); });
          check(p.record.results.back().status == 488 && p.record.recoveries.empty()
                  && p.record.terminal == 0 && p.peer.established && p.state().operation == 0); }
        { Pair p; auto op = p.offer(111, true);
          check(p.record.offers.back().second.find(char(0xff)) != std::string::npos);
          p.command([&] { check(p.native.rejectSessionOffer(p.token, op, 488)); });
          p.until([&] { return p.peer.rejected == 1; }); check(p.peer.established); }
        { Pair p; env.failBytes = true; p.peer.session->provideOffer(makeSdp("sendonly", 111, true));
          p.until([&] { return p.peer.rejected == 1; }); check(p.record.offers.empty() && p.state().remoteOperation == 0); }
        { Pair p; p.peer.badFmtp = true; auto before = p.record.audio.size(); auto hold = encoded(makeSdp("inactive"));
          p.command([&, hold] { check(p.native.modifySession(p.token, 70, hold)); });
          p.until([&] { return !p.record.results.empty(); });
          check(p.record.audio.size() == before + 1 && p.record.audio.back().fmtp.find("\xef\xbf\xbd") != std::string::npos
                  && p.record.terminal == 0, "malformed fmtp was not converted safely"); }
        { Pair p; p.peer.unicodeFmtp = true; auto hold = encoded(makeSdp("inactive"));
          p.command([&, hold] { check(p.native.modifySession(p.token, 72, hold)); });
          p.until([&] { return !p.record.results.empty(); });
          check(p.record.audio.back().fmtp.find("\xf0\x9f\x98\x80") != std::string::npos
                  && p.record.results.back().status == 200 && p.record.terminal == 0, "valid Unicode fmtp was not preserved"); }
        { Pair p; p.peer.tabFmtp = true; auto hold = encoded(makeSdp("inactive"));
          p.command([&, hold] { check(p.native.modifySession(p.token, 71, hold)); });
          p.until([&] { return !p.record.results.empty(); });
          check(p.record.results.back().status == 200 && p.record.terminal == 0, "valid fmtp whitespace was rejected"); }
        { Pair p; auto op = p.offer(); p.answer(op); p.until([&] { return p.record.commits.size() == 1; });
          check(p.peer.lastInvite != nullptr);
          auto update = std::make_unique<SipMessage>(*p.peer.lastInvite);
          update->header(h_RequestLine).method() = UPDATE; update->header(h_CSeq).method() = UPDATE;
          update->header(h_CSeq).sequence() += 100; update->header(h_Vias).front().param(p_branch).reset();
          auto updateSdp = makeSdp("sendrecv", 112, true); update->setContents(&updateSdp);
          auto offers = p.record.offers.size(); p.peerStack.send(std::move(update), &p.sink);
          p.until([&] { return p.record.offers.size() == offers + 1; });
          p.answer(p.record.offers.back().first, "sendrecv", 112);
          check(p.record.commits.size() == 2 && p.record.audio.back().pt == 112);
          p.until([&] { return p.sink.successes == 1; }); }
        for (bool applicationEnd : {false, true}) {
            Pair p; auto op = p.offer();
            p.record.onAudio = [&] {
                if (applicationEnd) p.native.endSession(p.token);
                else p.state().session->end();
            };
            p.answer(op); p.until([&] { return p.peer.ended == 1; });
            check(p.record.commits.empty(), "terminal endpoint delivery emitted remote commit");
        }
        check(env.live == 0);
        std::cout << "Native complete dialogs: " << checks << " checks PASS\n";
    } catch (const std::exception& error) {
        const std::string message = error.what();
        if (message.rfind("native dialog assertion ", 0) == 0) { std::cerr << message << '\n'; return 1; }
        std::cerr << "native dialog unexpected failure\n"; return 2;
    }
}
