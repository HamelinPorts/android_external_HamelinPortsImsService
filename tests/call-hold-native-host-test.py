#!/usr/bin/env python3
"""Compile production JNI ownership decisions with handle spies; not a SIP integration test.

The loopback DUM suite separately exercises the real transport and dialog engine.
Mutations run the same assertions against changed production fragments.
"""
import argparse
from pathlib import Path
import subprocess
import tempfile
import resource

resource.setrlimit(resource.RLIMIT_CORE, (0, 0))

p = argparse.ArgumentParser()
p.add_argument('--root', type=Path, default=Path(__file__).resolve().parents[4])
a = p.parse_args()
source = (a.root / 'packages/apps/HamelinPortsImsService/jni/hamelinports_ims_jni.cpp').read_text()

def fragment(text, marker):
    start = text.index(marker)
    opening = text.index('{', start)
    end, depth = opening + 1, 1
    while depth:
        depth += (text[end] == '{') - (text[end] == '}')
        end += 1
    return text[start:end]

prefix = r'''
#include <cassert>
#include <cstdint>
#include <limits>
#include <deque>
#include <functional>
#include <cctype>
#include <unordered_set>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <unordered_map>
#include <vector>
#define LOGI(...) do {} while(0)
#define LOGE(...) do {} while(0)
#define InfoLog(...) do {} while(0)
using EncodeStream = std::ostream;
struct ListenerSlot { int identity = 0; bool isSet() const { return identity; } };
using jint = int;
using jchar = uint16_t;
using jsize = int;
struct SpyEnv {
    int count = 0, direction = -1;
    int remotePort = 0, appliedPort = 0;
    std::vector<std::string> events;
    void CallVoidMethod(int, int, int value) { ++count; direction = value; appliedPort = remotePort; events.push_back("direction"); }
    void CallVoidMethod(int, int method, const char*, int port, int, int, int, const char*, const char*, int = 0, int = 0, int = 0) {
        events.push_back(method == 3 ? "audio" : "video");
        if (method == 3) remotePort = port;
    }
    std::deque<std::string> strings;
    const char* NewString(const jchar* text, jsize count) {
        strings.emplace_back(); for (int i = 0; i < count; ++i) strings.back() += char(text[i]);
        return strings.back().c_str();
    }
    const char* NewStringUTF(const char* text) { return text; }
    void DeleteLocalRef(const char*) {}
    bool ExceptionCheck() { return false; }
    void ExceptionDescribe() {}
    void ExceptionClear() {}
};
using JNIEnv = SpyEnv;
using jstring = const char*;
struct ScopedListener {
    ScopedListener(SpyEnv*, const ListenerSlot&) {}
    operator bool() const { return true; }
    int get() const { return 1; }
};
struct ProbeListener { operator bool() const { return true; } int get() const { return 1; } };
namespace resip {
struct DialogUsageManager { enum { None }; };
using Data = std::string;
bool isEqualNoCase(const std::string& left, const std::string& right) {
    if (left.size() != right.size()) return false;
    for (size_t i = 0; i < left.size(); ++i)
        if (std::tolower(static_cast<unsigned char>(left[i])) != std::tolower(static_cast<unsigned char>(right[i]))) return false;
    return true;
}
template<class T> struct Handle {
    T* p = nullptr;
    bool isValid() const { return p != nullptr; }
    T* get() const { assert(p); return p; }
    T* operator->() const { assert(p); return p; }
    unsigned long getId() const { return reinterpret_cast<unsigned long>(p); }
    bool operator==(Handle h) const { return p == h.p; }
    bool operator!=(Handle h) const { return p != h.p; }
    static Handle NotValid() { return {}; }
};
struct AppDialogSet {
    explicit AppDialogSet(DialogUsageManager&) {}
    virtual ~AppDialogSet() = default;
    int ends = 0;
    void end() { ++ends; }
    Handle<AppDialogSet> getHandle() { return {this}; }
};
using AppDialogSetHandle = Handle<AppDialogSet>;
struct Contents { virtual ~Contents() = default; };
struct SdpContents : Contents {
    struct Origin {
        uint64_t identity = 1, version = 0;
        uint64_t& getVersion() { return version; }
        const uint64_t& getVersion() const { return version; }
    };
    struct Description {
        Origin value;
        Origin& origin() { return value; }
        const Origin& origin() const { return value; }
    } value;
    Description& session() { return value; }
    const Description& session() const { return value; }
};
struct Session {
    AppDialogSet* set;
    explicit Session(AppDialogSet* value) : set(value) {}
    virtual ~Session() = default;
    int ends = 0, cancellations = 0, abandons = 0;
    SdpContents local, remote;
    bool connected = false, terminated = false;
    int rejects = 0, rejectCode = 0;
    AppDialogSetHandle getAppDialogSet() { return {set}; }
    Handle<Session> getSessionHandle() { return {this}; }
    void end() { ++ends; terminated = true; }
    bool isTerminated() const { return terminated; }
    bool cancelOfferRetry() { ++cancellations; return true; }
    void abandon() { ++abandons; }
    void reject(int code) { ++rejects; rejectCode = code; }
    bool isConnected() const { return connected; }
    const Contents& getLocalOfferAnswer() const { return local; }
    const Contents& getRemoteOfferAnswer() const { return remote; }
};
struct ServerInviteSession : Session { using Session::Session; };
using ClientInviteSessionHandle = Handle<Session>;
using InviteSessionHandle = Handle<Session>;
using ServerInviteSessionHandle = Handle<Session>;
struct InviteSessionHandler { enum TerminatedReason { LocalBye }; };
struct SipMessage {
    std::string id;
    bool response = true;
    int code = 200;
    struct Header {
        std::string id;
        int code;
        int statusCode() const { return code; }
        const std::string& value() const { return id; }
    };
    Header header(int) const { return {id, code}; }
    bool exists(int) const { return !id.empty(); }
    bool isResponse() const { return response; }
};
constexpr int h_StatusLine = 1, h_CallId = 2;
struct DumCommandAdapter {
    virtual ~DumCommandAdapter() = default;
    virtual void executeCommand() = 0;
    virtual EncodeStream& encodeBrief(EncodeStream&) const = 0;
};
}
struct TestCodec {
    std::string name;
    int rate, payload;
    const std::string& getName() const { return name; }
    int getRate() const { return rate; }
    int payloadType() const { return payload; }
    std::string parameters() const { return ""; }
};
using resip::DialogUsageManager;
enum class SdpEvent { RemoteAnswer };
'''

suffix = r'''
int checks = 0;
#define CHECK(x) do { ++checks; assert(x); } while(0)
int main() {
    resip::DialogUsageManager dum;
    auto first = std::make_shared<ListenerSlot>(); first->identity = 1;
    auto second = std::make_shared<ListenerSlot>(); second->identity = 2;
    resip::SipMessage ok;
    resip::SdpContents sdp;
    { // Winner remains usable after a rejected waiting MT ends.
        Handler h;
        OutgoingCallDialogSet mo(dum, first, 1);
        resip::Session winner{&mo}, waiting{nullptr}, another{nullptr};
        h.beginOutgoing(mo); h.onConnected({&winner}, ok);
        h.mServerByCallId["waiting"] = {&waiting};
        h.mServerByCallId["another"] = {&another};
        Handler::CallState mt;
        mt.session = {&waiting}; mt.listener = second;
        h.mCalls.emplace(2, mt);
        auto* routed = h.callForSession({&waiting});
        CHECK(routed && routed->listener == second);
        h.onTerminated({&waiting}, resip::InviteSessionHandler::LocalBye, nullptr);
        CHECK(h.mServerByCallId.size() == 1 && h.takeServer("another").isValid());
        CHECK(h.mActive.getId() == reinterpret_cast<unsigned long>(&winner));
        CHECK(h.isCurrentOutgoing({&winner}));
        h.deliverAnswer({&winner}, sdp, false); CHECK(h.answers == 1);
    }
    { // An old token ends only its own dialog, even after a newer start.
        Handler h;
        OutgoingCallDialogSet old(dum, first, 10), next(dum, second, 11);
        resip::Session oldWinner{&old}, nextWinner{&next};
        h.beginOutgoing(old); h.onConnected({&oldWinner}, ok);
        h.beginOutgoing(next); h.onConnected({&nextWinner}, ok);
        h.endSession(10); h.endSession(10);
        CHECK(oldWinner.ends == 1 && oldWinner.cancellations == 1);
        CHECK(nextWinner.ends == 0 && next.ends == 0 && !next.locallyEnded);
        CHECK(h.isCurrentOutgoing({&nextWinner}));
        CHECK(h.callForToken(10) == nullptr);
        h.endSession(999); CHECK(nextWinner.ends == 0);
    }
    { // Terminal on an early fork marks the native set; late 2xx cannot revive it.
        Handler h;
        OutgoingCallDialogSet call(dum, first, 20);
        resip::Session early{&call}, late{&call};
        h.beginOutgoing(call);
        CHECK(h.shouldReportOutgoingTerminal({&early}));
        CHECK(!h.shouldReportOutgoingTerminal({&early}));
        h.onConnected({&late}, ok);
        CHECK(late.ends == 1 && h.connections == 0);
    }
    { // Only the connected winner can update media or terminate the call.
        Handler h;
        OutgoingCallDialogSet call(dum, first, 30);
        resip::Session winner{&call}, loser{&call};
        h.beginOutgoing(call); h.onConnected({&winner}, ok);
        h.deliverAnswer({&loser}, sdp, false);
        h.onConnected({&loser}, ok);
        CHECK(loser.ends == 1 && h.answers == 0 && h.connections == 1);
        CHECK(!h.shouldReportOutgoingTerminal({&loser}));
        CHECK(h.shouldReportOutgoingTerminal({&winner}));
    }
    { // MT token lookup and BYE use the server handle, never the MO winner.
        Handler h;
        OutgoingCallDialogSet mo(dum, first, 40);
        resip::Session winner{&mo}, server{nullptr};
        h.beginOutgoing(mo); h.onConnected({&winner}, ok);
        Handler::CallState mt; mt.session = {&server}; mt.listener = second;
        h.mCalls.emplace(41, mt);
        h.endSession(41);
        CHECK(server.ends == 1 && server.cancellations >= 1 && winner.ends == 0);
    }
    { // Send-throw isolation: marking one adopted set does not delete or end another.
        Handler h;
        OutgoingCallDialogSet failed(dum, first, 50), alive(dum, second, 51);
        resip::Session winner{&alive};
        h.beginOutgoing(failed); h.beginOutgoing(alive); h.onConnected({&winner}, ok);
        h.outgoingSetupFailed(50, *first);
        CHECK(h.failures == 1 && h.lastListener == first.get());
        CHECK(failed.terminalReported && failed.locallyEnded && failed.ends == 0);
        CHECK(winner.ends == 0 && h.isCurrentOutgoing({&winner}));
    }
    { // Successful SRVCC takeover freezes token work without a BYE.
        Handler h;
        OutgoingCallDialogSet call(dum, first, 60);
        resip::Session winner{&call};
        h.beginOutgoing(call); h.onConnected({&winner}, ok);
        h.detachSession(60); h.endSession(60);
        CHECK(winner.ends == 0 && winner.cancellations == 1 && winner.abandons == 1);
        CHECK(h.callForToken(60) == nullptr && call.terminalReported);
    }
    { // Commands own their input and execute only when DUM drains them.
        std::string input = "captured";
        int executions = 0;
        CallControlCommand command([input, &executions] { assert(input == "captured"); ++executions; });
        input.clear(); CHECK(executions == 0);
        command.executeCommand(); CHECK(executions == 1);
    }
    { // Compensation and the next Java offer retain identity and strictly advance origin.
        Handler h;
        resip::Session session{nullptr};
        session.local.session().origin().identity = 77;
        session.local.session().origin().version = 10;
        Handler::CallState state;
        state.session = {&session}; state.originVersion = 12;
        resip::SdpContents offered;
        offered.session().origin().identity = 999;
        offered.session().origin().version = 3;
        Handler::advanceOrigin(state, offered);
        CHECK(offered.session().origin().identity == 77);
        CHECK(offered.session().origin().version == 13);
        offered.session().origin().version = 4;
        Handler::advanceOrigin(state, offered);
        CHECK(offered.session().origin().version == 14);
        state.originVersion = UINT64_MAX;
        bool exhausted = false;
        try { Handler::advanceOrigin(state, offered); } catch (...) { exhausted = true; }
        CHECK(exhausted);
    }
    { // Independent RFC3264 direction intersection matrix (local TX1/RX2).
        const int expected[4][4] = {{0,0,0,0}, {0,0,1,1}, {0,2,0,2}, {0,2,1,3}};
        for (int local = 0; local < 4; ++local)
            for (int remote = 0; remote < 4; ++remote)
                CHECK(Handler::intersectDirection(local, remote) == expected[local][remote]);
    }
    { // A late accepted restriction is applied before any compensation completes.
        Handler h;
        Handler::CallState state;
        state.operation = 90; state.cancelled = true;
        h.notifyAnswer(&state, 0, false);
        CHECK(h.spy.count == 1 && h.spy.direction == 0);
        state.cancelled = false;
        h.notifyAnswer(&state, 3, false); CHECK(h.spy.count == 1);
        state.operation = 0;
        h.notifyAnswer(&state, 3, false); CHECK(h.spy.count == 2 && h.spy.direction == 3);
        h.notifyAnswer(&state, 0, true); CHECK(h.spy.count == 2);
    }
    { // A request in glare supersedes the local offer; it is not a final SIP response.
        Handler h;
        resip::Session session{nullptr};
        Handler::CallState state; state.session = {&session}; state.listener = first; state.operation = 91;
        h.mCalls.emplace(91, state);
        resip::SipMessage request; request.response = false; request.code = 0;
        h.onOfferRejected({&session}, &request);
        CHECK(h.modifications == 1 && h.lastCode == 491 && h.lastOperation == 91);
        CHECK(h.mCalls.at(91).operation == 0 && session.cancellations == 1);
        h.onOfferRejected({&session}, &request); CHECK(h.modifications == 1);
        h.mCalls.at(91).operation = 92;
        h.mCalls.at(91).cancelled = true;
        request.response = true; request.code = 488;
        h.onOfferRejected({&session}, &request);
        CHECK(h.modifications == 2 && h.lastCode == 488);
    }
    { // Deadline racing delivery of an already accepted 200 still compensates once.
        Handler h;
        resip::Session session{nullptr};
        Handler::CallState state; state.session = {&session}; state.listener = first;
        state.lastSuccessfulOperation = 101; state.committedDirection = 0;
        h.mCalls.emplace(101, state);
        h.cancelModification(101, 101);
        CHECK(h.recoveries == 1 && h.notifications == 1);
        CHECK(h.mCalls.at(101).operation == 101 && h.mCalls.at(101).recovering);
        h.cancelModification(101, 101); CHECK(h.recoveries == 1);
        h.mCalls.at(101).recovering = false;
        h.mCalls.at(101).operation = 102;
        h.cancelModification(101, 99); CHECK(h.mCalls.at(101).operation == 102);
    }
    { // Deadline in glare releases the reserved operation and sends one cleanup result.
        Handler h;
        resip::Session session{nullptr};
        Handler::CallState state; state.session = {&session}; state.listener = first;
        state.operation = 103; h.mCalls.emplace(103, state);
        h.cancelModification(103, 103);
        CHECK(h.modifications == 1 && h.lastCode == 408 && h.lastOperation == 103);
        CHECK(h.mCalls.at(103).operation == 0);
        h.cancelModification(103, 103); CHECK(h.modifications == 1);
    }
    { // SRVCC freezes compensation and fences the actual snapshot with its generation.
        Handler h;
        resip::Session session{nullptr};
        Handler::CallState state; state.session = {&session}; state.listener = first;
        state.lastSuccessfulOperation = 201; state.committedDirection = 0;
        h.mCalls.emplace(201, state);
        CHECK(h.freezeSession(201, 10, true));
        CHECK((h.fence == std::vector<std::string>{"direction", "video", "ack"}));
        CHECK(h.ackGeneration == 10);
        h.cancelModification(201, 201);
        CHECK(h.recoveries == 0 && h.mCalls.at(201).recoveryDeferred);
        CHECK(h.freezeSession(201, 11, false));
        CHECK(h.recoveries == 1 && !h.mCalls.at(201).recoveryDeferred);
        int acks = h.frozenAcks;
        CHECK(h.freezeSession(201, 9, true));
        CHECK(!h.mCalls.at(201).frozen && h.frozenAcks == acks);
        CHECK(!h.freezeSession(999, 12, true));
    }
    { // Compensation waits until an incoming offer commits or is rejected.
        Handler h;
        Handler::CallState state;
        state.operation = 301; state.remoteOperation = -1;
        h.recoverModification(state);
        CHECK(h.recoveries == 0 && state.recoveryDeferred);
        state.remoteOperation = 0;
        h.recoverModification(state);
        CHECK(h.recoveries == 1 && !state.recoveryDeferred);
    }
    { // Early MO SDP offers are answered, never dispatched as a new MT.
        Handler h;
        resip::Session mo{nullptr};
        h.dispatchInitial({&mo});
        CHECK(mo.rejects == 1 && mo.rejectCode == 488 && h.incomingOffers == 0);
        resip::ServerInviteSession mt{nullptr};
        h.dispatchInitial({&mt}); CHECK(h.incomingOffers == 1 && mt.rejects == 0);
        h.dispatchInitial({&mt}); CHECK(h.incomingOffers == 1 && mt.rejectCode == 488);
    }
    { // Initial answers retain baseline codec acceptance; later offers may remap PT.
        Handler h;
        Handler::CallState state;
        std::vector<TestCodec> codecs{{"PCMA", 8000, 8}, {"amr-wb", 16000, 98}};
        CHECK(h.parseAudio(false, &state, codecs) == 8);
        CHECK(h.parseAudio(true, &state, codecs) == 98);
        CHECK(h.parseAudio(false, &state, codecs, true) == 98);
        state.operation = 10;
        CHECK(h.parseAudio(false, &state, codecs) == 98);
        codecs = {{"PCMA", 8000, 8}};
        CHECK(h.parseAudio(false, &state, codecs) == -1);
        state.operation = 0;
        CHECK(h.parseAudio(false, &state, codecs) == 8);
    }
    { // Refresh responses retain the established codec preference without an app operation.
        Handler h;
        OutgoingCallDialogSet call(dum, first, 350);
        resip::Session winner{&call};
        h.beginOutgoing(call); h.onConnected({&winner}, ok);
        h.onRemoteSdpChanged({&winner}, ok, sdp);
        CHECK(h.answers == 1 && h.lastRefreshed && !h.lastRemote);
        CHECK(h.diagnostics == 1);
    }
    { // Initial MT delivers negotiated endpoints before reporting the connection.
        Handler h;
        resip::AppDialogSet set(dum);
        resip::ServerInviteSession server{&set};
        Handler::CallState state; state.session = {&server}; state.listener = second;
        h.mCalls.emplace(351, state);
        h.serverConnected({&server}, ok);
        CHECK(h.answers == 1 && h.lastRemote && !h.lastRefreshed);
        CHECK(h.serverConnections == 1 && h.lastListener == second.get());
        CHECK((h.deliveryEvents == std::vector<std::string>{"answer", "connected"}));
        CHECK(h.notifications == 1);
        h.mCalls.at(351).ended = true;
        h.serverConnected({&server}, ok);
        CHECK(server.ends == 1 && h.answers == 1 && h.serverConnections == 1);
    }
    { // Delivery can end the MT usage while ACK is pending, without a terminal state callback.
        Handler h;
        resip::AppDialogSet set(dum);
        resip::ServerInviteSession server{&set};
        Handler::CallState state; state.session = {&server}; state.listener = second;
        h.mCalls.emplace(352, state); h.deliveryTermination = 1;
        h.serverConnected({&server}, ok);
        CHECK(server.isTerminated() && !h.mCalls.at(352).ended);
        CHECK(h.answers == 1);
        CHECK(h.serverConnections == 0 && h.notifications == 0);
        CHECK(h.fence.empty());
        CHECK((h.deliveryEvents == std::vector<std::string>{"answer"}));
    }
    { // Delivery can synchronously mark the owning call ended before native usage teardown.
        Handler h;
        resip::AppDialogSet set(dum);
        resip::ServerInviteSession server{&set};
        Handler::CallState state; state.session = {&server}; state.listener = second;
        h.mCalls.emplace(353, state); h.deliveryTermination = 2;
        h.serverConnected({&server}, ok);
        CHECK(!server.isTerminated() && h.mCalls.at(353).ended);
        CHECK(h.answers == 1);
        CHECK(h.serverConnections == 0 && h.notifications == 0);
        CHECK(h.fence.empty());
        CHECK((h.deliveryEvents == std::vector<std::string>{"answer"}));
    }
    { // Recovery submits the new endpoint before restoring media direction.
        Handler h;
        h.deliverCallbacks(nullptr, false, 3);
        CHECK((h.spy.events == std::vector<std::string>{"audio", "video", "direction"}));
        CHECK(h.spy.appliedPort == 2468);
    }
    { // A legacy hold retains the established RTP/RTCP destination and sockets.
        Handler h;
        Handler::CallState state;
        state.hasRemoteAudioEndpoint = true;
        h.spy.remotePort = 7777;
        h.deliverCallbacks(&state, false, 0, "0.0.0.0");
        CHECK((h.spy.events == std::vector<std::string>{"video", "direction"}));
        CHECK(h.spy.appliedPort == 7777 && state.hasRemoteAudioEndpoint);
        CHECK(Handler::updateAudioEndpoint(&state, "example.invalid"));
        state.hasRemoteAudioEndpoint = false;
        CHECK(Handler::updateAudioEndpoint(&state, "0.0.0.0"));
    }
    { // App retry cancellation cannot poison a later DUM-internal refresh.
        RetryProbe p;
        CHECK(p.cancelOfferRetry() && !p.mOfferRetryCancelled);
        p.mState = RetryProbe::SentReinviteNoOfferGlare;
        p.start491Timer(); CHECK(p.timers == 1 && p.handler.rejections == 0);
        p.mState = RetryProbe::SentReinvite;
        p.mOfferRetryLimit = 1;
        CHECK(!p.cancelOfferRetry() && p.mOfferRetryCancelled);
        p.mState = RetryProbe::SentReinviteGlare;
        p.start491Timer();
        CHECK(p.mState == RetryProbe::Connected && p.handler.rejections == 1);
        CHECK(!p.mOfferRetryCancelled && p.mOfferRetryLimit == 0 && p.mOfferRetryCount == 0);
        p.mState = RetryProbe::SentReinviteNoOfferGlare;
        p.start491Timer(); CHECK(p.timers == 2 && p.handler.rejections == 1);
    }
    { // Exhaustion must never promote an early UPDATE into established Connected.
        RetryProbe p;
        p.mState = RetryProbe::UAC_SentUpdateEarlyGlare;
        p.mOfferRetryCancelled = true; p.mOfferRetryLimit = 1; p.mOfferRetryCount = 1;
        p.start491Timer();
        CHECK(p.mState == RetryProbe::UAC_SentUpdateEarlyGlare && p.handler.rejections == 0 && p.timers == 1);
    }
    { // Invalid AppDialogSet handles are guarded before dereference.
        Handler h; resip::Session detached{nullptr};
        CHECK(!h.isCurrentOutgoing({&detached}));
        CHECK(!h.shouldReportOutgoingTerminal({&detached}));
        h.onConnected({&detached}, ok); CHECK(detached.ends == 1);
    }
    printf("Native ownership fragments: %d checks PASS\n", checks);
}
'''

def program(text, retry_override=None):
    connected = fragment(text, 'void onConnected(resip::ClientInviteSessionHandle')
    connected = connected.split('        try {', 1)[0] + '        ++connections;\n    }'
    answer = fragment(text, 'void deliverAnswer(')
    answer = answer.split('        auto* state = callForSession', 1)[0] + '''
        ++answers; lastRemote = remote; lastRefreshed = refreshed; deliveryEvents.push_back("answer");
        if (deliveryTermination == 1) h->end();
        if (deliveryTermination == 2) { auto* state = callForSession(h); if (state) state->ended = true; }
    }'''
    terminal = fragment(text, 'void onTerminated(resip::InviteSessionHandle')
    terminal = terminal.split('        /* MT pre-accept CANCEL', 1)[0] + '        upcall(gIds.callTerminated, (int)reason, "", &terminalListener);\n    }'
    parts = [fragment(text, x) for x in (
        'struct CallState', 'CallState* callForToken(', 'CallState* callForSession(',
        'void forgetEnded()', 'void beginOutgoing(', 'void endOutgoing()',
        'void endSession(int64_t token)', 'void detachSession(int64_t token)',
        'bool isCurrentOutgoing(', 'bool shouldReportOutgoingTerminal(',
        'void outgoingSetupFailed(', 'resip::ServerInviteSessionHandle takeServer(')]
    parts += [fragment(text, 'static void advanceOrigin('), fragment(text, 'static int intersectDirection(')]
    parts += [fragment(text, 'void onOfferRejected(resip::InviteSessionHandle').replace(' override', '')]
    parts += [fragment(text, 'void cancelModification(int64_t token, int64_t operation)')]
    parts += [fragment(text, 'bool freezeSession(int64_t token, int64_t generation, bool frozen)'), fragment(text, 'bool isInitialIncoming(')]
    parts += [fragment(text, 'template <class Codecs> static const typename Codecs::value_type* selectCodec(')]
    parts += [fragment(text, 'struct NegotiatedCodec') + ';', fragment(text, 'template <class Medium> static NegotiatedCodec negotiatedCodec(')]
    parts = [part.replace('resip::Data::Empty', 'resip::Data()') for part in parts]
    parts += [fragment(text, 'static bool updateAudioEndpoint('), fragment(text, 'static jstring sdpString('), fragment(text, 'void notifyConnected(')]
    initial_guard = fragment(text, 'if (!isInitialIncoming(h))')
    parts += ['void dispatchInitial(resip::InviteSessionHandle h) {' + initial_guard + ' ++incomingOffers; }']
    modification = fragment(text, 'void deliverAnswer(').split('const bool modification = ', 1)[1].split(';', 1)[0]
    parts += ['''int parseAudio(bool remote, CallState* state, const std::vector<TestCodec>& codecs, bool refreshed = false) {
        struct Medium { const std::vector<TestCodec>& value; const auto& codecs() const { return value; } } peer{codecs};
        const std::vector<TestCodec> ours{{"AMR-WB",16000,96}};
        Medium local{ours};
        const bool modification = ''' + modification + ''';
        return negotiatedCodec(peer, &local, remote, modification).pt;
    }''']
    parts += [fragment(text, 'void onRemoteSdpChanged(').replace(' override', '')]
    parts += [fragment(text, 'void onConnected(resip::InviteSessionHandle').replace(' override', '').replace('void onConnected(', 'void serverConnected(', 1)]
    callbacks = fragment(text, '{  /* one listener reference for both upcalls')
    parts += ['''void deliverCallbacks(CallState* state, bool remote, int direction, const std::string& incoming = "example.invalid") {
        resip::Session session{nullptr}; resip::InviteSessionHandle h{&session};
        auto* env = &spy;
        struct {int pt=0,rate=0,mask=0;} events;
        int audioPort = 2468, audioRtcpPort = 2469, audioPt = 98, audioRate = 16000;
        int videoPort = 1356, videoRtcpPort = 1357, videoPt = 99, videoRate = 90000;
        std::string audioIp = incoming, audioCodec = "AMR-WB", audioFmtp;
        std::string videoIp = "example.invalid", videoCodec = "H264", videoFmtp;
    ''' + callbacks + '}']
    recovery = fragment(text, 'void recoverModification(CallState& state)')
    parts += [recovery.split('        try {', 1)[0] + '        ++recoveries; state.recovering = true;\n    }']
    notification = fragment(text, 'if (listener && !remote && (!state || !state->operation')
    parts += ['void notifyAnswer(CallState* state, int direction, bool remote) { ProbeListener listener; auto* env = &spy; ' + notification + ' }']
    parts[0] += ';'
    retry = retry_override if retry_override is not None else (a.root / 'external/resiprocate/resip/dum/InviteSession.cxx').read_text()
    retry_parts = [fragment(retry, x).replace('InviteSession::', '') for x in (
        'bool\nInviteSession::isReadyForOffer()', 'bool\nInviteSession::cancelOfferRetry()', 'void\nInviteSession::transition(State target)')]
    timer = fragment(retry, 'void\nInviteSession::start491Timer()').replace('InviteSession::', '')
    retry_parts += [timer.split('   unsigned int seq =', 1)[0] + ' ++timers; }']
    retry_program = '''struct RetryProbe {
        enum State { Connected, SentReinvite, SentUpdate, SentReinviteNoOffer, SentReinviteGlare,
            SentUpdateGlare, SentReinviteNoOfferGlare, UAC_SentUpdateEarlyGlare };
        State mState = Connected;
        bool mOfferRetryCancelled = false;
        unsigned mOfferRetryLimit = 0, mOfferRetryCount = 0;
        int mCurrentRetransmit200 = 0, mProposedEncryptionLevel = 0, timers = 0;
        std::unique_ptr<int> mProposedLocalOfferAnswer;
        struct Handler { int rejections = 0; void onOfferRejected(int, int) { ++rejections; } } handler;
        struct Dum { Handler* mInviteSessionHandler; } mDum{&handler};
        int getSessionHandle() { return 0; }
    ''' + '\n'.join(retry_parts) + '};\n'
    return prefix + retry_program + fragment(text, 'class OutgoingCallDialogSet') + ';\n' + fragment(text, 'class CallControlCommand') + ';\n' + r'''
struct Handler {
    std::mutex mMu;
    resip::ClientInviteSessionHandle mActive;
    resip::AppDialogSetHandle mOutgoing;
    std::unordered_map<std::string, resip::ServerInviteSessionHandle> mServerByCallId;
    std::unordered_set<unsigned long> mInitialIncomingOffers;
    std::unordered_set<unsigned long> mRejectedIncomingMappings;
    std::unordered_map<unsigned long, int> mSdpStamps;
    std::string mPendingIncomingCallId, mPendingIncomingFromUri;
    int connections = 0, answers = 0, failures = 0, terminals = 0;
    const ListenerSlot* lastListener = nullptr;
    struct { int callTerminated = 1, callNegotiatedDirection = 2, callAnswer = 3, callAnswerVideo = 4, callConnected = 5; } gIds;
    bool lastRemote = false, lastRefreshed = false;
    int diagnostics = 0, serverConnections = 0, deliveryTermination = 0;
    std::vector<std::string> deliveryEvents;
    template<class Handle> void logSdpOnce(Handle, const resip::SipMessage&, SdpEvent, const resip::SdpContents&) { ++diagnostics; }
    int incomingOffers = 0;
    SpyEnv spy;
    int modifications = 0, lastCode = 0;
    int64_t lastOperation = 0;
    int recoveries = 0, notifications = 0;
    int frozenAcks = 0;
    int64_t ackGeneration = 0;
    std::vector<std::string> fence;
    template<class State> void negotiatedDirection(State&) { ++notifications; fence.push_back("direction"); }
    template<class State> void negotiatedVideoDirection(State&) { fence.push_back("video"); }
    template<class State> void remoteCommitted(State&) { assert(false && "use complete dialog probe"); }
    void onAckNotReceived(resip::InviteSessionHandle) { assert(false && "use complete dialog probe"); }
    void sessionFrozen(const ListenerSlot&, int64_t generation) { ++frozenAcks; ackGeneration = generation; fence.push_back("ack"); }
    template<class State> void modificationResult(State&, int64_t operation, int code, int) { ++modifications; lastCode = code; lastOperation = operation; }
    const ListenerSlot& listenerFor(resip::AppDialogSetHandle h) {
        static ListenerSlot empty;
        if (!h.isValid()) return empty;
        auto* call = dynamic_cast<OutgoingCallDialogSet*>(h.get());
        return call ? *call->listener : empty;
    }
    const ListenerSlot& listenerForSession(resip::InviteSessionHandle h) {
        auto* call = callForSession(h);
        return call ? *call->listener : listenerFor(h->getAppDialogSet());
    }
    void callSetupFailed(const ListenerSlot& listener) { ++failures; lastListener = &listener; }
    void upcall(int method, int, const std::string&, const ListenerSlot* listener) { if (method == gIds.callConnected) { ++serverConnections; deliveryEvents.push_back("connected"); } else ++terminals; lastListener = listener; }
''' + '\n'.join(parts) + '\nstd::unordered_map<int64_t, CallState> mCalls;\n' + connected.replace(' override', '') + '\n' + answer + '\n' + terminal.replace(' override', '') + '\n};\n' + suffix

mutants = {
    'MT lookup removed': ('if (state.session.isValid() && state.session.getId() == h.getId()) return &state;', 'if (false) return &state;'),
    'winner filter removed': ('(!call->winner.isValid() || call->winner.getId() != h.getId()))) return;', 'false)) return;'),
    'late accepted fork terminal marking removed': ('call->terminalReported = true;\n        return true;', 'return true;'),
    'global end restored': ('auto* state = callForToken(token);\n        if (!state) return;\n        state->ended = true;', 'auto* state = callForToken(token);\n        if (!state) return;\n        if (mOutgoing.isValid()) mOutgoing->end();\n        state->ended = true;'),
    'waiting end clears unrelated winner': ('const auto& terminalListener = listenerForSession(h);', 'mActive = resip::ClientInviteSessionHandle::NotValid();\n        const auto& terminalListener = listenerForSession(h);'),
    'setup failure callback removed': ('callSetupFailed(listener);\n    }', '/* missing failure */\n    }'),
    'MO retry cancellation removed': ('if (state->session.isValid()) state->session->cancelOfferRetry();\n        if (state->set.isValid())', 'if (state->set.isValid())'),
    'SRVCC disposal removed': ('if (state->session.isValid()) state->session->abandon();', '/* no disposal */'),
    'origin version propagation removed': ('if (state.originVersion > version) version = state.originVersion;', '/* version ignored */'),
    'direction propagation removed': ('(local & 1 && remote & 2 ? 1 : 0)', '(local & 1 ? 1 : 0)'),
    'late accepted restriction omitted': ('!state->operation || state->cancelled', '!state->operation'),
    'glare request mistaken for response': ('msg && msg->isResponse() ? msg->header', 'msg ? msg->header'),
    'accepted-answer delivery race ignored': ('!state->operation && state->lastSuccessfulOperation == operation', 'false'),
    'deadline cleanup callback omitted': ('state->operation = 0;\n            modificationResult(*state, operation, 408, state->committedDirection);', 'state->operation = 0; /* no reconciliation notification */'),
    'compensation sends while frozen': ('if (state.frozen || state.remoteOperation) { state.recoveryDeferred = true; return; }', 'if (state.remoteOperation) { state.recoveryDeferred = true; return; }'),
    'compensation overlaps incoming offer': ('if (state.frozen || state.remoteOperation) { state.recoveryDeferred = true; return; }', 'if (state.frozen) { state.recoveryDeferred = true; return; }'),
    'freeze acknowledgment omitted': ('sessionFrozen(*state->listener, generation);\n        }\n        return true;', '/* ack omitted */\n        }\n        return true;'),
    'stale freeze generation accepted': ('if (generation < state->freezeGeneration) return true;', '/* stale accepted */'),
    'early MO dispatched as MT': ('&& dynamic_cast<resip::ServerInviteSession*>(h.get())', ''),
    'initial MT offer dedupe removed': ('mInitialIncomingOffers.insert(h.getId()).second', 'true'),
    'semantic codec preference removed': ('preferred.empty() || (resip::isEqualNoCase(codec.getName(), preferred)\n                    && codec.getRate() == rate)', 'preferred.empty()'),
    'strict codec preference added to initial answer': ('preferLocal && answered ? answered->getName() : resip::Data::Empty', 'answered ? answered->getName() : resip::Data::Empty'),
    'refresh response codec preference removed': ('remote || refreshed || (state && state->operation)', 'remote || (state && state->operation)'),
    'remote SDP change loses refresh flag': ('deliverAnswer(h, sdp, false, true);', 'deliverAnswer(h, sdp, false);'),
    'initial server endpoint delivery omitted': ('if (remote) deliverAnswer(h, *remote, true);', 'if (false) deliverAnswer(h, *remote, true);'),
    'initial server post-delivery guard removed': ('if (!h.isValid() || h->isTerminated() || (state && state->ended)) return;', ''),
    'initial server waiting-ACK termination ignored': (' || h->isTerminated()', ''),
    'initial server synchronous ended state ignored': (' || (state && state->ended)', ''),
    'legacy hold replaces usable endpoint with zero': ('return address != "0.0.0.0" || !state || !state->hasRemoteAudioEndpoint;', 'return true;'),
}
callbacks = fragment(source, '{  /* one listener reference for both upcalls')
notification = fragment(source, 'if (listener && !remote && (!state || !state->operation')
mutants['direction restored before endpoint update'] = (
    callbacks,
    callbacks.replace(notification, '').replace('/* Audio upcall — unchanged signature for compatibility. */', notification + '\n/* Audio upcall — unchanged signature for compatibility. */'))

retry_source = (a.root / 'external/resiprocate/resip/dum/InviteSession.cxx').read_text()
retry_mutants = {
    'completed cancellation poisons refresh': ('mOfferRetryCancelled = false;\n      mOfferRetryCount = 0;\n      mOfferRetryLimit = 0;', '/* stale app retry policy retained */'),
    'idle cancellation poisons refresh': ('mOfferRetryCancelled = outstanding;', 'mOfferRetryCancelled = true;'),
    'early UPDATE exhaustion promotes Connected': ('if (establishedGlare &&\n       (mOfferRetryCancelled', 'if ((mOfferRetryCancelled'),
}

with tempfile.TemporaryDirectory(prefix='ims367-native-') as tmp:
    tmp = Path(tmp)
    cases = [('production', None, False)] + [(n, p, False) for n, p in mutants.items()] + [(n, p, True) for n, p in retry_mutants.items()]
    for name, pair, library in cases:
        candidate = source
        retry_candidate = retry_source
        if pair:
            old, new = pair
            if library:
                assert old in retry_source, name
                retry_candidate = retry_source.replace(old, new, 1)
            else:
                assert old in source, name
                candidate = source.replace(old, new, 1)
                # The notification helper repeats the terminal fence. Mutate both
                # copies to test the effective protection rather than dead redundancy.
                if name == 'initial server post-delivery guard removed':
                    candidate = candidate.replace('if (state.ended || state.connectedReported || !state.session.isValid()\n                || state.session->isTerminated()) return;', '')
                elif name == 'initial server waiting-ACK termination ignored':
                    candidate = candidate.replace('\n                || state.session->isTerminated()', '')
                elif name == 'initial server synchronous ended state ignored':
                    candidate = candidate.replace('if (state.ended || state.connectedReported', 'if (state.connectedReported')
        (tmp / 'probe.cpp').write_text(program(candidate, retry_candidate))
        result = subprocess.run(['c++', '-std=c++17', '-pthread', str(tmp / 'probe.cpp'), '-o', str(tmp / 'probe')], capture_output=True, text=True)
        if result.returncode:
            raise SystemExit(f'{name}: compile failed\n{result.stderr}')
        result = subprocess.run([str(tmp / 'probe')], capture_output=True, text=True)
        if pair:
            assert result.returncode == -6 and 'Assertion' in result.stderr, f'mutation did not fail an assertion: {name} exit={result.returncode}'
            print(f'Mutation caught: {name}')
        else:
            assert result.returncode == 0, result.stderr
            print(result.stdout.strip())
count = len(mutants) + len(retry_mutants)
print(f'Native ownership mutation controls: {count}/{count} caught')
