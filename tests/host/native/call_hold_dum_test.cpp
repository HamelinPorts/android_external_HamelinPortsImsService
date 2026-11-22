// Real vendored DUM over loopback UDP; no framework or JNI stand-ins.
#include "resip/dum/ClientInviteSession.hxx"
#include "resip/dum/ServerInviteSession.hxx"
#include "resip/dum/DialogUsageManager.hxx"
#include "resip/dum/MasterProfile.hxx"
#include "resip/dum/DumTimeout.hxx"
#include "resip/dum/test/TestDumHandlers.hxx"
#include "resip/stack/SdpContents.hxx"
#include "resip/stack/SipStack.hxx"
#include "resip/stack/SipMessage.hxx"
#include "resip/stack/Transport.hxx"
#include "resip/stack/BranchParameter.hxx"
#include "rutil/Log.hxx"
#include <chrono>
#include <functional>
#include <iostream>
#include <stdexcept>
#include <thread>

using namespace resip;
namespace {
int checks = 0;
void check(bool value) {
    ++checks;
    if (!value) throw std::runtime_error("DUM integration assertion " + std::to_string(checks));
}

SdpContents sdp(const char* direction, unsigned version = 1) {
    Data body("v=0\r\no=- 1 ");
    body += Data(version);
    body += " IN IP4 127.0.0.1\r\ns=host\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n";
    body += "m=audio 19000 RTP/AVP 96\r\na=rtpmap:96 AMR-WB/16000\r\na=";
    body += direction;
    body += "\r\n";
    HeaderFieldValue hfv(body.data(), body.size());
    SdpContents contents(hfv, Mime("application", "sdp"));
    contents.session();
    return contents;
}

struct Handler : TestInviteSessionHandler {
    InviteSessionHandle session;
    ServerInviteSessionHandle incoming;
    bool established = false, initial = false, defer = false;
    int offers = 0, answers = 0, rejected = 0, connected = 0, ended = 0, offerRequests = 0;
    int rejectCode = 0, lastMethod = 0;
    int sentStatus = 0, retryAfter = -1;
    unsigned responseCseq = 0;
    const char* answerDirection = "sendrecv";
    std::unique_ptr<SipMessage> lastInvite;

    void onReadyToSend(InviteSessionHandle, SipMessage& msg) override {
        if (msg.isRequest() && msg.method() == INVITE)
            lastInvite.reset(new SipMessage(msg));
        if (msg.isResponse() && msg.header(h_CSeq).method() == INVITE) {
            sentStatus = msg.header(h_StatusLine).statusCode();
            responseCseq = msg.header(h_CSeq).sequence();
            retryAfter = msg.exists(h_RetryAfter) ? msg.header(h_RetryAfter).value() : -1;
        }
    }

    void onNewSession(ServerInviteSessionHandle h, InviteSession::OfferAnswerType,
                      const SipMessage&) override {
        incoming = h;
        session = h->getSessionHandle();
        initial = true;
    }
    void onNewSession(ClientInviteSessionHandle h, InviteSession::OfferAnswerType,
                      const SipMessage&) override { session = h->getSessionHandle(); }
    void onConnected(ClientInviteSessionHandle h, const SipMessage&) override {
        session = h->getSessionHandle(); established = true; ++connected;
    }
    void onConnected(InviteSessionHandle h, const SipMessage&) override {
        session = h; established = true; ++connected;
    }
    void onOffer(InviteSessionHandle h, const SipMessage& msg, const SdpContents&) override {
        session = h; ++offers; lastMethod = msg.method();
        if (rejectCode) { h->reject(rejectCode); return; }
        if (!defer) answer();
    }
    void answer() {
        session->provideAnswer(sdp(answerDirection, offers));
        if (initial) { incoming->accept(); initial = false; }
    }
    void onAnswer(InviteSessionHandle h, const SipMessage&, const SdpContents&) override {
        session = h; ++answers;
    }
    void onOfferRejected(InviteSessionHandle, const SipMessage*) override { ++rejected; }
    void onTerminated(InviteSessionHandle, InviteSessionHandler::TerminatedReason,
                      const SipMessage*) override { established = false; ++ended; }
    void onOfferRequired(InviteSessionHandle h, const SipMessage&) override {
        ++offerRequests;
        h->reject(rejectCode ? rejectCode : 488);
    }
    void onReferNoSub(InviteSessionHandle, const SipMessage&) override {}
};

struct Pair {
    struct ResponseSink : TransactionUser {
        Data label{"host-peer"};
        int successes = 0;
        const Data& name() const override { return label; }
        bool isForMe(const SipMessage&) const override { return false; }
        void drain() {
            while (mFifo.messageAvailable()) {
                std::unique_ptr<Message> msg(mFifo.getNext());
                auto* sip = dynamic_cast<SipMessage*>(msg.get());
                if (sip && sip->isResponse() && sip->header(h_StatusLine).statusCode() == 200)
                    ++successes;
            }
        }
    } sink;
    Handler a, b;
    SipStack sa, sb;
    DialogUsageManager da{sa}, db{sb};
    NameAddr address(unsigned port) {
        NameAddr n;
        n.uri().scheme() = "sip";
        n.uri().host() = "127.0.0.1";
        n.uri().port() = port;
        return n;
    }
    Pair() {
        sa.registerTransactionUser(sink);
        auto* ta = sa.addTransport(UDP, 0, V4, StunDisabled, "127.0.0.1");
        auto* tb = sb.addTransport(UDP, 0, V4, StunDisabled, "127.0.0.1");
        da.setMasterProfile(std::make_shared<MasterProfile>());
        db.setMasterProfile(std::make_shared<MasterProfile>());
        da.getMasterProfile()->setDefaultFrom(address(ta->port()));
        db.getMasterProfile()->setDefaultFrom(address(tb->port()));
        da.setInviteSessionHandler(&a);
        db.setInviteSessionHandler(&b);
        auto offer = sdp("sendrecv");
        da.send(da.makeInviteSession(address(tb->port()), &offer));
        until([&] { return a.established && b.established; });
        check(a.connected == 1 && b.connected == 1);
    }
    void pump() {
        sa.process(2); while (da.process()) {}
        sb.process(2); while (db.process()) {}
        sink.drain();
    }
    void duration(int milliseconds) {
        auto end = std::chrono::steady_clock::now() + std::chrono::milliseconds(milliseconds);
        while (std::chrono::steady_clock::now() < end) pump();
    }
    void until(std::function<bool()> ready, int milliseconds = 2000) {
        auto end = std::chrono::steady_clock::now() + std::chrono::milliseconds(milliseconds);
        while (!ready() && std::chrono::steady_clock::now() < end) pump();
        check(ready());
    }
    ~Pair() {
        if (a.session.isValid() && a.established) a.session->end();
        duration(50);
    }
};
}

int main() {
    Log::initialize(Log::Cout, Log::None, "hold-host");
    try {
        // A post-commit media wait can defer the next remote offer in Java.
        // DUM must reject a third INVITE before that answer with 500/Retry-After,
        // preserve the pending offer, and accept another offer after 200/ACK.
        {
            Pair burst;
            burst.b.defer = true;
            int offers = burst.b.offers, answers = burst.a.answers;
            burst.a.session->provideOffer(sdp("sendonly", 2));
            burst.until([&] { return burst.b.offers == offers + 1; });
            auto overlap = std::make_unique<SipMessage>(*burst.a.lastInvite);
            unsigned seq = ++overlap->header(h_CSeq).sequence();
            overlap->header(h_Vias).front().param(p_branch).reset();
            burst.sa.send(std::move(overlap), &burst.sink);
            burst.until([&] { return burst.b.responseCseq == seq; });
            check(burst.b.sentStatus == 500);
            check(burst.b.retryAfter >= 0 && burst.b.retryAfter <= 10);
            check(burst.b.offers == offers + 1);
            burst.b.answerDirection = "recvonly";
            burst.b.answer();
            burst.until([&] { return burst.a.answers == answers + 1; });
            burst.duration(50); // let the ACK reach the UAS
            check(burst.b.session->isReadyForOffer());
            auto next = std::make_unique<SipMessage>(*burst.a.lastInvite);
            next->header(h_CSeq).sequence() = seq + 1;
            next->header(h_Vias).front().param(p_branch).reset();
            burst.sa.send(std::move(next), &burst.sink);
            burst.until([&] { return burst.b.offers == offers + 2; });
            burst.b.answer();
            burst.until([&] { return burst.sink.successes == 1; });
            check(burst.b.sentStatus == 200 && burst.b.responseCseq == seq + 1);
            check(burst.a.established && burst.b.established);
        }
        Pair p;
        // Both the client and retained server handle can modify an established dialog.
        for (auto direction : {"sendonly", "sendrecv", "inactive", "sendrecv"}) {
            int before = p.a.answers;
            p.b.answerDirection = direction == std::string("sendonly") ? "recvonly" : direction;
            p.a.session->provideOffer(sdp(direction, before + 2));
            p.until([&] { return p.a.answers == before + 1; });
            check(p.a.established && p.b.established);
        }
        int before = p.b.answers;
        p.a.answerDirection = "recvonly";
        p.b.session->provideOffer(sdp("sendonly", 10));
        p.until([&] { return p.b.answers == before + 1; });
        check(p.a.established && p.b.established);

        p.b.rejectCode = 488;
        before = p.a.rejected;
        int answers = p.a.answers;
        p.a.session->provideOffer(sdp("sendonly", 11));
        p.until([&] { return p.a.rejected == before + 1; });
        check(p.a.answers == answers && p.a.established);
        p.b.rejectCode = 0;
        p.a.session->provideOffer(sdp("sendrecv", 12));
        p.until([&] { return p.a.answers == answers + 1; });
        check(p.b.established);

        // A real 491 enters Glare. Deadline cancellation must prevent its queued retry.
        p.b.rejectCode = 491;
        int offers = p.b.offers;
        p.a.session->provideOffer(sdp("inactive", 14));
        p.until([&] { return p.b.offers == offers + 1; });
        p.duration(100);
        check(!p.a.session->isReadyForOffer());
        check(p.a.session->cancelOfferRetry());
        check(p.a.session->isReadyForOffer());
        p.duration(4200);
        check(p.b.offers == offers + 1);

        // The opt-in retry limit bounds repeated 491 at the real timer boundary.
        p.a.session->setOfferRetryLimit(1);
        before = p.a.rejected;
        offers = p.b.offers;
        p.a.session->provideOffer(sdp("inactive", 15));
        p.until([&] { return p.a.rejected == before + 1; }, 4500);
        check(p.b.offers == offers + 2);
        check(p.a.session->isReadyForOffer() && p.a.established);
        p.b.rejectCode = 0;

        // A sent transaction cannot be erased. Its late 2xx still ACKs and completes O/A.
        p.b.defer = true;
        offers = p.b.offers;
        answers = p.a.answers;
        p.a.session->provideOffer(sdp("inactive", 16));
        p.until([&] { return p.b.offers == offers + 1; });
        check(!p.a.session->cancelOfferRetry());
        check(!p.a.session->isReadyForOffer());
        p.b.answerDirection = "inactive";
        p.b.answer();
        p.until([&] { return p.a.answers == answers + 1; });
        p.duration(100);
        check(p.a.session->isReadyForOffer());
        check(p.a.established && p.b.established);

        // Send a real in-dialog UPDATE from the peer transport. The receiving DUM
        // must dispatch its offer to the retained server session, without an ACK.
        p.b.defer = false;
        p.db.getMasterProfile()->addSupportedMethod(UPDATE);
        check(p.a.lastInvite != nullptr);
        auto update = std::make_unique<SipMessage>(*p.a.lastInvite);
        update->header(h_RequestLine).method() = UPDATE;
        update->header(h_CSeq).method() = UPDATE;
        update->header(h_CSeq).sequence() += 100;
        update->header(h_Vias).front().param(p_branch).reset();
        auto updateSdp = sdp("sendonly", 17);
        update->setContents(&updateSdp);
        offers = p.b.offers;
        p.b.answerDirection = "recvonly";
        p.sa.send(std::move(update), &p.sink);
        p.until([&] { return p.b.offers == offers + 1 && p.sink.successes == 1; });
        p.duration(100);
        check(p.b.lastMethod == UPDATE);
        check(p.b.session->isReadyForOffer() && p.b.established);

        // An old Glare timer must not retransmit a newer offer.
        // Deliver real DUM timeout messages deterministically while the newer
        // transaction is in Glare, without relying on random timer ordering.
        {
            Pair glare;
            glare.b.rejectCode = 491;
            glare.a.session->setOfferRetryLimit(1);
            int sent = glare.b.offers;
            glare.a.session->provideOffer(sdp("inactive", 20));
            glare.until([&] { return glare.b.offers == sent + 1; });
            glare.duration(50);
            auto staleSeq = glare.a.lastInvite->header(h_CSeq).sequence();
            check(glare.a.session->cancelOfferRetry());
            glare.a.session->setOfferRetryLimit(1);
            glare.a.session->provideOffer(sdp("sendonly", 21));
            glare.until([&] { return glare.b.offers == sent + 2; });
            glare.duration(50);
            auto currentSeq = glare.a.lastInvite->header(h_CSeq).sequence();
            check(currentSeq != staleSeq);
            check(!glare.a.session->isReadyForOffer());
            BaseUsageHandle usage(glare.da, glare.a.session.getId());
            glare.da.post(new DumTimeout(DumTimeout::Glare, 0, usage, staleSeq));
            glare.duration(100);
            check(glare.b.offers == sent + 2);
            // The current timer still retries, proving that the test reaches
            // the real dispatch branch rather than suppressing all timers.
            glare.da.post(new DumTimeout(DumTimeout::Glare, 0, usage, currentSeq));
            glare.until([&] { return glare.b.offers == sent + 3; });
            glare.duration(50);
            check(glare.a.session->isReadyForOffer());
        }

        // Cancelling an app offer must not poison a subsequent DUM-owned
        // offer request, which does not call the app provideOffer reset path.
        {
            Pair refresh;
            refresh.b.rejectCode = 491;
            refresh.a.session->setOfferRetryLimit(1);
            int offers = refresh.b.offers;
            refresh.a.session->provideOffer(sdp("inactive", 22));
            refresh.until([&] { return refresh.b.offers == offers + 1; });
            refresh.duration(50);
            check(refresh.a.session->cancelOfferRetry());
            refresh.a.session->requestOffer();
            refresh.until([&] { return refresh.b.offerRequests == 1; });
            refresh.duration(50);
            check(!refresh.a.session->isReadyForOffer());
            auto sequence = refresh.a.lastInvite->header(h_CSeq).sequence();
            refresh.b.rejectCode = 0;
            BaseUsageHandle usage(refresh.da, refresh.a.session.getId());
            refresh.da.post(new DumTimeout(DumTimeout::Glare, 0, usage, sequence));
            refresh.until([&] { return refresh.b.offerRequests == 2; });
            refresh.duration(50);
            check(refresh.a.session->isReadyForOffer());
            check(refresh.a.established && refresh.b.established);
        }

        // SRVCC releases the DUM usage, including its timers, without a BYE.
        for (bool server : {false, true}) {
            Pair handover;
            auto handle = server ? handover.b.session : handover.a.session;
            auto& peer = server ? handover.a : handover.b;
            handle->abandon();
            handover.duration(100);
            check(!handle.isValid());
            check(peer.ended == 0 && peer.established);
        }
        std::cout << "DUM transport: " << checks << " checks PASS\n";
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n'; return 1;
    }
}
