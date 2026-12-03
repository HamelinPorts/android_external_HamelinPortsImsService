/*
 * HamelinPortsImsService JNI bridge.
 *
 * Lifecycle: owns a long-lived resip::SipStack + DialogUsageManager
 * and runs the stack thread. Sockets are bound by addSipTransports.
 * IPsec is provided by the kernel xfrm policies that ims_xfrm
 * installs (TS 33.203 §7.4) — reSIProcate's TcpTransport speaks plain
 * TCP and the kernel transparently wraps in ESP based on port-pair
 * selectors. No FD hand-off needed.
 *
 * IMS REGISTER cycle (TS 33.203 §7.2):
 *   - REGISTER 1 cleartext to (pcscf, 5060) — outboundProxy initial
 *     value. Decorator adds sec-agree headers + Security-Client
 *     (UE's SPIs/ports/algorithms offer).
 *   - 401 lands → HamelinPortsImsAuthManager::handle:
 *       a) picks the Security-Server mechanism for the SAs (highest q
 *          among the offered algorithms that carry SPIs and ports, see
 *          sec_agree.h) + base64-decodes the AKA nonce → RAND, AUTN
 *       b) JNI-upcalls AkaProvider.onAuthChallenge(...) — Java runs
 *          USIM AKA via TelephonyManager.getIccAuthentication AND
 *          installs the four kernel xfrm SAs via EspRoutingFix
 *       c) computes the AKAv1-MD5 digest from RES (Helper::make...)
 *       d) adds Authorization + Security-Verify to origRequest
 *       e) replaces the Route header with (pcscf, port-s-pcscf) so
 *          DUM auto-retries REGISTER 2 onto the IPsec-protected
 *          port pair (kernel ESP-wraps via SA1)
 *   - 200 OK → ClientRegistrationHandler::onSuccess
 */

#include <jni.h>
#include <android/log.h>
#include <android/multinetwork.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>

#include <array>
#include <atomic>
#include <cerrno>
#include <cstring>
#include <functional>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <unordered_map>
#include <vector>

#include "call_listener_slot.h"
#include "sec_agree.h"
#include "sip_log_redact.h"
#include "sip_socket_discard.h"
#include "sip_socket_guard.h"

#include "rutil/Data.hxx"
#include "rutil/Log.hxx"
#include "rutil/AndroidLogger.hxx"
#include "rutil/TransportType.hxx"
#include "rutil/Coders.hxx"
#include "resip/stack/SipStack.hxx"
#include "resip/stack/Transport.hxx"
#include "resip/stack/TcpBaseTransport.hxx"
#include "resip/stack/Helper.hxx"
#include "resip/stack/Auth.hxx"
#include "resip/stack/Headers.hxx"
#include "resip/stack/MessageDecorator.hxx"
#include "resip/stack/Tuple.hxx"
#include "resip/stack/NameAddr.hxx"
#include "resip/stack/Uri.hxx"
#include "resip/stack/Token.hxx"
#include "resip/stack/MethodTypes.hxx"
#include "resip/stack/ExtensionHeader.hxx"
#include "resip/stack/ExtensionParameter.hxx"
#include "resip/stack/SdpContents.hxx"
#include "resip/stack/PlainContents.hxx"
#include "resip/stack/OctetContents.hxx"
#include "resip/dum/DialogUsageManager.hxx"
#include "resip/dum/DumCommand.hxx"
#include "resip/dum/MasterProfile.hxx"
#include "resip/dum/UserProfile.hxx"
#include "resip/dum/ClientAuthManager.hxx"
#include "resip/dum/RegistrationHandler.hxx"
#include "resip/dum/ClientRegistration.hxx"
#include "resip/dum/InviteSessionHandler.hxx"
#include "resip/dum/ClientInviteSession.hxx"
#include "resip/dum/ServerInviteSession.hxx"
#include "resip/dum/AppDialogSetFactory.hxx"
#include "resip/dum/AppDialogSet.hxx"
#include "resip/dum/PagerMessageHandler.hxx"
#include "resip/dum/ClientPagerMessage.hxx"
#include "resip/dum/ServerPagerMessage.hxx"
#include "resip/dum/SubscriptionHandler.hxx"
#include "resip/dum/ClientSubscription.hxx"

#define LOG_TAG "HamelinPortsIms-JNI"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO,  LOG_TAG, __VA_ARGS__)
#define LOGW(...) __android_log_print(ANDROID_LOG_WARN,  LOG_TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)

namespace {

/* Unacknowledged data on a SIP TCP connection fails the connection after
 * this long, below Timer F (32 s). A flow whose SA the P-CSCF already
 * dropped then dies instead of retransmitting through it on every wake. */
constexpr unsigned int kSipTcpUserTimeoutMs = 30000;

/* Physical slots one device exposes; one Bridge and one socket hook each. */
constexpr int kMaxSipSlots = 2;

/* IMS network each slot's SIP sockets are pinned to (NETWORK_UNSPECIFIED =
 * none). Bridge::start sets it before the stack exists and Bridge::stop
 * clears it after the stack's threads are joined; the socket hook reads it
 * on the stack's threads. */
std::array<std::atomic<net_handle_t>, kMaxSipSlots> gSipNetwork{};

/* Set while addSipTransports creates the listening sockets, which run the
 * hook synchronously on the caller's thread; only used to label the log. */
thread_local bool tCreatingSipListeners = false;

struct SipListenerCreation {
    SipListenerCreation() { tCreatingSipListeners = true; }
    ~SipListenerCreation() { tCreatingSipListeners = false; }
    SipListenerCreation(const SipListenerCreation&) = delete;
    SipListenerCreation& operator=(const SipListenerCreation&) = delete;
};

const char* sipSocketRole(resip::Socket fd, int transportType) {
    /* The transports are TCP: a UDP socket is the stack's route probe or DNS. */
    if (transportType != resip::TCP) return "udp";
    if (tCreatingSipListeners) return "listening";
    sockaddr_storage peer{};
    socklen_t len = sizeof(peer);
    /* The hook runs before connect() on an outgoing socket, so only an
     * accepted socket has a peer. */
    return ::getpeername(fd, reinterpret_cast<sockaddr*>(&peer), &len) == 0
            ? "accepted" : "outgoing";
}

/* Nothing else routes SIP traffic to the IMS network, so a socket that
 * cannot be pinned would leave on the default network: discard it. The
 * request on it fails and the registration policy retries. */
void discardUnpinnedSipSocket(int slot, resip::Socket fd, const char* role) {
    if (hamelinports::discardSocketKeepingDescriptor(fd)) {
        LOGE("SIP socket fd=%d (%s) slot=%d discarded", (int)fd, role, slot);
        return;
    }
    const int err = errno;
    /* Best effort: a connected socket stops carrying data. */
    ::shutdown(fd, SHUT_RDWR);
    LOGE("SIP socket fd=%d (%s) slot=%d could not be discarded: %s",
         (int)fd, role, slot, strerror(err));
}

void pinSipSocket(int slot, resip::Socket fd, int transportType) {
    const char* role = sipSocketRole(fd, transportType);
    const net_handle_t net = gSipNetwork[slot].load(std::memory_order_acquire);
    if (net == NETWORK_UNSPECIFIED) {
        LOGE("SIP socket fd=%d (%s) slot=%d not pinned: no IMS network set",
             (int)fd, role, slot);
        discardUnpinnedSipSocket(slot, fd, role);
        return;
    }
    if (android_setsocknetwork(net, fd) != 0) {
        LOGE("SIP socket fd=%d (%s) slot=%d pin failed: %s",
             (int)fd, role, slot, strerror(errno));
        discardUnpinnedSipSocket(slot, fd, role);
        return;
    }
    hamelinports::markSocketPinned(fd);
    LOGI("SIP socket fd=%d (%s) pinned slot=%d netHandle=%llu",
         (int)fd, role, slot, (unsigned long long)net);
}

/* SipStack socket-creation hook. It runs for every socket the stack creates
 * before the socket is used: listening, accepted and outgoing TCP (before
 * connect()), the transport selector's UDP route probes and c-ares' DNS
 * sockets. The hook carries no user pointer, hence one instantiation per slot. */
template <int Slot>
void applySipSocketOptions(resip::Socket fd, int transportType, const char*, int) {
    static_assert(Slot >= 0 && Slot < kMaxSipSlots, "slot out of range");
    if (transportType == resip::TCP) {
        unsigned int timeoutMs = kSipTcpUserTimeoutMs;
        if (::setsockopt(fd, IPPROTO_TCP, TCP_USER_TIMEOUT, &timeoutMs, sizeof(timeoutMs)) != 0) {
            LOGW("TCP_USER_TIMEOUT on fd %d failed: %s", (int)fd, strerror(errno));
        }
    }
    pinSipSocket(Slot, fd, transportType);
}

static_assert(kMaxSipSlots == 2, "one socket hook per slot");
constexpr std::array<resip::AfterSocketCreationFuncPtr, kMaxSipSlots> kSipSocketHooks = {
        &applySipSocketOptions<0>,
        &applySipSocketOptions<1>,
};

/* "sip:user@domain" -> "sip:***@domain": the user part of the IMPU is the IMSI. */
std::string maskUserPart(const std::string& uri) {
    const size_t at = uri.find('@');
    const size_t colon = uri.find(':');
    if (at == std::string::npos) return "***";
    const size_t userStart = (colon != std::string::npos && colon < at) ? colon + 1 : 0;
    return uri.substr(0, userStart) + "***" + uri.substr(at);
}

class Bridge;  /* forward decl — handlers/auth manager hold a Bridge* */

/* Bridge accessor helpers. Handlers + auth manager + decorator are
 * declared before Bridge is fully defined (Bridge owns them as
 * member fields), but their upcall code needs to read per-slot
 * jobjects + last-MT state that live on Bridge. These free functions
 * are forward-declared here and inline-defined after Bridge below,
 * so the handler classes can use them without requiring a complete
 * Bridge type at the point of declaration. */
using hamelinports::ListenerSlot;
using hamelinports::ScopedListener;
ListenerSlot& bridgeAkaProvider(Bridge*);
ListenerSlot& bridgeRegListener(Bridge*);
ListenerSlot& bridgeCallListener(Bridge*);
ListenerSlot& bridgeIncomingCallListener(Bridge*);
ListenerSlot& bridgeSmsListener(Bridge*);
std::mutex&   bridgeLastMtPaiMu(Bridge*);
std::string&  bridgeLastMtPai(Bridge*);
std::string&  bridgeLastMtCallId(Bridge*);

/* --------------------------------------------------------------------- *
 * JNI globals (cached at JNI_OnLoad — immutable for the process life)
 *
 * Per-slot mutable state — Java listener jobjects, last-MT PAI/Call-Id
 * — lives on the per-slot Bridge instance (see class Bridge below).
 * --------------------------------------------------------------------- */

JavaVM*   gJvm                  = nullptr;
hamelinports::AkaResultIds gAkaIds;
/* Listener method IDs, from the interfaces; written once in JNI_OnLoad. */
hamelinports::ListenerMethodIds gIds;

/* Cached state from the most recent successful AKA round, used by
 * later requests (Security-Verify on INVITE/MESSAGE etc.). */
struct AkaCache {
    resip::Data res;
    /* The 401's Security-Server mechanisms as received; Security-Verify
     * mirrors them (TS 24.229 §5.1.1.5.1, RFC 3329 §2.3.1). */
    std::vector<resip::Token> securityVerify;
    int         pcscfPortS = 0;       /* P-CSCF's port-s, for Route on REGISTER 2 */
};

/* Per-call/per-request data that Java pushes down to the decorator.
 * Held by reference; lifetime tied to the Bridge singleton. */
struct PaniCache {
    /* P-Access-Network-Info: 3GPP-E-UTRAN-FDD;utran-cell-id-3gpp=...
     * Java refreshes this before each outbound INVITE/MESSAGE on
     * cellular IMS. */
    resip::Data utranCellId3gpp;
    /* P-Access-Network-Info: IEEE-802.11;i-wlan-node-id=<MAC-no-colons>
     * Java refreshes this before each outbound INVITE/MESSAGE on
     * Wi-Fi Calling (TS 24.229 §7.2A.4). Mutually exclusive with
     * utranCellId3gpp — setting one clears the other so the
     * decorator never emits a PANI that doesn't match the bound
     * underlying access. */
    resip::Data iWlanNodeId;
};

/* Security-Client value the decorator stamps on REGISTER. The profile's
 * decorator and its per-message clones share it, so a refresh can offer new
 * parameters (TS 33.203 §7.4) without rebuilding the profile; the decorator
 * reads it on the stack thread, a refresh request sets it on another. */
class RegisterSecurityClient {
public:
    explicit RegisterSecurityClient(const resip::Data& registrationOffer)
        : mRegistrationOffer(registrationOffer), mCurrent(registrationOffer) {}

    resip::Data current() const {
        std::lock_guard<std::mutex> g(mMu);
        return mCurrent;
    }

    /** The offer of the next REGISTERs; empty restores the registration's offer. */
    void offer(const resip::Data& value) {
        std::lock_guard<std::mutex> g(mMu);
        mCurrent = value.empty() ? mRegistrationOffer : value;
    }

private:
    mutable std::mutex mMu;
    const resip::Data  mRegistrationOffer;
    resip::Data        mCurrent;
};

/* Wrap an IPv6 literal in brackets for use inside a SIP URI. reSIProcate's
 * URI parser splits on the first ':' to find the port, so a bare
 * "2a02:3018:0:25fc::3" becomes host="2a02" + garbage. RFC 3986 §3.2.2
 * requires "[...]" around an IPv6 literal in a URI authority. */
inline std::string formatHostForUri(const std::string& host) {
    if (host.find(':') == std::string::npos) return host;
    if (!host.empty() && host.front() == '[') return host;
    return "[" + host + "]";
}

/** Returns a JNIEnv* attached to the calling thread. */
JNIEnv* attachJni(bool* outAttached) {
    if (outAttached) *outAttached = false;
    if (!gJvm) return nullptr;
    JNIEnv* env = nullptr;
    int s = gJvm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6);
    if (s == JNI_OK) return env;
    if (s == JNI_EDETACHED) {
        if (gJvm->AttachCurrentThread(&env, nullptr) == JNI_OK) {
            if (outAttached) *outAttached = true;
            return env;
        }
    }
    return nullptr;
}

/* --------------------------------------------------------------------- *
 * Outbound message decorator.
 *
 * Per TS 33.203 / RFC 3329, every REGISTER carries:
 *   Proxy-Require: sec-agree
 *   Require:       sec-agree
 *   Supported:     sec-agree, gruu, path
 *   Security-Client: ipsec-3gpp; <UE's SPIs/ports/algorithms>
 *
 * The Security-Client value is configured at startRegister() time and a
 * refresh may replace it; Java owns the SPI/port choices (it allocated
 * them) so the value is pre-formatted on the Java side and we just splat
 * it in.
 *
 * Security-Verify is added by HamelinPortsImsAuthManager on REGISTER 2 (it
 * mutates origRequest directly); on subsequent IPsec-protected requests
 * (INVITE, MESSAGE, SUBSCRIBE), the decorator stamps it from the
 * AkaCache.
 *
 * NOTE: the Java SipClient evolved a long tail of additional headers
 * (PANI utran-cell-id, +g.3gpp.icsi-ref / mid-call / srvcc-* / video
 * Contact tags) that were added iteratively until calls worked. The
 * PoC never went back to verify which were actually required. Per
 * agreed plan, this decorator carries only the spec-mandated set; we
 * re-evaluate each additional header against a fresh wire diff.
 * --------------------------------------------------------------------- */

class ImsDecorator : public resip::MessageDecorator {
public:
    ImsDecorator(Bridge* bridge,
                 std::shared_ptr<RegisterSecurityClient> securityClient,
                 AkaCache& akaCache, PaniCache& paniCache,
                 unsigned int portCTransportKey, int portS)
        : mBridge(bridge),
          mSecurityClient(std::move(securityClient)),
          mAkaCache(akaCache), mPaniCache(paniCache),
          mPortCTransportKey(portCTransportKey), mPortS(portS) {}

    void decorateMessage(resip::SipMessage& msg,
                         const resip::Tuple& /*src*/,
                         const resip::Tuple& /*dst*/,
                         const resip::Data&  /*sigcompId*/) override {
        const bool isRequest = msg.isRequest();
        /* Proxy-Require, Require and Supported are REQUEST-ONLY
         * negotiation headers (RFC 3261 §20.29/20.32/20.37). Mavenir
         * SMSC's OMA-CPM stack treats their presence on a response as
         * a malformed ack — MT SMS retry queue never drains when they
         * leak onto a response. Guard each header on isRequest. */
        if (isRequest) {
            msg.header(resip::h_ProxyRequires).push_back(resip::Token("sec-agree"));
            msg.header(resip::h_Requires).push_back(resip::Token("sec-agree"));
            msg.header(resip::h_Supporteds).push_back(resip::Token("sec-agree"));
            msg.header(resip::h_Supporteds).push_back(resip::Token("gruu"));
            msg.header(resip::h_Supporteds).push_back(resip::Token("path"));
        }

        /* Stamp Max-Forwards: 70 on 200 OK responses to MT MESSAGE.
         * Per RFC 3261 §20.22 Max-Forwards is a request-only header,
         * but Mavenir apparently relies on it being echoed. Without
         * it our 200 OK to an MT MESSAGE is ignored for retry-queue
         * purposes. Add it unconditionally on responses. */
        if (!isRequest) {
            msg.remove(resip::h_MaxForwards);
            msg.header(resip::h_MaxForwards).value() = 70;
        }

        /* IMS convention: topmost Via sent-by port must be UE portS (the
         * listen port, e.g. 6200), NOT the outbound source port (portC,
         * 6201). Mavenir P-CSCF matches this against the registered
         * Contact port and returns 404 on mismatch. reSIProcate sets
         * Via from the transport's bound port — since our portC
         * transport is the outbound one, Via defaults to portC. Patch
         * the topmost Via's port here, after reSIProcate has composed
         * the message. */
        if (isRequest && mPortS > 0 && !msg.header(resip::h_Vias).empty()) {
            msg.header(resip::h_Vias).front().sentPort() = mPortS;
        }

        /* REGISTER Contact feature tags (RFC 5727 / RFC 3840 /
         * TS 24.229):
         *
         *   +g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel"
         *   video
         *   +g.3gpp.smsip
         *
         * Purposes:
         *  - icsi-ref advertises MMTel (RFC 5727 / TS 24.229) — without
         *    it some TAS deployments will not route INVITE to this UE.
         *  - video advertises video-media capability per RFC 3840;
         *    required for Phase C (video calling) to be picked.
         *  - smsip binds SMS-over-IP capability to this registration.
         *    Without it Mavenir drops MO MESSAGE to 404.
         *
         * Notably absent: srvcc-alerting / ps2cs-srvcc-orig-pre-alerting.
         * Those tags apply to in-dialog requests only (TS 24.237) and
         * are carried on INVITE Contact below, not REGISTER. */
        if (isRequest && msg.method() == resip::REGISTER &&
            msg.exists(resip::h_Contacts) &&
            !msg.header(resip::h_Contacts).empty()) {
            resip::NameAddr& contact = msg.header(resip::h_Contacts).front();
            const resip::ExtensionParameter pIcsi("+g.3gpp.icsi-ref");
            const resip::ExtensionParameter pVideo("video");
            const resip::ExtensionParameter pSmsip("+g.3gpp.smsip");
            if (!contact.exists(pIcsi)) {
                contact.param(pIcsi) =
                        "\"urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel\"";
            }
            if (!contact.exists(pVideo)) contact.param(pVideo) = "";
            if (!contact.exists(pSmsip)) contact.param(pSmsip) = "";
        }

        /* INVITE Contact: advertise MMTel + SRVCC capability per
         * RFC 5727 / RFC 3840 / TS 24.229 / TS 24.237:
         *   +g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel"
         *   +g.3gpp.mid-call
         *   +g.3gpp.srvcc-alerting
         *   +g.3gpp.ps2cs-srvcc-orig-pre-alerting
         * Without the srvcc-* tags the IMS-AS does not allocate an
         * Access Transfer Update Function reservation, so even though
         * the modem can do the LTE→GSM/UMTS radio handover, the IMS
         * leg is never prepared and SRVCC silently fails — see
         * 3GPP TS 23.216 §5.3, TS 24.237. Phase I.1 of the migration
         * plan. */
        if (isRequest && msg.method() == resip::INVITE &&
            msg.exists(resip::h_Contacts) &&
            !msg.header(resip::h_Contacts).empty()) {
            resip::NameAddr& contact = msg.header(resip::h_Contacts).front();
            const resip::ExtensionParameter pIcsi("+g.3gpp.icsi-ref");
            const resip::ExtensionParameter pMidCall("+g.3gpp.mid-call");
            const resip::ExtensionParameter pSrvccAlert("+g.3gpp.srvcc-alerting");
            const resip::ExtensionParameter pSrvccPre(
                    "+g.3gpp.ps2cs-srvcc-orig-pre-alerting");
            if (!contact.exists(pIcsi)) {
                /* RFC 5727: ICSI carried as quoted-string with a
                 * URN-encoded value. urn%3A = URL-encoded ":" */
                contact.param(pIcsi) =
                        "\"urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel\"";
            }
            if (!contact.exists(pMidCall))    contact.param(pMidCall) = "";
            if (!contact.exists(pSrvccAlert)) contact.param(pSrvccAlert) = "";
            if (!contact.exists(pSrvccPre))   contact.param(pSrvccPre) = "";
        }

        const resip::Data securityClient =
                (isRequest && msg.method() == resip::REGISTER && mSecurityClient)
                ? mSecurityClient->current() : resip::Data::Empty;
        if (!securityClient.empty()) {
            /* Security-Client is a comma-separated list of mechanisms.
             * Each mechanism is one Token. Push each separately so the
             * wire format is "mech1, mech2" rather than a single
             * malformed value. */
            std::string s(securityClient.data(), securityClient.size());
            size_t start = 0;
            while (start < s.size()) {
                size_t comma = s.find(',', start);
                size_t len = (comma == std::string::npos)
                        ? s.size() - start : comma - start;
                std::string oneMech = s.substr(start, len);
                size_t lo = oneMech.find_first_not_of(" \t");
                size_t hi = oneMech.find_last_not_of(" \t");
                if (lo != std::string::npos) {
                    oneMech = oneMech.substr(lo, hi - lo + 1);
                    resip::Token t;
                    resip::ParseBuffer pb(oneMech.data(), oneMech.size());
                    t.parse(pb);
                    msg.header(resip::h_SecurityClients).push_back(t);
                }
                if (comma == std::string::npos) break;
                start = comma + 1;
            }
        }

        /* Security-Verify on every IPsec-protected outbound request
         * EXCEPT REGISTER (the auth manager owns Security-Verify on
         * REGISTER 2 — it must match the request's Authorization). */
        if (isRequest && msg.method() != resip::REGISTER) {
            for (const resip::Token& mechanism : mAkaCache.securityVerify) {
                msg.header(resip::h_SecurityVerifies).push_back(mechanism);
            }
        }

        /* P-Access-Network-Info per TS 24.229. MMTel TAS uses this
         * for service-area authorization (proven required on
         * Telefonica DE — without it, MO calls route to the
         * announcement TAS as UNALLOCATED_NUMBER on cellular; on
         * Wi-Fi Calling the same INVITE silently drops if the access
         * type advertised here doesn't match the underlying network).
         * Java refreshes the cache before each outbound non-REGISTER.
         *
         * PANI must also be stamped on non-REGISTER RESPONSES
         * (e.g. the 200 OK returned to the SMSC's MT MESSAGE).
         * Without it on our 200 OK, the Mavenir/OMA-CPM SMSC does
         * not mark the MT as delivered and re-queues it endlessly.
         * Stamp on responses too, guarded on the same non-REGISTER
         * method filter.
         *
         * iWlanNodeId is checked first so callers that flipped to
         * Wi-Fi Calling get the IEEE-802.11 token even if the cellular
         * cache is still warm; setIwlanNodeIdForPani clears the
         * E-UTRAN field, but defensive priority here costs nothing. */
        if (msg.method() != resip::REGISTER) {
            if (!mPaniCache.iWlanNodeId.empty()) {
                resip::Token t("IEEE-802.11");
                const resip::ExtensionParameter pNodeId("i-wlan-node-id");
                t.param(pNodeId) = mPaniCache.iWlanNodeId;
                msg.header(resip::h_PAccessNetworkInfos).push_back(t);
            } else if (!mPaniCache.utranCellId3gpp.empty()) {
                resip::Token t("3GPP-E-UTRAN-FDD");
                const resip::ExtensionParameter pUtran("utran-cell-id-3gpp");
                t.param(pUtran) = mPaniCache.utranCellId3gpp;
                msg.header(resip::h_PAccessNetworkInfos).push_back(t);
            }
        }

        /* Stamp In-Reply-To on outbound RP-ACK MESSAGEs (recognised
         * by the request being a MESSAGE going to a captured
         * IP-SM-GW PAI). The body of an RP-ACK is just 2 bytes
         * (MTI=0x02 + RP-MR), so we use the routing target as the
         * cleanest disambiguator: any MESSAGE whose Request-URI
         * matches the most recent inbound MT's PAI is by definition
         * the SMS-layer ack of that MT and must reference its
         * Call-ID for IP-SM-GW state correlation. */
        if (isRequest && msg.method() == resip::MESSAGE) {
            std::string ruri;
            std::string mtCallId, mtPai;
            {
                std::lock_guard<std::mutex> g(bridgeLastMtPaiMu(mBridge));
                mtPai   = bridgeLastMtPai(mBridge);
                mtCallId = bridgeLastMtCallId(mBridge);
            }
            if (!mtPai.empty() && !mtCallId.empty()) {
                std::ostringstream oss;
                oss << msg.header(resip::h_RequestLine).uri();
                ruri = oss.str();
                if (ruri == mtPai) {
                    msg.header(resip::h_InReplyTo).value() = resip::Data(mtCallId);
                }
            }
        }
    }

    void rollbackMessage(resip::SipMessage& msg) override {
        msg.remove(resip::h_ProxyRequires);
        msg.remove(resip::h_Requires);
        msg.remove(resip::h_Supporteds);
        msg.remove(resip::h_SecurityClients);
        msg.remove(resip::h_SecurityVerifies);
        msg.remove(resip::h_PAccessNetworkInfos);
    }

    resip::MessageDecorator* clone() const override {
        return new ImsDecorator(*this);
    }

private:
    Bridge*      mBridge = nullptr;
    std::shared_ptr<RegisterSecurityClient> mSecurityClient;
    AkaCache&    mAkaCache;
    PaniCache&   mPaniCache;
    unsigned int mPortCTransportKey = 0;
    int          mPortS = 0;
};

/* --------------------------------------------------------------------- *
 * IMS auth manager. Handles AKAv1-MD5 challenges + REGISTER 2 retarget.
 * --------------------------------------------------------------------- */

class HamelinPortsImsAuthManager : public resip::ClientAuthManager {
public:
    HamelinPortsImsAuthManager(Bridge* bridge,
                          AkaCache& cache,
                          std::shared_ptr<RegisterSecurityClient> securityClient,
                          const std::string& pcscfHost,
                          unsigned int portCTransportKey)
        : mBridge(bridge), mCache(cache), mSecurityClient(std::move(securityClient)),
          mPcscfHost(pcscfHost), mPortCTransportKey(portCTransportKey) {}

    bool handle(resip::UserProfile& userProfile,
                resip::SipMessage&  origRequest,
                const resip::SipMessage& response) override {
        const int code = response.header(resip::h_StatusLine).statusCode();
        LOGI("AKA handle: entry code=%d hasWWW=%d", code,
             response.exists(resip::h_WWWAuthenticates) ? 1 : 0);
        if (code != 401 && code != 407) {
            LOGI("AKA handle: not 401/407, deferring to base");
            return resip::ClientAuthManager::handle(userProfile, origRequest, response);
        }
        if (!response.exists(resip::h_WWWAuthenticates)) {
            LOGI("AKA handle: no WWW-Authenticate, deferring to base");
            return resip::ClientAuthManager::handle(userProfile, origRequest, response);
        }

        const auto& www = response.header(resip::h_WWWAuthenticates).front();
        const bool hasAlg = www.exists(resip::p_algorithm);
        const std::string algStr = hasAlg ? www.param(resip::p_algorithm).c_str() : "";
        LOGI("AKA handle: hasAlg=%d alg=%s", hasAlg, algStr.c_str());
        if (!hasAlg || www.param(resip::p_algorithm) != "AKAv1-MD5") {
            LOGI("AKA handle: alg not AKAv1-MD5, deferring to base");
            return resip::ClientAuthManager::handle(userProfile, origRequest, response);
        }

        /* One-shot trial: refuse to run AKA twice per Bridge lifetime.
         * One AKA round = REGISTER 1 → 401 → REGISTER 2. If a second
         * 401 arrives we bail instead of looping a new AKA cycle (which
         * would spam the P-CSCF and burn carrier-side rate limits). */
        if (mAkaRounds.fetch_add(1) >= 1) {
            LOGE("AKA: refusing second AKA round (one-shot trial guard)");
            return false;
        }

        try {
            return doAkaAuth(userProfile, origRequest, response, www);
        } catch (const std::exception& e) {
            LOGE("AKA auth threw: %s", e.what());
            return false;
        } catch (...) {
            LOGE("AKA auth threw unknown");
            return false;
        }
    }

private:
    bool doAkaAuth(resip::UserProfile& userProfile,
                   resip::SipMessage&  origRequest,
                   const resip::SipMessage& response,
                   const resip::Auth& www) {
        if (!www.exists(resip::p_nonce)) {
            LOGE("AKA: WWW-Authenticate missing nonce");
            return false;
        }
        const resip::Data nonceRaw = resip::Base64Coder::decode(
                www.param(resip::p_nonce));
        if (nonceRaw.size() < 32) {
            LOGE("AKA: nonce too short (%u)", (unsigned)nonceRaw.size());
            return false;
        }
        /* TS 33.203: nonce = base64(RAND || AUTN || serverdata) */

        /* The SAs use one Security-Server mechanism: the most preferred
         * one that matches our offer and carries SPIs and ports. */
        if (!response.exists(resip::h_SecurityServers) ||
            response.header(resip::h_SecurityServers).empty()) {
            LOGE("AKA: 401 missing Security-Server");
            return false;
        }
        const auto& securityServers = response.header(resip::h_SecurityServers);
        std::vector<std::string> serverMechanisms;
        for (const resip::Token& mechanism : securityServers) {
            const resip::Data text = resip::Data::from(mechanism);
            serverMechanisms.emplace_back(text.data(), text.size());
        }
        const std::vector<hamelinports::EspOffer> offered = hamelinports::offeredEsp(
                mSecurityClient ? std::string(mSecurityClient->current().c_str())
                                : std::string());
        hamelinports::EspChoice chosen;
        std::vector<std::string> notes;
        const bool haveChoice =
                hamelinports::chooseEspMechanism(serverMechanisms, offered, &chosen, &notes);
        for (const std::string& note : notes) {
            LOGI("Security-Server %s", note.c_str());
        }
        if (!haveChoice) {
            LOGE("AKA: no usable Security-Server mechanism among %zu (offered %zu)",
                 serverMechanisms.size(), offered.size());
            return false;
        }
        const std::string& alg = chosen.alg;
        const uint32_t serverSpiC = chosen.spiC;
        const uint32_t serverSpiS = chosen.spiS;
        const int serverPortC = chosen.portC;
        const int serverPortS = chosen.portS;
        LOGI("Security-Server #%zu of %zu: alg=%s spi-c=%u spi-s=%u port-c=%d port-s=%d",
             chosen.index, serverMechanisms.size(), alg.c_str(), serverSpiC, serverSpiS,
             serverPortC, serverPortS);

        /* JNI upcall: Java runs USIM AKA AND installs the kernel xfrm
         * policies for the four SAs (TS 33.203 §7.4) before returning. */
        if (!bridgeAkaProvider(mBridge).isSet() || !gIds.authChallenge) {
            LOGE("AKA: no provider registered");
            return false;
        }
        bool attached = false;
        JNIEnv* env = attachJni(&attached);
        if (!env) {
            LOGE("AKA: failed to attach JNI");
            return false;
        }

        jbyteArray jRand = env->NewByteArray(16);
        jbyteArray jAutn = env->NewByteArray(16);
        env->SetByteArrayRegion(jRand, 0, 16, (const jbyte*)nonceRaw.data());
        env->SetByteArrayRegion(jAutn, 0, 16, (const jbyte*)(nonceRaw.data() + 16));
        jstring jAlg = env->NewStringUTF(alg.c_str());

        jobject jResult = nullptr;
        {
            ScopedListener provider(env, bridgeAkaProvider(mBridge));
            if (provider) {
                jResult = env->CallObjectMethod(
                        provider.get(), gIds.authChallenge,
                        jRand, jAutn,
                        (jlong)serverSpiC, (jlong)serverSpiS,
                        (jint)serverPortC, (jint)serverPortS,
                        jAlg);
            }
        }

        env->DeleteLocalRef(jRand);
        env->DeleteLocalRef(jAutn);
        env->DeleteLocalRef(jAlg);

        if (env->ExceptionCheck()) {
            env->ExceptionDescribe();
            env->ExceptionClear();
            if (attached) gJvm->DetachCurrentThread();
            LOGE("AKA: provider threw");
            return false;
        }
        if (!jResult) {
            if (attached) gJvm->DetachCurrentThread();
            LOGE("AKA: provider returned null");
            return false;
        }

        jbyteArray jRes = (jbyteArray)env->GetObjectField(jResult, gAkaIds.res);
        env->DeleteLocalRef(jResult);
        if (!jRes) {
            if (attached) gJvm->DetachCurrentThread();
            LOGE("AKA: result missing res");
            return false;
        }
        jsize resLen = env->GetArrayLength(jRes);
        std::vector<char> resBuf(resLen);
        env->GetByteArrayRegion(jRes, 0, resLen, (jbyte*)resBuf.data());
        env->DeleteLocalRef(jRes);
        if (attached) gJvm->DetachCurrentThread();

        const resip::Data res(resBuf.data(), resBuf.size());

        /* Compute the digest with RES as password. AKAv1-MD5 doesn't
         * carry qop or nonce-count per RFC 3310 §3.1, so cnonce/qop/nc
         * stay empty. */
        resip::Auth authHeader;
        const resip::Data& impi =
                userProfile.getDigestCredential(www.param(resip::p_realm)).user;
        resip::Helper::makeChallengeResponseAuth(
                origRequest,
                impi, res, www,
                resip::Data::Empty,        /* cnonce */
                resip::Data::Empty,        /* qop */
                resip::Data::Empty,        /* ncString */
                authHeader);
        authHeader.param(resip::p_algorithm) = "AKAv1-MD5";

        origRequest.header(resip::h_Authorizations).clear();
        origRequest.header(resip::h_Authorizations).push_back(authHeader);

        /* Security-Verify mirrors the whole Security-Server list as received,
         * so the P-CSCF can detect a bidding-down attack (TS 24.229
         * §5.1.1.5.1, RFC 3329 §2.3.1). The tokens were never modified, so
         * they encode their received text. Stash for non-REGISTER
         * decoration too. */
        std::vector<resip::Token> securityVerify;
        origRequest.header(resip::h_SecurityVerifies).clear();
        for (const resip::Token& mechanism : securityServers) {
            securityVerify.push_back(mechanism);
            origRequest.header(resip::h_SecurityVerifies).push_back(mechanism);
        }
        mCache.res = res;
        mCache.securityVerify = std::move(securityVerify);
        mCache.pcscfPortS = serverPortS;

        /* Bump CSeq for REGISTER 2. reSIProcate's base
         * ClientAuthManager::handle() auto-increments CSeq on
         * challenge-response. Our override does the AKA work but
         * doesn't call the base, so we must do this explicitly —
         * otherwise the server sees two REGISTERs with identical CSeq
         * and rejects with 403. */
        origRequest.header(resip::h_CSeq).sequence()++;

        /* Re-target ROUND 2 onto the IPsec-protected port-pair —
         * REGISTER ONLY. INVITE/MESSAGE are already routed via the
         * IPsec port pair (the Service-Route from the REGISTER 200
         * already goes through pcscf:port-s); for those, just leave
         * the existing route alone and let DUM retry on the same
         * connection. */
        if (origRequest.method() == resip::REGISTER) {
            /* transport=tcp pins all in-dialog routing to TCP; see the
             * setOutboundProxy comment in start() for the full reason. */
            std::string pcscfUri = std::string("sip:") + formatHostForUri(mPcscfHost) + ":" +
                                   std::to_string(serverPortS) + ";transport=tcp;lr";
            resip::NameAddr newRoute{resip::Data(pcscfUri)};
            origRequest.header(resip::h_Routes).clear();
            origRequest.header(resip::h_Routes).push_front(newRoute);

            /* DUM's sendUsingOutboundIfAppropriate uses the profile's
             * outbound proxy URI as the actual TCP destination (line
             * ~1165 in DialogUsageManager.cxx), BYPASSING any Route
             * header. Our profile currently points at :5060 from
             * startRegister. Update it to the IPsec port so REGISTER 2
             * opens a connection to port-s, matching the xfrm out-policy. */
            userProfile.setOutboundProxy(resip::Uri(resip::Data(pcscfUri)));

            /* Pin REGISTER 2 to the portC transport so the source port
             * is UE portC (not ephemeral) and the xfrm (portC↔port-s)
             * policy matches, producing an ESP-wrapped TCP SYN. */
            if (mPortCTransportKey != 0) {
                resip::Tuple dst(resip::Data(mPcscfHost), serverPortS, resip::TCP);
                dst.mTransportKey = mPortCTransportKey;
                origRequest.setDestination(dst);
                LOGI("AKA: REGISTER 2 destination pinned to portC transport key=%u "
                     "dst=[%s]:%d", mPortCTransportKey, mPcscfHost.c_str(), serverPortS);
            }
            LOGI("AKA: REGISTER round 2 retargeted to %s (outbound-proxy updated)",
                 pcscfUri.c_str());
        } else {
            LOGI("AKA: re-auth on %s — no route change",
                 resip::getMethodName(origRequest.method()).c_str());
        }
        return true;
    }

    Bridge*          mBridge = nullptr;
    AkaCache&        mCache;
    std::shared_ptr<RegisterSecurityClient> mSecurityClient;
    std::string      mPcscfHost;
    unsigned int     mPortCTransportKey = 0;
    std::atomic<int> mAkaRounds{0};
};

/* --------------------------------------------------------------------- *
 * Diagnostic fragments for the SMS and registration log lines. Identities
 * are masked (sip_log_redact.h): no phone number, IMSI, user part or UE
 * address reaches the log.
 * --------------------------------------------------------------------- */

/** " Warning=… Reason=… P-Debug-Info=…" of a message, or " no Warning/Reason/P-Debug-Info". */
std::string diagHeaders(const resip::SipMessage& m) {
    static const resip::ExtensionHeader kPDebugInfo("P-Debug-Info");
    std::string out;
    auto add = [&out](const char* name, const std::string& value) {
        out += std::string(" ") + name + "=\"" + hamelinports::scrubIdentities(value) + "\"";
    };
    try {
        if (m.exists(resip::h_Warnings)) {
            for (const auto& w : m.header(resip::h_Warnings)) {
                std::stringstream s;
                w.encode(s);
                add("Warning", s.str());
            }
        }
        if (m.exists(resip::h_Reasons)) {
            for (const auto& r : m.header(resip::h_Reasons)) {
                std::stringstream s;
                r.encode(s);
                add("Reason", s.str());
            }
        }
        if (m.exists(kPDebugInfo)) {
            for (const auto& v : m.header(kPDebugInfo)) {
                add("P-Debug-Info", v.value().c_str());
            }
        }
    } catch (const std::exception& e) {
        out += std::string(" (headers unreadable: ") + e.what() + ")";
    }
    return out.empty() ? " no Warning/Reason/P-Debug-Info" : out;
}

/** Scheme, host and port of the first P-Asserted-Identity, without its user part; "none" if absent. */
std::string paiHost(const resip::SipMessage& m) {
    try {
        if (!m.exists(resip::h_PAssertedIdentities) || m.header(resip::h_PAssertedIdentities).empty()) {
            return "none";
        }
        const resip::Uri& u = m.header(resip::h_PAssertedIdentities).front().uri();
        return hamelinports::uriHostOnly(u.scheme().c_str(), u.host().c_str(), u.port());
    } catch (const std::exception&) {
        return "unreadable";
    }
}

/** "N: #1 sip:*@v6:5060 smsip expires=3600 | #2 …" for the Contacts of a REGISTER 200 OK. */
std::string maskedContacts(const resip::SipMessage& m) {
    try {
        if (!m.exists(resip::h_Contacts)) return "0";
        const auto& contacts = m.header(resip::h_Contacts);
        std::string out = std::to_string(contacts.size());
        int i = 0;
        for (const auto& c : contacts) {
            std::ostringstream encoded;  /* searched for the feature tag, never logged */
            encoded << c;
            const bool smsip = encoded.str().find("+g.3gpp.smsip") != std::string::npos;
            const int expires = c.exists(resip::p_expires) ? (int)c.param(resip::p_expires) : -1;
            ++i;
            out += (i == 1 ? ": " : " | ") + hamelinports::maskedContact(i,
                    c.uri().scheme().c_str(), c.uri().host().c_str(), c.uri().port(), smsip, expires);
        }
        return out;
    } catch (const std::exception& e) {
        return std::string("unreadable (") + e.what() + ")";
    }
}

/* --------------------------------------------------------------------- *
 * Minimal ClientRegistrationHandler — logs lifecycle to logcat.
 * DUM throws from makeRegistration if no handler is set.
 * --------------------------------------------------------------------- */

class HamelinPortsRegHandler : public resip::ClientRegistrationHandler {
public:
    /** Bridge owning this handler. Set during Bridge construction so
     *  upcalls can find the slot-specific listener jobjects. */
    Bridge* mBridge = nullptr;
    /** Bridge sets this to receive the public identity on each 200 OK. */
    std::function<void(const std::string&)> onPublicIdentity;
    /** Bridge sets this so {@code nativeRefreshRegister} and
     *  {@code nativeRemoveRegistration} have a handle to act on. Valid
     *  between first 200 OK and onRemoved/onFailure. */
    std::function<void(resip::ClientRegistrationHandle)> onHandle;
    /** Bridge sets this to report the Expires we negotiated with the
     *  P-CSCF; Java schedules the renewal from it. */
    std::function<void(int)> onExpiresReported;

    void onSuccess(resip::ClientRegistrationHandle h,
                   const resip::SipMessage& response) override {
        const int code = response.header(resip::h_StatusLine).statusCode();
        LOGI("REGISTER onSuccess: %d %s", code,
             response.header(resip::h_StatusLine).reason().c_str());

        /* Capture the handle for the Java-driven refresh: DUM's own
         * refresh timer runs on CLOCK_MONOTONIC and stops in suspend. */
        if (onHandle) onHandle(h);

        /* Negotiated Expires — Contact[0].expires param if present,
         * else the top-level Expires header, else 0 (Java then uses
         * its requested value). */
        int negotiatedExpires = 0;
        try {
            if (response.exists(resip::h_Contacts)
                && !response.header(resip::h_Contacts).empty()) {
                const resip::NameAddr& c = response.header(resip::h_Contacts).front();
                if (c.exists(resip::p_expires)) {
                    negotiatedExpires = c.param(resip::p_expires);
                }
            }
            if (negotiatedExpires == 0
                && response.exists(resip::h_Expires)) {
                negotiatedExpires = response.header(resip::h_Expires).value();
            }
        } catch (...) {}
        LOGI("REGISTER negotiated Expires: %d s", negotiatedExpires);
        /* Every binding the network holds for us, e.g. one left from another access. */
        LOGI("REGISTER %d contacts=%s", code, maskedContacts(response).c_str());
        if (onExpiresReported) onExpiresReported(negotiatedExpires);

        /* Extract the first P-Associated-URI. Host part is the
         * carrier's public domain (e.g. telefonica.de) — different
         * from the home domain (ims.mnc003.mcc262.3gppnetwork.org).
         * MESSAGE / INVITE From + P-Preferred-Identity MUST be this
         * form (not the IMPU), otherwise the P-CSCF returns 404. */
        std::string associatedUri;
        if (response.exists(resip::h_PAssociatedUris) &&
            !response.header(resip::h_PAssociatedUris).empty()) {
            std::ostringstream ss;
            ss << response.header(resip::h_PAssociatedUris).front().uri();
            associatedUri = ss.str();
            if (onPublicIdentity) onPublicIdentity(associatedUri);
        }
        upcallRegistered(associatedUri);
    }
    void onFailure(resip::ClientRegistrationHandle h,
                   const resip::SipMessage& response) override {
        const int code = response.header(resip::h_StatusLine).statusCode();
        const std::string reason =
                response.header(resip::h_StatusLine).reason().c_str();
        /* Retry-After is an unsigned integer of seconds (RFC 3261
         * §20.33). RFC 3261 §21.5.4 describes its role on 503: the
         * server indicates when the request may be retried. Forward
         * the raw value; the Java controller applies the 3GPP TS
         * 24.229 §4.2A wait and §5.1.1.4 reregistration policy. */
        int retryAfterSec = 0;
        try {
            if (response.exists(resip::h_RetryAfter)) {
                retryAfterSec = (int)response.header(resip::h_RetryAfter).value();
            }
        } catch (...) {}
        /* False for a response the transaction layer made up itself
         * (Timer F 408, transport failure 503): no packet came back. */
        const bool fromWire = response.isFromWire();
        LOGE("REGISTER onFailure: %d %s retryAfter=%d fromWire=%d",
             code, reason.c_str(), retryAfterSec, fromWire ? 1 : 0);
        logFailureCause(response);
        upcallDeregistered(code, reason, retryAfterSec, fromWire);
    }
    /** The binding is gone: a de-REGISTER ended (after its onFailure, if it
     *  failed), or the network answered a REGISTER with Expires 0. */
    void onRemoved(resip::ClientRegistrationHandle h,
                   const resip::SipMessage& response) override {
        const int code = response.isResponse()
                ? response.header(resip::h_StatusLine).statusCode() : 0;
        LOGI("REGISTER onRemoved: %d fromWire=%d", code, response.isFromWire() ? 1 : 0);
        upcallRemoved(code, response.isFromWire());
    }
    int onRequestRetry(resip::ClientRegistrationHandle h,
                       int retrySeconds,
                       const resip::SipMessage& response) override {
        LOGI("REGISTER onRequestRetry in %d s", retrySeconds);
        return -1;
    }
    /** A queued refresh found its registration gone: report it as a
     *  failure so Java registers fresh instead of waiting for an outcome. */
    void onRefreshNotSent() {
        LOGW("refreshRegister: registration handle no longer valid");
        upcallDeregistered(0, "refresh not sent", 0, false);
    }
    /** A queued de-REGISTER could not be sent (no live registration, or
     *  DUM refused it): Java stops at once instead of waiting it out. */
    void onRemoveNotSent(const char* why) {
        LOGW("removeRegistration: de-REGISTER not sent: %s", why);
        upcallRemoved(0, false);
    }

private:
    /** Logs the Warning and Reason headers of a failed REGISTER: the
     *  network's stated cause of the 503s on refresh. They carry no
     *  credentials (those travel in WWW-Authenticate/Authorization). */
    static void logFailureCause(const resip::SipMessage& response) {
        try {
            if (response.exists(resip::h_Warnings)) {
                for (const auto& w : response.header(resip::h_Warnings)) {
                    std::stringstream ws;
                    w.encode(ws);
                    LOGW("REGISTER failure Warning: %s", ws.str().c_str());
                }
            }
            if (response.exists(resip::h_Reasons)) {
                for (const auto& r : response.header(resip::h_Reasons)) {
                    std::stringstream rs;
                    r.encode(rs);
                    LOGW("REGISTER failure Reason: %s", rs.str().c_str());
                }
            }
        } catch (const std::exception& e) {
            LOGW("REGISTER failure cause unreadable: %s", e.what());
        }
    }

    void upcallRegistered(const std::string& associatedUri) {
        if (!bridgeRegListener(mBridge).isSet() || !gIds.registered) return;
        bool attached = false;
        JNIEnv* env = attachJni(&attached);
        if (!env) return;
        {
            ScopedListener listener(env, bridgeRegListener(mBridge));
            if (listener) {
                jstring jAu = env->NewStringUTF(associatedUri.c_str());
                env->CallVoidMethod(listener.get(), gIds.registered, jAu);
                env->DeleteLocalRef(jAu);
            }
        }
        if (env->ExceptionCheck()) { env->ExceptionDescribe(); env->ExceptionClear(); }
        if (attached) gJvm->DetachCurrentThread();
    }
    void upcallDeregistered(int code, const std::string& reason,
                            int retryAfterSec, bool fromWire) {
        if (!bridgeRegListener(mBridge).isSet() || !gIds.deregistered) return;
        bool attached = false;
        JNIEnv* env = attachJni(&attached);
        if (!env) return;
        {
            ScopedListener listener(env, bridgeRegListener(mBridge));
            if (listener) {
                jstring jr = env->NewStringUTF(reason.c_str());
                env->CallVoidMethod(listener.get(), gIds.deregistered,
                                    (jint)code, jr, (jint)retryAfterSec,
                                    fromWire ? JNI_TRUE : JNI_FALSE);
                env->DeleteLocalRef(jr);
            }
        }
        if (env->ExceptionCheck()) { env->ExceptionDescribe(); env->ExceptionClear(); }
        if (attached) gJvm->DetachCurrentThread();
    }
    void upcallRemoved(int code, bool fromWire) {
        if (!bridgeRegListener(mBridge).isSet() || !gIds.removed) return;
        bool attached = false;
        JNIEnv* env = attachJni(&attached);
        if (!env) return;
        {
            ScopedListener listener(env, bridgeRegListener(mBridge));
            if (listener) {
                env->CallVoidMethod(listener.get(), gIds.removed, (jint)code,
                                    fromWire ? JNI_TRUE : JNI_FALSE);
            }
        }
        if (env->ExceptionCheck()) { env->ExceptionDescribe(); env->ExceptionClear(); }
        if (attached) gJvm->DetachCurrentThread();
    }
};

/* Runs ClientRegistration::requestRefresh on the DUM thread. A handle is
 * only safe to dereference there; DUM is not thread-safe. */
class RegistrationRefreshCommand : public resip::DumCommandAdapter {
public:
    RegistrationRefreshCommand(resip::ClientRegistrationHandle handle,
                               HamelinPortsRegHandler* regHandler)
        : mHandle(handle), mRegHandler(regHandler) {}

    void executeCommand() override {
        if (mHandle.isValid()) {
            mHandle->requestRefresh();
        } else {
            mRegHandler->onRefreshNotSent();
        }
    }

    EncodeStream& encodeBrief(EncodeStream& strm) const override {
        return strm << "RegistrationRefreshCommand";
    }

private:
    resip::ClientRegistrationHandle mHandle;
    HamelinPortsRegHandler* mRegHandler;
};

/* Runs ClientRegistration::removeMyBindings on the DUM thread: the
 * de-REGISTER reuses the registration's request, so it carries its route,
 * Authorization and Security-Verify and leaves through the SA like a
 * refresh. stopRegisteringWhenDone ends the registration with the answer
 * (onRemoved, after onFailure if it failed) and arms no retry. */
class RegistrationRemoveCommand : public resip::DumCommandAdapter {
public:
    RegistrationRemoveCommand(resip::ClientRegistrationHandle handle,
                              HamelinPortsRegHandler* regHandler)
        : mHandle(handle), mRegHandler(regHandler) {}

    void executeCommand() override {
        if (!mHandle.isValid()) {
            mRegHandler->onRemoveNotSent("registration handle no longer valid");
            return;
        }
        /* Throws if a removal is already running or queued, or there is
         * no binding of ours to remove. */
        try {
            mHandle->removeMyBindings(/*stopRegisteringWhenDone=*/true);
        } catch (const std::exception& e) {
            mRegHandler->onRemoveNotSent(e.what());
        } catch (...) {
            mRegHandler->onRemoveNotSent("unknown exception");
        }
    }

    EncodeStream& encodeBrief(EncodeStream& strm) const override {
        return strm << "RegistrationRemoveCommand";
    }

private:
    resip::ClientRegistrationHandle mHandle;
    HamelinPortsRegHandler* mRegHandler;
};

/* --------------------------------------------------------------------- *
 * InviteSessionHandler — drives the MO call lifecycle. Most pure-virtual
 * overrides are no-ops; we only react to provisional/connected/failure/
 * terminated/answer (the path needed for an outbound call to ring,
 * connect, and either be ended by us or the remote).
 * --------------------------------------------------------------------- */

/* State belongs to the INVITE set, including forks surviving local hangup.
 * DUM owns the object; every access runs on its processing thread. */
std::shared_ptr<ListenerSlot> snapshotCallListener(Bridge* bridge) {
    bool attached = false;
    JNIEnv* env = attachJni(&attached);
    if (!env) return nullptr;
    auto snapshot = std::shared_ptr<ListenerSlot>(new ListenerSlot, [](ListenerSlot* slot) {
        bool attached = false;
        JNIEnv* env = attachJni(&attached);
        if (env) slot->set(env, nullptr);
        delete slot;
        if (attached) gJvm->DetachCurrentThread();
    });
    {
        ScopedListener current(env, bridgeCallListener(bridge));
        if (current) snapshot->set(env, current.get());
    }
    if (env->ExceptionCheck()) env->ExceptionClear();
    if (attached) gJvm->DetachCurrentThread();
    return snapshot->isSet() ? snapshot : nullptr;
}

class OutgoingCallDialogSet : public resip::AppDialogSet {
public:
    OutgoingCallDialogSet(resip::DialogUsageManager& dum,
                          std::shared_ptr<ListenerSlot> listener)
        : resip::AppDialogSet(dum), listener(std::move(listener)) {}
    const std::shared_ptr<ListenerSlot> listener;
    bool locallyEnded = false;
    bool connected = false;
    resip::ClientInviteSessionHandle winner;
};

struct OutgoingCallConfig {
    std::string pcscfHost;
    unsigned int transportKey;
    int pcscfPort;
    std::shared_ptr<resip::MasterProfile> profile;
};

class CallControlCommand : public resip::DumCommandAdapter {
public:
    explicit CallControlCommand(std::function<void()> action)
        : mAction(std::move(action)) {}
    void executeCommand() override { mAction(); }
    EncodeStream& encodeBrief(EncodeStream& strm) const override {
        return strm << "CallControlCommand";
    }
private:
    std::function<void()> mAction;
};

class HamelinPortsInviteHandler : public resip::InviteSessionHandler {
public:
    HamelinPortsInviteHandler() = default;

    /** Bridge owning this handler. Set during Bridge construction so
     *  upcalls reach the right slot's call/incoming-call listeners. */
    Bridge* mBridge = nullptr;

    void beginOutgoing(OutgoingCallDialogSet& dialogSet) {
        std::lock_guard<std::mutex> g(mMu);
        mOutgoing = dialogSet.getHandle();
        mActive = resip::ClientInviteSessionHandle::NotValid();
    }

    void endOutgoing() {
        resip::AppDialogSetHandle set;
        resip::ClientInviteSessionHandle active;
        bool connected;
        {
            std::lock_guard<std::mutex> g(mMu);
            set = mOutgoing;
            if (!set.isValid()) return;
            auto* call = static_cast<OutgoingCallDialogSet*>(set.get());
            if (call->locallyEnded) return;
            call->locallyEnded = true;
            connected = call->connected;
            active = mActive;
        }
        // Ending one early dialog sends BYE; ending its set sends CANCEL.
        if (connected && active.isValid()) active->end();
        else set->end();
    }

    void callSetupFailed(const ListenerSlot& listener) {
        upcall(gIds.callFailure, 500, "Call setup failed", &listener);
    }

    resip::ClientInviteSessionHandle takeActive() {
        std::lock_guard<std::mutex> g(mMu);
        return mActive;
    }

    /** Drop the stored handle so a later takeActive() returns
     *  NotValid(). Called on Bridge teardown — the DialogUsageManager
     *  and its HandleManager are about to be destroyed, so any
     *  stored handle would dereference freed memory on isValid(). */
    void clearActive() {
        std::lock_guard<std::mutex> g(mMu);
        mActive = resip::ClientInviteSessionHandle::NotValid();
        mOutgoing = resip::AppDialogSetHandle::NotValid();
        mServerByCallId.clear();
    }

    /** Look up a live ServerInviteSession by Call-ID. Used by the
     *  Java-side accept/reject/progress paths to find the handle
     *  recorded in onNewSession(server). Returns NotValid() if no
     *  match — the upcalls must tolerate that (e.g. after a race
     *  where the remote CANCEL'd between notify and accept). */
    resip::ServerInviteSessionHandle takeServer(const std::string& callId) {
        std::lock_guard<std::mutex> g(mMu);
        auto it = mServerByCallId.find(callId);
        return (it != mServerByCallId.end())
                ? it->second : resip::ServerInviteSessionHandle::NotValid();
    }

    void dropServer(const std::string& callId) {
        std::lock_guard<std::mutex> g(mMu);
        mServerByCallId.erase(callId);
    }

private:
    const ListenerSlot& listenerFor(resip::AppDialogSetHandle set) {
        static const ListenerSlot empty;
        if (!set.isValid()) return empty;
        auto* call = dynamic_cast<OutgoingCallDialogSet*>(set.get());
        return call ? *call->listener : bridgeCallListener(mBridge);
    }

    void upcall(jmethodID m, int code, const std::string& reason,
                const ListenerSlot* selected = nullptr) {
        const auto& slot = selected ? *selected : bridgeCallListener(mBridge);
        if (!slot.isSet() || !m) return;
        bool attached = false;
        JNIEnv* env = attachJni(&attached);
        if (!env) return;
        {
            ScopedListener listener(env, slot);
            if (listener) {
                jstring jr = env->NewStringUTF(reason.c_str());
                env->CallVoidMethod(listener.get(), m, (jint)code, jr);
                env->DeleteLocalRef(jr);
            }
        }
        if (env->ExceptionCheck()) { env->ExceptionDescribe(); env->ExceptionClear(); }
        if (attached) gJvm->DetachCurrentThread();
    }

public:
    void onNewSession(resip::ClientInviteSessionHandle h,
                      resip::InviteSession::OfferAnswerType, const resip::SipMessage&) override {
        // A provisional fork must never replace the connected winner.
        LOGI("INVITE onNewSession (client)");
    }
    void onNewSession(resip::ServerInviteSessionHandle h,
                      resip::InviteSession::OfferAnswerType,
                      const resip::SipMessage& msg) override {
        /* Capture the ServerInviteSessionHandle keyed on Call-ID so
         * the Java side can later accept/reject/progress by Call-ID
         * without holding a C++ pointer. From/display extracted for
         * the framework's incoming-call UI. SDP parsing waits for
         * onOffer — at onNewSession time reSIProcate hasn't yet run
         * its SDP validation. */
        std::string callId;
        std::string fromUri;
        try {
            if (msg.exists(resip::h_CallId)) {
                callId = msg.header(resip::h_CallId).value().c_str();
            }
            if (msg.exists(resip::h_From)) {
                std::stringstream ss;
                msg.header(resip::h_From).uri().encode(ss);
                fromUri = ss.str();
            }
        } catch (...) {}
        LOGI("INVITE onNewSession (server) Call-ID=%s From=%s",
             callId.c_str(), fromUri.c_str());
        {
            std::lock_guard<std::mutex> g(mMu);
            if (!callId.empty()) mServerByCallId[callId] = h;
            mPendingIncomingCallId = callId;
            mPendingIncomingFromUri = fromUri;
        }
    }
    void onFailure(resip::ClientInviteSessionHandle h, const resip::SipMessage& msg) override {
        if (!h.isValid() || !shouldReportOutgoingTerminal(h->getSessionHandle())) return;
        const int code = msg.header(resip::h_StatusLine).statusCode();
        const std::string r = msg.header(resip::h_StatusLine).reason().c_str();
        LOGE("INVITE onFailure: %d %s", code, r.c_str());
        upcall(gIds.callFailure, code, r, &listenerFor(h->getAppDialogSet()));
    }
    void onEarlyMedia(resip::ClientInviteSessionHandle, const resip::SipMessage&,
                      const resip::SdpContents&) override {
        LOGI("INVITE onEarlyMedia");
    }
    void onProvisional(resip::ClientInviteSessionHandle h, const resip::SipMessage& msg) override {
        if (!isCurrentOutgoing(h)) return;
        const int code = msg.header(resip::h_StatusLine).statusCode();
        const std::string r = msg.header(resip::h_StatusLine).reason().c_str();
        LOGI("INVITE onProvisional: %d %s", code, r.c_str());
        upcall(gIds.callProvisional, code, r, &listenerFor(h->getAppDialogSet()));
    }
    void onConnected(resip::ClientInviteSessionHandle h, const resip::SipMessage& msg) override {
        const int code = msg.header(resip::h_StatusLine).statusCode();
        LOGI("INVITE onConnected (client): %d", code);
        bool accept;
        {
            std::lock_guard<std::mutex> g(mMu);
            auto set = h->getAppDialogSet();
            auto* call = set.isValid() ? dynamic_cast<OutgoingCallDialogSet*>(set.get()) : nullptr;
            accept = call && set == mOutgoing && !call->locallyEnded
                    && (!call->connected || mActive == h);
            if (accept) {
                call->connected = true;
                call->winner = h;
                mActive = h;
            }
        }
        if (!accept) {
            h->end();  // ACK is handled by DUM; dispose any late accepted fork.
            return;
        }
        try {
            if (msg.exists(resip::h_SessionExpires)) {
                std::stringstream ss;
                msg.header(resip::h_SessionExpires).encode(ss);
                LOGI("INVITE 200 OK Session-Expires: %s", ss.str().c_str());
            } else {
                LOGI("INVITE 200 OK has NO Session-Expires header");
            }
            if (msg.exists(resip::h_MinSE)) {
                LOGI("INVITE 200 OK Min-SE: %d",
                     (int)msg.header(resip::h_MinSE).value());
            }
            if (msg.exists(resip::h_Requires)) {
                std::stringstream ss;
                for (const auto& t : msg.header(resip::h_Requires)) {
                    ss << t.value().c_str() << " ";
                }
                LOGI("INVITE 200 OK Require: %s", ss.str().c_str());
            }
            if (msg.exists(resip::h_Supporteds)) {
                std::stringstream ss;
                for (const auto& t : msg.header(resip::h_Supporteds)) {
                    ss << t.value().c_str() << " ";
                }
                LOGI("INVITE 200 OK Supported: %s", ss.str().c_str());
            }
        } catch (const std::exception& e) {
            LOGE("onConnected dump failed: %s", e.what());
        }
        upcall(gIds.callConnected, code, "", &listenerFor(h->getAppDialogSet()));
    }
    void onConnected(resip::InviteSessionHandle h, const resip::SipMessage&) override {
        /* SERVER side: DUM fires this synchronously inside accept(200),
         * when our 200 OK is sent, not when the ACK arrives (that is
         * onConnectedConfirmed). The MO side uses the ClientInviteSession
         * overload; here we cover MT and route the "call-is-up" event to
         * the same upcall so the Java MT session starts media. */
        if (!h->getAppDialogSet().isValid()) return;
        LOGI("INVITE onConnected (server side: 200 OK sent)");
        upcall(gIds.callConnected, 200, "");
    }
    void onTerminated(resip::InviteSessionHandle h,
                      resip::InviteSessionHandler::TerminatedReason reason,
                      const resip::SipMessage* msg) override {
        auto set = h->getAppDialogSet();
        if (!set.isValid()) return;
        if (dynamic_cast<OutgoingCallDialogSet*>(set.get())) {
            if (!shouldReportOutgoingTerminal(h)) return;
            {
                std::lock_guard<std::mutex> g(mMu);
                if (set == mOutgoing) mActive = resip::ClientInviteSessionHandle::NotValid();
            }
            // Old sets own their listener; never clear a newer call or MT state.
            upcall(gIds.callTerminated, (int)reason, "", &listenerFor(set));
            return;
        }
        LOGI("INVITE onTerminated reason=%d", (int)reason);
        if (msg != nullptr) {
            try {
                std::stringstream ss;
                msg->encodeBrief(ss);
                LOGI("INVITE onTerminated msg brief: %s", ss.str().c_str());
                if (msg->exists(resip::h_Reasons)) {
                    for (const auto& r : msg->header(resip::h_Reasons)) {
                        std::stringstream rs;
                        r.encode(rs);
                        LOGI("INVITE onTerminated Reason: %s", rs.str().c_str());
                    }
                }
            } catch (const std::exception& e) {
                LOGE("INVITE onTerminated dump failed: %s", e.what());
            }
        }
        std::string cancelledCallId;
        bool wasMt = false;
        {
            std::lock_guard<std::mutex> g(mMu);
            mActive = resip::ClientInviteSessionHandle::NotValid();
            /* MT side: on terminate, drop the Call-ID → server-handle
             * entry so a subsequent accept/reject on a stale Call-ID
             * returns NotValid cleanly. If msg is non-null we can
             * pull the Call-ID from it; otherwise clear the pending
             * incoming state since no accept will come now. */
            if (msg != nullptr) {
                try {
                    if (msg->exists(resip::h_CallId)) {
                        std::string cid =
                                msg->header(resip::h_CallId).value().c_str();
                        if (mServerByCallId.count(cid) > 0) {
                            wasMt = true;
                            cancelledCallId = cid;
                        }
                        mServerByCallId.erase(cid);
                        if (mPendingIncomingCallId == cid) {
                            mPendingIncomingCallId.clear();
                            mPendingIncomingFromUri.clear();
                        }
                    }
                } catch (...) {}
            } else {
                /* No msg means a local teardown without a wire event
                 * — safest is to drop all server entries (we track
                 *   only one MT at a time anyway). */
                if (!mServerByCallId.empty()) {
                    wasMt = true;
                    cancelledCallId = mServerByCallId.begin()->first;
                }
                mServerByCallId.clear();
                mPendingIncomingCallId.clear();
                mPendingIncomingFromUri.clear();
            }
        }
        /* MT pre-accept CANCEL / BYE: framework still thinks the
         * session is ringing. Fire onIncomingCancelled so Java can
         * callSessionTerminated, releasing the ring and updating
         * Telecom state. Attaching to the MO listener upcall
         * (gIds.callTerminated) would not route because MT doesn't
         * install a CallSessionListener until accept(). */
        if (wasMt && bridgeIncomingCallListener(mBridge).isSet() && gIds.incomingCancelled) {
            bool attached = false;
            JNIEnv* env = attachJni(&attached);
            if (env) {
                {
                    ScopedListener listener(env, bridgeIncomingCallListener(mBridge));
                    if (listener) {
                        jstring jCid = env->NewStringUTF(cancelledCallId.c_str());
                        env->CallVoidMethod(listener.get(),
                                gIds.incomingCancelled, jCid, (jint)reason);
                        env->DeleteLocalRef(jCid);
                    }
                }
                if (env->ExceptionCheck()) {
                    env->ExceptionDescribe();
                    env->ExceptionClear();
                }
                if (attached) gJvm->DetachCurrentThread();
            }
        }
        upcall(gIds.callTerminated, (int)reason, "", &listenerFor(h->getAppDialogSet()));
    }
    void onForkDestroyed(resip::ClientInviteSessionHandle) override {}
    void onRedirected(resip::ClientInviteSessionHandle, const resip::SipMessage&) override {}
    void onAnswer(resip::InviteSessionHandle h, const resip::SipMessage&,
                  const resip::SdpContents& sdp) override {
        auto set = h->getAppDialogSet();
        if (!set.isValid()) return;
        if (dynamic_cast<OutgoingCallDialogSet*>(set.get())) {
            std::lock_guard<std::mutex> g(mMu);
            auto* call = static_cast<OutgoingCallDialogSet*>(set.get());
            if (set != mOutgoing || call->locallyEnded || (call->connected
                    && (!mActive.isValid() || mActive.getId() != h.getId()))) return;
        }
        LOGI("INVITE onAnswer (remote SDP received)");

        /* Walk the session's m-lines once. Audio fields drive the
         * AMR-WB session (C.1 baseline); video fields — if present
         * and accepted (port > 0) — drive a second SESSION_TYPE_VIDEO
         * imsmedia session (C.2). Everything is logged so tcpdump
         * captures can be cross-checked against our parser. */
        std::string audioIp, videoIp;
        int audioPort = 0, audioRtcpPort = 0, audioPt = -1, audioRate = 0;
        int videoPort = 0, videoRtcpPort = 0, videoPt = -1, videoRate = 0;
        std::string audioCodec, audioFmtp;
        std::string videoCodec, videoFmtp;

        const auto& session = sdp.session();
        for (const auto& m : session.media()) {
            const std::string mname(m.name().c_str());
            int mport = m.port();
            int mrtcp = m.firstRtcpPort();
            std::string mip;
            const auto conns = m.getConnections();
            if (!conns.empty()) mip = conns.front().getAddress().c_str();
            if (mname == "audio") {
                audioIp = mip; audioPort = mport; audioRtcpPort = mrtcp;
                for (const auto& c : m.codecs()) {
                    const std::string n(c.getName().c_str());
                    if (n == "telephone-event") continue;
                    audioPt    = c.payloadType();
                    audioRate  = c.getRate();
                    audioCodec = n;
                    audioFmtp  = c.parameters().c_str();
                    break;
                }
                LOGI("onAnswer m=audio port=%d rtcp=%d pt=%d %s/%d fmtp=[%s]",
                     audioPort, audioRtcpPort, audioPt,
                     audioCodec.c_str(), audioRate, audioFmtp.c_str());
            } else if (mname == "video") {
                videoIp = mip; videoPort = mport; videoRtcpPort = mrtcp;
                const auto& codecs = m.codecs();
                if (!codecs.empty()) {
                    const auto& c = codecs.front();
                    videoPt    = c.payloadType();
                    videoRate  = c.getRate();
                    videoCodec = c.getName().c_str();
                    videoFmtp  = c.parameters().c_str();
                }
                /* port=0 means "video rejected by remote" per
                 * RFC 3264 §6.1. Keep the parsed values so Java
                 * can log "video rejected" distinctively. */
                LOGI("onAnswer m=video port=%d rtcp=%d pt=%d %s/%d fmtp=[%s]%s",
                     videoPort, videoRtcpPort, videoPt,
                     videoCodec.c_str(), videoRate, videoFmtp.c_str(),
                     (videoPort == 0) ? " (REJECTED)" : "");
            } else {
                LOGI("onAnswer m=%s (ignored, port=%d)", mname.c_str(), mport);
            }
        }

        if (audioPt < 0 || audioPort == 0 || audioIp.empty()) {
            LOGE("onAnswer: SDP missing audio info (pt=%d port=%d ip=%s)",
                 audioPt, audioPort, audioIp.c_str());
            return;
        }

        if (!listenerFor(h->getAppDialogSet()).isSet() || !gIds.callAnswer) return;
        bool attached = false;
        JNIEnv* env = attachJni(&attached);
        if (!env) return;

        {  /* one listener reference for both upcalls, released before the detach */
        ScopedListener listener(env, listenerFor(h->getAppDialogSet()));
        /* Audio upcall — unchanged signature for compatibility. */
        if (listener) {
            jstring jIp    = env->NewStringUTF(audioIp.c_str());
            jstring jName  = env->NewStringUTF(audioCodec.c_str());
            jstring jFmtp  = env->NewStringUTF(audioFmtp.c_str());
            env->CallVoidMethod(listener.get(), gIds.callAnswer,
                                jIp, (jint)audioPort, (jint)audioRtcpPort,
                                (jint)audioPt, (jint)audioRate, jName, jFmtp);
            env->DeleteLocalRef(jIp);
            env->DeleteLocalRef(jName);
            env->DeleteLocalRef(jFmtp);
            if (env->ExceptionCheck()) { env->ExceptionDescribe(); env->ExceptionClear(); }
        }

        /* Video upcall — only when a video m-line was offered AND
         * accepted. */
        if (listener && videoPort > 0 && gIds.callAnswerVideo) {
            const std::string& vip = videoIp.empty() ? audioIp : videoIp;
            jstring jIp    = env->NewStringUTF(vip.c_str());
            jstring jName  = env->NewStringUTF(videoCodec.c_str());
            jstring jFmtp  = env->NewStringUTF(videoFmtp.c_str());
            env->CallVoidMethod(listener.get(), gIds.callAnswerVideo,
                                jIp, (jint)videoPort, (jint)videoRtcpPort,
                                (jint)videoPt, (jint)videoRate, jName, jFmtp);
            env->DeleteLocalRef(jIp);
            env->DeleteLocalRef(jName);
            env->DeleteLocalRef(jFmtp);
            if (env->ExceptionCheck()) { env->ExceptionDescribe(); env->ExceptionClear(); }
        }
        }

        if (attached) gJvm->DetachCurrentThread();
    }
    void onOffer(resip::InviteSessionHandle h, const resip::SipMessage& msg,
                 const resip::SdpContents& sdp) override {
        /* Two callers: (a) initial MT INVITE with SDP offer (UAS,
         * mPendingIncomingCallId set); (b) mid-call re-INVITE with
         * new SDP offer (UAC, pending slot empty, existing session
         * in ReceivedReinvite state). Distinguish by the pending
         * field. */
        std::string callId, fromUri;
        bool isReinvite = false;
        {
            std::lock_guard<std::mutex> g(mMu);
            callId = mPendingIncomingCallId;
            fromUri = mPendingIncomingFromUri;
            /* Leave the pending fields populated — accept/reject
             * still need them for logging. Cleared on terminate. */
        }
        if (callId.empty()) {
            /* Client-side session receiving an offer = mid-call
             * re-INVITE. Extract Call-ID from the SIP message for
             * logging; proceed to parse + upcall as a session-
             * modify. */
            isReinvite = true;
            try {
                if (msg.exists(resip::h_CallId))
                    callId = msg.header(resip::h_CallId).value().c_str();
            } catch (...) {}
            LOGI("onOffer: mid-call re-INVITE on Call-ID=%s", callId.c_str());
        }

        /* Audio and (optionally) video extracted from the incoming
         * SDP offer. We prefer AMR-WB on audio; video is whatever
         * codec the remote listed first (typically H.264 Baseline
         * per GSMA PRD IR.94) — we mirror it in the SDP answer. */
        std::string audioIp, videoIp;
        int audioPort = 0, audioRtcpPort = 0, audioPt = -1, audioRate = 0;
        int videoPort = 0, videoRtcpPort = 0, videoPt = -1, videoRate = 0;
        std::string audioCodec, audioFmtp;
        std::string videoCodec, videoFmtp;
        int fbPt = -1, fbRate = 0;       /* audio fallback if no AMR-WB */
        std::string fbName, fbFmtp;

        const auto& session = sdp.session();
        for (const auto& m : session.media()) {
            const std::string mname(m.name().c_str());
            int mport = m.port();
            int mrtcp = m.firstRtcpPort();
            std::string mip;
            const auto conns = m.getConnections();
            if (!conns.empty()) mip = conns.front().getAddress().c_str();

            if (mname == "audio") {
                audioIp = mip; audioPort = mport; audioRtcpPort = mrtcp;
                for (const auto& c : m.codecs()) {
                    const std::string n(c.getName().c_str());
                    if (n == "telephone-event") continue;
                    if (n == "AMR-WB") {
                        audioPt    = c.payloadType();
                        audioRate  = c.getRate();
                        audioCodec = n;
                        audioFmtp  = c.parameters().c_str();
                        break;
                    }
                    if (fbPt < 0) {
                        fbPt   = c.payloadType();
                        fbRate = c.getRate();
                        fbName = n;
                        fbFmtp = c.parameters().c_str();
                    }
                }
                if (audioPt < 0 && fbPt >= 0) {
                    audioPt    = fbPt;
                    audioRate  = fbRate;
                    audioCodec = fbName;
                    audioFmtp  = fbFmtp;
                }
                LOGI("MT onOffer m=audio port=%d rtcp=%d pt=%d %s/%d fmtp=[%s]",
                     audioPort, audioRtcpPort, audioPt,
                     audioCodec.c_str(), audioRate, audioFmtp.c_str());
            } else if (mname == "video") {
                videoIp = mip; videoPort = mport; videoRtcpPort = mrtcp;
                const auto& codecs = m.codecs();
                if (!codecs.empty()) {
                    const auto& c = codecs.front();
                    videoPt    = c.payloadType();
                    videoRate  = c.getRate();
                    videoCodec = c.getName().c_str();
                    videoFmtp  = c.parameters().c_str();
                }
                LOGI("MT onOffer m=video port=%d rtcp=%d pt=%d %s/%d fmtp=[%s]",
                     videoPort, videoRtcpPort, videoPt,
                     videoCodec.c_str(), videoRate, videoFmtp.c_str());
            } else {
                LOGI("MT onOffer m=%s (ignored, port=%d)", mname.c_str(), mport);
            }
        }

        if (audioPt < 0 || audioPort == 0 || audioIp.empty()) {
            LOGE("onOffer: SDP missing audio info (pt=%d port=%d ip=%s) reinvite=%d",
                 audioPt, audioPort, audioIp.c_str(), (int)isReinvite);
            return;
        }
        LOGI("%s onOffer: callId=%s from=%s audio=%s:%d video=%s:%d",
             isReinvite ? "RE-INVITE" : "MT",
             callId.c_str(), fromUri.c_str(),
             audioIp.c_str(), audioPort,
             videoIp.empty() ? audioIp.c_str() : videoIp.c_str(), videoPort);

        /* Re-INVITE dispatch: notify the MO call-session listener via
         * a dedicated upcall; it'll build an SDP answer and call
         * provideReinviteAnswer back into us. We pass BOTH audio and
         * video params in one call so Java has the complete new
         * offer shape in one hop. */
        if (isReinvite) {
            if (!listenerFor(h->getAppDialogSet()).isSet() || !gIds.callRemoteReinvite) {
                LOGW("re-INVITE: no listener wired — rejecting implicitly (ignored)");
                return;
            }
            bool reattached = false;
            JNIEnv* re = attachJni(&reattached);
            if (!re) return;
            {
                ScopedListener listener(re, listenerFor(h->getAppDialogSet()));
                if (listener) {
                    jstring jAIp     = re->NewStringUTF(audioIp.c_str());
                    jstring jACodec  = re->NewStringUTF(audioCodec.c_str());
                    jstring jAFmtp   = re->NewStringUTF(audioFmtp.c_str());
                    const std::string& vip = videoIp.empty() ? audioIp : videoIp;
                    jstring jVIp     = re->NewStringUTF(vip.c_str());
                    jstring jVCodec  = re->NewStringUTF(videoCodec.c_str());
                    jstring jVFmtp   = re->NewStringUTF(videoFmtp.c_str());
                    re->CallVoidMethod(listener.get(), gIds.callRemoteReinvite,
                                       jAIp, (jint)audioPort, (jint)audioRtcpPort,
                                       (jint)audioPt, (jint)audioRate, jACodec, jAFmtp,
                                       jVIp, (jint)videoPort, (jint)videoRtcpPort,
                                       (jint)videoPt, (jint)videoRate, jVCodec, jVFmtp);
                    re->DeleteLocalRef(jAIp);
                    re->DeleteLocalRef(jACodec);
                    re->DeleteLocalRef(jAFmtp);
                    re->DeleteLocalRef(jVIp);
                    re->DeleteLocalRef(jVCodec);
                    re->DeleteLocalRef(jVFmtp);
                }
            }
            if (re->ExceptionCheck()) { re->ExceptionDescribe(); re->ExceptionClear(); }
            if (reattached) gJvm->DetachCurrentThread();
            return;
        }

        if (!bridgeIncomingCallListener(mBridge).isSet() || !gIds.incomingInvite) return;
        bool attached = false;
        JNIEnv* env = attachJni(&attached);
        if (!env) return;

        {  /* one listener reference for both upcalls, released before the detach */
        ScopedListener listener(env, bridgeIncomingCallListener(mBridge));
        /* Audio upcall — unchanged signature. */
        if (listener) {
            jstring jCallId = env->NewStringUTF(callId.c_str());
            jstring jFrom   = env->NewStringUTF(fromUri.c_str());
            jstring jIp     = env->NewStringUTF(audioIp.c_str());
            jstring jCodec  = env->NewStringUTF(audioCodec.c_str());
            jstring jFmtp   = env->NewStringUTF(audioFmtp.c_str());
            env->CallVoidMethod(listener.get(), gIds.incomingInvite,
                                jCallId, jFrom, jIp,
                                (jint)audioPort, (jint)audioRtcpPort,
                                (jint)audioPt, (jint)audioRate,
                                jCodec, jFmtp);
            env->DeleteLocalRef(jCallId);
            env->DeleteLocalRef(jFrom);
            env->DeleteLocalRef(jIp);
            env->DeleteLocalRef(jCodec);
            env->DeleteLocalRef(jFmtp);
            if (env->ExceptionCheck()) { env->ExceptionDescribe(); env->ExceptionClear(); }
        }

        /* Video upcall — only fires when a video m-line with port>0
         * was offered. Sent *after* the audio upcall so Java has the
         * session already created via onIncomingInvite before
         * receiving the video annex. */
        if (listener && videoPort > 0 && gIds.incomingInviteVideo) {
            const std::string& vip = videoIp.empty() ? audioIp : videoIp;
            jstring jCallId = env->NewStringUTF(callId.c_str());
            jstring jIp     = env->NewStringUTF(vip.c_str());
            jstring jCodec  = env->NewStringUTF(videoCodec.c_str());
            jstring jFmtp   = env->NewStringUTF(videoFmtp.c_str());
            env->CallVoidMethod(listener.get(), gIds.incomingInviteVideo,
                                jCallId, jIp,
                                (jint)videoPort, (jint)videoRtcpPort,
                                (jint)videoPt, (jint)videoRate,
                                jCodec, jFmtp);
            env->DeleteLocalRef(jCallId);
            env->DeleteLocalRef(jIp);
            env->DeleteLocalRef(jCodec);
            env->DeleteLocalRef(jFmtp);
            if (env->ExceptionCheck()) { env->ExceptionDescribe(); env->ExceptionClear(); }
        }
        }

        if (attached) gJvm->DetachCurrentThread();
    }
    void onOfferRequired(resip::InviteSessionHandle, const resip::SipMessage&) override {}
    void onOfferRejected(resip::InviteSessionHandle, const resip::SipMessage*) override {}
    void onInfo(resip::InviteSessionHandle, const resip::SipMessage&) override {}
    void onInfoSuccess(resip::InviteSessionHandle, const resip::SipMessage&) override {}
    void onInfoFailure(resip::InviteSessionHandle, const resip::SipMessage&) override {}
    void onMessage(resip::InviteSessionHandle, const resip::SipMessage&) override {}
    void onMessageSuccess(resip::InviteSessionHandle, const resip::SipMessage&) override {}
    void onMessageFailure(resip::InviteSessionHandle, const resip::SipMessage&) override {}
    void onRefer(resip::InviteSessionHandle, resip::ServerSubscriptionHandle,
                 const resip::SipMessage&) override {}
    void onReferNoSub(resip::InviteSessionHandle, const resip::SipMessage&) override {}
    void onReferRejected(resip::InviteSessionHandle, const resip::SipMessage&) override {}
    void onReferAccepted(resip::InviteSessionHandle, resip::ClientSubscriptionHandle,
                         const resip::SipMessage&) override {}

private:
    std::mutex                       mMu;
    resip::ClientInviteSessionHandle mActive;
    resip::AppDialogSetHandle mOutgoing;

    bool isCurrentOutgoing(resip::ClientInviteSessionHandle h) {
        std::lock_guard<std::mutex> g(mMu);
        if (!h.isValid()) return false;
        auto set = h->getAppDialogSet();
        if (!set.isValid()) return false;
        auto* call = dynamic_cast<OutgoingCallDialogSet*>(set.get());
        return call && set == mOutgoing && !call->locallyEnded
                && (!call->connected || (mActive.isValid() && mActive == h));
    }

    bool shouldReportOutgoingTerminal(resip::InviteSessionHandle h) {
        std::lock_guard<std::mutex> g(mMu);
        if (!h.isValid()) return false;
        auto set = h->getAppDialogSet();
        if (!set.isValid()) return false;
        auto* call = dynamic_cast<OutgoingCallDialogSet*>(set.get());
        return call && (!call->connected || (call->winner.isValid()
                && call->winner.getId() == h.getId()));
    }
    /* Active server-side sessions, keyed by Call-ID. Writen in
     * onNewSession(server), read by Java accept/reject/progress
     * via takeServer(). Erased in onTerminated when the session
     * ends. */
    std::unordered_map<std::string,
            resip::ServerInviteSessionHandle> mServerByCallId;
    /* Call-ID + From of the most-recent INVITE for which
     * onOffer hasn't fired yet — used to correlate the deferred
     * SDP parsing in onOffer with the session identity captured
     * at onNewSession. Only one MT can be pending-offer at a time
     * (single-call assumption). */
    std::string                      mPendingIncomingCallId;
    std::string                      mPendingIncomingFromUri;
};

/* --------------------------------------------------------------------- *
 * SMS-over-IMS handler. SIP MESSAGE both directions:
 *   MO: ClientPagerMessage::page() with OctetContents body, fires
 *       onSuccess on 202 Accepted (and our follow-on RP-ACK in the
 *       inbound MESSAGE) or onFailure.
 *   MT: ServerPagerMessage::onMessageArrived — body bytes get pushed
 *       up to Java via the SmsListener for RP-DATA unwrapping.
 * --------------------------------------------------------------------- */

/* --------------------------------------------------------------------- *
 * reg-event subscription handler. We don't consume the reginfo payload;
 * the point of the SUBSCRIBE is to mark the UE as fully "online" with
 * the S-CSCF so MO MESSAGE / INVITE stop returning 404 on Mavenir
 * networks. Minimal stubs; just log lifecycle transitions.
 * --------------------------------------------------------------------- */
class HamelinPortsSubHandler : public resip::ClientSubscriptionHandler {
public:
    void onNewSubscription(resip::ClientSubscriptionHandle,
                           const resip::SipMessage& notify) override {
        LOGI("SUBSCRIBE reg: first NOTIFY received");
    }
    /* reSIProcate contract (SubscriptionHandler.hxx:18): every
     * onUpdateFoo MUST be followed by acceptUpdate() or rejectUpdate()
     * on the handle — until that call, the NOTIFY 200 OK is NOT
     * emitted. Without the ack the S-CSCF considers the reg-event
     * subscription half-open and can reject subsequent service
     * requests (suspected cause of MO MESSAGE 404 on this network). */
    void onUpdatePending(resip::ClientSubscriptionHandle h,
                        const resip::SipMessage& notify, bool /*outOfOrder*/) override {
        LOGI("SUBSCRIBE reg: update pending -> acceptUpdate");
        h->acceptUpdate();
    }
    void onUpdateActive(resip::ClientSubscriptionHandle h,
                       const resip::SipMessage& notify, bool /*outOfOrder*/) override {
        LOGI("SUBSCRIBE reg: update active -> acceptUpdate");
        h->acceptUpdate();
    }
    void onUpdateExtension(resip::ClientSubscriptionHandle h,
                          const resip::SipMessage& notify, bool /*outOfOrder*/) override {
        LOGI("SUBSCRIBE reg: update extension -> acceptUpdate");
        h->acceptUpdate();
    }
    int onRequestRetry(resip::ClientSubscriptionHandle,
                      int retrySeconds, const resip::SipMessage& /*notify*/) override {
        LOGI("SUBSCRIBE reg: retry in %d s", retrySeconds);
        return -1;  /* don't retry */
    }
    void onTerminated(resip::ClientSubscriptionHandle,
                     const resip::SipMessage* msg) override {
        int code = 0;
        if (msg && msg->isResponse()) {
            code = msg->header(resip::h_StatusLine).statusCode();
        }
        LOGI("SUBSCRIBE reg: terminated (code=%d)", code);
    }
};

class HamelinPortsSmsHandler : public resip::ClientPagerMessageHandler,
                          public resip::ServerPagerMessageHandler {
public:
    /** Bridge owning this handler. Set during Bridge construction so
     *  upcalls reach the right slot's SMS listener and write the
     *  per-Bridge lastMtPai/lastMtCallId fields. */
    Bridge* mBridge = nullptr;

    void onSuccess(resip::ClientPagerMessageHandle, const resip::SipMessage& msg) override {
        const int code = msg.header(resip::h_StatusLine).statusCode();
        LOGI("SMS onSuccess: %d PAI=%s%s", code, paiHost(msg).c_str(), diagHeaders(msg).c_str());
        upcall(gIds.smsSendSuccess, code, "");
    }
    void onFailure(resip::ClientPagerMessageHandle, const resip::SipMessage& msg,
                   std::unique_ptr<resip::Contents> contents) override {
        const int code = msg.header(resip::h_StatusLine).statusCode();
        const std::string r = msg.header(resip::h_StatusLine).reason().c_str();
        LOGE("SMS onFailure: %d %s PAI=%s%s", code, r.c_str(), paiHost(msg).c_str(),
             diagHeaders(msg).c_str());
        int rpMr = -1;
        if (contents) {
            const auto* octets = dynamic_cast<const resip::OctetContents*>(contents.get());
            const resip::Data& bytes = octets ? octets->octets() : contents->getBodyData();
            // Only an MO RP-DATA failure belongs to a pending framework send.
            if (bytes.size() >= 2 && static_cast<unsigned char>(bytes[0]) == 0) {
                rpMr = static_cast<unsigned char>(bytes[1]);
            }
        }
        upcall(gIds.smsSendFailure, code, r, rpMr);
    }
    void onMessageArrived(resip::ServerPagerMessageHandle h,
                          const resip::SipMessage& msg) override {
        LOGI("SMS onMessageArrived");

        /* Capture P-Asserted-Identity + Call-ID so Java's RP-ACK can
         * (a) target the exact SMSC instance and (b) carry an
         * In-Reply-To header referencing the inbound MT MESSAGE.
         * Mavenir's IP-SM-GW correlates UE-originated RP-ACKs to the
         * original MT transaction via In-Reply-To; without it the
         * IP-SM-GW returns 481 Call/Transaction Does Not Exist on
         * the second and subsequent RP-ACKs in the same registration
         * (the first one sometimes squeaks through against a cold
         * cache). With the correlator stamped, every RP-ACK is
         * unambiguous and the SMSC drains the queue cleanly. */
        {
            std::lock_guard<std::mutex> g(bridgeLastMtPaiMu(mBridge));
            bridgeLastMtPai(mBridge).clear();
            bridgeLastMtCallId(mBridge).clear();
            if (msg.exists(resip::h_PAssertedIdentities) &&
                !msg.header(resip::h_PAssertedIdentities).empty()) {
                std::ostringstream oss;
                oss << msg.header(resip::h_PAssertedIdentities).front().uri();
                bridgeLastMtPai(mBridge) = oss.str();
            }
            if (msg.exists(resip::h_CallId)) {
                bridgeLastMtCallId(mBridge) = msg.header(resip::h_CallId).value().c_str();
            }
            LOGI("MT PAI=%s Call-ID=%s",
                 bridgeLastMtPai(mBridge).c_str(), bridgeLastMtCallId(mBridge).c_str());
        }
        {
            /* The SMSC's answer to our MO comes as a MESSAGE whose Call-ID ends ":sm-submit-report". */
            static const std::string kSubmitReport = ":sm-submit-report";
            const std::string callId =
                    msg.exists(resip::h_CallId) ? msg.header(resip::h_CallId).value().c_str() : "";
            const bool submitReport = callId.size() >= kSubmitReport.size()
                    && callId.compare(callId.size() - kSubmitReport.size(), kSubmitReport.size(),
                                      kSubmitReport) == 0;
            LOGI("MT MESSAGE %s PAI=%s%s", submitReport ? "sm-submit-report" : "other",
                 paiHost(msg).c_str(), diagHeaders(msg).c_str());
        }

        const resip::Contents* body = msg.getContents();
        if (!body) {
            LOGE("incoming MESSAGE without body");
            h->acceptCommand(200);
            return;
        }
        const auto* oc = dynamic_cast<const resip::OctetContents*>(body);
        const resip::Data& bytes = oc ? oc->octets() : body->getBodyData();

        if (bridgeSmsListener(mBridge).isSet() && gIds.smsIncoming) {
            bool attached = false;
            JNIEnv* env = attachJni(&attached);
            if (env) {
                {
                    ScopedListener listener(env, bridgeSmsListener(mBridge));
                    if (listener) {
                        jbyteArray jArr = env->NewByteArray((jsize)bytes.size());
                        env->SetByteArrayRegion(jArr, 0, (jsize)bytes.size(),
                                                (const jbyte*)bytes.data());
                        env->CallVoidMethod(listener.get(), gIds.smsIncoming, jArr);
                        env->DeleteLocalRef(jArr);
                    }
                }
                if (env->ExceptionCheck()) { env->ExceptionDescribe(); env->ExceptionClear(); }
                if (attached) gJvm->DetachCurrentThread();
            }
        }

        /* Acknowledge the inbound MT MESSAGE at the SIP transport
         * layer. The separate RP-ACK at the SMS-over-IMS mapping
         * layer is sent from Java (HamelinPortsSmsImpl.handleMtRpData)
         * as a new out-of-dialog MESSAGE to the PAI. */
        h->acceptCommand(200);
    }

private:
    void upcall(jmethodID m, int code, const std::string& reason, int rpMr = -1) {
        if (!bridgeSmsListener(mBridge).isSet() || !m) return;
        bool attached = false;
        JNIEnv* env = attachJni(&attached);
        if (!env) return;
        {
            ScopedListener listener(env, bridgeSmsListener(mBridge));
            if (listener) {
                jstring jr = env->NewStringUTF(reason.c_str());
                if (m == gIds.smsSendFailure) {
                    env->CallVoidMethod(listener.get(), m, (jint)rpMr, (jint)code, jr);
                } else {
                    env->CallVoidMethod(listener.get(), m, (jint)code, jr);
                }
                env->DeleteLocalRef(jr);
            }
        }
        if (env->ExceptionCheck()) { env->ExceptionDescribe(); env->ExceptionClear(); }
        if (attached) gJvm->DetachCurrentThread();
    }
};

/* --------------------------------------------------------------------- *
 * Bridge — the singleton tying everything together.
 * --------------------------------------------------------------------- */

class Bridge {
public:
    /** Maximum number of physical slots a single device exposes. */
    static constexpr int kMaxSlots = kMaxSipSlots;

    /** Lookup-or-create the Bridge for {@code slot}. Returns nullptr on
     *  out-of-range. Lazily allocated on first use; never freed
     *  (process-lifetime), since the Java {@code HamelinPortsSipStack}
     *  instance holds a reference for as long as the IMS service runs. */
    static Bridge* instance(int slot) {
        if (slot < 0 || slot >= kMaxSlots) return nullptr;
        Bridge* b = sBridges[slot].load(std::memory_order_acquire);
        if (b) return b;
        std::lock_guard<std::mutex> g(sCtorMu);
        b = sBridges[slot].load(std::memory_order_relaxed);
        if (b) return b;
        b = new Bridge(slot);
        sBridges[slot].store(b, std::memory_order_release);
        return b;
    }

    /** Starts the stack with every SIP socket pinned to {@code net}. */
    bool start(net_handle_t net) {
        std::lock_guard<std::mutex> g(mMu);
        if (net == NETWORK_UNSPECIFIED) {
            LOGE("Bridge::start slot=%d refused: no IMS network", mSlotId);
            return false;
        }
        if (mStarted) {
            return gSipNetwork[mSlotId].load(std::memory_order_acquire) == net;
        }
        gSipNetwork[mSlotId].store(net, std::memory_order_release);
        LOGI("SIP sockets of slot=%d pin to netHandle=%llu", mSlotId,
             (unsigned long long)net);

        try {
            /* resip::Log::initialize is process-global; calling it twice
             * (once per slot) reconfigures the logger, last-writer-wins.
             * Once-guard so the first slot up wins and the second is a
             * no-op. */
            static std::once_flag sLogInitOnce;
            std::call_once(sLogInitOnce, [this]() {
                resip::Log::initialize(resip::Log::Cout,
                                       resip::Log::Info,
                                       "HamelinPortsIms:resip",
                                       *mAndroidLogger);
            });

            mStack = std::make_unique<resip::SipStack>(
                    nullptr, resip::DnsStub::EmptyNameserverList, nullptr,
                    /*stateless=*/false, kSipSocketHooks[mSlotId]);
            mDum   = std::make_unique<resip::DialogUsageManager>(*mStack);
            mProf  = std::make_shared<resip::MasterProfile>();
            mDum->setMasterProfile(mProf);

            /* RFC 4028 Session Timer. Offer `Session-Expires: 1800`
             * and `Supported: timer` on INVITE — without this Mavenir
             * TAS BYEs the call at ~30 s once media is up. Verified
             * end-to-end on 2026-04-22: hand-roll AND imsmedia engines
             * both lose the call at exactly 32 s with `BYE / 2 from
             * (wire)`, audio clean both ways up to the BYE — proving
             * the network's no-refresh timer is the culprit, not
             * anything in the media plane. setDefaultSessionTime() is
             * gated on >=90 s in InviteSessionCreator so 1800
             * satisfies that. */
            mProf->setDefaultSessionTime(1800);
            mProf->addSupportedOptionTag(resip::Token("timer"));

            /* Always wire the invite + SMS handlers — DUM throws from
             * makeInviteSession / makePagerMessage otherwise. */
            mDum->setInviteSessionHandler(&mInviteHandler);
            mDum->setClientPagerMessageHandler(&mSmsHandler);
            mDum->setServerPagerMessageHandler(&mSmsHandler);
            mDum->addClientSubscriptionHandler(resip::Data("reg"), &mSubHandler);

            /* Capture the public identity from REGISTER 200 OK's
             * P-Associated-URI, swap the profile's default From so
             * subsequent MESSAGE / INVITE carry the public identity,
             * and fire a reg-event SUBSCRIBE. The S-CSCF gates MO
             * MESSAGE / INVITE on the UE being subscribed to the
             * reg-event package (RFC 3680 / TS 24.229); without this
             * the Mavenir P-CSCF returns 404 for MO MESSAGE. */
            mRegHandler.onHandle = [this](resip::ClientRegistrationHandle h) {
                std::lock_guard<std::mutex> g(mMu);
                mRegHandleValid = h.isValid();
                mRegHandle = h;
            };
            mRegHandler.onExpiresReported = [this](int expires) {
                upcallExpiresReported(expires);
            };
            mRegHandler.onPublicIdentity = [this](const std::string& uri) {
                if (uri.empty()) return;
                mPublicIdentity = uri;
                try {
                    std::lock_guard<std::mutex> g(mMu);
                    if (mProf) {
                        mProf->setDefaultFrom(resip::NameAddr(resip::Data(uri)));
                        LOGI("public identity set for outbound From: %s",
                             maskUserPart(uri).c_str());
                    }
                    if (mDum && !mSubscribeFired) {
                        resip::NameAddr target{resip::Data(uri)};
                        auto sub = mDum->makeSubscription(
                                target, mProf, resip::Data("reg"));
                        if (sub) {
                            /* Large Expires so the reg-event
                             * subscription does not require frequent
                             * refreshes (RFC 3680 §3.3). */
                            sub->header(resip::h_Expires).value() = 600000;
                            /* Accept: application/reginfo+xml — per
                             * RFC 3680 what reg-event carries. */
                            resip::Mime mime("application", "reginfo+xml");
                            sub->header(resip::h_Accepts).clear();
                            sub->header(resip::h_Accepts).push_back(mime);

                            /* Pin to the portC transport so the TCP
                             * source port is UE portC and the xfrm
                             * out-policy ESP-wraps the SUBSCRIBE. Same
                             * pattern as sendSms. */
                            if (mPortCTransportKey != 0 && mAkaCache.pcscfPortS != 0) {
                                resip::Tuple dst(
                                        resip::Data(mPcscfHostForSends),
                                        mAkaCache.pcscfPortS, resip::TCP);
                                dst.mTransportKey = mPortCTransportKey;
                                sub->setDestination(dst);
                            }

                            mDum->send(sub);
                            mSubscribeFired = true;
                            LOGI("SUBSCRIBE reg fired for %s (portC-pinned)",
                                 maskUserPart(uri).c_str());
                        }
                    }
                } catch (const std::exception& e) {
                    LOGE("onPublicIdentity exception: %s", e.what());
                }
            };

            mStack->run();

            /* DUM needs its own processing loop. SipStack::run() only
             * drives the transport/transaction layers; the TU queue
             * (where responses land before being dispatched to
             * ClientRegistration/AuthManager/Dialog handlers) is drained
             * by DialogUsageManager::process(). Without this the 401
             * sits in the TU queue and our auth manager never runs. */
            mDumRun = true;
            mDumThread = std::thread([this]() {
                while (mDumRun.load()) {
                    try { mDum->process(100); }
                    catch (const std::exception& e) {
                        LOGE("DUM process threw: %s", e.what());
                    } catch (...) {
                        LOGE("DUM process threw unknown");
                    }
                }
            });

            mStarted = true;
            LOGI("Bridge started (no transport)");
            return true;
        } catch (const std::exception& e) {
            LOGE("Bridge::start threw: %s", e.what());
            tearDown();
            return false;
        } catch (...) {
            LOGE("Bridge::start threw unknown");
            tearDown();
            return false;
        }
    }

    void stop() {
        {
            std::lock_guard<std::mutex> g(mMu);
            if (!mStarted) return;
            mDumRun = false;
        }
        /* Join the DUM thread OUTSIDE the lock — process() may be
         * holding our mutex indirectly via decorator callbacks. */
        if (mDumThread.joinable()) {
            try { mDumThread.join(); } catch (...) {}
        }
        std::lock_guard<std::mutex> g(mMu);
        try {
            if (mStack) mStack->shutdownAndJoinThreads();
        } catch (...) {}
        tearDown();
        LOGI("Bridge stopped");
    }

    std::string status() const {
        std::lock_guard<std::mutex> g(mMu);
        if (!mStarted) return "stopped";
        std::string s = "started; transports=";
        s += std::to_string(mTransports.size());
        return s;
    }

    bool addSipTransports(const std::string& localIp, int portC, int portS) {
        std::lock_guard<std::mutex> g(mMu);
        if (!mStarted) {
            LOGE("addSipTransports: bridge not started");
            return false;
        }
        SipListenerCreation listeners;
        try {
            const resip::Data ipIface(localIp);
            const resip::IpVersion ipv =
                    (localIp.find(':') != std::string::npos) ? resip::V6 : resip::V4;

            resip::Transport* tC = mStack->addTransport(
                    resip::TCP, portC, ipv, resip::StunDisabled, ipIface);
            if (!tC) { LOGE("portC bind failed"); return false; }
            /* portC is our UE client port: every outbound TCP (REGISTER 2,
             * INVITE, MESSAGE over IPsec) must leave with source port =
             * portC so the kernel xfrm out-policy on (portC→port-s)
             * matches and ESP-wraps the packet. Without this, outbound
             * TCPs use ephemeral source ports and miss the xfrm policy. */
            if (auto* tcpC = dynamic_cast<resip::TcpBaseTransport*>(tC)) {
                tcpC->setOutgoingBindPort(true);
            }
            mTransports.push_back(tC->getKey());
            mPortCTransportKey = tC->getKey();
            LOGI("transport portC %s:%d key=%u (outgoing-bind)",
                 localIp.c_str(), portC, tC->getKey());

            resip::Transport* tS = mStack->addTransport(
                    resip::TCP, portS, ipv, resip::StunDisabled, ipIface);
            if (!tS) { LOGE("portS bind failed"); return false; }
            mTransports.push_back(tS->getKey());
            mUePortS = portS;
            mLocalIpForCallId = localIp;
            LOGI("transport portS %s:%d key=%u", localIp.c_str(), portS, tS->getKey());

            /* IMS Via convention: sent-by host:port in Via and Contact
             * must be the UE's PortS (listen port), regardless of which
             * port the outbound TCP came from. Otherwise the P-CSCF
             * can't correlate MT traffic back to us (it's also a
             * fingerprint some P-CSCFs reject on). Set via the profile's
             * OverrideHostAndPort so reSIProcate composes Via/Contact
             * from it instead of the outbound transport's bound port. */
            if (mProf) {
                std::string hp = std::string("sip:") + formatHostForUri(localIp) +
                                 ":" + std::to_string(portS);
                mProf->setOverrideHostAndPort(resip::Uri(resip::Data(hp)));
                LOGI("Via/Contact host:port overridden to %s", hp.c_str());
            }
            return true;
        } catch (const std::exception& e) {
            LOGE("addSipTransports threw: %s", e.what());
            return false;
        } catch (...) {
            LOGE("addSipTransports threw unknown");
            return false;
        }
    }

    bool startRegister(const std::string& impi,
                       const std::string& impuUri,
                       const std::string& domain,
                       int    expirySec,
                       const std::string& instanceId,
                       const std::string& pcscfHost,
                       int    pcscfCleartextPort,   /* 5060 for round 1 */
                       const std::string& securityClient) {
        std::lock_guard<std::mutex> g(mMu);
        if (!mStarted || !mDum) {
            LOGE("startRegister: bridge not started");
            return false;
        }
        try {
            mProf->setDefaultFrom(resip::NameAddr(resip::Data(impuUri)));
            mProf->setDigestCredential(resip::Data(domain),
                                       resip::Data(impi),
                                       resip::Data("AKA")); /* placeholder */
            mProf->setDefaultRegistrationTime(expirySec);
            mProf->setInstanceId(resip::Data(instanceId));
            /* Set a User-Agent the Mavenir P-CSCF accepts. Some
             * P-CSCFs gatekeep on the User-Agent string and reject
             * unknown ones with 404 on MESSAGE / INVITE. Until we
             * know exactly which substring the policy matches, use
             * a known-accepted value. */
            mProf->setUserAgent(resip::Data("SM-A515F-WI1 Samsung IMS 6.0"));

            /* No CRLF keepalive: the P-CSCF opens a new connection to
             * port-s for MT requests, so an idle flow need not be held
             * open, and every keepalive would wake the device. */

            /* Advertise the SIP methods we actually handle. Default is
             * "all methods" which emits an Allow list that omits MESSAGE
             * entirely (reSIProcate's default set: INVITE/ACK/CANCEL/
             * OPTIONS/BYE/UPDATE). The Mavenir P-CSCF returns 404 for
             * MESSAGE requests from a UA whose Allow doesn't advertise
             * MESSAGE. Clear + add only what we support. */
            mProf->clearSupportedMethods();
            mProf->addSupportedMethod(resip::REGISTER);
            mProf->addSupportedMethod(resip::INVITE);
            mProf->addSupportedMethod(resip::ACK);
            mProf->addSupportedMethod(resip::CANCEL);
            mProf->addSupportedMethod(resip::BYE);
            mProf->addSupportedMethod(resip::UPDATE);
            mProf->addSupportedMethod(resip::OPTIONS);
            mProf->addSupportedMethod(resip::MESSAGE);
            mProf->addSupportedMethod(resip::NOTIFY);
            mProf->addSupportedMethod(resip::SUBSCRIBE);
            mProf->addSupportedMethod(resip::PRACK);
            mProf->addSupportedMethod(resip::REFER);
            mProf->addSupportedMethod(resip::INFO);

            /* reg-event NOTIFY carries application/reginfo+xml. Without
             * this MIME in the profile's supported list, DUM rejects
             * the inbound NOTIFY with "Received an unsupported mime
             * type" and never dispatches onUpdateActive — which leaves
             * the reg-event subscription un-accepted and the S-CSCF
             * treats the UE as not-fully-subscribed (blocks MO SMS). */
            mProf->addSupportedMimeType(resip::NOTIFY,
                    resip::Mime("application", "reginfo+xml"));

            /* Incoming MESSAGE from the SMSC carries RP-DATA (MT SMS)
             * or the sm-submit-report that acknowledges our MO. Both
             * use Content-Type application/vnd.3gpp.sms. Without this
             * entry DUM returns 415 Unsupported Media Type and the
             * SMSC retries until it gives up. */
            mProf->addSupportedMimeType(resip::MESSAGE,
                    resip::Mime("application", "vnd.3gpp.sms"));

            /* REGISTER 1 cleartext target. transport=tcp is critical:
             * without it the URI defaults to UDP per RFC 3261 §19.1.1,
             * and reSIProcate's TransportSelector then can't find a
             * UDP transport (we only add TCP). It falls back to an
             * auto-created `port=0 TCP` transport with mOutgoing-
             * BindPort=0, opens a fresh ephemeral-source-port TCP
             * connection that misses the IPsec out-policy (keyed on
             * sport=portC), so ACK/UPDATE go cleartext. P-CSCF expects
             * ESP-wrapped on portC↔portS, drops them silently, and
             * BYEs the call at ~32 s with
             * `Reason: SIP;cause=504;text="Ctx Timeout(o)"`.
             * Verified end-to-end on 2026-04-22 across hand-roll AND
             * imsmedia engines — same 32 s BYE on both, exact same
             * SIP retransmit pattern in tcpdump. */
            std::string pcscfUri1 = std::string("sip:") + formatHostForUri(pcscfHost) + ":" +
                                    std::to_string(pcscfCleartextPort) + ";transport=tcp;lr";
            mProf->setOutboundProxy(resip::Uri(resip::Data(pcscfUri1)));
            /* DO NOT setForceOutboundProxyOnAllRequestsEnabled here:
             * with that on, EVERY in-dialog request (ACK/UPDATE/BYE)
             * gets our outbound-proxy URI prepended to its Route set
             * (via setExpressOutboundAsRouteSetEnabled). Mavenir
             * rejects the ACK silently — its dialog Route Set has
             * exactly one entry (the mavodi-route from Record-Route in
             * 200 OK) and an extra leading Route is treated as a
             * malformed handshake → 200 OK keeps retransmitting → 504
             * Ctx Timeout BYE at ~32 s.
             *
             * The Dialog::send patch (mEstablishedTarget in
             * external/resiprocate Dialog.cxx) already pins all in-
             * dialog requests to the IPsec-protected portC connection
             * the INVITE was sent on, so we no longer need the
             * outbound-proxy detour for routing. */
            mPcscfHostForSends = pcscfHost;

            /* Outbound proxy goes FIRST in the Route set (before the
             * Service-Route from REGISTER 200 OK). Mavenir P-CSCFs
             * reject MESSAGE with 404 when the first Route isn't the
             * P-CSCF itself (loose-routing check, RFC 3261 §16.4).
             * Final Route set: [<pcscf:6060;lr>, <service-route>]. */
            mProf->setExpressOutboundAsRouteSetEnabled(true);

            /* Decorator + auth manager — both share the same AkaCache so
             * the auth manager's stored Security-Verify is visible to the
             * decorator on later non-REGISTER requests. */
            mRegisterSecurityClient =
                    std::make_shared<RegisterSecurityClient>(resip::Data(securityClient));
            mImsDecorator = std::make_shared<ImsDecorator>(
                    this,
                    mRegisterSecurityClient, mAkaCache, mPaniCache,
                    mPortCTransportKey, mUePortS);
            mProf->setOutboundDecorator(mImsDecorator);

            mDum->setClientAuthManager(
                    std::make_unique<HamelinPortsImsAuthManager>(
                            this, mAkaCache, mRegisterSecurityClient, pcscfHost,
                            mPortCTransportKey));
            mDum->setClientRegistrationHandler(&mRegHandler);

            /* The AOR drives From and To in the REGISTER. Per 3GPP
             * TS 24.229 §5.1.1.2 these must carry the IMPU (sip:user@home),
             * not the bare home domain — DT's P-CSCF rejects the bare
             * domain with 400 Bad Request before any AKA challenge. The
             * Request-URI is auto-derived from the AOR's host part (which
             * is the home domain). */
            resip::NameAddr aor{resip::Data(impuUri)};
            auto reg = mDum->makeRegistration(aor, mProf);

            /* 3GPP TS 24.229 §5.1.1.2.1: REGISTER 1 carries an empty
             * digest challenge-response so the P-CSCF/S-CSCF know which
             * IMPI to challenge. reSIProcate's ClientRegistration normally
             * leaves Authorization off the initial REGISTER (standard
             * SIP), so we add it manually. The auth manager replaces it
             * with the real digest after the 401. */
            {
                resip::Auth empty;
                empty.scheme() = "Digest";
                empty.param(resip::p_username) = resip::Data(impi);
                empty.param(resip::p_realm) = resip::Data(domain);
                empty.param(resip::p_nonce) = resip::Data::Empty;
                empty.param(resip::p_uri) = resip::Data("sip:") + resip::Data(domain);
                empty.param(resip::p_response) = resip::Data::Empty;
                empty.param(resip::p_algorithm) = resip::Data("AKAv1-MD5");
                reg->header(resip::h_Authorizations).push_back(empty);
            }

            mDum->send(reg);

            LOGI("startRegister submitted: impu=%s domain=%s pcscf=%s:%d",
                 maskUserPart(impuUri).c_str(), domain.c_str(),
                 pcscfHost.c_str(), pcscfCleartextPort);
            return true;
        } catch (const std::exception& e) {
            LOGE("startRegister threw: %s", e.what());
            return false;
        } catch (...) {
            LOGE("startRegister threw unknown");
            return false;
        }
    }

    /** Refresh the PANI utran-cell-id-3gpp value (cellular IMS path).
     *  Called from Java before each MO call so the decorator stamps
     *  the freshest cell. Also clears any cached IEEE-802.11 PANI so
     *  a stale Wi-Fi-Calling value can't leak onto a now-cellular
     *  request after a tunnel teardown. */
    void setCellIdForPani(const std::string& v) {
        std::lock_guard<std::mutex> g(mMu);
        mPaniCache.utranCellId3gpp = resip::Data(v);
        mPaniCache.iWlanNodeId    = resip::Data::Empty;
    }

    /** Refresh the PANI i-wlan-node-id value (Wi-Fi Calling path).
     *  Mirror of setCellIdForPani for the IEEE-802.11 access token
     *  per TS 24.229 §7.2A.4. Caller passes the AP BSSID with colons
     *  stripped and uppercase (e.g. "B6FC7D11A6B0"). Clears the
     *  E-UTRAN cache so the decorator never emits both. */
    void setIwlanNodeIdForPani(const std::string& v) {
        std::lock_guard<std::mutex> g(mMu);
        mPaniCache.iWlanNodeId    = resip::Data(v);
        mPaniCache.utranCellId3gpp = resip::Data::Empty;
    }

    /** Start an outbound call.
     *  @param targetUri full Request-URI as Java has formatted it
     *                   (e.g. "sip:030123456789;phone-context=telefonica.de@telefonica.de;user=phone").
     *                   This is the magic that makes Telefonica's TAS route MO calls
     *                   correctly — see project_a51_volte_root_cause memory.
     *  @param sdpOffer  SDP body (as a string) Java already built. */
    bool startCall(const std::string& targetUri, const std::string& sdpOffer) {
        auto listener = snapshotCallListener(this);
        if (!listener) return false;
        std::lock_guard<std::mutex> g(mMu);
        if (!mStarted || !mDumRun || !mDum || !mProf) return false;
        const OutgoingCallConfig config{mPcscfHostForSends, mPortCTransportKey,
                mAkaCache.pcscfPortS, std::make_shared<resip::MasterProfile>(*mProf)};
        mDum->post(new CallControlCommand([this, targetUri, sdpOffer, listener, config] {
            if (!startCallOnDum(targetUri, sdpOffer, listener, config)) mInviteHandler.callSetupFailed(*listener);
        }));
        return true;
    }

    bool startCallOnDum(const std::string& targetUri, const std::string& sdpOffer,
                        const std::shared_ptr<ListenerSlot>& listener,
                        const OutgoingCallConfig& config) {
        if (!mStarted || !mDum) {
            LOGE("startCall: bridge not started");
            return false;
        }
        try {
            resip::NameAddr target{resip::Data(targetUri)};
            resip::HeaderFieldValue hfv(sdpOffer.data(), sdpOffer.size());
            resip::Mime sdpMime("application", "sdp");
            resip::SdpContents sdp(hfv, sdpMime);
            auto* dialogSet = new OutgoingCallDialogSet(*mDum, listener);
            std::shared_ptr<resip::SipMessage> inv;
            try {
                inv = mDum->makeInviteSession(target, config.profile, &sdp, dialogSet);
            } catch (...) {
                // Before adoption DUM has no dialog set to destroy for us.
                if (!dialogSet->getUserProfile()) delete dialogSet;
                throw;
            }
            mInviteHandler.beginOutgoing(*dialogSet);

            /* Pin the outbound INVITE to the portC transport, same as
             * sendSms() does for MESSAGE. Without this, reSIProcate
             * opens a fresh ephemeral-source-port TCP connection (e.g.
             * src=44267) that misses the xfrm out-policy (which keys
             * on sport=portC), so the SYN goes cleartext, P-CSCF
             * ignores it, and the INVITE times out 408. */
            if (config.transportKey != 0 && config.pcscfPort != 0) {
                resip::Tuple dst(resip::Data(config.pcscfHost),
                                 config.pcscfPort,
                                 resip::TCP);
                dst.mTransportKey = config.transportKey;
                inv->setDestination(dst);
            }

            mDum->send(inv);
            LOGI("INVITE submitted: sdp=%u bytes", (unsigned)sdpOffer.size());
            return true;
        } catch (const std::exception& e) {
            LOGE("startCall threw: %s", e.what());
            return false;
        } catch (...) {
            LOGE("startCall threw unknown");
            return false;
        }
    }

    /** Send a SIP MESSAGE (MO SMS-over-IMS). The body is opaque
     *  octets — for 3GPP SMS the caller passes RP-DATA wrapping
     *  the TPDU; the content-type is typically
     *  application/vnd.3gpp.sms. */
    bool sendSms(const std::string& targetUri,
                 const std::string& contentType,
                 const std::vector<uint8_t>& body) {
        std::lock_guard<std::mutex> g(mMu);
        if (!mStarted || !mDum) {
            LOGE("sendSms: bridge not started");
            return false;
        }
        try {
            resip::NameAddr target{resip::Data(targetUri)};
            auto msg = mDum->makePagerMessage(target, mProf);

            /* Pin the outbound SipMessage to the portC transport so the
             * TCP source port is UE portC, matching the xfrm out-policy
             * (portC↔port-s). Set before page() — ClientPagerMessage
             * dispatches via a DumCommand which reads the already-
             * initialised SipMessage mDestination. */
            if (mPortCTransportKey != 0 && mAkaCache.pcscfPortS != 0) {
                resip::SipMessage& req = msg->getMessageRequest();
                resip::Tuple dst(resip::Data(mPcscfHostForSends),
                                 mAkaCache.pcscfPortS,
                                 resip::TCP);
                dst.mTransportKey = mPortCTransportKey;
                req.setDestination(dst);
            }

            /* Add IMS MESSAGE headers per TS 24.341 / RFC 3428:
             *  P-Preferred-Identity: <public-identity>   (req'd by P-CSCF)
             *  Accept-Contact: *;+g.3gpp.smsip           (feature tag)
             *  Request-Disposition: no-fork
             *  Allow: MESSAGE                            (MESSAGE-only UA)
             * From is driven by profile's DefaultFrom (now the public
             * identity, see onPublicIdentity callback). */
            if (!mPublicIdentity.empty()) {
                resip::SipMessage& req = msg->getMessageRequest();
                resip::NameAddr pid{resip::Data(mPublicIdentity)};
                req.header(resip::h_PPreferredIdentities).clear();
                req.header(resip::h_PPreferredIdentities).push_back(pid);

                /* NOTE: do NOT mutate Call-ID here. reSIProcate's DUM
                 * indexes DialogSets by Call-ID; if we append @<host>
                 * in the outbound decorator after DUM has registered
                 * the DialogSet with the bare Call-ID, the response
                 * echoed with the mutated Call-ID won't match and DUM
                 * logs "Throwing away stray response". Per RFC 3261
                 * §8.1.1.4 a bare Call-ID token is sufficient and the
                 * P-CSCF accepts it. */

                resip::NameAddr accept;
                resip::Data acceptStr("*;+g.3gpp.smsip");
                resip::ParseBuffer pb(acceptStr.data(), acceptStr.size());
                accept.parse(pb);
                req.header(resip::h_AcceptContacts).clear();
                req.header(resip::h_AcceptContacts).push_back(accept);

                /* Request-Disposition: no-fork (RFC 3841) — tells the
                 * P-CSCF not to fanout to multiple SMSCs. */
                resip::Token reqDisp("no-fork");
                req.header(resip::h_RequestDispositions).clear();
                req.header(resip::h_RequestDispositions).push_back(reqDisp);
            }

            const auto slash = contentType.find('/');
            const std::string typeStr = (slash != std::string::npos) ?
                    contentType.substr(0, slash) : "application";
            const std::string subStr  = (slash != std::string::npos) ?
                    contentType.substr(slash + 1) : "octet-stream";
            resip::Mime mime(typeStr.c_str(), subStr.c_str());

            resip::Data bodyData(reinterpret_cast<const char*>(body.data()),
                                 body.size());
            auto contents = std::make_unique<resip::OctetContents>(bodyData, mime);
            msg->page(std::move(contents));
            LOGI("MESSAGE submitted: target=%s body=%u bytes "
                 "(portC-pinned=%s)",
                 targetUri.c_str(), (unsigned)body.size(),
                 (mPortCTransportKey != 0) ? "yes" : "no");
            return true;
        } catch (const std::exception& e) {
            LOGE("sendSms threw: %s", e.what());
            return false;
        } catch (...) {
            LOGE("sendSms threw unknown");
            return false;
        }
    }

    /** Tear down the active outbound call (BYE if connected, CANCEL
     *  if early, otherwise no-op). */
    void endCall() {
        postCallControl([this] { mInviteHandler.endOutgoing(); });
    }

    /** Respond 200 OK with {@code sdpAnswer} to an incoming re-INVITE
     *  that arrived via {@link #onOffer}. The session must be in
     *  {@code ReceivedReinvite} state — reSIProcate transitions back
     *  to Connected once we call provideAnswer. No acceptOffer needed
     *  for InviteSession; provideAnswer sends the 200 OK directly. */
    bool provideReinviteAnswer(const std::string& sdpAnswer) {
        std::lock_guard<std::mutex> g(mMu);
        if (!mStarted || !mDum) return false;
        try {
            auto h = mInviteHandler.takeActive();
            if (!h.isValid()) {
                LOGW("provideReinviteAnswer: no active session");
                return false;
            }
            resip::HeaderFieldValue hfv(sdpAnswer.data(), sdpAnswer.size());
            resip::Mime sdpMime("application", "sdp");
            resip::SdpContents sdp(hfv, sdpMime);
            LOGI("provideReinviteAnswer: answering re-INVITE (sdp=%u bytes)",
                 (unsigned)sdpAnswer.size());
            h->provideAnswer(sdp);
            return true;
        } catch (const std::exception& e) {
            LOGE("provideReinviteAnswer threw: %s", e.what());
            return false;
        } catch (...) {
            LOGE("provideReinviteAnswer threw unknown");
            return false;
        }
    }

    /** Mid-call re-INVITE: send a new SDP offer on the established
     *  InviteSession to negotiate a stream change (add/remove/direction
     *  of video). Must be in Connected state — reSIProcate throws
     *  {@code DialogUsage::Exception} otherwise. The response arrives
     *  via the usual {@code onAnswer(InviteSessionHandle, SdpContents)}
     *  path; {@link HamelinPortsCallSession#onAnswer} already handles both
     *  audio and video m-lines (C.2 work), so all we need here is
     *  the trigger. */
    bool reinvite(const std::string& sdpOffer) {
        std::lock_guard<std::mutex> g(mMu);
        if (!mStarted || !mDum) return false;
        try {
            auto h = mInviteHandler.takeActive();
            if (!h.isValid()) {
                LOGW("reinvite: no active ClientInviteSession");
                return false;
            }
            resip::HeaderFieldValue hfv(sdpOffer.data(), sdpOffer.size());
            resip::Mime sdpMime("application", "sdp");
            resip::SdpContents sdp(hfv, sdpMime);
            LOGI("reinvite: provideOffer (sdp=%u bytes)",
                 (unsigned)sdpOffer.size());
            h->provideOffer(sdp);
            return true;
        } catch (const std::exception& e) {
            LOGE("reinvite threw: %s", e.what());
            return false;
        } catch (...) {
            LOGE("reinvite threw unknown");
            return false;
        }
    }

    /** Tear down the MT server-side call keyed on Call-ID. Needed
     *  because {@link #endCall} only covers the MO path
     *  ({@code mActive} is a {@code ClientInviteSessionHandle}) — on a
     *  connected MT dialog {@code mActive} is NotValid and the user's
     *  hang-up never reaches the wire, leaving the remote to time us
     *  out on RTCP silence (observed ~8 s). */
    bool endCallByCallId(const std::string& callId) {
        return postCallControl([this, callId] {
            endCallByCallIdOnDum(callId);
        });
    }

    bool endCallByCallIdOnDum(const std::string& callId) {
        if (!mStarted || !mDum) return false;
        try {
            auto h = mInviteHandler.takeServer(callId);
            if (h.isValid()) {
                h->end();
                LOGI("endCallByCallId: end() invoked for Call-ID=%s",
                     callId.c_str());
                return true;
            }
            LOGW("endCallByCallId: no server session for Call-ID=%s",
                 callId.c_str());
            return false;
        } catch (const std::exception& e) {
            LOGE("endCallByCallId threw: %s", e.what());
            return false;
        } catch (...) { return false; }
    }

    /** Send 180 Ringing (reliable if remote required 100rel) for the
     *  pending MT INVITE keyed on {@code callId}. Called from Java as
     *  soon as the framework presents the incoming-call UI to the
     *  user so the far end hears ring-back. ReSIProcate's
     *  ServerInviteSession::provisional(180, earlyFlag=false) handles
     *  the PRACK handshake automatically if the INVITE required
     *  100rel (Mavenir on o2-de does). */
    bool progressRinging(const std::string& callId) {
        return postCallControl([this, callId] {
            progressRingingOnDum(callId);
        });
    }

    bool progressRingingOnDum(const std::string& callId) {
        if (!mStarted || !mDum) return false;
        try {
            auto h = mInviteHandler.takeServer(callId);
            if (!h.isValid()) {
                LOGE("progressRinging: no server session for Call-ID=%s",
                     callId.c_str());
                return false;
            }
            /* provisional(180, false) = 180 Ringing with no SDP body.
             * reSIProcate emits Require:100rel + RSeq automatically
             * when the incoming INVITE required 100rel, and waits
             * for PRACK before sending 200. */
            h->provisional(180, /*earlyFlag=*/false);
            LOGI("progressRinging: 180 Ringing queued for Call-ID=%s",
                 callId.c_str());
            return true;
        } catch (const std::exception& e) {
            LOGE("progressRinging threw: %s", e.what());
            return false;
        } catch (...) {
            return false;
        }
    }

    /** Accept the pending MT INVITE with the supplied SDP answer
     *  and 200 OK. Caller (Java HamelinPortsIncomingCallSession.accept)
     *  must have allocated RTP/RTCP sockets + assembled the SDP
     *  answer body (m-line, local IP, ports, codec matching the
     *  offer). reSIProcate runs provideAnswer + accept(200) and then
     *  transitions to established on remote ACK (onConnected fires
     *  back on the handler). */
    bool acceptIncomingCall(const std::string& callId,
                            const std::string& sdpAnswer) {
        auto listener = snapshotCallListener(this);
        if (!listener) return false;
        return postCallControl([this, callId, sdpAnswer, listener] {
            if (!acceptIncomingCallOnDum(callId, sdpAnswer)) mInviteHandler.callSetupFailed(*listener);
        });
    }

    bool acceptIncomingCallOnDum(const std::string& callId,
                            const std::string& sdpAnswer) {
        if (!mStarted || !mDum) return false;
        try {
            auto h = mInviteHandler.takeServer(callId);
            if (!h.isValid()) {
                LOGE("acceptIncomingCall: no server session for Call-ID=%s",
                     callId.c_str());
                return false;
            }
            resip::HeaderFieldValue hfv(sdpAnswer.data(), sdpAnswer.size());
            resip::Mime sdpMime("application", "sdp");
            resip::SdpContents ans(hfv, sdpMime);
            h->provideAnswer(ans);
            h->accept(200);
            LOGI("acceptIncomingCall: 200 OK queued for Call-ID=%s sdp=%u bytes",
                 callId.c_str(), (unsigned)sdpAnswer.size());
            return true;
        } catch (const std::exception& e) {
            LOGE("acceptIncomingCall threw: %s", e.what());
            return false;
        } catch (...) {
            return false;
        }
    }

    /** Reject the pending MT INVITE with a SIP error code (typical
     *  values: 486 Busy Here, 480 Temporarily Unavailable, 603
     *  Decline — per 3GPP TS 24.229 §5.1.3). Called from Java when
     *  the user taps reject in the incoming-call UI or the framework
     *  times out. */
    bool rejectIncomingCall(const std::string& callId, int sipCode) {
        return postCallControl([this, callId, sipCode] {
            rejectIncomingCallOnDum(callId, sipCode);
        });
    }

    bool rejectIncomingCallOnDum(const std::string& callId, int sipCode) {
        if (!mStarted || !mDum) return false;
        try {
            auto h = mInviteHandler.takeServer(callId);
            if (!h.isValid()) {
                LOGE("rejectIncomingCall: no server session for Call-ID=%s",
                     callId.c_str());
                return false;
            }
            h->reject(sipCode);
            LOGI("rejectIncomingCall: %d queued for Call-ID=%s",
                 sipCode, callId.c_str());
            return true;
        } catch (const std::exception& e) {
            LOGE("rejectIncomingCall threw: %s", e.what());
            return false;
        } catch (...) {
            return false;
        }
    }

    std::string banner() {
        resip::SipStack tmp;
        (void)tmp;
        return "reSIProcate JNI bridge alive";
    }

private:
    bool postCallControl(std::function<void()> action) {
        std::lock_guard<std::mutex> g(mMu);
        if (!mStarted || !mDumRun || !mDum) return false;
        mDum->post(new CallControlCommand(std::move(action)));
        return true;
    }

    explicit Bridge(int slotId) {
        mSlotId = slotId;
        /* Wire back-pointers so the handlers and the auth manager we
         * own can hit our per-slot listener jobjects on upcalls. The
         * decorator gets its Bridge* via the make_shared below at
         * startRegister time. */
        mRegHandler.mBridge = this;
        mInviteHandler.mBridge = this;
        mSmsHandler.mBridge = this;
    }
    ~Bridge() = default;
    Bridge(const Bridge&) = delete;
    Bridge& operator=(const Bridge&) = delete;

    /* Per-slot Bridge instances. Allocated lazily by instance(slot),
     * never freed for the process life — the Java HamelinPortsSipStack
     * holds onto the slot for as long as the IMS service runs. */
    static std::array<std::atomic<Bridge*>, kMaxSlots> sBridges;
    static std::mutex sCtorMu;

    void tearDown() {
        /* Invalidate any stored handles before the DialogUsageManager
         * is destroyed — otherwise a late endCall()/refreshRegister()
         * after IMS PDN loss dereferences a dead HandleManager and
         * crashes (SIGSEGV observed 2026-04-24 during SRVCC testing
         * when LTE dropped and the user hit hangup ~100 s later). */
        mInviteHandler.clearActive();
        mRegHandle = resip::ClientRegistrationHandle::NotValid();
        mRegHandleValid = false;
        mTransports.clear();
        mImsDecorator.reset();
        mRegisterSecurityClient.reset();
        mDum.reset();
        mStack.reset();
        mProf.reset();
        mAkaCache = AkaCache{};
        mStarted = false;
        /* The stack and its threads are gone: no socket can be created now. */
        gSipNetwork[mSlotId].store(NETWORK_UNSPECIFIED, std::memory_order_release);
    }

    mutable std::mutex mMu;
    std::atomic<bool>  mStarted{false};
    std::atomic<bool>  mDumRun{false};
    std::thread        mDumThread;

    std::unique_ptr<resip::AndroidLogger>      mAndroidLogger{std::make_unique<resip::AndroidLogger>()};
    std::unique_ptr<resip::SipStack>           mStack;
    std::unique_ptr<resip::DialogUsageManager> mDum;
    std::shared_ptr<resip::MasterProfile>      mProf;
    std::vector<unsigned int>                  mTransports;
    unsigned int                               mPortCTransportKey = 0;
    int                                        mUePortS = 0;
    std::string                                mPcscfHostForSends;
    std::string                                mLocalIpForCallId;
    /** Public identity from REGISTER 200 OK's P-Associated-URI. Used
     *  as From / P-Preferred-Identity on outbound non-REGISTER
     *  requests (MESSAGE, INVITE) per TS 24.229 §5.1.2A.1. A P-CSCF
     *  that receives the IMPU form returns 404 because it doesn't
     *  know that identity publicly. */
    std::string                                mPublicIdentity;
    bool                                       mSubscribeFired = false;
    std::shared_ptr<ImsDecorator>              mImsDecorator;
    std::shared_ptr<RegisterSecurityClient>    mRegisterSecurityClient;
    HamelinPortsRegHandler                          mRegHandler;
    HamelinPortsInviteHandler                       mInviteHandler;
    HamelinPortsSmsHandler                          mSmsHandler;
    HamelinPortsSubHandler                          mSubHandler;
    AkaCache                                   mAkaCache;
    PaniCache                                  mPaniCache;

    /* Handle of the live ClientRegistration for the Java-driven refresh.
     * Written on the DUM thread, read by refreshRegister; access under
     * mMu, dereference only on the DUM thread. */
    resip::ClientRegistrationHandle            mRegHandle;
    bool                                       mRegHandleValid = false;

public:
    /* Slot identity. Process-wide there are one Bridge per slot, looked
     * up via instance(slot). The handlers/auth manager hold a Bridge*
     * back-pointer so their upcalls reach this slot's listener jobjects. */
    int                mSlotId = -1;

    /* Per-slot Java listeners, set by the nativeSetXxx calls (binder threads)
     * and called from the DUM thread; see call_listener_slot.h. */
    ListenerSlot       mAkaProvider;
    ListenerSlot       mRegListener;
    ListenerSlot       mCallListener;
    ListenerSlot       mIncomingCallListener;
    ListenerSlot       mSmsListener;

    /* Last received MT MESSAGE PAI and Call-ID. Java reads PAI via
     * getLastMtPai() to address the SMS-layer RP-ACK, and the decorator
     * reads both to stamp In-Reply-To on the outbound RP-ACK. */
    std::mutex         mLastMtPaiMu;
    std::string        mLastMtPai;
    std::string        mLastMtCallId;

    /** Queues an in-dialog refresh. DUM is single-threaded: the handle is
     *  only dereferenced inside the command, on the DUM thread. A non-empty
     *  {@code securityClient} is offered by this and later REGISTERs; empty
     *  restores the registration's offer. */
    bool refreshRegister(const std::string& securityClient) {
        std::lock_guard<std::mutex> g(mMu);
        if (!mStarted || !mDum) return false;
        if (!mRegHandleValid) {
            LOGW("refreshRegister: no valid registration handle");
            return false;
        }
        try {
            if (mRegisterSecurityClient) {
                mRegisterSecurityClient->offer(resip::Data(securityClient));
            }
            LOGI("refreshRegister: requesting refresh via ClientRegistration (%s Security-Client)",
                 securityClient.empty() ? "registration's" : "new");
            mDum->post(new RegistrationRefreshCommand(mRegHandle, &mRegHandler));
            return true;
        } catch (const std::exception& e) {
            LOGE("refreshRegister threw: %s", e.what());
            return false;
        } catch (...) {
            LOGE("refreshRegister threw unknown");
            return false;
        }
    }

    /** Queues a de-REGISTER of this UE's binding (Contact expires=0). A
     *  non-empty {@code securityClient} replaces the registration's offer on
     *  it; no SA is installed for it. False without a live registration;
     *  otherwise the outcome arrives as onDeregistered and/or onRemoved. */
    bool removeRegistration(const std::string& securityClient) {
        std::lock_guard<std::mutex> g(mMu);
        if (!mStarted || !mDum) return false;
        if (!mRegHandleValid) {
            LOGW("removeRegistration: no valid registration handle");
            return false;
        }
        try {
            if (mRegisterSecurityClient) {
                mRegisterSecurityClient->offer(resip::Data(securityClient));
            }
            LOGI("removeRegistration: requesting de-REGISTER via ClientRegistration"
                 " (%s Security-Client)", securityClient.empty() ? "registration's" : "new");
            mDum->post(new RegistrationRemoveCommand(mRegHandle, &mRegHandler));
            return true;
        } catch (const std::exception& e) {
            LOGE("removeRegistration threw: %s", e.what());
            return false;
        } catch (...) {
            LOGE("removeRegistration threw unknown");
            return false;
        }
    }

    void upcallExpiresReported(int expires) {
        if (!mRegListener.isSet() || !gIds.expiresReported) return;
        bool attached = false;
        JNIEnv* env = attachJni(&attached);
        if (!env) return;
        {
            ScopedListener listener(env, mRegListener);
            if (listener) {
                env->CallVoidMethod(listener.get(), gIds.expiresReported, (jint)expires);
            }
        }
        if (env->ExceptionCheck()) {
            env->ExceptionDescribe();
            env->ExceptionClear();
        }
        if (attached) gJvm->DetachCurrentThread();
    }
};

/* Inline definitions for the Bridge accessor helpers forward-declared
 * at the top of this namespace. Defined after Bridge's full class
 * body so the handler/decorator/auth-manager bodies above (which only
 * see the forward decl of Bridge) can resolve these calls. */
inline ListenerSlot& bridgeAkaProvider(Bridge* b)         { return b->mAkaProvider; }
inline ListenerSlot& bridgeRegListener(Bridge* b)         { return b->mRegListener; }
inline ListenerSlot& bridgeCallListener(Bridge* b)        { return b->mCallListener; }
inline ListenerSlot& bridgeIncomingCallListener(Bridge* b){ return b->mIncomingCallListener; }
inline ListenerSlot& bridgeSmsListener(Bridge* b)         { return b->mSmsListener; }
inline std::mutex&   bridgeLastMtPaiMu(Bridge* b)         { return b->mLastMtPaiMu; }
inline std::string&  bridgeLastMtPai(Bridge* b)           { return b->mLastMtPai; }
inline std::string&  bridgeLastMtCallId(Bridge* b)        { return b->mLastMtCallId; }

}  // namespace

/* --------------------------------------------------------------------- *
 * Java ↔ C++ entry points
 * --------------------------------------------------------------------- */

extern "C" JNIEXPORT jint JNICALL
JNI_OnLoad(JavaVM* vm, void* /*reserved*/)
{
    gJvm = vm;
    auto missingId = [](const char* owner, const char* name, const char* signature) {
        LOGE("JNI_OnLoad: unresolved %s.%s %s", owner, name, signature);
    };
    // FindClass uses the app loader here; all cached IDs become immutable before any upcall.
    jint version = hamelinports::initializeJni(vm, &gIds, &gAkaIds, missingId);
    if (version == JNI_ERR) {
        LOGE("JNI_OnLoad: refusing to load: unresolved JNI IDs");
    } else {
        LOGI("JNI_OnLoad: listener methods and AKA result fields resolved");
    }
    return version;
}

namespace {
std::string jstrUtf(JNIEnv* env, jstring j) {
    if (!j) return {};
    const char* p = env->GetStringUTFChars(j, nullptr);
    if (!p) return {};
    std::string s(p);
    env->ReleaseStringUTFChars(j, p);
    return s;
}
}

#define BRIDGE_OR(rv) \
    Bridge* b = Bridge::instance((int)slotId); \
    if (!b) return rv;
#define BRIDGE_OR_VOID() \
    Bridge* b = Bridge::instance((int)slotId); \
    if (!b) return;

extern "C" JNIEXPORT void JNICALL
Java_org_hamelinports_ims_sip_HamelinPortsSipStack_nativeSetAkaProvider(
        JNIEnv* env, jclass /*clazz*/, jint slotId, jobject provider)
{
    BRIDGE_OR_VOID();
    b->mAkaProvider.set(env, provider);
    if (provider == nullptr) {
        LOGI("AKA provider cleared slot=%d", (int)slotId);
        return;
    }

    LOGI("AKA provider registered slot=%d", (int)slotId);
}

extern "C" JNIEXPORT jstring JNICALL
Java_org_hamelinports_ims_sip_HamelinPortsSipStack_nativeGetStackVersion(
        JNIEnv* env, jclass /*clazz*/)
{
    /* Process-global banner — no slot, just instantiate a temporary
     * bridge view that exposes the resiprocate library version. */
    Bridge* b = Bridge::instance(0);
    if (!b) return env->NewStringUTF("unavailable");
    try { return env->NewStringUTF(b->banner().c_str()); }
    catch (...) { return env->NewStringUTF("exception"); }
}

extern "C" JNIEXPORT jboolean JNICALL
Java_org_hamelinports_ims_sip_HamelinPortsSipStack_nativeStart(
        JNIEnv* /*env*/, jclass /*clazz*/, jint slotId, jlong networkHandle)
{
    BRIDGE_OR(JNI_FALSE);
    return b->start(static_cast<net_handle_t>(networkHandle)) ? JNI_TRUE : JNI_FALSE;
}

extern "C" JNIEXPORT void JNICALL
Java_org_hamelinports_ims_sip_HamelinPortsSipStack_nativeStop(
        JNIEnv* /*env*/, jclass /*clazz*/, jint slotId)
{
    BRIDGE_OR_VOID();
    b->stop();
}

extern "C" JNIEXPORT jstring JNICALL
Java_org_hamelinports_ims_sip_HamelinPortsSipStack_nativeGetStatus(
        JNIEnv* env, jclass /*clazz*/, jint slotId)
{
    Bridge* b = Bridge::instance((int)slotId);
    if (!b) return env->NewStringUTF("unavailable");
    try { return env->NewStringUTF(b->status().c_str()); }
    catch (...) { return env->NewStringUTF("exception"); }
}

extern "C" JNIEXPORT jboolean JNICALL
Java_org_hamelinports_ims_sip_HamelinPortsSipStack_nativeAddSipTransports(
        JNIEnv* env, jclass /*clazz*/, jint slotId,
        jstring jLocalIp, jint portC, jint portS)
{
    BRIDGE_OR(JNI_FALSE);
    if (jLocalIp == nullptr) return JNI_FALSE;
    const char* utf = env->GetStringUTFChars(jLocalIp, nullptr);
    if (!utf) return JNI_FALSE;
    std::string localIp(utf);
    env->ReleaseStringUTFChars(jLocalIp, utf);
    try {
        return b->addSipTransports(localIp, portC, portS)
                ? JNI_TRUE : JNI_FALSE;
    } catch (...) { return JNI_FALSE; }
}

extern "C" JNIEXPORT void JNICALL
Java_org_hamelinports_ims_sip_HamelinPortsSipStack_nativeSetCallSessionListener(
        JNIEnv* env, jclass /*clazz*/, jint slotId, jobject listener)
{
    BRIDGE_OR_VOID();
    b->mCallListener.set(env, listener);
}

extern "C" JNIEXPORT void JNICALL
Java_org_hamelinports_ims_sip_HamelinPortsSipStack_nativeSetCellIdForPani(
        JNIEnv* env, jclass /*clazz*/, jint slotId, jstring jVal)
{
    BRIDGE_OR_VOID();
    try { b->setCellIdForPani(jstrUtf(env, jVal)); }
    catch (...) {}
}

extern "C" JNIEXPORT void JNICALL
Java_org_hamelinports_ims_sip_HamelinPortsSipStack_nativeSetIwlanNodeIdForPani(
        JNIEnv* env, jclass /*clazz*/, jint slotId, jstring jVal)
{
    BRIDGE_OR_VOID();
    try { b->setIwlanNodeIdForPani(jstrUtf(env, jVal)); }
    catch (...) {}
}

extern "C" JNIEXPORT jboolean JNICALL
Java_org_hamelinports_ims_sip_HamelinPortsSipStack_nativeStartCall(
        JNIEnv* env, jclass /*clazz*/, jint slotId, jstring jTarget, jstring jSdp)
{
    BRIDGE_OR(JNI_FALSE);
    try {
        return b->startCall(jstrUtf(env, jTarget), jstrUtf(env, jSdp))
                ? JNI_TRUE : JNI_FALSE;
    } catch (...) { return JNI_FALSE; }
}

extern "C" JNIEXPORT jboolean JNICALL
Java_org_hamelinports_ims_sip_HamelinPortsSipStack_nativeReinvite(
        JNIEnv* env, jclass /*clazz*/, jint slotId, jstring jSdp)
{
    BRIDGE_OR(JNI_FALSE);
    if (!jSdp) return JNI_FALSE;
    try { return b->reinvite(jstrUtf(env, jSdp)) ? JNI_TRUE : JNI_FALSE; }
    catch (...) { return JNI_FALSE; }
}

extern "C" JNIEXPORT jboolean JNICALL
Java_org_hamelinports_ims_sip_HamelinPortsSipStack_nativeProvideReinviteAnswer(
        JNIEnv* env, jclass /*clazz*/, jint slotId, jstring jSdp)
{
    BRIDGE_OR(JNI_FALSE);
    if (!jSdp) return JNI_FALSE;
    try { return b->provideReinviteAnswer(jstrUtf(env, jSdp)) ? JNI_TRUE : JNI_FALSE; }
    catch (...) { return JNI_FALSE; }
}

extern "C" JNIEXPORT jboolean JNICALL
Java_org_hamelinports_ims_sip_HamelinPortsSipStack_nativeEndCallByCallId(
        JNIEnv* env, jclass /*clazz*/, jint slotId, jstring jCallId)
{
    BRIDGE_OR(JNI_FALSE);
    if (!jCallId) return JNI_FALSE;
    try { return b->endCallByCallId(jstrUtf(env, jCallId)) ? JNI_TRUE : JNI_FALSE; }
    catch (...) { return JNI_FALSE; }
}

extern "C" JNIEXPORT void JNICALL
Java_org_hamelinports_ims_sip_HamelinPortsSipStack_nativeEndCall(
        JNIEnv* /*env*/, jclass /*clazz*/, jint slotId)
{
    BRIDGE_OR_VOID();
    try { b->endCall(); } catch (...) {}
}

extern "C" JNIEXPORT void JNICALL
Java_org_hamelinports_ims_sip_HamelinPortsSipStack_nativeSetIncomingCallListener(
        JNIEnv* env, jclass /*clazz*/, jint slotId, jobject listener)
{
    BRIDGE_OR_VOID();
    b->mIncomingCallListener.set(env, listener);
}

extern "C" JNIEXPORT jboolean JNICALL
Java_org_hamelinports_ims_sip_HamelinPortsSipStack_nativeProgressRinging(
        JNIEnv* env, jclass /*clazz*/, jint slotId, jstring jCallId)
{
    BRIDGE_OR(JNI_FALSE);
    try { return b->progressRinging(jstrUtf(env, jCallId)) ? JNI_TRUE : JNI_FALSE; }
    catch (...) { return JNI_FALSE; }
}

extern "C" JNIEXPORT jboolean JNICALL
Java_org_hamelinports_ims_sip_HamelinPortsSipStack_nativeAcceptIncomingCall(
        JNIEnv* env, jclass /*clazz*/, jint slotId, jstring jCallId, jstring jSdp)
{
    BRIDGE_OR(JNI_FALSE);
    try {
        return b->acceptIncomingCall(jstrUtf(env, jCallId), jstrUtf(env, jSdp))
                ? JNI_TRUE : JNI_FALSE;
    } catch (...) { return JNI_FALSE; }
}

extern "C" JNIEXPORT jboolean JNICALL
Java_org_hamelinports_ims_sip_HamelinPortsSipStack_nativeRejectIncomingCall(
        JNIEnv* env, jclass /*clazz*/, jint slotId, jstring jCallId, jint sipCode)
{
    BRIDGE_OR(JNI_FALSE);
    try {
        return b->rejectIncomingCall(jstrUtf(env, jCallId), (int)sipCode)
                ? JNI_TRUE : JNI_FALSE;
    } catch (...) { return JNI_FALSE; }
}

extern "C" JNIEXPORT void JNICALL
Java_org_hamelinports_ims_sip_HamelinPortsSipStack_nativeSetSmsListener(
        JNIEnv* env, jclass /*clazz*/, jint slotId, jobject listener)
{
    BRIDGE_OR_VOID();
    b->mSmsListener.set(env, listener);
}

extern "C" JNIEXPORT jstring JNICALL
Java_org_hamelinports_ims_sip_HamelinPortsSipStack_nativeGetLastMtPai(
        JNIEnv* env, jclass /*clazz*/, jint slotId)
{
    Bridge* b = Bridge::instance((int)slotId);
    if (!b) return env->NewStringUTF("");
    std::lock_guard<std::mutex> g(b->mLastMtPaiMu);
    return env->NewStringUTF(b->mLastMtPai.c_str());
}

extern "C" JNIEXPORT jboolean JNICALL
Java_org_hamelinports_ims_sip_HamelinPortsSipStack_nativeSendSms(
        JNIEnv* env, jclass /*clazz*/, jint slotId,
        jstring jTarget, jstring jContentType, jbyteArray jBody)
{
    BRIDGE_OR(JNI_FALSE);
    if (!jBody) return JNI_FALSE;
    try {
        std::vector<uint8_t> body(env->GetArrayLength(jBody));
        env->GetByteArrayRegion(jBody, 0, (jsize)body.size(), (jbyte*)body.data());
        return b->sendSms(
                jstrUtf(env, jTarget),
                jstrUtf(env, jContentType),
                body) ? JNI_TRUE : JNI_FALSE;
    } catch (...) { return JNI_FALSE; }
}

extern "C" JNIEXPORT void JNICALL
Java_org_hamelinports_ims_sip_HamelinPortsSipStack_nativeSetRegistrationListener(
        JNIEnv* env, jclass /*clazz*/, jint slotId, jobject listener)
{
    BRIDGE_OR_VOID();
    b->mRegListener.set(env, listener);
}

extern "C" JNIEXPORT jboolean JNICALL
Java_org_hamelinports_ims_sip_HamelinPortsSipStack_nativeRefreshRegister(
        JNIEnv* env, jclass /*clazz*/, jint slotId, jstring jSecurityClient)
{
    BRIDGE_OR(JNI_FALSE);
    const std::string securityClient = jstrUtf(env, jSecurityClient);
    try { return b->refreshRegister(securityClient) ? JNI_TRUE : JNI_FALSE; }
    catch (...) { return JNI_FALSE; }
}

extern "C" JNIEXPORT jboolean JNICALL
Java_org_hamelinports_ims_sip_HamelinPortsSipStack_nativeRemoveRegistration(
        JNIEnv* env, jclass /*clazz*/, jint slotId, jstring jSecurityClient)
{
    BRIDGE_OR(JNI_FALSE);
    const std::string securityClient = jstrUtf(env, jSecurityClient);
    try { return b->removeRegistration(securityClient) ? JNI_TRUE : JNI_FALSE; }
    catch (...) { return JNI_FALSE; }
}

extern "C" JNIEXPORT jboolean JNICALL
Java_org_hamelinports_ims_sip_HamelinPortsSipStack_nativeStartRegister(
        JNIEnv* env, jclass /*clazz*/, jint slotId,
        jstring jImpi, jstring jImpu, jstring jDomain,
        jint expirySec, jstring jInstanceId,
        jstring jPcscfHost, jint pcscfCleartextPort,
        jstring jSecurityClient)
{
    BRIDGE_OR(JNI_FALSE);
    try {
        return b->startRegister(
                jstrUtf(env, jImpi),
                jstrUtf(env, jImpu),
                jstrUtf(env, jDomain),
                expirySec,
                jstrUtf(env, jInstanceId),
                jstrUtf(env, jPcscfHost),
                pcscfCleartextPort,
                jstrUtf(env, jSecurityClient))
                ? JNI_TRUE : JNI_FALSE;
    } catch (...) { return JNI_FALSE; }
}

/* Static member definitions for Bridge. The class lives in an
 * anonymous namespace, so the definitions must too. */
namespace {
std::array<std::atomic<Bridge*>, Bridge::kMaxSlots> Bridge::sBridges = {};
std::mutex Bridge::sCtorMu;
}  // namespace
