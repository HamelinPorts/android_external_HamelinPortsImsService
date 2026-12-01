#pragma once

#include <algorithm>
#include <optional>
#include <sstream>

#include "sip_log_redact.h"

namespace hamelinports {

inline const char* sipOrigin(bool fromWire) {
    return fromWire ? "wire" : "local";
}

struct SipFailureFacts {
    std::string method, reason, server;
    int code = 0;
    bool fromWire = false;
    int localPort = 0, remotePort = 0;
    int akaPortC = 0, akaPortS = 0, refreshPortC = 0;
    int pcscfPortC = 0, pcscfPortS = 0;
    size_t vias = 0;
    std::string transport = "-";
    bool received = false, rport = false;
    bool recordRoute = false, secServer = false, secVerify = false, pai = false, path = false;
    std::optional<unsigned> retryAfter;
};

inline std::string diagnosticText(const std::string& value, size_t limit = 256) {
    if (value.size() > 2048) return "[redacted]";

    // Drop whole identity and host tokens, including hosts left by the URI scrubber.
    static const std::regex identifiers(
            R"((?:sips?|tel):[^\s,;<>"']*|[^\s,;<>"']*@[^\s,;<>"']*|)"
            R"([^\s,;<>"']*(?:\bimei\b|\bmnc[0-9]+\b|3gppnetwork|[a-z0-9-]+\.[a-z][a-z0-9-]*)[^\s,;<>"']*)",
            std::regex::icase);
    std::string safe = std::regex_replace(scrubIdentities(value), identifiers, "[redacted]");
    safe.resize(std::min(safe.size(), limit));
    for (char& c : safe) {
        if (static_cast<unsigned char>(c) < 32 || c == 127) c = ' ';
        if (c == '"' || c == '\\') c = '\'';
    }
    return safe;
}

inline std::string diagnosticHeader(const char* name, const std::string& value) {
    return std::string(" ") + name + "=\"" + diagnosticText(value) + "\"";
}

inline std::string formatSipFailure(const SipFailureFacts& f) {
    const bool localKnown = f.fromWire && f.localPort > 0;
    const bool refresh = localKnown && f.akaPortC > 0 && f.localPort == f.refreshPortC
            && f.refreshPortC != f.akaPortC;
    const bool client = localKnown && f.localPort == f.akaPortC;
    const bool server = localKnown && f.localPort == f.akaPortS;
    const bool remoteKnown = f.fromWire && f.remotePort > 0;
    std::ostringstream out;
    out << "SIP_FINAL method=" << f.method << " code=" << f.code
        << " reason=\"" << diagnosticText(f.reason, 64) << "\" origin=" << sipOrigin(f.fromWire)
        << " sa=" << (refresh ? "refresh" : client || server ? "aka" : "none")
        << " local=" << (!localKnown ? "unknown" : refresh || client ? "port-c"
                                     : server ? "port-s" : "other")
        << " remote=" << (remoteKnown && f.remotePort == f.pcscfPortC ? "pcscf-port-c"
                        : remoteKnown && f.remotePort == f.pcscfPortS ? "pcscf-port-s" : "other")
        << " transport=" << f.transport << " via=" << f.vias
        << " received=" << f.received << " rport=" << f.rport << " rr=" << f.recordRoute
        << " sec-server=" << f.secServer << " sec-verify=" << f.secVerify
        << " pai=" << f.pai << " path=" << f.path << " retry-after="
        << (f.retryAfter ? std::to_string(*f.retryAfter) : "-")
        << " server=\"" << diagnosticText(f.server, 64) << "\"";
    return out.str();
}

}  // namespace hamelinports
