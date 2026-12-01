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

inline bool diagnosticIdentifier(std::string_view token) {
    using namespace sip_redact_detail;
    const std::string lower = lowercase(token);
    for (size_t i = 0; i < lower.size(); ++i) {
        const auto rest = std::string_view(lower).substr(i);
        if (rest[0] == '@' || (rest[0] == '.' && rest.size() > 1 && letter(rest[1]))
                || rest.substr(0, 4) == "imei" || rest.substr(0, 11) == "3gppnetwork"
                || (rest.size() > 3 && rest.substr(0, 3) == "mnc" && digit(rest[3])))
            return true;
        if ((i == 0 || (!letter(lower[i - 1]) && !digit(lower[i - 1])))
                && (rest.substr(0, 4) == "sip:" || rest.substr(0, 5) == "sips:"
                    || rest.substr(0, 4) == "tel:"))
            return true;
    }
    return false;
}

inline std::string diagnosticText(const std::string& value, size_t limit = 256) {
    using namespace sip_redact_detail;
    if (value.size() > 2048) return "[redacted]";

    // Classify whole tokens before masking digit runs inside them.
    const std::string text = normalizeEntitiesAndDigits(value);
    std::string safe;
    safe.reserve(text.size());
    size_t i = 0;
    while (i < text.size()) {
        if (separator(text[i])) {
            safe += text[i++];
            continue;
        }
        size_t end = i + 1;
        while (end < text.size() && !separator(text[end])) ++end;
        const auto token = std::string_view(text).substr(i, end - i);
        if (diagnosticIdentifier(token)) safe += "[redacted]";
        else safe.append(token);
        i = end;
    }
    safe = maskDigitRuns(scrubStructured(maskHexRuns(safe)));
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

inline void appendSipRoles(std::ostream& out, const SipFailureFacts& f) {
    const bool localKnown = f.fromWire && f.localPort > 0;
    const bool refresh = localKnown && f.akaPortC > 0 && f.localPort == f.refreshPortC
            && f.refreshPortC != f.akaPortC;
    const bool client = localKnown && f.localPort == f.akaPortC;
    const bool server = localKnown && f.localPort == f.akaPortS;
    const bool remoteKnown = f.fromWire && f.remotePort > 0;
    out << " origin=" << sipOrigin(f.fromWire)
        << " sa=" << (refresh ? "refresh" : client || server ? "aka" : "none")
        << " local=" << (!localKnown ? "unknown" : refresh || client ? "port-c"
                                     : server ? "port-s" : "other")
        << " remote=" << (remoteKnown && f.remotePort == f.pcscfPortC ? "pcscf-port-c"
                        : remoteKnown && f.remotePort == f.pcscfPortS ? "pcscf-port-s" : "other")
        << " transport=" << f.transport << " via=" << f.vias;
}

inline std::string formatSipOk(const SipFailureFacts& f) {
    std::ostringstream out;
    out << "SIP_OK method=" << f.method << " code=" << f.code;
    appendSipRoles(out, f);
    return out.str();
}

inline std::string formatSipFailure(const SipFailureFacts& f) {
    std::ostringstream out;
    out << "SIP_FINAL method=" << f.method << " code=" << f.code
        << " reason=\"" << diagnosticText(f.reason, 64) << '\"';
    appendSipRoles(out, f);
    out << " received=" << f.received << " rport=" << f.rport << " rr=" << f.recordRoute
        << " sec-server=" << f.secServer << " sec-verify=" << f.secVerify
        << " pai=" << f.pai << " path=" << f.path << " retry-after="
        << (f.retryAfter ? std::to_string(*f.retryAfter) : "-")
        << " server=\"" << diagnosticText(f.server, 64) << "\"";
    return out.str();
}

}  // namespace hamelinports
