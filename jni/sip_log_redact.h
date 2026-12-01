#pragma once

/* Formatting for diagnostic SIP log lines that must never carry a phone
 * number, an IMSI, a SIP user part or the UE's own address. Plain C++ on
 * std::string (no reSIProcate types), so the host test drives it directly. */

#include <cctype>
#include <initializer_list>
#include <regex>  // Used by sip_private_logger.h.
#include <string_view>
#include <string>

namespace hamelinports {

/** Completely mask structured identifiers; do not expose even short prefixes. */
inline std::string maskedLogValue(const std::string& value) {
    return value.empty() ? "<empty>" : "<redacted>";
}

namespace sip_redact_detail {

inline bool digit(char c) {
    return c >= '0' && c <= '9';
}

inline bool letter(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

inline int hexDigit(char c) {
    if (digit(c)) return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

inline bool space(char c) {
    return c == ' ' || (c >= '\t' && c <= '\r');
}

inline bool separator(char c) {
    return space(c) || c == ',' || c == ';' || c == '<' || c == '>' || c == '"' || c == '\'';
}

inline std::string lowercase(std::string_view text) {
    std::string lower(text);
    for (char& c : lower) {
        if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
    }
    return lower;
}

inline std::string normalizeEntitiesAndDigits(std::string_view text) {
    std::string out;
    out.reserve(text.size());
    size_t i = 0;
    while (i < text.size()) {
        if (text.substr(i, 2) == "&#") {
            size_t end = i + 2;
            int base = 10;
            if (end < text.size() && (text[end] == 'x' || text[end] == 'X')) {
                base = 16;
                ++end;
            }
            const size_t start = end;
            unsigned value = 0;
            while (end < text.size()) {
                const int d = hexDigit(text[end]);
                if (d < 0 || d >= base) break;
                if (value <= 0xff19) value = value * base + d;
                ++end;
            }
            if (start != end && end < text.size() && text[end] == ';') {
                if (value >= 0xff10 && value <= 0xff19) value = '0' + value - 0xff10;
                // Keep decoded controls from injecting log lines.
                out += value >= 32 && value < 127 ? static_cast<char>(value) : ' ';
                i = end + 1;
                continue;
            }
            out.append(text.substr(i, end - i));
            i = end;
        } else if (text.substr(i, 2) == "\xef\xbc" && i + 2 < text.size()
                   && static_cast<unsigned char>(text[i + 2]) >= 0x90
                   && static_cast<unsigned char>(text[i + 2]) <= 0x99) {
            out += '0' + static_cast<unsigned char>(text[i + 2]) - 0x90;
            i += 3;
        } else {
            out += text[i++];
        }
    }
    return out;
}

inline size_t ipv4End(std::string_view text, size_t start) {
    size_t end = start;
    for (int group = 0; group < 4; ++group) {
        if (group && (end == text.size() || text[end++] != '.')) return start;
        const size_t first = end;
        while (end < text.size() && end - first < 3 && digit(text[end])) ++end;
        if (end == first) return start;
    }
    return end;
}

inline size_t ipv6End(std::string_view text, size_t start) {
    size_t end = start;
    // Two colon-terminated groups distinguish an address from a single port.
    for (int group = 0; group < 2; ++group) {
        const size_t first = end;
        while (end < text.size() && end - first < 4 && hexDigit(text[end]) >= 0) ++end;
        if (end == text.size() || text[end++] != ':') return start;
    }
    while (end < text.size() && (hexDigit(text[end]) >= 0 || text[end] == ':' || text[end] == '.'))
        ++end;
    if (end < text.size() && text[end] == '%') {
        size_t zone = end + 1;
        while (zone < text.size() && (letter(text[zone]) || digit(text[zone])
               || text[zone] == '_' || text[zone] == '.' || text[zone] == '-'))
            ++zone;
        if (zone > end + 1) end = zone;
    }
    return end;
}

inline size_t securityNameLength(std::string_view text) {
    for (std::string_view name : {"spi-c", "spi-s", "port-c", "port-s", "spi"}) {
        if (text.substr(0, name.size()) != name) continue;
        if (text.size() == name.size() || text[name.size()] == '='
                || text[name.size()] == ' ' || text[name.size()] == '\t')
            return name.size();
    }
    return 0;
}

inline std::string scrubStructured(std::string_view text) {
    const std::string lower = lowercase(text);
    std::string out;
    out.reserve(text.size());
    size_t uriEnd = 0;
    size_t i = 0;
    while (i < text.size()) {
        const auto token = std::string_view(lower).substr(i);
        const bool wordStart = i == 0 || (!letter(text[i - 1]) && !digit(text[i - 1]));
        if (token.substr(0, 14) == "urn:gsma:imei:" || token.substr(0, 9) == "urn:uuid:") {
            out += token[4] == 'g' ? "urn:gsma:imei:*" : "[redacted]";
            while (i < text.size() && !separator(text[i])) ++i;
            continue;
        }
        const size_t name = wordStart ? securityNameLength(token) : 0;
        if (name) {
            size_t end = i + name;
            while (end < text.size() && (text[end] == ' ' || text[end] == '\t')) ++end;
            if (end < text.size() && text[end] == '=') {
                ++end;
                while (end < text.size() && (text[end] == ' ' || text[end] == '\t')) ++end;
                if (end < text.size() && (text[end] == '"' || text[end] == '\'')) {
                    const char quote = text[end++];
                    while (end < text.size() && text[end] != quote
                           && text[end] != '\r' && text[end] != '\n') {
                        if (text[end] == '\\' && end + 1 < text.size() && text[end + 1] == quote)
                            ++end;
                        ++end;
                    }
                    if (end < text.size() && text[end] == quote) ++end;
                } else {
                    while (end < text.size() && !space(text[end]) && text[end] != ';'
                           && text[end] != ',') ++end;
                }
                out.append(text.substr(i, name));
                out += "=<redacted>";
                i = end;
                continue;
            }
        }
        if (wordStart && token.substr(0, 4) == "tel:") {
            out += "tel:*";
            i += 4;
            while (i < text.size() && !separator(text[i])) ++i;
            continue;
        }
        const size_t scheme = !wordStart ? 0 : token.substr(0, 5) == "sips:" ? 5
                                            : token.substr(0, 4) == "sip:" ? 4 : 0;
        if (scheme) {
            // Reuse the end when a token contains several schemes without a user part.
            if (uriEnd < i + scheme) {
                uriEnd = i + scheme;
                while (uriEnd < text.size() && text[uriEnd] != '@' && !separator(text[uriEnd]))
                    ++uriEnd;
            }
            out.append(text.substr(i, scheme));
            i += scheme;
            if (uriEnd < text.size() && text[uriEnd] == '@') {
                out += "*@";
                i = uriEnd + 1;
            }
            continue;
        }
        size_t end = ipv6End(text, i);
        if (end == i && digit(text[i])) end = ipv4End(text, i);
        if (end != i) {
            out += "[ip]";
            i = end;
            continue;
        }
        out += text[i++];
    }
    return out;
}

inline std::string maskHexRuns(std::string_view text) {
    std::string out;
    out.reserve(text.size());
    size_t i = 0;
    while (i < text.size()) {
        if (hexDigit(text[i]) < 0) {
            out += text[i++];
            continue;
        }
        size_t end = i;
        bool allDigits = true;
        while (end < text.size() && hexDigit(text[end]) >= 0) {
            allDigits &= digit(text[end]);
            ++end;
        }
        if (!allDigits && end - i >= 16) {
            if (!out.empty() && out.back() == '+') out.pop_back();
            out += '#';
        } else {
            out.append(text.substr(i, end - i));
        }
        i = end;
    }
    return out;
}

inline std::string maskDigitRuns(std::string_view text) {
    std::string out;
    out.reserve(text.size());
    size_t i = 0;
    while (i < text.size()) {
        if (!digit(text[i])) {
            out += text[i++];
            continue;
        }
        size_t end = i;
        size_t digits = 0;
        size_t lastDigit = i;
        while (end < text.size()) {
            const char c = text[end];
            if (digit(c)) {
                ++digits;
                lastDigit = end + 1;
            } else if (c != ' ' && c != '-' && c != '.' && c != '(' && c != ')'
                       && c != '/' && c != '_') {
                break;
            }
            ++end;
        }
        if (digits >= 7) {
            if (!out.empty() && out.back() == '+') out.pop_back();
            out += '#';
            i = lastDigit;
        } else {
            out.append(text.substr(i, end - i));
            i = end;
        }
    }
    return out;
}

}  // namespace sip_redact_detail

inline std::string scrubIdentities(const std::string& in) {
    using namespace sip_redact_detail;
    return maskDigitRuns(scrubStructured(maskHexRuns(normalizeEntitiesAndDigits(in))));
}

/** "scheme:host[:port]" of a network node's URI (PAI), without the user part; tel: has no host. */
inline std::string uriHostOnly(const std::string& scheme, const std::string& host, int port) {
    if (scheme.empty() || host.empty() || scheme == "tel") return (scheme.empty() ? "?" : scheme) + ":*";
    std::string h = host.find(':') != std::string::npos && host.front() != '[' ? "[" + host + "]" : host;
    return scheme + ":" + scrubIdentities(h) + (port > 0 ? ":" + std::to_string(port) : "");
}

/** Address family of a host, the only part of the UE's own address that is logged. */
inline const char* hostKind(const std::string& host) {
    if (host.find(':') != std::string::npos) return "v6";
    if (host.empty()) return "none";
    for (char c : host) {
        if (!std::isdigit(static_cast<unsigned char>(c)) && c != '.') return "name";
    }
    return "v4";
}

/** One Contact of a REGISTER 200 OK, user and host masked: "#1 sip:*@v6:5060 smsip expires=3600". */
inline std::string maskedContact(int index, const std::string& scheme, const std::string& host,
                                 int port, bool smsip, int expires) {
    std::string s = "#" + std::to_string(index) + " " + (scheme.empty() ? "?" : scheme) + ":*@"
            + hostKind(host);
    if (port > 0) s += ":" + std::to_string(port);
    s += smsip ? " smsip" : " no-smsip";
    if (expires >= 0) s += " expires=" + std::to_string(expires);
    return s;
}

}  // namespace hamelinports
