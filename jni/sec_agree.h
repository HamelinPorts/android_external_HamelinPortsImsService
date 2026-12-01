#pragma once

/* Choice of the ESP mechanism from the P-CSCF's Security-Server list
 * (RFC 3329 §2.3, TS 33.203 §7.1/§7.2, TS 24.229 §5.1.1.5.1). Plain C++ on
 * std::string (no reSIProcate types), so the host test drives it directly. */

#include <cctype>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <utility>
#include <vector>

namespace hamelinports {

/** One mechanism of a Security-Client/-Server list: "name;param=value;...". */
struct SecMechanism {
    std::string name;  /* lower case */
    std::vector<std::pair<std::string, std::string>> params;  /* names lower case */

    /** The value of {@code key}, or nullptr if absent. Valueless params map to "". */
    const std::string* param(const char* key) const {
        for (const auto& p : params) {
            if (p.first == key) return &p.second;
        }
        return nullptr;
    }
};

/** An integrity/encryption pair the UE offers in Security-Client, with its SPIs. */
struct EspOffer {
    std::string alg;   /* lower case */
    std::string ealg;  /* lower case; "null" if absent */
    bool        hasSpis = false;  /* spi-c and spi-s present and valid */
    uint32_t    spiC = 0;
    uint32_t    spiS = 0;
};

/** The Security-Server entry the UE uses for its SAs. */
struct EspChoice {
    size_t      index = 0;  /* position in the Security-Server list */
    std::string alg;        /* lower case, one of the offered algorithms */
    uint32_t    spiC = 0;
    uint32_t    spiS = 0;
    uint16_t    portC = 0;
    uint16_t    portS = 0;
};

namespace sec_agree_detail {

inline std::string trim(const std::string& s) {
    size_t lo = s.find_first_not_of(" \t\r\n");
    if (lo == std::string::npos) return std::string();
    size_t hi = s.find_last_not_of(" \t\r\n");
    return s.substr(lo, hi - lo + 1);
}

inline std::string lower(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

/** Decimal in [min, max], nothing else; false otherwise. */
inline bool parseDecimal(const std::string& s, uint64_t min, uint64_t max, uint64_t* out) {
    if (s.empty() || s.size() > 10) return false;
    uint64_t v = 0;
    for (char c : s) {
        if (c < '0' || c > '9') return false;
        v = v * 10 + static_cast<uint64_t>(c - '0');
    }
    if (v < min || v > max) return false;
    *out = v;
    return true;
}

/** RFC 3261 qvalue ("0"/"1" with up to three decimals) in thousandths; -1 if malformed. */
inline int parseQValue(const std::string& s) {
    if (s.empty() || (s[0] != '0' && s[0] != '1')) return -1;
    int milli = (s[0] - '0') * 1000;
    if (s.size() == 1) return milli;
    if (s[1] != '.' || s.size() > 5) return -1;
    int scale = 100;
    for (size_t i = 2; i < s.size(); i++, scale /= 10) {
        if (s[i] < '0' || s[i] > '9') return -1;
        milli += (s[i] - '0') * scale;
    }
    return milli <= 1000 ? milli : -1;
}

/** RFC 4303 §2.1: SPIs 1..255 are reserved, 0 means "no SA". */
constexpr uint64_t kMinSpi = 256;

}  // namespace sec_agree_detail

/** Splits a header value into its comma-separated mechanisms, trimmed, empties dropped. */
inline std::vector<std::string> splitMechanismList(const std::string& value) {
    std::vector<std::string> out;
    size_t start = 0;
    while (start <= value.size()) {
        size_t comma = value.find(',', start);
        if (comma == std::string::npos) comma = value.size();
        std::string one = sec_agree_detail::trim(value.substr(start, comma - start));
        if (!one.empty()) out.push_back(one);
        start = comma + 1;
    }
    return out;
}

/** Parses "name;key=value;..." (one mechanism). False if the name is empty. */
inline bool parseMechanism(const std::string& text, SecMechanism* out) {
    using sec_agree_detail::lower;
    using sec_agree_detail::trim;
    SecMechanism m;
    size_t semi = text.find(';');
    m.name = lower(trim(text.substr(0, semi)));
    if (m.name.empty()) return false;
    while (semi != std::string::npos) {
        size_t next = text.find(';', semi + 1);
        std::string kv = text.substr(semi + 1,
                next == std::string::npos ? std::string::npos : next - semi - 1);
        size_t eq = kv.find('=');
        std::string key = lower(trim(kv.substr(0, eq)));
        if (!key.empty()) {
            m.params.emplace_back(key, eq == std::string::npos ? std::string()
                                                               : trim(kv.substr(eq + 1)));
        }
        semi = next;
    }
    *out = std::move(m);
    return true;
}

/**
 * The ipsec-3gpp alg/ealg pairs of a Security-Client value, with their SPIs.
 * Absent ealg is NULL. A pair without valid spi-c/spi-s is kept with
 * hasSpis false.
 */
inline std::vector<EspOffer> offeredEsp(const std::string& securityClient) {
    using sec_agree_detail::kMinSpi;
    using sec_agree_detail::parseDecimal;
    std::vector<EspOffer> out;
    for (const std::string& text : splitMechanismList(securityClient)) {
        SecMechanism m;
        if (!parseMechanism(text, &m) || m.name != "ipsec-3gpp") continue;
        const std::string* alg = m.param("alg");
        if (!alg || alg->empty()) continue;
        const std::string* ealg = m.param("ealg");
        EspOffer o;
        o.alg = sec_agree_detail::lower(*alg);
        o.ealg = ealg ? sec_agree_detail::lower(*ealg) : std::string("null");
        const std::string* spiC = m.param("spi-c");
        const std::string* spiS = m.param("spi-s");
        uint64_t vSpiC, vSpiS;
        if (spiC && spiS && parseDecimal(*spiC, kMinSpi, UINT32_MAX, &vSpiC) &&
            parseDecimal(*spiS, kMinSpi, UINT32_MAX, &vSpiS)) {
            o.hasSpis = true;
            o.spiC = static_cast<uint32_t>(vSpiC);
            o.spiS = static_cast<uint32_t>(vSpiS);
        }
        out.push_back(std::move(o));
    }
    return out;
}

/**
 * Picks the Security-Server mechanism to build the SAs from: an ipsec-3gpp
 * transport-mode ESP entry whose alg/ealg pair the UE offered and that carries
 * all of spi-c, spi-s, port-c and port-s. The two SPIs and the two ports must
 * differ, and neither SPI may equal one of the UE's (TS 33.203 §7.1: the SPIs
 * of an SA set are unique); an offer without our own SPIs qualifies nothing.
 * Among the qualifying entries the highest q wins (an absent or malformed q
 * ranks lowest), equal q keeps list order. Entries that do not qualify are
 * skipped, never filled with 0, and {@code notes} gets one line per skipped
 * entry. False if no entry qualifies.
 */
inline bool chooseEspMechanism(const std::vector<std::string>& serverMechanisms,
                               const std::vector<EspOffer>& offered,
                               EspChoice* choice,
                               std::vector<std::string>* notes) {
    using sec_agree_detail::kMinSpi;
    using sec_agree_detail::lower;
    using sec_agree_detail::parseDecimal;
    using sec_agree_detail::parseQValue;
    auto skip = [notes](size_t i, const std::string& why) {
        if (notes) notes->push_back("#" + std::to_string(i) + " skipped: " + why);
    };

    bool found = false;
    int bestQ = -1;
    for (size_t i = 0; i < serverMechanisms.size(); i++) {
        SecMechanism m;
        if (!parseMechanism(serverMechanisms[i], &m)) {
            skip(i, "unparsable");
            continue;
        }
        if (m.name != "ipsec-3gpp") {
            skip(i, "mechanism " + m.name);
            continue;
        }
        const std::string* prot = m.param("prot");
        if (prot && lower(*prot) != "esp") {
            skip(i, "prot " + *prot);
            continue;
        }
        /* TS 33.203 §7.1: transport mode, the default if mod is absent. */
        const std::string* mod = m.param("mod");
        if (mod && lower(*mod) != "trans") {
            skip(i, "mod " + *mod);
            continue;
        }
        const std::string* algP = m.param("alg");
        if (!algP || algP->empty()) {
            skip(i, "no alg");
            continue;
        }
        const std::string alg = lower(*algP);
        const std::string* ealgP = m.param("ealg");
        const std::string ealg = ealgP ? lower(*ealgP) : std::string("null");
        const EspOffer* ours = nullptr;
        for (const EspOffer& o : offered) {
            if (o.alg == alg && o.ealg == ealg) {
                ours = &o;
                break;
            }
        }
        if (!ours) {
            skip(i, "alg " + alg + " ealg " + ealg + " not offered");
            continue;
        }
        const std::string* spiC = m.param("spi-c");
        const std::string* spiS = m.param("spi-s");
        const std::string* portC = m.param("port-c");
        const std::string* portS = m.param("port-s");
        if (!spiC || !spiS || !portC || !portS) {
            skip(i, "alg " + alg + " without spi-c/spi-s/port-c/port-s");
            continue;
        }
        uint64_t vSpiC, vSpiS, vPortC, vPortS;
        if (!parseDecimal(*spiC, kMinSpi, UINT32_MAX, &vSpiC) ||
            !parseDecimal(*spiS, kMinSpi, UINT32_MAX, &vSpiS) ||
            !parseDecimal(*portC, 1, UINT16_MAX, &vPortC) ||
            !parseDecimal(*portS, 1, UINT16_MAX, &vPortS)) {
            skip(i, "alg " + alg + " with an invalid SPI or port");
            continue;
        }
        if (vSpiC == vSpiS) {
            skip(i, "duplicate SPI");
            continue;
        }
        if (vPortC == vPortS) {
            skip(i, "duplicate port");
            continue;
        }
        if (!ours->hasSpis) {
            skip(i, "UE SPIs unknown");
            continue;
        }
        if (vSpiC == ours->spiC || vSpiC == ours->spiS || vSpiS == ours->spiC ||
            vSpiS == ours->spiS) {
            skip(i, "SPI collides with the UE's");
            continue;
        }
        const std::string* qP = m.param("q");
        const int q = qP ? parseQValue(*qP) : -1;
        if (found && q <= bestQ) {
            skip(i, "alg " + alg + " ranks below #" + std::to_string(choice->index));
            continue;
        }
        if (found && notes) {
            notes->push_back("#" + std::to_string(choice->index) + " skipped: ranks below #" +
                             std::to_string(i));
        }
        found = true;
        bestQ = q;
        choice->index = i;
        choice->alg = alg;
        choice->spiC = static_cast<uint32_t>(vSpiC);
        choice->spiS = static_cast<uint32_t>(vSpiS);
        choice->portC = static_cast<uint16_t>(vPortC);
        choice->portS = static_cast<uint16_t>(vPortS);
    }
    return found;
}

}  // namespace hamelinports
