#pragma once

#include <algorithm>
#include <initializer_list>
#include <string>
#include <string_view>
#include <vector>

namespace hamelinports {
namespace reginfo_detail {

inline bool space(char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

inline std::string_view localName(std::string_view name) {
    const auto colon = name.rfind(':');
    return colon == name.npos ? name : name.substr(colon + 1);
}

inline std::string enumValue(std::string_view value,
                             std::initializer_list<std::string_view> allowed) {
    return std::find(allowed.begin(), allowed.end(), value) == allowed.end()
            ? "other" : std::string(value);
}

inline bool decimal(std::string_view value) {
    return !value.empty() && value.size() <= 6 &&
            std::all_of(value.begin(), value.end(), [](char c) { return c >= '0' && c <= '9'; });
}

class Scanner {
public:
    explicit Scanner(std::string_view xml) : mRest(xml) {}

    bool run() {
        while (!mRest.empty()) {
            if (mRest.front() != '<') {
                const auto end = mRest.find('<');
                const auto text = mRest.substr(0, end);
                if (mStack.empty() && !std::all_of(text.begin(), text.end(), space)) return false;
                mRest.remove_prefix(text.size());
                continue;
            }
            if (take("<!--")) {
                if (!skipThrough("-->")) return false;
                continue;
            }
            if (take("<?")) {
                if (!skipThrough("?>")) return false;
                continue;
            }
            if (take("<![CDATA[")) {
                if (mStack.empty() || !skipThrough("]]>")) return false;
                continue;
            }
            if (!tag()) return false;
        }
        return mRootSeen && mStack.empty();
    }

    std::string summary() const {
        std::string out = "REGINFO version=" + mVersion + " state=" + mState
                + " regs=" + std::to_string(mRegistrations);
        for (size_t i = 0; i < mReported.size(); ++i) {
            const auto& reg = mReported[i];
            out += " #" + std::to_string(i + 1) + " state=" + reg.state
                    + " contacts=" + std::to_string(reg.contacts) + " [" + reg.details + "]";
        }
        out += " contacts-total=" + std::to_string(mContacts);
        if (mRegistrations > mReported.size() || mContacts > mReportedContacts) out += " truncated=1";
        return out;
    }

private:
    struct Registration {
        std::string state, details;
        size_t contacts = 0;
    };

    bool take(std::string_view prefix) {
        if (mRest.substr(0, prefix.size()) != prefix) return false;
        mRest.remove_prefix(prefix.size());
        return true;
    }

    bool skipThrough(std::string_view delimiter) {
        const auto end = mRest.find(delimiter);
        if (end == mRest.npos) return false;
        mRest.remove_prefix(end + delimiter.size());
        return true;
    }

    void whitespace() {
        while (!mRest.empty() && space(mRest.front())) mRest.remove_prefix(1);
    }

    std::string_view name() {
        size_t n = 0;
        while (n < mRest.size()) {
            const char c = mRest[n];
            if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  c == '_' || c == ':' || (n && ((c >= '0' && c <= '9') || c == '-' || c == '.'))))
                break;
            ++n;
        }
        const auto value = mRest.substr(0, n);
        mRest.remove_prefix(n);
        return value;
    }

    bool tag() {
        take("<");
        const bool close = take("/");
        const auto qualified = name();
        if (qualified.empty()) return false;
        if (close) {
            whitespace();
            if (mStack.empty() || mStack.back().qualified != qualified || !take(">")) return false;
            mStack.pop_back();
            return true;
        }

        if (mStack.size() == 64) return false;

        std::string_view version, state, event, expires, duration;
        bool empty = false;
        while (true) {
            const size_t before = mRest.size();
            whitespace();
            if (take(">")) break;
            if (take("/>")) {
                empty = true;
                break;
            }
            if (before == mRest.size()) return false;
            const auto attribute = name();
            whitespace();
            if (attribute.empty() || !take("=")) return false;
            whitespace();
            if (mRest.empty() || (mRest.front() != '"' && mRest.front() != '\'')) return false;
            const char quote = mRest.front();
            mRest.remove_prefix(1);
            const auto end = mRest.find(quote);
            if (end == mRest.npos) return false;
            const auto value = mRest.substr(0, end);
            if (value.find('<') != value.npos) return false;
            mRest.remove_prefix(end + 1);
            if (attribute == "version") version = value;
            else if (attribute == "state") state = value;
            else if (attribute == "event") event = value;
            else if (attribute == "expires") expires = value;
            else if (attribute == "duration-registered") duration = value;
        }

        const auto element = localName(qualified);
        if (mStack.empty()) {
            if (mRootSeen || element != "reginfo") return false;
            mRootSeen = true;
            mVersion = decimal(version) ? std::string(version) : "-";
            mState = enumValue(state, {"full", "partial"});
        } else if (mStack.size() == 1 && element == "registration") {
            if (++mRegistrations <= kLimit)
                mReported.push_back({enumValue(state, {"active", "terminated"}), {}, 0});
        } else if (mStack.size() == 2 && mStack.back().registration
                   && element == "contact") {
            ++mContacts;
            if (mRegistrations <= kLimit) {
                auto& reg = mReported.back();
                ++reg.contacts;
                if (mReportedContacts < kLimit) {
                    if (!reg.details.empty()) reg.details += ", ";
                    reg.details += enumValue(state, {"active", "terminated"}) + "/"
                            + enumValue(event, {"registered", "created", "refreshed", "shortened",
                                               "expired", "deactivated", "probation", "unregistered",
                                               "rejected"});
                    if (decimal(expires)) reg.details += " expires=" + std::string(expires);
                    if (decimal(duration))
                        reg.details += " duration-registered=" + std::string(duration);
                    ++mReportedContacts;
                }
            }
        }
        if (!empty) mStack.push_back({qualified, element == "registration"});
        return true;
    }

    static constexpr size_t kLimit = 8;
    std::string_view mRest;
    struct Element {
        std::string_view qualified;
        bool registration;
    };
    std::vector<Element> mStack;
    std::vector<Registration> mReported;
    std::string mVersion, mState;
    bool mRootSeen = false;
    size_t mRegistrations = 0, mContacts = 0, mReportedContacts = 0;
};

}  // namespace reginfo_detail

inline std::string summarizeReginfo(std::string_view xml) {
    if (xml.size() <= 64 * 1024) {
        reginfo_detail::Scanner scanner(xml);
        if (scanner.run()) return scanner.summary();
    }
    return "REGINFO unparsable";
}

}  // namespace hamelinports
