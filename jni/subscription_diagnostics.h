#pragma once
#include <deque>
#include <functional>
#include <set>
#include <string>
#include <tuple>
#include "resip/dum/DialogUsageManager.hxx"
#include "resip/stack/SipMessage.hxx"

namespace hamelinports {
// DUM-thread observation; retire() runs after the thread joins. Keys stay private.
class SubscriptionDiagnostics {
    using Key = std::pair<resip::Data, resip::Data>;
    struct Pending { Key key; resip::Data remote; unsigned seq; std::string role, reason, state; };
    Key mLive;
    bool mHaveLive = false;
    std::deque<Key> mRetired;
    std::deque<Pending> mPending;
    std::set<std::tuple<Key, unsigned, int, int>> mSeen;
    unsigned mInitialSeq = 0;
public:
    std::function<void(const std::string&)> output;
    void retire() noexcept {
        try {
            if (mHaveLive) { mRetired.push_back(mLive); if (mRetired.size() > 4) mRetired.pop_front(); }
            mHaveLive = false; mPending.clear(); mSeen.clear();
        } catch (...) { mHaveLive = false; }
    }
    void observe(const resip::SipMessage& msg, resip::DialogUsageManager::SubscriptionStage stage) noexcept {
        try { observeImpl(msg, stage); } catch (...) {} // No protocol side effects.
    }
private:
    static const char* codeName(int code) {
        if (code == 0) return "NONE";
        if (code == 200) return "S200";
        if (code == 481) return "S481";
        return code < 200 ? "S1XX" : code < 300 ? "S2XX" : code < 400 ? "S3XX" :
               code < 500 ? "S4XX" : code < 600 ? "S5XX" : "S6XX";
    }
    std::pair<std::string,std::string> classify(const Key& key) const {
        if (mHaveLive && key == mLive) return {"REG_LIVE", "NONE"};
        for (const auto& old : mRetired) if (old == key) return {"REG_STALE", "RETIRED_SUBSCRIPTION"};
        if (mHaveLive && key.first == mLive.first) return {"REG_UNKNOWN", "LOCAL_TAG_MISMATCH"};
        return {"REG_UNKNOWN", "NO_MATCHING_SUBSCRIPTION"};
    }
    void emit(const char* method, bool received, int code, const std::string& role,
              const std::string& reason, const std::string& state) {
        if (output) output(std::string("G9 method=") + method + " stage=" +
            (received ? "RX" : "TX_QUEUED") + " code=" + codeName(code) + " role=" + role +
            " reason=" + reason + " state=" + state);
    }
    void observeImpl(const resip::SipMessage& msg, resip::DialogUsageManager::SubscriptionStage stage) {
        using namespace resip;
        const auto method = msg.header(h_CSeq).method();
        const bool received = stage == DialogUsageManager::SubscriptionStage::Received;
        const int code = msg.isResponse() ? msg.header(h_StatusLine).statusCode() : 0;
        const unsigned seq = msg.header(h_CSeq).sequence();
        if (method == SUBSCRIBE) {
            const Key key{msg.header(h_CallId).value(), msg.header(h_From).param(p_tag)};
            if (msg.isRequest()) {
                if (received || !msg.exists(h_Event) || msg.header(h_Event).value() != "reg") return;
                if (!mHaveLive || key != mLive) { retire(); mLive = key; mHaveLive = true; mInitialSeq = seq; }
            }
            auto membership = classify(key);
            if (membership.first == "REG_UNKNOWN") return; // Other event packages are outside scope.
            if (mSeen.size() > 128) mSeen.clear();
            if (!mSeen.insert({key, seq, code, received ? 1 : 0}).second) return;
            emit("SUBSCRIBE", received, code, membership.first,
                 code == 0 ? (seq == mInitialSeq ? "FRESH" : "REFRESH") : "NONE", "UNKNOWN");
            return;
        }
        if (method != NOTIFY) return;
        const Key key{msg.header(h_CallId).value(), msg.header(h_To).param(p_tag)};
        const auto remote = msg.header(h_From).param(p_tag);
        if (msg.isRequest()) {
            if (!received || !msg.exists(h_Event) || msg.header(h_Event).value() != "reg") return;
            auto membership = classify(key);
            std::string state = "UNKNOWN";
            if (msg.exists(h_SubscriptionState)) {
                const auto& value = msg.header(h_SubscriptionState).value();
                state = isEqualNoCase(value, "active") ? "ACTIVE" : isEqualNoCase(value, "pending") ? "PENDING" :
                        isEqualNoCase(value, "terminated") ? "TERMINATED" : "UNKNOWN";
            }
            if (mPending.size() >= 32) mPending.pop_front();
            mPending.push_back({key, remote, seq, membership.first, membership.second, state});
            return;
        }
        if (received) return;
        for (auto i = mPending.begin(); i != mPending.end(); ++i) {
            if (i->key != key || i->remote != remote || i->seq != seq) continue;
            const std::string reason = code == 481 ? (i->role == "REG_LIVE" ? "LIVE_LOOKUP_MISS" : i->reason) :
                                       code == 200 ? "ACCEPTED" : "OTHER_RESPONSE";
            emit("NOTIFY", false, code, i->role, reason, i->state);
            mPending.erase(i);
            return;
        }
    }
};
} // namespace hamelinports
