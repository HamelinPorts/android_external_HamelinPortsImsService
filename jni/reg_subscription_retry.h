#pragma once
#include <algorithm>
#include <cstdint>

namespace hamelinports {
// Owned and polled by the DUM thread; no detached timers survive teardown.
class RegSubscriptionRetry {
    uint64_t mDue = 0;
    unsigned mDelay = 5000;
    bool mPending = false;
public:
    void reset() { mDue = 0; mDelay = 5000; mPending = false; }
    void accepted() { reset(); }
    bool pending() const { return mPending; }
    bool due(uint64_t now) const { return mPending && now >= mDue; }
    uint64_t deadline() const { return mDue; }
    void dispatched() { mPending = false; }
    void terminated(uint64_t now, unsigned retryAfterSeconds = 0) {
        if (mPending) return;
        mPending = true;
        mDue = now + std::max<uint64_t>(mDelay, uint64_t(retryAfterSeconds) * 1000);
        mDelay = std::min(mDelay * 2, 300000u);
    }
};
} // namespace hamelinports
