#pragma once
#include "resip/stack/Tuple.hxx"

namespace hamelinports {
/** DUM-thread-only association with the last protected REGISTER response's TCP flow. */
class RegisteredKeepaliveFlow {
public:
    void registered(bool enabled, const resip::Tuple& source, unsigned clientTransport,
                    int protectedServerPort) {
        mSequence = 0;
        mValid = enabled && source.getType() == resip::TCP && source.mFlowKey != 0
                && clientTransport != 0 && source.mTransportKey == clientTransport
                && protectedServerPort > 0 && source.getPort() == protectedServerPort;
        if (mValid) {
            mFlow = source;
            mFlow.onlyUseExistingConnection = true;
        }
    }
    bool ping(int sequence, resip::Tuple& target) {
        if (!mValid || sequence <= 0) return false;
        target = mFlow;
        target.onlyUseExistingConnection = true;
        mSequence = sequence;
        return true;
    }
    int pong(const resip::Tuple& source) {
        if (!mValid || mSequence == 0 || !(source == mFlow)
                || source.mFlowKey != mFlow.mFlowKey
                || source.mTransportKey != mFlow.mTransportKey) return 0;
        int sequence = mSequence;
        mSequence = 0;
        return sequence;
    }
private:
    resip::Tuple mFlow;
    bool mValid = false;
    int mSequence = 0;
};
}
