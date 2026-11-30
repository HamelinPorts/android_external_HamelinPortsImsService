#include "call_listener_slot.h"

namespace hamelinports {

namespace {

constexpr const char* kCall = "org/hamelinports/ims/sip/CallSessionListener";
constexpr const char* kIncoming = "org/hamelinports/ims/sip/IncomingCallListener";
constexpr const char* kSms = "org/hamelinports/ims/sip/SmsSessionListener";
constexpr const char* kRegistration = "org/hamelinports/ims/sip/RegistrationListener";
constexpr const char* kAka = "org/hamelinports/ims/sip/AkaProvider";

constexpr const char* kAnswerSig =
        "(Ljava/lang/String;IIIILjava/lang/String;Ljava/lang/String;)V";

const ListenerMethodSpec kSpecs[] = {
    {kCall, "onProvisional", "(ILjava/lang/String;)V", &ListenerMethodIds::callProvisional},
    {kCall, "onConnected", "(ILjava/lang/String;)V", &ListenerMethodIds::callConnected},
    {kCall, "onTerminated", "(ILjava/lang/String;)V", &ListenerMethodIds::callTerminated},
    {kCall, "onFailure", "(ILjava/lang/String;)V", &ListenerMethodIds::callFailure},
    {kCall, "onAnswerWithEvents", "(Ljava/lang/String;IIIILjava/lang/String;Ljava/lang/String;III)V", &ListenerMethodIds::callAnswer},
    {kCall, "onAnswerVideo", kAnswerSig, &ListenerMethodIds::callAnswerVideo},
    {kCall, "onModificationResult", "(JII)V", &ListenerMethodIds::callModificationResult},
    {kCall, "onModificationRecovery", "(JI)V", &ListenerMethodIds::callModificationRecovery},
    {kCall, "onRemoteOffer", "(J[B)V", &ListenerMethodIds::callRemoteOffer},
    {kCall, "onRemoteCommitted", "(JI)V", &ListenerMethodIds::callRemoteCommitted},
    {kCall, "onNegotiatedDirection", "(I)V", &ListenerMethodIds::callNegotiatedDirection},
    {kCall, "onNegotiatedVideoDirection", "(I)V", &ListenerMethodIds::callNegotiatedVideoDirection},
    {kCall, "onSessionFrozen", "(J)V", &ListenerMethodIds::callSessionFrozen},
    /* (audioIp, audioPort, audioRtcp, audioPt, audioRate, audioCodec, audioFmtp,
     *  videoIp, videoPort, videoRtcp, videoPt, videoRate, videoCodec, videoFmtp) */
    {kCall, "onRemoteReinvite",
     "(Ljava/lang/String;IIIILjava/lang/String;Ljava/lang/String;"
     "Ljava/lang/String;IIIILjava/lang/String;Ljava/lang/String;)V",
     &ListenerMethodIds::callRemoteReinvite},
    /* (callId, fromUri, remoteIp, remotePort, rtcpPort, pt, clockRate, codecName, fmtp) */
    {kIncoming, "onIncomingInvite",
     "(Ljava/lang/String;Ljava/lang/String;"
     "Ljava/lang/String;IIIILjava/lang/String;Ljava/lang/String;[B)V",
     &ListenerMethodIds::incomingInvite},
    {kIncoming, "onIncomingInviteVideo",
     "(Ljava/lang/String;Ljava/lang/String;IIIILjava/lang/String;Ljava/lang/String;)V",
     &ListenerMethodIds::incomingInviteVideo},
    {kIncoming, "onIncomingCancelled", "(Ljava/lang/String;I)V",
     &ListenerMethodIds::incomingCancelled},
    {kSms, "onSendSuccess", "(ILjava/lang/String;)V", &ListenerMethodIds::smsSendSuccess},
    {kSms, "onSendFailure", "(IILjava/lang/String;)V", &ListenerMethodIds::smsSendFailure},
    {kSms, "onIncomingSms", "([B)V", &ListenerMethodIds::smsIncoming},
    {kRegistration, "onRegistered", "(Ljava/lang/String;)V", &ListenerMethodIds::registered},
    {kRegistration, "onDeregistered", "(ILjava/lang/String;IZ)V",
     &ListenerMethodIds::deregistered},
    {kRegistration, "onExpiresReported", "(I)V", &ListenerMethodIds::expiresReported},
    {kRegistration, "onRemoved", "(IZ)V", &ListenerMethodIds::removed},
    {kRegistration, "onKeepalive", "(II)V", &ListenerMethodIds::keepalive},
    {kAka, "onAuthChallenge",
     "([B[BJJIILjava/lang/String;)Lorg/hamelinports/ims/sip/AkaResult;",
     &ListenerMethodIds::authChallenge},
};

}  // namespace

const ListenerMethodSpec* listenerMethodSpecs(size_t* count) {
    *count = sizeof(kSpecs) / sizeof(kSpecs[0]);
    return kSpecs;
}

int resolveListenerMethods(JNIEnv* env, ListenerMethodIds* ids, MissingIdLogger log) {
    int missing = 0;
    for (const ListenerMethodSpec& spec : kSpecs) {
        jclass iface = env->FindClass(spec.interfaceName);
        if (iface == nullptr) {
            if (env->ExceptionCheck()) env->ExceptionClear();
            ids->*spec.id = nullptr;
            if (log) log(spec.interfaceName, spec.name, spec.signature);
            missing++;
            continue;
        }
        jmethodID id = env->GetMethodID(iface, spec.name, spec.signature);
        if (id == nullptr && env->ExceptionCheck()) env->ExceptionClear();
        env->DeleteLocalRef(iface);
        ids->*spec.id = id;
        if (id == nullptr) {
            if (log) log(spec.interfaceName, spec.name, spec.signature);
            missing++;
        }
    }
    return missing;
}

int resolveAkaResult(JNIEnv* env, AkaResultIds* ids, MissingIdLogger log) {
    constexpr const char* owner = "org/hamelinports/ims/sip/AkaResult";
    *ids = AkaResultIds{};
    jclass cls = env->FindClass(owner);
    int missing = 0;
    if (!cls) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        if (log) log(owner, "<class>", "");
        missing++;
    } else {
        ids->resultClass = static_cast<jclass>(env->NewGlobalRef(cls));
        if (!ids->resultClass) {
            if (env->ExceptionCheck()) env->ExceptionClear();
            if (log) log(owner, "<global-ref>", "");
            missing++;
        }
    }
    const struct { const char* name; jfieldID AkaResultIds::*id; } fields[] = {
        {"res", &AkaResultIds::res}, {"ck", &AkaResultIds::ck},
        {"ik", &AkaResultIds::ik}, {"auts", &AkaResultIds::auts},
    };
    for (const auto& field : fields) {
        jfieldID id = cls ? env->GetFieldID(cls, field.name, "[B") : nullptr;
        if (!id) {
            if (env->ExceptionCheck()) env->ExceptionClear();
            if (log) log(owner, field.name, "[B");
            missing++;
        }
        ids->*field.id = id;
    }
    if (cls) env->DeleteLocalRef(cls);
    return missing;
}

jint initializeJni(JavaVM* vm, ListenerMethodIds* methods, AkaResultIds* aka, MissingIdLogger log) {
    JNIEnv* env = nullptr;
    if (vm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) != JNI_OK || !env) {
        if (log) log("JNIEnv", "GetEnv", "JNI_VERSION_1_6");
        return JNI_ERR;
    }
    int missing = resolveListenerMethods(env, methods, log);
    missing += resolveAkaResult(env, aka, log);
    if (missing) {
        if (aka->resultClass) env->DeleteGlobalRef(aka->resultClass);
        *aka = AkaResultIds{};
        *methods = ListenerMethodIds{};
        return JNI_ERR;
    }
    return JNI_VERSION_1_6;
}

void ListenerSlot::set(JNIEnv* env, jobject listener) {
    jobject next = listener ? env->NewGlobalRef(listener) : nullptr;
    jobject previous;
    {
        std::lock_guard<std::mutex> g(mMu);
        previous = mGlobal;
        mGlobal = next;
    }
    /* An upcall that read the previous listener holds its own local reference. */
    if (previous) env->DeleteGlobalRef(previous);
}

jobject ListenerSlot::newLocalRef(JNIEnv* env) const {
    std::lock_guard<std::mutex> g(mMu);
    return mGlobal ? env->NewLocalRef(mGlobal) : nullptr;
}

bool ListenerSlot::isSet() const {
    std::lock_guard<std::mutex> g(mMu);
    return mGlobal != nullptr;
}

}  // namespace hamelinports
