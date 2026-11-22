#pragma once

#include "sip_log_redact.h"
#include "rutil/Data.hxx"
#include "rutil/Log.hxx"
#include <android/log.h>

namespace hamelinports {

/** The external sink must suppress the library's unsanitized default output. */
class PrivateSipLogger final : public resip::ExternalLogger {
public:
    bool operator()(resip::Log::Level level, const resip::Subsystem&,
            const resip::Data&, const char*, int, const resip::Data&,
            const resip::Data& messageWithHeaders, const resip::Data&) override {
        int priority = level <= resip::Log::Err ? ANDROID_LOG_ERROR
                : level == resip::Log::Warning ? ANDROID_LOG_WARN
                : level == resip::Log::Info ? ANDROID_LOG_INFO : ANDROID_LOG_DEBUG;
        try {
            static const std::regex uri("(?:sips?|tel):[^\\s\"'<>]+", std::regex::icase);
            std::string safe = scrubIdentities(std::string(messageWithHeaders.data(), messageWithHeaders.size()));
            safe = std::regex_replace(safe, uri, "[uri]");
            __android_log_write(priority, "HamelinPortsIms:resip", safe.c_str());
        } catch (...) {
            __android_log_write(priority, "HamelinPortsIms:resip", "SIP diagnostic unavailable");
        }
        return false;
    }
};

}  // namespace hamelinports
