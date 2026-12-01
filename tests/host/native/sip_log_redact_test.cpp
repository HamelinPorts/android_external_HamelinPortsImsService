/*
 * Host test of the SIP diagnostic log formatting (jni/sip_log_redact.h): no
 * phone number, IMSI, SIP user part or UE address survives into a log
 * fragment. Exit status 0 = every check passed.
 */
#include "sip_log_redact.h"
#include "sip_failure_diag.h"
#include "reginfo_summary.h"

#include <stdio.h>

#include <string>

namespace {

int gChecks = 0;
int gFailures = 0;

#define CHECK(cond)                                                     \
    do {                                                                \
        ++gChecks;                                                      \
        if (!(cond)) {                                                  \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            ++gFailures;                                                \
        }                                                               \
    } while (0)

#define CHECK_EQ(got, want)                                                       \
    do {                                                                          \
        ++gChecks;                                                                \
        if ((got) != (want)) {                                                    \
            fprintf(stderr, "FAIL %s:%d: got \"%s\" want \"%s\"\n", __FILE__,     \
                    __LINE__, std::string(got).c_str(), std::string(want).c_str()); \
            ++gFailures;                                                          \
        }                                                                         \
    } while (0)

using hamelinports::maskedContact;
using hamelinports::scrubIdentities;
using hamelinports::uriHostOnly;

/* Documentation values only: a fictional NANP number (555-01xx), an IMSI of the
 * test network (MCC 001, MNC 01), RFC 3849 / RFC 5737 addresses. */
const char* const kMsisdn = "12025550123";
const char* const kImsi = "001010123456789";

bool hasNoIdentity(const std::string& s) {
    return s.find(kMsisdn) == std::string::npos && s.find(kImsi) == std::string::npos
            && s.find("5550123") == std::string::npos && s.find("alice") == std::string::npos
            && s.find("2001:db8:1:2") == std::string::npos && s.find("198.51.100.") == std::string::npos;
}

void userPartsAreMasked() {
    CHECK_EQ(scrubIdentities("sip:+12025550123@ims.mnc001.mcc001.3gppnetwork.org"),
             "sip:*@ims.mnc001.mcc001.3gppnetwork.org");
    CHECK_EQ(scrubIdentities("<sips:alice@example.com>;tag=1"), "<sips:*@example.com>;tag=1");
    CHECK_EQ(scrubIdentities("tel:+12025550123;phone-context=x"), "tel:*;phone-context=x");
    CHECK_EQ(scrubIdentities("sip:192.0.2.10:5060"), "sip:[ip]:5060");
    CHECK_EQ(scrubIdentities("msip:alice@x"), "msip:alice@x");  /* not a URI scheme */
    CHECK_EQ(scrubIdentities("xsips:alice@x"), "xsips:alice@x");
    CHECK_EQ(scrubIdentities("xtel:abc"), "xtel:abc");
}

void digitRunsAreMasked() {
    CHECK_EQ(scrubIdentities("399 smsc \"barred for +12025550123\""), "399 smsc \"barred for #\"");
    CHECK_EQ(scrubIdentities("imsi=001010123456789;cause=10"), "imsi=#;cause=10");
    CHECK_EQ(scrubIdentities("SIP;cause=503;text=\"Service Unavailable\""),
             "SIP;cause=503;text=\"Service Unavailable\"");
    CHECK_EQ(scrubIdentities("123456"), "123456");
    CHECK_EQ(scrubIdentities("1234567"), "#");
}

void warningReasonDebugInfoCarryNoIdentity() {
    const std::string headers[] = {
        "399 pcscf.example \"user sip:+12025550123@ims.example not allowed\"",
        "Q.850;cause=21;text=\"tel:+12025550123 barred\"",
        "SMS-over-IP barred; imsi=001010123456789; msisdn=12025550123",
        "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
        "P-Debug-Info: impu=sip:alice@ims.example;imsi=001010123456789;ue=[2001:db8:1:2::1]",
    };
    for (const auto& h : headers) {
        const std::string s = scrubIdentities(h);
        CHECK(hasNoIdentity(s));
    }
}

void paiKeepsOnlyTheNode() {
    CHECK_EQ(uriHostOnly("sip", "192.0.2.10", 5060), "sip:[ip]:5060");
    CHECK_EQ(uriHostOnly("sip", "example.net", 0), "sip:example.net");
    CHECK_EQ(uriHostOnly("sip", "2001:db8::1", 5060), "sip:[[ip]]:5060");
    CHECK_EQ(uriHostOnly("tel", "", 0), "tel:*");
    CHECK_EQ(uriHostOnly("tel", "12025550123", 0), "tel:*");
    CHECK_EQ(uriHostOnly("", "", 0), "?:*");
    CHECK_EQ(uriHostOnly("sip", "12025550123.example", 0), "sip:#.example");
    CHECK(hasNoIdentity(uriHostOnly("sip", "12025550123.example", 0)));
}

void freeTextDoesNotLeakSeparatedOrUppercaseIdentities() {
    CHECK_EQ(scrubIdentities("+1 202 555 0123"), "#");
    CHECK_EQ(scrubIdentities("1202-555-0123"), "#");
    CHECK_EQ(scrubIdentities("1202.555.0123"), "#");
    CHECK_EQ(scrubIdentities("SIP:alice@example.com"), "SIP:*@example.com");
    CHECK_EQ(scrubIdentities("SiPs:alice@example.com"), "SiPs:*@example.com");
    CHECK_EQ(scrubIdentities("TEL:+1-202-555-0123"), "tel:*");
    CHECK_EQ(scrubIdentities("urn:gsma:imei:00000000-123456-0"), "urn:gsma:imei:*");
    CHECK_EQ(scrubIdentities("URN:GSMA:IMEI:00000000-123456-0"), "urn:gsma:imei:*");
    CHECK_EQ(scrubIdentities("UE 192.0.2.9 / 2001:db8::12 / ::1"), "UE [ip] / [ip] / [ip]");
    CHECK_EQ(scrubIdentities("UE [fe80::1%wlan0]"), "UE [[ip]]");
    CHECK_EQ(scrubIdentities("SIP;cause=503;text=\"barred +1 (202) 555-0123\""),
             "SIP;cause=503;text=\"barred #\"");
}

void contactsShowFamilyPortAndFeatureTagOnly() {
    CHECK_EQ(maskedContact(1, "sip", "2001:db8:1:2::5", 5060, true, 3600),
             "#1 sip:*@v6:5060 smsip expires=3600");
    CHECK_EQ(maskedContact(2, "sip", "198.51.100.2", 0, false, -1), "#2 sip:*@v4 no-smsip");
    CHECK_EQ(maskedContact(3, "sip", "ue.example", 6000, true, 0), "#3 sip:*@name:6000 smsip expires=0");
    CHECK_EQ(maskedContact(4, "", "", 0, false, 600), "#4 ?:*@none no-smsip expires=600");
    CHECK(hasNoIdentity(maskedContact(1, "sip", "2001:db8:1:2::5", 5060, true, 3600)));
    CHECK(hasNoIdentity(maskedContact(1, "sip", "198.51.100.2", 5060, true, 3600)));
}

bool leaksIdentity(const std::string& line) {
    static const std::regex identity(
            R"([0-9]{7,}|(?:sips?|tel):[^\s*"']+|@|2001:db8|(?:[0-9a-f]{0,4}:){2,}[0-9a-f:.]*)"
            R"(|[0-9]{1,3}(?:\.[0-9]{1,3}){3}|imei|mnc001|3gppnetwork|example\.org)",
            std::regex::icase);
    return std::regex_search(line, identity);
}

void reginfoReportsOnlyRegistrationFacts() {
    const auto summary = hamelinports::summarizeReginfo(R"xml(
        <?xml version='1.0'?>
        <r:reginfo xmlns:r="urn:ietf:params:xml:ns:reginfo" version="7" state='full'>
          <r:registration aor="sip:+15555550123@ims.mnc001.mcc001.example.org"
                          id="001010000000001" state="active">
            <r:contact state='active' event="registered" expires='3600' duration-registered="60"
                       callid="001010000000001@192.0.2.10">
              <r:uri>sip:+15555550123@[2001:db8::1]</r:uri>
              <r:display-name>sip:+15555550123@ims.mnc001.mcc001.example.org</r:display-name>
              <gruu>sip:+15555550123@example.net;gr=001010000000001</gruu>
              <unknown-param name="+sip.instance">urn:gsma:imei:00000000-123456-0</unknown-param>
            </r:contact>
            <r:contact state="terminated" event="unregistered">
              <r:uri>tel:+15555550123</r:uri>
            </r:contact>
          </r:registration>
          <r:registration aor="001010000000001@ims.mnc001.mcc001.3gppnetwork.example" state='active'>
            <r:contact state="active" event="refreshed" expires="1800"/>
          </r:registration>
        </r:reginfo>)xml");
    CHECK(!leaksIdentity(summary));
    CHECK_EQ(summary, "REGINFO version=7 state=full regs=2 #1 state=active contacts=2 "
             "[active/registered expires=3600 duration-registered=60, terminated/unregistered] "
             "#2 state=active contacts=1 [active/refreshed expires=1800] contacts-total=3");
    CHECK_EQ(hamelinports::summarizeReginfo("<reginfo><registration></reginfo>"),
             "REGINFO unparsable");
    CHECK_EQ(hamelinports::summarizeReginfo(std::string(65537, ' ')), "REGINFO unparsable");
    const auto unknown = hamelinports::summarizeReginfo(
            "<reginfo version='001010000000001' state='imei'><registration state='ignored'>"
            "<contact state='ignored' event='ignored' expires='7s'/></registration></reginfo>");
    CHECK_EQ(unknown, "REGINFO version=- state=other regs=1 #1 state=other contacts=1 "
                      "[other/other] contacts-total=1");
    std::string many = "<reginfo version='7' state='partial'>";
    for (int i = 0; i < 9; ++i)
        many += "<registration state='active'><contact state='active' event='registered'/></registration>";
    const auto bounded = hamelinports::summarizeReginfo(many + "</reginfo>");
    CHECK(bounded.find("regs=9") != std::string::npos);
    CHECK(bounded.find("#8 ") != std::string::npos);
    CHECK(bounded.find("#9 ") == std::string::npos);
    CHECK(bounded.find("contacts-total=9 truncated=1") != std::string::npos);
}

void sipFinalReportsOnlySafeFacts() {
    using hamelinports::diagnosticHeader;
    using hamelinports::formatSipFailure;
    hamelinports::SipFailureFacts facts;
    facts.method = "MESSAGE";
    facts.code = 404;
    facts.reason = "Not Found sip:+15555550123@ims.mnc001.mcc001.example.org";
    facts.server = "Proxy 001010000000001@ims.mnc001.mcc001.3gppnetwork.example";
    facts.fromWire = true;
    facts.akaPortC = facts.localPort = 6000;
    facts.akaPortS = 6001;
    facts.pcscfPortC = 7000;
    facts.pcscfPortS = facts.remotePort = 7001;
    facts.refreshPortC = 6002;
    facts.transport = "UDP";
    facts.vias = 1;
    facts.received = facts.secVerify = facts.pai = true;
    facts.retryAfter = 30;
    const auto line = formatSipFailure(facts)
            + diagnosticHeader("Warning", "399 [2001:db8::1] tel:+15555550123")
            + diagnosticHeader("Reason", "SIP;cause=404;text=001010000000001@ims.example.org")
            + diagnosticHeader("P-Debug-Info", "peer=192.0.2.10 urn:gsma:imei:00000000-123456-0");
    CHECK(!leaksIdentity(line));
    CHECK(line.find("SIP_FINAL method=MESSAGE code=404 reason=\"Not Found [redacted]\" "
                    "origin=wire sa=aka local=port-c remote=pcscf-port-s") == 0);
    CHECK(line.find("transport=UDP via=1 received=1 rport=0 rr=0 sec-server=0 sec-verify=1 "
                    "pai=1 path=0 retry-after=30 server=\"Proxy") != std::string::npos);
    CHECK(line.find(" Warning=\"399") != std::string::npos);
    CHECK(line.find(" Reason=\"SIP;cause=404") != std::string::npos);
    CHECK(line.find(" P-Debug-Info=\"") != std::string::npos);
    facts.localPort = facts.refreshPortC;
    facts.remotePort = facts.pcscfPortC;
    CHECK(formatSipFailure(facts).find("sa=refresh local=port-c remote=pcscf-port-c") != std::string::npos);
    facts.localPort = facts.akaPortS;
    CHECK(formatSipFailure(facts).find("sa=aka local=port-s") != std::string::npos);
    facts.localPort = 6003;
    CHECK(formatSipFailure(facts).find("sa=none local=other") != std::string::npos);
    facts.fromWire = false;
    facts.retryAfter.reset();
    CHECK(formatSipFailure(facts).find("origin=local sa=none local=unknown remote=other") != std::string::npos);
    CHECK(formatSipFailure(facts).find("retry-after=-") != std::string::npos);
    CHECK(hamelinports::diagnosticText(std::string(80, 'a'), 64).size() == 64);
    CHECK(hamelinports::diagnosticText("line one\r\nline two").find('\n') == std::string::npos);
    for (const auto* leak : {"001010000000001", "sip:user", "tel:123", "@",
                             "2001:db8::1", "::1", "192.0.2.10", "imei", "mnc001",
                             "3gppnetwork", "ims.example.org"})
        CHECK(leaksIdentity(leak));
}

}  // namespace

int main() {
    userPartsAreMasked();
    digitRunsAreMasked();
    warningReasonDebugInfoCarryNoIdentity();
    paiKeepsOnlyTheNode();
    contactsShowFamilyPortAndFeatureTagOnly();
    freeTextDoesNotLeakSeparatedOrUppercaseIdentities();
    reginfoReportsOnlyRegistrationFacts();
    sipFinalReportsOnlySafeFacts();
    printf("%s: %d checks, %d failed\n", gFailures ? "FAIL" : "PASS", gChecks, gFailures);
    return gFailures ? 1 : 0;
}
