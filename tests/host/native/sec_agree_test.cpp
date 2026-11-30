/*
 * Host test of the Security-Server mechanism choice (jni/sec_agree.h).
 * Exit status 0 = every check passed. SPIs and ports are made-up values.
 */
#include "sec_agree.h"

#include <stdio.h>

#include <string>
#include <vector>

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

using hamelinports::EspChoice;
using hamelinports::EspOffer;
using hamelinports::chooseEspMechanism;
using hamelinports::offeredEsp;
using hamelinports::splitMechanismList;

/* SecurityClientOffer.headerValue() shape. */
const char* const kClientOffer =
        "ipsec-3gpp;prot=esp;mod=trans;spi-c=11111;spi-s=11112;port-c=7101;port-s=7100;"
        "alg=hmac-md5-96;ealg=null, "
        "ipsec-3gpp;prot=esp;mod=trans;spi-c=11111;spi-s=11112;port-c=7101;port-s=7100;"
        "alg=hmac-sha-1-96;ealg=null";

bool choose(const std::string& securityServer, EspChoice* c,
            const std::string& offer = kClientOffer) {
    std::vector<std::string> notes;
    return chooseEspMechanism(splitMechanismList(securityServer), offeredEsp(offer), c, &notes);
}

void offerParses() {
    std::vector<EspOffer> o = offeredEsp(kClientOffer);
    CHECK(o.size() == 2);
    CHECK(o[0].alg == "hmac-md5-96" && o[0].ealg == "null");
    CHECK(o[1].alg == "hmac-sha-1-96" && o[1].ealg == "null");
    CHECK(offeredEsp("").empty());
    CHECK(offeredEsp("digest;d-alg=md5").empty());
    o = offeredEsp("ipsec-3gpp;alg=HMAC-MD5-96");
    CHECK(o.size() == 1 && o[0].alg == "hmac-md5-96" && o[0].ealg == "null");
}

/* One md5 entry with SPIs and ports. */
void singleEntry() {
    EspChoice c;
    CHECK(choose("ipsec-3gpp;q=0.1;alg=hmac-md5-96;mod=trans;spi-c=300000001;"
                 "spi-s=300000002;port-c=6052;port-s=6060", &c));
    CHECK(c.index == 0);
    CHECK(c.alg == "hmac-md5-96");
    CHECK(c.spiC == 300000001u && c.spiS == 300000002u);
    CHECK(c.portC == 6052 && c.portS == 6060);
}

/* Two entries: the md5 one without SPIs/ports, the preferred sha-1 one with them. */
void twoEntriesOnlyPreferredHasSpis() {
    EspChoice c;
    CHECK(choose("ipsec-3gpp;q=0.7;alg=hmac-md5-96;mod=trans,ipsec-3gpp;q=0.8;"
                 "alg=hmac-sha-1-96;mod=trans;spi-c=400000001;spi-s=400000002;"
                 "port-c=6053;port-s=6060", &c));
    CHECK(c.index == 1);
    CHECK(c.alg == "hmac-sha-1-96");
    CHECK(c.spiC == 400000001u && c.spiS == 400000002u);
    CHECK(c.portC == 6053 && c.portS == 6060);

    /* Same, folded over whitespace and with the entries swapped. */
    CHECK(choose(" ipsec-3gpp; q=0.8; alg=hmac-sha-1-96; mod=trans; spi-c=400000001;"
                 " spi-s=400000002; port-c=6053; port-s=6060 ,\r\n ipsec-3gpp;q=0.7;"
                 "alg=hmac-md5-96;mod=trans", &c));
    CHECK(c.index == 0 && c.alg == "hmac-sha-1-96" && c.portS == 6060);
}

void highestQWins() {
    const std::string both =
            "ipsec-3gpp;q=0.7;alg=hmac-md5-96;spi-c=1000;spi-s=1001;port-c=1;port-s=2,"
            "ipsec-3gpp;q=0.8;alg=hmac-sha-1-96;spi-c=2000;spi-s=2001;port-c=3;port-s=4";
    EspChoice c;
    CHECK(choose(both, &c));
    CHECK(c.index == 1 && c.spiC == 2000u);

    /* sha-1 not offered: md5 despite the lower q. */
    CHECK(choose(both, &c, "ipsec-3gpp;prot=esp;alg=hmac-md5-96;ealg=null"));
    CHECK(c.index == 0 && c.alg == "hmac-md5-96");

    /* Equal q keeps list order; an absent q ranks below any q. */
    CHECK(choose("ipsec-3gpp;q=0.5;alg=hmac-md5-96;spi-c=1000;spi-s=1001;port-c=1;port-s=2,"
                 "ipsec-3gpp;q=0.500;alg=hmac-sha-1-96;spi-c=2000;spi-s=2001;port-c=3;port-s=4",
                 &c));
    CHECK(c.index == 0);
    CHECK(choose("ipsec-3gpp;alg=hmac-sha-1-96;spi-c=2000;spi-s=2001;port-c=3;port-s=4,"
                 "ipsec-3gpp;q=0.001;alg=hmac-md5-96;spi-c=1000;spi-s=1001;port-c=1;port-s=2",
                 &c));
    CHECK(c.index == 1);
    CHECK(choose("ipsec-3gpp;q=1;alg=hmac-md5-96;spi-c=1000;spi-s=1001;port-c=1;port-s=2,"
                 "ipsec-3gpp;q=0.999;alg=hmac-sha-1-96;spi-c=2000;spi-s=2001;port-c=3;port-s=4",
                 &c));
    CHECK(c.index == 0);
}

void unusableEntriesAreSkipped() {
    EspChoice c;
    std::vector<std::string> notes;
    /* No entry carries SPIs: no choice, a note per entry, nothing filled with 0. */
    CHECK(!chooseEspMechanism(
            splitMechanismList("ipsec-3gpp;q=0.7;alg=hmac-md5-96;mod=trans,"
                               "ipsec-3gpp;q=0.8;alg=hmac-sha-1-96;mod=trans"),
            offeredEsp(kClientOffer), &c, &notes));
    CHECK(notes.size() == 2);

    const char* const rejected[] = {
        "ipsec-3gpp;alg=hmac-md5-96;spi-c=0;spi-s=1001;port-c=1;port-s=2",        /* SPI 0 */
        "ipsec-3gpp;alg=hmac-md5-96;spi-c=255;spi-s=1001;port-c=1;port-s=2",      /* reserved */
        "ipsec-3gpp;alg=hmac-md5-96;spi-c=4294967296;spi-s=1001;port-c=1;port-s=2",
        "ipsec-3gpp;alg=hmac-md5-96;spi-c=-1000;spi-s=1001;port-c=1;port-s=2",
        "ipsec-3gpp;alg=hmac-md5-96;spi-c=1000;spi-s=1001;port-c=0;port-s=2",
        "ipsec-3gpp;alg=hmac-md5-96;spi-c=1000;spi-s=1001;port-c=1;port-s=65536",
        "ipsec-3gpp;alg=hmac-md5-96;spi-c=1000;spi-s=1001;port-c=1",              /* no port-s */
        "ipsec-3gpp;alg=hmac-md5-96;spi-c;spi-s=1001;port-c=1;port-s=2",          /* no value */
        "ipsec-3gpp;alg=hmac-md5-96;spi-c=1000;spi-s=1001;port-c=1;port-s=2;mod=tun",
        "ipsec-3gpp;alg=hmac-md5-96;spi-c=1000;spi-s=1001;port-c=1;port-s=2;prot=ah",
        "ipsec-3gpp;alg=hmac-md5-96;ealg=aes-cbc;spi-c=1000;spi-s=1001;port-c=1;port-s=2",
        "ipsec-3gpp;alg=hmac-sha-256-128;spi-c=1000;spi-s=1001;port-c=1;port-s=2",
        "ipsec-3gpp;spi-c=1000;spi-s=1001;port-c=1;port-s=2",                     /* no alg */
        "tls;q=0.1",
        "",
    };
    for (const char* s : rejected) {
        notes.clear();
        bool chosen = chooseEspMechanism(splitMechanismList(s), offeredEsp(kClientOffer), &c,
                                         &notes);
        if (chosen) fprintf(stderr, "accepted: %s\n", s);
        CHECK(!chosen);
    }

    /* A usable entry after unusable ones is still found. */
    CHECK(choose("tls;q=0.9,ipsec-3gpp;q=0.9;alg=hmac-md5-96;ealg=aes-cbc;spi-c=1000;"
                 "spi-s=1001;port-c=1;port-s=2,ipsec-3gpp;q=0.1;alg=hmac-md5-96;ealg=null;"
                 "spi-c=3000;spi-s=3001;port-c=5;port-s=6", &c));
    CHECK(c.index == 2 && c.spiC == 3000u && c.portS == 6);

    /* The largest SPI is valid. */
    CHECK(choose("ipsec-3gpp;alg=hmac-md5-96;spi-c=4294967295;spi-s=256;port-c=65535;port-s=1",
                 &c));
    CHECK(c.spiC == 4294967295u && c.spiS == 256u && c.portC == 65535 && c.portS == 1);
}

}  // namespace

int main() {
    offerParses();
    singleEntry();
    twoEntriesOnlyPreferredHasSpis();
    highestQWins();
    unusableEntriesAreSkipped();
    printf("%d checks, %d failures\n", gChecks, gFailures);
    return gFailures == 0 ? 0 : 1;
}
