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
    CHECK(o[0].hasSpis && o[0].spiC == 11111u && o[0].spiS == 11112u);
    CHECK(o[1].hasSpis && o[1].spiC == 11111u && o[1].spiS == 11112u);
    CHECK(offeredEsp("").empty());
    CHECK(offeredEsp("digest;d-alg=md5").empty());
    o = offeredEsp("ipsec-3gpp;alg=HMAC-MD5-96");
    CHECK(o.size() == 1 && o[0].alg == "hmac-md5-96" && o[0].ealg == "null");
    CHECK(!o[0].hasSpis);
    o = offeredEsp("ipsec-3gpp;alg=hmac-md5-96;spi-c=4294967294;spi-s=4294967295");
    CHECK(o.size() == 1 && o[0].hasSpis && o[0].spiC == 4294967294u &&
          o[0].spiS == 4294967295u);
    for (const char* bad : {"ipsec-3gpp;alg=hmac-md5-96;spi-c=11111",
                            "ipsec-3gpp;alg=hmac-md5-96;spi-c=255;spi-s=11112",
                            "ipsec-3gpp;alg=hmac-md5-96;spi-c=-11111;spi-s=11112",
                            "ipsec-3gpp;alg=hmac-md5-96;spi-c=4294967296;spi-s=11112",
                            "ipsec-3gpp;alg=hmac-md5-96;spi-c=x;spi-s=11112"}) {
        o = offeredEsp(bad);
        CHECK(o.size() == 1 && !o[0].hasSpis);
    }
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
    CHECK(choose(both, &c, "ipsec-3gpp;prot=esp;alg=hmac-md5-96;ealg=null;spi-c=11111;"
                           "spi-s=11112"));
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

/* Only the single note of a one-entry list, "" if there is none or several. */
std::string onlyNote(const std::string& securityServer,
                     const std::string& offer = kClientOffer) {
    EspChoice c;
    std::vector<std::string> notes;
    chooseEspMechanism(splitMechanismList(securityServer), offeredEsp(offer), &c, &notes);
    return notes.size() == 1 ? notes[0] : std::string();
}

/* TS 33.203 §7.1: the SPIs (and ports) of an SA set are unique. */
void duplicateSpisAndPortsAreSkipped() {
    EspChoice c;
    const std::string dupSpi =
            "ipsec-3gpp;alg=hmac-md5-96;spi-c=1000;spi-s=1000;port-c=1;port-s=2";
    const std::string dupPort =
            "ipsec-3gpp;alg=hmac-md5-96;spi-c=1000;spi-s=1001;port-c=5;port-s=5";
    CHECK(!choose(dupSpi, &c));
    CHECK(!choose(dupPort, &c));
    /* The notes carry no values. */
    CHECK(onlyNote(dupSpi) == "#0 skipped: duplicate SPI");
    CHECK(onlyNote(dupPort) == "#0 skipped: duplicate port");

    /* Either server SPI equal to either of the UE's (11111, 11112). */
    const char* const collide[] = {
        "ipsec-3gpp;alg=hmac-md5-96;spi-c=11111;spi-s=1001;port-c=1;port-s=2",
        "ipsec-3gpp;alg=hmac-md5-96;spi-c=11112;spi-s=1001;port-c=1;port-s=2",
        "ipsec-3gpp;alg=hmac-md5-96;spi-c=1000;spi-s=11111;port-c=1;port-s=2",
        "ipsec-3gpp;alg=hmac-md5-96;spi-c=1000;spi-s=11112;port-c=1;port-s=2",
        "ipsec-3gpp;alg=hmac-md5-96;spi-c=11112;spi-s=11111;port-c=1;port-s=2",
    };
    for (const char* s : collide) {
        if (choose(s, &c)) fprintf(stderr, "accepted: %s\n", s);
        CHECK(!choose(s, &c));
        CHECK(onlyNote(s) == "#0 skipped: SPI collides with the UE's");
    }
    /* Ports equal to the UE's are allowed: they live on the other host. */
    CHECK(choose("ipsec-3gpp;alg=hmac-md5-96;spi-c=1000;spi-s=1001;port-c=7101;port-s=7100",
                 &c));

    /* A rejected entry first, even with the higher q, lets the valid second one win. */
    CHECK(choose("ipsec-3gpp;q=0.9;alg=hmac-sha-1-96;spi-c=11111;spi-s=2001;port-c=3;port-s=4,"
                 "ipsec-3gpp;q=0.1;alg=hmac-md5-96;spi-c=1000;spi-s=1001;port-c=1;port-s=2",
                 &c));
    CHECK(c.index == 1 && c.alg == "hmac-md5-96" && c.spiC == 1000u);
    CHECK(choose("ipsec-3gpp;q=0.9;alg=hmac-sha-1-96;spi-c=2000;spi-s=2000;port-c=3;port-s=4,"
                 "ipsec-3gpp;q=0.1;alg=hmac-md5-96;spi-c=1000;spi-s=1001;port-c=1;port-s=2",
                 &c));
    CHECK(c.index == 1);
    CHECK(choose("ipsec-3gpp;q=0.9;alg=hmac-sha-1-96;spi-c=2000;spi-s=2001;port-c=4;port-s=4,"
                 "ipsec-3gpp;q=0.1;alg=hmac-md5-96;spi-c=1000;spi-s=1001;port-c=1;port-s=2",
                 &c));
    CHECK(c.index == 1);

    /* SPIs at the top of the unsigned range, on both sides. */
    const std::string highOffer =
            "ipsec-3gpp;alg=hmac-md5-96;ealg=null;spi-c=4294967294;spi-s=4294967295";
    CHECK(!choose("ipsec-3gpp;alg=hmac-md5-96;spi-c=4294967295;spi-s=1001;port-c=1;port-s=2",
                  &c, highOffer));
    CHECK(choose("ipsec-3gpp;alg=hmac-md5-96;spi-c=4294967293;spi-s=2147483648;port-c=1;"
                 "port-s=2", &c, highOffer));
    CHECK(c.spiC == 4294967293u && c.spiS == 2147483648u);
}

/* Our own Security-Client without usable SPIs: fail closed. */
void unknownUeSpisChooseNothing() {
    const std::string server =
            "ipsec-3gpp;alg=hmac-md5-96;spi-c=1000;spi-s=1001;port-c=1;port-s=2";
    EspChoice c;
    for (const char* offer : {"ipsec-3gpp;alg=hmac-md5-96;ealg=null",
                              "ipsec-3gpp;alg=hmac-md5-96;ealg=null;spi-c=11111",
                              "ipsec-3gpp;alg=hmac-md5-96;ealg=null;spi-c=0;spi-s=11112",
                              "ipsec-3gpp;alg=hmac-md5-96;ealg=null;spi-c=1e4;spi-s=11112"}) {
        if (choose(server, &c, offer)) fprintf(stderr, "accepted with offer: %s\n", offer);
        CHECK(!choose(server, &c, offer));
        CHECK(onlyNote(server, offer) == "#0 skipped: UE SPIs unknown");
    }
    CHECK(!choose(server, &c, ""));
}

}  // namespace

int main() {
    offerParses();
    singleEntry();
    twoEntriesOnlyPreferredHasSpis();
    highestQWins();
    unusableEntriesAreSkipped();
    duplicateSpisAndPortsAreSkipped();
    unknownUeSpisChooseNothing();
    printf("%d checks, %d failures\n", gChecks, gFailures);
    return gFailures == 0 ? 0 : 1;
}
