# HamelinPortsImsService

A carrier-agnostic IMS service for LineageOS — replaces the proprietary
vendor IMS stack on devices that ship one (typically Samsung) and adds
IMS support to devices that don't.

Implements the AOSP `ImsService` AIDL surface (`MmTelFeature`,
`ImsRegistrationImplBase`, `ImsCallSessionImplBase`, `ImsSmsImplBase`)
on top of [reSIProcate](https://github.com/resiprocate/resiprocate) for
SIP and the AOSP `android.telephony.imsmedia` framework for RTP/RTCP.

## Status

Working on Samsung Galaxy A51 (Exynos 9611) against o2 Germany /
Telefónica DE:

- IMS REGISTER over IPsec ESP (3GPP TS 33.203, hmac-md5-96 or
  hmac-sha-1-96 + null encryption)
- AKA-MD5 challenge / response via TelephonyManager
- MO + MT VoLTE calls with AMR-WB audio (via `imsmedia`)
- MO + MT SMS over SIP MESSAGE
- MMTel video (H.264 Constrained Baseline)
- VoWiFi (ePDG) — MO + MT calls and mid-call cellular ↔ Wi-Fi
  handover (audio preserved by carrier IP continuity)
- Registration renewal across deep sleep: wakeup-alarm refresh window,
  5xx Retry-After handling per RFC 3261 §21.5.4 / §20.33, lapse check on
  wake with a fresh registration
- IMS PDN onLost recovery (re-REGISTER on LTE return)

Not yet:

- SRVCC (handler exists; modem doesn't yet drive the dispatch — see
  [project_srvcc_not_wired memory][1])

## Layout

```
aidl/                       AIDL contract for per-device modem bridges
                            (hamelinports-ims-aidl java_library)
jni/                        reSIProcate native bridge + SIP stack glue
src/org/hamelinports/ims/      Java side: ImsService, MmTelFeature,
                            registration, call/SMS sessions
src/org/hamelinports/ims/sip/  SIP/SDP helpers + native handle wrappers
src/org/hamelinports/ims/net/  IPsec SA setup helpers
src/org/hamelinports/ims/modem/  Bridge factory + AIDL stubs (see
                              ARCHITECTURE.md)
ims_xfrm/                   Standalone iproute2-equivalent for installing
                            kernel XFRM SAs (called via Runtime.exec)
ims_oemipc/                 IPsec setup tooling (despite the legacy
                            name, only ims_ipsec_setup.c is live)
```

## Build

Standard AOSP / LineageOS tree:

```
source build/envsetup.sh
lunch lineage_<device>-bp4a-eng
m HamelinPortsImsService
```

The privapp-permissions XML and the optional per-device modem bridge
need to be wired into `device.mk`; see
[ARCHITECTURE.md](ARCHITECTURE.md#porting-to-a-new-device) for the
porting checklist.

## Configuration

A handful of system properties tune behaviour:

| Property | Default | Use |
|---|---|---|
| `persist.lineage.ims.register.expires.sec` | 3600 | Requested REGISTER Expires (the carrier may force a higher minimum via 423 + Min-Expires) |
| `persist.lineage.ims.refresh.sec` | unset (window ends at max(E − 900 s, E / 2)) | Move the refresh point earlier (≥ 30 s; tests only) |
| `persist.lineage.ims.debug.refresh_new_sa` | unset (off) | Experiment: a registration refresh offers a new Security-Client (new SPIs and port-c, same port-s) without installing new SAs; the network's answer is logged as `refresh_new_sa outcome` and shown in dumpsys. A 401 is refused by the one-AKA guard and a fresh registration follows |
| `persist.lineage.ims.dpd.sec` | unset (300 s) | Wi-Fi calling IKE dead peer detection interval, 20..1800 s (anything else: 300 s and one warning); a device sets it in `device.mk`, IWLAN applies it at the next tunnel bring-up |
| `persist.lineage.ims.iwlan_fallback.sec` | unset (off) | Hand IMS from Wi-Fi calling to cellular when the IWLAN data path fails: 60..3600 = the time QNS keeps IMS on cellular, 0 = off (anything else: off and one warning). Two transport failures ≥ 30 s apart on IWLAN (a REGISTER 503/408 the stack generated itself, a P-CSCF probe timeout or no route) report deregistration reason 1402. Also pushes a QNS rule for repeatedly failing IWLAN setups. QNS reads the rules once per boot: change it, then reboot. Switched off, rules an earlier boot left are cleared |
| `persist.lineage.ims.sms_rp_fallback` | unset (off) | MO SMS over IMS answered by an RP-ERROR: a cause on the carrier's `sms_rp_cause_values_to_retry_over_ims` list gives SEND_STATUS_ERROR_RETRY, one on `sms_rp_cause_values_to_fallback` gives SEND_STATUS_ERROR_FALLBACK (the framework resends over CS) if `sms_csfb_retry_on_failure` allows it; anything else, a SIP failure or the 30-s timeout stays as before |
| `persist.lineage.ims.cc_repush` | unset (off) | Push the carrier-config override again on a carrier-config change when the SIM was not loaded at the first push (Telephony saves an override to disk only then) or its content changed |
| `persist.dbg.volte_avail_ovr` | unset | Set to `1` on `device.mk` to advertise VoLTE-by-platform when the vendor RIL doesn't |

## Diagnostics

```
dumpsys activity service org.hamelinports.ims/.HamelinPortsImsService
```

The process network binding (`processBoundNetwork=none`: SIP sockets are
pinned one by one) and a per-slot snapshot: registration state (age,
remaining, in-flight transaction, pending retry), P-CSCF list, refresh and
fresh-attempt counters, next check alarm, IWLAN fallback counters.

Host unit tests of the renewal policy: `atest --host HamelinPortsImsPolicyTests`;
of the unpinned-socket discard: `atest --host HamelinPortsImsSocketDiscardTest`;
of the connect() guard: `atest --host HamelinPortsImsSocketGuardTest`.
Key-logging gate: `tests/check-no-key-logging.sh`. Process-binding gate:
`tests/check-process-binding.sh`. Socket-site gate:
`tests/check-sip-socket-sites.sh`.

## Architecture & porting

See [ARCHITECTURE.md](ARCHITECTURE.md).
