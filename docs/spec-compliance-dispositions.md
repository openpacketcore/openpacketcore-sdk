# Spec-compliance evidence and scope corrections

This accompanies [umbrella #1532](https://github.com/openpacketcore/openpacketcore-sdk/issues/1532).
It records findings whose requested
change differs from the applicable wire format or existing implementation.
It is not peer-review approval or a claim of complete protocol support.
The umbrella tracks implementation and qualification separately.

## Protocol codec work list #1356

| Finding | Verified behavior and disposition |
| --- | --- |
| TFT error causes | `opc-proto-tft` now exposes transport-neutral `TftProtocolCause` (`#41`/`#42`/`#44`/`#45` SM/ESM/5GSM and `#74`–`#77` GTPv2-C), `TftError::protocol_cause`, and `TrafficFlowTemplate::{validate_for_bearer_activation, validate_for_bearer_modification}`, classifying inverted port ranges (`low > high`) as `SemanticErrorsInPacketFilters`. GTPv2-C delegates `bearer_tft_decode_error` directly to `TftError::protocol_cause`. |
| Extended Bearer QoS | GTPv2-C uses a 22-octet known prefix with four 40-bit rates in kbit/s (up to `1,099,511,627,775` kbit/s). TS 24.008's NAS QoS extension bits are a different IE format. The existing codec ignores trailing extension octets and validates the rate bounds. Adding NAS bits to this GTP IE would corrupt the wire format. |
| NAS EEA/EIA suites | The cited `crates/opc-nas/src/security.rs` does not exist. `opc-proto-nas` is a 5GS codec with caller-owned algorithm selection, AES NIA2/NEA2, explicit null algorithms, typed `UeSecurityCapability` (`5G-EA0..7`/`5G-IA0..7` and paired `EEA`/`EIA`), and `SecurityModeCommand` two-octet minimum capability validation; it does not implement an EPS UE/MME. TS 33.401 §§5.1.3.2/5.1.4.2 make EEA3/EIA3 optional, while requiring algorithms 1 and 2 in EPS UE/MME endpoints. TS 33.402 §13.3 concerns unauthenticated WLAN emergency calls, not a ZUC negotiation requirement. Unsupported SNOW/ZUC identifiers fail closed with `UnsupportedAlgorithm`. |
| TWAN identifiers | SWm `SwmWlanSsid::try_new` enforces 1–32 UTF-8 octets and `SwmBasicServiceSetIdentifier::from_text` validates the 17-octet textual BSSID (`UTF8String` in `Access-Network-Info`). For binary `3GPP-TWAN-Identifier` (`AVP 29`, Vendor `10415`), `TwanIdentifierAvp` enforces 1–32 SSID octets, exact six-octet binary BSSID framing, `PLMNI`/`OPNAI` mutual exclusion, and BCD PLMN validation. |
| TFT VLAN identifiers (folded #1364) | Keep the inclusive range 0–4095 at the wire layer (TS 24.008 §10.5.6.12 assigns a 12-bit field to C-TAG and S-TAG VID and excludes neither endpoint), while exposing IEEE 802.1Q Table 9-2 classification helpers (`is_priority_tagged` for `0`, `is_assignable_vlan_id` for `1..=4094`, and `is_ieee8021q_reserved` for `4095`) for higher-layer policy checks. |

Sources: [TS 29.274 §§8.15, 8.100](https://www.etsi.org/deliver/etsi_ts/129200_129299/129274/19.06.00_60/ts_129274v190600p.pdf),
[TS 29.273 §§5.2.3.22, 5.2.3.24](https://www.etsi.org/deliver/etsi_ts/129200_129299/129273/18.06.00_60/ts_129273v180600p.pdf),
[TS 29.061 §16.4.7.2](https://www.etsi.org/deliver/etsi_ts/129000_129099/129061/18.00.00_60/ts_129061v180000p.pdf),
and [TS 32.299 §7.2.30A](https://www.etsi.org/deliver/etsi_ts/132200_132299/132299/18.00.00_60/ts_132299v180000p.pdf).
The TFT format is defined by
[TS 24.008 V18.6.0 §§6.1.3.3.4, 10.5.6.12](https://www.etsi.org/deliver/etsi_ts/124000_124099/124008/18.06.00_60/ts_124008v180600p.pdf).
The issue's TS 24.302 §7.4.3.1 citation describes ePDG-initiated disconnection,
not TFT encoding.

Code and regression witnesses:

- [TFT protocol cause mapping](../crates/opc-proto-tft/src/error.rs),
  [TFT cause regression tests](../crates/opc-proto-tft/tests/tft_cause_mapping.rs),
  [GTP TFT error mapping](../crates/opc-proto-gtpv2c/src/ie/typed.rs),
  [dedicated-bearer protocol causes](../crates/opc-proto-gtpv2c/src/dedicated_bearer.rs),
  and [dedicated-bearer tests](../crates/opc-proto-gtpv2c/tests/dedicated_bearer.rs).
- [SWm TWAN value validation](../crates/opc-proto-diameter/src/apps/swm/location.rs),
  [SWm wire/constructor regression tests](../crates/opc-proto-diameter/tests/swm_diameter_eap_location.rs),
  [binary 3GPP-TWAN-Identifier AVP](../crates/opc-proto-diameter/src/avp/twan.rs),
  and [TWAN-Identifier boundary tests](../crates/opc-proto-diameter/tests/twan_identifier_bounds.rs).
- [NAS conformance and provider scope](../crates/opc-proto-nas/CONFORMANCE.md)
  and [NAS security capability/codepoint tests](../crates/opc-proto-nas/tests/spec_codepoints.rs).
- [TFT VID boundary fixtures](../crates/opc-proto-tft/tests/tft_codec.rs),
  `vlan_identifier_wire_boundaries_include_zero_and_all_twelve_bits`.

GTPv2-C and Diameter codec tests do not qualify absent NAS providers.

The NAS disposition was checked against
[TS 33.401 V18.0.0 §§5.1.3.2/5.1.4.2](https://www.etsi.org/deliver/etsi_ts/133400_133499/133401/18.00.00_60/ts_133401v180000p.pdf)
and [TS 33.402 V18.0.0 §13.3](https://www.etsi.org/deliver/etsi_ts/133400_133499/133402/18.00.00_60/ts_133402v180000p.pdf).
The existing `nas_aes` tests reject unsupported algorithms before key lookup;
the selected-algorithm codec retains their defined identifiers without
advertising cryptographic support. The AMF-lite crate is an integration fixture,
not an EPS MME or production AMF. A consuming endpoint must supply every
algorithm required by its own profile; the bundled AES provider alone is not
evidence of full endpoint conformance. No security fallback is introduced.
The four original #1356 claims and the folded #1364 item have the dispositions
above. They do not claim complete protocol or runtime qualification.

## PFCP/GTPv2-C work list #1359

The PFCP profile requires mandatory singleton `Node ID` (IE `60`) on
`SessionEstablishmentRequest` (mapping omission to `CauseValue::MandatoryIeMissing`
`66` and `OffendingIe { ie_type: 60 }` via `ProfileValidationError::{rejection_cause, offending_ie}`)
and permits incremental `SessionModificationRequest` rule references (`UpdatePdr`,
`UpdateFar`, `UpdateQer`, `UpdateUrr`, `RemovePdr`, `RemoveFar`, and parameter-only
updates) to existing session state. Existing GTPv2-C unknown-IE handling defaults to
preservation and offers explicit drop/reject policies; an optional unknown IE
does not abort the default receiver at top-level or nested `BearerContext` scope.
The witnesses are
[unknown-IE policy tests](../crates/opc-proto-gtpv2c/tests/unknown_ie_policy.rs)
and [procedure receiver tests](../crates/opc-proto-gtpv2c/tests/s2b_receive_policy.rs),
including `procedure_families_discard_known_unexpected_types_and_preserve_unknown_optional_ies`.

Although the cited `src/runtime.rs` did not exist and `opc-proto-pfcp` keeps UDP
socket transport caller-owned, `opc-proto-pfcp` now provides a deterministic,
sans-IO association heartbeat and peer-restart supervision engine in
[`opc_proto_pfcp::heartbeat::PfcpHeartbeatSupervisor`](../crates/opc-proto-pfcp/src/heartbeat.rs)
([tests](../crates/opc-proto-pfcp/tests/heartbeat_supervision.rs)), implementing
TS 29.244 §§6.2.1, 6.2.2, 6.4, and 7.4.2 (`T1`/`N1` same-sequence retransmission,
terminal `TimedOut` transition after `N1` retries, sequence-echoed `HeartbeatResponse`
generation tolerating optional trailing IEs, stale-sequence filtering,
`PeerRestartDetected` on increased `Recovery Time Stamp`, and TS 23.007 §19A
regression discard).

## GTP-U multi-homing #1347

The eBPF default checked the configured outer peer address exactly. TS 29.281
§4.3.0 defines an entity per IP address and permits “one GTP-U tunnel endpoint
to receive packets from multiple remote GTP-U endpoints”. The issue's
explicit TEID/local validation option is now `GtpuPeerSourcePolicy::TeidAndLocal`.
It is per context and keeps local endpoint, attachment, source-port, inner-PAA,
TEID, ownership/generation and N3 QFI checks. Unspecified sources and malformed
record versions remain rejected; N3 source addresses remain unicast. It does
not authenticate an alternate address, so transport-network admission remains
caller policy. Outgoing routing still uses the configured peer.

`BackendDefault` retains eBPF's exact peer check and Linux GTP's native behavior.
The Linux kernel's `gtp1u_udp_encap_recv` already looks up the incoming TEID
without comparing the outer source to the configured outgoing peer. Linux GTP
rejects the new explicit opt-in because its netlink codec cannot retain that
setting. It is therefore not labelled an exact-peer policy across all backends.

Default-policy bytes retain their existing versions. The opt-in has new binding,
ordinary/N3 entry and durable-descriptor versions; older readers reject them.
Policy bytes enter owner/commit equality and selector-admission fingerprints.
Readback/restart preserve the policy, while exact install/removal and TEID-only
reattachment detect a policy conflict. The shared borrowed checks also serve
the kernel-reassembly consumer.

Witnesses include raw-byte typed/borrowed tests for both families and N3,
malformed-version refusal, ownership mismatch, ordinary/marked restart, grouped
readback, durable descriptor/fingerprint tests, and userspace reassembly parity.
The privileged Linux test injects alternate-source packets, proves default
rejection and opt-in delivery across restart, and rejects wrong local address,
UDP source port, TEID and inner PAA. Existing IPv4 round-trip, ordinary IPv6 and
N3 live contracts qualify the rebuilt object separately. A full Linux test run
initially failed during durable selector fixture provisioning (`Indeterminate`);
the isolated test and complete rerun passed without changing that test or its
assertions. This is retained as test history, not treated as peer-review approval.

Sources: [TS 29.281 v18.4.0 §§4.3.0, 4.4.3.3](https://www.etsi.org/deliver/etsi_ts/129200_129299/129281/18.04.00_60/ts_129281v180400p.pdf),
[Linux v6.8 GTP receive path](https://github.com/torvalds/linux/blob/v6.8/drivers/net/gtp.c),
[shared binding](../crates/opc-gtpu-ebpf-common/src/lib.rs),
[grouped wire authorizers](../crates/opc-gtpu-ebpf-common/src/session.rs), and
[live packet proof](../crates/opc-gtpu-dataplane/tests/ebpf_gtpu_privileged/multihoming.rs).

## S2b GTPv2-C unknown optional IEs #1359

TS 29.274 §§7.7.1 and 7.7.9 require continued processing after an unknown
optional IE. The default `UnknownIePolicy::Preserve` retains its uninterpreted
bytes and `Drop` omits it from the interpreted view. Explicit `Reject` is a
non-conformant diagnostic mode for this network-receive case. The issue's
§7.2.1 citation describes Create Session Request, and its `messages.rs:820`
path is absent from this crate. The existing
[unknown-IE policy tests](../crates/opc-proto-gtpv2c/tests/unknown_ie_policy.rs)
and [S2b receive tests](../crates/opc-proto-gtpv2c/tests/s2b_receive_policy.rs)
qualify this disposition; it makes no PFCP runtime claim.

Source: [TS 29.274 V19.6.0 §§7.7.1, 7.7.9](https://www.etsi.org/deliver/etsi_ts/129200_129299/129274/19.06.00_60/ts_129274v190600p.pdf).

## SCTP, PKI/TLS and Diameter scope

The following transport dispositions cover SCTP #1351, PKI/TLS #1353 and Diameter #1358 under
[umbrella #1532](https://github.com/openpacketcore/openpacketcore-sdk/issues/1532).
They describe implemented behavior and its limits. They are not a claim of
complete protocol support or a substitute for qualification at a named revision.

## SCTP work list #1351: mixed-family static multihoming

Bind/connect address sets accept IPv4 and IPv6 together, preserving count,
same-port and wildcard limits. Local and remote sets must have a usable family
in common. Socket-family selection examines both sets; mixed sets use explicit
dual-stack configuration before bind/connect. Single-family sockets retain the
previous host policy. Packed UAPI addresses retain their concrete 16/28-byte
widths. IPv4 and unscoped IPv4-mapped path identities reconcile; wrong ports,
nonzero scopes, IPv4-compatible addresses and different hosts remain distinct.

The portable regression covers mixed-set admission and invalid configurations.
The native regression exercises both family orders, address readback, primary
path selection and payload delivery. The required SCTP CI job selects that
kernel test explicitly and checks its execution count.

Witnesses: [socket boundary](../crates/opc-libsctp-sys/src/linux.rs),
[transport and native tests](../crates/opc-sctp/src/lib.rs),
[portable tests](../crates/opc-sctp/tests/dual_stack.rs), and
[RFC 6458 §§8.1.15, 9.1, 9.3, 9.5, 9.9](https://www.rfc-editor.org/rfc/rfc6458.html#section-9.1).

## SCTP work list #1351: authentication preference and local readback

The sys boundary exposes `SCTP_HMAC_IDENT` and `SCTP_LOCAL_AUTH_CHUNKS`.
Bounded HMAC lists accept SHA-1/SHA-256 identifiers, reject duplicates and
require SHA-1. Configuration offers explicit SHA-256-first preference while
preserving the kernel default otherwise. Requested order and required local
chunk types are read back before setup; local and peer chunk requirements are
verified again on the association. SCTP-AUTH alone proves neither transport
identity nor application authentication.

Linux `accept` creates an endpoint whose HMAC option can report SHA-1 defaults
(or EACCES with global authentication disabled), although the association
inherits the listener's configured list. Preference evidence therefore comes
from the listener before listen; association chunk evidence comes after accept.
The implementation does not rewrite a live endpoint's HMAC parameters.

Tests cover malformed lengths/counts, unsupported or duplicate identifiers,
missing SHA-1, missing DATA/FORWARD-TSN requirements and reversed preference.
The native key-switch/drain test retains the existing key lifecycle and drain
assertions; CI runs it with both namespace authentication-default settings.

Witnesses: [safe boundary](../crates/opc-sctp/src/lib.rs),
[UAPI codecs](../crates/opc-libsctp-sys/src/linux.rs),
[RFC 4895 §§3.3, 6.1](https://www.rfc-editor.org/rfc/rfc4895.html#section-6.1), and
[RFC 6458 §§8.1.17, 8.2.4](https://www.rfc-editor.org/rfc/rfc6458.html#section-8.1.17).

## SCTP work list #1351: lifecycle and terminal framing errors

[RFC 6083 §4.6](https://www.rfc-editor.org/rfc/rfc6083.html#section-4.6)
leaves renegotiation initiation to the upper layer rather than requiring
automatic HelloRequest handling. `DtlsSctpPolicy::with_rekey` and
`DiameterDtlsSctpConnection::rekey(deadline)` expose opt-in hitless DTLS-over-SCTP
rekeying across multiple epochs while enforcing RFC 6083 §§4.7–4.8 exporter key
installation, sender-dry `ChangeCipherSpec` drain, key activation and old-key
retirement barriers without dropping in-flight multi-stream application traffic.
[RFC 6525 §§6.1.1–6.1.3, 6.3.1–6.3.4](https://www.rfc-editor.org/rfc/rfc6525.html#section-6.3.1)
separates enabling stream reconfiguration from subscribing to its events.
`opc-libsctp-sys` and `opc-sctp` now expose `SctpStreamReconfigPolicy`
(`SCTP_RECONFIG_SUPPORTED`, `SCTP_ENABLE_STREAM_RESET`, `SCTP_RESET_STREAMS`,
`SCTP_RESET_ASSOC` and `SCTP_ADD_STREAMS`), disabled by default and verified
against `<linux/sctp.h>`, while strictly disqualifying
stream-reconfiguration-enabled associations from RFC 6083 DTLS
(`is_pristine_rfc6083_auth_state() == false`).

`SctpAssociationAbortHandle::abort_on_wire` uses zero-time SO_LINGER and drops
the owned Tokio registration synchronously before closing the descriptor.
Pending I/O is awakened without keeping the descriptor alive. The legacy
`abort()` operation uses SHUT_RDWR and initiates graceful shutdown; ordinary
drop also permits queued sends to drain. The native close regression checks
queued payload delivery before Closed, while retaining the distinction between
local shutdown and delivery guarantees through a peer/network failure.

[RFC 6733 §2.1](https://www.rfc-editor.org/rfc/rfc6733.html#section-2.1)
requires reset/abort when Diameter framing cannot be parsed. Sequential and
concurrent DTLS/SCTP receivers, and both cleartext CER/CEA prelude roles, invoke
wire ABORT before returning a framing failure. The unprotected
`DiameterSctpAssociation` facade returns opaque bytes after SCTP metadata
validation: its caller owns Diameter parsing and must use the exposed
`abort_handle().abort_on_wire()` on an unparseable frame.

Portable tests distinguish abort from graceful close. Kernel tests require
COMM_LOST for both prelude roles and for a caller aborting through the facade,
including while handles and a receive remain alive. The independent
[capture harness](../ci/qualify-sctp-close-wire.py) requires two explicit aborts
and twelve malformed-frame aborts, User-Initiated Abort cause 12, complete
graceful-shutdown controls and zero capture drops. It requires a separate
privileged capture environment; kernel notification evidence alone is not a
packet-capture receipt. Custom abort text is unsupported on Linux one-to-one
sockets.

For TCP and TLS/TCP Diameter carriers, unparseable framing (`DiameterTlsError::InvalidFrame`)
now sets zero-time `SO_LINGER` (`opc_sctp::set_socket_abort_on_close`) on a
single-descriptor `SharedTcpHandle` / `AbortableTcpStream` and closes the socket
without emitting TLS `close_notify` or `FIN`, generating the immediate kernel
TCP `RST` (`ECONNRESET`) required by RFC 6733 §2.1 across cleartext TCP prelude
(both roles), sequential TLS/TCP, and concurrent `DiameterPeerRuntime`, while
keeping normal `close()` / `disconnect()` graceful (`FIN`).

Witnesses: [descriptor ownership](../crates/opc-sctp/src/socket_descriptor.rs),
[UAPI static assertions](../crates/opc-sctp/tests/n2_lifecycle_uapi.c),
[native Diameter SCTP regression](../crates/opc-diameter-transport/src/dtls_tests/wire_abort.rs),
[TCP/TLS RST regression](../crates/opc-diameter-transport/tests/tls_tcp.rs),
[RFC 6458 §§4.1.7, 8.1.4](https://www.rfc-editor.org/rfc/rfc6458.html#section-8.1.4), and
[Linux one-to-one flag and linger handling](https://github.com/torvalds/linux/blob/v6.8/net/sctp/socket.c).

## SCTP work list #1351: Diameter stream admission

[RFC 6733 §2.1.1](https://www.rfc-editor.org/rfc/rfc6733.html#section-2.1.1)
requires Diameter receivers to accept any negotiated stream, including
unordered delivery. Sequential and concurrent DTLS/SCTP receivers implement
that contract. DTLS Handshake, CCS and Alert records, as well as Diameter
connection-maintenance messages (`DWR`/`DWA`/`DPR`/`DPA`), remain ordered on
stream zero. Both sequential (`send_message_on_stream`,
`receive_message_with_stream`) and concurrent runtime
(`DiameterPeerHandle::send_application_on_stream`,
`DiameterApplicationMessage::sctp_stream_id`) surfaces expose negotiated
multi-stream send and inbound stream metadata while rejecting reserved stream
65535 locally.

Default `send_application` and the unprotected `DiameterSctpAssociation` facade
continue to default to ordered stream zero, while the generic RFC 6083 API
retains its separately configured stream policy.

[Stream regressions](../crates/opc-diameter-transport/src/dtls_tests/diameter_streams.rs)
cover both roles and runtime forms, unordered delivery, selected-stream sends,
invalid metadata/control placement, and preservation of buffered epoch-1
unordered/multi-stream `ApplicationData` records that overtake `ChangeCipherSpec`
or `Finished` during initial handshake completion and `into_peer_runtime`
conversion (without releasing plaintext if `Finished` verification fails).
Native qualification exercises streams 1, 7 and 15 as well as stream zero.

## PKI profiles in #1353

`opc-identity` exposes `extract_spiffe_id_from_pki_cert_der`,
`validate_local_pki_identity` and `LocalPkiUsage` for client, server or both TLS
roles. One SPIFFE URI may coexist with other URIs; multiple SPIFFE identities
fail with `SpiffeSanError::MultipleSpiffeIds`. Trust-domain anchors, complete
path validation, validity and matching private key remain mandatory.

This returns `SpiffeId`, not `IdentityState`. SVID reload sources,
`opc-tls` and Diameter transports retain strict X.509-SVID validation. A present
EKU must contain both clientAuth and serverAuth, and the strict SAN profile
requires exactly one URI. The [role/profile tests](../crates/opc-identity/tests/pki_profiles.rs)
cover EKU, SAN, trust, key and time failures.

This distinction follows [TS 33.310 V18.8.0 §6.1.3a and Table 6.1.3c.3-1](https://www.etsi.org/deliver/etsi_ts/133300_133399/133310/18.08.00_60/ts_133310v180800p.pdf)
and [X.509-SVID §§2, 4.4](https://github.com/spiffe/spiffe/blob/main/standards/X509-SVID.md).
These helpers are not a complete NF certificate-profile validator. In
particular, an NF certificate containing only a `urn:uuid` NF Instance ID and
no SPIFFE URI is not accepted. General-PKI transport integration, full NF
profile validation, authorization and revocation are separate responsibilities.

## TLS and DTLS cipher policy in #1353

The SDK targets the TLS 1.2 cipher restrictions in
[TS 33.210 Release 19 §6.2.3 (V19.3.0)](https://www.etsi.org/deliver/etsi_ts/133200_133299/133210/19.03.00_60/ts_133210v190300p.pdf)
and [RFC 10015 §3](https://www.rfc-editor.org/rfc/rfc10015.html#section-3):
normal compatibility enables ECDHE AEAD suites and excludes FFDHE. TLS 1.3
remains preferred and is the TLS default. This is a cipher-policy target, not
complete TS 33.210 endpoint or validated-module qualification.

`TlsConfigBuilder::with_compat_mode(true)`,
`DiameterTlsPolicy::tls12_compatibility` and management
`TlsBootstrap::with_tls12_compat(true)` do not enable DHE-RSA. Both TLS 1.2
roles now require Extended Master Secret, including management listeners;
legacy peers omitting EMS are rejected.

[TS 33.210 Release 18 §6.2.3 (V18.2.0)](https://www.etsi.org/deliver/etsi_ts/133200_133299/133210/18.02.00_60/ts_133210v180200p.pdf)
still requires DHE-RSA/AES-128-GCM support. To serve that older profile,
`with_legacy_dhe_rsa(true)` is a separate opt-in on the TLS and management
builders, effective only with TLS 1.2 compatibility. Diameter offers
`tls12_legacy_dhe_rsa`, or an explicit DHE cipher allowlist, with the same
separate provider opt-in. DTLS DHE-RSA likewise requires an explicit cipher
allowlist. These are legacy exceptions incompatible with RFC 10015 and the
Release 19 prohibition, not part of the normal compatibility policy. Static
RSA key exchange, CBC and obsolete protocol versions remain excluded.

The legacy DHE implementation supports FFDHE4096 (preferred) and FFDHE2048,
fixed-size fresh exponents, authenticated DH parameters and safe-prime
public-value checks. Custom or smaller groups are unsupported. Known-answer
vectors and committed OpenSSL DTLS interop tests cover the arithmetic and wire
behavior; the TLS tests pair rustls endpoints. Unretained historical external
TLS interop runs are not qualification evidence for this revision.

Known alert deviations remain: rustls returns `handshake_failure` where
[RFC 7919 §4](https://www.rfc-editor.org/rfc/rfc7919.html#section-4)
specifies `insufficient_security`; the vendored DTLS engine fails closed on
invalid DH parameters without emitting the fatal alerts required by §§3–4.
It emits `close_notify` for orderly close. Full RFC 7919 alert compliance is
not claimed.

DTLS ECDHE-RSA suites and RSA-PSS-RSAE/PKCS#1 SHA-256/384 signatures are
available through explicit policy. CertificateRequest types/schemes and
CertificateVerify admission derive from the configured suite families, as
required by [RFC 5246 §§7.4.4, 7.4.8](https://www.rfc-editor.org/rfc/rfc5246.html#section-7.4.4).
Default ECDSA-only servers refuse RSA client authentication; an RSA-enabled
policy can admit it even when the server uses an ECDSA certificate. Client
suite offers describe server authentication independently of the client's own
certificate key. The default DTLS ClientHello omits FFDHE groups unless a DHE
suite is enabled, following [RFC 7919 §3](https://www.rfc-editor.org/rfc/rfc7919.html#section-3).
The optional `NdsAfEcdsa` constraint remains ECDSA-only. DTLS 1.3 remains
ECDHE-only and has no RFC 6083 transport claim.

## Diameter runtime work list #1358

Although the originally cited `src/apps/rfc7683.rs` did not exist, `opc-proto-diameter`
now provides bounded, sans-IO protocol engines in
[`src/overload.rs`](../crates/opc-proto-diameter/src/overload.rs) and
[`src/routing.rs`](../crates/opc-proto-diameter/src/routing.rs) alongside SWm
AVP codecs. The [peer runtime](../crates/opc-diameter-transport/src/runtime.rs)
owns transport queues, correlated requests, watchdogs and disconnects, while
applications compose these sans-IO overload, priority, and redirect engines at
the routing boundary.

RFC 8583 specifies informational Diameter `Load` AVPs; DRMP is specified by
[RFC 7944](https://www.rfc-editor.org/rfc/rfc7944.html). `DoicOverloadTracker`
applies [RFC 7683](https://www.rfc-editor.org/rfc/rfc7683.html) `OC-OLR` reports
per `(ApplicationId, HOST_REPORT|REALM_REPORT, Origin-Host|Origin-Realm)` with
`OC-Sequence-Number` freshness, monotonic `OC-Validity-Duration` TTL (including
zero-duration immediate termination), and deterministic uniform and
DRMP-priority-aware `loss` abatement (`0..=100%`), while `DrmpPriorityQueue`
provides a bounded 16-lane FIFO `PRIORITY_0`..`PRIORITY_15` queue (defaulting
absent `DRMP` to `PRIORITY_10`). `RedirectCache` implements
[RFC 6733 §§6.1.7, 6.1.8, 6.12–6.14, 7.1.3](https://www.rfc-editor.org/rfc/rfc6733.html#section-6.1.8)
(`DIAMETER_REDIRECT_INDICATION` `3006` with `E=1`, `DONT_CACHE` immediate targets
without caching, positive `Redirect-Max-Cache-Time` enforcement across
`ALL_SESSION`..`ALL_HOST`, `ALL_HOST` keyed on the redirect-generating
`Origin-Host` for both realm-routed and host-routed requests, §6.13 precedence
order, monotonic TTL expiry, zeroize-on-drop `Session-Id`/`User-Name` storage,
and self/agent/`Route-Record` loop filtering).

The [DOIC/DRMP engine tests](../crates/opc-proto-diameter/tests/doic_drmp_overload.rs),
[SWm overload tests](../crates/opc-proto-diameter/tests/swm_diameter_eap_overload.rs),
[redirect cache tests](../crates/opc-proto-diameter/tests/redirect_cache_routing.rs),
and [SWm redirect tests](../crates/opc-proto-diameter/tests/swm_diameter_eap_routing.rs)
qualify these sans-IO engines and codec contracts.

## 5GS interworking work list #1357

NGAP GTP transport addresses now preserve the 160-bit combined form through
uplink/downlink endpoints and nested Setup/Modify transfers. IPv4 occupies the
first 32 bits and IPv6 the remaining 128 bits, as specified by
[TS 38.414 §5.3](https://www.etsi.org/deliver/etsi_ts/138400_138499/138414/18.00.00_60/ts_138414v180000p.pdf)
and referenced by
[TS 38.413 §9.3.2.4](https://www.etsi.org/deliver/etsi_ts/138400_138499/138413/18.02.00_60/ts_138413v180200p.pdf).
The address getter now returns an enum retaining both families. Selecting a
reachable, authorized endpoint remains the caller's decision.

The reported MOBIKE file does not exist. The actual `nwu::mobike` receiver
already accepts IPv6-only outer paths. Its existing
`nat_prohibition_binds_both_addresses_and_ports_for_ipv4_and_ipv6` test performs
an authenticated UPDATE and COOKIE2 exchange over two IPv6 endpoints, verifies
the resulting migration path, and rejects altered addresses/ports. It passes
without a production change.

The IPv4 condition in `ConfigurationReply::new` applies to the requested
**inner** configuration family, not the outer MOBIKE path. The N3IWF reply rule
in [TS 24.502 V18.5.0, page 53](https://www.etsi.org/deliver/etsi_ts/124500_124599/124502/18.05.00_60/ts_124502v180500p.pdf)
conditions MOBIKE advertisement on the initial IPv4 configuration attribute.
The existing configuration-family matrix tests that rule. Removing it would
change the NWu profile rather than fix IPv6 outer transport. Neither test
claims live-peer or kernel migration qualification.

## IP foundations work list #1360

| Finding | Verified behavior and disposition |
| --- | --- |
| IPCP DNS options | `opc-proto-gtpv2c::pco` parses options 129/131, correlates Configure-Nak identifiers and requested options, exposes primary/secondary DNS, and provides canonical network-to-MS `Configure-Nak` serialization via `PcoAddressConfiguration::encode_network_contents` with full round-trip regressions. |
| Raw IPv4 checksum | Injection accepts validated packets rather than assembling a zero-checksum header. `Header::parse` calls `valid_ipv4_header`, which rejects an uncomputed `0x0000` or corrupted `IHL = 5..=15` header checksum; the fragmenter and ICMP builders compute ones'-complement checksums across `+0`/`-0` boundaries. Linux raw `IP_HDRINCL` also fills the checksum. `whole_batch_is_validated_before_its_first_send` proves a corrupted fragment prevents any send. |
| IPv6 fragment cache cleanup | The cited `model.rs` location had no fragment cache or timer, and outer GTP-U reassembly remains kernel-owned. For bounded userspace/host IPv6 fragment handling, `opc_gtpu_dataplane::Ipv6FragmentReassembler` (`src/reassembly/ipv6_fragment.rs`) implements RFC 8200 §4.5, RFC 5722, and RFC 6946 with a 60-second first-arrival timeout and strict per-`(scope, src, dst, id)` train isolation across timer expiration and overlap discard. |
| NAI SASLprep | RFC 7542 obsoletes RFC 4282 SASLprep/stringprep and forbids AAA intermediaries from mutating `User-Name`. `opc_proto_diameter::avp::nai` (`UserNameAvp`, `NaiView`, `Rfc7542Nai`) validates UTF-8, rejects NUL/C0/DEL/C1 control characters, and checks formal RFC 7542 §§2.1–2.2 and §3.3.1 NAI syntax while preserving exact wire UTF-8 bytes in redacted zeroize-on-drop storage. |
| DNS hostname syntax | Unified `DnsQuery::new` (`ServiceDiscoveryMode::Address`) and SRV `dns_wire::valid_host` enforce RFC 1123 §2.1 ASCII LDH bounds (including single-trailing-dot stripping and leading-digit admission) plus RFC 3696 §2 alphabetic highest-level label validation, rejecting all-numeric TLDs and malformed dotted-decimal IPv4 strings while keeping `_service._proto` SRV/S-NAPTR owner syntax separate (#1355). |
| ICMP quote length | `build_icmpv4_packet_too_big` quotes `IHL * 4 + 8` octets (`<= 68`) and `build_icmpv6_packet_too_big` quotes up to `1,232` octets (`1,280`-octet outer IPv6 minimum MTU per RFC 4443 §2.4(c)), while bounding both quotes against declared IPv4 `Total Length` and IPv6 `40 + Payload Length` (preserving RFC 2675 Hop-by-Hop jumbograms) so trailing L2 link padding is never quoted. |
| IPv6 scope ID | The cited `opc-net-util` crate does not exist. The SCTP socket boundary already copies `scope_id` into native `sin6_scope_id` and restores it on readback. The `link_local_scopes_survive_raw_and_packed_addresses` regression verifies three nonzero scope values, including `u32::MAX`, against literal packed offsets and native byte order. The session TCP helper passes the complete `SocketAddr` to Tokio. |

Witnesses: [PCO tests](../crates/opc-proto-gtpv2c/tests/pco.rs),
[injection validation](../crates/opc-gtpu-dataplane/src/injection.rs),
[shared IPv4 header validator](../crates/opc-gtpu-dataplane/src/inner_fragment.rs),
[IPv6 host fragment reassembler](../crates/opc-gtpu-dataplane/src/reassembly/ipv6_fragment.rs),
[IPv6 fragment isolation tests](../crates/opc-gtpu-dataplane/tests/ipv6_fragment_reassembly.rs),
[RFC 7542 NAI validation](../crates/opc-proto-diameter/src/avp/nai.rs),
[RFC 7542 NAI tests](../crates/opc-proto-diameter/tests/user_name_rfc7542_nai.rs),
[DNS hostname contract tests](../crates/opc-peer-discovery/tests/dns_contracts.rs),
[ICMP builders/tests](../crates/opc-gtpu-dataplane/src/icmp.rs),
[SCTP native address conversion/tests](../crates/opc-libsctp-sys/src/linux.rs),
and [TCP connect helper](../crates/opc-session-net/src/scope/socket.rs).

Standards: [RFC 1877](https://www.rfc-editor.org/rfc/rfc1877.html),
[Linux raw socket checksum behavior](https://www.man7.org/linux/man-pages/man7/raw.7.html),
[RFC 8200 §4.5](https://www.rfc-editor.org/rfc/rfc8200.html#section-4.5),
[RFC 5722](https://www.rfc-editor.org/rfc/rfc5722.html),
[RFC 7542 §§2.1–2.6](https://www.rfc-editor.org/rfc/rfc7542.html#section-2.6),
[RFC 1123 §2.1](https://www.rfc-editor.org/rfc/rfc1123.html#section-2.1),
[RFC 3696 §2](https://www.rfc-editor.org/rfc/rfc3696.html#section-2),
[RFC 1812 §4.3.2.3](https://www.rfc-editor.org/rfc/rfc1812.html#section-4.3.2.3),
[RFC 4443 §2.4](https://www.rfc-editor.org/rfc/rfc4443.html#section-2.4),
and [RFC 4007 §6](https://www.rfc-editor.org/rfc/rfc4007.html#section-6).

## GTP-U typed control procedures #341

`opc-proto-gtpu` models typed TS 29.281 R18.4.0 control messages (`EchoRequest`,
`EchoResponse` with `Recovery=0`, `ErrorIndication` with mandatory `TEID Data I`
and IPv4/IPv6 `GTP-U Peer Address` IE `133`, `SupportedExtensionHeadersNotification`,
and `EndMarker`) alongside extension-header comprehension rules (§5.2.1).
`opc-gtpu-dataplane` exposes backend-neutral `GtpuControlPort` support for
outgoing `EchoRequest` probes and exact IPv4/IPv6 `SocketAddr` control tuples
across the eBPF attachment socket, the retained Linux kernel-GTP UDP socket
(#1084), and deterministic cross-platform `MockGtpuDataplaneBackend` attachments
(including concrete, wildcard, link-local-scoped IPv6, and dual-stack binds,
amplification budgets, attachment-generation fencing, and redacted `Debug`/error
surfaces).

Witnesses: [typed control codec](../crates/opc-proto-gtpu/src/control.rs),
[control port boundary](../crates/opc-gtpu-dataplane/src/control_port.rs),
[mock dataplane parity](../crates/opc-gtpu-dataplane/src/mock.rs),
[backend control contracts](../crates/opc-gtpu-dataplane/tests/backend_control_contract.rs),
and [control-port design](../crates/opc-gtpu-dataplane/docs/control-port.md).
Source: [TS 29.281 V18.4.0 §§4.4.2.2, 4.4.3.2, 5.1, 5.2.1, 7.2, 7.3, 8.2–8.5](https://www.etsi.org/deliver/etsi_ts/129200_129299/129281/18.04.00_60/ts_129281v180400p.pdf).

## Management work list (#1363): gNMI subscription behavior

`TARGET_DEFINED` now selects configuration events and operational samples
within the same subtree, using the existing schema-backed path selector and
Subscribe authorization. Zero `SAMPLE` intervals use the server minimum.
Sampling, heartbeat and suppression settings remain local to each subscription;
an ON_CHANGE heartbeat does not require `suppress_redundant`. One initial
authorized observation seeds every schedule, preserving overlapping-path
deduplication and changes arriving during initialization.

The runtime regressions in
[target_defined.rs](../crates/opc-gnmi-server/src/service/tests/target_defined.rs)
check mixed delivery, keyed prefixes, Subscribe-versus-Read authorization,
zero intervals, independent cadences/suppression and heartbeats. ON_CHANGE and
TARGET_DEFINED emit explicit deletes for removed nodes, including the last
selected entry. Changed observations compare individual leaves; SAMPLE with
`suppress_redundant` omits unchanged leaves. Heartbeats refresh the current
observation. Partial notifications are non-atomic. Pending authorization updates
do not turn a temporarily unavailable observation into deletion notifications.
The malformed-first-request metric regression runs in a dedicated test process
so concurrent successful subscriptions cannot alter its exact global-counter
assertion.

Specification: [gNMI 0.10.0 §3.5.1.5.2](https://github.com/openconfig/reference/blob/master/rpc/gnmi/gnmi-specification.md#35152-stream-subscriptions).

## Management work list (#1363): YANG cardinality and NETCONF evidence

YANG `mandatory`, `min-elements` and `max-elements` are now retained in the IR,
validated during source ingestion and Rust generation, bound into the schema
digest, and enforced by generated configuration validation. The compiled
[cardinality fixture](../crates/opc-yanggen/tests/fixtures/cardinality_test.rs)
checks absent non-presence containers, inactive presence containers, per-entry
requirements, zero-valued mandatory booleans, sensitive leaf-lists and both
cardinality boundaries. All four runtime tests failed before the fix.
Source/IR regressions additionally check malformed statements, round trips,
source mismatch and digest changes. Partial patches and ConfigDelta replay check scalar constraints and leaf-list
uniqueness without demanding complete-configuration cardinality at each step.
The completed candidate still undergoes full validation. The
[partial-patch fixture](../crates/opc-yanggen/tests/fixtures/cardinality_patch_test.rs)
checks mandatory siblings, scalar bounds, duplicate values and atomic refusal.
Sensitive leaves remain covered by generated runtime checks. A sensitive
container or list is rejected by the generator's supported-input contract before
code emission; that unsupported input cannot produce the reported missing
`SecretLeaf::get()` call. RFC 7950 §6.3.1 leaves extension processing to the
extension's defined contract. The generator tests preserve this rejection and
compile the supported sensitive-leaf forms.

The remaining non-decimal reports were checked against current code:

| Report | Disposition and evidence |
| --- | --- |
| Unbounded revision index | `source::parse_module` retains one module revision (the first declaration) and the source text used for get-schema. It has no accumulating revision index. RFC 8525 §3 describes the served YANG library and does not mandate the claimed history-retention ceiling. No revision-retention feature is introduced. |
| Missing edit-config operations | Parsing already recognized the operations, but generated existence checks were incomplete. Creating an existing scalar, secret leaf, presence container, keyed-list entry or leaf-list value now reports `data-exists`; deleting an absent node reports `data-missing`. Removing an absent node remains idempotent. Generated-applicator and real RPC regressions cover running, candidate and startup datastores and verify rejected edits do not publish a change. The cited `operations/edit_config.rs` does not exist. |
| Missing notification subscription | `create_subscription_starts_live_config_change_notifications` exercises the real session, subscription RPC, configuration change and delivered notification. `notification_subscription_installs_retained_byte_budget` verifies bounded retention. These pass with the existing binding; replay and filter shapes remain explicitly unsupported by the advertised profile. |
| Missing get-schema/session inventory | The existing monitoring binding serves `/netconf-state` and get-schema, with positive, authorization, absent/ambiguous module, provider-error and size-limit tests. `get_schema_returns_schema_content_when_monitoring_and_nacm_allow` passes. This operation is specified by RFC 6022 §3.1, not RFC 8525 §4. |
| Boolean exactness | Generated JSON uses Rust `bool`; the new fixture verifies `false` is a present valid value while strings, numbers and absent required values are rejected. NETCONF scalar parsers also use the exact boolean parser. |

Retained-storage tests require private disk-backed temporary directories and
`umask 0077`; these admission requirements remain enforced. The decimal64
correction and its verification are described below.

Witnesses: [edit parser](../crates/opc-netconf-server/src/edit_xml.rs),
[server and tests](../crates/opc-netconf-server/src/server.rs),
[source ingestion](../crates/opc-yanggen/src/source.rs),
[RFC 7950 §§7.6.5 and 7.7.5–7.7.6](https://www.rfc-editor.org/rfc/rfc7950.html#section-7.6.5),
[RFC 6241 §7.2](https://www.rfc-editor.org/rfc/rfc6241.html#section-7.2),
[RFC 6022 §3.1](https://www.rfc-editor.org/rfc/rfc6022.html#section-3.1),
[RFC 5277 §2.1.1](https://www.rfc-editor.org/rfc/rfc5277.html#section-2.1.1),
and [RFC 8525 §3](https://www.rfc-editor.org/rfc/rfc8525.html#section-3).

## Management work list (#1363): exact decimal64

`fraction-digits` is now mandatory, unique and retained in source IR and runtime
metadata. Generated `YangDecimal64<F>` stores a signed 64-bit coefficient; the
shared parser rejects unsupported syntax, non-finite numbers, precision loss
and values beyond the declared scale. Canonical output retains all significant
digits and uses `0.0` for zero. JSON requires a string. Redundant fractional
zeros are valid when they do not change the represented value.

The compiled [decimal fixture](../crates/opc-yanggen/tests/fixtures/decimal64_test.rs)
checks literal large adjacent values, both domain endpoints, 18 fractional
digits, canonical zero, defaults, chained leafrefs, list/leaf-list identity,
JSON, XML, gNMI, patches and value-free errors for secret fields. Baseline
runtime tests demonstrated that `900719925474099.21` became
`900719925474099.3` and `9.223372036854775807` lost its last digits. Decimal
leafrefs and list-key patches also exposed generated-code compilation failures;
the corrected types and parsers compile and preserve distinct values. The
shared parser tests every declared scale at signed coefficient boundaries.

XPath comparisons intentionally retain the IEEE 754 number semantics required
by RFC 7950 §6.4. That conversion is confined to evaluation and never modifies
the stored value. Public constraint IR is exercised with both path and
`current()` operands. Source-level must/when lowering and decimal range
restrictions remain explicitly unsupported by the existing generator profile;
this change does not silently accept or discard those restrictions.

Default-omission tests also found that NETCONF trim retained explicit values
equal to their schema default. Both ordinary and bounded subtree projection
now apply value-based omission, with exact decimal comparison. Existing
authorization assertions are preserved using a non-default boolean fixture;
separate tests check trim and explicit reporting of the same default value.

All 78 generated-file pins were first reproduced before the #1363 decimal64 correction.
Only the decimal codec/type/scale-digest changes and RFC 6243 trim changes
appeared in the reviewed generated output; the complete-file assertions remain.
The subsequent RFC 6241 correction reverified all 78 current pins and changed
only the six `netconf_xml_edit.rs` entries, for typed existence errors and
absent-container deletion. The partial-patch fix does not affect these six
models. Every generated file remains covered by its full-file assertion.
The old proof that accepted subnormal/exponent/NaN/infinite float values is
replaced by exact-domain round trips and explicit refusal assertions. Public
IR, metadata and generated-type migrations are documented in the changelog.

Witnesses: [exact scalar](../crates/opc-mgmt-schema/src/decimal64.rs),
[source and IR tests](../crates/opc-yanggen/tests/scalars_and_names/decimal.rs),
[RFC 7950 §§9.3–9.3.4](https://www.rfc-editor.org/rfc/rfc7950.html#section-9.3),
[RFC 7950 §6.4](https://www.rfc-editor.org/rfc/rfc7950.html#section-6.4),
[RFC 7951 §6.1](https://www.rfc-editor.org/rfc/rfc7951.html#section-6.1), and
[RFC 6243 §3.2](https://www.rfc-editor.org/rfc/rfc6243.html#section-3.2).


## DNS/peer-discovery work list #1355

The DNS cache retains stale positive answers only until its configured maximum
stale deadline; once that deadline passes it exposes neither the expired answer
nor a usable freshness deadline. UDP truncation triggers TCP fallback with
length framing and response correlation checks. TCP connections are bounded and
reused for query bursts, with a one-second idle limit. The unnegotiated idle
reuse is an explicit deviation from RFC 7766 §6.2.3's idle-close recommendation;
EDNS TCP keepalive negotiation remains unsupported. The high-bit TTL policy is
also explicitly conservative: such TTLs are treated as zero rather than adopting
RFC 8767's full unsigned TTL domain.

Witnesses: [DNS wire tests](../crates/opc-peer-discovery/tests/dns_client.rs),
[cache contracts](../crates/opc-peer-discovery/tests/dns_contracts.rs), and
[SRV provenance tests](../crates/opc-peer-discovery/tests/dns_srv.rs). The SRV mode
negative uses a valid service owner and matching transport so it isolates the
query-mode check. See the [supported DNS profile](../crates/opc-peer-discovery/README.md)
for the remaining serialized-query timeout limitation.

Sources: [RFC 8767 §4](https://www.rfc-editor.org/rfc/rfc8767.html#section-4)
and [RFC 7766 §§6.2.1–6.2.3](https://www.rfc-editor.org/rfc/rfc7766.html#section-6.2.1).

## Charging and policy work list #1361

| Finding | Verified behavior and disposition |
| --- | --- |
| ARP polarity | The shared ARP type already treats priority 1 as highest and 15 as lowest. The GTPv2-C `arp_priority_polarity` and `bearer_qos` tests cover wire values and domain comparison independently of preemption flags. Do not invert the four-bit wire field. |
| Rf Service-Information | ACR supports the grouped Service-Information and optional PS-Information. The grammar does not require PS-Information in every ACR. Subscription-Id, SGSN/GGSN addresses and Service-Data-Container retain their specified multiplicity; conservative dictionary validation accepts those repetitions and rejects duplicate singleton fields. |
| RADIUS-derived AVPs in Rf | 3GPP-Charging-Id and 3GPP-PDP-Type use vendor 10415 and set M, as required by TS 32.299 §7.2.0. The literal fixture uses flags `0xC0`, and independent encoding assertions check both AVPs. The Gi/SGi table in TS 29.061 does not govern this Rf encoding. |
| Interim accounting | The existing AccountingRecordType::Interim encoding remains supported. This codec does not schedule a charging session or enforce operator charging policy. |

Witnesses: [Rf codec and dictionary](../crates/opc-proto-diameter/src/apps/rf.rs),
[independent wire and cardinality tests](../crates/opc-proto-diameter/tests/app_dictionaries.rs),
and [ARP tests](../crates/opc-proto-gtpv2c/tests/arp_priority_polarity.rs).
The Rf rules come from [TS 32.299 V18.0.0 §§7.2.0, 7.2.158 and 7.2.192](https://www.etsi.org/deliver/etsi_ts/132200_132299/132299/18.00.00_60/ts_132299v180000p.pdf).
Emergency-service admission remains the consuming endpoint's responsibility;
this change does not alter emergency behavior.

## SBI/NRF/OAuth work list #1362

| Finding | Verified behavior and disposition |
| --- | --- |
| NRF registration and heartbeat | Registration serializes uppercase `NFType` and `NFStatus` wire tokens and omits absent optional fields. A returned `heartBeatTimer` on `201`/`200` `PUT` or `200` `PATCH` replaces the remembered interval; `204` and responses without that attribute retain it. Initial registration without a timer uses the documented default. |
| Discovery validity | Mandatory `target-nf-type` and `requester-nf-type` filters and optional query parameters are preserved. Cache reuse is bounded by server `validityPeriod` and quote-aware RFC 9111 `Cache-Control` parsing (`1*DIGIT` `delta-seconds`, singleton `Age`/`Date`), with bounded negative-cache and stale-on-error lifetimes. |
| Priority and extensible metadata | The `3gpp-Sbi-Message-Priority` header accepts unsigned ASCII `1*DIGIT` `0`–`31` (rejecting leading `+`, default `24`, lower value = higher priority per TS 29.500 §5.2.3.2.2). `NFStatus` preserves `CANARY_RELEASE` and unknown string extensions instead of rejecting an otherwise usable profile. |
| Access-token claims | Explicit `NrfAccessToken` configuration checks `RS256` `alg` before JWKS lookup and accepts the producer `NFType` string or an `NfInstanceId` UUID array containing the local producer instance. Signature, hyphenated UUID `iss`/`sub`, `exp`, optional `nbf`, space-delimited `scope` and mTLS peer binding remain mandatory. JWT-SVID retains its separate SPIFFE and audience policy. |
| OAuth response challenge | Trusted API URI and scope configuration supplies `realm` on every challenge and `scope` on insufficient-scope responses. Credential-less requests receive `401` with `WWW-Authenticate: Bearer realm="..."` omitting `error` (RFC 6750 §3.1); malformed/invalid Bearer tokens receive `401` with `error="invalid_token"` (TS 29.500 §6.7.3); insufficient scope receives `403` with `error="insufficient_scope"`; duplicate `Authorization` headers receive `400` with `error="invalid_request"`. All `ProblemDetails` responses (`IntoResponse` and rejections) emit `Content-Type: application/problem+json`. |
| HTTP transport and breaker | Cleartext defaults to port `80` and HTTPS to `443`; TLS client and server builders pin and enforce negotiated ALPN `h2` without mutating caller configurations. Circuit-breaker failures remain scoped to transport/timeout and `5xx` outcomes (keeping `4xx` closed and enforcing exact `HalfOpen` `max_probes`). |
| Service identifiers and metadata URL | All `opc_sbi::nrf::services` constants match TS 29.510 Table 6.1.6.3.11-1 (`nsmf-event-exposure`, `npcf-smpolicycontrol`, `npcf-am-policy-control`, `nnssf-nsselection`, `nnrf-oauth2`, etc.). `opc_sbi::auth::discovery` implements executable RFC 8414 §§2, 3.1, and 3.3 issuer URL validation, `/.well-known/oauth-authorization-server` path insertion before any issuer path, and exact code-point `issuer` verification, aligned with RFC 014 §10.3. |

Witnesses: [NRF wire/cache tests](../crates/opc-sbi/tests/nrf_wire.rs),
[token-profile tests](../crates/opc-sbi/tests/nrf_tokens.rs),
[RFC 8414 metadata discovery](../crates/opc-sbi/src/auth/discovery.rs),
[SBI HTTP/TLS tests](../crates/opc-sbi/tests/sbi_integration.rs),
and [service identifiers](../crates/opc-sbi/src/nrf/services.rs).
Sources: [TS 29.510 V18.6.0 §§5.2.2.3.2, 5.3.2.2.1, 6.1.6.3.11 and 6.3.5.2.4](https://www.etsi.org/deliver/etsi_ts/129500_129599/129510/18.06.00_60/ts_129510v180600p.pdf),
[TS 29.500 V18.6.0 §§5.2.3.2.2, 5.2.7.2, 6.7.3](https://www.etsi.org/deliver/etsi_ts/129500_129599/129500/18.06.00_60/ts_129500v180600p.pdf),
[RFC 6750 §3](https://www.rfc-editor.org/rfc/rfc6750.html#section-3),
[RFC 8414 §§2, 3](https://www.rfc-editor.org/rfc/rfc8414.html#section-3), and
[RFC 9111 §§4.2, 5.2](https://www.rfc-editor.org/rfc/rfc9111.html#section-4.2).

## IKE fragmentation #1242

RFC 7383 support is a durable bilateral IKE_SA_INIT agreement. Authenticated
fragments enter bounded request/response queues; only complete messages enter
ordinary admission. Exact packet collections, their boundaries and negotiated
parameters belong to the same atomic row. The strict recovery-profile example
codec is version 4 and preserves the liveness bound and last folded probe;
older or incomplete encodings are rejected, with no inferred defaults.

The profile retains the 256-fragment, 64-KiB cleartext and 96-KiB wire bounds,
independent per-fragment IV accounting, fixed reassembly deadlines and
all-fragment terminal submission checks. Process-loss tests reconstruct the
complete encrypted row. Independent Python/OpenSSL vectors establish synthetic
wire interoperability; third-party VPN captures and active PMTU probing remain
outside this qualification. Consumers must schedule idle reassembly expiry and
retain fenced send authority through every fragment.

See [RFC 7383](https://www.rfc-editor.org/rfc/rfc7383.html),
[the recovery contract](rfc/030-ike-recovery-profile.md), and
[fragment provenance](../crates/opc-proto-ikev2/tests/vectors/ikev2_fragments.provenance.json).

## ESP traffic flow confidentiality #1344

`SaParameters::tfc_pad` retains its ESP-tunnel validation and exact install,
rekey and binding readback. An acknowledged update whose effective padding
differs is indeterminate. Authenticated identities retain the tagged extension
and preserve pre-TFC bytes when padding is absent. There is no added 65,535-byte
configuration limit. Callers own direction-specific peer negotiation, including
`ESP_TFC_PADDING_NOT_SUPPORTED` (RFC 4303 section 2.7 and RFC 7296 section 1.3.1).

`EspTfcDummySender` submits protocol-59 data through a mandatory kernel-SA
socket policy; the plaintext-only helper is removed. Native encryption,
sequence allocation and lifetimes remain shared with ordinary traffic.
Transport mode uses stock Linux. Tunnel dummies are qualified only on the
pinned patched Linux kernel, and other kernels need a separate port and
qualification. The provisional OPCTFC01 ABI is not an upstream allocation.

The matrix covers matching inner/outer families and Linux receiver discard.
Mixed-family tunnels and non-Linux receivers are unqualified. Sender-namespace
NAT must not rewrite protocol-59 flows, because rerouting can bypass the
socket policy. Hardware offload, stacked transforms, GSO and scoped IPv6
endpoints are outside the profile. Every captured tunnel packet must meet the
configured TFC body length, capped by Linux's path-MTU calculation. Producers
must share the caller's lifecycle fence; the socket is not durable SA identity.

See [RFC 4303 sections 2.6–2.7](https://www.rfc-editor.org/rfc/rfc4303.html#section-2.6)
and the [kernel sender qualification](../kernel/xfrm-tfc-dummy/README.md).
