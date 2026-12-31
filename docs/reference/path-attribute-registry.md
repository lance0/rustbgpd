# BGP path-attribute registry audit

> **Document class: REFERENCE.** This maintained page defines a contract, specification, or reusable procedure; follow any stated version scope.

This is an offline audit baseline, not a claim that every registered attribute is
implemented. It keeps registry data, protocol requirements, observed behavior,
and executable evidence distinct so a registry update cannot silently become a
codec claim.

## Provenance and refresh

- Registry: [IANA BGP Path Attributes](https://www.iana.org/assignments/bgp-parameters/bgp-parameters.xhtml#bgp-parameters-2)
- CSV: `https://www.iana.org/assignments/bgp-parameters/bgp-parameters-2.csv`
- Registry snapshot: 2026-12-27 (live-verified 2026-12-27)
- SHA-256: `69fe892ca4f21b70383111a49da15aeea2c7fc97b417c57958e1516d37c0ed51`
- Normative anchors: [RFC 4271 §§4.3, 5](https://www.rfc-editor.org/rfc/rfc4271), [RFC 7606 §§2, 3, 5.2, 7.1-7.10, 7.16](https://www.rfc-editor.org/rfc/rfc7606), [RFC 9012 §§2, 11, 13](https://www.rfc-editor.org/rfc/rfc9012), [RFC 6368 §5](https://www.rfc-editor.org/rfc/rfc6368), [RFC 9234 §5](https://www.rfc-editor.org/rfc/rfc9234), [RFC 7311](https://www.rfc-editor.org/rfc/rfc7311), [RFC 9552](https://www.rfc-editor.org/rfc/rfc9552), and [RFC 8669 §3](https://www.rfc-editor.org/rfc/rfc8669).

Manual live comparison (never run by normal CI): download the CSV with
`curl -fsSL https://www.iana.org/assignments/bgp-parameters/bgp-parameters-2.csv -o /tmp/bgp-parameters-2.csv`, run
`sha256sum /tmp/bgp-parameters-2.csv`, then compare its `Value` and `Code`
columns with the census below, expanding every range. A digest change requires
human review before changing either the census or an observed-behavior claim.

## Complete IANA census

`pending follow-up audit` means this tranche makes no normative or implementation
claim for that row. The offline test expands the ranges and requires every
octet from 0 through 255 to appear exactly once with no blank cell.

<!-- registry-census:start -->
| Code | IANA assignment | Normative requirement | Observed-current behavior | Evidence |
|---|---|---|---|---|
| 0 | Reserved | pending follow-up audit | pending follow-up audit | IANA CSV digest above |
| 1 | ORIGIN | well-known mandatory; flags `0x40`; RFC 4271 §5.1.1; RFC 7606 §7.1 | typed round-trip; malformed is treat-as-withdraw | core matrix below |
| 2 | AS_PATH | well-known mandatory; flags `0x40`; RFC 4271 §5.1.2; RFC 7606 §7.2 | typed round-trip; malformed is treat-as-withdraw | core matrix below |
| 3 | NEXT_HOP | well-known mandatory; flags `0x40`; RFC 4271 §5.1.3; RFC 7606 §7.3 | typed round-trip; malformed is treat-as-withdraw | core matrix below |
| 4 | MULTI_EXIT_DISC | optional non-transitive; flags `0x80`; RFC 4271 §5.1.4; RFC 7606 §7.4 | typed round-trip; malformed is treat-as-withdraw | core matrix below |
| 5 | LOCAL_PREF | well-known discretionary; flags `0x40`; RFC 4271 §5.1.5; RFC 7606 §7.5 | typed round-trip; malformed is discard on eBGP and treat-as-withdraw on iBGP | core matrix below |
| 6 | ATOMIC_AGGREGATE | well-known discretionary; flags `0x40`; RFC 4271 §5.1.6; RFC 7606 §7.6 | typed round-trip; bad length is attribute-discard | core matrix below |
| 7 | AGGREGATOR | optional transitive; flags `0xc0`; RFC 4271 §5.1.7; RFC 7606 §7.7 | typed round-trip; bad length is attribute-discard | core matrix below |
| 8 | COMMUNITIES | optional transitive; flags `0xc0`; values are four-octet communities; RFC 1997 / RFC 7606 §7.8 | typed canonical + Partial round-trip; Extended Length and reserved low bits canonicalize; malformed length is treat-as-withdraw | core matrix and typed-Partial matrix |
| 9 | ORIGINATOR_ID | optional non-transitive; flags `0x80`; RFC 7606 §7.9 | typed round-trip; from an external neighbor attribute-discard when well formed, on a length error, or with only Partial set, before the route is stored and selected, and the reflection-loop check does not act on it; a wrong Optional/Transitive flag class is treat-as-withdraw from any neighbor; malformed from iBGP is treat-as-withdraw | core matrix below |
| 10 | CLUSTER_LIST | optional non-transitive; flags `0x80`; value is a non-empty multiple of four octets; RFC 4456 §8 / RFC 7606 §7.10 | typed round-trip; from an external neighbor attribute-discard when well formed, on a length error, or with only Partial set, before the route is stored and selected, and the reflection-loop check does not act on it; a wrong Optional/Transitive flag class is treat-as-withdraw from any neighbor; malformed from iBGP is treat-as-withdraw | core matrix below |
| 11 | DPA (deprecated) | pending follow-up audit | pending follow-up audit | IANA CSV digest above |
| 12 | ADVERTISER  (historic) (deprecated) | pending follow-up audit | pending follow-up audit | IANA CSV digest above |
| 13 | RCID_PATH / CLUSTER_ID (Historic) (deprecated) | pending follow-up audit | pending follow-up audit | IANA CSV digest above |
| 14 | MP_REACH_NLRI | optional non-transitive; flags `0x80`; RFC 4760 §3; RFC 7606 §§5.3, 7.11 | typed per-family decode/encode; structural, flag, or embedded-NLRI failure and duplicate attributes are session-reset; RTC NLRI trailing prefix padding bits are ignored and masked on decode (RFC 2858 §4) | wire framing matrix and transport reset proof |
| 15 | MP_UNREACH_NLRI | optional non-transitive; flags `0x80`; RFC 4760 §4; RFC 7606 §§3, 5.3, 7.12 | typed per-family decode/encode; structural, flag, or embedded-NLRI failure and duplicate attributes are session-reset; empty NLRI is MP End-of-RIB only for a negotiated family other than IPv4 unicast | wire framing matrix and transport reset proof |
| 16 | EXTENDED COMMUNITIES | optional transitive; flags `0xc0`; values are eight-octet communities; RFC 4360 / draft-ietf-idr-rfc4360-bis-09 / RFC 7606 §7.14 | typed canonical + Partial round-trip; Extended Length and reserved low bits canonicalize; malformed length is treat-as-withdraw | typed-Partial matrix |
| 17 | AS4_PATH | optional transitive; flags `0xc0`; RFC 6793 §§3, 4.2.3, 6; RFC 7607 §2; RFC 9774 §3 | from a two-octet-AS peer, merged into AS_PATH and then removed, or ignored when it counts more ASNs than AS_PATH; from a four-octet-AS peer, attribute-discard; a duplicate, a malformed length or segment, or AS 0 is attribute-discard; AS_CONFED_SEQUENCE segments are dropped; AS_SET, AS_CONFED_SET or a wrong flag class is treat-as-withdraw | `legacy_as4_reconstruction_count_guard_matrix`, `malformed_as4_path_strict_framing_matrix` and `revised_rfc9774_prohibits_set_segments_in_as_path_and_as4_path` in `crates/wire/src/attribute.rs` |
| 18 | AS4_AGGREGATOR | optional transitive; flags `0xc0`; RFC 6793 §§3, 4.2.3, 6; RFC 7607 §2 | from a two-octet-AS peer, becomes AGGREGATOR and is then removed; ignored together with AS4_PATH when AGGREGATOR carries an ASN other than AS_TRANS; from a four-octet-AS peer, attribute-discard; a duplicate, a length other than 8, or AS 0 is attribute-discard; a wrong flag class is treat-as-withdraw | `malformed_as4_compatibility_values_are_attribute_discard` and `rfc7607_as4_aggregator_zero_is_discarded` in `crates/wire/src/attribute.rs` |
| 19 | SAFI Specific Attribute (SSA) (deprecated) | pending follow-up audit | pending follow-up audit | IANA CSV digest above |
| 20 | Connector Attribute (deprecated) | pending follow-up audit | pending follow-up audit | IANA CSV digest above |
| 21 | AS_PATHLIMIT (deprecated) | pending follow-up audit | pending follow-up audit | IANA CSV digest above |
| 22 | PMSI_TUNNEL | optional transitive; flags `0xc0`; RFC 6514 §5 / RFC 7385 | typed canonical + Partial round-trip; Extended Length and reserved low bits canonicalize; malformed tunnel type or identifier is treat-as-withdraw | typed-Partial and PMSI tunnel-type matrices |
| 23 | Tunnel Encapsulation | optional transitive; flags `0xc0`; RFC 9012 §§2, 11, 13 | framing-only opaque transit with exact Tunnel TLV and variable-width sub-TLV framing; malformed framing or class is treat-as-withdraw; no tunnel endpoint or selection semantics | assigned class and framing matrices; encapsulation boundary below |
| 24 | Traffic Engineering | optional non-transitive; flags `0x80`; RFC 5543 §3 / RFC 7606 §7.13 | payload semantics unsupported; correct class ignored and never emitted; class or Partial conflict is treat-as-withdraw | assigned-class matrix below |
| 25 | IPv6 Address Specific Extended Community | optional transitive; flags `0xc0`; values are non-empty multiples of 20 octets; RFC 5701 §2 / RFC 7606 §7.15 | typed twenty-octet values preserve every payload byte and the received Partial bit; malformed length or flags are treat-as-withdraw | IPv6-community length matrix below |
| 26 | AIGP | optional non-transitive; flags `0x80`; RFC 7311 §3 | payload semantics unsupported; correct class ignored; Transitive-set conflicts are attribute-discard, other class conflicts are treat-as-withdraw | assigned-class matrix below |
| 27 | PE Distinguisher Labels | optional transitive; flags `0xc0`; RFC 6514 | payload semantics unsupported; correct class retained opaque and emitted with Partial; wrong class is treat-as-withdraw | assigned-class matrix below |
| 28 | BGP Entropy Label Capability Attribute (deprecated) | pending follow-up audit | pending follow-up audit | IANA CSV digest above |
| 29 | BGP-LS Attribute | optional non-transitive; flags `0x80`; RFC 9552 §5.3 | preserved byte-for-byte on BGP-LS only; discard the attribute for `0xa0`, treat as withdrawn for `0xc0` or `0xe0` | enriched fence test |
| 30 | Deprecated | pending follow-up audit | pending follow-up audit | IANA CSV digest above |
| 31 | Deprecated | pending follow-up audit | pending follow-up audit | IANA CSV digest above |
| 32 | LARGE_COMMUNITY | optional transitive; flags `0xc0`; values are twelve-octet communities; RFC 8092 §6 | typed canonical + Partial round-trip; duplicate values normalize first-seen; malformed length is treat-as-withdraw | typed-Partial matrix |
| 33 | BGPsec_Path | optional non-transitive; flags `0x80`; RFC 8205 | payload semantics unsupported; correct class ignored; wrong class is treat-as-withdraw | assigned-class matrix below |
| 34 | BGP Community Container Attribute (TEMPORARY - registered 2017-07-28, extension registered 2024-08-22, expires 2025-07-28) | optional transitive; flags `0xc0`; draft-ietf-idr-wide-bgp-communities-11 (temporary assignment expired 2025-07-28) | opaque retention with Partial on egress; bounded container, Type 1 subtype, atom, and prefix framing; wrong class, malformed framing, or a duplicate attribute is treat-as-withdraw | Community Container framing matrix below; this is not a stable standards-support claim |
| 35 | Only to Customer (OTC) | optional transitive; flags `0xc0`; exactly one four-octet ASN; RFC 9234 §5 | typed ASN + Partial round-trip; Extended Length and reserved low bits canonicalize; wrong class or length is treat-as-withdraw | OTC codec and transport matrices |
| 36 | BGP Domain Path (D-PATH) | optional transitive; flags `0xc0`; RFC 10039 §§4, 11 restrict supporting speakers to IPVPN (SAFI 128) and EVPN (SAFI 70) | framing-only opaque transit on all families; malformed framing is treat-as-withdraw; no interworking semantics | assigned framing matrix and D-PATH boundary below |
| 37 | SFP attribute | optional transitive; flags `0xc0`; RFC 9015 §3.2.1 | opaque retention with TLV, Hop, and Hop sub-TLV framing; malformed is treat-as-withdraw | assigned framing matrix below |
| 38 | BFD Discriminator | optional transitive; flags `0xc0`; RFC 9026 §3.1.6 | opaque retention with base and Source-IP TLV framing; malformed is attribute-discard | assigned framing matrix below |
| 39 | Next Hop-Dependent Characteristic (NHC) | optional transitive; flags `0xc0`; RFC 10093 §§1.2, 2.2, 2.4 | framing-only opaque transit, including across next-hop rewrites; malformed or empty characteristics is attribute-discard; no NHC semantics | assigned framing matrix; NHC boundary below |
| 40 | BGP Prefix-SID | optional transitive; flags `0xc0`; RFC 8669 §§3, 6 | opaque retention with complete TLV framing and known-length checks; generic malformed is attribute-discard, recognized SRv6 Service malformation is treat-as-withdraw | assigned framing matrix below |
| 41 | BIER | optional transitive; flags `0xc0`; RFC 9793 §§3-4 | opaque retention with exact TLV/sub-TLV length-boundary framing; boundary failure is attribute-discard | assigned framing matrix below |
| 42 | Edge Metadata Path Attribute (TEMPORARY - registered 2025-04-23, extension registered 2026-04-03, expires 2027-04-23) | optional non-transitive; flags `0x80`; draft-ietf-idr-5g-edge-service-metadata-27 | payload unsupported; correct class ignored and never emitted; every class or Partial conflict is treat-as-withdraw | assigned framing matrix below |
| 43-127 | Unassigned | pending follow-up audit | pending follow-up audit | IANA CSV digest above |
| 128 | ATTR_SET | optional transitive; flags `0xc0`; RFC 6368 / RFC 7606 §7.16 | opaque retention with Origin AS and embedded attribute framing; embedded MP attributes, malformed framing, or wrong class are treat-as-withdraw | assigned class and framing matrices below |
| 129 | Deprecated | pending follow-up audit | pending follow-up audit | IANA CSV digest above |
| 130-240 | Unassigned | pending follow-up audit | pending follow-up audit | IANA CSV digest above |
| 241 | Deprecated | pending follow-up audit | pending follow-up audit | IANA CSV digest above |
| 242 | Deprecated | pending follow-up audit | pending follow-up audit | IANA CSV digest above |
| 243 | Deprecated | pending follow-up audit | pending follow-up audit | IANA CSV digest above |
| 244-254 | Unassigned | pending follow-up audit | pending follow-up audit | IANA CSV digest above |
| 255 | Reserved for development | pending follow-up audit | pending follow-up audit | IANA CSV digest above |
<!-- registry-census:end -->

### FlowSpec next-hop field

For global and VPN FlowSpec (SAFI 133/134), the receiver ignores the
`MP_REACH_NLRI` next-hop field if it fits in the attribute (RFC 8955 §4,
erratum 7654). Export writes NH-Len 0. The older "redirect to next hop" draft form carries its
address in this field, so that address is not retained.

### D-PATH boundary

The project treats D-PATH as an opaque optional-transitive attribute, with
bounded framing validation. This is a deliberate boundary: recognizing its
wire format does not enable RFC 10039 gateway procedures, domain-loop detection,
or D-PATH route selection. Valid D-PATH is retained on unicast, VPNv4/VPNv6 and
EVPN routes; it is re-advertised with Partial set and does not affect best-path
selection. Malformed framing retains the existing RFC 7606 error handling.

[RFC 10039 §§4 and 11](https://www.rfc-editor.org/rfc/rfc10039.html) require
supporting speakers to treat D-PATH on other families as withdrawn; §11 also
describes propagation by non-supporting speakers. The project follows the latter
boundary rather than claiming D-PATH semantic support from framing checks alone.
`domain_path_remains_opaque_on_ipv4_unicast` exercises decode and validation;
`domain_path_remains_opaque_on_vpn_and_evpn_routes` checks transport retention.
The existing `assigned_opaque_attributes_reach_rib_while_edge_metadata_is_absent`
test also verifies unicast re-advertisement bytes and Partial.

### NHC boundary

NHC (39) has unsupported payload semantics. rustbgpd validates its next-hop
and characteristic-TLV framing, retains a valid payload, and re-advertises it
with Partial set. Import and export next-hop rewrites leave that opaque payload
unchanged; rustbgpd does not construct characteristics, compare the encoded
next hop with the route's next hop, or rebuild the NHC header.

[RFC 10093 §1.2](https://www.rfc-editor.org/rfc/rfc10093.html#section-1.2)
limits requirements for supporting speakers to implementations that support and
enable the specification.
[§2.2](https://www.rfc-editor.org/rfc/rfc10093.html#section-2.2)
requires a supporting speaker that changes the next hop not to propagate NHC
unchanged, and forbids sending NHC with NLRI that has no next hop such as
FlowSpec; a supporting receiver applies the encoded-next-hop comparison in
[§2.3](https://www.rfc-editor.org/rfc/rfc10093.html#section-2.3) before using
it. [§2.4](https://www.rfc-editor.org/rfc/rfc10093.html#section-2.4) requires
attribute discard for malformed NHC lengths and does not treat unknown
characteristic codes as errors. Framing validation is not NHC semantic
support. RFC 10093 is a published Standards Track RFC. The existing
`assigned_opaque_attributes_reach_rib_while_edge_metadata_is_absent` test checks
NHC payload retention and Partial on unicast re-advertisement.

### Encapsulation boundary

Tunnel Encapsulation (23) remains framing-validated opaque transit. rustbgpd
does not interpret its tunnel endpoints or select tunnels from its TLVs.
[RFC 9012 §11](https://www.rfc-editor.org/rfc/rfc9012.html#section-11) describes
transit through speakers that do not recognize it and requires default eBGP
ingress and egress filtering by speakers that understand it.

The Encapsulation Extended Community (type `0x03`, subtype `0x0c`, carried in
attribute 16) is different: rustbgpd originates VXLAN values and interprets
received tunnel types for local EVPN eligibility. It retains this transitive
community across eBGP without default ingress or egress filtering. That is an
explicit compatibility exception for the current [alpha EVPN profile](stability.md),
whose deployment boundary is an operator-controlled administrative domain.
rustbgpd does not enforce that boundary with a default filter or provide a
dedicated same-domain permission control, and does not claim RFC 9012 §11
conformance for the community.
[RFC 8365 §5.1.3](https://www.rfc-editor.org/rfc/rfc8365.html#section-5.1.3)
requires encapsulation signaling for EVPN overlays; it does not exempt the
community from RFC 9012's filtering obligation. See the
[RFC notes](rfc-notes.md#rfc-9012--rfc-8365--bgp-encapsulation-ext-community--vxlan-evpn)
for the compatibility implications.

## Executable RFC 7606 core matrix

Hex values are attribute payloads; the test builds the header. `empty` means a
zero-length payload. Each valid row must decode to one typed attribute and
re-encode byte-for-byte. A changed Optional/Transitive flag pair must be
treat-as-withdraw. The malformed payload must produce the exact neighbor-class
disposition shown.

<!-- core-behavior:start -->
| Code | Flags | Valid value | Malformed value | eBGP disposition | iBGP disposition |
|---|---|---|---|---|---|
| 1 | 40 | 00 | 03 | treat-as-withdraw | treat-as-withdraw |
| 2 | 40 | 02010000fde9 | 02020000fde9 | treat-as-withdraw | treat-as-withdraw |
| 3 | 40 | c0000201 | c00002 | treat-as-withdraw | treat-as-withdraw |
| 4 | 80 | 00000064 | 000000 | treat-as-withdraw | treat-as-withdraw |
| 5 | 40 | 00000064 | 000000 | attribute-discard | treat-as-withdraw |
| 6 | 40 | empty | 00 | attribute-discard | attribute-discard |
| 7 | c0 | 0000fde9c0000201 | 0000fde9c00002 | attribute-discard | attribute-discard |
| 8 | c0 | fde80001 | fde800 | treat-as-withdraw | treat-as-withdraw |
| 9 | 80 | c0000201 | c00002 | attribute-discard | treat-as-withdraw |
| 10 | 80 | c0000201 | c00002 | attribute-discard | treat-as-withdraw |
<!-- core-behavior:end -->

## M100 released-receiver Partial-flag differential

M100 freezes one version-scoped receiver observation across rustbgpd 0.67.0,
BIRD 2.19.2, OpenBGPD 9.2, and FRR 10.3.1. Each cell receives the exact
attribute bytes shown below with flags `0xa0`; a separate observer session
reconstructs candidate and survivor state. This is a proof-only comparison of
the named releases, not a change to rustbgpd policy, configuration, defaults,
or the current-main core-behavior matrix above.

| Attribute | Exact attribute bytes | rustbgpd 0.67.0 | BIRD 2.19.2 | OpenBGPD 9.2 | FRR 10.3.1 |
|---|---|---|---|---|---|
| MED (4), value 100 | `a0040400000064` | accepted | accepted | reset | treat-as-withdraw |
| ORIGINATOR_ID (9) | `a00904c0000209` | accepted; attribute not forwarded to observer | accepted; attribute not forwarded to observer | reset | treat-as-withdraw |
| CLUSTER_LIST (10) | `a00a04c000020a` | accepted; attribute not forwarded to observer | accepted; attribute not forwarded to observer | reset | treat-as-withdraw |
| MP_REACH (14) | `a00e0d000101040a69000a0018c63364` | reset | accepted | reset | reset |
| MP_UNREACH (15) | `a00f0700010118c63364` | reset | same-session candidate withdrawal | reset | reset |

`accepted` means the source session stays in the same epoch and both candidate
and survivor remain visible through the observer; MED is additionally pinned at
100. The two same-session withdrawal labels both mean the candidate disappears,
the survivor remains, and no notification, close, or re-establishment occurs.
`reset` requires one ordered UPDATE `3/4` notification carrying the exact
attribute bytes, one close, and one re-establishment at the next source epoch;
both routes are absent across that boundary. The hosted job also rejects altered
flags, inverted expected outcomes, malformed command output, incomplete UPDATE
attribute bounds, missing route reconstruction, and duplicate or missing rows.

### Current-main receiver policy after M100

The rustbgpd 0.67.0 column of M100 remains a version-scoped observation and is
not updated. M100 also runs a `rustbgpd_current` receiver built from the tree,
which receives the same bytes and must produce the eBGP column below. Current
main enforces the RFC 4271 requirement that Partial be clear on every recognized
optional non-transitive attribute. The receiver action follows the existing
per-attribute RFC 7606 disposition instead of adding a compatibility mode:

| Partial-bearing attribute | eBGP | iBGP |
|---|---|---|
| MED | treat-as-withdraw | treat-as-withdraw |
| ORIGINATOR_ID, CLUSTER_LIST | attribute-discard | treat-as-withdraw |
| MP_REACH, MP_UNREACH | session reset with exact UPDATE `3/4` attribute data | session reset with exact UPDATE `3/4` attribute data |

Attribute-discard preserves the routes in the UPDATE after removing the
offending attribute. Treat-as-withdraw removes those routes while keeping the
session Established. Each recoverable violation is counted in
`bgp_update_malformed_total{peer,disposition}` and the cause series
`bgp_update_malformed_causes_total{peer,type_code,reason,disposition}` and
reported in the per-UPDATE malformed-attribute warning, which is
rate-limited per connection with every cause at DEBUG; there is no
per-neighbor configuration knob.

## Assigned class fence

This matrix audits only the registered Optional/Transitive class; bounded
payload framing is documented separately below. It does not claim semantic
validation, policy support, or feature negotiation. "Wrong O" toggles
Optional, "wrong T" toggles Transitive, and "both" toggles both bits from the
canonical class.

| Codes | Class | Correct-class retention and egress | Wrong O | Wrong T | Both wrong | Legacy decoder |
|---|---|---|---|---|---|---|
| 23, 27, 34, 36-41, 128 | optional transitive (`0xc0`) | opaque retention; Partial set on egress; input Partial and Extended Length preserved | treat-as-withdraw | treat-as-withdraw | treat-as-withdraw | `ATTRIBUTE_FLAGS_ERROR` for every conflict |
| 26 | optional non-transitive (`0x80`) | ignored; no retention or egress | treat-as-withdraw | attribute-discard | attribute-discard | `ATTRIBUTE_FLAGS_ERROR` for every conflict |
| 24, 33, 42 | optional non-transitive (`0x80`) | ignored; no retention or egress; Partial rejected | treat-as-withdraw | treat-as-withdraw | treat-as-withdraw | `ATTRIBUTE_FLAGS_ERROR` for every conflict |

## IPv6 Address Specific Extended Community length matrix

Type 25 decodes into twenty-octet `Ipv6ExtendedCommunity` values. Payload bytes,
including unrecognized types and reserved bits, remain intact; unrecognized
communities are not errors. The received Partial bit is preserved, and
originated typed attributes do not gain it. Encoding uses the shortest valid
length header. Direct target-IP interpretation is separate from VRF redirect.

| Payload length | Result |
|---|---|
| 20, 40, ... | retained as exact twenty-octet values; received Partial preserved |
| 0 or any non-multiple of 20 | Attribute Length Error; revised treat-as-withdraw |

## Community Container framing matrix

Type 34 remains an unsupported opaque attribute under a temporary live IANA
assignment and a work-in-progress draft. The checks below validate only bounded
framing; they do not expose a typed model or claim stable standards support.

| Layer | Accepted boundary | Rejected boundary |
|---|---|---|
| Container stream | one or more exact six-octet-header containers; unknown types opaque | truncated header, total length below six, overrun, or trailing bytes |
| Type 1 | twelve-octet fixed body followed by uniquely typed subtype TLVs; repeated Type 1 containers allowed | short fixed body, subtype framing error, or repeated subtype within one Type 1 |
| Known subtypes 1-3 | empty or an exact atom stream; unknown subtypes opaque | atom framing error or reserved atom type 0/255 |
| Atom values | types 1/4/5/6/7: positive multiples of four; types 2/3: complete IPv4/IPv6 prefix sequences; type 8 and types 9-254 opaque | fixed-width mismatch, prefix length above 32/128, or truncated prefix octets |

## Assigned framing matrix (23, 36-42, 128)

These checks are syntax-only. They do not implement route-family applicability,
stateful lookup, policy, or attribute semantics. Unknown types and their values
remain opaque.

<!-- assigned-framing:start -->
| Code | Registered class | Bounded structural fence | Revised malformed action |
|---|---|---|---|
| 23 | optional transitive; flags `0xc0` | one or more exact two-octet-type/two-octet-length Tunnel TLVs; each body is an exact sub-TLV stream with one-octet lengths for types 0-127 and two-octet lengths for types 128-255; values remain opaque | treat-as-withdraw |
| 36 | optional transitive; flags `0xc0` | non-empty sequence of nonzero-count domain segments, each exactly `1 + 7*n` octets | treat-as-withdraw |
| 37 | optional transitive; flags `0xc0` | exact one-octet-type/two-octet-length TLVs, at least one Hop TLV, and at least one exactly framed sub-TLV after every Hop service index | treat-as-withdraw |
| 38 | optional transitive; flags `0xc0` | five-octet base, exact one-octet-type/length optional TLVs, and a Source IP TLV of length 4 or 16 | attribute-discard |
| 39 | optional transitive; flags `0xc0` | AFI/SAFI/next-hop-length boundary followed by one or more exact two-octet-type/two-octet-length characteristic TLVs | attribute-discard |
| 40 | optional transitive; flags `0xc0` | exact one-octet-type/two-octet-length TLVs; Label-Index length 7; Originator SRGB length `2 + nonzero*6`; SRv6 Service nested framing below | generic attribute-discard; SRv6 Service treat-as-withdraw |
| 41 | optional transitive; flags `0xc0` | non-empty exact two-octet-type/length TLV stream; known containers consume nested length framing only when their four-octet fixed prefix is present; semantic field shapes remain opaque | attribute-discard |
| 42 | optional non-transitive; flags `0x80` | no payload validation; exact registered class is dropped before value decoding | class conflict is treat-as-withdraw |
| 128 | optional transitive; flags `0xc0` | four-octet Origin AS followed by an exact embedded path-attribute stream using each inner Extended Length bit; embedded MP_REACH_NLRI and MP_UNREACH_NLRI are rejected; inner values remain opaque | treat-as-withdraw |
<!-- assigned-framing:end -->

## SRv6 Service framing within Prefix-SID

[RFC 9252 §§3, 7](https://www.rfc-editor.org/rfc/rfc9252.html) adds a
stronger disposition for recognized L3 Service (5) and L2 Service (6) TLVs.
Each requires its reserved octet and an exactly framed sub-TLV stream. SID
Information sub-TLV 1 requires its 21-octet fixed body and an exactly framed
sub-sub-TLV stream; SID Structure sub-sub-TLV 1 has exactly six value octets.
Truncated headers, enclosing-length overruns, and these known-length failures
are treat-as-withdraw. Strict decoding returns
`DecodeError::MalformedSrv6ServiceTlv`; its notification mapping is Attribute
Length Error with the received attribute bytes.

Only the first Service TLV of each kind is inspected internally. Later
same-kind TLVs remain in the opaque value, with their contents ignored as
required by §7. Their outer framing must still allow traversal; an identifiable
Service TLV with an outer overrun takes the stronger disposition. A safely
framed generic Label-Index/SRGB length error cannot hide a later recognized
Service error. Duplicate Prefix-SID attributes keep the existing first-attribute
rule.

The wire framing checks preserve unknown types, reserved values, endpoint
behaviors, SIDs, and transposition fields. Selection applies the separate
[service eligibility rules](#srv6-service-eligibility) below. Eligible values
retain their bytes through VPNv4/VPNv6 and EVPN receive/export. No-reachable-NLRI or
unparseable-NLRI cases retain the existing session-reset escalation; snapshot
readers reject and fuse on the stronger error instead of admitting the entry
without its Prefix-SID attribute.

## SRv6 service eligibility

[RFC 9252 §7](https://www.rfc-editor.org/rfc/rfc9252.html#section-7) separates
malformed framing from semantically invalid SIDs. A route with an applicable
Service TLV needs at least one valid SID Information entry in the first L3 or
first L2 Service TLV, according to its service encoding. Invalid candidates
stay in Adj-RIB-In with their raw attributes, but are excluded before best-path
selection, Add-Path, ORR, and ECMP. An invalid-only replacement withdraws the
selected advertisement without treating the received UPDATE as withdrawn.
Unicast and EVPN explain report `srv6_sid_invalid`.

The checks bound SID Structure component sums to 128 bits, require the
transposition range to fit the applicable Function or Argument component and
label field, require the transposed SID bits to be zero, and require zero
offset when transposition length is zero. The sum may equal offset plus length
([verified erratum 7817](https://www.rfc-editor.org/errata/eid7817)). Global
IPv4/IPv6 unicast uses L3 service without transposition; VPNv4/VPNv6 allows up
to 20 Function bits. Most EVPN encodings use an applicable 24-bit label field:
EAD-per-ES uses the ESI Label extended community and Argument bits; EAD-per-EVI
and MAC-only use L2 Function bits; MAC+IP can use L2 or L3 service, with L3
transposition requiring its second label; IP Prefix routes use L3 Function bits.
IMET uses 24 Function bits from an ingress-replication (`0x06`) PMSI label or
the high-order 20 Function bits from an SRv6 P2MP (`0x0d`) PMSI label, as
specified by [RFC 10018 §4.1.1.1.2](https://www.rfc-editor.org/rfc/rfc10018.html#section-4.1.1.1.2).
Missing or other PMSI tunnel types cannot supply a transposed IMET Function.
EVPN Type 4 and families outside these encodings keep their existing selection
behavior.

An unknown endpoint behavior with no arguments remains eligible. Nonzero
Argument Length requires an understood argument-capable behavior: End.DT2M
(24) or one of its SID-list-compression flavors, End.DT2M with NEXT-CSID (68)
and End.DT2M with REPLACE-CSID (124). Each of the three requires SID Structure,
including the zero-SID EAD encoding specified by
[RFC 9819 §3](https://www.rfc-editor.org/rfc/rfc9819.html#section-3).
Reserved bits, unknown extensions, unused SID tail bits, and later duplicate
Service TLVs remain preserved. These checks do not implement PE import,
service origination or SRv6 forwarding. They do not adjust Service TLVs
when a [global unicast next hop changes](limitations.md).

These eligibility checks are per-route.
[RFC 9819 §3.2](https://www.rfc-editor.org/rfc/rfc9819.html#section-3.2)
assigns consistent Argument Length (AL) signaling to the egress PE;
[§3.3](https://www.rfc-editor.org/rfc/rfc9819.html#section-3.3) assigns
cross-route processing to the ingress PE constructing the service SID.
When both AL values are nonzero and differ, the ingress PE must suppress BUM
forwarding for the affected routes from that Ethernet Segment. That forwarding
rule does not prescribe reflector best-path exclusion or withdrawal of either
route.

rustbgpd retains the per-route eligibility checks above and does not
automatically exclude IMET/EAD-per-ES pairs for an AL mismatch.
[Caller-selected pair inspection](api.md#inspect-an-explicit-srv6-argument-pair)
can report that conflict without changing eligibility. This read-only result
is conditional on the caller selecting the applicable pair; it does not
establish original egress identity or forwarding readiness.

## PMSI tunnel-type matrix

PMSI Tunnel values use the RFC 7385/IANA registry boundary and RFC 8317
composite tunnel types. Identifier checks are narrower than RFC 6514 §5:
the decoder checks the length for types 0 and 6 but does not parse an
RSVP-TE, mLDP or PIM identifier. An opaque identifier can be empty or
incomplete and still pass the framing check.
The accepted `0x0a`-`0x0d` assignments come from
[RFC 9574 §11](https://www.rfc-editor.org/rfc/rfc9574.html#section-11)
(`0x0a`, Assisted Replication),
[RFC 8556 §5](https://www.rfc-editor.org/rfc/rfc8556.html#section-5)
(`0x0b`, BIER), and
[RFC 10018 §5](https://www.rfc-editor.org/rfc/rfc10018.html#section-5)
(`0x0c`, SR-MPLS P2MP Tree; `0x0d`, SRv6 P2MP Tree).
Assigned types without a dedicated enum variant and experimental values remain
typed through opaque `PmsiTunnelType::Other` state; this is distinct from
accepting an unassigned value. Preserving these encodings does not implement
their tunnel procedures or forwarding. Local EVPN origination uses ingress
replication (`0x06`).

| Wire value | Result |
|---|---|
| `0x00`-`0x08`, `0x0a`-`0x0d`, `0xff` | accepted assigned type; type 0 requires an empty identifier and type 6 requires exactly 4 or 16 identifier octets |
| `0x7b`-`0x7e`, `0xfb`-`0xfe` | accepted experimental type with opaque identifier |
| `0x80`-`0xfa` | accepted only when the low seven bits name an assigned base other than 0 or 6 |
| `0x09`, `0x0e`-`0x7a`, `0x7f`, invalid composite | Optional Attribute Error (3/9) with the received attribute bytes on UPDATE decode (`MalformedField` from standalone `PmsiTunnel::decode`); revised decoding omits the attribute and records treat-as-withdraw (length errors on accepted types use Attribute Length Error, 3/5) |

For a valid RFC 8317 composite, decoding checks only the generic 3-octet
receiver-label prefix framing; it does not interpret the underlying transmit
identifier semantics.

The enriched fence tests separately prove the outcome of every code in the
[assigned class fence](#assigned-class-fence), BGP-LS opaque behavior, typed
PMSI behavior and wrong-class handling, and unchanged synthetic unassigned
handling. Everything outside this executable slice remains explicitly
`pending follow-up audit`.
