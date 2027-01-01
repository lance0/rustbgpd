# Changelog

This changelog covers the independently published `rustbgpd-wire` crate. Daemon
and workspace changes remain in the repository-level `CHANGELOG.md`.

## 0.31.0 - Unreleased

- **Additive API:** `UpdateMessage::try_build_monitoring_announcement` preserves
  the Partial bit on unknown transitive attributes for post-policy monitoring.
  Use the existing builders for BGP advertisements.

- **Additive API:** `encode_prefix_sid_l3_service` returns a complete SRv6
  Prefix-SID attribute and its VPN label together. Use `Srv6SidStructure::new`
  for a full SID or `Srv6SidStructure::with_transposition` to carry function
  bits in the label (RFC 9252).
- `PathAttribute::srv6_l3_service` builds an `OriginatedPrefixSid` and its
  label. The attribute encodes without Partial. `PathAttribute::prefix_sid`
  reads both this variant and received attributes, which still decode as
  `Unknown` and acquire Partial on reflection.

- **Decode behavior:** `MP_REACH_NLRI` for global and VPN `FlowSpec` ignores
  the next-hop field and accepts any length that fits the attribute
  (RFC 8955 §4, erratum 7654). Before, a nonzero length failed decoding and
  reset the session. The older "redirect to next hop" draft form carries its
  address in this field, so that address is not retained. Export still writes
  length 0.
- **Decode behavior:** `decode_rtc_nlri` ignores trailing padding bits past the
  prefix length and masks them from the returned `RtcNlri`, as RFC 2858 §4
  specifies. Before, a set trailing bit returned
  `DecodeError::InvalidNetworkField`, resetting the session for a conforming
  peer. Encoding still rejects an `RtcNlri` with bits set past its prefix
  length.
- **Validation error data:** `validate_update_attributes`,
  `validate_update_attributes_with_options` and
  `validate_update_attributes_with_context` now return the complete erroneous
  `NEXT_HOP` attribute (flags, type, length and value) in `UpdateError::data`
  for invalid body next hops, as RFC 4271 §6.3 requires. Before, `data` carried
  only the four address octets. The subcode and disposition are unchanged.
- **Validation behavior:** the same three functions ignore the address in
  `NEXT_HOP` when `has_body_nlri` is false, as RFC 4760 §3 recommends. Before,
  an unusable address such as `0.0.0.0` returned `INVALID_NEXT_HOP` for an
  UPDATE that only announced MP routes or only withdrew routes. With body NLRI
  the error is unchanged, and a wrong `NEXT_HOP` length still fails decoding.
- **Decode error classification:** A malformed PMSI Tunnel attribute now
  returns `DecodeError::UpdateAttributeError` with
  `ATTRIBUTE_LENGTH_ERROR` or `OPTIONAL_ATTRIBUTE_ERROR` and the received
  attribute bytes in `data`, instead of `DecodeError::MalformedField`. This
  applies to `decode_path_attributes`, `decode_path_attributes_counted`,
  `decode_path_attributes_revised`, and the `UpdateMessage::parse` /
  `parse_revised` / `parse_revised_observed` /
  `parse_revised_observed_with_error_context` decoders built on them.
  `PmsiTunnel::decode` still returns `MalformedField`; malformed PMSI attributes
  still take treat-as-withdraw in revised decoding.
- Upgrade `rustbgpd-fsm` to 0.18 and `rustbgpd-rpki` to 0.13 if your
  application exchanges wire types with those crates. The types that
  they exchange did not change.
- **Breaking (encode behavior):** With `Ipv4UnicastMode::MpReach`,
  `UpdateMessage::try_build` and `UpdateMessage::try_build_from_attribute_iter`
  return `EncodeError::ValueOutOfRange`, and `UpdateMessage::build` panics, if
  `announced` or `withdrawn` is not empty. Before, they left those prefixes
  out, and without attributes the result was an End-of-RIB marker. Put the
  prefixes in an MP attribute and pass `&[]` for both slices.
- **Breaking:** `ParsedUpdate`, `RevisedParsedUpdate` and
  `RevisedAttributeDecode` are `#[non_exhaustive]`. Add `..` to patterns. In
  place of a struct literal, start from `ParsedUpdate::default()` and set its
  public fields, or call `RevisedParsedUpdate::new`. There is no constructor
  for `RevisedAttributeDecode`; only the decoder makes one.
- Added `UpdateMessage::mp_reach_encodes_nlri`, which tells whether
  `MP_REACH_NLRI` encodes any NLRI. The `parse_revised` example and the README
  use it for RFC 7606 §5.2: an UPDATE without reachable NLRI resets the session
  for any error stronger than attribute-discard.
- Added `ParsedUpdate::end_of_rib_family`, which gives the family of a
  received End-of-RIB marker (RFC 4724 §2), and the constructors
  `MpReachNlri::unicast` and `MpUnreachNlri::unicast` for plain unicast.
- **Breaking (decode behavior):** The labeled-unicast and VPN decoders ignore
  the three reserved bits of each label entry (RFC 8277 §2.2), so
  `MplsLabelEntry::traffic_class` is always 0 in a decoded route. Two routes
  that differ only in those bits now compare equal. The withdrawal decoders
  accept the 0x800000 and 0x000000 compatibility values with any reserved bits
  set. `MplsLabelEntry::from_raw` and `raw_value` still keep all 24 bits.
- **Breaking (decode behavior):** `UpdateMessage::parse_revised` reports
  `ErrorDisposition::AttributeDiscard` for a BGP-LS Attribute (type 29) whose
  only flag error is the Partial bit (RFC 9552 §8.2.2). Before, it reported
  `TreatAsWithdraw`. Keep the routes and drop the attribute. Other wrong flags
  on this attribute still give `TreatAsWithdraw`.
- **Breaking:** `validate_update_attributes`,
  `validate_update_attributes_with_options` and
  `validate_update_attributes_with_context` no longer take `is_ebgp`. Drop the
  last `bool` from each call. It was the opposite of the `is_ibgp` that
  `UpdateMessage::parse_revised` takes, so a mix-up compiled.
- **Breaking (validation behavior):** These functions require `NEXT_HOP`
  whenever `has_body_nlri` is true, also on iBGP sessions (RFC 4271 §5.1.3). A
  missing attribute gives subcode 3 (`MISSING_WELLKNOWN`) and
  `TreatAsWithdraw`, as it did before with `is_ebgp` set. Withdraw the routes;
  do not use the peer's address as the next hop. UPDATEs with only MP NLRI are
  not affected.
- **Breaking (encode behavior):** The labeled-unicast and VPN encoders clear
  the reserved label bits. A nonzero `traffic_class` up to 7 is accepted but
  not sent.
- **Breaking (encode behavior):** `encode_path_attributes`,
  `UpdateMessage::try_build` and `UpdateMessage::try_build_from_attribute_iter`
  return `EncodeError::ValueOutOfRange` in two more cases:
  - `MpReachNlri` or `MpUnreachNlri` has an AFI/SAFI pair that this crate
    cannot decode, such as L2VPN unicast. The field is `MP AFI/SAFI`; for VPN
    `FlowSpec` it is still `VPN FlowSpec AFI`.
  - `MpReachNlri::link_local_next_hop` is outside `fe80::/10`. The field is
    `MP_REACH link-local next hop`. The check covers every family, including
    those that send no second next hop.
  - A unicast NLRI prefix's family differs from the MP AFI. The field is
    `MP NLRI family`.
  - `MP_REACH_NLRI` carries an IPv4 next hop under an IPv6 AFI for unicast,
    labeled-unicast, VPN, or RTC (`MP_REACH next hop`), or sets a second
    link-local next hop that the selected family or primary next hop does not
    send (`MP_REACH link-local next hop`).

  Before, a release build could write these values to the wire or drop the
  second next hop. Use `None` or a link-local address for the second next hop.
  Use `try_build` for unchecked input: `UpdateMessage::build` panics in these
  cases, in release builds too.
- **Breaking (encode behavior):** `encode_optional_parameters` rejects
  capabilities that total 254 or 255 bytes. With the 2-byte parameter header
  they do not fit the one-octet OPEN length. `OpenMessage::encode` already used
  RFC 9072 extended lengths for them and did not change.
- `Capability::decode` keeps the reserved octet of a MULTI_PROTOCOL capability
  with an unrecognized AFI/SAFI, so an unknown capability re-encodes to the
  bytes it was decoded from. `Capability::Unknown` equality now distinguishes
  capabilities that differ only in that octet.
- `DecodeError::MalformedOptionalParameter::offset` is now always the start of
  the enclosing parameter within the OPEN optional parameters. A malformed
  capability inside a parameter reported 0 before, and a parameter with a wrong
  length reported the start of its value. `Capability::decode` on its own still
  reports 0.
- `UpdateMessage::build` and `try_build` encode IPv4 NLRI faster. They check
  all prefix lengths before they write. Results and errors did not change.
- Error text changed. A truncated OPEN parameter ends with `available: N`.
  `DecodeError::InvalidLength` and `EncodeError::MessageTooLong` no longer name
  a 4,096-byte limit, which was wrong for sessions with Extended Messages.
  Match on the variants and their fields instead of the text.

## 0.30.1 - 2026-12-22

- New `is_valid_ipv4_nexthop` reports whether an IPv4 address can be sent as a
  BGP next hop. It rejects unspecified, loopback, multicast and broadcast
  addresses, like the check on received routes.
- `FlowSpecRule::display_string()` now separates OR terms with `, ` and AND
  terms with ` & `. It writes bitmasks as four lowercase hex digits followed
  by `/match` or `/any`, and a numeric operator with all three comparison bits
  set as `<>=` instead of `?`. Update code that compares or parses this text.

## 0.30.0 - 2026-12-20

- Upgrade `rustbgpd-fsm` to 0.17 and `rustbgpd-rpki` to 0.12 if your
  application exchanges wire types with those crates.

- **Breaking (wire behavior):** BGP-LS and BGP-LS VPN decoding discards a
  known NLRI with repeated, unordered or truncated Node Descriptor sub-TLVs.
  `descriptor_tlvs()` rejects those descriptors too. `igp_metric` now
  ignores the two reserved bits of an IS-IS small metric (RFC 9552).

- **Breaking (wire behavior):** Fallible NLRI encoders now return
  `EncodeError::ValueOutOfRange` instead of panicking or writing corrupt bytes
  when a prefix constructed via a struct literal carries an out-of-range length
  (`> 32` for IPv4, `> 128` for IPv6). This covers `UpdateMessage::try_build`,
  `UpdateMessage::try_build_from_attribute_iter`, `MP_REACH_NLRI` /
  `MP_UNREACH_NLRI` unicast (plain and Add-Path), labeled-unicast announce and
  withdraw (plain and Add-Path), VPNv4/VPNv6 announce and withdraw (plain and
  Add-Path), Address-Prefix ORF (`encode_route_refresh_orf`), and EVPN Type 5
  (`encode_evpn_nlri`). The `()`-returning `encode_nlri`, `encode_ipv6_nlri`,
  `encode_nlri_addpath`, and `encode_ipv6_nlri_addpath` keep their signatures
  and document the panic precondition.
- **Breaking (wire behavior):** `encode_path_attributes` (and
  `UpdateMessage::try_build`) now return `EncodeError::ValueOutOfRange` when an
  encoded attribute value exceeds 65,535 bytes instead of silently truncating
  the 16-bit extended length field, and when encoding an empty `Communities`,
  `CommunitiesPartial`, `ExtendedCommunities`, `ExtendedCommunitiesPartial`,
  `LargeCommunities`, `LargeCommunitiesPartial`, or `ClusterList` attribute
  (matching `Ipv6ExtendedCommunities` and RFC 7606 / RFC 8092). Omit empty
  attributes and use `try_build` for unchecked input: `UpdateMessage::build`
  panics if encoding fails.
- `encode_path_attributes`, `encode_evpn_nlri` and `encode_route_refresh_orf`
  now leave the caller's buffer unchanged on error.
- `UpdateValidationOptions::allow_scoped_unspecified_link_local_next_hop` now
  also accepts the 48-octet VPNv6 pair with an unspecified first address and
  a link-local second address (RFC 4659 §3.2.1.1). The default remains strict.
  Enable this only on scoped link-local sessions.
- **Breaking (wire behavior):** `FlowSpec` numeric and bitmask operators now
  treat the first operator's AND bit as unset on decode and never emit it on
  encode, as RFC 8955 §4.2.1.1 and §4.2.1.2 require. `NumericMatch::and_bit`
  and `BitmaskMatch::and_bit` remain, so the API is unchanged; a rule that
  arrives with the bit set now hashes and compares equal to the same rule
  without it. Later operators keep their AND bit. No function signature
  changed.
- **Breaking (wire behavior):** Fix RFC 5291 §4 Address-Prefix ORF common
  header Action bit values in both the encoder and decoder (and in
  `constants::orf::ACTION_REMOVE` / `ACTION_REMOVE_ALL`). `OrfAction::Remove`
  now encodes and decodes as `0x40` (was `0x80`), `OrfAction::RemoveAll` now
  encodes and decodes as `0x80` (was `0xC0`), and the unassigned `0xC0`
  pattern (`Action = 3`) now decodes to `OrfEntries::Malformed` instead of
  `RemoveAll`. Regenerate stored ORF payloads using the new action codes.
  On `OrfEntries::Malformed`, clear the received filter of that type as
  for `RemoveAll` (RFC 5291 §6).
- **Breaking (wire behavior):** Every UPDATE and path-attribute decoder now
  rejects an `AS_PATH` with a zero-length segment (RFC 7606 §7.2). Revised
  decoding records it as treat-as-withdraw and omits the attribute; the other
  decoders return `DecodeError`. Until now the path was decoded with an empty
  segment that only `validate_update_attributes` refused, and on a two-octet
  session `AS4_PATH` reconstruction could remove that segment first, hiding an
  `AS_SET` behind it. An `AS_PATH` without segments stays valid, and a
  zero-length `AS4_PATH` segment still discards only that attribute. No Rust
  type or function signature changed.
- Update decoding makes 18.7% fewer heap allocations on the 2026-09-30 RIS
  rrc03 updates file (114,609 UPDATEs): a counting allocator measured 9.583
  allocations per UPDATE before and 7.796 after. Non-Add-Path IPv4 NLRI is
  decoded directly into entries, short large-community lists deduplicate
  without a set, and the attribute vector is presized to eight entries
  (empty attribute blocks still allocate nothing). No public API change.
- `RtcNlri::matches` now returns false for a prefix length above 96 instead of
  panicking on the subtraction.

## 0.29.0 - 2026-12-11

- FlowSpec DSCP and IPv4 fragment operands must be one octet. Decoding
  rejects wider operands; encoding and decoding clear reserved bits.
- VPNv6 `MP_REACH_NLRI` now rejects a 12-octet RD + IPv4 next hop.
  VPNv4 still accepts it.
- Pair wire 0.29 with FSM 0.16 and RPKI 0.11 when exchanging wire types.

- Encoding a Long-Lived Graceful Restart family whose `stale_time` exceeds
  the 24-bit field (`0xFF_FFFF`) now returns
  `EncodeError::ValueOutOfRange` with field `llgr_stale_time` instead of
  writing the low 24 bits and silently advertising a truncated (or zero)
  LLST. Values at or below the maximum encode and decode unchanged.
- Add `UpdateValidationOptions::allow_scoped_unspecified_link_local_next_hop`
  (default off). When set, unicast `MP_REACH_NLRI` validation accepts the
  32-octet `[::, fe80::/10]` next hop that BIRD sends by default on
  link-local sessions, for IPv6 and, with
  `allow_ipv4_link_local_mp_reach_next_hop`, for IPv4 over Extended Next Hop.
  A bare `::`, `::` with a non-link-local second half and other SAFIs stay
  invalid. Default validation is unchanged.
- Encoding a `PathAttribute::Unknown` now clears the four reserved low flag
  bits (RFC 4271 §4.3: they MUST be zero when sent). An opaque attribute
  received with them set, such as an unrecognized optional-transitive
  attribute or the BGP-LS Attribute, used to be propagated with them. The
  class bits, the Partial rule and the Extended Length form are unchanged,
  and no public item or signature changes.
- **Breaking:** remove the IPv4-only wrappers
  `flowspec::decode_vpn_flowspec_nlri` and
  `flowspec::try_encode_vpn_flowspec_nlri`. Migrate by calling
  `decode_vpn_flowspec_nlri_for_afi(buf, Afi::Ipv4)` and
  `try_encode_vpn_flowspec_nlri_for_afi(rules, buf, Afi::Ipv4)`.

## 0.28.0 - 2026-11-08

- Add `notification::fsm_subcode` constants for the RFC 6608 FSM Error
  subcodes. NOTIFICATION decoding and encoding are unchanged.
- Report the violated per-type bound for invalid BGP message lengths. The
  additive `DecodeError::InvalidTypeLength` variant covers OPEN, UPDATE,
  NOTIFICATION and short ROUTE-REFRESH messages; KEEPALIVE uses the existing
  `InvalidKeepaliveLength`. Rejected bytes and NOTIFICATION code, subcode
  and data are unchanged. ROUTE-REFRESH requires at least 23 octets because
  ORF payloads may extend its base body.

- Add IPv4/IPv6 VPN FlowSpec (AFI 1/2 / SAFI 134, RFC 8955 §8 and
  RFC 8956): `Safi::FlowSpecVpn`, both `l3vpn_ipv4_flowspec` and
  `l3vpn_ipv6_flowspec` in `CONFIGURED_FAMILIES`, and `VpnFlowSpecRule`
  (an 8-octet Route Distinguisher plus a `FlowSpecRule`). The existing
  `flowspec::decode_vpn_flowspec_nlri` and
  `flowspec::try_encode_vpn_flowspec_nlri` retain their IPv4 signatures;
  the additive `_for_afi` variants select IPv4 or IPv6. The length covers
  the RD, limiting components to 4087 octets; unknown RD types stay raw.
- `MpReachNlri` and `MpUnreachNlri` gain `vpn_flowspec_announced` and
  `vpn_flowspec_withdrawn`. Both IP AFIs require NH-Len 0 and accept an
  empty `MP_UNREACH_NLRI` as End-of-RIB. Other AFIs fail encoding before
  writing bytes. The new public fields break struct literals, so this is
  a new minor compatibility line.
- Correct IPv6 prefix-offset framing in global and VPN FlowSpec: the
  pattern contains `length - offset` bits, padding is ignored on decode
  and cleared on encode, and malformed offset bounds are refused. The
  encoders also refuse prefix/AFI mismatches rather than emitting an
  incorrectly framed rule. Offset-zero IPv6 and valid IPv4 encoding stay
  unchanged.
- IPv6 Fragment components require a one-octet operand; reserved bits are
  ignored on decode and cleared on encode (RFC 8956 §3.6). IPv4 Fragment
  encoding is unchanged. Flow Label retains minimal numeric widths so a
  legal 4095-octet rule with short operands remains re-encodable; four
  octets are recommended, not required, by RFC 8956 §3.7.
- Component type 13 (Flow Label) now decodes only for IPv6 FlowSpec, as
  RFC 8956 defines it. In an IPv4 rule, global (SAFI 133) or VPN (SAFI 134),
  it is an unknown component type and the NLRI is malformed (RFC 8955 §4.2);
  earlier releases accepted it.
- The Add-Path, Extended Next Hop, Long-Lived Graceful Restart, Paths-Limit
  and Outbound Route Filtering capability decoders now skip only the tuples
  (or ORF blocks) for an unmodeled AFI/SAFI, or an undefined Add-Path
  Send/Receive value, and keep the rest (RFC 5492 §4). Earlier releases
  turned the whole capability into `Capability::Unknown`, so one such tuple
  lost every family; for Add-Path the peer then still sent path IDs. A
  decoded capability no longer re-encodes the skipped tuples. A value with no
  modeled tuple, a length that is not a whole number of tuples, or an ORF
  structural error still yields `Capability::Unknown`.
  `orf::decode_capability_value` returns the modeled blocks instead of `None`
  for an unrecognized AFI/SAFI.
- `BgpHeader::decode` and `peek_message_length` enforce the RFC 4271 §6.1
  per-type lengths: OPEN at least 29, UPDATE 23, NOTIFICATION 21, and
  KEEPALIVE exactly 19. ROUTE-REFRESH is left to the body decoder, so a
  session with Enhanced Route Refresh can answer RFC 7313 §5.
  A violation is `DecodeError::InvalidLength`, which maps to Bad Message
  Length (1/2) carrying the Length field. Earlier releases passed a short
  OPEN or NOTIFICATION to the body decoder, which reported OPEN Message
  Error 2/0 with empty data, and a short UPDATE reported 3/1.
  `DecodeError::InvalidKeepaliveLength` now also carries the length in its
  NOTIFICATION data.
- RFC 7606 revised decoding records a repeated attribute type once per
  cause (duplicate, prohibited AS-set, AS 0) instead of once per occurrence,
  so decoding allocates the same amount however often a type repeats.
  `RevisedAttributeDecode` and `RevisedParsedUpdate` gain
  `coalesced_duplicates`, the repeats represented by an earlier record.
  Dispositions are unchanged. The new public fields break struct literals
  and exhaustive struct patterns.
- Pair this wire line with FSM 0.15 and RPKI 0.10 when sharing public wire
  types.

## 0.27.0 - 2026-11-01

- Add the IPv4 direct target-IP `FlowSpecAction::RedirectToIp` and the
  lossless `Ipv6ExtendedCommunity` wrapper with IPv6 target-IP helpers,
  following draft-ietf-idr-flowspec-redirect-ip-16. Redirect and copy are
  distinct; originated reserved bits are zero and received bits survive raw.
- Path attribute 25 now decodes as `Ipv6ExtendedCommunities` or its Partial
  variant instead of `Unknown`. Encoding preserves received Partial and every
  20-octet value, including unknown types; originated values do not invent
  Partial. Empty or non-multiple-of-20 payloads remain malformed. These public
  additions and the decoded-variant change use a new minor compatibility line.
- Pair this wire line with FSM 0.14 and RPKI 0.9 when sharing public wire
  types.

## 0.26.1 - 2026-10-24

- Documentation only: document the `value` and `max` fields of
  `RouteDistinguisherParseError::AssignedNumberOutOfRange`, and warn on
  undocumented public items (`#![warn(missing_docs)]`). No public item,
  signature or decode/encode behavior changes.

## 0.26.0 - 2026-10-18

- `UpdateMessage::parse_revised` (and `parse_revised_observed*`) now report
  an EVPN Type 5 announcement whose ESI, gateway IP, Router's MAC and label
  are all zero as an RFC 7606 treat-as-withdraw `MalformedAttribute` on
  `MP_REACH_NLRI` (RFC 9136 §3.2) instead of accepting it. The Router's MAC
  is the first EVPN Router's MAC Extended Community (type 0x06, subtype
  0x03); absent or all-zero counts as zero. The label is the raw 3-octet
  field, so any non-zero label or VNI is accepted. The route stays in
  `evpn_announced` for the UPDATE-wide withdrawal, and withdrawals still
  decode it. `validate_evpn_announcements` is unchanged because it sees
  only the NLRI. No public item or signature changes. This is a validation
  behavior change, so under the crate's semver policy it ships in a minor
  release, not a patch.
- The same parsers now also report an EVPN Type 5 announcement whose first
  Router's MAC Extended Community carries a multicast or broadcast MAC (I/G
  bit set) as a treat-as-withdraw `MalformedAttribute` on `MP_REACH_NLRI`
  (RFC 9136 §3.2, Table 1 note), whatever the route's ESI, gateway IP and
  label. A unicast Router's MAC is accepted, and Type 2 routes are not
  checked. No public item or signature changes.
- Pair this wire compatibility line with FSM 0.13 and RPKI 0.8 when sharing
  public wire types.

## 0.25.0 - 2026-10-12

- `decode_evpn_nlri` (and the UPDATE parsers built on it) now accepts an
  all-zero ESI in EVPN Type 1 and Type 4 routes instead of returning an
  error. A single-homed VPWS per-EVI Ethernet A-D route carries ESI 0
  (RFC 8214 §4), and RFC 7432 §8.2.1 does not prohibit it on a per-ES route.
  `validate_evpn_announcements` now rejects a zero-ESI Type 4 announcement
  (RFC 7432 §8.1.1), so `UpdateMessage::parse_revised` reports it as a
  treat-as-withdraw `MalformedAttribute` rather than a session-reset error.
  Withdrawals and the legacy `parse` path decode it structurally. No public
  item or signature changes. This is a decode-behavior change, so under the
  crate's semver policy it ships in a minor release, not a patch.
- `UpdateMessage::parse_revised` (and `parse_revised_observed*`) now treat
  an EVPN Type 2 route with MAC Address Length 0 as RFC 7606
  treat-as-withdraw (RFC 9135 §9.1.1) instead of returning a session-reset
  error. RFC 7432 §7.2 includes the MAC Address Length in the route key and
  `EvpnMacIp` has no field for it, so the route is dropped from
  `evpn_announced` / `evpn_withdrawn` rather than keyed as the 48-bit route
  for the same MAC. In `MP_REACH_NLRI` the attribute is reported as a
  treat-as-withdraw `MalformedAttribute` and its other routes stay
  available for the UPDATE-wide withdrawal; in `MP_UNREACH_NLRI` the route
  withdraws nothing. `decode_evpn_nlri`, `decode_evpn_nlri_counted` and the
  legacy `parse` path still return an error for it, as before.
  `validate_evpn_announcements` now also rejects a Type 5 announcement with
  both a non-zero ESI and a non-zero gateway IP (RFC 9136 §3.2), so
  `parse_revised` reports it as treat-as-withdraw; withdrawals still decode
  it. No public item or signature changes. These are decode and validation
  behavior changes and ship in a minor release.
- Pair this wire compatibility line with FSM 0.12 and RPKI 0.7 when sharing
  public wire types.

## 0.24.0 - 2026-10-11

- `is_dataplane_route_type` now returns `true` for Type 3 (IMET). Received
  ingress-replication IMET routes feed a VTEP's BUM flood list, so they are
  dataplane input alongside Types 1, 2 and 5. Type 4 remains excluded.

- Add the non-default `strict-encode-invariants` feature. With it, debug
  builds of the path-attribute encoder (`encode_path_attributes` and the
  `UpdateMessage` builders) panic when one attribute list would emit the same
  type code twice, which RFC 4271 §5 forbids. Default builds and release
  builds encode exactly as before.

- Add capability 77 encode/decode and context-dependent link-local unicast
  validation for draft-ietf-idr-linklocal-capability-06. `UpdateValidationOptions`
  gains `link_local_next_hop`; embedders must provide scope and negotiation
  context before enabling it. Nonempty capability values remain unknown.
- **Breaking:** `UpdateValidationOptions` is now `#[non_exhaustive]`, so later
  validation knobs can be added without another break. Construct it with
  `UpdateValidationOptions::default()` and assign fields; struct literals,
  including `..Default::default()` updates, no longer compile outside the crate.

- `RtcNlri::matches` now compares only the route-target prefix bits after the
  membership's origin AS, per RFC 4684 §4 and §6: the origin AS identifies
  the membership source, not the RT's global administrator. A /32 membership
  matches every Route Target, and a /96 membership whose origin AS differs
  from the RT administrator now matches that RT. Partial prefixes still
  compare every covered bit, and non-RT extended communities never match.
- Pair this wire compatibility line with FSM 0.11 and RPKI 0.6 when sharing
  public wire types.

## 0.23.0 - 2026-10-03

- Add `PmsiTunnelType::evpn_srv6_function_bits` for the EVPN IMET
  Function transposition capacities: 24 bits for ingress replication and
  the high-order 20 bits for SRv6 P2MP. Raw PMSI fields remain unchanged.

- Add typed RFC 9251 Type 6 SMET NLRI and flags-free route keys for
  reflector use. Source/group wildcards and independent originator families
  round-trip with every reserved flag bit preserved. Types 7–11 remain
  unsupported and counted-discarded.
- Structural decoding accepts canonical withdrawal flags. Revised UPDATE
  parsing reports invalid SMET announcement profiles as UPDATE-wide
  treat-as-withdraw while retaining all keys; noncanonical payload lengths
  and unextractable keys remain session-reset errors. Embedders using plain
  structural decoding must call `validate_evpn_announcements` before admitting
  announcements. No multicast proxy, local origination or forwarding is added.
- `Ipv6Prefix` now implements `Hash` by writing its 16 address octets as a
  byte string, then its length, instead of deriving it through `Ipv6Addr`.
  The derived form fed one native-endian `u128`, so with multiply-based word
  hashers such as `rustc-hash`'s `FxHasher` sequential /128 or /64 keys
  shared one hashbrown control byte and few starting buckets. `Hash` and `Eq`
  stay consistent; hash values change, and they were never a stable output.
- `VpnPrefix` now implements `Hash` manually: the VPN-IPv6 variant writes its
  16 address octets as a byte string, then its length, for the same reason
  as `Ipv6Prefix`. The variant discriminant and VPN-IPv4 fields hash as the
  derived form did, so VPN-IPv4 hash values are unchanged. `Hash` and `Eq`
  stay consistent; VPN-IPv6 hash values change and were never a stable output.
- Pair this wire compatibility line with FSM 0.10 and RPKI 0.5 when sharing
  public wire types. Crate publication is a separate release step.

## 0.22.0 - 2026-09-27

- **Breaking:** `PathAttribute::MpReachNlri` and `PathAttribute::MpUnreachNlri`
  now hold `Box<MpReachNlri>` and `Box<MpUnreachNlri>`. The inline 208-byte
  `MP_REACH_NLRI` payload sized every `PathAttribute`, so each stored
  attribute cost 208 bytes although MP framing is transient. The enum is now
  48 bytes, sized by `RawAttribute`. Construct the variants with
  `Box::new(..)`. A pattern that binds the payload, such as
  `PathAttribute::MpReachNlri(mp)`, still reads fields through `mp`; a
  pattern that destructures the struct inside the variant must bind it
  first. Moving the payload out takes `*mp`. Decoding an
  `MP_REACH_NLRI` or `MP_UNREACH_NLRI` attribute makes one extra allocation
  for the box.

- Add `NotificationCode::RouteRefreshMessage` and
  `notification::route_refresh_subcode::INVALID_MESSAGE_LENGTH` for RFC 7313
  error 7/1. Decoding code 7 now produces the named variant instead of
  `Unknown(7)`; raw-byte encoding is unchanged. Upgrade consumers sharing
  wire types to the paired FSM 0.9 and RPKI 0.4 compatibility lines.

- Reject a zero-length `CLUSTER_LIST` with Attribute Length Error. Revised
  decoding treats an UPDATE from an internal neighbor as withdrawn and
  discards the malformed attribute from an external neighbor, per RFC 7606
  section 7.10. Non-empty multiples of four bytes remain accepted.

- **Breaking:** make the `keepalive` module private. `encode_message` and
  `decode_message` (and `BgpCodec`) still encode and validate KEEPALIVE
  through `Message::Keepalive`; `keepalive::encode_keepalive`,
  `keepalive::validate_keepalive`, and `keepalive::KEEPALIVE_LEN` are no
  longer public.

## 0.21.2 - 2026-09-20

- Documented the sender-side length cap in `encode_shutdown_communication`.
  The encoder deliberately caps a shutdown communication at 128 bytes for
  interoperability and truncates longer input at a UTF-8 character boundary,
  while RFC 9003 section 3 lets a receiver accept up to 255 bytes. An
  embedder that needs to carry a longer reason string cannot obtain one from
  this helper. The previous wording gave 128 bytes as the format maximum, so
  the asymmetry between the two limits was not visible. No public item,
  encoding, or decoding changed.

## 0.21.1 - 2026-09-18

- Corrected the `FlowSpecAction::TrafficAction::terminal` field documentation
  to the RFC 8955 section 7.3 meaning of the Terminal Action bit: when set,
  subsequent `FlowSpec` rules are evaluated; when unset, evaluation stops after
  this rule. The documentation previously stated the opposite. Encoding,
  decoding, and the field's type are unchanged; the traffic-action round-trip
  test now covers all four sample/terminal combinations.

## 0.21.0 - 2026-09-13

- `ExtendedCommunity::as_flowspec_action` interprets negative byte/packet
  traffic rates as zero per RFC 8955 sections 7.1 and 7.2, and
  `from_flowspec_action` encodes them as zero. Both helpers also canonicalize
  NaN and negative zero to positive zero as a local choice; positive rates,
  including positive infinity, are preserved. Raw extended-community
  attribute decoding and re-encoding remain unchanged.

- Added `UpdateMessage::parse_revised_observed_with_error_context`,
  `UpdateDecodeError`, and `validate::validate_update_attributes_with_context`
  with `UpdateValidationError` to retain offending attribute types without
  changing existing parse and validation signatures or protocol dispositions.
- Added typed `DecodeError::ProhibitedAsSet` and
  `DecodeError::TruncatedAttributeHeader` variants for bounded diagnostics.
  Prohibited sets retain the malformed-AS_PATH NOTIFICATION code and data.
  A truncated attribute header now maps to UPDATE Malformed Attribute List
  instead of the generic malformed-field OPEN error.
- Complete the registered NOTIFICATION descriptions, including deprecated
  allocations and FSM state-specific errors, and add Cease constants for
  Connection Rejected and Other Configuration Change. A documentation-driven
  registry test checks labels and fallback coverage. The `description()`
  signature and numeric enum round trips are unchanged; reserved or unassigned
  subcodes no longer inherit generic FSM/timer descriptions.

- Prepared the wire `0.21` boundary with FSM `0.8` and RPKI `0.3`;
  embedders exchanging public wire types must use the matching dependency line.

## 0.20.0 - 2026-09-07

- Added `decode_prefix_sid_services` and the `Srv6Service`,
  `Srv6SidInformation`, and `Srv6SidStructure` inspection types. The helper
  validates the complete raw Prefix-SID value, then exposes the first L3/L2
  service, advertised SID values, numeric behavior codes, flags and structure
  fields. It does not reconstruct transposed SIDs or change UPDATE validation.
- Prepared the wire `0.20` boundary with FSM `0.7` and RPKI `0.2`; their public
  wire types must use the same dependency line.

- Prefix-SID SRv6 L3/L2 Service TLVs now validate nested framing under
  RFC 9252 §7. Recognized service malformation returns the additive
  `DecodeError::MalformedSrv6ServiceTlv` and uses treat-as-withdraw in revised
  decoding; generic Prefix-SID length errors keep attribute-discard. Valid
  opaque values and unknown/reserved fields remain unchanged. This adds no
  SID interpretation, service eligibility, origination, or forwarding.
- `ShutdownCommunicationError` now implements `Display` and
  `std::error::Error`, allowing `extract_shutdown_communication` failures to
  propagate into standard error containers. Descriptions are bounded static
  text; variants, category labels, and decoding behavior are unchanged.
- `FlowSpecRule::destination_prefix` returns `None` for an IPv6 destination
  component with a non-zero offset. RFC 8956 §3.1 matches the address
  shifted right by `offset` bits, so the component names no routable prefix,
  and RFC 8956 §5 counts only an offset-0 destination toward validation
  item (a). Previously the offset was dropped and the unshifted prefix was
  returned. Encoding and decoding of such rules are unchanged.
- Added the `mrt` module with `decode_table_dump_v2_mp_reach_next_hop`, which
  decodes the next hop of the `MP_REACH_NLRI` carried inside an RFC 6396
  `TABLE_DUMP_V2` RIB entry. Both the §4.3.4 reduced form (next-hop length,
  next hop) and the full RFC 4760 form some collectors write (AFI, SAFI,
  next-hop length, next hop, optional reserved octet) are accepted, told apart
  by the leading octet; a next-hop length other than 4, 16, or 32, a truncated
  next hop, an AFI that disagrees with the next-hop length, and trailing
  octets are rejected with `DecodeError::MalformedField`.
- Reject AS 0 per RFC 7607 in `AS_PATH`, `AS4_PATH`, `AGGREGATOR`, and
  `AS4_AGGREGATOR`. Revised decoding treats an ordinary path containing AS 0
  as withdraw and discards affected compatibility and aggregator attributes;
  canonical encoding rejects AS 0 before compatibility sidecars are derived.
- Add `validate_as_path_ceiling`, an optional bounded ceiling on the number of
  AS numbers in `AS_PATH`, enforced as treat-as-withdraw (subcode 11). `0`
  leaves validation unchanged.
- `ExtendedCommunity` accessors now match the type byte exactly. The EVPN
  accessors (`as_mac_mobility`, `as_esi_label`, `as_es_import_rt`,
  `as_router_mac`, `as_df_election`) require type `0x06`, and the opaque
  accessors (`as_bgp_encapsulation`, `as_default_gateway`) require type `0x03`.
  `route_target`, `route_origin`, and `Display` clear only the non-transitive
  bit (`0x40`, RFC 4360 section 3.1), so types `0x40`-`0x42` still decode with
  the transitive layouts. Previously the type byte was masked with `0x3F`,
  which also cleared the IANA experimental-use bit (`0x80`) and let values
  such as `0x86`, `0xC6`, `0x83`, and `0x80` decode as EVPN, opaque, or
  two-part communities. Values with `0x80` set now return `None`, `false`,
  or the hexadecimal fallback.

## 0.19.0 - 2026-08-30

- Enforced Partial clear on typed MED, ORIGINATOR_ID, and CLUSTER_LIST. The
  strict decoder returns Attribute Flags Error with the exact attribute;
  revised decoding maps MED to treat-as-withdraw and the route-reflector
  attributes to attribute-discard on eBGP or treat-as-withdraw on iBGP.
  MP_REACH and MP_UNREACH retain their existing session-reset contract.
- Added `EvpnNlriDiscardObservations`, `decode_evpn_nlri_counted`, and
  `UpdateMessage::parse_revised_observed` so callers can observe exact,
  bounded counts of EVPN route types discarded under RFC 7606 §5.4. Existing
  EVPN and revised-UPDATE decoders retain their public shapes and discard the
  additive observations; supported routes in the same MP attributes remain
  available.
- Added bounded, allocation-free framing validation for opaque Tunnel
  Encapsulation and ATTR_SET attributes. Tunnel TLVs and their variable-width
  sub-TLV lengths must consume their declared values exactly; ATTR_SET must
  contain its Origin AS and an exactly framed embedded attribute stream without
  MP_REACH_NLRI or MP_UNREACH_NLRI. Both remain semantically opaque, propagate
  with Partial, and use treat-as-withdraw for malformed input.
- Added one canonical address-family label table plus `parse_family` and
  `family_label` helpers for the twelve AFI/SAFI pairs accepted by rustbgpd's
  configuration and control-plane APIs.
- Added `is_dataplane_route_type` as the canonical EVPN route-type classifier
  for the type 1, 2, and 5 routes projected into the kernel dataplane.
- Added `PathAttribute::only_to_customer()` for reading either typed OTC
  representation without discarding the Partial flag.

## 0.18.0 - 2026-08-26

- **Community Container framing fence:** Registered temporary path attribute
  34 as optional transitive and retained valid values opaquely with Partial on
  egress. Bounded container, Type 1 subtype, atom, and prefix framing failures,
  class conflicts, and duplicate attributes now receive treat-as-withdraw.
  This syntax-only handling follows a work-in-progress draft and does not claim
  stable standards support or expose a typed model.

- **Traffic Engineering and IPv6-specific community fences:** Registered path
  attributes 24 and 25 now enforce their Optional/Transitive classes. Traffic
  Engineering remains payload-opaque and is ignored as optional
  non-transitive; the IPv6 Address Specific Extended Community remains opaque
  and propagates with Partial, but its payload must be a non-empty multiple of
  20 octets. Flag and length conflicts receive RFC 7606 treat-as-withdraw
  handling without resetting the session.

- **BIER minimum cardinality:** Zero-length BIER attributes are now rejected
  and receive RFC 7606 attribute-discard handling. Non-empty unknown TLVs and
  supported framing remain opaque and continue to propagate unchanged.

- **Additive borrowed-attribute builder:** Added
  `UpdateMessage::try_build_from_attribute_iter`, which consumes one
  single-pass iterator of borrowed path attributes in yielded order and
  returns the same encoding errors as `try_build`. The existing slice builder
  remains available and delegates to the new path; wire output is unchanged.

- **Assigned attribute framing and class fences:** Added registry constants and
  fail-closed Optional/Transitive class recognition for D-PATH, SFP, BFD
  Discriminator, NHC, BIER, and Edge Metadata. Attributes 36-41 remain opaque
  but now receive bounded syntax-only framing checks and their specified RFC
  7606 dispositions; correct Edge Metadata is ignored as optional
  non-transitive, including on egress. Partial and other class conflicts are
  typed strict-decoder flag errors and revised treat-as-withdraw outcomes.

- **MP framing and flags:** Visible truncated MP_REACH_NLRI /
  MP_UNREACH_NLRI attributes now return Optional Attribute Error with the exact
  received bytes, while incomplete ordinary attributes retain RFC 7606
  treat-as-withdraw. Partial is now rejected on both optional non-transitive MP
  attributes, including Extended Length framing. Complete undersized MP values
  return Attribute Length Error; other intact MP decode failures return
  Optional Attribute Error with exact attribute data.
- **Additive typed Partial preservation:** Added
  `PathAttribute::CommunitiesPartial`, `ExtendedCommunitiesPartial`,
  `PmsiTunnelPartial`, and `LargeCommunitiesPartial` while retaining every
  canonical tuple variant. Valid Partial-bearing values now remain typed and
  re-emit with Partial across compact and Extended Length framing; malformed
  recognized values remain RFC 7606 treat-as-withdraw. PMSI decoding now
  enforces the assigned, experimental, composite, and identifier-length
  boundaries from the IANA registry, RFC 6514, and RFC 8317.
- **Additive typed OTC correction:** Preserved
  `PathAttribute::OnlyToCustomer(u32)` for canonical/local OTC and added
  `PathAttribute::OnlyToCustomerPartial(u32)` for valid received OTC carrying
  Partial. Extended Length and reserved low flag bits are accepted and
  canonically emitted; malformed flags or lengths are legacy UPDATE attribute
  errors and revised RFC 7606 treat-as-withdraw records instead of opaque
  attributes.
- **Optional Tokio framing:** Added the default-off `tokio-codec` feature and
  the `BgpCodec` / `BgpCodecError` API. The adapter keeps separate inbound and
  outbound RFC 8654 ceilings, preserves incomplete input, isolates malformed
  complete frames, and encodes transactionally. A feature-gated example shows
  direct use with `tokio_util::codec`.
- **Additive notification API:** Added `cease_subcode::BFD_DOWN` and the
  corresponding `description` result for the RFC 9384 BFD Down Cease subcode.
- **Decode and encode behavior:** Unknown optional non-transitive path
  attributes are now ignored by both strict and revised decoders and by the
  defensive encoder. Unknown optional transitive attributes remain preserved
  for propagation with the Partial bit.
- **Additive registry constants and assigned-class fencing:** Added
  `attr_type::TUNNEL_ENCAPSULATION`, `AIGP`, `PE_DISTINGUISHER_LABELS`,
  `BGPSEC_PATH`, `PREFIX_SID`, and `ATTR_SET`. Those six assigned types now
  carry their registered Optional/Transitive class through decode: a class
  conflict is an UPDATE attribute flags error in the strict decoder and an
  RFC 7606 outcome in the revised decoder instead of being silently ignored
  or retained opaquely. AIGP carrying Transitive is attribute-discard per
  RFC 7311 §3.2; every other class conflict is treat-as-withdraw.
  Correct-class handling is unchanged, with optional non-transitive types
  ignored and optional transitive types retained opaque and re-emitted with
  Partial. Payload semantics remain unsupported for all six.
- **Adoption example:** Added a standalone captured-UPDATE decoder using the
  crate's public framing and parsed-update APIs.

## 0.17.2 - 2026-08-23

- **Additive API with decode-classification changes:** Added the
  `PathAttribute::AtomicAggregate` variant to the existing non-exhaustive enum.
  A valid zero-length ATOMIC_AGGREGATE now decodes to that variant instead of
  `Unknown`, so it no longer triggers unrecognized-well-known
  treat-as-withdraw validation. A non-zero-length value is now an attribute
  length error; the legacy strict decoder rejects the record while the revised
  path applies attribute-discard.
- Replaced attribute-decoder `unreachable!` guards with the typed
  `DecodeError`s already used by their surrounding validation. Existing
  rejected inputs remain rejected and no public signature was removed.

## 0.17.1 - 2026-08-19

- **Documentation and test-only patch:** Corrected RFC citations in rustdoc,
  the README, and test assertions and added a malformed-input fuzz seed. Public
  API, wire format, and decoder and encoder behavior are unchanged from 0.17.0.

## 0.17.0 - 2026-08-08

- **Breaking API:** `encode_evpn_nlri` now returns
  `Result<(), EncodeError>` instead of `()`. Direct callers must handle or
  propagate the result and discard the output buffer after an error.
- Invalid EVPN Type 5 gateway/prefix family combinations and invalid EAD
  ethernet-tag shapes now return `EncodeError::ValueOutOfRange` instead of
  silently emitting substitute bytes that could decode as a different route.

## 0.16.2 - 2026-08-04

- **Documentation-only patch:** Updated the ASPA verification draft citation
  and clarified its first-AS precondition. Public API and wire behavior are
  unchanged from 0.16.1.

## 0.16.1 - 2026-07-30

- **No library API or behavior change:** Corrected rustdoc and README
  descriptions of RFC 7606 retained attributes and added benchmark coverage.
  Public API and decoder and encoder behavior are unchanged from 0.16.0.

## 0.16.0 - 2026-07-27

- **Additive API with decode-acceptance changes:** Added RFC 6793 AS4
  normalization, RFC 9072 extended OPEN parameters, RFC 9774 prohibited-set
  handling, typed AGGREGATOR decoding, and an exact unknown-RD text fallback.
  No existing public item was removed or changed incompatibly.
- Binary decode acceptance or classification changed in six places:
  unsupported OPEN Optional Parameter types now error; BGP-LS attribute flags
  and TLV framing are enforced; AGGREGATOR is typed instead of `Unknown`; OPEN
  and KEEPALIVE remain capped at 4096 bytes even after Extended Messages
  negotiation; AS_SET and AS_CONFED_SET are rejected with treat-as-withdraw;
  and Link Bandwidth matching accepts only its exact registered types.
- Duplicate Large Communities now retain only the first occurrence. The text
  parser separately accepts the exact 16-hex-digit `RouteDistinguisher`
  fallback for an unknown RD type.

## 0.15.0 - 2026-07-18

- **Breaking API:** Marked the public enums that track extensible protocol
  registries `#[non_exhaustive]`; downstream matches on them must add a wildcard
  arm. `Capability` also gained `PathsLimit`, and constructible `UpdateError`
  gained its public `disposition` field.
- Added RFC 7606 revised UPDATE parsing through `parse_revised`, including
  per-attribute `ErrorDisposition` values and recoverable malformed-attribute
  evidence. Future additions to the non-exhaustive registry enums are no
  longer compile-time breaking changes.

## 0.14.1 - 2026-07-11

- **Additive API:** Added `AsPath::asns` and per-message `encode_with_limit`
  methods for NOTIFICATION and ROUTE-REFRESH. The existing
  `encode_message_with_limit` now applies the caller's ceiling to those message
  types. No public item was removed or changed incompatibly, and the default
  4096-byte encoding ceiling is unchanged.

## 0.14.0 - 2026-07-06

- **Breaking API:** Added public VPNv4/VPNv6, RT-Constrain, and labeled-unicast
  fields to `MpReachNlri` / `MpUnreachNlri`, plus
  `ParsedUpdate::bgpls_nlri_discarded`. External struct literals must supply the
  new fields.
- Added exhaustive `Safi` variants for labeled-unicast, MPLS VPN, and
  RT-Constrain and `NotificationCode::SendHoldTimerExpired`; downstream matches
  must add arms. The release also added typed BGP-LS topology accessors and
  Origin Validation State community constants.

## 0.13.0 - 2026-06-30

- **Breaking API:** Added `Afi::BgpLs`, `Safi::BgpLs`, and `Safi::BgpLsVpn` to
  exhaustive enums and public BGP-LS fields to `MpReachNlri` /
  `MpUnreachNlri`. Downstream matches and struct literals must be updated.
- Integrated the existing BGP-LS codec into structured `MP_REACH_NLRI` /
  `MP_UNREACH_NLRI` dispatch and made their encoding fallible for oversized
  FlowSpec rule vectors. `UpdateMessage::try_build` provides the fallible build
  path.

## 0.12.0 - 2026-06-17

- **Additive API:** Added standalone BGP-LS and VPNv4/VPNv6 labeled-NLRI codec
  substrates, round-trip helpers, fuzz coverage, and unsupported-family
  dispatch guards. The daemon did not yet negotiate or store those families.

## 0.11.0 - 2026-06-04

- **Breaking API:** Added RFC 5291/5292 ORF types and
  `Capability::OutboundRouteFilter`. `RouteRefreshMessage` gained the public
  `orf: Option<OrfPayload>` field and no longer implements `Copy`; callers using
  struct literals, exhaustive capability matches, or copy semantics must
  update.

## 0.10.0 - 2026-05-27

- **Breaking API:** Added `Capability::Role(BgpRole)` and
  `PathAttribute::OnlyToCustomer(u32)` to exhaustive enums for RFC 9234. Code
  matching either enum exhaustively must add arms. `BgpRole` itself is a new
  public type.

## 0.9.4 - 2026-05-25

- **Additive API and parser acceptance:** Added Link Bandwidth Extended
  Community decode and construction plus `UpdateValidationOptions` and
  `validate_update_attributes_with_options` for optional link-local-primary
  IPv4 `MP_REACH_NLRI` acceptance on unnumbered sessions.

## 0.9.3 - 2026-05-24

- **Additive API:** Added the typed RFC 8584 / RFC 9785 DF Election Extended
  Community and its decode and construction helpers. Existing public items are
  unchanged.

## 0.9.2 - 2026-05-21

- **Breaking API despite the patch version:** The public
  `encode_flowspec_nlri` function was replaced by
  `try_encode_flowspec_nlri`, which returns `Result<(), EncodeError>` and leaves
  its destination unchanged on failure. Direct callers must rename the call
  and handle or propagate the result.
- Added `FlowSpecRule::encoded_len`, `FlowSpecRule::validate_encoded_len`, and
  `MAX_FLOWSPEC_NLRI_RULE_LEN` so callers can reject rules above the 4095-byte
  wire limit before encoding.

## 0.9.1 - 2026-05-14

- **Additive API:** Added the RFC 1997 `NO_EXPORT`, `NO_ADVERTISE`, and
  `NO_EXPORT_SUBCONFED` community constants and the RFC 7999 `BLACKHOLE`
  constant. No signature or struct changed.

## 0.9.0 - 2026-05-07

- **Breaking API:** Added `PathAttribute::PmsiTunnel(PmsiTunnel)` to the then
  exhaustive `PathAttribute` enum. Downstream matches must add an arm.
- Added typed PMSI Tunnel values and the EVPN-VXLAN ingress-replication wire
  form, including `PmsiTunnel`, `PmsiTunnelType`, and
  `PmsiTunnelIdentifier`.

## 0.8.5 - 2026-05-04

- **Additive API:** Added the RFC 8326 `COMMUNITY_GRACEFUL_SHUTDOWN` well-known
  community constant. Existing public items are unchanged.

## 0.8.4 - 2026-05-01

- **Additive API:** Added `RouteDistinguisher::from_str` for the three RFC 4364
  structured textual encodings and the public `RouteDistinguisherParseError`
  type, with round-trip and fuzz coverage.

## 0.8.3 - 2026-05-01

- **Decode-acceptance correction:** IPv6 `MP_REACH_NLRI` 32-byte next hops now
  require the second segment to be in `fe80::/10`. The change rejects malformed
  input that 0.8.2 accepted; no public API changed.

## 0.8.2 - 2026-05-01

- **Decode-acceptance correction:** FlowSpec `MP_REACH_NLRI` no longer applies
  the unicast NEXT_HOP semantic check when that attribute is irrelevant. Valid
  FlowSpec input that 0.8.1 rejected is accepted; no public API changed.

## 0.8.1 - 2026-04-29

- **Documentation-only patch:** Refreshed the README's supported-RFC and key
  type lists for the published EVPN surface. Source and public API are unchanged
  from 0.8.0.

## 0.8.0 - 2026-04-29

- **Breaking API:** Added the public
  `MpReachNlri::link_local_next_hop: Option<Ipv6Addr>` field so 32-byte IPv6
  next hops round-trip without losing their link-local segment. External struct
  literals must supply the new field.

## 0.7.0 - 2026-04-26

- **Breaking API:** Added public `evpn_announced` / `evpn_withdrawn` fields to
  `MpReachNlri` / `MpUnreachNlri` and the `Afi::L2Vpn` and `Safi::Evpn`
  variants to exhaustive enums. External struct literals and exhaustive
  matches must be updated.
- Added the typed EVPN NLRI codec for route types 1-5, EVPN extended-community
  helpers, and EVPN decode and encode fuzz targets.

## 0.6.0 - 2026-03-14

- **Additive API:** Added the routing-domain `AspaValidation` enum with
  `Display`, `FromStr`, `Default`, `Hash`, and equality implementations.

## 0.5.0 - 2026-03-12

- Initial independent crate release of the BGP message codec, covering OPEN,
  UPDATE, KEEPALIVE, NOTIFICATION, and ROUTE-REFRESH with MP-BGP, FlowSpec,
  Add-Path, Extended Messages, Graceful Restart, and LLGR extensions.
- Established structured decode and encode errors, unknown-attribute
  preservation, property tests, and fuzz targets for message, UPDATE, and
  FlowSpec decoding.
