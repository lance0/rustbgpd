# rustbgpd-wire

BGP message codec for Rust. Encode and decode the RFC 4271 messages — OPEN,
UPDATE, KEEPALIVE, NOTIFICATION — plus ROUTE-REFRESH (RFC 2918, RFC 7313),
with extensions for MP-BGP, EVPN (including PMSI Tunnel for
ingress-replication BUM), FlowSpec, VPNv4/VPNv6 labeled NLRI substrate,
BGP-LS/BGP-LS-VPN codec support, Add-Path, Extended Messages, Outbound Route
Filtering (RFC 5291/5292), BGP Roles + Only-to-Customer (RFC 9234), and more.

This crate is the wire-protocol foundation of
[rustbgpd](https://github.com/lance0/rustbgpd) but is designed for standalone
use in any Rust project that needs to parse or build BGP messages — monitors,
analyzers, test harnesses, MRT readers, etc.

Requires Rust 1.95 or newer.

Release-by-release crate changes are recorded in the [changelog](CHANGELOG.md).

## Compatibility

`rustbgpd-wire` 0.31 pairs with `rustbgpd-fsm` 0.18 and `rustbgpd-rpki` 0.13.
Both expose wire types in their public APIs, so upgrade the three crates
together when exchanging public wire types. From 0.31 the
`validate_update_attributes` functions no longer take `is_ebgp`: drop the last
`bool` from each call. They require `NEXT_HOP` with IPv4 body NLRI on every
session.

This is an alpha `0.x` crate. Patch releases (`0.x.Y`) carry
backward-compatible fixes and additions; a breaking API or decode-behavior
change takes the next minor version (`0.X.0`). Registry-tracking enums are
`#[non_exhaustive]` (see [Enum exhaustiveness](#enum-exhaustiveness)), so a new
capability, attribute or AFI/SAFI can arrive in a patch release. Each
release's API, decode-acceptance and encode-behavior changes are in the
[changelog](CHANGELOG.md).

## Supported RFCs

| RFC | Feature |
|-----|---------|
| 1997 | Standard communities (4-byte), including `NO_EXPORT`, `NO_ADVERTISE`, and `NO_EXPORT_SUBCONFED` well-known constants. Canonical/local values use `PathAttribute::Communities`; received Partial-bearing values use `CommunitiesPartial` and retain Partial through propagation and policy changes |
| 2545 | IPv6 link-local next-hop in `MP_REACH_NLRI` (32-byte form); second-segment validated as `fe80::/10` on receive (rejects malformed advertisements) and on encode (`EncodeError::ValueOutOfRange`) |
| 2918 | Route Refresh capability |
| 3032 | MPLS label: 3-byte label field as carried in EVPN NLRI |
| 4271 | BGP-4 core: OPEN, UPDATE, NOTIFICATION, KEEPALIVE |
| 4360 | Extended communities (route target, route origin, 4-byte AS), represented by `ExtendedCommunities` or the received Partial-preserving `ExtendedCommunitiesPartial` variant |
| 4364 §4.2 | Route Distinguisher: 8-byte wire form with all three encodings (2-octet AS, IPv4, 4-octet AS) plus `Display` and `FromStr` for the canonical textual forms |
| 4364 / 4659 | VPNv4/VPNv6 labeled NLRI substrate: label-stack + RD + IPv4/IPv6 prefix encode/decode. No daemon AFI/SAFI negotiation or RIB support by itself |
| 4456 | Route reflector: ORIGINATOR_ID, CLUSTER_LIST |
| 4486 | NOTIFICATION subcodes: Cease subcode constants, and `notification::description` labels for registered and deprecated code/subcode pairs, with explicit fallbacks for reserved or unassigned values |
| 4684 | Route Target Constrain (RTC) NLRI codec (SAFI 132): `RtcNlri` encode/decode inside `MP_REACH_NLRI` / `MP_UNREACH_NLRI` with default-route and prefix-bit bounds, trailing padding ignored and masked on decode (RFC 2858 §4), plus `RtcNlri::matches` membership matching over the Route Target bits after the origin-AS field (§4, §6; a /32 membership covers every two-part Route Target extended community). Capability negotiation and RT-filtered distribution live in the daemon, which also applies membership to EVPN ES-Import RTs (RFC 7432 §7.6) |
| 4724 | Graceful restart capability |
| 4760 | MP-BGP: `MP_REACH_NLRI` / `MP_UNREACH_NLRI` |
| 5291 | Outbound Route Filtering (ORF) capability (code 3) + ORF-carrying Route Refresh |
| 5292 | Address-Prefix ORF-Type (64), with the legacy pre-standard type (128) decoded for interoperability |
| 5492 | BGP capabilities |
| 5512 | BGP Encapsulation Extended Community layout (4-byte reserved + 2-byte tunnel type) used for the EVPN VXLAN tunnel type (8) |
| 5701 | IPv6 Address Specific Extended Community attribute (type 25): typed, lossless `Ipv6ExtendedCommunities` or the received Partial-preserving `Ipv6ExtendedCommunitiesPartial` variant over twenty-octet `Ipv6ExtendedCommunity` values, retaining unknown types and reserved bits; empty or non-multiple-of-20 payloads are malformed |
| 6396 §4.3.4 | MRT `TABLE_DUMP_V2` RIB-entry `MP_REACH_NLRI` next-hop decoder (`mrt` module): accepts the reduced next-hop-only form and the full RFC 4760 form collectors also write; rejects malformed next-hop lengths, truncation, AFI/length mismatches, and trailing octets. Codec only — record framing and the peer index table live in the reader |
| 6514 §5 | PMSI Tunnel attribute (path attribute type 22): base tunnel-type and identifier semantics, with canonical `PmsiTunnel` and received Partial-preserving `PmsiTunnelPartial` variants. The EVPN-VXLAN ingress-replication form encodes the label field as the raw 24-bit VNI per RFC 8365 §5.1.3 |
| 6608 | FSM Error subcodes: `notification::fsm_subcode` constants and their `notification::description` labels |
| 6793 | 4-octet AS numbers, including canonical type 2/17 and type 7/18 ingress normalization plus capability-specific egress projection |
| 6811 | RPKI prefix-origin validation state — the `RpkiValidation` routing-domain enum (no extended-community codec) |
| 7313 | Enhanced Route Refresh (BoRR / EoRR markers) and the ROUTE-REFRESH Message Error NOTIFICATION code 7 (`NotificationCode::RouteRefreshMessage`) with the Invalid Message Length subcode (`notification::route_refresh_subcode::INVALID_MESSAGE_LENGTH`, §5) |
| 7385 | PMSI Tunnel Type IANA registry — assigned unsupported and experimental values round-trip opaquely through `PmsiTunnelType::Other`; unassigned values and invalid composite encodings are rejected |
| 7432 | EVPN: Types 1–4 (EAD, MAC/IP, IMET, Ethernet Segment) including the MAC Mobility extended community (§7.7) and the flag-only Default Gateway extended community (§7.8, type 0x03 / subtype 0x0D, decode + construct) |
| 7606 | Revised UPDATE error handling: `UpdateMessage::parse_revised` recovers malformed path attributes without aborting the parse, each carrying its §7 per-attribute disposition (treat-as-withdraw / attribute-discard / session-reset) from `malformed_attr_disposition`; `parse_revised_observed` additionally returns sparse per-type EVPN NLRI discard observations from §5.4 without changing the established result structs; an attribute that decodes but fails validation may be retained in `update.attributes` for observation alongside its disposition; malformed framing or duplication of `MP_REACH_NLRI` / `MP_UNREACH_NLRI` and unparseable NLRI stay session-reset (§5.3, §7.11); canonical Type 6 announcement flag errors retain decoded keys for treat-as-withdraw |
| 7607 | AS 0 rejection in `AS_PATH`, `AS4_PATH`, `AGGREGATOR`, and `AS4_AGGREGATOR`, including revised-error dispositions and canonical encoder rejection |
| 7674 | FlowSpec Redirect Extended Community formatting (obsoleted by RFC 8955, whose §7.4 carries the same encodings): redirect-to-IPv4 type 0x8108 and redirect-to-4-octet-AS type 0x8208 in `FlowSpecAction` |
| 7911 | Add-Path: path IDs for IPv4/IPv6 unicast, labeled unicast and VPN unicast. `UpdateMessage::try_build` takes one Add-Path setting for the whole message. Build separate messages when the families need different settings |
| 7999 | `BLACKHOLE` well-known community (`0xFFFF_029A`, rendered as `65535:666`) |
| 8092 | Large communities (3× u32), represented by `LargeCommunities` or the received Partial-preserving `LargeCommunitiesPartial` variant; duplicate values normalize in first-seen order |
| 8097 | Origin Validation State Extended Community (type 0x43): `ORIGIN_VALIDATION_{VALID,NOT_FOUND,INVALID}` `ExtendedCommunity` constants with `OV_*` textual rendering. Codec only — RPKI-to-community stamping lives in the daemon |
| 8277 | IPv4/IPv6 labeled-unicast NLRI codec (SAFI 4): label-stack + prefix encode/decode, Add-Path and withdraw forms, decoded from and encoded into `MP_REACH_NLRI` / `MP_UNREACH_NLRI` (`labeled_announced` / `labeled_withdrawn`). The three reserved bits of each label are ignored on decode and cleared on encode, also in VPN NLRI. Session negotiation and distribution live in the daemon |
| 8317 | PMSI Tunnel composite tunnel-type encoding: valid composites use an assigned base tunnel type other than 0 or 6 and require the 3-octet receiver-label prefix |
| 8326 | `GRACEFUL_SHUTDOWN` well-known community (`0xFFFF_0000`) |
| 8365 | EVPN over VXLAN encapsulation |
| 8538 | Notification GR (N-bit) |
| 8584 §2.2 | DF Election Extended Community (type 0x06, subtype 0x06): decode + construct of the algorithm / capabilities / DF-preference fields |
| 8654 | Extended messages (up to 65535 bytes). `encode_message_with_limit()` and the per-message `encode_with_limit()` helpers (on `UpdateMessage`, `NotificationMessage`, and `RouteRefreshMessage`) encode against a caller-supplied size ceiling; the default `encode()` keeps the 4096-byte base limit |
| 8669 | BGP Prefix-SID attribute (type 40): generic TLV framing validation with attribute-discard on malformed framing; values are retained opaquely |
| 8950 | Extended next hop (IPv4 NLRI over IPv6 NH); optional acceptance of a link-local-primary `MP_REACH_NLRI` next-hop for unnumbered peers via `UpdateValidationOptions` |
| 8955/8956 | FlowSpec: 13 component types, numeric/bitmask operators; VPN FlowSpec (SAFI 134, RFC 8955 §8) for both AFIs via `VpnFlowSpecRule`; IPv6 prefix offsets use the RFC 8956 pattern-length framing and reject invalid offset bounds; §4-compliant `NEXT_HOP` handling (the irrelevant-next-hop case is accepted, not rejected); `FlowSpecRule::validate_encoded_len` rejects rules above the 12-bit `MAX_FLOWSPEC_NLRI_RULE_LEN` (4095 bytes) before they reach the wire; the traffic-rate action helpers read negative, negative-zero, and NaN rates as zero without changing raw attribute bytes; `FlowSpecAction::TrafficAction::terminal` is the §7.3 Terminal Action bit as carried on the wire, so `true` means later FlowSpec rules are still evaluated and `false` means evaluation stops at this rule (the field documentation through `0.21.0` stated the reverse; encoding and decoding never changed) |
| 9003 | Administrative Shutdown Communication (obsoletes RFC 8203) |
| 9012 | BGP Encapsulation extended community (§4.1) — VXLAN tunnel type (8) used by EVPN encap |
| 9072 | Extended Optional Parameters Length for BGP OPEN: classic encoding through 255 optional-parameter octets, extended aggregate and per-parameter lengths above that boundary, and permissive extended-format receive at smaller lengths |
| 9135 | EVPN integrated routing for IRB |
| 9136 | EVPN Type 5: IP Prefix advertisement |
| 9234 | BGP Roles (OPEN capability code 9, `BgpRole`) + Only-to-Customer path attribute (type 35, `PathAttribute::OnlyToCustomer(u32)` and `PathAttribute::OnlyToCustomerPartial(u32)`). Valid OTC stays typed and preserves Partial; Extended Length input canonicalizes on emission. The legacy decoder reports malformed flags/length with the RFC 4271 subcode and offending attribute data, while revised decoding omits the attribute and records RFC 7606 treat-as-withdraw. Negotiation + ingress/egress rules live in the daemon (ADR-0071) |
| 9251 §9.1 | EVPN Type 6 SMET structural codec and announcement validation for route reflection; no IGMP/MLD proxy or multicast forwarding |
| 9252 §7 | SRv6 L3/L2 Service TLV framing inside Prefix-SID, with treat-as-withdraw for recognized service malformation; `decode_prefix_sid_services` returns the first L3/L2 services, advertised SIDs, behavior codes, flags, and SID Structure fields. No SID reconstruction, eligibility decision, origination, or forwarding |
| 9384 | Cease subcode 10, BFD Down (`cease_subcode::BFD_DOWN`) |
| 9494 | Long-lived graceful restart capability |
| 9552 | BGP-LS and BGP-LS-VPN NLRI/TLV codec with opaque preservation of unknown NLRI types and TLVs. Attribute 29 enforces optional non-transitive flags and structural TLV framing; malformed contained framing uses RFC 9552 whole-attribute discard while retaining the NLRI. The daemon consumes the codec for BGP-LS receive, API, and reflection. Typed topology read accessors live in `bgpls_topo`; local topology production remains outside the wire crate |
| 9687 | Send Hold Timer: NOTIFICATION code 8 (`NotificationCode::SendHoldTimerExpired`, subcode always 0 per §6). Codec only — the timer itself lives in the daemon |
| 9774 | Revised decoding reports `AS_SET` / `AS_CONFED_SET` in `AS_PATH` / `AS4_PATH` with RFC 7606 treat-as-withdraw disposition. The legacy parser can return an `AS_PATH` containing `AS_SET` for inspection. Encoding that path returns `EncodeError::ValueOutOfRange` |
| 9785 §3 | DF Election preference algorithms + Don't-Preempt bit, extending the RFC 8584 DF Election Extended Community |
| 10005 | Link Bandwidth Extended Community receiver subset: decode exact transitive/non-transitive types 0x00/0x40, subtype 0x04, as raw AS + IEEE-754 bytes/second; the constructor remains non-transitive type 0x40 |
| 10085 | Direct target-IP FlowSpec redirect: IPv4 `FlowSpecAction::RedirectToIp { addr, copy }` (extended community type 0x010c with the copy bit) and the IPv6 form in attribute 25 through `Ipv6ExtendedCommunity::as_flowspec_redirect_to_ip` / `from_flowspec_redirect_to_ip` (type 0x000c). Originated reserved bits are zero; received bits are retained. Distinct from the RFC 7674 route-target redirect |
| draft-ietf-idr-addpath-paths-limit-01 | Experimental Paths-Limit capability (`PathsLimitFamily`, IANA-assigned capability code 76). The IDR working group draft is still work in progress. rustbgpd implements the capability and tuple format but not the draft's new Cease subcode; interoperability and behavior remain experimental |
| draft-ietf-idr-linklocal-capability-06 | Experimental Link-Local Next Hop capability (`Capability::LinkLocalNextHop`, code 77, empty value) plus context-dependent link-local unicast next-hop validation through `UpdateValidationOptions::link_local_next_hop`; the caller supplies negotiation and interface-scope context |

## Usage

Add the published codec and its buffer type as direct dependencies:

```toml
[dependencies]
rustbgpd-wire = "0.31.0"
bytes = "1"
```

To build against a source checkout instead, depend on its path:

```toml
[dependencies]
rustbgpd-wire = { path = "../rustbgpd/crates/wire" }
bytes = "1"
```

`decode_message` accepts `&mut bytes::Bytes`. The `bytes` crate is a public
dependency of `rustbgpd-wire`, but the crate root does not expose a stable
`Bytes` re-export, so downstream projects should declare a direct `bytes`
dependency.

Decode a single BGP message from raw bytes:

```rust
use bytes::Bytes;
use rustbgpd_wire::{decode_message, Message, MAX_MESSAGE_LEN};

fn handle(raw_bytes: Vec<u8>) -> Result<(), Box<dyn std::error::Error>> {
    let mut buf = Bytes::from(raw_bytes);
    let msg = decode_message(&mut buf, MAX_MESSAGE_LEN)?;

    match msg {
        Message::Update(update) => {
            let parsed = update.parse(
                true,   // 4-octet AS numbers negotiated
                false,  // Add-Path not negotiated for body NLRI
                &[],    // Add-Path families for MP NLRI (empty = none)
            )?;
            for entry in &parsed.announced {
                println!("announced: {}", entry.prefix);
            }
            for attr in &parsed.attributes {
                println!("attribute: {:?}", attr);
            }
        }
        Message::Open(open) => {
            println!("OPEN: as={} hold={} caps={}", open.my_as, open.hold_time, open.capabilities.len());
        }
        _ => {}
    }
    Ok(())
}
```

From the repository root, run the captured UPDATE decoder in
`examples/decode_update.rs` with
`cargo run -p rustbgpd-wire --example decode_update`.

For RFC 7606 revised UPDATE handling, call `UpdateMessage::parse_revised`
(a fatal `Err` is a session reset), take the strongest disposition from
`revised.malformed` and
`rustbgpd_wire::validate::validate_update_attributes`, and then apply RFC 7606
§5.2: if the UPDATE encodes no reachable NLRI, any disposition stronger than
`AttributeDiscard` becomes `SessionReset`. Only `parse_revised` needs the
session type:

```rust
use rustbgpd_wire::validate::{ErrorDisposition, validate_update_attributes};
use rustbgpd_wire::{PathAttribute, UpdateMessage};

fn classify_update(update: &UpdateMessage, is_ibgp: bool) -> Option<ErrorDisposition> {
    let revised = match update.parse_revised(true, is_ibgp, false, &[]) {
        Ok(r) => r,
        Err(_) => return Some(ErrorDisposition::SessionReset),
    };
    let mut disposition = revised.malformed.iter().map(|m| m.disposition).max();
    let attributes = &revised.update.attributes;
    let has_body_nlri = !revised.update.announced.is_empty();
    let has_nlri = has_body_nlri
        || attributes
            .iter()
            .any(|a| matches!(a, PathAttribute::MpReachNlri(_)));
    if let Err(err) = validate_update_attributes(attributes, has_nlri, has_body_nlri) {
        disposition = disposition.max(Some(err.disposition));
    }
    if disposition >= Some(ErrorDisposition::TreatAsWithdraw)
        && !has_body_nlri
        && !update.mp_reach_encodes_nlri()
    {
        disposition = Some(ErrorDisposition::SessionReset);
    }
    disposition
}
```

`UpdateMessage::try_build` does not split large prefix slices against the
session's maximum message size; check `UpdateMessage::encoded_len` and split
prefixes into multiple messages before calling `encode_with_limit` or
`BgpCodec`.

Build and encode an OPEN message:

```rust
use std::net::Ipv4Addr;
use rustbgpd_wire::{Afi, Capability, encode_message, Message, OpenMessage, Safi};

let open = OpenMessage {
    version: 4,
    my_as: 65000,
    hold_time: 90,
    bgp_identifier: Ipv4Addr::new(10, 0, 0, 1),
    capabilities: vec![
        Capability::FourOctetAs { asn: 65000 },
        Capability::MultiProtocol { afi: Afi::Ipv4, safi: Safi::Unicast },
        Capability::RouteRefresh,
    ],
};
// encode_message returns Result<BytesMut, EncodeError>
let bytes = encode_message(&Message::Open(open)).expect("encode OPEN");
```

### Tokio framing (optional)

Enable the default-off `tokio-codec` feature to use `rustbgpd-wire` with
`tokio_util::codec::Framed`, `FramedRead`, or `FramedWrite`. The feature adds
Tokio-util's codec support graph, but it does not enable Tokio runtime,
network, or I/O-util features; the application continues to own its socket
and runtime.

The example imports the framing traits directly, so declare `tokio-util`
alongside the codec (driving `tokio_util::codec::Framed` over a `TcpStream`
with `StreamExt::next` and `SinkExt::send` also requires `futures-util` with
`features = ["sink"]`):

```toml
[dependencies]
rustbgpd-wire = { version = "0.31.0", features = ["tokio-codec"] }
bytes = "1"
tokio-util = { version = "0.7", features = ["codec"] }
```

### Cargo features

- `tokio-codec` (default off) — enables `BgpCodec` and `BgpCodecError` for
  `tokio_util::codec`.
- `strict-encode-invariants` (default off) — adds debug-build assertions that
  an encoded attribute list contains each attribute type code at most once.
- `codec-allocation-diagnostics` (default off) — internal workspace diagnostic
  feature; not part of the codec API.

Extended Messages negotiation is directional. The capability this side
advertises controls the inbound ceiling, while the peer's capability controls
the outbound ceiling:

```rust
use bytes::BytesMut;
use rustbgpd_wire::{
    BgpCodec, EXTENDED_MAX_MESSAGE_LEN, MAX_MESSAGE_LEN, Message,
};
use tokio_util::codec::{Decoder, Encoder};

fn main() -> Result<(), rustbgpd_wire::BgpCodecError> {
    let mut codec = BgpCodec::with_max_message_lengths(
        EXTENDED_MAX_MESSAGE_LEN, // we advertised Extended Messages
        MAX_MESSAGE_LEN,          // the peer did not
    );
    let mut wire = BytesMut::new();
    codec.encode(Message::Keepalive, &mut wire)?;
    assert_eq!(codec.decode(&mut wire)?, Some(Message::Keepalive));
    Ok(())
}
```

Run the standalone adapter example from the repository root:

```console
cargo run -p rustbgpd-wire --features tokio-codec --example tokio_codec
```

## Key types

- **`Message`** — top-level enum: `Open`, `Update`, `Keepalive`, `Notification`, `RouteRefresh`
- **`BgpCodec` / `BgpCodecError`** — optional Tokio `Decoder` / `Encoder`
  adapter and typed I/O/decode/encode errors, gated by `tokio-codec`
- **`UpdateMessage`** / **`ParsedUpdate`** — raw wire form and parsed routes +
  attributes; build from a slice with `UpdateMessage::try_build` or from one
  ordered pass over borrowed attributes with
  `UpdateMessage::try_build_from_attribute_iter`. With
  `Ipv4UnicastMode::MpReach`, pass `&[]` for both prefix slices.
  `ParsedUpdate::end_of_rib_family` recognizes an End-of-RIB marker
  (RFC 4724 §2). `ParsedUpdate`, `RevisedParsedUpdate` and
  `RevisedAttributeDecode` are `#[non_exhaustive]`
- **`MpReachNlri::unicast`** / **`MpUnreachNlri::unicast`** — build a plain
  unicast MP attribute without naming the fields of the other families
- **`PathAttribute`** — typed variants including `AsPath`, `Aggregator`, `AtomicAggregate`, `NextHop`, canonical/Partial pairs `Communities` / `CommunitiesPartial`, `ExtendedCommunities` / `ExtendedCommunitiesPartial`, `Ipv6ExtendedCommunities` / `Ipv6ExtendedCommunitiesPartial` (RFC 5701, attribute 25), `LargeCommunities` / `LargeCommunitiesPartial`, and `PmsiTunnel` / `PmsiTunnelPartial`, plus boxed `MpReachNlri` / `MpUnreachNlri` payloads (boxed since 0.22.0, so the enum is sized by its largest stored attribute rather than MP framing) and canonical/Partial `OnlyToCustomer` (RFC 9234).
  `Unknown` follows propagation rules, not byte-for-byte replay. The encoder
  skips unrecognized optional non-transitive attributes and sets Partial on
  raw optional transitive attributes even if you constructed them locally.
  It derives AS4_PATH and AS4_AGGREGATOR from typed attributes instead of
  forwarding raw copies.
- **`Prefix`** — `V4(Ipv4Prefix)` / `V6(Ipv6Prefix)` enum
- **`RpkiValidation` / `AspaValidation` / `AspaValidationContext`** — shared
  routing-domain validation state and ASPA session context used by rustbgpd's
  RIB, policy, transport, and RPKI crates
- **`Capability`** — OPEN capabilities: multi-protocol, 4-octet AS, Add-Path,
  experimental Paths-Limit (`Capability::PathsLimit` / `PathsLimitFamily`,
  code 76), experimental Link-Local Next Hop (`Capability::LinkLocalNextHop`,
  code 77), graceful restart, Outbound Route Filtering, etc.
- **ORF types** (`orf` module, RFC 5291/5292) — `OrfCapEntry` (capability blocks), `OrfPayload` / `OrfEntryGroup` / `OrfEntries` (the Route Refresh ORF section), and `AddressPrefixOrf` (one Address-Prefix entry: action, match, sequence, min/max length, prefix). `RouteRefreshMessage::orf` carries the decoded section; a malformed IPv4/IPv6 unicast Address-Prefix group decodes to `OrfEntries::Malformed` (RFC 5291 §6 reset) rather than failing the message, while non-unicast / future-family Address-Prefix groups are preserved as raw bytes until those family encodings are implemented. Adding `orf` to `RouteRefreshMessage` made that struct `Clone` rather than `Copy` (0.11.0)
- **`FlowSpecRule`** / **`FlowSpecComponent`** — FlowSpec NLRI with all 13 match types
- **`VpnFlowSpecRule`** — one VPN FlowSpec NLRI (`Safi::FlowSpecVpn`, SAFI 134):
  a Route Distinguisher plus a `FlowSpecRule`; `decode_vpn_flowspec_nlri_for_afi`
  and `try_encode_vpn_flowspec_nlri_for_afi` select IPv4 or IPv6 explicitly
- **`FlowSpecAction`** — FlowSpec traffic actions, converted with
  `ExtendedCommunity::as_flowspec_action` / `from_flowspec_action`; includes
  the direct target-IP `RedirectToIp { addr, copy }` (IPv4, type 0x010c),
  distinct from the RFC 7674 route-target redirect
- **`Ipv6ExtendedCommunity`** — one RFC 5701 twenty-octet value, retained
  losslessly (`new` / `as_bytes`); `as_flowspec_redirect_to_ip` /
  `from_flowspec_redirect_to_ip` read and originate the IPv6 direct
  target-IP redirect (type 0x000c)
- **`EvpnRoute`** / **`EvpnRouteKey`** — typed EVPN routes (Types 1–6) with
  full payloads (RFC 7432, RFC 9136, RFC 9251); `EvpnRouteKey` implements `Ord` for
  deterministic keyed collections
- **`vpn` module** — VPNv4/VPNv6 labeled NLRI substrate, including label-stack
  validation, Route Distinguisher, and IPv4/IPv6 prefix payloads
- **`bgpls` module** — BGP-LS/BGP-LS-VPN NLRI and TLV codec, preserving
  unknown object types and TLVs for the daemon's receive, API, and
  reflection surfaces
- **`bgpls_topo` module** — typed read accessors over the opaque BGP-LS codec
  (`bgp_ls_attribute_tlvs`, `igp_metric`, `prefix_metric`, `te_default_metric`,
  `BgpLsNodeKey`, and the `BGP_LS_TLV_*` type constants)
- **`labeled` module** — IPv4/IPv6 labeled-unicast NLRI codec (SAFI 4, RFC 8277):
  `LabeledNlri` / `LabeledNlriEntry` / `LabeledAddressFamily`, label-stack +
  prefix encode/decode with Add-Path and withdraw forms. The SAFI-4 constant
  `LABELED_UNICAST_SAFI` is defined in the `vpn` module and re-exported at the
  crate root
- **`rtc` module** — Route Target Constrain NLRI codec (SAFI 132, RFC 4684):
  `RtcNlri` / `RTC_SAFI` / `RTC_MAX_PREFIX_BITS` /
  `RTC_MIN_NON_DEFAULT_PREFIX_BITS`, `decode_rtc_nlri` / `encode_rtc_nlri`
  with default-route and prefix-bit bounds, trailing padding masked on decode
  (RFC 2858 §4), and `RtcNlri::matches` for RFC 4684 §6 membership matching
  over two-part Route Target extended communities (the daemon adds RFC 7432
  §7.6 ES-Import RT handling)
- **`mrt` module** — `decode_table_dump_v2_mp_reach_next_hop`, the RFC 6396
  §4.3.4 `TABLE_DUMP_V2` RIB-entry `MP_REACH_NLRI` next-hop decoder (reduced
  and full RFC 4760 forms; returns the next hop plus the RFC 2545 link-local
  half of a 32-octet next hop)
- **`decode_prefix_sid_services`** / **`Srv6Service`** / **`Srv6SidInformation`** /
  **`Srv6SidStructure`** — structural RFC 9252 SRv6 service inspection of a raw
  Prefix-SID value, without SID reconstruction or forwarding interpretation
- **`PmsiTunnel`** / **`PmsiTunnelType`** / **`PmsiTunnelIdentifier`** — PMSI Tunnel attribute (RFC 6514 §5) carried by `PathAttribute::PmsiTunnel` or `PmsiTunnelPartial` on EVPN Type 3 IMET routes for ingress-replication BUM. Constructor `PmsiTunnel::for_evpn_ingress_replication(vni, ip)` emits the RFC 8365 §5.1.3 wire shape (raw 24-bit VNI in the label field, originator IP as the tunnel identifier).
- **`RouteDistinguisher`** — RFC 4364 §4.2 8-byte RD, used by EVPN and
  VPNv4/v6. Implements `Display` + `FromStr` for the structured `asn:val` /
  `ipv4:val` textual encodings and the exact `0x<16-hex-digits>` display
  fallback for unknown RD types; malformed or noncanonical fallback text
  returns `RouteDistinguisherParseError::InvalidHexFallback`
- **`DfElectionExtendedCommunity`** (`attribute`) — RFC 8584 §2.2 / RFC 9785 §3 DF Election Extended Community: `ExtendedCommunity::as_df_election()` decodes one, `ExtendedCommunity::df_election(algorithm_id: u8, capabilities: u16, preference: Option<u16>)` constructs it (EVPN DF election algorithm, capabilities, and the RFC 9785 preference / Don't-Preempt fields). `algorithm_id` is masked to the five-bit DF Alg field, so wider values truncate silently
- **Link Bandwidth** (RFC 10005 §§2, 3.2) — `ExtendedCommunity::as_link_bandwidth()` decodes exact type 0x00/0x40, subtype 0x04, without interpreting the raw AS/float payload; `ExtendedCommunity::link_bandwidth(asn, bytes_per_sec)` continues to construct non-transitive type 0x40
- **Origin Validation State** (RFC 8097) — `ExtendedCommunity::ORIGIN_VALIDATION_VALID` /
  `_NOT_FOUND` / `_INVALID` constants (type 0x43) for the RPKI prefix-origin
  validation-state extended community, rendered `OV_VALID` / `OV_NOT_FOUND` /
  `OV_INVALID` by `Display` (0.14.0)
- **Revised error handling (RFC 7606)** — `UpdateMessage::parse_revised`
  returns `RevisedParsedUpdate`: the decoded `ParsedUpdate` (an attribute that
  decodes but fails validation may be retained in `update.attributes` for
  observation alongside its treat-as-withdraw disposition) plus the
  `MalformedAttribute`s recovered without aborting the parse (collected via
  `RevisedAttributeDecode`), each carrying an `ErrorDisposition`
  (`AttributeDiscard` / `TreatAsWithdraw` / `SessionReset`) from
  `malformed_attr_disposition(type_code, is_ibgp)`. `UpdateError` from
  attribute validation also exposes the disposition a revised-error-handling
  caller should apply
- **`UpdateValidationOptions`** (`#[non_exhaustive]`; start from `default()`) —
  opt-in relaxations for `validate_update_attributes_with_options`:
  `allow_ipv4_link_local_mp_reach_next_hop` accepts a link-local-primary IPv4
  `MP_REACH_NLRI` next-hop on a scoped unnumbered session (RFC 8950);
  `link_local_next_hop` accepts a link-local unicast next hop after capability
  77 negotiation (IPv4 also requires
  `allow_ipv4_link_local_mp_reach_next_hop` and Extended Next Hop); and
  `allow_scoped_unspecified_link_local_next_hop` accepts the 32-octet
  `[::, link-local]` unicast next hop (or the 48-octet VPNv6 form) on a scoped
  link-local session (IPv4 also requires
  `allow_ipv4_link_local_mp_reach_next_hop`)
- **`DecodeError`** / **`EncodeError`** — structured error types via `thiserror`
- **`UpdateMessage::build`** / **`UpdateMessage::try_build`** — build a wire
  UPDATE from typed components; `try_build` is the fallible counterpart that
  returns `EncodeError` (e.g. `ValueOutOfRange` for an oversized FlowSpec rule
  vector) instead of panicking, since structured `MP_REACH_NLRI` /
  `MP_UNREACH_NLRI` attribute encoding is now fallible (0.13.0)
- **`Afi`** / **`Safi`** — IANA address-family identifiers; the BGP-LS codec
  adds `Afi::BgpLs` (16388) plus `Safi::BgpLs` (71) and `Safi::BgpLsVpn` (72)
  (0.13.0). Both are `#[non_exhaustive]` as of 0.15.0 (see [Enum
  exhaustiveness](#enum-exhaustiveness)), so downstream matches need a wildcard
  arm and later registry additions are not breaking. `CONFIGURED_FAMILIES`,
  `parse_family`, and `family_label` provide the canonical configuration and
  control-plane vocabulary for the fourteen AFI/SAFI pairs rustbgpd supports;
  BGP-LS uses `linkstate` / `linkstate_vpn` there.
- **Well-known community constants** — `u32` values for matching and setting
  standard communities: `COMMUNITY_NO_EXPORT` / `COMMUNITY_NO_ADVERTISE` /
  `COMMUNITY_NO_EXPORT_SUBCONFED` (RFC 1997), `COMMUNITY_BLACKHOLE` (RFC 7999),
  `COMMUNITY_GRACEFUL_SHUTDOWN` (RFC 8326), `COMMUNITY_LLGR_STALE` /
  `COMMUNITY_NO_LLGR` (RFC 9494)

## Enum exhaustiveness

The enums that track IANA/RFC registries — `Capability`, `PathAttribute`,
`Afi`/`Safi`, `Message`/`MessageType`, `NotificationCode`,
`RouteRefreshSubtype`, the EVPN route/key enums, `BgpLsNlriType`, the
FlowSpec component/action enums, the ORF type/entries enums, the PMSI
tunnel enums, `BgpRole`, and `AspaValidation` are `#[non_exhaustive]`.
The five public error enums are also non-exhaustive: `DecodeError`,
`EncodeError`, `RouteDistinguisherParseError`,
`ShutdownCommunicationError`, and `BgpCodecError` (available with the
`tokio-codec` feature).

All implement `Display` and `std::error::Error` for
use with standard error propagation. `ShutdownCommunicationError` displays
bounded descriptions without malformed input bytes; `category()` retains
its stable machine-readable labels.

Per-type length violations use `DecodeError::InvalidTypeLength` or the
existing `InvalidKeepaliveLength`; the general header range still uses
`InvalidLength`. All three map to Bad Message Length (1/2) with the received
Length field. ROUTE-REFRESH has a minimum of 23 octets because ORF payloads
can extend the base message; Enhanced Route Refresh error handling remains
the session's responsibility.

Downstream matches on any of these enums must include
a wildcard arm:

```rust
use rustbgpd_wire::Capability;

fn negotiate(capability: &Capability) {
    match capability {
        Capability::RouteRefresh => { /* ... */ }
        // New registry variants can arrive in compatible 0.x patch
        // releases; ignore what you do not support.
        _ => {}
    }
}
```

Registry growth (a new capability code, path attribute, AFI/SAFI, EVPN
route type, …) is therefore a non-breaking addition from 0.15.0 on.
Closed-by-construction sets — `Origin`, `AsPathSegment`, `Prefix`,
`AddPathMode`, `ErrorDisposition`, `RpkiValidation`, and the fixed V4/V6
family enums — remain exhaustively matchable on purpose.

## Fuzz tested

Fuzz targets exercise the codec in the nightly CI fuzz campaign:

- `decode_message` — full BGP message framing
- `decode_update` — UPDATE parsing with Add-Path and MP-BGP variants
- `encode_update` — canonical IPv4 UPDATE encode round-trip
- `decode_open` — OPEN + capability decode
- `decode_route_refresh` — ROUTE-REFRESH / ORF decode
- `decode_flowspec` — FlowSpec NLRI component decoding
- `decode_evpn` — EVPN NLRI (Types 1–6) decoding
- `encode_evpn` — EVPN NLRI encode round-trip
- `decode_vpn` — VPNv4/VPNv6 labeled NLRI decode + successful decode round-trip
- `decode_labeled` — labeled-unicast NLRI decode (SAFI 4)
- `decode_rtc` — RT-Constrain NLRI decode (SAFI 132)
- `decode_bgpls` — BGP-LS/BGP-LS-VPN NLRI and TLV decode + successful decode round-trip
- `parse_rd` — `RouteDistinguisher` `FromStr` parsing

## License

MIT OR Apache-2.0
