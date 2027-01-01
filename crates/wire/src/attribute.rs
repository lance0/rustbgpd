use crate::capability::{Afi, Safi};
use crate::constants::{as_path_segment, attr_flags, attr_type};
use crate::error::{DecodeError, EncodeError};
use crate::nlri::{NlriEntry, Prefix};
use crate::notification::update_subcode;
use crate::validate::{ErrorDisposition, malformed_attr_disposition};
use bytes::Bytes;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Origin attribute values per RFC 4271 §5.1.1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum Origin {
    /// Learned via IGP.
    Igp = 0,
    /// Learned via EGP.
    Egp = 1,
    /// Origin undetermined.
    Incomplete = 2,
}
impl Origin {
    /// Create from a raw byte value.
    ///
    /// Returns `None` for values other than 0, 1, or 2.
    #[must_use]
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Igp),
            1 => Some(Self::Egp),
            2 => Some(Self::Incomplete),
            _ => None,
        }
    }
}
/// Format with the RFC 4271 names `IGP`, `EGP`, and `INCOMPLETE`.
impl std::fmt::Display for Origin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Igp => write!(f, "IGP"),
            Self::Egp => write!(f, "EGP"),
            Self::Incomplete => write!(f, "INCOMPLETE"),
        }
    }
}
/// `AS_PATH` segment types per RFC 4271 §4.3.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum AsPathSegment {
    /// `AS_SET` — unordered set of ASNs.
    AsSet(Vec<u32>),
    /// `AS_SEQUENCE` — ordered sequence of ASNs.
    AsSequence(Vec<u32>),
}
/// `AS_PATH` attribute.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AsPath {
    /// Ordered list of path segments.
    pub segments: Vec<AsPathSegment>,
}
/// RFC 4271 / RFC 6793 `AGGREGATOR` attribute in canonical 4-octet form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Aggregator {
    /// AS number of the speaker that formed the aggregate.
    pub asn: u32,
    /// BGP identifier of the speaker that formed the aggregate.
    pub router_id: Ipv4Addr,
    /// Whether the received attribute carried the Partial bit.
    pub partial: bool,
}
impl AsPath {
    /// Return the `AS_PATH` length used for best-path comparison: each
    /// `AS_SEQUENCE` ASN counts as one, and each `AS_SET` segment counts as
    /// one regardless of its size (RFC 4271 §9.1.2.2).
    #[must_use]
    pub fn len(&self) -> usize {
        self.segments
            .iter()
            .map(|seg| match seg {
                AsPathSegment::AsSequence(asns) => asns.len(),
                AsPathSegment::AsSet(_) => 1,
            })
            .sum()
    }
    /// Returns `true` if the path has no segments. A path containing an empty
    /// segment is not empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.segments.is_empty()
    }
    /// Iterate every ASN in the path in wire order: segments in
    /// order, ASNs within each segment in their stored (wire) order,
    /// duplicates from prepends included. `AS_SET` members are yielded
    /// individually — unlike [`len`](Self::len), which counts a set as
    /// 1 per RFC 4271 §9.1.2.2, iteration visits each member (the set
    /// is unordered on the wire but this yields the received byte
    /// order, deterministically per route).
    pub fn asns(&self) -> impl Iterator<Item = u32> + '_ {
        self.segments
            .iter()
            .flat_map(|seg| match seg {
                AsPathSegment::AsSequence(asns) | AsPathSegment::AsSet(asns) => asns,
            })
            .copied()
    }

    /// Returns true if `asn` appears in any segment (`AS_SEQUENCE` or `AS_SET`).
    /// Used for loop detection per RFC 4271 §9.1.2.
    #[must_use]
    pub fn contains_asn(&self, asn: u32) -> bool {
        self.segments.iter().any(|seg| match seg {
            AsPathSegment::AsSequence(asns) | AsPathSegment::AsSet(asns) => asns.contains(&asn),
        })
    }
    /// Extract the origin ASN from the `AS_PATH`.
    ///
    /// The origin AS is the last ASN in the rightmost non-empty `AS_SEQUENCE`
    /// segment. Returns `None` if the path has no non-empty `AS_SEQUENCE`
    /// segment.
    #[must_use]
    pub fn origin_asn(&self) -> Option<u32> {
        self.segments.iter().rev().find_map(|seg| match seg {
            AsPathSegment::AsSequence(asns) => asns.last().copied(),
            AsPathSegment::AsSet(_) => None,
        })
    }
    /// Returns `true` if every ASN in the path is a private ASN.
    ///
    /// Returns `false` for empty paths (no ASNs to check).
    #[must_use]
    pub fn all_private(&self) -> bool {
        let mut count = 0;
        for seg in &self.segments {
            match seg {
                AsPathSegment::AsSequence(asns) | AsPathSegment::AsSet(asns) => {
                    for asn in asns {
                        count += 1;
                        if !is_private_asn(*asn) {
                            return false;
                        }
                    }
                }
            }
        }
        count > 0
    }
    /// Convert to a string representation for regex matching.
    ///
    /// `AS_SEQUENCE` segments produce space-separated ASNs.
    /// `AS_SET` segments produce `{ASN1 ASN2}` (curly braces, space-separated).
    /// Multiple segments are space-separated.
    ///
    /// Empty `AS_SEQUENCE` segments contribute nothing, and an empty
    /// `AS_SET` renders as `{}`. Examples: `"65001 65002"`,
    /// `"65001 {65003 65004}"`, `""` (empty path).
    #[must_use]
    pub fn to_aspath_string(&self) -> String {
        let mut parts = Vec::new();
        for seg in &self.segments {
            match seg {
                AsPathSegment::AsSequence(asns) => {
                    for asn in asns {
                        parts.push(asn.to_string());
                    }
                }
                AsPathSegment::AsSet(asns) => {
                    let inner: Vec<String> = asns.iter().map(ToString::to_string).collect();
                    parts.push(format!("{{{}}}", inner.join(" ")));
                }
            }
        }
        parts.join(" ")
    }
}
/// Returns `true` if the given ASN falls in a private-use range.
///
/// Private-use ranges (RFC 6996 §5):
/// - 16-bit: 64512–65534
/// - 32-bit: 4200000000–4294967294
#[must_use]
pub fn is_private_asn(asn: u32) -> bool {
    (64512..=65534).contains(&asn) || (4_200_000_000..=4_294_967_294).contains(&asn)
}
/// RFC 4760 `MP_REACH_NLRI` attribute (type code 14).
///
/// Uses [`NlriEntry`] to carry Add-Path path IDs alongside each prefix.
/// For non-Add-Path peers, `path_id` is always 0.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct MpReachNlri {
    /// Address family.
    pub afi: Afi,
    /// Sub-address family.
    pub safi: Safi,
    /// Global next-hop address for the announced prefixes.
    ///
    /// RFC 8950 allows IPv4 unicast NLRI to use an IPv6 next hop in
    /// `MP_REACH_NLRI`, so this field may be IPv6 even when `afi == Ipv4`.
    ///
    /// For `FlowSpec` (SAFI 133 and 134), export writes next-hop length 0.
    /// The receiver ignores the field and stores `0.0.0.0` here.
    pub next_hop: IpAddr,
    /// Optional IPv6 link-local next-hop carried alongside the global
    /// address per RFC 4760 §3 / RFC 2545 §3. The decoder preserves the
    /// second IPv6 address for inspection. Validation and encoding require
    /// that address to be in `fe80::/10`.
    pub link_local_next_hop: Option<Ipv6Addr>,
    /// IPv4/IPv6 unicast NLRI entries announced. Empty for families carried
    /// in the family-specific vectors below.
    pub announced: Vec<NlriEntry>,
    /// `FlowSpec` NLRI rules (RFC 8955). Populated only when `safi == FlowSpec`.
    pub flowspec_announced: Vec<crate::flowspec::FlowSpecRule>,
    /// EVPN NLRI routes (RFC 7432). Populated only when `safi == Evpn`.
    pub evpn_announced: Vec<crate::evpn::EvpnRoute>,
    /// BGP-LS NLRI objects (RFC 9552). Populated only for SAFI 71/72.
    pub bgpls_announced: Vec<crate::bgpls::BgpLsNlri>,
    /// VPNv4/VPNv6 NLRI entries (RFC 4364 / RFC 4659). Populated only for
    /// SAFI 128. Carries an RFC 7911 Add-Path path ID per entry; for
    /// non-Add-Path peers, `path_id` is always 0.
    pub vpn_announced: Vec<crate::vpn::VpnNlriEntry>,
    /// IPv4/IPv6 labeled-unicast NLRI entries (RFC 8277). Populated only
    /// for SAFI 4. Carries an RFC 7911 Add-Path path ID per entry; for
    /// non-Add-Path peers, `path_id` is always 0.
    pub labeled_announced: Vec<crate::labeled::LabeledNlriEntry>,
    /// RT-Constrain NLRI entries (RFC 4684). Populated only for IPv4 SAFI 132.
    pub rtc_announced: Vec<crate::rtc::RtcNlri>,
    /// VPN `FlowSpec` NLRI rules (RFC 8955 §8 / RFC 8956). Populated only
    /// for AFI 1/2 / SAFI 134.
    pub vpn_flowspec_announced: Vec<crate::flowspec::VpnFlowSpecRule>,
}

impl MpReachNlri {
    /// Construct a plain unicast (`Safi::Unicast`) `MP_REACH_NLRI` without
    /// specifying empty vectors for unrelated address families.
    #[must_use]
    pub const fn unicast(afi: Afi, next_hop: IpAddr, announced: Vec<NlriEntry>) -> Self {
        Self {
            afi,
            safi: Safi::Unicast,
            next_hop,
            link_local_next_hop: None,
            announced,
            flowspec_announced: Vec::new(),
            evpn_announced: Vec::new(),
            bgpls_announced: Vec::new(),
            vpn_announced: Vec::new(),
            labeled_announced: Vec::new(),
            rtc_announced: Vec::new(),
            vpn_flowspec_announced: Vec::new(),
        }
    }
}
/// RFC 4760 `MP_UNREACH_NLRI` attribute (type 15).
///
/// Uses [`NlriEntry`] to carry Add-Path path IDs alongside each prefix.
/// For non-Add-Path peers, `path_id` is always 0.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct MpUnreachNlri {
    /// Address family.
    pub afi: Afi,
    /// Sub-address family.
    pub safi: Safi,
    /// IPv4/IPv6 unicast NLRI entries withdrawn. Empty for families carried
    /// in the family-specific vectors below.
    pub withdrawn: Vec<NlriEntry>,
    /// `FlowSpec` NLRI rules withdrawn (RFC 8955). Populated only when `safi == FlowSpec`.
    pub flowspec_withdrawn: Vec<crate::flowspec::FlowSpecRule>,
    /// EVPN NLRI routes withdrawn (RFC 7432). Populated only when `safi == Evpn`.
    pub evpn_withdrawn: Vec<crate::evpn::EvpnRoute>,
    /// BGP-LS NLRI objects withdrawn (RFC 9552). Populated only for SAFI 71/72.
    pub bgpls_withdrawn: Vec<crate::bgpls::BgpLsNlri>,
    /// VPNv4/VPNv6 NLRI entries withdrawn (RFC 4364 / RFC 4659). Populated
    /// only for SAFI 128. Carries an RFC 7911 Add-Path path ID per entry;
    /// for non-Add-Path peers, `path_id` is always 0.
    pub vpn_withdrawn: Vec<crate::vpn::VpnNlriEntry>,
    /// IPv4/IPv6 labeled-unicast NLRI entries withdrawn (RFC 8277).
    /// Populated only for SAFI 4. Carries an RFC 7911 Add-Path path ID per
    /// entry; for non-Add-Path peers, `path_id` is always 0.
    pub labeled_withdrawn: Vec<crate::labeled::LabeledNlriEntry>,
    /// RT-Constrain NLRI entries withdrawn (RFC 4684). Populated only for IPv4 SAFI 132.
    pub rtc_withdrawn: Vec<crate::rtc::RtcNlri>,
    /// VPN `FlowSpec` NLRI rules withdrawn (RFC 8955 §8). Populated only for
    /// AFI 1/2 / SAFI 134.
    pub vpn_flowspec_withdrawn: Vec<crate::flowspec::VpnFlowSpecRule>,
}

impl MpUnreachNlri {
    /// Construct a plain unicast (`Safi::Unicast`) `MP_UNREACH_NLRI` without
    /// specifying empty vectors for unrelated address families.
    #[must_use]
    pub const fn unicast(afi: Afi, withdrawn: Vec<NlriEntry>) -> Self {
        Self {
            afi,
            safi: Safi::Unicast,
            withdrawn,
            flowspec_withdrawn: Vec::new(),
            evpn_withdrawn: Vec::new(),
            bgpls_withdrawn: Vec::new(),
            vpn_withdrawn: Vec::new(),
            labeled_withdrawn: Vec::new(),
            rtc_withdrawn: Vec::new(),
            vpn_flowspec_withdrawn: Vec::new(),
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MpNlriFamily {
    Unicast,
    FlowSpec,
    VpnFlowSpec,
    Evpn,
    BgpLs,
    Vpn,
    Labeled,
    Rtc,
}
fn classify_mp_nlri_family(afi: Afi, safi: Safi) -> Option<MpNlriFamily> {
    match (afi, safi) {
        (Afi::Ipv4 | Afi::Ipv6, Safi::Unicast) => Some(MpNlriFamily::Unicast),
        (Afi::Ipv4 | Afi::Ipv6, Safi::FlowSpec) => Some(MpNlriFamily::FlowSpec),
        (Afi::Ipv4 | Afi::Ipv6, Safi::FlowSpecVpn) => Some(MpNlriFamily::VpnFlowSpec),
        (Afi::L2Vpn, Safi::Evpn) => Some(MpNlriFamily::Evpn),
        (Afi::BgpLs, Safi::BgpLs | Safi::BgpLsVpn) => Some(MpNlriFamily::BgpLs),
        (Afi::Ipv4 | Afi::Ipv6, Safi::MplsVpn) => Some(MpNlriFamily::Vpn),
        (Afi::Ipv4 | Afi::Ipv6, Safi::LabeledUnicast) => Some(MpNlriFamily::Labeled),
        // RT-Constrain is AFI 1 only (RFC 4684 §7).
        (Afi::Ipv4, Safi::RtConstrain) => Some(MpNlriFamily::Rtc),
        (Afi::Ipv4 | Afi::Ipv6 | Afi::L2Vpn, Safi::Multicast | Safi::BgpLs | Safi::BgpLsVpn)
        | (Afi::Ipv4 | Afi::Ipv6, Safi::Evpn)
        | (Afi::L2Vpn, Safi::Unicast | Safi::FlowSpec | Safi::MplsVpn | Safi::LabeledUnicast)
        | (
            Afi::BgpLs,
            Safi::Unicast
            | Safi::Multicast
            | Safi::Evpn
            | Safi::FlowSpec
            | Safi::MplsVpn
            | Safi::LabeledUnicast,
        )
        | (Afi::Ipv6 | Afi::L2Vpn | Afi::BgpLs, Safi::RtConstrain)
        | (Afi::L2Vpn | Afi::BgpLs, Safi::FlowSpecVpn) => None,
    }
}
fn unsupported_mp_nlri_family(attribute: &'static str, afi: Afi, safi: Safi) -> DecodeError {
    DecodeError::MalformedField {
        message_type: "UPDATE",
        detail: format!(
            "{attribute} unsupported AFI/SAFI {}/{}; supported families are IPv4/IPv6 unicast, IPv4/IPv6 FlowSpec, L2VPN EVPN, BGP-LS/BGP-LS VPN, VPNv4/VPNv6, IPv4/IPv6 labeled-unicast, IPv4 RT-Constrain, and IPv4/IPv6 VPN FlowSpec",
            afi as u16, safi as u8
        ),
    }
}
/// RFC 4360 Extended Community — 8-byte value stored as `u64`.
///
/// Wire layout: type (1) + sub-type (1) + value (6).
/// Bit 6 of the type byte (0x40): 0 = transitive, 1 = non-transitive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ExtendedCommunity(u64);
/// Decoded DF Election Extended Community (RFC 8584 / RFC 9785).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DfElectionExtendedCommunity {
    /// Five-bit DF algorithm ID.
    pub algorithm_id: u8,
    /// Two-octet capability bitmap.
    pub capabilities: u16,
    /// DF Preference, `Some` only for the RFC 9785 highest-preference and
    /// lowest-preference algorithms (IDs 2 and 3). `None` for
    /// DefaultModulo/HRW where the trailing bytes are reserved.
    pub preference: Option<u16>,
}
impl ExtendedCommunity {
    /// RFC 8097 BGP Origin Validation State Extended Community,
    /// state `valid` (0). Non-transitive opaque: type `0x43`
    /// (opaque `0x03` with the non-transitive bit `0x40` set),
    /// sub-type `0x00`, five reserved zero bytes, and the validation
    /// state in the last octet (RFC 8097 §2).
    pub const ORIGIN_VALIDATION_VALID: Self = Self(0x4300_0000_0000_0000);
    /// RFC 8097 Origin Validation State, state `not found` (1).
    pub const ORIGIN_VALIDATION_NOT_FOUND: Self = Self(0x4300_0000_0000_0001);
    /// RFC 8097 Origin Validation State, state `invalid` (2).
    pub const ORIGIN_VALIDATION_INVALID: Self = Self(0x4300_0000_0000_0002);

    /// Create from a raw 8-byte value.
    #[must_use]
    pub fn new(raw: u64) -> Self {
        Self(raw)
    }
    /// Return the raw 8-byte value.
    #[must_use]
    pub fn as_u64(self) -> u64 {
        self.0
    }
    /// High byte — IANA-assigned type.
    #[must_use]
    pub fn type_byte(self) -> u8 {
        (self.0 >> 56) as u8
    }
    /// Second byte — sub-type within the type.
    #[must_use]
    pub fn subtype(self) -> u8 {
        self.0.to_be_bytes()[1]
    }
    /// Transitive if bit 6 of the type byte is 0.
    #[must_use]
    pub fn is_transitive(self) -> bool {
        self.type_byte() & 0x40 == 0
    }
    /// Bytes 2-7 of the community value.
    #[must_use]
    pub fn value_bytes(self) -> [u8; 6] {
        let b = self.0.to_be_bytes();
        [b[2], b[3], b[4], b[5], b[6], b[7]]
    }
    /// Decode as Route Target (sub-type 0x02).
    ///
    /// Returns `(global_admin, local_admin)` as raw u32 values. Accepted type
    /// bytes are 0x00, 0x01, and 0x02 (2-octet AS, IPv4 address, 4-octet AS)
    /// and their non-transitive forms 0x40, 0x41, and 0x42. The interpretation
    /// of `global_admin` depends on the type byte:
    /// - 0x00 / 0x40 (2-octet AS specific): global = ASN (fits u16), local = u32
    /// - 0x01 / 0x41 (IPv4 address specific): global = IPv4 addr as u32, local = u16
    /// - 0x02 / 0x42 (4-octet AS specific): global = ASN (u32), local = u16
    ///
    /// Returns `None` for any other subtype or type byte. Callers that need to
    /// distinguish these encodings (e.g. for display as `RT:192.0.2.1:100` vs
    /// `RT:65001:100`) must also check [`type_byte()`](Self::type_byte()) with
    /// the non-transitive bit `0x40` masked off.
    #[must_use]
    pub fn route_target(self) -> Option<(u32, u32)> {
        if self.subtype() != 0x02 {
            return None;
        }
        self.decode_two_part()
    }
    /// Decode as Route Origin (sub-type 0x03).
    ///
    /// Uses the same type-byte layouts and non-transitive forms as
    /// [`route_target()`](Self::route_target) and returns raw
    /// `(global_admin, local_admin)`. Returns `None` for any other subtype or
    /// unrecognized type byte; check [`type_byte()`](Self::type_byte()) with
    /// `0x40` masked off to distinguish 2-octet AS, IPv4-address, and 4-octet
    /// AS encodings.
    #[must_use]
    pub fn route_origin(self) -> Option<(u32, u32)> {
        if self.subtype() != 0x03 {
            return None;
        }
        self.decode_two_part()
    }
    // -------------------------------------------------------------------
    // EVPN-specific typed accessors (RFC 7432 / RFC 8365 / RFC 9135)
    // -------------------------------------------------------------------
    /// Decode as BGP Encapsulation Extended Community (RFC 9012 §4.1, encoded
    /// per the widely-deployed RFC 5512 layout: 4-byte reserved + 2-byte
    /// Tunnel Type). Type 0x03, subtype 0x0C.
    ///
    /// Returns the Tunnel Type code from the IANA "BGP Tunnel Encapsulation
    /// Attribute Tunnel Types" registry. Registry values include 8 = VXLAN,
    /// 9 = NVGRE, 10 = MPLS, 11 = MPLS in GRE, 12 = VXLAN GPE, and
    /// 13 = MPLS in UDP (RFC 7510); RFC 8365 overlays use 8, 9, and 11.
    ///
    /// The reserved bytes are intentionally not validated here: RFC 5512
    /// specifies MUST-zero on send, ignored on receive. FRR, `GoBGP`, Cisco,
    /// and Juniper all emit zeros in practice; rejecting non-zero reserves
    /// would break interop in the rare case an unknown implementation
    /// re-purposes those bytes. Consumers should treat the returned
    /// `tunnel_type` as the semantic signal. Returns `None` for any other
    /// type or subtype.
    #[must_use]
    pub fn as_bgp_encapsulation(self) -> Option<u16> {
        if self.type_byte() != 0x03 || self.subtype() != 0x0C {
            return None;
        }
        let v = self.value_bytes();
        Some(u16::from_be_bytes([v[4], v[5]]))
    }
    /// Construct a BGP Encapsulation Extended Community (RFC 9012 §4.1).
    ///
    /// Writes 4 bytes of reserved zero followed by the 16-bit tunnel type.
    #[must_use]
    pub fn bgp_encapsulation(tunnel_type: u16) -> Self {
        let tt = tunnel_type.to_be_bytes();
        let raw = u64::from_be_bytes([0x03, 0x0C, 0, 0, 0, 0, tt[0], tt[1]]);
        Self(raw)
    }
    /// Decode as MAC Mobility Extended Community (RFC 7432 §7.7).
    /// Type 0x06, subtype 0x00.
    ///
    /// Returns `(sticky, sequence_number)`. The sticky bit (bit 0 of the
    /// flags byte) marks the MAC as non-movable; receivers must not displace
    /// a sticky MAC with a higher-sequence non-sticky advertisement. Returns
    /// `None` for any other type or subtype.
    #[must_use]
    pub fn as_mac_mobility(self) -> Option<(bool, u32)> {
        if self.type_byte() != 0x06 || self.subtype() != 0x00 {
            return None;
        }
        let v = self.value_bytes();
        let sticky = (v[0] & 0x01) != 0;
        let seq = u32::from_be_bytes([v[2], v[3], v[4], v[5]]);
        Some((sticky, seq))
    }
    /// Construct a MAC Mobility Extended Community (RFC 7432 §7.7).
    #[must_use]
    pub fn mac_mobility(sticky: bool, sequence: u32) -> Self {
        let flags = u8::from(sticky);
        let s = sequence.to_be_bytes();
        let raw = u64::from_be_bytes([0x06, 0x00, flags, 0, s[0], s[1], s[2], s[3]]);
        Self(raw)
    }
    /// Decode as ESI Label Extended Community (RFC 7432 §7.5).
    /// Type 0x06, subtype 0x01.
    ///
    /// Returns `(single_active, label)`. The single-active flag (bit 0 of
    /// the flags byte) signals single-active multi-homing mode. Returns
    /// `None` for any other type or subtype.
    #[must_use]
    pub fn as_esi_label(self) -> Option<(bool, u32)> {
        if self.type_byte() != 0x06 || self.subtype() != 0x01 {
            return None;
        }
        let v = self.value_bytes();
        let single_active = (v[0] & 0x01) != 0;
        let label = (u32::from(v[3]) << 16) | (u32::from(v[4]) << 8) | u32::from(v[5]);
        Some((single_active, label))
    }
    /// Construct an ESI Label Extended Community (RFC 7432 §7.5).
    ///
    /// `label` is a 24-bit MPLS label or VXLAN VNI; high 8 bits are masked.
    #[must_use]
    pub fn esi_label(single_active: bool, label: u32) -> Self {
        let flags = u8::from(single_active);
        let l = label & 0x00FF_FFFF;
        #[expect(
            clippy::cast_possible_truncation,
            reason = "codec bounds or masks the value before narrowing to the protocol field width"
        )]
        let raw = u64::from_be_bytes([
            0x06,
            0x01,
            flags,
            0,
            0,
            (l >> 16) as u8,
            (l >> 8) as u8,
            l as u8,
        ]);
        Self(raw)
    }
    /// Decode as ES-Import Route Target Extended Community (RFC 7432 §7.6).
    /// Type 0x06, subtype 0x02.
    ///
    /// Returns the 6-byte MAC address that serves as the import target for
    /// Type 4 ES routes. Returns `None` for any other type or subtype.
    #[must_use]
    pub fn as_es_import_rt(self) -> Option<[u8; 6]> {
        if self.type_byte() != 0x06 || self.subtype() != 0x02 {
            return None;
        }
        Some(self.value_bytes())
    }
    /// Construct an ES-Import Route Target Extended Community.
    #[must_use]
    pub fn es_import_rt(mac: [u8; 6]) -> Self {
        let raw = u64::from_be_bytes([0x06, 0x02, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]]);
        Self(raw)
    }
    /// Decode as DF Election Extended Community (RFC 8584 §2.2,
    /// updated by RFC 9785 §3). Type 0x06, subtype 0x06. Returns `None` for
    /// any other type or subtype.
    #[must_use]
    pub fn as_df_election(self) -> Option<DfElectionExtendedCommunity> {
        if self.type_byte() != 0x06 || self.subtype() != 0x06 {
            return None;
        }
        let v = self.value_bytes();
        let algorithm_id = v[0] & 0x1f;
        let capabilities = u16::from_be_bytes([v[1], v[2]]);
        let preference = match algorithm_id {
            2 | 3 => Some(u16::from_be_bytes([v[4], v[5]])),
            _ => None,
        };
        Some(DfElectionExtendedCommunity {
            algorithm_id,
            capabilities,
            preference,
        })
    }
    /// Construct a DF Election Extended Community (RFC 8584 §2.2,
    /// RFC 9785 §3).
    ///
    /// `algorithm_id` is masked to the five-bit DF Alg field. For
    /// `DefaultModulo` and HRW, pass `None` for `preference` so the
    /// reserved trailing bytes are emitted as zero.
    #[must_use]
    pub fn df_election(algorithm_id: u8, capabilities: u16, preference: Option<u16>) -> Self {
        let alg = algorithm_id & 0x1f;
        let cap = capabilities.to_be_bytes();
        let pref = preference.unwrap_or(0).to_be_bytes();
        let raw = u64::from_be_bytes([0x06, 0x06, alg, cap[0], cap[1], 0, pref[0], pref[1]]);
        Self(raw)
    }
    /// Decode as Link Bandwidth Extended Community (RFC 10005 §2): transitive
    /// or non-transitive two-octet-AS-specific, exact type `0x00` or `0x40`,
    /// subtype `0x04`. Returns the raw `(asn, bytes_per_sec)` payload; receiver
    /// policy is applied by the consumer. Returns `None` for any other type or
    /// subtype.
    #[must_use]
    pub fn as_link_bandwidth(self) -> Option<(u16, f32)> {
        if !matches!(self.type_byte(), 0x00 | 0x40) || self.subtype() != 0x04 {
            return None;
        }
        let v = self.value_bytes();
        let asn = u16::from_be_bytes([v[0], v[1]]);
        let bytes_per_sec = f32::from_be_bytes([v[2], v[3], v[4], v[5]]);
        Some((asn, bytes_per_sec))
    }
    /// Construct a non-transitive Link Bandwidth Extended Community
    /// (RFC 10005 §2), type `0x40`, subtype `0x04`. `bytes_per_sec` is encoded
    /// as an IEEE-754 single-precision float.
    #[must_use]
    pub fn link_bandwidth(asn: u16, bytes_per_sec: f32) -> Self {
        let a = asn.to_be_bytes();
        let bw = bytes_per_sec.to_be_bytes();
        let raw = u64::from_be_bytes([0x40, 0x04, a[0], a[1], bw[0], bw[1], bw[2], bw[3]]);
        Self(raw)
    }
    /// Decode as Router MAC Extended Community (RFC 9135 §8.1).
    /// Type 0x06, subtype 0x03.
    ///
    /// Returns the 6-byte router MAC used for symmetric IRB, or `None` for any
    /// other type or subtype.
    #[must_use]
    pub fn as_router_mac(self) -> Option<[u8; 6]> {
        if self.type_byte() != 0x06 || self.subtype() != 0x03 {
            return None;
        }
        Some(self.value_bytes())
    }
    /// Construct a Router MAC Extended Community (RFC 9135 §8.1).
    #[must_use]
    pub fn router_mac(mac: [u8; 6]) -> Self {
        let raw = u64::from_be_bytes([0x06, 0x03, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]]);
        Self(raw)
    }
    /// Decode as Default Gateway Extended Community (RFC 7432 §7.8).
    /// Type 0x03, subtype 0x0D. This is a flag-only community: presence is
    /// the signal and the 6-byte value field is reserved, set to zero by
    /// senders. rustbgpd is deliberately stricter than the RFC's "ignored by
    /// the receivers": advertisements with non-zero value bytes are treated
    /// as non-matches rather than silently accepted — downstream policy and
    /// validation consumers treat this accessor as semantic truth. Returns
    /// `false` for any other type or subtype.
    #[must_use]
    pub fn as_default_gateway(self) -> bool {
        self.type_byte() == 0x03 && self.subtype() == 0x0D && self.value_bytes() == [0u8; 6]
    }
    /// Construct a Default Gateway Extended Community.
    #[must_use]
    pub fn default_gateway() -> Self {
        let raw = u64::from_be_bytes([0x03, 0x0D, 0, 0, 0, 0, 0, 0]);
        Self(raw)
    }
    /// Decode the 6-byte value field as `(global_admin, local_admin)`.
    ///
    /// Handles all three RFC 4360 two-part layouts (2-octet AS, IPv4, 4-octet
    /// AS). Returns raw u32 values — the caller decides how to interpret
    /// `global_admin` (ASN vs IPv4 address) based on `type_byte()`.
    fn decode_two_part(self) -> Option<(u32, u32)> {
        let v = self.value_bytes();
        // Clear only the non-transitive bit (RFC 4360 §3.1): types 0x40-0x42
        // share the 0x00-0x02 layouts. Bit 0x80 marks the IANA
        // experimental-use range and must not be masked away.
        let t = self.type_byte() & !0x40;
        match t {
            // 2-octet AS specific: AS(2) + value(4)
            0x00 => {
                let global = u32::from(u16::from_be_bytes([v[0], v[1]]));
                let local = u32::from_be_bytes([v[2], v[3], v[4], v[5]]);
                Some((global, local))
            }
            // IPv4 Address specific (0x01) or 4-octet AS specific (0x02): 4 + 2
            0x01 | 0x02 => {
                let global = u32::from_be_bytes([v[0], v[1], v[2], v[3]]);
                let local = u32::from(u16::from_be_bytes([v[4], v[5]]));
                Some((global, local))
            }
            _ => None,
        }
    }
}
/// Format known origin-validation states as `OV_VALID`, `OV_NOT_FOUND`, and
/// `OV_INVALID`; route targets and origins as `RT:`/`RO:` (IPv4 text for
/// IPv4-address-specific types); everything else as `0x` plus 16 hex digits.
impl fmt::Display for ExtendedCommunity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // RFC 8097 origin-validation states render by their well-known
        // names (the same aliases the policy frontends parse).
        match *self {
            Self::ORIGIN_VALIDATION_VALID => return write!(f, "OV_VALID"),
            Self::ORIGIN_VALIDATION_NOT_FOUND => return write!(f, "OV_NOT_FOUND"),
            Self::ORIGIN_VALIDATION_INVALID => return write!(f, "OV_INVALID"),
            _ => {}
        }
        let is_ipv4 = self.type_byte() & !0x40 == 0x01;
        if let Some((g, l)) = self.route_target() {
            if is_ipv4 {
                write!(f, "RT:{}:{l}", Ipv4Addr::from(g))
            } else {
                write!(f, "RT:{g}:{l}")
            }
        } else if let Some((g, l)) = self.route_origin() {
            if is_ipv4 {
                write!(f, "RO:{}:{l}", Ipv4Addr::from(g))
            } else {
                write!(f, "RO:{g}:{l}")
            }
        } else {
            write!(f, "0x{:016x}", self.0)
        }
    }
}

/// One RFC 5701 IPv6-address-specific extended community, retained losslessly.
///
/// These twenty-octet values belong to path attribute 25, independently of
/// the eight-octet RFC 4360 values in attribute 16.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ipv6ExtendedCommunity([u8; 20]);

impl Ipv6ExtendedCommunity {
    /// Retain every octet, including unknown types and reserved bits.
    #[must_use]
    pub const fn new(value: [u8; 20]) -> Self {
        Self(value)
    }

    /// The complete RFC 5701 community in network byte order.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 20] {
        &self.0
    }
}

/// RFC 8092 Large Community — 12-byte value: `(global_admin, local_data1, local_data2)`.
///
/// Each field is a 32-bit unsigned integer. Display format: `"65001:100:200"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LargeCommunity {
    /// Global administrator (typically ASN).
    pub global_admin: u32,
    /// First local data part.
    pub local_data1: u32,
    /// Second local data part.
    pub local_data2: u32,
}
impl LargeCommunity {
    /// Create a new large community value.
    #[must_use]
    pub fn new(global_admin: u32, local_data1: u32, local_data2: u32) -> Self {
        Self {
            global_admin,
            local_data1,
            local_data2,
        }
    }
}
impl fmt::Display for LargeCommunity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}:{}:{}",
            self.global_admin, self.local_data1, self.local_data2
        )
    }
}
/// A locally built Prefix-SID. Only the service encoder can construct one;
/// received attributes remain opaque and acquire Partial on reflection.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct OriginatedPrefixSid(RawAttribute);

/// A known path attribute or raw preserved bytes.
///
/// Known attributes are decoded into typed variants. Unrecognized attributes
/// are preserved as `RawAttribute` for pass-through except optional
/// non-transitive ones, which are ignored; on re-advertisement, optional
/// transitive attributes gain the Partial bit.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PathAttribute {
    /// `ORIGIN` attribute (type 1).
    Origin(Origin),
    /// `AS_PATH` attribute (type 2).
    AsPath(AsPath),
    /// `AGGREGATOR` attribute (type 7), normalized to a 4-octet ASN.
    Aggregator(Aggregator),
    /// RFC 4271 §5.1.6 `ATOMIC_AGGREGATE` (type 6): well-known discretionary,
    /// zero-length. A speaker that aggregates sets it; a speaker propagating
    /// a route that carries it SHOULD NOT remove it and MUST NOT advertise a
    /// more specific NLRI (§5.1.6).
    AtomicAggregate,
    /// `NEXT_HOP` attribute (type 3).
    NextHop(Ipv4Addr),
    /// `LOCAL_PREF` attribute (type 5).
    LocalPref(u32),
    /// `MULTI_EXIT_DISC` attribute (type 4).
    Med(u32),
    /// RFC 1997 COMMUNITIES — each u32 is high16=ASN, low16=value.
    Communities(Vec<u32>),
    /// A valid received RFC 1997 COMMUNITIES attribute carrying the RFC 4271
    /// Partial bit. Values are otherwise identical to [`Self::Communities`].
    CommunitiesPartial(Vec<u32>),
    /// RFC 4360 EXTENDED COMMUNITIES.
    ExtendedCommunities(Vec<ExtendedCommunity>),
    /// A valid received RFC 4360 EXTENDED COMMUNITIES attribute carrying the
    /// RFC 4271 Partial bit.
    ExtendedCommunitiesPartial(Vec<ExtendedCommunity>),
    /// RFC 5701 twenty-octet IPv6-address-specific extended communities.
    Ipv6ExtendedCommunities(Vec<Ipv6ExtendedCommunity>),
    /// RFC 5701 communities carrying the received RFC 4271 Partial bit.
    Ipv6ExtendedCommunitiesPartial(Vec<Ipv6ExtendedCommunity>),
    /// RFC 8092 LARGE COMMUNITIES. Duplicate values are normalized at
    /// decode and encode boundaries while retaining first-seen order.
    LargeCommunities(Vec<LargeCommunity>),
    /// A valid received RFC 8092 LARGE COMMUNITIES attribute carrying the
    /// RFC 4271 Partial bit.
    LargeCommunitiesPartial(Vec<LargeCommunity>),
    /// RFC 4456 `ORIGINATOR_ID` — original router-id of the route.
    OriginatorId(Ipv4Addr),
    /// RFC 4456 `CLUSTER_LIST` — list of cluster-ids traversed.
    ClusterList(Vec<Ipv4Addr>),
    /// RFC 4760 `MP_REACH_NLRI`.
    ///
    /// Boxed so the enum stays small: every stored attribute set pays for
    /// the largest variant, while MP framing is transient and stripped
    /// before attributes reach the RIB.
    MpReachNlri(Box<MpReachNlri>),
    /// RFC 4760 `MP_UNREACH_NLRI`. Boxed for the same reason as
    /// [`Self::MpReachNlri`].
    MpUnreachNlri(Box<MpUnreachNlri>),
    /// RFC 6514 §5 `PMSI Tunnel` — used by EVPN Type 3 IMET for
    /// ingress-replication BUM forwarding.
    PmsiTunnel(crate::pmsi::PmsiTunnel),
    /// A valid received RFC 6514 §5 PMSI Tunnel attribute carrying the RFC
    /// 4271 Partial bit.
    PmsiTunnelPartial(crate::pmsi::PmsiTunnel),
    /// RFC 9234 §5 `Only-to-Customer` (type 35) — carries the 32-bit ASN
    /// that initially set OTC on the route. Optional + Transitive (`0xC0`).
    OnlyToCustomer(u32),
    /// A valid received `Only-to-Customer` attribute carrying the RFC 4271
    /// Partial bit (`0xE0`). Kept typed so Partial survives propagation.
    OnlyToCustomerPartial(u32),
    /// Unknown or unrecognized attribute, preserved for re-advertisement.
    Unknown(RawAttribute),
    /// RFC 9252 attribute originated here, not a received opaque attribute.
    OriginatedPrefixSid(OriginatedPrefixSid),
}
impl PathAttribute {
    /// Build an originated `SRv6` L3 attribute and its matching VPN label.
    /// Unlike a decoded attribute this encodes without the Partial bit.
    ///
    /// # Errors
    /// See [`crate::encode_prefix_sid_l3_service`] for structure and SID constraints.
    pub fn srv6_l3_service(
        sid: Ipv6Addr,
        behavior: u16,
        structure: crate::Srv6SidStructure,
    ) -> Result<(Self, crate::MplsLabelEntry), EncodeError> {
        let (bytes, label) = crate::encode_prefix_sid_l3_service(sid, behavior, structure)?;
        let raw = RawAttribute {
            flags: bytes[0],
            type_code: bytes[1],
            data: Bytes::copy_from_slice(&bytes[3..]),
        };
        Ok((Self::OriginatedPrefixSid(OriginatedPrefixSid(raw)), label))
    }

    /// The advertised Prefix-SID, whether received or locally originated.
    #[must_use]
    pub fn prefix_sid(&self) -> Option<&RawAttribute> {
        match self {
            Self::Unknown(raw) if raw.type_code == attr_type::PREFIX_SID => Some(raw),
            Self::OriginatedPrefixSid(sid) => Some(&sid.0),
            _ => None,
        }
    }

    /// Return the type code of this attribute.
    #[must_use]
    pub fn type_code(&self) -> u8 {
        match self {
            Self::Origin(_) => attr_type::ORIGIN,
            Self::AsPath(_) => attr_type::AS_PATH,
            Self::Aggregator(_) => attr_type::AGGREGATOR,
            Self::AtomicAggregate => attr_type::ATOMIC_AGGREGATE,
            Self::NextHop(_) => attr_type::NEXT_HOP,
            Self::LocalPref(_) => attr_type::LOCAL_PREF,
            Self::Med(_) => attr_type::MULTI_EXIT_DISC,
            Self::Communities(_) | Self::CommunitiesPartial(_) => attr_type::COMMUNITIES,
            Self::OriginatorId(_) => attr_type::ORIGINATOR_ID,
            Self::ClusterList(_) => attr_type::CLUSTER_LIST,
            Self::ExtendedCommunities(_) | Self::ExtendedCommunitiesPartial(_) => {
                attr_type::EXTENDED_COMMUNITIES
            }
            Self::Ipv6ExtendedCommunities(_) | Self::Ipv6ExtendedCommunitiesPartial(_) => {
                attr_type::IPV6_ADDRESS_SPECIFIC_EXTENDED_COMMUNITY
            }
            Self::LargeCommunities(_) | Self::LargeCommunitiesPartial(_) => {
                attr_type::LARGE_COMMUNITIES
            }
            Self::MpReachNlri(_) => attr_type::MP_REACH_NLRI,
            Self::MpUnreachNlri(_) => attr_type::MP_UNREACH_NLRI,
            Self::PmsiTunnel(_) | Self::PmsiTunnelPartial(_) => attr_type::PMSI_TUNNEL,
            Self::OnlyToCustomer(_) | Self::OnlyToCustomerPartial(_) => attr_type::ONLY_TO_CUSTOMER,
            Self::OriginatedPrefixSid(sid) => sid.0.type_code,
            Self::Unknown(raw) => raw.type_code,
        }
    }
    /// Return the attribute flags. Partial is included when retained
    /// (`Aggregator::partial` or a `*Partial` variant), and typed attributes do
    /// not report Extended Length. `Unknown` returns the stored flags; the
    /// encoder clears the unused low bits, sets Extended Length when needed,
    /// and sets Partial on optional transitive ones.
    #[must_use]
    pub fn flags(&self) -> u8 {
        match self {
            Self::Origin(_)
            | Self::AsPath(_)
            | Self::NextHop(_)
            | Self::LocalPref(_)
            | Self::AtomicAggregate => attr_flags::TRANSITIVE,
            Self::Med(_)
            | Self::OriginatorId(_)
            | Self::ClusterList(_)
            | Self::MpReachNlri(_)
            | Self::MpUnreachNlri(_) => attr_flags::OPTIONAL,
            Self::Aggregator(aggregator) => {
                attr_flags::OPTIONAL
                    | attr_flags::TRANSITIVE
                    | if aggregator.partial {
                        attr_flags::PARTIAL
                    } else {
                        0
                    }
            }
            Self::Communities(_)
            | Self::ExtendedCommunities(_)
            | Self::Ipv6ExtendedCommunities(_)
            | Self::LargeCommunities(_)
            | Self::PmsiTunnel(_)
            | Self::OnlyToCustomer(_) => attr_flags::OPTIONAL | attr_flags::TRANSITIVE,
            Self::CommunitiesPartial(_)
            | Self::ExtendedCommunitiesPartial(_)
            | Self::Ipv6ExtendedCommunitiesPartial(_)
            | Self::LargeCommunitiesPartial(_)
            | Self::PmsiTunnelPartial(_)
            | Self::OnlyToCustomerPartial(_) => {
                attr_flags::OPTIONAL | attr_flags::TRANSITIVE | attr_flags::PARTIAL
            }
            Self::OriginatedPrefixSid(sid) => sid.0.flags,
            Self::Unknown(raw) => raw.flags,
        }
    }

    /// RFC 1997 community values, independent of the received Partial bit.
    /// Returns `None` for any other variant.
    #[inline]
    #[must_use]
    pub fn communities(&self) -> Option<&[u32]> {
        match self {
            Self::Communities(values) | Self::CommunitiesPartial(values) => Some(values),
            _ => None,
        }
    }

    /// Mutable RFC 1997 community values, preserving the typed variant and
    /// therefore the received Partial bit. Returns `None` for any other
    /// variant.
    #[inline]
    pub fn communities_mut(&mut self) -> Option<&mut Vec<u32>> {
        match self {
            Self::Communities(values) | Self::CommunitiesPartial(values) => Some(values),
            _ => None,
        }
    }

    /// RFC 4360 extended-community values, independent of Partial. Returns
    /// `None` for any other variant.
    #[inline]
    #[must_use]
    pub fn extended_communities(&self) -> Option<&[ExtendedCommunity]> {
        match self {
            Self::ExtendedCommunities(values) | Self::ExtendedCommunitiesPartial(values) => {
                Some(values)
            }
            _ => None,
        }
    }

    /// Mutable RFC 4360 extended-community values, preserving Partial. Returns
    /// `None` for any other variant.
    #[inline]
    pub fn extended_communities_mut(&mut self) -> Option<&mut Vec<ExtendedCommunity>> {
        match self {
            Self::ExtendedCommunities(values) | Self::ExtendedCommunitiesPartial(values) => {
                Some(values)
            }
            _ => None,
        }
    }

    /// RFC 5701 twenty-octet community values, independent of Partial. Returns
    /// `None` for any other variant.
    #[inline]
    #[must_use]
    pub fn ipv6_extended_communities(&self) -> Option<&[Ipv6ExtendedCommunity]> {
        match self {
            Self::Ipv6ExtendedCommunities(values)
            | Self::Ipv6ExtendedCommunitiesPartial(values) => Some(values),
            _ => None,
        }
    }

    /// RFC 8092 large-community values, independent of Partial. Returns `None`
    /// for any other variant.
    #[inline]
    #[must_use]
    pub fn large_communities(&self) -> Option<&[LargeCommunity]> {
        match self {
            Self::LargeCommunities(values) | Self::LargeCommunitiesPartial(values) => Some(values),
            _ => None,
        }
    }

    /// Mutable RFC 8092 large-community values, preserving Partial. Returns
    /// `None` for any other variant.
    #[inline]
    pub fn large_communities_mut(&mut self) -> Option<&mut Vec<LargeCommunity>> {
        match self {
            Self::LargeCommunities(values) | Self::LargeCommunitiesPartial(values) => Some(values),
            _ => None,
        }
    }

    /// RFC 9234 Only-to-Customer ASN, independent of Partial. Returns `None`
    /// for any other variant.
    #[inline]
    #[must_use]
    pub fn only_to_customer(&self) -> Option<u32> {
        match self {
            Self::OnlyToCustomer(asn) | Self::OnlyToCustomerPartial(asn) => Some(*asn),
            _ => None,
        }
    }

    /// RFC 6514 PMSI Tunnel value, independent of Partial. Returns `None` for
    /// any other variant.
    #[inline]
    #[must_use]
    pub fn pmsi_tunnel(&self) -> Option<&crate::pmsi::PmsiTunnel> {
        match self {
            Self::PmsiTunnel(value) | Self::PmsiTunnelPartial(value) => Some(value),
            _ => None,
        }
    }
}
/// Raw attribute preserved for pass-through (RFC 4271 §5).
///
/// Unknown optional transitive attributes are preserved and gain the Partial
/// bit (0x20) on re-advertisement. Unknown or unsupported optional
/// non-transitive attributes are ignored by the decoders and defensive
/// encoder; recognized attributes with a typed variant use that variant.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RawAttribute {
    /// Attribute flags byte (optional, transitive, partial, extended-length).
    pub flags: u8,
    /// Attribute type code.
    pub type_code: u8,
    /// Raw attribute value bytes.
    pub data: Bytes,
}

/// Most UPDATEs carry four to six path attributes; eight also covers the
/// seven-attribute tail seen on the RIS rrc03 replay. The initial allocation
/// does not depend on the section length. The vector grows as needed.
const ATTRIBUTE_VEC_CAPACITY: usize = 8;

/// Largest large-community list deduplicated with a linear scan. Above it a
/// set keeps the cost O(n); first-occurrence order is preserved either way
/// (RFC 8092 section 3).
const LARGE_COMMUNITY_LINEAR_MAX: usize = 16;

#[cfg(test)]
thread_local! {
    pub(crate) static LARGE_COMMUNITY_ENCODE_SET_PATHS: std::cell::Cell<u64> =
        const { std::cell::Cell::new(0) };
    pub(crate) static LARGE_COMMUNITY_LINEAR_COMPARISONS: std::cell::Cell<u64> =
        const { std::cell::Cell::new(0) };
    pub(crate) static LARGE_COMMUNITY_SET_PATHS: std::cell::Cell<u64> =
        const { std::cell::Cell::new(0) };
}

/// Remove duplicate large communities, keeping the first occurrence.
fn dedup_large_communities(communities: &mut Vec<LargeCommunity>) {
    if communities.len() <= LARGE_COMMUNITY_LINEAR_MAX {
        let mut write = 0;
        for read in 0..communities.len() {
            #[cfg(test)]
            LARGE_COMMUNITY_LINEAR_COMPARISONS.with(|count| count.set(count.get() + write as u64));
            if !communities[..write].contains(&communities[read]) {
                communities[write] = communities[read];
                write += 1;
            }
        }
        communities.truncate(write);
    } else {
        #[cfg(test)]
        LARGE_COMMUNITY_SET_PATHS.with(|count| count.set(count.get() + 1));
        let mut seen = std::collections::HashSet::with_capacity(communities.len());
        communities.retain(|community| seen.insert(*community));
    }
}

/// Decode path attributes from wire bytes (RFC 4271 §4.3).
///
/// Each attribute is: flags(1) + type(1) + length(1 or 2) + value.
/// The Extended Length flag determines 1-byte vs 2-byte length.
///
/// `four_octet_as` controls whether AS numbers in `AS_PATH` are 2 or 4 bytes.
/// `add_path_families` lists the `(AFI, SAFI)` pairs negotiated for RFC 7911
/// Add-Path; matching unicast, VPN, and labeled-unicast NLRI decode a 4-byte
/// path ID, while BGP-LS and RT-Constrain reject Add-Path families.
///
/// An empty `buf` returns an empty list. Unknown or unsupported optional
/// non-transitive attributes and unrecognized EVPN NLRI types are omitted;
/// RFC 6793 `AS4_PATH`/`AS4_AGGREGATOR` attributes are folded into the
/// canonical path and aggregator; duplicate large communities are collapsed
/// to first-seen order.
///
/// # Errors
///
/// Returns `DecodeError` on truncated data or malformed attribute values.
pub fn decode_path_attributes(
    buf: &[u8],
    four_octet_as: bool,
    add_path_families: &[(Afi, Safi)],
) -> Result<Vec<PathAttribute>, DecodeError> {
    Ok(decode_path_attributes_counted(buf, four_octet_as, add_path_families)?.0)
}

/// Like [`decode_path_attributes`] but also returns the number of known
/// BGP-LS NLRIs dropped for noncanonical descriptors (RFC 9552 §8.2.2) from
/// both `MP_REACH_NLRI` and `MP_UNREACH_NLRI`. The count lets the session
/// layer observe an otherwise-silent recoverable discard; it never includes
/// fatal framing/length errors, which still surface as `Err`.
///
/// Parameters and normalization follow [`decode_path_attributes`].
///
/// # Errors
///
/// Same as [`decode_path_attributes`].
pub fn decode_path_attributes_counted(
    mut buf: &[u8],
    four_octet_as: bool,
    add_path_families: &[(Afi, Safi)],
) -> Result<(Vec<PathAttribute>, u32), DecodeError> {
    let mut attrs = if buf.is_empty() {
        Vec::new()
    } else {
        Vec::with_capacity(ATTRIBUTE_VEC_CAPACITY)
    };
    let mut bgpls_discarded = 0_u32;
    let mut evpn_discarded = crate::evpn::EvpnNlriDiscardObservations::new();
    let mut seen_community_container = false;
    while !buf.is_empty() {
        let (flags, type_code, value) = split_next_attribute_mp_aware(&mut buf)?;
        if type_code == attr_type::COMMUNITY_CONTAINER
            && std::mem::replace(&mut seen_community_container, true)
        {
            return Err(DecodeError::UpdateAttributeError {
                subcode: update_subcode::MALFORMED_ATTRIBUTE_LIST,
                data: vec![],
                detail: "duplicate attribute type 34".to_string(),
            });
        }
        if is_unknown_optional_non_transitive(flags, type_code) {
            continue;
        }
        let attr = decode_attribute_value(
            flags,
            type_code,
            value,
            four_octet_as,
            add_path_families,
            &mut bgpls_discarded,
            &mut evpn_discarded,
            None,
        )?;
        attrs.push(attr);
    }
    if let Some(malformed) = normalize_as4_attributes(&mut attrs, four_octet_as, false)
        .into_iter()
        .next()
    {
        return Err(malformed.error);
    }
    Ok((attrs, bgpls_discarded))
}
/// Split the next `flags(1) + type(1) + length(1|2) + value` attribute off
/// the front of `buf`, advancing it past the attribute. On error `buf` is
/// left unchanged.
fn split_next_attribute<'a>(buf: &mut &'a [u8]) -> Result<(u8, u8, &'a [u8]), DecodeError> {
    // Need at least flags(1) + type(1) = 2
    if buf.len() < 2 {
        return Err(DecodeError::TruncatedAttributeHeader);
    }
    let flags = buf[0];
    let type_code = buf[1];
    let mut rest = &buf[2..];
    let extended = (flags & attr_flags::EXTENDED_LENGTH) != 0;
    let value_len = if extended {
        if rest.len() < 2 {
            return Err(DecodeError::MalformedField {
                message_type: "UPDATE",
                detail: "truncated extended-length attribute".to_string(),
            });
        }
        let len = u16::from_be_bytes([rest[0], rest[1]]) as usize;
        rest = &rest[2..];
        len
    } else {
        if rest.is_empty() {
            return Err(DecodeError::MalformedField {
                message_type: "UPDATE",
                detail: "truncated attribute length".to_string(),
            });
        }
        let len = rest[0] as usize;
        rest = &rest[1..];
        len
    };
    if rest.len() < value_len {
        return Err(DecodeError::MalformedField {
            message_type: "UPDATE",
            detail: format!(
                "attribute type {type_code} value truncated: need {value_len}, have {}",
                rest.len()
            ),
        });
    }
    let value = &rest[..value_len];
    *buf = &rest[value_len..];
    Ok((flags, type_code, value))
}
/// Split one path attribute while preserving the RFC 7606 §5.3 exception for
/// a visible but incompletely framed MP attribute. The low-level splitter
/// leaves `buf` unchanged on error, so the NOTIFICATION data is exactly the
/// received bytes within Total Path Attribute Length.
fn split_next_attribute_mp_aware<'a>(
    buf: &mut &'a [u8],
) -> Result<(u8, u8, &'a [u8]), DecodeError> {
    let received = *buf;
    split_next_attribute(buf).map_err(|error| {
        let type_code = if received.len() >= 2 { received[1] } else { 0 };
        if matches!(
            type_code,
            attr_type::MP_REACH_NLRI | attr_type::MP_UNREACH_NLRI
        ) {
            DecodeError::UpdateAttributeError {
                subcode: update_subcode::OPTIONAL_ATTRIBUTE_ERROR,
                data: received.to_vec(),
                detail: format!(
                    "attribute type {type_code} framing prevents MP NLRI parsing: {error}"
                ),
            }
        } else {
            error
        }
    })
}
/// Whether the `MP_UNREACH_NLRI` in `buf` holds only its AFI and SAFI. The
/// decoder can drop withdrawals it does not support, so an empty decoded
/// attribute does not prove that none were sent.
pub(crate) fn mp_unreach_has_no_nlri(mut buf: &[u8]) -> bool {
    while let Ok((_, type_code, value)) = split_next_attribute(&mut buf) {
        if type_code == attr_type::MP_UNREACH_NLRI {
            return value.len() == 3;
        }
    }
    false
}
/// Whether the `MP_REACH_NLRI` in `buf` holds any octets after its AFI, SAFI,
/// next-hop length, next hop and reserved octet.
pub(crate) fn mp_reach_has_nlri(mut buf: &[u8]) -> bool {
    while let Ok((_, type_code, value)) = split_next_attribute(&mut buf) {
        if type_code == attr_type::MP_REACH_NLRI {
            return value
                .get(3)
                .is_some_and(|&next_hop_len| value.len() > 5 + usize::from(next_hop_len));
        }
    }
    false
}
/// A malformed path attribute recovered during [`decode_path_attributes_revised`].
///
/// Carries enough context for the session layer to log the malformation and
/// apply the RFC 7606 disposition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MalformedAttribute {
    /// Attribute type code of the offending attribute (0 if the attribute
    /// header itself was too truncated to carry one).
    pub type_code: u8,
    /// RFC 7606 disposition for this malformation.
    pub disposition: ErrorDisposition,
    /// The underlying decode error.
    pub error: DecodeError,
}
/// Result of [`decode_path_attributes_revised`]: the attributes that decoded
/// cleanly plus the malformations recovered per RFC 7606.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RevisedAttributeDecode {
    /// Attributes that decoded successfully. An attribute that fails validation
    /// may be retained here for observation alongside its treat-as-withdraw
    /// disposition.
    pub attributes: Vec<PathAttribute>,
    /// BGP-LS NLRIs dropped for noncanonical descriptors (RFC 9552 §8.2.2)
    /// across all MP attributes.
    pub bgpls_nlri_discarded: u32,
    /// Malformed attributes recovered without aborting the decode, each with
    /// its RFC 7606 disposition. Empty means the UPDATE was clean.
    ///
    /// A duplicated attribute type contributes at most one record per cause
    /// (duplicate, prohibited AS-set, AS 0), however often it repeats.
    pub malformed: Vec<MalformedAttribute>,
    /// Later duplicate occurrences of a type that already has a duplicate
    /// record, counted instead of recorded individually.
    pub coalesced_duplicates: u32,
}
/// Decode path attributes with RFC 7606 revised error handling.
///
/// Unlike [`decode_path_attributes`], a malformed attribute value whose
/// framing is intact does not abort the decode: the offending attribute is
/// isolated and the remaining attributes are still located, with the error
/// recorded in [`RevisedAttributeDecode::malformed`] and its RFC 7606 §7
/// disposition. The caller applies the strongest recorded disposition
/// (§3 (h)).
///
/// Differences from the legacy decoder, all per RFC 7606 unless noted:
///
/// - §3 (g): a duplicate attribute type keeps the first occurrence and
///   discards the rest (a duplicate `COMMUNITY_CONTAINER` is
///   treat-as-withdraw); duplicate `MP_REACH_NLRI`/`MP_UNREACH_NLRI` is fatal.
/// - §4: an attribute whose length overruns the section is treat-as-withdraw
///   (the NLRI field was already located from the UPDATE section lengths),
///   and attribute parsing stops. A visible `MP_REACH_NLRI` or
///   `MP_UNREACH_NLRI` framing failure is instead fatal because its embedded
///   NLRI cannot be parsed (§5.3).
/// - §7.6/§7.7: `ATOMIC_AGGREGATE` with a non-zero length and `AGGREGATOR`
///   with a length other than 6/8 (by the 4-octet-AS negotiation) are
///   attribute-discard. The legacy decoder surfaces both length errors as
///   `DecodeError` instead.
/// - RFC 9252 §7: a malformed recognized `SRv6` Service TLV in `PREFIX_SID` is
///   treat-as-withdraw, stronger than the generic RFC 8669 §6 attribute
///   discard.
/// - RFC 9552 §8.2.2: malformed TLV framing inside Attribute 29 is
///   attribute-discard; the attribute is omitted while the NLRI remains
///   available to the caller.
///
/// `four_octet_as` controls whether AS numbers in `AS_PATH`/`AGGREGATOR` are
/// 2 or 4 bytes; `add_path_families` lists the `(AFI, SAFI)` pairs negotiated
/// for RFC 7911 Add-Path. `is_ibgp` selects the internal-neighbor branch of
/// [`malformed_attr_disposition`] for `LOCAL_PREF` / `ORIGINATOR_ID` /
/// `CLUSTER_LIST`.
///
/// # Errors
///
/// Returns `Err` only for session-reset-class problems: a malformed or
/// duplicated `MP_REACH_NLRI`/`MP_UNREACH_NLRI` (§7.11/§7.12 and §3 (j) —
/// the NLRI cannot be reliably located).
pub fn decode_path_attributes_revised(
    buf: &[u8],
    four_octet_as: bool,
    is_ibgp: bool,
    add_path_families: &[(Afi, Safi)],
) -> Result<RevisedAttributeDecode, DecodeError> {
    decode_path_attributes_revised_observed(buf, four_octet_as, is_ibgp, add_path_families)
        .map(|(decoded, _observations)| decoded)
        .map_err(|context| context.error)
}

#[expect(
    clippy::too_many_lines,
    reason = "framing inspection, duplicate ordering, and disposition accumulation must stay ordered"
)]
pub(crate) fn decode_path_attributes_revised_observed(
    mut buf: &[u8],
    four_octet_as: bool,
    is_ibgp: bool,
    add_path_families: &[(Afi, Safi)],
) -> Result<
    (
        RevisedAttributeDecode,
        crate::evpn::EvpnNlriDiscardObservations,
    ),
    crate::UpdateDecodeError,
> {
    let mut attrs = if buf.is_empty() {
        Vec::new()
    } else {
        Vec::with_capacity(ATTRIBUTE_VEC_CAPACITY)
    };
    let mut bgpls_discarded = 0_u32;
    let mut evpn_discarded = crate::evpn::EvpnNlriDiscardObservations::new();
    let mut malformed = Vec::new();
    // Per type code: `SEEN`, plus the causes already recorded. A peer can
    // repeat one type thousands of times in a single UPDATE; later repeats
    // are counted, not recorded, so they cost no allocation here or log
    // line in the caller.
    let mut seen = [0_u8; 256];
    let mut coalesced_duplicates = 0_u32;
    while !buf.is_empty() {
        let (flags, type_code, value) = match split_next_attribute_mp_aware(&mut buf) {
            Ok(split) => split,
            Err(error) => {
                let type_code = if buf.len() >= 2 { buf[1] } else { 0 };
                if matches!(
                    &error,
                    DecodeError::UpdateAttributeError {
                        subcode: update_subcode::OPTIONAL_ATTRIBUTE_ERROR,
                        ..
                    }
                ) {
                    return Err(crate::UpdateDecodeError {
                        error,
                        type_code: Some(type_code),
                    });
                }
                // RFC 7606 §4: framing overrun/underrun inside the attribute
                // section is treat-as-withdraw — the section boundaries (and
                // thus the NLRI field) were already fixed by the UPDATE
                // length fields. Nothing after this point can be parsed.
                malformed.push(MalformedAttribute {
                    type_code,
                    disposition: ErrorDisposition::TreatAsWithdraw,
                    error,
                });
                break;
            }
        };
        // RFC 9774 §3 prohibits AS_SET and AS_CONFED_SET in both AS_PATH
        // and AS4_PATH. Inspect the raw segment framing before duplicate
        // handling: a prohibited segment in a later duplicate must retain
        // treat-as-withdraw rather than being reduced to attribute-discard.
        let prohibited_segment = match type_code {
            attr_type::AS_PATH => prohibited_as_set(value, if four_octet_as { 4 } else { 2 }),
            attr_type::AS4_PATH => prohibited_as_set(value, 4),
            _ => None,
        };
        if let Some(segment_type) = prohibited_segment
            && first_report(&mut seen, type_code, REPORTED_AS_SET)
        {
            malformed.push(MalformedAttribute {
                type_code,
                disposition: ErrorDisposition::TreatAsWithdraw,
                error: DecodeError::ProhibitedAsSet {
                    segment_type,
                    data: attr_error_data(flags, type_code, value),
                },
            });
        }
        let as_path_zero = type_code == attr_type::AS_PATH
            && as_path_contains_zero(value, if four_octet_as { 4 } else { 2 });
        let duplicate = !first_report(&mut seen, type_code, SEEN);
        if duplicate {
            // RFC 7606 §3 (g): duplicate MP_REACH/MP_UNREACH is fatal.
            // A duplicate Community Container is treat-as-withdraw; other
            // duplicates keep the first occurrence and discard the rest.
            let duplicate_error = || DecodeError::UpdateAttributeError {
                subcode: update_subcode::MALFORMED_ATTRIBUTE_LIST,
                data: vec![],
                detail: format!("duplicate attribute type {type_code}"),
            };
            if matches!(
                type_code,
                attr_type::MP_REACH_NLRI | attr_type::MP_UNREACH_NLRI
            ) {
                return Err(crate::UpdateDecodeError {
                    error: duplicate_error(),
                    type_code: Some(type_code),
                });
            }
            // RFC 7607: a later AS_PATH containing AS 0 still contributes
            // treat-as-withdraw before RFC 7606 discards the duplicate.
            if as_path_zero && first_report(&mut seen, type_code, REPORTED_AS_ZERO) {
                malformed.push(MalformedAttribute {
                    type_code,
                    disposition: ErrorDisposition::TreatAsWithdraw,
                    error: DecodeError::UpdateAttributeError {
                        subcode: update_subcode::MALFORMED_AS_PATH,
                        data: attr_error_data(flags, type_code, value),
                        detail: AS_PATH_ZERO_DETAIL.to_string(),
                    },
                });
            }
            // Every repeat has the same disposition, so one record carries
            // the §3 (h) outcome for all of them.
            if first_report(&mut seen, type_code, REPORTED_DUPLICATE) {
                malformed.push(MalformedAttribute {
                    type_code,
                    disposition: if type_code == attr_type::COMMUNITY_CONTAINER {
                        ErrorDisposition::TreatAsWithdraw
                    } else {
                        ErrorDisposition::AttributeDiscard
                    },
                    error: duplicate_error(),
                });
            } else {
                coalesced_duplicates = coalesced_duplicates.saturating_add(1);
            }
            continue;
        }
        if is_unknown_optional_non_transitive(flags, type_code) {
            continue;
        }
        // RFC 7606 §7.6/§7.7 length checks, classified attribute-discard
        // before `decode_attribute_value` (whose length errors the legacy
        // decoder surfaces as `DecodeError`). The attribute-discard
        // shortcut applies only when the flags are correct: a flag conflict
        // must fall through to decode_attribute_value, whose flags error is
        // classified treat-as-withdraw below (§3 (c) — the stronger action
        // wins per §3 (h)).
        let flags_ok = registered_flags(type_code).is_none_or(|registered| {
            (flags & (attr_flags::OPTIONAL | attr_flags::TRANSITIVE)) == registered.flags
        });
        let expected_aggregator_len = if four_octet_as { 8 } else { 6 };
        let bad_aggregate_len = flags_ok
            && match type_code {
                attr_type::ATOMIC_AGGREGATE => !value.is_empty(),
                attr_type::AGGREGATOR => value.len() != expected_aggregator_len,
                _ => false,
            };
        if bad_aggregate_len {
            malformed.push(MalformedAttribute {
                type_code,
                disposition: ErrorDisposition::AttributeDiscard,
                error: DecodeError::UpdateAttributeError {
                    subcode: update_subcode::ATTRIBUTE_LENGTH_ERROR,
                    data: attr_error_data(flags, type_code, value),
                    detail: format!("attribute type {type_code} length {}", value.len()),
                },
            });
            continue;
        }
        let mut zero_mac_type2 = 0_u32;
        match decode_attribute_value(
            flags,
            type_code,
            value,
            four_octet_as,
            add_path_families,
            &mut bgpls_discarded,
            &mut evpn_discarded,
            Some(&mut zero_mac_type2),
        ) {
            Ok(attr) => {
                // RFC 9251 §9.7: canonical SMET keys remain extractable
                // when announcement flags are invalid, as do zero-ESI Type 4
                // keys (RFC 7432 §8.1.1) and Type 5 routes with both
                // Overlay Indexes set (RFC 9136 §3.2). Retain all NLRI for
                // RFC 7606 UPDATE-wide treat-as-withdraw, including valid
                // siblings. MP_UNREACH deliberately bypasses these checks.
                //
                // RFC 9135 §9.1.1: a Type 2 with MAC Address Length 0 is
                // treat-as-withdraw. The decoder dropped it from MP_REACH and
                // MP_UNREACH alike: its RFC 7432 §7.2 key is not the 48-bit
                // route's and is never stored, so withdrawing it must not
                // touch the 48-bit route for the same MAC. In MP_UNREACH it
                // withdraws nothing.
                if let PathAttribute::MpReachNlri(mp) = &attr
                    && let Err(error) = if zero_mac_type2 > 0 {
                        Err(DecodeError::MalformedField {
                            message_type: "UPDATE",
                            detail: "EVPN Type 2 MAC Address Length 0 (RFC 9135 §9.1.1)".into(),
                        })
                    } else {
                        crate::evpn::validate_evpn_announcements(&mp.evpn_announced)
                    }
                {
                    malformed.push(MalformedAttribute {
                        type_code,
                        disposition: ErrorDisposition::TreatAsWithdraw,
                        error,
                    });
                }
                attrs.push(attr);
            }
            Err(error) => {
                // The raw occurrence was already classified above. Preserve
                // independent framing/AS-zero errors, but not a second report
                // of the same prohibited segment from semantic decoding.
                if prohibited_segment.is_some()
                    && matches!(error, DecodeError::ProhibitedAsSet { .. })
                {
                    continue;
                }
                // RFC 7606 §3 (c): an Optional/Transitive flag conflict is
                // treat-as-withdraw for every attribute — the §7.6/§7.7
                // attribute-discard covers length malformations only. A
                // Partial-only conflict retains the §7.9/§7.10 neighbor-
                // specific disposition for ORIGINATOR_ID/CLUSTER_LIST or
                // attribute-discard for BGP-LS (RFC 9552 §8.2.2).
                // max() keeps MP_REACH/MP_UNREACH at session-reset (§5.3
                // lists inconsistent flags among what makes the MP attribute
                // itself incorrect).
                let mut disposition = malformed_attr_disposition(type_code, is_ibgp);
                if matches!(error, DecodeError::MalformedSrv6ServiceTlv { .. }) {
                    // RFC 9252 §7 overrides only recognized SRv6 Service
                    // framing errors, not RFC 8669's generic type-40 default.
                    disposition = disposition.max(ErrorDisposition::TreatAsWithdraw);
                }
                let received_class = flags & (attr_flags::OPTIONAL | attr_flags::TRANSITIVE);
                let partial_only_discard_eligible = matches!(
                    type_code,
                    attr_type::ORIGINATOR_ID | attr_type::CLUSTER_LIST | attr_type::BGP_LS
                ) && received_class == attr_flags::OPTIONAL
                    && flags & attr_flags::PARTIAL != 0;
                if type_code == attr_type::AIGP && (flags & attr_flags::TRANSITIVE) != 0 {
                    // RFC 7311 §3.2 is more specific than RFC 7606 §3(c):
                    // an AIGP attribute with Transitive set is discarded.
                    disposition = ErrorDisposition::AttributeDiscard;
                } else if matches!(
                    &error,
                    DecodeError::UpdateAttributeError { subcode, .. }
                        if *subcode == update_subcode::ATTRIBUTE_FLAGS_ERROR
                ) && !partial_only_discard_eligible
                {
                    disposition = disposition.max(ErrorDisposition::TreatAsWithdraw);
                }
                if disposition == ErrorDisposition::SessionReset {
                    return Err(crate::UpdateDecodeError {
                        error,
                        type_code: Some(type_code),
                    });
                }
                // The first AS_PATH's own decode recorded its AS 0 cause, so a
                // repeat must not record a second one. Only an AS 0 error
                // counts: a flags or framing error recorded instead leaves a
                // later AS 0 copy to report it.
                if as_path_zero && error.to_string().contains(AS_PATH_ZERO_DETAIL) {
                    first_report(&mut seen, type_code, REPORTED_AS_ZERO);
                }
                malformed.push(MalformedAttribute {
                    type_code,
                    disposition,
                    error,
                });
            }
        }
    }
    // RFC 9136 §3.2 Type 5 Router's MAC rules: the Router's MAC Extended
    // Community may follow MP_REACH_NLRI, so check once every attribute is
    // decoded. Like
    // the per-attribute EVPN checks above, the routes stay extractable for
    // the UPDATE-wide withdrawal; skip if MP_REACH is already reported.
    if !malformed
        .iter()
        .any(|m| m.type_code == attr_type::MP_REACH_NLRI)
        && let Some(PathAttribute::MpReachNlri(mp)) = attrs
            .iter()
            .find(|attr| matches!(attr, PathAttribute::MpReachNlri(_)))
        && let Err(error) = crate::evpn::validate_type5_router_mac(
            &mp.evpn_announced,
            attrs
                .iter()
                .find_map(PathAttribute::extended_communities)
                .unwrap_or_default(),
        )
    {
        malformed.push(MalformedAttribute {
            type_code: attr_type::MP_REACH_NLRI,
            disposition: ErrorDisposition::TreatAsWithdraw,
            error,
        });
    }
    malformed.extend(
        normalize_as4_attributes(&mut attrs, four_octet_as, true)
            .into_iter()
            // Every raw AS4_PATH occurrence was inspected above, including
            // duplicates; normalization must not report its set again.
            .filter(|cause| !matches!(cause.error, DecodeError::ProhibitedAsSet { .. })),
    );
    Ok((
        RevisedAttributeDecode {
            attributes: attrs,
            bgpls_nlri_discarded: bgpls_discarded,
            malformed,
            coalesced_duplicates,
        },
        evpn_discarded,
    ))
}

/// RFC 7607 AS 0 diagnostic shared by every `AS_PATH` decode path.
const AS_PATH_ZERO_DETAIL: &str = "RFC 7607 prohibits AS 0 in AS_PATH";

const SEEN: u8 = 1;
const REPORTED_DUPLICATE: u8 = 1 << 1;
const REPORTED_AS_SET: u8 = 1 << 2;
const REPORTED_AS_ZERO: u8 = 1 << 3;

/// Set `bit` for `type_code`; true only the first time.
fn first_report(seen: &mut [u8; 256], type_code: u8, bit: u8) -> bool {
    let slot = &mut seen[usize::from(type_code)];
    let first = *slot & bit == 0;
    *slot |= bit;
    first
}

/// RFC 4271 section 5 requires unrecognized optional non-transitive
/// attributes to be quietly ignored rather than stored or propagated.
fn is_unknown_optional_non_transitive(flags: u8, type_code: u8) -> bool {
    let class = flags & (attr_flags::OPTIONAL | attr_flags::TRANSITIVE | attr_flags::PARTIAL);
    if is_assigned_unsupported_optional_non_transitive(type_code) {
        return class == attr_flags::OPTIONAL;
    }
    match registered_flags(type_code) {
        Some(_) => false,
        None => (flags & attr_flags::OPTIONAL) != 0 && (flags & attr_flags::TRANSITIVE) == 0,
    }
}

fn is_assigned_unsupported_optional_non_transitive(type_code: u8) -> bool {
    matches!(
        registered_flags(type_code),
        Some(RegisteredFlags {
            flags: attr_flags::OPTIONAL,
            payload_unsupported: true,
            ..
        })
    )
}

/// Registry-known class for assigned attributes whose payload semantics are
/// intentionally unsupported. Keeping this separate from `expected_flags`
/// prevents registry recognition from becoming a typed-codec support claim.
fn assigned_unsupported_flags(type_code: u8) -> Option<u8> {
    match type_code {
        attr_type::TRAFFIC_ENGINEERING
        | attr_type::AIGP
        | attr_type::BGPSEC_PATH
        | attr_type::EDGE_METADATA => Some(attr_flags::OPTIONAL),
        attr_type::TUNNEL_ENCAPSULATION
        | attr_type::PE_DISTINGUISHER_LABELS
        | attr_type::COMMUNITY_CONTAINER
        | attr_type::DOMAIN_PATH
        | attr_type::SFP
        | attr_type::BFD_DISCRIMINATOR
        | attr_type::NHC
        | attr_type::PREFIX_SID
        | attr_type::BIER
        | attr_type::ATTR_SET => Some(attr_flags::OPTIONAL | attr_flags::TRANSITIVE),
        _ => None,
    }
}

#[derive(Clone, Copy)]
struct RegisteredFlags {
    flags: u8,
    payload_unsupported: bool,
    partial_must_clear: bool,
}

fn registered_flags(type_code: u8) -> Option<RegisteredFlags> {
    expected_flags(type_code)
        .map(|flags| RegisteredFlags {
            flags,
            payload_unsupported: false,
            partial_must_clear: false,
        })
        .or_else(|| {
            assigned_unsupported_flags(type_code).map(|flags| RegisteredFlags {
                flags,
                payload_unsupported: true,
                partial_must_clear: flags == attr_flags::OPTIONAL,
            })
        })
}

/// Consume RFC 6793 compatibility attributes and leave one canonical path and
/// aggregator representation. Both decode entry points call this function so
/// BMP/MRT readers and live RFC 7606 processing see identical route semantics.
fn normalize_as4_attributes(
    attrs: &mut Vec<PathAttribute>,
    four_octet_as: bool,
    observe_new_to_new_discard: bool,
) -> Vec<MalformedAttribute> {
    let mut as4_path = None;
    let mut as4_aggregator = None;
    let mut malformed = Vec::new();

    attrs.retain(|attr| {
        let PathAttribute::Unknown(raw) = attr else {
            return true;
        };
        let slot = match raw.type_code {
            attr_type::AS4_PATH => &mut as4_path,
            attr_type::AS4_AGGREGATOR => &mut as4_aggregator,
            _ => return true,
        };
        if slot.is_some() {
            malformed.push(MalformedAttribute {
                type_code: raw.type_code,
                disposition: ErrorDisposition::AttributeDiscard,
                error: DecodeError::UpdateAttributeError {
                    subcode: update_subcode::MALFORMED_ATTRIBUTE_LIST,
                    data: vec![],
                    detail: format!("duplicate attribute type {}", raw.type_code),
                },
            });
        } else {
            *slot = Some(raw.clone());
        }
        false
    });

    let decoded_as4_path = as4_path.and_then(|raw| match decode_as4_path(&raw) {
        Ok((path, confed_sequence_removed)) => {
            if confed_sequence_removed && observe_new_to_new_discard {
                malformed.push(as4_confed_sequence_removed(&raw));
            }
            if four_octet_as && observe_new_to_new_discard {
                malformed.push(new_to_new_discard(&raw));
            }
            Some(path)
        }
        Err(error) => {
            malformed.push(MalformedAttribute {
                type_code: attr_type::AS4_PATH,
                disposition: ErrorDisposition::AttributeDiscard,
                error,
            });
            None
        }
    });
    let decoded_as4_aggregator = as4_aggregator.and_then(|raw| match decode_as4_aggregator(&raw) {
        Ok(aggregator) => {
            if four_octet_as && observe_new_to_new_discard {
                malformed.push(new_to_new_discard(&raw));
            }
            Some(aggregator)
        }
        Err(error) => {
            malformed.push(MalformedAttribute {
                type_code: attr_type::AS4_AGGREGATOR,
                disposition: ErrorDisposition::AttributeDiscard,
                error,
            });
            None
        }
    });

    if !four_octet_as {
        let ordinary_non_trans_aggregator = attrs.iter().any(|attr| {
            matches!(
                attr,
                PathAttribute::Aggregator(aggregator)
                    if aggregator.asn != u32::from(crate::constants::AS_TRANS)
            )
        });
        // RFC 6793 section 4.2.3: when valid AGGREGATOR and AS4_AGGREGATOR
        // are both present but the ordinary ASN is not AS_TRANS, both AS4
        // compatibility attributes are ignored as an inconsistent pair.
        let ignore_as4_pair = ordinary_non_trans_aggregator && decoded_as4_aggregator.is_some();
        if !ignore_as4_pair {
            if let Some(path) = decoded_as4_path {
                reconstruct_as_path(attrs, &path);
            }
            if let Some(aggregator) = decoded_as4_aggregator {
                reconstruct_aggregator(attrs, aggregator);
            }
        }
    }
    malformed
}

fn new_to_new_discard(raw: &RawAttribute) -> MalformedAttribute {
    MalformedAttribute {
        type_code: raw.type_code,
        disposition: ErrorDisposition::AttributeDiscard,
        error: DecodeError::UpdateAttributeError {
            subcode: update_subcode::OPTIONAL_ATTRIBUTE_ERROR,
            data: attr_error_data(raw.flags, raw.type_code, &raw.data),
            detail: format!(
                "attribute type {} received from a four-octet-AS peer and discarded per RFC 6793",
                raw.type_code
            ),
        },
    }
}

fn as4_confed_sequence_removed(raw: &RawAttribute) -> MalformedAttribute {
    MalformedAttribute {
        type_code: attr_type::AS4_PATH,
        disposition: ErrorDisposition::AttributeDiscard,
        error: DecodeError::UpdateAttributeError {
            subcode: update_subcode::OPTIONAL_ATTRIBUTE_ERROR,
            data: attr_error_data(raw.flags, raw.type_code, &raw.data),
            detail: "AS_CONFED_SEQUENCE removed from AS4_PATH per RFC 6793".to_string(),
        },
    }
}

fn decode_as4_path(raw: &RawAttribute) -> Result<(AsPath, bool), DecodeError> {
    let malformed = |detail: String| DecodeError::UpdateAttributeError {
        subcode: update_subcode::MALFORMED_AS_PATH,
        data: attr_error_data(raw.flags, raw.type_code, &raw.data),
        detail,
    };
    if raw.data.len() < 6 || !raw.data.len().is_multiple_of(2) {
        return Err(malformed(format!(
            "AS4_PATH length {} (expected an even value of at least 6)",
            raw.data.len()
        )));
    }
    let mut value = raw.data.as_ref();
    let mut segments = Vec::new();
    let mut confed_sequence_removed = false;
    let mut prohibited_segment = None;
    while !value.is_empty() {
        if value.len() < 2 {
            return Err(malformed("truncated AS4_PATH segment header".to_string()));
        }
        let segment_type = value[0];
        let count = usize::from(value[1]);
        value = &value[2..];
        if count == 0 {
            return Err(malformed("zero-length AS4_PATH segment".to_string()));
        }
        let needed = count
            .checked_mul(4)
            .ok_or_else(|| malformed("AS4_PATH segment length overflow".to_string()))?;
        if value.len() < needed {
            return Err(malformed(format!(
                "AS4_PATH segment truncated: need {needed} bytes, have {}",
                value.len()
            )));
        }
        let (chunks, []) = value[..needed].as_chunks::<4>() else {
            return Err(malformed(
                "AS4_PATH segment length is not a multiple of 4".to_string(),
            ));
        };
        let asns: Vec<u32> = chunks
            .iter()
            .map(|asn| u32::from_be_bytes([asn[0], asn[1], asn[2], asn[3]]))
            .collect();
        if asns.contains(&0) {
            return Err(malformed("RFC 7607 prohibits AS 0 in AS4_PATH".to_string()));
        }
        value = &value[needed..];
        match segment_type {
            1 | 4 => {
                prohibited_segment.get_or_insert(segment_type);
            }
            2 => segments.push(AsPathSegment::AsSequence(asns)),
            // RFC 6793 requires AS_CONFED_SEQUENCE to be removed from the
            // compatibility path before reconstruction.
            3 => confed_sequence_removed = true,
            _ => {
                return Err(malformed(format!(
                    "unknown AS4_PATH segment type {segment_type}"
                )));
            }
        }
    }
    if let Some(segment_type) = prohibited_segment {
        return Err(DecodeError::ProhibitedAsSet {
            segment_type,
            data: attr_error_data(raw.flags, raw.type_code, &raw.data),
        });
    }
    Ok((AsPath { segments }, confed_sequence_removed))
}

fn decode_as4_aggregator(raw: &RawAttribute) -> Result<Aggregator, DecodeError> {
    if raw.data.len() != 8 {
        return Err(DecodeError::UpdateAttributeError {
            subcode: update_subcode::ATTRIBUTE_LENGTH_ERROR,
            data: attr_error_data(raw.flags, raw.type_code, &raw.data),
            detail: format!("AS4_AGGREGATOR length {} (expected 8)", raw.data.len()),
        });
    }
    let asn = u32::from_be_bytes([raw.data[0], raw.data[1], raw.data[2], raw.data[3]]);
    if asn == 0 {
        return Err(DecodeError::UpdateAttributeError {
            subcode: update_subcode::OPTIONAL_ATTRIBUTE_ERROR,
            data: attr_error_data(raw.flags, raw.type_code, &raw.data),
            detail: "RFC 7607 prohibits AS 0 in AS4_AGGREGATOR".to_string(),
        });
    }
    Ok(Aggregator {
        asn,
        router_id: Ipv4Addr::new(raw.data[4], raw.data[5], raw.data[6], raw.data[7]),
        partial: raw.flags & attr_flags::PARTIAL != 0,
    })
}

fn reconstruct_as_path(attrs: &mut [PathAttribute], as4_path: &AsPath) {
    let Some(PathAttribute::AsPath(as_path)) = attrs
        .iter_mut()
        .find(|attr| matches!(attr, PathAttribute::AsPath(_)))
    else {
        return;
    };
    let old_count = as_path.len();
    let as4_count = as4_path.len();
    if old_count < as4_count {
        return;
    }

    let mut keep = old_count - as4_count;
    let mut reconstructed = Vec::new();
    for segment in &as_path.segments {
        if keep == 0 {
            break;
        }
        match segment {
            AsPathSegment::AsSet(asns) => {
                // RFC 4271 path length counts an AS_SET as one regardless of
                // member count. Retaining that one position retains the
                // complete unordered set.
                reconstructed.push(AsPathSegment::AsSet(asns.clone()));
                keep -= 1;
            }
            AsPathSegment::AsSequence(asns) => {
                let take = keep.min(asns.len());
                if take != 0 {
                    reconstructed.push(AsPathSegment::AsSequence(asns[..take].to_vec()));
                }
                keep -= take;
            }
        }
    }
    for segment in &as4_path.segments {
        match (reconstructed.last_mut(), segment) {
            (Some(AsPathSegment::AsSequence(previous)), AsPathSegment::AsSequence(asns)) => {
                previous.extend(asns);
            }
            _ => reconstructed.push(segment.clone()),
        }
    }
    as_path.segments = reconstructed;
}

fn reconstruct_aggregator(attrs: &mut Vec<PathAttribute>, as4_aggregator: Aggregator) {
    let aggregator = attrs
        .iter_mut()
        .find(|attr| matches!(attr, PathAttribute::Aggregator(_)));
    match aggregator {
        Some(PathAttribute::Aggregator(current))
            if current.asn == u32::from(crate::constants::AS_TRANS) =>
        {
            *current = as4_aggregator;
        }
        Some(_) => {}
        None => attrs.push(PathAttribute::Aggregator(as4_aggregator)),
    }
}

/// Return the first RFC 9774-prohibited set segment in a raw AS path.
fn prohibited_as_set(mut value: &[u8], asn_width: usize) -> Option<u8> {
    while value.len() >= 2 {
        let segment_type = value[0];
        let count = usize::from(value[1]);
        if count == 0 || !matches!(segment_type, 1..=4) {
            return None;
        }
        let segment_len = count.checked_mul(asn_width)?;
        let next = value.get(2_usize.checked_add(segment_len)?..)?;
        if matches!(segment_type, 1 | 4) {
            return Some(segment_type);
        }
        value = next;
    }
    None
}

/// Return whether a structurally complete AS path contains AS 0.
fn as_path_contains_zero(mut value: &[u8], asn_width: usize) -> bool {
    while value.len() >= 2 {
        let count = usize::from(value[1]);
        let Some(segment_len) = count.checked_mul(asn_width) else {
            return false;
        };
        let Some(segment) = value.get(2..2 + segment_len) else {
            return false;
        };
        if segment
            .chunks_exact(asn_width)
            .any(|asn| asn.iter().all(|byte| *byte == 0))
        {
            return true;
        }
        value = &value[2 + segment_len..];
    }
    false
}
/// Decode a single attribute value given its flags, type code, and raw bytes.
#[expect(
    clippy::too_many_lines,
    reason = "single attribute decoder keeps type-specific validation and error mapping together"
)]
#[expect(
    clippy::too_many_arguments,
    reason = "MP NLRI observation out-parameters are threaded to the per-family decoders"
)]
fn decode_attribute_value(
    flags: u8,
    type_code: u8,
    value: &[u8],
    four_octet_as: bool,
    add_path_families: &[(Afi, Safi)],
    bgpls_discarded: &mut u32,
    evpn_discarded: &mut crate::evpn::EvpnNlriDiscardObservations,
    evpn_zero_mac_type2: Option<&mut u32>,
) -> Result<PathAttribute, DecodeError> {
    // Validate the required flags for known attribute types (RFC 4271 §6.3).
    // RFC 4271 §4.3 requires Partial=0 for optional non-transitive
    // attributes. Enforce that bit for all recognized attributes in that
    // class. The revised decoder maps MED to treat-as-withdraw,
    // ORIGINATOR_ID/CLUSTER_LIST by neighbor type, and keeps
    // MP_REACH_NLRI/MP_UNREACH_NLRI on their existing fatal path.
    let flags_mask = attr_flags::OPTIONAL
        | attr_flags::TRANSITIVE
        | if matches!(
            type_code,
            attr_type::MULTI_EXIT_DISC
                | attr_type::ORIGINATOR_ID
                | attr_type::CLUSTER_LIST
                | attr_type::MP_REACH_NLRI
                | attr_type::MP_UNREACH_NLRI
                | attr_type::BGP_LS
        ) || registered_flags(type_code)
            .is_some_and(|registered| registered.partial_must_clear)
        {
            attr_flags::PARTIAL
        } else {
            0
        };
    if let Some(registered) = registered_flags(type_code)
        && (flags & flags_mask) != registered.flags
    {
        return Err(DecodeError::UpdateAttributeError {
            subcode: update_subcode::ATTRIBUTE_FLAGS_ERROR,
            data: attr_error_data(flags, type_code, value),
            detail: format!(
                "type {} flags {:#04x} (expected {:#04x})",
                type_code,
                flags & flags_mask,
                registered.flags
            ),
        });
    }
    crate::assigned_attributes::validate(type_code, value).map_err(|error| match error {
        crate::assigned_attributes::FramingError::Generic(detail) => {
            DecodeError::UpdateAttributeError {
                subcode: update_subcode::ATTRIBUTE_LENGTH_ERROR,
                data: attr_error_data(flags, type_code, value),
                detail: format!("attribute type {type_code}: {detail}"),
            }
        }
        crate::assigned_attributes::FramingError::Srv6Service(detail) => {
            DecodeError::MalformedSrv6ServiceTlv {
                data: attr_error_data(flags, type_code, value),
                detail: detail.to_owned(),
            }
        }
    })?;
    match type_code {
        attr_type::ORIGIN => {
            if value.len() != 1 {
                return Err(DecodeError::UpdateAttributeError {
                    subcode: update_subcode::ATTRIBUTE_LENGTH_ERROR,
                    data: attr_error_data(flags, type_code, value),
                    detail: format!("ORIGIN length {} (expected 1)", value.len()),
                });
            }
            match Origin::from_u8(value[0]) {
                Some(origin) => Ok(PathAttribute::Origin(origin)),
                None => Err(DecodeError::UpdateAttributeError {
                    subcode: update_subcode::INVALID_ORIGIN,
                    data: attr_error_data(flags, type_code, value),
                    detail: format!("invalid ORIGIN value {}", value[0]),
                }),
            }
        }
        attr_type::AS_PATH => {
            let segments = decode_as_path(value, four_octet_as).map_err(|error| match error {
                DecodeError::ProhibitedAsSet { segment_type, .. } => DecodeError::ProhibitedAsSet {
                    segment_type,
                    data: attr_error_data(flags, type_code, value),
                },
                error => DecodeError::UpdateAttributeError {
                    subcode: update_subcode::MALFORMED_AS_PATH,
                    data: attr_error_data(flags, type_code, value),
                    detail: error.to_string(),
                },
            })?;
            if segments.iter().any(|segment| match segment {
                AsPathSegment::AsSequence(asns) | AsPathSegment::AsSet(asns) => asns.contains(&0),
            }) {
                return Err(DecodeError::UpdateAttributeError {
                    subcode: update_subcode::MALFORMED_AS_PATH,
                    data: attr_error_data(flags, type_code, value),
                    detail: AS_PATH_ZERO_DETAIL.to_string(),
                });
            }
            Ok(PathAttribute::AsPath(AsPath { segments }))
        }
        attr_type::AGGREGATOR => {
            let expected_len = if four_octet_as { 8 } else { 6 };
            if value.len() != expected_len {
                return Err(DecodeError::UpdateAttributeError {
                    subcode: update_subcode::ATTRIBUTE_LENGTH_ERROR,
                    data: attr_error_data(flags, type_code, value),
                    detail: format!(
                        "AGGREGATOR length {} (expected {expected_len})",
                        value.len()
                    ),
                });
            }
            let (asn, router_id) = if four_octet_as {
                (
                    u32::from_be_bytes([value[0], value[1], value[2], value[3]]),
                    Ipv4Addr::new(value[4], value[5], value[6], value[7]),
                )
            } else {
                (
                    u32::from(u16::from_be_bytes([value[0], value[1]])),
                    Ipv4Addr::new(value[2], value[3], value[4], value[5]),
                )
            };
            if asn == 0 {
                return Err(DecodeError::UpdateAttributeError {
                    subcode: update_subcode::OPTIONAL_ATTRIBUTE_ERROR,
                    data: attr_error_data(flags, type_code, value),
                    detail: "RFC 7607 prohibits AS 0 in AGGREGATOR".to_string(),
                });
            }
            Ok(PathAttribute::Aggregator(Aggregator {
                asn,
                router_id,
                partial: flags & attr_flags::PARTIAL != 0,
            }))
        }
        attr_type::NEXT_HOP => {
            if value.len() != 4 {
                return Err(DecodeError::UpdateAttributeError {
                    subcode: update_subcode::ATTRIBUTE_LENGTH_ERROR,
                    data: attr_error_data(flags, type_code, value),
                    detail: format!("NEXT_HOP length {} (expected 4)", value.len()),
                });
            }
            let addr = Ipv4Addr::new(value[0], value[1], value[2], value[3]);
            Ok(PathAttribute::NextHop(addr))
        }
        attr_type::MULTI_EXIT_DISC => {
            if value.len() != 4 {
                return Err(DecodeError::UpdateAttributeError {
                    subcode: update_subcode::ATTRIBUTE_LENGTH_ERROR,
                    data: attr_error_data(flags, type_code, value),
                    detail: format!("MED length {} (expected 4)", value.len()),
                });
            }
            let med = u32::from_be_bytes([value[0], value[1], value[2], value[3]]);
            Ok(PathAttribute::Med(med))
        }
        attr_type::LOCAL_PREF => {
            if value.len() != 4 {
                return Err(DecodeError::UpdateAttributeError {
                    subcode: update_subcode::ATTRIBUTE_LENGTH_ERROR,
                    data: attr_error_data(flags, type_code, value),
                    detail: format!("LOCAL_PREF length {} (expected 4)", value.len()),
                });
            }
            let lp = u32::from_be_bytes([value[0], value[1], value[2], value[3]]);
            Ok(PathAttribute::LocalPref(lp))
        }
        attr_type::COMMUNITIES => {
            // RFC 7606 §7.8: the length must be a NON-ZERO multiple of 4.
            let chunks = match value.as_chunks::<4>() {
                (chunks, []) if !chunks.is_empty() => chunks,
                _ => {
                    return Err(DecodeError::UpdateAttributeError {
                        subcode: update_subcode::ATTRIBUTE_LENGTH_ERROR,
                        data: attr_error_data(flags, type_code, value),
                        detail: format!(
                            "COMMUNITIES length {} not a non-zero multiple of 4",
                            value.len()
                        ),
                    });
                }
            };
            let communities = chunks
                .iter()
                .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]))
                .collect();
            if flags & attr_flags::PARTIAL != 0 {
                Ok(PathAttribute::CommunitiesPartial(communities))
            } else {
                Ok(PathAttribute::Communities(communities))
            }
        }
        attr_type::EXTENDED_COMMUNITIES => {
            // RFC 7606 §7.14: the length must be a NON-ZERO multiple of 8.
            let chunks = match value.as_chunks::<8>() {
                (chunks, []) if !chunks.is_empty() => chunks,
                _ => {
                    return Err(DecodeError::UpdateAttributeError {
                        subcode: update_subcode::ATTRIBUTE_LENGTH_ERROR,
                        data: attr_error_data(flags, type_code, value),
                        detail: format!(
                            "EXTENDED_COMMUNITIES length {} not a non-zero multiple of 8",
                            value.len()
                        ),
                    });
                }
            };
            let communities = chunks
                .iter()
                .map(|c| {
                    ExtendedCommunity::new(u64::from_be_bytes([
                        c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7],
                    ]))
                })
                .collect();
            if flags & attr_flags::PARTIAL != 0 {
                Ok(PathAttribute::ExtendedCommunitiesPartial(communities))
            } else {
                Ok(PathAttribute::ExtendedCommunities(communities))
            }
        }
        attr_type::IPV6_ADDRESS_SPECIFIC_EXTENDED_COMMUNITY => {
            let chunks = match value.as_chunks::<20>() {
                (chunks, []) if !chunks.is_empty() => chunks,
                _ => {
                    return Err(DecodeError::UpdateAttributeError {
                        subcode: update_subcode::ATTRIBUTE_LENGTH_ERROR,
                        data: attr_error_data(flags, type_code, value),
                        detail: format!(
                            "IPv6 extended communities length {} not a non-zero multiple of 20",
                            value.len()
                        ),
                    });
                }
            };
            let communities = chunks
                .iter()
                .copied()
                .map(Ipv6ExtendedCommunity::new)
                .collect();
            if flags & attr_flags::PARTIAL != 0 {
                Ok(PathAttribute::Ipv6ExtendedCommunitiesPartial(communities))
            } else {
                Ok(PathAttribute::Ipv6ExtendedCommunities(communities))
            }
        }
        attr_type::ORIGINATOR_ID => {
            if value.len() != 4 {
                return Err(DecodeError::UpdateAttributeError {
                    subcode: update_subcode::ATTRIBUTE_LENGTH_ERROR,
                    data: attr_error_data(flags, type_code, value),
                    detail: format!("ORIGINATOR_ID length {} (expected 4)", value.len()),
                });
            }
            let addr = Ipv4Addr::new(value[0], value[1], value[2], value[3]);
            Ok(PathAttribute::OriginatorId(addr))
        }
        attr_type::CLUSTER_LIST => {
            let (chunks, remainder) = value.as_chunks::<4>();
            if chunks.is_empty() || !remainder.is_empty() {
                return Err(DecodeError::UpdateAttributeError {
                    subcode: update_subcode::ATTRIBUTE_LENGTH_ERROR,
                    data: attr_error_data(flags, type_code, value),
                    detail: format!(
                        "CLUSTER_LIST length {} invalid (must be a non-zero multiple of 4)",
                        value.len()
                    ),
                });
            }
            let ids = chunks
                .iter()
                .map(|c| Ipv4Addr::new(c[0], c[1], c[2], c[3]))
                .collect();
            Ok(PathAttribute::ClusterList(ids))
        }
        attr_type::LARGE_COMMUNITIES => {
            let chunks = match value.as_chunks::<12>() {
                (chunks, []) if !chunks.is_empty() => chunks,
                _ => {
                    return Err(DecodeError::UpdateAttributeError {
                        subcode: update_subcode::ATTRIBUTE_LENGTH_ERROR,
                        data: attr_error_data(flags, type_code, value),
                        detail: format!(
                            "LARGE_COMMUNITIES length {} invalid (must be non-zero multiple of 12)",
                            value.len()
                        ),
                    });
                }
            };
            let mut communities: Vec<LargeCommunity> = chunks
                .iter()
                .map(|c| {
                    LargeCommunity::new(
                        u32::from_be_bytes([c[0], c[1], c[2], c[3]]),
                        u32::from_be_bytes([c[4], c[5], c[6], c[7]]),
                        u32::from_be_bytes([c[8], c[9], c[10], c[11]]),
                    )
                })
                .collect();
            dedup_large_communities(&mut communities);
            if flags & attr_flags::PARTIAL != 0 {
                Ok(PathAttribute::LargeCommunitiesPartial(communities))
            } else {
                Ok(PathAttribute::LargeCommunities(communities))
            }
        }
        attr_type::MP_REACH_NLRI => {
            if value.len() < 5 {
                return Err(DecodeError::UpdateAttributeError {
                    subcode: update_subcode::ATTRIBUTE_LENGTH_ERROR,
                    data: attr_error_data(flags, type_code, value),
                    detail: format!("MP_REACH_NLRI length {} (minimum 5)", value.len()),
                });
            }
            decode_mp_reach_nlri(
                value,
                add_path_families,
                bgpls_discarded,
                evpn_discarded,
                evpn_zero_mac_type2,
            )
            .map_err(|error| DecodeError::UpdateAttributeError {
                subcode: update_subcode::OPTIONAL_ATTRIBUTE_ERROR,
                data: attr_error_data(flags, type_code, value),
                detail: error.to_string(),
            })
        }
        attr_type::MP_UNREACH_NLRI => {
            if value.len() < 3 {
                return Err(DecodeError::UpdateAttributeError {
                    subcode: update_subcode::ATTRIBUTE_LENGTH_ERROR,
                    data: attr_error_data(flags, type_code, value),
                    detail: format!("MP_UNREACH_NLRI length {} (minimum 3)", value.len()),
                });
            }
            decode_mp_unreach_nlri(
                value,
                add_path_families,
                bgpls_discarded,
                evpn_discarded,
                evpn_zero_mac_type2,
            )
            .map_err(|error| DecodeError::UpdateAttributeError {
                subcode: update_subcode::OPTIONAL_ATTRIBUTE_ERROR,
                data: attr_error_data(flags, type_code, value),
                detail: error.to_string(),
            })
        }
        attr_type::PMSI_TUNNEL => {
            let pmsi = crate::pmsi::PmsiTunnel::decode_update_attribute(value, flags, type_code)?;
            if flags & attr_flags::PARTIAL != 0 {
                Ok(PathAttribute::PmsiTunnelPartial(pmsi))
            } else {
                Ok(PathAttribute::PmsiTunnel(pmsi))
            }
        }
        attr_type::BGP_LS => {
            // RFC 9552 §8.2.2: an intact path-attribute boundary containing
            // malformed TLV framing discards the whole BGP-LS Attribute. Do
            // not validate fixed/variable value lengths or semantics here;
            // a BGP-LS propagator is explicitly forbidden from doing so.
            crate::bgpls::validate_bgpls_tlv_framing(value).map_err(|error| {
                DecodeError::UpdateAttributeError {
                    subcode: update_subcode::ATTRIBUTE_LENGTH_ERROR,
                    data: attr_error_data(flags, type_code, value),
                    detail: error.to_string(),
                }
            })?;
            Ok(PathAttribute::Unknown(RawAttribute {
                flags,
                type_code,
                data: Bytes::copy_from_slice(value),
            }))
        }
        attr_type::ONLY_TO_CUSTOMER => {
            // RFC 9234 §5 fixes the OTC value at one four-octet ASN. The
            // shared flags check above runs first, so a packet with both a
            // class and length error reports ATTRIBUTE_FLAGS_ERROR.
            if value.len() != 4 {
                return Err(DecodeError::UpdateAttributeError {
                    subcode: update_subcode::ATTRIBUTE_LENGTH_ERROR,
                    data: attr_error_data(flags, type_code, value),
                    detail: format!("ONLY_TO_CUSTOMER length {} (expected 4)", value.len()),
                });
            }
            let asn = u32::from_be_bytes([value[0], value[1], value[2], value[3]]);
            if flags & attr_flags::PARTIAL != 0 {
                Ok(PathAttribute::OnlyToCustomerPartial(asn))
            } else {
                Ok(PathAttribute::OnlyToCustomer(asn))
            }
        }
        attr_type::ATOMIC_AGGREGATE => {
            // RFC 4271 §5.1.6: zero-length. RFC 7606 §7.6: any other length
            // is malformed and the disposition is attribute-discard (the
            // revised decoder classifies this error via
            // `malformed_attr_disposition`; the legacy decoder surfaces it).
            if !value.is_empty() {
                return Err(DecodeError::UpdateAttributeError {
                    subcode: update_subcode::ATTRIBUTE_LENGTH_ERROR,
                    data: attr_error_data(flags, type_code, value),
                    detail: format!("ATOMIC_AGGREGATE length {} (expected 0)", value.len()),
                });
            }
            Ok(PathAttribute::AtomicAggregate)
        }
        // Correctly-classed assigned optional non-transitive attributes whose
        // payload semantics are unsupported are ignored, never retained.
        attr_type::TRAFFIC_ENGINEERING
        | attr_type::AIGP
        | attr_type::BGPSEC_PATH
        | attr_type::EDGE_METADATA => Err(DecodeError::UpdateAttributeError {
            subcode: update_subcode::OPTIONAL_ATTRIBUTE_ERROR,
            data: attr_error_data(flags, type_code, value),
            detail: format!(
                "assigned optional non-transitive attribute type {type_code} reached value decoding"
            ),
        }),
        // Any unknown type -> RawAttribute. AS4_PATH and AS4_AGGREGATOR are
        // kept raw only until the shared post-decode RFC 6793 normalizer
        // consumes them.
        _ => Ok(PathAttribute::Unknown(RawAttribute {
            flags,
            type_code,
            data: Bytes::copy_from_slice(value),
        })),
    }
}
/// Decode `MP_REACH_NLRI` (type 14) attribute value.
///
/// Wire layout (RFC 4760 §3):
///   AFI (2) | SAFI (1) | NH-Len (1) | Next Hop (variable) | Reserved (1) | NLRI (variable)
#[expect(
    clippy::too_many_lines,
    reason = "MP_REACH decoder keeps family dispatch and next-hop validation in one pass"
)]
fn decode_mp_reach_nlri(
    value: &[u8],
    add_path_families: &[(Afi, Safi)],
    bgpls_discarded: &mut u32,
    evpn_discarded: &mut crate::evpn::EvpnNlriDiscardObservations,
    evpn_zero_mac_type2: Option<&mut u32>,
) -> Result<PathAttribute, DecodeError> {
    if value.len() < 5 {
        return Err(DecodeError::MalformedField {
            message_type: "UPDATE",
            detail: format!("MP_REACH_NLRI too short: {} bytes", value.len()),
        });
    }
    let afi_raw = u16::from_be_bytes([value[0], value[1]]);
    let safi_raw = value[2];
    let nh_len = value[3] as usize;
    let afi = Afi::from_u16(afi_raw).ok_or_else(|| DecodeError::MalformedField {
        message_type: "UPDATE",
        detail: format!("MP_REACH_NLRI unsupported AFI {afi_raw}"),
    })?;
    let safi = Safi::from_u8(safi_raw).ok_or_else(|| DecodeError::MalformedField {
        message_type: "UPDATE",
        detail: format!("MP_REACH_NLRI unsupported SAFI {safi_raw}"),
    })?;
    let family = classify_mp_nlri_family(afi, safi)
        .ok_or_else(|| unsupported_mp_nlri_family("MP_REACH_NLRI", afi, safi))?;
    // 4 bytes for AFI+SAFI+NH-Len, then nh_len bytes, then 1 reserved byte
    if value.len() < 4 + nh_len + 1 {
        return Err(DecodeError::MalformedField {
            message_type: "UPDATE",
            detail: format!(
                "MP_REACH_NLRI truncated: NH-Len={nh_len}, have {} bytes total",
                value.len()
            ),
        });
    }
    let nh_bytes = &value[4..4 + nh_len];
    // RFC 8955 §4 and erratum 7654: a receiver ignores the MP_REACH next
    // hop field for FlowSpec whatever its length; export writes length 0.
    let mut link_local_next_hop: Option<Ipv6Addr> = None;
    let next_hop = match family {
        MpNlriFamily::FlowSpec | MpNlriFamily::VpnFlowSpec => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        MpNlriFamily::BgpLs => {
            let (nh, ll) = decode_bgpls_mp_next_hop(safi, nh_bytes, nh_len)?;
            link_local_next_hop = ll;
            nh
        }
        MpNlriFamily::Vpn => {
            let (nh, ll) = decode_vpn_mp_next_hop(afi, nh_bytes, nh_len)?;
            link_local_next_hop = ll;
            nh
        }
        // RFC 4684 §4 defines 4- and 16-byte RTC next hops. Reuse the Unicast
        // decoder, which also accepts 32-byte IPv6 global/link-local form.
        MpNlriFamily::Unicast | MpNlriFamily::Evpn | MpNlriFamily::Labeled | MpNlriFamily::Rtc => {
            match afi {
                Afi::Ipv4 => match nh_len {
                    4 => IpAddr::V4(Ipv4Addr::new(
                        nh_bytes[0],
                        nh_bytes[1],
                        nh_bytes[2],
                        nh_bytes[3],
                    )),
                    16 | 32 => {
                        let mut octets = [0u8; 16];
                        octets.copy_from_slice(&nh_bytes[..16]);
                        if nh_len == 32 {
                            let mut ll = [0u8; 16];
                            ll.copy_from_slice(&nh_bytes[16..32]);
                            link_local_next_hop = Some(Ipv6Addr::from(ll));
                        }
                        IpAddr::V6(Ipv6Addr::from(octets))
                    }
                    _ => {
                        return Err(DecodeError::MalformedField {
                            message_type: "UPDATE",
                            detail: format!(
                                "MP_REACH_NLRI IPv4 next-hop length {nh_len} (expected 4, 16, or 32)"
                            ),
                        });
                    }
                },
                Afi::Ipv6 => {
                    if nh_len != 16 && nh_len != 32 {
                        return Err(DecodeError::MalformedField {
                            message_type: "UPDATE",
                            detail: format!(
                                "MP_REACH_NLRI IPv6 next-hop length {nh_len} (expected 16 or 32)"
                            ),
                        });
                    }
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(&nh_bytes[..16]);
                    if nh_len == 32 {
                        let mut ll = [0u8; 16];
                        ll.copy_from_slice(&nh_bytes[16..32]);
                        link_local_next_hop = Some(Ipv6Addr::from(ll));
                    }
                    IpAddr::V6(Ipv6Addr::from(octets))
                }
                Afi::L2Vpn => match nh_len {
                    4 => IpAddr::V4(Ipv4Addr::new(
                        nh_bytes[0],
                        nh_bytes[1],
                        nh_bytes[2],
                        nh_bytes[3],
                    )),
                    16 => {
                        let mut octets = [0u8; 16];
                        octets.copy_from_slice(&nh_bytes[..16]);
                        IpAddr::V6(Ipv6Addr::from(octets))
                    }
                    _ => {
                        return Err(DecodeError::MalformedField {
                            message_type: "UPDATE",
                            detail: format!(
                                "MP_REACH_NLRI L2VPN next-hop length {nh_len} (expected 4 or 16)"
                            ),
                        });
                    }
                },
                Afi::BgpLs => return Err(unsupported_mp_nlri_family("MP_REACH_NLRI", afi, safi)),
            }
        }
    };
    // Skip reserved byte
    let nlri_start = 4 + nh_len + 1;
    let nlri_bytes = &value[nlri_start..];
    // FlowSpec (SAFI 133): NLRI is FlowSpec rules, not prefixes
    if family == MpNlriFamily::FlowSpec {
        let flowspec_rules = crate::flowspec::decode_flowspec_nlri(nlri_bytes, afi)?;
        return Ok(PathAttribute::MpReachNlri(Box::new(MpReachNlri {
            afi,
            safi,
            next_hop,
            link_local_next_hop,
            announced: vec![],
            flowspec_announced: flowspec_rules,
            evpn_announced: vec![],
            bgpls_announced: vec![],
            labeled_announced: vec![],
            vpn_announced: vec![],
            rtc_announced: vec![],
            vpn_flowspec_announced: vec![],
        })));
    }
    if family == MpNlriFamily::VpnFlowSpec {
        let rules = crate::flowspec::decode_vpn_flowspec_nlri_for_afi(nlri_bytes, afi)?;
        return Ok(PathAttribute::MpReachNlri(Box::new(MpReachNlri {
            afi,
            safi,
            next_hop,
            link_local_next_hop,
            announced: vec![],
            flowspec_announced: vec![],
            evpn_announced: vec![],
            bgpls_announced: vec![],
            labeled_announced: vec![],
            vpn_announced: vec![],
            rtc_announced: vec![],
            vpn_flowspec_announced: rules,
        })));
    }
    // EVPN (AFI 25 / SAFI 70): NLRI is typed EVPN routes, not prefixes
    if family == MpNlriFamily::Evpn {
        let routes = crate::evpn::decode_evpn_nlri_observed(
            nlri_bytes,
            evpn_discarded,
            evpn_zero_mac_type2,
        )?;
        return Ok(PathAttribute::MpReachNlri(Box::new(MpReachNlri {
            afi,
            safi,
            next_hop,
            link_local_next_hop,
            announced: vec![],
            flowspec_announced: vec![],
            evpn_announced: routes,
            bgpls_announced: vec![],
            labeled_announced: vec![],
            vpn_announced: vec![],
            rtc_announced: vec![],
            vpn_flowspec_announced: vec![],
        })));
    }
    if family == MpNlriFamily::BgpLs {
        // Deliberately kept even though VPN (SAFI 128) grew Add-Path: no
        // demand for multi-path BGP-LS topology feeds, and negotiation never
        // offers Add-Path for these families.
        if add_path_families.contains(&(afi, safi)) {
            return Err(DecodeError::MalformedField {
                message_type: "UPDATE",
                detail: "MP_REACH_NLRI BGP-LS Add-Path is not supported".to_string(),
            });
        }
        let (routes, discarded) = if safi == Safi::BgpLsVpn {
            crate::bgpls::decode_bgpls_vpn_nlri_counted(nlri_bytes)?
        } else {
            crate::bgpls::decode_bgpls_nlri_counted(nlri_bytes)?
        };
        *bgpls_discarded = bgpls_discarded.saturating_add(discarded);
        return Ok(PathAttribute::MpReachNlri(Box::new(MpReachNlri {
            afi,
            safi,
            next_hop,
            link_local_next_hop,
            announced: vec![],
            flowspec_announced: vec![],
            evpn_announced: vec![],
            bgpls_announced: routes,
            labeled_announced: vec![],
            vpn_announced: vec![],
            rtc_announced: vec![],
            vpn_flowspec_announced: vec![],
        })));
    }
    if family == MpNlriFamily::Vpn {
        let vpn_family = if afi == Afi::Ipv4 {
            crate::vpn::VpnAddressFamily::V4
        } else {
            crate::vpn::VpnAddressFamily::V6
        };
        let routes = if add_path_families.contains(&(afi, safi)) {
            crate::vpn::decode_vpn_nlri_addpath(nlri_bytes, vpn_family)?
        } else {
            crate::vpn::decode_vpn_nlri(nlri_bytes, vpn_family)?
                .into_iter()
                .map(|nlri| crate::vpn::VpnNlriEntry { path_id: 0, nlri })
                .collect()
        };
        return Ok(PathAttribute::MpReachNlri(Box::new(MpReachNlri {
            afi,
            safi,
            next_hop,
            link_local_next_hop,
            announced: vec![],
            flowspec_announced: vec![],
            evpn_announced: vec![],
            bgpls_announced: vec![],
            labeled_announced: vec![],
            vpn_announced: routes,
            rtc_announced: vec![],
            vpn_flowspec_announced: vec![],
        })));
    }
    if family == MpNlriFamily::Labeled {
        let labeled_family = if afi == Afi::Ipv4 {
            crate::labeled::LabeledAddressFamily::V4
        } else {
            crate::labeled::LabeledAddressFamily::V6
        };
        let routes = if add_path_families.contains(&(afi, safi)) {
            crate::labeled::decode_labeled_nlri_addpath(nlri_bytes, labeled_family)?
        } else {
            crate::labeled::decode_labeled_nlri(nlri_bytes, labeled_family)?
                .into_iter()
                .map(|nlri| crate::labeled::LabeledNlriEntry { path_id: 0, nlri })
                .collect()
        };
        return Ok(PathAttribute::MpReachNlri(Box::new(MpReachNlri {
            afi,
            safi,
            next_hop,
            link_local_next_hop,
            announced: vec![],
            flowspec_announced: vec![],
            evpn_announced: vec![],
            bgpls_announced: vec![],
            vpn_announced: vec![],
            labeled_announced: routes,
            rtc_announced: vec![],
            vpn_flowspec_announced: vec![],
        })));
    }
    if family == MpNlriFamily::Rtc {
        // Deliberately kept even though VPN (SAFI 128) grew Add-Path:
        // Add-Path semantics for RTC *membership* NLRI are undefined-ish
        // (multiple paths for one RT membership have no useful meaning for
        // the RFC 4684 outbound filter), and negotiation never offers it.
        if add_path_families.contains(&(afi, safi)) {
            return Err(DecodeError::MalformedField {
                message_type: "UPDATE",
                detail: "MP_REACH_NLRI RTC Add-Path is not supported".to_string(),
            });
        }
        let routes = crate::rtc::decode_rtc_nlri(nlri_bytes)?;
        return Ok(PathAttribute::MpReachNlri(Box::new(MpReachNlri {
            afi,
            safi,
            next_hop,
            link_local_next_hop,
            announced: vec![],
            flowspec_announced: vec![],
            evpn_announced: vec![],
            bgpls_announced: vec![],
            labeled_announced: vec![],
            vpn_announced: vec![],
            rtc_announced: routes,
            vpn_flowspec_announced: vec![],
        })));
    }
    let add_path = add_path_families.contains(&(afi, safi));
    let announced = match (afi, add_path) {
        (Afi::Ipv4, false) => crate::nlri::decode_nlri(nlri_bytes)?
            .into_iter()
            .map(|p| NlriEntry {
                path_id: 0,
                prefix: Prefix::V4(p),
            })
            .collect(),
        (Afi::Ipv4, true) => crate::nlri::decode_nlri_addpath(nlri_bytes)?
            .into_iter()
            .map(|e| NlriEntry {
                path_id: e.path_id,
                prefix: Prefix::V4(e.prefix),
            })
            .collect(),
        (Afi::Ipv6, false) => crate::nlri::decode_ipv6_nlri(nlri_bytes)?
            .into_iter()
            .map(|p| NlriEntry {
                path_id: 0,
                prefix: Prefix::V6(p),
            })
            .collect(),
        (Afi::Ipv6, true) => crate::nlri::decode_ipv6_nlri_addpath(nlri_bytes)?,
        (Afi::L2Vpn | Afi::BgpLs, _) => {
            return Err(unsupported_mp_nlri_family("MP_REACH_NLRI", afi, safi));
        }
    };
    Ok(PathAttribute::MpReachNlri(Box::new(MpReachNlri {
        afi,
        safi,
        next_hop,
        link_local_next_hop,
        announced,
        flowspec_announced: vec![],
        evpn_announced: vec![],
        bgpls_announced: vec![],
        labeled_announced: vec![],
        vpn_announced: vec![],
        rtc_announced: vec![],
        vpn_flowspec_announced: vec![],
    })))
}
/// Decode `MP_UNREACH_NLRI` (type 15) attribute value.
///
/// Wire layout (RFC 4760 §4):
///   AFI (2) | SAFI (1) | Withdrawn Routes (variable)
#[expect(
    clippy::too_many_lines,
    reason = "MP_UNREACH decoder keeps family dispatch in one pass"
)]
fn decode_mp_unreach_nlri(
    value: &[u8],
    add_path_families: &[(Afi, Safi)],
    bgpls_discarded: &mut u32,
    evpn_discarded: &mut crate::evpn::EvpnNlriDiscardObservations,
    evpn_zero_mac_type2: Option<&mut u32>,
) -> Result<PathAttribute, DecodeError> {
    if value.len() < 3 {
        return Err(DecodeError::MalformedField {
            message_type: "UPDATE",
            detail: format!("MP_UNREACH_NLRI too short: {} bytes", value.len()),
        });
    }
    let afi_raw = u16::from_be_bytes([value[0], value[1]]);
    let safi_raw = value[2];
    let afi = Afi::from_u16(afi_raw).ok_or_else(|| DecodeError::MalformedField {
        message_type: "UPDATE",
        detail: format!("MP_UNREACH_NLRI unsupported AFI {afi_raw}"),
    })?;
    let safi = Safi::from_u8(safi_raw).ok_or_else(|| DecodeError::MalformedField {
        message_type: "UPDATE",
        detail: format!("MP_UNREACH_NLRI unsupported SAFI {safi_raw}"),
    })?;
    let family = classify_mp_nlri_family(afi, safi)
        .ok_or_else(|| unsupported_mp_nlri_family("MP_UNREACH_NLRI", afi, safi))?;
    let withdrawn_bytes = &value[3..];
    // FlowSpec (SAFI 133): withdrawn is FlowSpec rules
    if family == MpNlriFamily::FlowSpec {
        let flowspec_rules = crate::flowspec::decode_flowspec_nlri(withdrawn_bytes, afi)?;
        return Ok(PathAttribute::MpUnreachNlri(Box::new(MpUnreachNlri {
            afi,
            safi,
            withdrawn: vec![],
            flowspec_withdrawn: flowspec_rules,
            evpn_withdrawn: vec![],
            bgpls_withdrawn: vec![],
            labeled_withdrawn: vec![],
            vpn_withdrawn: vec![],
            rtc_withdrawn: vec![],
            vpn_flowspec_withdrawn: vec![],
        })));
    }
    if family == MpNlriFamily::VpnFlowSpec {
        let rules = crate::flowspec::decode_vpn_flowspec_nlri_for_afi(withdrawn_bytes, afi)?;
        return Ok(PathAttribute::MpUnreachNlri(Box::new(MpUnreachNlri {
            afi,
            safi,
            withdrawn: vec![],
            flowspec_withdrawn: vec![],
            evpn_withdrawn: vec![],
            bgpls_withdrawn: vec![],
            labeled_withdrawn: vec![],
            vpn_withdrawn: vec![],
            rtc_withdrawn: vec![],
            vpn_flowspec_withdrawn: rules,
        })));
    }
    // EVPN (AFI 25 / SAFI 70): withdrawn is typed EVPN routes, not prefixes
    if family == MpNlriFamily::Evpn {
        let routes = crate::evpn::decode_evpn_nlri_observed(
            withdrawn_bytes,
            evpn_discarded,
            evpn_zero_mac_type2,
        )?;
        return Ok(PathAttribute::MpUnreachNlri(Box::new(MpUnreachNlri {
            afi,
            safi,
            withdrawn: vec![],
            flowspec_withdrawn: vec![],
            evpn_withdrawn: routes,
            bgpls_withdrawn: vec![],
            labeled_withdrawn: vec![],
            vpn_withdrawn: vec![],
            rtc_withdrawn: vec![],
            vpn_flowspec_withdrawn: vec![],
        })));
    }
    if family == MpNlriFamily::BgpLs {
        return decode_bgpls_mp_unreach(
            afi,
            safi,
            withdrawn_bytes,
            add_path_families,
            bgpls_discarded,
        );
    }
    if family == MpNlriFamily::Vpn {
        return decode_vpn_mp_unreach(afi, safi, withdrawn_bytes, add_path_families);
    }
    if family == MpNlriFamily::Labeled {
        return decode_labeled_mp_unreach(afi, safi, withdrawn_bytes, add_path_families);
    }
    if family == MpNlriFamily::Rtc {
        return decode_rtc_mp_unreach(afi, safi, withdrawn_bytes, add_path_families);
    }
    let add_path = add_path_families.contains(&(afi, safi));
    let withdrawn = match (afi, add_path) {
        (Afi::Ipv4, false) => crate::nlri::decode_nlri(withdrawn_bytes)?
            .into_iter()
            .map(|p| NlriEntry {
                path_id: 0,
                prefix: Prefix::V4(p),
            })
            .collect(),
        (Afi::Ipv4, true) => crate::nlri::decode_nlri_addpath(withdrawn_bytes)?
            .into_iter()
            .map(|e| NlriEntry {
                path_id: e.path_id,
                prefix: Prefix::V4(e.prefix),
            })
            .collect(),
        (Afi::Ipv6, false) => crate::nlri::decode_ipv6_nlri(withdrawn_bytes)?
            .into_iter()
            .map(|p| NlriEntry {
                path_id: 0,
                prefix: Prefix::V6(p),
            })
            .collect(),
        (Afi::Ipv6, true) => crate::nlri::decode_ipv6_nlri_addpath(withdrawn_bytes)?,
        (Afi::L2Vpn | Afi::BgpLs, _) => {
            return Err(unsupported_mp_nlri_family("MP_UNREACH_NLRI", afi, safi));
        }
    };
    Ok(PathAttribute::MpUnreachNlri(Box::new(MpUnreachNlri {
        afi,
        safi,
        withdrawn,
        flowspec_withdrawn: vec![],
        evpn_withdrawn: vec![],
        bgpls_withdrawn: vec![],
        labeled_withdrawn: vec![],
        vpn_withdrawn: vec![],
        rtc_withdrawn: vec![],
        vpn_flowspec_withdrawn: vec![],
    })))
}
/// Decode the BGP-LS / BGP-LS VPN `MP_UNREACH_NLRI` branch (RFC 9552).
fn decode_bgpls_mp_unreach(
    afi: Afi,
    safi: Safi,
    withdrawn_bytes: &[u8],
    add_path_families: &[(Afi, Safi)],
    bgpls_discarded: &mut u32,
) -> Result<PathAttribute, DecodeError> {
    // Kept alongside the VPN Add-Path slice: no demand for multi-path
    // BGP-LS feeds; negotiation never offers Add-Path for these families.
    if add_path_families.contains(&(afi, safi)) {
        return Err(DecodeError::MalformedField {
            message_type: "UPDATE",
            detail: "MP_UNREACH_NLRI BGP-LS Add-Path is not supported".to_string(),
        });
    }
    let (routes, discarded) = if safi == Safi::BgpLsVpn {
        crate::bgpls::decode_bgpls_vpn_nlri_counted(withdrawn_bytes)?
    } else {
        crate::bgpls::decode_bgpls_nlri_counted(withdrawn_bytes)?
    };
    *bgpls_discarded = bgpls_discarded.saturating_add(discarded);
    Ok(PathAttribute::MpUnreachNlri(Box::new(MpUnreachNlri {
        afi,
        safi,
        withdrawn: vec![],
        flowspec_withdrawn: vec![],
        evpn_withdrawn: vec![],
        bgpls_withdrawn: routes,
        labeled_withdrawn: vec![],
        vpn_withdrawn: vec![],
        rtc_withdrawn: vec![],
        vpn_flowspec_withdrawn: vec![],
    })))
}
/// Decode the VPNv4/VPNv6 `MP_UNREACH_NLRI` branch (SAFI 128).
///
/// RFC 8277 §2.4: withdrawn VPN NLRI carry a single ignored 3-octet
/// compatibility field in the label position, not a BOS-terminated label
/// stack — announce-mode parsing would run past the field.
fn decode_vpn_mp_unreach(
    afi: Afi,
    safi: Safi,
    withdrawn_bytes: &[u8],
    add_path_families: &[(Afi, Safi)],
) -> Result<PathAttribute, DecodeError> {
    let vpn_family = if afi == Afi::Ipv4 {
        crate::vpn::VpnAddressFamily::V4
    } else {
        crate::vpn::VpnAddressFamily::V6
    };
    let routes = if add_path_families.contains(&(afi, safi)) {
        crate::vpn::decode_vpn_withdraw_nlri_addpath(withdrawn_bytes, vpn_family)?
    } else {
        crate::vpn::decode_vpn_withdraw_nlri(withdrawn_bytes, vpn_family)?
            .into_iter()
            .map(|nlri| crate::vpn::VpnNlriEntry { path_id: 0, nlri })
            .collect()
    };
    Ok(PathAttribute::MpUnreachNlri(Box::new(MpUnreachNlri {
        afi,
        safi,
        withdrawn: vec![],
        flowspec_withdrawn: vec![],
        evpn_withdrawn: vec![],
        bgpls_withdrawn: vec![],
        labeled_withdrawn: vec![],
        vpn_withdrawn: routes,
        rtc_withdrawn: vec![],
        vpn_flowspec_withdrawn: vec![],
    })))
}
/// Decode the IPv4/IPv6 labeled-unicast `MP_UNREACH_NLRI` branch (SAFI 4).
///
/// RFC 8277 §2.4: withdrawn labeled NLRI carry a single ignored 3-octet
/// compatibility field in the label position, not a BOS-terminated label
/// stack — announce-mode parsing would run past the field.
fn decode_labeled_mp_unreach(
    afi: Afi,
    safi: Safi,
    withdrawn_bytes: &[u8],
    add_path_families: &[(Afi, Safi)],
) -> Result<PathAttribute, DecodeError> {
    let labeled_family = if afi == Afi::Ipv4 {
        crate::labeled::LabeledAddressFamily::V4
    } else {
        crate::labeled::LabeledAddressFamily::V6
    };
    let routes = if add_path_families.contains(&(afi, safi)) {
        crate::labeled::decode_labeled_withdraw_nlri_addpath(withdrawn_bytes, labeled_family)?
    } else {
        crate::labeled::decode_labeled_withdraw_nlri(withdrawn_bytes, labeled_family)?
            .into_iter()
            .map(|nlri| crate::labeled::LabeledNlriEntry { path_id: 0, nlri })
            .collect()
    };
    Ok(PathAttribute::MpUnreachNlri(Box::new(MpUnreachNlri {
        afi,
        safi,
        withdrawn: vec![],
        flowspec_withdrawn: vec![],
        evpn_withdrawn: vec![],
        bgpls_withdrawn: vec![],
        vpn_withdrawn: vec![],
        labeled_withdrawn: routes,
        rtc_withdrawn: vec![],
        vpn_flowspec_withdrawn: vec![],
    })))
}
/// Decode the RT-Constrain `MP_UNREACH_NLRI` branch (RFC 4684, SAFI 132).
/// One codec covers both directions — no withdraw-mode split.
fn decode_rtc_mp_unreach(
    afi: Afi,
    safi: Safi,
    withdrawn_bytes: &[u8],
    add_path_families: &[(Afi, Safi)],
) -> Result<PathAttribute, DecodeError> {
    // Kept alongside the VPN Add-Path slice: Add-Path semantics for RTC
    // membership NLRI are undefined-ish; negotiation never offers it.
    if add_path_families.contains(&(afi, safi)) {
        return Err(DecodeError::MalformedField {
            message_type: "UPDATE",
            detail: "MP_UNREACH_NLRI RTC Add-Path is not supported".to_string(),
        });
    }
    let routes = crate::rtc::decode_rtc_nlri(withdrawn_bytes)?;
    Ok(PathAttribute::MpUnreachNlri(Box::new(MpUnreachNlri {
        afi,
        safi,
        withdrawn: vec![],
        flowspec_withdrawn: vec![],
        evpn_withdrawn: vec![],
        bgpls_withdrawn: vec![],
        labeled_withdrawn: vec![],
        vpn_withdrawn: vec![],
        rtc_withdrawn: routes,
        vpn_flowspec_withdrawn: vec![],
    })))
}
/// Decode `AS_PATH` segments from the attribute value bytes.
fn decode_as_path(mut buf: &[u8], four_octet_as: bool) -> Result<Vec<AsPathSegment>, DecodeError> {
    let original = buf;
    let as_size: usize = if four_octet_as { 4 } else { 2 };
    let mut segments = Vec::new();
    let mut prohibited_confed_set = false;
    while !buf.is_empty() {
        if buf.len() < 2 {
            return Err(DecodeError::MalformedField {
                message_type: "UPDATE",
                detail: "truncated AS_PATH segment header".to_string(),
            });
        }
        let seg_type = buf[0];
        let seg_count = buf[1] as usize;
        buf = &buf[2..];
        // RFC 7606 §7.2. Refuse here, not only in validation: AS4_PATH
        // reconstruction drops empty segments.
        if seg_count == 0 {
            return Err(DecodeError::MalformedField {
                message_type: "UPDATE",
                detail: "zero-length AS_PATH segment".to_string(),
            });
        }
        let needed = seg_count * as_size;
        if buf.len() < needed {
            return Err(DecodeError::MalformedField {
                message_type: "UPDATE",
                detail: format!(
                    "AS_PATH segment truncated: need {needed} bytes for {seg_count} ASNs, have {}",
                    buf.len()
                ),
            });
        }
        let mut asns = Vec::with_capacity(seg_count);
        for _ in 0..seg_count {
            let asn = if four_octet_as {
                let v = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
                buf = &buf[4..];
                v
            } else {
                let v = u32::from(u16::from_be_bytes([buf[0], buf[1]]));
                buf = &buf[2..];
                v
            };
            asns.push(asn);
        }
        match seg_type {
            as_path_segment::AS_SET => segments.push(AsPathSegment::AsSet(asns)),
            as_path_segment::AS_SEQUENCE => segments.push(AsPathSegment::AsSequence(asns)),
            4 if !asns.contains(&0) => {
                prohibited_confed_set = true;
            }
            _ => {
                return Err(DecodeError::MalformedField {
                    message_type: "UPDATE",
                    detail: format!("unknown AS_PATH segment type {seg_type}"),
                });
            }
        }
    }
    if prohibited_confed_set {
        if as_path_contains_zero(original, as_size) {
            return Err(DecodeError::MalformedField {
                message_type: "UPDATE",
                detail: AS_PATH_ZERO_DETAIL.to_string(),
            });
        }
        return Err(DecodeError::ProhibitedAsSet {
            segment_type: 4,
            data: Vec::new(),
        });
    }
    Ok(segments)
}
/// Build the attribute-triplet (flags + type + length + value) used as
/// NOTIFICATION data in UPDATE error subcodes per RFC 4271 §6.3.
pub(crate) fn attr_error_data(flags: u8, type_code: u8, value: &[u8]) -> Vec<u8> {
    let extended_length = flags & attr_flags::EXTENDED_LENGTH != 0 || value.len() > 255;
    let header_len = if extended_length { 4 } else { 3 };
    let mut buf = Vec::with_capacity(header_len + value.len());
    if extended_length {
        buf.push(flags | attr_flags::EXTENDED_LENGTH);
        buf.push(type_code);
        #[expect(
            clippy::cast_possible_truncation,
            reason = "codec bounds or masks the value before narrowing to the protocol field width"
        )]
        let len = value.len() as u16;
        buf.extend_from_slice(&len.to_be_bytes());
    } else {
        buf.push(flags);
        buf.push(type_code);
        #[expect(
            clippy::cast_possible_truncation,
            reason = "codec bounds or masks the value before narrowing to the protocol field width"
        )]
        buf.push(value.len() as u8);
    }
    buf.extend_from_slice(value);
    buf
}
/// Return the expected Optional + Transitive flags for known attribute types.
/// Returns `None` for unrecognized types (no validation performed).
fn expected_flags(type_code: u8) -> Option<u8> {
    match type_code {
        // Well-known mandatory/discretionary: Optional=0, Transitive=1
        attr_type::ORIGIN
        | attr_type::AS_PATH
        | attr_type::NEXT_HOP
        | attr_type::LOCAL_PREF
        | attr_type::ATOMIC_AGGREGATE => Some(attr_flags::TRANSITIVE),
        // Optional non-transitive (RFC 4760 §3/§4: MP_REACH/UNREACH are non-transitive;
        // RFC 4456: ORIGINATOR_ID and CLUSTER_LIST are optional non-transitive)
        attr_type::MULTI_EXIT_DISC
        | attr_type::ORIGINATOR_ID
        | attr_type::CLUSTER_LIST
        | attr_type::MP_REACH_NLRI
        | attr_type::MP_UNREACH_NLRI
        | attr_type::BGP_LS => Some(attr_flags::OPTIONAL),
        // Optional transitive
        attr_type::AGGREGATOR
        | attr_type::AS4_PATH
        | attr_type::AS4_AGGREGATOR
        | attr_type::COMMUNITIES
        | attr_type::EXTENDED_COMMUNITIES
        | attr_type::IPV6_ADDRESS_SPECIFIC_EXTENDED_COMMUNITY
        | attr_type::LARGE_COMMUNITIES
        | attr_type::PMSI_TUNNEL
        | attr_type::ONLY_TO_CUSTOMER => Some(attr_flags::OPTIONAL | attr_flags::TRANSITIVE),
        _ => None,
    }
}
fn decode_bgpls_mp_next_hop(
    safi: Safi,
    nh_bytes: &[u8],
    nh_len: usize,
) -> Result<(IpAddr, Option<Ipv6Addr>), DecodeError> {
    let (ip_len, ip_bytes) = if safi == Safi::BgpLsVpn {
        if nh_len != 12 && nh_len != 24 && nh_len != 40 {
            return Err(DecodeError::MalformedField {
                message_type: "UPDATE",
                detail: format!(
                    "MP_REACH_NLRI BGP-LS VPN next-hop length {nh_len} (expected 12, 24, or 40)"
                ),
            });
        }
        if nh_bytes[..crate::bgpls::BGP_LS_ROUTE_DISTINGUISHER_LEN]
            .iter()
            .any(|byte| *byte != 0)
        {
            return Err(DecodeError::MalformedField {
                message_type: "UPDATE",
                detail: "MP_REACH_NLRI BGP-LS VPN next-hop RD must be all zero".to_string(),
            });
        }
        (
            nh_len - crate::bgpls::BGP_LS_ROUTE_DISTINGUISHER_LEN,
            &nh_bytes[crate::bgpls::BGP_LS_ROUTE_DISTINGUISHER_LEN..],
        )
    } else {
        (nh_len, nh_bytes)
    };
    let mut link_local_next_hop = None;
    let next_hop = match ip_len {
        4 => IpAddr::V4(Ipv4Addr::new(
            ip_bytes[0],
            ip_bytes[1],
            ip_bytes[2],
            ip_bytes[3],
        )),
        16 | 32 => {
            let mut octets = [0_u8; 16];
            octets.copy_from_slice(&ip_bytes[..16]);
            if ip_len == 32 {
                let mut ll = [0_u8; 16];
                ll.copy_from_slice(&ip_bytes[16..32]);
                link_local_next_hop = Some(Ipv6Addr::from(ll));
            }
            IpAddr::V6(Ipv6Addr::from(octets))
        }
        _ => {
            return Err(DecodeError::MalformedField {
                message_type: "UPDATE",
                detail: format!(
                    "MP_REACH_NLRI BGP-LS next-hop length {nh_len} (expected 4, 16, or 32)"
                ),
            });
        }
    };
    Ok((next_hop, link_local_next_hop))
}
fn encode_bgpls_mp_next_hop(mp: &MpReachNlri, buf: &mut Vec<u8>) {
    let mut next_hop = Vec::new();
    if mp.safi == Safi::BgpLsVpn {
        next_hop.extend_from_slice(&[0_u8; crate::bgpls::BGP_LS_ROUTE_DISTINGUISHER_LEN]);
    }
    match (mp.next_hop, mp.link_local_next_hop) {
        (IpAddr::V4(addr), _) => next_hop.extend_from_slice(&addr.octets()),
        (IpAddr::V6(addr), Some(ll)) => {
            next_hop.extend_from_slice(&addr.octets());
            next_hop.extend_from_slice(&ll.octets());
        }
        (IpAddr::V6(addr), None) => next_hop.extend_from_slice(&addr.octets()),
    }
    #[expect(
        clippy::cast_possible_truncation,
        reason = "BGP-LS next-hop encoding is bounded to 4/16/32 bytes plus optional 8-byte RD"
    )]
    let nh_len = next_hop.len() as u8;
    buf.push(nh_len);
    buf.extend_from_slice(&next_hop);
}
/// Decode an RFC 4364 §4.3.2 / RFC 4659 §3.2.1.1 / RFC 8950 VPN next-hop.
///
/// Every form is prefixed with an 8-octet zero Route Distinguisher:
/// - `VPNv4` (`Afi::Ipv4`): 12 = RD + IPv4, 24 = RD + IPv6 global (RFC 8950),
///   48 = RD + IPv6 global followed by a second RD + IPv6 link-local.
/// - `VPNv6` (`Afi::Ipv6`): 24 = RD + IPv6 global, 48 = RD + IPv6 global
///   followed by a second RD + IPv6 link-local (RFC 4659 §3.2.1; an IPv4 core
///   uses the 24-octet IPv4-mapped IPv6 form, never 12 octets).
fn decode_vpn_mp_next_hop(
    afi: Afi,
    nh_bytes: &[u8],
    nh_len: usize,
) -> Result<(IpAddr, Option<Ipv6Addr>), DecodeError> {
    const RD_LEN: usize = crate::vpn::ROUTE_DISTINGUISHER_LEN;
    let rd_offsets: &[usize] = match (afi, nh_len) {
        (Afi::Ipv4, 12 | 24) | (Afi::Ipv6, 24) => &[0],
        (Afi::Ipv4 | Afi::Ipv6, 48) => &[0, 24],
        (Afi::Ipv6, _) => {
            return Err(DecodeError::MalformedField {
                message_type: "UPDATE",
                detail: format!("MP_REACH_NLRI VPNv6 next-hop length {nh_len} (expected 24 or 48)"),
            });
        }
        _ => {
            return Err(DecodeError::MalformedField {
                message_type: "UPDATE",
                detail: format!(
                    "MP_REACH_NLRI VPN next-hop length {nh_len} (expected 12, 24, or 48)"
                ),
            });
        }
    };
    for &off in rd_offsets {
        if nh_bytes[off..off + RD_LEN].iter().any(|byte| *byte != 0) {
            return Err(DecodeError::MalformedField {
                message_type: "UPDATE",
                detail: "MP_REACH_NLRI VPN next-hop RD must be all zero".to_string(),
            });
        }
    }
    let ip_bytes = &nh_bytes[RD_LEN..];
    if nh_len == 12 {
        return Ok((
            IpAddr::V4(Ipv4Addr::new(
                ip_bytes[0],
                ip_bytes[1],
                ip_bytes[2],
                ip_bytes[3],
            )),
            None,
        ));
    }
    // 24 or 48 after the length match above.
    let mut octets = [0_u8; 16];
    octets.copy_from_slice(&ip_bytes[..16]);
    let link_local = if nh_len == 48 {
        let mut ll = [0_u8; 16];
        ll.copy_from_slice(&nh_bytes[24 + RD_LEN..48]);
        Some(Ipv6Addr::from(ll))
    } else {
        None
    };
    Ok((IpAddr::V6(Ipv6Addr::from(octets)), link_local))
}
fn encode_vpn_mp_next_hop(mp: &MpReachNlri, buf: &mut Vec<u8>) {
    const ZERO_RD: [u8; crate::vpn::ROUTE_DISTINGUISHER_LEN] =
        [0; crate::vpn::ROUTE_DISTINGUISHER_LEN];
    let mut next_hop = Vec::new();
    next_hop.extend_from_slice(&ZERO_RD);
    match (mp.next_hop, mp.link_local_next_hop) {
        (IpAddr::V4(addr), _) => next_hop.extend_from_slice(&addr.octets()),
        (IpAddr::V6(addr), Some(ll)) => {
            next_hop.extend_from_slice(&addr.octets());
            next_hop.extend_from_slice(&ZERO_RD);
            next_hop.extend_from_slice(&ll.octets());
        }
        (IpAddr::V6(addr), None) => next_hop.extend_from_slice(&addr.octets()),
    }
    #[expect(
        clippy::cast_possible_truncation,
        reason = "VPN next-hop encoding is bounded to 12/24/48 bytes"
    )]
    let nh_len = next_hop.len() as u8;
    buf.push(nh_len);
    buf.extend_from_slice(&next_hop);
}
/// Encode path attributes to wire bytes.
///
/// `four_octet_as` controls whether AS numbers in `AS_PATH` are 2 or 4 bytes.
///
/// When `add_path_mp` is true, IPv4/IPv6 unicast, VPNv4/VPNv6, and
/// IPv4/IPv6 labeled-unicast `MP_REACH_NLRI`/`MP_UNREACH_NLRI` entries
/// include 4-byte path IDs per RFC 7911. `FlowSpec`, EVPN, BGP-LS, and
/// RT-Constrain entries do not carry path IDs.
///
/// Unknown optional non-transitive attributes, assigned optional
/// non-transitive attributes without a typed codec, and raw
/// `AS4_PATH`/`AS4_AGGREGATOR` sidecars are omitted; RFC 6793 compatibility
/// sidecars are synthesized from canonical `AS_PATH` and `AGGREGATOR` when
/// needed. Duplicate large communities are encoded once in first-seen order.
///
/// # Errors
///
/// Returns [`EncodeError`] when a path attribute must not or cannot be sent:
///
/// - an `AS_PATH` with an `AS_SET` (RFC 9774) or AS 0, or an `AGGREGATOR` with
///   AS 0 (RFC 7607);
/// - an empty `COMMUNITIES`, `EXTENDED_COMMUNITIES`,
///   `IPV6_ADDRESS_SPECIFIC_EXTENDED_COMMUNITY`, `LARGE_COMMUNITIES` or
///   `CLUSTER_LIST`;
/// - an attribute value longer than 65,535 bytes;
/// - an `MP_REACH_NLRI` or `MP_UNREACH_NLRI` payload that is invalid or does
///   not fit, such as a prefix length out of range, an unsupported address
///   family, a second next hop outside `fe80::/10`, or an oversized
///   `FlowSpec` rule or BGP-LS NLRI/TLV.
///
/// `buf` is unchanged after an error.
///
/// # Panics
///
/// Only with the non-default `strict-encode-invariants` feature: debug
/// builds panic when `attrs` would emit one type code twice (RFC 4271 §5).
pub fn encode_path_attributes(
    attrs: &[PathAttribute],
    buf: &mut Vec<u8>,
    four_octet_as: bool,
    add_path_mp: bool,
) -> Result<(), EncodeError> {
    encode_path_attributes_iter(
        attrs.iter(),
        buf,
        four_octet_as,
        add_path_mp,
        AttributeUse::Advertise,
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum AttributeUse {
    Advertise,
    Monitor,
}

pub(crate) fn encode_path_attributes_iter<'a>(
    attrs: impl IntoIterator<Item = &'a PathAttribute>,
    buf: &mut Vec<u8>,
    four_octet_as: bool,
    add_path_mp: bool,
    usage: AttributeUse,
) -> Result<(), EncodeError> {
    let start = buf.len();
    let mut value_scratch = Vec::new();
    if let Err(err) = encode_path_attributes_with_scratch(
        attrs,
        buf,
        four_octet_as,
        add_path_mp,
        usage,
        &mut value_scratch,
    ) {
        buf.truncate(start);
        return Err(err);
    }
    Ok(())
}

#[expect(
    clippy::too_many_lines,
    reason = "dispatch arms are inherently O(variants); each new path attribute adds a small block"
)]
fn encode_path_attributes_with_scratch<'a>(
    attrs: impl IntoIterator<Item = &'a PathAttribute>,
    buf: &mut Vec<u8>,
    four_octet_as: bool,
    add_path_mp: bool,
    usage: AttributeUse,
    value_scratch: &mut Vec<u8>,
) -> Result<(), EncodeError> {
    // RFC 4271 §5: a type appears at most once per UPDATE. With the
    // non-default `strict-encode-invariants` feature, debug builds catch an
    // emitter that copies a stored attribute and also synthesizes one of the
    // same type. Default and release builds skip the bookkeeping.
    #[cfg(all(debug_assertions, any(test, feature = "strict-encode-invariants")))]
    let mut emitted = [false; 256];
    for attr in attrs {
        if matches!(
            attr,
            PathAttribute::Unknown(raw)
                if matches!(raw.type_code, attr_type::AS4_PATH | attr_type::AS4_AGGREGATOR)
                    || is_assigned_unsupported_optional_non_transitive(raw.type_code)
                    || is_unknown_optional_non_transitive(raw.flags, raw.type_code)
        ) {
            // Compatibility sidecars are derived from canonical attributes,
            // while unknown optional non-transitive attributes are local-only.
            continue;
        }
        value_scratch.clear();
        let mut compatibility = None;
        let flags;
        let type_code;
        match attr {
            PathAttribute::Origin(origin) => {
                flags = attr_flags::TRANSITIVE;
                type_code = attr_type::ORIGIN;
                value_scratch.push(*origin as u8);
            }
            PathAttribute::AsPath(as_path) => {
                if as_path
                    .segments
                    .iter()
                    .any(|segment| matches!(segment, AsPathSegment::AsSet(_)))
                {
                    return Err(EncodeError::ValueOutOfRange {
                        field: "AS_PATH",
                        value: "AS_SET cannot be projected under RFC 9774".to_string(),
                    });
                }
                if as_path.asns().any(|asn| asn == 0) {
                    return Err(EncodeError::ValueOutOfRange {
                        field: "AS_PATH",
                        value: "AS 0 is prohibited by RFC 7607".to_string(),
                    });
                }
                flags = attr_flags::TRANSITIVE;
                type_code = attr_type::AS_PATH;
                encode_as_path(as_path, value_scratch, four_octet_as);
                if !four_octet_as && as_path.asns().any(|asn| asn > u32::from(u16::MAX)) {
                    let mut as4_path = Vec::new();
                    encode_as_path(as_path, &mut as4_path, true);
                    compatibility = Some((
                        attr_flags::OPTIONAL | attr_flags::TRANSITIVE,
                        attr_type::AS4_PATH,
                        as4_path,
                    ));
                }
            }
            PathAttribute::Aggregator(aggregator) => {
                if aggregator.asn == 0 {
                    return Err(EncodeError::ValueOutOfRange {
                        field: "AGGREGATOR",
                        value: "AS 0 is prohibited by RFC 7607".to_string(),
                    });
                }
                flags = attr_flags::OPTIONAL
                    | attr_flags::TRANSITIVE
                    | if aggregator.partial {
                        attr_flags::PARTIAL
                    } else {
                        0
                    };
                type_code = attr_type::AGGREGATOR;
                if four_octet_as {
                    value_scratch.extend_from_slice(&aggregator.asn.to_be_bytes());
                } else {
                    let asn = u16::try_from(aggregator.asn).unwrap_or(crate::constants::AS_TRANS);
                    value_scratch.extend_from_slice(&asn.to_be_bytes());
                    if aggregator.asn > u32::from(u16::MAX) {
                        let mut as4_aggregator = Vec::with_capacity(8);
                        as4_aggregator.extend_from_slice(&aggregator.asn.to_be_bytes());
                        as4_aggregator.extend_from_slice(&aggregator.router_id.octets());
                        compatibility = Some((flags, attr_type::AS4_AGGREGATOR, as4_aggregator));
                    }
                }
                value_scratch.extend_from_slice(&aggregator.router_id.octets());
            }
            PathAttribute::AtomicAggregate => {
                // RFC 4271 §4.3: well-known, zero-length value.
                flags = attr_flags::TRANSITIVE;
                type_code = attr_type::ATOMIC_AGGREGATE;
            }
            PathAttribute::NextHop(addr) => {
                flags = attr_flags::TRANSITIVE;
                type_code = attr_type::NEXT_HOP;
                value_scratch.extend_from_slice(&addr.octets());
            }
            PathAttribute::Med(med) => {
                flags = attr_flags::OPTIONAL;
                type_code = attr_type::MULTI_EXIT_DISC;
                value_scratch.extend_from_slice(&med.to_be_bytes());
            }
            PathAttribute::LocalPref(lp) => {
                flags = attr_flags::TRANSITIVE;
                type_code = attr_type::LOCAL_PREF;
                value_scratch.extend_from_slice(&lp.to_be_bytes());
            }
            PathAttribute::Communities(communities)
            | PathAttribute::CommunitiesPartial(communities) => {
                if communities.is_empty() {
                    return Err(EncodeError::ValueOutOfRange {
                        field: "COMMUNITIES",
                        value: "empty attribute is prohibited by RFC 7606 section 7.8".to_string(),
                    });
                }
                flags = attr_flags::OPTIONAL
                    | attr_flags::TRANSITIVE
                    | if matches!(attr, PathAttribute::CommunitiesPartial(_)) {
                        attr_flags::PARTIAL
                    } else {
                        0
                    };
                type_code = attr_type::COMMUNITIES;
                for &c in communities {
                    value_scratch.extend_from_slice(&c.to_be_bytes());
                }
            }
            PathAttribute::ExtendedCommunities(communities)
            | PathAttribute::ExtendedCommunitiesPartial(communities) => {
                if communities.is_empty() {
                    return Err(EncodeError::ValueOutOfRange {
                        field: "EXTENDED_COMMUNITIES",
                        value: "empty attribute is prohibited by RFC 7606 section 7.14".to_string(),
                    });
                }
                flags = attr_flags::OPTIONAL
                    | attr_flags::TRANSITIVE
                    | if matches!(attr, PathAttribute::ExtendedCommunitiesPartial(_)) {
                        attr_flags::PARTIAL
                    } else {
                        0
                    };
                type_code = attr_type::EXTENDED_COMMUNITIES;
                for &c in communities {
                    value_scratch.extend_from_slice(&c.as_u64().to_be_bytes());
                }
            }
            PathAttribute::Ipv6ExtendedCommunities(communities)
            | PathAttribute::Ipv6ExtendedCommunitiesPartial(communities) => {
                if communities.is_empty() {
                    return Err(EncodeError::ValueOutOfRange {
                        field: "IPV6_ADDRESS_SPECIFIC_EXTENDED_COMMUNITY",
                        value: "empty attribute is prohibited by RFC 7606 section 7.15".to_string(),
                    });
                }
                flags = attr_flags::OPTIONAL
                    | attr_flags::TRANSITIVE
                    | if matches!(attr, PathAttribute::Ipv6ExtendedCommunitiesPartial(_)) {
                        attr_flags::PARTIAL
                    } else {
                        0
                    };
                type_code = attr_type::IPV6_ADDRESS_SPECIFIC_EXTENDED_COMMUNITY;
                for community in communities {
                    value_scratch.extend_from_slice(community.as_bytes());
                }
            }
            PathAttribute::LargeCommunities(communities)
            | PathAttribute::LargeCommunitiesPartial(communities) => {
                if communities.is_empty() {
                    return Err(EncodeError::ValueOutOfRange {
                        field: "LARGE_COMMUNITIES",
                        value: "empty attribute is prohibited by RFC 8092 section 3".to_string(),
                    });
                }
                flags = attr_flags::OPTIONAL
                    | attr_flags::TRANSITIVE
                    | if matches!(attr, PathAttribute::LargeCommunitiesPartial(_)) {
                        attr_flags::PARTIAL
                    } else {
                        0
                    };
                type_code = attr_type::LARGE_COMMUNITIES;
                let mut write = |c: LargeCommunity| {
                    value_scratch.extend_from_slice(&c.global_admin.to_be_bytes());
                    value_scratch.extend_from_slice(&c.local_data1.to_be_bytes());
                    value_scratch.extend_from_slice(&c.local_data2.to_be_bytes());
                };
                if communities.len() <= LARGE_COMMUNITY_LINEAR_MAX {
                    // Short lists: no set allocation. First occurrence wins,
                    // like the decoder's linear path.
                    let mut seen = [LargeCommunity::new(0, 0, 0); LARGE_COMMUNITY_LINEAR_MAX];
                    let mut count = 0;
                    for &c in communities {
                        if seen[..count].contains(&c) {
                            continue;
                        }
                        seen[count] = c;
                        count += 1;
                        write(c);
                    }
                } else {
                    #[cfg(test)]
                    LARGE_COMMUNITY_ENCODE_SET_PATHS.with(|count| count.set(count.get() + 1));
                    let mut seen = std::collections::HashSet::with_capacity(communities.len());
                    for &c in communities {
                        if !seen.insert(c) {
                            continue;
                        }
                        write(c);
                    }
                }
            }
            PathAttribute::OriginatorId(addr) => {
                flags = attr_flags::OPTIONAL;
                type_code = attr_type::ORIGINATOR_ID;
                value_scratch.extend_from_slice(&addr.octets());
            }
            PathAttribute::ClusterList(ids) => {
                if ids.is_empty() {
                    return Err(EncodeError::ValueOutOfRange {
                        field: "CLUSTER_LIST",
                        value: "empty attribute is prohibited by RFC 7606 section 7.10".to_string(),
                    });
                }
                flags = attr_flags::OPTIONAL;
                type_code = attr_type::CLUSTER_LIST;
                for id in ids {
                    value_scratch.extend_from_slice(&id.octets());
                }
            }
            PathAttribute::MpReachNlri(mp) => {
                flags = attr_flags::OPTIONAL;
                type_code = attr_type::MP_REACH_NLRI;
                encode_mp_reach_nlri(mp, value_scratch, add_path_mp)?;
            }
            PathAttribute::MpUnreachNlri(mp) => {
                flags = attr_flags::OPTIONAL;
                type_code = attr_type::MP_UNREACH_NLRI;
                encode_mp_unreach_nlri(mp, value_scratch, add_path_mp)?;
            }
            PathAttribute::PmsiTunnel(pmsi) | PathAttribute::PmsiTunnelPartial(pmsi) => {
                // RFC 6514 §5: Optional + Transitive.
                (flags, type_code) = (
                    attr_flags::OPTIONAL
                        | attr_flags::TRANSITIVE
                        | if matches!(attr, PathAttribute::PmsiTunnelPartial(_)) {
                            attr_flags::PARTIAL
                        } else {
                            0
                        },
                    attr_type::PMSI_TUNNEL,
                );
                pmsi.encode(value_scratch);
            }
            PathAttribute::OnlyToCustomer(asn) => {
                // RFC 9234 §5: Optional + Transitive, length 4, 32-bit ASN.
                flags = attr_flags::OPTIONAL | attr_flags::TRANSITIVE;
                type_code = attr_type::ONLY_TO_CUSTOMER;
                value_scratch.extend_from_slice(&asn.to_be_bytes());
            }
            PathAttribute::OnlyToCustomerPartial(asn) => {
                // RFC 4271 §5: retain Partial on a received recognized
                // optional-transitive attribute when propagating it.
                flags = attr_flags::OPTIONAL | attr_flags::TRANSITIVE | attr_flags::PARTIAL;
                type_code = attr_type::ONLY_TO_CUSTOMER;
                value_scratch.extend_from_slice(&asn.to_be_bytes());
            }
            PathAttribute::OriginatedPrefixSid(sid) => {
                flags = sid.0.flags;
                type_code = sid.0.type_code;
                value_scratch.extend_from_slice(&sid.0.data);
            }
            PathAttribute::Unknown(raw) => {
                // RFC 4271 §5: unrecognized *optional* transitive attributes
                // must be propagated with the Partial bit set. Well-known
                // transitive attributes (OPTIONAL=0) must NOT get PARTIAL.
                // RFC 4271 §4.3: the low four flag bits MUST be zero when
                // sent, so a received nonzero value is not propagated.
                let received = raw.flags & 0xf0;
                let optional_transitive = attr_flags::OPTIONAL | attr_flags::TRANSITIVE;
                // A monitor reports the stored attribute, not a propagation hop.
                flags = if usage == AttributeUse::Advertise
                    && (received & optional_transitive) == optional_transitive
                {
                    received | attr_flags::PARTIAL
                } else {
                    received
                };
                type_code = raw.type_code;
                value_scratch.extend_from_slice(&raw.data);
            }
        }
        #[cfg(all(debug_assertions, any(test, feature = "strict-encode-invariants")))]
        for code in std::iter::once(type_code).chain(compatibility.as_ref().map(|c| c.1)) {
            assert!(
                !std::mem::replace(&mut emitted[usize::from(code)], true),
                "duplicate path attribute type {code} in one encoded attribute list"
            );
        }
        encode_attribute_triplet(flags, type_code, value_scratch, buf)?;
        if let Some((compat_flags, compat_type, compat_value)) = compatibility {
            encode_attribute_triplet(compat_flags, compat_type, &compat_value, buf)?;
        }
    }
    Ok(())
}

fn encode_attribute_triplet(
    flags: u8,
    type_code: u8,
    value: &[u8],
    buf: &mut Vec<u8>,
) -> Result<(), EncodeError> {
    // Preserve an explicitly received Extended Length encoding on opaque
    // attributes even when the value would fit in one octet. Otherwise
    // Unknown reflection would retain the flag but emit a one-octet length,
    // corrupting the attribute boundary.
    if value.len() > 255 || (flags & attr_flags::EXTENDED_LENGTH) != 0 {
        let len = u16::try_from(value.len()).map_err(|_| EncodeError::ValueOutOfRange {
            field: "attribute length",
            value: value.len().to_string(),
        })?;
        buf.push(flags | attr_flags::EXTENDED_LENGTH);
        buf.push(type_code);
        buf.extend_from_slice(&len.to_be_bytes());
    } else {
        buf.push(flags);
        buf.push(type_code);
        #[expect(
            clippy::cast_possible_truncation,
            reason = "else branch guarantees value.len() <= 255, which fits in u8"
        )]
        buf.push(value.len() as u8);
    }
    buf.extend_from_slice(value);
    Ok(())
}
fn check_mp_family(afi: Afi, safi: Safi) -> Result<(), EncodeError> {
    if classify_mp_nlri_family(afi, safi).is_some() {
        return Ok(());
    }
    // Keep the existing VPN FlowSpec diagnostic for callers matching its field.
    if safi == Safi::FlowSpecVpn {
        return Err(EncodeError::ValueOutOfRange {
            field: "VPN FlowSpec AFI",
            value: (afi as u16).to_string(),
        });
    }
    Err(EncodeError::ValueOutOfRange {
        field: "MP AFI/SAFI",
        value: format!("{}/{}", afi as u16, safi as u8),
    })
}
/// Reject unicast NLRI prefixes whose address family differs from the MPAFI.
fn ensure_mp_unicast_family(afi: Afi, entries: &[NlriEntry]) -> Result<(), EncodeError> {
    for entry in entries {
        let actual = match entry.prefix {
            Prefix::V4(_) => Afi::Ipv4,
            Prefix::V6(_) => Afi::Ipv6,
        };
        if actual != afi {
            return Err(EncodeError::ValueOutOfRange {
                field: "MP NLRI family",
                value: format!("{actual:?} prefix under {afi:?}"),
            });
        }
    }
    Ok(())
}
fn validate_mp_reach(mp: &MpReachNlri) -> Result<(), EncodeError> {
    check_mp_family(mp.afi, mp.safi)?;
    if let Some(ll) = mp.link_local_next_hop
        && !ll.is_unicast_link_local()
    {
        return Err(EncodeError::ValueOutOfRange {
            field: "MP_REACH link-local next hop",
            value: ll.to_string(),
        });
    }
    if mp.safi == Safi::Unicast {
        ensure_mp_unicast_family(mp.afi, &mp.announced)?;
    }
    if mp.afi == Afi::Ipv6
        && matches!(
            mp.safi,
            Safi::Unicast | Safi::LabeledUnicast | Safi::MplsVpn | Safi::RtConstrain
        )
        && matches!(mp.next_hop, IpAddr::V4(_))
    {
        return Err(EncodeError::ValueOutOfRange {
            field: "MP_REACH next hop",
            value: mp.next_hop.to_string(),
        });
    }
    if let Some(ll) = mp.link_local_next_hop {
        let carried = mp.next_hop.is_ipv6()
            && matches!(
                mp.safi,
                Safi::Unicast
                    | Safi::LabeledUnicast
                    | Safi::MplsVpn
                    | Safi::RtConstrain
                    | Safi::BgpLs
                    | Safi::BgpLsVpn
            );
        if !carried {
            return Err(EncodeError::ValueOutOfRange {
                field: "MP_REACH link-local next hop",
                value: ll.to_string(),
            });
        }
    }
    Ok(())
}
/// Encode `MP_REACH_NLRI` value bytes.
///
/// When `add_path` is true, each NLRI entry includes a 4-byte path ID
/// prefix per RFC 7911.
fn encode_mp_reach_nlri(
    mp: &MpReachNlri,
    buf: &mut Vec<u8>,
    add_path: bool,
) -> Result<(), EncodeError> {
    validate_mp_reach(mp)?;
    buf.extend_from_slice(&(mp.afi as u16).to_be_bytes());
    buf.push(mp.safi as u8);
    // FlowSpec: NH length = 0, reserved = 0, then FlowSpec NLRI
    if mp.safi == Safi::FlowSpec {
        buf.push(0); // NH-Len = 0
        buf.push(0); // Reserved
        crate::flowspec::try_encode_flowspec_nlri(&mp.flowspec_announced, buf, mp.afi)?;
        return Ok(());
    }
    if mp.safi == Safi::FlowSpecVpn {
        buf.push(0); // NH-Len = 0
        buf.push(0); // Reserved
        crate::flowspec::try_encode_vpn_flowspec_nlri_for_afi(
            &mp.vpn_flowspec_announced,
            buf,
            mp.afi,
        )?;
        return Ok(());
    }
    // EVPN: next-hop is the VTEP loopback IP (4 or 16 bytes), then EVPN NLRI
    if mp.afi == Afi::L2Vpn && mp.safi == Safi::Evpn {
        match mp.next_hop {
            IpAddr::V4(addr) => {
                buf.push(4);
                buf.extend_from_slice(&addr.octets());
            }
            IpAddr::V6(addr) => {
                buf.push(16);
                buf.extend_from_slice(&addr.octets());
            }
        }
        buf.push(0); // Reserved
        crate::evpn::encode_evpn_nlri(&mp.evpn_announced, buf)?;
        return Ok(());
    }
    if mp.afi == Afi::BgpLs && matches!(mp.safi, Safi::BgpLs | Safi::BgpLsVpn) {
        encode_bgpls_mp_next_hop(mp, buf);
        buf.push(0); // Reserved
        crate::bgpls::encode_bgpls_nlri(&mp.bgpls_announced, buf)?;
        return Ok(());
    }
    if mp.safi == Safi::MplsVpn {
        encode_vpn_mp_next_hop(mp, buf);
        buf.push(0); // Reserved
        let family = if mp.afi == Afi::Ipv4 {
            crate::vpn::VpnAddressFamily::V4
        } else {
            crate::vpn::VpnAddressFamily::V6
        };
        if add_path {
            crate::vpn::encode_vpn_nlri_addpath(&mp.vpn_announced, family, buf)?;
        } else {
            for entry in &mp.vpn_announced {
                crate::vpn::encode_vpn_nlri(std::slice::from_ref(&entry.nlri), family, buf)?;
            }
        }
        return Ok(());
    }
    // Labeled-unicast (SAFI 4): ordinary host next-hop (RFC 8277 has no
    // RD-prefixed form), then RFC 8277 announce-mode NLRI.
    if mp.safi == Safi::LabeledUnicast {
        encode_plain_mp_next_hop(mp, buf);
        buf.push(0); // Reserved
        let family = if mp.afi == Afi::Ipv4 {
            crate::labeled::LabeledAddressFamily::V4
        } else {
            crate::labeled::LabeledAddressFamily::V6
        };
        if add_path {
            crate::labeled::encode_labeled_nlri_addpath(&mp.labeled_announced, family, buf)?;
        } else {
            for entry in &mp.labeled_announced {
                crate::labeled::encode_labeled_nlri(
                    std::slice::from_ref(&entry.nlri),
                    family,
                    buf,
                )?;
            }
        }
        return Ok(());
    }
    // RTC (SAFI 132): ordinary host next-hop (same forms as unicast),
    // then RT-Constrain NLRI.
    if mp.safi == Safi::RtConstrain {
        encode_plain_mp_next_hop(mp, buf);
        buf.push(0); // Reserved
        crate::rtc::encode_rtc_nlri(&mp.rtc_announced, buf)?;
        return Ok(());
    }
    encode_plain_mp_next_hop(mp, buf);
    buf.push(0); // Reserved
    crate::nlri::try_encode_mp_nlri_entries(&mp.announced, add_path, buf)?;
    Ok(())
}
/// Encode the plain (non-RD) 4/16/32-byte MP next-hop shared by unicast
/// and RT-Constrain.
fn encode_plain_mp_next_hop(mp: &MpReachNlri, buf: &mut Vec<u8>) {
    match (mp.next_hop, mp.link_local_next_hop) {
        (IpAddr::V4(addr), _) => {
            buf.push(4); // NH-Len
            buf.extend_from_slice(&addr.octets());
        }
        (IpAddr::V6(addr), Some(ll)) => {
            buf.push(32); // NH-Len: global + link-local
            buf.extend_from_slice(&addr.octets());
            buf.extend_from_slice(&ll.octets());
        }
        (IpAddr::V6(addr), None) => {
            buf.push(16); // NH-Len
            buf.extend_from_slice(&addr.octets());
        }
    }
}
/// Encode `MP_UNREACH_NLRI` value bytes.
///
/// When `add_path` is true, each withdrawn entry includes a 4-byte path ID.
fn encode_mp_unreach_nlri(
    mp: &MpUnreachNlri,
    buf: &mut Vec<u8>,
    add_path: bool,
) -> Result<(), EncodeError> {
    check_mp_family(mp.afi, mp.safi)?;
    if mp.safi == Safi::Unicast {
        ensure_mp_unicast_family(mp.afi, &mp.withdrawn)?;
    }
    buf.extend_from_slice(&(mp.afi as u16).to_be_bytes());
    buf.push(mp.safi as u8);
    // FlowSpec: encode FlowSpec NLRI rules
    if mp.safi == Safi::FlowSpec {
        crate::flowspec::try_encode_flowspec_nlri(&mp.flowspec_withdrawn, buf, mp.afi)?;
        return Ok(());
    }
    if mp.safi == Safi::FlowSpecVpn {
        crate::flowspec::try_encode_vpn_flowspec_nlri_for_afi(
            &mp.vpn_flowspec_withdrawn,
            buf,
            mp.afi,
        )?;
        return Ok(());
    }
    // EVPN: encode EVPN NLRI routes
    if mp.afi == Afi::L2Vpn && mp.safi == Safi::Evpn {
        crate::evpn::encode_evpn_nlri(&mp.evpn_withdrawn, buf)?;
        return Ok(());
    }
    if mp.afi == Afi::BgpLs && matches!(mp.safi, Safi::BgpLs | Safi::BgpLsVpn) {
        crate::bgpls::encode_bgpls_nlri(&mp.bgpls_withdrawn, buf)?;
        return Ok(());
    }
    if mp.safi == Safi::MplsVpn {
        let family = if mp.afi == Afi::Ipv4 {
            crate::vpn::VpnAddressFamily::V4
        } else {
            crate::vpn::VpnAddressFamily::V6
        };
        // RFC 8277 §2.4: withdraws carry the 3-octet compatibility value
        // 0x800000 in the label position, never a real label stack. Under
        // Add-Path the 4-octet path ID is prepended to each entry.
        if add_path {
            crate::vpn::encode_vpn_withdraw_nlri_addpath(&mp.vpn_withdrawn, family, buf)?;
        } else {
            for entry in &mp.vpn_withdrawn {
                crate::vpn::encode_vpn_withdraw_nlri(
                    std::slice::from_ref(&entry.nlri),
                    family,
                    buf,
                )?;
            }
        }
        return Ok(());
    }
    // Labeled-unicast (SAFI 4): RFC 8277 §2.4 withdraws carry the 3-octet
    // compatibility value 0x800000 in the label position, never a real
    // label stack. Under Add-Path the 4-octet path ID is prepended.
    if mp.safi == Safi::LabeledUnicast {
        let family = if mp.afi == Afi::Ipv4 {
            crate::labeled::LabeledAddressFamily::V4
        } else {
            crate::labeled::LabeledAddressFamily::V6
        };
        if add_path {
            crate::labeled::encode_labeled_withdraw_nlri_addpath(
                &mp.labeled_withdrawn,
                family,
                buf,
            )?;
        } else {
            for entry in &mp.labeled_withdrawn {
                crate::labeled::encode_labeled_withdraw_nlri(
                    std::slice::from_ref(&entry.nlri),
                    family,
                    buf,
                )?;
            }
        }
        return Ok(());
    }
    // RTC (SAFI 132): one codec for both directions (no withdraw split).
    if mp.safi == Safi::RtConstrain {
        crate::rtc::encode_rtc_nlri(&mp.rtc_withdrawn, buf)?;
        return Ok(());
    }
    crate::nlri::try_encode_mp_nlri_entries(&mp.withdrawn, add_path, buf)?;
    Ok(())
}
/// Encode `AS_PATH` segments into value bytes.
fn encode_as_path(as_path: &AsPath, buf: &mut Vec<u8>, four_octet_as: bool) {
    for segment in &as_path.segments {
        let (seg_type, asns) = match segment {
            AsPathSegment::AsSet(asns) => (as_path_segment::AS_SET, asns),
            AsPathSegment::AsSequence(asns) => (as_path_segment::AS_SEQUENCE, asns),
        };
        for chunk in asns.chunks(u8::MAX as usize) {
            buf.push(seg_type);
            #[expect(
                clippy::cast_possible_truncation,
                reason = "codec bounds or masks the value before narrowing to the protocol field width"
            )]
            buf.push(chunk.len() as u8);
            for &asn in chunk {
                if four_octet_as {
                    buf.extend_from_slice(&asn.to_be_bytes());
                } else {
                    // RFC 6793: ASNs > 65535 are mapped to AS_TRANS (23456)
                    // in 2-octet AS_PATH encoding.
                    let as2 = u16::try_from(asn).unwrap_or(crate::constants::AS_TRANS);
                    buf.extend_from_slice(&as2.to_be_bytes());
                }
            }
        }
    }
}
#[cfg(kani)]
mod proofs {
    use super::*;

    // Error text is discarded; keep formatting out of the framing proof.
    fn discard_message(_: std::fmt::Arguments<'_>) -> String {
        String::new()
    }

    // Any buffer through 8 octets. Compare the splitter with RFC 4271
    // flags, type and one- or two-octet length framing, and require an
    // error to leave the buffer unchanged.
    #[kani::proof]
    #[kani::stub(std::fmt::format, discard_message)]
    #[kani::unwind(12)]
    fn split_attribute_length() {
        let bytes: [u8; 8] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= 8);
        let input = &bytes[..len];
        let mut buf = input;
        let decoded = split_next_attribute(&mut buf);
        let expected = expected_attribute(input);
        kani::cover!(decoded.is_ok(), "accepted attribute framing");
        assert!(decoded.is_ok() == expected.is_some(), "attribute framing");
        match decoded {
            Ok((flags, type_code, value)) => {
                let (want_flags, want_type, want_value, want_rest) = expected.unwrap();
                assert!(flags == want_flags && type_code == want_type);
                assert!(value == want_value);
                assert!(buf == want_rest);
            }
            Err(_) => assert!(buf == input, "error changed buffer"),
        }
    }

    fn expected_attribute(input: &[u8]) -> Option<(u8, u8, &[u8], &[u8])> {
        if input.len() < 2 {
            return None;
        }
        let flags = input[0];
        let type_code = input[1];
        let extended = (flags & attr_flags::EXTENDED_LENGTH) != 0;
        let header_len = 2 + if extended { 2 } else { 1 };
        if input.len() < header_len {
            return None;
        }
        let value_len = if extended {
            usize::from(u16::from_be_bytes([input[2], input[3]]))
        } else {
            usize::from(input[2])
        };
        if input.len() - header_len < value_len {
            return None;
        }
        Some((
            flags,
            type_code,
            &input[header_len..header_len + value_len],
            &input[header_len + value_len..],
        ))
    }

    // Negative control: ignoring EXTENDED_LENGTH admits a truncated value.
    fn split_one_octet_length(buf: &mut &[u8]) -> Option<(u8, u8, usize)> {
        if buf.len() < 3 {
            return None;
        }
        let flags = buf[0];
        let type_code = buf[1];
        let value_len = usize::from(buf[2]);
        if buf.len() - 3 < value_len {
            return None;
        }
        *buf = &buf[3 + value_len..];
        Some((flags, type_code, value_len))
    }

    #[kani::proof]
    #[kani::stub(std::fmt::format, discard_message)]
    #[kani::unwind(8)]
    fn old_attribute_length() {
        let bytes = [attr_flags::EXTENDED_LENGTH, 0, 0, 0xff, 0];
        let mut old_buf: &[u8] = &bytes;
        let old = split_one_octet_length(&mut old_buf);
        let mut real_buf: &[u8] = &bytes;
        let real = split_next_attribute(&mut real_buf);
        assert!(real.is_err());
        assert!(old.is_none(), "extended length ignored");
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn assert_mp_optional_attribute_error(
        error: DecodeError,
        expected_data: &[u8],
        detail_fragment: &str,
    ) {
        let DecodeError::UpdateAttributeError {
            subcode,
            data,
            detail,
        } = error
        else {
            panic!("expected Optional Attribute Error, got: {error:?}");
        };
        assert_eq!(subcode, update_subcode::OPTIONAL_ATTRIBUTE_ERROR);
        assert_eq!(data, expected_data);
        assert!(
            detail.contains(detail_fragment),
            "expected {detail_fragment:?} in: {detail}"
        );
    }
    fn oversized_flowspec_rule() -> crate::flowspec::FlowSpecRule {
        use crate::flowspec::{FlowSpecComponent, FlowSpecRule, NumericMatch};
        let mut ops: Vec<NumericMatch> = (0..2_200)
            .map(|i| NumericMatch {
                end_of_list: false,
                and_bit: i != 0,
                lt: false,
                gt: false,
                eq: true,
                value: i,
            })
            .collect();
        ops.last_mut().expect("non-empty test rule").end_of_list = true;
        FlowSpecRule {
            components: vec![FlowSpecComponent::Port(ops)],
        }
    }
    #[test]
    fn smet_announcement_recovery_retains_keys_and_withdrawals_ignore_flags() {
        let smet = [
            6, 24, 0, 0, 253, 232, 0, 0, 0, 100, 0, 0, 0, 100, 0, 32, 239, 1, 2, 3, 32, 192, 0, 2,
            1, 1,
        ];
        let imet = [
            3, 17, 0, 0, 253, 232, 0, 0, 0, 100, 0, 0, 0, 100, 32, 192, 0, 2, 1,
        ];
        for withdrawal in [false, true] {
            let mut value = if withdrawal {
                vec![0, 25, 70]
            } else {
                vec![0, 25, 70, 4, 192, 0, 2, 254, 0]
            };
            value.extend_from_slice(&imet);
            value.extend_from_slice(&smet);
            let code = if withdrawal {
                attr_type::MP_UNREACH_NLRI
            } else {
                attr_type::MP_REACH_NLRI
            };
            let mut bytes = vec![0x80, code, u8::try_from(value.len()).unwrap()];
            bytes.extend_from_slice(&value);
            let decoded = decode_path_attributes_revised(&bytes, true, true, &[]).unwrap();
            assert_eq!(decoded.attributes.len(), 1);
            if withdrawal {
                assert_eq!(decoded.malformed.len(), 0);
                let PathAttribute::MpUnreachNlri(mp) = &decoded.attributes[0] else {
                    panic!("MP_UNREACH")
                };
                assert_eq!(
                    mp.evpn_withdrawn,
                    crate::decode_evpn_nlri(&[imet.as_slice(), smet.as_slice()].concat()).unwrap()
                );
            } else {
                assert_eq!(decoded.malformed.len(), 1);
                assert_eq!(decoded.malformed[0].type_code, attr_type::MP_REACH_NLRI);
                assert_eq!(
                    decoded.malformed[0].disposition,
                    ErrorDisposition::TreatAsWithdraw
                );
                let PathAttribute::MpReachNlri(mp) = &decoded.attributes[0] else {
                    panic!("MP_REACH")
                };
                assert_eq!(
                    mp.evpn_announced,
                    crate::decode_evpn_nlri(&[imet.as_slice(), smet.as_slice()].concat()).unwrap()
                );
            }
            // A valid canonical announcement is admitted after the error.
            *bytes.last_mut().unwrap() = 2;
            assert_eq!(
                decode_path_attributes_revised(&bytes, true, true, &[])
                    .unwrap()
                    .malformed
                    .len(),
                0
            );
        }
    }

    #[test]
    fn smet_noncanonical_payload_resets_both_mp_directions() {
        let canonical = vec![
            6, 24, 0, 0, 253, 232, 0, 0, 0, 100, 0, 0, 0, 100, 0, 32, 239, 1, 2, 3, 32, 192, 0, 2,
            1, 2,
        ];
        let mut missing_flags = canonical.clone();
        missing_flags.pop();
        missing_flags[1] -= 1;
        let mut extra_flags = canonical.clone();
        extra_flags.push(0);
        extra_flags[1] += 1;
        let mut missing_key = canonical;
        missing_key.truncate(17);
        missing_key[1] = 15;
        for nlri in [missing_flags, extra_flags, missing_key] {
            for code in [attr_type::MP_REACH_NLRI, attr_type::MP_UNREACH_NLRI] {
                let mut value = if code == attr_type::MP_REACH_NLRI {
                    vec![0, 25, 70, 4, 192, 0, 2, 254, 0]
                } else {
                    vec![0, 25, 70]
                };
                value.extend_from_slice(&nlri);
                let mut bytes = vec![0x80, code, u8::try_from(value.len()).unwrap()];
                bytes.extend_from_slice(&value);
                let error = decode_path_attributes_revised(&bytes, true, true, &[]).unwrap_err();
                assert!(matches!(
                    error,
                    DecodeError::UpdateAttributeError {
                        subcode: update_subcode::OPTIONAL_ATTRIBUTE_ERROR,
                        ..
                    }
                ));
            }
        }
    }

    #[test]
    fn mp_reach_evpn_attribute_roundtrip() {
        use crate::evpn::{EthernetTagId, EvpnImet, EvpnRoute, RouteDistinguisher};
        let mp = MpReachNlri {
            afi: Afi::L2Vpn,
            safi: Safi::Evpn,
            next_hop: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 100)),
            link_local_next_hop: None,
            announced: vec![],
            flowspec_announced: vec![],
            evpn_announced: vec![EvpnRoute::Imet(EvpnImet {
                rd: RouteDistinguisher([0, 0, 0xFD, 0xE8, 0, 0, 0, 0x64]),
                ethernet_tag: EthernetTagId(100),
                originator_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 100)),
            })],
            bgpls_announced: vec![],
            labeled_announced: vec![],
            vpn_announced: vec![],
            rtc_announced: vec![],
            vpn_flowspec_announced: vec![],
        };
        let attr = PathAttribute::MpReachNlri(Box::new(mp));
        let mut buf = Vec::new();
        encode_path_attributes(std::slice::from_ref(&attr), &mut buf, true, false).unwrap();
        let decoded = decode_path_attributes(&buf, true, &[]).expect("decode");
        assert_eq!(decoded.len(), 1);
        assert_eq!(attr, decoded[0]);
        let PathAttribute::MpReachNlri(dec) = &decoded[0] else {
            panic!("not MP_REACH after decode");
        };
        assert_eq!(dec.afi, Afi::L2Vpn);
        assert_eq!(dec.safi, Safi::Evpn);
        assert_eq!(dec.evpn_announced.len(), 1);
        assert!(matches!(dec.evpn_announced[0], EvpnRoute::Imet(_)));
    }
    /// EVPN `MP_REACH` with an IPv6 VTEP next-hop. RFC 7432 §7.5
    /// allows the egress PE address to be IPv4 *or* IPv6; the
    /// IPv4 path was covered by `mp_reach_evpn_attribute_roundtrip`,
    /// the IPv6 path was the one validate-side audit gap. EVPN
    /// (AFI 25 / SAFI 70) uses a 16-byte single-address next-hop
    /// for IPv6 — there is no global+link-local 32-byte form here
    /// (that's RFC 2545 / unicast territory). Pinning it as a
    /// roundtrip catches any future regression in the EVPN-specific
    /// branch of `encode_mp_reach_nlri`, which is otherwise only
    /// exercised on the IPv4 path.
    #[test]
    fn mp_reach_evpn_ipv6_next_hop_roundtrip() {
        use crate::evpn::{EthernetTagId, EvpnImet, EvpnRoute, RouteDistinguisher};
        let vtep_v6: Ipv6Addr = "2001:db8:dead::1".parse().unwrap();
        let mp = MpReachNlri {
            afi: Afi::L2Vpn,
            safi: Safi::Evpn,
            next_hop: IpAddr::V6(vtep_v6),
            link_local_next_hop: None,
            announced: vec![],
            flowspec_announced: vec![],
            evpn_announced: vec![EvpnRoute::Imet(EvpnImet {
                rd: RouteDistinguisher([0, 0, 0xFD, 0xE8, 0, 0, 0, 0x64]),
                ethernet_tag: EthernetTagId(100),
                originator_ip: IpAddr::V6(vtep_v6),
            })],
            bgpls_announced: vec![],
            labeled_announced: vec![],
            vpn_announced: vec![],
            rtc_announced: vec![],
            vpn_flowspec_announced: vec![],
        };
        let attr = PathAttribute::MpReachNlri(Box::new(mp.clone()));
        let mut buf = Vec::new();
        encode_path_attributes(std::slice::from_ref(&attr), &mut buf, true, false).unwrap();
        // Wire-level shape check: NH-Len byte is 16 (16-byte single
        // IPv6 address; EVPN does NOT use the 32-byte global+LL form),
        // followed by the 16 octets of vtep_v6, then Reserved=0,
        // then EVPN NLRI.
        // Value layout from `encode_mp_reach_nlri`: AFI(2) + SAFI(1)
        // + NH-Len(1) + NH bytes + Reserved(1) + NLRI.
        // Walk past the attribute header (flags(1) + type(1) + len
        // octet(s)) to land on the value. With a single IMET route
        // the value comfortably fits a single-byte length so the
        // header is 3 bytes total.
        let extended = (buf[0] & 0x10) != 0;
        let value_off = if extended { 4 } else { 3 };
        assert_eq!(
            buf[value_off + 3],
            16,
            "EVPN IPv6 NH-Len must be 16, not 32"
        );
        assert_eq!(
            &buf[value_off + 4..value_off + 20],
            &vtep_v6.octets(),
            "encoded VTEP next-hop bytes must match the input"
        );
        let decoded = decode_path_attributes(&buf, true, &[]).expect("decode");
        assert_eq!(decoded.len(), 1);
        assert_eq!(PathAttribute::MpReachNlri(Box::new(mp)), decoded[0]);
        let PathAttribute::MpReachNlri(dec) = &decoded[0] else {
            panic!("not MP_REACH after decode");
        };
        assert_eq!(dec.afi, Afi::L2Vpn);
        assert_eq!(dec.safi, Safi::Evpn);
        assert_eq!(dec.next_hop, IpAddr::V6(vtep_v6));
        assert!(
            dec.link_local_next_hop.is_none(),
            "EVPN's 16-byte form must not synthesize a link-local next-hop"
        );
        assert_eq!(dec.evpn_announced.len(), 1);
        match &dec.evpn_announced[0] {
            EvpnRoute::Imet(imet) => {
                assert_eq!(imet.originator_ip, IpAddr::V6(vtep_v6));
                assert_eq!(imet.ethernet_tag, EthernetTagId(100));
            }
            other => panic!("expected IMET, got {other:?}"),
        }
    }
    /// EVPN (AFI 25 / SAFI 70) must reject the 32-byte global+
    /// link-local next-hop form. RFC 7432 §7.5 only permits a
    /// single IPv4 (4 bytes) or IPv6 (16 bytes) next-hop; the
    /// 32-byte form is RFC 2545 unicast-only territory. Pinning
    /// the rejection invariant catches a future regression that
    /// might broaden the L2VPN decoder by mistake.
    #[test]
    fn mp_reach_evpn_rejects_32byte_next_hop() {
        // Hand-crafted MP_REACH attribute: AFI=25 (L2VPN), SAFI=70
        // (EVPN), NH-Len=32 (illegal for EVPN), 32 bytes of
        // next-hop, Reserved=0, then zero bytes of NLRI.
        // Attribute header: flags=0x80 (optional non-transitive),
        // type=14 (MP_REACH), length=u8 = 4 + 32 + 1 = 37.
        let mut attr = vec![0x80u8, 14, 37];
        attr.extend_from_slice(&[
            0x00, 0x19, // AFI = 25 (L2VPN)
            0x46, // SAFI = 70 (EVPN)
            0x20, // NH-Len = 32 (illegal for L2VPN)
        ]);
        attr.extend(std::iter::repeat_n(0u8, 32)); // 32 NH bytes
        attr.push(0); // Reserved
        let err = decode_path_attributes(&attr, true, &[]).unwrap_err();
        assert_mp_optional_attribute_error(err, &attr, "L2VPN next-hop length 32");
    }
    #[test]
    fn mp_unreach_evpn_attribute_roundtrip() {
        use crate::evpn::{EthernetSegmentIdentifier, EvpnEs, EvpnRoute, RouteDistinguisher};
        let mp = MpUnreachNlri {
            afi: Afi::L2Vpn,
            safi: Safi::Evpn,
            withdrawn: vec![],
            flowspec_withdrawn: vec![],
            evpn_withdrawn: vec![EvpnRoute::Es(EvpnEs {
                rd: RouteDistinguisher([0, 0, 0xFD, 0xE8, 0, 0, 0, 0x64]),
                esi: EthernetSegmentIdentifier([1, 2, 3, 4, 5, 6, 7, 8, 9, 10]),
                originator_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            })],
            bgpls_withdrawn: vec![],
            labeled_withdrawn: vec![],
            vpn_withdrawn: vec![],
            rtc_withdrawn: vec![],
            vpn_flowspec_withdrawn: vec![],
        };
        let attr = PathAttribute::MpUnreachNlri(Box::new(mp));
        let mut buf = Vec::new();
        encode_path_attributes(std::slice::from_ref(&attr), &mut buf, true, false).unwrap();
        let decoded = decode_path_attributes(&buf, true, &[]).expect("decode");
        assert_eq!(decoded.len(), 1);
        assert_eq!(attr, decoded[0]);
    }
    #[test]
    fn rfc_rule_bgpls_ipv6_next_hop_pair_has_one_rd_only_for_vpn() {
        let global: Ipv6Addr = "2001:db8::7".parse().unwrap();
        let local: Ipv6Addr = "fe80::9".parse().unwrap();
        for safi in [Safi::BgpLs, Safi::BgpLsVpn] {
            let vpn = safi == Safi::BgpLsVpn;
            let route = bgpls_node(vpn.then_some([1; 8]));
            let reach = |second: Ipv6Addr, extra_rd: bool| {
                let mut value = (Afi::BgpLs as u16).to_be_bytes().to_vec();
                value.push(safi as u8);
                value.push(if extra_rd {
                    48
                } else if vpn {
                    40
                } else {
                    32
                });
                if vpn {
                    value.extend([0; 8]);
                }
                value.extend(global.octets());
                if extra_rd {
                    value.extend([0; 8]);
                }
                value.extend(second.octets());
                value.push(0);
                crate::bgpls::encode_bgpls_nlri(std::slice::from_ref(&route), &mut value).unwrap();
                let mut attrs = valid_origin_bytes();
                attrs.extend(valid_as_path_bytes());
                attrs.extend(attr_bytes(attr_flags::OPTIONAL, 14, &value));
                decode_path_attributes_revised(&attrs, true, false, &[])
            };
            for second in [local, global] {
                let decoded = reach(second, false).unwrap();
                assert_eq!(decoded.malformed, []);
                let [.., PathAttribute::MpReachNlri(mp)] = decoded.attributes.as_slice() else {
                    panic!("missing BGP-LS MP_REACH");
                };
                assert_eq!(mp.next_hop, IpAddr::V6(global));
                assert_eq!(mp.link_local_next_hop, Some(second));
                let verdict =
                    crate::validate::validate_update_attributes(&decoded.attributes, true, false);
                if second == local {
                    verdict.unwrap();
                } else {
                    let error = verdict.unwrap_err();
                    assert_eq!(error.subcode, update_subcode::INVALID_NEXT_HOP);
                    assert_eq!(error.disposition, ErrorDisposition::TreatAsWithdraw);
                }
            }
            if vpn {
                assert!(reach(local, true).is_err(), "two RDs are not an LS VPN hop");
            }
        }
    }

    #[test]
    fn rfc_rule_bgpls_attribute_order_is_not_descriptor_order() {
        // Unknown TLV 65000 followed by 1024. Only NLRI descriptors require sorting.
        let value = [0xfd, 0xe8, 0, 1, 7, 4, 0, 0, 1, 0x80];
        let attrs = attr_bytes(attr_flags::OPTIONAL, 29, &value);
        let decoded = decode_path_attributes_revised(&attrs, true, false, &[]).unwrap();
        assert_eq!(decoded.malformed, []);
        let [PathAttribute::Unknown(raw)] = decoded.attributes.as_slice() else {
            panic!("missing BGP-LS attribute");
        };
        assert_eq!(raw.type_code, 29);
        assert_eq!(raw.data.as_ref(), value);
    }

    fn bgpls_test_payload() -> bytes::Bytes {
        bytes::Bytes::from_static(&[
            2, // IS-IS Level 2 protocol-id.
            0, 0, 0, 0, 0, 0, 0, 42, // Identifier.
            0, 1, 0, 1, 0xaa, // One descriptor TLV.
        ])
    }
    fn bgpls_node(route_distinguisher: Option<[u8; 8]>) -> crate::bgpls::BgpLsNlri {
        crate::bgpls::BgpLsNlri::try_new(
            crate::bgpls::BgpLsNlriType::Node,
            route_distinguisher,
            bgpls_test_payload(),
        )
        .expect("test BGP-LS NLRI encodes")
    }
    #[test]
    fn mp_reach_bgpls_attribute_roundtrip() {
        let route = bgpls_node(None);
        let mp = MpReachNlri {
            afi: Afi::BgpLs,
            safi: Safi::BgpLs,
            next_hop: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            link_local_next_hop: None,
            announced: vec![],
            flowspec_announced: vec![],
            evpn_announced: vec![],
            bgpls_announced: vec![route.clone()],
            labeled_announced: vec![],
            vpn_announced: vec![],
            rtc_announced: vec![],
            vpn_flowspec_announced: vec![],
        };
        let attr = PathAttribute::MpReachNlri(Box::new(mp.clone()));
        let mut buf = Vec::new();
        encode_path_attributes(std::slice::from_ref(&attr), &mut buf, true, false).unwrap();
        let decoded = decode_path_attributes(&buf, true, &[]).expect("decode BGP-LS MP_REACH");
        assert_eq!(decoded, vec![PathAttribute::MpReachNlri(Box::new(mp))]);
        let PathAttribute::MpReachNlri(decoded_mp) = &decoded[0] else {
            panic!("not MP_REACH after decode");
        };
        assert_eq!(decoded_mp.bgpls_announced, vec![route]);
        assert_eq!(decoded_mp.announced.len(), 0);
        assert_eq!(decoded_mp.flowspec_announced.len(), 0);
        assert_eq!(decoded_mp.evpn_announced.len(), 0);
    }
    #[test]
    fn mp_unreach_bgpls_vpn_attribute_roundtrip() {
        let rd = [0, 0, 0xfd, 0xe8, 0, 0, 0, 42];
        let route = bgpls_node(Some(rd));
        let mp = MpUnreachNlri {
            afi: Afi::BgpLs,
            safi: Safi::BgpLsVpn,
            withdrawn: vec![],
            flowspec_withdrawn: vec![],
            evpn_withdrawn: vec![],
            bgpls_withdrawn: vec![route.clone()],
            labeled_withdrawn: vec![],
            vpn_withdrawn: vec![],
            rtc_withdrawn: vec![],
            vpn_flowspec_withdrawn: vec![],
        };
        let attr = PathAttribute::MpUnreachNlri(Box::new(mp.clone()));
        let mut buf = Vec::new();
        encode_path_attributes(std::slice::from_ref(&attr), &mut buf, true, false).unwrap();
        let decoded =
            decode_path_attributes(&buf, true, &[]).expect("decode BGP-LS VPN MP_UNREACH");
        assert_eq!(decoded, vec![PathAttribute::MpUnreachNlri(Box::new(mp))]);
        let PathAttribute::MpUnreachNlri(decoded_mp) = &decoded[0] else {
            panic!("not MP_UNREACH after decode");
        };
        assert_eq!(decoded_mp.bgpls_withdrawn, vec![route]);
        assert_eq!(decoded_mp.withdrawn.len(), 0);
        assert_eq!(decoded_mp.flowspec_withdrawn.len(), 0);
        assert_eq!(decoded_mp.evpn_withdrawn.len(), 0);
    }
    #[test]
    fn mp_reach_bgpls_addpath_rejected() {
        let route = bgpls_node(None);
        let attr = PathAttribute::MpReachNlri(Box::new(MpReachNlri {
            afi: Afi::BgpLs,
            safi: Safi::BgpLs,
            next_hop: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            link_local_next_hop: None,
            announced: vec![],
            flowspec_announced: vec![],
            evpn_announced: vec![],
            bgpls_announced: vec![route],
            labeled_announced: vec![],
            vpn_announced: vec![],
            rtc_announced: vec![],
            vpn_flowspec_announced: vec![],
        }));
        let mut buf = Vec::new();
        encode_path_attributes(&[attr], &mut buf, true, false).unwrap();
        let err = decode_path_attributes(&buf, true, &[(Afi::BgpLs, Safi::BgpLs)])
            .expect_err("BGP-LS Add-Path must fail closed");
        assert_mp_optional_attribute_error(err, &buf, "BGP-LS Add-Path is not supported");
    }
    #[test]
    fn mp_reach_bgpls_vpn_rejects_nonzero_next_hop_rd() {
        let route = bgpls_node(Some([0, 0, 0xfd, 0xe8, 0, 0, 0, 42]));
        let mut nlri = Vec::new();
        crate::bgpls::encode_bgpls_nlri(&[route], &mut nlri).expect("encode BGP-LS VPN NLRI");
        let mut value = Vec::new();
        value.extend_from_slice(&(Afi::BgpLs as u16).to_be_bytes());
        value.push(Safi::BgpLsVpn as u8);
        value.push(12);
        value.extend_from_slice(&[0, 0, 0xfd, 0xe8, 0, 0, 0, 42]);
        value.extend_from_slice(&[192, 0, 2, 1]);
        value.push(0);
        value.extend_from_slice(&nlri);
        let value_len =
            u8::try_from(value.len()).expect("fixture MP_REACH value length fits in one octet");
        let mut attr = vec![attr_flags::OPTIONAL, 14, value_len];
        attr.extend_from_slice(&value);
        let err = decode_path_attributes(&attr, true, &[])
            .expect_err("BGP-LS VPN next-hop RD must be all zero");
        assert_mp_optional_attribute_error(err, &attr, "next-hop RD must be all zero");
    }
    #[test]
    fn mp_reach_bgpls_rejects_8_byte_next_hop() {
        let route = bgpls_node(None);
        let mut nlri = Vec::new();
        crate::bgpls::encode_bgpls_nlri(&[route], &mut nlri).expect("encode BGP-LS NLRI");
        let mut value = Vec::new();
        value.extend_from_slice(&(Afi::BgpLs as u16).to_be_bytes());
        value.push(Safi::BgpLs as u8);
        value.push(8); // NH-Len: neither 4, 16, nor 32
        value.extend_from_slice(&[192, 0, 2, 1, 192, 0, 2, 2]);
        value.push(0);
        value.extend_from_slice(&nlri);
        let value_len =
            u8::try_from(value.len()).expect("fixture MP_REACH value length fits in one octet");
        let mut attr = vec![attr_flags::OPTIONAL, 14, value_len];
        attr.extend_from_slice(&value);
        let err = decode_path_attributes(&attr, true, &[])
            .expect_err("BGP-LS next-hop must be 4, 16, or 32 bytes");
        assert_mp_optional_attribute_error(err, &attr, "BGP-LS next-hop length 8");
    }
    fn vpn_rd() -> crate::evpn::RouteDistinguisher {
        crate::evpn::RouteDistinguisher([0, 0, 0xFD, 0xE8, 0, 0, 0, 1])
    }
    fn vpnv4_nlri(label: u32) -> crate::vpn::VpnNlri {
        crate::vpn::VpnNlri {
            labels: vec![crate::vpn::MplsLabelEntry::try_new(label, 0, true).unwrap()],
            route_distinguisher: vpn_rd(),
            prefix: crate::vpn::VpnPrefix::v4(Ipv4Addr::new(10, 1, 0, 0), 24).unwrap(),
        }
    }
    fn vpnv6_nlri(label: u32) -> crate::vpn::VpnNlri {
        crate::vpn::VpnNlri {
            labels: vec![crate::vpn::MplsLabelEntry::try_new(label, 0, true).unwrap()],
            route_distinguisher: vpn_rd(),
            prefix: crate::vpn::VpnPrefix::v6("2001:db8:100::".parse().unwrap(), 48).unwrap(),
        }
    }
    fn vpn_entry(path_id: u32, nlri: crate::vpn::VpnNlri) -> crate::vpn::VpnNlriEntry {
        crate::vpn::VpnNlriEntry { path_id, nlri }
    }
    fn labeled_nlri(label: u32) -> crate::labeled::LabeledNlri {
        crate::labeled::LabeledNlri {
            labels: vec![crate::vpn::MplsLabelEntry::try_new(label, 0, true).unwrap()],
            prefix: Prefix::V4(crate::nlri::Ipv4Prefix::new(Ipv4Addr::new(10, 1, 0, 0), 24)),
        }
    }
    fn labeled_v6_nlri(label: u32) -> crate::labeled::LabeledNlri {
        crate::labeled::LabeledNlri {
            labels: vec![crate::vpn::MplsLabelEntry::try_new(label, 0, true).unwrap()],
            prefix: Prefix::V6(crate::nlri::Ipv6Prefix::new(
                "2001:db8:100::".parse().unwrap(),
                48,
            )),
        }
    }
    fn labeled_entry(
        path_id: u32,
        nlri: crate::labeled::LabeledNlri,
    ) -> crate::labeled::LabeledNlriEntry {
        crate::labeled::LabeledNlriEntry { path_id, nlri }
    }
    #[test]
    fn mp_reach_vpn_attribute_roundtrip() {
        let route = vpnv4_nlri(24_017);
        let mp = MpReachNlri {
            afi: Afi::Ipv4,
            safi: Safi::MplsVpn,
            next_hop: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            link_local_next_hop: None,
            announced: vec![],
            flowspec_announced: vec![],
            evpn_announced: vec![],
            bgpls_announced: vec![],
            labeled_announced: vec![],
            vpn_announced: vec![vpn_entry(0, route.clone())],
            rtc_announced: vec![],
            vpn_flowspec_announced: vec![],
        };
        let attr = PathAttribute::MpReachNlri(Box::new(mp.clone()));
        let mut buf = Vec::new();
        encode_path_attributes(std::slice::from_ref(&attr), &mut buf, true, false).unwrap();
        let decoded = decode_path_attributes(&buf, true, &[]).expect("decode VPN MP_REACH");
        assert_eq!(decoded, vec![PathAttribute::MpReachNlri(Box::new(mp))]);
        let PathAttribute::MpReachNlri(decoded_mp) = &decoded[0] else {
            panic!("not MP_REACH after decode");
        };
        assert_eq!(decoded_mp.next_hop, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
        assert_eq!(decoded_mp.vpn_announced, vec![vpn_entry(0, route)]);
        assert_eq!(decoded_mp.vpn_announced[0].nlri.labels[0].label, 24_017);
        assert_eq!(
            decoded_mp.vpn_announced[0].nlri.route_distinguisher,
            vpn_rd()
        );
        assert_eq!(decoded_mp.announced.len(), 0);
    }
    /// LAN-217: a `VPNv6` `MP_REACH` carrying an RFC 4659 §3.2.1.1 48-byte
    /// two-address next-hop (RD + global, RD + link-local) must emit the
    /// 48-byte form and round-trip the link-local half, so a route reflector
    /// re-advertising the route preserves `VPNv6` link-local forwarding.
    #[test]
    fn mp_reach_vpnv6_link_local_next_hop_roundtrip() {
        let global: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let link_local: Ipv6Addr = "fe80::1".parse().unwrap();
        let route = vpnv6_nlri(100);
        let mp = MpReachNlri {
            afi: Afi::Ipv6,
            safi: Safi::MplsVpn,
            next_hop: IpAddr::V6(global),
            link_local_next_hop: Some(link_local),
            announced: vec![],
            flowspec_announced: vec![],
            evpn_announced: vec![],
            bgpls_announced: vec![],
            labeled_announced: vec![],
            vpn_announced: vec![vpn_entry(0, route.clone())],
            rtc_announced: vec![],
            vpn_flowspec_announced: vec![],
        };
        let attr = PathAttribute::MpReachNlri(Box::new(mp.clone()));
        let mut buf = Vec::new();
        encode_path_attributes(std::slice::from_ref(&attr), &mut buf, true, false).unwrap();
        // Value layout after the 3-byte attribute header: AFI(2) SAFI(1)
        // NH-Len(1); NH-Len must be 48 (RD + global, RD + link-local), not 24.
        assert_eq!(buf[6], 48, "VPNv6 two-address next-hop must be 48 bytes");
        let decoded = decode_path_attributes(&buf, true, &[]).expect("decode VPNv6 MP_REACH");
        let PathAttribute::MpReachNlri(decoded_mp) = &decoded[0] else {
            panic!("not MP_REACH after decode");
        };
        assert_eq!(decoded_mp.next_hop, IpAddr::V6(global));
        assert_eq!(
            decoded_mp.link_local_next_hop,
            Some(link_local),
            "VPNv6 link-local next-hop must survive encode/decode"
        );
        assert_eq!(decoded, vec![PathAttribute::MpReachNlri(Box::new(mp))]);
    }
    #[test]
    fn mp_unreach_vpnv6_attribute_roundtrip() {
        // RFC 8277 §2.4: a withdrawn VPN NLRI carries a 3-octet compatibility
        // field (0x800000 on transmission, ignored on receipt), not a label
        // stack. Withdraw entries therefore carry no labels.
        let mut route = vpnv6_nlri(0);
        route.labels = vec![];
        let mp = MpUnreachNlri {
            afi: Afi::Ipv6,
            safi: Safi::MplsVpn,
            withdrawn: vec![],
            flowspec_withdrawn: vec![],
            evpn_withdrawn: vec![],
            bgpls_withdrawn: vec![],
            labeled_withdrawn: vec![],
            vpn_withdrawn: vec![vpn_entry(0, route.clone())],
            rtc_withdrawn: vec![],
            vpn_flowspec_withdrawn: vec![],
        };
        let attr = PathAttribute::MpUnreachNlri(Box::new(mp.clone()));
        let mut buf = Vec::new();
        encode_path_attributes(std::slice::from_ref(&attr), &mut buf, true, false).unwrap();
        // Wire layout: flags, type=15, len, AFI(2), SAFI(1), then the NLRI —
        // whose label position must be the 0x800000 compatibility value.
        assert_eq!(&buf[6], &(24 + 64 + 48), "NLRI bit length");
        assert_eq!(&buf[7..10], &[0x80, 0x00, 0x00], "compatibility field");
        let decoded = decode_path_attributes(&buf, true, &[]).expect("decode VPNv6 MP_UNREACH");
        assert_eq!(decoded, vec![PathAttribute::MpUnreachNlri(Box::new(mp))]);
        let PathAttribute::MpUnreachNlri(decoded_mp) = &decoded[0] else {
            panic!("not MP_UNREACH after decode");
        };
        assert_eq!(decoded_mp.vpn_withdrawn, vec![vpn_entry(0, route)]);
        assert_eq!(decoded_mp.vpn_withdrawn[0].nlri.labels.len(), 0);
    }
    #[test]
    fn mp_unreach_vpn_withdraw_ignores_label_position_value() {
        // Receivers MUST ignore the compatibility field's value entirely
        // (RFC 8277 §2.4) — some implementations echo the announced label
        // (with a real BOS bit) instead of 0x800000. Announce-mode label
        // parsing would mis-parse this; withdraw-mode must accept it.
        let mut value = Vec::new();
        value.extend_from_slice(&(Afi::Ipv4 as u16).to_be_bytes());
        value.push(Safi::MplsVpn as u8);
        value.push(24 + 64 + 24); // NLRI bit length
        // Label 100, TC 0, S=1 — a real label entry, not 0x800000.
        value.extend_from_slice(&[0x00, 0x06, 0x41]);
        value.extend_from_slice(&vpn_rd().0);
        value.extend_from_slice(&[10, 1, 0]); // 10.1.0.0/24
        let value_len = u8::try_from(value.len()).unwrap();
        let mut attr = vec![attr_flags::OPTIONAL, 15, value_len];
        attr.extend_from_slice(&value);
        let decoded =
            decode_path_attributes(&attr, true, &[]).expect("withdraw with echoed label decodes");
        let PathAttribute::MpUnreachNlri(mp) = &decoded[0] else {
            panic!("not MP_UNREACH after decode");
        };
        assert_eq!(mp.vpn_withdrawn.len(), 1);
        assert_eq!(mp.vpn_withdrawn[0].nlri.route_distinguisher, vpn_rd());
        assert_eq!(mp.vpn_withdrawn[0].nlri.prefix.to_string(), "10.1.0.0/24");
        assert_eq!(mp.vpn_withdrawn[0].nlri.labels.len(), 0);
    }
    #[test]
    fn mp_reach_vpn_addpath_roundtrip() {
        // RFC 7911 for SAFI 128: each NLRI carries a 4-octet path ID when
        // the family is in the negotiated Add-Path set — both encode and
        // decode dispatch on `add_path_families` / `add_path_mp`.
        let mp = MpReachNlri {
            afi: Afi::Ipv4,
            safi: Safi::MplsVpn,
            next_hop: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            link_local_next_hop: None,
            announced: vec![],
            flowspec_announced: vec![],
            evpn_announced: vec![],
            bgpls_announced: vec![],
            labeled_announced: vec![],
            vpn_announced: vec![vpn_entry(1, vpnv4_nlri(100)), vpn_entry(2, vpnv4_nlri(200))],
            rtc_announced: vec![],
            vpn_flowspec_announced: vec![],
        };
        let attr = PathAttribute::MpReachNlri(Box::new(mp.clone()));
        let mut buf = Vec::new();
        encode_path_attributes(std::slice::from_ref(&attr), &mut buf, true, true).unwrap();
        let decoded = decode_path_attributes(&buf, true, &[(Afi::Ipv4, Safi::MplsVpn)])
            .expect("decode VPN Add-Path MP_REACH");
        assert_eq!(decoded, vec![PathAttribute::MpReachNlri(Box::new(mp))]);
    }
    #[test]
    fn mp_unreach_vpn_addpath_roundtrip() {
        // Withdraw-mode Add-Path: path_id(4) | len | compatibility field |
        // RD | prefix per entry (RFC 7911 + RFC 8277 §2.4).
        let mut route = vpnv6_nlri(0);
        route.labels = vec![];
        let mp = MpUnreachNlri {
            afi: Afi::Ipv6,
            safi: Safi::MplsVpn,
            withdrawn: vec![],
            flowspec_withdrawn: vec![],
            evpn_withdrawn: vec![],
            bgpls_withdrawn: vec![],
            labeled_withdrawn: vec![],
            vpn_withdrawn: vec![vpn_entry(7, route)],
            rtc_withdrawn: vec![],
            vpn_flowspec_withdrawn: vec![],
        };
        let attr = PathAttribute::MpUnreachNlri(Box::new(mp.clone()));
        let mut buf = Vec::new();
        encode_path_attributes(std::slice::from_ref(&attr), &mut buf, true, true).unwrap();
        // Wire layout: flags, type=15, len, AFI(2), SAFI(1), then path_id(4)
        // and the compatibility field in the label position.
        assert_eq!(&buf[6..10], &7u32.to_be_bytes(), "path_id");
        assert_eq!(&buf[11..14], &[0x80, 0x00, 0x00], "compatibility field");
        let decoded = decode_path_attributes(&buf, true, &[(Afi::Ipv6, Safi::MplsVpn)])
            .expect("decode VPN Add-Path MP_UNREACH");
        assert_eq!(decoded, vec![PathAttribute::MpUnreachNlri(Box::new(mp))]);
    }
    #[test]
    fn mp_reach_vpn_rejects_nonzero_next_hop_rd() {
        let mut nlri = Vec::new();
        crate::vpn::encode_vpnv4_nlri(&[vpnv4_nlri(100)], &mut nlri).expect("encode VPN NLRI");
        let mut value = Vec::new();
        value.extend_from_slice(&(Afi::Ipv4 as u16).to_be_bytes());
        value.push(Safi::MplsVpn as u8);
        value.push(12); // NH-Len
        value.extend_from_slice(&[0, 0, 0xfd, 0xe8, 0, 0, 0, 1]); // non-zero RD
        value.extend_from_slice(&[192, 0, 2, 1]);
        value.push(0); // Reserved
        value.extend_from_slice(&nlri);
        let value_len = u8::try_from(value.len()).unwrap();
        let mut attr = vec![attr_flags::OPTIONAL, 14, value_len];
        attr.extend_from_slice(&value);
        let err =
            decode_path_attributes(&attr, true, &[]).expect_err("VPN next-hop RD must be all zero");
        assert_mp_optional_attribute_error(err, &attr, "next-hop RD must be all zero");
    }
    #[test]
    fn mp_reach_vpn_rejects_16_byte_next_hop() {
        let mut nlri = Vec::new();
        crate::vpn::encode_vpnv4_nlri(&[vpnv4_nlri(100)], &mut nlri).expect("encode VPN NLRI");
        let mut value = Vec::new();
        value.extend_from_slice(&(Afi::Ipv4 as u16).to_be_bytes());
        value.push(Safi::MplsVpn as u8);
        value.push(16); // NH-Len: neither 12, 24, nor 48
        value.extend_from_slice(&[0; 8]); // zero RD
        value.extend_from_slice(&[192, 0, 2, 1, 192, 0, 2, 2]);
        value.push(0); // Reserved
        value.extend_from_slice(&nlri);
        let value_len = u8::try_from(value.len()).unwrap();
        let mut attr = vec![attr_flags::OPTIONAL, 14, value_len];
        attr.extend_from_slice(&value);
        let err = decode_path_attributes(&attr, true, &[])
            .expect_err("VPN next-hop must be 12, 24, or 48 bytes");
        assert_mp_optional_attribute_error(err, &attr, "VPN next-hop length 16");
    }
    #[test]
    fn mp_reach_vpnv6_rejects_12_byte_next_hop() {
        let mut nlri = Vec::new();
        crate::vpn::encode_vpnv6_nlri(&[vpnv6_nlri(16_000)], &mut nlri).expect("encode VPNv6 NLRI");
        for (nh_len, nh_bytes) in [
            (
                12_u8,
                vec![0, 0, 0, 0, 0, 0, 0, 0, 192, 0, 2, 1], // zero RD + IPv4
            ),
            (
                16_u8,
                vec![0, 0, 0, 0, 0, 0, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2],
            ),
        ] {
            let mut value = Vec::new();
            value.extend_from_slice(&(Afi::Ipv6 as u16).to_be_bytes());
            value.push(Safi::MplsVpn as u8);
            value.push(nh_len);
            value.extend_from_slice(&nh_bytes);
            value.push(0); // Reserved
            value.extend_from_slice(&nlri);
            let value_len = u8::try_from(value.len()).unwrap();
            let mut attr = vec![attr_flags::OPTIONAL, 14, value_len];
            attr.extend_from_slice(&value);
            let expected = format!("VPNv6 next-hop length {nh_len} (expected 24 or 48)");
            let err = decode_path_attributes(&attr, true, &[])
                .expect_err("VPNv6 next-hop must be 24 or 48 bytes");
            assert_mp_optional_attribute_error(err, &attr, &expected);
            let revised_err = decode_path_attributes_revised(&attr, true, false, &[])
                .expect_err("revised decoder must also reject bad VPNv6 next-hop length");
            assert_mp_optional_attribute_error(revised_err, &attr, &expected);
        }
    }
    #[test]
    fn mp_reach_vpn_next_hop_lengths_for_both_afis() {
        let v4_entry = vpn_entry(0, vpnv4_nlri(100));
        let v6_entry = vpn_entry(0, vpnv6_nlri(16_000));
        let v4_nh = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let v6_nh = IpAddr::V6("2001:db8::1".parse().unwrap());
        let ll_nh: Ipv6Addr = "fe80::1".parse().unwrap();

        let cases = [
            (Afi::Ipv4, v4_nh, None, 12_u8, v4_entry.clone()),
            (Afi::Ipv4, v6_nh, None, 24_u8, v4_entry.clone()),
            (Afi::Ipv4, v6_nh, Some(ll_nh), 48_u8, v4_entry),
            (Afi::Ipv6, v6_nh, None, 24_u8, v6_entry.clone()),
            (Afi::Ipv6, v6_nh, Some(ll_nh), 48_u8, v6_entry),
        ];
        for (afi, next_hop, link_local_next_hop, expected_nh_len, entry) in cases {
            let mp = MpReachNlri {
                afi,
                safi: Safi::MplsVpn,
                next_hop,
                link_local_next_hop,
                announced: vec![],
                flowspec_announced: vec![],
                evpn_announced: vec![],
                bgpls_announced: vec![],
                labeled_announced: vec![],
                vpn_announced: vec![entry],
                rtc_announced: vec![],
                vpn_flowspec_announced: vec![],
            };
            let attr = PathAttribute::MpReachNlri(Box::new(mp.clone()));
            let mut buf = Vec::new();
            encode_path_attributes(std::slice::from_ref(&attr), &mut buf, true, false).unwrap();
            assert_eq!(buf[6], expected_nh_len, "afi={afi:?} nh={next_hop}");
            let decoded = decode_path_attributes(&buf, true, &[])
                .unwrap_or_else(|e| panic!("afi={afi:?} nh_len={expected_nh_len}: {e}"));
            assert_eq!(decoded, vec![PathAttribute::MpReachNlri(Box::new(mp))]);
        }
    }
    #[test]
    fn mp_reach_vpnv6_48_byte_next_hop_roundtrip() {
        let route = vpnv6_nlri(16_000);
        let mp = MpReachNlri {
            afi: Afi::Ipv6,
            safi: Safi::MplsVpn,
            next_hop: IpAddr::V6("2001:db8::1".parse().unwrap()),
            link_local_next_hop: Some("fe80::1".parse().unwrap()),
            announced: vec![],
            flowspec_announced: vec![],
            evpn_announced: vec![],
            bgpls_announced: vec![],
            labeled_announced: vec![],
            vpn_announced: vec![vpn_entry(0, route)],
            rtc_announced: vec![],
            vpn_flowspec_announced: vec![],
        };
        let attr = PathAttribute::MpReachNlri(Box::new(mp.clone()));
        let mut buf = Vec::new();
        encode_path_attributes(std::slice::from_ref(&attr), &mut buf, true, false).unwrap();
        // NH-Len must be 48: RD + global, RD + link-local.
        assert_eq!(buf[6], 48, "48-byte RD-prefixed dual next-hop");
        let decoded = decode_path_attributes(&buf, true, &[]).expect("decode 48-byte VPN NH");
        assert_eq!(decoded, vec![PathAttribute::MpReachNlri(Box::new(mp))]);
    }
    fn rtc_nlri_96() -> crate::rtc::RtcNlri {
        // RT:65001:100 from origin AS 65001, full 96-bit prefix.
        crate::rtc::RtcNlri::new(65001, 0x0002_FDE9_0000_0064, 96).unwrap()
    }
    #[test]
    fn mp_reach_rtc_attribute_roundtrip() {
        // Includes the zero-length default NLRI alongside a /96 to pin the
        // one-codec-for-both behavior through the attribute layer.
        let mp = MpReachNlri {
            afi: Afi::Ipv4,
            safi: Safi::RtConstrain,
            next_hop: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            link_local_next_hop: None,
            announced: vec![],
            flowspec_announced: vec![],
            evpn_announced: vec![],
            bgpls_announced: vec![],
            labeled_announced: vec![],
            vpn_announced: vec![],
            rtc_announced: vec![crate::rtc::RtcNlri::DEFAULT, rtc_nlri_96()],
            vpn_flowspec_announced: vec![],
        };
        let attr = PathAttribute::MpReachNlri(Box::new(mp.clone()));
        let mut buf = Vec::new();
        encode_path_attributes(std::slice::from_ref(&attr), &mut buf, true, false).unwrap();
        // Plain 4-byte next-hop — no RD prefix (unlike SAFI 128).
        assert_eq!(buf[6], 4, "RTC next-hop is an ordinary 4-byte address");
        let decoded = decode_path_attributes(&buf, true, &[]).expect("decode RTC MP_REACH");
        assert_eq!(decoded, vec![PathAttribute::MpReachNlri(Box::new(mp))]);
        let PathAttribute::MpReachNlri(decoded_mp) = &decoded[0] else {
            panic!("not MP_REACH after decode");
        };
        assert!(decoded_mp.rtc_announced[0].is_default());
        assert_eq!(decoded_mp.rtc_announced[1], rtc_nlri_96());
        assert_eq!(decoded_mp.announced.len(), 0);
    }
    #[test]
    fn mp_unreach_rtc_attribute_roundtrip() {
        let mp = MpUnreachNlri {
            afi: Afi::Ipv4,
            safi: Safi::RtConstrain,
            withdrawn: vec![],
            flowspec_withdrawn: vec![],
            evpn_withdrawn: vec![],
            bgpls_withdrawn: vec![],
            labeled_withdrawn: vec![],
            vpn_withdrawn: vec![],
            rtc_withdrawn: vec![rtc_nlri_96()],
            vpn_flowspec_withdrawn: vec![],
        };
        let attr = PathAttribute::MpUnreachNlri(Box::new(mp.clone()));
        let mut buf = Vec::new();
        encode_path_attributes(std::slice::from_ref(&attr), &mut buf, true, false).unwrap();
        let decoded = decode_path_attributes(&buf, true, &[]).expect("decode RTC MP_UNREACH");
        assert_eq!(decoded, vec![PathAttribute::MpUnreachNlri(Box::new(mp))]);
    }
    #[test]
    fn mp_reach_rtc_addpath_rejected() {
        let attr = PathAttribute::MpReachNlri(Box::new(MpReachNlri {
            afi: Afi::Ipv4,
            safi: Safi::RtConstrain,
            next_hop: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            link_local_next_hop: None,
            announced: vec![],
            flowspec_announced: vec![],
            evpn_announced: vec![],
            bgpls_announced: vec![],
            labeled_announced: vec![],
            vpn_announced: vec![],
            rtc_announced: vec![rtc_nlri_96()],
            vpn_flowspec_announced: vec![],
        }));
        let mut buf = Vec::new();
        encode_path_attributes(&[attr], &mut buf, true, false).unwrap();
        let err = decode_path_attributes(&buf, true, &[(Afi::Ipv4, Safi::RtConstrain)])
            .expect_err("RTC Add-Path must fail closed");
        assert_mp_optional_attribute_error(err, &buf, "RTC Add-Path is not supported");
    }
    #[test]
    fn mp_reach_ipv6_rtc_stays_rejected() {
        // RFC 4684 defines RT-Constrain for AFI 1 only.
        let mut value = Vec::new();
        value.extend_from_slice(&(Afi::Ipv6 as u16).to_be_bytes());
        value.push(Safi::RtConstrain as u8);
        value.push(4); // NH-Len
        value.extend_from_slice(&[192, 0, 2, 1]);
        value.push(0); // Reserved
        value.push(0); // default NLRI
        let value_len = u8::try_from(value.len()).unwrap();
        let mut attr = vec![attr_flags::OPTIONAL, 14, value_len];
        attr.extend_from_slice(&value);
        let err =
            decode_path_attributes(&attr, true, &[]).expect_err("(IPv6, RTC) must stay rejected");
        assert_mp_optional_attribute_error(err, &attr, "unsupported AFI/SAFI 2/132");
    }
    // ---- EVPN extended community typed accessors (RFC 7432 / 8365 / 9135) ---
    #[test]
    fn ext_comm_rfc8097_origin_validation_state_encoding() {
        // RFC 8097 §2: high-order octet 0x43 (non-transitive), low-order
        // 0x00, five reserved zero bytes, state in the last octet
        // (0 = valid, 1 = not found, 2 = invalid).
        for (ec, state) in [
            (ExtendedCommunity::ORIGIN_VALIDATION_VALID, 0u8),
            (ExtendedCommunity::ORIGIN_VALIDATION_NOT_FOUND, 1),
            (ExtendedCommunity::ORIGIN_VALIDATION_INVALID, 2),
        ] {
            assert_eq!(
                ec.as_u64().to_be_bytes(),
                [0x43, 0x00, 0, 0, 0, 0, 0, state]
            );
            assert_eq!(ec.type_byte(), 0x43);
            assert_eq!(ec.subtype(), 0x00);
            assert!(!ec.is_transitive(), "RFC 8097 is non-transitive");
            assert_eq!(
                ExtendedCommunity::new(u64::from_be_bytes([0x43, 0x00, 0, 0, 0, 0, 0, state])),
                ec,
                "decode roundtrip"
            );
            // Not an RT/RO — the two-part decoders must not claim it.
            assert_eq!(ec.route_target(), None);
            assert_eq!(ec.route_origin(), None);
        }
        assert_eq!(
            ExtendedCommunity::ORIGIN_VALIDATION_INVALID.to_string(),
            "OV_INVALID"
        );
        assert_eq!(
            ExtendedCommunity::ORIGIN_VALIDATION_VALID.to_string(),
            "OV_VALID"
        );
        assert_eq!(
            ExtendedCommunity::ORIGIN_VALIDATION_NOT_FOUND.to_string(),
            "OV_NOT_FOUND"
        );
    }

    #[test]
    fn ext_comm_bgp_encapsulation_vxlan() {
        let c = ExtendedCommunity::bgp_encapsulation(8); // VXLAN
        assert_eq!(c.type_byte(), 0x03);
        assert_eq!(c.subtype(), 0x0C);
        assert_eq!(c.as_bgp_encapsulation(), Some(8));
        // Wire layout: 4 bytes reserved + 2-byte tunnel type
        let b = c.as_u64().to_be_bytes();
        assert_eq!(b[2..6], [0, 0, 0, 0]);
        assert_eq!(&b[6..8], &[0, 8]);
        // Negative: other subtypes return None
        assert_eq!(ExtendedCommunity::new(0).as_bgp_encapsulation(), None);
    }
    #[test]
    fn ext_comm_mac_mobility_sticky_and_sequence() {
        let m1 = ExtendedCommunity::mac_mobility(false, 42);
        assert_eq!(m1.as_mac_mobility(), Some((false, 42)));
        let m2 = ExtendedCommunity::mac_mobility(true, 12345);
        assert_eq!(m2.as_mac_mobility(), Some((true, 12345)));
        // Round-trip max sequence
        let m3 = ExtendedCommunity::mac_mobility(true, u32::MAX);
        assert_eq!(m3.as_mac_mobility(), Some((true, u32::MAX)));
        assert_eq!(ExtendedCommunity::new(0).as_mac_mobility(), None);
    }
    #[test]
    fn ext_comm_esi_label_flags_and_label() {
        let e1 = ExtendedCommunity::esi_label(false, 10_000);
        assert_eq!(e1.as_esi_label(), Some((false, 10_000)));
        let e2 = ExtendedCommunity::esi_label(true, 0x00FF_FFFF);
        assert_eq!(e2.as_esi_label(), Some((true, 0x00FF_FFFF)));
    }
    #[test]
    fn ext_comm_es_import_rt_mac() {
        let mac = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
        let e = ExtendedCommunity::es_import_rt(mac);
        assert_eq!(e.as_es_import_rt(), Some(mac));
        assert_eq!(e.type_byte(), 0x06);
        assert_eq!(e.subtype(), 0x02);
    }
    #[test]
    fn ext_comm_df_election_hrw_roundtrips_reserved_bytes_zero() {
        let ec = ExtendedCommunity::df_election(1, 0, None);
        assert_eq!(ec.type_byte(), 0x06);
        assert_eq!(ec.subtype(), 0x06);
        assert_eq!(
            ec.as_df_election(),
            Some(DfElectionExtendedCommunity {
                algorithm_id: 1,
                capabilities: 0,
                preference: None,
            })
        );
        assert_eq!(ec.as_u64().to_be_bytes(), [0x06, 0x06, 0x01, 0, 0, 0, 0, 0]);
    }
    #[test]
    fn ext_comm_df_election_preference_bytes_decode_for_rfc9785_algorithms() {
        let ec = ExtendedCommunity::df_election(3, 0x8000, Some(42));
        assert_eq!(
            ec.as_df_election(),
            Some(DfElectionExtendedCommunity {
                algorithm_id: 3,
                capabilities: 0x8000,
                preference: Some(42),
            })
        );
    }
    #[test]
    fn ext_comm_router_mac() {
        let mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
        let e = ExtendedCommunity::router_mac(mac);
        assert_eq!(e.as_router_mac(), Some(mac));
    }
    #[test]
    fn ext_comm_link_bandwidth_roundtrips() {
        let bw = 1.25e9_f32; // 10 Gbps expressed in bytes/second
        let e = ExtendedCommunity::link_bandwidth(65001, bw);
        assert_eq!(e.type_byte(), 0x40, "non-transitive two-octet-AS-specific");
        assert_eq!(e.subtype(), 0x04, "Link Bandwidth subtype");
        let (asn, decoded) = e.as_link_bandwidth().expect("decodes as link bandwidth");
        assert_eq!(asn, 65001);
        // Exact round-trip through IEEE-754 bytes — assert bitwise equality.
        assert_eq!(decoded.to_bits(), bw.to_bits());
    }
    #[test]
    /// Load-bearing proof: dropping exact type `0x00` or `0x40` receiver
    /// support breaks that type's raw ASN/bandwidth assertions.
    fn ext_comm_link_bandwidth_decodes_known_wire_bytes() {
        let one = 1.0_f32.to_be_bytes();
        for type_byte in [0x00, 0x40] {
            let raw =
                u64::from_be_bytes([type_byte, 0x04, 0xFD, 0xE9, one[0], one[1], one[2], one[3]]);
            let (asn, bw) = ExtendedCommunity::new(raw)
                .as_link_bandwidth()
                .expect("decodes as link bandwidth");
            assert_eq!(asn, 65001);
            assert_eq!(bw.to_bits(), 1.0_f32.to_bits());
        }
    }
    #[test]
    /// Load-bearing proof: masking the type byte admits `0x80`/`0xc0`, while
    /// dropping the subtype check admits the wrong-subtype assertion.
    fn ext_comm_link_bandwidth_rejects_wrong_type_or_subtype() {
        for type_byte in [0x80, 0xc0] {
            let wrong_type =
                ExtendedCommunity::new(u64::from_be_bytes([type_byte, 0x04, 0, 0, 0, 0, 0, 0]));
            assert!(wrong_type.as_link_bandwidth().is_none());
        }
        // Right type (0x40) but a different subtype.
        let wrong_sub = ExtendedCommunity::new(u64::from_be_bytes([0x40, 0x02, 0, 0, 0, 0, 0, 0]));
        assert!(wrong_sub.as_link_bandwidth().is_none());
    }
    #[test]
    fn ext_comm_default_gateway_flag_only() {
        let d = ExtendedCommunity::default_gateway();
        assert!(d.as_default_gateway());
        // Not a default gateway
        assert!(!ExtendedCommunity::bgp_encapsulation(8).as_default_gateway());
    }
    /// Regression: Default Gateway is a flag-only community (RFC 7432).
    /// Malformed advertisements that set non-zero bytes in the value
    /// field must NOT be treated as default-gateway matches.
    #[test]
    fn ext_comm_default_gateway_rejects_nonzero_value() {
        // Correct type/subtype (0x03/0x0D) but bogus value.
        let malformed =
            ExtendedCommunity::new(u64::from_be_bytes([0x03, 0x0D, 0, 0, 0, 0, 0, 0x01]));
        assert!(
            !malformed.as_default_gateway(),
            "default-gateway accessor must require all-zero value bytes"
        );
        // Sanity: the clean form still passes.
        assert!(ExtendedCommunity::default_gateway().as_default_gateway());
    }
    #[test]
    fn ext_comm_accessors_return_none_on_unrelated_communities() {
        let rt = ExtendedCommunity::new(u64::from_be_bytes([0x00, 0x02, 0xFD, 0xE8, 0, 0, 0, 100])); // RT:65000:100
        assert_eq!(rt.as_bgp_encapsulation(), None);
        assert_eq!(rt.as_mac_mobility(), None);
        assert_eq!(rt.as_esi_label(), None);
        assert_eq!(rt.as_es_import_rt(), None);
        assert_eq!(rt.as_router_mac(), None);
        assert!(rt.as_link_bandwidth().is_none());
        assert!(!rt.as_default_gateway());
    }
    #[test]
    /// Load-bearing proof: masking the type byte with `0x3F` clears the
    /// RFC 4360 §3.1 experimental-use bit (`0x80`), so `0x86`/`0xC6` would
    /// decode as EVPN (`0x06`) and `0x83`/`0xC3` as transitive opaque (`0x03`).
    fn ext_comm_evpn_accessors_reject_experimental_type_bytes() {
        let mac = [0x02, 0, 0, 0, 0, 0x01];
        for type_byte in [0x86, 0xC6] {
            let mm =
                ExtendedCommunity::new(u64::from_be_bytes([type_byte, 0x00, 1, 0, 0, 0, 0, 7]));
            assert_eq!(mm.as_mac_mobility(), None, "type {type_byte:#04x}");
            let esi =
                ExtendedCommunity::new(u64::from_be_bytes([type_byte, 0x01, 1, 0, 0, 0, 0, 5]));
            assert_eq!(esi.as_esi_label(), None, "type {type_byte:#04x}");
            let es_import = ExtendedCommunity::new(u64::from_be_bytes([
                type_byte, 0x02, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5],
            ]));
            assert_eq!(es_import.as_es_import_rt(), None, "type {type_byte:#04x}");
            let rmac = ExtendedCommunity::new(u64::from_be_bytes([
                type_byte, 0x03, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5],
            ]));
            assert_eq!(rmac.as_router_mac(), None, "type {type_byte:#04x}");
            let df =
                ExtendedCommunity::new(u64::from_be_bytes([type_byte, 0x06, 2, 0, 0, 0, 0, 9]));
            assert_eq!(df.as_df_election(), None, "type {type_byte:#04x}");
        }
        for type_byte in [0x83, 0xC3] {
            let encap =
                ExtendedCommunity::new(u64::from_be_bytes([type_byte, 0x0C, 0, 0, 0, 0, 0, 8]));
            assert_eq!(encap.as_bgp_encapsulation(), None, "type {type_byte:#04x}");
            let gw =
                ExtendedCommunity::new(u64::from_be_bytes([type_byte, 0x0D, 0, 0, 0, 0, 0, 0]));
            assert!(!gw.as_default_gateway(), "type {type_byte:#04x}");
        }
        // Unassigned non-transitive siblings (0x43/0x46) are not admitted either.
        let nt_encap = ExtendedCommunity::new(u64::from_be_bytes([0x43, 0x0C, 0, 0, 0, 0, 0, 8]));
        assert_eq!(nt_encap.as_bgp_encapsulation(), None);
        let nt_mm = ExtendedCommunity::new(u64::from_be_bytes([0x46, 0x00, 0, 0, 0, 0, 0, 7]));
        assert_eq!(nt_mm.as_mac_mobility(), None);
        // Positive controls: the exact 0x06 / 0x03 forms still decode.
        assert_eq!(
            ExtendedCommunity::mac_mobility(true, 7).as_mac_mobility(),
            Some((true, 7))
        );
        assert_eq!(
            ExtendedCommunity::esi_label(true, 5).as_esi_label(),
            Some((true, 5))
        );
        assert_eq!(
            ExtendedCommunity::es_import_rt(mac).as_es_import_rt(),
            Some(mac)
        );
        assert_eq!(
            ExtendedCommunity::router_mac(mac).as_router_mac(),
            Some(mac)
        );
        assert_eq!(
            ExtendedCommunity::df_election(2, 0, Some(9))
                .as_df_election()
                .map(|d| d.algorithm_id),
            Some(2)
        );
        assert_eq!(
            ExtendedCommunity::bgp_encapsulation(8).as_bgp_encapsulation(),
            Some(8)
        );
        assert!(ExtendedCommunity::default_gateway().as_default_gateway());
    }
    #[test]
    /// Load-bearing proof: `0x80 | 0x00` is an experimental-range type, not a
    /// two-octet-AS route target; the non-transitive `0x40` sibling
    /// (RFC 4360 §3.1) shares the transitive layout and still decodes.
    fn ext_comm_two_part_rejects_experimental_type_byte() {
        let experimental_target =
            ExtendedCommunity::new(u64::from_be_bytes([0x80, 0x02, 0xFD, 0xE8, 0, 0, 0, 100]));
        assert_eq!(experimental_target.route_target(), None);
        let experimental_origin =
            ExtendedCommunity::new(u64::from_be_bytes([0x80, 0x03, 0xFD, 0xE8, 0, 0, 0, 100]));
        assert_eq!(experimental_origin.route_origin(), None);
        let non_transitive_rt =
            ExtendedCommunity::new(u64::from_be_bytes([0x40, 0x02, 0xFD, 0xE8, 0, 0, 0, 100]));
        assert_eq!(non_transitive_rt.route_target(), Some((65000, 100)));
        // An experimental type with the IPv4-specific low bits must not render
        // as an IPv4 route target.
        let experimental_v4 = ExtendedCommunity::new(0x8102_C000_0201_0064);
        assert_eq!(experimental_v4.to_string(), "0x8102c00002010064");
    }
    #[test]
    fn origin_from_u8_roundtrip() {
        assert_eq!(Origin::from_u8(0), Some(Origin::Igp));
        assert_eq!(Origin::from_u8(1), Some(Origin::Egp));
        assert_eq!(Origin::from_u8(2), Some(Origin::Incomplete));
        assert_eq!(Origin::from_u8(3), None);
    }
    #[test]
    fn origin_ordering() {
        assert!(Origin::Igp < Origin::Egp);
        assert!(Origin::Egp < Origin::Incomplete);
    }
    #[test]
    fn as_path_length_calculation() {
        let path = AsPath {
            segments: vec![
                AsPathSegment::AsSequence(vec![65001, 65002, 65003]),
                AsPathSegment::AsSet(vec![65004, 65005]),
            ],
        };
        // Sequence: 3 ASNs, Set: counts as 1 → total 4
        assert_eq!(path.len(), 4);
    }
    #[test]
    fn as_path_empty() {
        let path = AsPath { segments: vec![] };
        assert!(path.is_empty());
        assert_eq!(path.len(), 0);
    }
    #[test]
    fn contains_asn_in_sequence() {
        let path = AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65001, 65002, 65003])],
        };
        assert!(path.contains_asn(65002));
        assert!(!path.contains_asn(65004));
    }
    #[test]
    fn contains_asn_in_set() {
        let path = AsPath {
            segments: vec![AsPathSegment::AsSet(vec![65004, 65005])],
        };
        assert!(path.contains_asn(65005));
        assert!(!path.contains_asn(65001));
    }
    #[test]
    fn contains_asn_multiple_segments() {
        let path = AsPath {
            segments: vec![
                AsPathSegment::AsSequence(vec![65001, 65002]),
                AsPathSegment::AsSet(vec![65003]),
            ],
        };
        assert!(path.contains_asn(65001));
        assert!(path.contains_asn(65003));
        assert!(!path.contains_asn(65004));
    }
    #[test]
    fn contains_asn_empty_path() {
        let path = AsPath { segments: vec![] };
        assert!(!path.contains_asn(65001));
    }
    #[test]
    fn is_private_asn_boundaries() {
        // 16-bit private range boundaries
        assert!(!is_private_asn(64_511));
        assert!(is_private_asn(64_512));
        assert!(is_private_asn(65_534));
        assert!(!is_private_asn(65_535));
        // 32-bit private range boundaries
        assert!(!is_private_asn(4_199_999_999));
        assert!(is_private_asn(4_200_000_000));
        assert!(is_private_asn(4_294_967_294));
        assert!(!is_private_asn(4_294_967_295));
    }
    #[test]
    fn all_private_empty_path_is_false() {
        let path = AsPath { segments: vec![] };
        assert!(!path.all_private());
    }
    #[test]
    fn all_private_mixed_segments() {
        let path = AsPath {
            segments: vec![
                AsPathSegment::AsSet(vec![64_512, 65_000]),
                AsPathSegment::AsSequence(vec![4_200_000_000, 65_534]),
            ],
        };
        assert!(path.all_private());
        let non_private = AsPath {
            segments: vec![
                AsPathSegment::AsSet(vec![64_512, 65_000]),
                AsPathSegment::AsSequence(vec![65_535]),
            ],
        };
        assert!(!non_private.all_private());
    }
    #[test]
    fn decode_origin_igp() {
        // flags=0x40 (transitive), type=1, len=1, value=0 (IGP)
        let buf = [0x40, 0x01, 0x01, 0x00];
        let attrs = decode_path_attributes(&buf, true, &[]).unwrap();
        assert_eq!(attrs.len(), 1);
        assert_eq!(attrs[0], PathAttribute::Origin(Origin::Igp));
    }
    #[test]
    fn decode_origin_egp() {
        let buf = [0x40, 0x01, 0x01, 0x01];
        let attrs = decode_path_attributes(&buf, true, &[]).unwrap();
        assert_eq!(attrs[0], PathAttribute::Origin(Origin::Egp));
    }
    #[test]
    fn decode_origin_invalid_value() {
        // ORIGIN with value 5 — not a valid Origin (only 0-2 are defined)
        let buf = [0x40, 0x01, 0x01, 0x05];
        let err = decode_path_attributes(&buf, true, &[]).unwrap_err();
        match &err {
            DecodeError::UpdateAttributeError { subcode, .. } => {
                assert_eq!(*subcode, update_subcode::INVALID_ORIGIN);
            }
            other => panic!("expected UpdateAttributeError, got: {other:?}"),
        }
    }
    #[test]
    fn decode_next_hop() {
        // flags=0x40, type=3, len=4, value=10.0.0.1
        let buf = [0x40, 0x03, 0x04, 10, 0, 0, 1];
        let attrs = decode_path_attributes(&buf, true, &[]).unwrap();
        assert_eq!(attrs[0], PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 1)));
    }
    #[test]
    fn decode_med() {
        // flags=0x80 (optional), type=4, len=4, value=100
        let buf = [0x80, 0x04, 0x04, 0, 0, 0, 100];
        let attrs = decode_path_attributes(&buf, true, &[]).unwrap();
        assert_eq!(attrs[0], PathAttribute::Med(100));
    }
    #[test]
    fn decode_local_pref() {
        // flags=0x40, type=5, len=4, value=200
        let buf = [0x40, 0x05, 0x04, 0, 0, 0, 200];
        let attrs = decode_path_attributes(&buf, true, &[]).unwrap();
        assert_eq!(attrs[0], PathAttribute::LocalPref(200));
    }
    #[test]
    fn decode_as_path_4byte() {
        // flags=0x40, type=2, len=10
        // segment: type=2 (AS_SEQUENCE), count=2, ASNs: 65001, 65002 (4 bytes each)
        let buf = [
            0x40, 0x02, 0x0A, // header
            0x02, 0x02, // AS_SEQUENCE, 2 ASNs
            0x00, 0x00, 0xFD, 0xE9, // 65001
            0x00, 0x00, 0xFD, 0xEA, // 65002
        ];
        let attrs = decode_path_attributes(&buf, true, &[]).unwrap();
        assert_eq!(
            attrs[0],
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65001, 65002])]
            })
        );
    }
    #[test]
    fn decode_as_path_2byte() {
        // flags=0x40, type=2, len=6
        // segment: type=2 (AS_SEQUENCE), count=2, ASNs: 100, 200 (2 bytes each)
        let buf = [
            0x40, 0x02, 0x06, // header
            0x02, 0x02, // AS_SEQUENCE, 2 ASNs
            0x00, 0x64, // 100
            0x00, 0xC8, // 200
        ];
        let attrs = decode_path_attributes(&buf, false, &[]).unwrap();
        assert_eq!(
            attrs[0],
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![100, 200])]
            })
        );
    }
    #[test]
    fn decode_unknown_attribute_preserved() {
        // flags=0xC0 (optional+transitive), type=99, len=3, data=[1,2,3]
        let buf = [0xC0, 99, 0x03, 1, 2, 3];
        let attrs = decode_path_attributes(&buf, true, &[]).unwrap();
        assert_eq!(
            attrs[0],
            PathAttribute::Unknown(RawAttribute {
                flags: 0xC0,
                type_code: 99,
                data: Bytes::from_static(&[1, 2, 3]),
            })
        );
    }
    #[test]
    fn decode_unknown_optional_non_transitive_attribute_is_ignored() {
        let attrs = decode_path_attributes(&[0x80, 99, 2, 1, 2], true, &[]).unwrap();
        assert_eq!(attrs.len(), 0);
    }
    #[test]
    fn decode_atomic_aggregate_typed_and_roundtrips() {
        // ATOMIC_AGGREGATE: flags=0x40, type=6, len=0
        let buf = [0x40, 0x06, 0x00];
        let attrs = decode_path_attributes(&buf, true, &[]).unwrap();
        assert_eq!(attrs, vec![PathAttribute::AtomicAggregate]);
        assert_eq!(attrs[0].type_code(), attr_type::ATOMIC_AGGREGATE);
        assert_eq!(attrs[0].flags(), attr_flags::TRANSITIVE);
        let mut encoded = Vec::new();
        encode_path_attributes(&attrs, &mut encoded, true, false).unwrap();
        assert_eq!(encoded, buf, "re-emitted with flags 0x40, type 6, length 0");
    }
    #[test]
    fn decode_atomic_aggregate_nonzero_length_is_length_error() {
        // RFC 7606 §7.6: the legacy decoder surfaces the length error; the
        // revised decoder classifies it attribute-discard (tested below).
        let err = decode_path_attributes(&[0x40, 0x06, 0x01, 0xAB], true, &[]).unwrap_err();
        assert!(
            matches!(
                &err,
                DecodeError::UpdateAttributeError { subcode, data, .. }
                    if *subcode == update_subcode::ATTRIBUTE_LENGTH_ERROR
                        && data == &[0x40, 0x06, 0x01, 0xAB]
            ),
            "{err:?}"
        );
    }
    #[test]
    fn decode_extended_length() {
        // flags=0x50 (transitive+extended), type=2, len=0x000A (10)
        // Same AS_PATH as the 4-byte test
        let buf = [
            0x50, 0x02, 0x00, 0x0A, // header with extended length
            0x02, 0x02, // AS_SEQUENCE, 2 ASNs
            0x00, 0x00, 0xFD, 0xE9, // 65001
            0x00, 0x00, 0xFD, 0xEA, // 65002
        ];
        let attrs = decode_path_attributes(&buf, true, &[]).unwrap();
        assert_eq!(
            attrs[0],
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65001, 65002])]
            })
        );
    }
    #[test]
    fn decode_multiple_attributes() {
        let mut buf = Vec::new();
        // ORIGIN IGP
        buf.extend_from_slice(&[0x40, 0x01, 0x01, 0x00]);
        // NEXT_HOP 10.0.0.1
        buf.extend_from_slice(&[0x40, 0x03, 0x04, 10, 0, 0, 1]);
        // AS_PATH empty
        buf.extend_from_slice(&[0x40, 0x02, 0x00]);
        let attrs = decode_path_attributes(&buf, true, &[]).unwrap();
        assert_eq!(attrs.len(), 3);
        assert_eq!(attrs[0], PathAttribute::Origin(Origin::Igp));
        assert_eq!(attrs[1], PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 1)));
        assert_eq!(attrs[2], PathAttribute::AsPath(AsPath { segments: vec![] }));
    }
    #[test]
    fn roundtrip_attributes_4byte() {
        let attrs = vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65001, 65002])],
            }),
            PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 1)),
            PathAttribute::Med(100),
            PathAttribute::LocalPref(200),
        ];
        let mut buf = Vec::new();
        encode_path_attributes(&attrs, &mut buf, true, false).unwrap();
        let decoded = decode_path_attributes(&buf, true, &[]).unwrap();
        assert_eq!(decoded, attrs);
    }
    #[test]
    fn roundtrip_attributes_2byte() {
        let attrs = vec![
            PathAttribute::Origin(Origin::Egp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![100, 200])],
            }),
            PathAttribute::NextHop(Ipv4Addr::new(172, 16, 0, 1)),
        ];
        let mut buf = Vec::new();
        encode_path_attributes(&attrs, &mut buf, false, false).unwrap();
        let decoded = decode_path_attributes(&buf, false, &[]).unwrap();
        assert_eq!(decoded, attrs);
    }
    #[test]
    fn reject_truncated_attribute_header() {
        let buf = [0x40]; // only 1 byte
        assert!(decode_path_attributes(&buf, true, &[]).is_err());
    }
    #[test]
    fn reject_truncated_attribute_value() {
        // ORIGIN claims 1 byte value but nothing follows
        let buf = [0x40, 0x01, 0x01];
        assert!(decode_path_attributes(&buf, true, &[]).is_err());
    }
    #[test]
    fn reject_bad_origin_length() {
        // ORIGIN with 2-byte value
        let buf = [0x40, 0x01, 0x02, 0x00, 0x00];
        assert!(decode_path_attributes(&buf, true, &[]).is_err());
    }
    /// Origin-AS extraction: the last ASN in the rightmost non-empty
    /// `AS_SEQUENCE`. Absent (`None`) for paths with no usable
    /// sequence — empty paths and `AS_SET`-only paths.
    #[test]
    fn origin_asn_segment_shapes() {
        let seq = AsPathSegment::AsSequence;
        let set = AsPathSegment::AsSet;
        let cases: [(&str, Vec<AsPathSegment>, Option<u32>); 8] = [
            ("empty path", vec![], None),
            ("plain sequence", vec![seq(vec![65001, 65002])], Some(65002)),
            ("AS_SET-only", vec![set(vec![65003, 65004])], None),
            (
                "aggregated: sequence then set",
                vec![seq(vec![65001, 65002]), set(vec![65003, 65004])],
                Some(65002),
            ),
            (
                "set then sequence",
                vec![set(vec![65003]), seq(vec![65001, 65002])],
                Some(65002),
            ),
            (
                "rightmost sequence empty falls back left",
                vec![seq(vec![65001]), seq(vec![])],
                Some(65001),
            ),
            (
                "multiple sequences take the rightmost",
                vec![seq(vec![65001]), seq(vec![65005, 65006])],
                Some(65006),
            ),
            (
                "4-byte ASN, no truncation",
                vec![seq(vec![65001, 4_200_000_001])],
                Some(4_200_000_001),
            ),
        ];
        for (what, segments, expect) in cases {
            assert_eq!(AsPath { segments }.origin_asn(), expect, "{what}");
        }
    }

    /// Load-bearing RFC 9774 ingress proof: removing the raw prohibited-set
    /// scan makes the revised result clean; making the ordinary decoder reject
    /// sets prevents BMP/MRT observation of the received path.
    #[test]
    fn as_path_set_decodes_for_observation_but_revised_treats_as_withdraw() {
        let expected = vec![PathAttribute::AsPath(AsPath {
            segments: vec![
                AsPathSegment::AsSequence(vec![65_001]),
                AsPathSegment::AsSet(vec![65_002, 65_003]),
            ],
        })];
        let bytes = attr_bytes(
            attr_flags::TRANSITIVE,
            attr_type::AS_PATH,
            &[
                2, 1, 0, 0, 0xFD, 0xE9, 1, 2, 0, 0, 0xFD, 0xEA, 0, 0, 0xFD, 0xEB,
            ],
        );
        assert_eq!(decode_path_attributes(&bytes, true, &[]).unwrap(), expected);
        let revised = decode_path_attributes_revised(&bytes, true, false, &[]).unwrap();
        assert_eq!(revised.attributes, expected);
        assert!(revised.malformed.iter().any(|malformed| {
            malformed.type_code == attr_type::AS_PATH
                && malformed.disposition == ErrorDisposition::TreatAsWithdraw
        }));
    }
    #[test]
    fn decode_communities_single() {
        // flags=0xC0 (optional+transitive), type=8, len=4, community=65001:100
        // 65001 = 0xFDE9, 100 = 0x0064 → u32 = 0xFDE90064
        let community: u32 = (65001 << 16) | 0x0064;
        let bytes = community.to_be_bytes();
        let buf = [0xC0, 0x08, 0x04, bytes[0], bytes[1], bytes[2], bytes[3]];
        let attrs = decode_path_attributes(&buf, true, &[]).unwrap();
        assert_eq!(attrs.len(), 1);
        assert_eq!(attrs[0], PathAttribute::Communities(vec![community]));
    }
    #[test]
    fn decode_communities_multiple() {
        let c1: u32 = (65001 << 16) | 0x0064;
        let c2: u32 = (65002 << 16) | 0x00C8;
        let b1 = c1.to_be_bytes();
        let b2 = c2.to_be_bytes();
        let buf = [
            0xC0, 0x08, 0x08, b1[0], b1[1], b1[2], b1[3], b2[0], b2[1], b2[2], b2[3],
        ];
        let attrs = decode_path_attributes(&buf, true, &[]).unwrap();
        assert_eq!(attrs[0], PathAttribute::Communities(vec![c1, c2]));
    }
    #[test]
    fn decode_communities_empty_rejected() {
        // flags=0xC0, type=8, len=0 — RFC 7606 §7.8: the length must be a
        // NON-ZERO multiple of 4, so a vacuous Communities attribute is
        // malformed (treat-as-withdraw on the revised path).
        let buf = [0xC0, 0x08, 0x00];
        assert!(decode_path_attributes(&buf, true, &[]).is_err());
    }
    #[test]
    fn decode_communities_odd_length_rejected() {
        // flags=0xC0, type=8, len=3, only 3 bytes (not multiple of 4)
        let buf = [0xC0, 0x08, 0x03, 0x01, 0x02, 0x03];
        assert!(decode_path_attributes(&buf, true, &[]).is_err());
    }
    #[test]
    fn decode_communities_trailing_partial_community_is_length_error() {
        // One whole community plus three trailing bytes: a non-empty 4-byte remainder.
        let buf = [0xC0, 0x08, 0x07, 0, 0, 0, 1, 2, 3, 4];
        let err = decode_path_attributes(&buf, true, &[]).unwrap_err();
        match err {
            DecodeError::UpdateAttributeError {
                subcode: update_subcode::ATTRIBUTE_LENGTH_ERROR,
                detail,
                ..
            } => assert_eq!(detail, "COMMUNITIES length 7 not a non-zero multiple of 4"),
            other => panic!("expected ATTRIBUTE_LENGTH_ERROR, got: {other:?}"),
        }
    }
    #[test]
    fn communities_roundtrip() {
        let c1: u32 = (65001 << 16) | 0x0064;
        let c2: u32 = (65002 << 16) | 0x00C8;
        let attrs = vec![PathAttribute::Communities(vec![c1, c2])];
        let mut buf = Vec::new();
        encode_path_attributes(&attrs, &mut buf, true, false).unwrap();
        let decoded = decode_path_attributes(&buf, true, &[]).unwrap();
        assert_eq!(decoded, attrs);
    }
    #[test]
    fn communities_type_code_and_flags() {
        let attr = PathAttribute::Communities(vec![]);
        assert_eq!(attr.type_code(), 8);
        assert_eq!(attr.flags(), attr_flags::OPTIONAL | attr_flags::TRANSITIVE);
    }
    // --- Extended Communities (RFC 4360) tests ---
    #[test]
    fn decode_extended_communities_single() {
        // Route Target 65001:100 — type 0x00, subtype 0x02, AS 65001 (2-octet), value 100
        let ec = ExtendedCommunity::new(0x0002_FDE9_0000_0064);
        let bytes = ec.as_u64().to_be_bytes();
        let buf = [
            0xC0, 0x10, 0x08, bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6],
            bytes[7],
        ];
        let attrs = decode_path_attributes(&buf, true, &[]).unwrap();
        assert_eq!(attrs.len(), 1);
        assert_eq!(attrs[0], PathAttribute::ExtendedCommunities(vec![ec]));
    }
    #[test]
    fn decode_extended_communities_multiple() {
        let ec1 = ExtendedCommunity::new(0x0002_FDE9_0000_0064);
        let ec2 = ExtendedCommunity::new(0x0003_FDEA_0000_00C8);
        let b1 = ec1.as_u64().to_be_bytes();
        let b2 = ec2.as_u64().to_be_bytes();
        let mut buf = vec![0xC0, 0x10, 16]; // flags, type=16, len=16
        buf.extend_from_slice(&b1);
        buf.extend_from_slice(&b2);
        let attrs = decode_path_attributes(&buf, true, &[]).unwrap();
        assert_eq!(attrs[0], PathAttribute::ExtendedCommunities(vec![ec1, ec2]));
    }
    #[test]
    fn decode_extended_communities_empty_rejected() {
        // RFC 7606 §7.14: the length must be a NON-ZERO multiple of 8.
        let buf = [0xC0, 0x10, 0x00];
        assert!(decode_path_attributes(&buf, true, &[]).is_err());
    }
    #[test]
    fn decode_extended_communities_bad_length() {
        // length 5 is not a multiple of 8
        let buf = [0xC0, 0x10, 0x05, 0x01, 0x02, 0x03, 0x04, 0x05];
        assert!(decode_path_attributes(&buf, true, &[]).is_err());
    }
    #[test]
    fn decode_extended_communities_trailing_partial_is_length_error() {
        // One whole extended community plus one trailing byte: a non-empty 8-byte remainder.
        let buf = [0xC0, 0x10, 0x09, 0, 2, 0xFD, 0xE9, 0, 0, 0, 100, 1];
        let err = decode_path_attributes(&buf, true, &[]).unwrap_err();
        match err {
            DecodeError::UpdateAttributeError {
                subcode: update_subcode::ATTRIBUTE_LENGTH_ERROR,
                detail,
                ..
            } => assert_eq!(
                detail,
                "EXTENDED_COMMUNITIES length 9 not a non-zero multiple of 8"
            ),
            other => panic!("expected ATTRIBUTE_LENGTH_ERROR, got: {other:?}"),
        }
    }
    #[test]
    fn extended_communities_roundtrip() {
        let ec1 = ExtendedCommunity::new(0x0002_FDE9_0000_0064);
        let ec2 = ExtendedCommunity::new(0x0003_FDEA_0000_00C8);
        let attrs = vec![PathAttribute::ExtendedCommunities(vec![ec1, ec2])];
        let mut buf = Vec::new();
        encode_path_attributes(&attrs, &mut buf, true, false).unwrap();
        let decoded = decode_path_attributes(&buf, true, &[]).unwrap();
        assert_eq!(decoded, attrs);
    }
    #[test]
    fn extended_communities_type_code_and_flags() {
        let attr = PathAttribute::ExtendedCommunities(vec![]);
        assert_eq!(attr.type_code(), 16);
        assert_eq!(attr.flags(), attr_flags::OPTIONAL | attr_flags::TRANSITIVE);
    }
    #[test]
    fn extended_community_type_subtype() {
        // Type 0x00, Sub-type 0x02 (Route Target, 2-octet AS)
        let ec = ExtendedCommunity::new(0x0002_FDE9_0000_0064);
        assert_eq!(ec.type_byte(), 0x00);
        assert_eq!(ec.subtype(), 0x02);
        assert!(ec.is_transitive());
    }
    #[test]
    fn extended_community_route_target() {
        // 2-octet AS RT: type=0x00, subtype=0x02, AS=65001, value=100
        let ec = ExtendedCommunity::new(0x0002_FDE9_0000_0064);
        assert_eq!(ec.route_target(), Some((65001, 100)));
        assert_eq!(ec.route_origin(), None);
        // 4-octet AS RT: type=0x02, subtype=0x02, AS=65537, value=200
        let ec4 = ExtendedCommunity::new(0x0202_0001_0001_00C8);
        assert_eq!(ec4.route_target(), Some((65537, 200)));
        // IPv4-specific RT: type=0x01, subtype=0x02, IP=192.0.2.1, value=100
        // 192.0.2.1 = 0xC0000201
        let ec_ipv4 = ExtendedCommunity::new(0x0102_C000_0201_0064);
        let (g, l) = ec_ipv4.route_target().unwrap();
        assert_eq!(g, 0xC000_0201); // 192.0.2.1 as u32
        assert_eq!(l, 100);
        // Callers distinguish via type_byte()
        assert_eq!(ec_ipv4.type_byte() & !0x40, 0x01);
    }
    #[test]
    fn extended_community_is_transitive() {
        // Type 0x00 → transitive (bit 6 = 0)
        let t = ExtendedCommunity::new(0x0002_0000_0000_0000);
        assert!(t.is_transitive());
        // Type 0x40 → non-transitive (bit 6 = 1)
        let nt = ExtendedCommunity::new(0x4002_0000_0000_0000);
        assert!(!nt.is_transitive());
    }
    #[test]
    fn extended_community_display() {
        let rt = ExtendedCommunity::new(0x0002_FDE9_0000_0064);
        assert_eq!(rt.to_string(), "RT:65001:100");
        let ro = ExtendedCommunity::new(0x0003_FDE9_0000_0064);
        assert_eq!(ro.to_string(), "RO:65001:100");
        // IPv4-specific RT: type=0x01, subtype=0x02, IP=192.0.2.1, value=100
        let target_v4 = ExtendedCommunity::new(0x0102_C000_0201_0064);
        assert_eq!(target_v4.to_string(), "RT:192.0.2.1:100");
        // IPv4-specific RO
        let origin_v4 = ExtendedCommunity::new(0x0103_C000_0201_0064);
        assert_eq!(origin_v4.to_string(), "RO:192.0.2.1:100");
        // 4-octet AS RT
        let rt_as4 = ExtendedCommunity::new(0x0202_0001_0001_00C8);
        assert_eq!(rt_as4.to_string(), "RT:65537:200");
        // Non-transitive opaque → hex fallback
        let opaque = ExtendedCommunity::new(0x4300_1234_5678_9ABC);
        assert_eq!(opaque.to_string(), "0x4300123456789abc");
    }
    #[test]
    fn unknown_attribute_roundtrip() {
        // Input has flags 0xC0 (optional+transitive). After encoding, the
        // Partial bit is OR'd in for transitive unknowns → 0xE0.
        let attrs = vec![PathAttribute::Unknown(RawAttribute {
            flags: 0xC0,
            type_code: 99,
            data: Bytes::from_static(&[1, 2, 3, 4, 5]),
        })];
        let mut buf = Vec::new();
        encode_path_attributes(&attrs, &mut buf, true, false).unwrap();
        let decoded = decode_path_attributes(&buf, true, &[]).unwrap();
        assert_eq!(
            decoded,
            vec![PathAttribute::Unknown(RawAttribute {
                flags: 0xE0, // Partial bit set on re-advertisement
                type_code: 99,
                data: Bytes::from_static(&[1, 2, 3, 4, 5]),
            })]
        );
    }
    #[test]
    fn origin_with_optional_flag_rejected() {
        // ORIGIN with flags 0xC0 (Optional+Transitive) — should be 0x40 (Transitive only)
        let buf = [0xC0, 0x01, 0x01, 0x00];
        let err = decode_path_attributes(&buf, true, &[]).unwrap_err();
        match &err {
            DecodeError::UpdateAttributeError { subcode, .. } => {
                assert_eq!(*subcode, update_subcode::ATTRIBUTE_FLAGS_ERROR);
            }
            other => panic!("expected UpdateAttributeError, got: {other:?}"),
        }
    }
    #[test]
    fn med_with_transitive_flag_rejected() {
        // MED with flags 0xC0 (Optional+Transitive) — should be 0x80 (Optional only)
        let buf = [0xC0, 0x04, 0x04, 0, 0, 0, 100];
        let err = decode_path_attributes(&buf, true, &[]).unwrap_err();
        match &err {
            DecodeError::UpdateAttributeError { subcode, .. } => {
                assert_eq!(*subcode, update_subcode::ATTRIBUTE_FLAGS_ERROR);
            }
            other => panic!("expected UpdateAttributeError, got: {other:?}"),
        }
    }
    #[test]
    fn communities_without_optional_rejected() {
        // COMMUNITIES with flags 0x40 (Transitive only) — should be 0xC0 (Optional+Transitive)
        let buf = [0x40, 0x08, 0x04, 0, 0, 0, 100];
        let err = decode_path_attributes(&buf, true, &[]).unwrap_err();
        match &err {
            DecodeError::UpdateAttributeError { subcode, .. } => {
                assert_eq!(*subcode, update_subcode::ATTRIBUTE_FLAGS_ERROR);
            }
            other => panic!("expected UpdateAttributeError, got: {other:?}"),
        }
    }
    #[test]
    fn next_hop_length_error_subcode() {
        // NEXT_HOP with 3 bytes instead of 4
        let buf = [0x40, 0x03, 0x03, 10, 0, 0];
        let err = decode_path_attributes(&buf, true, &[]).unwrap_err();
        match &err {
            DecodeError::UpdateAttributeError { subcode, .. } => {
                assert_eq!(*subcode, update_subcode::ATTRIBUTE_LENGTH_ERROR);
            }
            other => panic!("expected UpdateAttributeError, got: {other:?}"),
        }
    }
    #[test]
    fn invalid_origin_value_subcode() {
        // ORIGIN with value 5 → subcode 6 (INVALID_ORIGIN)
        let buf = [0x40, 0x01, 0x01, 0x05];
        let err = decode_path_attributes(&buf, true, &[]).unwrap_err();
        match &err {
            DecodeError::UpdateAttributeError { subcode, .. } => {
                assert_eq!(*subcode, update_subcode::INVALID_ORIGIN);
            }
            other => panic!("expected UpdateAttributeError, got: {other:?}"),
        }
    }
    #[test]
    fn as_path_bad_segment_subcode() {
        // AS_PATH with unknown segment type 5
        let buf = [
            0x40, 0x02, 0x06, // AS_PATH header, length 6
            0x05, 0x01, // unknown segment type 5, count 1
            0x00, 0x00, 0xFD, 0xE9, // ASN 65001
        ];
        let err = decode_path_attributes(&buf, true, &[]).unwrap_err();
        match &err {
            DecodeError::UpdateAttributeError { subcode, .. } => {
                assert_eq!(*subcode, update_subcode::MALFORMED_AS_PATH);
            }
            other => panic!("expected UpdateAttributeError, got: {other:?}"),
        }
    }
    #[test]
    fn encode_unknown_transitive_sets_partial() {
        let attr = PathAttribute::Unknown(RawAttribute {
            flags: attr_flags::OPTIONAL | attr_flags::TRANSITIVE, // 0xC0
            type_code: 99,
            data: Bytes::from_static(&[1, 2]),
        });
        let mut buf = Vec::new();
        encode_path_attributes(&[attr], &mut buf, true, false).unwrap();
        // First byte is flags — should have PARTIAL bit set
        assert_eq!(
            buf[0],
            attr_flags::OPTIONAL | attr_flags::TRANSITIVE | attr_flags::PARTIAL
        );
    }
    #[test]
    fn encode_unknown_wellknown_transitive_no_partial() {
        // Well-known transitive (OPTIONAL=0, TRANSITIVE=1) should NOT get PARTIAL
        let attr = PathAttribute::Unknown(RawAttribute {
            flags: attr_flags::TRANSITIVE, // 0x40, well-known transitive
            type_code: 99,
            data: Bytes::from_static(&[1, 2]),
        });
        let mut buf = Vec::new();
        encode_path_attributes(&[attr], &mut buf, true, false).unwrap();
        assert_eq!(buf[0], attr_flags::TRANSITIVE);
    }
    #[test]
    fn encode_unknown_optional_non_transitive_is_ignored() {
        let attr = PathAttribute::Unknown(RawAttribute {
            flags: attr_flags::OPTIONAL, // 0x80, no Transitive
            type_code: 99,
            data: Bytes::from_static(&[1, 2]),
        });
        let mut buf = Vec::new();
        encode_path_attributes(&[attr], &mut buf, true, false).unwrap();
        assert_eq!(buf.len(), 0);
    }
    // --- MP_REACH_NLRI / MP_UNREACH_NLRI tests ---
    /// Helper to create a `NlriEntry` with `path_id=0`.
    fn nlri(prefix: Prefix) -> NlriEntry {
        NlriEntry { path_id: 0, prefix }
    }
    #[test]
    fn mp_reach_nlri_ipv6_roundtrip() {
        use crate::capability::Afi;
        use crate::nlri::{Ipv6Prefix, Prefix};
        let mp = MpReachNlri::unicast(
            Afi::Ipv6,
            IpAddr::V6("2001:db8::1".parse().unwrap()),
            vec![
                nlri(Prefix::V6(Ipv6Prefix::new(
                    "2001:db8:1::".parse().unwrap(),
                    48,
                ))),
                nlri(Prefix::V6(Ipv6Prefix::new(
                    "2001:db8:2::".parse().unwrap(),
                    48,
                ))),
            ],
        );
        let attrs = vec![PathAttribute::MpReachNlri(Box::new(mp.clone()))];
        let mut buf = Vec::new();
        encode_path_attributes(&attrs, &mut buf, true, false).unwrap();
        let decoded = decode_path_attributes(&buf, true, &[]).unwrap();
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0], PathAttribute::MpReachNlri(Box::new(mp)));
    }
    #[test]
    fn mp_unreach_nlri_ipv6_roundtrip() {
        use crate::capability::Afi;
        use crate::nlri::{Ipv6Prefix, Prefix};
        let mp = MpUnreachNlri::unicast(
            Afi::Ipv6,
            vec![nlri(Prefix::V6(Ipv6Prefix::new(
                "2001:db8:1::".parse().unwrap(),
                48,
            )))],
        );
        let attrs = vec![PathAttribute::MpUnreachNlri(Box::new(mp.clone()))];
        let mut buf = Vec::new();
        encode_path_attributes(&attrs, &mut buf, true, false).unwrap();
        let decoded = decode_path_attributes(&buf, true, &[]).unwrap();
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0], PathAttribute::MpUnreachNlri(Box::new(mp)));
    }
    #[test]
    fn mp_vpn_flowspec_encodes_only_for_ip_afis() {
        let reach = |afi| {
            PathAttribute::MpReachNlri(Box::new(MpReachNlri {
                afi,
                safi: Safi::FlowSpecVpn,
                next_hop: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                link_local_next_hop: None,
                announced: vec![],
                flowspec_announced: vec![],
                evpn_announced: vec![],
                bgpls_announced: vec![],
                labeled_announced: vec![],
                vpn_announced: vec![],
                rtc_announced: vec![],
                vpn_flowspec_announced: vec![],
            }))
        };
        let unreach = |afi| {
            PathAttribute::MpUnreachNlri(Box::new(MpUnreachNlri {
                afi,
                safi: Safi::FlowSpecVpn,
                withdrawn: vec![],
                flowspec_withdrawn: vec![],
                evpn_withdrawn: vec![],
                bgpls_withdrawn: vec![],
                labeled_withdrawn: vec![],
                vpn_withdrawn: vec![],
                rtc_withdrawn: vec![],
                vpn_flowspec_withdrawn: vec![],
            }))
        };
        let mut buf = Vec::new();
        encode_path_attributes(&[reach(Afi::Ipv4)], &mut buf, true, false).unwrap();
        assert_eq!(buf, [0x80, 14, 5, 0, 1, 134, 0, 0]);
        let mut buf = Vec::new();
        encode_path_attributes(&[unreach(Afi::Ipv4)], &mut buf, true, false).unwrap();
        assert_eq!(buf, [0x80, 15, 3, 0, 1, 134]);
        for attr in [reach(Afi::L2Vpn), unreach(Afi::L2Vpn)] {
            let mut buf = vec![0xaa];
            let err = encode_path_attributes(&[attr], &mut buf, true, false).unwrap_err();
            assert_eq!(
                err,
                EncodeError::ValueOutOfRange {
                    field: "VPN FlowSpec AFI",
                    value: "25".to_string(),
                }
            );
            assert_eq!(buf, [0xaa]);
        }
    }

    #[test]
    fn mp_reach_flowspec_oversized_rule_returns_encode_error() {
        let attr = PathAttribute::MpReachNlri(Box::new(MpReachNlri {
            afi: Afi::Ipv4,
            safi: Safi::FlowSpec,
            next_hop: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            link_local_next_hop: None,
            announced: vec![],
            flowspec_announced: vec![oversized_flowspec_rule()],
            evpn_announced: vec![],
            bgpls_announced: vec![],
            labeled_announced: vec![],
            vpn_announced: vec![],
            rtc_announced: vec![],
            vpn_flowspec_announced: vec![],
        }));
        let mut buf = vec![0xaa, 0xbb];
        let err =
            encode_path_attributes(std::slice::from_ref(&attr), &mut buf, true, false).unwrap_err();
        let EncodeError::ValueOutOfRange { field, value } = err else {
            panic!("expected ValueOutOfRange");
        };
        assert_eq!(field, "FlowSpec NLRI rule length");
        assert_eq!(
            value,
            oversized_flowspec_rule().encoded_len(Afi::Ipv4).to_string()
        );
        assert_eq!(buf, vec![0xaa, 0xbb]);
    }
    #[test]
    fn mp_unreach_flowspec_oversized_rule_returns_encode_error() {
        let attr = PathAttribute::MpUnreachNlri(Box::new(MpUnreachNlri {
            afi: Afi::Ipv4,
            safi: Safi::FlowSpec,
            withdrawn: vec![],
            flowspec_withdrawn: vec![oversized_flowspec_rule()],
            evpn_withdrawn: vec![],
            bgpls_withdrawn: vec![],
            labeled_withdrawn: vec![],
            vpn_withdrawn: vec![],
            rtc_withdrawn: vec![],
            vpn_flowspec_withdrawn: vec![],
        }));
        let mut buf = vec![0xaa, 0xbb];
        let err =
            encode_path_attributes(std::slice::from_ref(&attr), &mut buf, true, false).unwrap_err();
        let EncodeError::ValueOutOfRange { field, value } = err else {
            panic!("expected ValueOutOfRange");
        };
        assert_eq!(field, "FlowSpec NLRI rule length");
        assert_eq!(
            value,
            oversized_flowspec_rule().encoded_len(Afi::Ipv4).to_string()
        );
        assert_eq!(buf, vec![0xaa, 0xbb]);
    }
    #[test]
    fn mp_reach_nlri_ipv4_roundtrip() {
        use crate::capability::Afi;
        use crate::nlri::Prefix;
        let mp = MpReachNlri::unicast(
            Afi::Ipv4,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            vec![nlri(Prefix::V4(crate::nlri::Ipv4Prefix::new(
                Ipv4Addr::new(10, 1, 0, 0),
                16,
            )))],
        );
        let attrs = vec![PathAttribute::MpReachNlri(Box::new(mp.clone()))];
        let mut buf = Vec::new();
        encode_path_attributes(&attrs, &mut buf, true, false).unwrap();
        let decoded = decode_path_attributes(&buf, true, &[]).unwrap();
        assert_eq!(decoded[0], PathAttribute::MpReachNlri(Box::new(mp)));
    }
    #[test]
    fn mp_reach_nlri_ipv4_with_ipv6_nexthop_roundtrip() {
        use crate::capability::Afi;
        use crate::nlri::Prefix;
        let mp = MpReachNlri::unicast(
            Afi::Ipv4,
            IpAddr::V6("2001:db8::1".parse().unwrap()),
            vec![nlri(Prefix::V4(crate::nlri::Ipv4Prefix::new(
                Ipv4Addr::new(10, 1, 0, 0),
                16,
            )))],
        );
        let attrs = vec![PathAttribute::MpReachNlri(Box::new(mp.clone()))];
        let mut buf = Vec::new();
        encode_path_attributes(&attrs, &mut buf, true, false).unwrap();
        let decoded = decode_path_attributes(&buf, true, &[]).unwrap();
        assert_eq!(decoded[0], PathAttribute::MpReachNlri(Box::new(mp)));
    }
    #[test]
    fn mp_reach_nlri_type_code_and_flags() {
        use crate::capability::Afi;
        let attr = PathAttribute::MpReachNlri(Box::new(MpReachNlri::unicast(
            Afi::Ipv6,
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            vec![],
        )));
        assert_eq!(attr.type_code(), 14);
        // RFC 4760 §3: MP_REACH_NLRI is optional non-transitive
        assert_eq!(attr.flags(), attr_flags::OPTIONAL);
    }
    #[test]
    fn mp_unreach_nlri_type_code_and_flags() {
        use crate::capability::Afi;
        let attr =
            PathAttribute::MpUnreachNlri(Box::new(MpUnreachNlri::unicast(Afi::Ipv6, vec![])));
        assert_eq!(attr.type_code(), 15);
        assert_eq!(attr.flags(), attr_flags::OPTIONAL);
    }
    #[test]
    fn mp_low_flag_bits_reserved_byte_and_extended_length_canonicalize() {
        let mut reach_value = vec![0, 2, Safi::Unicast as u8, 16];
        reach_value.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        reach_value.push(0x7f); // RFC 4760 Reserved field is ignored on receive.
        let mut reach_wire = vec![
            attr_flags::OPTIONAL | 0x0f,
            attr_type::MP_REACH_NLRI,
            u8::try_from(reach_value.len()).unwrap(),
        ];
        reach_wire.extend_from_slice(&reach_value);
        let reach = decode_path_attributes(&reach_wire, true, &[]).unwrap();
        let mut canonical_reach = Vec::new();
        encode_path_attributes(&reach, &mut canonical_reach, true, false).unwrap();
        reach_value[20] = 0;
        let mut expected_reach = vec![
            attr_flags::OPTIONAL,
            attr_type::MP_REACH_NLRI,
            u8::try_from(reach_value.len()).unwrap(),
        ];
        expected_reach.extend_from_slice(&reach_value);
        assert_eq!(canonical_reach, expected_reach);

        let unreach_wire = [
            attr_flags::OPTIONAL | attr_flags::EXTENDED_LENGTH | 0x0f,
            attr_type::MP_UNREACH_NLRI,
            0,
            3,
            0,
            2,
            Safi::Unicast as u8,
        ];
        let unreach = decode_path_attributes(&unreach_wire, true, &[]).unwrap();
        let mut canonical_unreach = Vec::new();
        encode_path_attributes(&unreach, &mut canonical_unreach, true, false).unwrap();
        assert_eq!(
            canonical_unreach,
            [
                attr_flags::OPTIONAL,
                attr_type::MP_UNREACH_NLRI,
                3,
                0,
                2,
                Safi::Unicast as u8,
            ]
        );
    }
    #[test]
    fn mp_reach_nlri_empty_nlri() {
        use crate::capability::Afi;
        let mp = MpReachNlri::unicast(Afi::Ipv6, IpAddr::V6("fe80::1".parse().unwrap()), vec![]);
        let attrs = vec![PathAttribute::MpReachNlri(Box::new(mp.clone()))];
        let mut buf = Vec::new();
        encode_path_attributes(&attrs, &mut buf, true, false).unwrap();
        let decoded = decode_path_attributes(&buf, true, &[]).unwrap();
        assert_eq!(decoded[0], PathAttribute::MpReachNlri(Box::new(mp)));
    }
    #[test]
    fn mp_reach_nlri_bad_flags_rejected() {
        // MP_REACH_NLRI (type 14) with flags 0x40 (Transitive only)
        // — should be 0x80 (Optional, non-transitive).
        // Build minimal valid value: AFI=2, SAFI=1, NH-Len=16, NH=::1, Reserved=0
        let mut value = Vec::new();
        value.extend_from_slice(&2u16.to_be_bytes()); // AFI IPv6
        value.push(1); // SAFI Unicast
        value.push(16); // NH-Len
        value.extend_from_slice(&"::1".parse::<Ipv6Addr>().unwrap().octets()); // NH
        value.push(0); // Reserved
        let mut buf = Vec::new();
        buf.push(0x40); // flags: Transitive only (wrong)
        buf.push(14); // type: MP_REACH_NLRI
        #[expect(
            clippy::cast_possible_truncation,
            reason = "codec bounds or masks the value before narrowing to the protocol field width"
        )]
        buf.push(value.len() as u8);
        buf.extend_from_slice(&value);
        let err = decode_path_attributes(&buf, true, &[]).unwrap_err();
        assert!(matches!(
            err,
            DecodeError::UpdateAttributeError {
                subcode: 4, // ATTRIBUTE_FLAGS_ERROR
                ..
            }
        ));
    }
    // --- MP Add-Path decode tests ---
    #[test]
    #[expect(
        clippy::cast_possible_truncation,
        reason = "codec bounds or masks the value before narrowing to the protocol field width"
    )]
    fn mp_reach_nlri_ipv4_addpath_decode() {
        use crate::capability::{Afi, Safi};
        use crate::nlri::Prefix;
        // Build MP_REACH_NLRI with Add-Path-encoded IPv4 NLRI:
        // path_id(4) + prefix_len(1) + prefix_bytes
        let mut value = Vec::new();
        value.extend_from_slice(&1u16.to_be_bytes()); // AFI IPv4
        value.push(1); // SAFI Unicast
        value.push(4); // NH-Len
        value.extend_from_slice(&[10, 0, 0, 1]); // Next Hop
        value.push(0); // Reserved
        // Add-Path NLRI: path_id=42, 10.1.0.0/16
        value.extend_from_slice(&42u32.to_be_bytes());
        value.push(16);
        value.extend_from_slice(&[10, 1]);
        let mut buf = Vec::new();
        buf.push(0x90); // flags: Optional + Extended Length
        buf.push(14); // type: MP_REACH_NLRI
        buf.extend_from_slice(&(value.len() as u16).to_be_bytes());
        buf.extend_from_slice(&value);
        // With Add-Path for IPv4 unicast → decode path_id
        let decoded = decode_path_attributes(&buf, true, &[(Afi::Ipv4, Safi::Unicast)]).unwrap();
        let PathAttribute::MpReachNlri(mp) = &decoded[0] else {
            panic!("expected MpReachNlri");
        };
        assert_eq!(mp.announced.len(), 1);
        assert_eq!(mp.announced[0].path_id, 42);
        assert!(matches!(mp.announced[0].prefix, Prefix::V4(p) if p.len == 16));
        // Without Add-Path → plain decoder misinterprets the path_id bytes
        // as prefix encoding and rejects the garbled data.
        assert!(decode_path_attributes(&buf, true, &[]).is_err());
    }
    #[test]
    #[expect(
        clippy::cast_possible_truncation,
        reason = "codec bounds or masks the value before narrowing to the protocol field width"
    )]
    fn mp_reach_nlri_ipv6_addpath_decode() {
        use crate::capability::{Afi, Safi};
        use crate::nlri::{Ipv6Prefix, Prefix};
        // Build MP_REACH_NLRI with Add-Path-encoded IPv6 NLRI
        let mut value = Vec::new();
        value.extend_from_slice(&2u16.to_be_bytes()); // AFI IPv6
        value.push(1); // SAFI Unicast
        value.push(16); // NH-Len
        value.extend_from_slice(&"2001:db8::1".parse::<Ipv6Addr>().unwrap().octets());
        value.push(0); // Reserved
        // Add-Path NLRI: path_id=99, 2001:db8:1::/48
        value.extend_from_slice(&99u32.to_be_bytes());
        value.push(48);
        value.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01]);
        let mut buf = Vec::new();
        buf.push(0x90); // flags: Optional + Extended Length
        buf.push(14); // type: MP_REACH_NLRI
        buf.extend_from_slice(&(value.len() as u16).to_be_bytes());
        buf.extend_from_slice(&value);
        let decoded = decode_path_attributes(&buf, true, &[(Afi::Ipv6, Safi::Unicast)]).unwrap();
        let PathAttribute::MpReachNlri(mp) = &decoded[0] else {
            panic!("expected MpReachNlri");
        };
        assert_eq!(mp.announced.len(), 1);
        assert_eq!(mp.announced[0].path_id, 99);
        assert_eq!(
            mp.announced[0].prefix,
            Prefix::V6(Ipv6Prefix::new("2001:db8:1::".parse().unwrap(), 48))
        );
    }
    #[test]
    #[expect(
        clippy::cast_possible_truncation,
        reason = "codec bounds or masks the value before narrowing to the protocol field width"
    )]
    fn mp_unreach_nlri_ipv6_addpath_decode() {
        use crate::capability::{Afi, Safi};
        use crate::nlri::{Ipv6Prefix, Prefix};
        // Build MP_UNREACH_NLRI with Add-Path-encoded IPv6 NLRI
        let mut value = Vec::new();
        value.extend_from_slice(&2u16.to_be_bytes()); // AFI IPv6
        value.push(1); // SAFI Unicast
        // Add-Path NLRI: path_id=7, 2001:db8:2::/48
        value.extend_from_slice(&7u32.to_be_bytes());
        value.push(48);
        value.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0x00, 0x02]);
        let mut buf = Vec::new();
        buf.push(0x90); // flags: Optional + Extended Length
        buf.push(15); // type: MP_UNREACH_NLRI
        buf.extend_from_slice(&(value.len() as u16).to_be_bytes());
        buf.extend_from_slice(&value);
        let decoded = decode_path_attributes(&buf, true, &[(Afi::Ipv6, Safi::Unicast)]).unwrap();
        let PathAttribute::MpUnreachNlri(mp) = &decoded[0] else {
            panic!("expected MpUnreachNlri");
        };
        assert_eq!(mp.withdrawn.len(), 1);
        assert_eq!(mp.withdrawn[0].path_id, 7);
        assert_eq!(
            mp.withdrawn[0].prefix,
            Prefix::V6(Ipv6Prefix::new("2001:db8:2::".parse().unwrap(), 48))
        );
    }
    #[test]
    fn mp_reach_addpath_only_applies_to_matching_family() {
        use crate::capability::{Afi, Safi};
        use crate::nlri::{Ipv6Prefix, Prefix};
        // Build plain (non-Add-Path) MP_REACH_NLRI for IPv6
        let mp = MpReachNlri::unicast(
            Afi::Ipv6,
            IpAddr::V6("2001:db8::1".parse().unwrap()),
            vec![NlriEntry {
                path_id: 0,
                prefix: Prefix::V6(Ipv6Prefix::new("2001:db8:1::".parse().unwrap(), 48)),
            }],
        );
        let attrs = vec![PathAttribute::MpReachNlri(Box::new(mp.clone()))];
        let mut buf = Vec::new();
        encode_path_attributes(&attrs, &mut buf, true, false).unwrap();
        // Add-Path enabled for IPv4 only — IPv6 should still decode as plain
        let decoded = decode_path_attributes(&buf, true, &[(Afi::Ipv4, Safi::Unicast)]).unwrap();
        assert_eq!(decoded[0], PathAttribute::MpReachNlri(Box::new(mp)));
    }
    // --- ORIGINATOR_ID tests ---
    #[test]
    fn decode_originator_id() {
        // flags=0x80 (optional), type=9, len=4, value=1.2.3.4
        let buf = [0x80, 0x09, 0x04, 1, 2, 3, 4];
        let attrs = decode_path_attributes(&buf, true, &[]).unwrap();
        assert_eq!(
            attrs[0],
            PathAttribute::OriginatorId(Ipv4Addr::new(1, 2, 3, 4))
        );
    }
    /// 32-byte IPv6 next-hop (global + link-local) round-trips through
    /// decode/encode without dropping the link-local. Regression for the
    /// pre-existing limitation where the decoder kept only the first
    /// 16 bytes and the encoder only emitted 16 bytes.
    #[test]
    fn mp_reach_ipv6_32byte_next_hop_roundtrip() {
        use crate::capability::{Afi, Safi};
        use crate::nlri::{Ipv6Prefix, Prefix};
        let global: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let link_local: Ipv6Addr = "fe80::1".parse().unwrap();
        let mp = MpReachNlri {
            afi: Afi::Ipv6,
            safi: Safi::Unicast,
            next_hop: IpAddr::V6(global),
            link_local_next_hop: Some(link_local),
            announced: vec![NlriEntry {
                path_id: 0,
                prefix: Prefix::V6(Ipv6Prefix::new("2001:db8:1::".parse().unwrap(), 48)),
            }],
            flowspec_announced: vec![],
            evpn_announced: vec![],
            bgpls_announced: vec![],
            labeled_announced: vec![],
            vpn_announced: vec![],
            rtc_announced: vec![],
            vpn_flowspec_announced: vec![],
        };
        let attr = PathAttribute::MpReachNlri(Box::new(mp.clone()));
        let mut buf = Vec::new();
        encode_path_attributes(std::slice::from_ref(&attr), &mut buf, true, false).unwrap();
        // The attribute value should start with NH-Len=32, then the
        // 16-byte global, then the 16-byte link-local.
        // Walk header: flags(1) + type(1) + len(1 or 3) + value.
        let extended = (buf[0] & 0x10) != 0;
        let value_off = if extended { 4 } else { 3 };
        // value layout: AFI(2) + SAFI(1) + NH-Len(1) + NH bytes + Reserved(1) + NLRI
        assert_eq!(buf[value_off + 3], 32, "NH-Len must be 32 for global+LL");
        assert_eq!(&buf[value_off + 4..value_off + 20], &global.octets());
        assert_eq!(
            &buf[value_off + 20..value_off + 36],
            &link_local.octets(),
            "encoded link-local bytes must match the input"
        );
        let decoded = decode_path_attributes(&buf, true, &[]).unwrap();
        let PathAttribute::MpReachNlri(dec) = &decoded[0] else {
            panic!("expected MpReachNlri");
        };
        assert_eq!(dec.next_hop, IpAddr::V6(global));
        assert_eq!(dec.link_local_next_hop, Some(link_local));
    }
    /// RFC 8955 §4 and erratum 7654: a receiver ignores the `MP_REACH` next
    /// hop for global and VPN `FlowSpec` whatever its length. Every length
    /// that fits the attribute decodes the rules after it; export always
    /// writes length 0.
    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one matrix pins every FlowSpec next-hop length, family, and VPN case"
    )]
    fn mp_reach_flowspec_ignores_nonzero_nh_len() {
        use crate::flowspec::{
            FlowSpecComponent, FlowSpecPrefix, FlowSpecRule, VpnFlowSpecRule,
            try_encode_flowspec_nlri, try_encode_vpn_flowspec_nlri_for_afi,
        };
        use crate::{Ipv4Prefix, Ipv6Prefix, Ipv6PrefixOffset, RouteDistinguisher};

        fn attr(type_code: u8, value: &[u8]) -> Vec<u8> {
            if value.len() > usize::from(u8::MAX) {
                let mut out = vec![
                    attr_flags::OPTIONAL | attr_flags::EXTENDED_LENGTH,
                    type_code,
                ];
                out.extend_from_slice(&u16::try_from(value.len()).unwrap().to_be_bytes());
                out.extend_from_slice(value);
                out
            } else {
                let mut out = vec![
                    attr_flags::OPTIONAL,
                    type_code,
                    u8::try_from(value.len()).unwrap(),
                ];
                out.extend_from_slice(value);
                out
            }
        }
        fn mp_reach_nh_len(encoded: &[u8]) -> u8 {
            let mut cur = encoded;
            while !cur.is_empty() {
                let flags = cur[0];
                let type_code = cur[1];
                let (len, header) = if flags & attr_flags::EXTENDED_LENGTH != 0 {
                    (usize::from(u16::from_be_bytes([cur[2], cur[3]])), 4)
                } else {
                    (usize::from(cur[2]), 3)
                };
                let value = &cur[header..header + len];
                if type_code == attr_type::MP_REACH_NLRI {
                    return value[3];
                }
                cur = &cur[header + len..];
            }
            panic!("encoded attributes contain no MP_REACH_NLRI");
        }

        let rule = |afi: Afi, tag: u8| FlowSpecRule {
            components: vec![FlowSpecComponent::DestinationPrefix(match afi {
                Afi::Ipv6 => FlowSpecPrefix::V6(Ipv6PrefixOffset {
                    prefix: Ipv6Prefix::new(Ipv6Addr::from(u128::from(tag) << 96), 128),
                    offset: 0,
                }),
                _ => FlowSpecPrefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, tag), 32)),
            })],
        };
        for afi in [Afi::Ipv4, Afi::Ipv6] {
            for vpn in [false, true] {
                let safi = if vpn {
                    Safi::FlowSpecVpn
                } else {
                    Safi::FlowSpec
                };
                let rules = vec![rule(afi, 1), rule(afi, 2)];
                let vpn_rules = rules
                    .iter()
                    .enumerate()
                    .map(|(index, rule)| VpnFlowSpecRule {
                        rd: RouteDistinguisher([
                            0,
                            0,
                            0xfb,
                            0xf4,
                            0,
                            0,
                            0,
                            u8::try_from(index + 1).unwrap(),
                        ]),
                        rule: rule.clone(),
                    })
                    .collect::<Vec<_>>();
                let mut nlri = Vec::new();
                if vpn {
                    try_encode_vpn_flowspec_nlri_for_afi(&vpn_rules, &mut nlri, afi).unwrap();
                } else {
                    try_encode_flowspec_nlri(&rules, &mut nlri, afi).unwrap();
                }
                for nh_len in [0usize, 4, 12, 16, 24, 32, 255] {
                    let mut value = Vec::new();
                    value.extend_from_slice(&(afi as u16).to_be_bytes());
                    value.push(safi as u8);
                    value.push(u8::try_from(nh_len).unwrap());
                    value.extend((0..nh_len).map(|i| u8::try_from(i % 251 + 1).unwrap()));
                    value.push(0);
                    value.extend_from_slice(&nlri);
                    let attr = attr(attr_type::MP_REACH_NLRI, &value);
                    let decoded = decode_path_attributes(&attr, true, &[]).unwrap();
                    let [PathAttribute::MpReachNlri(mp)] = decoded.as_slice() else {
                        panic!("expected one MpReachNlri, got {decoded:?}");
                    };
                    assert_eq!((mp.afi, mp.safi), (afi, safi));
                    assert_eq!(mp.next_hop, IpAddr::V4(Ipv4Addr::UNSPECIFIED));
                    assert_eq!(mp.link_local_next_hop, None);
                    if vpn {
                        assert_eq!(mp.vpn_flowspec_announced, vpn_rules);
                    } else {
                        assert_eq!(mp.flowspec_announced, rules);
                    }
                    let mut encoded = Vec::new();
                    encode_path_attributes(&decoded, &mut encoded, true, false).unwrap();
                    assert_eq!(mp_reach_nh_len(&encoded), 0);
                }
            }
        }
        // A length that runs past the attribute still fails.
        let truncated = [0x00, 0x01, 0x85, 0x04, 10, 0, 0, 1];
        let attr = attr(attr_type::MP_REACH_NLRI, &truncated);
        let err = decode_path_attributes(&attr, true, &[]).unwrap_err();
        assert_mp_optional_attribute_error(err, &attr, "MP_REACH_NLRI truncated");
    }
    /// RFC 8955 §4.2 makes a `FlowSpec` NLRI carrying an unknown component
    /// type malformed, and §10 defers to RFC 7606. Because the offending
    /// component has no length, the remaining NLRI cannot be located — the
    /// exact condition RFC 7606 §7.11 reserves session-reset for. Pin that
    /// the error surfaces as `Err` from the revised decoder rather than as a
    /// recoverable `malformed` entry.
    #[test]
    fn mp_reach_flowspec_unknown_component_is_session_reset() {
        let value: &[u8] = &[
            0x00, 0x01, // AFI = IPv4
            0x85, // SAFI = 133 (FlowSpec)
            0x00, // NH-Len = 0 (required for FlowSpec)
            0x00, // Reserved
            // FlowSpec NLRI: rule length 3, component type 14 (unallocated)
            0x03, 14, 0x81, 0x06,
        ];
        let mut attr = vec![0x80, 14, u8::try_from(value.len()).unwrap()];
        attr.extend_from_slice(value);
        let err = decode_path_attributes_revised(&attr, true, false, &[]).unwrap_err();
        assert_mp_optional_attribute_error(err, &attr, "unknown FlowSpec component type 14");
    }

    #[test]
    fn mp_reach_flowspec_multi_octet_dscp_and_ipv4_fragment_are_session_reset() {
        let cases: &[(&str, &[u8], &str)] = &[
            (
                "2-octet DSCP",
                &[0x09, 0x01, 0x18, 0x0a, 0x00, 0x00, 0x0b, 0x91, 0x00, 0x2e],
                "one octet",
            ),
            (
                "2-octet IPv4 fragment",
                &[0x04, 0x0c, 0x91, 0x01, 0x02],
                "one octet",
            ),
        ];
        for &(label, nlri, expected_detail) in cases {
            let mut value = vec![
                0x00, 0x01, // AFI = IPv4
                0x85, // SAFI = 133 (FlowSpec)
                0x00, // NH-Len = 0 (required for FlowSpec)
                0x00, // Reserved
            ];
            value.extend_from_slice(nlri);
            let mut attr = vec![0x80, 14, u8::try_from(value.len()).unwrap()];
            attr.extend_from_slice(&value);
            let err = decode_path_attributes_revised(&attr, true, false, &[])
                .expect_err(&format!("{label} must return Err (session reset)"));
            assert_mp_optional_attribute_error(err, &attr, expected_detail);
        }
    }

    #[test]
    fn originator_id_roundtrip() {
        let attr = PathAttribute::OriginatorId(Ipv4Addr::new(10, 0, 0, 1));
        let mut buf = Vec::new();
        encode_path_attributes(std::slice::from_ref(&attr), &mut buf, true, false).unwrap();
        let decoded = decode_path_attributes(&buf, true, &[]).unwrap();
        assert_eq!(decoded, vec![attr]);
    }
    #[test]
    fn originator_id_wrong_length() {
        // 3 bytes instead of 4
        let buf = [0x80, 0x09, 0x03, 1, 2, 3];
        let err = decode_path_attributes(&buf, true, &[]).unwrap_err();
        assert!(matches!(
            err,
            DecodeError::UpdateAttributeError {
                subcode: 5, // ATTRIBUTE_LENGTH_ERROR
                ..
            }
        ));
    }
    #[test]
    fn originator_id_wrong_flags() {
        // flags=0x40 (transitive) — should be 0x80 (optional)
        let buf = [0x40, 0x09, 0x04, 1, 2, 3, 4];
        let err = decode_path_attributes(&buf, true, &[]).unwrap_err();
        assert!(matches!(
            err,
            DecodeError::UpdateAttributeError {
                subcode: 4, // ATTRIBUTE_FLAGS_ERROR
                ..
            }
        ));
    }
    // --- CLUSTER_LIST tests ---
    #[test]
    fn decode_cluster_list() {
        // flags=0x80 (optional), type=10, len=8, two cluster IDs
        let buf = [0x80, 0x0A, 0x08, 1, 2, 3, 4, 5, 6, 7, 8];
        let attrs = decode_path_attributes(&buf, true, &[]).unwrap();
        assert_eq!(
            attrs[0],
            PathAttribute::ClusterList(vec![Ipv4Addr::new(1, 2, 3, 4), Ipv4Addr::new(5, 6, 7, 8),])
        );
    }
    #[test]
    fn cluster_list_roundtrip() {
        let attr = PathAttribute::ClusterList(vec![
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 0, 0, 2),
        ]);
        let mut buf = Vec::new();
        encode_path_attributes(std::slice::from_ref(&attr), &mut buf, true, false).unwrap();
        let decoded = decode_path_attributes(&buf, true, &[]).unwrap();
        assert_eq!(decoded, vec![attr]);
    }
    #[test]
    fn cluster_list_wrong_length() {
        // 5 bytes — not a multiple of 4
        let buf = [0x80, 0x0A, 0x05, 1, 2, 3, 4, 5];
        let err = decode_path_attributes(&buf, true, &[]).unwrap_err();
        assert!(matches!(
            err,
            DecodeError::UpdateAttributeError {
                subcode: 5, // ATTRIBUTE_LENGTH_ERROR
                ..
            }
        ));
    }
    #[test]
    fn cluster_list_empty_is_length_error() {
        let buf = [0x80, 0x0A, 0x00];
        let err = decode_path_attributes(&buf, true, &[]).unwrap_err();
        assert!(matches!(
            err,
            DecodeError::UpdateAttributeError {
                subcode: update_subcode::ATTRIBUTE_LENGTH_ERROR,
                ..
            }
        ));
    }
    #[test]
    fn revised_cluster_list_length_follows_neighbor_role() {
        let empty = [0x80, 0x0A, 0x00];
        for (is_ibgp, disposition) in [
            (false, ErrorDisposition::AttributeDiscard),
            (true, ErrorDisposition::TreatAsWithdraw),
        ] {
            let decoded = decode_path_attributes_revised(&empty, true, is_ibgp, &[]).unwrap();
            assert_eq!(decoded.attributes.len(), 0);
            assert_eq!(decoded.malformed.len(), 1);
            assert_eq!(decoded.malformed[0].disposition, disposition);
            assert_eq!(decoded.malformed[0].type_code, attr_type::CLUSTER_LIST);
        }
        for wire in [
            &[0x80, 0x0A, 0x04, 1, 2, 3, 4][..],
            &[0x80, 0x0A, 0x08, 1, 2, 3, 4, 5, 6, 7, 8][..],
        ] {
            let decoded = decode_path_attributes_revised(wire, true, true, &[]).unwrap();
            assert_eq!(decoded.attributes.len(), 1);
            assert_eq!(decoded.malformed.len(), 0);
        }
    }
    #[test]
    fn cluster_list_trailing_partial_id_is_length_error() {
        // Two whole cluster IDs plus one trailing byte: a non-empty 4-byte remainder.
        let buf = [0x80, 0x0A, 0x09, 10, 0, 0, 1, 10, 0, 0, 2, 3];
        let err = decode_path_attributes(&buf, true, &[]).unwrap_err();
        match err {
            DecodeError::UpdateAttributeError {
                subcode: update_subcode::ATTRIBUTE_LENGTH_ERROR,
                detail,
                ..
            } => assert_eq!(
                detail,
                "CLUSTER_LIST length 9 invalid (must be a non-zero multiple of 4)"
            ),
            other => panic!("expected ATTRIBUTE_LENGTH_ERROR, got: {other:?}"),
        }
    }
    // -----------------------------------------------------------------------
    // Large Communities (RFC 8092)
    // -----------------------------------------------------------------------
    #[test]
    fn large_community_display() {
        let lc = LargeCommunity::new(65001, 100, 200);
        assert_eq!(lc.to_string(), "65001:100:200");
        assert_eq!(LargeCommunity::new(64496, 0, 0).to_string(), "64496:0:0");
    }
    #[test]
    fn large_community_type_code_and_flags() {
        let attr = PathAttribute::LargeCommunities(vec![LargeCommunity::new(1, 2, 3)]);
        assert_eq!(attr.type_code(), attr_type::LARGE_COMMUNITIES);
        assert_eq!(attr.flags(), attr_flags::OPTIONAL | attr_flags::TRANSITIVE);
    }
    #[test]
    fn decode_large_community_single() {
        // flags=0xC0 (Optional|Transitive), type=32, length=12
        let mut buf = vec![0xC0, 32, 12];
        buf.extend_from_slice(&65001u32.to_be_bytes());
        buf.extend_from_slice(&100u32.to_be_bytes());
        buf.extend_from_slice(&200u32.to_be_bytes());
        let attrs = decode_path_attributes(&buf, true, &[]).unwrap();
        assert_eq!(attrs.len(), 1);
        assert_eq!(
            attrs[0],
            PathAttribute::LargeCommunities(vec![LargeCommunity::new(65001, 100, 200)])
        );
    }
    #[test]
    fn decode_large_community_multiple() {
        // Two LCs: 24 bytes total
        let mut buf = vec![0xC0, 32, 24];
        for (g, l1, l2) in [(65001u32, 100u32, 200u32), (65002, 300, 400)] {
            buf.extend_from_slice(&g.to_be_bytes());
            buf.extend_from_slice(&l1.to_be_bytes());
            buf.extend_from_slice(&l2.to_be_bytes());
        }
        let attrs = decode_path_attributes(&buf, true, &[]).unwrap();
        assert_eq!(
            attrs[0],
            PathAttribute::LargeCommunities(vec![
                LargeCommunity::new(65001, 100, 200),
                LargeCommunity::new(65002, 300, 400),
            ])
        );
    }
    #[test]
    fn decode_large_community_duplicates_preserves_first_seen_order() {
        // RFC 8092 §3: a receiver silently removes redundant values.
        // Load-bearing: removing receive-side dedup returns [b, a, a];
        // reversing/sorting the retained values returns [a, b].
        let a = LargeCommunity::new(65001, 100, 200);
        let b = LargeCommunity::new(65002, 300, 400);
        let mut buf = vec![0xC0, 32, 36];
        for community in [b, a, a] {
            buf.extend_from_slice(&community.global_admin.to_be_bytes());
            buf.extend_from_slice(&community.local_data1.to_be_bytes());
            buf.extend_from_slice(&community.local_data2.to_be_bytes());
        }

        let attrs = decode_path_attributes(&buf, true, &[]).unwrap();
        assert_eq!(attrs, vec![PathAttribute::LargeCommunities(vec![b, a])]);
    }

    #[test]
    fn large_community_dedup_work_stays_bounded() {
        LARGE_COMMUNITY_LINEAR_COMPARISONS.with(|count| count.set(0));
        LARGE_COMMUNITY_SET_PATHS.with(|count| count.set(0));
        let mut short: Vec<_> = (0..16).map(|i| LargeCommunity::new(65_000, i, 1)).collect();
        dedup_large_communities(&mut short);
        assert_eq!(short.len(), 16);
        LARGE_COMMUNITY_SET_PATHS.with(|count| assert_eq!(count.get(), 0));
        LARGE_COMMUNITY_LINEAR_COMPARISONS
            .with(|count| assert!(count.get() <= 16 * 15 / 2, "{}", count.get()));

        // An extended-message full of large communities: 65,535 / 12.
        LARGE_COMMUNITY_LINEAR_COMPARISONS.with(|count| count.set(0));
        LARGE_COMMUNITY_SET_PATHS.with(|count| count.set(0));
        let mut long: Vec<_> = (0..5_461_u32)
            .map(|i| LargeCommunity::new(65_000, i, 1))
            .collect();
        dedup_large_communities(&mut long);
        assert_eq!(long.len(), 5_461);
        LARGE_COMMUNITY_SET_PATHS.with(|count| assert_eq!(count.get(), 1));
        LARGE_COMMUNITY_LINEAR_COMPARISONS.with(|count| assert_eq!(count.get(), 0));
    }

    #[test]
    fn decode_large_community_dedup_switches_to_a_set_above_sixteen_entries() {
        let community = |id| LargeCommunity::new(65_000, id, 1);
        let raw = [9, 3, 12, 9, 0, 7, 3, 15, 1, 12, 20, 5, 9, 2, 11, 0, 8];
        let first_seen = [9, 3, 12, 0, 7, 15, 1, 20, 5, 2, 11, 8];
        // (raw entries, distinct entries, set uses): the last entry is unique.
        for (entries, distinct, set_uses) in [(16, 11, 0), (17, 12, 1)] {
            // The encoder removes duplicates, so build the attribute by hand.
            let mut buf = vec![0xC0, attr_type::LARGE_COMMUNITIES];
            buf.push(u8::try_from(entries * 12).unwrap());
            for id in &raw[..entries] {
                for field in [65_000_u32, *id, 1] {
                    buf.extend_from_slice(&field.to_be_bytes());
                }
            }
            LARGE_COMMUNITY_SET_PATHS.with(|count| count.set(0));
            let attrs = decode_path_attributes(&buf, true, &[]).unwrap();
            let expected = first_seen[..distinct].iter().copied().map(community);
            assert_eq!(
                attrs,
                vec![PathAttribute::LargeCommunities(expected.collect())],
                "{entries} entries"
            );
            LARGE_COMMUNITY_SET_PATHS
                .with(|count| assert_eq!(count.get(), set_uses, "{entries} entries"));
        }
    }

    #[test]
    fn attribute_vector_is_presized_only_for_a_non_empty_block() {
        let origin = [0x40, attr_type::ORIGIN, 1, 0];
        for (buf, capacity) in [(&[][..], 0), (&origin[..], ATTRIBUTE_VEC_CAPACITY)] {
            let strict = decode_path_attributes(buf, true, &[]).unwrap();
            let revised = decode_path_attributes_revised(buf, true, false, &[]).unwrap();
            assert_eq!(strict.capacity(), capacity);
            assert_eq!(revised.attributes.capacity(), capacity);
        }
    }

    #[test]
    fn decode_large_community_bad_length() {
        // 10 bytes — not a multiple of 12
        let buf = [0xC0, 32, 10, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0];
        let err = decode_path_attributes(&buf, true, &[]).unwrap_err();
        assert!(matches!(
            err,
            DecodeError::UpdateAttributeError {
                subcode: 5, // ATTRIBUTE_LENGTH_ERROR
                ..
            }
        ));
    }
    #[test]
    fn decode_large_community_trailing_partial_is_length_error() {
        // One whole large community plus one trailing byte: a non-empty 12-byte remainder.
        let buf = [0xC0, 32, 13, 0, 0, 0xFD, 0xE9, 0, 0, 0, 1, 0, 0, 0, 2, 9];
        let err = decode_path_attributes(&buf, true, &[]).unwrap_err();
        match err {
            DecodeError::UpdateAttributeError {
                subcode: update_subcode::ATTRIBUTE_LENGTH_ERROR,
                detail,
                ..
            } => assert_eq!(
                detail,
                "LARGE_COMMUNITIES length 13 invalid (must be non-zero multiple of 12)"
            ),
            other => panic!("expected ATTRIBUTE_LENGTH_ERROR, got: {other:?}"),
        }
    }
    #[test]
    fn decode_large_community_empty_rejected() {
        // Zero-length LARGE_COMMUNITIES is rejected (must carry at least one community).
        let buf = [0xC0, 32, 0];
        let err = decode_path_attributes(&buf, true, &[]).unwrap_err();
        assert!(matches!(
            err,
            DecodeError::UpdateAttributeError {
                subcode: 5, // ATTRIBUTE_LENGTH_ERROR
                ..
            }
        ));
    }
    #[test]
    fn rfc_rule_large_community_unallocated_global_administrator() {
        // RFC 8092 §6. IANA as-numbers-2.csv, 2026-12-26 snapshot:
        // 404381–4199999999 Unallocated, below the private-use block.
        let value = [0x40, 0, 0, 0, 0, 0, 0, 42, 0, 0, 0, 7];
        let wire = attr_bytes(0xc0, 32, &value);
        let decoded = decode_path_attributes_revised(&wire, true, false, &[]).unwrap();
        assert_eq!(decoded.malformed, []);
        assert_eq!(
            decoded.attributes,
            [PathAttribute::LargeCommunities(vec![LargeCommunity::new(
                1_073_741_824,
                42,
                7
            )])]
        );

        let short = attr_bytes(0xc0, 32, &value[..11]);
        let decoded = decode_path_attributes_revised(&short, true, false, &[]).unwrap();
        assert_eq!(decoded.attributes, []);
        let [error] = decoded.malformed.as_slice() else {
            panic!("expected one malformed Large Communities attribute");
        };
        assert_eq!(error.type_code, 32);
        assert_eq!(error.disposition, ErrorDisposition::TreatAsWithdraw);
    }

    #[test]
    fn large_community_roundtrip() {
        let lcs = vec![
            LargeCommunity::new(65001, 100, 200),
            LargeCommunity::new(0, u32::MAX, 42),
        ];
        let attr = PathAttribute::LargeCommunities(lcs.clone());
        let mut buf = Vec::new();
        encode_path_attributes(&[attr], &mut buf, true, false).unwrap();
        let decoded = decode_path_attributes(&buf, true, &[]).unwrap();
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0], PathAttribute::LargeCommunities(lcs));
    }
    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "duplicate path attribute type 3 in one encoded attribute list")]
    fn encode_rejects_a_duplicate_attribute_type_in_debug_builds() {
        let next_hop = PathAttribute::NextHop(Ipv4Addr::new(192, 0, 2, 1));
        let mut buf = Vec::new();
        let _ = encode_path_attributes(&[next_hop.clone(), next_hop], &mut buf, true, false);
    }
    #[test]
    fn encode_large_community_duplicates_preserves_first_seen_order() {
        // RFC 8092 §3: duplicate values must not be transmitted.
        // Load-bearing: removing encode-side dedup changes the raw length to
        // 36 and emits a third value; reversing/sorting emits [a, b].
        let a = LargeCommunity::new(65001, 100, 200);
        let b = LargeCommunity::new(65002, 300, 400);
        let attr = PathAttribute::LargeCommunities(vec![b, a, a]);
        let mut buf = Vec::new();
        encode_path_attributes(&[attr], &mut buf, true, false).unwrap();

        let mut expected = vec![0xC0, 32, 24];
        for community in [b, a] {
            expected.extend_from_slice(&community.global_admin.to_be_bytes());
            expected.extend_from_slice(&community.local_data1.to_be_bytes());
            expected.extend_from_slice(&community.local_data2.to_be_bytes());
        }
        assert_eq!(buf, expected);

        let decoded = decode_path_attributes(&buf, true, &[]).unwrap();
        assert_eq!(decoded, vec![PathAttribute::LargeCommunities(vec![b, a])]);
    }

    #[test]
    fn encode_large_community_dedup_switches_to_a_set_above_sixteen() {
        let community = |id| LargeCommunity::new(65_000, id, 1);
        for (entries, set_uses) in [(16, 0), (17, 1)] {
            let communities: Vec<_> = (0..entries).map(community).collect();
            LARGE_COMMUNITY_ENCODE_SET_PATHS.with(|count| count.set(0));
            let mut encoded = Vec::new();
            encode_path_attributes(
                &[PathAttribute::LargeCommunities(communities)],
                &mut encoded,
                true,
                false,
            )
            .unwrap();
            LARGE_COMMUNITY_ENCODE_SET_PATHS
                .with(|count| assert_eq!(count.get(), set_uses, "{entries} entries"));
        }
    }

    #[test]
    fn encode_large_community_dedup_boundaries_preserve_first_occurrence() {
        let c = |id: u32| LargeCommunity::new(65_000, id, id + 1);
        let expected = |flags: u8, communities: &[LargeCommunity]| {
            let value_len = communities.len() * 12;
            let mut bytes = vec![flags, attr_type::LARGE_COMMUNITIES];
            if value_len > 255 {
                bytes[0] |= attr_flags::EXTENDED_LENGTH;
                bytes.push(u8::try_from(value_len >> 8).unwrap());
                bytes.push(u8::try_from(value_len & 0xFF).unwrap());
            } else {
                bytes.push(u8::try_from(value_len).unwrap());
            }
            for community in communities {
                bytes.extend_from_slice(&community.global_admin.to_be_bytes());
                bytes.extend_from_slice(&community.local_data1.to_be_bytes());
                bytes.extend_from_slice(&community.local_data2.to_be_bytes());
            }
            bytes
        };
        let one: Vec<_> = vec![c(1)];
        let sixteen: Vec<_> = (0..16).map(c).collect();
        let seventeen: Vec<_> = (0..17).map(c).collect();
        // A duplicate inside the full linear range.
        let mut sixteen_with_repeat = (0..15).map(c).collect::<Vec<_>>();
        sixteen_with_repeat.push(sixteen_with_repeat[3]);
        // A duplicate whose first occurrence is inside the linear range and
        // whose repeat is past it still takes the set path.
        let mut long = sixteen.clone();
        long.extend((16..24).map(c));
        long.push(sixteen[7]);
        let cases: [&[LargeCommunity]; 5] = [
            one.as_slice(),
            sixteen.as_slice(),
            sixteen_with_repeat.as_slice(),
            seventeen.as_slice(),
            long.as_slice(),
        ];
        for communities in cases {
            // The expected bytes carry the first occurrence of each value.
            let mut deduped: Vec<LargeCommunity> = Vec::new();
            for community in communities {
                if !deduped.contains(community) {
                    deduped.push(*community);
                }
            }
            let mut encoded = Vec::new();
            encode_path_attributes(
                &[PathAttribute::LargeCommunities(communities.to_vec())],
                &mut encoded,
                true,
                false,
            )
            .unwrap();
            assert_eq!(encoded, expected(0xC0, &deduped), "{communities:?}");
        }

        let mut partial = Vec::new();
        encode_path_attributes(
            &[PathAttribute::LargeCommunitiesPartial(vec![
                c(2),
                c(1),
                c(2),
            ])],
            &mut partial,
            true,
            false,
        )
        .unwrap();
        assert_eq!(partial, expected(0xE0, &[c(2), c(1)]));
    }

    #[test]
    fn large_community_expected_flags_validated() {
        // Wrong flags: TRANSITIVE only (0x40) instead of OPTIONAL|TRANSITIVE (0xC0)
        let mut buf = vec![0x40, 32, 12];
        buf.extend_from_slice(&1u32.to_be_bytes());
        buf.extend_from_slice(&2u32.to_be_bytes());
        buf.extend_from_slice(&3u32.to_be_bytes());
        let err = decode_path_attributes(&buf, true, &[]).unwrap_err();
        assert!(matches!(
            err,
            DecodeError::UpdateAttributeError {
                subcode: 4, // ATTRIBUTE_FLAGS_ERROR
                ..
            }
        ));
    }
    // -----------------------------------------------------------------------
    // AsPath::to_aspath_string()
    // -----------------------------------------------------------------------
    #[test]
    fn aspath_string_sequence() {
        let p = AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65001, 65002, 65003])],
        };
        assert_eq!(p.to_aspath_string(), "65001 65002 65003");
    }
    #[test]
    fn aspath_string_set() {
        let p = AsPath {
            segments: vec![AsPathSegment::AsSet(vec![65003, 65004])],
        };
        assert_eq!(p.to_aspath_string(), "{65003 65004}");
    }
    #[test]
    fn aspath_string_mixed() {
        let p = AsPath {
            segments: vec![
                AsPathSegment::AsSequence(vec![65001, 65002]),
                AsPathSegment::AsSet(vec![65003, 65004]),
            ],
        };
        assert_eq!(p.to_aspath_string(), "65001 65002 {65003 65004}");
    }
    #[test]
    fn aspath_string_empty() {
        let p = AsPath { segments: vec![] };
        assert_eq!(p.to_aspath_string(), "");
    }
    /// Regression: SAFI 70 (EVPN) is only valid under AFI 25 (L2VPN).
    /// Other AFIs with SAFI=Evpn must be rejected explicitly so the
    /// unicast NLRI fallthrough never tries to parse the typed EVPN
    /// payload as a prefix list.
    #[test]
    fn mp_reach_nlri_rejects_evpn_safi_with_non_l2vpn_afi() {
        // AFI=Ipv4 (1), SAFI=Evpn (70), NH-len=4, NH=192.0.2.1, reserved=0,
        // followed by an arbitrary EVPN-shaped byte (route type 3, len 0).
        let bytes = vec![
            0x00, 0x01, // AFI = Ipv4
            70,   // SAFI = Evpn
            4, 192, 0, 2, 1, // NH len + NH
            0, // reserved
            3, 0, // EVPN-style NLRI (route type 3, length 0)
        ];
        let err = decode_mp_reach_nlri(&bytes, &[], &mut 0, &mut Vec::new(), None).unwrap_err();
        match err {
            DecodeError::MalformedField { detail, .. } => {
                assert!(
                    detail.contains("unsupported AFI/SAFI 1/70"),
                    "unexpected detail: {detail}"
                );
            }
            other => panic!("expected MalformedField, got {other:?}"),
        }
    }
    #[test]
    fn mp_unreach_nlri_rejects_evpn_safi_with_non_l2vpn_afi() {
        let bytes = vec![
            0x00, 0x02, // AFI = Ipv6
            70,   // SAFI = Evpn
            3, 0, // EVPN-style withdrawal (route type 3, length 0)
        ];
        let err = decode_mp_unreach_nlri(&bytes, &[], &mut 0, &mut Vec::new(), None).unwrap_err();
        match err {
            DecodeError::MalformedField { detail, .. } => {
                assert!(
                    detail.contains("unsupported AFI/SAFI 2/70"),
                    "unexpected detail: {detail}"
                );
            }
            other => panic!("expected MalformedField, got {other:?}"),
        }
    }
    #[test]
    fn mp_reach_labeled_attribute_roundtrip() {
        let nlri = labeled_nlri(100);
        let mp = MpReachNlri {
            afi: Afi::Ipv4,
            safi: Safi::LabeledUnicast,
            next_hop: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            link_local_next_hop: None,
            announced: vec![],
            flowspec_announced: vec![],
            evpn_announced: vec![],
            bgpls_announced: vec![],
            vpn_announced: vec![],
            labeled_announced: vec![labeled_entry(0, nlri.clone())],
            rtc_announced: vec![],
            vpn_flowspec_announced: vec![],
        };
        let attr = PathAttribute::MpReachNlri(Box::new(mp.clone()));
        let mut buf = Vec::new();
        encode_path_attributes(std::slice::from_ref(&attr), &mut buf, true, false).unwrap();
        let decoded = decode_path_attributes(&buf, true, &[]).expect("decode labeled MP_REACH");
        assert_eq!(decoded, vec![PathAttribute::MpReachNlri(Box::new(mp))]);
        let PathAttribute::MpReachNlri(decoded_mp) = &decoded[0] else {
            panic!("not MP_REACH after decode");
        };
        assert_eq!(decoded_mp.next_hop, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
        assert_eq!(decoded_mp.labeled_announced, vec![labeled_entry(0, nlri)]);
        assert_eq!(decoded_mp.labeled_announced[0].nlri.labels[0].label, 100);
        assert_eq!(decoded_mp.announced.len(), 0);
    }

    /// LAN-190: an IPv6 labeled-unicast `MP_REACH` carrying an RFC 8950 §4 /
    /// RFC 2545 §3 two-address next-hop (global + link-local) must emit the
    /// 32-byte form and round-trip the link-local half, so a route reflector
    /// re-advertising the route preserves labeled IPv6 link-local forwarding.
    #[test]
    fn mp_reach_labeled_v6_link_local_next_hop_roundtrip() {
        let global: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let link_local: Ipv6Addr = "fe80::1".parse().unwrap();
        let nlri = labeled_v6_nlri(100);
        let mp = MpReachNlri {
            afi: Afi::Ipv6,
            safi: Safi::LabeledUnicast,
            next_hop: IpAddr::V6(global),
            link_local_next_hop: Some(link_local),
            announced: vec![],
            flowspec_announced: vec![],
            evpn_announced: vec![],
            bgpls_announced: vec![],
            vpn_announced: vec![],
            labeled_announced: vec![labeled_entry(0, nlri.clone())],
            rtc_announced: vec![],
            vpn_flowspec_announced: vec![],
        };
        let attr = PathAttribute::MpReachNlri(Box::new(mp.clone()));
        let mut buf = Vec::new();
        encode_path_attributes(std::slice::from_ref(&attr), &mut buf, true, false).unwrap();
        // Value layout after the 3-byte attribute header: AFI(2) SAFI(1)
        // NH-Len(1); NH-Len must be 32 (global + link-local), not 16.
        assert_eq!(
            buf[6], 32,
            "labeled IPv6 two-address next-hop must be 32 bytes"
        );
        let decoded = decode_path_attributes(&buf, true, &[]).expect("decode labeled v6 MP_REACH");
        let PathAttribute::MpReachNlri(decoded_mp) = &decoded[0] else {
            panic!("not MP_REACH after decode");
        };
        assert_eq!(decoded_mp.next_hop, IpAddr::V6(global));
        assert_eq!(
            decoded_mp.link_local_next_hop,
            Some(link_local),
            "labeled IPv6 link-local next-hop must survive encode/decode"
        );
        assert_eq!(decoded, vec![PathAttribute::MpReachNlri(Box::new(mp))]);
    }

    /// RFC 8277 §2.4: a labeled-unicast withdraw carries one ignored
    /// 3-octet compatibility field, not a label stack — the decoded entry
    /// has empty `labels` and re-encode emits 0x800000.
    #[test]
    fn mp_unreach_labeled_v6_attribute_roundtrip() {
        let mut nlri = labeled_v6_nlri(0);
        nlri.labels.clear();
        let mp = MpUnreachNlri {
            afi: Afi::Ipv6,
            safi: Safi::LabeledUnicast,
            withdrawn: vec![],
            flowspec_withdrawn: vec![],
            evpn_withdrawn: vec![],
            bgpls_withdrawn: vec![],
            vpn_withdrawn: vec![],
            labeled_withdrawn: vec![labeled_entry(0, nlri.clone())],
            rtc_withdrawn: vec![],
            vpn_flowspec_withdrawn: vec![],
        };
        let attr = PathAttribute::MpUnreachNlri(Box::new(mp.clone()));
        let mut buf = Vec::new();
        encode_path_attributes(std::slice::from_ref(&attr), &mut buf, true, false).unwrap();
        let decoded = decode_path_attributes(&buf, true, &[]).expect("decode labeled MP_UNREACH");
        assert_eq!(decoded, vec![PathAttribute::MpUnreachNlri(Box::new(mp))]);
        let PathAttribute::MpUnreachNlri(decoded_mp) = &decoded[0] else {
            panic!("not MP_UNREACH after decode");
        };
        assert_eq!(decoded_mp.labeled_withdrawn, vec![labeled_entry(0, nlri)]);
        assert_eq!(decoded_mp.labeled_withdrawn[0].nlri.labels.len(), 0);
    }

    #[test]
    fn mp_reach_labeled_addpath_roundtrip() {
        // RFC 7911 for SAFI 4: each NLRI carries a 4-octet path ID when
        // the family is in the negotiated Add-Path set — both encode and
        // decode dispatch on `add_path_families` / `add_path_mp`.
        let mp = MpReachNlri {
            afi: Afi::Ipv4,
            safi: Safi::LabeledUnicast,
            next_hop: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            link_local_next_hop: None,
            announced: vec![],
            flowspec_announced: vec![],
            evpn_announced: vec![],
            bgpls_announced: vec![],
            vpn_announced: vec![],
            labeled_announced: vec![
                labeled_entry(1, labeled_nlri(100)),
                labeled_entry(2, labeled_nlri(200)),
            ],
            rtc_announced: vec![],
            vpn_flowspec_announced: vec![],
        };
        let attr = PathAttribute::MpReachNlri(Box::new(mp.clone()));
        let mut buf = Vec::new();
        encode_path_attributes(std::slice::from_ref(&attr), &mut buf, true, true).unwrap();
        let decoded = decode_path_attributes(&buf, true, &[(Afi::Ipv4, Safi::LabeledUnicast)])
            .expect("decode labeled Add-Path MP_REACH");
        assert_eq!(decoded, vec![PathAttribute::MpReachNlri(Box::new(mp))]);
    }

    #[test]
    fn mp_unreach_labeled_addpath_roundtrip() {
        let mut nlri = labeled_v6_nlri(0);
        nlri.labels.clear();
        let mp = MpUnreachNlri {
            afi: Afi::Ipv6,
            safi: Safi::LabeledUnicast,
            withdrawn: vec![],
            flowspec_withdrawn: vec![],
            evpn_withdrawn: vec![],
            bgpls_withdrawn: vec![],
            vpn_withdrawn: vec![],
            labeled_withdrawn: vec![labeled_entry(7, nlri)],
            rtc_withdrawn: vec![],
            vpn_flowspec_withdrawn: vec![],
        };
        let attr = PathAttribute::MpUnreachNlri(Box::new(mp.clone()));
        let mut buf = Vec::new();
        encode_path_attributes(std::slice::from_ref(&attr), &mut buf, true, true).unwrap();
        let decoded = decode_path_attributes(&buf, true, &[(Afi::Ipv6, Safi::LabeledUnicast)])
            .expect("decode labeled Add-Path MP_UNREACH");
        assert_eq!(decoded, vec![PathAttribute::MpUnreachNlri(Box::new(mp))]);
    }
    #[test]
    fn mp_reach_nlri_rejects_multicast_before_prefix_decode() {
        // AFI=Ipv4 (1), SAFI=Multicast (2). The NLRI carries prefix_len=40,
        // which would be an IPv4 prefix-decode error if the unsupported family
        // fell through to unicast `Prefix` parsing. The expected error is the
        // family classifier instead.
        let bytes = vec![
            0x00, 0x01, // AFI = Ipv4
            2,    // SAFI = Multicast
            4, 192, 0, 2, 1,  // NH len + NH
            0,  // reserved
            40, // invalid IPv4 prefix length if parsed as unicast
            10, 0, 0, 0, 0,
        ];
        let err = decode_mp_reach_nlri(&bytes, &[], &mut 0, &mut Vec::new(), None).unwrap_err();
        match err {
            DecodeError::MalformedField { detail, .. } => {
                assert!(
                    detail.contains("unsupported AFI/SAFI 1/2"),
                    "unexpected detail: {detail}"
                );
                assert!(
                    !detail.contains("prefix length"),
                    "unsupported family must reject before prefix decode: {detail}"
                );
            }
            other => panic!("expected MalformedField, got {other:?}"),
        }
    }
    #[test]
    fn mp_unreach_nlri_rejects_multicast_before_prefix_decode() {
        // AFI=Ipv6 (2), SAFI=Multicast (2), followed by prefix_len=129.
        // The family guard must reject before the IPv6 unicast decoder runs.
        let bytes = vec![
            0x00, 0x02, // AFI = Ipv6
            2,    // SAFI = Multicast
            129,  // invalid IPv6 prefix length if parsed as unicast
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        let err = decode_mp_unreach_nlri(&bytes, &[], &mut 0, &mut Vec::new(), None).unwrap_err();
        match err {
            DecodeError::MalformedField { detail, .. } => {
                assert!(
                    detail.contains("unsupported AFI/SAFI 2/2"),
                    "unexpected detail: {detail}"
                );
                assert!(
                    !detail.contains("prefix length"),
                    "unsupported family must reject before prefix decode: {detail}"
                );
            }
            other => panic!("expected MalformedField, got {other:?}"),
        }
    }
    #[test]
    fn mp_reach_nlri_rejects_l2vpn_flowspec_at_family_gate() {
        let bytes = vec![
            0x00, 0x19, // AFI = L2VPN
            133,  // SAFI = FlowSpec
            0,    // NH-Len = 0
            0,    // reserved
        ];
        let err = decode_mp_reach_nlri(&bytes, &[], &mut 0, &mut Vec::new(), None).unwrap_err();
        match err {
            DecodeError::MalformedField { detail, .. } => {
                assert!(
                    detail.contains("unsupported AFI/SAFI 25/133"),
                    "unexpected detail: {detail}"
                );
            }
            other => panic!("expected MalformedField, got {other:?}"),
        }
    }
    #[test]
    fn mp_unreach_nlri_rejects_l2vpn_flowspec_at_family_gate() {
        let bytes = vec![
            0x00, 0x19, // AFI = L2VPN
            133,  // SAFI = FlowSpec
        ];
        let err = decode_mp_unreach_nlri(&bytes, &[], &mut 0, &mut Vec::new(), None).unwrap_err();
        match err {
            DecodeError::MalformedField { detail, .. } => {
                assert!(
                    detail.contains("unsupported AFI/SAFI 25/133"),
                    "unexpected detail: {detail}"
                );
            }
            other => panic!("expected MalformedField, got {other:?}"),
        }
    }
    #[test]
    fn pmsi_tunnel_path_attribute_round_trips_through_dispatch() {
        // Encode a multi-attribute payload that includes a PMSI Tunnel
        // alongside the typical path attribute set so the dispatcher
        // (and extended-length / flags / type-code paths) is exercised
        // end-to-end.
        let pmsi =
            crate::pmsi::PmsiTunnel::for_evpn_ingress_replication(100, "10.0.0.1".parse().unwrap());
        let attrs = vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath { segments: vec![] }),
            PathAttribute::LocalPref(100),
            PathAttribute::PmsiTunnel(pmsi.clone()),
        ];
        let mut buf = Vec::new();
        encode_path_attributes(&attrs, &mut buf, true, false).unwrap();
        let decoded = decode_path_attributes(&buf, true, &[]).unwrap();
        assert_eq!(decoded, attrs);
        // Verify the encoded PMSI uses Optional+Transitive flags
        // (RFC 6514 §5) and type code 22.
        let pmsi_decoded = decoded
            .iter()
            .find_map(|a| match a {
                PathAttribute::PmsiTunnel(p) => Some(p),
                _ => None,
            })
            .expect("PMSI present");
        assert_eq!(pmsi_decoded, &pmsi);
        assert_eq!(
            PathAttribute::PmsiTunnel(pmsi).flags(),
            attr_flags::OPTIONAL | attr_flags::TRANSITIVE,
        );
    }
    #[test]
    fn pmsi_tunnel_decode_attribute_with_truncated_value_is_malformed() {
        // 4 bytes of value (need ≥5: flags+type+3-octet label).
        let buf = [
            0xC0, // optional + transitive
            22,   // PMSI Tunnel type code
            0x04, // length = 4
            0x00, 0x06, 0x00, 0x00,
        ];
        let err = decode_path_attributes(&buf, true, &[]).unwrap_err();
        assert!(matches!(
            err,
            DecodeError::UpdateAttributeError {
                subcode: update_subcode::ATTRIBUTE_LENGTH_ERROR,
                ref data,
                ..
            } if data == &buf
        ));
    }

    fn framed_test_attribute(flags: u8, type_code: u8, value: &[u8]) -> Vec<u8> {
        let mut wire = vec![flags, type_code];
        if flags & attr_flags::EXTENDED_LENGTH != 0 {
            wire.extend_from_slice(&u16::try_from(value.len()).unwrap().to_be_bytes());
        } else {
            wire.push(u8::try_from(value.len()).unwrap());
        }
        wire.extend_from_slice(value);
        wire
    }

    #[test]
    fn recognized_optional_transitive_partial_framing_matrix() {
        let pmsi =
            crate::pmsi::PmsiTunnel::for_evpn_ingress_replication(100, "10.0.0.1".parse().unwrap());
        let rows = [
            (
                attr_type::COMMUNITIES,
                65_000_u32.to_be_bytes().to_vec(),
                PathAttribute::Communities(vec![65_000]),
                PathAttribute::CommunitiesPartial(vec![65_000]),
            ),
            (
                attr_type::EXTENDED_COMMUNITIES,
                0x0002_FDE8_0000_0064_u64.to_be_bytes().to_vec(),
                PathAttribute::ExtendedCommunities(vec![ExtendedCommunity::new(
                    0x0002_FDE8_0000_0064,
                )]),
                PathAttribute::ExtendedCommunitiesPartial(vec![ExtendedCommunity::new(
                    0x0002_FDE8_0000_0064,
                )]),
            ),
            (
                attr_type::LARGE_COMMUNITIES,
                [65_000_u32, 1, 2]
                    .into_iter()
                    .flat_map(u32::to_be_bytes)
                    .collect(),
                PathAttribute::LargeCommunities(vec![LargeCommunity::new(65_000, 1, 2)]),
                PathAttribute::LargeCommunitiesPartial(vec![LargeCommunity::new(65_000, 1, 2)]),
            ),
            (
                attr_type::PMSI_TUNNEL,
                {
                    let mut value = Vec::new();
                    pmsi.encode(&mut value);
                    value
                },
                PathAttribute::PmsiTunnel(pmsi.clone()),
                PathAttribute::PmsiTunnelPartial(pmsi),
            ),
        ];

        for (type_code, value, canonical, partial_attr) in rows {
            for (flags, expected) in [
                (0xc0, &canonical),
                (0xd0, &canonical),
                (0xe0, &partial_attr),
                (0xf0, &partial_attr),
                (0xcf, &canonical),
                (0xdf, &canonical),
                (0xef, &partial_attr),
                (0xff, &partial_attr),
            ] {
                let wire = framed_test_attribute(flags, type_code, &value);
                let decoded = decode_path_attributes(&wire, true, &[]).unwrap();
                assert_eq!(decoded, vec![expected.clone()], "flags {flags:#04x}");

                let mut emitted = Vec::new();
                encode_path_attributes(&decoded, &mut emitted, true, false).unwrap();
                assert_eq!(
                    emitted[0],
                    if expected.flags() & attr_flags::PARTIAL != 0 {
                        0xe0
                    } else {
                        0xc0
                    },
                    "type {type_code}, flags {flags:#04x}"
                );
                assert_eq!(emitted[1], type_code);
                assert_eq!(usize::from(emitted[2]), value.len());
                assert_eq!(&emitted[3..], value.as_slice());
            }
        }
    }

    #[test]
    fn well_known_attributes_accept_partial_and_clear_on_reencode() {
        let as_path = vec![2, 1, 0, 0, 0xfd, 0xe8];
        let local_pref = 100_u32.to_be_bytes();
        let rows = [
            (attr_type::ORIGIN, vec![0_u8]),
            (attr_type::AS_PATH, as_path),
            (attr_type::NEXT_HOP, vec![10, 0, 0, 1]),
            (attr_type::LOCAL_PREF, local_pref.to_vec()),
            (attr_type::ATOMIC_AGGREGATE, Vec::new()),
        ];
        for (type_code, value) in rows {
            let wire = framed_test_attribute(
                attr_flags::TRANSITIVE | attr_flags::PARTIAL,
                type_code,
                &value,
            );
            let decoded = decode_path_attributes(&wire, true, &[])
                .unwrap_or_else(|error| panic!("type {type_code}: {error}"));
            assert_eq!(decoded.len(), 1, "type {type_code}");
            let mut emitted = Vec::new();
            encode_path_attributes(&decoded, &mut emitted, true, false).unwrap();
            assert_eq!(
                emitted[0],
                attr_flags::TRANSITIVE,
                "type {type_code}: Partial must be cleared on re-encode"
            );
            assert_eq!(emitted[1], type_code);
            assert_eq!(usize::from(emitted[2]), value.len());
            assert_eq!(&emitted[3..], value.as_slice());
        }
    }

    #[test]
    fn recognized_optional_transitive_long_values_use_extended_framing() {
        let communities: Vec<u32> = (0..64).collect();
        let extended: Vec<ExtendedCommunity> = (0..32).map(ExtendedCommunity::new).collect();
        let large: Vec<LargeCommunity> = (0..22)
            .map(|value| LargeCommunity::new(65_000, value, value + 1))
            .collect();
        let pmsi = crate::pmsi::PmsiTunnel {
            flags: 0,
            tunnel_type: crate::pmsi::PmsiTunnelType::RsvpTeP2mp,
            mpls_label: 0,
            tunnel_identifier: crate::pmsi::PmsiTunnelIdentifier::Raw(vec![0xaa; 251]),
        };
        let rows = [
            (
                PathAttribute::Communities(communities.clone()),
                PathAttribute::CommunitiesPartial(communities),
            ),
            (
                PathAttribute::ExtendedCommunities(extended.clone()),
                PathAttribute::ExtendedCommunitiesPartial(extended),
            ),
            (
                PathAttribute::LargeCommunities(large.clone()),
                PathAttribute::LargeCommunitiesPartial(large),
            ),
            (
                PathAttribute::PmsiTunnel(pmsi.clone()),
                PathAttribute::PmsiTunnelPartial(pmsi),
            ),
        ];

        for (canonical, partial) in rows {
            for (attribute, expected_flags) in [(canonical, 0xd0), (partial, 0xf0)] {
                let mut wire = Vec::new();
                encode_path_attributes(std::slice::from_ref(&attribute), &mut wire, true, false)
                    .unwrap();
                assert_eq!(wire[0], expected_flags, "type {}", attribute.type_code());
                assert_eq!(wire[1], attribute.type_code());
                assert!(u16::from_be_bytes([wire[2], wire[3]]) > 255);
                assert_eq!(
                    decode_path_attributes(&wire, true, &[]).unwrap(),
                    vec![attribute]
                );
            }
        }
    }

    #[test]
    fn recognized_optional_transitive_malformed_matrix_is_treat_as_withdraw() {
        let malformed_rows = [
            (attr_type::COMMUNITIES, &[0, 0, 1][..]),
            (attr_type::EXTENDED_COMMUNITIES, &[0; 7][..]),
            (attr_type::LARGE_COMMUNITIES, &[0; 11][..]),
            // Type 6 requires a 4- or 16-octet identifier after its header.
            (attr_type::PMSI_TUNNEL, &[0, 6, 0, 0, 0][..]),
        ];
        for (type_code, value) in malformed_rows {
            for flags in [0xc0, 0xd0, 0xe0, 0xf0] {
                let wire = framed_test_attribute(flags, type_code, value);
                if type_code != attr_type::PMSI_TUNNEL {
                    let legacy = decode_path_attributes(&wire, true, &[]).unwrap_err();
                    assert!(matches!(
                        legacy,
                        DecodeError::UpdateAttributeError {
                            subcode: update_subcode::ATTRIBUTE_LENGTH_ERROR,
                            ref data,
                            ..
                        } if data == &wire
                    ));
                }
                let decoded = decode_path_attributes_revised(&wire, true, false, &[]).unwrap();
                assert_eq!(decoded.attributes.len(), 0);
                let [malformed] = decoded.malformed.as_slice() else {
                    panic!("type {type_code}, flags {flags:#04x}: expected one malformation");
                };
                assert_eq!(malformed.type_code, type_code);
                assert_eq!(malformed.disposition, ErrorDisposition::TreatAsWithdraw);
                assert!(matches!(
                    malformed.error,
                    DecodeError::UpdateAttributeError {
                        subcode: update_subcode::ATTRIBUTE_LENGTH_ERROR,
                        ref data,
                        ..
                    } if data == &wire
                ));
            }
        }
    }

    #[test]
    fn revised_malformed_pmsi_type_uses_optional_attribute_error() {
        let wire = framed_test_attribute(0xc0, attr_type::PMSI_TUNNEL, &[0, 0x09, 0, 0, 0]);
        let legacy = decode_path_attributes(&wire, true, &[]).unwrap_err();
        assert!(matches!(
            legacy,
            DecodeError::UpdateAttributeError {
                subcode: update_subcode::OPTIONAL_ATTRIBUTE_ERROR,
                ref data,
                ..
            } if data == &wire
        ));
        let decoded = decode_path_attributes_revised(&wire, true, false, &[]).unwrap();
        let [malformed] = decoded.malformed.as_slice() else {
            panic!("expected one malformation");
        };
        assert_eq!(malformed.disposition, ErrorDisposition::TreatAsWithdraw);
        assert!(matches!(
            malformed.error,
            DecodeError::UpdateAttributeError {
                subcode: update_subcode::OPTIONAL_ATTRIBUTE_ERROR,
                ref data,
                ..
            } if data == &wire
        ));
    }

    #[test]
    fn composite_pmsi_identifier_prefix_framing_matrix() {
        const COMPOSITE: u8 = 0x81;

        for identifier_len in 0..=2 {
            let mut value = vec![0, COMPOSITE, 0, 0, 0];
            value.extend(std::iter::repeat_n(0xaa, identifier_len));
            for flags in [0xc0, 0xe0] {
                let wire = framed_test_attribute(flags, attr_type::PMSI_TUNNEL, &value);
                let legacy = decode_path_attributes(&wire, true, &[]).unwrap_err();
                assert!(matches!(
                    legacy,
                    DecodeError::UpdateAttributeError {
                        subcode: update_subcode::ATTRIBUTE_LENGTH_ERROR,
                        ref data,
                        ref detail,
                    } if data == &wire && detail.contains("composite PMSI Tunnel")
                ));

                let revised = decode_path_attributes_revised(&wire, true, false, &[]).unwrap();
                assert_eq!(revised.attributes.len(), 0);
                let [malformed] = revised.malformed.as_slice() else {
                    panic!(
                        "flags {flags:#04x}, identifier len {identifier_len}: expected one malformation"
                    );
                };
                assert_eq!(malformed.type_code, attr_type::PMSI_TUNNEL);
                assert_eq!(malformed.disposition, ErrorDisposition::TreatAsWithdraw);
                assert!(matches!(
                    malformed.error,
                    DecodeError::UpdateAttributeError {
                        subcode: update_subcode::ATTRIBUTE_LENGTH_ERROR,
                        ref data,
                        ..
                    } if data == &wire
                ));
            }
        }

        for identifier in [&[0x01, 0x02, 0x03][..], &[0x01, 0x02, 0x03, 0xaa, 0xbb][..]] {
            let mut value = vec![0, COMPOSITE, 0, 0, 0];
            value.extend_from_slice(identifier);
            for (flags, partial) in [(0xc0, false), (0xe0, true)] {
                let wire = framed_test_attribute(flags, attr_type::PMSI_TUNNEL, &value);
                let decoded = decode_path_attributes(&wire, true, &[]).unwrap();
                let expected = crate::pmsi::PmsiTunnel {
                    flags: 0,
                    tunnel_type: crate::pmsi::PmsiTunnelType::Other(COMPOSITE),
                    mpls_label: 0,
                    tunnel_identifier: crate::pmsi::PmsiTunnelIdentifier::Raw(identifier.to_vec()),
                };
                assert_eq!(
                    decoded,
                    vec![if partial {
                        PathAttribute::PmsiTunnelPartial(expected)
                    } else {
                        PathAttribute::PmsiTunnel(expected)
                    }]
                );

                let mut emitted = Vec::new();
                encode_path_attributes(&decoded, &mut emitted, true, false).unwrap();
                assert_eq!(emitted, wire);
            }
        }
    }

    #[test]
    fn partial_large_community_duplicate_normalization_preserves_order_and_framing() {
        let a = LargeCommunity::new(65_001, 100, 200);
        let b = LargeCommunity::new(65_002, 300, 400);
        let mut short = Vec::new();
        encode_path_attributes(
            &[PathAttribute::LargeCommunitiesPartial(vec![b, a, a])],
            &mut short,
            true,
            false,
        )
        .unwrap();
        assert_eq!(&short[..3], &[0xe0, attr_type::LARGE_COMMUNITIES, 24]);
        assert_eq!(
            decode_path_attributes(&short, true, &[]).unwrap(),
            vec![PathAttribute::LargeCommunitiesPartial(vec![b, a])]
        );

        let unique: Vec<_> = (0..22)
            .map(|value| LargeCommunity::new(65_000, value, value + 1))
            .collect();
        let mut with_duplicate = unique.clone();
        with_duplicate.push(unique[7]);
        let mut long = Vec::new();
        encode_path_attributes(
            &[PathAttribute::LargeCommunitiesPartial(with_duplicate)],
            &mut long,
            true,
            false,
        )
        .unwrap();
        assert_eq!(&long[..2], &[0xf0, attr_type::LARGE_COMMUNITIES]);
        assert_eq!(u16::from_be_bytes([long[2], long[3]]), 264);
        assert_eq!(
            decode_path_attributes(&long, true, &[]).unwrap(),
            vec![PathAttribute::LargeCommunitiesPartial(unique)]
        );
    }

    // --- Only-to-Customer (RFC 9234 §5) tests ---
    #[test]
    fn only_to_customer_encode_decode_roundtrip() {
        for asn in [0u32, 65000, 65536, 4_200_000_000, u32::MAX] {
            let attrs = vec![PathAttribute::OnlyToCustomer(asn)];
            let mut buf = Vec::new();
            encode_path_attributes(&attrs, &mut buf, true, false).unwrap();
            // Wire shape: flags=0xC0, type=35, len=4, value=asn(be).
            assert_eq!(buf[0], attr_flags::OPTIONAL | attr_flags::TRANSITIVE);
            assert_eq!(buf[1], attr_type::ONLY_TO_CUSTOMER);
            assert_eq!(buf[2], 4);
            assert_eq!(&buf[3..7], &asn.to_be_bytes()[..]);
            let decoded = decode_path_attributes(&buf, true, &[]).unwrap();
            assert_eq!(decoded.len(), 1);
            assert_eq!(decoded[0], PathAttribute::OnlyToCustomer(asn));
        }
    }
    #[test]
    fn only_to_customer_type_code_and_flags() {
        let attr = PathAttribute::OnlyToCustomer(65001);
        assert_eq!(attr.type_code(), 35);
        assert_eq!(attr.flags(), attr_flags::OPTIONAL | attr_flags::TRANSITIVE);
        let partial = PathAttribute::OnlyToCustomerPartial(65001);
        assert_eq!(partial.type_code(), 35);
        assert_eq!(partial.flags(), 0xe0);
    }
    #[test]
    fn only_to_customer_accessor_handles_partial() {
        assert_eq!(
            PathAttribute::OnlyToCustomer(65_001).only_to_customer(),
            Some(65_001)
        );
        assert_eq!(
            PathAttribute::OnlyToCustomerPartial(65_002).only_to_customer(),
            Some(65_002)
        );
        assert_eq!(PathAttribute::LocalPref(100).only_to_customer(), None);
    }
    #[test]
    fn only_to_customer_malformed_length_is_attribute_length_error() {
        // RFC 9234 §5 + RFC 7606: the legacy decoder reports subcode 5
        // with the complete offending attribute as error data. The revised
        // decoder below recovers this same error as treat-as-withdraw.
        for bad_value in [
            &[][..],
            &[0xAA, 0xBB, 0xCC][..],                               // len 3
            &[0xAA, 0xBB, 0xCC, 0xDD, 0xEE][..],                   // len 5
            &[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00, 0x11][..], // len 8
        ] {
            let mut buf = vec![
                attr_flags::OPTIONAL | attr_flags::TRANSITIVE,
                attr_type::ONLY_TO_CUSTOMER,
                u8::try_from(bad_value.len()).unwrap(),
            ];
            buf.extend_from_slice(bad_value);
            let err = decode_path_attributes(&buf, true, &[])
                .expect_err("legacy malformed-length OTC must report subcode 5");
            match err {
                DecodeError::UpdateAttributeError { subcode, data, .. } => {
                    assert_eq!(subcode, update_subcode::ATTRIBUTE_LENGTH_ERROR);
                    assert_eq!(data, buf);
                }
                other => panic!("expected UpdateAttributeError, got {other:?}"),
            }
        }
    }
    #[test]
    fn only_to_customer_bad_flags_returns_attribute_flags_error() {
        // Correct length (4), wrong flags — must be subcode 4
        // ATTRIBUTE_FLAGS_ERROR (handled by the shared registered_flags()
        // check before type dispatch).
        for bad_flags in [
            0x00u8,                 // no flags
            attr_flags::TRANSITIVE, // 0x40: missing Optional
            attr_flags::OPTIONAL,   // 0x80: missing Transitive
        ] {
            let buf = [
                bad_flags,
                attr_type::ONLY_TO_CUSTOMER,
                4, // length
                0x00,
                0x00,
                0xFD,
                0xE9, // asn = 65001
            ];
            let err = decode_path_attributes(&buf, true, &[]).expect_err(
                "bad-flags OTC must return ATTRIBUTE_FLAGS_ERROR, not Ok or other variant",
            );
            match err {
                DecodeError::UpdateAttributeError { subcode, .. } => {
                    assert_eq!(
                        subcode,
                        update_subcode::ATTRIBUTE_FLAGS_ERROR,
                        "bad flags {bad_flags:#04x}: expected subcode 4 ATTRIBUTE_FLAGS_ERROR"
                    );
                }
                other => panic!("expected UpdateAttributeError, got {other:?}"),
            }
        }

        // When both the Optional/Transitive class and length are wrong, the
        // mandatory flag check takes precedence over OTC value decoding.
        let both_wrong = [0, attr_type::ONLY_TO_CUSTOMER, 3, 0, 0, 1];
        let err = decode_path_attributes(&both_wrong, true, &[])
            .expect_err("flags must be classified before the malformed OTC length");
        assert!(matches!(
            err,
            DecodeError::UpdateAttributeError {
                subcode: update_subcode::ATTRIBUTE_FLAGS_ERROR,
                ..
            }
        ));
    }
    #[test]
    fn only_to_customer_partial_bit_preserved_typed() {
        // RFC 4271 §5: a recognized optional-transitive attribute received
        // with Partial set MUST have Partial preserved on re-advertisement.
        // Wire-shape sanity: flags = 0xE0 (Optional | Transitive | Partial),
        // length 4, ASN = 65000.
        let buf = [
            attr_flags::OPTIONAL | attr_flags::TRANSITIVE | attr_flags::PARTIAL, // 0xE0
            attr_type::ONLY_TO_CUSTOMER,
            4,
            0x00,
            0x00,
            0xFD,
            0xE8, // asn = 65000
        ];
        let decoded = decode_path_attributes(&buf, true, &[]).unwrap();
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0], PathAttribute::OnlyToCustomerPartial(65000));
        // Round-trip: typed encoding must retain Partial exactly.
        let mut reencoded = Vec::new();
        encode_path_attributes(&decoded, &mut reencoded, true, false).unwrap();
        assert_eq!(
            reencoded[0],
            attr_flags::OPTIONAL | attr_flags::TRANSITIVE | attr_flags::PARTIAL,
            "re-encode must preserve Partial; lost-Partial violates RFC 4271 §5"
        );
        assert_eq!(reencoded[1], attr_type::ONLY_TO_CUSTOMER);
        assert_eq!(reencoded[2], 4);
        assert_eq!(&reencoded[3..7], &[0x00, 0x00, 0xFD, 0xE8][..]);
    }
    #[test]
    fn only_to_customer_locally_constructed_emits_canonical_flags() {
        // Locally-added OTC is built with Partial clear and must emit
        // canonical 0xC0.
        let attrs = vec![PathAttribute::OnlyToCustomer(65000)];
        let mut buf = Vec::new();
        encode_path_attributes(&attrs, &mut buf, true, false).unwrap();
        assert_eq!(
            buf[0],
            attr_flags::OPTIONAL | attr_flags::TRANSITIVE,
            "locally-constructed OTC must emit 0xC0, never 0xE0"
        );
    }

    #[test]
    fn only_to_customer_valid_framing_and_reserved_bits_canonicalize() {
        let canonical = attr_flags::OPTIONAL | attr_flags::TRANSITIVE;
        for (received_flags, extended, partial) in [
            (canonical, false, false),
            (canonical | attr_flags::PARTIAL, false, true),
            (canonical | attr_flags::EXTENDED_LENGTH, true, false),
            (
                canonical | attr_flags::PARTIAL | attr_flags::EXTENDED_LENGTH,
                true,
                true,
            ),
            (canonical | 0x0f, false, false),
            (canonical | attr_flags::PARTIAL | 0x0f, false, true),
        ] {
            let mut wire = vec![received_flags, attr_type::ONLY_TO_CUSTOMER];
            if extended {
                wire.extend_from_slice(&4_u16.to_be_bytes());
            } else {
                wire.push(4);
            }
            wire.extend_from_slice(&65_001_u32.to_be_bytes());

            let decoded = decode_path_attributes(&wire, true, &[]).unwrap();
            assert_eq!(
                decoded,
                vec![if partial {
                    PathAttribute::OnlyToCustomerPartial(65_001)
                } else {
                    PathAttribute::OnlyToCustomer(65_001)
                }]
            );
            let mut emitted = Vec::new();
            encode_path_attributes(&decoded, &mut emitted, true, false).unwrap();
            assert_eq!(
                emitted,
                attr_bytes(
                    canonical | if partial { attr_flags::PARTIAL } else { 0 },
                    attr_type::ONLY_TO_CUSTOMER,
                    &65_001_u32.to_be_bytes(),
                ),
                "input flags {received_flags:#04x} must emit canonical compact framing"
            );
        }
    }

    #[test]
    fn revised_only_to_customer_error_matrix_is_treat_as_withdraw() {
        let canonical = attr_flags::OPTIONAL | attr_flags::TRANSITIVE;
        for is_ibgp in [false, true] {
            for value in [&[][..], &[0, 0, 1][..], &[0, 0, 0, 1, 2][..]] {
                let wire = attr_bytes(canonical, attr_type::ONLY_TO_CUSTOMER, value);
                let decoded = decode_path_attributes_revised(&wire, true, is_ibgp, &[]).unwrap();
                assert_eq!(decoded.attributes.len(), 0);
                let [malformed] = decoded.malformed.as_slice() else {
                    panic!("expected exactly one malformed OTC record");
                };
                assert_eq!(malformed.type_code, attr_type::ONLY_TO_CUSTOMER);
                assert_eq!(malformed.disposition, ErrorDisposition::TreatAsWithdraw);
                let DecodeError::UpdateAttributeError { subcode, data, .. } = &malformed.error
                else {
                    panic!("expected UPDATE attribute error");
                };
                assert_eq!(*subcode, update_subcode::ATTRIBUTE_LENGTH_ERROR);
                assert_eq!(data, &wire);
            }

            for (flags, value) in [
                (attr_flags::TRANSITIVE, &[0, 0, 0, 1][..]),
                (attr_flags::OPTIONAL, &[0, 0, 0, 1][..]),
                (0, &[0, 0, 0, 1][..]),
                // Flag classification takes priority when length is also bad.
                (attr_flags::OPTIONAL, &[0, 0, 1][..]),
                (0, &[0, 0, 1][..]),
            ] {
                let wire = attr_bytes(flags, attr_type::ONLY_TO_CUSTOMER, value);
                let decoded = decode_path_attributes_revised(&wire, true, is_ibgp, &[]).unwrap();
                assert_eq!(decoded.attributes.len(), 0);
                let [malformed] = decoded.malformed.as_slice() else {
                    panic!("expected exactly one malformed OTC record");
                };
                assert_eq!(malformed.disposition, ErrorDisposition::TreatAsWithdraw);
                assert!(matches!(
                    malformed.error,
                    DecodeError::UpdateAttributeError {
                        subcode: update_subcode::ATTRIBUTE_FLAGS_ERROR,
                        ..
                    }
                ));
            }
        }
    }

    #[test]
    fn revised_only_to_customer_truncated_framing_retains_type_and_disposition() {
        let cases = [
            ("ordinary length", &[0xc0, 35][..]),
            ("ordinary value", &[0xc0, 35, 4, 0, 0, 1][..]),
            ("extended length", &[0xd0, 35, 0][..]),
            ("extended value", &[0xd0, 35, 0, 4, 0, 0, 1][..]),
        ];
        for (case, wire) in cases {
            let decoded = decode_path_attributes_revised(wire, true, false, &[]).unwrap();
            assert!(decoded.attributes.is_empty(), "{case}");
            let [malformed] = decoded.malformed.as_slice() else {
                panic!("{case}: expected exactly one malformed OTC record");
            };
            assert_eq!(malformed.type_code, attr_type::ONLY_TO_CUSTOMER, "{case}");
            assert_eq!(
                malformed.disposition,
                ErrorDisposition::TreatAsWithdraw,
                "{case}"
            );
            assert!(
                matches!(malformed.error, DecodeError::MalformedField { .. }),
                "{case}: truncated framing must retain MalformedField metadata"
            );
        }
    }

    // -----------------------------------------------------------------
    // RFC 7606 revised error handling — decode_path_attributes_revised
    // -----------------------------------------------------------------
    fn attr_bytes(flags: u8, type_code: u8, value: &[u8]) -> Vec<u8> {
        let mut buf = vec![flags, type_code, u8::try_from(value.len()).unwrap()];
        buf.extend_from_slice(value);
        buf
    }
    fn valid_origin_bytes() -> Vec<u8> {
        attr_bytes(attr_flags::TRANSITIVE, attr_type::ORIGIN, &[0])
    }
    fn valid_as_path_bytes() -> Vec<u8> {
        // One 4-octet AS_SEQUENCE segment holding ASN 65001.
        attr_bytes(
            attr_flags::TRANSITIVE,
            attr_type::AS_PATH,
            &[2, 1, 0, 0, 0xFD, 0xE9],
        )
    }
    fn valid_next_hop_bytes() -> Vec<u8> {
        attr_bytes(attr_flags::TRANSITIVE, attr_type::NEXT_HOP, &[10, 0, 0, 2])
    }
    /// Craft `<valid ORIGIN, AS_PATH, NEXT_HOP> + extra` attribute bytes.
    fn valid_attrs_plus(extra: &[u8]) -> Vec<u8> {
        let mut buf = valid_origin_bytes();
        buf.extend(valid_as_path_bytes());
        buf.extend(valid_next_hop_bytes());
        buf.extend_from_slice(extra);
        buf
    }
    /// Load-bearing flag proof: removing Attribute 29 from `expected_flags`,
    /// or omitting its Partial-bit check, accepts one of these fixtures.
    #[test]
    fn rfc_fix_bgpls_attribute_enforces_exact_flags() {
        let value = [0x04, 0x47, 0, 1, 7]; // IGP Metric TLV, 1-byte value
        for (bad_flags, expected) in [
            (
                attr_flags::OPTIONAL | attr_flags::TRANSITIVE,
                ErrorDisposition::TreatAsWithdraw,
            ),
            (
                attr_flags::OPTIONAL | attr_flags::PARTIAL,
                ErrorDisposition::AttributeDiscard,
            ),
            (
                attr_flags::OPTIONAL | attr_flags::TRANSITIVE | attr_flags::PARTIAL,
                ErrorDisposition::TreatAsWithdraw,
            ),
        ] {
            let decoded = decode_path_attributes_revised(
                &attr_bytes(bad_flags, attr_type::BGP_LS, &value),
                true,
                false,
                &[],
            )
            .unwrap();
            assert_eq!(decoded.attributes.len(), 0);
            assert_eq!(decoded.malformed.len(), 1);
            assert_eq!(decoded.malformed[0].type_code, attr_type::BGP_LS);
            assert_eq!(decoded.malformed[0].disposition, expected);
            assert!(matches!(
                decoded.malformed[0].error,
                DecodeError::UpdateAttributeError {
                    subcode: update_subcode::ATTRIBUTE_FLAGS_ERROR,
                    ..
                }
            ));
        }
    }
    /// Load-bearing framing and disposition proof: bypassing the Attribute 29
    /// TLV parser accepts this value, while changing its RFC 9552 disposition
    /// to treat-as-withdraw fails the exact verdict below.
    #[test]
    fn revised_bgpls_attribute_truncated_tlv_is_attribute_discard() {
        // Recognized IGP Metric TLV 1095 declares four value octets but only
        // three remain inside the intact Attribute 29 boundary.
        let value = [0x04, 0x47, 0, 4, 0, 0, 7];
        let decoded = decode_path_attributes_revised(
            &attr_bytes(attr_flags::OPTIONAL, attr_type::BGP_LS, &value),
            true,
            false,
            &[],
        )
        .unwrap();
        assert_eq!(decoded.attributes.len(), 0);
        assert_eq!(decoded.malformed.len(), 1);
        assert_eq!(decoded.malformed[0].type_code, attr_type::BGP_LS);
        assert_eq!(
            decoded.malformed[0].disposition,
            ErrorDisposition::AttributeDiscard
        );
    }
    /// Load-bearing forward-compatibility proof: rejecting a structurally
    /// complete recognized TLV for a semantically impermissible value length,
    /// rejecting an unknown TLV, or failing to retain the raw Attribute 29
    /// payload makes the byte equality fail. Removing Attribute 29 flag
    /// recognition accepts the mutated-flags copy and fails the final verdict.
    #[test]
    fn bgpls_attribute_unknown_tlv_roundtrips_byte_for_byte() {
        let mut value = Vec::with_capacity(12);
        // Node Flag Bits TLV 1024 has a specified one-octet value. A complete
        // two-octet value is semantically impermissible, but RFC 9552 §8.2.2
        // forbids a propagator from treating that as malformed.
        value.extend_from_slice(&1024_u16.to_be_bytes());
        value.extend_from_slice(&2_u16.to_be_bytes());
        value.extend_from_slice(&[0xff, 0xff]);
        // Unknown TLVs remain opaque and propagatable under RFC 9552 §5.1.
        value.extend_from_slice(&65_000_u16.to_be_bytes());
        value.extend_from_slice(&2_u16.to_be_bytes());
        value.extend_from_slice(&[0xde, 0xad]);

        let mut encoded = vec![
            attr_flags::OPTIONAL | attr_flags::EXTENDED_LENGTH,
            attr_type::BGP_LS,
        ];
        encoded.extend_from_slice(&u16::try_from(value.len()).unwrap().to_be_bytes());
        encoded.extend_from_slice(&value);

        let decoded = decode_path_attributes(&encoded, true, &[]).unwrap();
        let [PathAttribute::Unknown(raw)] = decoded.as_slice() else {
            panic!("valid BGP-LS Attribute must remain opaque");
        };
        assert_eq!(raw.type_code, attr_type::BGP_LS);
        assert_eq!(raw.data.as_ref(), value);

        let mut reencoded = Vec::new();
        encode_path_attributes(&decoded, &mut reencoded, true, false).unwrap();
        assert_eq!(reencoded, encoded);

        let mut bad_flags = encoded;
        bad_flags[0] |= attr_flags::TRANSITIVE;
        let rejected = decode_path_attributes_revised(&bad_flags, true, false, &[]).unwrap();
        assert_eq!(rejected.attributes.len(), 0);
        assert_eq!(rejected.malformed.len(), 1);
        assert_eq!(
            rejected.malformed[0].disposition,
            ErrorDisposition::TreatAsWithdraw
        );
    }
    /// RFC 4271 §4.3: the low four flag bits MUST be zero when sent. An
    /// opaque attribute received with them set is propagated with them
    /// cleared, keeping the class bits, Partial and the length form.
    #[test]
    fn opaque_attribute_reencode_clears_reserved_flag_bits() {
        for (received, expected) in [
            (
                vec![0xcf, 200, 1, 0xaa],
                vec![
                    attr_flags::OPTIONAL | attr_flags::TRANSITIVE | attr_flags::PARTIAL,
                    200,
                    1,
                    0xaa,
                ],
            ),
            (vec![0xdf, 200, 0, 1, 0xaa], vec![0xf0, 200, 0, 1, 0xaa]),
            // BGP-LS Attribute holding Node Flag Bits TLV 1024.
            (
                vec![0x8f, attr_type::BGP_LS, 5, 0x04, 0x00, 0x00, 0x01, 0x80],
                vec![
                    attr_flags::OPTIONAL,
                    attr_type::BGP_LS,
                    5,
                    0x04,
                    0x00,
                    0x00,
                    0x01,
                    0x80,
                ],
            ),
        ] {
            let decoded = decode_path_attributes(&received, true, &[]).unwrap();
            assert!(
                matches!(decoded.as_slice(), [PathAttribute::Unknown(_)]),
                "{received:02x?} stays opaque"
            );
            let mut reencoded = Vec::new();
            encode_path_attributes(&decoded, &mut reencoded, true, false).unwrap();
            assert_eq!(reencoded, expected, "{received:02x?}");
        }
    }
    #[test]
    fn revised_malformed_med_is_treat_as_withdraw() {
        // RFC 7606 §7.4: MULTI_EXIT_DISC with length != 4 → treat-as-withdraw.
        let buf = valid_attrs_plus(&attr_bytes(
            attr_flags::OPTIONAL,
            attr_type::MULTI_EXIT_DISC,
            &[0, 0, 1],
        ));
        let decoded = decode_path_attributes_revised(&buf, true, false, &[]).unwrap();
        assert_eq!(decoded.attributes.len(), 3, "valid attributes must survive");
        assert_eq!(decoded.malformed.len(), 1);
        assert_eq!(decoded.malformed[0].type_code, attr_type::MULTI_EXIT_DISC);
        assert_eq!(
            decoded.malformed[0].disposition,
            ErrorDisposition::TreatAsWithdraw
        );
        // The legacy decoder still aborts on the same bytes.
        assert!(decode_path_attributes(&buf, true, &[]).is_err());
    }
    #[test]
    fn partial_optional_nontransitive_released_bytes_have_exact_decoder_contracts() {
        use ErrorDisposition::{AttributeDiscard, TreatAsWithdraw};

        let cases: [(u8, &[u8], ErrorDisposition, ErrorDisposition); 3] = [
            (
                attr_type::MULTI_EXIT_DISC,
                &[0xa0, 0x04, 0x04, 0x00, 0x00, 0x00, 0x64],
                TreatAsWithdraw,
                TreatAsWithdraw,
            ),
            (
                attr_type::ORIGINATOR_ID,
                &[0xa0, 0x09, 0x04, 0xc0, 0x00, 0x02, 0x09],
                AttributeDiscard,
                TreatAsWithdraw,
            ),
            (
                attr_type::CLUSTER_LIST,
                &[0xa0, 0x0a, 0x04, 0xc0, 0x00, 0x02, 0x0a],
                AttributeDiscard,
                TreatAsWithdraw,
            ),
        ];

        for (type_code, wire, ebgp_disposition, ibgp_disposition) in cases {
            let strict = decode_path_attributes(wire, true, &[]).unwrap_err();
            assert!(matches!(
                strict,
                DecodeError::UpdateAttributeError {
                    subcode: update_subcode::ATTRIBUTE_FLAGS_ERROR,
                    ref data,
                    ..
                } if data == wire
            ));

            let ebgp = decode_path_attributes_revised(wire, true, false, &[]).unwrap();
            let ibgp = decode_path_attributes_revised(wire, true, true, &[]).unwrap();
            for (role, decoded, expected) in [
                ("eBGP", &ebgp, ebgp_disposition),
                ("iBGP", &ibgp, ibgp_disposition),
            ] {
                assert!(decoded.attributes.is_empty(), "type {type_code} {role}");
                let [malformed] = decoded.malformed.as_slice() else {
                    panic!("type {type_code} {role}: expected one malformed attribute");
                };
                assert_eq!(malformed.type_code, type_code, "{role}");
                assert_eq!(malformed.disposition, expected, "type {type_code} {role}");
                assert!(matches!(
                    &malformed.error,
                    DecodeError::UpdateAttributeError {
                        subcode,
                        data,
                        ..
                    } if *subcode == update_subcode::ATTRIBUTE_FLAGS_ERROR && data == wire
                ));
            }
            if matches!(
                type_code,
                attr_type::ORIGINATOR_ID | attr_type::CLUSTER_LIST
            ) {
                assert_ne!(
                    ebgp.malformed[0].disposition, ibgp.malformed[0].disposition,
                    "route-reflector attributes must retain the neighbor-specific branch"
                );
            }
        }

        for (type_code, value) in [
            (attr_type::ORIGINATOR_ID, &[192, 0, 2, 9][..]),
            (attr_type::CLUSTER_LIST, &[192, 0, 2, 10][..]),
        ] {
            let wrong_transitive = attr_bytes(
                attr_flags::OPTIONAL | attr_flags::TRANSITIVE,
                type_code,
                value,
            );
            let decoded =
                decode_path_attributes_revised(&wrong_transitive, true, false, &[]).unwrap();
            assert_eq!(
                decoded.malformed[0].disposition, TreatAsWithdraw,
                "type {type_code}: the Partial-only exception must not weaken class errors"
            );
        }
    }
    #[test]
    fn partial_mp_released_bytes_keep_exact_session_reset_contract() {
        let cases: [&[u8]; 2] = [
            &[
                0xa0, 0x0e, 0x0d, 0x00, 0x01, 0x01, 0x04, 0x0a, 0x69, 0x00, 0x0a, 0x00, 0x18, 0xc6,
                0x33, 0x64,
            ],
            &[0xa0, 0x0f, 0x07, 0x00, 0x01, 0x01, 0x18, 0xc6, 0x33, 0x64],
        ];

        for wire in cases {
            let strict = decode_path_attributes(wire, true, &[]).unwrap_err();
            assert!(matches!(
                strict,
                DecodeError::UpdateAttributeError {
                    subcode: update_subcode::ATTRIBUTE_FLAGS_ERROR,
                    ref data,
                    ..
                } if data == wire
            ));
            for is_ibgp in [false, true] {
                let revised = decode_path_attributes_revised(wire, true, is_ibgp, &[]).unwrap_err();
                assert!(matches!(
                    revised,
                    DecodeError::UpdateAttributeError {
                        subcode: update_subcode::ATTRIBUTE_FLAGS_ERROR,
                        ref data,
                        ..
                    } if data == wire
                ));
            }
        }
    }
    #[test]
    fn revised_malformed_communities_is_treat_as_withdraw() {
        // RFC 7606 §7.8: Community length not a non-zero multiple of 4.
        let buf = valid_attrs_plus(&attr_bytes(
            attr_flags::OPTIONAL | attr_flags::TRANSITIVE,
            attr_type::COMMUNITIES,
            &[0, 0, 0, 1, 2],
        ));
        let decoded = decode_path_attributes_revised(&buf, true, false, &[]).unwrap();
        assert_eq!(decoded.attributes.len(), 3);
        assert_eq!(decoded.malformed.len(), 1);
        assert_eq!(
            decoded.malformed[0].disposition,
            ErrorDisposition::TreatAsWithdraw
        );
    }
    #[test]
    fn revised_malformed_as_path_is_treat_as_withdraw_not_reset() {
        // RFC 7606 §7.2: a malformed AS_PATH is treat-as-withdraw — 7606
        // moved it OFF the session-reset ladder. Segment claims two ASNs
        // but carries bytes for one.
        let mut buf = valid_origin_bytes();
        buf.extend(attr_bytes(
            attr_flags::TRANSITIVE,
            attr_type::AS_PATH,
            &[2, 2, 0, 0, 0xFD, 0xE9],
        ));
        buf.extend(valid_next_hop_bytes());
        let decoded = decode_path_attributes_revised(&buf, true, false, &[]).unwrap();
        assert_eq!(decoded.attributes.len(), 2);
        assert_eq!(decoded.malformed.len(), 1);
        assert_eq!(decoded.malformed[0].type_code, attr_type::AS_PATH);
        assert_eq!(
            decoded.malformed[0].disposition,
            ErrorDisposition::TreatAsWithdraw
        );
    }
    /// Load-bearing RFC 9774 matrix: deleting the raw segment inspection
    /// makes every prohibited case clean/attribute-discard, while hard-coding
    /// either AS width makes a later set disappear from one matrix row.
    #[test]
    fn revised_rfc9774_prohibits_set_segments_in_as_path_and_as4_path() {
        let cases = [
            (
                "four-octet AS_PATH AS_SET",
                attr_type::AS_PATH,
                1,
                1,
                true,
                &[0, 0, 0xFD, 0xE9][..],
            ),
            (
                "two-octet AS_PATH AS_SET",
                attr_type::AS_PATH,
                1,
                1,
                false,
                &[0xFD, 0xE9],
            ),
            (
                "AS4_PATH AS_SET",
                attr_type::AS4_PATH,
                1,
                1,
                false,
                &[0, 0, 0xFD, 0xE9],
            ),
            (
                "AS4_PATH AS_CONFED_SET",
                attr_type::AS4_PATH,
                4,
                2,
                false,
                &[0, 0, 0xFD, 0xE9],
            ),
        ];
        for (name, type_code, segment_type, preceding_sequences, four_octet_as, asn) in cases {
            let mut value = Vec::new();
            for _ in 0..preceding_sequences {
                value.extend([2, 1]);
                value.extend(asn);
            }
            value.extend([segment_type, 1]);
            value.extend(asn);
            let flags = if type_code == attr_type::AS_PATH {
                attr_flags::TRANSITIVE
            } else {
                attr_flags::OPTIONAL | attr_flags::TRANSITIVE
            };
            let decoded = decode_path_attributes_revised(
                &attr_bytes(flags, type_code, &value),
                four_octet_as,
                false,
                &[],
            )
            .unwrap();
            assert!(
                decoded.malformed.iter().any(|malformed| {
                    malformed.type_code == type_code
                        && malformed.disposition == ErrorDisposition::TreatAsWithdraw
                }),
                "{name} must be treat-as-withdraw"
            );
        }

        let has_rfc9774_taw = |decoded: &RevisedAttributeDecode| {
            decoded.malformed.iter().any(|malformed| {
                malformed.type_code == attr_type::AS4_PATH
                    && malformed.disposition == ErrorDisposition::TreatAsWithdraw
            })
        };
        for (name, value) in [
            ("AS_SEQUENCE", &[2, 1, 0, 0, 0xFD, 0xE9][..]),
            ("truncated AS_SET", &[1, 2, 0, 0, 0xFD, 0xE9][..]),
            ("zero-length AS_SET", &[1, 0][..]),
        ] {
            let bytes = attr_bytes(
                attr_flags::OPTIONAL | attr_flags::TRANSITIVE,
                attr_type::AS4_PATH,
                value,
            );
            let decoded = decode_path_attributes_revised(&bytes, false, false, &[]).unwrap();
            assert!(
                !has_rfc9774_taw(&decoded),
                "{name} must not acquire an RFC 9774 verdict"
            );
        }
    }

    #[test]
    fn prohibited_as_set_does_not_hide_an_independent_error() {
        // Only a second report of the same segment is coalesced.
        for (name, flags, value, expected) in [
            (
                "flags conflict",
                attr_flags::OPTIONAL,
                &[1, 1, 0, 0, 0xFD, 0xEA][..],
                update_subcode::ATTRIBUTE_FLAGS_ERROR,
            ),
            (
                "AS 0 in the set",
                attr_flags::TRANSITIVE,
                &[1, 1, 0, 0, 0, 0][..],
                update_subcode::MALFORMED_AS_PATH,
            ),
            (
                "truncated sequence after the set",
                attr_flags::TRANSITIVE,
                &[1, 1, 0, 0, 0xFD, 0xEA, 2, 2, 0, 0][..],
                update_subcode::MALFORMED_AS_PATH,
            ),
        ] {
            let wire = attr_bytes(flags, attr_type::AS_PATH, value);
            let decoded = decode_path_attributes_revised(&wire, true, false, &[]).unwrap();
            let [set, independent] = decoded.malformed.as_slice() else {
                panic!("{name}: expected both causes, got {:?}", decoded.malformed);
            };
            assert!(matches!(
                set.error,
                DecodeError::ProhibitedAsSet { segment_type: 1, ref data }
                    if data == &wire
            ));
            assert!(
                matches!(
                    &independent.error,
                    DecodeError::UpdateAttributeError { subcode, data, .. }
                        if *subcode == expected && data == &wire
                ),
                "{name}: {:?}",
                independent.error
            );
        }
    }
    /// Load-bearing duplicate proof: moving the RFC 9774 inspection below
    /// duplicate discard leaves only `AttributeDiscard` and fails this test.
    #[test]
    fn revised_rfc9774_prohibited_later_duplicate_keeps_treat_as_withdraw() {
        let mut attrs = valid_as_path_bytes();
        attrs.extend(attr_bytes(
            attr_flags::TRANSITIVE,
            attr_type::AS_PATH,
            &[1, 1, 0, 0, 0xFD, 0xEA],
        ));
        let decoded = decode_path_attributes_revised(&attrs, true, false, &[]).unwrap();
        assert_eq!(decoded.malformed.len(), 2);
        assert!(
            decoded
                .malformed
                .iter()
                .any(|malformed| { malformed.disposition == ErrorDisposition::TreatAsWithdraw })
        );
        assert!(
            decoded
                .malformed
                .iter()
                .any(|malformed| { malformed.disposition == ErrorDisposition::AttributeDiscard })
        );
    }
    #[test]
    fn revised_malformed_aggregator_is_attribute_discard() {
        // RFC 7606 §7.7: AGGREGATOR length must be 8 under 4-octet-AS
        // negotiation; anything else is attribute-discard. The legacy
        // decoder passes AGGREGATOR through opaquely, so this check only
        // exists on the revised path.
        let buf = valid_attrs_plus(&attr_bytes(
            attr_flags::OPTIONAL | attr_flags::TRANSITIVE,
            attr_type::AGGREGATOR,
            &[0, 0, 0xFD, 0xE9, 10],
        ));
        let decoded = decode_path_attributes_revised(&buf, true, false, &[]).unwrap();
        assert_eq!(decoded.attributes.len(), 3);
        assert_eq!(decoded.malformed.len(), 1);
        assert_eq!(decoded.malformed[0].type_code, attr_type::AGGREGATOR);
        assert_eq!(
            decoded.malformed[0].disposition,
            ErrorDisposition::AttributeDiscard
        );
        // A correct-length AGGREGATOR still passes through untouched.
        let good = valid_attrs_plus(&attr_bytes(
            attr_flags::OPTIONAL | attr_flags::TRANSITIVE,
            attr_type::AGGREGATOR,
            &[0, 0, 0xFD, 0xE9, 10, 0, 0, 1],
        ));
        let decoded = decode_path_attributes_revised(&good, true, false, &[]).unwrap();
        assert_eq!(decoded.attributes.len(), 4);
        assert_eq!(decoded.malformed.len(), 0);
    }
    #[test]
    fn revised_malformed_atomic_aggregate_is_attribute_discard() {
        // RFC 7606 §7.6: ATOMIC_AGGREGATE length must be 0.
        let buf = valid_attrs_plus(&attr_bytes(
            attr_flags::TRANSITIVE,
            attr_type::ATOMIC_AGGREGATE,
            &[0xAB],
        ));
        let decoded = decode_path_attributes_revised(&buf, true, false, &[]).unwrap();
        assert_eq!(decoded.attributes.len(), 3);
        assert!(!decoded.attributes.contains(&PathAttribute::AtomicAggregate));
        assert_eq!(decoded.malformed.len(), 1);
        assert_eq!(decoded.malformed[0].type_code, attr_type::ATOMIC_AGGREGATE);
        assert_eq!(
            decoded.malformed[0].disposition,
            ErrorDisposition::AttributeDiscard
        );
    }
    /// Load-bearing error-context proof: reverting `attr_error_data` to choose
    /// width from value length emits `0x50, 2, 6, ...` and fails this equality.
    #[test]
    fn revised_rfc9774_extended_length_preserves_complete_attribute_header() {
        let bytes = vec![
            attr_flags::TRANSITIVE | attr_flags::EXTENDED_LENGTH,
            attr_type::AS_PATH,
            0,
            6,
            1,
            1,
            0,
            0,
            0xFD,
            0xE9,
        ];
        let decoded = decode_path_attributes_revised(&bytes, true, false, &[]).unwrap();
        let DecodeError::ProhibitedAsSet { data, .. } = &decoded.malformed[0].error else {
            panic!("expected RFC 9774 attribute error");
        };
        assert_eq!(data, &bytes);
    }
    /// A prohibited AS-set counts once per attribute type per UPDATE: never
    /// twice for one occurrence, and never once per repeated duplicate.
    #[test]
    fn revised_prohibited_as_sets_count_once_per_type() {
        for (type_code, flags) in [(attr_type::AS_PATH, 0x40), (attr_type::AS4_PATH, 0xC0)] {
            for segment_type in [1, 4] {
                for copies in [1, 2] {
                    let attribute = [flags, type_code, 6, segment_type, 1, 0, 0, 0xFD, 0xEA];
                    let bytes = attribute.repeat(copies);
                    let decoded = decode_path_attributes_revised(&bytes, true, false, &[]).unwrap();
                    let causes: Vec<_> = decoded
                        .malformed
                        .iter()
                        .filter(|cause| matches!(cause.error, DecodeError::ProhibitedAsSet { .. }))
                        .collect();
                    assert_eq!(causes.len(), 1, "{type_code}/{segment_type}: {causes:?}");
                    assert!(
                        causes
                            .iter()
                            .all(|cause| cause.disposition == ErrorDisposition::TreatAsWithdraw)
                    );
                }
            }
        }
    }
    #[test]
    fn revised_flag_conflict_on_aggregator_is_treat_as_withdraw() {
        // RFC 7606 §3 (c): a flag conflict is treat-as-withdraw for every
        // attribute — §7.6/§7.7 attribute-discard covers length
        // malformations only. §3 (h): the stronger action still wins when
        // the length is also bad.
        for (type_code, flags, value) in [
            (
                attr_type::AGGREGATOR,
                attr_flags::TRANSITIVE,
                &[0, 0, 0xFD, 0xE9, 10, 0, 0, 1][..],
            ),
            (
                attr_type::AGGREGATOR,
                attr_flags::TRANSITIVE,
                &[0, 0, 0xFD][..],
            ),
            (attr_type::AGGREGATOR, 0, &[0, 0, 0xFD][..]),
            (
                attr_type::ATOMIC_AGGREGATE,
                attr_flags::OPTIONAL,
                &[0xAB][..],
            ),
        ] {
            let wire = attr_bytes(flags, type_code, value);
            let decoded = decode_path_attributes_revised(&wire, true, false, &[]).unwrap();
            assert!(
                decoded.attributes.is_empty(),
                "type {type_code} flags {flags:#04x}"
            );
            let [malformed] = decoded.malformed.as_slice() else {
                panic!("type {type_code} flags {flags:#04x}: expected one malformation");
            };
            assert_eq!(malformed.type_code, type_code);
            assert_eq!(
                malformed.disposition,
                ErrorDisposition::TreatAsWithdraw,
                "type {type_code} flags {flags:#04x}"
            );
            assert!(
                matches!(
                    &malformed.error,
                    DecodeError::UpdateAttributeError { subcode, data, .. }
                        if *subcode == update_subcode::ATTRIBUTE_FLAGS_ERROR && data == &wire
                ),
                "type {type_code} flags {flags:#04x}: {:?}",
                malformed.error
            );
        }
    }
    #[test]
    fn revised_zero_length_communities_are_treat_as_withdraw() {
        // RFC 7606 §7.8 / §7.14: the length must be a NON-ZERO multiple of
        // 4 (Communities) / 8 (Extended Communities).
        for type_code in [attr_type::COMMUNITIES, attr_type::EXTENDED_COMMUNITIES] {
            let buf = valid_attrs_plus(&attr_bytes(
                attr_flags::OPTIONAL | attr_flags::TRANSITIVE,
                type_code,
                &[],
            ));
            // Legacy decoder now rejects the vacuous attribute outright.
            assert!(decode_path_attributes(&buf, true, &[]).is_err());
            let decoded = decode_path_attributes_revised(&buf, true, false, &[]).unwrap();
            assert_eq!(decoded.attributes.len(), 3);
            assert_eq!(decoded.malformed.len(), 1);
            assert_eq!(decoded.malformed[0].type_code, type_code);
            assert_eq!(
                decoded.malformed[0].disposition,
                ErrorDisposition::TreatAsWithdraw
            );
        }
    }
    #[test]
    fn revised_local_pref_disposition_depends_on_session_type() {
        // RFC 7606 §7.5: malformed LOCAL_PREF is attribute-discard from an
        // external neighbor, treat-as-withdraw from an internal one.
        let buf = valid_attrs_plus(&attr_bytes(
            attr_flags::TRANSITIVE,
            attr_type::LOCAL_PREF,
            &[0, 0, 1],
        ));
        let ibgp = decode_path_attributes_revised(&buf, true, true, &[]).unwrap();
        assert_eq!(
            ibgp.malformed[0].disposition,
            ErrorDisposition::TreatAsWithdraw
        );
        let ebgp = decode_path_attributes_revised(&buf, true, false, &[]).unwrap();
        assert_eq!(
            ebgp.malformed[0].disposition,
            ErrorDisposition::AttributeDiscard
        );
    }
    #[test]
    fn revised_flag_conflict_is_treat_as_withdraw() {
        // RFC 7606 §3 (c): Optional/Transitive bits conflicting with the
        // attribute's specified values → treat-as-withdraw.
        let mut buf = attr_bytes(
            attr_flags::OPTIONAL | attr_flags::TRANSITIVE,
            attr_type::ORIGIN,
            &[0],
        );
        buf.extend(valid_as_path_bytes());
        buf.extend(valid_next_hop_bytes());
        let decoded = decode_path_attributes_revised(&buf, true, false, &[]).unwrap();
        assert_eq!(decoded.attributes.len(), 2);
        assert_eq!(decoded.malformed.len(), 1);
        assert_eq!(decoded.malformed[0].type_code, attr_type::ORIGIN);
        assert_eq!(
            decoded.malformed[0].disposition,
            ErrorDisposition::TreatAsWithdraw
        );
    }
    #[test]
    fn revised_malformed_mp_reach_is_session_reset() {
        // RFC 7606 §7.11: a malformed MP_REACH_NLRI means the NLRI cannot
        // be located — session reset stays the only safe approach.
        let buf = valid_attrs_plus(&attr_bytes(
            attr_flags::OPTIONAL,
            attr_type::MP_REACH_NLRI,
            &[0, 1],
        ));
        let error = decode_path_attributes_revised(&buf, true, false, &[]).unwrap_err();
        let DecodeError::UpdateAttributeError { subcode, data, .. } = error else {
            panic!("expected MP attribute length error");
        };
        assert_eq!(subcode, update_subcode::ATTRIBUTE_LENGTH_ERROR);
        assert_eq!(data, attr_bytes(attr_flags::OPTIONAL, 14, &[0, 1]));
    }
    #[test]
    fn revised_mp_complete_value_errors_use_exact_notification_contract() {
        let mut bad_reach_nlri = vec![0, 2, Safi::Unicast as u8, 16];
        bad_reach_nlri.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        bad_reach_nlri.extend([0, 129]);
        let cases = [
            (
                "MP_UNREACH minimum length",
                attr_type::MP_UNREACH_NLRI,
                &[0, 2][..],
                update_subcode::ATTRIBUTE_LENGTH_ERROR,
            ),
            (
                "MP_REACH next-hop mismatch",
                attr_type::MP_REACH_NLRI,
                &[0, 2, Safi::Unicast as u8, 4, 192, 0, 2, 1, 0][..],
                update_subcode::OPTIONAL_ATTRIBUTE_ERROR,
            ),
            (
                "MP_REACH embedded NLRI",
                attr_type::MP_REACH_NLRI,
                bad_reach_nlri.as_slice(),
                update_subcode::OPTIONAL_ATTRIBUTE_ERROR,
            ),
            (
                "MP_UNREACH embedded NLRI",
                attr_type::MP_UNREACH_NLRI,
                &[0, 2, Safi::Unicast as u8, 129][..],
                update_subcode::OPTIONAL_ATTRIBUTE_ERROR,
            ),
        ];
        for (name, type_code, value, expected_subcode) in cases {
            let wire = attr_bytes(attr_flags::OPTIONAL, type_code, value);
            let error = decode_path_attributes_revised(&wire, true, false, &[]).unwrap_err();
            let DecodeError::UpdateAttributeError { subcode, data, .. } = error else {
                panic!("{name}: expected UPDATE attribute error");
            };
            assert_eq!(subcode, expected_subcode, "{name}");
            assert_eq!(data, wire, "{name}: exact complete attribute bytes");
        }
    }
    #[test]
    fn revised_mp_flags_matrix_is_session_reset_with_exact_error_data() {
        let cases = [
            (
                attr_type::MP_REACH_NLRI,
                &[0, 1, Safi::FlowSpec as u8, 0, 0][..],
            ),
            (attr_type::MP_UNREACH_NLRI, &[0, 2, Safi::Unicast as u8][..]),
        ];
        for (type_code, value) in cases {
            for bad_flags in [
                0,
                attr_flags::OPTIONAL | attr_flags::TRANSITIVE,
                attr_flags::OPTIONAL | attr_flags::PARTIAL,
            ] {
                for extended in [false, true] {
                    let flags = bad_flags
                        | if extended {
                            attr_flags::EXTENDED_LENGTH
                        } else {
                            0
                        };
                    let mut wire = vec![flags, type_code];
                    if extended {
                        wire.extend_from_slice(&u16::try_from(value.len()).unwrap().to_be_bytes());
                    } else {
                        wire.push(u8::try_from(value.len()).unwrap());
                    }
                    wire.extend_from_slice(value);

                    let error =
                        decode_path_attributes_revised(&wire, true, false, &[]).unwrap_err();
                    let DecodeError::UpdateAttributeError { subcode, data, .. } = error else {
                        panic!("type {type_code}, flags {flags:#04x}: expected flags error");
                    };
                    assert_eq!(
                        subcode,
                        update_subcode::ATTRIBUTE_FLAGS_ERROR,
                        "type {type_code}, flags {flags:#04x}"
                    );
                    assert_eq!(
                        data, wire,
                        "type {type_code}, flags {flags:#04x}: exact attribute error data"
                    );
                }
            }
        }
    }
    #[test]
    fn revised_mp_attribute_framing_failures_are_optional_attribute_errors() {
        for type_code in [attr_type::MP_REACH_NLRI, attr_type::MP_UNREACH_NLRI] {
            let cases = [
                vec![attr_flags::OPTIONAL, type_code],
                vec![attr_flags::OPTIONAL, type_code, 5, 0, 2, 1],
                vec![
                    attr_flags::OPTIONAL | attr_flags::EXTENDED_LENGTH,
                    type_code,
                    0,
                ],
                vec![
                    attr_flags::OPTIONAL | attr_flags::EXTENDED_LENGTH,
                    type_code,
                    0,
                    5,
                    0,
                    2,
                    1,
                ],
            ];
            for wire in cases {
                let error = decode_path_attributes_revised(&wire, true, false, &[]).unwrap_err();
                let DecodeError::UpdateAttributeError { subcode, data, .. } = error else {
                    panic!("type {type_code}: expected Optional Attribute Error");
                };
                assert_eq!(
                    subcode,
                    update_subcode::OPTIONAL_ATTRIBUTE_ERROR,
                    "type {type_code}"
                );
                assert_eq!(
                    data, wire,
                    "type {type_code}: NOTIFICATION data must contain exactly the received bytes"
                );
            }
        }
    }
    #[test]
    fn strict_mp_attribute_framing_failures_are_optional_attribute_errors() {
        for type_code in [attr_type::MP_REACH_NLRI, attr_type::MP_UNREACH_NLRI] {
            let cases = [
                vec![attr_flags::OPTIONAL, type_code, 5, 0, 2, 1],
                vec![
                    attr_flags::OPTIONAL | attr_flags::EXTENDED_LENGTH,
                    type_code,
                    0,
                    5,
                    0,
                    2,
                    1,
                ],
            ];
            for wire in cases {
                let error = decode_path_attributes(&wire, true, &[]).unwrap_err();
                let DecodeError::UpdateAttributeError { subcode, data, .. } = error else {
                    panic!("type {type_code}: expected Optional Attribute Error");
                };
                assert_eq!(
                    subcode,
                    update_subcode::OPTIONAL_ATTRIBUTE_ERROR,
                    "type {type_code}"
                );
                assert_eq!(data, wire, "type {type_code}: exact received bytes");
            }
        }

        let ordinary = [attr_flags::OPTIONAL, attr_type::MULTI_EXIT_DISC, 5, 0, 0, 1];
        assert!(matches!(
            decode_path_attributes(&ordinary, true, &[]),
            Err(DecodeError::MalformedField { .. })
        ));
    }
    #[test]
    fn revised_duplicate_attribute_keeps_first_and_discards_rest() {
        // RFC 7606 §3 (g): occurrences other than the first are discarded
        // and the UPDATE continues to be processed.
        let mut buf = valid_attrs_plus(&attr_bytes(
            attr_flags::OPTIONAL,
            attr_type::MULTI_EXIT_DISC,
            &[0, 0, 0, 5],
        ));
        buf.extend(attr_bytes(
            attr_flags::OPTIONAL,
            attr_type::MULTI_EXIT_DISC,
            &[0, 0, 0, 9],
        ));
        let decoded = decode_path_attributes_revised(&buf, true, false, &[]).unwrap();
        assert!(decoded.attributes.contains(&PathAttribute::Med(5)));
        assert!(!decoded.attributes.contains(&PathAttribute::Med(9)));
        assert_eq!(decoded.malformed.len(), 1);
        assert_eq!(
            decoded.malformed[0].disposition,
            ErrorDisposition::AttributeDiscard
        );
    }
    /// Load-bearing coalescing proof: one record per repeated occurrence, or
    /// dropping repeats without counting them, fails here. The disposition
    /// stays attribute-discard and the first occurrence wins.
    #[test]
    fn revised_repeated_duplicates_coalesce_into_one_record() {
        let mut buf = valid_attrs_plus(&attr_bytes(
            attr_flags::OPTIONAL,
            attr_type::MULTI_EXIT_DISC,
            &[0, 0, 0, 5],
        ));
        for _ in 0..1_000 {
            buf.extend(attr_bytes(
                attr_flags::OPTIONAL,
                attr_type::MULTI_EXIT_DISC,
                &[0, 0, 0, 9],
            ));
        }
        let decoded = decode_path_attributes_revised(&buf, true, false, &[]).unwrap();
        assert!(decoded.attributes.contains(&PathAttribute::Med(5)));
        assert!(!decoded.attributes.contains(&PathAttribute::Med(9)));
        assert_eq!(decoded.malformed.len(), 1);
        assert_eq!(decoded.malformed[0].type_code, attr_type::MULTI_EXIT_DISC);
        assert_eq!(
            decoded.malformed[0].disposition,
            ErrorDisposition::AttributeDiscard
        );
        assert_eq!(decoded.coalesced_duplicates, 999);
    }
    /// Load-bearing: coalescing is per type code. One duplicate record per
    /// UPDATE would let a duplicate MED hide a later duplicate Community
    /// Container, losing its treat-as-withdraw.
    #[test]
    fn revised_duplicate_coalescing_is_per_type() {
        let mut buf = valid_attrs_plus(&attr_bytes(
            attr_flags::OPTIONAL,
            attr_type::MULTI_EXIT_DISC,
            &[0, 0, 0, 5],
        ));
        let med = attr_bytes(
            attr_flags::OPTIONAL,
            attr_type::MULTI_EXIT_DISC,
            &[0, 0, 0, 9],
        );
        let cc = attr_bytes(
            attr_flags::OPTIONAL | attr_flags::TRANSITIVE,
            attr_type::COMMUNITY_CONTAINER,
            &[0, 2, 0, 0, 0, 6],
        );
        for part in [&med, &med, &cc, &cc] {
            buf.extend_from_slice(part);
        }
        let decoded = decode_path_attributes_revised(&buf, true, false, &[]).unwrap();
        assert!(
            decoded
                .malformed
                .iter()
                .any(|m| m.type_code == attr_type::COMMUNITY_CONTAINER
                    && m.disposition == ErrorDisposition::TreatAsWithdraw),
            "{:?}",
            decoded.malformed
        );
    }
    /// Load-bearing: coalescing must not hide a stronger cause. A prohibited
    /// AS-set first seen in a late repeat still makes the UPDATE
    /// treat-as-withdraw, and repeats of it add no further records.
    #[test]
    fn revised_repeated_as_path_duplicates_keep_first_treat_as_withdraw_cause() {
        let plain = attr_bytes(
            attr_flags::TRANSITIVE,
            attr_type::AS_PATH,
            &[2, 1, 0, 0, 0xFD, 0xEA],
        );
        let with_set = attr_bytes(
            attr_flags::TRANSITIVE,
            attr_type::AS_PATH,
            &[1, 1, 0, 0, 0xFD, 0xEA],
        );
        let mut buf = valid_as_path_bytes();
        for _ in 0..500 {
            buf.extend(&plain);
        }
        for _ in 0..500 {
            buf.extend(&with_set);
        }
        let decoded = decode_path_attributes_revised(&buf, true, false, &[]).unwrap();
        assert_eq!(decoded.attributes.len(), 1);
        assert_eq!(decoded.coalesced_duplicates, 999);
        let causes: Vec<_> = decoded
            .malformed
            .iter()
            .map(|m| (m.type_code, m.disposition))
            .collect();
        assert_eq!(
            causes,
            [
                (attr_type::AS_PATH, ErrorDisposition::AttributeDiscard),
                (attr_type::AS_PATH, ErrorDisposition::TreatAsWithdraw),
            ]
        );
        assert!(matches!(
            decoded.malformed[1].error,
            DecodeError::ProhibitedAsSet { .. }
        ));
    }
    /// Load-bearing full-octet duplicate proof: shrinking the fixed duplicate
    /// table below all 256 type codes panics on this fixture; special-casing
    /// unknown attributes retains the second value or loses the exact discard.
    #[test]
    fn revised_duplicate_unknown_type_255_keeps_first_and_discards_rest() {
        let flags = attr_flags::OPTIONAL | attr_flags::TRANSITIVE;
        let mut buf = attr_bytes(flags, u8::MAX, &[0x11, 0x22]);
        buf.extend(attr_bytes(flags, u8::MAX, &[0x33, 0x44]));

        let decoded = decode_path_attributes_revised(&buf, true, false, &[]).unwrap();
        assert_eq!(
            decoded.attributes,
            [PathAttribute::Unknown(RawAttribute {
                flags,
                type_code: u8::MAX,
                data: Bytes::from_static(&[0x11, 0x22]),
            })],
            "the first unknown optional-transitive attribute must win"
        );
        assert_eq!(decoded.malformed.len(), 1);
        assert_eq!(decoded.malformed[0].type_code, u8::MAX);
        assert_eq!(
            decoded.malformed[0].disposition,
            ErrorDisposition::AttributeDiscard
        );
        assert!(matches!(
            decoded.malformed[0].error,
            DecodeError::UpdateAttributeError {
                subcode: update_subcode::MALFORMED_ATTRIBUTE_LIST,
                ..
            }
        ));
    }
    #[test]
    fn revised_unknown_optional_non_transitive_is_ignored_without_malformation() {
        let decoded = decode_path_attributes_revised(
            &attr_bytes(attr_flags::OPTIONAL, 99, &[1, 2]),
            true,
            false,
            &[],
        )
        .unwrap();
        assert_eq!(decoded.attributes.len(), 0);
        assert_eq!(decoded.malformed.len(), 0);
    }
    #[test]
    fn revised_duplicate_unknown_optional_non_transitive_stores_neither() {
        let mut buf = attr_bytes(attr_flags::OPTIONAL, 99, &[1]);
        buf.extend(attr_bytes(attr_flags::OPTIONAL, 99, &[2]));
        let decoded = decode_path_attributes_revised(&buf, true, false, &[]).unwrap();
        assert_eq!(decoded.attributes.len(), 0);
        assert_eq!(decoded.malformed.len(), 1);
        assert_eq!(decoded.malformed[0].type_code, 99);
        assert_eq!(
            decoded.malformed[0].disposition,
            ErrorDisposition::AttributeDiscard
        );
    }
    #[test]
    fn revised_duplicate_mp_unreach_is_session_reset() {
        // RFC 7606 §3 (g): duplicate MP_REACH_NLRI / MP_UNREACH_NLRI is a
        // Malformed Attribute List NOTIFICATION.
        let mp_unreach = attr_bytes(attr_flags::OPTIONAL, attr_type::MP_UNREACH_NLRI, &[0, 2, 1]);
        let mut buf = mp_unreach.clone();
        buf.extend(mp_unreach);
        let error = decode_path_attributes_revised(&buf, true, false, &[]).unwrap_err();
        let DecodeError::UpdateAttributeError { subcode, data, .. } = error else {
            panic!("expected Malformed Attribute List");
        };
        assert_eq!(subcode, update_subcode::MALFORMED_ATTRIBUTE_LIST);
        assert_eq!(data.len(), 0);
    }
    #[test]
    fn revised_attribute_overrun_is_treat_as_withdraw_and_stops() {
        // RFC 7606 §4: an attribute length that overruns the section is
        // treat-as-withdraw; nothing beyond it can be parsed.
        let mut buf = valid_origin_bytes();
        buf.extend([attr_flags::OPTIONAL, attr_type::MULTI_EXIT_DISC, 200, 1, 2]);
        let decoded = decode_path_attributes_revised(&buf, true, false, &[]).unwrap();
        assert_eq!(
            decoded.attributes.len(),
            1,
            "attributes before the overrun survive"
        );
        assert_eq!(decoded.malformed.len(), 1);
        assert_eq!(decoded.malformed[0].type_code, attr_type::MULTI_EXIT_DISC);
        assert_eq!(
            decoded.malformed[0].disposition,
            ErrorDisposition::TreatAsWithdraw
        );
    }
    #[test]
    fn revised_unidentifiable_attribute_header_is_treat_as_withdraw() {
        let decoded =
            decode_path_attributes_revised(&[attr_flags::OPTIONAL], true, false, &[]).unwrap();
        let [malformed] = decoded.malformed.as_slice() else {
            panic!("expected one framing malformation");
        };
        assert_eq!(malformed.type_code, 0);
        assert_eq!(malformed.disposition, ErrorDisposition::TreatAsWithdraw);
        assert!(matches!(
            malformed.error,
            DecodeError::TruncatedAttributeHeader
        ));
    }
    #[test]
    fn revised_clean_update_reports_nothing() {
        let buf = valid_attrs_plus(&[]);
        let decoded = decode_path_attributes_revised(&buf, true, false, &[]).unwrap();
        assert_eq!(decoded.attributes.len(), 3);
        assert_eq!(decoded.malformed.len(), 0);
        // Matches the legacy decoder on clean input.
        assert_eq!(
            decoded.attributes,
            decode_path_attributes(&buf, true, &[]).unwrap()
        );
    }

    fn as_path(sequence: &[u32]) -> PathAttribute {
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(sequence.to_vec())],
        })
    }

    fn encoded_attributes(mut bytes: &[u8]) -> Vec<(u8, u8, Vec<u8>)> {
        let mut attributes = Vec::new();
        while !bytes.is_empty() {
            let (flags, type_code, value) = split_next_attribute(&mut bytes).unwrap();
            attributes.push((flags, type_code, value.to_vec()));
        }
        attributes
    }

    /// Load-bearing shared-normalizer proof: deleting the normalizer call
    /// from either decoder leaves `AS_TRANS` or raw type 17 in that result and
    /// fails the equality/no-sidecar assertions.
    #[test]
    fn legacy_as4_path_reconstructs_in_both_decoders() {
        let mut bytes = attr_bytes(
            attr_flags::TRANSITIVE,
            attr_type::AS_PATH,
            &[2, 3, 0xFB, 0xF4, 0xFD, 0xE8, 0x5B, 0xA0],
        );
        bytes.extend(attr_bytes(
            attr_flags::OPTIONAL | attr_flags::TRANSITIVE,
            attr_type::AS4_PATH,
            &[2, 2, 0, 0, 0xFD, 0xE8, 0xFA, 0x56, 0xEA, 0x01],
        ));
        let expected = vec![as_path(&[64_500, 65_000, 4_200_000_001])];

        assert_eq!(
            decode_path_attributes(&bytes, false, &[]).unwrap(),
            expected
        );
        let revised = decode_path_attributes_revised(&bytes, false, false, &[]).unwrap();
        assert_eq!(revised.attributes, expected);
        assert_eq!(revised.malformed.len(), 0);
        assert!(
            revised
                .attributes
                .iter()
                .all(|attribute| !matches!(attribute, PathAttribute::Unknown(raw) if matches!(raw.type_code, attr_type::AS4_PATH | attr_type::AS4_AGGREGATOR)))
        );
    }

    /// Load-bearing RFC count proof: changing `AS_SET` from one path position
    /// to member-counted/truncated drops the second set member below.
    #[test]
    fn legacy_as4_reconstruction_retains_complete_leading_as_set() {
        let mut bytes = attr_bytes(
            attr_flags::TRANSITIVE,
            attr_type::AS_PATH,
            &[1, 2, 0xFD, 0xE9, 0xFD, 0xEA, 2, 1, 0x5B, 0xA0],
        );
        bytes.extend(attr_bytes(
            attr_flags::OPTIONAL | attr_flags::TRANSITIVE,
            attr_type::AS4_PATH,
            &[2, 1, 0xFA, 0x56, 0xEA, 0x01],
        ));
        assert_eq!(
            decode_path_attributes(&bytes, false, &[]).unwrap(),
            vec![PathAttribute::AsPath(AsPath {
                segments: vec![
                    AsPathSegment::AsSet(vec![65_001, 65_002]),
                    AsPathSegment::AsSequence(vec![4_200_000_001]),
                ],
            })]
        );
    }

    /// Load-bearing segment-boundary proof: replacing whole segments instead
    /// of splitting at the RFC count boundary loses ASN 64501; flattening the
    /// result hides the two-segment invariant asserted here.
    #[test]
    fn legacy_as4_reconstruction_splits_sequence_at_count_boundary() {
        let mut bytes = attr_bytes(
            attr_flags::TRANSITIVE,
            attr_type::AS_PATH,
            &[2, 1, 0xFB, 0xF4, 2, 3, 0xFB, 0xF5, 0xFD, 0xE8, 0x5B, 0xA0],
        );
        bytes.extend(attr_bytes(
            attr_flags::OPTIONAL | attr_flags::TRANSITIVE,
            attr_type::AS4_PATH,
            &[2, 2, 0, 0, 0xFD, 0xE8, 0xFA, 0x56, 0xEA, 0x01],
        ));
        assert_eq!(
            decode_path_attributes(&bytes, false, &[]).unwrap(),
            vec![PathAttribute::AsPath(AsPath {
                segments: vec![
                    AsPathSegment::AsSequence(vec![64_500]),
                    AsPathSegment::AsSequence(vec![64_501, 65_000, 4_200_000_001]),
                ],
            })]
        );
    }

    /// Load-bearing RFC count guard: deleting `old_count < as4_count` makes
    /// the first row accept a longer compatibility path; changing `<` to `<=`
    /// makes the equal-count row retain `AS_TRANS` instead of replacing it.
    #[test]
    fn legacy_as4_reconstruction_count_guard_matrix() {
        let cases = [
            (
                "shorter ordinary path ignores AS4_PATH",
                &[2, 1, 0x5B, 0xA0][..],
                &[2, 2, 0, 0, 0xFD, 0xE8, 0xFA, 0x56, 0xEA, 0x01][..],
                vec![u32::from(crate::constants::AS_TRANS)],
            ),
            (
                "equal counts replace ordinary path",
                &[2, 2, 0xFD, 0xE8, 0x5B, 0xA0][..],
                &[2, 2, 0, 0, 0xFD, 0xE8, 0xFA, 0x56, 0xEA, 0x01][..],
                vec![65_000, 4_200_000_001],
            ),
        ];
        for (name, ordinary, as4, expected) in cases {
            let mut bytes = attr_bytes(attr_flags::TRANSITIVE, attr_type::AS_PATH, ordinary);
            bytes.extend(attr_bytes(
                attr_flags::OPTIONAL | attr_flags::TRANSITIVE,
                attr_type::AS4_PATH,
                as4,
            ));
            assert_eq!(
                decode_path_attributes(&bytes, false, &[]).unwrap(),
                vec![as_path(&expected)],
                "{name}"
            );
        }
    }

    /// Load-bearing NEW-to-NEW proof: retaining compatibility sidecars adds
    /// types 17/18 or overwrites the canonical attributes and fails this
    /// exact two-attribute result.
    #[test]
    fn four_octet_peer_discards_as4_compatibility_attributes() {
        let mut bytes = attr_bytes(
            attr_flags::TRANSITIVE,
            attr_type::AS_PATH,
            &[2, 1, 0xFA, 0x56, 0xEA, 0x01],
        );
        bytes.extend(attr_bytes(
            attr_flags::OPTIONAL | attr_flags::TRANSITIVE,
            attr_type::AS4_PATH,
            &[2, 1, 0, 0, 0xFD, 0xE8],
        ));
        bytes.extend(attr_bytes(
            attr_flags::OPTIONAL | attr_flags::TRANSITIVE,
            attr_type::AGGREGATOR,
            &[0, 0, 0xFD, 0xE8, 10, 0, 0, 1],
        ));
        bytes.extend(attr_bytes(
            attr_flags::OPTIONAL | attr_flags::TRANSITIVE,
            attr_type::AS4_AGGREGATOR,
            &[0xFA, 0x56, 0xEA, 0x01, 10, 0, 0, 2],
        ));
        let expected = vec![
            as_path(&[4_200_000_001]),
            PathAttribute::Aggregator(Aggregator {
                asn: 65_000,
                router_id: Ipv4Addr::new(10, 0, 0, 1),
                partial: false,
            }),
        ];
        assert_eq!(decode_path_attributes(&bytes, true, &[]).unwrap(), expected);
        let revised = decode_path_attributes_revised(&bytes, true, false, &[]).unwrap();
        assert_eq!(revised.attributes, expected);
        assert_eq!(revised.malformed.len(), 2);
        assert!(revised.malformed.iter().all(|malformed| {
            matches!(
                malformed.type_code,
                attr_type::AS4_PATH | attr_type::AS4_AGGREGATOR
            ) && malformed.disposition == ErrorDisposition::AttributeDiscard
        }));
    }

    /// Load-bearing RFC 7606 proof: skipping sidecar value validation makes
    /// these malformed types disappear silently; changing their disposition
    /// away from `AttributeDiscard` fails the exact verdicts, while dropping
    /// the ordinary-path preservation loses the surviving canonical input.
    #[test]
    fn malformed_as4_compatibility_values_are_attribute_discard() {
        let mut malformed = attr_bytes(
            attr_flags::OPTIONAL | attr_flags::TRANSITIVE,
            attr_type::AS4_PATH,
            &[2, 2, 0, 0, 0xFD, 0xE8],
        );
        malformed.extend(attr_bytes(
            attr_flags::OPTIONAL | attr_flags::TRANSITIVE,
            attr_type::AS4_AGGREGATOR,
            &[0, 0, 0xFD, 0xE8, 10, 0, 0],
        ));
        let mut legacy = attr_bytes(
            attr_flags::TRANSITIVE,
            attr_type::AS_PATH,
            &[2, 1, 0xFD, 0xE8],
        );
        legacy.extend_from_slice(&malformed);
        assert!(decode_path_attributes(&legacy, false, &[]).is_err());
        for four_octet_as in [false, true] {
            let ordinary = if four_octet_as {
                &[2, 1, 0, 0, 0xFD, 0xE8][..]
            } else {
                &[2, 1, 0xFD, 0xE8][..]
            };
            let mut bytes = attr_bytes(attr_flags::TRANSITIVE, attr_type::AS_PATH, ordinary);
            bytes.extend_from_slice(&malformed);
            let revised =
                decode_path_attributes_revised(&bytes, four_octet_as, false, &[]).unwrap();
            assert_eq!(revised.attributes, vec![as_path(&[65_000])]);
            assert_eq!(revised.malformed.len(), 2);
            assert!(revised.malformed.iter().all(|malformed| {
                matches!(
                    malformed.type_code,
                    attr_type::AS4_PATH | attr_type::AS4_AGGREGATOR
                ) && malformed.disposition == ErrorDisposition::AttributeDiscard
            }));
        }
    }

    /// Load-bearing flags proof: deleting types 17/18 from `expected_flags`
    /// makes these compatibility attributes clean; deleting the flag-error
    /// `max(TreatAsWithdraw)` downgrade leaves only `AttributeDiscard`.
    #[test]
    fn as4_compatibility_flag_conflicts_are_treat_as_withdraw() {
        let cases = [
            (
                attr_type::AS4_PATH,
                attr_flags::TRANSITIVE,
                &[2, 1, 0, 0, 0xFD, 0xE8][..],
            ),
            (
                attr_type::AS4_AGGREGATOR,
                attr_flags::OPTIONAL,
                &[0, 0, 0xFD, 0xE8, 10, 0, 0, 1][..],
            ),
        ];
        for (type_code, flags, value) in cases {
            let decoded = decode_path_attributes_revised(
                &attr_bytes(flags, type_code, value),
                false,
                false,
                &[],
            )
            .unwrap();
            assert_eq!(decoded.attributes.len(), 0);
            assert_eq!(decoded.malformed.len(), 1);
            assert_eq!(decoded.malformed[0].type_code, type_code);
            assert_eq!(
                decoded.malformed[0].disposition,
                ErrorDisposition::TreatAsWithdraw
            );
        }
    }

    /// The typed error behind two `AS4_PATH` matrix rows: an unknown segment
    /// type is rejected by the segment-type match itself, and a truncated
    /// segment is rejected before its ASNs are chunked.
    #[test]
    fn malformed_as4_path_segment_errors_are_malformed_as_path() {
        let cases = [
            (
                "unknown type",
                &[5, 1, 0, 0, 0, 1][..],
                "unknown AS4_PATH segment type 5",
            ),
            (
                "truncated",
                &[2, 2, 0, 0, 0, 1][..],
                "AS4_PATH segment truncated: need 8 bytes, have 4",
            ),
        ];
        for (name, value, detail) in cases {
            let mut bytes = attr_bytes(
                attr_flags::TRANSITIVE,
                attr_type::AS_PATH,
                &[2, 1, 0xFD, 0xE8],
            );
            bytes.extend(attr_bytes(
                attr_flags::OPTIONAL | attr_flags::TRANSITIVE,
                attr_type::AS4_PATH,
                value,
            ));
            let revised = decode_path_attributes_revised(&bytes, false, false, &[]).unwrap();
            assert_eq!(revised.malformed.len(), 1, "{name}");
            match &revised.malformed[0].error {
                DecodeError::UpdateAttributeError {
                    subcode: update_subcode::MALFORMED_AS_PATH,
                    detail: got,
                    ..
                } => assert_eq!(got, detail, "{name}"),
                other => panic!("{name}: expected MALFORMED_AS_PATH, got: {other:?}"),
            }
        }
    }
    /// RFC 7606 §7.2: a zero-length segment makes `AS_PATH` malformed wherever
    /// it stands, also when an `AS_SET` follows it or an `AS4_PATH` covers it.
    /// An `AS_PATH` without segments stays valid.
    #[test]
    fn zero_length_as_path_segment_is_malformed() {
        let as4_path: &[u8] = &[0xC0, 17, 6, 2, 1, 0, 0, 0xFD, 0xEB];
        let two_octet: [(&str, &[u8]); 6] = [
            ("first", &[0x40, 2, 6, 2, 0, 2, 1, 0xFD, 0xEB]),
            (
                "middle",
                &[0x40, 2, 10, 2, 1, 0xFD, 0xEA, 2, 0, 2, 1, 0xFD, 0xEB],
            ),
            ("last", &[0x40, 2, 6, 2, 1, 0xFD, 0xEB, 2, 0]),
            ("only", &[0x40, 2, 2, 2, 0]),
            ("empty AS_SET", &[0x40, 2, 6, 2, 1, 0xFD, 0xEB, 1, 0]),
            (
                "before AS_SET",
                &[
                    0x40, 2, 14, 2, 1, 0xFE, 0x4B, 2, 0, 1, 1, 0xFE, 1, 2, 1, 0xFD, 0xEB,
                ],
            ),
        ];
        let four_octet: [(&str, &[u8]); 6] = [
            ("first", &[0x40, 2, 8, 2, 0, 2, 1, 0, 0, 0xFD, 0xEB]),
            (
                "middle",
                &[
                    0x40, 2, 14, 2, 1, 0, 0, 0xFD, 0xEA, 2, 0, 2, 1, 0, 0, 0xFD, 0xEB,
                ],
            ),
            ("last", &[0x40, 2, 8, 2, 1, 0, 0, 0xFD, 0xEB, 2, 0]),
            ("only", &[0x40, 2, 2, 2, 0]),
            ("empty AS_SET", &[0x40, 2, 8, 2, 1, 0, 0, 0xFD, 0xEB, 1, 0]),
            (
                "before AS_SET",
                &[
                    0x40, 2, 20, 2, 1, 0, 0, 0xFE, 0x4B, 2, 0, 1, 1, 0, 0, 0xFE, 1, 2, 1, 0, 0,
                    0xFD, 0xEB,
                ],
            ),
        ];
        for (four_octet_as, cases) in [(false, two_octet), (true, four_octet)] {
            for (name, as_path) in cases {
                for bytes in [as_path.to_vec(), [as_path, as4_path].concat()] {
                    let context = format!("{name}, four_octet_as={four_octet_as}: {bytes:02x?}");
                    let revised =
                        decode_path_attributes_revised(&bytes, four_octet_as, false, &[]).unwrap();
                    let causes: Vec<_> = revised
                        .malformed
                        .iter()
                        .filter(|cause| cause.type_code == attr_type::AS_PATH)
                        .collect();
                    assert_eq!(causes.len(), 1, "{context}");
                    assert_eq!(
                        causes[0].disposition,
                        ErrorDisposition::TreatAsWithdraw,
                        "{context}"
                    );
                    assert!(
                        !revised
                            .attributes
                            .iter()
                            .any(|attr| matches!(attr, PathAttribute::AsPath(_))),
                        "{context}"
                    );
                    let error = decode_path_attributes(&bytes, four_octet_as, &[]).unwrap_err();
                    assert!(
                        error.to_string().contains("zero-length AS_PATH segment"),
                        "{context}: {error}"
                    );
                }
            }
            let empty = [0x40, 2, 0];
            let revised =
                decode_path_attributes_revised(&empty, four_octet_as, false, &[]).unwrap();
            assert_eq!(revised.malformed, vec![]);
            assert_eq!(
                revised.attributes,
                vec![PathAttribute::AsPath(AsPath { segments: vec![] })]
            );
        }
    }
    /// Load-bearing strict-parser matrix: weakening any minimum/even/framing/
    /// count/type check makes the corresponding malformed `AS4_PATH` vanish
    /// instead of producing `AttributeDiscard`; discarding the complete
    /// attribute set loses the valid ordinary path asserted in every row.
    #[test]
    fn malformed_as4_path_strict_framing_matrix() {
        let cases = [
            ("short", &[][..], "expected an even value of at least 6"),
            (
                "odd",
                &[2, 1, 0, 0, 0, 1, 0][..],
                "expected an even value of at least 6",
            ),
            (
                "zero count",
                &[2, 0, 0, 0, 0, 0][..],
                "zero-length AS4_PATH segment",
            ),
            (
                "zero count last",
                &[2, 1, 0, 0, 0xFD, 0xE8, 2, 0][..],
                "zero-length AS4_PATH segment",
            ),
            (
                "zero count before AS_SET",
                &[2, 0, 1, 1, 0, 0, 0xFE, 1][..],
                "zero-length AS4_PATH segment",
            ),
            (
                "unknown type",
                &[5, 1, 0, 0, 0, 1][..],
                "unknown AS4_PATH segment type",
            ),
            (
                "truncated",
                &[2, 2, 0, 0, 0, 1][..],
                "AS4_PATH segment truncated",
            ),
        ];
        for (name, value, detail) in cases {
            let mut bytes = attr_bytes(
                attr_flags::TRANSITIVE,
                attr_type::AS_PATH,
                &[2, 1, 0xFD, 0xE8],
            );
            bytes.extend(attr_bytes(
                attr_flags::OPTIONAL | attr_flags::TRANSITIVE,
                attr_type::AS4_PATH,
                value,
            ));
            let revised = decode_path_attributes_revised(&bytes, false, false, &[]).unwrap();
            assert_eq!(revised.attributes, vec![as_path(&[65_000])], "{name}");
            assert_eq!(revised.malformed.len(), 1, "{name}");
            assert_eq!(
                revised.malformed[0].disposition,
                ErrorDisposition::AttributeDiscard,
                "{name}"
            );
            assert!(
                revised.malformed[0].error.to_string().contains(detail),
                "{name}"
            );
        }
    }

    /// Load-bearing confederation sanitation proof: retaining type 3 puts its
    /// ASN into the canonical path; dropping the diagnostic makes the revised
    /// malformed assertion empty; discarding the whole `AS4_PATH` loses 4-byte
    /// ASN 4200000001.
    #[test]
    fn as4_path_confed_sequence_is_removed_and_observed() {
        let mut bytes = attr_bytes(
            attr_flags::TRANSITIVE,
            attr_type::AS_PATH,
            &[2, 2, 0xFD, 0xE8, 0x5B, 0xA0],
        );
        bytes.extend(attr_bytes(
            attr_flags::OPTIONAL | attr_flags::TRANSITIVE,
            attr_type::AS4_PATH,
            &[3, 1, 0, 0, 0xFD, 0xEA, 2, 1, 0xFA, 0x56, 0xEA, 0x01],
        ));
        let expected = vec![as_path(&[65_000, 4_200_000_001])];
        assert_eq!(
            decode_path_attributes(&bytes, false, &[]).unwrap(),
            expected
        );
        let revised = decode_path_attributes_revised(&bytes, false, false, &[]).unwrap();
        assert_eq!(revised.attributes, expected);
        assert_eq!(revised.malformed.len(), 1);
        assert_eq!(
            revised.malformed[0].disposition,
            ErrorDisposition::AttributeDiscard
        );
        assert!(
            revised.malformed[0]
                .error
                .to_string()
                .contains("AS_CONFED_SEQUENCE")
        );
    }

    /// Load-bearing legacy projection proof: removing type 17 emission makes
    /// the round-trip retain `AS_TRANS`; changing the legacy placeholder or
    /// leaking type 17 to a modern peer fails the exact wire assertions;
    /// emitting it for an all-mappable path fails the final inventory check.
    #[test]
    fn legacy_encoder_emits_as4_path_only_when_needed() {
        let canonical = as_path(&[65_000, 4_200_000_001]);
        let mut encoded = Vec::new();
        encode_path_attributes(std::slice::from_ref(&canonical), &mut encoded, false, false)
            .unwrap();
        let wire = encoded_attributes(&encoded);
        assert_eq!(
            wire.iter()
                .map(|(_, type_code, _)| *type_code)
                .collect::<Vec<_>>(),
            vec![attr_type::AS_PATH, attr_type::AS4_PATH]
        );
        assert_eq!(wire[0].2, vec![2, 2, 0xFD, 0xE8, 0x5B, 0xA0]);
        assert_eq!(
            wire[1].2,
            vec![2, 2, 0, 0, 0xFD, 0xE8, 0xFA, 0x56, 0xEA, 0x01]
        );
        assert_eq!(
            decode_path_attributes(&encoded, false, &[]).unwrap(),
            vec![canonical.clone()]
        );

        let mut modern = Vec::new();
        encode_path_attributes(std::slice::from_ref(&canonical), &mut modern, true, false).unwrap();
        let modern_wire = encoded_attributes(&modern);
        assert_eq!(modern_wire.len(), 1);
        assert_eq!(modern_wire[0].1, attr_type::AS_PATH);
        assert_eq!(
            modern_wire[0].2,
            vec![2, 2, 0, 0, 0xFD, 0xE8, 0xFA, 0x56, 0xEA, 0x01]
        );
        assert_eq!(
            decode_path_attributes(&modern, true, &[]).unwrap(),
            vec![canonical]
        );

        let mut mapped = Vec::new();
        encode_path_attributes(&[as_path(&[64_500, 65_000])], &mut mapped, false, false).unwrap();
        assert_eq!(
            encoded_attributes(&mapped)
                .iter()
                .map(|(_, type_code, _)| *type_code)
                .collect::<Vec<_>>(),
            vec![attr_type::AS_PATH]
        );
    }

    /// Load-bearing AGGREGATOR projection proof: removing `AS_TRANS`/type18
    /// projection, losing Partial, leaking type18 for a mappable ASN, or
    /// corrupting the modern payload fails an exact canonical/wire assertion.
    #[test]
    fn aggregator_projection_preserves_partial() {
        let canonical = PathAttribute::Aggregator(Aggregator {
            asn: 4_200_000_001,
            router_id: Ipv4Addr::new(10, 0, 0, 1),
            partial: true,
        });
        assert_eq!(
            canonical.flags(),
            attr_flags::OPTIONAL | attr_flags::TRANSITIVE | attr_flags::PARTIAL
        );
        let mut legacy = Vec::new();
        encode_path_attributes(std::slice::from_ref(&canonical), &mut legacy, false, false)
            .unwrap();
        let wire = encoded_attributes(&legacy);
        assert_eq!(wire.len(), 2);
        assert_eq!(wire[0].1, attr_type::AGGREGATOR);
        assert_eq!(&wire[0].2[..2], &crate::constants::AS_TRANS.to_be_bytes());
        assert_eq!(wire[1].1, attr_type::AS4_AGGREGATOR);
        assert!(
            wire.iter()
                .all(|(flags, _, _)| flags & attr_flags::PARTIAL != 0)
        );
        assert_eq!(
            decode_path_attributes(&legacy, false, &[]).unwrap(),
            vec![canonical.clone()]
        );

        let mut new_wire = Vec::new();
        encode_path_attributes(std::slice::from_ref(&canonical), &mut new_wire, true, false)
            .unwrap();
        let encoded_new = encoded_attributes(&new_wire);
        assert_eq!(encoded_new.len(), 1);
        assert_eq!(encoded_new[0].1, attr_type::AGGREGATOR);
        assert_eq!(encoded_new[0].2, vec![0xFA, 0x56, 0xEA, 0x01, 10, 0, 0, 1]);
        assert_eq!(
            decode_path_attributes(&new_wire, true, &[]).unwrap(),
            vec![canonical]
        );

        let mapped = PathAttribute::Aggregator(Aggregator {
            asn: 65_000,
            router_id: Ipv4Addr::new(10, 0, 0, 2),
            partial: false,
        });
        let mut mapped_legacy = Vec::new();
        encode_path_attributes(
            std::slice::from_ref(&mapped),
            &mut mapped_legacy,
            false,
            false,
        )
        .unwrap();
        let mapped_wire = encoded_attributes(&mapped_legacy);
        assert_eq!(mapped_wire.len(), 1);
        assert_eq!(mapped_wire[0].1, attr_type::AGGREGATOR);
        assert_eq!(mapped_wire[0].2, vec![0xFD, 0xE8, 10, 0, 0, 2]);
        assert_eq!(
            decode_path_attributes(&mapped_legacy, false, &[]).unwrap(),
            vec![mapped]
        );
    }

    #[test]
    fn rfc_rule_as_trans_uses_entire_as4_aggregator() {
        // RFC 6793 §4.2.3: the AS_TRANS speaker and the actual aggregator
        // have different addresses. Replacing just the ASN is not enough.
        let mut wire = attr_bytes(0xc0, 7, &[0x5b, 0xa0, 192, 0, 2, 1]);
        wire.extend(attr_bytes(0xc0, 18, &[0, 1, 0, 42, 192, 0, 2, 2]));
        let decoded = decode_path_attributes_revised(&wire, false, false, &[]).unwrap();
        assert_eq!(decoded.malformed, []);
        assert_eq!(
            decoded.attributes,
            [PathAttribute::Aggregator(Aggregator {
                asn: 65_578,
                router_id: Ipv4Addr::new(192, 0, 2, 2),
                partial: false,
            })]
        );
    }

    /// Load-bearing `AGGREGATOR` ingress matrix proof: allowing type18 to
    /// replace a non-`AS_TRANS` type7, ignoring a type18-only attribute, or
    /// coupling type17 to an ordinary-only type7 fails an exact row below.
    #[test]
    fn aggregator_ingress_compatibility_matrix() {
        let mut non_trans = attr_bytes(
            attr_flags::TRANSITIVE,
            attr_type::AS_PATH,
            &[2, 1, 0x5B, 0xA0],
        );
        non_trans.extend(attr_bytes(
            attr_flags::OPTIONAL | attr_flags::TRANSITIVE,
            attr_type::AGGREGATOR,
            &[0xFD, 0xE8, 10, 0, 0, 2],
        ));
        non_trans.extend(attr_bytes(
            attr_flags::OPTIONAL | attr_flags::TRANSITIVE,
            attr_type::AS4_PATH,
            &[2, 1, 0xFA, 0x56, 0xEA, 0x01],
        ));
        non_trans.extend(attr_bytes(
            attr_flags::OPTIONAL | attr_flags::TRANSITIVE | attr_flags::PARTIAL,
            attr_type::AS4_AGGREGATOR,
            &[0xFA, 0x56, 0xEA, 0x01, 10, 0, 0, 3],
        ));
        assert_eq!(
            decode_path_attributes(&non_trans, false, &[]).unwrap(),
            vec![
                as_path(&[u32::from(crate::constants::AS_TRANS)]),
                PathAttribute::Aggregator(Aggregator {
                    asn: 65_000,
                    router_id: Ipv4Addr::new(10, 0, 0, 2),
                    partial: false,
                }),
            ]
        );

        let only_as4 = attr_bytes(
            attr_flags::OPTIONAL | attr_flags::TRANSITIVE | attr_flags::PARTIAL,
            attr_type::AS4_AGGREGATOR,
            &[0xFA, 0x56, 0xEA, 0x01, 10, 0, 0, 3],
        );
        assert_eq!(
            decode_path_attributes(&only_as4, false, &[]).unwrap(),
            vec![PathAttribute::Aggregator(Aggregator {
                asn: 4_200_000_001,
                router_id: Ipv4Addr::new(10, 0, 0, 3),
                partial: true,
            })]
        );

        let mut ordinary_only = attr_bytes(
            attr_flags::TRANSITIVE,
            attr_type::AS_PATH,
            &[2, 1, 0x5B, 0xA0],
        );
        ordinary_only.extend(attr_bytes(
            attr_flags::OPTIONAL | attr_flags::TRANSITIVE,
            attr_type::AGGREGATOR,
            &[0xFD, 0xE8, 10, 0, 0, 4],
        ));
        ordinary_only.extend(attr_bytes(
            attr_flags::OPTIONAL | attr_flags::TRANSITIVE,
            attr_type::AS4_PATH,
            &[2, 1, 0xFA, 0x56, 0xEA, 0x01],
        ));
        assert_eq!(
            decode_path_attributes(&ordinary_only, false, &[]).unwrap(),
            vec![
                as_path(&[4_200_000_001]),
                PathAttribute::Aggregator(Aggregator {
                    asn: 65_000,
                    router_id: Ipv4Addr::new(10, 0, 0, 4),
                    partial: false,
                }),
            ]
        );
    }

    /// Load-bearing RFC 9774 egress proof: deleting the guard permits a
    /// generated `AS4_PATH` containing `AS_SET` and makes this encode succeed.
    #[test]
    fn legacy_encoder_rejects_as_set_before_as4_path_generation() {
        for (asn, four_octet_as) in [(4_200_000_001, false), (65_000, false), (65_000, true)] {
            let attribute = PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSet(vec![asn])],
            });
            let error = encode_path_attributes(&[attribute], &mut Vec::new(), four_octet_as, false)
                .unwrap_err();
            assert!(matches!(
                error,
                EncodeError::ValueOutOfRange {
                    field: "AS_PATH",
                    ..
                }
            ));
        }
    }

    fn rfc7607_revised(value: &[u8], four_octet_as: bool) -> RevisedAttributeDecode {
        decode_path_attributes_revised(value, four_octet_as, false, &[]).unwrap()
    }

    /// Load-bearing: an AS 0 path repeated after a first AS 0 path records
    /// the AS 0 cause once, from the first occurrence's decode.
    #[test]
    fn rfc7607_as_path_zero_counts_once_with_identical_repeats() {
        let zero = attr_bytes(attr_flags::TRANSITIVE, attr_type::AS_PATH, &[2, 1, 0, 0]);
        let mut buf = zero.clone();
        for _ in 0..5 {
            buf.extend(&zero);
        }
        let revised = rfc7607_revised(&buf, false);
        let zero_causes = revised
            .malformed
            .iter()
            .filter(|m| {
                matches!(&m.error, DecodeError::UpdateAttributeError { detail, .. }
                    if detail.contains("RFC 7607"))
            })
            .count();
        assert_eq!(zero_causes, 1, "{:?}", revised.malformed);
        assert_eq!(revised.malformed.len(), 2, "{:?}", revised.malformed);
        assert_eq!(revised.coalesced_duplicates, 4);
        assert!(
            revised
                .malformed
                .iter()
                .all(|m| m.type_code == attr_type::AS_PATH)
        );
    }

    /// Load-bearing: a first `AS_PATH` refused for its flags records no AS 0
    /// cause, so a later valid AS 0 copy must still report one.
    #[test]
    fn rfc7607_as_path_zero_after_a_flags_invalid_copy_is_reported() {
        let mut buf = attr_bytes(attr_flags::OPTIONAL, attr_type::AS_PATH, &[2, 1, 0, 0]);
        buf.extend(attr_bytes(
            attr_flags::TRANSITIVE,
            attr_type::AS_PATH,
            &[2, 1, 0, 0],
        ));
        let revised = rfc7607_revised(&buf, false);
        let zero_causes = revised
            .malformed
            .iter()
            .filter(|m| {
                matches!(&m.error, DecodeError::UpdateAttributeError { detail, .. }
                    if detail.contains(AS_PATH_ZERO_DETAIL))
            })
            .count();
        assert_eq!(zero_causes, 1, "{:?}", revised.malformed);
        assert!(
            revised.malformed.iter().any(|m| matches!(
                &m.error,
                DecodeError::UpdateAttributeError { subcode, .. }
                    if *subcode == update_subcode::ATTRIBUTE_FLAGS_ERROR
            )),
            "{:?}",
            revised.malformed
        );
    }

    #[test]
    fn rfc7607_as_path_zero_is_rejected_at_both_peer_widths() {
        let cases = [
            (false, vec![2, 1, 0, 0]),
            (false, vec![2, 3, 0, 1, 0, 0, 0, 2]),
            (true, vec![2, 1, 0, 0, 0, 0]),
            (true, vec![2, 3, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2]),
        ];
        for (four_octet_as, value) in cases {
            let wire = attr_bytes(attr_flags::TRANSITIVE, attr_type::AS_PATH, &value);
            assert!(decode_path_attributes(&wire, four_octet_as, &[]).is_err());
            let revised = rfc7607_revised(&wire, four_octet_as);
            assert_eq!(revised.attributes.len(), 0);
            assert!(revised.malformed.iter().any(|malformed| {
                malformed.type_code == attr_type::AS_PATH
                    && malformed.disposition == ErrorDisposition::TreatAsWithdraw
            }));
        }
    }

    #[test]
    fn rfc7607_as_path_set_zero_and_duplicate_zero_are_treat_as_withdraw() {
        let set_zero = attr_bytes(
            attr_flags::TRANSITIVE,
            attr_type::AS_PATH,
            &[1, 2, 0, 1, 0, 0],
        );
        assert!(decode_path_attributes(&set_zero, false, &[]).is_err());
        let revised = rfc7607_revised(&set_zero, false);
        assert_eq!(revised.attributes.len(), 0);
        assert!(revised.malformed.iter().any(|malformed| {
            malformed.type_code == attr_type::AS_PATH
                && malformed.disposition == ErrorDisposition::TreatAsWithdraw
        }));

        let mut duplicate = attr_bytes(attr_flags::TRANSITIVE, attr_type::AS_PATH, &[2, 1, 0, 1]);
        duplicate.extend(attr_bytes(
            attr_flags::TRANSITIVE,
            attr_type::AS_PATH,
            &[2, 1, 0, 0],
        ));
        let revised = rfc7607_revised(&duplicate, false);
        assert_eq!(revised.attributes, vec![as_path(&[1])]);
        assert!(revised.malformed.iter().any(|malformed| {
            malformed.type_code == attr_type::AS_PATH
                && malformed.disposition == ErrorDisposition::TreatAsWithdraw
        }));
    }

    #[test]
    fn rfc7607_as4_path_zero_is_discarded_without_reconstruction() {
        for (four_octet_as, as_path_value) in [
            (false, &[2, 1, 0x5b, 0xa0][..]),
            (true, &[2, 1, 0, 0, 0x5b, 0xa0][..]),
        ] {
            for value in [
                &[2, 1, 0, 0, 0, 0][..],
                &[2, 3, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2][..],
            ] {
                let mut wire =
                    attr_bytes(attr_flags::TRANSITIVE, attr_type::AS_PATH, as_path_value);
                wire.extend(attr_bytes(
                    attr_flags::OPTIONAL | attr_flags::TRANSITIVE,
                    attr_type::AS4_PATH,
                    value,
                ));
                assert!(decode_path_attributes(&wire, four_octet_as, &[]).is_err());
                let revised = rfc7607_revised(&wire, four_octet_as);
                assert_eq!(
                    revised.attributes,
                    vec![as_path(&[u32::from(crate::constants::AS_TRANS)])]
                );
                let [malformed] = revised.malformed.as_slice() else {
                    panic!("expected exact AS4_PATH discard");
                };
                assert_eq!(malformed.type_code, attr_type::AS4_PATH);
                assert_eq!(malformed.disposition, ErrorDisposition::AttributeDiscard);
            }
        }

        let mut new_speaker = attr_bytes(
            attr_flags::TRANSITIVE,
            attr_type::AS_PATH,
            &[2, 1, 0, 0, 0, 1],
        );
        new_speaker.extend(attr_bytes(
            attr_flags::OPTIONAL | attr_flags::TRANSITIVE,
            attr_type::AS4_PATH,
            &[2, 1, 0, 0, 0, 0],
        ));
        assert!(decode_path_attributes(&new_speaker, true, &[]).is_err());
        let revised = rfc7607_revised(&new_speaker, true);
        assert_eq!(revised.attributes, vec![as_path(&[1])]);
        let [malformed] = revised.malformed.as_slice() else {
            panic!("expected exact new-speaker AS4_PATH discard");
        };
        assert_eq!(malformed.type_code, attr_type::AS4_PATH);
        assert_eq!(malformed.disposition, ErrorDisposition::AttributeDiscard);
    }

    #[test]
    fn rfc7607_aggregator_zero_is_discarded_at_both_widths() {
        for (four_octet_as, value) in [
            (false, &[0, 0, 10, 0, 0, 1][..]),
            (true, &[0, 0, 0, 0, 10, 0, 0, 1][..]),
        ] {
            let wire = attr_bytes(
                attr_flags::OPTIONAL | attr_flags::TRANSITIVE,
                attr_type::AGGREGATOR,
                value,
            );
            assert!(decode_path_attributes(&wire, four_octet_as, &[]).is_err());
            let revised = rfc7607_revised(&wire, four_octet_as);
            assert_eq!(revised.attributes.len(), 0);
            let [malformed] = revised.malformed.as_slice() else {
                panic!("expected exact AGGREGATOR discard");
            };
            assert_eq!(malformed.type_code, attr_type::AGGREGATOR);
            assert_eq!(malformed.disposition, ErrorDisposition::AttributeDiscard);
        }
    }

    #[test]
    fn rfc7607_as4_aggregator_zero_is_discarded() {
        let wire = attr_bytes(
            attr_flags::OPTIONAL | attr_flags::TRANSITIVE,
            attr_type::AS4_AGGREGATOR,
            &[0, 0, 0, 0, 10, 0, 0, 1],
        );
        for four_octet_as in [false, true] {
            assert!(decode_path_attributes(&wire, four_octet_as, &[]).is_err());
            let revised = rfc7607_revised(&wire, four_octet_as);
            assert_eq!(revised.attributes.len(), 0);
            let [malformed] = revised.malformed.as_slice() else {
                panic!("expected exact AS4_AGGREGATOR discard");
            };
            assert_eq!(malformed.type_code, attr_type::AS4_AGGREGATOR);
            assert_eq!(malformed.disposition, ErrorDisposition::AttributeDiscard);
        }
    }

    #[test]
    fn rfc7607_as_one_remains_valid() {
        for (four_octet_as, value) in [(false, &[2, 1, 0, 1][..]), (true, &[2, 1, 0, 0, 0, 1][..])]
        {
            let wire = attr_bytes(attr_flags::TRANSITIVE, attr_type::AS_PATH, value);
            assert_eq!(
                decode_path_attributes(&wire, four_octet_as, &[]).unwrap(),
                vec![as_path(&[1])]
            );
            assert_eq!(rfc7607_revised(&wire, four_octet_as).malformed.len(), 0);
        }
    }

    #[test]
    fn rfc7607_encoder_rejects_zero_before_sidecar_projection() {
        let attributes = [
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![0, 4_200_000_001])],
            }),
            PathAttribute::Aggregator(Aggregator {
                asn: 0,
                router_id: Ipv4Addr::new(10, 0, 0, 1),
                partial: false,
            }),
        ];
        for attribute in attributes {
            for four_octet_as in [false, true] {
                let mut encoded = Vec::new();
                let error = encode_path_attributes(
                    std::slice::from_ref(&attribute),
                    &mut encoded,
                    four_octet_as,
                    false,
                )
                .unwrap_err();
                assert!(matches!(error, EncodeError::ValueOutOfRange { .. }));
                assert_eq!(encoded.len(), 0);
            }
        }
    }

    #[test]
    fn encoder_clears_and_reuses_value_scratch() {
        let communities = PathAttribute::Communities((0_u32..128).collect());
        let origin = PathAttribute::Origin(Origin::Igp);
        let mut scratch = Vec::new();

        encode_path_attributes_with_scratch(
            std::slice::from_ref(&communities),
            &mut Vec::new(),
            true,
            false,
            AttributeUse::Advertise,
            &mut scratch,
        )
        .unwrap();
        assert_eq!(scratch.len(), 512);
        let community_ptr = scratch.as_ptr();
        let community_capacity = scratch.capacity();

        encode_path_attributes_with_scratch(
            std::slice::from_ref(&origin),
            &mut Vec::new(),
            true,
            false,
            AttributeUse::Advertise,
            &mut scratch,
        )
        .unwrap();
        assert_eq!(scratch, [Origin::Igp as u8]);
        assert_eq!(scratch.as_ptr(), community_ptr);
        assert_eq!(scratch.capacity(), community_capacity);

        let mut invocation_scratch = Vec::new();
        let mut encoded = Vec::new();
        encode_path_attributes_with_scratch(
            &[communities, origin],
            &mut encoded,
            true,
            false,
            AttributeUse::Advertise,
            &mut invocation_scratch,
        )
        .unwrap();
        assert_eq!(invocation_scratch, [Origin::Igp as u8]);
        assert!(
            invocation_scratch.capacity() >= 512,
            "one invocation must retain the Communities allocation for ORIGIN"
        );
    }

    #[test]
    fn encoder_preserves_opaque_extended_length_header() {
        let attribute = PathAttribute::Unknown(RawAttribute {
            flags: attr_flags::OPTIONAL | attr_flags::TRANSITIVE | attr_flags::EXTENDED_LENGTH,
            type_code: 99,
            data: Bytes::from_static(&[1, 2, 3]),
        });
        let mut encoded = Vec::new();
        encode_path_attributes(&[attribute], &mut encoded, true, false).unwrap();
        assert_eq!(
            encoded,
            [
                attr_flags::OPTIONAL
                    | attr_flags::TRANSITIVE
                    | attr_flags::PARTIAL
                    | attr_flags::EXTENDED_LENGTH,
                99,
                0,
                3,
                1,
                2,
                3
            ]
        );
    }

    #[test]
    fn encoder_truncates_partial_output_before_as_set_error() {
        let attributes = [
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSet(vec![65_000])],
            }),
        ];
        let mut encoded = vec![0xaa];
        let error = encode_path_attributes(&attributes, &mut encoded, true, false).unwrap_err();
        assert!(matches!(
            error,
            EncodeError::ValueOutOfRange {
                field: "AS_PATH",
                ..
            }
        ));
        assert_eq!(encoded, [0xaa]);
    }

    /// Load-bearing stale-sidecar proof: removing the suppression branch
    /// emits both raw compatibility attributes and fails the empty result.
    #[test]
    fn encoder_suppresses_stale_raw_as4_sidecars() {
        let attributes = vec![
            PathAttribute::Unknown(RawAttribute {
                flags: attr_flags::OPTIONAL | attr_flags::TRANSITIVE,
                type_code: attr_type::AS4_PATH,
                data: Bytes::from_static(&[2, 1, 0, 0, 0xFD, 0xE8]),
            }),
            PathAttribute::Unknown(RawAttribute {
                flags: attr_flags::OPTIONAL | attr_flags::TRANSITIVE,
                type_code: attr_type::AS4_AGGREGATOR,
                data: Bytes::from_static(&[0, 0, 0xFD, 0xE8, 10, 0, 0, 1]),
            }),
        ];
        let mut encoded = Vec::new();
        encode_path_attributes(&attributes, &mut encoded, false, false).unwrap();
        assert_eq!(encoded.len(), 0);
    }

    fn srv6_test_tlv(kind: u8, value: &[u8]) -> Vec<u8> {
        let mut tlv = vec![kind];
        tlv.extend(u16::try_from(value.len()).unwrap().to_be_bytes());
        tlv.extend(value);
        tlv
    }

    fn srv6_test_service(kind: u8, data: &[u8]) -> Vec<u8> {
        // Nonzero reserved/flags and unknown behavior are intentionally opaque.
        let mut sid = vec![0xff; 21];
        sid.extend(data);
        let mut service = vec![0xa5];
        service.extend(srv6_test_tlv(1, &sid));
        srv6_test_tlv(kind, &service)
    }

    #[test]
    fn srv6_service_preserves_unknown_reserved_and_semantic_values() {
        for kind in [5, 6] {
            let structure = srv6_test_tlv(1, &[255; 6]);
            let mut multiple = vec![0x5a];
            multiple.extend(srv6_test_tlv(254, &[1, 0, 0]));
            multiple.extend(srv6_test_tlv(1, &[0xff; 21]));
            multiple.extend(srv6_test_tlv(1, &[0; 21]));
            for value in [
                srv6_test_tlv(kind, &[0xff]), // Reserved-only is structurally valid.
                srv6_test_service(kind, &[]),
                srv6_test_service(kind, &structure), // Invalid SID semantics are out of scope.
                srv6_test_service(kind, &srv6_test_tlv(254, &[])),
                srv6_test_tlv(kind, &multiple),
            ] {
                for flags in [0xc0, 0xe0] {
                    let wire = attr_bytes(flags, attr_type::PREFIX_SID, &value);
                    let strict = decode_path_attributes(&wire, true, &[]).unwrap();
                    let revised = decode_path_attributes_revised(&wire, true, true, &[]).unwrap();
                    assert_eq!(revised.malformed.len(), 0);
                    assert_eq!(strict, revised.attributes);
                    let [PathAttribute::Unknown(raw)] = strict.as_slice() else {
                        panic!("Prefix-SID must remain raw");
                    };
                    assert_eq!(raw.data.as_ref(), value);
                    assert!(crate::decode_prefix_sid_services(&raw.data).is_ok());
                    let mut encoded = Vec::new();
                    encode_path_attributes(&strict, &mut encoded, true, false).unwrap();
                    assert_eq!(encoded, attr_bytes(0xe0, attr_type::PREFIX_SID, &value));
                }
            }
        }
    }

    #[test]
    fn srv6_service_nested_boundaries_are_typed_treat_as_withdraw() {
        for kind in [5, 6] {
            let mut malformed = vec![
                vec![kind],
                vec![kind, 0],
                vec![kind, 0, 2, 0], // Outer overrun.
                srv6_test_tlv(kind, &[]),
                srv6_test_tlv(kind, &[0, 1]),
                srv6_test_tlv(kind, &[0, 1, 0]),
                srv6_test_tlv(kind, &[0, 254, 0, 1]), // Unknown sub-TLV overrun.
                srv6_test_service(kind, &[254]),
                srv6_test_service(kind, &[254, 0]),
                srv6_test_service(kind, &[254, 0, 1]), // Unknown sub-sub-TLV overrun.
            ];
            for length in 0..21 {
                let mut service = vec![0];
                service.extend(srv6_test_tlv(1, &vec![0; length]));
                malformed.push(srv6_test_tlv(kind, &service));
            }
            for length in [0, 1, 2, 3, 4, 5, 7] {
                malformed.push(srv6_test_service(kind, &srv6_test_tlv(1, &vec![0; length])));
            }
            for value in malformed {
                assert!(crate::decode_prefix_sid_services(&value).is_err());
                for flags in [0xc0, 0xe0, 0xd0, 0xf0] {
                    let wire = framed_test_attribute(flags, attr_type::PREFIX_SID, &value);
                    let error = decode_path_attributes(&wire, true, &[]).unwrap_err();
                    let DecodeError::MalformedSrv6ServiceTlv { data, .. } = &error else {
                        panic!("expected typed SRv6 framing failure for {value:?}: {error:?}");
                    };
                    assert_eq!(data, &wire);
                    let (code, subcode, data) = error.to_notification();
                    assert_eq!(code, crate::notification::NotificationCode::UpdateMessage);
                    assert_eq!(subcode, update_subcode::ATTRIBUTE_LENGTH_ERROR);
                    assert_eq!(data.as_ref(), wire);
                    for is_ibgp in [false, true] {
                        let revised =
                            decode_path_attributes_revised(&wire, true, is_ibgp, &[]).unwrap();
                        assert_eq!(revised.attributes.len(), 0);
                        assert_eq!(revised.malformed.len(), 1);
                        assert_eq!(revised.malformed[0].error, error);
                        assert_eq!(
                            revised.malformed[0].disposition,
                            ErrorDisposition::TreatAsWithdraw
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn srv6_service_failure_overrides_safely_traversable_generic_prefix_sid_failure() {
        for generic in [vec![1, 0, 0], vec![3, 0, 0]] {
            let wire = attr_bytes(0xc0, attr_type::PREFIX_SID, &generic);
            let revised = decode_path_attributes_revised(&wire, true, true, &[]).unwrap();
            assert_eq!(
                revised.malformed[0].disposition,
                ErrorDisposition::AttributeDiscard
            );
            assert!(matches!(
                revised.malformed[0].error,
                DecodeError::UpdateAttributeError { .. }
            ));
            for service in [vec![5, 0, 0], vec![6, 0, 2, 0]] {
                for value in [
                    [generic.clone(), service.clone()].concat(),
                    [service.clone(), generic.clone()].concat(),
                ] {
                    let wire = attr_bytes(0xc0, attr_type::PREFIX_SID, &value);
                    let revised = decode_path_attributes_revised(&wire, true, true, &[]).unwrap();
                    assert_eq!(
                        revised.malformed[0].disposition,
                        ErrorDisposition::TreatAsWithdraw
                    );
                    assert!(matches!(
                        revised.malformed[0].error,
                        DecodeError::MalformedSrv6ServiceTlv { .. }
                    ));
                }
            }
        }
        // An untraversable generic TLV cannot identify purported service bytes
        // inside its value as another TLV; generic RFC 8669 discard remains.
        for value in [vec![], vec![1], vec![1, 0], vec![1, 0, 9, 5, 0, 0]] {
            let wire = attr_bytes(0xc0, attr_type::PREFIX_SID, &value);
            let revised = decode_path_attributes_revised(&wire, true, true, &[]).unwrap();
            assert_eq!(
                revised.malformed[0].disposition,
                ErrorDisposition::AttributeDiscard
            );
        }
    }

    #[test]
    fn srv6_service_duplicate_tlvs_ignore_contents_but_require_traversable_framing() {
        for kind in [5, 6] {
            let first = srv6_test_service(kind, &[]);
            let ignored = srv6_test_tlv(kind, &[0, 1, 0, 0]); // Short SID Information.
            let value = [first.clone(), ignored].concat();
            let wire = attr_bytes(0xe0, attr_type::PREFIX_SID, &value);
            let revised = decode_path_attributes_revised(&wire, true, true, &[]).unwrap();
            assert_eq!(revised.malformed.len(), 0);
            let mut encoded = Vec::new();
            encode_path_attributes(&revised.attributes, &mut encoded, true, false).unwrap();
            assert_eq!(encoded, wire);
            for suffix in [vec![kind, 0, 9], vec![11 - kind, 0, 0]] {
                let value = [first.clone(), suffix].concat();
                let wire = attr_bytes(0xc0, attr_type::PREFIX_SID, &value);
                let revised = decode_path_attributes_revised(&wire, true, true, &[]).unwrap();
                assert_eq!(
                    revised.malformed[0].disposition,
                    ErrorDisposition::TreatAsWithdraw
                );
            }
        }
    }

    #[test]
    fn prefix_sid_inspection_retains_advertised_order_and_transposition() {
        fn sid(value: &str, behavior: u16, structures: &[[u8; 6]]) -> Vec<u8> {
            let mut body = vec![0xa5];
            body.extend(value.parse::<std::net::Ipv6Addr>().unwrap().octets());
            body.push(0xff);
            body.extend(behavior.to_be_bytes());
            body.push(0x5a);
            body.extend(srv6_test_tlv(254, &[7, 8]));
            for structure in structures {
                body.extend(srv6_test_tlv(1, structure));
            }
            srv6_test_tlv(1, &body)
        }
        let mut l2 = vec![0xff];
        l2.extend(sid("2001:db8::1", 65535, &[[255; 6]]));
        l2.extend(sid("::", 0, &[]));
        let mut l3 = vec![0xa5];
        l3.extend(sid(
            "fc00:0:1::",
            19,
            &[[40, 24, 16, 0, 16, 64], [32, 16, 16, 64, 0, 0]],
        ));
        let value = [
            srv6_test_tlv(254, &[0xff]),
            srv6_test_tlv(6, &l2),
            srv6_test_tlv(5, &l3),
            srv6_test_tlv(6, &[]), // Ignored duplicate retains only outer framing.
        ]
        .concat();
        let services = crate::decode_prefix_sid_services(&value).unwrap();
        assert_eq!(
            services.iter().map(|s| s.tlv_type).collect::<Vec<_>>(),
            [6, 5]
        );
        assert_eq!(services[0].sids.len(), 2);
        assert_eq!(services[0].sids[0].endpoint_behavior, 65535);
        assert_eq!(services[0].sids[0].flags, 255);
        assert_eq!(services[0].sids[0].structures[0].function_length, 255);
        assert_eq!(
            services[0].sids[1].sid_value,
            std::net::Ipv6Addr::UNSPECIFIED
        );
        let sid = &services[1].sids[0];
        assert_eq!(sid.sid_value.to_string(), "fc00:0:1::");
        assert_eq!(sid.endpoint_behavior, 19);
        assert_eq!(sid.structures.len(), 2);
        let first = sid.structures[0];
        assert_eq!(
            [
                first.locator_block_length,
                first.locator_node_length,
                first.function_length,
                first.argument_length,
                first.transposition_length,
                first.transposition_offset,
            ],
            [40, 24, 16, 0, 16, 64]
        );
        assert_eq!(sid.structures[1].transposition_length, 0);
        assert_eq!(
            crate::decode_prefix_sid_services(&srv6_test_tlv(254, &[1]))
                .unwrap()
                .len(),
            0
        );
        assert!(crate::decode_prefix_sid_services(&[]).is_err());
        // A malformed suffix invalidates the whole view, including earlier valid services.
        assert!(crate::decode_prefix_sid_services(&[value, vec![254, 0, 1]].concat()).is_err());
    }

    #[test]
    fn srv6_service_duplicate_attributes_keep_existing_first_occurrence_rule() {
        let valid = attr_bytes(0xe0, attr_type::PREFIX_SID, &srv6_test_service(5, &[]));
        let malformed = attr_bytes(0xc0, attr_type::PREFIX_SID, &[6, 0, 0]);
        let revised = decode_path_attributes_revised(
            &[valid.clone(), malformed.clone()].concat(),
            true,
            true,
            &[],
        )
        .unwrap();
        assert_eq!(
            revised.attributes,
            decode_path_attributes(&valid, true, &[]).unwrap()
        );
        assert_eq!(revised.malformed.len(), 1);
        assert_eq!(
            revised.malformed[0].disposition,
            ErrorDisposition::AttributeDiscard
        );
        let revised =
            decode_path_attributes_revised(&[malformed, valid].concat(), true, true, &[]).unwrap();
        assert_eq!(revised.attributes.len(), 0);
        assert_eq!(revised.malformed.len(), 2);
        assert_eq!(
            revised.malformed[0].disposition,
            ErrorDisposition::TreatAsWithdraw
        );
        assert_eq!(
            revised.malformed[1].disposition,
            ErrorDisposition::AttributeDiscard
        );
    }

    #[test]
    fn mp_reach_rejects_short_unknown_truncated_and_bad_ipv4_next_hop_values() {
        let cases: [(&[u8], &str); 4] = [
            (&[0, 0, 0, 0], "MP_REACH_NLRI too short: 4 bytes"),
            (&[0, 99, 1, 0, 0], "MP_REACH_NLRI unsupported AFI 99"),
            (
                &[0, 1, 1, 4, 0],
                "MP_REACH_NLRI truncated: NH-Len=4, have 5 bytes total",
            ),
            (
                &[0, 1, 1, 5, 10, 0, 0, 1, 1, 0],
                "MP_REACH_NLRI IPv4 next-hop length 5 (expected 4, 16, or 32)",
            ),
        ];
        for (value, expected) in cases {
            let err = decode_mp_reach_nlri(value, &[], &mut 0, &mut Vec::new(), None).unwrap_err();
            match err {
                DecodeError::MalformedField { detail, .. } => assert_eq!(detail, expected),
                other => panic!("expected MalformedField, got {other:?}"),
            }
        }
    }

    #[test]
    fn mp_unreach_rejects_malformed_and_unsupported_addpath() {
        type Case<'a> = (&'a [u8], &'a [(Afi, Safi)], &'a str);
        let cases: [Case<'_>; 5] = [
            (&[0, 1], &[], "MP_UNREACH_NLRI too short: 2 bytes"),
            (&[0, 99, 1], &[], "MP_UNREACH_NLRI unsupported AFI 99"),
            (&[0, 1, 99], &[], "MP_UNREACH_NLRI unsupported SAFI 99"),
            (
                &[0x40, 0x04, 71],
                &[(Afi::BgpLs, Safi::BgpLs)],
                "MP_UNREACH_NLRI BGP-LS Add-Path is not supported",
            ),
            (
                &[0, 1, 132],
                &[(Afi::Ipv4, Safi::RtConstrain)],
                "MP_UNREACH_NLRI RTC Add-Path is not supported",
            ),
        ];
        for (value, add_path, expected) in cases {
            let err =
                decode_mp_unreach_nlri(value, add_path, &mut 0, &mut Vec::new(), None).unwrap_err();
            match err {
                DecodeError::MalformedField { detail, .. } => assert_eq!(detail, expected),
                other => panic!("expected MalformedField, got {other:?}"),
            }
        }

        let value = [0, 1, 1, 0, 0, 0, 7, 24, 10, 0, 0];
        let decoded = decode_mp_unreach_nlri(
            &value,
            &[(Afi::Ipv4, Safi::Unicast)],
            &mut 0,
            &mut Vec::new(),
            None,
        )
        .unwrap();
        let PathAttribute::MpUnreachNlri(mp) = decoded else {
            panic!("expected MpUnreachNlri");
        };
        assert_eq!(
            mp.withdrawn,
            vec![NlriEntry {
                path_id: 7,
                prefix: Prefix::V4(crate::nlri::Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24)),
            }]
        );
    }

    #[test]
    fn bgpls_mp_reach_encodes_ipv6_global_and_link_local_next_hop() {
        let global: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let link_local: Ipv6Addr = "fe80::1".parse().unwrap();
        let mp = MpReachNlri {
            afi: Afi::BgpLs,
            safi: Safi::BgpLs,
            next_hop: IpAddr::V6(global),
            link_local_next_hop: Some(link_local),
            announced: vec![],
            flowspec_announced: vec![],
            evpn_announced: vec![],
            bgpls_announced: vec![],
            labeled_announced: vec![],
            vpn_announced: vec![],
            rtc_announced: vec![],
            vpn_flowspec_announced: vec![],
        };
        let attrs = vec![PathAttribute::MpReachNlri(Box::new(mp.clone()))];
        let mut buf = Vec::new();
        encode_path_attributes(&attrs, &mut buf, true, false).unwrap();
        assert_eq!(buf[6], 32, "BGP-LS next-hop length must be 32");
        assert_eq!(decode_path_attributes(&buf, true, &[]).unwrap(), attrs);
    }
}
