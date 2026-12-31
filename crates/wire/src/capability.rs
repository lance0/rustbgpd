use bytes::{Buf, BufMut, Bytes};

use crate::constants::{capability_code, param_type};
use crate::error::{DecodeError, EncodeError};

/// Address Family Identifier (IANA).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
#[non_exhaustive]
pub enum Afi {
    /// IPv4 (AFI 1).
    Ipv4 = 1,
    /// IPv6 (AFI 2).
    Ipv6 = 2,
    /// Layer-2 VPN (AFI 25) — carrier family for EVPN (RFC 7432).
    L2Vpn = 25,
    /// BGP Link-State (AFI 16388, RFC 9552).
    BgpLs = 16_388,
}

impl Afi {
    /// Create from a raw 16-bit AFI value.
    /// Returns `None` for AFI values this crate does not model.
    #[must_use]
    pub fn from_u16(value: u16) -> Option<Self> {
        match value {
            1 => Some(Self::Ipv4),
            2 => Some(Self::Ipv6),
            25 => Some(Self::L2Vpn),
            16_388 => Some(Self::BgpLs),
            _ => None,
        }
    }
}

/// Subsequent Address Family Identifier (IANA).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
#[non_exhaustive]
pub enum Safi {
    /// Unicast forwarding (SAFI 1).
    Unicast = 1,
    /// Multicast forwarding (SAFI 2).
    Multicast = 2,
    /// RFC 8277 labeled-unicast — only valid with [`Afi::Ipv4`] /
    /// [`Afi::Ipv6`].
    LabeledUnicast = 4,
    /// RFC 7432 EVPN — only valid with [`Afi::L2Vpn`].
    Evpn = 70,
    /// RFC 9552 BGP-LS — only valid with [`Afi::BgpLs`].
    BgpLs = 71,
    /// RFC 9552 BGP-LS VPN — only valid with [`Afi::BgpLs`].
    BgpLsVpn = 72,
    /// RFC 4364 / RFC 4659 MPLS L3VPN (VPNv4/VPNv6) — only valid with
    /// [`Afi::Ipv4`] / [`Afi::Ipv6`].
    MplsVpn = 128,
    /// RFC 4684 Route Target Constrain — only valid with [`Afi::Ipv4`].
    RtConstrain = 132,
    /// RFC 8955 `FlowSpec`.
    FlowSpec = 133,
    /// RFC 8955 §8 / RFC 8956 VPN `FlowSpec` for [`Afi::Ipv4`] / [`Afi::Ipv6`].
    FlowSpecVpn = 134,
}

impl Safi {
    /// Create from a raw 8-bit SAFI value.
    /// Returns `None` for SAFI values this crate does not model.
    #[must_use]
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            1 => Some(Self::Unicast),
            2 => Some(Self::Multicast),
            4 => Some(Self::LabeledUnicast),
            70 => Some(Self::Evpn),
            71 => Some(Self::BgpLs),
            72 => Some(Self::BgpLsVpn),
            128 => Some(Self::MplsVpn),
            132 => Some(Self::RtConstrain),
            133 => Some(Self::FlowSpec),
            134 => Some(Self::FlowSpecVpn),
            _ => None,
        }
    }
}

/// Canonical configuration and control-plane labels for the AFI/SAFI pairs
/// supported by rustbgpd.
///
/// BGP-LS deliberately uses the operator-facing `linkstate` spelling here.
/// Metric `family` labels use the same values.
pub const CONFIGURED_FAMILIES: &[(&str, Afi, Safi)] = &[
    ("ipv4_unicast", Afi::Ipv4, Safi::Unicast),
    ("ipv6_unicast", Afi::Ipv6, Safi::Unicast),
    ("ipv4_flowspec", Afi::Ipv4, Safi::FlowSpec),
    ("ipv6_flowspec", Afi::Ipv6, Safi::FlowSpec),
    ("l2vpn_evpn", Afi::L2Vpn, Safi::Evpn),
    ("linkstate", Afi::BgpLs, Safi::BgpLs),
    ("linkstate_vpn", Afi::BgpLs, Safi::BgpLsVpn),
    ("l3vpn_ipv4_unicast", Afi::Ipv4, Safi::MplsVpn),
    ("l3vpn_ipv6_unicast", Afi::Ipv6, Safi::MplsVpn),
    ("ipv4_labeled_unicast", Afi::Ipv4, Safi::LabeledUnicast),
    ("ipv6_labeled_unicast", Afi::Ipv6, Safi::LabeledUnicast),
    ("rtc", Afi::Ipv4, Safi::RtConstrain),
    ("l3vpn_ipv4_flowspec", Afi::Ipv4, Safi::FlowSpecVpn),
    ("l3vpn_ipv6_flowspec", Afi::Ipv6, Safi::FlowSpecVpn),
];

/// Parse a canonical configuration or control-plane family label.
/// Returns `None` for unknown labels.
#[must_use]
pub fn parse_family(label: &str) -> Option<(Afi, Safi)> {
    for &(candidate, afi, safi) in CONFIGURED_FAMILIES {
        if candidate == label {
            return Some((afi, safi));
        }
    }
    None
}

/// Return the canonical configuration and control-plane label for an AFI/SAFI
/// pair supported by rustbgpd. Returns `None` for unconfigured pairs.
#[must_use]
pub fn family_label(afi: Afi, safi: Safi) -> Option<&'static str> {
    for &(label, candidate_afi, candidate_safi) in CONFIGURED_FAMILIES {
        if candidate_afi == afi && candidate_safi == safi {
            return Some(label);
        }
    }
    None
}

/// Per-AFI/SAFI entry in the Graceful Restart capability (RFC 4724 §3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GracefulRestartFamily {
    /// Address family.
    pub afi: Afi,
    /// Sub-address family.
    pub safi: Safi,
    /// Whether the peer preserved forwarding state for this family.
    pub forwarding_preserved: bool,
}

/// Add-Path send/receive mode per AFI/SAFI (RFC 7911 §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum AddPathMode {
    /// The capability sender can receive multiple paths from its peer.
    Receive = 1,
    /// The capability sender can send multiple paths to its peer.
    Send = 2,
    /// The capability sender can both send and receive multiple paths.
    Both = 3,
}

impl AddPathMode {
    /// Create from a raw 8-bit mode value.
    #[must_use]
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            1 => Some(Self::Receive),
            2 => Some(Self::Send),
            3 => Some(Self::Both),
            _ => None,
        }
    }
}

/// Per-AFI/SAFI entry in the Add-Path capability (RFC 7911 §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AddPathFamily {
    /// Address family.
    pub afi: Afi,
    /// Sub-address family.
    pub safi: Safi,
    /// Send/receive mode for this family.
    pub send_receive: AddPathMode,
}

/// Per-family receiver preference carried by the experimental Paths-Limit
/// capability (draft-ietf-idr-addpath-paths-limit-01).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PathsLimitFamily {
    /// Address family.
    pub afi: Afi,
    /// Sub-address family.
    pub safi: Safi,
    /// Maximum number of paths the sender would like to receive.
    /// Decode ignores zero limits and keeps the first tuple per family.
    pub receive_limit: u16,
}

/// Per-family entry in the Extended Next Hop Encoding capability (RFC 8950).
///
/// Each tuple advertises that NLRI for `(nlri_afi, nlri_safi)` may use the
/// specified `next_hop_afi` in `MP_REACH_NLRI`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ExtendedNextHopFamily {
    /// AFI of the NLRI.
    pub nlri_afi: Afi,
    /// SAFI of the NLRI.
    pub nlri_safi: Safi,
    /// AFI of the next-hop encoding.
    pub next_hop_afi: Afi,
}

/// Per-AFI/SAFI entry in the Long-Lived Graceful Restart capability (RFC 9494).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LlgrFamily {
    /// Address family.
    pub afi: Afi,
    /// Sub-address family.
    pub safi: Safi,
    /// Whether the peer preserved forwarding state for this family (F bit,
    /// RFC 9494 §3.1).
    pub forwarding_preserved: bool,
    /// Long-lived stale time in seconds (24-bit, max `16_777_215` ≈ 194 days),
    /// which starts after the Graceful Restart restart time.
    pub stale_time: u32,
}

/// BGP Role (RFC 9234 §4) — the speaker's role on this eBGP session.
///
/// The numeric encoding is the 1-byte capability value carried in the
/// Role capability (code 9). The compatibility matrix
/// (Provider↔Customer, RS↔RS-Client, Peer↔Peer) is enforced by the FSM
/// negotiator, not by this codec.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
#[non_exhaustive]
pub enum BgpRole {
    /// Speaker is a transit Provider for the peer.
    Provider = 0,
    /// Speaker is a Route Server (RFC 7947).
    RouteServer = 1,
    /// Speaker is a client of a Route Server.
    RouteServerClient = 2,
    /// Speaker is a Customer of the peer.
    Customer = 3,
    /// Speaker is a lateral Peer of the peer.
    Peer = 4,
}

impl BgpRole {
    /// Create from a raw 8-bit role value. Unknown values yield `None` so
    /// the caller can preserve them via [`Capability::Unknown`].
    #[must_use]
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Provider),
            1 => Some(Self::RouteServer),
            2 => Some(Self::RouteServerClient),
            3 => Some(Self::Customer),
            4 => Some(Self::Peer),
            _ => None,
        }
    }

    /// Raw 8-bit encoding for the Role capability value field.
    #[must_use]
    pub fn to_u8(self) -> u8 {
        self as u8
    }
}

/// BGP capability as negotiated in OPEN optional parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Capability {
    /// RFC 4760: Multi-Protocol Extensions.
    MultiProtocol {
        /// Address family.
        afi: Afi,
        /// Sub-address family.
        safi: Safi,
    },
    /// RFC 8950: Extended Next Hop Encoding.
    ExtendedNextHop(Vec<ExtendedNextHopFamily>),
    /// RFC 4724: Graceful Restart.
    GracefulRestart {
        /// R-bit: the sender has restarted and its forwarding state
        /// may have been preserved.
        restart_state: bool,
        /// N-bit (RFC 8538): the sender supports Notification GR — NOTIFICATIONs
        /// trigger GR unless the notification is a Cease Hard Reset (subcode 9).
        notification: bool,
        /// Time in seconds the sender will retain stale routes (12-bit, max 4095).
        restart_time: u16,
        /// Per-AFI/SAFI forwarding state flags.
        families: Vec<GracefulRestartFamily>,
    },
    /// RFC 2918: Route Refresh.
    RouteRefresh,
    /// RFC 7313: Enhanced Route Refresh.
    EnhancedRouteRefresh,
    /// RFC 8654: Extended Messages (raise max message length to 65535).
    ExtendedMessage,
    /// Link-Local Next Hop (draft-ietf-idr-linklocal-capability-06).
    LinkLocalNextHop,
    /// RFC 9494: Long-Lived Graceful Restart.
    LongLivedGracefulRestart(Vec<LlgrFamily>),
    /// RFC 7911: Add-Path — advertise/receive multiple paths per prefix.
    AddPath(Vec<AddPathFamily>),
    /// Experimental Paths-Limit receiver preferences (capability code 76).
    PathsLimit(Vec<PathsLimitFamily>),
    /// RFC 5291: Outbound Route Filtering — per-family ORF-Type/role blocks.
    OutboundRouteFilter(Vec<crate::orf::OrfCapEntry>),
    /// RFC 6793: 4-Byte AS Number.
    FourOctetAs {
        /// The 4-byte autonomous system number.
        asn: u32,
    },
    /// RFC 9234 §4: BGP Role. The speaker's role on this eBGP session.
    Role {
        /// The role advertised by this speaker.
        role: BgpRole,
    },
    /// Unknown or unrecognized capability, preserved for re-emission.
    Unknown {
        /// Capability code.
        code: u8,
        /// Raw capability value bytes.
        data: Bytes,
    },
}

impl Capability {
    /// Decode a single capability TLV from a buffer.
    ///
    /// A known capability with an invalid value, or with no value this crate
    /// models, is returned as [`Capability::Unknown`] so it round-trips.
    /// Otherwise unrecognized family tuples are skipped.
    ///
    /// # Errors
    ///
    /// Returns [`DecodeError::MalformedOptionalParameter`] if the TLV is
    /// truncated or the claimed length exceeds the remaining bytes.
    #[expect(
        clippy::too_many_lines,
        reason = "capability decoder keeps TLV length validation and variant decoding together"
    )]
    pub fn decode(buf: &mut impl Buf) -> Result<Self, DecodeError> {
        if buf.remaining() < 2 {
            return Err(DecodeError::MalformedOptionalParameter {
                offset: 0,
                detail: "capability TLV too short".into(),
            });
        }

        let code = buf.get_u8();
        let length = buf.get_u8();

        if buf.remaining() < usize::from(length) {
            return Err(DecodeError::MalformedOptionalParameter {
                offset: 0,
                detail: format!(
                    "capability code {code} claims length {length}, \
                     but only {} bytes remain",
                    buf.remaining()
                ),
            });
        }

        match code {
            capability_code::MULTI_PROTOCOL => {
                if length != 4 {
                    // Store as unknown if length is wrong
                    let data = buf.copy_to_bytes(usize::from(length));
                    return Ok(Capability::Unknown { code, data });
                }
                let afi_raw = buf.get_u16();
                let reserved = buf.get_u8();
                let safi_raw = buf.get_u8();

                if let (Some(afi), Some(safi)) = (Afi::from_u16(afi_raw), Safi::from_u8(safi_raw)) {
                    Ok(Capability::MultiProtocol { afi, safi })
                } else {
                    // Unrecognized AFI/SAFI — store as unknown
                    let mut data = bytes::BytesMut::with_capacity(4);
                    data.put_u16(afi_raw);
                    data.put_u8(reserved);
                    data.put_u8(safi_raw);
                    Ok(Capability::Unknown {
                        code,
                        data: data.freeze(),
                    })
                }
            }
            capability_code::ROUTE_REFRESH => {
                if length != 0 {
                    let data = buf.copy_to_bytes(usize::from(length));
                    return Ok(Capability::Unknown { code, data });
                }
                Ok(Capability::RouteRefresh)
            }
            capability_code::ENHANCED_ROUTE_REFRESH => {
                if length != 0 {
                    let data = buf.copy_to_bytes(usize::from(length));
                    return Ok(Capability::Unknown { code, data });
                }
                Ok(Capability::EnhancedRouteRefresh)
            }
            capability_code::EXTENDED_NEXT_HOP => {
                // RFC 8950: repeated tuples of
                // NLRI AFI (2) | NLRI SAFI (2) | Next Hop AFI (2)
                if !usize::from(length).is_multiple_of(6) {
                    let data = buf.copy_to_bytes(usize::from(length));
                    return Ok(Capability::Unknown { code, data });
                }
                // Parse a copy so a value with no modeled tuple can stay
                // `Unknown` verbatim, as before; that keeps a decode,
                // re-encode and decode stable.
                let raw = buf.copy_to_bytes(usize::from(length));
                let mut buf = raw.clone();
                let entry_count = usize::from(length) / 6;
                let mut families = Vec::with_capacity(entry_count);
                // RFC 5492 §4: a tuple naming a family we do not model is
                // ignored on its own; the modeled tuples still negotiate.
                for _ in 0..entry_count {
                    let nlri_afi_raw = buf.get_u16();
                    let nlri_safi_field = buf.get_u16();
                    let next_hop_afi_raw = buf.get_u16();
                    let nlri_safi = u8::try_from(nlri_safi_field).ok().and_then(Safi::from_u8);
                    if let (Some(nlri_afi), Some(nlri_safi), Some(next_hop_afi)) = (
                        Afi::from_u16(nlri_afi_raw),
                        nlri_safi,
                        Afi::from_u16(next_hop_afi_raw),
                    ) {
                        families.push(ExtendedNextHopFamily {
                            nlri_afi,
                            nlri_safi,
                            next_hop_afi,
                        });
                    }
                }
                if families.is_empty() && !raw.is_empty() {
                    Ok(Capability::Unknown { code, data: raw })
                } else {
                    Ok(Capability::ExtendedNextHop(families))
                }
            }
            capability_code::LINK_LOCAL_NEXT_HOP => {
                if length != 0 {
                    let data = buf.copy_to_bytes(usize::from(length));
                    return Ok(Capability::Unknown { code, data });
                }
                Ok(Capability::LinkLocalNextHop)
            }
            capability_code::EXTENDED_MESSAGE => {
                if length != 0 {
                    let data = buf.copy_to_bytes(usize::from(length));
                    return Ok(Capability::Unknown { code, data });
                }
                Ok(Capability::ExtendedMessage)
            }
            capability_code::GRACEFUL_RESTART => {
                // Minimum 2 bytes (restart flags/time). Each family is 4 bytes.
                if length < 2 || !(length - 2).is_multiple_of(4) {
                    let data = buf.copy_to_bytes(usize::from(length));
                    return Ok(Capability::Unknown { code, data });
                }
                let flags_and_time = buf.get_u16();
                let restart_state = (flags_and_time & 0x8000) != 0;
                let notification = (flags_and_time & 0x4000) != 0;
                let restart_time = flags_and_time & 0x0FFF;
                let family_count = (length - 2) / 4;
                let mut families = Vec::with_capacity(usize::from(family_count));
                for _ in 0..family_count {
                    let afi_raw = buf.get_u16();
                    let safi_raw = buf.get_u8();
                    let flags = buf.get_u8();
                    if let (Some(afi), Some(safi)) =
                        (Afi::from_u16(afi_raw), Safi::from_u8(safi_raw))
                    {
                        families.push(GracefulRestartFamily {
                            afi,
                            safi,
                            forwarding_preserved: (flags & 0x80) != 0,
                        });
                    }
                    // Skip unrecognized AFI/SAFI entries silently
                }
                Ok(Capability::GracefulRestart {
                    restart_state,
                    notification,
                    restart_time,
                    families,
                })
            }
            capability_code::LONG_LIVED_GRACEFUL_RESTART => {
                // RFC 9494: repeated entries of AFI(2) + SAFI(1) + flags(1) + stale_time(3) = 7 bytes each
                if !usize::from(length).is_multiple_of(7) {
                    let data = buf.copy_to_bytes(usize::from(length));
                    return Ok(Capability::Unknown { code, data });
                }
                // Parse a copy so a value with no modeled tuple can stay
                // `Unknown` verbatim, as before; that keeps a decode,
                // re-encode and decode stable.
                let raw = buf.copy_to_bytes(usize::from(length));
                let mut buf = raw.clone();
                let entry_count = usize::from(length) / 7;
                let mut families = Vec::with_capacity(entry_count);
                // RFC 5492 §4: skip only the tuples for unmodeled families.
                for _ in 0..entry_count {
                    let afi_raw = buf.get_u16();
                    let safi_raw = buf.get_u8();
                    let flags = buf.get_u8();
                    // stale_time is 24-bit (3 bytes, big-endian)
                    let st_hi = buf.get_u8();
                    let st_lo = buf.get_u16();
                    let stale_time = (u32::from(st_hi) << 16) | u32::from(st_lo);
                    if let (Some(afi), Some(safi)) =
                        (Afi::from_u16(afi_raw), Safi::from_u8(safi_raw))
                    {
                        families.push(LlgrFamily {
                            afi,
                            safi,
                            forwarding_preserved: (flags & 0x80) != 0,
                            stale_time,
                        });
                    }
                }
                if families.is_empty() && !raw.is_empty() {
                    Ok(Capability::Unknown { code, data: raw })
                } else {
                    Ok(Capability::LongLivedGracefulRestart(families))
                }
            }
            capability_code::ADD_PATH => {
                // RFC 7911 §4: value is N entries of (AFI:2 + SAFI:1 + mode:1) = 4 bytes each
                if length == 0 || !usize::from(length).is_multiple_of(4) {
                    let data = buf.copy_to_bytes(usize::from(length));
                    return Ok(Capability::Unknown { code, data });
                }
                // Parse a copy so a value with no modeled tuple can stay
                // `Unknown` verbatim, as before; that keeps a decode,
                // re-encode and decode stable.
                let raw = buf.copy_to_bytes(usize::from(length));
                let mut buf = raw.clone();
                let entry_count = usize::from(length) / 4;
                let mut families = Vec::with_capacity(entry_count);
                // RFC 5492 §4 / RFC 7911: a tuple for a family we do not model,
                // or with an undefined Send/Receive value, is ignored on its
                // own. Demoting the whole capability would lose every family
                // while the peer still sends path IDs for the modeled ones.
                for _ in 0..entry_count {
                    let afi_raw = buf.get_u16();
                    let safi_raw = buf.get_u8();
                    let mode_raw = buf.get_u8();
                    if let (Some(afi), Some(safi), Some(mode)) = (
                        Afi::from_u16(afi_raw),
                        Safi::from_u8(safi_raw),
                        AddPathMode::from_u8(mode_raw),
                    ) {
                        families.push(AddPathFamily {
                            afi,
                            safi,
                            send_receive: mode,
                        });
                    }
                }
                if families.is_empty() && !raw.is_empty() {
                    Ok(Capability::Unknown { code, data: raw })
                } else {
                    Ok(Capability::AddPath(families))
                }
            }
            capability_code::PATHS_LIMIT => {
                // the draft: repeated AFI(2) + SAFI(1) + receive-limit(2) tuples.
                if !usize::from(length).is_multiple_of(5) {
                    let data = buf.copy_to_bytes(usize::from(length));
                    return Ok(Capability::Unknown { code, data });
                }
                // Parse a copy so a value with no modeled tuple can stay
                // `Unknown` verbatim, as before; that keeps a decode,
                // re-encode and decode stable.
                let raw = buf.copy_to_bytes(usize::from(length));
                let mut buf = raw.clone();
                let mut families = Vec::with_capacity(usize::from(length) / 5);
                // RFC 5492 §4: skip only the tuples for unmodeled families.
                for _ in 0..usize::from(length) / 5 {
                    let afi_raw = buf.get_u16();
                    let safi_raw = buf.get_u8();
                    let receive_limit = buf.get_u16();
                    if let (Some(afi), Some(safi)) =
                        (Afi::from_u16(afi_raw), Safi::from_u8(safi_raw))
                    {
                        // A zero limit has no meaning and is ignored by the draft.
                        if receive_limit != 0
                            && !families.iter().any(|entry: &PathsLimitFamily| {
                                entry.afi == afi && entry.safi == safi
                            })
                        {
                            families.push(PathsLimitFamily {
                                afi,
                                safi,
                                receive_limit,
                            });
                        }
                    }
                }
                if families.is_empty() && !raw.is_empty() {
                    Ok(Capability::Unknown { code, data: raw })
                } else {
                    Ok(Capability::PathsLimit(families))
                }
            }
            capability_code::OUTBOUND_ROUTE_FILTERING => {
                // RFC 5291 §5: per-family blocks. Preserve as Unknown on a
                // structural error or when no block is modeled; a block for
                // an unmodeled AFI/SAFI is skipped on its own (RFC 5492 §4).
                let raw = buf.copy_to_bytes(usize::from(length));
                match crate::orf::decode_capability_value(&raw) {
                    Some(entries) if !entries.is_empty() => {
                        Ok(Capability::OutboundRouteFilter(entries))
                    }
                    _ => Ok(Capability::Unknown { code, data: raw }),
                }
            }
            capability_code::FOUR_OCTET_AS => {
                if length != 4 {
                    let data = buf.copy_to_bytes(usize::from(length));
                    return Ok(Capability::Unknown { code, data });
                }
                let asn = buf.get_u32();
                Ok(Capability::FourOctetAs { asn })
            }
            capability_code::BGP_ROLE => {
                // RFC 9234 §4.1: Length = 1, value ∈ {0..=4}. Anything else
                // is preserved as Unknown with the raw bytes, never dropped.
                // rustbgpd-fsm treats such a capability as a received Role
                // that matches no Table 2 pair (NOTIFICATION 2/11 when a
                // local Role is configured) and compares its bytes in the
                // multiple-Role check.
                if length != 1 {
                    let data = buf.copy_to_bytes(usize::from(length));
                    return Ok(Capability::Unknown { code, data });
                }
                let role_byte = buf.get_u8();
                if let Some(role) = BgpRole::from_u8(role_byte) {
                    Ok(Capability::Role { role })
                } else {
                    let data = Bytes::copy_from_slice(&[role_byte]);
                    Ok(Capability::Unknown { code, data })
                }
            }
            _ => {
                let data = buf.copy_to_bytes(usize::from(length));
                Ok(Capability::Unknown { code, data })
            }
        }
    }

    /// Encode a single capability TLV into a buffer.
    ///
    /// # Errors
    ///
    /// Returns [`EncodeError::ValueOutOfRange`] if the encoded value exceeds
    /// the 255-byte single-octet length limit, if a Graceful Restart restart
    /// time exceeds 4095, if an LLGR stale time exceeds 24 bits, or if an
    /// Outbound Route Filtering capability has no blocks.
    #[expect(
        clippy::too_many_lines,
        reason = "Capability encode keeps all TLV variants in one exhaustive wire encoder"
    )]
    pub fn encode(&self, buf: &mut impl BufMut) -> Result<(), EncodeError> {
        match self {
            Capability::MultiProtocol { afi, safi } => {
                buf.put_u8(capability_code::MULTI_PROTOCOL);
                buf.put_u8(4); // length
                buf.put_u16(*afi as u16);
                buf.put_u8(0); // reserved
                buf.put_u8(*safi as u8);
            }
            Capability::RouteRefresh => {
                buf.put_u8(capability_code::ROUTE_REFRESH);
                buf.put_u8(0); // zero-length value
            }
            Capability::EnhancedRouteRefresh => {
                buf.put_u8(capability_code::ENHANCED_ROUTE_REFRESH);
                buf.put_u8(0); // zero-length value
            }
            Capability::ExtendedNextHop(families) => {
                let value_len = families.len() * 6;
                if value_len > 255 {
                    return Err(EncodeError::ValueOutOfRange {
                        field: "extended_next_hop_capability_length",
                        value: value_len.to_string(),
                    });
                }
                buf.put_u8(capability_code::EXTENDED_NEXT_HOP);
                #[expect(
                    clippy::cast_possible_truncation,
                    reason = "codec bounds or masks the value before narrowing to the protocol field width"
                )]
                buf.put_u8(value_len as u8);
                for fam in families {
                    buf.put_u16(fam.nlri_afi as u16);
                    buf.put_u16(u16::from(fam.nlri_safi as u8));
                    buf.put_u16(fam.next_hop_afi as u16);
                }
            }
            Capability::LinkLocalNextHop => {
                buf.put_u8(capability_code::LINK_LOCAL_NEXT_HOP);
                buf.put_u8(0);
            }
            Capability::ExtendedMessage => {
                buf.put_u8(capability_code::EXTENDED_MESSAGE);
                buf.put_u8(0); // zero-length value
            }
            Capability::GracefulRestart {
                restart_state,
                notification,
                restart_time,
                families,
            } => {
                let value_len = 2 + families.len() * 4;
                if value_len > 255 {
                    return Err(EncodeError::ValueOutOfRange {
                        field: "graceful_restart_capability_length",
                        value: value_len.to_string(),
                    });
                }
                if *restart_time > 4095 {
                    return Err(EncodeError::ValueOutOfRange {
                        field: "graceful_restart_time",
                        value: restart_time.to_string(),
                    });
                }
                buf.put_u8(capability_code::GRACEFUL_RESTART);
                #[expect(
                    clippy::cast_possible_truncation,
                    reason = "codec bounds or masks the value before narrowing to the protocol field width"
                )]
                buf.put_u8(value_len as u8);
                let mut flags_and_time = *restart_time;
                if *restart_state {
                    flags_and_time |= 0x8000;
                }
                if *notification {
                    flags_and_time |= 0x4000;
                }
                buf.put_u16(flags_and_time);
                for fam in families {
                    buf.put_u16(fam.afi as u16);
                    buf.put_u8(fam.safi as u8);
                    buf.put_u8(if fam.forwarding_preserved { 0x80 } else { 0 });
                }
            }
            Capability::LongLivedGracefulRestart(families) => {
                let value_len = families.len() * 7;
                if value_len > 255 {
                    return Err(EncodeError::ValueOutOfRange {
                        field: "llgr_capability_length",
                        value: value_len.to_string(),
                    });
                }
                // stale_time is a 24-bit field (RFC 9494 §7.2): refuse a
                // value that does not fit instead of writing its low bytes.
                if let Some(fam) = families.iter().find(|fam| fam.stale_time > 0xFF_FFFF) {
                    return Err(EncodeError::ValueOutOfRange {
                        field: "llgr_stale_time",
                        value: fam.stale_time.to_string(),
                    });
                }
                buf.put_u8(capability_code::LONG_LIVED_GRACEFUL_RESTART);
                #[expect(
                    clippy::cast_possible_truncation,
                    reason = "codec bounds or masks the value before narrowing to the protocol field width"
                )]
                buf.put_u8(value_len as u8);
                for fam in families {
                    buf.put_u16(fam.afi as u16);
                    buf.put_u8(fam.safi as u8);
                    buf.put_u8(if fam.forwarding_preserved { 0x80 } else { 0 });
                    // stale_time is 24-bit (3 bytes, big-endian), bounded
                    // above so the shift fits one byte.
                    #[expect(
                        clippy::cast_possible_truncation,
                        reason = "codec rejects stale_time above 24 bits before this narrowing"
                    )]
                    buf.put_u8((fam.stale_time >> 16) as u8);
                    buf.put_u16((fam.stale_time & 0xFFFF) as u16);
                }
            }
            Capability::AddPath(families) => {
                let value_len = families.len() * 4;
                if value_len > 255 {
                    return Err(EncodeError::ValueOutOfRange {
                        field: "add_path_capability_length",
                        value: value_len.to_string(),
                    });
                }
                buf.put_u8(capability_code::ADD_PATH);
                #[expect(
                    clippy::cast_possible_truncation,
                    reason = "codec bounds or masks the value before narrowing to the protocol field width"
                )]
                buf.put_u8(value_len as u8);
                for fam in families {
                    buf.put_u16(fam.afi as u16);
                    buf.put_u8(fam.safi as u8);
                    buf.put_u8(fam.send_receive as u8);
                }
            }
            Capability::PathsLimit(families) => {
                let value_len = families.len() * 5;
                if value_len > 255 {
                    return Err(EncodeError::ValueOutOfRange {
                        field: "paths_limit_capability_length",
                        value: value_len.to_string(),
                    });
                }
                buf.put_u8(capability_code::PATHS_LIMIT);
                #[expect(
                    clippy::cast_possible_truncation,
                    reason = "value_len is checked against the u8 maximum above"
                )]
                buf.put_u8(value_len as u8);
                for fam in families {
                    buf.put_u16(fam.afi as u16);
                    buf.put_u8(fam.safi as u8);
                    buf.put_u16(fam.receive_limit);
                }
            }
            Capability::OutboundRouteFilter(entries) => {
                // RFC 5291 §5: the value carries one or more blocks. An empty
                // list would encode to a zero-length value, which the decoder
                // (correctly) treats as malformed and round-trips as Unknown —
                // reject it here so encode/decode stay symmetric.
                if entries.is_empty() {
                    return Err(EncodeError::ValueOutOfRange {
                        field: "outbound_route_filter_capability_blocks",
                        value: "0".to_string(),
                    });
                }
                let value_len = crate::orf::capability_value_len(entries);
                if value_len > 255 {
                    return Err(EncodeError::ValueOutOfRange {
                        field: "outbound_route_filter_capability_length",
                        value: value_len.to_string(),
                    });
                }
                buf.put_u8(capability_code::OUTBOUND_ROUTE_FILTERING);
                #[expect(
                    clippy::cast_possible_truncation,
                    reason = "codec bounds or masks the value before narrowing to the protocol field width"
                )]
                buf.put_u8(value_len as u8);
                crate::orf::encode_capability_value(entries, buf);
            }
            Capability::FourOctetAs { asn } => {
                buf.put_u8(capability_code::FOUR_OCTET_AS);
                buf.put_u8(4); // length
                buf.put_u32(*asn);
            }
            Capability::Role { role } => {
                buf.put_u8(capability_code::BGP_ROLE);
                buf.put_u8(1); // length
                buf.put_u8(role.to_u8());
            }
            Capability::Unknown { code, data } => {
                if data.len() > 255 {
                    return Err(EncodeError::ValueOutOfRange {
                        field: "unknown_capability_length",
                        value: data.len().to_string(),
                    });
                }
                buf.put_u8(*code);
                #[expect(
                    clippy::cast_possible_truncation,
                    reason = "codec bounds or masks the value before narrowing to the protocol field width"
                )]
                buf.put_u8(data.len() as u8);
                buf.put_slice(data);
            }
        }
        Ok(())
    }

    /// Returns the capability code byte.
    #[must_use]
    pub fn code(&self) -> u8 {
        match self {
            Self::MultiProtocol { .. } => capability_code::MULTI_PROTOCOL,
            Self::RouteRefresh => capability_code::ROUTE_REFRESH,
            Self::EnhancedRouteRefresh => capability_code::ENHANCED_ROUTE_REFRESH,
            Self::ExtendedNextHop(_) => capability_code::EXTENDED_NEXT_HOP,
            Self::ExtendedMessage => capability_code::EXTENDED_MESSAGE,
            Self::LinkLocalNextHop => capability_code::LINK_LOCAL_NEXT_HOP,
            Self::LongLivedGracefulRestart(_) => capability_code::LONG_LIVED_GRACEFUL_RESTART,
            Self::AddPath(_) => capability_code::ADD_PATH,
            Self::PathsLimit(_) => capability_code::PATHS_LIMIT,
            Self::OutboundRouteFilter(_) => capability_code::OUTBOUND_ROUTE_FILTERING,
            Self::GracefulRestart { .. } => capability_code::GRACEFUL_RESTART,
            Self::FourOctetAs { .. } => capability_code::FOUR_OCTET_AS,
            Self::Role { .. } => capability_code::BGP_ROLE,
            Self::Unknown { code, .. } => *code,
        }
    }

    /// Encoded size of this capability TLV (code + length + value).
    #[must_use]
    pub fn encoded_len(&self) -> usize {
        2 + match self {
            Self::MultiProtocol { .. } | Self::FourOctetAs { .. } => 4,
            Self::RouteRefresh
            | Self::EnhancedRouteRefresh
            | Self::ExtendedMessage
            | Self::LinkLocalNextHop => 0,
            Self::Role { .. } => 1,
            Self::ExtendedNextHop(families) => families.len() * 6,
            Self::LongLivedGracefulRestart(families) => families.len() * 7,
            Self::AddPath(families) => families.len() * 4,
            Self::PathsLimit(families) => families.len() * 5,
            Self::OutboundRouteFilter(entries) => crate::orf::capability_value_len(entries),
            Self::GracefulRestart { families, .. } => 2 + families.len() * 4,
            Self::Unknown { data, .. } => data.len(),
        }
    }
}

/// Decode all optional parameters from an OPEN message body.
/// Returns capabilities found in parameter type 2 TLVs; `opt_params_len`
/// bounds the bytes read and trailing buffer bytes are left untouched.
///
/// # Errors
///
/// Returns [`DecodeError::MalformedOptionalParameter`] if any parameter TLV
/// is truncated or contains a malformed capability TLV, or
/// [`DecodeError::UnsupportedOptionalParameter`] for an unrecognized
/// Optional Parameter type.
pub fn decode_optional_parameters(
    buf: &mut impl Buf,
    opt_params_len: u8,
) -> Result<Vec<Capability>, DecodeError> {
    decode_optional_parameters_inner(buf, usize::from(opt_params_len), false)
}

/// Decode RFC 9072 extended-width OPEN Optional Parameters.
pub(crate) fn decode_extended_optional_parameters(
    buf: &mut impl Buf,
    opt_params_len: u16,
) -> Result<Vec<Capability>, DecodeError> {
    decode_optional_parameters_inner(buf, usize::from(opt_params_len), true)
}

fn decode_optional_parameters_inner(
    buf: &mut impl Buf,
    opt_params_len: usize,
    extended: bool,
) -> Result<Vec<Capability>, DecodeError> {
    let mut capabilities = Vec::new();
    let mut remaining = opt_params_len;
    let parameter_header_len = if extended { 3 } else { 2 };

    while remaining > 0 {
        let offset = opt_params_len - remaining;
        if remaining < parameter_header_len || buf.remaining() < parameter_header_len {
            return Err(DecodeError::MalformedOptionalParameter {
                offset,
                detail: "optional parameter TLV too short".into(),
            });
        }

        let param_type = buf.get_u8();
        let param_len = if extended {
            usize::from(buf.get_u16())
        } else {
            usize::from(buf.get_u8())
        };
        remaining -= parameter_header_len;

        let available = remaining.min(buf.remaining());
        if param_len > available {
            return Err(DecodeError::MalformedOptionalParameter {
                offset,
                detail: format!(
                    "parameter type {param_type} claims length {param_len}, available: {available}"
                ),
            });
        }

        if param_type == param_type::CAPABILITIES {
            // Parse capabilities from a bounded sub-buffer so a malformed
            // capability length cannot consume into the next parameter or
            // beyond the OPEN body.
            let param_bytes = buf.copy_to_bytes(param_len);
            let mut cap_buf = param_bytes;
            while cap_buf.has_remaining() {
                let cap = Capability::decode(&mut cap_buf).map_err(|mut error| {
                    if let DecodeError::MalformedOptionalParameter { offset: at, .. } = &mut error {
                        *at = offset;
                    }
                    error
                })?;
                capabilities.push(cap);
            }
        } else {
            return Err(DecodeError::UnsupportedOptionalParameter { param_type });
        }

        remaining -= param_len;
    }

    Ok(capabilities)
}

/// Encode capabilities as OPEN optional parameters (parameter type 2) using
/// the classic RFC 4271 one-octet length fields. `OpenMessage::encode`
/// selects RFC 9072 extended framing above 255 optional-parameter octets.
///
/// # Errors
///
/// Returns [`EncodeError::ValueOutOfRange`] if the capabilities exceed 253
/// bytes, so that they fit with the 2-byte parameter header in the one-octet
/// OPEN length, or if any individual capability is too large.
///
/// # Note
///
/// On error, partial bytes may have been written to `buf`. Callers should
/// encode into a staging buffer (as `OpenMessage::encode` does) to ensure
/// atomicity.
pub fn encode_optional_parameters(
    capabilities: &[Capability],
    buf: &mut impl BufMut,
) -> Result<(), EncodeError> {
    if capabilities.is_empty() {
        return Ok(());
    }

    // Calculate total capability TLV size
    let cap_total: usize = capabilities.iter().map(Capability::encoded_len).sum();

    // The OPEN length octet also covers this parameter's 2-byte header.
    if cap_total + 2 > 255 {
        return Err(EncodeError::ValueOutOfRange {
            field: "capabilities_parameter_length",
            value: cap_total.to_string(),
        });
    }

    // Parameter type 2 header
    buf.put_u8(param_type::CAPABILITIES);
    #[expect(
        clippy::cast_possible_truncation,
        reason = "codec bounds or masks the value before narrowing to the protocol field width"
    )]
    buf.put_u8(cap_total as u8);

    for cap in capabilities {
        cap.encode(buf)?;
    }
    Ok(())
}

/// Encode capabilities in an RFC 9072 extended-width Optional Parameter.
pub(crate) fn encode_extended_optional_parameters(
    capabilities: &[Capability],
    buf: &mut impl BufMut,
) -> Result<(), EncodeError> {
    if capabilities.is_empty() {
        return Ok(());
    }

    let cap_total: usize = capabilities.iter().map(Capability::encoded_len).sum();
    let cap_total = u16::try_from(cap_total).map_err(|_| EncodeError::ValueOutOfRange {
        field: "capabilities_parameter_length",
        value: cap_total.to_string(),
    })?;

    buf.put_u8(param_type::CAPABILITIES);
    buf.put_u16(cap_total);
    for cap in capabilities {
        cap.encode(buf)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configured_family_labels_round_trip_canonically() {
        for &(label, afi, safi) in CONFIGURED_FAMILIES {
            assert_eq!(parse_family(label), Some((afi, safi)), "label {label}");
            assert_eq!(family_label(afi, safi), Some(label), "label {label}");
        }
    }

    #[test]
    fn configured_family_labels_reject_retired_bgpls_spellings() {
        assert_eq!(parse_family("bgpls"), None);
        assert_eq!(parse_family("bgpls_vpn"), None);
        assert_eq!(family_label(Afi::BgpLs, Safi::BgpLs), Some("linkstate"));
        assert_eq!(
            family_label(Afi::BgpLs, Safi::BgpLsVpn),
            Some("linkstate_vpn")
        );
        assert_eq!(family_label(Afi::Ipv4, Safi::Evpn), None);
        assert_eq!(family_label(Afi::Ipv4, Safi::Multicast), None);
    }

    #[test]
    fn decode_multi_protocol_ipv4_unicast() {
        let data: &[u8] = &[1, 4, 0, 1, 0, 1]; // code=1, len=4, AFI=1, res=0, SAFI=1
        let mut buf = Bytes::copy_from_slice(data);
        let cap = Capability::decode(&mut buf).unwrap();
        assert_eq!(
            cap,
            Capability::MultiProtocol {
                afi: Afi::Ipv4,
                safi: Safi::Unicast
            }
        );
    }

    #[test]
    fn decode_four_octet_as() {
        let data: &[u8] = &[65, 4, 0, 0, 0xFD, 0xE8]; // code=65, len=4, ASN=65000
        let mut buf = Bytes::copy_from_slice(data);
        let cap = Capability::decode(&mut buf).unwrap();
        assert_eq!(cap, Capability::FourOctetAs { asn: 65000 });
    }

    #[test]
    fn decode_unknown_capability_preserved() {
        let data: &[u8] = &[99, 3, 0xAA, 0xBB, 0xCC]; // code=99, len=3
        let mut buf = Bytes::copy_from_slice(data);
        let cap = Capability::decode(&mut buf).unwrap();
        match cap {
            Capability::Unknown { code, data } => {
                assert_eq!(code, 99);
                assert_eq!(data.as_ref(), &[0xAA, 0xBB, 0xCC]);
            }
            _ => panic!("expected Unknown"),
        }
    }

    #[test]
    fn unrecognized_afi_safi_stored_as_unknown() {
        let data: &[u8] = &[1, 4, 0, 99, 7, 1]; // code=1, len=4, AFI=99 (unknown)
        let mut buf = Bytes::copy_from_slice(data);
        let cap = Capability::decode(&mut buf).unwrap();
        assert!(matches!(cap, Capability::Unknown { code: 1, .. }));
        let mut encoded = bytes::BytesMut::new();
        cap.encode(&mut encoded).unwrap();
        assert_eq!(encoded.as_ref(), data);
    }

    #[test]
    fn roundtrip_multi_protocol() {
        let original = Capability::MultiProtocol {
            afi: Afi::Ipv6,
            safi: Safi::Unicast,
        };
        let mut encoded = bytes::BytesMut::with_capacity(6);
        original.encode(&mut encoded).unwrap();
        let mut buf = encoded.freeze();
        let decoded = Capability::decode(&mut buf).unwrap();
        assert_eq!(original, decoded);
    }

    #[test]
    fn roundtrip_four_octet_as() {
        let original = Capability::FourOctetAs { asn: 4_200_000_000 };
        let mut encoded = bytes::BytesMut::with_capacity(6);
        original.encode(&mut encoded).unwrap();
        let mut buf = encoded.freeze();
        let decoded = Capability::decode(&mut buf).unwrap();
        assert_eq!(original, decoded);
    }

    #[test]
    fn roundtrip_unknown() {
        let original = Capability::Unknown {
            code: 42,
            data: Bytes::from_static(&[1, 2, 3]),
        };
        let mut encoded = bytes::BytesMut::with_capacity(5);
        original.encode(&mut encoded).unwrap();
        let mut buf = encoded.freeze();
        let decoded = Capability::decode(&mut buf).unwrap();
        assert_eq!(original, decoded);
    }

    #[test]
    fn capabilities_in_separate_optional_parameters_are_combined() {
        // RFC 5492 §4 permits multiple type-2 parameters in the same OPEN.
        let mut buf = bytes::Bytes::from_static(&[
            2, 2, 2, 0, // Route Refresh
            2, 6, 65, 4, 0, 0, 0xfd, 0xe9, // Four-Octet AS
        ]);
        let caps = decode_optional_parameters(&mut buf, 12).unwrap();
        assert_eq!(
            caps,
            [
                Capability::RouteRefresh,
                Capability::FourOctetAs { asn: 65001 }
            ]
        );
    }

    #[test]
    fn decode_optional_params_multiple_caps() {
        // Parameter type=2, length=12, containing two capabilities
        let mut data = bytes::BytesMut::new();
        data.put_u8(2); // param type = capabilities
        data.put_u8(12); // param length
        // Cap 1: MultiProtocol IPv4 Unicast
        data.put_u8(1);
        data.put_u8(4);
        data.put_u16(1); // AFI IPv4
        data.put_u8(0);
        data.put_u8(1); // SAFI Unicast
        // Cap 2: FourOctetAs 65001
        data.put_u8(65);
        data.put_u8(4);
        data.put_u32(65001);

        let mut buf = data.freeze();
        let caps = decode_optional_parameters(&mut buf, 14).unwrap();
        assert_eq!(caps.len(), 2);
        assert_eq!(
            caps[0],
            Capability::MultiProtocol {
                afi: Afi::Ipv4,
                safi: Safi::Unicast
            }
        );
        assert_eq!(caps[1], Capability::FourOctetAs { asn: 65001 });
    }

    #[test]
    fn decode_empty_optional_params() {
        let mut buf = Bytes::new();
        let caps = decode_optional_parameters(&mut buf, 0).unwrap();
        assert_eq!(caps.len(), 0);
    }

    #[test]
    fn malformed_parameters_identify_the_enclosing_tlv_and_available_bytes() {
        let mut nested: &[u8] = &[2, 2, 2, 0, 2, 2, 65, 1];
        assert_eq!(
            decode_optional_parameters(&mut nested, 8),
            Err(DecodeError::MalformedOptionalParameter {
                offset: 4,
                detail: "capability code 65 claims length 1, but only 0 bytes remain".into(),
            })
        );
        for (mut input, declared) in [
            (&[2, 2, 2, 0, 2, 5, 0][..], 11),
            (&[2, 2, 2, 0, 2, 5, 0, 1, 2, 3, 4][..], 7),
        ] {
            assert_eq!(
                decode_optional_parameters(&mut input, declared),
                Err(DecodeError::MalformedOptionalParameter {
                    offset: 4,
                    detail: "parameter type 2 claims length 5, available: 1".into(),
                })
            );
        }
    }

    #[test]
    fn optional_parameter_errors_respect_both_length_bounds() {
        // A complete TLV in the buffer can cross the declared OPEN boundary,
        // and the buffer can end before the declared header or value does.
        for (mut bytes, declared, expected_offset) in [
            (&[2, 2, 2, 0, 2, 0][..], 5, 4),
            (&[2, 2, 2, 0, 2][..], 6, 4),
            (&[2, 2, 2, 0][..], 3, 0),
            (&[2, 2, 2][..], 4, 0),
        ] {
            assert!(matches!(
                decode_optional_parameters(&mut bytes, declared),
                Err(DecodeError::MalformedOptionalParameter { offset, .. })
                    if offset == expected_offset
            ));
        }
    }

    #[test]
    fn reject_truncated_capability() {
        let data: &[u8] = &[65, 4, 0, 0]; // FourOctetAs but only 2 bytes of value
        let mut buf = Bytes::copy_from_slice(data);
        assert!(Capability::decode(&mut buf).is_err());
    }

    #[test]
    fn decode_graceful_restart_with_families() {
        // code=64, len=10 (2 + 2*4), flags=0x80 (R-bit) | time=120
        // Family 1: IPv4/Unicast, forwarding preserved
        // Family 2: IPv6/Unicast, forwarding not preserved
        let mut data = bytes::BytesMut::new();
        data.put_u8(64); // code
        data.put_u8(10); // length: 2 + 2*4
        data.put_u16(0x8078); // R-bit set, restart_time=120
        data.put_u16(1); // AFI IPv4
        data.put_u8(1); // SAFI Unicast
        data.put_u8(0x80); // forwarding preserved
        data.put_u16(2); // AFI IPv6
        data.put_u8(1); // SAFI Unicast
        data.put_u8(0x00); // forwarding not preserved

        let mut buf = data.freeze();
        let cap = Capability::decode(&mut buf).unwrap();
        assert_eq!(
            cap,
            Capability::GracefulRestart {
                restart_state: true,
                notification: false,
                restart_time: 120,
                families: vec![
                    GracefulRestartFamily {
                        afi: Afi::Ipv4,
                        safi: Safi::Unicast,
                        forwarding_preserved: true,
                    },
                    GracefulRestartFamily {
                        afi: Afi::Ipv6,
                        safi: Safi::Unicast,
                        forwarding_preserved: false,
                    },
                ],
            }
        );
    }

    #[test]
    fn decode_graceful_restart_no_r_bit() {
        let mut data = bytes::BytesMut::new();
        data.put_u8(64);
        data.put_u8(6); // 2 + 1*4
        data.put_u16(0x005A); // R-bit clear, restart_time=90
        data.put_u16(1); // AFI IPv4
        data.put_u8(1); // SAFI Unicast
        data.put_u8(0x00); // forwarding not preserved

        let mut buf = data.freeze();
        let cap = Capability::decode(&mut buf).unwrap();
        assert_eq!(
            cap,
            Capability::GracefulRestart {
                restart_state: false,
                notification: false,
                restart_time: 90,
                families: vec![GracefulRestartFamily {
                    afi: Afi::Ipv4,
                    safi: Safi::Unicast,
                    forwarding_preserved: false,
                }],
            }
        );
    }

    #[test]
    fn decode_graceful_restart_empty_families() {
        let mut data = bytes::BytesMut::new();
        data.put_u8(64);
        data.put_u8(2); // just the flags/time, no families
        data.put_u16(0x003C); // time=60

        let mut buf = data.freeze();
        let cap = Capability::decode(&mut buf).unwrap();
        assert_eq!(
            cap,
            Capability::GracefulRestart {
                restart_state: false,
                notification: false,
                restart_time: 60,
                families: vec![],
            }
        );
    }

    #[test]
    fn graceful_restart_largest_whole_family_list() {
        // Two header octets and 63 four-octet tuples fit the u8 value length.
        let mut data = bytes::BytesMut::from(&[64, 254, 0, 60][..]);
        for _ in 0..63 {
            data.extend_from_slice(&[0, 1, 1, 0x80]);
        }
        let cap = Capability::decode(&mut data.freeze()).unwrap();
        assert!(matches!(
            cap,
            Capability::GracefulRestart { restart_time: 60, families, .. }
                if families.len() == 63 && families.iter().all(|f| f.forwarding_preserved)
        ));
    }

    #[test]
    fn roundtrip_graceful_restart() {
        let original = Capability::GracefulRestart {
            restart_state: true,
            notification: false,
            restart_time: 120,
            families: vec![
                GracefulRestartFamily {
                    afi: Afi::Ipv4,
                    safi: Safi::Unicast,
                    forwarding_preserved: true,
                },
                GracefulRestartFamily {
                    afi: Afi::Ipv6,
                    safi: Safi::Unicast,
                    forwarding_preserved: false,
                },
            ],
        };
        let mut encoded = bytes::BytesMut::with_capacity(12);
        original.encode(&mut encoded).unwrap();
        let mut buf = encoded.freeze();
        let decoded = Capability::decode(&mut buf).unwrap();
        assert_eq!(original, decoded);
    }

    #[test]
    fn graceful_restart_encoded_len() {
        let cap = Capability::GracefulRestart {
            restart_state: false,
            notification: false,
            restart_time: 120,
            families: vec![GracefulRestartFamily {
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
                forwarding_preserved: true,
            }],
        };
        // code(1) + length(1) + flags_time(2) + 1 family(4) = 8
        assert_eq!(cap.encoded_len(), 8);
    }

    #[test]
    fn graceful_restart_code() {
        let cap = Capability::GracefulRestart {
            restart_state: false,
            notification: false,
            restart_time: 0,
            families: vec![],
        };
        assert_eq!(cap.code(), 64);
    }

    #[test]
    fn graceful_restart_bad_length_stored_as_unknown() {
        // Length 3 is invalid (not 2 + N*4)
        let data: &[u8] = &[64, 3, 0x00, 0x3C, 0xFF];
        let mut buf = Bytes::copy_from_slice(data);
        let cap = Capability::decode(&mut buf).unwrap();
        assert!(matches!(cap, Capability::Unknown { code: 64, .. }));
    }

    #[test]
    fn encode_rejects_oversized_gr_families() {
        // 64 families → value_len = 2 + 64*4 = 258, exceeds u8
        let families: Vec<GracefulRestartFamily> = (0..64)
            .map(|_| GracefulRestartFamily {
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
                forwarding_preserved: false,
            })
            .collect();
        let cap = Capability::GracefulRestart {
            restart_state: false,
            notification: false,
            restart_time: 120,
            families,
        };
        let mut buf = bytes::BytesMut::new();
        assert!(cap.encode(&mut buf).is_err());
    }

    #[test]
    fn encode_rejects_oversized_unknown_data() {
        let cap = Capability::Unknown {
            code: 99,
            data: Bytes::from(vec![0u8; 256]),
        };
        let mut buf = bytes::BytesMut::new();
        assert!(cap.encode(&mut buf).is_err());
    }

    #[test]
    fn encode_optional_params_rejects_overflow() {
        // Total capabilities exceeding 255 bytes
        let caps: Vec<Capability> = (0..50)
            .map(|_| Capability::Unknown {
                code: 99,
                data: Bytes::from(vec![0u8; 5]),
            })
            .collect();
        // 50 caps * 7 bytes each = 350 > 255
        let mut buf = bytes::BytesMut::new();
        assert!(encode_optional_parameters(&caps, &mut buf).is_err());
    }

    #[test]
    fn encode_optional_params_counts_the_parameter_header() {
        // The OPEN length octet also covers the 2-byte parameter header.
        for (value_len, accepted) in [(251, true), (252, false), (253, false)] {
            let caps = [Capability::Unknown {
                code: 99,
                data: Bytes::from(vec![0u8; value_len]),
            }];
            let mut buf = bytes::BytesMut::new();
            let result = encode_optional_parameters(&caps, &mut buf);
            assert_eq!(result.is_ok(), accepted, "value length {value_len}");
            assert_eq!(buf.len(), if accepted { 255 } else { 0 });
        }
    }

    #[test]
    fn encode_rejects_restart_time_over_4095() {
        let cap = Capability::GracefulRestart {
            restart_state: false,
            notification: false,
            restart_time: 4096,
            families: vec![],
        };
        let mut buf = bytes::BytesMut::new();
        assert!(cap.encode(&mut buf).is_err());
    }

    #[test]
    fn encode_accepts_restart_time_at_4095() {
        let cap = Capability::GracefulRestart {
            restart_state: false,
            notification: false,
            restart_time: 4095,
            families: vec![],
        };
        let mut buf = bytes::BytesMut::new();
        assert!(cap.encode(&mut buf).is_ok());
    }

    #[test]
    fn rfc_rule_gr_and_llgr_reserved_flags() {
        for (forwarding_preserved, flag) in [(false, 0), (true, 0x80)] {
            let gr = GracefulRestartFamily {
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
                forwarding_preserved,
            };
            let llgr = Capability::LongLivedGracefulRestart(vec![LlgrFamily {
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
                forwarding_preserved,
                stale_time: 0x0001_0203,
            }]);
            let mut encoded = bytes::BytesMut::new();
            Capability::GracefulRestart {
                restart_state: true,
                notification: true,
                restart_time: 4095,
                families: vec![gr],
            }
            .encode(&mut encoded)
            .unwrap();
            llgr.encode(&mut encoded).unwrap();
            assert_eq!(
                &encoded[..],
                &[
                    64, 6, 0xcf, 0xff, 0, 1, 1, flag, 71, 7, 0, 1, 1, flag, 1, 2, 3
                ]
            );

            let dirty = flag | 0x7f;
            let mut input = Bytes::from(vec![64, 6, 0x30, 120, 0, 1, 1, dirty]);
            assert_eq!(
                Capability::decode(&mut input).unwrap(),
                Capability::GracefulRestart {
                    restart_state: false,
                    notification: false,
                    restart_time: 120,
                    families: vec![gr],
                }
            );
            let mut input = Bytes::from(vec![71, 7, 0, 1, 1, dirty, 1, 2, 3]);
            assert_eq!(Capability::decode(&mut input).unwrap(), llgr);
        }
    }

    #[test]
    fn decode_graceful_restart_n_bit() {
        let mut data = bytes::BytesMut::new();
        data.put_u8(64);
        data.put_u8(6); // 2 + 1*4
        data.put_u16(0xC078); // R-bit + N-bit set, restart_time=120
        data.put_u16(1); // AFI IPv4
        data.put_u8(1); // SAFI Unicast
        data.put_u8(0x80); // forwarding preserved

        let mut buf = data.freeze();
        let cap = Capability::decode(&mut buf).unwrap();
        assert_eq!(
            cap,
            Capability::GracefulRestart {
                restart_state: true,
                notification: true,
                restart_time: 120,
                families: vec![GracefulRestartFamily {
                    afi: Afi::Ipv4,
                    safi: Safi::Unicast,
                    forwarding_preserved: true,
                }],
            }
        );
    }

    #[test]
    fn roundtrip_graceful_restart_with_n_bit() {
        let original = Capability::GracefulRestart {
            restart_state: true,
            notification: true,
            restart_time: 120,
            families: vec![GracefulRestartFamily {
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
                forwarding_preserved: true,
            }],
        };
        let mut encoded = bytes::BytesMut::with_capacity(12);
        original.encode(&mut encoded).unwrap();
        let mut buf = encoded.freeze();
        let decoded = Capability::decode(&mut buf).unwrap();
        assert_eq!(original, decoded);
    }

    #[test]
    fn decode_capability_bounded_to_parameter_slice() {
        // Build optional parameters where the capability inside claims a
        // length that would overrun the parameter boundary.
        // Parameter: type=2, len=4 (only 4 bytes of capability data)
        // Capability inside: code=65 (FourOctetAs), len=8 (claims 8 but only 2 available)
        // Followed by: a valid second parameter that should not be consumed.
        let mut data = bytes::BytesMut::new();
        // Parameter 1: capabilities, len=4
        data.put_u8(2); // param type = capabilities
        data.put_u8(4); // param len = 4 bytes
        // Capability: code=65, len=8 (overflows the 4-byte parameter)
        data.put_u8(65);
        data.put_u8(8); // claims 8 bytes but only 2 remain in parameter
        data.put_u16(0xBEEF); // 2 bytes of data
        // Parameter 2: unknown type, should be untouched
        data.put_u8(99); // param type = unknown
        data.put_u8(2); // param len = 2
        data.put_u16(0xCAFE);

        let mut buf = data.freeze();
        // Should fail because the capability overflows the parameter slice
        // Total is 8 bytes: param1(2+4) + param2(2+2) but we pass the full
        // length so the outer parser sees both parameters.
        let result = decode_optional_parameters(&mut buf, 8);
        assert!(result.is_err());
    }

    #[test]
    fn link_local_next_hop_roundtrip_and_invalid_lengths() {
        let cap = Capability::LinkLocalNextHop;
        let mut encoded = bytes::BytesMut::new();
        cap.encode(&mut encoded).unwrap();
        assert_eq!(&encoded[..], &[77, 0]);
        assert_eq!(cap.code(), 77);
        assert_eq!(cap.encoded_len(), 2);
        assert_eq!(Capability::decode(&mut encoded.freeze()).unwrap(), cap);
        // Invalid known capabilities are ignored/preserved under RFC 5492.
        for length in [1u8, 2, 255] {
            let mut raw = vec![77, length];
            raw.resize(usize::from(length) + 2, 0xff);
            assert!(matches!(
                Capability::decode(&mut Bytes::from(raw)).unwrap(),
                Capability::Unknown { code: 77, .. }
            ));
        }
        assert!(Capability::decode(&mut Bytes::from_static(&[77, 1])).is_err());
    }

    #[test]
    fn decode_extended_message() {
        let data: &[u8] = &[6, 0]; // code=6, len=0
        let mut buf = Bytes::copy_from_slice(data);
        let cap = Capability::decode(&mut buf).unwrap();
        assert_eq!(cap, Capability::ExtendedMessage);
    }

    #[test]
    fn roundtrip_extended_message() {
        let original = Capability::ExtendedMessage;
        let mut encoded = bytes::BytesMut::with_capacity(2);
        original.encode(&mut encoded).unwrap();
        let mut buf = encoded.freeze();
        let decoded = Capability::decode(&mut buf).unwrap();
        assert_eq!(original, decoded);
    }

    #[test]
    fn extended_message_code_and_len() {
        let cap = Capability::ExtendedMessage;
        assert_eq!(cap.code(), 6);
        assert_eq!(cap.encoded_len(), 2);
    }

    #[test]
    fn extended_message_bad_length_stored_as_unknown() {
        let data: &[u8] = &[6, 1, 0xFF]; // code=6, len=1 (should be 0)
        let mut buf = Bytes::copy_from_slice(data);
        let cap = Capability::decode(&mut buf).unwrap();
        assert!(matches!(cap, Capability::Unknown { code: 6, .. }));
    }

    // --- Extended Next Hop capability tests ---

    #[test]
    fn decode_extended_nexthop_single_family() {
        // code=5, len=6,
        // NLRI AFI=1 (IPv4), NLRI SAFI=1 (Unicast), NH AFI=2 (IPv6)
        let data: &[u8] = &[5, 6, 0, 1, 0, 1, 0, 2];
        let mut buf = Bytes::copy_from_slice(data);
        let cap = Capability::decode(&mut buf).unwrap();
        assert_eq!(
            cap,
            Capability::ExtendedNextHop(vec![ExtendedNextHopFamily {
                nlri_afi: Afi::Ipv4,
                nlri_safi: Safi::Unicast,
                next_hop_afi: Afi::Ipv6,
            }])
        );
    }

    #[test]
    fn roundtrip_extended_nexthop() {
        let original = Capability::ExtendedNextHop(vec![ExtendedNextHopFamily {
            nlri_afi: Afi::Ipv4,
            nlri_safi: Safi::Unicast,
            next_hop_afi: Afi::Ipv6,
        }]);
        let mut encoded = bytes::BytesMut::with_capacity(8);
        original.encode(&mut encoded).unwrap();
        let mut buf = encoded.freeze();
        let decoded = Capability::decode(&mut buf).unwrap();
        assert_eq!(original, decoded);
    }

    #[test]
    fn extended_nexthop_bad_length_stored_as_unknown() {
        // code=5, len=4 (must be multiple of 6)
        let data: &[u8] = &[5, 4, 0, 1, 0, 1];
        let mut buf = Bytes::copy_from_slice(data);
        let cap = Capability::decode(&mut buf).unwrap();
        assert!(matches!(cap, Capability::Unknown { code: 5, .. }));
    }

    // --- Add-Path capability tests ---

    #[test]
    fn decode_add_path_single_family() {
        // code=69, len=4, AFI=1(IPv4), SAFI=1(Unicast), mode=3(Both)
        let data: &[u8] = &[69, 4, 0, 1, 1, 3];
        let mut buf = Bytes::copy_from_slice(data);
        let cap = Capability::decode(&mut buf).unwrap();
        assert_eq!(
            cap,
            Capability::AddPath(vec![AddPathFamily {
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
                send_receive: AddPathMode::Both,
            }])
        );
    }

    #[test]
    fn decode_add_path_multiple_families() {
        let mut data = bytes::BytesMut::new();
        data.put_u8(69); // code
        data.put_u8(8); // len = 2 * 4
        data.put_u16(1); // AFI IPv4
        data.put_u8(1); // SAFI Unicast
        data.put_u8(1); // Receive
        data.put_u16(2); // AFI IPv6
        data.put_u8(1); // SAFI Unicast
        data.put_u8(2); // Send

        let mut buf = data.freeze();
        let cap = Capability::decode(&mut buf).unwrap();
        assert_eq!(
            cap,
            Capability::AddPath(vec![
                AddPathFamily {
                    afi: Afi::Ipv4,
                    safi: Safi::Unicast,
                    send_receive: AddPathMode::Receive,
                },
                AddPathFamily {
                    afi: Afi::Ipv6,
                    safi: Safi::Unicast,
                    send_receive: AddPathMode::Send,
                },
            ])
        );
    }

    #[test]
    fn roundtrip_add_path() {
        let original = Capability::AddPath(vec![
            AddPathFamily {
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
                send_receive: AddPathMode::Both,
            },
            AddPathFamily {
                afi: Afi::Ipv6,
                safi: Safi::Unicast,
                send_receive: AddPathMode::Receive,
            },
        ]);
        let mut encoded = bytes::BytesMut::with_capacity(10);
        original.encode(&mut encoded).unwrap();
        let mut buf = encoded.freeze();
        let decoded = Capability::decode(&mut buf).unwrap();
        assert_eq!(original, decoded);
    }

    #[test]
    fn add_path_code_and_len() {
        let cap = Capability::AddPath(vec![AddPathFamily {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            send_receive: AddPathMode::Receive,
        }]);
        assert_eq!(cap.code(), 69);
        // code(1) + length(1) + 1 family(4) = 6
        assert_eq!(cap.encoded_len(), 6);
    }

    #[test]
    fn add_path_bad_length_stored_as_unknown() {
        // code=69, len=3 (not multiple of 4)
        let data: &[u8] = &[69, 3, 0, 1, 1];
        let mut buf = Bytes::copy_from_slice(data);
        let cap = Capability::decode(&mut buf).unwrap();
        assert!(matches!(cap, Capability::Unknown { code: 69, .. }));
    }

    #[test]
    fn add_path_zero_length_stored_as_unknown() {
        // code=69, len=0
        let data: &[u8] = &[69, 0];
        let mut buf = Bytes::copy_from_slice(data);
        let cap = Capability::decode(&mut buf).unwrap();
        assert!(matches!(cap, Capability::Unknown { code: 69, .. }));
    }

    #[test]
    fn llgr_stale_time_above_24_bits_is_refused() {
        // 0x0100_0000 is one past the 24-bit field; the low bytes would
        // decode as LLST 0, so the encoder refuses it.
        let cap = Capability::LongLivedGracefulRestart(vec![LlgrFamily {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            forwarding_preserved: false,
            stale_time: 0x0100_0000,
        }]);
        let mut buf = bytes::BytesMut::new();
        let err = cap.encode(&mut buf).unwrap_err();
        match err {
            EncodeError::ValueOutOfRange { field, value } => {
                assert_eq!(field, "llgr_stale_time");
                assert_eq!(value, "16777216");
            }
            other => panic!("expected ValueOutOfRange, got {other:?}"),
        }
        assert!(
            buf.is_empty(),
            "nothing is written for a refused capability"
        );
    }

    #[test]
    fn llgr_stale_time_at_the_24_bit_maximum_roundtrips() {
        let cap = Capability::LongLivedGracefulRestart(vec![LlgrFamily {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            forwarding_preserved: false,
            stale_time: 0xFF_FFFF,
        }]);
        let mut buf = bytes::BytesMut::new();
        cap.encode(&mut buf).unwrap();
        let mut frozen = buf.freeze();
        match Capability::decode(&mut frozen).unwrap() {
            Capability::LongLivedGracefulRestart(fams) => {
                assert_eq!(fams.len(), 1);
                assert_eq!(fams[0].stale_time, 0xFF_FFFF);
            }
            other => panic!("expected LongLivedGracefulRestart, got {other:?}"),
        }
    }

    #[test]
    fn llgr_capability_roundtrip() {
        let families = vec![
            LlgrFamily {
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
                forwarding_preserved: true,
                stale_time: 86400,
            },
            LlgrFamily {
                afi: Afi::Ipv6,
                safi: Safi::Unicast,
                forwarding_preserved: false,
                stale_time: 3600,
            },
        ];
        let cap = Capability::LongLivedGracefulRestart(families);

        let mut buf = bytes::BytesMut::new();
        cap.encode(&mut buf).unwrap();
        let mut frozen = buf.freeze();
        let decoded = Capability::decode(&mut frozen).unwrap();

        match decoded {
            Capability::LongLivedGracefulRestart(fams) => {
                assert_eq!(fams.len(), 2);
                assert_eq!(fams[0].afi, Afi::Ipv4);
                assert_eq!(fams[0].safi, Safi::Unicast);
                assert!(fams[0].forwarding_preserved);
                assert_eq!(fams[0].stale_time, 86400);
                assert_eq!(fams[1].afi, Afi::Ipv6);
                assert_eq!(fams[1].safi, Safi::Unicast);
                assert!(!fams[1].forwarding_preserved);
                assert_eq!(fams[1].stale_time, 3600);
            }
            other => panic!("expected LongLivedGracefulRestart, got {other:?}"),
        }
    }

    #[test]
    fn llgr_capability_max_stale_time() {
        let cap = Capability::LongLivedGracefulRestart(vec![LlgrFamily {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            forwarding_preserved: false,
            stale_time: 0x00FF_FFFF, // 24-bit max
        }]);

        let mut buf = bytes::BytesMut::new();
        cap.encode(&mut buf).unwrap();
        let mut frozen = buf.freeze();
        let decoded = Capability::decode(&mut frozen).unwrap();

        match decoded {
            Capability::LongLivedGracefulRestart(fams) => {
                assert_eq!(fams[0].stale_time, 0x00FF_FFFF);
            }
            other => panic!("expected LongLivedGracefulRestart, got {other:?}"),
        }
    }

    #[test]
    fn llgr_capability_empty() {
        let cap = Capability::LongLivedGracefulRestart(vec![]);
        let mut buf = bytes::BytesMut::new();
        cap.encode(&mut buf).unwrap();
        let mut frozen = buf.freeze();
        let decoded = Capability::decode(&mut frozen).unwrap();
        assert!(matches!(
            decoded,
            Capability::LongLivedGracefulRestart(fams) if fams.is_empty()
        ));
    }

    // --- BGP Role capability (RFC 9234 §4) tests ---

    #[test]
    fn bgp_role_capability_encode_decode_roundtrip() {
        for role in [
            BgpRole::Provider,
            BgpRole::RouteServer,
            BgpRole::RouteServerClient,
            BgpRole::Customer,
            BgpRole::Peer,
        ] {
            let original = Capability::Role { role };
            let mut buf = bytes::BytesMut::new();
            original.encode(&mut buf).unwrap();
            // Wire form: code=9, len=1, value=role
            assert_eq!(buf.as_ref(), &[9, 1, role.to_u8()][..]);
            let mut frozen = buf.freeze();
            let decoded = Capability::decode(&mut frozen).unwrap();
            assert_eq!(decoded, original);
        }
    }

    #[test]
    fn bgp_role_capability_code_returns_nine() {
        assert_eq!(
            Capability::Role {
                role: BgpRole::Provider
            }
            .code(),
            9
        );
    }

    #[test]
    fn bgp_role_capability_encoded_len_is_three() {
        // 1 (code) + 1 (length) + 1 (value) = 3
        assert_eq!(
            Capability::Role {
                role: BgpRole::Customer
            }
            .encoded_len(),
            3
        );
    }

    #[test]
    fn bgp_role_capability_bad_length_stored_as_unknown() {
        // RFC 9234 §4.1: Role length is 1. Anything else round-trips as
        // Unknown with its bytes; the codec stays non-fatal and rustbgpd-fsm
        // negotiation rejects it with 2/11 when a local Role is configured.
        for (len, payload) in [
            (0u8, &[][..]),
            (2u8, &[0x00, 0x00][..]),
            (3u8, &[0x00, 0x00, 0x03][..]),
        ] {
            let mut wire = vec![9, len];
            wire.extend_from_slice(payload);
            let mut buf = Bytes::copy_from_slice(&wire);
            let cap = Capability::decode(&mut buf).unwrap();
            assert!(
                matches!(cap, Capability::Unknown { code: 9, .. }),
                "len {len}: expected Unknown, got {cap:?}"
            );
        }
    }

    #[test]
    fn bgp_role_capability_invalid_role_byte_stored_as_unknown() {
        // Role bytes 5..=255 are unassigned; preserve the offending byte as
        // Unknown. rustbgpd-fsm negotiation compares it against Table 2 (it
        // never matches) and sends NOTIFICATION 2/11 when a local Role is
        // configured.
        for invalid in [5u8, 99u8, 200u8, 255u8] {
            let wire = [9u8, 1, invalid];
            let mut buf = Bytes::copy_from_slice(&wire);
            let cap = Capability::decode(&mut buf).unwrap();
            match cap {
                Capability::Unknown { code, data } => {
                    assert_eq!(code, 9);
                    assert_eq!(data.as_ref(), &[invalid][..]);
                }
                other => panic!("invalid role byte {invalid}: expected Unknown, got {other:?}"),
            }
        }
    }

    #[test]
    fn bgp_role_from_u8_roundtrip() {
        for role in [
            BgpRole::Provider,
            BgpRole::RouteServer,
            BgpRole::RouteServerClient,
            BgpRole::Customer,
            BgpRole::Peer,
        ] {
            assert_eq!(BgpRole::from_u8(role.to_u8()), Some(role));
        }
        for invalid in [5u8, 9, 99, 255] {
            assert_eq!(BgpRole::from_u8(invalid), None);
        }
    }

    // --- Outbound Route Filtering capability (RFC 5291 §5) tests ---

    #[test]
    fn roundtrip_outbound_route_filter() {
        use crate::orf::{OrfCapEntry, OrfCapType, OrfSendReceive, OrfType};
        let original = Capability::OutboundRouteFilter(vec![OrfCapEntry {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            orf_types: vec![OrfCapType {
                orf_type: OrfType::AddressPrefix,
                send_receive: OrfSendReceive::Receive,
            }],
        }]);
        let mut encoded = bytes::BytesMut::new();
        original.encode(&mut encoded).unwrap();
        // code(1) + len(1) + AFI(2)+res(1)+SAFI(1)+count(1) + type/sr(2) = 9
        assert_eq!(encoded.len(), original.encoded_len());
        assert_eq!(original.code(), 3);
        let mut buf = encoded.freeze();
        let decoded = Capability::decode(&mut buf).unwrap();
        assert_eq!(original, decoded);
    }

    #[test]
    fn outbound_route_filter_rejects_empty_entries() {
        // An empty block list has no valid wire form (RFC 5291 §5 requires one
        // or more), and the decoder treats a zero-length value as Unknown —
        // encode must refuse it so the codec stays symmetric.
        let cap = Capability::OutboundRouteFilter(vec![]);
        let mut buf = bytes::BytesMut::new();
        assert!(cap.encode(&mut buf).is_err());
    }

    #[test]
    fn paths_limit_roundtrip_and_first_duplicate_wins() {
        let cap = Capability::PathsLimit(vec![
            PathsLimitFamily {
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
                receive_limit: 4,
            },
            PathsLimitFamily {
                afi: Afi::Ipv6,
                safi: Safi::Unicast,
                receive_limit: 8,
            },
        ]);
        let mut encoded = bytes::BytesMut::new();
        cap.encode(&mut encoded).unwrap();
        assert_eq!(encoded[0], 76);
        assert_eq!(encoded[1], 10);
        let mut buf = encoded.freeze();
        assert_eq!(Capability::decode(&mut buf).unwrap(), cap);

        let mut duplicate =
            Bytes::from_static(&[76, 15, 0, 1, 1, 0, 3, 0, 1, 1, 0, 9, 0, 2, 1, 0, 0]);
        assert_eq!(
            Capability::decode(&mut duplicate).unwrap(),
            Capability::PathsLimit(vec![PathsLimitFamily {
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
                receive_limit: 3,
            }])
        );
    }

    #[test]
    fn paths_limit_bad_length_is_preserved_and_unknown_tuple_skipped() {
        let mut empty = Bytes::from_static(&[76, 0]);
        assert_eq!(
            Capability::decode(&mut empty).unwrap(),
            Capability::PathsLimit(Vec::new())
        );

        let mut bad_length = Bytes::from_static(&[76, 4, 0, 1, 1, 0]);
        assert!(matches!(
            Capability::decode(&mut bad_length).unwrap(),
            Capability::Unknown { code: 76, .. }
        ));

        // IPv4 unicast limit 4, then AFI 99: the known tuple survives.
        let mut mixed = Bytes::from_static(&[76, 10, 0, 1, 1, 0, 4, 0, 99, 1, 0, 4]);
        assert_eq!(
            Capability::decode(&mut mixed).unwrap(),
            Capability::PathsLimit(vec![PathsLimitFamily {
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
                receive_limit: 4,
            }])
        );
    }

    /// RFC 5492 §4 / RFC 7911: an Add-Path tuple for an unmodeled family or
    /// with an undefined Send/Receive value is ignored on its own; the
    /// modeled tuples keep negotiating.
    #[test]
    fn add_path_skips_only_unmodeled_tuples() {
        // IPv4/unicast Both, AFI 99, SAFI 200, mode 0, IPv6/unicast Send.
        let mut buf = Bytes::from_static(&[
            69, 20, 0, 1, 1, 3, 0, 99, 1, 3, 0, 1, 200, 3, 0, 2, 1, 0, 0, 2, 1, 2,
        ]);
        assert_eq!(
            Capability::decode(&mut buf).unwrap(),
            Capability::AddPath(vec![
                AddPathFamily {
                    afi: Afi::Ipv4,
                    safi: Safi::Unicast,
                    send_receive: AddPathMode::Both,
                },
                AddPathFamily {
                    afi: Afi::Ipv6,
                    safi: Safi::Unicast,
                    send_receive: AddPathMode::Send,
                },
            ])
        );
        assert!(buf.is_empty(), "the whole value is consumed");
        // Only unmodeled tuples: kept verbatim as Unknown, so a re-encode
        // decodes to the same value.
        let mut only_unknown = Bytes::from_static(&[69, 4, 0, 99, 1, 3]);
        let decoded = Capability::decode(&mut only_unknown).unwrap();
        assert_eq!(
            decoded,
            Capability::Unknown {
                code: 69,
                data: Bytes::from_static(&[0, 99, 1, 3]),
            }
        );
        let mut encoded = bytes::BytesMut::new();
        decoded.encode(&mut encoded).unwrap();
        assert_eq!(Capability::decode(&mut encoded.freeze()).unwrap(), decoded);
    }

    #[test]
    fn entirely_unmodeled_next_hop_and_orf_values_are_preserved() {
        for wire in [
            &[5, 6, 0, 99, 0, 1, 0, 2][..],
            &[3, 7, 0, 99, 0, 1, 1, 64, 1][..],
        ] {
            assert_eq!(
                Capability::decode(&mut Bytes::from_static(wire)).unwrap(),
                Capability::Unknown {
                    code: wire[0],
                    data: Bytes::from_static(&wire[2..]),
                }
            );
        }
    }

    #[test]
    fn extended_next_hop_skips_only_unmodeled_tuples() {
        // IPv4/unicast via IPv6, then AFI 1 / SAFI 200 via IPv6.
        let mut buf = Bytes::from_static(&[5, 12, 0, 1, 0, 1, 0, 2, 0, 1, 0, 200, 0, 2]);
        assert_eq!(
            Capability::decode(&mut buf).unwrap(),
            Capability::ExtendedNextHop(vec![ExtendedNextHopFamily {
                nlri_afi: Afi::Ipv4,
                nlri_safi: Safi::Unicast,
                next_hop_afi: Afi::Ipv6,
            }])
        );
        assert!(buf.is_empty());
    }

    #[test]
    fn llgr_skips_only_unmodeled_tuples() {
        // IPv4/unicast F-bit stale 60, then AFI 99 stale 60.
        let mut buf = Bytes::from_static(&[71, 14, 0, 1, 1, 0x80, 0, 0, 60, 0, 99, 1, 0, 0, 0, 60]);
        assert_eq!(
            Capability::decode(&mut buf).unwrap(),
            Capability::LongLivedGracefulRestart(vec![LlgrFamily {
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
                forwarding_preserved: true,
                stale_time: 60,
            }])
        );
        assert!(buf.is_empty());
    }

    #[test]
    fn outbound_route_filter_skips_only_unmodeled_blocks() {
        // AFI 99 block with one type, then IPv4/unicast Address-Prefix both.
        let mut buf = Bytes::from_static(&[3, 14, 0, 99, 0, 1, 1, 64, 1, 0, 1, 0, 1, 1, 64, 3]);
        let Capability::OutboundRouteFilter(entries) = Capability::decode(&mut buf).unwrap() else {
            panic!("ORF capability with a modeled block must decode");
        };
        assert_eq!(entries.len(), 1);
        assert_eq!(
            (entries[0].afi, entries[0].safi),
            (Afi::Ipv4, Safi::Unicast)
        );
        assert!(buf.is_empty());
        // A structural error still keeps the raw value.
        let mut truncated = Bytes::from_static(&[3, 4, 0, 1, 0, 1]);
        assert!(matches!(
            Capability::decode(&mut truncated).unwrap(),
            Capability::Unknown { code: 3, .. }
        ));
    }

    #[test]
    fn encode_rejects_each_capability_value_over_255_bytes() {
        let check = |cap: Capability, expected_field: &'static str, expected_value: &str| {
            let mut buf = bytes::BytesMut::new();
            let err = cap.encode(&mut buf).unwrap_err();
            match err {
                EncodeError::ValueOutOfRange { field, value } => {
                    assert_eq!(field, expected_field);
                    assert_eq!(value, expected_value);
                }
                other => panic!("unexpected error: {other}"),
            }
        };
        check(
            Capability::ExtendedNextHop(vec![
                ExtendedNextHopFamily {
                    nlri_afi: Afi::Ipv4,
                    nlri_safi: Safi::Unicast,
                    next_hop_afi: Afi::Ipv6,
                };
                43
            ]),
            "extended_next_hop_capability_length",
            "258",
        );
        check(
            Capability::LongLivedGracefulRestart(vec![
                LlgrFamily {
                    afi: Afi::Ipv4,
                    safi: Safi::Unicast,
                    forwarding_preserved: false,
                    stale_time: 0,
                };
                37
            ]),
            "llgr_capability_length",
            "259",
        );
        check(
            Capability::AddPath(vec![
                AddPathFamily {
                    afi: Afi::Ipv4,
                    safi: Safi::Unicast,
                    send_receive: AddPathMode::Both,
                };
                64
            ]),
            "add_path_capability_length",
            "256",
        );
        check(
            Capability::PathsLimit(vec![
                PathsLimitFamily {
                    afi: Afi::Ipv4,
                    safi: Safi::Unicast,
                    receive_limit: 1,
                };
                52
            ]),
            "paths_limit_capability_length",
            "260",
        );
        check(
            Capability::OutboundRouteFilter(vec![crate::orf::OrfCapEntry {
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
                orf_types: vec![
                    crate::orf::OrfCapType {
                        orf_type: crate::orf::OrfType::AddressPrefix,
                        send_receive: crate::orf::OrfSendReceive::Receive,
                    };
                    126
                ],
            }]),
            "outbound_route_filter_capability_length",
            "257",
        );
    }
}
