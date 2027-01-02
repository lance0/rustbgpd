//! Peer session configuration used by the FSM.

use std::net::Ipv4Addr;

use rustbgpd_wire::constants::AS_TRANS;
use rustbgpd_wire::{
    AddPathFamily, AddPathMode, Afi, BgpRole, Capability, ExtendedNextHopFamily,
    GracefulRestartFamily, LlgrFamily, OrfCapEntry, OrfCapType, OrfSendReceive, OrfType,
    PathsLimitFamily, Safi,
};

/// Whether the RIB currently has GR/LLGR stale-retention handling for a family.
///
/// Every typed Adj-RIB-In with a wired stale lifecycle is listed: unicast,
/// `FlowSpec` (including IPv4/IPv6 VPN `FlowSpec`, SAFI 134), EVPN,
/// VPNv4/VPNv6 (SAFI 128), labeled-unicast (SAFI 4),
/// BGP-LS/BGP-LS-VPN (AFI 16388, SAFIs 71/72),
/// and IPv4 RT-Constrain (SAFI 132). A family absent here is excluded from the
/// GR/LLGR capability sets and therefore withdrawn (not retained stale) on
/// session drop.
#[must_use]
pub fn graceful_restart_preserves_family((afi, safi): (Afi, Safi)) -> bool {
    matches!(
        (afi, safi),
        (
            Afi::Ipv4 | Afi::Ipv6,
            Safi::Unicast
                | Safi::FlowSpec
                | Safi::FlowSpecVpn
                | Safi::MplsVpn
                | Safi::LabeledUnicast
        ) | (Afi::L2Vpn, Safi::Evpn)
            | (Afi::BgpLs, Safi::BgpLs | Safi::BgpLsVpn)
            | (Afi::Ipv4, Safi::RtConstrain)
    )
}

/// Default proposed hold time in seconds (RFC 4271 §10 suggested value).
/// Single source of truth for the daemon default — other crates (e.g. the
/// gRPC neighbor service's send-hold-time validation) reuse this rather
/// than re-hardcoding 90.
pub const DEFAULT_HOLD_TIME: u16 = 90;

/// Minimum default `SendHoldTime` in seconds: 8 minutes (RFC 9687 §6).
pub const MIN_DEFAULT_SEND_HOLD_TIME: u32 = 480;

/// Derive the default `SendHoldTime` for a configured hold time.
///
/// RFC 9687 §6 recommends a default of the greater of 8 minutes or 2×
/// the *negotiated* hold time. The negotiated hold time is not known at
/// configuration time, but it can never exceed the configured value
/// (RFC 4271 §4.2 takes the minimum of both proposals), so deriving
/// from the configured hold time always yields a value ≥ the RFC's
/// recommendation and always > `hold_time` as §4.4 requires.
#[must_use]
pub fn default_send_hold_time(hold_time: u16) -> u32 {
    MIN_DEFAULT_SEND_HOLD_TIME.max(2 * u32::from(hold_time))
}

/// How a per-neighbor `local_asn` modifies `AS_PATH` on send and receive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum LocalAsnMode {
    /// Send `[local_asn]`; store received `AS_PATH` unchanged
    /// (BIRD `local ... as X`, FRR `local-as X no-prepend replace-as`).
    #[default]
    Replace,
    /// Send `[local_asn, global_asn]`; store received `AS_PATH` unchanged
    /// (FRR `local-as X no-prepend`).
    KeepGlobal,
    /// Send `[local_asn, global_asn]`; prepend `local_asn` to received `AS_PATH`
    /// when storing and running import policy (FRR plain `local-as X`).
    PrependBoth,
}

impl LocalAsnMode {
    /// Canonical lowercase configuration/API spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Replace => "replace",
            Self::KeepGlobal => "keep-global",
            Self::PrependBoth => "prepend-both",
        }
    }

    /// Parse the canonical configuration/API spelling.
    #[must_use]
    pub fn parse_str(value: &str) -> Option<Self> {
        match value {
            "replace" => Some(Self::Replace),
            "keep-global" => Some(Self::KeepGlobal),
            "prepend-both" => Some(Self::PrependBoth),
            _ => None,
        }
    }
}

/// Configuration for a single BGP peer session.
///
/// `#[non_exhaustive]`: future BGP features add fields here, so external
/// crates must build it via [`PeerConfig::new`] (then set optional fields)
/// rather than a struct literal. The fields stay `pub` for in-place
/// mutation and read access.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
#[expect(
    clippy::struct_excessive_bools,
    reason = "PeerConfig mirrors independent negotiated BGP feature knobs"
)]
pub struct PeerConfig {
    /// Our ASN for this session (4-byte; `[global].asn` unless overridden by
    /// per-neighbor/peer-group `local_asn`).
    pub local_asn: u32,
    /// Daemon-wide global ASN (4-byte). Equals `local_asn` unless this session
    /// overrides its local AS; used for external OPEN admission, dual-AS
    /// inbound loop detection, and `keep-global`/`prepend-both` `AS_PATH`
    /// prepending.
    pub global_asn: u32,
    /// How `local_asn` modifies `AS_PATH` on send and receive.
    pub local_asn_mode: LocalAsnMode,
    /// Expected remote ASN (4-byte). `0` accepts any ASN (dynamic
    /// neighbors) unless [`Self::remote_asn_external`] is set.
    pub remote_asn: u32,
    /// `remote_asn = "external"`: reject an OPEN if the peer ASN matches
    /// `local_asn` or the nonzero `global_asn`, even with a local AS override.
    /// This is its own check: it does not rely on the accept-any `0`, which
    /// also admits iBGP. `remote_asn` is not compared while it is set.
    pub remote_asn_external: bool,
    /// Our router ID.
    pub local_router_id: Ipv4Addr,
    /// Proposed hold time in seconds (0 = no keepalives, or >= 3;
    /// RFC 4271 §4.2). The embedding application must enforce this range:
    /// the FSM sends the configured value in OPEN without validating it.
    pub hold_time: u16,
    /// Minimum hold time accepted from the peer. An OPEN proposing a value
    /// below this minimum is rejected with Unacceptable Hold Time; a non-zero
    /// minimum therefore rejects zero as well.
    pub min_hold_time: Option<u16>,
    /// Send hold time in seconds (RFC 9687): tear the session down when
    /// outbound BGP data cannot be handed to the peer's TCP stream for
    /// this long. 0 = disabled. When non-zero it MUST be greater than
    /// `hold_time` (RFC 9687 §4.4). The embedding application must enforce
    /// this relationship and run the timer: `rustbgpd-fsm` stores this value
    /// as configuration metadata only and does not validate it or emit timer
    /// actions for it.
    /// Use [`default_send_hold_time`] to derive the RFC 9687 §6 default.
    pub send_hold_time: u32,
    /// Base connect-retry timer in seconds. Use a positive value; the default
    /// is 120 seconds (RFC 4271 §10). Normal exponential backoff is capped
    /// at 300 seconds. Zero does not disable retries: the first two TCP
    /// connection failures still wait one second, and later retries produce
    /// zero-second timer actions. The FSM does not validate this field.
    pub connect_retry_secs: u32,
    /// Never open a connection. A start event leads to Active, where the
    /// session waits for the peer to connect, and no connect-retry timer runs
    /// (`PassiveTcpEstablishment` in RFC 4271 §8.1.1).
    pub passive: bool,
    /// Address families to advertise in OPEN capabilities. IPv4 unicast is
    /// suppressed when [`Self::disable_ipv4_unicast`] is set.
    pub families: Vec<(Afi, Safi)>,
    /// Configured families whose negotiation is mandatory. An empty list
    /// preserves RFC 4760 partial-intersection behavior.
    pub required_families: Vec<(Afi, Safi)>,
    /// Enable Graceful Restart capability (RFC 4724).
    pub graceful_restart: bool,
    /// Advertise capability 77. The embedding transport must provide a directly
    /// attached IPv6 peer and interface scope for link-local next hops.
    pub link_local_next_hop: bool,
    /// Restart time advertised in GR capability (seconds, max 4095).
    pub gr_restart_time: u16,
    /// Long-lived stale routes time (RFC 9494, seconds). 0 = disabled.
    /// The field is 24-bit (`0..=16_777_215`); the wire encoder refuses a
    /// larger value with `EncodeError::ValueOutOfRange` instead of
    /// truncating it.
    pub llgr_stale_time: u32,
    /// Accept multiple paths per prefix from this peer (RFC 7911).
    pub add_path_receive: bool,
    /// Advertise multiple paths per prefix to this peer (RFC 7911).
    pub add_path_send: bool,
    /// Maximum paths per prefix to advertise (0 = unlimited); the peer's
    /// Paths-Limit may lower the effective cap.
    pub add_path_send_max: u32,
    /// Preferred maximum paths to receive per Add-Path family (0 = do not
    /// advertise). Advertised only when Add-Path receive is enabled.
    pub paths_limit_receive_max: u16,
    /// Local BGP Role advertised in OPEN via capability 9 (RFC 9234).
    /// Intended for eBGP sessions; the FSM advertises it whenever set.
    pub local_role: Option<BgpRole>,
    /// Require the peer to advertise a compatible BGP Role. Only enforced
    /// when [`Self::local_role`] is set.
    pub strict_role: bool,
    /// Advertise willingness to receive Address-Prefix ORF entries from this
    /// peer on each configured unicast family and apply them to our outbound
    /// advertisements (RFC 5291/5292).
    pub prefix_orf_receive: bool,
    /// Never treat IPv4 unicast as available on this session (IPv6-only
    /// peering). When set, IPv4 unicast is excluded from our advertised
    /// `MultiProtocol` capability (and every family-derived capability) and
    /// the RFC 4760 §8 implicit-IPv4 fallback is suppressed during
    /// negotiation.
    pub disable_ipv4_unicast: bool,
}

impl Default for PeerConfig {
    /// Blank baseline configuration: zero ASNs, an unspecified router ID, a 90s
    /// hold time, a 120s connect-retry, an empty `families` list, and every
    /// optional feature disabled. Callers constructing a `PeerConfig` from
    /// `Default` must populate `families` before opening a session (otherwise
    /// OPEN negotiation rejects with Unsupported Capability); use
    /// [`PeerConfig::new`] for a ready-to-use IPv4-unicast eBGP peer.
    /// `Ipv4Addr` has no `Default`, so this is written by hand.
    fn default() -> Self {
        Self {
            local_asn: 0,
            global_asn: 0,
            local_asn_mode: LocalAsnMode::Replace,
            remote_asn: 0,
            remote_asn_external: false,
            local_router_id: Ipv4Addr::UNSPECIFIED,
            hold_time: DEFAULT_HOLD_TIME,
            min_hold_time: None,
            send_hold_time: default_send_hold_time(DEFAULT_HOLD_TIME),
            connect_retry_secs: 120,
            passive: false,
            families: Vec::new(),
            required_families: Vec::new(),
            graceful_restart: false,
            link_local_next_hop: false,
            gr_restart_time: 0,
            llgr_stale_time: 0,
            add_path_receive: false,
            add_path_send: false,
            add_path_send_max: 0,
            paths_limit_receive_max: 0,
            local_role: None,
            strict_role: false,
            prefix_orf_receive: false,
            disable_ipv4_unicast: false,
        }
    }
}

impl PeerConfig {
    /// Construct a `PeerConfig` with IPv4 unicast configured and default
    /// optional settings.
    ///
    /// Sets `families` to `[(Afi::Ipv4, Safi::Unicast)]`. Because `PeerConfig`
    /// is `#[non_exhaustive]`, external crates cannot build it with a struct
    /// literal; use this constructor and then set any optional fields in place
    /// (the fields are `pub`). The remaining fields take their [`Default`]
    /// values.
    #[must_use]
    pub fn new(local_asn: u32, remote_asn: u32, local_router_id: Ipv4Addr) -> Self {
        Self {
            local_asn,
            global_asn: local_asn,
            remote_asn,
            local_router_id,
            families: vec![(Afi::Ipv4, Safi::Unicast)],
            ..Default::default()
        }
    }

    /// Override the session's local ASN while retaining the daemon's global ASN
    /// for external OPEN admission and inbound `AS_PATH` loop detection.
    #[must_use]
    pub fn with_local_asn(mut self, local_asn: u32) -> Self {
        self.local_asn = local_asn;
        self
    }

    /// Configure how `local_asn` modifies `AS_PATH` on send and receive.
    #[must_use]
    pub const fn with_local_asn_mode(mut self, mode: LocalAsnMode) -> Self {
        self.local_asn_mode = mode;
        self
    }

    /// The configured families minus IPv4 unicast when
    /// `disable_ipv4_unicast` is set. The OPEN advertises these families and
    /// negotiation intersects them with the peer's.
    #[must_use]
    pub fn effective_families(&self) -> Vec<(Afi, Safi)> {
        self.families
            .iter()
            .copied()
            .filter(|&family| !(self.disable_ipv4_unicast && family == (Afi::Ipv4, Safi::Unicast)))
            .collect()
    }

    /// Build the capability list for our outgoing OPEN message.
    #[must_use]
    pub(crate) fn local_capabilities(&self) -> Vec<Capability> {
        let families = self.effective_families();
        let restart_families: Vec<_> = families
            .iter()
            .copied()
            .filter(|family| graceful_restart_preserves_family(*family))
            .collect();
        let mut caps = Vec::new();
        for &(afi, safi) in &families {
            caps.push(Capability::MultiProtocol { afi, safi });
        }
        if self.graceful_restart && !restart_families.is_empty() {
            caps.push(Capability::GracefulRestart {
                restart_state: false,
                notification: true,
                restart_time: self.gr_restart_time,
                families: restart_families
                    .iter()
                    .map(|&(afi, safi)| GracefulRestartFamily {
                        afi,
                        safi,
                        forwarding_preserved: false,
                    })
                    .collect(),
            });
        }
        // LLGR requires GR — only advertise when both are enabled (RFC 9494 §3).
        if self.graceful_restart && self.llgr_stale_time > 0 && !restart_families.is_empty() {
            caps.push(Capability::LongLivedGracefulRestart(
                restart_families
                    .iter()
                    .map(|&(afi, safi)| LlgrFamily {
                        afi,
                        safi,
                        forwarding_preserved: false,
                        stale_time: self.llgr_stale_time,
                    })
                    .collect(),
            ));
        }
        let add_path_caps = self.add_path_capabilities();
        if !add_path_caps.is_empty() {
            caps.push(Capability::AddPath(add_path_caps));
        }
        let paths_limit_caps = self.paths_limit_capabilities();
        if !paths_limit_caps.is_empty() {
            caps.push(Capability::PathsLimit(paths_limit_caps));
        }
        let orf_caps = self.orf_capabilities();
        if !orf_caps.is_empty() {
            caps.push(Capability::OutboundRouteFilter(orf_caps));
        }
        caps.push(Capability::RouteRefresh);
        caps.push(Capability::EnhancedRouteRefresh);
        caps.push(Capability::ExtendedMessage);
        if self.link_local_next_hop {
            caps.push(Capability::LinkLocalNextHop);
        }
        let extended_nexthop_caps = self.extended_nexthop_capabilities();
        if !extended_nexthop_caps.is_empty() {
            caps.push(Capability::ExtendedNextHop(extended_nexthop_caps));
        }
        if let Some(role) = self.local_role {
            caps.push(Capability::Role { role });
        }
        caps.push(Capability::FourOctetAs {
            asn: self.local_asn,
        });
        caps
    }

    /// Build Add-Path capability entries for our outgoing OPEN message.
    ///
    /// Advertises the appropriate mode (Receive, Send, or Both) for all
    /// configured unicast, VPNv4/VPNv6 (SAFI 128), and labeled-unicast
    /// (SAFI 4) families. The single
    /// `add_path_receive`/`add_path_send` knob pair is family-blind: it
    /// covers every family this filter admits. Add-Path is not implemented
    /// for the other SAFIs — `FlowSpec`/EVPN (no demand), BGP-LS (no demand
    /// for multi-path topology feeds), and RT-Constrain (Add-Path semantics
    /// for membership NLRI are undefined-ish) — so those families are
    /// omitted from the advertised capability even when configured on the
    /// session. The RIB applies the configured `send_max` numerically per
    /// peer, but only to families that actually negotiate Add-Path Send/Both.
    #[must_use]
    pub(crate) fn add_path_capabilities(&self) -> Vec<AddPathFamily> {
        if !self.add_path_receive && !self.add_path_send {
            return Vec::new();
        }
        let mode = match (self.add_path_send, self.add_path_receive) {
            (true, true) => AddPathMode::Both,
            (true, false) => AddPathMode::Send,
            (false, true) => AddPathMode::Receive,
            (false, false) => unreachable!(),
        };
        self.effective_families()
            .into_iter()
            .filter(|(_, safi)| {
                matches!(safi, Safi::Unicast | Safi::MplsVpn | Safi::LabeledUnicast)
            })
            .map(|(afi, safi)| AddPathFamily {
                afi,
                safi,
                send_receive: mode,
            })
            .collect()
    }

    /// Build experimental Paths-Limit entries for locally receivable
    /// Add-Path families. A configured limit without Add-Path receive is not
    /// advertised because the tuple would have no effect.
    #[must_use]
    pub(crate) fn paths_limit_capabilities(&self) -> Vec<PathsLimitFamily> {
        if self.paths_limit_receive_max == 0 || !self.add_path_receive {
            return Vec::new();
        }
        self.add_path_capabilities()
            .into_iter()
            .filter(|family| {
                matches!(
                    family.send_receive,
                    AddPathMode::Receive | AddPathMode::Both
                )
            })
            .map(|family| PathsLimitFamily {
                afi: family.afi,
                safi: family.safi,
                receive_limit: self.paths_limit_receive_max,
            })
            .collect()
    }

    /// Build Outbound Route Filtering capability entries for our outgoing
    /// OPEN message (RFC 5291/5292).
    ///
    /// rustbgpd advertises the **Receive** role for the standard Address-Prefix
    /// ORF-Type (64) on each configured unicast family: it is willing to
    /// receive ORF entries from the peer and apply them to its outbound
    /// advertisements. It never advertises the Send role or the legacy
    /// type 128. Non-unicast families are omitted.
    #[must_use]
    pub(crate) fn orf_capabilities(&self) -> Vec<OrfCapEntry> {
        if !self.prefix_orf_receive {
            return Vec::new();
        }
        self.effective_families()
            .into_iter()
            .filter(|(_, safi)| *safi == Safi::Unicast)
            .map(|(afi, safi)| OrfCapEntry {
                afi,
                safi,
                orf_types: vec![OrfCapType {
                    orf_type: OrfType::AddressPrefix,
                    send_receive: OrfSendReceive::Receive,
                }],
            })
            .collect()
    }

    /// Build Extended Next Hop capability entries for our outgoing OPEN
    /// message (RFC 8950).
    ///
    /// Advertises IPv6 next-hop receive support for IPv4 unicast when both
    /// unicast families are configured, and for `VPNv4` whenever that family
    /// is configured. `disable_ipv4_unicast` suppresses only the unicast
    /// entry; `VPNv4` does not require IPv6 unicast or `VPNv6` negotiation.
    #[must_use]
    pub(crate) fn extended_nexthop_capabilities(&self) -> Vec<ExtendedNextHopFamily> {
        let families = self.effective_families();
        let has_ipv4 = families.contains(&(Afi::Ipv4, Safi::Unicast));
        let has_ipv6 = families.contains(&(Afi::Ipv6, Safi::Unicast));
        let mut capabilities = Vec::new();
        if has_ipv4 && has_ipv6 {
            capabilities.push(ExtendedNextHopFamily {
                nlri_afi: Afi::Ipv4,
                nlri_safi: Safi::Unicast,
                next_hop_afi: Afi::Ipv6,
            });
        }
        if families.contains(&(Afi::Ipv4, Safi::MplsVpn)) {
            capabilities.push(ExtendedNextHopFamily {
                nlri_afi: Afi::Ipv4,
                nlri_safi: Safi::MplsVpn,
                next_hop_afi: Afi::Ipv6,
            });
        }
        capabilities
    }

    /// The 2-byte `my_as` field for the OPEN wire format.
    /// Returns `AS_TRANS` (23456) if `local_asn` > 65535.
    #[must_use]
    pub(crate) fn open_my_as(&self) -> u16 {
        if self.local_asn > u32::from(u16::MAX) {
            AS_TRANS
        } else {
            #[expect(
                clippy::cast_possible_truncation,
                reason = "guard above proves local_asn fits the OPEN my_as u16 field"
            )]
            let v = self.local_asn as u16;
            v
        }
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;

    /// Plain IPv4-unicast eBGP peer config shared by the crate's unit tests.
    pub(crate) fn test_config() -> PeerConfig {
        PeerConfig {
            local_asn: 65001,
            global_asn: 65001,
            local_asn_mode: LocalAsnMode::Replace,
            remote_asn: 65002,
            remote_asn_external: false,
            local_router_id: Ipv4Addr::new(10, 0, 0, 1),
            hold_time: 90,
            min_hold_time: None,
            send_hold_time: default_send_hold_time(90),
            connect_retry_secs: 30,
            passive: false,
            families: vec![(Afi::Ipv4, Safi::Unicast)],
            required_families: Vec::new(),
            graceful_restart: false,
            link_local_next_hop: false,
            gr_restart_time: 120,
            llgr_stale_time: 0,
            add_path_receive: false,
            add_path_send: false,
            add_path_send_max: 0,
            paths_limit_receive_max: 0,
            local_role: None,
            strict_role: false,
            prefix_orf_receive: false,
            disable_ipv4_unicast: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::test_config;
    use super::*;

    #[test]
    fn local_capabilities_includes_families_rr_ext_msg_and_four_octet() {
        let cfg = test_config();
        let caps = cfg.local_capabilities();
        assert_eq!(caps.len(), 5);
        assert!(matches!(
            caps[0],
            Capability::MultiProtocol {
                afi: Afi::Ipv4,
                safi: Safi::Unicast
            }
        ));
        assert!(matches!(caps[1], Capability::RouteRefresh));
        assert!(matches!(caps[2], Capability::EnhancedRouteRefresh));
        assert!(matches!(caps[3], Capability::ExtendedMessage));
        assert!(matches!(caps[4], Capability::FourOctetAs { asn: 65001 }));
    }

    #[test]
    fn local_capabilities_includes_role_when_configured() {
        let mut cfg = test_config();
        cfg.local_role = Some(BgpRole::Provider);

        let caps = cfg.local_capabilities();

        // RFC 9234 section 4.1: exactly one Role capability.
        let roles: Vec<_> = caps
            .iter()
            .filter(|cap| {
                matches!(
                    cap,
                    Capability::Role { .. } | Capability::Unknown { code: 9, .. }
                )
            })
            .collect();
        assert!(
            matches!(
                roles.as_slice(),
                [Capability::Role {
                    role: BgpRole::Provider
                }]
            ),
            "{roles:?}"
        );
    }

    #[test]
    fn local_capabilities_include_extended_nexthop_when_dual_stack() {
        let mut cfg = test_config();
        cfg.families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
        let caps = cfg.local_capabilities();
        assert!(caps.iter().any(|cap| matches!(
            cap,
            Capability::ExtendedNextHop(families)
                if families == &[ExtendedNextHopFamily {
                    nlri_afi: Afi::Ipv4,
                    nlri_safi: Safi::Unicast,
                    next_hop_afi: Afi::Ipv6,
                }]
        )));
    }

    #[test]
    fn local_capabilities_omit_extended_nexthop_without_dual_stack() {
        let cfg = test_config();
        let caps = cfg.local_capabilities();
        assert!(
            !caps
                .iter()
                .any(|cap| matches!(cap, Capability::ExtendedNextHop(_)))
        );
    }

    #[test]
    fn local_capabilities_include_vpnv4_extended_nexthop_independently() {
        for disable_ipv4_unicast in [false, true] {
            for families in [
                vec![(Afi::Ipv4, Safi::MplsVpn)],
                vec![(Afi::Ipv4, Safi::MplsVpn), (Afi::Ipv6, Safi::MplsVpn)],
                vec![
                    (Afi::Ipv4, Safi::MplsVpn),
                    (Afi::Ipv4, Safi::Unicast),
                    (Afi::Ipv6, Safi::Unicast),
                ],
            ] {
                let mut cfg = test_config();
                cfg.families = families;
                cfg.disable_ipv4_unicast = disable_ipv4_unicast;
                let expected = ExtendedNextHopFamily {
                    nlri_afi: Afi::Ipv4,
                    nlri_safi: Safi::MplsVpn,
                    next_hop_afi: Afi::Ipv6,
                };
                assert!(cfg.local_capabilities().iter().any(|cap| matches!(
                    cap, Capability::ExtendedNextHop(entries) if entries.contains(&expected)
                )));
                let entries = cfg.extended_nexthop_capabilities();
                assert_eq!(
                    entries.iter().filter(|entry| **entry == expected).count(),
                    1
                );
                assert_eq!(
                    entries.iter().any(|entry| entry.nlri_safi == Safi::Unicast),
                    !disable_ipv4_unicast && cfg.families.contains(&(Afi::Ipv6, Safi::Unicast))
                );
            }
        }
        let mut cfg = test_config();
        cfg.families = vec![(Afi::Ipv6, Safi::MplsVpn)];
        assert_eq!(cfg.extended_nexthop_capabilities().len(), 0);
    }

    #[test]
    fn default_send_hold_time_is_rfc9687_section6() {
        // Greater of 8 minutes or 2× hold time, always > hold_time.
        assert_eq!(default_send_hold_time(0), 480);
        assert_eq!(default_send_hold_time(90), 480);
        assert_eq!(default_send_hold_time(240), 480);
        assert_eq!(default_send_hold_time(241), 482);
        assert_eq!(default_send_hold_time(u16::MAX), 131_070);
        assert_eq!(PeerConfig::default().send_hold_time, 480);
    }

    #[test]
    fn open_my_as_two_byte() {
        let cfg = test_config();
        assert_eq!(cfg.open_my_as(), 65001);
    }

    #[test]
    fn open_my_as_four_byte_uses_as_trans() {
        let mut cfg = test_config();
        cfg.local_asn = 4_200_000_001;
        assert_eq!(cfg.open_my_as(), AS_TRANS);
    }

    #[test]
    fn local_capabilities_includes_graceful_restart_when_enabled() {
        let mut cfg = test_config();
        cfg.graceful_restart = true;
        cfg.gr_restart_time = 120;
        let caps = cfg.local_capabilities();
        // MultiProtocol + GracefulRestart + RouteRefresh + ExtendedMessage + FourOctetAs
        assert_eq!(caps.len(), 6);
        assert!(matches!(
            &caps[1],
            Capability::GracefulRestart {
                restart_state: false,
                notification: true,
                restart_time: 120,
                families,
            } if families.len() == 1
                && families[0].afi == Afi::Ipv4
                && families[0].safi == Safi::Unicast
                && !families[0].forwarding_preserved
        ));
    }

    #[test]
    fn local_capabilities_omits_graceful_restart_when_disabled() {
        let cfg = test_config(); // graceful_restart = false
        let caps = cfg.local_capabilities();
        assert_eq!(caps.len(), 5); // MultiProtocol + RouteRefresh + EnhancedRouteRefresh + ExtendedMessage + FourOctetAs
        assert!(
            !caps
                .iter()
                .any(|c| matches!(c, Capability::GracefulRestart { .. }))
        );
    }

    #[test]
    fn restart_capabilities_include_preserved_typed_families() {
        // The GR/LLGR stale lifecycle is wired for BGP-LS, VPN,
        // labeled-unicast, RTC and VPN FlowSpec, so the advertised GR and
        // LLGR capability sets carry every configured family in the
        // preservation allowlist.
        let mut cfg = test_config();
        cfg.families = vec![
            (Afi::Ipv4, Safi::Unicast),
            (Afi::Ipv4, Safi::FlowSpecVpn),
            (Afi::Ipv6, Safi::FlowSpecVpn),
            (Afi::BgpLs, Safi::BgpLs),
            (Afi::BgpLs, Safi::BgpLsVpn),
            (Afi::Ipv4, Safi::MplsVpn),
            (Afi::Ipv6, Safi::MplsVpn),
            (Afi::Ipv4, Safi::LabeledUnicast),
            (Afi::Ipv6, Safi::LabeledUnicast),
            (Afi::Ipv4, Safi::RtConstrain),
        ];
        cfg.graceful_restart = true;
        cfg.llgr_stale_time = 3600;
        let caps = cfg.local_capabilities();

        let gr_families: Vec<_> = caps
            .iter()
            .find_map(|cap| match cap {
                Capability::GracefulRestart { families, .. } => Some(families),
                _ => None,
            })
            .expect("GR capability advertised")
            .iter()
            .map(|f| (f.afi, f.safi))
            .collect();
        assert_eq!(gr_families, cfg.families);

        let llgr_families: Vec<_> = caps
            .iter()
            .find_map(|cap| match cap {
                Capability::LongLivedGracefulRestart(families) => Some(families),
                _ => None,
            })
            .expect("LLGR capability advertised")
            .iter()
            .map(|f| (f.afi, f.safi))
            .collect();
        assert_eq!(llgr_families, cfg.families);

        // RFC 9494 §4.1: a stale time alone cannot enable LLGR.
        cfg.graceful_restart = false;
        assert!(!cfg.local_capabilities().iter().any(|cap| matches!(
            cap,
            Capability::GracefulRestart { .. } | Capability::LongLivedGracefulRestart(_)
        )));
    }

    #[test]
    fn paths_limit_requires_add_path_receive() {
        let mut cfg = test_config();
        cfg.paths_limit_receive_max = 4;
        assert_eq!(cfg.paths_limit_capabilities().len(), 0);
        cfg.add_path_receive = true;
        assert_eq!(cfg.paths_limit_capabilities().len(), 1);
        assert_eq!(cfg.paths_limit_capabilities()[0].receive_limit, 4);
    }

    #[test]
    fn add_path_capabilities_empty_when_disabled() {
        let cfg = test_config(); // add_path_receive = false
        assert_eq!(cfg.add_path_capabilities().len(), 0);
    }

    #[test]
    fn add_path_capabilities_dual_stack() {
        let mut cfg = test_config();
        cfg.add_path_receive = true;
        cfg.families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
        let caps = cfg.add_path_capabilities();
        assert_eq!(caps.len(), 2);
        assert_eq!(caps[0].afi, Afi::Ipv4);
        assert_eq!(caps[1].afi, Afi::Ipv6);
        assert_eq!(caps[0].send_receive, AddPathMode::Receive);
        assert_eq!(caps[1].send_receive, AddPathMode::Receive);
    }

    #[test]
    fn add_path_capabilities_ipv6_only_peer() {
        let mut cfg = test_config();
        cfg.add_path_receive = true;
        cfg.families = vec![(Afi::Ipv6, Safi::Unicast)];
        let caps = cfg.add_path_capabilities();
        assert_eq!(caps.len(), 1);
        assert_eq!(caps[0].afi, Afi::Ipv6);
    }

    #[test]
    fn local_capabilities_includes_add_path_when_enabled() {
        let mut cfg = test_config();
        cfg.add_path_receive = true;
        let caps = cfg.local_capabilities();
        // MultiProtocol + AddPath + RouteRefresh + EnhancedRouteRefresh
        // + ExtendedMessage + FourOctetAs
        assert_eq!(caps.len(), 6);
        assert!(matches!(&caps[1], Capability::AddPath(families) if families.len() == 1));
    }

    #[test]
    fn local_capabilities_omits_add_path_when_disabled() {
        let cfg = test_config(); // add_path_receive = false
        let caps = cfg.local_capabilities();
        assert!(!caps.iter().any(|c| matches!(c, Capability::AddPath(..))));
    }

    #[test]
    fn add_path_capabilities_send_only() {
        let mut cfg = test_config();
        cfg.add_path_send = true;
        let caps = cfg.add_path_capabilities();
        assert_eq!(caps.len(), 1);
        assert_eq!(caps[0].send_receive, AddPathMode::Send);
    }

    #[test]
    fn add_path_capabilities_both() {
        let mut cfg = test_config();
        cfg.add_path_receive = true;
        cfg.add_path_send = true;
        let caps = cfg.add_path_capabilities();
        assert_eq!(caps.len(), 1);
        assert_eq!(caps[0].send_receive, AddPathMode::Both);
    }

    #[test]
    fn add_path_capabilities_send_dual_stack() {
        let mut cfg = test_config();
        cfg.add_path_send = true;
        cfg.families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
        let caps = cfg.add_path_capabilities();
        assert_eq!(caps.len(), 2);
        assert_eq!(caps[0].afi, Afi::Ipv4);
        assert_eq!(caps[1].afi, Afi::Ipv6);
    }

    #[test]
    fn add_path_capabilities_include_vpn_families() {
        // The family-blind add_path knobs cover SAFI 128 (RFC 9107 needs
        // Add-Path between RRs) and SAFI 4; BGP-LS and RT-Constrain stay
        // excluded.
        let mut cfg = test_config();
        cfg.add_path_receive = true;
        cfg.add_path_send = true;
        cfg.families = vec![
            (Afi::Ipv4, Safi::Unicast),
            (Afi::Ipv4, Safi::MplsVpn),
            (Afi::Ipv6, Safi::MplsVpn),
            (Afi::Ipv4, Safi::LabeledUnicast),
            (Afi::Ipv6, Safi::LabeledUnicast),
            (Afi::BgpLs, Safi::BgpLs),
            (Afi::Ipv4, Safi::RtConstrain),
        ];
        let caps = cfg.add_path_capabilities();
        let families: Vec<(Afi, Safi)> = caps.iter().map(|c| (c.afi, c.safi)).collect();
        assert_eq!(
            families,
            vec![
                (Afi::Ipv4, Safi::Unicast),
                (Afi::Ipv4, Safi::MplsVpn),
                (Afi::Ipv6, Safi::MplsVpn),
                (Afi::Ipv4, Safi::LabeledUnicast),
                (Afi::Ipv6, Safi::LabeledUnicast),
            ]
        );
        assert!(caps.iter().all(|c| c.send_receive == AddPathMode::Both));
    }

    #[test]
    fn local_capabilities_includes_orf_when_enabled() {
        let mut cfg = test_config();
        cfg.prefix_orf_receive = true;
        let caps = cfg.local_capabilities();
        let orf = caps
            .iter()
            .find_map(|c| match c {
                Capability::OutboundRouteFilter(entries) => Some(entries),
                _ => None,
            })
            .expect("ORF capability advertised");
        assert_eq!(orf.len(), 1);
        assert_eq!(orf[0].afi, Afi::Ipv4);
        assert_eq!(orf[0].safi, Safi::Unicast);
        assert_eq!(orf[0].orf_types.len(), 1);
        assert_eq!(orf[0].orf_types[0].orf_type, OrfType::AddressPrefix);
        assert_eq!(orf[0].orf_types[0].send_receive, OrfSendReceive::Receive);
    }

    #[test]
    fn local_capabilities_omits_orf_when_disabled() {
        let cfg = test_config(); // prefix_orf_receive = false
        assert!(
            !cfg.local_capabilities()
                .iter()
                .any(|c| matches!(c, Capability::OutboundRouteFilter(_)))
        );
    }

    #[test]
    fn orf_capabilities_omit_non_unicast_families() {
        let mut cfg = test_config();
        cfg.prefix_orf_receive = true;
        cfg.families = vec![
            (Afi::Ipv4, Safi::Unicast),
            (Afi::Ipv6, Safi::Unicast),
            (Afi::Ipv4, Safi::FlowSpec),
        ];
        let orf = cfg.orf_capabilities();
        assert_eq!(orf.len(), 2, "only unicast families advertise ORF");
        assert!(orf.iter().all(|e| e.safi == Safi::Unicast));
    }

    #[test]
    fn effective_families_drop_ipv4_unicast_when_disabled() {
        let mut cfg = test_config();
        cfg.families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
        cfg.disable_ipv4_unicast = true;
        assert_eq!(cfg.effective_families(), vec![(Afi::Ipv6, Safi::Unicast)]);
    }

    #[test]
    fn effective_families_keep_non_unicast_ipv4_when_disabled() {
        // Only IPv4 *unicast* is excluded — e.g. IPv4 FlowSpec survives.
        let mut cfg = test_config();
        cfg.families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv4, Safi::FlowSpec)];
        cfg.disable_ipv4_unicast = true;
        assert_eq!(cfg.effective_families(), vec![(Afi::Ipv4, Safi::FlowSpec)]);
    }

    #[test]
    fn local_capabilities_omit_ipv4_unicast_mp_when_disabled() {
        let mut cfg = test_config();
        cfg.families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
        cfg.disable_ipv4_unicast = true;
        let caps = cfg.local_capabilities();
        assert!(!caps.iter().any(|c| matches!(
            c,
            Capability::MultiProtocol {
                afi: Afi::Ipv4,
                safi: Safi::Unicast
            }
        )));
        assert!(caps.iter().any(|c| matches!(
            c,
            Capability::MultiProtocol {
                afi: Afi::Ipv6,
                safi: Safi::Unicast
            }
        )));
        // Extended next hop only applies to IPv4 NLRI — never negotiated
        // when IPv4 unicast itself is disabled.
        assert!(
            !caps
                .iter()
                .any(|c| matches!(c, Capability::ExtendedNextHop(_)))
        );
    }

    #[test]
    fn graceful_restart_families_omit_ipv4_unicast_when_disabled() {
        let mut cfg = test_config();
        cfg.families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
        cfg.graceful_restart = true;
        cfg.disable_ipv4_unicast = true;
        let caps = cfg.local_capabilities();
        let gr_families = caps
            .iter()
            .find_map(|c| match c {
                Capability::GracefulRestart { families, .. } => Some(families),
                _ => None,
            })
            .expect("GR capability advertised");
        assert_eq!(gr_families.len(), 1);
        assert_eq!(gr_families[0].afi, Afi::Ipv6);
    }

    #[test]
    fn add_path_and_orf_capabilities_omit_ipv4_unicast_when_disabled() {
        let mut cfg = test_config();
        cfg.families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
        cfg.add_path_receive = true;
        cfg.prefix_orf_receive = true;
        cfg.disable_ipv4_unicast = true;
        let add_path = cfg.add_path_capabilities();
        assert_eq!(add_path.len(), 1);
        assert_eq!(add_path[0].afi, Afi::Ipv6);
        let orf = cfg.orf_capabilities();
        assert_eq!(orf.len(), 1);
        assert_eq!(orf[0].afi, Afi::Ipv6);
    }

    #[test]
    fn add_path_capabilities_omit_flowspec_families() {
        let mut cfg = test_config();
        cfg.add_path_receive = true;
        cfg.families = vec![
            (Afi::Ipv4, Safi::Unicast),
            (Afi::Ipv4, Safi::FlowSpec),
            (Afi::Ipv6, Safi::FlowSpec),
        ];

        let caps = cfg.add_path_capabilities();
        assert_eq!(caps.len(), 1, "only unicast families should be advertised");
        assert_eq!(caps[0].afi, Afi::Ipv4);
        assert_eq!(caps[0].safi, Safi::Unicast);
        assert_eq!(caps[0].send_receive, AddPathMode::Receive);
    }

    fn maximum_production_config() -> PeerConfig {
        let mut cfg = test_config();
        cfg.families = vec![
            (Afi::Ipv4, Safi::Unicast),
            (Afi::Ipv6, Safi::Unicast),
            (Afi::Ipv4, Safi::FlowSpec),
            (Afi::Ipv6, Safi::FlowSpec),
            (Afi::L2Vpn, Safi::Evpn),
            (Afi::BgpLs, Safi::BgpLs),
            (Afi::BgpLs, Safi::BgpLsVpn),
            (Afi::Ipv4, Safi::MplsVpn),
            (Afi::Ipv6, Safi::MplsVpn),
            (Afi::Ipv4, Safi::LabeledUnicast),
            (Afi::Ipv6, Safi::LabeledUnicast),
            (Afi::Ipv4, Safi::RtConstrain),
        ];
        cfg.graceful_restart = true;
        cfg.llgr_stale_time = 3600;
        cfg.add_path_receive = true;
        cfg.add_path_send = true;
        cfg.paths_limit_receive_max = 8;
        cfg.prefix_orf_receive = true;
        cfg.local_role = Some(BgpRole::RouteServer);
        cfg
    }

    #[test]
    fn rfc_rule_production_open_capability_assignments() {
        use rustbgpd_wire::{Message, OpenMessage, encode_message};

        let mut cfg = maximum_production_config();
        cfg.link_local_next_hop = true;
        let encoded = encode_message(&Message::Open(OpenMessage {
            version: 4,
            my_as: cfg.open_my_as(),
            hold_time: cfg.hold_time,
            bgp_identifier: cfg.local_router_id,
            capabilities: cfg.local_capabilities(),
        }))
        .unwrap();

        // Walk the extended OPEN independently of the capability decoder.
        assert_eq!(&encoded[28..30], &[255, 255]);
        let mut params = &encoded[32..];
        let mut codes = Vec::new();
        while !params.is_empty() {
            assert_eq!(params[0], 2);
            let len = usize::from(u16::from_be_bytes([params[1], params[2]]));
            let mut caps;
            (caps, params) = params[3..].split_at(len);
            while !caps.is_empty() {
                let (code, len) = (caps[0], caps[1]);
                let (value, rest) = caps[2..].split_at(usize::from(len));
                // RFC 8810: no Experimental Use assignments on transmit.
                assert!(!(239..=254).contains(&code), "experimental code {code}");
                if code == 3 {
                    // RFC 5291: IPv4 and IPv6 unicast, one receive-only type each.
                    assert_eq!(value, [0, 1, 0, 1, 1, 64, 1, 0, 2, 0, 1, 1, 64, 1]);
                }
                codes.push((code, len));
                caps = rest;
            }
        }
        assert!(codes.contains(&(3, 14)));
        assert!(codes.contains(&(2, 0)), "RFC 2918 Route Refresh");
        assert!(codes.contains(&(70, 0)), "RFC 7313 Enhanced Route Refresh");
    }

    #[test]
    fn maximum_production_capability_set_uses_extended_open() {
        use rustbgpd_wire::{
            MAX_MESSAGE_LEN, Message, OpenMessage, decode_message, encode_message,
        };

        let cfg = maximum_production_config();
        assert_eq!(
            cfg.extended_nexthop_capabilities(),
            vec![
                ExtendedNextHopFamily {
                    nlri_afi: Afi::Ipv4,
                    nlri_safi: Safi::Unicast,
                    next_hop_afi: Afi::Ipv6,
                },
                ExtendedNextHopFamily {
                    nlri_afi: Afi::Ipv4,
                    nlri_safi: Safi::MplsVpn,
                    next_hop_afi: Afi::Ipv6,
                },
            ]
        );
        let capabilities = cfg.local_capabilities();
        let capability_octets: usize = capabilities.iter().map(Capability::encoded_len).sum();
        assert_eq!(capability_octets, 313);

        let open = OpenMessage {
            version: 4,
            my_as: cfg.open_my_as(),
            hold_time: cfg.hold_time,
            bgp_identifier: cfg.local_router_id,
            capabilities,
        };
        let encoded = encode_message(&Message::Open(open.clone())).unwrap();

        // Mutation-red: reverting RFC 9072 framing makes the 313 capability
        // octets fail the old u8 ceiling. Omitting any production capability
        // changes the pinned 313/348-byte fleet fixture.
        assert_eq!(encoded.len(), 348);
        assert_eq!(open.encoded_len(), 348);
        assert_eq!(encoded[28], 255); // Non-Ext OP Len
        assert_eq!(encoded[29], 255); // Non-Ext OP Type marker
        assert_eq!(&encoded[30..32], &316_u16.to_be_bytes());
        assert_eq!(encoded[32], 2); // Capabilities Optional Parameter
        assert_eq!(&encoded[33..35], &313_u16.to_be_bytes());

        let decoded = decode_message(&mut encoded.freeze(), MAX_MESSAGE_LEN).unwrap();
        assert_eq!(decoded, Message::Open(open));
    }

    #[test]
    fn open_my_as_accepts_u16_max_without_as_trans() {
        let mut cfg = test_config();
        cfg.local_asn = u32::from(u16::MAX);
        assert_eq!(cfg.open_my_as(), u16::MAX);
        cfg.local_asn = u32::from(u16::MAX) + 1;
        assert_eq!(cfg.open_my_as(), AS_TRANS);
    }
}
