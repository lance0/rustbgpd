//! Authoritative per-session outbound encoding profile and message builder.
//!
//! The RIB-facing exportability gate is deliberately deferred to LAN-361.
//! This module establishes its prerequisite: live emission and exact probes
//! consume one immutable snapshot of every negotiated, socket, configured,
//! and runtime input that can change the outbound wire form.

use super::{
    Afi, AsPath, AsPathSegment, BgpLsRibRoute, BgpLsRouteKey, BgpRole, EvpnRibRoute, EvpnRoute,
    EvpnRouteKey, FlowSpecKey, FlowSpecRoute, FlowSpecRule, IpAddr, Ipv4Addr, Ipv4NlriEntry,
    Ipv4UnicastMode, Ipv6Addr, LabeledRibRoute, LabeledRibRouteKey, LocalAsnMode, MpReachNlri,
    MpUnreachNlri, NlriEntry, PathAttribute, PeerSession, Prefix, RemovePrivateAs, Route,
    RtcRibRoute, RtcRibRouteKey, Safi, TransportConfig, UpdateMessage, VpnRibRoute, VpnRibRouteKey,
    is_ipv6_link_local, is_private_asn,
};
use rustbgpd_wire::{RouteDistinguisher, VpnFlowSpecRule, constants::attr_type};
use std::marker::PhantomData;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use crate::fast_hash::{FastMap, FastState};
use rustbgpd_rib::{
    ExactExportCandidate, ExactExportEncoder, ExactExportError, ExactExportErrorCode,
    ExactExportResult, ExactExportSnapshot,
};
use rustbgpd_wire::{EncodeError, Ipv4Prefix};

/// Immutable inputs that determine one established session's outbound wire
/// representation. A complete replacement is published for runtime changes;
/// readers never observe a mixture of old and new fields.
#[allow(
    clippy::struct_excessive_bools,
    reason = "the immutable wire profile records independent negotiated capabilities and runtime flags"
)]
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct SessionExportProfile {
    owner_id: u64,
    generation: u64,
    local_asn: u32,
    global_asn: u32,
    local_asn_mode: LocalAsnMode,
    local_router_id: Ipv4Addr,
    local_role: Option<BgpRole>,
    route_server_client: bool,
    route_reflector_client: bool,
    send_non_transitive_extended_communities: bool,
    remove_private_as: RemovePrivateAs,
    /// The neighbor's AS when `as_override` replaces it in the path. The AS
    /// is part of the encoding then, so neighbors in other ASes must differ.
    as_override: Option<u32>,
    cluster_id: Option<Ipv4Addr>,
    configured_local_ipv6_nexthop: Option<Ipv6Addr>,
    /// Encoding rules consume the remote ASN only through this class and
    /// `as_override`. Any further rule that depends on the ASN value must add
    /// it to this immutable profile before sharing wire results.
    is_ebgp: bool,
    four_octet_as: bool,
    extended_messages: bool,
    extended_nexthop_ipv4: bool,
    extended_nexthop_vpnv4: bool,
    extended_nexthop_labeled_ipv4: bool,
    add_path_send_families: Arc<[(Afi, Safi)]>,
    pub(super) peer_llgr_families: Arc<[(Afi, Safi)]>,
    local_addr: Option<IpAddr>,
    scoped_link_local_peer: bool,
    link_local_next_hop: bool,
    next_hop_scope: Option<rustbgpd_rib::NextHopScope>,
    advertise_graceful_shutdown: bool,
}

impl std::fmt::Debug for SessionExportProfile {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SessionExportProfile")
            .field("owner_id", &self.owner_id)
            .field("generation", &self.generation)
            .field("local_asn", &self.local_asn)
            .field("global_asn", &self.global_asn)
            .field("local_asn_mode", &self.local_asn_mode)
            .field("local_router_id", &self.local_router_id)
            .field("local_role", &self.local_role)
            .field("route_server_client", &self.route_server_client)
            .field("route_reflector_client", &self.route_reflector_client)
            .field(
                "send_non_transitive_extended_communities",
                &self.send_non_transitive_extended_communities,
            )
            .field("remove_private_as", &self.remove_private_as)
            .field("as_override", &self.as_override)
            .field("cluster_id", &self.cluster_id)
            .field(
                "configured_local_ipv6_nexthop",
                &self.configured_local_ipv6_nexthop,
            )
            .field("is_ebgp", &self.is_ebgp)
            .field("four_octet_as", &self.four_octet_as)
            .field("extended_messages", &self.extended_messages)
            .field("extended_nexthop_ipv4", &self.extended_nexthop_ipv4)
            .field("extended_nexthop_vpnv4", &self.extended_nexthop_vpnv4)
            .field(
                "extended_nexthop_labeled_ipv4",
                &self.extended_nexthop_labeled_ipv4,
            )
            .field("add_path_send_families", &self.add_path_send_families)
            .field("peer_llgr_families", &self.peer_llgr_families)
            .field("local_addr", &self.local_addr)
            .field("scoped_link_local_peer", &self.scoped_link_local_peer)
            .field("link_local_next_hop", &self.link_local_next_hop)
            .field("next_hop_scope", &self.next_hop_scope)
            .field(
                "advertise_graceful_shutdown",
                &self.advertise_graceful_shutdown,
            )
            .finish()
    }
}

/// An injected route with an unspecified next hop asks for next-hop self on
/// every session, route-server clients included; an explicit export-policy
/// next-hop action still wins. The stored next hop stays unspecified, so
/// this is resolved here, per session, for live and probe paths alike.
fn local_self_next_hop<'a>(
    route: &Route,
    nh_override: Option<&'a rustbgpd_policy::NextHopAction>,
) -> Option<&'a rustbgpd_policy::NextHopAction> {
    nh_override
        .or_else(|| is_injected_self_route(route).then_some(&rustbgpd_policy::NextHopAction::Self_))
}

/// Whether `route` was injected with next-hop self. Export policy can rewrite
/// `route.next_hop` before export (the RIB's export memo) while the stored
/// `NEXT_HOP` keeps the `0.0.0.0` sentinel, so either one carries the intent.
fn is_injected_self_route(route: &Route) -> bool {
    route.origin_type == rustbgpd_rib::RouteOrigin::Local
        && (route.next_hop.is_unspecified()
            || route.attributes.iter().any(
                |attr| matches!(attr, PathAttribute::NextHop(next_hop) if next_hop.is_unspecified()),
            ))
}

#[cfg(test)]
thread_local! {
    pub(super) static PREPARED_UNICAST_BUNDLES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(super) static UNICAST_PROBE_BUILDS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(super) static EXACT_BATCH_ROWS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(super) static LAST_UNICAST_PROBE_CACHE_CAPACITIES: std::cell::Cell<(usize, usize)> =
        const { std::cell::Cell::new((0, 0)) };
    pub(super) static REUSED_EXACT_LENGTHS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };

    pub(super) static WIRE_HOP_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };

    /// IPv6 next-hop fallback warnings emitted on this thread, so a test can
    /// pin the warning count without depending on tracing callsite interest,
    /// which is process-wide.
    pub(super) static IPV6_NEXT_HOP_FALLBACKS: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

/// RFC 9494 §§4.3, 4.5, 4.6: the capabilities identify a helper. Their
/// tuples govern retention of its own paths, not receipt of stale paths.
fn llgr_export_families(neg: &super::NegotiatedSession) -> &[(Afi, Safi)] {
    use rustbgpd_wire::Capability;
    let caps = &neg.peer_capabilities;
    if caps
        .iter()
        .any(|c| matches!(c, Capability::LongLivedGracefulRestart(_)))
        && caps
            .iter()
            .any(|c| matches!(c, Capability::GracefulRestart { .. }))
    {
        &neg.negotiated_families
    } else {
        &[]
    }
}

/// The neighbor's AS when `as_override` applies to this session. An iBGP
/// session and a route-server client send the path unchanged.
fn overridden_asn(config: &TransportConfig, remote_asn: u32) -> Option<u32> {
    (config.session_options.as_override == Some(true)
        && !config.route_server_client
        && remote_asn != config.peer.local_asn)
        .then_some(remote_asn)
}

impl SessionExportProfile {
    /// Whether two profiles produce identical bytes for the same candidate.
    ///
    /// Snapshot identity, generation, and the negotiated message ceiling do
    /// not affect the bytes. Exhaustively destructuring `Self` without `..`
    /// keeps newly-added wire inputs in this proof by default (adding a field
    /// fails to compile until classified here) without cloning either profile.
    /// The remote ASN counts only with `as_override`. Every other rule
    /// consumes just the stored eBGP/iBGP class.
    pub(super) fn has_same_wire_encoding(&self, other: &Self) -> bool {
        let Self {
            owner_id: _,
            generation: _,
            local_asn,
            global_asn,
            local_asn_mode,
            local_router_id,
            local_role,
            route_server_client,
            route_reflector_client,
            send_non_transitive_extended_communities,
            remove_private_as,
            as_override,
            cluster_id,
            configured_local_ipv6_nexthop,
            is_ebgp,
            four_octet_as,
            extended_messages: _,
            extended_nexthop_ipv4,
            extended_nexthop_vpnv4,
            extended_nexthop_labeled_ipv4,
            add_path_send_families,
            peer_llgr_families,
            local_addr,
            scoped_link_local_peer,
            link_local_next_hop,
            next_hop_scope,
            advertise_graceful_shutdown,
        } = self;
        *local_addr == other.local_addr
            && *remove_private_as == other.remove_private_as
            && *as_override == other.as_override
            && *four_octet_as == other.four_octet_as
            && *advertise_graceful_shutdown == other.advertise_graceful_shutdown
            && *send_non_transitive_extended_communities
                == other.send_non_transitive_extended_communities
            && *extended_nexthop_ipv4 == other.extended_nexthop_ipv4
            && *extended_nexthop_vpnv4 == other.extended_nexthop_vpnv4
            && *extended_nexthop_labeled_ipv4 == other.extended_nexthop_labeled_ipv4
            && *link_local_next_hop == other.link_local_next_hop
            && *scoped_link_local_peer == other.scoped_link_local_peer
            && *is_ebgp == other.is_ebgp
            && *route_server_client == other.route_server_client
            && *route_reflector_client == other.route_reflector_client
            && *local_asn == other.local_asn
            && *global_asn == other.global_asn
            && *local_asn_mode == other.local_asn_mode
            && *local_router_id == other.local_router_id
            && *local_role == other.local_role
            && *cluster_id == other.cluster_id
            && *configured_local_ipv6_nexthop == other.configured_local_ipv6_nexthop
            && *next_hop_scope == other.next_hop_scope
            && (Arc::ptr_eq(add_path_send_families, &other.add_path_send_families)
                || add_path_send_families == &other.add_path_send_families)
            && (Arc::ptr_eq(peer_llgr_families, &other.peer_llgr_families)
                || peer_llgr_families == &other.peer_llgr_families)
    }

    pub(super) fn capture(session: &PeerSession) -> Self {
        let stream_local_addr = session
            .read_half
            .as_ref()
            .and_then(|half| half.local_addr().ok())
            .map(|addr| addr.ip());
        #[cfg(test)]
        let local_addr = session.export_local_addr_override.or(stream_local_addr);
        #[cfg(not(test))]
        let local_addr = stream_local_addr;
        let scoped_link_local_peer = matches!(session.peer_ip, IpAddr::V6(v6) if is_ipv6_link_local(&v6))
            && session.config.peer_interface.is_some()
            && session.config.peer_scope_id.is_some();
        let remote_asn = (session.negotiated.as_ref())
            .map_or(session.config.peer.remote_asn, |neg| neg.peer_asn);
        Self {
            owner_id: 0,
            generation: 0,
            local_asn: session.config.peer.local_asn,
            global_asn: session.config.peer.global_asn,
            local_asn_mode: session.config.peer.local_asn_mode,
            local_router_id: session.config.peer.local_router_id,
            local_role: session.config.peer.local_role,
            route_server_client: session.config.route_server_client,
            route_reflector_client: session.config.route_reflector_client,
            send_non_transitive_extended_communities: session
                .config
                .send_non_transitive_extended_communities,
            remove_private_as: session.config.remove_private_as,
            as_override: overridden_asn(&session.config, remote_asn),
            cluster_id: session.config.cluster_id,
            configured_local_ipv6_nexthop: session.config.local_ipv6_nexthop,
            is_ebgp: remote_asn != session.config.peer.local_asn,
            four_octet_as: session
                .negotiated
                .as_ref()
                .is_some_and(|neg| neg.four_octet_as),
            extended_messages: session
                .negotiated
                .as_ref()
                .is_some_and(|neg| neg.peer_extended_message),
            extended_nexthop_ipv4: session.negotiated.as_ref().is_some_and(|neg| {
                neg.extended_nexthop_families
                    .get(&(Afi::Ipv4, Safi::Unicast))
                    .is_some_and(|afi| *afi == Afi::Ipv6)
            }),
            extended_nexthop_vpnv4: session.negotiated.as_ref().is_some_and(|neg| {
                neg.extended_nexthop_families
                    .get(&(Afi::Ipv4, Safi::MplsVpn))
                    .is_some_and(|afi| *afi == Afi::Ipv6)
            }),
            extended_nexthop_labeled_ipv4: session.negotiated.as_ref().is_some_and(|neg| {
                neg.extended_nexthop_families
                    .get(&(Afi::Ipv4, Safi::LabeledUnicast))
                    .is_some_and(|afi| *afi == Afi::Ipv6)
            }),
            add_path_send_families: Arc::from(
                session
                    .negotiated
                    .as_ref()
                    .map(|neg| {
                        neg.add_path_families
                            .iter()
                            .filter_map(|(&family, mode)| {
                                matches!(
                                    mode,
                                    rustbgpd_wire::AddPathMode::Send
                                        | rustbgpd_wire::AddPathMode::Both
                                )
                                .then_some(family)
                            })
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default(),
            ),
            peer_llgr_families: Arc::from(
                session
                    .negotiated
                    .as_deref()
                    .map(llgr_export_families)
                    .unwrap_or_default(),
            ),
            local_addr,
            scoped_link_local_peer,
            link_local_next_hop: session
                .negotiated
                .as_ref()
                .is_some_and(|n| n.link_local_next_hop),
            next_hop_scope: session.link_local_next_hop_scope.clone(),
            advertise_graceful_shutdown: session.advertise_graceful_shutdown,
        }
    }

    pub(super) fn initial(
        config: &TransportConfig,
        local_addr: Option<IpAddr>,
        advertise_graceful_shutdown: bool,
    ) -> Self {
        let peer_ip = config.remote_addr.ip();
        Self {
            owner_id: 0,
            generation: 0,
            local_asn: config.peer.local_asn,
            global_asn: config.peer.global_asn,
            local_asn_mode: config.peer.local_asn_mode,
            local_router_id: config.peer.local_router_id,
            local_role: config.peer.local_role,
            route_server_client: config.route_server_client,
            route_reflector_client: config.route_reflector_client,
            send_non_transitive_extended_communities: config
                .send_non_transitive_extended_communities,
            remove_private_as: config.remove_private_as,
            as_override: overridden_asn(config, config.peer.remote_asn),
            cluster_id: config.cluster_id,
            configured_local_ipv6_nexthop: config.local_ipv6_nexthop,
            is_ebgp: config.peer.remote_asn != config.peer.local_asn,
            four_octet_as: false,
            extended_messages: false,
            extended_nexthop_ipv4: false,
            extended_nexthop_vpnv4: false,
            extended_nexthop_labeled_ipv4: false,
            add_path_send_families: Arc::from(Vec::new()),
            peer_llgr_families: Arc::from(Vec::new()),
            local_addr,
            scoped_link_local_peer: matches!(peer_ip, IpAddr::V6(v6) if is_ipv6_link_local(&v6))
                && config.peer_interface.is_some()
                && config.peer_scope_id.is_some(),
            link_local_next_hop: false,
            next_hop_scope: PeerSession::link_local_next_hop_scope_from_config(config),
            advertise_graceful_shutdown,
        }
    }

    pub(crate) const fn generation(&self) -> u64 {
        self.generation
    }

    pub(super) fn four_octet_as(&self) -> bool {
        self.four_octet_as
    }

    pub(super) fn is_ebgp(&self) -> bool {
        self.is_ebgp
    }

    fn outbound_as_prepend(&self) -> Vec<u32> {
        let include_global = self.local_asn != self.global_asn
            && matches!(
                self.local_asn_mode,
                LocalAsnMode::KeepGlobal | LocalAsnMode::PrependBoth
            )
            && (self.remove_private_as == RemovePrivateAs::Disabled
                || !is_private_asn(self.global_asn));
        if include_global {
            vec![self.local_asn, self.global_asn]
        } else {
            vec![self.local_asn]
        }
    }

    /// The `AS_PATH` an ordinary eBGP neighbor gets. Export policy has run
    /// already. Private ASNs go first, then our AS takes the place of the
    /// neighbor's, and our own prepends come last, in front.
    fn prepend_outbound_as_path(&self, as_path: &AsPath) -> AsPath {
        let mut cleaned = remove_private_asns(as_path, self.remove_private_as, self.local_asn);
        if let Some(neighbor) = self.as_override {
            for segment in &mut cleaned.segments {
                let (AsPathSegment::AsSequence(asns) | AsPathSegment::AsSet(asns)) = segment;
                for asn in asns.iter_mut().filter(|asn| **asn == neighbor) {
                    *asn = self.local_asn;
                }
            }
        }
        let prepend = self.outbound_as_prepend();
        let mut new_segments = vec![AsPathSegment::AsSequence(prepend)];
        for segment in &cleaned.segments {
            match segment {
                AsPathSegment::AsSequence(asns) => {
                    if let Some(AsPathSegment::AsSequence(last)) = new_segments.last_mut() {
                        last.extend(asns);
                    } else {
                        new_segments.push(AsPathSegment::AsSequence(asns.clone()));
                    }
                }
                AsPathSegment::AsSet(asns) => {
                    new_segments.push(AsPathSegment::AsSet(asns.clone()));
                }
            }
        }
        AsPath {
            segments: new_segments,
        }
    }

    /// Profile-level mirror of `PeerSession::otc_egress_blocks_unicast`
    /// (RFC 9234 egress gate), evaluated from the captured `local_role` so
    /// the update-group shared encoder applies the identical filter the
    /// per-session path would.
    pub(super) fn otc_blocks_unicast_egress(&self, route: &Route) -> bool {
        has_otc(&route.attributes)
            && matches!(
                self.local_role,
                Some(BgpRole::Customer | BgpRole::Peer | BgpRole::RouteServerClient)
            )
    }

    pub(super) fn add_path_send(&self, family: (Afi, Safi)) -> bool {
        self.add_path_send_families.contains(&family)
    }

    pub(crate) fn max_message_len(&self) -> usize {
        usize::from(if self.extended_messages {
            rustbgpd_wire::EXTENDED_MAX_MESSAGE_LEN
        } else {
            rustbgpd_wire::MAX_MESSAGE_LEN
        })
    }

    pub(super) fn use_extended_nexthop_ipv4(&self) -> bool {
        self.extended_nexthop_ipv4
    }

    pub(super) const fn is_scoped_link_local_peer(&self) -> bool {
        self.scoped_link_local_peer
    }

    #[cfg(test)]
    pub(super) fn next_hop_scope(&self) -> Option<&rustbgpd_rib::NextHopScope> {
        self.next_hop_scope.as_ref()
    }

    pub(super) const fn local_addr(&self) -> Option<IpAddr> {
        self.local_addr
    }

    /// The IPv4 address a next-hop-self rewrite advertises: the socket's
    /// IPv4 address. IPv6 transport has none, and the router ID is no
    /// substitute (nothing makes it reachable), so a route that needs one is
    /// refused there. A profile without a socket (before connect, and unit
    /// fixtures) encodes nothing for the wire and keeps the router ID.
    pub(super) fn local_ipv4(&self) -> Option<Ipv4Addr> {
        match self.local_addr {
            Some(IpAddr::V4(v4)) => Some(v4),
            Some(IpAddr::V6(_)) => None,
            None => Some(self.local_router_id),
        }
    }

    /// Whether this eBGP session refuses every IPv4 unicast route that needs
    /// its own next hop: IPv6 transport, no Extended Next Hop, so no local
    /// IPv4 address (a scoped link-local session withholds IPv4 instead).
    pub(super) fn refuses_local_ipv4_next_hop(&self) -> bool {
        self.is_ebgp
            && !self.route_server_client
            && !self.extended_nexthop_ipv4
            && !self.scoped_link_local_peer
            && self.local_ipv4().is_none()
    }

    pub(super) fn local_ipv6(&self) -> Option<Ipv6Addr> {
        self.local_addr.and_then(|addr| match addr {
            IpAddr::V6(v6) => Some(v6),
            IpAddr::V4(_) => None,
        })
    }

    pub(super) fn usable_ipv4_extended_nexthop_ipv6(
        &self,
        candidate: Option<Ipv6Addr>,
    ) -> Option<Ipv6Addr> {
        candidate.filter(|addr| {
            rustbgpd_wire::is_valid_ipv6_nexthop(addr)
                || (self.scoped_link_local_peer && is_ipv6_link_local(addr))
        })
    }

    /// RFC 8950 §5: match the transport family when advertising our own
    /// address. A socketless profile's router ID is not an IPv4 socket, and
    /// an address the receiver rejects cannot be preferred.
    pub(super) fn prefers_ipv4_self(&self) -> bool {
        !self.scoped_link_local_peer
            && matches!(
                self.local_addr,
                Some(IpAddr::V4(addr)) if rustbgpd_wire::is_valid_ipv4_nexthop(&addr)
            )
    }

    fn local_extended_nexthop_ipv4(&self, local_ipv4: Option<Ipv4Addr>) -> Option<IpAddr> {
        if self.prefers_ipv4_self() {
            return self.local_addr;
        }
        self.usable_ipv4_extended_nexthop_ipv6(
            self.configured_local_ipv6_nexthop.or(self.local_ipv6()),
        )
        .map(IpAddr::V6)
        .or(local_ipv4
            .filter(|_| !self.scoped_link_local_peer)
            .map(IpAddr::V4))
    }

    pub(super) fn usable_ipv6_unicast_next_hop(
        candidate: Option<Ipv6Addr>,
        scoped_link_local_negotiated: bool,
    ) -> Option<Ipv6Addr> {
        candidate.filter(|addr| {
            rustbgpd_wire::is_valid_ipv6_nexthop(addr)
                || (scoped_link_local_negotiated && is_ipv6_link_local(addr))
        })
    }

    pub(super) fn ipv4_mp_reach_link_local_next_hop(
        &self,
        next_hop: IpAddr,
        route: &Route,
    ) -> Option<Ipv6Addr> {
        match next_hop {
            IpAddr::V6(v6) if self.scoped_link_local_peer && is_ipv6_link_local(&v6) => {
                (!self.link_local_next_hop).then_some(v6)
            }
            _ => self.route_link_local_next_hop_for_selected_primary(next_hop, route),
        }
    }

    fn check_link_local_export(
        &self,
        next_hop: IpAddr,
        route: &Route,
        rewritten: bool,
    ) -> Result<(), ExportProbeError> {
        // A policy override alone does not prove a new scope: a specific
        // address may simply repeat the received third-party link-local hop.
        let local_rewrite = rewritten
            && (Some(next_hop) == self.local_addr
                || matches!(next_hop, IpAddr::V6(addr) if Some(addr) == self.configured_local_ipv6_nexthop));
        if matches!(next_hop, IpAddr::V6(addr) if is_ipv6_link_local(&addr))
            && (!self.scoped_link_local_peer
                || (matches!(route.prefix, Prefix::V6(_)) && !self.link_local_next_hop)
                || (!local_rewrite
                    && route.next_hop_scope.as_deref() != self.next_hop_scope.as_ref()))
        {
            return Err(ExportProbeError::LinkLocalNextHopScope);
        }
        Ok(())
    }

    pub(super) fn route_link_local_next_hop_for_selected_primary(
        &self,
        next_hop: IpAddr,
        route: &Route,
    ) -> Option<Ipv6Addr> {
        (next_hop == route.next_hop
            && !matches!(next_hop, IpAddr::V6(addr) if is_ipv6_link_local(&addr)))
        .then(|| {
            self.link_local_companion_on_its_link(
                route.link_local_next_hop,
                route.next_hop_scope.as_deref(),
            )
        })
        .flatten()
    }

    /// RFC 2545 §3 (and RFC 4659 §3.2.1.1 for `VPNv6`): a received
    /// link-local companion belongs to its own link. Forward it only between
    /// sessions bound to the same interface; everywhere else (iBGP,
    /// route-server clients, global transport) send the global-only form.
    fn link_local_companion_on_its_link(
        &self,
        companion: Option<Ipv6Addr>,
        source_scope: Option<&rustbgpd_rib::NextHopScope>,
    ) -> Option<Ipv6Addr> {
        companion.filter(|_| {
            self.next_hop_scope.is_some() && source_scope == self.next_hop_scope.as_ref()
        })
    }

    fn peer_accepts_llgr_stale(&self, family: (Afi, Safi)) -> bool {
        self.peer_llgr_families.contains(&family)
    }

    fn apply_llgr_stale_export_form(
        &self,
        attrs: &mut Vec<PathAttribute>,
        family: (Afi, Safi),
        is_ebgp: bool,
        is_llgr_stale: bool,
    ) {
        if !is_llgr_stale {
            return;
        }
        let non_llgr_ibgp = !is_ebgp && !self.peer_accepts_llgr_stale(family);
        let mut has_communities = false;
        let mut has_local_pref = false;
        for attr in attrs.iter_mut() {
            match attr {
                PathAttribute::LocalPref(local_pref) if non_llgr_ibgp => {
                    *local_pref = 0;
                    has_local_pref = true;
                }
                _ => {
                    if !has_communities && let Some(comms) = attr.communities_mut() {
                        has_communities = true;
                        if !comms.contains(&rustbgpd_wire::COMMUNITY_LLGR_STALE) {
                            comms.push(rustbgpd_wire::COMMUNITY_LLGR_STALE);
                        }
                        if non_llgr_ibgp && !comms.contains(&rustbgpd_wire::COMMUNITY_NO_EXPORT) {
                            comms.push(rustbgpd_wire::COMMUNITY_NO_EXPORT);
                        }
                    }
                }
            }
        }
        if !has_communities {
            let mut comms = vec![rustbgpd_wire::COMMUNITY_LLGR_STALE];
            if non_llgr_ibgp {
                comms.push(rustbgpd_wire::COMMUNITY_NO_EXPORT);
            }
            attrs.push(PathAttribute::Communities(comms));
        }
        if non_llgr_ibgp && !has_local_pref {
            attrs.push(PathAttribute::LocalPref(0));
        }
    }

    fn attach_graceful_shutdown_if_enabled(&self, attrs: &mut Vec<PathAttribute>) {
        if !self.advertise_graceful_shutdown {
            return;
        }
        for attr in attrs.iter_mut() {
            if let Some(comms) = attr.communities_mut() {
                if !comms.contains(&rustbgpd_wire::COMMUNITY_GRACEFUL_SHUTDOWN) {
                    comms.push(rustbgpd_wire::COMMUNITY_GRACEFUL_SHUTDOWN);
                }
                return;
            }
        }
        attrs.push(PathAttribute::Communities(vec![
            rustbgpd_wire::COMMUNITY_GRACEFUL_SHUTDOWN,
        ]));
    }

    /// Prepare one Extended Communities attribute for outbound export.
    ///
    /// The common paths allocate exactly once for a retained attribute: an
    /// unchanged attribute is cloned as usual, an all-non-transitive attribute
    /// is omitted without allocating, and only a mixed attribute builds a
    /// filtered vector.
    fn prepare_extended_communities(&self, attr: &PathAttribute) -> Option<PathAttribute> {
        fn retain_transitive<T: Copy>(
            values: &[T],
            is_transitive: impl Fn(&T) -> bool,
        ) -> Option<Vec<T>> {
            let mut has_transitive = false;
            let mut has_non_transitive = false;
            for community in values {
                if is_transitive(community) {
                    has_transitive = true;
                } else {
                    has_non_transitive = true;
                }
                if has_transitive && has_non_transitive {
                    break;
                }
            }
            if !has_non_transitive {
                return Some(values.to_vec());
            }
            if !has_transitive {
                return None;
            }
            Some(
                values
                    .iter()
                    .filter(|value| is_transitive(value))
                    .copied()
                    .collect(),
            )
        }

        if !self.is_ebgp
            || self.route_server_client
            || self.send_non_transitive_extended_communities
        {
            return Some(attr.clone());
        }

        match attr {
            PathAttribute::ExtendedCommunities(values) => {
                retain_transitive(values, |value| value.is_transitive())
                    .map(PathAttribute::ExtendedCommunities)
            }
            PathAttribute::ExtendedCommunitiesPartial(values) => {
                retain_transitive(values, |value| value.is_transitive())
                    .map(PathAttribute::ExtendedCommunitiesPartial)
            }
            PathAttribute::Ipv6ExtendedCommunities(values) => {
                retain_transitive(values, |value| value.as_bytes()[0] & 0x40 == 0)
                    .map(PathAttribute::Ipv6ExtendedCommunities)
            }
            PathAttribute::Ipv6ExtendedCommunitiesPartial(values) => {
                retain_transitive(values, |value| value.as_bytes()[0] & 0x40 == 0)
                    .map(PathAttribute::Ipv6ExtendedCommunitiesPartial)
            }
            _ => Some(attr.clone()),
        }
    }

    // RFC 4271 §5.1.4 scopes received MED to the neighboring AS. A
    // transparent route server passes it between clients (RFC 7947 §2.2.3).
    fn advertise_med(
        &self,
        origin: rustbgpd_rib::RouteOrigin,
        attrs: &rustbgpd_rib::AttrSet,
    ) -> bool {
        !self.is_ebgp
            || self.route_server_client
            || origin == rustbgpd_rib::RouteOrigin::Local
            || attrs.export_policy_med()
    }

    /// Prepare the classic unicast attribute set using only this immutable
    /// profile and the post-policy route candidate.
    #[cfg(test)]
    pub(super) fn prepare_unicast_attributes(
        &self,
        route: &Route,
        local_ipv4: Option<Ipv4Addr>,
        nh_override: Option<&rustbgpd_policy::NextHopAction>,
    ) -> Vec<PathAttribute> {
        self.prepare_unicast_attribute_bundle(route, local_ipv4, nh_override)
            .attrs
            .to_vec()
    }

    /// The prepared attributes, and whether an IPv4 route needed our own
    /// IPv4 `NEXT_HOP` when there is none (then `NEXT_HOP` is left out).
    #[expect(
        clippy::too_many_lines,
        reason = "keeps the ordered outbound attribute transformation in one auditable pass"
    )]
    fn prepare_unicast_attribute_list(
        &self,
        route: &Route,
        local_ipv4: Option<Ipv4Addr>,
        nh_override: Option<&rustbgpd_policy::NextHopAction>,
    ) -> (Vec<PathAttribute>, bool) {
        #[cfg(test)]
        super::outbound::probe_slice(super::outbound::SliceProbePoint::Prepare);
        let mut missing_local_ipv4 = false;
        let nh_override = local_self_next_hop(route, nh_override);
        // An injected next-hop-self route stores the unspecified sentinel;
        // when an inapplicable policy override falls back to the default next
        // hop, that default is self, never the sentinel.
        let self_route = is_injected_self_route(route);
        let is_ebgp = self.is_ebgp();
        let force_next_hop_self =
            matches!(nh_override, Some(rustbgpd_policy::NextHopAction::Self_));
        let route_server_client = self.route_server_client;
        let mut attrs = Vec::new();
        for attr in route.attributes.iter() {
            match attr {
                PathAttribute::AsPath(as_path) if is_ebgp && !route_server_client => {
                    attrs.push(PathAttribute::AsPath(
                        self.prepend_outbound_as_path(as_path),
                    ));
                }
                PathAttribute::NextHop(_) => {
                    // An IPv4 policy rewrite is the effective next hop even if
                    // the caller did not fold it into the attributes. An IPv6
                    // one cannot apply to the classic NEXT_HOP (RFC 8950 §4),
                    // so it takes the default below, as if no policy set one.
                    if let Some(rustbgpd_policy::NextHopAction::Specific(IpAddr::V4(next_hop))) =
                        nh_override
                    {
                        attrs.push(PathAttribute::NextHop(*next_hop));
                    } else if force_next_hop_self || self_route || (is_ebgp && !route_server_client)
                    {
                        match local_ipv4 {
                            Some(local_ipv4) => attrs.push(PathAttribute::NextHop(local_ipv4)),
                            None => missing_local_ipv4 = true,
                        }
                    } else {
                        attrs.push(attr.clone());
                    }
                }
                PathAttribute::Med(_)
                    if !self.advertise_med(route.origin_type, &route.attributes) => {}
                PathAttribute::LocalPref(_) => {
                    if !is_ebgp {
                        attrs.push(attr.clone());
                    }
                }
                PathAttribute::MpReachNlri(_) | PathAttribute::MpUnreachNlri(_) => {}
                // RFC 9552 §5.3: body NLRI may share attributes with LS MP_REACH.
                PathAttribute::Unknown(raw) if raw.type_code == attr_type::BGP_LS => {}
                PathAttribute::OriginatorId(_) | PathAttribute::ClusterList(_) if is_ebgp => {}
                PathAttribute::ExtendedCommunities(_)
                | PathAttribute::ExtendedCommunitiesPartial(_)
                | PathAttribute::Ipv6ExtendedCommunities(_)
                | PathAttribute::Ipv6ExtendedCommunitiesPartial(_) => {
                    if let Some(attr) = self.prepare_extended_communities(attr) {
                        attrs.push(attr);
                    }
                }
                _ => attrs.push(attr.clone()),
            }
        }
        if !is_ebgp
            && !attrs
                .iter()
                .any(|attr| matches!(attr, PathAttribute::LocalPref(_)))
        {
            attrs.push(PathAttribute::LocalPref(100));
        }
        if is_ebgp
            && matches!(
                self.local_role,
                Some(BgpRole::Provider | BgpRole::Peer | BgpRole::RouteServer)
            )
            && !has_otc(&attrs)
        {
            attrs.push(PathAttribute::OnlyToCustomer(self.local_asn));
        }
        if matches!(route.prefix, Prefix::V4(_))
            && !attrs
                .iter()
                .any(|attr| matches!(attr, PathAttribute::NextHop(_)))
        {
            let use_local = match nh_override {
                Some(rustbgpd_policy::NextHopAction::Specific(IpAddr::V4(_))) => false,
                Some(rustbgpd_policy::NextHopAction::Specific(IpAddr::V6(_))) => {
                    self_route || (is_ebgp && !route_server_client)
                }
                Some(rustbgpd_policy::NextHopAction::Self_) => true,
                None => is_ebgp && !route_server_client,
            };
            let next_hop = match nh_override {
                Some(rustbgpd_policy::NextHopAction::Specific(IpAddr::V4(next_hop))) => {
                    Some(*next_hop)
                }
                _ if use_local => {
                    missing_local_ipv4 |= local_ipv4.is_none();
                    local_ipv4
                }
                _ => match route.next_hop {
                    IpAddr::V4(next_hop) => Some(next_hop),
                    IpAddr::V6(_) => None,
                },
            };
            if let Some(next_hop) = next_hop {
                attrs.push(PathAttribute::NextHop(next_hop));
            }
        }
        if is_ebgp
            && !route_server_client
            && !attrs
                .iter()
                .any(|attr| matches!(attr, PathAttribute::AsPath(_)))
        {
            attrs.push(PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(self.outbound_as_prepend())],
            }));
        }
        self.apply_reflector_attributes(
            &mut attrs,
            route.origin_type,
            route.peer_router_id,
            is_ebgp,
        );
        let family = match route.prefix {
            Prefix::V4(_) => (Afi::Ipv4, Safi::Unicast),
            Prefix::V6(_) => (Afi::Ipv6, Safi::Unicast),
        };
        self.attach_graceful_shutdown_if_enabled(&mut attrs);
        let is_llgr_stale = route.status.is_llgr_stale() || route.attributes.summary().llgr_stale();
        self.apply_llgr_stale_export_form(&mut attrs, family, is_ebgp, is_llgr_stale);
        (attrs, missing_local_ipv4)
    }

    fn prepare_mp_attributes(
        &self,
        attributes: &rustbgpd_rib::AttrSet,
        origin_type: rustbgpd_rib::RouteOrigin,
        peer_router_id: Ipv4Addr,
        family: (Afi, Safi),
        is_llgr_stale: bool,
    ) -> Vec<PathAttribute> {
        #[cfg(test)]
        super::outbound::probe_slice(super::outbound::SliceProbePoint::Prepare);
        let is_ebgp = self.is_ebgp();
        let mut attrs = Vec::new();
        for attr in attributes.iter() {
            match attr {
                PathAttribute::AsPath(as_path) if is_ebgp && !self.route_server_client => {
                    attrs.push(PathAttribute::AsPath(
                        self.prepend_outbound_as_path(as_path),
                    ));
                }
                PathAttribute::NextHop(_)
                | PathAttribute::MpReachNlri(_)
                | PathAttribute::MpUnreachNlri(_) => {}
                PathAttribute::Unknown(raw)
                    if raw.type_code == attr_type::BGP_LS && family.0 != Afi::BgpLs => {}
                PathAttribute::Med(_) if !self.advertise_med(origin_type, attributes) => {}
                PathAttribute::LocalPref(_) => {
                    if !is_ebgp {
                        attrs.push(attr.clone());
                    }
                }
                PathAttribute::OriginatorId(_) | PathAttribute::ClusterList(_) if is_ebgp => {}
                PathAttribute::ExtendedCommunities(_)
                | PathAttribute::ExtendedCommunitiesPartial(_)
                | PathAttribute::Ipv6ExtendedCommunities(_)
                | PathAttribute::Ipv6ExtendedCommunitiesPartial(_) => {
                    if let Some(attr) = self.prepare_extended_communities(attr) {
                        attrs.push(attr);
                    }
                }
                _ => attrs.push(attr.clone()),
            }
        }
        if !is_ebgp
            && !attrs
                .iter()
                .any(|attr| matches!(attr, PathAttribute::LocalPref(_)))
        {
            attrs.push(PathAttribute::LocalPref(100));
        }
        if is_ebgp
            && !self.route_server_client
            && !attrs
                .iter()
                .any(|attr| matches!(attr, PathAttribute::AsPath(_)))
        {
            attrs.push(PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(self.outbound_as_prepend())],
            }));
        }
        self.apply_reflector_attributes(&mut attrs, origin_type, peer_router_id, is_ebgp);
        self.attach_graceful_shutdown_if_enabled(&mut attrs);
        let is_llgr_stale = is_llgr_stale || attributes.summary().llgr_stale();
        self.apply_llgr_stale_export_form(&mut attrs, family, is_ebgp, is_llgr_stale);
        attrs
    }

    fn apply_reflector_attributes(
        &self,
        attrs: &mut Vec<PathAttribute>,
        origin_type: rustbgpd_rib::RouteOrigin,
        peer_router_id: Ipv4Addr,
        is_ebgp: bool,
    ) {
        if is_ebgp || origin_type != rustbgpd_rib::RouteOrigin::Ibgp {
            return;
        }
        let Some(cluster_id) = self.cluster_id else {
            return;
        };
        if !attrs
            .iter()
            .any(|attr| matches!(attr, PathAttribute::OriginatorId(_)))
        {
            attrs.push(PathAttribute::OriginatorId(peer_router_id));
        }
        if let Some(ids) = attrs.iter_mut().find_map(|attr| match attr {
            PathAttribute::ClusterList(ids) => Some(ids),
            _ => None,
        }) {
            ids.insert(0, cluster_id);
        } else {
            attrs.push(PathAttribute::ClusterList(vec![cluster_id]));
        }
    }

    pub(super) fn prepare_flowspec_attributes(&self, route: &FlowSpecRoute) -> Vec<PathAttribute> {
        self.prepare_mp_attributes(
            &route.attributes,
            route.origin_type,
            route.peer_router_id,
            route.family(),
            route.is_llgr_stale,
        )
    }

    pub(super) fn prepare_evpn_attributes(&self, route: &EvpnRibRoute) -> Vec<PathAttribute> {
        self.prepare_mp_attributes(
            &route.attributes,
            route.origin_type,
            route.peer_router_id,
            (Afi::L2Vpn, Safi::Evpn),
            route.is_llgr_stale,
        )
    }

    pub(super) fn prepare_bgpls_attributes(&self, route: &BgpLsRibRoute) -> Vec<PathAttribute> {
        self.prepare_mp_attributes(
            &route.attributes,
            route.origin_type,
            route.peer_router_id,
            route.family.to_afi_safi(),
            route.is_llgr_stale,
        )
    }

    pub(super) fn prepare_vpn_attributes(&self, route: &VpnRibRoute) -> Vec<PathAttribute> {
        self.prepare_mp_attributes(
            &route.attributes,
            route.origin_type,
            route.peer_router_id,
            route.afi_safi(),
            route.status.is_llgr_stale(),
        )
    }

    pub(super) fn prepare_labeled_attributes(&self, route: &LabeledRibRoute) -> Vec<PathAttribute> {
        self.prepare_mp_attributes(
            &route.attributes,
            route.origin_type,
            route.peer_router_id,
            route.afi_safi(),
            route.is_llgr_stale,
        )
    }

    /// RFC 4684 §3.2(i): when advertising a non-default local-AS RT membership
    /// NLRI to a route-reflector client over iBGP, set `ORIGINATOR_ID` to our
    /// router ID and the next hop to our local address for the session so a
    /// client does not drop a reflected membership whose winning path from
    /// another peer carried its own `ORIGINATOR_ID`. (RIB distribution never
    /// sends a peer's own winning path back to that peer.)
    fn rtc_uses_local_client_attributes(&self, route: &RtcRibRoute) -> bool {
        !self.is_ebgp
            && self.route_reflector_client
            && !route.nlri.is_default()
            && route.nlri.origin_as == self.local_asn
    }

    pub(super) fn prepare_rtc_attributes(&self, route: &RtcRibRoute) -> Vec<PathAttribute> {
        let mut attrs = self.prepare_mp_attributes(
            &route.attributes,
            route.origin_type,
            route.peer_router_id,
            (Afi::Ipv4, Safi::RtConstrain),
            route.is_llgr_stale,
        );
        if self.rtc_uses_local_client_attributes(route) {
            if let Some(originator) = attrs.iter_mut().find_map(|attr| match attr {
                PathAttribute::OriginatorId(id) => Some(id),
                _ => None,
            }) {
                *originator = self.local_router_id;
            } else {
                attrs.push(PathAttribute::OriginatorId(self.local_router_id));
            }
        }
        attrs
    }

    /// Resolve the local wire next hop for RTC (`MP_REACH_NLRI`, SAFI 132).
    /// Receivers reject a loopback next hop, and accept a bare link-local one
    /// only for unicast even when the link-local capability is negotiated. So
    /// the session address is used only if it is a valid next hop. Otherwise an
    /// IPv6 session falls back to a valid configured `local_ipv6_nexthop`, and
    /// every session to the 4-octet router ID.
    fn local_rtc_next_hop(&self) -> IpAddr {
        match self.local_addr {
            Some(IpAddr::V6(v6)) => Some(v6)
                .filter(rustbgpd_wire::is_valid_ipv6_nexthop)
                .or(self
                    .configured_local_ipv6_nexthop
                    .filter(rustbgpd_wire::is_valid_ipv6_nexthop))
                .map_or(IpAddr::V4(self.local_router_id), IpAddr::V6),
            Some(IpAddr::V4(v4)) if !v4.is_loopback() => IpAddr::V4(v4),
            _ => IpAddr::V4(self.local_router_id),
        }
    }

    pub(super) fn rtc_next_hop(&self, route: &RtcRibRoute) -> IpAddr {
        if route.next_hop.is_unspecified() || self.rtc_uses_local_client_attributes(route) {
            self.local_rtc_next_hop()
        } else {
            route.next_hop
        }
    }

    pub(super) fn prepare_flowspec_candidate(
        &self,
        route: &FlowSpecRoute,
    ) -> PreparedMpCandidate<FlowSpecNlri> {
        let (afi, safi) = route.family();
        PreparedMpCandidate {
            afi,
            safi,
            next_hop: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            link_local_next_hop: None,
            attrs: self.prepare_flowspec_attributes(route),
            nlri: FlowSpecNlri::new(route.rd, route.rule.clone()),
        }
    }

    pub(super) fn prepare_evpn_candidate(
        &self,
        route: &EvpnRibRoute,
    ) -> PreparedMpCandidate<EvpnRoute> {
        Self::prepare_evpn_candidate_with(route, || self.prepare_evpn_attributes(route))
    }

    pub(super) fn prepare_evpn_candidate_with<A>(
        route: &EvpnRibRoute,
        attrs: impl FnOnce() -> A,
    ) -> PreparedMpCandidate<EvpnRoute, A> {
        PreparedMpCandidate {
            afi: Afi::L2Vpn,
            safi: Safi::Evpn,
            next_hop: route.next_hop,
            link_local_next_hop: None,
            attrs: attrs(),
            nlri: route.route.clone(),
        }
    }

    /// [`Self::prepare_mp_attributes`] memoized per source attribute `Arc`
    /// within one envelope (see [`MpAttrCache`]).
    pub(super) fn prepare_mp_attributes_cached<'a>(
        &self,
        cache: &mut MpAttrCache<'a>,
        attributes: &'a Arc<rustbgpd_rib::AttrSet>,
        origin_type: rustbgpd_rib::RouteOrigin,
        peer_router_id: Ipv4Addr,
        family: (Afi, Safi),
        is_llgr_stale: bool,
    ) -> Arc<Vec<PathAttribute>> {
        let is_llgr_stale = is_llgr_stale || attributes.summary().llgr_stale();
        let key = MpAttrCacheKey {
            attrs_ptr: Arc::as_ptr(attributes) as usize,
            origin_type: Self::route_origin_key(origin_type),
            peer_router_id,
            family,
            is_llgr_stale,
        };
        Arc::clone(cache.0.entry(key).or_insert_with(|| {
            Arc::new(self.prepare_mp_attributes(
                attributes,
                origin_type,
                peer_router_id,
                family,
                is_llgr_stale,
            ))
        }))
    }

    pub(super) fn prepare_bgpls_candidate(
        &self,
        route: &BgpLsRibRoute,
    ) -> PreparedMpCandidate<rustbgpd_wire::bgpls::BgpLsNlri> {
        let (afi, safi) = route.family.to_afi_safi();
        PreparedMpCandidate {
            afi,
            safi,
            next_hop: route.next_hop,
            link_local_next_hop: None,
            attrs: self.prepare_bgpls_attributes(route),
            nlri: route.nlri.clone(),
        }
    }

    pub(super) fn prepare_vpn_candidate(
        &self,
        route: &VpnRibRoute,
    ) -> Result<PreparedMpCandidate<rustbgpd_wire::VpnNlriEntry>, ExportProbeError> {
        self.prepare_vpn_candidate_with(route, || self.prepare_vpn_attributes(route))
    }

    pub(super) fn prepare_vpn_candidate_with<A>(
        &self,
        route: &VpnRibRoute,
        attrs: impl FnOnce() -> A,
    ) -> Result<PreparedMpCandidate<rustbgpd_wire::VpnNlriEntry, A>, ExportProbeError> {
        let (afi, safi) = route.afi_safi();
        refuse_multiple_labels(&route.nlri.labels)?;
        // RFC 8950 §5: reflect the received next-hop encoding unchanged,
        // but only to a recipient that advertised support for that encoding.
        if afi == Afi::Ipv4 && route.next_hop.is_ipv6() && !self.extended_nexthop_vpnv4 {
            return Err(ExportProbeError::Vpnv4RequiresExtendedNextHop);
        }
        // RFC 4659 §3.2.1: a VPNv6 next hop is an RD-prefixed IPv6 address.
        // Refuse rather than encode a 12-octet RD + IPv4 one.
        if afi == Afi::Ipv6 && route.next_hop.is_ipv4() {
            return Err(ExportProbeError::RouteWithoutIpv6NextHop);
        }
        let link_local_next_hop = self.link_local_companion_on_its_link(
            route.link_local_next_hop,
            route.next_hop_scope.as_deref(),
        );
        // RFC 4659 §3.2.1.1: :: means there is no global address to
        // advertise off-link. The label stays bound to the original hop.
        if afi == Afi::Ipv6
            && route.next_hop.is_unspecified()
            && (!self.scoped_link_local_peer || link_local_next_hop.is_none())
        {
            return Err(ExportProbeError::LinkLocalNextHopScope);
        }
        Ok(PreparedMpCandidate {
            afi,
            safi,
            next_hop: route.next_hop,
            link_local_next_hop,
            attrs: attrs(),
            nlri: rustbgpd_wire::VpnNlriEntry {
                path_id: route.path_id,
                nlri: route.nlri.clone(),
            },
        })
    }

    pub(super) fn prepare_labeled_candidate(
        &self,
        route: &LabeledRibRoute,
    ) -> Result<PreparedMpCandidate<rustbgpd_wire::LabeledNlriEntry>, ExportProbeError> {
        self.prepare_labeled_candidate_with(route, || self.prepare_labeled_attributes(route))
    }

    pub(super) fn prepare_labeled_candidate_with<A>(
        &self,
        route: &LabeledRibRoute,
        attrs: impl FnOnce() -> A,
    ) -> Result<PreparedMpCandidate<rustbgpd_wire::LabeledNlriEntry, A>, ExportProbeError> {
        let (afi, safi) = route.afi_safi();
        refuse_multiple_labels(&route.nlri.labels)?;
        // RFC 8277 / RFC 2545 §3: a labeled-IPv6 next hop is 16 or 32
        // octets. Refuse rather than encode a 4-octet one.
        if afi == Afi::Ipv6 && route.next_hop.is_ipv4() {
            return Err(ExportProbeError::RouteWithoutIpv6NextHop);
        }
        // RFC 8950 §5: an IPv6 next hop on labeled IPv4 (AFI 1 / SAFI 4)
        // needs the recipient's <1,4,2> Extended Next Hop support.
        if afi == Afi::Ipv4 && route.next_hop.is_ipv6() && !self.extended_nexthop_labeled_ipv4 {
            return Err(ExportProbeError::Ipv4RequiresExtendedNextHop);
        }
        Ok(PreparedMpCandidate {
            afi,
            safi,
            next_hop: route.next_hop,
            link_local_next_hop: self.link_local_companion_on_its_link(
                route.link_local_next_hop,
                route.next_hop_scope.as_deref(),
            ),
            attrs: attrs(),
            nlri: rustbgpd_wire::LabeledNlriEntry {
                path_id: route.path_id,
                nlri: route.nlri.clone(),
            },
        })
    }

    pub(super) fn prepare_rtc_candidate(
        &self,
        route: &RtcRibRoute,
    ) -> PreparedMpCandidate<rustbgpd_wire::RtcNlri> {
        PreparedMpCandidate {
            afi: Afi::Ipv4,
            safi: Safi::RtConstrain,
            next_hop: self.rtc_next_hop(route),
            link_local_next_hop: None,
            attrs: self.prepare_rtc_attributes(route),
            nlri: route.nlri,
        }
    }

    #[cfg(test)]
    pub(super) fn with_test_ebgp(mut self, is_ebgp: bool) -> Self {
        self.is_ebgp = is_ebgp;
        self
    }

    #[cfg(test)]
    pub(super) fn with_test_local_addr(mut self, local_addr: Option<IpAddr>) -> Self {
        self.local_addr = local_addr;
        self
    }

    /// Prepare one post-policy unicast route from this profile. Live grouping
    /// and exact preflight both consume this result, including policy next-hop
    /// override, socket/config next-hop selection, ENHE, and link-local form.
    #[allow(dead_code, reason = "crate-private high-level LAN-361 probe bridge")]
    pub(crate) fn prepare_unicast_candidate(
        &self,
        route: &Route,
        next_hop_override: Option<&rustbgpd_policy::NextHopAction>,
    ) -> Result<PreparedUnicastCandidate, ExportProbeError> {
        let mut attrs =
            self.prepare_unicast_attribute_bundle(route, self.local_ipv4(), next_hop_override);
        self.finish_unicast_candidate(route, next_hop_override, &mut attrs)
    }

    pub(super) fn prepare_unicast_attribute_bundle(
        &self,
        route: &Route,
        local_ipv4: Option<Ipv4Addr>,
        next_hop_override: Option<&rustbgpd_policy::NextHopAction>,
    ) -> PreparedUnicastAttributes {
        let (attrs, missing_local_ipv4) =
            self.prepare_unicast_attribute_list(route, local_ipv4, next_hop_override);
        PreparedUnicastAttributes::new(attrs, missing_local_ipv4)
    }

    fn route_origin_key(origin: rustbgpd_rib::RouteOrigin) -> u8 {
        match origin {
            rustbgpd_rib::RouteOrigin::Ebgp => 0,
            rustbgpd_rib::RouteOrigin::Ibgp => 1,
            rustbgpd_rib::RouteOrigin::Local => 2,
        }
    }

    fn prepared_attr_cache_key(
        route: &Route,
        next_hop_override: Option<&rustbgpd_policy::NextHopAction>,
    ) -> PreparedAttrCacheKey {
        PreparedAttrCacheKey {
            attrs_ptr: Arc::as_ptr(&route.attributes) as usize,
            is_ipv4: matches!(route.prefix, Prefix::V4(_)),
            route_next_hop: route.next_hop,
            origin_type: Self::route_origin_key(route.origin_type),
            peer_router_id: route.peer_router_id,
            next_hop_override: next_hop_override.into(),
            is_llgr_stale: route.status.is_llgr_stale() || route.attributes.summary().llgr_stale(),
        }
    }

    /// Memoize route-varying inputs in one immutable profile; fixed fields
    /// (eBGP, the local IPv4 address and the rest of the profile) are
    /// omitted, so never reuse across peers/generations; live and probe
    /// paths share this.
    pub(super) fn prepared_unicast_attributes_cached<'c, 'r>(
        &self,
        cache: &'c mut PreparedAttrCache<'r>,
        route: &'r Route,
        next_hop_override: Option<&rustbgpd_policy::NextHopAction>,
    ) -> &'c mut PreparedUnicastAttributes {
        #[cfg(debug_assertions)]
        cache.bind(self.owner_id, self.generation);
        let key = Self::prepared_attr_cache_key(route, next_hop_override);
        cache.entries.entry(key).or_insert_with(|| {
            #[cfg(test)]
            PREPARED_UNICAST_BUNDLES.set(PREPARED_UNICAST_BUNDLES.get() + 1);
            self.prepare_unicast_attribute_bundle(route, self.local_ipv4(), next_hop_override)
        })
    }

    pub(super) fn finish_unicast_candidate(
        &self,
        route: &Route,
        next_hop_override: Option<&rustbgpd_policy::NextHopAction>,
        attrs: &mut PreparedUnicastAttributes,
    ) -> Result<PreparedUnicastCandidate, ExportProbeError> {
        let next_hop_override = local_self_next_hop(route, next_hop_override);
        let local_ipv4 = self.local_ipv4();
        let rewritten =
            next_hop_override.is_some() || (self.is_ebgp() && !self.route_server_client);
        let force_self = matches!(
            next_hop_override,
            Some(rustbgpd_policy::NextHopAction::Self_)
        );
        match route.prefix {
            Prefix::V4(prefix) if self.use_extended_nexthop_ipv4() => {
                let next_hop = match next_hop_override {
                    Some(rustbgpd_policy::NextHopAction::Specific(addr)) => *addr,
                    _ if force_self || (self.is_ebgp() && !self.route_server_client) => self
                        .local_extended_nexthop_ipv4(local_ipv4)
                        .ok_or(ExportProbeError::MissingIpv6NextHop)?,
                    _ => route.next_hop,
                };
                self.check_link_local_export(next_hop, route, rewritten)?;
                // RFC 8950 only adds the IPv6 next-hop form; an IPv4 next hop
                // keeps the classic body encoding (except on a scoped
                // link-local session, whose receivers ignore body NLRI).
                // OpenBGPD resets the session on a 4-octet IPv4 unicast
                // MP_REACH next hop even with Extended Next Hop negotiated.
                if !self.scoped_link_local_peer
                    && next_hop.is_ipv4()
                    && attrs.attrs.iter().any(|attr| {
                        matches!(attr, PathAttribute::NextHop(nh) if IpAddr::V4(*nh) == next_hop)
                    })
                {
                    return Ok(PreparedUnicastCandidate::Ipv4Body {
                        attrs: attrs.with_next_hop(),
                        entry: Ipv4NlriEntry {
                            path_id: route.path_id,
                            prefix,
                        },
                    });
                }
                Ok(PreparedUnicastCandidate::Mp {
                    afi: Afi::Ipv4,
                    next_hop,
                    link_local_next_hop: self.ipv4_mp_reach_link_local_next_hop(next_hop, route),
                    attrs: attrs.without_next_hop(),
                    entry: NlriEntry {
                        path_id: route.path_id,
                        prefix: route.prefix,
                    },
                    ipv4_mode: Ipv4UnicastMode::MpReach,
                })
            }
            Prefix::V4(prefix) => {
                // Our own IPv4 next hop is needed and this IPv6 session has none.
                if attrs.missing_local_ipv4 && !self.scoped_link_local_peer {
                    return Err(ExportProbeError::MissingIpv4NextHop);
                }
                if self.scoped_link_local_peer
                    || !attrs
                        .attrs
                        .iter()
                        .any(|attr| matches!(attr, PathAttribute::NextHop(_)))
                {
                    return Err(ExportProbeError::Ipv4RequiresExtendedNextHop);
                }
                Ok(PreparedUnicastCandidate::Ipv4Body {
                    attrs: attrs.with_next_hop(),
                    entry: Ipv4NlriEntry {
                        path_id: route.path_id,
                        prefix,
                    },
                })
            }
            Prefix::V6(_) => {
                let usable_local = Self::usable_ipv6_unicast_next_hop(
                    self.configured_local_ipv6_nexthop.or(self.local_ipv6()),
                    self.link_local_next_hop && self.scoped_link_local_peer,
                );
                let next_hop = match next_hop_override {
                    Some(rustbgpd_policy::NextHopAction::Specific(addr)) => *addr,
                    _ if force_self || (self.is_ebgp() && !self.route_server_client) => {
                        IpAddr::V6(usable_local.ok_or(ExportProbeError::MissingIpv6NextHop)?)
                    }
                    _ => route.next_hop,
                };
                // RFC 2545 §3: an IPv6 MP_REACH next hop is 16 or 32 octets.
                // Refuse rather than encode a 4-octet or an unspecified one.
                if next_hop.is_ipv4() || next_hop.is_unspecified() {
                    return Err(ExportProbeError::RouteWithoutIpv6NextHop);
                }
                self.check_link_local_export(next_hop, route, rewritten)?;
                // RFC 4760 §3: no NEXT_HOP beside MP_REACH-only NLRI, even if
                // one is stored.
                Ok(PreparedUnicastCandidate::Mp {
                    afi: Afi::Ipv6,
                    next_hop,
                    link_local_next_hop: self
                        .route_link_local_next_hop_for_selected_primary(next_hop, route),
                    attrs: attrs.without_next_hop(),
                    entry: NlriEntry {
                        path_id: route.path_id,
                        prefix: route.prefix,
                    },
                    ipv4_mode: Ipv4UnicastMode::Body,
                })
            }
        }
    }

    fn probe_prepared_unicast_announcement(
        &self,
        route: &Route,
        next_hop_override: Option<&rustbgpd_policy::NextHopAction>,
        mut attrs: PreparedUnicastAttributes,
    ) -> Result<ExactExportProbe, ExportProbeError> {
        match self.finish_unicast_candidate(route, next_hop_override, &mut attrs)? {
            PreparedUnicastCandidate::Ipv4Body { attrs, entry } => self
                .probe_ipv4_body(std::slice::from_ref(&entry), &[], &attrs)
                .map_err(Into::into),
            PreparedUnicastCandidate::Mp {
                afi,
                next_hop,
                link_local_next_hop,
                attrs,
                entry,
                ipv4_mode,
            } => self
                .probe_mp_reach(
                    afi,
                    Safi::Unicast,
                    next_hop,
                    link_local_next_hop,
                    &attrs,
                    ReachNlri::Unicast(std::slice::from_ref(&entry)),
                    ipv4_mode,
                )
                .map_err(Into::into),
        }
    }

    /// Exact unicast probe with per-call length reuse: candidates whose
    /// [`UnicastProbeShapeKey`] matches an already-probed candidate share its
    /// exact result instead of re-building a single-entry message. See the
    /// cache comment in `probe_announcements` for the exactness argument.
    fn probe_unicast_with_length_cache(
        &self,
        route: &Route,
        next_hop_override: Option<&rustbgpd_policy::NextHopAction>,
        attrs: &mut PreparedUnicastAttributes,
        length_cache: &mut FastMap<UnicastProbeShapeKey, ExactExportResult>,
    ) -> Result<ExactExportResult, ExactExportError> {
        let candidate = match self.finish_unicast_candidate(route, next_hop_override, attrs) {
            Ok(candidate) => candidate,
            Err(error) => return exact_export_result(Err(error)),
        };
        let key = match &candidate {
            PreparedUnicastCandidate::Ipv4Body { attrs, entry } => UnicastProbeShapeKey {
                attrs_ptr: Arc::as_ptr(attrs) as usize,
                mp: None,
                prefix_bits: entry.prefix.len,
            },
            PreparedUnicastCandidate::Mp {
                afi,
                next_hop,
                link_local_next_hop,
                attrs,
                entry,
                ipv4_mode,
            } => UnicastProbeShapeKey {
                attrs_ptr: Arc::as_ptr(attrs) as usize,
                mp: Some((
                    *afi,
                    *next_hop,
                    *link_local_next_hop,
                    matches!(ipv4_mode, Ipv4UnicastMode::MpReach),
                )),
                prefix_bits: match entry.prefix {
                    Prefix::V4(prefix) => prefix.len,
                    Prefix::V6(prefix) => prefix.len,
                },
            },
        };
        if let Some(hit) = length_cache.get(&key) {
            return Ok(*hit);
        }
        #[cfg(test)]
        UNICAST_PROBE_BUILDS.set(UNICAST_PROBE_BUILDS.get() + 1);
        let result = exact_export_result(match candidate {
            PreparedUnicastCandidate::Ipv4Body { attrs, entry } => self
                .probe_ipv4_body(std::slice::from_ref(&entry), &[], &attrs)
                .map_err(Into::into),
            PreparedUnicastCandidate::Mp {
                afi,
                next_hop,
                link_local_next_hop,
                attrs,
                entry,
                ipv4_mode,
            } => self
                .probe_mp_reach(
                    afi,
                    Safi::Unicast,
                    next_hop,
                    link_local_next_hop,
                    &attrs,
                    ReachNlri::Unicast(std::slice::from_ref(&entry)),
                    ipv4_mode,
                )
                .map_err(Into::into),
        });
        if let Ok(ok) = &result {
            length_cache.insert(key, *ok);
        }
        result
    }

    pub(crate) fn probe_announcement(
        &self,
        candidate: ExportCandidate<'_>,
    ) -> Result<ExactExportProbe, ExportProbeError> {
        match candidate {
            ExportCandidate::Unicast {
                route,
                next_hop_override,
            } => {
                let attrs = self.prepare_unicast_attribute_bundle(
                    route,
                    self.local_ipv4(),
                    next_hop_override,
                );
                self.probe_prepared_unicast_announcement(route, next_hop_override, attrs)
            }
            ExportCandidate::FlowSpec(route) => {
                let prepared = self.prepare_flowspec_candidate(route);
                self.probe_mp_reach(
                    prepared.afi,
                    prepared.safi,
                    prepared.next_hop,
                    prepared.link_local_next_hop,
                    &prepared.attrs,
                    prepared.nlri.reach(),
                    Ipv4UnicastMode::Body,
                )
                .map_err(Into::into)
            }
            ExportCandidate::Evpn(route) => {
                let prepared = self.prepare_evpn_candidate(route);
                self.probe_mp_reach(
                    prepared.afi,
                    prepared.safi,
                    prepared.next_hop,
                    prepared.link_local_next_hop,
                    &prepared.attrs,
                    ReachNlri::Evpn(std::slice::from_ref(&prepared.nlri)),
                    Ipv4UnicastMode::Body,
                )
                .map_err(Into::into)
            }
            ExportCandidate::BgpLs(route) => {
                let prepared = self.prepare_bgpls_candidate(route);
                self.probe_mp_reach(
                    prepared.afi,
                    prepared.safi,
                    prepared.next_hop,
                    prepared.link_local_next_hop,
                    &prepared.attrs,
                    ReachNlri::BgpLs(std::slice::from_ref(&prepared.nlri)),
                    Ipv4UnicastMode::Body,
                )
                .map_err(Into::into)
            }
            ExportCandidate::Vpn(route) => {
                let prepared = self.prepare_vpn_candidate(route)?;
                self.probe_mp_reach(
                    prepared.afi,
                    prepared.safi,
                    prepared.next_hop,
                    prepared.link_local_next_hop,
                    &prepared.attrs,
                    ReachNlri::Vpn(std::slice::from_ref(&prepared.nlri)),
                    Ipv4UnicastMode::Body,
                )
                .map_err(Into::into)
            }
            ExportCandidate::Labeled(route) => {
                let prepared = self.prepare_labeled_candidate(route)?;
                self.probe_mp_reach(
                    prepared.afi,
                    prepared.safi,
                    prepared.next_hop,
                    prepared.link_local_next_hop,
                    &prepared.attrs,
                    ReachNlri::Labeled(std::slice::from_ref(&prepared.nlri)),
                    Ipv4UnicastMode::Body,
                )
                .map_err(Into::into)
            }
            ExportCandidate::Rtc(route) => {
                let prepared = self.prepare_rtc_candidate(route);
                self.probe_mp_reach(
                    prepared.afi,
                    prepared.safi,
                    prepared.next_hop,
                    prepared.link_local_next_hop,
                    &prepared.attrs,
                    ReachNlri::Rtc(std::slice::from_ref(&prepared.nlri)),
                    Ipv4UnicastMode::Body,
                )
                .map_err(Into::into)
            }
        }
    }

    #[allow(dead_code, reason = "crate-private high-level LAN-361 probe bridge")]
    pub(crate) fn probe_withdrawal(
        &self,
        withdrawal: ExportWithdrawal<'_>,
    ) -> Result<ExactExportProbe, ExportProbeError> {
        match self.prepare_withdrawal(withdrawal)? {
            PreparedWithdrawal::Ipv4Body(entry) => self
                .probe_ipv4_body(&[], std::slice::from_ref(&entry), &[])
                .map_err(Into::into),
            PreparedWithdrawal::Unicast(prepared) => self
                .probe_mp_unreach(
                    prepared.afi,
                    prepared.safi,
                    UnreachNlri::Unicast(std::slice::from_ref(&prepared.nlri)),
                    prepared.ipv4_mode,
                )
                .map_err(Into::into),
            PreparedWithdrawal::FlowSpec(prepared) => self
                .probe_mp_unreach(
                    prepared.afi,
                    prepared.safi,
                    prepared.nlri.unreach(),
                    prepared.ipv4_mode,
                )
                .map_err(Into::into),
            PreparedWithdrawal::Evpn(prepared) => self
                .probe_mp_unreach(
                    prepared.afi,
                    prepared.safi,
                    UnreachNlri::Evpn(std::slice::from_ref(&prepared.nlri)),
                    prepared.ipv4_mode,
                )
                .map_err(Into::into),
            PreparedWithdrawal::BgpLs(prepared) => self
                .probe_mp_unreach(
                    prepared.afi,
                    prepared.safi,
                    UnreachNlri::BgpLs(std::slice::from_ref(&prepared.nlri)),
                    prepared.ipv4_mode,
                )
                .map_err(Into::into),
            PreparedWithdrawal::Vpn(prepared) => self
                .probe_mp_unreach(
                    prepared.afi,
                    prepared.safi,
                    UnreachNlri::Vpn(std::slice::from_ref(&prepared.nlri)),
                    prepared.ipv4_mode,
                )
                .map_err(Into::into),
            PreparedWithdrawal::Labeled(prepared) => self
                .probe_mp_unreach(
                    prepared.afi,
                    prepared.safi,
                    UnreachNlri::Labeled(std::slice::from_ref(&prepared.nlri)),
                    prepared.ipv4_mode,
                )
                .map_err(Into::into),
            PreparedWithdrawal::Rtc(prepared) => self
                .probe_mp_unreach(
                    prepared.afi,
                    prepared.safi,
                    UnreachNlri::Rtc(std::slice::from_ref(&prepared.nlri)),
                    prepared.ipv4_mode,
                )
                .map_err(Into::into),
        }
    }

    /// Resolve one real Adj-RIB-Out identity into its authoritative wire
    /// family, encoding mode, and NLRI representation. Live batching and the
    /// exact one-route probe both consume this typed result.
    pub(super) fn prepare_withdrawal(
        &self,
        withdrawal: ExportWithdrawal<'_>,
    ) -> Result<PreparedWithdrawal, ExportProbeError> {
        Ok(match withdrawal {
            ExportWithdrawal::Unicast { prefix, path_id } => match prefix {
                // A scoped link-local (unnumbered) session carries IPv4 only
                // in MP attributes; receivers ignore body NLRI there.
                Prefix::V4(prefix) if self.scoped_link_local_peer => {
                    if !self.use_extended_nexthop_ipv4() {
                        return Err(ExportProbeError::Ipv4RequiresExtendedNextHop);
                    }
                    PreparedWithdrawal::Unicast(PreparedMpWithdrawal {
                        afi: Afi::Ipv4,
                        safi: Safi::Unicast,
                        ipv4_mode: Ipv4UnicastMode::MpReach,
                        nlri: NlriEntry {
                            path_id,
                            prefix: Prefix::V4(prefix),
                        },
                    })
                }
                // Otherwise IPv4 withdrawals use the classic Withdrawn Routes
                // field, with or without Extended Next Hop: a withdrawal has no
                // next hop, and OpenBGPD resets the session on an IPv4 unicast
                // MP_UNREACH.
                Prefix::V4(prefix) => {
                    PreparedWithdrawal::Ipv4Body(Ipv4NlriEntry { path_id, prefix })
                }
                Prefix::V6(_) => PreparedWithdrawal::Unicast(PreparedMpWithdrawal::new(
                    Afi::Ipv6,
                    Safi::Unicast,
                    NlriEntry { path_id, prefix },
                )),
            },
            ExportWithdrawal::FlowSpec(key) => {
                let (afi, safi) = key.family();
                PreparedWithdrawal::FlowSpec(PreparedMpWithdrawal::new(
                    afi,
                    safi,
                    FlowSpecNlri::new(key.rd, key.rule.clone()),
                ))
            }
            ExportWithdrawal::Evpn(key) => PreparedWithdrawal::Evpn(PreparedMpWithdrawal::new(
                Afi::L2Vpn,
                Safi::Evpn,
                evpn_route_from_key(*key).ok_or(ExportProbeError::UnmodeledEvpnRouteType)?,
            )),
            ExportWithdrawal::BgpLs(key) => PreparedWithdrawal::BgpLs(PreparedMpWithdrawal::new(
                Afi::BgpLs,
                key.family.to_afi_safi().1,
                bgpls_nlri_from_key(key),
            )),
            ExportWithdrawal::Vpn(key) => PreparedWithdrawal::Vpn(PreparedMpWithdrawal::new(
                key.afi_safi().0,
                Safi::MplsVpn,
                vpn_withdraw_entry(key),
            )),
            ExportWithdrawal::Labeled(key) => {
                PreparedWithdrawal::Labeled(PreparedMpWithdrawal::new(
                    key.afi_safi().0,
                    Safi::LabeledUnicast,
                    labeled_withdraw_entry(key),
                ))
            }
            ExportWithdrawal::Rtc(key) => PreparedWithdrawal::Rtc(PreparedMpWithdrawal::new(
                Afi::Ipv4,
                Safi::RtConstrain,
                key.nlri,
            )),
        })
    }

    pub(super) fn build_ipv4_body(
        &self,
        announced: &[Ipv4NlriEntry],
        withdrawn: &[Ipv4NlriEntry],
        attrs: &[PathAttribute],
    ) -> Result<UpdateMessage, EncodeError> {
        self.probe_ipv4_body(announced, withdrawn, attrs)
            .map(ExactExportProbe::into_message)
    }

    pub(crate) fn probe_ipv4_body(
        &self,
        announced: &[Ipv4NlriEntry],
        withdrawn: &[Ipv4NlriEntry],
        attrs: &[PathAttribute],
    ) -> Result<ExactExportProbe, EncodeError> {
        let message = UpdateMessage::try_build(
            announced,
            withdrawn,
            attrs,
            self.four_octet_as(),
            self.add_path_send((Afi::Ipv4, Safi::Unicast)),
            Ipv4UnicastMode::Body,
        )?;
        Ok(self.exact_probe(message))
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "MP_REACH wire framing has independent family, next-hop, attribute, and NLRI inputs"
    )]
    pub(super) fn build_mp_reach(
        &self,
        afi: Afi,
        safi: Safi,
        next_hop: IpAddr,
        link_local_next_hop: Option<Ipv6Addr>,
        base_attrs: &[PathAttribute],
        nlri: ReachNlri<'_>,
        ipv4_mode: Ipv4UnicastMode,
    ) -> Result<UpdateMessage, EncodeError> {
        self.probe_mp_reach(
            afi,
            safi,
            next_hop,
            link_local_next_hop,
            base_attrs,
            nlri,
            ipv4_mode,
        )
        .map(ExactExportProbe::into_message)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "MP_REACH exact probe mirrors the authoritative builder inputs"
    )]
    pub(crate) fn probe_mp_reach(
        &self,
        afi: Afi,
        safi: Safi,
        next_hop: IpAddr,
        link_local_next_hop: Option<Ipv6Addr>,
        base_attrs: &[PathAttribute],
        nlri: ReachNlri<'_>,
        ipv4_mode: Ipv4UnicastMode,
    ) -> Result<ExactExportProbe, EncodeError> {
        let mp_reach = PathAttribute::MpReachNlri(Box::new(nlri.into_mp_reach(
            afi,
            safi,
            next_hop,
            link_local_next_hop,
        )));
        // RFC 7606 §5.1: MP_REACH_NLRI SHALL be encoded first, so a receiver
        // can still find the NLRI to treat as withdrawn when a later
        // attribute is malformed.
        let message = UpdateMessage::try_build_from_attribute_iter(
            &[],
            &[],
            std::iter::once(&mp_reach).chain(base_attrs.iter()),
            self.four_octet_as(),
            self.add_path_send((afi, safi)),
            ipv4_mode,
        )?;
        Ok(self.exact_probe(message))
    }

    pub(super) fn build_mp_unreach(
        &self,
        afi: Afi,
        safi: Safi,
        nlri: UnreachNlri<'_>,
        ipv4_mode: Ipv4UnicastMode,
    ) -> Result<UpdateMessage, EncodeError> {
        self.probe_mp_unreach(afi, safi, nlri, ipv4_mode)
            .map(ExactExportProbe::into_message)
    }

    pub(crate) fn probe_mp_unreach(
        &self,
        afi: Afi,
        safi: Safi,
        nlri: UnreachNlri<'_>,
        ipv4_mode: Ipv4UnicastMode,
    ) -> Result<ExactExportProbe, EncodeError> {
        let attrs = vec![PathAttribute::MpUnreachNlri(Box::new(
            nlri.into_mp_unreach(afi, safi),
        ))];
        let message = UpdateMessage::try_build(
            &[],
            &[],
            &attrs,
            self.four_octet_as(),
            self.add_path_send((afi, safi)),
            ipv4_mode,
        )?;
        Ok(self.exact_probe(message))
    }

    fn exact_probe(&self, message: UpdateMessage) -> ExactExportProbe {
        ExactExportProbe {
            encoded_len: message.encoded_len(),
            max_len: self.max_message_len(),
            generation: self.generation,
            message,
        }
    }

    pub(super) fn build_end_of_rib(
        &self,
        afi: Afi,
        safi: Safi,
    ) -> Result<UpdateMessage, EncodeError> {
        if (afi, safi) == (Afi::Ipv4, Safi::Unicast) {
            self.build_ipv4_body(&[], &[], &[])
        } else {
            self.build_mp_unreach(afi, safi, UnreachNlri::Unicast(&[]), Ipv4UnicastMode::Body)
        }
    }
}

/// Real post-policy announcement inputs accepted by the exact probe bridge.
#[allow(dead_code, reason = "crate-private high-level LAN-361 probe bridge")]
#[derive(Clone, Copy)]
pub(crate) enum ExportCandidate<'a> {
    Unicast {
        route: &'a Route,
        next_hop_override: Option<&'a rustbgpd_policy::NextHopAction>,
    },
    FlowSpec(&'a FlowSpecRoute),
    Evpn(&'a EvpnRibRoute),
    BgpLs(&'a BgpLsRibRoute),
    Vpn(&'a VpnRibRoute),
    Labeled(&'a LabeledRibRoute),
    Rtc(&'a RtcRibRoute),
}

/// Real Adj-RIB-Out withdrawal identities accepted by the exact probe bridge.
#[allow(dead_code, reason = "crate-private high-level LAN-361 probe bridge")]
#[derive(Clone, Copy)]
pub(crate) enum ExportWithdrawal<'a> {
    Unicast { prefix: Prefix, path_id: u32 },
    FlowSpec(&'a FlowSpecKey),
    Evpn(&'a EvpnRouteKey),
    BgpLs(&'a BgpLsRouteKey),
    Vpn(&'a VpnRibRouteKey),
    Labeled(&'a LabeledRibRouteKey),
    Rtc(&'a RtcRibRouteKey),
}

pub(super) struct PreparedMpWithdrawal<T> {
    pub(super) afi: Afi,
    pub(super) safi: Safi,
    pub(super) ipv4_mode: Ipv4UnicastMode,
    pub(super) nlri: T,
}

impl<T> PreparedMpWithdrawal<T> {
    fn new(afi: Afi, safi: Safi, nlri: T) -> Self {
        Self {
            afi,
            safi,
            ipv4_mode: Ipv4UnicastMode::Body,
            nlri,
        }
    }
}

pub(super) enum PreparedWithdrawal {
    Ipv4Body(Ipv4NlriEntry),
    Unicast(PreparedMpWithdrawal<NlriEntry>),
    FlowSpec(PreparedMpWithdrawal<FlowSpecNlri>),
    Evpn(PreparedMpWithdrawal<EvpnRoute>),
    BgpLs(PreparedMpWithdrawal<rustbgpd_wire::bgpls::BgpLsNlri>),
    Vpn(PreparedMpWithdrawal<rustbgpd_wire::VpnNlriEntry>),
    Labeled(PreparedMpWithdrawal<rustbgpd_wire::LabeledNlriEntry>),
    Rtc(PreparedMpWithdrawal<rustbgpd_wire::RtcNlri>),
}

#[allow(
    dead_code,
    reason = "high-level probe consumes metadata beyond live grouping"
)]
pub(crate) enum PreparedUnicastCandidate {
    Ipv4Body {
        attrs: Arc<Vec<PathAttribute>>,
        entry: Ipv4NlriEntry,
    },
    Mp {
        afi: Afi,
        next_hop: IpAddr,
        link_local_next_hop: Option<Ipv6Addr>,
        attrs: Arc<Vec<PathAttribute>>,
        entry: NlriEntry,
        ipv4_mode: Ipv4UnicastMode,
    },
}

/// One route's prepared unicast attributes, held once. They start as
/// prepared, `NEXT_HOP` included, which is the IPv4 body NLRI form;
/// [`Self::without_next_hop`] turns them into the `MP_REACH_NLRI` form.
/// Keeping a second copy for the unused form doubled what a slice of
/// distinct routes with large attribute sets held while it was prepared.
pub(super) struct PreparedUnicastAttributes {
    attrs: Arc<Vec<PathAttribute>>,
    /// The `MP_REACH_NLRI` form was taken, so `attrs` has no `NEXT_HOP` and
    /// later routes of this entry need not look for one.
    stripped: bool,
    /// An IPv4 route needed our own IPv4 `NEXT_HOP` and the session has no
    /// local IPv4 address, so `attrs` has none.
    missing_local_ipv4: bool,
}

impl PreparedUnicastAttributes {
    fn new(attrs: Vec<PathAttribute>, missing_local_ipv4: bool) -> Self {
        Self {
            attrs: Arc::new(attrs),
            stripped: false,
            missing_local_ipv4,
        }
    }

    /// The IPv4 body NLRI form: the attributes as prepared, with their
    /// `NEXT_HOP`.
    pub(super) fn with_next_hop(&self) -> Arc<Vec<PathAttribute>> {
        debug_assert!(
            self.attrs
                .iter()
                .any(|attr| matches!(attr, PathAttribute::NextHop(_))),
            "IPv4 body NLRI attributes without NEXT_HOP"
        );
        Arc::clone(&self.attrs)
    }

    /// The `MP_REACH_NLRI` form: no `NEXT_HOP` (RFC 4760 §3). The first
    /// call removes it in place, without copying the other attributes;
    /// later calls share that allocation and do not scan it again. A cache
    /// entry is never asked for the body form afterwards: its key (family,
    /// route next hop, next-hop action, source attributes) and the profile
    /// decide the wire form, so every route that hits one entry takes the
    /// same form.
    pub(super) fn without_next_hop(&mut self) -> Arc<Vec<PathAttribute>> {
        if !self.stripped {
            // A body form still alive here would mean one cache key resolved
            // to both forms. Release builds copy instead of corrupting it.
            debug_assert_eq!(
                Arc::strong_count(&self.attrs),
                1,
                "prepared unicast attributes handed out in both forms"
            );
            Arc::make_mut(&mut self.attrs)
                .retain(|attr| !matches!(attr, PathAttribute::NextHop(_)));
            self.stripped = true;
        }
        Arc::clone(&self.attrs)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum NextHopOverrideKey {
    None,
    Self_,
    Specific(IpAddr),
}

impl From<Option<&rustbgpd_policy::NextHopAction>> for NextHopOverrideKey {
    fn from(value: Option<&rustbgpd_policy::NextHopAction>) -> Self {
        match value {
            None => Self::None,
            Some(rustbgpd_policy::NextHopAction::Self_) => Self::Self_,
            Some(rustbgpd_policy::NextHopAction::Specific(addr)) => Self::Specific(*addr),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) struct PreparedAttrCacheKey {
    attrs_ptr: usize,
    is_ipv4: bool,
    route_next_hop: IpAddr,
    origin_type: u8,
    peer_router_id: Ipv4Addr,
    next_hop_override: NextHopOverrideKey,
    is_llgr_stale: bool,
}

/// Prepared unicast attributes keyed by source attribute `Arc` address.
/// `'r` borrows the routes whose addresses are keys: every keyed allocation
/// stays alive while the cache does, so a freed address cannot be reused
/// by another attribute set and hit a stale entry.
#[derive(Default)]
pub(super) struct PreparedAttrCache<'r> {
    entries: FastMap<PreparedAttrCacheKey, PreparedUnicastAttributes>,
    /// The shared update-group encode's drops; one cache spans its pass.
    pub(super) dropped_ipv6_next_hops: DroppedIpv6NextHops,
    #[cfg(debug_assertions)]
    snapshot: Option<(u64, u64)>,
    keys_borrow: PhantomData<&'r rustbgpd_rib::AttrSet>,
}

impl PreparedAttrCache<'_> {
    #[cfg(debug_assertions)]
    fn bind(&mut self, owner_id: u64, generation: u64) {
        match self.snapshot {
            Some(snapshot) => {
                debug_assert_eq!(snapshot, (owner_id, generation), "cache snapshot mismatch");
            }
            None => self.snapshot = Some((owner_id, generation)),
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.len()
    }
}

/// Classic IPv4 routes an export pass sent without their export-policy IPv6
/// next hop: the first prefix and the route count. One accumulator spans a
/// whole pass, across its slices, so the drop is reported once.
#[derive(Default)]
pub(super) struct DroppedIpv6NextHops(Option<(Ipv4Prefix, usize)>);

impl DroppedIpv6NextHops {
    /// Note a live classic IPv4 NLRI candidate. An export-policy IPv6 next
    /// hop cannot apply to it without Extended Next Hop, so it is sent with
    /// its default next hop instead. Probes never note candidates.
    pub(super) fn note_ipv4_body(
        &mut self,
        next_hop_override: Option<&rustbgpd_policy::NextHopAction>,
        prefix: Ipv4Prefix,
    ) {
        if matches!(
            next_hop_override,
            Some(rustbgpd_policy::NextHopAction::Specific(IpAddr::V6(_)))
        ) {
            self.0.get_or_insert((prefix, 0)).1 += 1;
        }
    }

    /// Report the pass's dropped IPv6 next hops in one warning, not one per
    /// route or slice: a dual-stack policy over a full table would otherwise
    /// log every route on every pass. A shared update-group encode reports
    /// once for the whole group, under the encoding member's `peer`, with
    /// `update_group = true`.
    pub(super) fn warn(&mut self, peer: &str, update_group: bool) {
        let Some((first_prefix, routes)) = self.0.take() else {
            return;
        };
        #[cfg(test)]
        IPV6_NEXT_HOP_FALLBACKS.with(|count| count.set(count.get() + 1));
        tracing::warn!(
            peer = %peer,
            update_group,
            %first_prefix,
            routes,
            "{}", rustbgpd_rib::update::IPV6_NEXT_HOP_FALLBACK
        );
    }
}

/// RFC 8277 §2.1 / §3.2.1: a route whose NLRI binds more than one label
/// MUST NOT be propagated to a peer that has not negotiated the Multiple
/// Labels Capability for the family. rustbgpd never advertises that
/// capability, so no session negotiates it and such a route is withheld from
/// every peer. A rejected replacement withdraws the copy already advertised.
fn refuse_multiple_labels(
    labels: &[rustbgpd_wire::MplsLabelEntry],
) -> Result<(), ExportProbeError> {
    if labels.len() > 1 {
        return Err(ExportProbeError::MultipleLabelsNotNegotiated);
    }
    Ok(())
}

pub(super) struct PreparedMpCandidate<T, A = Vec<PathAttribute>> {
    pub(super) afi: Afi,
    pub(super) safi: Safi,
    pub(super) next_hop: IpAddr,
    pub(super) link_local_next_hop: Option<Ipv6Addr>,
    pub(super) attrs: A,
    pub(super) nlri: T,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct MpAttrCacheKey {
    attrs_ptr: usize,
    origin_type: u8,
    peer_router_id: Ipv4Addr,
    family: (Afi, Safi),
    is_llgr_stale: bool,
}

/// One successful length proof in this batch, never the prepared attributes
/// or message bytes. Distinct attribute sets need no map or second encode.
#[derive(Default)]
struct TypedProbe<'a> {
    last: Option<(ExactExportCandidate<'a>, ExactExportResult)>,
    entry_len: Option<usize>,
    scratch: Vec<u8>,
}

impl<'a> TypedProbe<'a> {
    fn probe(
        &mut self,
        profile: &SessionExportProfile,
        row: ExactExportCandidate<'a>,
    ) -> Result<ExactExportResult, ExactExportError> {
        if let Some((prior, result)) = self.last
            && Self::same_inputs(prior, row)
        {
            // A different NLRI can fail even at the same size (e.g. an
            // inconsistent Type 5 gateway or invalid label). Use the wire
            // encoder, not a size formula. Add-Path contributes a constant
            // four bytes per VPN entry when negotiated on this snapshot.
            if self.entry_len.is_none() {
                self.entry_len = Self::encoded_size(prior, &mut self.scratch);
            }
            if self.entry_len.is_some()
                && Self::encoded_size(row, &mut self.scratch) == self.entry_len
            {
                return Ok(result);
            }
        }
        let result = ExactExportSnapshot::probe_announcement(profile, row)?;
        self.last = Some((row, result));
        self.entry_len = None;
        Ok(result)
    }

    // With a fixed profile, origin and attributes, apply_reflector_attributes
    // uses the source router ID only as the four octets of a new ORIGINATOR_ID.
    // Neither typed family rewrites the primary hop to self. EVPN writes its
    // 4 or 16 octets directly. For VPN, keep every decision in
    // prepare_vpn_candidate_with: AFI and hop family gate extended next hop,
    // and an unspecified VPNv6 hop requires an on-link companion.
    fn same_inputs(left: ExactExportCandidate<'_>, right: ExactExportCandidate<'_>) -> bool {
        use ExactExportCandidate::{Evpn, Vpn};
        match (left, right) {
            (Evpn(a), Evpn(b)) => {
                Arc::ptr_eq(&a.attributes, &b.attributes)
                    && a.origin_type == b.origin_type
                    && a.is_llgr_stale == b.is_llgr_stale
                    && a.next_hop.is_ipv4() == b.next_hop.is_ipv4()
            }
            (Vpn(a), Vpn(b)) => {
                Arc::ptr_eq(&a.attributes, &b.attributes)
                    && a.origin_type == b.origin_type
                    && a.status.is_llgr_stale() == b.status.is_llgr_stale()
                    && a.afi_safi() == b.afi_safi()
                    && a.next_hop.is_ipv4() == b.next_hop.is_ipv4()
                    && a.next_hop.is_unspecified() == b.next_hop.is_unspecified()
                    && a.link_local_next_hop == b.link_local_next_hop
                    && a.next_hop_scope == b.next_hop_scope
                    && a.nlri.labels.len() == b.nlri.labels.len()
            }
            _ => false,
        }
    }

    fn encoded_size(row: ExactExportCandidate<'_>, scratch: &mut Vec<u8>) -> Option<usize> {
        use rustbgpd_wire::{VpnAddressFamily, encode_evpn_nlri, encode_vpn_nlri};

        scratch.clear();
        match row {
            ExactExportCandidate::Evpn(route) => {
                encode_evpn_nlri(std::slice::from_ref(&route.route), scratch).ok()?;
            }
            ExactExportCandidate::Vpn(route) => {
                let family = if route.afi_safi().0 == Afi::Ipv4 {
                    VpnAddressFamily::V4
                } else {
                    VpnAddressFamily::V6
                };
                encode_vpn_nlri(std::slice::from_ref(&route.nlri), family, scratch).ok()?;
            }
            _ => return None,
        }
        Some(scratch.len())
    }
}

/// Prepared multiprotocol attributes for one envelope, keyed by the source
/// attribute `Arc` address. Routes sharing a source allocation share one
/// prepared vector, so grouping hashes and compares it once rather than per
/// route. `'a` borrows the keyed attributes, so the cache cannot outlive the
/// envelope or accept a temporary `Arc` whose address could be reused.
#[derive(Default)]
pub(super) struct MpAttrCache<'a>(
    FastMap<MpAttrCacheKey, Arc<Vec<PathAttribute>>>,
    PhantomData<&'a rustbgpd_rib::AttrSet>,
);

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ExportProbeError {
    Encode(EncodeError),
    /// The route needs our own IPv6 next hop and the session has none.
    MissingIpv6NextHop,
    /// The IPv6 route itself has no IPv6 next hop to pass through.
    RouteWithoutIpv6NextHop,
    /// An IPv4 route needs our own IPv4 next hop on an IPv6 session
    /// without Extended Next Hop, which has no local IPv4 address.
    MissingIpv4NextHop,
    LinkLocalNextHopScope,
    Ipv4RequiresExtendedNextHop,
    Vpnv4RequiresExtendedNextHop,
    MultipleLabelsNotNegotiated,
    /// An EVPN route type this build does not model (non-exhaustive
    /// `EvpnRouteKey`) cannot be converted back into wire NLRI.
    UnmodeledEvpnRouteType,
}

impl From<EncodeError> for ExportProbeError {
    fn from(error: EncodeError) -> Self {
        Self::Encode(error)
    }
}

impl std::fmt::Display for ExportProbeError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Encode(error) => error.fmt(formatter),
            Self::MissingIpv6NextHop => formatter.write_str("no usable local IPv6 next-hop"),
            Self::RouteWithoutIpv6NextHop => {
                formatter.write_str("the IPv6 route has no IPv6 next hop")
            }
            Self::MissingIpv4NextHop => formatter.write_str(
                "no local IPv4 address for the next hop on IPv6 transport without Extended Next Hop",
            ),
            Self::LinkLocalNextHopScope => formatter
                .write_str("link-local next hop cannot be advertised outside its interface scope"),
            Self::Ipv4RequiresExtendedNextHop => {
                formatter.write_str("IPv4 export requires peer Extended Next Hop support")
            }
            Self::Vpnv4RequiresExtendedNextHop => formatter
                .write_str("VPNv4 with an IPv6 next-hop requires peer Extended Next Hop support"),
            Self::MultipleLabelsNotNegotiated => formatter.write_str(
                "more than one MPLS label requires peer Multiple Labels Capability support",
            ),
            Self::UnmodeledEvpnRouteType => {
                formatter.write_str("EVPN route type not modeled by this build")
            }
        }
    }
}

pub(super) fn vpn_withdraw_entry(key: &VpnRibRouteKey) -> rustbgpd_wire::VpnNlriEntry {
    rustbgpd_wire::VpnNlriEntry {
        path_id: key.path_id,
        nlri: rustbgpd_wire::VpnNlri {
            labels: vec![],
            route_distinguisher: key.nlri_key.route_distinguisher,
            prefix: key.nlri_key.prefix,
        },
    }
}

pub(super) fn labeled_withdraw_entry(key: &LabeledRibRouteKey) -> rustbgpd_wire::LabeledNlriEntry {
    rustbgpd_wire::LabeledNlriEntry {
        path_id: key.path_id,
        nlri: rustbgpd_wire::LabeledNlri {
            labels: vec![],
            prefix: key.prefix,
        },
    }
}

pub(super) fn bgpls_nlri_from_key(key: &BgpLsRouteKey) -> rustbgpd_wire::bgpls::BgpLsNlri {
    rustbgpd_wire::bgpls::BgpLsNlri {
        nlri_type: key.nlri.nlri_type,
        route_distinguisher: key.nlri.route_distinguisher,
        payload: key.nlri.payload.clone(),
    }
}

/// `None` for a route type this build does not model (`EvpnRouteKey` is
/// non-exhaustive): such a route was never encoded outbound, so there is
/// nothing to withdraw.
pub(super) fn evpn_route_from_key(key: EvpnRouteKey) -> Option<EvpnRoute> {
    use rustbgpd_wire::{
        EvpnEadPerEs, EvpnEadPerEvi, EvpnEs, EvpnImet, EvpnIpPrefixRoute, EvpnMacIp, MplsLabel,
    };
    let zero_label = MplsLabel::new(0);
    let route = match key {
        EvpnRouteKey::EadPerEs {
            rd,
            esi,
            ethernet_tag,
        } => EvpnRoute::EadPerEs(EvpnEadPerEs {
            rd,
            esi,
            ethernet_tag,
            label: zero_label,
        }),
        EvpnRouteKey::EadPerEvi {
            rd,
            esi,
            ethernet_tag,
        } => EvpnRoute::EadPerEvi(EvpnEadPerEvi {
            rd,
            esi,
            ethernet_tag,
            label: zero_label,
        }),
        EvpnRouteKey::MacIp {
            rd,
            ethernet_tag,
            mac,
            ip,
        } => EvpnRoute::MacIp(EvpnMacIp {
            rd,
            esi: rustbgpd_wire::EthernetSegmentIdentifier::ZERO,
            ethernet_tag,
            mac,
            ip,
            label1: zero_label,
            label2: None,
        }),
        EvpnRouteKey::Imet {
            rd,
            ethernet_tag,
            originator_ip,
        } => EvpnRoute::Imet(EvpnImet {
            rd,
            ethernet_tag,
            originator_ip,
        }),
        EvpnRouteKey::Es {
            rd,
            esi,
            originator_ip,
        } => EvpnRoute::Es(EvpnEs {
            rd,
            esi,
            originator_ip,
        }),
        EvpnRouteKey::IpPrefix {
            rd,
            ethernet_tag,
            prefix,
        } => {
            let gateway = match prefix {
                rustbgpd_wire::EvpnIpPrefixValue::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                rustbgpd_wire::EvpnIpPrefixValue::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            };
            EvpnRoute::IpPrefix(EvpnIpPrefixRoute {
                rd,
                esi: rustbgpd_wire::EthernetSegmentIdentifier::ZERO,
                ethernet_tag,
                prefix,
                gateway,
                label: zero_label,
            })
        }
        EvpnRouteKey::Smet {
            rd,
            ethernet_tag,
            source_ip,
            group_ip,
            originator_ip,
        } => EvpnRoute::Smet(rustbgpd_wire::EvpnSmet {
            rd,
            ethernet_tag,
            source_ip,
            group_ip,
            originator_ip,
            flags: 0,
        }),
        // Non-exhaustive: no wire NLRI form for unmodeled route types.
        _ => return None,
    };
    Some(route)
}

/// Exact result consumed by live builders now and the RIB precommit gate in
/// LAN-361. Length is measured from the same constructed message, never from
/// an estimator.
pub(crate) struct ExactExportProbe {
    pub(crate) message: UpdateMessage,
    pub(crate) encoded_len: usize,
    pub(crate) max_len: usize,
    pub(crate) generation: u64,
}

impl ExactExportProbe {
    fn into_message(self) -> UpdateMessage {
        debug_assert_eq!(self.encoded_len, self.message.encoded_len());
        debug_assert!(matches!(self.max_len, 4_096 | 65_535));
        let _generation = self.generation;
        self.message
    }
}

/// One outbound `FlowSpec` NLRI: a global SAFI 133 rule, or a VPN SAFI 134
/// rule with its Route Distinguisher. The two are different types all the
/// way to the wire, so no chunk can mix them and none can lose a rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum FlowSpecNlri {
    Global(FlowSpecRule),
    Vpn(VpnFlowSpecRule),
}

impl FlowSpecNlri {
    fn new(rd: Option<RouteDistinguisher>, rule: FlowSpecRule) -> Self {
        match rd {
            Some(rd) => Self::Vpn(VpnFlowSpecRule { rd, rule }),
            None => Self::Global(rule),
        }
    }

    fn reach(&self) -> ReachNlri<'_> {
        match self {
            Self::Global(rule) => ReachNlri::FlowSpec(std::slice::from_ref(rule)),
            Self::Vpn(rule) => ReachNlri::VpnFlowSpec(std::slice::from_ref(rule)),
        }
    }

    fn unreach(&self) -> UnreachNlri<'_> {
        match self {
            Self::Global(rule) => UnreachNlri::FlowSpec(std::slice::from_ref(rule)),
            Self::Vpn(rule) => UnreachNlri::VpnFlowSpec(std::slice::from_ref(rule)),
        }
    }
}

/// The single `MP_REACH` builder accepts every outbound family so live chunks
/// and future one-NLRI exportability probes cannot diverge by construction.
pub(crate) enum ReachNlri<'a> {
    Unicast(&'a [NlriEntry]),
    FlowSpec(&'a [FlowSpecRule]),
    VpnFlowSpec(&'a [VpnFlowSpecRule]),
    Evpn(&'a [EvpnRoute]),
    BgpLs(&'a [rustbgpd_wire::bgpls::BgpLsNlri]),
    Labeled(&'a [rustbgpd_wire::LabeledNlriEntry]),
    Vpn(&'a [rustbgpd_wire::VpnNlriEntry]),
    Rtc(&'a [rustbgpd_wire::RtcNlri]),
}

impl ReachNlri<'_> {
    fn into_mp_reach(
        self,
        afi: Afi,
        safi: Safi,
        next_hop: IpAddr,
        link_local_next_hop: Option<Ipv6Addr>,
    ) -> MpReachNlri {
        let mut value = MpReachNlri {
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
            vpn_flowspec_announced: vec![],
        };
        match self {
            Self::Unicast(entries) => value.announced = entries.to_vec(),
            Self::FlowSpec(entries) => value.flowspec_announced = entries.to_vec(),
            Self::VpnFlowSpec(entries) => value.vpn_flowspec_announced = entries.to_vec(),
            Self::Evpn(entries) => value.evpn_announced = entries.to_vec(),
            Self::BgpLs(entries) => value.bgpls_announced = entries.to_vec(),
            Self::Labeled(entries) => value.labeled_announced = entries.to_vec(),
            Self::Vpn(entries) => value.vpn_announced = entries.to_vec(),
            Self::Rtc(entries) => value.rtc_announced = entries.to_vec(),
        }
        value
    }
}

/// The withdrawal sibling of [`ReachNlri`].
pub(crate) enum UnreachNlri<'a> {
    Unicast(&'a [NlriEntry]),
    FlowSpec(&'a [FlowSpecRule]),
    VpnFlowSpec(&'a [VpnFlowSpecRule]),
    Evpn(&'a [EvpnRoute]),
    BgpLs(&'a [rustbgpd_wire::bgpls::BgpLsNlri]),
    Labeled(&'a [rustbgpd_wire::LabeledNlriEntry]),
    Vpn(&'a [rustbgpd_wire::VpnNlriEntry]),
    Rtc(&'a [rustbgpd_wire::RtcNlri]),
}

impl UnreachNlri<'_> {
    fn into_mp_unreach(self, afi: Afi, safi: Safi) -> MpUnreachNlri {
        let mut value = MpUnreachNlri {
            afi,
            safi,
            withdrawn: vec![],
            flowspec_withdrawn: vec![],
            evpn_withdrawn: vec![],
            bgpls_withdrawn: vec![],
            labeled_withdrawn: vec![],
            vpn_withdrawn: vec![],
            rtc_withdrawn: vec![],
            vpn_flowspec_withdrawn: vec![],
        };
        match self {
            Self::Unicast(entries) => value.withdrawn = entries.to_vec(),
            Self::FlowSpec(entries) => value.flowspec_withdrawn = entries.to_vec(),
            Self::VpnFlowSpec(entries) => value.vpn_flowspec_withdrawn = entries.to_vec(),
            Self::Evpn(entries) => value.evpn_withdrawn = entries.to_vec(),
            Self::BgpLs(entries) => value.bgpls_withdrawn = entries.to_vec(),
            Self::Labeled(entries) => value.labeled_withdrawn = entries.to_vec(),
            Self::Vpn(entries) => value.vpn_withdrawn = entries.to_vec(),
            Self::Rtc(entries) => value.rtc_withdrawn = entries.to_vec(),
        }
        value
    }
}

/// Replaceable owner of immutable export-profile snapshots.
pub(crate) struct SessionExportEncoder {
    owner_id: u64,
    current: RwLock<Arc<SessionExportProfile>>,
}

static NEXT_EXPORT_ENCODER_ID: AtomicU64 = AtomicU64::new(1);

impl ExactExportEncoder for SessionExportEncoder {
    fn owner_id(&self) -> u64 {
        self.owner_id
    }

    fn snapshot(&self) -> Arc<dyn ExactExportSnapshot> {
        SessionExportEncoder::snapshot(self)
    }
}

/// Everything that determines a single-entry unicast probe's encoded length
/// within one `probe_announcements` call (profile constant): the prepared
/// attribute identity, the MP framing inputs, and the entry's prefix
/// bit-length (which fixes the NLRI byte count — the prefix *address* bytes
/// never change a length).
#[derive(PartialEq, Eq, Hash)]
struct UnicastProbeShapeKey {
    attrs_ptr: usize,
    /// `None` = legacy IPv4 body framing; `Some` = `MP_REACH` framing inputs.
    mp: Option<(Afi, IpAddr, Option<Ipv6Addr>, bool)>,
    prefix_bits: u8,
}

fn exact_export_result(
    probe: Result<ExactExportProbe, ExportProbeError>,
) -> Result<ExactExportResult, ExactExportError> {
    let probe = probe.map_err(|error| {
        let code = match &error {
            // An attribute over its 16-bit length field is over every message
            // ceiling too; the encoder just refuses it before the size check.
            ExportProbeError::Encode(EncodeError::ValueOutOfRange {
                field: "attribute length",
                ..
            }) => ExactExportErrorCode::MessageTooLong,
            // Unmodeled EVPN route types are encoding failures too; the
            // error text names the precise cause.
            ExportProbeError::Encode(_) | ExportProbeError::UnmodeledEvpnRouteType => {
                ExactExportErrorCode::Encoding
            }
            ExportProbeError::MissingIpv6NextHop => {
                return ExactExportError::no_local_ipv6(error);
            }
            ExportProbeError::RouteWithoutIpv6NextHop => ExactExportErrorCode::MissingIpv6NextHop,
            ExportProbeError::LinkLocalNextHopScope => {
                return ExactExportError::link_local_scope(error);
            }
            ExportProbeError::MissingIpv4NextHop => ExactExportErrorCode::MissingIpv4NextHop,
            ExportProbeError::Ipv4RequiresExtendedNextHop
            | ExportProbeError::Vpnv4RequiresExtendedNextHop => {
                ExactExportErrorCode::Ipv4RequiresExtendedNextHop
            }
            ExportProbeError::MultipleLabelsNotNegotiated => {
                ExactExportErrorCode::MultipleLabelsNotNegotiated
            }
        };
        ExactExportError::new(code, error)
    })?;
    if probe.encoded_len > probe.max_len {
        return Err(ExactExportError::new(
            ExactExportErrorCode::MessageTooLong,
            format_args!(
                "encoded UPDATE is {} bytes; negotiated maximum is {} bytes",
                probe.encoded_len, probe.max_len
            ),
        ));
    }
    Ok(ExactExportResult {
        encoded_len: probe.encoded_len,
        max_len: probe.max_len,
        generation: probe.generation,
    })
}

impl ExactExportSnapshot for SessionExportProfile {
    fn owner_id(&self) -> u64 {
        self.owner_id
    }

    fn generation(&self) -> u64 {
        SessionExportProfile::generation(self)
    }

    fn withheld_family_add_path(&self, family: (Afi, Safi)) -> bool {
        self.add_path_send(family)
    }

    fn unicast_wire_next_hop(
        &self,
        route: &Route,
        action: Option<&rustbgpd_policy::NextHopAction>,
    ) -> Option<IpAddr> {
        #[cfg(test)]
        WIRE_HOP_READS.set(WIRE_HOP_READS.get() + 1);
        match self.prepare_unicast_candidate(route, action).ok()? {
            PreparedUnicastCandidate::Mp { next_hop, .. } => Some(next_hop),
            PreparedUnicastCandidate::Ipv4Body { attrs, .. } => attrs.iter().find_map(|attr| {
                if let PathAttribute::NextHop(ip) = attr {
                    Some(IpAddr::V4(*ip))
                } else {
                    None
                }
            }),
        }
    }

    fn unicast_next_hop_actions_equal(
        &self,
        route: &Route,
        old: Option<&rustbgpd_policy::NextHopAction>,
        new: Option<&rustbgpd_policy::NextHopAction>,
    ) -> bool {
        let same = match (
            self.prepare_unicast_candidate(route, old),
            self.prepare_unicast_candidate(route, new),
        ) {
            (
                Ok(PreparedUnicastCandidate::Ipv4Body { attrs: old, .. }),
                Ok(PreparedUnicastCandidate::Ipv4Body { attrs: new, .. }),
            ) => old == new,
            (
                Ok(PreparedUnicastCandidate::Mp {
                    afi: old_afi,
                    next_hop: old_nh,
                    link_local_next_hop: old_ll,
                    attrs: old_attrs,
                    ipv4_mode: old_mode,
                    ..
                }),
                Ok(PreparedUnicastCandidate::Mp {
                    afi: new_afi,
                    next_hop: new_nh,
                    link_local_next_hop: new_ll,
                    attrs: new_attrs,
                    ipv4_mode: new_mode,
                    ..
                }),
            ) => {
                old_afi == new_afi
                    && old_nh == new_nh
                    && old_ll == new_ll
                    && old_attrs == new_attrs
                    && old_mode == new_mode
            }
            _ => false,
        };
        // Equal prepared fields are not permission to conceal an encoding or
        // negotiated-ceiling refusal. Failed comparison takes the final gate.
        same && exact_export_result(SessionExportProfile::probe_announcement(
            self,
            ExportCandidate::Unicast {
                route,
                next_hop_override: new,
            },
        ))
        .is_ok()
    }

    fn probe_announcement(
        &self,
        candidate: ExactExportCandidate<'_>,
    ) -> Result<ExactExportResult, ExactExportError> {
        let candidate = match candidate {
            ExactExportCandidate::Unicast {
                route,
                next_hop_override,
            } => ExportCandidate::Unicast {
                route,
                next_hop_override,
            },
            ExactExportCandidate::FlowSpec(route) => ExportCandidate::FlowSpec(route),
            ExactExportCandidate::Evpn(route) => ExportCandidate::Evpn(route),
            ExactExportCandidate::BgpLs(route) => ExportCandidate::BgpLs(route),
            ExactExportCandidate::Vpn(route) => ExportCandidate::Vpn(route),
            ExactExportCandidate::Labeled(route) => ExportCandidate::Labeled(route),
            ExactExportCandidate::Rtc(route) => ExportCandidate::Rtc(route),
        };
        exact_export_result(SessionExportProfile::probe_announcement(self, candidate))
    }

    fn probe_announcements(
        &self,
        candidates: &[ExactExportCandidate<'_>],
    ) -> Vec<Result<ExactExportResult, ExactExportError>> {
        self.probe_announcements_with_checkpoint(candidates, &mut || {})
    }

    fn probe_announcements_with_checkpoint(
        &self,
        candidates: &[ExactExportCandidate<'_>],
        checkpoint: &mut dyn FnMut(),
    ) -> Vec<Result<ExactExportResult, ExactExportError>> {
        checkpoint();
        #[cfg(test)]
        EXACT_BATCH_ROWS.set(EXACT_BATCH_ROWS.get() + candidates.len());
        let mut prepared_attr_cache = PreparedAttrCache::default();
        checkpoint();
        // Exact length-reuse cache for unicast probes. A probed message's
        // length is a pure function of the prepared attribute bytes, the MP
        // framing inputs, and the entry's wire size. The prepared `Arc`
        // pointer and the key's `mp` field together identify those bytes:
        // the prepared-attr cache keeps every entry alive for the whole
        // call, so pointers are stable and distinct, and an entry stripped
        // in place for `MP_REACH_NLRI` is only ever probed in that form. With
        // the profile constant across one call, the prefix bit-length
        // determines the NLRI bytes (Add-Path emission is a per-family
        // profile constant). The first candidate of each shape runs the
        // real message build; equal-shape candidates reuse its exact
        // result. Errors are never cached: they are the rare aborting case
        // and stay on the fully built path. Both caches stay unallocated when
        // the batch carries no unicast candidates.
        let mut length_cache: FastMap<UnicastProbeShapeKey, ExactExportResult> =
            FastMap::with_hasher(FastState::default());
        let mut unicast_caches_reserved = false;
        let mut typed = TypedProbe::default();
        checkpoint();
        let results = candidates
            .iter()
            .copied()
            .enumerate()
            .inspect(|_| checkpoint())
            .map(|(index, candidate)| match candidate {
                ExactExportCandidate::Unicast {
                    route,
                    next_hop_override,
                } => {
                    if !unicast_caches_reserved {
                        unicast_caches_reserved = true;
                        let remaining = candidates.len() - index;
                        prepared_attr_cache.entries.reserve(remaining);
                        length_cache.reserve(remaining);
                    }
                    let attrs = self.prepared_unicast_attributes_cached(
                        &mut prepared_attr_cache,
                        route,
                        next_hop_override,
                    );
                    self.probe_unicast_with_length_cache(
                        route,
                        next_hop_override,
                        attrs,
                        &mut length_cache,
                    )
                }
                ExactExportCandidate::Evpn(_) | ExactExportCandidate::Vpn(_) => {
                    typed.probe(self, candidate)
                }
                _ => <Self as ExactExportSnapshot>::probe_announcement(self, candidate),
            })
            .collect();
        checkpoint();
        #[cfg(test)]
        LAST_UNICAST_PROBE_CACHE_CAPACITIES.set((
            prepared_attr_cache.entries.capacity(),
            length_cache.capacity(),
        ));
        if !prepared_attr_cache.entries.is_empty() {
            for entry in prepared_attr_cache.entries.drain() {
                drop(entry);
                checkpoint();
            }
        }
        drop(prepared_attr_cache);
        checkpoint();
        if !length_cache.is_empty() {
            for entry in length_cache.drain() {
                let _ = entry;
                checkpoint();
            }
        }
        drop(length_cache);
        checkpoint();
        results
    }

    fn reuse_successful_probes(
        &self,
        source: &dyn ExactExportSnapshot,
        encoded_lengths: &[usize],
    ) -> Option<Vec<Result<ExactExportResult, ExactExportError>>> {
        self.reuse_successful_probes_with_checkpoint(source, encoded_lengths, &mut || {})
    }

    fn reuse_successful_probes_with_checkpoint(
        &self,
        source: &dyn ExactExportSnapshot,
        encoded_lengths: &[usize],
        checkpoint: &mut dyn FnMut(),
    ) -> Option<Vec<Result<ExactExportResult, ExactExportError>>> {
        checkpoint();
        let source = source.as_any().downcast_ref::<Self>()?;
        if !self.has_same_wire_encoding(source) {
            return None;
        }

        #[cfg(test)]
        REUSED_EXACT_LENGTHS.set(REUSED_EXACT_LENGTHS.get() + encoded_lengths.len());
        let max_len = self.max_message_len();
        let mut results = Vec::with_capacity(encoded_lengths.len());
        for &encoded_len in encoded_lengths {
            checkpoint();
            let result = if encoded_len > max_len {
                Err(ExactExportError::new(
                    ExactExportErrorCode::MessageTooLong,
                    format_args!(
                        "encoded UPDATE is {encoded_len} bytes; negotiated maximum is {max_len} bytes"
                    ),
                ))
            } else {
                Ok(ExactExportResult {
                    encoded_len,
                    max_len,
                    generation: self.generation,
                })
            };
            results.push(result);
        }
        checkpoint();
        Some(results)
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

impl SessionExportEncoder {
    pub(super) fn new(mut profile: SessionExportProfile) -> Self {
        let owner_id = NEXT_EXPORT_ENCODER_ID.fetch_add(1, Ordering::Relaxed);
        profile.owner_id = owner_id;
        Self {
            owner_id,
            current: RwLock::new(Arc::new(profile)),
        }
    }

    pub(super) fn publish(&self, mut profile: SessionExportProfile) -> Arc<SessionExportProfile> {
        let mut current = self
            .current
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        profile.owner_id = self.owner_id;
        profile.generation = current.generation();
        if **current == profile {
            return Arc::clone(&current);
        }
        profile.generation = current.generation().saturating_add(1);
        let profile = Arc::new(profile);
        *current = Arc::clone(&profile);
        profile
    }

    pub(crate) fn snapshot(&self) -> Arc<SessionExportProfile> {
        Arc::clone(
            &self
                .current
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }
}

/// Build the authoritative exact-export encoder used by the manager fanout
/// microbench. Each call returns a distinct session owner with the fixed
/// established iBGP/RR profile modelled by that benchmark.
#[cfg(feature = "bench-internals")]
#[doc(hidden)]
#[must_use]
pub fn fanout_bench_export_encoder() -> Arc<dyn ExactExportEncoder> {
    fanout_bench_encoder(false, false, Some(Ipv4Addr::new(10, 255, 255, 255)))
}

/// Concrete transport-session snapshot identity retained by a fanout benchmark
/// envelope. `None` proves the envelope carries a permissive or foreign
/// `ExactExportSnapshot` implementation instead of the live transport model.
#[cfg(feature = "bench-internals")]
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FanoutBenchExportSnapshotEvidence {
    /// Session owner that created the concrete transport encoder.
    pub owner_id: u64,
    /// Immutable profile generation used by both probe and live encode.
    pub generation: u64,
    /// Negotiated maximum BGP message size captured by the profile.
    pub max_message_len: usize,
    /// Whether IPv4-unicast NLRI is encoded with an Add-Path path identifier.
    pub add_path_ipv4_unicast: bool,
}

/// Downcast a benchmark envelope's opaque snapshot at the transport boundary.
///
/// This is intentionally narrower than exposing `SessionExportProfile`: the
/// benchmark can prove the authoritative implementation, owner, generation,
/// and negotiated ceiling without making the profile part of the crate API.
#[cfg(feature = "bench-internals")]
#[doc(hidden)]
#[must_use]
pub fn fanout_bench_export_snapshot_evidence(
    snapshot: &dyn ExactExportSnapshot,
) -> Option<FanoutBenchExportSnapshotEvidence> {
    let profile = snapshot.as_any().downcast_ref::<SessionExportProfile>()?;
    Some(FanoutBenchExportSnapshotEvidence {
        owner_id: profile.owner_id(),
        generation: profile.generation(),
        max_message_len: profile.max_message_len(),
        add_path_ipv4_unicast: profile.add_path_send((Afi::Ipv4, Safi::Unicast)),
    })
}

/// Build the authoritative exact-export encoder for one synthetic eBGP route-
/// server client. The constructor derives the same wire-relevant eBGP/iBGP
/// classification as a live negotiated session.
#[cfg(feature = "bench-internals")]
#[doc(hidden)]
#[must_use]
pub fn fanout_bench_route_server_export_encoder(remote_asn: u32) -> Arc<dyn ExactExportEncoder> {
    fanout_bench_encoder(remote_asn != 64_512, true, None)
}

/// Build the authoritative encoder for the Add-Path staging benchmark.
#[cfg(feature = "bench-internals")]
#[doc(hidden)]
#[must_use]
pub fn fanout_bench_add_path_export_encoder() -> Arc<dyn ExactExportEncoder> {
    let mut profile = SessionExportProfile {
        owner_id: 0,
        generation: 0,
        local_asn: 64_512,
        global_asn: 64_512,
        local_asn_mode: LocalAsnMode::Replace,
        local_router_id: Ipv4Addr::new(10, 255, 255, 255),
        local_role: None,
        route_server_client: false,
        route_reflector_client: false,
        send_non_transitive_extended_communities: false,
        remove_private_as: RemovePrivateAs::Disabled,
        as_override: None,
        cluster_id: Some(Ipv4Addr::new(10, 255, 255, 255)),
        configured_local_ipv6_nexthop: None,
        is_ebgp: false,
        four_octet_as: true,
        extended_messages: false,
        extended_nexthop_ipv4: false,
        extended_nexthop_vpnv4: false,
        extended_nexthop_labeled_ipv4: false,
        add_path_send_families: Arc::from(Vec::new()),
        peer_llgr_families: Arc::from(Vec::new()),
        local_addr: Some(IpAddr::V4(Ipv4Addr::new(10, 255, 255, 255))),
        scoped_link_local_peer: false,
        link_local_next_hop: false,
        next_hop_scope: None,
        advertise_graceful_shutdown: false,
    };
    profile.add_path_send_families = Arc::from(vec![(Afi::Ipv4, Safi::Unicast)]);
    Arc::new(SessionExportEncoder::new(profile))
}

#[cfg(feature = "bench-internals")]
fn fanout_bench_encoder(
    is_ebgp: bool,
    route_server_client: bool,
    cluster_id: Option<Ipv4Addr>,
) -> Arc<dyn ExactExportEncoder> {
    Arc::new(SessionExportEncoder::new(SessionExportProfile {
        owner_id: 0,
        generation: 0,
        local_asn: 64_512,
        global_asn: 64_512,
        local_asn_mode: LocalAsnMode::Replace,
        local_router_id: Ipv4Addr::new(10, 255, 255, 255),
        local_role: None,
        route_server_client,
        route_reflector_client: false,
        send_non_transitive_extended_communities: false,
        remove_private_as: RemovePrivateAs::Disabled,
        as_override: None,
        cluster_id,
        configured_local_ipv6_nexthop: None,
        is_ebgp,
        four_octet_as: true,
        extended_messages: false,
        extended_nexthop_ipv4: false,
        extended_nexthop_vpnv4: false,
        extended_nexthop_labeled_ipv4: false,
        add_path_send_families: Arc::from(Vec::new()),
        peer_llgr_families: Arc::from(Vec::new()),
        local_addr: Some(IpAddr::V4(Ipv4Addr::new(10, 255, 255, 255))),
        scoped_link_local_peer: false,
        link_local_next_hop: false,
        next_hop_scope: None,
        advertise_graceful_shutdown: false,
    }))
}

impl PeerSession {
    /// Publish a complete profile replacement and return the immutable
    /// snapshot that the next outbound envelope must use throughout.
    pub(super) fn publish_export_profile(&self) -> Arc<SessionExportProfile> {
        self.export_encoder
            .publish(SessionExportProfile::capture(self))
    }
}

pub(super) fn has_otc(attrs: &[PathAttribute]) -> bool {
    // Network ingress types every valid type-35 attribute and omits malformed
    // ones under revised handling. Synthetic Unknown(type 35) is not OTC.
    attrs.iter().any(|attr| attr.only_to_customer().is_some())
}

/// Remove private ASNs from an `AS_PATH` according to the configured mode.
pub(super) fn remove_private_asns(
    as_path: &AsPath,
    mode: RemovePrivateAs,
    local_asn: u32,
) -> AsPath {
    match mode {
        RemovePrivateAs::Disabled => as_path.clone(),
        RemovePrivateAs::Remove => {
            if as_path.all_private() {
                AsPath {
                    segments: as_path
                        .segments
                        .iter()
                        .filter_map(|segment| {
                            let filtered: Vec<u32> = match segment {
                                AsPathSegment::AsSequence(asns) | AsPathSegment::AsSet(asns) => {
                                    asns.iter()
                                        .copied()
                                        .filter(|asn| !is_private_asn(*asn))
                                        .collect()
                                }
                            };
                            (!filtered.is_empty()).then_some(match segment {
                                AsPathSegment::AsSequence(_) => AsPathSegment::AsSequence(filtered),
                                AsPathSegment::AsSet(_) => AsPathSegment::AsSet(filtered),
                            })
                        })
                        .collect(),
                }
            } else {
                as_path.clone()
            }
        }
        RemovePrivateAs::All => AsPath {
            segments: as_path
                .segments
                .iter()
                .filter_map(|segment| {
                    let filtered: Vec<u32> = match segment {
                        AsPathSegment::AsSequence(asns) | AsPathSegment::AsSet(asns) => asns
                            .iter()
                            .copied()
                            .filter(|asn| !is_private_asn(*asn))
                            .collect(),
                    };
                    (!filtered.is_empty()).then_some(match segment {
                        AsPathSegment::AsSequence(_) => AsPathSegment::AsSequence(filtered),
                        AsPathSegment::AsSet(_) => AsPathSegment::AsSet(filtered),
                    })
                })
                .collect(),
        },
        RemovePrivateAs::Replace => AsPath {
            segments: as_path
                .segments
                .iter()
                .map(|segment| match segment {
                    AsPathSegment::AsSequence(asns) => AsPathSegment::AsSequence(
                        asns.iter()
                            .map(|asn| {
                                if is_private_asn(*asn) {
                                    local_asn
                                } else {
                                    *asn
                                }
                            })
                            .collect(),
                    ),
                    AsPathSegment::AsSet(asns) => AsPathSegment::AsSet(
                        asns.iter()
                            .map(|asn| {
                                if is_private_asn(*asn) {
                                    local_asn
                                } else {
                                    *asn
                                }
                            })
                            .collect(),
                    ),
                })
                .collect(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{TcpAoAlgorithm, TcpAoConfig};
    use rustbgpd_fsm::{NegotiatedSession, PeerConfig};
    use rustbgpd_rib::AttrSet;
    use rustbgpd_rib::PeerId;
    use rustbgpd_telemetry::BgpMetrics;
    use rustbgpd_wire::{Ipv4Prefix, Ipv6Prefix, encode_message};
    use tokio::sync::mpsc;

    fn config_with_auth_secret(secret: &str) -> TransportConfig {
        let peer = PeerConfig::new(65_001, 65_002, Ipv4Addr::new(10, 0, 0, 1));
        let mut config = TransportConfig::new(peer, "10.0.0.2:179".parse().unwrap());
        config.md5_password = Some(secret.into());
        config.tcp_ao = Some(
            TcpAoConfig {
                key: secret.into(),
                send_id: 7,
                recv_id: 9,
                algorithm: TcpAoAlgorithm::HmacSha256,
                preferred: true,
                deprecated: false,
            }
            .into(),
        );
        config
    }

    fn capture_dynamic_profile(negotiated_remote_asn: u32) -> SessionExportProfile {
        let peer = PeerConfig::new(65_001, 0, Ipv4Addr::new(10, 0, 0, 1));
        let config = TransportConfig::new(peer, "10.0.0.2:179".parse().unwrap());
        let (_command_tx, command_rx) = mpsc::channel(1);
        let (rib_tx, _rib_rx) = mpsc::channel(1);
        let mut session = PeerSession::new(
            config,
            BgpMetrics::new(),
            command_rx,
            rib_tx,
            None,
            None,
            None,
            None,
            None,
            false,
        );
        let mut negotiated = NegotiatedSession::default();
        negotiated.peer_asn = negotiated_remote_asn;
        session.negotiated = Some(Arc::new(negotiated));
        SessionExportProfile::capture(&session)
    }

    #[test]
    fn export_profile_never_retains_or_formats_transport_auth_secrets() {
        const SENTINEL: &str = "lan-380-profile-must-not-retain-this-secret";
        let config = config_with_auth_secret(SENTINEL);
        let profile = SessionExportProfile::initial(&config, None, false);

        let rendered = format!("{profile:?}");
        assert!(!rendered.contains(SENTINEL));
        assert!(!rendered.contains("tcp_ao"));
        assert!(!rendered.contains("md5"));
    }

    #[test]
    fn live_capture_classifies_dynamic_peer_from_negotiated_asn() {
        let ebgp = capture_dynamic_profile(65_002);
        let ibgp = capture_dynamic_profile(65_001);

        assert!(
            ebgp.is_ebgp(),
            "dynamic remote_asn=0 must use the negotiated eBGP ASN"
        );
        assert!(
            !ibgp.is_ebgp(),
            "dynamic remote_asn=0 must preserve a negotiated same-AS session"
        );
    }

    #[test]
    fn profile_publish_is_complete_immutable_and_generation_stable() {
        let config = config_with_auth_secret("not-retained");
        let encoder =
            SessionExportEncoder::new(SessionExportProfile::initial(&config, None, false));
        let old = encoder.snapshot();
        assert_eq!(old.generation(), 0);

        let mut replacement = SessionExportProfile::initial(&config, None, true);
        replacement.remove_private_as = RemovePrivateAs::All;
        replacement.configured_local_ipv6_nexthop = Some("2001:db8::1".parse().unwrap());
        let published = encoder.publish(replacement);
        let current = encoder.snapshot();

        assert_eq!(published.generation(), 1);
        assert!(Arc::ptr_eq(&published, &current));
        assert_eq!(old.generation(), 0, "old Arc remains immutable");
        assert!(!old.advertise_graceful_shutdown);
        assert!(current.advertise_graceful_shutdown);
        assert_eq!(current.remove_private_as, RemovePrivateAs::All);
        assert_eq!(
            current.configured_local_ipv6_nexthop,
            Some("2001:db8::1".parse().unwrap())
        );

        let same = encoder.publish((*current).clone());
        assert!(Arc::ptr_eq(&same, &current));
        assert_eq!(same.generation(), 1, "wire-equal publish is idempotent");

        let mut changed = (*same).clone();
        changed.remove_private_as = RemovePrivateAs::Replace;
        let changed = encoder.publish(changed);
        assert_eq!(changed.generation(), 2, "one wire change increments once");
    }

    #[test]
    fn old_snapshot_remains_exact_while_new_generation_publishes() {
        let config = config_with_auth_secret("not-retained");
        let encoder = Arc::new(SessionExportEncoder::new(SessionExportProfile::initial(
            &config, None, false,
        )));
        let old = encoder.snapshot();
        let entry = [Ipv4NlriEntry {
            path_id: 0x0102_0304,
            prefix: Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24),
        }];
        let old_before = encoded(old.build_ipv4_body(&entry, &[], &[]).unwrap());

        let mut replacement = (*old).clone();
        replacement.add_path_send_families = Arc::from(vec![(Afi::Ipv4, Safi::Unicast)]);
        let publisher = Arc::clone(&encoder);
        let new = std::thread::spawn(move || publisher.publish(replacement))
            .join()
            .unwrap();

        let old_after = encoded(old.build_ipv4_body(&entry, &[], &[]).unwrap());
        let new_bytes = encoded(new.build_ipv4_body(&entry, &[], &[]).unwrap());
        assert_eq!(old.generation(), 0);
        assert_eq!(new.generation(), 1);
        assert_eq!(
            old_before, old_after,
            "one envelope stays pinned to old Arc"
        );
        assert_ne!(
            old_after, new_bytes,
            "new Add-Path profile changes wire bytes"
        );
        assert!(Arc::ptr_eq(&new, &encoder.snapshot()));
    }

    #[test]
    fn only_session_wide_ipv6_refusals_get_a_session_warning() {
        for (error, advice) in [
            (
                ExportProbeError::MissingIpv6NextHop,
                Some("local_ipv6_nexthop"),
            ),
            (
                ExportProbeError::LinkLocalNextHopScope,
                Some("original link"),
            ),
            (ExportProbeError::RouteWithoutIpv6NextHop, None),
        ] {
            let detail = error.to_string();
            let refusal = exact_export_result(Err(error)).unwrap_err();
            assert_eq!(refusal.code(), ExactExportErrorCode::MissingIpv6NextHop);
            assert_eq!(refusal.detail(), detail);
            let action = refusal.session_advice();
            assert_eq!(action.is_some(), advice.is_some());
            assert!(
                action
                    .unwrap_or_default()
                    .contains(advice.unwrap_or_default())
            );
        }
    }

    #[test]
    fn object_safe_exact_export_bridge_preserves_identity_and_generation() {
        let config = config_with_auth_secret("not-retained");
        let concrete_encoder = Arc::new(SessionExportEncoder::new(SessionExportProfile::initial(
            &config, None, false,
        )));
        let encoder: Arc<dyn ExactExportEncoder> = concrete_encoder.clone();
        let old = concrete_encoder.snapshot();
        let route = Route {
            prefix: Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24)),
            next_hop: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            link_local_next_hop: None,
            next_hop_scope: None,
            peer: PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))),
            attributes: AttrSet::new(vec![]),
            received_at: rustbgpd_rib::route::ReceivedAt::now(),
            origin_type: rustbgpd_rib::RouteOrigin::Ibgp,
            peer_router_id: Ipv4Addr::new(192, 0, 2, 2),
            is_stale: false,
            status: rustbgpd_rib::route::PathStatus::default(),
            path_id: 7,
            validation_state: rustbgpd_wire::RpkiValidation::NotFound,
            aspa_state: rustbgpd_wire::AspaValidation::Unknown,
            received_as_path: None,
            aspa_context: rustbgpd_rib::route::AspaContextId::DEFAULT,
        };
        let candidate = ExactExportCandidate::Unicast {
            route: &route,
            next_hop_override: None,
        };

        assert_eq!(
            candidate.key(),
            rustbgpd_rib::ExactExportKey::Unicast(route.prefix, route.path_id)
        );
        let mut replacement = (*old).clone();
        replacement.advertise_graceful_shutdown = true;
        let first = concrete_encoder.publish(replacement);
        let mut replacement = (*first).clone();
        replacement.advertise_graceful_shutdown = false;
        let second = concrete_encoder.publish(replacement);
        assert_eq!(encoder.snapshot().generation(), 2);
        for (concrete, expected) in [(&old, 0), (&first, 1), (&second, 2)] {
            let snapshot: Arc<dyn ExactExportSnapshot> = concrete.clone();
            assert_eq!(concrete.generation(), expected);
            assert_eq!(snapshot.generation(), expected);
            assert_eq!(snapshot.owner_id(), old.owner_id);
            let result = snapshot.probe_announcement(candidate).unwrap();
            assert_eq!(result.generation, expected);
            assert!(result.encoded_len <= result.max_len);
            assert!(snapshot.as_any().is::<SessionExportProfile>());
        }
    }

    #[test]
    fn successful_exact_probe_reuse_reowns_identity_generation_and_ceiling() {
        let config = config_with_auth_secret("not-retained");
        let mut source = SessionExportProfile::initial(&config, None, false);
        source.owner_id = 11;
        source.generation = 3;
        let mut target = source.clone();
        target.owner_id = 29;
        target.generation = 17;

        let reused = target
            .reuse_successful_probes(&source, &[1_234, 2_345])
            .expect("identity-only differences preserve wire equivalence");

        assert_eq!(
            reused,
            vec![
                Ok(ExactExportResult {
                    encoded_len: 1_234,
                    max_len: usize::from(rustbgpd_wire::MAX_MESSAGE_LEN),
                    generation: 17,
                }),
                Ok(ExactExportResult {
                    encoded_len: 2_345,
                    max_len: usize::from(rustbgpd_wire::MAX_MESSAGE_LEN),
                    generation: 17,
                }),
            ],
            "batch order and cardinality are preserved with target-owned metadata"
        );
    }

    #[test]
    fn distinct_ebgp_remote_asns_share_wire_results_but_ibgp_does_not() {
        let route = Route {
            prefix: Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24)),
            next_hop: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            link_local_next_hop: None,
            next_hop_scope: None,
            peer: PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))),
            attributes: AttrSet::new(vec![
                PathAttribute::Origin(rustbgpd_wire::Origin::Igp),
                PathAttribute::AsPath(AsPath {
                    segments: vec![AsPathSegment::AsSequence(vec![64_520])],
                }),
                PathAttribute::NextHop(Ipv4Addr::new(192, 0, 2, 1)),
                PathAttribute::LocalPref(100),
            ]),
            received_at: rustbgpd_rib::route::ReceivedAt::now(),
            origin_type: rustbgpd_rib::RouteOrigin::Ebgp,
            peer_router_id: Ipv4Addr::new(192, 0, 2, 2),
            is_stale: false,
            status: rustbgpd_rib::route::PathStatus::default(),
            path_id: 0,
            validation_state: rustbgpd_wire::RpkiValidation::NotFound,
            aspa_state: rustbgpd_wire::AspaValidation::Unknown,
            received_as_path: None,
            aspa_context: rustbgpd_rib::route::AspaContextId::DEFAULT,
        };
        let wire_bytes = |profile: &SessionExportProfile| {
            encoded(
                profile
                    .probe_announcement(ExportCandidate::Unicast {
                        route: &route,
                        next_hop_override: None,
                    })
                    .expect("the route-server candidate encodes")
                    .into_message(),
            )
        };

        for route_server_client in [false, true] {
            let mut source_config = config_with_auth_secret("not-retained");
            source_config.route_server_client = route_server_client;
            source_config.peer.remote_asn = 65_002;
            let mut target_config = source_config.clone();
            target_config.peer.remote_asn = 65_003;
            let mut ibgp_config = source_config.clone();
            ibgp_config.peer.remote_asn = ibgp_config.peer.local_asn;

            let source = SessionExportProfile::initial(&source_config, None, false);
            let target = SessionExportProfile::initial(&target_config, None, false);
            let ibgp = SessionExportProfile::initial(&ibgp_config, None, false);
            assert!(source.is_ebgp());
            assert!(target.is_ebgp());
            assert!(!ibgp.is_ebgp());

            if !route_server_client {
                let attrs = source.prepare_unicast_attributes(&route, source.local_ipv4(), None);
                assert!(
                    attrs.iter().any(|attr| matches!(
                        attr,
                        PathAttribute::AsPath(AsPath { segments })
                            if matches!(
                                segments.first(),
                                Some(AsPathSegment::AsSequence(asns))
                                    if asns.first() == Some(&source.local_asn)
                            )
                    )),
                    "the ordinary eBGP fixture must exercise local-AS prepend"
                );
                assert!(
                    attrs.iter().any(|attr| matches!(
                        attr,
                        PathAttribute::NextHop(next_hop) if Some(*next_hop) == source.local_ipv4()
                    )),
                    "the ordinary eBGP fixture must exercise next-hop-self rewriting"
                );
            }

            let source_bytes = wire_bytes(&source);
            assert_eq!(
                source_bytes,
                wire_bytes(&target),
                "remote ASN identity does not change bytes within either eBGP profile"
            );
            assert!(
                target
                    .reuse_successful_probes(&source, &[source_bytes.len()])
                    .is_some(),
                "distinct eBGP remote ASNs reuse a successful exact result"
            );
            assert_ne!(
                source_bytes,
                wire_bytes(&ibgp),
                "the eBGP/iBGP classification remains wire-relevant"
            );
            assert!(
                ibgp.reuse_successful_probes(&source, &[source_bytes.len()])
                    .is_none(),
                "eBGP results must not cross the iBGP boundary"
            );
        }
    }

    #[test]
    fn successful_probe_reuse_is_monotone_at_target_ceiling() {
        let config = config_with_auth_secret("not-retained");
        let mut source = SessionExportProfile::initial(&config, None, false);
        source.extended_messages = true;
        source.owner_id = 11;
        source.generation = 3;
        let mut target = source.clone();
        target.extended_messages = false;
        target.owner_id = 29;
        target.generation = 17;
        let max_len = usize::from(rustbgpd_wire::MAX_MESSAGE_LEN);

        let results = target
            .reuse_successful_probes(&source, &[max_len - 1, max_len, max_len + 1])
            .expect("the message ceiling does not affect encoded bytes");
        for (encoded_len, result) in [max_len - 1, max_len].into_iter().zip(&results[..2]) {
            assert_eq!(
                result,
                &Ok(ExactExportResult {
                    encoded_len,
                    max_len,
                    generation: 17,
                }),
                "every encoded length through the target ceiling is accepted"
            );
        }
        let error = results[2]
            .as_ref()
            .expect_err("the first encoded length above the target ceiling is rejected");

        assert_eq!(error.code(), ExactExportErrorCode::MessageTooLong);
        assert!(error.detail().contains(&(max_len + 1).to_string()));
        assert!(error.detail().contains(&max_len.to_string()));
    }

    #[test]
    fn successful_probe_reuse_preserves_empty_and_interleaved_results() {
        let config = config_with_auth_secret("not-retained");
        let source = SessionExportProfile::initial(&config, None, false);
        let mut target = source.clone();
        target.generation = 17;
        let max_len = target.max_message_len();

        assert_eq!(
            target.reuse_successful_probes(&source, &[]),
            Some(Vec::new())
        );

        let encoded_lengths = [max_len + 1, max_len - 1, max_len + 2, max_len];
        let results = target
            .reuse_successful_probes(&source, &encoded_lengths)
            .expect("compatible profiles reuse each result independently");

        assert_eq!(results.len(), encoded_lengths.len());
        for (index, (encoded_len, result)) in encoded_lengths.into_iter().zip(results).enumerate() {
            if encoded_len > max_len {
                let error = result.expect_err("above-ceiling entries remain errors in place");
                assert_eq!(error.code(), ExactExportErrorCode::MessageTooLong);
                assert!(error.detail().contains(&encoded_len.to_string()));
            } else {
                assert_eq!(
                    result,
                    Ok(ExactExportResult {
                        encoded_len,
                        max_len,
                        generation: 17,
                    }),
                    "successful entry {index} retains its exact position"
                );
            }
        }
    }

    #[test]
    fn failed_source_probe_exposes_no_reusable_encoded_length() {
        let config = config_with_auth_secret("not-retained");
        let source = SessionExportProfile::initial(&config, None, false);
        let mut target = source.clone();
        target.extended_messages = true;
        let source_result: Result<ExactExportResult, ExactExportError> =
            Err(ExactExportError::new(
                ExactExportErrorCode::MessageTooLong,
                "source 4K ceiling rejected the candidate",
            ));

        let reused = source_result.ok().and_then(|successful| {
            target.reuse_successful_probes(&source, &[successful.encoded_len])
        });

        assert!(
            reused.is_none(),
            "a failed source probe has no successful length to cache or reuse"
        );
    }

    #[test]
    fn successful_exact_probe_reuse_refuses_wire_profile_differences() {
        type ProfileMutation = fn(&mut SessionExportProfile);

        let config = config_with_auth_secret("not-retained");
        let target = SessionExportProfile::initial(&config, None, false);
        let cases: [(&str, ProfileMutation); 16] = [
            ("local ASN", |profile| profile.local_asn += 1),
            ("global ASN", |profile| profile.global_asn += 1),
            ("local ASN mode", |profile| {
                profile.local_asn_mode = LocalAsnMode::KeepGlobal;
            }),
            ("router ID", |profile| {
                profile.local_router_id = Ipv4Addr::new(192, 0, 2, 99);
            }),
            ("route-server mode", |profile| {
                profile.route_server_client = !profile.route_server_client;
            }),
            ("route-reflector client mode", |profile| {
                profile.route_reflector_client = !profile.route_reflector_client;
            }),
            ("non-transitive Extended Community export", |profile| {
                profile.send_non_transitive_extended_communities =
                    !profile.send_non_transitive_extended_communities;
            }),
            ("four-octet ASN encoding", |profile| {
                profile.four_octet_as = !profile.four_octet_as;
            }),
            ("extended next hop", |profile| {
                profile.extended_nexthop_ipv4 = !profile.extended_nexthop_ipv4;
            }),
            ("VPNv4 extended next hop", |profile| {
                profile.extended_nexthop_vpnv4 = !profile.extended_nexthop_vpnv4;
            }),
            ("labeled-IPv4 extended next hop", |profile| {
                profile.extended_nexthop_labeled_ipv4 = !profile.extended_nexthop_labeled_ipv4;
            }),
            ("link-local capability", |profile| {
                profile.link_local_next_hop = !profile.link_local_next_hop;
            }),
            ("interface scope", |profile| {
                profile.next_hop_scope = Some(rustbgpd_rib::NextHopScope {
                    interface: Arc::from("eth1"),
                    ifindex: 7,
                });
            }),
            ("Add-Path", |profile| {
                profile.add_path_send_families = Arc::from(vec![(Afi::Ipv4, Safi::Unicast)]);
            }),
            ("local address", |profile| {
                profile.local_addr = Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 44)));
            }),
            ("graceful shutdown", |profile| {
                profile.advertise_graceful_shutdown = !profile.advertise_graceful_shutdown;
            }),
        ];

        for (name, mutate) in cases {
            let mut source = target.clone();
            mutate(&mut source);
            assert!(
                target.reuse_successful_probes(&source, &[1_234]).is_none(),
                "must not reuse across a {name} difference"
            );
        }
    }

    #[cfg(debug_assertions)]
    fn prepared_attr_cache_test_route() -> Route {
        Route {
            prefix: Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24)),
            next_hop: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            link_local_next_hop: None,
            next_hop_scope: None,
            peer: PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))),
            attributes: AttrSet::new(vec![PathAttribute::Origin(rustbgpd_wire::Origin::Igp)]),
            received_at: rustbgpd_rib::route::ReceivedAt::now(),
            origin_type: rustbgpd_rib::RouteOrigin::Ibgp,
            peer_router_id: Ipv4Addr::new(192, 0, 2, 2),
            is_stale: false,
            status: rustbgpd_rib::route::PathStatus::default(),
            path_id: 0,
            validation_state: rustbgpd_wire::RpkiValidation::NotFound,
            aspa_state: rustbgpd_wire::AspaValidation::Unknown,
            received_as_path: None,
            aspa_context: rustbgpd_rib::route::AspaContextId::DEFAULT,
        }
    }

    #[test]
    fn same_snapshot_batch_memoizes_only_complete_attr_keys() {
        let config = config_with_auth_secret("not-retained");
        let profile = SessionExportProfile::initial(&config, None, false);
        let shared_attributes = AttrSet::new(vec![
            PathAttribute::Origin(rustbgpd_wire::Origin::Igp),
            PathAttribute::LocalPref(100),
        ]);
        let routes = (0..64)
            .map(|index| Route {
                prefix: Prefix::V4(Ipv4Prefix::new(
                    Ipv4Addr::new(203, 0, u8::try_from(index).unwrap(), 0),
                    24,
                )),
                next_hop: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
                link_local_next_hop: None,
                next_hop_scope: None,
                peer: PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))),
                attributes: Arc::clone(&shared_attributes),
                received_at: rustbgpd_rib::route::ReceivedAt::now(),
                origin_type: rustbgpd_rib::RouteOrigin::Ibgp,
                peer_router_id: Ipv4Addr::new(192, 0, 2, 2),
                is_stale: false,
                status: rustbgpd_rib::route::PathStatus::default(),
                path_id: 0,
                validation_state: rustbgpd_wire::RpkiValidation::NotFound,
                aspa_state: rustbgpd_wire::AspaValidation::Unknown,
                received_as_path: None,
                aspa_context: rustbgpd_rib::route::AspaContextId::DEFAULT,
            })
            .collect::<Vec<_>>();
        let candidates = routes
            .iter()
            .map(|route| ExactExportCandidate::Unicast {
                route,
                next_hop_override: None,
            })
            .collect::<Vec<_>>();

        let scalar = candidates
            .iter()
            .copied()
            .map(|candidate| {
                <SessionExportProfile as ExactExportSnapshot>::probe_announcement(
                    &profile, candidate,
                )
            })
            .collect::<Vec<_>>();
        let batched = profile.probe_announcements(&candidates);
        assert_eq!(batched, scalar, "batch must preserve scalar result order");

        let mut cache = PreparedAttrCache::default();
        for route in &routes {
            profile.prepared_unicast_attributes_cached(&mut cache, route, None);
        }
        assert_eq!(
            cache.len(),
            1,
            "shared complete keys prepare attributes once"
        );

        let mut different_next_hop = routes[0].clone();
        different_next_hop.next_hop = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99));
        profile.prepared_unicast_attributes_cached(&mut cache, &different_next_hop, None);
        assert_eq!(cache.len(), 2, "route next hop is part of the cache key");

        profile.prepared_unicast_attributes_cached(
            &mut cache,
            &routes[0],
            Some(&rustbgpd_policy::NextHopAction::Self_),
        );
        assert_eq!(cache.len(), 3, "next-hop action is part of the cache key");

        let mut different_afi = routes[0].clone();
        different_afi.prefix = Prefix::V6(rustbgpd_wire::Ipv6Prefix::new(
            "2001:db8::".parse().unwrap(),
            64,
        ));
        profile.prepared_unicast_attributes_cached(&mut cache, &different_afi, None);
        assert_eq!(cache.len(), 4, "address family is part of the cache key");

        let mut different_origin = routes[0].clone();
        different_origin.origin_type = rustbgpd_rib::RouteOrigin::Ebgp;
        profile.prepared_unicast_attributes_cached(&mut cache, &different_origin, None);
        assert_eq!(cache.len(), 5, "route origin is part of the cache key");

        let mut different_router_id = routes[0].clone();
        different_router_id.peer_router_id = Ipv4Addr::new(192, 0, 2, 99);
        profile.prepared_unicast_attributes_cached(&mut cache, &different_router_id, None);
        assert_eq!(cache.len(), 6, "peer router ID is part of the cache key");

        for (expected_len, address) in [
            (7, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 100))),
            (8, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 101))),
        ] {
            profile.prepared_unicast_attributes_cached(
                &mut cache,
                &routes[0],
                Some(&rustbgpd_policy::NextHopAction::Specific(address)),
            );
            assert_eq!(
                cache.len(),
                expected_len,
                "specific next-hop address is part of the cache key"
            );
        }
    }

    /// The `MP_REACH_NLRI` form is the prepared allocation with `NEXT_HOP`
    /// removed in place, and later routes share it without scanning it
    /// again. A second prepared copy per route doubled what a large slice of
    /// distinct routes allocated.
    #[test]
    fn mp_form_strips_next_hop_in_place_and_is_shared_afterwards() {
        let origin = PathAttribute::Origin(rustbgpd_wire::Origin::Igp);
        let next_hop = PathAttribute::NextHop(Ipv4Addr::new(192, 0, 2, 1));
        let mut attrs = PreparedUnicastAttributes::new(
            vec![
                origin.clone(),
                next_hop.clone(),
                PathAttribute::LocalPref(100),
            ],
            false,
        );
        let stripped = vec![origin, PathAttribute::LocalPref(100)];
        let as_prepared = Arc::as_ptr(&attrs.attrs);
        let first = attrs.without_next_hop();
        let second = attrs.without_next_hop();
        assert_eq!(*first, stripped);
        assert_eq!(Arc::as_ptr(&first), as_prepared, "stripped without a copy");
        assert!(Arc::ptr_eq(&first, &second), "later routes share the form");

        // Only the entry's first MP route looks for a NEXT_HOP. One put back
        // behind its back is therefore still there for the next route.
        drop((first, second));
        Arc::get_mut(&mut attrs.attrs)
            .unwrap()
            .push(next_hop.clone());
        assert_eq!(attrs.without_next_hop().last(), Some(&next_hop));
    }

    /// One cache key resolves to one wire form. An entry asked for the MP
    /// form while its body form is alive is caught in debug builds.
    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "handed out in both forms")]
    fn prepared_attributes_reject_both_forms_of_one_entry() {
        let mut attrs = PreparedUnicastAttributes::new(
            vec![PathAttribute::NextHop(Ipv4Addr::new(192, 0, 2, 1))],
            false,
        );
        let _body = attrs.with_next_hop();
        attrs.without_next_hop();
    }

    /// The memo keys on the source allocation. Its `'a` borrow keeps every
    /// keyed allocation alive, so a later `Arc` cannot reuse a keyed address;
    /// passing a temporary `Arc` per loop iteration fails to compile (E0597).
    #[test]
    fn mp_attr_cache_shares_one_allocation_and_separates_live_distinct_ones() {
        let config = config_with_auth_secret("not-retained");
        let profile = SessionExportProfile::initial(&config, None, false);
        let attrs = || AttrSet::new(vec![PathAttribute::Origin(rustbgpd_wire::Origin::Igp)]);
        let (first, second) = (attrs(), attrs());
        let mut cache = MpAttrCache::default();
        let mut prepare = |source| {
            profile.prepare_mp_attributes_cached(
                &mut cache,
                source,
                rustbgpd_rib::RouteOrigin::Ibgp,
                Ipv4Addr::new(192, 0, 2, 2),
                (Afi::L2Vpn, Safi::Evpn),
                false,
            )
        };
        let a = prepare(&first);
        let a_again = prepare(&first);
        let b = prepare(&second);
        assert!(
            Arc::ptr_eq(&a, &a_again),
            "one source allocation is prepared once"
        );
        assert!(
            !Arc::ptr_eq(&a, &b),
            "a live distinct allocation gets its own entry"
        );
        assert_eq!(a, b, "equal source values prepare equal attributes");
        assert_eq!(cache.0.len(), 2);
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "cache snapshot mismatch")]
    fn prepared_attr_cache_rejects_a_different_snapshot_owner() {
        let config = config_with_auth_secret("not-retained");
        let profile = SessionExportProfile::initial(&config, None, false);
        let route = prepared_attr_cache_test_route();
        let mut cache = PreparedAttrCache::default();
        profile.prepared_unicast_attributes_cached(&mut cache, &route, None);
        let mut other = profile.clone();
        other.owner_id = profile.owner_id + 1;
        other.prepared_unicast_attributes_cached(&mut cache, &route, None);
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "cache snapshot mismatch")]
    fn prepared_attr_cache_rejects_a_different_snapshot_generation() {
        let config = config_with_auth_secret("not-retained");
        let profile = SessionExportProfile::initial(&config, None, false);
        let route = prepared_attr_cache_test_route();
        let mut cache = PreparedAttrCache::default();
        profile.prepared_unicast_attributes_cached(&mut cache, &route, None);
        let mut other = profile.clone();
        other.generation = profile.generation + 1;
        other.prepared_unicast_attributes_cached(&mut cache, &route, None);
    }

    fn as4_projection_snapshot(four_octet_as: bool) -> Arc<SessionExportProfile> {
        let peer = PeerConfig::new(65_001, 65_002, Ipv4Addr::new(10, 0, 0, 1));
        let mut config = TransportConfig::new(peer, "10.0.0.2:179".parse().unwrap());
        config.route_server_client = true;
        let mut profile = SessionExportProfile::initial(&config, None, false);
        profile.four_octet_as = four_octet_as;
        SessionExportEncoder::new(profile).snapshot()
    }

    fn as4_projection_route(prefix: Prefix, next_hop: IpAddr) -> Route {
        let mut attributes = vec![
            PathAttribute::Origin(rustbgpd_wire::Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65_000, 4_200_000_001])],
            }),
        ];
        if let IpAddr::V4(next_hop) = next_hop {
            attributes.push(PathAttribute::NextHop(next_hop));
        }
        Route {
            prefix,
            next_hop,
            link_local_next_hop: None,
            next_hop_scope: None,
            peer: PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))),
            attributes: AttrSet::new(attributes),
            received_at: rustbgpd_rib::route::ReceivedAt::now(),
            origin_type: rustbgpd_rib::RouteOrigin::Ebgp,
            peer_router_id: Ipv4Addr::new(192, 0, 2, 2),
            is_stale: false,
            status: rustbgpd_rib::route::PathStatus::default(),
            path_id: 0,
            validation_state: rustbgpd_wire::RpkiValidation::NotFound,
            aspa_state: rustbgpd_wire::AspaValidation::Unknown,
            received_as_path: None,
            aspa_context: rustbgpd_rib::route::AspaContextId::DEFAULT,
        }
    }

    #[test]
    fn export_med_depends_on_session_origin_and_outbound_policy() {
        use rustbgpd_rib::RouteOrigin::{Ebgp, Ibgp, Local};

        let cfg = config_with_auth_secret("not-retained");
        let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24));
        for (external, transparent, origin, set_med, expected) in [
            (true, false, Ebgp, None, None),
            (true, false, Ibgp, None, None),
            (true, false, Local, None, Some(77)),
            (false, false, Ebgp, None, Some(77)),
            (true, true, Ebgp, None, Some(77)),
            (true, false, Ebgp, Some(77), Some(77)),
            (true, false, Ibgp, Some(0), Some(0)),
        ] {
            let mut profile = SessionExportProfile::initial(&cfg, None, false);
            profile.is_ebgp = external;
            profile.route_server_client = transparent;
            profile.four_octet_as = true;
            let mut route = as4_projection_route(prefix, "192.0.2.1".parse().unwrap());
            route.origin_type = origin;
            AttrSet::edit(&mut route.attributes, |attrs| {
                attrs.push(PathAttribute::Med(77));
            });
            let learned = Arc::clone(&route.attributes);
            if set_med.is_some() {
                AttrSet::apply_export_modifications(
                    &mut route.attributes,
                    &rustbgpd_policy::RouteModifications {
                        set_med,
                        ..Default::default()
                    },
                );
            }
            let classic = profile
                .probe_announcement(ExportCandidate::Unicast {
                    route: &route,
                    next_hop_override: None,
                })
                .unwrap()
                .message
                .parse(true, false, &[])
                .unwrap()
                .attributes;
            let mp = profile.prepare_mp_attributes(
                &route.attributes,
                origin,
                route.peer_router_id,
                (Afi::L2Vpn, Safi::Evpn),
                route.status.is_llgr_stale(),
            );
            for attrs in [classic, mp] {
                let med = attrs.iter().find_map(|attr| match attr {
                    PathAttribute::Med(value) => Some(*value),
                    _ => None,
                });
                assert_eq!(
                    med, expected,
                    "external={external} transparent={transparent} origin={origin:?} policy={set_med:?}"
                );
            }
            assert_eq!(learned.summary().med, 77);
            assert!(!learned.export_policy_med());
        }
    }

    #[test]
    fn ipv4_extended_next_hop_uses_socket_ipv6_without_configured_override() {
        let peer = PeerConfig::new(65_001, 65_002, Ipv4Addr::new(10, 0, 0, 1));
        let config = TransportConfig::new(peer, "[2001:db8::2]:179".parse().unwrap());
        let socket_local: IpAddr = "2001:db8::10".parse().unwrap();
        let mut profile = SessionExportProfile::initial(&config, Some(socket_local), false);
        profile.four_octet_as = true;
        profile.extended_nexthop_ipv4 = true;
        let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24));
        let route = as4_projection_route(prefix, "192.0.2.1".parse().unwrap());
        let probe = profile
            .probe_announcement(ExportCandidate::Unicast {
                route: &route,
                next_hop_override: None,
            })
            .expect("socket-local IPv6 supplies the eBGP next hop");
        let mut bytes = bytes::Bytes::from(encoded(probe.message));
        let super::super::Message::Update(message) =
            rustbgpd_wire::decode_message(&mut bytes, rustbgpd_wire::MAX_MESSAGE_LEN).unwrap()
        else {
            panic!("expected UPDATE");
        };
        let parsed = message.parse(true, false, &[]).unwrap();
        let mp = parsed
            .attributes
            .iter()
            .find_map(|attr| match attr {
                PathAttribute::MpReachNlri(mp) => Some(mp),
                _ => None,
            })
            .expect("IPv4 ENH uses MP_REACH");
        assert_eq!((mp.afi, mp.safi), (Afi::Ipv4, Safi::Unicast));
        assert_eq!(mp.next_hop, socket_local);
        assert_eq!(mp.link_local_next_hop, None);
        assert_eq!(mp.announced, vec![NlriEntry { path_id: 0, prefix }]);
    }

    /// RFC 7606 §5.1: `MP_REACH_NLRI` SHALL be the first path attribute, so a
    /// receiver can recover the NLRI to treat as withdrawn even when a later
    /// attribute is malformed.
    #[test]
    fn mp_reach_is_the_first_encoded_attribute() {
        let peer = PeerConfig::new(65_001, 65_002, Ipv4Addr::new(10, 0, 0, 1));
        let config = TransportConfig::new(peer, "[2001:db8::2]:179".parse().unwrap());
        let socket_local: IpAddr = "2001:db8::10".parse().unwrap();
        let mut profile = SessionExportProfile::initial(&config, Some(socket_local), false);
        profile.four_octet_as = true;
        profile.extended_nexthop_ipv4 = true;
        let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24));
        let route = as4_projection_route(prefix, "192.0.2.1".parse().unwrap());
        let probe = profile
            .probe_announcement(ExportCandidate::Unicast {
                route: &route,
                next_hop_override: None,
            })
            .expect("socket-local IPv6 supplies the eBGP next hop");
        let mut bytes = bytes::Bytes::from(encoded(probe.message));
        let super::super::Message::Update(message) =
            rustbgpd_wire::decode_message(&mut bytes, rustbgpd_wire::MAX_MESSAGE_LEN).unwrap()
        else {
            panic!("expected UPDATE");
        };
        assert!(message.path_attributes.len() > 2);
        assert_eq!(
            message.path_attributes[1],
            rustbgpd_wire::constants::attr_type::MP_REACH_NLRI,
            "first attribute type code"
        );
        let parsed = message.parse(true, false, &[]).unwrap();
        assert!(parsed.attributes.len() > 1, "other attributes follow");
        assert!(matches!(
            parsed.attributes[0],
            PathAttribute::MpReachNlri(_)
        ));
    }

    #[test]
    fn scoped_ipv4_extended_next_hop_changes_when_global_ipv6_is_set() {
        let peer = PeerConfig::new(65_001, 65_002, Ipv4Addr::new(10, 0, 0, 1));
        let mut config = TransportConfig::new(peer, "[fe80::2]:179".parse().unwrap());
        config.peer_interface = Some("eth1".to_string());
        config.peer_scope_id = Some(7);
        let socket_local: IpAddr = "fe80::1".parse().unwrap();
        let mut profile = SessionExportProfile::initial(&config, Some(socket_local), false);
        profile.four_octet_as = true;
        profile.extended_nexthop_ipv4 = true;
        let route = as4_projection_route(
            Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24)),
            "192.0.2.1".parse().unwrap(),
        );
        for (configured, expected) in [
            (None, socket_local),
            (
                Some("2001:db8::1".parse().unwrap()),
                "2001:db8::1".parse().unwrap(),
            ),
        ] {
            profile.configured_local_ipv6_nexthop = configured;
            let probe = profile
                .probe_announcement(ExportCandidate::Unicast {
                    route: &route,
                    next_hop_override: None,
                })
                .unwrap();
            let parsed = probe.message.parse(true, false, &[]).unwrap();
            let next_hop = parsed
                .attributes
                .iter()
                .find_map(|attribute| match attribute {
                    PathAttribute::MpReachNlri(mp) => Some(mp.next_hop),
                    _ => None,
                });
            assert_eq!(next_hop, Some(expected));
        }
    }

    #[test]
    fn ipv4_extended_next_hop_self_uses_socket_ipv4_on_route_server_target() {
        let peer = PeerConfig::new(65_001, 65_002, Ipv4Addr::new(10, 0, 0, 1));
        let mut config = TransportConfig::new(peer, "10.0.0.2:179".parse().unwrap());
        config.route_server_client = true;
        config.local_ipv6_nexthop = Some("2001:db8::1".parse().unwrap());
        let local: IpAddr = "10.0.0.10".parse().unwrap();
        let received: IpAddr = "2001:db8::2".parse().unwrap();
        let mut profile = SessionExportProfile::initial(&config, Some(local), false);
        profile.four_octet_as = true;
        profile.extended_nexthop_ipv4 = true;
        let v4_prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
        let route = as4_projection_route(Prefix::V4(v4_prefix), received);
        for (next_hop_override, expected_types) in [
            (None, vec![1, 2, 14]),
            (Some(rustbgpd_policy::NextHopAction::Self_), vec![1, 2, 3]),
        ] {
            let probe = profile
                .probe_announcement(ExportCandidate::Unicast {
                    route: &route,
                    next_hop_override: next_hop_override.as_ref(),
                })
                .expect("route-server next-hop override encodes");
            let mut types = raw_attribute_types(&probe.message);
            types.sort_unstable();
            assert_eq!(types, expected_types);
            let parsed = probe.message.parse(true, false, &[]).unwrap();
            if next_hop_override.is_some() {
                assert_eq!(
                    parsed.announced,
                    vec![Ipv4NlriEntry {
                        path_id: 0,
                        prefix: v4_prefix
                    }]
                );
                assert!(
                    parsed
                        .attributes
                        .contains(&PathAttribute::NextHop("10.0.0.10".parse().unwrap()))
                );
            } else {
                assert_eq!(parsed.announced.len(), 0);
                let mp = parsed
                    .attributes
                    .iter()
                    .find_map(|attr| match attr {
                        PathAttribute::MpReachNlri(mp) => Some(mp),
                        _ => None,
                    })
                    .expect("received IPv6 next hop stays in MP_REACH");
                assert_eq!(mp.next_hop, received);
                assert_eq!(
                    mp.announced,
                    vec![NlriEntry {
                        path_id: 0,
                        prefix: route.prefix
                    }]
                );
            }
        }
    }

    /// An injected route with next-hop self, as `rbgp rib inject` stores it.
    fn injected_self_route(prefix: Prefix) -> Route {
        let mut route = as4_projection_route(prefix, IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        route.origin_type = rustbgpd_rib::RouteOrigin::Local;
        route
    }

    /// The `NEXT_HOP` of a probed classic IPv4 UPDATE, or the refusal.
    fn ipv4_body_next_hop(
        profile: &SessionExportProfile,
        route: &Route,
        next_hop_override: Option<&rustbgpd_policy::NextHopAction>,
    ) -> Result<Ipv4Addr, ExportProbeError> {
        let probe = profile.probe_announcement(ExportCandidate::Unicast {
            route,
            next_hop_override,
        })?;
        let parsed = probe.message.parse(true, false, &[]).unwrap();
        assert_eq!(parsed.announced.len(), 1, "classic IPv4 NLRI");
        Ok(parsed
            .attributes
            .iter()
            .find_map(|attr| match attr {
                PathAttribute::NextHop(next_hop) => Some(*next_hop),
                _ => None,
            })
            .expect("classic IPv4 UPDATE carries NEXT_HOP"))
    }

    /// On IPv6 transport without Extended Next Hop the session has no local
    /// IPv4 address. A route that needs one is refused with its own reason,
    /// never sent with the router ID; an explicit or preserved IPv4 next hop
    /// still goes out.
    #[test]
    fn ipv6_transport_without_extended_next_hop_refuses_only_local_ipv4_next_hops() {
        let router_id = Ipv4Addr::new(10, 0, 0, 1);
        let received = Ipv4Addr::new(192, 0, 2, 1);
        let explicit = Ipv4Addr::new(198, 51, 100, 1);
        let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24));
        let learned = as4_projection_route(prefix, IpAddr::V4(received));
        // Learned through MP_REACH_NLRI: no stored NEXT_HOP to rewrite.
        let mp_learned = as4_projection_route(prefix, "2001:db8::2".parse().unwrap());
        let injected = injected_self_route(prefix);
        let self_ = rustbgpd_policy::NextHopAction::Self_;
        let specific = rustbgpd_policy::NextHopAction::Specific(IpAddr::V4(explicit));
        // An IPv6 override cannot apply to classic NLRI; it takes the default.
        let v6 = rustbgpd_policy::NextHopAction::Specific("2001:db8::1".parse().unwrap());
        // `None`: refused for want of a local IPv4 address.
        let refused = None;
        for (remote_asn, route_server_client, route, next_hop_override, expected) in [
            // eBGP rewrites to self.
            (65_002, false, &learned, None, refused),
            (65_002, false, &mp_learned, None, refused),
            (65_002, false, &injected, None, refused),
            (65_002, false, &learned, Some(&specific), Some(explicit)),
            (65_002, false, &injected, Some(&specific), Some(explicit)),
            // iBGP and route-server clients preserve a third-party next hop.
            (65_001, false, &learned, None, Some(received)),
            (65_002, true, &learned, None, Some(received)),
            (65_001, false, &learned, Some(&self_), refused),
            (65_001, false, &injected, None, refused),
            (65_002, true, &injected, None, refused),
            (65_001, false, &injected, Some(&specific), Some(explicit)),
            // An IPv6 override falls back to the default: self (refused here)
            // for eBGP, the received next hop for iBGP and route-server clients.
            (65_002, false, &learned, Some(&v6), refused),
            (65_001, false, &learned, Some(&v6), Some(received)),
            (65_002, true, &learned, Some(&v6), Some(received)),
        ] {
            let peer = PeerConfig::new(65_001, remote_asn, router_id);
            let mut config = TransportConfig::new(peer, "[2001:db8::2]:179".parse().unwrap());
            config.route_server_client = route_server_client;
            let mut profile = SessionExportProfile::initial(
                &config,
                Some("2001:db8::10".parse().unwrap()),
                false,
            );
            profile.four_octet_as = true;
            let case = format!(
                "AS {remote_asn} rs={route_server_client} origin={:?} override={next_hop_override:?}",
                route.origin_type
            );
            match (
                ipv4_body_next_hop(&profile, route, next_hop_override),
                expected,
            ) {
                (Ok(next_hop), Some(expected)) => assert_eq!(next_hop, expected, "{case}"),
                (Err(error), None) => {
                    assert_eq!(error, ExportProbeError::MissingIpv4NextHop, "{case}");
                    let error = exact_export_result(Err(error)).unwrap_err();
                    assert_eq!(error.code(), ExactExportErrorCode::MissingIpv4NextHop);
                    assert_eq!(error.code().as_str(), "missing_ipv4_next_hop");
                }
                (result, expected) => panic!("{case}: {result:?}, expected {expected:?}"),
            }
        }
    }

    /// IPv4 routes refused for want of a local IPv4 address prepare their
    /// shared attribute set once, like the IPv6 routes beside them: the
    /// bundle count does not grow with the route count.
    #[test]
    fn refused_ipv4_routes_prepare_shared_attributes_once() {
        let bundles = |k: u8| {
            let peer = PeerConfig::new(65_001, 65_002, Ipv4Addr::new(10, 0, 0, 1));
            let config = TransportConfig::new(peer, "[2001:db8::2]:179".parse().unwrap());
            let mut profile = SessionExportProfile::initial(
                &config,
                Some("2001:db8::10".parse().unwrap()),
                false,
            );
            profile.four_octet_as = true;
            assert!(profile.refuses_local_ipv4_next_hop());
            let v4 = as4_projection_route(
                Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24)),
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            );
            let v6 = as4_projection_route(
                Prefix::V6(rustbgpd_wire::Ipv6Prefix::new(
                    "2001:db8:100::".parse().unwrap(),
                    48,
                )),
                "2001:db8::2".parse().unwrap(),
            );
            let routes = (0..k)
                .flat_map(|i| {
                    [
                        Route {
                            prefix: Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, i, 0), 24)),
                            ..v4.clone()
                        },
                        Route {
                            prefix: Prefix::V6(rustbgpd_wire::Ipv6Prefix::new(
                                Ipv6Addr::new(0x2001, 0xdb8, 0x100, u16::from(i), 0, 0, 0, 0),
                                64,
                            )),
                            ..v6.clone()
                        },
                    ]
                })
                .collect::<Vec<_>>();
            let candidates = routes
                .iter()
                .map(|route| ExactExportCandidate::Unicast {
                    route,
                    next_hop_override: None,
                })
                .collect::<Vec<_>>();
            PREPARED_UNICAST_BUNDLES.take();
            let results = profile.probe_announcements(&candidates);
            for (route, result) in routes.iter().zip(&results) {
                match route.prefix {
                    Prefix::V4(_) => assert_eq!(
                        result.as_ref().unwrap_err().code(),
                        ExactExportErrorCode::MissingIpv4NextHop
                    ),
                    Prefix::V6(_) => assert!(result.is_ok(), "{result:?}"),
                }
            }
            PREPARED_UNICAST_BUNDLES.take()
        };
        assert_eq!(bundles(8), 2, "one IPv4 and one IPv6 bundle at K = 8");
        assert_eq!(bundles(32), 2, "one IPv4 and one IPv6 bundle at K = 32");
    }

    /// The cache key leaves out the profile's local IPv4 address, so a cache
    /// must not outlive the profile it was bound to. A reconnect from a new
    /// local address publishes a new generation, and the cache refuses it
    /// instead of serving the `NEXT_HOP` it prepared for the old address.
    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "cache snapshot mismatch")]
    fn prepared_attr_cache_rejects_a_profile_with_a_new_local_ipv4() {
        let peer = PeerConfig::new(65_001, 65_002, Ipv4Addr::new(10, 0, 0, 1));
        let config = TransportConfig::new(peer, "192.0.2.2:179".parse().unwrap());
        let profile_from = |local: Ipv4Addr| {
            let mut profile =
                SessionExportProfile::initial(&config, Some(IpAddr::V4(local)), false);
            profile.four_octet_as = true;
            profile
        };
        let (old, new) = (Ipv4Addr::new(192, 0, 2, 10), Ipv4Addr::new(192, 0, 2, 20));
        let route = as4_projection_route(
            Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24)),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        );
        let encoder = SessionExportEncoder::new(profile_from(old));
        let before = encoder.snapshot();
        let mut cache = PreparedAttrCache::default();
        let stale = before
            .prepared_unicast_attributes_cached(&mut cache, &route, None)
            .with_next_hop();
        assert!(stale.contains(&PathAttribute::NextHop(old)));

        let after = encoder.publish(profile_from(new));
        let fresh = after
            .prepared_unicast_attributes_cached(&mut PreparedAttrCache::default(), &route, None)
            .with_next_hop();
        assert!(fresh.contains(&PathAttribute::NextHop(new)));
        after.prepared_unicast_attributes_cached(&mut cache, &route, None);
    }

    #[test]
    fn ipv4_transport_prefers_socket_for_self_but_preserves_policy_and_reflection() {
        use rustbgpd_policy::NextHopAction::{Self_, Specific};

        let local = Ipv4Addr::new(192, 0, 2, 10);
        let explicit = Ipv4Addr::new(192, 0, 2, 99);
        let received = "2001:db8::2".parse().unwrap();
        let policy = "2001:db8::99".parse().unwrap();
        let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24));
        let mut learned = as4_projection_route(prefix, received);
        learned.origin_type = rustbgpd_rib::RouteOrigin::Ibgp;
        let injected = injected_self_route(prefix);
        for remote_asn in [65_001, 65_002] {
            let peer = PeerConfig::new(65_001, remote_asn, Ipv4Addr::new(10, 0, 0, 1));
            let mut config = TransportConfig::new(peer, "192.0.2.2:179".parse().unwrap());
            config.local_ipv6_nexthop = Some("2001:db8::1".parse().unwrap());
            config.cluster_id = Some(Ipv4Addr::new(10, 0, 0, 1));
            let mut profile =
                SessionExportProfile::initial(&config, Some(IpAddr::V4(local)), false);
            profile.four_octet_as = true;
            profile.extended_nexthop_ipv4 = true;
            assert_eq!(ipv4_body_next_hop(&profile, &injected, None), Ok(local));
            assert_eq!(
                ipv4_body_next_hop(&profile, &learned, Some(&Self_)),
                Ok(local)
            );
            assert_eq!(
                ipv4_body_next_hop(&profile, &learned, Some(&Specific(IpAddr::V4(explicit)))),
                Ok(explicit)
            );
            for (action, expected) in [(Some(Specific(policy)), policy), (None, received)] {
                if remote_asn != 65_001 && action.is_none() {
                    assert_eq!(ipv4_body_next_hop(&profile, &learned, None), Ok(local));
                    continue;
                }
                let probe = profile
                    .probe_announcement(ExportCandidate::Unicast {
                        route: &learned,
                        next_hop_override: action.as_ref(),
                    })
                    .unwrap();
                let parsed = probe.message.parse(true, false, &[]).unwrap();
                assert_eq!(parsed.announced, Vec::<rustbgpd_wire::Ipv4NlriEntry>::new());
                assert!(parsed.attributes.iter().any(|attr| matches!(
                    attr, PathAttribute::MpReachNlri(mp) if mp.next_hop == expected
                        && mp.announced == [NlriEntry { path_id: 0, prefix }]
                )));
            }
        }
    }

    /// On IPv6 transport, next-hop self and injected self routes under Extended
    /// Next Hop use `local_ipv6_nexthop` before the socket address.
    #[test]
    fn ipv4_extended_next_hop_self_prefers_configured_ipv6_next_hop() {
        let configured: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24));
        let learned = as4_projection_route(prefix, "192.0.2.1".parse().unwrap());
        let injected = injected_self_route(prefix);
        let self_ = rustbgpd_policy::NextHopAction::Self_;
        for (remote_asn, route, next_hop_override) in [
            (65_001, &learned, Some(&self_)),
            (65_001, &injected, None),
            (65_002, &injected, None),
        ] {
            let peer = PeerConfig::new(65_001, remote_asn, Ipv4Addr::new(10, 0, 0, 1));
            let mut config = TransportConfig::new(peer, "[fd00::2]:179".parse().unwrap());
            config.local_ipv6_nexthop = Some(configured);
            let mut profile =
                SessionExportProfile::initial(&config, Some("fd00::1".parse().unwrap()), false);
            profile.four_octet_as = true;
            profile.extended_nexthop_ipv4 = true;
            let probe = profile
                .probe_announcement(ExportCandidate::Unicast {
                    route,
                    next_hop_override,
                })
                .unwrap();
            let parsed = probe.message.parse(true, false, &[]).unwrap();
            let next_hop = parsed.attributes.iter().find_map(|attr| match attr {
                PathAttribute::MpReachNlri(mp) => Some(mp.next_hop),
                _ => None,
            });
            assert_eq!(
                next_hop,
                Some(IpAddr::V6(configured)),
                "AS {remote_asn} origin={:?} override={next_hop_override:?}",
                route.origin_type
            );
        }
    }

    #[test]
    fn route_server_ipv6_policy_next_hop_requires_extended_next_hop() {
        let peer = PeerConfig::new(65_001, 65_002, Ipv4Addr::new(10, 0, 0, 1));
        let mut config = TransportConfig::new(peer, "10.0.0.2:179".parse().unwrap());
        config.route_server_client = true;
        let mut profile =
            SessionExportProfile::initial(&config, Some("10.0.0.10".parse().unwrap()), false);
        profile.four_octet_as = true;
        let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24));
        let next_hop: IpAddr = "2001:db8::2".parse().unwrap();
        let route = as4_projection_route(prefix, next_hop);
        assert!(matches!(
            profile.probe_announcement(ExportCandidate::Unicast {
                route: &route,
                next_hop_override: Some(&rustbgpd_policy::NextHopAction::Specific(next_hop)),
            }),
            Err(ExportProbeError::Ipv4RequiresExtendedNextHop)
        ));
    }

    #[test]
    fn ibgp_ipv6_next_hop_self_uses_configured_address_only_when_requested() {
        let peer = PeerConfig::new(65_001, 65_001, Ipv4Addr::new(10, 0, 0, 1));
        let mut config = TransportConfig::new(peer, "[2001:db8::2]:179".parse().unwrap());
        let local: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let received: IpAddr = "2001:db8::2".parse().unwrap();
        config.local_ipv6_nexthop = Some(local);
        let mut profile = SessionExportProfile::initial(&config, None, false);
        profile.four_octet_as = true;
        let prefix = Prefix::V6(Ipv6Prefix::new("2001:db8:5::".parse().unwrap(), 48));
        let route = as4_projection_route(prefix, received);
        for (next_hop_override, expected) in [
            (None, received),
            (
                Some(rustbgpd_policy::NextHopAction::Self_),
                IpAddr::V6(local),
            ),
        ] {
            let probe = profile
                .probe_announcement(ExportCandidate::Unicast {
                    route: &route,
                    next_hop_override: next_hop_override.as_ref(),
                })
                .expect("iBGP IPv6 next hop encodes");
            let parsed = probe.message.parse(true, false, &[]).unwrap();
            let mp = parsed
                .attributes
                .iter()
                .find_map(|attr| match attr {
                    PathAttribute::MpReachNlri(mp) => Some(mp),
                    _ => None,
                })
                .expect("IPv6 unicast uses MP_REACH");
            assert_eq!((mp.afi, mp.safi), (Afi::Ipv6, Safi::Unicast));
            assert_eq!(mp.next_hop, expected);
            assert_eq!(mp.announced, vec![NlriEntry { path_id: 0, prefix }]);
        }
    }

    fn raw_attribute_types(message: &UpdateMessage) -> Vec<u8> {
        let mut remaining = message.path_attributes.as_ref();
        let mut types = Vec::new();
        while !remaining.is_empty() {
            let flags = remaining[0];
            let type_code = remaining[1];
            let extended = flags & rustbgpd_wire::constants::attr_flags::EXTENDED_LENGTH != 0;
            let header_len = if extended { 4 } else { 3 };
            let value_len = if extended {
                usize::from(u16::from_be_bytes([remaining[2], remaining[3]]))
            } else {
                usize::from(remaining[2])
            };
            assert!(remaining.len() >= header_len + value_len);
            types.push(type_code);
            remaining = &remaining[header_len + value_len..];
        }
        types
    }

    fn assert_reconstructed_as_path(message: &UpdateMessage, four_octet_as: bool) {
        let parsed = message.parse(four_octet_as, false, &[]).unwrap();
        assert!(parsed.attributes.iter().any(|attribute| matches!(
            attribute,
            PathAttribute::AsPath(AsPath { segments })
                if segments == &vec![AsPathSegment::AsSequence(vec![65_000, 4_200_000_001])]
        )));
    }

    /// Load-bearing RFC 6793 profile proof: bypassing legacy projection drops
    /// raw type 17 (and leaves `AS_TRANS` after legacy decoding); generating type
    /// 17 for an AS4-capable peer makes the modern exact type list fail.
    #[test]
    fn exact_encoder_projects_classic_ipv4_for_legacy_and_modern_peers() {
        let route = as4_projection_route(
            Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24)),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        );
        for (four_octet_as, expected_types) in [(false, vec![1, 2, 17, 3]), (true, vec![1, 2, 3])] {
            let snapshot = as4_projection_snapshot(four_octet_as);
            let probe = snapshot
                .probe_announcement(ExportCandidate::Unicast {
                    route: &route,
                    next_hop_override: None,
                })
                .unwrap();
            assert_eq!(raw_attribute_types(&probe.message), expected_types);
            assert_reconstructed_as_path(&probe.message, four_octet_as);
            assert_eq!(probe.encoded_len, probe.message.encoded_len());
            assert_eq!(probe.max_len, usize::from(rustbgpd_wire::MAX_MESSAGE_LEN));
        }
    }

    /// Load-bearing MP sibling of the classic test: removing the shared AS4
    /// projection loses type 17 only on the legacy `MP_REACH` wire form, while
    /// accidentally projecting modern peers adds a forbidden compatibility
    /// attribute and fails the exact type inventory.
    #[test]
    fn exact_encoder_projects_mp_reach_for_legacy_and_modern_peers() {
        let route = as4_projection_route(
            Prefix::V6(Ipv6Prefix::new("2001:db8:40::".parse().unwrap(), 48)),
            IpAddr::V6("2001:db8::1".parse().unwrap()),
        );
        for (four_octet_as, expected_types) in [(false, vec![14, 1, 2, 17]), (true, vec![14, 1, 2])]
        {
            let snapshot = as4_projection_snapshot(four_octet_as);
            let probe = snapshot
                .probe_announcement(ExportCandidate::Unicast {
                    route: &route,
                    next_hop_override: None,
                })
                .unwrap();
            assert_eq!(raw_attribute_types(&probe.message), expected_types);
            assert_reconstructed_as_path(&probe.message, four_octet_as);
            assert_eq!(probe.encoded_len, probe.message.encoded_len());
        }
    }

    /// Load-bearing exact-ceiling proof: deleting generated type 17 shrinks the
    /// legacy candidate below 4096 and makes this rejection falsely succeed;
    /// counting it against modern peers makes the accepted control fail.
    #[test]
    fn generated_as4_path_crosses_the_exact_legacy_message_ceiling() {
        let mut route = as4_projection_route(
            Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 1), 32)),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        );
        let mut attrs = route.attributes.to_vec();
        attrs.push(PathAttribute::Unknown(rustbgpd_wire::RawAttribute {
            flags: rustbgpd_wire::constants::attr_flags::OPTIONAL
                | rustbgpd_wire::constants::attr_flags::TRANSITIVE,
            type_code: 99,
            data: bytes::Bytes::from(vec![0; 4_040]),
        }));
        route.attributes = AttrSet::new(attrs);
        let candidate = ExactExportCandidate::Unicast {
            route: &route,
            next_hop_override: None,
        };

        let modern_snapshot = as4_projection_snapshot(true);
        let modern = <SessionExportProfile as ExactExportSnapshot>::probe_announcement(
            modern_snapshot.as_ref(),
            candidate,
        )
        .expect("modern projection fits the standard ceiling");
        assert_eq!(modern.encoded_len, 4_096);
        let legacy_snapshot = as4_projection_snapshot(false);
        let Err(error) = <SessionExportProfile as ExactExportSnapshot>::probe_announcement(
            legacy_snapshot.as_ref(),
            candidate,
        ) else {
            panic!("generated type 17 must tip the legacy wire form over 4096");
        };
        assert_eq!(error.code(), ExactExportErrorCode::MessageTooLong);
        assert!(error.detail().contains("4105"), "{}", error.detail());
    }

    /// One attribute over 65,535 octets fails in the encoder, before a length
    /// can be compared; it is still a route too long for any message.
    #[test]
    fn attribute_over_the_length_field_is_reported_as_too_long() {
        let mut route = as4_projection_route(
            Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 1), 32)),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        );
        AttrSet::edit(&mut route.attributes, |attrs| {
            attrs.push(PathAttribute::Communities((0..16_384).collect()));
        });
        let Err(error) = <SessionExportProfile as ExactExportSnapshot>::probe_announcement(
            as4_projection_snapshot(true).as_ref(),
            ExactExportCandidate::Unicast {
                route: &route,
                next_hop_override: None,
            },
        ) else {
            panic!("a 65536-octet attribute cannot be exported");
        };
        assert_eq!(error.code(), ExactExportErrorCode::MessageTooLong);
        assert!(error.detail().contains("65536"), "{}", error.detail());
    }

    fn encoded(message: UpdateMessage) -> Vec<u8> {
        encode_message(&super::super::Message::Update(message))
            .unwrap()
            .to_vec()
    }

    fn base_export_profile() -> SessionExportProfile {
        SessionExportProfile {
            owner_id: 1,
            generation: 1,
            local_asn: 65_001,
            global_asn: 65_001,
            local_asn_mode: LocalAsnMode::Replace,
            local_router_id: Ipv4Addr::new(192, 0, 2, 1),
            local_role: Some(BgpRole::RouteServer),
            route_server_client: true,
            route_reflector_client: false,
            send_non_transitive_extended_communities: false,
            remove_private_as: RemovePrivateAs::Disabled,
            as_override: None,
            cluster_id: Some(Ipv4Addr::new(192, 0, 2, 10)),
            configured_local_ipv6_nexthop: Some(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
            is_ebgp: true,
            four_octet_as: true,
            extended_messages: false,
            extended_nexthop_ipv4: false,
            extended_nexthop_vpnv4: false,
            extended_nexthop_labeled_ipv4: false,
            add_path_send_families: Arc::from([(Afi::Ipv4, Safi::Unicast)]),
            peer_llgr_families: Arc::from([(Afi::Ipv4, Safi::Unicast)]),
            local_addr: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))),
            scoped_link_local_peer: false,
            link_local_next_hop: false,
            next_hop_scope: Some(rustbgpd_rib::NextHopScope {
                interface: Arc::from("eth0"),
                ifindex: 2,
            }),
            advertise_graceful_shutdown: false,
        }
    }

    #[test]
    fn has_same_wire_encoding_checks_every_wire_field_and_ignores_metadata() {
        type ProfileMutation = fn(&mut SessionExportProfile);

        let base = base_export_profile();
        assert!(base.has_same_wire_encoding(&base));

        // Metadata fields that do not change encoded bytes must compare equal.
        let metadata_mutations: [(&str, ProfileMutation); 4] = [
            ("owner_id", |p| p.owner_id = 99),
            ("generation", |p| p.generation = 42),
            ("extended_messages", |p| p.extended_messages = true),
            ("equal_arc_contents", |p| {
                p.add_path_send_families = Arc::from([(Afi::Ipv4, Safi::Unicast)]);
                p.peer_llgr_families = Arc::from([(Afi::Ipv4, Safi::Unicast)]);
            }),
        ];
        for (name, mutate) in metadata_mutations {
            let mut other = base.clone();
            mutate(&mut other);
            assert!(
                base.has_same_wire_encoding(&other) && other.has_same_wire_encoding(&base),
                "{name} must not affect wire equivalence"
            );
        }

        // Every wire-affecting field must break equality when changed alone.
        let wire_mutations: [(&str, ProfileMutation); 24] = [
            ("local_asn", |p| p.local_asn = 65_002),
            ("global_asn", |p| p.global_asn = 65_003),
            ("local_asn_mode", |p| {
                p.local_asn_mode = LocalAsnMode::KeepGlobal;
            }),
            ("local_router_id", |p| {
                p.local_router_id = Ipv4Addr::new(192, 0, 2, 9);
            }),
            ("local_role", |p| p.local_role = Some(BgpRole::Peer)),
            ("route_server_client", |p| p.route_server_client = false),
            ("route_reflector_client", |p| {
                p.route_reflector_client = true;
            }),
            ("send_non_transitive_extended_communities", |p| {
                p.send_non_transitive_extended_communities = true;
            }),
            ("remove_private_as", |p| {
                p.remove_private_as = RemovePrivateAs::Remove;
            }),
            ("as_override", |p| p.as_override = Some(65_010)),
            ("cluster_id", |p| p.cluster_id = None),
            ("configured_local_ipv6_nexthop", |p| {
                p.configured_local_ipv6_nexthop = None;
            }),
            ("is_ebgp", |p| p.is_ebgp = false),
            ("four_octet_as", |p| p.four_octet_as = false),
            ("extended_nexthop_ipv4", |p| p.extended_nexthop_ipv4 = true),
            ("extended_nexthop_vpnv4", |p| {
                p.extended_nexthop_vpnv4 = true;
            }),
            ("extended_nexthop_labeled_ipv4", |p| {
                p.extended_nexthop_labeled_ipv4 = true;
            }),
            ("add_path_send_families", |p| {
                p.add_path_send_families = Arc::from([(Afi::Ipv6, Safi::Unicast)]);
            }),
            ("peer_llgr_families", |p| {
                p.peer_llgr_families = Arc::from([(Afi::Ipv6, Safi::Unicast)]);
            }),
            ("local_addr", |p| {
                p.local_addr = Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 3)));
            }),
            ("scoped_link_local_peer", |p| {
                p.scoped_link_local_peer = true;
            }),
            ("link_local_next_hop", |p| p.link_local_next_hop = true),
            ("next_hop_scope", |p| {
                p.next_hop_scope = Some(rustbgpd_rib::NextHopScope {
                    interface: Arc::from("eth1"),
                    ifindex: 3,
                });
            }),
            ("advertise_graceful_shutdown", |p| {
                p.advertise_graceful_shutdown = true;
            }),
        ];
        for (name, mutate) in wire_mutations {
            let mut other = base.clone();
            mutate(&mut other);
            assert!(
                !base.has_same_wire_encoding(&other) && !other.has_same_wire_encoding(&base),
                "{name} must break wire equivalence"
            );
        }
    }

    #[test]
    fn vpn_exact_probe_skips_unicast_caches() {
        let snapshot = as4_projection_snapshot(true);
        let vpn_routes: Vec<_> = (0..64u8)
            .map(|k| rustbgpd_rib::VpnRibRoute {
                nlri: rustbgpd_wire::VpnNlri {
                    labels: vec![rustbgpd_wire::MplsLabelEntry::try_new(1000, 0, true).unwrap()],
                    route_distinguisher: rustbgpd_wire::RouteDistinguisher([
                        0, 0, 0xFD, 0xE8, 0, 0, 0, 1,
                    ]),
                    prefix: rustbgpd_wire::VpnPrefix::v4(Ipv4Addr::new(10, 0, k, 0), 24).unwrap(),
                },
                next_hop: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
                link_local_next_hop: None,
                next_hop_scope: None,
                peer: rustbgpd_rib::PeerId::from_ipv4(Ipv4Addr::new(192, 0, 2, 1)),
                attributes: rustbgpd_rib::AttrSet::new(vec![
                    PathAttribute::Origin(rustbgpd_wire::Origin::Igp),
                    PathAttribute::AsPath(AsPath { segments: vec![] }),
                    PathAttribute::LocalPref(100),
                ]),
                received_at: std::time::Instant::now(),
                origin_type: rustbgpd_rib::RouteOrigin::Ibgp,
                peer_router_id: Ipv4Addr::new(192, 0, 2, 1),
                is_stale: false,
                status: rustbgpd_rib::route::PathStatus::default(),
                path_id: 0,
            })
            .collect();
        let vpn_candidates: Vec<_> = vpn_routes
            .iter()
            .map(rustbgpd_rib::ExactExportCandidate::Vpn)
            .collect();
        let results =
            <SessionExportProfile as ExactExportSnapshot>::probe_announcements_with_checkpoint(
                snapshot.as_ref(),
                &vpn_candidates,
                &mut || {},
            );
        assert_eq!(results.len(), 64);
        assert!(results.iter().all(Result::is_ok));
        assert_eq!(
            LAST_UNICAST_PROBE_CACHE_CAPACITIES.get(),
            (0, 0),
            "VPN-only exact probe must not allocate unicast hash maps"
        );

        let unicast_routes: Vec<_> = (0..8u8)
            .map(|k| {
                as4_projection_route(
                    Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, k), 32)),
                    IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
                )
            })
            .collect();
        let unicast_candidates: Vec<_> = unicast_routes
            .iter()
            .map(|route| rustbgpd_rib::ExactExportCandidate::Unicast {
                route,
                next_hop_override: None,
            })
            .collect();
        let uresults =
            <SessionExportProfile as ExactExportSnapshot>::probe_announcements_with_checkpoint(
                snapshot.as_ref(),
                &unicast_candidates,
                &mut || {},
            );
        assert_eq!(uresults.len(), 8);
        assert!(uresults.iter().all(Result::is_ok));
        let (attr_cap, len_cap) = LAST_UNICAST_PROBE_CACHE_CAPACITIES.get();
        assert!(attr_cap >= 8 && len_cap >= 8);
    }

    fn export_profile_for_mode(
        local_asn: u32,
        global_asn: u32,
        mode: LocalAsnMode,
    ) -> SessionExportProfile {
        let mut config = config_with_auth_secret("not-retained");
        config.peer.local_asn = local_asn;
        config.peer.global_asn = global_asn;
        config.peer.local_asn_mode = mode;
        config.peer.remote_asn = 65_200;
        let mut profile = SessionExportProfile::initial(&config, None, true);
        profile.is_ebgp = true;
        profile.four_octet_as = true;
        profile
    }

    fn encode_as_path_update_bytes(as_path: AsPath) -> Vec<u8> {
        let announced = vec![Ipv4NlriEntry {
            path_id: 0,
            prefix: Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24),
        }];
        let attrs = vec![
            PathAttribute::Origin(rustbgpd_wire::Origin::Igp),
            PathAttribute::AsPath(as_path),
            PathAttribute::NextHop(Ipv4Addr::new(192, 0, 2, 1)),
        ];
        let msg = UpdateMessage::build(&announced, &[], &attrs, true, false, Ipv4UnicastMode::Body);
        let mut bytes = bytes::BytesMut::new();
        msg.encode(&mut bytes).unwrap();
        bytes.to_vec()
    }

    fn decode_as_path_from_update(bytes: &[u8]) -> AsPath {
        let mut buf = bytes::Bytes::copy_from_slice(bytes);
        let hdr = rustbgpd_wire::BgpHeader::decode(&mut buf, rustbgpd_wire::MAX_MESSAGE_LEN)
            .expect("valid BGP header");
        let upd = UpdateMessage::decode(
            &mut buf,
            usize::from(hdr.length) - rustbgpd_wire::constants::HEADER_LEN,
        )
        .expect("valid UPDATE");
        let parsed = upd.parse(true, false, &[]).expect("parse UPDATE");
        parsed
            .attributes
            .into_iter()
            .find_map(|attr| match attr {
                PathAttribute::AsPath(p) => Some(p),
                _ => None,
            })
            .expect("AS_PATH present")
    }

    /// Private removal first, then our AS for the neighbor's, then our own
    /// prepends. 65200 is the neighbor.
    #[test]
    fn as_override_runs_between_private_removal_and_our_prepends() {
        use LocalAsnMode::{KeepGlobal, PrependBoth, Replace};
        use RemovePrivateAs::{All, Disabled, Remove};
        const SITE: u32 = 65_200;
        type Case<'a> = (u32, LocalAsnMode, RemovePrivateAs, &'a [u32], &'a [u32]);
        let path = [SITE, 3333, SITE, SITE, 64_999];
        let cases: [Case; 9] = [
            (2222, Replace, Disabled, &[SITE], &[2222, 2222]),
            (
                2222,
                Replace,
                Disabled,
                &path,
                &[2222, 2222, 3333, 2222, 2222, 64_999],
            ),
            (
                2222,
                KeepGlobal,
                Disabled,
                &[SITE, 1],
                &[2222, 1111, 2222, 1],
            ),
            (
                2222,
                PrependBoth,
                Disabled,
                &[SITE, 1],
                &[2222, 1111, 2222, 1],
            ),
            (1111, Replace, Disabled, &[SITE, 1], &[1111, 1111, 1]),
            // A private neighbor AS that is removed is not there to replace.
            (2222, Replace, All, &path, &[2222, 3333]),
            (2222, Replace, Remove, &[SITE, 64_999], &[2222]),
            (
                2222,
                Replace,
                Remove,
                &path,
                &[2222, 2222, 3333, 2222, 2222, 64_999],
            ),
            (
                2222,
                Replace,
                RemovePrivateAs::Replace,
                &path,
                &[2222, 2222, 3333, 2222, 2222, 2222],
            ),
        ];
        for (local, mode, removal, stored, expected) in cases {
            let mut profile = export_profile_for_mode(local, 1111, mode);
            profile.remove_private_as = removal;
            profile.as_override = Some(SITE);
            let out = profile.prepend_outbound_as_path(&AsPath {
                segments: vec![AsPathSegment::AsSequence(stored.to_vec())],
            });
            let sent: Vec<u32> = out.asns().collect();
            assert_eq!(sent, expected, "{local} {mode:?} {removal:?} {stored:?}");
        }
        let mut profile = export_profile_for_mode(2222, 1111, Replace);
        profile.as_override = Some(SITE);
        let out = profile.prepend_outbound_as_path(&AsPath {
            segments: vec![AsPathSegment::AsSet(vec![7, SITE])],
        });
        assert_eq!(out.segments[1], AsPathSegment::AsSet(vec![7, 2222]));
    }

    /// Only an ordinary eBGP session replaces the AS, and two neighbors can
    /// share the bytes when they are in the same AS.
    #[test]
    fn as_override_names_the_neighbor_as_on_plain_ebgp_only() {
        let profile = |on, local_asn, remote_asn, rs| {
            let mut config = config_with_auth_secret("not-retained");
            config.peer.local_asn = local_asn;
            config.peer.global_asn = local_asn;
            config.peer.remote_asn = remote_asn;
            config.route_server_client = rs;
            config.session_options.as_override = on;
            SessionExportProfile::initial(&config, None, false)
        };
        let site = profile(Some(true), 1111, 65_200, false);
        assert_eq!(site.as_override, Some(65_200));
        assert_eq!(profile(None, 1111, 65_200, false).as_override, None);
        assert_eq!(profile(Some(true), 1111, 1111, false).as_override, None);
        assert_eq!(profile(Some(true), 1111, 65_200, true).as_override, None);
        assert!(site.has_same_wire_encoding(&profile(Some(true), 1111, 65_200, false)));
        assert!(!site.has_same_wire_encoding(&profile(Some(true), 1111, 65_201, false)));
        assert!(!site.has_same_wire_encoding(&profile(None, 1111, 65_200, false)));
    }

    #[test]
    fn prepend_outbound_as_path_preserves_order_for_255_plus_trailing_sequence() {
        let profile = export_profile_for_mode(65_100, 65_001, LocalAsnMode::KeepGlobal);
        let first_seq: Vec<u32> = (1..=255).collect();
        let input = AsPath {
            segments: vec![
                AsPathSegment::AsSequence(first_seq.clone()),
                AsPathSegment::AsSequence(vec![2_000]),
            ],
        };
        let out = profile.prepend_outbound_as_path(&input);
        let decoded = decode_as_path_from_update(&encode_as_path_update_bytes(out));

        let mut expected = vec![65_100, 65_001];
        expected.extend_from_slice(&first_seq);
        expected.push(2_000);
        let actual: Vec<u32> = decoded.asns().collect();
        assert_eq!(actual, expected);
        assert_eq!(decoded.origin_asn(), Some(2_000));
    }

    #[test]
    fn prepend_outbound_as_path_preserves_order_for_254_plus_trailing_with_two_prepends() {
        let profile = export_profile_for_mode(65_100, 65_001, LocalAsnMode::PrependBoth);
        let first_seq: Vec<u32> = (1..=254).collect();
        let input = AsPath {
            segments: vec![
                AsPathSegment::AsSequence(first_seq.clone()),
                AsPathSegment::AsSequence(vec![2_000]),
            ],
        };
        let out = profile.prepend_outbound_as_path(&input);
        let decoded = decode_as_path_from_update(&encode_as_path_update_bytes(out));

        let mut expected = vec![65_100, 65_001];
        expected.extend_from_slice(&first_seq);
        expected.push(2_000);
        let actual: Vec<u32> = decoded.asns().collect();
        assert_eq!(actual, expected);
        assert_eq!(decoded.origin_asn(), Some(2_000));

        // Also ensure an AS_SEQUENCE after an AS_SET is never merged before the set.
        let with_set = AsPath {
            segments: vec![
                AsPathSegment::AsSequence(vec![100]),
                AsPathSegment::AsSet(vec![200, 300]),
                AsPathSegment::AsSequence(vec![400]),
            ],
        };
        let out_with_set = profile.prepend_outbound_as_path(&with_set);
        assert_eq!(
            out_with_set.segments,
            vec![
                AsPathSegment::AsSequence(vec![65_100, 65_001, 100]),
                AsPathSegment::AsSet(vec![200, 300]),
                AsPathSegment::AsSequence(vec![400]),
            ]
        );
    }

    #[test]
    fn prepend_outbound_as_path_replace_matches_main_wire_bytes_for_long_two_sequences() {
        let profile = export_profile_for_mode(65_100, 65_001, LocalAsnMode::Replace);
        let first_seq: Vec<u32> = (1..=255).collect();
        let input = AsPath {
            segments: vec![
                AsPathSegment::AsSequence(first_seq.clone()),
                AsPathSegment::AsSequence(vec![2_000]),
            ],
        };
        let out = profile.prepend_outbound_as_path(&input);
        let actual_wire = encode_as_path_update_bytes(out);

        // On main, replace unconditionally extended the first AS_SEQUENCE and
        // let encode_as_path split into 255-ASN wire segments.
        let mut main_seq = vec![65_100];
        main_seq.extend_from_slice(&first_seq);
        main_seq.push(2_000);
        let main_wire = encode_as_path_update_bytes(AsPath {
            segments: vec![AsPathSegment::AsSequence(main_seq)],
        });
        assert_eq!(actual_wire, main_wire);
    }
}
