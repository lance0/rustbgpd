//! Differential RIB-level oracle for shared update-group distribution.
//!
//! Every scenario runs the real manager with grouping and with the private
//! fallback. Compare ordered per-session/receiver/family/key events and final
//! admitted state; batch boundaries and cross-key order are unconstrained.
//! Explicit peer-scoped recovery intervals use end-state comparison, but every
//! withdrawal must remove a currently admitted key in every interval, and every
//! announce must repeat the value it replaces or equal the key's value at End. Clean
//! promotion, refresh and regroup have no recovery exemption.
//!
//! These normalized RIB values are not final encoded-byte evidence. The
//! transport shared-encoding tests compare shared and private encoding of one
//! envelope; they do not encode grouped and per-peer RIB output.

use crate::PeerId;
use crate::test_support::peer_v4;
use std::collections::BTreeMap;

use rustbgpd_policy::{
    CommunityMatch, NeighborSetMatch, NextHopAction, Policy, PolicyAction, PolicyChain,
    PolicyStatement, RouteModifications,
};
use rustbgpd_wire::RtcNlri;

use super::*;
use crate::attr_set::AttrSet;
use crate::route::{RouteOrigin, RtcRibRoute, VpnRibRouteKey};

pub(super) const SESSION: u64 = 1;

/// An iBGP-learned route fixture: `LOCAL_PREF` ranks it, optional
/// communities ride along (e.g. `COMMUNITY_LLGR_STALE`).
pub(super) fn ibgp_route(
    prefix: Ipv4Prefix,
    src: Ipv4Addr,
    local_pref: u32,
    communities: Vec<u32>,
) -> Route {
    let mut attributes = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath { segments: vec![] }),
        PathAttribute::LocalPref(local_pref),
    ];
    if !communities.is_empty() {
        attributes.push(PathAttribute::Communities(communities));
    }
    Route {
        prefix: Prefix::V4(prefix),
        next_hop: IpAddr::V4(src),
        link_local_next_hop: None,
        next_hop_scope: None,
        peer: peer_v4(src),
        attributes: AttrSet::new(attributes),
        received_at: crate::route::ReceivedAt::now(),
        origin_type: RouteOrigin::Ibgp,
        peer_router_id: crate::test_support::session_router_id(IpAddr::V4(src)),
        is_stale: false,
        status: crate::route::PathStatus::default(),
        path_id: 0,
        validation_state: rustbgpd_wire::RpkiValidation::NotFound,
        aspa_state: rustbgpd_wire::AspaValidation::Unknown,
        received_as_path: None,
        aspa_context: crate::route::AspaContextId::DEFAULT,
    }
}

pub(super) fn pfx(a: u8, b: u8) -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::new(10, 200, a, b), 24)
}

/// A `VPNv4` NLRI fixture: RD 65000:n, inner prefix 10.210.n.0/24, one
/// BOS label. The label is route *data* (not key), so a relabel of the
/// same `n` is the ADR-0077 same-peer-relabel re-advertise case.
pub(super) fn vpn_nlri(n: u8, label: u32) -> VpnNlri {
    VpnNlri {
        labels: vec![MplsLabelEntry::try_new(label, 0, true).unwrap()],
        route_distinguisher: RouteDistinguisher([0, 0, 0xFD, 0xE8, 0, 0, 0, n]),
        prefix: VpnPrefix::v4(Ipv4Addr::new(10, 210, n, 0), 24).unwrap(),
    }
}

fn vpn_key(n: u8, label: u32) -> VpnRibRouteKey {
    VpnRibRouteKey {
        nlri_key: vpn_nlri(n, label).key(),
        path_id: 0,
    }
}

/// An iBGP-learned VPN route fixture; `LOCAL_PREF` ranks it in the VPN
/// selection chain, extended communities (RTs) ride along when given.
pub(super) fn vpn_route(
    nlri: VpnNlri,
    src: Ipv4Addr,
    local_pref: u32,
    extended_communities: Vec<u64>,
) -> VpnRibRoute {
    let mut attributes = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath { segments: vec![] }),
        PathAttribute::LocalPref(local_pref),
    ];
    if !extended_communities.is_empty() {
        attributes.push(PathAttribute::ExtendedCommunities(
            extended_communities
                .into_iter()
                .map(ExtendedCommunity::new)
                .collect(),
        ));
    }
    VpnRibRoute {
        nlri,
        next_hop: IpAddr::V4(src),
        link_local_next_hop: None,
        next_hop_scope: None,
        peer: peer_v4(src),
        attributes: AttrSet::new(attributes),
        received_at: Instant::now(),
        origin_type: RouteOrigin::Ibgp,
        peer_router_id: src,
        is_stale: false,
        status: crate::route::PathStatus::default(),
        path_id: 0,
    }
}

/// RT-Constrain default-NLRI advertisement from a peer (RFC 4684
/// wildcard interest — membership passes every RT).
pub(super) fn rtc_default(src: Ipv4Addr) -> RtcRibRoute {
    RtcRibRoute {
        nlri: RtcNlri::DEFAULT,
        next_hop: IpAddr::V4(src),
        peer: peer_v4(src),
        attributes: AttrSet::new(vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath { segments: vec![] }),
        ]),
        received_at: Instant::now(),
        origin_type: RouteOrigin::Ibgp,
        peer_router_id: src,
        is_stale: false,
        is_llgr_stale: false,
        path_id: 0,
    }
}

fn vpn_sendable() -> Vec<(Afi, Safi)> {
    vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv4, Safi::MplsVpn)]
}

pub(super) fn vpn_rtc_sendable() -> Vec<(Afi, Safi)> {
    vec![
        (Afi::Ipv4, Safi::Unicast),
        (Afi::Ipv4, Safi::MplsVpn),
        (Afi::Ipv4, Safi::RtConstrain),
    ]
}

pub(super) fn permit_all_with(modifications: RouteModifications) -> PolicyChain {
    PolicyChain::new(vec![Policy {
        entries: vec![PolicyStatement {
            prefix: None,
            ge: None,
            le: None,
            action: PolicyAction::Permit,
            match_community: vec![],
            match_as_path: None,
            match_neighbor_set: None,
            match_route_type: None,
            match_evpn_route_type: None,
            match_rpki_validation: None,
            match_aspa_validation: None,
            match_as_path_length_ge: None,
            match_as_path_length_le: None,
            match_local_pref_ge: None,
            match_local_pref_le: None,
            match_med_ge: None,
            match_med_le: None,
            match_next_hop: None,
            modifications,
        }],
        default_action: PolicyAction::Permit,
    }])
}

pub(super) fn deny_prefix_chain(prefix: Ipv4Prefix) -> PolicyChain {
    PolicyChain::new(vec![Policy {
        entries: vec![PolicyStatement {
            prefix: Some(Prefix::V4(prefix)),
            ge: None,
            le: None,
            action: PolicyAction::Deny,
            match_community: vec![],
            match_as_path: None,
            match_neighbor_set: None,
            match_route_type: None,
            match_evpn_route_type: None,
            match_rpki_validation: None,
            match_aspa_validation: None,
            match_as_path_length_ge: None,
            match_as_path_length_le: None,
            match_local_pref_ge: None,
            match_local_pref_le: None,
            match_med_ge: None,
            match_med_le: None,
            match_next_hop: None,
            modifications: RouteModifications::default(),
        }],
        default_action: PolicyAction::Permit,
    }])
}

/// Deny several prefixes, permit the rest — a multi-statement variant of
/// [`deny_prefix_chain`] so a second regroup lands on a *different* chain
/// (a content-equal reinstall is key-stable and would not regroup).
pub(super) fn deny_prefixes_chain(prefixes: &[Ipv4Prefix]) -> PolicyChain {
    PolicyChain::new(vec![Policy {
        entries: prefixes
            .iter()
            .map(|prefix| PolicyStatement {
                prefix: Some(Prefix::V4(*prefix)),
                ge: None,
                le: None,
                action: PolicyAction::Deny,
                match_community: vec![],
                match_as_path: None,
                match_neighbor_set: None,
                match_route_type: None,
                match_evpn_route_type: None,
                match_rpki_validation: None,
                match_aspa_validation: None,
                match_as_path_length_ge: None,
                match_as_path_length_le: None,
                match_local_pref_ge: None,
                match_local_pref_le: None,
                match_med_ge: None,
                match_med_le: None,
                match_next_hop: None,
                modifications: RouteModifications::default(),
            })
            .collect(),
        default_action: PolicyAction::Permit,
    }])
}

/// One outbound message, normalized: announces carry everything the
/// wire path consumes (route identity, next hop, source, attributes,
/// aligned next-hop-override flag), sorted so intra-message iteration
/// order is not compared.
/// (prefix, path id, next hop, source peer, attributes, nh-override).
pub(super) type NormAnnounce = (
    Prefix,
    u32,
    IpAddr,
    PeerId,
    Vec<PathAttribute>,
    Option<NextHopAction>,
);

/// One normalized VPN announce: (RD+prefix key, full NLRI incl. label
/// stack, next hop, source peer, attributes, AFI, path id). Keys/NLRI are `Debug`
/// strings — `VpnRouteKey` has no `Display` and only sort stability
/// matters here.
pub(super) type NormVpnAnnounce = (String, String, IpAddr, PeerId, Vec<PathAttribute>, u16, u32);

pub(super) type NormEvpnAnnounce = (
    String,
    rustbgpd_wire::EvpnRoute,
    IpAddr,
    Option<std::net::Ipv6Addr>,
    PeerId,
    Ipv4Addr,
    RouteOrigin,
    Vec<PathAttribute>,
);

/// The closed recovery list from ADR-0099 section F, stated at each schedule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RecoveryPath {
    QueueDeferral,
    InterruptedRegroup,
    SessionRestart,
    PartialEncoderFallback,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RecoveryBoundary {
    Begin(RecoveryPath),
    End,
}

#[derive(Debug, Default, PartialEq, Clone)]
pub(super) struct NormMsg {
    /// A transport incarnation started, including the first registration.
    /// Admitted state is connection-scoped, so discard the predecessor's
    /// advertisements before consuming a new dump.
    pub(super) session_start: Option<u64>,
    pub(super) announce: Vec<NormAnnounce>,
    pub(super) withdraw: Vec<(Prefix, u32)>,
    pub(super) end_of_rib: Vec<(Afi, Safi)>,
    pub(super) refresh_markers: Vec<(Afi, Safi, rustbgpd_wire::RouteRefreshSubtype)>,
    pub(super) vpn_announce: Vec<NormVpnAnnounce>,
    pub(super) vpn_withdraw: Vec<(String, u32, u16)>,
    pub(super) evpn_announce: Vec<NormEvpnAnnounce>,
    pub(super) evpn_withdraw: Vec<String>,
    pub(super) recovery: Option<RecoveryBoundary>,
}

impl NormMsg {
    /// Every unicast withdrawal, the group's shared rows included
    /// (`normalize` folds them in), as on an envelope.
    pub(super) fn unicast_withdrawals(&self) -> std::slice::Iter<'_, (Prefix, u32)> {
        self.withdraw.iter()
    }
}

pub(super) fn normalize(update: &OutboundRouteUpdate) -> NormMsg {
    // Model source exclusion before comparing RIB events. Attribute preparation
    // and encoded bytes are checked separately by the transport oracle.
    let mut announce: Vec<_> = update
        .announce
        .iter()
        .enumerate()
        .filter(|(_, r)| update.announce_source_exclusion != Some(r.peer))
        .map(|(i, r)| {
            (
                r.prefix,
                r.path_id,
                r.next_hop,
                r.peer,
                r.attributes.to_vec(),
                update.next_hop_override.get(i).cloned().flatten(),
            )
        })
        .collect();
    // `Prefix`/`Afi`/`Safi` don't implement `Ord` — sort textually
    // (comparison stability is all that matters here).
    announce.sort_by_key(|entry| (entry.0.to_string(), entry.1));
    let mut withdraw = update.unicast_withdrawals().copied().collect::<Vec<_>>();
    withdraw.sort_by_key(|(prefix, path_id)| (prefix.to_string(), *path_id));
    let mut end_of_rib = update.end_of_rib.clone();
    end_of_rib.sort_by_key(|(afi, safi)| (*afi as u16, *safi as u8));
    let mut vpn_announce: Vec<NormVpnAnnounce> = update
        .vpn_announce
        .iter()
        .map(|r| {
            (
                format!("{:?}", r.nlri.key()),
                format!("{:?}", r.nlri),
                r.next_hop,
                r.peer,
                r.attributes.to_vec(),
                r.afi_safi().0 as u16,
                r.path_id,
            )
        })
        .collect();
    vpn_announce.sort_by(|a, b| a.0.cmp(&b.0));
    let mut vpn_withdraw: Vec<_> = update
        .vpn_withdraw
        .iter()
        .map(|key| {
            let afi = match key.nlri_key.prefix {
                VpnPrefix::V4 { .. } => Afi::Ipv4,
                VpnPrefix::V6 { .. } => Afi::Ipv6,
            };
            (format!("{:?}", key.nlri_key), key.path_id, afi as u16)
        })
        .collect();
    vpn_withdraw.sort();
    let mut evpn_announce: Vec<_> = update
        .evpn_announce
        .iter()
        .map(|route| {
            (
                format!("{:?}", route.key()),
                route.route.clone(),
                route.next_hop,
                route.link_local_next_hop,
                route.peer,
                route.peer_router_id,
                route.origin_type,
                route.attributes.to_vec(),
            )
        })
        .collect();
    evpn_announce.sort_by(|a, b| a.0.cmp(&b.0));
    let mut evpn_withdraw: Vec<_> = update
        .evpn_withdraw
        .iter()
        .map(|key| format!("{key:?}"))
        .collect();
    evpn_withdraw.sort();
    NormMsg {
        session_start: None,
        announce,
        withdraw,
        end_of_rib,
        refresh_markers: update.refresh_markers.clone(),
        vpn_announce,
        vpn_withdraw,
        evpn_announce,
        evpn_withdraw,
        recovery: None,
    }
}

pub(super) type Streams = BTreeMap<PeerId, Vec<NormMsg>>;

type Family = (u16, u8);

/// Incarnation also distinguishes fixture reconnects that reuse a session id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct SessionKey {
    peer: PeerId,
    incarnation: usize,
    id: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct EventKey {
    family: Family,
    nlri: String,
    path_id: u32,
}

#[derive(Debug, Clone, PartialEq)]
enum Announced {
    Unicast(NormAnnounce),
    Vpn(NormVpnAnnounce),
    Evpn(NormEvpnAnnounce),
}

#[derive(Debug, Clone, PartialEq)]
enum KeyEvent {
    Announce(Announced),
    Withdraw,
}

type Admitted = BTreeMap<EventKey, Announced>;

#[derive(Debug, PartialEq)]
struct Marker {
    /// BoRR/EoRR retain their wire subtype; `EoR` has a separate value.
    kind: u16,
    /// Recovery End advances this operation boundary; an old terminal never
    /// seals a later ordinary operation or a newly named retry.
    epoch: usize,
    recovery: Option<RecoveryPath>,
    admitted: Admitted,
    /// Progress binds a normal marker to the same per-key event prefix,
    /// without constraining unrelated keys or packet packing.
    progress: BTreeMap<EventKey, usize>,
}

#[derive(Debug, Default, PartialEq)]
struct Trace {
    events: BTreeMap<(SessionKey, usize, EventKey), Vec<KeyEvent>>,
    markers: BTreeMap<(SessionKey, Family), Vec<Marker>>,
    recovery: BTreeMap<SessionKey, Vec<(RecoveryBoundary, Admitted)>>,
    terminal: BTreeMap<SessionKey, Admitted>,
    /// Announces inside the open recovery interval with the value each one
    /// replaced; checked and drained at End, so always empty between streams.
    recovery_announces: Vec<(EventKey, Announced, Option<Announced>)>,
}

fn unicast_key(prefix: Prefix, path_id: u32) -> EventKey {
    EventKey {
        family: (
            match prefix {
                Prefix::V4(_) => Afi::Ipv4,
                Prefix::V6(_) => Afi::Ipv6,
            } as u16,
            Safi::Unicast as u8,
        ),
        nlri: prefix.to_string(),
        path_id,
    }
}

fn vpn_event_key(nlri: &str, path_id: u32, afi: u16) -> EventKey {
    EventKey {
        family: (afi, Safi::MplsVpn as u8),
        nlri: nlri.to_owned(),
        path_id,
    }
}

fn evpn_event_key(nlri: &str) -> EventKey {
    EventKey {
        family: (Afi::L2Vpn as u16, Safi::Evpn as u8),
        nlri: nlri.to_owned(),
        path_id: 0,
    }
}

fn recovery_family_completed(
    trace: &Trace,
    session: SessionKey,
    epoch: usize,
    family: Family,
) -> bool {
    trace
        .markers
        .get(&(session, family))
        .is_some_and(|markers| {
            markers.iter().any(|marker| {
                marker.epoch == epoch
                    && marker.recovery.is_some()
                    && (marker.kind == 256
                        || marker.kind
                            == u16::from(rustbgpd_wire::RouteRefreshSubtype::EoRR.as_u8()))
            })
        })
}

/// Apply events in transport phase order. Every removal is checked before any
/// recovery relaxation; a replay can never manufacture withdrawal duty.
fn record_event(
    trace: &mut Trace,
    session: SessionKey,
    epoch: usize,
    recovering: Option<RecoveryPath>,
    admitted: &mut Admitted,
    key: EventKey,
    event: KeyEvent,
) {
    assert!(
        recovering.is_none() || !recovery_family_completed(trace, session, epoch, key.family),
        "covered recovery event after terminal in {session:?}, epoch={epoch}: {key:?}"
    );
    match &event {
        KeyEvent::Announce(value) => {
            let replaced = admitted.insert(key.clone(), value.clone());
            if recovering.is_some() {
                trace
                    .recovery_announces
                    .push((key.clone(), value.clone(), replaced));
            }
        }
        KeyEvent::Withdraw => {
            assert!(
                admitted.remove(&key).is_some(),
                "spurious withdrawal in {session:?}, recovery={recovering:?}: {key:?}"
            );
        }
    }
    if recovering.is_none() {
        trace
            .events
            .entry((session, epoch, key))
            .or_default()
            .push(event);
    }
}

fn record_marker(
    trace: &mut Trace,
    session: SessionKey,
    epoch: usize,
    recovering: Option<RecoveryPath>,
    admitted: &Admitted,
    family: Family,
    kind: u16,
) {
    if recovering.is_some() && kind == u16::from(rustbgpd_wire::RouteRefreshSubtype::BoRR.as_u8()) {
        assert!(
            !recovery_family_completed(trace, session, epoch, family),
            "BoRR restarts completed recovery in {session:?}, epoch={epoch}, family={family:?}"
        );
    }
    let progress = if recovering.is_some() {
        BTreeMap::new()
    } else {
        trace
            .events
            .iter()
            .filter(|((s, e, key), _)| *s == session && *e == epoch && key.family == family)
            .map(|((_, _, key), events)| (key.clone(), events.len()))
            .collect()
    };
    trace
        .markers
        .entry((session, family))
        .or_default()
        .push(Marker {
            kind,
            epoch,
            recovery: recovering,
            admitted: admitted
                .iter()
                .filter(|(key, _)| key.family == family)
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect(),
            progress,
        });
}

#[expect(
    clippy::too_many_lines,
    reason = "one ordered interpreter checks session, recovery, family events and marker coverage together"
)]
fn trace(streams: &Streams) -> Trace {
    let mut result = Trace::default();
    for (peer, messages) in streams {
        let mut session = SessionKey {
            peer: *peer,
            incarnation: 0,
            id: 0,
        };
        let mut admitted = Admitted::new();
        let mut recovering = None;
        let mut epoch = 0;
        for message in messages {
            if let Some(id) = message.session_start {
                assert!(
                    recovering.is_none(),
                    "session change inside unfinished recovery"
                );
                if session.incarnation != 0 {
                    result
                        .terminal
                        .insert(session, std::mem::take(&mut admitted));
                } else {
                    assert!(
                        admitted.is_empty(),
                        "initial session marker follows route events"
                    );
                }
                session = SessionKey {
                    peer: *peer,
                    incarnation: session.incarnation + 1,
                    id,
                };
                epoch = 0;
            }
            if let Some(boundary) = message.recovery {
                match boundary {
                    RecoveryBoundary::Begin(path) => {
                        assert!(recovering.replace(path).is_none(), "nested recovery");
                    }
                    RecoveryBoundary::End => {
                        assert!(recovering.take().is_some(), "recovery ended without begin");
                        // Only idempotent replay or convergence to the final
                        // value: each announce repeats the value it replaced
                        // or equals the key's state at End.
                        for (key, value, replaced) in result.recovery_announces.drain(..) {
                            assert!(
                                replaced.as_ref() == Some(&value)
                                    || admitted.get(&key) == Some(&value),
                                "non-idempotent recovery announce in {session:?}: {key:?} \
                                 replaced {replaced:?} with {value:?}"
                            );
                        }
                        epoch += 1;
                    }
                }
                result
                    .recovery
                    .entry(session)
                    .or_default()
                    .push((boundary, admitted.clone()));
            }
            // BoRR precedes covered routes. EoRR and EoR follow them.
            for (afi, safi, subtype) in &message.refresh_markers {
                if *subtype == rustbgpd_wire::RouteRefreshSubtype::BoRR {
                    record_marker(
                        &mut result,
                        session,
                        epoch,
                        recovering,
                        &admitted,
                        (*afi as u16, *safi as u8),
                        u16::from(subtype.as_u8()),
                    );
                }
            }
            for (prefix, path_id) in message.unicast_withdrawals() {
                record_event(
                    &mut result,
                    session,
                    epoch,
                    recovering,
                    &mut admitted,
                    unicast_key(*prefix, *path_id),
                    KeyEvent::Withdraw,
                );
            }
            for route in &message.announce {
                record_event(
                    &mut result,
                    session,
                    epoch,
                    recovering,
                    &mut admitted,
                    unicast_key(route.0, route.1),
                    KeyEvent::Announce(Announced::Unicast(route.clone())),
                );
            }
            for key in &message.evpn_withdraw {
                record_event(
                    &mut result,
                    session,
                    epoch,
                    recovering,
                    &mut admitted,
                    evpn_event_key(key),
                    KeyEvent::Withdraw,
                );
            }
            for (key, path_id, afi) in &message.vpn_withdraw {
                record_event(
                    &mut result,
                    session,
                    epoch,
                    recovering,
                    &mut admitted,
                    vpn_event_key(key, *path_id, *afi),
                    KeyEvent::Withdraw,
                );
            }
            for route in &message.evpn_announce {
                record_event(
                    &mut result,
                    session,
                    epoch,
                    recovering,
                    &mut admitted,
                    evpn_event_key(&route.0),
                    KeyEvent::Announce(Announced::Evpn(route.clone())),
                );
            }
            for route in &message.vpn_announce {
                record_event(
                    &mut result,
                    session,
                    epoch,
                    recovering,
                    &mut admitted,
                    vpn_event_key(&route.0, route.6, route.5),
                    KeyEvent::Announce(Announced::Vpn(route.clone())),
                );
            }
            for (afi, safi, subtype) in &message.refresh_markers {
                if *subtype != rustbgpd_wire::RouteRefreshSubtype::BoRR {
                    record_marker(
                        &mut result,
                        session,
                        epoch,
                        recovering,
                        &admitted,
                        (*afi as u16, *safi as u8),
                        u16::from(subtype.as_u8()),
                    );
                }
            }
            for (afi, safi) in &message.end_of_rib {
                record_marker(
                    &mut result,
                    session,
                    epoch,
                    recovering,
                    &admitted,
                    (*afi as u16, *safi as u8),
                    256,
                );
            }
        }
        assert!(recovering.is_none(), "unfinished recovery for {peer}");
        result.terminal.insert(session, admitted);
    }
    result
}

pub(super) fn assert_route_parity(grouped: &Streams, private: &Streams) {
    assert_eq!(
        trace(grouped),
        trace(private),
        "per-key events, barriers and admitted state differ"
    );
}

fn one_receiver(messages: Vec<NormMsg>) -> Streams {
    let mut stamped = vec![NormMsg {
        session_start: Some(SESSION),
        ..Default::default()
    }];
    stamped.extend(messages);
    [(peer_v4(C), stamped)].into_iter().collect()
}

/// Real outbound values exercise each family, including full VPN label data
/// and EVPN route data. A test-only textual key is never a payload stand-in.
fn family_messages() -> Vec<(NormMsg, NormMsg)> {
    let unicast = ibgp_route(pfx(40, 0), A, 100, vec![]);
    let vpn = vpn_route(vpn_nlri(40, 16000), A, 100, vec![]);
    let evpn = make_evpn_imet(A, 40);
    vec![
        (
            normalize(&OutboundRouteUpdate {
                announce: vec![unicast.clone()].into(),
                ..Default::default()
            }),
            normalize(&OutboundRouteUpdate {
                withdraw: vec![(unicast.prefix, unicast.path_id)],
                ..Default::default()
            }),
        ),
        (
            normalize(&OutboundRouteUpdate {
                vpn_announce: vec![vpn.clone()].into(),
                ..Default::default()
            }),
            normalize(&OutboundRouteUpdate {
                vpn_withdraw: vec![vpn.key()],
                ..Default::default()
            }),
        ),
        (
            normalize(&OutboundRouteUpdate {
                evpn_announce: vec![evpn.clone()].into(),
                ..Default::default()
            }),
            normalize(&OutboundRouteUpdate {
                evpn_withdraw: vec![evpn.key()],
                ..Default::default()
            }),
        ),
    ]
}

#[test]
fn per_key_trace_accepts_cross_key_order_and_packing() {
    let first = ibgp_route(pfx(40, 0), A, 100, vec![]);
    let second = ibgp_route(pfx(41, 0), A, 100, vec![]);
    let packed = one_receiver(vec![normalize(&OutboundRouteUpdate {
        announce: vec![first.clone(), second.clone()].into(),
        ..Default::default()
    })]);
    let reordered = one_receiver(vec![
        normalize(&OutboundRouteUpdate {
            announce: vec![second].into(),
            ..Default::default()
        }),
        normalize(&OutboundRouteUpdate {
            announce: vec![first].into(),
            ..Default::default()
        }),
    ]);
    assert_route_parity(&packed, &reordered);
}

#[test]
fn per_key_trace_rejects_extra_or_transient_normal_events_for_every_family() {
    for (announce, withdraw) in family_messages() {
        let baseline = one_receiver(vec![announce.clone()]);
        for changed in [
            vec![announce.clone(), announce.clone()],
            vec![announce.clone(), withdraw.clone(), announce.clone()],
        ] {
            let changed = one_receiver(changed);
            assert!(std::panic::catch_unwind(|| assert_route_parity(&baseline, &changed)).is_err());
        }
    }
}

#[test]
fn per_key_trace_rejects_unknown_duplicate_and_previous_session_withdrawals() {
    for (announce, withdraw) in family_messages() {
        for invalid in [
            vec![withdraw.clone()],
            vec![announce.clone(), withdraw.clone(), withdraw.clone()],
            vec![
                announce.clone(),
                NormMsg {
                    session_start: Some(SESSION),
                    ..Default::default()
                },
                withdraw.clone(),
            ],
        ] {
            assert!(std::panic::catch_unwind(|| trace(&one_receiver(invalid))).is_err());
        }
    }
    // VPN Add-Path identity remains part of the exact withdrawal key.
    let (announce, mut wrong_path) = family_messages().remove(1);
    wrong_path.vpn_withdraw[0].1 = 99;
    assert!(std::panic::catch_unwind(|| trace(&one_receiver(vec![announce, wrong_path]))).is_err());
}

#[test]
fn per_key_trace_recovery_is_explicit_and_never_relaxes_withdrawal_presence() {
    for path in [
        RecoveryPath::QueueDeferral,
        RecoveryPath::InterruptedRegroup,
        RecoveryPath::SessionRestart,
        RecoveryPath::PartialEncoderFallback,
    ] {
        for (announce, withdraw) in family_messages() {
            let begin = NormMsg {
                recovery: Some(RecoveryBoundary::Begin(path)),
                ..Default::default()
            };
            let end = NormMsg {
                recovery: Some(RecoveryBoundary::End),
                ..Default::default()
            };
            let baseline = one_receiver(vec![announce.clone(), begin.clone(), end.clone()]);
            let replay = one_receiver(vec![
                announce.clone(),
                begin.clone(),
                announce.clone(),
                end.clone(),
            ]);
            assert_route_parity(&baseline, &replay);
            let invalid = one_receiver(vec![begin.clone(), withdraw, end.clone()]);
            assert!(std::panic::catch_unwind(|| trace(&invalid)).is_err());
            let unclosed = one_receiver(vec![begin.clone(), announce.clone()]);
            assert!(std::panic::catch_unwind(|| trace(&unclosed)).is_err());
            let double_end = one_receiver(vec![begin, announce, end.clone(), end]);
            assert!(std::panic::catch_unwind(|| trace(&double_end)).is_err());
        }
    }
}

/// Recovery permits only idempotent replay and convergence to the final value.
/// An intermediate value, or a return to a replaced value, is a per-key
/// transient the private path does not produce and must fail even though
/// both streams agree at End.
#[test]
fn per_key_trace_recovery_rejects_non_idempotent_announces() {
    let unicast: fn(u32) -> NormMsg = |local_pref| {
        normalize(&OutboundRouteUpdate {
            announce: vec![ibgp_route(pfx(40, 0), A, local_pref, vec![])].into(),
            ..Default::default()
        })
    };
    let vpn: fn(u32) -> NormMsg = |local_pref| {
        normalize(&OutboundRouteUpdate {
            vpn_announce: vec![vpn_route(vpn_nlri(40, 16000), A, local_pref, vec![])].into(),
            ..Default::default()
        })
    };
    let begin = NormMsg {
        recovery: Some(RecoveryBoundary::Begin(RecoveryPath::QueueDeferral)),
        ..Default::default()
    };
    let end = NormMsg {
        recovery: Some(RecoveryBoundary::End),
        ..Default::default()
    };
    for value in [unicast, vpn] {
        let window = |inside: &[u32]| {
            let mut messages = vec![value(100), begin.clone()];
            messages.extend(inside.iter().map(|lp| value(*lp)));
            messages.push(end.clone());
            one_receiver(messages)
        };
        let private = window(&[200]);
        // Replaying the admitted value before converging stays permitted.
        assert_route_parity(&window(&[100, 200]), &private);
        assert_route_parity(&window(&[200, 200]), &private);
        // Same End state as the private stream, so only the in-window
        // transient (an unknown value, or a return to a replaced one) fails.
        for invalid in [&[999, 200][..], &[200, 100, 200]] {
            assert!(
                std::panic::catch_unwind(|| assert_route_parity(&window(invalid), &private))
                    .is_err(),
                "non-idempotent recovery announce accepted: {invalid:?}"
            );
        }
    }
}

#[test]
fn per_key_trace_preserves_eor_coverage_and_refresh_barriers() {
    let family = (Afi::Ipv4, Safi::Unicast);
    let (announce, _) = family_messages().remove(0);
    let eor = NormMsg {
        end_of_rib: vec![family],
        ..Default::default()
    };
    let baseline = one_receiver(vec![announce.clone(), eor.clone()]);
    let early = one_receiver(vec![eor.clone(), announce.clone()]);
    assert!(std::panic::catch_unwind(|| assert_route_parity(&baseline, &early)).is_err());
    let marker = |subtype| NormMsg {
        refresh_markers: vec![(family.0, family.1, subtype)],
        ..Default::default()
    };
    let begin = marker(rustbgpd_wire::RouteRefreshSubtype::BoRR);
    let end = marker(rustbgpd_wire::RouteRefreshSubtype::EoRR);
    let covered = one_receiver(vec![begin.clone(), announce.clone(), end.clone()]);
    let outside = one_receiver(vec![announce.clone(), begin, end]);
    assert!(std::panic::catch_unwind(|| assert_route_parity(&covered, &outside)).is_err());
    // Equal marker state is insufficient: an idempotent replay before versus
    // after EoR must still have the same per-key coverage boundary.
    let late_replay = one_receiver(vec![announce.clone(), eor.clone(), announce.clone()]);
    let early_replay = one_receiver(vec![announce.clone(), announce, eor.clone()]);
    assert!(std::panic::catch_unwind(|| assert_route_parity(&late_replay, &early_replay)).is_err());
}

#[test]
fn per_key_trace_recovery_rejects_replay_after_terminal() {
    for ((announce, _), family) in family_messages().into_iter().zip([
        (Afi::Ipv4, Safi::Unicast),
        (Afi::Ipv4, Safi::MplsVpn),
        (Afi::L2Vpn, Safi::Evpn),
    ]) {
        for enhanced in [false, true] {
            let begin = NormMsg {
                recovery: Some(RecoveryBoundary::Begin(
                    RecoveryPath::PartialEncoderFallback,
                )),
                ..Default::default()
            };
            let end = NormMsg {
                recovery: Some(RecoveryBoundary::End),
                ..Default::default()
            };
            let terminal = if enhanced {
                NormMsg {
                    refresh_markers: vec![(
                        family.0,
                        family.1,
                        rustbgpd_wire::RouteRefreshSubtype::EoRR,
                    )],
                    ..Default::default()
                }
            } else {
                NormMsg {
                    end_of_rib: vec![family],
                    ..Default::default()
                }
            };
            let covered = one_receiver(vec![
                announce.clone(),
                begin.clone(),
                announce.clone(),
                terminal.clone(),
                end.clone(),
            ]);
            let premature = one_receiver(vec![
                announce.clone(),
                begin,
                terminal,
                announce.clone(),
                end,
            ]);
            assert!(
                std::panic::catch_unwind(|| assert_route_parity(&covered, &premature)).is_err(),
                "idempotent recovery replay after terminal must fail: {family:?}, enhanced={enhanced}"
            );
        }
    }
}

#[test]
fn per_key_trace_recovery_borr_cannot_restart_completed_family() {
    let (announce, _) = family_messages().remove(0);
    let family = (Afi::Ipv4, Safi::Unicast);
    let stream = one_receiver(vec![
        announce.clone(),
        NormMsg {
            recovery: Some(RecoveryBoundary::Begin(
                RecoveryPath::PartialEncoderFallback,
            )),
            ..Default::default()
        },
        announce.clone(),
        NormMsg {
            end_of_rib: vec![family],
            ..Default::default()
        },
        NormMsg {
            refresh_markers: vec![(family.0, family.1, rustbgpd_wire::RouteRefreshSubtype::BoRR)],
            ..Default::default()
        },
        announce,
        NormMsg {
            recovery: Some(RecoveryBoundary::End),
            ..Default::default()
        },
    ]);
    assert!(
        std::panic::catch_unwind(|| trace(&stream)).is_err(),
        "BoRR cannot restart terminal phases inside the same recovery operation"
    );
}

#[test]
fn per_key_trace_recovery_allows_preterminal_retries_and_later_operations() {
    for ((announce, _), family) in family_messages().into_iter().zip([
        (Afi::Ipv4, Safi::Unicast),
        (Afi::Ipv4, Safi::MplsVpn),
        (Afi::L2Vpn, Safi::Evpn),
    ]) {
        for enhanced in [false, true] {
            let begin = NormMsg {
                recovery: Some(RecoveryBoundary::Begin(
                    RecoveryPath::PartialEncoderFallback,
                )),
                ..Default::default()
            };
            let end = NormMsg {
                recovery: Some(RecoveryBoundary::End),
                ..Default::default()
            };
            let terminal = if enhanced {
                NormMsg {
                    refresh_markers: vec![(
                        family.0,
                        family.1,
                        rustbgpd_wire::RouteRefreshSubtype::EoRR,
                    )],
                    ..Default::default()
                }
            } else {
                NormMsg {
                    end_of_rib: vec![family],
                    ..Default::default()
                }
            };
            let stream = |retries| {
                // A preceding normal terminal in the same numeric epoch does
                // not complete a recovery operation that has not begun yet.
                let mut messages = vec![announce.clone(), terminal.clone(), begin.clone()];
                messages.extend(std::iter::repeat_n(announce.clone(), retries));
                messages.extend([terminal.clone(), end.clone()]);
                // Separate normal work may emit the same key after End.
                messages.extend([announce.clone(), terminal.clone()]);
                // A later named retry is also a separate operation.
                messages.extend([
                    begin.clone(),
                    announce.clone(),
                    terminal.clone(),
                    end.clone(),
                ]);
                one_receiver(messages)
            };
            assert_route_parity(&stream(1), &stream(3));
        }
    }
}

#[test]
fn per_key_trace_recovery_completion_is_family_scoped() {
    let mut families = family_messages();
    let (unicast, _) = families.remove(0);
    let (vpn, _) = families.remove(0);
    let stream = |retries| {
        let mut messages = vec![
            unicast.clone(),
            vpn.clone(),
            NormMsg {
                recovery: Some(RecoveryBoundary::Begin(RecoveryPath::QueueDeferral)),
                ..Default::default()
            },
            unicast.clone(),
            NormMsg {
                end_of_rib: vec![(Afi::Ipv4, Safi::Unicast)],
                ..Default::default()
            },
        ];
        // VPN remains covered by its own later terminal after unicast finishes.
        messages.extend(std::iter::repeat_n(vpn.clone(), retries));
        messages.extend([
            NormMsg {
                end_of_rib: vec![(Afi::Ipv4, Safi::MplsVpn)],
                ..Default::default()
            },
            NormMsg {
                recovery: Some(RecoveryBoundary::End),
                ..Default::default()
            },
        ]);
        one_receiver(messages)
    };
    assert_route_parity(&stream(1), &stream(3));
}

/// `normalize` models transport's own-source exclusion: the excluded
/// member's routes vanish, and every surviving route keeps the next-hop
/// override at its original index, including an override on a route
/// that sits next to an excluded one.
#[test]
fn normalize_excludes_own_source_and_keeps_overrides_aligned() {
    let own = ibgp_route(pfx(1, 0), A, 100, vec![]);
    let other = ibgp_route(pfx(2, 0), B, 100, vec![]);
    let third = ibgp_route(pfx(3, 0), C, 100, vec![]);
    let own_after = ibgp_route(pfx(4, 0), A, 100, vec![]);
    let override_nh = NextHopAction::Specific(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9)));
    let mut update = OutboundRouteUpdate {
        announce: vec![own.clone(), other.clone(), third.clone(), own_after.clone()].into(),
        next_hop_override: vec![
            Some(NextHopAction::Self_),
            Some(override_nh.clone()),
            None,
            Some(NextHopAction::Self_),
        ]
        .into(),
        announce_source_exclusion: Some(peer_v4(A)),
        ..Default::default()
    };
    let expect = |route: &Route, nh: Option<NextHopAction>| {
        (
            route.prefix,
            route.path_id,
            route.next_hop,
            route.peer,
            route.attributes.to_vec(),
            nh,
        )
    };
    assert_eq!(
        normalize(&update).announce,
        vec![
            expect(&other, Some(override_nh.clone())),
            expect(&third, None)
        ],
        "own-source routes dropped, overrides stay with their routes"
    );
    update.announce_source_exclusion = None;
    assert_eq!(
        normalize(&update).announce,
        vec![
            expect(&own, Some(NextHopAction::Self_)),
            expect(&other, Some(override_nh)),
            expect(&third, None),
            expect(&own_after, Some(NextHopAction::Self_)),
        ],
        "no exclusion keeps every route with its override"
    );
}

/// Fold admitted unicast state, rejecting unknown or duplicate withdrawals.
/// (next hop, source peer, attributes, nh-override).
pub(super) type FoldedEntry = (IpAddr, PeerId, Vec<PathAttribute>, Option<NextHopAction>);
pub(super) type FoldedState = BTreeMap<PeerId, HashMap<(Prefix, u32), FoldedEntry>>;

pub(super) fn fold(streams: &Streams) -> FoldedState {
    let mut state = FoldedState::new();
    for (peer, msgs) in streams {
        let table = state.entry(*peer).or_default();
        for msg in msgs {
            if msg.session_start.is_some() {
                table.clear();
            }
            for (prefix, path_id) in msg.unicast_withdrawals() {
                assert!(
                    table.remove(&(*prefix, *path_id)).is_some(),
                    "spurious unicast withdrawal for {peer}: {prefix}, path {path_id}"
                );
            }
            for (prefix, path_id, nh, src, attrs, nh_override) in &msg.announce {
                table.insert(
                    (*prefix, *path_id),
                    (*nh, (*src), attrs.clone(), nh_override.clone()),
                );
            }
        }
    }
    state
}

/// VPN counterpart of [`fold`]: final advertised VPN state per peer,
/// keyed by RD+prefix identity (`path_id` 0 only in these scenarios).
pub(super) type FoldedVpnState =
    BTreeMap<PeerId, HashMap<String, (String, IpAddr, PeerId, Vec<PathAttribute>)>>;

pub(super) fn fold_vpn(streams: &Streams) -> FoldedVpnState {
    let mut state = FoldedVpnState::new();
    for (peer, msgs) in streams {
        let table = state.entry(*peer).or_default();
        for msg in msgs {
            if msg.session_start.is_some() {
                table.clear();
            }
            for (key, path, _) in &msg.vpn_withdraw {
                assert_eq!(
                    *path, 0,
                    "VPN oracle scenarios use single-best path identity"
                );
                assert!(
                    table.remove(key).is_some(),
                    "spurious VPN withdrawal for {peer}: {key}"
                );
            }
            for (key, nlri, nh, src, attrs, _, path) in &msg.vpn_announce {
                assert_eq!(
                    *path, 0,
                    "VPN folded scenarios use single-best path identity"
                );
                table.insert(key.clone(), (nlri.clone(), *nh, (*src), attrs.clone()));
            }
        }
    }
    state
}

pub(super) struct Oracle {
    tx: mpsc::Sender<RibUpdate>,
    roster: crate::export_roster::ExportRosterReader,
    outs: BTreeMap<PeerId, mpsc::Receiver<OutboundRouteUpdate>>,
    handle: tokio::task::JoinHandle<()>,
    /// Messages drained so far (incremental collection so the VPN
    /// invariant checker can fold mid-scenario); `finish` drains the
    /// remainder into it and returns the whole stream set.
    collected: Streams,
    /// [`Self::queue`] inserts a FIFO barrier after every update, so queued
    /// route messages never share a distribution window (the reference
    /// side of the cross-message coalescing tests).
    sequential_queue: bool,
    /// Receivers that model a healthy session: at every quiesce their queued
    /// updates are taken off the channel and marked sent ([`delivered`]),
    /// as a session sends what the RIB queues; a session that had not sent
    /// a whole-table update would hold back the peer's next one. The
    /// scenario still reads them in order (`unread`). Small channels stay
    /// under the scenario's explicit control.
    prompt: BTreeSet<PeerId>,
    unread: BTreeMap<PeerId, std::collections::VecDeque<OutboundRouteUpdate>>,
}

/// Channels at least this large model a healthy, promptly draining session.
const PROMPT_CAPACITY: usize = 64;

/// Session features that disqualify a peer from shared single-best staging.
/// The fault corpus varies these only at stamped `PeerUp` boundaries, matching
/// production OPEN negotiation rather than inventing live capability changes.
#[derive(Clone, Debug, Default)]
pub(super) struct OraclePeerFeatures {
    pub(super) add_path_send_max: u32,
    pub(super) negotiated_orf_recv: Vec<(Afi, Safi)>,
    /// RFC 7947 §2.3.2 per-client best-path (ADR-0101). A group-key
    /// bit for unicast-only sessions since the ADR-0126 Phase 3
    /// classifier flip, so the oracle's normal side groups these peers
    /// while the forced side keeps the per-peer correctness oracle.
    pub(super) per_client_best: bool,
    /// Add-Path send also covers the VPN families (needs `add_path_send_max`).
    pub(super) add_path_vpn: bool,
    /// Session ASN override (`None`: 65010 for eBGP, 65000 for iBGP), so
    /// RFC 7947 control communities can name one target.
    pub(super) peer_asn: Option<u32>,
}

impl Oracle {
    pub(super) fn spawn(force_ungrouped: bool, cluster_id: Option<Ipv4Addr>) -> Self {
        Self::spawn_configured(force_ungrouped, cluster_id, |_| {})
    }

    /// [`Self::spawn`] with a hook applied to the manager before it runs.
    pub(super) fn spawn_configured(
        force_ungrouped: bool,
        cluster_id: Option<Ipv4Addr>,
        configure: impl FnOnce(&mut RibManager),
    ) -> Self {
        let (tx, rx) = mpsc::channel(512);
        let mut manager =
            RibManager::new(rx, dummy_query_rx(), None, cluster_id, BgpMetrics::new());
        manager.test_force_ungrouped = force_ungrouped;
        configure(&mut manager);
        let roster = manager.export_roster();
        let handle = tokio::spawn(manager.run());
        Self {
            tx,
            roster,
            outs: BTreeMap::new(),
            handle,
            collected: Streams::new(),
            sequential_queue: false,
            prompt: BTreeSet::new(),
            unread: BTreeMap::new(),
        }
    }

    /// Make [`Self::queue`] deliver one update at a time.
    pub(super) fn sequential(mut self) -> Self {
        self.sequential_queue = true;
        self
    }

    /// Queue updates back to back without yielding, so the actor finds them
    /// all already queued (route messages among them may share one
    /// distribution window), then quiesce.
    pub(super) async fn queue(&mut self, updates: Vec<RibUpdate>) {
        for update in updates {
            self.tx
                .try_send(update)
                .expect("queued updates fit the primary channel");
            if self.sequential_queue {
                self.quiesce().await;
            }
        }
        self.quiesce().await;
    }

    /// Stage RFC 7947 control-community handling before the peer's `PeerUp`.
    pub(super) async fn set_rs_control(&mut self, peer: Ipv4Addr, rs_control_asn: u32) {
        self.tx
            .send(RibUpdate::SetPeerRsControl {
                peer: peer_v4(peer),
                session_id: SESSION,
                rs_control_asn: Some(rs_control_asn),
            })
            .await
            .unwrap();
    }

    pub(super) async fn peer_up(
        &mut self,
        peer: Ipv4Addr,
        is_ebgp: bool,
        route_reflector_client: bool,
        export_policy: Option<PolicyChain>,
        capacity: usize,
    ) {
        self.peer_up_families(
            peer,
            is_ebgp,
            route_reflector_client,
            export_policy,
            capacity,
            ipv4_sendable(),
        )
        .await;
    }

    pub(super) async fn peer_up_families(
        &mut self,
        peer: Ipv4Addr,
        is_ebgp: bool,
        route_reflector_client: bool,
        export_policy: Option<PolicyChain>,
        capacity: usize,
        sendable_families: Vec<(Afi, Safi)>,
    ) {
        self.peer_up_families_generation(
            peer,
            SESSION,
            is_ebgp,
            route_reflector_client,
            export_policy,
            capacity,
            sendable_families,
        )
        .await;
    }

    // Mirrors the production PeerUp event so schedules can state every
    // grouping input and the session generation at the call site.
    #[expect(
        clippy::too_many_arguments,
        reason = "mirrors every grouping input in the production PeerUp event"
    )]
    pub(super) async fn peer_up_families_generation(
        &mut self,
        peer: Ipv4Addr,
        session_id: u64,
        is_ebgp: bool,
        route_reflector_client: bool,
        export_policy: Option<PolicyChain>,
        capacity: usize,
        sendable_families: Vec<(Afi, Safi)>,
    ) {
        self.peer_up_families_generation_with_features(
            peer,
            session_id,
            is_ebgp,
            route_reflector_client,
            export_policy,
            capacity,
            sendable_families,
            OraclePeerFeatures::default(),
        )
        .await;
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "fault oracle mirrors PeerUp plus negotiated feature changes at a stamped session boundary"
    )]
    pub(super) async fn peer_up_families_generation_with_features(
        &mut self,
        peer: Ipv4Addr,
        session_id: u64,
        is_ebgp: bool,
        route_reflector_client: bool,
        export_policy: Option<PolicyChain>,
        capacity: usize,
        sendable_families: Vec<(Afi, Safi)>,
        features: OraclePeerFeatures,
    ) {
        let (out_tx, out_rx) = mpsc::channel(capacity);
        if capacity >= PROMPT_CAPACITY {
            self.prompt.insert(peer_v4(peer));
        } else {
            self.prompt.remove(&peer_v4(peer));
        }
        let add_path_send_families = if features.add_path_send_max > 0 {
            sendable_families
                .iter()
                .copied()
                .filter(|(_, safi)| {
                    *safi == Safi::Unicast || (features.add_path_vpn && *safi == Safi::MplsVpn)
                })
                .map(|family| (family, features.add_path_send_max))
                .collect()
        } else {
            Vec::new()
        };
        self.tx
            .send(RibUpdate::PeerUp {
                supersedes: None,
                per_client_best: features.per_client_best,
                interpret_rfc1997: true,
                session_id,
                peer: peer_v4(peer),
                peer_asn: features
                    .peer_asn
                    .unwrap_or(if is_ebgp { 65010 } else { 65000 }),
                peer_router_id: peer,
                outbound_tx: out_tx,
                export_policy,
                sendable_families,
                is_ebgp,
                route_reflector_client,
                sole_neighbor: false,
                orr_vantage: None,
                add_path_send_families,
                negotiated_orf_recv: features.negotiated_orf_recv,
                negotiated_llgr_families: Vec::new(),
            })
            .await
            .unwrap();
        // A re-registration (e.g. GR re-establish) replaces the
        // receiver; drain the predecessor first so its messages stay in
        // the collected stream.
        let msgs = self.collected.entry(peer_v4(peer)).or_default();
        for update in self.unread.remove(&peer_v4(peer)).into_iter().flatten() {
            msgs.push(normalize(&update));
        }
        if let Some(mut old_rx) = self.outs.insert(peer_v4(peer), out_rx) {
            while let Ok(update) = old_rx.try_recv().map(delivered) {
                msgs.push(normalize(&update));
            }
        }
        msgs.push(NormMsg {
            session_start: Some(session_id),
            ..NormMsg::default()
        });
        self.quiesce().await;
    }

    /// Unlock IPv6 unicast, with its Add-Path send limit, on one session.
    pub(super) async fn peer_ipv6_sendable(&mut self, peer: Ipv4Addr, session_id: u64, limit: u32) {
        self.tx
            .send(RibUpdate::PeerFamilySendable {
                peer: peer_v4(peer),
                session_id,
                family: (Afi::Ipv6, Safi::Unicast),
                add_path_send_limit: Some(limit),
            })
            .await
            .unwrap();
        self.quiesce().await;
    }

    pub(super) async fn peer_orf_update(
        &mut self,
        peer: Ipv4Addr,
        session_id: u64,
        entries: Vec<AddressPrefixOrf>,
    ) -> Result<(), String> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(RibUpdate::PeerOrfUpdate {
                peer: peer_v4(peer),
                session_id,
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
                when: WhenToRefresh::Immediate,
                groups: vec![entries],
                reply: reply_tx,
            })
            .await
            .unwrap();
        let result = reply_rx.await.unwrap();
        self.quiesce().await;
        result
    }

    pub(super) async fn peer_down(&mut self, peer: Ipv4Addr) {
        self.peer_down_generation(peer, SESSION).await;
    }

    pub(super) async fn peer_down_generation(&mut self, peer: Ipv4Addr, session_id: u64) {
        self.tx
            .send(RibUpdate::PeerDown {
                peer: peer_v4(peer),
                session_id,
            })
            .await
            .unwrap();
        self.quiesce().await;
    }

    pub(super) async fn routes(
        &mut self,
        from: Ipv4Addr,
        announce: Vec<Route>,
        withdraw: Vec<Ipv4Prefix>,
    ) {
        self.routes_generation(from, SESSION, announce, withdraw)
            .await;
    }

    pub(super) async fn routes_generation(
        &mut self,
        from: Ipv4Addr,
        session_id: u64,
        announce: Vec<Route>,
        withdraw: Vec<Ipv4Prefix>,
    ) {
        self.tx
            .send(RibUpdate::RoutesReceived {
                session_id,
                peer: peer_v4(from),
                announced: announce,
                withdrawn: withdraw.into_iter().map(|p| (Prefix::V4(p), 0)).collect(),
                flowspec_announced: vec![],
                flowspec_withdrawn: vec![],
                evpn_announced: vec![],
                evpn_withdrawn: vec![],
                validated_with: None,
            })
            .await
            .unwrap();
        self.quiesce().await;
    }

    async fn vpn_routes(
        &mut self,
        from: Ipv4Addr,
        announce: Vec<VpnRibRoute>,
        withdraw: Vec<VpnRibRouteKey>,
    ) {
        self.vpn_routes_generation(from, SESSION, announce, withdraw)
            .await;
    }

    pub(super) async fn vpn_routes_generation(
        &mut self,
        from: Ipv4Addr,
        session_id: u64,
        announce: Vec<VpnRibRoute>,
        withdraw: Vec<VpnRibRouteKey>,
    ) {
        self.tx
            .send(RibUpdate::VpnRoutesReceived {
                peer: peer_v4(from),
                session_id,
                announced: announce,
                withdrawn: withdraw,
            })
            .await
            .unwrap();
        self.quiesce().await;
    }

    /// RFC 4684 RT-Constrain advertisement from a peer — rebuilds the
    /// peer's RT membership (the per-peer VPN filter).
    pub(super) async fn rtc_routes(&mut self, from: Ipv4Addr, announce: Vec<RtcRibRoute>) {
        self.rtc_routes_full_generation(from, SESSION, announce, vec![])
            .await;
        self.quiesce().await;
    }

    /// RTC announce + withdraw, WITHOUT quiescing — racing scenarios
    /// queue this back-to-back with route updates.
    pub(super) async fn rtc_routes_full(
        &mut self,
        from: Ipv4Addr,
        announce: Vec<RtcRibRoute>,
        withdraw: Vec<crate::route::RtcRibRouteKey>,
    ) {
        self.rtc_routes_full_generation(from, SESSION, announce, withdraw)
            .await;
    }

    pub(super) async fn rtc_routes_full_generation(
        &mut self,
        from: Ipv4Addr,
        session_id: u64,
        announce: Vec<RtcRibRoute>,
        withdraw: Vec<crate::route::RtcRibRouteKey>,
    ) {
        self.tx
            .send(RibUpdate::RtcRoutesReceived {
                peer: peer_v4(from),
                session_id,
                announced: announce,
                withdrawn: withdraw,
            })
            .await
            .unwrap();
    }

    /// VPN announce WITHOUT quiescing (racing scenarios).
    async fn vpn_routes_no_quiesce(&mut self, from: Ipv4Addr, announce: Vec<VpnRibRoute>) {
        self.tx
            .send(RibUpdate::VpnRoutesReceived {
                peer: peer_v4(from),
                session_id: SESSION,
                announced: announce,
                withdrawn: vec![],
            })
            .await
            .unwrap();
    }

    /// RFC 4724 graceful restart: routes (SAFI-132 interest included)
    /// are preserved stale for the returning session.
    async fn graceful_restart(&mut self, peer: Ipv4Addr) {
        self.tx
            .send(RibUpdate::PeerGracefulRestart {
                peer: peer_v4(peer),
                session_id: SESSION,
                restart_time: 120,
                stale_routes_time: 300,
                gr_families: vpn_rtc_sendable(),
                peer_notification_gr: false,
                peer_llgr_capable: false,
                peer_llgr_families: vec![],
                llgr_stale_time: 0,
            })
            .await
            .unwrap();
        self.quiesce().await;
    }

    /// Total export-policy evaluations recorded by every installed
    /// chain since install (ADR-0096 live counters) — the zero-eval
    /// assertion's window.
    async fn export_policy_evals(&mut self) -> u64 {
        published_export_rows(&self.tx, &self.roster, None)
            .await
            .iter()
            .map(|row| row.evals)
            .sum()
    }

    /// Export-policy evaluations visible through one installed peer handle.
    /// Grouped peers intentionally alias the same group counter instance, so
    /// summing every per-peer row would multiply one real evaluation by the
    /// number of members and cannot measure a zero-evaluation delta.
    async fn export_policy_evals_for(&mut self, peer: Ipv4Addr) -> u64 {
        published_export_rows(&self.tx, &self.roster, Some(peer_v4(peer)))
            .await
            .iter()
            .map(|row| row.evals)
            .sum()
    }

    /// Drain every receiver into the collected streams (no await — only
    /// messages already sent).
    fn drain_collected(&mut self) {
        for (peer, rx) in &mut self.outs {
            let msgs = self.collected.entry(*peer).or_default();
            for update in self.unread.remove(peer).into_iter().flatten() {
                msgs.push(normalize(&update));
            }
            while let Ok(update) = rx.try_recv().map(delivered) {
                msgs.push(normalize(&update));
            }
        }
    }

    /// The design §5 invariant checker: recompute `adv(m)` from manager
    /// state (`{ e ∈ group table : e.peer ≠ m ∧ pass_m(e) }` for a
    /// VPN-grouped member, the per-peer Adj-RIB-Out otherwise) for every
    /// peer and compare against the folded emitted VPN state.
    async fn check_vpn_invariant(&mut self, label: &str) {
        self.settle().await;
        self.drain_collected();
        let folded = fold_vpn(&self.collected);
        let peers: Vec<PeerId> = self.outs.keys().copied().collect();
        for peer in peers {
            let (reply_tx, reply_rx) = oneshot::channel();
            self.tx
                .send(RibUpdate::TestQueryVpnAdvertised {
                    peer,
                    reply: reply_tx,
                })
                .await
                .unwrap();
            let advertised = reply_rx.await.unwrap();
            let adv: BTreeMap<String, PeerId> = advertised.into_iter().collect();
            let fold: BTreeMap<String, PeerId> = folded
                .get(&peer)
                .map(|table| {
                    table
                        .iter()
                        .map(|(key, (_, _, src, _))| (key.clone(), *src))
                        .collect()
                })
                .unwrap_or_default();
            assert_eq!(
                adv, fold,
                "VPN invariant adv(m) != folded emitted state for {peer} at step: {label}"
            );
        }
    }

    /// The peer's update-group membership label (`group:N` or the
    /// ungrouped reason).
    pub(super) async fn group_label(&mut self, peer: Ipv4Addr) -> String {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(RibUpdate::QueryPeerUpdateGroup {
                peer: peer_v4(peer),
                reply: reply_tx,
            })
            .await
            .unwrap();
        reply_rx.await.unwrap()
    }

    async fn group_snapshot(&mut self) -> crate::update::UpdateGroupSnapshot {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(RibUpdate::QueryUpdateGroupSnapshot { reply: reply_tx })
            .await
            .unwrap();
        reply_rx.await.unwrap()
    }

    async fn outbound_health(&mut self) -> (usize, usize, usize, usize, usize, usize) {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(RibUpdate::TestQueryOutboundHealth { reply: reply_tx })
            .await
            .unwrap();
        reply_rx.await.unwrap()
    }

    pub(super) async fn replace_policy(
        &mut self,
        peer: Ipv4Addr,
        export_policy: Option<PolicyChain>,
    ) {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(RibUpdate::ReplacePeerExportPolicy {
                expected_registration: None,
                peer: peer_v4(peer),
                export_policy,
                reply: reply_tx,
            })
            .await
            .unwrap();
        reply_rx.await.unwrap().unwrap();
    }

    /// The peer manager's authoritative cohort apply: the batch, then the
    /// paced commands over every member it hands back, until none remain.
    /// Each command offers every remaining member, not the peer manager's
    /// doubling window; a command applies a caller-order prefix of what it
    /// is offered, so the members applied, and the end state, do not depend
    /// on the window.
    async fn replace_policies_authoritatively(&mut self, policies: &[(Ipv4Addr, PolicyChain)]) {
        let replacements = |peers: &[PeerId]| -> Vec<crate::update::PeerExportPolicyReplacement> {
            peers
                .iter()
                .map(|peer| crate::update::PeerExportPolicyReplacement {
                    original_registration: None,
                    peer: *peer,
                    export_policy: policies
                        .iter()
                        .find(|(address, _)| peer_v4(*address) == *peer)
                        .map(|(_, chain)| chain.clone()),
                })
                .collect()
        };
        let all: Vec<PeerId> = policies.iter().map(|(peer, _)| peer_v4(*peer)).collect();
        let (reply, result) = oneshot::channel();
        self.tx
            .send(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                replacements: replacements(&all),
                reply,
            })
            .await
            .unwrap();
        let (mut pending, mut cost) = (result.await.unwrap().unwrap(), None);
        while !pending.is_empty() {
            let (reply, result) = oneshot::channel();
            self.tx
                .send(RibUpdate::ApplyPacedExportPolicies {
                    replacements: replacements(&pending),
                    cost,
                    reply,
                })
                .await
                .unwrap();
            let outcome = result.await.unwrap().unwrap();
            assert!(outcome.applied >= 1, "every paced command makes progress");
            (pending, cost) = (outcome.pending, outcome.cost);
        }
    }

    /// RFC 2918 ROUTE-REFRESH from the peer: the grouped path replays
    /// the group table, the per-peer path re-runs full staging.
    async fn route_refresh(&mut self, peer: Ipv4Addr, afi: Afi, safi: Safi) {
        self.route_refresh_generation(peer, SESSION, afi, safi)
            .await;
    }

    /// [`Self::route_refresh`] from session `session_id`.
    pub(super) async fn route_refresh_generation(
        &mut self,
        peer: Ipv4Addr,
        session_id: u64,
        afi: Afi,
        safi: Safi,
    ) {
        self.tx
            .send(RibUpdate::RouteRefreshRequest {
                queued: Arc::default(),
                peer: peer_v4(peer),
                session_id,
                afi,
                safi,
            })
            .await
            .unwrap();
        self.quiesce().await;
    }

    async fn refresh_outbound(&mut self, peer: Ipv4Addr) {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(RibUpdate::RefreshPeerOutbound {
                peer: peer_v4(peer),
                reply: reply_tx,
                done: None,
            })
            .await
            .unwrap();
        reply_rx.await.unwrap().unwrap();
    }

    /// Return the current Loc-RIB best routes after a FIFO round trip on
    /// the primary channel. The reply is also an ordering barrier for all
    /// prior updates and their resulting outbound sends.
    pub(super) async fn outbound_convergence(&mut self) -> crate::update::OutboundConvergence {
        // Healthy sessions have sent what was queued before the query.
        self.quiesce().await;
        let (reply, response) = oneshot::channel();
        self.tx
            .send(RibUpdate::QueryOutboundConvergence { reply })
            .await
            .unwrap();
        response.await.unwrap()
    }

    pub(super) async fn best_routes(&mut self) -> Vec<Route> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(RibUpdate::QueryBestRoutes {
                deadline: full_snapshot_query_deadline(),
                reply: reply_tx,
            })
            .await
            .unwrap();
        reply_rx.await.unwrap()
    }

    /// Round-trip a query on the primary channel: the run loop only
    /// handles it after every prior update (and its route chunks) has
    /// been fully processed, so all resulting outbound sends have
    /// happened by the time the reply arrives.
    pub(super) async fn quiesce(&mut self) {
        let _ = self.best_routes().await;
        for (peer, rx) in &mut self.outs {
            if self.prompt.contains(peer) {
                let unread = self.unread.entry(*peer).or_default();
                while let Ok(update) = rx.try_recv() {
                    unread.push_back(delivered(update));
                }
            }
        }
    }

    /// Quiesce, then require every peer to be outbound-clean, so a resync
    /// the caller made due by advancing the paused clock has run and sent
    /// its messages.
    ///
    /// The quiesce alone is not that barrier. When it and the due resync
    /// timer wake the actor together, `select!` can serve the quiesce first;
    /// if that handler outlasts the wall-clock flush budget, the actor yields
    /// before its due-timer check and this task resumes ahead of the resync.
    /// The actor runs the due resync as soon as it resumes, before it serves
    /// the dirty probes sent after the quiesce, so the probes observe it.
    async fn settle(&mut self) {
        self.quiesce().await;
        let peers: Vec<PeerId> = self.outs.keys().copied().collect();
        for peer in peers {
            let IpAddr::V4(peer) = peer.addr() else {
                continue;
            };
            assert!(
                !self.peer_outbound_dirty(peer).await,
                "{peer} is still outbound-dirty after its resync"
            );
        }
        self.assert_no_route_or_refresh_owed().await;
    }

    /// Private keys and refused refresh answers need retries without making
    /// the peer dirty, so cleanliness must check both kinds of debt.
    async fn assert_no_route_or_refresh_owed(&mut self) {
        let peers: Vec<PeerId> = self.outs.keys().copied().collect();
        for peer in peers {
            let owed = self.peer_outbound_owed(peer).await;
            assert!(
                owed.owed_pending.is_empty(),
                "{peer} is still owed route keys {:?}",
                owed.owed_pending
            );
            assert!(
                owed.refresh.is_empty(),
                "{peer} is still owed refresh answers for {:?}",
                owed.refresh
            );
        }
    }

    /// Advance past the selection-deferral deadline and return once the
    /// actor has released `family` and processed everything after it.
    ///
    /// One quiesce is not a release barrier. The run loop answers primary
    /// messages queued before it first sees the timer due ahead of the
    /// release (the timer's admission cutoff), and whether a quiesce lands
    /// in that window depends on where the wall-clock flush budget yielded.
    pub(super) async fn expire_selection_deferral(&mut self, by: Duration, family: (Afi, Safi)) {
        tokio::time::advance(by).await;
        // At most two probes precede the release: one the run loop takes
        // before its timer check, and one queued while it then yielded.
        for _ in 0..4 {
            let (reply, state) = oneshot::channel();
            self.tx
                .send(RibUpdate::QueryPeerOutboundState {
                    peer: peer_v4(A),
                    reply,
                })
                .await
                .unwrap();
            let released = !state
                .await
                .unwrap()
                .selection_deferral
                .iter()
                .any(|row| row.active && (row.afi, row.safi) == family);
            if released {
                self.quiesce().await;
                return;
            }
        }
        panic!("{family:?} selection deferral still held after its deadline");
    }

    /// Drain one pending message from a peer's channel (channel-fill
    /// scenarios). The message stays in the collected stream so folded
    /// comparisons and the VPN invariant checker see the whole history.
    pub(super) async fn drain_one(&mut self, peer: Ipv4Addr) -> OutboundRouteUpdate {
        let unread = self
            .unread
            .get_mut(&peer_v4(peer))
            .and_then(std::collections::VecDeque::pop_front);
        let update = match unread {
            Some(update) => update,
            None => self
                .outs
                .get_mut(&peer_v4(peer))
                .expect("peer registered")
                .recv()
                .await
                .map(delivered)
                .expect("message pending"),
        };
        self.collected
            .entry(peer_v4(peer))
            .or_default()
            .push(normalize(&update));
        update
    }

    /// The queued pre-failure update is still a normal admission. Only this
    /// named peer's subsequent targeted retry uses the recovery exception.
    pub(super) async fn drain_before_recovery(
        &mut self,
        peer: Ipv4Addr,
        path: RecoveryPath,
    ) -> OutboundRouteUpdate {
        let update = self.drain_one(peer).await;
        self.begin_recovery(peer, path);
        update
    }

    /// Record a named interval without changing admission or channel capacity.
    pub(super) fn begin_recovery(&mut self, peer: Ipv4Addr, path: RecoveryPath) {
        self.collected
            .entry(peer_v4(peer))
            .or_default()
            .push(NormMsg {
                recovery: Some(RecoveryBoundary::Begin(path)),
                ..Default::default()
            });
    }

    /// Record settlement after the schedule has drained its admitted updates.
    pub(super) fn close_recovery(&mut self, peer: Ipv4Addr) {
        self.collected
            .entry(peer_v4(peer))
            .or_default()
            .push(NormMsg {
                recovery: Some(RecoveryBoundary::End),
                ..Default::default()
            });
    }

    /// Close an explicitly scheduled retry after its actor barrier and retain
    /// all admitted messages before comparing the recovered state.
    pub(super) async fn end_recovery(&mut self, peer: Ipv4Addr) {
        self.settle().await;
        self.drain_collected();
        self.close_recovery(peer);
    }

    /// After a FIFO barrier, drain only one peer's currently available
    /// messages. Each update is normalized once and retained in the full
    /// collected history as well as returned to the operation-level oracle.
    pub(super) async fn drain_peer_available(&mut self, peer: Ipv4Addr) -> Vec<NormMsg> {
        self.quiesce().await;
        let peer = peer_v4(peer);
        let mut drained: Vec<NormMsg> = self
            .unread
            .remove(&peer)
            .into_iter()
            .flatten()
            .map(|update| normalize(&update))
            .collect();
        let rx = self.outs.get_mut(&peer).expect("peer registered");
        while let Ok(update) = rx.try_recv().map(delivered) {
            drained.push(normalize(&update));
        }
        self.collected
            .entry(peer)
            .or_default()
            .extend(drained.iter().cloned());
        drained
    }

    /// Drain every currently available message without waiting for a send.
    /// Fault schedules use this after a virtual-time retry because a correct
    /// no-op resync is also allowed to emit nothing.
    pub(super) fn drain_available(&mut self) {
        self.drain_collected();
    }

    /// Collect every message every peer has received so far, including
    /// those drained mid-scenario by `drain_one` and the invariant
    /// checker — the returned streams are the complete emission history.
    pub(super) async fn terminal_health(&mut self) -> (usize, usize, usize, usize, usize, usize) {
        self.quiesce().await;
        self.assert_no_route_or_refresh_owed().await;
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(RibUpdate::TestQueryOutboundHealth { reply: reply_tx })
            .await
            .unwrap();
        reply_rx.await.unwrap()
    }

    /// Actor-ordered dirty state for one peer, without changing its queue or
    /// route view. Fault schedules use this to mark only actual deferrals.
    pub(super) async fn peer_outbound_dirty(&mut self, peer: Ipv4Addr) -> bool {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(RibUpdate::TestQueryPeerOutboundDirty {
                peer: peer_v4(peer),
                reply: reply_tx,
            })
            .await
            .unwrap();
        reply_rx.await.unwrap()
    }

    async fn peer_outbound_owed(&mut self, peer: PeerId) -> crate::update::OutboundOwed {
        let (reply, owed) = oneshot::channel();
        self.tx
            .send(RibUpdate::TestQueryPeerOutboundOwed { peer, reply })
            .await
            .unwrap();
        owed.await.unwrap()
    }

    /// Queue deferral can retain private keys without a whole-peer resync.
    pub(super) async fn peer_outbound_deferred(&mut self, peer: Ipv4Addr) -> bool {
        let owed = self.peer_outbound_owed(peer_v4(peer)).await;
        owed.resync || !owed.owed_pending.is_empty()
    }

    pub(super) async fn finish(mut self) -> Streams {
        self.quiesce().await;
        self.drain_collected();
        for peer in self.outs.keys() {
            self.collected.entry(*peer).or_default();
        }
        drop(self.tx);
        self.handle.await.unwrap();
        // Validate every key removal even before a differential comparison.
        let _ = trace(&self.collected);
        self.collected
    }
}

const A: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
const B: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
const C: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 3);
const D: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 4);
const E: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 5);
const F: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 6);

pub(super) fn dataset_prefix_data(
    prefix: Prefix,
    permit: bool,
) -> rustbgpd_policy::datasets::DatasetData {
    use rustbgpd_policy::datasets::DatasetData;
    use rustbgpd_policy::sets::{PrefixSet, PrefixSetEntry};
    DatasetData::Prefix(PrefixSet::new(permit.then_some(PrefixSetEntry {
        prefix,
        ge: None,
        le: None,
    })))
}

pub(super) fn dataset_prefix_policy(
    prefix: Prefix,
    permit: bool,
) -> (Arc<rustbgpd_policy::datasets::DatasetHandle>, PolicyChain) {
    use rustbgpd_policy::datasets::{DatasetBindings, DatasetHandle, DatasetKind};
    use rustbgpd_policy::rpol::RpolFile;
    use rustbgpd_policy::sets::SetStore;
    let handle = Arc::new(DatasetHandle::new(
        "allowed",
        DatasetKind::Prefix,
        dataset_prefix_data(prefix, permit),
    ));
    let mut bindings = DatasetBindings::new();
    bindings.insert(Arc::clone(&handle));
    let compiled = RpolFile::parse(
        "dataset prefix-set allowed\npolicy p { term t { if route.prefix in allowed { accept } reject } }",
    )
    .expect("dataset policy parses")
    .compile_policy_bound("p", &[], &mut SetStore::new(), &bindings)
    .expect("policy compiles")
    .expect("dataset binding is complete");
    let chain = PolicyChain::from_named(vec![rustbgpd_policy::NamedPolicy::from_rpol(
        "p".to_string(),
        Arc::new(compiled),
    )]);
    (handle, chain)
}

async fn check_dataset_export_refresh(per_client_best: bool) {
    let prefix = Prefix::V4(pfx(1, 0));
    for force_ungrouped in [true, false] {
        for initially_permitted in [true, false] {
            let (handle, chain) = dataset_prefix_policy(prefix, initially_permitted);
            let mut oracle = Oracle::spawn(force_ungrouped, None);
            oracle.peer_up(A, true, false, None, 64).await;
            for peer in [B, C] {
                oracle
                    .peer_up_families_generation_with_features(
                        peer,
                        SESSION,
                        true,
                        false,
                        Some(chain.clone()),
                        64,
                        ipv4_sendable(),
                        OraclePeerFeatures {
                            per_client_best,
                            ..OraclePeerFeatures::default()
                        },
                    )
                    .await;
            }
            oracle
                .peer_up(
                    D,
                    true,
                    false,
                    Some(permit_all_with(RouteModifications::default())),
                    64,
                )
                .await;
            let group = oracle.group_label(B).await;
            assert_eq!(group.starts_with("group:"), !force_ungrouped);
            assert_eq!(group, oracle.group_label(C).await);
            oracle
                .routes(A, vec![ibgp_route(pfx(1, 0), A, 100, vec![])], vec![])
                .await;
            if per_client_best {
                // B must receive A's runner-up while C receives B's best.
                oracle
                    .routes(B, vec![ibgp_route(pfx(1, 0), B, 200, vec![])], vec![])
                    .await;
            }
            oracle.drain_available();
            let initial = fold(&oracle.collected);
            for peer in [B, C] {
                assert_eq!(
                    initial[&peer_v4(peer)].contains_key(&(prefix, 0)),
                    initially_permitted
                );
            }
            let bystander = oracle.collected[&peer_v4(D)].clone();
            let bystander_evals = oracle.export_policy_evals_for(D).await;
            let prior_evals = oracle.export_policy_evals_for(B).await;

            assert_eq!(
                handle.refresh(dataset_prefix_data(prefix, !initially_permitted)),
                Some(2)
            );
            let (reply, result) = oneshot::channel();
            oracle
                .tx
                .send(RibUpdate::ReevaluatePeerExportPolicies {
                    peers: vec![peer_v4(B), peer_v4(C)],
                    swaps: None,
                    reply,
                })
                .await
                .unwrap();
            result.await.unwrap().unwrap();
            let next_evals = oracle.export_policy_evals_for(B).await;
            assert!(
                next_evals > prior_evals,
                "installed counter instance must keep advancing"
            );
            if !force_ungrouped {
                assert_eq!(
                    next_evals - prior_evals,
                    if per_client_best { 2 } else { 1 },
                    "shared group must be evaluated once, not once per member"
                );
            }
            assert_eq!(oracle.export_policy_evals_for(D).await, bystander_evals);
            let streams = oracle.finish().await;
            assert_eq!(
                streams[&peer_v4(D)],
                bystander,
                "unrelated group was re-emitted"
            );
            let final_state = fold(&streams);
            for peer in [B, C] {
                let advertised = final_state[&peer_v4(peer)].contains_key(&(prefix, 0));
                assert_eq!(
                    advertised, !initially_permitted,
                    "stale dataset verdict: ungrouped={force_ungrouped} pcb={per_client_best} initial={initially_permitted} peer={peer}"
                );
            }
        }
    }
}

#[tokio::test]
async fn dataset_content_refresh_rechecks_grouped_export_verdicts() {
    check_dataset_export_refresh(false).await;
}

#[tokio::test]
async fn dataset_content_refresh_rechecks_per_client_best_export_verdicts() {
    check_dataset_export_refresh(true).await;
}

/// LAN-2512: a target not registered in the RIB (a deferred `PeerUp`, or a
/// session already down) has nothing staged to re-evaluate. It no longer
/// rejects the batch; the registered target is still re-evaluated.
#[tokio::test]
async fn dataset_content_refresh_skips_missing_target() {
    let prefix = Prefix::V4(pfx(1, 0));
    let (handle, chain) = dataset_prefix_policy(prefix, true);
    let mut oracle = Oracle::spawn(false, None);
    oracle.peer_up(A, true, false, None, 64).await;
    oracle.peer_up(B, true, false, Some(chain), 64).await;
    oracle
        .routes(A, vec![ibgp_route(pfx(1, 0), A, 100, vec![])], vec![])
        .await;
    oracle.drain_available();
    let before = oracle.collected[&peer_v4(B)].clone();
    let evals = oracle.export_policy_evals_for(B).await;
    handle.refresh(dataset_prefix_data(prefix, false)).unwrap();
    let (reply, result) = oneshot::channel();
    oracle
        .tx
        .send(RibUpdate::ReevaluatePeerExportPolicies {
            peers: vec![peer_v4(B), peer_v4(F)],
            swaps: None,
            reply,
        })
        .await
        .unwrap();
    assert_eq!(result.await.unwrap(), Ok(()));
    assert!(oracle.export_policy_evals_for(B).await > evals);
    let streams = oracle.finish().await;
    assert_ne!(
        streams[&peer_v4(B)],
        before,
        "the registered target's now-denied route is withdrawn"
    );
}

#[tokio::test]
async fn dataset_content_refresh_rechecks_grouped_vpn_export_verdicts() {
    let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 210, 1, 0), 24));
    for initially_permitted in [true, false] {
        let (handle, chain) = dataset_prefix_policy(prefix, initially_permitted);
        let mut oracle = Oracle::spawn(false, Some(Ipv4Addr::new(192, 0, 2, 1)));
        oracle
            .peer_up_families(A, false, true, None, 64, vpn_sendable())
            .await;
        for peer in [B, C] {
            oracle
                .peer_up_families(peer, false, true, Some(chain.clone()), 64, vpn_sendable())
                .await;
        }
        assert!(oracle.group_label(B).await.starts_with("group:"));
        assert_eq!(oracle.group_label(B).await, oracle.group_label(C).await);
        oracle
            .vpn_routes(A, vec![vpn_route(vpn_nlri(1, 100), A, 100, vec![])], vec![])
            .await;
        oracle.drain_available();
        let initial = fold_vpn(&oracle.collected);
        for peer in [B, C] {
            assert_eq!(!initial[&peer_v4(peer)].is_empty(), initially_permitted);
        }
        handle
            .refresh(dataset_prefix_data(prefix, !initially_permitted))
            .unwrap();
        let (reply, result) = oneshot::channel();
        oracle
            .tx
            .send(RibUpdate::ReevaluatePeerExportPolicies {
                peers: vec![peer_v4(B), peer_v4(C)],
                swaps: None,
                reply,
            })
            .await
            .unwrap();
        result.await.unwrap().unwrap();
        let final_state = fold_vpn(&oracle.finish().await);
        for peer in [B, C] {
            assert_eq!(final_state[&peer_v4(peer)].is_empty(), initially_permitted);
        }
    }
}

/// Contents of the three datasets the swap oracle's export chain reads.
#[derive(Clone)]
struct SwapData {
    allowed: Vec<rustbgpd_policy::sets::PrefixSetEntry>,
    blocked: Vec<u32>,
    tagged: Vec<u32>,
}

impl SwapData {
    fn handles(&self) -> [Arc<rustbgpd_policy::datasets::DatasetHandle>; 3] {
        use rustbgpd_policy::datasets::{DatasetHandle, DatasetKind};
        let [allowed, blocked, tagged] = self.data();
        [
            Arc::new(DatasetHandle::new("allowed", DatasetKind::Prefix, allowed)),
            Arc::new(DatasetHandle::new("blocked", DatasetKind::Asn, blocked)),
            Arc::new(DatasetHandle::new("tagged", DatasetKind::Community, tagged)),
        ]
    }

    fn data(&self) -> [rustbgpd_policy::datasets::DatasetData; 3] {
        use rustbgpd_policy::datasets::DatasetData;
        use rustbgpd_policy::sets::{AsnSet, CommunitySet, PrefixSet};
        [
            DatasetData::Prefix(PrefixSet::new(self.allowed.iter().copied())),
            DatasetData::Asn(AsnSet::new(self.blocked.iter().copied())),
            DatasetData::Community(CommunitySet::new(
                self.tagged
                    .iter()
                    .map(|&value| CommunityMatch::Standard { value }),
            )),
        ]
    }
}

fn swap_entry(prefix: Ipv4Prefix, le: Option<u8>) -> rustbgpd_policy::sets::PrefixSetEntry {
    rustbgpd_policy::sets::PrefixSetEntry {
        prefix: Prefix::V4(prefix),
        ge: None,
        le,
    }
}

/// Every oracle route: 10.200.0.0/16 up to /24.
fn swap_all() -> Vec<rustbgpd_policy::sets::PrefixSetEntry> {
    vec![swap_entry(
        Ipv4Prefix::new(Ipv4Addr::new(10, 200, 0, 0), 16),
        Some(24),
    )]
}

fn swap_some(indexes: &[u8]) -> Vec<rustbgpd_policy::sets::PrefixSetEntry> {
    indexes
        .iter()
        .map(|&n| swap_entry(pfx(n, 0), None))
        .collect()
}

fn swap_chain(handles: &[Arc<rustbgpd_policy::datasets::DatasetHandle>; 3]) -> PolicyChain {
    use rustbgpd_policy::datasets::DatasetBindings;
    use rustbgpd_policy::rpol::RpolFile;
    use rustbgpd_policy::sets::SetStore;
    let mut bindings = DatasetBindings::new();
    for handle in handles {
        bindings.insert(Arc::clone(handle));
    }
    let compiled = RpolFile::parse(
        "dataset prefix-set allowed\ndataset asn-set blocked\ndataset community-set tagged\n\
         policy p { term t { if (route.prefix in allowed || route.communities in tagged) \
         && !(route.origin-as in blocked) { accept } reject } }",
    )
    .expect("dataset policy parses")
    .compile_policy_bound("p", &[], &mut SetStore::new(), &bindings)
    .expect("policy compiles")
    .expect("dataset binding is complete");
    PolicyChain::from_named(vec![rustbgpd_policy::NamedPolicy::from_rpol(
        "p".to_string(),
        Arc::new(compiled),
    )])
}

/// A route with `origin` as its `AS_PATH` origin (none: empty path).
fn swap_route(
    n: u8,
    src: Ipv4Addr,
    local_pref: u32,
    origin: Option<u32>,
    community: bool,
) -> Route {
    let mut route = ibgp_route(pfx(n, 0), src, local_pref, vec![]);
    let mut attributes = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: origin
                .map(|origin| vec![AsPathSegment::AsSequence(vec![65100, origin])])
                .unwrap_or_default(),
        }),
        PathAttribute::LocalPref(local_pref),
    ];
    if community {
        attributes.push(PathAttribute::Communities(vec![0xFDE8_0007]));
    }
    route.attributes = AttrSet::new(attributes);
    route
}

#[derive(Clone, Copy, Debug)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent oracle dimensions, each a receiver feature"
)]
struct SwapMode {
    ungrouped: bool,
    per_client_best: bool,
    add_path: bool,
    /// C's channel is full when the re-evaluation arrives, so C owes exports.
    jam: bool,
    /// C alone handles RFC 7947 control communities, and p8 asks not to be
    /// announced to its AS: grouped members whose outputs differ.
    rs_control: bool,
}

/// The test hook's full pass: per member, or once per group.
fn full_pass(member: bool) -> FullPassPath {
    if member {
        FullPassPath::Member
    } else {
        FullPassPath::Group
    }
}

/// Which re-evaluation the swap oracle sends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reeval {
    /// With the swaps: the bounded path when it can be proved.
    Bounded,
    /// Without the swaps: the group-level full pass.
    Group,
    /// Without the swaps, forced onto the per-member full resync.
    Member,
}

/// Run the oracle topology. `next` swaps every dataset to that content
/// after the initial exchange and re-evaluates B and C, sending the swaps
/// when `with_swaps`; `None` starts from `initial` and never swaps (the
/// reference). Returns the final advertised state and B's export
/// evaluations during the re-evaluation command.
#[expect(
    clippy::too_many_lines,
    reason = "one oracle topology: sessions, routes, swap and recovery in order"
)]
async fn run_swap_case(
    initial: &SwapData,
    next: Option<&SwapData>,
    mode: SwapMode,
    reeval: Reeval,
) -> (FoldedState, u64) {
    let handles = initial.handles();
    let chain = swap_chain(&handles);
    let mut oracle = Oracle::spawn_configured(mode.ungrouped, None, |manager| {
        manager.full_pass_path = full_pass(reeval == Reeval::Member);
    });
    oracle.peer_up(A, true, false, None, 64).await;
    oracle.peer_up(E, true, false, None, 64).await;
    if mode.rs_control {
        oracle.set_rs_control(C, 65000).await;
    }
    for (peer, capacity) in [(B, 64), (C, if mode.jam { 1 } else { 64 })] {
        oracle
            .peer_up_families_generation_with_features(
                peer,
                SESSION,
                true,
                false,
                Some(chain.clone()),
                capacity,
                ipv4_sendable(),
                OraclePeerFeatures {
                    per_client_best: mode.per_client_best,
                    add_path_send_max: if mode.add_path { 4 } else { 0 },
                    ..OraclePeerFeatures::default()
                },
            )
            .await;
    }
    oracle
        .peer_up(
            D,
            true,
            false,
            Some(permit_all_with(RouteModifications::default())),
            64,
        )
        .await;
    if mode.jam {
        let eor = oracle.drain_one(C).await;
        assert!(eor.announce.is_empty());
    }
    let origins = [
        Some(64501),
        Some(64502),
        Some(64503),
        None,
        Some(64501),
        Some(64502),
        Some(64503),
        Some(64504),
    ];
    let mut from_a: Vec<_> = (1..=8)
        .zip(origins)
        .map(|(n, origin)| swap_route(n, A, 200, origin, n == 7))
        .collect();
    if mode.rs_control {
        // `0:65010`: not to the oracle's eBGP receivers' AS.
        let mut attributes: Vec<PathAttribute> = from_a[7].attributes.to_vec();
        attributes.push(PathAttribute::Communities(vec![65010]));
        from_a[7].attributes = AttrSet::new(attributes);
    }
    oracle.routes(A, from_a, vec![]).await;
    // Runner-up candidates with other origins: per-client-best and Add-Path
    // receivers read them, so an origin swap must reach non-best paths.
    oracle
        .routes(
            E,
            vec![
                swap_route(5, E, 100, Some(64509), false),
                swap_route(6, E, 100, Some(64501), false),
            ],
            vec![],
        )
        .await;
    if !mode.jam {
        oracle.drain_available();
    }
    let mut evals = 0;
    if let Some(next) = next {
        let mut swaps = Vec::new();
        for (handle, data) in handles.iter().zip(next.data()) {
            let prior = handle.pin();
            if handle.refresh(data).is_some() {
                swaps.push(crate::update::DatasetSwap {
                    handle: Arc::clone(handle),
                    prior,
                });
            }
        }
        let before = oracle.export_policy_evals_for(B).await;
        let bystander = oracle.export_policy_evals_for(D).await;
        let (reply, result) = oneshot::channel();
        oracle
            .tx
            .send(RibUpdate::ReevaluatePeerExportPolicies {
                peers: vec![peer_v4(B), peer_v4(C)],
                swaps: (reeval == Reeval::Bounded).then_some(swaps),
                reply,
            })
            .await
            .unwrap();
        result.await.unwrap().unwrap();
        evals = oracle.export_policy_evals_for(B).await - before;
        assert_eq!(
            oracle.export_policy_evals_for(D).await,
            bystander,
            "bystander re-evaluated"
        );
    }
    if mode.jam {
        oracle
            .drain_before_recovery(C, RecoveryPath::QueueDeferral)
            .await;
        tokio::time::advance(Duration::from_secs(2)).await;
        oracle.quiesce().await;
        oracle.end_recovery(C).await;
    }
    (fold(&oracle.finish().await), evals)
}

/// How the re-evaluation must have run for a swap.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SwapPath {
    /// Bounded, and fewer evaluations than the full pass.
    Narrow,
    /// Bounded, and no route affected: nothing evaluated.
    Empty,
    /// Bounded, every route affected.
    Every,
    /// Not boundable: the full pass ran.
    Full,
}

/// Each receiver's paths per prefix with their path IDs, or, when
/// `drop_path_ids`, as a sorted list of the paths alone.
fn paths_by_prefix(
    state: &FoldedState,
    drop_path_ids: bool,
) -> BTreeMap<PeerId, BTreeMap<Prefix, Vec<String>>> {
    state
        .iter()
        .map(|(peer, table)| {
            let mut prefixes = BTreeMap::<Prefix, Vec<String>>::new();
            for ((prefix, path_id), entry) in table {
                let path_id = if drop_path_ids { None } else { Some(path_id) };
                prefixes
                    .entry(*prefix)
                    .or_default()
                    .push(format!("{path_id:?} {entry:?}"));
            }
            for paths in prefixes.values_mut() {
                paths.sort();
            }
            (*peer, prefixes)
        })
        .collect()
}

#[expect(
    clippy::too_many_lines,
    reason = "the swap case table reads best as one list"
)]
async fn check_swap_cases(mode: SwapMode) {
    let base = SwapData {
        allowed: swap_some(&[1, 2]),
        blocked: vec![],
        tagged: vec![],
    };
    let cases = [
        (
            "prefix add",
            base.clone(),
            SwapData {
                allowed: swap_some(&[1, 2, 3, 5]),
                ..base.clone()
            },
            SwapPath::Narrow,
        ),
        (
            "prefix remove",
            SwapData {
                allowed: swap_some(&[1, 2, 3, 4, 5, 6, 7, 8]),
                ..base.clone()
            },
            base.clone(),
            SwapPath::Narrow,
        ),
        (
            "origin add and remove",
            SwapData {
                allowed: swap_all(),
                blocked: vec![64501],
                tagged: vec![],
            },
            SwapData {
                allowed: swap_all(),
                blocked: vec![64502, 64509],
                tagged: vec![],
            },
            SwapPath::Narrow,
        ),
        (
            // p6's best (64502) stays blocked; only its runner-up from E
            // (64501) changes verdict.
            "runner-up origin",
            SwapData {
                allowed: swap_all(),
                blocked: vec![64502],
                tagged: vec![],
            },
            SwapData {
                allowed: swap_all(),
                blocked: vec![64502, 64501],
                tagged: vec![],
            },
            SwapPath::Narrow,
        ),
        (
            "prefix and origin together",
            base.clone(),
            SwapData {
                allowed: swap_some(&[2, 4, 6]),
                blocked: vec![64504, 64502],
                tagged: vec![],
            },
            SwapPath::Narrow,
        ),
        (
            "no route affected",
            base.clone(),
            SwapData {
                allowed: {
                    let mut allowed = swap_some(&[1, 2]);
                    allowed.push(swap_entry(
                        Ipv4Prefix::new(Ipv4Addr::new(10, 99, 0, 0), 24),
                        None,
                    ));
                    allowed
                },
                blocked: vec![64999],
                tagged: vec![],
            },
            SwapPath::Empty,
        ),
        (
            "every route affected",
            SwapData {
                allowed: vec![],
                ..base.clone()
            },
            SwapData {
                allowed: swap_all(),
                ..base.clone()
            },
            SwapPath::Every,
        ),
        (
            "community set",
            base.clone(),
            SwapData {
                tagged: vec![0xFDE8_0007],
                ..base.clone()
            },
            SwapPath::Full,
        ),
    ];
    let mut diverged = false;
    for (name, initial, next, path) in cases {
        let (bounded, bounded_evals) =
            run_swap_case(&initial, Some(&next), mode, Reeval::Bounded).await;
        let (full, full_evals) = run_swap_case(&initial, Some(&next), mode, Reeval::Group).await;
        let (member, _) = run_swap_case(&initial, Some(&next), mode, Reeval::Member).await;
        let (reference, _) = run_swap_case(&next, None, mode, Reeval::Group).await;
        assert_eq!(
            bounded, full,
            "{name} {mode:?}: bounded and full re-evaluation differ"
        );
        assert_eq!(
            full, member,
            "{name} {mode:?}: group-level full pass differs from per-member resync"
        );
        // Add-Path path IDs are opaque and kept while a path is sent, so a
        // fresh run may number the same paths differently.
        assert_eq!(
            paths_by_prefix(&member, mode.add_path),
            paths_by_prefix(&reference, mode.add_path),
            "{name} {mode:?}: full re-evaluation is not exact"
        );
        if mode.rs_control {
            let p8 = (Prefix::V4(pfx(8, 0)), 0);
            assert!(!reference[&peer_v4(C)].contains_key(&p8), "{name}");
            diverged |= reference[&peer_v4(B)].contains_key(&p8);
        }
        if mode.jam {
            continue;
        }
        match path {
            SwapPath::Narrow => assert!(
                bounded_evals < full_evals,
                "{name} {mode:?}: {bounded_evals} bounded vs {full_evals} full evaluations"
            ),
            SwapPath::Empty => assert_eq!(bounded_evals, 0, "{name} {mode:?}"),
            SwapPath::Every => assert!(bounded_evals > 0, "{name} {mode:?}"),
            SwapPath::Full => assert_eq!(bounded_evals, full_evals, "{name} {mode:?}"),
        }
    }
    assert_eq!(
        diverged, mode.rs_control,
        "{mode:?}: an rs-control case must give B a route C does not get"
    );
}

/// Re-evaluating only the routes a dataset swap affects leaves every
/// receiver with exactly the Adj-RIB-Out the full pass produces, which is
/// in turn the state of a run that started with the new contents.
#[tokio::test]
async fn dataset_swap_bounded_reevaluation_matches_full_pass() {
    for (ungrouped, per_client_best, add_path, rs_control) in [
        (false, false, false, false),
        (true, false, false, false),
        (false, true, false, false),
        (true, true, false, false),
        (true, false, true, false),
        (false, false, false, true),
        (true, false, false, true),
    ] {
        check_swap_cases(SwapMode {
            ungrouped,
            per_client_best,
            add_path,
            jam: false,
            rs_control,
        })
        .await;
    }
}

/// A member whose channel is full when the swap arrives recovers to the
/// same state on both paths.
#[tokio::test]
async fn dataset_swap_bounded_reevaluation_matches_full_pass_with_dirty_member() {
    tokio::time::pause();
    for ungrouped in [false, true] {
        check_swap_cases(SwapMode {
            ungrouped,
            per_client_best: false,
            add_path: false,
            jam: true,
            rs_control: false,
        })
        .await;
    }
}

/// An unbounded swap (a community-set probe) re-evaluates each update group
/// once: every member receives the same changed-route payload and encode
/// cell instead of re-sending its whole table. The per-member resync is the
/// control, so the assertions are shown to distinguish the two paths.
#[tokio::test]
async fn dataset_full_pass_shares_one_group_payload() {
    for member_path in [false, true] {
        let initial = SwapData {
            allowed: swap_some(&[1, 2]),
            blocked: vec![],
            tagged: vec![],
        };
        let handles = initial.handles();
        let chain = swap_chain(&handles);
        let mut oracle = Oracle::spawn_configured(false, None, |manager| {
            manager.full_pass_path = full_pass(member_path);
        });
        oracle.peer_up(A, true, false, None, 64).await;
        for peer in [B, C, F] {
            oracle
                .peer_up(peer, true, false, Some(chain.clone()), 64)
                .await;
        }
        let routes = (1..=8)
            .map(|n| swap_route(n, A, 200, Some(64500 + u32::from(n)), n == 7))
            .collect();
        oracle.routes(A, routes, vec![]).await;
        oracle.drain_available();
        let tagged = &handles[2];
        let prior = tagged.pin();
        tagged
            .refresh(
                SwapData {
                    tagged: vec![0xFDE8_0007],
                    ..initial
                }
                .data()[2]
                    .clone(),
            )
            .unwrap();
        let (reply, result) = oneshot::channel();
        oracle
            .tx
            .send(RibUpdate::ReevaluatePeerExportPolicies {
                peers: vec![peer_v4(B)],
                swaps: Some(vec![crate::update::DatasetSwap {
                    handle: Arc::clone(tagged),
                    prior,
                }]),
                reply,
            })
            .await
            .unwrap();
        result.await.unwrap().unwrap();
        let mut updates = Vec::new();
        for peer in [B, C, F] {
            let update = tokio::time::timeout(Duration::from_secs(10), oracle.drain_one(peer))
                .await
                .unwrap_or_else(|_| panic!("{peer} received no re-evaluation"));
            updates.push(update);
        }
        let announced = |update: &OutboundRouteUpdate| {
            update
                .announce
                .iter()
                .map(|route| route.prefix)
                .collect::<BTreeSet<_>>()
        };
        if member_path {
            for update in &updates {
                assert_eq!(announced(update).len(), 3, "the resync re-sends the table");
                assert!(update.shared_group_encode.is_none());
            }
        } else {
            let first = &updates[0];
            assert_eq!(announced(first), BTreeSet::from([Prefix::V4(pfx(7, 0))]));
            let encode = first
                .shared_group_encode
                .as_ref()
                .expect("one group encode");
            for update in &updates[1..] {
                assert!(Arc::ptr_eq(&update.announce, &first.announce));
                assert!(Arc::ptr_eq(
                    update
                        .shared_group_encode
                        .as_ref()
                        .expect("one group encode"),
                    encode
                ));
            }
        }
        let folded = fold(&oracle.finish().await);
        for peer in [B, C, F] {
            let advertised: BTreeSet<_> = folded[&peer_v4(peer)].keys().copied().collect();
            assert_eq!(
                advertised,
                [1, 2, 7]
                    .into_iter()
                    .map(|n| (Prefix::V4(pfx(n, 0)), 0))
                    .collect(),
                "{peer} member_path={member_path}"
            );
        }
    }
}

/// Contents of the datasets the VPN swap oracle's export chain reads.
#[derive(Clone)]
struct VpnSwapData {
    allowed: Vec<rustbgpd_policy::sets::PrefixSetEntry>,
    blocked: Vec<u32>,
    marked: Vec<u32>,
    tagged: Vec<u32>,
}

impl VpnSwapData {
    fn base() -> Self {
        Self {
            allowed: vpn_swap_allowed(&[1, 2], &[1]),
            blocked: vec![],
            marked: vec![],
            tagged: vec![],
        }
    }

    fn handles(&self) -> [Arc<rustbgpd_policy::datasets::DatasetHandle>; 4] {
        use rustbgpd_policy::datasets::{DatasetHandle, DatasetKind};
        let [allowed, blocked, marked, tagged] = self.data();
        [
            Arc::new(DatasetHandle::new("allowed", DatasetKind::Prefix, allowed)),
            Arc::new(DatasetHandle::new("blocked", DatasetKind::Asn, blocked)),
            Arc::new(DatasetHandle::new("marked", DatasetKind::Asn, marked)),
            Arc::new(DatasetHandle::new("tagged", DatasetKind::Community, tagged)),
        ]
    }

    fn data(&self) -> [rustbgpd_policy::datasets::DatasetData; 4] {
        use rustbgpd_policy::datasets::DatasetData;
        use rustbgpd_policy::sets::{AsnSet, CommunitySet, PrefixSet};
        [
            DatasetData::Prefix(PrefixSet::new(self.allowed.iter().copied())),
            DatasetData::Asn(AsnSet::new(self.blocked.iter().copied())),
            DatasetData::Asn(AsnSet::new(self.marked.iter().copied())),
            DatasetData::Community(CommunitySet::new(
                self.tagged
                    .iter()
                    .map(|&value| CommunityMatch::Standard { value }),
            )),
        ]
    }
}

fn vpn6_inner(n: u8) -> Ipv6Prefix {
    Ipv6Prefix::new(
        Ipv6Addr::new(0x2001, 0xdb8, u16::from(n), 0, 0, 0, 0, 0),
        48,
    )
}

/// A `VPNv6` NLRI fixture: RD 65000:(100 + n), inner `2001:db8:n::/48`.
fn vpn6_nlri(n: u8) -> VpnNlri {
    VpnNlri {
        labels: vec![MplsLabelEntry::try_new(600 + u32::from(n), 0, true).unwrap()],
        route_distinguisher: RouteDistinguisher([0, 0, 0xFD, 0xE8, 0, 0, 0, 100 + n]),
        prefix: VpnPrefix::v6(vpn6_inner(n).addr, 48).unwrap(),
    }
}

/// Inner prefixes `v4` (`10.210.n.0/24`) and `v6` (`2001:db8:n::/48`), plus
/// the matching unicast `10.200.n.0/24` for each `v4` entry.
fn vpn_swap_allowed(v4: &[u8], v6: &[u8]) -> Vec<rustbgpd_policy::sets::PrefixSetEntry> {
    let entry = |prefix| rustbgpd_policy::sets::PrefixSetEntry {
        prefix,
        ge: None,
        le: None,
    };
    v4.iter()
        .flat_map(|&n| {
            [
                entry(Prefix::V4(Ipv4Prefix::new(
                    Ipv4Addr::new(10, 210, n, 0),
                    24,
                ))),
                entry(Prefix::V4(pfx(n, 0))),
            ]
        })
        .chain(v6.iter().map(|&n| entry(Prefix::V6(vpn6_inner(n)))))
        .collect()
}

/// Every oracle VPN and unicast route.
fn vpn_swap_allowed_all() -> Vec<rustbgpd_policy::sets::PrefixSetEntry> {
    vpn_swap_allowed(&[1, 2, 3, 4, 5, 6, 7, 8], &[1, 2, 3, 4])
}

/// Accept/reject flips through `allowed` and `blocked`; an attribute
/// change through `marked`; `tagged` is a community probe, which no route
/// key bounds.
fn vpn_swap_chain(handles: &[Arc<rustbgpd_policy::datasets::DatasetHandle>; 4]) -> PolicyChain {
    use rustbgpd_policy::datasets::DatasetBindings;
    use rustbgpd_policy::rpol::RpolFile;
    use rustbgpd_policy::sets::SetStore;
    let mut bindings = DatasetBindings::new();
    for handle in handles {
        bindings.insert(Arc::clone(handle));
    }
    let compiled = RpolFile::parse(
        "dataset prefix-set allowed\ndataset asn-set blocked\ndataset asn-set marked\n\
         dataset community-set tagged\n\
         policy p {\n\
             term deny { if route.origin-as in blocked { reject } }\n\
             term tag { if route.communities in tagged { add community 65400:3000; accept } }\n\
             term mark { if route.prefix in allowed && route.origin-as in marked {\n\
                 add community 65400:2000; accept } }\n\
             term pass { if route.prefix in allowed { add community 65400:1000; accept } reject }\n\
         }",
    )
    .expect("dataset policy parses")
    .compile_policy_bound("p", &[], &mut SetStore::new(), &bindings)
    .expect("policy compiles")
    .expect("dataset binding is complete");
    PolicyChain::from_named(vec![rustbgpd_policy::NamedPolicy::from_rpol(
        "p".to_string(),
        Arc::new(compiled),
    )])
}

fn vpn_swap_attributes(local_pref: u32, origin: Option<u32>, community: bool) -> Arc<AttrSet> {
    let mut attributes = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: origin
                .map(|origin| vec![AsPathSegment::AsSequence(vec![65100, origin])])
                .unwrap_or_default(),
        }),
        PathAttribute::LocalPref(local_pref),
    ];
    if community {
        attributes.push(PathAttribute::Communities(vec![0xFDE8_0007]));
    }
    AttrSet::new(attributes)
}

fn vpn_swap_route(
    nlri: VpnNlri,
    src: Ipv4Addr,
    local_pref: u32,
    origin: Option<u32>,
    community: bool,
) -> VpnRibRoute {
    let mut route = vpn_route(nlri, src, local_pref, vec![]);
    route.attributes = vpn_swap_attributes(local_pref, origin, community);
    route
}

/// Final advertised VPN state per peer, keyed by identity and path ID.
type FoldedVpnPaths =
    BTreeMap<PeerId, BTreeMap<(String, u32), (String, IpAddr, IpAddr, Vec<PathAttribute>)>>;

fn fold_vpn_paths(streams: &Streams) -> FoldedVpnPaths {
    let mut state = FoldedVpnPaths::new();
    for (peer, msgs) in streams {
        let table = state.entry(*peer).or_default();
        for msg in msgs {
            if msg.session_start.is_some() {
                table.clear();
            }
            for (key, path, _) in &msg.vpn_withdraw {
                assert!(
                    table.remove(&(key.clone(), *path)).is_some(),
                    "spurious VPN withdrawal for {peer}: {key} path {path}"
                );
            }
            for (key, nlri, nh, src, attrs, _, path) in &msg.vpn_announce {
                table.insert(
                    (key.clone(), *path),
                    (nlri.clone(), *nh, (*src).addr(), attrs.clone()),
                );
            }
        }
    }
    state
}

#[derive(Clone, Copy, Debug)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent oracle dimensions, each a receiver feature"
)]
struct VpnSwapMode {
    ungrouped: bool,
    add_path: bool,
    /// C's channel is full when the re-evaluation arrives, so C owes exports.
    jam: bool,
    /// B and C negotiate RT-Constrain, whose export the bound does not cover.
    rtc: bool,
    /// `VPNv4` selection is held for a waiter that never arrives until the
    /// deferral timer releases it, after the swap.
    deferred: bool,
}

/// The VPN counterpart of [`run_swap_case`]: a mixed `VPNv4`/`VPNv6` table
/// (plus unicast) reflected to B and C, which share the dataset chain.
#[expect(
    clippy::too_many_lines,
    reason = "one oracle topology: sessions, routes, swap and recovery in order"
)]
async fn run_vpn_swap_case(
    initial: &VpnSwapData,
    next: Option<&VpnSwapData>,
    mode: VpnSwapMode,
    reeval: Reeval,
) -> (FoldedState, FoldedVpnPaths, u64) {
    let handles = initial.handles();
    let chain = vpn_swap_chain(&handles);
    let mut sendable = vec![
        (Afi::Ipv4, Safi::Unicast),
        (Afi::Ipv4, Safi::MplsVpn),
        (Afi::Ipv6, Safi::MplsVpn),
    ];
    let source_sendable = sendable.clone();
    if mode.rtc {
        sendable.push((Afi::Ipv4, Safi::RtConstrain));
    }
    let mut oracle = Oracle::spawn_configured(
        mode.ungrouped,
        Some(Ipv4Addr::new(192, 0, 2, 1)),
        |manager| {
            manager.full_pass_path = full_pass(reeval == Reeval::Member);
            if mode.deferred {
                manager.selection_deferral =
                    super::super::selection_deferral::SelectionDeferral::new(
                        crate::SelectionDeferralConfig {
                            timeout: Duration::from_secs(30),
                            waiters: vec![crate::SelectionDeferralWaiterConfig {
                                peer: peer_v4(F).into(),
                                families: vec![(Afi::Ipv4, Safi::MplsVpn)],
                            }],
                        },
                        &manager.metrics,
                    );
                super::arm_selection_waiter(manager, peer_v4(F), &[(Afi::Ipv4, Safi::MplsVpn)]);
            }
        },
    );
    for source in [A, E] {
        oracle
            .peer_up_families(source, false, true, None, 64, source_sendable.clone())
            .await;
    }
    for (peer, capacity) in [(B, 64), (C, if mode.jam { 1 } else { 64 })] {
        oracle
            .peer_up_families_generation_with_features(
                peer,
                SESSION,
                false,
                true,
                Some(chain.clone()),
                capacity,
                sendable.clone(),
                OraclePeerFeatures {
                    add_path_send_max: if mode.add_path { 4 } else { 0 },
                    add_path_vpn: mode.add_path,
                    ..OraclePeerFeatures::default()
                },
            )
            .await;
    }
    oracle
        .peer_up_families(
            D,
            false,
            true,
            Some(permit_all_with(RouteModifications::default())),
            64,
            source_sendable.clone(),
        )
        .await;
    if mode.jam {
        let eor = oracle.drain_one(C).await;
        assert!(eor.vpn_announce.is_empty());
    }
    if mode.rtc {
        for peer in [B, C] {
            oracle.rtc_routes(peer, vec![rtc_default(peer)]).await;
        }
    }
    let origins = [
        Some(64501),
        Some(64502),
        Some(64503),
        None,
        Some(64501),
        Some(64502),
        Some(64503),
        Some(64504),
    ];
    let mut from_a: Vec<_> = (1..=8)
        .zip(origins)
        .map(|(n, origin)| vpn_swap_route(vpn_nlri(n, 100 + u32::from(n)), A, 200, origin, n == 7))
        .collect();
    from_a.extend(
        (1..=4)
            .zip(origins)
            .map(|(n, origin)| vpn_swap_route(vpn6_nlri(n), A, 200, origin, false)),
    );
    oracle.vpn_routes(A, from_a, vec![]).await;
    // Runner-up candidates with other origins: Add-Path receivers read
    // them, so an origin swap must reach non-best paths.
    oracle
        .vpn_routes(
            E,
            vec![
                vpn_swap_route(vpn_nlri(5, 205), E, 100, Some(64509), false),
                vpn_swap_route(vpn_nlri(6, 206), E, 100, Some(64501), false),
                vpn_swap_route(vpn6_nlri(2), E, 100, Some(64509), false),
            ],
            vec![],
        )
        .await;
    let unicast = (1..=4)
        .zip(origins)
        .map(|(n, origin)| {
            let mut route = ibgp_route(pfx(n, 0), A, 200, vec![]);
            route.attributes = vpn_swap_attributes(200, origin, false);
            route
        })
        .collect();
    oracle.routes(A, unicast, vec![]).await;
    if !mode.jam {
        oracle.drain_available();
    }
    let mut evals = 0;
    if let Some(next) = next {
        let mut swaps = Vec::new();
        for (handle, data) in handles.iter().zip(next.data()) {
            let prior = handle.pin();
            if handle.refresh(data).is_some() {
                swaps.push(crate::update::DatasetSwap {
                    handle: Arc::clone(handle),
                    prior,
                });
            }
        }
        let before = oracle.export_policy_evals_for(B).await;
        let bystander = oracle.export_policy_evals_for(D).await;
        let (reply, result) = oneshot::channel();
        oracle
            .tx
            .send(RibUpdate::ReevaluatePeerExportPolicies {
                peers: vec![peer_v4(B), peer_v4(C)],
                swaps: (reeval == Reeval::Bounded).then_some(swaps),
                reply,
            })
            .await
            .unwrap();
        result.await.unwrap().unwrap();
        evals = oracle.export_policy_evals_for(B).await - before;
        assert_eq!(
            oracle.export_policy_evals_for(D).await,
            bystander,
            "bystander re-evaluated"
        );
    }
    if mode.deferred {
        oracle
            .expire_selection_deferral(Duration::from_secs(31), (Afi::Ipv4, Safi::MplsVpn))
            .await;
    }
    if mode.jam {
        oracle
            .drain_before_recovery(C, RecoveryPath::QueueDeferral)
            .await;
    }
    // A paced tick can leave other receivers owed. Advance through the retry
    // deadlines individually so their replies reach the streams before folding.
    let timeout = if mode.jam {
        Duration::from_secs(2)
    } else {
        Duration::from_millis(1300)
    };
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        oracle.quiesce().await;
        oracle.drain_available();
        let mut pending = None;
        for peer in [A, B, C, D, E] {
            if oracle.peer_outbound_deferred(peer).await {
                pending = Some(peer);
                break;
            }
        }
        let Some(peer) = pending else { break };
        let now = tokio::time::Instant::now();
        assert!(
            now < deadline,
            "{peer} still owes exports after its retry deadline"
        );
        tokio::time::advance(DIRTY_RESYNC_BACKLOG_INTERVAL.min(deadline - now)).await;
    }
    if mode.jam {
        oracle.end_recovery(C).await;
    }
    let streams = oracle.finish().await;
    (fold(&streams), fold_vpn_paths(&streams), evals)
}

#[expect(
    clippy::too_many_lines,
    reason = "the swap case table reads best as one list"
)]
async fn check_vpn_swap_cases(mode: VpnSwapMode) {
    let base = VpnSwapData::base();
    let all = VpnSwapData {
        allowed: vpn_swap_allowed_all(),
        ..base.clone()
    };
    let cases = [
        (
            "prefix add",
            base.clone(),
            VpnSwapData {
                allowed: vpn_swap_allowed(&[1, 2, 3, 5], &[1, 2]),
                ..base.clone()
            },
            SwapPath::Narrow,
        ),
        ("prefix remove", all.clone(), base.clone(), SwapPath::Narrow),
        (
            // Origin 64502 (v4 2 and 6, v6 2) flips accept to reject.
            "origin blocks",
            all.clone(),
            VpnSwapData {
                blocked: vec![64502],
                ..all.clone()
            },
            SwapPath::Narrow,
        ),
        (
            // Origin 64501 keys stay accepted with a different community.
            "attribute change",
            all.clone(),
            VpnSwapData {
                marked: vec![64501],
                ..all.clone()
            },
            SwapPath::Narrow,
        ),
        (
            // v4 6's best (64502) stays blocked; only its runner-up from E
            // (64501) changes verdict.
            "runner-up origin",
            VpnSwapData {
                blocked: vec![64502],
                ..all.clone()
            },
            VpnSwapData {
                blocked: vec![64502, 64501],
                ..all.clone()
            },
            SwapPath::Narrow,
        ),
        (
            "prefix, origin and attribute together",
            base.clone(),
            VpnSwapData {
                allowed: vpn_swap_allowed(&[2, 4, 6], &[2, 3]),
                blocked: vec![64504],
                marked: vec![64502],
                tagged: vec![],
            },
            SwapPath::Narrow,
        ),
        (
            "no route affected",
            base.clone(),
            VpnSwapData {
                blocked: vec![64999],
                marked: vec![64998],
                ..base.clone()
            },
            SwapPath::Empty,
        ),
        (
            "every route affected",
            VpnSwapData {
                allowed: vec![],
                ..base.clone()
            },
            all.clone(),
            SwapPath::Every,
        ),
        (
            "community set",
            base.clone(),
            VpnSwapData {
                tagged: vec![0xFDE8_0007],
                ..base.clone()
            },
            SwapPath::Full,
        ),
    ];
    for (name, initial, next, path) in cases {
        let (bounded, bounded_vpn, bounded_evals) =
            run_vpn_swap_case(&initial, Some(&next), mode, Reeval::Bounded).await;
        let (full, full_vpn, full_evals) =
            run_vpn_swap_case(&initial, Some(&next), mode, Reeval::Group).await;
        let (member, member_vpn, _) =
            run_vpn_swap_case(&initial, Some(&next), mode, Reeval::Member).await;
        let (reference, reference_vpn, _) =
            run_vpn_swap_case(&next, None, mode, Reeval::Group).await;
        assert_eq!(
            (&bounded, &bounded_vpn),
            (&full, &full_vpn),
            "{name} {mode:?}: bounded and full re-evaluation differ"
        );
        assert_eq!(
            (&full, &full_vpn),
            (&member, &member_vpn),
            "{name} {mode:?}: group-level full pass differs from per-member resync"
        );
        assert_eq!(
            (&member, &member_vpn),
            (&reference, &reference_vpn),
            "{name} {mode:?}: full re-evaluation is not exact"
        );
        if mode.jam {
            continue;
        }
        let (_, before_vpn, _) = run_vpn_swap_case(&initial, None, mode, Reeval::Group).await;
        assert_eq!(
            path == SwapPath::Empty,
            before_vpn[&peer_v4(B)] == reference_vpn[&peer_v4(B)],
            "{name} {mode:?}: the swap must change B's VPN exports unless it affects nothing"
        );
        // RT-Constrain and a held VPN selection fall back for every swap.
        let path = if mode.rtc || mode.deferred {
            SwapPath::Full
        } else {
            path
        };
        match path {
            SwapPath::Narrow => assert!(
                bounded_evals < full_evals,
                "{name} {mode:?}: {bounded_evals} bounded vs {full_evals} full evaluations"
            ),
            SwapPath::Empty => assert_eq!(bounded_evals, 0, "{name} {mode:?}"),
            SwapPath::Every => assert!(bounded_evals > 0, "{name} {mode:?}"),
            SwapPath::Full => assert_eq!(bounded_evals, full_evals, "{name} {mode:?}"),
        }
    }
}

/// Re-evaluating only the VPN identities and unicast prefixes a dataset
/// swap affects leaves every receiver with exactly the Adj-RIB-Out the
/// full pass produces, which is in turn the state of a run that started
/// with the new contents. Accept/reject flips, attribute changes and
/// non-best candidates all count.
#[tokio::test(start_paused = true)]
async fn dataset_swap_bounded_vpn_reevaluation_matches_full_pass() {
    for (ungrouped, add_path) in [(false, false), (true, false), (true, true)] {
        check_vpn_swap_cases(VpnSwapMode {
            ungrouped,
            add_path,
            jam: false,
            rtc: false,
            deferred: false,
        })
        .await;
    }
}

/// A VPN member whose channel is full when the swap arrives recovers to
/// the same state on both paths.
#[tokio::test]
async fn dataset_swap_bounded_vpn_reevaluation_matches_full_pass_with_dirty_member() {
    tokio::time::pause();
    for ungrouped in [false, true] {
        check_vpn_swap_cases(VpnSwapMode {
            ungrouped,
            add_path: false,
            jam: true,
            rtc: false,
            deferred: false,
        })
        .await;
    }
}

/// RT-Constrain receivers are outside the bounded path: every swap takes
/// the full pass and stays exact.
#[tokio::test(start_paused = true)]
async fn dataset_swap_with_rtc_receivers_uses_full_pass() {
    for ungrouped in [false, true] {
        check_vpn_swap_cases(VpnSwapMode {
            ungrouped,
            add_path: false,
            jam: false,
            rtc: true,
            deferred: false,
        })
        .await;
    }
}

/// A swap while `VPNv4` selection is still deferred takes the full pass;
/// after the release every receiver matches the full pass and a fresh start.
#[tokio::test]
async fn dataset_swap_during_vpn_selection_deferral_uses_full_pass() {
    tokio::time::pause();
    for ungrouped in [false, true] {
        check_vpn_swap_cases(VpnSwapMode {
            ungrouped,
            add_path: false,
            jam: false,
            rtc: false,
            deferred: true,
        })
        .await;
    }
}

/// A swap whose prior is not the handle's immediate predecessor cannot
/// bound the change: exports may reflect an intermediate publication the
/// prior does not show. The full pass runs.
#[tokio::test]
async fn dataset_swap_with_intervening_publication_uses_full_pass() {
    let data = |indexes: &[u8]| {
        SwapData {
            allowed: swap_some(indexes),
            blocked: vec![],
            tagged: vec![],
        }
        .data()
        .into_iter()
        .next()
        .unwrap()
    };
    let handles = SwapData {
        allowed: swap_some(&[1]),
        blocked: vec![],
        tagged: vec![],
    }
    .handles();
    let mut oracle = Oracle::spawn(false, None);
    oracle.peer_up(A, true, false, None, 64).await;
    oracle
        .peer_up(B, true, false, Some(swap_chain(&handles)), 64)
        .await;
    let routes = (1..=2)
        .map(|n| swap_route(n, A, 100, None, false))
        .collect();
    oracle.routes(A, routes, vec![]).await;
    let allowed = &handles[0];
    let stale = allowed.pin();
    let reevaluate = async |oracle: &mut Oracle, swaps| {
        let (reply, result) = oneshot::channel();
        oracle
            .tx
            .send(RibUpdate::ReevaluatePeerExportPolicies {
                peers: vec![peer_v4(B)],
                swaps,
                reply,
            })
            .await
            .unwrap();
        result.await.unwrap().unwrap();
    };
    // An intermediate publication B already exports.
    allowed.refresh(data(&[1, 2])).unwrap();
    reevaluate(&mut oracle, None).await;
    // Back to the stale prior's content: a diff against it is empty.
    allowed.refresh(data(&[1])).unwrap();
    let swap = crate::update::DatasetSwap {
        handle: Arc::clone(allowed),
        prior: stale,
    };
    reevaluate(&mut oracle, Some(vec![swap])).await;
    let folded = fold(&oracle.finish().await);
    let advertised: BTreeSet<_> = folded[&peer_v4(B)].keys().copied().collect();
    assert_eq!(advertised, BTreeSet::from([(Prefix::V4(pfx(1, 0)), 0)]));
}

/// A later reload generation that re-marks a member still awaiting the
/// resync an earlier one left supersedes it: the member stays one pending
/// episode whose age keeps running, receives one replay, and the RIB then
/// reports no pending resync. Both full passes: the group-level one leaves
/// the blocked member's missed delta to its resync, the per-member one
/// re-marks it.
#[tokio::test]
async fn later_generation_supersedes_a_pending_resync() {
    use crate::update::OutboundConvergence;
    tokio::time::pause();
    let p1 = Prefix::V4(pfx(1, 0));
    for member_path in [false, true] {
        let (handle, chain) = dataset_prefix_policy(p1, true);
        let mut o = Oracle::spawn_configured(false, None, |manager| {
            manager.full_pass_path = full_pass(member_path);
        });
        o.peer_up(A, true, false, None, 64).await;
        o.peer_up(B, true, false, Some(chain.clone()), 64).await;
        o.peer_up(C, true, false, Some(chain), 1).await;
        let eor = o.drain_one(C).await;
        assert!(eor.announce.is_empty());
        // p1 fills C's one-slot channel.
        o.routes(A, vec![ibgp_route(pfx(1, 0), A, 100, vec![])], vec![])
            .await;
        // Each generation swaps the dataset; neither can be bounded (no
        // swaps are sent), so each takes the full pass.
        let reevaluate = async |o: &mut Oracle, permit: bool| {
            handle.refresh(dataset_prefix_data(p1, permit));
            let (reply, result) = oneshot::channel();
            o.tx.send(RibUpdate::ReevaluatePeerExportPolicies {
                peers: vec![peer_v4(B), peer_v4(C)],
                swaps: None,
                reply,
            })
            .await
            .unwrap();
            result.await.unwrap().unwrap();
        };
        reevaluate(&mut o, false).await;
        assert_eq!(
            o.outbound_convergence().await,
            OutboundConvergence {
                pending_peers: 1,
                oldest_pending_secs: 0
            },
            "member_path={member_path}"
        );
        tokio::time::advance(Duration::from_secs(5)).await;
        reevaluate(&mut o, true).await;
        assert_eq!(
            o.outbound_convergence().await,
            OutboundConvergence {
                pending_peers: 1,
                oldest_pending_secs: 5
            },
            "member_path={member_path}: the later generation joins the pending episode"
        );
        o.drain_before_recovery(C, RecoveryPath::QueueDeferral)
            .await;
        tokio::time::advance(Duration::from_secs(2)).await;
        o.quiesce().await;
        let replays = o.drain_peer_available(C).await;
        o.close_recovery(C);
        assert_eq!(
            replays.len(),
            1,
            "member_path={member_path}: one replay for both generations"
        );
        assert_eq!(
            o.outbound_convergence().await,
            OutboundConvergence::default()
        );
        let state = fold(&o.finish().await);
        for peer in [B, C] {
            assert!(
                state[&peer_v4(peer)].contains_key(&(p1, 0)),
                "member_path={member_path}: {peer}"
            );
        }
    }
}

pub(super) async fn run_grouped_and_ungrouped<S>(
    cluster_id: Option<Ipv4Addr>,
    scenario: S,
) -> (Streams, Streams)
where
    S: AsyncFn(&mut Oracle),
{
    let mut grouped = Oracle::spawn(false, cluster_id);
    scenario(&mut grouped).await;
    let grouped = grouped.finish().await;
    let mut ungrouped = Oracle::spawn(true, cluster_id);
    scenario(&mut ungrouped).await;
    let ungrouped = ungrouped.finish().await;
    (grouped, ungrouped)
}

#[tokio::test]
async fn update_group_snapshot_is_side_effect_free_and_runtime_exact() {
    let mut oracle = Oracle::spawn(false, None);
    oracle.peer_up(A, false, true, None, 64).await;
    oracle.peer_up(B, false, true, None, 64).await;
    let labels_before = (oracle.group_label(A).await, oracle.group_label(B).await);
    let evals_before = oracle.export_policy_evals().await;
    let health_before = oracle.outbound_health().await;

    let first = oracle.group_snapshot().await;
    let second = oracle.group_snapshot().await;

    assert_eq!(first, second, "snapshot must be deterministic");
    assert_eq!(first.peers.len(), 2);
    assert!(first.peers.iter().all(|row| {
        row.runtime_membership.starts_with("group:")
            && row.classification == crate::update::classify_update_group(row.input.clone())
    }));
    assert_eq!(
        labels_before,
        (oracle.group_label(A).await, oracle.group_label(B).await)
    );
    assert_eq!(evals_before, oracle.export_policy_evals().await);
    assert_eq!(health_before, oracle.outbound_health().await);
    oracle.finish().await;
}

#[tokio::test]
async fn runtime_group_key_ignores_non_staging_families() {
    let mut oracle = Oracle::spawn(false, None);
    oracle
        .peer_up_families(
            A,
            false,
            true,
            None,
            64,
            vec![(Afi::Ipv4, Safi::Unicast), (Afi::L2Vpn, Safi::Evpn)],
        )
        .await;
    oracle.peer_up(B, false, true, None, 64).await;
    assert_eq!(oracle.group_label(A).await, oracle.group_label(B).await);
    oracle.finish().await;
}

/// The kitchen-sink per-key sequence scenario: initial dump, best change,
/// best withdraw, split horizon (source inside the group), source-flip
/// X→Y→X, policy-modified attributes, next-hop-override flags,
/// RR-client vs non-client groups, eBGP LLGR suppression, member join
/// mid-stream, leave, regroup on policy change (content-equal reinstall
/// AND a genuine change), and a GShut-style forced refresh.
#[tokio::test]
async fn oracle_streams_identical_across_rr_mix() {
    let cluster = Some(Ipv4Addr::new(192, 0, 2, 1));
    let modifying_chain = || {
        permit_all_with(RouteModifications {
            set_med: Some(77),
            communities_add: vec![0xFDE8_0001],
            set_next_hop: Some(NextHopAction::Specific(IpAddr::V4(Ipv4Addr::new(
                198, 51, 100, 99,
            )))),
            ..RouteModifications::default()
        })
    };
    let scenario = async |o: &mut Oracle| {
        // Three RR clients (one group), a non-client (second group), an
        // eBGP peer with an attribute-modifying chain (third group).
        o.peer_up(A, false, true, None, 64).await;
        o.peer_up(B, false, true, None, 64).await;
        o.peer_up(C, false, true, None, 64).await;
        o.peer_up(D, false, false, None, 64).await;
        o.peer_up(E, true, false, Some(modifying_chain()), 64).await;

        // Initial announces from a member: split horizon inside the group.
        o.routes(A, vec![ibgp_route(pfx(1, 0), A, 100, vec![])], vec![])
            .await;
        o.routes(A, vec![ibgp_route(pfx(2, 0), A, 100, vec![])], vec![])
            .await;

        // Source flip X→Y (B takes over p1 with higher LOCAL_PREF)...
        o.routes(B, vec![ibgp_route(pfx(1, 0), B, 200, vec![])], vec![])
            .await;
        // ... and flip back Y→X (B withdraws its path).
        o.routes(B, vec![], vec![pfx(1, 0)]).await;

        // Attribute change on the standing best (same source).
        o.routes(A, vec![ibgp_route(pfx(2, 0), A, 150, vec![])], vec![])
            .await;

        // LLGR-stale-tagged route: suppressed toward the eBGP peer
        // (no LLGR capability), advertised to iBGP members.
        o.routes(
            B,
            vec![ibgp_route(
                pfx(3, 0),
                B,
                100,
                vec![rustbgpd_wire::COMMUNITY_LLGR_STALE],
            )],
            vec![],
        )
        .await;

        // Late joiner into the client group: replay, not restage.
        o.peer_up(F, false, true, None, 64).await;

        // RFC 2918 route refresh, both group shapes: a grouped RR
        // client with own-sourced entries (split-horizon exclusion in
        // the replay) and the eBGP peer whose chain modifies attributes
        // + sets a next-hop override (the replay must reproduce both
        // from the staged residue without re-running policy).
        o.route_refresh(A, Afi::Ipv4, Safi::Unicast).await;
        o.route_refresh(E, Afi::Ipv4, Safi::Unicast).await;

        // Best withdraw: p1 goes away entirely.
        o.routes(A, vec![], vec![pfx(1, 0)]).await;

        // Member leaves (its p3 route falls out of the Loc-RIB too).
        o.peer_down(B).await;

        // Regroup fast path: a content-equal chain reinstall on E must
        // emit nothing on either path.
        o.replace_policy(E, Some(modifying_chain())).await;

        // Genuine regroup: C moves to a deny-p2 group — one-shot diff
        // withdraws p2 and leaves everything else untouched.
        o.replace_policy(C, Some(deny_prefix_chain(pfx(2, 0))))
            .await;

        // GShut-style forced re-emission (RefreshPeerOutbound).
        o.refresh_outbound(D).await;

        // A genuine best change immediately after the acknowledged force
        // proves the force-only pass was consumed synchronously. Grouped
        // force assembly deliberately ignores pass deltas; allowing the flag
        // to leak into this pass would violate that invariant (LAN-345).
        o.routes(A, vec![ibgp_route(pfx(2, 0), A, 175, vec![])], vec![])
            .await;
    };
    let (grouped, ungrouped) = run_grouped_and_ungrouped(cluster, scenario).await;
    assert_route_parity(&grouped, &ungrouped);
    // Sanity: the scenario actually produced traffic.
    assert!(
        grouped.values().any(|msgs| !msgs.is_empty()),
        "scenario must exercise outbound traffic"
    );
}

/// Dirty-member resync (channel-full → tombstones → timer resync).
/// Only C’s scheduled retry may replay announcements. Every withdrawal must
/// remove a key C actually admitted, and the recovered state must match.
#[tokio::test]
async fn oracle_dirty_resync_converges_to_identical_state() {
    tokio::time::pause();
    let cluster = Some(Ipv4Addr::new(192, 0, 2, 1));
    let scenario = async |o: &mut Oracle| {
        o.peer_up(A, false, true, None, 64).await;
        o.peer_up(B, false, true, None, 64).await;
        // C gets a capacity-1 channel so a second update fails try_reserve.
        o.peer_up(C, false, true, None, 1).await;
        // Drain the initial-dump EoR so the channel starts empty.
        let eor = o.drain_one(C).await;
        assert!(eor.announce.is_empty() && !eor.end_of_rib.is_empty());

        // p1 lands in C's channel (fills it).
        o.routes(A, vec![ibgp_route(pfx(1, 0), A, 100, vec![])], vec![])
            .await;
        // p2 announce fails for C → C goes dirty.
        o.routes(A, vec![ibgp_route(pfx(2, 0), A, 100, vec![])], vec![])
            .await;
        // p1 withdrawn WHILE C is dirty → tombstone; C's channel still full.
        o.routes(A, vec![], vec![pfx(1, 0)]).await;

        // Free the channel and let the resync timer fire.
        let first = o
            .drain_before_recovery(C, RecoveryPath::QueueDeferral)
            .await;
        assert_eq!(first.announce.len(), 1, "p1 was delivered before the jam");
        tokio::time::advance(Duration::from_secs(2)).await;
        o.quiesce().await;
        o.end_recovery(C).await;
    };
    let (grouped, ungrouped) = run_grouped_and_ungrouped(cluster, scenario).await;
    assert_route_parity(&grouped, &ungrouped);
    assert_eq!(
        fold(&grouped),
        fold(&ungrouped),
        "final advertised state must converge on both paths"
    );
    // The dirty member must have withdrawn the previously admitted p1 on
    // the grouped path: its folded table must not contain p1 (fold
    // starts after the pre-drained p1 announce, so a leftover p1 key
    // could only come from a resync bug).
    let c_final = fold(&grouped).get(&peer_v4(C)).cloned().unwrap_or_default();
    assert!(
        !c_final.contains_key(&(Prefix::V4(pfx(1, 0)), 0)),
        "tombstoned prefix must not survive the grouped resync"
    );
    assert!(
        c_final.contains_key(&(Prefix::V4(pfx(2, 0)), 0)),
        "the update lost to the full channel must be recovered by the resync"
    );
}

/// A group tombstone for an announce missed during deferral carries no
/// withdrawal duty for that receiver. The admitted p1 remains untouched.
#[tokio::test]
async fn oracle_dirty_missed_announce_then_withdraw_has_no_unknown_tombstone() {
    tokio::time::pause();
    let scenario = async |o: &mut Oracle| {
        o.peer_up(A, false, true, None, 64).await;
        o.peer_up(B, false, true, None, 64).await;
        o.peer_up(C, false, true, None, 1).await;
        let eor = o.drain_one(C).await;
        assert_ne!(eor.end_of_rib, Vec::<(Afi, Safi)>::new());
        o.routes(A, vec![ibgp_route(pfx(1, 0), A, 100, vec![])], vec![])
            .await;
        o.routes(A, vec![ibgp_route(pfx(2, 0), A, 100, vec![])], vec![])
            .await;
        o.routes(A, vec![], vec![pfx(2, 0)]).await;
        let pending = o
            .drain_before_recovery(C, RecoveryPath::QueueDeferral)
            .await;
        assert_eq!(pending.announce.len(), 1);
        assert_eq!(pending.announce[0].prefix, Prefix::V4(pfx(1, 0)));
        tokio::time::advance(Duration::from_secs(2)).await;
        o.end_recovery(C).await;
    };
    let (grouped, private) =
        run_grouped_and_ungrouped(Some(Ipv4Addr::new(192, 0, 2, 1)), scenario).await;
    assert_route_parity(&grouped, &private);
    let c = &grouped[&peer_v4(C)];
    assert!(
        c.iter()
            .all(|message| message.unicast_withdrawals().next().is_none())
    );
    assert!(fold(&grouped)[&peer_v4(C)].contains_key(&(Prefix::V4(pfx(1, 0)), 0)));
}

/// C never receives its own p2. D did admit p2. Both become dirty, so the
/// shared tombstone must withdraw p2 only from D, never fan it out to C.
#[tokio::test]
async fn oracle_dirty_source_excluded_sibling_has_no_shared_tombstone_withdraw() {
    tokio::time::pause();
    let scenario = async |o: &mut Oracle| {
        o.peer_up(A, false, true, None, 64).await;
        o.peer_up(C, false, true, None, 1).await;
        o.peer_up(D, false, true, None, 1).await;
        assert_ne!(o.drain_one(C).await.end_of_rib, Vec::<(Afi, Safi)>::new());
        assert_ne!(o.drain_one(D).await.end_of_rib, Vec::<(Afi, Safi)>::new());
        o.routes(C, vec![ibgp_route(pfx(2, 0), C, 100, vec![])], vec![])
            .await;
        let admitted = o.drain_one(D).await;
        assert_eq!(admitted.announce[0].prefix, Prefix::V4(pfx(2, 0)));
        // p1 fills both channels. p3 then fails for both members.
        o.routes(A, vec![ibgp_route(pfx(1, 0), A, 100, vec![])], vec![])
            .await;
        o.routes(A, vec![ibgp_route(pfx(3, 0), A, 100, vec![])], vec![])
            .await;
        o.routes(C, vec![], vec![pfx(2, 0)]).await;
        for peer in [C, D] {
            let pending = o
                .drain_before_recovery(peer, RecoveryPath::QueueDeferral)
                .await;
            assert_eq!(pending.announce[0].prefix, Prefix::V4(pfx(1, 0)));
        }
        // Retry until both members are clean before closing their recovery
        // windows. A member's channel holds one message, so a resync the run
        // loop paces across polls can leave its tail queued behind a full
        // channel: the member stays deferred and the next tick sends the rest.
        for tick in 1.. {
            tokio::time::advance(Duration::from_secs(2)).await;
            o.quiesce().await;
            o.drain_available();
            if !o.peer_outbound_deferred(C).await && !o.peer_outbound_deferred(D).await {
                break;
            }
            assert!(
                tick < 5,
                "C or D is still deferred after {tick} resync ticks"
            );
        }
        o.end_recovery(C).await;
        o.end_recovery(D).await;
    };
    let (grouped, private) =
        run_grouped_and_ungrouped(Some(Ipv4Addr::new(192, 0, 2, 1)), scenario).await;
    assert_route_parity(&grouped, &private);
    let key = (Prefix::V4(pfx(2, 0)), 0);
    assert!(
        grouped[&peer_v4(C)]
            .iter()
            .all(|message| !message.unicast_withdrawals().any(|row| row == &key))
    );
    assert_eq!(
        grouped[&peer_v4(D)]
            .iter()
            .flat_map(|message| message.unicast_withdrawals())
            .filter(|withdraw| **withdraw == key)
            .count(),
        1
    );
}

/// RT2 is admitted only by D. A dirty RT1-only sibling must not inherit
/// D's withdrawal duty when the shared table removes that RT2 route.
#[tokio::test]
async fn oracle_dirty_rtc_excluded_sibling_has_no_shared_tombstone_withdraw() {
    tokio::time::pause();
    let scenario = async |o: &mut Oracle| {
        o.peer_up_families(A, false, true, None, 64, vpn_sendable())
            .await;
        o.peer_up_families(C, false, true, None, 2, vpn_rtc_sendable())
            .await;
        o.peer_up_families(D, false, true, None, 64, vpn_rtc_sendable())
            .await;
        let dump = o.drain_one(C).await;
        assert!(dump.vpn_announce.is_empty());
        assert_ne!(o.drain_one(C).await.end_of_rib, Vec::<(Afi, Safi)>::new());
        o.rtc_routes(C, vec![rtc_interest(C, 1)]).await;
        o.rtc_routes(D, vec![rtc_default(D)]).await;
        o.vpn_routes(
            A,
            vec![vpn_route(vpn_nlri(2, 200), A, 100, vec![rt_ec(2)])],
            vec![],
        )
        .await;
        // Two RT1 announcements fill C's two slots; id4 is missed.
        for id in [1, 3, 4] {
            o.vpn_routes(
                A,
                vec![vpn_route(
                    vpn_nlri(id, u32::from(id) * 100),
                    A,
                    100,
                    vec![rt_ec(1)],
                )],
                vec![],
            )
            .await;
        }
        o.vpn_routes(A, vec![], vec![vpn_key(2, 200)]).await;
        let first = o.drain_one(C).await;
        assert_eq!(first.vpn_announce[0].key(), vpn_key(1, 100));
        let second = o
            .drain_before_recovery(C, RecoveryPath::QueueDeferral)
            .await;
        assert_eq!(second.vpn_announce[0].key(), vpn_key(3, 300));
        tokio::time::advance(Duration::from_secs(2)).await;
        o.end_recovery(C).await;
        o.check_vpn_invariant("RT-excluded sibling recovered").await;
    };
    let (grouped, private) =
        run_grouped_and_ungrouped(Some(Ipv4Addr::new(192, 0, 2, 1)), scenario).await;
    assert_route_parity(&grouped, &private);
    let key = format!("{:?}", vpn_nlri(2, 200).key());
    assert!(grouped[&peer_v4(C)].iter().all(|message| {
        message
            .vpn_withdraw
            .iter()
            .all(|withdraw| withdraw.0 != key)
    }));
    assert_eq!(
        grouped[&peer_v4(D)]
            .iter()
            .flat_map(|message| &message.vpn_withdraw)
            .filter(|withdraw| withdraw.0 == key)
            .count(),
        1
    );
}

/// A forced refresh deferred by a full channel is retained for retry and
/// marks the peer dirty.
/// Genuine churn can arrive before that retry, so this deliberately exercises
/// the allowed `force && dirty && !best_changed.is_empty()` state: dirty group
/// assembly must include the pass tombstones while force still replays the
/// current table.
#[tokio::test]
async fn oracle_deferred_force_then_churn_converges_to_identical_state() {
    tokio::time::pause();
    let cluster = Some(Ipv4Addr::new(192, 0, 2, 1));
    let scenario = async |o: &mut Oracle| {
        o.peer_up(A, false, true, None, 64).await;
        o.peer_up(B, false, true, None, 64).await;
        o.peer_up(C, false, true, None, 1).await;
        let eor = o.drain_one(C).await;
        assert!(eor.announce.is_empty() && !eor.end_of_rib.is_empty());

        // The standing p1 announce fills C's only queue slot.
        o.routes(A, vec![ibgp_route(pfx(1, 0), A, 100, vec![])], vec![])
            .await;
        // Forced replay waits for channel capacity, retaining force and
        // marking C dirty for the timer retry.
        o.refresh_outbound(C).await;
        // Before retry, p1 is withdrawn and p2 becomes best. This is the
        // nonempty best-change pass that force-only assembly may never see,
        // but force+dirty must heal.
        o.routes(
            A,
            vec![ibgp_route(pfx(2, 0), A, 100, vec![])],
            vec![pfx(1, 0)],
        )
        .await;

        let first = o
            .drain_before_recovery(C, RecoveryPath::QueueDeferral)
            .await;
        assert_eq!(first.announce.len(), 1, "p1 was delivered before the jam");
        tokio::time::advance(Duration::from_secs(2)).await;
        o.quiesce().await;
        o.end_recovery(C).await;
    };
    let (grouped, ungrouped) = run_grouped_and_ungrouped(cluster, scenario).await;
    assert_route_parity(&grouped, &ungrouped);
    assert_eq!(
        fold(&grouped),
        fold(&ungrouped),
        "failed force plus churn must converge on both paths"
    );
    let c_final = fold(&grouped).get(&peer_v4(C)).cloned().unwrap_or_default();
    assert!(!c_final.contains_key(&(Prefix::V4(pfx(1, 0)), 0)));
    assert!(c_final.contains_key(&(Prefix::V4(pfx(2, 0)), 0)));
}

/// A source-flip member-scoped withdraw lost to a full channel: the
/// member is the delta's NEW source (its own route displaces another
/// peer's), so its emission is a pure withdraw while the key stays IN
/// the group table — tombstones (which only track table withdrawals)
/// never see it. It must ride the member's extra-withdraw residue or
/// the stale route strands until the next covering event.
#[tokio::test]
async fn oracle_source_flip_withdraw_lost_to_full_channel_recovers() {
    tokio::time::pause();
    let cluster = Some(Ipv4Addr::new(192, 0, 2, 1));
    let scenario = async |o: &mut Oracle| {
        o.peer_up(A, false, true, None, 64).await;
        o.peer_up(B, false, true, None, 64).await;
        // C gets a capacity-1 channel so a second update fails try_reserve.
        o.peer_up(C, false, true, None, 1).await;
        // Drain the initial-dump EoR so the channel starts empty.
        let eor = o.drain_one(C).await;
        assert!(eor.announce.is_empty() && !eor.end_of_rib.is_empty());

        // p1 from A lands in C's channel (fills it).
        o.routes(A, vec![ibgp_route(pfx(1, 0), A, 100, vec![])], vec![])
            .await;
        // Source flip ONTO the jammed member: C's own route displaces
        // A's as best. C's member-scoped emission is a pure withdraw —
        // lost to the full channel, and NOT a table withdrawal.
        o.routes(C, vec![ibgp_route(pfx(1, 0), C, 200, vec![])], vec![])
            .await;

        // Free the channel and let the resync timer fire.
        let first = o
            .drain_before_recovery(C, RecoveryPath::QueueDeferral)
            .await;
        assert_eq!(first.announce.len(), 1, "p1 was delivered before the jam");
        tokio::time::advance(Duration::from_secs(2)).await;
        o.quiesce().await;
        o.end_recovery(C).await;
    };
    let (grouped, ungrouped) = run_grouped_and_ungrouped(cluster, scenario).await;
    assert_route_parity(&grouped, &ungrouped);
    assert_eq!(
        fold(&grouped),
        fold(&ungrouped),
        "final advertised state must converge on both paths"
    );
    let c_final = fold(&grouped).get(&peer_v4(C)).cloned().unwrap_or_default();
    assert!(
        !c_final.contains_key(&(Prefix::V4(pfx(1, 0)), 0)),
        "the source-flip withdraw lost to the full channel must be recovered by the resync"
    );
}

/// A source flip staged while the member is ALREADY dirty: the member's
/// pass takes the resync arm (never the per-member matrix), so the only
/// record of its member-scoped withdraw is the one taken at STAGING —
/// the key stays IN the group table (invisible to tombstones) and the
/// resync announces table ∖ own-sourced, so nothing later can withdraw
/// the displaced route.
#[tokio::test]
async fn oracle_source_flip_onto_already_dirty_member_withdraws_stale_route() {
    tokio::time::pause();
    let cluster = Some(Ipv4Addr::new(192, 0, 2, 1));
    let scenario = async |o: &mut Oracle| {
        o.peer_up(A, false, true, None, 64).await;
        o.peer_up(B, false, true, None, 64).await;
        // C gets a capacity-1 channel so a second update fails try_reserve.
        o.peer_up(C, false, true, None, 1).await;
        // Drain the initial-dump EoR so the channel starts empty.
        let eor = o.drain_one(C).await;
        assert!(eor.announce.is_empty() && !eor.end_of_rib.is_empty());

        // p1 from A lands in C's channel (fills it).
        o.routes(A, vec![ibgp_route(pfx(1, 0), A, 100, vec![])], vec![])
            .await;
        // p2 announce fails for C → C goes dirty BEFORE the flip pass.
        o.routes(A, vec![ibgp_route(pfx(2, 0), A, 100, vec![])], vec![])
            .await;
        // Free the channel: the flip pass's resync will SUCCEED, so a
        // withdraw not recorded by staging time is lost for good.
        let first = o
            .drain_before_recovery(C, RecoveryPath::QueueDeferral)
            .await;
        assert_eq!(first.announce.len(), 1, "p1 was delivered before the jam");

        // Source flip ONTO the already-dirty member: C's own route
        // displaces A's as best. C's pass takes the resync arm, which
        // announces table ∖ own-sourced — the displaced p1(A) can only
        // reach the withdraw set via the extras recorded at staging.
        o.routes(C, vec![ibgp_route(pfx(1, 0), C, 200, vec![])], vec![])
            .await;

        tokio::time::advance(Duration::from_secs(2)).await;
        o.quiesce().await;
        o.end_recovery(C).await;
    };
    let (grouped, ungrouped) = run_grouped_and_ungrouped(cluster, scenario).await;
    assert_route_parity(&grouped, &ungrouped);
    assert_eq!(
        fold(&grouped),
        fold(&ungrouped),
        "final advertised state must converge on both paths"
    );
    let c_final = fold(&grouped).get(&peer_v4(C)).cloned().unwrap_or_default();
    assert!(
        !c_final.contains_key(&(Prefix::V4(pfx(1, 0)), 0)),
        "a source flip staged onto an already-dirty member must withdraw the displaced route"
    );
    assert!(
        c_final.contains_key(&(Prefix::V4(pfx(2, 0)), 0)),
        "the update lost to the full channel must be recovered by the resync"
    );
}

/// Regroup-while-dirty variant of the flip-onto-dirty-member scenario:
/// the member regroups before its resync drains. The regroup baseline
/// snapshot filters own-sourced entries, so the flipped key is absent
/// from it — only the extras recorded at staging (which must SURVIVE
/// the regroup) can put the displaced route in the one-shot diff's
/// withdraw set. p1 is the ONLY staged key, so every intermediate
/// resync assembles empty and nothing else covers the withdraw.
#[tokio::test]
async fn oracle_regroup_while_dirty_after_source_flip_withdraws_stale_route() {
    tokio::time::pause();
    let cluster = Some(Ipv4Addr::new(192, 0, 2, 1));
    let scenario = async |o: &mut Oracle| {
        o.peer_up(A, false, true, None, 64).await;
        // C gets a capacity-1 channel so a second update fails try_reserve.
        o.peer_up(C, false, true, None, 1).await;
        // Drain the initial-dump EoR so the channel starts empty.
        let eor = o.drain_one(C).await;
        assert!(eor.announce.is_empty() && !eor.end_of_rib.is_empty());

        // p1 from A lands in C's channel (fills it).
        o.routes(A, vec![ibgp_route(pfx(1, 0), A, 100, vec![])], vec![])
            .await;
        // Attribute change on p1: the re-announce fails for C → dirty,
        // with p1 the only staged key.
        o.routes(A, vec![ibgp_route(pfx(1, 0), A, 150, vec![])], vec![])
            .await;
        // Source flip ONTO the dirty member (channel still full).
        o.routes(C, vec![ibgp_route(pfx(1, 0), C, 200, vec![])], vec![])
            .await;
        // Regroup C before its resync drains: the baseline snapshot
        // excludes own-sourced p1.
        o.replace_policy(C, Some(deny_prefix_chain(pfx(9, 0))))
            .await;

        // Free the channel and let the resync timer fire.
        o.drain_before_recovery(C, RecoveryPath::InterruptedRegroup)
            .await;
        tokio::time::advance(Duration::from_secs(2)).await;
        o.quiesce().await;
        o.end_recovery(C).await;
    };
    let (grouped, ungrouped) = run_grouped_and_ungrouped(cluster, scenario).await;
    assert_route_parity(&grouped, &ungrouped);
    assert_eq!(
        fold(&grouped),
        fold(&ungrouped),
        "final advertised state must converge on both paths"
    );
    let c_final = fold(&grouped).get(&peer_v4(C)).cloned().unwrap_or_default();
    assert!(
        !c_final.contains_key(&(Prefix::V4(pfx(1, 0)), 0)),
        "the extras recorded at staging must survive the regroup and withdraw the stale route"
    );
}

/// Retention-guard check: the source flips onto the dirty member and
/// back BEFORE its resync runs. The staging-time extras record for the
/// flip must be dropped by the resync's `member_retains` guard once the
/// key is again another peer's (the full-table announce covers it) —
/// the member ends with p1(A) advertised and no spurious withdraw ever
/// reaches its wire.
#[tokio::test]
async fn oracle_source_flip_back_before_resync_keeps_route_without_spurious_withdraw() {
    tokio::time::pause();
    let cluster = Some(Ipv4Addr::new(192, 0, 2, 1));
    let scenario = async |o: &mut Oracle| {
        o.peer_up(A, false, true, None, 64).await;
        o.peer_up(B, false, true, None, 64).await;
        // C gets a capacity-1 channel so a second update fails try_reserve.
        o.peer_up(C, false, true, None, 1).await;
        // Drain the initial-dump EoR so the channel starts empty.
        let eor = o.drain_one(C).await;
        assert!(eor.announce.is_empty() && !eor.end_of_rib.is_empty());

        // p1 from A lands in C's channel (fills it).
        o.routes(A, vec![ibgp_route(pfx(1, 0), A, 100, vec![])], vec![])
            .await;
        // p2 announce fails for C → C goes dirty.
        o.routes(A, vec![ibgp_route(pfx(2, 0), A, 100, vec![])], vec![])
            .await;
        // Source flip ONTO the dirty member (channel still full)...
        o.routes(C, vec![ibgp_route(pfx(1, 0), C, 200, vec![])], vec![])
            .await;
        // ... and flip back to A before the resync runs.
        o.routes(C, vec![], vec![pfx(1, 0)]).await;

        // Free the channel and let the resync timer fire.
        let first = o
            .drain_before_recovery(C, RecoveryPath::QueueDeferral)
            .await;
        assert_eq!(first.announce.len(), 1, "p1 was delivered before the jam");
        tokio::time::advance(Duration::from_secs(2)).await;
        o.quiesce().await;
        o.end_recovery(C).await;
    };
    let (grouped, ungrouped) = run_grouped_and_ungrouped(cluster, scenario).await;
    assert_route_parity(&grouped, &ungrouped);
    assert_eq!(
        fold(&grouped),
        fold(&ungrouped),
        "final advertised state must converge on both paths"
    );
    let c_final = fold(&grouped).get(&peer_v4(C)).cloned().unwrap_or_default();
    let p1_entry = c_final.get(&(Prefix::V4(pfx(1, 0)), 0));
    assert_eq!(
        p1_entry.map(|(_, src, _, _)| *src),
        Some(peer_v4(A)),
        "after the flip-back the member must retain p1 sourced from A"
    );
    // The retention guard must have dropped the staged extra withdraw:
    // no withdraw of p1 ever reaches C's wire.
    let spurious = grouped[&peer_v4(C)].iter().any(|msg| {
        msg.unicast_withdrawals()
            .any(|row| row == &(Prefix::V4(pfx(1, 0)), 0))
    });
    assert!(
        !spurious,
        "flip-back before resync must not put a spurious withdraw on the wire"
    );
}

/// Regression (stale-route leak): a grouped member whose regroup resync
/// SEND FAILS is dirty with `pending_regroup_baseline` holding the ONLY
/// record of its true wire state (a grouped member keeps no per-family
/// Adj-RIB-Out). A SECOND regroup before it drains must UNION the fresh
/// group-view snapshot onto that baseline, not overwrite it — a blind
/// overwrite drops wire keys absent from BOTH the new snapshot and the
/// new group's table, so they are never withdrawn and leak.
///
/// Sequence: C in sync on wire {p1,p2} → jam its cap-1 channel with p3 →
/// regroup A→B (policy denies p1; resync send fails → C dirty, baseline
/// = {p1,p2,p3}) → regroup B→C (policy denies p1,p3) before C drains →
/// drain + fire the resync timer. p1 is in the first baseline, absent
/// from the second group view (denied by B) AND from group C's table
/// (denied by C) — it MUST be withdrawn, not stranded on C's wire.
#[tokio::test]
async fn oracle_second_regroup_while_dirty_unions_baseline_no_leak() {
    tokio::time::pause();
    let cluster = Some(Ipv4Addr::new(192, 0, 2, 1));
    let scenario = async |o: &mut Oracle| {
        o.peer_up(A, false, true, None, 64).await; // route source
        o.peer_up(C, false, true, None, 1).await; // observed, cap-1 channel
        // Drain the initial-dump EoR so the channel starts empty.
        let eor = o.drain_one(C).await;
        assert!(eor.announce.is_empty() && !eor.end_of_rib.is_empty());

        // Sync C to wire {p1,p2}: each lands and is drained, so the
        // channel empties between sends and C never goes dirty here.
        for n in 1..=2u8 {
            o.routes(A, vec![ibgp_route(pfx(n, 0), A, 100, vec![])], vec![])
                .await;
            o.drain_one(C).await;
        }

        // Jam: p3 (a distinct prefix) lands in the cap-1 channel and is
        // NOT drained, so the next resync send fails against a full queue.
        o.routes(A, vec![ibgp_route(pfx(3, 0), A, 100, vec![])], vec![])
            .await;

        // Regroup A→B (deny p1): baseline captures wire {p1,p2,p3}; the
        // resync send fails against the full channel → C stays dirty.
        o.replace_policy(C, Some(deny_prefixes_chain(&[pfx(1, 0)])))
            .await;
        // Regroup B→C (deny p1,p3) BEFORE C drains: must UNION onto the
        // retained {p1,p2,p3} baseline, not overwrite with {p2,p3}.
        o.replace_policy(C, Some(deny_prefixes_chain(&[pfx(1, 0), pfx(3, 0)])))
            .await;

        // Free the channel and let the resync timer fire.
        o.drain_before_recovery(C, RecoveryPath::InterruptedRegroup)
            .await;
        tokio::time::advance(Duration::from_secs(2)).await;
        o.quiesce().await;
        o.end_recovery(C).await;
    };
    let (grouped, ungrouped) = run_grouped_and_ungrouped(cluster, scenario).await;
    assert_route_parity(&grouped, &ungrouped);
    let c_final = fold(&grouped).get(&peer_v4(C)).cloned().unwrap_or_default();
    // The leak: p1 was on C's wire, is absent from group C's table, and
    // is absent from the second group-view snapshot. A baseline overwrite
    // never withdraws it (it never reaches the withdraw candidate set);
    // the union does.
    assert!(
        !c_final.contains_key(&(Prefix::V4(pfx(1, 0)), 0)),
        "stale-route leak: p1 was never withdrawn — the second regroup \
         overwrote the wire baseline instead of unioning it"
    );
    // member_retains must keep a route still in group C's table advertised.
    assert!(
        c_final.contains_key(&(Prefix::V4(pfx(2, 0)), 0)),
        "p2 (still in group C's table) must stay advertised"
    );
    // And the whole grouped end state must converge with the per-peer
    // oracle, which tracks wire state in Adj-RIB-Out and cannot leak.
    assert_eq!(
        fold(&grouped),
        fold(&ungrouped),
        "grouped final advertised state must converge with the per-peer oracle"
    );
}

/// Under-advertise heal (LAN-346), grouped→grouped: a member misses an
/// ANNOUNCE while dirty (the group table gains p3 but the send fails),
/// then regroups. The regroup baseline is a snapshot of the group table
/// — INTENDED state, which already contains p3 — so an equality diff
/// against it suppresses the p3 announce the member never received and
/// the route goes permanently missing. The successful resync after the
/// regroup must put p3 on the member's wire.
#[tokio::test]
async fn oracle_announce_missed_while_dirty_heals_across_regroup() {
    tokio::time::pause();
    let cluster = Some(Ipv4Addr::new(192, 0, 2, 1));
    let scenario = async |o: &mut Oracle| {
        o.peer_up(A, false, true, None, 64).await;
        // C gets a capacity-1 channel so a jammed send fails try_reserve.
        o.peer_up(C, false, true, None, 1).await;
        // Drain the initial-dump EoR so the channel starts empty.
        let eor = o.drain_one(C).await;
        assert!(eor.announce.is_empty() && !eor.end_of_rib.is_empty());

        // Sync C to wire {p1}.
        o.routes(A, vec![ibgp_route(pfx(1, 0), A, 100, vec![])], vec![])
            .await;
        o.drain_one(C).await;
        // Jam: p2 lands in the cap-1 channel and is NOT drained.
        o.routes(A, vec![ibgp_route(pfx(2, 0), A, 100, vec![])], vec![])
            .await;
        // p3 announce fails for C → dirty; the group table holds p3 but
        // C's wire never saw it. The regroup baseline snapshot below
        // will contain p3 anyway (intended state, not wire state).
        o.routes(A, vec![ibgp_route(pfx(3, 0), A, 100, vec![])], vec![])
            .await;
        // Regroup C while dirty (grouped→grouped).
        o.replace_policy(C, Some(deny_prefix_chain(pfx(9, 0))))
            .await;

        // Free the channel and let the resync timer fire.
        o.drain_before_recovery(C, RecoveryPath::InterruptedRegroup)
            .await;
        tokio::time::advance(Duration::from_secs(2)).await;
        o.quiesce().await;
        o.end_recovery(C).await;
    };
    let (grouped, ungrouped) = run_grouped_and_ungrouped(cluster, scenario).await;
    assert_route_parity(&grouped, &ungrouped);
    assert_eq!(
        fold(&grouped),
        fold(&ungrouped),
        "final advertised state must converge on both paths"
    );
    let c_final = fold(&grouped).get(&peer_v4(C)).cloned().unwrap_or_default();
    assert!(
        c_final.contains_key(&(Prefix::V4(pfx(3, 0)), 0)),
        "the announce missed while dirty must not be equality-suppressed \
         against the regroup baseline — p3 must reach the wire"
    );
}

/// Under-advertise heal (LAN-346), grouped→ungrouped: same missed
/// announce, but the dirty member's membership flips to the per-peer
/// path. The baseline seeded into the Adj-RIB-Out contains the never-
/// sent p3, so the per-peer equality diff suppresses it the same way.
/// The per-peer resync must put p3 on the wire.
#[tokio::test]
async fn oracle_announce_missed_while_dirty_heals_across_move_to_per_peer_path() {
    tokio::time::pause();
    let cluster = Some(Ipv4Addr::new(192, 0, 2, 1));
    let scenario = async |o: &mut Oracle| {
        o.peer_up(A, false, true, None, 64).await;
        // C gets a capacity-1 channel so a jammed send fails try_reserve.
        o.peer_up(C, false, true, None, 1).await;
        // Drain the initial-dump EoR so the channel starts empty.
        let eor = o.drain_one(C).await;
        assert!(eor.announce.is_empty() && !eor.end_of_rib.is_empty());

        // Sync C to wire {p1}.
        o.routes(A, vec![ibgp_route(pfx(1, 0), A, 100, vec![])], vec![])
            .await;
        o.drain_one(C).await;
        // Jam: p2 lands in the cap-1 channel and is NOT drained.
        o.routes(A, vec![ibgp_route(pfx(2, 0), A, 100, vec![])], vec![])
            .await;
        // p3 announce fails for C → dirty; C's wire never saw p3.
        o.routes(A, vec![ibgp_route(pfx(3, 0), A, 100, vec![])], vec![])
            .await;
        // C's chain becomes peer-context-dependent (verdicts unchanged):
        // a grouped→per-peer move while dirty.
        o.replace_policy(C, Some(peer_context_permit_chain())).await;

        // Free the channel and let the resync timer fire.
        o.drain_before_recovery(C, RecoveryPath::InterruptedRegroup)
            .await;
        tokio::time::advance(Duration::from_secs(2)).await;
        o.quiesce().await;
        o.end_recovery(C).await;
    };
    let (grouped, ungrouped) = run_grouped_and_ungrouped(cluster, scenario).await;
    assert_route_parity(&grouped, &ungrouped);
    assert_eq!(
        fold(&grouped),
        fold(&ungrouped),
        "final advertised state must converge on both paths"
    );
    let c_final = fold(&grouped).get(&peer_v4(C)).cloned().unwrap_or_default();
    assert!(
        c_final.contains_key(&(Prefix::V4(pfx(3, 0)), 0)),
        "the announce missed while dirty must not be equality-suppressed \
         against the seeded Adj-RIB-Out — p3 must reach the wire"
    );
    assert!(
        c_final.contains_key(&(Prefix::V4(pfx(1, 0)), 0))
            && c_final.contains_key(&(Prefix::V4(pfx(2, 0)), 0)),
        "routes already delivered must stay advertised"
    );
}

/// Suppression pin: a CLEAN member's regroup one-shot diff must keep
/// equality-suppressing unchanged routes — the dirty-member announce
/// heal must not regress the clean path into a full-table re-announce.
#[tokio::test]
async fn oracle_clean_member_regroup_suppresses_unchanged_announces() {
    let cluster = Some(Ipv4Addr::new(192, 0, 2, 1));
    let scenario = async |o: &mut Oracle| {
        o.peer_up(A, false, true, None, 64).await;
        o.peer_up(C, false, true, None, 64).await;

        // C in sync on wire {p1, p2} — never dirty (ample capacity).
        o.routes(A, vec![ibgp_route(pfx(1, 0), A, 100, vec![])], vec![])
            .await;
        o.routes(A, vec![ibgp_route(pfx(2, 0), A, 100, vec![])], vec![])
            .await;

        // Clean regroup: the one-shot diff must assemble empty.
        o.replace_policy(C, Some(deny_prefix_chain(pfx(9, 0))))
            .await;
    };
    let (grouped, ungrouped) = run_grouped_and_ungrouped(cluster, scenario).await;
    assert_route_parity(&grouped, &ungrouped);
    assert_eq!(
        fold(&grouped),
        fold(&ungrouped),
        "final advertised state must converge on both paths"
    );
    let c_msgs = &grouped[&peer_v4(C)];
    for prefix in [pfx(1, 0), pfx(2, 0)] {
        let announces = c_msgs
            .iter()
            .flat_map(|msg| &msg.announce)
            .filter(|(p, _, _, _, _, _)| *p == Prefix::V4(prefix))
            .count();
        assert_eq!(
            announces, 1,
            "clean member must not re-announce unchanged {prefix} across a regroup"
        );
    }
    assert!(
        c_msgs
            .iter()
            .all(|msg| msg.unicast_withdrawals().next().is_none()),
        "clean regroup with no verdict change must not withdraw anything"
    );
}

/// A permit-everything chain carrying a peer-context guard: the
/// neighbor-set deny matches an ASN no test peer uses, so verdicts are
/// unchanged, but `requires_peer_context` moves the peer off the
/// grouped path — the grouped→per-peer membership transition.
pub(super) fn peer_context_permit_chain() -> PolicyChain {
    PolicyChain::new(vec![Policy {
        entries: vec![PolicyStatement {
            prefix: None,
            ge: None,
            le: None,
            action: PolicyAction::Deny,
            match_community: vec![],
            match_as_path: None,
            match_neighbor_set: Some(
                NeighborSetMatch {
                    addresses: vec![],
                    remote_asns: vec![65099],
                    peer_groups: vec![],
                }
                .into(),
            ),
            match_route_type: None,
            match_evpn_route_type: None,
            match_rpki_validation: None,
            match_aspa_validation: None,
            match_as_path_length_ge: None,
            match_as_path_length_le: None,
            match_local_pref_ge: None,
            match_local_pref_le: None,
            match_med_ge: None,
            match_med_le: None,
            match_next_hop: None,
            modifications: RouteModifications::default(),
        }],
        default_action: PolicyAction::Permit,
    }])
}

/// A grouped member that goes dirty, misses a withdraw (recorded as a
/// group tombstone), and then moves to the per-peer path (its chain
/// becomes peer-context-dependent) carries its admitted withdrawal duty. The withdrawn key is in neither the
/// Loc-RIB nor the Adj-RIB-Out seeded from the regroup baseline, so
/// the residue is the ONLY record of the stale route — the per-peer
/// resync must emit its withdraw, or the route strands on the wire
/// until the session bounces.
#[tokio::test]
async fn oracle_dirty_leaver_extras_withdraw_on_per_peer_path() {
    tokio::time::pause();
    let cluster = Some(Ipv4Addr::new(192, 0, 2, 1));
    let scenario = async |o: &mut Oracle| {
        o.peer_up(A, false, true, None, 64).await;
        // C gets a capacity-1 channel so a jammed send fails try_reserve.
        o.peer_up(C, false, true, None, 1).await;
        // Drain the initial-dump EoR so the channel starts empty.
        let eor = o.drain_one(C).await;
        assert!(eor.announce.is_empty() && !eor.end_of_rib.is_empty());

        // Sync C to wire {p1, p2}: each lands and is drained, so the
        // channel empties between sends and C never goes dirty here.
        for n in 1..=2u8 {
            o.routes(A, vec![ibgp_route(pfx(n, 0), A, 100, vec![])], vec![])
                .await;
            o.drain_one(C).await;
        }
        // Jam: p3 lands in the cap-1 channel and is NOT drained.
        o.routes(A, vec![ibgp_route(pfx(3, 0), A, 100, vec![])], vec![])
            .await;
        // p1 withdrawn: C's emission fails against the full channel →
        // dirty, with the withdrawal recorded as a group tombstone.
        o.routes(A, vec![], vec![pfx(1, 0)]).await;
        // C's chain becomes peer-context-dependent (verdicts
        // unchanged): a grouped→per-peer move while dirty — the
        // tombstone rides C's extra-withdraw residue across it.
        o.replace_policy(C, Some(peer_context_permit_chain())).await;

        // Free the channel and let the resync timer fire.
        o.drain_before_recovery(C, RecoveryPath::InterruptedRegroup)
            .await;
        tokio::time::advance(Duration::from_secs(2)).await;
        o.quiesce().await;
        o.end_recovery(C).await;
    };
    let (grouped, ungrouped) = run_grouped_and_ungrouped(cluster, scenario).await;
    assert_route_parity(&grouped, &ungrouped);
    assert_eq!(
        fold(&grouped),
        fold(&ungrouped),
        "final advertised state must converge on both paths"
    );
    let c_final = fold(&grouped).get(&peer_v4(C)).cloned().unwrap_or_default();
    assert!(
        !c_final.contains_key(&(Prefix::V4(pfx(1, 0)), 0)),
        "the withdraw missed while dirty must reach the wire after the move to the per-peer path"
    );
    assert!(
        c_final.contains_key(&(Prefix::V4(pfx(2, 0)), 0)),
        "p2 (still best) must stay advertised"
    );
    assert!(
        c_final.contains_key(&(Prefix::V4(pfx(3, 0)), 0)),
        "p3 (still best) must stay advertised"
    );
}

/// Regroup-while-dirty where the tombstoned keys survive ONLY in the
/// carried extra-withdraw residue and every family's resync
/// enumeration is empty: the Loc-RIB emptied while the member was
/// dirty, the destination group's table is therefore empty, and the
/// regroup baseline snapshot is empty. The resync must still emit the
/// residue withdraws instead of dropping them on the empty-enumeration
/// early exit.
#[tokio::test]
async fn oracle_regroup_while_dirty_empty_enumeration_emits_residue_withdraws() {
    tokio::time::pause();
    let cluster = Some(Ipv4Addr::new(192, 0, 2, 1));
    let scenario = async |o: &mut Oracle| {
        o.peer_up(A, false, true, None, 64).await;
        // C gets a capacity-1 channel so a jammed send fails try_reserve.
        o.peer_up(C, false, true, None, 1).await;
        // Drain the initial-dump EoR so the channel starts empty.
        let eor = o.drain_one(C).await;
        assert!(eor.announce.is_empty() && !eor.end_of_rib.is_empty());

        // Sync C to wire {p1}.
        o.routes(A, vec![ibgp_route(pfx(1, 0), A, 100, vec![])], vec![])
            .await;
        o.drain_one(C).await;
        // Jam: p2 lands in the cap-1 channel and is NOT drained.
        o.routes(A, vec![ibgp_route(pfx(2, 0), A, 100, vec![])], vec![])
            .await;
        // p1 withdrawn: C's emission fails → dirty; tombstone {p1}.
        o.routes(A, vec![], vec![pfx(1, 0)]).await;
        // p2 withdrawn too: the Loc-RIB and the group table are now
        // both empty; tombstones {p1, p2}. C's resync attempt fails
        // against the still-full channel.
        o.routes(A, vec![], vec![pfx(2, 0)]).await;
        // Regroup while dirty: the baseline snapshot and the new
        // group's table are both empty — the tombstones survive only
        // as C's carried extra-withdraw residue.
        o.replace_policy(C, Some(deny_prefix_chain(pfx(9, 0))))
            .await;

        // Free the channel and let the resync timer fire.
        o.drain_before_recovery(C, RecoveryPath::InterruptedRegroup)
            .await;
        tokio::time::advance(Duration::from_secs(2)).await;
        o.quiesce().await;
        o.end_recovery(C).await;
    };
    let (grouped, ungrouped) = run_grouped_and_ungrouped(cluster, scenario).await;
    assert_route_parity(&grouped, &ungrouped);
    assert_eq!(
        fold(&grouped),
        fold(&ungrouped),
        "final advertised state must converge on both paths"
    );
    let c_final = fold(&grouped).get(&peer_v4(C)).cloned().unwrap_or_default();
    assert!(
        !c_final.contains_key(&(Prefix::V4(pfx(1, 0)), 0)),
        "the residue withdraw of p1 must be emitted, not dropped on the empty-enumeration exit"
    );
    assert!(
        !c_final.contains_key(&(Prefix::V4(pfx(2, 0)), 0)),
        "the residue withdraw of p2 must be emitted, not dropped on the empty-enumeration exit"
    );
}

/// A second peer joining an existing group whose chain sets a next-hop
/// override: the join replay must reproduce the override flags without
/// re-running policy (they ride the group table residue).
#[tokio::test]
async fn oracle_nh_override_survives_group_join_replay() {
    let chain = || {
        permit_all_with(RouteModifications {
            set_next_hop: Some(NextHopAction::Specific(IpAddr::V4(Ipv4Addr::new(
                198, 51, 100, 42,
            )))),
            ..RouteModifications::default()
        })
    };
    let scenario = async |o: &mut Oracle| {
        o.peer_up(A, false, true, None, 64).await;
        o.peer_up(D, true, false, Some(chain()), 64).await;
        o.routes(A, vec![ibgp_route(pfx(9, 0), A, 100, vec![])], vec![])
            .await;
        // E joins D's group (same eBGP + content-equal chain): its
        // initial dump replays the staged route WITH the nh override.
        o.peer_up(E, true, false, Some(chain()), 64).await;
    };
    let (grouped, ungrouped) =
        run_grouped_and_ungrouped(Some(Ipv4Addr::new(192, 0, 2, 1)), scenario).await;
    assert_route_parity(&grouped, &ungrouped);
    // Belt and braces: E's dump carries the override flag on both paths.
    let e_msgs = &grouped[&peer_v4(E)];
    let announced_with_flag = e_msgs.iter().flat_map(|m| &m.announce).any(|entry| {
        entry.5
            == Some(NextHopAction::Specific(IpAddr::V4(Ipv4Addr::new(
                198, 51, 100, 42,
            ))))
    });
    assert!(
        announced_with_flag,
        "join replay must reproduce the next-hop-override flag"
    );
}

/// The VPN kitchen-sink per-key sequence scenario (update-groups v2 slice
/// 1): initial VPN dump, flood, source-flip X→Y→X, same-peer relabel
/// (ADR-0077 re-advertise), attr mutate, withdraw, split horizon
/// (source inside the group), late joiner replay, RFC 7313 VPN route
/// refresh, member leave, regroup on policy change (content-equal
/// reinstall AND a genuine deny), and a GShut-style forced refresh —
/// grouped vs private per-key VPN event sequences must be identical.
#[tokio::test]
async fn oracle_vpn_streams_identical_across_group_lifecycle() {
    let cluster = Some(Ipv4Addr::new(192, 0, 2, 1));
    let modifying_chain = || {
        permit_all_with(RouteModifications {
            set_med: Some(77),
            communities_add: vec![0xFDE8_0001],
            ..RouteModifications::default()
        })
    };
    let scenario = async |o: &mut Oracle| {
        // Three RR clients (one group), a non-client (second group), an
        // iBGP peer with an attribute-modifying chain (third group) —
        // all VPN-capable, none RTC.
        o.peer_up_families(A, false, true, None, 64, vpn_sendable())
            .await;
        o.peer_up_families(B, false, true, None, 64, vpn_sendable())
            .await;
        o.peer_up_families(C, false, true, None, 64, vpn_sendable())
            .await;
        o.peer_up_families(D, false, false, None, 64, vpn_sendable())
            .await;
        o.peer_up_families(E, false, true, Some(modifying_chain()), 64, vpn_sendable())
            .await;

        // Flood from a member: split horizon inside the group.
        o.vpn_routes(
            A,
            vec![
                vpn_route(vpn_nlri(1, 100), A, 100, vec![]),
                vpn_route(vpn_nlri(2, 200), A, 100, vec![]),
            ],
            vec![],
        )
        .await;

        // Source flip X→Y (B takes over identity 1 with higher LP)...
        o.vpn_routes(B, vec![vpn_route(vpn_nlri(1, 100), B, 200, vec![])], vec![])
            .await;
        // ... and flip back Y→X (B withdraws its path).
        o.vpn_routes(B, vec![], vec![vpn_key(1, 100)]).await;

        // Same-peer relabel: identity 2 keeps its key, the label stack
        // changes — must re-advertise (label is data, not key).
        o.vpn_routes(A, vec![vpn_route(vpn_nlri(2, 999), A, 100, vec![])], vec![])
            .await;

        // Attribute change on the standing best (same source).
        o.vpn_routes(A, vec![vpn_route(vpn_nlri(2, 999), A, 150, vec![])], vec![])
            .await;

        // Late joiner into the client group: replay, not restage.
        o.peer_up_families(F, false, true, None, 64, vpn_sendable())
            .await;

        // RFC 7313 VPN route refresh, both group shapes: a grouped RR
        // client with own-sourced entries (split-horizon exclusion in
        // the replay) and the modified-chain peer (the replay must
        // reproduce the modified attributes from the staged residue
        // without re-running policy).
        o.route_refresh(A, Afi::Ipv4, Safi::MplsVpn).await;
        o.route_refresh(E, Afi::Ipv4, Safi::MplsVpn).await;

        // Withdraw identity 1 entirely.
        o.vpn_routes(A, vec![], vec![vpn_key(1, 100)]).await;

        // Member leaves (its VPN paths fall out of the Loc-RIB too).
        o.peer_down(B).await;

        // Regroup fast path: content-equal chain reinstall — no emission.
        o.replace_policy(E, Some(modifying_chain())).await;

        // Genuine regroup: C moves to a group whose chain denies the
        // identity-2 inner prefix — the one-shot diff withdraws it.
        o.replace_policy(
            C,
            Some(deny_prefix_chain(Ipv4Prefix::new(
                Ipv4Addr::new(10, 210, 2, 0),
                24,
            ))),
        )
        .await;

        // GShut-style forced re-emission (RefreshPeerOutbound).
        o.refresh_outbound(D).await;
    };
    let (grouped, ungrouped) = run_grouped_and_ungrouped(cluster, scenario).await;
    assert_route_parity(&grouped, &ungrouped);
    assert!(
        grouped
            .values()
            .any(|msgs| msgs.iter().any(|m| !m.vpn_announce.is_empty())),
        "scenario must exercise VPN outbound traffic"
    );
}

/// VPN dirty-member resync (channel-full → VPN tombstones → timer
/// resync): only C's named retry may replay announcements. Every withdrawal
/// needs prior admission, recovered state must match, and the missed announce
/// must reach the wire.
#[tokio::test]
async fn oracle_vpn_dirty_resync_converges_to_identical_state() {
    tokio::time::pause();
    let cluster = Some(Ipv4Addr::new(192, 0, 2, 1));
    let scenario = async |o: &mut Oracle| {
        o.peer_up_families(A, false, true, None, 64, vpn_sendable())
            .await;
        o.peer_up_families(B, false, true, None, 64, vpn_sendable())
            .await;
        // C gets a capacity-1 channel so a second update fails try_reserve.
        o.peer_up_families(C, false, true, None, 1, vpn_sendable())
            .await;
        // Drain the initial-dump EoR so the channel starts empty.
        let eor = o.drain_one(C).await;
        assert!(eor.vpn_announce.is_empty() && !eor.end_of_rib.is_empty());

        // Identity 1 lands in C's channel (fills it).
        o.vpn_routes(A, vec![vpn_route(vpn_nlri(1, 100), A, 100, vec![])], vec![])
            .await;
        // Identity 2 announce fails for C → C goes dirty.
        o.vpn_routes(A, vec![vpn_route(vpn_nlri(2, 200), A, 100, vec![])], vec![])
            .await;
        // Identity 1 withdrawn WHILE C is dirty → VPN tombstone.
        o.vpn_routes(A, vec![], vec![vpn_key(1, 100)]).await;

        // Free the channel and let the resync timer fire.
        let first = o
            .drain_before_recovery(C, RecoveryPath::QueueDeferral)
            .await;
        assert_eq!(
            first.vpn_announce.len(),
            1,
            "identity 1 was delivered before the jam"
        );
        tokio::time::advance(Duration::from_secs(2)).await;
        o.quiesce().await;
        o.end_recovery(C).await;
    };
    let (grouped, ungrouped) = run_grouped_and_ungrouped(cluster, scenario).await;
    assert_route_parity(&grouped, &ungrouped);
    assert_eq!(
        fold_vpn(&grouped),
        fold_vpn(&ungrouped),
        "final advertised VPN state must converge on both paths"
    );
    let c_final = fold_vpn(&grouped)
        .get(&peer_v4(C))
        .cloned()
        .unwrap_or_default();
    let key1 = format!("{:?}", vpn_nlri(1, 100).key());
    let key2 = format!("{:?}", vpn_nlri(2, 200).key());
    assert!(
        !c_final.contains_key(&key1),
        "tombstoned VPN identity must not survive the grouped resync"
    );
    assert!(
        c_final.contains_key(&key2),
        "the update lost to the full channel must be recovered by the resync"
    );
}

/// VPN sibling of the source-flip-lost-withdraw scenario: the jammed
/// member's own VPN route displaces another peer's for the same RD +
/// prefix identity, its member-scoped withdraw is lost to the full
/// channel, and the key stays IN the group table (invisible to VPN
/// tombstones) — the resync must still withdraw it.
#[tokio::test]
async fn oracle_vpn_source_flip_withdraw_lost_to_full_channel_recovers() {
    tokio::time::pause();
    let cluster = Some(Ipv4Addr::new(192, 0, 2, 1));
    let scenario = async |o: &mut Oracle| {
        o.peer_up_families(A, false, true, None, 64, vpn_sendable())
            .await;
        o.peer_up_families(B, false, true, None, 64, vpn_sendable())
            .await;
        // C gets a capacity-1 channel so a second update fails try_reserve.
        o.peer_up_families(C, false, true, None, 1, vpn_sendable())
            .await;
        // Drain the initial-dump EoR so the channel starts empty.
        let eor = o.drain_one(C).await;
        assert!(eor.vpn_announce.is_empty() && !eor.end_of_rib.is_empty());

        // Identity 1 from A lands in C's channel (fills it).
        o.vpn_routes(A, vec![vpn_route(vpn_nlri(1, 100), A, 100, vec![])], vec![])
            .await;
        // Source flip ONTO the jammed member: C's own path displaces
        // A's. C's member-scoped emission is a pure withdraw — lost to
        // the full channel, and NOT a table withdrawal.
        o.vpn_routes(C, vec![vpn_route(vpn_nlri(1, 100), C, 200, vec![])], vec![])
            .await;

        // Free the channel and let the resync timer fire.
        let first = o
            .drain_before_recovery(C, RecoveryPath::QueueDeferral)
            .await;
        assert_eq!(
            first.vpn_announce.len(),
            1,
            "identity 1 was delivered before the jam"
        );
        tokio::time::advance(Duration::from_secs(2)).await;
        // The adv(m) invariant recomputed from manager state must match
        // the folded emitted streams once the resync has run.
        o.check_vpn_invariant("post source-flip resync").await;
        o.end_recovery(C).await;
    };
    let (grouped, ungrouped) = run_grouped_and_ungrouped(cluster, scenario).await;
    assert_route_parity(&grouped, &ungrouped);
    assert_eq!(
        fold_vpn(&grouped),
        fold_vpn(&ungrouped),
        "final advertised VPN state must converge on both paths"
    );
    let c_final = fold_vpn(&grouped)
        .get(&peer_v4(C))
        .cloned()
        .unwrap_or_default();
    let key1 = format!("{:?}", vpn_nlri(1, 100).key());
    assert!(
        !c_final.contains_key(&key1),
        "the source-flip VPN withdraw lost to the full channel must be recovered by the resync"
    );
}

/// Passes that stage while the member is ALREADY dirty and its channel
/// is still full skip its emission. Their withdrawals ride the staging
/// tombstones and a source flip onto the member rides its extra-withdraw
/// residue, so the resync still folds to the per-peer path's exact
/// state.
#[tokio::test]
async fn oracle_vpn_passes_while_already_dirty_fold_exactly() {
    tokio::time::pause();
    let cluster = Some(Ipv4Addr::new(192, 0, 2, 1));
    let scenario = async |o: &mut Oracle| {
        o.peer_up_families(A, false, true, None, 64, vpn_sendable())
            .await;
        o.peer_up_families(B, false, true, None, 64, vpn_sendable())
            .await;
        o.peer_up_families(C, false, true, None, 1, vpn_sendable())
            .await;
        let eor = o.drain_one(C).await;
        assert!(eor.vpn_announce.is_empty() && !eor.end_of_rib.is_empty());

        // Identities 1 and 3 land in C's channel (fills it).
        o.vpn_routes(
            A,
            vec![
                vpn_route(vpn_nlri(1, 100), A, 100, vec![]),
                vpn_route(vpn_nlri(3, 300), A, 100, vec![]),
            ],
            vec![],
        )
        .await;
        // Identity 2 announce fails for C → C goes dirty.
        o.vpn_routes(A, vec![vpn_route(vpn_nlri(2, 200), A, 100, vec![])], vec![])
            .await;
        // Already dirty from here on.
        // Source flip ONTO C: the key stays in the group table.
        o.vpn_routes(C, vec![vpn_route(vpn_nlri(1, 100), C, 200, vec![])], vec![])
            .await;
        // Table withdrawal of an admitted identity (tombstone).
        o.vpn_routes(A, vec![], vec![vpn_key(3, 300)]).await;
        // Announce-then-withdraw of a never-admitted identity.
        o.vpn_routes(A, vec![vpn_route(vpn_nlri(4, 400), A, 100, vec![])], vec![])
            .await;
        o.vpn_routes(A, vec![], vec![vpn_key(4, 400)]).await;
        o.vpn_routes(A, vec![vpn_route(vpn_nlri(5, 500), A, 100, vec![])], vec![])
            .await;

        let first = o
            .drain_before_recovery(C, RecoveryPath::QueueDeferral)
            .await;
        assert_eq!(first.vpn_announce.len(), 2, "ids 1+3 preceded the jam");
        tokio::time::advance(Duration::from_secs(2)).await;
        o.check_vpn_invariant("post already-dirty resync").await;
        o.end_recovery(C).await;
    };
    let (grouped, ungrouped) = run_grouped_and_ungrouped(cluster, scenario).await;
    assert_route_parity(&grouped, &ungrouped);
    assert_eq!(
        fold_vpn(&grouped),
        fold_vpn(&ungrouped),
        "final advertised VPN state must converge on both paths"
    );
    let c_final = fold_vpn(&grouped)
        .get(&peer_v4(C))
        .cloned()
        .unwrap_or_default();
    let key = |n: u8, label: u32| format!("{:?}", vpn_nlri(n, label).key());
    assert!(
        !c_final.contains_key(&key(1, 100)),
        "the source flip onto the already-dirty member must be withdrawn"
    );
    assert!(
        !c_final.contains_key(&key(3, 300)),
        "the table withdrawal while dirty must be withdrawn"
    );
    assert!(!c_final.contains_key(&key(4, 400)));
    assert!(c_final.contains_key(&key(2, 200)));
    assert!(c_final.contains_key(&key(5, 500)));
}

/// RTC-negotiated peers group AND stage VPN (v2 slice 2), with the RFC
/// 4684 RT membership filter `Φ_m` applied per member at emit. A
/// wildcard-interest member receives the VPN table; a strict-empty-
/// membership member receives nothing — byte-identically to the
/// per-peer path (if Φ were dropped at any emit seam, the group table
/// would leak routes to the empty-membership peer and the streams
/// would diverge).
#[tokio::test]
async fn oracle_rtc_negotiated_vpn_filtered_at_emit() {
    let cluster = Some(Ipv4Addr::new(192, 0, 2, 1));
    let scenario = async |o: &mut Oracle| {
        // Source peer: VPN-capable, no RTC (its group DOES stage VPN).
        o.peer_up_families(A, false, true, None, 64, vpn_sendable())
            .await;
        // Two RTC-negotiated RR clients: B advertises wildcard interest,
        // C advertises nothing (strict empty membership).
        o.peer_up_families(B, false, true, None, 64, vpn_rtc_sendable())
            .await;
        o.peer_up_families(C, false, true, None, 64, vpn_rtc_sendable())
            .await;
        o.rtc_routes(B, vec![rtc_default(B)]).await;

        // VPN flood with an RT extended community + a unicast route
        // (the unicast dimension must keep grouping for RTC peers).
        o.vpn_routes(
            A,
            vec![vpn_route(
                vpn_nlri(7, 700),
                A,
                100,
                vec![0x0002_FDE8_0000_002A],
            )],
            vec![],
        )
        .await;
        o.routes(A, vec![ibgp_route(pfx(7, 0), A, 100, vec![])], vec![])
            .await;
    };
    let (grouped, ungrouped) = run_grouped_and_ungrouped(cluster, scenario).await;
    assert_route_parity(&grouped, &ungrouped);
    let vpn_count = |streams: &Streams, peer: Ipv4Addr| {
        streams[&peer_v4(peer)]
            .iter()
            .map(|m| m.vpn_announce.len())
            .sum::<usize>()
    };
    assert!(
        vpn_count(&grouped, B) > 0,
        "wildcard-interest RTC peer receives the VPN route"
    );
    assert_eq!(
        vpn_count(&grouped, C),
        0,
        "strict-empty-membership RTC peer receives no VPN routes"
    );
    // And the unicast dimension still groups the RTC peers (the gate is
    // VPN-staging-only, not a membership disqualifier).
    let mut grouped_oracle = Oracle::spawn(false, cluster);
    scenario(&mut grouped_oracle).await;
    let label_b = grouped_oracle.group_label(B).await;
    let label_c = grouped_oracle.group_label(C).await;
    assert!(
        label_b.starts_with("group:") && label_b == label_c,
        "RTC peers must still share a unicast update group (got {label_b} / {label_c})"
    );
    drop(grouped_oracle.finish().await);
}

/// iBGP full mesh (no cluster id): plain split horizon suppresses
/// iBGP-learned routes toward every iBGP peer; locally-injected and
/// eBGP-origin routes still flow. Exercises the no-RR key shape.
#[tokio::test]
async fn oracle_plain_ibgp_split_horizon_identical() {
    let scenario = async |o: &mut Oracle| {
        o.peer_up(A, false, false, None, 64).await;
        o.peer_up(B, false, false, None, 64).await;
        o.peer_up(E, true, false, None, 64).await;
        // iBGP-learned: suppressed toward A/B (split horizon, no RR),
        // advertised to the eBGP peer.
        o.routes(A, vec![ibgp_route(pfx(4, 0), A, 100, vec![])], vec![])
            .await;
        // An eBGP-origin route from E flows to the iBGP peers.
        let mut ebgp = ibgp_route(pfx(5, 0), E, 100, vec![]);
        ebgp.origin_type = RouteOrigin::Ebgp;
        o.routes(E, vec![ebgp], vec![]).await;
    };
    let (grouped, ungrouped) = run_grouped_and_ungrouped(None, scenario).await;
    assert_route_parity(&grouped, &ungrouped);
}

// ---------------------------------------------------------------------
// RTC churn (update-groups v2 slice 2): the RT-pass emit dimension.
// ---------------------------------------------------------------------

/// RT extended community `65000:n` (two-octet-AS route target).
const fn rt_ec(n: u64) -> u64 {
    0x0002_FDE8_0000_0000 | n
}

/// RTC interest NLRI covering exactly RT `65000:n` (full /96 prefix).
fn rtc_nlri_for(n: u64) -> RtcNlri {
    RtcNlri::new(65000, rt_ec(n), 96).unwrap()
}

fn rtc_key_for(n: u64) -> crate::route::RtcRibRouteKey {
    crate::route::RtcRibRouteKey {
        nlri: rtc_nlri_for(n),
        path_id: 0,
    }
}

/// A SAFI-132 advertisement of interest in RT `65000:n` from a peer.
fn rtc_interest(src: Ipv4Addr, n: u64) -> RtcRibRoute {
    RtcRibRoute {
        nlri: rtc_nlri_for(n),
        ..rtc_default(src)
    }
}

async fn setup_rtc_churn(o: &mut Oracle) {
    // A: VPN source (no RTC). B/C/D: RTC RR clients, one group.
    // E: RTC RR client with a modifying chain — its own group.
    o.peer_up_families(A, false, true, None, 64, vpn_sendable())
        .await;
    for peer in [B, C, D] {
        o.peer_up_families(peer, false, true, None, 64, vpn_rtc_sendable())
            .await;
    }
    o.peer_up_families(
        E,
        false,
        true,
        Some(permit_all_with(RouteModifications {
            set_med: Some(42),
            ..RouteModifications::default()
        })),
        64,
        vpn_rtc_sendable(),
    )
    .await;

    // Memberships: B{RT1}, C{default}, D strict-empty, E{RT2}.
    o.rtc_routes(B, vec![rtc_interest(B, 1)]).await;
    o.rtc_routes(C, vec![rtc_default(C)]).await;
    o.rtc_routes(E, vec![rtc_interest(E, 2)]).await;
    // Complete each initial membership table (including D's empty one)
    // so its VPN EoR can precede the enhanced refresh below.
    for peer in [B, C, D, E] {
        o.tx.send(RibUpdate::EndOfRib {
            peer: peer_v4(peer),
            session_id: SESSION,
            afi: Afi::Ipv4,
            safi: Safi::RtConstrain,
        })
        .await
        .unwrap();
    }
    o.check_vpn_invariant("memberships installed").await;
}

/// The RTC-churn kitchen sink (design §5): membership widen / narrow /
/// default add+remove / strict-empty, RT flip via route attr change,
/// RFC 7313 refresh under heterogeneous memberships, GR re-establish
/// with preserved SAFI-132 state, membership change racing a source
/// flip in the same manager queue, and a regroup join with pre-existing
/// membership — exact per-peer streams grouped vs forced-ungrouped,
/// with the adv(m) invariant checked after every step.
#[tokio::test]
async fn oracle_rtc_churn_streams_identical() {
    let cluster = Some(Ipv4Addr::new(192, 0, 2, 1));
    let scenario = async |o: &mut Oracle| {
        setup_rtc_churn(o).await;

        // Flood: identities across the RT pool (incl. RT-less id 4,
        // which only the default membership may receive).
        o.vpn_routes(
            A,
            vec![
                vpn_route(vpn_nlri(1, 100), A, 100, vec![rt_ec(1)]),
                vpn_route(vpn_nlri(2, 200), A, 100, vec![rt_ec(2)]),
                vpn_route(vpn_nlri(3, 300), A, 100, vec![rt_ec(1), rt_ec(2)]),
                vpn_route(vpn_nlri(4, 400), A, 100, vec![]),
                vpn_route(vpn_nlri(5, 500), A, 100, vec![rt_ec(3)]),
            ],
            vec![],
        )
        .await;
        o.check_vpn_invariant("initial flood").await;

        // Membership widen: B += RT2 (id 2 newly passes; id 3 already
        // held via RT1 — no re-announce).
        o.rtc_routes(B, vec![rtc_interest(B, 2)]).await;
        o.check_vpn_invariant("widen B += RT2").await;

        // Membership narrow: B −= RT1 (id 1 withdrawn; id 3 retained
        // via RT2).
        o.rtc_routes_full(B, vec![], vec![rtc_key_for(1)]).await;
        o.quiesce().await;
        o.check_vpn_invariant("narrow B -= RT1").await;

        // RT flip via route attr change: id 1 moves RT1 → RT2 (into
        // Φ_B/Φ_E, C re-announces the changed attrs, D silent); id 5
        // moves RT3 → RT1 (out of everyone's Φ but C's default).
        o.vpn_routes(
            A,
            vec![
                vpn_route(vpn_nlri(1, 100), A, 100, vec![rt_ec(2)]),
                vpn_route(vpn_nlri(5, 500), A, 100, vec![rt_ec(1)]),
            ],
            vec![],
        )
        .await;
        o.check_vpn_invariant("RT flip via attr change").await;

        // Default-NLRI remove: C collapses to strict empty (withdraws
        // everything), then re-declares interest in RT2.
        o.rtc_routes_full(
            C,
            vec![],
            vec![crate::route::RtcRibRouteKey {
                nlri: RtcNlri::DEFAULT,
                path_id: 0,
            }],
        )
        .await;
        o.quiesce().await;
        o.check_vpn_invariant("default removed from C").await;
        o.rtc_routes(C, vec![rtc_interest(C, 2)]).await;
        o.check_vpn_invariant("C += RT2").await;

        // RFC 7313 refresh under heterogeneous memberships.
        o.route_refresh(B, Afi::Ipv4, Safi::MplsVpn).await;
        o.route_refresh(C, Afi::Ipv4, Safi::MplsVpn).await;
        o.route_refresh(D, Afi::Ipv4, Safi::MplsVpn).await;
        o.check_vpn_invariant("heterogeneous VPN refresh").await;

        // GR re-establish: B's SAFI-132 interest survives as stale and
        // the re-derived Φ gates the initial-dump replay.
        o.graceful_restart(B).await;
        o.peer_up_families(B, false, true, None, 64, vpn_rtc_sendable())
            .await;
        o.check_vpn_invariant("GR re-establish of B").await;

        // Membership change racing a source flip in the same queue
        // (FIFO-deterministic; no quiesce between).
        o.rtc_routes_full(D, vec![rtc_interest(D, 2)], vec![]).await;
        o.vpn_routes_no_quiesce(A, vec![vpn_route(vpn_nlri(2, 201), A, 150, vec![rt_ec(2)])])
            .await;
        o.quiesce().await;
        o.check_vpn_invariant("membership racing source flip").await;

        // Regroup join with pre-existing membership: E's chain reverts
        // to the group default — the one-shot diff runs under Φ_E.
        o.replace_policy(E, None).await;
        o.check_vpn_invariant("E regroups with pre-existing membership")
            .await;
    };
    let (grouped, ungrouped) = run_grouped_and_ungrouped(cluster, scenario).await;
    assert_route_parity(&grouped, &ungrouped);
    let brackets = [
        rustbgpd_wire::RouteRefreshSubtype::BoRR,
        rustbgpd_wire::RouteRefreshSubtype::EoRR,
    ]
    .map(|marker| (Afi::Ipv4, Safi::MplsVpn, marker));
    for peer in [B, C, D] {
        assert!(
            grouped[&peer_v4(peer)]
                .iter()
                .any(|msg| msg.refresh_markers == brackets),
            "missing VPN refresh brackets for {peer}"
        );
    }
    assert!(
        grouped
            .values()
            .any(|msgs| msgs.iter().any(|m| !m.vpn_announce.is_empty())),
        "scenario must exercise VPN outbound traffic"
    );
}

/// Membership change WHILE dirty (design §2.3): the grouped path skips
/// the delta walk (Φ updated; the pending resync emits against current
/// Φ, withdrawing only Φ-failing keys C previously admitted). Within the
/// named retry interval announcements may replay; final VPN state must converge, the
/// Φ-failing key must be withdrawn, and the jammed announce recovered.
#[tokio::test]
async fn oracle_rtc_membership_change_while_dirty_converges() {
    tokio::time::pause();
    let cluster = Some(Ipv4Addr::new(192, 0, 2, 1));
    let scenario = async |o: &mut Oracle| {
        o.peer_up_families(A, false, true, None, 64, vpn_sendable())
            .await;
        o.peer_up_families(B, false, true, None, 64, vpn_rtc_sendable())
            .await;
        // C: capacity-2 channel — the RTC-capable initial dump takes
        // two messages (the default-RTC dump, then the EoR), so two
        // slots keep C clean until the deliberate jam below.
        o.peer_up_families(C, false, true, None, 2, vpn_rtc_sendable())
            .await;
        let dump = o.drain_one(C).await;
        assert!(dump.vpn_announce.is_empty(), "got {:?}", normalize(&dump));
        let eor = o.drain_one(C).await;
        assert!(!eor.end_of_rib.is_empty(), "got {:?}", normalize(&eor));
        // C interested in RT1 + RT2 (no VPN routes yet — no emission).
        o.rtc_routes(C, vec![rtc_interest(C, 1), rtc_interest(C, 2)])
            .await;
        o.rtc_routes(B, vec![rtc_default(B)]).await;

        // id 1 + id 2 land in C's channel; id 3 fills the second slot.
        o.vpn_routes(
            A,
            vec![
                vpn_route(vpn_nlri(1, 100), A, 100, vec![rt_ec(1)]),
                vpn_route(vpn_nlri(2, 200), A, 100, vec![rt_ec(2)]),
            ],
            vec![],
        )
        .await;
        o.vpn_routes(
            A,
            vec![vpn_route(vpn_nlri(3, 300), A, 100, vec![rt_ec(1)])],
            vec![],
        )
        .await;
        // id 4 announce fails for C → C goes dirty.
        o.vpn_routes(
            A,
            vec![vpn_route(vpn_nlri(4, 400), A, 100, vec![rt_ec(1)])],
            vec![],
        )
        .await;
        // Membership narrows WHILE dirty: C −= RT2 (id 2 must not
        // survive the resync).
        o.rtc_routes_full(C, vec![], vec![rtc_key_for(2)]).await;
        o.quiesce().await;

        // Free the channel and let the resync timer fire.
        let first = o.drain_one(C).await;
        assert_eq!(
            first.vpn_announce.len(),
            2,
            "ids 1+2 were delivered before the jam"
        );
        let second = o
            .drain_before_recovery(C, RecoveryPath::QueueDeferral)
            .await;
        assert_eq!(second.vpn_announce.len(), 1, "id 3 was delivered too");
        tokio::time::advance(Duration::from_secs(2)).await;
        o.quiesce().await;
        o.check_vpn_invariant("post-resync").await;
        o.end_recovery(C).await;
    };
    let (grouped, ungrouped) = run_grouped_and_ungrouped(cluster, scenario).await;
    assert_route_parity(&grouped, &ungrouped);
    assert_eq!(
        fold_vpn(&grouped),
        fold_vpn(&ungrouped),
        "final advertised VPN state must converge on both paths"
    );
    let c_final = fold_vpn(&grouped)
        .get(&peer_v4(C))
        .cloned()
        .unwrap_or_default();
    let key = |n: u8, label: u32| format!("{:?}", vpn_nlri(n, label).key());
    assert!(
        c_final.contains_key(&key(1, 100)),
        "Φ-passing id 1 must survive"
    );
    assert!(
        !c_final.contains_key(&key(2, 200)),
        "the key that left Φ while dirty must be withdrawn by the resync backstop"
    );
    assert!(c_final.contains_key(&key(3, 300)), "id 3 must survive");
    assert!(
        c_final.contains_key(&key(4, 400)),
        "the update lost to the full channel must be recovered by the resync"
    );
}

/// A membership widen whose announce-only delta is lost to a full channel
/// has no withdraw duty to carry, so it must mark the member dirty without
/// creating an empty extra-withdraw entry: readers test that map by key.
#[tokio::test]
async fn rtc_announce_only_delta_lost_to_full_channel_leaves_no_extra_withdraw_entry() {
    tokio::time::pause();
    let mut o = Oracle::spawn(false, Some(Ipv4Addr::new(192, 0, 2, 1)));
    o.peer_up_families(A, false, true, None, 64, vpn_sendable())
        .await;
    o.peer_up_families(B, false, true, None, 64, vpn_rtc_sendable())
        .await;
    // C's capacity-2 channel is left holding its initial dump and EoR, so
    // the next send to it fails.
    o.peer_up_families(C, false, true, None, 2, vpn_rtc_sendable())
        .await;
    // Strict-empty membership: the staged route reaches neither B nor C.
    let route = vpn_route(vpn_nlri(1, 100), A, 100, vec![rt_ec(1)]);
    o.vpn_routes(A, vec![route.clone()], vec![]).await;
    let (dirty, _, _, _, _, extra_withdraw_peers) = o.terminal_health().await;
    assert_eq!(
        (dirty, extra_withdraw_peers),
        (0, 0),
        "clean before the widen"
    );

    // C widens to RT1: one announce, no withdraws, and the send fails.
    o.rtc_routes(C, vec![rtc_interest(C, 1)]).await;
    // This intentionally jammed snapshot is not terminal: RTC distribution
    // also retained whole-family debt before C's own-source filter could run.
    let (reply, health) = oneshot::channel();
    o.tx.send(RibUpdate::TestQueryOutboundHealth { reply })
        .await
        .unwrap();
    let (dirty, _, _, _, _, extra_withdraw_peers) = health.await.unwrap();
    assert_eq!(dirty, 1, "the lost delta must leave C dirty for the resync");
    assert_eq!(
        extra_withdraw_peers, 0,
        "an announce-only delta must not create an extra-withdraw entry"
    );
    // Free C's initial messages and let the production timer recover both
    // the missed VPN delta and its pending RTC recheck.
    o.drain_available();
    tokio::time::advance(Duration::from_secs(2)).await;
    assert_eq!(o.terminal_health().await, (0, 0, 0, 0, 0, 0));
    o.drain_available();
    // A further idle tick must not replay the completed announcement.
    tokio::time::advance(Duration::from_secs(2)).await;
    assert_eq!(o.terminal_health().await, (0, 0, 0, 0, 0, 0));
    let streams = o.finish().await;
    let received = &streams[&peer_v4(C)];
    let expected = normalize(&OutboundRouteUpdate {
        vpn_announce: vec![route].into(),
        ..OutboundRouteUpdate::default()
    });
    assert_eq!(
        received
            .iter()
            .flat_map(|message| message.vpn_announce.iter().cloned())
            .collect::<Vec<_>>(),
        expected.vpn_announce,
        "the missed VPN announcement is delivered exactly once"
    );
    assert!(
        received
            .iter()
            .all(|message| message.vpn_withdraw.is_empty()),
        "an announce-only recovery never withdraws a VPN route"
    );
}

/// A member that leaves its group dirty with an empty advertised view has
/// no withdraw duty to carry, so the regroup must not create an empty
/// extra-withdraw entry: readers test that map by key.
#[tokio::test]
async fn dirty_leaver_with_empty_view_leaves_no_extra_withdraw_entry() {
    tokio::time::pause();
    let mut o = Oracle::spawn(false, Some(Ipv4Addr::new(192, 0, 2, 1)));
    o.peer_up(A, false, true, None, 64).await;
    o.peer_up(B, false, true, None, 64).await;
    // C's policy denies the only route, so its group table and advertised
    // view stay empty. Its capacity-1 channel is left holding the initial
    // EoR, so the forced resync below cannot be sent: C goes dirty with
    // nothing advertised and no group tombstones.
    o.peer_up(C, false, true, Some(deny_prefix_chain(pfx(1, 0))), 1)
        .await;
    o.routes(A, vec![ibgp_route(pfx(1, 0), A, 100, vec![])], vec![])
        .await;
    o.refresh_outbound(C).await;
    let (dirty, _, _, _, _, extra_withdraw_peers) = o.terminal_health().await;
    assert_eq!(
        (dirty, extra_withdraw_peers),
        (1, 0),
        "dirty, no residue yet"
    );

    // Regroup while dirty into B's group: the baseline snapshot is empty,
    // and the destination's announce is lost to the still-full channel, so
    // C stays dirty.
    o.replace_policy(C, None).await;
    let (dirty, _, _, _, _, extra_withdraw_peers) = o.terminal_health().await;
    assert_eq!(dirty, 1, "C is still dirty after the regroup");
    assert_eq!(
        extra_withdraw_peers, 0,
        "an empty baseline must not create an extra-withdraw entry"
    );
    o.finish().await;
}

/// Kill criterion (b), design §6.2: a single member's membership flip
/// at 100k staged VPN routes emits ONLY the minimal RFC 4684 delta —
/// one message, announce-only on widen / withdraw-only on narrow, with
/// ZERO export-policy evaluations (the ADR-0096 live eval counters of
/// every installed chain are unchanged) and the group table untouched.
#[expect(
    clippy::cast_possible_truncation,
    reason = "synthetic RD/prefix bytes are deliberate low-byte extractions"
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rtc_membership_flip_at_scale_emits_delta_only_zero_evals() {
    const N: u32 = 100_000;
    const RT_POOL: u64 = 64;
    let cluster = Some(Ipv4Addr::new(192, 0, 2, 1));
    let chain = || permit_all_with(RouteModifications::default());
    let mut o = Oracle::spawn(false, cluster);
    o.peer_up_families(A, false, true, None, 512, vpn_sendable())
        .await;
    // B (default interest) and C ({RT1}) group together: content-equal
    // chains, same sendable set.
    o.peer_up_families(B, false, true, Some(chain()), 512, vpn_rtc_sendable())
        .await;
    o.peer_up_families(C, false, true, Some(chain()), 512, vpn_rtc_sendable())
        .await;
    o.rtc_routes(B, vec![rtc_default(B)]).await;
    o.rtc_routes(C, vec![rtc_interest(C, 1)]).await;

    // Flood N identities over an RT pool of 64, in chunks.
    let mut i = 0u32;
    while i < N {
        let hi = (i + 512).min(N);
        let batch: Vec<VpnRibRoute> = (i..hi)
            .map(|k| {
                vpn_route(
                    VpnNlri {
                        labels: vec![MplsLabelEntry::try_new(16 + (k % 1000), 0, true).unwrap()],
                        route_distinguisher: RouteDistinguisher([
                            0,
                            0,
                            0xFD,
                            0xE8,
                            (k >> 24) as u8,
                            (k >> 16) as u8,
                            (k >> 8) as u8,
                            k as u8,
                        ]),
                        prefix: VpnPrefix::v4(
                            Ipv4Addr::new(
                                10u8.wrapping_add((k >> 16) as u8),
                                (k >> 8) as u8,
                                k as u8,
                                0,
                            ),
                            24,
                        )
                        .unwrap(),
                    },
                    A,
                    100,
                    vec![rt_ec(u64::from(k) % RT_POOL)],
                )
            })
            .collect();
        i = hi;
        o.vpn_routes_no_quiesce(A, batch).await;
    }
    o.quiesce().await;
    o.drain_collected();
    let msgs_before = o.collected.get(&peer_v4(C)).map_or(0, Vec::len);
    // B and C share one group counter instance. Observe one representative
    // member: summing both operator-visible aliases would double-count the
    // same real group evaluation after each RTC reflection.
    let evals_before = o.export_policy_evals_for(C).await;
    assert!(evals_before > 0, "the flood must have evaluated the chain");

    let per_rt = |n: u64| (0..N).filter(|k| u64::from(*k) % RT_POOL == n).count();

    // Widen: C += RT2 → exactly one announce-only message of the RT2
    // share, zero evals.
    o.rtc_routes(C, vec![rtc_interest(C, 2)]).await;
    o.quiesce().await;
    o.drain_collected();
    let c_msgs = &o.collected[&peer_v4(C)];
    assert_eq!(
        c_msgs.len(),
        msgs_before + 1,
        "membership widen must emit exactly one message"
    );
    let widen = &c_msgs[msgs_before];
    assert_eq!(widen.vpn_announce.len(), per_rt(2), "announce-only delta");
    assert!(widen.vpn_withdraw.is_empty(), "widen must not withdraw");
    // The VPN membership delta itself runs ZERO evaluations. The +1 is
    // the SAFI-132 route itself: C's new interest NLRI reflects to B
    // (one RTC staging eval) — identical on the per-peer path, and not
    // a VPN restage.
    assert_eq!(
        o.export_policy_evals_for(C).await,
        evals_before + 1,
        "membership widen must add only the SAFI-132 reflection eval, zero VPN evals"
    );

    // Narrow: C −= RT1 → exactly one withdraw-only message.
    o.rtc_routes_full(C, vec![], vec![rtc_key_for(1)]).await;
    o.quiesce().await;
    o.drain_collected();
    let c_msgs = &o.collected[&peer_v4(C)];
    assert_eq!(c_msgs.len(), msgs_before + 2);
    let narrow = &c_msgs[msgs_before + 1];
    assert!(narrow.vpn_announce.is_empty(), "narrow must not announce");
    assert_eq!(narrow.vpn_withdraw.len(), per_rt(1), "withdraw-only delta");
    // A SAFI-132 withdraw stages no eval (withdraw-if-present precedes
    // the policy check), so the narrow is exactly zero evals.
    assert_eq!(
        o.export_policy_evals_for(C).await,
        evals_before + 1,
        "membership narrow must run ZERO export-policy evaluations"
    );

    o.check_vpn_invariant("post narrow").await;
    drop(o.finish().await);
}

// ---------------------------------------------------------------------
// ADR-0126 Phase 3 pre-flip pins: per-client-best overlap scenarios.
// See the module doc — ungrouped-vs-ungrouped today, the grouping
// equivalence proof after the classifier flip.
// ---------------------------------------------------------------------

/// Community tagged onto a Loc-RIB best so a member chain can deny it:
/// 65000:99 (mirrors the `per_client_best` unit fixtures).
const PCB_DENIED_COMMUNITY: u32 = 0xFDE8_0063;

/// Export chain denying routes tagged 65000:99, permitting the rest.
fn deny_tagged_chain() -> PolicyChain {
    PolicyChain::new(vec![Policy {
        entries: vec![PolicyStatement {
            prefix: None,
            ge: None,
            le: None,
            action: PolicyAction::Deny,
            match_community: vec![CommunityMatch::Standard {
                value: PCB_DENIED_COMMUNITY,
            }],
            match_as_path: None,
            match_neighbor_set: None,
            match_route_type: None,
            match_evpn_route_type: None,
            match_rpki_validation: None,
            match_aspa_validation: None,
            match_as_path_length_ge: None,
            match_as_path_length_le: None,
            match_local_pref_ge: None,
            match_local_pref_le: None,
            match_med_ge: None,
            match_med_le: None,
            match_next_hop: None,
            modifications: RouteModifications::default(),
        }],
        default_action: PolicyAction::Permit,
    }])
}

/// An eBGP route-server candidate: no `LOCAL_PREF`, ranked by AS-path
/// length, optional standard communities.
pub(super) fn rs_route(
    prefix: Ipv4Prefix,
    src: Ipv4Addr,
    asns: Vec<u32>,
    communities: Vec<u32>,
) -> Route {
    let mut attributes = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(asns)],
        }),
    ];
    if !communities.is_empty() {
        attributes.push(PathAttribute::Communities(communities));
    }
    Route {
        prefix: Prefix::V4(prefix),
        next_hop: IpAddr::V4(src),
        link_local_next_hop: None,
        next_hop_scope: None,
        peer: peer_v4(src),
        attributes: AttrSet::new(attributes),
        received_at: crate::route::ReceivedAt::now(),
        origin_type: RouteOrigin::Ebgp,
        peer_router_id: crate::test_support::session_router_id(IpAddr::V4(src)),
        is_stale: false,
        status: crate::route::PathStatus::default(),
        path_id: 0,
        validation_state: rustbgpd_wire::RpkiValidation::NotFound,
        aspa_state: rustbgpd_wire::AspaValidation::Unknown,
        received_as_path: None,
        aspa_context: crate::route::AspaContextId::DEFAULT,
    }
}

/// An overlap candidate ranked by AS-path length: rank 1 wins best
/// path, higher ranks lose in order.
pub(super) fn ranked(prefix: Ipv4Prefix, src: Ipv4Addr, rank: u32) -> Route {
    rs_route(prefix, src, vec![65000 + rank; rank as usize], vec![])
}

/// Bring up a per-client-best route-server member (eBGP, no RR).
pub(super) async fn pcb_peer_up(
    o: &mut Oracle,
    peer: Ipv4Addr,
    export_policy: Option<PolicyChain>,
    capacity: usize,
) {
    o.peer_up_families_generation_with_features(
        peer,
        SESSION,
        true,
        false,
        export_policy,
        capacity,
        ipv4_sendable(),
        OraclePeerFeatures {
            per_client_best: true,
            ..OraclePeerFeatures::default()
        },
    )
    .await;
}

/// The member's final advertised source for a prefix in the folded state.
fn folded_src(state: &FoldedState, member: Ipv4Addr, prefix: Ipv4Prefix) -> Option<IpAddr> {
    state
        .get(&peer_v4(member))
        .and_then(|table| table.get(&(Prefix::V4(prefix), 0)))
        .map(|(_, src, _, _)| *src)
        .map(PeerId::addr)
}

/// The ordered sequence of announce sources on a member's wire.
fn src_seq(streams: &Streams, member: Ipv4Addr) -> Vec<PeerId> {
    streams[&peer_v4(member)]
        .iter()
        .flat_map(|msg| &msg.announce)
        .map(|entry| entry.3)
        .collect()
}

/// Steady state under overlap: three members announce p1 with
/// rank-differentiated paths, two announce p2. Each member's stream
/// shows the runner-up substitution — the source of the best receives
/// the second-best candidate, everyone else the best.
#[tokio::test]
async fn oracle_pcb_steady_state_overlap_substitutes_runner_up() {
    let scenario = async |o: &mut Oracle| {
        pcb_peer_up(o, A, None, 64).await;
        pcb_peer_up(o, B, None, 64).await;
        pcb_peer_up(o, C, None, 64).await;
        // p1: three overlapping candidates, ranked A > B > C.
        o.routes(A, vec![ranked(pfx(1, 0), A, 1)], vec![]).await;
        o.routes(B, vec![ranked(pfx(1, 0), B, 2)], vec![]).await;
        o.routes(C, vec![ranked(pfx(1, 0), C, 3)], vec![]).await;
        // p2: two candidates, ranked B > C (A sources nothing).
        o.routes(B, vec![ranked(pfx(2, 0), B, 1)], vec![]).await;
        o.routes(C, vec![ranked(pfx(2, 0), C, 2)], vec![]).await;
    };
    let (grouped, ungrouped) = run_grouped_and_ungrouped(None, scenario).await;
    assert_route_parity(&grouped, &ungrouped);
    let folded = fold(&grouped);
    // p1: A (source of the best) gets the runner-up; B and C get the best.
    assert_eq!(folded_src(&folded, A, pfx(1, 0)), Some(IpAddr::V4(B)));
    assert_eq!(folded_src(&folded, B, pfx(1, 0)), Some(IpAddr::V4(A)));
    assert_eq!(folded_src(&folded, C, pfx(1, 0)), Some(IpAddr::V4(A)));
    // p2: B (source of the best) gets the runner-up; A and C get the best.
    assert_eq!(folded_src(&folded, A, pfx(2, 0)), Some(IpAddr::V4(B)));
    assert_eq!(folded_src(&folded, B, pfx(2, 0)), Some(IpAddr::V4(C)));
    assert_eq!(folded_src(&folded, C, pfx(2, 0)), Some(IpAddr::V4(B)));
}

/// The winner's source withdraws: the runner-up promotes. The
/// promoted winner's source flips into the former runner-up's slot as
/// an implicit replace; everyone else converges on the promoted
/// winner. No withdraw ever reaches any wire.
///
/// A clean winner promotion must suppress an unchanged runner-up already
/// advertised to the former winner's source; it has no recovery exemption.
#[tokio::test]
async fn oracle_pcb_best_source_withdraw_promotes_runner_up() {
    let scenario = async |o: &mut Oracle| {
        pcb_peer_up(o, A, None, 64).await;
        pcb_peer_up(o, B, None, 64).await;
        pcb_peer_up(o, C, None, 64).await;
        o.routes(A, vec![ranked(pfx(1, 0), A, 1)], vec![]).await;
        o.routes(B, vec![ranked(pfx(1, 0), B, 2)], vec![]).await;
        o.routes(C, vec![ranked(pfx(1, 0), C, 3)], vec![]).await;
        // The winner's source withdraws: B's candidate promotes.
        o.routes(A, vec![], vec![pfx(1, 0)]).await;
    };
    let (grouped, ungrouped) = run_grouped_and_ungrouped(None, scenario).await;
    assert_route_parity(&grouped, &ungrouped);
    assert_eq!(src_seq(&grouped, A), vec![peer_v4(B)]);
    assert_eq!(src_seq(&grouped, B), vec![peer_v4(A), peer_v4(C)]);
    assert_eq!(src_seq(&grouped, C), vec![peer_v4(A), peer_v4(B)]);
    let folded = fold(&grouped);
    assert_eq!(
        folded,
        fold(&ungrouped),
        "final advertised state must converge on both paths"
    );
    // A (source of the withdrawn best) holds the promoted winner it
    // already had as the substitution.
    assert_eq!(folded_src(&folded, A, pfx(1, 0)), Some(IpAddr::V4(B)));
    // B — the promoted winner's source — ends on the former
    // runner-up's slot content (C's route).
    assert_eq!(folded_src(&folded, B, pfx(1, 0)), Some(IpAddr::V4(C)));
    // C converges on the promoted winner.
    assert_eq!(folded_src(&folded, C, pfx(1, 0)), Some(IpAddr::V4(B)));
    for member in [A, B, C] {
        assert!(
            grouped[&peer_v4(member)]
                .iter()
                .all(|msg| msg.unicast_withdrawals().next().is_none()),
            "promotion is an implicit replace at path_id 0 — never withdraw+announce"
        );
    }
}

/// An unchanged policy strips its match community, leaving identical Route
/// fields while the separately carried export action changes in both directions.
#[tokio::test]
async fn oracle_action_only_pcb_lane_change_and_promotion() {
    const SELF_TAG: u32 = 0xFDE8_0064;
    for initially_self in [false, true] {
        let mut runs = Vec::new();
        for force_ungrouped in [false, true] {
            let mut policy = permit_all_with(RouteModifications {
                communities_remove: vec![SELF_TAG],
                ..RouteModifications::default()
            });
            let mut tagged = policy.policies[0].policy.entries[0].clone();
            tagged.match_community = vec![CommunityMatch::Standard { value: SELF_TAG }];
            tagged.modifications.set_next_hop = Some(NextHopAction::Self_);
            policy.policies[0].policy.entries.insert(0, tagged);
            let candidate = |use_self: bool| {
                rs_route(
                    pfx(1, 0),
                    B,
                    vec![65002; 2],
                    if use_self { vec![SELF_TAG] } else { vec![] },
                )
            };
            let mut o = Oracle::spawn(force_ungrouped, None);
            for peer in [A, B, C] {
                pcb_peer_up(&mut o, peer, Some(policy.clone()), 64).await;
            }
            assert_eq!(
                o.group_label(A).await.starts_with("group:"),
                !force_ungrouped
            );
            o.routes(A, vec![ranked(pfx(1, 0), A, 1)], vec![]).await;
            o.routes(B, vec![candidate(initially_self)], vec![]).await;
            let initial = o.drain_peer_available(A).await;
            let initial: Vec<_> = initial.iter().flat_map(|msg| &msg.announce).collect();
            assert_eq!(initial.len(), 1);
            let initial = initial[0].clone();
            assert_eq!(initial.5, initially_self.then_some(NextHopAction::Self_));

            // The same policy strips its guard community, so only the
            // separately carried action changes on B's exported candidate.
            o.routes(B, vec![candidate(!initially_self)], vec![]).await;
            let changed = o.drain_peer_available(A).await;
            assert!(
                changed
                    .iter()
                    .all(|msg| msg.unicast_withdrawals().next().is_none())
            );
            let changed: Vec<_> = changed.iter().flat_map(|msg| &msg.announce).collect();
            assert_eq!(
                changed.len(),
                1,
                "the changed action must reannounce its key exactly once"
            );
            assert_eq!(
                changed[0].5,
                (!initially_self).then_some(NextHopAction::Self_)
            );
            assert_eq!(
                (
                    &changed[0].0,
                    changed[0].1,
                    changed[0].2,
                    changed[0].3,
                    &changed[0].4
                ),
                (&initial.0, initial.1, initial.2, initial.3, &initial.4)
            );
            o.routes(A, vec![], vec![pfx(1, 0)]).await;
            let promotion = o.drain_peer_available(A).await;
            assert!(
                promotion.iter().all(
                    |msg| msg.announce.is_empty() && msg.unicast_withdrawals().next().is_none()
                ),
                "promotion must not duplicate the already admitted action"
            );

            // Explicit refresh repeats the now-admitted action, after its
            // ordinary transition and without an intermediate withdrawal.
            o.refresh_outbound(A).await;
            let replay = o.drain_peer_available(A).await;
            let replay: Vec<_> = replay.iter().flat_map(|msg| &msg.announce).collect();
            assert_eq!(replay.len(), 1);
            let replay = replay[0];
            assert_eq!(replay.5, (!initially_self).then_some(NextHopAction::Self_));
            assert_eq!(
                (&replay.0, replay.1, replay.2, replay.3, &replay.4),
                (&initial.0, initial.1, initial.2, initial.3, &initial.4),
                "the post-policy Route fields stay equal despite the changed action"
            );
            runs.push(o.finish().await);
        }
        assert_route_parity(&runs[0], &runs[1]);
    }
}

/// One source update changes raw selection rank and policy action together;
/// export normalization hides the rank/tag changes from the Route comparison.
#[tokio::test]
async fn oracle_action_only_same_update_pcb_winner_promotion() {
    const SELF_TAG: u32 = 0xFDE8_0064;
    for initially_self in [false, true] {
        let mut runs = Vec::new();
        for force_ungrouped in [false, true] {
            let mut policy = permit_all_with(RouteModifications {
                set_local_pref: Some(100),
                communities_remove: vec![SELF_TAG],
                ..RouteModifications::default()
            });
            let mut tagged = policy.policies[0].policy.entries[0].clone();
            tagged.match_community = vec![CommunityMatch::Standard { value: SELF_TAG }];
            tagged.modifications.set_next_hop = Some(NextHopAction::Self_);
            policy.policies[0].policy.entries.insert(0, tagged);
            let candidate = |src, local_pref, use_self| {
                let mut route = rs_route(
                    pfx(1, 0),
                    src,
                    vec![65001],
                    if use_self { vec![SELF_TAG] } else { vec![] },
                );
                AttrSet::edit(&mut route.attributes, |attrs| {
                    attrs.push(PathAttribute::LocalPref(local_pref));
                });
                route
            };
            let mut o = Oracle::spawn(force_ungrouped, None);
            for peer in [A, B, C] {
                pcb_peer_up(&mut o, peer, Some(policy.clone()), 64).await;
            }
            assert_eq!(
                o.group_label(A).await.starts_with("group:"),
                !force_ungrouped
            );
            o.routes(A, vec![candidate(A, 150, false)], vec![]).await;
            o.routes(B, vec![candidate(B, 100, initially_self)], vec![])
                .await;
            let initial = o.drain_peer_available(A).await;
            let initial: Vec<_> = initial.iter().flat_map(|msg| &msg.announce).collect();
            assert_eq!(initial.len(), 1);
            let initial = initial[0].clone();
            assert_eq!(initial.5, initially_self.then_some(NextHopAction::Self_));

            // B becomes winner and flips its action in this one update.
            o.routes(B, vec![candidate(B, 200, !initially_self)], vec![])
                .await;
            let replacement = o.drain_peer_available(A).await;
            assert!(
                replacement
                    .iter()
                    .all(|msg| msg.unicast_withdrawals().next().is_none())
            );
            let replacement: Vec<_> = replacement.iter().flat_map(|msg| &msg.announce).collect();
            assert_eq!(
                replacement.len(),
                1,
                "winner promotion must deliver the changed action exactly once"
            );
            assert_eq!(
                replacement[0].5,
                (!initially_self).then_some(NextHopAction::Self_)
            );
            assert_eq!(
                (
                    &replacement[0].0,
                    replacement[0].1,
                    replacement[0].2,
                    replacement[0].3,
                    &replacement[0].4
                ),
                (&initial.0, initial.1, initial.2, initial.3, &initial.4)
            );
            let observer = o.drain_peer_available(C).await;
            let promoted: Vec<_> = observer
                .iter()
                .flat_map(|msg| &msg.announce)
                .filter(|entry| entry.3 == peer_v4(B))
                .collect();
            assert_eq!(promoted.len(), 1, "raw rank must promote B before export");
            let promoted = promoted[0];
            assert_eq!(
                promoted.5,
                (!initially_self).then_some(NextHopAction::Self_)
            );
            assert_eq!(
                (&promoted.0, promoted.1, promoted.2, promoted.3, &promoted.4),
                (&initial.0, initial.1, initial.2, initial.3, &initial.4),
                "the newly winning B Route must equal A's old B substitution"
            );
            runs.push(o.finish().await);
        }
        assert_route_parity(&runs[0], &runs[1]);
    }
}

/// Register a receiver profile under which every next-hop action encodes the
/// same bytes, overriding the conservative `old == new` trait default.
async fn equivalent_action_profile(o: &mut Oracle, peer: Ipv4Addr) {
    o.tx.send(RibUpdate::SetPeerExportEncoder {
        peer: peer_v4(peer),
        session_id: SESSION,
        encoder: super::exportability::MockExactExportEncoder::equivalent_next_hop_actions(1),
    })
    .await
    .unwrap();
}

/// Under an equivalent profile, PCB groups suppress an action-only change
/// from borrowed prior slots: `delta.prior` toward members that receive the
/// winner, and the lane prior toward the winner's own source.
#[tokio::test]
async fn oracle_action_only_equivalent_profile_pcb_prior_suppression() {
    const SELF_TAG: u32 = 0xFDE8_0064;
    for initially_self in [false, true] {
        let mut runs = Vec::new();
        for force_ungrouped in [false, true] {
            let mut policy = permit_all_with(RouteModifications {
                communities_remove: vec![SELF_TAG],
                ..RouteModifications::default()
            });
            let mut tagged = policy.policies[0].policy.entries[0].clone();
            tagged.match_community = vec![CommunityMatch::Standard { value: SELF_TAG }];
            tagged.modifications.set_next_hop = Some(NextHopAction::Self_);
            policy.policies[0].policy.entries.insert(0, tagged);
            let candidate = |prefix, use_self: bool| {
                rs_route(
                    prefix,
                    B,
                    vec![65002; 2],
                    if use_self { vec![SELF_TAG] } else { vec![] },
                )
            };
            let mut o = Oracle::spawn(force_ungrouped, None);
            for peer in [A, B, C] {
                equivalent_action_profile(&mut o, peer).await;
                pcb_peer_up(&mut o, peer, Some(policy.clone()), 64).await;
            }
            assert_eq!(
                o.group_label(A).await.starts_with("group:"),
                !force_ungrouped
            );

            // B is the only candidate: A and C hold it as the group winner.
            o.routes(B, vec![candidate(pfx(1, 0), initially_self)], vec![])
                .await;
            for peer in [A, C] {
                let initial = o.drain_peer_available(peer).await;
                let initial: Vec<_> = initial.iter().flat_map(|msg| &msg.announce).collect();
                assert_eq!(initial.len(), 1);
                assert_eq!(initial[0].5, initially_self.then_some(NextHopAction::Self_));
            }
            o.routes(B, vec![candidate(pfx(1, 0), !initially_self)], vec![])
                .await;
            for peer in [A, C] {
                assert!(
                    o.drain_peer_available(peer)
                        .await
                        .iter()
                        .all(|msg| msg.announce.is_empty()
                            && msg.unicast_withdrawals().next().is_none()),
                    "an equivalent winner action change must not reach {peer}"
                );
            }

            // A wins the second prefix, so A holds B's route as its lane
            // substitution while C receives A's route.
            o.routes(B, vec![candidate(pfx(2, 0), initially_self)], vec![])
                .await;
            o.routes(A, vec![ranked(pfx(2, 0), A, 1)], vec![]).await;
            let lane = o.drain_peer_available(A).await;
            let lane: Vec<_> = lane.iter().flat_map(|msg| &msg.announce).collect();
            assert!(lane.iter().all(|entry| entry.3 == peer_v4(B)));
            assert_eq!(
                lane.last().map(|entry| entry.5.clone()),
                Some(initially_self.then_some(NextHopAction::Self_))
            );
            o.routes(B, vec![candidate(pfx(2, 0), !initially_self)], vec![])
                .await;
            assert!(
                o.drain_peer_available(A).await.iter().all(
                    |msg| msg.announce.is_empty() && msg.unicast_withdrawals().next().is_none()
                ),
                "an equivalent lane action change must not reach the winner's source"
            );
            runs.push(o.finish().await);
        }
        assert_route_parity(&runs[0], &runs[1]);
    }
}

/// A clean member keeps its regroup baseline when the regroup resync is
/// refused, and that baseline stays the admitted action record while it is
/// dirty. Under an equivalent profile the action-only change is suppressed
/// from that baseline on both the refused and the recovered resync, so only
/// the genuine withdrawal reaches the wire.
#[tokio::test]
async fn oracle_action_only_equivalent_profile_dirty_baseline_suppression() {
    tokio::time::pause();
    for initially_self in [false, true] {
        let mut runs = Vec::new();
        for force_ungrouped in [false, true] {
            let policy = |use_self: bool, regrouped: bool| {
                let mut policy = permit_all_with(RouteModifications {
                    set_next_hop: use_self.then_some(NextHopAction::Self_),
                    ..RouteModifications::default()
                });
                if regrouped {
                    policy.policies[0].policy.entries.insert(
                        0,
                        deny_prefix_chain(pfx(2, 0)).policies[0].policy.entries[0].clone(),
                    );
                }
                policy
            };
            let mut o = Oracle::spawn(force_ungrouped, Some(A));
            for peer in [A, B, C] {
                equivalent_action_profile(&mut o, peer).await;
            }
            o.peer_up(A, false, true, None, 64).await;
            o.peer_up(B, false, true, Some(policy(initially_self, false)), 64)
                .await;
            o.peer_up(C, false, true, Some(policy(initially_self, false)), 2)
                .await;
            o.drain_one(C).await; // Initial End-of-RIB.
            // Both admitted announcements stay queued, filling C's channel.
            o.routes(A, vec![ibgp_route(pfx(1, 0), A, 100, vec![])], vec![])
                .await;
            o.routes(A, vec![ibgp_route(pfx(2, 0), A, 100, vec![])], vec![])
                .await;
            // The new policy flips every action and withdraws pfx2. The
            // withdrawal cannot be admitted, so C goes dirty with its baseline.
            o.replace_policy(C, Some(policy(!initially_self, true)))
                .await;
            assert_eq!(
                o.group_label(C).await.starts_with("group:"),
                !force_ungrouped
            );
            // Both queued announcements were admitted before the refusal, so
            // they drain as normal admissions; only the retry that follows
            // runs inside the recovery interval.
            o.drain_one(C).await;
            o.drain_before_recovery(C, RecoveryPath::InterruptedRegroup)
                .await;
            tokio::time::advance(Duration::from_secs(2)).await;
            o.quiesce().await;
            o.end_recovery(C).await;
            runs.push(o.finish().await);
        }
        assert_route_parity(&runs[0], &runs[1]);
        for stream in &runs {
            let messages = &stream[&peer_v4(C)];
            let announced: Vec<_> = messages
                .iter()
                .flat_map(|msg| &msg.announce)
                .map(|entry| (entry.0, entry.5.clone()))
                .collect();
            let initial = initially_self.then_some(NextHopAction::Self_);
            assert_eq!(
                announced,
                vec![
                    (Prefix::V4(pfx(1, 0)), initial.clone()),
                    (Prefix::V4(pfx(2, 0)), initial),
                ],
                "the admitted key keeps its equivalent action without a replay"
            );
            let withdrawn: Vec<_> = messages
                .iter()
                .flat_map(|msg| msg.unicast_withdrawals())
                .collect();
            assert_eq!(withdrawn, vec![&(Prefix::V4(pfx(2, 0)), 0)]);
        }
    }
}

/// [`fold`] without the next-hop action, for a profile that encodes every
/// action identically: the wire end state.
fn fold_without_actions(stream: &Streams) -> FoldedState {
    let mut state = fold(stream);
    for entry in state.values_mut().flat_map(HashMap::values_mut) {
        entry.3 = None;
    }
    state
}

/// Message indexes between a stream's recovery `Begin` and `End` markers.
fn recovery_window(messages: &[NormMsg]) -> std::ops::Range<usize> {
    let position = |boundary: fn(&RecoveryBoundary) -> bool| {
        messages
            .iter()
            .position(|msg| msg.recovery.as_ref().is_some_and(boundary))
            .expect("recovery window recorded")
    };
    position(|b| matches!(b, RecoveryBoundary::Begin(_)))..position(|b| {
        matches!(b, RecoveryBoundary::End)
    })
}

/// End-of-RIB through the RIB with action-only suppression in the same
/// envelope. C's initial End-of-RIB cannot be queued behind its initial
/// table, so it waits for the dirty resync. Before that resync, C's policy
/// flips the next-hop action of the admitted key to a wire-equivalent one,
/// and optionally a new key arrives. The resync envelope is then fully or
/// partly suppressed, and must still carry the End-of-RIB after the table
/// progress it covers. `finish` validates each stream's End-of-RIB coverage.
///
/// The grouped side is compared by end state, not by per-key events
/// (ADR-0099's recovery-path rule). A grouped member that is dirty without
/// a regroup baseline keeps no record of its own wire state: the group table
/// is intended state that may hold slots it never admitted, so suppressing
/// against it could drop an announce the member needs. Its resync replays
/// its current view instead, and the equivalent key repeats inside the
/// recovery window only.
#[tokio::test]
async fn oracle_action_only_suppressed_resync_keeps_eor_after_its_table() {
    tokio::time::pause();
    for initially_self in [false, true] {
        for new_key in [false, true] {
            let mut runs = Vec::new();
            for force_ungrouped in [false, true] {
                let policy = |use_self: bool| {
                    permit_all_with(RouteModifications {
                        set_next_hop: use_self.then_some(NextHopAction::Self_),
                        ..RouteModifications::default()
                    })
                };
                let mut o = Oracle::spawn(force_ungrouped, Some(A));
                for peer in [A, B, C] {
                    equivalent_action_profile(&mut o, peer).await;
                }
                o.peer_up(A, false, true, None, 64).await;
                o.peer_up(B, false, true, Some(policy(initially_self)), 64)
                    .await;
                o.routes(A, vec![ibgp_route(pfx(1, 0), A, 100, vec![])], vec![])
                    .await;
                // Capacity 1: the initial table fills C's channel, so its
                // End-of-RIB is deferred to the dirty resync.
                o.peer_up(C, false, true, Some(policy(initially_self)), 1)
                    .await;
                o.replace_policy(C, Some(policy(!initially_self))).await;
                if new_key {
                    o.routes(A, vec![ibgp_route(pfx(2, 0), A, 100, vec![])], vec![])
                        .await;
                }
                o.drain_before_recovery(C, RecoveryPath::QueueDeferral)
                    .await;
                // Let every resync retry land, draining C between them so a
                // retry is never refused for want of channel room.
                for _ in 0..4 {
                    tokio::time::advance(Duration::from_secs(2)).await;
                    o.drain_peer_available(C).await;
                }
                o.end_recovery(C).await;
                let stream = o.finish().await;

                let messages = &stream[&peer_v4(C)];
                let flipped = (!initially_self).then_some(NextHopAction::Self_);
                let announced: Vec<_> = messages
                    .iter()
                    .enumerate()
                    .flat_map(|(index, msg)| {
                        msg.announce
                            .iter()
                            .map(move |entry| (index, entry.0, entry.5.clone()))
                    })
                    .collect();
                let eor: Vec<_> = messages
                    .iter()
                    .enumerate()
                    .filter(|(_, msg)| !msg.end_of_rib.is_empty())
                    .map(|(index, msg)| (index, msg.end_of_rib.clone()))
                    .collect();
                let label = format!(
                    "initially_self={initially_self} new_key={new_key} ungrouped={force_ungrouped}"
                );
                assert_eq!(
                    eor.len(),
                    1,
                    "{label}: exactly one End-of-RIB: {messages:?}"
                );
                assert_eq!(eor[0].1, ipv4_sendable(), "{label}");
                assert!(
                    announced.iter().all(|(index, ..)| *index <= eor[0].0),
                    "{label}: End-of-RIB must follow the table it covers: {messages:?}"
                );
                assert!(
                    messages.iter().all(|msg| msg.withdraw.is_empty()),
                    "{label}"
                );
                if new_key {
                    assert!(
                        announced
                            .iter()
                            .any(|(_, prefix, action)| *prefix == Prefix::V4(pfx(2, 0))
                                && *action == flipped),
                        "{label}: the new key carries the new action"
                    );
                }
                let pfx1: Vec<_> = announced
                    .iter()
                    .filter(|(_, prefix, _)| *prefix == Prefix::V4(pfx(1, 0)))
                    .collect();
                if force_ungrouped {
                    assert_eq!(pfx1.len(), 1, "{label}: the equivalent key is suppressed");
                } else {
                    let (window, replays) = (recovery_window(messages), &pfx1[1..]);
                    assert!(
                        replays.iter().all(|(index, ..)| window.contains(index)),
                        "{label}: a grouped replay stays inside the recovery window"
                    );
                }
                runs.push(stream);
            }
            assert_eq!(
                fold_without_actions(&runs[0]),
                fold_without_actions(&runs[1]),
                "initially_self={initially_self} new_key={new_key}: grouped and ungrouped wire end state"
            );
        }
    }
}

/// A new winner's source already holds the standing route it now receives as
/// a substitution. Clean promotion must not reannounce that unchanged value.
#[tokio::test]
async fn oracle_pcb_new_winner_keeps_unchanged_runner_up_without_reannounce() {
    let scenario = async |o: &mut Oracle| {
        pcb_peer_up(o, A, None, 64).await;
        pcb_peer_up(o, B, None, 64).await;
        pcb_peer_up(o, C, None, 64).await;
        o.routes(A, vec![ranked(pfx(1, 0), A, 2)], vec![]).await;
        o.routes(B, vec![ranked(pfx(1, 0), B, 3)], vec![]).await;
        o.routes(C, vec![ranked(pfx(1, 0), C, 4)], vec![]).await;
        o.routes(B, vec![ranked(pfx(1, 0), B, 1)], vec![]).await;
    };
    let (grouped, private) = run_grouped_and_ungrouped(None, scenario).await;
    assert_route_parity(&grouped, &private);
    assert_eq!(src_seq(&grouped, A), vec![peer_v4(B), peer_v4(B)]);
    assert_eq!(src_seq(&grouped, B), vec![peer_v4(A)]);
    assert_eq!(src_seq(&grouped, C), vec![peer_v4(A), peer_v4(B)]);
    assert!(
        grouped
            .values()
            .flatten()
            .all(|message| message.unicast_withdrawals().next().is_none())
    );
}

/// Divergence 2: the shared export chain denies the Loc-RIB best, so
/// every member receives the first PERMITTED candidate — with the
/// source substitution on top (the permitted winner's source gets the
/// next permitted candidate).
#[tokio::test]
async fn oracle_pcb_filtered_best_delivers_first_permitted_candidate() {
    let scenario = async |o: &mut Oracle| {
        pcb_peer_up(o, A, Some(deny_tagged_chain()), 64).await;
        pcb_peer_up(o, B, Some(deny_tagged_chain()), 64).await;
        pcb_peer_up(o, C, Some(deny_tagged_chain()), 64).await;
        // A's candidate is the Loc-RIB best AND carries the denied tag.
        o.routes(
            A,
            vec![rs_route(
                pfx(1, 0),
                A,
                vec![65001],
                vec![PCB_DENIED_COMMUNITY],
            )],
            vec![],
        )
        .await;
        o.routes(B, vec![ranked(pfx(1, 0), B, 2)], vec![]).await;
        o.routes(C, vec![ranked(pfx(1, 0), C, 3)], vec![]).await;
    };
    let (grouped, ungrouped) = run_grouped_and_ungrouped(None, scenario).await;
    assert_route_parity(&grouped, &ungrouped);
    let folded = fold(&grouped);
    // The permitted winner is B's route; B itself walks on to C's.
    assert_eq!(folded_src(&folded, A, pfx(1, 0)), Some(IpAddr::V4(B)));
    assert_eq!(folded_src(&folded, B, pfx(1, 0)), Some(IpAddr::V4(C)));
    assert_eq!(folded_src(&folded, C, pfx(1, 0)), Some(IpAddr::V4(B)));
}

/// Lane-only churn: the best stands while the runner-up candidate
/// changes attributes and then withdraws. Only the best's source (the
/// one member holding the substitution) sees wire deltas; the other
/// members' streams stay at the single initial winner announce.
#[tokio::test]
async fn oracle_pcb_lane_only_churn_reaches_only_the_best_source() {
    let scenario = async |o: &mut Oracle| {
        pcb_peer_up(o, A, None, 64).await;
        pcb_peer_up(o, B, None, 64).await;
        pcb_peer_up(o, C, None, 64).await;
        o.routes(A, vec![ranked(pfx(1, 0), A, 1)], vec![]).await;
        o.routes(B, vec![ranked(pfx(1, 0), B, 2)], vec![]).await;
        o.routes(C, vec![ranked(pfx(1, 0), C, 3)], vec![]).await;
        // Runner-up attribute churn at the same rank: the winner stands.
        let mut tweaked = ranked(pfx(1, 0), B, 2);
        AttrSet::edit(&mut tweaked.attributes, |attrs| {
            attrs.push(PathAttribute::Med(50));
        });
        o.routes(B, vec![tweaked], vec![]).await;
        // Runner-up withdraws: the substitution refills from the third
        // candidate; the winner still stands.
        o.routes(B, vec![], vec![pfx(1, 0)]).await;
    };
    let (grouped, ungrouped) = run_grouped_and_ungrouped(None, scenario).await;
    assert_route_parity(&grouped, &ungrouped);
    // A (source of the standing best) sees every lane delta: the
    // initial substitution, the attribute churn, the refill from C.
    assert_eq!(
        src_seq(&grouped, A),
        vec![peer_v4(B), peer_v4(B), peer_v4(C)]
    );
    // The non-source members hold the unchanged winner throughout.
    assert_eq!(src_seq(&grouped, B), vec![peer_v4(A)]);
    assert_eq!(src_seq(&grouped, C), vec![peer_v4(A)]);
    for member in [A, B, C] {
        assert!(
            grouped[&peer_v4(member)]
                .iter()
                .all(|msg| msg.unicast_withdrawals().next().is_none()),
            "lane churn under a standing best must never reach a wire as a withdraw"
        );
    }
}

/// Dirty-member resync with overlap (the file's dirty-resync pattern):
/// the jammed member misses both an overlapped announce and the
/// winner's withdrawal-driven promotion; the timer resync must deliver
/// the promoted runner-up and the recovered announce. Folded-state
/// comparison applies only inside C’s explicitly scheduled retry interval.
#[tokio::test]
async fn oracle_pcb_dirty_resync_with_overlap_converges() {
    tokio::time::pause();
    let scenario = async |o: &mut Oracle| {
        pcb_peer_up(o, A, None, 64).await;
        pcb_peer_up(o, B, None, 64).await;
        // C gets a capacity-1 channel so a second update fails try_reserve.
        pcb_peer_up(o, C, None, 1).await;
        // Drain the initial-dump EoR so the channel starts empty.
        let eor = o.drain_one(C).await;
        assert!(eor.announce.is_empty() && !eor.end_of_rib.is_empty());

        // p1 best from A lands in C's channel (fills it).
        o.routes(A, vec![ranked(pfx(1, 0), A, 1)], vec![]).await;
        // The p1 runner-up changes nothing for C (the winner stands);
        // the p2 announce fails against the full channel → C dirty.
        o.routes(
            B,
            vec![ranked(pfx(1, 0), B, 2), ranked(pfx(2, 0), B, 1)],
            vec![],
        )
        .await;
        // The winner's source withdraws WHILE C is dirty: the resync
        // must deliver the promoted runner-up.
        o.routes(A, vec![], vec![pfx(1, 0)]).await;

        // Free the channel and let the resync timer fire.
        let first = o
            .drain_before_recovery(C, RecoveryPath::QueueDeferral)
            .await;
        assert_eq!(first.announce.len(), 1, "p1 was delivered before the jam");
        tokio::time::advance(Duration::from_secs(2)).await;
        o.quiesce().await;
        o.end_recovery(C).await;
    };
    let (grouped, ungrouped) = run_grouped_and_ungrouped(None, scenario).await;
    assert_route_parity(&grouped, &ungrouped);
    assert_eq!(
        fold(&grouped),
        fold(&ungrouped),
        "final advertised state must converge on both paths"
    );
    let folded = fold(&grouped);
    // C converges to the promoted winner and the recovered announce.
    assert_eq!(folded_src(&folded, C, pfx(1, 0)), Some(IpAddr::V4(B)));
    assert_eq!(folded_src(&folded, C, pfx(2, 0)), Some(IpAddr::V4(B)));
    // A (source of the withdrawn best) keeps the substituted runner-up.
    assert_eq!(folded_src(&folded, A, pfx(1, 0)), Some(IpAddr::V4(B)));
    // B's own candidate is all that remains for p1: split horizon.
    assert_eq!(folded_src(&folded, B, pfx(1, 0)), None);
}

/// RFC 2918 route refresh under overlap: refreshing the member that
/// sources the winner must replay the substituted runner-up, not the
/// Loc-RIB best; refreshing a non-source member replays the winner.
#[tokio::test]
async fn oracle_pcb_route_refresh_replays_runner_up_substitution() {
    let scenario = async |o: &mut Oracle| {
        pcb_peer_up(o, A, None, 64).await;
        pcb_peer_up(o, B, None, 64).await;
        pcb_peer_up(o, C, None, 64).await;
        o.routes(A, vec![ranked(pfx(1, 0), A, 1)], vec![]).await;
        o.routes(B, vec![ranked(pfx(1, 0), B, 2)], vec![]).await;
        o.routes(C, vec![ranked(pfx(1, 0), C, 3)], vec![]).await;
        // Refresh the winner's source, then a non-source member.
        o.route_refresh(A, Afi::Ipv4, Safi::Unicast).await;
        o.route_refresh(C, Afi::Ipv4, Safi::Unicast).await;
    };
    let (grouped, ungrouped) = run_grouped_and_ungrouped(None, scenario).await;
    assert_route_parity(&grouped, &ungrouped);
    // A: the initial substitution, then the refresh replay of the SAME
    // substituted runner-up (never A's own winner).
    assert_eq!(src_seq(&grouped, A), vec![peer_v4(B), peer_v4(B)]);
    // C: the initial winner, then the refresh replay of the winner.
    assert_eq!(src_seq(&grouped, C), vec![peer_v4(A), peer_v4(A)]);
    // B was not refreshed: exactly the initial winner announce.
    assert_eq!(src_seq(&grouped, B), vec![peer_v4(A)]);
    for member in [A, B, C] {
        assert!(
            grouped[&peer_v4(member)]
                .iter()
                .all(|msg| msg.unicast_withdrawals().next().is_none()),
            "refresh replay must not withdraw anything"
        );
    }
}

/// Route-server ASN for the RFC 7947 control-community scenarios below.
const PCB_RS_AS: u32 = 65000;

/// `RS:data1:data2` large control community.
fn rs_large(data1: u32, data2: u32) -> rustbgpd_wire::LargeCommunity {
    rustbgpd_wire::LargeCommunity {
        global_admin: PCB_RS_AS,
        local_data1: data1,
        local_data2: data2,
    }
}

/// [`rs_route`] plus large communities.
fn with_large(mut route: Route, large: Vec<rustbgpd_wire::LargeCommunity>) -> Route {
    AttrSet::edit(&mut route.attributes, |attrs| {
        attrs.push(PathAttribute::LargeCommunities(large));
    });
    route
}

/// Bring up a per-client-best member that enforces RFC 7947 control
/// communities toward its own `asn`.
async fn pcb_rs_peer_up(o: &mut Oracle, peer: Ipv4Addr, asn: u32, capacity: usize) {
    pcb_rs_peer_up_with_policy(o, peer, asn, capacity, None).await;
}

/// [`pcb_rs_peer_up`] with an export policy.
async fn pcb_rs_peer_up_with_policy(
    o: &mut Oracle,
    peer: Ipv4Addr,
    asn: u32,
    capacity: usize,
    export_policy: Option<PolicyChain>,
) {
    o.set_rs_control(peer, PCB_RS_AS).await;
    o.peer_up_families_generation_with_features(
        peer,
        SESSION,
        true,
        false,
        export_policy,
        capacity,
        ipv4_sendable(),
        OraclePeerFeatures {
            per_client_best: true,
            peer_asn: Some(asn),
            ..OraclePeerFeatures::default()
        },
    )
    .await;
}

/// The per-client-best members of the control-community scenarios and
/// their ASNs: D is the target the control communities name.
const PCB_RS_MEMBERS: [(Ipv4Addr, u32); 3] = [(D, 65004), (E, 65005), (F, 65006)];

/// A per-client-best member whose best path is suppressed toward it by
/// RFC 7947 control communities receives the best candidate that remains
/// for it, exactly as the per-peer path selects it: the runner-up, a
/// later candidate when the runner-up is its own or suppressed too, a
/// same-source alternative path, or a withdrawal when nothing remains.
/// Prepend and scrub apply to the substituted route. Covered for a
/// single-member and a three-member group, against the ungrouped path,
/// without export policy and with one that strips the suppression tags
/// (the decision stays on the source route, so tagging the winner is then
/// a tag-only transition for the group).
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one control-community scenario per prefix, asserted together"
)]
async fn oracle_pcb_rs_control_suppressed_winner_falls_back_per_member() {
    let strip_tags = permit_all_with(RouteModifications {
        communities_remove: vec![65004],
        large_communities_remove: vec![rs_large(0, 65004)],
        ..RouteModifications::default()
    });
    for (members, policy) in [
        (&PCB_RS_MEMBERS[..1], None),
        (&PCB_RS_MEMBERS[..], None),
        (&PCB_RS_MEMBERS[..1], Some(strip_tags.clone())),
        (&PCB_RS_MEMBERS[..], Some(strip_tags)),
    ] {
        let scenario = async |o: &mut Oracle| {
            // Route sources outside the per-client-best group.
            for source in [A, B, C] {
                o.peer_up(source, true, false, None, 64).await;
            }
            for &(member, asn) in members {
                pcb_rs_peer_up_with_policy(o, member, asn, 64, policy.clone()).await;
            }
            let not_to_d = 65004; // `0:65004`
            // p1: the winner is tagged "not to D"; D gets the runner-up.
            o.routes(
                A,
                vec![rs_route(pfx(1, 0), A, vec![65001], vec![not_to_d])],
                vec![],
            )
            .await;
            o.routes(
                B,
                vec![rs_route(pfx(1, 0), B, vec![65002; 2], vec![])],
                vec![],
            )
            .await;
            // p2: both paths already sent, then the winner gains `RS:0:65004`.
            o.routes(A, vec![rs_route(pfx(2, 0), A, vec![65001], vec![])], vec![])
                .await;
            o.routes(
                B,
                vec![rs_route(pfx(2, 0), B, vec![65002; 2], vec![])],
                vec![],
            )
            .await;
            o.routes(
                A,
                vec![with_large(
                    rs_route(pfx(2, 0), A, vec![65001], vec![]),
                    vec![rs_large(0, 65004)],
                )],
                vec![],
            )
            .await;
            // p3: the runner-up is suppressed toward D as well; once the
            // winner is tagged too, nothing eligible remains for D.
            o.routes(A, vec![rs_route(pfx(3, 0), A, vec![65001], vec![])], vec![])
                .await;
            o.routes(
                B,
                vec![rs_route(pfx(3, 0), B, vec![65002; 2], vec![not_to_d])],
                vec![],
            )
            .await;
            o.routes(
                A,
                vec![rs_route(pfx(3, 0), A, vec![65001], vec![not_to_d])],
                vec![],
            )
            .await;
            // p4: the runner-up is D's own route; D gets the third path.
            o.routes(
                A,
                vec![rs_route(pfx(4, 0), A, vec![65001], vec![not_to_d])],
                vec![],
            )
            .await;
            o.routes(
                D,
                vec![rs_route(pfx(4, 0), D, vec![65004; 2], vec![])],
                vec![],
            )
            .await;
            o.routes(
                C,
                vec![rs_route(pfx(4, 0), C, vec![65003; 3], vec![])],
                vec![],
            )
            .await;
            // p5: the tagged winner stands while D's substitute changes
            // source, then disappears.
            o.routes(
                A,
                vec![rs_route(pfx(5, 0), A, vec![65001], vec![not_to_d])],
                vec![],
            )
            .await;
            o.routes(
                B,
                vec![rs_route(pfx(5, 0), B, vec![65002; 2], vec![])],
                vec![],
            )
            .await;
            o.routes(
                C,
                vec![rs_route(pfx(5, 0), C, vec![65003; 3], vec![])],
                vec![],
            )
            .await;
            o.routes(B, vec![], vec![pfx(5, 0)]).await;
            // p6: announce only to E (`RS:0:0` + `RS:1:65005`); the runner-up
            // asks for two prepends toward D (`RS:102:65004`).
            o.routes(
                A,
                vec![with_large(
                    rs_route(pfx(6, 0), A, vec![65001], vec![]),
                    vec![rs_large(0, 0), rs_large(1, 65005)],
                )],
                vec![],
            )
            .await;
            o.routes(
                B,
                vec![with_large(
                    rs_route(pfx(6, 0), B, vec![65002; 2], vec![]),
                    vec![rs_large(102, 65004)],
                )],
                vec![],
            )
            .await;
            // p7: the winner's source also sends an untagged second path,
            // which outranks the other source's candidate.
            let mut first = rs_route(pfx(7, 0), A, vec![65001], vec![not_to_d]);
            first.path_id = 1;
            let mut second = rs_route(pfx(7, 0), A, vec![65001; 2], vec![]);
            second.path_id = 2;
            o.routes(A, vec![first, second], vec![]).await;
            o.routes(
                B,
                vec![rs_route(pfx(7, 0), B, vec![65002; 3], vec![])],
                vec![],
            )
            .await;
        };
        let (grouped, ungrouped) = run_grouped_and_ungrouped(None, scenario).await;
        assert_route_parity(&grouped, &ungrouped);
        let folded = fold(&grouped);
        assert_eq!(folded, fold(&ungrouped), "{members:?} {}", policy.is_some());
        let a = Some(IpAddr::V4(A));
        let b = Some(IpAddr::V4(B));
        let c = Some(IpAddr::V4(C));
        for (prefix, expected) in [(1, b), (2, b), (3, None), (4, c), (5, c), (6, b), (7, a)] {
            assert_eq!(
                folded_src(&folded, D, pfx(prefix, 0)),
                expected,
                "{members:?} {}: D's route for p{prefix}",
                policy.is_some()
            );
        }
        let d_p6 = &folded[&peer_v4(D)][&(Prefix::V4(pfx(6, 0)), 0)];
        assert!(
            d_p6.2.iter().any(|attr| matches!(
                attr,
                PathAttribute::AsPath(path) if path.segments
                    == vec![AsPathSegment::AsSequence(vec![65002; 4])]
            )),
            "D's substitute carries the requested prepends: {:?}",
            d_p6.2
        );
        assert!(
            !d_p6
                .2
                .iter()
                .any(|attr| matches!(attr, PathAttribute::LargeCommunities(_))),
            "control communities are scrubbed toward D: {:?}",
            d_p6.2
        );
        if members.len() > 1 {
            for prefix in 1..=7 {
                assert_eq!(
                    folded_src(&folded, E, pfx(prefix, 0)),
                    a,
                    "E's route for p{prefix}"
                );
            }
            // F is not named by `RS:1:65005`: it gets the runner-up.
            assert_eq!(folded_src(&folded, F, pfx(6, 0)), b);
        }
    }
}

/// The replay seams derive the same per-member fallback: a dirty
/// member's resync after its suppressed winner and substitute changed
/// while its channel was full, a member that joins after a tagged winner
/// is staged, and a route refresh.
#[tokio::test]
async fn oracle_pcb_rs_control_fallback_replays_on_join_refresh_and_resync() {
    tokio::time::pause();
    let scenario = async |o: &mut Oracle| {
        for source in [A, B] {
            o.peer_up(source, true, false, None, 64).await;
        }
        pcb_rs_peer_up(o, E, 65005, 64).await;
        // F gets a capacity-1 channel so a second update fails try_reserve.
        pcb_rs_peer_up(o, F, 65006, 1).await;
        let eor = o.drain_one(F).await;
        assert!(eor.announce.is_empty() && !eor.end_of_rib.is_empty());
        // p3 fills F's channel; p1 and p2 change while F is dirty.
        o.routes(A, vec![rs_route(pfx(3, 0), A, vec![65001], vec![])], vec![])
            .await;
        o.routes(
            A,
            vec![
                rs_route(pfx(1, 0), A, vec![65001], vec![65006]),
                rs_route(pfx(2, 0), A, vec![65001], vec![]),
            ],
            vec![],
        )
        .await;
        o.routes(
            B,
            vec![
                rs_route(pfx(1, 0), B, vec![65002; 2], vec![]),
                rs_route(pfx(2, 0), B, vec![65002; 2], vec![]),
            ],
            vec![],
        )
        .await;
        o.routes(
            A,
            vec![rs_route(pfx(2, 0), A, vec![65001], vec![65006])],
            vec![],
        )
        .await;
        let first = o
            .drain_before_recovery(F, RecoveryPath::QueueDeferral)
            .await;
        assert_eq!(first.announce.len(), 1, "p3 was delivered before the jam");
        tokio::time::advance(Duration::from_secs(2)).await;
        o.quiesce().await;
        o.end_recovery(F).await;
        // D joins with p4's winner already suppressed toward it, then
        // asks for a refresh.
        o.routes(
            A,
            vec![rs_route(pfx(4, 0), A, vec![65001], vec![65004])],
            vec![],
        )
        .await;
        o.routes(
            B,
            vec![rs_route(pfx(4, 0), B, vec![65002; 2], vec![])],
            vec![],
        )
        .await;
        pcb_rs_peer_up(o, D, 65004, 64).await;
        o.route_refresh(D, Afi::Ipv4, Safi::Unicast).await;
    };
    let (grouped, ungrouped) = run_grouped_and_ungrouped(None, scenario).await;
    assert_route_parity(&grouped, &ungrouped);
    let folded = fold(&grouped);
    assert_eq!(folded, fold(&ungrouped));
    let a = Some(IpAddr::V4(A));
    let b = Some(IpAddr::V4(B));
    for (member, prefix, expected) in [
        (F, 1, b),
        (F, 2, b),
        (F, 3, a),
        (D, 4, b),
        (D, 1, a),
        (E, 1, a),
        (E, 2, a),
        (E, 4, a),
    ] {
        assert_eq!(
            folded_src(&folded, member, pfx(prefix, 0)),
            expected,
            "{member}'s route for p{prefix}"
        );
    }
    // The refresh replays D's substitute, not its suppressed winner.
    let d_p4: Vec<_> = grouped[&peer_v4(D)]
        .iter()
        .flat_map(|msg| &msg.announce)
        .filter(|entry| entry.0 == Prefix::V4(pfx(4, 0)))
        .map(|entry| entry.3)
        .collect();
    assert_eq!(d_p4, vec![peer_v4(B); 2]);
}

/// Export chain denying routes that carry standard community `value`.
fn deny_community_chain(value: u32) -> PolicyChain {
    let mut chain = deny_tagged_chain();
    chain.policies[0].policy.entries[0].match_community = vec![CommunityMatch::Standard { value }];
    chain
}

/// A per-client-best member without route-server control.
const PCB_NO_RS: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 8);

/// A non-control standard community (`65010:100`), as a policy match handle.
const PCB_RS_MARKER: u32 = 0xFDF2_0064;

/// Announce-to-none (`0:RS`): suppressed toward every rs-control member.
const PCB_RS_TO_NONE: u32 = PCB_RS_AS;

/// Withdraw `prefix` from `from`'s Adj-RIB-In at `path_id`.
async fn withdraw_path(o: &mut Oracle, from: Ipv4Addr, prefix: Ipv4Prefix, path_id: u32) {
    o.tx.send(RibUpdate::RoutesReceived {
        session_id: SESSION,
        peer: peer_v4(from),
        announced: vec![],
        withdrawn: vec![(Prefix::V4(prefix), path_id)],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    o.quiesce().await;
}

/// Export chain setting next hop 192.0.2.9 on routes with an AS path of at
/// least two hops.
fn next_hop_for_long_paths() -> PolicyChain {
    let mut chain = permit_all_with(RouteModifications {
        set_next_hop: Some(NextHopAction::Specific(IpAddr::V4(Ipv4Addr::new(
            192, 0, 2, 9,
        )))),
        ..RouteModifications::default()
    });
    chain.policies[0].policy.entries[0].match_as_path_length_ge = Some(2);
    chain
}

/// A member's fallback can be a same-source alternative path on a prefix
/// with no exception lane, carrying a next-hop action. A regroup snapshots
/// the member's view, whose override set must have room for that slot.
#[tokio::test]
async fn oracle_pcb_rs_control_fallback_next_hop_action_survives_regroup() {
    let scenario = async |o: &mut Oracle| {
        o.peer_up(A, true, false, None, 64).await;
        for (member, asn) in [(D, 65004), (E, 65005)] {
            pcb_rs_peer_up_with_policy(o, member, asn, 64, Some(next_hop_for_long_paths())).await;
        }
        let mut first = rs_route(pfx(1, 0), A, vec![64601], vec![65004]);
        first.path_id = 1;
        let mut second = rs_route(pfx(1, 0), A, vec![64601; 2], vec![]);
        second.path_id = 2;
        o.routes(A, vec![first, second], vec![]).await;
        // A different chain content: D leaves the group.
        o.replace_policy(D, Some(deny_prefix_chain(pfx(9, 0))))
            .await;
    };
    let (grouped, ungrouped) = run_grouped_and_ungrouped(None, scenario).await;
    assert_route_parity(&grouped, &ungrouped);
    let folded = fold(&grouped);
    assert_eq!(folded, fold(&ungrouped));
    assert_eq!(folded_src(&folded, D, pfx(1, 0)), Some(IpAddr::V4(A)));
}

/// A winner change over a member's tagged prior sends that member nothing
/// when its slot does not move: its fallback becoming the untagged winner,
/// or an untagged replacement equal to the scrubbed winner it holds. The
/// per-key events match the per-peer path, so neither is announced twice.
#[tokio::test]
async fn oracle_pcb_rs_control_unmoved_slot_is_not_reannounced() {
    let scenario = async |o: &mut Oracle| {
        o.peer_up(B, true, false, None, 64).await;
        for &(member, asn) in &PCB_RS_MEMBERS {
            pcb_rs_peer_up(o, member, asn, 64).await;
        }
        o.peer_up_families_generation_with_features(
            PCB_NO_RS,
            SESSION,
            true,
            false,
            None,
            64,
            ipv4_sendable(),
            OraclePeerFeatures {
                per_client_best: true,
                peer_asn: Some(65008),
                ..OraclePeerFeatures::default()
            },
        )
        .await;
        // p3: E and F hold D's route below an announce-to-none winner;
        // the plain member withdraws and D's route becomes the winner they
        // already hold.
        o.routes(
            D,
            vec![rs_route(pfx(3, 0), D, vec![65004; 3], vec![])],
            vec![],
        )
        .await;
        o.routes(
            PCB_NO_RS,
            vec![rs_route(
                pfx(3, 0),
                PCB_NO_RS,
                vec![65008; 2],
                vec![PCB_RS_TO_NONE],
            )],
            vec![],
        )
        .await;
        o.routes(PCB_NO_RS, vec![], vec![pfx(3, 0)]).await;
        // p1: F holds B's scrubbed route; B re-announces it untagged.
        o.routes(
            B,
            vec![with_large(
                rs_route(pfx(1, 0), B, vec![64602], vec![65005]),
                vec![rs_large(0, 65004), rs_large(1, 65006)],
            )],
            vec![],
        )
        .await;
        o.routes(B, vec![rs_route(pfx(1, 0), B, vec![64602], vec![])], vec![])
            .await;
    };
    let (grouped, ungrouped) = run_grouped_and_ungrouped(None, scenario).await;
    assert_route_parity(&grouped, &ungrouped);
    for member in [E, F] {
        assert_eq!(
            src_seq(&grouped, member)
                .iter()
                .filter(|source| **source == peer_v4(D))
                .count(),
            1,
            "{member} receives D's p3 route once"
        );
    }
}

/// A tag-only change of the winner (the policy strips the tags, so the
/// shared entry is unchanged) moves the members' fallback view: the winner
/// stops being suppressed toward D and starts being suppressed toward E,
/// whose substitute is the unchanged fallback.
#[tokio::test]
async fn oracle_pcb_rs_control_tag_only_retag_moves_the_fallback_view() {
    let strip = permit_all_with(RouteModifications {
        communities_remove: vec![65004, 65005],
        ..RouteModifications::default()
    });
    let scenario = async |o: &mut Oracle| {
        for source in [A, B] {
            o.peer_up(source, true, false, None, 64).await;
        }
        for (member, asn) in [(D, 65004), (E, 65005)] {
            pcb_rs_peer_up_with_policy(o, member, asn, 64, Some(strip.clone())).await;
        }
        o.routes(
            A,
            vec![rs_route(pfx(1, 0), A, vec![64601], vec![65004])],
            vec![],
        )
        .await;
        o.routes(
            B,
            vec![rs_route(pfx(1, 0), B, vec![64602; 2], vec![])],
            vec![],
        )
        .await;
        o.routes(
            A,
            vec![rs_route(pfx(1, 0), A, vec![64601], vec![65005])],
            vec![],
        )
        .await;
    };
    let (grouped, ungrouped) = run_grouped_and_ungrouped(None, scenario).await;
    assert_route_parity(&grouped, &ungrouped);
    let folded = fold(&grouped);
    assert_eq!(folded, fold(&ungrouped));
    assert_eq!(folded_src(&folded, D, pfx(1, 0)), Some(IpAddr::V4(A)));
    assert_eq!(folded_src(&folded, E, pfx(1, 0)), Some(IpAddr::V4(B)));
}

/// A batched policy transition whose new chain denies only D's fallback
/// candidate leaves the winner and its tags unchanged; D must move to the
/// next eligible candidate.
#[tokio::test]
async fn oracle_pcb_rs_control_batched_transition_moves_the_fallback() {
    let scenario = async |o: &mut Oracle| {
        for source in [A, B, C] {
            o.peer_up(source, true, false, None, 64).await;
        }
        for (member, asn) in [(D, 65004), (E, 65005)] {
            pcb_rs_peer_up(o, member, asn, 64).await;
        }
        o.routes(
            A,
            vec![rs_route(pfx(1, 0), A, vec![64601], vec![65004])],
            vec![],
        )
        .await;
        o.routes(
            B,
            vec![rs_route(pfx(1, 0), B, vec![64602; 2], vec![PCB_RS_MARKER])],
            vec![],
        )
        .await;
        o.routes(
            C,
            vec![rs_route(pfx(1, 0), C, vec![64603; 3], vec![])],
            vec![],
        )
        .await;
        o.replace_policies_authoritatively(
            &[D, E].map(|peer| (peer, deny_community_chain(PCB_RS_MARKER))),
        )
        .await;
        o.quiesce().await;
    };
    let (grouped, ungrouped) = run_grouped_and_ungrouped(None, scenario).await;
    let folded = fold(&grouped);
    assert_eq!(folded, fold(&ungrouped));
    assert_eq!(folded_src(&folded, D, pfx(1, 0)), Some(IpAddr::V4(C)));
    assert_eq!(folded_src(&folded, E, pfx(1, 0)), Some(IpAddr::V4(A)));
}

/// Fallback slots that empty or stand still, compared per key against the
/// per-peer path: a fallback withdrawn with nothing eligible left, a
/// fallback whose source becomes a winner suppressed toward every member,
/// a lane change that leaves the winner's source on the same later
/// fallback, a regroup that keeps a fallback, and the advertised-route
/// explain of a fallback slot.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one scenario per fallback transition, asserted together"
)]
async fn oracle_pcb_rs_control_fallback_withdrawals_and_regroup() {
    let scenario = async |o: &mut Oracle| {
        for source in [A, B, C] {
            o.peer_up(source, true, false, None, 64).await;
        }
        for &(member, asn) in &PCB_RS_MEMBERS {
            pcb_rs_peer_up(o, member, asn, 64).await;
        }
        // p1: the fallback is withdrawn; nothing eligible remains.
        o.routes(
            A,
            vec![rs_route(pfx(1, 0), A, vec![64601], vec![PCB_RS_TO_NONE])],
            vec![],
        )
        .await;
        o.routes(
            B,
            vec![rs_route(pfx(1, 0), B, vec![64602; 2], vec![])],
            vec![],
        )
        .await;
        withdraw_path(o, B, pfx(1, 0), 0).await;
        // p2: the fallback's source wins with announce-to-none.
        o.routes(
            A,
            vec![rs_route(pfx(2, 0), A, vec![64601; 2], vec![PCB_RS_TO_NONE])],
            vec![],
        )
        .await;
        o.routes(
            B,
            vec![rs_route(pfx(2, 0), B, vec![64602; 3], vec![])],
            vec![],
        )
        .await;
        o.routes(
            B,
            vec![rs_route(pfx(2, 0), B, vec![64602], vec![PCB_RS_TO_NONE])],
            vec![],
        )
        .await;
        // p3: D sources the winner (suppressed toward E) and holds C; B's
        // announce-to-none path becomes the lane runner-up, and D still
        // holds C.
        o.routes(
            D,
            vec![rs_route(pfx(3, 0), D, vec![65004], vec![65005])],
            vec![],
        )
        .await;
        o.routes(
            C,
            vec![rs_route(pfx(3, 0), C, vec![64603; 3], vec![])],
            vec![],
        )
        .await;
        o.routes(
            B,
            vec![rs_route(pfx(3, 0), B, vec![64602; 2], vec![PCB_RS_TO_NONE])],
            vec![],
        )
        .await;
        // p4: E regroups while it holds a fallback.
        o.routes(
            A,
            vec![rs_route(pfx(4, 0), A, vec![64601], vec![PCB_RS_TO_NONE])],
            vec![],
        )
        .await;
        o.routes(
            B,
            vec![rs_route(pfx(4, 0), B, vec![64602; 2], vec![])],
            vec![],
        )
        .await;
        o.replace_policy(E, Some(deny_prefix_chain(pfx(9, 0))))
            .await;
    };
    let mut explains = Vec::new();
    let mut runs = Vec::new();
    for force_ungrouped in [false, true] {
        let mut o = Oracle::spawn(force_ungrouped, None);
        scenario(&mut o).await;
        let (reply, result) = oneshot::channel();
        o.tx.send(RibUpdate::ExplainAdvertisedRoute {
            peer: peer_v4(D),
            prefix: Prefix::V4(pfx(4, 0)),
            rd: None,
            labeled: false,
            source: None,
            reply,
        })
        .await
        .unwrap();
        let explain = result.await.unwrap().unwrap();
        explains.push((
            explain.decision,
            explain.route_peer,
            explain.next_hop,
            explain.already_advertised,
        ));
        runs.push(o.finish().await);
    }
    let (grouped, ungrouped) = (&runs[0], &runs[1]);
    assert_route_parity(grouped, ungrouped);
    let folded = fold(grouped);
    assert_eq!(folded, fold(ungrouped));
    let b = Some(IpAddr::V4(B));
    let c = Some(IpAddr::V4(C));
    let d = Some(IpAddr::V4(D));
    for (member, prefix, expected) in [
        (D, 1, None),
        (E, 1, None),
        (D, 2, None),
        (F, 2, None),
        (D, 3, c),
        (E, 3, c),
        (F, 3, d),
        (D, 4, b),
        (E, 4, b),
    ] {
        assert_eq!(
            folded_src(&folded, member, pfx(prefix, 0)),
            expected,
            "{member}'s route for p{prefix}"
        );
    }
    assert_eq!(
        explains[0], explains[1],
        "the grouped explain of D's fallback slot matches the per-peer one"
    );
    assert_eq!(explains[0].1, Some(peer_v4(B)));
    assert!(explains[0].3, "D already holds its fallback");
}

/// Under an equivalent next-hop profile, an action-only change to the
/// fallback an rs-control member holds sends that member nothing, as on the
/// per-peer path: the suppression reads the member's resolved prior slot.
#[tokio::test]
async fn oracle_pcb_rs_control_equivalent_fallback_action_is_suppressed() {
    for initially_self in [false, true] {
        let mut runs = Vec::new();
        for force_ungrouped in [false, true] {
            let mut policy = permit_all_with(RouteModifications {
                communities_remove: vec![PCB_RS_MARKER],
                ..RouteModifications::default()
            });
            let mut tagged = policy.policies[0].policy.entries[0].clone();
            tagged.match_community = vec![CommunityMatch::Standard {
                value: PCB_RS_MARKER,
            }];
            tagged.modifications.set_next_hop = Some(NextHopAction::Self_);
            policy.policies[0].policy.entries.insert(0, tagged);
            let fallback = |use_self: bool| {
                rs_route(
                    pfx(1, 0),
                    B,
                    vec![64602; 2],
                    if use_self {
                        vec![PCB_RS_MARKER]
                    } else {
                        vec![]
                    },
                )
            };
            let mut o = Oracle::spawn(force_ungrouped, None);
            for source in [A, B] {
                o.peer_up(source, true, false, None, 64).await;
            }
            for (member, asn) in [(D, 65004), (E, 65005)] {
                equivalent_action_profile(&mut o, member).await;
                pcb_rs_peer_up_with_policy(&mut o, member, asn, 64, Some(policy.clone())).await;
            }
            assert_eq!(
                o.group_label(D).await.starts_with("group:"),
                !force_ungrouped
            );
            o.routes(
                A,
                vec![rs_route(pfx(1, 0), A, vec![64601], vec![65004])],
                vec![],
            )
            .await;
            o.routes(B, vec![fallback(initially_self)], vec![]).await;
            let initial = o.drain_peer_available(D).await;
            let initial: Vec<_> = initial.iter().flat_map(|msg| &msg.announce).collect();
            assert_eq!(initial.last().map(|entry| entry.3), Some(peer_v4(B)));
            assert_eq!(
                initial.last().map(|entry| entry.5.clone()),
                Some(initially_self.then_some(NextHopAction::Self_))
            );
            o.routes(B, vec![fallback(!initially_self)], vec![]).await;
            assert!(
                o.drain_peer_available(D).await.iter().all(
                    |msg| msg.announce.is_empty() && msg.unicast_withdrawals().next().is_none()
                ),
                "force_ungrouped={force_ungrouped}: an equivalent fallback action change \
                 must not reach D"
            );
            runs.push(o.finish().await);
        }
        assert_route_parity(&runs[0], &runs[1]);
    }
}

/// A lane entry that changes only in a community the rewrite scrubs toward
/// the winner's source (`RS:PEER`) reaches that source in the same wire form
/// it already holds, so nothing is re-sent, as on the per-peer path.
#[tokio::test]
async fn oracle_pcb_rs_control_scrub_equal_lane_change_is_not_reannounced() {
    let scenario = async |o: &mut Oracle| {
        o.peer_up(B, true, false, None, 64).await;
        for &(member, asn) in &PCB_RS_MEMBERS {
            pcb_rs_peer_up(o, member, asn, 64).await;
        }
        o.routes(
            B,
            vec![rs_route(pfx(1, 0), B, vec![64602; 4], vec![])],
            vec![],
        )
        .await;
        o.routes(
            F,
            vec![with_large(
                rs_route(pfx(1, 0), F, vec![65006; 3], vec![]),
                vec![rs_large(101, 65004), rs_large(103, 0)],
            )],
            vec![],
        )
        .await;
        o.routes(
            B,
            vec![rs_route(
                pfx(1, 0),
                B,
                vec![64602; 4],
                vec![0xFDE8_FDEC], // `RS:65004`
            )],
            vec![],
        )
        .await;
    };
    let (grouped, ungrouped) = run_grouped_and_ungrouped(None, scenario).await;
    assert_route_parity(&grouped, &ungrouped);
    assert_eq!(
        src_seq(&grouped, F),
        vec![peer_v4(B)],
        "F receives its lane substitute once"
    );
}

/// Under an equivalent next-hop profile, a winner change in the same pass
/// as a wire-equivalent action change on D's fallback, and the promotion of
/// that action-bearing fallback to an equivalent winner, send D nothing,
/// as on the per-peer path.
#[tokio::test]
async fn oracle_pcb_rs_control_equivalent_fallback_action_with_winner_delta() {
    for promote in [false, true] {
        let mut runs = Vec::new();
        for force_ungrouped in [false, true] {
            let mut policy = permit_all_with(RouteModifications {
                communities_remove: vec![PCB_RS_MARKER],
                ..RouteModifications::default()
            });
            let mut tagged = policy.policies[0].policy.entries[0].clone();
            tagged.match_community = vec![CommunityMatch::Standard {
                value: PCB_RS_MARKER,
            }];
            tagged.modifications.set_next_hop = Some(NextHopAction::Self_);
            policy.policies[0].policy.entries.insert(0, tagged);
            let path = |path_id: u32, len: usize, communities: Vec<u32>| {
                let mut route = rs_route(pfx(1, 0), B, vec![64602; len], communities);
                route.path_id = path_id;
                route
            };
            let mut o = Oracle::spawn(force_ungrouped, None);
            o.peer_up(B, true, false, None, 64).await;
            for (member, asn) in [(D, 65004), (E, 65005)] {
                equivalent_action_profile(&mut o, member).await;
                pcb_rs_peer_up_with_policy(&mut o, member, asn, 64, Some(policy.clone())).await;
            }
            // B's first path wins but is suppressed toward D; D holds the
            // second path, whose marker sets next hop self.
            o.routes(
                B,
                vec![path(1, 1, vec![65004]), path(2, 2, vec![PCB_RS_MARKER])],
                vec![],
            )
            .await;
            let initial = o.drain_peer_available(D).await;
            let initial: Vec<_> = initial.iter().flat_map(|msg| &msg.announce).collect();
            assert_eq!(
                initial.last().map(|entry| entry.5.clone()),
                Some(Some(NextHopAction::Self_))
            );
            if promote {
                // The fallback loses its marker as the winner goes: D's slot
                // becomes the equivalent winner.
                o.tx.send(RibUpdate::RoutesReceived {
                    session_id: SESSION,
                    peer: peer_v4(B),
                    announced: vec![path(2, 2, vec![])],
                    withdrawn: vec![(Prefix::V4(pfx(1, 0)), 1)],
                    flowspec_announced: vec![],
                    flowspec_withdrawn: vec![],
                    evpn_announced: vec![],
                    evpn_withdrawn: vec![],
                    validated_with: None,
                })
                .await
                .unwrap();
                o.quiesce().await;
            } else {
                // The winner gains an unrelated community (`65010:200`) in
                // the same pass as the fallback's action change.
                o.routes(
                    B,
                    vec![path(1, 1, vec![65004, 0xFDF2_00C8]), path(2, 2, vec![])],
                    vec![],
                )
                .await;
            }
            assert!(
                o.drain_peer_available(D).await.iter().all(
                    |msg| msg.announce.is_empty() && msg.unicast_withdrawals().next().is_none()
                ),
                "promote={promote} force_ungrouped={force_ungrouped}: an equivalent \
                 action change must not reach D"
            );
            runs.push(o.finish().await);
        }
        assert_route_parity(&runs[0], &runs[1]);
    }
}

/// A batched policy transition whose new chain denies a route withdraws it
/// only from members that held it: not from its source, and not from the
/// rs-control member it was suppressed toward.
#[tokio::test]
async fn oracle_pcb_batched_transition_withdraws_only_held_keys() {
    let scenario = async |o: &mut Oracle| {
        for &(member, asn) in &PCB_RS_MEMBERS {
            pcb_rs_peer_up(o, member, asn, 64).await;
        }
        // p3 is suppressed toward E; p4 carries only the policy marker.
        o.routes(
            D,
            vec![
                rs_route(pfx(3, 0), D, vec![65004; 2], vec![65005]),
                rs_route(pfx(4, 0), D, vec![65004; 2], vec![PCB_RS_MARKER]),
            ],
            vec![],
        )
        .await;
        let mut deny = deny_community_chain(65005);
        let mut marker = deny.policies[0].policy.entries[0].clone();
        marker.match_community = vec![CommunityMatch::Standard {
            value: PCB_RS_MARKER,
        }];
        deny.policies[0].policy.entries.push(marker);
        let policies: Vec<_> = PCB_RS_MEMBERS
            .iter()
            .map(|&(peer, _)| (peer, deny.clone()))
            .collect();
        o.replace_policies_authoritatively(&policies).await;
        o.quiesce().await;
    };
    let (grouped, ungrouped) = run_grouped_and_ungrouped(None, scenario).await;
    assert_route_parity(&grouped, &ungrouped);
    for member in [D, E] {
        assert!(
            grouped[&peer_v4(member)]
                .iter()
                .flat_map(|msg| msg.unicast_withdrawals())
                .all(|(prefix, _)| *prefix != Prefix::V4(pfx(3, 0))),
            "{member} never held p3"
        );
    }
    assert!(
        grouped[&peer_v4(D)]
            .iter()
            .flat_map(|msg| msg.unicast_withdrawals())
            .all(|(prefix, _)| *prefix != Prefix::V4(pfx(4, 0))),
        "D never held its own p4"
    );
}

/// A winner change over a fallback list whose entries carry no next-hop
/// action leaves the action-equivalence scan off for clean members: there is
/// no action for it to compare. The same change with an action-bearing
/// fallback turns it on.
#[tokio::test]
async fn oracle_pcb_rs_control_action_free_fallback_skips_action_scan() {
    use crate::manager::distribution::ACTION_SUPPRESSION_SCANS;
    let scans = || ACTION_SUPPRESSION_SCANS.with(std::cell::Cell::get);
    let mut next_hop_on_marker = permit_all_with(RouteModifications::default());
    let mut marked = next_hop_on_marker.policies[0].policy.entries[0].clone();
    marked.match_community = vec![CommunityMatch::Standard {
        value: PCB_RS_MARKER,
    }];
    marked.modifications.set_next_hop = Some(NextHopAction::Self_);
    next_hop_on_marker.policies[0]
        .policy
        .entries
        .insert(0, marked);
    for (fallback_marker, expect_scans) in [(false, false), (true, true)] {
        let mut o = Oracle::spawn(false, None);
        o.peer_up(A, true, false, None, 64).await;
        o.peer_up(B, true, false, None, 64).await;
        for (member, asn) in [(D, 65004), (E, 65005)] {
            pcb_rs_peer_up_with_policy(&mut o, member, asn, 64, Some(next_hop_on_marker.clone()))
                .await;
        }
        o.routes(
            A,
            vec![rs_route(pfx(1, 0), A, vec![64601], vec![65004])],
            vec![],
        )
        .await;
        o.routes(
            B,
            vec![rs_route(
                pfx(1, 0),
                B,
                vec![64602; 2],
                if fallback_marker {
                    vec![PCB_RS_MARKER]
                } else {
                    vec![]
                },
            )],
            vec![],
        )
        .await;
        o.drain_available();
        let before = scans();
        // The winner gains an unrelated community (`65010:200`).
        o.routes(
            A,
            vec![rs_route(
                pfx(1, 0),
                A,
                vec![64601],
                vec![65004, 0xFDF2_00C8],
            )],
            vec![],
        )
        .await;
        assert_eq!(
            scans() > before,
            expect_scans,
            "fallback_marker={fallback_marker}: action suppression scans {}",
            scans() - before
        );
        o.finish().await;
    }
}

/// All requests are queued before the actor runs. Distinct own-source rows,
/// a different policy group and negotiated private paths retain the same
/// normalized announcements, next hops, withdrawals and refresh markers.
#[tokio::test(start_paused = true)]
async fn oracle_queued_refresh_cohort_matches_private_replays() {
    use rustbgpd_wire::RouteRefreshSubtype::{BoRR, EoRR};

    for features in [
        OraclePeerFeatures::default(),
        OraclePeerFeatures {
            add_path_send_max: 2,
            ..OraclePeerFeatures::default()
        },
        OraclePeerFeatures {
            negotiated_orf_recv: ipv4_sendable(),
            ..OraclePeerFeatures::default()
        },
        OraclePeerFeatures {
            per_client_best: true,
            ..OraclePeerFeatures::default()
        },
    ] {
        let scenario = async |o: &mut Oracle| {
            for peer in [A, B, C] {
                o.peer_up_families_generation_with_features(
                    peer,
                    SESSION,
                    false,
                    true,
                    None,
                    64,
                    ipv4_sendable(),
                    features.clone(),
                )
                .await;
            }
            o.routes(A, vec![ibgp_route(pfx(1, 0), A, 100, vec![])], vec![])
                .await;
            o.routes(B, vec![ibgp_route(pfx(2, 0), B, 100, vec![])], vec![])
                .await;
            o.routes(C, vec![ibgp_route(pfx(3, 0), C, 100, vec![])], vec![])
                .await;
            let requests = [A, B, C].map(|peer| RibUpdate::RouteRefreshRequest {
                peer: peer_v4(peer),
                session_id: SESSION,
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
                queued: Arc::default(),
            });
            o.queue(requests.into()).await;
            // A policy mutation is an actual FIFO barrier between otherwise
            // compatible requests; C must observe its new policy afterward.
            o.replace_policy(C, Some(deny_prefix_chain(pfx(1, 0))))
                .await;
            o.queue(
                [A, B, C]
                    .map(|peer| RibUpdate::RouteRefreshRequest {
                        peer: peer_v4(peer),
                        session_id: SESSION,
                        afi: Afi::Ipv4,
                        safi: Safi::Unicast,
                        queued: Arc::default(),
                    })
                    .into(),
            )
            .await;
            // The policy withdrawal can hold C's operation latch when its
            // second refresh arrives. The prompt reader has now released it.
            tokio::time::advance(DIRTY_RESYNC_INTERVAL).await;
            o.settle().await;
        };
        let (grouped, ungrouped) =
            run_grouped_and_ungrouped(Some(Ipv4Addr::new(192, 0, 2, 1)), scenario).await;
        assert_route_parity(&grouped, &ungrouped);
        for peer in [A, B, C] {
            let markers: Vec<_> = grouped[&peer_v4(peer)]
                .iter()
                .flat_map(|message| message.refresh_markers.iter().copied())
                .collect();
            assert_eq!(
                markers,
                [BoRR, EoRR, BoRR, EoRR].map(|kind| (Afi::Ipv4, Safi::Unicast, kind)),
                "each request needs a complete refresh response for {peer}"
            );
        }
    }
}

/// Plain single-best groups and private peers preserve their admitted action
/// across a content-changing, behavior-preserving clean regroup.
#[tokio::test]
async fn oracle_action_only_single_best_after_clean_regroup() {
    const SELF_TAG: u32 = 0xFDE8_0064;
    for initially_self in [false, true] {
        let mut runs = Vec::new();
        for force_ungrouped in [false, true] {
            let mut policy = permit_all_with(RouteModifications {
                communities_remove: vec![SELF_TAG],
                ..RouteModifications::default()
            });
            let mut tagged = policy.policies[0].policy.entries[0].clone();
            tagged.match_community = vec![CommunityMatch::Standard { value: SELF_TAG }];
            tagged.modifications.set_next_hop = Some(NextHopAction::Self_);
            policy.policies[0].policy.entries.insert(0, tagged);
            let mut o = Oracle::spawn(force_ungrouped, Some(A));
            o.peer_up(A, false, true, None, 64).await;
            for peer in [B, C] {
                o.peer_up(peer, false, true, Some(policy.clone()), 64).await;
            }
            let candidate = |use_self: bool| {
                ibgp_route(
                    pfx(1, 0),
                    A,
                    100,
                    if use_self { vec![SELF_TAG] } else { vec![] },
                )
            };
            o.routes(A, vec![candidate(initially_self)], vec![]).await;
            let initial = o.drain_peer_available(C).await;
            let initial: Vec<_> = initial.iter().flat_map(|msg| &msg.announce).collect();
            assert_eq!(initial.len(), 1);
            assert_eq!(initial[0].5, initially_self.then_some(NextHopAction::Self_));
            policy.policies[0].policy.entries.insert(
                0,
                deny_prefix_chain(pfx(9, 0)).policies[0].policy.entries[0].clone(),
            );
            o.replace_policy(C, Some(policy)).await;
            assert_eq!(
                o.group_label(C).await.starts_with("group:"),
                !force_ungrouped
            );
            assert!(
                o.drain_peer_available(C).await.iter().all(
                    |msg| msg.announce.is_empty() && msg.unicast_withdrawals().next().is_none()
                ),
                "clean regroup must preserve the old action without replaying it"
            );
            o.routes(A, vec![candidate(!initially_self)], vec![]).await;
            let changed = o.drain_peer_available(C).await;
            assert!(
                changed
                    .iter()
                    .all(|msg| msg.unicast_withdrawals().next().is_none())
            );
            let changed: Vec<_> = changed.iter().flat_map(|msg| &msg.announce).collect();
            assert_eq!(changed.len(), 1);
            assert_eq!(
                changed[0].5,
                (!initially_self).then_some(NextHopAction::Self_)
            );
            runs.push(o.finish().await);
        }
        assert_route_parity(&runs[0], &runs[1]);
    }
}

/// A refused action-only replacement must survive a dirty membership move
/// and targeted replay. The old action remains the admitted wire truth until
/// the receiver has room for the replacement.
#[tokio::test]
async fn oracle_action_only_refusal_regroup_and_replay() {
    const SELF_TAG: u32 = 0xFDE8_0064;
    tokio::time::pause();
    for initially_self in [false, true] {
        let mut runs = Vec::new();
        for force_ungrouped in [false, true] {
            let mut policy = permit_all_with(RouteModifications {
                communities_remove: vec![SELF_TAG],
                ..RouteModifications::default()
            });
            let mut tagged = policy.policies[0].policy.entries[0].clone();
            tagged.match_community = vec![CommunityMatch::Standard { value: SELF_TAG }];
            tagged.modifications.set_next_hop = Some(NextHopAction::Self_);
            policy.policies[0].policy.entries.insert(0, tagged);
            let mut o = Oracle::spawn(force_ungrouped, Some(A));
            o.peer_up(A, false, true, None, 64).await;
            o.peer_up(B, false, true, Some(policy.clone()), 64).await;
            o.peer_up(C, false, true, Some(policy.clone()), 1).await;
            o.drain_one(C).await; // Initial End-of-RIB occupies the one-slot queue.
            let candidate = |use_self: bool| {
                ibgp_route(
                    pfx(1, 0),
                    A,
                    100,
                    if use_self { vec![SELF_TAG] } else { vec![] },
                )
            };
            o.routes(A, vec![candidate(initially_self)], vec![]).await;
            // Leave the admitted initial announcement queued to refuse the change.
            o.routes(A, vec![candidate(!initially_self)], vec![]).await;
            let (reply, response) = oneshot::channel();
            o.tx.send(RibUpdate::ExplainAdvertisedRoute {
                peer: peer_v4(C),
                prefix: Prefix::V4(pfx(1, 0)),
                rd: None,
                labeled: false,
                source: None,
                reply,
            })
            .await
            .unwrap();
            let before = response.await.unwrap();
            if force_ungrouped {
                assert!(
                    !before.unwrap().already_advertised,
                    "private state retains the old admitted action"
                );
            } else {
                assert!(
                    matches!(
                        before,
                        Err(crate::update::ExplainAdvertisedRouteError::FailedPrecondition(_))
                    ),
                    "dirty shared desired action is not proof of admission"
                );
            }
            policy.policies[0].policy.entries.insert(
                0,
                peer_context_permit_chain().policies[0].policy.entries[0].clone(),
            );
            o.replace_policy(C, Some(policy)).await;
            assert!(!o.group_label(C).await.starts_with("group:"));
            o.drain_before_recovery(C, RecoveryPath::InterruptedRegroup)
                .await;
            tokio::time::advance(Duration::from_secs(2)).await;
            o.quiesce().await;
            o.end_recovery(C).await;
            let after =
                query_explain_advertised_route(&o.tx, peer_v4(C), Prefix::V4(pfx(1, 0))).await;
            assert!(
                after.already_advertised,
                "recovery admits the replacement action"
            );
            runs.push(o.finish().await);
        }
        assert_route_parity(&runs[0], &runs[1]);
        for stream in &runs {
            let messages = &stream[&peer_v4(C)];
            assert!(
                messages
                    .iter()
                    .all(|msg| msg.unicast_withdrawals().next().is_none())
            );
            let actions: Vec<_> = messages
                .iter()
                .flat_map(|msg| &msg.announce)
                .map(|entry| entry.5.clone())
                .collect();
            assert_eq!(
                actions,
                vec![
                    initially_self.then_some(NextHopAction::Self_),
                    (!initially_self).then_some(NextHopAction::Self_)
                ]
            );
        }
    }
}

/// An export chain stripping communities once a route carries 100 of them
/// is route-only: members sharing it stay in one update group, grouped and
/// forced-ungrouped distribution emit identical streams (the grouped path
/// shares one export-memo outcome per source attribute set), and only the
/// routes at or over the threshold leave without communities.
#[tokio::test]
async fn oracle_strip_many_communities_export_parity() {
    use std::sync::Arc;

    use rustbgpd_policy::NamedPolicy;
    use rustbgpd_policy::rpol::RpolFile;
    use rustbgpd_policy::sets::SetStore;

    let strip = || {
        let compiled = RpolFile::parse(
            "policy strip {
                term too-many { if route.communities.len >= 100 { remove community * } }
                term rest { accept }
            }",
        )
        .expect("clean rpol")
        .compile_policy("strip", &[], &mut SetStore::new())
        .expect("policy exists");
        assert!(!compiled.requires_peer_context());
        PolicyChain::from_named(vec![NamedPolicy::from_rpol(
            "strip".to_string(),
            Arc::new(compiled),
        )])
    };
    let communities = |n: u32| (1..=n).map(|i| 0xFDE8_0000 | i).collect::<Vec<_>>();
    let cluster = Some(Ipv4Addr::new(192, 0, 2, 1));

    let mut oracle = Oracle::spawn(false, cluster);
    oracle.peer_up(C, false, true, Some(strip()), 64).await;
    oracle.peer_up(D, false, true, Some(strip()), 64).await;
    let label = oracle.group_label(C).await;
    assert!(label.starts_with("group:"), "{label}");
    assert_eq!(oracle.group_label(D).await, label);
    oracle.finish().await;

    let scenario = async |o: &mut Oracle| {
        o.peer_up(A, false, true, None, 64).await;
        o.peer_up(C, false, true, Some(strip()), 64).await;
        o.peer_up(D, false, true, Some(strip()), 64).await;
        o.routes(
            A,
            vec![
                ibgp_route(pfx(1, 0), A, 100, communities(99)),
                ibgp_route(pfx(2, 0), A, 100, communities(100)),
                ibgp_route(pfx(3, 0), A, 100, communities(101)),
            ],
            vec![],
        )
        .await;
        // Crossing the threshold on an implicit replace strips the update.
        o.routes(
            A,
            vec![ibgp_route(pfx(1, 0), A, 100, communities(100))],
            vec![],
        )
        .await;
    };
    let (grouped, ungrouped) = run_grouped_and_ungrouped(cluster, scenario).await;
    assert_route_parity(&grouped, &ungrouped);

    let last_communities = |streams: &Streams, peer: Ipv4Addr, prefix: Ipv4Prefix| {
        streams[&peer_v4(peer)]
            .iter()
            .flat_map(|msg| &msg.announce)
            .rfind(|announce| announce.0 == Prefix::V4(prefix))
            .map(|announce| {
                announce
                    .4
                    .iter()
                    .find_map(|attr| match attr {
                        PathAttribute::Communities(values) => Some(values.len()),
                        _ => None,
                    })
                    .unwrap_or(0)
            })
    };
    for peer in [C, D] {
        for (prefix, expected) in [(pfx(2, 0), 0), (pfx(3, 0), 0), (pfx(1, 0), 0)] {
            assert_eq!(
                last_communities(&grouped, peer, prefix),
                Some(expected),
                "{peer} {prefix}"
            );
        }
        let first_p1 = grouped[&peer_v4(peer)]
            .iter()
            .flat_map(|msg| &msg.announce)
            .find(|announce| announce.0 == Prefix::V4(pfx(1, 0)))
            .expect("p1 announced");
        assert!(
            first_p1
                .4
                .contains(&PathAttribute::Communities(communities(99))),
            "a 99-community route keeps its communities"
        );
    }
}

/// The oracle's liveness checks see refresh-only debt: a ROUTE-REFRESH
/// from a receiver still holding its initial dump is owed, not a dirty
/// resync. Once the receiver reads, the resync tick answers it and both
/// `settle` and `terminal_health` pass. Red with that debt never retried:
/// each reports the owed answer.
#[tokio::test(start_paused = true)]
async fn oracle_liveness_sees_an_owed_refresh_answer() {
    for settle in [true, false] {
        let mut oracle = Oracle::spawn(true, Some(Ipv4Addr::new(192, 0, 2, 1)));
        oracle.peer_up(A, false, true, None, 64).await;
        oracle
            .routes(A, vec![ibgp_route(pfx(1, 0), A, 100, vec![])], vec![])
            .await;
        oracle.peer_up(C, false, true, None, 2).await;
        oracle.route_refresh(C, Afi::Ipv4, Safi::Unicast).await;
        assert!(
            !oracle.peer_outbound_dirty(C).await,
            "the answer is owed, not a resync"
        );
        let table = oracle.drain_one(C).await;
        assert_eq!(table.announce.len(), 1);
        let eor = oracle.drain_one(C).await;
        assert_eq!(eor.end_of_rib, vec![(Afi::Ipv4, Safi::Unicast)]);
        tokio::time::advance(Duration::from_millis(1100)).await;
        if settle {
            oracle.settle().await;
        } else {
            assert_eq!(oracle.terminal_health().await, (0, 0, 0, 0, 0, 0));
        }
        let answer = oracle.drain_one(C).await;
        assert_eq!(answer.announce.len(), 1, "the owed answer");
        drop(oracle.finish().await);
    }
}
