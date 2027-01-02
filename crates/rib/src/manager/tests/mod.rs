use crate::PeerId;
use crate::test_support::peer_v4;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustbgpd_wire::{
    AddressPrefixOrf, Afi, AsPath, AsPathSegment, EthernetSegmentIdentifier, EthernetTagId,
    EvpnImet, EvpnMacIp, EvpnRoute, ExtendedCommunity, Ipv4Prefix, Ipv6Prefix, MacAddress,
    MplsLabel, MplsLabelEntry, OrfAction, OrfMatch, Origin, PathAttribute, Prefix,
    RouteDistinguisher, RpkiValidation, Safi, VpnNlri, VpnPrefix, WhenToRefresh,
    bgpls::decode_bgpls_nlri,
};
use tokio::sync::oneshot;

use super::*;
use crate::attr_set::AttrSet;
use crate::event::RouteEventType;
use crate::route::{
    BgpLsFamily, BgpLsRibRoute, BgpLsRouteKey, EvpnRibRoute, FlowSpecRoute, NextHopScope, Route,
    VpnRibRoute,
};
use crate::test_support::{
    make_flowspec_route, make_route, make_route_with_lp, make_v6_route, session_router_id, set_peer,
};
use crate::update::{
    EffectiveDistributionMode, PageSource, RibRowsPage, RouteQueryScope, route_query_key,
};

fn local_route(prefix: Prefix, local_pref: u32) -> Route {
    let mut route = match prefix {
        Prefix::V4(v4) => make_route(v4, Ipv4Addr::UNSPECIFIED),
        Prefix::V6(v6) => make_v6_route(v6, Ipv6Addr::UNSPECIFIED),
    };
    set_peer(&mut route, PeerId::LOCAL);
    route.origin_type = crate::route::RouteOrigin::Local;
    route.attributes = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath { segments: vec![] }),
        PathAttribute::LocalPref(local_pref),
    ]);
    route
}

fn inject_local(manager: &mut RibManager, route: Route) {
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::InjectRoute { route, reply });
    response.try_recv().unwrap().unwrap();
}

fn withdraw_local(manager: &mut RibManager, prefix: Prefix) {
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::WithdrawInjected {
        prefix,
        path_id: 0,
        allow_missing: false,
        owner: String::new(),
        override_owner: false,
        reply,
    });
    assert!(response.try_recv().unwrap().unwrap().removed);
}

// The OPEN metadata and PeerUp in the order emitted by PeerSession.
fn reconnect_registration(peer: PeerId, session_id: u64, up: RibUpdate) -> [RibUpdate; 9] {
    let encoder = exportability::MockExactExportEncoder::accepting(1);
    [
        RibUpdate::SetPeerExportContext {
            peer,
            session_id,
            local_role: None,
        },
        RibUpdate::SetPeerRsControl {
            peer,
            session_id,
            rs_control_asn: None,
        },
        RibUpdate::SetPeerExportEncoder {
            peer,
            session_id,
            encoder,
        },
        RibUpdate::SetPeerExportPolicyCounters {
            peer,
            session_id,
            counters: crate::update::ExportPolicyCounters::default(),
        },
        RibUpdate::SetPeerGracefulRestartContext {
            peer,
            session_id,
            peer_restart_state: false,
            peer_gr_helper: false,
            peer_restart_time: 120,
            peer_gr_families: vec![],
            peer_enhanced_refresh: true,
            peer_llgr_families: vec![],
            local_llgr_stale_time: 0,
        },
        RibUpdate::SetPeerPolicyContext {
            peer,
            session_id,
            peer_group: None,
        },
        RibUpdate::SetPeerSourceContext {
            peer,
            session_id,
            context: Arc::new(crate::update::PeerSourceContext {
                dampening_admission: None,
                peer_interface: None,
                accepted_dynamic_range: None,
                route_server_client: true,
                exact_export_families: vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)],
            }),
        },
        RibUpdate::SetPeerWithheldFamilies {
            peer,
            session_id,
            families: vec![(
                (Afi::Ipv6, Safi::Unicast),
                crate::update::ExactExportErrorCode::MissingIpv6NextHop,
            )],
        },
        up,
    ]
}

/// Fill a live channel after the producer's capacity gate, at the existing
/// encoder-snapshot seam before the commit reserves its channel slot.
struct FillChannelOnSnapshot {
    encoder: Arc<dyn crate::update::ExactExportEncoder>,
    sender: mpsc::Sender<OutboundRouteUpdate>,
    // None is armed; Some(empty) is disarmed; Some(permits) holds the refusal.
    held: std::sync::Mutex<Option<Vec<mpsc::OwnedPermit<OutboundRouteUpdate>>>>,
}

impl FillChannelOnSnapshot {
    fn install(manager: &mut RibManager, peer: PeerId) -> Arc<Self> {
        let fill = Arc::new(Self {
            encoder: Arc::clone(&manager.peer_export_encoders[&peer]),
            sender: manager.outbound_peers[&peer].clone(),
            held: std::sync::Mutex::new(Some(Vec::new())),
        });
        manager.peer_export_encoders.insert(peer, fill.clone());
        fill
    }

    fn arm(&self) {
        let mut held = self.held.lock().unwrap();
        assert!(held.as_ref().is_some_and(Vec::is_empty));
        assert!(
            self.sender.capacity() > 0,
            "preflight must have a free slot"
        );
        *held = None;
    }

    fn assert_full(&self) {
        assert!(
            self.held
                .lock()
                .unwrap()
                .as_ref()
                .is_some_and(|permits| !permits.is_empty()),
            "the snapshot actually filled the channel"
        );
        assert_eq!(self.sender.capacity(), 0);
    }

    fn release(&self) {
        self.assert_full();
        *self.held.lock().unwrap() = Some(Vec::new());
    }
}

impl crate::update::ExactExportEncoder for FillChannelOnSnapshot {
    fn owner_id(&self) -> u64 {
        self.encoder.owner_id()
    }

    fn snapshot(&self) -> Arc<dyn crate::update::ExactExportSnapshot> {
        let mut held = self.held.lock().unwrap();
        if held.is_none() {
            let mut permits = Vec::new();
            while let Ok(permit) = self.sender.clone().try_reserve_owned() {
                permits.push(permit);
            }
            assert!(!permits.is_empty(), "the send reached a free channel slot");
            *held = Some(permits);
        }
        drop(held);
        self.encoder.snapshot()
    }
}

/// Every owned readiness checkpoint `work` passes, with whether it ran
/// inside an executor handoff.
pub(super) fn owned_checkpoints(
    manager: &mut RibManager,
    work: impl FnOnce(&mut RibManager),
) -> Vec<(&'static str, bool)> {
    let observed = Arc::new(std::sync::Mutex::new(Vec::new()));
    let previous = manager.replacement_readiness_test_hook.replace(Arc::new({
        let observed = Arc::clone(&observed);
        move |stage| {
            let open = super::executor_handoffs().1;
            observed.lock().unwrap().push((stage, open > 0));
        }
    }));
    work(manager);
    manager.replacement_readiness_test_hook = previous;
    std::mem::take(&mut *observed.lock().unwrap())
}

/// `stage` ran under a readiness owner, and every owned checkpoint ran
/// inside an executor handoff.
pub(super) fn assert_owned_inside_handoff(
    pass: &str,
    observed: &[(&'static str, bool)],
    stage: &str,
) {
    assert!(
        observed.iter().any(|(observed, _)| *observed == stage),
        "{pass}: no owned {stage} checkpoint: {observed:?}"
    );
    assert!(
        observed.iter().all(|(_, handed_off)| *handed_off),
        "{pass}: owned checkpoint outside an executor handoff: {observed:?}"
    );
}

pub(super) fn retained_policy_rejection_keys(
    manager: &RibManager,
    target: PeerId,
) -> HashSet<PolicyFilteredRouteKey> {
    manager
        .recorded_denials(target)
        .values()
        .flat_map(|keys| keys.iter().copied())
        .collect()
}

pub(super) fn arm_selection_waiter(
    manager: &mut RibManager,
    peer: PeerId,
    families: &[(Afi, Safi)],
) {
    let transitions = manager
        .selection_deferral
        .as_mut()
        .unwrap()
        .classify_session(
            peer,
            77,
            false,
            &families.iter().copied().collect(),
            &manager.metrics,
        );
    assert!(
        transitions.is_empty(),
        "the fixture owes a current-session EoR"
    );
}

/// Capture the published export rows of a running manager (ADR-0136). A
/// primary-lane round trip first: every primary message is its own run-loop
/// turn, so the publication point has run for all earlier work.
async fn published_export_rows(
    tx: &mpsc::Sender<RibUpdate>,
    roster: &crate::export_roster::ExportRosterReader,
    peer: Option<PeerId>,
) -> Vec<crate::update::ExportPolicyTermHits> {
    let (reply, response) = oneshot::channel();
    tx.send(RibUpdate::QueryLocRibCount { reply })
        .await
        .unwrap();
    response.await.unwrap();
    capture_export_rows(&roster.load(), peer).await
}

/// Capture `roster`'s export rows with a far deadline.
async fn capture_export_rows(
    roster: &crate::export_roster::ExportRoster,
    peer: Option<PeerId>,
) -> Vec<crate::update::ExportPolicyTermHits> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    crate::export_roster::capture_export(roster, peer, deadline)
        .await
        .unwrap()
}

/// Publish a directly driven manager's export roster, as its run loop would
/// after the unit just completed, and capture its rows.
async fn manager_export_rows(
    manager: &mut RibManager,
    peer: Option<PeerId>,
) -> Vec<crate::update::ExportPolicyTermHits> {
    manager.publish_export_roster();
    capture_export_rows(&manager.export_roster().load(), peer).await
}

fn evpn_sendable() -> Vec<(Afi, Safi)> {
    vec![(Afi::L2Vpn, Safi::Evpn)]
}

fn bgpls_sendable() -> Vec<(Afi, Safi)> {
    vec![(Afi::BgpLs, Safi::BgpLs)]
}

/// Field capture for one tracing event: `str` and `u64` values keep their
/// own rendering, everything else falls back to `Debug`. The set preserves
/// the primitive numeric/boolean fields, which JSON writers serialize unquoted.
#[derive(Debug, Default)]
struct CapturedFields(BTreeMap<String, String>, BTreeSet<&'static str>);

impl tracing::field::Visit for CapturedFields {
    fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
        self.1.insert(field.name());
        self.0.insert(field.name().to_string(), value.to_string());
    }
    fn record_bool(&mut self, field: &tracing::field::Field, value: bool) {
        self.1.insert(field.name());
        self.0.insert(field.name().to_string(), value.to_string());
    }
    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        self.0.insert(field.name().to_string(), value.to_string());
    }
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.0
            .insert(field.name().to_string(), format!("{value:?}"));
    }
}

/// Scoped test subscriber (`tracing::subscriber::with_default`) that records
/// every event at `level` or more severe into `events`. Install it with
/// [`CaptureSubscriber::scoped`], which keeps the lines that a sibling test
/// reaches first.
struct CaptureSubscriber {
    level: tracing::Level,
    events: Arc<std::sync::Mutex<Vec<CapturedFields>>>,
}

impl CaptureSubscriber {
    /// While only one subscriber is registered, a log line first reached on
    /// another thread is turned off for every thread if that thread has none.
    /// Registering a second one makes tracing ask all of them.
    fn scoped(self) -> tracing::dispatcher::DefaultGuard {
        static SECOND: std::sync::LazyLock<tracing::Dispatch> = std::sync::LazyLock::new(|| {
            tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default())
        });
        std::sync::LazyLock::force(&SECOND);
        tracing::subscriber::set_default(self)
    }
}

impl tracing::Subscriber for CaptureSubscriber {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        *metadata.level() <= self.level
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        let mut fields = CapturedFields::default();
        event.record(&mut fields);
        self.events.lock().unwrap().push(fields);
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// The thread of another test, without a subscriber, can be the first to reach
/// a log line.
#[test]
fn captured_events_keep_a_line_first_logged_on_another_thread() {
    fn log() {
        tracing::warn!("logged on two threads");
    }
    let events = Arc::default();
    let _guard = CaptureSubscriber {
        level: tracing::Level::WARN,
        events: Arc::clone(&events),
    }
    .scoped();
    std::thread::spawn(log).join().unwrap();
    log();
    assert_eq!(events.lock().unwrap().len(), 1);
}

/// A chain with one exact-match Deny statement per prefix, default Permit.
fn deny_prefixes_chain(prefixes: &[Prefix]) -> rustbgpd_policy::PolicyChain {
    rustbgpd_policy::PolicyChain::new(vec![rustbgpd_policy::Policy {
        entries: prefixes
            .iter()
            .map(|prefix| rustbgpd_policy::PolicyStatement {
                prefix: Some(*prefix),
                ge: None,
                le: None,
                action: rustbgpd_policy::PolicyAction::Deny,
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
                modifications: rustbgpd_policy::RouteModifications::default(),
            })
            .collect(),
        default_action: rustbgpd_policy::PolicyAction::Permit,
    }])
}

fn deny_default_prefix_chain() -> rustbgpd_policy::PolicyChain {
    deny_prefixes_chain(&[Prefix::V4(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0))])
}

fn make_evpn_imet(peer: Ipv4Addr, ethernet_tag: u32) -> EvpnRibRoute {
    let route = EvpnRoute::Imet(EvpnImet {
        rd: RouteDistinguisher([0, 0, 0xFD, 0xE8, 0, 0, 0, 100]),
        ethernet_tag: EthernetTagId(ethernet_tag),
        originator_ip: IpAddr::V4(peer),
    });
    EvpnRibRoute {
        route,
        next_hop: IpAddr::V4(peer),
        link_local_next_hop: None,
        peer: peer_v4(peer),
        attributes: AttrSet::new(vec![]),
        received_at: Instant::now(),
        origin_type: crate::route::RouteOrigin::Ibgp,
        peer_router_id: peer,
        is_stale: false,
        is_llgr_stale: false,
    }
}

fn make_evpn_smet(peer: Ipv4Addr, flags: u8) -> EvpnRibRoute {
    let mut route = make_evpn_imet(peer, 100);
    route.route = EvpnRoute::Smet(rustbgpd_wire::EvpnSmet {
        rd: "65000:100".parse().unwrap(),
        ethernet_tag: EthernetTagId(100),
        source_ip: Some("2001:db8::10".parse().unwrap()),
        group_ip: Some("ff3e::1234".parse().unwrap()),
        originator_ip: "192.0.2.10".parse().unwrap(),
        flags,
    });
    route
}

fn make_bgpls_route(peer: Ipv4Addr, payload_suffix: u8, local_pref: u32) -> BgpLsRibRoute {
    let nlri = decode_bgpls_nlri(&[0xfd, 0xe8, 0, 4, 0xde, 0xad, 0xbe, payload_suffix])
        .expect("fixture BGP-LS NLRI decodes")
        .pop()
        .expect("fixture contains one BGP-LS NLRI");
    BgpLsRibRoute {
        family: BgpLsFamily::LinkState,
        nlri,
        next_hop: IpAddr::V4(peer),
        peer: peer_v4(peer),
        attributes: AttrSet::new(vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::LocalPref(local_pref),
        ]),
        received_at: Instant::now(),
        origin_type: crate::route::RouteOrigin::Ibgp,
        peer_router_id: peer,
        is_stale: false,
        is_llgr_stale: false,
        path_id: 0,
    }
}

fn vpn_sendable() -> Vec<(Afi, Safi)> {
    vec![(Afi::Ipv4, Safi::MplsVpn)]
}

fn labeled_sendable() -> Vec<(Afi, Safi)> {
    vec![(Afi::Ipv4, Safi::LabeledUnicast)]
}

/// An IPv4 labeled-unicast route from `peer` with a distinct prefix octet,
/// MPLS label, and `LOCAL_PREF`. Same octet from two peers = same RIB key
/// (labels are route data, not identity).
fn make_labeled_rib_route(
    peer: Ipv4Addr,
    prefix_octet: u8,
    label: u32,
    local_pref: u32,
) -> crate::route::LabeledRibRoute {
    let nlri = rustbgpd_wire::LabeledNlri {
        labels: vec![MplsLabelEntry::try_new(label, 0, true).unwrap()],
        prefix: Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, prefix_octet, 0), 24)),
    };
    crate::route::LabeledRibRoute {
        nlri,
        next_hop: IpAddr::V4(peer),
        link_local_next_hop: None,
        next_hop_scope: None,
        peer: peer_v4(peer),
        attributes: AttrSet::new(vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::LocalPref(local_pref),
        ]),
        received_at: Instant::now(),
        origin_type: crate::route::RouteOrigin::Ibgp,
        peer_router_id: peer,
        is_stale: false,
        is_llgr_stale: false,
        path_id: 0,
    }
}

fn rtc_sendable() -> Vec<(Afi, Safi)> {
    vec![(Afi::Ipv4, Safi::RtConstrain)]
}

#[test]
fn rtc_export_replaces_changed_attributes_on_the_same_path() {
    let peer = Ipv4Addr::new(192, 0, 2, 1);
    let old = make_rtc_rib_route(peer, 7, 100);
    let replacement = make_rtc_rib_route(peer, 7, 200);
    assert!(!super::helpers::rtc_routes_equal(&old, &replacement, false));
}

/// An RT-Constrain membership NLRI route from `peer`: interest in
/// `RT:65001:<local_admin>` at /96, origin AS 65001.
fn make_rtc_rib_route(
    peer: Ipv4Addr,
    local_admin: u16,
    local_pref: u32,
) -> crate::route::RtcRibRoute {
    let nlri =
        rustbgpd_wire::RtcNlri::new(65001, 0x0002_FDE9_0000_0000 | u64::from(local_admin), 96)
            .unwrap();
    crate::route::RtcRibRoute {
        nlri,
        next_hop: IpAddr::V4(peer),
        peer: peer_v4(peer),
        attributes: AttrSet::new(vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::LocalPref(local_pref),
        ]),
        received_at: Instant::now(),
        origin_type: crate::route::RouteOrigin::Ibgp,
        peer_router_id: peer,
        is_stale: false,
        is_llgr_stale: false,
        path_id: 0,
    }
}

/// A `VPNv4` route from `peer` with a distinct prefix octet, MPLS label, and
/// `LOCAL_PREF`. Same octet from two peers = same RIB key (labels are route
/// data, not identity).
fn make_vpn_rib_route(
    peer: Ipv4Addr,
    prefix_octet: u8,
    label: u32,
    local_pref: u32,
) -> VpnRibRoute {
    let nlri = VpnNlri {
        labels: vec![MplsLabelEntry::try_new(label, 0, true).unwrap()],
        route_distinguisher: RouteDistinguisher([0, 0, 0xFD, 0xE8, 0, 0, 0, 1]),
        prefix: VpnPrefix::v4(Ipv4Addr::new(10, 0, prefix_octet, 0), 24).unwrap(),
    };
    VpnRibRoute {
        nlri,
        next_hop: IpAddr::V4(peer),
        link_local_next_hop: None,
        next_hop_scope: None,
        peer: peer_v4(peer),
        attributes: AttrSet::new(vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::LocalPref(local_pref),
        ]),
        received_at: Instant::now(),
        origin_type: crate::route::RouteOrigin::Ibgp,
        peer_router_id: peer,
        is_stale: false,
        status: crate::route::PathStatus::default(),
        path_id: 0,
    }
}

/// Create a dummy (unused) query channel receiver for tests.
fn dummy_query_rx() -> mpsc::Receiver<RibUpdate> {
    mpsc::channel(1).1
}

/// Load-bearing: the aggregate operator query must project the policy
/// counters from the same actor turn as the rest of the peer row. Removing
/// that projection makes the nonzero counters below revert to zero.
#[test]
fn neighbor_rib_snapshot_query_projects_policy_stats() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer = peer_v4(Ipv4Addr::new(192, 0, 2, 1));
    let counters = crate::update::ExportPolicyCounters::default();
    counters.add(NeighborPolicyStats {
        export_policy_routes_permitted: 17,
        export_policy_routes_denied: 19,
        ..Default::default()
    });
    manager.export_policy_counters.insert(peer, counters);
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::QueryNeighborRibSnapshots {
        peers: vec![peer],
        comparison: None,
        reply,
        include_retained: crate::RetainedRows::None,
    });
    let response = response
        .try_recv()
        .expect("aggregate query replies synchronously");
    assert!(response.comparison.is_none());
    assert_eq!(response.snapshots.len(), 1);
    let snapshot = &response.snapshots[0];
    assert_eq!(snapshot.peer, peer);
    assert_eq!(snapshot.advertised_count, 0);
    assert_eq!(snapshot.policy_stats.export_policy_routes_permitted, 17);
    assert_eq!(snapshot.policy_stats.export_policy_routes_denied, 19);
    assert_eq!(
        snapshot.outbound.effective_distribution_mode,
        EffectiveDistributionMode::Unknown
    );
}

/// Default sendable families for IPv4-only test peers.
fn ipv4_sendable() -> Vec<(Afi, Safi)> {
    vec![(Afi::Ipv4, Safi::Unicast)]
}

/// A GR capability's `families`, each with the Forwarding State bit.
fn preserved(
    families: impl IntoIterator<Item = (Afi, Safi)>,
) -> Vec<rustbgpd_wire::GracefulRestartFamily> {
    (families.into_iter())
        .map(|(afi, safi)| rustbgpd_wire::GracefulRestartFamily {
            afi,
            safi,
            forwarding_preserved: true,
        })
        .collect()
}

/// A startup waiter that negotiates `families` but takes no exports. Keep
/// it out of the receiver set without erasing its inbound tables.
fn receive_only_waiter(peer: PeerId, session_id: u64, families: &[(Afi, Safi)]) -> [RibUpdate; 3] {
    [
        RibUpdate::SetPeerGracefulRestartContext {
            peer,
            session_id,
            peer_restart_state: false,
            peer_gr_helper: true,
            peer_restart_time: 120,
            peer_gr_families: preserved(families.to_vec()),
            peer_enhanced_refresh: true,
            peer_llgr_families: vec![],
            local_llgr_stale_time: 0,
        },
        RibUpdate::SetPeerWithheldFamilies {
            peer,
            session_id,
            families: families
                .iter()
                .map(|&family| (family, crate::update::ExactExportErrorCode::Encoding))
                .collect(),
        },
        registering_peer_up(peer, session_id),
    ]
}

/// A `PeerUp` that registers `session_id` for `peer` and exports nothing to
/// it. The RIB refuses data and session markers from a peer with no registered
/// session, so a test that sends them registers first, as
/// transport does when the session reaches Established.
fn registering_peer_up(peer: PeerId, session_id: u64) -> RibUpdate {
    registration_with_sender(peer, session_id, mpsc::channel(8).0)
}

pub(in crate::manager) fn registration_with_sender(
    peer: PeerId,
    session_id: u64,
    outbound_tx: mpsc::Sender<OutboundRouteUpdate>,
) -> RibUpdate {
    RibUpdate::PeerUp {
        supersedes: None,
        peer,
        session_id,
        peer_asn: 65001,
        peer_router_id: Ipv4Addr::new(192, 0, 2, 254),
        outbound_tx,
        export_policy: None,
        sendable_families: Vec::new(),
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: Vec::new(),
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    }
}

/// Register a synthetic source once, preserving any real session fixture.
pub(super) fn register_test_peer(manager: &mut RibManager, peer: PeerId, session_id: u64) {
    if manager.current_session_id(peer).is_none() {
        manager.handle_update(registering_peer_up(peer, session_id));
    }
}

/// Establish ingress while real queued work defers the outbound registration.
/// Direct-drive fanout/teardown controls keep this source out of their receiver set.
fn register_deferred_test_peer(
    manager: &mut RibManager,
    tx: &mpsc::Sender<RibUpdate>,
    peer: PeerId,
    session_id: u64,
) {
    assert!(manager.rx.is_empty());
    let (reply, _response) = oneshot::channel();
    tx.try_send(RibUpdate::QueryLocRibCount { reply }).unwrap();
    let threshold = manager.initial_dump_defer_min_routes;
    manager.initial_dump_defer_min_routes = 0;
    manager.handle_update(registering_peer_up(peer, session_id));
    manager.initial_dump_defer_min_routes = threshold;
    assert!(matches!(
        manager.rx.try_recv(),
        Ok(RibUpdate::QueryLocRibCount { .. })
    ));
    assert_eq!(manager.current_session_id(peer), Some(session_id));
    assert!(manager.pending_initial_registrations.contains(&peer));
    assert!(!manager.outbound_peers.contains_key(&peer));
}

/// `families`, each with the same Add-Path send `limit`.
fn add_path_limits(
    families: impl IntoIterator<Item = (Afi, Safi)>,
    limit: u32,
) -> Vec<((Afi, Safi), u32)> {
    families.into_iter().map(|family| (family, limit)).collect()
}

/// Sendable families for dual-stack test peers.
fn dual_stack_sendable() -> Vec<(Afi, Safi)> {
    vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)]
}

/// Sendable families for IPv4 `FlowSpec` test peers.
fn ipv4_flowspec_sendable() -> Vec<(Afi, Safi)> {
    vec![(Afi::Ipv4, Safi::FlowSpec)]
}

/// Bound positive fixture deliveries so a missing route fails instead of hanging.
async fn fixture_delivery<T>(receive: impl std::future::Future<Output = Option<T>>) -> Option<T> {
    tokio::time::timeout(Duration::from_secs(5), receive)
        .await
        .expect("expected fixture delivery within five seconds")
}

/// Receive one expected outbound update, acknowledging its delivery budget.
async fn fixture_update(
    receive: impl std::future::Future<Output = Option<OutboundRouteUpdate>>,
) -> OutboundRouteUpdate {
    delivered(fixture_delivery(receive).await.unwrap())
}

/// Drain outbound updates until one carries an `EoR` for `family`; return
/// every update seen, including the `EoR`-bearing one. Panics if no such
/// `EoR` arrives within 5 s.
async fn drain_until_eor(
    out_rx: &mut mpsc::Receiver<OutboundRouteUpdate>,
    family: (Afi, Safi),
) -> Vec<OutboundRouteUpdate> {
    let mut updates = Vec::new();
    loop {
        let update = tokio::time::timeout(Duration::from_secs(5), out_rx.recv())
            .await
            .expect("EoR-bearing update should arrive")
            .expect("outbound channel open");
        let done = update.end_of_rib.contains(&family);
        updates.push(delivered(update));
        if done {
            return updates;
        }
    }
}

/// Drain the initial End-of-RIB marker sent at `PeerUp` time.
async fn drain_eor(out_rx: &mut mpsc::Receiver<OutboundRouteUpdate>) {
    let eor = fixture_delivery(out_rx.recv()).await.unwrap();
    assert!(eor.announce.is_empty());
    assert_eq!(eor.unicast_withdrawals().count(), 0);
    assert_ne!(eor.end_of_rib.len(), 0);
}

async fn query_best_routes(tx: &mpsc::Sender<RibUpdate>) -> Vec<Route> {
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(RibUpdate::QueryBestRoutes {
        deadline: full_snapshot_query_deadline(),
        reply: reply_tx,
    })
    .await
    .unwrap();
    reply_rx.await.unwrap()
}

async fn query_fib_install_candidates(
    tx: &mpsc::Sender<RibUpdate>,
    max_paths: u32,
) -> Vec<crate::route::FibInstallCandidate> {
    query_fib_install_candidates_opts(tx, max_paths, false, false).await
}

async fn query_fib_install_candidates_relax(
    tx: &mpsc::Sender<RibUpdate>,
    max_paths: u32,
    relax: bool,
) -> Vec<crate::route::FibInstallCandidate> {
    query_fib_install_candidates_opts(tx, max_paths, relax, false).await
}

async fn query_fib_install_candidates_weighted(
    tx: &mpsc::Sender<RibUpdate>,
    max_paths: u32,
    weighted: bool,
) -> Vec<crate::route::FibInstallCandidate> {
    query_fib_install_candidates_opts(tx, max_paths, false, weighted).await
}

async fn query_fib_install_candidates_opts(
    tx: &mpsc::Sender<RibUpdate>,
    max_paths: u32,
    relax: bool,
    weighted: bool,
) -> Vec<crate::route::FibInstallCandidate> {
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(RibUpdate::QueryFibInstallCandidates {
        max_paths,
        relax,
        weighted,
        deadline: full_snapshot_query_deadline(),
        reply: reply_tx,
    })
    .await
    .unwrap();
    reply_rx.await.unwrap()
}

fn full_snapshot_query_deadline() -> tokio::time::Instant {
    tokio::time::Instant::now() + Duration::from_secs(60)
}

async fn assert_lightweight_query_is_serviced(tx: &mpsc::Sender<RibUpdate>) {
    let (reply, response) = oneshot::channel();
    tx.send(RibUpdate::QueryPeerGroups { reply }).await.unwrap();
    let groups = tokio::time::timeout(Duration::from_secs(1), response)
        .await
        .expect("lightweight query was serviced")
        .unwrap();
    assert!(groups.is_empty());
}

#[tokio::test]
async fn expired_best_routes_query_publishes_nothing_and_releases_actor() {
    let (tx, rx) = mpsc::channel(8);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let (reply, response) = oneshot::channel();
    tx.send(RibUpdate::QueryBestRoutes {
        deadline: tokio::time::Instant::now(),
        reply,
    })
    .await
    .unwrap();
    assert!(
        response.await.is_err(),
        "expired query must publish no vector"
    );
    assert_lightweight_query_is_serviced(&tx).await;

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn preclosed_best_routes_query_skips_snapshot_and_releases_actor() {
    let (tx, rx) = mpsc::channel(8);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let (reply, response) = oneshot::channel();
    drop(response);
    tx.send(RibUpdate::QueryBestRoutes {
        deadline: full_snapshot_query_deadline(),
        reply,
    })
    .await
    .unwrap();
    assert_lightweight_query_is_serviced(&tx).await;

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn expired_fib_candidates_query_publishes_nothing_and_releases_actor() {
    let (tx, rx) = mpsc::channel(8);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let (reply, response) = oneshot::channel();
    tx.send(RibUpdate::QueryFibInstallCandidates {
        max_paths: 2,
        relax: false,
        weighted: false,
        deadline: tokio::time::Instant::now(),
        reply,
    })
    .await
    .unwrap();
    assert!(
        response.await.is_err(),
        "expired query must publish no vector"
    );
    assert_lightweight_query_is_serviced(&tx).await;

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn preclosed_fib_candidates_query_skips_snapshot_and_releases_actor() {
    let (tx, rx) = mpsc::channel(8);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let (reply, response) = oneshot::channel();
    drop(response);
    tx.send(RibUpdate::QueryFibInstallCandidates {
        max_paths: 2,
        relax: false,
        weighted: false,
        deadline: full_snapshot_query_deadline(),
        reply,
    })
    .await
    .unwrap();
    assert_lightweight_query_is_serviced(&tx).await;

    drop(tx);
    handle.await.unwrap();
}

async fn query_received_routes(tx: &mpsc::Sender<RibUpdate>, peer: PeerId) -> Vec<Route> {
    collect_query_routes(tx, RouteQueryScope::Received { peer: Some(peer) }).await
}

async fn collect_advertised_routes(tx: &mpsc::Sender<RibUpdate>, peer: PeerId) -> Vec<Route> {
    collect_query_routes(tx, RouteQueryScope::Advertised { peer }).await
}

async fn collect_query_routes(tx: &mpsc::Sender<RibUpdate>, scope: RouteQueryScope) -> Vec<Route> {
    let mut routes = Vec::new();
    let mut after = None;
    let mut expected_version = None;
    loop {
        let (reply, response) = oneshot::channel();
        tx.send(RibUpdate::QueryRoutesPage {
            accept_releasing: false,
            live: false,
            scope,
            filter: None,
            after,
            expected_version,
            // Keep migrated callers exercising continuation/version fencing,
            // with one short page so that large tables take few queries.
            page_size: if routes.is_empty() { 2 } else { 1000 },
            reply,
        })
        .await
        .unwrap();
        let page = response.await.unwrap().unwrap();
        expected_version = Some(page.version);
        after = page.routes.last().map(route_query_key);
        routes.extend(page.routes);
        if !page.has_more {
            return routes;
        }
    }
}

async fn query_evpn_routes(tx: &mpsc::Sender<RibUpdate>) -> Vec<EvpnRibRoute> {
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(RibUpdate::QueryEvpnRoutes {
        filter: None,
        reply: reply_tx,
    })
    .await
    .unwrap();
    reply_rx.await.unwrap()
}

type FamilyPageReply<T> = oneshot::Sender<Result<RibRowsPage<T>, RoutePageError>>;

/// Every selected row of one family, walked through its bounded pages.
async fn collect_best_family_rows<T, K>(
    tx: &mpsc::Sender<RibUpdate>,
    request: impl Fn(Option<K>, Option<RoutePageVersion>, FamilyPageReply<T>) -> RibUpdate,
    key: impl Fn(&T) -> K,
) -> Vec<T> {
    let mut rows = Vec::new();
    let mut after = None;
    let mut expected_version = None;
    loop {
        let (reply, response) = oneshot::channel();
        tx.send(request(after, expected_version, reply))
            .await
            .unwrap();
        let page = response.await.unwrap().unwrap();
        expected_version = Some(page.version);
        after = page.routes.last().map(&key);
        rows.extend(page.routes);
        if !page.has_more {
            return rows;
        }
    }
}

async fn query_bgpls_routes(tx: &mpsc::Sender<RibUpdate>) -> Vec<BgpLsRibRoute> {
    collect_best_family_rows(
        tx,
        |after, expected_version, reply| RibUpdate::QueryBgpLsRoutesPage {
            scope: RouteQueryScope::Best,
            filter: None,
            after,
            expected_version,
            page_size: ROUTE_QUERY_MAX_PAGE_SIZE,
            reply,
        },
        family_pages::bgpls_query_key,
    )
    .await
}

/// The ORR topology's node and link counts, from one bounded page each.
async fn query_orr_topology_counts(tx: &mpsc::Sender<RibUpdate>) -> (u64, u64) {
    let (reply, nodes) = oneshot::channel();
    tx.send(RibUpdate::QueryOrrTopologyNodesPage {
        after: None,
        expected_version: None,
        page_size: 1,
        reply,
    })
    .await
    .unwrap();
    let (reply, links) = oneshot::channel();
    tx.send(RibUpdate::QueryOrrTopologyLinksPage {
        after: None,
        expected_version: None,
        page_size: 1,
        reply,
    })
    .await
    .unwrap();
    (
        nodes.await.unwrap().unwrap().total,
        links.await.unwrap().unwrap().total,
    )
}

async fn query_vpn_routes(tx: &mpsc::Sender<RibUpdate>) -> Vec<VpnRibRoute> {
    collect_best_family_rows(
        tx,
        |after, expected_version, reply| RibUpdate::QueryVpnRoutesPage {
            scope: RouteQueryScope::Best,
            filter: None,
            after,
            expected_version,
            page_size: ROUTE_QUERY_MAX_PAGE_SIZE,
            reply,
        },
        |r: &VpnRibRoute| (r.nlri.key(), PageSource::of(r.peer), r.path_id),
    )
    .await
}

async fn query_labeled_routes(tx: &mpsc::Sender<RibUpdate>) -> Vec<crate::route::LabeledRibRoute> {
    collect_best_family_rows(
        tx,
        |after, expected_version, reply| RibUpdate::QueryLabeledRoutesPage {
            scope: RouteQueryScope::Best,
            filter: None,
            after,
            expected_version,
            page_size: ROUTE_QUERY_MAX_PAGE_SIZE,
            reply,
        },
        |r: &crate::route::LabeledRibRoute| (r.nlri.prefix, PageSource::of(r.peer), r.path_id),
    )
    .await
}

async fn query_rtc_routes(tx: &mpsc::Sender<RibUpdate>) -> Vec<crate::route::RtcRibRoute> {
    collect_best_family_rows(
        tx,
        |after, expected_version, reply| RibUpdate::QueryRtcRoutesPage {
            scope: RouteQueryScope::Best,
            filter: None,
            after,
            expected_version,
            page_size: ROUTE_QUERY_MAX_PAGE_SIZE,
            reply,
        },
        |r: &crate::route::RtcRibRoute| (r.nlri, PageSource::of(r.peer), r.path_id),
    )
    .await
}

async fn query_explain_advertised_route(
    tx: &mpsc::Sender<RibUpdate>,
    peer: PeerId,
    prefix: Prefix,
) -> crate::update::ExplainAdvertisedRoute {
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(RibUpdate::ExplainAdvertisedRoute {
        peer,
        prefix,
        rd: None,
        labeled: false,
        source: None,
        reply: reply_tx,
    })
    .await
    .unwrap();
    reply_rx.await.unwrap().unwrap()
}

async fn query_explain_advertised_source(
    tx: &mpsc::Sender<RibUpdate>,
    peer: PeerId,
    prefix: Prefix,
    source: crate::update::RouteSourceIdentity,
) -> Result<crate::update::ExplainAdvertisedRoute, crate::update::ExplainAdvertisedRouteError> {
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(RibUpdate::ExplainAdvertisedRoute {
        peer,
        prefix,
        rd: None,
        labeled: false,
        source: Some(source),
        reply: reply_tx,
    })
    .await
    .unwrap();
    reply_rx.await.unwrap()
}

/// VPN-key export explain helper (`rd` set) for the export-explain tests.
async fn query_explain_advertised_vpn_route(
    tx: &mpsc::Sender<RibUpdate>,
    peer: PeerId,
    prefix: Prefix,
    rd: rustbgpd_wire::RouteDistinguisher,
) -> crate::update::ExplainAdvertisedRoute {
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(RibUpdate::ExplainAdvertisedRoute {
        peer,
        prefix,
        rd: Some(rd),
        labeled: false,
        source: None,
        reply: reply_tx,
    })
    .await
    .unwrap();
    reply_rx.await.unwrap().unwrap()
}

/// Labeled-unicast export explain helper (`labeled` set) for the
/// export-explain tests.
async fn query_explain_advertised_labeled_route(
    tx: &mpsc::Sender<RibUpdate>,
    peer: PeerId,
    prefix: Prefix,
) -> crate::update::ExplainAdvertisedRoute {
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(RibUpdate::ExplainAdvertisedRoute {
        peer,
        prefix,
        rd: None,
        labeled: true,
        source: None,
        reply: reply_tx,
    })
    .await
    .unwrap();
    reply_rx.await.unwrap().unwrap()
}

async fn query_mrt_snapshot(tx: &mpsc::Sender<RibUpdate>) -> crate::update::MrtSnapshotData {
    let mut snapshot = crate::update::MrtSnapshotAssembler::default();
    let mut cursor = None;
    loop {
        let (reply, chunk) = oneshot::channel();
        tx.send(RibUpdate::QueryMrtSnapshotChunk { cursor, reply })
            .await
            .unwrap();
        cursor = snapshot.push(chunk.await.unwrap().unwrap());
        if cursor.is_none() {
            return snapshot.finish();
        }
    }
}

async fn query_warm_mrt_snapshot(
    tx: &mpsc::Sender<RibUpdate>,
    views: Vec<crate::update::WarmMrtSnapshotView>,
) -> Result<crate::update::MrtSnapshotData, String> {
    query_warm_mrt_snapshot_with_budget(
        tx,
        views,
        crate::update::WarmMrtSnapshotBudget {
            deadline: std::time::Instant::now() + Duration::from_secs(30),
            cancelled: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            max_materialized_bytes: 512 * 1024 * 1024,
        },
    )
    .await
}

async fn query_warm_mrt_snapshot_with_budget(
    tx: &mpsc::Sender<RibUpdate>,
    views: Vec<crate::update::WarmMrtSnapshotView>,
    budget: crate::update::WarmMrtSnapshotBudget,
) -> Result<crate::update::MrtSnapshotData, String> {
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(RibUpdate::QueryWarmMrtSnapshot {
        views,
        budget,
        reply: reply_tx,
    })
    .await
    .unwrap();
    reply_rx.await.unwrap()
}

async fn query_flowspec_routes(tx: &mpsc::Sender<RibUpdate>) -> Vec<FlowSpecRoute> {
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(RibUpdate::QueryFlowSpecRoutes {
        filter: None,
        reply: reply_tx,
    })
    .await
    .unwrap();
    reply_rx.await.unwrap().routes
}

async fn query_explain_best_path(
    tx: &mpsc::Sender<RibUpdate>,
    prefix: Prefix,
) -> crate::update::ExplainBestPath {
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(RibUpdate::ExplainBestPath {
        prefix,
        peer: None,
        reply: reply_tx,
    })
    .await
    .unwrap();
    reply_rx
        .await
        .unwrap()
        .expect("global-view explain never returns None")
}

async fn query_lookup_best_path(
    tx: &mpsc::Sender<RibUpdate>,
    prefix: Prefix,
) -> Option<crate::update::ExplainBestPath> {
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(RibUpdate::LookupBestPath {
        prefix,
        reply: reply_tx,
    })
    .await
    .unwrap();
    reply_rx.await.unwrap()
}

/// Peer-scoped explain helper for the Add-Path explain tests.
/// `Some` = scoped to that peer; `None` = unknown-peer error path.
async fn query_explain_best_path_for_peer(
    tx: &mpsc::Sender<RibUpdate>,
    prefix: Prefix,
    peer: PeerId,
) -> Option<crate::update::ExplainBestPath> {
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(RibUpdate::ExplainBestPath {
        prefix,
        peer: Some(peer),
        reply: reply_tx,
    })
    .await
    .unwrap();
    reply_rx.await.unwrap()
}

/// Peer-scoped `ExplainBestPath` Add-Path ranks beside the peer's
/// Adj-RIB-Out for `prefix`, both as `source peer -> outbound path ID`.
/// The best route has no candidate row, so its Adj-RIB-Out row is left
/// out; fixtures give each source one path for the prefix.
fn explain_ranks_and_adj_rib_out(
    manager: &mut RibManager,
    peer: PeerId,
    prefix: Prefix,
) -> (BTreeMap<PeerId, u32>, BTreeMap<PeerId, u32>) {
    let (reply, mut result) = oneshot::channel();
    manager.handle_update(RibUpdate::ExplainBestPath {
        prefix,
        peer: Some(peer),
        reply,
    });
    let explanation = result.try_recv().unwrap().expect("known peer");
    assert!(explanation.add_path_send_max > 0, "an Add-Path peer");
    let best = explanation.best.as_ref().expect("a best route").peer;
    let explained = explanation
        .candidates
        .iter()
        .filter(|candidate| candidate.advertised_path_id != 0)
        .map(|candidate| (candidate.route.peer, candidate.advertised_path_id))
        .collect();
    let held = manager
        .adj_ribs_out
        .get(&peer)
        .into_iter()
        .flat_map(AdjRibOut::iter)
        .filter(|route| route.prefix == prefix && route.peer != best)
        .map(|route| (route.peer, route.path_id))
        .collect();
    (explained, held)
}

async fn query_neighbor_policy_stats(
    tx: &mpsc::Sender<RibUpdate>,
    peer: PeerId,
) -> crate::update::NeighborPolicyStats {
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(RibUpdate::QueryNeighborRibSnapshots {
        peers: vec![peer],
        comparison: None,
        include_retained: crate::RetainedRows::None,
        reply: reply_tx,
    })
    .await
    .unwrap();
    reply_rx.await.unwrap().snapshots.remove(0).policy_stats
}

fn policy_metric_value(
    metrics: &BgpMetrics,
    peer: &str,
    policy: &str,
    direction: &str,
    action: &str,
) -> f64 {
    metrics
        .registry()
        .gather()
        .iter()
        .find(|family| family.name() == "bgp_policy_routes_total")
        .and_then(|family| {
            family.get_metric().iter().find(|metric| {
                let mut labels = std::collections::HashMap::new();
                for label in metric.get_label() {
                    labels.insert(label.name(), label.value());
                }
                labels.get("peer") == Some(&peer)
                    && labels.get("policy") == Some(&policy)
                    && labels.get("direction") == Some(&direction)
                    && labels.get("action") == Some(&action)
            })
        })
        .map_or(0.0, |metric| metric.get_counter().get_value())
}

fn gauge_metric_value(metrics: &BgpMetrics, name: &str, labels: &[(&str, &str)]) -> f64 {
    metrics
        .registry()
        .gather()
        .iter()
        .find(|family| family.name() == name)
        .and_then(|family| {
            family.get_metric().iter().find(|metric| {
                labels.iter().all(|(expected_name, expected_value)| {
                    metric.get_label().iter().any(|label| {
                        label.name() == *expected_name && label.value() == *expected_value
                    })
                })
            })
        })
        .map_or(0.0, |metric| metric.get_gauge().get_value())
}

fn counter_metric_value(metrics: &BgpMetrics, name: &str, labels: &[(&str, &str)]) -> f64 {
    metrics
        .registry()
        .gather()
        .iter()
        .find(|family| family.name() == name)
        .and_then(|family| {
            family.get_metric().iter().find(|metric| {
                labels.iter().all(|(expected_name, expected_value)| {
                    metric.get_label().iter().any(|label| {
                        label.name() == *expected_name && label.value() == *expected_value
                    })
                })
            })
        })
        .map_or(0.0, |metric| metric.get_counter().get_value())
}

/// Assert the nonzero `bgp_rib_paced_fallback_total` series, as
/// `(job, cause, count)`, every other job and cause staying at zero.
#[track_caller]
pub(in crate::manager) fn assert_paced_fallbacks(
    metrics: &BgpMetrics,
    expected: &[(&str, &str, f64)],
) {
    assert_paced_fallbacks_where(metrics, |_| true, expected);
}

#[track_caller]
fn assert_paced_fallbacks_where(
    metrics: &BgpMetrics,
    include_job: impl Fn(&str) -> bool,
    expected: &[(&str, &str, f64)],
) {
    let mut actual = paced_fallbacks(metrics);
    actual.retain(|(job, _, _)| include_job(job));
    let mut expected: Vec<_> = expected
        .iter()
        .map(|&(job, cause, count)| (job.to_owned(), cause.to_owned(), count))
        .collect();
    expected.sort_by(|left, right| (&left.0, &left.1).cmp(&(&right.0, &right.1)));
    assert_eq!(actual, expected);
}

/// The nonzero counts by job and cause, in order.
fn paced_fallbacks(metrics: &BgpMetrics) -> Vec<(String, String, f64)> {
    let families = metrics.registry().gather();
    let family = families
        .iter()
        .find(|family| family.name() == "bgp_rib_paced_fallback_total")
        .expect("paced fallback counter is registered");
    let mut actual: Vec<_> = family
        .get_metric()
        .iter()
        .filter(|metric| metric.get_counter().get_value() != 0.0)
        .map(|metric| {
            let label = |name| {
                metric
                    .get_label()
                    .iter()
                    .find(|label| label.name() == name)
                    .map(|label| label.value().to_owned())
                    .unwrap()
            };
            (
                label("job"),
                label("cause"),
                metric.get_counter().get_value(),
            )
        })
        .collect();
    actual.sort_by(|left, right| (&left.0, &left.1).cmp(&(&right.0, &right.1)));
    actual
}

fn histogram_sample_counts_by_label(
    metrics: &BgpMetrics,
    name: &str,
    label_name: &str,
) -> BTreeMap<String, u64> {
    metrics
        .registry()
        .gather()
        .iter()
        .find(|family| family.name() == name)
        .map(|family| {
            family
                .get_metric()
                .iter()
                .map(|metric| {
                    let label = metric
                        .get_label()
                        .iter()
                        .find(|label| label.name() == label_name)
                        .expect("histogram series carries the bounded label")
                        .value()
                        .to_owned();
                    (label, metric.get_histogram().get_sample_count())
                })
                .collect()
        })
        .unwrap_or_default()
}

fn assert_refresh_metrics(
    metrics: &BgpMetrics,
    peer: &str,
    afi_safi: &str,
    active: f64,
    stale: f64,
) {
    let labels = &[("peer", peer), ("family", afi_safi)];
    let observed_active = gauge_metric_value(metrics, "bgp_route_refresh_in_progress", labels);
    let observed_stale = gauge_metric_value(metrics, "bgp_route_refresh_stale_entries", labels);
    assert!(
        (observed_active - active).abs() < f64::EPSILON,
        "active refresh gauge mismatch: expected {active}, observed {observed_active}"
    );
    assert!(
        (observed_stale - stale).abs() < f64::EPSILON,
        "stale refresh gauge mismatch: expected {stale}, observed {observed_stale}"
    );
}

fn make_indexed_route(index: u32, next_hop: Ipv4Addr) -> Route {
    let octets = index.to_be_bytes();
    make_route(
        Ipv4Prefix::new(Ipv4Addr::new(10, octets[1], octets[2], octets[3]), 32),
        next_hop,
    )
}

/// Rotate one page or more back to the tail after each admitted page.
/// These fixtures only replace existing keys: cardinality at the marker
/// proves coverage. Return the latest versions for the convergence check.
fn churn_until_marker(
    mut rows: Vec<(u32, u32)>,
    step: usize,
    width: usize,
    mut page: impl FnMut(&[(u32, u32)]) -> (usize, usize, usize),
) -> Vec<(u32, u32)> {
    let n = rows.len();
    let mut batch = Vec::with_capacity(width);
    for round in 0..2 * n.div_ceil(step) {
        let (markers, keys, later) = page(&batch);
        if markers != 0 {
            assert_eq!((markers, keys, later), (1, n, 0));
            return rows;
        }
        batch.clear();
        for offset in 0..width {
            let row = &mut rows[(round * step + offset) % n];
            row.1 += 1;
            batch.push(*row);
        }
    }
    panic!("no End-of-RIB within two passes: {n} keys, step {step}, churn {width}");
}

/// Drain every queued outbound update and fold to the final advertised
/// VPN state: key → the last announced route.
fn drain_final_vpn(
    rx: &mut mpsc::Receiver<OutboundRouteUpdate>,
) -> HashMap<crate::route::VpnRibRouteKey, VpnRibRoute> {
    let mut state = HashMap::new();
    while let Ok(update) = rx.try_recv() {
        for route in update.vpn_announce.iter() {
            state.insert(route.key(), route.clone());
        }
        for key in &update.vpn_withdraw {
            state.remove(key);
        }
    }
    state
}

/// Drain every queued outbound update and fold to the final advertised
/// labeled state: key → the last announced route.
fn drain_final_labeled(
    rx: &mut mpsc::Receiver<OutboundRouteUpdate>,
) -> HashMap<crate::route::LabeledRibRouteKey, crate::route::LabeledRibRoute> {
    let mut state = HashMap::new();
    while let Ok(update) = rx.try_recv() {
        for route in &update.labeled_announce {
            state.insert(route.key(), route.clone());
        }
        for key in &update.labeled_withdraw {
            state.remove(key);
        }
    }
    state
}

/// The arc-wide square topology, fed through the normal BGP-LS receive
/// path from `peer`.
async fn feed_square_topology(tx: &mpsc::Sender<RibUpdate>, peer: Ipv4Addr) {
    tx.send(RibUpdate::BgpLsRoutesReceived {
        session_id: 0,
        peer: peer_v4(peer),
        announced: crate::orr::fixtures::square_topology(peer),
        withdrawn: vec![],
    })
    .await
    .unwrap();
}

/// Bring up an iBGP RR-client peer with the given ORR vantage and drain
/// its initial-table `EoR` so the channel starts empty.
async fn orr_client_peer_up(
    tx: &mpsc::Sender<RibUpdate>,
    peer: PeerId,
    vantage: Option<IpAddr>,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    orr_client_peer_up_with_policy(tx, peer, vantage, None).await
}

async fn orr_client_peer_up_with_policy(
    tx: &mpsc::Sender<RibUpdate>,
    peer: PeerId,
    vantage: Option<IpAddr>,
    export_policy: Option<rustbgpd_policy::PolicyChain>,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let (out_tx, mut out_rx) = mpsc::channel(64);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: out_tx,
        export_policy,
        sendable_families: ipv4_sendable(),
        is_ebgp: false,
        route_reflector_client: true,
        sole_neighbor: false,
        orr_vantage: vantage,
        add_path_send_families: vec![],
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();
    drain_eor(&mut out_rx).await;
    out_rx
}

async fn query_orr_status(tx: &mpsc::Sender<RibUpdate>) -> crate::orr::OrrStatusSnapshot {
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(RibUpdate::QueryOrrStatus { reply: reply_tx })
        .await
        .unwrap();
    reply_rx.await.unwrap()
}

/// Interface address of fixture node A (`10.0.A.X`) — resolves to A.
fn vantage_at_node_a() -> IpAddr {
    use crate::orr::fixtures::{A, X};
    IpAddr::V4(Ipv4Addr::new(10, 0, A, X))
}

/// What a session does once it has sent an envelope: release its credit
/// charge and operation latch. A test that keeps the payload to inspect it
/// would otherwise model a session that never finishes sending, which holds
/// back the peer's next whole-table operation.
fn delivered(mut update: OutboundRouteUpdate) -> OutboundRouteUpdate {
    update.credit = None;
    update.latch = None;
    update
}

/// Apply all queued `RoutesReceived` chunks (the channel-driven manager
/// drains these from its run loop).
fn drain_route_chunks(manager: &mut RibManager) {
    while manager.process_next_route_chunk() {}
}

/// Drain pending FIB candidate signals from a broadcast receiver.
fn fib_candidate_changes(rx: &mut broadcast::Receiver<Option<Prefix>>) -> Vec<Option<Prefix>> {
    let mut changes = Vec::new();
    loop {
        match rx.try_recv() {
            Ok(change) => changes.push(change),
            Err(broadcast::error::TryRecvError::Lagged(_)) => changes.push(None),
            Err(broadcast::error::TryRecvError::Empty | broadcast::error::TryRecvError::Closed) => {
                break;
            }
        }
    }
    changes
}

/// Finish any source-loss publication before the next simulated lifecycle event.
fn drain_source_departure(manager: &mut RibManager) {
    while manager.source_departure.is_some() {
        manager.advance_source_departure();
    }
}

/// Drive selection through its last marker sweep without spending any receiver's resync credit.
fn drain_unicast_release(manager: &mut RibManager) {
    while manager.unicast_release_runnable() {
        manager.advance_unicast_release();
    }
}

/// Run resync ticks while the actor would keep its resync timer armed.
fn drain_resync_ticks(manager: &mut RibManager) {
    for _ in 0..64 {
        if !manager.resync_tick_pending() {
            return;
        }
        manager.resync_dirty_peers_bounded();
    }
}

/// Load-bearing break: the coalesced outbound pass a drained route batch
/// performs is bounded by changed prefixes times peers, while the chunk ahead
/// of it is bounded by a prefix count. Fusing their timings back together —
/// or observing the flush only on the defensive empty-batch path — would leave
/// a soak unable to say which unit outlasted a readiness deadline.
#[test]
fn route_chunk_and_its_coalesced_flush_are_observed_as_separate_work_units() {
    let metrics = BgpMetrics::new();
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, metrics.clone());
    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    manager.handle_update(registering_peer_up(peer, 0));
    manager.ribs.insert(peer, AdjRibIn::new(peer));

    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24);
    manager.handle_update(RibUpdate::RoutesReceived {
        session_id: 0,
        peer,
        announced: vec![make_route(prefix, Ipv4Addr::new(10, 0, 0, 1))],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(&mut manager);

    let counts = histogram_sample_counts_by_label(
        &metrics,
        "bgp_rib_actor_work_duration_seconds",
        "work_unit",
    );
    assert_eq!(
        counts,
        BTreeMap::from([
            ("route_chunk".to_owned(), 1),
            ("distribute_flush".to_owned(), 1),
            ("exact_export_retire".to_owned(), 1),
            ("attribute_gc".to_owned(), 0),
            ("flowspec_validation".to_owned(), 0),
            ("source_departure_input".to_owned(), 0),
            ("source_departure_private".to_owned(), 0),
        ]),
        "one announce batch is one chunk plus one drained-batch tail"
    );
}

/// Every peer-up with the RTC family triggers the lazy default origination,
/// so the initial dump always carries at least the local default NLRI
/// followed by the SAFI-132 `EoR`. Drain both.
async fn drain_rtc_initial_dump(out_rx: &mut mpsc::Receiver<OutboundRouteUpdate>) {
    let dump = fixture_delivery(out_rx.recv()).await.unwrap();
    assert!(
        dump.rtc_announce.iter().any(|r| r.nlri.is_default()),
        "initial dump must carry the locally-originated default RTC NLRI"
    );
    let eor = fixture_delivery(out_rx.recv()).await.unwrap();
    assert_eq!(eor.end_of_rib, rtc_sendable());
}

/// Drain a VPN+RTC peer's initial dump + `EoR`, asserting the RFC 4684
/// strict rule: the dump carries the local default RTC NLRI and ZERO VPN
/// routes (SAFI 132 negotiated + empty membership ⇒ advertise nothing).
async fn drain_strict_vpn_rtc_initial_dump(out_rx: &mut mpsc::Receiver<OutboundRouteUpdate>) {
    let dump = fixture_delivery(out_rx.recv()).await.unwrap();
    assert!(
        dump.rtc_announce.iter().any(|r| r.nlri.is_default()),
        "initial dump must carry the locally-originated default RTC NLRI"
    );
    assert!(
        dump.vpn_announce.is_empty(),
        "empty RTC membership must withhold every VPN route from the initial dump"
    );
    assert_eq!(dump.vpn_withdraw.len(), 0);
    // RFC 4684 §6: the VPN End-of-RIB waits for the peer's RT membership
    // End-of-RIB (or the cap); only RT-Constrain's own marker is immediate.
    let eor = fixture_delivery(out_rx.recv()).await.unwrap();
    assert_eq!(eor.end_of_rib, rtc_sendable());
}

/// A `VPNv6` route from `peer` carrying the given extended communities.
fn make_vpn6_rib_route_with_rts(
    peer: Ipv4Addr,
    segment: u16,
    rts: Vec<ExtendedCommunity>,
) -> VpnRibRoute {
    let nlri = VpnNlri {
        labels: vec![MplsLabelEntry::try_new(100, 0, true).unwrap()],
        route_distinguisher: RouteDistinguisher([0, 0, 0xFD, 0xE8, 0, 0, 0, 1]),
        prefix: VpnPrefix::v6(Ipv6Addr::new(0x2001, 0xdb8, segment, 0, 0, 0, 0, 0), 48).unwrap(),
    };
    VpnRibRoute {
        nlri,
        next_hop: IpAddr::V4(peer),
        link_local_next_hop: None,
        next_hop_scope: None,
        peer: peer_v4(peer),
        attributes: AttrSet::new(vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::LocalPref(100),
            PathAttribute::ExtendedCommunities(rts),
        ]),
        received_at: Instant::now(),
        origin_type: crate::route::RouteOrigin::Ibgp,
        peer_router_id: peer,
        is_stale: false,
        status: crate::route::PathStatus::default(),
        path_id: 0,
    }
}

/// A `VPNv4` route from `peer` carrying the given extended communities.
fn make_vpn_rib_route_with_rts(
    peer: Ipv4Addr,
    prefix_octet: u8,
    rts: Vec<ExtendedCommunity>,
) -> VpnRibRoute {
    let mut route = make_vpn_rib_route(peer, prefix_octet, 100, 100);
    AttrSet::edit(&mut route.attributes, |attrs| {
        attrs.push(PathAttribute::ExtendedCommunities(rts));
    });
    route
}

/// A two-octet-AS Route Target `RT:65001:<local_admin>` — the family that
/// `make_rtc_rib_route`'s /96 membership NLRI covers.
fn rt(local_admin: u16) -> ExtendedCommunity {
    ExtendedCommunity::new(0x0002_FDE9_0000_0000 | u64::from(local_admin))
}

/// Bring up a peer with RTC sendable and return its outbound receiver.
/// Does NOT drain anything — the caller asserts the initial dump / `EoR`.
async fn rtc_peer_up(
    tx: &mpsc::Sender<RibUpdate>,
    peer: PeerId,
    is_ebgp: bool,
    rr_client: bool,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let (out_tx, out_rx) = mpsc::channel(64);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: out_tx,
        export_policy: None,
        sendable_families: rtc_sendable(),
        is_ebgp,
        route_reflector_client: rr_client,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();
    out_rx
}

/// Send RT membership NLRI (interest in `RT:65001:<la>` per entry) from `peer`.
async fn send_rtc_interest(tx: &mpsc::Sender<RibUpdate>, peer: Ipv4Addr, local_admins: &[u16]) {
    tx.send(RibUpdate::RtcRoutesReceived {
        session_id: 0,
        peer: peer_v4(peer),
        announced: local_admins
            .iter()
            .map(|&la| make_rtc_rib_route(peer, la, 100))
            .collect(),
        withdrawn: vec![],
    })
    .await
    .unwrap();
}

/// Bring up an eBGP peer that negotiated VPN + RT-Constrain families.
/// Does NOT drain — callers assert the initial dump.
async fn vpn_rtc_peer_up(
    tx: &mpsc::Sender<RibUpdate>,
    peer: PeerId,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let (out_tx, out_rx) = mpsc::channel(64);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: out_tx,
        export_policy: None,
        sendable_families: vpn_rtc_sendable(),
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();
    out_rx
}

/// Helper: build a route with specific peer, AS path, and `LOCAL_PREF` for
/// multi-path tests. Routes from different peers with different AS paths
/// are distinguishable by best-path ordering.
fn make_multipath_route(
    prefix: Ipv4Prefix,
    peer: Ipv4Addr,
    asns: Vec<u32>,
    local_pref: u32,
) -> Route {
    Route {
        prefix: Prefix::V4(prefix),
        next_hop: IpAddr::V4(peer),
        link_local_next_hop: None,
        next_hop_scope: None,
        peer: peer_v4(peer),
        attributes: AttrSet::new(vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(asns)],
            }),
            PathAttribute::LocalPref(local_pref),
        ]),
        received_at: crate::route::ReceivedAt::now(),
        origin_type: crate::route::RouteOrigin::Ebgp,
        peer_router_id: session_router_id(IpAddr::V4(peer)),
        is_stale: false,
        status: crate::route::PathStatus::default(),
        path_id: 0,
        validation_state: rustbgpd_wire::RpkiValidation::NotFound,
        aspa_state: rustbgpd_wire::AspaValidation::Unknown,
        received_as_path: None,
        aspa_context: crate::route::AspaContextId::DEFAULT,
    }
}

fn make_route_with_as_path(prefix: Ipv4Prefix, peer: Ipv4Addr, asns: Vec<u32>) -> Route {
    Route {
        prefix: Prefix::V4(prefix),
        next_hop: IpAddr::V4(peer),
        link_local_next_hop: None,
        next_hop_scope: None,
        peer: peer_v4(peer),
        attributes: AttrSet::new(vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(asns)],
            }),
            PathAttribute::LocalPref(100),
        ]),
        received_at: crate::route::ReceivedAt::now(),
        origin_type: crate::route::RouteOrigin::Ebgp,
        peer_router_id: session_router_id(IpAddr::V4(peer)),
        is_stale: false,
        status: crate::route::PathStatus::default(),
        path_id: 0,
        validation_state: rustbgpd_wire::RpkiValidation::NotFound,
        aspa_state: rustbgpd_wire::AspaValidation::Unknown,
        received_as_path: None,
        aspa_context: crate::route::AspaContextId::DEFAULT,
    }
}

async fn query_route_event_history(
    tx: &mpsc::Sender<RibUpdate>,
    peer: Option<PeerId>,
    afi: Option<Afi>,
    prefix: Option<Prefix>,
    limit: usize,
) -> Vec<crate::event::RouteEvent> {
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(RibUpdate::QueryRouteEventHistory {
        peer: peer.map(PeerId::addr),
        peer_interface: None,
        afi,
        prefix,
        limit,
        reply: reply_tx,
    })
    .await
    .unwrap();
    reply_rx.await.unwrap()
}

/// Sendable families for a peer that negotiated VPNv4+VPNv6 and RT-Constrain.
fn vpn_rtc_sendable() -> Vec<(Afi, Safi)> {
    vec![
        (Afi::Ipv4, Safi::MplsVpn),
        (Afi::Ipv6, Safi::MplsVpn),
        (Afi::Ipv4, Safi::RtConstrain),
    ]
}

/// GR entry with LLGR negotiated for the given family tuples. The per-family
/// LLGR stale time equals `llgr_stale_time`.
fn gr_with_llgr(
    peer: PeerId,
    restart_time: u16,
    gr_families: Vec<(Afi, Safi)>,
    llgr_families: Vec<(Afi, Safi)>,
    llgr_stale_time: u32,
) -> RibUpdate {
    RibUpdate::PeerGracefulRestart {
        session_id: 0,
        peer,
        restart_time,
        stale_routes_time: 360,
        gr_families,
        peer_notification_gr: false,
        peer_llgr_capable: true,
        peer_llgr_families: llgr_families
            .into_iter()
            .map(|(afi, safi)| rustbgpd_wire::LlgrFamily {
                afi,
                safi,
                forwarding_preserved: true,
                stale_time: llgr_stale_time,
            })
            .collect(),
        llgr_stale_time,
    }
}

/// Bring up an outbound target with an explicit eBGP/LLGR shape (and
/// optional Add-Path send) for the RFC 9494 export-gate tests.
async fn llgr_gate_peer_up(
    tx: &mpsc::Sender<RibUpdate>,
    peer: PeerId,
    sendable: Vec<(Afi, Safi)>,
    is_ebgp: bool,
    llgr_families: Vec<(Afi, Safi)>,
    add_path: Option<((Afi, Safi), u32)>,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let (out_tx, out_rx) = mpsc::channel(64);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: out_tx,
        export_policy: None,
        sendable_families: sendable,
        is_ebgp,
        route_reflector_client: !is_ebgp,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: add_path.into_iter().collect(),
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: llgr_families,
    })
    .await
    .unwrap();
    out_rx
}

mod actor_turn;
mod add_path_first_table;
mod attr_intern;
mod behind_client_oracle;
mod bestpath_model;
mod bgpls;
mod bmp;
mod bounded_selection;
mod client_row_work;
mod conditional_advertisement;
mod conditional_advertisement_export;
mod configured_routes;
mod cursor_presize;
mod dataplane_paging;
mod dataset_lookup;
mod deferred_session_ingress;
mod denied_event_histories;
mod departure_histories;
mod distribution_window;
mod eor_deferral_accounting;
mod eor_grace;
mod eor_hold;
mod eor_sources;
mod events_metrics;
mod evpn;
mod evpn_clean_regroup;
mod evpn_complete_feed;
mod evpn_dataplane_query;
mod evpn_dirty_in_hold;
mod evpn_explain;
mod evpn_group_checkpoints;
mod evpn_group_fleet;
mod evpn_group_storage;
mod evpn_peer_pages;
mod evpn_policy_pacing;
mod evpn_recovery_budget;
mod evpn_recovery_differential;
mod exact_export_lifecycle;
mod explain_mrt;
mod export_explain;
mod exportability;
mod family_pages;
mod fib_restart;
mod first_group_build;
mod first_group_writers;
mod flowspec;
mod flowspec_advertised;
mod flowspec_departure_commit;
mod gr_helper_stale_exempt;
mod gr_llgr;
pub(crate) mod grouped_move_work;
mod held_multipath;
mod hold_release_owed_drain;
mod host_key_receipt;
mod import_rollback_teardown;
mod inbound_overtake;
mod inbound_overtake_oracle;
mod incremental_best;
mod ingest_budget;
mod ingest_readiness;
mod initial_eor_limits;
mod injection_lease;
mod join_cohort;
mod labeled;
mod late_session_end;
mod leaver_withdrawals;
mod lifecycle;
mod llgr_families;
mod llgr_promotion;
mod local_route_export;
mod multipath_fib;
mod no_advertise_relay;
mod no_export;
mod non_unicast_pushdown;
mod optional_build_slot;
mod orf;
mod orf_helper_initial_eor;
mod orr;
mod outbound_commit_accounting;
mod outbound_credit;
mod outbound_limit_histories;
mod outbound_limit_install;
mod outbound_limit_policy_transition;
mod outbound_owing;
mod outbound_prefix_limits;
mod outbound_resync_state;
mod outbound_usage_reload;
mod owed_cancellation;
mod owed_evpn_cursor;
mod owed_labeled_cursor;
mod owed_row_cursor;
mod owed_vpn_cursor;
pub(in crate::manager) mod paced_selection_release;
mod paged_jobs_together;
mod paged_query;
mod pcb_reload;
mod peer_identity;
mod peer_metric_series;
mod per_client_best;
mod policy;
mod policy_filtered_inventory;
mod private_vpn_histories;
mod ready_drain;
mod refresh;
mod refresh_snapshot;
mod replay;
mod restart_entry;
mod rfc_ls_mpls;
mod rib_series_reap;
mod rpki;
mod rs_control;
mod rs_control_model;
mod rtc;
mod rtc_change;
mod selection_deferral;
mod selection_deferral_backpressure;
mod selection_deferral_conditional_timer;
mod selection_deferral_denied_blackhole;
mod selection_deferral_dirty_rtbh;
mod selection_deferral_family_hold;
mod selection_deferral_mutations;
mod selection_deferral_oracle;
mod selection_deferral_orf_edges;
mod selection_deferral_recording;
mod selection_deferral_rtc_join;
mod selection_deferral_startup;
mod selection_deferral_startup_gate_edges;
mod selection_deferral_two_families;
mod selection_release_drain;
mod session_export_policy;
mod skip_empty_tables;
mod slice_timing;
pub(super) mod source_departure;
mod source_departure_alternates;
mod source_departure_markers;
mod srv6_own_vpn;
mod stalled_receiver_oracle;
mod stopped_evpn_refusals;
mod timer_cutoffs;
mod unicast;
mod unicast_prefix_peers;
mod update_groups;
mod update_groups_fault_corpus;
mod update_groups_oracle;
mod update_groups_recovery;
mod vpn;
mod vpn_best_feed;
mod vpn_explain;
mod vpn_flowspec;
mod vpn_group_histories;
mod work_scaling;

mod llgr_add_path_retention;

mod advertised_gauge_after_hold;
mod held_export_changes;

/// How the actor's primary channel is closed. `BeginClose` is admitted before
/// EOF, so the actor must process it and then exit.
#[derive(Clone, Copy, Debug)]
pub(in crate::manager) enum ShutdownSignal {
    ChannelClose,
    BeginClose,
}

pub(in crate::manager) struct ShutdownEnd {
    pub(in crate::manager) manager: RibManager,
    pub(in crate::manager) work: BTreeMap<&'static str, usize>,
}

/// Poll the real actor by hand with a fresh primary channel. Setup done by the
/// caller is not counted; `work` is the slice-timing delta from the first poll.
/// A job that never yields fails the poll cap instead of hanging the test.
pub(in crate::manager) fn run_shutdown(
    mut manager: RibManager,
    signal: ShutdownSignal,
    prelude: Vec<RibUpdate>,
) -> ShutdownEnd {
    use std::future::Future;
    use std::task::{Context, Poll, Waker};

    const MAX_TURNS: usize = 200_000;
    let (tx, rx) = mpsc::channel(prelude.len() + 2);
    manager.rx = rx;
    manager.flush_poll_budget = crate::manager::FLUSH_POLL_BUDGET;
    for update in prelude {
        tx.try_send(update).unwrap();
    }
    let mut close = matches!(signal, ShutdownSignal::BeginClose).then(|| {
        let (reply, done) = oneshot::channel();
        tx.try_send(RibUpdate::BeginClose { reply }).unwrap();
        done
    });
    let before = crate::manager::slice_timing::group_work();
    drop(tx);
    let mut actor = std::pin::pin!(manager.run_actor());
    let mut context = Context::from_waker(Waker::noop());
    for _ in 1..=MAX_TURNS {
        if let Poll::Ready(manager) = actor.as_mut().poll(&mut context) {
            if let Some(done) = &mut close {
                done.try_recv().expect("close turn acknowledged before EOF");
            }
            let work = crate::manager::slice_timing::group_work()
                .into_iter()
                .map(|(stage, count)| {
                    (
                        stage,
                        count - before.get(stage).copied().unwrap_or_default(),
                    )
                })
                .collect();
            return ShutdownEnd { manager, work };
        }
    }
    panic!("the actor did not finish within {MAX_TURNS} polls");
}
mod add_path_sources;
mod held_change_beside_owed_table;
mod one_row_pages;
mod orr_and_held_first_table;
mod own_policy_first_table;
mod private_reload;
mod rearmed_hold_histories;
mod resend_at_release_end;
mod slow_mark_own_table;
mod stale_refusals;
