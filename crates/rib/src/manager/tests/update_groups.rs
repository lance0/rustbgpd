//! Shadow-mode update-group fingerprint registry (slice 1): membership
//! labels, gauges, ungrouped reasons, and — the risk-3 property — key
//! stability under a content-identical export-policy reinstall.

use crate::PeerId;
use crate::test_support::peer_v4;
use std::any::Any;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use rustbgpd_policy::{
    NeighborSetMatch, Policy, PolicyAction, PolicyChain, PolicyStatement, RouteModifications,
};

use super::*;

mod departure_history;
mod grouped_first_page_totals;
mod grouped_fleet_hold;
mod held_policy;
mod registry_history;
mod registry_oracle;
mod registry_work;
mod reserved_refusals;
#[path = "update_groups_harness.rs"]
mod update_groups_harness;
use crate::attr_set::AttrSet;
use crate::manager::distribution::OutboundCommitBatch;
use update_groups_harness::{
    RunningManager, await_dirty_resync, spawn_running_manager, spawn_running_manager_with_roster,
};

#[test]
fn policy_transition_production_slice_boundaries_are_exact() {
    let budget = super::super::POLICY_TRANSITION_PRODUCTION_ROUTE_SLICE;
    let slice_ends = |len| {
        let mut cursor = 0;
        let mut ends = Vec::new();
        while cursor < len {
            cursor = super::super::policy_transition_slice_end(cursor, len, budget);
            ends.push(cursor);
        }
        ends
    };

    assert_eq!(budget, 1_024);
    assert_eq!(slice_ends(0), Vec::<usize>::new());
    assert_eq!(slice_ends(1_023), vec![1_023]);
    assert_eq!(slice_ends(1_024), vec![1_024]);
    assert_eq!(slice_ends(1_025), vec![1_024, 1_025]);
    assert_eq!(slice_ends(2_049), vec![1_024, 2_048, 2_049]);
}

pub(super) struct CohortExactEncoder {
    pub(super) owner: u64,
    pub(super) profile: u64,
    pub(super) max_len: usize,
    pub(super) generation: AtomicUsize,
    pub(super) advance_generation: bool,
    pub(super) probes: Arc<AtomicUsize>,
    pub(super) reuses: Arc<AtomicUsize>,
}

struct CohortExactSnapshot {
    owner: u64,
    profile: u64,
    max_len: usize,
    generation: u64,
    probes: Arc<AtomicUsize>,
    reuses: Arc<AtomicUsize>,
}

impl crate::update::ExactExportSnapshot for CohortExactSnapshot {
    fn owner_id(&self) -> u64 {
        self.owner
    }

    fn generation(&self) -> u64 {
        self.generation
    }

    fn probe_announcement(
        &self,
        candidate: crate::update::ExactExportCandidate<'_>,
    ) -> Result<crate::update::ExactExportResult, crate::update::ExactExportError> {
        self.probes.fetch_add(1, Ordering::Relaxed);
        let encoded_len = match candidate {
            crate::update::ExactExportCandidate::Unicast { route, .. }
                if route.attributes.iter().any(|attribute| {
                    matches!(attribute, PathAttribute::Communities(values) if values.contains(&0xFDE8_0002))
                }) =>
            {
                match route.prefix {
                    Prefix::V4(prefix) if prefix.addr.octets()[2].is_multiple_of(2) => 256,
                    _ => 192,
                }
            }
            _ => 64,
        };
        if encoded_len > self.max_len {
            Err(crate::update::ExactExportError::new(
                crate::update::ExactExportErrorCode::MessageTooLong,
                "synthetic cohort ceiling",
            ))
        } else {
            Ok(crate::update::ExactExportResult {
                encoded_len,
                max_len: self.max_len,
                generation: self.generation,
            })
        }
    }

    fn reuse_successful_probes(
        &self,
        source: &dyn crate::update::ExactExportSnapshot,
        encoded_lengths: &[usize],
    ) -> Option<Vec<Result<crate::update::ExactExportResult, crate::update::ExactExportError>>>
    {
        let source = source.as_any().downcast_ref::<Self>()?;
        if source.profile != self.profile {
            return None;
        }
        self.reuses
            .fetch_add(encoded_lengths.len(), Ordering::Relaxed);
        Some(
            encoded_lengths
                .iter()
                .map(|&encoded_len| {
                    if encoded_len > self.max_len {
                        Err(crate::update::ExactExportError::new(
                            crate::update::ExactExportErrorCode::MessageTooLong,
                            "synthetic reused cohort ceiling",
                        ))
                    } else {
                        Ok(crate::update::ExactExportResult {
                            encoded_len,
                            max_len: self.max_len,
                            generation: self.generation,
                        })
                    }
                })
                .collect(),
        )
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl crate::update::ExactExportEncoder for CohortExactEncoder {
    fn owner_id(&self) -> u64 {
        self.owner
    }

    fn snapshot(&self) -> Arc<dyn crate::update::ExactExportSnapshot> {
        let generation = if self.advance_generation {
            u64::try_from(self.generation.fetch_add(1, Ordering::Relaxed) + 1).unwrap()
        } else {
            u64::try_from(self.generation.load(Ordering::Relaxed).max(1)).unwrap()
        };
        Arc::new(CohortExactSnapshot {
            owner: self.owner,
            profile: self.profile,
            max_len: self.max_len,
            generation,
            probes: Arc::clone(&self.probes),
            reuses: Arc::clone(&self.reuses),
        })
    }
}

struct IngestReadinessProbe {
    readiness_tx: mpsc::Sender<crate::update::RibReadinessQuery>,
    reply: Mutex<Option<oneshot::Receiver<Result<usize, crate::update::RibReadinessError>>>>,
    probes: AtomicUsize,
    answered_before_later_probe: AtomicBool,
}

struct IngestReadinessEncoder {
    owner: u64,
    probe: Arc<IngestReadinessProbe>,
}

struct IngestReadinessSnapshot {
    owner: u64,
    probe: Arc<IngestReadinessProbe>,
}

impl crate::update::ExactExportSnapshot for IngestReadinessSnapshot {
    fn owner_id(&self) -> u64 {
        self.owner
    }

    fn generation(&self) -> u64 {
        1
    }

    fn probe_announcement(
        &self,
        _candidate: crate::update::ExactExportCandidate<'_>,
    ) -> Result<crate::update::ExactExportResult, crate::update::ExactExportError> {
        let probe_index = self.probe.probes.fetch_add(1, Ordering::Relaxed);
        let mut reply = self.probe.reply.lock().unwrap();
        if probe_index == 0 {
            let (reply_tx, reply_rx) = oneshot::channel();
            self.probe
                .readiness_tx
                .try_send(crate::update::RibReadinessQuery::LocRibCount {
                    reply: reply_tx,
                    enqueued: std::time::Instant::now(),
                })
                .unwrap();
            *reply = Some(reply_rx);
        } else if let Some(reply) = reply.as_mut()
            && matches!(reply.try_recv(), Ok(Ok(1)))
        {
            self.probe
                .answered_before_later_probe
                .store(true, Ordering::Relaxed);
        }
        Ok(crate::update::ExactExportResult {
            encoded_len: 64,
            max_len: 4_096,
            generation: 1,
        })
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl crate::update::ExactExportEncoder for IngestReadinessEncoder {
    fn owner_id(&self) -> u64 {
        self.owner
    }

    fn snapshot(&self) -> Arc<dyn crate::update::ExactExportSnapshot> {
        Arc::new(IngestReadinessSnapshot {
            owner: self.owner,
            probe: Arc::clone(&self.probe),
        })
    }
}

/// Load-bearing regression: deleting the ingest-only readiness drain from the
/// outbound peer boundary leaves the query queued when the second real
/// exact-export probe runs, so `answered_before_later_probe` stays false and
/// this test goes red.
#[tokio::test(start_paused = true)]
async fn ordinary_ingest_services_readiness_mid_mixed_fanout() {
    assert_mixed_fanout_readiness(false).await;
}

/// The same fanout after a selection release: the release turn serves the
/// grouped peers from one shared probe, and the peer-context peers hold the
/// family in their own Adj-RIB-Out, so the resync ticks after it probe them
/// one at a time. Readiness is answered between those probes too.
#[tokio::test(start_paused = true)]
async fn selection_release_drain_services_readiness_between_private_receivers() {
    assert_mixed_fanout_readiness(true).await;
}

#[expect(
    clippy::too_many_lines,
    reason = "the shared fixture compares ingest and gated release through the same mixed peer fanout"
)]
async fn assert_mixed_fanout_readiness(selection_release: bool) {
    const GROUPED_PEERS: usize = 4;
    const FALLBACK_PEERS: usize = 2;
    let (_tx, rx) = mpsc::channel(1);
    let (query_tx, query_rx) = mpsc::channel(1);
    let (readiness_tx, readiness_rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, query_rx, None, None, BgpMetrics::new())
        .with_readiness_queries(readiness_rx);
    if selection_release {
        manager = manager.with_selection_deferral(crate::SelectionDeferralConfig {
            timeout: std::time::Duration::from_secs(1),
            waiters: vec![crate::SelectionDeferralWaiterConfig {
                peer: PeerId::from_addr("192.0.2.51".parse().unwrap()).into(),
                families: ipv4_sendable(),
            }],
        });
        super::arm_selection_waiter(
            &mut manager,
            PeerId::from_addr("192.0.2.51".parse().unwrap()),
            &ipv4_sendable(),
        );
        manager.flush_poll_budget = std::time::Duration::ZERO;
    }
    let (general_reply, mut general_response) = oneshot::channel();
    query_tx
        .try_send(RibUpdate::QueryLocRibCount {
            reply: general_reply,
        })
        .unwrap();
    let probe = Arc::new(IngestReadinessProbe {
        readiness_tx,
        reply: Mutex::new(None),
        probes: AtomicUsize::new(0),
        answered_before_later_probe: AtomicBool::new(false),
    });
    let grouped_probes = Arc::new(AtomicUsize::new(0));
    let grouped_reuses = Arc::new(AtomicUsize::new(0));
    let mut peers = Vec::new();
    let mut receivers = Vec::new();

    for index in 0..GROUPED_PEERS + FALLBACK_PEERS {
        let peer = peer_v4(Ipv4Addr::new(10, 51, 0, u8::try_from(index + 1).unwrap()));
        peers.push(peer);
        let encoder: Arc<dyn crate::update::ExactExportEncoder> = if index < GROUPED_PEERS {
            Arc::new(CohortExactEncoder {
                owner: u64::try_from(index + 1).unwrap(),
                profile: 51,
                max_len: 4_096,
                generation: AtomicUsize::new(0),
                advance_generation: false,
                probes: Arc::clone(&grouped_probes),
                reuses: Arc::clone(&grouped_reuses),
            })
        } else {
            Arc::new(IngestReadinessEncoder {
                owner: u64::try_from(index + 1).unwrap(),
                probe: Arc::clone(&probe),
            })
        };
        manager.handle_update(RibUpdate::SetPeerExportEncoder {
            peer,
            session_id: 0,
            encoder,
        });
        let (outbound_tx, mut outbound_rx) = mpsc::channel(8);
        manager.handle_update(RibUpdate::PeerUp {
            supersedes: None,
            peer,
            session_id: 0,
            peer_asn: 65_000,
            peer_router_id: Ipv4Addr::UNSPECIFIED,
            outbound_tx,
            export_policy: (index >= GROUPED_PEERS).then(peer_context_chain),
            sendable_families: ipv4_sendable(),
            is_ebgp: false,
            route_reflector_client: false,
            sole_neighbor: false,
            orr_vantage: None,
            per_client_best: false,
            interpret_rfc1997: true,
            add_path_send_families: vec![],
            negotiated_orf_recv: vec![],
            negotiated_llgr_families: vec![],
        });
        if selection_release {
            assert!(outbound_rx.try_recv().map(delivered).is_err());
        } else {
            assert_eq!(
                outbound_rx.try_recv().map(delivered).unwrap().end_of_rib,
                ipv4_sendable()
            );
        }
        receivers.push(outbound_rx);
    }

    assert!(peers[..GROUPED_PEERS].iter().all(|peer| {
        manager
            .grouped_member_of(PeerId::from_addr((*peer).addr()))
            .is_some()
    }));
    assert!(peers[GROUPED_PEERS..].iter().all(|peer| matches!(
        manager.update_groups.membership(PeerId::from_addr((*peer).addr())),
        Some(crate::manager::update_groups::GroupMembership::PolicyPeerContext)
    )));

    let source_v4 = Ipv4Addr::new(192, 0, 2, 51);
    let source = peer_v4(source_v4);
    manager.handle_update(registering_peer_up(source, 0));
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: source,
        session_id: 0,
        announced: vec![crate::test_support::make_route(
            Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24),
            source_v4,
        )],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    while manager.process_next_route_chunk() {}
    if selection_release {
        assert_eq!(manager.loc_rib.len(), 0);
        assert_eq!(probe.probes.load(Ordering::Relaxed), 0);
        tokio::time::advance(std::time::Duration::from_secs(1)).await;
        manager.expire_selection_deferral();
        assert_eq!(manager.loc_rib.len(), 1);
        assert_eq!(
            probe.probes.load(Ordering::Relaxed),
            0,
            "the release turn probes no peer-context peer"
        );
        drain_resync_ticks(&mut manager);
    }

    assert_eq!(
        probe.probes.load(Ordering::Relaxed),
        FALLBACK_PEERS,
        "both peer-context fallback peers took a real exact-export probe"
    );
    assert_eq!(
        grouped_probes.load(Ordering::Relaxed),
        1,
        "the grouped peers shared one real exact-export probe"
    );
    assert_eq!(
        grouped_reuses.load(Ordering::Relaxed),
        GROUPED_PEERS - 1,
        "every later grouped peer reused the shared probe result"
    );
    assert!(
        probe.answered_before_later_probe.load(Ordering::Relaxed),
        "readiness reply must arrive after fanout starts and before a later peer is probed"
    );
    assert!(
        matches!(
            general_response.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ),
        "ordinary queries must remain fenced during the ingest fanout"
    );
    for receiver in &mut receivers {
        assert_eq!(
            receiver.try_recv().map(delivered).unwrap().announce.len(),
            1
        );
    }
}

/// A minimal deny-one-prefix statement (everything else unset).
pub(super) fn deny_statement(prefix: Ipv4Prefix) -> PolicyStatement {
    PolicyStatement {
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
    }
}

/// A chain denying one prefix — rebuilt fresh per call so two calls
/// yield content-equal but instance-distinct chains.
fn deny_chain(prefix: Ipv4Prefix) -> PolicyChain {
    PolicyChain::new(vec![Policy {
        entries: vec![deny_statement(prefix)],
        default_action: PolicyAction::Permit,
    }])
}

pub(super) fn community_chain(community: u32) -> PolicyChain {
    let mut statement = deny_statement(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0));
    statement.prefix = None;
    statement.action = PolicyAction::Permit;
    statement.modifications.communities_add.push(community);
    PolicyChain::new(vec![Policy {
        entries: vec![statement],
        default_action: PolicyAction::Deny,
    }])
}

/// A chain with a peer-set criterion (matches on peer ASN).
pub(super) fn peer_context_chain() -> PolicyChain {
    let mut statement = deny_statement(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8));
    statement.match_neighbor_set = Some(
        NeighborSetMatch {
            addresses: vec![],
            remote_asns: vec![65099],
            peer_groups: vec![],
        }
        .into(),
    );
    PolicyChain::new(vec![Policy {
        entries: vec![statement],
        default_action: PolicyAction::Permit,
    }])
}

/// `PeerUp` with update-group-relevant knobs; the rest defaulted.
struct PeerUpSpec {
    peer: PeerId,
    peer_asn: u32,
    export_policy: Option<PolicyChain>,
    is_ebgp: bool,
    route_reflector_client: bool,
    orr_vantage: Option<IpAddr>,
    per_client_best: bool,
    add_path_send_max: u32,
    negotiated_orf_recv: Vec<(Afi, Safi)>,
    negotiated_llgr_families: Vec<(Afi, Safi)>,
}

impl PeerUpSpec {
    fn ibgp(peer: PeerId) -> Self {
        Self {
            peer,
            peer_asn: 65000,
            export_policy: None,
            is_ebgp: false,
            route_reflector_client: false,
            orr_vantage: None,
            per_client_best: false,
            add_path_send_max: 0,
            negotiated_orf_recv: Vec::new(),
            negotiated_llgr_families: Vec::new(),
        }
    }

    fn ebgp(peer: PeerId) -> Self {
        Self {
            is_ebgp: true,
            ..Self::ibgp(peer)
        }
    }
}

/// Send the `PeerUp` and drain its initial-table End-of-RIB.
async fn peer_up(
    tx: &mpsc::Sender<RibUpdate>,
    spec: PeerUpSpec,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    peer_up_with_capacity(tx, spec, 64).await
}

async fn peer_up_with_capacity(
    tx: &mpsc::Sender<RibUpdate>,
    spec: PeerUpSpec,
    capacity: usize,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let (out_tx, mut out_rx) = mpsc::channel(capacity);
    let add_path_send_families = if spec.add_path_send_max > 0 {
        add_path_limits(ipv4_sendable(), spec.add_path_send_max)
    } else {
        vec![]
    };
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: spec.per_client_best,
        interpret_rfc1997: true,
        session_id: 0,
        peer: spec.peer,
        peer_asn: spec.peer_asn,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: out_tx,
        export_policy: spec.export_policy,
        sendable_families: ipv4_sendable(),
        is_ebgp: spec.is_ebgp,
        route_reflector_client: spec.route_reflector_client,
        sole_neighbor: false,
        orr_vantage: spec.orr_vantage,
        add_path_send_families,
        negotiated_orf_recv: spec.negotiated_orf_recv,
        negotiated_llgr_families: spec.negotiated_llgr_families,
    })
    .await
    .unwrap();
    drain_eor(&mut out_rx).await;
    out_rx
}

async fn peer_up_with_cohort_encoder(
    tx: &mpsc::Sender<RibUpdate>,
    spec: PeerUpSpec,
    encoder: Arc<dyn crate::update::ExactExportEncoder>,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    tx.send(RibUpdate::SetPeerExportEncoder {
        peer: spec.peer,
        session_id: 0,
        encoder,
    })
    .await
    .unwrap();
    peer_up(tx, spec).await
}

async fn query_update_group(tx: &mpsc::Sender<RibUpdate>, peer: PeerId) -> String {
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(RibUpdate::QueryPeerUpdateGroup {
        peer,
        reply: reply_tx,
    })
    .await
    .unwrap();
    reply_rx.await.unwrap()
}

#[derive(Debug, PartialEq, Eq)]
struct ExactUpdateSemantic {
    snapshot: Option<(u64, u64)>,
    payload: String,
}
fn exact_update_semantic(update: &OutboundRouteUpdate) -> ExactUpdateSemantic {
    let snapshot = update
        .exact_export_snapshot
        .as_ref()
        .map(|snapshot| (snapshot.owner_id(), snapshot.generation()));
    assert_eq!(update.announce.len(), update.next_hop_override.len());
    let (announce, next_hop_override): (Vec<_>, Vec<_>) = update
        .announce
        .iter()
        .zip(update.next_hop_override.iter())
        .filter(|(route, _)| update.announce_source_exclusion != Some(route.peer))
        .unzip();
    ExactUpdateSemantic {
        snapshot,
        payload: format!(
            "{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{}",
            Option::<IpAddr>::None,
            announce,
            update.unicast_withdrawals().copied().collect::<Vec<_>>(),
            update.end_of_rib,
            update.refresh_markers,
            next_hop_override,
            update.flowspec_announce,
            update.flowspec_withdraw,
            update.evpn_announce,
            update.evpn_withdraw,
            update.bgpls_announce,
            update.bgpls_withdraw,
            update.vpn_announce,
            update.vpn_withdraw,
            update.labeled_announce,
            update.labeled_withdraw,
            update.rtc_announce,
            update.rtc_withdraw,
            update.otc_blocked,
            update.request_refresh_all_negotiated,
        ),
    }
}
#[derive(Debug, PartialEq, Eq)]
struct ExactPrecommitState {
    updates: [ExactUpdateSemantic; 2],
    overlays: [HashSet<ExactExportKey>; 2],
    advertised: [Vec<String>; 2],
    groups: [Option<usize>; 2],
}

fn register_direct_exact_peer(
    manager: &mut RibManager,
    peer: PeerId,
    encoder: Arc<dyn crate::update::ExactExportEncoder>,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    manager.handle_update(RibUpdate::SetPeerExportEncoder {
        peer,
        session_id: 0,
        encoder,
    });
    let (outbound_tx, mut outbound_rx) = mpsc::channel(8);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        peer,
        session_id: 0,
        peer_asn: 65_000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx,
        export_policy: None,
        sendable_families: ipv4_sendable(),
        is_ebgp: false,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: vec![],
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    });
    let eor = outbound_rx.try_recv().map(delivered).unwrap();
    assert_eq!(eor.end_of_rib, ipv4_sendable());
    outbound_rx
}

fn register_direct_peer(
    manager: &mut RibManager,
    peer: PeerId,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    register_direct_peer_with_families(manager, peer, ipv4_sendable())
}

fn register_direct_peer_with_families(
    manager: &mut RibManager,
    peer: PeerId,
    sendable_families: Vec<(Afi, Safi)>,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    register_direct_peer_session(manager, peer, sendable_families, 0)
}

fn register_direct_peer_session(
    manager: &mut RibManager,
    peer: PeerId,
    sendable_families: Vec<(Afi, Safi)>,
    session_id: u64,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let (outbound_tx, outbound_rx) = mpsc::channel(8);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        peer,
        session_id,
        peer_asn: 65_000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx,
        export_policy: None,
        sendable_families,
        is_ebgp: false,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: vec![],
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    });
    outbound_rx
}

fn distribute_direct_routes(
    manager: &mut RibManager,
    source: Ipv4Addr,
    prefixes: impl IntoIterator<Item = Ipv4Prefix>,
) {
    register_test_peer(manager, peer_v4(source), 0);

    manager.handle_update(RibUpdate::RoutesReceived {
        peer: peer_v4(source),
        session_id: 0,
        announced: prefixes
            .into_iter()
            .map(|prefix| crate::test_support::make_route(prefix, source))
            .collect(),
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    while manager.process_next_route_chunk() {}
}

fn distribute_direct_route(manager: &mut RibManager, source: Ipv4Addr, prefix: Ipv4Prefix) {
    distribute_direct_routes(manager, source, [prefix]);
}

/// `ComparePolicy` takes its baseline from the per-peer chain, so a grouped
/// member answers exactly like an ungrouped peer installed with the same
/// chain; a peer without an outbound registration has no baseline.
#[test]
fn installed_export_chain_query_ignores_update_grouping() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let chain = || {
        PolicyChain::new(vec![Policy {
            entries: vec![deny_statement(Ipv4Prefix::new(
                Ipv4Addr::new(10, 0, 0, 0),
                8,
            ))],
            default_action: PolicyAction::Permit,
        }])
    };
    let grouped = [
        IpAddr::V4(Ipv4Addr::new(10, 63, 9, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 63, 9, 2)),
    ];
    let ungrouped = peer_v4(Ipv4Addr::new(10, 63, 9, 3));
    let mut receivers = Vec::new();
    // Add-Path send disqualifies a peer from update-group sharing.
    for (peer, add_path_send_max) in [(grouped[0], 0), (grouped[1], 0), (ungrouped.addr(), 2)] {
        let (outbound_tx, outbound_rx) = mpsc::channel(8);
        manager.handle_update(RibUpdate::PeerUp {
            supersedes: None,
            peer: PeerId::from_addr(peer),
            session_id: 0,
            peer_asn: 65_000,
            peer_router_id: Ipv4Addr::UNSPECIFIED,
            outbound_tx,
            export_policy: Some(chain()),
            sendable_families: ipv4_sendable(),
            is_ebgp: false,
            route_reflector_client: false,
            sole_neighbor: false,
            orr_vantage: None,
            per_client_best: false,
            interpret_rfc1997: true,
            add_path_send_families: if add_path_send_max == 0 {
                vec![]
            } else {
                add_path_limits(ipv4_sendable(), add_path_send_max)
            },
            negotiated_orf_recv: vec![],
            negotiated_llgr_families: vec![],
        });
        receivers.push(outbound_rx);
    }
    assert!(grouped.iter().all(|peer| {
        manager
            .grouped_member_of(PeerId::from_addr(*peer))
            .is_some()
    }));
    assert!(manager.grouped_member_of(ungrouped).is_none());

    let mut query = |peer| {
        let (reply, mut answer) = oneshot::channel();
        manager.handle_update(RibUpdate::QueryInstalledExportChain { peer, reply });
        answer.try_recv().unwrap()
    };
    let expected = chain().compiled().clone();
    for peer in [grouped[0], grouped[1], ungrouped.addr()] {
        let installed = query(PeerId::from_addr(peer)).expect("registered peer has a baseline");
        assert_eq!(installed.chain.as_deref(), Some(&expected), "{peer}");
    }
    assert!(query(peer_v4(Ipv4Addr::new(10, 63, 9, 4))).is_none());
}

#[test]
fn distribution_clones_metrics_once_per_pass() {
    const PEERS: usize = 4;

    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let mut outbound = Vec::with_capacity(PEERS);
    for index in 0..PEERS {
        let host = u8::try_from(index + 1).expect("four peers fit in an IPv4 host octet");
        let peer = peer_v4(Ipv4Addr::new(10, 63, 2, host));
        let mut receiver = register_direct_peer(&mut manager, peer);
        assert_eq!(
            receiver.try_recv().map(delivered).unwrap().end_of_rib,
            ipv4_sendable()
        );
        assert!(manager.grouped_member_of(peer).is_some());
        outbound.push(receiver);
    }

    manager.adj_rib_out_commit_stats = AdjRibOutCommitStats::default();
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 116, 0), 24);
    distribute_direct_route(&mut manager, Ipv4Addr::new(192, 0, 2, 6), prefix);

    // Load-bearing proof: moving the production clone back inside the peer
    // loop makes this read four and fails the assertion.
    assert_eq!(manager.adj_rib_out_commit_stats.metrics_handle_clones, 1);
    assert_eq!(manager.adj_rib_out_commit_stats.successful_commits, PEERS);
    assert_eq!(manager.adj_rib_out_commit_stats.successful_enqueues, PEERS);
    for receiver in &mut outbound {
        let update = receiver.try_recv().map(delivered).unwrap();
        assert_eq!(update.announce.len(), 1);
        assert_eq!(update.announce[0].prefix, Prefix::V4(prefix));
        assert!(matches!(
            receiver.try_recv().map(delivered),
            Err(mpsc::error::TryRecvError::Empty)
        ));
    }
}

/// What a chain's statements read is worked out when the chain is compiled.
/// Sending more routes to a group asks again for each route, but must not
/// walk the statements again.
#[test]
fn distribution_walks_no_policy_statements_per_route() {
    let walks = |routes: u8| {
        let (_tx, rx) = mpsc::channel(1);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        let peers = [1, 2].map(|host| peer_v4(Ipv4Addr::new(10, 63, 2, host)));
        let mut outbound = peers.map(|peer| {
            let (outbound_tx, outbound_rx) = mpsc::channel(8);
            manager.handle_update(RibUpdate::PeerUp {
                supersedes: None,
                peer,
                session_id: 0,
                peer_asn: 65_000,
                peer_router_id: Ipv4Addr::UNSPECIFIED,
                outbound_tx,
                export_policy: Some(deny_chain(Ipv4Prefix::new(
                    Ipv4Addr::new(198, 18, 0, 0),
                    24,
                ))),
                sendable_families: ipv4_sendable(),
                is_ebgp: false,
                route_reflector_client: false,
                sole_neighbor: false,
                orr_vantage: None,
                per_client_best: false,
                interpret_rfc1997: true,
                add_path_send_families: vec![],
                negotiated_orf_recv: vec![],
                negotiated_llgr_families: vec![],
            });
            outbound_rx
        });
        assert!(
            peers
                .iter()
                .all(|&peer| manager.grouped_member_of(peer).is_some())
        );
        let before = rustbgpd_policy::ir::CHAIN_READ_WALKS.get();
        distribute_direct_routes(
            &mut manager,
            Ipv4Addr::new(192, 0, 2, 6),
            (0..routes).map(|index| Ipv4Prefix::new(Ipv4Addr::new(203, 0, index, 0), 24)),
        );
        let walks = rustbgpd_policy::ir::CHAIN_READ_WALKS.get() - before;
        for receiver in &mut outbound {
            let mut announced = 0;
            while let Ok(update) = receiver.try_recv().map(delivered) {
                announced += update.announce.len();
            }
            assert_eq!(announced, usize::from(routes));
        }
        walks
    };
    assert_eq!([walks(8), walks(32)], [0, 0]);
}

/// A plain route-server-shaped group whose members are also route sources
/// must keep the ordinary delta on the shared fanout path. Split horizon is
/// represented by transport-side source exclusion, so one announce `Arc`,
/// one encode cell, and one exact batch serve the whole cohort.
#[test]
fn grouped_source_exceptions_share_payload_and_exact_proof() {
    const PEERS: usize = 4;
    const ROUTES: usize = 3;

    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let probes = Arc::new(AtomicUsize::new(0));
    let reuses = Arc::new(AtomicUsize::new(0));
    let peers: Vec<_> = (0..PEERS)
        .map(|index| IpAddr::V4(Ipv4Addr::new(10, 63, 3, u8::try_from(index + 1).unwrap())))
        .collect();
    let mut receivers = Vec::new();
    for (index, &peer) in peers.iter().enumerate() {
        receivers.push(register_direct_exact_peer(
            &mut manager,
            PeerId::from_addr(peer),
            Arc::new(CohortExactEncoder {
                owner: u64::try_from(index + 1).unwrap(),
                profile: 63,
                max_len: 4_096,
                generation: AtomicUsize::new(0),
                advance_generation: false,
                probes: Arc::clone(&probes),
                reuses: Arc::clone(&reuses),
            }),
        ));
        assert!(manager.grouped_member_of(PeerId::from_addr(peer)).is_some());
    }

    manager.adj_rib_out_commit_stats = AdjRibOutCommitStats::default();
    let IpAddr::V4(source) = peers[0] else {
        unreachable!()
    };
    let prefixes: Vec<_> = (0..ROUTES)
        .map(|index| {
            Ipv4Prefix::new(
                Ipv4Addr::new(203, 0, u8::try_from(120 + index).unwrap(), 0),
                24,
            )
        })
        .collect();
    distribute_direct_routes(&mut manager, source, prefixes);

    let mut announces = Vec::new();
    let mut encode_cells = Vec::new();
    for (member, receiver) in peers.iter().zip(&mut receivers) {
        if *member == peers[0] {
            assert!(
                receiver.try_recv().map(delivered).is_err(),
                "an all-own-source payload remains a no-op for its source"
            );
            continue;
        }
        let update = receiver.try_recv().map(delivered).unwrap();
        assert_eq!(update.announce.len(), ROUTES);
        assert_eq!(update.announce_source_exclusion, None);
        assert_eq!(
            update
                .announce
                .iter()
                .filter(|route| update.announce_source_exclusion != Some(route.peer))
                .count(),
            ROUTES,
            "source exclusion must preserve the historical per-member wire view"
        );
        announces.push(update.announce.clone());
        encode_cells.push(update.shared_group_encode.clone().unwrap());
        assert!(receiver.try_recv().map(delivered).is_err());
    }
    assert!(
        announces
            .iter()
            .all(|announce| Arc::ptr_eq(announce, &announces[0]))
    );
    assert!(
        encode_cells
            .iter()
            .all(|cell| Arc::ptr_eq(cell, &encode_cells[0]))
    );
    assert_eq!(probes.load(Ordering::Relaxed), ROUTES);
    assert_eq!(announces.len(), PEERS - 1);
    assert_eq!(reuses.load(Ordering::Relaxed), PEERS - 2);
    assert_eq!(manager.adj_rib_out_commit_stats.exact_probe_batches, 1);
    assert_eq!(
        manager.adj_rib_out_commit_stats.exact_probe_candidates,
        ROUTES
    );
    assert_eq!(
        manager.adj_rib_out_commit_stats.exact_probe_cache_reuses,
        ROUTES * (PEERS - 2)
    );
}

#[test]
fn source_excluded_exact_failure_never_enters_the_peer_overlay() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer = peer_v4(Ipv4Addr::new(10, 63, 4, 1));
    let probes = Arc::new(AtomicUsize::new(0));
    manager.handle_update(RibUpdate::SetPeerExportContext {
        peer,
        session_id: 0,
        local_role: Some(rustbgpd_wire::BgpRole::Customer),
    });
    let mut outbound = register_direct_exact_peer(
        &mut manager,
        peer,
        Arc::new(CohortExactEncoder {
            owner: 1,
            profile: 64,
            max_len: 128,
            generation: AtomicUsize::new(0),
            advance_generation: false,
            probes: Arc::clone(&probes),
            reuses: Arc::new(AtomicUsize::new(0)),
        }),
    );

    let IpAddr::V4(peer_source) = peer.addr() else {
        unreachable!()
    };
    let own_prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 120, 0), 24);
    let mut own_route = crate::test_support::make_route(own_prefix, peer_source);
    AttrSet::edit(&mut own_route.attributes, |attrs| {
        attrs.extend([
            PathAttribute::Communities(vec![0xFDE8_0002]),
            PathAttribute::OnlyToCustomer(64_512),
        ]);
    });
    let other_route = crate::test_support::make_route(
        Ipv4Prefix::new(Ipv4Addr::new(203, 0, 121, 0), 24),
        Ipv4Addr::new(192, 0, 2, 64),
    );
    let mut batch = OutboundCommitBatch::with_unicast(
        vec![own_route.clone(), other_route.clone()].into(),
        vec![None, None].into(),
    );
    batch.announce_source_exclusion = Some(peer);
    batch.shared_group_encode = Some(Arc::new(crate::update::SharedGroupEncode::default()));

    assert!(
        manager
            .try_send_and_commit_outbound_update_with_group_prior(
                peer,
                batch,
                crate::fast_hash::FastSet::default(),
                None,
            )
            .is_ok()
    );
    let update = outbound.try_recv().map(delivered).unwrap();
    assert_eq!(update.announce_source_exclusion, Some(peer));
    assert_eq!(update.announce.len(), 2);
    assert_eq!(update.announce[0].prefix, own_route.prefix);
    assert_eq!(update.announce[0].peer, own_route.peer);
    assert_eq!(update.announce[1].prefix, other_route.prefix);
    assert_eq!(update.announce[1].peer, other_route.peer);
    assert_eq!(update.unicast_withdrawals().count(), 0);
    assert!(
        update.shared_group_encode.is_none(),
        "a member-specific exact fallback cannot retain shared encoded bytes"
    );
    assert_eq!(probes.load(Ordering::Relaxed), 2);
    assert!(
        !manager.peer_unexportable.contains_key(&peer),
        "the rejected own-source route is absent from this peer's wire view"
    );
    assert!(!manager.peer_otc_blocked.contains_key(&peer));
    assert!(!manager.pending_otc_blocked.contains_key(&peer));
}

#[test]
fn nonblocking_roles_skip_otc_announcement_walks() {
    use rustbgpd_wire::BgpRole;

    for size in [8_u8, 32] {
        for private in [false, true] {
            for local_role in [
                Some(BgpRole::Customer),
                Some(BgpRole::Provider),
                Some(BgpRole::RouteServer),
                None,
            ] {
                let (_tx, rx) = mpsc::channel(1);
                let mut manager =
                    RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
                manager.test_force_ungrouped = private;
                let mut outputs = Vec::new();
                for host in 1..=size {
                    let peer = peer_v4(Ipv4Addr::new(10, 63, 2, host));
                    manager.handle_update(RibUpdate::SetPeerExportContext {
                        peer,
                        session_id: 0,
                        local_role,
                    });
                    let (tx, mut output) = mpsc::channel(2);
                    let mut up = super::update_groups_recovery::peer_up(peer, tx, None);
                    if let RibUpdate::PeerUp {
                        per_client_best,
                        is_ebgp,
                        ..
                    } = &mut up
                    {
                        *per_client_best = true;
                        *is_ebgp = true;
                    }
                    manager.handle_update(up);
                    assert_eq!(manager.grouped_member_of(peer).is_none(), private);
                    assert_eq!(output.try_recv().unwrap().end_of_rib, ipv4_sendable());
                    if !private && host == 1 {
                        manager.set_group_recovery_fallback(
                            peer,
                            crate::manager::update_groups::RecoveryFallbackCause::MissingProof,
                        );
                    }
                    outputs.push(output);
                }
                let counts = super::work_scaling::checkpoints_in(|| {
                    distribute_direct_routes(
                        &mut manager,
                        Ipv4Addr::new(192, 0, 2, 6),
                        (0..size).map(|i| Ipv4Prefix::new(Ipv4Addr::new(203, 0, i, 0), 24)),
                    );
                });
                for output in &mut outputs {
                    let sent = output.try_recv().map(delivered).unwrap();
                    assert_eq!(sent.announce.len(), usize::from(size));
                }
                let visits = |stage: &str| counts.get(stage).copied().unwrap_or_default();
                let expected = if local_role == Some(BgpRole::Customer) {
                    usize::from(size).pow(2)
                } else {
                    0
                };
                assert_eq!(visits("otc_commit"), expected, "{private} {local_role:?}");
                assert_eq!(visits("otc_capture"), if private { expected } else { 0 });
                assert_eq!(
                    visits("otc_fallback"),
                    if private {
                        0
                    } else {
                        expected / usize::from(size)
                    }
                );
            }
        }
    }
}

#[test]
fn distribution_skips_pristine_otc_prefix_visits() {
    const PEERS: usize = 4;
    const CHANGED: usize = 64;

    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let mut outbound = Vec::with_capacity(PEERS);
    for index in 0..PEERS {
        let host = u8::try_from(index + 1).expect("four peers fit in an IPv4 host octet");
        let peer = peer_v4(Ipv4Addr::new(10, 63, 2, host));
        let mut receiver = register_direct_peer(&mut manager, peer);
        assert_eq!(
            receiver.try_recv().map(delivered).unwrap().end_of_rib,
            ipv4_sendable()
        );
        assert!(manager.grouped_member_of(peer).is_some());
        outbound.push(receiver);
    }

    manager.adj_rib_out_commit_stats = AdjRibOutCommitStats::default();
    let prefixes: Vec<_> = (0..CHANGED)
        .map(|index| {
            let octet = u8::try_from(index).expect("64 prefixes fit in one IPv4 octet");
            Ipv4Prefix::new(Ipv4Addr::new(203, 0, octet, 0), 24)
        })
        .collect();
    distribute_direct_routes(
        &mut manager,
        Ipv4Addr::new(192, 0, 2, 6),
        prefixes.iter().copied(),
    );

    // Load-bearing proof: moving the production clone back inside the peer
    // loop makes this read four and fails the assertion.
    assert_eq!(manager.adj_rib_out_commit_stats.metrics_handle_clones, 1);
    // Load-bearing proof: removing the production early return makes this
    // read CHANGED * PEERS and fails the assertion.
    assert_eq!(
        manager.adj_rib_out_commit_stats.otc_reconcile_prefix_visits,
        0
    );
    assert!(manager.peer_otc_blocked.is_empty());
    assert!(manager.pending_otc_blocked.is_empty());
    assert_eq!(manager.adj_rib_out_commit_stats.successful_commits, PEERS);
    assert_eq!(manager.adj_rib_out_commit_stats.successful_enqueues, PEERS);
    for receiver in &mut outbound {
        let update = receiver.try_recv().map(delivered).unwrap();
        assert_eq!(update.announce.len(), CHANGED);
        assert_eq!(
            update
                .announce
                .iter()
                .map(|route| route.prefix)
                .collect::<HashSet<_>>(),
            prefixes
                .iter()
                .copied()
                .map(Prefix::V4)
                .collect::<HashSet<_>>()
        );
        assert!(matches!(
            receiver.try_recv().map(delivered),
            Err(mpsc::error::TryRecvError::Empty)
        ));
    }
}

/// Clean grouped fanout without next-hop actions must not scan each member's
/// batch for action suppression; a group with actions still does.
#[test]
fn clean_grouped_fanout_without_actions_skips_action_suppression_scan() {
    use crate::manager::distribution::ACTION_SUPPRESSION_SCANS;
    const PEERS: usize = 4;
    let scans = || ACTION_SUPPRESSION_SCANS.with(std::cell::Cell::get);
    let mut next_hop_self = deny_statement(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0));
    next_hop_self.prefix = None;
    next_hop_self.action = PolicyAction::Permit;
    next_hop_self.modifications.set_next_hop = Some(rustbgpd_policy::NextHopAction::Self_);
    let next_hop_self = PolicyChain::new(vec![Policy {
        entries: vec![next_hop_self],
        default_action: PolicyAction::Deny,
    }]);
    for (policy, expect_scans) in [(None, false), (Some(next_hop_self), true)] {
        let (_tx, rx) = mpsc::channel(1);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        let mut outbound = Vec::with_capacity(PEERS);
        for host in 1..=PEERS {
            let host = u8::try_from(host).expect("four peers fit in an IPv4 host octet");
            let peer = peer_v4(Ipv4Addr::new(10, 63, 4, host));
            let mut receiver = register_direct_peer_with_policy(&mut manager, peer, policy.clone());
            assert_eq!(
                receiver.try_recv().map(delivered).unwrap().end_of_rib,
                ipv4_sendable()
            );
            assert!(manager.grouped_member_of(peer).is_some());
            outbound.push(receiver);
        }
        let source = Ipv4Addr::new(192, 0, 2, 6);
        let prefix = |octet| Ipv4Prefix::new(Ipv4Addr::new(203, 0, octet, 0), 24);
        distribute_direct_routes(&mut manager, source, (0..64).map(prefix));
        let before = scans();
        distribute_direct_routes(&mut manager, source, (64..128).map(prefix));
        for receiver in &mut outbound {
            assert_eq!(
                receiver.try_recv().map(delivered).unwrap().announce.len(),
                64
            );
            assert_eq!(
                receiver.try_recv().map(delivered).unwrap().announce.len(),
                64
            );
        }
        // Load-bearing proof: removing the O(1) gate in
        // `suppress_equivalent_unicast_actions` makes the action-free group
        // count one scan per member and fails this assertion.
        assert_eq!(
            scans() > before,
            expect_scans,
            "action suppression scans: {}",
            scans() - before
        );
    }
}

#[test]
fn otc_reconcile_non_pristine_state_uses_prefix_loop_and_clears_exactly() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer = peer_v4(Ipv4Addr::new(10, 63, 3, 1));
    let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24));
    let route = crate::test_support::make_route(
        Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24),
        Ipv4Addr::new(192, 0, 2, 7),
    );
    let identity = (route.prefix, route.path_id);
    let affected = HashSet::from([prefix]);

    manager.reconcile_peer_otc_blocked(peer, &affected, vec![route.clone()]);

    assert_eq!(
        manager.adj_rib_out_commit_stats.otc_reconcile_prefix_visits,
        1
    );
    assert_eq!(
        manager.peer_otc_blocked[&peer][&prefix],
        HashSet::from([route.path_id])
    );
    let pending = &manager.pending_otc_blocked[&peer][&identity];
    assert_eq!(pending.prefix, route.prefix);
    assert_eq!(pending.path_id, route.path_id);
    assert_eq!(pending.next_hop, route.next_hop);

    manager.reconcile_peer_otc_blocked(peer, &affected, vec![]);

    assert_eq!(
        manager.adj_rib_out_commit_stats.otc_reconcile_prefix_visits,
        2
    );
    assert!(!manager.peer_otc_blocked.contains_key(&peer));
    assert!(!manager.pending_otc_blocked.contains_key(&peer));
}

#[test]
fn grouped_peer_private_unicast_stays_unallocated_during_distribution() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer = peer_v4(Ipv4Addr::new(10, 63, 1, 1));
    let mut outbound = register_direct_peer(&mut manager, peer);
    assert_eq!(
        outbound.try_recv().map(delivered).unwrap().end_of_rib,
        ipv4_sendable()
    );
    assert!(manager.grouped_member_of(peer).is_some());

    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    distribute_direct_route(&mut manager, Ipv4Addr::new(192, 0, 2, 1), prefix);

    let update = outbound.try_recv().map(delivered).unwrap();
    assert_eq!(update.announce.len(), 1);
    assert_eq!(update.announce[0].prefix, Prefix::V4(prefix));
    assert_eq!(manager.grouped_advertised_routes(peer).unwrap().len(), 1);
    let private = manager
        .adj_ribs_out
        .get(&peer)
        .expect("private family state");
    assert_eq!(private.len(), 0);
    assert_eq!(private.bench_route_capacity(), 0);
}

#[test]
fn grouped_late_join_private_unicast_stays_unallocated_during_initial_dump() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 114, 0), 24);
    distribute_direct_route(&mut manager, Ipv4Addr::new(192, 0, 2, 2), prefix);

    let peer = peer_v4(Ipv4Addr::new(10, 63, 1, 2));
    let mut outbound = register_direct_peer(&mut manager, peer);
    let dump = outbound.try_recv().map(delivered).unwrap();
    assert_eq!(dump.announce.len(), 1);
    assert_eq!(dump.announce[0].prefix, Prefix::V4(prefix));
    assert_eq!(
        outbound.try_recv().map(delivered).unwrap().end_of_rib,
        ipv4_sendable()
    );
    assert!(manager.grouped_member_of(peer).is_some());
    assert_eq!(manager.grouped_advertised_routes(peer).unwrap().len(), 1);
    let private = manager
        .adj_ribs_out
        .get(&peer)
        .expect("private family state");
    assert_eq!(private.len(), 0);
    assert_eq!(private.bench_route_capacity(), 0);
}

#[test]
fn grouped_join_replay_reserves_only_retained_entries() {
    const ROUTES: u8 = 64;
    const RS_ASN: u32 = 64_999;
    const PEER_ASN: u32 = 65_000;

    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer = peer_v4(Ipv4Addr::new(10, 63, 1, 5));
    let mut outbound = register_direct_peer(&mut manager, peer);
    assert_eq!(
        outbound.try_recv().map(delivered).unwrap().end_of_rib,
        ipv4_sendable()
    );

    // Every route but the first carries the RFC 7947 target-specific
    // "do not announce to PEER" community, so route-server control keeps
    // one entry of a full group table.
    let source = Ipv4Addr::new(192, 0, 2, 6);
    let kept = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 0, 0), 24);
    let announced = (0..ROUTES)
        .map(|octet| {
            let prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, octet, 0), 24);
            let mut route = crate::test_support::make_route(prefix, source);
            if prefix != kept {
                AttrSet::edit(&mut route.attributes, |attrs| {
                    attrs.push(PathAttribute::Communities(vec![PEER_ASN]));
                });
            }
            route
        })
        .collect();

    register_test_peer(&mut manager, peer_v4(source), 0);
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: peer_v4(source),
        session_id: 0,
        announced,
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    while manager.process_next_route_chunk() {}

    let group = &manager.group_ribs[&manager.grouped_member_of(peer).unwrap()];
    assert_eq!(group.table.len(), usize::from(ROUTES));
    assert_eq!(
        manager.grouped_join_replay(group, peer, None, || {}).len(),
        usize::from(ROUTES)
    );

    let replay = manager.grouped_join_replay(group, peer, Some((RS_ASN, PEER_ASN)), || {});
    assert_eq!(replay.len(), 1);
    assert_eq!(replay[0].route.prefix, Prefix::V4(kept));
    assert!(
        replay.capacity() < usize::from(ROUTES),
        "filtered join reserved {} entries for 1 retained route",
        replay.capacity()
    );
}

#[test]
fn grouped_peer_non_unicast_first_delta_keeps_private_unicast_unallocated() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 115, 0), 24);
    distribute_direct_route(&mut manager, Ipv4Addr::new(192, 0, 2, 3), prefix);
    assert_eq!(manager.loc_rib.len(), 1);

    let peer = peer_v4(Ipv4Addr::new(10, 63, 1, 3));
    let mut outbound =
        register_direct_peer_with_families(&mut manager, peer, ipv4_flowspec_sendable());
    assert_eq!(
        outbound.try_recv().map(delivered).unwrap().end_of_rib,
        ipv4_flowspec_sendable()
    );
    assert!(manager.grouped_member_of(peer).is_some());

    let (reply_tx, _reply_rx) = oneshot::channel();
    manager.handle_inject_flowspec(make_flowspec_route(Ipv4Addr::new(192, 0, 2, 4)), reply_tx);

    let update = outbound.try_recv().map(delivered).unwrap();
    assert_eq!(update.flowspec_announce.len(), 1);
    let private = manager
        .adj_ribs_out
        .get(&peer)
        .expect("private non-unicast family state");
    assert_eq!(private.flowspec_len(), 1);
    assert_eq!(private.len(), 0);
    assert_eq!(private.bench_route_capacity(), 0);
}

/// Register an IPv4-sendable peer whose session withheld negotiated IPv6
/// unicast (`SetPeerWithheldFamilies` staged before `PeerUp`).
pub(super) fn register_withheld_v6_peer(
    manager: &mut RibManager,
    peer: PeerId,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    manager.handle_update(RibUpdate::SetPeerWithheldFamilies {
        peer,
        session_id: 0,
        families: vec![(
            (Afi::Ipv6, Safi::Unicast),
            crate::update::ExactExportErrorCode::MissingIpv6NextHop,
        )],
    });
    register_direct_peer(manager, peer)
}

/// Announce one IPv4 and one IPv6 route from `source`.
fn distribute_dual_stack_routes(
    manager: &mut RibManager,
    source: Ipv4Addr,
    v4: Ipv4Prefix,
    v6: Ipv6Prefix,
) {
    let mut v6_route = crate::test_support::make_route(v4, source);
    v6_route.prefix = Prefix::V6(v6);

    register_test_peer(manager, peer_v4(source), 0);
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: peer_v4(source),
        session_id: 0,
        announced: vec![crate::test_support::make_route(v4, source), v6_route],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    while manager.process_next_route_chunk() {}
}

/// A negotiated family the session withholds still gets an empty `EoR` at
/// registration, after the sendable dump, so a restarting peer need not
/// wait out its RFC 4724 §4.1 selection deferral for it. No IPv6 route is
/// sent and the sendable set is unchanged.
#[test]
fn withheld_family_gets_an_empty_eor_after_the_initial_dump() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let v4 = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let v6 = Ipv6Prefix::new(Ipv6Addr::new(0x2001, 0xdb8, 5, 0, 0, 0, 0, 0), 48);
    distribute_dual_stack_routes(&mut manager, Ipv4Addr::new(192, 0, 2, 14), v4, v6);

    let peer = peer_v4(Ipv4Addr::new(10, 63, 3, 1));
    let mut outbound = register_withheld_v6_peer(&mut manager, peer);
    let updates: Vec<_> = std::iter::from_fn(|| outbound.try_recv().map(delivered).ok()).collect();
    let announced: Vec<_> = updates
        .iter()
        .flat_map(|u| u.announce.iter().map(|r| r.prefix))
        .collect();
    assert_eq!(announced, vec![Prefix::V4(v4)], "no IPv6 NLRI");
    let last = updates.last().expect("initial dump sent");
    assert!(last.announce.is_empty() && last.unicast_withdrawals().next().is_none());
    assert_eq!(
        last.end_of_rib,
        vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)],
        "one EoR per negotiated family, after the dump"
    );
    assert_eq!(updates.iter().map(|u| u.end_of_rib.len()).sum::<usize>(), 2);
    assert_eq!(manager.peer_sendable_families[&peer], ipv4_sendable());
}

/// The withheld family's empty `EoR` follows the GR/ORF rule of a sendable
/// family: an ORF-gated restarter gets it only with the gated flood.
#[test]
fn withheld_family_eor_is_deferred_for_an_orf_gated_restarter() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer = peer_v4(Ipv4Addr::new(10, 63, 3, 2));
    let ipv6 = (Afi::Ipv6, Safi::Unicast);
    manager.gr_peers.insert(peer, HashSet::new());
    manager
        .peer_orf_pending
        .insert(peer, std::iter::once(ipv6).collect());
    let mut outbound = register_withheld_v6_peer(&mut manager, peer);
    let eor: Vec<_> = std::iter::from_fn(|| outbound.try_recv().map(delivered).ok())
        .flat_map(|u| u.end_of_rib)
        .collect();
    assert_eq!(eor, ipv4_sendable());
    assert!(manager.eor_behind_orf_table(peer).contains(&ipv6));
}

/// After the registration `EoR`, unlocking the withheld family still sends
/// its whole table and another `EoR` (permitted by RFC 4724): no state from
/// the first marker suppresses the export.
#[test]
fn withheld_family_unlock_after_its_eor_still_exports_the_table() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let v4 = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let v6 = Ipv6Prefix::new(Ipv6Addr::new(0x2001, 0xdb8, 6, 0, 0, 0, 0, 0), 48);
    distribute_dual_stack_routes(&mut manager, Ipv4Addr::new(192, 0, 2, 15), v4, v6);
    let peer = peer_v4(Ipv4Addr::new(10, 63, 3, 3));
    let mut outbound = register_withheld_v6_peer(&mut manager, peer);
    let ipv6 = (Afi::Ipv6, Safi::Unicast);
    let initial: Vec<_> = std::iter::from_fn(|| outbound.try_recv().map(delivered).ok()).collect();
    assert!(initial.iter().any(|u| u.end_of_rib.contains(&ipv6)));

    manager.handle_update(RibUpdate::PeerFamilySendable {
        peer,
        session_id: 0,
        family: ipv6,
        add_path_send_limit: None,
    });
    while manager.process_next_route_chunk() {}

    let updates: Vec<_> = std::iter::from_fn(|| outbound.try_recv().map(delivered).ok()).collect();
    let announced: Vec<_> = updates
        .iter()
        .flat_map(|u| u.announce.iter().map(|r| r.prefix))
        .collect();
    assert_eq!(announced, vec![Prefix::V6(v6)], "the table is not skipped");
    assert_eq!(updates.last().unwrap().end_of_rib, vec![ipv6]);
    assert_eq!(manager.registered_withheld_families(peer), []);
}

#[test]
fn deferred_ipv6_unlock_keeps_next_registration_sendable() {
    let (tx, rx) = mpsc::channel(4);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    manager.initial_dump_defer_min_routes = 0;
    let v4 = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let v6 = Ipv6Prefix::new("2001:db8:82::".parse().unwrap(), 48);
    distribute_dual_stack_routes(&mut manager, Ipv4Addr::new(198, 51, 100, 82), v4, v6);
    let peer = peer_v4(Ipv4Addr::new(192, 0, 2, 82));
    // A queued primary update makes PeerUp defer its first outbound dump.
    tx.try_send(RibUpdate::PeerSlowState {
        peer,
        session_id: 0,
        slow: false,
    })
    .unwrap();
    let mut outbound = register_withheld_v6_peer(&mut manager, peer);
    assert!(!manager.outbound_peers.contains_key(&peer));
    manager.handle_update(RibUpdate::PeerFamilySendable {
        peer,
        session_id: 0,
        family: (Afi::Ipv6, Safi::Unicast),
        add_path_send_limit: None,
    });
    manager.advance_pending_initial_registration();
    assert!(
        std::iter::from_fn(|| outbound.try_recv().map(delivered).ok()).any(|update| update
            .announce
            .iter()
            .any(|route| route.prefix == Prefix::V6(v6)))
    );
}

/// A family the session withheld at `PeerUp` (eBGP IPv6 unicast without a
/// next hop) becomes sendable mid-session: the peer regroups and receives
/// that family's table then its `EoR`, without re-sending IPv4 and without
/// touching a co-member that keeps the old family set. A repeat is a no-op.
#[test]
fn family_made_sendable_mid_session_exports_its_table_then_eor() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer = peer_v4(Ipv4Addr::new(10, 63, 2, 1));
    let other = peer_v4(Ipv4Addr::new(10, 63, 2, 2));
    let mut outbound = register_direct_peer(&mut manager, peer);
    let mut other_outbound = register_direct_peer(&mut manager, other);
    for rx in [&mut outbound, &mut other_outbound] {
        assert_eq!(
            rx.try_recv().map(delivered).unwrap().end_of_rib,
            ipv4_sendable()
        );
    }
    let old_gid = manager.grouped_member_of(peer).expect("grouped");
    assert_eq!(manager.grouped_member_of(other), Some(old_gid));

    let source = Ipv4Addr::new(192, 0, 2, 9);
    let v4 = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let v6 = Ipv6Prefix::new(Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 0), 48);
    let mut v6_route = crate::test_support::make_route(v4, source);
    v6_route.prefix = Prefix::V6(v6);

    register_test_peer(&mut manager, peer_v4(source), 0);
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: peer_v4(source),
        session_id: 0,
        announced: vec![crate::test_support::make_route(v4, source), v6_route],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    while manager.process_next_route_chunk() {}
    for rx in [&mut outbound, &mut other_outbound] {
        let update = rx.try_recv().map(delivered).unwrap();
        let prefixes: Vec<_> = update.announce.iter().map(|r| r.prefix).collect();
        assert_eq!(prefixes, vec![Prefix::V4(v4)], "IPv6 is withheld");
        assert!(rx.try_recv().map(delivered).is_err());
    }

    let ipv6 = (Afi::Ipv6, Safi::Unicast);
    for _ in 0..2 {
        manager.handle_update(RibUpdate::PeerFamilySendable {
            peer,
            session_id: 0,
            family: ipv6,
            add_path_send_limit: None,
        });
        while manager.process_next_route_chunk() {}
    }

    let updates: Vec<_> = std::iter::from_fn(|| outbound.try_recv().map(delivered).ok()).collect();
    let announced: Vec<_> = updates
        .iter()
        .flat_map(|u| u.announce.iter().map(|r| r.prefix))
        .collect();
    assert_eq!(
        announced,
        vec![Prefix::V6(v6)],
        "only the new family is sent"
    );
    assert!(
        updates
            .iter()
            .all(|u| u.unicast_withdrawals().next().is_none())
    );
    let eor: Vec<_> = updates.iter().flat_map(|u| u.end_of_rib.clone()).collect();
    assert_eq!(eor, vec![ipv6], "one EoR, for the new family only");
    let last = updates.last().expect("updates sent");
    assert_eq!(last.end_of_rib, vec![ipv6], "EoR follows the table");
    assert!(
        manager.peer_sendable_families[&peer].contains(&ipv6),
        "sendable set widened"
    );
    let new_gid = manager.grouped_member_of(peer).expect("regrouped");
    assert_ne!(new_gid, old_gid);
    assert_eq!(manager.grouped_member_of(other), Some(old_gid));
    assert!(
        other_outbound.try_recv().map(delivered).is_err(),
        "co-member untouched"
    );
}

/// Unlocking a family can move the peer into an update group that already
/// exists because another member negotiated the family from the start. The
/// moved peer gets that group's IPv6 rows and one IPv6 `EoR`; the existing
/// member and the old group's remaining member get nothing.
#[test]
fn family_made_sendable_mid_session_joins_an_existing_group() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let dual = peer_v4(Ipv4Addr::new(10, 63, 2, 4));
    let peer = peer_v4(Ipv4Addr::new(10, 63, 2, 5));
    let v4_only = peer_v4(Ipv4Addr::new(10, 63, 2, 6));
    let mut dual_rx = register_direct_peer_with_families(&mut manager, dual, dual_stack_sendable());
    let mut peer_rx = register_direct_peer(&mut manager, peer);
    let mut v4_rx = register_direct_peer(&mut manager, v4_only);
    assert_eq!(
        dual_rx.try_recv().map(delivered).unwrap().end_of_rib,
        dual_stack_sendable()
    );
    for rx in [&mut peer_rx, &mut v4_rx] {
        assert_eq!(
            rx.try_recv().map(delivered).unwrap().end_of_rib,
            ipv4_sendable()
        );
    }
    let dual_gid = manager.grouped_member_of(dual).expect("grouped");
    let v4_gid = manager.grouped_member_of(peer).expect("grouped");
    assert_ne!(dual_gid, v4_gid);

    let source = Ipv4Addr::new(192, 0, 2, 12);
    let v4 = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let v6 = Ipv6Prefix::new(Ipv6Addr::new(0x2001, 0xdb8, 3, 0, 0, 0, 0, 0), 48);
    let mut v6_route = crate::test_support::make_route(v4, source);
    v6_route.prefix = Prefix::V6(v6);

    register_test_peer(&mut manager, peer_v4(source), 0);
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: peer_v4(source),
        session_id: 0,
        announced: vec![crate::test_support::make_route(v4, source), v6_route],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    while manager.process_next_route_chunk() {}
    let mut dual_prefixes: Vec<_> = std::iter::from_fn(|| dual_rx.try_recv().map(delivered).ok())
        .flat_map(|u| u.announce.iter().map(|r| r.prefix).collect::<Vec<_>>())
        .collect();
    dual_prefixes.sort_unstable();
    let mut expected = vec![Prefix::V4(v4), Prefix::V6(v6)];
    expected.sort_unstable();
    assert_eq!(dual_prefixes, expected);
    for rx in [&mut peer_rx, &mut v4_rx] {
        let prefixes: Vec<_> = std::iter::from_fn(|| rx.try_recv().map(delivered).ok())
            .flat_map(|u| u.announce.iter().map(|r| r.prefix).collect::<Vec<_>>())
            .collect();
        assert_eq!(prefixes, vec![Prefix::V4(v4)]);
    }

    let ipv6 = (Afi::Ipv6, Safi::Unicast);
    manager.handle_update(RibUpdate::PeerFamilySendable {
        peer,
        session_id: 0,
        family: ipv6,
        add_path_send_limit: None,
    });
    while manager.process_next_route_chunk() {}

    assert_eq!(manager.grouped_member_of(peer), Some(dual_gid), "joined");
    assert_eq!(manager.grouped_member_of(v4_only), Some(v4_gid));
    let updates: Vec<_> = std::iter::from_fn(|| peer_rx.try_recv().map(delivered).ok()).collect();
    let announced: Vec<_> = updates
        .iter()
        .flat_map(|u| u.announce.iter().map(|r| r.prefix))
        .collect();
    assert_eq!(announced, vec![Prefix::V6(v6)]);
    assert!(
        updates
            .iter()
            .all(|u| u.unicast_withdrawals().next().is_none())
    );
    let eor: Vec<_> = updates.iter().flat_map(|u| u.end_of_rib.clone()).collect();
    assert_eq!(eor, vec![ipv6]);
    assert_eq!(updates.last().unwrap().end_of_rib, vec![ipv6]);
    assert!(
        dual_rx.try_recv().map(delivered).is_err(),
        "existing member untouched"
    );
    assert!(
        v4_rx.try_recv().map(delivered).is_err(),
        "old group member untouched"
    );
}

/// A GR restarter whose unlocked family is still ORF-gated gets no `EoR`
/// ahead of the gated flood: the marker waits behind the ORF table.
#[test]
fn family_made_sendable_defers_eor_for_an_orf_gated_restarter() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer = peer_v4(Ipv4Addr::new(10, 63, 2, 8));
    let mut outbound = register_direct_peer(&mut manager, peer);
    assert_eq!(
        outbound.try_recv().map(delivered).unwrap().end_of_rib,
        ipv4_sendable()
    );
    let ipv6 = (Afi::Ipv6, Safi::Unicast);
    manager.gr_peers.insert(peer, HashSet::new());
    manager
        .peer_orf_pending
        .insert(peer, std::iter::once(ipv6).collect());

    manager.handle_update(RibUpdate::PeerFamilySendable {
        peer,
        session_id: 0,
        family: ipv6,
        add_path_send_limit: None,
    });
    while manager.process_next_route_chunk() {}

    let eor: Vec<_> = std::iter::from_fn(|| outbound.try_recv().map(delivered).ok())
        .flat_map(|u| u.end_of_rib)
        .collect();
    assert_eq!(eor, vec![], "no EoR ahead of the gated flood");
    assert!(manager.eor_behind_orf_table(peer).contains(&ipv6));
}

/// The same for a helper that may hold our routes stale, within its ORF
/// `EoR` hold: the unlocked family's marker waits for its gated table.
#[test]
fn family_made_sendable_defers_eor_for_an_orf_gated_stale_holder() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer = peer_v4(Ipv4Addr::new(10, 63, 2, 10));
    let mut outbound = register_direct_peer(&mut manager, peer);
    assert_eq!(
        outbound.try_recv().map(delivered).unwrap().end_of_rib,
        ipv4_sendable()
    );
    let ipv6 = (Afi::Ipv6, Safi::Unicast);
    manager.peer_may_hold_stale.insert(peer);
    manager
        .peer_orf_pending
        .insert(peer, std::iter::once(ipv6).collect());

    manager.handle_update(RibUpdate::PeerFamilySendable {
        peer,
        session_id: 0,
        family: ipv6,
        add_path_send_limit: None,
    });
    while manager.process_next_route_chunk() {}

    let eor: Vec<_> = std::iter::from_fn(|| outbound.try_recv().map(delivered).ok())
        .flat_map(|u| u.end_of_rib)
        .collect();
    assert_eq!(eor, vec![], "no EoR ahead of the gated flood");
    assert!(manager.eor_behind_orf_table(peer).contains(&ipv6));
}

/// RFC 4271 §6.8 collision: `PeerUp(A)`, `PeerUp(B)`, then A's unlock, then
/// `PeerDown(B)`. The unlock lands while B owns the registration, so it must
/// be kept on A's retained record: transport has already cleared its
/// withheld flag and will not resend it. After failback A exports IPv6 and
/// its `EoR`.
#[test]
fn family_unlock_from_a_superseded_session_survives_failback() {
    let (_tx, rx) = mpsc::channel(1);
    let metrics = BgpMetrics::new();
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, metrics.clone());
    let peer = peer_v4(Ipv4Addr::new(10, 63, 2, 9));
    let mut a_rx = register_direct_peer_session(&mut manager, peer, ipv4_sendable(), 1);
    assert_eq!(
        a_rx.try_recv().map(delivered).unwrap().end_of_rib,
        ipv4_sendable()
    );
    let mut b_rx = register_direct_peer_session(&mut manager, peer, ipv4_sendable(), 2);
    assert_eq!(
        b_rx.try_recv().map(delivered).unwrap().end_of_rib,
        ipv4_sendable()
    );

    let source = Ipv4Addr::new(192, 0, 2, 13);
    let v4 = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let v6 = Ipv6Prefix::new(Ipv6Addr::new(0x2001, 0xdb8, 4, 0, 0, 0, 0, 0), 48);
    let mut v6_route = crate::test_support::make_route(v4, source);
    v6_route.prefix = Prefix::V6(v6);

    register_test_peer(&mut manager, peer_v4(source), 0);
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: peer_v4(source),
        session_id: 0,
        announced: vec![crate::test_support::make_route(v4, source), v6_route],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    while manager.process_next_route_chunk() {}

    let ipv6 = (Afi::Ipv6, Safi::Unicast);
    manager.handle_update(RibUpdate::PeerFamilySendable {
        peer,
        session_id: 1,
        family: ipv6,
        add_path_send_limit: None,
    });
    while manager.process_next_route_chunk() {}
    assert_eq!(
        manager.peer_sendable_families[&peer],
        ipv4_sendable(),
        "B's installed registration is untouched"
    );
    while b_rx.try_recv().map(delivered).is_ok() {}
    while a_rx.try_recv().map(delivered).is_ok() {}

    manager.handle_update(RibUpdate::PeerDown {
        peer,
        session_id: 2,
    });
    while manager.process_next_route_chunk() {}

    assert!(manager.peer_sendable_families[&peer].contains(&ipv6));
    let updates: Vec<_> = std::iter::from_fn(|| a_rx.try_recv().map(delivered).ok()).collect();
    let announced: Vec<_> = updates
        .iter()
        .flat_map(|u| u.announce.iter().map(|r| r.prefix))
        .collect();
    assert!(
        announced.contains(&Prefix::V6(v6)),
        "failback exports IPv6: {announced:?}"
    );
    assert!(
        updates.iter().any(|u| u.end_of_rib.contains(&ipv6)),
        "failback sends the IPv6 EoR"
    );
    let stale = metrics
        .registry()
        .gather()
        .into_iter()
        .find(|family| family.name() == "bgp_rib_stale_session_message_ignored_total")
        .into_iter()
        .flat_map(|family| family.get_metric().to_vec())
        .any(|metric| {
            metric
                .get_label()
                .iter()
                .any(|label| label.name() == "kind" && label.value() == "family_sendable")
        });
    assert!(!stale, "a retained session's unlock is not stale");
}

/// A superseded session's unlock is discarded and counted as stale.
#[test]
fn stale_family_sendable_is_discarded_and_counted() {
    let (_tx, rx) = mpsc::channel(1);
    let metrics = BgpMetrics::new();
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, metrics.clone());
    let peer = peer_v4(Ipv4Addr::new(10, 63, 2, 7));
    let mut outbound = register_direct_peer_session(&mut manager, peer, ipv4_sendable(), 2);
    assert_eq!(
        outbound.try_recv().map(delivered).unwrap().end_of_rib,
        ipv4_sendable()
    );

    manager.handle_update(RibUpdate::PeerFamilySendable {
        peer,
        session_id: 1,
        family: (Afi::Ipv6, Safi::Unicast),
        add_path_send_limit: None,
    });
    while manager.process_next_route_chunk() {}

    assert_eq!(manager.peer_sendable_families[&peer], ipv4_sendable());
    assert!(outbound.try_recv().map(delivered).is_err());
    let stale = metrics
        .registry()
        .gather()
        .into_iter()
        .find(|family| family.name() == "bgp_rib_stale_session_message_ignored_total")
        .expect("stale counter registered")
        .get_metric()
        .iter()
        .find(|metric| {
            metric
                .get_label()
                .iter()
                .any(|label| label.name() == "kind" && label.value() == "family_sendable")
        })
        .map(|metric| metric.get_counter().get_value());
    assert_eq!(stale, Some(1.0), "stale message counted");
}

/// An unlocked family that negotiated Add-Path send carries its limit: the
/// peer leaves its group (Add-Path send is private) and receives every path
/// up to the limit, even with no other Add-Path family to seed the scalar.
#[test]
fn family_made_sendable_mid_session_installs_its_add_path_limit() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer = peer_v4(Ipv4Addr::new(10, 63, 2, 3));
    let mut outbound = register_direct_peer(&mut manager, peer);
    assert_eq!(
        outbound.try_recv().map(delivered).unwrap().end_of_rib,
        ipv4_sendable()
    );
    assert!(manager.grouped_member_of(peer).is_some());

    let v6 = Ipv6Prefix::new(Ipv6Addr::new(0x2001, 0xdb8, 2, 0, 0, 0, 0, 0), 48);
    for source in [Ipv4Addr::new(192, 0, 2, 10), Ipv4Addr::new(192, 0, 2, 11)] {
        let mut route = crate::test_support::make_route(
            Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24),
            source,
        );
        route.prefix = Prefix::V6(v6);

        register_test_peer(&mut manager, peer_v4(source), 0);
        manager.handle_update(RibUpdate::RoutesReceived {
            peer: peer_v4(source),
            session_id: 0,
            announced: vec![route],
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        });
        while manager.process_next_route_chunk() {}
    }
    assert!(
        outbound.try_recv().map(delivered).is_err(),
        "IPv6 is withheld"
    );

    manager.handle_update(RibUpdate::PeerFamilySendable {
        peer,
        session_id: 0,
        family: (Afi::Ipv6, Safi::Unicast),
        add_path_send_limit: Some(2),
    });
    while manager.process_next_route_chunk() {}

    assert!(
        manager.grouped_member_of(peer).is_none(),
        "Add-Path send is private"
    );
    let updates: Vec<_> = std::iter::from_fn(|| outbound.try_recv().map(delivered).ok()).collect();
    let mut paths: Vec<_> = updates
        .iter()
        .flat_map(|u| u.announce.iter().map(|r| (r.prefix, r.path_id)))
        .collect();
    paths.sort_unstable_by_key(|(_, path_id)| *path_id);
    paths.dedup();
    assert_eq!(paths.len(), 2, "both paths sent: {paths:?}");
    assert!(paths.iter().all(|(prefix, _)| *prefix == Prefix::V6(v6)));
    assert_eq!(
        updates.last().unwrap().end_of_rib,
        vec![(Afi::Ipv6, Safi::Unicast)]
    );
}

#[test]
fn grouped_peer_slow_round_trip_releases_private_unicast_without_wire_delta() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer = peer_v4(Ipv4Addr::new(10, 63, 1, 4));
    let mut outbound = register_direct_peer(&mut manager, peer);
    assert_eq!(
        outbound.try_recv().map(delivered).unwrap().end_of_rib,
        ipv4_sendable()
    );
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 115, 0), 24);
    distribute_direct_route(&mut manager, Ipv4Addr::new(192, 0, 2, 5), prefix);
    assert_eq!(
        outbound.try_recv().map(delivered).unwrap().announce.len(),
        1
    );

    manager.handle_update(RibUpdate::PeerSlowState {
        peer,
        session_id: 0,
        slow: true,
    });
    while manager.process_next_route_chunk() {}

    assert!(manager.grouped_member_of(peer).is_none());
    let private = manager
        .adj_ribs_out
        .get(&peer)
        .expect("private fallback state");
    assert_eq!(private.len(), 1);
    assert!(private.bench_route_capacity() > 0);
    assert!(private.get(&Prefix::V4(prefix), 0).is_some());
    assert!(matches!(
        outbound.try_recv().map(delivered),
        Err(mpsc::error::TryRecvError::Empty)
    ));

    for slow in [false, true, false] {
        manager.handle_update(RibUpdate::PeerSlowState {
            peer,
            session_id: 0,
            slow,
        });
        while manager.process_next_route_chunk() {}

        let private = manager.adj_ribs_out.get(&peer).expect("private state");
        if slow {
            assert!(manager.grouped_member_of(peer).is_none());
            assert_eq!(private.len(), 1);
            assert!(private.bench_route_capacity() > 0);
            assert!(private.get(&Prefix::V4(prefix), 0).is_some());
        } else {
            assert!(manager.grouped_member_of(peer).is_some());
            assert_eq!(private.len(), 0);
            assert_eq!(private.bench_route_capacity(), 0);
        }
        assert!(matches!(
            outbound.try_recv().map(delivered),
            Err(mpsc::error::TryRecvError::Empty)
        ));
    }
}

#[test]
fn grouped_peer_slow_round_trip_releases_private_vpn_without_wire_delta() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer = peer_v4(Ipv4Addr::new(10, 63, 1, 5));
    let mut outbound = register_direct_peer_with_families(&mut manager, peer, vpn_sendable());
    assert_eq!(
        outbound.try_recv().map(delivered).unwrap().end_of_rib,
        vpn_sendable()
    );
    let mut route = make_vpn_rib_route(Ipv4Addr::new(192, 0, 2, 7), 31, 100, 100);
    route.origin_type = crate::route::RouteOrigin::Ebgp;
    let route_key = route.key();

    register_test_peer(&mut manager, route.peer, 0);
    manager.handle_update(RibUpdate::VpnRoutesReceived {
        peer: route.peer,
        session_id: 0,
        announced: vec![route.clone()],
        withdrawn: vec![],
    });
    while manager.process_next_route_chunk() {}
    let announced = outbound.try_recv().map(delivered).unwrap();
    assert_eq!(announced.vpn_announce.len(), 1);
    assert_eq!(announced.vpn_announce[0].key(), route_key);
    assert!(crate::manager::helpers::vpn_routes_equal(
        &announced.vpn_announce[0],
        &route
    ));
    let initial_gid = manager.grouped_member_of(peer).expect("initial group");
    let initial_group = manager.group_ribs[&initial_gid]
        .table
        .get_vpn(&route_key)
        .expect("initial grouped VPN route");
    assert!(crate::manager::helpers::vpn_routes_equal(
        initial_group,
        &route
    ));

    manager.handle_update(RibUpdate::PeerSlowState {
        peer,
        session_id: 0,
        slow: true,
    });
    while manager.process_next_route_chunk() {}

    assert!(manager.grouped_member_of(peer).is_none());
    let private = manager
        .adj_ribs_out
        .get(&peer)
        .expect("private fallback state");
    let retained = private.get_vpn(&route_key).expect("private VPN route");
    assert!(crate::manager::helpers::vpn_routes_equal(retained, &route));
    assert_eq!(retained.nlri, route.nlri);
    assert_eq!(retained.next_hop, route.next_hop);
    assert_eq!(retained.peer, route.peer);
    assert_eq!(retained.attributes, route.attributes);
    assert_eq!(retained.received_at, route.received_at);
    assert_eq!(private.vpn_path_ids_for_key(&route_key.nlri_key), [0]);
    let capacities = private.bench_vpn_capacities();
    assert!(capacities.0 > 0 && capacities.1 > 0);
    assert!(matches!(
        outbound.try_recv().map(delivered),
        Err(mpsc::error::TryRecvError::Empty)
    ));

    manager.handle_update(RibUpdate::PeerSlowState {
        peer,
        session_id: 0,
        slow: false,
    });
    while manager.process_next_route_chunk() {}

    assert!(manager.grouped_member_of(peer).is_some());
    let final_gid = manager.grouped_member_of(peer).expect("rebuilt group");
    let final_group = manager.group_ribs[&final_gid]
        .table
        .get_vpn(&route_key)
        .expect("rebuilt grouped VPN route");
    assert!(crate::manager::helpers::vpn_routes_equal(
        final_group,
        &route
    ));
    let private = manager
        .adj_ribs_out
        .get(&peer)
        .expect("private grouped state");
    assert_eq!(private.vpn_len(), 0);
    assert_eq!(private.bench_vpn_capacities(), (0, 0));
    assert!(matches!(
        outbound.try_recv().map(delivered),
        Err(mpsc::error::TryRecvError::Empty)
    ));
}

fn drive_exact_precommit_step(
    manager: &mut RibManager,
    peers: [PeerId; 2],
    receivers: &mut [mpsc::Receiver<OutboundRouteUpdate>; 2],
    source: PeerId,
    route: Route,
) -> (ExactPrecommitState, u64) {
    let hits_before = manager.test_exact_export_fast_path_hits;

    register_test_peer(manager, source, 0);
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: source,
        session_id: 0,
        announced: vec![route],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    while manager.process_next_route_chunk() {}
    let updates = receivers
        .each_mut()
        .map(|receiver| exact_update_semantic(&receiver.try_recv().map(delivered).unwrap()));
    let rejected = &manager.peer_unexportable;
    let overlays = peers.map(|peer| rejected.get(&peer).cloned().unwrap_or_default());
    let advertised = peers.map(|peer| {
        manager
            .grouped_advertised_routes(peer)
            .expect("both targets remain grouped")
            .iter()
            .map(|route| format!("{route:?}"))
            .collect()
    });
    let groups = peers.map(|peer| manager.grouped_member_of(peer));
    let state = ExactPrecommitState {
        updates,
        overlays,
        advertised,
        groups,
    };
    (
        state,
        manager.test_exact_export_fast_path_hits - hits_before,
    )
}

fn run_exact_precommit_differential(
    force_slow: bool,
    routes: &[Route; 3],
) -> Vec<(ExactPrecommitState, u64)> {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    manager.test_force_exact_export_slow_path = force_slow;
    let peers = [
        peer_v4(Ipv4Addr::new(10, 90, 0, 1)),
        peer_v4(Ipv4Addr::new(10, 90, 0, 2)),
    ];
    let probes = Arc::new(AtomicUsize::new(0));
    let reuses = Arc::new(AtomicUsize::new(0));
    let mut receivers = peers.map(|peer| {
        let limited = peer == peers[1];
        register_direct_exact_peer(
            &mut manager,
            peer,
            Arc::new(CohortExactEncoder {
                owner: if limited { 2 } else { 1 },
                profile: 90,
                max_len: if limited { 128 } else { 4_096 },
                generation: AtomicUsize::new(0),
                advance_generation: false,
                probes: Arc::clone(&probes),
                reuses: Arc::clone(&reuses),
            }),
        )
    });
    let source = peer_v4(Ipv4Addr::new(192, 0, 2, 90));
    routes
        .iter()
        .cloned()
        .map(|route| drive_exact_precommit_step(&mut manager, peers, &mut receivers, source, route))
        .collect()
}

fn assert_plain_unicast_update(
    actual: &ExactUpdateSemantic,
    owner: u64,
    announce: Vec<Route>,
    withdraw: Vec<(Prefix, u32)>,
) {
    let expected = exact_update_semantic(&OutboundRouteUpdate {
        next_hop_override: vec![None; announce.len()].into(),
        announce: announce.into(),
        withdraw,
        ..OutboundRouteUpdate::default()
    });
    assert_eq!(actual.snapshot, Some((owner, 1)));
    assert_eq!(actual.payload, expected.payload);
}

/// Load-bearing breaks: disable fast => [0,0,0]; drop success => oversize leak; retain overlay => route absent.
#[test]
fn real_caller_grouped_exact_precommit_fast_and_slow_paths_are_equivalent() {
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let source = Ipv4Addr::new(192, 0, 2, 90);
    let small = crate::test_support::make_route(prefix, source);
    let mut oversized = small.clone();
    AttrSet::edit(&mut oversized.attributes, |attrs| {
        attrs.push(PathAttribute::Communities(vec![0xFDE8_0002]));
    });
    let routes = [small.clone(), oversized, small];
    let normal = run_exact_precommit_differential(false, &routes);
    let forced_slow = run_exact_precommit_differential(true, &routes);
    let key = ExactExportKey::Unicast(Prefix::V4(prefix), 0);

    let hit_deltas =
        |steps: &[(ExactPrecommitState, u64)]| steps.iter().map(|step| step.1).collect::<Vec<_>>();
    assert_eq!(hit_deltas(&normal), [2, 1, 1]);
    assert_eq!(hit_deltas(&forced_slow), [0, 0, 0]);
    for (normal, slow) in normal.iter().zip(&forced_slow) {
        assert_eq!(normal.0, slow.0, "fast/slow semantic states must match");
        assert_eq!(normal.0.groups, [Some(0), Some(0)]);
    }
    assert_eq!(normal[0].0.overlays, [HashSet::new(), HashSet::new()]);
    assert_eq!(normal[1].0.overlays, [HashSet::new(), HashSet::from([key])]);
    assert_eq!(normal[2].0.overlays, [HashSet::new(), HashSet::new()]);
    let advertised = routes.each_ref().map(|route| vec![format!("{route:?}")]);
    assert_eq!(
        normal[0].0.advertised,
        [advertised[0].clone(), advertised[0].clone()]
    );
    assert_eq!(
        normal[1].0.advertised,
        [vec![format!("{:?}", routes[1])], vec![]]
    );
    assert_eq!(
        normal[2].0.advertised,
        [advertised[2].clone(), advertised[2].clone()]
    );
    assert_plain_unicast_update(&normal[0].0.updates[0], 1, vec![routes[0].clone()], vec![]);
    assert_plain_unicast_update(&normal[0].0.updates[1], 2, vec![routes[0].clone()], vec![]);
    assert_plain_unicast_update(&normal[1].0.updates[0], 1, vec![routes[1].clone()], vec![]);
    assert_plain_unicast_update(
        &normal[1].0.updates[1],
        2,
        vec![],
        vec![(Prefix::V4(prefix), 0)],
    );
    assert_plain_unicast_update(&normal[2].0.updates[0], 1, vec![routes[2].clone()], vec![]);
    assert_plain_unicast_update(&normal[2].0.updates[1], 2, vec![routes[2].clone()], vec![]);
}

#[test]
fn initial_table_exact_precommit_fast_and_slow_paths_are_equivalent() {
    let peer = Ipv4Addr::new(10, 90, 1, 1);
    let source = Ipv4Addr::new(192, 0, 2, 91);
    let mut routes = [
        crate::test_support::make_route(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 110, 0), 24), source),
        crate::test_support::make_route(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 111, 0), 24), source),
        crate::test_support::make_route(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 112, 0), 24), peer),
    ];
    AttrSet::edit(&mut routes[1].attributes, |attrs| {
        attrs.push(PathAttribute::Communities(vec![0xFDE8_0002]));
    });
    let rejected_key = ExactExportKey::Unicast(routes[1].prefix, 0);
    for ungrouped in [false, true] {
        for limited in [false, true] {
            let run = |force_slow| {
                let (_tx, rx) = mpsc::channel(1);
                let mut manager =
                    RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
                manager.test_force_ungrouped = ungrouped;
                manager.test_force_exact_export_slow_path = force_slow;
                let seed = peer_v4(Ipv4Addr::new(10, 90, 1, 2));
                let _seed_outbound = register_direct_peer(&mut manager, seed);
                for route in &routes {
                    register_test_peer(&mut manager, route.peer, 0);
                    manager.handle_update(RibUpdate::RoutesReceived {
                        peer: route.peer,
                        session_id: 0,
                        announced: vec![route.clone()],
                        withdrawn: vec![],
                        flowspec_announced: vec![],
                        flowspec_withdrawn: vec![],
                        evpn_announced: vec![],
                        evpn_withdrawn: vec![],
                        validated_with: None,
                    });
                    while manager.process_next_route_chunk() {}
                }
                let probes = Arc::new(AtomicUsize::new(0));
                manager.handle_update(RibUpdate::SetPeerExportEncoder {
                    peer: peer_v4(peer),
                    session_id: 0,
                    encoder: Arc::new(CohortExactEncoder {
                        owner: 1,
                        profile: 91,
                        max_len: if limited { 128 } else { 4_096 },
                        generation: AtomicUsize::new(0),
                        advance_generation: false,
                        probes: Arc::clone(&probes),
                        reuses: Arc::new(AtomicUsize::new(0)),
                    }),
                });
                let hits_before = manager.test_exact_export_fast_path_hits;
                let mut outbound = register_direct_peer(&mut manager, peer_v4(peer));
                assert_eq!(
                    manager.grouped_member_of(peer_v4(peer)).is_none(),
                    ungrouped
                );
                let mut update = outbound.try_recv().map(delivered).unwrap();
                Arc::make_mut(&mut update.announce).sort_by_key(|route| route.prefix);
                assert!(
                    update
                        .announce
                        .iter()
                        .all(|route| route.peer != peer_v4(peer))
                );
                assert_eq!(update.announce.len(), if limited { 1 } else { 2 });
                assert_eq!(
                    update.unicast_withdrawals().copied().collect::<Vec<_>>(),
                    []
                );
                assert_eq!(update.end_of_rib, []);
                assert_eq!(
                    outbound.try_recv().map(delivered).unwrap().end_of_rib,
                    ipv4_sendable()
                );
                assert!(outbound.try_recv().map(delivered).is_err());
                assert_eq!(probes.load(Ordering::Relaxed), 2);
                let expected_rejected = if limited {
                    HashSet::from([rejected_key.clone()])
                } else {
                    HashSet::new()
                };
                assert_eq!(
                    manager
                        .peer_unexportable
                        .get(&peer_v4(peer))
                        .cloned()
                        .unwrap_or_default(),
                    expected_rejected
                );
                assert!(!manager.dirty_peers.contains(&peer_v4(peer)));
                let hits = manager.test_exact_export_fast_path_hits - hits_before;
                assert_eq!(hits, u64::from(!force_slow && !limited));
                exact_update_semantic(&update)
            };
            assert_eq!(run(false), run(true));
        }
    }
}

async fn query_first_export_term_hits(
    tx: &mpsc::Sender<RibUpdate>,
    roster: &crate::export_roster::ExportRosterReader,
    peer: PeerId,
) -> (u64, u64) {
    let hits = published_export_rows(tx, roster, Some(peer)).await;
    assert_eq!(hits.len(), 1, "peer must report its installed chain");
    assert_eq!(
        hits[0].terms.len(),
        1,
        "fixture policy must expose one term"
    );
    (hits[0].evals, hits[0].terms[0].hits)
}

async fn query_peer_outbound_state(
    tx: &mpsc::Sender<RibUpdate>,
    peer: PeerId,
) -> crate::PeerOutboundState {
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(RibUpdate::QueryPeerOutboundState {
        peer,
        reply: reply_tx,
    })
    .await
    .unwrap();
    reply_rx.await.unwrap()
}

async fn apply_authoritative_policy_handoff(
    tx: &mpsc::Sender<RibUpdate>,
    peers: &[PeerId],
    export_policy: Option<PolicyChain>,
    outcome: crate::update::ExportPolicyCohortOutcome,
) {
    if !matches!(
        outcome,
        crate::update::ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply { .. }
    ) {
        return;
    }
    for &peer in peers {
        let (reply, response) = oneshot::channel();
        tx.send(RibUpdate::ReplacePeerExportPolicy {
            expected_registration: None,
            peer,
            export_policy: export_policy.clone(),
            reply,
        })
        .await
        .unwrap();
        assert_eq!(response.await.unwrap(), Ok(()));
    }
}

async fn query_uncommitted_policy_transition_groups(tx: &mpsc::Sender<RibUpdate>) -> usize {
    let (reply, response) = oneshot::channel();
    tx.send(RibUpdate::TestQueryUncommittedPolicyTransitionGroups { reply })
        .await
        .unwrap();
    response.await.unwrap()
}

#[expect(
    clippy::too_many_lines,
    reason = "the oracle fixture preserves full session, route, and wire-view setup"
)]
async fn run_clean_transition_equivalence(force_ungrouped: bool) -> Vec<Vec<String>> {
    let (tx, rx) = mpsc::channel(64);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    manager.test_force_ungrouped = force_ungrouped;
    let handle = tokio::spawn(manager.run());
    let probes = Arc::new(AtomicUsize::new(0));
    let reuses = Arc::new(AtomicUsize::new(0));
    let old_policy = community_chain(0xFDE8_0001);
    let next_policy = community_chain(0xFDE8_0002);
    let peers = [
        peer_v4(Ipv4Addr::new(10, 25, 0, 1)),
        peer_v4(Ipv4Addr::new(10, 25, 0, 2)),
    ];
    let mut receivers = Vec::new();
    for (index, peer) in peers.iter().copied().enumerate() {
        let mut spec = PeerUpSpec::ibgp(peer);
        spec.route_reflector_client = true;
        spec.export_policy = Some(old_policy.clone());
        receivers.push(
            peer_up_with_cohort_encoder(
                &tx,
                spec,
                Arc::new(CohortExactEncoder {
                    owner: u64::try_from(index + 1).unwrap(),
                    profile: 23,
                    max_len: 4_096,
                    generation: AtomicUsize::new(0),
                    advance_generation: false,
                    probes: Arc::clone(&probes),
                    reuses: Arc::clone(&reuses),
                }),
            )
            .await,
        );
    }
    let third_source = Ipv4Addr::new(192, 0, 2, 14);
    tx.send(registering_peer_up(peer_v4(third_source), 0))
        .await
        .unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(third_source),
        announced: vec![
            crate::test_support::make_route(
                Ipv4Prefix::new(Ipv4Addr::new(203, 0, 117, 0), 24),
                match peers[0].addr() {
                    IpAddr::V4(value) => value,
                    IpAddr::V6(_) => unreachable!(),
                },
            ),
            crate::test_support::make_route(
                Ipv4Prefix::new(Ipv4Addr::new(203, 0, 118, 0), 24),
                match peers[1].addr() {
                    IpAddr::V4(value) => value,
                    IpAddr::V6(_) => unreachable!(),
                },
            ),
            crate::test_support::make_route(
                Ipv4Prefix::new(Ipv4Addr::new(203, 0, 119, 0), 24),
                third_source,
            ),
        ],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    for (index, receiver) in receivers.iter_mut().enumerate() {
        let update = receiver.recv().await.map(delivered).unwrap();
        assert_eq!(
            update.announce_source_exclusion,
            (!force_ungrouped).then_some(peers[index])
        );
        assert_eq!(update.announce.len(), if force_ungrouped { 2 } else { 3 });
        assert_eq!(
            update
                .announce
                .iter()
                .filter(|route| update.announce_source_exclusion != Some(route.peer))
                .count(),
            2
        );
    }

    let (reply, response) = oneshot::channel();
    tx.send(RibUpdate::ReplacePeerExportPolicies {
        preparation: None,
        replacements: peers
            .iter()
            .map(|&peer| crate::update::PeerExportPolicyReplacement {
                original_registration: None,
                peer,
                export_policy: Some(next_policy.clone()),
            })
            .collect(),
        reply,
    })
    .await
    .unwrap();
    let outcome = response.await.unwrap().unwrap();
    assert_eq!(
        outcome,
        if force_ungrouped {
            crate::update::ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply {
                prepared_batch: None,
            }
        } else {
            crate::update::ExportPolicyCohortOutcome::Committed
        }
    );
    apply_authoritative_policy_handoff(&tx, &peers, Some(next_policy.clone()), outcome).await;

    let mut folded = Vec::new();
    let mut shared_cells = Vec::new();
    for receiver in &mut receivers {
        let update = receiver.recv().await.map(delivered).unwrap();
        assert_eq!(update.unicast_withdrawals().count(), 0);
        if let Some(cell) = &update.shared_group_encode {
            shared_cells.push(Arc::clone(cell));
        }
        let mut routes = update
            .announce
            .iter()
            .zip(update.next_hop_override.iter())
            .filter(|(route, _)| update.announce_source_exclusion != Some(route.peer))
            .map(|(route, next_hop)| {
                format!(
                    "{:?}|{}|{:?}|{:?}|{:?}",
                    route.prefix, route.path_id, route.peer, route.attributes, next_hop
                )
            })
            .collect::<Vec<_>>();
        routes.sort_unstable();
        folded.push(routes);
    }
    // A grouped commit hands every member the SAME encode-once cell so the
    // transport fanout encodes the shared inventory exactly once; the
    // ungrouped per-peer path must never carry one.
    if force_ungrouped {
        assert!(shared_cells.is_empty());
    } else {
        assert_eq!(shared_cells.len(), receivers.len());
        assert!(
            shared_cells
                .iter()
                .all(|cell| Arc::ptr_eq(cell, &shared_cells[0]))
        );
    }
    let (stats_reply, stats_response) = oneshot::channel();
    tx.send(RibUpdate::TestQueryPolicyTransitionStats { reply: stats_reply })
        .await
        .unwrap();
    assert_eq!(
        stats_response.await.unwrap().0,
        usize::from(!force_ungrouped)
    );

    drop(tx);
    handle.await.unwrap();
    folded
}

fn regroups_total(metrics: &BgpMetrics) -> f64 {
    metrics
        .registry()
        .gather()
        .iter()
        .find(|family| family.name() == "bgp_update_group_regroups_total")
        .map_or(0.0, |family| {
            family.get_metric()[0].get_counter().get_value()
        })
}

fn policy_transition_outcome_total(metrics: &BgpMetrics, outcome: &str) -> f64 {
    metrics
        .registry()
        .gather()
        .iter()
        .find(|family| family.name() == "bgp_rib_policy_transition_total")
        .and_then(|family| {
            family.get_metric().iter().find(|metric| {
                metric
                    .get_label()
                    .iter()
                    .any(|label| label.name() == "outcome" && label.value() == outcome)
            })
        })
        .map_or(0.0, |metric| metric.get_counter().get_value())
}

/// Epsilon-compare a gauge/counter reading (clippy `float_cmp`).
fn assert_metric(observed: f64, expected: f64, what: &str) {
    assert!(
        (observed - expected).abs() < f64::EPSILON,
        "{what}: expected {expected}, observed {observed}"
    );
}

#[tokio::test]
async fn replace_export_policy_after_peer_down_returns_typed_not_found() {
    let RunningManager { tx, handle } = spawn_running_manager(16, BgpMetrics::new());
    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 42));
    let _outbound = peer_up(&tx, PeerUpSpec::ibgp(peer)).await;

    tx.send(RibUpdate::PeerDown {
        peer,
        session_id: 0,
    })
    .await
    .unwrap();
    let (reply, response) = oneshot::channel();
    tx.send(RibUpdate::ReplacePeerExportPolicy {
        expected_registration: None,
        peer,
        export_policy: None,
        reply,
    })
    .await
    .unwrap();

    assert!(matches!(
        response.await.unwrap(),
        Err(crate::update::RibCommandError::NotFound(_))
    ));
    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn identical_peers_group_together_and_gauges_track_membership() {
    let metrics = BgpMetrics::new();
    let RunningManager { tx, handle } = spawn_running_manager(64, metrics.clone());

    let a = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let b = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let _rx_a = peer_up(&tx, PeerUpSpec::ibgp(a)).await;
    let _rx_b = peer_up(&tx, PeerUpSpec::ibgp(b)).await;

    assert_eq!(query_update_group(&tx, a).await, "group:0");
    assert_eq!(query_update_group(&tx, b).await, "group:0");
    assert_eq!(
        query_peer_outbound_state(&tx, a)
            .await
            .effective_distribution_mode,
        crate::EffectiveDistributionMode::SingleBest
    );
    assert_metric(
        gauge_metric_value(&metrics, "bgp_update_groups", &[]),
        1.0,
        "bgp_update_groups",
    );
    assert_metric(
        gauge_metric_value(&metrics, "bgp_update_group_members", &[("group", "0")]),
        2.0,
        "bgp_update_group_members{group=0}",
    );
    assert_metric(
        gauge_metric_value(&metrics, "bgp_update_group_fallback_peers", &[]),
        0.0,
        "bgp_update_group_fallback_peers",
    );

    // A fingerprint-different peer (eBGP) lands in a second group.
    let c = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
    let mut spec = PeerUpSpec::ibgp(c);
    spec.is_ebgp = true;
    let _rx_c = peer_up(&tx, spec).await;
    assert_eq!(query_update_group(&tx, c).await, "group:1");
    assert_metric(
        gauge_metric_value(&metrics, "bgp_update_groups", &[]),
        2.0,
        "bgp_update_groups",
    );

    // Departures shrink membership; an emptied group's series is removed.
    tx.send(RibUpdate::PeerDown {
        peer: a,
        session_id: 0,
    })
    .await
    .unwrap();
    tx.send(RibUpdate::PeerDown {
        peer: b,
        session_id: 0,
    })
    .await
    .unwrap();
    assert_eq!(query_update_group(&tx, a).await, "");
    assert_eq!(
        query_peer_outbound_state(&tx, a)
            .await
            .effective_distribution_mode,
        crate::EffectiveDistributionMode::Unknown
    );
    assert_metric(
        gauge_metric_value(&metrics, "bgp_update_group_members", &[("group", "0")]),
        0.0,
        "emptied group's member series must be gone (helper reads absent as 0)",
    );
    assert_metric(
        gauge_metric_value(&metrics, "bgp_update_groups", &[]),
        1.0,
        "bgp_update_groups",
    );
    // Membership churn is join/leave, not a regroup.
    assert_metric(regroups_total(&metrics), 0.0, "regroups_total");

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one scenario surfaces every ungrouped fallback reason side by side"
)]
async fn ungrouped_reasons_surface_per_disqualifier() {
    let metrics = BgpMetrics::new();
    let RunningManager { tx, handle } = spawn_running_manager(64, metrics.clone());

    let policy_peer = peer_v4(Ipv4Addr::new(10, 0, 1, 1));
    let add_path_peer = peer_v4(Ipv4Addr::new(10, 0, 1, 2));
    let orr_peer = peer_v4(Ipv4Addr::new(10, 0, 1, 3));
    let orf_negotiated_peer = peer_v4(Ipv4Addr::new(10, 0, 1, 4));
    let per_client_best_peer = peer_v4(Ipv4Addr::new(10, 0, 1, 5));

    let mut spec = PeerUpSpec::ibgp(policy_peer);
    spec.export_policy = Some(peer_context_chain());
    let _rx1 = peer_up(&tx, spec).await;

    let mut spec = PeerUpSpec::ibgp(add_path_peer);
    spec.add_path_send_max = 2;
    let _rx2 = peer_up(&tx, spec).await;

    let mut spec = PeerUpSpec::ibgp(orr_peer);
    spec.orr_vantage = Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
    let _rx3 = peer_up(&tx, spec).await;

    // Since the ADR-0126 flip a unicast-only per-client-best peer
    // groups, so the residual `per_client_best` reason needs a
    // non-unicast-only session (VPNv4 negotiated) — sent by hand, the
    // helper hard-codes IPv4-unicast.
    let (pcb_tx, mut pcb_rx) = mpsc::channel(64);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: true,
        interpret_rfc1997: true,
        session_id: 0,
        peer: per_client_best_peer,
        peer_asn: 65001,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: pcb_tx,
        export_policy: None,
        sendable_families: vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv4, Safi::MplsVpn)],
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    })
    .await
    .unwrap();
    drain_eor(&mut pcb_rx).await;

    let mut spec = PeerUpSpec::ibgp(orf_negotiated_peer);
    spec.negotiated_orf_recv = ipv4_sendable();
    // The RFC 5291 §6 gate holds the ORF peer's initial dump (no EoR
    // yet), so send PeerUp by hand instead of the helper.
    let (out_tx, _out_rx) = mpsc::channel(64);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: spec.per_client_best,
        interpret_rfc1997: true,
        session_id: 0,
        peer: orf_negotiated_peer,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: out_tx,
        export_policy: spec.export_policy,
        sendable_families: ipv4_sendable(),
        is_ebgp: spec.is_ebgp,
        route_reflector_client: spec.route_reflector_client,
        sole_neighbor: false,
        orr_vantage: spec.orr_vantage,
        add_path_send_families: vec![],
        negotiated_orf_recv: spec.negotiated_orf_recv,
        negotiated_llgr_families: spec.negotiated_llgr_families,
    })
    .await
    .unwrap();

    assert_eq!(
        query_update_group(&tx, policy_peer).await,
        "policy_peer_context"
    );
    assert_eq!(
        query_update_group(&tx, add_path_peer).await,
        "add_path_send"
    );
    assert_eq!(query_update_group(&tx, orr_peer).await, "orr_vantage");
    assert_eq!(
        query_update_group(&tx, per_client_best_peer).await,
        "per_client_best"
    );
    assert_eq!(
        query_update_group(&tx, orf_negotiated_peer).await,
        "orf_installed"
    );
    assert_eq!(
        query_peer_outbound_state(&tx, policy_peer)
            .await
            .effective_distribution_mode,
        crate::EffectiveDistributionMode::SingleBest
    );
    assert_eq!(
        query_peer_outbound_state(&tx, add_path_peer)
            .await
            .effective_distribution_mode,
        crate::EffectiveDistributionMode::AddPath
    );
    assert_eq!(
        query_peer_outbound_state(&tx, per_client_best_peer)
            .await
            .effective_distribution_mode,
        crate::EffectiveDistributionMode::PerClientBest
    );
    assert_eq!(
        query_peer_outbound_state(&tx, orf_negotiated_peer)
            .await
            .effective_distribution_mode,
        crate::EffectiveDistributionMode::SingleBest
    );
    assert_metric(
        gauge_metric_value(&metrics, "bgp_update_group_fallback_peers", &[]),
        5.0,
        "bgp_update_group_fallback_peers",
    );
    assert_metric(
        gauge_metric_value(&metrics, "bgp_update_groups", &[]),
        0.0,
        "bgp_update_groups",
    );

    drop(tx);
    handle.await.unwrap();
}

/// The RS mixed-group pin (route-server design §3): transparent
/// route-server clients share staged routes with plain eBGP peers —
/// `route_server_client` is applied per-session in transport, BELOW
/// the group staging boundary, so it is deliberately absent from the
/// manager's fingerprint inputs and two eBGP peers with the same chain
/// group regardless of it. Since the ADR-0126 Phase 3 classifier flip
/// a shareable-chain unicast-only `per_client_best` peer GROUPS too —
/// on its own key (the `per_client_best` bit separates mitigated from
/// plain staging), with no fallback reason and no fallback-gauge
/// count.
#[tokio::test]
async fn rs_transparent_peers_group_per_client_best_groups_on_own_key() {
    let metrics = BgpMetrics::new();
    let RunningManager { tx, handle } = spawn_running_manager(64, metrics.clone());

    // Conceptually: rs1/rs2 are RS-transparent members, plain is not.
    // The manager sees identical staging inputs for all three — the
    // transparency flag lives in transport (outbound attribute prep).
    let rs1 = peer_v4(Ipv4Addr::new(10, 0, 3, 1));
    let rs2 = peer_v4(Ipv4Addr::new(10, 0, 3, 2));
    let plain = peer_v4(Ipv4Addr::new(10, 0, 3, 3));
    let pcb = peer_v4(Ipv4Addr::new(10, 0, 3, 4));

    let mut rx1 = peer_up(&tx, PeerUpSpec::ebgp(rs1)).await;
    let mut rx2 = peer_up(&tx, PeerUpSpec::ebgp(rs2)).await;
    let _rx3 = peer_up(&tx, PeerUpSpec::ebgp(plain)).await;
    let mut spec = PeerUpSpec::ebgp(pcb);
    spec.per_client_best = true;
    let mut rx4 = peer_up(&tx, spec).await;

    let g1 = query_update_group(&tx, rs1).await;
    assert!(g1.starts_with("group:"), "RS-transparent peers group: {g1}");
    assert_eq!(query_update_group(&tx, rs2).await, g1);
    assert_eq!(
        query_update_group(&tx, plain).await,
        g1,
        "transparency is transport-side; shared chain ⇒ shared group"
    );
    let g_pcb = query_update_group(&tx, pcb).await;
    assert!(
        g_pcb.starts_with("group:"),
        "shareable-chain unicast-only per-client-best peer groups (ADR-0126): {g_pcb}"
    );
    assert_ne!(
        g_pcb, g1,
        "mitigated and unmitigated groups never share a table"
    );
    assert_metric(
        gauge_metric_value(&metrics, "bgp_update_group_fallback_peers", &[]),
        0.0,
        "bgp_update_group_fallback_peers",
    );
    // Grouping does not rename the selection surface: the member still
    // reports the per-client-best distribution mode.
    assert_eq!(
        query_peer_outbound_state(&tx, pcb)
            .await
            .effective_distribution_mode,
        crate::EffectiveDistributionMode::PerClientBest
    );

    // Shared staging feeds the grouped members identically; the
    // per-client-best group stages the same (sole) candidate.
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    let source = peer_v4(Ipv4Addr::new(10, 0, 3, 9));

    tx.send(registering_peer_up(source, 0)).await.unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![crate::test_support::make_route(
            prefix,
            Ipv4Addr::new(10, 0, 3, 9),
        )],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    let u1 = fixture_update(rx1.recv()).await;
    let u2 = fixture_update(rx2.recv()).await;
    let u4 = fixture_update(rx4.recv()).await;
    assert_eq!(u1.announce.len(), 1);
    assert_eq!(u1.announce[0].prefix, Prefix::V4(prefix));
    assert_eq!(u1.announce[0].attributes, u2.announce[0].attributes);
    assert_eq!(u4.announce.len(), 1);
    assert_eq!(u4.announce[0].attributes, u1.announce[0].attributes);

    drop(tx);
    handle.await.unwrap();
}

/// The ADR-0126 residual fallback, pinned: `per_client_best` on a
/// NON-unicast-only session (`VPNv4` or RT-Constrain negotiated) keeps
/// today's per-peer path with the SAME `per_client_best` reason — no
/// new reason surface — and counts toward the fallback gauge.
#[tokio::test]
async fn per_client_best_with_vpn_or_rtc_families_keeps_fallback_reason() {
    let metrics = BgpMetrics::new();
    let RunningManager { tx, handle } = spawn_running_manager(64, metrics.clone());

    let vpn_peer = peer_v4(Ipv4Addr::new(10, 0, 4, 1));
    let rtc_peer = peer_v4(Ipv4Addr::new(10, 0, 4, 2));
    for (peer, families) in [
        (
            vpn_peer,
            vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv4, Safi::MplsVpn)],
        ),
        (
            rtc_peer,
            vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv4, Safi::RtConstrain)],
        ),
    ] {
        let (out_tx, _out_rx) = mpsc::channel(64);
        tx.send(RibUpdate::PeerUp {
            supersedes: None,
            peer,
            session_id: 0,
            peer_asn: 65001,
            peer_router_id: Ipv4Addr::UNSPECIFIED,
            outbound_tx: out_tx,
            export_policy: None,
            sendable_families: families,
            is_ebgp: true,
            route_reflector_client: false,
            sole_neighbor: false,
            orr_vantage: None,
            per_client_best: true,
            interpret_rfc1997: true,
            add_path_send_families: vec![],
            negotiated_orf_recv: vec![],
            negotiated_llgr_families: vec![],
        })
        .await
        .unwrap();
    }

    assert_eq!(query_update_group(&tx, vpn_peer).await, "per_client_best");
    assert_eq!(query_update_group(&tx, rtc_peer).await, "per_client_best");
    assert_metric(
        gauge_metric_value(&metrics, "bgp_update_group_fallback_peers", &[]),
        2.0,
        "bgp_update_group_fallback_peers",
    );

    drop(tx);
    handle.await.unwrap();
}

/// Design risk 3: a no-op policy reload (ADR-0076 txn / SIGHUP rpol
/// overlay reinstalling a content-identical chain through
/// `ReplacePeerExportPolicy`) must keep the group key stable and must
/// NOT count as a regroup — content-equality keying, not instance
/// identity. A materially different chain must regroup.
#[tokio::test]
async fn content_identical_policy_replace_is_key_stable() {
    let metrics = BgpMetrics::new();
    let RunningManager { tx, handle } = spawn_running_manager(64, metrics.clone());

    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let peer = peer_v4(Ipv4Addr::new(10, 0, 2, 1));
    let mut spec = PeerUpSpec::ibgp(peer);
    spec.export_policy = Some(deny_chain(prefix));
    let _out_rx = peer_up(&tx, spec).await;

    assert_eq!(query_update_group(&tx, peer).await, "group:0");
    assert_metric(regroups_total(&metrics), 0.0, "regroups_total");
    assert_metric(
        gauge_metric_value(&metrics, "bgp_update_group_interned_chains", &[]),
        1.0,
        "bgp_update_group_interned_chains",
    );
    assert_metric(
        gauge_metric_value(&metrics, "bgp_update_group_keys", &[]),
        1.0,
        "bgp_update_group_keys",
    );

    // Reinstall a content-identical chain: freshly constructed, so a
    // distinct instance with a cold compiled-IR cache. Same content ⇒
    // same interned index ⇒ identical key ⇒ no regroup.
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(RibUpdate::ReplacePeerExportPolicy {
        expected_registration: None,
        peer,
        export_policy: Some(deny_chain(prefix)),
        reply: reply_tx,
    })
    .await
    .unwrap();
    assert_eq!(reply_rx.await.unwrap(), Ok(()));

    assert_eq!(
        query_update_group(&tx, peer).await,
        "group:0",
        "content-identical reinstall must not move the peer"
    );
    assert_metric(
        regroups_total(&metrics),
        0.0,
        "content-identical reinstall must not count as a regroup",
    );
    assert_metric(
        gauge_metric_value(&metrics, "bgp_update_group_interned_chains", &[]),
        1.0,
        "content-identical reinstall must not grow the interned-chain registry",
    );

    // A materially different chain regroups the peer.
    let other = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(RibUpdate::ReplacePeerExportPolicy {
        expected_registration: None,
        peer,
        export_policy: Some(deny_chain(other)),
        reply: reply_tx,
    })
    .await
    .unwrap();
    assert_eq!(reply_rx.await.unwrap(), Ok(()));

    assert_eq!(query_update_group(&tx, peer).await, "group:1");
    assert_metric(regroups_total(&metrics), 1.0, "regroups_total");
    // Allocation count advances even though the old key is gone.
    assert_metric(
        gauge_metric_value(&metrics, "bgp_update_group_interned_chains", &[]),
        1.0,
        "bgp_update_group_interned_chains after a content change",
    );
    assert_metric(
        gauge_metric_value(&metrics, "bgp_update_group_keys", &[]),
        2.0,
        "bgp_update_group_keys after a content change",
    );

    // And replacing with a peer-context chain moves it to the fallback
    // path with the recorded reason (also a regroup).
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(RibUpdate::ReplacePeerExportPolicy {
        expected_registration: None,
        peer,
        export_policy: Some(peer_context_chain()),
        reply: reply_tx,
    })
    .await
    .unwrap();
    assert_eq!(reply_rx.await.unwrap(), Ok(()));
    assert_eq!(query_update_group(&tx, peer).await, "policy_peer_context");
    assert_metric(regroups_total(&metrics), 2.0, "regroups_total");
    assert_metric(
        gauge_metric_value(&metrics, "bgp_update_group_fallback_peers", &[]),
        1.0,
        "bgp_update_group_fallback_peers",
    );

    drop(tx);
    handle.await.unwrap();
}

#[test]
fn regroup_destination_build_follows_last_member_leave() {
    let (mut manager, peers, _receivers) = direct_clean_transition_manager(1, 2, None);
    let peer = peers[0];
    let old_gid = manager.grouped_member_of(peer).unwrap();
    assert_eq!(manager.group_ribs.len(), 1);
    assert_eq!(manager.group_ribs[&old_gid].members.len(), 1);
    assert_eq!(manager.group_ribs[&old_gid].table.len(), 2);
    let builds = Arc::new(Mutex::new(Vec::new()));
    manager.replacement_readiness_test_hook = Some(Arc::new({
        let builds = Arc::clone(&builds);
        move |site| {
            if site.starts_with("destination_build_") {
                builds.lock().unwrap().push(site);
            }
        }
    }));

    manager
        .replace_peer_export_policy_synchronously(peer, Some(community_chain(0xFDE8_2102)))
        .unwrap();

    let new_gid = manager.grouped_member_of(peer).unwrap();
    assert_ne!(new_gid, old_gid);
    assert_eq!(
        *builds.lock().unwrap(),
        ["destination_build_without_installed_tables"],
        "the last OLD member/table must retire before the absent destination is built"
    );
    assert!(!manager.group_ribs.contains_key(&old_gid));
    assert_eq!(manager.group_ribs[&new_gid].members, HashSet::from([peer]));
    assert_eq!(manager.group_ribs[&new_gid].table.len(), 2);
}

#[test]
fn regroup_destination_absent_after_owned_refusal() {
    let (mut manager, peer, old_gid, mut output) = super::evpn_group_storage::fixture();
    let route = super::evpn_group_storage::received(100);
    manager
        .ribs
        .entry(route.peer)
        .or_insert_with(|| AdjRibIn::new(route.peer));
    manager.process_evpn_announce_chunk(route.peer, vec![route.clone()]);
    assert_eq!(
        output
            .try_recv()
            .map(delivered)
            .unwrap()
            .evpn_announce
            .len(),
        1
    );
    assert!(manager.capture_shared_evpn_admitted(peer));
    let handle = manager.evpn_recovery_handle(peer).unwrap();
    assert_eq!(
        manager.evpn_recovery.proof_keys(handle).unwrap(),
        Some(vec![route.key()])
    );
    // Retained actual OLD remains complete, but the body projection cannot
    // seed a private destination. Refusal must keep the existing owner.
    manager
        .group_ribs
        .get_mut(&old_gid)
        .unwrap()
        .evpn_inputs
        .clear();
    manager
        .replace_peer_export_policy_synchronously(peer, Some(community_chain(0xFDE8_2102)))
        .unwrap();
    let crate::manager::update_groups::GroupMembership::Grouped(destination) =
        manager.compute_update_group_membership(peer)
    else {
        panic!("groupable policy destination");
    };
    assert_ne!(destination, old_gid);
    assert_eq!(manager.grouped_member_of(peer), Some(old_gid));
    assert_eq!(manager.group_ribs[&old_gid].members, HashSet::from([peer]));
    assert!(
        manager.group_ribs[&old_gid]
            .table
            .get_evpn(&route.key())
            .is_some()
    );
    assert!(manager.evpn_recovery_reset_pending(peer));
    assert!(manager.dirty_peers.contains(&peer));
    assert!(
        !manager.group_ribs.contains_key(&destination),
        "an owned precommit refusal must not leave a memberless destination table"
    );
    assert!(output.try_recv().map(delivered).is_err());
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "the scaling regression keeps every cohort counter assertion in one fixture"
)]
async fn clean_policy_transition_builds_and_probes_once_per_wire_cohort() {
    const MEMBER_COUNT: usize = 8;
    const ROUTE_COUNT: usize = 32;

    let metrics = BgpMetrics::new();
    let (tx, rx) = mpsc::channel(128);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, metrics.clone());
    // This test proves the multi-poll seam exists in the LIVE actor (poll
    // accounting, readiness interleaving), so pin the flush budget to zero:
    // one test-sized stride per poll, exactly as before the budget loops.
    manager.flush_poll_budget = std::time::Duration::ZERO;
    let roster = manager.export_roster();
    let handle = tokio::spawn(manager.run());
    let probes = Arc::new(AtomicUsize::new(0));
    let reuses = Arc::new(AtomicUsize::new(0));
    let old_policy = community_chain(0xFDE8_0001);
    let next_policy = community_chain(0xFDE8_0002);
    let mut peers = Vec::new();
    let mut receivers = Vec::new();

    for index in 0..MEMBER_COUNT {
        let peer = peer_v4(Ipv4Addr::new(10, 20, 0, u8::try_from(index + 1).unwrap()));
        peers.push(peer);
        let mut spec = PeerUpSpec::ibgp(peer);
        spec.route_reflector_client = true;
        spec.export_policy = Some(old_policy.clone());
        receivers.push(
            peer_up_with_cohort_encoder(
                &tx,
                spec,
                Arc::new(CohortExactEncoder {
                    owner: u64::try_from(index + 1).unwrap(),
                    profile: 7,
                    max_len: if index % 2 == 0 { 4_096 } else { 65_535 },
                    generation: AtomicUsize::new(0),
                    advance_generation: false,
                    probes: Arc::clone(&probes),
                    reuses: Arc::clone(&reuses),
                }),
            )
            .await,
        );
    }

    let source = Ipv4Addr::new(192, 0, 2, 9);
    let announced = (0..ROUTE_COUNT)
        .map(|index| {
            crate::test_support::make_route(
                Ipv4Prefix::new(Ipv4Addr::new(198, 51, u8::try_from(index).unwrap(), 0), 24),
                source,
            )
        })
        .collect();

    tx.send(registering_peer_up(peer_v4(source), 0))
        .await
        .unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(source),
        announced,
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    for receiver in &mut receivers {
        let initial = fixture_update(receiver.recv()).await;
        assert_eq!(initial.announce.len(), ROUTE_COUNT);
    }
    probes.store(0, Ordering::Relaxed);
    reuses.store(0, Ordering::Relaxed);
    // Poison the gauge so a clean reload that forgets to republish leaves a
    // visibly wrong value even though the route count itself does not change.
    for &peer in &peers {
        metrics.set_outbound_prefix_usage(&peer.to_string(), "ipv4_unicast", 1, false);
    }

    let (reply, response) = oneshot::channel();
    tx.send(RibUpdate::ReplacePeerExportPolicies {
        preparation: None,
        replacements: peers
            .iter()
            .map(|&peer| crate::update::PeerExportPolicyReplacement {
                original_registration: None,
                peer,
                export_policy: Some(next_policy.clone()),
            })
            .collect(),
        reply,
    })
    .await
    .unwrap();
    assert_eq!(
        response.await.unwrap(),
        Ok(crate::update::ExportPolicyCohortOutcome::Committed)
    );
    assert_metric(
        policy_transition_outcome_total(&metrics, "committed"),
        1.0,
        "committed transition records exactly one terminal outcome",
    );
    super::assert_paced_fallbacks(&metrics, &[("policy_inventory", "inventory_missing", 1.0)]);
    let transition_hits = (ROUTE_COUNT as u64, ROUTE_COUNT as u64);
    for &peer in &peers {
        assert_eq!(
            query_first_export_term_hits(&tx, &roster, peer).await,
            transition_hits,
            "every installed member must expose the destination group's staged evaluations"
        );
    }

    let mut updates = Vec::new();
    for receiver in &mut receivers {
        let update = fixture_update(receiver.recv()).await;
        assert_eq!(update.announce.len(), ROUTE_COUNT);
        updates.push(update);
    }
    for update in &updates[1..] {
        assert!(Arc::ptr_eq(&updates[0].announce, &update.announce));
        assert!(Arc::ptr_eq(
            &updates[0].next_hop_override,
            &update.next_hop_override
        ));
    }
    for &peer in &peers {
        assert_eq!(
            super::outbound_usage_reload::gauge(
                &metrics,
                "bgp_outbound_prefix_usage",
                peer,
                "ipv4_unicast",
            ),
            Some(f64::from(u32::try_from(ROUTE_COUNT).unwrap())),
            "{peer} usage right after the clean reload"
        );
    }
    assert_eq!(
        probes.load(Ordering::Relaxed),
        ROUTE_COUNT,
        "full exact probes scale with routes times compatible wire profiles"
    );
    assert_eq!(
        reuses.load(Ordering::Relaxed),
        MEMBER_COUNT - 1,
        "each compatible member must recheck only the cohort maximum length"
    );

    let (stats_reply, stats_response) = oneshot::channel();
    tx.send(RibUpdate::TestQueryPolicyTransitionStats { reply: stats_reply })
        .await
        .unwrap();
    let (plans, full_probes, materialized, max_slice_ns, actor_polls) =
        stats_response.await.unwrap();
    assert_eq!(plans, 1);
    assert_eq!(full_probes, ROUTE_COUNT);
    assert_eq!(materialized, ROUTE_COUNT);
    assert!(max_slice_ns > 0);
    assert!(
        actor_polls >= ROUTE_COUNT,
        "the test-only one-route budget must require multiple real actor polls"
    );
    let poll_counts = histogram_sample_counts_by_label(
        &metrics,
        "bgp_rib_policy_transition_actor_poll_duration_seconds",
        "poll_kind",
    );
    assert_eq!(
        poll_counts,
        BTreeMap::from([
            (
                "bounded".to_owned(),
                u64::try_from(actor_polls - 4).unwrap()
            ),
            // MEMBER_COUNT members fit one COMMIT_MEMBERS_PER_POLL batch.
            ("commit".to_owned(), 1),
            ("finalize".to_owned(), 1),
            ("prefix_snapshot".to_owned(), 2),
        ])
    );
    assert_eq!(
        poll_counts.values().sum::<u64>(),
        u64::try_from(actor_polls).unwrap()
    );
    let destination_group = query_update_group(&tx, peers[0]).await;
    assert_ne!(destination_group, "group:0");
    assert!(destination_group.starts_with("group:"));
    for &peer in &peers {
        assert_eq!(query_update_group(&tx, peer).await, destination_group);
    }

    let later_prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(source),
        announced: vec![crate::test_support::make_route(later_prefix, source)],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    for receiver in &mut receivers {
        let update = fixture_update(receiver.recv()).await;
        assert_eq!(update.announce.len(), 1);
        assert_eq!(update.announce[0].prefix, Prefix::V4(later_prefix));
    }
    for peer in peers {
        assert_eq!(
            query_first_export_term_hits(&tx, &roster, peer).await,
            (transition_hits.0 + 1, transition_hits.1 + 1),
            "later group evaluations must advance every installed member's shared counters"
        );
    }

    drop(tx);
    handle.await.unwrap();
}

async fn divergent_group_handoff_count(members: u8) -> f64 {
    let metrics = BgpMetrics::new();
    let RunningManager { tx, handle } = spawn_running_manager(32, metrics.clone());
    let probes = Arc::new(AtomicUsize::new(0));
    let reuses = Arc::new(AtomicUsize::new(0));
    let peers: Vec<_> = (1..=members)
        .map(|last| IpAddr::V4(Ipv4Addr::new(10, 40, 0, last)))
        .collect();
    let old_policies = [community_chain(0xFDE8_1001), community_chain(0xFDE8_1002)];
    let next_policy = community_chain(0xFDE8_1003);
    let mut receivers = Vec::new();
    for (index, peer) in peers.iter().copied().enumerate() {
        let mut spec = PeerUpSpec::ibgp(PeerId::from_addr(peer));
        spec.route_reflector_client = true;
        spec.export_policy = Some(old_policies[usize::from(index + 1 == peers.len())].clone());
        receivers.push(
            peer_up_with_cohort_encoder(
                &tx,
                spec,
                Arc::new(CohortExactEncoder {
                    owner: u64::try_from(index + 1).unwrap(),
                    profile: 41,
                    max_len: 4_096,
                    generation: AtomicUsize::new(0),
                    advance_generation: false,
                    probes: Arc::clone(&probes),
                    reuses: Arc::clone(&reuses),
                }),
            )
            .await,
        );
    }
    let source_groups = [
        query_update_group(&tx, PeerId::from_addr(peers[0])).await,
        query_update_group(&tx, PeerId::from_addr(peers[peers.len() - 1])).await,
    ];
    assert_ne!(source_groups[0], source_groups[1]);

    let (reply, response) = oneshot::channel();
    tx.send(RibUpdate::ReplacePeerExportPolicies {
        preparation: None,
        replacements: peers
            .iter()
            .map(|&peer| crate::update::PeerExportPolicyReplacement {
                original_registration: None,
                peer: PeerId::from_addr(peer),
                export_policy: Some(next_policy.clone()),
            })
            .collect(),
        reply,
    })
    .await
    .unwrap();
    assert_eq!(
        response.await.unwrap().unwrap(),
        crate::update::ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply {
            prepared_batch: None
        }
    );
    assert_eq!(
        query_update_group(&tx, PeerId::from_addr(peers[0])).await,
        source_groups[0]
    );
    assert_eq!(
        query_update_group(&tx, PeerId::from_addr(peers[peers.len() - 1])).await,
        source_groups[1]
    );
    assert!(
        receivers
            .iter_mut()
            .all(|receiver| receiver.try_recv().map(delivered).is_err())
    );
    assert_eq!(
        query_uncommitted_policy_transition_groups(&tx).await,
        0,
        "a divergent source edge must not retain a staged destination"
    );

    drop(tx);
    handle.await.unwrap();
    counter_metric_value(
        &metrics,
        "bgp_rib_paced_fallback_total",
        &[("job", "clean_transition"), ("cause", "group_changed")],
    )
}

#[tokio::test]
async fn clean_policy_transition_falls_back_for_distinct_runtime_group_edges() {
    // Each actor returns one authoritative handoff after inspecting the last member.
    let counts = [
        divergent_group_handoff_count(8).await,
        divergent_group_handoff_count(32).await,
    ];
    assert_eq!(
        counts,
        [1.0, 1.0],
        "count each cohort handoff once at K=8 and K=32"
    );
}

#[tokio::test(start_paused = true)]
#[expect(
    clippy::too_many_lines,
    reason = "the residue regression constructs an unrelated saturated member and proves the batch reply boundary"
)]
async fn clean_policy_transition_replies_for_cohort_and_leaves_unrelated_debt_visible() {
    let metrics = BgpMetrics::new();
    let RunningManager { tx, handle } = spawn_running_manager(64, metrics.clone());
    let probes = Arc::new(AtomicUsize::new(0));
    let reuses = Arc::new(AtomicUsize::new(0));
    let old_policy = community_chain(0xFDE8_1101);
    let next_policy = community_chain(0xFDE8_1102);
    let cohort = [
        IpAddr::V4(Ipv4Addr::new(10, 41, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 41, 0, 2)),
    ];
    let mut cohort_receivers = Vec::new();
    for (index, peer) in cohort.iter().copied().enumerate() {
        let mut spec = PeerUpSpec::ibgp(PeerId::from_addr(peer));
        spec.route_reflector_client = true;
        spec.export_policy = Some(old_policy.clone());
        cohort_receivers.push(
            peer_up_with_cohort_encoder(
                &tx,
                spec,
                Arc::new(CohortExactEncoder {
                    owner: u64::try_from(index + 1).unwrap(),
                    profile: 43,
                    max_len: 4_096,
                    generation: AtomicUsize::new(0),
                    advance_generation: false,
                    probes: Arc::clone(&probes),
                    reuses: Arc::clone(&reuses),
                }),
            )
            .await,
        );
    }

    let dirty_peer = peer_v4(Ipv4Addr::new(10, 41, 0, 3));
    tx.send(RibUpdate::SetPeerExportEncoder {
        peer: dirty_peer,
        session_id: 0,
        encoder: Arc::new(CohortExactEncoder {
            owner: 3,
            profile: 43,
            max_len: 4_096,
            generation: AtomicUsize::new(0),
            advance_generation: false,
            probes: Arc::clone(&probes),
            reuses: Arc::clone(&reuses),
        }),
    })
    .await
    .unwrap();
    let mut dirty_spec = PeerUpSpec::ibgp(dirty_peer);
    dirty_spec.route_reflector_client = true;
    let mut dirty_receiver = peer_up_with_capacity(&tx, dirty_spec, 1).await;
    let source = Ipv4Addr::new(192, 0, 2, 41);
    let first_prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 121, 0), 24);
    let second_prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 122, 0), 24);
    tx.send(registering_peer_up(peer_v4(source), 0))
        .await
        .unwrap();
    let send_routes = async |announced: Vec<crate::route::Route>, withdrawn: Vec<(Prefix, u32)>| {
        tx.send(RibUpdate::RoutesReceived {
            session_id: 0,
            peer: peer_v4(source),
            announced,
            withdrawn,
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        })
        .await
        .unwrap();
    };
    let make_route = |prefix| crate::test_support::make_route(prefix, source);
    // Barriers between sends: queued messages would coalesce into one
    // distribution window and never jam the dirty peer's channel.
    send_routes(vec![make_route(first_prefix)], vec![]).await;
    let _ = query_best_routes(&tx).await;
    send_routes(vec![make_route(second_prefix)], vec![]).await;
    let _ = query_best_routes(&tx).await;
    send_routes(vec![], vec![(Prefix::V4(first_prefix), 0)]).await;
    let (health_reply, health_response) = oneshot::channel();
    tx.send(RibUpdate::TestQueryOutboundHealth {
        reply: health_reply,
    })
    .await
    .unwrap();
    let (dirty, _, group_dirty, _, _, _) = health_response.await.unwrap();
    assert_eq!((dirty, group_dirty), (1, 1));
    assert!(
        gauge_metric_value(&metrics, "bgp_update_group_residue_entries", &[]) > 0.0,
        "withdrawal residue must exist before the clean cohort commit"
    );
    let initially_delivered = fixture_update(dirty_receiver.recv()).await;
    assert_eq!(initially_delivered.announce.len(), 1);
    for receiver in &mut cohort_receivers {
        while receiver.try_recv().map(delivered).is_ok() {}
    }

    let (reply, response) = oneshot::channel();
    tx.send(RibUpdate::ReplacePeerExportPolicies {
        preparation: None,
        replacements: cohort
            .iter()
            .map(|&peer| crate::update::PeerExportPolicyReplacement {
                original_registration: None,
                peer: PeerId::from_addr(peer),
                export_policy: Some(next_policy.clone()),
            })
            .collect(),
        reply,
    })
    .await
    .unwrap();
    assert_eq!(
        response.await.unwrap().unwrap(),
        crate::update::ExportPolicyCohortOutcome::Committed
    );

    for receiver in &mut cohort_receivers {
        let committed = delivered(receiver.try_recv().expect("cohort output before reply"));
        assert_eq!(committed.announce.len(), 1);
        assert_eq!(committed.announce[0].prefix, Prefix::V4(second_prefix));
        assert!(committed.announce[0].attributes.iter().any(|attribute| {
            matches!(attribute, PathAttribute::Communities(values) if values.contains(&0xFDE8_1102))
        }));
    }
    assert!(matches!(
        dirty_receiver.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    let (reply, response) = oneshot::channel();
    tx.send(RibUpdate::QueryOutboundConvergence { reply })
        .await
        .unwrap();
    assert_eq!(response.await.unwrap().pending_peers, 1);
    assert_metric(
        gauge_metric_value(&metrics, "bgp_rib_outbound_dirty_peers", &[]),
        1.0,
        "unrelated debt remains observable after the reply",
    );
    assert!(gauge_metric_value(&metrics, "bgp_update_group_residue_entries", &[]) > 0.0);

    tokio::time::advance(std::time::Duration::from_secs(1)).await;
    let healed = fixture_update(dirty_receiver.recv()).await;
    assert!(
        healed
            .unicast_withdrawals()
            .copied()
            .collect::<Vec<_>>()
            .contains(&(Prefix::V4(first_prefix), 0)),
        "the resync tick must emit the unrelated withdrawal residue"
    );
    assert!(
        healed
            .announce
            .iter()
            .any(|route| route.prefix == Prefix::V4(second_prefix))
    );

    let (reply, response) = oneshot::channel();
    tx.send(RibUpdate::QueryOutboundConvergence { reply })
        .await
        .unwrap();
    assert_eq!(response.await.unwrap().pending_peers, 0);
    assert_metric(
        gauge_metric_value(&metrics, "bgp_rib_outbound_dirty_peers", &[]),
        0.0,
        "dirty peers after the tick",
    );
    assert_metric(
        gauge_metric_value(&metrics, "bgp_update_group_residue_entries", &[]),
        0.0,
        "residue after the tick",
    );

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "the existing-destination regression checks every grouped counter handle before and after later staging"
)]
async fn clean_policy_transition_existing_destination_shares_every_members_counters() {
    let (RunningManager { tx, handle }, roster) =
        spawn_running_manager_with_roster(64, BgpMetrics::new());
    let probes = Arc::new(AtomicUsize::new(0));
    let reuses = Arc::new(AtomicUsize::new(0));
    let old_policy = community_chain(0xFDE8_0001);
    let next_policy = community_chain(0xFDE8_0002);
    let moving = [
        peer_v4(Ipv4Addr::new(10, 27, 0, 1)),
        peer_v4(Ipv4Addr::new(10, 27, 0, 2)),
    ];
    let destination_member = peer_v4(Ipv4Addr::new(10, 27, 0, 3));
    let mut moving_receivers = Vec::new();
    for (index, peer) in moving.iter().copied().enumerate() {
        let mut spec = PeerUpSpec::ibgp(peer);
        spec.route_reflector_client = true;
        spec.export_policy = Some(old_policy.clone());
        moving_receivers.push(
            peer_up_with_cohort_encoder(
                &tx,
                spec,
                Arc::new(CohortExactEncoder {
                    owner: u64::try_from(index + 1).unwrap(),
                    profile: 31,
                    max_len: 4_096,
                    generation: AtomicUsize::new(0),
                    advance_generation: false,
                    probes: Arc::clone(&probes),
                    reuses: Arc::clone(&reuses),
                }),
            )
            .await,
        );
    }
    let mut destination_spec = PeerUpSpec::ibgp(destination_member);
    destination_spec.route_reflector_client = true;
    destination_spec.export_policy = Some(next_policy.clone());
    let mut destination_receiver = peer_up_with_cohort_encoder(
        &tx,
        destination_spec,
        Arc::new(CohortExactEncoder {
            owner: 3,
            profile: 31,
            max_len: 4_096,
            generation: AtomicUsize::new(0),
            advance_generation: false,
            probes: Arc::clone(&probes),
            reuses: Arc::clone(&reuses),
        }),
    )
    .await;

    let source = Ipv4Addr::new(192, 0, 2, 17);
    let first_prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 53, 0, 0), 24);

    tx.send(registering_peer_up(peer_v4(source), 0))
        .await
        .unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(source),
        announced: vec![crate::test_support::make_route(first_prefix, source)],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    for receiver in &mut moving_receivers {
        assert_eq!(fixture_update(receiver.recv()).await.announce.len(), 1);
    }
    assert_eq!(
        destination_receiver
            .recv()
            .await
            .map(delivered)
            .unwrap()
            .announce
            .len(),
        1
    );

    let (reply, response) = oneshot::channel();
    tx.send(RibUpdate::ReplacePeerExportPolicies {
        preparation: None,
        replacements: moving
            .iter()
            .map(|&peer| crate::update::PeerExportPolicyReplacement {
                original_registration: None,
                peer,
                export_policy: Some(next_policy.clone()),
            })
            .collect(),
        reply,
    })
    .await
    .unwrap();
    assert_eq!(
        response.await.unwrap(),
        Ok(crate::update::ExportPolicyCohortOutcome::Committed)
    );
    for receiver in &mut moving_receivers {
        assert_eq!(fixture_update(receiver.recv()).await.announce.len(), 1);
    }
    assert!(destination_receiver.try_recv().map(delivered).is_err());

    for peer in moving.into_iter().chain([destination_member]) {
        assert_eq!(query_update_group(&tx, peer).await, "group:1");
        assert_eq!(
            query_first_export_term_hits(&tx, &roster, peer).await,
            (1, 1),
            "every member must expose the maintained destination group's counter instance"
        );
    }

    let later_prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 53, 1, 0), 24);
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(source),
        announced: vec![crate::test_support::make_route(later_prefix, source)],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    for receiver in &mut moving_receivers {
        assert_eq!(fixture_update(receiver.recv()).await.announce.len(), 1);
    }
    assert_eq!(
        destination_receiver
            .recv()
            .await
            .map(delivered)
            .unwrap()
            .announce
            .len(),
        1
    );
    for peer in moving.into_iter().chain([destination_member]) {
        assert_eq!(
            query_first_export_term_hits(&tx, &roster, peer).await,
            (2, 2),
            "later staging must advance every member's shared counter view"
        );
    }

    drop(tx);
    handle.await.unwrap();
}

/// Dedicated readiness beats a saturated general-query lane while a
/// transition is owned, general queries are served from the pre-commit
/// state in bounded per-poll slices rather than parked behind the whole
/// transition, and the terminal commit releases everything.
#[tokio::test(flavor = "current_thread", start_paused = true)]
#[expect(
    clippy::too_many_lines,
    reason = "the scheduler regression pins dedicated readiness, bounded general-query service, and terminal release in one transaction"
)]
async fn clean_policy_transition_isolates_readiness_from_general_query_flood() {
    const ROUTE_COUNT: usize = 32;
    const QUERY_FLOOD: usize = 128;
    let (tx, rx) = mpsc::channel(128);
    let (query_tx, query_rx) = mpsc::channel(QUERY_FLOOD);
    let (readiness_tx, readiness_rx) = mpsc::channel(8);
    let metrics = BgpMetrics::new();
    let manager = RibManager::new(rx, query_rx, None, None, metrics.clone())
        .with_readiness_queries(readiness_rx);
    let handle = tokio::spawn(manager.run());
    let probes = Arc::new(AtomicUsize::new(0));
    let reuses = Arc::new(AtomicUsize::new(0));
    let old_policy = community_chain(0xFDE8_1001);
    let next_policy = community_chain(0xFDE8_1002);
    let peers = [
        IpAddr::V4(Ipv4Addr::new(10, 25, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 25, 0, 2)),
    ];
    let mut receivers = Vec::new();
    for (index, peer) in peers.iter().copied().enumerate() {
        let mut spec = PeerUpSpec::ibgp(PeerId::from_addr(peer));
        spec.route_reflector_client = true;
        spec.export_policy = Some(old_policy.clone());
        receivers.push(
            peer_up_with_cohort_encoder(
                &tx,
                spec,
                Arc::new(CohortExactEncoder {
                    owner: u64::try_from(index + 1).unwrap(),
                    profile: 23,
                    max_len: 4_096,
                    generation: AtomicUsize::new(0),
                    advance_generation: false,
                    probes: Arc::clone(&probes),
                    reuses: Arc::clone(&reuses),
                }),
            )
            .await,
        );
    }
    let source = Ipv4Addr::new(192, 0, 2, 14);

    tx.send(registering_peer_up(peer_v4(source), 0))
        .await
        .unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(source),
        announced: (0..ROUTE_COUNT)
            .map(|index| {
                crate::test_support::make_route(
                    Ipv4Prefix::new(Ipv4Addr::new(198, 52, u8::try_from(index).unwrap(), 0), 24),
                    source,
                )
            })
            .collect(),
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    for receiver in &mut receivers {
        assert_eq!(
            fixture_update(receiver.recv()).await.announce.len(),
            ROUTE_COUNT
        );
    }

    let replacements = peers
        .iter()
        .map(|&peer| crate::update::PeerExportPolicyReplacement {
            original_registration: None,
            peer: PeerId::from_addr(peer),
            export_policy: Some(next_policy.clone()),
        })
        .collect::<Vec<_>>();
    let (reply, mut response) = oneshot::channel();
    tx.send(RibUpdate::ReplacePeerExportPolicies {
        preparation: None,
        replacements,
        reply,
    })
    .await
    .unwrap();

    // The zero-label gauge is the production ownership barrier. On this
    // current-thread runtime the actor yields after each transition poll, so
    // observing 1 proves the transition owns the actor before the flood below.
    while (gauge_metric_value(&metrics, "bgp_rib_policy_transition_in_progress", &[]) - 1.0).abs()
        >= f64::EPSILON
    {
        tokio::task::yield_now().await;
    }
    assert!(matches!(
        response.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));

    let mut general_replies = Vec::with_capacity(QUERY_FLOOD);
    for _ in 0..QUERY_FLOOD {
        let (reply, response) = oneshot::channel();
        query_tx
            .send(RibUpdate::QueryLocRibCount { reply })
            .await
            .unwrap();
        general_replies.push(response);
    }
    assert_eq!(
        query_tx.capacity(),
        0,
        "general query lane must be saturated"
    );

    let (readiness_reply, readiness_response) = oneshot::channel();
    readiness_tx
        .send(crate::update::RibReadinessQuery::LocRibCount {
            reply: readiness_reply,
            enqueued: std::time::Instant::now(),
        })
        .await
        .unwrap();
    tokio::time::advance(std::time::Duration::from_millis(29_999)).await;
    assert_eq!(
        tokio::time::timeout(std::time::Duration::from_millis(200), readiness_response)
            .await
            .expect("dedicated readiness must beat the core deadline")
            .unwrap(),
        Ok(ROUTE_COUNT),
        "a legitimately progressing transition stays ready below the ownership limit"
    );
    assert_metric(
        gauge_metric_value(&metrics, "bgp_rib_policy_transition_in_progress", &[]),
        1.0,
        "transition remains owned while readiness overtakes the query flood",
    );
    // The flood is served from the pre-commit state in bounded slices — at
    // most one `QUERY_BUDGET_PER_CHUNK` budget per transition poll — so it
    // can neither delay readiness nor be drained ahead of it. Every answer
    // is the pre-commit table (identical for a count query).
    let polls: u64 = histogram_sample_counts_by_label(
        &metrics,
        "bgp_rib_policy_transition_actor_poll_duration_seconds",
        "poll_kind",
    )
    .values()
    .sum();
    let mut answered = 0_usize;
    general_replies = general_replies
        .into_iter()
        .filter_map(|mut reply| match reply.try_recv() {
            Ok(count) => {
                assert_eq!(count, ROUTE_COUNT);
                answered += 1;
                None
            }
            Err(oneshot::error::TryRecvError::Empty) => Some(reply),
            Err(oneshot::error::TryRecvError::Closed) => panic!("general query dropped"),
        })
        .collect();
    assert!(
        answered <= usize::try_from(polls).unwrap() * super::super::QUERY_BUDGET_PER_CHUNK,
        "general queries are served in one bounded budget per transition poll \
         (answered {answered} across {polls} polls)"
    );
    assert!(
        receivers
            .iter_mut()
            .all(|receiver| receiver.try_recv().map(delivered).is_err())
    );
    assert!(matches!(
        response.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));

    let (stalled_reply, stalled_response) = oneshot::channel();
    readiness_tx
        .send(crate::update::RibReadinessQuery::LocRibCount {
            reply: stalled_reply,
            enqueued: std::time::Instant::now(),
        })
        .await
        .unwrap();
    tokio::time::advance(std::time::Duration::from_millis(1)).await;
    assert_eq!(
        tokio::time::timeout(std::time::Duration::from_millis(200), stalled_response)
            .await
            .expect("stalled readiness verdict must beat the core deadline")
            .unwrap(),
        Err(crate::update::RibReadinessError::PolicyTransitionStalled),
        "readiness must fail closed at the 30-second ownership limit"
    );
    assert!(matches!(
        response.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));

    assert_eq!(
        response.await.unwrap(),
        Ok(crate::update::ExportPolicyCohortOutcome::Committed)
    );
    assert_metric(
        gauge_metric_value(&metrics, "bgp_rib_policy_transition_in_progress", &[]),
        0.0,
        "commit clears transition ownership",
    );

    let (recovered_reply, recovered_response) = oneshot::channel();
    readiness_tx
        .send(crate::update::RibReadinessQuery::LocRibCount {
            reply: recovered_reply,
            enqueued: std::time::Instant::now(),
        })
        .await
        .unwrap();
    assert_eq!(
        tokio::time::timeout(std::time::Duration::from_millis(200), recovered_response)
            .await
            .expect("terminal transition must restore readiness immediately")
            .unwrap(),
        Ok(ROUTE_COUNT)
    );
    for receiver in &mut receivers {
        assert_eq!(
            fixture_update(receiver.recv()).await.announce.len(),
            ROUTE_COUNT
        );
    }
    for reply in general_replies {
        assert_eq!(reply.await.unwrap(), ROUTE_COUNT);
    }
    let destination_group = query_update_group(&query_tx, PeerId::from_addr(peers[0])).await;
    assert_ne!(destination_group, "group:0");
    assert!(destination_group.starts_with("group:"));
    assert_eq!(
        query_update_group(&query_tx, PeerId::from_addr(peers[1])).await,
        destination_group
    );

    drop(tx);
    drop(query_tx);
    drop(readiness_tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn rejected_policy_transition_batches_leave_observability_idle() {
    let (_tx, rx) = mpsc::channel(1);
    let metrics = BgpMetrics::new();
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, metrics.clone());

    let (empty_reply, empty_response) = oneshot::channel();
    manager.handle_replace_peer_export_policies(None, Vec::new(), empty_reply);
    assert_eq!(
        empty_response.await.unwrap(),
        Ok(crate::update::ExportPolicyCohortOutcome::Committed)
    );

    // LAN-2512: an unregistered member is skipped, not rejected, so a batch
    // naming only unregistered peers settles like an empty one.
    let (unregistered_reply, unregistered_response) = oneshot::channel();
    manager.handle_replace_peer_export_policies(
        None,
        vec![crate::update::PeerExportPolicyReplacement {
            original_registration: None,
            peer: PeerId::from_addr("192.0.2.250".parse().unwrap()),
            export_policy: None,
        }],
        unregistered_reply,
    );
    assert_eq!(
        unregistered_response.await.unwrap(),
        Ok(crate::update::ExportPolicyCohortOutcome::Committed)
    );

    assert_metric(
        gauge_metric_value(&metrics, "bgp_rib_policy_transition_in_progress", &[]),
        0.0,
        "empty and all-unregistered batches never acquire transition ownership",
    );
    assert_metric(
        gauge_metric_value(
            &metrics,
            "bgp_rib_policy_transition_last_duration_milliseconds",
            &[],
        ),
        0.0,
        "non-started batches do not create a terminal duration",
    );
    for outcome in ["committed", "fallback_handoff", "fallback_cleanup_error"] {
        assert_metric(
            policy_transition_outcome_total(&metrics, outcome),
            0.0,
            "non-started batches do not record a transition outcome",
        );
    }
}

#[tokio::test(start_paused = true)]
async fn cleanup_error_transition_outcome_records_once_and_resets_gauges() {
    let (mut manager, peers, _receivers) = direct_clean_transition_manager(2, 1, None);
    let metrics = manager.metrics.clone();
    let target = community_chain(0xfde8_2115);
    let response = start_clean_transition(&mut manager, &peers, &target);
    for _ in 0..2 {
        assert_eq!(step_parked_transition(&mut manager).1, "continue");
    }
    let destination = manager
        .group_ribs
        .values_mut()
        .find(|group| group.export_chain.as_ref() == Some(&target) && group.members.is_empty())
        .expect("transition owns an unpublished memberless destination");
    // Seed the cleanup invariant violation. The watchdog still owns the initiating cause.
    destination.members.insert(peers[0]);
    let budget = super::super::MAX_PRECOMMIT_POLICY_TRANSITION_OWNERSHIP;
    tokio::time::advance(budget).await;
    Box::pin(manager.run_actor()).await;
    assert!(
        response
            .await
            .unwrap()
            .unwrap_err()
            .contains("unexpectedly gained members")
    );
    assert_paced_fallbacks(&metrics, &[("clean_transition", "lag", 1.0)]);

    assert_metric(
        policy_transition_outcome_total(&metrics, "fallback_cleanup_error"),
        1.0,
        "cleanup error records exactly one terminal outcome",
    );
    assert_metric(
        gauge_metric_value(&metrics, "bgp_rib_policy_transition_in_progress", &[]),
        0.0,
        "cleanup error clears transition ownership",
    );
    assert_metric(
        gauge_metric_value(
            &metrics,
            "bgp_rib_policy_transition_last_duration_milliseconds",
            &[],
        ),
        budget.as_secs_f64() * 1_000.0,
        "cleanup error retains terminal duration",
    );
}

/// An authoritative replacement batch whose caller already abandoned
/// the reply (its deadline lapsed while the command sat in the actor
/// queue) is skipped whole — applying it would diverge RIB export
/// state from the caller's rolled-back session chains: no chain is
/// installed, nothing reaches the wire, and the skip is logged with
/// the batch size.
#[tokio::test]
async fn abandoned_authoritative_replacement_batch_is_skipped() {
    use std::collections::BTreeMap;
    use std::sync::Arc as StdArc;

    use tracing::field::{Field, Visit};
    use tracing::span::{Attributes, Id, Record};
    use tracing::{Event, Metadata, Subscriber};

    #[derive(Default)]
    struct Fields(BTreeMap<String, String>);
    impl Visit for Fields {
        fn record_u64(&mut self, field: &Field, value: u64) {
            self.0.insert(field.name().to_string(), value.to_string());
        }
        fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
            self.0
                .insert(field.name().to_string(), format!("{value:?}"));
        }
    }

    struct Capture(StdArc<Mutex<Vec<Fields>>>);
    impl Subscriber for Capture {
        fn enabled(&self, _: &Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &Attributes<'_>) -> Id {
            Id::from_u64(1)
        }
        fn record(&self, _: &Id, _: &Record<'_>) {}
        fn record_follows_from(&self, _: &Id, _: &Id) {}
        fn event(&self, event: &Event<'_>) {
            let mut fields = Fields::default();
            event.record(&mut fields);
            self.0.lock().unwrap().push(fields);
        }
        fn enter(&self, _: &Id) {}
        fn exit(&self, _: &Id) {}
    }

    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer = PeerId::from_addr("192.0.2.254".parse().unwrap());
    let (outbound_tx, mut outbound_rx) = mpsc::channel(1);
    manager.outbound_peers.insert(peer, outbound_tx);

    let deny_all = PolicyChain::new(vec![Policy {
        entries: vec![],
        default_action: PolicyAction::Deny,
    }]);
    let (reply, response) = oneshot::channel();
    drop(response);
    let captured = StdArc::new(Mutex::new(Vec::new()));
    tracing::subscriber::with_default(Capture(StdArc::clone(&captured)), || {
        // Sibling tests reach this skip callsite with no subscriber installed
        // (a dropped reply on their own thread), and whichever thread registers
        // a callsite first caches its interest process-wide; a no-subscriber
        // thread caches `Interest::never()`, which drops the event on the macro
        // fast path. Warm the callsite on a throwaway manager, then re-register
        // it against this subscriber; a callsite registers once, so the
        // measured call below cannot lose that race afterwards.
        let (_warm_tx, warm_rx) = mpsc::channel(1);
        let mut warm = RibManager::new(warm_rx, dummy_query_rx(), None, None, BgpMetrics::new());
        let (warm_reply, warm_response) = oneshot::channel();
        drop(warm_response);
        warm.handle_replace_peer_export_policies_authoritatively(vec![], warm_reply);
        tracing::callsite::rebuild_interest_cache();
        captured.lock().unwrap().clear();

        manager.handle_replace_peer_export_policies_authoritatively(
            vec![crate::update::PeerExportPolicyReplacement {
                original_registration: None,
                peer,
                export_policy: Some(deny_all),
            }],
            reply,
        );
    });

    assert!(
        !manager.export_chains.contains_key(&peer),
        "abandoned batch must not install its chains"
    );
    assert!(
        matches!(
            outbound_rx.try_recv().map(delivered),
            Err(mpsc::error::TryRecvError::Empty)
        ),
        "abandoned batch must not reach the wire"
    );
    let events = captured.lock().unwrap();
    assert_eq!(events.len(), 1, "exactly the skip line is logged");
    let fields = &events[0].0;
    assert!(
        fields.get("message").is_some_and(
            |message| message.contains("skipping abandoned authoritative export-policy batch")
        ),
        "skip message missing: {fields:?}"
    );
    assert_eq!(fields.get("replacements").map(String::as_str), Some("1"));
}

#[tokio::test]
async fn duplicate_pending_policy_transition_returns_internal_error_without_gauge_churn() {
    let (_tx, rx) = mpsc::channel(1);
    let metrics = BgpMetrics::new();
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, metrics.clone());
    let peer = PeerId::from_addr("192.0.2.251".parse().unwrap());
    let (outbound_tx, _outbound_rx) = mpsc::channel(1);
    manager.outbound_peers.insert(peer, outbound_tx);
    let replacement = crate::update::PeerExportPolicyReplacement {
        original_registration: None,
        peer,
        export_policy: None,
    };

    let (first_reply, mut first_response) = oneshot::channel();
    manager.handle_replace_peer_export_policies(None, vec![replacement.clone()], first_reply);
    assert!(matches!(
        first_response.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    assert_metric(
        gauge_metric_value(&metrics, "bgp_rib_policy_transition_in_progress", &[]),
        1.0,
        "first batch acquires transition ownership",
    );

    let (duplicate_reply, duplicate_response) = oneshot::channel();
    manager.handle_replace_peer_export_policies(None, vec![replacement], duplicate_reply);
    assert_eq!(
        duplicate_response.await.unwrap().unwrap_err(),
        "internal RIB sequencing error: policy transition already in progress"
    );
    assert_metric(
        gauge_metric_value(&metrics, "bgp_rib_policy_transition_in_progress", &[]),
        1.0,
        "duplicate rejection must not clear or reacquire existing ownership",
    );
    assert_metric(
        gauge_metric_value(
            &metrics,
            "bgp_rib_policy_transition_last_duration_milliseconds",
            &[],
        ),
        0.0,
        "duplicate rejection must not create a terminal duration",
    );
}

#[tokio::test]
async fn accepted_policy_transition_does_not_drain_prequeued_general_queries() {
    let (_tx, rx) = mpsc::channel(1);
    let (query_tx, query_rx) = mpsc::channel(1);
    let (query_reply, mut query_response) = oneshot::channel();
    query_tx
        .send(RibUpdate::QueryLocRibCount { reply: query_reply })
        .await
        .unwrap();

    let metrics = BgpMetrics::new();
    let mut manager = RibManager::new(rx, query_rx, None, None, metrics.clone());
    let peer = PeerId::from_addr("192.0.2.252".parse().unwrap());
    let (outbound_tx, _outbound_rx) = mpsc::channel(1);
    manager.outbound_peers.insert(peer, outbound_tx);
    let (transition_reply, mut transition_response) = oneshot::channel();
    manager.handle_replace_peer_export_policies(
        None,
        vec![crate::update::PeerExportPolicyReplacement {
            original_registration: None,
            peer,
            export_policy: None,
        }],
        transition_reply,
    );

    // This is the exact fairness seam used after a primary-channel receive.
    // The accepted transition must suppress it even though the query was
    // already queued before ownership began; the transition's own
    // between-poll seam serves it from the pre-commit state instead.
    manager.drain_general_queries_if_unfenced();
    assert!(matches!(
        query_response.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    assert!(matches!(
        transition_response.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    assert_metric(
        gauge_metric_value(&metrics, "bgp_rib_policy_transition_in_progress", &[]),
        1.0,
        "prequeued general query remains behind accepted transition",
    );
}

#[tokio::test]
async fn destination_prestage_drain_yields_with_primary_backlog_and_read_reply() {
    use std::future::Future;
    use std::task::{Context, Waker};

    let (mut manager, peers, _receivers) = direct_clean_transition_manager(2, 3, None);
    let (tx, rx) = mpsc::channel(8);
    let (query_tx, query_rx) = mpsc::channel(8);
    manager.rx = rx;
    manager.query_rx = query_rx;
    let next_policy = community_chain(0xFDE8_2102);
    let (reply, mut prepared) = oneshot::channel();
    manager.begin_destination_prestage(peers[0], Some(&next_policy), reply);
    assert!(manager.pending_destination_prestage.is_some());
    for index in 0..8 {
        tx.try_send(RibUpdate::SetPeerPolicyContext {
            peer: peers[0],
            session_id: 0,
            peer_group: Some(format!("context-{index}")),
        })
        .unwrap();
    }
    let (reply, mut query) = oneshot::channel();
    query_tx
        .try_send(RibUpdate::QueryLocRibCount { reply })
        .unwrap();
    let mut actor = Box::pin(manager.run());
    assert!(
        actor
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    assert_eq!(query.try_recv().unwrap(), 3);
    assert!(
        tx.capacity() < tx.max_capacity(),
        "prestage drained every primary mutation before yielding"
    );
    assert!(matches!(
        prepared.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    let handle = tokio::spawn(actor);
    prepared.await.unwrap().unwrap();
    drop(tx);
    handle.await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn clean_policy_transition_finishes_after_reply_and_channels_close() {
    let (tx, rx) = mpsc::channel(32);
    let (query_tx, query_rx) = mpsc::channel(8);
    let manager = RibManager::new(rx, query_rx, None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());
    let probes = Arc::new(AtomicUsize::new(0));
    let reuses = Arc::new(AtomicUsize::new(0));
    let old_policy = community_chain(0xFDE8_2001);
    let next_policy = community_chain(0xFDE8_2002);
    let peers = [
        IpAddr::V4(Ipv4Addr::new(10, 26, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 26, 0, 2)),
    ];
    let mut receivers = Vec::new();
    for (index, peer) in peers.iter().copied().enumerate() {
        let mut spec = PeerUpSpec::ibgp(PeerId::from_addr(peer));
        spec.route_reflector_client = true;
        spec.export_policy = Some(old_policy.clone());
        receivers.push(
            peer_up_with_cohort_encoder(
                &tx,
                spec,
                Arc::new(CohortExactEncoder {
                    owner: u64::try_from(index + 1).unwrap(),
                    profile: 29,
                    max_len: 4_096,
                    generation: AtomicUsize::new(0),
                    advance_generation: false,
                    probes: Arc::clone(&probes),
                    reuses: Arc::clone(&reuses),
                }),
            )
            .await,
        );
    }
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 117, 0), 24);

    tx.send(registering_peer_up(
        peer_v4(Ipv4Addr::new(192, 0, 2, 15)),
        0,
    ))
    .await
    .unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(Ipv4Addr::new(192, 0, 2, 15)),
        announced: vec![crate::test_support::make_route(
            prefix,
            Ipv4Addr::new(192, 0, 2, 15),
        )],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    for receiver in &mut receivers {
        assert_eq!(fixture_update(receiver.recv()).await.announce.len(), 1);
    }

    let (reply, dropped_response) = oneshot::channel();
    tx.send(RibUpdate::ReplacePeerExportPolicies {
        preparation: None,
        replacements: peers
            .iter()
            .map(|&peer| crate::update::PeerExportPolicyReplacement {
                original_registration: None,
                peer: PeerId::from_addr(peer),
                export_policy: Some(next_policy.clone()),
            })
            .collect(),
        reply,
    })
    .await
    .unwrap();
    drop(dropped_response);
    let (dropped_query_reply, dropped_query_response) = oneshot::channel();
    query_tx
        .send(RibUpdate::QueryLocRibCount {
            reply: dropped_query_reply,
        })
        .await
        .unwrap();
    drop(dropped_query_response);
    drop(tx);
    drop(query_tx);

    for receiver in &mut receivers {
        let update = fixture_update(receiver.recv()).await;
        assert_eq!(update.announce.len(), 1);
        assert!(update.announce[0].attributes.iter().any(|attribute| {
            matches!(attribute, PathAttribute::Communities(values) if values.contains(&0xFDE8_2002))
        }));
    }
    handle.await.unwrap();
}

/// `count` withdrawals of host routes numbered from `block`.
fn fleet_withdrawals(block: u32, count: usize) -> Vec<(Prefix, u32)> {
    (0..count)
        .map(|index| {
            let host = Ipv4Addr::from(0xc633_0000 + block * 1_000 + u32::try_from(index).unwrap());
            (Prefix::V4(Ipv4Prefix::new(host, 32)), 0)
        })
        .collect()
}

/// No deadlock under the transition fence: route messages queued behind an
/// accepted clean transition hold every fleet row while the fence admits no
/// primary update. The transition commits with nothing more sent, the queued
/// messages are applied, and every row returns.
#[tokio::test]
async fn clean_policy_transition_fence_returns_exhausted_fleet_rows_without_new_input() {
    let (tx, rx) = mpsc::channel(32);
    let (_query_tx, query_rx) = mpsc::channel(8);
    let manager = RibManager::new(rx, query_rx, None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());
    let old_policy = community_chain(0xFDE8_2101);
    let next_policy = community_chain(0xFDE8_2102);
    let peers = [
        IpAddr::V4(Ipv4Addr::new(10, 27, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 27, 0, 2)),
    ];
    let mut receivers = Vec::new();
    for (index, peer) in peers.iter().copied().enumerate() {
        let mut spec = PeerUpSpec::ibgp(PeerId::from_addr(peer));
        spec.route_reflector_client = true;
        spec.export_policy = Some(old_policy.clone());
        receivers.push(
            peer_up_with_cohort_encoder(
                &tx,
                spec,
                Arc::new(CohortExactEncoder {
                    owner: u64::try_from(index + 1).unwrap(),
                    profile: 31,
                    max_len: 4_096,
                    generation: AtomicUsize::new(0),
                    advance_generation: false,
                    probes: Arc::default(),
                    reuses: Arc::default(),
                }),
            )
            .await,
        );
    }
    let source = Ipv4Addr::new(192, 0, 2, 16);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 118, 0), 24);
    tx.send(registering_peer_up(peer_v4(source), 0))
        .await
        .unwrap();
    let routes = |announced: Vec<Route>, withdrawn: Vec<(Prefix, u32)>| RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(source),
        announced,
        withdrawn,
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    };
    tx.send(routes(
        vec![crate::test_support::make_route(prefix, source)],
        vec![],
    ))
    .await
    .unwrap();
    for receiver in &mut receivers {
        assert_eq!(fixture_update(receiver.recv()).await.announce.len(), 1);
    }

    let (reply, reply_rx) = oneshot::channel();
    tx.send(RibUpdate::ReplacePeerExportPolicies {
        preparation: None,
        replacements: peers
            .iter()
            .map(|&peer| crate::update::PeerExportPolicyReplacement {
                original_registration: None,
                peer: PeerId::from_addr(peer),
                export_policy: Some(next_policy.clone()),
            })
            .collect(),
        reply,
    })
    .await
    .unwrap();
    // Two bulk messages queued behind the accepted cohort take the whole
    // fleet: transport would now hold any further bulk input.
    let per_message = 300;
    let fleet = crate::ingest_budget::FleetIngest::with_rows(2 * per_message);
    let budget = crate::ingest_budget::IngestBudget::new();
    for block in 0..2_u32 {
        let mut update = routes(vec![], fleet_withdrawals(block, per_message)).metered(&budget);
        let rows = fleet.rows_needed(&update);
        assert!(fleet.admit_or_queue(&mut update, rows).is_none());
        tx.send(update).await.unwrap();
    }
    assert_eq!(
        fleet.available(),
        Some(0),
        "fleet exhausted under the fence"
    );
    assert!(matches!(reply_rx.await, Ok(Ok(_))), "the cohort commits");
    drop(tx);
    for receiver in &mut receivers {
        let update = fixture_update(receiver.recv()).await;
        assert_eq!(update.announce.len(), 1);
    }
    handle.await.unwrap();
    assert_eq!(
        fleet.available(),
        Some(2 * per_message),
        "every row returned"
    );
}

#[tokio::test]
async fn clean_policy_transition_matches_force_ungrouped_member_views() {
    let shared = run_clean_transition_equivalence(false).await;
    let authoritative = run_clean_transition_equivalence(true).await;
    assert_eq!(shared, authoritative);
    assert!(shared.iter().all(|routes| routes.len() == 2));
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "the fallback regression covers canonical counters through later staging and a complete prior-policy rollback"
)]
async fn clean_policy_transition_falls_back_wholesale_on_member_ceiling_rejection() {
    let metrics = BgpMetrics::new();
    metrics.set_rib_policy_transition_last_duration(std::time::Duration::from_secs(987));
    let (RunningManager { tx, handle }, roster) =
        spawn_running_manager_with_roster(64, metrics.clone());
    let probes = Arc::new(AtomicUsize::new(0));
    let reuses = Arc::new(AtomicUsize::new(0));
    let old_policy = community_chain(0xFDE8_0001);
    let next_policy = community_chain(0xFDE8_0002);
    let peers = [
        peer_v4(Ipv4Addr::new(10, 21, 0, 1)),
        peer_v4(Ipv4Addr::new(10, 21, 0, 2)),
    ];
    let mut receivers = Vec::new();
    for (index, peer) in peers.iter().copied().enumerate() {
        let mut spec = PeerUpSpec::ibgp(peer);
        spec.route_reflector_client = true;
        spec.export_policy = Some(old_policy.clone());
        receivers.push(
            peer_up_with_cohort_encoder(
                &tx,
                spec,
                Arc::new(CohortExactEncoder {
                    owner: u64::try_from(index + 1).unwrap(),
                    profile: 11,
                    max_len: if index == 0 { 4_096 } else { 128 },
                    generation: AtomicUsize::new(0),
                    advance_generation: false,
                    probes: Arc::clone(&probes),
                    reuses: Arc::clone(&reuses),
                }),
            )
            .await,
        );
    }
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);

    tx.send(registering_peer_up(
        peer_v4(Ipv4Addr::new(192, 0, 2, 10)),
        0,
    ))
    .await
    .unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(Ipv4Addr::new(192, 0, 2, 10)),
        announced: vec![crate::test_support::make_route(
            prefix,
            Ipv4Addr::new(192, 0, 2, 10),
        )],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    for receiver in &mut receivers {
        assert_eq!(fixture_update(receiver.recv()).await.announce.len(), 1);
    }
    probes.store(0, Ordering::Relaxed);
    reuses.store(0, Ordering::Relaxed);

    let (reply, response) = oneshot::channel();
    tx.send(RibUpdate::ReplacePeerExportPolicies {
        preparation: None,
        replacements: peers
            .iter()
            .map(|&peer| crate::update::PeerExportPolicyReplacement {
                original_registration: None,
                peer,
                export_policy: Some(next_policy.clone()),
            })
            .collect(),
        reply,
    })
    .await
    .unwrap();
    let outcome = response.await.unwrap().unwrap();
    assert_eq!(
        outcome,
        crate::update::ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply {
            prepared_batch: None
        }
    );
    assert!(
        receivers
            .iter_mut()
            .all(|receiver| receiver.try_recv().map(delivered).is_err())
    );
    for &peer in &peers {
        assert_eq!(query_update_group(&tx, peer).await, "group:0");
    }
    assert_eq!(
        query_uncommitted_policy_transition_groups(&tx).await,
        0,
        "a fully staged destination must be removed before the fallback handoff"
    );
    assert_metric(
        gauge_metric_value(&metrics, "bgp_rib_policy_transition_in_progress", &[]),
        0.0,
        "fallback clears transition ownership",
    );
    assert!(
        gauge_metric_value(
            &metrics,
            "bgp_rib_policy_transition_last_duration_milliseconds",
            &[],
        ) < 987_000.0,
        "fallback must replace the retained terminal-duration sample"
    );
    assert_metric(
        policy_transition_outcome_total(&metrics, "fallback_handoff"),
        1.0,
        "fallback handoff records exactly one terminal outcome",
    );
    super::assert_paced_fallbacks(
        &metrics,
        &[
            ("policy_inventory", "inventory_missing", 1.0),
            ("clean_transition", "exact_export", 1.0),
        ],
    );
    apply_authoritative_policy_handoff(&tx, &peers, Some(next_policy.clone()), outcome).await;

    let accepted = receivers[0].recv().await.map(delivered).unwrap();
    assert_eq!(accepted.announce.len(), 1);
    assert_eq!(accepted.unicast_withdrawals().count(), 0);
    let rejected = receivers[1].recv().await.map(delivered).unwrap();
    assert!(rejected.announce.is_empty());
    assert_eq!(
        rejected.unicast_withdrawals().copied().collect::<Vec<_>>(),
        vec![(Prefix::V4(prefix), 0)]
    );

    let (stats_reply, stats_response) = oneshot::channel();
    tx.send(RibUpdate::TestQueryPolicyTransitionStats { reply: stats_reply })
        .await
        .unwrap();
    assert_eq!(stats_response.await.unwrap().0, 0);
    assert!(
        reuses.load(Ordering::Relaxed) >= 1,
        "the rejecting target must reapply its own ceiling to a proven wire-cohort length"
    );

    for &peer in &peers {
        assert_eq!(
            query_first_export_term_hits(&tx, &roster, peer).await,
            (1, 1),
            "authoritative fallback must install the destination group's actual counter instance for every grouped member"
        );
    }

    let later_prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 1, 113, 0), 24);
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(Ipv4Addr::new(192, 0, 2, 10)),
        announced: vec![crate::test_support::make_route(
            later_prefix,
            Ipv4Addr::new(192, 0, 2, 10),
        )],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    assert_eq!(
        receivers[0]
            .recv()
            .await
            .map(delivered)
            .unwrap()
            .announce
            .len(),
        1
    );
    for &peer in &peers {
        assert_eq!(
            query_first_export_term_hits(&tx, &roster, peer).await,
            (2, 2),
            "later evaluations must remain visible through every fallback member"
        );
    }

    // Model the peer-manager rollback after a failed outer transaction by
    // reinstalling the captured prior chain as one cohort. The prior group was
    // removed when its last member left, so this also proves a freshly rebuilt
    // rollback destination canonicalizes every member, not just its creator.
    let (rollback_reply, rollback_response) = oneshot::channel();
    tx.send(RibUpdate::ReplacePeerExportPolicies {
        preparation: None,
        replacements: peers
            .iter()
            .map(|&peer| crate::update::PeerExportPolicyReplacement {
                original_registration: None,
                peer,
                export_policy: Some(old_policy.clone()),
            })
            .collect(),
        reply: rollback_reply,
    })
    .await
    .unwrap();
    let rollback_outcome = rollback_response.await.unwrap().unwrap();
    apply_authoritative_policy_handoff(&tx, &peers, Some(old_policy.clone()), rollback_outcome)
        .await;
    for receiver in &mut receivers {
        let mut rollback_updates = 0;
        while receiver.try_recv().map(delivered).is_ok() {
            rollback_updates += 1;
        }
        assert!(
            rollback_updates > 0,
            "rollback must reconcile every member's prior wire view"
        );
    }
    let rollback_group = query_update_group(&tx, peers[0]).await;
    assert_ne!(rollback_group, "group:0", "retired IDs are not reused");
    for &peer in &peers {
        assert_eq!(query_update_group(&tx, peer).await, rollback_group);
        assert_eq!(
            query_first_export_term_hits(&tx, &roster, peer).await,
            (2, 2),
            "rollback must expose the rebuilt prior group's counter instance for every member"
        );
    }

    let post_rollback_prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 2, 113, 0), 24);
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(Ipv4Addr::new(192, 0, 2, 10)),
        announced: vec![crate::test_support::make_route(
            post_rollback_prefix,
            Ipv4Addr::new(192, 0, 2, 10),
        )],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    for receiver in &mut receivers {
        assert_eq!(fixture_update(receiver.recv()).await.announce.len(), 1);
    }
    for peer in peers {
        assert_eq!(
            query_first_export_term_hits(&tx, &roster, peer).await,
            (3, 3),
            "post-rollback evaluations must keep every prior member's counters live"
        );
    }

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "sets up an Add-Path cohort and checks the whole-cohort fallback outcome"
)]
async fn clean_policy_transition_falls_back_wholesale_for_add_path_member() {
    let RunningManager { tx, handle } = spawn_running_manager(64, BgpMetrics::new());
    let probes = Arc::new(AtomicUsize::new(0));
    let reuses = Arc::new(AtomicUsize::new(0));
    let old_policy = community_chain(0xFDE8_0001);
    let next_policy = community_chain(0xFDE8_0002);
    let peers = [
        peer_v4(Ipv4Addr::new(10, 22, 0, 1)),
        peer_v4(Ipv4Addr::new(10, 22, 0, 2)),
    ];
    let mut receivers = Vec::new();
    for (index, peer) in peers.iter().copied().enumerate() {
        let mut spec = PeerUpSpec::ibgp(peer);
        spec.route_reflector_client = true;
        spec.export_policy = Some(old_policy.clone());
        if index == 1 {
            spec.add_path_send_max = 2;
        }
        receivers.push(
            peer_up_with_cohort_encoder(
                &tx,
                spec,
                Arc::new(CohortExactEncoder {
                    owner: u64::try_from(index + 1).unwrap(),
                    profile: 13,
                    max_len: 4_096,
                    generation: AtomicUsize::new(0),
                    advance_generation: false,
                    probes: Arc::clone(&probes),
                    reuses: Arc::clone(&reuses),
                }),
            )
            .await,
        );
    }

    tx.send(registering_peer_up(
        peer_v4(Ipv4Addr::new(192, 0, 2, 11)),
        0,
    ))
    .await
    .unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(Ipv4Addr::new(192, 0, 2, 11)),
        announced: vec![crate::test_support::make_route(
            Ipv4Prefix::new(Ipv4Addr::new(203, 0, 114, 0), 24),
            Ipv4Addr::new(192, 0, 2, 11),
        )],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    for receiver in &mut receivers {
        assert_eq!(fixture_update(receiver.recv()).await.announce.len(), 1);
    }

    let (reply, response) = oneshot::channel();
    tx.send(RibUpdate::ReplacePeerExportPolicies {
        preparation: None,
        replacements: peers
            .iter()
            .map(|&peer| crate::update::PeerExportPolicyReplacement {
                original_registration: None,
                peer,
                export_policy: Some(next_policy.clone()),
            })
            .collect(),
        reply,
    })
    .await
    .unwrap();
    let outcome = response.await.unwrap().unwrap();
    assert_eq!(
        outcome,
        crate::update::ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply {
            prepared_batch: None
        }
    );
    apply_authoritative_policy_handoff(&tx, &peers, Some(next_policy.clone()), outcome).await;

    for receiver in &mut receivers {
        let update = fixture_update(receiver.recv()).await;
        assert_eq!(update.announce.len(), 1);
        assert!(update.announce[0].attributes.iter().any(|attribute| {
            matches!(attribute, PathAttribute::Communities(values) if values.contains(&0xFDE8_0002))
        }));
    }
    let (stats_reply, stats_response) = oneshot::channel();
    tx.send(RibUpdate::TestQueryPolicyTransitionStats { reply: stats_reply })
        .await
        .unwrap();
    assert_eq!(stats_response.await.unwrap().0, 0);
    assert!(
        query_update_group(&tx, peers[0])
            .await
            .starts_with("group:")
    );
    assert_eq!(query_update_group(&tx, peers[1]).await, "add_path_send");

    drop(tx);
    handle.await.unwrap();
}

/// Permit-all chain applying `mods` to every route (rs-control
/// transition scenarios).
fn mods_chain(mods: RouteModifications) -> PolicyChain {
    let mut statement = deny_statement(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0));
    statement.prefix = None;
    statement.action = PolicyAction::Permit;
    statement.modifications = mods;
    PolicyChain::new(vec![Policy {
        entries: vec![statement],
        default_action: PolicyAction::Permit,
    }])
}

/// `SetPeerRsControl` (staged before `PeerUp`, mirroring the transport
/// registration order) + [`peer_up_with_cohort_encoder`].
async fn rs_peer_up_with_cohort_encoder(
    tx: &mpsc::Sender<RibUpdate>,
    spec: PeerUpSpec,
    rs_control_asn: u32,
    encoder: Arc<dyn crate::update::ExactExportEncoder>,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    tx.send(RibUpdate::SetPeerRsControl {
        peer: spec.peer,
        session_id: 0,
        rs_control_asn: Some(rs_control_asn),
    })
    .await
    .unwrap();
    peer_up_with_cohort_encoder(tx, spec, encoder).await
}

/// An `rs_control_communities` cohort whose inventory carries no
/// control-form community — the overwhelming route-server case — must
/// take the shared clean transition like ordinary members instead of
/// the serial per-member full-table resync (the reload-completion
/// regression at route-server scale).
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "the cohort setup, shared-payload proof, and stats assertions form one scenario"
)]
async fn clean_policy_transition_admits_rs_control_members_on_untagged_inventory() {
    const MEMBER_COUNT: usize = 3;
    const ROUTE_COUNT: usize = 8;
    const RS_AS: u32 = 64512;

    let RunningManager { tx, handle } = spawn_running_manager(128, BgpMetrics::new());
    let probes = Arc::new(AtomicUsize::new(0));
    let reuses = Arc::new(AtomicUsize::new(0));
    let old_policy = community_chain(0xFDE8_0001);
    let next_policy = community_chain(0xFDE8_0002);
    let mut peers = Vec::new();
    let mut receivers = Vec::new();
    for index in 0..MEMBER_COUNT {
        let peer = peer_v4(Ipv4Addr::new(10, 61, 0, u8::try_from(index + 1).unwrap()));
        peers.push(peer);
        let mut spec = PeerUpSpec::ebgp(peer);
        spec.peer_asn = 65001 + u32::try_from(index).unwrap();
        spec.export_policy = Some(old_policy.clone());
        receivers.push(
            rs_peer_up_with_cohort_encoder(
                &tx,
                spec,
                RS_AS,
                Arc::new(CohortExactEncoder {
                    owner: u64::try_from(index + 1).unwrap(),
                    profile: 19,
                    max_len: 65_535,
                    generation: AtomicUsize::new(0),
                    advance_generation: false,
                    probes: Arc::clone(&probes),
                    reuses: Arc::clone(&reuses),
                }),
            )
            .await,
        );
    }

    let source = Ipv4Addr::new(192, 0, 2, 61);
    let announced = (0..ROUTE_COUNT)
        .map(|index| {
            crate::test_support::make_route(
                Ipv4Prefix::new(Ipv4Addr::new(198, 51, u8::try_from(index).unwrap(), 0), 24),
                source,
            )
        })
        .collect();

    tx.send(registering_peer_up(peer_v4(source), 0))
        .await
        .unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(source),
        announced,
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    for receiver in &mut receivers {
        assert_eq!(
            fixture_update(receiver.recv()).await.announce.len(),
            ROUTE_COUNT
        );
    }

    let (reply, response) = oneshot::channel();
    tx.send(RibUpdate::ReplacePeerExportPolicies {
        preparation: None,
        replacements: peers
            .iter()
            .map(|&peer| crate::update::PeerExportPolicyReplacement {
                original_registration: None,
                peer,
                export_policy: Some(next_policy.clone()),
            })
            .collect(),
        reply,
    })
    .await
    .unwrap();
    assert_eq!(
        response.await.unwrap(),
        Ok(crate::update::ExportPolicyCohortOutcome::Committed),
        "an untagged inventory must admit rs-control members to the shared transition"
    );

    let mut updates = Vec::new();
    for receiver in &mut receivers {
        let update = fixture_update(receiver.recv()).await;
        assert_eq!(update.announce.len(), ROUTE_COUNT);
        updates.push(update);
    }
    for update in &updates[1..] {
        assert!(
            Arc::ptr_eq(&updates[0].announce, &update.announce),
            "rs-control members must share the cohort's one announce payload"
        );
    }
    let (stats_reply, stats_response) = oneshot::channel();
    tx.send(RibUpdate::TestQueryPolicyTransitionStats { reply: stats_reply })
        .await
        .unwrap();
    assert_eq!(
        stats_response.await.unwrap().0,
        1,
        "the cohort must commit through exactly one shared plan, not per-member resyncs"
    );
    let destination_group = query_update_group(&tx, peers[0]).await;
    assert_ne!(destination_group, "group:0");
    assert!(destination_group.starts_with("group:"));
    for &peer in &peers {
        assert_eq!(query_update_group(&tx, peer).await, destination_group);
    }

    drop(tx);
    handle.await.unwrap();
}

/// The rule classes must consider the SOURCE routes: a policy that strips
/// a "do not announce to PEER" community leaves the post-policy route clean
/// while the member's verdict still diverges. The cohort commits on the
/// shared transition, and the suppressed member must never receive the
/// route: its rule exclusion drops the row.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "the tagged-source setup, fallback handoff, and per-member wire proofs form one scenario"
)]
async fn clean_policy_transition_tagged_source_excludes_the_suppressed_rs_member() {
    const RS_AS: u32 = 64512;
    let deny_to_a = rustbgpd_wire::LargeCommunity {
        global_admin: RS_AS,
        local_data1: 0,
        local_data2: 65001,
    };

    let RunningManager { tx, handle } = spawn_running_manager(64, BgpMetrics::new());
    let probes = Arc::new(AtomicUsize::new(0));
    let reuses = Arc::new(AtomicUsize::new(0));
    // Both chains strip the control community (the stripped-tag trap:
    // the post-policy inventory looks clean while the source verdict
    // diverges); the replacement also stamps a community so the table
    // diffs.
    let old_policy = mods_chain(RouteModifications {
        large_communities_remove: vec![deny_to_a],
        ..RouteModifications::default()
    });
    let next_policy = mods_chain(RouteModifications {
        large_communities_remove: vec![deny_to_a],
        communities_add: vec![0xFDE8_0002],
        ..RouteModifications::default()
    });
    let peers = [
        peer_v4(Ipv4Addr::new(10, 62, 0, 1)),
        peer_v4(Ipv4Addr::new(10, 62, 0, 2)),
    ];
    let mut receivers = Vec::new();
    for (index, peer) in peers.iter().copied().enumerate() {
        let mut spec = PeerUpSpec::ebgp(peer);
        spec.peer_asn = 65001 + u32::try_from(index).unwrap();
        spec.export_policy = Some(old_policy.clone());
        receivers.push(
            rs_peer_up_with_cohort_encoder(
                &tx,
                spec,
                RS_AS,
                Arc::new(CohortExactEncoder {
                    owner: u64::try_from(index + 1).unwrap(),
                    profile: 23,
                    max_len: 65_535,
                    generation: AtomicUsize::new(0),
                    advance_generation: false,
                    probes: Arc::clone(&probes),
                    reuses: Arc::clone(&reuses),
                }),
            )
            .await,
        );
    }

    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 118, 0), 24);
    let source = Ipv4Addr::new(192, 0, 2, 62);
    tx.send(registering_peer_up(peer_v4(source), 0))
        .await
        .unwrap();
    let mut steered = make_route_with_as_path(prefix, source, vec![65010]);
    AttrSet::edit(&mut steered.attributes, |attrs| {
        attrs.push(PathAttribute::LargeCommunities(vec![deny_to_a]));
    });
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(source),
        announced: vec![steered],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    let _ = query_best_routes(&tx).await;
    assert!(
        receivers[0].try_recv().map(delivered).is_err(),
        "the source-denied member must not receive the route initially"
    );
    assert_eq!(
        receivers[1]
            .try_recv()
            .map(delivered)
            .unwrap()
            .announce
            .len(),
        1
    );

    let (reply, response) = oneshot::channel();
    tx.send(RibUpdate::ReplacePeerExportPolicies {
        preparation: None,
        replacements: peers
            .iter()
            .map(|&peer| crate::update::PeerExportPolicyReplacement {
                original_registration: None,
                peer,
                export_policy: Some(next_policy.clone()),
            })
            .collect(),
        reply,
    })
    .await
    .unwrap();
    let outcome = response.await.unwrap().unwrap();
    assert_eq!(
        outcome,
        crate::update::ExportPolicyCohortOutcome::Committed,
        "a source-tagged inventory rides the shared transition under its rule"
    );

    while let Ok(update) = receivers[0].try_recv().map(delivered) {
        assert!(
            !(0..update.announce.len()).any(|index| update.announces(index)
                && update.announce[index].prefix == Prefix::V4(prefix)),
            "the source-denied member must never receive the route through any transition path"
        );
    }
    let mut b_routes = Vec::new();
    while let Ok(update) = receivers[1].try_recv().map(delivered) {
        b_routes.extend(
            (0..update.announce.len())
                .filter(|&index| update.announces(index))
                .map(|index| update.announce[index].clone()),
        );
    }
    let reannounced = b_routes
        .iter()
        .find(|route| route.prefix == Prefix::V4(prefix))
        .expect("the other member re-receives the route under the new policy");
    assert!(reannounced.communities().contains(&0xFDE8_0002));
    assert!(
        reannounced.large_communities().is_empty(),
        "the control community stays stripped/scrubbed from the wire"
    );
    let (stats_reply, stats_response) = oneshot::channel();
    tx.send(RibUpdate::TestQueryPolicyTransitionStats { reply: stats_reply })
        .await
        .unwrap();
    assert_eq!(
        stats_response.await.unwrap().0,
        1,
        "one shared plan commits"
    );

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test(start_paused = true)]
#[expect(
    clippy::too_many_lines,
    reason = "the saturation regression verifies enqueue, dirty carry, and timer healing together"
)]
async fn clean_policy_transition_saturation_falls_back_and_heals_without_duplicates() {
    let RunningManager { tx, handle } = spawn_running_manager(64, BgpMetrics::new());
    let probes = Arc::new(AtomicUsize::new(0));
    let reuses = Arc::new(AtomicUsize::new(0));
    let old_policy = community_chain(0xFDE8_0001);
    let next_policy = community_chain(0xFDE8_0002);
    let peers = [
        peer_v4(Ipv4Addr::new(10, 23, 0, 1)),
        peer_v4(Ipv4Addr::new(10, 23, 0, 2)),
    ];
    let mut receivers = Vec::new();
    for (index, peer) in peers.iter().copied().enumerate() {
        tx.send(RibUpdate::SetPeerExportEncoder {
            peer,
            session_id: 0,
            encoder: Arc::new(CohortExactEncoder {
                owner: u64::try_from(index + 1).unwrap(),
                profile: 17,
                max_len: 4_096,
                generation: AtomicUsize::new(0),
                advance_generation: false,
                probes: Arc::clone(&probes),
                reuses: Arc::clone(&reuses),
            }),
        })
        .await
        .unwrap();
        let mut spec = PeerUpSpec::ibgp(peer);
        spec.route_reflector_client = true;
        spec.export_policy = Some(old_policy.clone());
        receivers.push(peer_up_with_capacity(&tx, spec, 1).await);
    }

    tx.send(registering_peer_up(
        peer_v4(Ipv4Addr::new(192, 0, 2, 12)),
        0,
    ))
    .await
    .unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(Ipv4Addr::new(192, 0, 2, 12)),
        announced: vec![crate::test_support::make_route(
            Ipv4Prefix::new(Ipv4Addr::new(203, 0, 115, 0), 24),
            Ipv4Addr::new(192, 0, 2, 12),
        )],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    let first_old = receivers[0].recv().await.map(delivered).unwrap();
    assert_eq!(first_old.announce.len(), 1);
    // Leave the second member's old-policy announcement queued so only its
    // writer is saturated when the cohort command arrives.

    let (reply, response) = oneshot::channel();
    tx.send(RibUpdate::ReplacePeerExportPolicies {
        preparation: None,
        replacements: peers
            .iter()
            .map(|&peer| crate::update::PeerExportPolicyReplacement {
                original_registration: None,
                peer,
                export_policy: Some(next_policy.clone()),
            })
            .collect(),
        reply,
    })
    .await
    .unwrap();
    let outcome = response.await.unwrap().unwrap();
    assert_eq!(
        outcome,
        crate::update::ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply {
            prepared_batch: None
        }
    );
    apply_authoritative_policy_handoff(&tx, &peers, Some(next_policy.clone()), outcome).await;

    let first_new = receivers[0].recv().await.map(delivered).unwrap();
    assert!(first_new.announce[0].attributes.iter().any(|attribute| {
        matches!(attribute, PathAttribute::Communities(values) if values.contains(&0xFDE8_0002))
    }));
    let second_old = receivers[1].recv().await.map(delivered).unwrap();
    assert!(second_old.announce[0].attributes.iter().any(|attribute| {
        matches!(attribute, PathAttribute::Communities(values) if values.contains(&0xFDE8_0001))
    }));

    let (health_reply, health_response) = oneshot::channel();
    tx.send(RibUpdate::TestQueryOutboundHealth {
        reply: health_reply,
    })
    .await
    .unwrap();
    let (dirty, _, group_dirty, _, baseline, _) = health_response.await.unwrap();
    assert_eq!((dirty, group_dirty, baseline), (1, 1, 1));
    let (stats_reply, stats_response) = oneshot::channel();
    tx.send(RibUpdate::TestQueryPolicyTransitionStats { reply: stats_reply })
        .await
        .unwrap();
    assert_eq!(stats_response.await.unwrap().0, 0);

    tokio::time::advance(std::time::Duration::from_secs(1)).await;
    tokio::task::yield_now().await;
    let second_new = receivers[1].recv().await.map(delivered).unwrap();
    assert!(second_new.announce[0].attributes.iter().any(|attribute| {
        matches!(attribute, PathAttribute::Communities(values) if values.contains(&0xFDE8_0002))
    }));
    assert!(
        receivers[0].try_recv().map(delivered).is_err(),
        "the accepted member must not be replayed"
    );

    let (health_reply, health_response) = oneshot::channel();
    tx.send(RibUpdate::TestQueryOutboundHealth {
        reply: health_reply,
    })
    .await
    .unwrap();
    assert_eq!(health_response.await.unwrap(), (0, 0, 0, 0, 0, 0));

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn clean_policy_transition_generation_change_rejects_stale_plan() {
    let RunningManager { tx, handle } = spawn_running_manager(64, BgpMetrics::new());
    let probes = Arc::new(AtomicUsize::new(0));
    let reuses = Arc::new(AtomicUsize::new(0));
    let old_policy = community_chain(0xFDE8_0001);
    let next_policy = community_chain(0xFDE8_0002);
    let peers = [
        peer_v4(Ipv4Addr::new(10, 24, 0, 1)),
        peer_v4(Ipv4Addr::new(10, 24, 0, 2)),
    ];
    let mut receivers = Vec::new();
    for (index, peer) in peers.iter().copied().enumerate() {
        let mut spec = PeerUpSpec::ibgp(peer);
        spec.route_reflector_client = true;
        spec.export_policy = Some(old_policy.clone());
        receivers.push(
            peer_up_with_cohort_encoder(
                &tx,
                spec,
                Arc::new(CohortExactEncoder {
                    owner: u64::try_from(index + 1).unwrap(),
                    profile: 19,
                    max_len: 4_096,
                    generation: AtomicUsize::new(0),
                    advance_generation: true,
                    probes: Arc::clone(&probes),
                    reuses: Arc::clone(&reuses),
                }),
            )
            .await,
        );
    }

    tx.send(registering_peer_up(
        peer_v4(Ipv4Addr::new(192, 0, 2, 13)),
        0,
    ))
    .await
    .unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(Ipv4Addr::new(192, 0, 2, 13)),
        announced: vec![crate::test_support::make_route(
            Ipv4Prefix::new(Ipv4Addr::new(203, 0, 116, 0), 24),
            Ipv4Addr::new(192, 0, 2, 13),
        )],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    for receiver in &mut receivers {
        assert_eq!(fixture_update(receiver.recv()).await.announce.len(), 1);
    }

    let (reply, response) = oneshot::channel();
    tx.send(RibUpdate::ReplacePeerExportPolicies {
        preparation: None,
        replacements: peers
            .iter()
            .map(|&peer| crate::update::PeerExportPolicyReplacement {
                original_registration: None,
                peer,
                export_policy: Some(next_policy.clone()),
            })
            .collect(),
        reply,
    })
    .await
    .unwrap();
    let outcome = response.await.unwrap().unwrap();
    assert_eq!(
        outcome,
        crate::update::ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply {
            prepared_batch: None
        }
    );
    apply_authoritative_policy_handoff(&tx, &peers, Some(next_policy.clone()), outcome).await;
    for receiver in &mut receivers {
        let update = fixture_update(receiver.recv()).await;
        assert!(update.announce[0].attributes.iter().any(|attribute| {
            matches!(attribute, PathAttribute::Communities(values) if values.contains(&0xFDE8_0002))
        }));
    }
    let (stats_reply, stats_response) = oneshot::channel();
    tx.send(RibUpdate::TestQueryPolicyTransitionStats { reply: stats_reply })
        .await
        .unwrap();
    assert_eq!(stats_response.await.unwrap().0, 0);

    drop(tx);
    handle.await.unwrap();
}

/// LAN-311 item 2: the withdrawal-residue gauge follows tombstones
/// held while a member is dirty and returns to zero when the resync
/// clears them — emitted at growth AND clear (the gate-metric rule),
/// so a soak slope-gate on it can actually fail.
#[tokio::test]
async fn residue_gauge_tracks_tombstones_and_clears_on_resync() {
    tokio::time::pause();
    let metrics = BgpMetrics::new();
    let RunningManager { tx, handle } = spawn_running_manager(64, metrics.clone());

    let residue = || gauge_metric_value(&metrics, "bgp_update_group_residue_entries", &[]);
    let quiesce = async || {
        let _ = query_best_routes(&tx).await;
    };
    let send_routes = async |announced: Vec<crate::route::Route>, withdrawn: Vec<(Prefix, u32)>| {
        tx.send(RibUpdate::RoutesReceived {
            session_id: 0,
            peer: peer_v4(Ipv4Addr::new(10, 0, 5, 9)),
            announced,
            withdrawn,
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        })
        .await
        .unwrap();
    };

    // Grouped member with a capacity-1 outbound channel so a second
    // update jams it (the wedged-writer shape from the seam sweep).
    let peer = peer_v4(Ipv4Addr::new(10, 0, 5, 1));
    let (out_tx, mut out_rx) = mpsc::channel(1);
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
        sendable_families: ipv4_sendable(),
        is_ebgp: false,
        route_reflector_client: true,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    })
    .await
    .unwrap();
    drain_eor(&mut out_rx).await;
    tx.send(registering_peer_up(peer_v4(Ipv4Addr::new(10, 0, 5, 9)), 0))
        .await
        .unwrap();
    assert_eq!(query_update_group(&tx, peer).await, "group:0");

    let p1 = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    let p2 = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 101, 0), 24);
    let mk = |p: Ipv4Prefix| crate::test_support::make_route(p, Ipv4Addr::new(10, 0, 5, 9));

    // p1 fills the channel; p2's emission fails → member goes dirty;
    // p1 withdrawn WHILE dirty → tombstone.
    // Quiesce between sends: queued messages would coalesce into one
    // distribution window and never jam the channel.
    send_routes(vec![mk(p1)], vec![]).await;
    quiesce().await;
    send_routes(vec![mk(p2)], vec![]).await;
    quiesce().await;
    send_routes(vec![], vec![(Prefix::V4(p1), 0)]).await;
    quiesce().await;
    assert_metric(
        residue(),
        1.0,
        "tombstone recorded while a member is dirty must show in the residue gauge",
    );

    // Free the channel and let the resync timer clear the residue.
    let jammed = fixture_update(out_rx.recv()).await;
    assert_eq!(jammed.announce.len(), 1, "p1 was delivered before the jam");
    tokio::time::advance(std::time::Duration::from_secs(2)).await;
    let resync = fixture_update(out_rx.recv()).await;
    assert!(
        resync
            .unicast_withdrawals()
            .any(|(prefix, _)| *prefix == Prefix::V4(p1)),
        "resync must (over-)withdraw the tombstoned prefix"
    );
    quiesce().await;
    assert_metric(
        residue(),
        0.0,
        "a completed resync (last dirty member) must clear the residue gauge",
    );

    drop(tx);
    handle.await.unwrap();
}

/// The withdrawal-residue gauge across a grouped→per-peer move while
/// dirty: the carried extra withdraws keep the gauge nonzero until the
/// per-peer resync EMITS them; a successful resync must then drain the
/// residue (gauge back to zero) — it must not floor at nonzero because
/// the per-peer path never consumes the carried extras.
#[expect(
    clippy::too_many_lines,
    reason = "one scenario keeps its registrations and assertions together"
)]
#[tokio::test]
async fn residue_gauge_clears_after_dirty_leaver_moves_to_per_peer_path() {
    tokio::time::pause();
    let metrics = BgpMetrics::new();
    let RunningManager { tx, handle } = spawn_running_manager(64, metrics.clone());

    let residue = || gauge_metric_value(&metrics, "bgp_update_group_residue_entries", &[]);
    let quiesce = async || {
        let _ = query_best_routes(&tx).await;
    };
    let send_routes = async |announced: Vec<crate::route::Route>, withdrawn: Vec<(Prefix, u32)>| {
        tx.send(RibUpdate::RoutesReceived {
            session_id: 0,
            peer: peer_v4(Ipv4Addr::new(10, 0, 5, 9)),
            announced,
            withdrawn,
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        })
        .await
        .unwrap();
    };

    // Grouped member with a capacity-1 outbound channel so a second
    // update jams it.
    let peer = peer_v4(Ipv4Addr::new(10, 0, 5, 1));
    let (out_tx, mut out_rx) = mpsc::channel(1);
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
        sendable_families: ipv4_sendable(),
        is_ebgp: false,
        route_reflector_client: true,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    })
    .await
    .unwrap();
    drain_eor(&mut out_rx).await;
    tx.send(registering_peer_up(peer_v4(Ipv4Addr::new(10, 0, 5, 9)), 0))
        .await
        .unwrap();
    assert_eq!(query_update_group(&tx, peer).await, "group:0");

    let p1 = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    let p2 = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 101, 0), 24);
    let mk = |p: Ipv4Prefix| crate::test_support::make_route(p, Ipv4Addr::new(10, 0, 5, 9));

    // p1 fills the channel; p2's emission fails → member goes dirty;
    // p1 withdrawn WHILE dirty → tombstone.
    // Quiesce between sends: queued messages would coalesce into one
    // distribution window and never jam the channel.
    send_routes(vec![mk(p1)], vec![]).await;
    quiesce().await;
    send_routes(vec![mk(p2)], vec![]).await;
    quiesce().await;
    send_routes(vec![], vec![(Prefix::V4(p1), 0)]).await;
    quiesce().await;
    assert_metric(
        residue(),
        1.0,
        "tombstone recorded while a member is dirty must show in the residue gauge",
    );

    // The member's chain becomes peer-context-dependent: it moves to
    // the per-peer path while dirty, carrying the tombstone as an
    // extra withdraw — still residue.
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(RibUpdate::ReplacePeerExportPolicy {
        expected_registration: None,
        peer,
        export_policy: Some(peer_context_chain()),
        reply: reply_tx,
    })
    .await
    .unwrap();
    assert_eq!(reply_rx.await.unwrap(), Ok(()));
    assert_eq!(query_update_group(&tx, peer).await, "policy_peer_context");
    // Only p1 was admitted. The failed p2 announcement is desired state,
    // so it must not become a withdrawal duty across the move.
    assert_metric(
        residue(),
        1.0,
        "the admitted withdrawal carried across the move must stay in the residue gauge",
    );

    // Free the channel and let the resync timer drain the residue.
    let jammed = fixture_update(out_rx.recv()).await;
    assert_eq!(jammed.announce.len(), 1, "p1 was delivered before the jam");
    assert_eq!(jammed.announce[0].prefix, Prefix::V4(p1));
    tokio::time::advance(std::time::Duration::from_secs(2)).await;
    await_dirty_resync(&tx, peer).await;
    let resync = out_rx
        .try_recv()
        .map(delivered)
        .expect("the per-peer resync must emit the residue withdraw");
    assert_eq!(
        resync.unicast_withdrawals().copied().collect::<Vec<_>>(),
        vec![(Prefix::V4(p1), 0)],
        "the per-peer resync must withdraw only the admitted tombstoned prefix"
    );
    quiesce().await;
    assert_metric(
        residue(),
        0.0,
        "a completed per-peer resync must drain the carried residue",
    );

    drop(tx);
    handle.await.unwrap();
}

/// LAN-311 item 3 (the term-hit freeze): a content-equal chain
/// reinstall must keep the INSTALLED chain instance, not just the
/// group key. The group's staging handle shares the installed
/// instance's ADR-0096 term-hit counters (`PolicyChain::share`), so
/// swapping in a fresh content-equal instance leaves evaluations
/// landing on the group's old instance while the term-hits query
/// snapshots the new (forever-zero) one — grouped peers read frozen
/// counters. A content-CHANGED chain still installs fresh (counters
/// reset — "since install" semantics).
#[tokio::test]
async fn content_identical_replace_keeps_export_term_hit_counters() {
    async fn send_route(tx: &mpsc::Sender<RibUpdate>, source: PeerId, prefix: Ipv4Prefix) {
        tx.send(RibUpdate::RoutesReceived {
            session_id: 0,
            peer: source,
            announced: vec![crate::test_support::make_route(
                prefix,
                Ipv4Addr::new(10, 0, 4, 9),
            )],
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        })
        .await
        .unwrap();
    }

    /// (total evaluations, deny-term guard hits) of the peer's
    /// installed chain instance.
    async fn hits_for(
        tx: &mpsc::Sender<RibUpdate>,
        roster: &crate::export_roster::ExportRosterReader,
        peer: PeerId,
    ) -> (u64, u64) {
        let hits = published_export_rows(tx, roster, Some(peer)).await;
        assert_eq!(hits.len(), 1, "peer must report an installed chain");
        (hits[0].evals, hits[0].terms[0].hits)
    }

    let metrics = BgpMetrics::new();
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, metrics.clone());
    let roster = manager.export_roster();
    let handle = tokio::spawn(manager.run());

    let denied = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let peer = peer_v4(Ipv4Addr::new(10, 0, 4, 1));
    let source = peer_v4(Ipv4Addr::new(10, 0, 4, 9));
    let mut spec = PeerUpSpec::ibgp(peer);
    spec.export_policy = Some(deny_chain(denied));
    let mut out_rx = peer_up(&tx, spec).await;
    let original_group = query_update_group(&tx, peer).await;
    assert!(original_group.starts_with("group:"));

    tx.send(registering_peer_up(source, 0)).await.unwrap();

    // One permitted route: the shared group staging pass evaluates the
    // chain once, through the handle sharing the installed instance's
    // counters.
    send_route(
        &tx,
        source,
        Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24),
    )
    .await;
    assert_eq!(fixture_update(out_rx.recv()).await.announce.len(), 1);
    assert_eq!(hits_for(&tx, &roster, peer).await, (1, 0));

    // Content-equal reinstall (fresh instance, zeroed counters — the
    // SIGHUP / txn no-op shape). The installed instance must survive.
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(RibUpdate::ReplacePeerExportPolicy {
        expected_registration: None,
        peer,
        export_policy: Some(deny_chain(denied)),
        reply: reply_tx,
    })
    .await
    .unwrap();
    assert_eq!(reply_rx.await.unwrap(), Ok(()));

    send_route(
        &tx,
        source,
        Ipv4Prefix::new(Ipv4Addr::new(198, 51, 101, 0), 24),
    )
    .await;
    assert_eq!(fixture_update(out_rx.recv()).await.announce.len(), 1);
    assert_eq!(
        hits_for(&tx, &roster, peer).await,
        (2, 0),
        "term-hit counters must survive a content-equal reinstall and keep counting \
         (a frozen/zero reading means the query snapshots a fresh instance while the \
         group keeps evaluating the old one)"
    );

    // The denied prefix evaluates (and matches the deny term) without
    // emitting — still on the surviving instance. The query rides the
    // same serial channel, so its reply proves the route was staged.
    send_route(&tx, source, denied).await;
    assert_eq!(hits_for(&tx, &roster, peer).await, (3, 1));

    // A content-CHANGED chain installs fresh: the peer regroups and the
    // query snapshots the NEW instance — the join-time table rebuild
    // re-evaluates the three staged prefixes (evals 3) but the old
    // instance's deny-term history is gone (its deny matches nothing
    // in the table), pinning "reset on material change".
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(RibUpdate::ReplacePeerExportPolicy {
        expected_registration: None,
        peer,
        export_policy: Some(deny_chain(Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24))),
        reply: reply_tx,
    })
    .await
    .unwrap();
    assert_eq!(reply_rx.await.unwrap(), Ok(()));
    let replacement_group = query_update_group(&tx, peer).await;
    assert!(replacement_group.starts_with("group:"));
    assert_ne!(replacement_group, original_group);
    assert_eq!(
        hits_for(&tx, &roster, peer).await,
        (3, 0),
        "a content-changed install must evaluate through a fresh instance \
         (rebuild evals only; no carried deny-term history)"
    );

    drop(tx);
    handle.await.unwrap();
}

/// Strict next-hop (`route.next-hop == peer.address`, rpol) reads peer
/// identity, so an EXPORT chain carrying it must disqualify the peer
/// from update-group membership (`policy_peer_context`). The other
/// direction of the matrix — the same policy on an IMPORT chain — is
/// grouping-irrelevant by construction: import chains are applied at
/// session ingress and never enter the fingerprint (`PeerUp` carries
/// only `export_policy`), so a peer whose import policy uses strict
/// next-hop still groups normally.
#[tokio::test]
async fn strict_next_hop_export_chain_disqualifies_grouping() {
    use std::sync::Arc;

    use rustbgpd_policy::NamedPolicy;
    use rustbgpd_policy::rpol::RpolFile;
    use rustbgpd_policy::sets::SetStore;

    fn rpol_chain(source: &str, name: &str) -> PolicyChain {
        let mut store = SetStore::new();
        let compiled = RpolFile::parse(source)
            .expect("clean rpol")
            .compile_policy(name, &[], &mut store)
            .expect("policy exists");
        PolicyChain::from_named(vec![NamedPolicy::from_rpol(
            name.to_string(),
            Arc::new(compiled),
        )])
    }

    let strict_nh = "policy strict-nh {
        term nh { if route.next-hop == peer.address { reject } }
        term rest { accept }
    }";
    let plain = "policy plain {
        term nh { if route.next-hop == 192.0.2.99 { reject } }
        term rest { accept }
    }";

    let metrics = BgpMetrics::new();
    let RunningManager { tx, handle } = spawn_running_manager(64, metrics.clone());

    let strict_peer = peer_v4(Ipv4Addr::new(10, 0, 2, 1));
    let plain_a = peer_v4(Ipv4Addr::new(10, 0, 2, 2));
    let plain_b = peer_v4(Ipv4Addr::new(10, 0, 2, 3));

    let mut spec = PeerUpSpec::ibgp(strict_peer);
    spec.export_policy = Some(rpol_chain(strict_nh, "strict-nh"));
    let _rx1 = peer_up(&tx, spec).await;

    // Content-equal non-strict chains group together.
    for peer in [plain_a, plain_b] {
        let mut spec = PeerUpSpec::ibgp(peer);
        spec.export_policy = Some(rpol_chain(plain, "plain"));
        let _rx = peer_up(&tx, spec).await;
    }

    assert_eq!(
        query_update_group(&tx, strict_peer).await,
        "policy_peer_context"
    );
    let group_a = query_update_group(&tx, plain_a).await;
    assert!(
        group_a.starts_with("group:"),
        "plain peer must group: {group_a}"
    );
    assert_eq!(query_update_group(&tx, plain_b).await, group_a);

    // Same set, two inputs. A source file containing a peer read in
    // another policy does not disqualify the next-hop-only clients.
    let addresses = "prefix-set clients { 10.0.0.0/8 le 32 }
        policy by-peer { term t { if peer.address in clients { reject } } }
        policy by-hop { term t { if route.next-hop in clients { reject } } }";
    let mut by_hop = None;
    for (last, name) in [(4, "by-peer"), (5, "by-hop"), (6, "by-hop")] {
        let peer = peer_v4(Ipv4Addr::new(10, 0, 2, last));
        let mut spec = PeerUpSpec::ibgp(peer);
        spec.export_policy = Some(rpol_chain(addresses, name));
        let _rx = peer_up(&tx, spec).await;
        let group = query_update_group(&tx, peer).await;
        if name == "by-peer" {
            assert_eq!(group, "policy_peer_context");
        } else {
            assert!(group.starts_with("group:"), "{group}");
            assert_eq!(&group, by_hop.get_or_insert_with(|| group.clone()));
        }
    }

    drop(tx);
    handle.await.unwrap();
}

/// LAN-295: family predicates are route-context-only — an export chain
/// matching `route.family` reads no peer identity, so content-equal
/// chains using it must still group (unlike peer-dependent predicates,
/// which fall back to `policy_peer_context`).
#[tokio::test]
async fn family_predicate_export_chain_still_groups() {
    use std::sync::Arc;

    use rustbgpd_policy::NamedPolicy;
    use rustbgpd_policy::rpol::RpolFile;
    use rustbgpd_policy::sets::SetStore;

    fn rpol_chain(source: &str, name: &str) -> PolicyChain {
        let mut store = SetStore::new();
        let compiled = RpolFile::parse(source)
            .expect("clean rpol")
            .compile_policy(name, &[], &mut store)
            .expect("policy exists");
        PolicyChain::from_named(vec![NamedPolicy::from_rpol(
            name.to_string(),
            Arc::new(compiled),
        )])
    }

    let family_gate = "policy family-gate {
        term v4-only { if route.family != ipv4-unicast { reject } }
        term rest { accept }
    }";

    let metrics = BgpMetrics::new();
    let RunningManager { tx, handle } = spawn_running_manager(64, metrics.clone());

    let peer_a = peer_v4(Ipv4Addr::new(10, 0, 3, 1));
    let peer_b = peer_v4(Ipv4Addr::new(10, 0, 3, 2));
    for peer in [peer_a, peer_b] {
        let mut spec = PeerUpSpec::ibgp(peer);
        spec.export_policy = Some(rpol_chain(family_gate, "family-gate"));
        let _rx = peer_up(&tx, spec).await;
    }

    let group_a = query_update_group(&tx, peer_a).await;
    assert!(
        group_a.starts_with("group:"),
        "a family-predicate chain must not disqualify grouping: {group_a}"
    );
    assert_eq!(query_update_group(&tx, peer_b).await, group_a);

    drop(tx);
    handle.await.unwrap();
}

/// LAN-296: computed prepend operands and update-group eligibility —
/// the second level of the proof (`requires_peer_context` at the chain
/// level is pinned in `crates/policy/src/rpol/tests.rs`). A
/// `prepend as peer` export chain reads peer identity, so its peers
/// fall back to `policy_peer_context` (defense in depth: config
/// attachment rejects such chains on export outright — this pins the
/// fingerprint for chains installed through other paths). `prepend as
/// self` / `prepend as origin` are chain/route-context-only and must
/// still group.
#[tokio::test]
async fn computed_prepend_export_chains_group_unless_peer_dependent() {
    use std::sync::Arc;

    use rustbgpd_policy::NamedPolicy;
    use rustbgpd_policy::rpol::RpolFile;
    use rustbgpd_policy::sets::SetStore;

    fn rpol_chain(source: &str, name: &str) -> PolicyChain {
        let mut store = SetStore::new();
        let compiled = RpolFile::parse(source)
            .expect("clean rpol")
            .compile_policy(name, &[], &mut store)
            .expect("policy exists");
        PolicyChain::from_named(vec![NamedPolicy::from_rpol(
            name.to_string(),
            Arc::new(compiled),
        )])
    }

    let self_pad = "policy self-pad { term t { prepend as self 3; accept } }";
    let origin_pad = "policy origin-pad { term t { prepend as origin 2; accept } }";
    let peer_pad = "policy peer-pad { term t { prepend as peer 3; accept } }";

    let metrics = BgpMetrics::new();
    let RunningManager { tx, handle } = spawn_running_manager(64, metrics.clone());

    // Two peers sharing a `prepend as self` chain and two sharing a
    // `prepend as origin` chain: both pairs must group.
    let self_a = peer_v4(Ipv4Addr::new(10, 0, 4, 1));
    let self_b = peer_v4(Ipv4Addr::new(10, 0, 4, 2));
    for peer in [self_a, self_b] {
        let mut spec = PeerUpSpec::ibgp(peer);
        spec.export_policy = Some(rpol_chain(self_pad, "self-pad"));
        let _rx = peer_up(&tx, spec).await;
    }
    let origin_a = peer_v4(Ipv4Addr::new(10, 0, 4, 3));
    let origin_b = peer_v4(Ipv4Addr::new(10, 0, 4, 4));
    for peer in [origin_a, origin_b] {
        let mut spec = PeerUpSpec::ibgp(peer);
        spec.export_policy = Some(rpol_chain(origin_pad, "origin-pad"));
        let _rx = peer_up(&tx, spec).await;
    }
    // A `prepend as peer` chain disqualifies its peer from grouping.
    let peer_dep = peer_v4(Ipv4Addr::new(10, 0, 4, 5));
    let mut spec = PeerUpSpec::ibgp(peer_dep);
    spec.export_policy = Some(rpol_chain(peer_pad, "peer-pad"));
    let _rx = peer_up(&tx, spec).await;

    let self_group = query_update_group(&tx, self_a).await;
    assert!(
        self_group.starts_with("group:"),
        "`prepend as self` must not disqualify grouping: {self_group}"
    );
    assert_eq!(query_update_group(&tx, self_b).await, self_group);

    let origin_group = query_update_group(&tx, origin_a).await;
    assert!(
        origin_group.starts_with("group:"),
        "`prepend as origin` must not disqualify grouping: {origin_group}"
    );
    assert_eq!(query_update_group(&tx, origin_b).await, origin_group);

    assert_eq!(
        query_update_group(&tx, peer_dep).await,
        "policy_peer_context",
        "`prepend as peer` must register as peer-dependent"
    );

    drop(tx);
    handle.await.unwrap();
}

/// LAN-210: a grouped member's export-policy counters must not drift
/// from an otherwise-identical ungrouped peer's across a dirty resync.
/// Before the fix the dirty-resync distribution pass replayed the group
/// table to the wire but never re-recorded the per-member counters
/// (`apply_group_policy_counters` was `!resync`-gated, and the join
/// replay only ran from lifecycle/route-refresh paths), while the
/// ungrouped per-prefix path re-records every entry on resync.
#[tokio::test]
async fn grouped_and_ungrouped_export_counters_match_after_dirty_resync() {
    tokio::time::pause();

    let metrics = BgpMetrics::new();
    let (tx, rx) = mpsc::channel(64);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, metrics);

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let grouped = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let ungrouped = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
    // Unresolved ORR vantage: disqualifies grouping but leaves
    // single-best selection and the permit-all verdict untouched, so the
    // two peers must report identical counters at every step.
    let vantage = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let prefix1 = Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24);
    let prefix2 = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);

    // The private peer has one free slot at its second preflight. Reserve
    // it at the snapshot so both peers stage and really refuse that send.
    let (g_tx, mut g_rx) = mpsc::channel(1);
    let (u_tx, mut u_rx) = mpsc::channel(2);
    for (peer, out_tx, vantage) in [(grouped, g_tx, None), (ungrouped, u_tx, Some(vantage))] {
        manager.handle_update(RibUpdate::PeerUp {
            supersedes: None,
            per_client_best: false,
            interpret_rfc1997: true,
            session_id: 0,
            peer,
            peer_asn: 65000,
            peer_router_id: Ipv4Addr::UNSPECIFIED,
            outbound_tx: out_tx,
            export_policy: None,
            sendable_families: ipv4_sendable(),
            is_ebgp: true,
            route_reflector_client: false,
            sole_neighbor: false,
            orr_vantage: vantage,
            add_path_send_families: vec![],
            negotiated_orf_recv: Vec::new(),
            negotiated_llgr_families: Vec::new(),
        });
    }
    register_test_peer(&mut manager, source, 0);
    let fill = FillChannelOnSnapshot::install(&mut manager, ungrouped);
    let handle = tokio::spawn(manager.run());
    drain_eor(&mut g_rx).await;
    drain_eor(&mut u_rx).await;
    assert_eq!(query_update_group(&tx, grouped).await, "group:0");
    assert_eq!(query_update_group(&tx, ungrouped).await, "orr_vantage");

    // First route fits both channels; the second can't, marking both
    // peers dirty. Neither is drained yet.
    for prefix in [prefix1, prefix2] {
        if prefix == prefix2 {
            fill.arm();
        }

        tx.send(RibUpdate::RoutesReceived {
            session_id: 0,
            peer: source,
            announced: vec![make_route(prefix, Ipv4Addr::new(10, 0, 0, 1))],
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        })
        .await
        .unwrap();
        // One distribution pass per route: queued messages would
        // otherwise coalesce into one window that fits both channels.
        let _ = query_best_routes(&tx).await;
    }
    fill.assert_full();

    let pre_grouped = query_neighbor_policy_stats(&tx, grouped).await;
    let pre_ungrouped = query_neighbor_policy_stats(&tx, ungrouped).await;
    assert_eq!(
        pre_grouped.export_policy_routes_permitted, pre_ungrouped.export_policy_routes_permitted,
        "grouped/ungrouped counters must already agree pre-resync"
    );
    assert!(pre_grouped.export_policy_routes_permitted > 0);

    // Drain the stuck first announce so the resync has room, then fire
    // the dirty-resync timer.
    fill.release();
    let _ = fixture_update(g_rx.recv()).await;
    let _ = fixture_update(u_rx.recv()).await;
    tokio::time::advance(Duration::from_secs(2)).await;
    // The resync delivers the previously-dropped prefix2 to both peers.
    let _ = fixture_update(g_rx.recv()).await;
    let _ = fixture_update(u_rx.recv()).await;

    let post_grouped = query_neighbor_policy_stats(&tx, grouped).await;
    let post_ungrouped = query_neighbor_policy_stats(&tx, ungrouped).await;
    assert!(
        post_ungrouped.export_policy_routes_permitted
            > pre_ungrouped.export_policy_routes_permitted,
        "sanity: ungrouped peer must re-record its table on resync"
    );
    assert_eq!(
        post_grouped.export_policy_routes_permitted, post_ungrouped.export_policy_routes_permitted,
        "grouped peer must re-record export counters on dirty resync (LAN-210)"
    );
    assert_eq!(
        post_grouped.export_policy_routes_denied,
        post_ungrouped.export_policy_routes_denied,
    );

    drop(tx);
    handle.await.unwrap();
}

/// Direct-drive fixture for mid-flush observation: `member_count` grouped
/// RR-client members installed on one shared export policy, `route_count`
/// Loc-RIB routes distributed and drained, no actor task. Tests step the
/// parked transition through the same seam the run loop polls.
pub(super) fn direct_clean_transition_manager(
    member_count: usize,
    route_count: usize,
    readiness_rx: Option<mpsc::Receiver<crate::update::RibReadinessQuery>>,
) -> (
    RibManager,
    Vec<PeerId>,
    Vec<mpsc::Receiver<OutboundRouteUpdate>>,
) {
    direct_clean_transition_manager_with_policy(
        &community_chain(0xFDE8_2101),
        member_count,
        route_count,
        readiness_rx,
    )
}

/// [`direct_clean_transition_manager`] with the members' current export
/// policy chosen by the caller.
fn direct_clean_transition_manager_with_policy(
    old_policy: &PolicyChain,
    member_count: usize,
    route_count: usize,
    readiness_rx: Option<mpsc::Receiver<crate::update::RibReadinessQuery>>,
) -> (
    RibManager,
    Vec<PeerId>,
    Vec<mpsc::Receiver<OutboundRouteUpdate>>,
) {
    direct_clean_transition_fixture(old_policy, member_count, route_count, readiness_rx, None)
}

/// [`direct_clean_transition_manager_with_policy`] whose members enforce
/// RFC 7947 control communities for `rs_control_asn` when it is set.
fn direct_clean_transition_fixture(
    old_policy: &PolicyChain,
    member_count: usize,
    route_count: usize,
    readiness_rx: Option<mpsc::Receiver<crate::update::RibReadinessQuery>>,
    rs_control_asn: Option<u32>,
) -> (
    RibManager,
    Vec<PeerId>,
    Vec<mpsc::Receiver<OutboundRouteUpdate>>,
) {
    let (ingress_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    // Zero flush budget parks the commit poll after every stride, making the
    // per-poll batch boundaries deterministic for the seam assertions below.
    manager.flush_poll_budget = std::time::Duration::ZERO;
    if let Some(readiness_rx) = readiness_rx {
        manager = manager.with_readiness_queries(readiness_rx);
    }
    let probes = Arc::new(AtomicUsize::new(0));
    let reuses = Arc::new(AtomicUsize::new(0));
    let mut peers = Vec::new();
    let mut receivers = Vec::new();
    for index in 0..member_count {
        let peer = peer_v4(Ipv4Addr::new(10, 42, 0, u8::try_from(index + 1).unwrap()));
        peers.push(peer);
        if rs_control_asn.is_some() {
            manager.handle_update(RibUpdate::SetPeerRsControl {
                peer,
                session_id: 0,
                rs_control_asn,
            });
        }
        manager.handle_update(RibUpdate::SetPeerExportEncoder {
            peer,
            session_id: 0,
            encoder: Arc::new(CohortExactEncoder {
                owner: u64::try_from(index + 1).unwrap(),
                profile: 42,
                max_len: 65_535,
                generation: AtomicUsize::new(0),
                advance_generation: false,
                probes: Arc::clone(&probes),
                reuses: Arc::clone(&reuses),
            }),
        });
        let (outbound_tx, mut outbound_rx) = mpsc::channel(8);
        manager.handle_update(RibUpdate::PeerUp {
            supersedes: None,
            peer,
            session_id: 0,
            peer_asn: 65_000,
            peer_router_id: Ipv4Addr::UNSPECIFIED,
            outbound_tx,
            export_policy: Some(old_policy.clone()),
            sendable_families: ipv4_sendable(),
            is_ebgp: false,
            route_reflector_client: true,
            sole_neighbor: false,
            orr_vantage: None,
            per_client_best: false,
            interpret_rfc1997: true,
            add_path_send_families: vec![],
            negotiated_orf_recv: vec![],
            negotiated_llgr_families: vec![],
        });
        let eor = outbound_rx.try_recv().map(delivered).unwrap();
        assert_eq!(eor.end_of_rib, ipv4_sendable());
        receivers.push(outbound_rx);
    }
    let source = Ipv4Addr::new(192, 0, 2, 42);
    register_deferred_test_peer(&mut manager, &ingress_tx, peer_v4(source), 0);
    let announced = (0..route_count)
        .map(|index| {
            crate::test_support::make_route(
                Ipv4Prefix::new(Ipv4Addr::new(198, 51, u8::try_from(index).unwrap(), 0), 24),
                source,
            )
        })
        .collect();
    manager.handle_update(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(source),
        announced,
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    while manager.process_next_route_chunk() {}
    for receiver in &mut receivers {
        while receiver.try_recv().map(delivered).is_ok() {}
    }
    (manager, peers, receivers)
}

/// One run-loop poll of the parked transition, returning the recorded poll
/// kind and outcome exactly as the actor seam observes them.
pub(super) fn step_parked_transition(manager: &mut RibManager) -> (&'static str, &'static str) {
    use crate::manager::distribution::CleanPolicyTransitionAdvance;
    let pending = manager
        .pending_clean_policy_transition
        .take()
        .expect("a parked transition to poll");
    let kind = pending.poll_kind().as_str();
    match manager.advance_clean_policy_transition(pending) {
        CleanPolicyTransitionAdvance::Continue(next) => {
            manager.pending_clean_policy_transition = Some(next);
            (kind, "continue")
        }
        CleanPolicyTransitionAdvance::Committed(mut done) => {
            manager.with_replacement_readiness_age(done.elapsed(), |manager| {
                done.retire_inputs(manager);
            });
            if let Some(reply) = done.take_reply() {
                let _ = reply.send(Ok(crate::update::ExportPolicyCohortOutcome::Committed));
            }
            (kind, "committed")
        }
        CleanPolicyTransitionAdvance::Fallback(mut failed, _) => {
            failed
                .discard_uncommitted_transition(manager)
                .expect("fallback cleanup succeeds");
            (kind, "fallback")
        }
    }
}

pub(super) fn start_clean_transition(
    manager: &mut RibManager,
    peers: &[PeerId],
    next_policy: &PolicyChain,
) -> oneshot::Receiver<Result<crate::update::ExportPolicyCohortOutcome, String>> {
    let (reply, response) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPolicies {
        preparation: None,
        replacements: peers
            .iter()
            .map(|&peer| crate::update::PeerExportPolicyReplacement {
                original_registration: None,
                peer,
                export_policy: Some(next_policy.clone()),
            })
            .collect(),
        reply,
    });
    assert!(manager.pending_clean_policy_transition.is_some());
    response
}

async fn assert_fenced_destination_waits_for_registration(
    mut manager: RibManager,
    members: &[PeerId],
    dst: usize,
) {
    let (tx, rx) = mpsc::channel(8);
    manager.rx = rx;
    let (reply, response) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPolicies {
        preparation: None,
        replacements: members
            .iter()
            .map(|&peer| crate::update::PeerExportPolicyReplacement {
                original_registration: None,
                peer,
                export_policy: None,
            })
            .collect(),
        reply,
    });
    assert!(
        manager.pending_clean_policy_transition.is_none(),
        "the policy fence starts after destination preparation"
    );
    assert!(!manager.group_ribs.contains_key(&dst));
    let actor = tokio::spawn(manager.run_actor());
    assert_eq!(
        response.await.unwrap(),
        Ok(crate::update::ExportPolicyCohortOutcome::Committed)
    );
    drop(tx);
    let manager = actor.await.unwrap();
    assert!(!manager.first_group_targets(dst));
    assert!(
        members
            .iter()
            .all(|&peer| manager.grouped_member_of(peer) == Some(dst))
    );
}

/// Registration and both policy paths may need the same previously absent
/// no-policy group. Observe ownership at each physical staging seam.
#[tokio::test]
async fn cold_registration_and_policy_use_one_destination_in_both_orders() {
    enum Arrival {
        PrepareFirst,
        RegistrationFirst,
        FencedWithoutPrepare,
    }
    for order in [
        Arrival::PrepareFirst,
        Arrival::RegistrationFirst,
        Arrival::FencedWithoutPrepare,
    ] {
        let (mut manager, members, mut receivers) = direct_clean_transition_manager(2, 0, None);
        let source = Ipv4Addr::new(192, 0, 2, 42);
        let prefixes: Vec<_> = (0..1100_u32)
            .map(|i| Ipv4Prefix::new(Ipv4Addr::from(0xcb00_0000 + i), 32))
            .collect();
        for batch in prefixes.chunks(64) {
            distribute_direct_routes(&mut manager, source, batch.iter().copied());
            for receiver in &mut receivers {
                while receiver.try_recv().map(delivered).is_ok() {}
            }
        }
        manager.first_group_build_min_routes = 1;
        let (_, dst) = manager
            .clean_policy_transition_destination(members[0], None)
            .unwrap();
        let prepare = |manager: &mut RibManager| {
            let (reply, response) = oneshot::channel();
            manager.handle_update(RibUpdate::PrepareExportPolicyDestination {
                preparation: None,
                peer: members[0],
                export_policy: None,
                reply,
            });
            response
        };
        let mut preparation = matches!(order, Arrival::PrepareFirst).then(|| prepare(&mut manager));
        let peer = peer_v4(Ipv4Addr::new(10, 42, 0, 99));
        let (outbound, mut receiver) = mpsc::channel(64);
        let mut up = super::lifecycle::test_peer_up(peer, 17, outbound);
        let RibUpdate::PeerUp {
            is_ebgp,
            route_reflector_client,
            ..
        } = &mut up
        else {
            unreachable!()
        };
        *is_ebgp = false;
        *route_reflector_client = true;
        manager.handle_update(up);
        if !matches!(order, Arrival::PrepareFirst) {
            assert!(manager.first_group_targets(dst));
            manager.advance_first_group_build();
            assert!(
                prefixes
                    .iter()
                    .any(|p| manager.first_group_contains(Prefix::V4(*p)))
            );
        }

        if matches!(order, Arrival::FencedWithoutPrepare) {
            Box::pin(assert_fenced_destination_waits_for_registration(
                manager, &members, dst,
            ))
            .await;
            continue;
        }

        if preparation.is_none() {
            preparation = Some(prepare(&mut manager));
            assert!(
                !manager.group_ribs.contains_key(&dst),
                "the registration's private table is still unpublished"
            );
        }
        assert!(!manager.outbound_peers.contains_key(&peer));
        let (tx, rx) = mpsc::channel(8);
        manager.rx = rx;
        let actor = tokio::spawn(manager.run_actor());
        preparation.unwrap().await.unwrap().expect("staged");
        let prefixes_len = prefixes.len();
        let mut remaining: std::collections::HashSet<_> =
            prefixes.into_iter().map(Prefix::V4).collect();
        loop {
            let update = fixture_update(receiver.recv()).await;
            for route in update.announce.iter() {
                assert!(remaining.remove(&route.prefix));
            }
            if !update.end_of_rib.is_empty() {
                assert_eq!(update.end_of_rib, ipv4_sendable());
                assert!(remaining.is_empty());
                break;
            }
        }
        drop(tx);
        let manager = actor.await.unwrap();
        assert_eq!(manager.grouped_member_of(peer), Some(dst));
        assert_eq!(manager.group_ribs[&dst].table.len(), prefixes_len);
    }
}

/// LAN-447: the dedicated readiness lane must be answerable BETWEEN commit
/// batches. With a monolithic finalize poll (no Validate/CommitMembers
/// split) no mid-flush seam exists and this test fails: the first
/// commit-kind poll would terminate the transition.
#[tokio::test]
async fn readiness_answered_between_commit_flush_batches() {
    const MEMBER_COUNT: usize = 3 * super::super::COMMIT_MEMBERS_PER_POLL + 2;
    const ROUTE_COUNT: usize = 2;
    let (readiness_tx, readiness_rx) = mpsc::channel(8);
    let (mut manager, peers, _receivers) =
        direct_clean_transition_manager(MEMBER_COUNT, ROUTE_COUNT, Some(readiness_rx));
    let next_policy = community_chain(0xFDE8_2102);
    let mut response = start_clean_transition(&mut manager, &peers, &next_policy);

    // Drive the poll seam until the FIRST commit poll completes.
    loop {
        let (kind, outcome) = step_parked_transition(&mut manager);
        assert_eq!(outcome, "continue", "{kind} poll must park mid-transition");
        if kind == "commit" {
            break;
        }
    }
    let pending = manager
        .pending_clean_policy_transition
        .as_ref()
        .expect("transition still owned mid-flush");
    let cursor = pending.commit_cursor().expect("commit phase parked");
    assert_eq!(cursor, super::super::COMMIT_MEMBERS_PER_POLL);
    assert!(cursor < MEMBER_COUNT);
    let elapsed = pending.elapsed();

    // The readiness lane is serviced at exactly this seam.
    let (reply, mut probe) = oneshot::channel();
    readiness_tx
        .try_send(crate::update::RibReadinessQuery::LocRibCount {
            reply,
            enqueued: std::time::Instant::now(),
        })
        .unwrap();
    manager.drain_readiness_queries(Some(elapsed));
    assert_eq!(
        probe
            .try_recv()
            .expect("readiness answered mid-flush")
            .expect("healthy verdict while the flush is parked"),
        ROUTE_COUNT
    );
    assert_eq!(
        histogram_sample_counts_by_label(
            &manager.metrics,
            "bgp_rib_readiness_query_wait_seconds",
            "seam",
        )["actor_loop"],
        1,
        "serving a readiness query must record its enqueue-to-service wait"
    );
    assert!(manager.pending_clean_policy_transition.is_some());

    // The flush then completes without fallback.
    loop {
        let (kind, outcome) = step_parked_transition(&mut manager);
        assert_eq!(kind, "commit");
        if outcome == "committed" {
            break;
        }
        assert_eq!(outcome, "continue");
    }
    assert_eq!(
        response.try_recv().unwrap(),
        Ok(crate::update::ExportPolicyCohortOutcome::Committed)
    );
}

/// The commit phase drains members in bounded batches: ceil(M/8)-1 Continue
/// polls, each flushing at most `COMMIT_MEMBERS_PER_POLL` members.
#[tokio::test]
async fn commit_flush_batches_are_bounded_and_drain_monotonically() {
    const MEMBER_COUNT: usize = 3 * super::super::COMMIT_MEMBERS_PER_POLL + 2;
    const ROUTE_COUNT: usize = 2;
    let (mut manager, peers, mut receivers) =
        direct_clean_transition_manager(MEMBER_COUNT, ROUTE_COUNT, None);
    let next_policy = community_chain(0xFDE8_2103);
    let mut response = start_clean_transition(&mut manager, &peers, &next_policy);

    let mut batch_sizes = Vec::new();
    let mut commit_continues = 0_usize;
    loop {
        let (kind, outcome) = step_parked_transition(&mut manager);
        assert_ne!(outcome, "fallback");
        if kind == "commit" {
            // Each member receives exactly one shared flush envelope, so the
            // per-poll count of newly delivered envelopes IS the batch size.
            let delivered = receivers
                .iter_mut()
                .filter_map(|receiver| receiver.try_recv().map(delivered).ok())
                .count();
            batch_sizes.push(delivered);
            if outcome == "committed" {
                break;
            }
            commit_continues += 1;
        } else {
            assert_eq!(outcome, "continue");
        }
    }
    assert_eq!(batch_sizes, vec![8, 8, 8, 2]);
    assert_eq!(
        commit_continues,
        MEMBER_COUNT.div_ceil(super::super::COMMIT_MEMBERS_PER_POLL) - 1
    );
    let destination = manager.grouped_member_of(peers[0]).expect("grouped");
    for &peer in &peers {
        assert_eq!(manager.grouped_member_of(peer), Some(destination));
    }
    assert_eq!(
        response.try_recv().unwrap(),
        Ok(crate::update::ExportPolicyCohortOutcome::Committed)
    );
}

/// One advertised page for `peer` through the general query lane, driven
/// at the exact seam under test; `None` when the seam left it queued.
fn advertised_page_at_transition_seam(
    manager: &mut RibManager,
    query_tx: &mpsc::Sender<RibUpdate>,
    peer: PeerId,
    between_polls: bool,
) -> Option<crate::update::RoutePage> {
    let (reply, mut response) = oneshot::channel();
    query_tx
        .try_send(RibUpdate::QueryRoutesPage {
            accept_releasing: false,
            live: false,
            scope: RouteQueryScope::Advertised { peer },
            filter: None,
            after: None,
            expected_version: None,
            page_size: 16,
            reply,
        })
        .unwrap();
    if between_polls {
        manager.drain_general_queries_between_transition_polls();
    } else {
        manager.drain_general_queries_if_unfenced();
    }
    response.try_recv().ok().map(|page| page.unwrap())
}

/// General queries arriving while the RIB owns a clean transition are
/// answered between its pre-commit polls from the pre-commit state (an
/// operator sees exactly what the read returned before the transition was
/// accepted), stay queued through the commit batches, and see the switched
/// state under a fresh advertised page generation once the transition is
/// terminal. Removing the between-poll drain parks the first read behind
/// the whole transition; serving during commit answers the second read from
/// half-moved memberships; dropping the commit-time page advance lets the
/// pre-commit continuation resume over the new state.
#[tokio::test]
async fn general_queries_served_between_precommit_polls_and_fenced_during_commit() {
    const MEMBER_COUNT: usize = 2 * super::super::COMMIT_MEMBERS_PER_POLL + 1;
    const ROUTE_COUNT: usize = 2;
    const OLD_COMMUNITY: u32 = 0xFDE8_2101;
    const NEXT_COMMUNITY: u32 = 0xFDE8_2108;
    let (query_tx, query_rx) = mpsc::channel(8);
    let (mut manager, peers, _receivers) =
        direct_clean_transition_manager(MEMBER_COUNT, ROUTE_COUNT, None);
    manager.query_rx = query_rx;
    let member = peers[MEMBER_COUNT - 1];
    let source = manager.grouped_member_of(member).expect("grouped");
    let next_policy = community_chain(NEXT_COMMUNITY);
    let mut response = start_clean_transition(&mut manager, &peers, &next_policy);
    let accepted_version = manager.route_page_advertised_version;

    // Park after the first bounded pre-commit poll: nothing committed has
    // moved, and the read must be answered right here.
    let (kind, outcome) = step_parked_transition(&mut manager);
    assert_eq!((kind, outcome), ("bounded", "continue"));
    let page = advertised_page_at_transition_seam(&mut manager, &query_tx, member, true)
        .expect("a general query is answered between pre-commit transition polls");
    assert_eq!(page.routes.len(), ROUTE_COUNT);
    assert!(
        page.routes
            .iter()
            .all(|route| route.communities().contains(&OLD_COMMUNITY)),
        "the pre-commit answer carries the installed (old) export policy"
    );
    assert_eq!(Some(page.version), accepted_version);
    assert_eq!(manager.grouped_member_of(member), Some(source));
    assert!(manager.pending_clean_policy_transition.is_some());

    // Drive to the first parked commit batch: the last member is still in
    // the source group while earlier members have moved, so the read must
    // stay queued rather than observe the half-switched fleet.
    loop {
        let (kind, outcome) = step_parked_transition(&mut manager);
        assert_eq!(outcome, "continue", "{kind} poll must park mid-transition");
        if kind == "commit" {
            break;
        }
    }
    assert_ne!(manager.grouped_member_of(peers[0]), Some(source));
    assert_eq!(manager.grouped_member_of(member), Some(source));
    assert!(
        advertised_page_at_transition_seam(&mut manager, &query_tx, member, true).is_none(),
        "general queries stay fenced while commit batches move memberships"
    );
    assert_eq!(manager.route_page_advertised_version, accepted_version);

    let queued = manager.query_rx.len();
    assert!(queued > 0);
    assert!(!manager.offer_paced_service());
    assert_eq!(
        manager.query_rx.len(),
        queued,
        "the due opportunity must retain the atomic read"
    );

    // Terminal commit: the queued read is released by the ordinary
    // post-update drain, answers from the new generation, and the page
    // version has moved so the pre-commit continuation cannot resume.
    loop {
        let (kind, outcome) = step_parked_transition(&mut manager);
        assert_eq!(kind, "commit");
        if outcome == "committed" {
            break;
        }
    }
    assert_eq!(
        response.try_recv().unwrap(),
        Ok(crate::update::ExportPolicyCohortOutcome::Committed)
    );
    assert_ne!(
        manager.route_page_advertised_version, accepted_version,
        "the terminal commit advances the advertised page generation"
    );
    manager.drain_general_queries_if_unfenced();
    let page = advertised_page_at_transition_seam(&mut manager, &query_tx, member, false)
        .expect("general queries resume after the terminal commit");
    assert!(
        page.routes
            .iter()
            .all(|route| route.communities().contains(&NEXT_COMMUNITY)),
        "the post-commit answer carries the committed (new) export policy"
    );
    assert_eq!(Some(page.version), manager.route_page_advertised_version);
}

/// The post-commit query trace counts the actor work run between the
/// terminal commit poll and the next general query, and that query's drain
/// consumes it: one attribution record per commit, and untraced drains
/// leave nothing armed.
#[tokio::test]
async fn post_commit_query_trace_accounts_work_until_first_general_query() {
    use super::super::{PostCommitQueryTrace, PostCommitWork};
    const ROUTE_COUNT: usize = 2;
    let (query_tx, query_rx) = mpsc::channel(8);
    let (mut manager, _peers, _receivers) = direct_clean_transition_manager(2, ROUTE_COUNT, None);
    manager.query_rx = query_rx;
    assert!(!manager.traced_route_chunk());
    assert!(manager.post_commit_query_trace.is_none());

    let fresh_trace = || PostCommitQueryTrace {
        since: std::time::Instant::now(),
        member_count: 2,
        terminal_poll: std::time::Duration::from_millis(1),
        queued_general_queries: 0,
        queued_summary_queries: 0,
        ingest_backlog: 0,
        busy: std::time::Duration::ZERO,
        route_chunks: 0,
        primary_updates: 0,
        resync_ticks: 0,
    };
    manager.post_commit_query_trace = Some(fresh_trace());
    let announced = vec![crate::test_support::make_route(
        Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24),
        Ipv4Addr::new(192, 0, 2, 42),
    )];
    manager.traced(PostCommitWork::PrimaryUpdate, |manager| {
        register_test_peer(manager, peer_v4(Ipv4Addr::new(192, 0, 2, 42)), 0);
        manager.handle_update(RibUpdate::RoutesReceived {
            session_id: 0,
            peer: peer_v4(Ipv4Addr::new(192, 0, 2, 42)),
            announced,
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        });
    });
    while manager.traced_route_chunk() {}
    let trace = manager
        .post_commit_query_trace
        .as_ref()
        .expect("trace stays armed until a query");
    assert_eq!(trace.primary_updates, 1);
    assert_eq!(
        trace.route_chunks, 1,
        "only the processed chunk counts, not the empty-queue probe"
    );
    assert!(trace.busy > std::time::Duration::ZERO);

    let (reply, mut response) = oneshot::channel();
    query_tx
        .try_send(RibUpdate::QueryLocRibCount { reply })
        .unwrap();
    manager.drain_general_queries_if_unfenced();
    assert!(
        response.try_recv().is_ok(),
        "the query is served by the drain that consumes the trace"
    );
    assert!(
        manager.post_commit_query_trace.is_none(),
        "the first general query consumes the trace"
    );

    let (reply, mut response) = oneshot::channel();
    query_tx
        .try_send(RibUpdate::QueryLocRibCount { reply })
        .unwrap();
    manager.drain_general_queries_if_unfenced();
    assert!(response.try_recv().is_ok());
    assert!(manager.post_commit_query_trace.is_none());
    let (summary_tx, summary_rx) = mpsc::channel(1);
    manager.summary_rx = Some(summary_rx);
    manager.post_commit_query_trace = Some(fresh_trace());
    let (reply, mut response) = oneshot::channel();
    summary_tx
        .try_send(crate::update::RibSummaryQuery::NeighborRibSnapshots {
            peers: Vec::new(),
            comparison: None,
            reply,
            include_retained: crate::RetainedRows::None,
        })
        .unwrap();
    manager.drain_general_queries_if_unfenced();
    assert!(response.try_recv().is_ok());
    assert!(
        manager.post_commit_query_trace.is_none(),
        "the first summary query also consumes the trace"
    );
}

/// A committed transition arms the post-commit query trace and the first
/// general query served afterwards consumes it, whichever event-loop path
/// delivers that query. With the actor idle after the commit (no primary
/// backlog) the delivering path is the query-lane select arm; a trace
/// consumed only by the bounded drains survives that query, so the record
/// is missing here and a later drain would report the whole idle gap as
/// the wait.
#[tokio::test(flavor = "current_thread")]
#[expect(
    clippy::too_many_lines,
    reason = "one running-actor scenario carries the log capture, the committed transition, and both query paths"
)]
async fn post_commit_query_trace_is_consumed_by_idle_select_arm_query() {
    use std::collections::BTreeMap;
    use std::sync::Arc as StdArc;

    use tracing::field::{Field, Visit};
    use tracing::span::{Attributes, Id, Record};
    use tracing::{Event, Metadata, Subscriber};

    #[derive(Default)]
    struct Fields(BTreeMap<String, String>);
    impl Visit for Fields {
        fn record_u64(&mut self, field: &Field, value: u64) {
            self.0.insert(field.name().to_string(), value.to_string());
        }
        fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
            self.0
                .insert(field.name().to_string(), format!("{value:?}"));
        }
    }
    struct Capture(StdArc<Mutex<Vec<Fields>>>);
    impl Subscriber for Capture {
        fn enabled(&self, _: &Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &Attributes<'_>) -> Id {
            Id::from_u64(1)
        }
        fn record(&self, _: &Id, _: &Record<'_>) {}
        fn record_follows_from(&self, _: &Id, _: &Id) {}
        fn event(&self, event: &Event<'_>) {
            let mut fields = Fields::default();
            event.record(&mut fields);
            self.0.lock().unwrap().push(fields);
        }
        fn enter(&self, _: &Id) {}
        fn exit(&self, _: &Id) {}
    }
    const RECORD: &str = "post-commit first general query timing";
    let captured = StdArc::new(Mutex::new(Vec::new()));
    let records = |captured: &Mutex<Vec<Fields>>| -> Vec<BTreeMap<String, String>> {
        captured
            .lock()
            .unwrap()
            .iter()
            .filter(|fields| fields.0.get("message").is_some_and(|m| m.contains(RECORD)))
            .map(|fields| fields.0.clone())
            .collect()
    };
    // The run loop is spawned on this current-thread runtime, so the
    // thread's default subscriber sees the actor's records.
    let _subscriber = tracing::subscriber::set_default(Capture(StdArc::clone(&captured)));

    // Sibling tests may register this process-wide callsite without a
    // subscriber. Warm it inside this scope, then refresh its cached interest
    // before measuring the real transition (the same pattern as other RIB logs).
    super::super::PostCommitQueryTrace {
        since: std::time::Instant::now(),
        member_count: 0,
        terminal_poll: std::time::Duration::ZERO,
        queued_general_queries: 0,
        queued_summary_queries: 0,
        ingest_backlog: 0,
        busy: std::time::Duration::ZERO,
        route_chunks: 0,
        primary_updates: 0,
        resync_ticks: 0,
    }
    .emit("general");
    tracing::callsite::rebuild_interest_cache();
    captured.lock().unwrap().clear();

    let (tx, rx) = mpsc::channel(32);
    let (query_tx, query_rx) = mpsc::channel(8);
    let manager = RibManager::new(rx, query_rx, None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());
    let probes = Arc::new(AtomicUsize::new(0));
    let reuses = Arc::new(AtomicUsize::new(0));
    let old_policy = community_chain(0xFDE8_2201);
    let next_policy = community_chain(0xFDE8_2202);
    let peers = [
        peer_v4(Ipv4Addr::new(10, 27, 0, 1)),
        peer_v4(Ipv4Addr::new(10, 27, 0, 2)),
    ];
    let mut receivers = Vec::new();
    for (index, peer) in peers.iter().copied().enumerate() {
        let mut spec = PeerUpSpec::ibgp(peer);
        spec.route_reflector_client = true;
        spec.export_policy = Some(old_policy.clone());
        receivers.push(
            peer_up_with_cohort_encoder(
                &tx,
                spec,
                Arc::new(CohortExactEncoder {
                    owner: u64::try_from(index + 1).unwrap(),
                    profile: 31,
                    max_len: 4_096,
                    generation: AtomicUsize::new(0),
                    advance_generation: false,
                    probes: Arc::clone(&probes),
                    reuses: Arc::clone(&reuses),
                }),
            )
            .await,
        );
    }
    let source = Ipv4Addr::new(192, 0, 2, 16);
    tx.send(registering_peer_up(peer_v4(source), 0))
        .await
        .unwrap();
    let routes_received = |prefix: Ipv4Prefix| RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(source),
        announced: vec![crate::test_support::make_route(prefix, source)],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    };
    tx.send(routes_received(Ipv4Prefix::new(
        Ipv4Addr::new(203, 0, 118, 0),
        24,
    )))
    .await
    .unwrap();
    for receiver in &mut receivers {
        assert_eq!(
            receiver.recv().await.map(delivered).unwrap().announce.len(),
            1
        );
    }

    let (reply, response) = oneshot::channel();
    tx.send(RibUpdate::ReplacePeerExportPolicies {
        preparation: None,
        replacements: peers
            .iter()
            .map(|&peer| crate::update::PeerExportPolicyReplacement {
                original_registration: None,
                peer,
                export_policy: Some(next_policy.clone()),
            })
            .collect(),
        reply,
    })
    .await
    .unwrap();
    assert_eq!(
        response.await.unwrap(),
        Ok(crate::update::ExportPolicyCohortOutcome::Committed)
    );
    let committed_at = std::time::Instant::now();
    for receiver in &mut receivers {
        let update = receiver.recv().await.map(delivered).unwrap();
        assert!(update.announce[0].attributes.iter().any(|attribute| {
            matches!(attribute, PathAttribute::Communities(values) if values.contains(&0xFDE8_2202))
        }));
    }
    assert!(
        records(&captured).is_empty(),
        "nothing is emitted before a query"
    );

    // Idle actor, then one general query delivered by the select arm.
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let idle_gap = committed_at.elapsed();
    let (reply, count) = oneshot::channel();
    query_tx
        .send(RibUpdate::QueryLocRibCount { reply })
        .await
        .unwrap();
    assert_eq!(count.await.unwrap(), 1);
    let first = records(&captured);
    assert_eq!(
        first.len(),
        1,
        "exactly one post-commit record after the first general query, \
         served from the idle select arm: {first:?}"
    );
    let wait_us: u64 = first[0]["first_query_wait_us"].parse().unwrap();
    let observed_us = u64::try_from(committed_at.elapsed().as_micros()).unwrap();
    assert!(
        wait_us >= u64::try_from(idle_gap.as_micros()).unwrap() && wait_us <= observed_us + 100_000,
        "first_query_wait_us={wait_us} must match the observed idle gap \
         ({idle_gap:?} .. {observed_us} us)"
    );
    assert_eq!(first[0]["queued_general_queries"], "0");

    // A later primary update and its bounded drain find no trace to emit.
    let (reply, count) = oneshot::channel();
    query_tx
        .try_send(RibUpdate::QueryLocRibCount { reply })
        .unwrap();
    tx.try_send(routes_received(Ipv4Prefix::new(
        Ipv4Addr::new(203, 0, 119, 0),
        24,
    )))
    .unwrap();
    let _ = count.await.unwrap();
    for receiver in &mut receivers {
        assert_eq!(
            receiver.recv().await.map(delivered).unwrap().announce.len(),
            1
        );
    }
    assert_eq!(
        records(&captured).len(),
        1,
        "the trace is consumed once; a later drain emits nothing"
    );

    drop(tx);
    drop(query_tx);
    handle.await.unwrap();
}

/// With wall-clock budget in hand, the probe-and-prepare phase strides the
/// whole cohort in a handful of polls instead of one route-slice per poll —
/// the fenced pre-commit window must not scale with table x member count
/// when the actor has time available.
#[tokio::test]
async fn probe_phase_uses_full_poll_budget_before_parking() {
    const MEMBER_COUNT: usize = 3 * super::super::COMMIT_MEMBERS_PER_POLL + 2;
    const ROUTE_COUNT: usize = 2;
    let (mut manager, peers, _receivers) =
        direct_clean_transition_manager(MEMBER_COUNT, ROUTE_COUNT, None);
    // The helper zeroes the budget for deterministic per-stride tests;
    // restore a generous one so pre-commit phases stride to completion.
    manager.flush_poll_budget = std::time::Duration::from_mins(1);
    let next_policy = community_chain(0xFDE8_2106);
    let mut response = start_clean_transition(&mut manager, &peers, &next_policy);

    let mut pre_commit_polls = 0_usize;
    loop {
        let (kind, outcome) = step_parked_transition(&mut manager);
        assert_ne!(outcome, "fallback");
        if kind == "commit" {
            if outcome == "committed" {
                break;
            }
        } else {
            pre_commit_polls += 1;
            assert_eq!(outcome, "continue");
        }
    }
    // Under a zero budget this shape needs one poll per member probe
    // route-slice (the test slice is a single route) plus classification
    // polls — dozens. A budgeted poll strides through; allow a small
    // constant for the distinct phases (classify, probe, validate,
    // snapshot seams).
    assert!(
        pre_commit_polls <= 8,
        "budgeted pre-commit phases must not scale with members x routes: {pre_commit_polls} polls"
    );
    assert_eq!(
        response.try_recv().unwrap(),
        Ok(crate::update::ExportPolicyCohortOutcome::Committed)
    );
}

/// With wall-clock budget available, one commit poll keeps flushing strides
/// instead of parking after a fixed member count — emission start must not
/// scale with fleet size when the actor has time in hand.
#[tokio::test]
async fn commit_flush_uses_full_poll_budget_before_parking() {
    const MEMBER_COUNT: usize = 3 * super::super::COMMIT_MEMBERS_PER_POLL + 2;
    const ROUTE_COUNT: usize = 2;
    let (mut manager, peers, mut receivers) =
        direct_clean_transition_manager(MEMBER_COUNT, ROUTE_COUNT, None);
    // The helper zeroes the budget for deterministic seam tests; restore a
    // generous one so the whole cohort fits a single poll.
    manager.flush_poll_budget = std::time::Duration::from_mins(1);
    let next_policy = community_chain(0xFDE8_2105);
    let mut response = start_clean_transition(&mut manager, &peers, &next_policy);

    let mut commit_polls = 0_usize;
    loop {
        let (kind, outcome) = step_parked_transition(&mut manager);
        assert_ne!(outcome, "fallback");
        if kind == "commit" {
            commit_polls += 1;
            if outcome == "committed" {
                break;
            }
        } else {
            assert_eq!(outcome, "continue");
        }
    }
    assert_eq!(commit_polls, 1, "budgeted poll drains the whole cohort");
    let delivered = receivers
        .iter_mut()
        .filter_map(|receiver| receiver.try_recv().map(delivered).ok())
        .count();
    assert_eq!(delivered, MEMBER_COUNT);
    assert_eq!(
        response.try_recv().unwrap(),
        Ok(crate::update::ExportPolicyCohortOutcome::Committed)
    );
}

/// Once the first batch has emitted, a member's dropped transport receiver
/// must not fall the transition back: the dead peer's envelope is silently
/// dropped, every other member commits, and the cohort ends Committed.
#[tokio::test]
async fn commit_flush_never_falls_back_after_first_emission() {
    const MEMBER_COUNT: usize = 10;
    const ROUTE_COUNT: usize = 2;
    let (mut manager, peers, mut receivers) =
        direct_clean_transition_manager(MEMBER_COUNT, ROUTE_COUNT, None);
    let next_policy = community_chain(0xFDE8_2104);
    let mut response = start_clean_transition(&mut manager, &peers, &next_policy);

    // First commit batch flushes members 0..8 (replacement order).
    loop {
        let (kind, outcome) = step_parked_transition(&mut manager);
        assert_eq!(outcome, "continue");
        if kind == "commit" {
            break;
        }
    }
    for receiver in &mut receivers[..8] {
        assert!(
            receiver.try_recv().map(delivered).is_ok(),
            "first batch flushed members 0..8"
        );
    }
    // Drop a NOT-yet-committed member's transport receiver mid-flush.
    drop(receivers.remove(9));

    loop {
        let (kind, outcome) = step_parked_transition(&mut manager);
        assert_eq!(kind, "commit");
        match outcome {
            "committed" => break,
            "continue" => {}
            other => panic!("post-emission poll must never {other}"),
        }
    }
    assert_eq!(
        response.try_recv().unwrap(),
        Ok(crate::update::ExportPolicyCohortOutcome::Committed)
    );
    // The surviving ninth member got its envelope; the dead member's
    // membership still committed with the cohort.
    assert!(receivers[8].try_recv().map(delivered).is_ok());
    let destination = manager.grouped_member_of(peers[0]).expect("grouped");
    assert_eq!(manager.grouped_member_of(peers[9]), Some(destination));
}

/// The observational snapshot surface keeps its chain-content dimension
/// (planning comparisons diff live rows against candidate rows on it),
/// while runtime classification skips the rendering entirely (LAN-886).
/// The digest must agree across distinct instances of content-equal
/// chains and differ across different chain content.
#[tokio::test]
async fn snapshot_rows_carry_content_stable_policy_fingerprints() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let shared = community_chain(0xFDE8_2114);
    let distinct = community_chain(0xFDE8_2115);
    let chains = [shared.clone(), shared.clone(), distinct.clone()];
    let mut peers = Vec::new();
    for (index, chain) in chains.into_iter().enumerate() {
        let peer = peer_v4(Ipv4Addr::new(10, 44, 0, u8::try_from(index + 1).unwrap()));
        peers.push(peer);
        let (outbound_tx, _outbound_rx) = mpsc::channel(8);
        manager.handle_update(RibUpdate::PeerUp {
            supersedes: None,
            peer,
            session_id: 0,
            peer_asn: 65_000,
            peer_router_id: Ipv4Addr::UNSPECIFIED,
            outbound_tx,
            export_policy: Some(chain),
            sendable_families: ipv4_sendable(),
            is_ebgp: false,
            route_reflector_client: true,
            sole_neighbor: false,
            orr_vantage: None,
            per_client_best: false,
            interpret_rfc1997: true,
            add_path_send_families: vec![],
            negotiated_orf_recv: vec![],
            negotiated_llgr_families: vec![],
        });
    }
    let (reply, response) = oneshot::channel();
    manager.handle_query_update_group_snapshot(reply);
    let snapshot = response.await.unwrap();
    let fingerprint_of = |peer: IpAddr| {
        snapshot
            .peers
            .iter()
            .find(|row| row.peer == PeerId::from_addr(peer))
            .expect("snapshot row per registered peer")
            .input
            .policy_fingerprint
            .clone()
            .expect("snapshot rows carry the planning fingerprint")
    };
    assert_eq!(
        fingerprint_of(peers[0].addr()),
        fingerprint_of(peers[1].addr()),
        "content-equal chain instances share one planning fingerprint"
    );
    assert_ne!(
        fingerprint_of(peers[0].addr()),
        fingerprint_of(peers[2].addr()),
        "different chain content yields a different planning fingerprint"
    );
}

/// LAN-886: a transition whose PRE-COMMIT phases outlive the ownership
/// budget must hand the cohort back fail-closed while every session is
/// still healthy. Before the budget existed, every pre-commit fallback
/// trigger was an invalidation event (session/channel loss, table drift),
/// so a slow-but-healthy transition fenced the actor — and all wire
/// output — until session teardown finally invalidated it: the grouped
/// IRR-scale reload wedged for the entire 600 s observation window and
/// completed `fallback_handoff` one second AFTER teardown. On the
/// pre-budget logic this test fails at the poll below with `continue`.
#[tokio::test(start_paused = true)]
async fn healthy_transition_past_precommit_budget_hands_off_fail_closed() {
    use crate::manager::distribution::CleanPolicyTransitionAdvance;
    const MEMBER_COUNT: usize = 4;
    const ROUTE_COUNT: usize = 3;
    let (mut manager, peers, mut receivers) =
        direct_clean_transition_manager(MEMBER_COUNT, ROUTE_COUNT, None);
    let next_policy = community_chain(0xFDE8_2112);
    let mut response = start_clean_transition(&mut manager, &peers, &next_policy);
    let source = manager.grouped_member_of(peers[0]).expect("grouped");

    // Healthy pre-commit progress first: classification completes.
    let (kind, outcome) = step_parked_transition(&mut manager);
    assert_eq!((kind, outcome), ("bounded", "continue"));

    // The fenced pre-commit work outlives the ownership budget (paused
    // time models the LAN-886 shape, where per-member classification cost
    // stretched the phases past any healthy observation window).
    tokio::time::advance(super::super::MAX_PRECOMMIT_POLICY_TRANSITION_OWNERSHIP).await;

    let pending = manager
        .pending_clean_policy_transition
        .take()
        .expect("transition still owned");
    match manager.advance_clean_policy_transition(pending) {
        CleanPolicyTransitionAdvance::Fallback(mut failed, _) => {
            failed
                .discard_uncommitted_transition(&mut manager)
                .expect("fallback cleanup succeeds");
            // Mirror the run loop's fallback arm: the caller receives the
            // authoritative per-peer handoff.
            let reply = failed.take_reply().expect("fallback owns the caller reply");
            reply
                .send(Ok(
                    crate::update::ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply {
                        prepared_batch: None,
                    },
                ))
                .expect("caller awaits the handoff");
        }
        CleanPolicyTransitionAdvance::Continue(_) => {
            panic!("healthy transition past its pre-commit budget must hand off, not continue")
        }
        CleanPolicyTransitionAdvance::Committed(_) => {
            panic!("healthy transition past its pre-commit budget must hand off, not commit")
        }
    }
    assert_eq!(
        response.try_recv().unwrap(),
        Ok(
            crate::update::ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply {
                prepared_batch: None
            }
        )
    );
    // Fail-closed: nothing externally visible happened — no envelope
    // reached any member and every membership is unchanged.
    for receiver in &mut receivers {
        assert!(receiver.try_recv().map(delivered).is_err());
    }
    for &peer in &peers {
        assert_eq!(manager.grouped_member_of(peer), Some(source));
    }
}

/// The pre-commit budget must never abort `CommitMembers`: once the first
/// batch has emitted, an over-budget transition still runs to `Committed`
/// (an envelope may already be on a member's wire — the phase-level
/// invariant of ADR-0105 §3.6).
#[tokio::test(start_paused = true)]
async fn over_budget_commit_flush_still_completes() {
    const MEMBER_COUNT: usize = 2 * super::super::COMMIT_MEMBERS_PER_POLL + 1;
    const ROUTE_COUNT: usize = 2;
    let (mut manager, peers, _receivers) =
        direct_clean_transition_manager(MEMBER_COUNT, ROUTE_COUNT, None);
    let next_policy = community_chain(0xFDE8_2113);
    let mut response = start_clean_transition(&mut manager, &peers, &next_policy);

    // Drive to the first parked commit poll (first batch already emitted).
    loop {
        let (kind, outcome) = step_parked_transition(&mut manager);
        assert_eq!(outcome, "continue", "{kind} poll must park mid-transition");
        if kind == "commit" {
            break;
        }
    }
    tokio::time::advance(super::super::MAX_PRECOMMIT_POLICY_TRANSITION_OWNERSHIP).await;
    loop {
        let (kind, outcome) = step_parked_transition(&mut manager);
        assert_eq!(kind, "commit");
        match outcome {
            "committed" => break,
            "continue" => {}
            other => panic!("over-budget commit flush must complete, not {other}"),
        }
    }
    assert_eq!(
        response.try_recv().unwrap(),
        Ok(crate::update::ExportPolicyCohortOutcome::Committed)
    );
    let destination = manager.grouped_member_of(peers[0]).expect("grouped");
    for &peer in &peers {
        assert_eq!(manager.grouped_member_of(peer), Some(destination));
    }
}

/// Fence integrity across the batched flush: a primary route update and a
/// second cohort enqueued behind an owned transition are processed only
/// after its terminal commit, in order — every member observes
/// flush-then-mutation-then-second-flush.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "the fence regression preserves full cohort setup plus the three-message queue-order proof"
)]
async fn fence_holds_queued_work_until_commit_flush_terminal() {
    const MEMBER_COUNT: usize = 3 * super::super::COMMIT_MEMBERS_PER_POLL + 2;
    const ROUTE_COUNT: usize = 2;
    let RunningManager { tx, handle } = spawn_running_manager(256, BgpMetrics::new());
    let probes = Arc::new(AtomicUsize::new(0));
    let reuses = Arc::new(AtomicUsize::new(0));
    let old_policy = community_chain(0xFDE8_2105);
    let mid_policy = community_chain(0xFDE8_2106);
    let final_policy = community_chain(0xFDE8_2107);
    let mut peers = Vec::new();
    let mut receivers = Vec::new();
    for index in 0..MEMBER_COUNT {
        let peer = peer_v4(Ipv4Addr::new(10, 43, 0, u8::try_from(index + 1).unwrap()));
        peers.push(peer);
        let mut spec = PeerUpSpec::ibgp(peer);
        spec.route_reflector_client = true;
        spec.export_policy = Some(old_policy.clone());
        receivers.push(
            peer_up_with_cohort_encoder(
                &tx,
                spec,
                Arc::new(CohortExactEncoder {
                    owner: u64::try_from(index + 1).unwrap(),
                    profile: 43,
                    max_len: 65_535,
                    generation: AtomicUsize::new(0),
                    advance_generation: false,
                    probes: Arc::clone(&probes),
                    reuses: Arc::clone(&reuses),
                }),
            )
            .await,
        );
    }
    let source = Ipv4Addr::new(192, 0, 2, 43);
    let announced = (0..ROUTE_COUNT)
        .map(|index| {
            crate::test_support::make_route(
                Ipv4Prefix::new(Ipv4Addr::new(198, 51, u8::try_from(index).unwrap(), 0), 24),
                source,
            )
        })
        .collect();

    tx.send(registering_peer_up(peer_v4(source), 0))
        .await
        .unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(source),
        announced,
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    for receiver in &mut receivers {
        assert_eq!(
            fixture_update(receiver.recv()).await.announce.len(),
            ROUTE_COUNT
        );
    }

    // Enqueue the cohort, then a primary update, then a second cohort —
    // all queued behind the owned transition.
    let (reply_mid, response_mid) = oneshot::channel();
    tx.send(RibUpdate::ReplacePeerExportPolicies {
        preparation: None,
        replacements: peers
            .iter()
            .map(|&peer| crate::update::PeerExportPolicyReplacement {
                original_registration: None,
                peer,
                export_policy: Some(mid_policy.clone()),
            })
            .collect(),
        reply: reply_mid,
    })
    .await
    .unwrap();
    let later_prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(source),
        announced: vec![crate::test_support::make_route(later_prefix, source)],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    let (reply_final, response_final) = oneshot::channel();
    tx.send(RibUpdate::ReplacePeerExportPolicies {
        preparation: None,
        replacements: peers
            .iter()
            .map(|&peer| crate::update::PeerExportPolicyReplacement {
                original_registration: None,
                peer,
                export_policy: Some(final_policy.clone()),
            })
            .collect(),
        reply: reply_final,
    })
    .await
    .unwrap();

    assert_eq!(
        response_mid.await.unwrap(),
        Ok(crate::update::ExportPolicyCohortOutcome::Committed)
    );
    assert_eq!(
        response_final.await.unwrap(),
        Ok(crate::update::ExportPolicyCohortOutcome::Committed),
        "the second cohort must queue behind the fence, not race the flush"
    );
    for receiver in &mut receivers {
        let flush = fixture_update(receiver.recv()).await;
        assert_eq!(
            flush.announce.len(),
            ROUTE_COUNT,
            "cohort flush precedes the queued primary update"
        );
        let primary = fixture_update(receiver.recv()).await;
        assert_eq!(primary.announce.len(), 1);
        assert_eq!(primary.announce[0].prefix, Prefix::V4(later_prefix));
        let second_flush = fixture_update(receiver.recv()).await;
        assert_eq!(
            second_flush.announce.len(),
            ROUTE_COUNT + 1,
            "second cohort flushes the post-mutation table"
        );
    }

    drop(tx);
    handle.await.unwrap();
}

/// A zero-budget resync tick completes one peer transaction; the withheld
/// remainder and its admitted proofs survive for the following ticks.
#[tokio::test]
async fn dirty_resync_tick_bounds_peers_and_preserves_backlog() {
    const PEER_COUNT: usize = 12;
    const ROUTE_COUNT: usize = 1;
    let (mut manager, peers, mut receivers) =
        direct_clean_transition_manager(PEER_COUNT, ROUTE_COUNT, None);
    for &peer in &peers {
        manager.mark_outbound_dirty(peer);
    }
    assert_eq!(manager.dirty_peers.len(), PEER_COUNT);

    // First tick: exactly the bounded slice resyncs (each successful dirty
    // resync of a grouped member replays the group table as one envelope);
    // the withheld backlog is reported and survives untouched.
    let backlog = manager.resync_dirty_peers_bounded();
    assert!(backlog, "a withheld remainder must be reported as backlog");
    assert_eq!(manager.dirty_peers.len(), PEER_COUNT - 1);
    assert_eq!(
        manager
            .pending_group_admitted
            .keys()
            .copied()
            .collect::<std::collections::BTreeSet<_>>(),
        manager.dirty_peers,
        "every withheld peer must retain its admitted-key proof"
    );
    let first_tick_envelopes = receivers
        .iter_mut()
        .filter_map(|receiver| receiver.try_recv().map(delivered).ok())
        .count();
    assert_eq!(first_tick_envelopes, 1);

    // Every subsequent tick completes one more peer, retaining the exact
    // proofs of the remaining backlog without over-reporting completion.
    for remaining in (0..PEER_COUNT - 1).rev() {
        let backlog = manager.resync_dirty_peers_bounded();
        assert_eq!(backlog, remaining != 0);
        assert_eq!(manager.dirty_peers.len(), remaining);
        assert_eq!(
            manager
                .pending_group_admitted
                .keys()
                .copied()
                .collect::<BTreeSet<_>>(),
            manager.dirty_peers
        );
    }
    assert!(manager.dirty_peers.is_empty());
    assert!(
        manager.pending_group_admitted.is_empty(),
        "completed recovery must release every admitted-key proof"
    );
    let second_tick_envelopes = receivers
        .iter_mut()
        .filter_map(|receiver| receiver.try_recv().map(delivered).ok())
        .count();
    assert_eq!(second_tick_envelopes, PEER_COUNT - 1);
}

/// With wall-clock budget in hand, one resync tick keeps taking strides
/// instead of parking after a fixed peer count — backlog recovery
/// throughput must not scale inversely with fleet size when the actor has
/// time available.
#[tokio::test]
async fn dirty_resync_tick_uses_full_poll_budget_before_parking() {
    const PEER_COUNT: usize = 12;
    const ROUTE_COUNT: usize = 1;
    let (mut manager, peers, mut receivers) =
        direct_clean_transition_manager(PEER_COUNT, ROUTE_COUNT, None);
    // The helper zeroes the budget for deterministic per-stride tests;
    // restore a generous one so the whole backlog drains in a single tick.
    manager.flush_poll_budget = std::time::Duration::from_mins(1);
    for &peer in &peers {
        manager.mark_outbound_dirty(peer);
    }
    assert_eq!(manager.dirty_peers.len(), PEER_COUNT);

    let backlog = manager.resync_dirty_peers_bounded();
    assert!(!backlog, "budgeted tick drains the whole backlog");
    assert!(manager.dirty_peers.is_empty());
    assert!(
        manager.pending_group_admitted.is_empty(),
        "completed recovery must release every admitted-key proof"
    );
    let envelopes = receivers
        .iter_mut()
        .filter_map(|receiver| receiver.try_recv().map(delivered).ok())
        .count();
    assert_eq!(envelopes, PEER_COUNT);
}

/// Failed sends must not spin the budget loop: peers whose channel is full
/// stay dirty after their attempt, and the tick returns without backlog
/// (they wait for the ordinary retry interval) instead of re-attempting
/// them until the budget expires.
#[tokio::test]
async fn dirty_resync_tick_attempts_each_peer_at_most_once() {
    const PEER_COUNT: usize = 12;
    const ROUTE_COUNT: usize = 1;
    let (mut manager, peers, mut receivers) =
        direct_clean_transition_manager(PEER_COUNT, ROUTE_COUNT, None);
    manager.flush_poll_budget = std::time::Duration::from_mins(1);
    // Saturate every outbound channel (helper capacity 8) by repeatedly
    // re-dirtying and resyncing without draining the receivers: each
    // grouped dirty resync replays the group table as one envelope, so the
    // channels fill and further sends fail, leaving the peers dirty.
    for _ in 0..9 {
        for &peer in &peers {
            manager.mark_outbound_dirty(peer);
        }
        manager.resync_dirty_peers_bounded();
    }
    for &peer in &peers {
        manager.mark_outbound_dirty(peer);
    }
    let _ = &mut receivers;
    let started = std::time::Instant::now();
    let backlog = manager.resync_dirty_peers_bounded();
    assert!(
        !backlog,
        "attempted-but-failed peers are not withheld backlog"
    );
    assert!(
        !manager.dirty_peers.is_empty(),
        "peers with saturated channels stay dirty for the ordinary retry"
    );
    assert!(
        started.elapsed() < std::time::Duration::from_secs(30),
        "the tick must terminate without spinning the budget loop"
    );
}

const FULL_CHANNEL_SOURCE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 42);
const FULL_CHANNEL_CAPACITY: usize = 4;

fn full_channel_prefix(third: u8) -> Prefix {
    Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, third, 0), 24))
}

/// One synchronous distribution pass for a source announce/withdraw.
fn full_channel_pass(manager: &mut RibManager, announce: &[u8], withdraw: &[u8]) {
    let announced = announce
        .iter()
        .map(|&third| {
            crate::test_support::make_route(
                Ipv4Prefix::new(Ipv4Addr::new(198, 51, third, 0), 24),
                FULL_CHANNEL_SOURCE,
            )
        })
        .collect();
    let withdrawn = withdraw
        .iter()
        .map(|&third| (full_channel_prefix(third), 0))
        .collect();

    register_test_peer(manager, peer_v4(FULL_CHANNEL_SOURCE), 0);
    manager.handle_update(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(FULL_CHANNEL_SOURCE),
        announced,
        withdrawn,
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    while manager.process_next_route_chunk() {}
}

/// Two members (`stuck`, `live`) holding prefixes 0-2. Four further
/// announces fill `stuck`'s outbound channel while `live` drains. Mark the
/// blocked member dirty before withdrawing prefix 0 to exercise dirty replay.
fn full_channel_manager(
    ungrouped: bool,
) -> (
    RibManager,
    PeerId,
    PeerId,
    mpsc::Receiver<OutboundRouteUpdate>,
    mpsc::Receiver<OutboundRouteUpdate>,
) {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    manager.test_force_ungrouped = ungrouped;
    let stuck = peer_v4(Ipv4Addr::new(10, 43, 0, 1));
    let live = peer_v4(Ipv4Addr::new(10, 43, 0, 2));
    let mut receivers = Vec::new();
    for peer in [stuck, live] {
        let (outbound_tx, mut outbound_rx) = mpsc::channel(FULL_CHANNEL_CAPACITY);
        manager.handle_update(RibUpdate::PeerUp {
            supersedes: None,
            peer,
            session_id: 0,
            peer_asn: 65_000,
            peer_router_id: Ipv4Addr::UNSPECIFIED,
            outbound_tx,
            export_policy: None,
            sendable_families: ipv4_sendable(),
            is_ebgp: false,
            route_reflector_client: true,
            sole_neighbor: false,
            orr_vantage: None,
            per_client_best: false,
            interpret_rfc1997: true,
            add_path_send_families: vec![],
            negotiated_orf_recv: vec![],
            negotiated_llgr_families: vec![],
        });
        while outbound_rx.try_recv().map(delivered).is_ok() {}
        receivers.push(outbound_rx);
    }
    let mut live_rx = receivers.pop().unwrap();
    let mut stuck_rx = receivers.pop().unwrap();
    assert_eq!(manager.grouped_member_of(stuck).is_none(), ungrouped);
    full_channel_pass(&mut manager, &[0, 1, 2], &[]);
    while stuck_rx.try_recv().map(delivered).is_ok() {}
    while live_rx.try_recv().map(delivered).is_ok() {}
    for third in 10..10 + u8::try_from(FULL_CHANNEL_CAPACITY).unwrap() {
        full_channel_pass(&mut manager, &[third], &[]);
        while live_rx.try_recv().map(delivered).is_ok() {}
    }
    assert!(manager.outbound_channel_full(stuck));
    assert!(!manager.dirty_peers.contains(&stuck));
    // These controls test retry construction and interior readiness once
    // dirty; clean full-channel owed-key handling has separate coverage.
    assert!(manager.mark_outbound_dirty(stuck));
    full_channel_pass(&mut manager, &[], &[0]);
    assert!(manager.dirty_peers.contains(&stuck));
    assert!(!manager.dirty_peers.contains(&live));
    let live_withdraw = live_rx.try_recv().map(delivered).unwrap();
    assert!(
        live_withdraw
            .unicast_withdrawals()
            .copied()
            .collect::<Vec<_>>()
            .contains(&(full_channel_prefix(0), 0))
    );
    (manager, stuck, live, stuck_rx, live_rx)
}

/// While a dirty member's outbound channel stays full, neither the ingest
/// pass nor the resync tick builds its resync; once the channel drains,
/// the next tick resyncs it exactly once with the withdrawal and the
/// announce it missed.
fn dirty_member_with_full_channel_defers_resync(ungrouped: bool) {
    let (mut manager, stuck, live, mut stuck_rx, mut live_rx) = full_channel_manager(ungrouped);
    manager.adj_rib_out_commit_stats = AdjRibOutCommitStats::default();

    full_channel_pass(&mut manager, &[20], &[]);
    let live_update = live_rx
        .try_recv()
        .map(delivered)
        .expect("the live member keeps receiving");
    assert!(
        live_update
            .announce
            .iter()
            .any(|route| route.prefix == full_channel_prefix(20))
    );
    assert!(manager.resync_tick_pending());
    manager.resync_dirty_peers_bounded();
    assert_eq!(
        manager.adj_rib_out_commit_stats.resync_builds, 0,
        "a dirty member with a full channel builds no resync"
    );
    assert!(manager.dirty_peers.contains(&stuck));
    assert!(manager.outbound_channel_full(stuck));
    assert!(manager.resync_tick_pending(), "the retry stays armed");

    // The session drains what was queued before the member went dirty.
    for _ in 0..FULL_CHANNEL_CAPACITY {
        stuck_rx.try_recv().map(delivered).unwrap();
    }
    assert!(stuck_rx.try_recv().map(delivered).is_err());

    manager.resync_dirty_peers_bounded();
    assert_eq!(manager.adj_rib_out_commit_stats.resync_builds, 1);
    assert!(!manager.dirty_peers.contains(&stuck));
    let resync = stuck_rx
        .try_recv()
        .map(delivered)
        .expect("one resync envelope");
    assert!(
        stuck_rx.try_recv().map(delivered).is_err(),
        "exactly one resync envelope"
    );
    assert!(
        resync
            .unicast_withdrawals()
            .copied()
            .collect::<Vec<_>>()
            .contains(&(full_channel_prefix(0), 0)),
        "the resync withdraws the prefix withdrawn while the channel was full"
    );
    assert!(
        resync
            .announce
            .iter()
            .any(|route| route.prefix == full_channel_prefix(20)),
        "the resync announces the prefix added while the channel was full"
    );
    assert!(
        resync
            .announce
            .iter()
            .all(|route| route.prefix != full_channel_prefix(0))
    );

    assert!(!manager.resync_tick_pending());
    manager.resync_dirty_peers_bounded();
    assert_eq!(manager.adj_rib_out_commit_stats.resync_builds, 1);
    assert!(stuck_rx.try_recv().map(delivered).is_err());
    assert!(!manager.dirty_peers.contains(&live));
}

#[test]
fn grouped_dirty_member_with_full_channel_defers_resync_until_drained() {
    dirty_member_with_full_channel_defers_resync(false);
}

#[test]
fn ungrouped_dirty_peer_with_full_channel_defers_resync_until_drained() {
    dirty_member_with_full_channel_defers_resync(true);
}

/// Apply envelopes in transport order and record withdrawals before and after
/// the receiver purges its stale paths at `EoRR`. A withdrawal must name a
/// route the receiver holds.
#[derive(Default)]
struct RefreshReceiver {
    held: BTreeMap<(Prefix, u32), bool>,
    markers: Vec<(Afi, Safi, rustbgpd_wire::RouteRefreshSubtype)>,
    withdrawals: Vec<((Prefix, u32), bool)>,
    /// Markers and withdrawals in wire order.
    order: Vec<&'static str>,
}

impl RefreshReceiver {
    fn drain(&mut self, rx: &mut mpsc::Receiver<OutboundRouteUpdate>) {
        use rustbgpd_wire::RouteRefreshSubtype::{BoRR, EoRR};
        while let Ok(update) = rx.try_recv() {
            for &marker in &update.refresh_markers {
                if marker.2 == BoRR {
                    self.order.push("BoRR");
                    self.markers.push(marker);
                    for stale in self.held.values_mut() {
                        *stale = true;
                    }
                }
            }
            for key in update.unicast_withdrawals() {
                let after_eorr = self.markers.iter().any(|&(_, _, kind)| kind == EoRR);
                self.withdrawals.push((*key, after_eorr));
                self.order.push("W");
                assert!(
                    self.held.remove(key).is_some(),
                    "withdrawal of {key:?}, which the receiver does not hold"
                );
            }
            for route in update.announce.iter() {
                self.held.insert((route.prefix, route.path_id), false);
            }
            for &marker in &update.refresh_markers {
                if marker.2 == EoRR {
                    self.order.push("EoRR");
                    self.markers.push(marker);
                    self.held.retain(|_, stale| !*stale);
                }
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RefreshPeer {
    Grouped,
    RefusedProof,
    RegroupedJoiner,
    Private,
    GroupLeaver,
    PrivateJoiner,
    RefusedProofLeaver,
}

/// Two members on the transport's outbound channel capacity hold a route.
/// One stops reading while the source announces until its channel is full;
/// the route's withdrawal is then refused, so the member goes dirty owing it.
/// The member drains and sends a ROUTE-REFRESH before the resync tick. With
/// a proof (or privately), the answer (`BoRR`, the current table, `EoRR`)
/// settles the owed withdrawal, and the resync must not withdraw the route
/// again. A private joiner carries its private table into the group as its
/// proof, so it answers the same way, through one regroup or two. Without a
/// proof (the refused-proof shapes) only the resync knows the withdrawal: the
/// answer waits for it and the resync sends it in its own turn, ahead of
/// `BoRR`. Red proof: without either, the member's `EoRR` purges the route
/// and the resync then withdraws a route the receiver no longer holds.
#[expect(
    clippy::too_many_lines,
    reason = "one transcript fills a real session channel, then refreshes and resyncs"
)]
fn refresh_answer_settles_the_owed_withdrawal(shape: RefreshPeer) {
    use super::super::update_groups::RecoveryFallbackCause;
    use rustbgpd_wire::RouteRefreshSubtype::{BoRR, EoRR};

    const SESSION_CHANNEL: usize = 4096;
    let prefix = |index: u32| {
        Prefix::V4(Ipv4Prefix::new(
            Ipv4Addr::from(u32::from(Ipv4Addr::new(198, 18, 0, 0)) + index),
            32,
        ))
    };
    let pass = |manager: &mut RibManager, announced: Option<u32>, withdrawn: Option<u32>| {
        register_test_peer(manager, peer_v4(FULL_CHANNEL_SOURCE), 0);
        manager.handle_update(RibUpdate::RoutesReceived {
            session_id: 0,
            peer: peer_v4(FULL_CHANNEL_SOURCE),
            announced: announced
                .map(|index| {
                    let Prefix::V4(prefix) = prefix(index) else {
                        unreachable!()
                    };
                    make_route(prefix, FULL_CHANNEL_SOURCE)
                })
                .into_iter()
                .collect(),
            withdrawn: withdrawn
                .map(|index| (prefix(index), 0))
                .into_iter()
                .collect(),
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        });
        while manager.process_next_route_chunk() {}
    };
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    // A full channel is the refusal under test: the default row credit,
    // whatever a credit sweep sets.
    manager.outbound_row_credit_override = None;
    manager.test_force_ungrouped = shape == RefreshPeer::Private;
    let joiner = matches!(
        shape,
        RefreshPeer::PrivateJoiner | RefreshPeer::RegroupedJoiner
    );
    let refused = matches!(
        shape,
        RefreshPeer::RefusedProof | RefreshPeer::RefusedProofLeaver
    );
    let stuck = peer_v4(Ipv4Addr::new(10, 44, 0, 1));
    let live = peer_v4(Ipv4Addr::new(10, 44, 0, 2));
    let mut receivers = Vec::new();
    for peer in [stuck, live] {
        let (outbound_tx, mut outbound_rx) = mpsc::channel(SESSION_CHANNEL);
        manager.handle_update(RibUpdate::PeerUp {
            supersedes: None,
            peer,
            session_id: 0,
            peer_asn: 65_000,
            peer_router_id: Ipv4Addr::UNSPECIFIED,
            outbound_tx,
            export_policy: (joiner && peer == stuck).then(peer_context_chain),
            sendable_families: ipv4_sendable(),
            is_ebgp: false,
            route_reflector_client: true,
            sole_neighbor: false,
            orr_vantage: None,
            per_client_best: false,
            interpret_rfc1997: true,
            add_path_send_families: vec![],
            negotiated_orf_recv: vec![],
            negotiated_llgr_families: vec![],
        });
        while outbound_rx.try_recv().is_ok() {}
        receivers.push(outbound_rx);
    }
    let mut live_rx = receivers.pop().unwrap();
    let mut stuck_rx = receivers.pop().unwrap();
    let starts_private = shape == RefreshPeer::Private || joiner;
    assert_eq!(manager.grouped_member_of(stuck).is_none(), starts_private);
    let mut receiver = RefreshReceiver::default();
    pass(&mut manager, Some(0), None);
    receiver.drain(&mut stuck_rx);
    assert!(receiver.held.contains_key(&(prefix(0), 0)));
    for index in 1..=u32::try_from(SESSION_CHANNEL).unwrap() {
        pass(&mut manager, Some(index), None);
        while live_rx.try_recv().is_ok() {}
    }
    assert!(manager.outbound_channel_full(stuck));
    let fill = if shape == RefreshPeer::Private {
        // Deliver one queued row without changing the final route inventory,
        // then refill its slot only after the withdrawal's preflight.
        let first = stuck_rx.try_recv().unwrap();
        assert_eq!(first.announce.len(), 1);
        assert_eq!(first.unicast_withdrawals().count(), 0);
        let route = &first.announce[0];
        receiver.held.insert((route.prefix, route.path_id), false);
        drop(first);
        assert_eq!(manager.outbound_peers[&stuck].capacity(), 1);
        let fill = FillChannelOnSnapshot::install(&mut manager, stuck);
        fill.arm();
        Some(fill)
    } else {
        None
    };
    assert!(!manager.dirty_peers.contains(&stuck));
    if refused {
        // The full writer triggers speculative OLD capture. Refuse its next
        // allocation under the normal ledger limits.
        manager
            .pending_group_admitted
            .fail_next_allocation_for_test();
    }
    pass(&mut manager, None, Some(0));
    if let Some(fill) = &fill {
        fill.assert_full();
    }
    if joiner {
        assert!(!manager.dirty_peers.contains(&stuck));
        assert_eq!(
            manager.owing(stuck).unwrap().rendered(),
            [(
                (Afi::Ipv4 as u16, Safi::Unicast as u8),
                Some(prefix(0).to_string())
            )]
        );
    } else {
        assert!(
            manager.dirty_peers.contains(&stuck),
            "the refused withdrawal"
        );
    }
    if refused {
        let group = &manager.group_ribs[&manager.grouped_member_of(stuck).unwrap()];
        assert!(group.tombstones.contains(&(prefix(0), 0)));
        assert!(manager.pending_group_admitted.get(&stuck).is_none());
        assert_eq!(
            manager.group_recovery_fallback(stuck),
            Some(RecoveryFallbackCause::AllocationFailure)
        );
    }
    if shape == RefreshPeer::RefusedProof {
        // The deferral is the dirty member's alone: its clean sibling in the
        // same group, beside the same tombstone, is answered in the request's
        // own turn.
        assert_eq!(
            manager.grouped_member_of(live),
            manager.grouped_member_of(stuck)
        );
        assert!(!manager.dirty_peers.contains(&live));
        assert!(!manager.pending_group_admitted.contains_key(&live));
        while live_rx.try_recv().is_ok() {}
        manager.handle_update(RibUpdate::RouteRefreshRequest {
            queued: Arc::default(),
            peer: live,
            session_id: 0,
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
        });
        let mut sibling = RefreshReceiver::default();
        sibling.drain(&mut live_rx);
        assert_eq!(sibling.order, ["BoRR", "EoRR"]);
        assert_eq!(sibling.held.len(), SESSION_CHANNEL);
        assert!(!manager.pending_refresh.contains_key(&live));
    }
    if shape == RefreshPeer::RefusedProofLeaver {
        // The leave carries the group's tombstones out as the leaver's extra
        // withdrawals; it stays dirty with no proof and no group.
        manager
            .replace_peer_export_policy_synchronously(stuck, Some(peer_context_chain()))
            .unwrap();
        assert!(manager.grouped_member_of(stuck).is_none(), "left dirty");
        assert!(manager.dirty_peers.contains(&stuck));
        assert!(!manager.pending_group_admitted.contains_key(&stuck));
        assert!(!manager.pending_regroup_baseline.contains_key(&stuck));
        assert!(
            manager.pending_extra_withdraws[&stuck]
                .unicast
                .contains(&(prefix(0), 0))
        );
    }
    if shape == RefreshPeer::GroupLeaver {
        assert!(manager.pending_group_admitted.contains_key(&stuck));
        manager
            .replace_peer_export_policy_synchronously(stuck, Some(peer_context_chain()))
            .unwrap();
        assert!(manager.grouped_member_of(stuck).is_none(), "left dirty");
        assert!(manager.dirty_peers.contains(&stuck));
        assert!(
            manager
                .adj_ribs_out
                .get(&stuck)
                .is_none_or(AdjRibOut::is_empty)
        );
    }

    let refresh = |manager: &mut RibManager| {
        manager.handle_update(RibUpdate::RouteRefreshRequest {
            queued: Arc::default(),
            peer: stuck,
            session_id: 0,
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
        });
    };
    if joiner {
        manager
            .replace_peer_export_policy_synchronously(stuck, None)
            .unwrap();
        assert_eq!(
            manager.grouped_member_of(stuck),
            manager.grouped_member_of(live)
        );
        assert!(manager.grouped_member_of(stuck).is_some());
        assert!(manager.dirty_peers.contains(&stuck));
        assert!(manager.owing(stuck).is_none());
        assert!(!manager.pending_extra_withdraws.contains_key(&stuck));
        assert!(manager.adj_ribs_out[&stuck].is_empty());
    }
    if shape == RefreshPeer::RegroupedJoiner {
        // The second regroup hands the unfinished baseline to the new
        // group's withdrawal candidates.
        let unrelated = Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 1), 32);
        manager
            .replace_peer_export_policy_synchronously(stuck, Some(deny_chain(unrelated)))
            .unwrap();
        let group = manager.grouped_member_of(stuck).unwrap();
        assert_ne!(Some(group), manager.grouped_member_of(live));
        assert!(!manager.pending_regroup_baseline.contains_key(&stuck));
        assert!(
            !manager.group_ribs[&group]
                .tombstones
                .contains(&(prefix(0), 0))
        );
    }
    let fallback = refused;
    if fallback || joiner {
        // A refresh while the writer is full waits for the resync.
        refresh(&mut manager);
        assert!(manager.pending_refresh[&stuck].contains(&(Afi::Ipv4, Safi::Unicast)));
        assert!(manager.dirty_peers.contains(&stuck));
    }
    if shape == RefreshPeer::PrivateJoiner {
        assert!(
            manager.pending_regroup_baseline[&stuck]
                .unicast
                .contains_key(&(prefix(0), 0))
        );
    } else if shape == RefreshPeer::RegroupedJoiner {
        assert!(
            manager.pending_extra_withdraws[&stuck]
                .unicast
                .contains(&(prefix(0), 0))
        );
    }

    if let Some(fill) = &fill {
        fill.release();
    }
    receiver.drain(&mut stuck_rx);
    refresh(&mut manager);
    receiver.drain(&mut stuck_rx);
    if fallback {
        // Deferred with room in the writer: the resync answers in its own
        // turn. The tick's refresh-retry lane runs ahead of the resync and
        // skips a dirty peer, so without the resync's retry the answer would
        // need a second tick.
        assert_eq!(receiver.order, [""; 0]);
        assert!(manager.pending_refresh.contains_key(&stuck));
        manager.resync_dirty_peers_bounded();
        receiver.drain(&mut stuck_rx);
        assert_eq!(receiver.order, ["W", "BoRR", "EoRR"]);
        assert!(!manager.pending_refresh.contains_key(&stuck));
    } else {
        assert!(!receiver.held.contains_key(&(prefix(0), 0)));
    }
    for _ in 0..8 {
        if !manager.resync_tick_pending() {
            break;
        }
        manager.resync_dirty_peers_bounded();
        receiver.drain(&mut stuck_rx);
    }
    assert!(!manager.dirty_peers.contains(&stuck));
    assert!(!manager.pending_refresh.contains_key(&stuck));
    assert_eq!(
        receiver.markers,
        [
            (Afi::Ipv4, Safi::Unicast, BoRR),
            (Afi::Ipv4, Safi::Unicast, EoRR)
        ]
    );
    assert_eq!(
        receiver
            .withdrawals
            .iter()
            .filter(|(_, after_eorr)| *after_eorr)
            .count(),
        0,
        "resync withdrew a key purged at EoRR: {:?}",
        receiver.withdrawals
    );
    assert_eq!(receiver.withdrawals, [((prefix(0), 0), false)]);
    let order = if fallback {
        ["W", "BoRR", "EoRR"]
    } else {
        ["BoRR", "W", "EoRR"]
    };
    assert_eq!(receiver.order, order);
    let expected: BTreeSet<_> = (1..=u32::try_from(SESSION_CHANNEL).unwrap())
        .map(|index| (prefix(index), 0))
        .collect();
    assert_eq!(
        receiver.held.keys().copied().collect::<BTreeSet<_>>(),
        expected
    );
}

#[test]
fn grouped_refresh_answer_settles_the_owed_withdrawal() {
    refresh_answer_settles_the_owed_withdrawal(RefreshPeer::Grouped);
}

#[test]
fn ungrouped_refresh_answer_settles_the_owed_withdrawal() {
    refresh_answer_settles_the_owed_withdrawal(RefreshPeer::Private);
}

/// Red proof: without the proof sweep in the per-peer arm, the leaver's
/// `EoRR` purges the route and its resync withdraws it again.
#[test]
fn group_leaver_refresh_answer_settles_the_owed_withdrawal() {
    refresh_answer_settles_the_owed_withdrawal(RefreshPeer::GroupLeaver);
}

#[test]
fn grouped_refused_proof_refresh_settles_withdrawal_before_eorr() {
    refresh_answer_settles_the_owed_withdrawal(RefreshPeer::RefusedProof);
}

#[test]
fn regrouped_joiner_refresh_settles_withdrawal_before_eorr() {
    refresh_answer_settles_the_owed_withdrawal(RefreshPeer::RegroupedJoiner);
}

#[test]
fn private_joiner_refresh_settles_the_regroup_baseline_withdrawal() {
    refresh_answer_settles_the_owed_withdrawal(RefreshPeer::PrivateJoiner);
}

/// Red proof: with the deferral limited to grouped members, the leaver's
/// answer goes out first and its resync then withdraws a purged route.
#[test]
fn refused_proof_leaver_refresh_settles_withdrawal_before_borr() {
    refresh_answer_settles_the_owed_withdrawal(RefreshPeer::RefusedProofLeaver);
}

/// A dirty dual-stack member's proof admits IPv4 and IPv6 keys it may hold:
/// one IPv4 and one IPv6 route it is owed withdrawals for, and IPv4 routes it
/// still retains. Its IPv4 refresh answer withdraws only the owed IPv4 key;
/// the IPv6 withdrawal is left to the resync. Red proof: dropping either half
/// of the grouped sweep's guard (the family or the retention check)
/// withdraws other keys in the answer.
#[test]
fn grouped_refresh_answer_withdraws_only_the_family_keys_the_member_left() {
    let ipv4 = |third: u8| Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, third, 0), 24));
    let ipv6 = Prefix::V6(Ipv6Prefix::new("2001:db8:c::".parse().unwrap(), 48));
    let route = |prefix: Prefix| {
        let mut route = make_route(
            Ipv4Prefix::new(Ipv4Addr::new(198, 51, 0, 0), 24),
            FULL_CHANNEL_SOURCE,
        );
        route.prefix = prefix;
        route
    };
    let pass = |manager: &mut RibManager, announced: Vec<Prefix>, withdrawn: Vec<Prefix>| {
        register_test_peer(manager, peer_v4(FULL_CHANNEL_SOURCE), 0);
        manager.handle_update(RibUpdate::RoutesReceived {
            session_id: 0,
            peer: peer_v4(FULL_CHANNEL_SOURCE),
            announced: announced.into_iter().map(route).collect(),
            withdrawn: withdrawn.into_iter().map(|prefix| (prefix, 0)).collect(),
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        });
        while manager.process_next_route_chunk() {}
    };
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let stuck = peer_v4(Ipv4Addr::new(10, 45, 0, 1));
    let live = peer_v4(Ipv4Addr::new(10, 45, 0, 2));
    let mut receivers = Vec::new();
    for (peer, capacity) in [(stuck, FULL_CHANNEL_CAPACITY), (live, 64)] {
        let (outbound_tx, mut outbound_rx) = mpsc::channel(capacity);
        manager.handle_update(RibUpdate::PeerUp {
            supersedes: None,
            peer,
            session_id: 0,
            peer_asn: 65_000,
            peer_router_id: Ipv4Addr::UNSPECIFIED,
            outbound_tx,
            export_policy: None,
            sendable_families: dual_stack_sendable(),
            is_ebgp: false,
            route_reflector_client: true,
            sole_neighbor: false,
            orr_vantage: None,
            per_client_best: false,
            interpret_rfc1997: true,
            add_path_send_families: vec![],
            negotiated_orf_recv: vec![],
            negotiated_llgr_families: vec![],
        });
        while outbound_rx.try_recv().is_ok() {}
        receivers.push(outbound_rx);
    }
    let mut live_rx = receivers.pop().unwrap();
    let mut stuck_rx = receivers.pop().unwrap();
    assert!(manager.grouped_member_of(stuck).is_some());
    pass(&mut manager, vec![ipv4(1), ipv4(2), ipv6], vec![]);
    while stuck_rx.try_recv().is_ok() {}
    for third in 10..10 + u8::try_from(FULL_CHANNEL_CAPACITY).unwrap() {
        pass(&mut manager, vec![ipv4(third)], vec![]);
    }
    while live_rx.try_recv().is_ok() {}
    assert!(manager.outbound_channel_full(stuck));
    pass(&mut manager, vec![], vec![ipv4(1), ipv6]);
    assert!(manager.dirty_peers.contains(&stuck));
    let proof = manager.pending_group_admitted.get(&stuck).expect("a proof");
    assert!(proof.contains(&ExactExportKey::Unicast(ipv6, 0)));
    assert!(proof.contains(&ExactExportKey::Unicast(ipv4(2), 0)));
    while stuck_rx.try_recv().is_ok() {}

    manager.handle_update(RibUpdate::RouteRefreshRequest {
        queued: Arc::default(),
        peer: stuck,
        session_id: 0,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    });
    let mut withdrawn = Vec::new();
    let mut announced = BTreeSet::new();
    while let Ok(update) = stuck_rx.try_recv() {
        withdrawn.extend(update.unicast_withdrawals().copied());
        announced.extend(update.announce.iter().map(|route| route.prefix));
    }
    assert_eq!(withdrawn, vec![(ipv4(1), 0)]);
    assert!(
        announced.contains(&ipv4(2)),
        "the retained route is replayed"
    );
    manager.resync_dirty_peers_bounded();
    let mut resync_withdrawn = Vec::new();
    while let Ok(update) = stuck_rx.try_recv() {
        resync_withdrawn.extend(update.unicast_withdrawals().copied());
    }
    assert_eq!(resync_withdrawn, vec![(ipv6, 0)]);
}

/// A forced peer that is already dirty still records later missed passes,
/// but does not rebuild its whole table while the receiver is full. Once
/// the receiver drains, force re-announces an unchanged advertised prefix.
fn force_resync_with_full_channel_defers_until_drained(ungrouped: bool) {
    let (mut manager, stuck, _live, mut stuck_rx, mut live_rx) = full_channel_manager(ungrouped);
    manager.adj_rib_out_commit_stats = AdjRibOutCommitStats::default();
    let drops = counter_metric_value(&manager.metrics, "bgp_outbound_route_drops_total", &[]);
    let (ack_tx, _response) = oneshot::channel();
    manager.handle_refresh_peer_outbound(stuck, ack_tx, None);
    assert_eq!(manager.adj_rib_out_commit_stats.resync_builds, 0);
    assert!(manager.force_outbound_peers.contains(&stuck));
    assert!(manager.dirty_peers.contains(&stuck));
    for third in [20, 21, 22] {
        full_channel_pass(&mut manager, &[third], &[]);
        while live_rx.try_recv().map(delivered).is_ok() {}
        manager.resync_dirty_peers_bounded();
        assert_eq!(
            manager.adj_rib_out_commit_stats.resync_builds, 0,
            "ingest and timer passes must not rebuild while full"
        );
        assert!(manager.force_outbound_peers.contains(&stuck));
        assert!(manager.dirty_peers.contains(&stuck));
        assert!(manager.resync_tick_pending());
    }
    assert_metric(
        counter_metric_value(&manager.metrics, "bgp_outbound_route_drops_total", &[]),
        drops,
        "deferred forced passes do not count failed sends",
    );

    for _ in 0..FULL_CHANNEL_CAPACITY {
        stuck_rx
            .try_recv()
            .map(delivered)
            .expect("queued envelope before the jam");
    }
    assert!(stuck_rx.try_recv().map(delivered).is_err());
    manager.resync_dirty_peers_bounded();
    assert_eq!(manager.adj_rib_out_commit_stats.resync_builds, 1);
    let replay = stuck_rx
        .try_recv()
        .map(delivered)
        .expect("one forced replay after drain");
    assert!(
        stuck_rx.try_recv().map(delivered).is_err(),
        "exactly one replay envelope"
    );
    assert!(
        replay
            .unicast_withdrawals()
            .copied()
            .collect::<Vec<_>>()
            .contains(&(full_channel_prefix(0), 0)),
        "missed withdrawal is retained"
    );
    assert!(
        replay
            .announce
            .iter()
            .any(|route| route.prefix == full_channel_prefix(2)),
        "force bypasses AdjRibOut equality for an unchanged route"
    );
    assert!(
        replay
            .announce
            .iter()
            .any(|route| route.prefix == full_channel_prefix(22)),
        "churn while full is included"
    );
    assert!(!manager.dirty_peers.contains(&stuck));
    assert!(!manager.force_outbound_peers.contains(&stuck));
    assert!(!manager.resync_tick_pending());
    manager.resync_dirty_peers_bounded();
    assert_eq!(manager.adj_rib_out_commit_stats.resync_builds, 1);
    assert!(
        stuck_rx.try_recv().map(delivered).is_err(),
        "settled force stays quiet"
    );
}

#[test]
fn grouped_force_resync_with_full_channel_defers_until_drained() {
    force_resync_with_full_channel_defers_until_drained(false);
}

#[test]
fn ungrouped_force_resync_with_full_channel_defers_until_drained() {
    force_resync_with_full_channel_defers_until_drained(true);
}

#[test]
fn clean_force_resync_waits_for_capacity_before_first_build() {
    let (mut manager, peers, mut receivers) = direct_clean_transition_manager(1, 1, None);
    let peer = peers[0];
    let mut receiver = receivers.pop().unwrap();
    let permits: Vec<_> = (0..8)
        .map(|_| {
            manager.outbound_peers[&peer]
                .clone()
                .try_reserve_owned()
                .unwrap()
        })
        .collect();
    assert!(!manager.dirty_peers.contains(&peer));
    assert!(manager.outbound_channel_full(peer));
    manager.adj_rib_out_commit_stats = AdjRibOutCommitStats::default();
    let (ack_tx, _response) = oneshot::channel();
    manager.handle_refresh_peer_outbound(peer, ack_tx, None);
    assert_eq!(manager.adj_rib_out_commit_stats.resync_builds, 0);
    assert!(manager.force_outbound_peers.contains(&peer));
    assert!(manager.dirty_peers.contains(&peer));
    drop(permits);
    manager.resync_dirty_peers_bounded();
    assert_eq!(manager.adj_rib_out_commit_stats.resync_builds, 1);
    let replay = receiver
        .try_recv()
        .map(delivered)
        .expect("force replays after capacity returns");
    assert_eq!(replay.announce.len(), 1);
    assert!(receiver.try_recv().map(delivered).is_err());
    assert!(!manager.force_outbound_peers.contains(&peer));
    assert!(!manager.dirty_peers.contains(&peer));
}

#[test]
fn empty_forced_view_clears_after_capacity_returns() {
    let (mut manager, peers, mut receivers) = direct_clean_transition_manager(1, 0, None);
    let peer = peers[0];
    let mut receiver = receivers.pop().unwrap();
    let permits: Vec<_> = (0..8)
        .map(|_| {
            manager.outbound_peers[&peer]
                .clone()
                .try_reserve_owned()
                .unwrap()
        })
        .collect();
    manager.adj_rib_out_commit_stats = AdjRibOutCommitStats::default();
    let (reply, _response) = oneshot::channel();
    manager.handle_refresh_peer_outbound(peer, reply, None);
    assert_eq!(manager.adj_rib_out_commit_stats.resync_builds, 0);
    assert!(manager.force_outbound_peers.contains(&peer));
    assert!(manager.dirty_peers.contains(&peer));
    drop(permits);

    manager.resync_dirty_peers_bounded();
    assert_eq!(manager.adj_rib_out_commit_stats.resync_builds, 1);
    assert!(
        receiver.try_recv().map(delivered).is_err(),
        "no empty envelope is emitted"
    );
    assert!(!manager.force_outbound_peers.contains(&peer));
    assert!(!manager.dirty_peers.contains(&peer));
    manager.resync_dirty_peers_bounded();
    assert_eq!(manager.adj_rib_out_commit_stats.resync_builds, 1);
}

#[test]
fn forced_peer_outside_dirty_tick_slice_waits_for_capacity() {
    let peer_count = super::super::RESYNC_PEERS_PER_TICK + 1;
    let (mut manager, peers, mut receivers) = direct_clean_transition_manager(peer_count, 1, None);
    let withheld = peers[peer_count - 1];
    let permits: Vec<_> = (0..8)
        .map(|_| {
            manager.outbound_peers[&withheld]
                .clone()
                .try_reserve_owned()
                .unwrap()
        })
        .collect();
    assert!(manager.outbound_channel_full(withheld));
    for &peer in &peers {
        manager.force_outbound_peers.insert(peer);
        manager.mark_outbound_dirty(peer);
    }
    manager.adj_rib_out_commit_stats = AdjRibOutCommitStats::default();

    manager.resync_dirty_peers_bounded();
    assert_eq!(
        manager.adj_rib_out_commit_stats.resync_builds, 1,
        "the withheld forced peer must not rebuild against its full channel"
    );
    assert!(manager.force_outbound_peers.contains(&withheld));
    assert!(manager.dirty_peers.contains(&withheld));
    assert!(receivers[peer_count - 1].try_recv().map(delivered).is_err());
    for receiver in &mut receivers[..1] {
        assert_eq!(
            receiver.try_recv().map(delivered).unwrap().announce.len(),
            1
        );
        assert!(receiver.try_recv().map(delivered).is_err());
    }
    for receiver in &mut receivers[1..peer_count - 1] {
        assert!(receiver.try_recv().map(delivered).is_err());
    }

    drop(permits);
    for _ in 1..peer_count {
        manager.resync_dirty_peers_bounded();
    }
    assert_eq!(manager.adj_rib_out_commit_stats.resync_builds, peer_count);
    assert_eq!(
        receivers[peer_count - 1]
            .try_recv()
            .map(delivered)
            .unwrap()
            .announce
            .len(),
        1
    );
    assert!(receivers[peer_count - 1].try_recv().map(delivered).is_err());
    assert!(!manager.force_outbound_peers.contains(&withheld));
    assert!(!manager.dirty_peers.contains(&withheld));
    manager.resync_dirty_peers_bounded();
    assert_eq!(manager.adj_rib_out_commit_stats.resync_builds, peer_count);
}

/// How the session holding a pending forced resync ends.
#[derive(Clone, Copy, Debug)]
enum ForcedSessionEnd {
    GracefulRestart,
    ReplacementPeerUp,
    CollisionFailback,
}

/// A forced resync still pending against a full channel belongs to the
/// session that owned the channel. When that outbound registration ends,
/// the next registration's initial table already carries every route; a
/// leftover force bit made the first distribution pass after it replay the
/// whole table a second time.
#[expect(
    clippy::too_many_lines,
    reason = "one scenario keeps its registrations and assertions together"
)]
fn forced_resync_does_not_outlive_registration(end: ForcedSessionEnd, ungrouped: bool) {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    manager.test_force_ungrouped = ungrouped;
    let stuck = peer_v4(Ipv4Addr::new(10, 44, 0, 1));
    let live = peer_v4(Ipv4Addr::new(10, 44, 0, 2));
    let peer_up = |peer, session_id, outbound_tx| RibUpdate::PeerUp {
        supersedes: None,
        peer,
        session_id,
        peer_asn: 65_000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx,
        export_policy: None,
        sendable_families: ipv4_sendable(),
        is_ebgp: false,
        route_reflector_client: true,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: vec![],
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    };
    let (live_tx, mut live_rx) = mpsc::channel(64);
    manager.handle_update(peer_up(live, 0, live_tx));
    let (first_tx, mut first_rx) = mpsc::channel(64);
    manager.handle_update(peer_up(stuck, 0, first_tx));
    // A collision failback needs a second session that took over the
    // registration while the first stays live as the survivor.
    let (mut active_session, mut second_rx) = (0, None);
    if matches!(end, ForcedSessionEnd::CollisionFailback) {
        let (second_tx, rx) = mpsc::channel(64);
        manager.handle_update(peer_up(stuck, 1, second_tx));
        active_session = 1;
        second_rx = Some(rx);
    }
    full_channel_pass(&mut manager, &[0, 1, 2], &[]);
    let drain = |rx: &mut mpsc::Receiver<OutboundRouteUpdate>| {
        let mut announced = Vec::new();
        while let Ok(update) = rx.try_recv().map(delivered) {
            announced.extend(update.announce.iter().map(|route| route.prefix));
        }
        announced
    };
    drain(&mut live_rx);
    drain(&mut first_rx);
    if let Some(rx) = second_rx.as_mut() {
        drain(rx);
    }
    assert_eq!(manager.grouped_member_of(stuck).is_none(), ungrouped);

    // The forced resync cannot run while the active channel is full.
    let mut permits = Vec::new();
    while let Ok(permit) = manager.outbound_peers[&stuck].clone().try_reserve_owned() {
        permits.push(permit);
    }
    let (reply, _response) = oneshot::channel();
    manager.handle_refresh_peer_outbound(stuck, reply, None);
    assert!(manager.force_outbound_peers.contains(&stuck));

    let mut next_rx = match end {
        ForcedSessionEnd::GracefulRestart => {
            manager.handle_update(RibUpdate::PeerGracefulRestart {
                peer: stuck,
                session_id: active_session,
                restart_time: 120,
                stale_routes_time: 360,
                gr_families: ipv4_sendable(),
                peer_notification_gr: false,
                peer_llgr_capable: false,
                peer_llgr_families: vec![],
                llgr_stale_time: 0,
            });
            let (next_tx, next_rx) = mpsc::channel(64);
            manager.handle_update(peer_up(stuck, 2, next_tx));
            next_rx
        }
        ForcedSessionEnd::ReplacementPeerUp => {
            let (next_tx, next_rx) = mpsc::channel(64);
            manager.handle_update(peer_up(stuck, 2, next_tx));
            next_rx
        }
        ForcedSessionEnd::CollisionFailback => {
            manager.handle_update(RibUpdate::PeerDown {
                peer: stuck,
                session_id: active_session,
            });
            first_rx
        }
    };
    drop(permits);

    let mut initial = drain(&mut next_rx);
    initial.sort_unstable();
    assert_eq!(
        initial,
        [0, 1, 2].map(full_channel_prefix),
        "{end:?}: the new registration's initial table sends each route once"
    );

    // An ordinary distribution pass and resync tick after the initial table.
    full_channel_pass(&mut manager, &[30], &[]);
    manager.resync_dirty_peers_bounded();
    assert_eq!(
        drain(&mut next_rx),
        [full_channel_prefix(30)],
        "{end:?}: a force bit left from the ended registration replayed the table"
    );
    assert!(!manager.force_outbound_peers.contains(&stuck));
}

#[test]
fn grouped_forced_resync_cleared_by_graceful_restart() {
    forced_resync_does_not_outlive_registration(ForcedSessionEnd::GracefulRestart, false);
}

#[test]
fn ungrouped_forced_resync_cleared_by_graceful_restart() {
    forced_resync_does_not_outlive_registration(ForcedSessionEnd::GracefulRestart, true);
}

#[test]
fn grouped_forced_resync_cleared_by_replacement_peer_up() {
    forced_resync_does_not_outlive_registration(ForcedSessionEnd::ReplacementPeerUp, false);
}

#[test]
fn ungrouped_forced_resync_cleared_by_replacement_peer_up() {
    forced_resync_does_not_outlive_registration(ForcedSessionEnd::ReplacementPeerUp, true);
}

#[test]
fn grouped_forced_resync_cleared_by_collision_failback() {
    forced_resync_does_not_outlive_registration(ForcedSessionEnd::CollisionFailback, false);
}

#[test]
fn ungrouped_forced_resync_cleared_by_collision_failback() {
    forced_resync_does_not_outlive_registration(ForcedSessionEnd::CollisionFailback, true);
}

fn family_distribution_cases() -> [(Afi, Safi, bool); 7] {
    [
        (Afi::Ipv4, Safi::MplsVpn, false),
        (Afi::Ipv4, Safi::MplsVpn, true),
        (Afi::Ipv4, Safi::LabeledUnicast, false),
        (Afi::Ipv4, Safi::RtConstrain, false),
        (Afi::L2Vpn, Safi::Evpn, false),
        (Afi::BgpLs, Safi::BgpLs, false),
        (Afi::Ipv4, Safi::FlowSpec, false),
    ]
}

fn announce_family_route(manager: &mut RibManager, source: Ipv4Addr, safi: Safi, index: u8) {
    use crate::route::RouteOrigin;
    let peer = peer_v4(source);
    register_test_peer(manager, peer, 0);
    let update = match safi {
        Safi::MplsVpn => RibUpdate::VpnRoutesReceived {
            peer,
            session_id: 0,
            announced: vec![VpnRibRoute {
                origin_type: RouteOrigin::Ebgp,
                ..make_vpn_rib_route(source, index, 100, 100)
            }],
            withdrawn: vec![],
        },
        Safi::LabeledUnicast => RibUpdate::LabeledRoutesReceived {
            peer,
            session_id: 0,
            announced: vec![crate::route::LabeledRibRoute {
                origin_type: RouteOrigin::Ebgp,
                ..make_labeled_rib_route(source, index, 100, 100)
            }],
            withdrawn: vec![],
        },
        Safi::RtConstrain => RibUpdate::RtcRoutesReceived {
            peer,
            session_id: 0,
            announced: vec![crate::route::RtcRibRoute {
                origin_type: RouteOrigin::Ebgp,
                ..make_rtc_rib_route(source, u16::from(index), 100)
            }],
            withdrawn: vec![],
        },
        Safi::BgpLs => RibUpdate::BgpLsRoutesReceived {
            peer,
            session_id: 0,
            announced: vec![BgpLsRibRoute {
                origin_type: RouteOrigin::Ebgp,
                ..make_bgpls_route(source, index, 100)
            }],
            withdrawn: vec![],
        },
        Safi::Evpn | Safi::FlowSpec => {
            let mut flowspec = make_flowspec_route(source);
            flowspec.rule.components = vec![rustbgpd_wire::FlowSpecComponent::DestinationPrefix(
                rustbgpd_wire::FlowSpecPrefix::V4(Ipv4Prefix::new(
                    Ipv4Addr::new(198, 51, index, 0),
                    24,
                )),
            )];
            RibUpdate::RoutesReceived {
                peer,
                session_id: 0,
                announced: vec![],
                withdrawn: vec![],
                flowspec_announced: if safi == Safi::FlowSpec {
                    vec![flowspec]
                } else {
                    vec![]
                },
                flowspec_withdrawn: vec![],
                evpn_announced: if safi == Safi::Evpn {
                    vec![EvpnRibRoute {
                        origin_type: RouteOrigin::Ebgp,
                        ..make_evpn_imet(source, u32::from(index))
                    }]
                } else {
                    vec![]
                },
                evpn_withdrawn: vec![],
                validated_with: None,
            }
        }
        _ => panic!("unsupported family fixture: {safi:?}"),
    };
    manager.handle_update(update);
    while manager.process_next_route_chunk() {}
}

fn family_delta_counts(update: &OutboundRouteUpdate, safi: Safi) -> (usize, usize) {
    match safi {
        Safi::MplsVpn => (update.vpn_announce.len(), update.vpn_withdraw.len()),
        Safi::LabeledUnicast => (update.labeled_announce.len(), update.labeled_withdraw.len()),
        Safi::RtConstrain => (update.rtc_announce.len(), update.rtc_withdraw.len()),
        Safi::BgpLs => (update.bgpls_announce.len(), update.bgpls_withdraw.len()),
        Safi::Evpn => (update.evpn_announce.len(), update.evpn_withdraw.len()),
        Safi::FlowSpec => (
            update.flowspec_announce.len(),
            update.flowspec_withdraw.len(),
        ),
        _ => panic!("unsupported family fixture: {safi:?}"),
    }
}

#[test]
fn family_distribution_skips_closed_receivers_and_keeps_live_withdrawals() {
    for (afi, safi, ungrouped) in family_distribution_cases() {
        let (_tx, rx) = mpsc::channel(1);
        let policy = PolicyChain::new(vec![Policy {
            entries: vec![],
            default_action: PolicyAction::Permit,
        }]);
        let mut manager =
            RibManager::new(rx, dummy_query_rx(), Some(policy), None, BgpMetrics::new());
        manager.test_force_ungrouped = ungrouped;
        let closed = PeerId::from_addr("10.43.0.1".parse().unwrap());
        let healthy = PeerId::from_addr("10.43.0.2".parse().unwrap());
        let family = vec![(afi, safi)];
        drop(register_direct_peer_with_families(
            &mut manager,
            closed,
            family.clone(),
        ));
        let mut healthy_rx =
            register_direct_peer_with_families(&mut manager, healthy, family.clone());
        while healthy_rx.try_recv().map(delivered).is_ok() {}
        if safi == Safi::MplsVpn {
            assert_eq!(manager.vpn_grouped_member_of(closed).is_some(), !ungrouped);
        }
        let before = manager
            .export_policy_counters
            .get(&closed)
            .map(crate::update::ExportPolicyCounters::snapshot)
            .unwrap_or_default();
        let captured = Arc::new(Mutex::new(Vec::new()));
        tracing::subscriber::with_default(
            CaptureSubscriber {
                level: tracing::Level::WARN,
                events: Arc::clone(&captured),
            },
            || {
                warm_family_full_warnings(afi, safi, ungrouped);
                captured.lock().unwrap().clear();
                let source = Ipv4Addr::new(192, 0, 2, 42);
                for index in 1..=3 {
                    announce_family_route(&mut manager, source, safi, index);
                    assert_eq!(
                        family_delta_counts(&healthy_rx.try_recv().map(delivered).unwrap(), safi),
                        (1, 0)
                    );
                }
                manager.handle_update(RibUpdate::PeerDown {
                    peer: peer_v4(source),
                    session_id: 0,
                });
                assert_eq!(
                    family_delta_counts(&healthy_rx.try_recv().map(delivered).unwrap(), safi),
                    (0, 3)
                );
            },
        );
        assert!(
            captured.lock().unwrap().is_empty(),
            "{safi:?} grouped={}: closed receiver WARN",
            !ungrouped
        );
        assert_metric(
            counter_metric_value(&manager.metrics, "bgp_outbound_route_drops_total", &[]),
            0.0,
            "closed family failed sends",
        );
        assert_eq!(
            manager
                .export_policy_counters
                .get(&closed)
                .map(crate::update::ExportPolicyCounters::snapshot)
                .unwrap_or_default(),
            before
        );
        assert!(manager.outbound_peers.contains_key(&closed));
        assert!(manager.dirty_peers.is_empty());
        manager.handle_update(RibUpdate::PeerDown {
            peer: closed,
            session_id: 0,
        });
        assert!(!manager.outbound_peers.contains_key(&closed));
    }
}

#[test]
fn family_distribution_full_receivers_retry_and_replacements_stay_live() {
    for (afi, safi, ungrouped) in family_distribution_cases() {
        let (mut manager, peer, mut receiver, mut permits) =
            full_family_receiver(afi, safi, ungrouped);
        let owned = (safi == Safi::MplsVpn && manager.vpn_grouped_member_of(peer).is_some())
            || (safi == Safi::Evpn && manager.evpn_grouped_member_of(peer).is_some());
        let fill = if owned {
            None
        } else {
            drop(permits.pop().unwrap());
            let fill = FillChannelOnSnapshot::install(&mut manager, peer);
            fill.arm();
            Some(fill)
        };
        let family = vec![(afi, safi)];
        let source = Ipv4Addr::new(192, 0, 2, 42);
        let captured = Arc::new(Mutex::new(Vec::new()));
        tracing::subscriber::with_default(
            CaptureSubscriber {
                level: tracing::Level::WARN,
                events: Arc::clone(&captured),
            },
            || {
                warm_family_full_warnings(afi, safi, ungrouped);
                captured.lock().unwrap().clear();
                announce_family_route(&mut manager, source, safi, 1);
            },
        );
        if let Some(fill) = &fill {
            fill.assert_full();
        }
        assert_eq!(
            captured.lock().unwrap().len(),
            1,
            "{safi:?}: full receiver keeps WARN"
        );
        assert!(manager.dirty_peers.contains(&peer));
        if let Some(fill) = &fill {
            fill.release();
        }
        drop(permits);
        manager.resync_dirty_peers_bounded();
        assert_eq!(
            family_delta_counts(&receiver.try_recv().map(delivered).unwrap(), safi),
            (1, 0)
        );
        assert!(!manager.dirty_peers.contains(&peer));
        drop(receiver);
        let mut replacement = register_direct_peer_session(&mut manager, peer, family, 1);
        while replacement.try_recv().map(delivered).is_ok() {}
        manager.handle_update(RibUpdate::PeerDown {
            peer,
            session_id: 0,
        });
        announce_family_route(&mut manager, source, safi, 2);
        assert_eq!(
            family_delta_counts(&replacement.try_recv().map(delivered).unwrap(), safi),
            (1, 0)
        );
        assert_eq!(manager.outbound_session_ids[&peer], 1);
        assert!(!manager.outbound_channel_gone(peer));
    }
}

/// A manager whose single `(afi, safi)` receiver is live but full.
fn full_family_receiver(
    afi: Afi,
    safi: Safi,
    ungrouped: bool,
) -> (
    RibManager,
    PeerId,
    mpsc::Receiver<OutboundRouteUpdate>,
    Vec<mpsc::OwnedPermit<OutboundRouteUpdate>>,
) {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    manager.test_force_ungrouped = ungrouped;
    let peer = PeerId::from_addr("10.43.0.1".parse().unwrap());
    let mut receiver = register_direct_peer_with_families(&mut manager, peer, vec![(afi, safi)]);
    while receiver.try_recv().map(delivered).is_ok() {}
    let permits = (0..8)
        .map(|_| {
            manager.outbound_peers[&peer]
                .clone()
                .try_reserve_owned()
                .unwrap()
        })
        .collect();
    (manager, peer, receiver, permits)
}

/// Reach the unicast and this family's deferral WARN callsites from the
/// observing thread, then rebuild interest. Each family's WARN is its own
/// callsite, so a sibling test without a subscriber could otherwise register
/// it as disabled first and leave a WARN assertion blind.
fn warm_family_full_warnings(afi: Afi, safi: Safi, ungrouped: bool) {
    warm_full_outbound_warning();
    let (mut warm, peer, _receiver, mut permits) = full_family_receiver(afi, safi, ungrouped);
    let owned = (safi == Safi::MplsVpn && warm.vpn_grouped_member_of(peer).is_some())
        || (safi == Safi::Evpn && warm.evpn_grouped_member_of(peer).is_some());
    let fill = if owned {
        None
    } else {
        drop(permits.pop().unwrap());
        let fill = FillChannelOnSnapshot::install(&mut warm, peer);
        fill.arm();
        Some(fill)
    };
    announce_family_route(&mut warm, Ipv4Addr::new(192, 0, 2, 42), safi, 1);
    if let Some(fill) = &fill {
        fill.assert_full();
    }
    tracing::callsite::rebuild_interest_cache();
}

fn warm_full_outbound_warning() {
    let (mut manager, peers, _receivers) = direct_clean_transition_manager(1, 0, None);
    let _permits: Vec<_> = (0..8)
        .map(|_| {
            manager.outbound_peers[&peers[0]]
                .clone()
                .try_reserve_owned()
                .unwrap()
        })
        .collect();
    distribute_direct_route(
        &mut manager,
        Ipv4Addr::new(192, 0, 2, 42),
        Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24),
    );
    tracing::callsite::rebuild_interest_cache();
}

#[test]
fn distribution_skips_closed_receivers_before_peer_down() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let closed: Vec<_> = (1..=1_000_u32)
        .map(|index| {
            IpAddr::V4(Ipv4Addr::from(
                u32::from(Ipv4Addr::new(10, 42, 0, 0)) + index,
            ))
        })
        .collect();
    for &peer in &closed {
        drop(register_direct_peer(&mut manager, PeerId::from_addr(peer)));
    }
    let healthy = PeerId::from_addr("10.43.0.1".parse().unwrap());
    let mut healthy_rx = register_direct_peer(&mut manager, healthy);
    assert_eq!(
        healthy_rx.try_recv().map(delivered).unwrap().end_of_rib,
        ipv4_sendable()
    );
    let captured = Arc::new(Mutex::new(Vec::new()));
    tracing::subscriber::with_default(
        CaptureSubscriber {
            level: tracing::Level::WARN,
            events: Arc::clone(&captured),
        },
        || {
            warm_full_outbound_warning();
            captured.lock().unwrap().clear();
            let source = Ipv4Addr::new(192, 0, 2, 42);
            for index in 0..4 {
                let prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, index, 0), 24);
                distribute_direct_route(&mut manager, source, prefix);
                let update = healthy_rx.try_recv().map(delivered).unwrap();
                assert!(
                    update
                        .announce
                        .iter()
                        .any(|route| route.prefix == Prefix::V4(prefix))
                );
            }
            // The source's real teardown must still withdraw all routes from
            // the healthy member, despite the unrelated closed registrations.
            manager.handle_update(RibUpdate::PeerDown {
                peer: peer_v4(source),
                session_id: 0,
            });
            drain_source_departure(&mut manager);
            let mut remaining: HashSet<_> = (0..4)
                .map(|index| Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, index, 0), 24)))
                .collect();
            while let Ok(update) = healthy_rx.try_recv().map(delivered) {
                for &(prefix, path_id) in update.unicast_withdrawals() {
                    assert_eq!(path_id, 0);
                    assert!(remaining.remove(&prefix), "unexpected withdrawal {prefix}");
                }
            }
            assert!(remaining.is_empty(), "missing withdrawals {remaining:?}");
            assert_eq!(
                manager.outbound_peers.len(),
                1_001,
                "only PeerDown owns deregistration"
            );
            assert!(manager.dirty_peers.is_empty());
        },
    );
    let warnings = captured.lock().unwrap();
    assert!(
        warnings.is_empty(),
        "closed channels must not create repeated WARNs: {}",
        warnings.len()
    );
    // Skipping the closed receiver also avoids redundant attempted sends
    // and their failed-send accounting; this is more than log-level suppression.
    assert_metric(
        counter_metric_value(&manager.metrics, "bgp_outbound_route_drops_total", &[]),
        0.0,
        "outbound failed sends",
    );
    manager.handle_update(RibUpdate::PeerDown {
        peer: PeerId::from_addr(closed[0]),
        session_id: 0,
    });
    assert!(
        !manager
            .outbound_peers
            .contains_key(&PeerId::from_addr(closed[0]))
    );
}

#[test]
fn distribution_full_live_receiver_still_warns_and_retries() {
    let (mut manager, peers, mut receivers) = direct_clean_transition_manager(1, 0, None);
    let peer = peers[0];
    let permits: Vec<_> = (0..8)
        .map(|_| {
            manager.outbound_peers[&peer]
                .clone()
                .try_reserve_owned()
                .unwrap()
        })
        .collect();
    let captured = Arc::new(Mutex::new(Vec::new()));
    tracing::subscriber::with_default(
        CaptureSubscriber {
            level: tracing::Level::WARN,
            events: Arc::clone(&captured),
        },
        || {
            warm_full_outbound_warning();
            captured.lock().unwrap().clear();
            distribute_direct_route(
                &mut manager,
                Ipv4Addr::new(192, 0, 2, 42),
                Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24),
            );
        },
    );
    assert_eq!(
        captured.lock().unwrap().len(),
        1,
        "full live channels retain WARN"
    );
    assert!(manager.dirty_peers.contains(&peer));
    assert_metric(
        counter_metric_value(&manager.metrics, "bgp_outbound_route_drops_total", &[]),
        1.0,
        "outbound failed sends",
    );
    drop(permits);
    manager.resync_dirty_peers_bounded();
    assert_eq!(
        receivers[0]
            .try_recv()
            .map(delivered)
            .unwrap()
            .announce
            .len(),
        1
    );
    assert!(!manager.dirty_peers.contains(&peer));
}

#[test]
fn distribution_replacement_of_closed_receiver_routes_normally() {
    let (mut manager, peers, receivers) = direct_clean_transition_manager(1, 0, None);
    let peer = peers[0];
    drop(receivers);
    let source = Ipv4Addr::new(192, 0, 2, 42);
    distribute_direct_route(
        &mut manager,
        source,
        Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24),
    );
    let (outbound_tx, mut replacement_rx) = mpsc::channel(8);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        peer,
        session_id: 1,
        peer_asn: 65_000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx,
        export_policy: None,
        sendable_families: ipv4_sendable(),
        is_ebgp: false,
        route_reflector_client: true,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: vec![],
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    });
    while replacement_rx.try_recv().map(delivered).is_ok() {}
    manager.handle_update(RibUpdate::PeerDown {
        peer,
        session_id: 0,
    });
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 114, 0), 24);
    distribute_direct_route(&mut manager, source, prefix);
    let update = replacement_rx.try_recv().map(delivered).unwrap();
    assert!(
        update
            .announce
            .iter()
            .any(|route| route.prefix == Prefix::V4(prefix))
    );
    assert_eq!(manager.outbound_session_ids[&peer], 1);
    assert!(!manager.outbound_channel_gone(peer));
}

/// LAN-459 regression: a dirty backlog whose outbound channels are all
/// closed (sessions torn down, e.g. at shutdown) must quiesce in one
/// tick — the tick drops the dead peers instead of re-marking them, so
/// the resync timer disarms (`dirty_peers` empty) and the actor can
/// observe shutdown instead of re-arming forever.
#[tokio::test]
async fn dirty_resync_tick_drops_closed_channel_peers_and_quiesces() {
    const PEER_COUNT: usize = 12;
    const ROUTE_COUNT: usize = 1;
    let (mut manager, peers, receivers) =
        direct_clean_transition_manager(PEER_COUNT, ROUTE_COUNT, None);
    for &peer in &peers {
        manager.mark_outbound_dirty(peer);
    }
    assert_eq!(manager.dirty_peers.len(), PEER_COUNT);

    // Tear down every session: the outbound receivers drop, closing the
    // channels while the peers are still marked dirty.
    drop(receivers);

    let backlog = manager.resync_dirty_peers_bounded();
    assert!(
        !backlog,
        "closed-channel peers must not be withheld as backlog"
    );
    assert!(
        manager.dirty_peers.is_empty(),
        "one tick must drop every closed-channel dirty peer so the resync timer disarms"
    );
    for &peer in &peers {
        if let Some(gid) = manager.grouped_member_of(peer) {
            assert!(
                !manager.group_ribs[&gid].dirty_members.contains(&peer),
                "group dirty flag must drop with the peer's dirty state"
            );
        }
    }
}

/// LAN-459 regression: the send-failure retry path routes through
/// `mark_outbound_dirty`; once a peer's channel is closed, that path
/// must drop the peer's dirty state instead of re-inserting it — the
/// livelock was closed channels re-marking themselves dirty on every
/// resync attempt.
#[tokio::test]
async fn mark_outbound_dirty_drops_peer_with_closed_channel() {
    const PEER_COUNT: usize = 2;
    const ROUTE_COUNT: usize = 1;
    let (mut manager, peers, mut receivers) =
        direct_clean_transition_manager(PEER_COUNT, ROUTE_COUNT, None);
    let (live, dead) = (peers[0], peers[1]);

    // Both channels open: both marks stick.
    manager.mark_outbound_dirty(live);
    manager.mark_outbound_dirty(dead);
    assert_eq!(manager.dirty_peers.len(), PEER_COUNT);

    // Close one session, then re-mark it (as the retry path would after a
    // failed send): the mark must remove the peer, not keep it dirty.
    drop(receivers.pop().unwrap());
    manager.mark_outbound_dirty(dead);
    assert!(
        !manager.dirty_peers.contains(&dead),
        "re-marking a closed-channel peer must drop it from the dirty set"
    );
    assert!(
        manager.dirty_peers.contains(&live),
        "an open-channel dirty peer is untouched"
    );
}

/// Prepare a cohort's destination group before the transition, churn a new
/// route through the ordinary path AFTER the preparation completed, then
/// commit the transition. The prepared group must be found `Maintained`
/// (skipping the fenced staging walk), the churned route must appear in the
/// shared transition inventory (the prepared table is live, not a snapshot),
/// and every member must carry the same encode-once cell.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "the fixture keeps prepare, churn, and commit phases in one scenario"
)]
async fn prepared_destination_commits_with_interleaved_churn() {
    let RunningManager { tx, handle } = spawn_running_manager(64, BgpMetrics::new());
    let probes = Arc::new(AtomicUsize::new(0));
    let reuses = Arc::new(AtomicUsize::new(0));
    let old_policy = community_chain(0xFDE8_0001);
    let next_policy = community_chain(0xFDE8_0002);
    let peers = [
        IpAddr::V4(Ipv4Addr::new(10, 61, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 61, 0, 2)),
    ];
    let mut receivers = Vec::new();
    for (index, peer) in peers.iter().copied().enumerate() {
        let mut spec = PeerUpSpec::ibgp(PeerId::from_addr(peer));
        spec.route_reflector_client = true;
        spec.export_policy = Some(old_policy.clone());
        receivers.push(
            peer_up_with_cohort_encoder(
                &tx,
                spec,
                Arc::new(CohortExactEncoder {
                    owner: u64::try_from(index + 1).unwrap(),
                    profile: 61,
                    max_len: 4_096,
                    generation: AtomicUsize::new(0),
                    advance_generation: false,
                    probes: Arc::clone(&probes),
                    reuses: Arc::clone(&reuses),
                }),
            )
            .await,
        );
    }
    let source = Ipv4Addr::new(192, 0, 2, 61);

    tx.send(registering_peer_up(peer_v4(source), 0))
        .await
        .unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(source),
        announced: vec![
            crate::test_support::make_route(
                Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24),
                source,
            ),
            crate::test_support::make_route(
                Ipv4Prefix::new(Ipv4Addr::new(203, 0, 114, 0), 24),
                source,
            ),
        ],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    for receiver in &mut receivers {
        assert_eq!(fixture_update(receiver.recv()).await.announce.len(), 2);
    }

    let (reply, response) = oneshot::channel();
    tx.send(RibUpdate::PrepareExportPolicyDestination {
        preparation: None,
        peer: PeerId::from_addr(peers[0]),
        export_policy: Some(next_policy.clone()),
        reply,
    })
    .await
    .unwrap();
    response.await.unwrap().unwrap();
    assert_eq!(
        query_uncommitted_policy_transition_groups(&tx).await,
        1,
        "the prepared destination is a staged, still-unowned group"
    );

    // Churn AFTER preparation completed: the new prefix reaches members
    // through the ordinary delta path AND must land in the prepared table.
    let churned = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 115, 0), 24);
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(source),
        announced: vec![crate::test_support::make_route(churned, source)],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    for receiver in &mut receivers {
        assert_eq!(fixture_update(receiver.recv()).await.announce.len(), 1);
    }

    let (reply, response) = oneshot::channel();
    tx.send(RibUpdate::ReplacePeerExportPolicies {
        preparation: None,
        replacements: peers
            .iter()
            .map(|&peer| crate::update::PeerExportPolicyReplacement {
                original_registration: None,
                peer: PeerId::from_addr(peer),
                export_policy: Some(next_policy.clone()),
            })
            .collect(),
        reply,
    })
    .await
    .unwrap();
    assert_eq!(
        response.await.unwrap().unwrap(),
        crate::update::ExportPolicyCohortOutcome::Committed
    );
    let mut shared_cells = Vec::new();
    for receiver in &mut receivers {
        let update = fixture_update(receiver.recv()).await;
        assert_eq!(update.unicast_withdrawals().count(), 0);
        assert_eq!(update.announce.len(), 3, "all three routes changed chains");
        assert!(
            update
                .announce
                .iter()
                .any(|route| route.prefix == Prefix::V4(churned)),
            "the prepared table must have tracked the post-preparation churn"
        );
        shared_cells.push(Arc::clone(update.shared_group_encode.as_ref().unwrap()));
    }
    assert!(Arc::ptr_eq(&shared_cells[0], &shared_cells[1]));
    assert_eq!(
        query_uncommitted_policy_transition_groups(&tx).await,
        0,
        "the committed destination is owned; nothing uncommitted remains"
    );

    drop(tx);
    handle.await.unwrap();
}

/// A prepared destination whose cohort never commits is removed by the
/// explicit discard command, so an orphaned staged table cannot keep
/// consuming per-churn staging work.
#[tokio::test]
async fn discarded_prepared_destination_is_removed() {
    let RunningManager { tx, handle } = spawn_running_manager(64, BgpMetrics::new());
    let old_policy = community_chain(0xFDE8_0001);
    let next_policy = community_chain(0xFDE8_0002);
    let peers = [
        IpAddr::V4(Ipv4Addr::new(10, 62, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 62, 0, 2)),
    ];
    let mut receivers = Vec::new();
    for peer in peers {
        let mut spec = PeerUpSpec::ibgp(PeerId::from_addr(peer));
        spec.route_reflector_client = true;
        spec.export_policy = Some(old_policy.clone());
        receivers.push(peer_up(&tx, spec).await);
    }
    let source = Ipv4Addr::new(192, 0, 2, 62);

    tx.send(registering_peer_up(peer_v4(source), 0))
        .await
        .unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(source),
        announced: vec![crate::test_support::make_route(
            Ipv4Prefix::new(Ipv4Addr::new(203, 0, 116, 0), 24),
            source,
        )],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    for receiver in &mut receivers {
        assert_eq!(fixture_update(receiver.recv()).await.announce.len(), 1);
    }

    let (reply, response) = oneshot::channel();
    tx.send(RibUpdate::PrepareExportPolicyDestination {
        preparation: None,
        peer: PeerId::from_addr(peers[0]),
        export_policy: Some(next_policy.clone()),
        reply,
    })
    .await
    .unwrap();
    response.await.unwrap().unwrap();
    assert_eq!(query_uncommitted_policy_transition_groups(&tx).await, 1);

    tx.send(RibUpdate::DiscardPreparedExportPolicyDestination {
        prepared_batch: None,
        peer: PeerId::from_addr(peers[0]),
        export_policy: Some(next_policy),
    })
    .await
    .unwrap();
    assert_eq!(
        query_uncommitted_policy_transition_groups(&tx).await,
        0,
        "the unowned prepared group must be removed"
    );

    drop(tx);
    handle.await.unwrap();
}

/// Steady ingress that never empties the primary queue must not starve an
/// unfenced destination prestage. Queued updates keep priority only for one
/// flush budget; the walk then gets its slice, so the preparation completes
/// while the ingress is still running instead of only after it stops (which
/// at route-server scale outlives the reload's reply deadline and pushes the
/// whole staging walk back under the transition fence).
#[tokio::test]
async fn destination_prestage_completes_under_sustained_ingress() {
    const MAX_UPDATES: usize = 2_000;
    let (tx, rx) = mpsc::channel(16);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    // One primary unit per window and per budget: every primary unit is a
    // whole route batch, and the prestage is owed a slice after each one.
    manager.flush_poll_budget = std::time::Duration::ZERO;
    manager.distribution_window_limits.messages = 1;
    let handle = tokio::spawn(manager.run());

    let old_policy = community_chain(0xFDE8_0001);
    let next_policy = community_chain(0xFDE8_0002);
    let peers = [
        IpAddr::V4(Ipv4Addr::new(10, 66, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 66, 0, 2)),
    ];
    let mut receivers = Vec::new();
    for peer in peers {
        let mut spec = PeerUpSpec::ibgp(PeerId::from_addr(peer));
        spec.route_reflector_client = true;
        spec.export_policy = Some(old_policy.clone());
        receivers.push(peer_up(&tx, spec).await);
    }
    let source = Ipv4Addr::new(192, 0, 2, 66);
    let routes = (0..4u8)
        .map(|octet| {
            crate::test_support::make_route(
                Ipv4Prefix::new(Ipv4Addr::new(203, 0, 120, octet), 32),
                source,
            )
        })
        .collect::<Vec<_>>();

    tx.send(registering_peer_up(peer_v4(source), 0))
        .await
        .unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(source),
        announced: routes,
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    for receiver in &mut receivers {
        assert_eq!(fixture_update(receiver.recv()).await.announce.len(), 4);
    }

    // Output-neutral ingress (withdrawals of a never-announced prefix) that
    // refills the bounded queue at every actor yield.
    let stop = Arc::new(AtomicBool::new(false));
    let sent = Arc::new(AtomicUsize::new(0));
    let producer = tokio::spawn({
        let (tx, stop, sent) = (tx.clone(), Arc::clone(&stop), Arc::clone(&sent));
        async move {
            let absent = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
            while !stop.load(Ordering::Relaxed) && sent.load(Ordering::Relaxed) < MAX_UPDATES {
                tx.send(RibUpdate::RoutesReceived {
                    session_id: 0,
                    peer: peer_v4(source),
                    announced: vec![],
                    withdrawn: vec![(Prefix::V4(absent), 0)],
                    flowspec_announced: vec![],
                    flowspec_withdrawn: vec![],
                    evpn_announced: vec![],
                    evpn_withdrawn: vec![],
                    validated_with: None,
                })
                .await
                .unwrap();
                sent.fetch_add(1, Ordering::Relaxed);
            }
        }
    });
    while sent.load(Ordering::Relaxed) < 16 {
        tokio::task::yield_now().await;
    }

    let (reply, response) = oneshot::channel();
    tx.send(RibUpdate::PrepareExportPolicyDestination {
        preparation: None,
        peer: PeerId::from_addr(peers[0]),
        export_policy: Some(next_policy),
        reply,
    })
    .await
    .unwrap();
    response.await.unwrap().unwrap();
    let sent_at_reply = sent.load(Ordering::Relaxed);
    stop.store(true, Ordering::Relaxed);
    producer.await.unwrap();
    assert!(
        sent_at_reply < MAX_UPDATES,
        "the prestage completed only after the ingress stopped ({sent_at_reply} updates)"
    );
    assert_eq!(
        query_uncommitted_policy_transition_groups(&tx).await,
        1,
        "the prepared destination is staged for the fenced transition to find maintained"
    );

    drop(tx);
    handle.await.unwrap();
}

/// A transition sent immediately after (or racing) a preparation must
/// commit and leave no uncommitted group behind, whether the preparation
/// completed (Maintained path) or was superseded mid-walk (discarded, then
/// ordinary Created path).
#[tokio::test]
async fn transition_immediately_after_prepare_commits_without_leaks() {
    let RunningManager { tx, handle } = spawn_running_manager(64, BgpMetrics::new());
    let probes = Arc::new(AtomicUsize::new(0));
    let reuses = Arc::new(AtomicUsize::new(0));
    let old_policy = community_chain(0xFDE8_0001);
    let next_policy = community_chain(0xFDE8_0002);
    let peers = [
        IpAddr::V4(Ipv4Addr::new(10, 63, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 63, 0, 2)),
    ];
    let mut receivers = Vec::new();
    for (index, peer) in peers.iter().copied().enumerate() {
        let mut spec = PeerUpSpec::ibgp(PeerId::from_addr(peer));
        spec.route_reflector_client = true;
        spec.export_policy = Some(old_policy.clone());
        receivers.push(
            peer_up_with_cohort_encoder(
                &tx,
                spec,
                Arc::new(CohortExactEncoder {
                    owner: u64::try_from(index + 1).unwrap(),
                    profile: 63,
                    max_len: 4_096,
                    generation: AtomicUsize::new(0),
                    advance_generation: false,
                    probes: Arc::clone(&probes),
                    reuses: Arc::clone(&reuses),
                }),
            )
            .await,
        );
    }
    let source = Ipv4Addr::new(192, 0, 2, 63);

    tx.send(registering_peer_up(peer_v4(source), 0))
        .await
        .unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(source),
        announced: vec![crate::test_support::make_route(
            Ipv4Prefix::new(Ipv4Addr::new(203, 0, 117, 0), 24),
            source,
        )],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    for receiver in &mut receivers {
        assert_eq!(fixture_update(receiver.recv()).await.announce.len(), 1);
    }

    // No await between the two commands: the transition may supersede the
    // preparation mid-walk or find it complete — both must commit cleanly.
    let (prepare_reply, prepare_response) = oneshot::channel();
    tx.send(RibUpdate::PrepareExportPolicyDestination {
        preparation: None,
        peer: PeerId::from_addr(peers[0]),
        export_policy: Some(next_policy.clone()),
        reply: prepare_reply,
    })
    .await
    .unwrap();
    let (reply, response) = oneshot::channel();
    tx.send(RibUpdate::ReplacePeerExportPolicies {
        preparation: None,
        replacements: peers
            .iter()
            .map(|&peer| crate::update::PeerExportPolicyReplacement {
                original_registration: None,
                peer: PeerId::from_addr(peer),
                export_policy: Some(next_policy.clone()),
            })
            .collect(),
        reply,
    })
    .await
    .unwrap();
    assert_eq!(
        response.await.unwrap().unwrap(),
        crate::update::ExportPolicyCohortOutcome::Committed
    );
    // The prepare reply resolved either way (Ok if it finished first, or
    // dropped/Err when superseded); it must never hang.
    let _ = prepare_response.await;
    for receiver in &mut receivers {
        let update = fixture_update(receiver.recv()).await;
        assert_eq!(update.announce.len(), 1);
        assert!(update.shared_group_encode.is_some());
    }
    assert_eq!(query_uncommitted_policy_transition_groups(&tx).await, 0);

    drop(tx);
    handle.await.unwrap();
}

/// Regression test for membership-during-prestage (LAN-463): a peer whose
/// export policy is content-equal to a mid-walk prestaged destination joins
/// that group via the ordinary registration seam. The join must not adopt
/// the partial table — the prestage is discarded and the group rebuilt, so
/// the joiner's initial dump carries the full table.
#[expect(
    clippy::too_many_lines,
    reason = "the regression fixture preserves full session, route, and prestage-race setup"
)]
#[tokio::test]
async fn prestage_mid_walk_join_of_prestaged_destination() {
    let (tx, rx) = mpsc::channel(64);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    // One test-sized (1-prefix) slice per prestage advance.
    manager.flush_poll_budget = std::time::Duration::ZERO;
    let handle = tokio::spawn(manager.run());
    let old_policy = community_chain(0xFDE8_0001);
    let next_policy = community_chain(0xFDE8_0002);
    let peers = [
        IpAddr::V4(Ipv4Addr::new(10, 99, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 99, 0, 2)),
    ];
    let mut receivers = Vec::new();
    for peer in peers {
        let mut spec = PeerUpSpec::ibgp(PeerId::from_addr(peer));
        spec.route_reflector_client = true;
        spec.export_policy = Some(old_policy.clone());
        receivers.push(peer_up(&tx, spec).await);
    }
    let source = Ipv4Addr::new(192, 0, 2, 99);
    let announced = (0..3)
        .map(|i| {
            crate::test_support::make_route(
                Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113 + i, 0), 24),
                source,
            )
        })
        .collect();

    tx.send(registering_peer_up(peer_v4(source), 0))
        .await
        .unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(source),
        announced,
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    for receiver in &mut receivers {
        assert_eq!(fixture_update(receiver.recv()).await.announce.len(), 3);
    }

    // Queue the prestage AND a stranger's PeerUp (content-equal policy)
    // back-to-back: mutation traffic outranks the walk, so the join lands
    // on the still-partial prestaged table.
    let (reply, prepare_response) = oneshot::channel();
    tx.send(RibUpdate::PrepareExportPolicyDestination {
        preparation: None,
        peer: PeerId::from_addr(peers[0]),
        export_policy: Some(next_policy.clone()),
        reply,
    })
    .await
    .unwrap();
    let stranger = peer_v4(Ipv4Addr::new(10, 99, 0, 3));
    let (stranger_tx, mut stranger_rx) = mpsc::channel(64);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer: stranger,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: stranger_tx,
        export_policy: Some(next_policy.clone()),
        sendable_families: ipv4_sendable(),
        is_ebgp: false,
        route_reflector_client: true,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    })
    .await
    .unwrap();
    // The prepare reply resolves either way (Ok if the walk finished before
    // the join landed, Err when the join discarded it); it must never hang.
    let _ = prepare_response.await;

    // The stranger owns the group now.
    let group = query_update_group(&tx, stranger).await;
    assert!(group.starts_with("group:"), "stranger ungrouped: {group}");
    assert_eq!(
        query_uncommitted_policy_transition_groups(&tx).await,
        0,
        "prestaged group became OWNED mid-walk"
    );

    // Churn one more prefix so every member gets one ordinary delta.
    let churned = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 120, 0), 24);
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(source),
        announced: vec![crate::test_support::make_route(churned, source)],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    for receiver in &mut receivers {
        assert_eq!(fixture_update(receiver.recv()).await.announce.len(), 1);
    }

    // Collect everything the stranger was ever sent.
    let mut stranger_announced: Vec<Prefix> = Vec::new();
    let mut got_eor = false;
    while let Ok(Some(update)) =
        tokio::time::timeout(std::time::Duration::from_millis(300), stranger_rx.recv()).await
    {
        stranger_announced.extend(update.announce.iter().map(|r| r.prefix));
        got_eor |= !update.end_of_rib.is_empty();
    }
    assert!(got_eor, "stranger never finished its initial dump");
    assert_eq!(
        stranger_announced.len(),
        4,
        "UNDER-ADVERTISE: stranger received {stranger_announced:?}, \
         but the group table holds 4 routes"
    );

    drop(tx);
    handle.await.unwrap();
}

/// Control for the membership-during-prestage regression test above: the
/// same join with no prestage in flight replays the full group table.
#[expect(
    clippy::too_many_lines,
    reason = "the regression fixture preserves full session, route, and join setup"
)]
#[tokio::test]
async fn prestage_control_join_without_prestage() {
    let (tx, rx) = mpsc::channel(64);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    // One test-sized (1-prefix) slice per prestage advance.
    manager.flush_poll_budget = std::time::Duration::ZERO;
    let handle = tokio::spawn(manager.run());
    let old_policy = community_chain(0xFDE8_0001);
    let next_policy = community_chain(0xFDE8_0002);
    let peers = [
        IpAddr::V4(Ipv4Addr::new(10, 99, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 99, 0, 2)),
    ];
    let mut receivers = Vec::new();
    for peer in peers {
        let mut spec = PeerUpSpec::ibgp(PeerId::from_addr(peer));
        spec.route_reflector_client = true;
        spec.export_policy = Some(old_policy.clone());
        receivers.push(peer_up(&tx, spec).await);
    }
    let source = Ipv4Addr::new(192, 0, 2, 99);
    let announced = (0..3)
        .map(|i| {
            crate::test_support::make_route(
                Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113 + i, 0), 24),
                source,
            )
        })
        .collect();

    tx.send(registering_peer_up(peer_v4(source), 0))
        .await
        .unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(source),
        announced,
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    for receiver in &mut receivers {
        assert_eq!(fixture_update(receiver.recv()).await.announce.len(), 3);
    }

    // The same join as the regression test above, with no prestage queued.
    let stranger = peer_v4(Ipv4Addr::new(10, 99, 0, 3));
    let (stranger_tx, mut stranger_rx) = mpsc::channel(64);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer: stranger,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: stranger_tx,
        export_policy: Some(next_policy.clone()),
        sendable_families: ipv4_sendable(),
        is_ebgp: false,
        route_reflector_client: true,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    })
    .await
    .unwrap();
    // The stranger owns its group.
    let group = query_update_group(&tx, stranger).await;
    assert!(group.starts_with("group:"), "stranger ungrouped: {group}");
    assert_eq!(
        query_uncommitted_policy_transition_groups(&tx).await,
        0,
        "no unowned group may remain after the join"
    );

    // Churn one more prefix so every member gets one ordinary delta.
    let churned = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 120, 0), 24);
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(source),
        announced: vec![crate::test_support::make_route(churned, source)],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    for receiver in &mut receivers {
        assert_eq!(fixture_update(receiver.recv()).await.announce.len(), 1);
    }

    // Collect everything the stranger was ever sent.
    let mut stranger_announced: Vec<Prefix> = Vec::new();
    let mut got_eor = false;
    while let Ok(Some(update)) =
        tokio::time::timeout(std::time::Duration::from_millis(300), stranger_rx.recv()).await
    {
        stranger_announced.extend(update.announce.iter().map(|r| r.prefix));
        got_eor |= !update.end_of_rib.is_empty();
    }
    assert!(got_eor, "stranger never finished its initial dump");
    assert_eq!(
        stranger_announced.len(),
        4,
        "UNDER-ADVERTISE: stranger received {stranger_announced:?}, \
         but the group table holds 4 routes"
    );

    drop(tx);
    handle.await.unwrap();
}

/// A completed prestage whose cohort later resolves a DIFFERENT destination
/// must not leak the staged memberless group: the transition discards the
/// exact prestaged gid when it commits elsewhere.
#[tokio::test]
async fn prestage_discarded_when_cohort_resolves_different_destination() {
    let (tx, rx) = mpsc::channel(64);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    manager.flush_poll_budget = std::time::Duration::ZERO;
    let handle = tokio::spawn(manager.run());
    let old_policy = community_chain(0xFDE8_0001);
    let prepared_policy = community_chain(0xFDE8_0002);
    let committed_policy = community_chain(0xFDE8_0003);
    let peers = [
        IpAddr::V4(Ipv4Addr::new(10, 99, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 99, 0, 2)),
    ];
    let mut receivers = Vec::new();
    for peer in peers {
        let mut spec = PeerUpSpec::ibgp(PeerId::from_addr(peer));
        spec.route_reflector_client = true;
        spec.export_policy = Some(old_policy.clone());
        receivers.push(peer_up(&tx, spec).await);
    }
    let source = Ipv4Addr::new(192, 0, 2, 99);
    let announced = (0..3)
        .map(|i| {
            crate::test_support::make_route(
                Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113 + i, 0), 24),
                source,
            )
        })
        .collect();

    tx.send(registering_peer_up(peer_v4(source), 0))
        .await
        .unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(source),
        announced,
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    for receiver in &mut receivers {
        assert_eq!(fixture_update(receiver.recv()).await.announce.len(), 3);
    }

    // Prepare one destination and let the walk complete.
    let (prepare_reply, prepare_response) = oneshot::channel();
    tx.send(RibUpdate::PrepareExportPolicyDestination {
        preparation: None,
        peer: PeerId::from_addr(peers[0]),
        export_policy: Some(prepared_policy.clone()),
        reply: prepare_reply,
    })
    .await
    .unwrap();
    prepare_response.await.unwrap().unwrap();

    // The cohort then commits under a DIFFERENT policy (different group key).
    let (reply, response) = oneshot::channel();
    tx.send(RibUpdate::ReplacePeerExportPolicies {
        preparation: None,
        replacements: peers
            .iter()
            .map(|&peer| crate::update::PeerExportPolicyReplacement {
                original_registration: None,
                peer: PeerId::from_addr(peer),
                export_policy: Some(committed_policy.clone()),
            })
            .collect(),
        reply,
    })
    .await
    .unwrap();
    assert_eq!(
        response.await.unwrap().unwrap(),
        crate::update::ExportPolicyCohortOutcome::Committed
    );
    // The prestaged group (never adopted by the cohort) must be gone.
    assert_eq!(
        query_uncommitted_policy_transition_groups(&tx).await,
        0,
        "the prestaged destination leaked past a commit that resolved elsewhere"
    );

    drop(tx);
    handle.await.unwrap();
}

/// Slow-peer isolation (LAN-470): a transport `PeerSlowState` signal
/// moves a grouped member onto the per-peer fallback path (ungrouped
/// reason `slow_peer`) without disturbing its group-mates, and the
/// clear signal regroups it with its old group through the ordinary
/// regroup lifecycle.
#[tokio::test]
async fn slow_peer_isolation_moves_member_to_fallback_and_back() {
    let metrics = BgpMetrics::new();
    let RunningManager { tx, handle } = spawn_running_manager(64, metrics.clone());

    let a = peer_v4(Ipv4Addr::new(10, 0, 2, 1));
    let b = peer_v4(Ipv4Addr::new(10, 0, 2, 2));
    let _rx_a = peer_up(&tx, PeerUpSpec::ibgp(a)).await;
    let _rx_b = peer_up(&tx, PeerUpSpec::ibgp(b)).await;
    assert_eq!(query_update_group(&tx, a).await, "group:0");
    assert_eq!(query_update_group(&tx, b).await, "group:0");

    // Transport flags `a` slow: it leaves the shared group for the
    // per-peer path; its group-mate is untouched.
    tx.send(RibUpdate::PeerSlowState {
        peer: a,
        session_id: 0,
        slow: true,
    })
    .await
    .unwrap();
    assert_eq!(query_update_group(&tx, a).await, "slow_peer");
    assert_eq!(query_update_group(&tx, b).await, "group:0");
    assert_metric(
        gauge_metric_value(&metrics, "bgp_update_group_fallback_peers", &[]),
        1.0,
        "bgp_update_group_fallback_peers while isolated",
    );

    // Duplicate signal: idempotent, still isolated.
    tx.send(RibUpdate::PeerSlowState {
        peer: a,
        session_id: 0,
        slow: true,
    })
    .await
    .unwrap();
    assert_eq!(query_update_group(&tx, a).await, "slow_peer");

    // The flag clears: the peer regroups with its old group.
    tx.send(RibUpdate::PeerSlowState {
        peer: a,
        session_id: 0,
        slow: false,
    })
    .await
    .unwrap();
    assert_eq!(query_update_group(&tx, a).await, "group:0");
    assert_eq!(query_update_group(&tx, b).await, "group:0");
    assert_metric(
        gauge_metric_value(&metrics, "bgp_update_group_fallback_peers", &[]),
        0.0,
        "bgp_update_group_fallback_peers after recovery",
    );

    // Session teardown clears any lingering isolation: a replacement
    // session for the same address starts on the shared path.
    tx.send(RibUpdate::PeerSlowState {
        peer: a,
        session_id: 0,
        slow: true,
    })
    .await
    .unwrap();
    assert_eq!(query_update_group(&tx, a).await, "slow_peer");
    tx.send(RibUpdate::PeerDown {
        peer: a,
        session_id: 0,
    })
    .await
    .unwrap();
    let _rx_a2 = peer_up(&tx, PeerUpSpec::ibgp(a)).await;
    assert_eq!(
        query_update_group(&tx, a).await,
        "group:0",
        "isolation must not survive the session that reported it"
    );

    drop(tx);
    handle.await.unwrap();
}

/// An eBGP route-server candidate ranked by AS-path length: rank 1
/// wins best path, higher ranks lose in order.
fn ranked_rs_route(prefix: Ipv4Prefix, src: Ipv4Addr, rank: u32) -> Route {
    Route {
        prefix: Prefix::V4(prefix),
        next_hop: IpAddr::V4(src),
        link_local_next_hop: None,
        next_hop_scope: None,
        peer: peer_v4(src),
        attributes: AttrSet::new(vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65000 + rank; rank as usize])],
            }),
        ]),
        received_at: crate::route::ReceivedAt::now(),
        origin_type: crate::route::RouteOrigin::Ebgp,
        peer_router_id: session_router_id(IpAddr::V4(src)),
        is_stale: false,
        status: crate::route::PathStatus::default(),
        path_id: 0,
        validation_state: rustbgpd_wire::RpkiValidation::NotFound,
        aspa_state: rustbgpd_wire::AspaValidation::Unknown,
        received_as_path: None,
        aspa_context: crate::route::AspaContextId::DEFAULT,
    }
}

/// ADR-0126 Decision 9 migration pin: a CONVERGED ungrouped
/// per-client-best fleet with overlapping announcements regroups
/// through the ordinary baseline machinery (`recompute_update_group`
/// via the slow-isolation membership seam) with a BYTE-EMPTY diff —
/// zero announces and zero withdraws on every member's wire, no
/// session resets — and the rebuilt group's exception lane holds
/// exactly the substitutions the ungrouped walks were delivering
/// (proven on the wire by the RFC 2918 refresh replay of `adv(m)`).
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one end-to-end scenario proves the ADR-0126 converged-regroup migration"
)]
async fn converged_per_client_best_fleet_regroups_byte_empty() {
    tokio::time::pause();
    let metrics = BgpMetrics::new();
    let RunningManager { tx, handle } = spawn_running_manager(64, metrics.clone());

    let a = Ipv4Addr::new(10, 0, 5, 1);
    let b = Ipv4Addr::new(10, 0, 5, 2);
    let c = Ipv4Addr::new(10, 0, 5, 3);
    let members = [a, b, c];
    let mut receivers = Vec::new();
    for member in members {
        let mut spec = PeerUpSpec::ebgp(peer_v4(member));
        spec.per_client_best = true;
        receivers.push(peer_up(&tx, spec).await);
    }

    // Move the fleet onto the per-peer path (the pre-flip shape a
    // migrating deployment converged on) through the one membership
    // seam that changes no staging input.
    for member in members {
        tx.send(RibUpdate::PeerSlowState {
            peer: peer_v4(member),
            session_id: 0,
            slow: true,
        })
        .await
        .unwrap();
        assert_eq!(query_update_group(&tx, peer_v4(member)).await, "slow_peer");
    }

    // Overlapping announcements from the members themselves:
    // p1 ranked A > B > C (winner A, runner-up B), p2 ranked B > C
    // (winner B, runner-up C). Each member's ungrouped walk delivers
    // the winner, with the substitution toward the winner's source.
    let p1 = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    let p2 = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 101, 0), 24);
    for (source, routes) in [
        (a, vec![ranked_rs_route(p1, a, 1)]),
        (
            b,
            vec![ranked_rs_route(p1, b, 2), ranked_rs_route(p2, b, 1)],
        ),
        (
            c,
            vec![ranked_rs_route(p1, c, 3), ranked_rs_route(p2, c, 2)],
        ),
    ] {
        tx.send(RibUpdate::RoutesReceived {
            session_id: 0,
            peer: peer_v4(source),
            announced: routes,
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        })
        .await
        .unwrap();
    }
    let _ = query_best_routes(&tx).await;
    // Converged: drain the ungrouped convergence traffic and verify
    // each member's final wire state (fold announce/withdraw order).
    let mut folded: HashMap<Ipv4Addr, HashMap<Prefix, PeerId>> = HashMap::new();
    for (member, out_rx) in members.iter().zip(receivers.iter_mut()) {
        let table = folded.entry(*member).or_default();
        while let Ok(update) = out_rx.try_recv().map(delivered) {
            for (prefix, _) in update.unicast_withdrawals() {
                table.remove(prefix);
            }
            for route in update.announce.iter() {
                table.insert(route.prefix, route.peer);
            }
        }
    }
    let expect = |m: Ipv4Addr, w1: Ipv4Addr, w2: Ipv4Addr| {
        assert_eq!(
            folded[&m],
            HashMap::from([(Prefix::V4(p1), peer_v4(w1)), (Prefix::V4(p2), peer_v4(w2)),]),
            "ungrouped converged view for {m}"
        );
    };
    expect(a, b, b); // p1: substitution toward source(w); p2: winner
    expect(b, a, c); // p2: substitution toward source(w)
    expect(c, a, b); // non-source: both winners

    // The flip: clear the isolation — each member regroups through
    // `recompute_update_group` with an adv(m)-aware baseline.
    for member in members {
        tx.send(RibUpdate::PeerSlowState {
            peer: peer_v4(member),
            session_id: 0,
            slow: false,
        })
        .await
        .unwrap();
    }
    let label = query_update_group(&tx, peer_v4(a)).await;
    assert!(label.starts_with("group:"), "regrouped label: {label}");
    for member in [b, c] {
        assert_eq!(query_update_group(&tx, peer_v4(member)).await, label);
    }
    // The regroup diff is consumed by the distribute pass inside the
    // slow-state handler; advance past the resync interval anyway so
    // any deferred work would flush before the emptiness assertions.
    for _ in 0..3 {
        tokio::time::advance(Duration::from_secs(2)).await;
        tokio::task::yield_now().await;
    }
    let _ = query_best_routes(&tx).await;
    // Guard against a vacuous pass: every membership move must have
    // been a REAL regroup (3 grouped→slow + 3 slow→grouped). The
    // regroup's baseline diff is consumed synchronously by the
    // distribute pass inside the slow-state handler — a member left
    // pending would instead surface as over-emission below or as a
    // stale refresh replay in the lane proof.
    assert_metric(regroups_total(&metrics), 6.0, "regroups_total");
    for (member, out_rx) in members.iter().zip(receivers.iter_mut()) {
        assert!(
            out_rx.try_recv().map(delivered).is_err(),
            "converged regroup must be byte-empty on {member}'s wire"
        );
    }

    // The rebuilt lane is the O(overlapped prefixes) sidecar: exactly
    // the two runner-up entries the ungrouped walks were substituting.
    assert_metric(
        gauge_metric_value(&metrics, "bgp_update_group_runner_up_entries", &[]),
        2.0,
        "bgp_update_group_runner_up_entries",
    );

    // Wire-level lane proof: an RFC 2918 refresh replays adv(m); the
    // winner sources receive their substitutions, byte-for-byte what
    // the ungrouped path had delivered.
    for (member, w1, w2) in [(a, b, b), (b, a, c), (c, a, b)] {
        tx.send(RibUpdate::RouteRefreshRequest {
            queued: Arc::default(),
            peer: peer_v4(member),
            session_id: 0,
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
        })
        .await
        .unwrap();
        let _ = query_best_routes(&tx).await;
        let idx = members.iter().position(|m| *m == member).unwrap();
        let mut replayed = HashMap::new();
        while let Ok(update) = receivers[idx].try_recv().map(delivered) {
            assert!(
                update.unicast_withdrawals().next().is_none(),
                "refresh replay never withdraws"
            );
            for route in update.announce.iter() {
                replayed.insert(route.prefix, route.peer);
            }
        }
        assert_eq!(
            replayed,
            HashMap::from([(Prefix::V4(p1), peer_v4(w1)), (Prefix::V4(p2), peer_v4(w2)),]),
            "refresh replay of adv({member}) must match the ungrouped view"
        );
    }

    drop(tx);
    handle.await.unwrap();
}

// --- batched authoritative export-policy apply
// (`RibUpdate::ReplacePeerExportPoliciesAuthoritatively`) ---

/// Register one per-client-best route-server member directly on the
/// manager, with an exact-export encoder (the batched shared payload is
/// probe-gated like the clean transition's).
fn register_direct_pcb_peer_capacity(
    manager: &mut RibManager,
    peer: PeerId,
    export_policy: Option<PolicyChain>,
    encoder: Arc<dyn crate::update::ExactExportEncoder>,
    capacity: usize,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    manager.handle_update(RibUpdate::SetPeerExportEncoder {
        peer,
        session_id: 0,
        encoder,
    });
    // The rendered route-server default carries an RFC 9234 role on
    // every member; the batched transition must share regardless (a
    // RouteServer-role fleet with no OTC-attributed routes never blocks).
    manager.handle_update(RibUpdate::SetPeerExportContext {
        peer,
        session_id: 0,
        local_role: Some(rustbgpd_wire::BgpRole::RouteServer),
    });
    let (outbound_tx, mut outbound_rx) = mpsc::channel(capacity);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        peer,
        session_id: 0,
        peer_asn: 65_100,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx,
        export_policy,
        sendable_families: ipv4_sendable(),
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: true,
        interpret_rfc1997: true,
        add_path_send_families: vec![],
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    });
    // Drain the initial dump (route replay for a late joiner) up to and
    // including its End-of-RIB marker.
    let mut saw_eor = false;
    while let Ok(update) = outbound_rx.try_recv().map(delivered) {
        if update.end_of_rib == ipv4_sendable() {
            saw_eor = true;
            break;
        }
    }
    assert!(saw_eor, "initial dump must deliver the IPv4-unicast EoR");
    outbound_rx
}

struct BatchedPcbFleet {
    manager: RibManager,
    members: Vec<PeerId>,
    receivers: Vec<mpsc::Receiver<OutboundRouteUpdate>>,
    shared_prefix: Ipv4Prefix,
    probes: Arc<AtomicUsize>,
    reuses: Arc<AtomicUsize>,
}

/// Grouped per-client-best members, each announcing an own /24;
/// members 0 and 1 both announce `shared_prefix`, so the group's
/// exception lane holds one runner-up. Setup envelopes are drained.
fn batched_pcb_fleet_n(export_policy: Option<&PolicyChain>, member_count: u16) -> BatchedPcbFleet {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let probes = Arc::new(AtomicUsize::new(0));
    let reuses = Arc::new(AtomicUsize::new(0));
    let members: Vec<PeerId> = (0..member_count)
        .map(|index| {
            peer_v4(Ipv4Addr::new(
                10,
                40,
                u8::try_from(index / 254).unwrap(),
                u8::try_from(index % 254 + 1).unwrap(),
            ))
        })
        .collect();
    let mut receivers = Vec::new();
    for (index, &peer) in members.iter().enumerate() {
        receivers.push(register_direct_pcb_peer_capacity(
            &mut manager,
            peer,
            export_policy.cloned(),
            Arc::new(CohortExactEncoder {
                owner: u64::try_from(index + 1).unwrap(),
                profile: 23,
                max_len: 4_096,
                generation: AtomicUsize::new(0),
                advance_generation: false,
                probes: Arc::clone(&probes),
                reuses: Arc::clone(&reuses),
            }),
            usize::from(member_count) + 8,
        ));
    }
    for (index, &peer) in members.iter().enumerate() {
        let IpAddr::V4(source) = peer.addr() else {
            unreachable!()
        };
        distribute_direct_route(
            &mut manager,
            source,
            Ipv4Prefix::new(
                Ipv4Addr::new(
                    203,
                    u8::try_from(index / 256).unwrap(),
                    u8::try_from(index % 256).unwrap(),
                    0,
                ),
                24,
            ),
        );
    }
    let shared_prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    for &peer in &members[..2] {
        let IpAddr::V4(source) = peer.addr() else {
            unreachable!()
        };
        distribute_direct_route(&mut manager, source, shared_prefix);
    }
    for receiver in &mut receivers {
        while receiver.try_recv().map(delivered).is_ok() {}
    }
    BatchedPcbFleet {
        manager,
        members,
        receivers,
        shared_prefix,
        probes,
        reuses,
    }
}

fn batched_pcb_fleet(export_policy: Option<&PolicyChain>) -> BatchedPcbFleet {
    batched_pcb_fleet_n(export_policy, 4)
}

#[test]
fn replacement_cleanup_skips_scalar_walks_and_interleaves_owned_drops() {
    for len in [0, 1, 4_096] {
        let mut values: Vec<usize> = (0..len).collect();
        let mut checkpoints = 0;
        super::super::retire_vec(&mut values, &mut || checkpoints += 1);
        assert_eq!(values.len(), 0);
        assert_eq!(values.capacity(), 0);
        assert_eq!(checkpoints, 2, "scalar cleanup only needs allocation edges");

        let mut values: HashSet<usize> = (0..len).collect();
        let mut checkpoints = 0;
        super::super::retire_hash_set(&mut values, &mut || checkpoints += 1);
        assert!(values.is_empty());
        assert_eq!(values.capacity(), 0);
        assert_eq!(checkpoints, 2, "scalar cleanup only needs allocation edges");
    }

    let owners: Vec<_> = (0..8).map(Arc::new).collect();
    let retired = || {
        owners
            .iter()
            .filter(|value| Arc::strong_count(value) == 1)
            .count()
    };
    let mut progress = Vec::new();
    let mut values = owners.clone();
    super::super::retire_vec(&mut values, &mut || progress.push(retired()));
    assert_eq!(values.len(), 0);
    assert_eq!(retired(), owners.len());
    assert!((0..=owners.len()).all(|count| progress.contains(&count)));

    progress.clear();
    let mut values: HashSet<_> = owners.iter().cloned().collect();
    super::super::retire_hash_set(&mut values, &mut || progress.push(retired()));
    assert!(values.is_empty());
    assert_eq!(retired(), owners.len());
    assert!((0..=owners.len()).all(|count| progress.contains(&count)));
}

/// Four routes across both unicast families keep readiness counts distinct
/// from either family's count without depending on scheduler timing.
fn replacement_readiness_fleet(export_policy: &PolicyChain) -> BatchedPcbFleet {
    replacement_readiness_fleet_n(export_policy, 4)
}

fn replacement_readiness_fleet_n(export_policy: &PolicyChain, members: u8) -> BatchedPcbFleet {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    manager.flush_poll_budget = Duration::ZERO;
    let probes = Arc::new(AtomicUsize::new(0));
    let reuses = Arc::new(AtomicUsize::new(0));
    let members: Vec<PeerId> = (1..=members)
        .map(|index| peer_v4(Ipv4Addr::new(10, 54, 0, index)))
        .collect();
    let mut receivers = Vec::new();
    for (index, &peer) in members.iter().enumerate() {
        manager.handle_update(RibUpdate::SetPeerExportEncoder {
            peer,
            session_id: 0,
            encoder: Arc::new(CohortExactEncoder {
                owner: u64::try_from(index + 1).unwrap(),
                profile: 54,
                max_len: 4_096,
                generation: AtomicUsize::new(0),
                advance_generation: false,
                probes: Arc::clone(&probes),
                reuses: Arc::clone(&reuses),
            }),
        });
        receivers.push(register_direct_peer_with_families(
            &mut manager,
            peer,
            vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)],
        ));
    }
    let source = Ipv4Addr::new(192, 0, 2, 54);
    let shared_prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let mut announced = vec![
        make_route(shared_prefix, source),
        make_route(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24), source),
    ];
    for address in ["2001:db8:54::", "2001:db8:55::"] {
        let mut route = make_v6_route(
            Ipv6Prefix::new(address.parse().unwrap(), 48),
            "2001:db8::54".parse().unwrap(),
        );
        set_peer(&mut route, peer_v4(source));
        announced.push(route);
    }

    register_test_peer(&mut manager, peer_v4(source), 0);
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: peer_v4(source),
        session_id: 0,
        announced,
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    while manager.process_next_route_chunk() {}
    manager
        .apply_export_policy_replacements_synchronously(batch_replacements(&members, export_policy))
        .unwrap();
    for receiver in &mut receivers {
        while receiver.try_recv().map(delivered).is_ok() {}
    }
    assert_eq!(manager.loc_rib.len(), 4);
    manager.replacement_readiness_receipts.clear();
    BatchedPcbFleet {
        manager,
        members,
        receivers,
        shared_prefix,
        probes,
        reuses,
    }
}

fn queue_refresh(
    tx: &mpsc::Sender<RibUpdate>,
    peer: PeerId,
    session_id: u64,
    afi: Afi,
) -> Arc<AtomicBool> {
    let queued = Arc::new(AtomicBool::new(true));
    tx.try_send(RibUpdate::RouteRefreshRequest {
        peer,
        session_id,
        afi,
        safi: Safi::Unicast,
        queued: Arc::clone(&queued),
    })
    .unwrap();
    queued
}

/// The first real replay checkpoint observes every admitted flag released.
/// A request inserted at that checkpoint stays for a later actor turn.
#[tokio::test]
async fn queued_refresh_shares_inventory_and_releases_flags_before_replay() {
    let mut fleet = replacement_readiness_fleet(&community_chain(0xFDE8_0001));
    let (tx, rx) = mpsc::channel(8);
    fleet.manager.rx = rx;
    let flags: Vec<_> = fleet
        .members
        .iter()
        .map(|peer| queue_refresh(&tx, *peer, 0, Afi::Ipv4))
        .collect();
    let late = Arc::new(Mutex::new(None));
    let visited = Arc::new(AtomicBool::new(false));
    let peer = fleet.members[0];
    fleet.manager.replacement_readiness_test_hook = Some(Arc::new({
        let flags = flags.clone();
        let late = Arc::clone(&late);
        let visited = Arc::clone(&visited);
        move |label| {
            if label == "refresh" && !visited.swap(true, Ordering::Relaxed) {
                assert!(flags.iter().all(|flag| !flag.load(Ordering::Acquire)));
                *late.lock().unwrap() = Some(queue_refresh(&tx, peer, 0, Afi::Ipv4));
            }
        }
    }));
    fleet.probes.store(0, Ordering::Relaxed);
    fleet.reuses.store(0, Ordering::Relaxed);
    let version = fleet.manager.route_page_advertised_version.unwrap();
    assert!(fleet.manager.drain_ready_updates().await);
    fleet.manager.replacement_readiness_test_hook = None;
    assert!(visited.load(Ordering::Relaxed));
    assert_eq!(
        fleet
            .manager
            .route_page_advertised_version
            .unwrap()
            .generation,
        version.generation + 4
    );
    assert_eq!(fleet.manager.primary_backlog(), 1);
    assert!(
        late.lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .load(Ordering::Acquire)
    );
    let responses: Vec<_> = fleet
        .receivers
        .iter_mut()
        .map(|rx| rx.try_recv().map(delivered).unwrap())
        .collect();
    for (peer, response) in fleet.members.iter().zip(&responses) {
        assert!(Arc::ptr_eq(&responses[0].announce, &response.announce));
        assert!(Arc::ptr_eq(
            responses[0].shared_group_encode.as_ref().unwrap(),
            response.shared_group_encode.as_ref().unwrap()
        ));
        assert_eq!(response.announce_source_exclusion, Some(*peer));
        assert_eq!(response.end_of_rib, ipv4_sendable());
        assert_eq!(response.refresh_markers.len(), 2);
        assert!(
            response
                .announce
                .iter()
                .all(|route| matches!(route.prefix, Prefix::V4(_)))
        );
    }
    assert_eq!(
        fleet.probes.load(Ordering::Relaxed),
        2,
        "one exact probe per family row"
    );
    assert_eq!(
        fleet.reuses.load(Ordering::Relaxed),
        3,
        "each follower reuses the maximum proof"
    );
    assert!(fleet.manager.drain_ready_updates().await);
    assert!(
        !late
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .load(Ordering::Acquire)
    );
    assert!(
        fleet.receivers[0]
            .try_recv()
            .map(delivered)
            .unwrap()
            .shared_group_encode
            .is_none()
    );
}

#[tokio::test]
async fn queued_refresh_stops_at_stale_session_and_preserves_page_advancement() {
    let (mut manager, peers, mut receivers) = direct_clean_transition_manager(3, 2, None);
    let (tx, rx) = mpsc::channel(8);
    manager.rx = rx;
    let first = queue_refresh(&tx, peers[0], 0, Afi::Ipv4);
    let stale = queue_refresh(&tx, peers[1], 1, Afi::Ipv4);
    let last = queue_refresh(&tx, peers[2], 0, Afi::Ipv4);
    let version = manager.route_page_advertised_version.unwrap();
    assert!(manager.drain_ready_updates().await);
    assert!(!first.load(Ordering::Acquire));
    assert!(stale.load(Ordering::Acquire) && last.load(Ordering::Acquire));
    assert_eq!(
        manager.route_page_advertised_version.unwrap().generation,
        version.generation + 1
    );
    assert!(
        receivers[0]
            .try_recv()
            .map(delivered)
            .unwrap()
            .shared_group_encode
            .is_none()
    );
    assert!(manager.drain_ready_updates().await);
    assert!(!stale.load(Ordering::Acquire));
    assert!(last.load(Ordering::Acquire));
    assert_eq!(
        manager.route_page_advertised_version.unwrap().generation,
        version.generation + 1
    );
    assert!(receivers[1].try_recv().map(delivered).is_err());
    assert!(manager.drain_ready_updates().await);
    assert!(!last.load(Ordering::Acquire));
    assert_eq!(
        manager.route_page_advertised_version.unwrap().generation,
        version.generation + 2
    );
}

#[tokio::test]
async fn first_group_commit_frontier_stops_refresh_cohort_before_postcapture_member() {
    let (mut manager, peers, mut receivers) = direct_clean_transition_manager(3, 2, None);
    let (tx, rx) = mpsc::channel(4);
    manager.rx = rx;
    queue_refresh(&tx, peers[0], 0, Afi::Ipv4);
    queue_refresh(&tx, peers[1], 0, Afi::Ipv4);
    manager.capture_first_group_commit_frontier();
    let after = queue_refresh(&tx, peers[2], 0, Afi::Ipv4);
    assert!(manager.drain_ready_updates().await);
    assert!(manager.first_group_commit_frontier_reached());
    assert_eq!(manager.primary_backlog(), 1);
    assert!(after.load(Ordering::Acquire));
    assert!(receivers[2].try_recv().is_err());
    manager.clear_first_group_commit_frontier();
    assert!(manager.drain_ready_updates().await);
    assert!(!after.load(Ordering::Acquire));
    assert!(receivers[2].try_recv().is_ok());
}

#[tokio::test]
async fn queued_refresh_respects_cohort_cap_and_conditional_cutoff() {
    for (cutoff, admitted) in [(None, 64), (Some(2), 2)] {
        let (mut manager, peers, mut receivers) = direct_clean_transition_manager(66, 2, None);
        let (tx, rx) = mpsc::channel(128);
        manager.rx = rx;
        if let Some(cutoff) = cutoff {
            manager.expiry_cutoffs.observe(
                ExpiryTimer::Conditional,
                Some(tokio::time::Instant::now()),
                tokio::time::Instant::now(),
                cutoff,
            );
        }
        let flags: Vec<_> = peers
            .iter()
            .map(|peer| queue_refresh(&tx, *peer, 0, Afi::Ipv4))
            .collect();
        assert!(manager.drain_ready_updates().await);
        assert_eq!(manager.primary_backlog(), peers.len() - admitted);
        for (i, (flag, receiver)) in flags.iter().zip(&mut receivers).enumerate() {
            assert_eq!(flag.load(Ordering::Acquire), i >= admitted);
            assert_eq!(receiver.try_recv().map(delivered).is_ok(), i < admitted);
        }
        if cutoff.is_some() {
            assert!(manager.expiry_cutoffs.any_exhausted());
        }
    }
}

/// A withdrawal between two refresh pairs is not swallowed by lookahead:
/// the earlier pair sees the route; the later pair sees the withdrawn table.
#[tokio::test]
async fn queued_refresh_keeps_route_mutations_between_cohorts() {
    let mut fleet = replacement_readiness_fleet(&community_chain(0xFDE8_0001));
    let (tx, rx) = mpsc::channel(8);
    fleet.manager.rx = rx;
    queue_refresh(&tx, fleet.members[0], 0, Afi::Ipv4);
    queue_refresh(&tx, fleet.members[1], 0, Afi::Ipv4);
    tx.try_send(RibUpdate::RoutesReceived {
        peer: peer_v4(Ipv4Addr::new(192, 0, 2, 54)),
        session_id: 0,
        announced: vec![],
        withdrawn: vec![(Prefix::V4(fleet.shared_prefix), 0)],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .unwrap();
    let later: Vec<_> = fleet.members[2..]
        .iter()
        .map(|peer| queue_refresh(&tx, *peer, 0, Afi::Ipv4))
        .collect();
    assert!(fleet.manager.drain_ready_updates().await);
    assert!(matches!(
        fleet.manager.parked.head(),
        Some(RibUpdate::RoutesReceived { .. })
    ));
    assert!(later.iter().all(|flag| flag.load(Ordering::Acquire)));
    for receiver in &mut fleet.receivers[..2] {
        let response = receiver.try_recv().map(delivered).unwrap();
        assert!(response.shared_group_encode.is_some());
        assert!(
            response
                .announce
                .iter()
                .any(|route| route.prefix == Prefix::V4(fleet.shared_prefix))
        );
    }
    assert!(fleet.receivers[2].try_recv().map(delivered).is_err());
    while fleet.manager.drain_ready_updates().await {}
    for receiver in &mut fleet.receivers[2..] {
        let responses: Vec<_> =
            std::iter::from_fn(|| receiver.try_recv().map(delivered).ok()).collect();
        let response = responses.last().unwrap();
        assert!(response.shared_group_encode.is_some());
        assert!(
            !response
                .announce
                .iter()
                .any(|route| route.prefix == Prefix::V4(fleet.shared_prefix))
        );
    }
}

#[tokio::test]
async fn queued_refresh_keeps_initial_eor_and_saturation_per_member() {
    let (mut manager, peers, mut receivers) = direct_clean_transition_manager(3, 2, None);
    let (tx, rx) = mpsc::channel(8);
    manager.rx = rx;
    let family = (Afi::Ipv4, Safi::Unicast);
    manager.owe_eor_behind_orf_table(peers[0], family);
    let held: Vec<_> = (0..8)
        .map(|_| {
            manager.outbound_peers[&peers[1]]
                .clone()
                .try_reserve_owned()
                .unwrap()
        })
        .collect();
    let flags: Vec<_> = peers
        .iter()
        .map(|peer| queue_refresh(&tx, *peer, 0, Afi::Ipv4))
        .collect();
    assert!(manager.drain_ready_updates().await);
    assert!(flags.iter().all(|flag| !flag.load(Ordering::Acquire)));
    let initial = receivers[0].try_recv().map(delivered).unwrap();
    assert!(initial.shared_group_encode.is_some());
    assert!(initial.refresh_markers.is_empty() && initial.end_of_rib.is_empty());
    let eor = receivers[0].try_recv().map(delivered).unwrap();
    assert_eq!(eor.end_of_rib, vec![family]);
    assert!(eor.announce.is_empty());
    assert!(manager.eor_behind_orf_table(peers[0]).is_empty());
    assert!(receivers[1].try_recv().map(delivered).is_err());
    // The refused answer is refresh-only debt: not a dirty resync.
    assert!(!manager.dirty_peers.contains(&peers[1]));
    assert!(manager.pending_refresh[&peers[1]].contains(&family));
    let unaffected = receivers[2].try_recv().map(delivered).unwrap();
    assert!(unaffected.shared_group_encode.is_some());
    assert_eq!(unaffected.refresh_markers.len(), 2);
    assert!(!manager.dirty_peers.contains(&peers[2]));
    drop(held);
    manager.resync_dirty_peers_bounded();
    let recovered: Vec<_> =
        std::iter::from_fn(|| receivers[1].try_recv().map(delivered).ok()).collect();
    assert!(recovered.iter().any(|update| update.announce.len() == 2));
    assert!(!manager.dirty_peers.contains(&peers[1]));
}

#[tokio::test]
async fn queued_refresh_probe_failure_invalidates_only_its_member_and_recovers() {
    let (mut manager, peers, mut receivers) = direct_clean_transition_manager(3, 2, None);
    let (tx, rx) = mpsc::channel(8);
    manager.rx = rx;
    let encoder = super::exportability::MockExactExportEncoder::accepting(71);
    let delivered = manager.grouped_advertised_routes(peers[1]).unwrap()[0].clone();
    let key = crate::update::ExactExportKey::Unicast(delivered.prefix, delivered.path_id);
    encoder.set_profile(72, [key]);
    manager
        .peer_export_encoders
        .insert(peers[1], encoder.clone());
    for phase in 0..3 {
        if phase == 2 {
            encoder.set_profile(73, []);
        }
        for peer in &peers {
            queue_refresh(&tx, *peer, 0, Afi::Ipv4);
        }
        assert!(manager.drain_ready_updates().await);
        let responses: Vec<_> = receivers
            .iter_mut()
            .map(|rx| rx.try_recv().unwrap())
            .collect();
        for index in [0, 2] {
            assert!(responses[index].shared_group_encode.is_some());
            assert_eq!(responses[index].announce.len(), 2);
            assert_eq!(
                responses[index]
                    .unicast_withdrawals()
                    .copied()
                    .collect::<Vec<_>>(),
                Vec::new()
            );
        }
        let affected = &responses[1];
        assert_eq!(affected.announce.len(), if phase == 2 { 2 } else { 1 });
        assert_eq!(
            affected.unicast_withdrawals().copied().collect::<Vec<_>>(),
            if phase == 0 {
                vec![(delivered.prefix, delivered.path_id)]
            } else {
                vec![]
            }
        );
        if phase != 2 {
            assert!(
                affected.shared_group_encode.is_none(),
                "filtered inventory cannot reuse shared bytes"
            );
        }
        assert_eq!(
            manager.grouped_advertised_routes(peers[1]).unwrap().len(),
            affected.announce.len()
        );
    }
}

#[tokio::test]
async fn queued_refresh_preserves_member_prefix_limit_and_recovery() {
    let (mut manager, peers, mut receivers) = direct_clean_transition_manager(3, 0, None);
    let limited = peers[1];
    manager
        .outbound_prefix_limits
        .entry(limited)
        .or_default()
        .family_mut(Afi::Ipv4)
        .unwrap()
        .limit = std::num::NonZeroU32::new(1);
    distribute_direct_routes(
        &mut manager,
        Ipv4Addr::new(192, 0, 2, 42),
        [
            Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24),
            Ipv4Prefix::new(Ipv4Addr::new(203, 0, 114, 0), 24),
        ],
    );
    for receiver in &mut receivers {
        while receiver.try_recv().map(delivered).is_ok() {}
    }
    assert_eq!(manager.grouped_advertised_routes(limited).unwrap().len(), 1);
    let (tx, rx) = mpsc::channel(8);
    manager.rx = rx;
    for peer in &peers {
        queue_refresh(&tx, *peer, 0, Afi::Ipv4);
    }
    assert!(manager.drain_ready_updates().await);
    for (index, receiver) in receivers.iter_mut().enumerate() {
        let response = receiver.try_recv().map(delivered).unwrap();
        assert_eq!(response.announce.len(), if index == 1 { 1 } else { 2 });
        assert_eq!(response.shared_group_encode.is_some(), index != 1);
    }
    assert!(manager.outbound_blocking(limited, Afi::Ipv4));
    manager
        .outbound_prefix_limits
        .get_mut(&limited)
        .unwrap()
        .family_mut(Afi::Ipv4)
        .unwrap()
        .limit = std::num::NonZeroU32::new(2);
    assert_eq!(
        manager.send_route_refresh_response_inner(
            limited,
            Afi::Ipv4,
            Safi::Unicast,
            super::super::route_refresh::FamilyReplayKind::PrefixLimitRecovery
        ),
        super::super::route_refresh::FamilyReplayOutcome::Committed
    );
    let recovered = receivers[1].try_recv().map(delivered).unwrap();
    assert_eq!(recovered.announce.len(), 1);
    assert_eq!(recovered.refresh_markers, Vec::new());
    assert!(!manager.outbound_blocking(limited, Afi::Ipv4));
    assert_eq!(manager.grouped_advertised_routes(limited).unwrap().len(), 2);
}

pub(super) fn queue_replacement_readiness(
    tx: &mpsc::Sender<crate::update::RibReadinessQuery>,
) -> oneshot::Receiver<Result<usize, crate::update::RibReadinessError>> {
    let (reply, response) = oneshot::channel();
    tx.try_send(crate::update::RibReadinessQuery::LocRibCount {
        reply,
        enqueued: std::time::Instant::now(),
    })
    .unwrap();
    response
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "the regression exercises grouped, ungrouped and Add-Path registrations with all non-readiness lanes fenced"
)]
fn initial_export_services_interior_readiness_and_fences_other_lanes() {
    // A grouped join scopes its inventory to the group residue (empty
    // here), so the full inventory walk is an ungrouped-join stage.
    for (ungrouped, add_path, stage) in [
        (true, false, "initial_inventory"),
        (false, false, "initial_group_replay"),
        (true, false, "initial_ungrouped_staging"),
        (true, true, "initial_ungrouped_staging"),
    ] {
        let mut fleet = replacement_readiness_fleet(&community_chain(0xFDE8_0001));
        fleet.manager.test_force_ungrouped = ungrouped;
        let peer = PeerId::from_addr("10.54.1.1".parse().unwrap());
        let (outbound_tx, mut outbound_rx) = mpsc::channel(8);
        let registration = RibUpdate::PeerUp {
            supersedes: None,
            peer,
            session_id: 7,
            peer_asn: 65_000,
            peer_router_id: Ipv4Addr::UNSPECIFIED,
            outbound_tx,
            export_policy: None,
            sendable_families: ipv4_sendable(),
            is_ebgp: false,
            route_reflector_client: false,
            sole_neighbor: false,
            orr_vantage: None,
            per_client_best: false,
            interpret_rfc1997: true,
            add_path_send_families: if add_path {
                add_path_limits(ipv4_sendable(), 2)
            } else {
                vec![]
            },
            negotiated_orf_recv: vec![],
            negotiated_llgr_families: vec![],
        };
        fleet.manager.replacement_readiness_receipts.clear();
        let (readiness_tx, readiness_rx) = mpsc::channel(8);
        fleet.manager.readiness_rx = Some(readiness_rx);
        let (query_tx, query_rx) = mpsc::channel(1);
        fleet.manager.query_rx = query_rx;
        let (reply, general) = oneshot::channel();
        query_tx
            .try_send(RibUpdate::QueryLocRibCount { reply })
            .unwrap();
        let general = Arc::new(Mutex::new(general));
        let (summary_tx, summary_rx) = mpsc::channel(1);
        fleet.manager.summary_rx = Some(summary_rx);
        let (reply, summary) = oneshot::channel();
        summary_tx
            .try_send(crate::update::RibSummaryQuery::NeighborRibSnapshots {
                peers: Vec::new(),
                comparison: None,
                reply,
                include_retained: crate::RetainedRows::None,
            })
            .unwrap();
        let summary = Arc::new(Mutex::new(summary));
        let (mutation_tx, mutation_rx) = mpsc::channel(1);
        fleet.manager.rx = mutation_rx;
        mutation_tx
            .try_send(RibUpdate::PeerDown {
                peer,
                session_id: 7,
            })
            .unwrap();
        let visits = Arc::new(AtomicUsize::new(0));
        let pending = Mutex::new(None);
        fleet.manager.replacement_readiness_test_hook = Some(Arc::new({
            let visits = Arc::clone(&visits);
            let general = Arc::clone(&general);
            let summary = Arc::clone(&summary);
            move |observed| {
                assert!(matches!(
                    general.lock().unwrap().try_recv(),
                    Err(oneshot::error::TryRecvError::Empty)
                ));
                assert!(matches!(
                    summary.lock().unwrap().try_recv(),
                    Err(oneshot::error::TryRecvError::Empty)
                ));
                assert_eq!(mutation_tx.capacity(), 0);
                if observed != stage {
                    return;
                }
                match visits.fetch_add(1, Ordering::Relaxed) {
                    0 => {
                        *pending.lock().unwrap() = Some(queue_replacement_readiness(&readiness_tx));
                    }
                    1 => assert_eq!(
                        pending
                            .lock()
                            .unwrap()
                            .as_mut()
                            .unwrap()
                            .try_recv()
                            .unwrap(),
                        Ok(4),
                        "{stage}: readiness must progress inside the export"
                    ),
                    _ => {}
                }
            }
        }));
        fleet.manager.handle_update(registration);
        assert!(
            visits.load(Ordering::Relaxed) >= 2,
            "{stage}: interior not reached"
        );
        assert_eq!(fleet.manager.loc_rib.len(), 4);
        assert_eq!(fleet.manager.outbound_session_ids.get(&peer), Some(&7));
        assert_eq!(fleet.manager.grouped_member_of(peer).is_none(), ungrouped);
        // A registration installs under the ingest owner, then exports
        // under its own.
        let receipts = &fleet.manager.replacement_readiness_receipts;
        let export = super::super::ReadinessOwnerKind::Replacement;
        assert_eq!(
            receipts
                .iter()
                .map(|receipt| receipt.kind)
                .collect::<Vec<_>>(),
            [super::super::ReadinessOwnerKind::Ingest, export],
            "{stage}"
        );
        assert_eq!(receipts.last().unwrap().serviced, 1);
        let mut announced = 0;
        let mut eor = false;
        while let Ok(update) = outbound_rx.try_recv().map(delivered) {
            assert!(!eor, "announcements must precede EoR");
            announced += update.announce.len();
            eor = !update.end_of_rib.is_empty();
        }
        assert_eq!(announced, 2);
        assert!(eor);
        fleet.manager.replacement_readiness_test_hook = None;
        fleet.manager.drain_general_queries_if_unfenced();
        assert_eq!(general.lock().unwrap().try_recv().unwrap(), 4);
        assert!(summary.lock().unwrap().try_recv().is_ok());
    }
}

/// A peer ROUTE-REFRESH replays the full table on the actor. Its interior
/// checkpoints must answer a queued readiness probe before the replay
/// returns, while ordinary queries and mutations stay queued and the
/// response keeps announcements before its End-of-RIB.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "the regression covers grouped and ungrouped replay with the non-readiness lanes fenced"
)]
fn route_refresh_services_interior_readiness_and_fences_other_lanes() {
    use rustbgpd_wire::RouteRefreshSubtype;

    for ungrouped in [false, true] {
        let mut fleet = replacement_readiness_fleet(&community_chain(0xFDE8_0001));
        let peer = fleet.members[0];
        if ungrouped {
            // Grouping is decided at registration: rejoin outside the group.
            fleet.manager.test_force_ungrouped = true;
            fleet.manager.handle_update(RibUpdate::PeerDown {
                peer,
                session_id: 0,
            });
            fleet.receivers[0] = register_direct_peer(&mut fleet.manager, peer);
            while fleet.receivers[0].try_recv().map(delivered).is_ok() {}
            fleet.manager.replacement_readiness_receipts.clear();
        }
        let (readiness_tx, readiness_rx) = mpsc::channel(8);
        fleet.manager.readiness_rx = Some(readiness_rx);
        let (query_tx, query_rx) = mpsc::channel(1);
        fleet.manager.query_rx = query_rx;
        let (reply, general) = oneshot::channel();
        query_tx
            .try_send(RibUpdate::QueryLocRibCount { reply })
            .unwrap();
        let general = Arc::new(Mutex::new(general));
        let (mutation_tx, mutation_rx) = mpsc::channel(1);
        fleet.manager.rx = mutation_rx;
        mutation_tx
            .try_send(RibUpdate::PeerDown {
                peer,
                session_id: 0,
            })
            .unwrap();
        let visits = Arc::new(AtomicUsize::new(0));
        let pending = Mutex::new(None);
        fleet.manager.replacement_readiness_test_hook = Some(Arc::new({
            let visits = Arc::clone(&visits);
            let general = Arc::clone(&general);
            move |observed| {
                assert!(matches!(
                    general.lock().unwrap().try_recv(),
                    Err(oneshot::error::TryRecvError::Empty)
                ));
                // Refresh admission may hold the mutation at the parked head;
                // the assertion below checks its preserved FIFO position.
                if observed != "refresh" {
                    return;
                }
                match visits.fetch_add(1, Ordering::Relaxed) {
                    0 => {
                        *pending.lock().unwrap() = Some(queue_replacement_readiness(&readiness_tx));
                    }
                    1 => assert_eq!(
                        pending
                            .lock()
                            .unwrap()
                            .as_mut()
                            .unwrap()
                            .try_recv()
                            .unwrap(),
                        Ok(4),
                        "ungrouped={ungrouped}: readiness must progress inside the refresh replay"
                    ),
                    _ => {}
                }
            }
        }));
        fleet.manager.handle_update(RibUpdate::RouteRefreshRequest {
            queued: Arc::default(),
            peer,
            session_id: 0,
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
        });
        assert!(
            visits.load(Ordering::Relaxed) >= 2,
            "ungrouped={ungrouped}: refresh interior not reached"
        );
        assert_eq!(fleet.manager.loc_rib.len(), 4);
        assert_eq!(fleet.manager.primary_backlog(), 1);
        assert!(fleet.manager.outbound_peers.contains_key(&peer));
        assert_eq!(fleet.manager.grouped_member_of(peer).is_none(), ungrouped);
        assert_eq!(fleet.manager.replacement_readiness_receipts.len(), 1);
        assert_eq!(fleet.manager.replacement_readiness_receipts[0].serviced, 1);
        let mut announced = 0;
        let mut eor = false;
        while let Ok(update) = fleet.receivers[0].try_recv().map(delivered) {
            assert!(!eor, "announcements must precede EoR");
            announced += update.announce.len();
            eor = !update.end_of_rib.is_empty();
            if eor {
                assert_eq!(update.end_of_rib, vec![(Afi::Ipv4, Safi::Unicast)]);
                assert_eq!(
                    update.refresh_markers,
                    vec![
                        (Afi::Ipv4, Safi::Unicast, RouteRefreshSubtype::BoRR),
                        (Afi::Ipv4, Safi::Unicast, RouteRefreshSubtype::EoRR),
                    ]
                );
            }
        }
        assert_eq!(announced, 2);
        assert!(eor);
        fleet.manager.replacement_readiness_test_hook = None;
        fleet.manager.drain_general_queries_if_unfenced();
        assert_eq!(general.lock().unwrap().try_recv().unwrap(), 4);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[expect(
    clippy::too_many_lines,
    reason = "the actual ingest control keeps cold capture, held checkpoints, fenced lanes and exact recovery together"
)]
async fn ingest_cold_capture_services_readiness_and_fences_other_lanes() {
    let (tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let (stuck, live) = (
        PeerId::from_addr("10.43.1.1".parse().unwrap()),
        PeerId::from_addr("10.43.1.2".parse().unwrap()),
    );
    let mut receivers = Vec::new();
    for peer in [stuck, live] {
        let (outbound_tx, mut outbound_rx) = mpsc::channel(8);
        manager.handle_update(RibUpdate::PeerUp {
            supersedes: None,
            peer,
            session_id: 0,
            peer_asn: 65_000,
            peer_router_id: Ipv4Addr::UNSPECIFIED,
            outbound_tx,
            export_policy: None,
            sendable_families: ipv4_sendable(),
            is_ebgp: false,
            route_reflector_client: true,
            sole_neighbor: false,
            orr_vantage: None,
            per_client_best: false,
            interpret_rfc1997: true,
            add_path_send_families: vec![],
            negotiated_orf_recv: vec![],
            negotiated_llgr_families: vec![],
        });
        while outbound_rx.try_recv().map(delivered).is_ok() {}
        receivers.push(outbound_rx);
    }
    let mut live_rx = receivers.pop().unwrap();
    let mut stuck_rx = receivers.pop().unwrap();
    full_channel_pass(&mut manager, &(0..128).collect::<Vec<_>>(), &[]);
    assert_eq!(
        stuck_rx.try_recv().map(delivered).unwrap().announce.len(),
        128
    );
    while live_rx.try_recv().map(delivered).is_ok() {}
    for n in 240..248 {
        full_channel_pass(&mut manager, &[n], &[]);
        while live_rx.try_recv().map(delivered).is_ok() {}
    }
    let gid = manager.grouped_member_of(stuck).unwrap();
    assert!(manager.outbound_channel_full(stuck));
    assert!(manager.dirty_peers.is_empty());
    assert!(!manager.pending_group_admitted.contains_record(stuck));
    assert!(
        manager.group_ribs[&gid]
            .recovery_snapshot_for_test()
            .is_none()
    );
    let empty_credit = manager.pending_group_admitted.bytes();
    let (readiness_tx, readiness_rx) = mpsc::channel(8);
    manager.readiness_rx = Some(readiness_rx);
    let (query_tx, query_rx) = mpsc::channel(8);
    manager.query_rx = query_rx;
    let (entered_tx, mut entered_rx) = mpsc::unbounded_channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let release_rx = Mutex::new(release_rx);
    let calls = AtomicUsize::new(0);
    manager.replacement_readiness_test_hook = Some(Arc::new(move |stage| {
        if stage == "common_capture" {
            let call = calls.fetch_add(1, Ordering::Relaxed);
            if call < 2 {
                entered_tx.send(call).unwrap();
                release_rx
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(10))
                    .unwrap();
            }
        }
    }));
    // Drive the actual primary admission and chunk/settlement path, returning
    // the actor so the captured OLD proof can be checked before recovery.
    let capture = tokio::spawn(async move {
        let update = manager.rx.recv().await.unwrap();
        manager.handle_update(update);
        while manager.process_next_route_chunk() {}
        manager
    });
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: PeerId::from_addr(FULL_CHANNEL_SOURCE.into()),
        announced: vec![],
        withdrawn: vec![(full_channel_prefix(0), 0)],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(10), entered_rx.recv())
            .await
            .unwrap(),
        Some(0)
    );
    let mut readiness = queue_replacement_readiness(&readiness_tx);
    let (reply, mut general) = oneshot::channel();
    query_tx
        .try_send(RibUpdate::QueryLocRibCount { reply })
        .unwrap();
    tx.try_send(RibUpdate::PeerDown {
        peer: live,
        session_id: 0,
    })
    .unwrap();
    release_tx.send(()).unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(10), entered_rx.recv())
            .await
            .unwrap(),
        Some(1)
    );
    let interior_reply = readiness.try_recv();
    let general_held = matches!(general.try_recv(), Err(oneshot::error::TryRecvError::Empty));
    let mutation_held = tx.capacity() == 7;
    release_tx.send(()).unwrap();
    let mut manager = capture.await.unwrap();
    manager.replacement_readiness_test_hook = None;
    let expected: HashSet<_> = (0..128)
        .chain(240..248)
        .map(|n| crate::update::ExactExportKey::Unicast(full_channel_prefix(n), 0))
        .collect();
    assert_eq!(
        manager
            .pending_group_admitted
            .get(&stuck)
            .unwrap()
            .iter()
            .collect::<HashSet<_>>(),
        expected
    );
    assert!(
        manager.group_ribs[&gid]
            .recovery_snapshot_for_test()
            .is_some(),
        "the real ingest must build the cold indexed pool"
    );
    assert!(manager.dirty_peers.contains(&stuck));
    for n in 240..248 {
        assert_eq!(
            stuck_rx.try_recv().map(delivered).unwrap().announce[0].prefix,
            full_channel_prefix(n)
        );
    }
    manager.resync_dirty_peers_bounded();
    let recovered = stuck_rx.try_recv().map(delivered).unwrap();
    assert_eq!(
        recovered.unicast_withdrawals().copied().collect::<Vec<_>>(),
        vec![(full_channel_prefix(0), 0)]
    );
    let announced: HashSet<_> = recovered
        .announce
        .iter()
        .map(|r| crate::update::ExactExportKey::Unicast(r.prefix, r.path_id))
        .collect();
    let mut final_expected = expected;
    final_expected.remove(&crate::update::ExactExportKey::Unicast(
        full_channel_prefix(0),
        0,
    ));
    assert_eq!(announced, final_expected);
    assert!(manager.dirty_peers.is_empty());
    assert!(manager.pending_group_admitted.is_empty());
    assert_eq!(manager.pending_group_admitted.bytes(), empty_credit);
    assert_eq!(manager.group_recovery_fallback(stuck), None);
    let update = manager.query_rx.try_recv().unwrap();
    manager.handle_update(update);
    assert_eq!(general.await.unwrap(), 135);
    let update = manager.rx.try_recv().unwrap();
    assert!(matches!(update, RibUpdate::PeerDown { peer, .. } if peer == live));
    manager.handle_update(update);
    assert!(general_held, "ordinary queries stay queued during capture");
    assert!(
        mutation_held,
        "ordinary mutations stay queued during capture"
    );
    assert!(
        matches!(interior_reply, Ok(Ok(135))),
        "dedicated readiness must complete between actual cold capture checkpoints: {interior_reply:?}"
    );
}

struct DirtyResyncProbeHold {
    calls: AtomicUsize,
    entered: mpsc::UnboundedSender<usize>,
    release: Mutex<std::sync::mpsc::Receiver<()>>,
}

#[derive(Clone)]
struct HeldDirtyResyncEncoder(Arc<DirtyResyncProbeHold>);

impl crate::update::ExactExportEncoder for HeldDirtyResyncEncoder {
    fn owner_id(&self) -> u64 {
        2227
    }

    fn snapshot(&self) -> Arc<dyn crate::update::ExactExportSnapshot> {
        Arc::new(self.clone())
    }
}

impl crate::update::ExactExportSnapshot for HeldDirtyResyncEncoder {
    fn owner_id(&self) -> u64 {
        2227
    }

    fn generation(&self) -> u64 {
        1
    }

    fn probe_announcement(
        &self,
        _candidate: crate::update::ExactExportCandidate<'_>,
    ) -> Result<crate::update::ExactExportResult, crate::update::ExactExportError> {
        let call = self.0.calls.fetch_add(1, Ordering::Relaxed);
        if call < 2 {
            self.0.entered.send(call).unwrap();
            self.0
                .release
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(10))
                .expect("the test releases each held resync probe");
        }
        Ok(crate::update::ExactExportResult {
            encoded_len: 64,
            max_len: 4096,
            generation: 1,
        })
    }

    fn probe_announcements_with_checkpoint(
        &self,
        candidates: &[crate::update::ExactExportCandidate<'_>],
        checkpoint: &mut dyn FnMut(),
    ) -> Vec<Result<crate::update::ExactExportResult, crate::update::ExactExportError>> {
        candidates
            .iter()
            .copied()
            .map(|candidate| {
                checkpoint();
                let result = self.probe_announcement(candidate);
                checkpoint();
                result
            })
            .collect()
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grouped_dirty_resync_timer_services_interior_readiness() {
    Box::pin(dirty_resync_timer_services_interior_readiness(false)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn private_dirty_resync_timer_services_interior_readiness() {
    Box::pin(dirty_resync_timer_services_interior_readiness(true)).await;
}

#[expect(
    clippy::too_many_lines,
    reason = "the actual-timer fixture keeps admission, held probes, fenced lanes and exact recovery cleanup together"
)]
async fn dirty_resync_timer_services_interior_readiness(ungrouped: bool) {
    let (mut manager, stuck, live, mut outbound, mut live_outbound) =
        full_channel_manager(ungrouped);
    full_channel_pass(&mut manager, &[20, 21], &[]);
    assert!(manager.dirty_peers.contains(&stuck));
    assert_eq!(
        manager.pending_group_admitted.contains_key(&stuck),
        !ungrouped
    );
    if ungrouped {
        assert!(
            manager.adj_ribs_out[&stuck]
                .get(&full_channel_prefix(0), 0)
                .is_some()
        );
    } else {
        assert!(
            manager
                .pending_group_admitted
                .get(&stuck)
                .unwrap()
                .contains(&crate::update::ExactExportKey::Unicast(
                    full_channel_prefix(0),
                    0
                ))
        );
    }
    assert!(manager.outbound_channel_full(stuck));
    let metrics = manager.metrics.clone();
    let empty_credit = f64::from(
        u32::try_from(
            super::super::update_groups::admitted_recovery::AdmittedRecovery::new().bytes(),
        )
        .unwrap(),
    );
    let (tx, rx) = mpsc::channel(8);
    manager.rx = rx;
    let (query_tx, query_rx) = mpsc::channel(8);
    manager.query_rx = query_rx;
    let (readiness_tx, readiness_rx) = mpsc::channel(8);
    manager.readiness_rx = Some(readiness_rx);
    let (entered_tx, mut entered_rx) = mpsc::unbounded_channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let hold = Arc::new(DirtyResyncProbeHold {
        calls: AtomicUsize::new(0),
        entered: entered_tx,
        release: Mutex::new(release_rx),
    });
    // Replace only the fixture encoder of this already registered session;
    // SetPeerExportEncoder stages a future PeerUp rather than a live update.
    manager
        .peer_export_encoders
        .insert(stuck, Arc::new(HeldDirtyResyncEncoder(hold)));
    // Capacity-gated retries must not have built anything while the queue was
    // full. Only the real run-loop timer can start recovery after this drain.
    manager.adj_rib_out_commit_stats.resync_builds = 0;
    manager.resync_dirty_peers_bounded();
    assert_eq!(manager.adj_rib_out_commit_stats.resync_builds, 0);
    for _ in 0..FULL_CHANNEL_CAPACITY {
        outbound.try_recv().map(delivered).unwrap();
    }
    while live_outbound.try_recv().map(delivered).is_ok() {}
    let actor = tokio::spawn(manager.run());
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(10), entered_rx.recv())
            .await
            .unwrap(),
        Some(0)
    );
    let mut readiness = queue_replacement_readiness(&readiness_tx);
    let (reply, mut ordinary) = oneshot::channel();
    query_tx
        .send(RibUpdate::QueryLocRibCount { reply })
        .await
        .unwrap();
    tx.send(RibUpdate::PeerDown {
        peer: live,
        session_id: 0,
    })
    .await
    .unwrap();
    release_tx.send(()).unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(10), entered_rx.recv())
            .await
            .unwrap(),
        Some(1)
    );
    let interior_reply = readiness.try_recv();
    let ordinary_held = matches!(
        ordinary.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    );
    let mutation_held = tx.capacity() == 7;
    // Release before assertions so the negative control also reaps its actor.
    release_tx.send(()).unwrap();
    let recovered = outbound.recv().await.map(delivered).unwrap();
    let announced: HashSet<_> = recovered
        .announce
        .iter()
        .map(|route| route.prefix)
        .collect();
    let expected: HashSet<_> = if ungrouped {
        vec![20, 21]
    } else {
        vec![1, 2, 10, 11, 12, 13, 20, 21]
    }
    .into_iter()
    .map(full_channel_prefix)
    .collect();
    assert_eq!(announced, expected);
    assert_eq!(
        recovered.unicast_withdrawals().copied().collect::<Vec<_>>(),
        vec![(full_channel_prefix(0), 0)]
    );
    assert_eq!(ordinary.await.unwrap(), 8);
    let (reply, health) = oneshot::channel();
    tx.send(RibUpdate::TestQueryOutboundHealth { reply })
        .await
        .unwrap();
    assert_eq!(health.await.unwrap(), (0, 0, 0, 0, 0, 0));
    let gauge = |name| {
        metrics
            .registry()
            .gather()
            .into_iter()
            .find(|family| family.name() == name)
            .unwrap()
            .get_metric()[0]
            .get_gauge()
            .get_value()
    };
    assert_eq!(
        gauge("bgp_update_group_recovery_entries").to_bits(),
        0_f64.to_bits()
    );
    assert_eq!(
        gauge("bgp_update_group_recovery_bytes").to_bits(),
        empty_credit.to_bits()
    );
    drop(tx);
    actor.await.unwrap();
    assert!(
        matches!(interior_reply, Ok(Ok(8))),
        "dedicated readiness must complete between actual timer replay probes: {interior_reply:?}"
    );
    assert!(ordinary_held, "ordinary reads stay queued during recovery");
    assert!(
        mutation_held,
        "ordinary mutations stay queued during recovery"
    );
}

/// A dirty member's whole-table replay is a unit of the resync tick, not of
/// an unrelated UPDATE's ingest pass: the pass leaves the member dirty with
/// the withdrawal it missed, and the next tick heals it exactly, End-of-RIB
/// last. The tick's interior readiness is
/// `grouped_dirty_resync_timer_services_interior_readiness`.
#[test]
fn ingest_pass_leaves_a_grouped_dirty_replay_to_the_tick() {
    let (mut manager, stuck, _live, mut outbound, _live_outbound) = full_channel_manager(false);
    for _ in 0..FULL_CHANNEL_CAPACITY {
        outbound.try_recv().map(delivered).unwrap();
    }
    let family = (Afi::Ipv4, Safi::Unicast);
    manager.owe_eor(stuck, family);
    let builds = manager.adj_rib_out_commit_stats.resync_builds;
    full_channel_pass(&mut manager, &[20], &[]);
    assert_eq!(manager.adj_rib_out_commit_stats.resync_builds, builds);
    assert!(manager.dirty_peers.contains(&stuck));
    assert!(outbound.try_recv().map(delivered).is_err());

    assert!(manager.resync_tick_pending());
    manager.resync_dirty_peers_bounded();
    assert_eq!(manager.adj_rib_out_commit_stats.resync_builds, builds + 1);
    let recovered = outbound.try_recv().map(delivered).unwrap();
    assert!(outbound.try_recv().map(delivered).is_err());
    let announced: HashSet<_> = recovered
        .announce
        .iter()
        .map(|route| route.prefix)
        .collect();
    let expected: HashSet<_> = [1, 2, 10, 11, 12, 13, 20]
        .into_iter()
        .map(full_channel_prefix)
        .collect();
    assert_eq!(announced, expected);
    assert_eq!(
        recovered.unicast_withdrawals().copied().collect::<Vec<_>>(),
        vec![(full_channel_prefix(0), 0)]
    );
    assert_eq!(recovered.end_of_rib, vec![family]);
    assert!(manager.eor_pending(stuck).is_empty());
    assert!(!manager.dirty_peers.contains(&stuck));
    assert!(manager.pending_group_admitted.is_empty());
}

/// Through the real actor loop: grouped members go dirty on full channels,
/// then an UPDATE, a withdrawal and a second source's whole session come
/// and go while they stay dirty. No ordinary pass heals them; the run
/// loop's own resync tick does, so each member's wire converges to the
/// exact table with no withdrawal of a key it never held, its initial
/// End-of-RIB last.
#[tokio::test(start_paused = true)]
#[expect(
    clippy::too_many_lines,
    reason = "one actor-loop transcript keeps the dirtying, the passes met while dirty and each member's exact wire check together"
)]
async fn dirty_members_converge_on_the_resync_tick_through_the_actor_loop() {
    let RunningManager { tx, handle } = spawn_running_manager(64, BgpMetrics::new());
    let source = Ipv4Addr::new(192, 0, 2, 51);
    let other = Ipv4Addr::new(192, 0, 2, 52);
    tx.send(registering_peer_up(peer_v4(source), 0))
        .await
        .unwrap();
    tx.send(registering_peer_up(peer_v4(other), 0))
        .await
        .unwrap();
    let prefix = |third| Ipv4Prefix::new(Ipv4Addr::new(203, 0, third, 0), 24);
    let send = async |from: Ipv4Addr, announced: Vec<u8>, withdrawn: Vec<u8>| {
        tx.send(RibUpdate::RoutesReceived {
            session_id: 0,
            peer: peer_v4(from),
            announced: announced
                .into_iter()
                .map(|third| crate::test_support::make_route(prefix(third), from))
                .collect(),
            withdrawn: withdrawn
                .into_iter()
                .map(|third| (Prefix::V4(prefix(third)), 0))
                .collect(),
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        })
        .await
        .unwrap();
        // Separate passes: queued messages would share one window.
        let _ = query_best_routes(&tx).await;
    };
    send(source, vec![1], vec![]).await;
    let members: Vec<_> = (1..=3)
        .map(|host| peer_v4(Ipv4Addr::new(10, 44, 0, host)))
        .collect();
    let mut receivers = Vec::new();
    for &peer in &members {
        let (out_tx, out_rx) = mpsc::channel(1);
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
            sendable_families: ipv4_sendable(),
            is_ebgp: false,
            route_reflector_client: true,
            sole_neighbor: false,
            orr_vantage: None,
            add_path_send_families: vec![],
            negotiated_orf_recv: vec![],
            negotiated_llgr_families: vec![],
        })
        .await
        .unwrap();
        receivers.push(out_rx);
    }
    let group = query_update_group(&tx, members[0]).await;
    for &peer in &members[1..] {
        assert_eq!(query_update_group(&tx, peer).await, group);
    }
    send(source, vec![2], vec![]).await;
    send(source, vec![3], vec![1]).await;
    send(other, vec![4], vec![]).await;
    tx.send(RibUpdate::PeerDown {
        peer: peer_v4(other),
        session_id: 0,
    })
    .await
    .unwrap();
    let health = async || {
        let (reply, response) = oneshot::channel();
        tx.send(RibUpdate::TestQueryOutboundHealth { reply })
            .await
            .unwrap();
        response.await.unwrap()
    };
    let (dirty, _, group_dirty, _, _, _) = health().await;
    assert_eq!((dirty, group_dirty), (3, 3), "every member is still dirty");

    let expected: HashSet<Prefix> = [2, 3].map(|third| Prefix::V4(prefix(third))).into();
    for (peer, receiver) in members.iter().zip(&mut receivers) {
        let mut wire: HashSet<Prefix> = HashSet::new();
        let mut end_of_rib = 0;
        // The paused clock advances to the run loop's own resync tick.
        while end_of_rib == 0 || wire != expected {
            let update = fixture_update(receiver.recv()).await;
            assert_eq!(end_of_rib, 0, "{peer}: nothing follows the End-of-RIB");
            for (key, _) in update.unicast_withdrawals() {
                assert!(wire.remove(key), "{peer}: withdrew {key} it never held");
            }
            wire.extend(update.announce.iter().map(|route| route.prefix));
            if !update.end_of_rib.is_empty() {
                assert_eq!(wire, expected, "{peer}: End-of-RIB before the exact table");
                end_of_rib += 1;
            }
        }
    }
    assert_eq!(health().await, (0, 0, 0, 0, 0, 0));
    for (peer, receiver) in members.iter().zip(&mut receivers) {
        assert!(
            receiver.try_recv().map(delivered).is_err(),
            "{peer}: no envelope after convergence"
        );
    }
    drop(tx);
    handle.await.unwrap();
}

/// Through the real actor loop: a graceful-restart source re-sends every
/// route and then sends End-of-RIB while grouped members are dirty with
/// room in their channels. The restart's passes, the End-of-RIB stale purge
/// included, are route change events even when their unicast sets are
/// empty: none heals a member, and the run loop's resync tick then brings
/// each member to the exact table.
#[tokio::test(start_paused = true)]
#[expect(
    clippy::too_many_lines,
    reason = "one actor-loop transcript keeps the dirtying, the restart and each member's exact wire check together"
)]
async fn graceful_restart_end_of_rib_leaves_dirty_members_to_the_resync_tick() {
    let RunningManager { tx, handle } = spawn_running_manager(64, BgpMetrics::new());
    let source = Ipv4Addr::new(192, 0, 2, 61);
    tx.send(registering_peer_up(peer_v4(source), 0))
        .await
        .unwrap();
    let prefix = |third| Ipv4Prefix::new(Ipv4Addr::new(203, 0, third, 0), 24);
    let send = async |announced: Vec<u8>| {
        tx.send(RibUpdate::RoutesReceived {
            session_id: 0,
            peer: peer_v4(source),
            announced: announced
                .into_iter()
                .map(|third| crate::test_support::make_route(prefix(third), source))
                .collect(),
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        })
        .await
        .unwrap();
        // Separate passes: queued messages would share one window.
        let _ = query_best_routes(&tx).await;
    };
    send(vec![1]).await;
    let members: Vec<_> = (1..=3)
        .map(|host| peer_v4(Ipv4Addr::new(10, 45, 0, host)))
        .collect();
    let mut receivers = Vec::new();
    for &peer in &members {
        let (out_tx, out_rx) = mpsc::channel(1);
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
            sendable_families: ipv4_sendable(),
            is_ebgp: false,
            route_reflector_client: true,
            sole_neighbor: false,
            orr_vantage: None,
            add_path_send_families: vec![],
            negotiated_orf_recv: vec![],
            negotiated_llgr_families: vec![],
        })
        .await
        .unwrap();
        receivers.push(out_rx);
    }
    let group = query_update_group(&tx, members[0]).await;
    for &peer in &members[1..] {
        assert_eq!(query_update_group(&tx, peer).await, group);
    }
    // The members' channels are full: this UPDATE dirties them.
    send(vec![2]).await;
    let health = async || {
        let (reply, response) = oneshot::channel();
        tx.send(RibUpdate::TestQueryOutboundHealth { reply })
            .await
            .unwrap();
        response.await.unwrap()
    };
    let (dirty, _, group_dirty, _, _, _) = health().await;
    assert_eq!((dirty, group_dirty), (3, 3), "every member is dirty");
    // Room in every channel, taken without awaiting: an await on an empty
    // channel would let the paused clock run to the resync tick.
    let mut wires: Vec<HashSet<Prefix>> = vec![HashSet::new(); members.len()];
    let mut end_of_ribs = vec![0; members.len()];
    let apply =
        |wire: &mut HashSet<Prefix>, end_of_rib: &mut usize, update: OutboundRouteUpdate| {
            for (key, _) in update.unicast_withdrawals() {
                assert!(wire.remove(key), "withdrew {key} it never held");
            }
            wire.extend(update.announce.iter().map(|route| route.prefix));
            *end_of_rib += update.end_of_rib.len();
        };
    for (index, receiver) in receivers.iter_mut().enumerate() {
        while let Ok(update) = receiver.try_recv().map(delivered) {
            apply(&mut wires[index], &mut end_of_ribs[index], update);
        }
    }

    tx.send(RibUpdate::PeerGracefulRestart {
        session_id: 0,
        peer: peer_v4(source),
        restart_time: 120,
        stale_routes_time: 360,
        gr_families: vec![(Afi::Ipv4, Safi::Unicast)],
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: vec![],
        llgr_stale_time: 0,
    })
    .await
    .unwrap();
    tx.send(registering_peer_up(peer_v4(source), 0))
        .await
        .unwrap();
    send(vec![1, 2]).await;
    tx.send(RibUpdate::EndOfRib {
        session_id: 0,
        peer: peer_v4(source),
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    })
    .await
    .unwrap();
    let best = query_best_routes(&tx).await;
    assert_eq!(best.len(), 2);
    assert!(
        best.iter().all(|route| !route.is_stale),
        "nothing is stale at End-of-RIB"
    );
    let (dirty, _, group_dirty, _, _, _) = health().await;
    assert_eq!(
        (dirty, group_dirty),
        (3, 3),
        "no restart pass, End-of-RIB included, resyncs a member inline"
    );
    for (index, receiver) in receivers.iter_mut().enumerate() {
        assert!(
            receiver.try_recv().is_err(),
            "member {index}: nothing is sent before the resync tick"
        );
    }

    let expected: HashSet<Prefix> = [1, 2].map(|third| Prefix::V4(prefix(third))).into();
    for (index, receiver) in receivers.iter_mut().enumerate() {
        // The paused clock advances to the run loop's own resync tick.
        while wires[index] != expected {
            let update = fixture_update(receiver.recv()).await;
            apply(&mut wires[index], &mut end_of_ribs[index], update);
        }
        assert_eq!(end_of_ribs[index], 1, "member {index}: one End-of-RIB");
    }
    assert_eq!(health().await, (0, 0, 0, 0, 0, 0));
    for (index, receiver) in receivers.iter_mut().enumerate() {
        assert!(
            receiver.try_recv().is_err(),
            "member {index}: no envelope after convergence"
        );
    }
    drop(tx);
    handle.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vpn_probe_result_retirement_services_readiness() {
    Box::pin(vpn_export_retirement_readiness("exact_probe_retirement")).await;
}

#[derive(Clone, Copy)]
enum PeerRetirement {
    Unicast,
    Vpn,
    PrivateEvpn,
    Regroup,
    Attributes,
}

impl PeerRetirement {
    fn stage(self) -> &'static str {
        match self {
            Self::Unicast | Self::Vpn => "peer_adj_in_retirement",
            Self::PrivateEvpn => "peer_adj_out_retirement",
            Self::Regroup => "peer_regroup_retirement",
            Self::Attributes => "peer_attribute_gc",
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn peer_down_unicast_retirement_services_readiness() {
    Box::pin(peer_retirement_readiness(PeerRetirement::Unicast, None)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn peer_down_vpn_retirement_services_readiness() {
    Box::pin(peer_retirement_readiness(PeerRetirement::Vpn, None)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn peer_down_private_evpn_retirement_services_readiness() {
    Box::pin(peer_retirement_readiness(PeerRetirement::PrivateEvpn, None)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn peer_down_regroup_retirement_services_readiness() {
    Box::pin(peer_retirement_readiness(PeerRetirement::Regroup, None)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn peer_down_attribute_gc_services_readiness_and_preserves_live_attrs() {
    Box::pin(peer_retirement_readiness(PeerRetirement::Attributes, None)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn peer_down_retirement_preserves_nested_owner_identity_and_age() {
    for age in [Duration::from_secs(5), Duration::from_secs(31)] {
        Box::pin(peer_retirement_readiness(
            PeerRetirement::PrivateEvpn,
            Some(age),
        ))
        .await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn source_peer_down_key_collection_services_readiness() {
    Box::pin(assert_source_peer_down_readiness(false)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn source_peer_down_recompute_services_completed_prefix_counts() {
    Box::pin(assert_source_peer_down_readiness(true)).await;
}

#[expect(
    clippy::too_many_lines,
    reason = "the actual source teardown control keeps seven typed inventories, query handshakes, wire folds and ordinary-lane fences in one scenario"
)]
async fn assert_source_peer_down_readiness(recompute: bool) {
    const STAGES: [&str; 7] = [
        "peer_down_collect_unicast",
        "peer_down_collect_flowspec",
        "peer_down_collect_evpn",
        "peer_down_collect_bgpls",
        "peer_down_collect_vpn",
        "peer_down_collect_labeled",
        "peer_down_collect_rtc",
    ];
    let stages: &'static [&'static str] = if recompute {
        &["selection_recompute"]
    } else {
        &STAGES
    };
    let (tx, rx) = mpsc::channel(8);
    let (query_tx, query_rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, query_rx, None, None, BgpMetrics::new());
    // The fixture queues its whole setup undrained and counts it at the
    // end: the default row credit, whatever a credit sweep sets.
    manager.outbound_row_credit_override = None;
    manager.flush_poll_budget = Duration::ZERO;
    let source = Ipv4Addr::new(192, 0, 2, 35);
    let survivor = Ipv4Addr::new(192, 0, 2, 36);
    register_deferred_test_peer(&mut manager, &tx, peer_v4(source), 0);
    register_deferred_test_peer(&mut manager, &tx, peer_v4(survivor), 0);
    let peer = PeerId::from_addr(Ipv4Addr::new(10, 223, 5, 1).into());
    let (outbound_tx, mut output) = mpsc::channel(64);
    let mut registration = super::update_groups_recovery::peer_up(peer, outbound_tx, None);
    if let RibUpdate::PeerUp {
        sendable_families,
        route_reflector_client,
        ..
    } = &mut registration
    {
        // RTC is still populated and selected, without turning this receiver
        // into an RT-Constrain filter for the VPN withdrawal witness.
        sendable_families.extend([
            (Afi::Ipv4, Safi::FlowSpec),
            (Afi::L2Vpn, Safi::Evpn),
            (Afi::BgpLs, Safi::BgpLs),
            (Afi::Ipv4, Safi::MplsVpn),
            (Afi::Ipv4, Safi::LabeledUnicast),
        ]);
        *route_reflector_client = true;
    }
    manager.handle_update(registration);
    manager.peer_export_encoders.insert(
        peer,
        super::exportability::MockExactExportEncoder::accepting(1),
    );
    while output.try_recv().map(delivered).is_ok() {}
    let received = |peer, announced| RibUpdate::RoutesReceived {
        peer,
        session_id: 0,
        announced,
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    };
    manager.handle_update(received(
        peer_v4(source),
        (0..8)
            .map(|n| make_route(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, n), 32), source))
            .collect(),
    ));
    while manager.process_next_route_chunk() {}
    let retained = make_route(
        Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 1), 32),
        survivor,
    );
    let retained_prefix = retained.prefix;
    manager.handle_update(received(peer_v4(survivor), vec![retained]));
    while manager.process_next_route_chunk() {}
    for safi in [
        Safi::FlowSpec,
        Safi::Evpn,
        Safi::BgpLs,
        Safi::MplsVpn,
        Safi::LabeledUnicast,
        Safi::RtConstrain,
    ] {
        for index in 1..=2 {
            announce_family_route(&mut manager, source, safi, index);
        }
    }
    let rib = &manager.ribs[&peer_v4(source)];
    assert_eq!(
        [
            rib.len(),
            rib.flowspec_len(),
            rib.evpn_len(),
            rib.bgpls_len(),
            rib.vpn_len(),
            rib.labeled_len(),
            rib.rtc_len()
        ],
        [8, 2, 2, 2, 2, 2, 2]
    );
    assert_eq!(manager.loc_rib.len(), 9);
    let mut initial = [0; 6];
    while let Ok(update) = output.try_recv().map(delivered) {
        for (total, count) in initial.iter_mut().zip([
            update.announce.len(),
            update.flowspec_announce.len(),
            update.evpn_announce.len(),
            update.bgpls_announce.len(),
            update.vpn_announce.len(),
            update.labeled_announce.len(),
        ]) {
            *total += count;
        }
        assert!(update.unicast_withdrawals().next().is_none() && update.vpn_withdraw.is_empty());
    }
    assert_eq!(initial[0], 9);
    assert_eq!(initial[4], 2);
    let (readiness_tx, readiness_rx) = mpsc::channel(16);
    manager.readiness_rx = Some(readiness_rx);
    manager.replacement_readiness_receipts.clear();
    let (entered_tx, mut entered_rx) = mpsc::unbounded_channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let release_rx = Mutex::new(release_rx);
    let calls = Mutex::new(HashMap::new());
    manager.replacement_readiness_test_hook = Some(Arc::new(move |stage| {
        if !stages.contains(&stage) {
            return;
        }
        let call = {
            let mut calls = calls.lock().unwrap();
            let call = calls.entry(stage).or_insert(0);
            let current = *call;
            *call += 1;
            current
        };
        if call < 2 {
            entered_tx.send((stage, call)).unwrap();
            release_rx
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(10))
                .unwrap();
        }
    }));
    let actor = tokio::spawn(async move {
        let update = manager.rx.recv().await.unwrap();
        manager.handle_update(update);
        manager
    });
    tx.send(RibUpdate::PeerDown {
        peer: peer_v4(source),
        session_id: 0,
    })
    .await
    .unwrap();
    let mut interior = Vec::new();
    let mut pending = Vec::new();
    let mut second_prefix = None;
    let (reply, mut ordinary) = oneshot::channel();
    query_tx
        .try_send(RibUpdate::QueryLocRibCount { reply })
        .unwrap();
    for (index, &stage) in stages.iter().enumerate() {
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(10), entered_rx.recv())
                .await
                .unwrap(),
            Some((stage, 0))
        );
        if index == 0 {
            tx.try_send(RibUpdate::PeerDown {
                peer,
                session_id: 0,
            })
            .unwrap();
        }
        let mut response = queue_replacement_readiness(&readiness_tx);
        release_tx.send(()).unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(10), entered_rx.recv())
                .await
                .unwrap(),
            Some((stage, 1))
        );
        interior.push((stage, response.try_recv()));
        pending.push(response);
        if recompute {
            second_prefix = Some(queue_replacement_readiness(&readiness_tx));
        }
        assert!(matches!(
            ordinary.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        assert_eq!(tx.capacity(), 7, "primary mutations remain queued");
        release_tx.send(()).unwrap();
    }
    let mut manager = actor.await.unwrap();
    manager.replacement_readiness_test_hook = None;
    assert!(!manager.ribs.contains_key(&peer_v4(source)));
    assert_eq!(manager.loc_rib.len(), 1);
    assert_eq!(
        manager.loc_rib.get(&retained_prefix).unwrap().peer,
        peer_v4(survivor)
    );
    assert_eq!(
        [
            manager.loc_rib.flowspec_len(),
            manager.loc_rib.evpn_len(),
            manager.loc_rib.bgpls_len(),
            manager.loc_rib.vpn_len(),
            manager.loc_rib.labeled_len(),
            manager.loc_rib.rtc_len()
        ],
        [0; 6]
    );
    assert!(manager.grouped_member_of(peer).is_some());
    assert!(manager.evpn_grouped_member_of(peer).is_none());
    let mut withdrawn = [0; 6];
    while let Ok(update) = output.try_recv().map(delivered) {
        for (total, count) in withdrawn.iter_mut().zip([
            update.unicast_withdrawals().count(),
            update.flowspec_withdraw.len(),
            update.evpn_withdraw.len(),
            update.bgpls_withdraw.len(),
            update.vpn_withdraw.len(),
            update.labeled_withdraw.len(),
        ]) {
            *total += count;
        }
        assert!(update.announce.is_empty() && update.vpn_announce.is_empty());
    }
    initial[0] -= 1; // The unrelated surviving source is never withdrawn.
    assert_eq!(withdrawn, initial);
    let group = manager.grouped_member_of(peer).unwrap();
    assert_eq!(manager.group_ribs[&group].table.len(), 1);
    assert!(manager.replacement_readiness.is_none() && manager.readiness_rx.is_some());
    assert!(matches!(
        ordinary.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    let query = manager.query_rx.try_recv().unwrap();
    manager.handle_update(query);
    assert_eq!(ordinary.await.unwrap(), 1);
    assert!(
        matches!(manager.rx.try_recv().unwrap(), RibUpdate::PeerDown { peer: queued, .. } if queued == peer)
    );
    // Keep the old-path observations until every wire/count/fence check above
    // has completed. Forced entry into the later detached owner is too late.
    for (stage, reply) in interior {
        assert_eq!(
            reply,
            Ok(Ok(if recompute { 20 } else { 21 })),
            "{stage} must service the completed canonical count inside the source teardown"
        );
    }
    if let Some(response) = second_prefix {
        assert_eq!(
            response.await.unwrap(),
            Ok(19),
            "the next completed prefix publishes the next count"
        );
    }
    assert_eq!(
        manager
            .replacement_readiness_receipts
            .iter()
            .map(|r| r.kind)
            .collect::<Vec<_>>(),
        // The detached owners: Adj-RIB-Out retirement, then the group leave.
        [
            super::super::ReadinessOwnerKind::PeerTeardown,
            super::super::ReadinessOwnerKind::Replacement,
            super::super::ReadinessOwnerKind::Ingest,
        ],
        "changing-count teardown ends before detached retirement begins"
    );
    assert_eq!(
        histogram_sample_counts_by_label(
            &manager.metrics,
            "bgp_rib_readiness_query_wait_seconds",
            "seam"
        )["peer_teardown"],
        if recompute { 2 } else { 7 }
    );
}

#[test]
fn source_peer_down_preserves_nested_owner_kind_identity_and_age() {
    use super::super::ReadinessOwnerKind;
    use crate::update::RibReadinessError;
    for (kind, expected) in [
        (
            ReadinessOwnerKind::PolicyTransition,
            RibReadinessError::PolicyTransitionStalled,
        ),
        (
            ReadinessOwnerKind::Replacement,
            RibReadinessError::WorkStalled,
        ),
        (ReadinessOwnerKind::Ingest, RibReadinessError::IngestStalled),
        (
            ReadinessOwnerKind::SelectionRelease,
            RibReadinessError::SelectionReleaseStalled,
        ),
        (
            ReadinessOwnerKind::PeerTeardown,
            RibReadinessError::PeerTeardownStalled,
        ),
    ] {
        let (ingress_tx, rx) = mpsc::channel(8);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        manager.flush_poll_budget = Duration::ZERO;
        let source = Ipv4Addr::new(192, 0, 2, 37);
        register_deferred_test_peer(&mut manager, &ingress_tx, peer_v4(source), 0);
        manager.replacement_readiness_receipts.clear();
        for index in 1..=2 {
            announce_family_route(&mut manager, source, Safi::MplsVpn, index);
        }
        assert_eq!(manager.loc_rib.vpn_len(), 2);
        assert_eq!(manager.loc_rib.len(), 0);
        let (tx, rx) = mpsc::channel(8);
        manager.readiness_rx = Some(rx);
        let response = Arc::new(Mutex::new(
            None::<oneshot::Receiver<Result<usize, RibReadinessError>>>,
        ));
        let observed = Arc::new(Mutex::new(None));
        manager.replacement_readiness_test_hook = Some(Arc::new({
            let response = Arc::clone(&response);
            let observed = Arc::clone(&observed);
            move |stage| {
                if stage != "peer_down_collect_vpn" {
                    return;
                }
                let mut response = response.lock().unwrap();
                if let Some(reply) = response.as_mut() {
                    *observed.lock().unwrap() = Some(reply.try_recv());
                } else {
                    *response = Some(queue_replacement_readiness(&tx));
                }
            }
        }));
        super::super::with_executor_handoff(|| {
            assert!(manager.begin_readiness_owner_kind(Duration::from_secs(31), kind));
            let original = manager.replacement_readiness.clone().unwrap();
            let started = original.state.lock().unwrap().started;
            manager.handle_update(RibUpdate::PeerDown {
                peer: peer_v4(source),
                session_id: 0,
            });
            assert!(Arc::ptr_eq(
                &original,
                manager.replacement_readiness.as_ref().unwrap()
            ));
            let state = original.state.lock().unwrap();
            assert_eq!((state.kind, state.started, state.count), (kind, started, 0));
            drop(state);
            assert_eq!(manager.loc_rib.vpn_len(), 0);
            assert!(!manager.ribs.contains_key(&peer_v4(source)));
            assert_eq!(*observed.lock().unwrap(), Some(Ok(Err(expected))));
            assert!(
                manager
                    .replacement_readiness_receipts
                    .iter()
                    .all(|receipt| receipt.kind == kind)
            );
            drop(original);
            manager.finish_readiness_owner(true);
        });
        assert!(manager.replacement_readiness.is_none() && manager.readiness_rx.is_some());
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "the actual peer-down control keeps admission, detached retirement progress, readiness fences and terminal ownership assertions in one ordered scenario"
)]
async fn peer_retirement_readiness(kind: PeerRetirement, outer_age: Option<Duration>) {
    let (tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(
        rx,
        dummy_query_rx(),
        None,
        Some(Ipv4Addr::new(192, 0, 2, 254)),
        BgpMetrics::new(),
    );
    // A full channel is one retirement under test: the default row credit,
    // whatever a credit sweep sets.
    manager.outbound_row_credit_override = None;
    manager.flush_poll_budget = Duration::ZERO;
    let peer = PeerId::from_addr(Ipv4Addr::new(10, 223, 4, 1).into());
    let source = Ipv4Addr::new(192, 0, 2, 1);
    let source_peer = peer_v4(source);
    register_test_peer(&mut manager, source_peer, 0);
    let empty_credit = manager.pending_group_admitted.bytes();
    let (outbound_tx, mut output) = mpsc::channel(8);
    let mut registration = super::update_groups_recovery::peer_up(peer, outbound_tx, None);
    if let RibUpdate::PeerUp {
        sendable_families,
        route_reflector_client,
        ..
    } = &mut registration
    {
        sendable_families.extend([(Afi::Ipv4, Safi::MplsVpn), (Afi::L2Vpn, Safi::Evpn)]);
        *route_reflector_client = true;
    }
    manager.handle_update(registration);
    if matches!(kind, PeerRetirement::Regroup) {
        manager.handle_update(RibUpdate::PeerSlowState {
            peer,
            session_id: 0,
            slow: true,
        });
    }

    manager.peer_export_encoders.insert(
        peer,
        super::exportability::MockExactExportEncoder::accepting(1),
    );
    while output.try_recv().map(delivered).is_ok() {}
    let unicast = |n: u8, med| {
        let mut route = make_route(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, n), 32), source);
        AttrSet::edit(&mut route.attributes, |attrs| {
            attrs.push(PathAttribute::Med(med));
        });
        route
    };
    let vpn = matches!(kind, PeerRetirement::Vpn);
    let evpn = matches!(kind, PeerRetirement::PrivateEvpn);
    let expected_keys: HashSet<_> = (0..128)
        .map(|n| {
            if evpn {
                crate::update::ExactExportKey::Evpn(make_evpn_imet(source, u32::from(n)).key())
            } else if vpn {
                crate::update::ExactExportKey::Vpn(
                    make_vpn_rib_route(source, n, 100, u32::from(n)).key(),
                )
            } else {
                crate::update::ExactExportKey::Unicast(unicast(n, u32::from(n)).prefix, 0)
            }
        })
        .collect();
    let received = |peer, announced| RibUpdate::RoutesReceived {
        peer,
        session_id: 0,
        announced,
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    };
    let mut update = received(source_peer, Vec::new());
    if let RibUpdate::RoutesReceived {
        announced,
        evpn_announced,
        ..
    } = &mut update
    {
        if evpn {
            *evpn_announced = (0..128)
                .map(|n| {
                    let mut route = make_evpn_imet(source, n);
                    route.attributes = AttrSet::new(vec![PathAttribute::Med(n)]);
                    route
                })
                .collect();
        } else if !vpn {
            *announced = (0..128).map(|n| unicast(n, u32::from(n))).collect();
        }
    }
    if vpn {
        update = RibUpdate::VpnRoutesReceived {
            peer: source_peer,
            session_id: 0,
            announced: (0..128)
                .map(|n| make_vpn_rib_route(source, n, 100, u32::from(n)))
                .collect(),
            withdrawn: vec![],
        };
    }
    manager.handle_update(update);
    while manager.process_next_route_chunk() {}
    let initial = output.try_recv().map(delivered).unwrap();
    assert_eq!(
        (
            initial.announce.len(),
            initial.vpn_announce.len(),
            initial.evpn_announce.len()
        ),
        if evpn {
            (0, 0, 128)
        } else if vpn {
            (0, 128, 0)
        } else {
            (128, 0, 0)
        }
    );
    assert!(initial.unicast_withdrawals().next().is_none() && initial.vpn_withdraw.is_empty());
    let admitted_keys: HashSet<_> = initial
        .announce
        .iter()
        .map(|route| crate::update::ExactExportKey::Unicast(route.prefix, route.path_id))
        .chain(
            initial
                .vpn_announce
                .iter()
                .map(|route| crate::update::ExactExportKey::Vpn(route.key())),
        )
        .chain(
            initial
                .evpn_announce
                .iter()
                .map(|route| crate::update::ExactExportKey::Evpn(route.key())),
        )
        .collect();
    assert_eq!(admitted_keys, expected_keys);
    drop(initial);
    if evpn {
        assert!(manager.grouped_member_of(peer).is_some());
        assert!(manager.evpn_grouped_member_of(peer).is_none());
        assert_eq!(manager.adj_ribs_out[&peer].evpn_len(), 128);
    }
    if matches!(kind, PeerRetirement::Regroup) {
        assert!(manager.grouped_member_of(peer).is_none());
        assert_eq!(manager.adj_ribs_out[&peer].len(), 128);
        for n in 0..8 {
            manager.handle_update(received(
                source_peer,
                vec![unicast(n, 1_000 + u32::from(n))],
            ));
            while manager.process_next_route_chunk() {}
        }
        assert!(manager.outbound_channel_full(peer));
        manager.handle_update(RibUpdate::PeerSlowState {
            peer,
            session_id: 0,
            slow: false,
        });
        assert!(manager.grouped_member_of(peer).is_some());
        assert_eq!(manager.pending_regroup_baseline[&peer].unicast.len(), 128);
        assert!(manager.dirty_peers.contains(&peer));
        while output.try_recv().map(delivered).is_ok() {}
    }
    let live_attrs = if matches!(kind, PeerRetirement::Attributes) {
        let survivor = Ipv4Addr::new(192, 0, 2, 2);
        register_test_peer(&mut manager, peer_v4(survivor), 0);
        let mut route = make_route(
            Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 1), 32),
            survivor,
        );
        // One set also belongs to a departed route. Retain the exact
        // interned identity while the other 127 sets lose their last owner.
        route.attributes = manager.ribs[&source_peer]
            .iter()
            .next()
            .unwrap()
            .attributes
            .clone();
        manager.handle_update(received(peer_v4(survivor), vec![route]));
        while manager.process_next_route_chunk() {}
        assert_eq!(output.try_recv().map(delivered).unwrap().announce.len(), 1);
        Some(Arc::downgrade(
            &manager.ribs[&peer_v4(survivor)]
                .iter()
                .next()
                .unwrap()
                .attributes,
        ))
    } else {
        None
    };
    let attrs: Vec<_> = match kind {
        PeerRetirement::PrivateEvpn => manager.adj_ribs_out[&peer]
            .iter_evpn()
            .map(|route| Arc::downgrade(&route.attributes))
            .collect(),
        PeerRetirement::Regroup => manager.pending_regroup_baseline[&peer]
            .unicast
            .values()
            .map(|route| Arc::downgrade(&route.attributes))
            .collect(),
        PeerRetirement::Vpn => manager.ribs[&source_peer]
            .iter_vpn()
            .map(|route| Arc::downgrade(&route.attributes))
            .collect(),
        PeerRetirement::Unicast | PeerRetirement::Attributes => manager.ribs[&source_peer]
            .iter()
            .map(|route| Arc::downgrade(&route.attributes))
            .collect(),
    };
    assert_eq!(attrs.len(), 128);
    let retired_attrs = attrs.clone();
    if let Some(live) = &live_attrs {
        assert_eq!(
            retired_attrs
                .iter()
                .filter(|attr| attr.ptr_eq(live))
                .count(),
            1
        );
    }
    let departing = if matches!(kind, PeerRetirement::PrivateEvpn | PeerRetirement::Regroup) {
        peer
    } else {
        source_peer
    };
    let expected_count = if matches!(kind, PeerRetirement::Regroup | PeerRetirement::PrivateEvpn) {
        128
    } else {
        usize::from(live_attrs.is_some())
    };
    let stage = kind.stage();
    let (query_tx, query_rx) = mpsc::channel(8);
    manager.query_rx = query_rx;
    let (readiness_tx, readiness_rx) = mpsc::channel(8);
    manager.readiness_rx = Some(readiness_rx);
    let (entered_tx, mut entered_rx) = mpsc::unbounded_channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let release_rx = Mutex::new(release_rx);
    let counts = Mutex::new(Vec::<usize>::new());
    let progressed = Arc::new(AtomicBool::new(false));
    let after_held = AtomicBool::new(false);
    manager.replacement_readiness_test_hook = Some(Arc::new({
        let progressed = Arc::clone(&progressed);
        move |site| {
            let before = site.strip_suffix("_before") == Some(stage);
            let exit = site.strip_suffix("_after") == Some(stage);
            if before {
                *counts.lock().unwrap() = attrs.iter().map(std::sync::Weak::strong_count).collect();
            }
            let removed = if site == stage {
                let counts = counts.lock().unwrap();
                counts
                    .iter()
                    .zip(&attrs)
                    .map(|(count, attr)| count.saturating_sub(attr.strong_count()))
                    .sum()
            } else {
                0_usize
            };
            let progress = removed == 1 && !progressed.swap(true, Ordering::Relaxed);
            let after = (removed == 2 || exit) && !after_held.swap(true, Ordering::Relaxed);
            if before || progress || after {
                entered_tx
                    .send(if progress {
                        "progress"
                    } else if after && removed == 2 {
                        "after_two"
                    } else if after {
                        "after"
                    } else {
                        site
                    })
                    .unwrap();
                release_rx
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(10))
                    .unwrap();
            }
        }
    }));
    let actor = tokio::spawn(async move {
        let operation = |manager: &mut RibManager| {
            manager.handle_update(RibUpdate::PeerDown {
                peer: departing,
                session_id: 0,
            });
            if matches!(kind, PeerRetirement::Attributes) {
                assert!(
                    manager.source_departure.is_some(),
                    "expected deferred export retirement"
                );
            }
            while manager.source_departure.is_some() {
                manager.advance_source_departure();
            }
        };
        if let Some(age) = outer_age {
            super::super::with_executor_handoff(|| {
                manager.with_replacement_readiness_age(age, |manager| {
                    let owner = manager.replacement_readiness.as_ref().unwrap().clone();
                    let started = owner.state.lock().unwrap().started;
                    operation(manager);
                    assert!(Arc::ptr_eq(
                        manager.replacement_readiness.as_ref().unwrap(),
                        &owner
                    ));
                    assert_eq!(owner.state.lock().unwrap().started, started);
                });
            });
        } else {
            manager.replacement_readiness_receipts.clear();
            operation(&mut manager);
            // Outbound-only teardown involves no policy transition, so each
            // detached retirement takes the ingest owner.
            if departing == peer {
                let owners: Vec<_> = manager
                    .replacement_readiness_receipts
                    .iter()
                    .map(|receipt| receipt.kind)
                    .collect();
                assert!(
                    !owners.is_empty()
                        && owners
                            .iter()
                            .all(|kind| *kind == super::super::ReadinessOwnerKind::Ingest),
                    "{owners:?}"
                );
            }
        }
        manager
    });
    assert_eq!(entered_rx.recv().await.unwrap(), format!("{stage}_before"));
    let mut readiness = queue_replacement_readiness(&readiness_tx);
    let (reply, mut ordinary) = oneshot::channel();
    query_tx
        .try_send(RibUpdate::QueryLocRibCount { reply })
        .unwrap();
    tx.try_send(RibUpdate::PeerDown {
        peer: departing,
        session_id: 0,
    })
    .unwrap();
    release_tx.send(()).unwrap();
    let interior = entered_rx.recv().await.unwrap();
    let interior_reply = readiness.try_recv();
    let mut ordinary_held = matches!(
        ordinary.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    );
    let mut mutation_held = tx.capacity() == 7;
    let mut second = (interior == "progress").then(|| queue_replacement_readiness(&readiness_tx));
    release_tx.send(()).unwrap();
    let (second_reply, second_site) = if let Some(second) = second.as_mut() {
        let site = entered_rx.recv().await.unwrap();
        let reply = second.try_recv();
        ordinary_held &= matches!(
            ordinary.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        );
        mutation_held &= tx.capacity() == 7;
        release_tx.send(()).unwrap();
        (Some(reply), Some(site))
    } else {
        (None, None)
    };
    let mut manager = actor.await.unwrap();
    if departing == source_peer {
        let mut withdrawn_keys = HashSet::new();
        while let Ok(withdrawn) = output.try_recv().map(delivered) {
            assert!(withdrawn.announce.is_empty() && withdrawn.vpn_announce.is_empty());
            assert!(withdrawn.end_of_rib.is_empty() && withdrawn.refresh_markers.is_empty());
            for key in withdrawn
                .unicast_withdrawals()
                .map(|&(prefix, path_id)| crate::update::ExactExportKey::Unicast(prefix, path_id))
                .chain(
                    withdrawn
                        .vpn_withdraw
                        .iter()
                        .cloned()
                        .map(crate::update::ExactExportKey::Vpn),
                )
            {
                assert!(withdrawn_keys.insert(key), "duplicate withdrawal");
            }
        }
        assert_eq!(withdrawn_keys, expected_keys);
        assert!(!manager.ribs.contains_key(&departing));
        assert!(
            retired_attrs
                .iter()
                .filter(|attrs| live_attrs.as_ref().is_none_or(|live| !attrs.ptr_eq(live)))
                .all(|attrs| attrs.strong_count() == 0),
            "the detached source and following GC must release every obsolete attribute"
        );
    } else {
        assert!(output.try_recv().map(delivered).is_err());
        assert_eq!(
            manager.ribs[&source_peer].len() + manager.ribs[&source_peer].evpn_len(),
            128
        );
        assert!(!manager.adj_ribs_out.contains_key(&peer));
        assert!(!manager.pending_regroup_baseline.contains_key(&peer));
        assert!(!manager.dirty_peers.contains(&peer));
        assert!(!manager.pending_group_admitted.contains_record(peer));
    }
    assert_eq!(manager.loc_rib.total_best_routes(), expected_count);
    assert!(manager.pending_group_admitted.is_empty());
    assert_eq!(manager.pending_group_admitted.bytes(), empty_credit);
    if let Some(live) = live_attrs {
        assert!(
            live.strong_count() > 1,
            "live peer attributes survive the same GC predicate"
        );
    }
    assert!(manager.replacement_readiness.is_none());
    assert!(ordinary_held && mutation_held);
    let ordinary_query = manager.query_rx.try_recv().unwrap();
    manager.handle_update(ordinary_query);
    assert_eq!(ordinary.await.unwrap(), expected_count);
    assert!(
        matches!(manager.rx.try_recv().unwrap(), RibUpdate::PeerDown { peer, .. } if peer == departing)
    );
    let expected = if outer_age.is_some_and(|age| age >= Duration::from_secs(30)) {
        Err(crate::update::RibReadinessError::PolicyTransitionStalled)
    } else {
        Ok(expected_count)
    };
    assert_eq!(
        interior_reply,
        Ok(expected),
        "dedicated readiness must finish inside {stage}"
    );
    assert_eq!(
        second_reply,
        Some(Ok(expected)),
        "a probe queued after the first release must complete before the second release's checkpoint"
    );
    assert_eq!(
        second_site,
        Some("after_two"),
        "the second probe must complete while 126 values remain, before the explicit exit fallback"
    );
    assert_eq!(
        interior, "progress",
        "retirement must yield after one value is released, before the remaining 127"
    );
    assert!(progressed.load(Ordering::Relaxed));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vpn_prior_key_retirement_services_readiness() {
    Box::pin(vpn_export_retirement_readiness("group_prior_retirement")).await;
}

#[expect(
    clippy::too_many_lines,
    reason = "the actual VPN replay keeps admitted OLD, retirement holds, query fences and exact recovery assertions together"
)]
async fn vpn_export_retirement_readiness(stage: &'static str) {
    let (tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(
        rx,
        dummy_query_rx(),
        None,
        Some(Ipv4Addr::new(192, 0, 2, 254)),
        BgpMetrics::new(),
    );
    manager.flush_poll_budget = Duration::ZERO;
    let peer = PeerId::from_addr(Ipv4Addr::new(10, 222, 24, 1).into());
    let source = Ipv4Addr::new(192, 0, 2, 1);
    let (outbound_tx, mut outbound) = mpsc::channel(8);
    let mut registration = super::update_groups_recovery::peer_up(peer, outbound_tx, None);
    if let RibUpdate::PeerUp {
        sendable_families,
        route_reflector_client,
        ..
    } = &mut registration
    {
        sendable_families.push((Afi::Ipv4, Safi::MplsVpn));
        *route_reflector_client = true;
    }
    manager.handle_update(registration);
    manager.peer_export_encoders.insert(
        peer,
        super::exportability::MockExactExportEncoder::accepting(1),
    );
    while outbound.try_recv().map(delivered).is_ok() {}

    register_test_peer(&mut manager, peer_v4(source), 0);
    manager.handle_update(RibUpdate::VpnRoutesReceived {
        peer: peer_v4(source),
        session_id: 0,
        announced: (0..128)
            .map(|n| make_vpn_rib_route(source, n, 100, 100))
            .collect(),
        withdrawn: vec![],
    });
    while manager.process_next_route_chunk() {}
    assert_eq!(manager.loc_rib.vpn_len(), 128);
    let initial = outbound.try_recv().map(delivered).unwrap();
    assert_eq!(initial.vpn_announce.len(), 128);
    assert_eq!(initial.vpn_withdraw, []);
    for n in 128..136 {
        manager.handle_update(RibUpdate::VpnRoutesReceived {
            peer: peer_v4(source),
            session_id: 0,
            announced: vec![make_vpn_rib_route(source, n, 100, 100)],
            withdrawn: vec![],
        });
        while manager.process_next_route_chunk() {}
    }
    assert!(manager.outbound_channel_full(peer));
    let withdrawn = make_vpn_rib_route(source, 0, 100, 100).key();
    let empty_credit = manager.pending_group_admitted.bytes();
    manager.handle_update(RibUpdate::VpnRoutesReceived {
        peer: peer_v4(source),
        session_id: 0,
        announced: vec![],
        withdrawn: vec![withdrawn.clone()],
    });
    while manager.process_next_route_chunk() {}
    assert!(manager.dirty_peers.contains(&peer));
    assert_eq!(
        manager.pending_group_admitted.get(&peer).unwrap().len(),
        136
    );
    for n in 128..136 {
        let held = outbound.try_recv().map(delivered).unwrap();
        assert_eq!(
            held.vpn_announce[0].key(),
            make_vpn_rib_route(source, n, 100, 100).key()
        );
    }
    let family = (Afi::Ipv4, Safi::MplsVpn);
    manager.owe_eor(peer, family);
    if stage == "group_prior_retirement" {
        // A durable fallback replaces the copied prior; exercise the copy.
        super::update_groups_recovery::detach_fallback_record(&mut manager, peer);
    }
    let (query_tx, query_rx) = mpsc::channel(8);
    manager.query_rx = query_rx;
    let (readiness_tx, readiness_rx) = mpsc::channel(8);
    manager.readiness_rx = Some(readiness_rx);
    let (entered_tx, mut entered_rx) = mpsc::unbounded_channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let release_rx = Mutex::new(release_rx);
    let visits = Arc::new(AtomicUsize::new(0));
    manager.replacement_readiness_test_hook = Some(Arc::new({
        let visits = Arc::clone(&visits);
        move |site| {
            if site == stage {
                visits.fetch_add(1, Ordering::Relaxed);
            }
            if site.strip_suffix("_before") == Some(stage)
                || site.strip_suffix("_after") == Some(stage)
            {
                entered_tx.send(site).unwrap();
                release_rx
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(10))
                    .unwrap();
            }
        }
    }));
    let actor = tokio::spawn(async move {
        manager.resync_dirty_peers_bounded();
        manager
    });
    let before = tokio::time::timeout(Duration::from_secs(10), entered_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(before, format!("{stage}_before"));
    let mut readiness = queue_replacement_readiness(&readiness_tx);
    let (reply, mut ordinary) = oneshot::channel();
    query_tx
        .try_send(RibUpdate::QueryLocRibCount { reply })
        .unwrap();
    tx.try_send(RibUpdate::PeerDown {
        peer,
        session_id: 0,
    })
    .unwrap();
    release_tx.send(()).unwrap();
    let after = tokio::time::timeout(Duration::from_secs(10), entered_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after, format!("{stage}_after"));
    let interior_reply = readiness.try_recv();
    let ordinary_held = matches!(
        ordinary.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    );
    let mutation_held = tx.capacity() == 7;
    let retirement_visits = visits.load(Ordering::Relaxed);
    release_tx.send(()).unwrap();
    let mut manager = actor.await.unwrap();
    let recovered = outbound.try_recv().map(delivered).unwrap();
    let expected: HashSet<_> = (1..136)
        .map(|n| make_vpn_rib_route(source, n, 100, 100).key())
        .collect();
    assert_eq!(recovered.vpn_announce.len(), 135);
    assert_eq!(
        recovered
            .vpn_announce
            .iter()
            .map(VpnRibRoute::key)
            .collect::<HashSet<_>>(),
        expected
    );
    assert_eq!(recovered.vpn_withdraw, vec![withdrawn]);
    assert_eq!(recovered.end_of_rib, vec![family]);
    assert!(!manager.dirty_peers.contains(&peer));
    assert!(manager.eor_pending(peer).is_empty());
    assert!(manager.pending_group_admitted.is_empty());
    assert_eq!(manager.pending_group_admitted.bytes(), empty_credit);
    assert!(manager.replacement_readiness.is_none());
    assert!(ordinary_held && mutation_held);
    assert!(
        matches!(manager.rx.try_recv().unwrap(), RibUpdate::PeerDown { peer: queued, .. } if queued == peer)
    );
    let query = manager.query_rx.try_recv().unwrap();
    manager.handle_update(query);
    assert_eq!(ordinary.await.unwrap(), 135);
    assert!(
        matches!(interior_reply, Ok(Ok(135))),
        "dedicated readiness must complete inside {stage}: {interior_reply:?}"
    );
    let retired_values = if stage == "exact_probe_retirement" {
        135
    } else {
        136
    };
    assert_eq!(
        retirement_visits,
        retired_values + 2,
        "each value and both retirement boundaries checkpoint"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[expect(
    clippy::too_many_lines,
    reason = "the selection-release regression keeps actual VPN staging, retirement holds and wire/fence assertions together"
)]
async fn vpn_group_stage_retirement_services_readiness() {
    use crate::manager::selection_deferral::{
        SelectionDeferralReleaseReason, SelectionDeferralTransition,
    };

    let family = (Afi::Ipv4, Safi::MplsVpn);
    let source = Ipv4Addr::new(192, 0, 2, 1);
    let peer = PeerId::from_addr(Ipv4Addr::new(10, 223, 4, 1).into());
    let (tx, rx) = mpsc::channel(8);
    let (query_tx, query_rx) = mpsc::channel(8);
    let (readiness_tx, readiness_rx) = mpsc::channel(8);
    let mut manager = RibManager::new(
        rx,
        query_rx,
        None,
        Some(Ipv4Addr::new(192, 0, 2, 254)),
        BgpMetrics::new(),
    )
    .with_readiness_queries(readiness_rx)
    .with_selection_deferral(crate::SelectionDeferralConfig {
        timeout: Duration::from_secs(60),
        waiters: vec![crate::SelectionDeferralWaiterConfig {
            peer: peer_v4(source).into(),
            families: vec![family],
        }],
    });
    super::arm_selection_waiter(&mut manager, peer_v4(source), &[family]);
    manager.flush_poll_budget = Duration::ZERO;
    let (sender, mut output) = mpsc::channel(8);
    let mut registration = super::update_groups_recovery::peer_up(peer, sender, None);
    if let RibUpdate::PeerUp {
        sendable_families,
        route_reflector_client,
        ..
    } = &mut registration
    {
        sendable_families.push(family);
        *route_reflector_client = true;
    }
    manager.handle_update(registration);
    manager.peer_export_encoders.insert(
        peer,
        super::exportability::MockExactExportEncoder::accepting(1),
    );
    while output.try_recv().map(delivered).is_ok() {}
    let empty_credit = manager.pending_group_admitted.bytes();

    register_test_peer(&mut manager, peer_v4(source), 0);
    manager.handle_update(RibUpdate::VpnRoutesReceived {
        peer: peer_v4(source),
        session_id: 0,
        announced: (0..128)
            .map(|n| make_vpn_rib_route(source, n, 100, 100))
            .collect(),
        withdrawn: vec![],
    });
    while manager.process_next_route_chunk() {}
    let never_admitted = make_vpn_rib_route(source, 0, 100, 100).key();

    register_test_peer(&mut manager, peer_v4(source), 0);
    manager.handle_update(RibUpdate::VpnRoutesReceived {
        peer: peer_v4(source),
        session_id: 0,
        announced: vec![],
        withdrawn: vec![never_admitted],
    });
    while manager.process_next_route_chunk() {}
    assert!(manager.selection_deferred(family));
    assert_eq!(manager.loc_rib.vpn_len(), 0);
    assert!(output.try_recv().map(delivered).is_err());
    let gid = manager.vpn_grouped_member_of(peer).unwrap();
    assert_eq!(manager.group_ribs[&gid].table.vpn_len(), 0);
    let (entered_tx, mut entered_rx) = mpsc::unbounded_channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let release_rx = Mutex::new(release_rx);
    let visits = Arc::new(AtomicUsize::new(0));
    manager.replacement_readiness_test_hook = Some(Arc::new({
        let visits = Arc::clone(&visits);
        move |site| {
            if site == "vpn_group_stage_retirement" {
                visits.fetch_add(1, Ordering::Relaxed);
            }
            if matches!(
                site,
                "vpn_group_stage_retirement_before" | "vpn_group_stage_retirement_after"
            ) {
                entered_tx.send(site).unwrap();
                release_rx
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(10))
                    .unwrap();
            }
        }
    }));
    let actor = tokio::spawn(async move {
        manager.apply_selection_deferral_transitions(
            [SelectionDeferralTransition::Release {
                family,
                already_staged: false,
                release_reason: SelectionDeferralReleaseReason::TimerExpired,
            }],
            "controlled VPN release",
        );
        manager
    });
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(10), entered_rx.recv())
            .await
            .unwrap()
            .unwrap(),
        "vpn_group_stage_retirement_before"
    );
    let mut readiness = queue_replacement_readiness(&readiness_tx);
    let (reply, mut ordinary) = oneshot::channel();
    query_tx
        .try_send(RibUpdate::QueryLocRibCount { reply })
        .unwrap();
    tx.try_send(RibUpdate::PeerDown {
        peer,
        session_id: 0,
    })
    .unwrap();
    release_tx.send(()).unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(10), entered_rx.recv())
            .await
            .unwrap()
            .unwrap(),
        "vpn_group_stage_retirement_after"
    );
    let interior_reply = readiness.try_recv();
    let ordinary_held = matches!(
        ordinary.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    );
    let mutation_held = tx.capacity() == 7;
    let retirement_visits = visits.load(Ordering::Relaxed);
    release_tx.send(()).unwrap();
    let mut manager = actor.await.unwrap();
    let update = output.try_recv().map(delivered).unwrap();
    let expected: HashSet<_> = (1..128)
        .map(|n| make_vpn_rib_route(source, n, 100, 100).key())
        .collect();
    assert_eq!(update.vpn_announce.len(), 127);
    assert_eq!(
        update
            .vpn_announce
            .iter()
            .map(VpnRibRoute::key)
            .collect::<HashSet<_>>(),
        expected
    );
    assert_eq!(update.vpn_withdraw, []);
    assert_eq!(update.end_of_rib, []);
    let marker = output.try_recv().map(delivered).unwrap();
    assert_eq!(marker.end_of_rib, vec![family]);
    assert!(marker.vpn_announce.is_empty() && marker.vpn_withdraw.is_empty());
    assert!(output.try_recv().map(delivered).is_err());
    assert_eq!(manager.group_ribs[&gid].table.vpn_len(), 127);
    assert!(!manager.selection_deferred(family));
    assert!(!manager.dirty_peers.contains(&peer));
    assert!(manager.eor_pending(peer).is_empty());
    assert!(manager.pending_group_admitted.is_empty());
    assert_eq!(manager.pending_group_admitted.bytes(), empty_credit);
    assert!(manager.replacement_readiness.is_none());
    assert!(ordinary_held && mutation_held);
    assert!(matches!(
        manager.rx.try_recv().unwrap(),
        RibUpdate::PeerDown { .. }
    ));
    let query = manager.query_rx.try_recv().unwrap();
    manager.handle_update(query);
    assert_eq!(ordinary.await.unwrap(), 127);
    assert!(
        matches!(interior_reply, Ok(Ok(127))),
        "dedicated readiness must complete inside VPN stage retirement: {interior_reply:?}"
    );
    assert!(
        retirement_visits >= 127,
        "every staged route must checkpoint before release"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn evpn_count_refusal_prior_retirement_services_readiness() {
    Box::pin(evpn_refusal_prior_retirement_readiness(None)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn evpn_final_refusal_prior_retirement_services_readiness() {
    use crate::manager::update_groups::recovery_provenance::FinalAdmissionFault;
    for fault in [FinalAdmissionFault::Preflight, FinalAdmissionFault::Apply] {
        Box::pin(evpn_refusal_prior_retirement_readiness(Some(fault))).await;
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "the controlled mixed-family refusal keeps actual OLD, held cleanup, reset fencing and retained-credit cleanup together"
)]
async fn evpn_refusal_prior_retirement_readiness(
    fault: Option<crate::manager::update_groups::recovery_provenance::FinalAdmissionFault>,
) {
    let (mut manager, peer, gid, mut output) = super::evpn_group_storage::fixture();
    manager.flush_poll_budget = Duration::ZERO;
    manager.peer_export_encoders.insert(
        peer,
        super::exportability::MockExactExportEncoder::accepting(1),
    );
    let source = Ipv4Addr::new(192, 0, 2, 10);
    let routes: Vec<_> = (0..128)
        .map(|n| make_route(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, n), 32), source))
        .collect();

    register_test_peer(&mut manager, peer_v4(source), 0);
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: peer_v4(source),
        session_id: 0,
        announced: routes.clone(),
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    while manager.process_next_route_chunk() {}
    let initial = output.try_recv().map(delivered).unwrap();
    assert_eq!(initial.announce.len(), routes.len());
    assert_eq!(
        initial.unicast_withdrawals().copied().collect::<Vec<_>>(),
        []
    );
    assert_eq!(manager.group_ribs[&gid].table.len(), routes.len());
    assert!(!manager.dirty_peers.contains(&peer));
    let empty_credit = manager.pending_group_admitted.bytes();
    assert!(manager.capture_group_admitted_keys(peer));
    let prior: crate::fast_hash::FastSet<_> = manager
        .pending_group_admitted
        .get(&peer)
        .unwrap()
        .iter()
        .collect();
    assert_eq!(prior.len(), 128);
    let proof_credit = manager.pending_group_admitted.bytes();
    let handle = manager.evpn_recovery_handle(peer).unwrap();
    let stage = if let Some(fault) = fault {
        assert!(manager.capture_evpn_recovery_before_projection(peer, std::iter::empty()));
        manager.evpn_recovery.fail_final_admission_for_test(fault);
        "evpn_admission_refusal_prior_retirement"
    } else {
        // A clean, settled owner cannot claim prior EVPN delivery without
        // the current operation's OLD staging metadata. Keep that guard real.
        assert!(manager.evpn_recovery.is_dormant(handle));
        "evpn_count_refusal_prior_retirement"
    };
    let resets = Arc::new(Mutex::new(Vec::new()));
    manager.evpn_recovery_reset = Some(Arc::new({
        let resets = Arc::clone(&resets);
        move |request, reply| {
            resets.lock().unwrap().push((request, reply));
            true
        }
    }));
    let (tx, rx) = mpsc::channel(8);
    manager.rx = rx;
    let (query_tx, query_rx) = mpsc::channel(8);
    manager.query_rx = query_rx;
    let (readiness_tx, readiness_rx) = mpsc::channel(8);
    manager.readiness_rx = Some(readiness_rx);
    let (entered_tx, mut entered_rx) = mpsc::unbounded_channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let release_rx = Mutex::new(release_rx);
    let visits = Arc::new(AtomicUsize::new(0));
    manager.replacement_readiness_test_hook = Some(Arc::new({
        let visits = Arc::clone(&visits);
        move |site| {
            if site == stage {
                visits.fetch_add(1, Ordering::Relaxed);
            }
            if site.strip_suffix("_before") == Some(stage)
                || site.strip_suffix("_after") == Some(stage)
            {
                entered_tx.send(site).unwrap();
                release_rx
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(10))
                    .unwrap();
            }
        }
    }));
    let key = (routes[0].prefix, routes[0].path_id);
    let actor = tokio::spawn(async move {
        let result = super::super::with_executor_handoff(|| {
            manager.with_replacement_readiness(|manager| {
                manager.try_send_and_commit_outbound_update_with_group_prior(
                    peer,
                    OutboundCommitBatch {
                        withdraw: vec![key],
                        evpn_announce: vec![make_evpn_imet(source, 1)].into(),
                        end_of_rib: vec![(Afi::L2Vpn, Safi::Evpn)],
                        ..OutboundCommitBatch::default()
                    },
                    prior,
                    None,
                )
            })
        });
        (manager, result)
    });
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(10), entered_rx.recv())
            .await
            .unwrap()
            .unwrap(),
        format!("{stage}_before")
    );
    let mut readiness = queue_replacement_readiness(&readiness_tx);
    let (reply, mut ordinary) = oneshot::channel();
    query_tx
        .try_send(RibUpdate::QueryLocRibCount { reply })
        .unwrap();
    tx.try_send(RibUpdate::PeerDown {
        peer,
        session_id: 7,
    })
    .unwrap();
    release_tx.send(()).unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(10), entered_rx.recv())
            .await
            .unwrap()
            .unwrap(),
        format!("{stage}_after")
    );
    let interior_reply = readiness.try_recv();
    let ordinary_held = matches!(
        ordinary.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    );
    let mutation_held = tx.capacity() == 7;
    let retirement_visits = visits.load(Ordering::Relaxed);
    release_tx.send(()).unwrap();
    let (mut manager, result) = actor.await.unwrap();
    assert_eq!(
        result,
        Err(
            crate::manager::distribution::OutboundCommitFailure::Refused(
                rustbgpd_telemetry::reason_labels::OutboundCommitRefusal::EvpnRecovery
            )
        )
    );
    assert!(
        output.try_recv().map(delivered).is_err(),
        "no ANN, WD or EoR may escape refusal"
    );
    assert_eq!(manager.group_ribs[&gid].table.len(), routes.len());
    assert_eq!(
        manager.pending_group_admitted.get(&peer).unwrap().len(),
        128
    );
    assert_eq!(manager.pending_group_admitted.bytes(), proof_credit);
    assert!(manager.dirty_peers.contains(&peer));
    assert!(manager.replacement_readiness.is_none());
    assert!(!manager.evpn_recovery.final_admission_fault_pending());
    assert_eq!(
        manager.evpn_recovery.exhaustion(handle).unwrap().cause,
        crate::update::EvpnRecoveryExhaustionCause::AdmissionInvariant
    );
    {
        let requests = resets.lock().unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!((requests[0].0.peer, requests[0].0.session_id), (peer, 7));
        assert!(
            requests[0]
                .0
                .outbound
                .same_channel(&manager.outbound_peers[&peer])
        );
        assert!(!requests[0].1.is_closed());
    }
    assert!(ordinary_held && mutation_held);
    let query = manager.query_rx.try_recv().unwrap();
    manager.handle_update(query);
    assert_eq!(ordinary.await.unwrap(), 128);
    let mutation = manager.rx.try_recv().unwrap();
    assert!(matches!(
        mutation,
        RibUpdate::PeerDown { session_id: 7, .. }
    ));
    manager.handle_update(mutation);
    assert!(manager.pending_group_admitted.is_empty());
    assert_eq!(manager.pending_group_admitted.bytes(), empty_credit);
    assert!(manager.evpn_recovery_handle(peer).is_none());
    assert_eq!(
        manager.evpn_recovery.daemon_usage().retained,
        crate::manager::update_groups::recovery_provenance::EvpnRecoveryProvenance::new()
            .daemon_usage()
            .retained
    );
    assert!(
        matches!(interior_reply, Ok(Ok(128))),
        "dedicated readiness must complete inside {stage}: {interior_reply:?}"
    );
    assert_eq!(
        retirement_visits, 130,
        "all 128 prior keys and both boundaries checkpoint"
    );
}

struct UnicastCleanupFixture {
    manager: RibManager,
    peer: PeerId,
    output: mpsc::Receiver<OutboundRouteUpdate>,
    routes: Vec<Route>,
    encoder: Arc<super::exportability::MockExactExportEncoder>,
}

fn unicast_cleanup_fixture(grouped: bool) -> UnicastCleanupFixture {
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(
        rx,
        dummy_query_rx(),
        None,
        Some(Ipv4Addr::new(192, 0, 2, 254)),
        BgpMetrics::new(),
    );
    manager.test_force_ungrouped = !grouped;
    manager.flush_poll_budget = Duration::ZERO;
    let peer = PeerId::from_addr(Ipv4Addr::new(10, 223, 4, 2).into());
    let source = Ipv4Addr::new(192, 0, 2, 1);
    let (sender, mut output) = mpsc::channel(8);
    let mut registration = super::update_groups_recovery::peer_up(peer, sender, None);
    if let RibUpdate::PeerUp {
        route_reflector_client,
        sendable_families,
        ..
    } = &mut registration
    {
        *route_reflector_client = true;
        sendable_families.push((Afi::Ipv4, Safi::FlowSpec));
    }
    manager.handle_update(registration);
    let encoder = super::exportability::MockExactExportEncoder::accepting(1);
    manager.peer_export_encoders.insert(peer, encoder.clone());
    while output.try_recv().map(delivered).is_ok() {}
    let routes: Vec<_> = (0..128)
        .map(|n| make_route(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, n), 32), source))
        .collect();

    register_test_peer(&mut manager, peer_v4(source), 0);
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: peer_v4(source),
        session_id: 0,
        announced: routes.clone(),
        withdrawn: vec![],
        flowspec_announced: vec![make_flowspec_route(source)],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    while manager.process_next_route_chunk() {}
    let mut delivered = Vec::new();
    let mut flowspec = Vec::new();
    while let Ok(initial) = output.try_recv() {
        assert_eq!(
            initial.unicast_withdrawals().copied().collect::<Vec<_>>(),
            []
        );
        assert_eq!(initial.flowspec_withdraw, []);
        delivered.extend(
            initial
                .announce
                .iter()
                .map(|route| (route.prefix, route.path_id)),
        );
        flowspec.extend(initial.flowspec_announce);
    }
    assert_eq!(delivered.len(), 128);
    assert_eq!(
        delivered.into_iter().collect::<HashSet<_>>(),
        routes
            .iter()
            .map(|route| (route.prefix, route.path_id))
            .collect()
    );
    assert_eq!(flowspec.len(), 1);
    assert_eq!(
        flowspec[0].selection_key(),
        make_flowspec_route(source).selection_key()
    );
    assert_eq!(manager.grouped_member_of(peer).is_some(), grouped);
    assert!(!manager.dirty_peers.contains(&peer));
    assert!(output.try_recv().is_err());
    UnicastCleanupFixture {
        manager,
        peer,
        output,
        routes,
        encoder,
    }
}

struct ExportCleanupHold {
    expected_count: usize,
    readiness:
        Result<Result<usize, crate::update::RibReadinessError>, oneshot::error::TryRecvError>,
    ordinary_held: bool,
    mutation_held: bool,
    visits: usize,
    live_values: usize,
    interior_site: &'static str,
    mutation: Option<RibUpdate>,
}

impl ExportCleanupHold {
    fn assert_serviced(&self, stage: &str) {
        assert!(self.ordinary_held && self.mutation_held);
        assert!(
            matches!(self.readiness, Ok(Ok(n)) if n == self.expected_count),
            "dedicated readiness must complete during {stage}: {:?}",
            self.readiness
        );
        assert_eq!(self.interior_site, stage);
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "the controlled retirement keeps both holds, element progress, actor reap and ordinary-lane fences in one ordered path"
)]
async fn hold_export_cleanup<T: Send + 'static>(
    mut manager: RibManager,
    peer: PeerId,
    stage: &'static str,
    tracked: Vec<std::sync::Weak<AttrSet>>,
    operation: impl FnOnce(&mut RibManager) -> T + Send + 'static,
) -> (RibManager, T, ExportCleanupHold) {
    let session_id = manager.outbound_session_ids[&peer];
    // The unicast fixture also selects a FlowSpec rule; the EVPN refusal
    // fixture stages its EVPN route directly, outside the Loc-RIB.
    let expected_count = 128 + manager.loc_rib.flowspec_len();
    let (tx, rx) = mpsc::channel(8);
    manager.rx = rx;
    let (query_tx, query_rx) = mpsc::channel(8);
    manager.query_rx = query_rx;
    let (readiness_tx, readiness_rx) = mpsc::channel(8);
    manager.readiness_rx = Some(readiness_rx);
    let (entered_tx, mut entered_rx) = mpsc::unbounded_channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let release_rx = Mutex::new(release_rx);
    let visits = Arc::new(AtomicUsize::new(0));
    let phase = AtomicUsize::new(0);
    manager.replacement_readiness_test_hook = Some(Arc::new({
        let visits = Arc::clone(&visits);
        move |site| {
            let count = if site == stage {
                visits.fetch_add(1, Ordering::Relaxed) + 1
            } else {
                0
            };
            let entry = site.strip_suffix("_before") == Some(stage);
            let exit = site.strip_suffix("_after") == Some(stage);
            let hold = if entry {
                phase
                    .compare_exchange(0, 1, Ordering::Relaxed, Ordering::Relaxed)
                    .is_ok()
            } else {
                (count == 2 || exit)
                    && phase
                        .compare_exchange(1, 2, Ordering::Relaxed, Ordering::Relaxed)
                        .is_ok()
            };
            if hold {
                entered_tx.send(site).unwrap();
                release_rx
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(10))
                    .unwrap();
            }
        }
    }));
    let actor = tokio::spawn(async move {
        let result = super::super::with_executor_handoff(|| {
            manager.with_replacement_readiness_age(Duration::from_secs(5), |manager| {
                let owner = manager.replacement_readiness.as_ref().unwrap().clone();
                let started = owner.state.lock().unwrap().started;
                let result = operation(manager);
                assert!(Arc::ptr_eq(
                    manager.replacement_readiness.as_ref().unwrap(),
                    &owner
                ));
                assert_eq!(owner.state.lock().unwrap().started, started);
                result
            })
        });
        (manager, result)
    });
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(10), entered_rx.recv())
            .await
            .unwrap()
            .unwrap(),
        format!("{stage}_before")
    );
    let mut readiness = queue_replacement_readiness(&readiness_tx);
    let (reply, mut ordinary) = oneshot::channel();
    query_tx
        .try_send(RibUpdate::QueryLocRibCount { reply })
        .unwrap();
    tx.try_send(RibUpdate::PeerDown { peer, session_id })
        .unwrap();
    release_tx.send(()).unwrap();
    let interior_site = tokio::time::timeout(Duration::from_secs(10), entered_rx.recv())
        .await
        .unwrap()
        .unwrap();
    let mut held = ExportCleanupHold {
        expected_count,
        readiness: readiness.try_recv(),
        ordinary_held: matches!(
            ordinary.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ),
        mutation_held: tx.capacity() == 7,
        visits: visits.load(Ordering::Relaxed),
        live_values: tracked
            .iter()
            .filter(|value| value.upgrade().is_some())
            .count(),
        interior_site,
        mutation: None,
    };
    release_tx.send(()).unwrap();
    let (mut manager, result) = actor.await.unwrap();
    assert!(manager.replacement_readiness.is_none());
    let query = manager.query_rx.try_recv().unwrap();
    manager.handle_update(query);
    assert_eq!(ordinary.await.unwrap(), expected_count);
    let mutation = manager.rx.try_recv().unwrap();
    assert!(matches!(mutation, RibUpdate::PeerDown { .. }));
    held.mutation = Some(mutation);
    (manager, result, held)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admitted_prior_retain_services_readiness() {
    use crate::update::ExactExportKey;
    let UnicastCleanupFixture {
        mut manager,
        peer,
        mut output,
        routes,
        encoder,
    } = unicast_cleanup_fixture(true);
    let empty_credit = manager.pending_group_admitted.bytes();
    manager.mark_outbound_dirty(peer);
    assert_eq!(
        manager.pending_group_admitted.get(&peer).unwrap().len(),
        128
    );
    // A durable fallback replaces the copied prior; exercise the copy.
    super::update_groups_recovery::detach_fallback_record(&mut manager, peer);
    let flowspec = make_flowspec_route(Ipv4Addr::new(192, 0, 2, 1)).selection_key();
    encoder.set_profile(
        2,
        [
            ExactExportKey::Unicast(routes[0].prefix, 0),
            ExactExportKey::FlowSpec(flowspec.clone()),
        ],
    );
    let (manager, _, held) = Box::pin(hold_export_cleanup(
        manager,
        peer,
        "admitted_prior_retain",
        vec![],
        RibManager::resync_dirty_peers_bounded,
    ))
    .await;
    let recovered = output.try_recv().map(delivered).unwrap();
    assert_eq!(recovered.announce.len(), 127);
    assert_eq!(
        recovered.unicast_withdrawals().copied().collect::<Vec<_>>(),
        vec![(routes[0].prefix, 0)]
    );
    assert_eq!(recovered.flowspec_withdraw, vec![flowspec]);
    assert!(recovered.flowspec_announce.is_empty());
    assert_eq!(recovered.end_of_rib, []);
    assert!(output.try_recv().map(delivered).is_err());
    assert!(!manager.dirty_peers.contains(&peer));
    assert!(manager.pending_group_admitted.is_empty());
    assert_eq!(manager.pending_group_admitted.bytes(), empty_credit);
    assert_eq!(manager.grouped_advertised_count(peer), Some(127));
    held.assert_serviced("admitted_prior_retain");
    assert_eq!(held.visits, 2);
}

fn isolated_cleanup_routes(
    routes: &[Route],
    otc: bool,
) -> (Arc<Vec<Route>>, Vec<std::sync::Weak<AttrSet>>) {
    let mut tracked = Vec::new();
    let routes = routes
        .iter()
        .cloned()
        .map(|mut route| {
            let mut attrs = route.attributes.to_vec();
            if otc {
                attrs.push(PathAttribute::OnlyToCustomer(65_001));
            }
            route.attributes = AttrSet::new(attrs);
            tracked.push(Arc::downgrade(&route.attributes));
            route
        })
        .collect();
    (Arc::new(routes), tracked)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn common_candidate_retirement_services_readiness() {
    use crate::update::ExactExportKey;
    for otc in [false, true] {
        let UnicastCleanupFixture {
            mut manager,
            peer,
            mut output,
            routes,
            encoder,
        } = unicast_cleanup_fixture(false);
        if otc {
            manager
                .peer_local_roles
                .insert(peer, Some(rustbgpd_wire::BgpRole::Customer));
        } else {
            encoder.set_profile(
                2,
                routes
                    .iter()
                    .map(|route| ExactExportKey::Unicast(route.prefix, 0)),
            );
        }
        let empty_credit = manager.pending_group_admitted.bytes();
        let (announce, tracked) = isolated_cleanup_routes(&routes, otc);
        let (manager, result, held) = Box::pin(hold_export_cleanup(
            manager,
            peer,
            "common_candidate_retirement",
            tracked,
            move |manager| {
                manager.try_send_and_commit_outbound_update(
                    peer,
                    OutboundCommitBatch::with_unicast(announce, vec![None; 128].into()),
                )
            },
        ))
        .await;
        assert_eq!(result, Ok(()));
        let recovered = output.try_recv().map(delivered).unwrap();
        assert!(recovered.announce.is_empty());
        assert_eq!(
            recovered
                .unicast_withdrawals()
                .copied()
                .collect::<HashSet<_>>(),
            routes.iter().map(|route| (route.prefix, 0)).collect()
        );
        assert_eq!(recovered.unicast_withdrawals().count(), 128);
        assert_eq!(recovered.end_of_rib, []);
        assert!(output.try_recv().map(delivered).is_err());
        assert_eq!(manager.adj_ribs_out[&peer].len(), 0);
        assert!(manager.pending_group_admitted.is_empty());
        assert_eq!(manager.pending_group_admitted.bytes(), empty_credit);
        held.assert_serviced("common_candidate_retirement");
        assert_eq!(held.visits, 2);
        assert_eq!(
            held.live_values, 127,
            "readiness must precede retirement of the remaining 127 actual route values"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn capacity_filtered_candidate_retirement_services_readiness() {
    let UnicastCleanupFixture {
        mut manager,
        peer,
        mut output,
        mut routes,
        ..
    } = unicast_cleanup_fixture(false);
    manager
        .outbound_prefix_limits
        .entry(peer)
        .or_default()
        .family_mut(Afi::Ipv4)
        .unwrap()
        .limit = std::num::NonZeroU32::new(128);
    let empty_credit = manager.pending_group_admitted.bytes();
    for (n, route) in routes.iter_mut().enumerate() {
        route.prefix = Prefix::V4(Ipv4Prefix::new(
            Ipv4Addr::new(203, 0, 114, u8::try_from(n).unwrap()),
            32,
        ));
    }
    let (announce, tracked) = isolated_cleanup_routes(&routes, false);
    let (manager, result, held) = Box::pin(hold_export_cleanup(
        manager,
        peer,
        "common_candidate_retirement",
        tracked,
        move |manager| {
            manager.try_send_and_commit_outbound_update(
                peer,
                OutboundCommitBatch {
                    end_of_rib: vec![(Afi::Ipv4, Safi::Unicast)],
                    ..OutboundCommitBatch::with_unicast(announce, vec![None; 128].into())
                },
            )
        },
    ))
    .await;
    assert_eq!(result, Ok(()));
    let update = output.try_recv().map(delivered).unwrap();
    assert!(update.announce.is_empty());
    assert_eq!(
        update.unicast_withdrawals().copied().collect::<Vec<_>>(),
        []
    );
    assert_eq!(update.end_of_rib, vec![(Afi::Ipv4, Safi::Unicast)]);
    assert!(output.try_recv().map(delivered).is_err());
    assert_eq!(manager.adj_ribs_out[&peer].len(), 128);
    assert!(
        routes
            .iter()
            .all(|route| manager.adj_ribs_out[&peer].get(&route.prefix, 0).is_none())
    );
    let limits = &manager.outbound_prefix_limits[&peer];
    assert!(limits.family(Afi::Ipv4).unwrap().blocking);
    assert_eq!(limits.grouped_len(Afi::Ipv4), 0);
    assert!(manager.pending_group_admitted.is_empty());
    assert_eq!(manager.pending_group_admitted.bytes(), empty_credit);
    assert_eq!(
        held.live_values, 127,
        "the original Arc must survive prefix-limit filtering and retire its first value before the interior hold"
    );
    held.assert_serviced("common_candidate_retirement");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn batch_announce_retirement_services_readiness() {
    let UnicastCleanupFixture {
        mut manager,
        peer,
        mut output,
        routes,
        ..
    } = unicast_cleanup_fixture(false);
    manager.peer_export_encoders.remove(&peer).unwrap();
    let empty_credit = manager.pending_group_admitted.bytes();
    let (announce, tracked) = isolated_cleanup_routes(&routes, false);
    let (manager, result, held) = Box::pin(hold_export_cleanup(
        manager,
        peer,
        "batch_announce_retirement",
        tracked,
        move |manager| {
            manager.try_send_and_commit_outbound_update(
                peer,
                OutboundCommitBatch::with_unicast(announce, vec![None; 128].into()),
            )
        },
    ))
    .await;
    assert_eq!(
        result,
        Err(
            crate::manager::distribution::OutboundCommitFailure::Refused(
                rustbgpd_telemetry::reason_labels::OutboundCommitRefusal::MissingEncoder
            )
        )
    );
    assert!(output.try_recv().map(delivered).is_err());
    assert_eq!(manager.adj_ribs_out[&peer].len(), 128);
    assert_eq!(manager.pending_group_admitted.bytes(), empty_credit);
    held.assert_serviced("batch_announce_retirement");
    assert_eq!(held.visits, 2);
    assert_eq!(
        held.live_values, 127,
        "last-owning batch retirement must service readiness before dropping the entire route Vec"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn evpn_count_candidate_retirement_services_readiness() {
    Box::pin(evpn_refused_arc_retirement(None, false)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn evpn_count_filtered_retirement_services_readiness() {
    Box::pin(evpn_refused_arc_retirement(None, true)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn evpn_final_candidate_retirement_services_readiness() {
    use crate::manager::update_groups::recovery_provenance::FinalAdmissionFault;
    for fault in [FinalAdmissionFault::Preflight, FinalAdmissionFault::Apply] {
        Box::pin(evpn_refused_arc_retirement(Some(fault), false)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn evpn_final_filtered_retirement_services_readiness() {
    use crate::manager::update_groups::recovery_provenance::FinalAdmissionFault;
    for fault in [FinalAdmissionFault::Preflight, FinalAdmissionFault::Apply] {
        Box::pin(evpn_refused_arc_retirement(Some(fault), true)).await;
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "the real mixed-family refusal keeps actual OLD delivery, both Arc inventories, reset fencing and final teardown together"
)]
async fn evpn_refused_arc_retirement(
    fault: Option<crate::manager::update_groups::recovery_provenance::FinalAdmissionFault>,
    filtered: bool,
) {
    use crate::update::ExactExportKey;
    let (mut manager, peer, gid, mut output) = super::evpn_group_storage::fixture();
    manager.flush_poll_budget = Duration::ZERO;
    let source = Ipv4Addr::new(192, 0, 2, 10);
    let routes: Vec<_> = (0..128)
        .map(|n| make_route(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, n), 32), source))
        .collect();
    let encoder = super::exportability::MockExactExportEncoder::accepting(1);
    manager.peer_export_encoders.insert(peer, encoder.clone());

    register_test_peer(&mut manager, peer_v4(source), 0);
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: peer_v4(source),
        session_id: 0,
        announced: routes.clone(),
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    while manager.process_next_route_chunk() {}
    let initial = output.try_recv().map(delivered).unwrap();
    assert_eq!(initial.announce.len(), 128);
    assert_eq!(
        initial.unicast_withdrawals().copied().collect::<Vec<_>>(),
        []
    );
    assert!(!manager.dirty_peers.contains(&peer));
    let empty_credit = manager.pending_group_admitted.bytes();
    assert!(manager.capture_group_admitted_keys(peer));
    let prior = manager
        .pending_group_admitted
        .get(&peer)
        .unwrap()
        .iter()
        .collect();
    let proof_credit = manager.pending_group_admitted.bytes();
    let handle = manager.evpn_recovery_handle(peer).unwrap();
    if let Some(fault) = fault {
        assert!(manager.capture_evpn_recovery_before_projection(peer, std::iter::empty()));
        manager.evpn_recovery.fail_final_admission_for_test(fault);
    } else {
        assert!(manager.evpn_recovery.is_dormant(handle));
    }
    encoder.set_profile(2, [ExactExportKey::Unicast(routes[0].prefix, 0)]);
    let resets = Arc::new(Mutex::new(Vec::new()));
    manager.evpn_recovery_reset = Some(Arc::new({
        let resets = Arc::clone(&resets);
        move |request, reply| {
            resets.lock().unwrap().push((request, reply));
            true
        }
    }));
    let stage = match (fault.is_some(), filtered) {
        (false, false) => "evpn_count_candidate_retirement",
        (false, true) => "evpn_count_filtered_retirement",
        (true, false) => "evpn_admission_candidate_retirement",
        (true, true) => "evpn_admission_filtered_retirement",
    };
    let (announce, tracked) = isolated_cleanup_routes(&routes, false);
    let (mut manager, result, mut held) = Box::pin(hold_export_cleanup(
        manager,
        peer,
        stage,
        tracked,
        move |manager| {
            manager.try_send_and_commit_outbound_update_with_group_prior(
                peer,
                OutboundCommitBatch {
                    evpn_announce: vec![make_evpn_imet(source, 1)].into(),
                    end_of_rib: vec![(Afi::L2Vpn, Safi::Evpn)],
                    ..OutboundCommitBatch::with_unicast(announce, vec![None; 128].into())
                },
                prior,
                None,
            )
        },
    ))
    .await;
    assert_eq!(
        result,
        Err(
            crate::manager::distribution::OutboundCommitFailure::Refused(
                rustbgpd_telemetry::reason_labels::OutboundCommitRefusal::EvpnRecovery
            )
        )
    );
    assert!(
        output.try_recv().map(delivered).is_err(),
        "no ANN, WD or EoR may escape refusal"
    );
    assert_eq!(manager.group_ribs[&gid].table.len(), 128);
    assert_eq!(
        manager.pending_group_admitted.get(&peer).unwrap().len(),
        128
    );
    assert_eq!(manager.pending_group_admitted.bytes(), proof_credit);
    assert!(manager.dirty_peers.contains(&peer));
    assert!(!manager.evpn_recovery.final_admission_fault_pending());
    assert_eq!(
        manager.evpn_recovery.exhaustion(handle).unwrap().cause,
        crate::update::EvpnRecoveryExhaustionCause::AdmissionInvariant
    );
    {
        let requests = resets.lock().unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!((requests[0].0.peer, requests[0].0.session_id), (peer, 7));
        assert!(
            requests[0]
                .0
                .outbound
                .same_channel(&manager.outbound_peers[&peer])
        );
        assert!(!requests[0].1.is_closed());
    }
    manager.handle_update(held.mutation.take().unwrap());
    assert!(manager.pending_group_admitted.is_empty());
    assert_eq!(manager.pending_group_admitted.bytes(), empty_credit);
    assert!(manager.evpn_recovery_handle(peer).is_none());
    assert_eq!(
        manager.evpn_recovery.daemon_usage().retained,
        crate::manager::update_groups::recovery_provenance::EvpnRecoveryProvenance::new()
            .daemon_usage()
            .retained
    );
    held.assert_serviced(stage);
    assert_eq!(held.visits, 2);
    if !filtered {
        assert_eq!(
            held.live_values, 127,
            "the original last-owning inventory must retire one actual value before the interior hold"
        );
    }
}

#[test]
fn detached_admission_ledger_preserves_live_unrelated_initial_proof() {
    use crate::update::RibSummaryQuery;

    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    manager.flush_poll_budget = Duration::ZERO;
    let [mover, retained, closing] = [1, 2, 3].map(|n| peer_v4(Ipv4Addr::new(192, 0, 2, n)));
    let _mover_rx =
        register_direct_peer_with_policy(&mut manager, mover, Some(peer_context_chain()));
    let _retained_rx = register_direct_peer(&mut manager, retained);
    let closing_rx = register_direct_peer(&mut manager, closing);
    manager.peer_export_encoders.insert(
        mover,
        super::exportability::MockExactExportEncoder::accepting(1),
    );
    assert!(manager.grouped_member_of(mover).is_none());
    assert!(manager.grouped_member_of(retained).is_some());
    assert!(manager.grouped_member_of(closing).is_some());
    let sessions = manager.live_sessions.get_mut(&retained).unwrap();
    sessions.last_mut().unwrap().selection_initial_pending = true;
    assert!(manager.retain_initial_group_admitted(retained));
    let without_proof = manager.neighbor_rib_snapshot(retained);
    assert!(without_proof.outbound_resync.advertised_count_pending);
    manager
        .pending_group_admitted
        .insert_empty(retained)
        .unwrap();
    manager.pending_group_admitted.insert_empty(mover).unwrap();
    let expected = manager.neighbor_rib_snapshot(retained);
    assert!(!expected.outbound_resync.advertised_count_pending);
    let before_close = manager.neighbor_rib_snapshot(closing);
    assert!(!before_close.outbound_resync.advertised_count_pending);

    let (tx, rx) = mpsc::channel(1);
    manager.summary_rx = Some(rx);
    let (reply, response) = oneshot::channel::<crate::NeighborRibSnapshotResponse>();
    let response = Mutex::new(response);
    let injected = Mutex::new(Some((closing_rx, reply)));
    let visits = Arc::new(AtomicUsize::new(0));
    let reserved = Arc::new(AtomicUsize::new(0));
    manager.replacement_readiness_test_hook = Some(Arc::new({
        let visits = Arc::clone(&visits);
        let reserved = Arc::clone(&reserved);
        move |stage| match stage {
            "summary_proof_record" => {
                visits.fetch_add(1, Ordering::Relaxed);
            }
            "reserved_admission_proof" => {
                let before = reserved.fetch_add(1, Ordering::Relaxed);
                if let Some((receiver, reply)) = injected.lock().unwrap().take() {
                    drop(receiver);
                    tx.try_send(RibSummaryQuery::NeighborRibSnapshots {
                        peers: vec![retained, closing],
                        comparison: None,
                        include_retained: crate::RetainedRows::None,
                        reply,
                    })
                    .unwrap();
                } else if before == 1 {
                    let rows = response
                        .lock()
                        .unwrap()
                        .try_recv()
                        .expect("served inside the reserved-ledger cut")
                        .snapshots;
                    assert_eq!(rows[0], expected);
                    assert!(rows[1].outbound_resync.advertised_count_pending);
                }
            }
            _ => {}
        }
    }));
    manager.with_scoped_replacement_summary_reads(
        "apply",
        crate::manager::replacement_summaries::ReplacementSummaryScope {
            peers: HashSet::from([mover]),
            ..Default::default()
        },
        |manager| {
            let route = make_route(
                Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 9), 32),
                Ipv4Addr::new(198, 51, 100, 7),
            );
            let batch =
                OutboundCommitBatch::with_unicast(Arc::new(vec![route]), Arc::new(vec![None]));
            manager
                .try_send_and_commit_outbound_update(mover, batch)
                .unwrap();
            assert!(reserved.load(Ordering::Relaxed) >= 2);
        },
    );
    assert_eq!(
        visits.load(Ordering::Relaxed),
        2,
        "reserve and commit share one proof membership snapshot"
    );
}

#[test]
fn batch_retirement_preserves_another_route_vector_owner() {
    let UnicastCleanupFixture {
        mut manager,
        peer,
        mut output,
        routes,
        ..
    } = unicast_cleanup_fixture(false);
    manager.peer_export_encoders.remove(&peer).unwrap();
    let (announce, tracked) = isolated_cleanup_routes(&routes, false);
    let retained = Arc::clone(&announce);
    let result = manager.try_send_and_commit_outbound_update(
        peer,
        OutboundCommitBatch::with_unicast(announce, vec![None; 128].into()),
    );
    assert!(result.is_err());
    assert!(output.try_recv().map(delivered).is_err());
    assert_eq!(retained.len(), 128);
    assert!(retained.iter().zip(&routes).all(|(left, right)| left.prefix == right.prefix && left.attributes == right.attributes));
    assert!(tracked.iter().all(|value| value.upgrade().is_some()));
    drop(retained);
    assert!(tracked.iter().all(|value| value.upgrade().is_none()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ingest_private_dirty_replay_services_interior_readiness() {
    Box::pin(ingest_dirty_replay_readiness(true)).await;
}

#[expect(
    clippy::too_many_lines,
    reason = "the actual ingest regression retains dirty OLD, held probes, lane fences and exact recovery assertions together"
)]
async fn ingest_dirty_replay_readiness(ungrouped: bool) {
    let (mut manager, stuck, live, mut outbound, mut live_outbound) =
        full_channel_manager(ungrouped);
    let dirty_since = manager.dirty_since[&stuck];
    let empty_credit =
        super::super::update_groups::admitted_recovery::AdmittedRecovery::new().bytes();
    if !ungrouped {
        assert_eq!(manager.pending_group_admitted.get(&stuck).unwrap().len(), 7);
    }
    assert!(manager.replacement_readiness.is_none());
    for _ in 0..FULL_CHANNEL_CAPACITY {
        outbound.try_recv().map(delivered).unwrap();
    }
    let family = (Afi::Ipv4, Safi::Unicast);
    manager.owe_eor(stuck, family);
    let (tx, rx) = mpsc::channel(8);
    manager.rx = rx;
    let (query_tx, query_rx) = mpsc::channel(8);
    manager.query_rx = query_rx;
    let (readiness_tx, readiness_rx) = mpsc::channel(8);
    manager.readiness_rx = Some(readiness_rx);
    let (entered_tx, mut entered_rx) = mpsc::unbounded_channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    manager.peer_export_encoders.insert(
        stuck,
        Arc::new(HeldDirtyResyncEncoder(Arc::new(DirtyResyncProbeHold {
            calls: AtomicUsize::new(0),
            entered: entered_tx,
            release: Mutex::new(release_rx),
        }))),
    );
    // No timer or cold-capture wrapper owns this path: an admitted source
    // UPDATE finishes its real chunk and distribution window while dirty.
    let actor = tokio::spawn(async move {
        let update = manager.rx.recv().await.unwrap();
        manager.handle_update(update);
        while manager.process_next_route_chunk() {}
        manager
    });
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: PeerId::from_addr(FULL_CHANNEL_SOURCE.into()),
        announced: (20..if ungrouped { 22 } else { 21 })
            .map(|third| {
                crate::test_support::make_route(
                    Ipv4Prefix::new(Ipv4Addr::new(198, 51, third, 0), 24),
                    FULL_CHANNEL_SOURCE,
                )
            })
            .collect(),
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(10), entered_rx.recv())
            .await
            .unwrap(),
        Some(0)
    );
    let mut readiness = queue_replacement_readiness(&readiness_tx);
    let (reply, mut ordinary) = oneshot::channel();
    query_tx
        .try_send(RibUpdate::QueryLocRibCount { reply })
        .unwrap();
    tx.try_send(RibUpdate::PeerDown {
        peer: live,
        session_id: 0,
    })
    .unwrap();
    release_tx.send(()).unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(10), entered_rx.recv())
            .await
            .unwrap(),
        Some(1)
    );
    let interior_reply = readiness.try_recv();
    let ordinary_held = matches!(
        ordinary.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    );
    let mutation_held = tx.capacity() == 7;
    release_tx.send(()).unwrap();
    let mut manager = actor.await.unwrap();
    let recovered = outbound.try_recv().map(delivered).unwrap();
    let announced: HashSet<_> = recovered
        .announce
        .iter()
        .map(|route| route.prefix)
        .collect();
    let expected: HashSet<_> = if ungrouped {
        vec![20, 21]
    } else {
        vec![1, 2, 10, 11, 12, 13, 20]
    }
    .into_iter()
    .map(full_channel_prefix)
    .collect();
    assert_eq!(announced, expected);
    assert_eq!(
        recovered.unicast_withdrawals().copied().collect::<Vec<_>>(),
        vec![(full_channel_prefix(0), 0)]
    );
    assert_eq!(recovered.end_of_rib, vec![family]);
    assert!(manager.eor_pending(stuck).is_empty());
    assert!(!manager.dirty_peers.contains(&stuck));
    assert_eq!(manager.dirty_since[&stuck], dirty_since);
    assert!(manager.pending_group_admitted.is_empty());
    assert_eq!(manager.pending_group_admitted.bytes(), empty_credit);
    assert!(manager.replacement_readiness.is_none());
    let count = if ungrouped { 8 } else { 7 };
    assert_eq!(manager.loc_rib.len(), count);
    let update = manager.query_rx.try_recv().unwrap();
    manager.handle_update(update);
    assert_eq!(ordinary.await.unwrap(), count);
    assert!(
        matches!(manager.rx.try_recv().unwrap(), RibUpdate::PeerDown { peer, .. } if peer == live)
    );
    assert!(live_outbound.try_recv().map(delivered).is_ok());
    assert!(
        ordinary_held,
        "ordinary reads stay queued inside full replay"
    );
    assert!(mutation_held, "mutations stay queued inside full replay");
    assert!(
        matches!(interior_reply, Ok(Ok(reply)) if reply == count),
        "dedicated readiness must complete between actual ingest replay probes: {interior_reply:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn replay_readiness_keeps_independent_member_ages() {
    Box::pin(replay_readiness_member_ages(
        &[20, 20],
        ReplayReadinessOwner::Fresh,
    ))
    .await;
}

#[tokio::test(start_paused = true)]
async fn replay_readiness_rejects_one_stalled_member() {
    Box::pin(replay_readiness_member_ages(
        &[31],
        ReplayReadinessOwner::Fresh,
    ))
    .await;
}

#[tokio::test(start_paused = true)]
async fn replay_readiness_preserves_nested_replacement_owner() {
    Box::pin(replay_readiness_member_ages(
        &[0],
        ReplayReadinessOwner::Replacement,
    ))
    .await;
}

#[tokio::test(start_paused = true)]
async fn replay_readiness_preserves_nested_selection_owner() {
    Box::pin(replay_readiness_member_ages(
        &[0],
        ReplayReadinessOwner::Selection,
    ))
    .await;
}

#[tokio::test(start_paused = true)]
async fn replay_readiness_inherits_pending_transition_age_without_owner() {
    Box::pin(replay_readiness_member_ages(
        &[0],
        ReplayReadinessOwner::Pending,
    ))
    .await;
}

#[derive(Clone, Copy)]
enum ReplayReadinessOwner {
    Fresh,
    Replacement,
    Selection,
    Pending,
}

#[expect(
    clippy::too_many_lines,
    reason = "the paused-time replay control keeps actual OLD, member holds, inherited owners and settlement in one ordered transaction"
)]
async fn replay_readiness_member_ages(ages: &[u64], owner: ReplayReadinessOwner) {
    let (mut manager, peers, mut outbound) = direct_clean_transition_manager(3, 4, None);
    let empty_credit = manager.pending_group_admitted.bytes();
    let held: Vec<_> = peers[..ages.len()]
        .iter()
        .flat_map(|peer| {
            (0..8).map(|_| {
                manager.outbound_peers[&*peer]
                    .clone()
                    .try_reserve_owned()
                    .unwrap()
            })
        })
        .collect();
    full_channel_pass(&mut manager, &[], &[0]);
    assert_eq!(manager.loc_rib.len(), 3);
    assert_eq!(manager.dirty_peers.len(), ages.len());
    let dirty_since = manager.dirty_since.clone();
    for &peer in &peers[..ages.len()] {
        assert_eq!(manager.pending_group_admitted.get(&peer).unwrap().len(), 4);
    }
    drop(held);
    for rx in &mut outbound {
        while rx.try_recv().map(delivered).is_ok() {}
    }
    manager.replacement_readiness_receipts.clear();
    if matches!(owner, ReplayReadinessOwner::Pending) {
        manager.pending_clean_policy_transition = Some(
            super::distribution::PendingCleanPolicyTransition::new(Vec::new(), None),
        );
        tokio::time::advance(Duration::from_secs(31)).await;
    }
    let mut entered = Vec::new();
    let mut releases = Vec::new();
    for &peer in &peers[..ages.len()] {
        manager.owe_eor(peer, (Afi::Ipv4, Safi::Unicast));
        let (entered_tx, entered_rx) = mpsc::unbounded_channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        manager.peer_export_encoders.insert(
            peer,
            Arc::new(HeldDirtyResyncEncoder(Arc::new(DirtyResyncProbeHold {
                calls: AtomicUsize::new(0),
                entered: entered_tx,
                release: Mutex::new(release_rx),
            }))),
        );
        entered.push(entered_rx);
        releases.push(release_tx);
    }
    let (tx, rx) = mpsc::channel(8);
    manager.rx = rx;
    let (query_tx, query_rx) = mpsc::channel(8);
    manager.query_rx = query_rx;
    let (readiness_tx, readiness_rx) = mpsc::channel(8);
    manager.readiness_rx = Some(readiness_rx);
    let runtime = tokio::runtime::Handle::current();
    let actor = tokio::task::spawn_blocking(move || {
        runtime.block_on(async move {
            let replay = |manager: &mut RibManager| {
                manager.distribute_resync_request();
            };
            if matches!(
                owner,
                ReplayReadinessOwner::Replacement | ReplayReadinessOwner::Selection
            ) {
                manager.with_readiness_owner(
                    Duration::from_secs(31),
                    matches!(owner, ReplayReadinessOwner::Selection),
                    |manager| {
                        let original = manager.replacement_readiness.clone().unwrap();
                        let started = original.state.lock().unwrap().started;
                        replay(manager);
                        assert!(Arc::ptr_eq(
                            &original,
                            manager.replacement_readiness.as_ref().unwrap()
                        ));
                        assert_eq!(original.state.lock().unwrap().started, started);
                    },
                );
            } else {
                assert!(manager.replacement_readiness.is_none());
                replay(&mut manager);
            }
            manager
        })
    });
    let mut replies = Vec::new();
    let mut general = Vec::new();
    let mut visited = HashSet::new();
    for _ in ages {
        let (member, call) = next_dirty_resync_hold(&mut entered).await;
        assert_eq!(call, 0);
        assert!(visited.insert(member));
        tokio::time::advance(Duration::from_secs(ages[member])).await;
        let mut readiness = queue_replacement_readiness(&readiness_tx);
        let (reply, mut ordinary) = oneshot::channel();
        query_tx
            .try_send(RibUpdate::QueryLocRibCount { reply })
            .unwrap();
        tx.try_send(RibUpdate::PeerDown {
            peer: peers[2],
            session_id: 0,
        })
        .unwrap();
        let capacity = tx.capacity();
        releases[member].send(()).unwrap();
        assert_eq!(entered[member].recv().await, Some(1));
        replies.push((member, readiness.try_recv()));
        assert!(matches!(
            ordinary.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        assert_eq!(tx.capacity(), capacity);
        general.push(ordinary);
        releases[member].send(()).unwrap();
    }
    let mut manager = actor.await.unwrap();
    for rx in &mut outbound[..ages.len()] {
        let update = rx.try_recv().map(delivered).unwrap();
        assert_eq!(update.announce.len(), 3);
        assert_eq!(
            update.unicast_withdrawals().copied().collect::<Vec<_>>(),
            vec![(full_channel_prefix(0), 0)]
        );
        assert_eq!(update.end_of_rib, ipv4_sendable());
    }
    assert!(manager.dirty_peers.is_empty());
    assert_eq!(manager.dirty_since, dirty_since);
    assert!(manager.pending_group_admitted.is_empty());
    assert_eq!(manager.pending_group_admitted.bytes(), empty_credit);
    assert!(manager.replacement_readiness.is_none());
    assert!(manager.readiness_rx.is_some());
    assert!(manager.eor.is_empty());
    for response in general {
        let update = manager.query_rx.try_recv().unwrap();
        manager.handle_update(update);
        assert_eq!(response.await.unwrap(), 3);
    }
    for (member, response) in replies {
        let expected = match owner {
            ReplayReadinessOwner::Selection => {
                Err(crate::update::RibReadinessError::SelectionReleaseStalled)
            }
            ReplayReadinessOwner::Replacement | ReplayReadinessOwner::Pending => {
                Err(crate::update::RibReadinessError::PolicyTransitionStalled)
            }
            ReplayReadinessOwner::Fresh if ages[member] >= 30 => {
                Err(crate::update::RibReadinessError::WorkStalled)
            }
            ReplayReadinessOwner::Fresh => Ok(3),
        };
        assert_eq!(response, Ok(expected));
    }
}

#[test]
fn replay_readiness_restores_empty_and_force_scopes_without_wrapping_clean_fanout() {
    let (mut manager, peers, mut outbound) = direct_clean_transition_manager(2, 0, None);
    let (tx, rx) = mpsc::channel(8);
    manager.readiness_rx = Some(rx);
    manager.replacement_readiness_receipts.clear();
    full_channel_pass(&mut manager, &[20, 21], &[]);
    assert!(manager.replacement_readiness_receipts.is_empty());
    // Clean fanout owns no readiness episode: the lane stays with the actor
    // loop and is answered there, not at a replacement fence.
    let mut response = queue_replacement_readiness(&tx);
    let prefixes = HashSet::from([full_channel_prefix(20), full_channel_prefix(21)]);
    manager.distribute_changes(&prefixes, &prefixes);
    assert!(matches!(
        response.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    assert!(manager.replacement_readiness_receipts.is_empty());
    assert!(manager.replacement_readiness.is_none());
    manager.drain_readiness_queries(None);
    assert_eq!(response.try_recv().unwrap(), Ok(2));
    for rx in &mut outbound {
        while rx.try_recv().map(delivered).is_ok() {}
    }
    manager.force_outbound_peers.insert(peers[0]);
    let mut response = queue_replacement_readiness(&tx);
    manager.distribute_resync_request();
    assert_eq!(response.try_recv().unwrap(), Ok(2));
    assert_eq!(outbound[0].try_recv().unwrap().announce.len(), 2);
    assert!(manager.force_outbound_peers.is_empty());
    assert!(manager.replacement_readiness.is_none());
    assert!(manager.readiness_rx.is_some());
    full_channel_pass(&mut manager, &[], &[20, 21]);
    manager.mark_outbound_dirty(peers[0]);
    let mut response = queue_replacement_readiness(&tx);
    manager.distribute_resync_request();
    assert_eq!(response.try_recv().unwrap(), Ok(0));
    assert!(manager.dirty_peers.is_empty());
    assert!(manager.pending_group_admitted.is_empty());
    assert!(manager.replacement_readiness.is_none());
    assert!(manager.readiness_rx.is_some());
}

async fn next_dirty_resync_hold(entered: &mut [mpsc::UnboundedReceiver<usize>]) -> (usize, usize) {
    if entered.len() == 1 {
        return (0, entered[0].recv().await.unwrap());
    }
    let (first, second) = entered.split_at_mut(1);
    tokio::select! {
        call = first[0].recv() => (0, call.unwrap()),
        call = second[0].recv() => (1, call.unwrap()),
    }
}

#[tokio::test(start_paused = true)]
async fn dirty_resync_timer_returns_between_slow_member_transactions() {
    Box::pin(dirty_resync_timer_member_ages(&[
        Duration::from_secs(20),
        Duration::from_secs(20),
    ]))
    .await;
}

#[tokio::test(start_paused = true)]
async fn dirty_resync_timer_one_stalled_member_still_fails_closed() {
    Box::pin(dirty_resync_timer_member_ages(&[Duration::from_secs(31)])).await;
}

#[test]
fn dirty_resync_tick_withholds_forced_siblings_with_free_channels() {
    let (mut manager, peers, mut outbound) = direct_clean_transition_manager(3, 1, None);
    for &peer in &peers {
        manager.mark_outbound_dirty(peer);
        manager.force_outbound_peers.insert(peer);
    }
    let original_since = manager.dirty_since.clone();
    assert!(manager.resync_dirty_peers_bounded());
    assert_eq!(
        manager.dirty_peers.len(),
        2,
        "one peer replay completes before the budget check"
    );
    assert_eq!(
        manager.force_outbound_peers.len(),
        2,
        "withheld force flags must survive without bypassing the slice"
    );
    assert_eq!(
        outbound
            .iter_mut()
            .filter_map(|rx| rx.try_recv().map(delivered).ok())
            .count(),
        1
    );
    for peer in &manager.dirty_peers {
        assert_eq!(manager.dirty_since.get(peer), original_since.get(peer));
        assert!(manager.pending_group_admitted.contains_key(peer));
    }
    assert!(manager.resync_dirty_peers_bounded());
    assert!(!manager.resync_dirty_peers_bounded());
    for receiver in &mut outbound {
        while let Ok(update) = receiver.try_recv().map(delivered) {
            assert_eq!(update.announce.len(), 1);
            assert_eq!(
                update.unicast_withdrawals().copied().collect::<Vec<_>>(),
                []
            );
        }
    }
    assert!(manager.dirty_peers.is_empty());
    assert!(manager.force_outbound_peers.is_empty());
    assert!(manager.pending_group_admitted.is_empty());
}

#[test]
fn dirty_resync_tick_preserves_unrelated_force_only_replay() {
    let (mut manager, peers, mut outbound) = direct_clean_transition_manager(2, 1, None);
    manager.mark_outbound_dirty(peers[0]);
    manager.force_outbound_peers.insert(peers[1]);
    assert!(!manager.dirty_peers.contains(&peers[1]));
    assert!(!manager.resync_dirty_peers_bounded());
    for receiver in &mut outbound {
        let update = receiver.try_recv().map(delivered).unwrap();
        assert_eq!(update.announce.len(), 1);
        assert_eq!(
            update.unicast_withdrawals().copied().collect::<Vec<_>>(),
            []
        );
        assert!(receiver.try_recv().map(delivered).is_err());
    }
    assert!(manager.force_outbound_peers.is_empty());
    assert!(manager.dirty_peers.is_empty());
    assert!(manager.pending_group_admitted.is_empty());
}

#[expect(
    clippy::too_many_lines,
    reason = "the actual timer fixture keeps paused member age, held readiness, fenced lanes and exact proof settlement in one ordered path"
)]
async fn dirty_resync_timer_member_ages(ages: &[Duration]) {
    let (mut manager, peers, mut outbound) = direct_clean_transition_manager(3, 3, None);
    let metrics = manager.metrics.clone();
    let empty_credit = manager.pending_group_admitted.bytes();
    let removed = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 0, 0), 24));
    let permits: Vec<_> = peers[..ages.len()]
        .iter()
        .flat_map(|peer| {
            (0..8).map(|_| {
                manager.outbound_peers[&*peer]
                    .clone()
                    .try_reserve_owned()
                    .unwrap()
            })
        })
        .collect();

    register_test_peer(&mut manager, peer_v4(FULL_CHANNEL_SOURCE), 0);
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: peer_v4(FULL_CHANNEL_SOURCE),
        session_id: 0,
        announced: vec![],
        withdrawn: vec![(removed, 0)],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    while manager.process_next_route_chunk() {}
    assert_eq!(manager.loc_rib.len(), 2);
    assert_eq!(manager.dirty_peers.len(), ages.len());
    for peer in &peers[..ages.len()] {
        assert_eq!(manager.pending_group_admitted.get(peer).unwrap().len(), 3);
    }
    drop(permits);
    while outbound[2].try_recv().map(delivered).is_ok() {}
    let mut entered = Vec::new();
    let mut releases = Vec::new();
    for &peer in &peers[..ages.len()] {
        let (entered_tx, entered_rx) = mpsc::unbounded_channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        manager.peer_export_encoders.insert(
            peer,
            Arc::new(HeldDirtyResyncEncoder(Arc::new(DirtyResyncProbeHold {
                calls: AtomicUsize::new(0),
                entered: entered_tx,
                release: Mutex::new(release_rx),
            }))),
        );
        entered.push(entered_rx);
        releases.push(release_tx);
    }
    let (tx, rx) = mpsc::channel(8);
    manager.rx = rx;
    let (query_tx, query_rx) = mpsc::channel(8);
    manager.query_rx = query_rx;
    let (readiness_tx, readiness_rx) = mpsc::channel(8);
    manager.readiness_rx = Some(readiness_rx);
    // Keep the actor on a blocking task while this current-thread runtime
    // advances its paused clock; no real-time sleep or latency assertion.
    let runtime = tokio::runtime::Handle::current();
    let actor = tokio::task::spawn_blocking(move || runtime.block_on(manager.run()));
    let (reply, started) = oneshot::channel();
    query_tx
        .send(RibUpdate::QueryLocRibCount { reply })
        .await
        .unwrap();
    assert_eq!(started.await.unwrap(), 2);
    tokio::time::advance(super::super::DIRTY_RESYNC_INTERVAL).await;
    let mut next = None;
    let mut replies = Vec::new();
    let mut queued_reads = Vec::new();
    let mut visited = HashSet::new();
    for (index, age) in ages.iter().enumerate() {
        let (member, call) = match next.take() {
            Some(entry) => entry,
            None => next_dirty_resync_hold(&mut entered).await,
        };
        assert_eq!(call, 0);
        assert!(visited.insert(member));
        tokio::time::advance(*age).await;
        let mut readiness = queue_replacement_readiness(&readiness_tx);
        let (reply, mut ordinary) = oneshot::channel();
        query_tx
            .send(RibUpdate::QueryLocRibCount { reply })
            .await
            .unwrap();
        tx.send(RibUpdate::PeerDown {
            peer: peers[2],
            session_id: 0,
        })
        .await
        .unwrap();
        let queued_capacity = tx.capacity();
        releases[member].send(()).unwrap();
        assert_eq!(entered[member].recv().await.unwrap(), 1);
        replies.push(readiness.try_recv());
        assert!(matches!(
            ordinary.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        assert_eq!(
            tx.capacity(),
            queued_capacity,
            "mutations stay fenced inside a member replay"
        );
        releases[member].send(()).unwrap();
        let recovered = outbound[member].recv().await.map(delivered).unwrap();
        assert_eq!(recovered.announce.len(), 2);
        assert_eq!(
            recovered.unicast_withdrawals().copied().collect::<Vec<_>>(),
            vec![(removed, 0)]
        );
        if index + 1 == ages.len() {
            queued_reads.push(ordinary);
        } else {
            // The old eight-member transaction enters the next encoder
            // without releasing this query; a real actor return serves it.
            next = tokio::select! {
                response = &mut ordinary => {
                    assert_eq!(response.unwrap(), 2);
                    tokio::time::advance(super::super::DIRTY_RESYNC_BACKLOG_INTERVAL).await;
                    Some(next_dirty_resync_hold(&mut entered).await)
                }
                entry = next_dirty_resync_hold(&mut entered) => {
                    queued_reads.push(ordinary);
                    Some(entry)
                }
            };
        }
    }
    for response in queued_reads {
        assert_eq!(response.await.unwrap(), 2);
    }
    let (reply, health) = oneshot::channel();
    tx.send(RibUpdate::TestQueryOutboundHealth { reply })
        .await
        .unwrap();
    assert_eq!(health.await.unwrap(), (0, 0, 0, 0, 0, 0));
    let gauge = |name| {
        metrics
            .registry()
            .gather()
            .into_iter()
            .find(|family| family.name() == name)
            .unwrap()
            .get_metric()[0]
            .get_gauge()
            .get_value()
    };
    assert_eq!(
        gauge("bgp_update_group_recovery_entries").to_bits(),
        0_f64.to_bits()
    );
    assert_eq!(
        gauge("bgp_update_group_recovery_bytes").to_bits(),
        f64::from(u32::try_from(empty_credit).unwrap()).to_bits()
    );
    drop(tx);
    actor.await.unwrap();
    for (index, response) in replies.into_iter().enumerate() {
        if ages[index] >= super::super::MAX_HEALTHY_POLICY_TRANSITION_AGE {
            assert!(matches!(
                response,
                Ok(Err(crate::update::RibReadinessError::WorkStalled))
            ));
        } else {
            assert!(
                matches!(response, Ok(Ok(2))),
                "a completed prior member must not age the next actor transaction: {response:?}"
            );
        }
    }
}

#[test]
fn dirty_resync_nested_readiness_keeps_owner_age_and_exact_count() {
    let mut fleet = replacement_readiness_fleet(&community_chain(0xFDE8_0001));
    let peer = fleet.members[0];
    let (tx, rx) = mpsc::channel(8);
    fleet.manager.readiness_rx = Some(rx);
    fleet.manager.with_replacement_readiness_age(
        super::super::MAX_HEALTHY_POLICY_TRANSITION_AGE,
        |manager| {
            let original = manager.replacement_readiness.clone().unwrap();
            let mut response = queue_replacement_readiness(&tx);
            manager.mark_outbound_dirty(peer);
            assert_eq!(
                response.try_recv().unwrap(),
                Err(crate::update::RibReadinessError::PolicyTransitionStalled)
            );
            assert!(Arc::ptr_eq(
                &original,
                manager.replacement_readiness.as_ref().unwrap()
            ));
            let mut response = queue_replacement_readiness(&tx);
            manager.resync_dirty_peers_bounded();
            assert!(Arc::ptr_eq(
                &original,
                manager.replacement_readiness.as_ref().unwrap()
            ));
            assert_eq!(
                response.try_recv().unwrap(),
                Err(crate::update::RibReadinessError::PolicyTransitionStalled)
            );
            assert!(manager.replacement_readiness_receipts.is_empty());
        },
    );
    assert_eq!(fleet.manager.replacement_readiness_receipts.len(), 1);
    assert_eq!(fleet.manager.replacement_readiness_receipts[0].count, 4);
    assert_eq!(fleet.manager.replacement_readiness_receipts[0].serviced, 2);
    assert!(fleet.manager.dirty_peers.is_empty());
    assert!(fleet.manager.pending_group_admitted.is_empty());
    assert_eq!(
        fleet.receivers[0]
            .try_recv()
            .map(delivered)
            .unwrap()
            .announce
            .len(),
        4
    );
    assert!(fleet.manager.readiness_rx.is_some());
    assert!(fleet.manager.replacement_readiness.is_none());
}

#[test]
fn initial_export_nested_readiness_keeps_owner_age_and_exact_count() {
    let mut fleet = replacement_readiness_fleet(&community_chain(0xFDE8_0001));
    let (tx, rx) = mpsc::channel(8);
    fleet.manager.readiness_rx = Some(rx);
    fleet.manager.with_replacement_readiness_age(
        super::super::MAX_HEALTHY_POLICY_TRANSITION_AGE,
        |manager| {
            let original = manager.replacement_readiness.clone().unwrap();
            let mut response = queue_replacement_readiness(&tx);
            manager.send_initial_table(fleet.members[0]);
            assert!(Arc::ptr_eq(
                &original,
                manager.replacement_readiness.as_ref().unwrap()
            ));
            assert_eq!(
                response.try_recv().unwrap(),
                Err(crate::update::RibReadinessError::PolicyTransitionStalled)
            );
            assert!(manager.replacement_readiness_receipts.is_empty());
        },
    );
    assert_eq!(fleet.manager.replacement_readiness_receipts.len(), 1);
    assert_eq!(fleet.manager.replacement_readiness_receipts[0].count, 4);
    assert!(fleet.manager.readiness_rx.is_some());
    assert!(fleet.manager.replacement_readiness.is_none());
}

#[test]
fn readiness_wait_records_elapsed_time_at_both_serving_seams() {
    let (_tx, rx) = mpsc::channel(8);
    let metrics = BgpMetrics::new();
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, metrics.clone());
    let (tx, rx) = mpsc::channel(8);
    manager.readiness_rx = Some(rx);
    for fenced in [false, true] {
        let (reply, response) = oneshot::channel();
        tx.try_send(crate::update::RibReadinessQuery::LocRibCount {
            reply,
            enqueued: std::time::Instant::now()
                .checked_sub(Duration::from_millis(250))
                .unwrap(),
        })
        .unwrap();
        // Timed-out callers still contribute when their admitted query is served.
        drop(response);
        if fenced {
            manager.with_replacement_readiness_age(Duration::ZERO, |_| {});
        } else {
            manager.drain_readiness_queries(None);
        }
    }
    let family = metrics
        .registry()
        .gather()
        .into_iter()
        .find(|family| family.name() == "bgp_rib_readiness_query_wait_seconds")
        .unwrap();
    assert_eq!(family.get_metric().len(), 4);
    for metric in family.get_metric() {
        let histogram = metric.get_histogram();
        let seam = metric.get_label()[0].value();
        if matches!(seam, "route_selection" | "peer_teardown") {
            assert_eq!(histogram.get_sample_count(), 0, "no selection release ran");
            continue;
        }
        assert_eq!(histogram.get_sample_count(), 1, "{seam} served one query");
        assert!(histogram.get_sample_sum() >= 0.250);
        assert_eq!(
            histogram
                .get_bucket()
                .iter()
                .find(|bucket| bucket.upper_bound().to_bits() == 0.200_f64.to_bits())
                .unwrap()
                .cumulative_count(),
            0,
            "both seams must observe the queued age, not merely increment a count"
        );
    }
}

#[test]
fn replacement_readiness_nested_rollback_keeps_original_age_and_restores_receiver() {
    let old = community_chain(0xFDE8_0001);
    let next = community_chain(0xFDE8_0002);
    let mut fleet = replacement_readiness_fleet(&old);
    let (tx, rx) = mpsc::channel(8);
    fleet.manager.readiness_rx = Some(rx);
    fleet.manager.with_replacement_readiness_age(
        super::super::MAX_HEALTHY_POLICY_TRANSITION_AGE,
        |manager| {
            let original = manager.replacement_readiness.clone().unwrap();
            let mut response = queue_replacement_readiness(&tx);
            manager.with_replacement_readiness_age(Duration::ZERO, |manager| {
                assert!(Arc::ptr_eq(
                    &original,
                    manager.replacement_readiness.as_ref().unwrap()
                ));
                manager.replacement_checkpoint(true);
                assert_eq!(
                    response.try_recv().unwrap(),
                    Err(crate::update::RibReadinessError::PolicyTransitionStalled)
                );
                manager
                    .restore_export_policy_replacements_synchronously(batch_replacements(
                        &fleet.members,
                        &next,
                    ))
                    .unwrap();
                assert!(manager.replacement_readiness_receipts.is_empty());
                assert!(manager.readiness_rx.is_none());
            });
        },
    );
    assert!(fleet.manager.replacement_readiness.is_none());
    assert!(fleet.manager.readiness_rx.is_some());
    assert_eq!(fleet.manager.replacement_readiness_receipts.len(), 1);
    let receipt = &fleet.manager.replacement_readiness_receipts[0];
    assert_eq!((receipt.count, receipt.serviced), (4, 1));
    assert!(receipt.elapsed >= super::super::MAX_HEALTHY_POLICY_TRANSITION_AGE);
    assert!(receipt.max_gap <= receipt.elapsed);
    let mut response = queue_replacement_readiness(&tx);
    fleet
        .manager
        .with_replacement_readiness_age(Duration::ZERO, |_| {});
    assert_eq!(response.try_recv().unwrap(), Ok(4));
    assert_eq!(fleet.manager.replacement_readiness_receipts.len(), 2);
    let mut response = queue_replacement_readiness(&tx);
    fleet.manager.replacement_checkpoint(true);
    assert!(matches!(
        response.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    fleet.manager.drain_readiness_queries(None);
    assert_eq!(response.try_recv().unwrap(), Ok(4));

    // Load-bearing break: both seams answer this lane, so both must record the
    // enqueue-to-service wait. Instrumenting only one would read as a healthy
    // lane exactly while the other seam was the one holding a probe.
    assert_eq!(
        histogram_sample_counts_by_label(
            &fleet.manager.metrics,
            "bgp_rib_readiness_query_wait_seconds",
            "seam",
        ),
        BTreeMap::from([
            ("actor_loop".to_owned(), 1),
            ("peer_teardown".to_owned(), 0),
            ("policy_transition_fence".to_owned(), 2),
            ("route_selection".to_owned(), 0),
        ])
    );
}

#[test]
fn selection_release_past_bound_reports_its_own_reason_and_seam() {
    let (_tx, rx) = mpsc::channel(8);
    let metrics = BgpMetrics::new();
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, metrics.clone());
    let (tx, rx) = mpsc::channel(8);
    manager.readiness_rx = Some(rx);
    let mut inside_bound = None;
    manager.with_selection_readiness(|manager| {
        let mut response = queue_replacement_readiness(&tx);
        manager.replacement_checkpoint(true);
        inside_bound = Some(response.try_recv().unwrap());
        // Age the release past the shared healthy bound without sleeping; a
        // mass release measured at 700 peers takes longer than the bound.
        manager
            .replacement_readiness
            .as_ref()
            .unwrap()
            .state
            .lock()
            .unwrap()
            .started -= super::super::MAX_HEALTHY_POLICY_TRANSITION_AGE;
        let mut response = queue_replacement_readiness(&tx);
        manager.replacement_checkpoint(true);
        assert_eq!(
            response.try_recv().unwrap(),
            Err(crate::update::RibReadinessError::SelectionReleaseStalled),
            "a long selection release must not be reported as an export-policy transition"
        );
    });
    assert_eq!(inside_bound, Some(Ok(0)));
    assert!(manager.replacement_readiness.is_none());
    assert!(manager.readiness_rx.is_some());
    assert_eq!(
        histogram_sample_counts_by_label(&metrics, "bgp_rib_readiness_query_wait_seconds", "seam"),
        BTreeMap::from([
            ("actor_loop".to_owned(), 0),
            ("peer_teardown".to_owned(), 0),
            ("policy_transition_fence".to_owned(), 0),
            ("route_selection".to_owned(), 2),
        ])
    );
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "the regression checks interior readiness, ordinary-channel isolation, and terminal acknowledgement in each production branch"
)]
fn replacement_readiness_services_production_interiors_before_ack_and_queued_mutation() {
    for (stage, deny_all) in [
        ("shared_inventory", false),
        ("shared_inventory", true),
        ("fallback_baseline", false),
        ("family_commit", false),
        ("outbound_limits", false),
        ("retirement", false),
        ("refresh", false),
    ] {
        let old = if stage == "outbound_limits" {
            PolicyChain::new(vec![Policy {
                entries: vec![],
                default_action: PolicyAction::Deny,
            }])
        } else {
            community_chain(0xFDE8_0001)
        };
        let next = if deny_all {
            PolicyChain::new(vec![Policy {
                entries: vec![],
                default_action: PolicyAction::Deny,
            }])
        } else if matches!(
            stage,
            "fallback_baseline" | "family_commit" | "outbound_limits"
        ) {
            peer_context_chain()
        } else {
            community_chain(0xFDE8_0002)
        };
        let mut fleet = replacement_readiness_fleet(&old);
        if stage == "family_commit" {
            // Establish the pre-existing dirty member before observing the
            // replacement command's single ownership episode.
            fleet.manager.mark_outbound_dirty(fleet.members[3]);
            fleet.manager.replacement_readiness_receipts.clear();
        }
        if stage == "outbound_limits" {
            for &peer in &fleet.members {
                let limits = fleet
                    .manager
                    .outbound_prefix_limits
                    .entry(peer)
                    .or_default();
                for afi in [Afi::Ipv4, Afi::Ipv6] {
                    limits.family_mut(afi).unwrap().limit = std::num::NonZeroU32::new(1);
                }
            }
        }
        let (readiness_tx, readiness_rx) = mpsc::channel(8);
        fleet.manager.readiness_rx = Some(readiness_rx);
        let (query_tx, query_rx) = mpsc::channel(1);
        fleet.manager.query_rx = query_rx;
        let (general_reply, general_response) = oneshot::channel();
        query_tx
            .try_send(RibUpdate::QueryLocRibCount {
                reply: general_reply,
            })
            .unwrap();
        let general_response = Arc::new(Mutex::new(general_response));
        let (mutation_tx, mutation_rx) = mpsc::channel(1);
        fleet.manager.rx = mutation_rx;
        let source = Ipv4Addr::new(192, 0, 2, 54);
        mutation_tx
            .try_send(RibUpdate::RoutesReceived {
                peer: peer_v4(source),
                session_id: 0,
                announced: vec![make_route(
                    Ipv4Prefix::new(Ipv4Addr::new(198, 18, 54, 0), 24),
                    source,
                )],
                withdrawn: vec![],
                flowspec_announced: vec![],
                flowspec_withdrawn: vec![],
                evpn_announced: vec![],
                evpn_withdrawn: vec![],
                validated_with: None,
            })
            .unwrap();
        let (reply, response) = oneshot::channel();
        let response = Arc::new(Mutex::new(response));
        // The forward batch hands residual members to the paced walk, so the
        // per-member interiors run in the paced commands that apply them.
        let residual = matches!(
            stage,
            "fallback_baseline" | "family_commit" | "outbound_limits"
        );
        let (paced_reply, paced_response) = oneshot::channel();
        let paced_response = Arc::new(Mutex::new(paced_response));
        let visits = Arc::new(AtomicUsize::new(0));
        let terminals = Arc::new(AtomicUsize::new(0));
        let pending = Mutex::new(None);
        fleet.manager.replacement_readiness_test_hook = Some(Arc::new({
            let readiness_tx = readiness_tx.clone();
            let general_response = Arc::clone(&general_response);
            let response = Arc::clone(&response);
            let paced_response = Arc::clone(&paced_response);
            let visits = Arc::clone(&visits);
            let terminals = Arc::clone(&terminals);
            move |observed| {
                if observed != stage && observed != "terminal_cleanup" {
                    return;
                }
                let acknowledged = if residual {
                    !matches!(
                        paced_response.lock().unwrap().try_recv(),
                        Err(oneshot::error::TryRecvError::Empty)
                    )
                } else {
                    !matches!(
                        response.lock().unwrap().try_recv(),
                        Err(oneshot::error::TryRecvError::Empty)
                    )
                };
                assert!(!acknowledged, "{stage}: acknowledgement preceded cleanup");
                assert!(
                    matches!(
                        general_response.lock().unwrap().try_recv(),
                        Err(oneshot::error::TryRecvError::Empty)
                    ),
                    "{stage}: ordinary query crossed the replacement fence"
                );
                assert_eq!(mutation_tx.capacity(), 0, "{stage}: mutation was consumed");
                if observed == "terminal_cleanup" {
                    terminals.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                match visits.fetch_add(1, Ordering::Relaxed) {
                    0 => {
                        *pending.lock().unwrap() = Some(queue_replacement_readiness(&readiness_tx));
                    }
                    1 => assert_eq!(
                        pending
                            .lock()
                            .unwrap()
                            .as_mut()
                            .unwrap()
                            .try_recv()
                            .unwrap(),
                        Ok(4),
                        "{stage}: readiness must be serviced before the next interior observation"
                    ),
                    _ => {}
                }
            }
        }));
        if stage == "refresh" {
            fleet
                .manager
                .with_replacement_readiness_age(Duration::ZERO, |manager| {
                    manager.send_route_refresh_response(fleet.members[0], Afi::Ipv4, Safi::Unicast);
                });
            reply.send(Ok(Vec::new())).unwrap();
        } else if residual {
            fleet.manager.paced_elapsed_for_test = Some(Duration::ZERO);
            fleet.manager.paced_recompute_for_test = Some(Duration::ZERO);
            fleet
                .manager
                .handle_update(RibUpdate::ApplyPacedExportPolicies {
                    replacements: batch_replacements(&fleet.members, &next),
                    cost: Some(crate::update::PacedMemberCost::default()),
                    reply: paced_reply,
                });
            drop(reply);
        } else {
            fleet
                .manager
                .handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                    replacements: batch_replacements(&fleet.members, &next),
                    reply,
                });
        }
        let mut commands = 0;
        loop {
            commands += 1;
            assert!(
                visits.load(Ordering::Relaxed) >= 2,
                "{stage}: interior hook was not exercised"
            );
            assert_eq!(
                terminals.load(Ordering::Relaxed),
                commands,
                "{stage}: nested scope finalized early"
            );
            assert!(fleet.manager.replacement_readiness.is_none());
            assert!(fleet.manager.pending_regroup_baseline.is_empty());
            assert!(fleet.manager.dirty_peers.is_empty());
            assert_eq!(fleet.manager.replacement_readiness_receipts.len(), commands);
            assert_eq!(
                fleet.manager.replacement_readiness_receipts[commands - 1].serviced,
                1
            );
            assert_eq!(fleet.manager.loc_rib.len(), 4);
            if !residual {
                assert_eq!(response.lock().unwrap().try_recv().unwrap(), Ok(vec![]));
                break;
            }
            let outcome = paced_response.lock().unwrap().try_recv().unwrap().unwrap();
            assert!(outcome.skipped.is_empty(), "{stage}");
            if stage == "outbound_limits" {
                assert_eq!(outcome.applied, 1);
                assert_eq!(outcome.pending, fleet.members[commands..]);
            } else {
                assert!(outcome.pending.is_empty(), "{stage}");
            }
            if outcome.pending.is_empty() {
                break;
            }
            let (reply, next_response) = oneshot::channel();
            *paced_response.lock().unwrap() = next_response;
            visits.store(0, Ordering::Relaxed);
            fleet
                .manager
                .handle_update(RibUpdate::ApplyPacedExportPolicies {
                    replacements: batch_replacements(&outcome.pending, &next),
                    cost: outcome.cost,
                    reply,
                });
        }
        if stage == "outbound_limits" {
            for peer in &fleet.members {
                let rib_out = &fleet.manager.adj_ribs_out[peer];
                assert_eq!(rib_out.len(), 2);
                for afi in [Afi::Ipv4, Afi::Ipv6] {
                    assert_eq!(
                        rib_out
                            .iter()
                            .filter(|route| prefix_family(&route.prefix).0 == afi)
                            .count(),
                        1
                    );
                    let family = fleet.manager.outbound_prefix_limits[peer]
                        .family(afi)
                        .unwrap();
                    assert_eq!(family.limit.unwrap().get(), 1);
                    assert!(family.blocking);
                }
            }
        }
        fleet.manager.replacement_readiness_test_hook = None;
        for receiver in &mut fleet.receivers {
            while receiver.try_recv().map(delivered).is_ok() {}
        }
        let mutation = fleet.manager.rx.try_recv().unwrap();
        fleet.manager.handle_update(mutation);
        while fleet.manager.process_next_route_chunk() {}
        assert_eq!(fleet.manager.loc_rib.len(), 5);
        let mut readiness = queue_replacement_readiness(&readiness_tx);
        fleet.manager.drain_readiness_queries(None);
        assert_eq!(readiness.try_recv().unwrap(), Ok(5));
        let query = fleet.manager.query_rx.try_recv().unwrap();
        fleet.manager.handle_update(query);
        assert_eq!(general_response.lock().unwrap().try_recv().unwrap(), 5);
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "the terminal matrix keeps branch setup, last-cleanup observation, and receiver restoration together"
)]
fn replacement_readiness_terminal_paths_restore_service_before_ack() {
    for case in [
        "empty",
        "missing",
        "duplicate",
        "rollback_duplicate",
        "precondition",
        "closed_outbound",
        "exact_reject",
    ] {
        let old = community_chain(0xFDE8_0001);
        let next = community_chain(0xFDE8_0002);
        let mut fleet = replacement_readiness_fleet(&old);
        let (readiness_tx, readiness_rx) = mpsc::channel(8);
        fleet.manager.readiness_rx = Some(readiness_rx);
        let mut replacements = batch_replacements(&fleet.members, &next);
        match case {
            "empty" => replacements.clear(),
            "missing" => replacements[0].peer = PeerId::from_addr("192.0.2.254".parse().unwrap()),
            "duplicate" | "rollback_duplicate" => replacements.push(replacements[0].clone()),
            "precondition" => {
                fleet.manager.pending_clean_policy_transition = Some(
                    super::distribution::PendingCleanPolicyTransition::new(Vec::new(), None),
                );
            }
            "closed_outbound" => fleet.receivers[0].close(),
            "exact_reject" => {
                fleet.manager.peer_export_encoders.insert(
                    fleet.members[0],
                    Arc::new(CohortExactEncoder {
                        owner: 1,
                        profile: 54,
                        max_len: 0,
                        generation: AtomicUsize::new(0),
                        advance_generation: false,
                        probes: Arc::clone(&fleet.probes),
                        reuses: Arc::clone(&fleet.reuses),
                    }),
                );
            }
            _ => unreachable!(),
        }
        let (reply, response) = oneshot::channel();
        let response = Arc::new(Mutex::new(response));
        let terminal_readiness = Arc::new(Mutex::new(None));
        fleet.manager.replacement_readiness_test_hook = Some(Arc::new({
            let response = Arc::clone(&response);
            let terminal_readiness = Arc::clone(&terminal_readiness);
            let readiness_tx = readiness_tx.clone();
            move |stage| {
                if stage == "terminal_cleanup" {
                    assert!(
                        matches!(
                            response.lock().unwrap().try_recv(),
                            Err(oneshot::error::TryRecvError::Empty)
                        ),
                        "{case}: acknowledgement preceded terminal cleanup"
                    );
                    let mut pending = terminal_readiness.lock().unwrap();
                    assert!(pending.is_none(), "{case}: nested context finalized twice");
                    *pending = Some(queue_replacement_readiness(&readiness_tx));
                }
            }
        }));
        if case == "rollback_duplicate" {
            let result = fleet
                .manager
                .restore_export_policy_replacements_synchronously(replacements)
                .map(|_| Vec::new());
            reply.send(result).unwrap();
        } else {
            fleet
                .manager
                .handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                    replacements,
                    reply,
                });
        }
        assert_eq!(
            response.lock().unwrap().try_recv().unwrap().is_err(),
            matches!(case, "rollback_duplicate" | "precondition"),
            "{case}"
        );
        assert_eq!(
            terminal_readiness
                .lock()
                .unwrap()
                .as_mut()
                .unwrap()
                .try_recv()
                .unwrap(),
            Ok(4),
            "{case}: terminal request was left behind the restored receiver"
        );
        assert!(fleet.manager.replacement_readiness.is_none(), "{case}");
        assert!(fleet.manager.readiness_rx.is_some(), "{case}");
        assert_eq!(
            fleet.manager.replacement_readiness_receipts.len(),
            1,
            "{case}"
        );
        if case == "closed_outbound" {
            assert_eq!(
                fleet.manager.export_chains[&fleet.members[0]].as_ref(),
                Some(&next),
                "closed outbound emission must not undo the accepted policy replacement"
            );
        }
        if case == "exact_reject" {
            assert!(!fleet.manager.peer_unexportable[&fleet.members[0]].is_empty());
        }
        fleet.manager.replacement_readiness_test_hook = None;
        fleet.manager.pending_clean_policy_transition = None;
        let mut readiness = queue_replacement_readiness(&readiness_tx);
        fleet.manager.drain_readiness_queries(None);
        assert_eq!(readiness.try_recv().unwrap(), Ok(4), "{case}");
    }
}

#[test]
fn replacement_readiness_closed_forward_and_rollback_replies_keep_their_semantics() {
    for case in [
        "forward_closed_before",
        "forward_closed_inside",
        "rollback_closed_before",
    ] {
        let old = community_chain(0xFDE8_0001);
        let next = community_chain(0xFDE8_0002);
        let mut fleet = replacement_readiness_fleet(&old);
        let (readiness_tx, readiness_rx) = mpsc::channel(8);
        fleet.manager.readiness_rx = Some(readiness_rx);
        let (reply, response) = oneshot::channel();
        let response = Arc::new(Mutex::new(Some(response)));
        if case == "forward_closed_before" {
            drop(response.lock().unwrap().take());
        }
        let terminal_readiness = Arc::new(Mutex::new(None));
        let closed_inside = Arc::new(AtomicBool::new(false));
        fleet.manager.replacement_readiness_test_hook = Some(Arc::new({
            let response = Arc::clone(&response);
            let terminal_readiness = Arc::clone(&terminal_readiness);
            let closed_inside = Arc::clone(&closed_inside);
            move |stage| {
                if case == "forward_closed_inside" && stage == "shared_inventory" {
                    drop(response.lock().unwrap().take());
                    closed_inside.store(true, Ordering::Relaxed);
                }
                if stage == "terminal_cleanup" {
                    let mut pending = terminal_readiness.lock().unwrap();
                    assert!(pending.is_none());
                    *pending = Some(queue_replacement_readiness(&readiness_tx));
                }
            }
        }));
        let replacements = batch_replacements(&fleet.members, &next);
        if case == "rollback_closed_before" {
            let (rollback_reply, rollback_response) = oneshot::channel();
            drop(rollback_response);
            fleet
                .manager
                .handle_update(RibUpdate::RestorePeerExportPoliciesAuthoritatively {
                    replacements,
                    reply: rollback_reply,
                });
        } else {
            fleet
                .manager
                .handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                    replacements,
                    reply,
                });
        }
        assert_eq!(
            terminal_readiness
                .lock()
                .unwrap()
                .as_mut()
                .unwrap()
                .try_recv()
                .unwrap(),
            Ok(4),
            "{case}"
        );
        let expected = if case == "forward_closed_before" {
            &old
        } else {
            &next
        };
        for peer in &fleet.members {
            assert_eq!(
                fleet.manager.export_chains[peer].as_ref(),
                Some(expected),
                "{case}"
            );
        }
        if case == "forward_closed_inside" {
            assert!(closed_inside.load(Ordering::Relaxed));
        }
        if case == "forward_closed_before" {
            assert!(
                fleet
                    .receivers
                    .iter_mut()
                    .all(|receiver| receiver.try_recv().map(delivered).is_err())
            );
        }
        assert!(fleet.manager.replacement_readiness.is_none());
        assert!(fleet.manager.readiness_rx.is_some());
        assert_eq!(fleet.manager.replacement_readiness_receipts.len(), 1);
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "the regression supplies two identities per non-unicast family and checks both atomic announce and withdrawal commits"
)]
fn replacement_readiness_services_each_family_commit_without_changing_loc_rib_count() {
    let mut fleet = replacement_readiness_fleet(&community_chain(0xFDE8_0001));
    let peer = PeerId::from_addr("10.54.0.9".parse().unwrap());
    fleet
        .manager
        .handle_update(RibUpdate::SetPeerExportEncoder {
            peer,
            session_id: 0,
            encoder: Arc::new(CohortExactEncoder {
                owner: 9,
                profile: 54,
                max_len: 4_096,
                generation: AtomicUsize::new(0),
                advance_generation: false,
                probes: Arc::clone(&fleet.probes),
                reuses: Arc::clone(&fleet.reuses),
            }),
        });
    let mut outbound = register_direct_peer_with_families(
        &mut fleet.manager,
        peer,
        vec![
            (Afi::Ipv4, Safi::Unicast),
            (Afi::Ipv6, Safi::Unicast),
            (Afi::Ipv4, Safi::FlowSpec),
            (Afi::L2Vpn, Safi::Evpn),
            (Afi::BgpLs, Safi::BgpLs),
            (Afi::Ipv4, Safi::MplsVpn),
            (Afi::Ipv4, Safi::LabeledUnicast),
            (Afi::Ipv4, Safi::RtConstrain),
        ],
    );
    fleet
        .manager
        .replace_peer_export_policy_synchronously(peer, Some(peer_context_chain()))
        .unwrap();
    while outbound.try_recv().map(delivered).is_ok() {}
    assert!(fleet.manager.grouped_member_of(peer).is_none());
    assert!(fleet.manager.vpn_grouped_member_of(peer).is_none());
    // Registration may already advertise the locally originated default RTC
    // route. Neither announcing nor withdrawing these identities may alter it.
    let rib = &fleet.manager.adj_ribs_out[&peer];
    let retained = [
        rib.flowspec_len(),
        rib.evpn_len(),
        rib.bgpls_len(),
        rib.vpn_len(),
        rib.labeled_len(),
        rib.rtc_len(),
    ];
    let (tx, rx) = mpsc::channel(8);
    fleet.manager.readiness_rx = Some(rx);
    for withdraw in [false, true] {
        let source = Ipv4Addr::new(192, 0, 2, 54);
        let mut flowspec: Vec<_> = (1..=2).map(|_| make_flowspec_route(source)).collect();
        flowspec[1].rule.components[0] = rustbgpd_wire::FlowSpecComponent::DestinationPrefix(
            rustbgpd_wire::FlowSpecPrefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 18, 54, 0), 24)),
        );
        let evpn: Vec<_> = (1..=2).map(|index| make_evpn_imet(source, index)).collect();
        let bgpls: Vec<_> = (1..=2)
            .map(|index| make_bgpls_route(source, index, 100))
            .collect();
        let vpn: Vec<_> = (1..=2)
            .map(|index| make_vpn_rib_route(source, index, 100, 100))
            .collect();
        let labeled: Vec<_> = (1..=2)
            .map(|index| make_labeled_rib_route(source, index, 100, 100))
            .collect();
        let rtc: Vec<_> = (1..=2)
            .map(|index| make_rtc_rib_route(source, index, 100))
            .collect();
        let batch = if withdraw {
            OutboundCommitBatch {
                flowspec_withdraw: flowspec.iter().map(FlowSpecRoute::selection_key).collect(),
                evpn_withdraw: evpn.iter().map(EvpnRibRoute::key).collect(),
                bgpls_withdraw: bgpls.iter().map(BgpLsRibRoute::key).collect(),
                vpn_withdraw: vpn.iter().map(VpnRibRoute::key).collect(),
                labeled_withdraw: labeled
                    .iter()
                    .map(crate::route::LabeledRibRoute::key)
                    .collect(),
                rtc_withdraw: rtc.iter().map(crate::route::RtcRibRoute::key).collect(),
                ..OutboundCommitBatch::default()
            }
        } else {
            OutboundCommitBatch {
                flowspec_announce: flowspec,
                evpn_announce: evpn.into(),
                bgpls_announce: bgpls,
                vpn_announce: vpn.into(),
                labeled_announce: labeled,
                rtc_announce: rtc,
                ..OutboundCommitBatch::default()
            }
        };
        let visits = Arc::new(AtomicUsize::new(0));
        let pending = Arc::new(Mutex::new(None::<oneshot::Receiver<_>>));
        fleet.manager.replacement_readiness_test_hook = Some(Arc::new({
            let tx = tx.clone();
            let visits = Arc::clone(&visits);
            let pending = Arc::clone(&pending);
            move |stage| {
                if stage == "family_commit" {
                    let mut pending = pending.lock().unwrap();
                    if let Some(response) = pending.as_mut() {
                        assert_eq!(response.try_recv().unwrap(), Ok(5));
                    }
                    *pending = Some(queue_replacement_readiness(&tx));
                    visits.fetch_add(1, Ordering::Relaxed);
                }
            }
        }));
        fleet
            .manager
            .with_replacement_readiness_age(Duration::ZERO, |manager| {
                assert!(
                    manager
                        .try_send_and_commit_outbound_update(peer, batch)
                        .is_ok()
                );
            });
        assert_eq!(visits.load(Ordering::Relaxed), 12);
        assert_eq!(
            pending
                .lock()
                .unwrap()
                .as_mut()
                .unwrap()
                .try_recv()
                .unwrap(),
            Ok(5)
        );
        let rib = &fleet.manager.adj_ribs_out[&peer];
        assert_eq!(
            [
                rib.flowspec_len(),
                rib.evpn_len(),
                rib.bgpls_len(),
                rib.vpn_len(),
                rib.labeled_len(),
                rib.rtc_len()
            ],
            retained.map(|count| count + if withdraw { 0 } else { 2 })
        );
        assert_eq!(fleet.manager.loc_rib.len(), 4);
        assert_eq!(fleet.manager.loc_rib.rtc_len(), 1);
        assert!(outbound.try_recv().map(delivered).is_ok());
        assert!(
            outbound.try_recv().map(delivered).is_err(),
            "all families must share one outbound envelope"
        );
    }
}

pub(super) fn batch_replacements(
    members: &[PeerId],
    export_policy: &PolicyChain,
) -> Vec<crate::update::PeerExportPolicyReplacement> {
    members
        .iter()
        .map(|&peer| crate::update::PeerExportPolicyReplacement {
            original_registration: None,
            peer,
            export_policy: Some(export_policy.clone()),
        })
        .collect()
}

/// Run a reload that was put back.
pub(super) fn run_held_reload(manager: &mut RibManager) {
    if let Some(command) = manager.take_first_group_deferred_intent() {
        manager.handle_update(command);
    }
}

pub(super) fn finish_paced_replacements(
    manager: &mut RibManager,
    mut pending: Vec<PeerId>,
    policy: &PolicyChain,
) {
    while !pending.is_empty() {
        let outcome = manager
            .apply_paced_export_policies(batch_replacements(&pending, policy), None, false)
            .unwrap();
        assert!(outcome.applied > 0, "paced handback made no progress");
        pending = outcome.pending;
    }
}

fn drain_unicast_announcements(rx: &mut mpsc::Receiver<OutboundRouteUpdate>) -> HashSet<Prefix> {
    let mut announced = HashSet::new();
    while let Ok(update) = rx.try_recv().map(delivered) {
        announced.extend(update.announce.iter().map(|route| route.prefix));
    }
    announced
}

fn drain_unicast_withdrawals(rx: &mut mpsc::Receiver<OutboundRouteUpdate>) -> Vec<(Prefix, u32)> {
    let mut withdrawn = Vec::new();
    while let Ok(update) = rx.try_recv().map(delivered) {
        withdrawn.extend(update.unicast_withdrawals().copied());
    }
    withdrawn
}

/// A batched policy withdrawal must not reach a member whose exact-export
/// encoder refused the route and was therefore never sent it (ADR-0099 §F).
/// The sibling that did receive the route is still withdrawn exactly once.
#[test]
fn batched_policy_withdraw_skips_a_route_the_member_never_received() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let member = peer_v4(Ipv4Addr::new(10, 63, 8, 1));
    let sibling = peer_v4(Ipv4Addr::new(10, 63, 8, 2));
    let withheld = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 7), 32);
    let kept = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 8), 32);
    let withheld_key = ExactExportKey::Unicast(Prefix::V4(withheld), 0);

    let refusing = super::exportability::MockExactExportEncoder::accepting(1);
    refusing.set_profile(2, [withheld_key.clone()]);
    let mut member_rx = register_direct_exact_peer(&mut manager, member, refusing);
    let mut sibling_rx = register_direct_exact_peer(
        &mut manager,
        sibling,
        super::exportability::MockExactExportEncoder::accepting(2),
    );
    assert!(
        manager.grouped_member_of(member).is_some()
            && manager.grouped_member_of(member) == manager.grouped_member_of(sibling),
        "both members must share one group"
    );

    let source = Ipv4Addr::new(192, 0, 2, 8);
    distribute_direct_routes(&mut manager, source, [withheld, kept]);
    assert_eq!(
        drain_unicast_announcements(&mut member_rx),
        HashSet::from([Prefix::V4(kept)]),
        "the refusing member never receives the oversized route"
    );
    assert_eq!(
        drain_unicast_announcements(&mut sibling_rx),
        HashSet::from([Prefix::V4(withheld), Prefix::V4(kept)])
    );
    assert!(
        manager
            .peer_unexportable
            .get(&member)
            .is_some_and(|keys| keys.contains(&withheld_key)),
        "the refusal record backs the wire fact"
    );

    let next = deny_prefixes_chain(&[Prefix::V4(withheld)]);
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
        replacements: batch_replacements(&[member, sibling], &next),
        reply,
    });
    match response.try_recv().expect("authoritative apply replies") {
        Ok(pending) => finish_paced_replacements(&mut manager, pending, &next),
        Err(error) => panic!("authoritative apply failed: {error}"),
    }
    assert_eq!(
        manager
            .policy_transition_stats
            .batched_authoritative_batches,
        1
    );
    assert_eq!(
        manager
            .policy_transition_stats
            .batched_authoritative_fallback_members,
        0,
        "the scenario must exercise the shared batched transition"
    );

    assert_eq!(
        drain_unicast_withdrawals(&mut member_rx),
        vec![],
        "the never-sent route must not be withdrawn from the refusing member"
    );
    assert_eq!(
        drain_unicast_withdrawals(&mut sibling_rx),
        vec![(Prefix::V4(withheld), 0)],
        "the member that received the route is withdrawn exactly once"
    );
    let gid = manager.grouped_member_of(member).expect("still grouped");
    assert!(
        manager.group_ribs[&gid]
            .table
            .get(&Prefix::V4(withheld), 0)
            .is_none(),
        "the route left the shared table"
    );
    assert!(
        manager.group_ribs[&gid]
            .table
            .get(&Prefix::V4(kept), 0)
            .is_some(),
        "the retained route stays advertised"
    );
    assert!(!manager.peer_unexportable.contains_key(&member));
    assert!(manager.clean_policy_transition_peer_ready(member));
}

/// A refusal record only suppresses a withdrawal while the client genuinely
/// never received the route. Once a later change makes the route encodable,
/// the production send clears the record and a subsequent removal withdraws
/// the route from that client like any other.
#[test]
fn batched_policy_withdraw_follows_a_refusal_record_cleared_by_a_later_send() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let member = peer_v4(Ipv4Addr::new(10, 63, 8, 11));
    let sibling = peer_v4(Ipv4Addr::new(10, 63, 8, 12));
    let withheld = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 17), 32);
    let withheld_prefix = Prefix::V4(withheld);
    let withheld_key = ExactExportKey::Unicast(withheld_prefix, 0);

    let refusing = super::exportability::MockExactExportEncoder::accepting(1);
    refusing.set_profile(2, [withheld_key.clone()]);
    let mut member_rx = register_direct_exact_peer(&mut manager, member, refusing.clone());
    let mut sibling_rx = register_direct_exact_peer(
        &mut manager,
        sibling,
        super::exportability::MockExactExportEncoder::accepting(2),
    );
    assert_eq!(
        manager.grouped_member_of(member),
        manager.grouped_member_of(sibling)
    );
    let source = Ipv4Addr::new(192, 0, 2, 18);
    distribute_direct_routes(&mut manager, source, [withheld]);
    assert_eq!(drain_unicast_announcements(&mut member_rx), HashSet::new());
    assert_eq!(
        drain_unicast_announcements(&mut sibling_rx),
        HashSet::from([withheld_prefix])
    );
    assert!(
        manager
            .peer_unexportable
            .get(&member)
            .is_some_and(|keys| keys.contains(&withheld_key))
    );

    // The route becomes encodable (a policy scrub or a changed attribute
    // set) and the production send clears the refusal record.
    refusing.set_profile(3, []);
    register_test_peer(&mut manager, peer_v4(source), 0);
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: peer_v4(source),
        session_id: 0,
        announced: vec![crate::test_support::make_route_with_lp(
            withheld, source, 300,
        )],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    while manager.process_next_route_chunk() {}
    assert_eq!(
        refusal_events(&mut member_rx),
        vec![('a', withheld_prefix)],
        "the now-encodable route reaches the member as an announcement, not a withdrawal"
    );
    assert!(
        !manager
            .peer_unexportable
            .get(&member)
            .is_some_and(|keys| keys.contains(&withheld_key)),
        "a successful send retires the refusal record"
    );
    assert_eq!(
        drain_unicast_announcements(&mut sibling_rx),
        HashSet::from([withheld_prefix]),
        "the sibling receives the changed route as well"
    );

    let next = deny_prefixes_chain(&[withheld_prefix]);
    manager
        .apply_export_policy_replacements_synchronously(batch_replacements(
            &[member, sibling],
            &next,
        ))
        .expect("the batched policy transition commits");
    assert_eq!(
        drain_unicast_withdrawals(&mut member_rx),
        vec![(withheld_prefix, 0)],
        "a route the member did receive is withdrawn"
    );
    assert_eq!(
        drain_unicast_withdrawals(&mut sibling_rx),
        vec![(withheld_prefix, 0)]
    );
}

/// The withdrawal filter still honors the reasons a member never held a
/// route other than an encoder refusal: split horizon for its own route and
/// RFC 7947 control suppression. The allowed route is withdrawn normally.
#[test]
fn batched_policy_withdraw_keeps_split_horizon_and_rs_suppression() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let member = peer_v4(Ipv4Addr::new(10, 63, 8, 21));
    let sibling = peer_v4(Ipv4Addr::new(10, 63, 8, 22));
    let own = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 27), 32);
    let suppressed = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 28), 32);
    let normal = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 29), 32);
    manager.handle_update(RibUpdate::SetPeerRsControl {
        peer: member,
        session_id: 0,
        rs_control_asn: Some(64_512),
    });
    let mut member_rx = register_direct_exact_peer(
        &mut manager,
        member,
        super::exportability::MockExactExportEncoder::accepting(1),
    );
    let mut sibling_rx = register_direct_exact_peer(
        &mut manager,
        sibling,
        super::exportability::MockExactExportEncoder::accepting(2),
    );

    let source = Ipv4Addr::new(192, 0, 2, 28);
    let mut control_route = crate::test_support::make_route(suppressed, source);
    AttrSet::edit(&mut control_route.attributes, |attributes| {
        // RFC 7947 control form `0:<peer ASN>`: announce to none.
        attributes.push(PathAttribute::Communities(vec![65_000]));
    });
    register_test_peer(&mut manager, peer_v4(source), 0);
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: peer_v4(source),
        session_id: 0,
        announced: vec![
            control_route,
            crate::test_support::make_route(normal, source),
        ],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    // The member's own route: never sent back to it (split horizon).
    let IpAddr::V4(member_address) = member.addr() else {
        unreachable!()
    };
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: member,
        session_id: 0,
        announced: vec![crate::test_support::make_route(own, member_address)],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    while manager.process_next_route_chunk() {}
    assert_eq!(
        drain_unicast_announcements(&mut member_rx),
        HashSet::from([Prefix::V4(normal)]),
        "the member never receives its own or the suppressed route"
    );
    assert_eq!(
        drain_unicast_announcements(&mut sibling_rx),
        HashSet::from([Prefix::V4(own), Prefix::V4(suppressed), Prefix::V4(normal)])
    );

    let next = deny_prefixes_chain(&[Prefix::V4(own), Prefix::V4(suppressed), Prefix::V4(normal)]);
    manager
        .apply_export_policy_replacements_synchronously(batch_replacements(
            &[member, sibling],
            &next,
        ))
        .expect("the batched policy transition commits");
    assert_eq!(
        drain_unicast_withdrawals(&mut member_rx),
        vec![(Prefix::V4(normal), 0)],
        "only the route the member actually held is withdrawn"
    );
    let mut sibling_withdrawals = drain_unicast_withdrawals(&mut sibling_rx);
    sibling_withdrawals.sort_unstable();
    assert_eq!(
        sibling_withdrawals,
        vec![
            (Prefix::V4(own), 0),
            (Prefix::V4(suppressed), 0),
            (Prefix::V4(normal), 0)
        ]
    );
}

/// A batched announcement that finally sends a previously refused route
/// clears its refusal before any later batch reads it, so that later
/// removal withdraws the route.
#[test]
fn batched_policy_withdraw_clears_a_refusal_on_a_batched_announce() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let member = peer_v4(Ipv4Addr::new(10, 63, 8, 61));
    let sibling = peer_v4(Ipv4Addr::new(10, 63, 8, 62));
    let withheld = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 67), 32);
    let withheld_prefix = Prefix::V4(withheld);
    let withheld_key = ExactExportKey::Unicast(withheld_prefix, 0);
    let refusing = super::exportability::MockExactExportEncoder::accepting(1);
    refusing.set_profile(2, [withheld_key.clone()]);
    let mut member_rx = register_direct_exact_peer(&mut manager, member, refusing.clone());
    let mut sibling_rx = register_direct_exact_peer(
        &mut manager,
        sibling,
        super::exportability::MockExactExportEncoder::accepting(2),
    );
    let source = Ipv4Addr::new(192, 0, 2, 68);
    distribute_direct_routes(&mut manager, source, [withheld]);
    assert_eq!(drain_unicast_announcements(&mut member_rx), HashSet::new());
    assert_eq!(
        drain_unicast_announcements(&mut sibling_rx),
        HashSet::from([withheld_prefix])
    );
    assert!(
        manager
            .peer_unexportable
            .get(&member)
            .is_some_and(|keys| keys.contains(&withheld_key))
    );

    // A batch that keeps the route but changes its attributes sends it;
    // the batch's reserved-announcement sweep retires the refusal.
    refusing.set_profile(3, []);
    let tagged = community_chain(0xFDE8_0004);
    manager
        .apply_export_policy_replacements_synchronously(batch_replacements(
            &[member, sibling],
            &tagged,
        ))
        .expect("the tagging batch commits");
    assert_eq!(
        drain_unicast_announcements(&mut member_rx),
        HashSet::from([withheld_prefix]),
        "the batch sends the now-encodable route"
    );
    assert!(
        !manager
            .peer_unexportable
            .get(&member)
            .is_some_and(|keys| keys.contains(&withheld_key)),
        "the reserved-announcement sweep cleared the refusal"
    );
    assert_eq!(
        drain_unicast_announcements(&mut sibling_rx),
        HashSet::from([withheld_prefix])
    );

    let next = deny_prefixes_chain(&[withheld_prefix]);
    manager
        .apply_export_policy_replacements_synchronously(batch_replacements(
            &[member, sibling],
            &next,
        ))
        .expect("the denial batch commits");
    assert_eq!(
        drain_unicast_withdrawals(&mut member_rx),
        vec![(withheld_prefix, 0)],
        "the route the batch sent is withdrawn from the same member"
    );
    assert_eq!(
        drain_unicast_withdrawals(&mut sibling_rx),
        vec![(withheld_prefix, 0)]
    );
}

/// A destination built ahead in pages is consumed by the batch, and the
/// shared withdrawal filter still skips the refused route.
#[test]
fn batched_policy_withdraw_uses_a_prebuilt_destination() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let member = peer_v4(Ipv4Addr::new(10, 63, 8, 51));
    let sibling = peer_v4(Ipv4Addr::new(10, 63, 8, 52));
    let withheld = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 57), 32);
    let kept = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 58), 32);
    let withheld_key = ExactExportKey::Unicast(Prefix::V4(withheld), 0);
    let refusing = super::exportability::MockExactExportEncoder::accepting(1);
    refusing.set_profile(2, [withheld_key]);
    let mut member_rx = register_direct_exact_peer(&mut manager, member, refusing);
    let mut sibling_rx = register_direct_exact_peer(
        &mut manager,
        sibling,
        super::exportability::MockExactExportEncoder::accepting(2),
    );
    let source = Ipv4Addr::new(192, 0, 2, 58);
    distribute_direct_routes(&mut manager, source, [withheld, kept]);
    assert_eq!(
        drain_unicast_announcements(&mut member_rx),
        HashSet::from([Prefix::V4(kept)])
    );
    assert_eq!(
        drain_unicast_announcements(&mut sibling_rx),
        HashSet::from([Prefix::V4(withheld), Prefix::V4(kept)])
    );

    let next = deny_prefixes_chain(&[Prefix::V4(withheld)]);
    let (reply, mut prepared) = oneshot::channel();
    manager.begin_destination_prestage(member, Some(&next), reply);
    while manager.pending_destination_prestage.is_some() {
        manager.advance_destination_prestage();
    }
    prepared.try_recv().unwrap().unwrap();
    assert!(
        manager.prepared_destination.is_some(),
        "the paged build completed before the batch"
    );

    manager
        .apply_export_policy_replacements_synchronously(batch_replacements(
            &[member, sibling],
            &next,
        ))
        .expect("the batch consumes the prebuilt destination");
    let receipt = manager
        .authoritative_transition_receipts
        .last()
        .expect("the batch recorded a receipt");
    assert_eq!(
        receipt.destination_adoptions, 1,
        "the prebuilt destination was adopted"
    );
    assert!(!manager.peer_unexportable.contains_key(&member));
    assert_eq!(
        drain_unicast_withdrawals(&mut member_rx),
        vec![],
        "the never-sent route is not withdrawn"
    );
    assert_eq!(
        drain_unicast_withdrawals(&mut sibling_rx),
        vec![(Prefix::V4(withheld), 0)]
    );
}

// --- exact-export refusal and batched withdrawals ---

const REFUSAL_BIG: u32 = 0xFDE8_0002;

/// One client whose encoder refuses a route carrying [`REFUSAL_BIG`] above
/// its message ceiling, with the session shape the transition needs.
fn refusal_client(
    manager: &mut RibManager,
    peer: PeerId,
    max_len: usize,
    pcb: bool,
    chain: Option<PolicyChain>,
    cap: usize,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    manager.handle_update(RibUpdate::SetPeerExportEncoder {
        peer,
        session_id: 0,
        encoder: Arc::new(CohortExactEncoder {
            owner: u64::from(match peer.addr() {
                IpAddr::V4(address) => u32::from(address),
                IpAddr::V6(_) => 0,
            }),
            profile: 77,
            max_len,
            generation: AtomicUsize::new(0),
            advance_generation: false,
            probes: Arc::default(),
            reuses: Arc::default(),
        }),
    });
    let (outbound_tx, rx) = mpsc::channel(cap);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        peer,
        session_id: 0,
        peer_asn: 65_100,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx,
        export_policy: chain,
        sendable_families: ipv4_sendable(),
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: pcb,
        interpret_rfc1997: true,
        add_path_send_families: vec![],
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    });
    rx
}

fn refusal_duo(
    pcb: bool,
    cap: usize,
) -> (
    RibManager,
    [PeerId; 2],
    [mpsc::Receiver<OutboundRouteUpdate>; 2],
) {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peers = [
        peer_v4(Ipv4Addr::new(10, 91, 0, 1)),
        peer_v4(Ipv4Addr::new(10, 91, 0, 2)),
    ];
    let receiver = [
        refusal_client(&mut manager, peers[0], 100, pcb, None, cap),
        refusal_client(&mut manager, peers[1], 4096, pcb, None, cap),
    ];
    (manager, peers, receiver)
}

fn refusal_announce(
    manager: &mut RibManager,
    source: Ipv4Addr,
    prefix: Ipv4Prefix,
    local_pref: u32,
    big: bool,
) {
    register_test_peer(manager, peer_v4(source), 0);
    let mut route = crate::test_support::make_route_with_lp(prefix, source, local_pref);
    if big {
        AttrSet::edit(&mut route.attributes, |attributes| {
            attributes.push(PathAttribute::Communities(vec![REFUSAL_BIG]));
        });
    }
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: peer_v4(source),
        session_id: 0,
        announced: vec![route],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    while manager.process_next_route_chunk() {}
}

fn refusal_events(rx: &mut mpsc::Receiver<OutboundRouteUpdate>) -> Vec<(char, Prefix)> {
    let mut events = Vec::new();
    while let Ok(update) = rx.try_recv().map(delivered) {
        events.extend(update.unicast_withdrawals().map(|key| ('w', key.0)));
        for (index, route) in update.announce.iter().enumerate() {
            if update.announces(index) {
                events.push(('a', route.prefix));
            }
        }
    }
    events
}

/// A per-client-best member's own lane substitution is refused by its
/// encoder, so it was never sent; a batch denying the alternate must not
/// withdraw it from that member. The shared filter alone left this list
/// unchecked.
#[test]
fn batched_policy_withdraw_skips_a_refused_lane_supplement() {
    let (mut manager, peers, mut receivers) = refusal_duo(true, 8);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 2, 0), 24);
    refusal_announce(
        &mut manager,
        Ipv4Addr::new(10, 91, 0, 1),
        prefix,
        200,
        false,
    );
    refusal_announce(&mut manager, Ipv4Addr::new(192, 0, 2, 1), prefix, 100, true);
    assert_eq!(
        refusal_events(&mut receivers[0]),
        vec![],
        "the source never holds the prefix"
    );
    refusal_events(&mut receivers[1]);
    assert!(
        manager.peer_unexportable.contains_key(&peers[0]),
        "the lane substitution was refused"
    );
    let mut statement = deny_statement(prefix);
    statement.match_local_pref_le = Some(101);
    let next = PolicyChain::new(vec![Policy {
        entries: vec![statement],
        default_action: PolicyAction::Permit,
    }]);
    manager
        .apply_export_policy_replacements_synchronously(batch_replacements(&peers, &next))
        .expect("the batch commits");
    assert!(
        manager
            .policy_transition_stats
            .batched_authoritative_batches
            >= 1,
        "the scenario must run the batched transition"
    );
    assert_eq!(
        refusal_events(&mut receivers[0]),
        vec![],
        "a never-sent lane route must not be withdrawn"
    );
    assert!(!manager.peer_unexportable.contains_key(&peers[0]));
    assert!(
        !manager.clean_policy_transition_peer_ready(peers[0]),
        "per-client best independently excludes a clean move"
    );
}

/// A route the client holds is replaced by a version its encoder refuses:
/// the old version must be withdrawn, also when the writer is full, and a
/// following batch that denies the key leaves the client without it.
#[test]
fn batched_policy_withdraw_handles_a_sent_then_refused_route() {
    for full in [false, true] {
        let (mut manager, peers, mut receivers) = refusal_duo(false, 4);
        let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 2, 0), 24);
        let source = Ipv4Addr::new(192, 0, 2, 1);
        refusal_announce(&mut manager, source, prefix, 100, false);
        assert!(
            refusal_events(&mut receivers[0]).contains(&('a', Prefix::V4(prefix))),
            "full={full}: the first version is sent"
        );
        refusal_events(&mut receivers[1]);
        if full {
            let sender = manager.outbound_peers[&peers[0]].clone();
            while sender.try_send(OutboundRouteUpdate::default()).is_ok() {}
        }
        // The route grows past the ceiling; the old version must be
        // withdrawn even though the replacement is refused.
        refusal_announce(&mut manager, source, prefix, 100, true);
        assert_eq!(
            manager.peer_unexportable.contains_key(&peers[0]),
            !full,
            "full={full}: the refused growth leaves a record only when its withdrawal landed"
        );
        let next = deny_prefixes_chain(&[Prefix::V4(prefix)]);
        manager
            .apply_export_policy_replacements_synchronously(batch_replacements(&peers, &next))
            .expect("the batch commits");
        let mut seen = refusal_events(&mut receivers[0]);
        drain_resync_ticks(&mut manager);
        manager.resync_dirty_peers_bounded();
        seen.extend(refusal_events(&mut receivers[0]));
        assert_eq!(
            seen,
            vec![('w', Prefix::V4(prefix))],
            "full={full}: the client must end without the route"
        );
    }
}

/// A refused alternate that a batch later announces as a lane supplement
/// retires its refusal record; a following batch that denies it must then
/// withdraw it from the member.
#[test]
fn batched_policy_withdraw_clears_a_refusal_on_a_supplement_announce() {
    let (mut manager, peers, mut receivers) = refusal_duo(true, 8);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 2, 0), 24);
    refusal_announce(
        &mut manager,
        Ipv4Addr::new(10, 91, 0, 1),
        prefix,
        200,
        false,
    );
    refusal_announce(&mut manager, Ipv4Addr::new(192, 0, 2, 1), prefix, 100, true);
    refusal_events(&mut receivers[0]);
    refusal_events(&mut receivers[1]);
    assert!(manager.peer_unexportable.contains_key(&peers[0]));

    // The batch scrubs the oversized community from the alternate, so the
    // member's lane substitution becomes encodable and is announced.
    let mut scrub = deny_statement(prefix);
    scrub.action = PolicyAction::Permit;
    scrub.modifications.communities_remove.push(REFUSAL_BIG);
    let scrub = PolicyChain::new(vec![Policy {
        entries: vec![scrub],
        default_action: PolicyAction::Permit,
    }]);
    manager
        .apply_export_policy_replacements_synchronously(batch_replacements(&peers, &scrub))
        .expect("the scrub batch commits");
    assert!(
        refusal_events(&mut receivers[0]).contains(&('a', Prefix::V4(prefix))),
        "the batch announced the supplement"
    );
    assert!(
        !manager
            .peer_unexportable
            .get(&peers[0])
            .is_some_and(|keys| { keys.contains(&ExactExportKey::Unicast(Prefix::V4(prefix), 0)) }),
        "the reserved-announcement sweep retires the refusal"
    );

    let mut deny = deny_statement(prefix);
    deny.match_local_pref_le = Some(101);
    let deny = PolicyChain::new(vec![Policy {
        entries: vec![deny],
        default_action: PolicyAction::Permit,
    }]);
    manager
        .apply_export_policy_replacements_synchronously(batch_replacements(&peers, &deny))
        .expect("the deny batch commits");
    assert!(
        refusal_events(&mut receivers[0]).contains(&('w', Prefix::V4(prefix))),
        "a supplement the member received is withdrawn when denied"
    );
}

fn rpol_community_chain(community: u32) -> PolicyChain {
    use rustbgpd_policy::NamedPolicy;
    use rustbgpd_policy::rpol::RpolFile;
    use rustbgpd_policy::sets::SetStore;

    let mut prefixes = vec!["0.0.0.0/0 le 32".to_string()];
    prefixes.extend((0..255).map(|index| format!("10.0.{index}.0/24")));
    let source = format!(
        "prefix-set all {{ {} }}\n\
         policy export {{ term tag {{ if route.prefix in all {{ add community {}:{}; accept }} }} }}",
        prefixes.join(", "),
        community >> 16,
        community & 0xffff
    );
    let compiled = RpolFile::parse(&source)
        .expect("clean rpol")
        .compile_policy("export", &[], &mut SetStore::new())
        .expect("policy exists");
    PolicyChain::from_named(vec![NamedPolicy::from_rpol(
        "export".to_string(),
        Arc::new(compiled),
    )])
}

fn detached_rpol_replacements(
    members: &[PeerId],
    community: u32,
) -> Vec<crate::update::PeerExportPolicyReplacement> {
    let policy = rpol_community_chain(community);
    batch_replacements(members, &policy)
}

#[test]
fn authoritative_replacement_releases_unused_compiled_policy() {
    let a = rpol_community_chain(0xFDE8_0001);
    let old = Arc::downgrade(a.policies[0].rpol.as_ref().unwrap());
    // Startup global and PeerUp collision records are independent policy
    // owners. Install A after registration to isolate registry ownership.
    let mut fleet = batched_pcb_fleet_n(None, 2);
    fleet
        .manager
        .apply_export_policy_replacements_synchronously(batch_replacements(&fleet.members, &a))
        .unwrap();
    for receiver in &mut fleet.receivers {
        while receiver.try_recv().map(delivered).is_ok() {}
    }
    let source = fleet.manager.grouped_member_of(fleet.members[0]).unwrap();
    drop(a);
    assert!(
        old.upgrade().is_some(),
        "the active group must own its policy"
    );

    let b = rpol_community_chain(0xFDE8_0002);
    fleet
        .manager
        .apply_export_policy_replacements_synchronously(batch_replacements(&fleet.members, &b))
        .unwrap();
    for receiver in &mut fleet.receivers {
        while receiver.try_recv().map(delivered).is_ok() {}
    }
    let receipt = fleet
        .manager
        .authoritative_transition_receipts
        .last()
        .unwrap();
    assert_eq!(receipt.outcome, "committed");
    assert_eq!((receipt.dirty_after, receipt.pending_after), (0, 0));
    assert!(!fleet.manager.group_ribs.contains_key(&source));
    assert!(
        old.upgrade().is_none(),
        "replaced compiled policy survived its final live group"
    );
}

#[test]
fn distinct_authoritative_replacements_bound_compiled_policy_ownership() {
    let mut fleet = batched_pcb_fleet_n(None, 2);
    let mut prior = None;
    let mut prior_group = 0;
    for generation in 1..=16 {
        let policy = rpol_community_chain(0xFDE8_0000 + generation);
        let current = Arc::downgrade(policy.policies[0].rpol.as_ref().unwrap());
        fleet
            .manager
            .apply_export_policy_replacements_synchronously(batch_replacements(
                &fleet.members,
                &policy,
            ))
            .unwrap();
        for receiver in &mut fleet.receivers {
            while receiver.try_recv().map(delivered).is_ok() {}
        }
        let group = fleet.manager.grouped_member_of(fleet.members[0]).unwrap();
        assert!(
            group > prior_group,
            "retired IDs must never alias a new policy"
        );
        assert_metric(
            gauge_metric_value(
                &fleet.manager.metrics,
                "bgp_update_group_interned_chains",
                &[],
            ),
            1.0,
            "one current registry payload per generation",
        );
        if let Some(prior) = prior {
            let prior: std::sync::Weak<rustbgpd_policy::ir::CompiledChain> = prior;
            assert!(prior.upgrade().is_none(), "generation {generation}");
        }
        // A fresh, content-equal copy must preserve the active ID.
        fleet
            .manager
            .replace_peer_export_policy_synchronously(
                fleet.members[0],
                Some(rpol_community_chain(0xFDE8_0000 + generation)),
            )
            .unwrap();
        assert_eq!(
            fleet.manager.grouped_member_of(fleet.members[0]),
            Some(group)
        );
        drop(policy);
        assert!(current.upgrade().is_some());
        prior = Some(current);
        prior_group = group;
    }
}

#[test]
fn policy_reclamation_preserves_other_groups_sharing_the_chain() {
    let mut fleet = batched_pcb_fleet_n(None, 2);
    // Distinct staging profiles share the same interned chain content.
    fleet
        .manager
        .peer_is_rr_client
        .insert(fleet.members[0], true);
    fleet.manager.recompute_update_group(fleet.members[0]);
    let a = rpol_community_chain(0xFDE8_0001);
    let old = Arc::downgrade(a.policies[0].rpol.as_ref().unwrap());
    fleet
        .manager
        .apply_export_policy_replacements_synchronously(batch_replacements(&fleet.members, &a))
        .unwrap();
    drop(a);
    for receiver in &mut fleet.receivers {
        while receiver.try_recv().map(delivered).is_ok() {}
    }
    let remaining_group = fleet.manager.grouped_member_of(fleet.members[1]).unwrap();
    assert_ne!(
        fleet.manager.grouped_member_of(fleet.members[0]),
        Some(remaining_group)
    );
    let b = rpol_community_chain(0xFDE8_0002);
    fleet
        .manager
        .replace_peer_export_policy_synchronously(fleet.members[0], Some(b.clone()))
        .unwrap();
    assert!(old.upgrade().is_some(), "another live group still uses A");
    assert_eq!(
        fleet.manager.grouped_member_of(fleet.members[1]),
        Some(remaining_group)
    );
    fleet
        .manager
        .replace_peer_export_policy_synchronously(fleet.members[1], Some(b))
        .unwrap();
    assert!(old.upgrade().is_none(), "the final A group was removed");
}

#[test]
fn authoritative_reclamation_keeps_later_preclassified_destinations() {
    let mut fleet = batched_pcb_fleet_n(None, 4);
    let policies = [
        rpol_community_chain(0xFDE8_0001),
        rpol_community_chain(0xFDE8_0002),
    ];
    for (members, policy) in fleet.members.chunks(2).zip(&policies) {
        fleet
            .manager
            .apply_export_policy_replacements_synchronously(batch_replacements(members, policy))
            .unwrap();
    }
    for receiver in &mut fleet.receivers {
        while receiver.try_recv().map(delivered).is_ok() {}
    }
    let next = [
        rpol_community_chain(0xFDE8_0003),
        rpol_community_chain(0xFDE8_0004),
    ];
    let replacements = fleet
        .members
        .chunks(2)
        .zip(&next)
        .flat_map(|(members, policy)| batch_replacements(members, policy))
        .collect();
    fleet
        .manager
        .apply_export_policy_replacements_synchronously(replacements)
        .unwrap();
    let receipt = fleet
        .manager
        .authoritative_transition_receipts
        .last()
        .unwrap();
    assert_eq!((receipt.shared_cohorts, receipt.shared_members), (2, 4));
    for (index, &peer) in fleet.members.iter().enumerate() {
        let group = fleet.manager.grouped_member_of(peer).unwrap();
        // The first cohort's finalization must not retire the second cohort's
        // prospective chain before its group table has been created.
        fleet.manager.recompute_update_group(peer);
        assert_eq!(fleet.manager.grouped_member_of(peer), Some(group));
        let updates: Vec<_> =
            std::iter::from_fn(|| fleet.receivers[index].try_recv().map(delivered).ok()).collect();
        assert!(updates.iter().any(|update| !update.announce.is_empty()));
        assert!(
            updates
                .iter()
                .flat_map(|update| update.announce.iter())
                .all(|route| {
                    route.attributes.iter().any(|attribute| {
                        matches!(attribute, PathAttribute::Communities(values)
                    if values.contains(&(0xFDE8_0003 + u32::try_from(index / 2).unwrap())))
                    })
                })
        );
        assert!(!updates.is_empty());
    }
    assert_metric(
        gauge_metric_value(
            &fleet.manager.metrics,
            "bgp_update_group_interned_chains",
            &[],
        ),
        2.0,
        "both authoritative destination payloads remain live",
    );
}

/// A grouped member that has answered a plain ROUTE-REFRESH, with nothing
/// left to retry, returned by `direct_clean_transition_manager`.
fn refreshed_grouped_member_manager() -> (
    RibManager,
    Vec<PeerId>,
    Vec<mpsc::Receiver<OutboundRouteUpdate>>,
) {
    let (mut manager, peers, mut receivers) = direct_clean_transition_manager(2, 2, None);
    assert!(manager.clean_policy_transition_peer_ready(peers[0]));
    manager.handle_update(RibUpdate::RouteRefreshRequest {
        queued: Arc::default(),
        peer: peers[0],
        session_id: 0,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    });
    let replayed: usize = std::iter::from_fn(|| receivers[0].try_recv().map(delivered).ok())
        .map(|update| update.announce.len())
        .sum();
    assert_eq!(replayed, 2, "the refresh response replays the table");
    assert!(manager.grouped_member_of(peers[0]).is_some());
    (manager, peers, receivers)
}

/// Regression: a completed route refresh response must not leave an empty
/// `pending_refresh` entry. `clean_policy_transition_peer_ready` checks the
/// key, so the empty entry reported a grouped member as not ready until its
/// next dirty resync happened to remove it.
#[test]
fn completed_route_refresh_leaves_no_pending_refresh_entry() {
    let (manager, peers, _receivers) = refreshed_grouped_member_manager();
    assert!(
        !manager.pending_refresh.contains_key(&peers[0]),
        "nothing to retry ⇒ no entry: {:?}",
        manager.pending_refresh.get(&peers[0])
    );
    assert!(manager.clean_policy_transition_peer_ready(peers[0]));
}

/// The operator-visible effect: a cohort containing a route-refreshed member
/// still commits through the clean export-policy transition.
#[test]
fn route_refreshed_member_keeps_cohort_on_clean_policy_transition() {
    let (mut manager, peers, _receivers) = refreshed_grouped_member_manager();
    let next_policy = community_chain(0xFDE8_2102);
    assert!(
        manager
            .clean_policy_transition_destination(peers[0], Some(&next_policy))
            .is_some()
    );
    let _response = start_clean_transition(&mut manager, &peers, &next_policy);
    let outcome = loop {
        let (kind, outcome) = step_parked_transition(&mut manager);
        if outcome != "continue" {
            break (kind, outcome);
        }
    };
    assert_eq!(outcome.1, "committed", "terminal poll was {outcome:?}");
}

/// A session displaced by a collision registers again from its recorded
/// policy, so a commit records the policy for it as well as for the registered
/// session. A transition handed off before its commit records nothing.
#[test]
fn clean_transition_records_the_policy_it_commits() {
    let old = community_chain(0xFDE8_2101);
    let next = community_chain(0xFDE8_2102);
    for commits in [true, false] {
        let (mut manager, peers, _receivers) = direct_clean_transition_manager(2, 2, None);
        let mut displaced =
            crate::manager::LiveSessionRecord::test_record(65_000, mpsc::channel(1).0);
        displaced.export_policy = Some(old.clone());
        manager
            .live_sessions
            .get_mut(&peers[0])
            .unwrap()
            .insert(0, displaced);
        let _response = start_clean_transition(&mut manager, &peers, &next);
        let outcome = loop {
            if !commits {
                manager.outbound_peers.remove(&peers[1]);
            }
            let (_, outcome) = step_parked_transition(&mut manager);
            if outcome != "continue" {
                break outcome;
            }
        };
        assert_eq!(outcome, if commits { "committed" } else { "fallback" });
        let recorded: Vec<_> = peers
            .iter()
            .flat_map(|peer| &manager.live_sessions[peer])
            .map(|record| record.export_policy.clone())
            .collect();
        assert_eq!(
            recorded,
            vec![Some(if commits { &next } else { &old }.clone()); 3]
        );
    }
}

#[test]
fn parked_classification_preserves_policy_id_until_terminal_discard() {
    let (mut manager, peers, _receivers) = direct_clean_transition_manager(2, 2, None);
    let policy = rpol_community_chain(0xFDE8_0001);
    let weak = Arc::downgrade(policy.policies[0].rpol.as_ref().unwrap());
    let _response = start_clean_transition(&mut manager, &peers, &policy);
    assert_eq!(step_parked_transition(&mut manager).1, "continue");
    let destination = manager
        .pending_clean_policy_transition
        .as_ref()
        .unwrap()
        .registry_group_ids()
        .find(|id| !manager.group_ribs.contains_key(id))
        .unwrap();
    assert!(
        manager
            .apply_export_policy_replacements_synchronously(Vec::new())
            .is_err()
    );
    manager.reclaim_unused_update_group_policies();
    assert_eq!(
        manager
            .clean_policy_transition_destination(peers[0], Some(&policy))
            .unwrap()
            .1,
        destination,
        "a parked destination must retain its ID before its group exists"
    );
    let mut canceled = manager.pending_clean_policy_transition.take().unwrap();
    canceled
        .discard_uncommitted_transition(&mut manager)
        .unwrap();
    drop(canceled);
    drop(policy);
    assert!(
        weak.upgrade().is_none(),
        "discard must release uncommitted contents"
    );
}

#[test]
fn prepared_policy_contents_release_after_discard_or_rejection() {
    for complete in [false, true] {
        let (mut manager, peers, _receivers) = direct_clean_transition_manager(2, 2, None);
        let policy = rpol_community_chain(0xFDE8_0001);
        let weak = Arc::downgrade(policy.policies[0].rpol.as_ref().unwrap());
        let (reply, _response) = oneshot::channel();
        manager.begin_destination_prestage(peers[0], Some(&policy), reply);
        let destination = manager
            .pending_destination_prestage
            .as_ref()
            .unwrap()
            .destination;
        if complete {
            while manager.pending_destination_prestage.is_some() {
                manager.advance_destination_prestage();
            }
            assert_eq!(manager.prepared_destination, Some(destination));
        }
        manager.reclaim_unused_update_group_policies();
        assert_eq!(
            manager
                .clean_policy_transition_destination(peers[0], Some(&policy))
                .unwrap()
                .1,
            destination
        );
        drop(policy);
        assert!(
            weak.upgrade().is_some(),
            "preparation still owns its policy"
        );
        manager.discard_prepared_export_destination();
        assert!(!manager.group_ribs.contains_key(&destination));
        assert!(manager.optional_destination_retirement_active());
        while manager.optional_destination_retirement_active() {
            manager.advance_optional_destination_retirement();
        }
        assert!(weak.upgrade().is_none());
    }

    // The late unicast-only preflight rejects after interning the candidate.
    let (mut manager, peers, _receivers) = direct_clean_transition_manager(2, 0, None);
    manager
        .peer_sendable_families
        .get_mut(&peers[0])
        .unwrap()
        .push((Afi::Ipv4, Safi::MplsVpn));
    manager.recompute_update_group(peers[0]);
    let policy = rpol_community_chain(0xFDE8_0002);
    let weak = Arc::downgrade(policy.policies[0].rpol.as_ref().unwrap());
    let (reply, mut response) = oneshot::channel();
    manager.begin_destination_prestage(peers[0], Some(&policy), reply);
    assert!(response.try_recv().unwrap().is_err());
    drop(policy);
    assert!(
        weak.upgrade().is_none(),
        "rejected preflight must not retain contents"
    );
}

/// Announce/withdraw from the fixture's single route source, then drain the
/// staging pass so every group (both transition groups included) restages.
fn churn_fixture_source(manager: &mut RibManager, announced: Vec<Route>, withdrawn: Vec<Prefix>) {
    let source = Ipv4Addr::new(192, 0, 2, 42);

    register_test_peer(manager, peer_v4(source), 0);
    manager.handle_update(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(source),
        announced,
        withdrawn: withdrawn.into_iter().map(|prefix| (prefix, 0)).collect(),
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    while manager.process_next_route_chunk() {}
    while manager.advance_denial_scans() {}
}

fn fixture_prefix(index: u8) -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::new(198, 51, index, 0), 24)
}

#[test]
fn unicast_export_sets_share_across_passes_and_retire_with_their_generation() {
    const NEXT: u32 = 0xFDE8_2102;
    let mut counts = Vec::new();
    for passes in [8_u8, 32] {
        let (mut manager, peers, mut receivers) = direct_clean_transition_manager(2, 0, None);
        let mut allocations = HashSet::new();
        let mut old = Vec::new();
        let prefixes: Vec<_> = (0..passes).map(|i| Prefix::V4(fixture_prefix(i))).collect();
        for i in 0..passes {
            let route =
                crate::test_support::make_route(fixture_prefix(i), Ipv4Addr::new(192, 0, 2, 42));
            churn_fixture_source(&mut manager, vec![route], vec![]);
            for receiver in &mut receivers {
                let update = delivered(receiver.try_recv().unwrap());
                assert_eq!(update.announce.len(), 1);
                let row = &update.announce[0];
                assert_eq!(row.prefix, prefixes[usize::from(i)]);
                assert!(row.communities().contains(&0xFDE8_2101));
                allocations.insert(Arc::as_ptr(&row.attributes));
                old.push(Arc::downgrade(&row.attributes));
            }
        }
        assert!(old.iter().all(|set| set.upgrade().is_some()));
        counts.push(allocations.len());

        commit_source_retirement::commit_fenced(&mut manager, &peers, &community_chain(NEXT));
        let mut current = Vec::new();
        for receiver in &mut receivers {
            while let Ok(update) = receiver.try_recv() {
                for row in delivered(update).announce.iter() {
                    assert!(row.communities().contains(&NEXT));
                    assert!(!row.communities().contains(&0xFDE8_2101));
                    current.push(Arc::downgrade(&row.attributes));
                }
            }
        }
        assert_eq!(current.len(), peers.len() * usize::from(passes));
        // Commit detaches the old table. The actor then retires it in pages.
        commit_source_retirement::drain_retirement(&mut manager);
        assert!(old.iter().all(|set| set.upgrade().is_none()));
        assert!(current.iter().all(|set| set.upgrade().is_some()));

        churn_fixture_source(&mut manager, vec![], prefixes);
        for receiver in &mut receivers {
            assert_eq!(
                drain_unicast_withdrawals(receiver).len(),
                usize::from(passes)
            );
        }
        assert!(current.iter().all(|set| set.upgrade().is_none()));
    }
    assert_eq!(counts, [1, 1], "live export sets after 8 and 32 passes");
}

/// Inventory rows in key order, for comparison independent of walk order.
type InventoryRow = (
    Route,
    Option<rustbgpd_policy::NextHopAction>,
    Option<(Vec<u32>, Vec<rustbgpd_wire::LargeCommunity>)>,
);

/// Rows with their interned control sets: rule ids depend on visit order,
/// the sets they name do not.
fn sorted_inventory_rows(
    inventory: &super::super::update_groups::CleanPolicyTransitionInventory,
) -> Vec<InventoryRow> {
    let mut rows = inventory
        .announce
        .iter()
        .cloned()
        .zip(inventory.next_hop_override.iter().cloned())
        .enumerate()
        .map(|(index, (route, next_hop))| (route, next_hop, inventory.row_control(index)))
        .collect::<Vec<_>>();
    rows.sort_by_key(|(route, ..)| (route.prefix, route.path_id));
    rows
}

#[test]
fn optional_eviction_releases_only_its_sole_intern_with_no_waiter_left() {
    for shared in [false, true] {
        let (mut manager, peers, _receivers) = direct_clean_transition_manager(2, 8, None);
        let policy = rpol_community_chain(0xfde8_4270);
        let weak = Arc::downgrade(policy.policies[0].rpol.as_ref().unwrap());
        let (_, prepared) = complete_prestage(&mut manager, peers[0], &policy);

        // The prepared group is an iBGP RR client. Another active group
        // can acquire the same interned policy after preparation has finished.
        let ebgp = peer_v4(Ipv4Addr::new(10, 42, 1, 7));
        let (out, _shared_rx) = mpsc::channel(16);
        let mut up = super::lifecycle::test_peer_up(ebgp, 7, out);
        let RibUpdate::PeerUp { export_policy, .. } = &mut up else {
            unreachable!()
        };
        *export_policy = Some(policy.clone());
        manager.handle_update(up);
        let sibling = manager.grouped_member_of(ebgp).unwrap();
        assert_ne!(sibling, prepared);
        if !shared {
            manager.handle_update(RibUpdate::PeerDown {
                peer: ebgp,
                session_id: 7,
            });
            assert!(manager.update_groups.group_key(sibling).is_some());
        }
        drop(policy);
        let metric = "bgp_update_group_interned_chains";
        let before = gauge_metric_value(&manager.metrics, metric, &[]);

        let cold = peer_v4(Ipv4Addr::new(10, 42, 1, 8));
        let (out, _cold_rx) = mpsc::channel(16);
        manager.first_group_build_min_routes = 1;
        manager.handle_update(super::lifecycle::test_peer_up(cold, 8, out));
        assert!(manager.optional_destination_retirement_active());
        assert_metric(
            gauge_metric_value(&manager.metrics, metric, &[]),
            if shared { before } else { before - 1.0 },
            "retained registry chains at detachment",
        );
        manager.handle_update(RibUpdate::PeerDown {
            peer: cold,
            session_id: 8,
        });
        while manager.optional_destination_retirement_active() {
            assert!(
                manager.advance_optional_destination_retirement()
                    <= crate::loc_rib::REGISTRATION_PAGE_SIZE
            );
        }
        assert_eq!(weak.upgrade().is_some(), shared);
        assert_eq!(manager.update_groups.group_key(prepared).is_some(), shared);
        assert_eq!(manager.update_groups.group_key(sibling).is_some(), shared);
        if shared {
            assert_eq!(
                manager.compute_update_group_membership(ebgp),
                manager.update_groups.members[&ebgp]
            );
        }
    }
}

/// Churn landing between the unfenced prestaged inventory walk and the
/// fence (an announce, a withdrawal and an attribute replacement, both
/// mid-walk and after the walk finished) must leave the fenced re-check
/// with exactly the inventory a fully fenced rebuild of the same tables
/// produces: announce set, next-hop overrides and permit counters.
#[test]
fn prestaged_inventory_recheck_matches_fenced_rebuild_after_churn() {
    use super::super::update_groups::PrestagedInventoryOutcome;
    let source_peer = Ipv4Addr::new(192, 0, 2, 42);
    let (mut manager, peers, _receivers) = direct_clean_transition_manager(2, 8, None);
    let policy = community_chain(0xFDE8_2102);
    let source = manager.grouped_member_of(peers[0]).unwrap();
    let (reply, mut response) = oneshot::channel();
    manager.begin_destination_prestage(peers[0], Some(&policy), reply);
    let destination = manager
        .pending_destination_prestage
        .as_ref()
        .unwrap()
        .destination;
    // Zero poll budget + one-route slices: each advance is one walk step.
    let mut steps = 0;
    while manager.pending_destination_prestage.is_some() {
        manager.advance_destination_prestage();
        steps += 1;
        if manager.prestaged_inventory.is_some() && steps % 3 == 0 {
            // Mid-walk churn: replace a route the walk may already have
            // visited, and withdraw one it may not have reached yet.
            let replaced = fixture_prefix(u8::try_from(steps % 8).unwrap());
            churn_fixture_source(
                &mut manager,
                vec![crate::test_support::make_route_with_lp(
                    replaced,
                    source_peer,
                    200 + steps,
                )],
                vec![Prefix::V4(fixture_prefix(
                    7 - u8::try_from(steps % 4).unwrap(),
                ))],
            );
        }
    }
    response.try_recv().unwrap().unwrap();
    assert_eq!(manager.prepared_destination, Some(destination));
    // Post-walk churn: a new prefix, a withdrawal and a replacement.
    churn_fixture_source(
        &mut manager,
        vec![
            crate::test_support::make_route(fixture_prefix(200), source_peer),
            crate::test_support::make_route_with_lp(fixture_prefix(1), source_peer, 999),
        ],
        vec![Prefix::V4(fixture_prefix(2))],
    );

    let fenced = fenced_inventory(&mut manager, source, destination, &[])
        .expect("clean pair passes every drift check");
    let PrestagedInventoryOutcome::Ready(prestaged, _) =
        manager.take_prestaged_transition_inventory(source, destination, &[])
    else {
        panic!("a complete prestaged inventory for this pair re-checks to Ready");
    };
    let prestaged = prestaged.finish(&mut |_| {});
    assert!(manager.prestaged_inventory.is_none());
    for gid in [source, destination] {
        assert!(
            manager.group_ribs[&gid].inventory_log.is_none(),
            "logging stops at the fence"
        );
    }

    let (fenced_rows, prestaged_rows) = (
        sorted_inventory_rows(&fenced),
        sorted_inventory_rows(&prestaged),
    );
    let keys_of = |rows: &[InventoryRow]| {
        rows.iter()
            .map(|(route, ..)| (route.prefix, route.path_id))
            .collect::<Vec<_>>()
    };
    assert_eq!(keys_of(&prestaged_rows), keys_of(&fenced_rows));
    assert!(keys_of(&fenced_rows).contains(&(Prefix::V4(fixture_prefix(200)), 0)));
    assert!(!keys_of(&fenced_rows).contains(&(Prefix::V4(fixture_prefix(2)), 0)));
    for ((fenced_route, fenced_nh, fenced_rule), (prestaged_route, prestaged_nh, prestaged_rule)) in
        fenced_rows.iter().zip(&prestaged_rows)
    {
        assert!(
            crate::manager::helpers::routes_equal(fenced_route, prestaged_route),
            "{fenced_route:?} vs {prestaged_route:?}"
        );
        assert_eq!(fenced_nh, prestaged_nh);
        assert_eq!(fenced_rule, prestaged_rule);
    }
    let replaced = fenced_rows
        .iter()
        .find(|(route, ..)| route.prefix == Prefix::V4(fixture_prefix(1)))
        .unwrap();
    assert!(
        replaced
            .0
            .attributes
            .iter()
            .any(|attr| *attr == PathAttribute::LocalPref(999)),
        "the post-walk replacement is what both inventories announce"
    );
    assert_eq!(prestaged.permit_totals, fenced.permit_totals);
    assert_eq!(prestaged.permit_by_source, fenced.permit_by_source);
}

fn install_prestage_test_encoder(
    manager: &mut RibManager,
    peer: PeerId,
    owner: u64,
    max_len: usize,
    probes: &Arc<AtomicUsize>,
) -> Arc<CohortExactEncoder> {
    let encoder = Arc::new(CohortExactEncoder {
        owner,
        profile: 42,
        max_len,
        generation: AtomicUsize::new(0),
        advance_generation: false,
        probes: Arc::clone(probes),
        reuses: Arc::new(AtomicUsize::new(0)),
    });
    manager.peer_export_encoders.insert(peer, encoder.clone());
    encoder
}

fn assert_proof_drift_accounting(metrics: &BgpMetrics, seam: &str, owner_changes: bool) {
    let proof_events = |cause| {
        counter_metric_value(
            metrics,
            "bgp_rib_paced_fallback_total",
            &[("job", "policy_inventory"), ("cause", cause)],
        )
    };
    assert_eq!(
        proof_events("proof_state"),
        f64::from(u8::from(seam != "before_validate")),
        "{seam}, owner change={owner_changes}"
    );
    assert_eq!(
        proof_events("dirty_proof_retired"),
        0.0,
        "{seam}, owner change={owner_changes}"
    );
}

/// Snapshot invalidation before the fence, after the cache is seeded, and
/// immediately before Validate all preserve exact rejection. Early drift
/// performs a full fenced probe; late drift emits nothing and falls back.
#[test]
fn prestaged_probe_snapshot_drift_requires_fenced_probe_or_rejection() {
    for owner_changes in [false, true] {
        for seam in [
            "partial_probe",
            "before_fence",
            "before_prepare",
            "before_validate",
        ] {
            let (mut manager, peers, mut receivers) = direct_clean_transition_manager(2, 4, None);
            let probes = Arc::new(AtomicUsize::new(0));
            let encoder = install_prestage_test_encoder(&mut manager, peers[0], 1, 65_535, &probes);
            let policy = community_chain(0xFDE8_2102);
            let invalidate = |manager: &mut RibManager| {
                if owner_changes {
                    install_prestage_test_encoder(manager, peers[0], 99, 65_535, &probes);
                } else {
                    encoder.generation.store(2, Ordering::Relaxed);
                }
            };
            if seam == "partial_probe" {
                let (reply, mut response) = oneshot::channel();
                manager.begin_destination_prestage(peers[0], Some(&policy), reply);
                loop {
                    manager.advance_destination_prestage();
                    if manager
                        .prestaged_inventory
                        .as_ref()
                        .is_some_and(|inventory| inventory.probe.is_some())
                    {
                        break;
                    }
                    assert!(manager.pending_destination_prestage.is_some());
                }
                assert_eq!(probes.load(Ordering::Relaxed), 1, "one unfenced slice ran");
                invalidate(&mut manager);
                while manager.pending_destination_prestage.is_some() {
                    manager.advance_destination_prestage();
                }
                response.try_recv().unwrap().unwrap();
            } else {
                complete_prestage(&mut manager, peers[0], &policy);
            }
            assert_eq!(
                probes.load(Ordering::Relaxed),
                4,
                "the full probe ran unfenced"
            );
            assert!(manager.pending_clean_policy_transition.is_none());
            if seam == "before_fence" {
                invalidate(&mut manager);
            }
            let _response = start_clean_transition(&mut manager, &peers, &policy);
            if !matches!(seam, "partial_probe" | "before_fence") {
                loop {
                    let pending = manager.pending_clean_policy_transition.as_ref().unwrap();
                    let at_seam = if seam == "before_validate" {
                        pending.poll_kind().as_str() == "finalize"
                    } else {
                        pending.probe_inventory().is_some()
                    };
                    if at_seam {
                        break;
                    }
                    assert_eq!(step_parked_transition(&mut manager).1, "continue");
                }
                invalidate(&mut manager);
            }
            let outcome = loop {
                let (_, outcome) = step_parked_transition(&mut manager);
                if outcome != "continue" {
                    break outcome;
                }
            };
            assert_proof_drift_accounting(&manager.metrics, seam, owner_changes);
            if seam == "before_validate" {
                assert_eq!(outcome, "fallback", "{seam}, owner={owner_changes}");
                assert_eq!(probes.load(Ordering::Relaxed), 4);
                for receiver in &mut receivers {
                    assert!(receiver.try_recv().map(delivered).is_err());
                }
            } else {
                assert_eq!(outcome, "committed", "{seam}, owner={owner_changes}");
                assert_eq!(
                    probes.load(Ordering::Relaxed),
                    8,
                    "exactly one full fenced re-probe"
                );
                for receiver in &mut receivers {
                    assert_eq!(
                        receiver.try_recv().map(delivered).unwrap().announce.len(),
                        4
                    );
                }
            }
        }
    }
}

/// A withdrawn maximum must not survive in the shared proof, and a new larger
/// row must not inherit its predecessor's successful length. Dirty churn
/// retains clean proofs and re-probes only the replacement row.
#[test]
fn prestaged_probe_dirty_replacement_updates_exact_maximum() {
    for (old_index, new_index, expected) in [(0, 1, "committed"), (1, 0, "fallback")] {
        let (mut manager, peers, mut receivers) = direct_clean_transition_manager(2, 0, None);
        let source_peer = Ipv4Addr::new(192, 0, 2, 42);
        churn_fixture_source(
            &mut manager,
            vec![crate::test_support::make_route(
                fixture_prefix(old_index),
                source_peer,
            )],
            vec![],
        );
        for receiver in &mut receivers {
            while receiver.try_recv().map(delivered).is_ok() {}
        }
        let probes = Arc::new(AtomicUsize::new(0));
        install_prestage_test_encoder(&mut manager, peers[0], 1, 65_535, &probes);
        install_prestage_test_encoder(
            &mut manager,
            peers[1],
            2,
            192,
            &Arc::new(AtomicUsize::new(0)),
        );
        let policy = community_chain(0xFDE8_0002);
        let (source, destination) = complete_prestage(&mut manager, peers[0], &policy);
        assert_eq!(probes.load(Ordering::Relaxed), 1);
        churn_fixture_source(
            &mut manager,
            vec![crate::test_support::make_route(
                fixture_prefix(new_index),
                source_peer,
            )],
            vec![Prefix::V4(fixture_prefix(old_index))],
        );
        for receiver in &mut receivers {
            while receiver.try_recv().map(delivered).is_ok() {}
        }
        probes.store(0, Ordering::Relaxed);
        let fenced = fenced_inventory(&mut manager, source, destination, &[]).unwrap();
        let _response = start_clean_transition(&mut manager, &peers, &policy);
        loop {
            let pending = manager.pending_clean_policy_transition.as_ref().unwrap();
            if let Some(prestaged) = pending.probe_inventory() {
                assert_inventories_equal(&fenced, prestaged);
                assert_eq!(
                    probes.load(Ordering::Relaxed),
                    1,
                    "only the dirty row is re-probed"
                );
                break;
            }
            assert_eq!(step_parked_transition(&mut manager).1, "continue");
        }
        let outcome = loop {
            let (_, outcome) = step_parked_transition(&mut manager);
            if outcome != "continue" {
                break outcome;
            }
        };
        assert_eq!(outcome, expected);
        assert_eq!(
            probes.load(Ordering::Relaxed),
            1,
            "the full unfenced proof is reused"
        );
        for receiver in &mut receivers {
            if expected == "committed" {
                let update = receiver.try_recv().map(delivered).unwrap();
                assert_eq!(update.announce.len(), 1);
                assert_eq!(
                    update.announce[0].prefix,
                    Prefix::V4(fixture_prefix(new_index))
                );
            } else {
                assert!(
                    receiver.try_recv().map(delivered).is_err(),
                    "rejection emits nothing"
                );
            }
        }
    }
}

/// New/removed keys after probing change the payload's cardinality. Compaction
/// must retain the exact current inventory and its aligned proof.
#[test]
fn prestaged_inventory_cardinality_changes_match_fenced_rebuild() {
    for (add, remove) in [(true, false), (false, true), (false, false)] {
        let (mut manager, peers, _receivers) = direct_clean_transition_manager(2, 3, None);
        let policy = community_chain(0xFDE8_2102);
        let (source, destination) = complete_prestage(&mut manager, peers[0], &policy);
        let source_peer = Ipv4Addr::new(192, 0, 2, 42);
        churn_fixture_source(
            &mut manager,
            if add {
                vec![crate::test_support::make_route(
                    fixture_prefix(200),
                    source_peer,
                )]
            } else {
                vec![]
            },
            if remove {
                vec![Prefix::V4(fixture_prefix(1))]
            } else {
                vec![]
            },
        );
        let fenced = fenced_inventory(&mut manager, source, destination, &[]).unwrap();
        let super::super::update_groups::PrestagedInventoryOutcome::Ready(prestaged, proof) =
            manager.take_prestaged_transition_inventory(source, destination, &[])
        else {
            panic!("clean pair")
        };
        assert!(proof.is_some(), "cardinality changes preserve the proof");
        assert_inventories_equal(&fenced, &prestaged.finish(&mut |_| {}));
    }
}

/// The unfenced buffers include room for the retained proof's dirty suffix.
/// Reconciliation and final sharing preserve their allocations and alignment.
#[test]
fn prestaged_inventory_dirty_growth_and_finish_preserve_buffers() {
    let (mut manager, peers, _receivers) = direct_clean_transition_manager(2, 3, None);
    let mut added = deny_statement(fixture_prefix(200));
    added.action = PolicyAction::Permit;
    added.modifications.communities_add.push(0xFDE8_2102);
    added.modifications.set_next_hop = Some(rustbgpd_policy::NextHopAction::Self_);
    let mut existing = deny_statement(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0));
    existing.prefix = None;
    existing.action = PolicyAction::Permit;
    existing.modifications.communities_add.push(0xFDE8_2102);
    let policy = PolicyChain::new(vec![Policy {
        entries: vec![added, existing],
        default_action: PolicyAction::Deny,
    }]);
    let (source, destination) = complete_prestage(&mut manager, peers[0], &policy);
    let (route_buffer, next_hop_buffer, length_buffer) = {
        let prestaged = manager.prestaged_inventory.as_ref().unwrap();
        let proof = prestaged.probe.as_ref().unwrap();
        assert_eq!(prestaged.announce.len(), 3);
        assert!(prestaged.announce.capacity() >= 4);
        assert!(prestaged.next_hop_override.capacity() >= 4);
        assert!(proof.encoded_lengths.capacity() >= 4);
        (
            prestaged.announce.as_ptr(),
            prestaged.next_hop_override.as_ptr(),
            proof.encoded_lengths.as_ptr(),
        )
    };
    churn_fixture_source(
        &mut manager,
        vec![crate::test_support::make_route(
            fixture_prefix(200),
            Ipv4Addr::new(192, 0, 2, 42),
        )],
        vec![],
    );
    let fenced = fenced_inventory(&mut manager, source, destination, &[]).unwrap();
    let super::super::update_groups::PrestagedInventoryOutcome::Ready(prestaged, Some(proof)) =
        manager.take_prestaged_transition_inventory(source, destination, &[])
    else {
        panic!("one dirty addition retains the successful proof")
    };
    let inventory = prestaged.finish(&mut |_| {});
    assert_eq!(inventory.announce.len(), 4);
    assert_eq!(inventory.next_hop_override.len(), 4);
    assert_eq!(proof.encoded_lengths.len(), 4);
    assert_eq!(proof.cursor, 4);
    assert_eq!(inventory.announce.as_ptr(), route_buffer);
    assert_eq!(inventory.next_hop_override.as_ptr(), next_hop_buffer);
    assert_eq!(proof.encoded_lengths.as_ptr(), length_buffer);
    assert_inventories_equal(&fenced, &inventory);
    for (route, next_hop) in inventory
        .announce
        .iter()
        .zip(inventory.next_hop_override.iter())
    {
        assert_eq!(
            *next_hop,
            (route.prefix == Prefix::V4(fixture_prefix(200)))
                .then_some(rustbgpd_policy::NextHopAction::Self_),
        );
    }
}

/// A changed row can fail even though every original row fit the immutable
/// snapshot. Discard the partial proof and let the full fenced probe reject;
/// exercise additions, equal cardinality, and net withdrawals.
#[test]
fn prestaged_probe_dirty_failure_discards_proof_and_fenced_probe_rejects() {
    for removed in 0..=2 {
        let (mut manager, peers, mut receivers) = direct_clean_transition_manager(2, 0, None);
        let source_peer = Ipv4Addr::new(192, 0, 2, 42);
        let initial = [1, 3, 5];
        churn_fixture_source(
            &mut manager,
            initial
                .iter()
                .map(|&index| crate::test_support::make_route(fixture_prefix(index), source_peer))
                .collect(),
            vec![],
        );
        let probes = Arc::new(AtomicUsize::new(0));
        let encoder = install_prestage_test_encoder(&mut manager, peers[0], 1, 192, &probes);
        let policy = community_chain(0xFDE8_0002);
        complete_prestage(&mut manager, peers[0], &policy);
        assert_eq!(probes.load(Ordering::Relaxed), initial.len());
        churn_fixture_source(
            &mut manager,
            vec![crate::test_support::make_route(
                fixture_prefix(0),
                source_peer,
            )],
            initial[..removed]
                .iter()
                .map(|&index| Prefix::V4(fixture_prefix(index)))
                .collect(),
        );
        for receiver in &mut receivers {
            while receiver.try_recv().map(delivered).is_ok() {}
        }
        probes.store(0, Ordering::Relaxed);
        encoder.reuses.store(0, Ordering::Relaxed);
        let _response = start_clean_transition(&mut manager, &peers, &policy);
        while manager
            .pending_clean_policy_transition
            .as_ref()
            .unwrap()
            .probe_inventory()
            .is_none()
        {
            assert_eq!(step_parked_transition(&mut manager).1, "continue");
        }
        assert_eq!(
            probes.load(Ordering::Relaxed),
            1,
            "dirty row fails its re-probe"
        );
        super::assert_paced_fallbacks(
            &manager.metrics,
            &[("policy_inventory", "dirty_proof_retired", 1.0)],
        );

        let outcome = loop {
            let (_, outcome) = step_parked_transition(&mut manager);
            if outcome != "continue" {
                break outcome;
            }
        };
        assert_eq!(outcome, "fallback", "removed {removed}");
        assert!(
            probes.load(Ordering::Relaxed) > 1,
            "authoritative fenced probe ran"
        );
        assert_eq!(
            encoder.reuses.load(Ordering::Relaxed),
            0,
            "failed proof cannot be reused"
        );
        for receiver in &mut receivers {
            assert!(
                receiver.try_recv().map(delivered).is_err(),
                "oversized transition emits nothing"
            );
        }
    }
}

/// Resize preserves surviving maxima, removes withdrawn maxima, and includes
/// newly probed maxima when checking each target's own wire ceiling.
#[test]
fn prestaged_probe_resized_payload_checks_current_maximum() {
    for (initial, added, withdrawn, expected) in [
        (vec![0, 1], vec![], vec![0], "committed"),
        (vec![1], vec![0], vec![], "fallback"),
        (vec![0, 1], vec![], vec![1], "fallback"),
    ] {
        let (mut manager, peers, mut receivers) = direct_clean_transition_manager(2, 0, None);
        let source_peer = Ipv4Addr::new(192, 0, 2, 42);
        churn_fixture_source(
            &mut manager,
            initial
                .iter()
                .map(|&index| crate::test_support::make_route(fixture_prefix(index), source_peer))
                .collect(),
            vec![],
        );
        let probes = Arc::new(AtomicUsize::new(0));
        install_prestage_test_encoder(&mut manager, peers[0], 1, 65_535, &probes);
        install_prestage_test_encoder(
            &mut manager,
            peers[1],
            2,
            192,
            &Arc::new(AtomicUsize::new(0)),
        );
        let policy = community_chain(0xFDE8_0002);
        let (source, destination) = complete_prestage(&mut manager, peers[0], &policy);
        churn_fixture_source(
            &mut manager,
            added
                .iter()
                .map(|&index| crate::test_support::make_route(fixture_prefix(index), source_peer))
                .collect(),
            withdrawn
                .iter()
                .map(|&index| Prefix::V4(fixture_prefix(index)))
                .collect(),
        );
        for receiver in &mut receivers {
            while receiver.try_recv().map(delivered).is_ok() {}
        }
        probes.store(0, Ordering::Relaxed);
        let fenced = fenced_inventory(&mut manager, source, destination, &[]).unwrap();
        let _response = start_clean_transition(&mut manager, &peers, &policy);
        loop {
            let pending = manager.pending_clean_policy_transition.as_ref().unwrap();
            if let Some(inventory) = pending.probe_inventory() {
                assert_inventories_equal(&fenced, inventory);
                break;
            }
            assert_eq!(step_parked_transition(&mut manager).1, "continue");
        }
        let outcome = loop {
            let (_, outcome) = step_parked_transition(&mut manager);
            if outcome != "continue" {
                break outcome;
            }
        };
        assert_eq!(outcome, expected);
        assert_eq!(
            probes.load(Ordering::Relaxed),
            added.len(),
            "only added rows need new proofs"
        );
        for receiver in &mut receivers {
            if expected == "committed" {
                assert_eq!(
                    receiver.try_recv().map(delivered).unwrap().announce.len(),
                    1
                );
            } else {
                assert!(receiver.try_recv().map(delivered).is_err());
            }
        }
    }
}

/// A visited slot can become vacant, be reused for another key, and be visited
/// again later in the same walk. Owned rows survive slot reuse, and fenced
/// reconciliation removes every stale occurrence before retaining the proof.
#[test]
fn prestaged_inventory_slab_reuse_during_walk_has_no_stale_or_duplicate_rows() {
    let (mut manager, peers, _receivers) = direct_clean_transition_manager(2, 4, None);
    let policy = community_chain(0xFDE8_2102);
    let source = manager.grouped_member_of(peers[0]).unwrap();
    let (reply, mut response) = oneshot::channel();
    manager.begin_destination_prestage(peers[0], Some(&policy), reply);
    let destination = manager
        .pending_destination_prestage
        .as_ref()
        .unwrap()
        .destination;
    while manager.prestaged_inventory.is_none() {
        manager.advance_destination_prestage();
    }
    manager.advance_destination_prestage(); // the inventory visited slot zero
    let original = manager.group_ribs[&destination]
        .table
        .unicast_slot(0)
        .unwrap()
        .prefix;
    let source_peer = Ipv4Addr::new(192, 0, 2, 42);
    churn_fixture_source(&mut manager, vec![], vec![original]);
    assert!(
        manager.group_ribs[&destination]
            .table
            .unicast_slot(0)
            .is_none()
    );
    churn_fixture_source(
        &mut manager,
        vec![crate::test_support::make_route(
            fixture_prefix(200),
            source_peer,
        )],
        vec![],
    );
    assert_eq!(
        manager.group_ribs[&destination]
            .table
            .unicast_slot(0)
            .unwrap()
            .prefix,
        Prefix::V4(fixture_prefix(200))
    );
    // Remove and re-announce the replacement once more before probing.
    churn_fixture_source(&mut manager, vec![], vec![Prefix::V4(fixture_prefix(200))]);
    churn_fixture_source(
        &mut manager,
        vec![crate::test_support::make_route_with_lp(
            fixture_prefix(200),
            source_peer,
            999,
        )],
        vec![],
    );
    while manager.pending_destination_prestage.is_some() {
        manager.advance_destination_prestage();
    }
    response.try_recv().unwrap().unwrap();
    let fenced = fenced_inventory(&mut manager, source, destination, &[]).unwrap();
    let super::super::update_groups::PrestagedInventoryOutcome::Ready(prestaged, _) =
        manager.take_prestaged_transition_inventory(source, destination, &[])
    else {
        panic!("clean pair")
    };
    let prestaged = prestaged.finish(&mut |_| {});
    assert_inventories_equal(&fenced, &prestaged);
    assert_eq!(
        prestaged
            .announce
            .iter()
            .filter(|route| route.prefix == Prefix::V4(fixture_prefix(200)))
            .count(),
        1
    );
    assert!(
        !prestaged
            .announce
            .iter()
            .any(|route| route.prefix == original)
    );
}

/// The prestaged rs-control rules match the fenced walk for the cohort's
/// own RS ASNs: a policy-added tag for the cohort's ASN rides under a rule
/// like the fenced walk, no cohort ASN means no rule, and an ASN the walk
/// never checked defers to the fenced walk.
#[test]
fn prestaged_inventory_rs_control_tag_matches_fenced_walk() {
    use super::super::update_groups::PrestagedInventoryOutcome;
    const RS_ASN: u32 = 64_512;
    for (cohort_asns, expected) in [
        (vec![RS_ASN], "ready"),
        (vec![], "ready"),
        (vec![64_999], "unusable"),
    ] {
        let (mut manager, peers, _receivers) = direct_clean_transition_manager(2, 4, None);
        manager.peer_rs_control.insert(peers[0], RS_ASN);
        // `RS_ASN:65001` (0xFDE9) is a control-form community for `RS_ASN`.
        let policy = community_chain((RS_ASN << 16) | 0xFDE9);
        let source = manager.grouped_member_of(peers[0]).unwrap();
        let (reply, _response) = oneshot::channel();
        manager.begin_destination_prestage(peers[0], Some(&policy), reply);
        let destination = manager
            .pending_destination_prestage
            .as_ref()
            .unwrap()
            .destination;
        while manager.pending_destination_prestage.is_some() {
            manager.advance_destination_prestage();
        }
        let fenced = fenced_inventory(&mut manager, source, destination, &cohort_asns).unwrap();
        let outcome =
            match manager.take_prestaged_transition_inventory(source, destination, &cohort_asns) {
                PrestagedInventoryOutcome::Ready(prestaged, _) => {
                    let prestaged = prestaged.finish(&mut |_| {});
                    if cohort_asns.is_empty() {
                        // The prestaged walk interned against the configured
                        // RS ASN; the fenced walk with none interns nothing.
                        assert!(fenced.rules.is_empty());
                    } else {
                        assert_inventories_equal(&fenced, &prestaged);
                        assert!(
                            !prestaged.rules.is_empty(),
                            "the policy-added tag rides under a rule"
                        );
                    }
                    "ready"
                }
                PrestagedInventoryOutcome::Degraded(_) => "degraded",
                PrestagedInventoryOutcome::Unusable(_) => "unusable",
            };
        assert_eq!(outcome, expected, "cohort ASNs {cohort_asns:?}");
    }
}

/// A one-statement permit chain adding `community`, with `edit` applied to
/// its modifications.
fn community_chain_with(community: u32, edit: impl FnOnce(&mut RouteModifications)) -> PolicyChain {
    let mut statement = deny_statement(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0));
    statement.prefix = None;
    statement.action = PolicyAction::Permit;
    statement.modifications.communities_add.push(community);
    edit(&mut statement.modifications);
    PolicyChain::new(vec![Policy {
        entries: vec![statement],
        default_action: PolicyAction::Deny,
    }])
}

/// Prestage `policy` for `peer` to completion, returning the
/// (source, destination) group pair.
fn complete_prestage(
    manager: &mut RibManager,
    peer: PeerId,
    policy: &PolicyChain,
) -> (usize, usize) {
    let source = manager.grouped_member_of(peer).unwrap();
    let (reply, mut response) = oneshot::channel();
    manager.begin_destination_prestage(peer, Some(policy), reply);
    let destination = manager
        .pending_destination_prestage
        .as_ref()
        .unwrap()
        .destination;
    while manager.pending_destination_prestage.is_some() {
        manager.advance_destination_prestage();
    }
    response.try_recv().unwrap().unwrap();
    assert!(manager.prestaged_inventory.is_some());
    (source, destination)
}

/// Churn the destination stages equality-suppressed (its policy pins the
/// changed attribute) reaches only the SOURCE group's key log; the fenced
/// re-check must still see the source side change and announce the key.
#[test]
fn prestaged_inventory_recheck_catches_source_only_change() {
    let source_peer = Ipv4Addr::new(192, 0, 2, 42);
    let (mut manager, peers, _receivers) = direct_clean_transition_manager(2, 4, None);
    churn_fixture_source(
        &mut manager,
        vec![crate::test_support::make_route_with_lp(
            fixture_prefix(0),
            source_peer,
            100,
        )],
        vec![],
    );
    // Same community as the source chain, plus LOCAL_PREF pinned at the
    // route's current value: the destination entry equals the source's.
    let policy = community_chain_with(0xFDE8_2101, |mods| mods.set_local_pref = Some(100));
    let (source, destination) = complete_prestage(&mut manager, peers[0], &policy);
    churn_fixture_source(
        &mut manager,
        vec![crate::test_support::make_route_with_lp(
            fixture_prefix(0),
            source_peer,
            200,
        )],
        vec![],
    );
    let key = (Prefix::V4(fixture_prefix(0)), 0);
    let logged = |gid: usize| {
        manager.group_ribs[&gid]
            .inventory_log
            .as_ref()
            .is_some_and(|log| log.contains_key(&key))
    };
    assert!(logged(source), "the source restaged the key");
    assert!(
        !logged(destination),
        "the destination entry was equality-suppressed"
    );

    let fenced = fenced_inventory(&mut manager, source, destination, &[]).expect("clean");
    let super::super::update_groups::PrestagedInventoryOutcome::Ready(prestaged, _) =
        manager.take_prestaged_transition_inventory(source, destination, &[])
    else {
        panic!("the prestaged inventory re-checks to Ready");
    };
    let prestaged = prestaged.finish(&mut |_| {});
    assert!(
        sorted_inventory_rows(&fenced)
            .iter()
            .any(|(route, ..)| (route.prefix, route.path_id) == key),
        "the fenced rebuild announces the source-side change"
    );
    assert_inventories_equal(&fenced, &prestaged);
}

/// A tag-only source-control change (both chains strip the tag, so no
/// staged route changes) reaches the key logs only through
/// `commit_rs_transitions`; the fenced re-check must still intern the new
/// source control set exactly as the fenced walk does. Both groups saw the
/// same UPDATE, so the set is equal on both sides and the key rides.
#[test]
fn prestaged_inventory_recheck_catches_tag_only_transition() {
    const RS_ASN: u32 = 64_512;
    const TAG: u32 = (RS_ASN << 16) | 0xFDE9;
    let source_peer = Ipv4Addr::new(192, 0, 2, 42);
    let old_policy = community_chain_with(0xFDE8_2101, |mods| mods.communities_remove.push(TAG));
    let (mut manager, peers, _receivers) =
        direct_clean_transition_manager_with_policy(&old_policy, 2, 4, None);
    manager.peer_rs_control.insert(peers[0], RS_ASN);
    let policy = community_chain_with(0xFDE8_2102, |mods| mods.communities_remove.push(TAG));
    let (source, destination) = complete_prestage(&mut manager, peers[0], &policy);
    let mut tagged = crate::test_support::make_route(fixture_prefix(0), source_peer);
    tagged.attributes = AttrSet::new(vec![PathAttribute::Communities(vec![TAG])]);
    let staged_before = manager.group_ribs[&destination]
        .table
        .get(&Prefix::V4(fixture_prefix(0)), 0)
        .cloned()
        .unwrap();
    churn_fixture_source(&mut manager, vec![tagged], vec![]);
    assert!(
        crate::manager::helpers::routes_equal(
            &staged_before,
            manager.group_ribs[&destination]
                .table
                .get(&Prefix::V4(fixture_prefix(0)), 0)
                .unwrap()
        ),
        "the policy strips the tag: no staged delta"
    );

    let fenced = fenced_inventory(&mut manager, source, destination, &[RS_ASN])
        .expect("the fenced walk carries the new source-control set");
    let super::super::update_groups::PrestagedInventoryOutcome::Ready(prestaged, _) =
        manager.take_prestaged_transition_inventory(source, destination, &[RS_ASN])
    else {
        panic!("the prestaged inventory re-checks to Ready");
    };
    let prestaged = prestaged.finish(&mut |_| {});
    assert_inventories_equal(&fenced, &prestaged);
    let (_, _, rule) = sorted_inventory_rows(&prestaged)
        .into_iter()
        .find(|(route, ..)| route.prefix == Prefix::V4(fixture_prefix(0)))
        .expect("the policy community changed, so the key is a row");
    assert_eq!(
        rule,
        Some((vec![TAG], vec![])),
        "its rule is the new source set"
    );
}

/// An UPDATE that changes a tagged key's control set after the prestage
/// reaches both generations before the fence: the ordinary distribution
/// withdraws the key from the members it now suppresses, the fenced re-check
/// interns the new set from the key logs (equal on both sides), and the
/// shared delta excludes those members. No member sees the key again.
#[test]
fn rs_control_update_between_prestage_and_fence_rides_with_exact_wire() {
    use crate::update::{ExportPolicyCohortOutcome, PeerExportPolicyReplacement};
    const RS_ASN: u32 = 64_512;
    const NEW: u32 = 0xFDE8_2102;
    let old_policy = community_chain(0xFDE8_2101);
    let (mut manager, peers, mut receivers) =
        direct_clean_transition_fixture(&old_policy, 2, 4, None, Some(RS_ASN));
    let policy = community_chain(NEW);
    complete_prestage(&mut manager, peers[0], &policy);
    // `0:65000`: do not announce to 65000, every member's ASN.
    let mut tagged =
        crate::test_support::make_route(fixture_prefix(0), Ipv4Addr::new(192, 0, 2, 42));
    AttrSet::edit(&mut tagged.attributes, |attrs| {
        attrs.push(PathAttribute::Communities(vec![65_000]));
    });
    churn_fixture_source(&mut manager, vec![tagged], vec![]);
    for receiver in &mut receivers {
        let update = receiver.try_recv().map(delivered).unwrap();
        assert_eq!(
            update.unicast_withdrawals().copied().collect::<Vec<_>>(),
            [(Prefix::V4(fixture_prefix(0)), 0)],
            "the ordinary distribution withdraws the newly suppressed key"
        );
        assert!(receiver.try_recv().is_err());
    }

    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPolicies {
        preparation: None,
        replacements: peers
            .iter()
            .map(|&peer| PeerExportPolicyReplacement {
                original_registration: None,
                peer,
                export_policy: Some(policy.clone()),
            })
            .collect(),
        reply,
    });
    super::lifecycle::finish_clean_transition(&mut manager);
    assert_eq!(
        response.try_recv().unwrap().unwrap(),
        ExportPolicyCohortOutcome::Committed
    );
    for receiver in &mut receivers {
        let mut held = HashSet::new();
        while let Ok(update) = receiver.try_recv().map(delivered) {
            assert_eq!(update.unicast_withdrawals().count(), 0);
            for (index, route) in update.announce.iter().enumerate() {
                if update.announces(index) {
                    assert!(route.communities().contains(&NEW));
                    held.insert(route.prefix);
                }
            }
        }
        assert_eq!(
            held,
            (1..4)
                .map(|index| Prefix::V4(fixture_prefix(index)))
                .collect()
        );
    }
}

/// A key whose two generations hold different source control sets cannot
/// ride the shared delta: member verdicts may flip, so the fenced re-check of
/// the prestaged inventory reports its own cause, and the authoritative
/// per-peer apply then delivers each member its exact table. Production
/// stages both groups from the same Loc-RIB route, so the stale set is
/// written directly into the old generation.
#[test]
fn rs_control_changed_between_generations_degrades_with_its_own_cause() {
    assert_rs_control_changed_degrades(true);
}

/// The same stale source set with no prestaged inventory: the fenced
/// inventory walk (`extend_clean_policy_transition_inventory`) reports it.
#[test]
fn rs_control_changed_in_the_fenced_walk_degrades_with_its_own_cause() {
    assert_rs_control_changed_degrades(false);
}

fn assert_rs_control_changed_degrades(prestage: bool) {
    use crate::manager::distribution::CleanPolicyTransitionAdvance;
    use crate::update::{ExportPolicyCohortOutcome, PeerExportPolicyReplacement};
    use rustbgpd_telemetry::reason_labels::PacedFallbackCause;
    const RS_ASN: u32 = 64_512;
    let old_policy = community_chain(0xFDE8_2101);
    let (mut manager, peers, mut receivers) =
        direct_clean_transition_fixture(&old_policy, 2, 4, None, Some(RS_ASN));
    let policy = community_chain(0xFDE8_2102);
    let source = if prestage {
        complete_prestage(&mut manager, peers[0], &policy).0
    } else {
        manager.grouped_member_of(peers[0]).unwrap()
    };
    // "Do not announce to 65000", every member's ASN, recorded only in the
    // old generation; a logged key sends the prestaged re-check to it.
    let key = (Prefix::V4(fixture_prefix(0)), 0);
    let group = manager.group_ribs.get_mut(&source).unwrap();
    group.set_source_attrs_for_test(
        key,
        AttrSet::new(vec![PathAttribute::Communities(vec![65_000])]),
    );
    if prestage {
        group.inventory_log.as_mut().unwrap().insert(key, None);
    }

    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPolicies {
        preparation: None,
        replacements: peers
            .iter()
            .map(|&peer| PeerExportPolicyReplacement {
                original_registration: None,
                peer,
                export_policy: Some(policy.clone()),
            })
            .collect(),
        reply,
    });
    let mut cause = None;
    let mut walked = false;
    while let Some(pending) = manager.pending_clean_policy_transition.take() {
        walked |= pending.phase_name() == "inventory";
        match manager.advance_clean_policy_transition(pending) {
            CleanPolicyTransitionAdvance::Continue(next) => {
                manager.pending_clean_policy_transition = Some(next);
            }
            CleanPolicyTransitionAdvance::Committed(_) => panic!("the changed set must not ride"),
            CleanPolicyTransitionAdvance::Fallback(mut failed, fallback) => {
                cause = Some(fallback);
                failed
                    .discard_uncommitted_transition(&mut manager)
                    .expect("fallback cleanup succeeds");
                if let Some(reply) = failed.take_reply() {
                    let _ = reply.send(Ok(
                        ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply {
                            prepared_batch: None,
                        },
                    ));
                }
            }
        }
    }
    assert_eq!(cause, Some(PacedFallbackCause::RsControlChanged));
    assert!(walked, "the inventory phase ran");
    // Only the unprestaged run finds no prestaged inventory and walks the
    // fenced inventory.
    let missing: &[(&str, &str, f64)] = if prestage {
        &[]
    } else {
        &[("policy_inventory", "inventory_missing", 1.0)]
    };
    crate::manager::tests::assert_paced_fallbacks(&manager.metrics, missing);
    assert_eq!(
        response.try_recv().unwrap().unwrap(),
        ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply {
            prepared_batch: None
        }
    );
    for &peer in &peers {
        let (reply, mut response) = oneshot::channel();
        manager.handle_update(RibUpdate::ReplacePeerExportPolicy {
            expected_registration: None,
            peer,
            export_policy: Some(policy.clone()),
            reply,
        });
        assert_eq!(response.try_recv().unwrap(), Ok(()));
    }
    // The route carries no control community: both members hold all four
    // rows under the new chain.
    for receiver in &mut receivers {
        let mut held = HashSet::new();
        while let Ok(update) = receiver.try_recv().map(delivered) {
            for (index, route) in update.announce.iter().enumerate() {
                if update.announces(index) && route.communities().contains(&0xFDE8_2102) {
                    held.insert(route.prefix);
                }
            }
        }
        assert_eq!(held.len(), 4);
    }
}

#[test]
fn optional_eviction_detaches_both_change_logs_and_retires_the_completed_probe() {
    let (mut manager, peers, _receivers) = direct_clean_transition_manager(2, 3, None);
    let policy = community_chain(0xFDE8_2102);
    let (source, destination) = complete_prestage(&mut manager, peers[0], &policy);
    let inventory = manager.prestaged_inventory.as_ref().unwrap();
    assert_eq!(inventory.announce.len(), 3);
    let last = Arc::downgrade(&inventory.announce.last().unwrap().attributes);
    let last_refs = last.strong_count();
    assert_eq!(inventory.probe.as_ref().unwrap().encoded_lengths, [64; 3]);

    let key = (Prefix::V4(fixture_prefix(200)), 0);
    for gid in [source, destination] {
        manager
            .group_ribs
            .get_mut(&gid)
            .unwrap()
            .inventory_log
            .as_mut()
            .unwrap()
            .insert(key, None);
    }
    let mut retirement = manager.take_optional_inventory_retirement();
    assert!(manager.prestaged_inventory.is_none());
    assert!(manager.group_ribs[&source].inventory_log.is_none());
    assert!(manager.group_ribs[&destination].inventory_log.is_none());
    assert!(!retirement.retire_page(&mut 0));
    assert_eq!(
        last.strong_count(),
        last_refs,
        "detach does not release rows"
    );
    let mut allowance = 1;
    assert!(!retirement.retire_page(&mut allowance));
    assert_eq!(allowance, 0);
    assert_eq!(last.strong_count(), last_refs - 1);

    // Two remaining row bodies, their vector allocation, the next-hop,
    // rule-column, block-index and encoded-length allocations, one occupied
    // length bucket, the encoder snapshot, and the two logs.
    let mut allowance = 10;
    assert!(!retirement.retire_page(&mut allowance));
    assert_eq!(allowance, 0);
    let mut allowance = 2;
    assert!(retirement.retire_page(&mut allowance));
    assert_eq!(allowance, 1);
    assert!(retirement.retire_page(&mut 0));
    assert!(
        manager
            .take_optional_inventory_retirement()
            .retire_page(&mut 0)
    );
}

/// An authoritative batch with duplicate targets takes the serial
/// duplicate fallback; it never consumes the completed prestaged inventory,
/// so it must still retire it and stop both groups' key logs.
#[test]
fn duplicate_peer_authoritative_batch_retires_prestaged_inventory() {
    let (mut manager, peers, _receivers) = direct_clean_transition_manager(2, 8, None);
    let policy = community_chain(0xFDE8_2102);
    complete_prestage(&mut manager, peers[0], &policy);
    let duplicate = crate::update::PeerExportPolicyReplacement {
        original_registration: None,
        peer: peers[1],
        export_policy: Some(policy.clone()),
    };
    manager
        .apply_export_policy_replacements_synchronously(vec![duplicate.clone(), duplicate])
        .unwrap();
    assert_eq!(
        manager
            .authoritative_transition_receipts
            .last()
            .unwrap()
            .classification,
        "duplicate-fallback"
    );
    assert!(manager.prestaged_inventory.is_none());
    assert!(
        manager
            .group_ribs
            .values()
            .all(|group| group.inventory_log.is_none()),
        "no group keeps logging"
    );
}

/// A prestage discarded mid-inventory-walk, by the authoritative batch path
/// or the cohort command, takes its inventory and both key logs with it.
#[test]
fn mid_walk_prestage_discard_retires_inventory_and_logs() {
    for cohort_command in [false, true] {
        let (mut manager, peers, _receivers) = direct_clean_transition_manager(2, 8, None);
        let policy = community_chain(0xFDE8_2102);
        let source = manager.grouped_member_of(peers[0]).unwrap();
        let (reply, _response) = oneshot::channel();
        manager.begin_destination_prestage(peers[0], Some(&policy), reply);
        while manager.prestaged_inventory.is_none() {
            manager.advance_destination_prestage();
        }
        assert!(manager.pending_destination_prestage.is_some(), "mid-walk");
        assert!(manager.group_ribs[&source].inventory_log.is_some());
        if cohort_command {
            let _response = start_clean_transition(&mut manager, &peers, &policy);
        } else {
            manager
                .apply_export_policy_replacements_synchronously(Vec::new())
                .unwrap();
        }
        assert!(manager.pending_destination_prestage.is_none());
        assert!(
            manager.prestaged_inventory.is_none(),
            "cohort {cohort_command}"
        );
        assert!(
            manager
                .group_ribs
                .values()
                .all(|group| group.inventory_log.is_none()),
            "cohort {cohort_command}: no group keeps logging"
        );
    }
}

fn fenced_inventory(
    manager: &mut RibManager,
    source: usize,
    destination: usize,
    rs_asns: &[u32],
) -> Option<super::super::update_groups::CleanPolicyTransitionInventory> {
    let (slot_limit, newly_denied) =
        manager.begin_clean_policy_transition_inventory(source, destination)?;
    let mut fenced = super::super::update_groups::CleanPolicyTransitionInventoryBuilder::default();
    fenced.newly_denied = newly_denied;
    let seen = manager
        .extend_clean_policy_transition_inventory(
            source,
            destination,
            0..slot_limit,
            slot_limit,
            rs_asns,
            &mut fenced,
        )
        .ok()?;
    assert_eq!(seen, manager.group_ribs[&destination].table.len());
    Some(fenced.finish(&mut |_| {}))
}

fn assert_inventories_equal(
    fenced: &super::super::update_groups::CleanPolicyTransitionInventory,
    prestaged: &super::super::update_groups::CleanPolicyTransitionInventory,
) {
    let (fenced_rows, prestaged_rows) = (
        sorted_inventory_rows(fenced),
        sorted_inventory_rows(prestaged),
    );
    assert_eq!(fenced_rows.len(), prestaged_rows.len());
    for ((fenced_route, fenced_nh, fenced_rule), (prestaged_route, prestaged_nh, prestaged_rule)) in
        fenced_rows.iter().zip(&prestaged_rows)
    {
        assert!(
            crate::manager::helpers::routes_equal(fenced_route, prestaged_route),
            "{fenced_route:?} vs {prestaged_route:?}"
        );
        assert_eq!(fenced_nh, prestaged_nh);
        assert_eq!(fenced_rule, prestaged_rule);
    }
    assert_eq!(prestaged.permit_totals, fenced.permit_totals);
    assert_eq!(prestaged.permit_by_source, fenced.permit_by_source);
}

fn authoritative_receipt_closes(r: &AuthoritativeTransitionReceipt) -> bool {
    r.registration_membership_us
        == r.registered_peer_source_membership_scan_us
            + r.policy_compare_install_us
            + r.destination_membership_us
        && r.total_us
            == r.remainder_us
                + [
                    r.precondition_us,
                    r.registration_membership_us,
                    r.cohort_partition_us,
                    r.cohort_precheck_us,
                    r.destination_build_us,
                    r.inventory_build_us,
                    r.membership_commit_us,
                    r.filtered_scope_build_us,
                    r.member_emit_state_us,
                    r.cohort_finalize_us,
                    r.fallback_regroup_us,
                    r.distribution_us,
                    r.duplicate_fallback_us,
                ]
                .into_iter()
                .sum::<u64>()
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "four generations pin the full receipt and wire contract"
)]
fn batched_authoritative_four_generations_emit_exact_terminal_receipts() {
    let a = rpol_community_chain(0xFDE8_0001);
    let b = rpol_community_chain(0xFDE8_0002);
    let mut fleet = batched_pcb_fleet_n(Some(&a), 320);
    for (generation, (policy, community, detached)) in [
        (&b, 0xFDE8_0002, false),
        (&b, 0xFDE8_0002, false),
        (&b, 0xFDE8_0002, true),
        (&a, 0xFDE8_0001, false),
    ]
    .into_iter()
    .enumerate()
    {
        let before = fleet.manager.authoritative_transition_receipts.len();
        let replacements = if detached {
            detached_rpol_replacements(&fleet.members, community)
        } else {
            batch_replacements(&fleet.members, policy)
        };
        fleet
            .manager
            .apply_export_policy_replacements_synchronously(replacements)
            .unwrap();
        assert_eq!(
            fleet.manager.authoritative_transition_receipts.len(),
            before + 1
        );
        let r = &fleet.manager.authoritative_transition_receipts[before];
        let changed = matches!(generation, 0 | 3);
        assert_eq!(
            (r.outcome, r.classification),
            ("committed", if changed { "shared" } else { "fallback" })
        );
        assert_eq!(
            (r.input_peers, r.present_peers, r.shared_cohorts),
            (320, 320, usize::from(changed))
        );
        assert_eq!(
            (r.shared_members, r.fallback_members, r.distribution_passes),
            if changed { (320, 0, 1) } else { (0, 320, 1) }
        );
        assert_eq!(
            (
                r.destination_ensures,
                r.destination_builds,
                r.destination_adoptions,
                r.membership_moves
            ),
            if changed {
                (1, 1, 0, 320)
            } else {
                (0, 0, 0, 0)
            }
        );
        assert_eq!(
            (
                r.inventory_announces,
                r.inventory_withdraws,
                r.inventory_supplements
            ),
            if changed { (321, 0, 1) } else { (0, 0, 0) }
        );
        assert_eq!(
            (r.filtered_scope_prefixes, r.filtered_scope_member_visits),
            if changed { (321, 102_720) } else { (0, 0) }
        );
        assert_eq!(
            (r.emits_attempted, r.emits_succeeded, r.emits_degraded),
            if changed { (320, 320, 0) } else { (0, 0, 0) }
        );
        assert_eq!(
            (
                r.policy_equality_attempts,
                r.policy_equality_equal,
                r.policy_equality_changed,
                r.membership_grouped,
                r.membership_ungrouped
            ),
            if changed {
                (320, 0, 320, 320, 0)
            } else {
                (320, 320, 0, 320, 0)
            }
        );
        assert_eq!(
            (
                r.rpol_shared_backing,
                r.rpol_detached_backing,
                r.detached_prefix_set_entries
            ),
            match generation {
                1 => (320, 0, 0),
                _ => (0, 320, 81_920),
            }
        );
        assert_eq!(
            (r.intern_candidates, r.intern_hits, r.intern_misses),
            match generation {
                0 | 3 => (639, 319, 1),
                _ => (320, 320, 0),
            }
        );
        assert_eq!(
            (
                r.tombstones,
                r.lagging_members,
                r.dirty_after,
                r.pending_after,
                r.filtered_state_before,
                r.filtered_state_after
            ),
            (0, 0, 0, 0, 0, 0)
        );
        assert_eq!(
            (
                r.dirty_before,
                r.pending_before,
                r.groups_before,
                r.groups_after
            ),
            (0, 0, 1, 1)
        );
        assert!(authoritative_receipt_closes(r));
        let destination = fleet.manager.grouped_member_of(fleet.members[0]).unwrap();
        let winner = fleet.manager.group_ribs[&destination]
            .table
            .get(&Prefix::V4(fleet.shared_prefix), 0)
            .unwrap()
            .peer;
        for (peer, receiver) in fleet.members.iter().zip(&mut fleet.receivers) {
            let updates: Vec<_> =
                std::iter::from_fn(|| receiver.try_recv().map(delivered).ok()).collect();
            assert_eq!(
                updates.len(),
                if changed {
                    if *peer == winner { 2 } else { 1 }
                } else {
                    0
                }
            );
            assert!(updates.iter().flat_map(|update| update.announce.iter()).all(|route| {
                route.attributes.iter().any(|attribute| {
                    matches!(attribute, PathAttribute::Communities(values) if values.contains(&community))
                })
            }));
        }
        assert!(
            fleet
                .members
                .iter()
                .all(|peer| !fleet.manager.dirty_peers.contains(peer))
        );
        assert!(fleet.manager.pending_regroup_baseline.is_empty());
        assert!(fleet.manager.pending_extra_withdraws.is_empty());
    }
    assert_eq!(fleet.manager.authoritative_transition_receipts.len(), 4);
}

#[test]
fn authoritative_rejected_and_duplicate_paths_emit_one_terminal_each() {
    let a = community_chain(0xFDE8_0001);
    let b = community_chain(0xFDE8_0002);
    let mut fleet = batched_pcb_fleet(Some(&a));
    fleet.manager.pending_clean_policy_transition =
        Some(super::distribution::PendingCleanPolicyTransition::new(
            batch_replacements(&fleet.members, &b),
            None,
        ));
    assert!(
        fleet
            .manager
            .apply_export_policy_replacements_synchronously(Vec::new())
            .is_err()
    );
    fleet.manager.pending_clean_policy_transition = None;
    let peer = fleet.members[0];
    fleet
        .manager
        .apply_export_policy_replacements_synchronously(vec![
            crate::update::PeerExportPolicyReplacement {
                original_registration: None,
                peer,
                export_policy: Some(b.clone()),
            },
            crate::update::PeerExportPolicyReplacement {
                original_registration: None,
                peer,
                export_policy: Some(a.clone()),
            },
        ])
        .unwrap();
    let receipts = &fleet.manager.authoritative_transition_receipts;
    assert_eq!(receipts.len(), 2);
    assert_eq!(
        (
            receipts[0].outcome,
            receipts[0].classification,
            receipts[0].failure_stage
        ),
        ("failed", "rejected", "precondition")
    );
    assert_eq!(
        (receipts[1].outcome, receipts[1].classification),
        ("committed", "duplicate-fallback")
    );
    assert!(receipts.iter().all(authoritative_receipt_closes));
}

#[test]
fn rollback_batch_reverses_order_reports_missing_and_rejects_duplicates() {
    use crate::update::{PeerExportPolicyReplacement, PeerExportPolicyRestoreReceipt};

    let prior = community_chain(0xFDE8_0001);
    let candidate = community_chain(0xFDE8_0002);
    let mut fleet = batched_pcb_fleet(Some(&candidate));
    let missing = peer_v4(Ipv4Addr::new(10, 99, 0, 1));
    let supplied = vec![
        PeerExportPolicyReplacement {
            original_registration: None,
            peer: fleet.members[0],
            export_policy: Some(prior.clone()),
        },
        PeerExportPolicyReplacement {
            original_registration: None,
            peer: fleet.members[1],
            export_policy: Some(prior.clone()),
        },
        PeerExportPolicyReplacement {
            original_registration: None,
            peer: missing,
            export_policy: Some(prior.clone()),
        },
    ];
    let receipts = fleet
        .manager
        .restore_export_policy_replacements_synchronously(supplied)
        .unwrap();
    assert_eq!(
        receipts,
        vec![
            PeerExportPolicyRestoreReceipt::NotFound { peer: missing },
            PeerExportPolicyRestoreReceipt::Restored {
                original_matched: false,
                peer: fleet.members[1]
            },
            PeerExportPolicyRestoreReceipt::Restored {
                original_matched: false,
                peer: fleet.members[0]
            },
        ]
    );
    for peer in &fleet.members[..2] {
        assert_eq!(
            fleet.manager.export_chains.get(peer),
            Some(&Some(prior.clone()))
        );
    }

    let duplicate = fleet.members[0];
    let before = fleet.manager.export_chains[&duplicate].clone();
    let error = fleet
        .manager
        .restore_export_policy_replacements_synchronously(vec![
            PeerExportPolicyReplacement {
                original_registration: None,
                peer: duplicate,
                export_policy: Some(candidate.clone()),
            },
            PeerExportPolicyReplacement {
                original_registration: None,
                peer: duplicate,
                export_policy: None,
            },
        ])
        .expect_err("duplicates must reject before the first mutation");
    assert!(error.to_string().contains("duplicate peer"));
    assert_eq!(fleet.manager.export_chains[&duplicate], before);
}

/// The canonical batched cohort: every member of one per-client-best
/// group moves to a fresh chain in ONE command with ZERO per-member
/// resync passes — the shared payload is one `Arc` and one encode cell
/// across the cohort, split horizon rides `announce_source_exclusion`,
/// and the winner's source receives its lane substitution as a
/// member-scoped supplement.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one scenario pins topology, payload sharing, supplements, counters, and pass count together"
)]
fn batched_authoritative_pcb_cohort_commits_in_one_shared_transition() {
    let old_policy = community_chain(0xFDE8_0001);
    let next_policy = community_chain(0xFDE8_0002);
    let mut fleet = batched_pcb_fleet(Some(&old_policy));
    let source_gid = fleet.manager.grouped_member_of(fleet.members[0]).unwrap();
    let permitted_before: Vec<u64> = fleet
        .members
        .iter()
        .map(|peer| {
            fleet
                .manager
                .export_policy_counters
                .get(peer)
                .map_or(0, |stats| stats.snapshot().export_policy_routes_permitted)
        })
        .collect();
    let passes_before = fleet.manager.adj_rib_out_commit_stats.metrics_handle_clones;
    let probes_before = fleet.probes.load(Ordering::Relaxed);
    let reuses_before = fleet.reuses.load(Ordering::Relaxed);

    let (reply, mut response) = oneshot::channel();
    fleet
        .manager
        .handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements: batch_replacements(&fleet.members, &next_policy),
            reply,
        });
    assert_eq!(response.try_recv().unwrap(), Ok(vec![]));
    super::assert_paced_fallbacks(&fleet.manager.metrics, &[]);

    // One batch, every member on the shared transition, no fallback —
    // and ZERO distribution passes: the wire delta was derived and
    // enqueued inside the batch, so nothing was left dirty to resync.
    let stats = fleet.manager.policy_transition_stats;
    assert_eq!(stats.batched_authoritative_batches, 1);
    assert_eq!(stats.batched_authoritative_shared_members, 4);
    assert_eq!(stats.batched_authoritative_fallback_members, 0);
    assert_eq!(
        fleet.manager.adj_rib_out_commit_stats.metrics_handle_clones, passes_before,
        "the batched transition must not fall back to per-member resync passes"
    );

    // Final topology: one destination group holding all four members,
    // per-client-best, with the shared prefix's lane intact.
    let destination_gid = fleet.manager.grouped_member_of(fleet.members[0]).unwrap();
    assert_ne!(source_gid, destination_gid);
    assert_eq!(
        fleet.manager.group_ribs.len(),
        1,
        "source group must be dropped"
    );
    let group = &fleet.manager.group_ribs[&destination_gid];
    assert!(group.per_client_best);
    assert_eq!(group.members.len(), 4);
    assert_eq!(group.table.len(), 5);
    let winner = group
        .table
        .get(&Prefix::V4(fleet.shared_prefix), 0)
        .unwrap()
        .peer;
    assert_eq!(group.lane_counts.get(&winner), Some(&[1, 0]));
    for peer in &fleet.members {
        assert_eq!(
            fleet.manager.grouped_member_of(*peer),
            Some(destination_gid)
        );
        assert!(!fleet.manager.dirty_peers.contains(peer));
    }

    // Wire shape: one shared envelope per member — the SAME announce Arc
    // and encode cell, split horizon via the exclusion — plus exactly
    // one lane supplement toward the winner's source.
    let mut shared_announces = Vec::new();
    let mut shared_cells = Vec::new();
    for (index, receiver) in fleet.receivers.iter_mut().enumerate() {
        let member = fleet.members[index];
        let shared = receiver.try_recv().map(delivered).unwrap();
        assert_eq!(shared.announce_source_exclusion, Some(member));
        assert_eq!(
            shared.announce.len(),
            5,
            "marker-style change re-announces every slot"
        );
        assert_eq!(shared.unicast_withdrawals().count(), 0);
        assert!(
            shared
                .announce
                .iter()
                .all(|route| route.attributes.iter().any(|attribute| {
                    matches!(attribute, PathAttribute::Communities(values) if values.contains(&0xFDE8_0002))
                })),
            "shared payload must carry the destination chain's output"
        );
        shared_cells.push(shared.shared_group_encode.clone().unwrap());
        shared_announces.push(shared.announce.clone());
        if member == winner {
            let supplement = receiver.try_recv().map(delivered).unwrap();
            assert_eq!(supplement.announce_source_exclusion, None);
            assert_eq!(supplement.announce.len(), 1);
            assert_eq!(
                supplement.announce[0].prefix,
                Prefix::V4(fleet.shared_prefix)
            );
            assert_ne!(
                supplement.announce[0].peer, winner,
                "the lane substitutes the runner-up"
            );
            assert_eq!(supplement.unicast_withdrawals().count(), 0);
        }
        assert!(
            receiver.try_recv().map(delivered).is_err(),
            "no further envelopes: the batch emits at most shared + supplement"
        );
    }
    assert!(
        shared_announces
            .iter()
            .all(|announce| Arc::ptr_eq(announce, &shared_announces[0])),
        "one announce payload shared across the cohort"
    );
    assert!(
        shared_cells
            .iter()
            .all(|cell| Arc::ptr_eq(cell, &shared_cells[0])),
        "one encode cell shared across the cohort"
    );

    // Exact-export cost shape: ONE full probe of the shared payload (5
    // candidates) plus the winner's one-route supplement probe; every
    // other member proves only the reused maximum.
    assert_eq!(fleet.probes.load(Ordering::Relaxed) - probes_before, 6);
    assert_eq!(fleet.reuses.load(Ordering::Relaxed) - reuses_before, 3);

    // Counter replay parity with the join-time fold: every member's
    // adv(m) is 4 slots (3 other own-prefixes + the shared slot — the
    // winner substituting its lane entry), replayed as permits.
    for (index, peer) in fleet.members.iter().enumerate() {
        let permitted = fleet
            .manager
            .export_policy_counters
            .get(peer)
            .map_or(0, |stats| stats.snapshot().export_policy_routes_permitted);
        assert_eq!(
            permitted - permitted_before[index],
            4,
            "member {peer} replays totals − own + lane"
        );
    }
}

#[test]
fn held_policy_move_replays_a_newly_permitted_alternate_on_release() {
    assert_held_alternate(false);
}

#[test]
fn held_policy_restore_replays_a_newly_permitted_alternate_on_release() {
    assert_held_alternate(true);
}

#[expect(
    clippy::too_many_lines,
    reason = "one receiver follows a single policy move from its actual OLD advertisements to released attributes"
)]
fn assert_held_alternate(restore: bool) {
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    let key = Prefix::V4(prefix);
    let old = deny_prefixes_chain(&[key]);
    let mut statement = deny_statement(prefix);
    statement.action = PolicyAction::Permit;
    statement.modifications.communities_add.push(0xFDE8_0002);
    let new = PolicyChain::new(vec![Policy {
        entries: vec![statement],
        default_action: PolicyAction::Permit,
    }]);
    let mut fleet = batched_pcb_fleet(Some(if restore { &new } else { &old }));
    let incumbent = fleet.members[3];
    let manager = &mut fleet.manager;
    if !restore {
        assert_eq!(
            manager
                .apply_export_policy_replacements_deferring_residual(batch_replacements(
                    &[incumbent],
                    &new
                ))
                .unwrap(),
            [] as [PeerId; 0]
        );
    }
    let destination = manager.grouped_member_of(incumbent).unwrap();
    let winner = manager.group_ribs[&destination]
        .table
        .get(&key, 0)
        .unwrap()
        .peer;
    let alternate = fleet.members[..2]
        .iter()
        .copied()
        .find(|&peer| peer != winner)
        .unwrap();
    let index = fleet
        .members
        .iter()
        .position(|&peer| peer == winner)
        .unwrap();
    if restore {
        assert_eq!(
            manager
                .apply_export_policy_replacements_deferring_residual(batch_replacements(
                    &[winner],
                    &old
                ))
                .unwrap(),
            [] as [PeerId; 0]
        );
        let mut withdrawn = false;
        while let Ok(update) = fleet.receivers[index].try_recv().map(delivered) {
            withdrawn |= update.unicast_withdrawals().any(|&id| id == (key, 0));
        }
        assert!(withdrawn, "the no-hold forward move removed the alternate");
    }
    let waiter = Ipv4Addr::new(192, 0, 2, 83);
    let family = (Afi::Ipv4, Safi::Unicast);
    fleet.manager = fleet
        .manager
        .with_selection_deferral(crate::SelectionDeferralConfig {
            timeout: Duration::from_secs(60),
            waiters: vec![crate::SelectionDeferralWaiterConfig {
                peer: peer_v4(waiter).into(),
                families: vec![family],
            }],
        });
    let manager = &mut fleet.manager;
    let _waiter_rx =
        super::selection_deferral_dirty_rtbh::connect(manager, waiter, 64, true, false);
    assert!(manager.selection_deferred(family));
    if restore {
        manager.owe_eor(winner, family);
    }
    assert!(
        !manager
            .initial_group_admitted(winner)
            .unwrap()
            .contains(&ExactExportKey::Unicast(key, 0))
    );
    let replacements = batch_replacements(&[winner], &new);
    if restore {
        assert_eq!(
            manager
                .restore_export_policy_replacements_deferring_residual(replacements)
                .unwrap(),
            [crate::update::PeerExportPolicyRestoreReceipt::Restored {
                peer: winner,
                original_matched: false,
            }]
        );
    } else {
        assert_eq!(
            manager
                .apply_export_policy_replacements_deferring_residual(replacements)
                .unwrap(),
            [] as [PeerId; 0]
        );
    }
    assert_eq!(
        manager
            .authoritative_transition_receipts
            .last()
            .unwrap()
            .shared_members,
        1
    );
    let received = |rx: &mut mpsc::Receiver<OutboundRouteUpdate>| {
        let (mut routes, mut markers) = (0, 0);
        while let Ok(update) = rx.try_recv().map(delivered) {
            assert!(
                update
                    .unicast_withdrawals()
                    .all(|(prefix, _)| *prefix != key),
                "the receiver never held a route to withdraw here"
            );
            for row in update.announce.iter().filter(|row| {
                row.prefix == key && Some(row.peer) != update.announce_source_exclusion
            }) {
                assert_eq!(markers, 0, "the family's End-of-RIB overtook its route");
                assert_eq!((row.peer, row.path_id), (alternate, 0));
                assert!(row.communities().contains(&0xFDE8_0002));
                routes += 1;
            }
            markers += update
                .end_of_rib
                .iter()
                .filter(|&&marker| marker == family)
                .count();
        }
        (routes, markers)
    };
    assert_eq!(
        received(&mut fleet.receivers[index]),
        (0, 0),
        "the alternate or its marker reached the receiver before release"
    );
    if restore {
        manager.expire_selection_deferral();
    } else {
        manager.handle_update(RibUpdate::EndOfRib {
            peer: peer_v4(waiter),
            session_id: 83,
            afi: family.0,
            safi: family.1,
        });
    }
    while manager.unicast_release_runnable() {
        manager.advance_unicast_release();
    }
    for _ in 0..4 {
        if manager.next_late_release_join().is_none() {
            break;
        }
        manager.recover_late_release_join();
    }
    let (routes, markers) = received(&mut fleet.receivers[index]);
    assert!(routes > 0, "release must send the permitted alternate");
    assert_eq!(markers, usize::from(restore));
}

/// The batched wire delta is O(actual policy diff), not O(table): a
/// chain change touching one prefix announces exactly that slot (and
/// its lane substitution toward the winner's source) — every unchanged
/// slot is equality-suppressed out of the shared payload.
#[test]
fn batched_authoritative_apply_announces_only_changed_slots() {
    let mut fleet = batched_pcb_fleet(None);
    let shared_prefix = fleet.shared_prefix;
    let mut statement = deny_statement(shared_prefix);
    statement.action = PolicyAction::Permit;
    statement.modifications.communities_add.push(0xFDE8_0002);
    let next_policy = PolicyChain::new(vec![Policy {
        entries: vec![statement],
        default_action: PolicyAction::Permit,
    }]);
    // Represent earlier refusals through the ordinary ledger writer. The
    // shared winner's source receives this key only in its lane supplement.
    let changed = ExactExportKey::Unicast(Prefix::V4(shared_prefix), 0);
    let kept = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 55), 32);
    distribute_direct_route(&mut fleet.manager, Ipv4Addr::new(192, 0, 2, 9), kept);
    for receiver in &mut fleet.receivers {
        while receiver.try_recv().is_ok() {}
    }
    let untouched = ExactExportKey::Unicast(Prefix::V4(kept), 0);
    for &peer in &fleet.members {
        for key in [&changed, &untouched] {
            fleet
                .manager
                .set_exact_export_rejection(peer, key.clone(), true);
        }
    }
    let work_before = reserved_refusals::work();
    let passes_before = fleet.manager.adj_rib_out_commit_stats.metrics_handle_clones;

    let (reply, mut response) = oneshot::channel();
    fleet
        .manager
        .handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements: batch_replacements(&fleet.members, &next_policy),
            reply,
        });
    assert_eq!(response.try_recv().unwrap(), Ok(vec![]));

    let work_after = reserved_refusals::work();
    assert_eq!(work_after[3] - work_before[3], 1, "one private supplement");
    assert_eq!(
        work_after[4] - work_before[4],
        4,
        "one real clear per member"
    );
    assert_eq!(
        work_after[5] - work_before[5],
        4,
        "only untouched records recounted"
    );
    for peer in &fleet.members {
        assert_eq!(
            fleet.manager.peer_unexportable[peer],
            HashSet::from([untouched.clone()])
        );
    }
    let stats = fleet.manager.policy_transition_stats;
    assert_eq!(stats.batched_authoritative_shared_members, 4);
    assert_eq!(stats.batched_authoritative_fallback_members, 0);
    assert_eq!(
        fleet.manager.adj_rib_out_commit_stats.metrics_handle_clones,
        passes_before
    );

    let destination_gid = fleet.manager.grouped_member_of(fleet.members[0]).unwrap();
    let winner = fleet.manager.group_ribs[&destination_gid]
        .table
        .get(&Prefix::V4(shared_prefix), 0)
        .unwrap()
        .peer;
    for (index, receiver) in fleet.receivers.iter_mut().enumerate() {
        let member = fleet.members[index];
        let shared = receiver.try_recv().map(delivered).unwrap();
        assert_eq!(
            shared.announce.len(),
            1,
            "only the changed slot is announced — O(changed), not O(table)"
        );
        assert_eq!(shared.announce[0].prefix, Prefix::V4(shared_prefix));
        assert_eq!(shared.announce_source_exclusion, Some(member));
        assert_eq!(shared.unicast_withdrawals().count(), 0);
        if member == winner {
            let supplement = receiver.try_recv().map(delivered).unwrap();
            assert_eq!(supplement.announce.len(), 1);
            assert_eq!(supplement.announce[0].prefix, Prefix::V4(shared_prefix));
        }
        assert!(receiver.try_recv().map(delivered).is_err());
    }
}

/// Failure injection: an unregistered peer in the batch is skipped
/// (serial-loop parity), and a member whose outbound channel is gone
/// still commits its policy and membership — delivery degrades to the
/// established dead-channel handling, never a partial-state error.
#[test]
fn batched_authoritative_apply_skips_unregistered_and_degrades_dead_channels() {
    let old_policy = community_chain(0xFDE8_0001);
    let next_policy = community_chain(0xFDE8_0002);
    let mut fleet = batched_pcb_fleet(Some(&old_policy));
    // Kill the last member's outbound channel before the batch.
    let dead = fleet.members[3];
    let key = ExactExportKey::Unicast(Prefix::V4(fleet.shared_prefix), 0);
    fleet
        .manager
        .set_exact_export_rejection(dead, key.clone(), true);
    drop(fleet.receivers.pop().unwrap());
    let unregistered = peer_v4(Ipv4Addr::new(10, 40, 9, 9));
    let mut replacements = batch_replacements(&fleet.members, &next_policy);
    replacements.push(crate::update::PeerExportPolicyReplacement {
        original_registration: None,
        peer: unregistered,
        export_policy: Some(next_policy.clone()),
    });

    let (reply, mut response) = oneshot::channel();
    fleet
        .manager
        .handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements,
            reply,
        });
    assert_eq!(response.try_recv().unwrap(), Ok(vec![]));

    let stats = fleet.manager.policy_transition_stats;
    assert_eq!(stats.batched_authoritative_batches, 1);
    assert_eq!(stats.batched_authoritative_shared_members, 4);
    assert!(
        !fleet
            .manager
            .update_groups
            .members
            .contains_key(&unregistered)
    );
    // The dead-channel member's state committed with the cohort; its
    // emission was dropped through the established gone-channel path
    // (no dirty retry against a channel that can never accept).
    let destination_gid = fleet.manager.grouped_member_of(fleet.members[0]).unwrap();
    assert_eq!(fleet.manager.grouped_member_of(dead), Some(destination_gid));
    assert!(!fleet.manager.dirty_peers.contains(&dead));
    assert!(fleet.manager.peer_unexportable[&dead].contains(&key));
    for receiver in &mut fleet.receivers {
        let shared = receiver.try_recv().map(delivered).unwrap();
        assert_eq!(shared.announce.len(), 5);
    }
}

/// A policy rollback rejoins the prior group while one unchanged member
/// still owns it. Its table and counter instance are already authoritative;
/// only movers receive the shared old-to-new inventory.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "the rollback regression pins exact inventories, incumbent isolation, and shared encoding together"
)]
fn batched_authoritative_rollback_shares_an_occupied_destination() {
    let old_policy = rpol_community_chain(0xFDE8_0001);
    let next_policy = rpol_community_chain(0xFDE8_0002);
    let mut fleet = batched_pcb_fleet(Some(&old_policy));
    let incumbent = fleet.members[3];
    let movers = &fleet.members[..3];
    let destination = fleet.manager.grouped_member_of(incumbent).unwrap();
    let inventory = |routes: Vec<Route>| {
        routes
            .into_iter()
            .map(|route| (route.prefix, (route.peer, route.next_hop, route.attributes)))
            .collect::<HashMap<_, _>>()
    };
    let prior_views: Vec<_> = fleet
        .members
        .iter()
        .map(|peer| inventory(fleet.manager.grouped_advertised_routes(*peer).unwrap()))
        .collect();
    assert!(prior_views.iter().all(|view| view.len() == 4));

    fleet
        .manager
        .apply_export_policy_replacements_synchronously(batch_replacements(movers, &next_policy))
        .unwrap();
    assert_eq!(fleet.manager.group_ribs[&destination].members.len(), 1);
    for receiver in &mut fleet.receivers[..3] {
        assert!(receiver.try_recv().map(delivered).is_ok());
        while receiver.try_recv().map(delivered).is_ok() {}
    }
    assert!(fleet.receivers[3].try_recv().map(delivered).is_err());
    let incumbent_stats = fleet.manager.export_policy_counters[&incumbent].snapshot();
    let hits = Arc::clone(
        fleet.manager.export_chains[&incumbent]
            .as_ref()
            .unwrap()
            .hit_counters(),
    );
    let prior_hits = (hits.evals(), hits.snapshot());
    let prior_tombstones = fleet.manager.group_ribs[&destination].tombstones.clone();
    let prior_dirty = fleet.manager.group_ribs[&destination].dirty_members.clone();
    let passes_before = fleet.manager.adj_rib_out_commit_stats.metrics_handle_clones;
    let shared_before = fleet
        .manager
        .policy_transition_stats
        .batched_authoritative_shared_members;
    let fallback_before = fleet
        .manager
        .policy_transition_stats
        .batched_authoritative_fallback_members;

    fleet
        .manager
        .apply_export_policy_replacements_synchronously(batch_replacements(movers, &old_policy))
        .unwrap();

    assert_eq!(
        fleet
            .manager
            .policy_transition_stats
            .batched_authoritative_shared_members
            - shared_before,
        3,
        "returning to an occupied destination must share the movers' transition"
    );
    assert_eq!(
        fleet
            .manager
            .policy_transition_stats
            .batched_authoritative_fallback_members,
        fallback_before
    );
    assert_eq!(
        fleet.manager.adj_rib_out_commit_stats.metrics_handle_clones,
        passes_before
    );
    let receipt = fleet
        .manager
        .authoritative_transition_receipts
        .last()
        .unwrap();
    assert_eq!(
        (
            receipt.destination_ensures,
            receipt.destination_builds,
            receipt.destination_adoptions
        ),
        (0, 0, 1)
    );
    assert_eq!(fleet.manager.group_ribs.len(), 1);
    assert_eq!(fleet.manager.group_ribs[&destination].members.len(), 4);
    assert_eq!(
        fleet.manager.group_ribs[&destination].tombstones,
        prior_tombstones
    );
    assert_eq!(
        fleet.manager.group_ribs[&destination].dirty_members,
        prior_dirty
    );
    assert_eq!(
        fleet.manager.export_policy_counters[&incumbent].snapshot(),
        incumbent_stats
    );
    assert_eq!(
        (hits.evals(), hits.snapshot()),
        prior_hits,
        "do not restage the occupied group"
    );
    assert_eq!(
        inventory(fleet.manager.grouped_advertised_routes(incumbent).unwrap()),
        prior_views[3]
    );
    assert!(
        fleet.receivers[3].try_recv().map(delivered).is_err(),
        "no incumbent emission"
    );
    let mut payloads = Vec::new();
    let mut encodes = Vec::new();
    for (index, peer) in movers.iter().enumerate() {
        assert_eq!(fleet.manager.grouped_member_of(*peer), Some(destination));
        assert!(Arc::ptr_eq(
            fleet.manager.export_chains[peer]
                .as_ref()
                .unwrap()
                .hit_counters(),
            &hits
        ));
        let updates: Vec<_> =
            std::iter::from_fn(|| fleet.receivers[index].try_recv().map(delivered).ok()).collect();
        let shared = updates
            .first()
            .expect("restored marker needs an announcement");
        payloads.push(Arc::clone(&shared.announce));
        encodes.push(Arc::clone(
            shared
                .shared_group_encode
                .as_ref()
                .expect("shared encoding"),
        ));
        let mut restored = HashMap::new();
        for update in updates {
            for (prefix, _) in update.unicast_withdrawals().copied().collect::<Vec<_>>() {
                restored.remove(&prefix);
            }
            for route in update.announce.iter() {
                if update.announce_source_exclusion != Some(route.peer) {
                    restored.insert(
                        route.prefix,
                        (route.peer, route.next_hop, Arc::clone(&route.attributes)),
                    );
                }
            }
        }
        assert_eq!(
            restored, prior_views[index],
            "exact restored member inventory"
        );
        assert_eq!(
            inventory(fleet.manager.grouped_advertised_routes(*peer).unwrap()),
            prior_views[index]
        );
    }
    assert!(
        payloads
            .iter()
            .all(|payload| Arc::ptr_eq(payload, &payloads[0]))
    );
    assert!(
        encodes
            .iter()
            .all(|encode| Arc::ptr_eq(encode, &encodes[0]))
    );
    assert!(fleet.manager.pending_regroup_baseline.is_empty());
    assert!(fleet.manager.pending_extra_withdraws.is_empty());
    assert!(fleet.manager.dirty_peers.is_empty());
}

/// An incumbent keeps its withdrawal debt while other members move. The
/// next tick retries it when writable and retains its debt when blocked.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "the same real missed withdrawal verifies successful and blocked incumbent retry"
)]
fn batched_authoritative_occupied_destination_leaves_incumbent_retry_to_tick() {
    for blocked in [false, true] {
        let old_policy = community_chain(0xFDE8_0001);
        let next_policy = community_chain(0xFDE8_0002);
        let mut fleet = batched_pcb_fleet(Some(&old_policy));
        let incumbent = fleet.members[3];
        let movers = &fleet.members[..3];
        fleet
            .manager
            .apply_export_policy_replacements_synchronously(batch_replacements(
                movers,
                &next_policy,
            ))
            .unwrap();
        for receiver in &mut fleet.receivers {
            while receiver.try_recv().map(delivered).is_ok() {}
        }
        let destination = fleet.manager.grouped_member_of(incumbent).unwrap();
        let sender = fleet.manager.outbound_peers[&incumbent].clone();
        while sender.try_send(OutboundRouteUpdate::default()).is_ok() {}
        let withdrawn = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 0, 0), 24));
        fleet.manager.handle_update(RibUpdate::RoutesReceived {
            peer: movers[0],
            session_id: 0,
            announced: vec![],
            withdrawn: vec![(withdrawn, 0)],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        });
        while fleet.manager.process_next_route_chunk() {}
        assert!(fleet.manager.dirty_peers.contains(&incumbent));
        assert!(
            fleet.manager.group_ribs[&destination]
                .tombstones
                .contains(&(withdrawn, 0))
        );
        let tombstones = fleet.manager.group_ribs[&destination].tombstones.clone();
        for receiver in &mut fleet.receivers[..3] {
            while receiver.try_recv().map(delivered).is_ok() {}
        }
        if !blocked {
            while fleet.receivers[3].try_recv().map(delivered).is_ok() {}
        }
        let queued = fleet.receivers[3].len();
        let shared_before = fleet
            .manager
            .policy_transition_stats
            .batched_authoritative_shared_members;
        let fallback_before = fleet
            .manager
            .policy_transition_stats
            .batched_authoritative_fallback_members;
        fleet
            .manager
            .apply_export_policy_replacements_synchronously(batch_replacements(movers, &old_policy))
            .unwrap();
        assert_eq!(
            fleet
                .manager
                .policy_transition_stats
                .batched_authoritative_shared_members
                - shared_before,
            3
        );
        assert_eq!(
            fleet
                .manager
                .policy_transition_stats
                .batched_authoritative_fallback_members,
            fallback_before
        );
        for receiver in &mut fleet.receivers[..3] {
            let shared = receiver.try_recv().map(delivered).unwrap();
            assert!(shared.shared_group_encode.is_some());
        }
        assert!(fleet.manager.dirty_peers.contains(&incumbent));
        assert_eq!(fleet.receivers[3].len(), queued);
        assert_eq!(
            fleet.manager.group_ribs[&destination].tombstones,
            tombstones
        );

        fleet.manager.resync_dirty_peers_bounded();
        assert_eq!(fleet.manager.dirty_peers.contains(&incumbent), blocked);
        assert_eq!(
            fleet.manager.group_ribs[&destination]
                .dirty_members
                .contains(&incumbent),
            blocked
        );
        if blocked {
            assert_eq!(
                fleet.receivers[3].len(),
                queued,
                "full incumbent channel stays untouched"
            );
            assert_eq!(
                fleet.manager.group_ribs[&destination].tombstones,
                tombstones
            );
        } else {
            let retry = fleet.receivers[3]
                .try_recv()
                .map(delivered)
                .expect("the existing debt still gets its retry");
            assert!(retry.shared_group_encode.is_none());
            assert!(
                retry
                    .unicast_withdrawals()
                    .copied()
                    .collect::<Vec<_>>()
                    .contains(&(withdrawn, 0))
            );
            assert!(fleet.receivers[3].try_recv().map(delivered).is_err());
            assert!(fleet.manager.group_ribs[&destination].tombstones.is_empty());
        }
    }
}

/// Restored dataset handles can make an occupied table stale before the
/// generation's explicit dependent re-evaluation. Do not share that view.
#[test]
fn batched_authoritative_occupied_dataset_transition_keeps_fallback() {
    use rustbgpd_policy::datasets::{DatasetBindings, DatasetData, DatasetHandle, DatasetKind};
    use rustbgpd_policy::rpol::RpolFile;
    use rustbgpd_policy::sets::{PrefixSet, PrefixSetEntry, SetStore};

    for dataset_destination in [true, false] {
        let handle = Arc::new(DatasetHandle::new(
            "allowed",
            DatasetKind::Prefix,
            DatasetData::Prefix(PrefixSet::new([PrefixSetEntry {
                prefix: Prefix::V4(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0)),
                ge: None,
                le: Some(32),
            }])),
        ));
        let mut bindings = DatasetBindings::new();
        bindings.insert(Arc::clone(&handle));
        let compiled = RpolFile::parse(
        "dataset prefix-set allowed\npolicy p { term t { if route.prefix in allowed { accept } reject } }",
    ).unwrap().compile_policy_bound("p", &[], &mut SetStore::new(), &bindings).unwrap().unwrap();
        let dataset_policy =
            PolicyChain::from_named(vec![rustbgpd_policy::NamedPolicy::from_rpol(
                "p".to_string(),
                Arc::new(compiled),
            )]);
        let marker_policy = community_chain(0xFDE8_0002);
        let (old_policy, next_policy) = if dataset_destination {
            (dataset_policy, marker_policy)
        } else {
            (marker_policy, dataset_policy)
        };
        let mut fleet = batched_pcb_fleet(Some(&old_policy));
        let incumbent = fleet.members[3];
        let movers = &fleet.members[..3];
        fleet
            .manager
            .apply_export_policy_replacements_synchronously(batch_replacements(
                movers,
                &next_policy,
            ))
            .unwrap();
        for receiver in &mut fleet.receivers {
            while receiver.try_recv().map(delivered).is_ok() {}
        }
        assert_eq!(
            handle.refresh(DatasetData::Prefix(PrefixSet::new([]))),
            Some(2)
        );
        let shared_before = fleet
            .manager
            .policy_transition_stats
            .batched_authoritative_shared_members;
        let fallback_before = fleet
            .manager
            .policy_transition_stats
            .batched_authoritative_fallback_members;
        fleet
            .manager
            .apply_export_policy_replacements_synchronously(batch_replacements(movers, &old_policy))
            .unwrap();
        assert_eq!(
            fleet
                .manager
                .policy_transition_stats
                .batched_authoritative_shared_members,
            shared_before
        );
        assert_eq!(
            fleet
                .manager
                .policy_transition_stats
                .batched_authoritative_fallback_members
                - fallback_before,
            3
        );
        assert_eq!(
            authoritative_cohort::refusal_count(&fleet.manager, "ineligible_shape"),
            1.0
        );
        assert!(
            fleet.receivers[3].try_recv().map(delivered).is_err(),
            "no silent restage of the incumbent"
        );
        assert_eq!(fleet.manager.grouped_advertised_count(incumbent), Some(4));
        if !dataset_destination {
            continue;
        }
        // The generation's separate dependent refresh remains responsible for
        // this mutable input, including withdrawals toward the incumbent.
        let (reply, mut response) = oneshot::channel();
        fleet
            .manager
            .handle_update(RibUpdate::ReevaluatePeerExportPolicies {
                peers: fleet.members.clone(),
                swaps: None,
                reply,
            });
        assert_eq!(response.try_recv().unwrap(), Ok(()));
        for peer in &fleet.members {
            assert_eq!(fleet.manager.grouped_advertised_count(*peer), Some(0));
        }
        let withdrawn = fleet.receivers[3].try_recv().map(delivered).unwrap();
        assert!(withdrawn.unicast_withdrawals().count() >= 4);
    }
}

#[test]
fn batched_authoritative_occupied_destination_resyncs_a_lagging_mover() {
    let old_policy = community_chain(0xFDE8_0001);
    let next_policy = community_chain(0xFDE8_0002);
    let mut fleet = batched_pcb_fleet(Some(&old_policy));
    let movers = &fleet.members[..3];
    fleet
        .manager
        .apply_export_policy_replacements_synchronously(batch_replacements(movers, &next_policy))
        .unwrap();
    for receiver in &mut fleet.receivers {
        while receiver.try_recv().map(delivered).is_ok() {}
    }
    let lagging = movers[1];
    let sender = fleet.manager.outbound_peers[&lagging].clone();
    while sender.try_send(OutboundRouteUpdate::default()).is_ok() {}
    let withdrawn = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 0, 0), 24));
    fleet.manager.handle_update(RibUpdate::RoutesReceived {
        peer: movers[0],
        session_id: 0,
        announced: vec![],
        withdrawn: vec![(withdrawn, 0)],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    while fleet.manager.process_next_route_chunk() {}
    assert!(fleet.manager.dirty_peers.contains(&lagging));
    for receiver in &mut fleet.receivers {
        while receiver.try_recv().map(delivered).is_ok() {}
    }
    fleet
        .manager
        .apply_export_policy_replacements_synchronously(batch_replacements(movers, &old_policy))
        .unwrap();
    let receipt = fleet
        .manager
        .authoritative_transition_receipts
        .last()
        .unwrap();
    assert_eq!(
        (
            receipt.shared_members,
            receipt.lagging_members,
            receipt.emits_attempted
        ),
        (3, 1, 2)
    );
    let retry = fleet.receivers[1].try_recv().map(delivered).unwrap();
    assert!(
        retry.shared_group_encode.is_none(),
        "lagging mover cannot consume only the shared delta"
    );
    assert!(
        retry
            .unicast_withdrawals()
            .copied()
            .collect::<Vec<_>>()
            .contains(&(withdrawn, 0)),
        "missed source-group withdrawal must survive the move"
    );
    assert!(
        retry
            .announce
            .iter()
            .all(|route| route.communities().contains(&0xFDE8_0001))
    );
    assert!(fleet.receivers[1].try_recv().map(delivered).is_err());
    for index in [0, 2] {
        assert!(
            fleet.receivers[index]
                .try_recv()
                .map(delivered)
                .unwrap()
                .shared_group_encode
                .is_some()
        );
    }
    assert!(fleet.receivers[3].try_recv().map(delivered).is_err());
    assert!(!fleet.manager.dirty_peers.contains(&lagging));
    assert!(!fleet.manager.pending_extra_withdraws.contains_key(&lagging));
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "the regression holds real replacement interiors and checks frozen replies plus owner and ordinary-channel fences"
)]
fn replacement_summaries_answer_frozen_interiors_before_restore_or_apply_ack() {
    use crate::update::RibSummaryQuery;

    for operation in ["apply", "restore", "reevaluate"] {
        let cases = if operation == "reevaluate" {
            vec![("dataset_staging", community_chain(0xFDE8_0001))]
        } else {
            vec![
                ("shared_inventory", community_chain(0xFDE8_0002)),
                ("fallback_baseline", peer_context_chain()),
            ]
        };
        for (stage, next) in cases {
            let old = community_chain(0xFDE8_0001);
            let mut fleet = replacement_readiness_fleet(&old);
            let expected_rows: Vec<_> = fleet
                .members
                .iter()
                .map(|peer| fleet.manager.neighbor_rib_snapshot(*peer))
                .collect();
            let expected_comparison = fleet
                .manager
                .update_group_comparison(fleet.members[0], fleet.members[1]);
            // The export roster is not a frozen projection: during the
            // synchronous replacement it keeps designating the instances of
            // the last completed operation (ADR-0136).
            fleet.manager.publish_export_roster();
            let roster = fleet.manager.export_roster();
            let designated = |roster: &crate::export_roster::ExportRoster| {
                let peers: Vec<_> = roster
                    .peers()
                    .iter()
                    .map(|(peer, counters)| (*peer, counters.as_ref().map(|c| c.id())))
                    .collect();
                (roster.version(), peers)
            };
            let expected_roster = designated(&roster.load());
            let (summary_tx, summary_rx) = mpsc::channel(8);
            fleet.manager.summary_rx = Some(summary_rx);
            let (query_tx, query_rx) = mpsc::channel(1);
            fleet.manager.query_rx = query_rx;
            let (general_reply, general_response) = oneshot::channel();
            query_tx
                .try_send(RibUpdate::QueryLocRibCount {
                    reply: general_reply,
                })
                .unwrap();
            let general_response = Arc::new(Mutex::new(general_response));
            let (mutation_tx, mutation_rx) = mpsc::channel(1);
            fleet.manager.rx = mutation_rx;
            let (mutation_reply, _mutation_response) = oneshot::channel();
            mutation_tx
                .try_send(RibUpdate::QueryLocRibCount {
                    reply: mutation_reply,
                })
                .unwrap();
            let (neighbors_reply, neighbors_response) = oneshot::channel();
            let neighbors_response = Arc::new(Mutex::new(neighbors_response));
            let queries = Mutex::new(Some(neighbors_reply));
            let visits = Arc::new(AtomicUsize::new(0));
            let captures = Arc::new(AtomicUsize::new(0));
            let peers = fleet.members.clone();
            fleet.manager.replacement_readiness_test_hook = Some(Arc::new({
                let visits = visits.clone();
                let captures = captures.clone();
                let neighbors_response = neighbors_response.clone();
                let general_response = general_response.clone();
                move |observed| {
                    if observed == "summary_capture" {
                        captures.fetch_add(1, Ordering::Relaxed);
                    }
                    if observed != stage {
                        return;
                    }
                    assert!(matches!(
                        general_response.lock().unwrap().try_recv(),
                        Err(oneshot::error::TryRecvError::Empty)
                    ));
                    assert_eq!(
                        mutation_tx.capacity(),
                        0,
                        "primary queue must stay untouched"
                    );
                    match visits.fetch_add(1, Ordering::Relaxed) {
                        0 => {
                            let neighbors_reply = queries.lock().unwrap().take().unwrap();
                            summary_tx
                                .try_send(RibSummaryQuery::NeighborRibSnapshots {
                                    peers: peers.clone(),
                                    comparison: Some((peers[0], peers[1])),
                                    reply: neighbors_reply,
                                    include_retained: crate::RetainedRows::None,
                                })
                                .unwrap();
                        }
                        1 => {
                            let reply = neighbors_response
                                .lock()
                                .unwrap()
                                .try_recv()
                                .expect("neighbor summary served inside replacement");
                            assert_eq!(reply.snapshots, expected_rows);
                            assert_eq!(reply.comparison, Some(expected_comparison.clone()));
                            assert_eq!(
                                designated(&roster.load()),
                                expected_roster,
                                "no publication inside the replacement"
                            );
                        }
                        _ => {}
                    }
                }
            }));
            if operation == "restore" && stage == "fallback_baseline" {
                // The rollback batch defers residual members as the forward
                // batch does, so the per-member interior runs in a paced
                // restore command, here one that admits every member.
                fleet.manager.paced_elapsed_for_test = Some(Duration::ZERO);
                fleet.manager.paced_recompute_for_test = Some(Duration::ZERO);
                let (reply, mut response) = oneshot::channel();
                fleet
                    .manager
                    .handle_update(RibUpdate::RestorePacedExportPolicies {
                        replacements: batch_replacements(&fleet.members, &next),
                        cost: Some(crate::update::PacedMemberCost::default()),
                        reply,
                    });
                let outcome = response.try_recv().unwrap().unwrap();
                assert_eq!(outcome.pending, Vec::<PeerId>::new());
            } else if operation == "restore" {
                let (reply, mut response) = oneshot::channel();
                fleet
                    .manager
                    .handle_update(RibUpdate::RestorePeerExportPoliciesAuthoritatively {
                        replacements: batch_replacements(&fleet.members, &next),
                        reply,
                    });
                assert!(response.try_recv().unwrap().is_ok());
            } else if operation == "reevaluate" {
                let (reply, mut response) = oneshot::channel();
                fleet
                    .manager
                    .handle_update(RibUpdate::ReevaluatePeerExportPolicies {
                        peers: fleet.members.clone(),
                        swaps: None,
                        reply,
                    });
                assert_eq!(response.try_recv().unwrap(), Ok(()));
            } else if stage == "fallback_baseline" {
                // The forward batch hands residual members to the paced walk,
                // so the per-member interior runs in a paced command, here
                // one that admits every member.
                fleet.manager.paced_elapsed_for_test = Some(Duration::ZERO);
                fleet.manager.paced_recompute_for_test = Some(Duration::ZERO);
                let (reply, mut response) = oneshot::channel();
                fleet
                    .manager
                    .handle_update(RibUpdate::ApplyPacedExportPolicies {
                        replacements: batch_replacements(&fleet.members, &next),
                        cost: Some(crate::update::PacedMemberCost::default()),
                        reply,
                    });
                let outcome = response.try_recv().unwrap().unwrap();
                assert_eq!(outcome.pending, Vec::<PeerId>::new());
            } else {
                let (reply, mut response) = oneshot::channel();
                fleet
                    .manager
                    .handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                        replacements: batch_replacements(&fleet.members, &next),
                        reply,
                    });
                assert_eq!(response.try_recv().unwrap(), Ok(vec![]));
            }
            assert!(
                visits.load(Ordering::Relaxed) >= 2,
                "{stage}: interior not exercised"
            );
            assert_eq!(
                captures.load(Ordering::Relaxed),
                1,
                "nested apply must retain the outer snapshot"
            );
            assert!(fleet.manager.replacement_readiness.is_none());
            assert!(fleet.manager.summary_rx.is_some());
            assert_eq!(fleet.manager.replacement_readiness_receipts.len(), 1);
            fleet.manager.replacement_readiness_test_hook = None;
            assert!(
                fleet
                    .members
                    .iter()
                    .all(|peer| fleet.manager.export_chains.get(peer) == Some(&Some(next.clone())))
            );
            fleet.manager.drain_queries(1);
            assert_eq!(general_response.lock().unwrap().try_recv().unwrap(), 4);
        }
    }
}

#[test]
fn replacement_summaries_keep_abandoned_apply_and_restore_ownership_rules() {
    let old = community_chain(0xFDE8_0001);
    let next = community_chain(0xFDE8_0002);
    let mut fleet = replacement_readiness_fleet(&old);
    let (_summary_tx, summary_rx) = mpsc::channel(8);
    fleet.manager.summary_rx = Some(summary_rx);
    let (reply, response) = oneshot::channel();
    drop(response);
    fleet
        .manager
        .handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements: batch_replacements(&fleet.members, &next),
            reply,
        });
    assert!(
        fleet
            .members
            .iter()
            .all(|peer| fleet.manager.export_chains.get(peer) == Some(&Some(old.clone())))
    );
    let (reply, response) = oneshot::channel();
    drop(response);
    fleet
        .manager
        .handle_update(RibUpdate::RestorePeerExportPoliciesAuthoritatively {
            replacements: batch_replacements(&fleet.members, &next),
            reply,
        });
    assert!(
        fleet
            .members
            .iter()
            .all(|peer| fleet.manager.export_chains.get(peer) == Some(&Some(next.clone())))
    );
    assert!(fleet.manager.replacement_readiness.is_none());
    assert!(fleet.manager.summary_rx.is_some());
}

// -- ADR-0136 export roster ------------------------------------------------

/// Each designated peer's counter-instance id in `roster`.
fn designated_ids(roster: &crate::export_roster::ExportRoster) -> BTreeMap<PeerId, Option<u64>> {
    roster
        .peers()
        .iter()
        .map(|(peer, counters)| (*peer, counters.as_ref().map(|c| c.id())))
        .collect()
}

/// The published roster of a running manager once all earlier work has
/// passed the publication point: its version and designated ids.
async fn published_ids(
    tx: &mpsc::Sender<RibUpdate>,
    roster: &crate::export_roster::ExportRosterReader,
) -> (u64, BTreeMap<PeerId, Option<u64>>) {
    let (reply, response) = oneshot::channel();
    tx.send(RibUpdate::QueryLocRibCount { reply })
        .await
        .unwrap();
    response.await.unwrap();
    let loaded = roster.load();
    (loaded.version(), designated_ids(&loaded))
}

/// A `Weak` to the instance the roster designates for `peer`.
fn retire_watch(
    roster: &crate::export_roster::ExportRosterReader,
    peer: PeerId,
) -> std::sync::Weak<rustbgpd_policy::PolicyHitCounters> {
    Arc::downgrade(roster.load().for_peer(peer).expect("an installed instance"))
}

/// [`peer_context_chain`] matching `asn`: peer-dependent, so never grouped.
fn peer_context_chain_for(asn: u32) -> PolicyChain {
    let mut chain = peer_context_chain();
    chain.policies[0].policy.entries[0].match_neighbor_set = Some(
        NeighborSetMatch {
            remote_asns: vec![asn],
            ..NeighborSetMatch::default()
        }
        .into(),
    );
    chain
}

async fn send_peer_down(tx: &mpsc::Sender<RibUpdate>, peer: PeerId) {
    tx.send(RibUpdate::PeerDown {
        peer,
        session_id: 0,
    })
    .await
    .unwrap();
}

async fn replace_one(tx: &mpsc::Sender<RibUpdate>, peer: PeerId, chain: PolicyChain) {
    let (reply, response) = oneshot::channel();
    tx.send(RibUpdate::ReplacePeerExportPolicy {
        expected_registration: None,
        peer,
        export_policy: Some(chain),
        reply,
    })
    .await
    .unwrap();
    assert_eq!(response.await.unwrap(), Ok(()));
}

/// ADR-0136 stale entries: a real RIB driven through session flaps, update-
/// group join, leave, regroup and emptying, per-peer and batch replacement,
/// a rollback with a departed member, and shutdown. After each unit the
/// published roster designates exactly the installed instances (test builds
/// also assert "published equals projection" at every run-loop publication
/// point), each mutating unit publishes once, and a retired instance stops
/// upgrading once no roster holds it.
/// Break-to-red: dropping the version advance from `ExportChains::remove`
/// leaves the departed peer's retired instance published.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one running RIB walks every roster-changing transition in order"
)]
async fn export_roster_follows_the_rib_through_every_owner_transition() {
    let (RunningManager { tx, handle }, roster) =
        spawn_running_manager_with_roster(64, BgpMetrics::new());
    let a = peer_v4(Ipv4Addr::new(10, 36, 0, 1));
    let b = peer_v4(Ipv4Addr::new(10, 36, 0, 2));
    let c = peer_v4(Ipv4Addr::new(10, 36, 0, 3));
    let grouped = |peer| {
        let mut spec = PeerUpSpec::ibgp(peer);
        spec.export_policy = Some(community_chain(0xFDE8_3601));
        spec
    };
    let ungrouped = |peer| {
        let mut spec = PeerUpSpec::ibgp(peer);
        spec.export_policy = Some(peer_context_chain());
        spec
    };
    let (initial, _) = published_ids(&tx, &roster).await;
    let _a_rx = peer_up(&tx, grouped(a)).await;
    let _b_rx = peer_up(&tx, grouped(b)).await;
    let _c_rx = peer_up(&tx, ungrouped(c)).await;
    let group = query_update_group(&tx, a).await;
    assert_eq!(query_update_group(&tx, b).await, group);
    assert_ne!(query_update_group(&tx, c).await, group);
    let (version, ids) = published_ids(&tx, &roster).await;
    assert_eq!(version, initial + 3, "one publication per PeerUp");
    assert_eq!(
        ids[&a], ids[&b],
        "grouped members share the group's instance"
    );
    assert!(ids[&a].is_some() && ids[&c].is_some() && ids[&a] != ids[&c]);
    let group_instance = retire_watch(&roster, a);

    // Ungrouped flap: the session registers a new instance; the old one is
    // retired.
    let retired = retire_watch(&roster, c);
    send_peer_down(&tx, c).await;
    let (down, after_down) = published_ids(&tx, &roster).await;
    assert_eq!(down, version + 1);
    assert!(!after_down.contains_key(&c), "peer down removes the entry");
    assert!(
        retired.upgrade().is_none(),
        "the departed instance is released"
    );
    let _c_rx = peer_up(&tx, ungrouped(c)).await;
    let (up, after_up) = published_ids(&tx, &roster).await;
    assert_eq!(up, down + 1);
    assert!(after_up[&c].is_some() && after_up[&c] != ids[&c]);

    // Grouped flap: the member rejoins its group's instance.
    send_peer_down(&tx, b).await;
    let _b_rx = peer_up(&tx, grouped(b)).await;
    let (_, rejoined) = published_ids(&tx, &roster).await;
    assert_eq!(rejoined[&b], ids[&a]);

    // Per-peer replacement of the ungrouped peer installs a new instance; a
    // content-equal one keeps the installed instance and its id.
    replace_one(&tx, c, peer_context_chain()).await;
    let (_, equal) = published_ids(&tx, &roster).await;
    assert_eq!(equal[&c], rejoined[&c]);
    let retired = retire_watch(&roster, c);
    replace_one(&tx, c, peer_context_chain_for(65098)).await;
    let (_, replaced) = published_ids(&tx, &roster).await;
    assert_ne!(replaced[&c], rejoined[&c]);
    assert!(retired.upgrade().is_none());

    // Regroup: a member moved to another policy leaves for a new group, and
    // moving it back rejoins the original group's instance.
    replace_one(&tx, b, community_chain(0xFDE8_3602)).await;
    let (_, regrouped) = published_ids(&tx, &roster).await;
    assert_ne!(regrouped[&b], regrouped[&a]);
    assert_eq!(
        regrouped[&a], ids[&a],
        "the remaining member keeps its group"
    );
    // A flap of the only member empties its group: it re-registers into a
    // new group with a new instance.
    let sole = retire_watch(&roster, b);
    send_peer_down(&tx, b).await;
    let mut spec = PeerUpSpec::ibgp(b);
    spec.export_policy = Some(community_chain(0xFDE8_3602));
    let _b_rx = peer_up(&tx, spec).await;
    let (_, reformed) = published_ids(&tx, &roster).await;
    assert!(reformed[&b].is_some() && reformed[&b] != regrouped[&b]);
    assert!(
        sole.upgrade().is_none(),
        "the emptied group's instance is released"
    );
    let moved = retire_watch(&roster, b);
    replace_one(&tx, b, community_chain(0xFDE8_3601)).await;
    let (_, back) = published_ids(&tx, &roster).await;
    assert_eq!(back[&b], ids[&a]);
    assert!(
        moved.upgrade().is_none(),
        "the emptied group's instance is released"
    );

    // A batch replacement of every peer: the batch moves the grouped cohort
    // and hands the ungrouped member to one paced command. Each command is
    // one unit and one publication.
    let (before_batch, prior) = published_ids(&tx, &roster).await;
    let (reply, response) = oneshot::channel();
    tx.send(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
        replacements: vec![
            crate::update::PeerExportPolicyReplacement {
                original_registration: None,
                peer: a,
                export_policy: Some(community_chain(0xFDE8_3603)),
            },
            crate::update::PeerExportPolicyReplacement {
                original_registration: None,
                peer: b,
                export_policy: Some(community_chain(0xFDE8_3603)),
            },
            crate::update::PeerExportPolicyReplacement {
                original_registration: None,
                peer: c,
                export_policy: Some(peer_context_chain_for(65097)),
            },
        ],
        reply,
    })
    .await
    .unwrap();
    assert_eq!(response.await.unwrap(), Ok(vec![c]));
    let (reply, response) = oneshot::channel();
    tx.send(RibUpdate::ApplyPacedExportPolicies {
        replacements: vec![crate::update::PeerExportPolicyReplacement {
            original_registration: None,
            peer: c,
            export_policy: Some(peer_context_chain_for(65097)),
        }],
        cost: None,
        reply,
    })
    .await
    .unwrap();
    assert_eq!(response.await.unwrap().unwrap().applied, 1);
    let (after_batch, batched) = published_ids(&tx, &roster).await;
    assert_eq!(
        after_batch,
        before_batch + 2,
        "one publication for the batch and one for its paced command"
    );
    assert_eq!(batched[&a], batched[&b]);
    assert!(
        batched
            .iter()
            .all(|(peer, id)| id.is_some() && *id != prior[peer])
    );
    assert!(group_instance.upgrade().is_none());

    // Rollback with a member that has since departed: a partial restore
    // publishes the chains actually installed, once.
    send_peer_down(&tx, c).await;
    let (before_restore, _) = published_ids(&tx, &roster).await;
    let (reply, response) = oneshot::channel();
    tx.send(RibUpdate::RestorePeerExportPoliciesAuthoritatively {
        replacements: vec![
            crate::update::PeerExportPolicyReplacement {
                original_registration: None,
                peer: a,
                export_policy: Some(community_chain(0xFDE8_3601)),
            },
            crate::update::PeerExportPolicyReplacement {
                original_registration: None,
                peer: c,
                export_policy: Some(peer_context_chain()),
            },
        ],
        reply,
    })
    .await
    .unwrap();
    response.await.unwrap().unwrap();
    let (after_restore, restored) = published_ids(&tx, &roster).await;
    assert_eq!(after_restore, before_restore + 1);
    assert!(
        !restored.contains_key(&c),
        "a departed member is not restored"
    );
    assert_ne!(restored[&a], batched[&a]);
    assert_eq!(restored[&b], batched[&b]);

    // Group emptying, then shutdown: the cell closes and every instance is
    // released once no roster holds it.
    let last = [retire_watch(&roster, a), retire_watch(&roster, b)];
    send_peer_down(&tx, a).await;
    send_peer_down(&tx, b).await;
    let (_, empty) = published_ids(&tx, &roster).await;
    assert!(empty.is_empty());
    assert!(last.iter().all(|weak| weak.upgrade().is_none()));
    drop(tx);
    handle.await.unwrap();
    assert!(roster.is_closed());
    assert!(roster.load().peers().is_empty());
}

/// ADR-0136: the global fallback slot publishes like any entry, and a
/// replaced fallback instance is released.
#[tokio::test]
async fn export_roster_publishes_a_global_fallback_change() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(
        rx,
        dummy_query_rx(),
        Some(community_chain(0xFDE8_3701)),
        None,
        BgpMetrics::new(),
    );
    let roster = manager.export_roster();
    let first = Arc::downgrade(
        roster
            .load()
            .global()
            .expect("fallback published at construction"),
    );
    assert_eq!(roster.load().version(), 1);
    manager
        .export_chains
        .set_global(Some(community_chain(0xFDE8_3702)));
    manager.publish_export_roster();
    let loaded = roster.load();
    assert_eq!(loaded.version(), 2);
    assert_ne!(
        loaded.global().map(|c| c.id()),
        first.upgrade().map(|c| c.id())
    );
    drop(loaded);
    assert!(first.upgrade().is_none());
    manager.export_chains.set_global(None);
    manager.publish_export_roster();
    assert!(roster.load().global().is_none());
    assert_eq!(manager.export_chains.publications(), 3);
}

/// ADR-0136: a grouped clean transition switches its whole cohort once, at
/// the terminal `CommitMembers` batch. While it is parked between batches
/// some members already evaluate on the new group's instance, but the
/// roster stays readable and designates only the pre-commit instance.
/// Break-to-red: publishing at a parked transition exposes a mixed cohort.
#[tokio::test]
async fn export_roster_switches_a_grouped_cohort_once_at_the_terminal_commit() {
    const MEMBER_COUNT: usize = 2 * super::super::COMMIT_MEMBERS_PER_POLL + 1;
    let (mut manager, peers, _receivers) = direct_clean_transition_manager(MEMBER_COUNT, 2, None);
    manager.publish_export_roster();
    let roster = manager.export_roster();
    let designated = |roster: &crate::export_roster::ExportRoster| -> Vec<Option<u64>> {
        peers
            .iter()
            .map(|peer| roster.for_peer(*peer).map(|c| c.id()))
            .collect()
    };
    let before = roster.load();
    let old = designated(&before);
    assert!(old[0].is_some() && old.iter().all(|id| *id == old[0]));
    let version = before.version();
    drop(before);

    let mut response = start_clean_transition(&mut manager, &peers, &community_chain(0xFDE8_3801));
    let mut mid_commit_reads = 0;
    loop {
        let (kind, outcome) = step_parked_transition(&mut manager);
        assert_ne!(outcome, "fallback");
        // The run loop reaches its publication point after every poll.
        manager.publish_export_roster();
        if outcome == "committed" {
            break;
        }
        if kind == "commit" {
            let switched = peers
                .iter()
                .filter(|peer| {
                    manager.export_chains[&**peer]
                        .as_ref()
                        .and_then(PolicyChain::installed_hit_counters)
                        .map(|c| c.id())
                        != old[0]
                })
                .count();
            assert!(switched > 0 && switched < MEMBER_COUNT, "parked mid-commit");
            let loaded = roster.load();
            assert_eq!(loaded.version(), version, "no publication between batches");
            assert_eq!(designated(&loaded), old, "only pre-commit instances");
            assert_eq!(capture_export_rows(&loaded, None).await.len(), MEMBER_COUNT);
            mid_commit_reads += 1;
        }
    }
    assert_eq!(mid_commit_reads, 2);
    assert_eq!(
        response.try_recv().unwrap(),
        Ok(crate::update::ExportPolicyCohortOutcome::Committed)
    );
    let after = roster.load();
    assert_eq!(
        after.version(),
        version + 1,
        "one publication for the cohort"
    );
    let new = designated(&after);
    assert!(new[0].is_some() && new[0] != old[0] && new.iter().all(|id| *id == new[0]));
}

fn register_direct_peer_with_policy(
    manager: &mut RibManager,
    peer: PeerId,
    export_policy: Option<PolicyChain>,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let (outbound_tx, outbound_rx) = mpsc::channel(8);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        peer,
        session_id: 0,
        peer_asn: 65_000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx,
        export_policy,
        sendable_families: ipv4_sendable(),
        is_ebgp: false,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: vec![],
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    });
    outbound_rx
}

/// Everything one peer's ROUTE-REFRESH response and the churn behind it leave
/// observable: the refresh envelopes in order, the peer's derived residue
/// right after the response, and the stream once the churn has drained.
#[derive(Debug, PartialEq, Eq)]
struct RefreshObservation {
    refresh: Vec<String>,
    policy_filtered: BTreeSet<String>,
    otc_blocked: BTreeSet<String>,
    after_churn: Vec<String>,
}

fn envelope_summary(update: &OutboundRouteUpdate) -> String {
    let mut announce: Vec<String> = update
        .announce
        .iter()
        .map(|route| format!("{}#{}", route.prefix, route.path_id))
        .collect();
    announce.sort();
    let mut withdraw: Vec<String> = update
        .unicast_withdrawals()
        .map(|(prefix, path_id)| format!("{prefix}#{path_id}"))
        .collect();
    withdraw.sort();
    format!(
        "announce={announce:?} withdraw={withdraw:?} eor={:?} markers={:?}",
        update.end_of_rib, update.refresh_markers
    )
}

/// Refresh two peers — `grouped` shares a deny-`denied` policy with another
/// member, `distinct` has no export policy — while a churn batch is queued
/// behind the refresh. `grouped`'s residue is corrupted first: an OTC block at
/// a prefix no RIB holds. The refresh
/// re-derives the residue its inventory covers; the forced-ungrouped run
/// walks the full inventory per prefix and is the oracle.
fn refresh_residue_during_churn(force_ungrouped: bool) -> Vec<RefreshObservation> {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    manager.test_force_ungrouped = force_ungrouped;
    let denied = Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8);
    let permitted = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let absent_otc = Ipv4Prefix::new(Ipv4Addr::new(100, 64, 0, 0), 10);
    let churned = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    let grouped = peer_v4(Ipv4Addr::new(10, 26, 0, 1));
    let sibling = peer_v4(Ipv4Addr::new(10, 26, 0, 2));
    let distinct = peer_v4(Ipv4Addr::new(10, 26, 0, 3));
    let mut grouped_rx =
        register_direct_peer_with_policy(&mut manager, grouped, Some(deny_chain(denied)));
    let mut sibling_rx =
        register_direct_peer_with_policy(&mut manager, sibling, Some(deny_chain(denied)));
    let mut distinct_rx = register_direct_peer_with_policy(&mut manager, distinct, None);
    let source = Ipv4Addr::new(192, 0, 2, 26);
    distribute_direct_routes(&mut manager, source, [denied, permitted]);
    for receiver in [&mut grouped_rx, &mut sibling_rx, &mut distinct_rx] {
        while receiver.try_recv().map(delivered).is_ok() {}
    }
    if force_ungrouped {
        assert_eq!(manager.grouped_member_of(grouped), None);
    } else {
        let group = manager.grouped_member_of(grouped).expect("grouped member");
        assert_eq!(manager.grouped_member_of(sibling), Some(group));
        assert_ne!(manager.grouped_member_of(distinct), Some(group));
    }

    manager
        .peer_otc_blocked
        .entry(grouped)
        .or_default()
        .insert(Prefix::V4(absent_otc), HashSet::from([0]));

    // Churn queued, not yet drained: a new route and a withdrawal the
    // refresh must not overtake or duplicate.

    register_test_peer(&mut manager, peer_v4(source), 0);
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: peer_v4(source),
        session_id: 0,
        announced: vec![crate::test_support::make_route(churned, source)],
        withdrawn: vec![(Prefix::V4(permitted), 0)],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    let mut observations = Vec::new();
    for (peer, receiver) in [(grouped, &mut grouped_rx), (distinct, &mut distinct_rx)] {
        manager.send_route_refresh_response(peer, Afi::Ipv4, Safi::Unicast);
        let mut refresh = Vec::new();
        while let Ok(update) = receiver.try_recv().map(delivered) {
            refresh.push(envelope_summary(&update));
        }
        let policy_filtered = manager
            .recorded_denials(peer)
            .values()
            .flat_map(super::super::PolicyFilteredBucket::iter)
            .map(|key| format!("{key:?}"))
            .collect();
        let otc_blocked = manager
            .peer_otc_blocked
            .get(&peer)
            .into_iter()
            .flatten()
            .map(|(prefix, paths)| format!("{prefix}:{paths:?}"))
            .collect();
        observations.push(RefreshObservation {
            refresh,
            policy_filtered,
            otc_blocked,
            after_churn: Vec::new(),
        });
    }
    while manager.process_next_route_chunk() {}
    for (observation, receiver) in observations
        .iter_mut()
        .zip([&mut grouped_rx, &mut distinct_rx])
    {
        while let Ok(update) = receiver.try_recv().map(delivered) {
            observation.after_churn.push(envelope_summary(&update));
        }
    }
    observations
}

#[test]
fn grouped_refresh_repairs_residue_like_ungrouped_oracle_during_churn() {
    let grouped = refresh_residue_during_churn(false);
    assert_eq!(grouped, refresh_residue_during_churn(true));

    let [member, distinct] = grouped.as_slice() else {
        panic!("two refreshed peers");
    };
    // RFC 7313 §4 bracketing and the RFC 2918 End-of-RIB stay per peer, in
    // one envelope after the replayed table; the queued churn follows it.
    let bracket = "eor=[(Ipv4, Unicast)] markers=[(Ipv4, Unicast, BoRR), (Ipv4, Unicast, EoRR)]";
    assert_eq!(
        member.refresh,
        vec![format!(
            r#"announce=["203.0.113.0/24#0"] withdraw=[] {bracket}"#
        )]
    );
    assert_eq!(
        distinct.refresh,
        vec![format!(
            r#"announce=["10.0.0.0/8#0", "203.0.113.0/24#0"] withdraw=[] {bracket}"#
        )]
    );
    // The denial stays. The peer's OTC keys are always in the refresh
    // inventory, so the stale block is cleared.
    let key = |addr: Ipv4Addr, len| {
        format!(
            "{:?}",
            PolicyFilteredRouteKey {
                target_peer: peer_v4(Ipv4Addr::new(10, 26, 0, 1)),
                source_peer: peer_v4(Ipv4Addr::new(192, 0, 2, 26)),
                prefix: Prefix::V4(Ipv4Prefix::new(addr, len)),
                path_id: 0,
            }
        )
    };
    assert_eq!(
        member.policy_filtered,
        BTreeSet::from([key(Ipv4Addr::new(10, 0, 0, 0), 8)])
    );
    assert!(member.otc_blocked.is_empty(), "{:?}", member.otc_blocked);
    assert!(distinct.policy_filtered.is_empty());
    for observation in [member, distinct] {
        assert_eq!(
            observation.after_churn,
            vec![
                r#"announce=["198.51.100.0/24#0"] withdraw=["203.0.113.0/24#0"] eor=[] markers=[]"#
                    .to_owned()
            ]
        );
    }
}

/// One dirty VPN resync for a direct peer: `routes` VPN routes are
/// delivered, the peer goes dirty, and with `withdraw_while_dirty` they
/// are all withdrawn before the resync. Returns the resync's update, if
/// any, and the per-peer VPN key-set inserts it made.
fn vpn_dirty_resync_case(
    grouped: bool,
    routes: u8,
    withdraw_while_dirty: bool,
) -> (Option<OutboundRouteUpdate>, usize) {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    manager.test_force_ungrouped = !grouped;
    let peer = peer_v4(Ipv4Addr::new(10, 63, 1, 5));
    let mut outbound = register_direct_peer_with_families(&mut manager, peer, vpn_sendable());
    while outbound.try_recv().map(delivered).is_ok() {}
    let routes: Vec<VpnRibRoute> = (0..routes)
        .map(|n| {
            let mut route = make_vpn_rib_route(Ipv4Addr::new(192, 0, 2, 7), n, 100, 100);
            route.origin_type = crate::route::RouteOrigin::Ebgp;
            route
        })
        .collect();

    register_test_peer(&mut manager, peer_v4(Ipv4Addr::new(192, 0, 2, 7)), 0);
    manager.handle_update(RibUpdate::VpnRoutesReceived {
        peer: peer_v4(Ipv4Addr::new(192, 0, 2, 7)),
        session_id: 0,
        announced: routes.clone(),
        withdrawn: vec![],
    });
    while manager.process_next_route_chunk() {}
    while outbound.try_recv().map(delivered).is_ok() {}
    assert_eq!(manager.vpn_grouped_member_of(peer).is_some(), grouped);
    if withdraw_while_dirty {
        // Preserve admitted OLD before deleting the whole table. This
        // control measures dirty replay's key enumeration, not refusal.
        let sender = manager.outbound_peers[&peer].clone();
        let held: Vec<_> = (0..sender.capacity())
            .map(|_| sender.clone().try_reserve_owned().unwrap())
            .collect();
        assert!(manager.mark_outbound_dirty(peer));
        manager.handle_update(RibUpdate::VpnRoutesReceived {
            peer: peer_v4(Ipv4Addr::new(192, 0, 2, 7)),
            session_id: 0,
            announced: vec![],
            withdrawn: routes.iter().map(VpnRibRoute::key).collect(),
        });
        while manager.process_next_route_chunk() {}
        assert_eq!(manager.loc_rib.vpn_len(), 0);
        assert!(manager.dirty_peers.contains(&peer));
        drop(held);
    } else {
        assert!(manager.mark_outbound_dirty(peer));
    }
    assert!(outbound.try_recv().map(delivered).is_err());
    let inserts = manager.adj_rib_out_commit_stats.vpn_resync_key_inserts;
    manager.resync_dirty_peers_bounded();
    assert!(!manager.dirty_peers.contains(&peer), "the resync completes");
    let inserts = manager.adj_rib_out_commit_stats.vpn_resync_key_inserts - inserts;
    (outbound.try_recv().map(delivered).ok(), inserts)
}

/// A grouped VPN member's dirty resync assembles its VPN state from the
/// group table and builds no per-peer VPN key set; the set's emptiness
/// check still sees every source: an empty member sends nothing, and a
/// member whose routes were all withdrawn while dirty still withdraws
/// them from tombstone and admitted-proof residue alone.
#[test]
fn grouped_vpn_dirty_resync_skips_per_peer_key_enumeration() {
    for grouped in [true, false] {
        let (update, inserts) = vpn_dirty_resync_case(grouped, 0, false);
        assert!(
            update.is_none(),
            "grouped={grouped}: empty resync sends nothing"
        );
        assert_eq!(inserts, 0, "grouped={grouped}");

        let (update, inserts) = vpn_dirty_resync_case(grouped, 16, false);
        if grouped {
            assert_eq!(inserts, 0, "grouped member builds no per-peer key set");
            assert_eq!(update.expect("grouped replay").vpn_announce.len(), 16);
        } else {
            assert_eq!(inserts, 16, "ungrouped peer enumerates its VPN keys");
        }

        let (update, inserts) = vpn_dirty_resync_case(grouped, 16, true);
        let update = update.unwrap_or_else(|| panic!("grouped={grouped}: owed withdrawals"));
        assert_eq!(update.vpn_withdraw.len(), 16, "grouped={grouped}");
        assert_eq!(update.vpn_announce.len(), 0, "grouped={grouped}");
        assert_eq!(inserts, if grouped { 0 } else { 16 }, "grouped={grouped}");
    }
}

#[test]
fn vpn_group_members_share_one_payload_and_encode_cell_with_private_control() {
    for private in [false, true] {
        let (_tx, rx) = mpsc::channel(1);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        let peers: Vec<_> = (1..=3)
            .map(|n| peer_v4(Ipv4Addr::new(10, 252, 0, n)))
            .collect();
        let mut receivers: Vec<_> = peers
            .iter()
            .map(|peer| {
                let mut receiver =
                    register_direct_peer_with_families(&mut manager, *peer, vpn_sendable());
                if private {
                    manager.handle_update(RibUpdate::PeerSlowState {
                        peer: *peer,
                        session_id: 0,
                        slow: true,
                    });
                }

                while receiver.try_recv().map(delivered).is_ok() {}
                receiver
            })
            .collect();
        let source = Ipv4Addr::new(192, 0, 2, 252);
        let routes: Vec<_> = (1..=3)
            .map(|n| {
                let mut route = make_vpn_rib_route(source, n, 100 + u32::from(n), 100);
                route.origin_type = crate::route::RouteOrigin::Ebgp;
                route
            })
            .collect();

        register_test_peer(&mut manager, peer_v4(source), 0);
        manager.handle_update(RibUpdate::VpnRoutesReceived {
            peer: peer_v4(source),
            session_id: 0,
            announced: routes,
            withdrawn: vec![],
        });
        while manager.process_next_route_chunk() {}
        let updates: Vec<_> = receivers
            .iter_mut()
            .map(|rx| rx.try_recv().map(delivered).unwrap())
            .collect();
        assert!(updates.iter().all(|update| update.vpn_announce.len() == 3));
        for update in &updates[1..] {
            assert_eq!(
                Arc::ptr_eq(&updates[0].vpn_announce, &update.vpn_announce),
                !private,
                "the private control must not pass the shared payload assertion"
            );
            if private {
                assert!(update.shared_group_encode.is_none());
            } else {
                assert!(Arc::ptr_eq(
                    updates[0].shared_group_encode.as_ref().unwrap(),
                    update.shared_group_encode.as_ref().unwrap()
                ));
            }
        }
    }
}

#[test]
fn vpn_shared_fanout_keeps_dirty_and_source_flip_views_private() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peers: Vec<_> = (1..=4)
        .map(|n| peer_v4(Ipv4Addr::new(10, 252, 1, n)))
        .collect();
    let mut receivers: Vec<_> = peers
        .iter()
        .map(|peer| {
            let mut receiver =
                register_direct_peer_with_families(&mut manager, *peer, vpn_sendable());
            while receiver.try_recv().map(delivered).is_ok() {}
            receiver
        })
        .collect();
    let mut route = make_vpn_rib_route(Ipv4Addr::new(192, 0, 2, 252), 1, 100, 100);
    route.origin_type = crate::route::RouteOrigin::Ebgp;

    register_test_peer(&mut manager, route.peer, 0);
    manager.handle_update(RibUpdate::VpnRoutesReceived {
        peer: route.peer,
        session_id: 0,
        announced: vec![route.clone()],
        withdrawn: vec![],
    });
    while manager.process_next_route_chunk() {}
    for receiver in &mut receivers {
        assert_eq!(
            receiver
                .try_recv()
                .map(delivered)
                .unwrap()
                .vpn_announce
                .len(),
            1
        );
    }
    assert!(manager.mark_outbound_dirty(peers[3]));
    // A better route flips the source onto an existing receiver: that member
    // owes a withdrawal, while the dirty member retains its private payload.
    route.peer = peers[0];
    AttrSet::edit(&mut route.attributes, |attrs| {
        for attr in attrs {
            if let PathAttribute::LocalPref(value) = attr {
                *value = 200;
            }
        }
    });

    register_test_peer(&mut manager, route.peer, 0);
    manager.handle_update(RibUpdate::VpnRoutesReceived {
        peer: route.peer,
        session_id: 0,
        announced: vec![route.clone()],
        withdrawn: vec![],
    });
    while manager.process_next_route_chunk() {}
    let updates: Vec<_> = receivers
        .iter_mut()
        .map(|rx| rx.try_recv().map(delivered).unwrap())
        .collect();
    assert!(updates[0].vpn_announce.is_empty());
    assert_eq!(updates[0].vpn_withdraw, vec![route.key()]);
    assert!(updates[0].shared_group_encode.is_none());
    assert!(Arc::ptr_eq(
        &updates[1].vpn_announce,
        &updates[2].vpn_announce
    ));
    assert!(updates[1].shared_group_encode.is_some());
    assert_eq!(updates[3].vpn_announce.len(), 1);
    assert!(!Arc::ptr_eq(
        &updates[1].vpn_announce,
        &updates[3].vpn_announce
    ));
    assert!(updates[3].shared_group_encode.is_none());
    assert!(manager.dirty_peers.contains(&peers[3]));
}

#[test]
fn vpn_shared_fanout_isolates_rtc_and_exact_export_rejections() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peers: Vec<_> = (1..=4)
        .map(|n| peer_v4(Ipv4Addr::new(10, 252, 2, n)))
        .collect();
    let mut families = vpn_sendable();
    families.push((Afi::Ipv4, Safi::RtConstrain));
    let mut receivers: Vec<_> = peers
        .iter()
        .map(|peer| {
            let mut receiver =
                register_direct_peer_with_families(&mut manager, *peer, families.clone());
            manager.peer_rt_membership.insert(
                *peer,
                super::super::RtcMembership::from_entries(true, Vec::new()),
            );
            while receiver.try_recv().map(delivered).is_ok() {}
            receiver
        })
        .collect();
    manager.peer_rt_membership.insert(
        peers[2],
        super::super::RtcMembership::from_entries(
            false,
            vec![make_rtc_rib_route(Ipv4Addr::new(192, 0, 2, 252), 100, 100).nlri],
        ),
    );
    let source = Ipv4Addr::new(192, 0, 2, 252);
    let routes: Vec<_> = [(1, 100), (2, 200)]
        .into_iter()
        .map(|(n, rt_value)| {
            let mut route = make_vpn_rib_route_with_rts(source, n, vec![rt(rt_value)]);
            route.origin_type = crate::route::RouteOrigin::Ebgp;
            route
        })
        .collect();
    let rejected = crate::update::ExactExportKey::Vpn(routes[1].key());
    let encoder = super::exportability::MockExactExportEncoder::accepting(1);
    encoder.set_profile(1, [rejected.clone()]);
    manager.peer_export_encoders.insert(peers[3], encoder);

    register_test_peer(&mut manager, peer_v4(source), 0);
    manager.handle_update(RibUpdate::VpnRoutesReceived {
        peer: peer_v4(source),
        session_id: 0,
        announced: routes.clone(),
        withdrawn: vec![],
    });
    while manager.process_next_route_chunk() {}
    let updates: Vec<_> = receivers
        .iter_mut()
        .map(|rx| rx.try_recv().map(delivered).unwrap())
        .collect();
    assert_eq!(updates[0].vpn_announce.len(), 2);
    assert!(Arc::ptr_eq(
        &updates[0].vpn_announce,
        &updates[1].vpn_announce
    ));
    assert!(Arc::ptr_eq(
        updates[0].shared_group_encode.as_ref().unwrap(),
        updates[1].shared_group_encode.as_ref().unwrap()
    ));
    for update in &updates[2..] {
        assert_eq!(update.vpn_announce.len(), 1);
        assert_eq!(update.vpn_announce[0].key(), routes[0].key());
        assert!(
            update.vpn_withdraw.is_empty(),
            "never-admitted keys must not withdraw"
        );
        assert!(update.shared_group_encode.is_none());
        assert!(!Arc::ptr_eq(&updates[0].vpn_announce, &update.vpn_announce));
    }
    assert!(manager.peer_unexportable[&peers[3]].contains(&rejected));
}

#[test]
fn vpn_shared_fanout_preserves_admitted_keys_after_channel_refusal() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peers: Vec<_> = (1..=3)
        .map(|n| peer_v4(Ipv4Addr::new(10, 252, 3, n)))
        .collect();
    let mut receivers: Vec<_> = peers
        .iter()
        .map(|peer| {
            let mut receiver =
                register_direct_peer_with_families(&mut manager, *peer, vpn_sendable());
            while receiver.try_recv().map(delivered).is_ok() {}
            receiver
        })
        .collect();
    let source = Ipv4Addr::new(192, 0, 2, 252);
    let route = |n| {
        let mut route = make_vpn_rib_route(source, n, 100, 100);
        route.origin_type = crate::route::RouteOrigin::Ebgp;
        route
    };

    register_test_peer(&mut manager, peer_v4(source), 0);
    manager.handle_update(RibUpdate::VpnRoutesReceived {
        peer: peer_v4(source),
        session_id: 0,
        announced: vec![route(1)],
        withdrawn: vec![],
    });
    while manager.process_next_route_chunk() {}
    for receiver in &mut receivers {
        assert_eq!(
            receiver
                .try_recv()
                .map(delivered)
                .unwrap()
                .vpn_announce
                .len(),
            1
        );
    }
    for _ in 0..8 {
        manager.outbound_peers[&peers[2]]
            .try_send(OutboundRouteUpdate::default())
            .unwrap();
    }

    register_test_peer(&mut manager, peer_v4(source), 0);
    manager.handle_update(RibUpdate::VpnRoutesReceived {
        peer: peer_v4(source),
        session_id: 0,
        announced: vec![route(2)],
        withdrawn: vec![route(1).key()],
    });
    while manager.process_next_route_chunk() {}
    let a = receivers[0].try_recv().map(delivered).unwrap();
    let b = receivers[1].try_recv().map(delivered).unwrap();
    assert!(Arc::ptr_eq(&a.vpn_announce, &b.vpn_announce));
    assert_eq!(a.vpn_withdraw, vec![route(1).key()]);
    assert!(manager.dirty_peers.contains(&peers[2]));
    let proof = manager.pending_group_admitted.get(&peers[2]).unwrap();
    assert_eq!(proof.len(), 1);
    assert!(proof.contains(&crate::update::ExactExportKey::Vpn(route(1).key())));
    for _ in 0..8 {
        assert!(
            receivers[2]
                .try_recv()
                .map(delivered)
                .unwrap()
                .vpn_announce
                .is_empty()
        );
    }
    manager.resync_dirty_peers_bounded();
    let recovered = receivers[2].try_recv().map(delivered).unwrap();
    assert_eq!(recovered.vpn_withdraw, vec![route(1).key()]);
    assert_eq!(recovered.vpn_announce.len(), 1);
    assert_eq!(recovered.vpn_announce[0].key(), route(2).key());
    assert!(!manager.dirty_peers.contains(&peers[2]));
}

// --- mixed unicast + private-family members through the batched cohort path ---

struct MixedFamilyFleet {
    manager: RibManager,
    members: Vec<PeerId>,
    receivers: Vec<mpsc::Receiver<OutboundRouteUpdate>>,
}

/// Leading members of a [`mixed_family_fleet`] that send the private family.
const MIXED_MEMBERS: usize = 2;

/// A non-member source announcing one IPv4 unicast route, one IPv6 unicast
/// route when `ipv6`, and one `private` route.
fn seed_mixed_family_source(manager: &mut RibManager, private: Safi, ipv6: bool) {
    let source_addr = Ipv4Addr::new(10, 41, 9, 9);
    let source = peer_v4(source_addr);
    register_test_peer(manager, source, 0);
    let mut announced = vec![crate::test_support::make_route(
        Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24),
        source_addr,
    )];
    if ipv6 {
        let mut route = crate::test_support::make_v6_route(
            Ipv6Prefix::new("2001:db8:41::".parse().unwrap(), 48),
            "2001:db8::9".parse().unwrap(),
        );
        crate::test_support::set_peer(&mut route, source);
        announced.push(route);
    }
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: source,
        session_id: 0,
        announced,
        withdrawn: vec![],
        flowspec_announced: if private == Safi::FlowSpec {
            vec![make_flowspec_route(source_addr)]
        } else {
            vec![]
        },
        flowspec_withdrawn: vec![],
        evpn_announced: if private == Safi::Evpn {
            vec![make_evpn_imet(source_addr, 100)]
        } else {
            vec![]
        },
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    match private {
        Safi::LabeledUnicast => manager.handle_update(RibUpdate::LabeledRoutesReceived {
            peer: source,
            session_id: 0,
            announced: vec![make_labeled_rib_route(source_addr, 7, 100, 100)],
            withdrawn: vec![],
        }),
        Safi::BgpLs => manager.handle_update(RibUpdate::BgpLsRoutesReceived {
            peer: source,
            session_id: 0,
            announced: vec![make_bgpls_route(source_addr, 7, 100)],
            withdrawn: vec![],
        }),
        Safi::MplsVpn => manager.handle_update(RibUpdate::VpnRoutesReceived {
            peer: source,
            session_id: 0,
            announced: vec![make_vpn_rib_route(source_addr, 7, 100, 100)],
            withdrawn: vec![],
        }),
        _ => {}
    }
}

/// One update group: [`MIXED_MEMBERS`] members sending IPv4 unicast plus
/// `private`, then `unicast_only` members sending IPv4 unicast alone (the
/// group key leaves `private` out, so all share one group).
fn mixed_family_fleet(
    initial: &PolicyChain,
    private: (Afi, Safi),
    unicast_only: u8,
) -> MixedFamilyFleet {
    mixed_family_fleet_sending(
        initial,
        private,
        unicast_only,
        &[(Afi::Ipv4, Safi::Unicast)],
    )
}

/// [`mixed_family_fleet`] whose members all send the `unicast` families.
fn mixed_family_fleet_sending(
    initial: &PolicyChain,
    private: (Afi, Safi),
    unicast_only: u8,
    unicast: &[(Afi, Safi)],
) -> MixedFamilyFleet {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let probes = Arc::new(AtomicUsize::new(0));
    let reuses = Arc::new(AtomicUsize::new(0));
    let members: Vec<PeerId> = (1..=2 + unicast_only)
        .map(|index| peer_v4(Ipv4Addr::new(10, 41, 0, index)))
        .collect();
    let mut receivers = Vec::new();
    for (index, &peer) in members.iter().enumerate() {
        manager.handle_update(RibUpdate::SetPeerExportEncoder {
            peer,
            session_id: 0,
            encoder: Arc::new(CohortExactEncoder {
                owner: u64::try_from(index + 1).unwrap(),
                profile: 23,
                max_len: 4_096,
                generation: AtomicUsize::new(0),
                advance_generation: false,
                probes: Arc::clone(&probes),
                reuses: Arc::clone(&reuses),
            }),
        });
        let mut sendable_families = unicast.to_vec();
        if index < MIXED_MEMBERS {
            sendable_families.push(private);
        }
        let (outbound_tx, outbound_rx) = mpsc::channel(64);
        manager.handle_update(RibUpdate::PeerUp {
            supersedes: None,
            peer,
            session_id: 0,
            peer_asn: 65_100,
            peer_router_id: Ipv4Addr::UNSPECIFIED,
            outbound_tx,
            export_policy: Some(initial.clone()),
            sendable_families,
            is_ebgp: true,
            route_reflector_client: false,
            sole_neighbor: false,
            orr_vantage: None,
            per_client_best: false,
            interpret_rfc1997: true,
            add_path_send_families: vec![],
            negotiated_orf_recv: vec![],
            negotiated_llgr_families: vec![],
        });
        receivers.push(outbound_rx);
    }
    let group = manager.grouped_member_of(members[0]);
    assert!(group.is_some(), "setup: members are grouped");
    for &peer in &members {
        assert_eq!(manager.grouped_member_of(peer), group, "setup: one group");
    }
    seed_mixed_family_source(
        &mut manager,
        private.1,
        unicast.contains(&(Afi::Ipv6, Safi::Unicast)),
    );
    drain_route_chunks(&mut manager);
    for receiver in &mut receivers {
        while receiver.try_recv().is_ok() {}
    }
    MixedFamilyFleet {
        manager,
        members,
        receivers,
    }
}

/// The peer manager's reload: the authoritative batch, then the paced walk
/// over the members it hands back. Returns the deferred members.
fn apply_paced_batch(
    manager: &mut RibManager,
    members: &[PeerId],
    policy: &PolicyChain,
) -> Vec<PeerId> {
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
        replacements: batch_replacements(members, policy),
        reply,
    });
    let deferred = response.try_recv().unwrap().unwrap();
    assert_eq!(
        manager
            .authoritative_transition_receipts
            .last()
            .unwrap()
            .deferred_members,
        deferred.len()
    );
    let (mut pending, mut cost, mut window) = (deferred.clone(), None, 1_usize);
    while !pending.is_empty() {
        let rest = pending.split_off(window.min(pending.len()));
        let (reply, mut response) = oneshot::channel();
        manager.handle_update(RibUpdate::ApplyPacedExportPolicies {
            replacements: batch_replacements(&pending, policy),
            cost,
            reply,
        });
        let outcome = response.try_recv().unwrap().unwrap();
        assert!(outcome.applied >= 1);
        window = (2 * outcome.applied).max(1);
        pending = outcome.pending.into_iter().chain(rest).collect();
        cost = outcome.cost;
    }
    deferred
}

fn mixed_ipv4_evpn_fleet(initial: &PolicyChain) -> MixedFamilyFleet {
    mixed_family_fleet(initial, (Afi::L2Vpn, Safi::Evpn), 0)
}

fn private_family_rows(manager: &RibManager, peer: PeerId, safi: Safi) -> usize {
    let rib = &manager.adj_ribs_out[&peer];
    match safi {
        Safi::Evpn => rib.evpn_len(),
        Safi::LabeledUnicast => rib.labeled_len(),
        Safi::FlowSpec => rib.flowspec_len(),
        Safi::BgpLs => rib.bgpls_len(),
        other => panic!("no fixture for {other:?}"),
    }
}

fn private_family_withdrawn(update: &OutboundRouteUpdate, safi: Safi) -> bool {
    match safi {
        Safi::Evpn => !update.evpn_withdraw.is_empty(),
        Safi::LabeledUnicast => !update.labeled_withdraw.is_empty(),
        Safi::FlowSpec => !update.flowspec_withdraw.is_empty(),
        Safi::BgpLs => !update.bgpls_withdraw.is_empty(),
        other => panic!("no fixture for {other:?}"),
    }
}

fn deny_all_chain() -> PolicyChain {
    PolicyChain::new(vec![Policy {
        entries: vec![],
        default_action: PolicyAction::Deny,
    }])
}

fn evpn_has_community(route: &EvpnRibRoute, community: u32) -> bool {
    route.attributes.iter().any(
        |attribute| matches!(attribute, PathAttribute::Communities(values) if values.contains(&community)),
    )
}

/// Mixed ipv4+EVPN members (private EVPN feed) moved by an authoritative
/// batch whose new chain adds a community: the private EVPN rows must be
/// re-exported with it, exactly as the unicast rows are.
#[test]
fn batched_authoritative_cohort_reexports_private_evpn_community_change() {
    let old_policy = community_chain(0xFDE8_0001);
    let next_policy = community_chain(0xFDE8_0002);
    let mut fleet = mixed_ipv4_evpn_fleet(&old_policy);
    for peer in &fleet.members {
        assert_eq!(fleet.manager.adj_ribs_out[peer].evpn_len(), 1, "setup");
        assert!(
            fleet.manager.adj_ribs_out[peer]
                .iter_evpn()
                .all(|r| evpn_has_community(r, 0xFDE8_0001))
        );
    }
    let members = fleet.members.clone();
    // Every member sends EVPN, so the batch hands each back to its own command.
    let deferred = apply_paced_batch(&mut fleet.manager, &members, &next_policy);
    assert_eq!(deferred, members);
    drain_route_chunks(&mut fleet.manager);
    // Not a vacuous run: record whether the shared path took the members.
    let stats = fleet.manager.policy_transition_stats;
    eprintln!(
        "shared_members={} fallback_members={}",
        stats.batched_authoritative_shared_members, stats.batched_authoritative_fallback_members
    );
    for (index, receiver) in fleet.receivers.iter_mut().enumerate() {
        let peer = fleet.members[index];
        let mut unicast_new = false;
        let mut evpn_new = false;
        while let Ok(update) = receiver.try_recv().map(delivered) {
            unicast_new |= update.announce.iter().any(|route| {
                route
                    .attributes
                    .iter()
                    .any(|a| matches!(a, PathAttribute::Communities(v) if v.contains(&0xFDE8_0002)))
            });
            evpn_new |= update
                .evpn_announce
                .iter()
                .any(|route| evpn_has_community(route, 0xFDE8_0002));
        }
        assert!(
            unicast_new,
            "{peer}: unicast re-exported with new community"
        );
        assert!(
            evpn_new,
            "{peer}: EVPN announce must carry the new community"
        );
        assert!(
            fleet.manager.adj_ribs_out[&peer]
                .iter_evpn()
                .all(|r| evpn_has_community(r, 0xFDE8_0002)),
            "{peer}: EVPN Adj-RIB-Out must carry the new community"
        );
    }
}

/// Same fleet, new chain rejects everything: the private EVPN row must be
/// withdrawn, not left announced.
#[test]
fn batched_authoritative_cohort_withdraws_private_evpn_rejected_by_new_chain() {
    let old_policy = community_chain(0xFDE8_0001);
    let deny_all = PolicyChain::new(vec![Policy {
        entries: vec![],
        default_action: PolicyAction::Deny,
    }]);
    let mut fleet = mixed_ipv4_evpn_fleet(&old_policy);
    let members = fleet.members.clone();
    let deferred = apply_paced_batch(&mut fleet.manager, &members, &deny_all);
    assert_eq!(deferred, members);
    drain_route_chunks(&mut fleet.manager);
    let stats = fleet.manager.policy_transition_stats;
    eprintln!(
        "shared_members={} fallback_members={}",
        stats.batched_authoritative_shared_members, stats.batched_authoritative_fallback_members
    );
    for (index, receiver) in fleet.receivers.iter_mut().enumerate() {
        let peer = fleet.members[index];
        let mut unicast_withdrawn = false;
        let mut evpn_withdrawn = false;
        while let Ok(update) = receiver.try_recv().map(delivered) {
            unicast_withdrawn |= update.unicast_withdrawals().next().is_some();
            evpn_withdrawn |= !update.evpn_withdraw.is_empty();
        }
        assert!(unicast_withdrawn, "{peer}: unicast withdrawn");
        assert!(evpn_withdrawn, "{peer}: EVPN row must be withdrawn");
        assert_eq!(fleet.manager.adj_ribs_out[&peer].evpn_len(), 0, "{peer}");
    }
}

/// A deny-all chain on a group of mixed members plus one unicast-only
/// member: the mixed members take the per-member path and withdraw their
/// `private` rows; the unicast-only member keeps the shared path.
fn assert_batched_cohort_withdraws_private_rows(private: (Afi, Safi)) {
    let mut fleet = mixed_family_fleet(&community_chain(0xFDE8_0001), private, 1);
    for (index, &peer) in fleet.members.iter().enumerate() {
        assert_eq!(
            private_family_rows(&fleet.manager, peer, private.1),
            usize::from(index < MIXED_MEMBERS),
            "{peer}: setup"
        );
    }
    let members = fleet.members.clone();
    let deferred = apply_paced_batch(&mut fleet.manager, &members, &deny_all_chain());
    // Every residual member is applied by paced commands, whatever the
    // private family; the unicast-only member stays in the batch.
    assert_eq!(deferred, members[..MIXED_MEMBERS].to_vec());
    drain_route_chunks(&mut fleet.manager);
    for (index, receiver) in fleet.receivers.iter_mut().enumerate() {
        let peer = fleet.members[index];
        let mut unicast_withdrawn = false;
        let mut private_withdrawn = false;
        while let Ok(update) = receiver.try_recv().map(delivered) {
            unicast_withdrawn |= update.unicast_withdrawals().next().is_some();
            private_withdrawn |= private_family_withdrawn(&update, private.1);
        }
        assert!(unicast_withdrawn, "{peer}: unicast withdrawn");
        assert_eq!(
            private_withdrawn,
            index < MIXED_MEMBERS,
            "{peer}: {private:?} row withdrawn"
        );
        assert_eq!(
            private_family_rows(&fleet.manager, peer, private.1),
            0,
            "{peer}"
        );
    }
    // The unicast-only member keeps the shared path.
    let stats = fleet.manager.policy_transition_stats;
    assert_eq!(stats.batched_authoritative_shared_members, 1);
    // The mixed members are applied by paced commands, not the fallback.
    assert_eq!(stats.batched_authoritative_fallback_members, 0);
}

/// Mixed members (the `unicast` families plus `private`) of one group move
/// to a chain that adds a community, beside a unicast-only member on the
/// shared path where the group key allows one. Each mixed member is handed
/// back to the paced walk, and every family it sends ends re-exported under
/// the new chain: none is lost, and none keeps the old chain's rows.
fn assert_batched_cohort_reexports_every_family(private: (Afi, Safi), unicast: &[(Afi, Safi)]) {
    const OLD: u32 = 0xFDE8_0001;
    const NEW: u32 = 0xFDE8_0002;
    // VPN joins the group key, so a unicast-only member would not share the
    // mixed members' group.
    let unicast_only = u8::from(private.1 != Safi::MplsVpn);
    let mut fleet =
        mixed_family_fleet_sending(&community_chain(OLD), private, unicast_only, unicast);
    let members = fleet.members.clone();
    let deferred = apply_paced_batch(&mut fleet.manager, &members, &community_chain(NEW));
    assert_eq!(
        deferred,
        members[..MIXED_MEMBERS].to_vec(),
        "{private:?} with {unicast:?}: every mixed member is paced, in caller order"
    );
    drain_route_chunks(&mut fleet.manager);
    // The walk's own commands deliver every family; no repair is left owed.
    assert!(
        fleet.manager.dirty_peers.is_empty(),
        "{private:?} with {unicast:?}: members left dirty after the walk"
    );
    for (index, receiver) in fleet.receivers.iter_mut().enumerate() {
        let peer = fleet.members[index];
        // Per family, its one row's last event: the announced communities,
        // or `None` once withdrawn. An envelope withdraws before it announces.
        let mut last: HashMap<&'static str, Option<Vec<u32>>> = HashMap::new();
        let unicast_family = |prefix: &Prefix| match prefix {
            Prefix::V4(_) => "ipv4 unicast",
            Prefix::V6(_) => "ipv6 unicast",
        };
        while let Ok(update) = receiver.try_recv().map(delivered) {
            for (prefix, _) in update.unicast_withdrawals() {
                last.insert(unicast_family(prefix), None);
            }
            if !update.evpn_withdraw.is_empty()
                || !update.vpn_withdraw.is_empty()
                || !update.labeled_withdraw.is_empty()
                || !update.flowspec_withdraw.is_empty()
                || !update.bgpls_withdraw.is_empty()
            {
                last.insert("private", None);
            }
            let mut record = |family: &'static str, communities: &[u32]| {
                last.insert(family, Some(communities.to_vec()));
            };
            for route in update.announce.iter() {
                record(unicast_family(&route.prefix), route.communities());
            }
            for route in update.evpn_announce.iter() {
                record("private", route.communities());
            }
            for route in update.vpn_announce.iter() {
                record("private", route.communities());
            }
            for route in &update.labeled_announce {
                record("private", route.communities());
            }
            for route in &update.flowspec_announce {
                record("private", route.communities());
            }
            for route in &update.bgpls_announce {
                record("private", route.communities());
            }
        }
        let mut families = vec!["ipv4 unicast"];
        if unicast.contains(&(Afi::Ipv6, Safi::Unicast)) {
            families.push("ipv6 unicast");
        }
        if index < MIXED_MEMBERS {
            families.push("private");
        }
        for family in &families {
            match last.get(family) {
                None => panic!("{private:?} with {unicast:?} {peer}: {family} row not re-exported"),
                Some(None) => {
                    panic!("{private:?} with {unicast:?} {peer}: {family} row ends withdrawn")
                }
                Some(Some(communities)) => assert!(
                    communities.contains(&NEW) && !communities.contains(&OLD),
                    "{private:?} with {unicast:?} {peer}: {family} row ends under the old chain: {communities:?}"
                ),
            }
        }
    }
}

#[test]
fn batched_authoritative_cohort_reexports_every_family_of_mixed_members() {
    for private in [
        (Afi::L2Vpn, Safi::Evpn),
        (Afi::Ipv4, Safi::MplsVpn),
        (Afi::Ipv4, Safi::LabeledUnicast),
        (Afi::Ipv4, Safi::FlowSpec),
        (Afi::BgpLs, Safi::BgpLs),
    ] {
        // IPv6 unicast beside IPv4 must not admit a mixed member to the
        // shared unicast path either.
        for unicast in [
            &[(Afi::Ipv4, Safi::Unicast)][..],
            &[(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)],
        ] {
            assert_batched_cohort_reexports_every_family(private, unicast);
        }
    }
}

#[test]
fn batched_authoritative_cohort_withdraws_private_labeled_rejected_by_new_chain() {
    assert_batched_cohort_withdraws_private_rows((Afi::Ipv4, Safi::LabeledUnicast));
}

#[test]
fn batched_authoritative_cohort_withdraws_private_flowspec_rejected_by_new_chain() {
    assert_batched_cohort_withdraws_private_rows((Afi::Ipv4, Safi::FlowSpec));
}

#[test]
fn batched_authoritative_cohort_withdraws_private_bgpls_rejected_by_new_chain() {
    assert_batched_cohort_withdraws_private_rows((Afi::BgpLs, Safi::BgpLs));
}

#[test]
fn batched_authoritative_cohort_splits_evpn_members_from_unicast_only_members() {
    assert_batched_cohort_withdraws_private_rows((Afi::L2Vpn, Safi::Evpn));
}

/// The old chain denies everything, so no member holds an EVPN row; the
/// new chain permits. Membership must follow the sendable family, not
/// only existing Adj-RIB-Out rows: the mixed members must announce EVPN.
#[test]
fn batched_authoritative_cohort_announces_private_evpn_permitted_by_new_chain() {
    let mut fleet = mixed_family_fleet(&deny_all_chain(), (Afi::L2Vpn, Safi::Evpn), 1);
    for &peer in &fleet.members {
        assert_eq!(fleet.manager.adj_ribs_out[&peer].evpn_len(), 0, "setup");
    }
    let members = fleet.members.clone();
    // No member holds an EVPN row, yet the family decides the deferral.
    let deferred = apply_paced_batch(&mut fleet.manager, &members, &community_chain(0xFDE8_0002));
    assert_eq!(deferred, members[..MIXED_MEMBERS].to_vec());
    drain_route_chunks(&mut fleet.manager);
    for (index, receiver) in fleet.receivers.iter_mut().enumerate() {
        let peer = fleet.members[index];
        let mut unicast_new = false;
        let mut evpn_new = false;
        while let Ok(update) = receiver.try_recv().map(delivered) {
            unicast_new |= !update.announce.is_empty();
            evpn_new |= update
                .evpn_announce
                .iter()
                .any(|route| evpn_has_community(route, 0xFDE8_0002));
        }
        assert!(unicast_new, "{peer}: unicast announced");
        assert_eq!(evpn_new, index < MIXED_MEMBERS, "{peer}: EVPN announced");
        assert_eq!(
            fleet.manager.adj_ribs_out[&peer].evpn_len(),
            usize::from(index < MIXED_MEMBERS),
            "{peer}"
        );
    }
    // The unicast-only member keeps the shared path.
    let stats = fleet.manager.policy_transition_stats;
    assert_eq!(stats.batched_authoritative_shared_members, 1);
    // The mixed members are applied by paced commands, not the fallback.
    assert_eq!(stats.batched_authoritative_fallback_members, 0);
}

/// The member rule shared by the clean transition and the batched cohort:
/// only IPv4/IPv6 unicast senders qualify.
#[test]
fn shared_policy_transition_member_ready_requires_unicast_only_families() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer = peer_v4(Ipv4Addr::new(10, 42, 0, 1));
    let unicast = [(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
    manager
        .peer_sendable_families
        .insert(peer, unicast.to_vec());
    assert!(manager.shared_policy_transition_member_ready(peer));
    for private in [
        (Afi::L2Vpn, Safi::Evpn),
        (Afi::Ipv4, Safi::LabeledUnicast),
        (Afi::Ipv6, Safi::LabeledUnicast),
        (Afi::Ipv4, Safi::FlowSpec),
        (Afi::Ipv4, Safi::FlowSpecVpn),
        (Afi::BgpLs, Safi::BgpLs),
        (Afi::BgpLs, Safi::BgpLsVpn),
        (Afi::Ipv4, Safi::Multicast),
        (Afi::Ipv4, Safi::MplsVpn),
        (Afi::Ipv4, Safi::RtConstrain),
    ] {
        let mut families = unicast.to_vec();
        families.push(private);
        manager.peer_sendable_families.insert(peer, families);
        assert!(
            !manager.shared_policy_transition_member_ready(peer),
            "{private:?}"
        );
    }
    manager.peer_sendable_families.insert(peer, Vec::new());
    assert!(!manager.shared_policy_transition_member_ready(peer));
}

/// The lone member of an update group over `routes` Loc-RIB routes takes
/// `work`, which drops it from the group, with readiness queries wired.
/// Returns the queries each stage answered inside `work`.
fn lone_member_leaves_group(
    routes: usize,
    work: impl FnOnce(&mut RibManager, PeerId),
) -> BTreeMap<&'static str, usize> {
    let (readiness_tx, readiness_rx) = mpsc::channel(2);
    let (mut manager, peers, _receivers) =
        direct_clean_transition_manager(1, routes, Some(readiness_rx));
    let peer = peers[0];
    let gid = manager.grouped_member_of(peer).unwrap();
    assert_eq!(manager.group_ribs[&gid].members.len(), 1);
    assert_eq!(manager.group_ribs[&gid].table.len(), routes);
    manager.replacement_readiness_receipts.clear();
    let answered =
        super::ingest_readiness::count_answered_readiness(&mut manager, readiness_tx, |manager| {
            work(manager, peer);
        });
    assert!(
        !manager.group_ribs.contains_key(&gid),
        "the last member's group table is retired"
    );
    // No policy transition is pending, so the group's owner is the ingest
    // one, never the replacement fence.
    assert_eq!(
        manager
            .replacement_readiness_receipts
            .last()
            .map(|receipt| receipt.kind),
        Some(super::super::ReadinessOwnerKind::Ingest)
    );
    answered
}

fn assert_group_retirement_answered(case: &str, routes: usize, answered: &BTreeMap<&str, usize>) {
    let retired = answered.get("retirement").copied().unwrap_or(0);
    assert!(
        retired >= routes,
        "{case}: retiring a {routes}-route group table answered {retired}: {answered:?}"
    );
}

/// A slow-peer flag moves the lone member of a group to the per-peer path,
/// retiring the group table in that turn: the retirement answers readiness
/// at every row.
#[test]
fn slow_peer_regroup_answers_readiness_while_retiring_the_group_table() {
    let routes = 256;
    let answered = lone_member_leaves_group(routes, |manager, peer| {
        manager.handle_update(RibUpdate::PeerSlowState {
            peer,
            session_id: 0,
            slow: true,
        });
        assert!(manager.grouped_member_of(peer).is_none());
    });
    assert_group_retirement_answered("slow peer", routes, &answered);
}

/// Attaching a conditional advertisement regroups the lone member of a
/// group, retiring the group table in that turn: the retirement answers
/// readiness at every row.
#[test]
fn conditional_attachment_regroup_answers_readiness_while_retiring_the_group_table() {
    let routes = 256;
    let answered = lone_member_leaves_group(routes, |manager, peer| {
        let (reply, mut capture) = oneshot::channel();
        manager.handle_update(RibUpdate::InstallConditionalAdvertisements {
            set: crate::ConditionalAdvertisementSet {
                definitions: vec![crate::ConditionalAdvertisement {
                    name: Arc::from("backup"),
                    advertise_policy: community_chain(0xFDE8_2103),
                    advertise_if: crate::ConditionalAdvertiseIf::Present,
                    condition_prefixes: vec![rustbgpd_policy::sets::PrefixSetEntry::exact(
                        Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 9), 32)),
                    )],
                    condition_policy: None,
                    settle_time: Duration::ZERO,
                    retiring: false,
                }],
                attachments: [(peer.addr().into(), vec![Arc::from("backup")])]
                    .into_iter()
                    .collect(),
            },
            prior_gates: std::collections::BTreeMap::new(),
            swapping_datasets: vec![],
            reply,
        });
        capture.try_recv().unwrap();
    });
    assert_group_retirement_answered("conditional attachment", routes, &answered);
}

/// The lone member's session going down retires its group table in the
/// teardown turn: the retirement answers readiness at every row.
#[test]
fn peer_down_answers_readiness_while_retiring_the_last_members_group() {
    let routes = 256;
    let answered = lone_member_leaves_group(routes, |manager, peer| {
        manager.handle_update(RibUpdate::PeerDown {
            peer,
            session_id: 0,
        });
    });
    assert_group_retirement_answered("peer down", routes, &answered);
}

const OVERLAP_SOURCE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 42);
const OVERLAP_RESTARTER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 43);
const OVERLAP_TAG: u32 = 0xFDE8_2101;
type OverlapInventory = BTreeMap<Prefix, (PeerId, u32)>;

fn overlap_prefix(index: u32) -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::from(0x0a01_0000 + index), 32)
}

#[test]
fn grouped_force_restores_otc_when_the_export_table_is_empty() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer = peer_v4(Ipv4Addr::new(192, 0, 2, 45));
    manager.handle_update(RibUpdate::SetPeerExportContext {
        peer,
        session_id: 0,
        local_role: Some(rustbgpd_wire::BgpRole::Customer),
    });
    let denied = overlap_prefix(1);
    let blocked = overlap_prefix(2);
    let mut output = register_direct_peer_with_policy(&mut manager, peer, Some(deny_chain(denied)));
    let mut otc = make_route_with_lp(blocked, OVERLAP_SOURCE, 100);
    AttrSet::edit(&mut otc.attributes, |attrs| {
        attrs.push(PathAttribute::OnlyToCustomer(64512));
    });
    churn_fixture_source(
        &mut manager,
        vec![make_route_with_lp(denied, OVERLAP_SOURCE, 100), otc],
        vec![],
    );
    let group = manager.grouped_member_of(peer).unwrap();
    assert!(manager.group_ribs[&group].table.is_empty());
    while output.try_recv().map(delivered).is_ok() {}
    manager.peer_otc_blocked.remove(&peer);
    manager.pending_otc_blocked.remove(&peer);

    let (reply, mut result) = oneshot::channel();
    manager.handle_refresh_peer_outbound(peer, reply, None);
    result.try_recv().unwrap().unwrap();
    assert!(
        manager
            .recorded_denials(peer)
            .contains_key(&Prefix::V4(denied))
    );
    assert_eq!(
        manager.peer_otc_blocked[&peer][&Prefix::V4(blocked)],
        HashSet::from([0])
    );
    assert!(std::iter::from_fn(|| output.try_recv().ok()).all(|row| row.announce.is_empty()));
}

#[test]
fn grouped_force_streams_ordered_denials_when_the_scope_ties() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer = peer_v4(Ipv4Addr::new(192, 0, 2, 45));
    let permitted = overlap_prefix(0);
    let policy = PolicyChain::new(vec![Policy {
        entries: (32..64)
            .map(|i| deny_statement(overlap_prefix(i)))
            .collect(),
        default_action: PolicyAction::Permit,
    }]);
    let mut output = register_direct_peer_with_policy(&mut manager, peer, Some(policy));
    let gid = manager.grouped_member_of(peer).unwrap();
    manager
        .group_ribs
        .get_mut(&gid)
        .unwrap()
        .prepare_policy_first_group();
    churn_fixture_source(
        &mut manager,
        (32..64)
            .chain([0])
            .map(|i| make_route_with_lp(overlap_prefix(i), OVERLAP_SOURCE, 100))
            .collect(),
        vec![],
    );
    while output.try_recv().map(delivered).is_ok() {}
    assert_eq!(manager.recorded_denials(peer).len(), 32);
    let (reply, mut result) = oneshot::channel();
    let ((), work) = super::grouped_move_work::measured(|| {
        manager.handle_refresh_peer_outbound(peer, reply, None);
    });
    result.try_recv().unwrap().unwrap();
    let sent = output.try_recv().map(delivered).unwrap();
    assert_eq!(sent.announce.len(), 1);
    assert_eq!(sent.announce[0].prefix, Prefix::V4(permitted));
    assert_eq!(manager.recorded_denials(peer).len(), 32);
    assert_eq!(work.total("history probes"), 0);
}

#[test]
fn grouped_force_replays_the_table_without_enumerating_the_loc_rib() {
    for rows in [8_u32, 32] {
        let (ready, rx) = mpsc::channel(1);
        let (mut manager, peers, mut feeds) =
            direct_clean_transition_fixture(&community_chain(0xFDE8_2101), 1, 0, Some(rx), None);
        let peer = peers[0];
        let routes = (0..rows)
            .map(|i| make_route_with_lp(overlap_prefix(i), OVERLAP_SOURCE, 100))
            .collect();
        churn_fixture_source(&mut manager, routes, vec![]);
        assert!(manager.grouped_member_of(peer).is_some());
        while feeds[0].try_recv().map(delivered).is_ok() {}
        // Exercise the missing-proof path: no admitted-key traversal can
        // answer the queries that must be served during the table walk.
        manager
            .pending_group_admitted
            .fail_next_allocation_for_test();
        let (reply, mut result) = oneshot::channel();
        let (answers, work) = super::grouped_move_work::measured(|| {
            super::ingest_readiness::count_answered_readiness(&mut manager, ready, |manager| {
                manager.handle_refresh_peer_outbound(peer, reply, None);
            })
        });
        result.try_recv().unwrap().unwrap();
        let sent = feeds[0].try_recv().map(delivered).unwrap();
        assert_eq!(sent.announce.len(), rows as usize);
        assert_eq!(
            sent.announce
                .iter()
                .map(|row| row.prefix)
                .collect::<HashSet<_>>(),
            (0..rows).map(|i| Prefix::V4(overlap_prefix(i))).collect()
        );
        assert!(sent.unicast_withdrawals().next().is_none());
        assert_eq!(work.total("resync table rows"), rows as usize);
        assert_eq!(answers.get("group_resync_row"), Some(&(rows as usize)));
        assert_eq!(work.total("resync winner rows"), 0);
    }
}

// The EoR between two ordinary UPDATEs later in the test will remove this
// source's stale sentinel, giving their FIFO order a visible wire consequence.
fn seed_overlap_restart(manager: &mut RibManager, sentinel: Ipv4Prefix) {
    let peer = peer_v4(OVERLAP_RESTARTER);
    distribute_direct_route(manager, OVERLAP_RESTARTER, sentinel);
    manager.handle_update(RibUpdate::PeerGracefulRestart {
        peer,
        session_id: 0,
        restart_time: 120,
        stale_routes_time: 360,
        gr_families: ipv4_sendable(),
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: vec![],
        llgr_stale_time: 0,
    });
    manager.handle_update(registering_peer_up(peer, 0));
    assert!(manager.loc_rib.get(&Prefix::V4(sentinel)).unwrap().is_stale);
}

fn join_overlap_founder(manager: &mut RibManager, n: u8) -> mpsc::Receiver<OutboundRouteUpdate> {
    let (tx, rx) = mpsc::channel(16);
    let mut up = super::lifecycle::test_peer_up(peer_v4(Ipv4Addr::new(10, 43, 0, n)), 17, tx);
    if let RibUpdate::PeerUp {
        is_ebgp,
        route_reflector_client,
        ..
    } = &mut up
    {
        *is_ebgp = false;
        *route_reflector_client = true;
    }
    manager.handle_update(up);
    rx
}

fn overflow_with_staged_withdrawal(
    manager: &mut RibManager,
    expected: &mut OverlapInventory,
) -> Prefix {
    use crate::loc_rib::{REGISTRATION_PAGE_SIZE, RegistrationScanStatus};
    // Leave enough live slots to prove a few real actor polls cannot have
    // completed retirement by the time a queued UPDATE reaches its receiver.
    let populated = |manager: &RibManager| {
        expected
            .keys()
            .filter(|&&p| manager.first_group_contains(p))
            .count()
    };
    for _ in 0..32 {
        manager.advance_first_group_build();
        if populated(manager) > 9 * REGISTRATION_PAGE_SIZE {
            break;
        }
    }
    assert!(populated(manager) > 9 * REGISTRATION_PAGE_SIZE);
    let victim = *expected
        .keys()
        .find(|&&p| manager.first_group_contains(p))
        .unwrap();
    let mut replacements = Vec::new();
    for (&prefix, winner) in expected
        .iter_mut()
        .filter(|(p, _)| **p != victim)
        .take(4096)
    {
        let Prefix::V4(v4) = prefix else {
            unreachable!()
        };
        replacements.push(make_route_with_lp(v4, OVERLAP_SOURCE, 150));
        winner.1 = 150;
    }
    assert_eq!(replacements.len(), 4096);
    churn_fixture_source(manager, replacements, Vec::new());
    assert_eq!(
        manager.loc_rib.registration_scan_status(),
        RegistrationScanStatus::Scanning
    );
    churn_fixture_source(manager, Vec::new(), vec![victim]);
    assert_eq!(
        manager.loc_rib.registration_scan_status(),
        RegistrationScanStatus::Overflow
    );
    assert!(manager.loc_rib.get(&victim).is_none());
    expected.remove(&victim);
    manager.advance_first_group_build();
    victim
}

enum OverlapPolicy {
    Single,
    AuthoritativeBatch,
}

impl OverlapPolicy {
    fn submit(
        &self,
        tx: &mpsc::Sender<RibUpdate>,
        members: &[PeerId],
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
        match self {
            Self::Single => {
                let (reply, response) = oneshot::channel();
                tx.try_send(RibUpdate::ReplacePeerExportPolicy {
                    expected_registration: None,
                    peer: members[0],
                    export_policy: None,
                    reply,
                })
                .unwrap();
                Box::pin(async move {
                    assert_eq!(response.await.unwrap(), Ok(()));
                })
            }
            Self::AuthoritativeBatch => {
                let (reply, response) = oneshot::channel();
                tx.try_send(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                    replacements: members[..2]
                        .iter()
                        .map(|&peer| crate::update::PeerExportPolicyReplacement {
                            original_registration: None,
                            peer,
                            export_policy: None,
                        })
                        .collect(),
                    reply,
                })
                .unwrap();
                Box::pin(async move {
                    assert_eq!(response.await.unwrap(), Ok(Vec::new()));
                })
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum OverlapEvent {
    Marker(u32, bool),
    EndOfRibWithdrawal,
}

fn overlap_events(
    updates: &[OutboundRouteUpdate],
    marker: Prefix,
    sentinel: Prefix,
) -> Vec<OverlapEvent> {
    let mut events = Vec::new();
    for update in updates {
        for &(prefix, _) in update.unicast_withdrawals() {
            if prefix == sentinel {
                events.push(OverlapEvent::EndOfRibWithdrawal);
            }
        }
        for row in update.announce.iter().filter(|row| {
            row.prefix == marker && update.announce_source_exclusion != Some(row.peer)
        }) {
            events.push(OverlapEvent::Marker(
                row.local_pref(),
                row.communities().contains(&OVERLAP_TAG),
            ));
        }
    }
    events
}

fn check_overlap_founder(
    initial_pages: Vec<OutboundRouteUpdate>,
    receiver: &mut mpsc::Receiver<OutboundRouteUpdate>,
    base: &OverlapInventory,
    victim: Prefix,
    sentinel: Prefix,
    marker: Prefix,
) {
    let mut inventory = OverlapInventory::new();
    let mut ends = 0;
    let rest = std::iter::from_fn(|| receiver.try_recv().ok().map(delivered));
    for update in initial_pages.into_iter().chain(rest) {
        for &(prefix, _) in update.unicast_withdrawals() {
            inventory.remove(&prefix);
        }
        for row in update
            .announce
            .iter()
            .filter(|row| update.announce_source_exclusion != Some(row.peer))
        {
            assert_ne!(
                row.prefix, victim,
                "overflow withdrawal resurrected in replay"
            );
            assert!(!row.communities().contains(&OVERLAP_TAG));
            let prior = inventory.insert(row.prefix, (row.peer, row.local_pref()));
            if ends == 0 {
                assert!(prior.is_none(), "duplicate initial row {}", row.prefix);
            }
        }
        if !update.end_of_rib.is_empty() {
            assert_eq!(update.end_of_rib, ipv4_sendable());
            ends += 1;
            assert!(
                base.iter().all(|(p, r)| inventory.get(p) == Some(r)),
                "all current base winners before initial EoR"
            );
            assert!(
                inventory.contains_key(&marker),
                "pre-commit marker missing at EoR"
            );
        }
    }
    assert_eq!(ends, 1);
    assert_eq!(
        inventory.remove(&marker),
        Some((peer_v4(OVERLAP_RESTARTER), 180))
    );
    assert!(!inventory.contains_key(&sentinel));
    assert_eq!(&inventory, base);
}

#[tokio::test]
async fn single_policy_waits_for_overflow_retirement_while_updates_reach_receivers() {
    check_policy_during_overflow(OverlapPolicy::Single).await;
}

#[tokio::test]
async fn authoritative_policy_batch_waits_for_overflow_retirement_while_updates_reach_receivers() {
    check_policy_during_overflow(OverlapPolicy::AuthoritativeBatch).await;
}

struct PolicyOverlap {
    manager: RibManager,
    members: Vec<PeerId>,
    receivers: Vec<mpsc::Receiver<OutboundRouteUpdate>>,
    founders: [mpsc::Receiver<OutboundRouteUpdate>; 2],
    base: OverlapInventory,
    victim: Prefix,
    sentinel: Ipv4Prefix,
}

fn policy_overlap() -> PolicyOverlap {
    let (mut manager, members, mut receivers) = direct_clean_transition_manager(3, 0, None);
    manager.outbound_row_credit_override = None;
    let mut base: OverlapInventory = (0..12_288)
        .map(|i| {
            (
                Prefix::V4(overlap_prefix(i)),
                (peer_v4(OVERLAP_SOURCE), 100),
            )
        })
        .collect();
    distribute_direct_routes(
        &mut manager,
        OVERLAP_SOURCE,
        (0..12_288).map(overlap_prefix),
    );
    let sentinel = overlap_prefix(20_000);
    seed_overlap_restart(&mut manager, sentinel);
    for receiver in &mut receivers {
        while receiver.try_recv().map(delivered).is_ok() {}
    }
    manager.first_group_build_min_routes = 1;
    let first = join_overlap_founder(&mut manager, 1);
    let victim = overflow_with_staged_withdrawal(&mut manager, &mut base);
    let second = join_overlap_founder(&mut manager, 2);
    for receiver in &mut receivers {
        while receiver.try_recv().map(delivered).is_ok() {}
    }
    PolicyOverlap {
        manager,
        members,
        receivers,
        founders: [first, second],
        base,
        victim,
        sentinel,
    }
}

fn observe_policy_during_retirement(
    mut actor: std::pin::Pin<&mut impl std::future::Future>,
    remaining: usize,
    receivers: &mut [mpsc::Receiver<OutboundRouteUpdate>],
    membership: impl std::future::Future<Output = String>,
    original_group: usize,
) -> [Vec<OutboundRouteUpdate>; 3] {
    use std::task::{Context, Poll, Waker};

    let mut membership = std::pin::pin!(membership);
    let mut wire = [Vec::new(), Vec::new(), Vec::new()];
    // Even one maximum retirement page on EVERY poll leaves part of the
    // old allocation live when the marker and membership query arrive.
    for _ in 0..(remaining - 1) / crate::loc_rib::REGISTRATION_PAGE_SIZE {
        let mut cx = Context::from_waker(Waker::noop());
        assert!(actor.as_mut().poll(&mut cx).is_pending());
        for (receiver, log) in receivers.iter_mut().zip(&mut wire) {
            log.extend(std::iter::from_fn(|| {
                receiver.try_recv().ok().map(delivered)
            }));
        }
        if !wire[2].is_empty()
            && let Poll::Ready(label) = membership.as_mut().poll(&mut cx)
        {
            assert_eq!(label, format!("group:{original_group}"));
            return wire;
        }
    }
    panic!("the witness and the old membership must be observable during retirement");
}

async fn check_policy_during_overflow(policy: OverlapPolicy) {
    use crate::loc_rib::REGISTRATION_PAGE_SIZE;
    use OverlapEvent::{EndOfRibWithdrawal, Marker};
    use std::task::{Context, Waker};

    let PolicyOverlap {
        mut manager,
        members,
        mut receivers,
        founders: [mut first, mut second],
        base,
        victim,
        sentinel,
    } = policy_overlap();
    let marker = overlap_prefix(20_001);
    let remaining = manager.first_group_retiring_slots().unwrap();
    assert!(remaining > 7 * REGISTRATION_PAGE_SIZE);
    manager.publish_export_roster();
    let roster = manager.export_roster();
    let (tx, rx) = mpsc::channel(16);
    manager.rx = rx;
    let original_group = manager.grouped_member_of(members[0]).unwrap();
    let (query_tx, query_rx) = mpsc::channel(1);
    manager.query_rx = query_rx;
    let mut response = policy.submit(&tx, &members);
    let source = peer_v4(OVERLAP_RESTARTER);
    let update = |pref| {
        super::lifecycle::test_routes_received(
            source,
            vec![make_route_with_lp(marker, OVERLAP_RESTARTER, pref)],
        )
    };
    tx.try_send(update(170)).unwrap();
    let mut actor = Box::pin(manager.run_actor());
    let mut wire = observe_policy_during_retirement(
        actor.as_mut(),
        remaining,
        &mut receivers,
        query_update_group(&query_tx, members[0]),
        original_group,
    );
    for index in [0, 2] {
        assert_eq!(
            overlap_events(&wire[index], Prefix::V4(marker), Prefix::V4(sentinel)),
            [Marker(170, true)]
        );
    }
    assert!(
        response
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    assert!(roster.load().for_peer(members[0]).is_some());
    assert!(first.is_empty() && second.is_empty());
    tx.try_send(RibUpdate::EndOfRib {
        peer: source,
        session_id: 0,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    })
    .unwrap();
    tx.try_send(update(180)).unwrap();
    let actor = tokio::spawn(actor);
    response.await;
    // Each delivered page releases the founder's slot for the next page.
    let family = (Afi::Ipv4, Safi::Unicast);
    let (first_pages, second_pages) = tokio::join!(
        drain_until_eor(&mut first, family),
        drain_until_eor(&mut second, family),
    );
    drop(query_tx);
    drop(tx);
    let manager = actor.await.unwrap();
    for (receiver, log) in receivers.iter_mut().zip(&mut wire) {
        log.extend(std::iter::from_fn(|| {
            receiver.try_recv().ok().map(delivered)
        }));
    }
    let marker = Prefix::V4(marker);
    let sentinel = Prefix::V4(sentinel);
    assert_eq!(
        overlap_events(&wire[2], marker, sentinel),
        [Marker(170, true), EndOfRibWithdrawal, Marker(180, true)]
    );
    let changes = overlap_events(&wire[0], marker, sentinel);
    assert_eq!(changes.first(), Some(&Marker(170, true)));
    assert_eq!(changes.last(), Some(&Marker(180, false)));
    assert_eq!(
        changes.iter().filter(|e| **e == EndOfRibWithdrawal).count(),
        1
    );
    assert!(manager.loc_rib.get(&victim).is_none());
    assert!(manager.loc_rib.get(&sentinel).is_none());
    assert_eq!(manager.loc_rib.get(&marker).unwrap().local_pref(), 180);
    assert!(roster.load().for_peer(members[0]).is_none());
    for (pages, rx) in [(first_pages, &mut first), (second_pages, &mut second)] {
        check_overlap_founder(pages, rx, &base, victim, sentinel, marker);
    }
}

#[tokio::test]
async fn closing_a_parked_policy_reply_cancels_forward_but_still_restores() {
    for restore in [false, true] {
        let (mut manager, members, mut receivers) = direct_clean_transition_manager(2, 0, None);
        manager.outbound_row_credit_override = None;
        distribute_direct_routes(&mut manager, OVERLAP_SOURCE, (0..1100).map(overlap_prefix));
        for receiver in &mut receivers {
            while receiver.try_recv().map(delivered).is_ok() {}
        }
        let old_group = manager.grouped_member_of(members[0]).unwrap();
        manager.first_group_build_min_routes = 1;
        let mut founder = join_overlap_founder(&mut manager, 1);
        manager.advance_first_group_build();
        assert!((0..1100).any(|i| manager.first_group_contains(Prefix::V4(overlap_prefix(i)))));

        let replacements = members
            .iter()
            .map(|&peer| crate::update::PeerExportPolicyReplacement {
                original_registration: None,
                peer,
                export_policy: None,
            })
            .collect();
        if restore {
            let (reply, mut response) = oneshot::channel();
            manager.handle_update(RibUpdate::RestorePacedExportPolicies {
                replacements,
                cost: None,
                reply,
            });
            assert_eq!(
                response.try_recv().unwrap_err(),
                oneshot::error::TryRecvError::Empty
            );
            drop(response);
        } else {
            let (reply, mut response) = oneshot::channel();
            manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                replacements,
                reply,
            });
            assert_eq!(
                response.try_recv().unwrap_err(),
                oneshot::error::TryRecvError::Empty
            );
            drop(response);
        }
        assert!(manager.first_group_pending_writer().is_some());
        assert_eq!(manager.grouped_member_of(members[0]), Some(old_group));
        let (tx, rx) = mpsc::channel(8);
        manager.rx = rx;
        let actor = tokio::spawn(manager.run_actor());
        loop {
            let update = fixture_update(founder.recv()).await;
            if !update.end_of_rib.is_empty() {
                assert_eq!(update.end_of_rib, ipv4_sendable());
                break;
            }
        }
        drop(tx);
        let manager = actor.await.unwrap();
        let destination = manager
            .grouped_member_of(peer_v4(Ipv4Addr::new(10, 43, 0, 1)))
            .unwrap();
        assert_ne!(old_group, destination);
        // A cost-less paced request applies exactly its first member. The
        // abandoned forward batch would have committed both as a cohort.
        assert_eq!(
            manager.grouped_member_of(members[0]),
            Some(if restore { destination } else { old_group })
        );
        assert_eq!(manager.export_policy_for(members[0]).is_none(), restore);
        assert_eq!(manager.grouped_member_of(members[1]), Some(old_group));
        assert!(manager.export_policy_for(members[1]).is_some());
    }
}

#[tokio::test]
async fn canceled_optional_preparation_returns_the_healthy_scan_to_the_founder() {
    let (mut manager, members, _receivers) = direct_clean_transition_manager(1, 0, None);
    manager.outbound_row_credit_override = None;
    let mut expected: std::collections::HashSet<_> =
        (0..4096).map(|i| Prefix::V4(overlap_prefix(i))).collect();
    distribute_direct_routes(&mut manager, OVERLAP_SOURCE, (0..4096).map(overlap_prefix));
    manager.first_group_build_min_routes = 1;
    let mut founder = join_overlap_founder(&mut manager, 1);
    manager.advance_first_group_build();
    let staged = *expected
        .iter()
        .find(|p| manager.first_group_contains(**p))
        .unwrap();
    let (reply, response) = oneshot::channel();
    manager.handle_update(RibUpdate::PrepareExportPolicyDestination {
        preparation: None,
        peer: members[0],
        export_policy: None,
        reply,
    });
    assert!(manager.first_group_pending_writer().is_some());
    drop(response);
    manager.advance_first_group_build();
    assert!(manager.first_group_pending_writer().is_none());

    // The copied row must survive every intervening turn. A healthy table
    // retired or restarted in place would lose it before publication.
    for _ in 0..128 {
        if manager.first_group_build.is_none() {
            break;
        }
        assert!(manager.first_group_contains(staged));
        assert!(founder.is_empty());
        manager.advance_first_group_build();
    }
    assert!(manager.first_group_build.is_none());
    let mut ends = 0;
    while let Ok(update) = founder.try_recv().map(delivered) {
        for row in update.announce.iter() {
            assert_eq!(ends, 0);
            assert_eq!(row.peer, peer_v4(OVERLAP_SOURCE));
            assert!(!row.communities().contains(&OVERLAP_TAG));
            assert!(
                expected.remove(&row.prefix),
                "unexpected or duplicate {}",
                row.prefix
            );
        }
        if !update.end_of_rib.is_empty() {
            assert!(expected.is_empty());
            assert_eq!(update.end_of_rib, ipv4_sendable());
            ends += 1;
        }
    }
    assert_eq!(ends, 1);
}

mod action_repair;
mod alternate_writes;
mod authoritative_cohort;
mod cancelled_prestage;
mod clean_destination_discovery;
mod clean_session_end;
mod clean_transition_timers;
mod cohort_caller_refusals;
mod cohort_mover_retry;
mod commit_source_retirement;
mod competing_policy_destination;
mod dirty_inventory_work;
mod distinct_reload_controls;
mod distinct_reload_scope_receipt;
mod distinct_reload_work;
mod fenced_inventory_paging;
mod optional_eviction_writer;
mod prepared_handback;
mod prestaged_control_index;
mod reload_joiner;
mod retained_probe_work;
mod slot_histories;
mod slow_handoff;
mod stable_denial;
mod withdraw_source_exclusion;

/// Removing interest in a refused route must not subtract it from the
/// remaining route's count. Regaining interest reprobes the refused route.
#[test]
fn rtc_membership_changes_keep_refused_vpn_counts_exact_after_resync() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let ip = Ipv4Addr::new(10, 252, 2, 1);
    let peer = peer_v4(ip);
    let mut families = vpn_sendable();
    families.push((Afi::Ipv4, Safi::RtConstrain));
    let mut receiver = register_direct_peer_with_families(&mut manager, peer, families);
    assert!(manager.vpn_grouped_member_of(peer).is_some());
    let interest = make_rtc_rib_route(ip, 200, 100);
    manager.handle_rtc_routes_received(
        peer,
        vec![make_rtc_rib_route(ip, 100, 100), interest.clone()],
        vec![],
    );
    let source = Ipv4Addr::new(192, 0, 2, 252);
    let mut visible = make_vpn_rib_route_with_rts(source, 1, vec![rt(100)]);
    let mut refused = make_vpn_rib_route_with_rts(source, 2, vec![rt(200)]);
    visible.origin_type = crate::route::RouteOrigin::Ebgp;
    refused.origin_type = crate::route::RouteOrigin::Ebgp;
    let key = crate::update::ExactExportKey::Vpn(refused.key());
    let encoder = super::exportability::MockExactExportEncoder::accepting(1);
    encoder.set_profile(1, [key.clone()]);
    manager.peer_export_encoders.insert(peer, encoder);
    manager.handle_vpn_routes_received(peer_v4(source), vec![visible.clone(), refused], vec![]);

    let check = |manager: &RibManager| {
        assert_eq!(manager.grouped_vpn_advertised_count(peer), Some(1));
        assert_eq!(manager.grouped_vpn_advertised_lens(peer), Some([1, 0]));
    };
    let mut wire = HashSet::new();
    let mut drain = |receiver: &mut mpsc::Receiver<OutboundRouteUpdate>| {
        while let Ok(update) = receiver.try_recv() {
            for key in update.vpn_withdraw {
                wire.remove(&key);
            }
            wire.extend(update.vpn_announce.iter().map(VpnRibRoute::key));
        }
        assert_eq!(wire, HashSet::from([visible.key()]));
    };
    check(&manager);
    drain(&mut receiver);
    for dirty in [false, true] {
        assert!(manager.peer_unexportable[&peer].contains(&key));
        if dirty {
            assert!(manager.mark_outbound_dirty(peer));
        }
        manager.handle_rtc_routes_received(peer, vec![], vec![interest.key()]);
        if dirty {
            assert!(manager.dirty_peers.contains(&peer));
            manager.resync_dirty_peers_bounded();
        }
        assert!(!manager.dirty_peers.contains(&peer));
        check(&manager);
        drain(&mut receiver);
        manager.handle_rtc_routes_received(peer, vec![interest.clone()], vec![]);
        check(&manager);
        drain(&mut receiver);
    }
}

#[test]
fn vpn_distribution_holds_at_most_one_staged_group_at_once() {
    for groups in [2usize, 17] {
        let (_tx, rx) = mpsc::channel(1);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        let mut receivers = Vec::with_capacity(groups);
        let mut seen_gids = HashSet::new();
        for i in 0..groups {
            let peer = peer_v4(Ipv4Addr::new(
                10,
                253,
                0,
                u8::try_from(i + 1).expect("group index fits in u8"),
            ));
            let mut stmt = deny_statement(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0));
            stmt.prefix = None;
            stmt.action = PolicyAction::Permit;
            stmt.modifications.set_med =
                Some(100 + u32::try_from(i).expect("group index fits in u32"));
            let chain = PolicyChain::new(vec![Policy {
                entries: vec![stmt],
                default_action: PolicyAction::Permit,
            }]);
            let (tx_out, mut rx_out) = mpsc::channel(8);
            manager.handle_update(RibUpdate::PeerUp {
                supersedes: None,
                peer,
                session_id: 0,
                peer_asn: 65001,
                peer_router_id: Ipv4Addr::new(10, 253, 0, u8::try_from(i + 1).unwrap()),
                outbound_tx: tx_out,
                export_policy: Some(chain),
                sendable_families: vpn_sendable(),
                is_ebgp: true,
                route_reflector_client: false,
                sole_neighbor: false,
                orr_vantage: None,
                per_client_best: false,
                interpret_rfc1997: true,
                add_path_send_families: Vec::new(),
                negotiated_orf_recv: Vec::new(),
                negotiated_llgr_families: Vec::new(),
            });
            while rx_out.try_recv().map(delivered).is_ok() {}
            seen_gids.insert(manager.vpn_grouped_member_of(peer).expect("grouped VPN"));
            receivers.push((peer, rx_out));
        }
        assert_eq!(seen_gids.len(), groups);

        let source = Ipv4Addr::new(192, 0, 2, 253);
        let routes: Vec<_> = (0..16u8)
            .map(|k| {
                let mut route = make_vpn_rib_route(source, k, 100 + u32::from(k), 100);
                route.origin_type = crate::route::RouteOrigin::Ebgp;
                route
            })
            .collect();
        register_test_peer(&mut manager, peer_v4(source), 0);

        crate::manager::update_groups::vpn_stage_peak::reset();
        manager.handle_update(RibUpdate::VpnRoutesReceived {
            peer: peer_v4(source),
            session_id: 0,
            announced: routes,
            withdrawn: vec![],
        });
        while manager.process_next_route_chunk() {}

        assert_eq!(
            crate::manager::update_groups::vpn_stage_peak::peak(),
            1,
            "peak concurrently staged VPN groups must stay 1 for {groups} groups"
        );
        for (i, (_, rx_out)) in receivers.iter_mut().enumerate() {
            let update = rx_out.try_recv().map(delivered).unwrap();
            assert_eq!(update.vpn_announce.len(), 16);
            let expected_med = 100 + u32::try_from(i).unwrap();
            assert!(
                update
                    .vpn_announce
                    .iter()
                    .all(|r| r.med_attr() == Some(expected_med))
            );
        }
    }
}

#[test]
fn vpn_group_staging_reuses_export_memo_across_keys() {
    let measure = |count: u8| -> (usize, Vec<VpnRibRoute>) {
        let (_tx, rx) = mpsc::channel(1);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        let peer = peer_v4(Ipv4Addr::new(10, 253, 1, 1));
        let mut stmt = deny_statement(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0));
        stmt.prefix = None;
        stmt.action = PolicyAction::Permit;
        stmt.modifications.set_med = Some(123);
        let chain = PolicyChain::new(vec![Policy {
            entries: vec![stmt],
            default_action: PolicyAction::Permit,
        }]);
        let (tx_out, mut rx_out) = mpsc::channel(8);
        manager.handle_update(RibUpdate::PeerUp {
            supersedes: None,
            peer,
            session_id: 0,
            peer_asn: 65001,
            peer_router_id: Ipv4Addr::new(10, 253, 1, 1),
            outbound_tx: tx_out,
            export_policy: Some(chain),
            sendable_families: vpn_sendable(),
            is_ebgp: true,
            route_reflector_client: false,
            sole_neighbor: false,
            orr_vantage: None,
            per_client_best: false,
            interpret_rfc1997: true,
            add_path_send_families: Vec::new(),
            negotiated_orf_recv: Vec::new(),
            negotiated_llgr_families: Vec::new(),
        });
        while rx_out.try_recv().map(delivered).is_ok() {}
        assert!(manager.vpn_grouped_member_of(peer).is_some());

        let source = Ipv4Addr::new(192, 0, 2, 251);
        let routes: Vec<_> = (0..count)
            .map(|k| {
                let mut route = make_vpn_rib_route(source, k, 100 + u32::from(k), 100);
                route.origin_type = crate::route::RouteOrigin::Ebgp;
                route
            })
            .collect();
        register_test_peer(&mut manager, peer_v4(source), 0);

        let before = crate::manager::slice_timing::group_work()
            .get("export_intern_lookups")
            .copied()
            .unwrap_or_default();
        manager.handle_update(RibUpdate::VpnRoutesReceived {
            peer: peer_v4(source),
            session_id: 0,
            announced: routes,
            withdrawn: vec![],
        });
        while manager.process_next_route_chunk() {}
        let after = crate::manager::slice_timing::group_work()
            .get("export_intern_lookups")
            .copied()
            .unwrap_or_default();
        let update = rx_out.try_recv().map(delivered).unwrap();
        (after - before, update.vpn_announce.as_ref().clone())
    };

    let (lookups_small, routes_small) = measure(16);
    let (lookups_large, routes_large) = measure(200);
    assert_eq!(routes_small.len(), 16);
    assert_eq!(routes_large.len(), 200);
    assert_eq!(
        lookups_small, 1,
        "16 keys sharing one attribute set should perform 1 export intern lookup, got {lookups_small}"
    );
    assert_eq!(
        lookups_large, 1,
        "200 keys sharing one attribute set should stay flat at 1 export intern lookup, got {lookups_large}"
    );
    for route in &routes_large[1..] {
        assert!(
            Arc::ptr_eq(&routes_large[0].attributes, &route.attributes),
            "memoized export outcomes must share one AttrSet allocation"
        );
        assert_eq!(route.med_attr(), Some(123));
    }
}

#[test]
fn vpn_group_export_memo_preserves_prefix_specific_verdicts() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer = peer_v4(Ipv4Addr::new(10, 253, 2, 1));
    let mut med11 = deny_statement(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 1, 0), 24));
    med11.action = PolicyAction::Permit;
    med11.modifications.set_med = Some(11);
    let mut med22 = deny_statement(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 2, 0), 24));
    med22.action = PolicyAction::Permit;
    med22.modifications.set_med = Some(22);
    let deny3 = deny_statement(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 3, 0), 24));
    let chain = PolicyChain::new(vec![Policy {
        entries: vec![med11, med22, deny3],
        default_action: PolicyAction::Permit,
    }]);
    let (tx_out, mut rx_out) = mpsc::channel(8);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        peer,
        session_id: 0,
        peer_asn: 65001,
        peer_router_id: Ipv4Addr::new(10, 253, 2, 1),
        outbound_tx: tx_out,
        export_policy: Some(chain),
        sendable_families: vpn_sendable(),
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: Vec::new(),
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    });
    while rx_out.try_recv().map(delivered).is_ok() {}

    let source = Ipv4Addr::new(192, 0, 2, 250);
    let mut r1 = make_vpn_rib_route(source, 1, 101, 100);
    let mut r2 = make_vpn_rib_route(source, 2, 102, 100);
    let mut r3 = make_vpn_rib_route(source, 3, 103, 100);
    let mut r1_rd2 = make_vpn_rib_route(source, 1, 104, 100);
    r1_rd2.nlri.route_distinguisher = RouteDistinguisher([0, 0, 0xFD, 0xE8, 0, 0, 0, 2]);
    let shared_attrs = Arc::clone(&r1.attributes);
    for r in [&mut r1, &mut r2, &mut r3, &mut r1_rd2] {
        r.origin_type = crate::route::RouteOrigin::Ebgp;
        r.attributes = Arc::clone(&shared_attrs);
    }
    register_test_peer(&mut manager, peer_v4(source), 0);
    manager.handle_update(RibUpdate::VpnRoutesReceived {
        peer: peer_v4(source),
        session_id: 0,
        announced: vec![r1.clone(), r2.clone(), r3.clone(), r1_rd2.clone()],
        withdrawn: vec![],
    });
    while manager.process_next_route_chunk() {}

    let update = rx_out.try_recv().map(delivered).unwrap();
    let by_key: HashMap<_, _> = update
        .vpn_announce
        .iter()
        .map(|r| (r.key(), r.med_attr()))
        .collect();
    assert_eq!(by_key.len(), 3);
    assert_eq!(by_key.get(&r1.key()), Some(&Some(11)));
    assert_eq!(by_key.get(&r2.key()), Some(&Some(22)));
    assert_eq!(by_key.get(&r1_rd2.key()), Some(&Some(11)));
    assert!(!by_key.contains_key(&r3.key()));
    let stats = manager
        .export_policy_counters
        .get(&peer)
        .unwrap()
        .snapshot();
    assert_eq!(stats.export_policy_routes_permitted, 3);
    assert_eq!(stats.export_policy_routes_denied, 1);
}

fn vpn_diff_policies() -> [PolicyChain; 3] {
    // Chain 0: prefix-based policy (deny 10.0.0.0/24, MED 11 on 10.0.1.0/24, default MED 50)
    let deny0 = deny_statement(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24));
    let mut med11 = deny_statement(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 1, 0), 24));
    med11.action = PolicyAction::Permit;
    med11.modifications.set_med = Some(11);
    let mut def50 = deny_statement(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0));
    def50.prefix = None;
    def50.action = PolicyAction::Permit;
    def50.modifications.set_med = Some(50);
    let prefix_chain = PolicyChain::new(vec![Policy {
        entries: vec![deny0, med11, def50],
        default_action: PolicyAction::Permit,
    }]);

    // Chain 1: community-based policy (match 65001:1 -> MED 77 + tag 65000:99)
    let mut comm_stmt = deny_statement(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0));
    comm_stmt.prefix = None;
    comm_stmt.action = PolicyAction::Permit;
    comm_stmt.match_community = vec![rustbgpd_policy::CommunityMatch::Standard {
        value: (65001u32 << 16) | 0x0001,
    }];
    comm_stmt.modifications.set_med = Some(77);
    comm_stmt
        .modifications
        .communities_add
        .push((65000u32 << 16) | 0x0063);
    let comm_chain = PolicyChain::new(vec![Policy {
        entries: vec![comm_stmt],
        default_action: PolicyAction::Permit,
    }]);

    // Chain 2: RT-modifying policy (adds RT 65001:300 so !vpn_rt_passthrough)
    let mut rt_stmt = deny_statement(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0));
    rt_stmt.prefix = None;
    rt_stmt.action = PolicyAction::Permit;
    rt_stmt.modifications.set_med = Some(33);
    rt_stmt.modifications.extended_communities_add.push(rt(300));
    let rt_chain = PolicyChain::new(vec![Policy {
        entries: vec![rt_stmt],
        default_action: PolicyAction::Permit,
    }]);

    [prefix_chain, comm_chain, rt_chain]
}

type VpnWireView = HashMap<crate::route::VpnRibRouteKey, (VpnNlri, IpAddr, Arc<AttrSet>)>;

struct VpnDiffClient {
    peer: PeerId,
    ip: Ipv4Addr,
    rtc: bool,
    chain_idx: usize,
    rx_grouped: Option<mpsc::Receiver<OutboundRouteUpdate>>,
    rx_private: Option<mpsc::Receiver<OutboundRouteUpdate>>,
    wire_grouped: VpnWireView,
    wire_private: VpnWireView,
}

fn drain_vpn_wire(rx: &mut Option<mpsc::Receiver<OutboundRouteUpdate>>, wire: &mut VpnWireView) {
    let Some(rx) = rx.as_mut() else {
        return;
    };
    while let Ok(update) = rx.try_recv().map(delivered) {
        for key in update.vpn_withdraw {
            wire.remove(&key);
        }
        for route in update.vpn_announce.iter() {
            wire.insert(
                route.key(),
                (
                    route.nlri.clone(),
                    route.next_hop,
                    Arc::clone(&route.attributes),
                ),
            );
        }
    }
}

fn register_vpn_diff_client(
    mgr: &mut RibManager,
    peer: PeerId,
    ip: Ipv4Addr,
    chain: PolicyChain,
    rtc: bool,
    private: bool,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let (tx_out, rx_out) = mpsc::channel(2);
    let mut fams = vpn_sendable();
    if rtc {
        fams.push((Afi::Ipv4, Safi::RtConstrain));
    }
    mgr.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        peer,
        session_id: 0,
        peer_asn: 65001,
        peer_router_id: ip,
        outbound_tx: tx_out,
        export_policy: Some(chain),
        sendable_families: fams,
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: Vec::new(),
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    });
    if private {
        mgr.handle_update(RibUpdate::PeerSlowState {
            peer,
            session_id: 0,
            slow: true,
        });
    }
    rx_out
}

fn make_random_vpn_route(source: Ipv4Addr, next_u64: &mut impl FnMut() -> u64) -> VpnRibRoute {
    let octet = u8::try_from(next_u64() % 5).unwrap();
    let rd_lo = u8::try_from(1 + (next_u64() % 2)).unwrap();
    let lp = 100 + u32::try_from((next_u64() % 3) * 50).unwrap();
    let label = 100 + u32::try_from(next_u64() % 4).unwrap();
    let rt_id = if next_u64().is_multiple_of(2) {
        100
    } else {
        200
    };
    let mut route = make_vpn_rib_route_with_rts(source, octet, vec![rt(rt_id)]);
    route.nlri.route_distinguisher = RouteDistinguisher([0, 0, 0xFD, 0xE8, 0, 0, 0, rd_lo]);
    route.nlri.labels = vec![MplsLabelEntry::try_new(label, 0, true).unwrap()];
    route.origin_type = crate::route::RouteOrigin::Ebgp;
    let add_comm = next_u64().is_multiple_of(2);
    AttrSet::edit(&mut route.attributes, |attrs| {
        for attr in attrs.iter_mut() {
            if let PathAttribute::LocalPref(v) = attr {
                *v = lp;
            }
        }
        if add_comm {
            attrs.push(PathAttribute::Communities(vec![(65001u32 << 16) | 0x0001]));
        }
    });
    route
}

fn run_vpn_diff_step(
    next_u64: &mut impl FnMut() -> u64,
    grouped: &mut RibManager,
    private: &mut RibManager,
    clients: &mut [VpnDiffClient],
    policies: &[PolicyChain; 3],
    sources: [Ipv4Addr; 2],
    source_live: &mut [Vec<crate::route::VpnRibRouteKey>; 2],
) {
    let op = next_u64() % 10;
    let hold_back_idx = (op == 8).then(|| usize::try_from(next_u64() % 5).unwrap());
    for (idx, c) in clients.iter_mut().enumerate() {
        if hold_back_idx != Some(idx) {
            drain_vpn_wire(&mut c.rx_grouped, &mut c.wire_grouped);
            drain_vpn_wire(&mut c.rx_private, &mut c.wire_private);
        }
    }
    if op <= 4 || op == 8 {
        let s = usize::try_from(next_u64() % 2).unwrap();
        let batch = usize::try_from(1 + (next_u64() % 4)).unwrap();
        let mut announced = Vec::with_capacity(batch);
        for _ in 0..batch {
            let route = make_random_vpn_route(sources[s], next_u64);
            if !source_live[s].contains(&route.key()) {
                source_live[s].push(route.key());
            }
            announced.push(route);
        }
        grouped.handle_vpn_routes_received(peer_v4(sources[s]), announced.clone(), vec![]);
        private.handle_vpn_routes_received(peer_v4(sources[s]), announced, vec![]);
    } else if op == 5 || op == 6 {
        let s = usize::try_from(next_u64() % 2).unwrap();
        if !source_live[s].is_empty() {
            let idx = usize::try_from(next_u64()).unwrap() % source_live[s].len();
            let key = source_live[s].swap_remove(idx);
            grouped.handle_vpn_routes_received(peer_v4(sources[s]), vec![], vec![key.clone()]);
            private.handle_vpn_routes_received(peer_v4(sources[s]), vec![], vec![key]);
        }
    } else if op == 7 {
        let ci = if next_u64().is_multiple_of(2) { 3 } else { 4 };
        let c = &clients[ci];
        let rt_admin = if next_u64().is_multiple_of(2) {
            100
        } else {
            200
        };
        let interest = make_rtc_rib_route(c.ip, rt_admin, 100);
        if next_u64().is_multiple_of(2) {
            grouped.handle_rtc_routes_received(c.peer, vec![interest.clone()], vec![]);
            private.handle_rtc_routes_received(c.peer, vec![interest], vec![]);
        } else {
            grouped.handle_rtc_routes_received(c.peer, vec![], vec![interest.key()]);
            private.handle_rtc_routes_received(c.peer, vec![], vec![interest.key()]);
        }
    } else {
        let c = &mut clients[5];
        if c.rx_grouped.is_some() {
            grouped.handle_update(RibUpdate::PeerDown {
                peer: c.peer,
                session_id: 0,
            });
            private.handle_update(RibUpdate::PeerDown {
                peer: c.peer,
                session_id: 0,
            });
            c.rx_grouped = None;
            c.rx_private = None;
            c.wire_grouped.clear();
            c.wire_private.clear();
        } else {
            c.rx_grouped = Some(register_vpn_diff_client(
                grouped,
                c.peer,
                c.ip,
                policies[c.chain_idx].share(),
                c.rtc,
                false,
            ));
            c.rx_private = Some(register_vpn_diff_client(
                private,
                c.peer,
                c.ip,
                policies[c.chain_idx].share(),
                c.rtc,
                true,
            ));
        }
    }
}

fn init_vpn_diff_clients(
    grouped: &mut RibManager,
    private: &mut RibManager,
    policies: &[PolicyChain; 3],
) -> Vec<VpnDiffClient> {
    let specs = [
        (1u8, false, 0usize),
        (2, false, 0),
        (3, false, 1),
        (4, true, 2),
        (5, true, 2),
        (6, false, 0),
    ];
    let mut clients: Vec<VpnDiffClient> = specs
        .iter()
        .map(|&(octet, rtc, chain_idx)| {
            let ip = Ipv4Addr::new(10, 254, 0, octet);
            VpnDiffClient {
                peer: peer_v4(ip),
                ip,
                rtc,
                chain_idx,
                rx_grouped: None,
                rx_private: None,
                wire_grouped: HashMap::new(),
                wire_private: HashMap::new(),
            }
        })
        .collect();
    for c in &mut clients[..5] {
        c.rx_grouped = Some(register_vpn_diff_client(
            grouped,
            c.peer,
            c.ip,
            policies[c.chain_idx].share(),
            c.rtc,
            false,
        ));
        c.rx_private = Some(register_vpn_diff_client(
            private,
            c.peer,
            c.ip,
            policies[c.chain_idx].share(),
            c.rtc,
            true,
        ));
        if c.rtc {
            let r100 = make_rtc_rib_route(c.ip, 100, 100);
            grouped.handle_rtc_routes_received(c.peer, vec![r100.clone()], vec![]);
            private.handle_rtc_routes_received(c.peer, vec![r100], vec![]);
        }
        drain_vpn_wire(&mut c.rx_grouped, &mut c.wire_grouped);
        drain_vpn_wire(&mut c.rx_private, &mut c.wire_private);
    }
    clients
}

#[test]
fn vpn_grouped_stage_matches_private_reference_over_random_histories() {
    let policies = vpn_diff_policies();
    let sources = [Ipv4Addr::new(192, 0, 2, 10), Ipv4Addr::new(192, 0, 2, 11)];
    for seed in 1u64..=16 {
        let mut rng = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xA5A5_5A5A;
        let mut next_u64 = || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };
        let (_txg, rxg) = mpsc::channel(1);
        let (_txp, rxp) = mpsc::channel(1);
        let mut grouped = RibManager::new(rxg, dummy_query_rx(), None, None, BgpMetrics::new());
        let mut private = RibManager::new(rxp, dummy_query_rx(), None, None, BgpMetrics::new());
        for src in sources {
            register_test_peer(&mut grouped, peer_v4(src), 0);
            register_test_peer(&mut private, peer_v4(src), 0);
        }
        let mut clients = init_vpn_diff_clients(&mut grouped, &mut private, &policies);

        let mut source_live: [Vec<crate::route::VpnRibRouteKey>; 2] = [Vec::new(), Vec::new()];
        for step in 0..36 {
            run_vpn_diff_step(
                &mut next_u64,
                &mut grouped,
                &mut private,
                &mut clients,
                &policies,
                sources,
                &mut source_live,
            );
            if step % 9 == 8 || step == 35 {
                for _ in 0..12 {
                    for c in &mut clients {
                        drain_vpn_wire(&mut c.rx_grouped, &mut c.wire_grouped);
                        drain_vpn_wire(&mut c.rx_private, &mut c.wire_private);
                    }
                    grouped.resync_dirty_peers_bounded();
                    private.resync_dirty_peers_bounded();
                    while grouped.process_next_route_chunk() {}
                    while private.process_next_route_chunk() {}
                }
                for c in &mut clients {
                    drain_vpn_wire(&mut c.rx_grouped, &mut c.wire_grouped);
                    drain_vpn_wire(&mut c.rx_private, &mut c.wire_private);
                    if c.rx_grouped.is_some() {
                        assert_eq!(
                            c.wire_grouped, c.wire_private,
                            "seed {seed} step {step} peer {}: grouped wire diverged from private reference",
                            c.peer
                        );
                    }
                }
            }
        }
    }
}

/// Two RTC NLRIs with the same Route Target and different origin AS dedup to
/// one interest entry; withdrawing either one keeps the interest alive, and
/// withdrawing both removes it.
#[test]
fn duplicate_rtc_target_different_origin_keeps_interest_until_both_withdrawn() {
    let (_tx, rx) = mpsc::channel(64);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let ip = Ipv4Addr::new(10, 252, 2, 3);
    let peer = peer_v4(ip);
    let mut families = vpn_sendable();
    families.push((Afi::Ipv4, Safi::RtConstrain));
    let _receiver = register_direct_peer_with_families(&mut manager, peer, families);
    let bits = 0x0002_FDE9_0000_0000 | 0x0064;
    let mut first = make_rtc_rib_route(ip, 100, 100);
    first.nlri = rustbgpd_wire::RtcNlri::new(65001, bits, 96).unwrap();
    let mut second = make_rtc_rib_route(ip, 100, 100);
    second.nlri = rustbgpd_wire::RtcNlri::new(65002, bits, 96).unwrap();
    let interest = [rustbgpd_wire::ExtendedCommunity::new(bits)];
    manager.handle_rtc_routes_received(peer, vec![first.clone(), second.clone()], vec![]);
    assert!(manager.peer_rt_membership[&peer].matches_any(&interest));
    assert_eq!(manager.peer_rt_membership[&peer].entry_count(), 1);

    manager.handle_rtc_routes_received(peer, vec![], vec![first.key()]);
    assert!(manager.peer_rt_membership[&peer].matches_any(&interest));
    assert_eq!(manager.peer_rt_membership[&peer].entry_count(), 1);

    manager.handle_rtc_routes_received(peer, vec![], vec![second.key()]);
    assert!(!manager.peer_rt_membership[&peer].matches_any(&interest));
    assert_eq!(manager.peer_rt_membership[&peer].entry_count(), 0);
}
