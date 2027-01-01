//! Work-count scaling contracts for the RIB lifecycle paths.
//!
//! Each contract runs one path at two sizes, 8 and 32, scaling the member
//! count and the path's route count together, and asserts how much the work
//! grows, never how long it takes. Work that is linear in the size grows
//! about 4x; a members x routes term grows 16x. The bar sits at the
//! geometric midpoint, 8x, so constant terms cannot push a linear path over
//! it and a quadratic one cannot hide under it.
//!
//! The units are the actor's readiness checkpoints
//! ([`slice_timing::checkpoints`]). Every long actor loop checkpoints once
//! per item, so the count is the number of per-item steps the path took;
//! work in a loop without a checkpoint is invisible to it. A contract
//! bounds the total and, where the path has one, the named stage that is
//! its unit of work: a members x routes term with a small coefficient can
//! stay under the bar in the total at these sizes, but not in its own
//! stage. Inbound distribution also counts member envelopes: its regression
//! shape is one distribution pass per message, which multiplies passes.
//!
//! Members share one exact-export wire profile, as route-server sessions on
//! one LAN do, so a grouped pass probes the shared payload once and every
//! other member reuses that result. A per-member probe of every route would
//! be a members x routes term.
//!
//! Every scenario also pins its exact wire output, so a setup that stops
//! installing routes cannot pass as flat work.

mod unrelated_resyncs;

use crate::PeerId;
use crate::test_support::peer_v4;

use super::exportability::ReusableExactExportEncoder;
use super::lifecycle::{finish_clean_transition, test_peer_up, test_routes_received};
use super::*;
use crate::manager::slice_timing::{self, checkpoints};

/// The route server's ASN for the rs-control members.
const RS_AS: u32 = 65_000;
/// Peers that go down in the burst, or join in the peer-up contract.
const BURST: usize = 4;
const SMALL: usize = 8;
const LARGE: usize = 32;
/// Routes per unit of size, so per-route terms outweigh per-member ones.
const ROUTES: usize = 8;

/// Work counts by unit: checkpoints by stage name (`""` when unnamed),
/// their total under [`ALL`], and any unit a scenario adds.
pub(super) type Work = BTreeMap<&'static str, usize>;

/// Every checkpoint, named or not.
const ALL: &str = "checkpoints";
/// Member envelopes carrying routes, one per member per distribution pass.
const ENVELOPES: &str = "member envelopes";

/// Assert that each of `units` grows linearly from [`SMALL`] to [`LARGE`].
pub(super) fn assert_linear(contract: &str, units: &[&str], measure: impl Fn(usize) -> Work) {
    let small = measure(SMALL);
    let large = measure(LARGE);
    let scale = LARGE / SMALL;
    for unit in units {
        let count = |work: &Work| work.get(unit).copied().unwrap_or(0);
        let (before, after) = (count(&small), count(&large));
        assert!(before > 0, "{contract}: no {unit} counted at size {SMALL}");
        let tenths = after * 10 / before;
        assert!(
            after <= before * scale * 2,
            "{contract}: {unit} grew {before} -> {after} ({}.{}x) from size {SMALL} to \
             {LARGE}; linear growth is about {scale}x and a quadratic term {}x\n\
             size {SMALL}: {small:?}\nsize {LARGE}: {large:?}",
            tenths / 10,
            tenths % 10,
            scale * scale,
        );
    }
}

/// The checkpoints `work` passes on this thread.
pub(super) fn checkpoints_in(work: impl FnOnce()) -> Work {
    let before = checkpoints();
    work();
    let mut counts: Work = checkpoints()
        .into_iter()
        .map(|(stage, count)| (stage, count - before.get(stage).copied().unwrap_or(0)))
        .filter(|&(_, count)| count > 0)
        .collect();
    counts.insert(ALL, counts.values().sum());
    counts
}

fn prefix(source: usize, index: usize) -> Ipv4Prefix {
    let [high, low] = u16::try_from(index).unwrap().to_be_bytes();
    Ipv4Prefix::new(
        Ipv4Addr::new(10, u8::try_from(source).unwrap(), high, low),
        32,
    )
}

fn member(index: usize) -> PeerId {
    let [high, low] = u16::try_from(index).unwrap().to_be_bytes();
    peer_v4(Ipv4Addr::new(192, 0, high, low))
}

/// A route source that is not an outbound member.
fn external() -> PeerId {
    peer_v4(Ipv4Addr::new(198, 51, 100, 1))
}

fn manager() -> (mpsc::Sender<RibUpdate>, RibManager) {
    let (tx, rx) = mpsc::channel(4096);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    register_test_peer(&mut manager, external(), 0);
    super::distribution_window::untimed_window(&mut manager);
    (tx, manager)
}

/// The exact-export wire profile every member shares.
const WIRE_PROFILE: u64 = 1;

/// Register member `index` the way a session does: its own exact-export
/// encoder with the shared wire profile, optional RFC 7947 control, then
/// `PeerUp`.
fn join(
    manager: &mut RibManager,
    index: usize,
    rs_control: bool,
    export_policy: Option<rustbgpd_policy::PolicyChain>,
) -> (
    mpsc::Receiver<OutboundRouteUpdate>,
    Arc<ReusableExactExportEncoder>,
) {
    let peer = member(index);
    let encoder = ReusableExactExportEncoder::new(u64::try_from(index).unwrap() + 1, WIRE_PROFILE);
    manager.handle_update(RibUpdate::SetPeerExportEncoder {
        peer,
        session_id: 1,
        encoder: encoder.clone(),
    });
    if rs_control {
        manager.handle_update(RibUpdate::SetPeerRsControl {
            peer,
            session_id: 1,
            rs_control_asn: Some(RS_AS),
        });
    }
    let (outbound_tx, outbound_rx) = mpsc::channel(4096);
    let mut up = test_peer_up(peer, 1, outbound_tx);
    if let RibUpdate::PeerUp {
        export_policy: policy,
        peer_asn,
        ..
    } = &mut up
    {
        *policy = export_policy;
        *peer_asn = 65_100 + u32::try_from(index).unwrap();
    }
    manager.handle_update(up);
    (outbound_rx, encoder)
}

fn members(
    manager: &mut RibManager,
    count: usize,
    rs_control: bool,
    export_policy: Option<&rustbgpd_policy::PolicyChain>,
) -> Vec<mpsc::Receiver<OutboundRouteUpdate>> {
    (0..count)
        .map(|index| join(manager, index, rs_control, export_policy.cloned()).0)
        .collect()
}

/// `count` routes from `from`, numbered within `source`'s prefix block.
fn routes_from(from: PeerId, session_id: u64, source: usize, count: usize) -> RibUpdate {
    let IpAddr::V4(next_hop) = from.addr() else {
        unreachable!("test peers are IPv4")
    };
    let routes = (0..count)
        .map(|index| make_route(prefix(source, index), next_hop))
        .collect();
    let mut update = test_routes_received(from, routes);
    if let RibUpdate::RoutesReceived { session_id: id, .. } = &mut update {
        *id = session_id;
    }
    update
}

#[test]
fn per_client_best_widens_the_pass_once_even_when_only_a_lane_changes() {
    const ROWS: usize = 16;
    for clients in [8, 32] {
        let (_tx, mut manager) = manager();
        let mut receivers = (0..clients)
            .map(|index| {
                let (tx, rx) = mpsc::channel(4);
                let mut up = test_peer_up(member(index), 1, tx);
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
                assert!(manager.grouped_member_of(member(index)).is_some());
                rx
            })
            .collect::<Vec<_>>();
        assert_eq!(drain(&mut receivers), (0, 0));
        let mut counts = Vec::new();
        // A member wins, so only its siblings receive the first pass.
        // A worse candidate then changes just the winner's alternate.
        for (source, session, pref) in [(member(0), 1, 200), (external(), 0, 100)] {
            let mut update = routes_from(source, session, 1, ROWS);
            if let RibUpdate::RoutesReceived { announced, .. } = &mut update {
                for route in announced {
                    crate::attr_set::AttrSet::edit(&mut route.attributes, |attrs| {
                        attrs.retain(|a| !matches!(a, rustbgpd_wire::PathAttribute::LocalPref(_)));
                        attrs.push(rustbgpd_wire::PathAttribute::LocalPref(pref));
                    });
                }
            }
            let (work, ownership) = super::grouped_move_work::measured(|| {
                checkpoints_in(|| {
                    manager.handle_update(update);
                    drain_route_chunks(&mut manager);
                })
            });
            assert_eq!(ownership.total("owned member prefixes"), 0);
            for (index, receiver) in receivers.iter_mut().enumerate() {
                let sent = drain(std::slice::from_mut(receiver));
                let eligible = if source == member(0) {
                    index != 0
                } else {
                    index == 0
                };
                assert_eq!(sent, (if eligible { ROWS } else { 0 }, 0));
            }
            counts.push(work.get("widened_pass").copied().unwrap_or_default());
        }
        assert_eq!(counts, [2 * ROWS, ROWS], "{clients} clients");
    }
}

/// Announced and withdrawn route counts across `receivers`.
fn drain(receivers: &mut [mpsc::Receiver<OutboundRouteUpdate>]) -> (usize, usize) {
    let (mut announced, mut withdrawn) = (0, 0);
    for rx in receivers {
        while let Ok(update) = rx.try_recv() {
            announced += update.announce.len();
            withdrawn += update.unicast_withdrawals().count();
        }
    }
    (announced, withdrawn)
}

/// [`BURST`] route-server clients, each the source of `ROUTES * size`
/// prefixes, go down back to back in a group of `size` rs-control members.
/// Each down must cost its own withdrawals plus a fixed amount per member,
/// not members x withdrawals: an admitted-prior set built per member on
/// every withdrawal pass made the burst quadratic.
fn peer_down_burst(size: usize) -> Work {
    let (_tx, mut manager) = manager();
    let mut receivers = members(&mut manager, size, true, None);
    for source in 0..BURST {
        manager.handle_update(routes_from(member(source), 1, source, ROUTES * size));
        drain_route_chunks(&mut manager);
    }
    // Every member holds every source's routes but its own.
    assert_eq!(
        drain(&mut receivers),
        (BURST * ROUTES * size * (size - 1), 0),
        "setup, size {size}"
    );
    let work = checkpoints_in(|| {
        for source in 0..BURST {
            manager.handle_update(RibUpdate::PeerDown {
                peer: member(source),
                session_id: 1,
            });
            drain_source_departure(&mut manager);
        }
    });
    // The k-th down withdraws from every member still up but the source.
    let expected: usize = (0..BURST)
        .map(|down| ROUTES * size * (size - 1 - down))
        .sum();
    assert_eq!(drain(&mut receivers), (0, expected), "size {size}");
    eprintln!(
        "source departure burst: {size} members, {expected} withdrawals, {} checkpoints",
        work[ALL]
    );
    work
}

/// [`BURST`] peers join a group of `size` members holding `ROUTES * size`
/// prefixes. A join costs its own initial table; it must not touch the
/// members already in the group.
fn peer_up_initial_table(size: usize) -> Work {
    let (_tx, mut manager) = manager();
    let mut receivers = members(&mut manager, size, false, None);
    manager.handle_update(routes_from(external(), 0, 1, ROUTES * size));
    drain_route_chunks(&mut manager);
    assert_eq!(
        drain(&mut receivers),
        (size * ROUTES * size, 0),
        "setup, size {size}"
    );
    let mut joiners = Vec::new();
    let work = checkpoints_in(|| {
        joiners.extend((size..size + BURST).map(|index| join(&mut manager, index, false, None).0));
    });
    assert_eq!(
        drain(&mut joiners),
        (BURST * ROUTES * size, 0),
        "size {size}"
    );
    assert_eq!(drain(&mut receivers), (0, 0), "size {size}");
    work
}

/// One reload moves all `size` members of a group holding `ROUTES * size`
/// prefixes to a policy that denies one of them. The table is walked once
/// for the group; each member costs the change, not the table.
fn policy_reload(size: usize) -> Work {
    let (_tx, mut manager) = manager();
    let old = deny_prefixes_chain(&[]);
    let mut receivers = members(&mut manager, size, false, Some(&old));
    manager.handle_update(routes_from(external(), 0, 1, ROUTES * size));
    drain_route_chunks(&mut manager);
    assert_eq!(
        drain(&mut receivers),
        (size * ROUTES * size, 0),
        "setup, size {size}"
    );
    let new = deny_prefixes_chain(&[Prefix::V4(prefix(1, 0))]);
    let replacements: Vec<_> = (0..size)
        .map(|index| crate::update::PeerExportPolicyReplacement {
            original_registration: None,
            peer: member(index),
            export_policy: Some(new.clone()),
        })
        .collect();
    // The daemon's reload sequence: offer the cohort, and apply it
    // authoritatively when the cohort hands it back.
    let work = checkpoints_in(|| {
        let (reply, mut response) = tokio::sync::oneshot::channel();
        manager.handle_update(RibUpdate::ReplacePeerExportPolicies {
            preparation: None,
            replacements: replacements.clone(),
            reply,
        });
        finish_clean_transition(&mut manager);
        if matches!(
            response.try_recv().unwrap().unwrap(),
            crate::update::ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply { .. }
        ) {
            manager
                .apply_export_policy_replacements_synchronously(replacements)
                .unwrap();
        }
        while manager.advance_denial_scans() {}
    });
    assert_eq!(drain(&mut receivers), (0, size), "size {size}");
    assert!((0..size).all(|n| policy_rejection_events(&manager, member(n)) == 1));
    work
}

/// `size` one-prefix UPDATEs arrive already queued for a group of `size`
/// members. They share distribution passes, so the member envelopes grow
/// with the members, not messages x members, and the members share the
/// pass's exact-export probes, so the checkpoints do too.
fn inbound_update_distribution(size: usize) -> Work {
    let (tx, mut manager) = manager();
    let mut receivers = members(&mut manager, size, false, None);
    assert_eq!(drain(&mut receivers), (0, 0), "setup, size {size}");
    for index in 0..size {
        let mut update = routes_from(external(), 0, 1, 0);
        if let RibUpdate::RoutesReceived { announced, .. } = &mut update {
            announced.push(make_route(prefix(1, index), Ipv4Addr::new(198, 51, 100, 1)));
        }
        tx.try_send(update).unwrap();
    }
    let before = manager.adj_rib_out_commit_stats.successful_enqueues;
    // The run loop's turns: finish the queued batch chunk by chunk, then
    // admit the next primary update.
    let mut work = checkpoints_in(|| {
        loop {
            if manager.process_next_route_chunk() {
                continue;
            }
            let Some(update) = manager.try_recv_primary() else {
                break;
            };
            manager.handle_update(update);
        }
    });
    work.insert(
        ENVELOPES,
        manager.adj_rib_out_commit_stats.successful_enqueues - before,
    );
    assert_eq!(drain(&mut receivers), (size * size, 0), "size {size}");
    work
}

#[test]
fn peer_down_burst_work_is_linear() {
    assert_linear("peer-down burst", &[ALL], peer_down_burst);
}

#[test]
fn peer_up_initial_table_work_is_linear() {
    assert_linear(
        "peer-up initial table",
        &[ALL, "initial_group_replay"],
        peer_up_initial_table,
    );
}

/// The last rs-control member of a group holding `ROUTES * LARGE` prefixes
/// goes down. With every route carrying `0:64999`, a control community
/// naming no member, the group's control index is as large as the table;
/// the leave retires it one checkpoint per entry, not in one clear.
fn last_rs_member_down(tagged: bool) -> Work {
    let (_tx, mut manager) = manager();
    let mut receivers = vec![
        join(&mut manager, 0, false, None).0,
        join(&mut manager, 1, true, None).0,
    ];
    let mut update = routes_from(external(), 0, 1, ROUTES * LARGE);
    if tagged && let RibUpdate::RoutesReceived { announced, .. } = &mut update {
        for route in announced {
            AttrSet::edit(&mut route.attributes, |attrs| {
                attrs.push(PathAttribute::Communities(vec![64_999]));
            });
        }
    }
    manager.handle_update(update);
    drain_route_chunks(&mut manager);
    assert_eq!(drain(&mut receivers), (2 * ROUTES * LARGE, 0), "setup");
    checkpoints_in(|| {
        manager.handle_update(RibUpdate::PeerDown {
            peer: member(1),
            session_id: 1,
        });
    })
}

#[test]
fn last_rs_member_down_checkpoints_every_control_index_entry() {
    let plain = last_rs_member_down(false);
    let tagged = last_rs_member_down(true);
    // Each key sits in the index and in its named-ASN set.
    assert!(
        tagged[ALL] >= plain[ALL] + 2 * ROUTES * LARGE,
        "untagged: {plain:?}\ntagged: {tagged:?}"
    );
}

#[test]
fn policy_reload_work_is_linear() {
    assert_linear("policy reload", &[ALL, "shared_inventory"], policy_reload);
}

/// The EVPN fleets a cohort reload starts from.
#[derive(Clone, Copy, Debug)]
enum EvpnArm {
    /// Each member holds private EVPN rows.
    Private,
    /// The source group and the prepared destination own their EVPN tables.
    Owned,
    /// The members' current chain denies every EVPN row, so they hold none;
    /// the new chain permits the whole table.
    FromDeny,
}

/// An export-policy reload moves `size` EVPN receivers onto
/// [`EVPN_ROWS`] reflected routes each, the peer manager's way: the
/// authoritative batch, then one per-peer command for every member it hands
/// back, in paced commands. A command applies the members its budget admits
/// (two here), so the longest single command must not grow with the moved
/// members; one turn carrying the whole cohort grows members × rows.
fn evpn_cohort_reload(size: usize, arm: EvpnArm) -> Work {
    let mut fleet =
        super::evpn_policy_pacing::evpn_fleet(size, EVPN_ROWS, matches!(arm, EvpnArm::Owned));
    if matches!(arm, EvpnArm::FromDeny) {
        let deny = rustbgpd_policy::PolicyChain::new(vec![rustbgpd_policy::Policy {
            entries: vec![],
            default_action: rustbgpd_policy::PolicyAction::Deny,
        }]);
        for peer in fleet.members.clone() {
            let (reply, mut response) = tokio::sync::oneshot::channel();
            fleet
                .manager
                .handle_update(RibUpdate::ReplacePeerExportPolicy {
                    expected_registration: None,
                    peer,
                    export_policy: Some(deny.clone()),
                    reply,
                });
            response.try_recv().unwrap().unwrap();
        }
        fleet.manager.resync_dirty_peers_bounded();
        for output in &mut fleet.outputs {
            while output.try_recv().is_ok() {}
        }
        assert!(fleet.members.iter().all(|peer| {
            fleet
                .manager
                .adj_ribs_out
                .get(peer)
                .is_none_or(|private| private.evpn_len() == 0)
        }));
    }
    let mut deferred = Vec::new();
    let mut longest = checkpoints_in(|| deferred = fleet.batch())[ALL];
    // The walk's commands, with an estimate that admits two members per
    // command: the work of one command is bounded by the budget, not by the
    // moved members.
    let mut pending = deferred;
    while !pending.is_empty() {
        let mut outcome = None;
        let command = checkpoints_in(|| {
            outcome = Some(fleet.paced(&pending, Some(TWO_PER_COMMAND)));
        });
        longest = longest.max(command[ALL]);
        pending = outcome.unwrap().pending;
    }
    fleet.manager.resync_dirty_peers_bounded();
    // Pin the wire: every member ends with every row under the new policy.
    for (peer, output) in fleet.members.iter().zip(&mut fleet.outputs) {
        let mut tagged = HashSet::new();
        while let Ok(update) = output.try_recv() {
            for route in update.evpn_announce.iter() {
                if route.communities().contains(&0xFC00_0001) {
                    tagged.insert(route.key());
                }
            }
        }
        assert_eq!(
            tagged.len(),
            EVPN_ROWS as usize,
            "{arm:?} size {size}: {peer}"
        );
    }
    Work::from([("longest command checkpoints", longest)])
}

/// An estimate under which the paced budget admits two members per command.
const TWO_PER_COMMAND: crate::update::PacedMemberCost = crate::update::PacedMemberCost {
    recompute: Duration::ZERO,
    pass_share: Duration::from_millis(100),
};

/// Reflected EVPN routes per member, fixed across sizes.
const EVPN_ROWS: u32 = 256;

#[test]
fn evpn_cohort_reload_longest_command_is_flat_in_moved_members() {
    for arm in [EvpnArm::Private, EvpnArm::Owned, EvpnArm::FromDeny] {
        let unit = "longest command checkpoints";
        let (small, large) = (
            evpn_cohort_reload(SMALL, arm),
            evpn_cohort_reload(LARGE, arm),
        );
        assert!(small[unit] > 0);
        assert!(
            large[unit] < small[unit] * 2,
            "{arm:?}: the longest single RIB command grew {} -> {} from {SMALL} to {LARGE} \
             moved members at {EVPN_ROWS} rows; one turn carries more than one member's move",
            small[unit],
            large[unit],
        );
    }
}

/// Members an authoritative cohort batch cannot move on its shared unicast
/// transition, so each one's move resyncs its whole table.
#[derive(Clone, Copy, Debug)]
enum ResidualArm {
    /// `VPNv4`-only members.
    Vpn,
    /// Labeled-unicast-only members.
    Labeled,
    /// `FlowSpec`-only members.
    FlowSpec,
    /// BGP-LS-only members.
    BgpLs,
    /// `VPNv4` members with per-client best: ungrouped (ADR-0126 D8).
    PerClientBestVpn,
    /// IPv4 unicast members whose chain reads peer context: never grouped.
    Ungrouped,
    /// IPv4 unicast members of one group moving to two destinations.
    MixedDestinations,
}

impl ResidualArm {
    const ALL: [Self; 7] = [
        Self::Vpn,
        Self::Labeled,
        Self::FlowSpec,
        Self::BgpLs,
        Self::PerClientBestVpn,
        Self::Ungrouped,
        Self::MixedDestinations,
    ];

    fn families(self) -> Vec<(Afi, Safi)> {
        match self {
            Self::Vpn | Self::PerClientBestVpn => vec![(Afi::Ipv4, Safi::MplsVpn)],
            Self::Labeled => vec![(Afi::Ipv4, Safi::LabeledUnicast)],
            Self::FlowSpec => vec![(Afi::Ipv4, Safi::FlowSpec)],
            Self::BgpLs => vec![(Afi::BgpLs, Safi::BgpLs)],
            Self::Ungrouped | Self::MixedDestinations => vec![(Afi::Ipv4, Safi::Unicast)],
        }
    }

    fn grouped(self) -> bool {
        !matches!(self, Self::PerClientBestVpn | Self::Ungrouped)
    }

    /// The community member `index` is tagged with under generation `tag`:
    /// mixed-destination members alternate between two chains.
    fn tag(self, tag: u32, index: usize) -> u32 {
        match self {
            Self::MixedDestinations => tag + u32::try_from(index % 2).unwrap(),
            _ => tag,
        }
    }

    /// The export chain that adds `tag`; an ungrouped member's chain also
    /// carries a peer-ASN term that matches none of them.
    fn chain(self, tag: u32) -> rustbgpd_policy::PolicyChain {
        let chain = super::update_groups::community_chain(tag);
        if !matches!(self, Self::Ungrouped) {
            return chain;
        }
        let tagging = chain.policies[0].policy.entries[0].clone();
        let mut gate = tagging.clone();
        gate.action = rustbgpd_policy::PolicyAction::Deny;
        gate.modifications = rustbgpd_policy::RouteModifications::default();
        gate.match_neighbor_set = Some(
            rustbgpd_policy::NeighborSetMatch {
                addresses: vec![],
                remote_asns: vec![65_099],
                peer_groups: vec![],
            }
            .into(),
        );
        rustbgpd_policy::PolicyChain::new(vec![rustbgpd_policy::Policy {
            entries: vec![gate, tagging],
            default_action: rustbgpd_policy::PolicyAction::Deny,
        }])
    }

    /// [`RESIDUAL_ROWS`] routes of the arm's family from [`external`].
    fn seed(self, manager: &mut RibManager) {
        let source = external();
        let IpAddr::V4(address) = source.addr() else {
            unreachable!("test peers are IPv4")
        };
        let octets = (0..RESIDUAL_ROWS).map(|index| u8::try_from(index).unwrap());
        let update = match self {
            Self::Vpn | Self::PerClientBestVpn => RibUpdate::VpnRoutesReceived {
                peer: source,
                session_id: 0,
                announced: octets
                    .map(|octet| make_vpn_rib_route(address, octet, 100, 100))
                    .collect(),
                withdrawn: vec![],
            },
            Self::Labeled => RibUpdate::LabeledRoutesReceived {
                peer: source,
                session_id: 0,
                announced: octets
                    .map(|octet| make_labeled_rib_route(address, octet, 100, 100))
                    .collect(),
                withdrawn: vec![],
            },
            Self::BgpLs => RibUpdate::BgpLsRoutesReceived {
                peer: source,
                session_id: 0,
                announced: octets
                    .map(|octet| make_bgpls_route(address, octet, 100))
                    .collect(),
                withdrawn: vec![],
            },
            Self::FlowSpec => {
                let mut update = test_routes_received(source, vec![]);
                if let RibUpdate::RoutesReceived {
                    flowspec_announced, ..
                } = &mut update
                {
                    *flowspec_announced = octets
                        .map(|octet| {
                            let mut route = crate::test_support::make_flowspec_route(address);
                            route.rule.components =
                                vec![rustbgpd_wire::FlowSpecComponent::DestinationPrefix(
                                    rustbgpd_wire::FlowSpecPrefix::V4(Ipv4Prefix::new(
                                        Ipv4Addr::new(10, 9, octet, 0),
                                        24,
                                    )),
                                )];
                            route
                        })
                        .collect();
                }
                update
            }
            Self::Ungrouped | Self::MixedDestinations => routes_from(source, 0, 1, RESIDUAL_ROWS),
        };
        manager.handle_update(update);
        drain_route_chunks(manager);
    }
}

/// Rows of the arm's family announced to every member, fixed across sizes.
const RESIDUAL_ROWS: usize = 256;

/// The keys of `update`'s announcements, in any family, that carry `tag`.
fn tagged_keys(update: &OutboundRouteUpdate, tag: u32) -> Vec<String> {
    let tagged = |communities: &[u32]| communities.contains(&tag);
    let mut keys = Vec::new();
    keys.extend(
        update
            .announce
            .iter()
            .enumerate()
            .filter(|&(index, route)| {
                // The rule exclusion transport applies for this member.
                let excluded = update
                    .announce_rule_exclusion
                    .as_deref()
                    .is_some_and(|exclusion| exclusion.excludes(update.announce_rule(index)));
                !excluded && tagged(route.communities())
            })
            .map(|(_, route)| format!("{:?}", route.prefix)),
    );
    keys.extend(
        update
            .vpn_announce
            .iter()
            .filter(|route| tagged(route.communities()))
            .map(|route| format!("{:?}", route.key())),
    );
    keys.extend(
        update
            .labeled_announce
            .iter()
            .filter(|route| tagged(route.communities()))
            .map(|route| format!("{:?}", route.nlri.prefix)),
    );
    keys.extend(
        update
            .flowspec_announce
            .iter()
            .filter(|route| tagged(route.communities()))
            .map(|route| format!("{:?}", route.key())),
    );
    keys.extend(
        update
            .bgpls_announce
            .iter()
            .filter(|route| tagged(route.communities()))
            .map(|route| format!("{:?}", route.key())),
    );
    keys
}

/// Per member, the distinct keys announced with the tag `tag_of` gives it.
fn tagged_per_member(
    receivers: &mut [mpsc::Receiver<OutboundRouteUpdate>],
    tag_of: impl Fn(usize) -> u32,
) -> Vec<usize> {
    receivers
        .iter_mut()
        .enumerate()
        .map(|(index, receiver)| {
            let mut keys = HashSet::new();
            while let Ok(update) = receiver.try_recv() {
                keys.extend(tagged_keys(&update, tag_of(index)));
            }
            keys.len()
        })
        .collect()
}

#[test]
fn grouped_unicast_skips_private_inputs_but_other_families_still_apply_policy() {
    const TAG: u32 = 0xFC00_0001;
    for size in [SMALL, LARGE] {
        let (_tx, mut manager) = manager();
        let mut receivers = (0..size)
            .map(|index| {
                let (tx, rx) = mpsc::channel(8);
                let mut up = test_peer_up(member(index), 1, tx);
                if let RibUpdate::PeerUp {
                    export_policy,
                    sendable_families,
                    ..
                } = &mut up
                {
                    *export_policy = Some(ResidualArm::Labeled.chain(TAG));
                    *sendable_families = vec![
                        (Afi::Ipv4, Safi::Unicast),
                        (Afi::Ipv4, Safi::LabeledUnicast),
                    ];
                }
                manager.handle_update(up);
                rx
            })
            .collect::<Vec<_>>();
        assert!(manager.grouped_member_of(member(0)).is_some());
        let ((), work) = super::grouped_move_work::measured(|| {
            manager.handle_update(routes_from(external(), 0, 1, 1));
            drain_route_chunks(&mut manager);
        });
        assert_eq!(tagged_per_member(&mut receivers, |_| TAG), vec![1; size]);
        assert_eq!(work.total("private staging inputs"), 0);
        // Ordinary labeled ingest has a separate producer. A forced
        // resync stages the labeled keys beside the grouped unicast row.
        ResidualArm::Labeled.seed(&mut manager);
        assert_eq!(
            tagged_per_member(&mut receivers, |_| TAG),
            vec![RESIDUAL_ROWS; size]
        );
        let ((), work) = super::grouped_move_work::measured(|| {
            manager.force_outbound_peers.insert(member(0));
            manager.distribute_scoped_resync([member(0)], HashMap::new(), false);
        });
        let update = receivers[0].try_recv().unwrap();
        assert_eq!(update.announce.len(), 1);
        assert_eq!(update.labeled_announce.len(), RESIDUAL_ROWS);
        assert_eq!(tagged_keys(&update, TAG).len(), 1 + RESIDUAL_ROWS);
        assert_eq!(work.total("private staging inputs"), 1);
    }
}

/// An export-policy reload moves `size` residual members of `arm` onto a new
/// chain, the peer manager's way: the authoritative batch, then paced
/// commands for every member it hands back. Each command applies the members
/// its budget admits (two here), so the longest single command must not grow
/// with the moved members; one turn carrying the whole cohort grows members
/// × rows.
#[expect(
    clippy::too_many_lines,
    reason = "one fixture walks the cohort forward and back the peer manager's way, pinning the wire after each"
)]
fn residual_cohort_reload(size: usize, arm: ResidualArm) -> Work {
    const OLD: u32 = 0xFC00_0001;
    const NEW: u32 = 0xFC00_0011;
    let (_tx, mut manager) = manager();
    manager.paced_elapsed_for_test = Some(Duration::ZERO);
    manager.paced_recompute_for_test = Some(Duration::ZERO);
    let mut receivers: Vec<_> = (0..size)
        .map(|index| {
            let peer = member(index);
            let (outbound_tx, receiver) = mpsc::channel(4096);
            let mut up = test_peer_up(peer, 1, outbound_tx);
            if let RibUpdate::PeerUp {
                export_policy,
                peer_asn,
                sendable_families,
                per_client_best,
                ..
            } = &mut up
            {
                *export_policy = Some(arm.chain(OLD));
                *peer_asn = 65_100 + u32::try_from(index).unwrap();
                *sendable_families = arm.families();
                *per_client_best = matches!(arm, ResidualArm::PerClientBestVpn);
            }
            manager.handle_update(up);
            receiver
        })
        .collect();
    let group = manager.grouped_member_of(member(0));
    assert_eq!(group.is_some(), arm.grouped(), "{arm:?}: setup");
    arm.seed(&mut manager);
    assert_eq!(
        tagged_per_member(&mut receivers, |_| OLD),
        vec![RESIDUAL_ROWS; size],
        "{arm:?} size {size}: initial tables"
    );
    let chains: HashMap<PeerId, rustbgpd_policy::PolicyChain> = (0..size)
        .map(|index| (member(index), arm.chain(arm.tag(NEW, index))))
        .collect();
    let replacements = |peers: &[PeerId]| {
        peers
            .iter()
            .map(|peer| crate::PeerExportPolicyReplacement {
                original_registration: None,
                peer: *peer,
                export_policy: Some(chains[peer].clone()),
            })
            .collect::<Vec<_>>()
    };
    let all: Vec<PeerId> = (0..size).map(member).collect();
    let mut pending = Vec::new();
    let mut longest = checkpoints_in(|| {
        let (reply, mut response) = oneshot::channel();
        manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements: replacements(&all),
            reply,
        });
        pending = response.try_recv().unwrap().unwrap();
    })[ALL];
    while !pending.is_empty() {
        let mut outcome = None;
        let command = checkpoints_in(|| {
            let (reply, mut response) = oneshot::channel();
            manager.handle_update(RibUpdate::ApplyPacedExportPolicies {
                replacements: replacements(&pending),
                cost: Some(TWO_PER_COMMAND),
                reply,
            });
            outcome = Some(response.try_recv().unwrap().unwrap());
        });
        longest = longest.max(command[ALL]);
        pending = outcome.unwrap().pending;
    }
    // The walk's own commands deliver every row; no repair is left owed.
    assert!(
        manager.dirty_peers.is_empty(),
        "{arm:?} size {size}: members left dirty after the walk"
    );
    // Pin the wire: every member ends with every row under its new chain.
    assert_eq!(
        tagged_per_member(&mut receivers, |index| arm.tag(NEW, index)),
        vec![RESIDUAL_ROWS; size],
        "{arm:?} size {size}: re-exported tables"
    );
    // Roll the cohort back the peer manager's way: the rollback batch, which
    // acknowledges each residual member as deferred, then paced restore
    // commands for those. The longest restore command must not grow with the
    // restored members either.
    let restores = |peers: &[PeerId]| {
        peers
            .iter()
            .map(|peer| crate::PeerExportPolicyReplacement {
                original_registration: None,
                peer: *peer,
                export_policy: Some(arm.chain(OLD)),
            })
            .collect::<Vec<_>>()
    };
    let mut longest_restore = checkpoints_in(|| {
        let (reply, mut response) = oneshot::channel();
        manager.handle_update(RibUpdate::RestorePeerExportPoliciesAuthoritatively {
            replacements: restores(&all),
            reply,
        });
        pending = response
            .try_recv()
            .unwrap()
            .unwrap()
            .iter()
            .filter(|receipt| {
                matches!(
                    receipt,
                    crate::PeerExportPolicyRestoreReceipt::Deferred { .. }
                )
            })
            .map(crate::PeerExportPolicyRestoreReceipt::peer)
            .collect();
    })[ALL];
    while !pending.is_empty() {
        let mut outcome = None;
        let command = checkpoints_in(|| {
            let (reply, mut response) = oneshot::channel();
            manager.handle_update(RibUpdate::RestorePacedExportPolicies {
                replacements: restores(&pending),
                cost: Some(TWO_PER_COMMAND),
                reply,
            });
            outcome = Some(response.try_recv().unwrap().unwrap());
        });
        longest_restore = longest_restore.max(command[ALL]);
        pending = outcome.unwrap().pending;
    }
    assert!(
        manager.dirty_peers.is_empty(),
        "{arm:?} size {size}: members left dirty after the restore"
    );
    assert!(
        all.iter()
            .all(|peer| manager.export_chains.get(peer) == Some(&Some(arm.chain(OLD)))),
        "{arm:?} size {size}: a member is not back on its prior chain"
    );
    assert_eq!(
        tagged_per_member(&mut receivers, |_| OLD),
        vec![RESIDUAL_ROWS; size],
        "{arm:?} size {size}: restored tables"
    );
    Work::from([
        ("longest command checkpoints", longest),
        ("longest restore command checkpoints", longest_restore),
    ])
}

#[test]
fn residual_cohort_reload_longest_command_is_flat_in_moved_members() {
    let unit = "longest command checkpoints";
    // Every arm first, so a failure names each arm's growth.
    let counts: Vec<(ResidualArm, usize, usize)> = ResidualArm::ALL
        .into_iter()
        .map(|arm| {
            (
                arm,
                residual_cohort_reload(SMALL, arm)[unit],
                residual_cohort_reload(LARGE, arm)[unit],
            )
        })
        .collect();
    for &(arm, small, large) in &counts {
        assert!(small > 0, "{arm:?}: no work counted");
        assert!(
            large < small * 2,
            "{arm:?}: the longest single RIB command grew {small} -> {large} from {SMALL} to \
             {LARGE} moved members at {RESIDUAL_ROWS} rows; one turn carries more than one \
             member's move\nall arms (small, large): {counts:?}",
        );
    }
}

/// A rollback of the same cohort: the longest restore command is flat in the
/// restored members, where one rollback turn over the whole list grows
/// members x rows.
#[test]
fn residual_cohort_restore_longest_command_is_flat_in_restored_members() {
    let unit = "longest restore command checkpoints";
    // The mixed-destinations members return from two groups to one, so the
    // rollback batch restores them as shared unicast cohorts in its own
    // turn, as the forward batch moves any shared cohort: nothing is
    // deferred, and that turn's per-member delta is not what this bounds.
    let counts: Vec<(ResidualArm, usize, usize)> = ResidualArm::ALL
        .into_iter()
        .filter(|arm| !matches!(arm, ResidualArm::MixedDestinations))
        .map(|arm| {
            (
                arm,
                residual_cohort_reload(SMALL, arm)[unit],
                residual_cohort_reload(LARGE, arm)[unit],
            )
        })
        .collect();
    for &(arm, small, large) in &counts {
        assert!(small > 0, "{arm:?}: no work counted");
        assert!(
            large < small * 2,
            "{arm:?}: the longest single restore command grew {small} -> {large} from {SMALL} \
             to {LARGE} restored members at {RESIDUAL_ROWS} rows; one turn carries more than \
             one member's restore\nall arms (small, large): {counts:?}",
        );
    }
}

/// A rollback is never abandoned: its batch and its paced restore commands
/// run even when the caller has dropped the reply. A member that leaves the
/// RIB mid-restore is skipped, not waited on, and re-registers with the
/// session's restored chain.
#[test]
fn paced_restore_runs_without_its_caller_and_skips_a_departed_member() {
    const OLD: u32 = 0xFC00_0001;
    const NEW: u32 = 0xFC00_0011;
    let arm = ResidualArm::Vpn;
    let all: Vec<PeerId> = (0..4).map(member).collect();
    let (_tx, mut manager) = manager();
    manager.paced_elapsed_for_test = Some(Duration::ZERO);
    manager.paced_recompute_for_test = Some(Duration::ZERO);
    let up = |peer: PeerId, tag: u32| {
        let (outbound_tx, receiver) = mpsc::channel(4096);
        let mut up = test_peer_up(peer, 1, outbound_tx);
        if let RibUpdate::PeerUp {
            export_policy,
            sendable_families,
            ..
        } = &mut up
        {
            *export_policy = Some(arm.chain(tag));
            *sendable_families = arm.families();
        }
        (up, receiver)
    };
    // Members start on the candidate chain, as after a completed forward walk.
    let _receivers: Vec<_> = all
        .iter()
        .map(|&peer| {
            let (up, receiver) = up(peer, NEW);
            manager.handle_update(up);
            receiver
        })
        .collect();
    // One unicast-only member in a group of its own: the batch restores it
    // as a shared cohort in its own turn.
    let unicast = member(9);
    let (unicast_tx, _unicast_receiver) = mpsc::channel(4096);
    let mut unicast_up = test_peer_up(unicast, 1, unicast_tx);
    if let RibUpdate::PeerUp {
        export_policy,
        sendable_families,
        ..
    } = &mut unicast_up
    {
        *export_policy = Some(arm.chain(NEW));
        *sendable_families = ResidualArm::MixedDestinations.families();
    }
    manager.handle_update(unicast_up);
    arm.seed(&mut manager);
    ResidualArm::MixedDestinations.seed(&mut manager);
    let restores = |peers: &[PeerId]| {
        peers
            .iter()
            .map(|peer| crate::PeerExportPolicyReplacement {
                original_registration: None,
                peer: *peer,
                export_policy: Some(arm.chain(OLD)),
            })
            .collect::<Vec<_>>()
    };
    let on_chain = |manager: &RibManager, peer: PeerId, tag: u32| {
        manager.export_chains.get(&peer) == Some(&Some(arm.chain(tag)))
    };

    // The batch, its caller gone: every member is a residual sender, so all
    // stay on the candidate chain for the paced commands.
    let (reply, response) = oneshot::channel();
    drop(response);
    let mut batch = restores(&all);
    batch.extend(restores(&[unicast]));
    manager.handle_update(RibUpdate::RestorePeerExportPoliciesAuthoritatively {
        replacements: batch,
        reply,
    });
    assert!(all.iter().all(|&peer| on_chain(&manager, peer, NEW)));
    assert!(
        on_chain(&manager, unicast, OLD),
        "the batch was skipped because its caller dropped the reply"
    );

    // One member's session drops before its restore command.
    let departed = all[2];
    manager.handle_update(RibUpdate::PeerDown {
        peer: departed,
        session_id: 1,
    });
    drain_route_chunks(&mut manager);

    // A paced restore command whose caller is gone still restores its
    // members: two per command here, newest first.
    let (reply, response) = oneshot::channel();
    drop(response);
    manager.handle_update(RibUpdate::RestorePacedExportPolicies {
        replacements: restores(&[all[3], all[1]]),
        cost: Some(TWO_PER_COMMAND),
        reply,
    });
    assert!(
        on_chain(&manager, all[3], OLD) && on_chain(&manager, all[1], OLD),
        "a restore command was skipped because its caller dropped the reply"
    );
    assert!(on_chain(&manager, all[0], NEW), "not yet restored");

    // The departed member is reported skipped; the rest of the list is restored.
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::RestorePacedExportPolicies {
        replacements: restores(&[departed, all[0]]),
        cost: Some(TWO_PER_COMMAND),
        reply,
    });
    let outcome = response.try_recv().unwrap().unwrap();
    assert_eq!(
        (outcome.skipped, outcome.applied, outcome.pending),
        (vec![departed], 1, Vec::new())
    );
    assert!(on_chain(&manager, all[0], OLD));
}

/// One export pair of `size` unicast members in one update group moves to a
/// new chain the way the peer manager's remainder sends it: authoritative
/// batches of at most 100 members. The first batch builds the destination
/// group; later batches join it. Returns the longest batch's checkpoints.
fn shared_pair_in_batches(size: usize) -> Work {
    const OLD: u32 = 0xFC00_0001;
    const NEW: u32 = 0xFC00_0011;
    const BATCH: usize = 100;
    let arm = ResidualArm::MixedDestinations;
    let (_tx, mut manager) = manager();
    let mut receivers: Vec<_> = (0..size)
        .map(|index| {
            let (outbound_tx, receiver) = mpsc::channel(4096);
            let mut up = test_peer_up(member(index), 1, outbound_tx);
            if let RibUpdate::PeerUp {
                export_policy,
                peer_asn,
                sendable_families,
                ..
            } = &mut up
            {
                *export_policy = Some(arm.chain(OLD));
                *peer_asn = 65_100 + u32::try_from(index).unwrap();
                *sendable_families = arm.families();
            }
            manager.handle_update(up);
            receiver
        })
        .collect();
    arm.seed(&mut manager);
    assert_eq!(
        tagged_per_member(&mut receivers, |_| OLD),
        vec![RESIDUAL_ROWS; size]
    );
    let all: Vec<PeerId> = (0..size).map(member).collect();
    let mut longest = 0;
    for batch in all.chunks(BATCH) {
        let work = checkpoints_in(|| {
            let (reply, mut response) = oneshot::channel();
            manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                replacements: batch
                    .iter()
                    .map(|peer| crate::PeerExportPolicyReplacement {
                        original_registration: None,
                        peer: *peer,
                        export_policy: Some(arm.chain(NEW)),
                    })
                    .collect(),
                reply,
            });
            assert_eq!(
                response.try_recv().unwrap().unwrap(),
                Vec::<PeerId>::new(),
                "size {size}: a unicast batch commits as a shared cohort"
            );
        })[ALL];
        longest = longest.max(work);
    }
    let destination = manager.grouped_member_of(all[0]);
    assert!(
        destination.is_some()
            && all
                .iter()
                .all(|peer| manager.grouped_member_of(*peer) == destination),
        "size {size}: every batch joined one destination group"
    );
    assert_eq!(
        tagged_per_member(&mut receivers, |_| NEW),
        vec![RESIDUAL_ROWS; size],
        "size {size}: re-exported tables"
    );
    Work::from([("longest batch checkpoints", longest)])
}

/// A shared pair's batch turn grows with its members, so the peer manager
/// sends a pair in batches of at most 100. The longest batch is then flat
/// from a 100-member pair to a 300-member pair: a later batch joins the
/// occupied destination and costs no more than the first.
#[test]
fn shared_pair_longest_batch_is_flat_in_pair_size() {
    let unit = "longest batch checkpoints";
    let (small, large) = (
        shared_pair_in_batches(100)[unit],
        shared_pair_in_batches(300)[unit],
    );
    assert!(small > 0);
    assert!(
        large < small * 3 / 2,
        "the longest batch grew {small} -> {large} from a 100-member to a 300-member pair"
    );
}

/// How one member's export-policy move reaches the RIB.
#[derive(Clone, Copy, Debug)]
enum SingletonMove {
    /// `ReplacePeerExportPoliciesAuthoritatively` naming the one member.
    Batch,
    /// `ReplacePeerExportPolicy`.
    PerPeer,
}

/// A fleet of `fleet` IPv4 unicast members, each on an export
/// chain of its own and so alone in its update group, each holding
/// [`RESIDUAL_ROWS`] rows. Member 0 moves to a new chain of its own. Returns
/// the command's checkpoints and what it put on the wire.
fn singleton_move(how: SingletonMove, fleet: usize) -> Work {
    const OLD: u32 = 0xFC00_0100;
    const NEW: u32 = 0xFC00_0200;
    let old_of = |index: usize| OLD + u32::try_from(index).unwrap();
    let arm = ResidualArm::MixedDestinations;
    let (_tx, mut manager) = manager();
    let mut receivers: Vec<_> = (0..fleet)
        .map(|index| {
            let (outbound_tx, receiver) = mpsc::channel(4096);
            let mut up = test_peer_up(member(index), 1, outbound_tx);
            if let RibUpdate::PeerUp {
                export_policy,
                peer_asn,
                sendable_families,
                ..
            } = &mut up
            {
                *export_policy = Some(super::update_groups::community_chain(old_of(index)));
                *peer_asn = 65_100 + u32::try_from(index).unwrap();
                *sendable_families = arm.families();
            }
            manager.handle_update(up);
            receiver
        })
        .collect();
    arm.seed(&mut manager);
    assert_eq!(
        tagged_per_member(&mut receivers, old_of),
        vec![RESIDUAL_ROWS; fleet]
    );
    let groups: HashSet<_> = (0..fleet)
        .map(|index| manager.grouped_member_of(member(index)).expect("grouped"))
        .collect();
    assert_eq!(
        groups.len(),
        fleet,
        "every member is alone in its update group"
    );
    let mover = member(0);
    let next = super::update_groups::community_chain(NEW);
    let batches_before = manager
        .policy_transition_stats
        .batched_authoritative_shared_members;
    let mut work = checkpoints_in(|| match how {
        SingletonMove::Batch => {
            let (reply, mut response) = oneshot::channel();
            manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                replacements: vec![crate::PeerExportPolicyReplacement {
                    original_registration: None,
                    peer: mover,
                    export_policy: Some(next),
                }],
                reply,
            });
            assert_eq!(
                response.try_recv().unwrap().unwrap(),
                Vec::<PeerId>::new(),
                "a unicast member alone in its group commits in the batch, as a shared cohort of one"
            );
        }
        SingletonMove::PerPeer => {
            let (reply, mut response) = oneshot::channel();
            manager.handle_update(RibUpdate::ReplacePeerExportPolicy {
                expected_registration: None,
                peer: mover,
                export_policy: Some(next),
                reply,
            });
            response.try_recv().unwrap().unwrap();
        }
    });
    assert_eq!(
        manager
            .policy_transition_stats
            .batched_authoritative_shared_members
            - batches_before,
        usize::from(matches!(how, SingletonMove::Batch)),
        "{how:?}: members moved on the shared transition"
    );
    // The wire: the mover re-exports its table under the new chain and no
    // other member hears anything.
    let (mut updates, mut announced, mut retagged) = (0, 0, HashSet::new());
    while let Ok(update) = receivers[0].try_recv() {
        updates += 1;
        announced += update.announce.len();
        retagged.extend(tagged_keys(&update, NEW));
    }
    assert_eq!(retagged.len(), RESIDUAL_ROWS, "{how:?}: re-exported table");
    assert_eq!(
        drain(&mut receivers[1..]),
        (0, 0),
        "{how:?}: no other member is sent anything"
    );
    work.insert("mover outbound updates", updates);
    work.insert("mover announcements", announced);
    work
}

#[test]
fn per_peer_policy_move_repeats_the_same_work() {
    for fleet in [16, 64] {
        let first = singleton_move(SingletonMove::PerPeer, fleet);
        eprintln!("{fleet} peers: {} checkpoints", first[ALL]);
        for _ in 0..3 {
            assert_eq!(
                singleton_move(SingletonMove::PerPeer, fleet),
                first,
                "{fleet} peers"
            );
        }
    }
}

/// Checkpoints that 48 unrelated registered peers (16 to 64) may add to an
/// authoritative batch of one. Measured: 576 on every run.
const SINGLETON_BATCH_ALLOWANCE: usize = 640;
/// The per-peer move adds 672 checkpoints (14 per extra peer).
const SINGLETON_PER_PEER_ALLOWANCE: usize = 688;

/// The peer manager sends a remainder peer that is alone in its export pair
/// to the RIB as an authoritative batch of one, not as the per-peer command.
/// For a unicast member alone in its update group the batch moves it as a
/// shared cohort of one (destination build plus the old-to-new delta) where
/// the per-peer command regroups it and resyncs its whole table, and both
/// put the same announcements on the wire. The batch must stay the cheaper
/// command, and unrelated registered peers may add only a bounded amount of
/// work to either command: a walk over N such peers sends N of them.
///
/// Neither path runs a global distribution pass any more: each retries only
/// the peers its change affects. Each command therefore gets its own growth
/// budget rather than a comparison with the other. The batch still adds a
/// constant 12 checkpoints per unrelated peer, fleet-proportional work in the
/// authoritative batch of one that is not yet attributed to a call site.
#[test]
fn singleton_policy_move_bounds_work_added_by_unrelated_peers() {
    let (batch, per_peer) = (
        singleton_move(SingletonMove::Batch, 16),
        singleton_move(SingletonMove::PerPeer, 16),
    );
    for unit in ["mover outbound updates", "mover announcements"] {
        assert_eq!(batch[unit], per_peer[unit], "{unit}: the same wire output");
    }
    assert!(
        batch[ALL] * 2 < per_peer[ALL],
        "a batch of one must cost well under the per-peer command: {} vs {} checkpoints\n\
         batch: {batch:?}\nper-peer: {per_peer:?}",
        batch[ALL],
        per_peer[ALL],
    );
    let (batch_wide, per_peer_wide) = (
        singleton_move(SingletonMove::Batch, 64),
        singleton_move(SingletonMove::PerPeer, 64),
    );
    assert!(
        batch_wide[ALL] <= batch[ALL] + SINGLETON_BATCH_ALLOWANCE,
        "48 unrelated peers took the batch of one from {} to {} checkpoints, over its \
         {SINGLETON_BATCH_ALLOWANCE} allowance\nat 16: {batch:?}\nat 64: {batch_wide:?}",
        batch[ALL],
        batch_wide[ALL],
    );
    assert!(
        per_peer_wide[ALL] <= per_peer[ALL] + SINGLETON_PER_PEER_ALLOWANCE,
        "48 unrelated peers took the per-peer command from {} to {} checkpoints, over \
         its {SINGLETON_PER_PEER_ALLOWANCE} allowance\nat 16: {per_peer:?}\nat 64: \
         {per_peer_wide:?}",
        per_peer[ALL],
        per_peer_wide[ALL],
    );
}

/// A rollback names every member the failed walk captured, and most of them
/// the RIB never moved. Restoring an ungrouped member to the chain it already
/// has installed must cost no resync: three untouched members together cost
/// less than the one member that does move. That one registered under the
/// candidate chain mid-walk, so the chain the RIB has installed for it is not
/// the prior one, and it is still restored: the shortcut reads the installed
/// chain, not what the caller believes was sent.
#[test]
fn restoring_an_untouched_ungrouped_member_costs_no_resync() {
    const OLD: u32 = 0xFC00_0001;
    const NEW: u32 = 0xFC00_0011;
    const SIZE: usize = 4;
    let arm = ResidualArm::Ungrouped;
    let (_tx, mut manager) = manager();
    manager.paced_elapsed_for_test = Some(Duration::ZERO);
    manager.paced_recompute_for_test = Some(Duration::ZERO);
    let register = |manager: &mut RibManager, index: usize, session_id: u64, tag: u32| {
        let (outbound_tx, receiver) = mpsc::channel(4096);
        let mut up = test_peer_up(member(index), session_id, outbound_tx);
        if let RibUpdate::PeerUp {
            export_policy,
            peer_asn,
            sendable_families,
            ..
        } = &mut up
        {
            *export_policy = Some(arm.chain(tag));
            *peer_asn = 65_100 + u32::try_from(index).unwrap();
            *sendable_families = arm.families();
        }
        manager.handle_update(up);
        receiver
    };
    let mut receivers: Vec<_> = (0..SIZE)
        .map(|index| register(&mut manager, index, 1, OLD))
        .collect();
    assert_eq!(manager.grouped_member_of(member(0)), None, "setup");
    arm.seed(&mut manager);
    assert_eq!(
        tagged_per_member(&mut receivers, |_| OLD),
        vec![RESIDUAL_ROWS; SIZE]
    );
    // Member 0 flaps and registers under the candidate chain, as a member
    // whose session accepted it mid-walk does.
    manager.handle_update(RibUpdate::PeerDown {
        peer: member(0),
        session_id: 1,
    });
    receivers[0] = register(&mut manager, 0, 2, NEW);
    drain_route_chunks(&mut manager);
    assert_eq!(
        tagged_per_member(&mut receivers, |_| NEW)[0],
        RESIDUAL_ROWS,
        "the registration exported under the candidate chain"
    );
    let mut restore = |peers: std::ops::Range<usize>| {
        let mut receipts = Vec::new();
        let work = checkpoints_in(|| {
            receipts = manager
                .restore_export_policy_replacements_synchronously(
                    peers
                        .map(|index| crate::PeerExportPolicyReplacement {
                            original_registration: None,
                            peer: member(index),
                            export_policy: Some(arm.chain(OLD)),
                        })
                        .collect(),
                )
                .unwrap();
        })[ALL];
        assert!(
            receipts.iter().all(|receipt| matches!(
                receipt,
                crate::PeerExportPolicyRestoreReceipt::Restored { .. }
            )),
            "{receipts:?}"
        );
        work
    };
    let untouched = restore(1..SIZE);
    let moved = restore(0..1);
    assert_eq!(
        tagged_per_member(&mut receivers, |_| OLD),
        vec![RESIDUAL_ROWS, 0, 0, 0],
        "only the member that registered under the candidate chain is re-exported, on its prior chain"
    );
    assert!(
        untouched < moved,
        "restoring {} untouched ungrouped members cost {untouched} checkpoints; one member's \
         real restore costs {moved}",
        SIZE - 1
    );
}

const DATASET_OLD: u32 = 0xFC00_0001;
const DATASET_NEW: u32 = 0xFC00_0011;
const HOLD_WAITER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

/// Unicast members of one group whose next policy reads a dataset.
struct DatasetPair {
    manager: RibManager,
    receivers: Vec<mpsc::Receiver<OutboundRouteUpdate>>,
    next: rustbgpd_policy::PolicyChain,
    dataset: Arc<rustbgpd_policy::datasets::DatasetHandle>,
}

impl DatasetPair {
    fn new(size: usize) -> Self {
        let arm = ResidualArm::MixedDestinations;
        // An empty dataset: the chain rejects nothing and tags every row.
        let (next, dataset) = super::local_route_export::allowed_dataset_chain(
            "policy p {\n\
             term drop { if route.prefix in allowed { reject } }\n\
             term tag { add community 64512:17; accept }\n\
             }",
            false,
        );
        let (_tx, mut manager) = manager();
        let receivers = (0..size)
            .map(|index| {
                let (outbound_tx, receiver) = mpsc::channel(4096);
                let mut up = test_peer_up(member(index), 1, outbound_tx);
                if let RibUpdate::PeerUp {
                    export_policy,
                    peer_asn,
                    sendable_families,
                    ..
                } = &mut up
                {
                    *export_policy = Some(arm.chain(DATASET_OLD));
                    *peer_asn = 65_100 + u32::try_from(index).unwrap();
                    *sendable_families = arm.families();
                }
                manager.handle_update(up);
                receiver
            })
            .collect();
        arm.seed(&mut manager);
        let mut pair = Self {
            manager,
            receivers,
            next,
            dataset,
        };
        assert_eq!(
            tagged_per_member(&mut pair.receivers, |_| DATASET_OLD),
            vec![RESIDUAL_ROWS; size]
        );
        pair
    }

    fn move_to_next(&mut self, members: std::ops::Range<usize>) -> usize {
        let next = self.next.clone();
        self.move_to(&next, members)
    }

    /// Move `members` in one batch, then the ones that it hands back in the
    /// paced walk. Returns how many it handed back.
    fn move_to(
        &mut self,
        chain: &rustbgpd_policy::PolicyChain,
        members: std::ops::Range<usize>,
    ) -> usize {
        let replacements = |peers: Vec<PeerId>| {
            peers
                .into_iter()
                .map(|peer| crate::PeerExportPolicyReplacement {
                    original_registration: None,
                    peer,
                    export_policy: Some(chain.clone()),
                })
                .collect()
        };
        let (reply, mut response) = oneshot::channel();
        self.manager
            .handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                replacements: replacements(members.map(member).collect()),
                reply,
            });
        let mut pending = response.try_recv().unwrap().unwrap();
        let handed_back = pending.len();
        while !pending.is_empty() {
            let (reply, mut response) = oneshot::channel();
            self.manager
                .handle_update(RibUpdate::ApplyPacedExportPolicies {
                    replacements: replacements(pending),
                    cost: None,
                    reply,
                });
            pending = response.try_recv().unwrap().unwrap().pending;
        }
        handed_back
    }

    /// List the first route in the dataset, or none.
    fn publish(&self, listed: bool) -> crate::DatasetSwap {
        self.publish_prefixes(&[Prefix::V4(prefix(1, 0))][..usize::from(listed)])
    }

    /// List `prefixes` in the dataset. The returned swap is for the
    /// re-evaluation.
    fn publish_prefixes(&self, prefixes: &[Prefix]) -> crate::DatasetSwap {
        use rustbgpd_policy::datasets::DatasetData;
        use rustbgpd_policy::sets::{PrefixSet, PrefixSetEntry};
        let prior = self.dataset.pin();
        let entries = prefixes.iter().copied().map(PrefixSetEntry::exact);
        self.dataset
            .refresh(DatasetData::Prefix(PrefixSet::new(entries)))
            .expect("changed contents");
        crate::DatasetSwap {
            handle: Arc::clone(&self.dataset),
            prior,
        }
    }

    /// Bring the routes that each client holds up to date.
    fn read(&mut self, clients: &mut [HashSet<Prefix>]) {
        for (receiver, held) in self.receivers.iter_mut().zip(clients) {
            read_held(receiver, held);
        }
    }

    fn reevaluate(&mut self, swap: Option<crate::DatasetSwap>) {
        let (reply, mut response) = oneshot::channel();
        self.manager
            .handle_update(RibUpdate::ReevaluatePeerExportPolicies {
                peers: (0..self.receivers.len()).map(member).collect(),
                swaps: swap.map(|swap| vec![swap]),
                reply,
            });
        response.try_recv().unwrap().unwrap();
    }

    /// Hold `family` until its timer expires.
    fn hold(mut self, family: (Afi, Safi)) -> Self {
        let waiter = crate::SelectionDeferralWaiterConfig {
            peer: peer_v4(HOLD_WAITER).into(),
            families: vec![family],
        };
        let config = crate::SelectionDeferralConfig {
            timeout: Duration::from_mins(2),
            waiters: vec![waiter],
        };
        self.manager = self.manager.with_selection_deferral(config);
        arm_selection_waiter(&mut self.manager, peer_v4(HOLD_WAITER), &[family]);
        assert!(self.manager.selection_deferred(family));
        self
    }
}

/// A pair of more than one batch whose target chain reads a dataset builds
/// one table. The first batch builds it, and a later batch shares it however
/// many members it has: no member is handed back for a resync of its own.
#[test]
fn a_later_batch_shares_the_table_of_a_policy_that_reads_a_dataset() {
    let measure = |size: usize| {
        let mut pair = DatasetPair::new(2 + size);
        assert_eq!(pair.move_to_next(0..2), 0, "the first batch is shared");
        let mut handed_back = 0;
        let work = checkpoints_in(|| handed_back = pair.move_to_next(2..2 + size))[ALL];
        assert_eq!(
            tagged_per_member(&mut pair.receivers, |_| DATASET_NEW),
            vec![RESIDUAL_ROWS; 2 + size],
            "re-exported tables"
        );
        let group = pair.manager.grouped_member_of(member(0));
        assert!(group.is_some());
        assert!((0..2 + size).all(|at| pair.manager.grouped_member_of(member(at)) == group));
        (work, handed_back)
    };
    let (small, large) = (measure(SMALL), measure(LARGE));
    // LOAD-BEARING: a resync of its own costs a member the whole table.
    assert!(
        large.0 - small.0 < (LARGE - SMALL) * RESIDUAL_ROWS / 4,
        "each member walks the table: {small:?} -> {large:?} (checkpoints, handed back)"
    );
    assert_eq!((small.1, large.1), (0, 0), "nobody is handed back");
}

/// A published dataset leaves the table of its readers behind until their
/// re-evaluation. No batch may share the table in between, and a bounded
/// re-evaluation of one publication does not stand for an earlier one.
#[test]
fn a_batch_shares_a_refreshed_table_only_after_its_reevaluation() {
    for missed in [false, true] {
        let mut pair = DatasetPair::new(8);
        assert_eq!(pair.move_to_next(0..2), 0);
        let mut swap = pair.publish(true);
        assert_eq!(pair.move_to_next(2..4), 2, "published, not re-evaluated");
        if missed {
            swap = pair.publish(false);
        }
        pair.reevaluate(Some(swap));
        let handed_back = pair.move_to_next(4..6);
        assert_eq!(handed_back, if missed { 2 } else { 0 }, "missed: {missed}");
        pair.reevaluate(None);
        assert_eq!(pair.move_to_next(6..8), 0, "a full pass applies them all");
        let rows = RESIDUAL_ROWS - usize::from(!missed);
        for at in 0..8 {
            let count = pair.manager.grouped_advertised_count(member(at));
            assert_eq!(count, Some(rows), "member {at}, missed: {missed}");
        }
    }
}

fn read_held(receiver: &mut mpsc::Receiver<OutboundRouteUpdate>, held: &mut HashSet<Prefix>) {
    while let Ok(update) = receiver.try_recv() {
        for (prefix, _) in update.unicast_withdrawals() {
            held.remove(prefix);
        }
        held.extend(update.announce.iter().map(|route| route.prefix));
    }
}

/// A table whose dataset is refreshed while best-path selection is held, or
/// between two pages of the release, is shared again once the release is done:
/// no later batch walks the table for each member. Until then its rows can be
/// older, so no batch shares it, nor moves clients `back` from it to a table
/// without a dataset. A hold of a family that the table does not have changes
/// nothing.
#[test]
fn a_table_refreshed_in_a_hold_is_shared_after_the_release() {
    const IPV4: (Afi, Safi) = (Afi::Ipv4, Safi::Unicast);
    const IPV6: (Afi, Safi) = (Afi::Ipv6, Safi::Unicast);
    const PAGE: usize = RESIDUAL_ROWS / 4;
    crate::loc_rib::TEST_PAGE_ROWS.set(PAGE);
    let all: HashSet<_> = (0..RESIDUAL_ROWS)
        .map(|index| Prefix::V4(prefix(1, index)))
        .collect();
    let measure = |size: usize, held: (Afi, Safi), pages: Option<usize>, back: bool| {
        let mut pair = DatasetPair::new(6 + size);
        let target = if back {
            assert_eq!(pair.move_to_next(2..6 + size), 0);
            ResidualArm::MixedDestinations.chain(DATASET_OLD)
        } else {
            assert_eq!(pair.move_to_next(0..2), 0);
            pair.next.clone()
        };
        let mut pair = pair.hold(held);
        let mut clients = vec![all.clone(); 6 + size];
        let mut released = HashSet::new();
        if let Some(pages) = pages {
            // The release sends each row again, under the old contents for
            // the first `pages` pages.
            let source = external();
            let mut update = routes_from(source, 0, 1, RESIDUAL_ROWS);
            if let RibUpdate::RoutesReceived { announced, .. } = &mut update {
                for route in announced {
                    crate::attr_set::AttrSet::edit(&mut route.attributes, |attributes| {
                        attributes.push(PathAttribute::Med(7));
                    });
                }
            }
            pair.manager.handle_update(update);
            drain_route_chunks(&mut pair.manager);
            read_held(&mut pair.receivers[0], &mut released);
            released.clear();
            pair.manager.expire_selection_deferral();
            while released.len() < pages * PAGE {
                pair.manager.advance_unicast_release();
                read_held(&mut pair.receivers[0], &mut released);
            }
            assert!(pair.manager.unicast_release_in_progress(held.0));
            assert_eq!(released.len(), pages * PAGE);
        }
        // Deny a route on each side of the pause.
        let denied = [
            (released.iter().min()).or(all.iter().min()),
            all.difference(&released).max(),
        ];
        let denied = denied.map(|prefix| *prefix.unwrap());
        let swap = pair.publish_prefixes(&denied);
        pair.reevaluate(Some(swap));
        if held == IPV4 {
            let context = format!("{pages:?} back: {back}");
            assert_eq!(pair.move_to(&target, 2..4), 2, "held: {context}");
            pair.manager.expire_selection_deferral();
            assert_eq!(pair.move_to(&target, 4..6), 2, "in release: {context}");
            drain_unicast_release(&mut pair.manager);
            // A client that was moved alone gets its next answer once it has
            // read the one before.
            for _ in 0..4 {
                pair.read(&mut clients);
                drain_resync_ticks(&mut pair.manager);
            }
        }
        let mut handed_back = 0;
        let work = checkpoints_in(|| handed_back = pair.move_to(&target, 6..6 + size))[ALL];
        let mut want = all.clone();
        if !back {
            want.retain(|prefix| !denied.contains(prefix));
        }
        pair.read(&mut clients);
        let group = pair.manager.grouped_member_of(member(0));
        // The other hold goes on, and the four clients before keep their policy.
        for at in (0..6 + size).filter(|at| held == IPV4 || !(2..6).contains(at)) {
            let context = format!("{held:?} {pages:?} back: {back} {at}");
            assert_eq!(pair.manager.grouped_member_of(member(at)), group);
            let count = pair.manager.grouped_advertised_count(member(at));
            assert_eq!(count, Some(want.len()), "{context}");
            assert!(clients[at] == want, "{context}");
        }
        (work, handed_back)
    };
    for (held, pages) in [(IPV6, None), (IPV4, None), (IPV4, Some(0)), (IPV4, Some(2))] {
        for back in [false, true] {
            let [small, large] = [SMALL, LARGE].map(|size| measure(size, held, pages, back));
            // LOAD-BEARING: a resync of its own costs a member the whole table.
            assert!(
                large.0 - small.0 < (LARGE - SMALL) * RESIDUAL_ROWS / 4,
                "{held:?} {pages:?} back: {back}: each member walks the table: \
                 {small:?} -> {large:?}"
            );
            assert_eq!(
                (small.1, large.1),
                (0, 0),
                "{held:?} {pages:?} back: {back}"
            );
        }
    }
}

/// A full pass for a dataset that a group does not read leaves its table as it
/// was, and still behind the dataset that it does read.
#[test]
fn a_pass_for_another_dataset_leaves_a_table_behind() {
    use super::conditional_advertisement_export::{data, dataset_chain};
    let mut pair = DatasetPair::new(8);
    let other = Arc::new(rustbgpd_policy::datasets::DatasetHandle::new(
        "other",
        rustbgpd_policy::datasets::DatasetKind::Prefix,
        data(None),
    ));
    // An installed condition rules out the pass per group.
    let set = crate::ConditionalAdvertisementSet {
        definitions: vec![crate::ConditionalAdvertisement {
            name: Arc::from("cond"),
            advertise_policy: dataset_chain("other", &other, " { accept } reject"),
            advertise_if: crate::ConditionalAdvertiseIf::Present,
            condition_prefixes: vec![rustbgpd_policy::sets::PrefixSetEntry::exact(Prefix::V4(
                prefix(1, 0),
            ))],
            condition_policy: None,
            settle_time: Duration::from_secs(1),
            retiring: false,
        }],
        attachments: std::collections::BTreeMap::new(),
    };
    pair.manager = pair.manager.with_conditional_advertisements(set);
    assert_eq!(pair.move_to_next(0..3), 0);
    let _missed = pair.publish(true);
    let prior = other.pin();
    other.refresh(data(Some(prefix(1, 1)))).unwrap();
    let (reply, mut response) = oneshot::channel();
    pair.manager
        .handle_update(RibUpdate::ReevaluatePeerExportPolicies {
            peers: vec![member(0)],
            swaps: Some(vec![crate::DatasetSwap {
                handle: Arc::clone(&other),
                prior,
            }]),
            reply,
        });
    response.try_recv().unwrap().unwrap();
    assert_eq!(
        pair.manager.grouped_advertised_count(member(0)),
        Some(RESIDUAL_ROWS),
        "the pass left this table as it was"
    );
    assert_eq!(
        pair.move_to_next(3..5),
        2,
        "a table that is behind is not shared"
    );
}

/// Update-group tables no member belongs to.
fn memberless_groups(manager: &RibManager) -> usize {
    manager
        .group_ribs
        .values()
        .filter(|group| group.members.is_empty())
        .count()
}

/// How the paced walk over a refused cohort ends.
#[derive(Clone, Copy, Debug)]
enum WalkEnd {
    /// The walk fails before its first command; the peer manager restores.
    Restored,
    /// Every mover is applied and joins the destination.
    Completed,
    /// Every mover leaves the RIB first, so each paced command skips it.
    EveryMoverLeft,
}

/// The authoritative batch refuses action-only changes. A caller may leave
/// the returned movers idle while another group starts and imports continue.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one fixture follows each way the walk can end through the destination's retirement"
)]
fn refused_cold_cohort_retires_before_the_next_registration() {
    const OLD: u32 = 0xFC00_0001;
    const SIZE: usize = 4;
    let arm = ResidualArm::MixedDestinations;
    let old = super::update_groups::community_chain(OLD);
    let mut next = old.clone();
    next.policies[0].policy.entries[0]
        .modifications
        .set_next_hop = Some(rustbgpd_policy::NextHopAction::Self_);
    let all: Vec<PeerId> = (0..SIZE).map(member).collect();
    let replacements = |chain: &rustbgpd_policy::PolicyChain, peers: &[PeerId]| {
        peers
            .iter()
            .map(|peer| crate::PeerExportPolicyReplacement {
                original_registration: None,
                peer: *peer,
                export_policy: Some(chain.clone()),
            })
            .collect::<Vec<_>>()
    };
    for end in [
        WalkEnd::Restored,
        WalkEnd::Completed,
        WalkEnd::EveryMoverLeft,
    ] {
        let (_tx, mut manager) = manager();
        manager.paced_elapsed_for_test = Some(Duration::ZERO);
        let mut receivers: Vec<_> = (0..SIZE)
            .map(|index| {
                let (outbound_tx, receiver) = mpsc::channel(4096);
                let mut up = test_peer_up(member(index), 1, outbound_tx);
                if let RibUpdate::PeerUp {
                    export_policy,
                    peer_asn,
                    sendable_families,
                    ..
                } = &mut up
                {
                    *export_policy = Some(old.clone());
                    *peer_asn = 65_100 + u32::try_from(index).unwrap();
                    *sendable_families = arm.families();
                }
                manager.handle_update(up);
                receiver
            })
            .collect();
        arm.seed(&mut manager);
        assert_eq!(drain(&mut receivers), (SIZE * RESIDUAL_ROWS, 0));
        let source = manager.grouped_member_of(all[0]).unwrap();
        assert_eq!(memberless_groups(&manager), 0, "setup");
        let (reply, mut response) = oneshot::channel();
        manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements: replacements(&next, &all),
            reply,
        });
        let mut pending = response.try_recv().unwrap().unwrap();
        assert_eq!(pending, all, "the refused cohort is handed back whole");
        let receipt = manager.authoritative_transition_receipts.last().unwrap();
        assert_eq!(
            (
                receipt.destination_ensures,
                receipt.destination_builds,
                receipt.shared_members
            ),
            (1, 1, 0)
        );
        assert!(manager.optional_destination_retirement_active());
        assert_eq!(memberless_groups(&manager), 0);
        assert!(
            all.iter()
                .all(|peer| manager.export_policy_for(*peer) == Some(&old))
        );
        // Leave the returned movers idle. An unrelated group can start, and
        // its eventual complete replay must include an UPDATE installed now.
        manager.first_group_build_min_routes = 1;
        let (mut joining, _encoder) = join(&mut manager, SIZE, false, None);
        assert!(manager.first_group_build.is_none());
        assert!(manager.optional_destination_retirement_active());
        let marker = Prefix::V4(prefix(9, 0));
        manager.handle_update(routes_from(external(), 0, 9, 1));
        drain_route_chunks(&mut manager);
        assert!(manager.first_group_build.is_none());
        assert!(manager.optional_destination_retirement_active());
        assert!(manager.loc_rib.get(&marker).is_some());
        for rx in &mut receivers {
            let update = rx.try_recv().unwrap();
            assert!(
                update
                    .announce
                    .iter()
                    .any(|row| row.prefix == marker && row.communities().contains(&OLD))
            );
        }
        while manager.optional_destination_retirement_active() {
            assert!(!manager.first_group_slot_available());
            assert!(manager.first_group_build.is_none());
            let charged = manager.advance_optional_destination_retirement();
            assert!((1..=crate::loc_rib::REGISTRATION_PAGE_SIZE).contains(&charged));
        }
        for _ in 0..64 {
            if manager.pending_initial_registrations.is_empty()
                && manager.first_group_build.is_none()
            {
                break;
            }
            manager.advance_pending_initial_registration();
        }
        let mut expected: BTreeSet<_> = (0..RESIDUAL_ROWS)
            .map(|n| Prefix::V4(prefix(1, n)))
            .collect();
        expected.insert(marker);
        let mut eor = 0;
        while let Ok(update) = joining.try_recv() {
            for row in update.announce.iter() {
                assert_eq!(eor, 0);
                assert!(expected.remove(&row.prefix));
            }
            for family in &update.end_of_rib {
                assert_eq!(*family, (Afi::Ipv4, Safi::Unicast));
                eor += 1;
            }
        }
        assert!(expected.is_empty());
        assert_eq!(eor, 1);
        if matches!(end, WalkEnd::EveryMoverLeft) {
            for &peer in &all {
                manager.handle_update(RibUpdate::PeerDown {
                    peer,
                    session_id: 1,
                });
            }
            drain_route_chunks(&mut manager);
        }
        match end {
            WalkEnd::Restored => {
                let (reply, mut response) = oneshot::channel();
                manager.handle_update(RibUpdate::RestorePeerExportPoliciesAuthoritatively {
                    replacements: replacements(&old, &all),
                    reply,
                });
                let receipts = response.try_recv().unwrap().unwrap();
                assert_eq!(
                    receipts,
                    all.iter()
                        .rev()
                        .map(
                            |&peer| crate::update::PeerExportPolicyRestoreReceipt::Restored {
                                original_matched: false,
                                peer
                            }
                        )
                        .collect::<Vec<_>>()
                );
                assert!(
                    all.iter()
                        .all(|peer| manager.grouped_member_of(*peer) == Some(source)),
                    "every member is back in its source group"
                );
            }
            WalkEnd::Completed | WalkEnd::EveryMoverLeft => {
                while !pending.is_empty() {
                    let (reply, mut response) = oneshot::channel();
                    manager.handle_update(RibUpdate::ApplyPacedExportPolicies {
                        replacements: replacements(&next, &pending),
                        cost: Some(TWO_PER_COMMAND),
                        reply,
                    });
                    let outcome = response.try_recv().unwrap().unwrap();
                    if matches!(end, WalkEnd::EveryMoverLeft) {
                        assert_eq!(outcome.applied, 0, "every mover is skipped");
                        assert_eq!(outcome.skipped, pending);
                    } else {
                        assert_eq!(outcome.skipped, Vec::<PeerId>::new());
                        assert!(outcome.applied > 0);
                        assert_eq!(outcome.pending, pending[outcome.applied..]);
                    }
                    pending = outcome.pending;
                }
            }
        }
        if matches!(end, WalkEnd::Completed) {
            let destination = manager.grouped_member_of(all[0]).unwrap();
            assert_ne!(destination, source);
            assert!(
                all.iter()
                    .all(|peer| manager.grouped_member_of(*peer) == Some(destination))
            );
            let group = &manager.group_ribs[&destination];
            assert_eq!(group.table.len(), RESIDUAL_ROWS + 1);
            assert_eq!(
                group.table.next_hop_override(&marker, 0),
                Some(&rustbgpd_policy::NextHopAction::Self_)
            );
        }
        assert_eq!(memberless_groups(&manager), 0, "{end:?}");
    }
}

/// A completed optional Prepare already owns a real table. A refused batch
/// must leave it discoverable by a later cold registration's bounded eviction.
#[test]
fn refused_batch_keeps_matching_prepare_owned_until_cold_contention() {
    let (_tx, mut manager) = manager();
    let old = super::update_groups::community_chain(0xFC00_0001);
    let mut next = old.clone();
    next.policies[0].policy.entries[0]
        .modifications
        .set_next_hop = Some(rustbgpd_policy::NextHopAction::Self_);
    let _receivers = members(&mut manager, 4, false, Some(&old));
    manager.handle_update(routes_from(external(), 0, 1, RESIDUAL_ROWS));
    drain_route_chunks(&mut manager);
    let (reply, mut response) = oneshot::channel();
    manager.begin_destination_prestage(member(0), Some(&next), reply);
    while manager.pending_destination_prestage.is_some() {
        manager.advance_destination_prestage();
    }
    response.try_recv().unwrap().unwrap();
    let destination = manager.prepared_destination.unwrap();
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
        replacements: (0..4)
            .map(|i| crate::PeerExportPolicyReplacement {
                original_registration: None,
                peer: member(i),
                export_policy: Some(next.clone()),
            })
            .collect(),
        reply,
    });
    assert_eq!(
        response.try_recv().unwrap().unwrap(),
        (0..4).map(member).collect::<Vec<_>>()
    );
    assert_eq!(manager.prepared_destination, Some(destination));
    assert!(manager.group_ribs[&destination].members.is_empty());
    manager.first_group_build_min_routes = 1;
    let (_joining, _encoder) = join(&mut manager, 5, false, None);
    assert!(manager.optional_destination_retirement_active());
    assert!(manager.first_group_build.is_none());
    assert!(!manager.group_ribs.contains_key(&destination));
    for _ in 0..64 {
        if !manager.optional_destination_retirement_active() {
            break;
        }
        assert!(
            manager.advance_optional_destination_retirement()
                <= crate::loc_rib::REGISTRATION_PAGE_SIZE
        );
    }
    assert!(!manager.optional_destination_retirement_active());
}

/// Member resyncs the event's pass built.
const RESYNCS: &str = "member resyncs";

/// A route change event that reaches every dirty member.
#[derive(Clone, Copy, Debug)]
enum DirtyMemberEvent {
    /// An unrelated one-prefix UPDATE: an ingest pass.
    Update,
    /// A one-route source goes down: an ordinary pass of one withdrawal.
    SourceDown,
    /// A source whose only route was withdrawn goes down. It keeps an
    /// Adj-RIB-In, so its pass runs with empty unicast sets.
    EmptiedSourceDown,
    /// A source that never sent a route goes down: no pass runs at all.
    RoutelessSourceDown,
    /// A graceful-restart source that re-sent every route sends
    /// End-of-RIB: its stale purge is a pass with empty unicast sets.
    EndOfRib,
}

/// Every member of a group holding `ROUTES * size` prefixes is dirty when
/// `event` arrives. Its pass defers each member: a dirty member's whole
/// table is a unit of the paced resync tick, so the pass costs the members,
/// not members x table. The tick then resyncs each member exactly once to
/// the current table, withdrawals included. Each event changes at most one
/// route, so the deferral's walk of the pass's group deltas stays out of the
/// measured growth. With `residue`, each member also holds withdrawal
/// residue from before, so a per-member scan of every member's residue
/// would grow quadratically.
fn dirty_members_meet(size: usize, event: DirtyMemberEvent, residue: bool) -> Work {
    use DirtyMemberEvent::{EmptiedSourceDown, EndOfRib, RoutelessSourceDown, SourceDown, Update};
    let (_tx, mut manager) = manager();
    let second = peer_v4(Ipv4Addr::new(198, 51, 100, 2));
    register_test_peer(&mut manager, second, 0);
    let mut receivers = members(&mut manager, size, false, None);
    let routes = ROUTES * size;
    manager.handle_update(routes_from(external(), 0, 1, routes));
    drain_route_chunks(&mut manager);
    let second_routes = match event {
        RoutelessSourceDown => 0,
        _ => 1,
    };
    if second_routes > 0 {
        manager.handle_update(routes_from(second, 0, 3, 1));
        drain_route_chunks(&mut manager);
    }
    let emptied = matches!(event, EmptiedSourceDown);
    if emptied {
        let mut withdrawal = test_routes_received(second, vec![]);
        if let RibUpdate::RoutesReceived { withdrawn, .. } = &mut withdrawal {
            *withdrawn = vec![(Prefix::V4(prefix(3, 0)), 0)];
        }
        manager.handle_update(withdrawal);
        drain_route_chunks(&mut manager);
        assert!(
            manager.ribs.contains_key(&second),
            "an emptied source keeps its Adj-RIB-In"
        );
    }
    assert_eq!(
        drain(&mut receivers),
        (size * (routes + second_routes), size * usize::from(emptied)),
        "setup, {event:?}, size {size}"
    );
    if matches!(event, EndOfRib) {
        manager
            .gr_peers
            .insert(external(), HashSet::from([(Afi::Ipv4, Safi::Unicast)]));
    }
    for index in 0..size {
        assert!(manager.mark_outbound_dirty(member(index)));
        if residue {
            // A key no member holds: the resync's proof drops it.
            manager
                .pending_extra_withdraws
                .entry(member(index))
                .or_default()
                .unicast
                .insert((Prefix::V4(prefix(9, index)), 0));
        }
    }
    let builds = manager.adj_rib_out_commit_stats.resync_builds;
    let mut work = checkpoints_in(|| {
        manager.handle_update(match event {
            Update => routes_from(external(), 0, 2, 1),
            SourceDown | EmptiedSourceDown | RoutelessSourceDown => RibUpdate::PeerDown {
                peer: second,
                session_id: 0,
            },
            EndOfRib => RibUpdate::EndOfRib {
                peer: external(),
                session_id: 0,
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
            },
        });
        drain_route_chunks(&mut manager);
    });
    work.insert(
        RESYNCS,
        manager.adj_rib_out_commit_stats.resync_builds - builds,
    );
    assert_eq!(
        work[RESYNCS], 0,
        "{event:?}: the pass resyncs no member, size {size}"
    );
    assert_eq!(manager.dirty_peers.len(), size, "{event:?}, size {size}");
    assert_eq!(drain(&mut receivers), (0, 0), "{event:?}, size {size}");
    while manager.resync_tick_pending() {
        manager.resync_dirty_peers_bounded();
    }
    assert!(manager.dirty_peers.is_empty(), "{event:?}, size {size}");
    assert_eq!(
        manager.adj_rib_out_commit_stats.resync_builds - builds,
        size,
        "{event:?}: the tick resyncs each member once, size {size}"
    );
    let healed = match event {
        Update => (size * (routes + 2), 0),
        SourceDown => (size * routes, size),
        EmptiedSourceDown | RoutelessSourceDown => (size * routes, 0),
        EndOfRib => (size * (routes + 1), 0),
    };
    assert_eq!(drain(&mut receivers), healed, "{event:?}, size {size}");
    assert!(
        manager.pending_extra_withdraws.is_empty(),
        "{event:?}, size {size}"
    );
    work
}

#[test]
fn route_changes_defer_dirty_member_resyncs_to_the_tick() {
    use DirtyMemberEvent::{EmptiedSourceDown, EndOfRib, RoutelessSourceDown, SourceDown, Update};
    for event in [
        Update,
        SourceDown,
        EmptiedSourceDown,
        RoutelessSourceDown,
        EndOfRib,
    ] {
        assert_linear(&format!("{event:?} with dirty members"), &[ALL], |size| {
            dirty_members_meet(size, event, false)
        });
    }
}

/// The pass refreshes the withdrawal-residue gauge once, not once per
/// deferred member: each refresh scans every member's residue. The work the
/// members' residue adds to the pass is linear in the members.
#[test]
fn deferring_dirty_members_with_residue_stays_linear() {
    for event in [DirtyMemberEvent::Update, DirtyMemberEvent::SourceDown] {
        let residue_cost = |size| {
            dirty_members_meet(size, event, true)[ALL]
                .saturating_sub(dirty_members_meet(size, event, false)[ALL])
        };
        let (small, large) = (residue_cost(SMALL), residue_cost(LARGE));
        assert!(small > 0, "{event:?}: residue adds no work at size {SMALL}");
        assert!(
            large <= small * (LARGE / SMALL) * 2,
            "{event:?}: residue work grew {small} -> {large} from size {SMALL} to {LARGE}"
        );
    }
}

/// Checkpoints of one pass that withdraws `withdrawn` routes (a source
/// going down) while every one of `size` grouped members is dirty.
fn dirty_members_meet_withdrawals(size: usize, withdrawn: usize) -> usize {
    let (_tx, mut manager) = manager();
    let second = peer_v4(Ipv4Addr::new(198, 51, 100, 2));
    register_test_peer(&mut manager, second, 0);
    let mut receivers = members(&mut manager, size, false, None);
    manager.handle_update(routes_from(external(), 0, 1, 64));
    drain_route_chunks(&mut manager);
    manager.handle_update(routes_from(second, 0, 3, withdrawn));
    drain_route_chunks(&mut manager);
    let _ = drain(&mut receivers);
    for index in 0..size {
        assert!(manager.mark_outbound_dirty(member(index)));
    }
    let builds = manager.adj_rib_out_commit_stats.resync_builds;
    let work = checkpoints_in(|| {
        manager.handle_update(RibUpdate::PeerDown {
            peer: second,
            session_id: 0,
        });
        drain_route_chunks(&mut manager);
    });
    assert_eq!(manager.adj_rib_out_commit_stats.resync_builds, builds);
    work[ALL]
}

/// Deferring a dirty member walks the pass's group deltas for the member's
/// own source-flip withdrawals, and staging walks them once per dirty
/// member too. The group's tombstones take the pass's withdrawals once per
/// pass, not once per member, so each further member costs about two
/// walks of the withdrawals, not three.
#[test]
fn deferral_copies_pass_withdrawals_once_per_group() {
    const WITHDRAWN: usize = 256;
    let small = dirty_members_meet_withdrawals(SMALL, WITHDRAWN);
    let large = dirty_members_meet_withdrawals(LARGE, WITHDRAWN);
    let per_member = (large - small) / (LARGE - SMALL);
    assert!(
        per_member <= 2 * WITHDRAWN + WITHDRAWN / 4,
        "each dirty member costs {per_member} checkpoints for {WITHDRAWN} withdrawals \
         ({small} at {SMALL} members, {large} at {LARGE})"
    );
}

#[test]
fn inbound_update_distribution_work_is_linear() {
    assert_linear(
        "inbound UPDATE distribution",
        &[ALL, "exact_probe_retirement", ENVELOPES],
        inbound_update_distribution,
    );
}

/// The tally reads only this thread's checkpoints, by stage.
#[test]
fn checkpoint_tally_counts_this_thread_by_stage() {
    let work = checkpoints_in(|| {
        slice_timing::checkpoint(None);
        slice_timing::checkpoint(Some("peer_adj_out_retirement"));
        std::thread::spawn(|| slice_timing::checkpoint(None))
            .join()
            .unwrap();
    });
    assert_eq!(
        work,
        BTreeMap::from([("", 1), ("peer_adj_out_retirement", 1), (ALL, 2)])
    );
}

/// Churn updates the live source and the memberless prepared destination.
/// Only the source needs an emission payload; the destination's table and
/// inventory journal must still carry that churn into the later transition.
#[expect(
    clippy::too_many_lines,
    reason = "one fixture attributes prestage phases and checks churn through the committing cohort"
)]
fn destination_prestage_churn(size: usize, prepare: bool) -> Work {
    const OLD: u32 = 0xFC00_0001;
    const NEW: u32 = 0xFC00_0002;
    let (tx, mut manager) = manager();
    manager.flush_poll_budget = Duration::ZERO;
    let old = super::update_groups::community_chain(OLD);
    let new = super::update_groups::community_chain(NEW);
    let (mut receivers, encoders): (Vec<_>, Vec<_>) = (0..size)
        .map(|index| join(&mut manager, index, true, Some(old.clone())))
        .unzip();
    let routes = ROUTES * size;
    manager.handle_update(routes_from(external(), 0, 1, routes));
    drain_route_chunks(&mut manager);
    assert_eq!(drain(&mut receivers), (size * routes, 0));
    let (reply, mut response) = oneshot::channel();
    let mut work = Work::new();
    if prepare {
        let begin = checkpoints_in(|| {
            manager.begin_destination_prestage(member(0), Some(&new), reply);
        });
        work.insert("prestage begin", begin[ALL]);
        let staging = checkpoints_in(|| {
            while manager.prestaged_inventory.is_none() {
                assert!(manager.pending_destination_prestage.is_some());
                manager.advance_destination_prestage();
            }
        });
        work.insert("prestage staging", staging[ALL]);
        // Visit one inventory slot before churn, so reconciliation must
        // replace an already-captured row as well as see later rows.
        let first_inventory = checkpoints_in(|| manager.advance_destination_prestage());
        work.insert("prestage inventory", first_inventory[ALL]);
    }
    let mut changed: BTreeSet<_> = (0..size).map(|index| prefix(1, index)).collect();
    if prepare {
        let captured_rows = &manager.prestaged_inventory.as_ref().unwrap().announce;
        assert_eq!(captured_rows.len(), 1, "churn starts after the first slot");
        let Prefix::V4(captured) = captured_rows[0].prefix else {
            unreachable!("IPv4 fixture")
        };
        if !changed.contains(&captured) {
            changed.pop_last();
            changed.insert(captured);
        }
    }
    let before = manager.adj_rib_out_commit_stats.successful_enqueues;
    for &prefix in &changed {
        let mut update = routes_from(external(), 0, 1, 0);
        if let RibUpdate::RoutesReceived { announced, .. } = &mut update {
            announced.push(make_route_with_lp(
                prefix,
                Ipv4Addr::new(198, 51, 100, 1),
                200,
            ));
        }
        tx.try_send(update).unwrap();
    }
    let churn = checkpoints_in(|| {
        while let Some(update) = manager.try_recv_primary() {
            manager.handle_update(update);
            drain_route_chunks(&mut manager);
        }
    });
    work.insert("churn checkpoints", churn[ALL]);
    work.insert("staging_shared_emit", churn["staging_shared_emit"]);
    work.insert(
        ENVELOPES,
        manager.adj_rib_out_commit_stats.successful_enqueues - before,
    );
    for rx in &mut receivers {
        let update = rx.try_recv().unwrap();
        assert_eq!(update.unicast_withdrawals().count(), 0);
        assert_eq!(update.announce.len(), size);
        assert_eq!(
            update
                .announce
                .iter()
                .map(|route| route.prefix)
                .collect::<BTreeSet<_>>(),
            changed.iter().copied().map(Prefix::V4).collect(),
        );
        assert!(
            update
                .announce
                .iter()
                .all(|route| { route.local_pref() == 200 && route.communities() == [OLD] })
        );
        assert!(rx.try_recv().is_err());
    }
    if prepare {
        let before: usize = encoders.iter().map(|encoder| encoder.probe_count()).sum();
        let inventory = checkpoints_in(|| {
            while manager
                .pending_destination_prestage
                .as_ref()
                .is_some_and(|prestage| !prestage.inventory_complete)
            {
                manager.advance_destination_prestage();
            }
        });
        *work.get_mut("prestage inventory").unwrap() += inventory[ALL];
        let probes = checkpoints_in(|| {
            while manager.pending_destination_prestage.is_some() {
                manager.advance_destination_prestage();
            }
        });
        work.insert("prestage probe checkpoints", probes[ALL]);
        let after: usize = encoders.iter().map(|encoder| encoder.probe_count()).sum();
        work.insert("prestage exact probes", after - before);
        // The one changed key already visited stays in the inventory. The
        // other changed keys are first evaluated at commit.
        assert_eq!(after - before, routes - (changed.len() - 1));
        response.try_recv().unwrap().expect("destination staged");
        let (reply, mut response) = oneshot::channel();
        manager.handle_update(RibUpdate::ReplacePeerExportPolicies {
            preparation: None,
            replacements: (0..size)
                .map(|index| crate::update::PeerExportPolicyReplacement {
                    original_registration: None,
                    peer: member(index),
                    export_policy: Some(new.clone()),
                })
                .collect(),
            reply,
        });
        finish_clean_transition(&mut manager);
        assert_eq!(
            response.try_recv().unwrap().unwrap(),
            crate::update::ExportPolicyCohortOutcome::Committed
        );
        // The dirty set exceeds the test-sized retained-proof bound (one),
        // so the fenced fallback probes once; all members reuse that proof.
        let committed: usize = encoders.iter().map(|encoder| encoder.probe_count()).sum();
        work.insert("transition exact probes", committed - after);
        assert_eq!(committed - after, routes);
        for rx in &mut receivers {
            let update = rx.try_recv().unwrap();
            assert_eq!(update.unicast_withdrawals().count(), 0);
            assert_eq!(update.announce.len(), routes);
            assert_eq!(
                update
                    .announce
                    .iter()
                    .map(|route| route.prefix)
                    .collect::<BTreeSet<_>>(),
                (0..routes)
                    .map(|index| Prefix::V4(prefix(1, index)))
                    .collect(),
            );
            for route in update.announce.iter() {
                let was_changed = changed
                    .iter()
                    .any(|prefix| route.prefix == Prefix::V4(*prefix));
                assert_eq!(route.local_pref(), if was_changed { 200 } else { 100 });
                assert_eq!(route.communities(), [NEW]);
            }
            assert!(rx.try_recv().is_err());
        }
    }
    eprintln!("prestage={prepare}, size={size}: {work:?}");
    work
}

#[test]
fn destination_prestage_churn_builds_only_owned_emission() {
    for size in [SMALL, LARGE] {
        let ordinary = destination_prestage_churn(size, false);
        let prepared = destination_prestage_churn(size, true);
        assert_eq!(
            prepared["staging_shared_emit"], ordinary["staging_shared_emit"],
            "a memberless destination must not build another wire payload"
        );
        assert_eq!(prepared[ENVELOPES], size);
    }
}

#[test]
fn destination_prestage_work_is_linear() {
    assert_linear(
        "destination prestage",
        &[
            "prestage begin",
            "prestage staging",
            "prestage inventory",
            "prestage probe checkpoints",
            "prestage exact probes",
            "churn checkpoints",
            "staging_shared_emit",
            "transition exact probes",
            ENVELOPES,
        ],
        |size| destination_prestage_churn(size, true),
    );
}

/// One received `FlowSpec` table replayed while RFC 4724 selection deferral
/// holds the family, beside one injected rule. Only the injected rule is
/// selected; every received rule waits for the release. Selection must not
/// scan the retained table once per replayed key.
fn deferred_flowspec_replay(size: usize) -> Work {
    const FLOWSPEC: (Afi, Safi) = (Afi::Ipv4, Safi::FlowSpec);
    let (_tx, manager) = manager();
    let mut manager = manager.with_selection_deferral(crate::SelectionDeferralConfig {
        timeout: Duration::from_mins(2),
        waiters: vec![crate::SelectionDeferralWaiterConfig {
            peer: peer_v4(Ipv4Addr::new(192, 0, 2, 1)).into(),
            families: vec![FLOWSPEC],
        }],
    });
    arm_selection_waiter(
        &mut manager,
        peer_v4(Ipv4Addr::new(192, 0, 2, 1)),
        &[FLOWSPEC],
    );
    let mut local = crate::test_support::make_flowspec_route(Ipv4Addr::UNSPECIFIED);
    local.peer = LOCAL_PEER;
    local.origin_type = crate::route::RouteOrigin::Local;
    let (reply, mut rx) = oneshot::channel();
    manager.handle_update(RibUpdate::InjectFlowSpec {
        route: local,
        reply,
    });
    rx.try_recv().unwrap().unwrap();
    let rules = (0..size * ROUTES)
        .map(|index| {
            let mut rule = crate::test_support::make_flowspec_route(Ipv4Addr::new(198, 51, 100, 1));
            rule.rule.components = vec![rustbgpd_wire::FlowSpecComponent::DestinationPrefix(
                rustbgpd_wire::FlowSpecPrefix::V4(prefix(1, index)),
            )];
            rule
        })
        .collect();
    let mut update = routes_from(external(), 0, 1, 0);
    if let RibUpdate::RoutesReceived {
        flowspec_announced, ..
    } = &mut update
    {
        *flowspec_announced = rules;
    }
    let work = checkpoints_in(|| {
        manager.handle_update(update);
        while manager.process_next_route_chunk() {}
    });
    assert!(manager.selection_deferred(FLOWSPEC));
    assert_eq!(
        manager.ribs[&external()].iter_flowspec().count(),
        size * ROUTES,
        "size {size}"
    );
    assert_eq!(
        manager
            .loc_rib
            .iter_flowspec()
            .map(|route| route.peer)
            .collect::<Vec<_>>(),
        vec![LOCAL_PEER],
        "size {size}"
    );
    work
}

#[test]
fn deferred_flowspec_replay_work_is_linear() {
    assert_linear(
        "received FlowSpec replay during selection deferral",
        &[ALL, "selection_flowspec"],
        deferred_flowspec_replay,
    );
}

/// One `FlowSpec` rule injected, duplicated by a peer, withdrawn by that
/// peer and withdrawn locally, beside `size * ROUTES` stored rules of the
/// same scope. Each step touches the one key, so selection reads that key's
/// row in each rib; it must not read the stored table.
fn flowspec_single_rule_churn(
    size: usize,
    rd: Option<rustbgpd_wire::RouteDistinguisher>,
    validation: bool,
) -> Work {
    let (_tx, mut manager) = manager();
    if validation {
        manager = manager.with_flowspec_validation(RS_AS);
    }
    let rule = |source: usize, index: usize, from: PeerId| {
        let mut rule = crate::test_support::make_flowspec_route(Ipv4Addr::UNSPECIFIED);
        rule.peer = from;
        rule.rd = rd;
        rule.rule.components = vec![rustbgpd_wire::FlowSpecComponent::DestinationPrefix(
            rustbgpd_wire::FlowSpecPrefix::V4(prefix(source, index)),
        )];
        rule
    };
    let received = |from: PeerId, announced: Vec<FlowSpecRoute>, withdrawn: Vec<_>| {
        let mut update = routes_from(from, 0, 1, 0);
        if let RibUpdate::RoutesReceived {
            flowspec_announced,
            flowspec_withdrawn,
            ..
        } = &mut update
        {
            *flowspec_announced = announced;
            *flowspec_withdrawn = withdrawn;
        }
        update
    };
    let stored = (0..size * ROUTES)
        .map(|index| rule(1, index, external()))
        .collect();
    manager.handle_update(received(external(), stored, vec![]));
    while manager.process_next_route_chunk() {}
    register_test_peer(&mut manager, member(0), 0);

    let mut local = rule(2, 0, LOCAL_PEER);
    local.origin_type = crate::route::RouteOrigin::Local;
    let key = local.selection_key();
    let work = checkpoints_in(|| {
        let (reply, mut rx) = oneshot::channel();
        manager.handle_update(RibUpdate::InjectFlowSpec {
            route: local,
            reply,
        });
        assert_eq!(
            rx.try_recv().unwrap().unwrap(),
            crate::update::InjectOutcome::Created
        );
        manager.handle_update(received(member(0), vec![rule(2, 0, member(0))], vec![]));
        while manager.process_next_route_chunk() {}
        assert_eq!(
            manager
                .flowspec_validation
                .selection_candidates(&key, &manager.ribs, &mut None, &manager.loc_rib, &|| {})
                .len(),
            2,
            "size {size}"
        );
        assert!(manager.loc_rib.get_flowspec(&key).is_some(), "size {size}");
        manager.handle_update(received(member(0), vec![], vec![key.clone()]));
        while manager.process_next_route_chunk() {}
        assert!(manager.loc_rib.get_flowspec(&key).is_some(), "size {size}");
        let (reply, mut rx) = oneshot::channel();
        manager.handle_update(RibUpdate::WithdrawFlowSpec {
            key: key.clone(),
            allow_missing: false,
            owner: String::new(),
            override_owner: false,
            reply,
        });
        assert!(rx.try_recv().unwrap().unwrap().removed);
    });
    assert!(manager.loc_rib.get_flowspec(&key).is_none(), "size {size}");
    assert_eq!(
        manager.ribs[&external()].iter_flowspec().count(),
        size * ROUTES,
        "size {size}"
    );
    work
}

/// Assert that one rule's churn passes the same checkpoints, stage for
/// stage, whatever the number of stored rules.
fn assert_flowspec_churn_ignores_stored_rules(
    rd: Option<rustbgpd_wire::RouteDistinguisher>,
    validation: bool,
) {
    let small = flowspec_single_rule_churn(SMALL, rd, validation);
    let large = flowspec_single_rule_churn(LARGE, rd, validation);
    assert!(
        small
            .get("selection_flowspec")
            .is_some_and(|&count| count > 0),
        "no selection work counted: {small:?}"
    );
    assert_eq!(
        small,
        large,
        "single-rule FlowSpec churn (rd {rd:?}, validation {validation}) read more with {} \
         stored rules than with {}",
        LARGE * ROUTES,
        SMALL * ROUTES,
    );
}

#[test]
fn flowspec_single_rule_churn_work_ignores_stored_rules() {
    assert_flowspec_churn_ignores_stored_rules(None, false);
}

/// VPN rules stay outside RFC 9117 validation, so their churn reads no
/// stored row with validation on either.
#[test]
fn vpn_flowspec_single_rule_churn_work_ignores_stored_rules() {
    let rd = rustbgpd_wire::RouteDistinguisher([0, 0, 0xfb, 0xf4, 0, 0, 0, 40]);
    assert_flowspec_churn_ignores_stored_rules(Some(rd), false);
    assert_flowspec_churn_ignores_stored_rules(Some(rd), true);
}

fn deferred_unicast_manager() -> (mpsc::Sender<RibUpdate>, RibManager) {
    let (tx, manager) = manager();
    let mut manager = manager.with_selection_deferral(crate::SelectionDeferralConfig {
        timeout: Duration::from_mins(2),
        waiters: vec![crate::SelectionDeferralWaiterConfig {
            peer: peer_v4(Ipv4Addr::new(192, 0, 2, 1)).into(),
            families: vec![(Afi::Ipv4, Safi::Unicast)],
        }],
    });
    arm_selection_waiter(
        &mut manager,
        peer_v4(Ipv4Addr::new(192, 0, 2, 1)),
        &[(Afi::Ipv4, Safi::Unicast)],
    );
    (tx, manager)
}

fn deferred_local_unicast(prefix: Ipv4Prefix) -> Route {
    let mut route = make_route(prefix, Ipv4Addr::UNSPECIFIED);
    route.peer = LOCAL_PEER;
    route.origin_type = crate::route::RouteOrigin::Local;
    route.path_id = 17;
    route.attributes = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath { segments: vec![] }),
        PathAttribute::NextHop(Ipv4Addr::UNSPECIFIED),
        PathAttribute::Communities(vec![0xFFFF_029A]),
    ]);
    route
}

fn inject_deferred_unicast(manager: &mut RibManager, route: Route) -> crate::update::InjectOutcome {
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::InjectRoute { route, reply });
    response.try_recv().unwrap().unwrap()
}

/// A received-only prefix must not start an Add-Path candidate walk for
/// every receiver during the hold. The measured local replacement keeps
/// selection and output live, so skipping all work cannot satisfy the bar.
fn deferred_unicast_received_replay(size: usize) -> Work {
    let (_tx, mut manager) = deferred_unicast_manager();
    let mut receivers = Vec::new();
    for index in 0..size {
        let peer = member(index);
        manager.handle_update(RibUpdate::SetPeerExportEncoder {
            peer,
            session_id: 1,
            encoder: ReusableExactExportEncoder::new(
                u64::try_from(index).unwrap() + 1,
                WIRE_PROFILE,
            ),
        });
        let (outbound_tx, rx) = mpsc::channel(4096);
        let mut up = test_peer_up(peer, 1, outbound_tx);
        if let RibUpdate::PeerUp {
            add_path_send_families,
            ..
        } = &mut up
        {
            *add_path_send_families = add_path_limits([(Afi::Ipv4, Safi::Unicast)], 2);
        }
        manager.handle_update(up);
        receivers.push(rx);
    }
    let mut local = deferred_local_unicast(prefix(200, 0));
    assert_eq!(
        inject_deferred_unicast(&mut manager, local.clone()),
        crate::update::InjectOutcome::Created
    );
    for receiver in &mut receivers {
        assert_eq!(drain(std::slice::from_mut(receiver)), (1, 0));
    }

    let work = checkpoints_in(|| {
        manager.handle_update(routes_from(external(), 0, 1, size * ROUTES));
        drain_route_chunks(&mut manager);
        AttrSet::edit(&mut local.attributes, |attributes| {
            attributes.push(PathAttribute::Med(17));
        });
        assert_eq!(
            inject_deferred_unicast(&mut manager, local),
            crate::update::InjectOutcome::Replaced
        );
    });

    assert!(manager.selection_deferred((Afi::Ipv4, Safi::Unicast)));
    assert_eq!(manager.ribs[&external()].len(), size * ROUTES);
    assert_eq!(manager.ribs[&LOCAL_PEER].len(), 1);
    assert_eq!(
        manager.ribs.values().map(AdjRibIn::len).sum::<usize>(),
        size * ROUTES + 1
    );
    assert_eq!(
        manager
            .ribs
            .values()
            .map(AdjRibIn::retained_stale_count)
            .sum::<u64>(),
        0
    );
    let selected: Vec<_> = manager.loc_rib.iter().collect();
    assert_eq!(selected.len(), 1);
    assert_eq!((selected[0].peer, selected[0].path_id), (LOCAL_PEER, 17));
    assert!(!selected[0].is_stale && !selected[0].status.is_llgr_stale());
    for receiver in &mut receivers {
        let mut announcements = Vec::new();
        while let Ok(update) = receiver.try_recv() {
            assert_eq!(
                update.unicast_withdrawals().copied().collect::<Vec<_>>(),
                Vec::new()
            );
            assert_eq!(update.end_of_rib, Vec::new());
            announcements.extend(update.announce.iter().cloned());
        }
        assert_eq!(
            announcements.len(),
            1,
            "one changed local announcement per receiver"
        );
        assert_eq!(
            (
                announcements[0].peer,
                announcements[0].prefix,
                announcements[0].path_id
            ),
            (LOCAL_PEER, Prefix::V4(prefix(200, 0)), 1)
        );
    }
    eprintln!("deferred unicast received replay size {size}: {work:?}");
    work
}

#[test]
fn deferred_unicast_received_replay_work_is_linear() {
    assert_linear(
        "received unicast replay during selection deferral",
        &[ALL, "selection_candidates"],
        deferred_unicast_received_replay,
    );
}

/// A gate release sends what it held to a group of `size` members:
/// `ROUTES * size` new IPv4 routes and the withdrawal of `size` routes the
/// members held before the gate armed. One member is dirty at the release;
/// the rest are clean. The release pass runs while the gate is still
/// armed, with its selection staged. With `ipv6_deferred` a second family
/// stays deferred through that pass.
fn gate_release_fanout(size: usize, ipv6_deferred: bool) -> Work {
    const V4: (Afi, Safi) = (Afi::Ipv4, Safi::Unicast);
    const V6: (Afi, Safi) = (Afi::Ipv6, Safi::Unicast);
    let waiter = peer_v4(Ipv4Addr::new(192, 0, 2, 1));
    let families: &[(Afi, Safi)] = if ipv6_deferred { &[V4, V6] } else { &[V4] };
    let (_tx, manager) = manager();
    let mut manager = manager.with_selection_deferral(crate::SelectionDeferralConfig {
        timeout: Duration::from_mins(2),
        waiters: vec![crate::SelectionDeferralWaiterConfig {
            peer: waiter.into(),
            families: families.to_vec(),
        }],
    });
    let mut receivers = members(&mut manager, size, false, None);
    manager.handle_update(routes_from(external(), 0, 2, size));
    drain_route_chunks(&mut manager);
    assert_eq!(
        drain(&mut receivers),
        (size * size, 0),
        "setup, size {size}"
    );
    arm_selection_waiter(&mut manager, waiter, families);
    let mut held = routes_from(external(), 0, 1, ROUTES * size);
    if let RibUpdate::RoutesReceived { withdrawn, .. } = &mut held {
        withdrawn.extend((0..size).map(|index| (Prefix::V4(prefix(2, index)), 0)));
    }
    manager.handle_update(held);
    drain_route_chunks(&mut manager);
    manager.mark_outbound_dirty(member(0));
    assert_eq!(drain(&mut receivers), (0, 0), "held, size {size}");

    let work = checkpoints_in(|| {
        // The waiter's End-of-RIB, as the session reports it.
        let release = manager
            .selection_deferral_end_of_rib(waiter, 77, V4)
            .expect("the last waiter releases the family");
        manager.apply_selection_deferral_transitions([release], "test");
        drain_unicast_release(&mut manager);
        manager.resync_dirty_peers_bounded();
    });

    assert!(!manager.selection_convergence_held(V4));
    assert_eq!(manager.selection_deferred(V6), ipv6_deferred);
    assert_eq!(
        drain(&mut receivers),
        (size * ROUTES * size, size * size),
        "size {size}: every member gets the held routes and withdrawals once"
    );
    eprintln!("gate release fanout size {size}, IPv6 deferred {ipv6_deferred}: {work:?}");
    work
}

/// No row of a release pass is deferred once its family is staged, so no
/// member's commit checks the pass's announcements or withdrawals against
/// a gate: for clean members that is a members x routes walk. The checks
/// are still made while another family is deferred, where a row can belong
/// to it.
#[test]
fn gate_release_checks_no_row_against_its_own_staged_gate() {
    use crate::manager::distribution::GATE_ROW_SCAN;
    let only = gate_release_fanout(LARGE, false);
    assert_eq!(only.get(GATE_ROW_SCAN), None, "{only:?}");
    let second = gate_release_fanout(LARGE, true);
    assert!(
        second.get(GATE_ROW_SCAN).copied().unwrap_or(0) >= LARGE * (ROUTES * LARGE + LARGE),
        "every member's rows are checked while IPv6 is deferred: {second:?}"
    );
}

/// Grow retained source RIBs alongside distinct local injections, keeping
/// one outbound receiver. A local lookup must not scan every retained RIB
/// for every injected prefix.
fn deferred_unicast_local_replay(size: usize) -> Work {
    let (_tx, mut manager) = deferred_unicast_manager();
    let mut receivers = members(&mut manager, 1, false, None);
    for index in 0..size {
        let source = peer_v4(Ipv4Addr::new(
            198,
            51,
            100,
            u8::try_from(index + 1).unwrap(),
        ));
        register_test_peer(&mut manager, source, 0);
        manager.handle_update(routes_from(source, 0, index, ROUTES));
        drain_route_chunks(&mut manager);
        assert_eq!(manager.ribs[&source].len(), ROUTES);
    }
    assert_eq!(drain(&mut receivers), (0, 0));
    assert_eq!(manager.loc_rib.len(), 0);

    let work = checkpoints_in(|| {
        for index in 0..size * ROUTES {
            assert_eq!(
                inject_deferred_unicast(&mut manager, deferred_local_unicast(prefix(200, index))),
                crate::update::InjectOutcome::Created
            );
        }
    });

    assert!(manager.selection_deferred((Afi::Ipv4, Safi::Unicast)));
    assert_eq!(manager.ribs[&LOCAL_PEER].len(), size * ROUTES);
    assert_eq!(
        manager.ribs.values().map(AdjRibIn::len).sum::<usize>(),
        2 * size * ROUTES
    );
    assert_eq!(
        manager
            .ribs
            .values()
            .map(AdjRibIn::retained_stale_count)
            .sum::<u64>(),
        0
    );
    assert_eq!(manager.loc_rib.len(), size * ROUTES);
    assert!(manager.loc_rib.iter().all(|route| {
        route.peer == LOCAL_PEER
            && route.path_id == 17
            && !route.is_stale
            && !route.status.is_llgr_stale()
    }));
    let mut announcements = Vec::new();
    while let Ok(update) = receivers[0].try_recv() {
        assert_eq!(
            update.unicast_withdrawals().copied().collect::<Vec<_>>(),
            Vec::new()
        );
        assert_eq!(update.end_of_rib, Vec::new());
        announcements.extend(update.announce.iter().cloned());
    }
    assert_eq!(announcements.len(), size * ROUTES);
    assert!(
        announcements
            .iter()
            .all(|route| route.peer == LOCAL_PEER && route.path_id == 0)
    );
    let actual: BTreeSet<_> = announcements
        .into_iter()
        .map(|route| route.prefix)
        .collect();
    let expected: BTreeSet<_> = (0..size * ROUTES)
        .map(|index| Prefix::V4(prefix(200, index)))
        .collect();
    assert_eq!(actual, expected);
    eprintln!("deferred unicast local replay size {size}: {work:?}");
    work
}

#[test]
fn deferred_unicast_local_replay_work_is_linear() {
    assert_linear(
        "local unicast replay during selection deferral",
        &[ALL, "selection_candidates"],
        deferred_unicast_local_replay,
    );
}

/// All paths share an NLRI. Original ordinary paths precede eligible paths,
/// so rescanning original intent per outbound rank would add quadratic work.
fn deferred_unicast_sibling_initial_replay(size: usize) -> Work {
    let count = size * ROUTES;
    let (_tx, mut manager) = deferred_unicast_manager();
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 18, 0, 0), 24);
    for index in 0..count {
        let mut route = deferred_local_unicast(prefix);
        route.path_id = u32::try_from(index).unwrap();
        AttrSet::edit(&mut route.attributes, |attrs| {
            attrs.retain(|attr| !matches!(attr, PathAttribute::Communities(_)));
        });
        assert_eq!(
            inject_deferred_unicast(&mut manager, route),
            crate::update::InjectOutcome::Created
        );
    }
    assert_eq!(manager.loc_rib.len(), 0);
    for index in count..2 * count - 1 {
        let mut route = deferred_local_unicast(prefix);
        route.path_id = u32::try_from(index).unwrap();
        assert_eq!(
            inject_deferred_unicast(&mut manager, route),
            crate::update::InjectOutcome::Created
        );
    }
    let target = member(2);
    let mut receiver = None;
    let work = checkpoints_in(|| {
        let mut route = deferred_local_unicast(prefix);
        route.path_id = u32::try_from(2 * count - 1).unwrap();
        assert_eq!(
            inject_deferred_unicast(&mut manager, route),
            crate::update::InjectOutcome::Created
        );
        let (outbound_tx, rx) = mpsc::channel(16);
        let mut up = test_peer_up(target, 1, outbound_tx);
        if let RibUpdate::PeerUp {
            add_path_send_families,
            ..
        } = &mut up
        {
            *add_path_send_families =
                add_path_limits([(Afi::Ipv4, Safi::Unicast)], u32::try_from(count).unwrap());
        }
        manager.handle_update(up);
        receiver = Some(rx);
    });
    assert!(manager.selection_deferred((Afi::Ipv4, Safi::Unicast)));
    assert_eq!(manager.ribs[&LOCAL_PEER].len(), 2 * count);
    assert_eq!(
        manager.ribs.values().map(AdjRibIn::len).sum::<usize>(),
        2 * count
    );
    assert_eq!(
        manager
            .ribs
            .values()
            .map(AdjRibIn::retained_stale_count)
            .sum::<u64>(),
        0
    );
    let selected: Vec<_> = manager.loc_rib.iter().collect();
    assert_eq!(selected.len(), 1);
    assert_eq!(selected[0].peer, LOCAL_PEER);
    assert!(selected[0].path_id >= u32::try_from(count).unwrap());
    assert!(
        selected[0]
            .communities()
            .contains(&rustbgpd_wire::COMMUNITY_BLACKHOLE)
    );
    let mut paths = BTreeSet::new();
    while let Ok(update) = receiver.as_mut().unwrap().try_recv() {
        assert_eq!(
            update.unicast_withdrawals().copied().collect::<Vec<_>>(),
            [] as [(Prefix, u32); 0]
        );
        assert_eq!(update.end_of_rib, [] as [(Afi, Safi); 0]);
        for route in update.announce.iter() {
            assert_eq!(route.prefix, Prefix::V4(prefix));
            assert_eq!(route.peer, LOCAL_PEER);
            assert!(
                route
                    .communities()
                    .contains(&rustbgpd_wire::COMMUNITY_BLACKHOLE)
            );
            assert!(paths.insert(route.path_id), "each wire path appears once");
        }
    }
    assert_eq!(paths, (1..=u32::try_from(count).unwrap()).collect());
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::QueryAdvertisedCount {
        peer: target,
        reply,
    });
    assert_eq!(response.try_recv().unwrap(), count);
    eprintln!("deferred unicast sibling initial replay size {size}: {work:?}");
    work
}

#[test]
fn deferred_unicast_sibling_initial_replay_work_is_linear() {
    assert_linear(
        "same-prefix RTBH Add-Path initial replay during selection deferral",
        &[ALL, "selection_candidates"],
        deferred_unicast_sibling_initial_replay,
    );
}

/// A late grouped member has no proof of frozen ordinary rows. Replaying
/// local RTBH must maintain its actual counts without walking the growing
/// frozen table or admitted-key proof after every single-route commit.
#[expect(
    clippy::too_many_lines,
    reason = "the dormant-to-held growth shape keeps exact wire, public count and stale-count assertions beside the measured injection loop"
)]
fn deferred_initial_admission_local_replay(size: usize) -> Work {
    let family = (Afi::Ipv4, Safi::Unicast);
    let count = size * ROUTES;
    let source = member(0);
    let observer = member(1);
    let waiter = member(2);
    let late = member(3);
    let (_tx, manager) = manager();
    let mut manager = manager.with_selection_deferral(crate::SelectionDeferralConfig {
        timeout: Duration::from_mins(2),
        waiters: vec![crate::SelectionDeferralWaiterConfig {
            peer: waiter.into(),
            families: vec![family],
        }],
    });
    let mut source_rx = join(&mut manager, 0, false, None).0;
    let mut observer_rx = join(&mut manager, 1, false, None).0;
    assert!(!manager.selection_deferred(family));
    for receiver in [&mut source_rx, &mut observer_rx] {
        let initial = receiver.try_recv().unwrap();
        assert!(initial.announce.is_empty());
        assert_eq!(initial.end_of_rib, vec![family]);
        assert!(receiver.try_recv().is_err());
    }
    manager.handle_update(routes_from(source, 1, 1, count));
    drain_route_chunks(&mut manager);
    let ordinary: BTreeSet<_> = (0..count)
        .map(|index| Prefix::V4(prefix(1, index)))
        .collect();
    let mut before = BTreeSet::new();
    while let Ok(update) = observer_rx.try_recv() {
        assert!(update.unicast_withdrawals().next().is_none() && update.end_of_rib.is_empty());
        assert_eq!(
            update.refresh_markers,
            [] as [(Afi, Safi, rustbgpd_wire::RouteRefreshSubtype); 0]
        );
        for route in update.announce.iter() {
            assert_eq!(route.peer, source);
            assert!(
                before.insert(route.prefix),
                "setup cannot duplicate a route"
            );
        }
    }
    assert_eq!(before, ordinary);
    let gid = manager.grouped_member_of(observer).unwrap();
    assert_eq!(manager.group_ribs[&gid].table.len(), count);

    manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
        peer: waiter,
        session_id: 1,
        peer_restart_state: false,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: preserved([family]),
        peer_enhanced_refresh: true,
        peer_llgr_families: vec![],
        local_llgr_stale_time: 0,
    });
    let mut waiter_rx = join(&mut manager, 2, false, None).0;
    assert!(manager.selection_deferred(family));
    let mut late_rx = join(&mut manager, 3, false, None).0;
    assert_eq!(manager.grouped_member_of(late), Some(gid));
    assert!(
        manager
            .pending_group_admitted
            .get(&late)
            .unwrap()
            .is_empty()
    );
    assert!(waiter_rx.try_recv().is_err() && late_rx.try_recv().is_err());

    let work = checkpoints_in(|| {
        for index in 0..count {
            assert_eq!(
                inject_deferred_unicast(&mut manager, deferred_local_unicast(prefix(200, index))),
                crate::update::InjectOutcome::Created
            );
        }
    });

    assert!(manager.selection_deferred(family));
    assert_eq!(manager.ribs[&source].len(), count);
    assert_eq!(manager.ribs[&LOCAL_PEER].len(), count);
    assert_eq!(
        manager.ribs.values().map(AdjRibIn::len).sum::<usize>(),
        2 * count
    );
    assert_eq!(
        manager
            .ribs
            .values()
            .map(AdjRibIn::retained_stale_count)
            .sum::<u64>(),
        0
    );
    assert_eq!(manager.loc_rib.len(), 2 * count);
    assert!(
        manager
            .loc_rib
            .iter()
            .all(|route| !route.is_stale && !route.status.is_llgr_stale())
    );
    let local: BTreeSet<_> = (0..count)
        .map(|index| Prefix::V4(prefix(200, index)))
        .collect();
    for receiver in [
        &mut source_rx,
        &mut observer_rx,
        &mut waiter_rx,
        &mut late_rx,
    ] {
        let mut actual = BTreeSet::new();
        while let Ok(update) = receiver.try_recv() {
            assert!(update.unicast_withdrawals().next().is_none() && update.end_of_rib.is_empty());
            assert_eq!(
                update.refresh_markers,
                [] as [(Afi, Safi, rustbgpd_wire::RouteRefreshSubtype); 0]
            );
            for route in update.announce.iter() {
                assert_eq!(route.peer, LOCAL_PEER);
                assert!(
                    actual.insert(route.prefix),
                    "one local announcement per receiver"
                );
            }
        }
        assert_eq!(actual, local);
    }
    let (reply, mut bmp) = oneshot::channel();
    manager.handle_update(RibUpdate::QueryBmpPeerStats { reply });
    let bmp = bmp.try_recv().unwrap();
    for (peer, expected) in [(observer, 2 * count), (late, count)] {
        let expected_prefixes: BTreeSet<_> = local
            .iter()
            .copied()
            .chain(ordinary.iter().copied().filter(|_| peer == observer))
            .collect();
        let advertised = manager.grouped_advertised_routes(peer).unwrap();
        assert_eq!(advertised.len(), expected);
        assert_eq!(
            advertised
                .iter()
                .map(|route| route.prefix)
                .collect::<BTreeSet<_>>(),
            expected_prefixes
        );
        let (reply, mut public_count) = oneshot::channel();
        manager.handle_update(RibUpdate::QueryAdvertisedCount { peer, reply });
        assert_eq!(public_count.try_recv().unwrap(), expected);
        assert_eq!(
            manager.grouped_advertised_unicast_lens(peer),
            Some([expected, 0])
        );
        assert_eq!(
            bmp.adj_rib_out_post[&peer],
            vec![(family, u64::try_from(expected).unwrap())]
        );
    }
    eprintln!("deferred initial-admission local replay size {size}: {work:?}");
    work
}

#[test]
fn deferred_initial_admission_local_replay_work_is_linear() {
    assert_linear(
        "local RTBH replay beside frozen initial-admission proofs",
        &[ALL, "selection_candidates"],
        deferred_initial_admission_local_replay,
    );
}

fn post_miss_observer(manager: &mut RibManager) -> mpsc::Receiver<OutboundRouteUpdate> {
    let peer = member(1);
    manager.handle_update(RibUpdate::SetPeerExportEncoder {
        peer,
        session_id: 1,
        encoder: ReusableExactExportEncoder::new(2, WIRE_PROFILE),
    });
    let (outbound_tx, outbound_rx) = mpsc::channel(1);
    let mut up = test_peer_up(peer, 1, outbound_tx);
    if let RibUpdate::PeerUp { peer_asn, .. } = &mut up {
        *peer_asn = 65_101;
    }
    manager.handle_update(up);
    outbound_rx
}

fn post_miss_drain(
    receivers: &mut [mpsc::Receiver<OutboundRouteUpdate>],
    wires: &mut [BTreeMap<Prefix, Route>],
) -> Vec<usize> {
    receivers
        .iter_mut()
        .zip(wires)
        .map(|(rx, wire)| {
            let mut markers = 0;
            while let Ok(update) = rx.try_recv() {
                assert_eq!(
                    update.unicast_withdrawals().copied().collect::<Vec<_>>(),
                    [] as [(Prefix, u32); 0]
                );
                assert_eq!(
                    update.refresh_markers,
                    [] as [(Afi, Safi, rustbgpd_wire::RouteRefreshSubtype); 0]
                );
                for route in update.announce.iter() {
                    assert_eq!(route.path_id, 0);
                    assert!(!route.is_stale && !route.status.is_llgr_stale());
                    wire.insert(route.prefix, route.clone());
                }
                for family in update.end_of_rib {
                    assert_eq!(family, (Afi::Ipv4, Safi::Unicast));
                    markers += 1;
                }
            }
            markers
        })
        .collect()
}

fn post_miss_advertised_counts(manager: &mut RibManager, expected: [usize; 4]) {
    let family = (Afi::Ipv4, Safi::Unicast);
    let (reply, mut bmp) = oneshot::channel();
    manager.handle_update(RibUpdate::QueryBmpPeerStats { reply });
    let bmp = bmp.try_recv().unwrap();
    for (index, count) in expected.into_iter().enumerate() {
        let peer = member(index);
        let (reply, mut public) = oneshot::channel();
        manager.handle_update(RibUpdate::QueryAdvertisedCount { peer, reply });
        assert_eq!(public.try_recv().unwrap(), count);
        assert_eq!(
            manager.grouped_advertised_unicast_lens(peer),
            Some([count, 0])
        );
        assert_eq!(
            bmp.adj_rib_out_post[&peer],
            vec![(family, u64::try_from(count).unwrap())]
        );
    }
}

/// A real writer miss must not turn subsequent held RTBH deltas into full
/// resyncs of the growing table, while frozen admitted rows remain owned.
#[expect(
    clippy::too_many_lines,
    reason = "the post-miss growth transcript keeps exact writer, retained-intent, count and release-cleanup assertions beside measured injections"
)]
fn deferred_post_miss_rtbh_replay(size: usize) -> Work {
    let family = (Afi::Ipv4, Safi::Unicast);
    let count = size * ROUTES;
    let source = member(0);
    let observer = member(1);
    let waiter = member(2);
    let (_tx, manager) = manager();
    let mut manager = manager.with_selection_deferral(crate::SelectionDeferralConfig {
        timeout: Duration::from_mins(2),
        waiters: vec![crate::SelectionDeferralWaiterConfig {
            peer: waiter.into(),
            families: vec![family],
        }],
    });
    let mut receivers = vec![
        join(&mut manager, 0, false, None).0,
        post_miss_observer(&mut manager),
        join(&mut manager, 3, false, None).0,
    ];
    let mut wires = vec![BTreeMap::new(); 3];
    assert!(!manager.selection_deferred(family));
    assert_eq!(post_miss_drain(&mut receivers, &mut wires), [1, 1, 1]);
    let ordinary: BTreeSet<_> = (0..count)
        .map(|index| Prefix::V4(prefix(1, index)))
        .collect();
    for index in 0..count {
        let IpAddr::V4(next_hop) = source.addr() else {
            unreachable!("test source is IPv4")
        };
        let mut update = test_routes_received(source, vec![make_route(prefix(1, index), next_hop)]);
        if let RibUpdate::RoutesReceived { session_id, .. } = &mut update {
            *session_id = 1;
        }
        manager.handle_update(update);
        drain_route_chunks(&mut manager);
        assert_eq!(post_miss_drain(&mut receivers, &mut wires), [0, 0, 0]);
    }
    assert!(wires[0].is_empty());
    for wire in &wires[1..] {
        assert_eq!(wire.keys().copied().collect::<BTreeSet<_>>(), ordinary);
    }
    assert!(!manager.dirty_peers.contains(&observer));
    manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
        peer: waiter,
        session_id: 1,
        peer_restart_state: false,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: preserved([family]),
        peer_enhanced_refresh: true,
        peer_llgr_families: vec![],
        local_llgr_stale_time: 0,
    });
    receivers.insert(2, join(&mut manager, 2, false, None).0);
    wires.insert(2, BTreeMap::new());
    assert!(manager.selection_deferred(family));
    assert_eq!(post_miss_drain(&mut receivers, &mut wires), [0; 4]);
    for index in [count, count + 1] {
        assert_eq!(
            inject_deferred_unicast(&mut manager, deferred_local_unicast(prefix(200, index))),
            crate::update::InjectOutcome::Created
        );
        if index == count {
            assert_eq!(manager.outbound_peers[&observer].capacity(), 0);
            assert!(!manager.dirty_peers.contains(&observer));
        }
    }
    assert!(manager.dirty_peers.contains(&observer));
    assert_eq!(post_miss_drain(&mut receivers, &mut wires), [0; 4]);
    assert!(!wires[1].contains_key(&Prefix::V4(prefix(200, count + 1))));
    manager.distribute_resync_request();
    assert_eq!(post_miss_drain(&mut receivers, &mut wires), [0; 4]);
    assert!(wires[1].contains_key(&Prefix::V4(prefix(200, count + 1))));
    assert!(manager.dirty_peers.contains(&observer));
    assert!(manager.pending_group_admitted.contains_record(observer));
    let work = checkpoints_in(|| {
        for index in 0..count {
            assert_eq!(
                inject_deferred_unicast(&mut manager, deferred_local_unicast(prefix(200, index))),
                crate::update::InjectOutcome::Created
            );
            assert_eq!(post_miss_drain(&mut receivers, &mut wires), [0; 4]);
        }
    });
    let local: BTreeSet<_> = (0..count + 2)
        .map(|index| Prefix::V4(prefix(200, index)))
        .collect();
    let all: BTreeSet<_> = ordinary.union(&local).copied().collect();
    for (index, wire) in wires.iter().enumerate() {
        assert_eq!(
            wire.keys().copied().collect::<BTreeSet<_>>(),
            if index == 0 || index == 2 {
                &local
            } else {
                &all
            }
            .clone()
        );
    }
    assert_eq!(wires[1].len(), 2 * count + 2);
    assert_eq!(manager.ribs[&source].len(), count);
    assert_eq!(manager.ribs[&LOCAL_PEER].len(), count + 2);
    assert_eq!(
        manager.ribs.values().map(AdjRibIn::len).sum::<usize>(),
        2 * count + 2
    );
    assert_eq!(manager.loc_rib.len(), 2 * count + 2);
    assert_eq!(
        manager
            .ribs
            .values()
            .map(AdjRibIn::retained_stale_count)
            .sum::<u64>(),
        0
    );
    assert!(
        manager
            .loc_rib
            .iter()
            .all(|route| !route.is_stale && !route.status.is_llgr_stale())
    );
    assert!(manager.selection_deferred(family));
    assert!(manager.dirty_peers.contains(&observer));
    let admitted = manager.pending_group_admitted.get(&observer).unwrap();
    assert_eq!(admitted.len(), all.len());
    for prefix in &all {
        assert!(admitted.contains(&crate::update::ExactExportKey::Unicast(*prefix, 0)));
    }
    post_miss_advertised_counts(
        &mut manager,
        [count + 2, 2 * count + 2, count + 2, 2 * count + 2],
    );
    manager.handle_update(RibUpdate::EndOfRib {
        peer: waiter,
        session_id: 1,
        afi: family.0,
        safi: family.1,
    });
    let mut release_markers = post_miss_drain(&mut receivers, &mut wires);
    while manager.unicast_release_runnable() {
        manager.advance_unicast_release();
        for (total, markers) in release_markers
            .iter_mut()
            .zip(post_miss_drain(&mut receivers, &mut wires))
        {
            *total += markers;
        }
    }
    manager.resync_dirty_peers_bounded();
    manager.distribute_resync_request();
    for (total, markers) in release_markers
        .iter_mut()
        .zip(post_miss_drain(&mut receivers, &mut wires))
    {
        *total += markers;
    }
    assert_eq!(release_markers, [0, 0, 1, 0]);
    assert!(!manager.selection_deferred(family));
    assert!(manager.dirty_peers.is_empty());
    for (index, wire) in wires.iter().enumerate() {
        assert!(
            !manager
                .pending_group_admitted
                .contains_record(member(index)),
            "peer {index} retains its proof after release"
        );
        assert_eq!(
            wire.keys().copied().collect::<BTreeSet<_>>(),
            if index == 0 { &local } else { &all }.clone()
        );
    }
    post_miss_advertised_counts(
        &mut manager,
        [count + 2, 2 * count + 2, 2 * count + 2, 2 * count + 2],
    );
    eprintln!("deferred post-miss RTBH replay size {size}: {work:?}");
    work
}

#[test]
fn deferred_post_miss_rtbh_replay_work_is_linear() {
    assert_linear(
        "post-miss RTBH replay beside frozen admitted routes",
        &[ALL, "selection_candidates"],
        deferred_post_miss_rtbh_replay,
    );
}

fn receive_policy_rejection(manager: &mut RibManager, index: usize, local_pref: u32) {
    let source = member(0);
    let IpAddr::V4(next_hop) = source.addr() else {
        unreachable!("test source is IPv4")
    };
    let mut update = test_routes_received(
        source,
        vec![make_route_with_lp(prefix(1, index), next_hop, local_pref)],
    );
    if let RibUpdate::RoutesReceived { session_id, .. } = &mut update {
        *session_id = 1;
    }
    manager.handle_update(update);
    drain_route_chunks(manager);
}

fn policy_rejection_events(manager: &RibManager, target: PeerId) -> usize {
    manager
        .route_event_history
        .iter()
        .filter(|event| {
            event.event_type == RouteEventType::PolicyFiltered
                && event.target_peer == Some(target.addr())
        })
        .count()
}

#[expect(
    clippy::too_many_lines,
    reason = "one actual-caller growth transcript pins retained history, event edges, wire output and withdrawal cleanup"
)]
fn incremental_policy_rejection_updates(size: usize) -> Work {
    let count = size * ROUTES;
    let source = member(0);
    let target = member(1);
    let (_tx, mut manager) = manager();
    let policy = super::export_explain::deny_local_pref_at_least(200);
    let mut receivers = vec![
        join(&mut manager, 0, false, None).0,
        join(&mut manager, 1, false, Some(policy)).0,
    ];
    for rx in &mut receivers {
        let initial = rx.try_recv().unwrap();
        assert!(initial.announce.is_empty());
        assert_eq!(initial.end_of_rib, [(Afi::Ipv4, Safi::Unicast)]);
        assert!(rx.try_recv().is_err());
    }
    let work = checkpoints_in(|| {
        for index in 0..count {
            receive_policy_rejection(&mut manager, index, 200);
            assert_eq!(drain(&mut receivers), (0, 0));
        }
    });
    let expected: HashSet<_> = (0..count)
        .map(|index| PolicyFilteredRouteKey {
            target_peer: target,
            source_peer: source,
            prefix: Prefix::V4(prefix(1, index)),
            path_id: 0,
        })
        .collect();
    assert_eq!(retained_policy_rejection_keys(&manager, target), expected);
    assert_eq!(policy_rejection_events(&manager, target), count);
    for event in manager.route_event_history.iter().filter(|event| {
        event.event_type == RouteEventType::PolicyFiltered
            && event.target_peer == Some(target.addr())
    }) {
        assert_eq!(event.peer, Some(source.addr()));
        assert_eq!(event.path_id, 0);
        assert_eq!(event.reason, "policy_denied");
        assert!(expected.iter().any(|key| key.prefix == event.prefix));
    }
    assert_eq!(manager.ribs[&source].len(), count);
    assert_eq!(
        manager.ribs.values().map(AdjRibIn::len).sum::<usize>(),
        count
    );
    assert_eq!(manager.loc_rib.len(), count);
    assert_eq!(
        manager
            .ribs
            .values()
            .map(AdjRibIn::retained_stale_count)
            .sum::<u64>(),
        0
    );
    assert!(
        manager
            .loc_rib
            .iter()
            .all(|route| !route.is_stale && !route.status.is_llgr_stale())
    );
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::QueryAdvertisedCount {
        peer: target,
        reply,
    });
    assert_eq!(response.try_recv().unwrap(), 0);

    let last = count - 1;
    receive_policy_rejection(&mut manager, last, 200);
    assert_eq!(drain(&mut receivers), (0, 0));
    assert_eq!(policy_rejection_events(&manager, target), count);
    assert_eq!(retained_policy_rejection_keys(&manager, target), expected);
    receive_policy_rejection(&mut manager, last, 100);
    assert_eq!(drain(&mut receivers), (1, 0));
    assert_eq!(policy_rejection_events(&manager, target), count);
    assert_eq!(
        retained_policy_rejection_keys(&manager, target).len(),
        count - 1
    );
    receive_policy_rejection(&mut manager, last, 200);
    assert_eq!(drain(&mut receivers), (0, 1));
    assert_eq!(policy_rejection_events(&manager, target), count + 1);
    assert_eq!(retained_policy_rejection_keys(&manager, target), expected);
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: source,
        session_id: 1,
        announced: Vec::new(),
        withdrawn: vec![(Prefix::V4(prefix(1, last)), 0)],
        flowspec_announced: Vec::new(),
        flowspec_withdrawn: Vec::new(),
        evpn_announced: Vec::new(),
        evpn_withdrawn: Vec::new(),
        validated_with: None,
    });
    drain_route_chunks(&mut manager);
    assert_eq!(drain(&mut receivers), (0, 0));
    let mut without_last = expected.clone();
    without_last.retain(|key| key.prefix != Prefix::V4(prefix(1, last)));
    assert_eq!(
        retained_policy_rejection_keys(&manager, target),
        without_last
    );
    assert_eq!(policy_rejection_events(&manager, target), count + 1);
    receive_policy_rejection(&mut manager, last, 200);
    assert_eq!(drain(&mut receivers), (0, 0));
    assert_eq!(retained_policy_rejection_keys(&manager, target), expected);
    assert_eq!(policy_rejection_events(&manager, target), count + 2);
    assert_eq!(manager.ribs[&source].len(), count);
    assert_eq!(manager.loc_rib.len(), count);
    manager.handle_update(RibUpdate::PeerDown {
        peer: target,
        session_id: 1,
    });
    assert!(manager.recorded_denials(target).is_empty());
    assert_eq!(manager.ribs[&source].len(), count);
    assert_eq!(manager.loc_rib.len(), count);
    eprintln!("incremental policy rejection size {size}: {work:?}");
    work
}

#[test]
fn incremental_policy_rejection_updates_work_is_linear() {
    assert_linear(
        "incremental policy rejection retention",
        &[ALL],
        incremental_policy_rejection_updates,
    );
}

fn withdraw_policy_rejection(manager: &mut RibManager, index: usize) {
    register_test_peer(manager, member(0), 1);
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: member(0),
        session_id: 1,
        announced: Vec::new(),
        withdrawn: vec![(Prefix::V4(prefix(1, index)), 0)],
        flowspec_announced: Vec::new(),
        flowspec_withdrawn: Vec::new(),
        evpn_announced: Vec::new(),
        evpn_withdrawn: Vec::new(),
        validated_with: None,
    });
    drain_route_chunks(manager);
}

/// A deny-all-above-LP-200 target holding one permitted route (index 1)
/// and one denied route (index 0), with the target's channel then filled.
fn rejection_history_with_full_target(
    ungrouped: bool,
) -> (RibManager, Vec<mpsc::Receiver<OutboundRouteUpdate>>) {
    let target = member(1);
    let (_tx, mut manager) = manager();
    manager.test_force_ungrouped = ungrouped;
    let policy = super::export_explain::deny_local_pref_at_least(200);
    let mut receivers = vec![
        join(&mut manager, 0, false, None).0,
        join(&mut manager, 1, false, Some(policy)).0,
    ];
    assert_eq!(manager.grouped_member_of(target).is_none(), ungrouped);
    receive_policy_rejection(&mut manager, 1, 100);
    receive_policy_rejection(&mut manager, 0, 200);
    drain(&mut receivers);
    assert_eq!(policy_rejection_events(&manager, target), 1);
    assert_eq!(retained_policy_rejection_keys(&manager, target).len(), 1);
    let sender = manager.outbound_peers[&target].clone();
    while sender.try_send(OutboundRouteUpdate::default()).is_ok() {}
    (manager, receivers)
}

/// The dirty resync after the channel drains must retire the withdrawn
/// denial's history, so its next denial is a new `PolicyFiltered` event.
fn resync_retires_stale_rejection_history(
    mut manager: RibManager,
    mut receivers: Vec<mpsc::Receiver<OutboundRouteUpdate>>,
) {
    let target = member(1);
    assert!(manager.dirty_peers.contains(&target));
    drain(&mut receivers);
    manager.distribute_resync_request();
    assert!(!manager.dirty_peers.contains(&target), "resync committed");
    assert!(
        retained_policy_rejection_keys(&manager, target).is_empty(),
        "the dirty resync must retire the withdrawn route's denial"
    );
    receive_policy_rejection(&mut manager, 0, 200);
    assert_eq!(retained_policy_rejection_keys(&manager, target).len(), 1);
    assert_eq!(
        policy_rejection_events(&manager, target),
        2,
        "a denial after the withdrawal is a new PolicyFiltered event"
    );
}

/// The denied route is withdrawn while the dirty target's resync waits on
/// its full channel.
fn deferred_withdraw_rejection_history(ungrouped: bool) {
    let (mut manager, receivers) = rejection_history_with_full_target(ungrouped);
    manager.mark_outbound_dirty(member(1));
    withdraw_policy_rejection(&mut manager, 0);
    assert_eq!(manager.loc_rib.len(), 1);
    // The denial leaves a group's table at once.
    assert_eq!(
        retained_policy_rejection_keys(&manager, member(1)).len(),
        usize::from(ungrouped)
    );
    resync_retires_stale_rejection_history(manager, receivers);
}

#[test]
fn deferred_withdraw_rejection_history_grouped() {
    deferred_withdraw_rejection_history(false);
}

#[test]
fn deferred_withdraw_rejection_history_ungrouped() {
    deferred_withdraw_rejection_history(true);
}

/// One UPDATE withdraws the denied route and announces a permitted one; the
/// full target misses the update, so the pass's history refresh never
/// commits. Dirty recovery must retire the denial afterward.
fn failed_send_rejection_history(ungrouped: bool) {
    let (mut manager, receivers) = rejection_history_with_full_target(ungrouped);
    let source = member(0);
    let IpAddr::V4(next_hop) = source.addr() else {
        unreachable!("test source is IPv4")
    };
    let mut update = test_routes_received(
        source,
        vec![make_route_with_lp(prefix(1, 2), next_hop, 100)],
    );
    if let RibUpdate::RoutesReceived {
        session_id,
        withdrawn,
        ..
    } = &mut update
    {
        *session_id = 1;
        withdrawn.push((Prefix::V4(prefix(1, 0)), 0));
    }
    manager.handle_update(update);
    drain_route_chunks(&mut manager);
    // The private gate can record owed keys before attempting a send;
    // exercise dirty recovery's rejection-history retirement explicitly.
    manager.mark_outbound_dirty(member(1));
    assert_eq!(manager.loc_rib.len(), 2);
    assert_eq!(
        retained_policy_rejection_keys(&manager, member(1)).len(),
        usize::from(ungrouped)
    );
    resync_retires_stale_rejection_history(manager, receivers);
}

#[test]
fn failed_send_rejection_history_grouped() {
    failed_send_rejection_history(false);
}

#[test]
fn failed_send_rejection_history_ungrouped() {
    failed_send_rejection_history(true);
}

/// One clean single-prefix pass to [`SMALL`] members without export
/// policies has no replay or rejection-inventory work: it creates no
/// readiness owner, and a readiness query queued across it is answered at
/// the actor-loop seam.
fn clean_pass_owns_no_readiness(ungrouped: bool) {
    let (_tx, mut manager) = manager();
    manager.test_force_ungrouped = ungrouped;
    let mut receivers = members(&mut manager, SMALL, false, None);
    assert_eq!(manager.grouped_member_of(member(0)).is_none(), ungrouped);
    manager.handle_update(routes_from(external(), 0, 1, 1));
    drain_route_chunks(&mut manager);
    assert_eq!(drain(&mut receivers), (SMALL, 0));
    let (tx, rx) = mpsc::channel(1);
    manager.readiness_rx = Some(rx);
    let (reply, mut response) = oneshot::channel();
    tx.try_send(crate::update::RibReadinessQuery::LocRibCount {
        reply,
        enqueued: std::time::Instant::now(),
    })
    .unwrap();
    manager.replacement_readiness_receipts.clear();
    let (handoffs, _) = crate::manager::executor_handoffs();
    manager.handle_update(routes_from(external(), 0, 2, 1));
    drain_route_chunks(&mut manager);
    assert_eq!(drain(&mut receivers), (SMALL, 0));
    assert_eq!(
        manager.replacement_readiness_receipts.len(),
        0,
        "{:?}",
        manager.replacement_readiness_receipts
    );
    assert_eq!(
        crate::manager::executor_handoffs().0,
        handoffs,
        "clean fanout stays on the synchronous fast path"
    );
    assert_eq!(response.try_recv().unwrap(), Ok(2));
    let seams = histogram_sample_counts_by_label(
        &manager.metrics,
        "bgp_rib_readiness_query_wait_seconds",
        "seam",
    );
    assert_eq!(seams["actor_loop"], 1, "{seams:?}");
    assert_eq!(seams["policy_transition_fence"], 0, "{seams:?}");
}

/// Every owned readiness episode of a distribution pass, a clean member's
/// rejection-inventory transaction or a replay pass's preparation, member
/// and retirement, runs inside an executor handoff, so a one-worker runtime
/// keeps other tasks moving.
fn owned_distribution_runs_under_handoff(ungrouped: bool) {
    let target = member(1);
    let (_tx, mut manager) = manager();
    manager.test_force_ungrouped = ungrouped;
    let policy = super::export_explain::deny_local_pref_at_least(200);
    let mut receivers = vec![
        join(&mut manager, 0, false, None).0,
        join(&mut manager, 1, false, Some(policy)).0,
    ];
    assert_eq!(manager.grouped_member_of(target).is_none(), ungrouped);
    drain(&mut receivers);
    let observed = Arc::new(std::sync::Mutex::new(Vec::new()));
    manager.replacement_readiness_test_hook = Some(Arc::new({
        let observed = Arc::clone(&observed);
        move |stage| {
            let open = crate::manager::executor_handoffs().1;
            observed.lock().unwrap().push((stage, open > 0));
        }
    }));
    let owned = |manager: &mut RibManager, pass: &str, work: &dyn Fn(&mut RibManager)| {
        manager.replacement_readiness_receipts.clear();
        work(manager);
        let observed = std::mem::take(&mut *observed.lock().unwrap());
        let owners = manager.replacement_readiness_receipts.len();
        assert!(owners > 0, "{pass}: no owned episode");
        assert_eq!(
            observed
                .iter()
                .filter(|(stage, _)| *stage == "terminal_cleanup")
                .count(),
            owners,
            "{pass}: {observed:?}"
        );
        assert!(
            observed.iter().all(|(_, handed_off)| *handed_off),
            "{pass}: owned checkpoint outside an executor handoff: {observed:?}"
        );
        owners
    };
    owned(&mut manager, "clean rejection", &|manager| {
        receive_policy_rejection(manager, 0, 200);
    });
    assert_eq!(policy_rejection_events(&manager, target), 1);
    let owners = owned(&mut manager, "replay", &|manager| {
        manager.mark_outbound_dirty(target);
        manager.distribute_resync_request();
    });
    // Preparation, the dirty member and retirement, after a grouped
    // member's own dirty-marking capture.
    assert_eq!(owners, 3 + usize::from(!ungrouped));
    assert!(!manager.dirty_peers.contains(&target));
    manager.replacement_readiness_test_hook = None;
}

#[test]
fn owned_grouped_distribution_runs_under_handoff() {
    owned_distribution_runs_under_handoff(false);
}

#[test]
fn owned_ungrouped_distribution_runs_under_handoff() {
    owned_distribution_runs_under_handoff(true);
}

#[test]
fn clean_grouped_pass_owns_no_readiness() {
    clean_pass_owns_no_readiness(false);
}

#[test]
fn clean_ungrouped_pass_owns_no_readiness() {
    clean_pass_owns_no_readiness(true);
}

/// A prefix with one retained denial keeps it inline; only two or more
/// allocate a set.
#[test]
fn single_denial_history_bucket_is_inline() {
    use std::mem::size_of;
    let key = |source| PolicyFilteredRouteKey {
        target_peer: member(1),
        source_peer: member(source),
        prefix: Prefix::V4(prefix(1, 0)),
        path_id: 0,
    };
    let (_tx, mut manager) = manager();
    manager.update_policy_filtered_routes_for_prefixes(
        member(1),
        &HashSet::from([Prefix::V4(prefix(1, 0))]),
        &HashSet::from([key(0)]),
    );
    let history = manager.recorded_denials(member(1));
    assert!(matches!(
        history[&Prefix::V4(prefix(1, 0))],
        PolicyFilteredBucket::One(retained) if retained == key(0)
    ));
    manager.update_policy_filtered_routes_for_prefixes(
        member(1),
        &HashSet::from([Prefix::V4(prefix(1, 0))]),
        &HashSet::from([key(0), key(2)]),
    );
    let history = manager.recorded_denials(member(1));
    let PolicyFilteredBucket::Many(keys) = &history[&Prefix::V4(prefix(1, 0))] else {
        panic!("two denials share a set");
    };
    assert_eq!(keys, &HashSet::from([key(0), key(2)]));
    // Back to one denial: the set's allocation is released.
    manager.update_policy_filtered_routes_for_prefixes(
        member(1),
        &HashSet::from([Prefix::V4(prefix(1, 0))]),
        &HashSet::from([key(2)]),
    );
    let history = manager.recorded_denials(member(1));
    assert!(matches!(
        history[&Prefix::V4(prefix(1, 0))],
        PolicyFilteredBucket::One(retained) if retained == key(2)
    ));
    // One retained slot: the map entry plus, before, a set allocated for a
    // single key (hashbrown: 4 buckets of keys plus 4 + 16 control bytes).
    let inline = size_of::<(Prefix, PolicyFilteredBucket)>();
    let set = size_of::<(Prefix, HashSet<PolicyFilteredRouteKey>)>()
        + 4 * size_of::<PolicyFilteredRouteKey>()
        + 4
        + 16;
    eprintln!("single-denial history slot: {set} B before, {inline} B inline");
    assert!(inline <= size_of::<(Prefix, HashSet<PolicyFilteredRouteKey>)>());
}

fn late_private_up(peer: PeerId, outbound_tx: mpsc::Sender<OutboundRouteUpdate>) -> RibUpdate {
    let mut up = test_peer_up(peer, 1, outbound_tx);
    if let RibUpdate::PeerUp {
        per_client_best,
        add_path_send_families,
        ..
    } = &mut up
    {
        *per_client_best = true;
        *add_path_send_families = add_path_limits([(Afi::Ipv4, Safi::Unicast)], 2);
    }
    up
}

#[expect(
    clippy::too_many_lines,
    reason = "one actual-caller shape measures private capture and replay with exact wire, public-count and release assertions"
)]
fn late_private_arm(size: usize) -> Work {
    let count = size * ROUTES;
    let family = (Afi::Ipv4, Safi::Unicast);
    let source = member(4);
    let waiter = member(5);
    let (_tx, mut manager) = manager();
    manager = manager.with_selection_deferral(SelectionDeferralConfig {
        timeout: Duration::from_secs(60),
        waiters: vec![SelectionDeferralWaiterConfig {
            peer: waiter.into(),
            families: vec![family],
        }],
    });
    let mut source_rx = join(&mut manager, 4, false, None).0;
    let mut receivers = Vec::new();
    let mut senders = Vec::new();
    for index in 0..4 {
        manager.handle_update(RibUpdate::SetPeerExportEncoder {
            peer: member(index),
            session_id: 1,
            encoder: ReusableExactExportEncoder::new(
                u64::try_from(index).unwrap() + 10,
                WIRE_PROFILE,
            ),
        });
        let (tx, mut rx) = mpsc::channel(4096);
        manager.handle_update(late_private_up(member(index), tx.clone()));
        assert_eq!(rx.try_recv().unwrap().end_of_rib, [family]);
        senders.push(tx);
        receivers.push(rx);
    }
    let host = prefix(200, 0);
    let mut local = deferred_local_unicast(host);
    local.path_id = 17;
    inject_deferred_unicast(&mut manager, local);
    let mut received = (0..count)
        .map(|index| {
            make_route(
                prefix(1, index),
                match source.addr() {
                    IpAddr::V4(address) => address,
                    IpAddr::V6(_) => unreachable!(),
                },
            )
        })
        .collect::<Vec<_>>();
    let mut sibling = make_route_with_lp(
        host,
        match source.addr() {
            IpAddr::V4(address) => address,
            IpAddr::V6(_) => unreachable!(),
        },
        10,
    );
    sibling.path_id = 11;
    received.push(sibling);
    let mut update = test_routes_received(source, received);
    if let RibUpdate::RoutesReceived { session_id, .. } = &mut update {
        *session_id = 1;
    }
    manager.handle_update(update);
    drain_route_chunks(&mut manager);
    let mut wires = vec![BTreeMap::new(); 4];
    let apply = |receivers: &mut Vec<mpsc::Receiver<OutboundRouteUpdate>>,
                 wires: &mut Vec<BTreeMap<(Prefix, u32), Route>>,
                 allow_marker: bool| {
        for (rx, wire) in receivers.iter_mut().zip(wires) {
            while let Ok(update) = rx.try_recv() {
                assert!(allow_marker || update.end_of_rib.is_empty());
                assert!(update.end_of_rib.iter().all(|marker| *marker == family));
                for key in update.unicast_withdrawals().copied().collect::<Vec<_>>() {
                    assert!(wire.remove(&key).is_some());
                }
                for route in update.announce.iter() {
                    assert!(!route.is_stale && !route.status.is_llgr_stale());
                    wire.insert((route.prefix, route.path_id), route.clone());
                }
            }
        }
    };
    apply(&mut receivers, &mut wires, false);
    assert!(wires.iter().all(|wire| wire.len() == count + 2));
    while source_rx.try_recv().is_ok() {}
    let mut waiter_rx = None;
    let work = checkpoints_in(|| {
        manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
            peer: waiter,
            session_id: 1,
            peer_restart_state: false,
            peer_gr_helper: true,
            peer_restart_time: 120,
            peer_gr_families: preserved([family]),
            peer_enhanced_refresh: true,
            peer_llgr_families: vec![],
            local_llgr_stale_time: 0,
        });
        waiter_rx = Some(join(&mut manager, 5, false, None).0);
    });
    assert!(manager.selection_deferred(family));
    apply(&mut receivers, &mut wires, false);
    let (reply, mut bmp) = oneshot::channel();
    manager.handle_update(RibUpdate::QueryBmpPeerStats { reply });
    let bmp = bmp.try_recv().unwrap();
    for (index, wire) in wires.iter().enumerate() {
        let peer = member(index);
        assert_eq!(wire.len(), count + 2);
        let (reply, mut public) = oneshot::channel();
        manager.handle_update(RibUpdate::QueryAdvertisedCount { peer, reply });
        assert_eq!(public.try_recv().unwrap(), wire.len());
        assert_eq!(
            bmp.adj_rib_out_post[&peer]
                .iter()
                .find(|(f, _)| *f == family)
                .unwrap()
                .1,
            u64::try_from(wire.len()).unwrap()
        );
        assert!(manager.pending_group_admitted.get(&peer).is_some());
    }
    manager.handle_update(RibUpdate::EndOfRib {
        peer: waiter,
        session_id: 1,
        afi: family.0,
        safi: family.1,
    });
    drain_unicast_release(&mut manager);
    manager.resync_dirty_peers_bounded();
    apply(&mut receivers, &mut wires, true);
    manager.distribute_resync_request();
    apply(&mut receivers, &mut wires, true);
    for (index, wire) in wires.iter().enumerate() {
        assert_eq!(wire.len(), count + 2);
        assert!(
            !manager
                .pending_group_admitted
                .contains_record(member(index))
        );
        assert!(!manager.dirty_peers.contains(&member(index)));
    }
    drop((waiter_rx, senders));
    eprintln!("private late-GR capture N={count}: {work:?}");
    work
}

#[test]
fn private_late_gr_capture_work_is_linear() {
    assert_linear("private late-GR capture", &[ALL, ""], late_private_arm);
}

/// Demoting every local RTBH path of one Add-Path prefix in one pass, ranks
/// unchanged, reclaims each path's own key from the departing pool in
/// ascending order. Each reclaim must cost a constant number of steps, not
/// a shift of the pool behind it. The count pins the departing pool's
/// checkpointed skip loop; a removal-based reclaim shifts the pool with an
/// unchecked `Vec::remove`, so this test sees that cost only when the shift
/// is counted (as its red proof did).
fn add_path_rtbh_demotion(size: usize) -> Work {
    let count = size * ROUTES;
    let (_tx, mut manager) = manager();
    let target = member(3);
    let (outbound_tx, mut receiver) = mpsc::channel(16);
    let mut up = test_peer_up(target, 1, outbound_tx);
    if let RibUpdate::PeerUp {
        add_path_send_families,
        ..
    } = &mut up
    {
        *add_path_send_families = add_path_limits([(Afi::Ipv4, Safi::Unicast)], u32::MAX);
    }
    manager.handle_update(up);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 18, 0, 0), 24);
    let route = |index: usize, blackhole: bool| {
        let mut route = deferred_local_unicast(prefix);
        route.path_id = u32::try_from(index).unwrap();
        AttrSet::edit(&mut route.attributes, |attrs| {
            attrs.retain(|attr| !matches!(attr, PathAttribute::Communities(_)));
            if blackhole {
                attrs.push(PathAttribute::Communities(vec![
                    rustbgpd_wire::COMMUNITY_BLACKHOLE,
                ]));
            }
            attrs.push(PathAttribute::LocalPref(
                1000 - u32::try_from(index).unwrap(),
            ));
        });
        route
    };
    let mut wire = BTreeMap::new();
    let apply = |receiver: &mut mpsc::Receiver<OutboundRouteUpdate>,
                 wire: &mut BTreeMap<u32, bool>| {
        let mut withdrawn = 0;
        while let Ok(update) = receiver.try_recv() {
            withdrawn += update.unicast_withdrawals().count();
            for key in update.unicast_withdrawals() {
                wire.remove(&key.1);
            }
            for route in update.announce.iter() {
                wire.insert(
                    route.path_id,
                    route
                        .communities()
                        .contains(&rustbgpd_wire::COMMUNITY_BLACKHOLE),
                );
            }
        }
        withdrawn
    };
    for index in 0..count {
        inject_deferred_unicast(&mut manager, route(index, true));
        apply(&mut receiver, &mut wire);
    }
    let keys: Vec<u32> = (1..=u32::try_from(count).unwrap()).collect();
    assert_eq!(wire.keys().copied().collect::<Vec<_>>(), keys);
    assert!(wire.values().all(|&blackhole| blackhole));
    // A full writer owes every demotion until the resync timer retries it.
    let writer = manager.outbound_peers[&target].clone();
    let occupied: Vec<_> = std::iter::from_fn(|| writer.clone().try_reserve_owned().ok()).collect();
    for index in 0..count {
        inject_deferred_unicast(&mut manager, route(index, false));
    }
    drop(occupied);
    let work = checkpoints_in(|| {
        manager.resync_dirty_peers_bounded();
    });
    let withdrawn = apply(&mut receiver, &mut wire);
    assert_eq!(withdrawn, 0, "every demoted path keeps its own key");
    assert_eq!(wire.keys().copied().collect::<Vec<_>>(), keys);
    assert!(wire.values().all(|&blackhole| !blackhole));
    eprintln!("add-path rtbh demotion size {size}: {work:?}");
    work
}

#[test]
fn add_path_rtbh_demotion_work_is_linear() {
    assert_linear(
        "Add-Path RTBH demotion reclaiming own keys in one pass",
        &[ALL],
        add_path_rtbh_demotion,
    );
}

/// A held dirty resync promotes `count` ordinary local paths to RTBH while
/// `count` RTBH paths leave and `count` received rows with higher keys stay
/// frozen. Each promoted path takes a departing RTBH key in place and its
/// own ordinary row joins the frozen keys below the received ones. That
/// join must not shift the frozen keys above it: in a sorted vector it
/// moved every received key, an unchecked shift that the red proof counted
/// as one checkpoint per moved key.
#[expect(
    clippy::too_many_lines,
    reason = "one held transcript pins the wire before and after the measured pass"
)]
fn held_bulk_promotion(size: usize) -> Work {
    let count = size * ROUTES;
    let (_tx, manager) = manager();
    let waiter = peer_v4(Ipv4Addr::new(192, 0, 2, 1));
    let mut manager = manager.with_selection_deferral(crate::SelectionDeferralConfig {
        timeout: Duration::from_mins(2),
        waiters: vec![crate::SelectionDeferralWaiterConfig {
            peer: waiter.into(),
            families: vec![(Afi::Ipv4, Safi::Unicast)],
        }],
    });
    let target = member(3);
    let (outbound_tx, mut receiver) = mpsc::channel(16);
    let mut up = test_peer_up(target, 1, outbound_tx);
    if let RibUpdate::PeerUp {
        add_path_send_families,
        ..
    } = &mut up
    {
        *add_path_send_families = add_path_limits([(Afi::Ipv4, Safi::Unicast)], u32::MAX);
    }
    manager.handle_update(up);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 18, 0, 0), 24);
    let local = |path_id: usize, local_pref: usize, blackhole: bool| {
        let mut route = deferred_local_unicast(prefix);
        route.path_id = u32::try_from(path_id).unwrap();
        AttrSet::edit(&mut route.attributes, |attrs| {
            attrs.retain(|attr| !matches!(attr, PathAttribute::Communities(_)));
            if blackhole {
                attrs.push(PathAttribute::Communities(vec![
                    rustbgpd_wire::COMMUNITY_BLACKHOLE,
                ]));
            }
            attrs.push(PathAttribute::LocalPref(u32::try_from(local_pref).unwrap()));
        });
        route
    };
    let apply = |receiver: &mut mpsc::Receiver<OutboundRouteUpdate>,
                 wire: &mut BTreeMap<u32, bool>| {
        let mut withdrawn = 0;
        while let Ok(update) = receiver.try_recv() {
            withdrawn += update.unicast_withdrawals().count();
            for key in update.unicast_withdrawals() {
                wire.remove(&key.1);
            }
            for route in update.announce.iter() {
                wire.insert(
                    route.path_id,
                    route
                        .communities()
                        .contains(&rustbgpd_wire::COMMUNITY_BLACKHOLE),
                );
            }
        }
        withdrawn
    };
    let mut wire = BTreeMap::new();
    // Keys 1..=count: ordinary local paths; then RTBH local paths; then
    // received paths.
    for index in 0..count {
        inject_deferred_unicast(&mut manager, local(index, 10_000 - index, false));
        apply(&mut receiver, &mut wire);
    }
    for index in 0..count {
        inject_deferred_unicast(&mut manager, local(count + index, 5_000 - index, true));
        apply(&mut receiver, &mut wire);
    }
    for index in 0..count {
        let mut route = make_route(prefix, Ipv4Addr::new(198, 51, 100, 1));
        route.path_id = u32::try_from(index).unwrap();
        manager.handle_update(test_routes_received(external(), vec![route]));
        drain_route_chunks(&mut manager);
        apply(&mut receiver, &mut wire);
    }
    let all: Vec<u32> = (1..=u32::try_from(3 * count).unwrap()).collect();
    assert_eq!(wire.keys().copied().collect::<Vec<_>>(), all);
    arm_selection_waiter(&mut manager, waiter, &[(Afi::Ipv4, Safi::Unicast)]);
    assert!(manager.selection_deferred((Afi::Ipv4, Safi::Unicast)));
    apply(&mut receiver, &mut wire);
    assert_eq!(
        wire.keys().copied().collect::<Vec<_>>(),
        all,
        "the hold keeps every key"
    );
    // A full writer holds every change for one dirty resync.
    let writer = manager.outbound_peers[&target].clone();
    let occupied: Vec<_> = std::iter::from_fn(|| writer.clone().try_reserve_owned().ok()).collect();
    for index in 0..count {
        let (reply, mut result) = oneshot::channel();
        manager.handle_update(RibUpdate::WithdrawInjected {
            prefix: Prefix::V4(prefix),
            path_id: u32::try_from(count + index).unwrap(),
            allow_missing: false,
            owner: String::new(),
            override_owner: false,
            reply,
        });
        assert!(result.try_recv().unwrap().unwrap().removed);
        inject_deferred_unicast(&mut manager, local(index, 10_000 - index, true));
    }
    drop(occupied);
    let work = checkpoints_in(|| {
        manager.distribute_scoped_resync([target], HashMap::new(), false);
    });
    let withdrawn = apply(&mut receiver, &mut wire);
    assert_eq!(
        withdrawn, 0,
        "each promoted path replaces a departing RTBH key"
    );
    assert_eq!(wire.keys().copied().collect::<Vec<_>>(), all);
    let blackholed: Vec<u32> = wire
        .iter()
        .filter(|&(_, &blackhole)| blackhole)
        .map(|(&key, _)| key)
        .collect();
    let departing: Vec<u32> =
        (u32::try_from(count).unwrap() + 1..=u32::try_from(2 * count).unwrap()).collect();
    assert_eq!(
        blackholed, departing,
        "promoted paths hold the departing keys"
    );
    eprintln!("held bulk promotion size {size}: {work:?}");
    work
}

#[test]
fn held_bulk_promotion_work_is_linear() {
    assert_linear(
        "held Add-Path promotion freezing own rows below received ones",
        &[ALL],
        held_bulk_promotion,
    );
}

/// A pass copies its withdrawals into a group's tombstones once, while the
/// member whose deferral copied them stays dirty. A member whose session
/// closed its receiver mid-pass is dropped from the group's dirty set, so a
/// later inline resync in the same pass can retire the tombstones. The next
/// deferred member without a proof must copy them again, or its resync
/// never withdraws the key.
#[test]
fn a_deferral_after_the_tombstones_retire_copies_the_withdrawals_again() {
    use crate::manager::update_groups::{GroupDelta, GroupStageOutput};
    let (_tx, mut manager) = manager();
    let mut receivers = members(&mut manager, 3, false, None);
    manager.handle_update(routes_from(external(), 0, 1, 4));
    drain_route_chunks(&mut manager);
    let _ = drain(&mut receivers);
    let (a, c, b) = (member(0), member(1), member(2));
    let gid = manager.grouped_member_of(a).unwrap();
    assert_eq!(manager.grouped_member_of(b), Some(gid));
    assert_eq!(manager.grouped_member_of(c), Some(gid));
    let key = (Prefix::V4(prefix(1, 0)), 0);
    let mut stage = GroupStageOutput::default();
    stage.deltas.push(GroupDelta {
        local_source: None,
        prefix: key.0,
        path_id: 0,
        new: None,
        old_source: Some(external()),
        prior_source_attrs: None,
        prior: None,
        policy_label: None,
        source_attrs: None,
        lane: None,
    });
    let stages = HashMap::from([(gid, stage)]);
    let mut deferred = HashMap::new();
    // A's session closed its receiver mid-pass.
    drop(receivers.remove(0));
    assert!(manager.outbound_channel_gone(a));
    manager.defer_unsent_outbound_pass(a, Some(gid), &stages, &mut deferred);
    assert!(!manager.group_ribs[&gid].dirty_members.contains(&a));
    assert!(manager.group_ribs[&gid].tombstones.contains(&key));
    // C's inline resync settles with no dirty member left.
    manager.clear_grouped_member_synced(c);
    assert!(manager.group_ribs[&gid].tombstones.is_empty(), "retired");
    // B, clean with no proof, then misses the pass's send.
    assert!(!manager.pending_group_admitted.contains_key(&b));
    manager.defer_unsent_outbound_pass(b, Some(gid), &stages, &mut deferred);
    assert!(manager.group_ribs[&gid].dirty_members.contains(&b));
    assert!(
        manager.group_ribs[&gid].tombstones.contains(&key),
        "B is dirty without a proof and its tombstone for the pass's withdrawal is gone"
    );
}

mod clean_transition_wire_order;
mod cohort_capture;
mod cold_cohort_ownership;
mod dataset_handle_reload;
mod held_activation;
mod idle_pass_capture;
mod reload_hold_resync;
mod restore_cohort_count;
mod retained_residue;
mod rs_control_reload;
