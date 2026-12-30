use super::commit_source_retirement::{commit_fenced, drain_retirement};
use super::*;

mod borrowed_slot;

const ROWS: u32 = 2_050;

fn seed_cancelled_walk(
    manager: &mut RibManager,
    receivers: &mut [mpsc::Receiver<OutboundRouteUpdate>],
) {
    for first in (0..ROWS).step_by(256) {
        let routes = (first..(first + 256).min(ROWS))
            .map(|i| make_route_with_lp(overlap_prefix(i), OVERLAP_SOURCE, i + 100))
            .collect();
        churn_fixture_source(manager, routes, vec![]);
        for rx in &mut *receivers {
            while rx.try_recv().map(delivered).is_ok() {}
        }
    }
}

async fn check_founder_after_cleanup(
    founder: &mut mpsc::Receiver<OutboundRouteUpdate>,
    marker: Ipv4Prefix,
) {
    let mut observed = BTreeMap::new();
    loop {
        let update = fixture_update(founder.recv()).await;
        for r in update.announce.iter() {
            assert_ne!(update.announce_source_exclusion, Some(r.peer));
            assert_eq!(r.peer, peer_v4(OVERLAP_SOURCE));
            assert_eq!(r.communities(), [] as [u32; 0]);
            assert!(observed.insert(r.prefix, r.local_pref()).is_none());
        }
        if !update.end_of_rib.is_empty() {
            assert_eq!(update.end_of_rib, ipv4_sendable());
            break;
        }
    }
    assert_eq!(observed.remove(&Prefix::V4(marker)), Some(180));
    assert_eq!(observed.len(), ROWS as usize);
    for i in 0..ROWS {
        assert_eq!(observed[&Prefix::V4(overlap_prefix(i))], i + 100);
    }
}

#[tokio::test]
async fn abandoned_optional_walk_retires_while_updates_and_a_cold_join_progress() {
    use std::future::Future;
    use std::task::{Context, Waker};

    for phase in ["stage", "memo", "inventory", "probe"] {
        let (mut manager, peers, mut receivers) = direct_clean_transition_manager(2, 0, None);
        manager.outbound_row_credit_override = None;
        seed_cancelled_walk(&mut manager, &mut receivers);
        let source = manager.grouped_member_of(peers[0]).unwrap();
        let policy = rpol_community_chain(0xFDE8_0001);
        let retained = Arc::downgrade(policy.policies[0].rpol.as_ref().unwrap());
        let (reply, response) = oneshot::channel();
        manager.begin_destination_prestage(peers[0], Some(&policy), reply);
        let gid = manager
            .pending_destination_prestage
            .as_ref()
            .unwrap()
            .destination;
        loop {
            manager.advance_destination_prestage();
            let walk = manager.pending_destination_prestage.as_ref().unwrap();
            let inventory = manager.prestaged_inventory.as_ref();
            if match phase {
                "stage" => manager.group_ribs[&gid].table.len() >= 1_100,
                "memo" => walk
                    .discovered_memo()
                    .is_some_and(|(sources, _)| (1..ROWS as usize).contains(&sources)),
                "inventory" => inventory.is_some_and(|state| state.announce.len() >= 1_100),
                _ => inventory.is_some_and(|state| state.probe.is_some()),
            } {
                break;
            }
        }
        manager.first_group_build_min_routes = 1;
        let mut founder = join_overlap_founder(&mut manager, 1);
        assert!(manager.first_group_build.is_none());
        drop(response);
        if phase == "inventory" {
            // A discard arriving before the next cancellation poll uses the same owner.
            manager.handle_update(RibUpdate::DiscardPreparedExportPolicyDestination {
                prepared_batch: None,
                peer: peers[0],
                export_policy: Some(policy.clone()),
            });
        } else {
            manager.advance_destination_prestage();
        }
        drop(policy);
        assert!(manager.pending_destination_prestage.is_none());
        assert!(manager.prepared_destination.is_none());
        assert!(manager.prestaged_inventory.is_none());
        assert!(manager.group_ribs[&source].inventory_log.is_none());
        assert!(!manager.group_ribs.contains_key(&gid));
        assert!(manager.optional_destination_retirement_active(), "{phase}");
        assert_eq!(
            manager.advance_optional_destination_retirement(),
            crate::loc_rib::REGISTRATION_PAGE_SIZE
        );
        assert!(manager.optional_destination_retirement_active());
        // Restore a live flush budget after the deterministic single-row setup.
        manager.flush_poll_budget = std::time::Duration::from_millis(20);
        let marker = overlap_prefix(ROWS);
        let (tx, rx) = mpsc::channel(8);
        let (query, query_rx) = mpsc::channel(8);
        manager.rx = rx;
        manager.query_rx = query_rx;
        tx.try_send(super::super::lifecycle::test_routes_received(
            peer_v4(OVERLAP_SOURCE),
            vec![make_route_with_lp(marker, OVERLAP_SOURCE, 180)],
        ))
        .unwrap();
        let mut actor = Box::pin(manager.run_actor());
        let mut saw_marker = false;
        for _ in 0..16 {
            assert!(
                actor
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
            while let Ok(update) = receivers[0].try_recv().map(delivered) {
                saw_marker |= update.announce.iter().any(|r| {
                    r.prefix == Prefix::V4(marker)
                        && r.peer == peer_v4(OVERLAP_SOURCE)
                        && r.local_pref() == 180
                        && r.communities().contains(&OVERLAP_TAG)
                });
            }
            if saw_marker {
                break;
            }
        }
        assert!(
            saw_marker && retained.upgrade().is_some(),
            "{phase}: established peer must receive marker during cleanup"
        );
        let handle = tokio::spawn(actor);
        check_founder_after_cleanup(&mut founder, marker).await;
        drop(tx);
        drop(query);
        let manager = handle.await.unwrap();
        assert!(retained.upgrade().is_none());
        assert!(!manager.optional_destination_retirement_active());
    }
}

struct CloseOnSnapshot {
    inner: Arc<dyn crate::update::ExactExportEncoder>,
    receiver:
        Mutex<Option<oneshot::Receiver<Result<crate::update::DestinationPreparation, String>>>>,
}

impl crate::update::ExactExportEncoder for CloseOnSnapshot {
    fn owner_id(&self) -> u64 {
        self.inner.owner_id()
    }
    fn snapshot(&self) -> Arc<dyn crate::update::ExactExportSnapshot> {
        drop(self.receiver.lock().unwrap().take());
        self.inner.snapshot()
    }
}

#[test]
fn failed_final_prepare_ack_detaches_the_completed_table_and_proof() {
    let (mut manager, peers, _rx) = direct_clean_transition_manager(2, 1, None);
    let policy = community_chain(0xFDE8_0001);
    let (reply, receiver) = oneshot::channel();
    manager.begin_destination_prestage(peers[0], Some(&policy), reply);
    let gid = manager
        .pending_destination_prestage
        .as_ref()
        .unwrap()
        .destination;
    let encoder = Arc::new(CloseOnSnapshot {
        inner: manager.peer_export_encoders[&peers[0]].clone(),
        receiver: Mutex::new(Some(receiver)),
    });
    manager
        .peer_export_encoders
        .insert(peers[0], encoder.clone());
    while manager.pending_destination_prestage.is_some() {
        manager.advance_destination_prestage();
    }
    assert!(encoder.receiver.lock().unwrap().is_none());
    assert!(
        manager.prepared_destination.is_none(),
        "unacknowledged optional preparation"
    );
    assert!(manager.prestaged_inventory.is_none());
    assert!(!manager.group_ribs.contains_key(&gid));
    assert!(manager.optional_destination_retirement_active());
    while manager.optional_destination_retirement_active() {
        manager.advance_optional_destination_retirement();
    }
    assert!(manager.first_group_slot_available());
}

#[tokio::test]
async fn queued_cohort_observes_prepare_timeout_before_its_first_staging_turn() {
    for abandoned in [true, false] {
        let (mut manager, peers, _rx) = direct_clean_transition_manager(2, 4, None);
        let policy = community_chain(0xFDE8_0001);
        let (reply, response) = oneshot::channel();
        manager.begin_destination_prestage(peers[0], Some(&policy), reply);
        manager.advance_destination_prestage();
        let gid = manager
            .pending_destination_prestage
            .as_ref()
            .unwrap()
            .destination;
        assert_eq!(manager.group_ribs[&gid].table.len(), 1);
        let live = (!abandoned).then_some(response);
        let (tx, rx) = mpsc::channel(8);
        manager.rx = rx;
        let (reply, applied) = oneshot::channel();
        tx.try_send(RibUpdate::ReplacePeerExportPolicies {
            preparation: None,
            replacements: batch_replacements(&peers, &policy),
            reply,
        })
        .unwrap();
        // Run the real primary drain before the next idle Prepare step.
        assert!(manager.drain_ready_updates().await);
        assert!(manager.pending_destination_prestage.is_none());
        if abandoned {
            assert!(manager.optional_destination_retirement_active());
            assert!(!manager.group_ribs.contains_key(&gid));
            assert!(manager.pending_clean_policy_transition.is_none());
            assert_eq!(manager.first_group_deferred_intents.len(), 1);
        } else {
            assert!(manager.pending_clean_policy_transition.is_some());
            assert!(!manager.optional_destination_retirement_active());
            assert!(manager.first_group_deferred_intents.is_empty());
        }
        drop(live);
        let actor = tokio::spawn(manager.run_actor());
        assert_eq!(
            applied.await.unwrap(),
            Ok(crate::update::ExportPolicyCohortOutcome::Committed)
        );
        drop(tx);
        let manager = actor.await.unwrap();
        let installed = manager.grouped_member_of(peers[0]).unwrap();
        assert_eq!(manager.grouped_member_of(peers[1]), Some(installed));
        assert_eq!(manager.group_ribs[&installed].table.len(), 4);
        assert_eq!(manager.export_policy_for(peers[0]), Some(&policy));
    }
}

#[tokio::test]
async fn same_policy_registration_waits_for_a_closed_legacy_preparation_below_threshold() {
    let (mut manager, peers, _rx) = direct_clean_transition_manager(2, 4, None);
    let policy = community_chain(0xFDE8_0001);
    let (reply, response) = oneshot::channel();
    manager.begin_destination_prestage(peers[0], Some(&policy), reply);
    manager.advance_destination_prestage();
    let gid = manager
        .pending_destination_prestage
        .as_ref()
        .unwrap()
        .destination;
    drop(response);
    let newcomer = peer_v4(Ipv4Addr::new(10, 43, 0, 9));
    let (tx, mut output) = mpsc::channel(8);
    let mut join = super::super::lifecycle::test_peer_up(newcomer, 17, tx);
    if let RibUpdate::PeerUp {
        export_policy,
        is_ebgp,
        route_reflector_client,
        ..
    } = &mut join
    {
        *export_policy = Some(policy);
        *is_ebgp = false;
        *route_reflector_client = true;
    }
    let (tx, rx) = mpsc::channel(8);
    manager.rx = rx;
    tx.try_send(join).unwrap();
    assert!(manager.drain_ready_updates().await);
    assert!(manager.optional_destination_retirement_active());
    assert!(manager.pending_initial_registrations.contains(&newcomer));
    assert!(!manager.group_ribs.contains_key(&gid));
    manager.reclaim_unused_update_group_policies();
    assert!(manager.registration_waits_for_optional_destination(newcomer));
    assert!(output.try_recv().is_err());
    let actor = tokio::spawn(manager.run_actor());
    let mut rows = BTreeSet::new();
    loop {
        let update = fixture_update(output.recv()).await;
        for row in update.announce.iter() {
            assert_eq!(row.communities(), &[0xFDE8_0001]);
            assert!(rows.insert(row.prefix));
        }
        if !update.end_of_rib.is_empty() {
            assert_eq!(update.end_of_rib, ipv4_sendable());
            break;
        }
    }
    assert_eq!(
        rows,
        (0..4).map(|i| Prefix::V4(fixture_prefix(i))).collect()
    );
    drop(tx);
    let manager = actor.await.unwrap();
    assert!(manager.update_groups.group_key(gid).is_none());
    let replacement = manager.grouped_member_of(newcomer).unwrap();
    assert!(replacement > gid);
    assert_eq!(manager.group_ribs[&replacement].table.len(), 4);
}

const OCCUPIED_NEW_TAG: u32 = 0xFDE8_2102;

/// The wire state the incumbent actually received: every accepted announce,
/// keyed by prefix, with the attributes that key now carries.
type WireRow = (PeerId, u32, Vec<u32>);

fn absorb_wire(
    receiver: &mut mpsc::Receiver<OutboundRouteUpdate>,
    view: &mut BTreeMap<Prefix, WireRow>,
    withdrawals: &mut Vec<(Prefix, u32)>,
) {
    while let Ok(update) = receiver.try_recv().map(delivered) {
        for (index, row) in update.announce.iter().enumerate() {
            if update.announces(index) {
                view.insert(
                    row.prefix,
                    (row.peer, row.local_pref(), row.communities().to_vec()),
                );
            }
        }
        for &(prefix, path_id) in update.unicast_withdrawals() {
            view.remove(&prefix);
            withdrawals.push((prefix, path_id));
        }
    }
}

fn occupied_fixture(
    members: usize,
) -> (
    RibManager,
    Vec<PeerId>,
    Vec<mpsc::Receiver<OutboundRouteUpdate>>,
) {
    let old = community_chain(OVERLAP_TAG);
    let (mut manager, peers, mut receivers) =
        direct_clean_transition_fixture(&old, members, 0, None, None);
    manager.outbound_row_credit_override = None;
    seed_cancelled_walk(&mut manager, &mut receivers);
    (manager, peers, receivers)
}

/// Two movers (the clean cohort minimum) leave an occupied destination and a
/// distinct source. Returns `(source, destination, new chain, incumbent wire)`.
fn occupy_destination(
    manager: &mut RibManager,
    peers: &[PeerId],
    receivers: &mut [mpsc::Receiver<OutboundRouteUpdate>],
) -> (usize, usize, PolicyChain, BTreeMap<Prefix, WireRow>) {
    let candidate = community_chain(OCCUPIED_NEW_TAG);
    commit_fenced(manager, &peers[..2], &candidate);
    let destination = manager.grouped_member_of(peers[0]).unwrap();
    let source = manager.grouped_member_of(peers[2]).unwrap();
    assert_ne!(source, destination);
    let policy = manager.group_ribs[&destination]
        .export_chain
        .clone()
        .expect("occupied destination chain");
    let mut view = BTreeMap::new();
    let mut ignored = Vec::new();
    absorb_wire(&mut receivers[0], &mut view, &mut ignored);
    (source, destination, policy, view)
}

/// A Prepare against an occupied destination builds only an inventory proof.
/// Canceling mid-walk retires the proof and both live write logs, never the
/// incumbent table, and the incumbent's wire view stays exact across a
/// withdraw/reannounce of an existing prefix.
#[test]
fn occupied_inventory_cancel_keeps_the_incumbent_wire_exact() {
    let (mut manager, peers, mut receivers) = occupied_fixture(3);
    let (source, destination, policy, mut view) =
        occupy_destination(&mut manager, &peers, &mut receivers);
    assert_eq!(view.len(), ROWS as usize);

    let (reply, _response) = oneshot::channel();
    manager.begin_destination_prestage(peers[2], Some(&policy), reply);
    let mut mid_walk = false;
    for _ in 0..64 {
        if manager
            .prestaged_inventory
            .as_ref()
            .is_some_and(|state| !state.announce.is_empty() && state.probe.is_none())
        {
            mid_walk = true;
            break;
        }
        manager.advance_destination_prestage();
    }
    assert!(
        mid_walk,
        "an occupied destination builds an inventory proof"
    );
    assert!(manager.group_ribs[&source].inventory_log.is_some());
    assert!(manager.group_ribs[&destination].inventory_log.is_some());
    assert_eq!(manager.group_ribs[&destination].table.len(), ROWS as usize);
    assert!(receivers[0].try_recv().is_err(), "prepare must not emit");

    manager.handle_update(RibUpdate::DiscardPreparedExportPolicyDestination {
        prepared_batch: None,
        peer: peers[2],
        export_policy: Some(policy.clone()),
    });
    drain_retirement(&mut manager);
    assert!(manager.prestaged_inventory.is_none());
    assert!(manager.group_ribs[&source].inventory_log.is_none());
    assert!(manager.group_ribs[&destination].inventory_log.is_none());
    assert!(manager.group_ribs.contains_key(&destination));
    assert_eq!(manager.group_ribs[&destination].table.len(), ROWS as usize);
    assert!(manager.group_ribs[&destination].members.contains(&peers[0]));
    assert!(receivers[0].try_recv().is_err(), "cancel must not emit");

    let marker = overlap_prefix(ROWS - 1);
    let mut withdrawals = Vec::new();
    churn_fixture_source(&mut manager, vec![], vec![Prefix::V4(marker)]);
    absorb_wire(&mut receivers[0], &mut view, &mut withdrawals);
    assert_eq!(withdrawals, vec![(Prefix::V4(marker), 0)]);
    assert!(!view.contains_key(&Prefix::V4(marker)));

    churn_fixture_source(
        &mut manager,
        vec![make_route_with_lp(marker, OVERLAP_SOURCE, 250)],
        vec![],
    );
    absorb_wire(&mut receivers[0], &mut view, &mut withdrawals);
    assert_eq!(view.len(), ROWS as usize);
    assert_eq!(
        view[&Prefix::V4(marker)],
        (peer_v4(OVERLAP_SOURCE), 250, vec![OCCUPIED_NEW_TAG])
    );
    assert_eq!(
        view[&Prefix::V4(overlap_prefix(0))],
        (peer_v4(OVERLAP_SOURCE), 100, vec![OCCUPIED_NEW_TAG])
    );
}

/// The incumbent's control index equals a fresh build and names exactly the
/// tagged rows; its counts, advertised routes and wire view omit them.
fn check_control_view(
    manager: &mut RibManager,
    (destination, member): (usize, PeerId),
    view: &BTreeMap<Prefix, WireRow>,
    tagged: &BTreeSet<u32>,
    stage: &str,
) {
    let group = &manager.group_ribs[&destination];
    let index = group.rs_index_rows();
    assert_eq!(index, group.fresh_rs_index_rows(), "{stage}: stale index");
    let indexed: BTreeSet<Prefix> = index.iter().map(|((prefix, _), _, _)| *prefix).collect();
    let expected: BTreeSet<Prefix> = tagged
        .iter()
        .map(|&index| Prefix::V4(overlap_prefix(index)))
        .collect();
    assert_eq!(indexed, expected, "{stage}: index keys");
    let eligible = ROWS as usize - tagged.len();
    assert_eq!(group.advertised_count_for(member), eligible, "{stage}");
    let (reply, mut count) = oneshot::channel();
    manager.handle_update(RibUpdate::QueryAdvertisedCount {
        peer: member,
        reply,
    });
    assert_eq!(count.try_recv().unwrap(), eligible, "{stage}: query count");
    let advertised: BTreeSet<Prefix> = manager
        .grouped_advertised_routes(member)
        .unwrap()
        .iter()
        .map(|route| route.prefix)
        .collect();
    let wire: BTreeSet<Prefix> = view.keys().copied().collect();
    assert_eq!(advertised, wire, "{stage}: advertised routes vs wire");
    assert!(
        wire.is_disjoint(&expected),
        "{stage}: tagged row on the wire"
    );
    assert_eq!(wire.len(), eligible, "{stage}: wire rows");
}

/// The same cancel with route-server-control incumbents. The walk records
/// control verdicts but never owns the incumbents' control index, so canceling
/// it must leave the index, the filtered wire view and the advertised count
/// exact across later control-tag changes.
#[test]
fn occupied_inventory_cancel_keeps_the_incumbent_control_index() {
    const RS_ASN: u32 = 64_512;
    // 0:65000, do not announce to the members' ASN (every fixture member).
    const DO_NOT_ANNOUNCE: u32 = 65_000;
    let route = |index: u32, tagged: bool| {
        let mut route = make_route_with_lp(overlap_prefix(index), OVERLAP_SOURCE, index + 100);
        if tagged {
            AttrSet::edit(&mut route.attributes, |attributes| {
                attributes.push(PathAttribute::Communities(vec![DO_NOT_ANNOUNCE]));
            });
        }
        route
    };
    let (mut manager, peers, mut receivers) =
        direct_clean_transition_fixture(&community_chain(OVERLAP_TAG), 3, 0, None, Some(RS_ASN));
    manager.outbound_row_credit_override = None;
    seed_cancelled_walk(&mut manager, &mut receivers);
    let mut tagged: BTreeSet<u32> = (0..ROWS).step_by(10).collect();
    churn_fixture_source(
        &mut manager,
        tagged.iter().map(|&index| route(index, true)).collect(),
        vec![],
    );
    for receiver in &mut receivers {
        while receiver.try_recv().map(delivered).is_ok() {}
    }
    let (source, destination, policy, mut view) =
        occupy_destination(&mut manager, &peers, &mut receivers);
    assert!(manager.group_ribs[&destination].rs_member_installed_for_test(peers[0]));

    check_control_view(
        &mut manager,
        (destination, peers[0]),
        &view,
        &tagged,
        "occupied",
    );

    let (reply, _response) = oneshot::channel();
    manager.begin_destination_prestage(peers[2], Some(&policy), reply);
    let mut mid_walk = false;
    for _ in 0..64 {
        if manager
            .prestaged_inventory
            .as_ref()
            .is_some_and(|state| !state.announce.is_empty() && state.probe.is_none())
        {
            mid_walk = true;
            break;
        }
        manager.advance_destination_prestage();
    }
    assert!(
        mid_walk,
        "an occupied rs-control destination builds a proof"
    );
    assert!(manager.group_ribs[&source].inventory_log.is_some());
    assert!(manager.group_ribs[&destination].inventory_log.is_some());
    manager.handle_update(RibUpdate::DiscardPreparedExportPolicyDestination {
        prepared_batch: None,
        peer: peers[2],
        export_policy: Some(policy.clone()),
    });
    drain_retirement(&mut manager);
    assert!(manager.prestaged_inventory.is_none());
    assert!(receivers[0].try_recv().is_err(), "cancel must not emit");
    check_control_view(
        &mut manager,
        (destination, peers[0]),
        &view,
        &tagged,
        "canceled",
    );

    // Tag two eligible rows and untag one suppressed row.
    let mut withdrawals = Vec::new();
    churn_fixture_source(
        &mut manager,
        vec![route(1, true), route(2, true), route(0, false)],
        vec![],
    );
    absorb_wire(&mut receivers[0], &mut view, &mut withdrawals);
    withdrawals.sort_unstable();
    assert_eq!(
        withdrawals,
        vec![
            (Prefix::V4(overlap_prefix(1)), 0),
            (Prefix::V4(overlap_prefix(2)), 0)
        ]
    );
    assert_eq!(
        view[&Prefix::V4(overlap_prefix(0))],
        (peer_v4(OVERLAP_SOURCE), 100, vec![OCCUPIED_NEW_TAG])
    );
    tagged.extend([1, 2]);
    tagged.remove(&0);
    check_control_view(
        &mut manager,
        (destination, peers[0]),
        &view,
        &tagged,
        "retagged",
    );
}

/// A missing log invalidates the proof, not the clean operation: the clean
/// path must rebuild under the fence and deliver the current rows instead.
/// Intact logs must instead reconcile the same changes without a fenced scan.
#[test]
fn stale_occupied_inventory_is_not_taken_after_a_log_disappears() {
    for scenario in ["intact", "missing_log", "recreated_destination"] {
        let intact = scenario == "intact";
        let recreate_destination = scenario == "recreated_destination";
        let (mut manager, peers, mut receivers) = occupied_fixture(4);
        let (source, destination, policy, mut view) =
            occupy_destination(&mut manager, &peers, &mut receivers);
        let (prepared_source, prepared_destination) =
            complete_prestage(&mut manager, peers[2], &policy);
        assert_eq!(
            (prepared_source, prepared_destination),
            (source, destination)
        );
        assert!(manager.group_ribs[&source].inventory_log.is_some());
        assert!(manager.group_ribs[&destination].inventory_log.is_some());

        // Change the truth after the proof, so a stale take would announce the
        // old local preference.
        let marker = overlap_prefix(ROWS - 1);
        let mut withdrawals = Vec::new();
        churn_fixture_source(&mut manager, vec![], vec![Prefix::V4(marker)]);
        absorb_wire(&mut receivers[0], &mut view, &mut withdrawals);
        assert_eq!(withdrawals, vec![(Prefix::V4(marker), 0)]);
        churn_fixture_source(
            &mut manager,
            vec![make_route_with_lp(marker, OVERLAP_SOURCE, 250)],
            vec![],
        );
        absorb_wire(&mut receivers[0], &mut view, &mut withdrawals);
        assert_eq!(
            view[&Prefix::V4(marker)],
            (peer_v4(OVERLAP_SOURCE), 250, vec![OCCUPIED_NEW_TAG])
        );

        if recreate_destination {
            for peer in &peers[..2] {
                manager.handle_update(RibUpdate::PeerDown {
                    peer: *peer,
                    session_id: 0,
                });
            }
            assert!(!manager.group_ribs.contains_key(&destination));
        } else if !intact {
            manager.group_ribs.get_mut(&source).unwrap().inventory_log = None;
        }

        for receiver in &mut receivers[2..] {
            while receiver.try_recv().map(delivered).is_ok() {}
        }
        let fallback = |manager: &RibManager, cause| {
            counter_metric_value(
                &manager.metrics,
                "bgp_rib_paced_fallback_total",
                &[("job", "policy_inventory"), ("cause", cause)],
            )
        };
        let missing = fallback(&manager, "inventory_missing");
        let incomplete = fallback(&manager, "inventory_incomplete");
        commit_fenced(&mut manager, &peers[2..], &policy);
        // commit_fenced rejects a degraded transition. Its other alternative
        // to a Ready take is a full scan (missing or incomplete inventory).
        assert_eq!(fallback(&manager, "inventory_missing"), missing);
        assert_eq!(
            fallback(&manager, "inventory_incomplete") - incomplete,
            if intact { 0.0 } else { 1.0 }
        );
        assert!(manager.prestaged_inventory.is_none());
        assert!(
            manager
                .group_ribs
                .values()
                .all(|group| group.inventory_log.is_none())
        );

        let destination = manager.grouped_member_of(peers[2]).unwrap();
        assert_eq!(manager.grouped_member_of(peers[3]), Some(destination));
        assert!(manager.group_ribs[&destination].members.contains(&peers[2]));
        assert!(manager.group_ribs[&destination].members.contains(&peers[3]));
        if !recreate_destination {
            assert_eq!(manager.group_ribs[&destination].members.len(), 4);
            assert!(receivers[0].try_recv().is_err(), "no incumbent emission");
        }
        for receiver in &mut receivers[2..] {
            let mut moved = BTreeMap::new();
            absorb_wire(receiver, &mut moved, &mut Vec::new());
            assert_eq!(moved, view, "scenario={scenario}");
        }
    }
}

/// A stale settlement must not retire the next batch's borrowed proof.
#[test]
fn stale_settlement_of_a_superseded_preparation_keeps_the_new_proof() {
    let (mut manager, peers, mut receivers) = occupied_fixture(4);
    let (_, _, policy, _) = occupy_destination(&mut manager, &peers, &mut receivers);
    let first = std::num::NonZeroU64::new(1).unwrap();
    let second = std::num::NonZeroU64::new(2).unwrap();
    for batch in [first, second] {
        let (reply, mut prepared) = oneshot::channel();
        manager.prepare_export_policy_destination(Some(batch), peers[2], Some(&policy), reply);
        if batch == second {
            manager.settle_prepared_clean_batch(first);
            assert!(
                manager.prestaged_inventory.is_some(),
                "stale settle took the new proof"
            );
        }
        while manager.pending_destination_prestage.is_some() {
            manager.advance_destination_prestage();
        }
        assert_eq!(
            prepared.try_recv().unwrap(),
            Ok(crate::update::DestinationPreparation::Staged)
        );
        assert_eq!(manager.prepared_clean_batch, Some(batch));
    }
}
