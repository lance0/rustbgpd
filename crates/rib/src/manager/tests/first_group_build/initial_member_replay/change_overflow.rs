//! Changes that overflow the ordered log coalesce into scan repairs.
use super::*;
use crate::update::{RoutePageError, RouteQueryScope, route_query_key};

/// New prefixes in the oversized UPDATE, within the sparse admission overlay.
const NEW: u16 = 900;

fn listing_refused(manager: &mut RibManager, peer: PeerId) -> bool {
    let (reply, mut response) = oneshot::channel();
    let scope = RouteQueryScope::Advertised { peer };
    manager.handle_query_routes_page_versioned(scope, None, None, None, 10_000, reply);
    matches!(
        response.try_recv().unwrap(),
        Err(RoutePageError::ResyncInProgress)
    )
}

fn withdraw(source: Ipv4Addr, keys: &[Prefix]) -> RibUpdate {
    let mut update = test_routes_received(peer_v4(source), Vec::new());
    let RibUpdate::RoutesReceived { withdrawn, .. } = &mut update else {
        unreachable!()
    };
    withdrawn.extend(keys.iter().map(|&key| (key, 0)));
    update
}

/// Release the held first page, run to End-of-RIB and return the final
/// inventory, per-key announcement counts and whether no resync was built.
async fn finish(
    mut manager: RibManager,
    tx: mpsc::Sender<RibUpdate>,
    mut rx: mpsc::Receiver<OutboundRouteUpdate>,
    first: OutboundRouteUpdate,
    peer: PeerId,
) -> (Inventory, BTreeMap<Prefix, usize>, bool) {
    let mut state: Inventory = BTreeMap::new();
    let mut announced = BTreeMap::new();
    for row in first.announce.iter() {
        state.insert(row.prefix, (row.peer, row.local_pref()));
        *announced.entry(row.prefix).or_default() += 1;
    }
    let builds = manager.adj_rib_out_commit_stats.resync_builds;
    drop(first);
    manager.wake_initial_member_replay();
    let actor = tokio::spawn(manager.run_actor());
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let page = rx.recv().await.unwrap();
            for &(prefix, _) in page.unicast_withdrawals() {
                assert!(state.remove(&prefix).is_some(), "withdrew unsent {prefix}");
            }
            for row in page.announce.iter() {
                state.insert(row.prefix, (row.peer, row.local_pref()));
                *announced.entry(row.prefix).or_default() += 1;
            }
            if !page.end_of_rib.is_empty() {
                assert_eq!(page.end_of_rib, [FAMILY]);
                break;
            }
        }
    })
    .await
    .expect("End-of-RIB");
    drop(tx);
    let manager = actor.await.unwrap();
    assert!(rx.is_empty());
    let clean = manager.adj_rib_out_commit_stats.resync_builds == builds
        && !manager.dirty_peers.contains(&peer);
    (state, announced, clean)
}

// One UPDATE that replaces every admitted key and adds new prefixes publishes
// a stage larger than a page. All of its keys are left to their repairs; the
// member still receives the exact table. New keys stay within the sparse
// admission overlay, whose own cap still hands larger bursts to a resync.
#[tokio::test(start_paused = true)]
async fn oversized_update_mid_replay_coalesces_into_repairs() {
    let (mut manager, tx, mut expected) = replay_fixture();
    let peer = receiver(1);
    let mut rx = member(&mut manager, peer, 1, false, false);
    let first = first_page(&mut manager, &mut rx);
    let replaced: BTreeSet<_> = first.announce.iter().map(|row| row.prefix).collect();
    assert!(
        replaced.len() + usize::from(NEW) > 1024,
        "the stage exceeds a page"
    );
    let mut routes: Vec<_> = (0..NEW)
        .map(|i| route(prefixes(V4_ROWS + i)[0], OTHER, 100))
        .collect();
    routes.extend(replaced.iter().map(|&key| route(key, OTHER, 200)));
    manager.handle_update(test_routes_received(peer_v4(OTHER), routes));
    drain_route_chunks(&mut manager);
    assert!(manager.is_initial_member_replay(peer));
    assert!(manager.initial_member_replay_changes_pending(peer));
    assert!(
        listing_refused(&mut manager, peer),
        "listing read unsent rows"
    );
    for i in 0..NEW {
        expected.insert(prefixes(V4_ROWS + i)[0], (peer_v4(OTHER), 100));
    }
    for &key in &replaced {
        expected.insert(key, (peer_v4(OTHER), 200));
    }
    let (state, announced, clean) = Box::pin(finish(manager, tx, rx, first, peer)).await;
    assert!(clean, "the stage handed the replay to a whole-table resync");
    assert_eq!(state, expected);
    for (prefix, count) in announced {
        let allowed = if replaced.contains(&prefix) { 2 } else { 1 };
        assert!(count <= allowed, "{prefix} announced {count} times");
    }
}

// More changes to admitted keys than the log holds, followed by withdrawals
// of other admitted keys: the overflow keeps each key's latest state and the
// withdrawals reach the receiver from the repair pages.
#[tokio::test(start_paused = true)]
async fn change_log_overflow_mid_replay_keeps_latest_state_and_withdrawals() {
    let (mut manager, tx, mut expected) = replay_fixture();
    let peer = receiver(1);
    let mut rx = member(&mut manager, peer, 1, false, false);
    let first = first_page(&mut manager, &mut rx);
    let sent: Vec<_> = first.announce.iter().map(|row| row.prefix).collect();
    let (replaced, removed) = sent.split_at(sent.len() - 50);
    // Enough rounds to overflow the 1,024-entry log.
    let rounds = u32::try_from(1024 / replaced.len() + 2).unwrap();
    let last = 100 + 100 * rounds;
    for pref in (1..=rounds).map(|round| 100 + 100 * round) {
        manager.handle_update(test_routes_received(
            peer_v4(OTHER),
            replaced
                .iter()
                .map(|&key| route(key, OTHER, pref))
                .collect(),
        ));
        drain_route_chunks(&mut manager);
    }
    manager.handle_update(withdraw(SOURCE, removed));
    drain_route_chunks(&mut manager);
    assert!(manager.is_initial_member_replay(peer));
    for &key in replaced {
        expected.insert(key, (peer_v4(OTHER), last));
    }
    for key in removed {
        expected.remove(key);
    }
    let (state, _, clean) = Box::pin(finish(manager, tx, rx, first, peer)).await;
    assert_eq!(state, expected);
    assert!(
        clean,
        "the log overflow handed the replay to a whole-table resync"
    );
}

// The ordered log's body budget is inclusive: a change whose charge exactly
// fills the remaining bytes is logged; one byte less coalesces it into the
// scan repair. Both still reach the member. The private body counter is set
// on purpose: no staged route's charge lands on the byte boundary otherwise.
#[tokio::test(start_paused = true)]
async fn a_change_that_fills_the_body_budget_exactly_is_logged() {
    for (room_short, logged) in [(0, true), (1, false)] {
        let (mut manager, tx, mut expected) = replay_fixture();
        let peer = receiver(1);
        let mut rx = member(&mut manager, peer, 1, false, false);
        let first = first_page(&mut manager, &mut rx);
        let route = route(prefixes(V4_ROWS)[0], OTHER, 200);
        let charge = RibManager::initial_member_replay_body_charge(&route)
            .expect("a route with a retained body charge");
        manager.set_initial_member_replay_body_room(peer, charge - room_short);
        manager.handle_update(test_routes_received(peer_v4(OTHER), vec![route.clone()]));
        drain_route_chunks(&mut manager);
        assert!(manager.initial_member_replay_changes_pending(peer));
        assert_eq!(
            manager.initial_member_replay_has_ordered_change(peer),
            logged,
            "charge {charge}, room {}",
            charge - room_short
        );
        expected.insert(route.prefix, (peer_v4(OTHER), 200));
        let (state, announced, clean) = Box::pin(finish(manager, tx, rx, first, peer)).await;
        assert!(clean);
        assert_eq!(state, expected);
        assert_eq!(
            announced.get(&route.prefix),
            Some(&1),
            "the route arrives once"
        );
    }
}

// The log sends one change per writer operation. Churn of two changes per
// operation must not hold pages back: once the log overflows, later changes
// coalesce, the log drains and the remaining table reaches the member while the
// churn continues. Once the churn stops, the replay completes within a bounded
// number of operations.
#[tokio::test(start_paused = true)]
async fn churn_above_the_log_drain_rate_still_delivers_pages() {
    const CHURN_OPS: u32 = 3_000;
    const SETTLE_OPS: u32 = 64;
    let (mut manager, _tx, mut expected) = replay_fixture();
    let peer = receiver(1);
    let mut rx = member(&mut manager, peer, 1, false, false);
    let first = first_page(&mut manager, &mut rx);
    let churned = [first.announce[0].prefix, first.announce[1].prefix];
    let mut state: Inventory = first
        .announce
        .iter()
        .map(|row| (row.prefix, (row.peer, row.local_pref())))
        .collect();
    let builds = manager.adj_rib_out_commit_stats.resync_builds;
    drop(first);
    let mut eor = false;
    // One writer operation: release the page, then let the replay take a turn.
    let mut operate = |manager: &mut RibManager, state: &mut Inventory, eor: &mut bool| {
        while let Ok(page) = rx.try_recv() {
            for &(prefix, _) in page.unicast_withdrawals() {
                state.remove(&prefix);
            }
            for row in page.announce.iter() {
                state.insert(row.prefix, (row.peer, row.local_pref()));
            }
            *eor |= !page.end_of_rib.is_empty();
        }
        manager.wake_initial_member_replay();
        manager.advance_pending_initial_registration();
    };
    let mut pref = 200;
    for _ in 0..CHURN_OPS {
        pref = if pref == 200 { 300 } else { 200 };
        manager.handle_update(test_routes_received(
            peer_v4(OTHER),
            churned.iter().map(|&key| route(key, OTHER, pref)).collect(),
        ));
        drain_route_chunks(&mut manager);
        operate(&mut manager, &mut state, &mut eor);
    }
    let delivered = expected
        .keys()
        .filter(|key| state.contains_key(*key))
        .count();
    assert_eq!(
        delivered,
        expected.len(),
        "{CHURN_OPS} operations of churn delivered {delivered} of {} rows",
        expected.len()
    );
    let mut settle = 0;
    while manager.is_initial_member_replay(peer) && settle < SETTLE_OPS {
        operate(&mut manager, &mut state, &mut eor);
        settle += 1;
    }
    operate(&mut manager, &mut state, &mut eor);
    assert!(
        eor && !manager.is_initial_member_replay(peer),
        "not finished within {SETTLE_OPS} operations after churn stopped"
    );
    for key in churned {
        expected.insert(key, (peer_v4(OTHER), pref));
    }
    assert_eq!(state, expected);
    assert_eq!(manager.adj_rib_out_commit_stats.resync_builds, builds);
    assert!(!manager.dirty_peers.contains(&peer));
}

// A repair recorded while earlier journal entries are draining must follow
// every queued version of the same prefix.
#[tokio::test(start_paused = true)]
async fn a_refilled_ordered_log_drains_before_its_repair() {
    let (mut manager, _tx, mut expected) = replay_fixture();
    let peer = receiver(1);
    let mut rx = member(&mut manager, peer, 1, false, false);
    let first = first_page(&mut manager, &mut rx);
    let key = first.announce[0].prefix;
    let mut table: Inventory = first
        .announce
        .iter()
        .map(|row| (row.prefix, (row.peer, row.local_pref())))
        .collect();
    let publish = |manager: &mut RibManager, pref| {
        manager.handle_update(test_routes_received(
            peer_v4(OTHER),
            vec![route(key, OTHER, pref)],
        ));
        drain_route_chunks(manager);
    };
    for pref in 200..212 {
        publish(&mut manager, pref);
    }
    drop(first);
    let mut prefs = Vec::new();
    for _ in 0..128 {
        manager.wake_initial_member_replay();
        manager.advance_pending_initial_registration();
        while let Ok(page) = rx.try_recv() {
            assert!(page.unicast_withdrawals().next().is_none());
            for row in page.announce.iter() {
                table.insert(row.prefix, (row.peer, row.local_pref()));
                if row.prefix == key {
                    prefs.push(row.local_pref());
                    if prefs.len() == 8 {
                        publish(&mut manager, 300);
                        assert!(listing_refused(&mut manager, peer));
                    }
                }
            }
            if !page.end_of_rib.is_empty() {
                assert_eq!(page.end_of_rib, [FAMILY]);
                assert_eq!(prefs, (200..212).chain([300]).collect::<Vec<_>>());
                expected.insert(key, (peer_v4(OTHER), 300));
                assert_eq!(table, expected);
                assert!(!manager.is_initial_member_replay(peer));
                assert!(rx.is_empty());
                return;
            }
        }
    }
    panic!("no initial End-of-RIB");
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct WireRoute {
    prefix: Prefix,
    next_hop: IpAddr,
    link_local_next_hop: Option<std::net::Ipv6Addr>,
    peer: PeerId,
    peer_router_id: Ipv4Addr,
    path_id: u32,
    origin_type: crate::route::RouteOrigin,
    attributes: Vec<rustbgpd_wire::PathAttribute>,
    next_hop_action: Option<rustbgpd_policy::NextHopAction>,
}

impl WireRoute {
    fn from_parts(route: &Route, action: Option<rustbgpd_policy::NextHopAction>) -> Self {
        Self {
            prefix: route.prefix,
            next_hop: route.next_hop,
            link_local_next_hop: route.link_local_next_hop,
            peer: route.peer,
            peer_router_id: route.peer_router_id,
            path_id: route.path_id,
            origin_type: route.origin_type,
            attributes: route.attributes.as_slice().to_vec(),
            next_hop_action: action,
        }
    }
}

fn oracle_nh_policy() -> rustbgpd_policy::PolicyChain {
    use crate::manager::tests::update_groups::deny_statement;
    use rustbgpd_policy::{NextHopAction, Policy, PolicyAction, PolicyChain};

    let mut base = deny_statement(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0));
    base.prefix = None;
    base.action = PolicyAction::Permit;
    let mut mid = base.clone();
    mid.match_local_pref_ge = Some(200);
    mid.modifications.set_next_hop = Some(NextHopAction::Self_);
    let mut high = base.clone();
    high.match_local_pref_ge = Some(230);
    high.modifications.set_next_hop = Some(NextHopAction::Specific(IpAddr::V4(OTHER)));
    PolicyChain::new(vec![Policy {
        entries: vec![high, mid, base],
        default_action: PolicyAction::Deny,
    }])
}

fn expected_nh_action(lp: u32) -> Option<rustbgpd_policy::NextHopAction> {
    if lp >= 230 {
        Some(rustbgpd_policy::NextHopAction::Specific(IpAddr::V4(OTHER)))
    } else if lp >= 200 {
        Some(rustbgpd_policy::NextHopAction::Self_)
    } else {
        None
    }
}

fn expected_wire_route(input: &Route, lp: u32) -> WireRoute {
    let mut wire = WireRoute::from_parts(input, expected_nh_action(lp));
    if lp >= 230 {
        wire.next_hop = IpAddr::V4(OTHER);
        wire.attributes
            .push(rustbgpd_wire::PathAttribute::NextHop(OTHER));
    }
    wire
}

fn publish_routes(
    manager: &mut RibManager,
    source: Ipv4Addr,
    announces: Vec<Route>,
    withdraws: Vec<Prefix>,
) {
    let mut update = test_routes_received(peer_v4(source), announces);
    let RibUpdate::RoutesReceived { withdrawn, .. } = &mut update else {
        unreachable!()
    };
    withdrawn.extend(withdraws.into_iter().map(|p| (p, 0)));
    manager.handle_update(update);
    drain_route_chunks(manager);
}

fn measure_logged_publication(kind: &str, count: usize) -> (usize, usize) {
    use crate::loc_rib::REGISTRATION_PAGE_SIZE;
    use crate::manager::slice_timing;

    let (mut manager, _tx, mut expected) = replay_fixture();
    let peer = receiver(1);
    let mut rx = member(&mut manager, peer, 1, false, false);
    let first = first_page(&mut manager, &mut rx);
    let mut state: Inventory = first
        .announce
        .iter()
        .map(|row| (row.prefix, (row.peer, row.local_pref())))
        .collect();
    let initial_keys: BTreeSet<Prefix> = state.keys().copied().collect();
    let targets: Vec<Prefix> = expected.keys().copied().take(count).collect();
    let (src, ann, wd) = match kind {
        "withdraw" => (SOURCE, Vec::new(), targets.clone()),
        "announce" => (
            OTHER,
            targets.iter().map(|&k| route(k, OTHER, 200)).collect(),
            Vec::new(),
        ),
        "mixed" => {
            let (w, a) = targets.split_at(count / 2);
            (
                SOURCE,
                a.iter().map(|&k| route(k, SOURCE, 200)).collect(),
                w.to_vec(),
            )
        }
        _ => unreachable!(),
    };
    for &k in &wd {
        expected.remove(&k);
    }
    for row in &ann {
        expected.insert(row.prefix, (row.peer, row.local_pref()));
    }
    publish_routes(&mut manager, src, ann, wd);
    assert!(manager.initial_member_replay_has_ordered_change(peer));
    let builds = manager.adj_rib_out_commit_stats.resync_builds;
    let target_set: BTreeSet<Prefix> = targets.into_iter().collect();
    drop(first);

    let visits = || {
        slice_timing::group_work()
            .get("initial_member_replay_visits")
            .copied()
            .unwrap_or(0)
    };
    let (mut turns, mut first_disc, mut eor_turn, mut peak) = (0usize, None, None, 0usize);
    for _ in 0..128 {
        manager.wake_initial_member_replay();
        let before = visits();
        if manager.service_initial_member_replay() {
            turns += 1;
            peak = peak.max(visits() - before);
        }
        while let Ok(page) = rx.try_recv() {
            for &(prefix, _) in page.unicast_withdrawals() {
                assert!(state.remove(&prefix).is_some(), "withdrew unsent {prefix}");
            }
            for row in page.announce.iter() {
                if !initial_keys.contains(&row.prefix)
                    && !target_set.contains(&row.prefix)
                    && first_disc.is_none()
                {
                    first_disc = Some(turns);
                }
                state.insert(row.prefix, (row.peer, row.local_pref()));
            }
            if !page.end_of_rib.is_empty() {
                assert_eq!(page.end_of_rib, [FAMILY]);
                eor_turn = Some(turns);
            }
        }
        if eor_turn.is_some() {
            break;
        }
    }
    assert_eq!(state, expected, "kind={kind} count={count}");
    assert_eq!(manager.adj_rib_out_commit_stats.resync_builds, builds);
    assert!(peak <= REGISTRATION_PAGE_SIZE, "peak visits {peak}");
    (first_disc.expect("discovery"), eor_turn.expect("EoR"))
}

// One publication of 256 or 1,024 distinct changes drains in one batched turn,
// keeping discovery and End-of-RIB flat across sizes within one page budget.
#[tokio::test(start_paused = true)]
async fn logged_publication_completes_discovery_and_eor_in_flat_turns() {
    for kind in ["withdraw", "announce", "mixed"] {
        let (disc_256, eor_256) = measure_logged_publication(kind, 256);
        let (disc_1024, eor_1024) = measure_logged_publication(kind, 1024);
        assert_eq!(disc_256, disc_1024, "kind={kind}: discovery not flat");
        assert!(disc_1024 <= 4, "kind={kind}: discovery={disc_1024}");
        assert_eq!(eor_256, eor_1024, "kind={kind}: EoR not flat");
        assert!(eor_1024 <= 16, "kind={kind}: EoR={eor_1024}");
    }
}

type WireEvents = BTreeMap<Prefix, Vec<Option<WireRoute>>>;

fn record_wire_page(
    page: &OutboundRouteUpdate,
    state: &mut BTreeMap<Prefix, WireRoute>,
    events: &mut WireEvents,
) -> (usize, bool) {
    let mut rows = 0usize;
    for &(prefix, _) in page.unicast_withdrawals() {
        assert!(state.remove(&prefix).is_some(), "withdrew unsent {prefix}");
        events.entry(prefix).or_default().push(None);
        rows += 1;
    }
    for (i, row) in page.announce.iter().enumerate() {
        let action = page.next_hop_override.get(i).cloned().flatten();
        let wire = WireRoute::from_parts(row, action);
        state.insert(row.prefix, wire.clone());
        events.entry(row.prefix).or_default().push(Some(wire));
        rows += 1;
    }
    (rows, !page.end_of_rib.is_empty())
}

fn drain_wire_oracle(
    manager: &mut RibManager,
    peer: PeerId,
    rx: &mut mpsc::Receiver<OutboundRouteUpdate>,
    state: &mut BTreeMap<Prefix, WireRoute>,
    events: &mut WireEvents,
) -> (bool, bool, usize) {
    let (mut eor, mut saw_batched, mut log_turns) = (false, false, 0usize);
    for _ in 0..128 {
        let had_ordered = manager.initial_member_replay_has_ordered_change(peer);
        manager.wake_initial_member_replay();
        manager.service_initial_member_replay();
        while let Ok(page) = rx.try_recv() {
            let (rows, is_eor) = record_wire_page(&page, state, events);
            if had_ordered {
                log_turns += 1;
                saw_batched |= rows > 1;
            }
            eor |= is_eor;
        }
        if eor {
            break;
        }
    }
    (eor, saw_batched, log_turns)
}

fn apply_oracle_pub(
    manager: &mut RibManager,
    expected_state: &mut BTreeMap<Prefix, WireRoute>,
    expected_events: &mut WireEvents,
    ref_admitted: &mut BTreeSet<Prefix>,
    ref_absent: &mut BTreeSet<Prefix>,
    ann: &[(Prefix, u32)],
    wd: &[Prefix],
) {
    let routes: Vec<Route> = ann.iter().map(|&(p, lp)| route(p, SOURCE, lp)).collect();
    publish_routes(manager, SOURCE, routes.clone(), wd.to_vec());
    for &p in wd {
        expected_state.remove(&p);
        if ref_admitted.remove(&p) {
            expected_events.entry(p).or_default().push(None);
        }
        ref_absent.insert(p);
    }
    for (row, &(_, lp)) in routes.iter().zip(ann) {
        let wire = expected_wire_route(row, lp);
        expected_state.insert(row.prefix, wire.clone());
        ref_admitted.insert(row.prefix);
        ref_absent.remove(&row.prefix);
        expected_events
            .entry(row.prefix)
            .or_default()
            .push(Some(wire));
    }
}

fn slice80(pool: &[Prefix], r: u64) -> &[Prefix] {
    let s = usize::try_from(r % u64::try_from(pool.len() - 80).unwrap()).unwrap();
    &pool[s..s + 80]
}

fn run_wire_order_oracle_seed(seed: u64) {
    let mut rng = seed;
    let mut next_u64 = || {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };
    let (mut manager, _tx, input_keys) = replay_fixture();
    let peer = receiver(1);
    let mut rx = member_with(&mut manager, peer, 1, Some(oracle_nh_policy()), false);
    let first = first_page(&mut manager, &mut rx);

    // Seed initial expected state and events strictly from the input routes,
    // never copying route fields from `first_page`.
    let mut expected_state: BTreeMap<Prefix, WireRoute> = input_keys
        .keys()
        .map(|&p| (p, WireRoute::from_parts(&route(p, SOURCE, 100), None)))
        .collect();
    let mut expected_events: WireEvents = BTreeMap::new();
    let mut ref_admitted: BTreeSet<Prefix> = first.announce.iter().map(|r| r.prefix).collect();
    let mut ref_absent: BTreeSet<Prefix> = BTreeSet::new();
    for &p in &ref_admitted {
        expected_events
            .entry(p)
            .or_default()
            .push(Some(expected_state[&p].clone()));
    }
    let mut actual_state: BTreeMap<Prefix, WireRoute> = BTreeMap::new();
    let mut actual_events: WireEvents = BTreeMap::new();
    record_wire_page(&first, &mut actual_state, &mut actual_events);
    assert_eq!(actual_events, expected_events, "first page vs input seed");

    let sent_pool: Vec<Prefix> = ref_admitted.iter().copied().collect();
    let unseen_pool: Vec<Prefix> = expected_state
        .keys()
        .copied()
        .filter(|k| !ref_admitted.contains(k))
        .collect();
    let (sent, unseen) = (
        slice80(&sent_pool, next_u64()),
        slice80(&unseen_pool, next_u64()),
    );

    let mut apply = |ann: &[(Prefix, u32)], wd: &[Prefix]| {
        apply_oracle_pub(
            &mut manager,
            &mut expected_state,
            &mut expected_events,
            &mut ref_admitted,
            &mut ref_absent,
            ann,
            wd,
        );
    };

    // Pub 1: mixed batch across sent and unseen keys (including unseen withdraw).
    let p1_ann: Vec<_> = sent[4..40]
        .iter()
        .map(|&p| (p, 210))
        .chain(unseen[8..44].iter().map(|&p| (p, 215)))
        .collect();
    let p1_wd: Vec<_> = sent[0..4]
        .iter()
        .chain(&sent[40..80])
        .chain(&unseen[0..8])
        .chain(&unseen[44..80])
        .copied()
        .collect();
    apply(&p1_ann, &p1_wd);
    // Pub 2: withdraw->reannounce on sent & unseen, announce->withdraw, multi-version.
    let p2_ann: Vec<_> = sent[0..4]
        .iter()
        .map(|&p| (p, 220))
        .chain(sent[8..12].iter().map(|&p| (p, 225)))
        .chain(unseen[0..4].iter().map(|&p| (p, 235)))
        .collect();
    apply(&p2_ann, &sent[4..8]);
    // Pub 3: higher-tier next-hop action versions on sent[0..4] and sent[8..12].
    let p3_ann: Vec<_> = sent[0..4]
        .iter()
        .map(|&p| (p, 240))
        .chain(sent[8..12].iter().map(|&p| (p, 245)))
        .collect();
    apply(&p3_ann, &[]);

    for (p, wire) in &expected_state {
        if !ref_admitted.contains(p) && !ref_absent.contains(p) {
            expected_events
                .entry(*p)
                .or_default()
                .push(Some(wire.clone()));
        }
    }

    let builds = manager.adj_rib_out_commit_stats.resync_builds;
    drop(first);
    let (eor, saw_batched, log_turns) = drain_wire_oracle(
        &mut manager,
        peer,
        &mut rx,
        &mut actual_state,
        &mut actual_events,
    );
    assert!(eor && saw_batched && log_turns <= 5, "seed={seed:#x}");
    assert_eq!(actual_state, expected_state, "seed={seed:#x}: full table");
    assert_eq!(actual_events, expected_events, "seed={seed:#x}: wire trace");
    assert!(unseen[4..8].iter().all(|p| !actual_events.contains_key(p)));
    assert_eq!(manager.adj_rib_out_commit_stats.resync_builds, builds);
    assert!(!manager.dirty_peers.contains(&peer));
}

// Strict 3-seed per-key oracle seeded from input routes, comparing full Route
// fields and NextHopAction across batched updates, withdraw-then-reannounce,
// announce-then-withdraw, multi-version updates, and unseen keys.
#[tokio::test(start_paused = true)]
async fn batched_log_matches_per_key_wire_order_oracle() {
    for seed in [0x51a7_0001u64, 0x51a7_0002, 0x51a7_0003] {
        run_wire_order_oracle_seed(seed);
    }
}

// Installing an outbound prefix limit mid-replay must drain the ordered log
// singly so a later withdrawal cannot free quota for an earlier announcement
// (announce B, withdraw A, announce C at a full limit -> B blocked, C admitted);
// removing the limit mid-drain resumes batched draining on the next turn.
#[tokio::test(start_paused = true)]
async fn outbound_prefix_limit_mid_replay_drains_singly_and_resumes_batching() {
    use crate::manager::tests::outbound_prefix_limits::{apply, limit_config, prepare};

    // Part A: limit full at `first_page`; log [announce B, withdraw A, announce C].
    let (mut manager, _tx, _expected) = replay_fixture();
    let peer = receiver(1);
    let mut rx = member(&mut manager, peer, 1, false, false);
    let first = first_page(&mut manager, &mut rx);
    let limit = u32::try_from(first.announce.len()).unwrap();
    let a = first.announce[0].prefix;
    let b = prefixes(V4_ROWS)[0];
    let c = prefixes(V4_ROWS + 1)[0];
    prepare(
        &mut manager,
        1,
        limit_config(&[(peer, Some(limit), None)], &[]),
    )
    .expect("admitted page fits limit");
    apply(&mut manager, 1, true).expect("applied mid-replay");

    publish_routes(&mut manager, OTHER, vec![route(b, OTHER, 200)], Vec::new());
    publish_routes(&mut manager, SOURCE, Vec::new(), vec![a]);
    publish_routes(&mut manager, OTHER, vec![route(c, OTHER, 200)], Vec::new());
    drop(first);

    let mut announced = BTreeSet::new();
    let mut withdrawn = BTreeSet::new();
    for _ in 0..3 {
        manager.wake_initial_member_replay();
        assert!(manager.service_initial_member_replay());
        while let Ok(page) = rx.try_recv() {
            for &(p, _) in page.unicast_withdrawals() {
                withdrawn.insert(p);
            }
            for row in page.announce.iter() {
                announced.insert(row.prefix);
            }
        }
    }
    assert!(withdrawn.contains(&a), "A must be withdrawn");
    assert!(!announced.contains(&b), "B must be blocked at full limit");
    assert!(
        announced.contains(&c),
        "C must be admitted after A frees quota"
    );

    // Part B: removing the limit mid-drain resumes batching on the next turn.
    let (mut manager, _tx, mut expected) = replay_fixture();
    let peer = receiver(1);
    let mut rx = member(&mut manager, peer, 1, false, false);
    let first = first_page(&mut manager, &mut rx);
    let limit = u32::try_from(first.announce.len()).unwrap();
    let keys: Vec<Prefix> = first.announce.iter().take(32).map(|r| r.prefix).collect();
    prepare(
        &mut manager,
        1,
        limit_config(&[(peer, Some(limit), None)], &[]),
    )
    .expect("admitted page fits limit");
    apply(&mut manager, 1, true).expect("applied mid-replay");
    publish_routes(
        &mut manager,
        OTHER,
        keys.iter().map(|&k| route(k, OTHER, 200)).collect(),
        Vec::new(),
    );
    for &k in &keys {
        expected.insert(k, (peer_v4(OTHER), 200));
    }
    drop(first);

    manager.wake_initial_member_replay();
    assert!(manager.service_initial_member_replay());
    let single = rx.try_recv().expect("single change while limited");
    assert_eq!(single.announce.len(), 1);
    drop(single);

    prepare(&mut manager, 2, limit_config(&[], &[])).expect("clear limit");
    apply(&mut manager, 2, true).expect("limit removed mid-drain");
    assert!(!manager.outbound_prefix_limits[&peer].configured());

    manager.wake_initial_member_replay();
    assert!(manager.service_initial_member_replay());
    let batched = rx
        .try_recv()
        .expect("batched remainder after limit removal");
    assert_eq!(batched.announce.len(), 31);
    assert!(!manager.initial_member_replay_has_ordered_change(peer));
}

/// Drain a grouped member's held first table and every follow-up change,
/// limit recovery or resync, folding the envelopes into its inventory.
fn settle_paged(
    manager: &mut RibManager,
    peer: PeerId,
    rx: &mut mpsc::Receiver<OutboundRouteUpdate>,
    state: &mut Inventory,
) -> usize {
    let mut markers = 0;
    for _ in 0..20_000 {
        while let Ok(update) = rx.try_recv() {
            let update = delivered(update);
            for &(withdrawn, _) in update.unicast_withdrawals() {
                assert!(
                    state.remove(&withdrawn).is_some(),
                    "withdrew unsent route {withdrawn}"
                );
            }
            for row in update.announce.iter() {
                state.insert(row.prefix, (row.peer, row.local_pref()));
            }
            markers += usize::from(update.end_of_rib.contains(&FAMILY));
        }
        let pending = !manager.pending_initial_registrations.is_empty()
            || manager.first_group_build.is_some()
            || manager.is_initial_member_replay(peer)
            || manager.outbound_limit_recovery_pending()
            || !manager.dirty_peers.is_empty()
            || manager.resync_tick_pending();
        if !pending {
            return markers;
        }
        if manager.first_group_build.is_some() {
            manager.advance_first_group_build();
        }
        manager.wake_initial_member_replay();
        manager.service_initial_member_replay();
        manager.advance_pending_initial_registration();
        if manager.outbound_limit_recovery_pending() {
            manager.drain_outbound_limit_recovery();
        }
        manager.resync_dirty_peers_bounded();
    }
    panic!("paged replay did not settle");
}

// A limit that fills the first page leaves later pages withheld while
// withdrawals still remove admitted prefixes and better paths replace them.
// The member's final table, listing and usage agree on the capped set.
#[test]
fn paged_member_limit_applies_withdrawals_and_replacements() {
    use crate::manager::tests::outbound_prefix_limits::{apply, limit_config, prepare};

    let (mut manager, _tx, mut expected) = replay_fixture();
    let peer = receiver(1);
    let mut rx = member(&mut manager, peer, 64, false, false);
    let first = first_page(&mut manager, &mut rx);
    let mut state: Inventory = first
        .announce
        .iter()
        .map(|row| (row.prefix, (row.peer, row.local_pref())))
        .collect();
    let cap = u32::try_from(first.announce.len()).unwrap();
    prepare(
        &mut manager,
        1,
        limit_config(&[(peer, Some(cap), None)], &[]),
    )
    .expect("the first page fits the limit");
    apply(&mut manager, 1, true).expect("the limit applies mid-replay");
    let advertised: Vec<Prefix> = first.announce.iter().map(|row| row.prefix).collect();
    let withheld = *expected
        .keys()
        .find(|prefix| !advertised.contains(prefix))
        .expect("a later page is withheld");
    let (withdrawn, upgraded, worsened) = (advertised[0], advertised[1], advertised[2]);
    expected.remove(&withdrawn);
    expected.remove(&withheld);
    expected.insert(upgraded, (peer_v4(OTHER), 200));
    publish_routes(&mut manager, SOURCE, Vec::new(), vec![withdrawn, withheld]);
    publish_routes(
        &mut manager,
        OTHER,
        vec![route(upgraded, OTHER, 200), route(worsened, OTHER, 50)],
        Vec::new(),
    );
    drop(first);
    assert_eq!(settle_paged(&mut manager, peer, &mut rx, &mut state), 1);
    assert_eq!(state.len(), usize::try_from(cap).unwrap());
    for (prefix, row) in &state {
        assert_eq!(expected.get(prefix), Some(row), "{prefix}");
    }
    assert!(!state.contains_key(&withdrawn));
    assert!(!state.contains_key(&withheld));
    assert_eq!(state.get(&upgraded), Some(&(peer_v4(OTHER), 200)));
    assert_eq!(state.get(&worsened), Some(&(peer_v4(SOURCE), 100)));
    let row = manager
        .outbound_prefix_limit_rows(peer)
        .into_iter()
        .find(|row| row.family == "ipv4_unicast")
        .expect("the limited member reports its IPv4 row");
    assert_eq!((row.usage, row.limit), (u64::from(cap), Some(cap)));
    // One page returns at most 1,000 of the client's rows.
    let mut listed: Inventory = BTreeMap::new();
    let (mut after, mut version) = (None, None);
    loop {
        let (reply, mut response) = oneshot::channel();
        manager.handle_query_routes_page_versioned(
            RouteQueryScope::Advertised { peer },
            None,
            after,
            version,
            10_000,
            reply,
        );
        let page = response.try_recv().unwrap().unwrap();
        assert_eq!(page.total, u64::from(cap));
        for route in &page.routes {
            let row = (route.peer, route.local_pref());
            assert!(listed.insert(route.prefix, row).is_none());
        }
        if !page.has_more {
            break;
        }
        after = page.routes.last().map(route_query_key);
        version = Some(page.version);
    }
    assert_eq!(listed, state);
}

// Because a batched turn empties 1,024 queued withdrawals in one turn, three
// subsequent versions of another key fit in the ordered log and emit in order
// (where single-entry draining would have coalesced the later versions into
// one repair). Per-key order and final state stay exact.
#[tokio::test(start_paused = true)]
async fn emptied_log_preserves_order_for_later_versions() {
    let (mut manager, _tx, mut expected) = replay_fixture();
    let peer = receiver(1);
    let mut rx = member(&mut manager, peer, 1, false, false);
    let first = first_page(&mut manager, &mut rx);
    let mut state: Inventory = first
        .announce
        .iter()
        .map(|row| (row.prefix, (row.peer, row.local_pref())))
        .collect();
    let key = first.announce[0].prefix;
    let withdrawals: Vec<Prefix> = expected
        .keys()
        .copied()
        .filter(|&p| p != key)
        .take(1024)
        .collect();
    for &p in &withdrawals {
        expected.remove(&p);
    }
    publish_routes(&mut manager, SOURCE, Vec::new(), withdrawals);
    drop(first);

    // One writer turn drains all 1,024 withdrawals.
    manager.wake_initial_member_replay();
    assert!(manager.service_initial_member_replay());
    while let Ok(page) = rx.try_recv() {
        for &(p, _) in page.unicast_withdrawals() {
            assert!(state.remove(&p).is_some());
        }
    }
    assert!(!manager.initial_member_replay_has_ordered_change(peer));

    // Publish three successive versions of `key` before the next writer turn.
    for lp in [210, 220, 230] {
        publish_routes(&mut manager, OTHER, vec![route(key, OTHER, lp)], Vec::new());
    }
    expected.insert(key, (peer_v4(OTHER), 230));

    let mut versions = Vec::new();
    let mut eor = false;
    for _ in 0..64 {
        manager.wake_initial_member_replay();
        manager.service_initial_member_replay();
        while let Ok(page) = rx.try_recv() {
            for &(p, _) in page.unicast_withdrawals() {
                assert!(state.remove(&p).is_some());
            }
            for row in page.announce.iter() {
                state.insert(row.prefix, (row.peer, row.local_pref()));
                if row.prefix == key {
                    versions.push(row.local_pref());
                }
            }
            eor |= !page.end_of_rib.is_empty();
        }
        if eor {
            break;
        }
    }
    assert!(eor);
    assert_eq!(versions, [210, 220, 230]);
    assert_eq!(state, expected);
}

fn queue_two_split_batches(
    manager: &mut RibManager,
    expected: &mut Inventory,
    repeated: Prefix,
    batch1: &[Prefix],
    batch2: &[Prefix],
) {
    publish_routes(
        manager,
        SOURCE,
        batch1.iter().map(|&k| route(k, SOURCE, 210)).collect(),
        vec![repeated],
    );
    let mut ann2: Vec<_> = batch2.iter().map(|&k| route(k, SOURCE, 220)).collect();
    ann2.push(route(repeated, SOURCE, 250));
    publish_routes(manager, SOURCE, ann2, Vec::new());
    for &k in batch1 {
        expected.insert(k, (peer_v4(SOURCE), 210));
    }
    for &k in batch2 {
        expected.insert(k, (peer_v4(SOURCE), 220));
    }
    expected.insert(repeated, (peer_v4(SOURCE), 250));
}

// A writer that fills mid-log parks cleanly with remaining batches intact and
// resumes in exact per-key order.
#[tokio::test(start_paused = true)]
async fn writer_fills_mid_logged_drain_parks_and_resumes_cleanly() {
    // Full writer mid-log.
    let (mut manager, _tx, mut expected) = replay_fixture();
    let peer = receiver(1);
    let mut rx = member(&mut manager, peer, 1, false, false);
    let first = first_page(&mut manager, &mut rx);
    let mut state: Inventory = first
        .announce
        .iter()
        .map(|row| (row.prefix, (row.peer, row.local_pref())))
        .collect();
    let sent: Vec<Prefix> = state.keys().copied().collect();
    let repeated = sent[0];
    queue_two_split_batches(
        &mut manager,
        &mut expected,
        repeated,
        &sent[1..65],
        &sent[65..129],
    );
    let builds = manager.adj_rib_out_commit_stats.resync_builds;
    drop(first);

    manager.wake_initial_member_replay();
    assert!(manager.service_initial_member_replay());
    manager.service_initial_member_replay();
    assert!(manager.initial_member_replays.parked());
    assert!(manager.initial_member_replay_has_ordered_change(peer));

    let batch1 = rx.try_recv().expect("first logged batch");
    let mut key_events = vec![Some((peer_v4(SOURCE), 100))];
    for &(p, _) in batch1.unicast_withdrawals() {
        assert!(state.remove(&p).is_some());
        if p == repeated {
            key_events.push(None);
        }
    }
    for row in batch1.announce.iter() {
        state.insert(row.prefix, (row.peer, row.local_pref()));
        if row.prefix == repeated {
            key_events.push(Some((row.peer, row.local_pref())));
        }
    }
    assert_eq!(key_events, [Some((peer_v4(SOURCE), 100)), None]);
    drop(batch1);

    let mut eor = false;
    for _ in 0..64 {
        manager.wake_initial_member_replay();
        manager.service_initial_member_replay();
        while let Ok(page) = rx.try_recv() {
            for &(p, _) in page.unicast_withdrawals() {
                assert!(state.remove(&p).is_some());
            }
            for row in page.announce.iter() {
                state.insert(row.prefix, (row.peer, row.local_pref()));
                if row.prefix == repeated {
                    key_events.push(Some((row.peer, row.local_pref())));
                }
            }
            eor |= !page.end_of_rib.is_empty();
        }
        if eor {
            break;
        }
    }
    assert!(eor && state == expected && manager.adj_rib_out_commit_stats.resync_builds == builds);
    assert_eq!(
        key_events,
        [
            Some((peer_v4(SOURCE), 100)),
            None,
            Some((peer_v4(SOURCE), 250))
        ]
    );
}

// A peer flap mid-drain aborts the retired replay and delivers the full
// current table on the replacement session.
#[tokio::test(start_paused = true)]
async fn peer_flap_mid_logged_drain_aborts_and_replays_current_table() {
    let peer = receiver(1);
    let (mut manager, tx, mut expected) = replay_fixture();
    let mut old_rx = member(&mut manager, peer, 1, false, false);
    let first = first_page(&mut manager, &mut old_rx);
    let sent: Vec<Prefix> = first.announce.iter().map(|r| r.prefix).collect();
    queue_two_split_batches(
        &mut manager,
        &mut expected,
        sent[0],
        &sent[1..65],
        &sent[65..129],
    );
    drop(first);
    manager.wake_initial_member_replay();
    assert!(manager.service_initial_member_replay());
    assert!(manager.initial_member_replay_has_ordered_change(peer));
    let in_flight = old_rx.try_recv().expect("first logged batch");

    manager.handle_update(RibUpdate::PeerDown {
        peer,
        session_id: 7,
    });
    assert!(!manager.is_initial_member_replay(peer));
    let (new_out, mut new_rx) = mpsc::channel(64);
    let mut up = test_peer_up(peer, 8, new_out);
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
    drop(in_flight);

    let actor = tokio::spawn(manager.run_actor());
    assert_initial(&mut new_rx, &expected, &[FAMILY]).await;
    assert!(old_rx.try_recv().is_err());
    drop(tx);
    let manager = actor.await.unwrap();
    assert!(!manager.dirty_peers.contains(&peer) && old_rx.is_empty() && new_rx.is_empty());
}

// An action-only update that is wire-equivalent must be suppressed for an
// admitted key during the ordered replay. The snapshot needed to prove wire
// equivalence is captured for that admitted change itself, even when it is the
// only change in the envelope.
#[tokio::test(start_paused = true)]
async fn admitted_action_only_equivalent_replay_change_is_suppressed() {
    use crate::manager::tests::exportability::MockExactExportEncoder;
    use crate::manager::tests::update_groups::deny_statement;
    use rustbgpd_policy::{NextHopAction, Policy, PolicyAction, PolicyChain};

    let (mut manager, _tx, expected) = replay_fixture();
    let peer = receiver(1);
    manager.handle_update(RibUpdate::SetPeerExportEncoder {
        peer,
        session_id: 7,
        encoder: MockExactExportEncoder::equivalent_next_hop_actions(1),
    });
    let mut permit = deny_statement(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0));
    permit.prefix = None;
    permit.action = PolicyAction::Permit;
    permit.modifications.set_local_pref = Some(100);
    let mut high = permit.clone();
    high.match_local_pref_ge = Some(200);
    high.modifications.set_next_hop = Some(NextHopAction::Self_);
    let policy = PolicyChain::new(vec![Policy {
        entries: vec![high, permit],
        default_action: PolicyAction::Deny,
    }]);
    let mut rx = member_with(&mut manager, peer, 64, Some(policy), false);
    let first = first_page(&mut manager, &mut rx);
    let key = first.announce[0].prefix;
    let mut seen: BTreeSet<_> = first.announce.iter().map(|row| row.prefix).collect();
    manager.handle_update(test_routes_received(
        peer_v4(SOURCE),
        vec![route(key, SOURCE, 200)],
    ));
    drain_route_chunks(&mut manager);
    assert!(manager.initial_member_replay_has_ordered_change(peer));
    drop(first);

    let mut eor = false;
    for _ in 0..32 {
        manager.wake_initial_member_replay();
        manager.service_initial_member_replay();
        while let Ok(page) = rx.try_recv() {
            assert!(page.unicast_withdrawals().next().is_none());
            for row in page.announce.iter() {
                assert!(
                    seen.insert(row.prefix),
                    "wire-equivalent action replayed a prior key"
                );
            }
            if !page.end_of_rib.is_empty() {
                assert_eq!(page.end_of_rib, [FAMILY]);
                eor = true;
            }
        }
        if eor {
            break;
        }
    }
    assert!(eor, "no End-of-RIB");
    assert_eq!(seen, expected.keys().copied().collect());
}
