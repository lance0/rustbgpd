//! Per-poll work for the first route-server member, including a single busy prefix.

use std::future::{Future, poll_fn};

use rustbgpd_policy::{NextHopAction, Policy, PolicyAction, PolicyChain};

use super::policy_work::{Build, Counts, snapshot};
use super::*;

const RS_ASN: u32 = 65_000;
const CLIENT_ASN: u32 = 64_512;
const PAGE: usize = crate::loc_rib::REGISTRATION_PAGE_SIZE;
const CANDIDATE_BUDGET: usize = 128;

// Construction checkpoints include per-prefix work. Count the inner candidate
// operations and storage growth in the poll where they occurred.
const WORK: &[&str] = &[
    "discovery",
    "first_group_repairs",
    "first_pcb_gathered",
    "first_pcb_source_probes",
    "first_pcb_comparisons",
    "first_pcb_rank_moves",
    "first_pcb_rank_retired",
    "first_pcb_consumed",
    "first_pcb_eval_calls",
    "first_pcb_fallback_appends",
    "pcb_fallback_projection_visits",
    "pcb_rs_index_keys",
    "pcb_rs_fallback_search",
    "pcb_committed_prefixes",
    "pcb_fallback_retired_rows",
    "group_build_checkpoints",
    "group_build_rehashed",
    "group_build_growing_slots",
    "group_source_writes",
    "group_denials_written",
    "group_denials_removed",
];

// The member's paced replay after the build publishes.
const REPLAY: &[&str] = &[
    "initial_member_replay_visits",
    "initial_member_replay_units",
];

// Every stage that spends the poll's candidate budget, each counted at most
// once per unit charged. One poll may combine several prefixes.
const CHARGED: &[&str] = &[
    "first_pcb_gathered",
    "first_pcb_comparisons",
    "first_pcb_consumed",
    "first_pcb_rank_retired",
    "pcb_fallback_projection_visits",
    "pcb_fallback_retired_rows",
    "pcb_committed_prefixes",
    "group_denials_written",
    "group_denials_removed",
];

fn seed(manager: &mut RibManager, prefix_count: u16, paths_per_prefix: u32) {
    seed_crowded_prefixes(manager, prefix_count, paths_per_prefix, CLIENT_ASN);
    assert_eq!(manager.loc_rib.len(), usize::from(prefix_count));
}

pub(super) fn seed_crowded_prefixes(
    manager: &mut RibManager,
    prefix_count: u16,
    paths_per_prefix: u32,
    client_asn: u32,
) {
    // Every path from SOURCE beats OTHER in the Loc-RIB, and every one is
    // suppressed toward this member by a 0:CLIENT_ASN control community.
    let prefix = prefixes(0)[0];
    let mut preferred = route(prefix, SOURCE, 200);
    crate::attr_set::AttrSet::edit(&mut preferred.attributes, |attributes| {
        attributes.push(rustbgpd_wire::PathAttribute::Communities(vec![client_asn]));
    });
    let alternate = route(prefix, OTHER, 100);
    for (template, count) in [(preferred, paths_per_prefix - 1), (alternate, 1)] {
        let mut input = Vec::new();
        for i in 0..prefix_count {
            for path_id in 0..count {
                let mut row = template.clone();
                row.prefix = prefixes(i)[0];
                row.path_id = path_id;
                input.push(row);
            }
        }
        manager.handle_update(test_routes_received(template.peer, input));
        drain_route_chunks(manager);
    }
    assert_eq!(manager.loc_rib.get(&prefix).unwrap().peer, peer_v4(SOURCE));
}

async fn cold_server(prefix_count: u16, paths_per_prefix: u32) -> Build {
    cold_server_with(prefix_count, paths_per_prefix, false, None).await
}

/// Denies the paths that win in the Loc-RIB. The rest get a community and a
/// next hop, so every permitted row fills the policy side tables as well.
fn deny_preferred() -> PolicyChain {
    let any = Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0);
    let mut deny = super::super::update_groups::deny_statement(any);
    deny.prefix = None;
    deny.match_local_pref_ge = Some(150);
    let mut permit = super::super::update_groups::deny_statement(any);
    permit.prefix = None;
    permit.action = PolicyAction::Permit;
    permit.modifications.communities_add.push(0xfde9_0007);
    permit.modifications.set_next_hop = Some(NextHopAction::Specific(IpAddr::V4(OTHER)));
    PolicyChain::new(vec![Policy {
        entries: vec![deny, permit],
        default_action: PolicyAction::Deny,
    }])
}

/// `reconcile` forces an outbound refresh once the member's first replay row
/// arrives, so the replay rescans and sweeps its proof in pages.
#[expect(
    clippy::too_many_lines,
    reason = "one actor run with its per-poll checks"
)]
async fn cold_server_with(
    prefix_count: u16,
    paths_per_prefix: u32,
    reconcile: bool,
    policy: Option<PolicyChain>,
) -> Build {
    let (mut manager, tx, _) = fixture(0);
    // Offer the paced initial replay at every size this test builds.
    manager.initial_member_replays.min_routes = Some(0);
    seed(&mut manager, prefix_count, paths_per_prefix);
    let peer = receiver(1);
    manager.handle_update(RibUpdate::SetPeerRsControl {
        peer,
        session_id: 1,
        rs_control_asn: Some(RS_ASN),
    });
    let (out, mut rx) = mpsc::channel(64);
    let mut up = test_peer_up(peer, 1, out);
    let RibUpdate::PeerUp {
        peer_asn,
        per_client_best,
        export_policy,
        ..
    } = &mut up
    else {
        unreachable!()
    };
    *peer_asn = CLIENT_ASN;
    *per_client_best = true;
    let denying = policy.is_some();
    *export_policy = policy;
    tx.try_send(up).unwrap();
    let mut tx = Some(tx);
    let mut actor = Box::pin(manager.run_actor());
    let mut build = Build::default();
    let mut charged = Build::default();
    let mut replay = Build::default();
    let mut seen = HashSet::new();
    let mut markers = Vec::new();
    let mut refreshed = !reconcile;
    let manager = poll_fn(|cx| {
        let before = snapshot();
        let result = actor.as_mut().poll(cx);
        let after = snapshot();
        let moved = |stage: &&str| after.get(*stage) != before.get(*stage);
        replay.record(&before, after.clone(), REPLAY);
        // A paced replay poll's fallback searches are the replay's own. The
        // build's last poll can also start a one-turn replay of a small table.
        if !REPLAY.iter().any(moved) || CHARGED.iter().any(moved) {
            charged.record(&before, after.clone(), CHARGED);
            build.record(&before, after, WORK);
        }
        while let Ok(update) = rx.try_recv().map(delivered) {
            assert!(update.unicast_withdrawals().next().is_none());
            for row in update.announce.iter() {
                assert_eq!(markers.first(), None, "route after End-of-RIB");
                assert_eq!(
                    (row.peer, row.next_hop),
                    (peer_v4(OTHER), IpAddr::V4(OTHER))
                );
                // A reconcile resends the rows its rescan visits.
                assert!(seen.insert(row.prefix) || reconcile);
            }
            markers.extend(update.end_of_rib.iter().copied());
        }
        if !refreshed && !seen.is_empty() {
            refreshed = true;
            let (sender, _) = oneshot::channel();
            let tx = tx.as_ref().expect("input open");
            tx.try_send(RibUpdate::RefreshPeerOutbound {
                peer,
                reply: sender,
                done: None,
            })
            .unwrap();
            cx.waker().wake_by_ref();
        }
        if !markers.is_empty() && tx.take().is_some() {
            cx.waker().wake_by_ref();
        }
        result
    })
    .await;
    assert!(manager.grouped_member_of(peer).is_some());
    assert_eq!(markers, [(Afi::Ipv4, Safi::Unicast)]);
    assert_eq!(seen, (0..prefix_count).map(|i| prefixes(i)[0]).collect());
    for stage in [
        "first_pcb_gathered",
        "first_pcb_consumed",
        "first_pcb_eval_calls",
    ] {
        assert_eq!(
            build.total.get(stage).copied().unwrap_or(0),
            usize::from(prefix_count) * usize::try_from(paths_per_prefix).unwrap(),
            "{stage}"
        );
    }
    assert_replay_pages(&replay, prefix_count, paths_per_prefix, !denying);
    assert!(
        charged.peak["work_units"] <= CANDIDATE_BUDGET,
        "{:?}",
        charged.peak
    );
    if denying {
        let stats = manager.export_policy_counters[&peer].snapshot();
        let prefixes = u64::from(prefix_count);
        assert_eq!(
            (
                stats.export_policy_routes_permitted,
                stats.export_policy_routes_denied
            ),
            // The replay counts the table once, also when a refresh turns it
            // into a reconcile.
            (prefixes, prefixes * u64::from(paths_per_prefix - 1))
        );
        return build;
    }
    assert!(build.total["first_pcb_fallback_appends"] > 0);
    assert!(build.total["pcb_rs_index_keys"] >= usize::from(prefix_count));
    build
}

fn assert_replay_pages(replay: &Build, prefix_count: u16, paths_per_prefix: u32, suppressed: bool) {
    if usize::from(prefix_count) <= PAGE {
        // A table below the paging threshold replays in one turn.
        assert_eq!(
            replay.peak.get("initial_member_replay_visits").copied(),
            Some(usize::from(prefix_count))
        );
        return;
    }
    // The replay pages the table too: one page of keys per poll, and one
    // page of units counting each fallback row a key's RS view searched,
    // beyond the poll's last key.
    let paths = usize::try_from(paths_per_prefix).unwrap();
    assert!(replay.polls > 1, "{replay:?}");
    assert!(
        replay.peak["initial_member_replay_visits"] <= PAGE,
        "{replay:?}"
    );
    assert!(
        // A key costs one unit plus at most paths - 1 fallback rows.
        // A poll already at PAGE cannot start that last key.
        replay.peak["initial_member_replay_units"] < PAGE + paths,
        "{replay:?}"
    );
    assert!(replay.total["initial_member_replay_units"] >= usize::from(prefix_count));
    // Every key's winner is suppressed toward the member, so each slot
    // searches its fallback rows. The unit budget bounds those searches.
    let searches = |counts: &Counts| counts.get("pcb_rs_fallback_search").copied().unwrap_or(0);
    assert!(searches(&replay.peak) <= PAGE + paths, "{replay:?}");
    assert!(
        !suppressed || searches(&replay.total) >= usize::from(prefix_count),
        "{replay:?}"
    );
}

async fn check_growth(small: (u16, u32), large: (u16, u32)) {
    let a = cold_server(small.0, small.1).await;
    let b = cold_server(large.0, large.1).await;
    eprintln!("prefixes × paths {small:?}: {a:?}\nprefixes × paths {large:?}: {b:?}");
    assert!(
        b.polls > a.polls,
        "{small:?}: {}, {large:?}: {}",
        a.polls,
        b.polls
    );
    for build in [a, b] {
        assert!(build.peak["work_units"] <= 16 * PAGE, "{:?}", build.peak);
        assert!(build.peak["discovery"] <= PAGE);
        for stage in [
            "first_pcb_gathered",
            "first_pcb_source_probes",
            "first_pcb_consumed",
            "first_pcb_eval_calls",
            "first_pcb_comparisons",
            "first_pcb_fallback_appends",
            "pcb_fallback_projection_visits",
            "pcb_committed_prefixes",
        ] {
            assert!(
                build.peak.get(stage).copied().unwrap_or(0) <= CANDIDATE_BUDGET,
                "{stage}: {:?}",
                build.peak
            );
        }
        // A rank move accompanies a sift comparison or installs the selected
        // root. Small unindexed fallback lists can visit the old and new slot.
        assert!(
            build.peak.get("first_pcb_rank_moves").copied().unwrap_or(0) <= 2 * CANDIDATE_BUDGET
        );
        assert!(
            build
                .peak
                .get("pcb_rs_fallback_search")
                .copied()
                .unwrap_or(0)
                <= 2 * CANDIDATE_BUDGET
        );
        assert!(build.peak["pcb_rs_index_keys"] <= PAGE, "{:?}", build.peak);
    }
}

#[tokio::test]
async fn pcb_cold_build_bounds_broad_table_work_per_poll() {
    Box::pin(check_growth((8_192, 2), (32_768, 2))).await;
}

#[tokio::test]
async fn pcb_cold_build_bounds_crowded_prefix_work_per_poll() {
    Box::pin(check_growth((1, 8_192), (1, 32_768))).await;
}

// Crowded prefixes resolve the member's slot through hundreds of fallback
// rows. A page of such keys must spread across polls, not search every row
// of a page in one.
#[tokio::test]
async fn pcb_replay_bounds_fallback_searches_per_poll() {
    cold_server(2_048, 32).await;
}

// A reconcile's proof sweep checks each admitted key's slot, which for these
// keys searches every fallback row. It spends the same unit budget.
#[tokio::test]
async fn pcb_reconcile_bounds_fallback_searches_per_poll() {
    let reconciles = || {
        crate::manager::slice_timing::group_work()
            .get("initial_replay_reconciles")
            .copied()
            .unwrap_or(0)
    };
    let before = reconciles();
    cold_server_with(2_048, 32, true, None).await;
    assert_eq!(reconciles() - before, 1);
}

// An export policy is evaluated per candidate, and a denied path is stored.
// Both spend the poll's candidate budget: 199 denied paths ahead of the one
// permitted path of a prefix take more polls, not a longer one.
#[tokio::test]
async fn pcb_cold_build_bounds_policy_evaluations_per_poll() {
    let small = cold_server_with(1_024, 2, false, Some(deny_preferred())).await;
    for (prefixes, paths) in [(4_096, 2), (512, 200), (1, 8_192)] {
        let large = cold_server_with(prefixes, paths, false, Some(deny_preferred())).await;
        assert!(large.polls > small.polls, "{prefixes} x {paths}: {large:?}");
        for stage in ["first_pcb_eval_calls", "group_denials_written"] {
            assert!(
                (1..=CANDIDATE_BUDGET).contains(&large.peak[stage]),
                "{prefixes} x {paths} {stage}: {:?}",
                large.peak
            );
        }
    }
}

// A refresh turns the replay of such a table into a paged reconcile.
#[tokio::test]
async fn pcb_reconcile_with_a_policy_goes_out_in_pages() {
    cold_server_with(2_048, 8, true, Some(deny_preferred())).await;
}

// The totals by source and label follow a published table. A live change
// touches them once per path that it stages again, whatever the number of
// clients and prefixes.
#[test]
fn a_live_change_counts_each_denied_path_of_its_prefix_once() {
    const PATHS: u32 = 200;
    let run = |prefix_count: u16, clients: u8| {
        let (mut manager, _tx, _) = fixture(0);
        seed(&mut manager, prefix_count, PATHS);
        let policy = deny_preferred();
        let mut writers = Vec::new();
        for n in 1..=clients {
            let (out, rx) = mpsc::channel(4_096);
            writers.push(rx);
            let mut up = test_peer_up(receiver(n), 1, out);
            let RibUpdate::PeerUp {
                peer_asn,
                per_client_best,
                export_policy,
                ..
            } = &mut up
            else {
                unreachable!()
            };
            *peer_asn = CLIENT_ASN + u32::from(n);
            *per_client_best = true;
            *export_policy = Some(policy.share());
            manager.handle_update(up);
            finish(&mut manager);
        }
        let group = |n| manager.grouped_member_of(receiver(n)).unwrap();
        assert_eq!(group(1), group(clients));
        let before = snapshot();
        let mut row = route(prefixes(0)[0], SOURCE, 210);
        row.path_id = 5;
        manager.handle_update(test_routes_received(row.peer, vec![row]));
        drain_route_chunks(&mut manager);
        let after = snapshot();
        for group in manager.group_ribs.values() {
            group.assert_denial_counts();
        }
        ["denial_totals_added", "denial_totals_removed"]
            .map(|stage| after[stage] - before.get(stage).copied().unwrap_or(0))
    };
    let denied = PATHS as usize - 1;
    for (prefixes, clients) in [(4, 1), (64, 1), (4, 8), (64, 8)] {
        assert_eq!(
            run(prefixes, clients),
            [denied; 2],
            "{prefixes} prefixes, {clients} clients"
        );
    }
}

fn register(manager: &mut RibManager, n: u8, asn: u32) -> mpsc::Receiver<OutboundRouteUpdate> {
    let peer = receiver(n);
    manager.handle_update(RibUpdate::SetPeerRsControl {
        peer,
        session_id: 1,
        rs_control_asn: Some(RS_ASN),
    });
    let (out, rx) = mpsc::channel(1 << 16);
    let mut up = test_peer_up(peer, 1, out);
    let RibUpdate::PeerUp {
        peer_asn,
        per_client_best,
        ..
    } = &mut up
    else {
        unreachable!()
    };
    *peer_asn = asn;
    *per_client_best = true;
    manager.handle_update(up);
    rx
}

fn settle(manager: &mut RibManager) {
    for _ in 0..100_000 {
        if manager.pending_initial_registrations.is_empty() && manager.first_group_build.is_none() {
            return;
        }
        manager.advance_pending_initial_registration();
    }
    panic!("registration did not settle");
}

// A candidate-only withdrawal of a crowded prefix while its rank is partial
// must restart the rank, never dereference the withdrawn path.
#[test]
fn crowded_candidate_withdrawal_mid_rank_restarts_the_rank() {
    let (mut manager, _tx, _) = fixture(0);
    seed(&mut manager, 1, 4_096);
    let prefix = prefixes(0)[0];
    let winner = manager.loc_rib.get(&prefix).unwrap().path_id;
    let mut rx = register(&mut manager, 1, CLIENT_ASN);
    assert!(manager.first_group_build.is_some());
    for _ in 0..20 {
        manager.advance_first_group_build();
    }
    assert!(
        manager.first_group_build.is_some(),
        "rank finished too early"
    );
    // Withdraw every SOURCE path except the Loc-RIB winner: no Loc-RIB write.
    let mut received = test_routes_received(peer_v4(SOURCE), vec![]);
    let RibUpdate::RoutesReceived { withdrawn, .. } = &mut received else {
        unreachable!()
    };
    withdrawn.extend((0..4_095).filter(|&id| id != winner).map(|id| (prefix, id)));
    manager.handle_update(received);
    drain_route_chunks(&mut manager);
    assert_eq!(manager.loc_rib.get(&prefix).unwrap().path_id, winner);
    settle(&mut manager);
    assert!(manager.grouped_member_of(receiver(1)).is_some());
    let mut seen = Vec::new();
    while let Ok(update) = rx.try_recv().map(delivered) {
        for row in update.announce.iter() {
            seen.push((row.prefix, row.peer));
        }
    }
    assert_eq!(seen, [(prefix, peer_v4(OTHER))]);
}

/// A partial per-client-best rank must not advance during a source departure:
/// the departing table is detached before its last path is retired, so the
/// rank would dereference candidates that are already gone.
#[test]
fn crowded_pcb_build_waits_through_source_departure() {
    let (mut manager, _tx, _) = fixture(0);
    seed(&mut manager, 1, 4_097);
    let prefix = prefixes(0)[0];
    let mut rx = register(&mut manager, 1, CLIENT_ASN);
    assert!(manager.first_group_build.is_some());
    for _ in 0..20 {
        manager.advance_first_group_build();
    }
    assert!(
        manager.first_group_build.is_some(),
        "rank finished too early"
    );

    manager.handle_update(RibUpdate::PeerDown {
        peer: peer_v4(SOURCE),
        session_id: 0,
    });
    assert!(
        manager.source_departure.is_some(),
        "4,096 source candidates leave a paged departure"
    );
    let mut turns = 0usize;
    while manager.source_departure.is_some() {
        manager.poll_source_departure_turn();
        turns += 1;
        assert!(turns < 10_000, "source departure did not finish");
    }
    assert!(
        manager.first_group_build.is_some(),
        "the PCB build waits for the departure"
    );

    settle(&mut manager);
    assert!(manager.grouped_member_of(receiver(1)).is_some());
    let mut seen = Vec::new();
    while let Ok(update) = rx.try_recv().map(delivered) {
        for row in update.announce.iter() {
            seen.push((row.prefix, row.peer));
        }
    }
    assert_eq!(seen, [(prefix, peer_v4(OTHER))]);
}

// An Adj-RIB-In write that bypasses candidate capture leaves a dangling rank
// identity. Release builds requeue the prefix; tests must still notice.
#[test]
#[should_panic(expected = "an Adj-RIB-In write skipped candidate capture")]
fn uncaptured_candidate_removal_is_caught_in_tests() {
    let (mut manager, _tx, _) = fixture(0);
    seed(&mut manager, 1, 4_096);
    let prefix = prefixes(0)[0];
    let winner = manager.loc_rib.get(&prefix).unwrap().path_id;
    let _rx = register(&mut manager, 1, CLIENT_ASN);
    for _ in 0..20 {
        manager.advance_first_group_build();
    }
    assert!(
        manager.first_group_build.is_some(),
        "rank finished too early"
    );
    let rib = manager.ribs.get_mut(&peer_v4(SOURCE)).unwrap();
    for id in (0..4_095).filter(|&id| id != winner) {
        rib.withdraw(&prefix, id);
    }
    settle(&mut manager);
}

/// Projection visits when a fenced release prepares the crowded prefix's
/// installed fallback list for both RS members.
fn release_projection_visits(paced: bool) -> usize {
    use crate::manager::update_groups::{PerClientBestPrefixStage, ReleaseFallback};
    let (mut manager, _tx, _) = fixture(0);
    if !paced {
        manager.first_group_build_min_routes = usize::MAX;
    }
    seed(&mut manager, 1, 300);
    let prefix = prefixes(0)[0];
    let _founder = register(&mut manager, 1, CLIENT_ASN);
    assert_eq!(manager.first_group_build.is_some(), paced);
    settle(&mut manager);
    let _member = register(&mut manager, 2, CLIENT_ASN + 1);
    settle(&mut manager);
    let gid = manager.grouped_member_of(receiver(1)).unwrap();
    assert_eq!(manager.grouped_member_of(receiver(2)), Some(gid));
    let visits = || {
        crate::manager::slice_timing::group_work()
            .get("pcb_fallback_projection_visits")
            .copied()
            .unwrap_or(0)
    };
    let before = visits();
    let (mut stage, mut progress) = (
        PerClientBestPrefixStage::default(),
        ReleaseFallback::default(),
    );
    let members = [receiver(1), receiver(2)];
    while !manager.prepare_release_fallback(gid, prefix, &members, &mut stage, &mut progress) {}
    visits() - before
}

// The paced founder's commit indexes only its own control context. A later
// fenced release must prepare every member's projection, as after a
// synchronous build, instead of trusting the founder-only result.
#[test]
fn paced_founder_projection_does_not_outlive_the_build() {
    let synchronous = release_projection_visits(false);
    let paced = release_projection_visits(true);
    assert!(synchronous > 0, "the release prepared no projection");
    assert_eq!(paced, synchronous);
}

/// Ingest of one 1,024-route chunk per build poll during a cold registration:
/// (paced builds lost to repair-log overflow, polls until joined, joined).
fn ingest_rounds(pcb: bool) -> (usize, usize, bool) {
    let (mut manager, _tx, _) = fixture(0);
    seed(&mut manager, 8_192, 2);
    let peer = receiver(1);
    if pcb {
        manager.handle_update(RibUpdate::SetPeerRsControl {
            peer,
            session_id: 1,
            rs_control_asn: Some(RS_ASN),
        });
    }
    let (out, _rx) = mpsc::channel(1 << 16);
    let mut up = test_peer_up(peer, 1, out);
    let RibUpdate::PeerUp {
        peer_asn,
        per_client_best,
        ..
    } = &mut up
    else {
        unreachable!()
    };
    *peer_asn = CLIENT_ASN;
    *per_client_best = pcb;
    manager.handle_update(up);
    assert!(manager.first_group_build.is_some());
    let (mut overflows, mut rounds) = (0, 0);
    for round in 0..2_000_u32 {
        if manager.first_group_build.is_none() && manager.pending_initial_registrations.is_empty() {
            break;
        }
        rounds += 1;
        if round < INGEST_ROUNDS {
            // OTHER takes or yields the Loc-RIB win on 1024 distinct prefixes.
            let pref = if round % 2 == 0 { 300 } else { 100 };
            let rows = (0..1024_u32)
                .map(|k| {
                    let i = u16::try_from((round * 1024 + k) % 8_192).unwrap();
                    route(prefixes(i)[0], OTHER, pref)
                })
                .collect();
            manager.handle_update(test_routes_received(peer_v4(OTHER), rows));
            drain_route_chunks(&mut manager);
        }
        let scanning =
            manager.first_group_build.is_some() && manager.first_group_retiring_slots().is_none();
        manager.advance_pending_initial_registration();
        let joined = manager.grouped_member_of(peer).is_some();
        if scanning
            && !joined
            && (manager.first_group_build.is_none()
                || manager.first_group_retiring_slots().is_some())
        {
            overflows += 1;
        }
    }
    let job = if pcb {
        "per_client_best_build"
    } else {
        "first_group_build"
    };
    let count = f64::from(u32::try_from(overflows).unwrap());
    let decisions: &[_] = if overflows == 0 {
        &[]
    } else {
        &[(job, "scan_repair_limit", count)]
    };
    crate::manager::tests::assert_paced_fallbacks(&manager.metrics, decisions);
    (overflows, rounds, manager.grouped_member_of(peer).is_some())
}

const INGEST_ROUNDS: u32 = 400;

// A route-server cold start: clients reconnect and send full tables while the
// first member builds. Overflow restarts are bounded; past the bound the
// founder takes the synchronous build while ingest continues.
#[test]
fn per_client_best_founder_joins_under_sustained_ingest() {
    let single = ingest_rounds(false);
    let (overflows, rounds, joined) = ingest_rounds(true);
    eprintln!("single-best (overflows, rounds, joined) = {single:?}");
    eprintln!("per-client-best = {:?}", (overflows, rounds, joined));
    let attempts = 2; // One retry, then synchronous registration.
    // An attempt overflows the 4,096-key log on its fifth 1,024-key chunk at
    // the latest; one poll retires the small partial table, one restarts.
    let bound = attempts * (4_096 / 1_024 + 1 + 2) + 1;
    assert!(joined);
    assert_eq!(overflows, attempts);
    assert!(rounds <= bound, "{rounds} polls > {bound}");
    assert!(
        rounds < INGEST_ROUNDS as usize,
        "joined only after ingest ended"
    );
}

fn delivered_rows(rx: &mut mpsc::Receiver<OutboundRouteUpdate>) -> Vec<(Prefix, PeerId)> {
    let mut seen = Vec::new();
    while let Ok(update) = rx.try_recv().map(delivered) {
        seen.extend(update.announce.iter().map(|row| (row.prefix, row.peer)));
    }
    seen
}

// A losing path of a crowded prefix that changes every poll discards each
// partial rank, and its repairs coalesce to one key, so the log never
// overflows. The founder must still join while the churn continues.
#[test]
fn crowded_prefix_losing_path_churn_still_joins() {
    use crate::manager::first_group_build::RANK_DISCARDS_BEFORE_FORCED;
    let (mut manager, _tx, _) = fixture(0);
    seed(&mut manager, 1, 4_096);
    let prefix = prefixes(0)[0];
    let mut rx = register(&mut manager, 1, CLIENT_ASN);
    assert!(manager.first_group_build.is_some());
    let mut polls = 0;
    for round in 0..2_000_u32 {
        if manager.grouped_member_of(receiver(1)).is_some() {
            break;
        }
        let losing = route(prefix, OTHER, 100 + round % 2);
        manager.handle_update(test_routes_received(peer_v4(OTHER), vec![losing]));
        drain_route_chunks(&mut manager);
        assert_eq!(manager.loc_rib.get(&prefix).unwrap().peer, peer_v4(SOURCE));
        manager.advance_pending_initial_registration();
        polls += 1;
    }
    eprintln!("joined after {polls} polls of churn");
    assert!(
        manager.grouped_member_of(receiver(1)).is_some(),
        "never joined"
    );
    // Discovery, one partial rank per allowed discard, then the forced rank
    // and publication in one poll, with one poll of slack.
    let bound = 1 + usize::from(RANK_DISCARDS_BEFORE_FORCED) + 2;
    assert!(polls <= bound, "{polls} polls > {bound}");
    assert_eq!(delivered_rows(&mut rx), [(prefix, peer_v4(OTHER))]);
}

// The only visible path alternates between two preferences, but never
// wins in the Loc-RIB. Change A while B ranks and vice versa: neither the
// per-key discard count nor the number of queued keys has to grow.
async fn alternating_hidden_path_churn(paths: u32, gap: usize, messages: u16) {
    use crate::ingest_budget::{FleetIngest, IngestBudget};

    const ROWS: u16 = 6_000;
    let (mut manager, tx, _) = fixture(ROWS);
    manager.initial_member_replays.min_routes = None;
    seed_crowded_prefixes(&mut manager, 2, paths, CLIENT_ASN);
    let mut rx = register(&mut manager, 1, CLIENT_ASN);
    assert!(manager.first_group_build.is_some());
    let mut actor = Box::pin(manager.run_actor());
    let mut tx = Some(tx);
    let budget = IngestBudget::new();
    let fleet = FleetIngest::new();
    let mut sent = 0_u16;
    let mut polls = 0_usize;
    let mut seen = HashSet::new();
    let mut first = None;
    let mut markers = Vec::new();
    let manager = poll_fn(|cx| {
        assert!(
            polls < 2 * gap * usize::from(messages),
            "join did not settle"
        );
        if sent < messages && polls.is_multiple_of(gap) {
            let prefix = prefixes(sent % 2)[0];
            let losing = route(prefix, OTHER, 101 + u32::from((sent / 2) % 2));
            let mut update = test_routes_received(peer_v4(OTHER), vec![losing]).metered(&budget);
            let credit = fleet.rows_needed(&update);
            if credit != 0 {
                assert!(fleet.admit_or_queue(&mut update, credit).is_none());
            }
            tx.as_ref().unwrap().try_send(update).unwrap();
            sent += 1;
        }
        polls += 1;
        let result = actor.as_mut().poll(cx);
        while let Ok(update) = rx.try_recv().map(delivered) {
            assert!(update.unicast_withdrawals().next().is_none());
            for row in update.announce.iter() {
                first.get_or_insert((polls, sent));
                let alternate = [prefixes(0)[0], prefixes(1)[0]].contains(&row.prefix);
                assert_eq!(row.peer, peer_v4(if alternate { OTHER } else { SOURCE }));
                seen.insert(row.prefix);
            }
            for &family in &update.end_of_rib {
                assert_eq!(seen.len(), usize::from(ROWS));
                markers.push((family, polls, sent));
            }
        }
        if sent == messages && budget.unfinished() == 0 && !markers.is_empty() {
            tx.take();
        }
        cx.waker().wake_by_ref();
        result
    })
    .await;
    assert!(manager.grouped_member_of(receiver(1)).is_some());
    assert_eq!(seen, (0..ROWS).map(|i| prefixes(i)[0]).collect());
    assert_eq!(markers.len(), 1);
    assert_eq!(markers[0].0, DUAL[0]);
    eprintln!("{paths} paths: first {first:?}, End-of-RIB {markers:?}");
    assert_paced_fallbacks_where(
        &manager.metrics,
        |job| job == "per_client_best_build",
        &[("per_client_best_build", "lag", 1.0)],
    );
    assert!(
        markers[0].2 < messages,
        "{paths} paths: first (poll, sent) = {first:?}, End-of-RIB = {markers:?}; waited out the feed"
    );
}

// Fixed producer schedules, independent of discovery order and output.
// A gap near one repair plus the two input polls keeps the tail alive.
#[tokio::test(start_paused = true)]
async fn actor_delivers_first_table_during_alternating_hidden_path_churn() {
    Box::pin(alternating_hidden_path_churn(128, 18, 384)).await;
}

#[tokio::test(start_paused = true)]
async fn actor_delivers_first_table_during_crowded_hidden_path_churn() {
    Box::pin(alternating_hidden_path_churn(1_024, 176, 96)).await;
}

// Discovery has handed its last page to the ranker. Leave a full repair
// log behind it. Even the first eight crowded keys alone exceed a burst.
fn lagging_founder(
    keys: u16,
) -> (
    RibManager,
    mpsc::Sender<RibUpdate>,
    mpsc::Receiver<OutboundRouteUpdate>,
) {
    let (mut m, tx, _) = fixture(0);
    let rx = lag_founder(&mut m, keys);
    (m, tx, rx)
}

fn lag_founder(m: &mut RibManager, keys: u16) -> mpsc::Receiver<OutboundRouteUpdate> {
    seed(m, keys, 1_024);
    let rx = register(m, 1, CLIENT_ASN);
    m.advance_first_group_build();
    assert!(m.loc_rib.registration_discovery_finished());
    let rows = (0..u16::try_from(crate::loc_rib::REGISTRATION_REPAIR_LIMIT).unwrap())
        .map(|i| route(prefixes(i + keys)[0], SOURCE, 200))
        .collect();
    m.handle_update(test_routes_received(peer_v4(SOURCE), rows));
    drain_route_chunks(m);
    for _ in 0..SEAL_BUDGET {
        assert!(!m.pcb_burst_due());
        m.advance_first_group_build();
    }
    assert!(m.pcb_burst_due());
    rx
}

#[tokio::test(start_paused = true)]
async fn crowded_repairs_bound_the_pause_and_give_primary_equal_turns() {
    for keys in [8, 32] {
        check_pause(keys);
    }
}

fn check_pause(keys: u16) {
    use crate::ingest_budget::IngestBudget;
    use std::task::{Context, Waker};

    let (mut m, tx, _rx) = lagging_founder(keys);
    let rows = m.loc_rib.len();
    let metrics = m.metrics.clone();
    let (general, queries) = mpsc::channel(1);
    m.query_rx = queries;
    let (reply, mut count) = oneshot::channel();
    general
        .try_send(RibUpdate::QueryLocRibCount { reply })
        .unwrap();
    let mut actor = Box::pin(m.run_actor());
    let mut poll = || {
        assert!(
            actor
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
    };

    // Change an already queued key so the full log cannot overflow. Keep
    // one real UPDATE waiting. It takes one receive and one route chunk.
    let budget = IngestBudget::new();
    let mut sent = 0;
    let mut feed = || {
        if budget.unfinished() == 0 {
            let row = route(prefixes(keys)[0], OTHER, 300 + sent % 2);
            tx.try_send(test_routes_received(peer_v4(OTHER), vec![row]).metered(&budget))
                .unwrap();
            sent += 1;
        }
    };
    feed();
    let mut work = Build::default();
    for turn in 0..PAGE {
        let before = snapshot();
        poll();
        work.record(&before, snapshot(), CHARGED);
        assert_eq!(
            tx.capacity(),
            tx.max_capacity() - 1,
            "early intake at {turn}"
        );
        if turn == 0 {
            assert_eq!(count.try_recv(), Ok(rows));
        }
    }
    assert_eq!(work.polls, PAGE);
    assert!(work.peak["work_units"] <= CANDIDATE_BUDGET);
    assert!(work.total["work_units"] <= PAGE * CANDIDATE_BUDGET);
    eprintln!(
        "{keys} keys: {} charged, peak {}",
        work.total["work_units"], work.peak["work_units"]
    );
    // Normal service must start immediately, then alternate with at least
    // one full burst's worth of ordinary build turns before priority recurs.
    let normal = if keys == 32 { PAGE } else { 2 };
    for turn in 0..normal {
        feed();
        poll();
        assert_eq!(tx.capacity(), tx.max_capacity(), "FIFO held at {turn}");
        assert_eq!(budget.unfinished(), 1 - turn % 2, "UPDATE at {turn}");
        poll();
    }
    if keys == 32 {
        feed();
        for _ in 0..PAGE {
            poll();
            assert_ne!(tx.capacity(), tx.max_capacity());
        }
        poll();
        assert_eq!(tx.capacity(), tx.max_capacity());
    }
    assert_paced_fallbacks_where(
        &metrics,
        |job| job == "per_client_best_build",
        &[("per_client_best_build", "lag", 1.0)],
    );
}

// The second discard leaves a partial heap to retire across the boundary.
// The next attempt must not borrow the ordinary one-turn forced rank.
#[test]
fn twice_discarded_rank_is_still_paged_during_priority() {
    let (mut m, _tx, _) = fixture(0);
    seed(&mut m, 1, 1_024);
    let mut rx = register(&mut m, 1, CLIENT_ASN);
    let prefix = prefixes(0)[0];
    let change = |m: &mut RibManager, pref| {
        m.handle_update(test_routes_received(
            peer_v4(OTHER),
            vec![route(prefix, OTHER, pref)],
        ));
        drain_route_chunks(m);
    };
    m.advance_first_group_build();
    change(&mut m, 101);
    m.advance_first_group_build();
    assert!(!m.loc_rib.registration_candidate_queued(&prefix));
    m.handle_update(other_marker().1);
    drain_route_chunks(&mut m);
    for _ in 1..SEAL_BUDGET - 1 {
        m.advance_first_group_build();
    }
    change(&mut m, 102);
    m.advance_first_group_build();
    assert!(m.pcb_burst_due());
    let mut work = Build::default();
    while m.pcb_burst_due() {
        let before = snapshot();
        m.advance_first_group_build();
        work.record(&before, snapshot(), CHARGED);
        assert!(work.polls <= PAGE);
    }
    assert!(work.peak["work_units"] <= CANDIDATE_BUDGET);
    assert_eq!(work.total["first_pcb_gathered"], 1_024 + 1); // rank and marker
    assert_eq!(work.total.get("pcb_forced_ranks").copied().unwrap_or(0), 0);
    assert!(delivered_rows(&mut rx).contains(&(prefix, peer_v4(OTHER))));
}

// Priority starts at a batch boundary. Otherwise an UPDATE the RIB has
// already taken could wait undistributed for the whole pause.
#[test]
fn an_open_route_batch_finishes_before_priority_starts() {
    let (mut m, _tx, _rx) = lagging_founder(8);
    let rows = (8..2_056)
        .map(|i| route(prefixes(i)[0], SOURCE, 201))
        .collect();
    m.handle_update(test_routes_received(peer_v4(SOURCE), rows));
    assert!(!m.pending_route_batches.is_empty());
    assert!(!m.pcb_burst_due());
    drain_route_chunks(&mut m);
    assert!(m.pcb_burst_due());
}

// The turn count bounds the pause only if every such turn goes to the build.
// Another member's replay would hold input without spending the budget.
#[tokio::test(start_paused = true)]
async fn another_replay_does_not_run_on_priority_turns() {
    use std::task::{Context, Waker};

    let (mut m, tx, _) = fixture(0);
    let plain = |m: &mut RibManager, n| {
        let (sender, rx) = mpsc::channel(64);
        m.handle_update(test_peer_up(receiver(n), 1, sender));
        rx
    };
    let _sibling = plain(&mut m, 2);
    let _founder = lag_founder(&mut m, 8);
    m.initial_member_replays.min_routes = Some(1);
    let mut joiner = plain(&mut m, 3);
    assert!(m.initial_member_replays.runnable());
    assert!(m.pcb_burst_due());
    let row = route(prefixes(8)[0], OTHER, 300);
    tx.try_send(test_routes_received(peer_v4(OTHER), vec![row]))
        .unwrap();
    let mut actor = Box::pin(m.run_actor());
    let mut poll = || {
        let mut cx = Context::from_waker(Waker::noop());
        assert!(actor.as_mut().poll(&mut cx).is_pending());
    };
    for turn in 0..PAGE {
        poll();
        assert!(joiner.try_recv().is_err(), "replayed at {turn}");
        assert_ne!(tx.capacity(), tx.max_capacity());
    }
    // Both resume with normal turns.
    let replayed = (0..PAGE).any(|_| {
        poll();
        joiner.try_recv().is_ok()
    });
    assert!(replayed);
    assert_eq!(tx.capacity(), tx.max_capacity());
}

#[test]
fn cancelled_burst_releases_intake_before_retirement_finishes() {
    let (mut m, _tx, _rx) = lagging_founder(8);
    m.handle_update(RibUpdate::PeerDown {
        peer: receiver(1),
        session_id: 1,
    });
    m.advance_first_group_build();
    assert!(!m.pcb_burst_due());
    settle(&mut m);
    assert!(m.grouped_member_of(receiver(1)).is_none());
}

#[test]
fn two_alternating_repairs_cannot_starve_a_queued_rejoin() {
    for prior in [0, SEAL_BUDGET - 1, SEAL_BUDGET] {
        queued_rejoin_after(prior);
    }
}

/// A founder whose destination a recovering member also needs, once the
/// running handoff ends. Member 5 stays slow, and needs it too when it
/// recovers. Keeps the receivers alive.
fn founder_ahead_of_rejoin() -> (RibManager, Vec<mpsc::Receiver<OutboundRouteUpdate>>) {
    let (mut m, _tx, _) = fixture(0);
    let mut receivers: Vec<_> = [1, 5].map(|n| register(&mut m, n, CLIENT_ASN)).into();
    for n in [2, 3] {
        let (sender, rx) = mpsc::channel(32);
        m.handle_update(test_peer_up(receiver(n), 1, sender));
        receivers.push(rx);
    }
    seed(&mut m, 2, 128);
    // Cross the minimum handoff size with ordinary single-path prefixes.
    let rows = (2..1026)
        .map(|i| route(prefixes(i)[0], SOURCE, 200))
        .collect();
    m.handle_update(test_routes_received(peer_v4(SOURCE), rows));
    drain_route_chunks(&mut m);
    m.initial_member_replays.min_routes = Some(1);
    let slow = |n, slow| RibUpdate::PeerSlowState {
        peer: receiver(n),
        session_id: 1,
        slow,
    };
    m.handle_update(slow(5, true));
    m.handle_update(slow(1, true));
    m.handle_update(slow(2, true));
    assert!(m.slow_handoff.is_some());
    m.handle_update(slow(1, false));
    receivers.push(register(&mut m, 4, CLIENT_ASN));
    assert!(m.first_group_build.is_some());
    (m, receivers)
}

/// Change B while A ranks and vice versa. Never invalidate the active
/// rank or fill even one page of the repair queue.
#[derive(Default)]
struct Alternating {
    next: u16,
    changes: u32,
}

impl Alternating {
    fn turn(&mut self, m: &mut RibManager) {
        let prefix = prefixes(self.next)[0];
        if !m.loc_rib.registration_candidate_queued(&prefix) {
            let losing = route(prefix, OTHER, 101 + (self.changes / 2) % 2);
            m.handle_update(test_routes_received(peer_v4(OTHER), vec![losing]));
            drain_route_chunks(m);
            self.changes += 1;
        }
        let queued = m.loc_rib.registration_candidate_queued(&prefix);
        m.advance_first_group_build();
        if queued && !m.loc_rib.registration_candidate_queued(&prefix) {
            self.next ^= 1;
        }
    }
}

fn finish_handoff(m: &mut RibManager) {
    for _ in 0..32 {
        if m.slow_handoff.is_none() {
            break;
        }
        m.advance_slow_handoff();
    }
    assert!(!m.slow_handoff_runnable());
}

fn queued_rejoin_after(prior: usize) {
    let (mut m, _receivers) = founder_ahead_of_rejoin();
    let mut churn = Alternating::default();
    // Let the rejoin reach the head before lag, just before priority,
    // or while priority is active. It must get its own full budget.
    for _ in 0..512 {
        if m.pcb_burst_due() || m.first_group_behind_turns().map(usize::from) == Some(prior) {
            break;
        }
        churn.turn(&mut m);
    }
    assert_eq!(m.pcb_burst_due(), prior == SEAL_BUDGET);
    if prior < SEAL_BUDGET {
        assert_eq!(m.first_group_behind_turns().map(usize::from), Some(prior));
    }
    finish_handoff(&mut m);
    for turn in 0..512 {
        if m.slow_handoff_runnable() {
            assert!(turn >= SEAL_BUDGET);
            break;
        }
        assert!(!m.pcb_burst_due());
        churn.turn(&mut m);
    }
    assert!(churn.changes > 2);
    assert!(
        m.slow_handoff_runnable(),
        "the recovery still waits after 512 turns"
    );
    assert_paced_fallbacks_where(
        &m.metrics,
        |job| job == "per_client_best_build",
        &[("per_client_best_build", "lag", 1.0)],
    );
    m.advance_slow_handoff();
    assert!(m.grouped_member_of(receiver(1)).is_some());
}

// A rejoin that leaves must not cost the founder its own lag allowance, leave
// it the rest of an interrupted burst, or shorten the next rejoin's wait.
#[test]
fn departed_rejoin_restores_the_founders_priority() {
    for interrupts_burst in [false, true] {
        let (mut m, _receivers) = founder_ahead_of_rejoin();
        let mut churn = Alternating::default();
        for _ in 0..512 {
            if !interrupts_burst || m.pcb_burst_due() {
                break;
            }
            churn.turn(&mut m);
        }
        assert_eq!(m.pcb_burst_due(), interrupts_burst);
        finish_handoff(&mut m);
        for _ in 0..SEAL_BUDGET / 4 {
            churn.turn(&mut m);
            assert!(!m.pcb_burst_due());
        }
        m.handle_update(RibUpdate::PeerDown {
            peer: receiver(1),
            session_id: 1,
        });
        while m.source_departure.is_some() {
            m.poll_source_departure_turn();
        }
        let mut turns = 0;
        while !m.pcb_burst_due() {
            churn.turn(&mut m);
            turns += 1;
            assert!(turns <= 2 * PAGE, "no priority after the rejoin left");
        }
        let normal = if interrupts_burst { PAGE } else { SEAL_BUDGET };
        assert!(turns >= normal, "priority after {turns} turns");
        // The turns the first rejoin waited do not count against the founder
        // when another one arrives, queued behind a second handoff.
        for n in [2, 5] {
            m.handle_update(RibUpdate::PeerSlowState {
                peer: receiver(n),
                session_id: 1,
                slow: false,
            });
        }
        assert!(m.slow_handoff.is_some());
        finish_handoff(&mut m);
        let mut turns = 0;
        while !m.slow_handoff_runnable() {
            churn.turn(&mut m);
            turns += 1;
            assert!(turns <= 512, "the second rejoin still waits");
        }
        assert!(turns >= SEAL_BUDGET, "retired after {turns} turns");
    }
}

// A founder disconnect while a crowded prefix is partly ranked retires its
// candidate rows within the same per-poll budget as the build.
#[test]
fn crowded_retirement_after_disconnect_stays_within_the_candidate_budget() {
    let (mut manager, _tx, _) = fixture(0);
    seed(&mut manager, 1, 4_096);
    let _rx = register(&mut manager, 1, CLIENT_ASN);
    for _ in 0..40 {
        manager.advance_first_group_build();
    }
    assert!(
        manager.first_group_build.is_some(),
        "rank finished too early"
    );
    manager.handle_update(RibUpdate::PeerDown {
        peer: receiver(1),
        session_id: 1,
    });
    let mut charged = Build::default();
    for _ in 0..10_000 {
        if manager.first_group_build.is_none() {
            break;
        }
        let before = snapshot();
        manager.advance_pending_initial_registration();
        charged.record(&before, snapshot(), CHARGED);
    }
    assert!(manager.first_group_build.is_none());
    assert!(
        charged.total["work_units"] > CANDIDATE_BUDGET,
        "nothing to retire: {:?}",
        charged.total
    );
    assert!(
        charged.peak["work_units"] <= CANDIDATE_BUDGET,
        "{:?}",
        charged.peak
    );
}

// The run loop under input that never drains: after the second overflow the
// founder can no longer pace, and busy turns used to retry only the paced
// build. It must complete synchronously at a route-batch boundary instead.
#[tokio::test]
async fn overflowed_founder_registers_while_input_stays_queued() {
    const CAP: usize = 2_000;
    let (mut manager, tx, _) = fixture(0);
    seed(&mut manager, 8_192, 2);
    let peer = receiver(1);
    manager.handle_update(RibUpdate::SetPeerRsControl {
        peer,
        session_id: 1,
        rs_control_asn: Some(RS_ASN),
    });
    let (out, mut rx) = mpsc::channel(1 << 16);
    let mut up = test_peer_up(peer, 1, out);
    let RibUpdate::PeerUp {
        peer_asn,
        per_client_best,
        ..
    } = &mut up
    else {
        unreachable!()
    };
    *peer_asn = CLIENT_ASN;
    *per_client_best = true;
    tx.try_send(up).unwrap();
    let mut tx = Some(tx);
    let mut actor = Box::pin(manager.run_actor());
    let (mut polls, mut round, mut joined_at) = (0, 0_u32, None);
    let manager = poll_fn(|cx| {
        let result = actor.as_mut().poll(cx);
        polls += 1;
        while let Ok(update) = rx.try_recv() {
            if !update.end_of_rib.is_empty() {
                joined_at.get_or_insert(polls);
            }
        }
        if let Some(sender) = &tx {
            if joined_at.is_some() || polls >= CAP {
                tx = None;
            } else {
                // OTHER takes or yields the Loc-RIB win on 1,024 distinct prefixes.
                let pref = if round % 2 == 0 { 300 } else { 100 };
                let rows = (0..1_024_u32)
                    .map(|k| {
                        let i = u16::try_from((round * 1_024 + k) % 8_192).unwrap();
                        route(prefixes(i)[0], OTHER, pref)
                    })
                    .collect();
                if sender
                    .try_send(test_routes_received(peer_v4(OTHER), rows))
                    .is_ok()
                {
                    round += 1;
                }
            }
            cx.waker().wake_by_ref();
        }
        result
    })
    .await;
    eprintln!("joined at poll {joined_at:?} after {round} queued updates");
    assert!(manager.grouped_member_of(peer).is_some());
    let joined_at = joined_at.expect("no End-of-RIB");
    assert!(joined_at < CAP / 4, "joined only at poll {joined_at}");
}

// Input changes one path of every crowded prefix each turn, so many prefixes
// come due for a rank that ends in one turn. Each of them takes its own turn.
#[test]
fn forced_ranks_do_not_share_a_turn() {
    const PREFIXES: u16 = 24;
    const PATHS: u32 = 200;
    let (mut manager, _tx, _) = fixture(0);
    seed(&mut manager, PREFIXES, PATHS);
    let (out, _rx) = mpsc::channel(4_096);
    let mut up = test_peer_up(receiver(1), 1, out);
    let RibUpdate::PeerUp {
        peer_asn,
        per_client_best,
        export_policy,
        ..
    } = &mut up
    else {
        unreachable!()
    };
    *peer_asn = CLIENT_ASN;
    *per_client_best = true;
    *export_policy = Some(deny_preferred());
    manager.handle_update(up);
    let (mut turns, mut forced) = (0, 0);
    while manager.first_group_build.is_some() {
        assert!(turns < 1_000, "the build did not end");
        turns += 1;
        if turns < 60 {
            let rows = (0..PREFIXES)
                .map(|n| {
                    let mut row = route(prefixes(n)[0], SOURCE, 200 + turns % 2);
                    row.path_id = 5;
                    row
                })
                .collect();
            manager.handle_update(test_routes_received(peer_v4(SOURCE), rows));
            drain_route_chunks(&mut manager);
        }
        let before = snapshot();
        manager.advance_pending_initial_registration();
        let after = snapshot();
        let work = |stage: &str| {
            after.get(stage).copied().unwrap_or(0) - before.get(stage).copied().unwrap_or(0)
        };
        forced += work("pcb_forced_ranks");
        assert!(work("pcb_forced_ranks") <= 1, "turn {turns}");
        // One whole prefix behind what the poll had already ranked.
        let limit = PATHS as usize + CANDIDATE_BUDGET;
        assert!(work("first_pcb_eval_calls") <= limit, "turn {turns}");
    }
    assert!(forced > 0);
}
