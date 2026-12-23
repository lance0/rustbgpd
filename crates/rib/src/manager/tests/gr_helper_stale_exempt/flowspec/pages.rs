//! Work per turn, not just per helper. Seed only the large prior histories.

use std::collections::BTreeSet;

use super::*;
use crate::manager::tests::selection_deferral_dirty_rtbh::connect as unicast;
use crate::manager::tests::work_scaling::{Work, checkpoints_in};
use crate::manager::{ExemptKey, HELPER_STALE_EXEMPT_LIMIT, HelperStaleExempt, HoldWithdrawOwner};
use crate::outbound_credit::CHUNK_ROWS;

const HELPERS: [Ipv4Addr; 2] = [OBSERVER, Ipv4Addr::new(192, 0, 2, 90)];

fn carry(keys: &BTreeSet<ExemptKey>) -> HelperStaleExempt {
    HelperStaleExempt {
        ended: mpsc::channel(1).0.downgrade(),
        keys: keys.clone(),
        after: None,
        settled: false,
        release_changed: [false; 2],
        orf_blocked: vec![],
        gate_blocked: vec![],
    }
}

fn clients(count: u8) -> impl Iterator<Item = Ipv4Addr> {
    (100..100 + count).map(|n| Ipv4Addr::new(192, 0, 2, n))
}

fn grace_manager(
    windows: impl IntoIterator<Item = (Ipv4Addr, tokio::time::Instant)>,
) -> RibManager {
    RibManager::new(
        mpsc::channel(1).1,
        dummy_query_rx(),
        None,
        None,
        BgpMetrics::new(),
    )
    .with_eor_grace(crate::EorGraceConfig {
        peers: windows
            .into_iter()
            .map(|(ip, deadline)| crate::EorGracePeerConfig {
                peer: peer_v4(ip).into(),
                deadline,
                families: vec![FAMILY],
            })
            .collect(),
        replay_owners: vec![],
    })
}

fn remaining(manager: &RibManager) -> usize {
    manager
        .helper_stale_exempt
        .values()
        .map(|c| c.keys.len())
        .sum::<usize>()
        + manager
            .hold_exempt_withdrawn
            .values()
            .chain(&manager.helper_retired)
            .map(BTreeSet::len)
            .sum::<usize>()
}

fn retirement(count: u8, rows: usize, grace: bool) -> usize {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    let mut manager = if grace {
        RibManager::new(
            mpsc::channel(1).1,
            dummy_query_rx(),
            None,
            None,
            BgpMetrics::new(),
        )
        .with_eor_grace(crate::EorGraceConfig {
            peers: clients(count)
                .map(|ip| crate::EorGracePeerConfig {
                    peer: peer_v4(ip).into(),
                    deadline,
                    families: vec![FAMILY],
                })
                .collect(),
            replay_owners: vec![],
        })
    } else {
        manager_with_dormant_waiter()
    };
    let keys = (0..rows)
        .map(|i| (Prefix::V4(host(1, i)), 0).into())
        .collect();
    for ip in clients(count) {
        let peer = peer_v4(ip);
        assert!(manager.helper_stale_may_hold(peer));
        manager.helper_stale_exempt.insert(peer, carry(&keys));
    }
    // A disconnected client and an unread withdrawal ledger use the same page.
    let ledger = HoldWithdrawOwner::Peer(peer_v4(OBSERVER));
    manager.hold_exempt_withdrawn.insert(ledger, keys);
    let before = remaining(&manager);
    if grace {
        manager.expire_eor_grace(deadline);
    } else {
        manager.expire_selection_deferral();
    }
    let mut left = remaining(&manager);
    let mut peak = before - left;
    for _ in 0..(2 * before.div_ceil(CHUNK_ROWS) + 4) {
        if !manager.unicast_release_runnable() {
            break;
        }
        manager.advance_unicast_release();
        let next = remaining(&manager);
        peak = peak.max(left - next);
        left = next;
    }
    assert_eq!(left, 0);
    peak
}

// As after an export-policy resync, every protected learned replacement must
// be checked. All still pass, so removing keys cannot advance the scan for us.
fn recheck(count: u8, rows: usize) -> usize {
    let mut route = rule(PLAIN, 1, peer_v4(SOURCE));
    let family = route.family();
    let mut manager = holding_manager(family);
    let _wait = connect_waiter_for(&mut manager, WAITER, &[family]);
    let mut outputs: Vec<_> = clients(count)
        .map(|ip| connect_waiter_for(&mut manager, ip, &[family]))
        .collect();
    drain_resync_ticks(&mut manager);
    let keys = replacements(&mut manager, &mut route, rows);
    for ip in clients(count) {
        let peer = peer_v4(ip);
        assert!(manager.eor_withheld(peer, family));
        manager.helper_stale_exempt.insert(peer, carry(&keys));
    }
    let checks = |work: &Work| work.get("helper_stale_exempt").copied().unwrap_or(0);
    let mut total = checks(&checkpoints_in(|| {
        manager.flush_helper_stale_exempt(&HashSet::new());
    }));
    let mut peak = total;
    let expected = rows * usize::from(count);
    for _ in 0..expected.div_ceil(CHUNK_ROWS) + usize::from(count) + 2 {
        if !manager.resync_tick_pending() {
            break;
        }
        let page = checks(&checkpoints_in(|| {
            manager.resync_dirty_peers_bounded();
        }));
        peak = peak.max(page);
        total += page;
    }
    assert_eq!(total, expected);
    assert_eq!(remaining(&manager), expected);
    assert!(!manager.resync_tick_pending());
    assert_eq!(
        checks(&checkpoints_in(
            || manager.flush_helper_stale_exempt(&HashSet::new())
        )),
        0
    );
    for out in &mut outputs {
        while let Ok(update) = out.try_recv() {
            assert_eq!(update.flowspec_withdraw, [] as [FlowSpecKey; 0]);
        }
    }
    peak
}

#[test]
fn helper_record_walks_share_one_page_across_clients() {
    let mut peaks = Vec::new();
    for count in [8, 32] {
        for rows in [HELPER_STALE_EXEMPT_LIMIT / 2, HELPER_STALE_EXEMPT_LIMIT] {
            let measured = [
                retirement(count, rows, true),
                retirement(count, rows, false),
                recheck(count, rows),
            ];
            eprintln!("helpers={count} rows={rows} grace/dormant/recheck={measured:?}");
            peaks.push(measured);
        }
    }
    assert!(
        peaks
            .iter()
            .flatten()
            .all(|&peak| peak > 0 && peak <= CHUNK_ROWS),
        "{peaks:?}"
    );
}

fn replacements(
    manager: &mut RibManager,
    route: &mut FlowSpecRoute,
    rows: usize,
) -> BTreeSet<ExemptKey> {
    (0..rows)
        .map(|i| {
            route.rule.components = vec![rustbgpd_wire::FlowSpecComponent::DestinationPrefix(
                rustbgpd_wire::FlowSpecPrefix::V4(host(1, i)),
            )];
            let key = route.selection_key();
            assert!(
                manager
                    .loc_rib
                    .recompute_flowspec(key.clone(), std::iter::once(&*route))
            );
            ExemptKey::from(key).with_replacement(true)
        })
        .collect()
}

// The first page was legal under the old export policy. Changing policy
// must catch both that prefix of the scan and its as-yet unvisited tail.
#[test]
fn reload_behind_the_cursor_withdraws_both_halves() {
    let mut route = rule(PLAIN, 1, peer_v4(SOURCE));
    let family = route.family();
    let peer = peer_v4(OBSERVER);
    let mut manager = holding_manager(family);
    let _wait = connect_waiter_for(&mut manager, WAITER, &[family]);
    let (_, mut output, _) = connect(&mut manager, SESSION, family, false, false);
    drain_resync_ticks(&mut manager);
    let keys = replacements(&mut manager, &mut route, 2 * CHUNK_ROWS);
    manager.helper_stale_exempt.insert(peer, carry(&keys));
    manager.helper_rows_left = Some(CHUNK_ROWS);
    let page = checkpoints_in(|| {
        manager.flush_helper_stale_exempt(&HashSet::new());
        manager.flush_peer_helper_stale_exempt(peer);
    });
    assert_eq!(page["helper_stale_exempt"], CHUNK_ROWS);
    assert!(manager.resync_tick_pending());
    let mut rules: Rules = keys
        .iter()
        .map(|key| (key.flowspec().unwrap(), (peer_v4(SOURCE), true)))
        .collect();
    assert_eq!(read(&mut output, &mut rules, family, &[]), 0);
    assert_eq!(rules.len(), keys.len());

    let mut deny = private_policy(None);
    deny.policies[0].policy.entries[0].match_neighbor_set = None;
    let deny = rustbgpd_policy::PolicyChain::from_named(deny.policies);
    let (reply, mut result) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
        replacements: crate::manager::tests::update_groups::batch_replacements(&[peer], &deny),
        reply,
    });
    let pending = result.try_recv().unwrap().unwrap();
    crate::manager::tests::update_groups::finish_paced_replacements(&mut manager, pending, &deny);
    manager.helper_rows_left = None;
    drain_resync_ticks(&mut manager);
    assert_eq!(read(&mut output, &mut rules, family, &[]), 0);
    assert!(rules.is_empty(), "{} still kept", rules.len());
    assert!(!manager.resync_tick_pending());
}

fn gone(rows: usize) -> BTreeSet<ExemptKey> {
    (0..rows)
        .map(|i| (Prefix::V4(host(1, i)), 0).into())
        .collect()
}

#[test]
fn unread_page_returns_after_a_flap_and_refresh_stays_behind_release() {
    use rustbgpd_wire::RouteRefreshSubtype::{BoRR, EoRR};
    for flap in [true, false] {
        let mut m = manager_with_dormant_waiter();
        let _wait = unicast(&mut m, WAITER, 64, true, false);
        let peer = peer_v4(OBSERVER);
        let (_, mut rx, _) = register(&mut m, SESSION, false, false);
        drain_resync_ticks(&mut m);
        let rows = 6 * CHUNK_ROWS;
        let keys = gone(rows);
        m.helper_stale_exempt.insert(peer, carry(&keys));
        m.flush_helper_stale_exempt(&HashSet::new());
        assert_eq!(m.helper_stale_exempt[&peer].keys.len(), rows - CHUNK_ROWS);
        if flap {
            clean_end(&mut m, SESSION);
            drop(rx);
            assert_eq!(m.helper_stale_exempt[&peer].keys, keys);
            let (_, mut new_rx, _) = register(&mut m, SESSION + 1, false, false);
            drain_resync_ticks(&mut m);
            let mut seen = BTreeSet::new();
            while let Ok(update) = new_rx.try_recv() {
                assert_eq!(update.end_of_rib, [] as [(Afi, Safi); 0]);
                seen.extend(update.unicast_withdrawals().copied().map(ExemptKey::from));
            }
            assert_eq!(seen, keys);
        } else {
            m.handle_update(RibUpdate::RouteRefreshRequest {
                peer,
                session_id: SESSION,
                afi: FAMILY.0,
                safi: FAMILY.1,
                queued: Arc::default(),
            });
            assert!(m.resync_tick_pending());
            m.expire_selection_deferral();
            drain_unicast_release(&mut m);
            drain_resync_ticks(&mut m);
            let mut initial = false;
            let mut markers = Vec::new();
            let mut withdrawn = 0;
            while let Ok(update) = rx.try_recv() {
                if initial {
                    assert_eq!(update.unicast_withdrawals().count(), 0);
                }
                withdrawn += update.unicast_withdrawals().count();
                for &(_, _, marker) in &update.refresh_markers {
                    assert!(initial, "refresh ahead of the initial marker");
                    markers.push(marker);
                }
                initial |= update.end_of_rib.contains(&FAMILY);
            }
            assert!((CHUNK_ROWS..rows).contains(&withdrawn));
            assert_eq!(markers, [BoRR, EoRR]);
            assert_eq!(remaining(&m), 0);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn actor_processes_an_update_between_retirement_pages() {
    use std::cell::Cell;
    use std::future::poll_fn;
    use std::task::Poll;
    thread_local! { static OVERLAPPED: Cell<bool> = const { Cell::new(false) }; }
    OVERLAPPED.set(false);
    let mut m = manager_with_dormant_waiter();
    let _source = unicast(&mut m, SOURCE, 64, false, false);
    let (_, mut output, _) = register(&mut m, SESSION, false, false);
    let peer = peer_v4(OBSERVER);
    m.hold_exempt_withdrawn
        .insert(HoldWithdrawOwner::Peer(peer), gone(16 * CHUNK_ROWS));
    m.expire_selection_deferral();
    assert!(m.release_helper_retirement_pending());
    m.actor_turn_check = Some(|m| {
        if m.loc_rib.get(&Prefix::V4(host(2, 0))).is_some() && remaining(m) > 0 {
            OVERLAPPED.set(true);
        }
    });
    let (tx, rx) = mpsc::channel(4);
    m.rx = rx;
    tx.try_send(
        crate::manager::tests::lifecycle::test_session_routes_received(
            peer_v4(SOURCE),
            u64::from(SOURCE.octets()[3]),
            vec![make_route_with_lp(host(2, 0), SOURCE, 100)],
        ),
    )
    .unwrap();
    let mut actor = Box::pin(m.run_actor());
    let mut delivered = false;
    for _ in 0..32 {
        assert!(
            poll_fn(|cx| Poll::Ready(actor.as_mut().poll(cx)))
                .await
                .is_pending()
        );
        while let Ok(update) = output.try_recv() {
            delivered |= update
                .announce
                .iter()
                .any(|row| row.prefix == Prefix::V4(host(2, 0)));
        }
        // The actor yields after sending. Its turn hook runs on re-entry.
        if delivered && OVERLAPPED.get() {
            return;
        }
    }
    panic!(
        "unrelated update waited for retirement: delivered={delivered}, overlap={}",
        OVERLAPPED.get()
    );
}

#[test]
fn another_helpers_window_survives_retirement_until_its_own_deadline() {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    let later = deadline + Duration::from_secs(10);
    let mut m = RibManager::new(
        mpsc::channel(1).1,
        dummy_query_rx(),
        None,
        None,
        BgpMetrics::new(),
    )
    .with_eor_grace(crate::EorGraceConfig {
        peers: [(OBSERVER, later), (WAITER, deadline)]
            .map(|(ip, deadline)| crate::EorGracePeerConfig {
                peer: peer_v4(ip).into(),
                deadline,
                families: vec![FAMILY],
            })
            .to_vec(),
        replay_owners: vec![],
    });
    m.helper_stale_exempt
        .insert(peer_v4(OBSERVER), carry(&gone(1)));
    m.helper_stale_exempt
        .insert(peer_v4(WAITER), carry(&gone(3 * CHUNK_ROWS)));
    m.expire_eor_grace(deadline);
    assert!(m.release_helper_retirement_pending());
    let (_, mut output, _) = register(&mut m, SESSION, false, false);
    drain_unicast_release(&mut m);
    drain_resync_ticks(&mut m);
    let mut rows = Vec::new();
    while let Ok(update) = output.try_recv() {
        assert_eq!(update.end_of_rib, [] as [(Afi, Safi); 0]);
        rows.extend(update.unicast_withdrawals().copied());
    }
    assert_eq!(rows, [(Prefix::V4(host(1, 0)), 0)]);
    assert_eq!(remaining(&m), 1, "the unread withdrawal stays on record");
    m.expire_eor_grace(later);
    drain_unicast_release(&mut m);
    assert_eq!(remaining(&m), 0);
}

/// Owners kept by a later window free nothing: looking them up is the work.
#[test]
fn owner_lookups_spend_the_retirement_page() {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    let later = deadline + Duration::from_secs(10);
    let kept = 3 * CHUNK_ROWS;
    let helpers: Vec<_> = (0..=kept).map(|i| host(200, i).addr).collect();
    let mut m = grace_manager(
        helpers
            .iter()
            .enumerate()
            .map(|(i, &ip)| (ip, if i == 0 { deadline } else { later })),
    );
    for &ip in &helpers {
        m.helper_stale_exempt.insert(peer_v4(ip), carry(&gone(1)));
    }
    let checks = |work: &Work| work.get("helper_stale_retire").copied().unwrap_or(0);
    let mut peak = checks(&checkpoints_in(|| m.expire_eor_grace(deadline)));
    while m.unicast_release_runnable() {
        peak = peak.max(checks(&checkpoints_in(|| m.advance_unicast_release())));
    }
    // One checkpoint per lookup, and one more for the record it frees.
    assert!(peak <= CHUNK_ROWS + 1, "{peak} owners in one turn");
    assert_eq!(remaining(&m), kept);
}

#[test]
fn group_ledger_outlives_another_members_window() {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    let later = deadline + Duration::from_secs(10);
    let mut m = grace_manager([(HELPERS[0], later), (HELPERS[1], deadline)]);
    let (tx, mut rx, _) = register(&mut m, SESSION, true, false);
    let _other = register_peer(&mut m, HELPERS[1], 90, true, false, false);
    let mut rib = PeerRib::new();
    inject_rtbh(&mut m, host(1, 0));
    drain_resync_ticks(&mut m);
    apply(&mut rx, &mut rib, None);
    assert_eq!(rib.len(), 1);
    // A full writer refuses this member's withdrawal.
    let full = occupy(&tx);
    delete(&mut m, host(1, 0));
    let ledger = HoldWithdrawOwner::Group(m.grouped_member_of(peer_v4(OBSERVER)).unwrap());
    assert!(m.hold_exempt_withdrawn.contains_key(&ledger));
    m.expire_eor_grace(deadline);
    drain_unicast_release(&mut m);
    assert!(
        m.hold_exempt_withdrawn.contains_key(&ledger),
        "the group's record was freed inside the later window"
    );
    clean_end(&mut m, SESSION);
    drop((full, rx));
    let (_, mut rx, _) = register(&mut m, SESSION + 1, true, false);
    drain_resync_ticks(&mut m);
    assert_eq!(apply(&mut rx, &mut rib, None), 0, "End-of-RIB stays held");
    assert!(rib.is_empty(), "the client still has {rib:?}");
}

// Keys freed or rechecked and owners looked up all spend one allowance.
#[test]
fn retirement_and_recheck_share_one_turn() {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    let later = deadline + Duration::from_secs(10);
    for retire_first in [true, false] {
        let mut m = grace_manager([(HELPERS[0], later), (HELPERS[1], deadline)]);
        let (_, _output, _) = register(&mut m, SESSION, false, false);
        drain_resync_ticks(&mut m);
        // Whichever runs first leaves half the page to the other.
        let (freed, checked) = if retire_first {
            (CHUNK_ROWS / 2, 3 * CHUNK_ROWS)
        } else {
            (3 * CHUNK_ROWS, CHUNK_ROWS / 2)
        };
        for (ip, rows) in [(HELPERS[0], checked), (HELPERS[1], freed)] {
            m.helper_stale_exempt
                .insert(peer_v4(ip), carry(&gone(rows)));
        }
        m.helper_rows_left = Some(CHUNK_ROWS);
        let ended = peer_v4(HELPERS[1]);
        let work = checkpoints_in(|| {
            if retire_first {
                m.expire_eor_grace(deadline);
                m.resync_dirty_peers_bounded();
            } else {
                m.resync_dirty_peers_bounded();
                m.expire_eor_grace(deadline);
            }
        });
        let left = m.helper_stale_exempt.get(&ended).map(|c| c.keys.len());
        let freed = freed - left.unwrap_or(0);
        // A freed owner reports a second checkpoint for its removal.
        let lookups = work["helper_stale_retire"] - usize::from(left.is_none());
        let checked = work["helper_stale_exempt"];
        assert!(freed > 0 && checked > 0, "freed {freed}, checked {checked}");
        assert!(
            lookups + freed + checked <= CHUNK_ROWS,
            "{lookups} lookups, {freed} freed, {checked} checked"
        );
    }
}

// The owner can leave after its hold ended and before its page: the record
// it leaves behind is freed in the same pages.
#[test]
fn a_departing_owner_leaves_its_record_to_the_pages() {
    #[derive(Debug, PartialEq)]
    enum Leaves {
        Flaps,
        Regroups,
        Deleted,
    }
    let peer = peer_v4(OBSERVER);
    let mut over = Vec::new();
    for leaves in [Leaves::Flaps, Leaves::Regroups, Leaves::Deleted] {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
        let mut m = grace_manager([OBSERVER, WAITER].map(|ip| (ip, deadline)));
        let grouped = leaves == Leaves::Regroups;
        let (_, _output, _) = register(&mut m, SESSION, grouped, false);
        drain_resync_ticks(&mut m);
        let owner = m
            .grouped_member_of(peer)
            .map_or(HoldWithdrawOwner::Peer(peer), HoldWithdrawOwner::Group);
        // Another helper's record keeps the first pages busy.
        m.helper_stale_exempt
            .insert(peer_v4(WAITER), carry(&gone(3 * CHUNK_ROWS)));
        m.hold_exempt_withdrawn.insert(owner, gone(3 * CHUNK_ROWS));
        m.expire_eor_grace(deadline);
        assert_eq!(m.hold_exempt_withdrawn[&owner].len(), 3 * CHUNK_ROWS);
        let before = remaining(&m);
        m.helper_rows_left = Some(CHUNK_ROWS);
        match leaves {
            Leaves::Flaps => clean_end(&mut m, SESSION),
            Leaves::Regroups => {
                let (reply, mut response) = oneshot::channel();
                m.handle_update(RibUpdate::ReplacePeerExportPolicy {
                    expected_registration: None,
                    peer,
                    export_policy: Some(crate::manager::tests::update_groups::community_chain(
                        0xFC00_0001,
                    )),
                    reply,
                });
                response.try_recv().unwrap().unwrap();
            }
            Leaves::Deleted => {
                m.handle_update(RibUpdate::PeerDeleted {
                    peer,
                    label: None,
                    keep_series: false,
                });
                drain_source_departure(&mut m);
            }
        }
        assert!(!m.hold_exempt_withdrawn.contains_key(&owner), "{leaves:?}");
        let freed = before - remaining(&m);
        if freed > CHUNK_ROWS {
            over.push(format!("{leaves:?} freed {freed}"));
        }
        m.helper_rows_left = None;
        drain_unicast_release(&mut m);
        assert_eq!(remaining(&m), 0, "{leaves:?}");
    }
    assert!(over.is_empty(), "in one turn: {over:?}");
}

// An open pass still reaches a change ahead of its cursor; one at or behind
// the cursor needs another pass, whichever way the change is noted.
#[test]
fn only_a_change_behind_the_cursor_adds_a_pass() {
    #[derive(Clone, Copy, Debug)]
    enum Noted {
        WithPage,
        PageSpent,
        NotRunnable,
    }
    let rows = 3 * CHUNK_ROWS;
    let peer = peer_v4(OBSERVER);
    let mut wrong = Vec::new();
    for noted in [Noted::WithPage, Noted::PageSpent, Noted::NotRunnable] {
        // The cursor rests on the last key of the first page.
        for (at, again) in [
            (CHUNK_ROWS - 2, true),
            (CHUNK_ROWS - 1, true),
            (CHUNK_ROWS, false),
            (rows - 1, false),
        ] {
            let mut m = manager_with_dormant_waiter();
            let _wait = unicast(&mut m, WAITER, 64, true, false);
            let _source = unicast(&mut m, SOURCE, 4096, false, false);
            let (_, mut rx, _) = register(&mut m, SESSION, false, false);
            // The hold defers these, so every key waits for its prefix.
            announce(&mut m, (0..rows).map(|i| host(1, i)));
            drain_resync_ticks(&mut m);
            m.helper_stale_exempt.insert(peer, carry(&gone(rows)));
            m.flush_helper_stale_exempt(&HashSet::new());
            let cursor = (Prefix::V4(host(1, CHUNK_ROWS - 1)), 0).into();
            assert_eq!(m.helper_stale_exempt[&peer].after, Some(cursor));

            let changed = host(1, at);
            let work = checkpoints_in(|| {
                match noted {
                    Noted::WithPage => {}
                    Noted::PageSpent => m.helper_rows_left = Some(0),
                    Noted::NotRunnable => {
                        m.pending_initial_registrations.push_back(peer);
                    }
                }
                withdraw_received(&mut m, changed);
                m.helper_rows_left = None;
                m.pending_initial_registrations.clear();
                while m.helper_recheck_due() {
                    m.flush_helper_stale_exempt(&HashSet::new());
                }
            });
            let mut sent = Vec::new();
            while let Ok(update) = rx.try_recv() {
                sent.extend(update.unicast_withdrawals().copied());
            }
            assert_eq!(sent, [(Prefix::V4(changed), 0)], "{noted:?} at {at}");
            let checked = work["helper_stale_exempt"];
            let expected = rows - CHUNK_ROWS + if again { rows } else { 0 };
            if checked != expected {
                wrong.push(format!("{noted:?} at {at}: {checked}, not {expected}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

// One prefix can have paths on both sides of the cursor.
#[test]
fn a_changed_prefix_that_straddles_the_cursor_adds_a_pass() {
    let ahead = Prefix::V4(host(1, 2));
    let prefix = Prefix::V4(host(1, 1));
    let mut carried = carry(&BTreeSet::from([
        (prefix, 1).into(),
        (prefix, 2).into(),
        (ahead, 1).into(),
    ]));
    carried.after = Some((prefix, 1).into());
    let wide = |prefix| {
        (0..8)
            .map(|i| Prefix::V4(host(2, i)))
            .chain([prefix])
            .collect::<HashSet<_>>()
    };
    // Both ways of walking the smaller side.
    for changed in [HashSet::from([prefix]), wide(prefix)] {
        assert!(carried.passed_change(&changed));
    }
    for changed in [HashSet::from([ahead]), wide(ahead)] {
        assert!(!carried.passed_change(&changed));
        carried.after = None;
        assert!(carried.passed_change(&changed), "a finished pass is stale");
        carried.after = Some((prefix, 1).into());
    }
}

#[test]
fn only_a_rule_behind_the_cursor_adds_a_pass() {
    let mut route = rule(PLAIN, 1, peer_v4(SOURCE));
    let mut m = holding_manager(route.family());
    let peer = peer_v4(OBSERVER);
    let keys: Vec<_> = replacements(&mut m, &mut route, 3).into_iter().collect();
    for (at, again) in [(0, true), (1, true), (2, false)] {
        // Fewer changes than keys, and more.
        for extra in [0, 16] {
            let mut carried = carry(&keys.iter().cloned().collect());
            carried.after = Some(keys[1].clone());
            carried.settled = true;
            m.helper_stale_exempt.insert(peer, carried);
            let mut changed: HashSet<_> = [keys[at].flowspec().unwrap()].into();
            changed.extend((0..extra).map(|i| {
                route.rule.components = vec![rustbgpd_wire::FlowSpecComponent::DestinationPrefix(
                    rustbgpd_wire::FlowSpecPrefix::V4(host(2, i)),
                )];
                route.selection_key()
            }));
            m.recheck_helper_stale_flowspec(&changed);
            let settled = m.helper_stale_exempt[&peer].settled;
            assert_eq!(settled, !again, "{at}, {extra} other changes");
        }
    }
}
