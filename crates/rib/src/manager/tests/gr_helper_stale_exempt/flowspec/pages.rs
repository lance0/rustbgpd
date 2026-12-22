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

fn remaining(manager: &RibManager) -> usize {
    manager
        .helper_stale_exempt
        .values()
        .map(|c| c.keys.len())
        .sum::<usize>()
        + manager
            .hold_exempt_withdrawn
            .values()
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
    let helpers: Vec<_> = (0..=kept).map(|i| peer_v4(host(200, i).addr)).collect();
    let mut m = RibManager::new(
        mpsc::channel(1).1,
        dummy_query_rx(),
        None,
        None,
        BgpMetrics::new(),
    )
    .with_eor_grace(crate::EorGraceConfig {
        peers: helpers
            .iter()
            .enumerate()
            .map(|(i, &peer)| crate::EorGracePeerConfig {
                peer: peer.into(),
                deadline: if i == 0 { deadline } else { later },
                families: vec![FAMILY],
            })
            .collect(),
        replay_owners: vec![],
    });
    for &peer in &helpers {
        m.helper_stale_exempt.insert(peer, carry(&gone(1)));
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
    let mut m = RibManager::new(
        mpsc::channel(1).1,
        dummy_query_rx(),
        None,
        None,
        BgpMetrics::new(),
    )
    .with_eor_grace(crate::EorGraceConfig {
        peers: [(HELPERS[0], later), (HELPERS[1], deadline)]
            .map(|(ip, deadline)| crate::EorGracePeerConfig {
                peer: peer_v4(ip).into(),
                deadline,
                families: vec![FAMILY],
            })
            .to_vec(),
        replay_owners: vec![],
    });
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
