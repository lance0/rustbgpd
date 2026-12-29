//! Every paced job finishes with a page limit of one row.
//!
//! A one-row limit is the smallest legal page. Each job below drives the real
//! manager path with `TEST_PAGE_ROWS = TEST_PAGE_CANDIDATES = 1` and
//! `retention_page_rows = 1`, and fails at a bounded turn count if the job
//! stops making progress.

use super::lifecycle::{test_peer_up, test_session_routes_received};
use super::orr_and_held_first_table::PageSizeGuard;
use super::timer_cutoffs::restart;
use super::update_groups::community_chain;
use super::*;
use crate::update::PeerExportPolicyReplacement;
use crate::{SelectionDeferralConfig, SelectionDeferralWaiterConfig};
use rustbgpd_policy::PolicyChain;
use tokio::sync::oneshot::error::TryRecvError;

const V4: (Afi, Safi) = (Afi::Ipv4, Safi::Unicast);
const ROWS: u32 = 4;

fn prefix(n: u32) -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::from(0x0a00_0000 + n), 32)
}

fn route(n: u32, source: Ipv4Addr) -> Route {
    make_route(prefix(n), source)
}

fn one_row_manager() -> (RibManager, mpsc::Sender<RibUpdate>) {
    let (tx, rx) = mpsc::channel(64);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    manager.flush_poll_budget = Duration::ZERO;
    manager.retention_page_rows = 1;
    manager.first_group_build_min_routes = 1;
    manager.initial_dump_defer_min_routes = 1;
    manager.initial_member_replays.min_routes = Some(1);
    super::distribution_window::untimed_window(&mut manager);
    (manager, tx)
}

fn connect(
    manager: &mut RibManager,
    address: Ipv4Addr,
    families: Vec<(Afi, Safi)>,
    gr: Vec<(Afi, Safi)>,
    rr_client: bool,
    export_policy: Option<PolicyChain>,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let peer = peer_v4(address);
    if !gr.is_empty() {
        manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
            peer,
            session_id: 1,
            peer_restart_state: false,
            peer_gr_helper: true,
            peer_restart_time: 120,
            peer_gr_families: preserved(gr),
            peer_enhanced_refresh: true,
            peer_llgr_families: vec![],
            local_llgr_stale_time: 0,
        });
    }
    let (tx, rx) = mpsc::channel(64);
    let mut up = test_peer_up(peer, 1, tx);
    let RibUpdate::PeerUp {
        is_ebgp,
        route_reflector_client,
        sendable_families,
        export_policy: policy,
        ..
    } = &mut up
    else {
        unreachable!()
    };
    *is_ebgp = !rr_client;
    *route_reflector_client = rr_client;
    *sendable_families = families;
    *policy = export_policy;
    manager.handle_update(up);
    rx
}

fn announce(manager: &mut RibManager, source: Ipv4Addr) {
    let rows = (1..=ROWS).map(|n| route(n, source)).collect();
    manager.handle_update(test_session_routes_received(peer_v4(source), 1, rows));
    drain_route_chunks(manager);
}

fn expected_rows() -> BTreeSet<Prefix> {
    (1..=ROWS).map(|n| Prefix::V4(prefix(n))).collect()
}

fn drain_announced(rx: &mut mpsc::Receiver<OutboundRouteUpdate>, seen: &mut BTreeSet<Prefix>) {
    while let Ok(update) = rx.try_recv().map(delivered) {
        seen.extend(update.announce.iter().map(|row| row.prefix));
    }
}

fn drain_withdrawn(rx: &mut mpsc::Receiver<OutboundRouteUpdate>, seen: &mut BTreeSet<Prefix>) {
    while let Ok(update) = rx.try_recv().map(delivered) {
        seen.extend(update.unicast_withdrawals().map(|(prefix, _)| *prefix));
    }
}

#[test]
fn join_initial_replay_proof_walk() {
    let _guard = PageSizeGuard::set(1, 1);
    let (mut manager, _tx) = one_row_manager();
    let source = Ipv4Addr::new(192, 0, 2, 1);
    let member = Ipv4Addr::new(192, 0, 2, 2);
    let _source = connect(&mut manager, source, vec![], vec![], false, None);
    announce(&mut manager, source);
    let mut rx = connect(&mut manager, member, vec![V4], vec![], true, None);
    let walked = || {
        crate::manager::slice_timing::group_work()
            .get("initial_member_proof_walk_rows")
            .copied()
            .unwrap_or(0)
    };
    let before = walked();
    let mut seen = BTreeSet::new();
    let mut eor = false;
    for _ in 0..512 {
        manager.advance_pending_initial_registration();
        while let Ok(update) = rx.try_recv().map(delivered) {
            seen.extend(update.announce.iter().map(|row| row.prefix));
            eor |= !update.end_of_rib.is_empty();
        }
        if eor && !manager.is_initial_member_replay(peer_v4(member)) {
            break;
        }
    }
    assert!(eor, "join with one-row pages did not finish");
    assert!(!manager.is_initial_member_replay(peer_v4(member)));
    assert_eq!(seen, expected_rows());
    assert_eq!(walked() - before, ROWS as usize);
}

/// The join proof walk keys every prefix at path ID zero, not a sibling key.
#[test]
fn join_proof_walk_keys_each_prefix_at_path_zero() {
    let _guard = PageSizeGuard::set(1, 1);
    let (mut manager, _tx) = one_row_manager();
    let source = Ipv4Addr::new(192, 0, 2, 1);
    let member = Ipv4Addr::new(192, 0, 2, 2);
    let _source = connect(&mut manager, source, vec![], vec![], false, None);
    announce(&mut manager, source);
    let _member_rx = connect(&mut manager, member, vec![V4], vec![], true, None);
    let peer = peer_v4(member);
    let mut saw_proof = false;
    for _ in 0..512 {
        manager.advance_pending_initial_registration();
        if let Some(proof) = manager.initial_group_admitted(peer)
            && (1..=ROWS).all(|n| proof.unicast_position(Prefix::V4(prefix(n))).is_some())
        {
            saw_proof = true;
            break;
        }
    }
    assert!(saw_proof, "join proof lacks path-0 keys");
}

#[test]
fn release_selection_walk() {
    let _guard = PageSizeGuard::set(1, 1);
    let (manager, _tx) = one_row_manager();
    let waiter = Ipv4Addr::new(192, 0, 2, 200);
    let mut manager = manager.with_selection_deferral(SelectionDeferralConfig {
        timeout: Duration::from_secs(60),
        waiters: vec![SelectionDeferralWaiterConfig {
            peer: peer_v4(waiter).into(),
            families: vec![V4],
        }],
    });
    let source = Ipv4Addr::new(192, 0, 2, 1);
    let observer = Ipv4Addr::new(192, 0, 2, 2);
    let _source = connect(&mut manager, source, vec![V4], vec![], false, None);
    announce(&mut manager, source);
    let _waiter = connect(&mut manager, waiter, vec![V4], vec![V4], false, None);
    let mut observer_rx = connect(&mut manager, observer, vec![V4], vec![], false, None);
    manager.handle_update(RibUpdate::EndOfRib {
        peer: peer_v4(waiter),
        session_id: 1,
        afi: V4.0,
        safi: V4.1,
    });
    let expected = expected_rows();
    assert!(manager.unicast_release_runnable());
    let mut announced = BTreeSet::new();
    for _ in 0..512 {
        drain_announced(&mut observer_rx, &mut announced);
        if announced == expected && !manager.unicast_release_runnable() {
            break;
        }
        if manager.unicast_release_runnable() {
            manager.advance_unicast_release();
        }
    }
    assert!(!manager.unicast_release_runnable());
    assert_eq!(announced, expected);
}

#[test]
fn departure() {
    let _guard = PageSizeGuard::set(1, 1);
    let (mut manager, _tx) = one_row_manager();
    let source = Ipv4Addr::new(198, 51, 100, 1);
    let receiver = Ipv4Addr::new(192, 0, 2, 1);
    let mut receiver_rx = connect(&mut manager, receiver, vec![V4], vec![], true, None);
    let _source = connect(&mut manager, source, vec![], vec![], false, None);
    let expected = expected_rows();
    announce(&mut manager, source);
    let mut initial = BTreeSet::new();
    drain_announced(&mut receiver_rx, &mut initial);

    assert_eq!(initial, expected);
    manager.handle_update(RibUpdate::PeerDown {
        peer: peer_v4(source),
        session_id: 1,
    });
    assert!(
        manager.source_departure.is_some(),
        "departure was not paced"
    );
    let mut withdrawn = BTreeSet::new();
    for _ in 0..512 {
        drain_withdrawn(&mut receiver_rx, &mut withdrawn);
        if manager.source_departure.is_none() {
            break;
        }
        manager.advance_source_departure();
    }
    drain_withdrawn(&mut receiver_rx, &mut withdrawn);
    assert!(manager.source_departure.is_none());
    assert_eq!(withdrawn, expected);
}

#[test]
fn reload_build() {
    let _guard = PageSizeGuard::set(1, 1);
    let (mut manager, _tx) = one_row_manager();
    let source = Ipv4Addr::new(192, 0, 2, 1);
    let first = Ipv4Addr::new(198, 51, 100, 1);
    let second = Ipv4Addr::new(198, 51, 100, 2);
    let _source = connect(&mut manager, source, vec![], vec![], false, None);
    let mut first_rx = connect(
        &mut manager,
        first,
        vec![V4],
        vec![],
        true,
        Some(community_chain(0xfde8_0001)),
    );
    let mut second_rx = connect(
        &mut manager,
        second,
        vec![V4],
        vec![],
        true,
        Some(community_chain(0xfde8_0001)),
    );
    let first_peer = peer_v4(first);
    let second_peer = peer_v4(second);
    assert_eq!(
        manager.grouped_member_of(first_peer),
        manager.grouped_member_of(second_peer)
    );
    let expected = expected_rows();
    announce(&mut manager, source);
    let mut seen_first = BTreeSet::new();
    let mut seen_second = BTreeSet::new();
    drain_announced(&mut first_rx, &mut seen_first);
    drain_announced(&mut second_rx, &mut seen_second);

    assert_eq!(seen_first, expected);
    assert_eq!(seen_second, expected);
    seen_first.clear();
    seen_second.clear();
    let replacements = [first_peer, second_peer]
        .map(|peer| PeerExportPolicyReplacement {
            original_registration: None,
            peer,
            export_policy: Some(community_chain(0xfde8_0002)),
        })
        .to_vec();
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
        replacements,
        reply,
    });
    assert!(manager.accepted_reload_build(), "reload was not paced");
    let mut finished = false;
    for _ in 0..512 {
        drain_announced(&mut first_rx, &mut seen_first);
        drain_announced(&mut second_rx, &mut seen_second);
        match response.try_recv() {
            Ok(Ok(deferred)) => {
                assert!(deferred.is_empty(), "deferred peers: {deferred:?}");
                finished = true;
                break;
            }
            Ok(Err(error)) => panic!("reload build failed: {error:?}"),
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Closed) => panic!("reload reply closed without a result"),
        }
        if manager.first_group_build.is_some() {
            manager.advance_first_group_build();
        }
    }
    drain_announced(&mut first_rx, &mut seen_first);
    drain_announced(&mut second_rx, &mut seen_second);
    assert!(finished && !manager.accepted_reload_build());
    assert_eq!(seen_first, expected);
    assert_eq!(seen_second, expected);
}

#[test]
fn refresh() {
    let _guard = PageSizeGuard::set(1, 1);
    let (mut manager, _tx) = one_row_manager();
    let source = Ipv4Addr::new(192, 0, 2, 1);
    let member = Ipv4Addr::new(192, 0, 2, 2);
    let mut member_rx = connect(&mut manager, member, vec![V4], vec![], true, None);
    let _source = connect(&mut manager, source, vec![], vec![], false, None);
    let expected = expected_rows();
    announce(&mut manager, source);
    let mut initial = BTreeSet::new();
    drain_announced(&mut member_rx, &mut initial);

    assert_eq!(initial, expected);
    let peer = peer_v4(member);
    let (reply, mut accepted) = oneshot::channel();
    let (done, mut completed) = oneshot::channel();
    manager.handle_update(RibUpdate::RefreshPeerOutbound {
        peer,
        reply,
        done: Some(done),
    });
    accepted.try_recv().expect("refresh accepted").unwrap();
    assert!(
        manager.is_initial_member_replay(peer),
        "forced refresh was not paced"
    );
    let mut resent = BTreeSet::new();
    for _ in 0..512 {
        drain_announced(&mut member_rx, &mut resent);
        if completed.try_recv() == Err(TryRecvError::Closed) {
            break;
        }
        if manager.is_initial_member_replay(peer) {
            manager.advance_pending_initial_registration();
        }
    }
    drain_announced(&mut member_rx, &mut resent);
    assert_eq!(completed.try_recv(), Err(TryRecvError::Closed));
    assert!(!manager.is_initial_member_replay(peer));
    assert_eq!(resent, expected);
}

#[test]
fn stale_sweep() {
    let _guard = PageSizeGuard::set(1, 1);
    let (mut manager, _tx) = one_row_manager();
    let source = Ipv4Addr::new(198, 51, 100, 1);
    let receiver = Ipv4Addr::new(192, 0, 2, 1);
    let mut receiver_rx = connect(&mut manager, receiver, vec![V4], vec![], true, None);
    let _source = connect(&mut manager, source, vec![], vec![], false, None);
    announce(&mut manager, source);
    while let Ok(update) = receiver_rx.try_recv() {
        drop(delivered(update));
    }
    manager.handle_update(restart(source, 1, 120, 360));
    assert!(
        manager.source_departure.is_some(),
        "stale sweep was not paced"
    );
    for _ in 0..512 {
        while let Ok(update) = receiver_rx.try_recv() {
            drop(delivered(update));
        }
        if manager.source_departure.is_none() {
            break;
        }
        manager.advance_source_departure();
    }
    assert!(manager.source_departure.is_none());
    let rib = manager.ribs.get(&peer_v4(source)).expect("retained input");
    assert_eq!(
        rib.iter().map(|row| row.prefix).collect::<BTreeSet<_>>(),
        expected_rows()
    );
    assert!(
        rib.iter().all(|row| row.is_stale),
        "stale sweep left fresh routes"
    );
}
