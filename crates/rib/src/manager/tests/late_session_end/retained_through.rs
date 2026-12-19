//! `EndRetainedThrough` ends only the retained routes an old enough session
//! supplied. Session 1 supplies A, B and C and ends with retention. Its
//! reconnect, session 2, sends no End-of-RIB: it re-announces B, withdraws
//! C, adds D and, in the paired run, re-announces A unchanged. When session
//! 2 ends with retention too, every route left is stale and the retention
//! owner is 2, so neither tells which routes session 1 supplied.
use super::*;
use crate::RetainedEnd;
use std::sync::Mutex;
use tokio::sync::oneshot;

const A: u8 = 1;
const B: u8 = 2;
const C: u8 = 3;
const D: u8 = 4;

fn end(manager: &mut RibManager, through: u64) -> RetainedEnd {
    end_at(manager, through, None)
}

fn end_at(
    manager: &mut RibManager,
    through: u64,
    before_redial: Option<Arc<crate::update::RetainedRedial>>,
) -> RetainedEnd {
    let (reply, mut answer) = oneshot::channel();
    manager.handle_update(RibUpdate::EndRetainedThrough {
        peer: peer(),
        through,
        before_redial,
        reply,
    });
    answer.try_recv().expect("answered in the same turn")
}

/// Session `session_id` ends with retention: under notification GR, or
/// with every family skipping the GR phase straight into LLGR.
fn retire(manager: &mut RibManager, session_id: u64, llgr: bool) {
    manager.handle_update(if llgr {
        RibUpdate::PeerGracefulRestart {
            peer: peer(),
            session_id,
            restart_time: 0,
            stale_routes_time: 120,
            gr_families: vec![],
            peer_notification_gr: true,
            peer_llgr_capable: true,
            peer_llgr_families: llgr_both(),
            llgr_stale_time: 3600,
        }
    } else {
        restart_end_for(session_id, vec![DUAL_STACK[0]], true)
    });
}

fn reconnect(manager: &mut RibManager, session_id: u64, llgr: bool) {
    let (gr, families) = if llgr {
        (vec![], llgr_both())
    } else {
        (vec![DUAL_STACK[0]], vec![])
    };
    manager.handle_update(reconnect_context(session_id, gr, families));
    peer_up_superseding(manager, session_id, Some(session_id - 1));
}

fn withdraw(manager: &mut RibManager, session_id: u64, octet: u8) {
    manager.handle_update(RibUpdate::RoutesReceived {
        session_id,
        peer: peer(),
        announced: vec![],
        withdrawn: vec![(v4(octet), 0)],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(manager);
}

/// Whether the peer holds the route to `octet`, retained, and selected.
fn retained(manager: &RibManager, octet: u8) -> bool {
    held(manager, octet).is_some_and(|(gr, llgr, selected)| (gr || llgr) && selected)
}

fn gone(manager: &RibManager, octet: u8) -> bool {
    held(manager, octet).is_none() && manager.loc_rib.get(&v4(octet)).is_none()
}

/// Session 2 is registered after the history above, before its own end.
fn reconnected(llgr: bool, refresh_a: bool) -> RibManager {
    let mut manager = test_manager();
    peer_up(&mut manager, 1);
    for octet in [A, B, C] {
        announce(&mut manager, 1, octet);
    }
    retire(&mut manager, 1, llgr);
    reconnect(&mut manager, 2, llgr);
    announce(&mut manager, 2, B);
    withdraw(&mut manager, 2, C);
    announce(&mut manager, 2, D);
    if refresh_a {
        announce(&mut manager, 2, A);
    }
    manager
}

fn histories() -> impl Iterator<Item = (bool, bool)> {
    [false, true]
        .into_iter()
        .flat_map(|llgr| [false, true].map(|refresh_a| (llgr, refresh_a)))
}

/// Mutation-red: without the record taken at restart ends, the end cannot
/// attribute the routes and answers `Unproven`, leaving A.
#[tokio::test(start_paused = true)]
async fn ends_only_what_the_earlier_session_supplied() {
    for (llgr, refresh_a) in histories() {
        let case = format!("llgr={llgr} refresh_a={refresh_a}");
        let mut manager = reconnected(llgr, refresh_a);
        retire(&mut manager, 2, llgr);
        for octet in [A, B, D] {
            assert!(retained(&manager, octet), "{case}: {octet} before");
        }
        let deadlines = (
            manager.gr_stale_deadlines.get(&peer()).copied(),
            manager.llgr_stale_deadlines.for_peer(peer()).to_vec(),
        );

        let expected = if refresh_a {
            RetainedEnd::Nothing
        } else {
            RetainedEnd::Ended { routes: 1 }
        };
        assert_eq!(end(&mut manager, 1), expected, "{case}");
        assert_eq!(gone(&manager, A), !refresh_a, "{case}");
        assert!(retained(&manager, B) && retained(&manager, D), "{case}");
        assert!(gone(&manager, C), "{case}");
        // The routes left keep their original deadlines.
        assert_eq!(
            (
                manager.gr_stale_deadlines.get(&peer()).copied(),
                manager.llgr_stale_deadlines.for_peer(peer()).to_vec(),
            ),
            deadlines,
            "{case}"
        );
        assert_eq!(end(&mut manager, 1), RetainedEnd::Nothing, "{case}");

        let left = 2 + usize::from(refresh_a);
        assert_eq!(
            end(&mut manager, 2),
            RetainedEnd::Ended { routes: left },
            "{case}"
        );
        for octet in [A, B, C, D] {
            assert!(gone(&manager, octet), "{case}: {octet} after");
        }
        assert_eq!(retention(&manager), (0, 0, false), "{case}");
        assert!(!manager.stale_suppliers.contains_key(&peer()), "{case}");
        assert_eq!(end(&mut manager, 2), RetainedEnd::Nothing, "{case}");
    }
}

/// While session 2 is registered only session 1's routes are stale; ending
/// them leaves the registration and its routes alone.
#[tokio::test(start_paused = true)]
async fn a_live_successor_keeps_its_own_routes() {
    for (llgr, refresh_a) in histories() {
        let case = format!("llgr={llgr} refresh_a={refresh_a}");
        let mut manager = reconnected(llgr, refresh_a);
        let expected = if refresh_a {
            RetainedEnd::Nothing
        } else {
            RetainedEnd::Ended { routes: 1 }
        };
        assert_eq!(end(&mut manager, 1), expected, "{case}");
        assert_eq!(gone(&manager, A), !refresh_a, "{case}");
        for octet in [B, D] {
            assert_eq!(held(&manager, octet), Some((false, false, true)), "{case}");
        }
        assert_eq!(live(&manager), [2], "{case}");
        assert_eq!(manager.current_session_id(peer()), Some(2), "{case}");
    }
}

/// A replacement that retires session 2 marks its routes at `PeerUp`; the
/// retention owner is still session 1 there. Only the LLGR-stale A from
/// session 1 survives that mark (RFC 9494 §4.2).
/// Mutation-red: without the record at the replacement's `PeerUp`, session
/// 1 still reads as the newest supplier and B and D end with A.
#[tokio::test(start_paused = true)]
async fn a_replacement_mark_records_the_retired_supplier() {
    let mut manager = reconnected(true, false);
    reconnect(&mut manager, 3, true);
    assert_eq!(manager.retention_owner.get(&peer()), Some(&1));
    for octet in [A, B, D] {
        assert!(retained(&manager, octet), "{octet}");
    }
    assert_eq!(end(&mut manager, 1), RetainedEnd::Ended { routes: 1 });
    assert!(gone(&manager, A));
    assert!(retained(&manager, B) && retained(&manager, D));
    assert_eq!(live(&manager), [3]);
}

/// Three generations: session 3 reconnects after session 2's end, keeps
/// D, adds E and ends too. Each end takes only its own generation.
/// Mutation-red: filing every inherited route under the previous mark's
/// session moves A into session 2's generation, so ending session 1's
/// routes finds nothing.
#[tokio::test(start_paused = true)]
async fn nested_generations_end_one_at_a_time() {
    const E: u8 = 5;
    for llgr in [false, true] {
        let mut manager = reconnected(llgr, false);
        retire(&mut manager, 2, llgr);
        reconnect(&mut manager, 3, llgr);
        announce(&mut manager, 3, D);
        announce(&mut manager, 3, E);
        retire(&mut manager, 3, llgr);
        for octet in [A, B, D, E] {
            assert!(retained(&manager, octet), "llgr={llgr}: {octet}");
        }
        assert_eq!(end(&mut manager, 1), RetainedEnd::Ended { routes: 1 });
        assert!(gone(&manager, A), "llgr={llgr}");
        assert_eq!(end(&mut manager, 2), RetainedEnd::Ended { routes: 1 });
        assert!(gone(&manager, B), "llgr={llgr}");
        assert!(
            retained(&manager, D) && retained(&manager, E),
            "llgr={llgr}"
        );
        assert_eq!(end(&mut manager, 3), RetainedEnd::Ended { routes: 2 });
        assert_eq!(retention(&manager), (0, 0, false), "llgr={llgr}");
    }
}

/// End-of-RIB from session 2 removes A before session 2 ends, so nothing
/// session 1 supplied is left, and the record goes with the stale routes.
#[tokio::test(start_paused = true)]
async fn end_of_rib_leaves_nothing_to_end() {
    let mut manager = reconnected(false, false);
    end_of_rib(&mut manager, 2);
    assert!(gone(&manager, A));
    assert!(!manager.stale_suppliers.contains_key(&peer()));
    retire(&mut manager, 2, false);
    assert_eq!(end(&mut manager, 1), RetainedEnd::Nothing);
    assert!(retained(&manager, B) && retained(&manager, D));
}

/// Session id 0 names an emitter without identity: nothing can be
/// attributed to it or through it.
#[tokio::test(start_paused = true)]
async fn session_id_zero_is_unproven() {
    let mut manager = reconnected(false, false);
    retire(&mut manager, 2, false);
    assert_eq!(end(&mut manager, 0), RetainedEnd::Unproven);
    for octet in [A, B, D] {
        assert!(retained(&manager, octet), "{octet}");
    }
}

/// One filed key: the route identity and its generation. A hash-table
/// bucket adds a control byte, and the table keeps at least one empty
/// bucket in eight.
#[test]
fn a_filed_key_is_28_bytes() {
    assert_eq!(size_of::<((Prefix, u32), u32)>(), 28);
}

/// A reconnect in the same task reuses its session id. Session 2 refreshes
/// A on its second connection, so A is its own when it ends again; only B
/// is still session 1's.
/// Mutation-red: keeping the filed key on a replacement ends A too.
#[tokio::test(start_paused = true)]
async fn a_reused_session_id_keeps_what_it_refreshed() {
    for llgr in [false, true] {
        let mut manager = test_manager();
        peer_up(&mut manager, 1);
        announce(&mut manager, 1, A);
        announce(&mut manager, 1, B);
        retire(&mut manager, 1, llgr);
        reconnect(&mut manager, 2, llgr);
        retire(&mut manager, 2, llgr);
        let (gr, families) = if llgr {
            (vec![], llgr_both())
        } else {
            (vec![DUAL_STACK[0]], vec![])
        };
        manager.handle_update(reconnect_context(2, gr, families));
        peer_up(&mut manager, 2);
        announce(&mut manager, 2, A);
        retire(&mut manager, 2, llgr);
        assert!(
            retained(&manager, A) && retained(&manager, B),
            "llgr={llgr}"
        );

        assert_eq!(
            end(&mut manager, 1),
            RetainedEnd::Ended { routes: 1 },
            "llgr={llgr}"
        );
        assert!(gone(&manager, B), "llgr={llgr}");
        assert!(retained(&manager, A), "llgr={llgr}");
    }
}

/// A and B start in the same generation. Relearning A removes it from
/// the old supplier even if it is stale again when commit arrives.
#[tokio::test(start_paused = true)]
async fn redial_boundary_survives_repeated_drops_and_an_end_retry() {
    for llgr in [false, true] {
        let mut manager = test_manager();
        peer_up(&mut manager, 1);
        announce(&mut manager, 1, A);
        announce(&mut manager, 1, B);
        retire(&mut manager, 1, llgr);
        let boundary = Arc::new(crate::update::RetainedRedial::default());
        assert_eq!(
            end_at(&mut manager, 1, Some(boundary.clone())),
            RetainedEnd::Unproven
        );
        manager.handle_update(RibUpdate::CaptureRetainedRedial {
            peer: peer(),
            session_id: 1,
            boundary: boundary.clone(),
        });
        for prefix in [A, C] {
            let (gr, families) = if llgr {
                (vec![], llgr_both())
            } else {
                (vec![DUAL_STACK[0]], vec![])
            };
            manager.handle_update(reconnect_context(1, gr, families));
            peer_up(&mut manager, 1);
            announce(&mut manager, 1, prefix);
            retire(&mut manager, 1, llgr);
        }
        assert_eq!(
            end_at(&mut manager, 1, Some(boundary.clone())),
            RetainedEnd::Ended { routes: 1 }
        );
        assert_eq!(
            end_at(&mut manager, 1, Some(boundary)),
            RetainedEnd::Nothing
        );
        assert!(gone(&manager, B));
        assert!(retained(&manager, A) && retained(&manager, C));
    }
}

#[tokio::test(start_paused = true)]
async fn an_expired_redial_boundary_cannot_claim_a_later_retention() {
    let mut manager = test_manager();
    peer_up(&mut manager, 1);
    announce(&mut manager, 1, A);
    retire(&mut manager, 1, false);
    let boundary = Arc::new(crate::update::RetainedRedial::default());
    manager.handle_update(RibUpdate::CaptureRetainedRedial {
        peer: peer(),
        session_id: 1,
        boundary: boundary.clone(),
    });
    manager.handle_update(reconnect_context(1, vec![DUAL_STACK[0]], vec![]));
    peer_up(&mut manager, 1);
    announce(&mut manager, 1, A);
    retire(&mut manager, 1, false);
    assert_eq!(
        end_at(&mut manager, 1, Some(boundary)),
        RetainedEnd::Nothing
    );
    assert!(retained(&manager, A));
}

/// A VPN route inherited beside unicast ones has no filed supplier, so
/// neither an older end nor a live successor's end can be precise.
#[tokio::test(start_paused = true)]
async fn an_inherited_route_of_another_family_is_unproven() {
    const VPN: (Afi, Safi) = (Afi::Ipv4, Safi::MplsVpn);
    let families = vec![DUAL_STACK[0], VPN];
    let vpn = |manager: &mut RibManager, session_id| {
        manager.handle_update(RibUpdate::VpnRoutesReceived {
            peer: peer(),
            session_id,
            announced: vec![make_vpn_rib_route(Ipv4Addr::new(192, 0, 2, 1), 9, 100, 100)],
            withdrawn: vec![],
        });
        drain_route_chunks(manager);
    };
    let mut manager = test_manager();
    manager.handle_update(reconnect_context(1, families.clone(), vec![]));
    peer_up(&mut manager, 1);
    announce(&mut manager, 1, A);
    vpn(&mut manager, 1);
    manager.handle_update(restart_end_for(1, families.clone(), true));
    manager.handle_update(reconnect_context(2, families.clone(), vec![]));
    peer_up_superseding(&mut manager, 2, Some(1));
    announce(&mut manager, 2, B);
    let stale = |manager: &RibManager| manager.retained_stale_count(peer());
    assert_eq!(stale(&manager), 2);
    assert_eq!(end(&mut manager, 1), RetainedEnd::Unproven);
    assert_eq!(stale(&manager), 2);

    manager.handle_update(restart_end_for(2, families, true));
    assert_eq!(stale(&manager), 3);
    assert_eq!(end(&mut manager, 1), RetainedEnd::Unproven);
    assert_eq!(stale(&manager), 3);
    assert!(retained(&manager, A) && retained(&manager, B));
}

/// Stale expiry removes every retained route, and the record with them,
/// whether the peer is down or a successor is registered.
/// Mutation-red: without the prune after the expiry sweep, the record
/// outlives the routes beside the registered successor.
#[tokio::test(start_paused = true)]
async fn stale_expiry_forgets_the_record() {
    for successor in [false, true] {
        let mut manager = reconnected(false, false);
        retire(&mut manager, 2, false);
        assert_eq!(manager.ribs[&peer()].inherited_len(), 1);
        if successor {
            reconnect(&mut manager, 3, false);
        }
        let deadline = manager.gr_stale_deadlines[&peer()];
        tokio::time::advance(deadline - tokio::time::Instant::now()).await;
        manager.advance_stale_expiry(super::super::super::graceful_restart::StaleExpiry::Gr(
            tokio::time::Instant::now(),
        ));
        assert_eq!(retention(&manager).1, 0, "successor={successor}");
        assert!(
            !manager.stale_suppliers.contains_key(&peer()),
            "successor={successor}"
        );
        assert!(
            manager
                .ribs
                .get(&peer())
                .is_none_or(|rib| rib.inherited_len() == 0)
        );
    }
}

/// Eight inherited routes filed under one generation or spread over eight:
/// the mark that files them and the end that reads them visit the same
/// routes either way.
#[tokio::test(start_paused = true)]
async fn work_is_flat_in_generations() {
    let measure = |generations: u8| {
        let mut manager = test_manager();
        peer_up(&mut manager, 1);
        let per_session = 8 / generations;
        let mut octet = 0;
        let mut supply = |manager: &mut RibManager, session_id| {
            for _ in 0..per_session {
                octet += 1;
                announce(manager, session_id, octet);
            }
        };
        supply(&mut manager, 1);
        retire(&mut manager, 1, false);
        for session_id in 2..=u64::from(generations) {
            reconnect(&mut manager, session_id, false);
            supply(&mut manager, session_id);
            retire(&mut manager, session_id, false);
        }
        let last = u64::from(generations) + 1;
        reconnect(&mut manager, last, false);
        let visits = Arc::new(Mutex::new(BTreeMap::<&'static str, usize>::new()));
        manager.replacement_readiness_test_hook = Some(Arc::new({
            let visits = Arc::clone(&visits);
            move |stage| *visits.lock().unwrap().entry(stage).or_default() += 1
        }));
        retire(&mut manager, last, false);
        assert_eq!(manager.ribs[&peer()].inherited_len(), 8);
        let mark = visits.lock().unwrap().get("gr_mark").copied();
        visits.lock().unwrap().clear();
        assert_eq!(
            end(&mut manager, last - 1),
            RetainedEnd::Ended { routes: 8 }
        );
        let end = visits.lock().unwrap().clone();
        (mark, end)
    };
    let one = measure(1);
    assert!(one.0.is_some_and(|visits| visits >= 8), "{one:?}");
    assert_eq!(measure(8), one);
}
