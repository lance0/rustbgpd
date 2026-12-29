//! End-of-RIB toward a helper with conditional advertisements attached.

use super::super::conditional_advertisement::absent_if;
use super::*;
use crate::{ConditionalAdvertiseIf, ConditionalAdvertisement, ConditionalAdvertisementSet};

/// A second source, which announces the condition.
const COND: PeerId = peer_v4(Ipv4Addr::new(10, 0, 0, 4));
const SEC: Duration = Duration::from_secs(1);
/// The route the helper kept, and the IPv4 condition.
const KEPT: u8 = 1;
const CONDITION: u8 = 9;

fn condition(v6: bool) -> Prefix {
    if v6 {
        Prefix::V6(rustbgpd_wire::Ipv6Prefix::new(
            "2001:db8:9::".parse().unwrap(),
            48,
        ))
    } else {
        prefix(CONDITION)
    }
}

/// One definition over all routes, attached to the helper.
fn attached(
    when: ConditionalAdvertiseIf,
    settle: Duration,
    v6: bool,
) -> ConditionalAdvertisementSet {
    let definition = ConditionalAdvertisement {
        advertise_if: when,
        condition_prefixes: vec![rustbgpd_policy::sets::PrefixSetEntry::exact(condition(v6))],
        ..absent_if(settle)
    };
    ConditionalAdvertisementSet {
        attachments: BTreeMap::from([(
            HELPER.endpoint().unwrap(),
            vec![Arc::clone(&definition.name)],
        )]),
        definitions: vec![definition],
    }
}

fn announce_condition(v6: bool) -> RibUpdate {
    let mut update = routes(COND, 1, &[CONDITION], &[]);
    if let RibUpdate::RoutesReceived { announced, .. } = &mut update
        && v6
    {
        let mut route = make_v6_route(
            rustbgpd_wire::Ipv6Prefix::new("2001:db8:9::".parse().unwrap(), 48),
            "2001:db8::4".parse().unwrap(),
        );
        set_peer(&mut route, COND);
        *announced = vec![route];
    }
    update
}

/// Whether the helper had the kept route when each IPv4 End-of-RIB arrived.
fn markers(output: &mut Output, sent: &mut bool) -> Vec<bool> {
    let mut seen = vec![];
    while let Ok(update) = output.try_recv() {
        *sent &= !update
            .unicast_withdrawals()
            .any(|(p, _)| *p == prefix(KEPT));
        *sent |= update.announce.iter().any(|r| r.prefix == prefix(KEPT));
        if update.end_of_rib.contains(&V4) {
            seen.push(*sent);
        }
    }
    seen
}

/// The controlled route goes out before End-of-RIB: with the default settle
/// time, without one, with the condition in the other family, and when the
/// neighbor with the condition returns after the condition settled as absent.
#[tokio::test(start_paused = true)]
async fn controlled_routes_precede_end_of_rib() {
    use ConditionalAdvertiseIf::{Absent, Present};
    let mut failed = vec![];
    for (when, settle, v6, late) in [
        (Present, 5, false, 0),
        (Present, 5, false, 10),
        (Present, 0, false, 10),
        (Present, 5, true, 0),
        (Present, 0, true, 0),
        (Present, 0, true, 10),
        (Present, 5, true, 10),
        (Absent, 5, false, 0),
        (Absent, 5, true, 0),
    ] {
        let family = if v6 { V6 } else { V4 };
        let mut roster = vec![source(X, &[V4])];
        if when == Present {
            roster.push(source(COND, &[family]));
        }
        let (tx, rx) = mpsc::channel(64);
        let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        let actor = tokio::spawn(
            install(manager, roster)
                .with_conditional_advertisements(attached(when, settle * SEC, v6))
                .run(),
        );
        let (helper, mut out) = session(HELPER, 1, open(&[V4]));
        let (x, _x) = session(X, 1, open(&[V4]));
        for message in helper.into_iter().chain(x) {
            tx.send(message).await.unwrap();
        }
        tx.send(routes(X, 1, &[KEPT], &[])).await.unwrap();
        tx.send(end_of_rib(X, 1, V4)).await.unwrap();
        sync(&tx).await;
        tokio::time::sleep(late * SEC).await;
        let (cond, _cond) = session(COND, 1, open(&[family]));
        if when == Present {
            for message in cond {
                tx.send(message).await.unwrap();
            }
            tx.send(announce_condition(v6)).await.unwrap();
            tx.send(end_of_rib(COND, 1, family)).await.unwrap();
        }
        tokio::time::sleep(settle * SEC + SEC).await;
        sync(&tx).await;
        let seen = markers(&mut out, &mut false);
        if seen != [true] {
            failed.push((when, settle, v6, late, seen));
        }
        drop(tx);
        actor.await.unwrap();
    }
    assert!(
        failed.is_empty(),
        "kept route sent before each End-of-RIB: {failed:?}"
    );
}

/// Clients that lose nothing at End-of-RIB, or have no definition attached,
/// do not wait for the settle time. Neither does a cold start.
#[tokio::test(start_paused = true)]
async fn other_clients_do_not_wait_for_conditions() {
    let restarting = Open {
        restarting: true,
        ..open(&[V4])
    };
    let plain = Open {
        gr: None,
        ..open(&[V4])
    };
    for (restart, peer, client) in [
        (true, OTHER, open(&[V4])),
        (true, HELPER, restarting),
        (true, HELPER, plain),
        (false, HELPER, open(&[V4])),
    ] {
        let start = if restart {
            planned(vec![source(X, &[V4])])
        } else {
            cold()
        };
        let mut m = start.with_conditional_advertisements(attached(
            ConditionalAdvertiseIf::Present,
            5 * SEC,
            false,
        ));
        let mut out = up(&mut m, peer, 1, client);
        let _x = up(&mut m, X, 1, open(&[V4]));
        m.handle_update(end_of_rib(X, 1, V4));
        drain_unicast_release(&mut m);
        drain_resync_ticks(&mut m);
        assert_eq!(eors(&mut m, &mut out), [V4], "{peer}");
    }
}

/// Definitions control unicast routes only: End-of-RIB of another family
/// does not wait for them.
#[tokio::test(start_paused = true)]
async fn conditions_hold_end_of_rib_for_unicast_only() {
    let flowspec = (Afi::Ipv4, Safi::FlowSpec);
    let set = attached(ConditionalAdvertiseIf::Present, 5 * SEC, false);
    let mut m = planned(vec![source(X, &[V4])]).with_conditional_advertisements(set);
    let mut out = up(&mut m, HELPER, 1, open(&[V4, flowspec]));
    let _x = up(&mut m, X, 1, open(&[V4]));
    m.handle_update(end_of_rib(X, 1, V4));
    drain_unicast_release(&mut m);
    settle(&mut m);
    assert_eq!(eors(&mut m, &mut out), [flowspec]);
}

/// The neighbor with the condition returns after the 30 seconds. It is no
/// longer waited for, but selection of its family is held for its table, and
/// End-of-RIB toward a helper that returns now follows that.
#[tokio::test(start_paused = true)]
async fn end_of_rib_follows_the_selection_of_a_condition_in_the_other_family() {
    let set = attached(ConditionalAdvertiseIf::Present, Duration::ZERO, true);
    let mut m =
        planned(vec![source(X, &[V4]), source(COND, &[V6])]).with_conditional_advertisements(set);
    let _x = up(&mut m, X, 1, open(&[V4]));
    feed(&mut m, X, 1, &[KEPT], &[]);
    m.handle_update(end_of_rib(X, 1, V4));
    drain_unicast_release(&mut m);
    after(&mut m, LIMIT).await;
    let _cond = up(&mut m, COND, 1, open(&[V6]));
    let mut out = up(&mut m, HELPER, 1, open(&[V4]));
    settle(&mut m);
    let mut routed = false;
    assert_eq!(markers(&mut out, &mut routed), [] as [bool; 0]);
    m.handle_update(announce_condition(true));
    drain_route_chunks(&mut m);
    m.handle_update(end_of_rib(COND, 1, V6));
    drain_unicast_release(&mut m);
    settle(&mut m);
    assert_eq!(markers(&mut out, &mut routed), [true]);
}

/// A settle time that outlasts the restart window does not hold End-of-RIB
/// longer, and removing the definition ends the wait at once.
#[tokio::test(start_paused = true)]
async fn the_restart_window_or_a_reload_ends_the_wait_for_conditions() {
    for reload in [false, true] {
        let mut m = planned(vec![source(X, &[V4])]).with_conditional_advertisements(attached(
            ConditionalAdvertiseIf::Present,
            600 * SEC,
            false,
        ));
        let mut out = up(&mut m, HELPER, 1, open(&[V4]));
        let _x = up(&mut m, X, 1, open(&[V4]));
        m.handle_update(end_of_rib(X, 1, V4));
        drain_unicast_release(&mut m);
        drain_resync_ticks(&mut m);
        after(&mut m, MARKER.checked_sub(MS).unwrap()).await;
        assert_eq!(eors(&mut m, &mut out), []);
        if reload {
            let _ = m.handle_install_conditional_advertisements(
                ConditionalAdvertisementSet::default(),
                &[],
            );
            drain_resync_ticks(&mut m);
        } else {
            after(&mut m, MS).await;
        }
        assert_eq!(eors(&mut m, &mut out), [V4], "reload={reload}");
    }
}

/// The running actor wakes at the end of the restart window, also with no
/// other deadline left.
#[tokio::test(start_paused = true)]
async fn the_actor_wakes_at_the_end_of_the_window_for_conditions() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let set = attached(ConditionalAdvertiseIf::Present, 600 * SEC, false);
    let actor = tokio::spawn(
        install(manager, vec![source(X, &[V4])])
            .with_conditional_advertisements(set)
            .run(),
    );
    let (helper, mut out) = session(HELPER, 1, open(&[V4]));
    let (x, _x) = session(X, 1, open(&[V4]));
    for message in helper.into_iter().chain(x) {
        tx.send(message).await.unwrap();
    }
    tx.send(end_of_rib(X, 1, V4)).await.unwrap();
    sync(&tx).await;
    assert_eq!(markers(&mut out, &mut false), [] as [bool; 0]);
    // No message follows: only the timer can wake the actor.
    let limit = MARKER + SEC;
    let update = tokio::time::timeout(limit, out.recv()).await;
    assert_eq!(update.unwrap().unwrap().end_of_rib, [V4]);
    drop(tx);
    actor.await.unwrap();
}

/// A reload with a definition that reads a data set the same reload publishes:
/// End-of-RIB waits until the condition is looked up in the new data.
#[tokio::test(start_paused = true)]
async fn a_reload_that_publishes_the_data_of_a_condition_holds_end_of_rib() {
    use super::super::conditional_advertisement_export::{data, dataset_chain};
    use rustbgpd_policy::datasets::{DatasetHandle, DatasetKind};

    // The second rule cannot be computed: the condition stays unknown, and
    // there is nothing to wait for.
    for (rule, expected) in [
        (" { accept } reject", true),
        (" { set med route.origin-as } reject", false),
    ] {
        let handle = Arc::new(DatasetHandle::new(
            "upstreams",
            DatasetKind::Prefix,
            data(None),
        ));
        let mut m = planned(vec![source(X, &[V4])]);
        let mut out = up(&mut m, HELPER, 1, open(&[V4]));
        let _x = up(&mut m, X, 1, open(&[V4]));
        feed(&mut m, X, 1, &[KEPT, CONDITION], &[]);
        let mut set = attached(ConditionalAdvertiseIf::Present, 5 * SEC, false);
        set.definitions[0].condition_policy = Some(dataset_chain("upstreams", &handle, rule));
        let swapping = ["upstreams".to_string()];
        let _ = m.handle_install_conditional_advertisements(set, &swapping);
        m.handle_update(end_of_rib(X, 1, V4));
        drain_unicast_release(&mut m);
        drain_resync_ticks(&mut m);
        tick(&mut m);
        let mut routed = false;
        assert_eq!(markers(&mut out, &mut routed), [] as [bool; 0]);
        handle.refresh(data(Some(Ipv4Prefix::new(
            Ipv4Addr::new(203, 0, CONDITION, 0),
            24,
        ))));
        m.handle_reobserve_conditional_advertisement_datasets(&swapping, &[]);
        drain_resync_ticks(&mut m);
        tick(&mut m);
        assert_eq!(markers(&mut out, &mut routed), [expected], "{rule}");
    }
}

fn inject_blackhole(m: &mut RibManager) {
    let mut injected = make_route(
        Ipv4Prefix::new(Ipv4Addr::new(203, 0, KEPT, 0), 24),
        Ipv4Addr::new(10, 0, 0, 1),
    );
    injected.peer = PeerId::LOCAL;
    injected.origin_type = crate::route::RouteOrigin::Local;
    // Of the unicast routes, only blackholes are withdrawn during a hold.
    AttrSet::edit(&mut injected.attributes, |attributes| {
        attributes.push(rustbgpd_wire::PathAttribute::Communities(vec![
            rustbgpd_wire::COMMUNITY_BLACKHOLE,
        ]));
    });
    let (reply, _rx) = oneshot::channel();
    m.handle_inject_route(injected, reply);
}

/// An injected blackhole deleted while the helper was away is withdrawn from it
/// although only the settle time still holds End-of-RIB.
#[tokio::test(start_paused = true)]
async fn deleted_blackhole_leaves_a_returning_helper_while_conditions_settle() {
    let mut set = attached(ConditionalAdvertiseIf::Absent, Duration::ZERO, false);
    // Settled and advertising: the helper gets the injected route.
    let mut m = planned(vec![source(X, &[V4])]).with_conditional_advertisements(set.clone());
    let mut out = up(&mut m, HELPER, 1, open(&[V4]));
    let _x = up(&mut m, X, 1, open(&[V4]));
    inject_blackhole(&mut m);
    m.handle_update(end_of_rib(X, 1, V4));
    drain_unicast_release(&mut m);
    drain_resync_ticks(&mut m);
    tick(&mut m);
    let mut routed = false;
    assert_eq!(markers(&mut out, &mut routed), [true]);
    m.handle_update(RibUpdate::PeerGracefulRestart {
        peer: HELPER,
        session_id: 1,
        restart_time: 120,
        stale_routes_time: 360,
        gr_families: vec![V4],
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: vec![],
        llgr_stale_time: 0,
    });
    drain_source_departure(&mut m);
    let (reply, _rx) = oneshot::channel();
    m.handle_withdraw_injected(prefix(KEPT), 0, false, "", false, reply);
    // The condition appears, so its settle timer runs when the helper is back.
    set.definitions[0].settle_time = 60 * SEC;
    let _ = m.handle_install_conditional_advertisements(set, &[]);
    feed(&mut m, X, 1, &[CONDITION], &[]);
    let mut out = up(&mut m, HELPER, 2, open(&[V4]));
    drain_resync_ticks(&mut m);
    tick(&mut m);
    let (mut withdrawn, mut marked) = (false, false);
    while let Ok(update) = out.try_recv() {
        withdrawn |= update
            .unicast_withdrawals()
            .any(|(p, _)| *p == prefix(KEPT));
        marked |= update.end_of_rib.contains(&V4);
    }
    assert!(!marked, "the settle timer holds End-of-RIB");
    assert!(withdrawn, "the deleted route stays at the helper");
}

/// The status is answered while the first table is still being sent, and says
/// the same as after it.
#[tokio::test(start_paused = true)]
async fn the_status_is_answered_during_the_release_after_a_restart() {
    fn status(m: &mut RibManager) -> crate::ConditionalAdvertisementStatus {
        let (reply, mut answer) = oneshot::channel();
        m.serve_general_query(RibUpdate::QueryConditionalAdvertisements { reply });
        let mut definitions = answer.try_recv().expect("the status waits");
        definitions.remove(0)
    }

    let mut m = planned(vec![source(X, &[V4])]).with_conditional_advertisements(attached(
        ConditionalAdvertiseIf::Present,
        5 * SEC,
        false,
    ));
    let _out = up(&mut m, HELPER, 1, open(&[V4]));
    let _x = up(&mut m, X, 1, open(&[V4]));
    feed(&mut m, X, 1, &[KEPT, CONDITION], &[]);
    // More than one page, so that the release takes several turns.
    let table = (0..2048_u32)
        .map(|offset| {
            let address = Ipv4Addr::from(0x0a80_0000 + offset);
            let mut route = make_route(Ipv4Prefix::new(address, 32), Ipv4Addr::new(10, 0, 0, 1));
            set_peer(&mut route, X);
            route
        })
        .collect();
    m.handle_update(feed_unicast(X, 1, table));
    drain_route_chunks(&mut m);
    let before = status(&mut m);
    assert!(before.selection_deferred);
    assert_eq!((before.observed, before.applied), ("present", "pending"));
    assert_eq!(before.settle_remaining, None);

    m.handle_update(end_of_rib(X, 1, V4));
    assert!(m.unicast_release_partial());
    let during = status(&mut m);
    assert!(!during.selection_deferred);
    assert_eq!((during.observed, during.applied), ("present", "pending"));
    assert_eq!(during.settle_remaining, Some(5 * SEC));
    assert_eq!(during.conditions[0].present_sample, [condition(false)]);
    assert_eq!(during.attached_neighbors, [HELPER.endpoint().unwrap()]);

    drain_unicast_release(&mut m);
    assert!(!m.unicast_release_partial());
    assert_eq!(status(&mut m), during);
}

/// A returning GR helper must not receive IPv4 End-of-RIB while the default
/// conditional settle timer is Pending; the controlled route precedes the
/// marker once the timer expires.
#[tokio::test(start_paused = true)]
async fn conditional_settle_holds_eor_for_a_returning_restart_helper() {
    let mut m = planned(vec![source(X, &[V4])]).with_conditional_advertisements(attached(
        ConditionalAdvertiseIf::Present,
        5 * SEC,
        false,
    ));
    let mut out = up(&mut m, HELPER, 1, open(&[V4]));
    let _x = up(&mut m, X, 1, open(&[V4]));
    feed(&mut m, X, 1, &[KEPT, CONDITION], &[]);
    m.handle_update(end_of_rib(X, 1, V4));
    drain_unicast_release(&mut m);
    settle(&mut m);
    let mut routed = false;
    assert_eq!(markers(&mut out, &mut routed), [] as [bool; 0]);
    assert!(!routed, "the controlled route waits for the settle timer");

    after(&mut m, 5 * SEC).await;
    m.fire_conditional_advertisement_timers(Instant::now());
    settle(&mut m);
    assert_eq!(markers(&mut out, &mut routed), [true]);
}

/// Random returns, flaps, condition changes and reloads in the running actor.
/// Each helper session gets one End-of-RIB by the end of the window. While
/// the window is open, it is not sent without the kept route if that route
/// was there and allowed throughout the step.
#[expect(
    clippy::too_many_lines,
    reason = "one loop draws, applies and checks each step"
)]
#[tokio::test(start_paused = true)]
async fn random_histories_send_allowed_routes_before_end_of_rib() {
    let (mut early, mut waited) = (0, 0);
    for seed in 1..=crate::manager::tests::orr_and_held_first_table::setting("EOR_HISTORIES", 300) {
        let mut rng = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        let mut roll = |n: u64| {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng % n
        };
        let v6 = roll(2) == 0;
        let family = if v6 { V6 } else { V4 };
        let random_set = |roll: &mut dyn FnMut(u64) -> u64| {
            let when = if roll(2) == 0 {
                ConditionalAdvertiseIf::Present
            } else {
                ConditionalAdvertiseIf::Absent
            };
            (
                when,
                attached(
                    when,
                    [0, 2, 5, 20][usize::try_from(roll(4)).unwrap()] * SEC,
                    v6,
                ),
            )
        };
        let (when, set) = random_set(&mut roll);
        let mut when = Some(when);
        let start = Instant::now();
        let (tx, rx) = mpsc::channel(64);
        let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        let roster = vec![source(X, &[V4]), source(COND, &[family])];
        let manager = install(manager, roster).with_conditional_advertisements(set);
        let actor = tokio::spawn(manager.run());
        // Per neighbor: its session, its output, and whether it has routes.
        let mut sessions: BTreeMap<PeerId, (u64, Output, bool)> = BTreeMap::new();
        let mut helper: Option<(u64, Output, bool, usize)> = None;
        for step in 1..=40_u64 {
            let allowed = |sessions: &BTreeMap<PeerId, (u64, Output, bool)>,
                           when: Option<ConditionalAdvertiseIf>| {
                let has = |peer| sessions.get(&peer).is_some_and(|session| session.2);
                has(X) && when.is_none_or(|w| (w == ConditionalAdvertiseIf::Present) == has(COND))
            };
            let before = allowed(&sessions, when);
            let peer = if roll(2) == 0 { X } else { COND };
            let table = if peer == X { V4 } else { family };
            match (roll(9), sessions.contains_key(&peer)) {
                (0..=2, false) => {
                    let (messages, output) = session(peer, step, open(&[table]));
                    for message in messages {
                        tx.send(message).await.unwrap();
                    }
                    sessions.insert(peer, (step, output, false));
                }
                (0..=2, true) => {
                    let state = sessions.get_mut(&peer).unwrap();
                    state.2 = roll(4) != 0;
                    let mut update = if peer == X {
                        routes(X, state.0, &[KEPT], &[])
                    } else {
                        announce_condition(v6)
                    };
                    if let RibUpdate::RoutesReceived {
                        announced,
                        withdrawn,
                        session_id,
                        ..
                    } = &mut update
                    {
                        *session_id = state.0;
                        if !state.2 {
                            *withdrawn = announced.drain(..).map(|r| (r.prefix, 0)).collect();
                        }
                    }
                    tx.send(update).await.unwrap();
                }
                (3 | 4, true) => {
                    let id = sessions[&peer].0;
                    tx.send(end_of_rib(peer, id, table)).await.unwrap();
                }
                (5, true) if roll(2) == 0 => {
                    let (session_id, ..) = sessions.remove(&peer).unwrap();
                    tx.send(RibUpdate::PeerDown { peer, session_id })
                        .await
                        .unwrap();
                }
                (6, _) if roll(3) == 0 => {
                    let set = if roll(3) == 0 {
                        when = None;
                        ConditionalAdvertisementSet::default()
                    } else {
                        let (next, set) = random_set(&mut roll);
                        when = Some(next);
                        set
                    };
                    let (reply, done) = oneshot::channel();
                    tx.send(RibUpdate::InstallConditionalAdvertisements {
                        set,
                        prior_gates: BTreeMap::new(),
                        swapping_datasets: vec![],
                        reply,
                    })
                    .await
                    .unwrap();
                    let _ = done.await.unwrap();
                }
                (7, _) => {
                    if let Some((session_id, _, _, marked)) = helper.take() {
                        assert!(marked <= 1, "seed {seed}: two markers");
                        let down = RibUpdate::PeerDown {
                            peer: HELPER,
                            session_id,
                        };
                        tx.send(down).await.unwrap();
                    } else {
                        let (messages, output) = session(HELPER, step, open(&[V4]));
                        for message in messages {
                            tx.send(message).await.unwrap();
                        }
                        helper = Some((step, output, false, 0));
                    }
                }
                _ => tokio::time::sleep(Duration::from_millis(roll(7) * 1000 + 50)).await,
            }
            sync(&tx).await;
            tokio::time::sleep(50 * MS).await;
            let after = allowed(&sessions, when);
            for (_, output, _) in sessions.values_mut() {
                while output.try_recv().is_ok() {}
            }
            let open = start.elapsed() < MARKER;
            if let Some((_, output, sent, marked)) = &mut helper {
                for with_route in markers(output, sent) {
                    *marked += 1;
                    waited += usize::from(open);
                    if open && before && after && !with_route {
                        early += 1;
                        eprintln!("seed {seed} step {step}: End-of-RIB without the route");
                    }
                }
            }
        }
        tokio::time::sleep(MARKER + SEC).await;
        sync(&tx).await;
        if let Some((_, output, sent, marked)) = &mut helper {
            *marked += markers(output, sent).len();
            assert_eq!(*marked, 1, "seed {seed}: End-of-RIB count");
        }
        drop(tx);
        actor.await.unwrap();
    }
    assert_eq!(early, 0);
    assert!(waited > 100, "{waited}");
}

/// `X` is back, the helper has the kept route's table except for what the
/// condition of `set` stops, and End-of-RIB waits only for `COND` to return.
fn waiting_for_the_second_source(set: ConditionalAdvertisementSet) -> (RibManager, Output, Output) {
    let mut m =
        planned(vec![source(X, &[V4]), source(COND, &[V4])]).with_conditional_advertisements(set);
    let out = up(&mut m, HELPER, 1, open(&[V4]));
    let x = up(&mut m, X, 1, open(&[V4]));
    feed(&mut m, X, 1, &[KEPT, CONDITION], &[]);
    m.handle_update(end_of_rib(X, 1, V4));
    drain_unicast_release(&mut m);
    settle(&mut m);
    (m, out, x)
}

fn settle(m: &mut RibManager) {
    drain_resync_ticks(m);
    tick(m);
}

/// A reload pairs an edited definition with a copy of the old one, so that
/// both stop a route until the reload is complete, and only then sends the
/// client its new routes. End-of-RIB waits for that too.
#[tokio::test(start_paused = true)]
async fn an_edited_definition_holds_end_of_rib_until_the_reload_is_complete() {
    let installed = attached(ConditionalAdvertiseIf::Present, 60 * SEC, false);
    let (mut m, mut out, _x) = waiting_for_the_second_source(installed.clone());
    let mut routed = false;
    assert_eq!(markers(&mut out, &mut routed), [] as [bool; 0]);

    let edited = attached(ConditionalAdvertiseIf::Present, 61 * SEC, false);
    let copy = ConditionalAdvertisement {
        name: Arc::from("old"),
        retiring: true,
        ..installed.definitions[0].clone()
    };
    let gates = BTreeMap::from([(
        Arc::clone(&edited.definitions[0].name),
        Arc::clone(&copy.name),
    )]);
    let mut pair = edited.clone();
    for names in pair.attachments.values_mut() {
        names.push(Arc::clone(&copy.name));
    }
    pair.definitions.push(copy);
    let _ = m.install_paired_conditional_advertisements(pair, &[], &gates);
    // The last wait ends during the reload.
    after(&mut m, LIMIT).await;
    settle(&mut m);
    assert_eq!(markers(&mut out, &mut routed), [] as [bool; 0]);
    let _ = m.handle_install_conditional_advertisements(edited, &[]);
    settle(&mut m);
    assert_eq!(markers(&mut out, &mut routed), [true]);
}

/// A reload that is undone also takes back the settle timer it started:
/// End-of-RIB leaves then, not at the end of the restart window.
#[tokio::test(start_paused = true)]
async fn an_undone_reload_releases_end_of_rib() {
    use super::super::conditional_advertisement_export::{data, dataset_chain};
    use rustbgpd_policy::datasets::{DatasetHandle, DatasetKind};

    let listed = || {
        let address = Ipv4Addr::new(203, 0, CONDITION, 0);
        data(Some(Ipv4Prefix::new(address, 24)))
    };
    let handle = Arc::new(DatasetHandle::new(
        "upstreams",
        DatasetKind::Prefix,
        listed(),
    ));
    let mut set = attached(ConditionalAdvertiseIf::Present, 5 * SEC, false);
    set.definitions[0].condition_policy =
        Some(dataset_chain("upstreams", &handle, " { accept } reject"));
    let (mut m, mut out, _x) = waiting_for_the_second_source(set);
    after(&mut m, 5 * SEC).await;
    m.fire_conditional_advertisement_timers(Instant::now());
    settle(&mut m);
    let mut routed = false;
    assert_eq!(markers(&mut out, &mut routed), [] as [bool; 0]);
    assert!(routed, "the condition was applied");

    let swapped = ["upstreams".to_string()];
    after(&mut m, LIMIT.checked_sub(6 * SEC).unwrap()).await;
    handle.refresh(data(None));
    let prior = m.handle_reobserve_conditional_advertisement_datasets(&swapped, &[]);
    after(&mut m, SEC).await;
    settle(&mut m);
    assert_eq!(markers(&mut out, &mut routed), [] as [bool; 0]);
    handle.refresh(listed());
    m.handle_restore_conditional_advertisements(prior);
    settle(&mut m);
    assert_eq!(markers(&mut out, &mut routed), [true]);
}

/// The keys of deleted blackholes that are kept for a helper go at the end of
/// the restart window, or with the last definition if a reload removes that.
#[tokio::test(start_paused = true)]
async fn keys_of_deleted_routes_go_with_the_window_or_the_last_definition() {
    for reload in [false, true] {
        let set = attached(ConditionalAdvertiseIf::Absent, Duration::ZERO, false);
        let mut m = planned(vec![source(X, &[V4])]).with_conditional_advertisements(set);
        let mut out = up(&mut m, HELPER, 1, open(&[V4]));
        let _x = up(&mut m, X, 1, open(&[V4]));
        inject_blackhole(&mut m);
        m.handle_update(end_of_rib(X, 1, V4));
        drain_unicast_release(&mut m);
        settle(&mut m);
        assert_eq!(markers(&mut out, &mut false), [true]);
        let (reply, _rx) = oneshot::channel();
        m.handle_withdraw_injected(prefix(KEPT), 0, false, "", false, reply);
        settle(&mut m);
        assert_eq!(m.hold_exempt_withdrawn.len(), 1);
        if reload {
            let _ = m.handle_install_conditional_advertisements(
                ConditionalAdvertisementSet::default(),
                &[],
            );
            settle(&mut m);
        } else {
            after(&mut m, MARKER).await;
        }
        assert!(m.hold_exempt_withdrawn.is_empty(), "reload={reload}");
    }
}

/// However many definitions one change touches, the markers that may have
/// waited for them are walked once: after a changed route, new data, data that
/// comes with edited definitions, and an undone reload.
#[tokio::test(start_paused = true)]
async fn a_batch_of_conditions_offers_the_waiting_markers_once() {
    use super::super::conditional_advertisement_export::{data, dataset_chain};
    use super::super::work_scaling::checkpoints_in;
    use rustbgpd_policy::datasets::{DatasetHandle, DatasetKind};

    // `X`, the first helper and two more.
    const WAITING: usize = 4;
    let address = Ipv4Prefix::new(Ipv4Addr::new(203, 0, CONDITION, 0), 24);
    let swapped = ["upstreams".to_string()];
    for definitions in [1, 8] {
        let handle = Arc::new(DatasetHandle::new(
            "upstreams",
            DatasetKind::Prefix,
            data(Some(address)),
        ));
        let mut set = attached(ConditionalAdvertiseIf::Present, 60 * SEC, false);
        let mut definition = set.definitions.remove(0);
        definition.condition_policy =
            Some(dataset_chain("upstreams", &handle, " { accept } reject"));
        set.definitions = (0..definitions)
            .map(|index| ConditionalAdvertisement {
                name: Arc::from(format!("condition-{index}")),
                ..definition.clone()
            })
            .collect();
        let names: Vec<_> = set
            .definitions
            .iter()
            .map(|definition| Arc::clone(&definition.name))
            .collect();
        *set.attachments.values_mut().next().unwrap() = names.clone();
        let (mut m, _out, _x) = waiting_for_the_second_source(set);
        let _more: Vec<_> = (1..=2)
            .map(|index| {
                let peer = peer_v4(Ipv4Addr::new(10, 1, 0, index));
                up(&mut m, peer, 1, open(&[V4]))
            })
            .collect();
        settle(&mut m);

        let mut offers = vec![];
        let mut offered = |work: std::collections::BTreeMap<&'static str, usize>| {
            offers.push(work.get("released_marker_queue").copied().unwrap_or(0));
        };
        offered(checkpoints_in(|| feed(&mut m, X, 1, &[], &[CONDITION])));
        offered(checkpoints_in(|| feed(&mut m, X, 1, &[CONDITION], &[])));
        handle.refresh(data(None));
        let mut prior = None;
        offered(checkpoints_in(|| {
            prior = Some(m.handle_reobserve_conditional_advertisement_datasets(&swapped, &[]));
        }));
        handle.refresh(data(Some(address)));
        offered(checkpoints_in(|| {
            m.handle_restore_conditional_advertisements(prior.unwrap());
        }));
        offered(checkpoints_in(|| {
            let _ = m.handle_reobserve_conditional_advertisement_datasets(&swapped, &names);
        }));
        assert_eq!(offers, [WAITING; 5], "{definitions} definitions");
    }
}

/// The condition is in the family that still waits after a restart, while a
/// reload moves every client. The end of that wait comes at any point of the
/// move. The helper gets the route that the condition allows, as the new
/// policy exports it, and then End-of-RIB. The clients that share a table
/// get both of theirs.
#[tokio::test(start_paused = true)]
#[expect(
    clippy::too_many_lines,
    reason = "one restart runs the same way in every case"
)]
async fn a_policy_move_beside_a_waiting_condition_keeps_end_of_rib_last() {
    use super::super::exportability::ReusableExactExportEncoder;
    use super::super::update_groups::community_chain;
    use crate::update::{ExportPolicyCohortOutcome, PeerExportPolicyReplacement};
    const NEW: u32 = 0xfde8_0002;
    let shared = [OTHER, peer_v4(Ipv4Addr::new(10, 0, 0, 5))];
    let mut clean_moves = 0;
    for (clean, settle, turns) in [true, false]
        .into_iter()
        .flat_map(|clean| [0, 5].map(|settle| (clean, settle)))
        .flat_map(|(clean, settle)| [0, 1, 2, 4, 8, 16, 64].map(|turns| (clean, settle, turns)))
    {
        let case = format!("clean={clean} settle={settle} turns={turns}");
        let (tx, rx) = mpsc::channel(64);
        let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        let mut manager = install(manager, vec![source(X, &[V4]), source(COND, &[V6])])
            .with_conditional_advertisements(attached(
                ConditionalAdvertiseIf::Present,
                settle * SEC,
                true,
            ));
        manager.first_group_build_min_routes = 1;
        manager.flush_poll_budget = Duration::ZERO;
        let actor = tokio::spawn(manager.run());
        let mut outputs = vec![];
        for (peer, families) in [
            (HELPER, &[V4][..]),
            (shared[0], &[V4, V6]),
            (shared[1], &[V4, V6]),
            (X, &[V4]),
            (COND, &[V6]),
        ] {
            let (messages, output) = session(peer, 1, open(families));
            tx.send(RibUpdate::SetPeerExportEncoder {
                peer,
                session_id: 1,
                encoder: ReusableExactExportEncoder::new(outputs.len() as u64, 1),
            })
            .await
            .unwrap();
            for message in messages {
                tx.send(message).await.unwrap();
            }
            outputs.push(output);
        }
        let octets: Vec<u8> = (1..=200).collect();
        tx.send(routes(X, 1, &octets, &[])).await.unwrap();
        tx.send(end_of_rib(X, 1, V4)).await.unwrap();
        // The other clients get their IPv4 End-of-RIB.
        tokio::time::sleep(SEC).await;
        sync(&tx).await;
        assert_eq!(
            markers(&mut outputs[0], &mut false),
            [] as [bool; 0],
            "{case}"
        );

        let replacements = |peers: &[PeerId]| -> Vec<_> {
            let replacement = |&peer| PeerExportPolicyReplacement {
                peer,
                export_policy: Some(community_chain(NEW)),
                original_registration: None,
            };
            peers.iter().map(replacement).collect()
        };
        let (reply, moved) = oneshot::channel();
        let first = RibUpdate::ReplacePeerExportPolicies {
            preparation: None,
            replacements: replacements(&shared),
            reply,
        };
        let (reply, authoritative) = oneshot::channel();
        let everyone = [HELPER, shared[0], shared[1]];
        let second = RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements: replacements(&everyone),
            reply,
        };
        if clean {
            tx.send(first).await.unwrap();
        } else {
            tx.send(second).await.unwrap();
        }
        for _ in 0..turns {
            tokio::task::yield_now().await;
        }
        tx.send(announce_condition(true)).await.unwrap();
        tx.send(end_of_rib(COND, 1, V6)).await.unwrap();
        let mut pending = if clean {
            let mut pending = vec![HELPER];
            match moved.await.unwrap().unwrap() {
                ExportPolicyCohortOutcome::Committed => clean_moves += 1,
                ExportPolicyCohortOutcome::CommittedExcept { peers, .. } => pending.extend(peers),
                _ => pending.extend(shared),
            }
            pending
        } else {
            authoritative.await.unwrap().unwrap()
        };
        let mut cost = None;
        while !pending.is_empty() {
            let (reply, applied) = oneshot::channel();
            let replacements = replacements(&pending);
            tx.send(RibUpdate::ApplyPacedExportPolicies {
                replacements,
                cost,
                reply,
            })
            .await
            .unwrap();
            let outcome = applied.await.unwrap().unwrap();
            (pending, cost) = (outcome.pending, outcome.cost);
        }
        // The timer of the condition, and then the resync's.
        tokio::time::sleep(settle * SEC + 2 * SEC).await;
        sync(&tx).await;
        for (output, families) in outputs.iter_mut().zip([&[V4][..], &[V4, V6], &[V4, V6]]) {
            let mut rows = BTreeMap::new();
            let mut ends = vec![];
            while let Ok(update) = output.try_recv() {
                for (i, row) in update.announce.iter().enumerate() {
                    if update.announces(i) {
                        rows.insert(row.prefix, row.communities().contains(&NEW));
                    }
                }
                for &family in &update.end_of_rib {
                    let sent = rows
                        .keys()
                        .filter(|p| crate::manager::helpers::prefix_family(p) == family)
                        .count();
                    ends.push((family, sent));
                }
            }
            ends.sort_unstable_by_key(|(family, _)| *family != V4);
            let all = |&family: &(Afi, Safi)| (family, if family == V4 { 200 } else { 1 });
            assert_eq!(ends, families.iter().map(all).collect::<Vec<_>>(), "{case}");
            assert!(
                rows.values().all(|new| *new),
                "{case}: an old route is left"
            );
        }
        drop(tx);
        actor.await.unwrap();
    }
    assert!(clean_moves > 0);
}
