//! The sweep after a refresh window runs in pages between other work.

use super::*;
use crate::session::pre_policy::{PrePolicyAction, PrePolicyGap, PrePolicyPage};
use crate::session::validation_retention::{
    REFRESH_VISITS, REPLAY_CHUNK, RetainedReach, RetainedVerdict, ValidationRetention,
};

/// The `index`th identity of a family, in key order.
pub(super) fn nth(afi: Afi, index: usize) -> Key {
    let index = u32::try_from(index).unwrap();
    let prefix = if afi == Afi::Ipv4 {
        Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from(0x1000_0000 + index), 32))
    } else {
        let addr = std::net::Ipv6Addr::from((0x2001_0db8_u128 << 96) + u128::from(index));
        Prefix::V6(rustbgpd_wire::Ipv6Prefix::new(addr, 128))
    };
    (prefix, 0)
}

/// The peer announces these identities, straight into the store.
pub(super) fn fill(session: &mut PeerSession, afi: Afi, identities: std::ops::Range<usize>) {
    let store = session.validation_retention.as_mut().unwrap();
    let attrs = store.intern(rustbgpd_rib::AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65002])],
        }),
        PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
    ]));
    for index in identities {
        store
            .insert(
                nth(afi, index),
                Arc::clone(&attrs),
                RetainedReach::Body,
                RetainedVerdict::Accepted,
                rustbgpd_rib::route::ReceivedAt::now(),
            )
            .unwrap();
    }
}

pub(super) fn store(f: &Fixture) -> &ValidationRetention {
    f.session.validation_retention.as_ref().unwrap()
}

/// Mid-sweep: `pages` pages of dead IPv4 routes, the first of them removed.
pub(super) async fn mid_sweep(
    pages: usize,
    configure: impl FnOnce(&mut TransportConfig),
) -> Fixture {
    let mut f = retaining(configure).await;
    fill(&mut f.session, Afi::Ipv4, 0..pages * REPLAY_CHUNK);
    f.session.begin_refresh_accounting(V4.0, V4.1);
    f.session.end_refresh_accounting(V4.0, V4.1);
    f.session.advance_retention(false).await;
    assert_eq!(store(&f).len().0, (pages - 1) * REPLAY_CHUNK);
    assert_eq!(store(&f).gap(Afi::Ipv4), Some(PrePolicyGap::Sweeping));
    assert_eq!(store(&f).held(Afi::Ipv4), 0, "none is announced");
    f
}

/// Opening a window visits no route, ending it visits none, and each turn
/// after that visits one page, for any table and any share of it re-sent.
///
/// Mutant: marking or sweeping the whole family in the turn of its marker.
#[tokio::test]
async fn no_turn_of_a_refresh_visits_more_than_one_page() {
    for routes in [10_000_usize, 100_000] {
        for resent in [0, routes - 1] {
            let mut f = retaining(|_| {}).await;
            fill(&mut f.session, Afi::Ipv4, 0..routes);
            REFRESH_VISITS.set(0);
            f.session.begin_refresh_accounting(V4.0, V4.1);
            fill(&mut f.session, Afi::Ipv4, 0..resent);
            f.session.end_refresh_accounting(V4.0, V4.1);
            assert_eq!(REFRESH_VISITS.get(), 0, "{routes} routes");
            let mut turns = 0;
            while f.session.retention_sweeping() {
                REFRESH_VISITS.set(0);
                let before = store(&f).len().0;
                f.session.advance_retention(false).await;
                assert!(REFRESH_VISITS.get() <= REPLAY_CHUNK, "{routes} routes");
                assert!(before - store(&f).len().0 <= REPLAY_CHUNK);
                turns += 1;
            }
            assert_eq!(turns, routes.div_ceil(REPLAY_CHUNK));
            assert_eq!(store(&f).len().0, resent);
            assert_eq!(store(&f).gap(Afi::Ipv4), None);
        }
    }
}

/// Drive the whole session boundary with both owners populated. Count the
/// separate max-prefix snapshot and its removals, not just retention pages.
#[tokio::test]
async fn refresh_marker_work_with_both_stores_populated() {
    let mut work = Vec::new();
    for routes in [100_000, 400_000] {
        for all in [false, true] {
            let mut f = retaining(|config| {
                config.local_revalidation = true;
                config.retain_pre_policy = all;
            })
            .await;
            fill(&mut f.session, Afi::Ipv4, 0..routes);
            for index in 0..routes {
                f.session.remember_known_path(nth(Afi::Ipv4, index).0, 0);
            }
            assert_eq!(store(&f).held(V4.0), routes);
            let known = f.session.known_prefix_count();
            assert_eq!(known, routes);
            REFRESH_VISITS.set(0);
            f.session.begin_refresh_accounting(V4.0, V4.1);
            let open = REFRESH_VISITS.replace(0);
            let copied = f.session.refresh_accounting_stale_count(V4).unwrap();
            let before = store(&f).len().0;
            f.session.end_refresh_accounting(V4.0, V4.1);
            let close = before - store(&f).len().0;
            let removed = known - f.session.known_prefix_count();
            assert_eq!(store(&f).held(V4.0), 0);
            assert_eq!(f.session.known_prefix_count(), 0);
            let mut peak = 0;
            let mut pages = 0;
            while f.session.retention_sweeping() {
                REFRESH_VISITS.set(0);
                let before = store(&f).len().0;
                f.session.advance_retention(false).await;
                peak = peak
                    .max(REFRESH_VISITS.get())
                    .max(before - store(&f).len().0);
                pages += 1;
                assert!(pages <= routes.div_ceil(REPLAY_CHUNK));
            }
            eprintln!(
                "{routes} all={all}: retention={open}/{close}, prefix={copied}/{removed}, \
                 total={}/{}, pages={pages}, peak={peak}",
                open + copied,
                close + removed
            );
            work.push((open, close, pages, peak, routes));
        }
    }
    for (open, close, pages, peak, routes) in work {
        assert_eq!((open, close), (0, 0), "{routes} retained routes");
        assert_eq!(pages, routes.div_ceil(REPLAY_CHUNK));
        assert_eq!(peak, REPLAY_CHUNK);
    }
}

/// A full reject budget must become available before the first sweep turn.
#[tokio::test]
async fn an_empty_refresh_releases_the_full_reject_budget_at_close() {
    let mut f = retaining(|config| {
        config.local_revalidation = true;
        config.retain_pre_policy = false;
    })
    .await;
    let store = f.session.validation_retention.as_mut().unwrap();
    let attrs = store.intern(rustbgpd_rib::AttrSet::new(Vec::new()));
    let reject = |store: &mut ValidationRetention, index| {
        store.insert(
            nth(Afi::Ipv4, index),
            Arc::clone(&attrs),
            RetainedReach::Body,
            RetainedVerdict::DeniedByValidation,
            rustbgpd_rib::route::ReceivedAt::now(),
        )
    };
    for index in 0..VALIDATION_REJECT_LIMIT {
        reject(store, index).unwrap();
    }
    store.begin_refresh(Afi::Ipv4);
    store.end_refresh(Afi::Ipv4, &[Afi::Ipv4], false);
    reject(store, VALIDATION_REJECT_LIMIT).expect("the peer retired every previous reject");
    assert!(store.is_complete());
    assert_eq!(store.len().1, 1);
    assert!(store.sweeping());
    while store.sweeping() {
        store.sweep_page(REPLAY_CHUNK);
    }
    assert_eq!(store.len(), (1, 1));
}

/// No run-loop sweep turn between messages, and each one adds to both
/// families. Each table is disjoint, first growing above the previous keys and
/// then below them. A single fixed page per UPDATE would fall behind the
/// extended messages.
///
/// Mutant: sweeping only one family before an UPDATE.
#[tokio::test]
async fn back_to_back_updates_bound_expired_rows_without_idle_turns() {
    const LARGE: usize = 2_500;
    const ROWS: usize = 1 + 4 * LARGE;
    for all in [false, true] {
        let mut f = retaining(|config| {
            config.local_revalidation = true;
            config.retain_pre_policy = all;
        })
        .await;
        let mut negotiated = negotiated_session(65002, false);
        negotiated.peer_extended_message = true;
        negotiated.negotiated_families = vec![V4, V6];
        install_test_negotiated_session(&mut f.session, negotiated);
        let mut peak = [0; 2];
        for table in (0..8).chain((8..16).rev()) {
            let mut start = table * ROWS;
            for count in [1, LARGE, LARGE, LARGE, LARGE] {
                let body: Vec<_> = (start..start + count)
                    .map(|i| {
                        let (Prefix::V4(prefix), path_id) = nth(V4.0, i) else {
                            unreachable!()
                        };
                        Ipv4NlriEntry { prefix, path_id }
                    })
                    .collect();
                let mp = (start..start + count)
                    .map(|i| {
                        let (prefix, path_id) = nth(V6.0, i);
                        NlriEntry { path_id, prefix }
                    })
                    .collect();
                let update = UpdateMessage::build(
                    &body,
                    &[],
                    &[
                        PathAttribute::Origin(Origin::Igp),
                        PathAttribute::AsPath(AsPath {
                            segments: vec![AsPathSegment::AsSequence(vec![65002])],
                        }),
                        PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
                        v6_reach(mp),
                    ],
                    true,
                    false,
                    Ipv4UnicastMode::Body,
                );
                REFRESH_VISITS.set(0);
                f.session.process_update(update).await;
                let visits = REFRESH_VISITS.get();
                let high = &mut peak[usize::from(count == LARGE)];
                *high = (*high).max(visits);
                assert_eq!(f.rib_routes().0.len(), 2 * count);
                start += count;
                for family in [V4, V6] {
                    assert_eq!(store(&f).held(family.0), start - table * ROWS);
                    assert!(store(&f).family_rows(family.0) <= 2 * ROWS);
                }
            }
            for family in [V4, V6] {
                f.session.begin_refresh_accounting(family.0, family.1);
                f.session.end_refresh_accounting(family.0, family.1);
                assert_eq!(store(&f).held(family.0), 0);
                let rows = store(&f).family_rows(family.0);
                assert_eq!(rows, ROWS, "only the last table remains");
            }
        }
        assert_eq!(peak, [2 * 3, 2 * 3 * LARGE], "three visits per route");
    }
}

/// One socket read can hold many small UPDATEs, all handled before the session
/// gets back to its commands and timers. They sweep in proportion to the routes
/// they add; whole pages are for the turns in between.
///
/// Mutant: a minimum of one page per UPDATE.
#[tokio::test]
async fn small_updates_in_one_read_sweep_three_rows_per_route() {
    const UPDATES: usize = 32;
    for (afi, safi) in [V4, V6] {
        let mut f = retaining(|_| {}).await;
        fill(&mut f.session, afi, 0..8 * REPLAY_CHUNK);
        f.session.begin_refresh_accounting(afi, safi);
        f.session.end_refresh_accounting(afi, safi);
        for index in 0..UPDATES {
            let route = nth(afi, 8 * REPLAY_CHUNK + index);
            let update = model_announce(route, Announcement::default(), false);
            let bytes = rustbgpd_wire::encode_message(&Message::Update(update)).unwrap();
            f.session.read_buf.buf.extend_from_slice(&bytes);
        }
        REFRESH_VISITS.set(0);
        f.session.process_read_buffer().await;
        assert!(f.session.read_buf.buf.is_empty(), "one call takes them all");
        assert_eq!(store(&f).held(afi), UPDATES);
        assert_eq!(REFRESH_VISITS.get(), 3 * UPDATES, "{afi:?}");
    }
}

/// A socket read can deliver many copies of one route before the session
/// gets back to its command queue. Only the first grows the store.
#[tokio::test]
async fn replacements_do_not_sweep() {
    let mut f = mid_sweep(4, |_| {}).await;
    REFRESH_VISITS.set(0);
    for _ in 0..16 {
        f.announce(VALID).await;
    }
    assert_eq!(REFRESH_VISITS.get(), 3);
    assert_eq!(store(&f).len().0, 3 * REPLAY_CHUNK - 3 + 1);
    assert_eq!(store(&f).held(V4.0), 1);
    // A route returning from the unswept tail, on the other hand, is new.
    let revived = nth(V4.0, 4 * REPLAY_CHUNK - 1);
    REFRESH_VISITS.set(0);
    f.session
        .process_update(model_announce(revived, Announcement::default(), false))
        .await;
    assert_eq!(REFRESH_VISITS.get(), 3);
    assert_eq!(store(&f).held(V4.0), 2);
    f.finish_sweep().await;
    assert_eq!(store(&f).retained(&revived), Some(true));
}

/// A peer that keeps opening and ending windows adds work behind the cursor,
/// never in front of it, and one family's work does not hide the other's.
///
/// Mutants: a sweep that restarts at each `EoRR`; one that finishes IPv4
/// first.
#[tokio::test]
async fn repeated_refreshes_do_not_starve_a_sweep() {
    let pages = 4;
    let mut f = retaining(|_| {}).await;
    fill(&mut f.session, Afi::Ipv4, 0..pages * REPLAY_CHUNK);
    let last = nth(Afi::Ipv4, pages * REPLAY_CHUNK - 1);
    for _ in 0..=pages {
        f.session.begin_refresh_accounting(V4.0, V4.1);
        fill(&mut f.session, Afi::Ipv4, 0..REPLAY_CHUNK);
        f.session.end_refresh_accounting(V4.0, V4.1);
        f.session.advance_retention(false).await;
    }
    assert_eq!(store(&f).retained(&last), None);

    let mut f = retaining(|_| {}).await;
    fill(&mut f.session, Afi::Ipv6, 0..1);
    f.session.begin_refresh_accounting(V6.0, V6.1);
    f.session.end_refresh_accounting(V6.0, V6.1);
    for round in 0..2 {
        let first = round * 2 * REPLAY_CHUNK;
        fill(&mut f.session, Afi::Ipv4, first..first + 2 * REPLAY_CHUNK);
        f.session.begin_refresh_accounting(V4.0, V4.1);
        f.session.end_refresh_accounting(V4.0, V4.1);
        f.session.advance_retention(false).await;
    }
    assert_eq!(store(&f).gap(Afi::Ipv4), Some(PrePolicyGap::Sweeping));
    assert_eq!(store(&f).gap(Afi::Ipv6), None);
}

/// A second window neither revives the routes the first one ended nor ends
/// the ones that arrived in it.
#[tokio::test]
async fn a_new_window_during_a_sweep_adds_to_it() {
    let mut f = mid_sweep(3, |_| {}).await;
    f.announce(VALID).await;
    f.announce(OTHER).await;
    f.session.begin_refresh_accounting(V4.0, V4.1);
    assert_eq!(store(&f).gap(Afi::Ipv4), Some(PrePolicyGap::Refreshing));
    assert_eq!(store(&f).held(Afi::Ipv4), 2, "the ended routes stay ended");
    f.session.advance_retention(false).await;
    // Two new routes, each of which swept three rows, and one page.
    assert_eq!(
        store(&f).len().0,
        REPLAY_CHUNK - 2 * 3 + 2,
        "the sweep goes on"
    );
    f.announce(VALID).await;
    f.session.end_refresh_accounting(V4.0, V4.1);
    assert_eq!(store(&f).held(Afi::Ipv4), 1);
    f.finish_sweep().await;
    assert_eq!(store(&f).gap(Afi::Ipv4), None);
    assert_eq!(store(&f).len().0, 1);
    assert_eq!(f.retained(VALID), Some(true));
}

/// The peer's own word on an identity wins over the sweep.
#[tokio::test]
async fn a_withdrawal_or_announcement_settles_its_route_during_a_sweep() {
    let mut f = mid_sweep(2, |_| {}).await;
    let [withdrawn, announced] = [2, 1].map(|back| nth(Afi::Ipv4, 2 * REPLAY_CHUNK - back));
    f.session
        .process_update(model_withdraw(withdrawn, false))
        .await;
    assert_eq!(store(&f).retained(&withdrawn), None);
    assert_eq!(store(&f).held(Afi::Ipv4), 0);
    let route = Announcement::default();
    f.session
        .process_update(model_announce(announced, route, false))
        .await;
    assert_eq!(store(&f).held(Afi::Ipv4), 1);
    f.finish_sweep().await;
    assert_eq!(store(&f).retained(&announced), Some(true));
    assert_eq!(store(&f).len().0, 1);
}

/// Routes waiting to be removed take no room from what the peer sends now.
#[tokio::test]
async fn dead_routes_do_not_count_against_the_ceiling() {
    let limit = u32::try_from(2 * REPLAY_CHUNK).unwrap();
    let mut f = mid_sweep(2, |config| {
        config.max_prefix_action = MaxPrefixAction::Warning;
        config.max_prefixes_received_ipv4 = Some(limit);
    })
    .await;
    // At the ceiling, were the dead routes counted.
    fill(&mut f.session, Afi::Ipv4, 0..REPLAY_CHUNK);
    f.announce(VALID).await;
    assert_eq!(coverage(&f.session, Afi::Ipv4), Coverage::Complete);
    assert_eq!(f.retained(VALID), Some(true));
}

/// The reviewed sequence, through UPDATEs: two routes end, two others fill the
/// limit, and one of the first comes back before the sweep.
#[tokio::test]
async fn a_route_returning_mid_sweep_cannot_pass_a_full_table() {
    let mut f = retaining(|config| {
        config.max_prefix_action = MaxPrefixAction::Warning;
        config.max_prefixes_received_ipv4 = Some(2);
    })
    .await;
    f.announce(VALID).await;
    f.announce(OTHER).await;
    f.session.begin_refresh_accounting(V4.0, V4.1);
    f.session.end_refresh_accounting(V4.0, V4.1);
    f.announce([203, 0, 113, 0]).await;
    f.announce([203, 0, 114, 0]).await;
    assert_eq!(coverage(&f.session, Afi::Ipv4), Coverage::Complete);
    f.announce(VALID).await;
    assert_eq!(coverage(&f.session, Afi::Ipv4), Coverage::Overflowed);
}

/// Queued re-evaluation skips the dead routes and shares the turns, so
/// neither waits for the other.
#[tokio::test]
async fn re_evaluation_and_a_sweep_take_turns() {
    let mut f = mid_sweep(4, |_| {}).await;
    f.announce(VALID).await;
    f.rib_routes();
    assert!(matches!(
        f.session.revalidate_import(&ValidationDelta::Rpki(None)),
        ImportRevalidation::Local { .. }
    ));
    let mut removed = Vec::new();
    while f.session.retention_sweeping() {
        let before = store(&f).len().0;
        let replayable = f.session.revalidation_pending();
        f.session.advance_retention(replayable).await;
        removed.push(before > store(&f).len().0);
    }
    assert_eq!(removed[..4], [false, true, false, true]);
    while f.session.revalidation_pending() {
        f.session.advance_retention(true).await;
    }
    let (announced, _) = f.rib_routes();
    assert_eq!(announced, vec![Prefix::V4(prefix(VALID))]);
}

/// The store belongs to the session, so the sweep ends with either.
#[tokio::test]
async fn a_session_reset_or_the_setting_turned_off_ends_a_sweep() {
    let mut f = mid_sweep(2, |_| {}).await;
    f.session
        .drive_fsm(Event::ManualStop { reason: None })
        .await;
    assert!(!f.session.retention_sweeping());
    assert_eq!(store(&f).len().0, 0);

    let mut f = mid_sweep(2, |_| {}).await;
    f.session.install_import_policy(None);
    f.session.set_retain_pre_policy(false);
    assert!(f.session.validation_retention.is_none());
    assert!(!f.session.retention_sweeping());
}

/// A sweep, or a window still open, goes on under the other rule. No route the
/// peer dropped survives, and none counts against the reject budget.
#[tokio::test]
async fn switching_rules_keeps_a_refresh_exact() {
    let validating = |config: &mut TransportConfig| config.local_revalidation = true;
    let mut f = mid_sweep(3, validating).await;
    f.announce(VALID).await;
    f.session.set_retain_pre_policy(false);
    assert!(store(&f).is_complete());
    f.finish_sweep().await;
    assert_eq!(store(&f).len(), (1, 0));

    // Off, inside a window that opened with the setting on.
    let mut f = retaining(validating).await;
    f.announce(VALID).await;
    f.announce(OTHER).await;
    f.session.begin_refresh_accounting(V4.0, V4.1);
    f.announce(VALID).await;
    f.session.set_retain_pre_policy(false);
    f.session.end_refresh_accounting(V4.0, V4.1);
    f.finish_sweep().await;
    assert_eq!(f.retained(VALID), Some(true));
    assert_eq!(f.retained(OTHER), None);

    // Enabling full retention requires another refresh, but must not lose
    // the routes already confirmed in this window.
    f.session.begin_refresh_accounting(V4.0, V4.1);
    f.announce(VALID).await;
    f.session.set_retain_pre_policy(true);
    assert_eq!(f.next_refresh_request().await, Some(Afi::Ipv4));
    f.announce(OTHER).await;
    f.session.end_refresh_accounting(V4.0, V4.1);
    f.finish_sweep().await;
    assert_eq!(f.retained(VALID), Some(true));
    assert_eq!(f.retained(OTHER), Some(true));
    assert_eq!(
        coverage(&f.session, Afi::Ipv4),
        Coverage::Partial(PrePolicyGap::StartedLate)
    );
}

/// The real run loop: commands are answered while the sweep runs, and a peer
/// that never stops sending does not keep it from finishing.
#[tokio::test]
async fn the_run_loop_sweeps_between_commands_and_input() {
    use tokio::io::AsyncWriteExt;
    let mut f = retaining(|_| {}).await;
    fill(&mut f.session, Afi::Ipv4, 0..8 * REPLAY_CHUNK);
    f.session.begin_refresh_accounting(V4.0, V4.1);
    f.session.end_refresh_accounting(V4.0, V4.1);
    let (cmd_tx, cmd_rx) = mpsc::channel(8);
    f.session.commands = cmd_rx;
    let Fixture {
        mut session,
        mut rib_rx,
        validation: _validation,
        server,
    } = f;
    let (_replies, mut to_session) = server.into_split();
    let peer = tokio::spawn(async move {
        let update = announce_from(VALID, vec![65002]);
        let bytes = rustbgpd_wire::encode_message(&Message::Update(update)).unwrap();
        while to_session.write_all(&bytes).await.is_ok() {}
    });
    let rib = tokio::spawn(async move { while rib_rx.recv().await.is_some() {} });
    let run = session.run();
    let steps = tokio::time::timeout(Duration::from_secs(30), async {
        let mut during = 0;
        loop {
            let (reply, answer) = oneshot::channel::<PrePolicyPage>();
            let list = PeerCommand::ListPrePolicyRoutes {
                afi: Some(Afi::Ipv4),
                after: None,
                page_size: 1,
                reply,
            };
            cmd_tx.send(list).await.unwrap();
            match answer.await.unwrap().families[0].gap {
                Some((PrePolicyGap::Sweeping, PrePolicyAction::Wait)) => during += 1,
                None => break during,
                other => panic!("unexpected gap {other:?}"),
            }
        }
    });
    let during = tokio::select! {
        result = run => panic!("run() ended during the sweep: {result:?}"),
        during = steps => during.expect("a busy peer must not starve the sweep"),
    };
    assert!(during > 0, "a command is answered before the sweep ends");
    peer.abort();
    rib.abort();
}
