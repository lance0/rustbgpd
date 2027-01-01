//! Refresh answers can be as narrow as the unrelated UPDATE behind them.
use super::*;
use crate::ingest_budget::FLEET_FREE_ENVELOPES;

const MARK: u32 = 900_000;

/// The free places were occupied when this batch arrived. They can come
/// back before the batch runs; it still holds the fleet charge.
fn paid(fleet: &FleetIngest, epoch: &Arc<IngestBudget>, update: RibUpdate) -> RibUpdate {
    let _held = [(); FLEET_FREE_ENVELOPES].map(|()| epoch.charge(1));
    let update = meter(fleet, epoch, update);
    assert!(
        matches!(&update, RibUpdate::SessionRoutes { permit, .. } if permit.holds_fleet_rows())
    );
    update
}

fn vpn(i: u8) -> RibUpdate {
    RibUpdate::VpnRoutesReceived {
        peer: peer_v4(source(0)),
        session_id: 0,
        announced: vec![make_vpn_rib_route(source(0), i, 100, 100)],
        withdrawn: vec![],
    }
}

fn marker() -> RibUpdate {
    rows(OTHER, MARK, 1).metered(&IngestBudget::new())
}

/// A VPN head cannot join a unicast distribution window. Alternating
/// replies from the two families would force a pass per unicast message.
#[tokio::test(start_paused = true)]
async fn paid_replies_share_one_flush_and_do_not_hold_the_marker() {
    let mut counts = Vec::new();
    for k in [8, 32] {
        for n in [8_u8, 32] {
            let (tx, manager, log, wires) = wired_fleet(2, k);
            let fleet = FleetIngest::new();
            let epoch = IngestBudget::new();
            let mut queue: Vec<_> = (0..n).map(vpn).collect();
            queue
                .extend((0..n).map(|i| paid(&fleet, &epoch, rows(source(1), 3 * u32::from(i), 3))));
            queue.push(marker());
            let (manager, order) = Box::pin(run(tx, manager, &log, queue)).await;
            let flushes = histogram_sample_counts_by_label(
                &manager.metrics,
                "bgp_rib_actor_work_duration_seconds",
                "work_unit",
            )["distribute_flush"];
            let ahead = position(&order, 1);
            let passes = overtakes(&manager);
            eprintln!("K={k} N={n} ahead={ahead} flushes={flushes} passes={passes:?}");
            counts.push((ahead, flushes, passes));
            assert_eq!(epoch.unfinished(), 0);
            let total = 3 * usize::from(n) + 1;
            assert_eq!(manager.loc_rib.len(), total);
            for wire in wires {
                let wire = wire.lock().unwrap();
                let announcements = wire.iter().filter(|s| s.starts_with("A "));
                assert_eq!(announcements.clone().count(), total);
                assert!(wire.contains(&format!("A {:?} {OTHER}", Prefix::V4(prefix(MARK)))));
            }
        }
    }
    assert_eq!(counts, vec![(0, 2, vec![("receive".to_owned(), 1.0)]); 4]);
}

/// Reuse the same session epochs for every burst. Both places return
/// after distribution. The front two replies of each busy source must not
/// buy it two passes ahead of the one-row change on every refill.
#[tokio::test(start_paused = true)]
async fn returned_free_places_do_not_give_every_refreshing_peer_priority() {
    let mut waits = Vec::new();
    for sources in [8_u8, 32] {
        let (tx, mut manager, log) = fleet(sources + 1, 1);
        let fleet = FleetIngest::new();
        let epochs: Vec<_> = (0..sources).map(|_| IngestBudget::new()).collect();
        for round in 0..3 {
            log.lock().unwrap().clear();
            for i in 0..2 * sources {
                tx.try_send(vpn(i)).unwrap();
            }
            for offset in 0..8 {
                for i in 0..sources {
                    if !tokio::task::coop::has_budget_remaining() {
                        tokio::task::yield_now().await;
                    }
                    let start = 10_000 * round + u32::from(i) * 24 + offset * 3;
                    tx.try_send(meter(
                        &fleet,
                        &epochs[usize::from(i)],
                        rows(source(i + 1), start, 3),
                    ))
                    .unwrap();
                }
            }
            assert!(
                epochs
                    .iter()
                    .all(|e| e.free_outstanding() == FLEET_FREE_ENVELOPES)
            );
            tx.try_send(rows(OTHER, MARK + round, 1).metered(&IngestBudget::new()))
                .unwrap();
            while manager.drain_ready_updates().await {}
            assert!(
                epochs
                    .iter()
                    .all(|e| e.unfinished() == 0 && e.free_outstanding() == 0)
            );
            let log = log.lock().unwrap();
            waits.push(log.iter().position(|s| s.starts_with(&other(1))).unwrap());
            assert_eq!(
                manager
                    .loc_rib
                    .get(&Prefix::V4(prefix(MARK + round)))
                    .unwrap()
                    .peer,
                peer_v4(OTHER)
            );
        }
    }
    assert_eq!(waits, [0; 6], "admissions before the marker on each refill");
}

#[tokio::test(start_paused = true)]
async fn paid_heads_still_protect_session_prefix_and_marker_order() {
    for (from, key, end, ahead) in [
        (source(0), MARK, None, 1),
        (OTHER, 0, None, 1),
        (
            source(0),
            0,
            Some(RibUpdate::EndOfRib {
                peer: peer_v4(source(0)),
                session_id: 0,
                afi: Afi::Ipv4,
                safi: Safi::MplsVpn,
            }),
            2,
        ),
        (
            source(0),
            0,
            Some(RibUpdate::EndRouteRefresh {
                peer: peer_v4(source(0)),
                session_id: 0,
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
            }),
            2,
        ),
        (source(0), 0, None, 0),
    ] {
        let (tx, manager, log) = fleet(1, 1);
        let epoch = IngestBudget::new();
        let mut queue = vec![paid(&FleetIngest::new(), &epoch, rows(from, key, 3))];
        queue.extend(end);
        queue.push(if from == OTHER {
            rows(OTHER, MARK, 1).metered(&epoch)
        } else {
            marker()
        });
        let (_, order) = Box::pin(run(tx, manager, &log, queue)).await;
        assert_eq!(position(&order, 1), ahead, "{order:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_paid_head_does_not_hide_a_denying_writer() {
    for restore in [false, true] {
        let (tx, mut manager, log, wires) = build_fleet(2, 1, true);
        manager.handle_update(rows(source(0), 0, 2_048));
        drain_route_chunks(&mut manager);
        manager.handle_update(down(source(0)));
        assert!(manager.source_departure.is_some());
        let key = Prefix::V4(prefix(MARK));
        let replacements = vec![crate::update::PeerExportPolicyReplacement {
            original_registration: None,
            peer: peer_v4(Ipv4Addr::new(192, 0, 2, 1)),
            export_policy: Some(deny_prefixes_chain(&[key])),
        }];
        let (reply, response) = oneshot::channel();
        let policy = if restore {
            RibUpdate::RestorePacedExportPolicies {
                replacements,
                cost: None,
                reply,
            }
        } else {
            RibUpdate::ApplyPacedExportPolicies {
                replacements,
                cost: None,
                reply,
            }
        };
        let head = paid(
            &FleetIngest::new(),
            &IngestBudget::new(),
            rows(source(1), 3_000, 3),
        );
        let (manager, _) = Box::pin(run(tx, manager, &log, vec![head, policy, marker()])).await;
        assert_eq!(
            PAGES_BEFORE_OTHER.get(),
            PAGES.get() + take_departure_pages()
        );
        assert_eq!(response.await.unwrap().unwrap().applied, 1);
        assert_eq!(manager.loc_rib.get(&key).unwrap().peer, peer_v4(OTHER));
        let wire = wires[0].lock().unwrap();
        assert!(wire.iter().any(|s| s.starts_with("A ")));
        assert!(
            !wire.iter().any(|s| s.contains(&format!("{key:?}"))),
            "restore={restore}: {wire:?}"
        );
    }
}

/// Arrive inside a pinned delivery page, after two full input pages have
/// reached all K receivers (at least one departure credit). The longer
/// case fills all 1,024 paid places plus two free places on six sessions.
async fn departure_wait(k: u16, full: bool) -> (usize, usize) {
    const KEYS: u32 = 4_096;
    let (tx, mut manager, log, wires) = build_fleet(7, k, true);
    manager.handle_update(rows(source(0), 0, KEYS));
    drain_route_chunks(&mut manager);
    manager.handle_update(down(source(0)));
    while manager.loc_rib.len() > 1_024 || !manager.departure_page_open() {
        assert!(manager.source_departure.is_some());
        manager.poll_source_departure_turn();
    }
    let fleet = FleetIngest::new();
    let epochs = [(); 6].map(|()| IngestBudget::new());
    let count = if full { 1_036 } else { 96 };
    for i in 0..count {
        if !tokio::task::coop::has_budget_remaining() {
            tokio::task::yield_now().await;
        }
        let sender = u8::try_from(i % 6).unwrap();
        let epoch = &epochs[usize::from(sender)];
        let reply = rows(source(1 + sender), KEYS + i * 3, 3);
        tx.try_send(if i < 1_024 {
            paid(&fleet, epoch, reply)
        } else {
            meter(&fleet, epoch, reply)
        })
        .unwrap();
    }
    tx.try_send(marker()).unwrap();
    log.lock().unwrap().clear();
    while manager.departure_page_open() {
        manager.poll_source_departure_turn();
        assert!(
            log.lock().unwrap().is_empty(),
            "admission split a pinned page"
        );
    }
    let (manager, order) = Box::pin(run(tx, manager, &log, vec![])).await;
    let ahead = position(&order, 1);
    assert!(manager.source_departure.is_none());
    let pages = PAGES_BEFORE_OTHER.get();
    eprintln!("K={k} replies={count} ahead={ahead} pages={pages}");
    assert_eq!(manager.loc_rib.len(), (count * 3 + 1) as usize);
    let withdrawn: BTreeSet<_> = (0..KEYS)
        .map(|i| format!("W {:?}", Prefix::V4(prefix(i))))
        .collect();
    for wire in wires {
        let wire = wire.lock().unwrap();
        let events = wire.iter().filter(|s| s.starts_with("W "));
        assert_eq!(events.clone().count(), KEYS as usize);
        assert_eq!(events.cloned().collect::<BTreeSet<_>>(), withdrawn);
        assert!(wire.contains(&format!("A {:?} {OTHER}", Prefix::V4(prefix(MARK)))));
    }
    (ahead, pages)
}

#[tokio::test(start_paused = true)]
async fn an_earned_departure_pass_reaches_past_small_paid_heads() {
    let mut counts = Vec::new();
    for k in [8, 32] {
        counts.push(Box::pin(departure_wait(k, false)).await);
    }
    assert!(
        counts
            .iter()
            .all(|&(ahead, pages)| ahead <= 1 && pages <= 1),
        "{counts:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn a_full_fleet_needs_only_the_overflow_to_drain_before_the_marker() {
    let (ahead, pages) = Box::pin(departure_wait(8, true)).await;
    assert!(
        ahead <= 14 && pages <= 14,
        "{ahead} admissions, {pages} pages"
    );
}

/// Measure the frontier on a free *head*, not only on a candidate behind VPN.
#[tokio::test(start_paused = true)]
async fn priority_uses_only_the_messages_own_unfinished_epoch() {
    for (total, ahead) in [(16, 1), (17, 0)] {
        let (tx, manager, log) = fleet(1, 0);
        let epoch = IngestBudget::new();
        let head = rows(source(0), 0, 1).metered(&epoch);
        let _pending = epoch.charge(total - 1);
        let (_, order) = Box::pin(run(tx, manager, &log, vec![head, marker()])).await;
        assert_eq!(position(&order, 1), ahead, "{total} rows: {order:?}");
    }
}
