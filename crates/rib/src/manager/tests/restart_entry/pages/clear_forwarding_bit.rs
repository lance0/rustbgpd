//! A source comes back without the forwarding bit of a family. Its stale
//! routes of that family leave in pages before the new session registers, and
//! what the session sends meanwhile waits behind them.

use super::end_of_rib::{dual_stack, end_of_rib, finish_pages, v6_row};
use super::*;

const V6: (Afi, Safi) = (Afi::Ipv6, Safi::Unicast);

/// The OPEN of session `id` lists both families, those of `kept` with the
/// forwarding bit.
fn open(id: u64, kept: &[(Afi, Safi)]) -> RibUpdate {
    RibUpdate::SetPeerGracefulRestartContext {
        peer: peer_v4(SOURCE),
        session_id: id,
        peer_restart_state: false,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: [FAMILY, V6]
            .map(|family| rustbgpd_wire::GracefulRestartFamily {
                afi: family.0,
                safi: family.1,
                forwarding_preserved: kept.contains(&family),
            })
            .to_vec(),
        peer_enhanced_refresh: true,
        peer_llgr_families: vec![],
        local_llgr_stale_time: 0,
    }
}

/// Session `id` of the source ends, and both families are retained.
fn drops(id: u64) -> RibUpdate {
    let mut end = restart(SOURCE, id, 120, 360);
    let RibUpdate::PeerGracefulRestart { gr_families, .. } = &mut end else {
        unreachable!()
    };
    *gr_families = vec![FAMILY, V6];
    end
}

fn joins(id: u64) -> (RibUpdate, mpsc::Receiver<OutboundRouteUpdate>) {
    let (tx, rx) = mpsc::channel(4096);
    (dual_stack(peer_up(SOURCE, id, Receives::Winner, tx)), rx)
}

/// IPv4 rows of the source, and a few IPv6 ones.
const V6_ROWS: u32 = 8;

fn retained(manager: &mut RibManager, count: u32) {
    let mut routes = rows(SOURCE, count, 200);
    routes.extend((0..V6_ROWS).map(|row| v6_row(row, SOURCE, 200)));
    announce(manager, SOURCE, routes);
    let backups = (0..count).step_by(2);
    let backups = backups.map(|row| make_route_with_lp(prefix(row), OTHER, 100));
    announce(manager, OTHER, backups.collect());
    manager.handle_update(drops(1));
    finish_pages(manager);
}

/// The best route of every prefix that `rx` was sent.
fn apply(
    rx: &mut mpsc::Receiver<OutboundRouteUpdate>,
    held: &mut BTreeMap<Prefix, PeerId>,
) -> usize {
    let mut rows = 0;
    while let Ok(update) = rx.try_recv().map(delivered) {
        for (prefix, _) in update.unicast_withdrawals() {
            rows += 1;
            assert!(held.remove(prefix).is_some(), "{prefix} withdrawn twice");
        }
        for route in update.announce.iter() {
            if update.announce_source_exclusion != Some(route.peer) {
                rows += 1;
                held.insert(route.prefix, route.peer);
            }
        }
    }
    rows
}

/// The source loses its whole table or only its IPv4 routes, sends a few
/// routes and perhaps drops again at once. Neither the table size nor the
/// client count raises the work of one poll, and the routes of the new session
/// stay, as stale ones after the second drop.
#[tokio::test(start_paused = true)]
async fn lost_routes_leave_in_pages_before_the_new_ones() {
    let mut measured = Vec::new();
    for (kept, again) in [(&[][..], false), (&[], true), (&[V6], false), (&[V6], true)] {
        for (count, clients) in [(4096, 8), (4096, 32), (16_384, 8), (16_384, 32)] {
            let mut manager = new_manager();
            let mut out: Vec<_> = (0..clients)
                .map(|index| {
                    let (tx, rx) = mpsc::channel(4096);
                    let up = peer_up(client(index), 1, Receives::Winner, tx);
                    manager.handle_update(dual_stack(up));
                    (rx, BTreeMap::new())
                })
                .collect();
            retained(&mut manager, count);
            for (rx, held) in &mut out {
                apply(rx, held);
                assert_eq!(held.len(), (count + V6_ROWS) as usize);
            }
            let (tx, mut driven) = Driven::new(manager);
            let (up, source) = joins(2);
            tx.try_send(open(2, kept)).unwrap();
            tx.try_send(up).unwrap();
            // Rows it had, with and without a backup, and new ones.
            let back: Vec<_> = (0..count + 64).step_by(63).collect();
            let sent = back
                .iter()
                .map(|&row| make_route_with_lp(prefix(row), SOURCE, 200));
            tx.try_send(received(SOURCE, 2, sent.collect())).unwrap();
            if again {
                tx.try_send(drops(2)).unwrap();
                tx.try_send(open(3, &[FAMILY, V6])).unwrap();
                tx.try_send(joins(3).0).unwrap();
            }
            drop(tx);
            let mut delivered = 0;
            let mut deleted = 0;
            while driven.end.is_none() {
                let before = TURN.get().rows[0];
                driven.poll().await;
                deleted = deleted.max(before.saturating_sub(TURN.get().rows[0]));
                let rows = out.iter_mut().map(|(rx, held)| apply(rx, held)).sum();
                delivered = delivered.max(rows);
            }
            let ([selected, staged, _], end) = (driven.peak, driven.end.unwrap());
            drop(source);
            let table = &end.ribs[&peer_v4(SOURCE)];
            // The second drop also deletes what the session did not send again.
            let v6 = if kept.is_empty() || again {
                0
            } else {
                V6_ROWS as usize
            };
            assert_eq!(table.len(), back.len() + v6);
            assert!(back.iter().all(|&row| {
                let path = table.get(&Prefix::V4(prefix(row)), 0);
                path.is_some_and(|route| route.is_stale == again)
            }));
            let stale = v6 + if again { back.len() } else { 0 };
            assert_eq!(end.retained_stale_count(peer_v4(SOURCE)), stale as u64);
            let best: BTreeMap<_, _> = (end.loc_rib.iter())
                .map(|route| (route.prefix, route.peer))
                .collect();
            for (_, held) in &out {
                assert!(*held == best, "{kept:?} {again}");
            }
            assert_paced_fallbacks_where(&end.metrics, |job| job == SOURCE_JOB, &[]);
            let whole_table = if kept.is_empty() { count as usize } else { 0 };
            // A detached table leaves the source's own count in one step.
            let deleted = deleted.saturating_sub(whole_table + V6_ROWS as usize);
            measured.push((
                kept.len(),
                again,
                count,
                clients,
                [selected, staged, deleted, delivered],
            ));
        }
    }
    eprintln!("{measured:?}");
    assert!(
        measured
            .iter()
            .all(|&(.., [selected, staged, deleted, delivered])| {
                selected <= PAGE
                    && staged <= 3 * PAGE
                    && deleted <= PAGE
                    && delivered <= crate::manager::source_departure::RECEIVER_ROWS_PER_POLL
            }),
        "(kept, again, rows, clients, most [selected, staged, deleted, delivered] in one poll): \
         {measured:#?}"
    );
}

/// The removal ends the wait for End-of-RIB of the lost families only.
#[tokio::test(start_paused = true)]
async fn a_lost_family_no_longer_waits_for_its_end_of_rib() {
    for count in [16, 4096] {
        for kept in [&[][..], &[V6], &[FAMILY]] {
            let peer = peer_v4(SOURCE);
            let mut manager = new_manager();
            let _out = join(&mut manager, 0, Receives::Winner);
            retained(&mut manager, count);
            let (up, _source) = joins(2);
            manager.handle_update(open(2, kept));
            manager.handle_update(up);
            finish_pages(&mut manager);
            assert!(manager.outbound_peers.contains_key(&peer));
            let waits = manager.gr_peers.get(&peer).cloned().unwrap_or_default();
            assert_eq!(waits, kept.iter().copied().collect(), "{count}");
            assert_eq!(
                manager.gr_stale_timers.contains_key(&peer),
                !kept.is_empty()
            );
            for &family in kept {
                manager.handle_update(end_of_rib(2, family));
                finish_pages(&mut manager);
            }
            assert!(!manager.in_graceful_restart(peer));
            assert_eq!(manager.ribs.get(&peer).map_or(0, AdjRibIn::len), 0);
        }
    }
}

/// An empty IPv6 table still owes End-of-RIB. Losing every IPv4 route
/// must not end that wait or make registration sweep the input a second time.
#[tokio::test(start_paused = true)]
async fn losing_every_row_keeps_the_wait_for_an_empty_family() {
    let peer = peer_v4(SOURCE);
    let mut manager = new_manager();
    let _out = join(&mut manager, 0, Receives::Winner);
    announce(&mut manager, SOURCE, rows(SOURCE, LARGE, 200));
    manager.handle_update(drops(1));
    finish_pages(&mut manager);

    manager.replacement_readiness_test_hook = Some(Arc::new(|stage| {
        assert_ne!(stage, "eor_inventory", "the pages already ended IPv4");
    }));
    let (up, _source) = joins(2);
    manager.handle_update(open(2, &[V6]));
    manager.handle_update(up);
    finish_pages(&mut manager);
    assert_eq!(manager.retained_stale_count(peer), 0);
    assert_eq!(manager.gr_peers[&peer], [V6].into_iter().collect());
    manager.replacement_readiness_test_hook = None;
    manager.handle_update(end_of_rib(2, V6));
    finish_pages(&mut manager);
    assert!(!manager.in_graceful_restart(peer));
}

/// Session 2 comes back without the bit for IPv4 and sends its routes. Session
/// 3 takes over before the end of session 2 is known and keeps them: the clear
/// bit was about the restart before session 2.
#[tokio::test(start_paused = true)]
async fn a_takeover_keeps_a_family_the_ended_session_had_cleared() {
    for count in [16, 4096] {
        let mut manager = new_manager();
        let _out = join(&mut manager, 0, Receives::Winner);
        retained(&mut manager, count);
        let (up, _source) = joins(2);
        manager.handle_update(open(2, &[V6]));
        manager.handle_update(up);
        finish_pages(&mut manager);
        let held = |manager: &RibManager| {
            let rib = &manager.ribs[&peer_v4(SOURCE)];
            assert!(rib.iter().all(|route| route.is_stale));
            rib.len()
        };
        assert_eq!(held(&manager), V6_ROWS as usize, "IPv4 leaves");
        manager.handle_update(received(SOURCE, 2, rows(SOURCE, count, 200)));
        finish_pages(&mut manager);
        let (mut up, _source) = joins(3);
        let RibUpdate::PeerUp { supersedes, .. } = &mut up else {
            unreachable!()
        };
        *supersedes = std::num::NonZeroU64::new(2);
        manager.handle_update(open(3, &[FAMILY, V6]));
        manager.handle_update(up);
        finish_pages(&mut manager);
        assert_eq!(held(&manager), count as usize, "{count}");
    }
}

/// One stale route of every second prefix is GR-stale and the others are
/// LLGR-stale, in both unicast families. The OPEN keeps one of the two phases,
/// and the other one leaves in pages, one family after the other.
#[tokio::test(start_paused = true)]
async fn one_phase_of_two_families_leaves_in_pages() {
    let count = 4096;
    let long_lived = |kept| {
        [Afi::Ipv4, Afi::Ipv6].map(|afi| rustbgpd_wire::LlgrFamily {
            afi,
            safi: Safi::Unicast,
            forwarding_preserved: kept,
            stale_time: 1000,
        })
    };
    let ends = |id, wait| {
        let mut end = drops(id);
        let RibUpdate::PeerGracefulRestart {
            restart_time,
            peer_llgr_capable,
            peer_llgr_families,
            llgr_stale_time,
            ..
        } = &mut end
        else {
            unreachable!()
        };
        *restart_time = wait;
        *peer_llgr_capable = true;
        *peer_llgr_families = long_lived(true).to_vec();
        *llgr_stale_time = 1000;
        end
    };
    let opens = |id, gr: &[(Afi, Safi)], llgr| {
        let mut message = open(id, gr);
        let RibUpdate::SetPeerGracefulRestartContext {
            peer_llgr_families,
            local_llgr_stale_time,
            ..
        } = &mut message
        else {
            unreachable!()
        };
        *peer_llgr_families = long_lived(llgr).to_vec();
        *local_llgr_stale_time = 1000;
        message
    };
    for keeps_gr in [false, true] {
        let mut manager = new_manager();
        let _out = join(&mut manager, 0, Receives::Winner);
        let table = |step| {
            let mut routes = rows(SOURCE, count, 200);
            routes.extend((0..count).map(|row| v6_row(row, SOURCE, 200)));
            routes.into_iter().step_by(step).collect::<Vec<_>>()
        };
        announce(&mut manager, SOURCE, table(1));
        manager.handle_update(ends(1, 0));
        finish_pages(&mut manager);
        manager.handle_update(opens(2, &[FAMILY, V6], true));
        manager.handle_update(joins(2).0);
        manager.handle_update(received(SOURCE, 2, table(2)));
        finish_pages(&mut manager);
        manager.handle_update(ends(2, 120));
        finish_pages(&mut manager);
        let gr: &[_] = if keeps_gr { &[FAMILY, V6] } else { &[] };
        let (tx, driven) = Driven::new(manager);
        let (up, _source) = joins(3);
        tx.try_send(opens(3, gr, !keeps_gr)).unwrap();
        tx.try_send(up).unwrap();
        drop(tx);
        let (end, [selected, ..], [all, ..]) = driven.finish().await;
        let rib = &end.ribs[&peer_v4(SOURCE)];
        assert_eq!(rib.len(), count as usize, "keeps GR {keeps_gr}");
        assert!(rib.iter().all(|route| route.is_stale == keeps_gr));
        assert!(
            rib.iter()
                .all(|route| route.status.is_llgr_stale() != keeps_gr)
        );
        assert_eq!(all, count as usize);
        assert!(selected <= PAGE, "{selected}");
        let deadlines = end.llgr_stale_deadlines.for_peer(peer_v4(SOURCE));
        assert_eq!(deadlines.is_empty(), keeps_gr);
        assert_paced_fallbacks_where(&end.metrics, |job| job == SOURCE_JOB, &[]);
    }
}

/// A table with a rule that stays has no pages. The routes leave in the turn
/// of the registration, which is counted.
#[tokio::test(start_paused = true)]
async fn a_table_without_pages_loses_the_family_in_one_counted_turn() {
    let mut manager = new_manager();
    let rules = (Afi::Ipv4, Safi::FlowSpec);
    let _out = join(&mut manager, 0, Receives::Winner);
    let mut table = received(SOURCE, 1, rows(SOURCE, LARGE, 200));
    let RibUpdate::RoutesReceived {
        flowspec_announced, ..
    } = &mut table
    else {
        unreachable!()
    };
    flowspec_announced.push(make_flowspec_route(SOURCE));
    register_test_peer(&mut manager, peer_v4(SOURCE), 1);
    manager.handle_update(table);
    drain_route_chunks(&mut manager);
    let mut end = drops(1);
    let RibUpdate::PeerGracefulRestart { gr_families, .. } = &mut end else {
        unreachable!()
    };
    *gr_families = vec![FAMILY, rules];
    manager.handle_update(end);
    finish_pages(&mut manager);
    let before = paced_fallbacks(&manager.metrics);
    let mut message = open(2, &[]);
    let RibUpdate::SetPeerGracefulRestartContext {
        peer_gr_families, ..
    } = &mut message
    else {
        unreachable!()
    };
    peer_gr_families.extend(preserved([rules]));
    manager.handle_update(message);
    manager.handle_update(joins(2).0);
    assert!(manager.source_departure.is_none());
    let rib = &manager.ribs[&peer_v4(SOURCE)];
    assert_eq!((rib.len(), rib.iter_flowspec().count()), (0, 1));
    let counted = |list: &[(String, String, f64)]| list.iter().map(|entry| entry.2).sum::<f64>();
    let after = paced_fallbacks(&manager.metrics);
    assert!(
        (counted(&after) - counted(&before) - 1.0).abs() < 0.1,
        "{after:?}"
    );
}
