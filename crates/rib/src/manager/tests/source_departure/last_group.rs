//! Count the physical polls of a last-member departure, not just its dispatch.

use super::private_retirement::finish_behind_head;
use super::private_retirement_work::{down_member, member};
use super::*;
use crate::loc_rib::REGISTRATION_PAGE_SIZE;
use crate::manager::private_departure::take_retired_work;
use crate::manager::slice_timing::checkpoint_count;
use rustbgpd_wire::BgpRole;

#[derive(Clone, Copy, Debug)]
enum Group {
    PerClient,
    DiagnosticOnly,
    Mixed,
    Vpn,
}

impl Group {
    fn register(self, session: u64) -> (RibUpdate, mpsc::Receiver<OutboundRouteUpdate>) {
        let (tx, rx) = mpsc::channel(256);
        let mut up = test_peer_up(member(0), session, tx);
        let RibUpdate::PeerUp {
            per_client_best,
            is_ebgp,
            route_reflector_client,
            sendable_families,
            ..
        } = &mut up
        else {
            unreachable!()
        };
        *per_client_best = matches!(self, Self::PerClient | Self::DiagnosticOnly);
        *is_ebgp = *per_client_best;
        *route_reflector_client = !*per_client_best;
        match self {
            Self::Vpn => *sendable_families = vpn_sendable(),
            Self::Mixed => sendable_families.extend(vpn_sendable()),
            _ => {}
        }
        (up, rx)
    }

    fn seed(self, rows: u32) -> (RibManager, mpsc::Receiver<OutboundRouteUpdate>) {
        let mut m = RibManager::new(
            mpsc::channel(1).1,
            dummy_query_rx(),
            None,
            Some(Ipv4Addr::new(192, 0, 2, 254)),
            BgpMetrics::new(),
        );
        register_test_peer(&mut m, peer_v4(SOURCE), 0);
        if matches!(self, Self::DiagnosticOnly) {
            m.handle_update(RibUpdate::SetPeerExportContext {
                peer: member(0),
                session_id: 1,
                local_role: Some(BgpRole::Customer),
            });
        }
        let (up, rx) = self.register(1);
        m.handle_update(up);
        let gid = m.grouped_member_of(member(0)).unwrap();
        let (uc, vpn) = match self {
            Self::Mixed => (rows, 8),
            Self::Vpn => (0, rows),
            _ => (rows, 0),
        };
        if matches!(self, Self::DiagnosticOnly) {
            // A suppressible OTC diagnostic can have a fallback list but no winner.
            let mut template = make_route(prefix(0), SOURCE);
            AttrSet::edit(&mut template.attributes, |attrs| {
                attrs.push(PathAttribute::OnlyToCustomer(64512));
                attrs.push(PathAttribute::Communities(vec![64512]));
            });
            let routes = (0..rows)
                .map(|i| {
                    template.prefix = Prefix::V4(prefix(i));
                    template.clone()
                })
                .collect();
            m.handle_update(test_routes_received(peer_v4(SOURCE), routes));
            drain_route_chunks(&mut m);
            assert!(m.group_ribs[&gid].table.is_empty());
        } else if uc > 0 {
            seed(&mut m, Shape::Grouped, uc);
            assert_eq!(m.group_ribs[&gid].table.len(), uc as usize);
        }
        if vpn > 0 {
            let mut template = make_vpn_rib_route(SOURCE, 0, 300, 100);
            let announced = (0..vpn)
                .map(|i| {
                    template.nlri.prefix =
                        VpnPrefix::v4(Ipv4Addr::from(0x0b00_0000 + i), 32).unwrap();
                    template.clone()
                })
                .collect();
            m.handle_update(RibUpdate::VpnRoutesReceived {
                peer: peer_v4(SOURCE),
                session_id: 0,
                announced,
                withdrawn: vec![],
            });
            drain_route_chunks(&mut m);
            assert_eq!(m.group_ribs[&gid].table.vpn_len(), vpn as usize);
        }
        assert_eq!(m.group_ribs[&gid].members.len(), 1);
        (m, rx)
    }
}

#[tokio::test(start_paused = true)]
async fn last_group_release_bounds_every_poll_as_tables_double() {
    let mut failures = Vec::new();
    for group in [
        Group::PerClient,
        Group::Mixed,
        Group::Vpn,
        Group::DiagnosticOnly,
    ] {
        for rows in [4096, 8192] {
            let (mut m, _writer) = group.seed(rows);
            let (tx, rx) = mpsc::channel(1);
            m.rx = rx;
            tx.try_send(down_member(0, 1)).unwrap();
            drop(tx);
            let mut actor = Box::pin(m.run_actor());
            let mut total = 0;
            let mut peak = 0;
            let mut checkpoints = 0;
            take_retired_work();
            let end = poll_fn(|cx| {
                let before = checkpoint_count();
                let state = actor.as_mut().poll(cx);
                let work = take_retired_work();
                total += work;
                peak = peak.max(work);
                checkpoints = checkpoints.max(checkpoint_count() - before);
                state
            })
            .await;
            let minimum = rows as usize
                * if matches!(group, Group::DiagnosticOnly) {
                    2
                } else {
                    1
                };
            assert!(end.source_departure.is_none());
            if total < minimum
                || peak != REGISTRATION_PAGE_SIZE
                || checkpoints > REGISTRATION_PAGE_SIZE + 128
            {
                failures.push(format!(
                    "{group:?} rows={rows}: retired={total}, peak={peak}, checkpoints={checkpoints}"
                ));
            } else {
                assert_paced_fallbacks(&end.metrics, &[]);
            }
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

async fn returning_last_member() -> (RibManager, mpsc::Receiver<OutboundRouteUpdate>) {
    use super::private_retirement_work::{member_addr, restart_member};
    use crate::manager::tests::lifecycle::test_session_routes_received;

    let (mut m, old) = Group::PerClient.seed(4096);
    register_test_peer(&mut m, peer_v4(OTHER), 0);
    let input = (0..17_000)
        .map(|i| {
            let mut route = make_route(prefix(10_000 + i), member_addr(0));
            route.attributes = AttrSet::new(vec![PathAttribute::Med(i)]);
            route
        })
        .collect();
    m.handle_update(test_session_routes_received(member(0), 1, input));
    drain_route_chunks(&mut m);
    drop(old);
    m.handle_update(restart_member(0));
    drain_source_departure(&mut m);
    let (up, mut fresh) = Group::PerClient.register(2);
    // Return replay credit after each envelope until the outbound End-of-RIB.
    let (setup, rx) = mpsc::channel(1);
    m.rx = rx;
    setup.try_send(up).unwrap();
    let actor = tokio::spawn(m.run_actor());
    let mut sent = 0;
    loop {
        let update = delivered(
            tokio::time::timeout(std::time::Duration::from_secs(1), fresh.recv())
                .await
                .unwrap()
                .unwrap(),
        );
        sent += update
            .announce
            .iter()
            .filter(|route| update.announce_source_exclusion != Some(route.peer))
            .count();
        if update.end_of_rib.contains(&V4) {
            break;
        }
    }
    assert_eq!(sent, 4096);
    drop(setup);
    (actor.await.unwrap(), fresh)
}

/// A terminal loss before End-of-RIB retires both the client's per-client-best
/// table and its stale input. The final sweep must follow both releases.
#[tokio::test(start_paused = true)]
async fn last_per_client_disconnect_during_restart_sweeps_after_delivery() {
    thread_local! {
        static INTERLEAVED: Cell<bool> = const { Cell::new(false) };
        static SWEPT: Cell<bool> = const { Cell::new(false) };
    }
    let (mut m, _writer) = Box::pin(returning_last_member()).await;
    let gid = m.grouped_member_of(member(0)).unwrap();
    assert_eq!(m.group_ribs[&gid].members.len(), 1);
    assert!(m.gr_peers.contains_key(&member(0)));
    assert!(m.attr_intern.gc_split());
    assert_eq!(m.attr_intern.len(), 17_001);

    INTERLEAVED.set(false);
    SWEPT.set(false);
    m.actor_turn_check = Some(|m| {
        if m.source_departure.is_some() && m.loc_rib.get(&Prefix::V4(probe_prefix())).is_some() {
            INTERLEAVED.set(true);
        }
        if m.current_session_id(member(0)).is_none()
            && m.source_departure.is_none()
            && m.attr_intern_gc_deadline.is_none()
        {
            SWEPT.set(true);
        }
    });
    let (tx, rx) = mpsc::channel(8);
    m.rx = rx;
    tx.try_send(down_member(0, 2)).unwrap();
    tx.try_send(announce(OTHER, probe_prefix())).unwrap();
    let mut producer = Some(tx);
    let started = tokio::time::Instant::now();
    let mut actor = Box::pin(m.run_actor());
    let mut retired = 0;
    let mut pages = 0;
    take_retired_work();
    let run = poll_fn(|cx| {
        crate::attr_intern::GC_VISITS.set(0);
        let state = actor.as_mut().poll(cx);
        let work = take_retired_work();
        assert!(work <= REGISTRATION_PAGE_SIZE);
        retired += work;
        if crate::attr_intern::GC_VISITS.get() > 0 {
            pages += 1;
        }
        if SWEPT.get() {
            producer.take();
        }
        state
    });
    let end = tokio::time::timeout(crate::manager::ATTR_INTERN_GC_INTERVAL, run)
        .await
        .expect("departure must schedule its sweep without waiting for a later timer");
    assert!(INTERLEAVED.get());
    assert!(retired >= 4096);
    assert_eq!(pages, crate::fast_hash::SHARDS);
    assert!(started.elapsed() < crate::manager::ATTR_INTERN_GC_INTERVAL);
    assert!(!end.group_ribs.contains_key(&gid));
    assert!(!end.gr_peers.contains_key(&member(0)));
    assert_eq!(end.loc_rib.len(), 4097);
    assert_eq!(end.attr_intern.len(), 1);
    let live = &end
        .loc_rib
        .get(&Prefix::V4(probe_prefix()))
        .unwrap()
        .attributes;
    assert!(Arc::ptr_eq(live, &end.attr_intern.get(live).unwrap()));
}

#[derive(Default)]
struct View {
    unicast: HashMap<Prefix, Route>,
    vpn: HashMap<crate::route::VpnRibRouteKey, VpnRibRoute>,
}

fn delivered_view(rx: &mut mpsc::Receiver<OutboundRouteUpdate>) -> View {
    let mut view = View::default();
    while let Ok(update) = rx.try_recv().map(delivered) {
        for row in update.announce.iter() {
            if update.announce_source_exclusion != Some(row.peer) {
                view.unicast.insert(row.prefix, row.clone());
            }
        }
        for row in update.vpn_announce.iter() {
            view.vpn.insert(row.key(), row.clone());
        }
        assert!(update.unicast_withdrawals().next().is_none() && update.vpn_withdraw.is_empty());
    }
    view
}

#[tokio::test(start_paused = true)]
async fn last_group_release_fences_reconnect_second_departure_and_policy_change() {
    for group in [Group::PerClient, Group::Mixed, Group::Vpn] {
        let (mut m, mut old) = group.seed(4096);
        let expected = delivered_view(&mut old);
        assert!(expected.unicast.len() + expected.vpn.len() >= 4096);
        let (tx, rx) = mpsc::channel(8);
        m.rx = rx;
        m.handle_update(down_member(0, 1));
        let (up, mut fresh) = group.register(2);
        let end = finish_behind_head(m, tx, up).await;
        assert_eq!(end.current_session_id(member(0)), Some(2));
        let actual = delivered_view(&mut fresh);
        assert_eq!(actual.unicast.len(), expected.unicast.len());
        assert_eq!(actual.vpn.len(), expected.vpn.len());
        for (key, row) in expected.unicast {
            assert!(crate::manager::helpers::routes_equal(
                &actual.unicast[&key],
                &row
            ));
        }
        for (key, row) in expected.vpn {
            assert!(crate::manager::helpers::vpn_routes_equal(
                &actual.vpn[&key],
                &row
            ));
        }

        for reload in [false, true] {
            let (mut m, _old) = group.seed(4096);
            let _other = join(&mut m, 1, Shape::Grouped);
            let (tx, rx) = mpsc::channel(8);
            m.rx = rx;
            m.handle_update(down_member(0, 1));
            let (reply, result) = oneshot::channel();
            let event = if reload {
                RibUpdate::ReplacePeerExportPolicy {
                    peer: member(1),
                    expected_registration: None,
                    export_policy: Some(super::super::update_groups::peer_context_chain()),
                    reply,
                }
            } else {
                down_member(1, 1)
            };
            let end = finish_behind_head(m, tx, event).await;
            if reload {
                result.await.unwrap().unwrap();
            }
            assert_eq!(end.current_session_id(member(1)), reload.then_some(1));
            assert!(end.grouped_member_of(member(1)).is_none());
            assert!(end.source_departure.is_none());
        }
    }
}
