//! Forced outbound resends (`RefreshPeerOutbound`) beside a waiting family.

use super::*;
use crate::loc_rib::REGISTRATION_PAGE_SIZE;
use crate::update::{OutboundPrefixLimitConfig, OutboundPrefixLimitPair};
use std::num::NonZeroU32;
use std::sync::atomic::AtomicBool;
use tokio::sync::oneshot::error::TryRecvError;

const GSHUT_COMMUNITY: u32 = rustbgpd_wire::COMMUNITY_GRACEFUL_SHUTDOWN;

/// Wire-level view of one client, modeling transport attaching
/// `COMMUNITY_GRACEFUL_SHUTDOWN` on every route encoded after a toggle.
#[derive(Default)]
struct ClientWire {
    rows: BTreeMap<Prefix, (PeerId, IpAddr, Arc<AttrSet>, u32)>,
    markers: Vec<(Afi, Safi)>,
    refresh_markers: Vec<(Afi, Safi, rustbgpd_wire::RouteRefreshSubtype)>,
    v6_seen_after_v6_eor: usize,
    gshut_gen: u32,
}

impl ClientWire {
    fn read(&mut self, rx: &mut Output, held_v6: bool) -> usize {
        let mut announced = 0;
        while let Ok(batch) = rx.try_recv() {
            announced += self.apply(batch, held_v6);
        }
        announced
    }

    fn apply(&mut self, batch: OutboundRouteUpdate, held_v6: bool) -> usize {
        for &(prefix, path) in batch.unicast_withdrawals() {
            assert_eq!(path, 0);
            assert!(!held_v6 || matches!(prefix, Prefix::V4(_)));
            self.rows.remove(&prefix);
        }
        let mut announced = 0;
        let v6_eor_sent = self.markers.contains(&V6);
        for (i, row) in batch.announce.iter().enumerate() {
            if !batch.announces(i) {
                continue;
            }
            assert_eq!(row.path_id, 0);
            if matches!(row.prefix, Prefix::V6(_)) {
                assert!(!held_v6, "leaked held IPv6 prefix {}", row.prefix);
                if v6_eor_sent {
                    self.v6_seen_after_v6_eor += 1;
                }
            }
            let mut attrs = row.attributes.clone();
            if self.gshut_gen > 0 {
                AttrSet::edit(&mut attrs, |list| {
                    if let Some(rustbgpd_wire::PathAttribute::Communities(existing)) = list
                        .iter_mut()
                        .find(|a| matches!(a, rustbgpd_wire::PathAttribute::Communities(_)))
                    {
                        if !existing.contains(&GSHUT_COMMUNITY) {
                            existing.push(GSHUT_COMMUNITY);
                        }
                    } else {
                        list.push(rustbgpd_wire::PathAttribute::Communities(vec![
                            GSHUT_COMMUNITY,
                        ]));
                    }
                });
            }
            self.rows
                .insert(row.prefix, (row.peer, row.next_hop, attrs, self.gshut_gen));
            announced += 1;
        }
        assert!(!held_v6 || !batch.end_of_rib.contains(&V6));
        self.markers.extend(batch.end_of_rib);
        self.refresh_markers.extend(batch.refresh_markers);
        announced
    }

    fn assert_gshut_on_every_row(&self, min_gen: u32, label: &str) {
        for (prefix, (_, _, attrs, epoch)) in &self.rows {
            assert!(
                *epoch >= min_gen,
                "{label}: prefix {prefix} was not resent at gen >= {min_gen} (got {epoch})"
            );
            let has_gshut = attrs
                .iter()
                .filter_map(rustbgpd_wire::PathAttribute::communities)
                .flatten()
                .any(|&c| c == GSHUT_COMMUNITY);
            assert!(has_gshut, "{label}: prefix {prefix} lacks GSHUT community");
        }
    }

    fn strip_gshut(&self) -> BTreeMap<Prefix, (PeerId, IpAddr, Arc<AttrSet>)> {
        self.rows
            .iter()
            .map(|(&prefix, (peer, nh, attrs, _))| {
                let mut clean = attrs.clone();
                AttrSet::edit(&mut clean, |list| {
                    list.retain_mut(|attr| {
                        if let rustbgpd_wire::PathAttribute::Communities(communities) = attr {
                            communities.retain(|&c| c != GSHUT_COMMUNITY);
                            !communities.is_empty()
                        } else {
                            true
                        }
                    });
                });
                (prefix, (*peer, *nh, clean))
            })
            .collect()
    }
}

fn setup_with_v6(
    clients: u8,
    v4_count: u32,
    v6_count: u16,
) -> (RibManager, mpsc::Sender<RibUpdate>, Vec<Output>) {
    let (tx, rx) = mpsc::channel(256);
    let mut m = manager(rx);
    for msg in receive_only_waiter(peer_v4(V6_WAITER), 1, &[V6]) {
        m.handle_update(msg);
    }
    let outputs = (0..clients)
        .map(|i| join(&mut m, client(i), None))
        .collect();
    m.handle_update(update(SOURCE, v4_rows(v4_count)));
    drain_route_chunks(&mut m);
    m.handle_update(update(V6_WAITER, v6_rows(v6_count)));
    drain_route_chunks(&mut m);
    m.handle_update(end_of_rib(SOURCE, V4));
    drain_unicast_release(&mut m);
    assert!(!m.selection_convergence_held(V4) && m.selection_deferred(V6));
    m.initial_member_replays.min_routes = Some(1);
    m.flush_poll_budget = Duration::ZERO;
    (m, tx, outputs)
}

fn initial_wires(outputs: &mut [Output], expected_v4: usize) -> Vec<ClientWire> {
    outputs
        .iter_mut()
        .map(|rx| {
            let mut w = ClientWire::default();
            w.read(rx, true);
            assert_eq!(w.rows.len(), expected_v4);
            assert_eq!(w.markers, [V4]);
            w
        })
        .collect()
}

fn fresh_table(v4: Vec<Route>, v6: Vec<Route>, tag: Option<u32>) -> Table {
    let (_tx, rx) = mpsc::channel(8);
    let mut m = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    // The client gets its table at once, however large.
    m.first_group_build_min_routes = usize::MAX;
    m.initial_dump_defer_min_routes = usize::MAX;
    m.initial_member_replays.min_routes = Some(usize::MAX);
    for (peer, family, routes) in [(SOURCE, V4, v4), (V6_WAITER, V6, v6)] {
        for msg in receive_only_waiter(peer_v4(peer), 1, &[family]) {
            m.handle_update(msg);
        }
        if !routes.is_empty() {
            m.handle_update(update(peer, routes));
            drain_route_chunks(&mut m);
        }
    }
    let mut rx = join(&mut m, client(200), tag);
    let mut table = Table::default();
    table.read(&mut rx, false);
    table
}

fn cp(name: &str) -> usize {
    slice_timing::checkpoints().get(name).copied().unwrap_or(0)
}

fn gw(name: &str) -> usize {
    slice_timing::group_work().get(name).copied().unwrap_or(0)
}

struct ResendCounts {
    paged: usize,
    total_resync_row: usize,
    peak_rows_emitted: usize,
    peak_replay_visits: usize,
    total_pool_keys: usize,
    total_mask_words: usize,
}

type InflightReply = (
    oneshot::Receiver<Result<(), crate::RibCommandError>>,
    oneshot::Receiver<()>,
);

async fn drive_forced_resends(
    m: RibManager,
    tx: mpsc::Sender<RibUpdate>,
    outputs: &mut [Output],
    wires: &mut [ClientWire],
    held_v6: bool,
    want_per_client: usize,
) -> (RibManager, ResendCounts) {
    let clients = outputs.len();
    for w in wires.iter_mut() {
        w.gshut_gen = 1;
    }
    let paged_before = gw("paged_forced_refreshes");
    let mut total_resync_row = 0;
    let mut peak_rows_emitted = 0;
    let mut peak_replay_visits = 0;
    let mut total_pool_keys = 0;
    let mut total_mask_words = 0;

    let mut next = 0_usize;
    let mut inflight_reply: Option<InflightReply> = None;
    let mut inflight_done: Vec<oneshot::Receiver<()>> = Vec::new();
    let mut resent = vec![0_usize; clients];

    let mut tx_opt = Some(tx);
    let mut actor = std::pin::pin!(m.run_actor());
    for _ in 0..100_000 {
        if inflight_reply.is_none()
            && next < clients
            && inflight_done.len() < 8
            && let Some(sender) = &tx_opt
        {
            let (reply, reply_rx) = oneshot::channel();
            let (done, done_rx) = oneshot::channel();
            sender
                .try_send(RibUpdate::RefreshPeerOutbound {
                    peer: peer_v4(client(u8::try_from(next).unwrap())),
                    reply,
                    done: Some(done),
                })
                .unwrap();
            inflight_reply = Some((reply_rx, done_rx));
            next += 1;
        }
        let rr0 = cp("group_resync_row");
        let pk0 = gw("capture_pool_keys");
        let mw0 = gw("capture_mask_words");
        let rv0 = gw("initial_member_replay_visits");

        if tx_opt.is_none() {
            if let std::task::Poll::Ready(manager) =
                actor.as_mut().poll(&mut Context::from_waker(Waker::noop()))
            {
                return (
                    manager,
                    ResendCounts {
                        paged: gw("paged_forced_refreshes") - paged_before,
                        total_resync_row,
                        peak_rows_emitted,
                        peak_replay_visits,
                        total_pool_keys,
                        total_mask_words,
                    },
                );
            }
            tokio::task::yield_now().await;
            continue;
        }
        step(actor.as_mut());

        total_resync_row += cp("group_resync_row") - rr0;
        total_pool_keys += gw("capture_pool_keys") - pk0;
        total_mask_words += gw("capture_mask_words") - mw0;
        peak_replay_visits = peak_replay_visits.max(gw("initial_member_replay_visits") - rv0);

        let mut poll_rows = 0;
        for (i, (rx, wire)) in outputs.iter_mut().zip(wires.iter_mut()).enumerate() {
            let n = wire.read(rx, held_v6);
            resent[i] += n;
            poll_rows += n;
        }
        peak_rows_emitted = peak_rows_emitted.max(poll_rows);

        if let Some((mut reply_rx, done_rx)) = inflight_reply.take() {
            match reply_rx.try_recv() {
                Ok(Ok(())) => inflight_done.push(done_rx),
                Ok(Err(e)) => panic!("RefreshPeerOutbound failed: {e:?}"),
                Err(TryRecvError::Empty) => inflight_reply = Some((reply_rx, done_rx)),
                Err(TryRecvError::Closed) => panic!("reply dropped"),
            }
        }
        inflight_done.retain_mut(|rx| matches!(rx.try_recv(), Err(TryRecvError::Empty)));

        if next == clients
            && inflight_reply.is_none()
            && inflight_done.is_empty()
            && resent.iter().all(|&n| n >= want_per_client)
        {
            tx_opt.take();
        }
        tokio::task::yield_now().await;
    }
    panic!("forced resends did not finish: resent={resent:?}");
}

/// Requirement 1: 8 and 32 clients, two table sizes, 0 one-step resends beside
/// the wait, shared snapshot built once, bounded per-poll emission and visits.
#[tokio::test(start_paused = true)]
async fn forced_resend_beside_hold_is_paged_at_8_and_32_clients() {
    for clients in [8_u8, 32] {
        for rows in [2_048_u32, 4_096] {
            let (m, tx, mut outputs) = setup_with_v6(clients, rows, 7);
            let mut wires = initial_wires(&mut outputs, rows as usize);
            let (m, counts) = Box::pin(drive_forced_resends(
                m,
                tx,
                &mut outputs,
                &mut wires,
                true,
                rows as usize,
            ))
            .await;
            eprintln!(
                "beside-hold clients={clients} rows={rows}: paged={}/{clients} resync_rows={} peak_rows={} peak_visits={} pool_keys={} mask_words={}",
                counts.paged,
                counts.total_resync_row,
                counts.peak_rows_emitted,
                counts.peak_replay_visits,
                counts.total_pool_keys,
                counts.total_mask_words,
            );
            assert_eq!(counts.paged, usize::from(clients));
            assert_eq!(counts.total_resync_row, 0, "one-step resends beside hold");
            assert!(
                counts.peak_rows_emitted <= REGISTRATION_PAGE_SIZE,
                "peak_rows={}",
                counts.peak_rows_emitted
            );
            assert!(
                counts.peak_replay_visits <= REGISTRATION_PAGE_SIZE,
                "peak_visits={}",
                counts.peak_replay_visits
            );
            assert_eq!(counts.total_pool_keys, rows as usize);
            assert_eq!(
                counts.total_mask_words,
                usize::from(clients) * (rows as usize).div_ceil(64)
            );
            let want = fresh_table(v4_rows(rows), vec![], None);
            for (i, wire) in wires.iter().enumerate() {
                assert_eq!(wire.markers, [V4], "client {i} leaked V6 EoR");
                wire.assert_gshut_on_every_row(1, &format!("beside-hold client {i}"));
                assert_eq!(wire.strip_gshut(), want.rows, "client {i} routes");
            }
            assert!(m.selection_deferred(V6));
            for i in 0..clients {
                let peer = peer_v4(client(i));
                assert!(m.eor.owes(peer, V6), "client {i} lost owed V6 EoR");
                assert!(!m.pending_group_admitted.contains_key(&peer));
            }
        }
    }
}

/// Requirement 4: ordinary forced resend after the wait keeps unchanged counts.
#[tokio::test(start_paused = true)]
async fn forced_resend_after_wait_keeps_unchanged_counts() {
    for clients in [8_u8, 32] {
        for rows in [2_048_u32, 4_096] {
            let (mut m, tx, mut outputs) = setup_with_v6(clients, rows, 7);
            m.handle_update(end_of_rib(V6_WAITER, V6));
            drain_unicast_release(&mut m);
            for _ in 0..1_000 {
                if !m.unicast_release_runnable()
                    && (0..clients).all(|i| !m.eor.owes_peer(peer_v4(client(i))))
                {
                    break;
                }
                m.advance_unicast_release();
                m.service_selection_marker_releases(64);
            }
            assert!(!m.selection_deferred(V4) && !m.selection_deferred(V6));
            let total_rows = rows as usize + 7;
            let mut wires: Vec<ClientWire> = outputs
                .iter_mut()
                .map(|rx| {
                    let mut w = ClientWire::default();
                    w.read(rx, false);
                    assert_eq!(w.rows.len(), total_rows);
                    assert_eq!(w.markers, [V4, V6]);
                    w
                })
                .collect();
            let (_m, counts) = Box::pin(drive_forced_resends(
                m,
                tx,
                &mut outputs,
                &mut wires,
                false,
                total_rows,
            ))
            .await;
            eprintln!(
                "after-wait clients={clients} rows={rows}: paged={}/{clients} resync_rows={} peak_rows={} peak_visits={} pool_keys={} mask_words={}",
                counts.paged,
                counts.total_resync_row,
                counts.peak_rows_emitted,
                counts.peak_replay_visits,
                counts.total_pool_keys,
                counts.total_mask_words,
            );
            assert_eq!(counts.paged, usize::from(clients));
            assert_eq!(counts.total_resync_row, 0);
            assert_eq!(counts.peak_rows_emitted, REGISTRATION_PAGE_SIZE);
            assert_eq!(counts.peak_replay_visits, REGISTRATION_PAGE_SIZE);
            assert_eq!(counts.total_pool_keys, total_rows);
            assert_eq!(
                counts.total_mask_words,
                usize::from(clients) * total_rows.div_ceil(64)
            );
            let want = fresh_table(v4_rows(rows), v6_rows(7), None);
            for (i, wire) in wires.iter().enumerate() {
                assert_eq!(wire.markers, [V4, V6]);
                wire.assert_gshut_on_every_row(1, &format!("after-wait client {i}"));
                assert_eq!(wire.strip_gshut(), want.rows, "client {i} routes");
            }
        }
    }
}

/// Requirement 3a: an owed End-of-RIB waiting behind an ORF table must still
/// refuse paged forced resend (red if `behind_orf_table` is removed).
#[test]
fn forced_resend_refuses_while_waiting_family_owes_orf_eor() {
    let (mut m, _tx, mut outputs) = setup_with_v6(2, 2_048, 7);
    let _ = initial_wires(&mut outputs, 2_048);
    let p0 = peer_v4(client(0));
    // Simulate a peer that already lifted `peer_orf_pending` (so
    // `resync_reconcile_refusal` does not reject via `OrfPending`) while its
    // waiting family's End-of-RIB is still held behind `EorHold::OrfTable`.
    m.defer_orf_initial_eor(p0, V6);
    assert!(m.eor.behind_orf_table(p0, V6));
    assert!(!m.peer_orf_pending.contains_key(&p0));

    let paged_before = gw("paged_forced_refreshes");
    let (reply, mut accepted) = oneshot::channel();
    let (done, mut completion) = oneshot::channel();
    m.handle_update(RibUpdate::RefreshPeerOutbound {
        peer: p0,
        reply,
        done: Some(done),
    });
    accepted.try_recv().unwrap().unwrap();
    assert_eq!(gw("paged_forced_refreshes") - paged_before, 0);
    assert!(!m.is_initial_member_replay(p0));
    assert_eq!(completion.try_recv(), Err(TryRecvError::Closed));
}

/// Requirement 3b: a released family whose initial End-of-RIB is still owed
/// (unfinished first table) must still refuse paged forced resend (red if the
/// `live_family_beside_hold` check is removed).
#[test]
fn forced_resend_refuses_while_released_family_still_owes_initial_eor() {
    let (mut m, _tx, mut outputs) = setup_with_v6(2, 2_048, 7);
    let _ = initial_wires(&mut outputs, 2_048);
    let p0 = peer_v4(client(0));
    // Re-owe V4 End-of-RIB on a clean peer (simulating a first table whose
    // End-of-RIB was not yet emitted, without marking the peer dirty).
    m.owe_eor(p0, V4);
    assert!(m.eor.owes(p0, V4));
    assert!(!m.eor.behind_orf_table(p0, V4));

    let paged_before = gw("paged_forced_refreshes");
    let (reply, mut accepted) = oneshot::channel();
    let (done, mut completion) = oneshot::channel();
    m.handle_update(RibUpdate::RefreshPeerOutbound {
        peer: p0,
        reply,
        done: Some(done),
    });
    accepted.try_recv().unwrap().unwrap();
    assert_eq!(gw("paged_forced_refreshes") - paged_before, 0);
    assert!(!m.is_initial_member_replay(p0));
    assert_eq!(completion.try_recv(), Err(TryRecvError::Closed));
}

/// Requirement 3c: a single-family peer that negotiates only the waiting
/// family must refuse via `owes_non_held_eor`.
#[test]
fn forced_resend_refuses_for_single_family_peer_on_waiting_family() {
    let (mut m, _tx, _outputs) = setup_with_v6(1, 2_048, 7);
    let v6_only_addr = client(50);
    let (up, _rx) = client_up(v6_only_addr, &[V6]);
    m.handle_update(up);
    let p = peer_v4(v6_only_addr);
    assert!(m.eor.owes(p, V6));

    let paged_before = gw("paged_forced_refreshes");
    let (reply, mut accepted) = oneshot::channel();
    let (done, mut completion) = oneshot::channel();
    m.handle_update(RibUpdate::RefreshPeerOutbound {
        peer: p,
        reply,
        done: Some(done),
    });
    accepted.try_recv().unwrap().unwrap();
    assert_eq!(gw("paged_forced_refreshes") - paged_before, 0);
    assert!(!m.is_initial_member_replay(p));
    assert_eq!(completion.try_recv(), Err(TryRecvError::Closed));
}

#[derive(Clone, Copy, Debug)]
enum MidPageEvent {
    ChangeAndWithdraw,
    ClientFlap,
    SourceFlap,
    ReleaseFewV6,
    ReleaseManyV6,
    ManyNewV4,
    SecondResend,
    RouteRefresh,
    PolicyChange,
    LimitSet,
}

const SCENARIO_CLIENTS: u8 = 4;
const SCENARIO_V4_COUNT: u32 = 3_072;
const MANY: u16 = 8_192;

thread_local! {
    /// The most routes a resend held outside the shared record of the table.
    static MOST_SPARSE: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

struct MidPageExpect {
    expected_v4: Vec<Route>,
    v6_count: u16,
    expected_tag: Option<u32>,
    v6_released: bool,
    c0_min_gen: u32,
    pending_reload: Option<std::pin::Pin<Box<dyn Future<Output = ()>>>>,
    expect_rr_markers: bool,
}

async fn step_until_reply<T: std::fmt::Debug>(
    mut actor: std::pin::Pin<&mut impl Future<Output = RibManager>>,
    outputs: &mut [Output],
    wires: &mut [ClientWire],
    mut reply_rx: oneshot::Receiver<T>,
) -> T {
    for _ in 0..500 {
        step(actor.as_mut());
        for (rx, w) in outputs.iter_mut().zip(&mut *wires) {
            w.read(rx, true);
        }
        if let Ok(res) = reply_rx.try_recv() {
            return res;
        }
        tokio::task::yield_now().await;
    }
    panic!("actor reply did not arrive");
}

async fn inject_change_and_withdraw(
    tx: &mpsc::Sender<RibUpdate>,
    c0_resent: &[Prefix],
    expected_v4: &mut Vec<Route>,
) {
    let sent_set: BTreeSet<Prefix> = c0_resent.iter().copied().collect();
    let mut behind = expected_v4
        .iter()
        .filter(|r| sent_set.contains(&r.prefix))
        .map(|r| r.prefix);
    let mut ahead = expected_v4
        .iter()
        .filter(|r| !sent_set.contains(&r.prefix))
        .map(|r| r.prefix);
    let (p_behind_chg, p_behind_wd) = (behind.next().unwrap(), behind.next().unwrap());
    let (p_ahead_chg, p_ahead_wd) = (ahead.next().unwrap(), ahead.next().unwrap());

    let mut changed = Vec::new();
    for row in expected_v4.iter_mut() {
        if row.prefix == p_behind_chg || row.prefix == p_ahead_chg {
            AttrSet::edit(&mut row.attributes, |attrs| {
                attrs.push(rustbgpd_wire::PathAttribute::Med(777));
            });
            changed.push(row.clone());
        }
    }
    expected_v4.retain(|r| r.prefix != p_behind_wd && r.prefix != p_ahead_wd);
    tx.send(RibUpdate::RoutesReceived {
        peer: peer_v4(SOURCE),
        session_id: 1,
        announced: changed,
        withdrawn: vec![(p_behind_wd, 0), (p_ahead_wd, 0)],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
}

async fn inject_client_flap(
    mut actor: std::pin::Pin<&mut impl Future<Output = RibManager>>,
    tx: &mpsc::Sender<RibUpdate>,
    outputs: &mut [Output],
    wires: &mut [ClientWire],
    c0_done: &mut oneshot::Receiver<()>,
) {
    tx.try_send(down(client(0))).unwrap();
    for _ in 0..1_000 {
        step(actor.as_mut());
        for (rx, w) in outputs.iter_mut().zip(&mut *wires) {
            w.read(rx, true);
        }
        if c0_done.try_recv() == Err(TryRecvError::Closed) {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(c0_done.try_recv(), Err(TryRecvError::Closed));
    let (out_tx, out_rx) = mpsc::channel(4096);
    tx.try_send(RibUpdate::SetPeerExportEncoder {
        peer: peer_v4(client(0)),
        session_id: 2,
        encoder: ReusableExactExportEncoder::new(u64::from(u32::from(client(0))), 2),
    })
    .unwrap();
    let mut up = registration_with_sender(peer_v4(client(0)), 2, out_tx);
    let RibUpdate::PeerUp {
        sendable_families, ..
    } = &mut up
    else {
        unreachable!()
    };
    *sendable_families = vec![V4, V6];
    tx.try_send(up).unwrap();
    outputs[0] = out_rx;
    wires[0] = ClientWire {
        gshut_gen: 1,
        ..ClientWire::default()
    };
}

async fn inject_source_flap(
    mut actor: std::pin::Pin<&mut impl Future<Output = RibManager>>,
    tx: &mpsc::Sender<RibUpdate>,
    outputs: &mut [Output],
    wires: &mut [ClientWire],
) -> Vec<Route> {
    tx.try_send(down(SOURCE)).unwrap();
    for _ in 0..8 {
        step(actor.as_mut());
        for (rx, w) in outputs.iter_mut().zip(&mut *wires) {
            w.read(rx, true);
        }
        tokio::task::yield_now().await;
    }
    for msg in receive_only_waiter(peer_v4(SOURCE), 2, &[V4]) {
        tx.try_send(msg).unwrap();
    }
    let mut reannounce = v4_rows(SCENARIO_V4_COUNT);
    for r in &mut reannounce {
        AttrSet::edit(&mut r.attributes, |attrs| {
            attrs.push(rustbgpd_wire::PathAttribute::Med(55));
        });
    }
    tx.try_send(RibUpdate::RoutesReceived {
        peer: peer_v4(SOURCE),
        session_id: 2,
        announced: reannounce.clone(),
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .unwrap();
    reannounce
}

async fn inject_mid_page_event(
    event: MidPageEvent,
    mut actor: std::pin::Pin<&mut impl Future<Output = RibManager>>,
    tx: &mpsc::Sender<RibUpdate>,
    outputs: &mut [Output],
    wires: &mut [ClientWire],
    dones: &mut Vec<oneshot::Receiver<()>>,
    c0_resent: &[Prefix],
) -> MidPageExpect {
    let mut expect = MidPageExpect {
        expected_v4: v4_rows(SCENARIO_V4_COUNT),
        v6_count: if matches!(event, MidPageEvent::ReleaseManyV6) {
            MANY
        } else {
            7
        },
        expected_tag: None,
        v6_released: false,
        c0_min_gen: 1,
        pending_reload: None,
        expect_rr_markers: false,
    };
    match event {
        MidPageEvent::ChangeAndWithdraw => {
            inject_change_and_withdraw(tx, c0_resent, &mut expect.expected_v4).await;
        }
        MidPageEvent::ClientFlap => {
            inject_client_flap(actor, tx, outputs, wires, &mut dones[0]).await;
        }
        MidPageEvent::SourceFlap => {
            expect.expected_v4 = inject_source_flap(actor, tx, outputs, wires).await;
        }
        MidPageEvent::ReleaseFewV6 | MidPageEvent::ReleaseManyV6 => {
            tx.try_send(end_of_rib(V6_WAITER, V6)).unwrap();
            expect.v6_released = true;
        }
        MidPageEvent::ManyNewV4 => {
            expect.expected_v4 = v4_rows(SCENARIO_V4_COUNT + u32::from(MANY));
            for rows in expect.expected_v4[SCENARIO_V4_COUNT as usize..].chunks(1_024) {
                tx.try_send(update(SOURCE, rows.to_vec())).unwrap();
            }
        }
        MidPageEvent::SecondResend => {
            wires[0].gshut_gen = 2;
            expect.c0_min_gen = 2;
            let (reply, reply_rx) = oneshot::channel();
            let (done, done_rx) = oneshot::channel();
            tx.try_send(RibUpdate::RefreshPeerOutbound {
                peer: peer_v4(client(0)),
                reply,
                done: Some(done),
            })
            .unwrap();
            step_until_reply(actor, outputs, wires, reply_rx)
                .await
                .unwrap();
            dones.push(done_rx);
        }
        MidPageEvent::RouteRefresh => {
            expect.expect_rr_markers = true;
            tx.try_send(RibUpdate::RouteRefreshRequest {
                peer: peer_v4(client(0)),
                session_id: 1,
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
                queued: Arc::new(AtomicBool::new(true)),
            })
            .unwrap();
        }
        MidPageEvent::PolicyChange => {
            expect.expected_tag = Some(TAG);
            expect.pending_reload = Some(Box::pin(reload(tx.clone(), SCENARIO_CLIENTS, TAG)));
        }
        MidPageEvent::LimitSet => {
            let pair = OutboundPrefixLimitPair {
                ipv4: NonZeroU32::new(SCENARIO_V4_COUNT * 2),
                ipv6: None,
            };
            let config = OutboundPrefixLimitConfig {
                neighbors: [(peer_v4(client(0)).endpoint().unwrap(), pair)].into(),
                ..Default::default()
            };
            let (reply, prep_rx) = oneshot::channel();
            tx.try_send(RibUpdate::PrepareOutboundPrefixLimits {
                txn: 1,
                config,
                reply,
            })
            .unwrap();
            step_until_reply(actor.as_mut(), outputs, wires, prep_rx)
                .await
                .unwrap();
            let (reply, apply_rx) = oneshot::channel();
            tx.try_send(RibUpdate::ApplyOutboundPrefixLimits {
                txn: 1,
                activate: true,
                reply,
            })
            .unwrap();
            step_until_reply(actor, outputs, wires, apply_rx)
                .await
                .unwrap();
        }
    }
    expect
}

/// What the clients asked for is done before the waiting family is released.
async fn finish_in_the_hold(
    event: MidPageEvent,
    mut actor: std::pin::Pin<&mut impl Future<Output = RibManager>>,
    outputs: &mut [Output],
    wires: &mut [ClientWire],
    dones: &mut Vec<oneshot::Receiver<()>>,
    expect: &mut MidPageExpect,
) {
    let mut rr_done = false;
    let mut idle = 0_u32;
    for _ in 0..20_000 {
        step(actor.as_mut());
        idle += 1;
        for (rx, w) in outputs.iter_mut().zip(&mut *wires) {
            if w.read(rx, true) > 0 {
                idle = 0;
            }
        }
        if let Some(fut) = &mut expect.pending_reload
            && fut
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_ready()
        {
            expect.pending_reload = None;
        }
        dones.retain_mut(|rx| matches!(rx.try_recv(), Err(TryRecvError::Empty)));
        rr_done = !expect.expect_rr_markers
            || wires[0]
                .refresh_markers
                .iter()
                .any(|&(a, s, st)| (a, s) == V4 && st == rustbgpd_wire::RouteRefreshSubtype::EoRR);
        if dones.is_empty() && expect.pending_reload.is_none() && rr_done {
            break;
        }
        // The refresh waits for a retry. All turns together take much
        // less than the two minutes after which the hold ends by itself.
        if idle >= 16 {
            tokio::time::advance(Duration::from_millis(10)).await;
            idle = 0;
        }
        tokio::task::yield_now().await;
    }
    assert!(dones.is_empty(), "{event:?}: resends did not complete");
    assert!(
        expect.pending_reload.is_none(),
        "{event:?}: reload did not finish"
    );
    assert!(rr_done, "{event:?}: no answer to the refresh in the hold");
    for (i, w) in wires.iter().enumerate() {
        assert!(
            !w.markers.contains(&V6),
            "{event:?}: client {i} received V6 EoR before V6 release"
        );
    }
}

async fn finish_mid_page_scenario(
    event: MidPageEvent,
    mut actor: std::pin::Pin<&mut impl Future<Output = RibManager>>,
    tx: &mpsc::Sender<RibUpdate>,
    outputs: &mut [Output],
    wires: &mut [ClientWire],
    dones: &mut Vec<oneshot::Receiver<()>>,
    mut expect: MidPageExpect,
) {
    if !expect.v6_released {
        finish_in_the_hold(event, actor.as_mut(), outputs, wires, dones, &mut expect).await;
        tx.try_send(end_of_rib(V6_WAITER, V6)).unwrap();
    }

    let want = fresh_table(
        expect.expected_v4,
        v6_rows(expect.v6_count),
        expect.expected_tag,
    );
    let mut idle = 0_u32;
    for _ in 0..100_000 {
        step(actor.as_mut());
        let mut progressed = false;
        for (rx, w) in outputs.iter_mut().zip(&mut *wires) {
            if w.read(rx, false) > 0 {
                progressed = true;
            }
        }
        dones.retain_mut(|rx| matches!(rx.try_recv(), Err(TryRecvError::Empty)));
        if dones.is_empty()
            && wires.iter().all(|w| {
                w.markers.contains(&V6)
                    && w.rows.len() == want.rows.len()
                    && w.strip_gshut() == want.rows
            })
        {
            break;
        }
        if progressed {
            idle = 0;
        } else {
            idle += 1;
            if idle >= 16 {
                tokio::time::advance(Duration::from_millis(100)).await;
                idle = 0;
            }
        }
        tokio::task::yield_now().await;
    }

    for _ in 0..32 {
        step(actor.as_mut());
        for (rx, w) in outputs.iter_mut().zip(&mut *wires) {
            w.read(rx, false);
        }
        tokio::task::yield_now().await;
    }

    for (i, wire) in wires.iter().enumerate() {
        let v6_eors = wire.markers.iter().filter(|&&f| f == V6).count();
        assert_eq!(v6_eors, 1, "{event:?} client {i}: V6 EoR count");
        assert_eq!(
            wire.v6_seen_after_v6_eor, 0,
            "{event:?} client {i}: IPv6 route arrived after IPv6 EoR"
        );
        let min_gen = if i == 0 { expect.c0_min_gen } else { 1 };
        wire.assert_gshut_on_every_row(min_gen, &format!("{event:?} client {i}"));
        assert_eq!(
            wire.strip_gshut(),
            want.rows,
            "{event:?} client {i}: routes differ from fresh manager ({} vs {})",
            wire.rows.len(),
            want.rows.len()
        );
    }
}

fn note_sparse_rows(m: &RibManager) {
    for i in 0..SCENARIO_CLIENTS {
        let peer = peer_v4(client(i));
        let sparse = (m.pending_group_admitted.initial_replay_sparse_len(peer))
            .filter(|_| m.is_initial_member_replay(peer));
        MOST_SPARSE.set(MOST_SPARSE.get().max(sparse.unwrap_or(0)));
    }
}

async fn run_mid_page_scenario(event: MidPageEvent) {
    let v6_count: u16 = if matches!(event, MidPageEvent::ReleaseManyV6) {
        MANY
    } else {
        7
    };

    let (mut m, tx, mut outputs) = setup_with_v6(SCENARIO_CLIENTS, SCENARIO_V4_COUNT, v6_count);
    MOST_SPARSE.set(0);
    m.actor_turn_check = Some(note_sparse_rows);
    let one_step = cp("group_resync_row");
    let mut wires = initial_wires(&mut outputs, SCENARIO_V4_COUNT as usize);
    for w in &mut wires {
        w.gshut_gen = 1;
    }

    let mut dones = Vec::new();
    let mut replies = Vec::new();
    for i in 0..SCENARIO_CLIENTS {
        let (reply, reply_rx) = oneshot::channel();
        let (done, done_rx) = oneshot::channel();
        tx.try_send(RibUpdate::RefreshPeerOutbound {
            peer: peer_v4(client(i)),
            reply,
            done: Some(done),
        })
        .unwrap();
        replies.push(reply_rx);
        dones.push(done_rx);
    }

    let mut actor = std::pin::pin!(m.run_actor());
    let mut c0_resent = Vec::new();
    for _ in 0..5_000 {
        step(actor.as_mut());
        replies.retain_mut(|r| match r.try_recv() {
            Ok(res) => {
                res.unwrap();
                false
            }
            Err(TryRecvError::Empty) => true,
            Err(TryRecvError::Closed) => panic!("reply dropped"),
        });
        while let Ok(batch) = outputs[0].try_recv() {
            for (k, row) in batch.announce.iter().enumerate() {
                if batch.announces(k) {
                    c0_resent.push(row.prefix);
                }
            }
            wires[0].apply(batch, true);
        }
        for (rx, w) in outputs[1..].iter_mut().zip(&mut wires[1..]) {
            w.read(rx, true);
        }
        if replies.is_empty()
            && !c0_resent.is_empty()
            && c0_resent.len() < SCENARIO_V4_COUNT as usize
        {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(replies.is_empty(), "{event:?}: replies not accepted");
    assert!(
        !c0_resent.is_empty() && c0_resent.len() < SCENARIO_V4_COUNT as usize,
        "{event:?}: did not stop mid-pages (got {})",
        c0_resent.len()
    );
    assert!(
        matches!(dones[0].try_recv(), Err(TryRecvError::Empty)),
        "{event:?}: client 0 resend already finished before event"
    );

    let expect = inject_mid_page_event(
        event,
        actor.as_mut(),
        &tx,
        &mut outputs,
        &mut wires,
        &mut dones,
        &c0_resent,
    )
    .await;

    finish_mid_page_scenario(
        event,
        actor,
        &tx,
        &mut outputs,
        &mut wires,
        &mut dones,
        expect,
    )
    .await;
    let one_step = cp("group_resync_row") - one_step;
    match event {
        // The pages go on, with more than a page of routes that the shared
        // record of the table does not have.
        MidPageEvent::ManyNewV4 => {
            assert_eq!(one_step, 0);
            assert!(MOST_SPARSE.get() > REGISTRATION_PAGE_SIZE);
        }
        MidPageEvent::ReleaseManyV6 => assert_ne!(one_step, 0),
        _ => {}
    }
}

#[tokio::test(start_paused = true)]
async fn mid_page_change_and_withdraw_before_and_behind_cursor() {
    Box::pin(run_mid_page_scenario(MidPageEvent::ChangeAndWithdraw)).await;
}

#[tokio::test(start_paused = true)]
async fn mid_page_client_flap() {
    Box::pin(run_mid_page_scenario(MidPageEvent::ClientFlap)).await;
}

#[tokio::test(start_paused = true)]
async fn mid_page_source_flap() {
    Box::pin(run_mid_page_scenario(MidPageEvent::SourceFlap)).await;
}

#[tokio::test(start_paused = true)]
async fn mid_page_release_few_v6_routes() {
    Box::pin(run_mid_page_scenario(MidPageEvent::ReleaseFewV6)).await;
}

#[tokio::test(start_paused = true)]
async fn mid_page_release_many_v6_routes() {
    Box::pin(run_mid_page_scenario(MidPageEvent::ReleaseManyV6)).await;
}

/// The waiting family's End-of-RIB is owed all the time, but new routes of the
/// live one do not end the pages.
#[tokio::test(start_paused = true)]
async fn mid_page_many_new_v4_routes() {
    Box::pin(run_mid_page_scenario(MidPageEvent::ManyNewV4)).await;
}

#[tokio::test(start_paused = true)]
async fn mid_page_second_resend() {
    Box::pin(run_mid_page_scenario(MidPageEvent::SecondResend)).await;
}

#[tokio::test(start_paused = true)]
async fn mid_page_route_refresh() {
    Box::pin(run_mid_page_scenario(MidPageEvent::RouteRefresh)).await;
}

#[tokio::test(start_paused = true)]
async fn mid_page_policy_change() {
    Box::pin(run_mid_page_scenario(MidPageEvent::PolicyChange)).await;
}

#[tokio::test(start_paused = true)]
async fn mid_page_outbound_prefix_limit() {
    Box::pin(run_mid_page_scenario(MidPageEvent::LimitSet)).await;
}
