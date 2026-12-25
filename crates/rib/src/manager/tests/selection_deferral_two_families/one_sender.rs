//! A release overlaps the other family's initial replay. Observe what each
//! writer actually accepted, including repeats that a final table hides.

use super::*;
use crate::loc_rib::TEST_PAGE_ROWS;
use crate::manager::helpers::prefix_family;
use crate::manager::tests::update_groups::{
    batch_replacements, community_chain, finish_paced_replacements,
};
use rustbgpd_policy::NextHopAction;

type Family = (Afi, Safi);
const LIVE: usize = 96;
const HELD: usize = 25;

struct Client {
    peer: PeerId,
    tag: u32,
    rx: mpsc::Receiver<OutboundRouteUpdate>,
    rows: BTreeMap<Prefix, (PeerId, IpAddr, Vec<PathAttribute>)>,
    markers: Vec<Family>,
    released: usize,
    /// Announcements of the row that the client already had.
    repeats: usize,
}

impl Client {
    fn join(manager: &mut RibManager, n: u8, session: u64, capacity: usize) -> Self {
        Self::join_as(manager, n, session, capacity, plain)
    }

    fn join_as(
        manager: &mut RibManager,
        n: u8,
        session: u64,
        capacity: usize,
        shape: Shape,
    ) -> Self {
        let peer = peer_v4(Ipv4Addr::new(192, 0, 2, 10 + n));
        let tag = 0xfde8_0000 + u32::from(n);
        let (tx, rx) = mpsc::channel(capacity);
        let mut up = registration_with_sender(peer, session, tx);
        let RibUpdate::PeerUp {
            sendable_families,
            export_policy,
            ..
        } = &mut up
        else {
            unreachable!()
        };
        *sendable_families = vec![V4, V6];
        *export_policy = Some(community_chain(tag));
        let mut rs_control_asn = None;
        shape(&mut up, &mut rs_control_asn);
        manager.handle_update(RibUpdate::SetPeerRsControl {
            peer,
            session_id: session,
            rs_control_asn,
        });
        manager.handle_update(up);
        Self {
            peer,
            tag,
            rx,
            rows: BTreeMap::new(),
            markers: vec![],
            released: 0,
            repeats: 0,
        }
    }

    fn read(&mut self, held: Family) {
        while let Ok(batch) = self.rx.try_recv() {
            self.take(held, &batch);
        }
    }

    fn take(&mut self, held: Family, batch: &OutboundRouteUpdate) {
        for (prefix, _) in batch.unicast_withdrawals() {
            self.rows.remove(prefix);
        }
        for row in batch.announce.iter() {
            if prefix_family(&row.prefix) == held {
                assert!(!self.markers.contains(&held), "late row for {}", self.peer);
                self.released += 1;
            }
            let row_now = (row.peer, row.next_hop, row.attributes.to_vec());
            let before = self.rows.insert(row.prefix, row_now.clone());
            self.repeats += usize::from(before == Some(row_now));
        }
        self.markers.extend(&batch.end_of_rib);
    }

    fn check(&self, expected: &[Route]) {
        assert_eq!(self.markers.len(), 2);
        assert!(self.markers.contains(&V4) && self.markers.contains(&V6));
        assert_eq!(self.rows.len(), expected.len());
        for row in expected {
            let mut attrs = row.attributes.to_vec();
            if self.tag != 0 {
                attrs.push(PathAttribute::Communities(vec![self.tag]));
            }
            assert_eq!(
                self.rows[&row.prefix],
                (row.peer, row.next_hop, attrs),
                "{}: {}",
                self.peer,
                row.prefix
            );
        }
    }
}

async fn overlap(count: u8) {
    let page = TEST_PAGE_ROWS.replace(16);
    let (tx, rx) = mpsc::channel(8);
    let mut m = manager(rx);
    m.initial_member_replays.min_routes = Some(1);
    for msg in receive_only_waiter(peer_v4(V6_WAITER), 1, &[V6]) {
        m.handle_update(msg);
    }
    let mut rows = v6_rows(u16::try_from(LIVE).unwrap());
    m.handle_update(update(V6_WAITER, rows.clone()));
    drain_route_chunks(&mut m);
    m.handle_update(end_of_rib(V6_WAITER, V6));
    drain_unicast_release(&mut m);
    let held = v4_rows(u32::try_from(HELD).unwrap());
    m.handle_update(update(SOURCE, held.clone()));
    drain_route_chunks(&mut m);
    rows.extend(held);
    let mut clients: Vec<_> = (0..count)
        .map(|n| Client::join(&mut m, n, 1, 256))
        .collect();
    for _ in 0..4096 {
        if clients.iter().all(|c| !c.rows.is_empty()) {
            break;
        }
        assert!(m.service_initial_member_replay());
        for client in &mut clients {
            client.read(V4);
        }
    }
    for client in &clients {
        assert!((1..LIVE).contains(&client.rows.len()));
        assert_eq!(client.released, 0);
        assert!(m.is_initial_member_replay(client.peer));
    }
    m.handle_update(end_of_rib(SOURCE, V4));
    drain_unicast_release(&mut m);
    finish(m, tx, &mut clients, V4, &rows).await;
    TEST_PAGE_ROWS.set(page);
    let counts: Vec<_> = clients.iter().map(|c| c.released).collect();
    assert_eq!(counts, vec![HELD; usize::from(count)]);
}

async fn finish(
    m: RibManager,
    tx: mpsc::Sender<RibUpdate>,
    clients: &mut [Client],
    held: Family,
    rows: &[Route],
) {
    let actor = tokio::spawn(m.run_actor());
    for client in &mut *clients {
        tokio::time::timeout(Duration::from_secs(5), async {
            while client.markers.len() < 2 {
                let batch = client.rx.recv().await.unwrap();
                client.take(held, &batch);
            }
        })
        .await
        .unwrap();
    }
    drop(tx);
    let manager = actor.await.unwrap();
    for client in clients {
        client.read(held);
        client.check(rows);
        assert!(!manager.dirty_peers.contains(&client.peer));
    }
}

#[tokio::test(start_paused = true)]
async fn eight_clients_get_each_released_row_once() {
    Box::pin(overlap(8)).await;
}

#[tokio::test(start_paused = true)]
async fn thirty_two_clients_get_each_released_row_once() {
    Box::pin(overlap(32)).await;
}

/// Changes of both families from before the release to the end of the replay:
/// at the first pages, between the release and the new scan, and before each
/// round of turns.
async fn live_feed(count: u8) {
    let page = TEST_PAGE_ROWS.replace(16);
    let (tx, rx) = mpsc::channel(8);
    let (mut m, mut live, mut held, live_source, _observer) = setup(rx, V4, false);
    let mut clients: Vec<_> = (0..count)
        .map(|n| Client::join(&mut m, n, 1, 256))
        .collect();
    let mut changes = 0;
    let mut change = |m: &mut RibManager, held: &mut [Route], live: &mut [Route]| {
        for (source, rows) in [(SOURCE, held), (live_source, live)] {
            let at = changes % rows.len();
            rows[at] = with_pref(rows[at].clone(), 1_000 + u32::try_from(changes).unwrap());
            m.handle_update(update(source, vec![rows[at].clone()]));
            drain_route_chunks(m);
        }
        changes += 1;
    };
    while clients.iter().any(|c| c.rows.len() < LIVE / 2) {
        assert!(m.service_initial_member_replay());
        for client in &mut clients {
            client.read(V4);
        }
    }
    change(&mut m, &mut held, &mut live);
    m.handle_update(end_of_rib(CLIENT, V4));
    drain_unicast_release(&mut m);
    for _ in 0..3 {
        change(&mut m, &mut held, &mut live);
    }
    for _ in 0..12 {
        change(&mut m, &mut held, &mut live);
        for _ in 0..count {
            m.service_initial_member_replay();
        }
        for client in &mut clients {
            client.read(V4);
        }
    }
    let rows: Vec<_> = live.into_iter().chain(held).collect();
    finish(m, tx, &mut clients, V4, &rows).await;
    TEST_PAGE_ROWS.set(page);
    let repeats: Vec<_> = clients.iter().map(|c| c.repeats).collect();
    assert_eq!(repeats, vec![0; usize::from(count)]);
    for client in &clients {
        assert!((HELD..=HELD + changes).contains(&client.released));
    }
}

#[tokio::test(start_paused = true)]
async fn eight_clients_on_a_live_feed_get_each_row_once_and_its_changes() {
    Box::pin(live_feed(8)).await;
}

#[tokio::test(start_paused = true)]
async fn thirty_two_clients_on_a_live_feed_get_each_row_once_and_its_changes() {
    Box::pin(live_feed(32)).await;
}

/// A client with room in its queue takes each change at once. For one without
/// room, more changed rows than a repair log and a page hold go back to a full
/// resend.
#[tokio::test(start_paused = true)]
async fn only_a_full_client_gets_too_many_changes_as_a_resend() {
    const PAGE: usize = 16;
    const LIMIT: usize = crate::loc_rib::REGISTRATION_REPAIR_LIMIT + PAGE;
    let page = TEST_PAGE_ROWS.replace(PAGE);
    for (full, scanning, changed) in [
        (true, false, LIMIT),
        (true, false, LIMIT + 1),
        (false, false, LIMIT + 1),
        (false, true, LIMIT + 1),
        (true, true, LIMIT),
        (true, true, LIMIT + 1),
    ] {
        let (tx, rx) = mpsc::channel(8);
        let (mut m, mut rows, _, _, _observer) = setup(rx, V4, false);
        let mut held = v4_rows(u32::try_from(LIMIT + 100).unwrap());
        m.handle_update(update(SOURCE, held.clone()));
        drain_route_chunks(&mut m);
        let mut client = Client::join(&mut m, 0, 1, 4096);
        while client.rows.is_empty() {
            assert!(m.service_initial_member_replay());
            client.read(V4);
        }
        m.handle_update(end_of_rib(CLIENT, V4));
        drain_unicast_release(&mut m);
        client.read(V4);
        assert_eq!(client.released, held.len());
        for _ in 0..if scanning { 4 } else { 0 } {
            assert!(m.service_initial_member_replay());
        }
        client.read(V4);
        assert!(m.is_initial_member_replay(client.peer) && client.markers.is_empty());
        for row in &mut held[..changed] {
            *row = with_pref(row.clone(), 7);
        }
        let writer = m.outbound_peers[&client.peer].clone();
        let taken = full.then(|| writer.try_reserve_many(writer.capacity()).unwrap());
        m.handle_update(update(SOURCE, held[..changed].to_vec()));
        drain_route_chunks(&mut m);
        drop(taken);
        rows.extend(held.iter().cloned());
        finish(m, tx, std::slice::from_mut(&mut client), V4, &rows).await;
        let again = if full && changed > LIMIT {
            held.len()
        } else {
            changed
        };
        assert_eq!(client.released, held.len() + again);
    }
    TEST_PAGE_ROWS.set(page);
}

/// A client whose own scan started over before the release, with its changes
/// lost, still gets the released family once. The rows it already had go out
/// again, so the scan alone sends a change to one of them.
#[tokio::test(start_paused = true)]
async fn a_client_that_starts_over_gets_the_released_family_once() {
    use crate::manager::initial_member_replay::PacedFallbackCause::ScanRepairLimit;
    let page = TEST_PAGE_ROWS.replace(16);
    let mut t = filled(0, plain, |m, client| {
        assert!(m.recover_initial_member_replay(client.peer, ScanRepairLimit));
    });
    t.client.read(V4);
    let sent = t.client.rows.len() - t.client.released;
    let row = t
        .rows
        .iter_mut()
        .find(|row| t.client.rows.contains_key(&row.prefix));
    let row = row.expect("a sent row");
    *row = with_pref(row.clone(), 7);
    t.m.handle_update(update(V6_WAITER, vec![row.clone()]));
    drain_route_chunks(&mut t.m);
    t.rows.extend(t.released);
    finish(t.m, t.tx, std::slice::from_mut(&mut t.client), V4, &t.rows).await;
    assert_eq!((t.client.released, t.client.repeats), (HELD, sent - 1));
    TEST_PAGE_ROWS.set(page);
}

/// A changed row that leaves the table before the scan starts is withdrawn.
#[tokio::test(start_paused = true)]
async fn a_changed_row_that_goes_before_the_scan_is_withdrawn() {
    let page = TEST_PAGE_ROWS.replace(16);
    let mut t = filled(0, plain, |_, _| {});
    let gone = with_pref(t.released.remove(5), 7);
    t.m.handle_update(update(SOURCE, vec![gone.clone()]));
    drain_route_chunks(&mut t.m);
    t.m.handle_update(withdrawal(SOURCE, gone.prefix));
    drain_route_chunks(&mut t.m);
    t.rows.extend(t.released);
    finish(t.m, t.tx, std::slice::from_mut(&mut t.client), V4, &t.rows).await;
    assert_eq!(t.client.repeats, 0);
    TEST_PAGE_ROWS.set(page);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Release {
    Before,
    During,
    After,
    Frozen,
    Full,
    Replace,
    Refuse,
}

type Setup = (
    RibManager,
    Vec<Route>,
    Vec<Route>,
    Ipv4Addr,
    mpsc::Receiver<OutboundRouteUpdate>,
);

fn setup(rx: mpsc::Receiver<RibUpdate>, held: Family, frozen: bool) -> Setup {
    setup_as(rx, held, frozen, plain)
}

fn setup_as(rx: mpsc::Receiver<RibUpdate>, held: Family, frozen: bool, shape: Shape) -> Setup {
    let mut m = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_mins(2),
            waiters: vec![SelectionDeferralWaiterConfig {
                peer: peer_v4(CLIENT).into(),
                families: vec![held],
            }],
        });
    let (source, mut released, live_source, rows) = if held == V4 {
        (SOURCE, v4_rows(25), V6_WAITER, v6_rows(96))
    } else {
        (V6_WAITER, v6_rows(25), SOURCE, v4_rows(96))
    };
    for peer in [source, live_source] {
        m.handle_update(registering_peer_up(peer_v4(peer), 1));
    }
    m.handle_update(update(live_source, rows.clone()));
    // The pages skip a frozen winner. With no group delta for that prefix,
    // only the release's missing-row fill can send it.
    if frozen {
        m.handle_update(update(source, vec![released[0].clone()]));
    }
    drain_route_chunks(&mut m);
    let (mut up, observer) = client_up(Ipv4Addr::new(192, 0, 2, 5), &[V4, V6]);
    let RibUpdate::PeerUp { export_policy, .. } = &mut up else {
        unreachable!()
    };
    *export_policy = Some(community_chain(0xfde8_0000));
    shape(&mut up, &mut None);
    m.handle_update(up);
    for msg in receive_only_waiter(peer_v4(CLIENT), 1, &[held]) {
        m.handle_update(msg);
    }
    released[1].attributes = AttrSet::new(vec![PathAttribute::Origin(Origin::Igp)]);
    m.handle_update(update(source, released[usize::from(frozen)..].to_vec()));
    drain_route_chunks(&mut m);
    m.initial_member_replays.min_routes = Some(1);
    (m, rows, released, live_source, observer)
}

async fn release_at(held: Family, when: Release) {
    let (tx, rx) = mpsc::channel(8);
    let (mut m, mut rows, released, live_source, _observer) =
        setup(rx, held, when == Release::Frozen);
    let mut client = Client::join(&mut m, 0, 1, if when == Release::Full { 1 } else { 256 });
    assert!(m.is_initial_member_replay(client.peer), "{held:?} {when:?}");
    client.read(held);
    while match when {
        Release::Before | Release::Frozen => false,
        Release::Full => client.rx.is_empty(),
        Release::After => m.is_initial_member_replay(client.peer),
        _ => client.rows.len() < LIVE / 2,
    } {
        assert!(m.service_initial_member_replay());
        if when != Release::Full {
            client.read(held);
        }
    }
    assert_eq!(client.released, 0);
    assert!(!client.markers.contains(&held));
    if when == Release::Refuse {
        let removed = *client.rows.keys().next().unwrap();
        rows.retain(|row| row.prefix != removed);
        let mut msg = update(live_source, vec![]);
        let RibUpdate::RoutesReceived { withdrawn, .. } = &mut msg else {
            unreachable!()
        };
        withdrawn.push((removed, 0));
        m.handle_update(msg);
        drain_route_chunks(&mut m);
        m.pending_group_admitted.set_test_peer_limit(0);
    }
    m.handle_update(end_of_rib(CLIENT, held));
    drain_unicast_release(&mut m);
    if when == Release::Replace {
        client.read(held);
        assert_eq!(client.released, HELD);
        let old = client;
        m.handle_update(RibUpdate::PeerDown {
            peer: old.peer,
            session_id: 1,
        });
        client = Client::join(&mut m, 0, 2, 256);
        assert!(old.rx.is_empty());
    }
    rows.extend(released);
    let metrics = m.metrics.clone();
    finish(m, tx, std::slice::from_mut(&mut client), held, &rows).await;
    if when == Release::Refuse {
        assert!(
            counter_metric_value(
                &metrics,
                "bgp_update_group_recovery_fallback_total",
                &[("cause", "peer_limit")]
            ) > 0.0
        );
    } else {
        assert_eq!(client.released, HELD, "{held:?} {when:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_replacement_at_a_released_key_reaches_the_writer_before_its_marker() {
    let page = TEST_PAGE_ROWS.replace(16);
    let (tx, rx) = mpsc::channel(8);
    let (mut m, mut rows, mut released, _, _observer) = setup(rx, V4, false);
    let mut client = Client::join(&mut m, 0, 1, 256);
    while client.rows.is_empty() {
        assert!(m.service_initial_member_replay());
        client.read(V4);
    }
    m.handle_update(end_of_rib(CLIENT, V4));
    drain_unicast_release(&mut m);
    client.read(V4);
    assert_eq!(client.released, HELD);
    assert!(!client.markers.contains(&V4));
    released[1].attributes = AttrSet::new(vec![PathAttribute::Origin(Origin::Incomplete)]);
    m.handle_update(update(SOURCE, vec![released[1].clone()]));
    drain_route_chunks(&mut m);
    rows.extend(released);
    finish(m, tx, std::slice::from_mut(&mut client), V4, &rows).await;
    TEST_PAGE_ROWS.set(page);
}

#[tokio::test(start_paused = true)]
async fn frozen_and_new_winners_reach_the_current_writer_in_both_family_orders() {
    let page = TEST_PAGE_ROWS.replace(16);
    for held in [V4, V6] {
        for when in [
            Release::Before,
            Release::During,
            Release::After,
            Release::Frozen,
            Release::Full,
            Release::Replace,
            Release::Refuse,
        ] {
            Box::pin(release_at(held, when)).await;
        }
    }
    TEST_PAGE_ROWS.set(page);
}

/// Edits a registration and its route-server control ASN.
type Shape = fn(&mut RibUpdate, &mut Option<u32>);

/// A client in the middle of its IPv6 table whose IPv4 rows the release has
/// just sent, after `turns` more turns of its replay.
struct Filled {
    m: RibManager,
    tx: mpsc::Sender<RibUpdate>,
    client: Client,
    rows: Vec<Route>,
    released: Vec<Route>,
    _observer: mpsc::Receiver<OutboundRouteUpdate>,
}

/// Turns of the client's replay. It waits until the client has read.
fn serve(m: &mut RibManager, client: &mut Client, turns: usize) {
    for _ in 0..turns {
        client.read(V4);
        m.wake_initial_member_replay();
        assert!(m.service_initial_member_replay());
    }
    client.read(V4);
}

/// `before` can change the held routes while the client's replay waits.
fn filled(turns: usize, shape: Shape, before: impl FnOnce(&mut RibManager, &mut Client)) -> Filled {
    filled_beside(None, turns, shape, before)
}

/// The same with an injected route, and one from before the hold, that are
/// there when the client joins.
fn filled_beside(
    injected: Option<Route>,
    turns: usize,
    shape: Shape,
    before: impl FnOnce(&mut RibManager, &mut Client),
) -> Filled {
    let (tx, rx) = mpsc::channel(8);
    let (mut m, rows, released, _, observer) = setup_as(rx, V4, injected.is_some(), shape);
    if let Some(route) = injected {
        let reply = oneshot::channel().0;
        m.handle_update(RibUpdate::InjectRoute { route, reply });
    }
    let mut client = Client::join_as(&mut m, 0, 1, 256, shape);
    while client.rows.is_empty() {
        assert!(m.service_initial_member_replay());
        client.read(V4);
    }
    before(&mut m, &mut client);
    m.handle_update(end_of_rib(CLIENT, V4));
    drain_unicast_release(&mut m);
    serve(&mut m, &mut client, turns);
    assert!(client.markers.is_empty() && m.is_initial_member_replay(client.peer));
    Filled {
        m,
        tx,
        client,
        rows,
        released,
        _observer: observer,
    }
}

fn plain(_: &mut RibUpdate, _: &mut Option<u32>) {}

fn per_client_best(up: &mut RibUpdate, _: &mut Option<u32>) {
    let RibUpdate::PeerUp {
        per_client_best,
        export_policy,
        ..
    } = up
    else {
        unreachable!()
    };
    *per_client_best = true;
    *export_policy = None;
}

const PREPEND: rustbgpd_wire::LargeCommunity = rustbgpd_wire::LargeCommunity {
    global_admin: 64_999,
    local_data1: 101,
    local_data2: 0,
};

/// The export policy removes the control community, so a change of it alone
/// leaves the group's row as it was.
fn strips_control(up: &mut RibUpdate, control: &mut Option<u32>) {
    let RibUpdate::PeerUp { export_policy, .. } = up else {
        unreachable!()
    };
    let mut policy = community_chain(0xfde8_0000).policies[0].policy.clone();
    policy.entries[0].modifications.large_communities_remove = vec![PREPEND];
    *export_policy = Some(rustbgpd_policy::PolicyChain::new(vec![policy]));
    *control = Some(PREPEND.global_admin);
}

fn with_pref(mut row: Route, pref: u32) -> Route {
    row.attributes = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::LocalPref(pref),
    ]);
    row
}

/// The changed row reaches the client before the rescan and in the middle of it.
#[tokio::test(start_paused = true)]
async fn a_change_of_a_released_row_is_sent_during_the_rescan() {
    let page = TEST_PAGE_ROWS.replace(16);
    for turns in [0, 1, 3] {
        let mut t = filled(turns, plain, |_, _| {});
        assert_eq!(t.client.released, HELD, "{turns}");
        for row in &mut t.released {
            row.attributes = AttrSet::new(vec![PathAttribute::Origin(Origin::Incomplete)]);
        }
        t.m.handle_update(update(SOURCE, t.released.clone()));
        drain_route_chunks(&mut t.m);
        t.rows.extend(t.released);
        finish(t.m, t.tx, std::slice::from_mut(&mut t.client), V4, &t.rows).await;
    }
    TEST_PAGE_ROWS.set(page);
}

/// A forced resend sends every released row again: the session's wire
/// attributes changed, which no route shows.
#[tokio::test(start_paused = true)]
async fn a_forced_resend_repeats_the_released_rows() {
    let page = TEST_PAGE_ROWS.replace(16);
    for (turns, dirty) in [(0, false), (3, false), (0, true)] {
        let mut t = filled(turns, plain, |_, _| {});
        assert_eq!(t.client.released, HELD, "{turns}");
        if dirty {
            // The next batch of the release finds the request.
            t.m.force_outbound_peers.insert(t.client.peer);
            assert!(t.m.mark_outbound_dirty(t.client.peer));
            assert!(t.m.recover_initial_member_replay(
                t.client.peer,
                crate::manager::initial_member_replay::PacedFallbackCause::ReleaseFanout
            ));
        } else {
            let (reply, _) = oneshot::channel();
            t.m.handle_update(RibUpdate::RefreshPeerOutbound {
                peer: t.client.peer,
                reply,
                done: None,
            });
        }
        t.rows.extend(t.released);
        finish(t.m, t.tx, std::slice::from_mut(&mut t.client), V4, &t.rows).await;
        assert_eq!(t.client.released, 2 * HELD, "{turns} {dirty}");
    }
    TEST_PAGE_ROWS.set(page);
}

/// Rows of both families change after any number of the client's turns, while
/// its writer has one free slot, so the changed keys are only named. The turn
/// after that can finish the sweep for removed rows before the scan comes to
/// the named keys. It must leave them named.
#[tokio::test(start_paused = true)]
async fn a_change_named_beside_the_last_sweep_is_sent() {
    let page = TEST_PAGE_ROWS.get();
    let mut turns = 0;
    loop {
        TEST_PAGE_ROWS.set(16);
        let mut t = filled(0, plain, |_, _| {});
        for _ in 0..turns {
            if t.m.is_initial_member_replay(t.client.peer) {
                serve(&mut t.m, &mut t.client, 1);
            }
        }
        if !t.m.is_initial_member_replay(t.client.peer) {
            break;
        }
        // The whole sweep then fits into one turn.
        TEST_PAGE_ROWS.set(1_024);
        for (rows, source) in [(&mut t.rows, V6_WAITER), (&mut t.released, SOURCE)] {
            rows[7] = with_pref(rows[7].clone(), 7);
            let writer = t.m.outbound_peers[&t.client.peer].clone();
            let taken = writer.try_reserve_many(writer.capacity() - 1).unwrap();
            t.m.handle_update(update(source, vec![rows[7].clone()]));
            drain_route_chunks(&mut t.m);
            drop(taken);
        }
        t.rows.extend(t.released);
        finish(t.m, t.tx, std::slice::from_mut(&mut t.client), V4, &t.rows).await;
        turns += 1;
    }
    assert!(turns > 10, "{turns}");
    TEST_PAGE_ROWS.set(page);
}

impl Filled {
    /// `rows` change while the client's writer has only one free slot.
    fn change_named(&mut self, source: Ipv4Addr, rows: Vec<Route>) {
        let writer = self.m.outbound_peers[&self.client.peer].clone();
        let taken = writer.try_reserve_many(writer.capacity() - 1).unwrap();
        self.m.handle_update(update(source, rows));
        drain_route_chunks(&mut self.m);
        drop(taken);
        assert!(self.client.rx.is_empty());
    }

    /// `message` goes to the client in this many envelopes beside its pages.
    fn change_direct(&mut self, message: RibUpdate, envelopes: usize) {
        self.m.handle_update(message);
        drain_route_chunks(&mut self.m);
        assert_eq!(self.client.rx.len(), envelopes);
        self.client.read(V4);
    }
}

fn withdrawal(source: Ipv4Addr, prefix: Prefix) -> RibUpdate {
    let mut message = update(source, vec![]);
    let RibUpdate::RoutesReceived { withdrawn, .. } = &mut message else {
        unreachable!()
    };
    withdrawn.push((prefix, 0));
    message
}

/// A row changes while the client's queue is full, and again when it has room.
/// The second change goes out at once, so the scan need not send the row.
#[tokio::test(start_paused = true)]
async fn a_named_row_that_goes_out_directly_is_not_sent_again() {
    let page = TEST_PAGE_ROWS.replace(16);
    for turns in 0..6 {
        let mut t = filled(turns, plain, |_, _| {});
        t.released[7] = with_pref(t.released[7].clone(), 7);
        t.change_named(SOURCE, vec![t.released[7].clone()]);
        t.released[7] = with_pref(t.released[7].clone(), 8);
        t.change_direct(update(SOURCE, vec![t.released[7].clone()]), 1);
        t.rows.extend(t.released);
        finish(t.m, t.tx, std::slice::from_mut(&mut t.client), V4, &t.rows).await;
        assert_eq!(
            (t.client.released, t.client.repeats),
            (HELD + 1, 0),
            "{turns}"
        );
    }
    TEST_PAGE_ROWS.set(page);
}

/// As many rows are named as the limit allows. One of them is then withdrawn
/// directly, which makes room for the name of another.
#[tokio::test(start_paused = true)]
async fn a_direct_withdrawal_makes_room_for_another_name() {
    const PAGE: usize = 16;
    const LIMIT: usize = crate::loc_rib::REGISTRATION_REPAIR_LIMIT + PAGE;
    let page = TEST_PAGE_ROWS.replace(PAGE);
    let mut held = v4_rows(u32::try_from(LIMIT + 100).unwrap());
    let mut t = filled(0, plain, |m, _| {
        m.handle_update(update(SOURCE, held.clone()));
        drain_route_chunks(m);
    });
    assert_eq!(t.client.released, held.len());
    for row in &mut held[..=LIMIT] {
        *row = with_pref(row.clone(), 7);
    }
    t.change_named(SOURCE, held[..LIMIT].to_vec());
    t.change_direct(withdrawal(SOURCE, held[0].prefix), 1);
    t.change_named(SOURCE, vec![held[LIMIT].clone()]);
    let sent = held.len();
    held.remove(0);
    t.rows.extend(held);
    finish(t.m, t.tx, std::slice::from_mut(&mut t.client), V4, &t.rows).await;
    assert_eq!((t.client.released, t.client.repeats), (sent + LIMIT, 0));
    TEST_PAGE_ROWS.set(page);
}

/// A session to which all next-hop actions look the same.
struct AnyNextHop;

impl crate::update::ExactExportSnapshot for AnyNextHop {
    fn owner_id(&self) -> u64 {
        0
    }

    fn generation(&self) -> u64 {
        0
    }

    fn unicast_next_hop_actions_equal(
        &self,
        _: &Route,
        _: Option<&NextHopAction>,
        _: Option<&NextHopAction>,
    ) -> bool {
        true
    }

    fn probe_announcement(
        &self,
        _: crate::update::ExactExportCandidate<'_>,
    ) -> Result<crate::update::ExactExportResult, crate::update::ExactExportError> {
        Ok(crate::update::ExactExportResult {
            encoded_len: 64,
            max_len: 65_535,
            generation: 0,
        })
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

impl crate::update::ExactExportEncoder for AnyNextHop {
    fn owner_id(&self) -> u64 {
        0
    }

    fn snapshot(&self) -> Arc<dyn crate::update::ExactExportSnapshot> {
        Arc::new(Self)
    }
}

/// The export policy sends a route with local preference 1000 as one with 100,
/// with another next-hop action.
fn hides_preference(up: &mut RibUpdate, _: &mut Option<u32>) {
    let RibUpdate::PeerUp { export_policy, .. } = up else {
        unreachable!()
    };
    let mut policy = export_policy.as_ref().unwrap().policies[0].policy.clone();
    let mut high = policy.entries[0].clone();
    high.match_local_pref_ge = Some(1_000);
    high.modifications.set_local_pref = Some(100);
    high.modifications.set_next_hop = Some(NextHopAction::Self_);
    policy.entries.insert(0, high);
    *export_policy = Some(rustbgpd_policy::PolicyChain::new(vec![policy]));
}

/// A second change looks like the first one on the wire, so it is not sent.
/// But the first one was only named: the scan must still send the row.
#[tokio::test(start_paused = true)]
async fn a_named_row_whose_next_change_looks_equal_is_still_sent() {
    let page = TEST_PAGE_ROWS.replace(16);
    let mut t = filled(0, hides_preference, |_, _| {});
    t.m.peer_export_encoders
        .insert(t.client.peer, Arc::new(AnyNextHop));
    t.released[7] = with_pref(t.released[7].clone(), 100);
    t.change_named(SOURCE, vec![t.released[7].clone()]);
    let equal = with_pref(t.released[7].clone(), 1_000);
    t.change_direct(update(SOURCE, vec![equal]), 0);
    t.rows.extend(t.released);
    finish(t.m, t.tx, std::slice::from_mut(&mut t.client), V4, &t.rows).await;
    assert_eq!((t.client.released, t.client.repeats), (HELD + 1, 0));
    TEST_PAGE_ROWS.set(page);
}

/// A row changes before each of the client's turns and goes out beside the
/// pages, so the writer has one slot left each time. The turn that finds only
/// that current row sends End-of-RIB with this slot.
#[tokio::test(start_paused = true)]
async fn a_client_with_two_slots_ends_while_a_row_keeps_changing() {
    let page = TEST_PAGE_ROWS.replace(16);
    let mut t = filled(0, plain, |_, _| {});
    let writer = t.m.outbound_peers[&t.client.peer].clone();
    let taken = writer.try_reserve_many(writer.capacity() - 2).unwrap();
    for pref in 0..200 {
        t.rows[7] = with_pref(t.rows[7].clone(), pref % 2);
        t.m.handle_update(update(V6_WAITER, vec![t.rows[7].clone()]));
        drain_route_chunks(&mut t.m);
        if !t.m.is_initial_member_replay(t.client.peer) {
            break;
        }
        assert_eq!(writer.capacity(), 1);
        t.m.wake_initial_member_replay();
        assert!(t.m.service_initial_member_replay());
        t.client.read(V4);
    }
    assert!(!t.m.is_initial_member_replay(t.client.peer));
    t.rows.extend(t.released);
    drop(taken);
    finish(t.m, t.tx, std::slice::from_mut(&mut t.client), V4, &t.rows).await;
    TEST_PAGE_ROWS.set(page);
}

/// A reload built in pages moves the client before and during the rescan. The
/// released rows went out under the old policy, so the client gets them again:
/// in pages, or in one resync when the release sent more than a page of them.
#[tokio::test(start_paused = true)]
async fn a_paged_reload_repeats_the_released_rows() {
    let page = TEST_PAGE_ROWS.replace(16);
    for (turns, rows) in [(0, 16), (3, 16), (0, 32), (3, 32)] {
        TEST_PAGE_ROWS.set(16);
        let mut t = filled(turns, plain, |_, _| {});
        assert_eq!(t.client.released, HELD, "{turns} {rows}");
        TEST_PAGE_ROWS.set(rows);
        t.client.tag = 0xfde8_0100;
        let policy = community_chain(t.client.tag);
        t.m.first_group_build_min_routes = 1;
        let (reply, mut response) = oneshot::channel();
        let peers = [peer_v4(Ipv4Addr::new(192, 0, 2, 5)), t.client.peer];
        t.m.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements: batch_replacements(&peers, &policy),
            reply,
        });
        assert!(t.m.first_group_build.is_some(), "{turns} {rows}");
        while t.m.first_group_build.is_some() {
            t.m.advance_first_group_build();
        }
        let pending = response.try_recv().unwrap().unwrap();
        assert_eq!(pending, [t.client.peer], "{turns} {rows}");
        finish_paced_replacements(&mut t.m, pending, &policy);
        assert!(
            t.m.is_initial_member_replay(t.client.peer),
            "{turns} {rows}"
        );
        t.rows.extend(t.released);
        finish(t.m, t.tx, std::slice::from_mut(&mut t.client), V4, &t.rows).await;
        assert_eq!(t.client.released, 2 * HELD, "{turns} {rows}");
    }
    TEST_PAGE_ROWS.set(page);
}

/// The client has the best route itself and gets the second one. A change of
/// the second one alone changes only this client's row.
#[tokio::test(start_paused = true)]
async fn a_changed_second_best_route_reaches_its_client() {
    let page = TEST_PAGE_ROWS.replace(16);
    for turns in [0, 3] {
        let mut t = filled(turns, per_client_best, |m, client| {
            let mut own = with_pref(v4_rows(6)[5].clone(), 900);
            set_peer(&mut own, client.peer);
            m.handle_update(update(Ipv4Addr::new(192, 0, 2, 10), vec![own]));
            drain_route_chunks(m);
        });
        t.client.tag = 0;
        assert_eq!(t.client.released, HELD, "{turns}");
        t.released[5] = with_pref(t.released[5].clone(), 7);
        t.m.handle_update(update(SOURCE, vec![t.released[5].clone()]));
        drain_route_chunks(&mut t.m);
        t.rows.extend(t.released);
        finish(t.m, t.tx, std::slice::from_mut(&mut t.client), V4, &t.rows).await;
    }
    TEST_PAGE_ROWS.set(page);
}

/// The group's row stays the same, but this client must now see a longer path.
#[tokio::test(start_paused = true)]
async fn a_changed_control_community_reaches_its_client() {
    let page = TEST_PAGE_ROWS.replace(16);
    let path = |asns: Vec<u32>| {
        PathAttribute::AsPath(AsPath {
            segments: vec![rustbgpd_wire::AsPathSegment::AsSequence(asns)],
        })
    };
    let origin = PathAttribute::Origin(Origin::Igp);
    for turns in [0, 3] {
        let mut t = filled(turns, strips_control, |m, _| {
            let mut row = v4_rows(6)[5].clone();
            row.attributes = AttrSet::new(vec![origin.clone(), path(vec![65_001])]);
            m.handle_update(update(SOURCE, vec![row]));
            drain_route_chunks(m);
        });
        assert_eq!(t.client.released, HELD, "{turns}");
        let row = &mut t.released[5];
        row.attributes = AttrSet::new(vec![
            origin.clone(),
            path(vec![65_001]),
            PathAttribute::LargeCommunities(vec![PREPEND]),
        ]);
        t.m.handle_update(update(SOURCE, vec![row.clone()]));
        drain_route_chunks(&mut t.m);
        row.attributes = AttrSet::new(vec![origin.clone(), path(vec![65_001, 65_001])]);
        t.rows.extend(t.released);
        finish(t.m, t.tx, std::slice::from_mut(&mut t.client), V4, &t.rows).await;
    }
    TEST_PAGE_ROWS.set(page);
}

/// Another session of a waiting neighbor stops a release that has sent its
/// rows. A change made in that second hold goes out with the second release.
#[tokio::test(start_paused = true)]
async fn a_second_release_sends_what_changed_since_the_first() {
    let page = TEST_PAGE_ROWS.replace(16);
    let failback = |m: &mut RibManager, session: u64, change: Option<&Route>| {
        for message in receive_only_waiter(peer_v4(CLIENT), session, &[V4]) {
            m.handle_update(message);
        }
        if let Some(row) = change {
            assert!(m.selection_deferred(V4));
            m.handle_update(update(SOURCE, vec![row.clone()]));
            drain_route_chunks(m);
        }
        m.handle_update(RibUpdate::PeerDown {
            peer: peer_v4(CLIENT),
            session_id: session,
        });
        drain_unicast_release(m);
    };
    for turns in [0, 3] {
        let (tx, rx) = mpsc::channel(8);
        let (mut m, mut rows, mut released, _, _observer) = setup(rx, V4, false);
        let mut client = Client::join(&mut m, 0, 1, 256);
        while client.rows.is_empty() {
            assert!(m.service_initial_member_replay());
            client.read(V4);
        }
        failback(&mut m, 2, None);
        serve(&mut m, &mut client, turns);
        assert_eq!(client.released, HELD, "{turns}");
        released[5].attributes = AttrSet::new(vec![PathAttribute::Origin(Origin::Incomplete)]);
        failback(&mut m, 3, Some(&released[5]));
        assert!(m.is_initial_member_replay(client.peer), "{turns}");
        let (afi, safi) = V4;
        for end in [false, true] {
            let (peer, session_id) = (peer_v4(CLIENT), 1);
            m.handle_update(if end {
                RibUpdate::EndRouteRefresh {
                    peer,
                    session_id,
                    afi,
                    safi,
                }
            } else {
                RibUpdate::BeginRouteRefresh {
                    peer,
                    session_id,
                    afi,
                    safi,
                }
            });
        }
        drain_unicast_release(&mut m);
        rows.extend(released);
        finish(m, tx, std::slice::from_mut(&mut client), V4, &rows).await;
    }
    TEST_PAGE_ROWS.set(page);
}

/// A blackhole passes the hold, so the client has a row of the held family
/// before the release. Its replacement waits behind the pages at the release.
/// The blackhole comes while the pages run, or it is there at the join.
#[tokio::test(start_paused = true)]
async fn a_row_from_before_the_release_is_not_taken_for_a_fresh_one() {
    let page = TEST_PAGE_ROWS.replace(16);
    let blackhole = |origin| {
        let mut row = make_indexed_route(77, SOURCE);
        set_peer(&mut row, PeerId::LOCAL);
        row.origin_type = crate::route::RouteOrigin::Local;
        row.attributes = AttrSet::new(vec![
            PathAttribute::Origin(origin),
            PathAttribute::Communities(vec![rustbgpd_wire::COMMUNITY_BLACKHOLE]),
        ]);
        row
    };
    let inject = |m: &mut RibManager, route| {
        let reply = oneshot::channel().0;
        m.handle_update(RibUpdate::InjectRoute { route, reply });
    };
    for joined in [true, false] {
        let mut t = filled_beside(
            joined.then(|| blackhole(Origin::Igp)),
            0,
            |up, control| {
                per_client_best(up, control);
                let RibUpdate::PeerUp {
                    per_client_best, ..
                } = up
                else {
                    unreachable!()
                };
                *per_client_best = false;
            },
            |m, client| {
                if !joined {
                    inject(m, blackhole(Origin::Igp));
                }
                while client.released == 0 {
                    assert!(m.service_initial_member_replay());
                    client.read(V4);
                }
                assert!(client.rows.len() < LIVE);
                inject(m, blackhole(Origin::Incomplete));
            },
        );
        t.client.tag = 0;
        t.rows.extend(t.released);
        t.rows.push(blackhole(Origin::Incomplete));
        finish(t.m, t.tx, std::slice::from_mut(&mut t.client), V4, &t.rows).await;
    }
    TEST_PAGE_ROWS.set(page);
}

/// The two best routes ask to be withheld, so a route-server client gets the
/// third. A change of the third alone reaches it.
#[tokio::test(start_paused = true)]
async fn a_changed_fallback_route_reaches_its_client() {
    let page = TEST_PAGE_ROWS.replace(16);
    let row = |source, pref, withheld: bool| {
        let mut row = with_pref(v4_rows(6)[5].clone(), pref);
        set_peer(&mut row, peer_v4(source));
        if withheld {
            let mut attributes = row.attributes.to_vec();
            attributes.push(PathAttribute::LargeCommunities(vec![
                rustbgpd_wire::LargeCommunity {
                    local_data1: 0,
                    ..PREPEND
                },
            ]));
            row.attributes = AttrSet::new(attributes);
        }
        row
    };
    let shape = |up: &mut RibUpdate, control: &mut Option<u32>| {
        per_client_best(up, control);
        *control = Some(PREPEND.global_admin);
    };
    for turns in [0, 3] {
        let mut t = filled(turns, shape, |m, _| {
            for (source, pref, withheld) in [
                (SOURCE, 900, true),
                (V6_WAITER, 800, true),
                (CLIENT, 700, false),
            ] {
                m.handle_update(update(source, vec![row(source, pref, withheld)]));
                drain_route_chunks(m);
            }
        });
        t.client.tag = 0;
        assert_eq!(t.client.released, HELD, "{turns}");
        t.released[5] = row(CLIENT, 600, false);
        t.m.handle_update(update(CLIENT, vec![t.released[5].clone()]));
        drain_route_chunks(&mut t.m);
        t.rows.extend(t.released);
        finish(t.m, t.tx, std::slice::from_mut(&mut t.client), V4, &t.rows).await;
    }
    TEST_PAGE_ROWS.set(page);
}
