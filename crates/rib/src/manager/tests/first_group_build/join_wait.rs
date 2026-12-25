//! A client waiting to join a published group while queued input never pauses.
use std::cell::{Cell, RefCell};
use std::future::{Future, poll_fn};

use super::*;
use crate::loc_rib::REGISTRATION_PAGE_SIZE;
use crate::manager::first_group_build::BEHIND_TURNS_BEFORE_SEAL;
use crate::manager::tests::update_groups::community_chain;

const BOUND: usize = BEHIND_TURNS_BEFORE_SEAL as usize;
const INCUMBENT: fn() -> PeerId = || receiver(200);

type Received = mpsc::Receiver<OutboundRouteUpdate>;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct ProbeAt {
    poll: usize,
    turn: usize,
    sent: usize,
    feeding: bool,
}

#[derive(Debug, Default)]
struct Probe {
    turns: usize,
    marker: Option<ProbeAt>,
    vpn: Vec<usize>,
    registered: Vec<Option<ProbeAt>>,
    first: Vec<Option<ProbeAt>>,
    end: Vec<Option<ProbeAt>>,
}

thread_local! {
    static PROBE_POLL: Cell<usize> = const { Cell::new(0) };
    static PROBE_TURN: Cell<usize> = const { Cell::new(0) };
    static PROBE_SENT: Cell<usize> = const { Cell::new(0) };
    static PROBE_FEEDING: Cell<bool> = const { Cell::new(false) };
    static PROBE_PEERS: RefCell<Vec<PeerId>> = const { RefCell::new(Vec::new()) };
    static PROBE_REGISTERED: RefCell<Vec<Option<ProbeAt>>> = const { RefCell::new(Vec::new()) };
    static PROBE_MARKER: RefCell<Option<Prefix>> = const { RefCell::new(None) };
    static PROBE_MARKER_AT: RefCell<Option<ProbeAt>> = const { RefCell::new(None) };
}

fn probe_marker(prefix: Option<Prefix>) {
    PROBE_MARKER.with(|marker| *marker.borrow_mut() = prefix);
}

fn probe_turn(manager: &RibManager) {
    let turn = PROBE_TURN.with(|cell| {
        let turn = cell.get() + 1;
        cell.set(turn);
        turn
    });
    let at = ProbeAt {
        poll: PROBE_POLL.with(Cell::get),
        turn,
        sent: PROBE_SENT.with(Cell::get),
        feeding: PROBE_FEEDING.with(Cell::get),
    };
    if let Some(marker) = PROBE_MARKER.with(|marker| *marker.borrow())
        && manager.loc_rib.get(&marker).is_some()
        && PROBE_MARKER_AT.with(|seen| seen.borrow().is_none())
    {
        PROBE_MARKER_AT.with(|seen| *seen.borrow_mut() = Some(at));
    }
    PROBE_PEERS.with(|peers| {
        let peers = peers.borrow();
        PROBE_REGISTERED.with(|registered| {
            let mut registered = registered.borrow_mut();
            for (index, &peer) in peers.iter().enumerate() {
                if registered[index].is_none() && manager.outbound_peers.contains_key(&peer) {
                    registered[index] = Some(at);
                }
            }
        });
    });
}

fn peer_up(peer: PeerId, session: u64, per_client: bool) -> (RibUpdate, Received) {
    let (out, rx) = mpsc::channel(256);
    let mut up = test_peer_up(peer, session, out);
    let RibUpdate::PeerUp {
        is_ebgp,
        route_reflector_client,
        per_client_best,
        ..
    } = &mut up
    else {
        unreachable!()
    };
    *is_ebgp = per_client;
    *route_reflector_client = !per_client;
    *per_client_best = per_client;
    (up, rx)
}

/// One published group of `pages` pages with a live member. A later client
/// of the group waits while input is queued, and can take its table in pages.
fn published(pages: u16, per_client: bool) -> (RibManager, mpsc::Sender<RibUpdate>, Received) {
    published_with_role(pages, per_client, None)
}

fn published_with_role(
    pages: u16,
    per_client: bool,
    role: Option<rustbgpd_wire::BgpRole>,
) -> (RibManager, mpsc::Sender<RibUpdate>, Received) {
    let (mut manager, tx, _) = fixture(0);
    let rows = pages * u16::try_from(REGISTRATION_PAGE_SIZE).unwrap();
    let routes = (0..rows)
        .map(|index| route(prefixes(index)[0], SOURCE, 100))
        .collect();
    manager.handle_update(test_routes_received(peer_v4(SOURCE), routes));
    drain_route_chunks(&mut manager);
    if let Some(role) = role {
        manager.handle_update(RibUpdate::SetPeerExportContext {
            peer: INCUMBENT(),
            session_id: 1,
            local_role: Some(role),
        });
    }
    let (up, incumbent) = peer_up(INCUMBENT(), 1, per_client);
    manager.handle_update(up);
    while manager.first_group_build.is_some() || !manager.pending_initial_registrations.is_empty() {
        manager.advance_pending_initial_registration();
    }
    assert!(manager.grouped_member_of(INCUMBENT()).is_some());
    manager.initial_member_replays.min_routes = Some(1);
    manager.initial_dump_defer_min_routes = 0;
    (manager, tx, incumbent)
}

/// The `index`-th message of a feed that replaces one route at a time.
fn feed(index: usize) -> RibUpdate {
    let slot = u16::try_from(index % 512).unwrap();
    let pref = 200 + u32::try_from(index / 512).unwrap();
    test_routes_received(peer_v4(OTHER), vec![route(prefixes(slot)[0], OTHER, pref)])
}

/// The `index`-th message of a feed that replaces one `FlowSpec` rule at a
/// time. The actor never applies two of these as one distribution pass, so a
/// route batch opens and closes on alternate turns.
fn flowspec_feed(index: usize) -> RibUpdate {
    let mut rule = make_flowspec_route(OTHER);
    let pref = 200 + u32::try_from(index).unwrap();
    AttrSet::edit(&mut rule.attributes, |attrs| {
        attrs.push(PathAttribute::LocalPref(pref));
    });
    let mut update = test_routes_received(peer_v4(OTHER), vec![]);
    let RibUpdate::RoutesReceived {
        flowspec_announced, ..
    } = &mut update
    else {
        unreachable!()
    };
    flowspec_announced.push(rule);
    update
}

/// Single routes and `FlowSpec` rules in turn. No two messages share a pass.
fn mixed_feed(index: usize) -> RibUpdate {
    [feed, flowspec_feed][index % 2](index / 2)
}

#[derive(Debug, Default)]
struct Fed {
    /// Feed messages sent when the first table page was worked on.
    started: Option<usize>,
    /// The same at each client's first routes and its End-of-RIB.
    first: Vec<Option<usize>>,
    end: Vec<Option<usize>>,
    /// The most table rows one actor poll visited.
    peak: usize,
}

/// Run the actor with its input channel refilled before every poll until the
/// clients that `awaited` counts have their tables or `messages` were sent.
async fn feed_joiners(
    message: fn(usize) -> RibUpdate,
    pages: u16,
    per_client: bool,
    clients: Vec<Vec<RibUpdate>>,
    receivers: &mut [Received],
    awaited: usize,
    messages: usize,
) -> Fed {
    let (manager, tx, mut incumbent) = published(pages, per_client);
    for update in clients.into_iter().flatten() {
        tx.try_send(update).unwrap();
    }
    let visits = || {
        crate::manager::slice_timing::group_work()
            .get("initial_member_replay_visits")
            .copied()
            .unwrap_or(0)
    };
    let mut fed = Fed {
        first: vec![None; receivers.len()],
        end: vec![None; receivers.len()],
        ..Fed::default()
    };
    let mut tx = Some(tx);
    let mut sent = 0;
    let mut actor = Box::pin(manager.run_actor());
    poll_fn(|cx| {
        while let Some(input) = &tx {
            if sent == messages || fed.end.iter().flatten().count() == awaited {
                tx = None;
            } else if input.try_send(message(sent)).is_ok() {
                sent += 1;
            } else {
                break;
            }
        }
        let feeding = tx.is_some();
        let before = visits();
        let result = actor.as_mut().poll(cx);
        let visited = visits() - before;
        fed.peak = fed.peak.max(visited);
        if feeding && visited > 0 {
            fed.started.get_or_insert(sent);
        }
        while incumbent.try_recv().is_ok() {}
        for (n, rx) in receivers.iter_mut().enumerate() {
            while let Ok(update) = rx.try_recv() {
                if feeding && !update.announce.is_empty() {
                    fed.first[n].get_or_insert(sent);
                }
                if feeding && !update.end_of_rib.is_empty() {
                    fed.end[n].get_or_insert(sent);
                }
            }
        }
        cx.waker().wake_by_ref();
        result
    })
    .await;
    fed
}

async fn probe_joiners(
    (manager, tx, mut incumbent): (RibManager, mpsc::Sender<RibUpdate>, Received),
    message: fn(usize) -> RibUpdate,
    clients: Vec<Vec<RibUpdate>>,
    peers: &[PeerId],
    receivers: &mut [Received],
    awaited: usize,
    messages: usize,
) -> Probe {
    let mut manager = manager;
    manager.actor_turn_check = Some(probe_turn);
    for update in clients.into_iter().flatten() {
        tx.try_send(update).unwrap();
    }
    PROBE_POLL.set(0);
    PROBE_TURN.set(0);
    PROBE_SENT.set(0);
    PROBE_FEEDING.set(false);
    PROBE_PEERS.with(|state| *state.borrow_mut() = peers.to_vec());
    PROBE_REGISTERED.with(|state| *state.borrow_mut() = vec![None; receivers.len()]);
    PROBE_MARKER_AT.with(|seen| *seen.borrow_mut() = None);
    let mut first = vec![None; receivers.len()];
    let mut end = vec![None; receivers.len()];
    let mut vpn = vec![0; receivers.len()];
    let mut tx = Some(tx);
    let mut sent = 0;
    let mut polls = 0;
    let mut actor = Box::pin(manager.run_actor());
    poll_fn(|cx| {
        polls += 1;
        PROBE_POLL.set(polls);
        let done = end.iter().flatten().count() == awaited;
        if let Some(input) = &tx {
            while sent < messages && !done {
                if input.try_send(message(sent)).is_ok() {
                    sent += 1;
                } else {
                    break;
                }
            }
            if sent == messages || done {
                tx = None;
            }
        }
        let feeding = tx.is_some() && sent < messages && !done;
        PROBE_SENT.set(sent);
        PROBE_FEEDING.set(feeding);
        let result = actor.as_mut().poll(cx);
        PROBE_FEEDING.set(false);
        let at = ProbeAt {
            poll: polls,
            turn: PROBE_TURN.with(Cell::get),
            sent,
            feeding,
        };
        while incumbent.try_recv().is_ok() {}
        for (index, rx) in receivers.iter_mut().enumerate() {
            while let Ok(update) = rx.try_recv() {
                vpn[index] += update.vpn_announce.len();
                if first[index].is_none() && !update.announce.is_empty() {
                    first[index] = Some(at);
                }
                if end[index].is_none() && !update.end_of_rib.is_empty() {
                    end[index] = Some(at);
                }
            }
        }
        if feeding {
            cx.waker().wake_by_ref();
        }
        result.map(|_| ())
    })
    .await;
    Probe {
        turns: PROBE_TURN.with(Cell::get),
        marker: PROBE_MARKER_AT.with(|seen| *seen.borrow()),
        vpn,
        registered: PROBE_REGISTERED.with(|state| state.borrow().clone()),
        first,
        end,
    }
}

const MARKER_PREFIX: u16 = 6_000;
const MARKER_AT: usize = 300;

// Input from another peer, at the same steady rate, carries this unique route.
fn marker_feed(index: usize) -> RibUpdate {
    if index == MARKER_AT {
        test_routes_received(
            peer_v4(OTHER),
            vec![route(prefixes(MARKER_PREFIX)[0], OTHER, 100)],
        )
    } else {
        feed(index)
    }
}

const V4: (Afi, Safi) = (Afi::Ipv4, Safi::Unicast);

fn add_path_peer_up(peer: PeerId, limit: u32) -> (RibUpdate, Received) {
    let (out, rx) = mpsc::channel(256);
    let mut up = test_peer_up(peer, 1, out);
    let RibUpdate::PeerUp {
        add_path_send_families,
        ..
    } = &mut up
    else {
        unreachable!()
    };
    *add_path_send_families = add_path_limits([V4], limit);
    (up, rx)
}

fn add_path_vpn_joiner_case(
    vpn_routes: u8,
) -> (
    RibManager,
    mpsc::Sender<RibUpdate>,
    Received,
    Vec<Vec<RibUpdate>>,
    Received,
) {
    let (mut manager, tx, incumbent) = published(4, false);
    let announced = (1..=vpn_routes)
        .map(|index| make_vpn_rib_route(SOURCE, index, 100, 120))
        .collect();
    manager.handle_update(RibUpdate::VpnRoutesReceived {
        peer: peer_v4(SOURCE),
        session_id: 0,
        announced,
        withdrawn: vec![],
    });
    drain_route_chunks(&mut manager);
    assert_eq!(manager.loc_rib.vpn_len(), usize::from(vpn_routes));
    let (mut up, rx) = add_path_peer_up(receiver(1), 2);
    let RibUpdate::PeerUp {
        sendable_families, ..
    } = &mut up
    else {
        unreachable!()
    };
    sendable_families.push((Afi::Ipv4, Safi::MplsVpn));
    (manager, tx, incumbent, vec![vec![up]], rx)
}

fn add_path_joiner_case() -> (
    RibManager,
    mpsc::Sender<RibUpdate>,
    Received,
    Vec<Vec<RibUpdate>>,
    Received,
) {
    let (manager, tx, incumbent) = published(4, false);
    let (up, rx) = add_path_peer_up(receiver(1), 2);
    (manager, tx, incumbent, vec![vec![up]], rx)
}

fn during_feed(at: Option<ProbeAt>) -> bool {
    at.is_some_and(|at| at.feeding)
}

// The input changes prefixes the joining client itself announced.
fn own_feed(index: usize) -> RibUpdate {
    let slot = u16::try_from(index % 512).unwrap();
    let pref = 200 + u32::try_from((index / 512) % 200).unwrap();
    super::super::lifecycle::test_session_routes_received(
        receiver(1),
        1,
        vec![route(prefixes(slot)[0], MEMBER(1), pref)],
    )
}

#[tokio::test]
async fn an_add_path_client_joins_in_pages_while_input_never_pauses() {
    let (manager, tx, incumbent) = published(4, false);
    let (up, rx) = peer_up(receiver(1), 1, false);
    let mut group_rx = [rx];
    let group = Box::pin(probe_joiners(
        (manager, tx, incumbent),
        feed,
        vec![vec![up]],
        &[receiver(1)],
        &mut group_rx,
        1,
        20_000,
    ))
    .await;
    let (manager, tx, incumbent, clients, rx) = add_path_joiner_case();
    let mut add_path_rx = [rx];
    let add_path = Box::pin(probe_joiners(
        (manager, tx, incumbent),
        feed,
        clients,
        &[receiver(1)],
        &mut add_path_rx,
        1,
        20_000,
    ))
    .await;
    eprintln!("group={group:?} add_path={add_path:?}");
    assert!(during_feed(group.registered[0]), "{group:?}");
    assert!(during_feed(group.first[0]), "{group:?}");
    assert!(during_feed(group.end[0]), "{group:?}");
    assert!(during_feed(add_path.registered[0]), "{add_path:?}");
    assert!(during_feed(add_path.first[0]), "{add_path:?}");
    assert!(during_feed(add_path.end[0]), "{add_path:?}");
    let group_turn = group.registered[0].unwrap().turn;
    let add_path_turn = add_path.registered[0].unwrap().turn;
    assert!(
        add_path_turn <= group_turn,
        "Add-Path registered on turn {add_path_turn}, group on turn {group_turn}: {add_path:?}"
    );
}

// A registration turn also sends every other negotiated family whole. A
// filled VPN table makes that turn too long to take ahead of queued input.
#[tokio::test]
async fn an_add_path_client_with_a_filled_vpn_table_waits_for_a_pause() {
    const VPN_ROUTES: u8 = 64;
    let (manager, tx, incumbent, clients, rx) = add_path_vpn_joiner_case(VPN_ROUTES);
    let mut receivers = [rx];
    let probe = Box::pin(probe_joiners(
        (manager, tx, incumbent),
        feed,
        clients,
        &[receiver(1)],
        &mut receivers,
        1,
        5_000,
    ))
    .await;
    eprintln!("vpn_join={probe:?}");
    assert!(!during_feed(probe.registered[0]), "{probe:?}");
    assert!(!during_feed(probe.first[0]), "{probe:?}");
    assert!(!during_feed(probe.end[0]), "{probe:?}");
    assert!(probe.turns > BOUND * 10, "{probe:?}");
    assert_eq!(probe.vpn[0], usize::from(VPN_ROUTES), "{probe:?}");
}

// A BGP Role, ORR or per-client best does not turn off the private Add-Path
// table's pages: those are attributes or per-member selection the page path
// already applies.
#[tokio::test]
async fn add_path_clients_with_role_orr_or_per_client_best_page_in_steady_input() {
    use rustbgpd_wire::BgpRole;
    use std::net::IpAddr;

    for kind in ["role", "orr", "per_client_best"] {
        let (mut manager, tx, incumbent) = published(4, false);
        // One page a turn, however fast the build is.
        manager.flush_poll_budget = std::time::Duration::ZERO;
        let peer = receiver(1);
        let (mut up, rx) = add_path_peer_up(peer, 2);
        let mut client = Vec::new();
        if kind == "role" {
            client.push(RibUpdate::SetPeerExportContext {
                peer,
                session_id: 1,
                local_role: Some(BgpRole::Customer),
            });
        }
        let RibUpdate::PeerUp {
            is_ebgp,
            route_reflector_client,
            orr_vantage,
            per_client_best,
            ..
        } = &mut up
        else {
            unreachable!()
        };
        if kind == "orr" {
            *is_ebgp = false;
            *route_reflector_client = true;
            *orr_vantage = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
        } else if kind == "per_client_best" {
            *per_client_best = true;
        }
        client.push(up);
        let mut receivers = [rx];
        let probe = Box::pin(probe_joiners(
            (manager, tx, incumbent),
            feed,
            vec![client],
            &[peer],
            &mut receivers,
            1,
            20_000,
        ))
        .await;
        eprintln!("add_path_{kind}={probe:?}");
        assert!(during_feed(probe.registered[0]), "{kind}: {probe:?}");
        assert!(during_feed(probe.first[0]), "{kind}: {probe:?}");
        assert!(during_feed(probe.end[0]), "{kind}: {probe:?}");
        let first = probe.first[0].unwrap();
        let end = probe.end[0].unwrap();
        assert!(
            first.turn < end.turn,
            "{kind}: first route and End-of-RIB in one turn: {probe:?}"
        );
    }
}

#[tokio::test]
async fn an_add_path_client_gets_its_table_while_its_own_prefixes_change() {
    let (manager, tx, incumbent, clients, rx) = add_path_joiner_case();
    let mut receivers = [rx];
    let probe = Box::pin(probe_joiners(
        (manager, tx, incumbent),
        own_feed,
        clients,
        &[receiver(1)],
        &mut receivers,
        1,
        20_000,
    ))
    .await;
    eprintln!("own_feed={probe:?}");
    assert!(during_feed(probe.registered[0]), "{probe:?}");
    assert!(during_feed(probe.first[0]), "{probe:?}");
    assert!(during_feed(probe.end[0]), "{probe:?}");
}

#[tokio::test]
async fn other_peer_input_gets_turns_while_an_add_path_client_joins() {
    let marker = prefixes(MARKER_PREFIX)[0];
    probe_marker(Some(marker));
    let (manager, tx, incumbent, clients, rx) = add_path_joiner_case();
    let mut receivers = [rx];
    let probe = Box::pin(probe_joiners(
        (manager, tx, incumbent),
        marker_feed,
        clients,
        &[receiver(1)],
        &mut receivers,
        1,
        20_000,
    ))
    .await;
    probe_marker(None);
    eprintln!("other_input={probe:?}");
    let registered = probe.registered[0].expect("Add-Path client registered");
    let end = probe.end[0].expect("Add-Path table finished");
    let marker = probe.marker.expect("other peer's route processed");
    assert!(marker.feeding, "{probe:?}");
    assert!(
        marker.turn >= registered.turn && marker.turn <= end.turn,
        "route processed outside the join: {probe:?}"
    );
    assert!(
        marker.turn - registered.turn <= BOUND,
        "route took {} turns after registration: {probe:?}",
        marker.turn - registered.turn
    );
}

#[tokio::test]
async fn two_add_path_clients_join_in_pages_while_input_never_pauses() {
    let (manager, tx, incumbent) = published(4, false);
    let (up1, rx1) = add_path_peer_up(receiver(1), 2);
    let (up2, rx2) = add_path_peer_up(receiver(2), 2);
    let mut receivers = [rx1, rx2];
    let probe = Box::pin(probe_joiners(
        (manager, tx, incumbent),
        feed,
        vec![vec![up1], vec![up2]],
        &[receiver(1), receiver(2)],
        &mut receivers,
        2,
        20_000,
    ))
    .await;
    eprintln!("two_add_path={probe:?}");
    for index in 0..2 {
        assert!(during_feed(probe.registered[index]), "{probe:?}");
        assert!(during_feed(probe.first[index]), "{probe:?}");
        assert!(during_feed(probe.end[index]), "{probe:?}");
    }
}

#[derive(Clone, Copy, Debug)]
enum JoinRefusal {
    Eligible,
    BelowThreshold,
    OutboundLimit,
    OrfPending,
    RestartSelection,
}

fn pending_join(kind: JoinRefusal) -> (RibManager, mpsc::Sender<RibUpdate>, PeerId, Received) {
    use crate::SelectionDeferralConfig;
    use crate::SelectionDeferralWaiterConfig;
    use crate::manager::tests::outbound_prefix_limits::{apply, limit_config, prepare};

    let (mut manager, tx, _incumbent) = published(4, false);
    let peer = receiver(1);
    let (mut up, rx) = add_path_peer_up(peer, 2);
    match kind {
        JoinRefusal::Eligible | JoinRefusal::BelowThreshold => {}
        JoinRefusal::OutboundLimit => {
            prepare(
                &mut manager,
                1,
                limit_config(&[(peer, Some(100_000), None)], &[]),
            )
            .expect("joiner has no registered admissions yet");
            apply(&mut manager, 1, true).expect("limit applies");
        }
        JoinRefusal::OrfPending => {
            let RibUpdate::PeerUp {
                negotiated_orf_recv,
                ..
            } = &mut up
            else {
                unreachable!()
            };
            negotiated_orf_recv.push(V4);
        }
        JoinRefusal::RestartSelection => {
            manager = manager.with_selection_deferral(SelectionDeferralConfig {
                timeout: Duration::from_secs(30),
                waiters: vec![SelectionDeferralWaiterConfig {
                    peer: receiver(9).into(),
                    families: vec![V4],
                }],
            });
        }
    }
    if matches!(kind, JoinRefusal::BelowThreshold) {
        manager.initial_member_replays.min_routes = None;
    }
    tx.try_send(feed(0)).unwrap();
    manager.handle_update(up);
    assert!(manager.pending_initial_registrations.contains(&peer));
    (manager, tx, peer, rx)
}

#[test]
fn pending_and_registered_first_table_answers_agree_for_each_refusal() {
    for (kind, expected) in [
        (JoinRefusal::Eligible, true),
        (JoinRefusal::BelowThreshold, false),
        (JoinRefusal::OutboundLimit, false),
        (JoinRefusal::OrfPending, false),
        (JoinRefusal::RestartSelection, false),
    ] {
        let (mut manager, _tx, peer, _rx) = pending_join(kind);
        if matches!(kind, JoinRefusal::BelowThreshold) {
            assert_eq!(
                manager.initial_member_replay_min_routes(),
                crate::manager::INITIAL_DUMP_DEFER_MIN_ROUTES
            );
            assert!(manager.loc_rib.len() < 10_000);
        }
        let pending = manager
            .live_sessions
            .get(&peer)
            .and_then(|sessions| sessions.last())
            .expect("waiting registration");
        assert!(
            pending.registration_wait_since.is_some(),
            "{kind:?}: registration was not waiting"
        );
        assert_eq!(
            manager
                .first_table_page_families(peer, Some(pending))
                .is_some(),
            expected,
            "{kind:?}: pending answer"
        );
        assert_eq!(
            manager.joins_in_pages(peer),
            expected,
            "{kind:?}: busy walk"
        );
        manager.complete_outbound_registration(peer);
        assert_eq!(
            manager.loc_rib.first_table_open(peer),
            expected,
            "{kind:?}: scan started"
        );
        assert_eq!(
            manager.first_table_page_families(peer, None).is_some(),
            expected,
            "{kind:?}: registered answer"
        );
    }
}

// A client with an outbound limit or an OTC-blocking role sends its table in
// one turn, so it still waits for steady input to pause.
#[tokio::test]
async fn limit_and_role_clients_wait_for_a_pause_in_steady_input() {
    use rustbgpd_wire::BgpRole;

    for (role, limited) in [
        (None, true),
        (Some(BgpRole::Customer), false),
        (Some(BgpRole::Peer), false),
        (Some(BgpRole::RouteServerClient), false),
    ] {
        let (manager, tx, incumbent) = published_with_role(4, false, role);
        let peer = receiver(1);
        let (up, rx) = peer_up(peer, 1, false);
        let mut client = Vec::new();
        if let Some(role) = role {
            client.push(RibUpdate::SetPeerExportContext {
                peer,
                session_id: 1,
                local_role: Some(role),
            });
        }
        let mut manager = manager;
        if limited {
            use crate::manager::tests::outbound_prefix_limits::{apply, limit_config, prepare};
            prepare(
                &mut manager,
                1,
                limit_config(&[(peer, Some(100_000), None)], &[]),
            )
            .expect("joiner has no registered admissions yet");
            apply(&mut manager, 1, true).expect("limit applies");
        }
        client.push(up);
        let mut receivers = [rx];
        let probe = Box::pin(probe_joiners(
            (manager, tx, incumbent),
            feed,
            vec![client],
            &[peer],
            &mut receivers,
            1,
            5_000,
        ))
        .await;
        eprintln!("role={role:?} limited={limited}: {probe:?}");
        assert!(probe.turns > BOUND * 10, "{probe:?}");
        assert!(!during_feed(probe.registered[0]), "{probe:?}");
        assert!(!during_feed(probe.first[0]), "{probe:?}");
        assert!(!during_feed(probe.end[0]), "{probe:?}");
    }
}

// The client used to wait for a turn that found no input queued. The number
// of messages it waits behind must not depend on the size of its table.
#[tokio::test]
async fn a_paged_join_completes_while_input_never_pauses() {
    let mut started = Vec::new();
    for (pages, per_client) in [(4, false), (16, false), (4, true)] {
        let (up, rx) = peer_up(receiver(1), 1, per_client);
        let fed = Box::pin(feed_joiners(
            feed,
            pages,
            per_client,
            vec![vec![up]],
            &mut [rx],
            1,
            20_000,
        ))
        .await;
        eprintln!("pages={pages} per_client={per_client} {fed:?}");
        assert!(
            fed.end[0].is_some(),
            "no End-of-RIB during the feed: {fed:?}"
        );
        assert!(fed.peak <= REGISTRATION_PAGE_SIZE, "{fed:?}");
        started.push(fed.started.unwrap());
    }
    assert!(started.iter().all(|&at| at == started[0]), "{started:?}");
}

// A client whose BGP Role can block routes gets its table in one turn, so it
// still waits for the queue to drain. It must not hold back one behind it.
#[tokio::test]
async fn a_one_turn_join_waits_for_the_queue_without_blocking_a_paged_one() {
    for feed in [feed, flowspec_feed, mixed_feed] {
        let (role, rx) = peer_up(receiver(1), 1, false);
        let context = RibUpdate::SetPeerExportContext {
            peer: receiver(1),
            session_id: 1,
            local_role: Some(rustbgpd_wire::BgpRole::Customer),
        };
        let (up, paged) = peer_up(receiver(2), 1, false);
        let mut receivers = [rx, paged];
        let fed = Box::pin(feed_joiners(
            feed,
            4,
            false,
            vec![vec![context, role], vec![up]],
            &mut receivers,
            1,
            20_000,
        ))
        .await;
        eprintln!("{fed:?}");
        assert!(fed.end[1].is_some(), "{fed:?}");
        assert_eq!(fed.first[0], None, "{fed:?}");
    }
}

// Fifty clients return at once, each with a route to import. The others must
// hear those routes before the returning clients' tables are sent.
#[tokio::test]
async fn a_reconnect_of_fifty_clients_imports_before_it_joins() {
    const CLIENTS: u8 = 50;
    let (mut manager, _tx, mut incumbent) = published(4, false);
    let (tx, rx) = mpsc::channel(256);
    manager.rx = rx;
    let mut receivers = Vec::new();
    let mut imports = BTreeSet::new();
    for n in 1..=CLIENTS {
        let (up, rx) = peer_up(receiver(n), 1, false);
        receivers.push(rx);
        tx.try_send(up).unwrap();
        let prefix = prefixes(20_000 + u16::from(n))[0];
        imports.insert(prefix);
        tx.try_send(super::super::lifecycle::test_session_routes_received(
            receiver(n),
            1,
            vec![route(prefix, MEMBER(n), 100)],
        ))
        .unwrap();
    }
    // Clients that got any of their table while an import was outstanding.
    let mut early = BTreeSet::new();
    let mut actor = Box::pin(manager.run_actor());
    let mut tx = Some(tx);
    poll_fn(|cx| {
        let result = actor.as_mut().poll(cx);
        while let Ok(update) = incumbent.try_recv() {
            for row in update.announce.iter() {
                imports.remove(&row.prefix);
            }
        }
        for (n, rx) in receivers.iter_mut().enumerate() {
            while rx.try_recv().is_ok() {
                if !imports.is_empty() {
                    early.insert(n);
                }
            }
        }
        if imports.is_empty() {
            tx = None;
        }
        cx.waker().wake_by_ref();
        result
    })
    .await;
    assert!(imports.is_empty());
    // The hundred messages are fewer than two bounds.
    assert!(early.len() <= 1, "{early:?}");
}

/// A waiting client, with `turns` busy turns already counted.
fn waiting(turns: usize) -> (RibManager, mpsc::Sender<RibUpdate>, Received, [Received; 2]) {
    let (mut manager, tx, incumbent) = published(4, false);
    // Queued input makes the actor busy, so the joins are deferred.
    tx.try_send(feed(0)).unwrap();
    let joiners = [1, 2].map(|n| {
        let (up, rx) = peer_up(receiver(n), 1, false);
        manager.handle_update(up);
        rx
    });
    assert_eq!(manager.pending_initial_registrations.len(), 2);
    busy_turns(&mut manager, turns);
    (manager, tx, incumbent, joiners)
}

fn busy_turns(manager: &mut RibManager, turns: usize) {
    for _ in 0..turns {
        manager.advance_busy_first_group(&mut 0);
    }
}

fn joined(manager: &RibManager) -> [bool; 2] {
    [1, 2].map(|n| manager.grouped_member_of(receiver(n)).is_some())
}

#[tokio::test]
async fn one_client_joins_per_64_busy_turns_and_only_between_batches() {
    let (mut manager, _tx, _incumbent, _joiners) = waiting(BOUND - 1);
    assert_eq!(joined(&manager), [false; 2]);
    // An open batch keeps the count and the client waits for its end.
    manager.handle_update(feed(1));
    assert!(!manager.pending_route_batches.is_empty());
    busy_turns(&mut manager, 3);
    assert_eq!(joined(&manager), [false; 2]);
    drain_route_chunks(&mut manager);
    busy_turns(&mut manager, 1);
    assert_eq!(joined(&manager), [true, false], "the oldest goes first");
    busy_turns(&mut manager, BOUND - 1);
    assert_eq!(joined(&manager), [true, false]);
    busy_turns(&mut manager, 1);
    assert_eq!(joined(&manager), [true, true]);
}

// Batches open and close in step with the turns a live replay and the queue
// share. Neither may be left with only the turns inside a batch.
#[tokio::test]
async fn a_counted_client_joins_beside_a_live_replay() {
    for offset in [0, 1] {
        let (mut manager, _tx, _incumbent, mut joiners) = waiting(BOUND);
        assert_eq!(joined(&manager), [true, false]);
        manager.initial_member_replays.registration_behind_turns = BEHIND_TURNS_BEFORE_SEAL;
        let mut turn = |manager: &mut RibManager| {
            if !manager.service_initial_member_replay() {
                busy_turns(manager, 1);
            }
            while joiners.iter_mut().any(|rx| rx.try_recv().is_ok()) {}
        };
        for _ in 0..offset {
            manager.handle_update(flowspec_feed(10));
            turn(&mut manager);
            drain_route_chunks(&mut manager);
        }
        for index in 0..2 {
            manager.handle_update(flowspec_feed(index));
            assert!(!manager.pending_route_batches.is_empty());
            turn(&mut manager);
            drain_route_chunks(&mut manager);
            assert!(manager.pending_route_batches.is_empty());
            turn(&mut manager);
        }
        assert!(manager.is_initial_member_replay(receiver(1)), "still live");
        assert_eq!(joined(&manager), [true, true], "offset={offset}");
    }
}

/// Two live replays of one group, the first of them at the front.
fn two_replays() -> (RibManager, mpsc::Sender<RibUpdate>, Received, [Received; 2]) {
    let (mut manager, tx, incumbent, joiners) = waiting(BOUND);
    busy_turns(&mut manager, BOUND);
    assert_eq!(joined(&manager), [true, true]);
    (manager, tx, incumbent, joiners)
}

// The first client has only End-of-RIB left. The turns between batches must
// not all go to the client that still has its whole table to send.
#[tokio::test]
async fn end_of_rib_does_not_wait_for_another_clients_table() {
    for offset in [0, 1] {
        let (mut manager, _tx, _incumbent, mut joiners) = waiting(BOUND);
        manager.handle_update(flowspec_feed(0));
        for _ in 0..100 {
            manager.service_initial_member_replay();
            while joiners[0].try_recv().is_ok() {}
        }
        drain_route_chunks(&mut manager);
        busy_turns(&mut manager, BOUND);
        assert_eq!(joined(&manager), [true, true]);
        let mut turn = |manager: &mut RibManager| {
            manager.wake_initial_member_replay();
            assert!(manager.service_initial_member_replay());
            while joiners.iter_mut().any(|rx| rx.try_recv().is_ok()) {}
        };
        for index in 0..offset + 2 {
            manager.handle_update(flowspec_feed(index));
            turn(&mut manager);
            drain_route_chunks(&mut manager);
            if index >= offset {
                turn(&mut manager);
            }
        }
        assert!(!manager.is_initial_member_replay(receiver(1)), "{offset}");
        assert!(manager.is_initial_member_replay(receiver(2)), "{offset}");
    }
}

// Every other turn finds changes that are not in the group table yet, so no
// replay can use it. Two clients must share the turns that are left.
#[tokio::test]
async fn two_replays_share_the_turns_between_batches() {
    let (mut manager, _tx, _incumbent, mut joiners) = two_replays();
    let mut rows = [0; 2];
    let mut ended = false;
    for index in 0..100 {
        // Two chunks: the first leaves its one change undistributed.
        let routes = (0..1_025)
            .map(|slot| {
                let pref = if slot == 0 { 200 + index } else { 50 };
                route(prefixes(slot)[0], OTHER, pref)
            })
            .collect();
        manager.handle_update(test_routes_received(peer_v4(OTHER), routes));
        assert!(manager.process_next_route_chunk());
        assert!(manager.unicast_distribution_pending());
        assert!(manager.service_initial_member_replay());
        drain_route_chunks(&mut manager);
        assert!(manager.service_initial_member_replay());
        for (rx, rows) in joiners.iter_mut().zip(&mut rows) {
            while let Ok(update) = rx.try_recv() {
                *rows += update.announce.len();
                ended |= !update.end_of_rib.is_empty();
            }
        }
        if ended {
            break;
        }
    }
    assert!(ended);
    assert!(rows.iter().all(|&rows| rows > 0), "{rows:?}");
}

#[tokio::test]
async fn a_counted_client_that_leaves_passes_its_turn_to_the_next() {
    let (mut manager, _tx, _incumbent, mut joiners) = waiting(BOUND - 1);
    manager.handle_update(RibUpdate::PeerDown {
        peer: receiver(1),
        session_id: 1,
    });
    busy_turns(&mut manager, 1);
    assert_eq!(joined(&manager), [false, true]);
    assert!(joiners[0].try_recv().is_err());
    assert!(manager.pending_initial_registrations.is_empty());
    // With nobody waiting, further turns find nothing to do.
    busy_turns(&mut manager, 2 * BOUND);
    assert_eq!(joined(&manager), [false, true]);
}

#[tokio::test]
async fn a_counted_client_that_flaps_joins_with_its_new_session() {
    let (mut manager, _tx, _incumbent, mut joiners) = waiting(BOUND - 1);
    for peer in [receiver(1), receiver(2)] {
        manager.handle_update(RibUpdate::PeerDown {
            peer,
            session_id: 1,
        });
    }
    let (up, mut renewed) = peer_up(receiver(1), 2, false);
    manager.handle_update(up);
    busy_turns(&mut manager, 1);
    assert_eq!(joined(&manager), [true, false]);
    while manager.initial_member_replays.runnable() {
        manager.service_initial_member_replay();
        while renewed.try_recv().is_ok() {}
    }
    assert!(joiners[0].try_recv().is_err(), "the old session got rows");
}

// The reload gives the client a policy no published group has. It must build
// that table in the founder's turns, not in the turn it was counted for.
#[tokio::test]
async fn a_counted_client_with_a_reloaded_policy_waits_for_its_new_table() {
    const TAG: u32 = 0xfde8_0031;
    let (mut manager, _tx, _incumbent, mut joiners) = waiting(BOUND - 1);
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPolicy {
        expected_registration: None,
        peer: receiver(1),
        export_policy: Some(community_chain(TAG)),
        reply,
    });
    assert!(response.try_recv().is_ok());
    busy_turns(&mut manager, 1);
    assert_eq!(joined(&manager), [false, true], "the next client's turn");
    let mut rows = 0;
    for _ in 0..1_000 {
        if !manager.service_initial_member_replay() {
            busy_turns(&mut manager, 1);
        }
        while let Ok(update) = joiners[0].try_recv() {
            assert!(
                update
                    .announce
                    .iter()
                    .all(|r| r.communities().contains(&TAG))
            );
            rows += update.announce.len();
        }
        while joiners[1].try_recv().is_ok() {}
    }
    assert_eq!(rows, 4 * REGISTRATION_PAGE_SIZE);
}

// A queue that waits for replay slots alone does no work on busy turns. The
// count is kept, so the first slot that frees goes to the client at once.
#[tokio::test]
async fn a_client_waiting_for_a_replay_slot_keeps_its_count() {
    use crate::manager::peer_lifecycle::MAX_JOIN_COHORT;

    let (mut manager, tx, _incumbent) = published(4, false);
    let mut receivers = Vec::new();
    for n in 1..=u8::try_from(MAX_JOIN_COHORT).unwrap() {
        let (up, rx) = peer_up(receiver(n), 1, false);
        manager.handle_update(up);
        receivers.push(rx);
    }
    tx.try_send(feed(0)).unwrap();
    let last = receiver(100);
    let (up, _rx) = peer_up(last, 1, false);
    manager.handle_update(up);
    busy_turns(&mut manager, BOUND);
    assert_eq!(manager.pending_initial_registrations, [last]);
    // A busy walk skips clients, so only the idle one parks the queue.
    assert!(manager.registration_runnable());
    while manager.registration_runnable() {
        manager.advance_pending_initial_registration();
    }
    assert!(manager.grouped_member_of(last).is_none());
    busy_turns(&mut manager, 2 * BOUND);
    assert!(
        !manager.registration_runnable(),
        "a busy turn woke the queue"
    );
    manager.handle_update(RibUpdate::PeerDown {
        peer: receiver(1),
        session_id: 1,
    });
    busy_turns(&mut manager, 1);
    assert!(manager.grouped_member_of(last).is_some());
}

/// Other families' Loc-RIB tables, which the joining client did not
/// negotiate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OtherTable {
    Vpn,
    Labeled,
    BgpLs,
    Evpn,
    Rtc,
    FlowSpec,
}

fn fill_other_table(manager: &mut RibManager, table: OtherTable, rows: u8) {
    let peer = peer_v4(SOURCE);
    let update = match table {
        OtherTable::Vpn => RibUpdate::VpnRoutesReceived {
            peer,
            session_id: 0,
            announced: (1..=rows)
                .map(|n| make_vpn_rib_route(SOURCE, n, 100, 100))
                .collect(),
            withdrawn: vec![],
        },
        OtherTable::Labeled => RibUpdate::LabeledRoutesReceived {
            peer,
            session_id: 0,
            announced: (1..=rows)
                .map(|n| make_labeled_rib_route(SOURCE, n, 100, 100))
                .collect(),
            withdrawn: vec![],
        },
        OtherTable::BgpLs => RibUpdate::BgpLsRoutesReceived {
            peer,
            session_id: 0,
            announced: (1..=rows)
                .map(|n| make_bgpls_route(SOURCE, n, 100))
                .collect(),
            withdrawn: vec![],
        },
        OtherTable::Rtc => RibUpdate::RtcRoutesReceived {
            peer,
            session_id: 0,
            announced: (1..=rows)
                .map(|n| make_rtc_rib_route(SOURCE, u16::from(n), 100))
                .collect(),
            withdrawn: vec![],
        },
        OtherTable::FlowSpec => {
            let mut update = test_routes_received(peer, vec![]);
            let RibUpdate::RoutesReceived {
                flowspec_announced, ..
            } = &mut update
            else {
                unreachable!()
            };
            *flowspec_announced = (1..=rows)
                .map(|n| {
                    let mut rule = make_flowspec_route(SOURCE);
                    rule.rule.components =
                        vec![rustbgpd_wire::FlowSpecComponent::DestinationPrefix(
                            rustbgpd_wire::FlowSpecPrefix::V4(Ipv4Prefix::new(
                                Ipv4Addr::new(10, 0, n, 0),
                                24,
                            )),
                        )];
                    rule
                })
                .collect();
            update
        }
        OtherTable::Evpn => {
            let mut update = test_routes_received(peer, vec![]);
            let RibUpdate::RoutesReceived { evpn_announced, .. } = &mut update else {
                unreachable!()
            };
            *evpn_announced = (1..=rows)
                .map(|n| {
                    super::super::evpn::make_evpn_macip(SOURCE, [2, 0, 0, 0, 0, n], None, false)
                })
                .collect();
            update
        }
    };
    manager.handle_update(update);
    drain_route_chunks(manager);
}

/// The checkpoints of the busy walk that registers one waiting client.
fn busy_registration_work(
    mut manager: RibManager,
    tx: &mpsc::Sender<RibUpdate>,
    up: RibUpdate,
) -> BTreeMap<&'static str, usize> {
    let peer = receiver(1);
    tx.try_send(feed(0)).unwrap();
    manager.handle_update(up);
    assert!(manager.pending_initial_registrations.contains(&peer));
    assert!(manager.joins_in_pages(peer), "the walk takes this client");
    let before = crate::manager::slice_timing::checkpoints();
    manager.walk_pending_registrations(true);
    assert!(manager.outbound_peers.contains_key(&peer), "registered");
    crate::manager::slice_timing::checkpoints()
        .into_iter()
        .map(|(stage, count)| (stage, count - before.get(stage).copied().unwrap_or(0)))
        .filter(|&(_, count)| count > 0)
        .collect()
}

// The busy walk may only take a client whose registration turn does not grow
// with a table. The turn also visits every family of the Loc-RIB, whether or
// not the client negotiated it.
#[tokio::test]
async fn a_busy_add_path_registration_does_not_walk_tables_the_client_lacks() {
    use OtherTable::{BgpLs, Evpn, FlowSpec, Labeled, Rtc, Vpn};
    let mut grown = Vec::new();
    for table in [Vpn, Labeled, BgpLs, Evpn, Rtc, FlowSpec] {
        for add_path in [false, true] {
            let work = [16, 128].map(|rows| {
                let (mut manager, tx, _incumbent) = published(4, false);
                fill_other_table(&mut manager, table, rows);
                let (up, _rx) = if add_path {
                    add_path_peer_up(receiver(1), 2)
                } else {
                    peer_up(receiver(1), 1, false)
                };
                busy_registration_work(manager, &tx, up)
            });
            let total = |n: usize| work[n].values().sum::<usize>();
            eprintln!("{table:?} add_path={add_path}: {work:?}");
            if total(1) > total(0) + 16 {
                grown.push((table, add_path, total(0), total(1)));
            }
        }
    }
    assert!(
        grown.is_empty(),
        "(table, add_path, checkpoints at 16 rows, at 128 rows): {grown:?}"
    );
}

fn other_family(table: OtherTable) -> (Afi, Safi) {
    match table {
        OtherTable::Vpn => (Afi::Ipv4, Safi::MplsVpn),
        OtherTable::Labeled => (Afi::Ipv4, Safi::LabeledUnicast),
        OtherTable::BgpLs => (Afi::BgpLs, Safi::BgpLs),
        OtherTable::Evpn => (Afi::L2Vpn, Safi::Evpn),
        OtherTable::Rtc => (Afi::Ipv4, Safi::RtConstrain),
        OtherTable::FlowSpec => (Afi::Ipv4, Safi::FlowSpec),
    }
}

/// Rows of families other than unicast, and every End-of-RIB, sent so far.
fn other_rows_and_markers(rx: &mut Received) -> (usize, Vec<(Afi, Safi)>) {
    let (mut rows, mut markers) = (0, Vec::new());
    while let Ok(update) = rx.try_recv() {
        rows += update.vpn_announce.len()
            + update.labeled_announce.len()
            + update.bgpls_announce.len()
            + update.evpn_announce.len()
            + update.rtc_announce.len()
            + update.flowspec_announce.len();
        markers.extend(update.end_of_rib.iter().copied());
    }
    markers.sort_unstable_by_key(|&(afi, safi)| (afi as u16, safi as u8));
    (rows, markers)
}

fn settle_join(manager: &mut RibManager, peer: PeerId) {
    for _ in 0..100 {
        manager.resync_dirty_peers_bounded();
    }
    assert!(manager.outbound_peers.contains_key(&peer));
    assert!(!manager.loc_rib.first_table_open(peer));
    assert!(manager.owing(peer).is_none());
}

// A family the client did negotiate still arrives whole, with one End-of-RIB.
// Its next session, without that family, gets neither its rows nor its marker
// and holds none of them.
#[tokio::test]
async fn a_negotiated_table_arrives_whole_and_leaves_with_the_family() {
    use OtherTable::{BgpLs, Evpn, FlowSpec, Labeled, Rtc, Vpn};
    const ROWS: u8 = 16;
    for table in [Vpn, Labeled, BgpLs, Evpn, Rtc, FlowSpec] {
        let family = other_family(table);
        let peer = receiver(1);
        let (mut manager, _tx, _incumbent) = published(4, false);
        fill_other_table(&mut manager, table, ROWS);
        let (mut up, mut rx) = add_path_peer_up(peer, 2);
        let RibUpdate::PeerUp {
            sendable_families, ..
        } = &mut up
        else {
            unreachable!()
        };
        sendable_families.push(family);
        manager.handle_update(up);
        settle_join(&mut manager, peer);
        // An RT-Constrain client is sent our own default as well.
        let rows = usize::from(ROWS) + usize::from(table == Rtc);
        let mut markers = vec![V4, family];
        markers.sort_unstable_by_key(|&(afi, safi)| (afi as u16, safi as u8));
        assert_eq!(
            other_rows_and_markers(&mut rx),
            (rows, markers),
            "{table:?}"
        );
        let held = |manager: &RibManager| {
            let out = &manager.adj_ribs_out[&peer];
            out.iter_vpn().count()
                + out.iter_labeled().count()
                + out.iter_bgpls().count()
                + out.iter_evpn().count()
                + out.iter_rtc().count()
                + out.iter_flowspec().count()
        };
        assert_eq!(held(&manager), rows, "{table:?}");

        let (mut up, mut rx) = add_path_peer_up(peer, 2);
        let RibUpdate::PeerUp { session_id, .. } = &mut up else {
            unreachable!()
        };
        *session_id = 2;
        manager.handle_update(up);
        settle_join(&mut manager, peer);
        assert_eq!(
            other_rows_and_markers(&mut rx),
            (0, vec![V4]),
            "{table:?} after the family left"
        );
        assert_eq!(held(&manager), 0, "{table:?} after the family left");
    }
}

const V6: (Afi, Safi) = (Afi::Ipv6, Safi::Unicast);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Shape {
    Plain,
    OnlyV6AddPath,
    DualStackV4AddPath,
    NonClient,
    PerClientBest,
    Role,
    RsControl,
    PeerPolicy,
    ReconnectSame,
    ReconnectNew,
    ReconnectFromGroup,
    Failback,
    OrfRefreshed,
}

/// `peer` waiting to register behind queued input, in one of the shapes that
/// feed the choice between pages and one turn.
fn shaped(shape: Shape, pages: u16) -> (RibManager, mpsc::Sender<RibUpdate>, Vec<Received>) {
    let peer = receiver(1);
    let (mut manager, tx, incumbent) = published(pages, false);
    let mut keep = vec![incumbent];
    let earlier = match shape {
        Shape::ReconnectSame | Shape::ReconnectNew | Shape::Failback => {
            Some(add_path_peer_up(peer, 2))
        }
        Shape::ReconnectFromGroup => Some(peer_up(peer, 1, false)),
        _ => None,
    };
    if let Some((up, mut rx)) = earlier {
        manager.handle_update(up);
        for _ in 0..100 {
            manager.advance_pending_initial_registration();
            manager.resync_dirty_peers_bounded();
            while rx.try_recv().is_ok() {}
        }
        settle_join(&mut manager, peer);
        assert_eq!(
            manager.grouped_member_of(peer).is_some(),
            shape == Shape::ReconnectFromGroup
        );
        keep.push(rx);
    }
    match shape {
        Shape::RsControl => manager.handle_update(RibUpdate::SetPeerRsControl {
            peer,
            session_id: 1,
            rs_control_asn: Some(65_000),
        }),
        Shape::Role => manager.handle_update(RibUpdate::SetPeerExportContext {
            peer,
            session_id: 1,
            local_role: Some(rustbgpd_wire::BgpRole::Peer),
        }),
        Shape::NonClient => manager.cluster_id = Some(Ipv4Addr::new(9, 9, 9, 9)),
        _ => {}
    }
    let (mut up, rx) = add_path_peer_up(peer, 2);
    let RibUpdate::PeerUp {
        session_id,
        is_ebgp,
        sendable_families,
        add_path_send_families,
        per_client_best,
        export_policy,
        negotiated_orf_recv,
        ..
    } = &mut up
    else {
        unreachable!()
    };
    match shape {
        Shape::ReconnectNew | Shape::ReconnectFromGroup | Shape::Failback => *session_id = 2,
        Shape::OnlyV6AddPath => {
            *sendable_families = vec![V4, V6];
            *add_path_send_families = add_path_limits([V6], 2);
        }
        Shape::DualStackV4AddPath => *sendable_families = vec![V6, V4],
        Shape::NonClient => *is_ebgp = false,
        Shape::PerClientBest => *per_client_best = true,
        Shape::PeerPolicy => {
            let mut policy = deny_prefixes_chain(&[prefixes(1)[0]]);
            policy.policies[0].policy.entries[0].match_neighbor_set = Some(
                rustbgpd_policy::NeighborSetMatch {
                    remote_asns: vec![u32::MAX],
                    ..Default::default()
                }
                .into(),
            );
            *export_policy = Some(PolicyChain::from_named(policy.policies));
        }
        Shape::OrfRefreshed => negotiated_orf_recv.push(V4),
        _ => {}
    }
    tx.try_send(feed(0)).unwrap();
    manager.handle_update(up);
    keep.push(rx);
    match shape {
        Shape::Failback => {
            manager.handle_update(RibUpdate::PeerDown {
                peer,
                session_id: 2,
            });
            assert_eq!(manager.live_sessions[&peer].last().unwrap().session_id, 1);
        }
        Shape::OrfRefreshed => {
            assert!(!manager.joins_in_pages(peer), "its ORF gate is closed");
            manager.handle_update(RibUpdate::RouteRefreshRequest {
                peer,
                session_id: 1,
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
                queued: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            });
        }
        _ => {}
    }
    assert!(manager.pending_initial_registrations.contains(&peer));
    (manager, tx, keep)
}

// The walk reads a waiting client's record, registration the installed maps.
// Both must choose pages, outside every update group, in a turn whose work
// does not grow with the table.
#[tokio::test]
async fn the_walk_and_the_registration_agree_for_every_add_path_shape() {
    for shape in [
        Shape::Plain,
        Shape::OnlyV6AddPath,
        Shape::DualStackV4AddPath,
        Shape::NonClient,
        Shape::PerClientBest,
        Shape::Role,
        Shape::RsControl,
        Shape::PeerPolicy,
        Shape::ReconnectSame,
        Shape::ReconnectNew,
        Shape::ReconnectFromGroup,
        Shape::Failback,
        Shape::OrfRefreshed,
    ] {
        let peer = receiver(1);
        let [small, large] = [2, 6].map(|pages| {
            let (mut manager, _tx, _keep) = shaped(shape, pages);
            assert!(manager.joins_in_pages(peer), "{shape:?}");
            let total = || {
                crate::manager::slice_timing::checkpoints()
                    .values()
                    .sum::<usize>()
            };
            let before = total();
            manager.walk_pending_registrations(true);
            let work = total() - before;
            assert!(manager.loc_rib.first_table_open(peer), "{shape:?}");
            assert_eq!(manager.grouped_member_of(peer), None, "{shape:?}");
            work
        });
        assert_eq!(small, large, "{shape:?}");
    }
}
