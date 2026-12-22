//! Small messages that wait beside the primary FIFO while a build owns the
//! actor: what passes them, what does not, and what happens after the commit.

use super::super::update_groups::community_chain;
use super::*;
use rustbgpd_wire::RouteRefreshSubtype;

const V4: (Afi, Safi) = (Afi::Ipv4, Safi::Unicast);
const V6: (Afi, Safi) = (Afi::Ipv6, Safi::Unicast);
const OLD_TAG: u32 = 0xfde8_0001;
const NEW_TAG: u32 = 0xfde8_0002;

fn refresh(peer: PeerId, (afi, safi): (Afi, Safi)) -> RibUpdate {
    RibUpdate::RouteRefreshRequest {
        peer,
        session_id: 1,
        afi,
        safi,
        queued: Arc::new(AtomicBool::new(true)),
    }
}

fn resend(peer: PeerId) -> RibUpdate {
    let (reply, response) = oneshot::channel();
    std::mem::forget(response);
    RibUpdate::RefreshPeerOutbound {
        peer,
        reply,
        done: None,
    }
}

fn down(peer: PeerId) -> RibUpdate {
    RibUpdate::PeerDown {
        peer,
        session_id: 1,
    }
}

fn end_of_rib((afi, safi): (Afi, Safi)) -> RibUpdate {
    RibUpdate::EndOfRib {
        peer: peer_v4(OTHER),
        session_id: 0,
        afi,
        safi,
    }
}

type Reply = oneshot::Receiver<Result<Vec<PeerId>, crate::RibCommandError>>;
type Clients = Vec<mpsc::Receiver<OutboundRouteUpdate>>;
type Build = (RibManager, mpsc::Sender<RibUpdate>, Clients, Reply);

/// What a reload of clients `1..=clients` waits for (one more client of their
/// group keeps its policy): the table of a new
/// reflector client or of a new route-server client, or the reload's own
/// paged build.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Owner {
    Reflector,
    RouteServer,
    Reload,
}

fn join_as(manager: &mut RibManager, owner: Owner, n: u8, tag: Option<u32>) -> Clients {
    let peer = receiver(n);
    let server = owner == Owner::RouteServer;
    let (out, rx) = mpsc::channel(64);
    let mut up = test_peer_up(peer, 1, out);
    let RibUpdate::PeerUp {
        is_ebgp,
        route_reflector_client,
        sendable_families,
        export_policy,
        per_client_best,
        peer_asn,
        ..
    } = &mut up
    else {
        unreachable!()
    };
    *is_ebgp = server;
    *route_reflector_client = !server;
    *per_client_best = server;
    if server {
        *peer_asn = 64_512 + u32::from(n);
    }
    *sendable_families = DUAL.to_vec();
    *export_policy = tag.map(community_chain);
    manager.handle_update(up);
    vec![rx]
}

fn build(owner: Owner, clients: u8, per_family: u16) -> Build {
    let (manager, primary, _) = fixture(per_family);
    build_on(manager, primary, owner, clients)
}

fn build_on(
    mut manager: RibManager,
    primary: mpsc::Sender<RibUpdate>,
    owner: Owner,
    clients: u8,
) -> Build {
    let mut outputs = Clients::new();
    for n in 1..=clients + 1 {
        outputs.extend(join_as(&mut manager, owner, n, Some(OLD_TAG)));
        while manager.first_group_build.is_some() {
            manager.advance_first_group_build();
        }
        finish(&mut manager);
    }
    if owner != Owner::Reload {
        outputs.extend(join_as(&mut manager, owner, 100, None));
        assert!(manager.first_group_build.is_some());
        manager.advance_first_group_build();
    }
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
        replacements: (1..=clients)
            .map(|n| crate::update::PeerExportPolicyReplacement {
                original_registration: None,
                peer: receiver(n),
                export_policy: Some(community_chain(NEW_TAG)),
            })
            .collect(),
        reply,
    });
    assert!(manager.first_group_pending_writer().is_some());
    assert_eq!(manager.accepted_reload_build(), owner == Owner::Reload);
    assert!(response.try_recv().is_err());
    for rx in &mut outputs {
        while rx.try_recv().is_ok() {}
    }
    (manager, primary, outputs, response)
}

/// The messages that wait beside the FIFO, without the reload itself.
fn waiting(manager: &RibManager) -> usize {
    manager
        .first_group_deferred_intents
        .iter()
        .filter(|intent| crate::manager::intake::waits_beside_fifo(intent))
        .count()
}

/// Build turns before another peer's UPDATE behind `messages` is installed.
async fn update_waits(owner: Owner, messages: Vec<RibUpdate>, per_family: u16) -> usize {
    let (mut manager, primary, _outputs, mut reply) = build(owner, 2, per_family);
    for message in messages {
        primary.try_send(message).unwrap();
    }
    let (marker, update) = other_marker();
    primary.try_send(update).unwrap();
    let (mut primary_due, mut search, mut builds) = (true, 0, 0);
    while manager.loc_rib.get(&marker).is_none() {
        let sealed = manager.first_group_commit_remaining == Some(0)
            && manager.first_group_pending_writer().is_some();
        let ran = owner_turn(&mut manager, sealed, &mut primary_due, &mut search).await;
        builds += usize::from(ran == Ran::Build);
        assert!(builds < 100_000, "the UPDATE was never installed");
    }
    if builds < 8 {
        assert!(reply.try_recv().is_err(), "the reload is still waiting");
    }
    builds
}

type Case = (&'static str, fn() -> Vec<RibUpdate>);

// Each of these used to hold the queue until the build and the reload behind
// it had finished, so the wait grew with the table.
#[tokio::test]
async fn an_update_behind_waiting_input_does_not_wait_for_the_table() {
    let cases: [Case; 7] = [
        ("refresh", || vec![refresh(receiver(1), V4)]),
        ("forced resend", || vec![resend(receiver(1))]),
        ("session end", || vec![down(receiver(1))]),
        ("refresh, session end", || {
            vec![refresh(receiver(1), V4), down(receiver(1))]
        }),
        ("two session ends", || {
            vec![down(receiver(1)), down(receiver(2))]
        }),
        ("session end, then another client's", || {
            vec![
                down(receiver(1)),
                refresh(receiver(3), V4),
                down(receiver(3)),
            ]
        }),
        ("session end, End-of-RIB", || {
            vec![down(receiver(1)), end_of_rib(V4)]
        }),
    ];
    let mut waits = Vec::new();
    let mut case = async |owner, name, messages: Vec<RibUpdate>, per_family| {
        // Each message takes one queue turn, and build turns alternate.
        let own = messages.len() + 1;
        let turns = update_waits(owner, messages, per_family).await;
        let routes = 2 * u32::from(per_family);
        eprintln!("{owner:?}, {routes} routes, {name}: {turns}");
        waits.push((turns <= own, turns, owner, name, routes));
    };
    for owner in [Owner::Reflector, Owner::RouteServer, Owner::Reload] {
        // The reload's own build still holds every End-of-RIB.
        let kinds = if owner == Owner::Reload { 6 } else { 7 };
        for (name, messages) in &cases[..kinds] {
            case(owner, *name, messages(), 4_096).await;
        }
        for per_family in [4_096, 32_768] {
            let mut messages = vec![
                refresh(receiver(1), V4),
                refresh(receiver(1), V6),
                resend(receiver(2)),
                down(receiver(1)),
                down(receiver(2)),
            ];
            messages.extend((owner != Owner::Reload).then(|| end_of_rib(V4)));
            case(owner, "all of them", messages, per_family).await;
        }
    }
    assert!(
        waits.iter().all(|(bounded, ..)| *bounded),
        "build turns before the UPDATE: {waits:#?}"
    );
}

async fn settle(manager: &mut RibManager) {
    let (mut primary_due, mut search) = (true, 0);
    for _ in 0..10_000 {
        let sealed = manager.first_group_commit_remaining == Some(0)
            && manager.first_group_pending_writer().is_some();
        owner_turn(manager, sealed, &mut primary_due, &mut search).await;
        if manager.first_group_build.is_none()
            && manager.pending_initial_registrations.is_empty()
            && manager.first_group_deferred_intents.is_empty()
            && manager.primary_backlog() == 0
            && manager.pending_route_batches.is_empty()
        {
            return;
        }
    }
    panic!("the build and its waiting input did not settle");
}

// The answer to a refresh that waited shows the new policy, and the
// client's own UPDATE does not wait for it.
#[tokio::test]
async fn a_waiting_refresh_is_answered_under_the_new_policy() {
    for owner in [Owner::Reflector, Owner::RouteServer, Owner::Reload] {
        for forced in [false, true] {
            let (mut manager, primary, mut outputs, mut reply) = build(owner, 2, 1_024);
            let client = receiver(1);
            primary
                .try_send(if forced {
                    resend(client)
                } else {
                    refresh(client, V4)
                })
                .unwrap();
            let own = prefixes(40_000)[0];
            primary
                .try_send(super::super::lifecycle::test_session_routes_received(
                    client,
                    1,
                    vec![route(own, MEMBER(1), 150)],
                ))
                .unwrap();
            while manager.drain_ready_updates().await {}
            assert_eq!(manager.loc_rib.get(&own).unwrap().peer, client);
            assert_eq!(waiting(&manager), 1);
            while let Ok(update) = outputs[0].try_recv() {
                assert!(update.refresh_markers.is_empty(), "answered early");
            }

            settle(&mut manager).await;
            assert_eq!(reply.try_recv().unwrap(), Ok(vec![]), "{owner:?}");
            let mut table = BTreeMap::new();
            let mut answers = 0;
            while let Ok(update) = outputs[0].try_recv() {
                let answer = !update.refresh_markers.is_empty();
                answers += usize::from(answer);
                for row in update.announce.iter() {
                    // A shared table names the client's own route as excluded.
                    if row.peer != client {
                        table.insert(row.prefix, row.communities().to_vec());
                    }
                    assert!(!answer || row.communities() == [NEW_TAG], "{owner:?}");
                }
            }
            assert_eq!(answers == 0, forced, "{owner:?}");
            assert_eq!(table.len(), 2_048, "{owner:?}, forced={forced}");
            assert!(
                table.values().all(|tags| tags == &[NEW_TAG]),
                "{owner:?}, forced={forced}: a row kept the old policy"
            );
        }
    }
}

// A client's own state changes and refresh boundaries stay behind its
// waiting request, also once the policy change it waited for has committed
// and another client's change owns the build.
#[tokio::test]
async fn a_clients_later_state_changes_stay_behind_its_waiting_request() {
    let client = receiver(2);
    let (peer, session_id, afi, safi) = (client, 1, Afi::Ipv4, Safi::Unicast);
    for request in [refresh(client, V4), resend(client)] {
        let (mut manager, _primary, _receivers) = cold_build_with_policy_members(1_024, 2);
        let _policy_reply = clear_policy(&mut manager, receiver(1));
        let later = || {
            [
                RibUpdate::BeginRouteRefresh {
                    peer,
                    session_id,
                    afi,
                    safi,
                },
                RibUpdate::EndRouteRefresh {
                    peer,
                    session_id,
                    afi,
                    safi,
                },
                RibUpdate::PeerSlowState {
                    peer,
                    session_id,
                    slow: true,
                },
                RibUpdate::SetPeerRsControl {
                    peer,
                    session_id,
                    rs_control_asn: None,
                },
                test_peer_up(client, 2, mpsc::channel(8).0),
            ]
        };
        for message in later() {
            assert!(matches!(
                manager.first_group_primary_intake(&message),
                first_group_order::Intake::Apply
            ));
        }
        manager.first_group_deferred_intents.push_back(request);
        for message in later() {
            assert!(
                matches!(
                    manager.first_group_primary_intake(&message),
                    first_group_order::Intake::Hold
                ),
                "{:?} passed the client's own request",
                message.actor_turn_kind()
            );
        }
        for message in [refresh(client, V6), down(client)] {
            assert!(matches!(
                manager.first_group_primary_intake(&message),
                first_group_order::Intake::Retain
            ));
        }
        for message in [
            test_routes_received(client, vec![]),
            RibUpdate::EndOfRib {
                peer,
                session_id,
                afi,
                safi,
            },
        ] {
            assert!(matches!(
                manager.first_group_primary_intake(&message),
                first_group_order::Intake::Apply
            ));
        }
    }
}

// Once nothing holds them, waiting refreshes go back to the queue's head.
// Clients of one group then share one table walk, and a session end behind
// them keeps its place.
#[tokio::test]
async fn waiting_refreshes_of_one_group_still_share_one_answer() {
    let (mut manager, primary, mut outputs, _reply) = build(Owner::Reload, 4, 1_024);
    for n in 1..=4 {
        primary.try_send(refresh(receiver(n), V4)).unwrap();
    }
    primary.try_send(down(receiver(4))).unwrap();
    while manager.drain_ready_updates().await {}
    assert_eq!(waiting(&manager), 5);
    commit_claimed_writer(&mut manager);
    for rx in &mut outputs {
        while rx.try_recv().is_ok() {}
    }
    assert!(manager.take_first_group_deferred_intent().is_none());
    assert_eq!(manager.primary_backlog(), 5);
    assert!(manager.drain_ready_updates().await);
    assert_eq!(manager.primary_backlog(), 1);
    let answers: Vec<_> = outputs[..4]
        .iter_mut()
        .map(|rx| rx.try_recv().expect("each client has its answer"))
        .collect();
    for answer in &answers {
        let markers = [RouteRefreshSubtype::BoRR, RouteRefreshSubtype::EoRR];
        assert_eq!(answer.refresh_markers, markers.map(|m| (V4.0, V4.1, m)));
        assert!(Arc::ptr_eq(&answers[0].announce, &answer.announce));
    }
    assert!(manager.outbound_peers.contains_key(&receiver(4)));
    assert!(manager.drain_ready_updates().await);
    assert!(!manager.outbound_peers.contains_key(&receiver(4)));
}

// Route-server clients need one table walk each. A small UPDATE that arrives
// after the commit passes the ones not answered yet, as it passes any queued
// refresh on a large table.
#[tokio::test]
async fn an_update_passes_waiting_refreshes_that_are_not_answered_yet() {
    let (mut manager, primary, _outputs, mut reply) = build(Owner::RouteServer, 4, 8_192);
    for n in 1..=4 {
        primary.try_send(refresh(receiver(n), V4)).unwrap();
    }
    while manager.drain_ready_updates().await {}
    assert_eq!(waiting(&manager), 4);
    let (mut primary_due, mut search) = (true, 0);
    for _ in 0..10_000 {
        if manager.primary_backlog() > 0 {
            break;
        }
        let sealed = manager.first_group_commit_remaining == Some(0)
            && manager.first_group_pending_writer().is_some();
        owner_turn(&mut manager, sealed, &mut primary_due, &mut search).await;
    }
    assert!(reply.try_recv().is_ok());
    let (marker, update) = other_marker();
    primary.try_send(update).unwrap();
    for _ in 0..2 {
        assert!(manager.drain_ready_updates().await);
        drain_route_chunks(&mut manager);
    }
    assert!(manager.loc_rib.get(&marker).is_some());
    assert!(
        manager.primary_backlog() >= 2,
        "the UPDATE waited for {} answers",
        4 - manager.primary_backlog()
    );
}

// A due timer counted the refresh when it was admitted. Back in the queue it
// would be counted twice and leave earlier input behind the expiry.
#[tokio::test]
async fn a_due_timer_keeps_waiting_refreshes_out_of_the_queue() {
    let (mut manager, primary, _outputs, _reply) = build(Owner::Reload, 2, 1_024);
    for n in 1..=2 {
        primary.try_send(refresh(receiver(n), V4)).unwrap();
        assert!(manager.drain_ready_updates().await);
    }
    commit_claimed_writer(&mut manager);
    let now = tokio::time::Instant::now();
    manager
        .expiry_cutoffs
        .observe(ExpiryTimer::GrStale, Some(now), now, 0);
    for n in 1..=2 {
        let next = manager.take_first_group_deferred_intent().unwrap();
        assert_eq!(next.session_peer(), Some(receiver(n)));
        manager.handle_update(next);
    }
    assert_eq!(manager.primary_backlog(), 0);
}

// Input that outruns the build behind a waiting refresh may not postpone the
// policy change and the answer without bound.
#[tokio::test]
async fn sustained_input_cannot_postpone_a_waiting_refresh() {
    const ROWS: u32 = 4_096;
    let (mut manager, primary, mut receivers) = cold_build_with_policy_members(8_192, 1);
    let mut policy_reply = clear_policy(&mut manager, receiver(1));
    primary.try_send(refresh(receiver(1), V4)).unwrap();
    let mut update = Passing::Endless(ROWS).updates();
    let (mut primary_due, mut search, mut sent) = (true, 0, 0);
    for turn in 0..2_000 {
        while manager.primary_backlog() < 2 {
            primary.try_send(update(sent, sent * ROWS, ROWS)).unwrap();
            sent += 1;
        }
        for rx in &mut receivers {
            while rx.try_recv().is_ok() {}
        }
        let sealed = manager.first_group_commit_remaining == Some(0)
            && manager.first_group_pending_writer().is_some();
        owner_turn(&mut manager, sealed, &mut primary_due, &mut search).await;
        if manager.first_group_pending_writer().is_none() {
            eprintln!("committed on turn {turn} after {sent} UPDATEs");
            assert_eq!(policy_reply.try_recv().unwrap(), Ok(()));
            return;
        }
    }
    panic!("the policy change and the refresh were postponed for 2,000 turns");
}

// A restart's selection deferral can be released by the marker and armed
// again by the waiting session end, so then the marker keeps its place.
#[tokio::test]
async fn end_of_rib_passes_a_waiting_session_end_only_without_a_selection_deferral() {
    use crate::manager::selection_deferral::SelectionDeferral;

    for (deferral, family, passes) in [
        (None, V4, true),
        (None, V6, true),
        (None, (Afi::Ipv4, Safi::FlowSpec), false),
        (None, (Afi::L2Vpn, Safi::Evpn), false),
        (None, (Afi::Ipv4, Safi::RtConstrain), false),
        (Some(V4), V4, false),
        // One deferred family closes it for the other too.
        (Some(V6), V4, false),
    ] {
        let (mut manager, primary, _receivers) = cold_build_with_policy_members(1_024, 1);
        let _policy_reply = clear_policy(&mut manager, receiver(1));
        manager.selection_deferral = deferral.and_then(|family| {
            SelectionDeferral::new(
                crate::SelectionDeferralConfig {
                    timeout: Duration::from_secs(30),
                    waiters: vec![crate::SelectionDeferralWaiterConfig {
                        peer: peer_v4(SOURCE).into(),
                        families: vec![family],
                    }],
                },
                &manager.metrics,
            )
        });
        primary.try_send(down(receiver(1))).unwrap();
        assert!(manager.drain_ready_updates().await);
        assert!(manager.session_end_retained());
        let intake = manager.first_group_primary_intake(&end_of_rib(family));
        assert!(
            if passes {
                matches!(intake, first_group_order::Intake::Apply)
            } else {
                matches!(intake, first_group_order::Intake::Hold)
            },
            "{deferral:?}, {family:?}"
        );
    }
}

// The sweep at another neighbor's End-of-RIB runs before the waiting session
// end instead of after it. Every remaining client ends with the same table.
#[tokio::test]
async fn a_stale_sweep_that_passes_a_waiting_session_end_leaves_the_same_tables() {
    let [shared, stale, kept] = [40_000, 40_001, 40_002].map(|n| prefixes(n)[0]);
    let other = peer_v4(OTHER);
    for owner in [Owner::Reflector, Owner::RouteServer, Owner::Reload] {
        let (mut manager, primary, _) = fixture(1_024);
        let announce = |prefixes: &[Prefix]| {
            let rows = prefixes.iter().map(|&prefix| route(prefix, OTHER, 190));
            test_routes_received(other, rows.collect())
        };
        manager.handle_update(announce(&[shared, stale, kept]));
        drain_route_chunks(&mut manager);
        manager.handle_update(RibUpdate::PeerGracefulRestart {
            peer: other,
            session_id: 0,
            restart_time: 90,
            stale_routes_time: 120,
            gr_families: vec![V4],
            peer_notification_gr: false,
            peer_llgr_capable: false,
            peer_llgr_families: vec![],
            llgr_stale_time: 0,
        });
        register_test_peer(&mut manager, other, 0);
        manager.handle_update(announce(&[kept]));
        drain_route_chunks(&mut manager);
        assert!(manager.loc_rib.get(&stale).unwrap().is_stale);

        let (mut manager, primary, mut outputs, _reply) = build_on(manager, primary, owner, 2);
        let client = receiver(1);
        primary
            .try_send(super::super::lifecycle::test_session_routes_received(
                client,
                1,
                vec![route(shared, MEMBER(1), 150)],
            ))
            .unwrap();
        primary.try_send(down(client)).unwrap();
        primary.try_send(end_of_rib(V4)).unwrap();
        while manager.drain_ready_updates().await {}
        assert_eq!(waiting(&manager), 1);
        assert_eq!(manager.loc_rib.get(&shared).unwrap().peer, client);
        // The reload's own build holds the End-of-RIB until its commit.
        assert_eq!(
            manager.loc_rib.get(&stale).is_some(),
            owner == Owner::Reload
        );

        settle(&mut manager).await;
        let watched = [shared, stale, kept];
        let selected = watched.map(|prefix| manager.loc_rib.get(&prefix).map(|best| best.peer));
        assert_eq!(selected, [None, None, Some(other)], "{owner:?}");
        for (n, rx) in outputs.iter_mut().enumerate().skip(1) {
            // The members already had all three; the new client had nothing.
            let mut table: BTreeMap<_, _> = watched.map(|prefix| (prefix, other)).into();
            if n == 3 {
                table.clear();
            }
            while let Ok(update) = rx.try_recv() {
                for (prefix, _) in update.unicast_withdrawals() {
                    table.remove(prefix);
                }
                for row in update.announce.iter() {
                    if watched.contains(&row.prefix) {
                        table.insert(row.prefix, row.peer);
                    }
                }
            }
            assert_eq!(table, [(kept, other)].into(), "{owner:?}, client {n}");
        }
    }
}

// After a planned restart our own End-of-RIB waits for returning sources. A
// source that ends stays awaited until its end is handled, so another
// source's End-of-RIB that passes the end releases nothing early.
#[tokio::test]
async fn end_of_rib_that_passes_a_session_end_does_not_cut_the_wait_for_its_source() {
    let client = receiver(1);
    for ending_is_done in [false, true] {
        for passes in [false, true] {
            let (manager, primary, _receivers) = cold_build_with_policy_members(1_024, 1);
            let source = |peer: PeerId| crate::SelectionDeferralWaiterConfig {
                peer: peer.into(),
                families: vec![V4],
            };
            let now = tokio::time::Instant::now();
            let mut manager = manager.with_eor_source_wait(
                [source(client), source(peer_v4(OTHER))],
                now,
                now + Duration::from_secs(90),
            );
            if ending_is_done {
                manager.eor_source_synced(client, V4);
            }
            let _policy_reply = clear_policy(&mut manager, client);
            primary.try_send(down(client)).unwrap();
            if passes {
                primary.try_send(end_of_rib(V4)).unwrap();
            }
            while manager.drain_ready_updates().await {}
            assert_eq!(waiting(&manager), 1);
            assert_eq!(
                manager.eor_sources_awaited(Some(V4)),
                !(passes && ending_is_done)
            );
            settle(&mut manager).await;
            if !passes {
                manager.handle_update(end_of_rib(V4));
            }
            // As in strict order: only a source that was done leaves the wait.
            assert_eq!(manager.eor_sources_awaited(Some(V4)), !ending_is_done);
        }
    }
}
