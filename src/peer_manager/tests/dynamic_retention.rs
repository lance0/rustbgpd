//! A `[[dynamic_neighbors]]` member whose session ends keeps its RIB identity
//! while graceful restart may still hold routes on either side: the routes
//! the RIB retains for it, and ours it may retain as our helper (RFC 4724
//! §4.2). A reconnect at the address within that window resumes as the same
//! RIB peer; one that never comes is deleted once both retentions lapse.
//! Most tests drive the real peer manager into a real RIB.

use super::inbound_admission::localhost_inbound_stream;
use super::*;

use rustbgpd_api::peer_types::SessionLifecycleEventType;
use rustbgpd_rib::update::OutboundRouteUpdate;
use rustbgpd_rib::{PeerEndpoint, PeerId, PeerRetention, RibManager};
use rustbgpd_transport::{SessionEndRetention, SessionRole};

const FAMILY: (Afi, Safi) = (Afi::Ipv4, Safi::Unicast);
pub(super) const MEMBER: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 9));
const MEMBER_ASN: u32 = 65002;

/// The session ended with GR retention of its routes.
const THEIRS: SessionEndRetention = SessionEndRetention {
    established: true,
    theirs: true,
    ours_for: None,
};
/// The session ended with the member, as our helper, holding ours for 120 s.
const OURS: SessionEndRetention = SessionEndRetention {
    established: true,
    theirs: false,
    ours_for: Some(Duration::from_secs(120)),
};
/// Both.
const BOTH: SessionEndRetention = SessionEndRetention {
    established: true,
    theirs: true,
    ours_for: Some(Duration::from_secs(120)),
};
/// Nothing held after an Established period, as after a Hard Reset.
const HARD_RESET: SessionEndRetention = SessionEndRetention {
    established: true,
    theirs: false,
    ours_for: None,
};
/// A session that never reached Established.
const NOTHING: SessionEndRetention = SessionEndRetention {
    established: false,
    theirs: false,
    ours_for: None,
};

/// A dynamic-range manager wired to a running RIB.
fn manager_with_rib() -> (
    PeerManager,
    mpsc::Sender<RibUpdate>,
    tokio::task::JoinHandle<()>,
) {
    let (rib_tx, rib_rx) = mpsc::channel(64);
    let (_query_tx, query_rx) = mpsc::channel(4);
    let rib = RibManager::new(rib_rx, query_rx, None, None, BgpMetrics::new());
    let rib_task = tokio::spawn(rib.run());
    (manager_on(rib_tx.clone()), rib_tx, rib_task)
}

fn manager_on(rib_tx: mpsc::Sender<RibUpdate>) -> PeerManager {
    manager_on_metrics(rib_tx, BgpMetrics::new())
}

fn manager_on_metrics(rib_tx: mpsc::Sender<RibUpdate>, metrics: BgpMetrics) -> PeerManager {
    PeerManager::new_with_config(
        mpsc::channel(16).1,
        mpsc::channel(1).1,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        metrics,
        rib_tx,
        None,
        None,
        make_dynamic_manager_config(),
    )
}

/// Accept `addr` through the real inbound path. Returns the client end,
/// which must stay open. When the peer's session answers the state query too
/// late, the manager drops the connection; connect again then, as a peer does.
async fn accept_at(mgr: &mut PeerManager, addr: IpAddr) -> TcpStream {
    let sessions = |mgr: &PeerManager| {
        mgr.peers.get(&key(addr)).map(|member| {
            let candidate = member.pending_inbound.as_ref();
            (member.session_id(), candidate.map(|c| c.session_id))
        })
    };
    loop {
        let before = sessions(mgr);
        let (server, client) = localhost_inbound_stream().await;
        let started = tokio::time::Instant::now();
        mgr.handle_inbound(server, sock(addr), None, None).await;
        if before.is_none()
            || started.elapsed() < super::super::PEER_QUERY_TIMEOUT
            || sessions(mgr) != before
        {
            return client;
        }
    }
}

async fn accept(mgr: &mut PeerManager) -> TcpStream {
    let client = accept_at(mgr, MEMBER).await;
    assert!(
        mgr.peers.contains_key(&key(MEMBER)),
        "the member is accepted"
    );
    client
}

/// The member's OPEN from `asn` validates: its session resolves its RIB
/// identity and reports the OPEN. Returns the identity.
async fn open_from(mgr: &mut PeerManager, asn: u32) -> PeerId {
    let managed = &mgr.peers[&key(MEMBER)];
    let peer = managed
        .transport_config
        .rib_peer
        .resolve(|| PeerEndpoint::new(MEMBER, None, None), asn);
    let session_id = managed.session_id();
    mgr.handle_session_notification(SessionNotification::OpenReceived {
        session_id,
        role: SessionRole::Primary,
        peer_addr: MEMBER,
        remote_router_id: Ipv4Addr::new(10, 0, 0, 2),
        peer_asn: asn,
        graceful_restart: false,
    })
    .await;
    peer
}

async fn open_validated(mgr: &mut PeerManager) -> PeerId {
    open_from(mgr, MEMBER_ASN).await
}

/// The member's session goes idle after its session reported `end`.
async fn idle(mgr: &mut PeerManager, end: SessionEndRetention) {
    let managed = &mgr.peers[&key(MEMBER)];
    managed.handle().publish_session_end_retention(end);
    let session_id = managed.session_id();
    mgr.handle_session_notification(SessionNotification::BackToIdle {
        session_id,
        role: SessionRole::Primary,
        peer_addr: MEMBER,
    })
    .await;
    assert!(mgr.peers.is_empty(), "the idle member leaves the inventory");
}

/// Run the due checks as the run loop does, through each batched query.
async fn settle(mgr: &mut PeerManager) {
    loop {
        mgr.check_due_retained_dynamic();
        let Some(pass) = mgr.retention.pass.as_mut() else {
            return;
        };
        let answer = (&mut pass.answer).await.unwrap();
        mgr.finish_retention_pass(answer);
    }
}

/// A session of `peer` from `asn` whose OPEN made it our GR helper
/// (`helper`) and listed IPv4 unicast for its own retention (`restarting`
/// marks the session after its restart); ORF-gated when `orf`.
fn session(
    peer: PeerId,
    session_id: u64,
    asn: u32,
    helper: bool,
    restarting: bool,
    orf: bool,
    outbound_tx: mpsc::Sender<OutboundRouteUpdate>,
) -> [RibUpdate; 2] {
    [
        RibUpdate::SetPeerGracefulRestartContext {
            peer,
            session_id,
            peer_restart_state: restarting,
            peer_gr_helper: helper,
            peer_restart_time: 120,
            peer_gr_families: vec![rustbgpd_wire::GracefulRestartFamily {
                afi: FAMILY.0,
                safi: FAMILY.1,
                forwarding_preserved: true,
            }],
            peer_enhanced_refresh: true,
            peer_llgr_families: vec![],
            local_llgr_stale_time: 0,
        },
        RibUpdate::PeerUp {
            supersedes: None,
            per_client_best: false,
            interpret_rfc1997: true,
            session_id,
            peer,
            peer_asn: asn,
            peer_router_id: Ipv4Addr::new(10, 0, 0, 2),
            outbound_tx,
            export_policy: None,
            sendable_families: vec![FAMILY],
            is_ebgp: true,
            route_reflector_client: false,
            sole_neighbor: false,
            orr_vantage: None,
            add_path_send_families: vec![],
            negotiated_orf_recv: if orf { vec![FAMILY] } else { vec![] },
            negotiated_llgr_families: vec![],
        },
    ]
}

fn route(peer: PeerId, octet: u8) -> rustbgpd_rib::Route {
    rustbgpd_rib::Route {
        prefix: rustbgpd_wire::Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(
            Ipv4Addr::new(198, 51, 100, octet),
            32,
        )),
        next_hop: MEMBER,
        link_local_next_hop: None,
        next_hop_scope: None,
        peer,
        attributes: rustbgpd_rib::AttrSet::new(vec![rustbgpd_wire::PathAttribute::Origin(
            rustbgpd_wire::Origin::Igp,
        )]),
        received_at: rustbgpd_rib::route::ReceivedAt::now(),
        origin_type: rustbgpd_rib::RouteOrigin::Ebgp,
        peer_router_id: Ipv4Addr::new(10, 0, 0, 2),
        is_stale: false,
        status: rustbgpd_rib::route::PathStatus::default(),
        path_id: 0,
        validation_state: rustbgpd_wire::RpkiValidation::NotFound,
        aspa_state: rustbgpd_wire::AspaValidation::Unknown,
        received_as_path: None,
        aspa_context: rustbgpd_rib::route::AspaContextId::DEFAULT,
    }
}

fn announce(peer: PeerId, session_id: u64, octets: impl IntoIterator<Item = u8>) -> RibUpdate {
    RibUpdate::RoutesReceived {
        peer,
        session_id,
        announced: octets.into_iter().map(|octet| route(peer, octet)).collect(),
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    }
}

/// The member's session ends with GR retention, as its teardown reports it.
fn graceful_end(peer: PeerId, session_id: u64) -> RibUpdate {
    RibUpdate::PeerGracefulRestart {
        peer,
        session_id,
        restart_time: 120,
        stale_routes_time: 360,
        gr_families: vec![FAMILY],
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: vec![],
        llgr_stale_time: 0,
    }
}

async fn send_all(rib_tx: &mpsc::Sender<RibUpdate>, updates: impl IntoIterator<Item = RibUpdate>) {
    for update in updates {
        rib_tx.send(update).await.unwrap();
    }
}

async fn retention(rib_tx: &mpsc::Sender<RibUpdate>, peer: PeerId) -> PeerRetention {
    let (reply, response) = oneshot::channel();
    rib_tx
        .send(RibUpdate::QueryPeerRetention { peer, reply })
        .await
        .unwrap();
    response.await.unwrap()
}

async fn loc_rib_count(rib_tx: &mpsc::Sender<RibUpdate>) -> usize {
    let (reply, response) = oneshot::channel();
    rib_tx
        .send(RibUpdate::QueryLocRibCount { reply })
        .await
        .unwrap();
    response.await.unwrap()
}

/// Whether any update queued so far carries the family's End-of-RIB.
async fn end_of_rib_sent(
    rib_tx: &mpsc::Sender<RibUpdate>,
    rx: &mut mpsc::Receiver<OutboundRouteUpdate>,
) -> bool {
    loc_rib_count(rib_tx).await;
    let mut sent = false;
    while let Ok(update) = rx.try_recv() {
        sent |= update.end_of_rib.contains(&FAMILY);
    }
    sent
}

fn presence_events(mgr: &PeerManager, event_type: SessionLifecycleEventType) -> usize {
    mgr.session_event_history
        .iter()
        .filter(|event| event.event_type == event_type && event.peer == MEMBER)
        .count()
}

/// Retain the member once: accepted, its OPEN validated, `octets` routes
/// retained by a GR end, then idle after a session that reported `end`.
/// Returns its handle.
async fn retained_member(
    mgr: &mut PeerManager,
    rib_tx: &mpsc::Sender<RibUpdate>,
    end: SessionEndRetention,
) -> PeerId {
    let _client = accept(mgr).await;
    let peer = open_validated(mgr).await;
    let (tx, _rx) = mpsc::channel(16);
    send_all(
        rib_tx,
        session(
            peer,
            1,
            MEMBER_ASN,
            end.ours_for.is_some(),
            false,
            false,
            tx,
        ),
    )
    .await;
    send_all(rib_tx, [announce(peer, 1, [1, 2, 3])]).await;
    let last = if end.theirs {
        graceful_end(peer, 1)
    } else {
        RibUpdate::PeerDown {
            peer,
            session_id: 1,
        }
    };
    send_all(rib_tx, [last]).await;
    idle(mgr, end).await;
    settle(mgr).await;
    assert_eq!(mgr.dynamic_peer_count, 1, "the member is retained");
    peer
}

/// The ticket's shape: a GR member drops, the RIB retains its routes, and it
/// reconnects inside the restart time. The reconnect is the same RIB peer
/// and the same managed neighbor (no second `PEER_ADDED`), so its
/// End-of-RIB ends the retention: the route it re-sent stays, the rest are
/// swept. Its session's own end, which reports that it reached Established,
/// then decides, not the old retention. Red proof: deleting the member at
/// idle purges the retained routes at once and gives the reconnect a new
/// handle; resuming the old retention regardless keeps it past a Hard Reset.
#[tokio::test]
async fn retained_member_reconnects_as_the_same_peer_and_its_eor_ends_retention() {
    let (mut mgr, rib_tx, rib_task) = manager_with_rib();
    let peer = retained_member(&mut mgr, &rib_tx, THEIRS).await;
    assert_eq!(
        retention(&rib_tx, peer).await.stale_routes,
        3,
        "the RIB still retains the member's routes"
    );
    assert_eq!(loc_rib_count(&rib_tx).await, 3);

    let _second = accept(&mut mgr).await;
    assert_eq!(mgr.dynamic_peer_count, 1, "the reconnect reuses that slot");
    assert_eq!(
        presence_events(&mgr, SessionLifecycleEventType::PeerAdded),
        1
    );
    assert_eq!(
        open_validated(&mut mgr).await,
        peer,
        "it resumes the same handle"
    );
    let (tx, _rx) = mpsc::channel(16);
    send_all(
        &rib_tx,
        session(peer, 2, MEMBER_ASN, false, true, false, tx),
    )
    .await;
    send_all(
        &rib_tx,
        [
            announce(peer, 2, [1]),
            RibUpdate::EndOfRib {
                peer,
                session_id: 2,
                afi: FAMILY.0,
                safi: FAMILY.1,
            },
        ],
    )
    .await;
    assert_eq!(retention(&rib_tx, peer).await.stale_routes, 0);
    assert_eq!(
        loc_rib_count(&rib_tx).await,
        1,
        "End-of-RIB swept what the member did not re-send"
    );
    assert_eq!(mgr.dynamic_peer_count, 1);
    assert_eq!(
        presence_events(&mgr, SessionLifecycleEventType::PeerRemoved),
        0
    );

    // The reconnect's own end decides: it reached Established, so the old
    // retention is not restored, and a Hard Reset end holds nothing.
    idle(&mut mgr, HARD_RESET).await;
    assert!(mgr.retained_dynamic.is_empty());
    assert_eq!(mgr.dynamic_peer_count, 0);
    assert_eq!(
        presence_events(&mgr, SessionLifecycleEventType::PeerRemoved),
        1
    );
    rib_task.abort();
}

/// A member that never returns is deleted once both retentions lapse: the
/// RIB's GR timer sweeps its routes, and as our helper it may hold ours for
/// the window its session reported plus a hold time; then its identity is
/// released, its slot freed, and its `PEER_REMOVED` published. Red proof:
/// deleting at idle purges the routes before their restart time; keeping the
/// member past both windows never frees it.
#[tokio::test(start_paused = true)]
async fn retained_member_that_never_returns_is_deleted_after_both_retentions() {
    let (mut mgr, rib_tx, rib_task) = manager_with_rib();
    let _first = accept(&mut mgr).await;
    let peer = open_validated(&mut mgr).await;
    let hold = u64::from(mgr.peers[&key(MEMBER)].transport_config.peer.hold_time);
    let (tx, _rx) = mpsc::channel(16);
    send_all(
        &rib_tx,
        session(peer, 1, MEMBER_ASN, true, false, false, tx),
    )
    .await;
    send_all(&rib_tx, [announce(peer, 1, 1..=3), graceful_end(peer, 1)]).await;
    let ended = tokio::time::Instant::now();

    idle(&mut mgr, BOTH).await;
    settle(&mut mgr).await;
    let retained = retention(&rib_tx, peer).await;
    assert_eq!(retained.stale_routes, 3);
    assert_eq!(
        mgr.next_retained_dynamic_check(),
        retained.next_deadline,
        "checked again at the RIB's GR timer"
    );

    // The GR timer sweeps the routes; the member may still hold ours.
    tokio::time::sleep_until(ended + Duration::from_secs(121)).await;
    assert_eq!(retention(&rib_tx, peer).await.stale_routes, 0);
    settle(&mut mgr).await;
    assert_eq!(mgr.dynamic_peer_count, 1, "kept while it may hold ours");
    assert_eq!(
        mgr.next_retained_dynamic_check(),
        Some(ended + Duration::from_secs(120 + hold))
    );
    assert!(peer.is_live());

    tokio::time::sleep_until(ended + Duration::from_secs(120 + hold + 1)).await;
    settle(&mut mgr).await;
    assert_eq!(mgr.dynamic_peer_count, 0, "deleted once both have lapsed");
    assert_eq!(mgr.next_retained_dynamic_check(), None);
    assert!(!mgr.rib_peers.contains_key(&key(MEMBER)));
    assert_eq!(
        presence_events(&mgr, SessionLifecycleEventType::PeerRemoved),
        1
    );
    loc_rib_count(&rib_tx).await;
    assert!(!peer.is_live(), "its identity is released");
    rib_task.abort();
}

/// A member whose own routes are the last thing to lapse is deleted by the
/// retention check that finds them gone, with no hold of ours left to wait
/// for. Red proof: clearing the check time before the deletion leaves the
/// member retained, and its slot used, until it reconnects.
#[tokio::test(start_paused = true)]
async fn retained_member_is_deleted_when_its_own_routes_lapse_last() {
    let (mut mgr, rib_tx, rib_task) = manager_with_rib();
    let peer = retained_member(&mut mgr, &rib_tx, THEIRS).await;

    tokio::time::sleep(Duration::from_secs(121)).await;
    assert_eq!(retention(&rib_tx, peer).await.stale_routes, 0);
    settle(&mut mgr).await;

    assert!(mgr.retained_dynamic.is_empty());
    assert_eq!(mgr.dynamic_peer_count, 0, "its slot is free");
    loc_rib_count(&rib_tx).await;
    assert!(!peer.is_live(), "its identity is released");
    rib_task.abort();
}

/// LAN-2741's shape through the real path: an ORF-gated GR helper goes idle
/// with nothing retained on our side, and reconnects. The helper may still
/// hold our routes stale and drops them at our End-of-RIB, so the
/// reconnect's End-of-RIB waits for the gated table as a configured
/// neighbor's does. Red proof: deleting the member at idle forgets that, and
/// the End-of-RIB goes out at once.
#[tokio::test]
async fn retained_helper_reconnect_keeps_its_orf_end_of_rib_hold() {
    let (mut mgr, rib_tx, rib_task) = manager_with_rib();
    let _first = accept(&mut mgr).await;
    let peer = open_validated(&mut mgr).await;
    let (tx, _rx) = mpsc::channel(16);
    send_all(&rib_tx, session(peer, 1, MEMBER_ASN, true, false, true, tx)).await;
    send_all(
        &rib_tx,
        [RibUpdate::PeerDown {
            peer,
            session_id: 1,
        }],
    )
    .await;

    idle(&mut mgr, OURS).await;
    let _second = accept(&mut mgr).await;
    let resumed = open_validated(&mut mgr).await;
    let (tx, mut rx) = mpsc::channel(16);
    send_all(
        &rib_tx,
        session(resumed, 2, MEMBER_ASN, true, false, true, tx),
    )
    .await;
    assert!(
        !end_of_rib_sent(&rib_tx, &mut rx).await,
        "the ORF-gated End-of-RIB waits for the gated table"
    );
    send_all(
        &rib_tx,
        [RibUpdate::RouteRefreshRequest {
            queued: Arc::default(),
            peer: resumed,
            session_id: 2,
            afi: FAMILY.0,
            safi: FAMILY.1,
        }],
    )
    .await;
    assert!(
        end_of_rib_sent(&rib_tx, &mut rx).await,
        "the refresh's table carries the held End-of-RIB"
    );
    rib_task.abort();
}

/// A connection from the retained address that never sends an OPEN resumes
/// nothing: its slot names no RIB peer, and when it goes idle the retention
/// stands exactly as it was, deadlines included, so a scanner cannot extend
/// it. Red proof: reusing the resolved slot before the OPEN, or dropping the
/// retention at the reconnect, renews the window at the second idle.
#[tokio::test(start_paused = true)]
async fn unvalidated_reconnect_leaves_the_retention_unchanged() {
    let (mut mgr, rib_tx, rib_task) = manager_with_rib();
    let peer = retained_member(&mut mgr, &rib_tx, BOTH).await;
    let before = &mgr.retained_dynamic[&key(MEMBER)];
    let (retained_at, ours_until) = (before.retained_at, before.ours_until);
    assert!(ours_until.is_some());

    tokio::time::advance(Duration::from_secs(100)).await;
    let _probe = accept(&mut mgr).await;
    assert_eq!(
        mgr.peers[&key(MEMBER)].transport_config.rib_peer.get(),
        None,
        "no RIB peer before an OPEN validates"
    );
    assert_eq!(mgr.dynamic_peer_count, 1);
    idle(&mut mgr, NOTHING).await;
    let after = &mgr.retained_dynamic[&key(MEMBER)];
    assert_eq!(after.retained_at, retained_at);
    assert_eq!(after.ours_until, ours_until, "the deadline is unchanged");
    assert!(after.theirs);
    assert_eq!(mgr.rib_peer_of(&key(MEMBER)), peer);
    assert_eq!(mgr.dynamic_peer_count, 1);
    settle(&mut mgr).await;
    assert_eq!(retention(&rib_tx, peer).await.stale_routes, 3);
    rib_task.abort();
}

/// Enable removes a disabled reconnect of a retained member as its own close
/// would: the retention it waited on stands, with its slot. Red proof:
/// starting the session instead leaves the reconnect in the inventory.
#[tokio::test]
async fn enabling_a_disabled_reconnect_leaves_the_retention_unchanged() {
    let (mut mgr, rib_tx, rib_task) = manager_with_rib();
    let peer = retained_member(&mut mgr, &rib_tx, OURS).await;
    let ours_until = mgr.retained_dynamic[&key(MEMBER)].ours_until;
    let _probe = accept(&mut mgr).await;
    mgr.disable_peer(key(MEMBER), None).await.unwrap();
    mgr.drain_ready_session_notifications(None).await;
    assert!(mgr.peers.contains_key(&key(MEMBER)));

    mgr.enable_peer(key(MEMBER)).await.unwrap();
    // The session has answered its `Start` once it answers this.
    let _ = mgr.peers[&key(MEMBER)].handle().query_state().await;
    mgr.drain_ready_session_notifications(None).await;
    assert!(mgr.peers.is_empty(), "the reconnect leaves the inventory");
    let after = &mgr.retained_dynamic[&key(MEMBER)];
    assert_eq!(after.ours_until, ours_until, "the deadline is unchanged");
    assert!(after.check_at.is_some(), "the retention is checked again");
    assert_eq!(mgr.rib_peer_of(&key(MEMBER)), peer);
    assert_eq!(mgr.dynamic_peer_count, 1, "one slot, held by the retention");
    rib_task.abort();
}

/// A reconnect from another AS at the address, as on an accept-any range,
/// is another speaker: its session takes a new handle, and what was
/// retained for the last one is purged and its identity released. Red
/// proof: resuming the handle whatever the AS hands the new speaker the old
/// one's stale routes.
#[tokio::test]
async fn reconnect_from_another_as_does_not_inherit_the_retained_routes() {
    let (mut mgr, rib_tx, rib_task) = manager_with_rib();
    let peer = retained_member(&mut mgr, &rib_tx, THEIRS).await;
    assert_eq!(retention(&rib_tx, peer).await.stale_routes, 3);
    let _second = accept(&mut mgr).await;
    let other = open_from(&mut mgr, 65099).await;
    assert_ne!(other, peer, "another AS gets its own handle");
    assert!(mgr.retained_dynamic.is_empty());
    assert_eq!(
        mgr.dynamic_peer_count, 1,
        "the live neighbor keeps the slot"
    );
    let (tx, _rx) = mpsc::channel(16);
    send_all(&rib_tx, session(other, 2, 65099, false, true, false, tx)).await;
    assert_eq!(retention(&rib_tx, other).await.stale_routes, 0);
    assert_eq!(retention(&rib_tx, peer).await.stale_routes, 0);
    assert_eq!(
        loc_rib_count(&rib_tx).await,
        0,
        "the old speaker's routes are purged"
    );
    assert!(!peer.is_live(), "its identity is released");
    rib_task.abort();
}

/// A member with nothing retained either way, as after a Hard Reset, is
/// deleted at idle, as before; and a range removal deletes a retained one
/// with no RIB query. Red proof: without the admission re-check the
/// retained member outlives its range.
#[tokio::test]
async fn unretained_member_goes_at_idle_and_a_removed_range_takes_a_retained_one() {
    let (mut mgr, rib_tx, rib_task) = manager_with_rib();
    let _first = accept(&mut mgr).await;
    let peer = open_validated(&mut mgr).await;
    let (tx, _rx) = mpsc::channel(16);
    send_all(
        &rib_tx,
        session(peer, 1, MEMBER_ASN, true, false, false, tx),
    )
    .await;
    send_all(
        &rib_tx,
        [RibUpdate::PeerDown {
            peer,
            session_id: 1,
        }],
    )
    .await;
    idle(&mut mgr, NOTHING).await;
    assert_eq!(mgr.dynamic_peer_count, 0);
    assert!(mgr.retained_dynamic.is_empty());

    let peer = retained_member(&mut mgr, &rib_tx, THEIRS).await;
    mgr.delete_dynamic_range("127.0.0.0/8").unwrap();
    assert!(mgr.retention.admission_dirty);
    assert_eq!(mgr.release_unadmitted_retained_dynamic(), 1);
    assert_eq!(mgr.dynamic_peer_count, 0);
    assert_eq!(retention(&rib_tx, peer).await.stale_routes, 0);
    rib_task.abort();
}

/// A reset member's routes are retained for the range that accepts it next.
/// Its running session still names the range that accepted it.
#[tokio::test]
async fn a_reset_member_of_a_narrowed_range_is_retained_in_the_new_range() {
    let (mut mgr, _rib_tx, rib_task) = manager_with_rib();
    let mut client = accept(&mut mgr).await;
    establish_restarting(&mut mgr, &mut client).await;
    let accepted = mgr.peers[&key(MEMBER)].accepted_dynamic_range.clone();
    mgr.current_config.dynamic_neighbors[0].prefix = "127.0.0.0/28".into();
    mgr.dynamic_ranges = PeerManager::parse_dynamic_ranges(&mgr.current_config);
    let range = mgr.dynamic_ranges[0].accepted_attribution();
    assert_ne!(accepted.as_ref(), Some(&range));
    let target = rustbgpd_api::peer_types::DynamicRangeTarget {
        addr: range.addr,
        prefix_len: range.prefix_len,
        peer_group: range.peer_group.clone(),
    };

    let outcome = mgr
        .bounce_dynamic_peers_for_ranges(&[target], &[], u64::MAX)
        .await;

    assert_eq!(outcome.signaled, 1, "{outcome:?}");
    assert_eq!(mgr.peers[&key(MEMBER)].accepted_dynamic_range, accepted);
    drop_until_idle(&mut mgr, client).await;
    assert_eq!(mgr.retained_dynamic[&key(MEMBER)].accepted, range);
    rib_task.abort();
}

/// A retained member has no session to reset. A purge of its group leaves it
/// waiting; it takes the new settings when it reconnects.
#[tokio::test]
async fn a_group_purge_leaves_a_retained_member_waiting() {
    let (mut mgr, rib_tx, rib_task) = manager_with_rib();
    let peer = retained_member(&mut mgr, &rib_tx, THEIRS).await;
    let signaled = mgr.purge_dynamic_group_inheritors("ix-members").await;
    assert!(signaled.unwrap().is_empty());
    assert!(mgr.retained_dynamic.contains_key(&key(MEMBER)));
    assert_eq!(retention(&rib_tx, peer).await.stale_routes, 3);
    rib_task.abort();
}

/// Releasing unadmitted idle members when the member's range is gone
/// deletes a retained member at once.
#[tokio::test]
async fn idle_release_without_the_range_deletes_a_retained_member_at_once() {
    let (mut mgr, rib_tx, rib_task) = manager_with_rib();
    let peer = retained_member(&mut mgr, &rib_tx, THEIRS).await;
    mgr.dynamic_ranges.clear();
    assert_eq!(mgr.release_unadmitted_idle_dynamic().await, 1);
    assert_eq!(mgr.dynamic_peer_count, 0);
    assert_eq!(mgr.next_retained_dynamic_check(), None);
    assert_eq!(retention(&rib_tx, peer).await.stale_routes, 0);
    rib_task.abort();
}

/// A committed range deletion retires stale routes before confirmation,
/// but a disabled member's operator state is still needed for an undo.
#[tokio::test]
async fn idle_release_without_the_range_during_confirmation() {
    use rustbgpd_api::peer_types::ConfiguredOwnerPublicationOperation as Publication;

    let (mut mgr, rib_tx, rib_task) = manager_with_rib();
    let peer = retained_member(&mut mgr, &rib_tx, THEIRS).await;
    settle(&mut mgr).await;
    assert!(mgr.next_retained_dynamic_check().unwrap() > tokio::time::Instant::now());
    let sibling = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 10));
    let _client = accept_at(&mut mgr, sibling).await;
    mgr.disable_peer(key(sibling), None).await.unwrap();

    let trial = mgr
        .configured_owner_publication(Publication::Begin)
        .await
        .unwrap();
    let mut next = mgr.current_config.clone();
    next.dynamic_neighbors.clear();
    mgr.stage_transaction_config(next, TransactionConfigScope::Full)
        .await
        .unwrap();
    let (tx, rx) = mpsc::channel(4);
    mgr.rx = rx;
    let (internal, rx) = mpsc::channel(1);
    mgr.internal_rx = Some(rx);
    let task = tokio::spawn(mgr.run());
    let (reply, commit) = oneshot::channel();
    tx.send(PeerManagerCommand::CommitConfigSnapshotStage { reply })
        .await
        .unwrap();
    commit.await.unwrap().unwrap();
    let (reply, published) = oneshot::channel();
    tx.send(PeerManagerCommand::ConfiguredOwnerPublication {
        operation: Publication::Publish(trial),
        reply,
    })
    .await
    .unwrap();
    published.await.unwrap().unwrap();
    let members = || async {
        let (reply, list) = oneshot::channel();
        tx.send(PeerManagerCommand::ListPeers { reply })
            .await
            .unwrap();
        list.await.unwrap()
    };
    let pending = members().await;
    assert_eq!(pending.len(), 1);
    assert!(!pending[0].enabled);
    assert_eq!(retention(&rib_tx, peer).await.stale_routes, 0);

    let (reply, finished) = oneshot::channel();
    internal
        .send(InternalCommand::FinishTransactionLimits {
            trial,
            restore: false,
            reply,
        })
        .await
        .unwrap();
    assert_eq!(finished.await.unwrap(), "");
    assert!(members().await.is_empty());
    task.abort();
    rib_task.abort();
}

/// While a transaction snapshot is staged, its ranges do not delete a
/// retained member: a rollback could not bring it back. Commit or rollback
/// decides. Red proof: deleting under the staged ranges loses the member
/// the rollback restores the range for.
#[tokio::test]
async fn staged_ranges_do_not_delete_a_retained_member() {
    let (mut mgr, rib_tx, rib_task) = manager_with_rib();
    retained_member(&mut mgr, &rib_tx, THEIRS).await;
    let ranges = std::mem::take(&mut mgr.dynamic_ranges);
    mgr.config_snapshot_staged = true;
    mgr.retained_dynamic.get_mut(&key(MEMBER)).unwrap().check_at =
        Some(tokio::time::Instant::now());
    settle(&mut mgr).await;
    assert_eq!(mgr.dynamic_peer_count, 1, "kept while staged");
    assert!(mgr.retention.admission_dirty);

    // Rollback restores the range; the re-check keeps the member.
    mgr.dynamic_ranges = ranges;
    mgr.config_snapshot_staged = false;
    assert_eq!(mgr.release_unadmitted_retained_dynamic(), 0);
    assert_eq!(mgr.dynamic_peer_count, 1);
    rib_task.abort();
}

/// A static neighbor added at a retained member's address is a new
/// neighbor: the member is deleted once the add succeeds, and the neighbor
/// gets its own handle and counters. Red proof: without the deletion the
/// static neighbor runs on the member's handle and retained routes.
#[tokio::test]
async fn static_neighbor_at_a_retained_address_replaces_the_member() {
    let (mut mgr, rib_tx, rib_task) = manager_with_rib();
    let peer = retained_member(&mut mgr, &rib_tx, THEIRS).await;
    mgr.add_peer(make_config(MEMBER, MEMBER_ASN)).await.unwrap();
    assert_eq!(mgr.dynamic_peer_count, 0);
    assert!(mgr.retained_dynamic.is_empty());
    assert_ne!(
        mgr.rib_peer_of(&key(MEMBER)),
        peer,
        "the static neighbor has its own handle"
    );
    assert_eq!(retention(&rib_tx, peer).await.stale_routes, 0);
    rib_task.abort();
}

/// A retained member whose routes the RIB retains keeps its place under
/// `dynamic_neighbor_limit`: at the limit another address is refused, and
/// the member's reconnect is admitted into the place it holds. One kept
/// only while it may hold our routes gives its place to a new address.
#[tokio::test]
async fn retained_members_and_the_limit() {
    let other = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 10));
    let (mut mgr, rib_tx, rib_task) = manager_with_rib();
    mgr.dynamic_neighbor_limit = 1;
    retained_member(&mut mgr, &rib_tx, THEIRS).await;
    let _refused = accept_at(&mut mgr, other).await;
    assert!(mgr.peers.is_empty(), "the limit refuses another address");
    let _client = accept(&mut mgr).await;
    assert_eq!(mgr.dynamic_peer_count, 1);
    rib_task.abort();

    let (mut mgr, rib_tx, rib_task) = manager_with_rib();
    mgr.dynamic_neighbor_limit = 1;
    let peer = retained_member(&mut mgr, &rib_tx, OURS).await;
    let _admitted = accept_at(&mut mgr, other).await;
    assert!(
        mgr.peers.contains_key(&key(other)),
        "the ours-only member gave way"
    );
    assert!(mgr.retained_dynamic.is_empty());
    assert_eq!(mgr.dynamic_peer_count, 1);
    loc_rib_count(&rib_tx).await;
    assert!(!peer.is_live());
    rib_task.abort();
}

/// However many members are due, a check is one batched RIB query, sent
/// without waiting in the actor; an unanswered query backs off,
/// doubling. Here five members go idle against a RIB that does not answer.
/// Red proof: a query per member, or a fixed retry, fails the counts.
#[tokio::test(start_paused = true)]
async fn due_members_share_one_query_and_an_unanswered_one_backs_off() {
    let (rib_tx, mut rib_rx) = mpsc::channel(64);
    let mut mgr = manager_on(rib_tx);
    let members: Vec<IpAddr> = (20..25)
        .map(|octet| IpAddr::V4(Ipv4Addr::new(127, 0, 0, octet)))
        .collect();
    let mut clients = Vec::new();
    for &member in &members {
        clients.push(accept_at(&mut mgr, member).await);
        let managed = &mgr.peers[&key(member)];
        managed
            .transport_config
            .rib_peer
            .resolve(|| PeerEndpoint::new(member, None, None), MEMBER_ASN);
        managed.handle().publish_session_end_retention(THEIRS);
        let session_id = managed.session_id();
        mgr.handle_session_notification(SessionNotification::BackToIdle {
            session_id,
            role: SessionRole::Primary,
            peer_addr: member,
        })
        .await;
    }
    assert_eq!(mgr.retained_dynamic.len(), 5);
    while let Ok(update) = rib_rx.try_recv() {
        assert!(
            !matches!(update, RibUpdate::QueryPeerRetentions { .. }),
            "idle never waits on the RIB"
        );
    }

    let mut retry = Duration::from_secs(1);
    for _ in 0..3 {
        mgr.check_due_retained_dynamic();
        let pass = mgr.retention.pass.as_mut().expect("one pass");
        let mut held_replies = Vec::new();
        let mut queries = 0;
        while let Some(update) = tokio::time::timeout(Duration::from_millis(1), rib_rx.recv())
            .await
            .ok()
            .flatten()
        {
            if let RibUpdate::QueryPeerRetentions { peers, reply } = update {
                assert_eq!(peers.len(), 5);
                queries += 1;
                held_replies.push(reply);
            }
        }
        assert_eq!(queries, 1, "one query for every due member");
        let answer = (&mut pass.answer).await.unwrap();
        let unanswered = tokio::time::Instant::now();
        mgr.finish_retention_pass(answer);
        assert_eq!(mgr.next_retained_dynamic_check(), Some(unanswered + retry));
        tokio::time::sleep_until(unanswered + retry).await;
        retry *= 2;
        drop(held_replies);
    }
    // No answer yet, but the RIB may retain their routes, so no new address
    // evicts them: each is still listed as holding its routes.
    let series = retention_series(&mgr);
    assert_eq!(series.len(), 5, "{series:?}");
    assert!(
        series
            .iter()
            .all(|(_, _, retention, _)| retention == "its_routes"),
        "{series:?}"
    );
    drop(clients);
}

/// An answer about an earlier retention of the address does not apply to a
/// newer one: here the member was deleted and retained anew while the query
/// was out, and the answer that nothing is retained must not delete the new
/// retention. Red proof: matching the answer by address alone deletes it.
#[tokio::test]
async fn an_answer_about_an_earlier_retention_is_ignored() {
    let (rib_tx, mut rib_rx) = mpsc::channel(64);
    let mut mgr = manager_on(rib_tx);
    let _client = accept(&mut mgr).await;
    mgr.peers[&key(MEMBER)]
        .transport_config
        .rib_peer
        .resolve(|| PeerEndpoint::new(MEMBER, None, None), MEMBER_ASN);
    idle(&mut mgr, THEIRS).await;
    mgr.check_due_retained_dynamic();
    let reply = loop {
        if let RibUpdate::QueryPeerRetentions { reply, .. } = rib_rx.recv().await.unwrap() {
            break reply;
        }
    };
    let _ = reply.send(vec![PeerRetention {
        stale_routes: 0,
        next_deadline: None,
    }]);
    let pass = mgr.retention.pass.as_mut().expect("one pass");
    let answer = (&mut pass.answer).await.unwrap();

    // Meanwhile the address was retained anew.
    let newer = mgr.retained_dynamic.get_mut(&key(MEMBER)).unwrap();
    newer.retained_at += Duration::from_millis(1);
    let check_at = newer.check_at;
    mgr.finish_retention_pass(answer);
    let newer = &mgr.retained_dynamic[&key(MEMBER)];
    assert!(newer.theirs, "the newer retention still holds the routes");
    assert_eq!(newer.check_at, check_at);
    assert_eq!(mgr.dynamic_peer_count, 1);
}

/// Complete the member's handshake from `asn` over `client` with a GR
/// capability that lists no family (a helper only, FRR's default), then
/// deliver the session's notifications as the run loop would.
async fn establish_from(mgr: &mut PeerManager, client: &mut TcpStream, asn: u32) {
    establish_at(mgr, MEMBER, client, asn).await;
}

pub(super) async fn exchange_open(client: &mut TcpStream, asn: u32) {
    use super::collision::{read_bgp_message, send_bgp_message};
    let mut buf = BytesMut::new();
    assert!(matches!(
        read_bgp_message(client, &mut buf).await,
        Message::Open(_)
    ));
    send_bgp_message(client, &Message::Open(helper_open(asn))).await;
    assert!(matches!(
        read_bgp_message(client, &mut buf).await,
        Message::Keepalive
    ));
    send_bgp_message(client, &Message::Keepalive).await;
}

async fn establish_at(mgr: &mut PeerManager, addr: IpAddr, client: &mut TcpStream, asn: u32) {
    exchange_open(client, asn).await;
    tokio::time::timeout(Duration::from_secs(5), async {
        while !mgr.peers[&key(addr)].handle().is_established() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the session establishes");
    while let Ok(notification) = mgr.session_notify_rx.try_recv() {
        mgr.handle_session_notification(notification).await;
    }
}

/// Close the client end and deliver the session's notifications until it
/// went idle, as the run loop would.
async fn drop_until_idle(mgr: &mut PeerManager, client: TcpStream) {
    drop(client);
    wait_until_member_leaves(mgr).await;
}

async fn wait_until_member_leaves(mgr: &mut PeerManager) {
    wait_until_member_at_leaves(mgr, MEMBER).await;
}

async fn wait_until_member_at_leaves(mgr: &mut PeerManager, address: IpAddr) {
    while mgr.peers.contains_key(&key(address)) {
        let notification =
            tokio::time::timeout(Duration::from_secs(5), mgr.session_notify_rx.recv())
                .await
                .expect("the session reports going idle")
                .unwrap();
        mgr.handle_session_notification(notification).await;
    }
}

/// The blocker's shape end to end, with the session's own report of its
/// end: a member whose OPEN carries a GR capability listing no family is
/// still our helper, so its transport loss keeps its identity for the
/// window it may hold our routes, and its counters. Its reconnect from the
/// same AS resumes both. Red proof: keying the hold of ours on listed
/// families deletes the member at idle.
#[tokio::test]
async fn helper_only_member_is_retained_from_its_sessions_own_end() {
    let (mut mgr, rib_tx, rib_task) = manager_with_rib();
    let mut client = accept(&mut mgr).await;
    establish_from(&mut mgr, &mut client, MEMBER_ASN).await;
    let peer = mgr.peers[&key(MEMBER)]
        .transport_config
        .rib_peer
        .get()
        .expect("the validated OPEN resolved its identity");
    drop_until_idle(&mut mgr, client).await;
    let retained = &mgr.retained_dynamic[&key(MEMBER)];
    assert!(!retained.theirs, "no family listed: nothing of theirs held");
    assert!(retained.ours_until.is_some(), "it may hold ours");
    assert_eq!(mgr.neighbor_counters[&key(MEMBER)].flaps(), 1);

    let mut client = accept(&mut mgr).await;
    establish_from(&mut mgr, &mut client, MEMBER_ASN).await;
    let live = &mgr.peers[&key(MEMBER)].transport_config;
    assert_eq!(
        live.rib_peer.get(),
        Some(peer),
        "it resumes the same handle"
    );
    assert_eq!(
        live.neighbor_counters.flaps(),
        1,
        "its fresh counter block continues the old"
    );
    drop(client);
    loc_rib_count(&rib_tx).await;
    rib_task.abort();
}

/// The member's OPEN from `asn`: graceful restart for IPv4 unicast with the
/// N bit, so its end is a restart whether its transport fails or its hold
/// timer expires (RFC 8538). The members here send no `KEEPALIVE` once
/// Established, so the hold time outlasts a pause of the test.
fn restarting_open(asn: u32) -> OpenMessage {
    OpenMessage {
        version: 4,
        my_as: u16::try_from(asn).unwrap(),
        hold_time: 90,
        bgp_identifier: Ipv4Addr::new(10, 0, 0, 2),
        capabilities: vec![
            Capability::MultiProtocol {
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
            },
            Capability::FourOctetAs { asn },
            Capability::GracefulRestart {
                restart_state: false,
                notification: true,
                restart_time: 120,
                families: vec![rustbgpd_wire::GracefulRestartFamily {
                    afi: Afi::Ipv4,
                    safi: Safi::Unicast,
                    forwarding_preserved: true,
                }],
            },
        ],
    }
}

/// Complete the member's handshake over `client` with [`restarting_open`].
async fn establish_restarting(mgr: &mut PeerManager, client: &mut TcpStream) {
    establish_restarting_at(mgr, client, MEMBER).await;
}

async fn establish_restarting_at(mgr: &mut PeerManager, client: &mut TcpStream, address: IpAddr) {
    establish_with_open(mgr, client, address, restarting_open(MEMBER_ASN)).await;
}

async fn establish_with_open(
    mgr: &mut PeerManager,
    client: &mut TcpStream,
    address: IpAddr,
    open: OpenMessage,
) {
    use super::collision::{read_bgp_message, send_bgp_message};
    let mut buf = BytesMut::new();
    assert!(matches!(
        read_bgp_message(client, &mut buf).await,
        Message::Open(_)
    ));
    send_bgp_message(client, &Message::Open(open)).await;
    assert!(matches!(
        read_bgp_message(client, &mut buf).await,
        Message::Keepalive
    ));
    send_bgp_message(client, &Message::Keepalive).await;
    tokio::time::timeout(Duration::from_secs(5), async {
        while !mgr.peers[&key(address)].handle().is_established() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the session establishes");
    while let Ok(notification) = mgr.session_notify_rx.try_recv() {
        mgr.handle_session_notification(notification).await;
    }
}

/// One UPDATE from the member announcing `count` /24s from `first`.
async fn announce_burst(client: &mut TcpStream, first: u8, count: u8) {
    announce_with_path(client, first, count, vec![MEMBER_ASN]).await;
}

async fn announce_with_path(client: &mut TcpStream, first: u8, count: u8, as_path: Vec<u32>) {
    use rustbgpd_wire::{
        AsPath, AsPathSegment, Ipv4NlriEntry, Ipv4Prefix, Ipv4UnicastMode, Origin, PathAttribute,
        UpdateMessage,
    };
    let nlri: Vec<_> = (0..count)
        .map(|index| Ipv4NlriEntry {
            path_id: 0,
            prefix: Ipv4Prefix::new(Ipv4Addr::new(10, first, index, 0), 24),
        })
        .collect();
    let update = UpdateMessage::build(
        &nlri,
        &[],
        &[
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(as_path)],
            }),
            PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
        ],
        true,
        false,
        Ipv4UnicastMode::Body,
    );
    super::collision::send_bgp_message(client, &Message::Update(update)).await;
}

/// Wait, bounded, until the RIB reports `done` for the member.
async fn until_retention(
    rib_tx: &mpsc::Sender<RibUpdate>,
    peer: PeerId,
    done: impl Fn(usize, PeerRetention) -> bool,
) -> (usize, PeerRetention) {
    let mut last = None;
    let reached = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let state = (loc_rib_count(rib_tx).await, retention(rib_tx, peer).await);
            if done(state.0, state.1) {
                return state;
            }
            last = Some(state);
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    reached.unwrap_or_else(|_| panic!("the RIB never reached the expected state: {last:?}"))
}

const HELD_ROWS: usize = 2 * rustbgpd_rib::ingest_budget::FLEET_BYPASS_ROWS;
const HELD_BURST: u8 = 80;

/// A graceful-restart member with one route installed whose next routes
/// wait for the fleet-wide ingest bound when its transport fails, so its
/// restart end is held behind them. The idle retirement's bounded shutdown
/// runs out and aborts the session, whose hand-off still waits for fleet
/// rows: the returned permit, which other sessions' input holds. Returns
/// the manager, its RIB lane and task, the permit and the member's handle.
pub(super) async fn member_with_held_end() -> (
    PeerManager,
    mpsc::Sender<RibUpdate>,
    tokio::task::JoinHandle<()>,
    tokio::sync::OwnedSemaphorePermit,
    PeerId,
) {
    let (rib_tx, rib_rx) = mpsc::channel(64);
    let (_query_tx, query_rx) = mpsc::channel(4);
    let rib_task =
        tokio::spawn(RibManager::new(rib_rx, query_rx, None, None, BgpMetrics::new()).run());
    let fleet = rustbgpd_rib::ingest_budget::FleetIngest::with_rows(HELD_ROWS);
    let mut mgr = manager_on(rib_tx.clone()).with_fleet_ingest(fleet.clone());
    let mut client = accept(&mut mgr).await;
    let mut open = restarting_open(MEMBER_ASN);
    open.hold_time = 3;
    establish_with_open(&mut mgr, &mut client, MEMBER, open).await;
    let peer = mgr.peers[&key(MEMBER)]
        .transport_config
        .rib_peer
        .get()
        .expect("the validated OPEN resolved its identity");
    announce_burst(&mut client, 0, 1).await;
    until_retention(&rib_tx, peer, |installed, _| installed == 1).await;

    // Other sessions' input holds every fleet row.
    let others = fleet
        .acquire(u32::try_from(HELD_ROWS).unwrap())
        .await
        .unwrap();
    announce_burst(&mut client, 1, HELD_BURST).await;
    // The session decoded the burst, so it now holds it for fleet rows and
    // reads nothing more: the transport loss is found by its hold timer.
    let counters = mgr.peers[&key(MEMBER)]
        .transport_config
        .neighbor_counters
        .clone();
    tokio::time::timeout(Duration::from_secs(5), async {
        while counters.updates_received() < 2 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the session reads the burst");
    drop_until_idle(&mut mgr, client).await;
    assert!(
        mgr.retained_dynamic[&key(MEMBER)].theirs,
        "the session ended under graceful restart"
    );
    (mgr, rib_tx, rib_task, others, peer)
}

/// A graceful-restart member's restart end is held behind routes waiting
/// for fleet rows when its session is aborted ([`member_with_held_end`]).
/// The member reconnects from the same AS before the rows return: the
/// reconnect inherits the retired session's registration, so its `PeerUp`
/// follows the held end, and the first route and the held burst are
/// retained as stale instead of reset. Red proof: with the reconnect naming
/// its predecessor only by id, its `PeerUp` resets the member's routes
/// ahead of the end, which is then discarded, and nothing is ever retained.
#[tokio::test]
async fn retained_reconnect_waits_for_the_last_sessions_held_end() {
    let (mut mgr, rib_tx, rib_task, others, peer) = member_with_held_end().await;

    let mut client = accept(&mut mgr).await;
    establish_restarting(&mut mgr, &mut client).await;
    let second = mgr.peers[&key(MEMBER)].session_id();
    drop(others);
    let all = 1 + usize::from(HELD_BURST);
    let (installed, retained) = until_retention(&rib_tx, peer, |installed, retention| {
        installed == all && retention.stale_routes == all
    })
    .await;
    assert_eq!((installed, retained.stale_routes), (all, all));
    tokio::time::timeout(Duration::from_secs(5), async {
        while mgr.peers[&key(MEMBER)]
            .handle()
            .rib_registration_owner(second)
            != Some(second)
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the reconnect registers once the held end is delivered");
    drop(client);
    rib_task.abort();
}

/// The retention check due at once after the member above goes idle runs
/// while its restart end is still held ([`member_with_held_end`]). The
/// check waits for the retired session's hand-off within its own bound, so
/// it never reads the member's routes as unretained before the end that
/// retains them; one that runs out backs off and keeps the retention.
/// Once the rows return, the RIB retains every route under the same
/// identity and the next check finds them. Red proof: a query sent without
/// waiting reaches the RIB first, reads no retained route, and clears the
/// retention, which leaves the member evictable.
#[tokio::test]
async fn retention_check_waits_for_the_last_sessions_held_end() {
    let (mut mgr, rib_tx, rib_task, others, peer) = member_with_held_end().await;

    // Only the check's own bound moves the clock from here on.
    tokio::time::pause();
    mgr.check_due_retained_dynamic();
    let pass = mgr.retention.pass.as_mut().expect("the member is checked");
    let answer = (&mut pass.answer).await.unwrap();
    let read = format!("{answer:?}");
    let asked = pass.asked.load(std::sync::atomic::Ordering::Acquire);
    mgr.finish_retention_pass(answer);
    let retained = &mgr.retained_dynamic[&key(MEMBER)];
    assert!(
        retained.theirs,
        "the check read the routes before the held end retained them: {read}"
    );
    assert!(
        !asked,
        "its bound ran out waiting for the hand-off, not the RIB"
    );
    assert!(
        !mgr.has_evictable_retained_dynamic(),
        "a member whose routes may be retained keeps its slot"
    );
    let retry = retained.check_at.expect("the unanswered check backs off");

    drop(others);
    let all = 1 + usize::from(HELD_BURST);
    until_retention(&rib_tx, peer, |installed, retention| {
        installed == all && retention.stale_routes == all
    })
    .await;
    tokio::time::sleep_until(retry).await;
    settle(&mut mgr).await;
    let retained = &mgr.retained_dynamic[&key(MEMBER)];
    assert!(retained.theirs, "the next check finds the retained routes");
    assert!(retained.theirs_until.is_some());
    assert_eq!(retained.slot.get(), Some(peer), "under the same identity");
    rib_task.abort();
}

/// A retained member's reconnect is a replacement of its last session,
/// which the peer manager retired when it went idle: the reconnect's
/// `PeerUp` names it, and the member's first session names none. The
/// managed configuration, which is compared across reloads, stays unmarked.
/// Red proof: without the id on the reconnect's configuration its `PeerUp`
/// names nothing.
#[tokio::test]
async fn retained_reconnect_names_the_members_last_session() {
    let (rib_tx, mut rib_rx) = mpsc::channel(4096);
    let mut mgr = manager_on(rib_tx);
    let mut client = accept(&mut mgr).await;
    establish_from(&mut mgr, &mut client, MEMBER_ASN).await;
    let first = mgr.peers[&key(MEMBER)].session_id();
    drop_until_idle(&mut mgr, client).await;
    assert_eq!(mgr.retained_dynamic[&key(MEMBER)].last_session, Some(first));

    let mut client = accept(&mut mgr).await;
    establish_from(&mut mgr, &mut client, MEMBER_ASN).await;
    let managed = &mgr.peers[&key(MEMBER)];
    let second = managed.session_id();
    assert_eq!(managed.transport_config.supersedes_session, None);
    let mut named = Vec::new();
    while let Ok(update) = rib_rx.try_recv() {
        if let RibUpdate::PeerUp {
            session_id,
            supersedes,
            ..
        } = update
        {
            named.push((session_id, supersedes.map(std::num::NonZeroU64::get)));
        }
    }
    assert_eq!(named, [(first, None), (second, Some(first))]);
    drop(client);
}

/// A reconnect from another AS starts its counters at zero, as a new
/// neighbor does, while the same AS continues them. Red proof: handing the
/// reconnect the retained counter block carries the old speaker's counts.
#[tokio::test]
async fn reconnect_from_another_as_counts_afresh() {
    let (mut mgr, rib_tx, rib_task) = manager_with_rib();
    let mut client = accept(&mut mgr).await;
    establish_from(&mut mgr, &mut client, MEMBER_ASN).await;
    drop_until_idle(&mut mgr, client).await;
    assert_eq!(mgr.neighbor_counters[&key(MEMBER)].flaps(), 1);

    let mut client = accept(&mut mgr).await;
    establish_from(&mut mgr, &mut client, 65099).await;
    assert!(mgr.retained_dynamic.is_empty());
    assert_eq!(mgr.neighbor_counters[&key(MEMBER)].flaps(), 0);
    assert_eq!(
        mgr.peers[&key(MEMBER)]
            .transport_config
            .neighbor_counters
            .flaps(),
        0
    );
    drop(client);
    loc_rib_count(&rib_tx).await;
    rib_task.abort();
}

/// An in-range connection refused before its session starts, here for a
/// missing peer group, does not evict a neighbor kept while it may hold our
/// routes. Red proof: evicting at the limit check loses the member to a
/// connection that is dropped anyway.
#[tokio::test]
async fn a_refused_accept_evicts_nothing() {
    let other = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 10));
    let (mut mgr, rib_tx, rib_task) = manager_with_rib();
    mgr.dynamic_neighbor_limit = 1;
    retained_member(&mut mgr, &rib_tx, OURS).await;
    mgr.current_config.peer_groups.clear();
    let _refused = accept_at(&mut mgr, other).await;
    assert!(mgr.peers.is_empty(), "the connection is refused");
    assert!(mgr.retained_dynamic.contains_key(&key(MEMBER)));
    assert_eq!(mgr.dynamic_peer_count, 1);
    rib_task.abort();
}

/// A reconnect reset before its OPEN, here by an operator reset, never
/// reached Established, as its session's own end report says: the
/// retention it waited on stands unchanged and keeps its owner, so the
/// retained handle is neither orphaned nor its routes left behind. Red
/// proof: reporting every session end as Established drops the retention,
/// leaving the old handle live with its stale routes and no owner.
#[tokio::test]
async fn reconnect_reset_before_its_open_leaves_the_retention() {
    let (mut mgr, rib_tx, rib_task) = manager_with_rib();
    let peer = retained_member(&mut mgr, &rib_tx, THEIRS).await;
    let retained_at = mgr.retained_dynamic[&key(MEMBER)].retained_at;

    let _client = accept(&mut mgr).await;
    mgr.reset_peer(key(MEMBER), None).await.unwrap();
    while mgr.peers.contains_key(&key(MEMBER)) {
        let notification =
            tokio::time::timeout(Duration::from_secs(5), mgr.session_notify_rx.recv())
                .await
                .expect("the reset session reports going idle")
                .unwrap();
        mgr.handle_session_notification(notification).await;
    }
    let retained = mgr
        .retained_dynamic
        .get(&key(MEMBER))
        .expect("the retention stands");
    assert_eq!(retained.retained_at, retained_at);
    assert!(retained.theirs);
    assert_eq!(mgr.dynamic_peer_count, 1);
    assert_eq!(mgr.rib_peer_of(&key(MEMBER)), peer, "it keeps its owner");
    assert_eq!(retention(&rib_tx, peer).await.stale_routes, 3);
    assert!(peer.is_live());
    rib_task.abort();
}

/// An OPEN from `asn`, router ID 10.0.0.2, whose GR capability lists no
/// family: a helper only, FRR's default.
fn helper_open(asn: u32) -> OpenMessage {
    OpenMessage {
        version: 4,
        my_as: u16::try_from(asn).unwrap(),
        hold_time: 90,
        bgp_identifier: Ipv4Addr::new(10, 0, 0, 2),
        capabilities: vec![
            Capability::MultiProtocol {
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
            },
            Capability::FourOctetAs { asn },
            Capability::GracefulRestart {
                restart_state: false,
                notification: false,
                restart_time: 120,
                families: vec![],
            },
        ],
    }
}

/// A retained member reconnects, and before that session's OPEN a second
/// connection from the address arrives and sends its OPEN from `asn`. Its
/// router ID is higher, so it wins the collision and is promoted. Returns the
/// retained handle and the winner's client end.
async fn collision_winner_from(mgr: &mut PeerManager, asn: u32) -> (PeerId, TcpStream, TcpStream) {
    use super::collision::{read_bgp_message, send_bgp_message};
    let mut client = accept(mgr).await;
    establish_from(mgr, &mut client, MEMBER_ASN).await;
    let peer = mgr.peers[&key(MEMBER)]
        .transport_config
        .rib_peer
        .get()
        .unwrap();
    drop_until_idle(mgr, client).await;
    assert!(mgr.retained_dynamic.contains_key(&key(MEMBER)));

    let primary = accept(mgr).await;
    let mut winner = accept_at(mgr, MEMBER).await;
    assert!(
        mgr.peers[&key(MEMBER)].pending_inbound.is_some(),
        "the second connection is a collision candidate"
    );
    let mut buf = BytesMut::new();
    assert!(matches!(
        read_bgp_message(&mut winner, &mut buf).await,
        Message::Open(_)
    ));
    send_bgp_message(&mut winner, &Message::Open(helper_open(asn))).await;
    while mgr.peers[&key(MEMBER)].pending_inbound.is_some() {
        let notification =
            tokio::time::timeout(Duration::from_secs(5), mgr.session_notify_rx.recv())
                .await
                .expect("the candidate reports its OPEN")
                .unwrap();
        mgr.handle_session_notification(notification).await;
    }
    (peer, primary, winner)
}

/// A collision winner from the same AS is the retained neighbor: it resumes
/// the handle and continues the counters. Red proof: handing off only to a
/// session that was already the primary at its OPEN loses the counts.
#[tokio::test]
async fn same_as_collision_winner_continues_the_retained_neighbor() {
    let (mut mgr, rib_tx, rib_task) = manager_with_rib();
    let (peer, _primary, _winner) = collision_winner_from(&mut mgr, MEMBER_ASN).await;
    let live = &mgr.peers[&key(MEMBER)].transport_config;
    assert_eq!(live.rib_peer.get(), Some(peer));
    assert_eq!(live.neighbor_counters.flaps(), 1, "the counters continue");
    assert_eq!(mgr.neighbor_counters[&key(MEMBER)].flaps(), 1);
    loc_rib_count(&rib_tx).await;
    rib_task.abort();
}

/// A collision winner from another AS is another speaker: the old identity is
/// released, with what was retained for it, and the winner counts afresh.
/// Red proof: without the handoff on promotion the old identity stays live
/// and owns nothing.
#[tokio::test]
async fn other_as_collision_winner_releases_the_retained_identity() {
    let (mut mgr, rib_tx, rib_task) = manager_with_rib();
    let (peer, _primary, _winner) = collision_winner_from(&mut mgr, 65099).await;
    assert!(mgr.retained_dynamic.is_empty());
    let live = &mgr.peers[&key(MEMBER)].transport_config;
    assert_ne!(
        live.rib_peer.get(),
        Some(peer),
        "the winner has its own handle"
    );
    assert_eq!(live.neighbor_counters.flaps(), 0);
    loc_rib_count(&rib_tx).await;
    assert!(!peer.is_live(), "the old identity is released");
    rib_task.abort();
}

pub(super) mod ended_import;
mod import_commit;
mod preregistration;

/// Park a committed import edit on the retained member's RIB acknowledgement
/// without adding a third live session to the operator-read matrix.
pub(super) async fn drive_retained_import_wait(manager: &mut PeerManager) {
    let mut source = manager_on(manager.rib_tx.clone());
    let _client = accept(&mut source).await;
    let peer = open_validated(&mut source).await;
    let through = source.peers[&key(MEMBER)].session_id();
    idle(&mut source, THEIRS).await;
    let retained = source.retained_dynamic.remove(&key(MEMBER)).unwrap();
    manager.retained_dynamic.insert(key(MEMBER), retained);
    manager
        .retention
        .pending_imports
        .insert(key(MEMBER), (peer, through));
    manager.commit_import_retention().await.unwrap();
}

/// A collision verdict for a retained member's candidate waits for the
/// policy walk that owns the actor. The candidate's OPEN, from another AS,
/// reaches the peer manager while a refused walk waits for its rollback's
/// restore. Only once the walk has rolled back is the candidate promoted
/// onto its own identity.
///
/// The only notice queued before the walk is the candidate's
/// `OpenReceived`: the primary's client never sends an OPEN. The test takes
/// it off the channel and hands it back from the RIB stub once the walk is
/// in its restore wait, so the seam after the first restore command is the
/// one that serves it.
///
/// Promoting at that seam would credit the primary's OLD acknowledgement
/// to a different session.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one test holds the collision, the scripted RIB and the walk"
)]
async fn retained_candidate_promotion_waits_for_the_walk_that_owns_the_actor() {
    use super::collision::{read_bgp_message, send_bgp_message};
    use crate::peer_manager::policy::PolicySnapshotFailureKind;
    use rustbgpd_api::peer_types::ResolvedPeerPolicy;
    use rustbgpd_rib::RibCommandError;

    let other = IpAddr::V4(Ipv4Addr::new(10, 42, 0, 1));
    let last = IpAddr::V4(Ipv4Addr::new(10, 42, 0, 2));
    let (rib_tx, rib_rx) = mpsc::channel(64);
    let (_query_tx, query_rx) = mpsc::channel(4);
    let rib_task =
        tokio::spawn(RibManager::new(rib_rx, query_rx, None, None, BgpMetrics::new()).run());
    let (tap_tx, mut tap_rx) = mpsc::channel::<RibUpdate>(64);
    let (readiness, readiness_rx) = mpsc::channel(1);
    let mut mgr = manager_on(tap_tx).with_readiness_queries(readiness_rx);
    // Everything but the walk's own commands reaches the real RIB.
    let (walk_tx, mut walk_rx) = mpsc::unbounded_channel();
    let restore_tx = rib_tx.clone();
    let tap = tokio::spawn(async move {
        while let Some(update) = tap_rx.recv().await {
            match update {
                RibUpdate::ReplacePeerExportPoliciesAuthoritatively { .. }
                | RibUpdate::RestorePeerExportPoliciesAuthoritatively { .. } => {
                    let _ = walk_tx.send(update);
                }
                update => {
                    if rib_tx.send(update).await.is_err() {
                        return;
                    }
                }
            }
        }
    });

    let mut client = accept(&mut mgr).await;
    establish_from(&mut mgr, &mut client, MEMBER_ASN).await;
    drop_until_idle(&mut mgr, client).await;
    assert!(mgr.retained_dynamic.contains_key(&key(MEMBER)));
    let _primary = accept(&mut mgr).await;
    let mut candidate = accept_at(&mut mgr, MEMBER).await;
    let candidate_session = mgr.peers[&key(MEMBER)]
        .pending_inbound
        .as_ref()
        .expect("the second connection is a collision candidate")
        .session_id;
    let mut buf = BytesMut::new();
    assert!(matches!(
        read_bgp_message(&mut candidate, &mut buf).await,
        Message::Open(_)
    ));
    send_bgp_message(&mut candidate, &Message::Open(helper_open(65099))).await;
    let open = tokio::time::timeout(Duration::from_secs(5), mgr.session_notify_rx.recv())
        .await
        .expect("the candidate reports its OPEN")
        .unwrap();
    assert!(
        matches!(
            open,
            SessionNotification::OpenReceived { session_id, .. } if session_id == candidate_session
        ),
        "{open:?}"
    );
    let before = mgr.rib_peer_of(&key(MEMBER));

    // The pre-OPEN member has no restore command. Use two concrete peers
    // with different prior chains to retain the between-command seam.
    for (addr, depth) in [(other, 8), (last, 9)] {
        let mut resolved = mgr
            .current_config
            .resolve_neighbor(&config_neighbor(addr, 65010))
            .unwrap();
        resolved.export_policy = Some(distinct_deny_policy_chain(depth));
        let id = mgr.allocate_session_id();
        mgr.install_established_policy_test_peer(resolved, id);
    }
    let notices = mgr.session_notify_tx.clone();
    let rib = tokio::spawn(async move {
        let mut open = Some(open);
        let mut restored = Vec::new();
        while let Some(update) = walk_rx.recv().await {
            match update {
                RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                    replacements,
                    reply,
                } if replacements
                    .iter()
                    .any(|r| r.peer == PeerId::from_addr(last)) =>
                {
                    reply
                        .send(Err(RibCommandError::internal("refused")))
                        .unwrap();
                }
                RibUpdate::RestorePeerExportPoliciesAuthoritatively {
                    replacements,
                    reply,
                } => {
                    // Only the restore wait answers a probe. The first one
                    // proves the walk is there; a later one proves the seam
                    // after the previous command's completion has run, as
                    // the wait serves that completion before any probe.
                    let (probe, in_restore_wait) = oneshot::channel();
                    readiness
                        .send(PeerManagerReadinessQuery::Ping { reply: probe })
                        .await
                        .unwrap();
                    in_restore_wait.await.unwrap();
                    if let Some(open) = open.take() {
                        notices.send(open).unwrap();
                    }
                    let [replacement] = replacements.as_slice() else {
                        panic!("the two prior chains need distinct commands");
                    };
                    let peer = replacement.peer;
                    let (relay, answered) = oneshot::channel();
                    restore_tx
                        .send(RibUpdate::RestorePeerExportPoliciesAuthoritatively {
                            replacements,
                            reply: relay,
                        })
                        .await
                        .unwrap();
                    let actual = answered.await.unwrap();
                    assert_eq!(actual.as_ref().unwrap()[0].peer(), peer);
                    reply.send(actual).unwrap();
                    restored.push(peer);
                    if restored.len() == 2 {
                        return restored;
                    }
                }
                other => restore_tx.send(other).await.unwrap(),
            }
        }
        restored
    });

    let targets = [MEMBER, other, last]
        .into_iter()
        .enumerate()
        .map(|(index, address)| ResolvedPeerPolicy {
            address,
            interface: None,
            vrf: None,
            import_policy: None,
            export_policy: Some(distinct_deny_policy_chain(index)),
        })
        .collect();
    // Keep the owning walk's actual held queue available for inspection,
    // before its normal end puts that notification back on the channel.
    assert!(mgr.begin_owned_walk());
    let failure = mgr
        .apply_resolved_policy_snapshot_classified(targets, true)
        .await
        .expect_err("the batch is refused");
    assert_eq!(
        failure.kind,
        PolicySnapshotFailureKind::FullyCompensated,
        "{} ({})",
        failure.message(),
        failure.code.as_str()
    );
    assert!(
        mgr.peers[&key(MEMBER)].pending_inbound.is_some(),
        "the verdict waits for the walk"
    );
    assert_eq!(mgr.rib_peer_of(&key(MEMBER)), before);
    assert!(mgr.owned_walk.as_ref().unwrap().held.iter().any(|notice|
        matches!(notice, SessionNotification::OpenReceived { session_id, .. } if *session_id == candidate_session)
    ), "the walk consumed and held this candidate's OPEN");
    mgr.end_owned_walk();

    // The walk put the OPEN back: the candidate wins on its own identity.
    while mgr.peers[&key(MEMBER)].pending_inbound.is_some() {
        let notification =
            tokio::time::timeout(Duration::from_secs(5), mgr.session_notify_rx.recv())
                .await
                .expect("the held OPEN is back on the channel")
                .unwrap();
        mgr.handle_session_notification(notification).await;
    }
    assert_ne!(mgr.rib_peer_of(&key(MEMBER)), before, "promoted");
    drop(mgr);
    assert_eq!(
        rib.await.unwrap(),
        [PeerId::from_addr(last), PeerId::from_addr(other)]
    );
    tap.abort();
    rib_task.abort();
}

/// An Established member goes idle while a staged transaction's ranges no
/// longer admit it: the provisional ranges do not reject the retention, so a
/// rollback finds it intact. Red proof: rejecting against the staged ranges
/// deletes the identity and its routes before the commit.
#[tokio::test]
async fn staged_ranges_do_not_reject_a_retention_at_idle() {
    let (mut mgr, rib_tx, rib_task) = manager_with_rib();
    let _client = accept(&mut mgr).await;
    let peer = open_validated(&mut mgr).await;
    let (tx, _rx) = mpsc::channel(16);
    send_all(
        &rib_tx,
        session(peer, 1, MEMBER_ASN, false, false, false, tx),
    )
    .await;
    send_all(
        &rib_tx,
        [announce(peer, 1, [1, 2, 3]), graceful_end(peer, 1)],
    )
    .await;
    let ranges = std::mem::take(&mut mgr.dynamic_ranges);
    mgr.config_snapshot_staged = true;
    idle(&mut mgr, THEIRS).await;
    assert!(
        mgr.retained_dynamic.contains_key(&key(MEMBER)),
        "kept while staged"
    );
    assert!(mgr.retention.admission_dirty);
    assert_eq!(mgr.dynamic_peer_count, 1);

    // Rollback restores the range; the re-check keeps the member.
    mgr.dynamic_ranges = ranges;
    mgr.config_snapshot_staged = false;
    assert_eq!(mgr.release_unadmitted_retained_dynamic(), 0);
    settle(&mut mgr).await;
    assert_eq!(mgr.dynamic_peer_count, 1);
    assert_eq!(retention(&rib_tx, peer).await.stale_routes, 3);
    rib_task.abort();
}

/// The primary reconnect's OPEN from the retained AS validates, and its
/// slot resolves to the retained handle before Established (as an
/// export-policy update can make it), while its `OpenReceived` still waits in
/// the manager's queue. The member connects again and sends its OPEN from
/// another AS, which replaces the older connection. The winner runs on
/// its own handle and counter block: the old identity is released, not the
/// winner's. Red proof: a candidate that shares the primary's slot inherits
/// the retained handle, which the handoff then releases under the winner.
#[tokio::test]
async fn another_as_candidate_winning_after_the_primary_resolved_has_its_own_identity() {
    use super::collision::{read_bgp_message, send_bgp_message};
    let (mut mgr, rib_tx, rib_task) = manager_with_rib();
    let mut client = accept(&mut mgr).await;
    establish_from(&mut mgr, &mut client, MEMBER_ASN).await;
    let peer = mgr.peers[&key(MEMBER)]
        .transport_config
        .rib_peer
        .get()
        .unwrap();
    drop_until_idle(&mut mgr, client).await;

    // The primary's OPEN from the retained AS validates; its report waits in
    // the manager's queue, so the range's AS is not pinned yet.
    let mut primary = accept(&mut mgr).await;
    let mut buf = BytesMut::new();
    assert!(matches!(
        read_bgp_message(&mut primary, &mut buf).await,
        Message::Open(_)
    ));
    send_bgp_message(&mut primary, &Message::Open(helper_open(MEMBER_ASN))).await;
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let rustbgpd_transport::StateQueryOutcome::State(state) = mgr.peers[&key(MEMBER)]
                .handle()
                .query_state_outcome(Duration::from_secs(1))
                .await
                && state.fsm_state == SessionState::OpenConfirm
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the primary validates its OPEN");
    assert_eq!(
        mgr.peers[&key(MEMBER)]
            .transport_config
            .rib_peer
            .resolve(|| PeerEndpoint::new(MEMBER, None, None), MEMBER_ASN),
        peer,
        "the primary resolved the retained handle"
    );

    // The member opened both connections, so the candidate replaces the
    // primary only with its own OPEN, here from another AS.
    let mut winner = accept_at(&mut mgr, MEMBER).await;
    let winner_session = mgr.peers[&key(MEMBER)]
        .pending_inbound
        .as_ref()
        .expect("the candidate waits for its OPEN")
        .session_id;
    let mut buf = BytesMut::new();
    assert!(matches!(
        read_bgp_message(&mut winner, &mut buf).await,
        Message::Open(_)
    ));
    send_bgp_message(&mut winner, &Message::Open(helper_open(65099))).await;
    loop {
        let notification =
            tokio::time::timeout(Duration::from_secs(5), mgr.session_notify_rx.recv())
                .await
                .expect("the winner reports its OPEN")
                .unwrap();
        let winners_open = matches!(
            notification,
            SessionNotification::OpenReceived { session_id, .. } if session_id == winner_session
        );
        mgr.handle_session_notification(notification).await;
        if winners_open {
            break;
        }
    }
    assert_eq!(
        mgr.peers[&key(MEMBER)].session_id(),
        winner_session,
        "the candidate is promoted"
    );
    mgr.reconcile_retained_dynamic_candidates();
    mgr.release_orphaned_retained_handles();

    let live = &mgr.peers[&key(MEMBER)].transport_config;
    // The winner's session resolves its slot on first use, as here.
    let own = live
        .rib_peer
        .resolve(|| PeerEndpoint::new(MEMBER, None, None), 65099);
    assert_ne!(own, peer, "the winner has its own handle");
    assert_eq!(
        mgr.import_roster().load().rib_peer(MEMBER, None, None),
        own,
        "reads of the neighbor use the winner's handle"
    );
    assert_eq!(live.neighbor_counters.flaps(), 0, "it counts afresh");
    assert_eq!(mgr.neighbor_counters[&key(MEMBER)].flaps(), 0);
    assert!(mgr.retained_dynamic.is_empty());
    loc_rib_count(&rib_tx).await;
    assert!(!peer.is_live(), "the old identity is released");
    assert!(own.is_live(), "the winner's own is not");
    drop((primary, winner));
    rib_task.abort();
}

/// The OPEN of a candidate beside a retained reconnect can arrive between the
/// question whether it is silent and its end, so it resolves a handle of its
/// own although a newer connection takes its place in the same turn. That
/// handle is released. Red proof: recording the newer candidate over the older
/// one leaves the older one's handle live with no owner.
#[tokio::test]
async fn candidate_that_gives_way_releases_the_handle_it_resolved() {
    let (mut mgr, rib_tx, rib_task) = manager_with_rib();
    let peer = retained_member(&mut mgr, &rib_tx, THEIRS).await;
    let _reconnect = accept(&mut mgr).await;
    let _older = accept_at(&mut mgr, MEMBER).await;
    let candidate = |mgr: &PeerManager| {
        let candidate = mgr.retained_dynamic[&key(MEMBER)].candidate.as_ref();
        let candidate = candidate.expect("a candidate beside the reconnect");
        (candidate.session_id, candidate.slot.clone())
    };
    let (older, slot) = candidate(&mgr);
    let own = slot.resolve(|| PeerEndpoint::new(MEMBER, None, None), 65099);
    assert_ne!(own, peer);

    let _newer = accept_at(&mut mgr, MEMBER).await;
    assert_ne!(candidate(&mgr).0, older, "the silent one gives way");
    mgr.reconcile_retained_dynamic_candidates();
    mgr.release_orphaned_retained_handles();
    loc_rib_count(&rib_tx).await;
    assert!(!own.is_live(), "the older candidate's handle is released");
    assert!(peer.is_live(), "the retained one is not");
    rib_task.abort();
}

/// A reconnect from another AS resolves a new handle when its OPEN
/// validates, before the manager handles that OPEN. Releasing that disabled
/// reconnect after its range is gone deletes and releases both the retained
/// handle and the reconnect's own. Red proof: releasing only the handle the
/// manager records leaves the reconnect's live with no owner.
#[tokio::test]
async fn idle_release_before_the_reconnects_open_is_handled_releases_both_handles() {
    let (mut mgr, rib_tx, rib_task) = manager_with_rib();
    let peer = retained_member(&mut mgr, &rib_tx, THEIRS).await;
    let _client = accept(&mut mgr).await;
    let own = mgr.peers[&key(MEMBER)]
        .transport_config
        .rib_peer
        .resolve(|| PeerEndpoint::new(MEMBER, None, None), 65099);
    assert_ne!(own, peer);

    mgr.peers.get_mut(&key(MEMBER)).unwrap().enabled = false;
    mgr.dynamic_ranges.clear();
    assert_eq!(mgr.release_unadmitted_idle_dynamic().await, 1);
    mgr.release_orphaned_retained_handles();
    assert_eq!(mgr.dynamic_peer_count, 0);
    assert!(mgr.retained_dynamic.is_empty());
    loc_rib_count(&rib_tx).await;
    assert!(!peer.is_live(), "the retained handle is released");
    assert!(!own.is_live(), "and the reconnect's own");
    assert_eq!(retention(&rib_tx, peer).await.stale_routes, 0);
    rib_task.abort();
}

/// A reconnect's OPEN from another AS validates, but its session resolves
/// its slot only on first use, which can come while idle release is
/// stopping the disabled reconnect: after taking the retention, before the
/// session has joined. That late handle is still released. Here the late
/// use is a task that resolves the reconnect's slot; on this single-threaded
/// runtime it runs at the release's first yield, past its read of the slots.
/// Red proof: reading the slots when the release starts finds nothing, and
/// the handle allocated afterwards stays live with no owner.
#[tokio::test]
async fn idle_release_releases_a_handle_resolved_while_stopping_the_reconnect() {
    use super::collision::{read_bgp_message, send_bgp_message};
    let (mut mgr, rib_tx, rib_task) = manager_with_rib();
    let peer = retained_member(&mut mgr, &rib_tx, THEIRS).await;
    let mut client = accept(&mut mgr).await;
    let mut buf = BytesMut::new();
    assert!(matches!(
        read_bgp_message(&mut client, &mut buf).await,
        Message::Open(_)
    ));
    send_bgp_message(&mut client, &Message::Open(helper_open(65099))).await;
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let rustbgpd_transport::StateQueryOutcome::State(state) = mgr.peers[&key(MEMBER)]
                .handle()
                .query_state_outcome(Duration::from_secs(1))
                .await
                && state.fsm_state == SessionState::OpenConfirm
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the reconnect validates its OPEN");
    let slot = mgr.peers[&key(MEMBER)].transport_config.rib_peer.clone();
    let late = slot.clone();
    let resolver =
        tokio::spawn(async move { late.resolve(|| PeerEndpoint::new(MEMBER, None, None), 65099) });
    assert_eq!(slot.get(), None, "not resolved when the release starts");

    mgr.peers.get_mut(&key(MEMBER)).unwrap().enabled = false;
    mgr.dynamic_ranges.clear();
    assert_eq!(mgr.release_unadmitted_idle_dynamic().await, 1);
    let own = resolver.await.unwrap();
    assert_ne!(own, peer);
    mgr.release_orphaned_retained_handles();
    loc_rib_count(&rib_tx).await;
    assert!(!own.is_live(), "the late handle is released");
    assert!(!peer.is_live(), "and the retained one");
    drop(client);
    rib_task.abort();
}

/// A retained reconnect's primary OPEN is handled while a candidate's OPEN
/// is queued. Promotion sync resolves the candidate's own handle, but the
/// primary establishes before its dump, so the candidate loses. When the
/// primary's OPEN comes from another AS, its handoff removes the retention
/// and closes the candidate first, and a handle that the candidate resolves
/// until it has stopped must still be released.
#[tokio::test]
async fn another_as_primary_handoff_releases_losing_candidate_identity() {
    primary_handoff_releases_losing_candidate(65099).await;
}

#[tokio::test]
async fn same_as_primary_handoff_releases_losing_candidate_identity() {
    primary_handoff_releases_losing_candidate(MEMBER_ASN).await;
}

async fn primary_handoff_releases_losing_candidate(primary_asn: u32) {
    use super::collision::{read_bgp_message, send_bgp_message};
    let (mut mgr, rib_tx, rib_task) = manager_with_rib();
    let retained = retained_member(&mut mgr, &rib_tx, OURS).await;
    let _primary_socket = accept(&mut mgr).await;
    let primary_session = mgr.peers[&key(MEMBER)].session_id();
    // Both accept before either OPEN, so both legitimately copy the wildcard ASN.
    let mut candidate = accept_at(&mut mgr, MEMBER).await;
    let candidate_session = mgr.peers[&key(MEMBER)]
        .pending_inbound
        .as_ref()
        .unwrap()
        .session_id;
    let slot = mgr.retained_dynamic[&key(MEMBER)]
        .candidate
        .as_ref()
        .unwrap()
        .slot
        .clone();

    // Existing collision-race fixture: primary answers OpenConfirm to the
    // first query, but rejects retirement because its KEEPALIVE arrived.
    let counters = Arc::new(FakePeerCounters::default());
    counters
        .established_before_dump
        .store(true, Ordering::SeqCst);
    let fake = fake_peer_handle(
        MEMBER,
        SessionState::OpenConfirm,
        Some(Ipv4Addr::new(10, 0, 0, 2)),
        counters.clone(),
    );
    let (original, _) = mgr
        .peers
        .replace_handle(&key(MEMBER), fake, primary_session)
        .unwrap();
    original.abort_for_transport_safety_and_wait().await;
    // The primary represented by the fake has established, so its own slot
    // must already have resolved, just as SessionUp does in production.
    let primary_peer = mgr.peers[&key(MEMBER)]
        .transport_config
        .rib_peer
        .resolve(|| PeerEndpoint::new(MEMBER, None, None), primary_asn);
    // The canceled socket never validated OPEN, so no notification precedes ours.
    while mgr.session_notify_rx.try_recv().is_ok() {}
    let mut buf = BytesMut::new();
    assert!(matches!(
        read_bgp_message(&mut candidate, &mut buf).await,
        Message::Open(_)
    ));
    send_bgp_message(&mut candidate, &Message::Open(helper_open(65099))).await;
    let notice = tokio::time::timeout(Duration::from_secs(5), mgr.session_notify_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(
        matches!(notice, SessionNotification::OpenReceived { session_id, .. } if session_id == candidate_session)
    );
    // Put the candidate's later OPEN behind the primary's handler, exactly as
    // the shared lossless notification channel can order the two producers.
    mgr.session_notify_tx.send(notice).unwrap();
    mgr.handle_session_notification(SessionNotification::OpenReceived {
        session_id: primary_session,
        role: SessionRole::Primary,
        peer_addr: MEMBER,
        remote_router_id: Ipv4Addr::new(10, 0, 0, 2),
        peer_asn: primary_asn,
        graceful_restart: false,
    })
    .await;

    let candidate_peer = if primary_asn == MEMBER_ASN {
        slot.get()
            .expect("the real promotion export-policy sync resolved the candidate")
    } else {
        slot.resolve(|| PeerEndpoint::new(MEMBER, None, None), 65099)
    };
    assert_ne!(candidate_peer, retained);
    assert!(mgr.peers[&key(MEMBER)].pending_inbound.is_none());
    assert_eq!(mgr.peers[&key(MEMBER)].session_id(), primary_session);
    assert_eq!(mgr.retained_dynamic.is_empty(), primary_asn != MEMBER_ASN);
    mgr.reconcile_retained_dynamic_candidates();
    mgr.release_orphaned_retained_handles();
    assert_eq!(loc_rib_count(&rib_tx).await, 0);
    assert!(
        !candidate_peer.is_live(),
        "the losing candidate's identity is released after the handoff"
    );
    assert_eq!(retained.is_live(), primary_asn == MEMBER_ASN);

    // Final dynamic auto-removal sees only the winning primary's slot.
    idle(&mut mgr, HARD_RESET).await;
    mgr.reconcile_retained_dynamic_candidates();
    mgr.release_orphaned_retained_handles();
    assert_eq!(loc_rib_count(&rib_tx).await, 0);
    assert!(!primary_peer.is_live(), "the primary is deleted normally");
    assert!(mgr.retained_dynamic.is_empty());
    rib_task.abort();
}

/// A collision candidate that resolved its own handle is still attached to
/// the retention when the reconnect, which reached Established, goes idle.
/// The idle handler stops the candidate and drops the retention before the
/// run loop reconciles candidates, so the drop itself must queue the
/// candidate's handle for release.
#[tokio::test]
async fn established_reconnect_idle_releases_attached_candidate_identity() {
    let (mut mgr, rib_tx, rib_task) = manager_with_rib();
    let retained = retained_member(&mut mgr, &rib_tx, OURS).await;
    let _primary_socket = accept(&mut mgr).await;
    let _candidate_socket = accept_at(&mut mgr, MEMBER).await;
    assert!(mgr.peers[&key(MEMBER)].pending_inbound.is_some());
    // The reconnect resumed the retained identity, as SessionUp does.
    let primary_peer = mgr.peers[&key(MEMBER)]
        .transport_config
        .rib_peer
        .resolve(|| PeerEndpoint::new(MEMBER, None, None), MEMBER_ASN);
    assert_eq!(primary_peer, retained);
    // The candidate's OPEN came from another AS: its own, distinct handle.
    let candidate_peer = mgr.retained_dynamic[&key(MEMBER)]
        .candidate
        .as_ref()
        .unwrap()
        .slot
        .resolve(|| PeerEndpoint::new(MEMBER, None, None), 65099);
    assert_ne!(candidate_peer, retained);
    assert!(candidate_peer.is_live());

    idle(&mut mgr, HARD_RESET).await;
    assert!(mgr.retained_dynamic.is_empty());
    mgr.reconcile_retained_dynamic_candidates();
    mgr.release_orphaned_retained_handles();
    assert_eq!(loc_rib_count(&rib_tx).await, 0);
    assert!(
        !candidate_peer.is_live(),
        "the attached candidate's identity is released with the retention"
    );
    rib_task.abort();
}

/// A member auto-removed behind a full RIB mailbox that does not drain
/// defers its cleanup. Its reconnect, and a new address, are refused at once
/// and counted rather than waiting for room, so no new identity joins the
/// queue; once the cleanup is admitted the reconnect is accepted.
#[tokio::test]
async fn accepts_behind_a_deferred_cleanup_are_refused_without_waiting() {
    let other = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 10));
    let (rib_tx, mut rib_rx) = mpsc::channel(1);
    let mut mgr = manager_on(rib_tx.clone());
    let _client = accept(&mut mgr).await;
    let peer = open_validated(&mut mgr).await;
    while rib_rx.try_recv().is_ok() {}
    rib_tx
        .try_send(RibUpdate::ReleasePeer {
            peer: PeerId::UNASSIGNED,
        })
        .unwrap();
    idle(&mut mgr, NOTHING).await;
    assert_eq!(
        mgr.deferred_rib.queue.len(),
        2,
        "deferred behind the full mailbox"
    );

    for addr in [MEMBER, other] {
        let _client = tokio::time::timeout(Duration::from_secs(5), accept_at(&mut mgr, addr))
            .await
            .expect("the accept is refused without waiting for mailbox room");
        assert!(mgr.peers.is_empty(), "{addr} is refused");
    }
    assert_eq!(
        inbound_drop_metric(&mgr.metrics, "rib_cleanup_pending"),
        Some(2.0)
    );
    assert_eq!(
        mgr.deferred_rib.queue.len(),
        2,
        "no new identity joins the queue"
    );

    let drain = tokio::spawn(async move {
        let mut admitted = Vec::new();
        for _ in 0..3 {
            admitted.push(rib_rx.recv().await.unwrap());
        }
        (admitted, rib_rx)
    });
    mgr.flush_deferred_rib_updates(super::OperatorReadAdmission::Served)
        .await
        .unwrap();
    let (admitted, _rib_rx) = tokio::time::timeout(Duration::from_secs(5), drain)
        .await
        .unwrap()
        .unwrap();
    assert!(
        matches!(
            admitted[1..],
            [
                RibUpdate::PeerDeleted { peer: deleted, .. },
                RibUpdate::ReleasePeer { peer: released },
            ] if deleted == peer && released == peer
        ),
        "the member's cleanup reaches the RIB in order"
    );
    let _client = accept(&mut mgr).await;
}

/// A static neighbor added at a retained member's address retires the member
/// once its session has started. Behind a full RIB mailbox the member's
/// deletion is deferred, so the add completes only once it is admitted,
/// ahead of the new session's registration. The deletion keeps the label's
/// series, which are the new neighbor's, and its handle is superseded. Red
/// proof: completing the add without admitting the deletion leaves it
/// queued, where the new session's registration can overtake it.
#[tokio::test]
async fn a_static_add_replacing_a_retained_member_waits_for_its_deferred_deletion() {
    let (mut mgr, rib_tx, rib_task) = manager_with_rib();
    let retained = retained_member(&mut mgr, &rib_tx, THEIRS).await;
    let (stalled_tx, mut stalled_rx) = mpsc::channel(1);
    mgr.rib_tx = stalled_tx.clone();
    stalled_tx
        .try_send(RibUpdate::ReleasePeer {
            peer: PeerId::UNASSIGNED,
        })
        .unwrap();
    let drain = tokio::spawn(async move {
        let mut admitted = Vec::new();
        while let Some(update) = stalled_rx.recv().await {
            let done = matches!(update, RibUpdate::ReleasePeer { peer } if peer == retained);
            admitted.push(update);
            if done {
                break;
            }
        }
        admitted
    });
    mgr.add_peer(make_config(MEMBER, MEMBER_ASN)).await.unwrap();
    assert!(
        mgr.deferred_rib.queue.is_empty(),
        "the add completes only once the member's deletion is admitted"
    );
    assert!(retained.is_superseded());
    let admitted = tokio::time::timeout(Duration::from_secs(5), drain)
        .await
        .unwrap()
        .unwrap();
    assert!(
        matches!(
            &admitted[admitted.len() - 2..],
            [
                RibUpdate::PeerDeleted { peer: deleted, keep_series: true, .. },
                RibUpdate::ReleasePeer { peer: released },
            ] if *deleted == retained && *released == retained
        ),
        "the member's deletion keeps the label's series, then its release"
    );
    rib_task.abort();
}

/// A member kept for graceful restart reconnects while an unrelated
/// neighbor's cleanup is deferred: it resumes the identity it kept, so it is
/// admitted rather than refused until its connect-retry timer, which could
/// outlast its stale routes.
#[tokio::test]
async fn a_retained_reconnect_is_admitted_behind_unrelated_deferred_cleanup() {
    let (mut mgr, rib_tx, rib_task) = manager_with_rib();
    let _peer = retained_member(&mut mgr, &rib_tx, THEIRS).await;
    let (stalled_tx, _stalled_rx) = mpsc::channel(1);
    mgr.rib_tx = stalled_tx.clone();
    stalled_tx
        .try_send(RibUpdate::ReleasePeer {
            peer: PeerId::UNASSIGNED,
        })
        .unwrap();
    mgr.reap_deleted_peer_metric_series_for_key(&PeerKey::new(
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9)),
        None,
        None,
    ));
    let _client = tokio::time::timeout(Duration::from_secs(5), accept_at(&mut mgr, MEMBER))
        .await
        .expect("the reconnect does not wait for mailbox room");
    assert!(
        mgr.peers.contains_key(&key(MEMBER)),
        "the reconnect is admitted"
    );
    assert!(mgr.retained_dynamic.contains_key(&key(MEMBER)));
    assert_eq!(
        inbound_drop_metric(&mgr.metrics, "rib_cleanup_pending"),
        Some(0.0)
    );
    rib_task.abort();
}

/// A collision candidate beside a retained reconnect resolves its own RIB
/// identity, so it is refused while any cleanup is deferred, like a new
/// dynamic neighbor: no new identity joins the queue.
#[tokio::test]
async fn a_candidate_beside_a_retained_reconnect_is_refused_behind_deferred_cleanup() {
    let (mut mgr, rib_tx, rib_task) = manager_with_rib();
    let _peer = retained_member(&mut mgr, &rib_tx, OURS).await;
    let _primary = accept(&mut mgr).await;
    let (stalled_tx, _stalled_rx) = mpsc::channel(1);
    mgr.rib_tx = stalled_tx.clone();
    stalled_tx
        .try_send(RibUpdate::ReleasePeer {
            peer: PeerId::UNASSIGNED,
        })
        .unwrap();
    mgr.reap_deleted_peer_metric_series_for_key(&PeerKey::new(
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9)),
        None,
        None,
    ));
    let _candidate = tokio::time::timeout(Duration::from_secs(5), accept_at(&mut mgr, MEMBER))
        .await
        .expect("the candidate does not wait for mailbox room");
    assert!(
        mgr.peers[&key(MEMBER)].pending_inbound.is_none(),
        "the candidate is refused"
    );
    assert!(mgr.retained_dynamic[&key(MEMBER)].candidate.is_none());
    assert_eq!(
        inbound_drop_metric(&mgr.metrics, "rib_cleanup_pending"),
        Some(1.0)
    );
    rib_task.abort();
}

fn wall_secs() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs_f64()
}

/// The value of the one series with `retention`.
fn retention_value(mgr: &PeerManager, retention: &str) -> f64 {
    let values: Vec<f64> = mgr
        .metrics
        .registry()
        .gather()
        .into_iter()
        .filter(|family| family.name() == "bgp_dynamic_neighbor_retained_until_timestamp_seconds")
        .flat_map(|family| family.get_metric().to_vec())
        .filter(|metric| {
            metric
                .get_label()
                .iter()
                .any(|pair| pair.name() == "retention" && pair.value() == retention)
        })
        .map(|metric| metric.get_gauge().get_value())
        .collect();
    assert_eq!(values.len(), 1, "one {retention} series");
    values[0]
}

/// The `(peer, range, retention)` label sets of the retained-neighbor
/// series, each with whether its deadline is still ahead of the wall clock.
fn retention_series(mgr: &PeerManager) -> Vec<(String, String, String, bool)> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs_f64();
    let mut series: Vec<_> = mgr
        .metrics
        .registry()
        .gather()
        .into_iter()
        .filter(|family| family.name() == "bgp_dynamic_neighbor_retained_until_timestamp_seconds")
        .flat_map(|family| family.get_metric().to_vec())
        .map(|metric| {
            let label = |name: &str| {
                metric
                    .get_label()
                    .iter()
                    .find(|pair| pair.name() == name)
                    .map(|pair| pair.value().to_string())
                    .unwrap()
            };
            (
                label("peer"),
                label("range"),
                label("retention"),
                metric.get_gauge().get_value() > now,
            )
        })
        .collect();
    series.sort();
    series
}

/// `rbgp doctor`'s `dynamic_neighbors.retained` reads what a retained member
/// holds, and until when, from these series: both retentions with the range,
/// from the first check that sees the RIB retain its routes; nothing while
/// a reconnect is live; both again when that reconnect fails before
/// Established; the hold of ours alone once the GR timer sweeps its routes;
/// nothing once it is deleted. Red proof: dropping any publish or clear
/// leaves a series wrong below.
#[tokio::test(start_paused = true)]
async fn retained_member_series_name_its_range_reasons_and_deadlines() {
    let (mut mgr, rib_tx, rib_task) = manager_with_rib();
    let peer = retained_member(&mut mgr, &rib_tx, BOTH).await;
    let accepted = &mgr.retained_dynamic[&key(MEMBER)].accepted;
    let range = format!("{}/{}", accepted.addr, accepted.prefix_len);
    let holding = |retentions: &[&str]| -> Vec<(String, String, String, bool)> {
        retentions
            .iter()
            .map(|retention| {
                (
                    MEMBER.to_string(),
                    range.clone(),
                    (*retention).to_string(),
                    true,
                )
            })
            .collect()
    };
    assert_eq!(
        retention_series(&mgr),
        holding(&["its_routes", "our_routes"])
    );

    // A live reconnect is a neighbor row, not a retained one.
    let _probe = accept(&mut mgr).await;
    assert_eq!(retention_series(&mgr), holding(&[]));
    // It outlives the RIB's GR deadline, then fails before Established:
    // both retentions stand again, and the overdue deadline is republished
    // in the past (about 10 s), not at the moment of publication.
    tokio::time::sleep(Duration::from_secs(130)).await;
    idle(&mut mgr, NOTHING).await;
    let mut both = holding(&["its_routes", "our_routes"]);
    both[0].3 = false;
    assert_eq!(
        retention_series(&mgr),
        both,
        "a reconnect that never reached Established leaves both"
    );
    let overdue = wall_secs() - retention_value(&mgr, "its_routes");
    assert!(overdue >= 5.0, "overdue by {overdue}s");

    // The GR timer swept its routes; it may still hold ours.
    assert_eq!(retention(&rib_tx, peer).await.stale_routes, 0);
    settle(&mut mgr).await;
    assert_eq!(retention_series(&mgr), holding(&["our_routes"]));

    // Evicted for a new address at the limit: nothing is left.
    mgr.dynamic_neighbor_limit = 1;
    let _other = accept_at(&mut mgr, IpAddr::V4(Ipv4Addr::new(127, 0, 0, 10))).await;
    assert!(mgr.retained_dynamic.is_empty(), "the member gave way");
    assert_eq!(retention_series(&mgr), holding(&[]));
    rib_task.abort();

    // A member kept only while it may hold ours waits for no check: it is
    // listed from the moment it goes idle.
    let (mut mgr, rib_tx, rib_task) = manager_with_rib();
    retained_member(&mut mgr, &rib_tx, OURS).await;
    assert_eq!(retention_series(&mgr), holding(&["our_routes"]));
    rib_task.abort();
}

/// At the dynamic limit behind a full RIB mailbox, a new address evicts a
/// member kept only while it may hold our routes, which defers that
/// identity's cleanup. The new address is then refused and counted rather
/// than admitted as a new identity beside the deferred cleanup.
#[tokio::test]
async fn an_eviction_behind_a_full_mailbox_refuses_the_new_identity() {
    let other = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 10));
    let (mut mgr, rib_tx, rib_task) = manager_with_rib();
    mgr.dynamic_neighbor_limit = 1;
    let _peer = retained_member(&mut mgr, &rib_tx, OURS).await;
    let (stalled_tx, _stalled_rx) = mpsc::channel(1);
    mgr.rib_tx = stalled_tx.clone();
    stalled_tx
        .try_send(RibUpdate::ReleasePeer {
            peer: PeerId::UNASSIGNED,
        })
        .unwrap();
    assert!(mgr.deferred_rib.queue.is_empty());
    let _refused = tokio::time::timeout(Duration::from_secs(5), accept_at(&mut mgr, other))
        .await
        .expect("refused without waiting for mailbox room");
    assert!(mgr.retained_dynamic.is_empty(), "the member was evicted");
    assert_eq!(mgr.deferred_rib.queue.len(), 2, "its cleanup is deferred");
    assert!(
        !mgr.peers.contains_key(&key(other)),
        "the new address is refused"
    );
    assert_eq!(
        inbound_drop_metric(&mgr.metrics, "rib_cleanup_pending"),
        Some(1.0)
    );
    rib_task.abort();
}

/// [`manager_with_rib`] with one metrics registry shared by the manager and
/// the RIB, as in the daemon, so the RIB's reap and teardown act on the
/// series the manager and its sessions emit.
fn manager_sharing_metrics_with_rib() -> (
    PeerManager,
    mpsc::Sender<RibUpdate>,
    BgpMetrics,
    tokio::task::JoinHandle<()>,
) {
    let metrics = BgpMetrics::new();
    let (rib_tx, rib_rx) = mpsc::channel(64);
    let (_query_tx, query_rx) = mpsc::channel(4);
    let rib = RibManager::new(rib_rx, query_rx, None, None, metrics.clone());
    let rib_task = tokio::spawn(rib.run());
    let mgr = manager_on_metrics(rib_tx.clone(), metrics.clone());
    (mgr, rib_tx, metrics, rib_task)
}

/// Hold what the manager sends the RIB from now on: admitted to a mailbox,
/// not yet handled, as behind a stalled RIB.
fn hold_rib(mgr: &mut PeerManager) -> mpsc::Receiver<RibUpdate> {
    let (held_tx, held_rx) = mpsc::channel(64);
    mgr.rib_tx = held_tx;
    held_rx
}

/// Hand the held updates to the RIB in order, and wait until it has handled
/// them.
async fn release_held(held: &mut mpsc::Receiver<RibUpdate>, rib_tx: &mpsc::Sender<RibUpdate>) {
    let mut released = 0;
    while let Ok(update) = held.try_recv() {
        rib_tx.send(update).await.unwrap();
        released += 1;
    }
    assert!(released > 0, "the old identity's cleanup was held");
    loc_rib_count(rib_tx).await;
}

/// The member label's value in a `peer`-labelled gauge family, for
/// `bgp_rib_prefixes` its `ipv4_unicast` series.
fn member_gauge(metrics: &BgpMetrics, family_name: &str) -> Option<f64> {
    let member = MEMBER.to_string();
    metrics
        .registry()
        .gather()
        .into_iter()
        .find(|family| family.name() == family_name)?
        .get_metric()
        .iter()
        .find(|metric| {
            let labels = metric.get_label();
            labels
                .iter()
                .any(|label| label.name() == "peer" && label.value() == member)
                && labels
                    .iter()
                    .all(|label| label.name() != "family" || label.value() == "ipv4_unicast")
        })
        .map(|metric| metric.get_gauge().get_value())
}

/// The new neighbor's own series under the member's label: the peer
/// manager's identity and admin state, and its session's state.
fn assert_new_neighbor_series(metrics: &BgpMetrics) {
    assert_eq!(
        member_gauge(metrics, "bgp_peer_admin_enabled"),
        Some(1.0),
        "the new neighbor's admin state survives the old identity's cleanup"
    );
    assert!(
        member_gauge(metrics, "bgp_peer_info").is_some(),
        "the new neighbor's identity series survives the old identity's cleanup"
    );
    assert!(
        member_gauge(metrics, "bgp_peer_session_state").is_some(),
        "the new neighbor's session state survives the old identity's cleanup"
    );
}

/// Give the member's address an IPv4 outbound prefix limit of `cap`.
async fn limit_member_ipv4(rib_tx: &mpsc::Sender<RibUpdate>, cap: u32) {
    let config = rustbgpd_rib::OutboundPrefixLimitConfig {
        neighbors: std::collections::HashMap::from([(
            PeerEndpoint::new(MEMBER, None, None),
            rustbgpd_rib::OutboundPrefixLimitPair {
                ipv4: std::num::NonZeroU32::new(cap),
                ipv6: None,
            },
        )]),
        interfaces: std::collections::HashMap::new(),
        groups: std::collections::HashMap::new(),
    };
    let (reply, prepared) = oneshot::channel();
    send_all(
        rib_tx,
        [RibUpdate::PrepareOutboundPrefixLimits {
            txn: 1,
            config,
            reply,
        }],
    )
    .await;
    prepared.await.unwrap().unwrap();
    let (reply, applied) = oneshot::channel();
    send_all(
        rib_tx,
        [RibUpdate::ApplyOutboundPrefixLimits {
            txn: 1,
            activate: true,
            reply,
        }],
    )
    .await;
    applied.await.unwrap().unwrap();
}

/// A reconnect from another AS replaces a retained speaker, and the new
/// speaker's session reaches the RIB before the old identity's deletion,
/// which waited behind a stalled mailbox: its routes are counted, a third
/// neighbor's routes are exported to it, and its outbound prefix limit is
/// applied. Tearing the old identity down leaves the series the new speaker
/// published under the shared label to it: its received prefixes, limit and
/// update group stay, its Adj-RIB-Out and admitted counts follow the old
/// identity's withdrawn routes, and the old one's Graceful Restart gauges
/// end. Red proof: zeroing the label at the old identity's teardown reads 0
/// prefixes; clearing its outbound state zeroes the Adj-RIB-Out gauge and
/// removes the capacity and update-group series.
#[tokio::test]
async fn a_replaced_speakers_teardown_leaves_the_label_gauges_to_its_successor() {
    let (mut mgr, rib_tx, metrics, rib_task) = manager_sharing_metrics_with_rib();
    let old = retained_member(&mut mgr, &rib_tx, THEIRS).await;
    assert_eq!(member_gauge(&metrics, "bgp_gr_active_peers"), Some(1.0));
    let mut held = hold_rib(&mut mgr);
    let _second = accept(&mut mgr).await;
    let new = open_from(&mut mgr, 65099).await;
    assert_ne!(new, old);

    let third = PeerId::allocate(PeerEndpoint::new(
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 77)),
        None,
        None,
    ));
    let (third_tx, _third_rx) = mpsc::channel(64);
    send_all(
        &rib_tx,
        session(third, 9, 65077, false, false, false, third_tx),
    )
    .await;
    send_all(&rib_tx, [announce(third, 9, 31..=32)]).await;
    let (tx, _rx) = mpsc::channel(64);
    send_all(
        &rib_tx,
        [RibUpdate::SetPeerExportEncoder {
            peer: new,
            session_id: 2,
            encoder: std::sync::Arc::new(crate::test_support::AnyExport),
        }],
    )
    .await;
    send_all(&rib_tx, session(new, 2, 65099, false, false, false, tx)).await;
    send_all(&rib_tx, [announce(new, 2, 11..=15)]).await;
    limit_member_ipv4(&rib_tx, 10).await;
    loc_rib_count(&rib_tx).await;
    let kept = [
        "bgp_rib_prefixes",
        "bgp_outbound_prefix_limit",
        "bgp_peer_update_group",
    ]
    .map(|family| (family, member_gauge(&metrics, family)));
    assert_eq!(kept[0].1, Some(5.0));
    assert_eq!(kept[1].1, Some(10.0));
    assert!(kept[2].1.is_some());
    // The old identity's three stale routes and the third neighbor's two.
    assert_eq!(
        member_gauge(&metrics, "bgp_rib_adj_out_prefixes"),
        Some(5.0)
    );
    assert_eq!(
        member_gauge(&metrics, "bgp_outbound_prefix_usage"),
        Some(5.0)
    );

    release_held(&mut held, &rib_tx).await;
    assert!(!old.is_live(), "the old identity is released");
    assert_eq!(retention(&rib_tx, old).await.stale_routes, 0);
    for (family, value) in kept {
        assert_eq!(
            member_gauge(&metrics, family),
            value,
            "the old identity's teardown keeps the new speaker's {family}"
        );
    }
    assert_eq!(
        member_gauge(&metrics, "bgp_rib_adj_out_prefixes"),
        Some(2.0),
        "the new speaker's Adj-RIB-Out holds the third neighbor's two routes"
    );
    assert_eq!(
        member_gauge(&metrics, "bgp_outbound_prefix_usage"),
        Some(2.0)
    );
    assert_eq!(member_gauge(&metrics, "bgp_gr_active_peers"), Some(0.0));
    assert_eq!(member_gauge(&metrics, "bgp_gr_stale_routes"), Some(0.0));
    rib_task.abort();
}

/// A static neighbor replaces a retained member, and its session's first
/// RIB messages are handled before the member's deletion. Every series the
/// new neighbor emitted survives that deletion, and the member is released.
/// Red proof: deleting the member, series and all, after the session starts
/// reaps the series the new neighbor has just seeded.
#[tokio::test]
async fn a_static_add_replacing_a_retained_member_keeps_its_series_through_the_cleanup() {
    let (mut mgr, rib_tx, metrics, rib_task) = manager_sharing_metrics_with_rib();
    let old = retained_member(&mut mgr, &rib_tx, THEIRS).await;
    let mut held = hold_rib(&mut mgr);
    mgr.add_peer(make_config(MEMBER, MEMBER_ASN)).await.unwrap();
    let new = mgr.rib_peer_of(&key(MEMBER));
    assert_ne!(new, old);

    let (tx, _rx) = mpsc::channel(16);
    send_all(
        &rib_tx,
        session(new, 7, MEMBER_ASN, false, false, false, tx),
    )
    .await;
    send_all(&rib_tx, [announce(new, 7, 21..=22)]).await;
    loc_rib_count(&rib_tx).await;
    let before = member_series(&metrics);
    release_held(&mut held, &rib_tx).await;

    assert_new_neighbor_series(&metrics);
    assert_cleanup_keeps(&metrics, &before);
    assert_eq!(member_gauge(&metrics, "bgp_rib_prefixes"), Some(2.0));
    assert!(!old.is_live(), "the member's identity is released");
    assert_eq!(retention(&rib_tx, old).await.stale_routes, 0);
    rib_task.abort();
}

/// A static add at a retained member's address whose session fails to start
/// changes nothing but the member's peer-manager series: the add fails, the
/// member keeps its identity, its retained routes, its place under the
/// dynamic-neighbor limit, its retention gauge and its RIB gauges, and no
/// removal is published, so a fully compensated create is true. Red proofs:
/// retiring the member before the session starts purges its routes and
/// frees its place; reaping every family before the spawn drops its Graceful
/// Restart and prefix gauges.
#[tokio::test]
async fn a_static_add_that_fails_to_start_keeps_the_retained_member() {
    let (mut mgr, rib_tx, metrics, rib_task) = manager_sharing_metrics_with_rib();
    let old = retained_member(&mut mgr, &rib_tx, THEIRS).await;
    loc_rib_count(&rib_tx).await;
    let rib_gauges = member_gr_gauges(&metrics);
    assert_eq!(rib_gauges, [Some(1.0), Some(3.0), Some(3.0)]);
    mgr.fail_next_peer_start = true;
    assert!(mgr.add_peer(make_config(MEMBER, MEMBER_ASN)).await.is_err());
    loc_rib_count(&rib_tx).await;
    assert!(mgr.retained_dynamic.contains_key(&key(MEMBER)));
    assert_eq!(mgr.dynamic_peer_count, 1, "the member keeps its place");
    assert!(old.is_live() && !old.is_superseded());
    assert_eq!(retention(&rib_tx, old).await.stale_routes, 3);
    assert_eq!(
        presence_events(&mgr, SessionLifecycleEventType::PeerRemoved),
        0
    );
    assert!(
        member_gauge(
            &metrics,
            "bgp_dynamic_neighbor_retained_until_timestamp_seconds"
        )
        .is_some(),
        "the member's retention gauge is published again"
    );
    assert_eq!(
        member_gr_gauges(&metrics),
        rib_gauges,
        "the member's RIB gauges are untouched"
    );
    rib_task.abort();
}

/// A static neighbor deleted and re-added at once: the re-added neighbor's
/// session starts once the deletion is admitted, before the RIB handles it.
/// Red proof: the RIB's label reap for the deleted identity removes the
/// re-added neighbor's series.
#[tokio::test]
async fn a_re_added_static_neighbor_keeps_its_series_through_the_old_cleanup() {
    let (mut mgr, rib_tx, metrics, rib_task) = manager_sharing_metrics_with_rib();
    mgr.add_peer(make_config(MEMBER, MEMBER_ASN)).await.unwrap();
    let old = mgr.rib_peer_of(&key(MEMBER));
    let mut held = hold_rib(&mut mgr);
    mgr.delete_peer(key(MEMBER), false).await.unwrap();
    mgr.add_peer(make_config(MEMBER, MEMBER_ASN)).await.unwrap();
    assert_ne!(mgr.rib_peer_of(&key(MEMBER)), old);

    let before = member_series(&metrics);
    release_held(&mut held, &rib_tx).await;
    // The new session registers in the RIB, after the deletion.
    let new = mgr.rib_peer_of(&key(MEMBER));
    send_all(&rib_tx, [source_context(new, 3, vec![FAMILY])]).await;
    let (tx, _rx) = mpsc::channel(16);
    send_all(
        &rib_tx,
        session(new, 3, MEMBER_ASN, false, false, false, tx),
    )
    .await;
    loc_rib_count(&rib_tx).await;
    assert_new_neighbor_series(&metrics);
    assert_cleanup_keeps(&metrics, &before);
    assert!(!old.is_live(), "the deleted identity is released");
    rib_task.abort();
}

/// A dynamic member deleted at idle reconnects at the same address before
/// the RIB handles the deletion, which was admitted. Red proof: the RIB's
/// label reap for the deleted identity removes the reconnect's series.
#[tokio::test]
async fn a_dynamic_reconnect_keeps_its_series_through_the_deleted_members_cleanup() {
    let (mut mgr, rib_tx, metrics, rib_task) = manager_sharing_metrics_with_rib();
    let _first = accept(&mut mgr).await;
    let old = open_validated(&mut mgr).await;
    let (tx, _rx) = mpsc::channel(16);
    send_all(
        &rib_tx,
        session(old, 1, MEMBER_ASN, false, false, false, tx),
    )
    .await;
    send_all(
        &rib_tx,
        [
            announce(old, 1, [1]),
            RibUpdate::PeerDown {
                peer: old,
                session_id: 1,
            },
        ],
    )
    .await;
    // The old session's teardown is handled before the deletion, so what is
    // left under the label when the reconnect starts is the reconnect's.
    loc_rib_count(&rib_tx).await;
    let mut held = hold_rib(&mut mgr);
    idle(&mut mgr, HARD_RESET).await;
    assert!(mgr.retained_dynamic.is_empty(), "deleted at idle");

    let _second = accept(&mut mgr).await;
    let new = open_validated(&mut mgr).await;
    assert_ne!(new, old);
    let before = member_series(&metrics);
    release_held(&mut held, &rib_tx).await;
    // The reconnect's session registers in the RIB, after the deletion.
    send_all(&rib_tx, [source_context(new, 2, vec![FAMILY])]).await;
    let (tx, _rx) = mpsc::channel(16);
    send_all(
        &rib_tx,
        session(new, 2, MEMBER_ASN, false, false, false, tx),
    )
    .await;
    loc_rib_count(&rib_tx).await;
    assert_new_neighbor_series(&metrics);
    assert_cleanup_keeps(&metrics, &before);
    assert!(!old.is_live(), "the deleted identity is released");
    rib_task.abort();
}

/// Every series under the member's label, as family and label set.
fn member_series(metrics: &BgpMetrics) -> std::collections::BTreeSet<String> {
    let member = MEMBER.to_string();
    metrics
        .registry()
        .gather()
        .into_iter()
        .flat_map(|family| {
            let name = family.name().to_owned();
            family
                .get_metric()
                .iter()
                .filter(|metric| {
                    metric
                        .get_label()
                        .iter()
                        .any(|label| label.name() == "peer" && label.value() == member)
                })
                .map(|metric| {
                    let labels: Vec<_> = metric
                        .get_label()
                        .iter()
                        .map(|label| format!("{}={}", label.name(), label.value()))
                        .collect();
                    format!("{name}[{}]", labels.join(","))
                })
                .collect::<Vec<_>>()
        })
        .collect()
}

/// A deleted member's speaker reconnects while the deletion waits unhandled,
/// and that session ends before its OPEN validates. The old session's own
/// teardown reaches the RIB only after both peer-manager reaps and writes the
/// label again; once the RIB handles the deletion, nothing remains under the
/// address. Red proof: letting the reconnect exempt the old deletion from its
/// label reap, or dropping a family the RIB writes from that reap, leaves the
/// old session's teardown series behind.
#[tokio::test]
async fn a_reconnect_that_fails_before_its_open_leaves_no_series_behind() {
    let (mut mgr, rib_tx, metrics, rib_task) = manager_sharing_metrics_with_rib();
    let _first = accept(&mut mgr).await;
    let old = open_validated(&mut mgr).await;
    let (tx, _rx) = mpsc::channel(16);
    send_all(
        &rib_tx,
        session(old, 1, MEMBER_ASN, false, false, false, tx),
    )
    .await;
    send_all(&rib_tx, [announce(old, 1, [1])]).await;
    loc_rib_count(&rib_tx).await;
    let mut held = hold_rib(&mut mgr);
    idle(&mut mgr, HARD_RESET).await;
    let _second = accept(&mut mgr).await;
    idle(&mut mgr, NOTHING).await;
    // The old session's end reaches the RIB after both reaps, and its
    // teardown writes the label again.
    rib_tx
        .send(RibUpdate::PeerDown {
            peer: old,
            session_id: 1,
        })
        .await
        .unwrap();
    loc_rib_count(&rib_tx).await;
    assert!(!member_series(&metrics).is_empty());
    release_held(&mut held, &rib_tx).await;
    assert!(!old.is_live());
    let left = member_series(&metrics);
    assert!(left.is_empty(), "no neighbor holds {MEMBER}: {left:?}");
    rib_task.abort();
}

/// The new neighbor's series must all survive the old identity's cleanup.
/// Snapshot them before the cleanup is released.
fn assert_cleanup_keeps(metrics: &BgpMetrics, before: &std::collections::BTreeSet<String>) {
    let after = member_series(metrics);
    let lost: Vec<_> = before.difference(&after).collect();
    assert!(
        lost.is_empty(),
        "the old identity's cleanup removed the new neighbor's series: {lost:?}"
    );
}

/// The member label's Graceful Restart and received-prefix gauges.
fn member_gr_gauges(metrics: &BgpMetrics) -> [Option<f64>; 3] {
    [
        "bgp_gr_active_peers",
        "bgp_gr_stale_routes",
        "bgp_rib_prefixes",
    ]
    .map(|family| member_gauge(metrics, family))
}

/// A new speaker that restarts before its first UPDATE holds only Graceful
/// Restart retention in the RIB: no routes and no live session. The replaced
/// speaker's deletion still finds it as the label's successor and leaves its
/// restart in view. Red proof: looking for the successor only among live
/// sessions and Adj-RIBs-In ends the restart's gauge.
#[tokio::test]
async fn a_successor_restarting_before_its_first_update_keeps_its_gr_gauge() {
    let (mut mgr, rib_tx, metrics, rib_task) = manager_sharing_metrics_with_rib();
    let old = retained_member(&mut mgr, &rib_tx, THEIRS).await;
    let mut held = hold_rib(&mut mgr);
    let _second = accept(&mut mgr).await;
    let new = open_from(&mut mgr, 65099).await;
    let (tx, _rx) = mpsc::channel(16);
    send_all(&rib_tx, session(new, 2, 65099, false, false, false, tx)).await;
    send_all(&rib_tx, [graceful_end(new, 2)]).await;
    loc_rib_count(&rib_tx).await;
    assert_eq!(member_gauge(&metrics, "bgp_gr_active_peers"), Some(1.0));

    release_held(&mut held, &rib_tx).await;
    assert!(!old.is_live());
    assert_eq!(
        member_gauge(&metrics, "bgp_gr_active_peers"),
        Some(1.0),
        "the new speaker is still restarting"
    );
    assert_eq!(member_gauge(&metrics, "bgp_gr_stale_routes"), Some(0.0));
    rib_task.abort();
}

/// The member label's exact-export rejection count for one family and reason.
fn member_export_rejections(metrics: &BgpMetrics, family: &str, reason: &str) -> Option<f64> {
    let member = MEMBER.to_string();
    metrics
        .registry()
        .gather()
        .into_iter()
        .find(|family| family.name() == "bgp_exact_export_rejections_total")?
        .get_metric()
        .iter()
        .find(|metric| {
            let labels = metric.get_label();
            let has = |name: &str, value: &str| {
                labels
                    .iter()
                    .any(|label| label.name() == name && label.value() == value)
            };
            has("peer", &member) && has("family", family) && has("reason", reason)
        })
        .map(|metric| metric.get_counter().get_value())
}

/// A deleted neighbor's export still in flight in the RIB counts a
/// rejection after the peer manager's reap and after the re-added neighbor's
/// session seeded its zero series under the same label. Once the RIB has
/// handled the deletion and registered the new session, the new neighbor's
/// zero series are there for every family it is configured for, including
/// one it does not send, and none of the old count is. Red proofs: reaping
/// only the nonzero series the RIB incremented, without seeding at
/// registration, loses the incremented zero series; seeding only the
/// families the session sends loses IPv6 unicast's.
#[tokio::test]
async fn a_re_added_neighbor_keeps_its_zero_export_rejection_series() {
    let (mut mgr, rib_tx, metrics, rib_task) = manager_sharing_metrics_with_rib();
    mgr.add_peer(make_config(MEMBER, MEMBER_ASN)).await.unwrap();
    let mut held = hold_rib(&mut mgr);
    mgr.delete_peer(key(MEMBER), false).await.unwrap();
    mgr.add_peer(make_config(MEMBER, MEMBER_ASN)).await.unwrap();
    assert_eq!(
        member_export_rejections(&metrics, "ipv4_unicast", "message_too_long"),
        Some(0.0)
    );
    metrics.record_exact_export_rejection(
        &MEMBER.to_string(),
        "ipv4_unicast",
        rustbgpd_telemetry::reason_labels::ExactExportReason::MessageTooLong,
    );

    release_held(&mut held, &rib_tx).await;
    // The new session registers in the RIB: its source context names the
    // families it is configured for, IPv6 unicast included, though it sends
    // only IPv4 unicast.
    let new = mgr.rib_peer_of(&key(MEMBER));
    let context = rustbgpd_rib::update::PeerSourceContext {
        dampening_admission: None,
        peer_interface: None,
        accepted_dynamic_range: None,
        route_server_client: false,
        exact_export_families: vec![FAMILY, (Afi::Ipv6, Safi::Unicast)],
    };
    send_all(
        &rib_tx,
        [RibUpdate::SetPeerSourceContext {
            peer: new,
            session_id: 3,
            context: std::sync::Arc::new(context),
        }],
    )
    .await;
    let (tx, _rx) = mpsc::channel(16);
    send_all(
        &rib_tx,
        session(new, 3, MEMBER_ASN, false, false, false, tx),
    )
    .await;
    loc_rib_count(&rib_tx).await;
    for (family, reason) in [
        ("ipv4_unicast", "message_too_long"),
        ("ipv4_unicast", "encoding"),
        ("ipv6_unicast", "message_too_long"),
    ] {
        assert_eq!(
            member_export_rejections(&metrics, family, reason),
            Some(0.0),
            "the new neighbor's {family} {reason} series"
        );
    }
    rib_task.abort();
}

/// A static neighbor replaces a retained member and the member's deletion
/// reaches the RIB before anything of the new neighbor's does. The member's
/// RIB series go with it, so none of its Graceful Restart state or counts
/// carries over to the new neighbor, whose own series stay. Red proof:
/// keeping every series of a superseded deletion leaves the member's
/// restart gauge behind.
#[tokio::test]
async fn a_replaced_members_rib_series_go_when_no_successor_reached_the_rib() {
    let (mut mgr, rib_tx, metrics, rib_task) = manager_sharing_metrics_with_rib();
    let old = retained_member(&mut mgr, &rib_tx, THEIRS).await;
    assert_eq!(member_gauge(&metrics, "bgp_gr_active_peers"), Some(1.0));
    let mut held = hold_rib(&mut mgr);
    mgr.add_peer(make_config(MEMBER, MEMBER_ASN)).await.unwrap();
    release_held(&mut held, &rib_tx).await;
    assert!(!old.is_live());
    assert_eq!(member_gr_gauges(&metrics), [None, None, None]);
    assert_new_neighbor_series(&metrics);
    rib_task.abort();
}

/// A static neighbor replaces a retained member that has a nonzero RIB
/// counter under the address, behind a full RIB mailbox. The member's
/// deletion is admitted before the add completes, so it reaches the RIB
/// ahead of the new session's registration: the RIB, finding no successor,
/// reaps the member's RIB series, and the new neighbor's count starts at
/// zero. Red proof: completing the add without admitting the deletion lets
/// the new session's registration reach the RIB first, and the member's
/// count carries over to the new neighbor.
#[tokio::test]
async fn a_static_replacement_inherits_none_of_the_members_rib_counts() {
    let (mut mgr, rib_tx, metrics, rib_task) = manager_sharing_metrics_with_rib();
    let old = retained_member(&mut mgr, &rib_tx, THEIRS).await;
    // A count the RIB kept for the member.
    metrics.record_exact_export_rejection(
        &MEMBER.to_string(),
        "ipv4_unicast",
        rustbgpd_telemetry::reason_labels::ExactExportReason::MessageTooLong,
    );
    let (stalled_tx, mut stalled_rx) = mpsc::channel(1);
    mgr.rib_tx = stalled_tx.clone();
    stalled_tx
        .try_send(RibUpdate::ReleasePeer {
            peer: PeerId::UNASSIGNED,
        })
        .unwrap();
    // The mailbox drains into the RIB in admission order.
    let forward = rib_tx.clone();
    let drain = tokio::spawn(async move {
        while let Some(update) = stalled_rx.recv().await {
            let done = matches!(update, RibUpdate::ReleasePeer { peer } if peer == old);
            forward.send(update).await.unwrap();
            if done {
                break;
            }
        }
    });
    mgr.add_peer(make_config(MEMBER, MEMBER_ASN)).await.unwrap();

    // The new session registers in the RIB.
    let new = mgr.rib_peer_of(&key(MEMBER));
    let context = rustbgpd_rib::update::PeerSourceContext {
        dampening_admission: None,
        peer_interface: None,
        accepted_dynamic_range: None,
        route_server_client: false,
        exact_export_families: vec![FAMILY],
    };
    send_all(
        &rib_tx,
        [RibUpdate::SetPeerSourceContext {
            peer: new,
            session_id: 7,
            context: std::sync::Arc::new(context),
        }],
    )
    .await;
    let (tx, _rx) = mpsc::channel(16);
    send_all(
        &rib_tx,
        session(new, 7, MEMBER_ASN, false, false, false, tx),
    )
    .await;
    // Whatever is still queued goes now.
    mgr.admit_deferred_rib_updates_for(&key(MEMBER)).await;
    tokio::time::timeout(Duration::from_secs(5), drain)
        .await
        .unwrap()
        .unwrap();
    loc_rib_count(&rib_tx).await;
    assert!(!old.is_live(), "the member is released");
    assert_eq!(
        member_export_rejections(&metrics, "ipv4_unicast", "message_too_long"),
        Some(0.0),
        "the new neighbor's count starts at zero"
    );
    rib_task.abort();
}

/// The source context a session stages before `PeerUp`, configured for
/// `families`.
fn source_context(peer: PeerId, session_id: u64, families: Vec<(Afi, Safi)>) -> RibUpdate {
    RibUpdate::SetPeerSourceContext {
        peer,
        session_id,
        context: std::sync::Arc::new(rustbgpd_rib::update::PeerSourceContext {
            dampening_admission: None,
            peer_interface: None,
            accepted_dynamic_range: None,
            route_server_client: false,
            exact_export_families: families,
        }),
    }
}

/// Normal owner publication does not install the optional history consumer.
/// A retained reconnect that never establishes therefore has no retirement
/// barrier that could end the predecessor's GR retention.
#[tokio::test]
async fn unestablished_retained_reconnect_with_a_published_owner_keeps_gr_routes() {
    use rustbgpd_rib::dampening::{DampeningAdmission, DampeningOwner};
    use std::num::NonZeroU64;

    let (mut mgr, rib_tx, rib_task) = manager_with_rib();
    let owner = Arc::new(DampeningOwner::new(NonZeroU64::new(1).unwrap()));
    let (reply, response) = oneshot::channel();
    rib_tx
        .send(RibUpdate::PublishDampeningOwners {
            publication: 1,
            owners: vec![owner.clone()],
            reply,
        })
        .await
        .unwrap();
    response.await.unwrap().unwrap();
    assert!(!owner.records_wire_history());
    let peer = retained_member(&mut mgr, &rib_tx, THEIRS).await;
    let retained_at = mgr.retained_dynamic[&key(MEMBER)].retained_at;
    let _client = accept(&mut mgr).await;
    mgr.peers
        .get_mut(&key(MEMBER))
        .unwrap()
        .transport_config
        .dampening_admission = Some(DampeningAdmission::new(owner.clone()));
    mgr.reset_peer(key(MEMBER), None).await.unwrap();
    while mgr.peers.contains_key(&key(MEMBER)) {
        let notification =
            tokio::time::timeout(Duration::from_secs(5), mgr.session_notify_rx.recv())
                .await
                .expect("the unestablished reconnect ends")
                .unwrap();
        mgr.handle_session_notification(notification).await;
    }
    assert!(!owner.records_wire_history());
    assert_eq!(mgr.retained_dynamic[&key(MEMBER)].retained_at, retained_at);
    assert_eq!(retention(&rib_tx, peer).await.stale_routes, 3);
    rib_task.abort();
}

/// A restarting member reconnects while its old session still looks
/// Established (RFC 4724 §4.2), and the new connection then fails before it
/// establishes. The old session's routes and the member's identity must
/// survive under the original restart timer without double-counting the slot
/// or counter block: the member's next reconnect resumes them. Red proof:
/// closing the old session for the reconnect without carrying its retention
/// into the member's `retained_dynamic` record lets the failed reconnect's
/// empty end delete the member and withdraw the routes.
#[tokio::test]
async fn reconnect_while_established_that_fails_keeps_the_members_routes() {
    use super::collision::{read_bgp_message, send_bgp_message};
    let (mut mgr, rib_tx, rib_task) = manager_with_rib();
    let mut old = accept(&mut mgr).await;
    establish_restarting(&mut mgr, &mut old).await;
    let peer = mgr.peers[&key(MEMBER)]
        .transport_config
        .rib_peer
        .get()
        .expect("resolved RIB identity");
    announce_burst(&mut old, 1, 1).await;
    until_retention(&rib_tx, peer, |installed, _| installed == 1).await;

    let mut new = Some(accept_at(&mut mgr, MEMBER).await);
    let candidate = mgr.peers[&key(MEMBER)]
        .pending_inbound
        .as_ref()
        .map(|pending| pending.session_id)
        .expect("a restarting dynamic member reconnect becomes a collision candidate");
    {
        let client = new.as_mut().unwrap();
        let mut buf = BytesMut::new();
        assert!(matches!(
            read_bgp_message(client, &mut buf).await,
            Message::Open(_)
        ));
        send_bgp_message(client, &Message::Open(restarting_open(MEMBER_ASN))).await;
        let handled = |notice: &SessionNotification| {
            matches!(
                notice,
                SessionNotification::OpenReceived { session_id, .. }
                    | SessionNotification::BackToIdle { session_id, .. }
                    if *session_id == candidate
            )
        };
        for round in 0..2 {
            tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    let notice = mgr.session_notify_rx.recv().await.unwrap();
                    let done = handled(&notice);
                    mgr.handle_session_notification(notice).await;
                    if done {
                        return;
                    }
                }
            })
            .await
            .expect("the candidate reports its OPEN, then going idle");
            if round == 0 {
                // The reconnect fails before it establishes.
                drop(new.take());
            }
        }
    }
    drop(new);

    assert_eq!(
        loc_rib_count(&rib_tx).await,
        1,
        "the member's route is not withdrawn"
    );
    assert!(mgr.peers.is_empty(), "the failed reconnect left inventory");
    assert!(
        mgr.retained_dynamic.contains_key(&key(MEMBER)),
        "the member keeps its identity in retained_dynamic"
    );
    assert_eq!(mgr.dynamic_peer_count, 1, "one dynamic slot, not two");
    let ret = retention(&rib_tx, peer).await;
    assert_eq!(ret.stale_routes, 1, "the route stays stale in the RIB");
    assert!(
        ret.next_deadline.is_some(),
        "the original restart timer is armed"
    );
    assert_eq!(
        mgr.neighbor_counters[&key(MEMBER)].flaps(),
        1,
        "flap counter is not double-counted"
    );
    assert_eq!(
        mgr.neighbor_counters[&key(MEMBER)].updates_received(),
        1,
        "update counter is not double-counted"
    );
    drop(old);
    rib_task.abort();
}

/// A restarting dynamic member whose Established session negotiated Graceful
/// Restart replaces that session immediately on reconnect (RFC 4724 §4.2):
/// the old connection closes without a NOTIFICATION, the candidate becomes
/// primary and completes the restart, and stale routes clear on End-of-RIB
/// without adding a second slot or double-counting counters.
#[tokio::test]
async fn member_reconnect_while_established_replaces_old_session() {
    use super::collision::{read_bgp_message, send_bgp_message};

    let (mut mgr, rib_tx, rib_task) = manager_with_rib();
    let mut old = accept(&mut mgr).await;
    establish_restarting(&mut mgr, &mut old).await;
    let old_session = mgr.peers[&key(MEMBER)].session_id();
    let peer = mgr.peers[&key(MEMBER)]
        .transport_config
        .rib_peer
        .get()
        .expect("resolved RIB identity");
    announce_burst(&mut old, 1, 1).await;
    until_retention(&rib_tx, peer, |installed, _| installed == 1).await;

    let (mut new, candidate) =
        established_takeover::start_takeover(&mut mgr, restarting_open(MEMBER_ASN)).await;

    assert_eq!(mgr.peers[&key(MEMBER)].session_id(), candidate);
    assert_ne!(candidate, old_session);
    assert!(mgr.peers[&key(MEMBER)].pending_inbound.is_none());
    assert_eq!(mgr.dynamic_peer_count, 1);

    let old_messages = established_takeover::read_to_close(&mut old).await;
    assert!(
        !old_messages
            .iter()
            .any(|msg| matches!(msg, Message::Notification(_))),
        "old connection must close without a NOTIFICATION: {old_messages:?}"
    );
    until_retention(&rib_tx, peer, |installed, ret| {
        installed == 1 && ret.stale_routes == 1
    })
    .await;

    let mut buf = BytesMut::new();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(5), read_bgp_message(&mut new, &mut buf))
            .await
            .expect("the promoted candidate sends its KEEPALIVE"),
        Message::Keepalive
    ));
    send_bgp_message(&mut new, &Message::Keepalive).await;
    tokio::time::timeout(Duration::from_secs(5), async {
        while !mgr.peers[&key(MEMBER)].handle().is_established() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the promoted candidate establishes");
    announce_burst(&mut new, 1, 1).await;
    let eor = Message::Update(rustbgpd_wire::UpdateMessage::build(
        &[],
        &[],
        &[],
        true,
        false,
        rustbgpd_wire::Ipv4UnicastMode::Body,
    ));
    send_bgp_message(&mut new, &eor).await;
    until_retention(&rib_tx, peer, |installed, ret| {
        installed == 1 && ret.stale_routes == 0
    })
    .await;
    // The route alone ends the stale state. The End-of-RIB counts as an
    // UPDATE once the session reads it.
    tokio::time::timeout(Duration::from_secs(5), async {
        while mgr.neighbor_counters[&key(MEMBER)].updates_received() < 3 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the session reads the End-of-RIB");

    assert_eq!(mgr.dynamic_peer_count, 1);
    assert_eq!(mgr.neighbor_counters[&key(MEMBER)].flaps(), 1);
    assert_eq!(mgr.neighbor_counters[&key(MEMBER)].updates_received(), 3);
    drop(new);
    rib_task.abort();
}

/// A range whose members run with `settings` on top of IPv4 unicast.
fn set_group(mgr: &mut PeerManager, settings: &str) {
    mgr.current_config.peer_groups.insert(
        "ix-members".to_string(),
        toml::from_str(&format!("families = [\"ipv4_unicast\"]\n{settings}")).unwrap(),
    );
}

/// The member's identity, once its OPEN validated.
fn member_peer(mgr: &PeerManager) -> PeerId {
    mgr.peers[&key(MEMBER)]
        .transport_config
        .rib_peer
        .get()
        .unwrap()
}

/// Establish, announce 10.1.0.0/24, then lose the connection: the RIB keeps
/// that one route as stale.
async fn member_with_a_stale_route(
    mgr: &mut PeerManager,
    rib_tx: &mpsc::Sender<RibUpdate>,
) -> PeerId {
    let mut client = accept(mgr).await;
    establish_restarting(mgr, &mut client).await;
    let peer = member_peer(mgr);
    announce_burst(&mut client, 1, 1).await;
    until_retention(rib_tx, peer, |installed, _| installed == 1).await;
    drop_until_idle(mgr, client).await;
    settle(mgr).await;
    assert_eq!(retention(rib_tx, peer).await.stale_routes, 1);
    peer
}

/// A member of a range with `settings` returns and announces its route again
/// with `as_path`, after another one with `other_first`. Its session refuses
/// the route, so the stale version goes at once, not at End-of-RIB.
async fn refused_version_replaces_the_stale_one(
    settings: &str,
    as_path: Vec<u32>,
    other_first: bool,
) {
    let (mut mgr, rib_tx, rib_task) = manager_with_rib();
    set_group(&mut mgr, settings);
    let peer = member_with_a_stale_route(&mut mgr, &rib_tx).await;
    let mut client = accept(&mut mgr).await;
    establish_restarting(&mut mgr, &mut client).await;
    assert_eq!(member_peer(&mgr), peer, "the same RIB peer");
    let others = usize::from(other_first);
    if other_first {
        announce_burst(&mut client, 2, 1).await;
        until_retention(&rib_tx, peer, |installed, _| installed == 2).await;
    }
    announce_with_path(&mut client, 1, 1, as_path).await;
    until_retention(&rib_tx, peer, |installed, held| {
        installed == others && held.stale_routes == 0
    })
    .await;
    drop(client);
    rib_task.abort();
}

#[tokio::test]
async fn a_returning_members_looped_route_ends_its_stale_version() {
    refused_version_replaces_the_stale_one("", vec![MEMBER_ASN, 65001], false).await;
}

#[tokio::test]
async fn a_returning_members_denied_route_ends_its_stale_version() {
    let policy = r#"import_policy = [{ action = "deny", match_as_path = "65099" }]"#;
    refused_version_replaces_the_stale_one(policy, vec![MEMBER_ASN, 65099], false).await;
}

/// The limit has room for one route, which the other prefix takes.
#[tokio::test]
async fn a_returning_members_blocked_route_ends_its_stale_version() {
    let limit = "max_prefixes_ipv4_unicast = 1\nmax_prefix_action = \"block\"";
    refused_version_replaces_the_stale_one(limit, vec![MEMBER_ASN], true).await;
}

#[derive(Clone, Copy, Debug)]
enum Return {
    /// A first connection closes before its OPEN.
    LostBeforeOpen,
    /// An operator disables and enables a first connection before its OPEN.
    Disabled,
    /// A second session announces the route and drops before End-of-RIB.
    SecondDrop,
    /// The same AS with another router ID: the RIB keeps the routes for it.
    NewRouterId,
    /// The second of two connections wins the collision.
    CollisionWinner,
}

/// What the RIB kept is known to whichever session finally returns.
async fn refused_version_after(way: Return) {
    use super::collision::{read_bgp_message, send_bgp_message};
    let (mut mgr, rib_tx, rib_task) = manager_with_rib();
    let peer = member_with_a_stale_route(&mut mgr, &rib_tx).await;
    let mut open = restarting_open(MEMBER_ASN);
    let mut loser = None;
    match way {
        Return::LostBeforeOpen => {
            let client = accept(&mut mgr).await;
            drop_until_idle(&mut mgr, client).await;
        }
        Return::Disabled => {
            let _client = accept(&mut mgr).await;
            mgr.disable_peer(key(MEMBER), None).await.unwrap();
            mgr.drain_ready_session_notifications(None).await;
            mgr.enable_peer(key(MEMBER)).await.unwrap();
            wait_until_member_leaves(&mut mgr).await;
        }
        Return::SecondDrop => {
            let mut client = accept(&mut mgr).await;
            establish_restarting(&mut mgr, &mut client).await;
            announce_burst(&mut client, 1, 1).await;
            until_retention(&rib_tx, peer, |installed, held| {
                installed == 1 && held.stale_routes == 0
            })
            .await;
            drop_until_idle(&mut mgr, client).await;
        }
        Return::NewRouterId => open.bgp_identifier = Ipv4Addr::new(10, 0, 0, 3),
        Return::CollisionWinner => loser = Some(accept(&mut mgr).await),
    }
    let mut client = if loser.is_some() {
        let (mut client, candidate) = established_takeover::start_takeover(&mut mgr, open).await;
        assert_eq!(mgr.peers[&key(MEMBER)].session_id(), candidate);
        let mut buf = BytesMut::new();
        assert!(matches!(
            read_bgp_message(&mut client, &mut buf).await,
            Message::Keepalive
        ));
        send_bgp_message(&mut client, &Message::Keepalive).await;
        client
    } else {
        let mut client = accept(&mut mgr).await;
        establish_with_open(&mut mgr, &mut client, MEMBER, open).await;
        client
    };
    assert_eq!(member_peer(&mgr), peer, "{way:?}: the same RIB peer");
    let kept = retention(&rib_tx, peer).await.stale_routes;
    assert_eq!(kept, 1, "{way:?}: the RIB keeps the route");
    announce_with_path(&mut client, 1, 1, vec![MEMBER_ASN, 65001]).await;
    until_retention(&rib_tx, peer, |installed, _| installed == 0).await;
    drop((client, loser));
    rib_task.abort();
}

#[tokio::test]
async fn a_connection_lost_before_its_open_leaves_the_stale_routes_known() {
    refused_version_after(Return::LostBeforeOpen).await;
}

#[tokio::test]
async fn a_disabled_connection_leaves_the_stale_routes_known() {
    refused_version_after(Return::Disabled).await;
}

#[tokio::test]
async fn a_second_drop_leaves_the_stale_routes_known() {
    refused_version_after(Return::SecondDrop).await;
}

#[tokio::test]
async fn a_new_router_id_leaves_the_stale_routes_known() {
    refused_version_after(Return::NewRouterId).await;
}

#[tokio::test]
async fn a_collision_winner_knows_the_stale_routes() {
    refused_version_after(Return::CollisionWinner).await;
}

/// A range edit with no installed or next import policy keeps a supplier
/// whose real last session registered its retention.
#[tokio::test]
async fn range_edit_with_absent_installed_and_next_import_keeps_supplier() {
    const GROUP: &str = "ix-members";
    let (mut mgr, rib_tx, rib_task) = manager_with_rib();
    let mut client = accept(&mut mgr).await;
    establish_restarting(&mut mgr, &mut client).await;
    let first = mgr.peers[&key(MEMBER)].session_id();
    let peer = mgr.rib_peer_of(&key(MEMBER));
    announce_burst(&mut client, 1, 1).await;
    until_retention(&rib_tx, peer, |rows, _| rows == 1).await;
    let member = &mgr.peers[&key(MEMBER)];
    assert!(member.import_policy.is_none(), "installed import");
    drop(client);
    wait_until_member_leaves(&mut mgr).await;
    until_retention(&rib_tx, peer, |_, retention| retention.stale_routes == 1).await;
    let retained = &mgr.retained_dynamic[&key(MEMBER)];
    assert_eq!(retained.last_session, Some(first));
    assert!(retained.theirs);

    // The session ran before the previous snapshot added a policy, and this
    // edit removes that policy again.
    let mut previous = mgr.current_config.clone();
    let group = previous.peer_groups.get_mut(GROUP).unwrap();
    group.import_policy =
        vec![toml::from_str("action = \"deny\"\nmatch_as_path = \"65099\"").unwrap()];
    let import = |config: &crate::config::Config| {
        let asn = config.dynamic_neighbors[0].remote_asn;
        config.retained_dynamic_import(MEMBER, asn, GROUP).unwrap()
    };
    assert!(import(&previous).is_some(), "previous import");
    assert!(import(&mgr.current_config).is_none(), "next import");
    mgr.claim_retained_dynamic_imports(
        &previous,
        crate::peer_manager::retained_dynamic::ImportEdit::Snapshot,
    );
    assert!(mgr.retention.pending_imports.is_empty());
    assert!(mgr.retention.claim_on_retirement.is_empty());
    rib_task.abort();
}

mod established_takeover;

/// A member that returns gets a new session, which starts under the installed
/// policy. A refresh its last session still owed is not owed by this one, so
/// a member without Route Refresh does not block a change to another neighbor.
#[tokio::test]
async fn a_refresh_owed_by_a_members_last_session_does_not_block_others() {
    let (mut mgr, _rib_tx, rib_task) = manager_with_rib();
    let other = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 77));
    let (installed, _) = install_import_recording_peer(&mut mgr, other, true, None);
    let mut client = accept(&mut mgr).await;
    establish_from(&mut mgr, &mut client, 65002).await;
    let member = mgr.peers.get_mut(&key(MEMBER)).unwrap();
    member.pending_refresh = true;
    drop_until_idle(&mut mgr, client).await;

    let mut client = accept(&mut mgr).await;
    establish_from(&mut mgr, &mut client, 65002).await;
    let member = &mgr.peers[&key(MEMBER)];
    assert!(member.pending_refresh);
    let targets = [(MEMBER, None), (other, Some(deny_policy_chain()))]
        .map(|(address, import)| {
            let peer = &mgr.peers[&key(address)];
            rustbgpd_api::peer_types::ResolvedPeerPolicy {
                address,
                interface: None,
                vrf: None,
                import_policy: import.or_else(|| peer.import_policy.clone()),
                export_policy: peer.export_policy.clone(),
            }
        })
        .to_vec();
    mgr.apply_resolved_policy_snapshot_classified(targets, true)
        .await
        .unwrap();
    assert!(!mgr.peers[&key(MEMBER)].pending_refresh);
    assert_eq!(installed.lock().unwrap().len(), 1);
    rib_task.abort();
}

/// A config transaction that changes a group's import policy and its hold time
/// leaves its live members for a later reset. The routes of a member that ended
/// before the change, or after it and before that reset, came in under the old
/// policy, so they are withdrawn.
#[tokio::test]
async fn a_transaction_withdraws_what_an_ended_member_left_behind() {
    use crate::peer_manager::generation::{GenerationTransaction, ReloadGenerationOutcome};
    for ended_before in [true, false] {
        let (mut mgr, rib_tx, rib_task) = manager_with_rib();
        let mut client = accept(&mut mgr).await;
        establish_restarting(&mut mgr, &mut client).await;
        let peer = mgr.rib_peer_of(&key(MEMBER));
        announce_burst(&mut client, 1, 1).await;
        until_retention(&rib_tx, peer, |rows, _| rows == 1).await;
        let mut client = Some(client);
        if ended_before {
            drop_until_idle(&mut mgr, client.take().unwrap()).await;
            until_retention(&rib_tx, peer, |_, held| held.stale_routes == 1).await;
        }
        let mut candidate = mgr.current_config.clone();
        let group = candidate.peer_groups.get_mut("ix-members").unwrap();
        group.hold_time = Some(45);
        group.import_policy =
            vec![toml::from_str("action = \"deny\"\nmatch_as_path = \"65099\"").unwrap()];
        let (transaction, publication) = GenerationTransaction::new(false);
        let apply = Box::pin(mgr.apply_transaction_generation(candidate, transaction));
        let coordinator = async {
            publication.ready.await.unwrap();
            publication.published.send(Ok(())).unwrap();
        };
        let (outcome, ()) = tokio::join!(apply, coordinator);
        assert!(
            matches!(outcome, ReloadGenerationOutcome::Applied(_)),
            "{outcome:?}"
        );
        if let Some(client) = client.take() {
            drop_until_idle(&mut mgr, client).await;
            settle(&mut mgr).await;
            mgr.settle_snapshot_imports().await.unwrap();
        }
        until_retention(&rib_tx, peer, |rows, _| rows == 0).await;
        rib_task.abort();
    }
}

#[tokio::test]
async fn sole_neighbor_counts_ranges_and_retained_children() {
    let (mut mgr, rib_tx, rib_task) = manager_with_rib();
    let other = key(Ipv4Addr::LOCALHOST.into());
    let ranges = std::mem::take(&mut mgr.dynamic_ranges);
    assert!(!mgr.sole_neighbor(&other), "a configured range counts");
    mgr.dynamic_ranges = ranges;
    let configured = std::mem::take(&mut mgr.current_config.dynamic_neighbors);
    assert!(!mgr.sole_neighbor(&other), "a range still in use counts");
    mgr.current_config.dynamic_neighbors = configured;
    retained_member(&mut mgr, &rib_tx, THEIRS).await;
    mgr.dynamic_ranges.clear();
    mgr.current_config.dynamic_neighbors.clear();
    assert!(!mgr.sole_neighbor(&other), "the idle member still counts");
    mgr.retained_dynamic.clear();
    assert!(mgr.sole_neighbor(&other));
    rib_task.abort();
}
