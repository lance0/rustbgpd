//! A static neighbor whose real session is down under graceful restart while
//! the RIB still holds its rows. A session-reset reload, or an import chain
//! the retained Adj-RIB-In predates, must withdraw those rows; an unchanged
//! reload must keep them selected and advertised.
//!
//! The source is a real TCP session driven through the peer manager. The
//! receiver is one RIB outbound registration read directly, so the assertions
//! are about what the RIB advertised and withdrew, not about a test channel
//! that merely stayed empty.

use super::collision::{peer_update, read_bgp_message, send_bgp_message};
use super::*;

use std::collections::BTreeSet;

use rustbgpd_api::peer_types::ResolvedPeerPolicy;
use rustbgpd_rib::update::OutboundRouteUpdate;
use rustbgpd_rib::{PeerId, PeerRetention, RibManager};
use rustbgpd_wire::{Ipv4Prefix, Ipv4UnicastMode, Prefix, UpdateMessage};

/// The static neighbor whose real session ends in graceful restart.
const SOURCE: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 7));
const SOURCE_ASN: u32 = 65002;
/// The RIB peer that receives the source's selected row. A distinct remote
/// ASN keeps the observer out of the source's own `AS_PATH`.
const OBSERVER: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 8));
const OBSERVER_ASN: u32 = 65003;

fn prefix() -> Prefix {
    Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24))
}

fn observer_peer() -> PeerId {
    PeerId::from_addr(OBSERVER)
}

/// The observer is a raw RIB registration, not a transport session, so no
/// handshake stages a session encoder for it. This permissive exact-export
/// encoder lets the RIB's precommit gate build outbound envelopes for the
/// observer; the test reads the staged rows, not wire bytes.
struct PermissiveExport;

impl rustbgpd_rib::update::ExactExportEncoder for PermissiveExport {
    fn owner_id(&self) -> u64 {
        0
    }

    fn snapshot(&self) -> Arc<dyn rustbgpd_rib::update::ExactExportSnapshot> {
        Arc::new(PermissiveExportSnapshot)
    }
}

struct PermissiveExportSnapshot;

impl rustbgpd_rib::update::ExactExportSnapshot for PermissiveExportSnapshot {
    fn owner_id(&self) -> u64 {
        0
    }

    fn generation(&self) -> u64 {
        0
    }

    fn probe_announcement(
        &self,
        _candidate: rustbgpd_rib::update::ExactExportCandidate<'_>,
    ) -> Result<rustbgpd_rib::update::ExactExportResult, rustbgpd_rib::update::ExactExportError>
    {
        Ok(rustbgpd_rib::update::ExactExportResult {
            encoded_len: 0,
            max_len: usize::MAX,
            generation: 0,
        })
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

/// Register the observer as a RIB outbound peer: a distinct remote ASN from
/// the source, an IPv4-unicast sendable family, and the exact encoder the
/// outbound precommit gate requires (there is no transport handshake here to
/// stage one).
async fn register_observer(
    rib_tx: &mpsc::Sender<RibUpdate>,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let peer = observer_peer();
    let (outbound_tx, outbound_rx) = mpsc::channel(64);
    rib_tx
        .send(RibUpdate::SetPeerExportEncoder {
            peer,
            session_id: 1,
            encoder: Arc::new(PermissiveExport),
        })
        .await
        .unwrap();
    rib_tx
        .send(RibUpdate::PeerUp {
            supersedes: None,
            per_client_best: false,
            interpret_rfc1997: true,
            session_id: 1,
            peer,
            peer_asn: OBSERVER_ASN,
            peer_router_id: Ipv4Addr::new(192, 0, 2, 1),
            outbound_tx,
            export_policy: None,
            sendable_families: vec![(Afi::Ipv4, Safi::Unicast)],
            is_ebgp: true,
            route_reflector_client: false,
            orr_vantage: None,
            add_path_send_families: Vec::new(),
            add_path_send_max: 0,
            negotiated_orf_recv: Vec::new(),
            negotiated_llgr_families: Vec::new(),
        })
        .await
        .unwrap();
    outbound_rx
}

/// A peer manager whose assertions all go through one running RIB actor.
fn manager_with_rib() -> (
    PeerManager,
    mpsc::Sender<RibUpdate>,
    tokio::task::JoinHandle<()>,
) {
    let (rib_tx, rib_rx) = mpsc::channel(64);
    let (_query_tx, query_rx) = mpsc::channel(4);
    let rib_task =
        tokio::spawn(RibManager::new(rib_rx, query_rx, None, None, BgpMetrics::new()).run());
    let mut mgr = test_peer_manager();
    mgr.rib_tx = rib_tx.clone();
    (mgr, rib_tx, rib_task)
}

/// The source's OPEN: graceful restart for IPv4 unicast with the N bit, a
/// long hold so the fixture's handshake does not expire before the test
/// drops the transport itself.
fn graceful_open(asn: u32) -> OpenMessage {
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
                    forwarding_preserved: false,
                }],
            },
        ],
    }
}

/// Accept a real inbound connection for the static source (the RIB replaces
/// an idle primary or promotes a collision candidate) and complete the
/// handshake. Returns the peer end and the session id that owns it.
async fn establish_source(mgr: &mut PeerManager) -> (TcpStream, u64) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let listener_addr = listener.local_addr().unwrap();
    let connecting = tokio::spawn(async move { TcpStream::connect(listener_addr).await.unwrap() });
    let (server, _remote) = listener.accept().await.unwrap();
    let mut client = connecting.await.unwrap();
    mgr.handle_inbound(server, sock(SOURCE), None, None).await;

    let mut buf = BytesMut::new();
    assert!(matches!(
        tokio::time::timeout(
            Duration::from_secs(5),
            read_bgp_message(&mut client, &mut buf),
        )
        .await
        .expect("the source session sends its OPEN"),
        Message::Open(_)
    ));
    send_bgp_message(&mut client, &Message::Open(graceful_open(SOURCE_ASN))).await;
    send_bgp_message(&mut client, &Message::Keepalive).await;
    if mgr.peers[&key(SOURCE)].pending_inbound.is_some() {
        let notice = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let notice = mgr
                    .session_notify_rx
                    .recv()
                    .await
                    .expect("the session notification channel stays open");
                if matches!(
                    &notice,
                    SessionNotification::OpenReceived { peer_addr, .. } if *peer_addr == SOURCE
                ) {
                    return notice;
                }
                mgr.handle_session_notification(notice).await;
            }
        })
        .await
        .expect("the source candidate reports its OPEN");
        mgr.handle_session_notification(notice).await;
    }
    await_source_established(mgr).await;
    (client, mgr.peers[&key(SOURCE)].session_id())
}

async fn await_source_established(mgr: &mut PeerManager) {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            while let Ok(notice) = mgr.session_notify_rx.try_recv() {
                mgr.handle_session_notification(notice).await;
            }
            let commands = mgr.peers[&key(SOURCE)].handle().commands_sender();
            if PeerHandle::query_state_with(commands, Duration::from_secs(1))
                .await
                .is_some_and(|state| state.fsm_state == SessionState::Established)
            {
                return;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the real source session establishes");
}

async fn await_back_to_idle(mgr: &mut PeerManager, session_id: u64) {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let notice = mgr
                .session_notify_rx
                .recv()
                .await
                .expect("the session notification channel stays open");
            let idle = matches!(
                &notice,
                SessionNotification::BackToIdle { session_id: id, .. } if *id == session_id
            );
            mgr.handle_session_notification(notice).await;
            if idle {
                return;
            }
        }
    })
    .await
    .expect("the source session reports going idle");
}

async fn peer_retention(rib_tx: &mpsc::Sender<RibUpdate>, peer: PeerId) -> PeerRetention {
    let (reply, response) = oneshot::channel();
    rib_tx
        .send(RibUpdate::QueryPeerRetention { peer, reply })
        .await
        .unwrap();
    response.await.unwrap()
}

/// Query until the RIB retains `stale` rows for `peer`. Each query is a FIFO
/// barrier behind whatever the session already queued; the yield only lets a
/// holder that still owes the update run.
async fn await_retention(
    rib_tx: &mpsc::Sender<RibUpdate>,
    peer: PeerId,
    stale: usize,
) -> PeerRetention {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let retention = peer_retention(rib_tx, peer).await;
            if retention.stale_routes == stale {
                return retention;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the RIB reaches the expected retention")
}

async fn loc_rib_count(rib_tx: &mpsc::Sender<RibUpdate>) -> usize {
    let (reply, response) = oneshot::channel();
    rib_tx
        .send(RibUpdate::QueryLocRibCount { reply })
        .await
        .unwrap();
    response.await.unwrap()
}

/// Query until the Loc-RIB holds `want` prefixes. The session's route
/// admission runs after the test writes to its TCP stream, so the first
/// query can overtake it; each later query is a FIFO barrier and the yield
/// only lets the session task run.
async fn await_loc_rib_count(rib_tx: &mpsc::Sender<RibUpdate>, want: usize) {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if loc_rib_count(rib_tx).await == want {
                return;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the RIB reaches the expected Loc-RIB count");
}

async fn advertised_count(rib_tx: &mpsc::Sender<RibUpdate>, peer: PeerId) -> usize {
    let (reply, response) = oneshot::channel();
    rib_tx
        .send(RibUpdate::QueryAdvertisedCount { peer, reply })
        .await
        .unwrap();
    response.await.unwrap()
}

/// The receiver's advertised view, rebuilt from the RIB's own outbound
/// envelopes. A withdrawal is recorded separately so a purge is a positive
/// receipt rather than inferred from a missing announcement.
struct Observer {
    updates: mpsc::Receiver<OutboundRouteUpdate>,
    routes: BTreeSet<Prefix>,
    withdrawn: BTreeSet<Prefix>,
}

impl Observer {
    fn apply(&mut self, update: &OutboundRouteUpdate) {
        for &(prefix, _) in update.withdraw.iter().chain(update.shared_withdraw.iter()) {
            self.routes.remove(&prefix);
            self.withdrawn.insert(prefix);
        }
        for route in update.announce.iter() {
            self.routes.insert(route.prefix);
        }
    }

    fn drain(&mut self) {
        while let Ok(update) = self.updates.try_recv() {
            self.apply(&update);
        }
    }

    async fn await_advertised(&mut self, prefix: Prefix) {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let update = self
                    .updates
                    .recv()
                    .await
                    .expect("the RIB keeps the observer registered");
                self.apply(&update);
                if self.routes.contains(&prefix) {
                    return;
                }
            }
        })
        .await
        .expect("the RIB advertises the source's selected row");
    }

    async fn await_withdrawn(&mut self, prefix: Prefix) {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let update = self
                    .updates
                    .recv()
                    .await
                    .expect("the RIB keeps the observer registered");
                self.apply(&update);
                if self.withdrawn.contains(&prefix) {
                    return;
                }
            }
        })
        .await
        .expect("the RIB withdraws the purged row from the observer");
    }
}

/// One real source session in graceful restart, one RIB observer that saw its
/// selected row advertised, and the manager that owns both.
struct Retained {
    mgr: PeerManager,
    rib_tx: mpsc::Sender<RibUpdate>,
    rib_task: tokio::task::JoinHandle<()>,
    observer: Observer,
    source_peer: PeerId,
}

async fn retained_source() -> Retained {
    let (mut mgr, rib_tx, rib_task) = manager_with_rib();
    let updates = register_observer(&rib_tx).await;
    let mut observer = Observer {
        updates,
        routes: BTreeSet::new(),
        withdrawn: BTreeSet::new(),
    };

    mgr.add_peer(make_config(SOURCE, SOURCE_ASN), false)
        .await
        .unwrap();
    let (mut source, source_session) = establish_source(&mut mgr).await;
    let source_peer = mgr.rib_peer_of(&key(SOURCE));

    send_bgp_message(&mut source, &peer_update([198, 51, 100, 0], None)).await;
    // The source's initial dump ends; a newly Established peer's selection
    // and export are released by its End-of-RIB (RFC 4724 §2 empty UPDATE).
    send_bgp_message(
        &mut source,
        &Message::Update(UpdateMessage::build(
            &[],
            &[],
            &[],
            true,
            false,
            Ipv4UnicastMode::Body,
        )),
    )
    .await;
    // Positive ingestion proof before the observer is consulted: the real
    // session's UPDATE reached the RIB and is selected under this peer.
    await_loc_rib_count(&rib_tx, 1).await;
    observer.await_advertised(prefix()).await;

    drop(source);
    await_back_to_idle(&mut mgr, source_session).await;
    assert!(
        mgr.peers[&key(SOURCE)]
            .handle()
            .session_end_retention()
            .theirs,
        "the real session's own end retained its routes"
    );
    await_retention(&rib_tx, source_peer, 1).await;
    await_loc_rib_count(&rib_tx, 1).await;

    Retained {
        mgr,
        rib_tx,
        rib_task,
        observer,
        source_peer,
    }
}

#[tokio::test]
async fn session_reset_reload_purges_gr_retained_routes() {
    let mut fixture = retained_source().await;
    let changed = make_config(SOURCE, SOURCE_ASN + 1);
    let outcome = fixture
        .mgr
        .reconcile_peers(Vec::new(), Vec::new(), vec![changed])
        .await;
    assert!(outcome.failures.is_empty(), "{:?}", outcome.failures);

    fixture.observer.await_withdrawn(prefix()).await;
    assert_eq!(
        await_retention(&fixture.rib_tx, fixture.source_peer, 0)
            .await
            .stale_routes,
        0,
        "the rebuilt peer holds no retained routes"
    );
    await_loc_rib_count(&fixture.rib_tx, 0).await;
    fixture.rib_task.abort();
}

#[tokio::test]
async fn unchanged_policy_reload_keeps_the_retained_row_advertised() {
    let mut fixture = retained_source().await;

    fixture
        .mgr
        .apply_resolved_policy_snapshot(vec![ResolvedPeerPolicy {
            address: SOURCE,
            interface: None,
            import_policy: None,
            export_policy: None,
        }])
        .await
        .expect("an unchanged import chain applies");

    // RIB-side positive state, behind the reload's own commands.
    assert_eq!(
        await_retention(&fixture.rib_tx, fixture.source_peer, 1)
            .await
            .stale_routes,
        1,
        "an unchanged reload keeps the retention"
    );
    assert_eq!(
        advertised_count(&fixture.rib_tx, observer_peer()).await,
        1,
        "the RIB still advertises the retained row"
    );
    await_loc_rib_count(&fixture.rib_tx, 1).await;

    // The advertised-count reply is behind any update the RIB queued here,
    // so draining now sees the observer's current view.
    fixture.observer.drain();
    assert!(
        fixture.observer.routes.contains(&prefix()),
        "the observer still holds the row"
    );
    assert!(
        !fixture.observer.withdrawn.contains(&prefix()),
        "an unchanged reload sends no withdrawal"
    );
    fixture.rib_task.abort();
}

#[tokio::test]
async fn tightened_import_reload_withdraws_gr_retained_routes() {
    let mut fixture = retained_source().await;

    fixture
        .mgr
        .apply_resolved_policy_snapshot(vec![ResolvedPeerPolicy {
            address: SOURCE,
            interface: None,
            import_policy: Some(deny_policy_chain()),
            export_policy: None,
        }])
        .await
        .expect("the tightened import chain applies");

    fixture.observer.await_withdrawn(prefix()).await;
    assert_eq!(
        await_retention(&fixture.rib_tx, fixture.source_peer, 0)
            .await
            .stale_routes,
        0,
        "the rows the new chain denies are purged"
    );
    await_loc_rib_count(&fixture.rib_tx, 0).await;
    fixture.rib_task.abort();
}
