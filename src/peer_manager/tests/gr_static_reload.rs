//! A static neighbor whose real session is down under graceful restart while
//! the RIB still holds its rows. A session-reset reload, or an import chain
//! the retained Adj-RIB-In predates, must withdraw those rows; an unchanged
//! reload must keep them selected and advertised.
//!
//! The source is a real TCP session driven through the peer manager. The
//! receiver is one RIB outbound registration read directly, so the assertions
//! are about what the RIB advertised and withdrew, not about a test channel
//! that merely stayed empty.

mod api_pairing;
mod busy_validation;
mod candidate_rollback;
mod command_before_crash_notice;
mod crashed_replacement;
mod dial_import;
mod down_import_settle;
mod established_import_claim;
mod export_generation;
mod group_move;
mod import_pairing;
mod import_probe;
mod kept_input;
mod limit_rollback;
mod lost_sessions;
mod mixed_import;
mod owed_refresh;
mod refused_policy;
mod restart_reconnect;
mod staged_commit;

use super::collision::{peer_update, read_bgp_message, send_bgp_message};
use super::*;

use std::collections::BTreeSet;

use rustbgpd_api::peer_types::ResolvedPeerPolicy;
use rustbgpd_rib::update::OutboundRouteUpdate;
use rustbgpd_rib::{PeerId, PeerRetention, RibManager};
use rustbgpd_transport::{RibPeerSlot, SessionIdentity};
use rustbgpd_wire::{Ipv4Prefix, Ipv4UnicastMode, Prefix, UpdateMessage};

use crate::peer_manager::policy::PolicySnapshotFailureKind;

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
    register_observer_with(rib_tx, Vec::new()).await
}

async fn register_observer_with(
    rib_tx: &mpsc::Sender<RibUpdate>,
    negotiated_llgr_families: Vec<(Afi, Safi)>,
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
            sole_neighbor: false,
            orr_vantage: None,
            add_path_send_families: Vec::new(),
            negotiated_orf_recv: Vec::new(),
            negotiated_llgr_families,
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

/// [`manager_with_rib`] starting from a loaded configuration, so a peer's
/// resolved group and neighbor records exist before a catalog edit or a
/// reload generation compares against them.
fn manager_with_rib_for(
    config: Config,
) -> (
    PeerManager,
    mpsc::Sender<RibUpdate>,
    tokio::task::JoinHandle<()>,
) {
    let (mgr, rib_tx, rib_task, _) = manager_with_rib_and_roster_for(config);
    (mgr, rib_tx, rib_task)
}

/// [`manager_with_rib_for`] with the export counters `GetPolicyStats` reads.
fn manager_with_rib_and_roster_for(
    config: Config,
) -> (
    PeerManager,
    mpsc::Sender<RibUpdate>,
    tokio::task::JoinHandle<()>,
    rustbgpd_rib::export_roster::ExportRosterReader,
) {
    let (rib_tx, rib_rx) = mpsc::channel(64);
    let (_query_tx, query_rx) = mpsc::channel(4);
    let cluster_id = config.cluster_id();
    let rib = RibManager::new(rib_rx, query_rx, None, cluster_id, BgpMetrics::new())
        .with_conditional_advertisements(config.conditional_advertisement_set().unwrap());
    let exports = rib.export_roster();
    let rib_task = tokio::spawn(rib.run());
    let (_tx, rx) = mpsc::channel(16);
    let mgr = PeerManager::new_with_config(
        rx,
        mpsc::channel(1).1,
        config.global.asn,
        config
            .global
            .router_id
            .parse()
            .expect("configured router id"),
        cluster_id,
        None,
        BgpMetrics::new(),
        rib_tx.clone(),
        None,
        None,
        config,
    );
    (mgr, rib_tx, rib_task, exports)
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
                    forwarding_preserved: true,
                }],
            },
        ],
    }
}

/// The LLGR-only shape of [`graceful_open`]: the family is listed in the LLGR
/// capability but not the GR one, so RFC 9494 §4.2 gives it a zero restart
/// time and the RIB enters the LLGR phase at once instead of waiting out a GR
/// timer.
fn graceful_open_llgr(asn: u32) -> OpenMessage {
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
                families: Vec::new(),
            },
            Capability::LongLivedGracefulRestart(vec![rustbgpd_wire::LlgrFamily {
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
                forwarding_preserved: true,
                stale_time: 300,
            }]),
        ],
    }
}

/// Accept a real inbound connection for the static source (the RIB replaces
/// an idle primary or promotes a collision candidate) and complete the
/// handshake. Returns the peer end and the session id that owns it.
async fn establish_source_with(mgr: &mut PeerManager, open: OpenMessage) -> (TcpStream, u64) {
    establish_peer_with(mgr, SOURCE, open).await
}

async fn establish_peer_with(
    mgr: &mut PeerManager,
    address: IpAddr,
    open: OpenMessage,
) -> (TcpStream, u64) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let listener_addr = listener.local_addr().unwrap();
    let connecting = tokio::spawn(async move { TcpStream::connect(listener_addr).await.unwrap() });
    let (server, _remote) = listener.accept().await.unwrap();
    let mut client = connecting.await.unwrap();
    mgr.handle_inbound(server, sock(address), None, None).await;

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
    send_bgp_message(&mut client, &Message::Open(open)).await;
    send_bgp_message(&mut client, &Message::Keepalive).await;
    // Handling the retired session's last notice can consume the candidate's
    // OpenReceived in the same round. Wait for promotion, not a second notice.
    if let Some(candidate) = mgr.peers[&key(address)].pending_inbound.as_ref() {
        let id = candidate.session_id;
        tokio::time::timeout(Duration::from_secs(5), async {
            while mgr.peers[&key(address)].pending_inbound.is_some() {
                let notice = mgr.session_notify_rx.recv().await.unwrap();
                mgr.handle_session_notification(notice).await;
            }
        })
        .await
        .expect("the inbound collision resolves");
        assert_eq!(mgr.peers[&key(address)].session_id(), id);
    }
    await_peer_established(mgr, address).await;
    (client, mgr.peers[&key(address)].session_id())
}

async fn await_source_established(mgr: &mut PeerManager) {
    await_peer_established(mgr, SOURCE).await;
}

async fn await_peer_established(mgr: &mut PeerManager, address: IpAddr) {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            while let Ok(notice) = mgr.session_notify_rx.try_recv() {
                mgr.handle_session_notification(notice).await;
            }
            let commands = mgr.peers[&key(address)].handle().commands_sender();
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

/// Wait until the session has left its connection and the manager has handled
/// that. This asks the session instead of looking for its `BackToIdle` notice:
/// the manager handles all queued notices in one round, so that one is gone
/// when an earlier notice was still queued with it. A session that the manager
/// no longer has is over too.
async fn await_back_to_idle(mgr: &mut PeerManager, session_id: u64) {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let commands = mgr.peer_key_for_session(session_id).and_then(|peer| {
                let managed = &mgr.peers[&peer];
                if managed.session_id() == session_id {
                    return Some(managed.handle().commands_sender());
                }
                let candidate = managed.pending_inbound.as_ref();
                candidate
                    .filter(|candidate| candidate.session_id == session_id)
                    .map(|candidate| candidate.handle.commands_sender())
            });
            let over = match commands {
                None => true,
                Some(commands) => PeerHandle::query_state_with(commands, Duration::from_secs(1))
                    .await
                    .is_some_and(|state| {
                        matches!(
                            state.fsm_state,
                            SessionState::Idle | SessionState::Connect | SessionState::Active
                        )
                    }),
            };
            // The session sent its notice before it answered.
            while let Ok(notice) = mgr.session_notify_rx.try_recv() {
                mgr.handle_session_notification(notice).await;
            }
            if over {
                return;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the source session goes idle");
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
    retained_source_with(make_config(SOURCE, SOURCE_ASN), graceful_open(SOURCE_ASN)).await
}

async fn retained_source_with(config: PeerManagerNeighborConfig, open: OpenMessage) -> Retained {
    let (fixture, source) = Box::pin(established_source(config, open)).await;
    retained_after_established(fixture, source).await
}

/// A retained source whose manager starts from `manager_config`, so the
/// source is a member of a configured peer group before the test edits it.
async fn retained_source_in_group(manager_config: Config) -> Retained {
    let mut source_config = make_config(SOURCE, SOURCE_ASN);
    source_config.peer_group = Some("edge".to_string());
    let (mgr, rib_tx, rib_task) = manager_with_rib_for(manager_config);
    let (fixture, source) = Box::pin(established_source_on(
        mgr,
        rib_tx,
        rib_task,
        source_config,
        graceful_open(SOURCE_ASN),
    ))
    .await;
    Box::pin(retained_after_established(fixture, source)).await
}

/// Drop the source's transport and wait for the RIB to hold its row as
/// graceful-restart retention.
async fn drop_source_into_retention(
    mgr: &mut PeerManager,
    rib_tx: &mpsc::Sender<RibUpdate>,
    source_peer: PeerId,
    source: TcpStream,
) {
    let id = mgr.peers[&key(SOURCE)].session_id();
    drop(source);
    await_back_to_idle(mgr, id).await;
    assert!(
        mgr.peers[&key(SOURCE)]
            .handle()
            .session_end_retention()
            .theirs,
        "the source reports the retention its disconnect created"
    );
    await_retention(rib_tx, source_peer, 1).await;
    await_loc_rib_count(rib_tx, 1).await;
}

async fn retained_after_established(mut fixture: Retained, source: TcpStream) -> Retained {
    drop_source_into_retention(
        &mut fixture.mgr,
        &fixture.rib_tx,
        fixture.source_peer,
        source,
    )
    .await;
    fixture
}

/// The observer has received the row, and the caller holds the connection open.
async fn established_source(
    config: PeerManagerNeighborConfig,
    open: OpenMessage,
) -> (Retained, TcpStream) {
    let (mgr, rib_tx, rib_task) = manager_with_rib();
    Box::pin(established_source_on(mgr, rib_tx, rib_task, config, open)).await
}

async fn established_source_on(
    mut mgr: PeerManager,
    rib_tx: mpsc::Sender<RibUpdate>,
    rib_task: tokio::task::JoinHandle<()>,
    config: PeerManagerNeighborConfig,
    open: OpenMessage,
) -> (Retained, TcpStream) {
    let updates = register_observer(&rib_tx).await;
    let mut observer = Observer {
        updates,
        routes: BTreeSet::new(),
        withdrawn: BTreeSet::new(),
    };

    mgr.add_peer(config).await.unwrap();
    let (mut source, source_session) = establish_source_with(&mut mgr, open).await;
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

    assert_eq!(
        mgr.peers[&key(SOURCE)].session_id(),
        source_session,
        "the fixture keeps the session that established"
    );

    (
        Retained {
            mgr,
            rib_tx,
            rib_task,
            observer,
            source_peer,
        },
        source,
    )
}

/// Install a static source whose real session dials `listener`, so the test
/// can re-establish the same actor after the manager detached it. The remote
/// address is the listener's own loopback address, so session notifications
/// still carry the neighbor key the manager knows.
fn insert_dialing_source(
    mgr: &mut PeerManager,
    listener: &TcpListener,
) -> (mpsc::Sender<PeerCommand>, PeerId) {
    insert_dialing_source_with_retry(mgr, listener, DEFAULT_CONNECT_RETRY_TIME.into())
}

fn insert_dialing_source_with_retry(
    mgr: &mut PeerManager,
    listener: &TcpListener,
    retry: u32,
) -> (mpsc::Sender<PeerCommand>, PeerId) {
    let peer = key(SOURCE);
    let mut transport = mgr.build_transport_config(&make_config(SOURCE, SOURCE_ASN));
    transport.peer.connect_retry_secs = retry;
    transport.remote_addr = listener.local_addr().expect("bound listener");
    let rib_peer = PeerId::from_addr(SOURCE);
    transport.rib_peer = RibPeerSlot::assigned(rib_peer);
    let session_id = mgr.allocate_session_id();
    let handle = PeerHandle::spawn_with_identity(
        transport.clone(),
        mgr.metrics.clone(),
        mgr.rib_tx.clone(),
        None,
        None,
        Some(mgr.session_notify_tx.clone()),
        None,
        None,
        None,
        false,
        SessionIdentity::primary(session_id),
    );
    let commands = handle.commands_sender();
    let hold_time = Some(transport.peer.hold_time);
    mgr.peers.insert(
        peer.clone(),
        ManagedPeer::new(
            handle,
            session_id,
            ManagedPeerState {
                admin_down: None,
                policy_known_down: false,
                import_install_unknown: false,
                export_install_unknown: false,
                remote_asn: SOURCE_ASN,
                description: "dialing source".to_string(),
                peer_group: None,
                configured_local_address: None,
                configured_local_asn: None,
                configured_local_asn_mode: None,
                enabled: true,
                operator_disabled: false,
                hold_time,
                max_prefixes: None,
                max_prefix_restart_seconds: None,
                transport_config: transport,
                import_policy: None,
                export_policy: None,
                pending_inbound: None,
                is_dynamic: false,
                rfc8212_external: true,
                tcp_ao_protected: false,
                accepted_dynamic_range: None,
                next_dynamic_range: None,
                pending_refresh: false,
                pending_export_apply: false,
                tcp_ao_rotation: TcpAoRotationStatus::default(),
                advertise_graceful_shutdown: false,
            },
        ),
    );
    mgr.rib_peers
        .insert(peer.clone(), RibPeerSlot::assigned(rib_peer));
    mgr.register_session(session_id, &peer);
    mgr.retain_neighbor_counters(&peer);
    (commands, rib_peer)
}

/// Accept one of `listener`'s connections and finish the BGP handshake from
/// the remote side.
async fn dialed_handshake(listener: &TcpListener) -> TcpStream {
    dialed_handshake_with(listener, graceful_open(SOURCE_ASN)).await
}

async fn dialed_handshake_with(listener: &TcpListener, open: OpenMessage) -> TcpStream {
    let mut stream = accept_dialed_open(listener).await;
    send_bgp_message(&mut stream, &Message::Open(open)).await;
    send_bgp_message(&mut stream, &Message::Keepalive).await;
    stream
}

async fn accept_dialed_open(listener: &TcpListener) -> TcpStream {
    let (mut stream, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
        .await
        .expect("the source actor dials its listener")
        .expect("the listener accepts the source actor");
    let mut buffer = BytesMut::new();
    assert!(
        matches!(
            tokio::time::timeout(
                Duration::from_secs(5),
                read_bgp_message(&mut stream, &mut buffer),
            )
            .await
            .expect("the source actor sends its OPEN"),
            Message::Open(_)
        ),
        "the dialed session opens with OPEN"
    );
    stream
}

async fn await_dialed_established(commands: &mpsc::Sender<PeerCommand>) {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if PeerHandle::query_state_with(commands.clone(), Duration::from_secs(1))
                .await
                .is_some_and(|state| state.fsm_state == SessionState::Established)
            {
                return;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the source actor reaches Established");
}

/// The replacement begins detaching an actor that still holds an earlier
/// connection's retention, and the same actor reaches Established before the
/// replacement's stop is sent. The stop's own N-bit Cease creates new
/// retention under the same session id; the detach-time capture must not end
/// it. A real actor and RIB, with the manager's own detach/settle order.
#[tokio::test]
async fn a_stop_after_reestablishing_the_detached_actor_keeps_its_new_retention() {
    let (mut mgr, rib_tx, rib_task) = manager_with_rib();
    let updates = register_observer(&rib_tx).await;
    let mut observer = Observer {
        updates,
        routes: BTreeSet::new(),
        withdrawn: BTreeSet::new(),
    };
    let listener = TcpListener::bind((SOURCE, 0)).await.unwrap();
    let (commands, source_peer) = insert_dialing_source(&mut mgr, &listener);

    commands.send(PeerCommand::Start).await.unwrap();
    let mut source = dialed_handshake(&listener).await;
    await_dialed_established(&commands).await;
    send_bgp_message(&mut source, &peer_update([198, 51, 100, 0], None)).await;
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
    await_loc_rib_count(&rib_tx, 1).await;
    observer.await_advertised(prefix()).await;

    // The earlier connection is gone; the actor holds retention under its
    // session id, which is what a detach-time capture would name.
    drop(source);
    await_retention(&rib_tx, source_peer, 1).await;

    let changed = make_config(SOURCE, SOURCE_ASN + 1);
    let prepared = mgr
        .prepare_delete(key(SOURCE), false, None, Some(&changed))
        .await
        .unwrap();
    let detached = mgr.detach_prepared(prepared, false, None).unwrap();

    // The same actor establishes while the replacement is between detach and
    // its stop. Its stop then retains under the same session id.
    commands.send(PeerCommand::Start).await.unwrap();
    let _source = dialed_handshake(&listener).await;
    await_dialed_established(&commands).await;

    mgr.delete_detached_peers(vec![detached]).await;
    for _ in 0..64 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        peer_retention(&rib_tx, source_peer).await.stale_routes,
        1,
        "the stop's own Established teardown retention survives the replacement"
    );
    for _ in 0..64 {
        tokio::task::yield_now().await;
    }
    assert_eq!(loc_rib_count(&rib_tx).await, 1);
    observer.drain();
    assert!(
        observer.routes.contains(&prefix()),
        "the downstream row survives"
    );
    assert!(
        !observer.withdrawn.contains(&prefix()),
        "no withdrawal reaches the observer"
    );
    rib_task.abort();
}

#[tokio::test]
async fn an_established_rebuild_keeps_its_stop_retention_and_the_next_rebuild_purges_it() {
    let (mut fixture, _source) =
        established_source(make_config(SOURCE, SOURCE_ASN), graceful_open(SOURCE_ASN)).await;

    // The old actor is Established when the rebuild stops it: its own
    // teardown retains the row under its original session id.
    let changed = make_config(SOURCE, SOURCE_ASN + 1);
    let outcome = fixture
        .mgr
        .reconcile_peers(Vec::new(), Vec::new(), vec![changed])
        .await;
    assert!(outcome.failures.is_empty(), "{:?}", outcome.failures);
    assert_eq!(
        await_retention(&fixture.rib_tx, fixture.source_peer, 1)
            .await
            .stale_routes,
        1,
        "the Established rebuild keeps the rows its stop retained"
    );
    assert_eq!(loc_rib_count(&fixture.rib_tx).await, 1);
    fixture.observer.drain();
    assert!(
        fixture.observer.routes.contains(&prefix()),
        "the observer still holds the retained row"
    );
    assert!(
        !fixture.observer.withdrawn.contains(&prefix()),
        "the Established rebuild withdraws nothing"
    );

    // The replacement has not reconnected. It must have inherited the
    // retention under the original owner session id, so a second rebuild
    // still ends those rows and withdraws the downstream advertisement.
    let changed = make_config(SOURCE, SOURCE_ASN + 2);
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
        "the second rebuild ends the retention the first one carried"
    );
    await_loc_rib_count(&fixture.rib_tx, 0).await;
    fixture.rib_task.abort();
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

/// The manager sends no `UpdateImportPolicy` when the resolved chain equals
/// the one it records, so this transaction never reaches the actor seam at
/// all. It pins the manager's no-delta path; the seam's equal-install guard
/// is pinned directly by [`equal_import_install_through_actor_keeps_retention`].
#[tokio::test]
async fn equal_resolved_policy_reload_sends_no_session_change_and_keeps_retention() {
    let mut fixture = retained_source().await;

    fixture
        .mgr
        .apply_resolved_policy_snapshot(vec![ResolvedPeerPolicy {
            address: SOURCE,
            interface: None,
            vrf: None,
            import_policy: None,
            export_policy: None,
        }])
        .await
        .expect("an unchanged import chain applies");

    assert_retention_and_advertisement_unchanged(&mut fixture).await;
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
            vrf: None,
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

/// The second target of a failed multi-peer apply. It answers the preflight
/// probe from Idle and the apply probe from Established without Route
/// Refresh, so the retained source above already acknowledged the changed
/// chain when this member's install is refused.
const REFUSING: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 9));

#[tokio::test]
async fn failed_multi_peer_import_apply_keeps_gr_retained_routes() {
    let mut fixture = retained_source().await;
    let _ = install_import_recording_peer_at(&mut fixture.mgr, &key(REFUSING), false, 1, None);

    let failure = fixture
        .mgr
        .apply_resolved_policy_snapshot_classified(
            vec![
                ResolvedPeerPolicy {
                    address: SOURCE,
                    interface: None,
                    vrf: None,
                    import_policy: Some(deny_policy_chain()),
                    export_policy: None,
                },
                ResolvedPeerPolicy {
                    address: REFUSING,
                    interface: None,
                    vrf: None,
                    import_policy: Some(deny_policy_chain()),
                    export_policy: None,
                },
            ],
            false,
        )
        .await
        .expect_err("the second member refuses the import change");
    assert_eq!(
        failure.kind,
        PolicySnapshotFailureKind::FullyCompensated,
        "the source's prior chain was restored: {}",
        failure.message
    );

    assert_retention_and_advertisement_unchanged(&mut fixture).await;
    fixture.rib_task.abort();
}

#[tokio::test]
async fn conflicting_import_targets_cannot_spend_the_same_down_proof_twice() {
    let mut fixture = retained_source().await;
    let _ = install_import_recording_peer_at(&mut fixture.mgr, &key(REFUSING), false, 1, None);
    let target = |address, policy| ResolvedPeerPolicy {
        address,
        interface: None,
        vrf: None,
        import_policy: Some(policy),
        export_policy: None,
    };
    let failure = fixture
        .mgr
        .apply_resolved_policy_snapshot_classified(
            vec![
                target(SOURCE, deny_policy_chain()),
                target(SOURCE, distinct_deny_policy_chain(2)),
                target(REFUSING, deny_policy_chain()),
            ],
            false,
        )
        .await
        .expect_err("two different import chains for one peer");
    assert_retention_and_advertisement_unchanged(&mut fixture).await;
    assert_eq!(failure.kind, PolicySnapshotFailureKind::RejectedNoEffect);

    // Absent dynamic peers are skipped and have no proof to consume.
    let absent = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 10));
    let priors = fixture
        .mgr
        .apply_resolved_policy_snapshot(vec![
            target(absent, deny_policy_chain()),
            target(absent, distinct_deny_policy_chain(2)),
        ])
        .await
        .unwrap();
    assert!(priors.is_empty());
    fixture.rib_task.abort();
}

async fn assert_retention_and_advertisement_unchanged(fixture: &mut Retained) {
    assert_eq!(
        peer_retention(&fixture.rib_tx, fixture.source_peer)
            .await
            .stale_routes,
        1,
        "the RIB still holds the original row"
    );
    assert_eq!(loc_rib_count(&fixture.rib_tx).await, 1);
    assert_eq!(advertised_count(&fixture.rib_tx, observer_peer()).await, 1);
    // The query reply fences anything the RIB has already queued for this observer.
    fixture.observer.drain();
    assert!(fixture.observer.routes.contains(&prefix()));
    assert!(!fixture.observer.withdrawn.contains(&prefix()));
}

async fn send_import_install(
    fixture: &Retained,
    policy: Option<PolicyChain>,
    install: rustbgpd_transport::ImportPolicyInstall,
) -> Result<(), rustbgpd_transport::PeerCommandError> {
    let commands = fixture.mgr.peers[&key(SOURCE)].handle().commands_sender();
    let ticket = rustbgpd_transport::CommandTicket::default();
    PeerHandle::update_import_policy_via(commands, policy, install, None, ticket).await
}

#[tokio::test]
async fn equal_import_install_through_actor_keeps_retention() {
    let mut fixture = retained_source().await;

    // The manager never sends this command for an equal chain; the actor must
    // keep the guard if one is sent directly.
    send_import_install(
        &fixture,
        None,
        rustbgpd_transport::ImportPolicyInstall::Change,
    )
    .await
    .expect("an equal chain installs");
    assert_retention_and_advertisement_unchanged(&mut fixture).await;
    fixture.rib_task.abort();
}

#[tokio::test]
async fn changed_import_install_through_actor_keeps_retention_until_commit() {
    let mut fixture = retained_source().await;

    send_import_install(
        &fixture,
        Some(deny_policy_chain()),
        rustbgpd_transport::ImportPolicyInstall::Change,
    )
    .await
    .expect("a changed chain installs on a non-Established session");
    assert_retention_and_advertisement_unchanged(&mut fixture).await;
    fixture.rib_task.abort();
}

#[tokio::test]
async fn changed_restore_without_a_continuously_down_proof_ends_retention() {
    let mut fixture = retained_source().await;

    // As on abort of a committed edit, no provisional install proves the
    // retained rows predate the policy being removed.
    send_import_install(
        &fixture,
        Some(deny_policy_chain()),
        rustbgpd_transport::ImportPolicyInstall::Restore,
    )
    .await
    .expect("a restore installs on a non-Established session");
    fixture.observer.await_withdrawn(prefix()).await;
    assert_eq!(loc_rib_count(&fixture.rib_tx).await, 0);
    fixture.rib_task.abort();
}

#[tokio::test]
async fn single_peer_import_hot_apply_purges_gr_retained_routes() {
    let mut fixture = retained_source().await;

    // A single-peer edit is its own commit: there is no later member whose
    // failure could roll it back, so the change ends retention at once.
    fixture
        .mgr
        .update_runtime_policies(SOURCE, Some(deny_policy_chain()), None)
        .await
        .expect("the single-peer import edit applies");

    fixture.observer.await_withdrawn(prefix()).await;
    assert_eq!(
        await_retention(&fixture.rib_tx, fixture.source_peer, 0)
            .await
            .stale_routes,
        0,
        "a committed single-peer import change purges the retained rows"
    );
    await_loc_rib_count(&fixture.rib_tx, 0).await;
    fixture.rib_task.abort();
}

#[tokio::test]
async fn llgr_phase_import_change_purges_retained_routes() {
    let mut config = make_config(SOURCE, SOURCE_ASN);
    config.llgr_stale_time = 300;
    let mut fixture = retained_source_with(config, graceful_open_llgr(SOURCE_ASN)).await;

    // The family is LLGR-only, so the route is held in the LLGR phase with no
    // GR timer: a surviving deadline beyond the 120 s restart time proves it.
    let retention = await_retention(&fixture.rib_tx, fixture.source_peer, 1).await;
    let remaining = retention
        .next_deadline
        .expect("LLGR retention arms a timer")
        .saturating_duration_since(tokio::time::Instant::now());
    assert!(
        remaining > Duration::from_secs(200),
        "the row is retained in the LLGR phase, not the 120 s GR phase: {remaining:?}"
    );

    fixture
        .mgr
        .apply_resolved_policy_snapshot(vec![ResolvedPeerPolicy {
            address: SOURCE,
            interface: None,
            vrf: None,
            import_policy: Some(deny_policy_chain()),
            export_policy: None,
        }])
        .await
        .expect("the tightened import chain applies");

    assert_eq!(
        await_retention(&fixture.rib_tx, fixture.source_peer, 0)
            .await
            .stale_routes,
        0,
        "a changed import ends LLGR retention too"
    );
    await_loc_rib_count(&fixture.rib_tx, 0).await;
    fixture.rib_task.abort();
}

/// The configured shape the peer-group and reload-generation regressions
/// share: the source is a member of `edge`, and `REFUSING` sits in the same
/// group but is driven by a stub session rather than a real one.
const GROUP_RELOAD_TOML: &str = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[peer_groups.edge]
hold_time = 90

[policy.definitions.deny-all]
default_action = "deny"

[[neighbors]]
address = "127.0.0.7"
remote_asn = 65002
peer_group = "edge"

[[neighbors]]
address = "127.0.0.9"
remote_asn = 65002
peer_group = "edge"
"#;

/// A stub session whose command queue is filled after it acknowledges the
/// one import install, so every later ordered command blocks in `send`.
const PURGE_WEDGED: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 10));

/// A `SetPeerGroup` event that moves `edge` onto the deny-all named chain.
/// Every other field is the group's current definition, so the change is
/// exactly the import chain, which the reload matrix classifies hot.
fn edge_deny_all_event(mgr: &PeerManager) -> rustbgpd_api::peer_types::ConfigEvent {
    let mut definition =
        crate::policy_admin::config_peer_group_to_api(&mgr.current_config.peer_groups["edge"]);
    definition.import_policy_chain = vec!["deny-all".to_string()];
    rustbgpd_api::peer_types::ConfigEvent::SetPeerGroup {
        name: "edge".to_string(),
        definition,
        ack: None,
    }
}

/// A peer-group hot edit applies its members one at a time. When a later
/// member refuses, the earlier member's forward import change is rolled
/// back — but the retained rows it denied are gone, so the edit must not
/// purge them until the whole cohort commits. This is the peer-group
/// commit-point regression: on the pre-fix tree the first member's rows are
/// purged during its own apply and the reported `FullyCompensated` rollback
/// cannot bring them back.
#[tokio::test]
async fn peer_group_hot_edit_refused_by_a_later_member_keeps_gr_retained_routes() {
    use rustbgpd_api::peer_types::OwnedCatalogMutationOutcome;

    let mut fixture = retained_source_in_group(load_test_config(GROUP_RELOAD_TOML)).await;
    let prior_config = fixture.mgr.current_config.clone();
    let _ = install_import_recording_peer_at(&mut fixture.mgr, &key(REFUSING), false, 0, None);

    let outcome = fixture
        .mgr
        .apply_peer_group_change_owned(edge_deny_all_event(&fixture.mgr), keys([SOURCE, REFUSING]))
        .await;
    let OwnedCatalogMutationOutcome::FullyCompensated(CatalogMutationError::FailedPrecondition(
        message,
    )) = outcome
    else {
        panic!("a refused later member must fully compensate: {outcome:?}");
    };
    assert!(message.contains("prior peers restored"), "{message}");
    assert_eq!(
        fixture.mgr.current_config, prior_config,
        "a compensated group edit must not advance the stored definition"
    );

    // The source acknowledged the changed chain and was rolled back to the
    // prior one. Its rows were accepted under that prior chain and must
    // still be retained and advertised at the receiver.
    assert_retention_and_advertisement_unchanged(&mut fixture).await;
    fixture.rib_task.abort();
}

/// The success control for the regression above: with every member
/// accepting, the cohort commits and the retained rows are purged at the
/// commit point, so the downstream row is withdrawn.
#[tokio::test]
async fn peer_group_hot_edit_success_purges_gr_retained_routes() {
    use rustbgpd_api::peer_types::OwnedCatalogMutationOutcome;

    let mut fixture = retained_source_in_group(load_test_config(GROUP_RELOAD_TOML)).await;
    let _ = install_import_recording_peer_at(&mut fixture.mgr, &key(REFUSING), true, 0, None);

    let outcome = fixture
        .mgr
        .apply_peer_group_change_owned(edge_deny_all_event(&fixture.mgr), keys([SOURCE, REFUSING]))
        .await;
    assert!(
        matches!(outcome, OwnedCatalogMutationOutcome::Success),
        "{outcome:?}"
    );
    assert_eq!(
        fixture.mgr.current_config.peer_groups["edge"].import_policy_chain,
        vec!["deny-all".to_string()],
        "a committed group edit advances the stored definition"
    );

    fixture.observer.await_withdrawn(prefix()).await;
    assert_eq!(
        await_retention(&fixture.rib_tx, fixture.source_peer, 0)
            .await
            .stale_routes,
        0,
        "a committed group edit purges the rows its chain denies"
    );
    await_loc_rib_count(&fixture.rib_tx, 0).await;
    fixture.rib_task.abort();
}

/// A reload generation whose policy step commits and whose later hot step
/// refuses must restore the prior chains. The retained rows the policy step
/// denied are restored semantically only if the purge waited for the whole
/// generation; a failure after step 1 reports `FullyCompensated`, so the
/// rows must still be retained and advertised.
#[tokio::test]
async fn bfd_catalog_failed_generation_restores_profiles_and_gr_retained_routes() {
    use crate::config::{PreparedDatasetGeneration, plan_reload_peer_actions};
    use crate::peer_manager::generation::{CompensatedGeneration, ReloadGenerationOutcome};

    let mut fixture = retained_source_in_group(load_test_config(GROUP_RELOAD_TOML)).await;
    let prior_deadline = peer_retention(&fixture.rib_tx, fixture.source_peer)
        .await
        .next_deadline;
    let _ = install_import_recording_peer_at(&mut fixture.mgr, &key(REFUSING), true, 0, None);

    let mut candidate = fixture.mgr.current_config.clone();
    let prior_profiles = candidate.bfd_profiles.clone();
    candidate
        .bfd_profiles
        .push(crate::config::BfdProfileConfig {
            name: "unused".into(),
            min_tx_interval: 300,
            min_rx_interval: 300,
            multiplier: 3,
        });
    candidate
        .peer_groups
        .get_mut("edge")
        .expect("configured group")
        .import_policy_chain = vec!["deny-all".to_string()];
    // A hot knob change lands in step 3, after the policy snapshot. The
    // refusal makes that step fail without effect, so the generation takes
    // its compensating unwind instead of fencing.
    candidate
        .neighbors
        .all_mut()
        .find(|neighbor| neighbor.address == REFUSING.to_string())
        .expect("configured member")
        .max_prefixes = Some(1_000);
    fixture.mgr.inject_hot_update_refusals.insert(key(REFUSING));

    let actions = plan_reload_peer_actions(&fixture.mgr.current_config, &candidate)
        .expect("the candidate plans");
    let outcome = Box::pin(fixture.mgr.apply_reload_generation(
        candidate,
        actions,
        PreparedDatasetGeneration::default(),
    ))
    .await;
    let ReloadGenerationOutcome::FullyCompensated(CompensatedGeneration { error: message, .. }) =
        outcome
    else {
        panic!("a refused post-policy step must fully compensate: {outcome:?}");
    };
    assert!(message.contains("hot update"), "{message}");
    assert_eq!(fixture.mgr.current_config.bfd_profiles, prior_profiles);

    assert_retention_and_advertisement_unchanged(&mut fixture).await;
    assert_eq!(
        peer_retention(&fixture.rib_tx, fixture.source_peer)
            .await
            .next_deadline,
        prior_deadline
    );
    fixture.rib_task.abort();
}

/// A forward import change on a GR-retained Idle session binds the purge to
/// that retention. When the ordered purge cannot even reach the session's
/// command queue, the apply must stay unclean, and a content-equal retry
/// must not report success while the claim is still bound: the rows the
/// committed chain denies would remain accepted and advertised.
///
/// The wedged session below admits and acknowledges the one import install,
/// then fills its single queue slot so the later purge send blocks before
/// admission. Its retention claim is inherited from a real session that
/// bound one, so the manager observes the same outstanding obligation a
/// production actor publishes.
/// Create one genuine `RetainedConnectionState` carrying a bound import
/// retention claim (via a real retained Idle session) so unit tests can inherit
/// it into lightweight stub peers without spawning hundreds of TCP sessions.
pub(super) async fn bound_import_retention_state()
-> rustbgpd_transport::handle::RetainedConnectionState {
    use rustbgpd_transport::ImportPolicyInstall;

    let fixture = retained_source().await;
    send_import_install(
        &fixture,
        Some(named_deny_policy_chain(&[Some("held")])),
        ImportPolicyInstall::Change,
    )
    .await
    .expect("the retained Idle session acknowledges a forward import install");
    assert!(
        fixture.mgr.peers[&key(SOURCE)]
            .handle()
            .capture_import_retention_purge(),
        "the acknowledged change binds its purge"
    );
    let retained_state = fixture.mgr.peers[&key(SOURCE)]
        .handle()
        .retained_connection_state();
    fixture.rib_task.abort();
    retained_state
}

#[tokio::test]
async fn content_equal_retry_with_an_unconfirmed_purge_is_not_reported_clean() {
    use rustbgpd_transport::ImportPolicyInstall;

    let fixture = retained_source().await;
    send_import_install(
        &fixture,
        Some(named_deny_policy_chain(&[Some("held")])),
        ImportPolicyInstall::Change,
    )
    .await
    .expect("the retained Idle session acknowledges a forward import install");
    assert!(
        fixture.mgr.peers[&key(SOURCE)]
            .handle()
            .capture_import_retention_purge(),
        "the acknowledged change binds its purge"
    );
    let retained_state = fixture.mgr.peers[&key(SOURCE)]
        .handle()
        .retained_connection_state();

    let (stub_tx, mut stub_rx) = mpsc::channel::<PeerCommand>(1);
    let filler_tx = stub_tx.clone();
    let task = tokio::spawn(async move {
        while let Some(command) = stub_rx.recv().await {
            if let PeerCommand::UpdateImportPolicy { reply, .. } = command {
                // Occupy the only queue slot before acknowledging, so the
                // manager's next ordered command blocks in `send`.
                let (filler_reply, _filler_rx) = oneshot::channel();
                let _ = filler_tx
                    .send(PeerCommand::QueryState {
                        reply: filler_reply,
                    })
                    .await;
                let _ = reply.send(Ok(()));
                break;
            }
        }
        std::future::pending::<Result<(), rustbgpd_transport::TransportError>>().await
    });
    let handle = PeerHandle::from_parts(stub_tx, task);
    handle.inherit_retained_connection(&retained_state);

    let mut mgr = test_peer_manager();
    insert_test_managed_peer(&mut mgr, PURGE_WEDGED, handle, false);
    let prior = named_deny_policy_chain(&[Some("prior")]);
    mgr.peers.get_mut(&key(PURGE_WEDGED)).unwrap().import_policy = Some(prior);
    let next = named_deny_policy_chain(&[Some("next")]);

    let message = mgr
        .update_runtime_policies(PURGE_WEDGED, Some(next.clone()), None)
        .await
        .expect_err("the committed purge cannot be admitted");
    assert!(!message.is_empty(), "the failure names its cause");
    assert!(
        mgr.peers[&key(PURGE_WEDGED)]
            .handle()
            .capture_import_retention_purge(),
        "the unconfirmed purge stays outstanding"
    );

    let retry = mgr
        .update_runtime_policies(PURGE_WEDGED, Some(next), None)
        .await;
    assert!(
        retry.is_err(),
        "a content-equal retry must drain the outstanding purge or report the apply \
         as not clean, not report success while denied rows stay retained"
    );
    fixture.rib_task.abort();
}
