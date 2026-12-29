//! Establish and tear down one history peer through the real session FSM.
//!
//! `connect` builds the local config, feeds the peer's real OPEN through
//! `OpenReceived`, and leaves the session's own OPEN and KEEPALIVE queued on
//! the loopback wire for the caller. `disconnect` drives the FSM:
//! `hard` is an administrative reset (Cease/4, no GR retention); the soft
//! path is a TCP loss (GR/LLGR retention stays eligible).
use super::*;
use rustbgpd_wire::{
    AddPathFamily, AddPathMode, Capability, GracefulRestartFamily, LlgrFamily, OpenMessage,
    OrfCapEntry, OrfCapType, OrfSendReceive, OrfType, Safi,
};

pub(super) const PEER_ASN: u32 = 65001;
pub(super) const GR_RESTART_TIME: u16 = 120;
pub(super) const LLGR_STALE_TIME: u32 = 3600;

/// The remote peer's OPEN: one credential profile per peer id.
///
/// All peers are iBGP in [`PEER_ASN`]. Peers 1..6 are RR clients (1 and 2
/// also act as route sources); peer 7 is the other cluster's non-client.
/// `generation > 1` sets the GR R-bit and `forwarding` sets the F-bit on
/// every advertised GR and LLGR family.
pub(super) fn remote_open(id: u8, generation: u64, forwarding: bool) -> OpenMessage {
    let families = families(id);
    let mut capabilities: Vec<Capability> = families
        .iter()
        .map(|&(afi, safi)| Capability::MultiProtocol { afi, safi })
        .collect();
    let four_octet_as = id != 6;
    if four_octet_as {
        capabilities.push(Capability::FourOctetAs { asn: PEER_ASN });
    }
    let graceful_restart = id != 6;
    if graceful_restart {
        capabilities.push(Capability::GracefulRestart {
            restart_state: generation > 1,
            notification: false,
            restart_time: GR_RESTART_TIME,
            families: families
                .iter()
                .map(|&(afi, safi)| GracefulRestartFamily {
                    afi,
                    safi,
                    forwarding_preserved: forwarding,
                })
                .collect(),
        });
        if id != 5 {
            capabilities.push(Capability::LongLivedGracefulRestart(
                families
                    .iter()
                    .map(|&(afi, safi)| LlgrFamily {
                        afi,
                        safi,
                        forwarding_preserved: forwarding,
                        stale_time: LLGR_STALE_TIME,
                    })
                    .collect(),
            ));
        }
    }
    if id == 3 {
        capabilities.push(Capability::AddPath(vec![AddPathFamily {
            afi: V4.0,
            safi: V4.1,
            send_receive: AddPathMode::Both,
        }]));
    }
    if id == 4 {
        capabilities.push(Capability::RouteRefresh);
        capabilities.push(Capability::EnhancedRouteRefresh);
        capabilities.push(Capability::OutboundRouteFilter(
            families
                .iter()
                .filter(|&&(_, safi)| safi == Safi::Unicast)
                .map(|&(afi, safi)| OrfCapEntry {
                    afi,
                    safi,
                    orf_types: vec![OrfCapType {
                        orf_type: OrfType::AddressPrefix,
                        send_receive: OrfSendReceive::Send,
                    }],
                })
                .collect(),
        ));
    } else if matches!(id, 2 | 5) {
        capabilities.push(Capability::RouteRefresh);
    }
    OpenMessage {
        version: 4,
        my_as: u16::try_from(PEER_ASN).expect("peer ASN fits a two-octet OPEN"),
        bgp_identifier: addr(id),
        hold_time: 90,
        capabilities,
    }
}

fn peer_config(id: u8) -> PeerConfig {
    let mut config = PeerConfig::new(PEER_ASN, PEER_ASN, CLUSTER);
    config.connect_retry_secs = 30;
    config.families = families(id);
    config.graceful_restart = id != 6;
    config.gr_restart_time = GR_RESTART_TIME;
    config.llgr_stale_time = if matches!(id, 5 | 6) {
        0
    } else {
        LLGR_STALE_TIME
    };
    config.prefix_orf_receive = id == 4;
    config.add_path_receive = id == 3;
    config.add_path_send = id == 3;
    config
}

fn assert_negotiated(session: &PeerSession, id: u8) {
    let negotiated = session
        .negotiated
        .as_ref()
        .expect("Established session has negotiated state");
    for family in &families(id) {
        assert!(
            negotiated.negotiated_families.contains(family),
            "peer {id}: family {family:?} was not negotiated"
        );
    }
    assert_eq!(
        negotiated.four_octet_as,
        id != 6,
        "peer {id}: four-octet AS capability"
    );
    assert_eq!(
        negotiated.peer_gr_capable,
        id != 6,
        "peer {id}: GR capability"
    );
    assert_eq!(
        negotiated.peer_llgr_capable,
        !matches!(id, 5 | 6),
        "peer {id}: LLGR capability"
    );
    assert_eq!(
        negotiated.peer_route_refresh,
        matches!(id, 2 | 4 | 5),
        "peer {id}: basic refresh capability"
    );
    assert_eq!(
        negotiated.peer_enhanced_route_refresh,
        id == 4,
        "peer {id}: enhanced refresh capability"
    );
    assert_eq!(
        negotiated.negotiated_orf_recv.contains(&V4),
        id == 4,
        "peer {id}: ORF receive negotiation"
    );
    if id == 3 {
        assert_eq!(
            negotiated.add_path_families.get(&V4),
            Some(&AddPathMode::Both),
            "peer 3: IPv4 unicast Add-Path"
        );
        assert_eq!(
            negotiated.add_path_families.len(),
            1,
            "peer 3: Add-Path is IPv4 unicast only"
        );
    } else {
        assert!(
            negotiated.add_path_families.is_empty(),
            "peer {id}: unexpected Add-Path"
        );
    }
}

/// Bring one history peer to Established through its real OPEN exchange.
///
/// The session's own OPEN and KEEPALIVE remain queued on `Peer.wire` for the
/// caller's handshake capture.
pub(super) async fn connect(tx: &Tx, id: u8, generation: u64, forwarding: bool) -> Peer {
    let config = peer_config(id);
    let llgr_stale_time = config.llgr_stale_time;
    let mut session = make_test_session_with_peer_config(config);
    session.peer_ip = addr(id).into();
    session.config.remote_addr = std::net::SocketAddr::new(addr(id).into(), 179);
    let peer_label = session.config.peer_label();
    session.peer_label = peer_label;
    session.rib_tx = tx.clone();
    session.session_identity = SessionIdentity::primary(generation);
    session.config.cluster_id = Some(CLUSTER);
    session.config.route_reflector_client = id != 7;
    session.config.llgr_stale_time = llgr_stale_time;
    session.config.local_ipv6_nexthop = Some("2001:db8::1".parse().expect("static IPv6 next hop"));

    let (local, wire) = connected_stream_pair().await;
    local
        .set_nodelay(true)
        .expect("enable TCP_NODELAY on the session socket");
    wire.set_nodelay(true)
        .expect("enable TCP_NODELAY on the peer wire");
    session.test_install_stream(local);

    session.drive_fsm(Event::ManualStart).await;
    session
        .drive_fsm(Event::OpenReceived(remote_open(id, generation, forwarding)))
        .await;
    session.drive_fsm(Event::KeepaliveReceived).await;
    assert_eq!(
        session.fsm.state(),
        SessionState::Established,
        "peer {id} did not reach Established"
    );
    assert_negotiated(&session, id);

    Peer { session, wire }
}

/// Tear one history peer down through its FSM and wait for its writer.
///
/// `hard = true` drives `AdministrativeReset`: Cease/4, `Notification teardown`
/// so GR/LLGR routes are purged. `hard = false` simulates TCP loss:
/// `handle_tcp_disconnect` plus `TcpConnectionFails`, preserving retention for
/// peers that negotiated GR/LLGR. Already-Idle sessions are left alone.
pub(super) async fn disconnect(peer: &mut Peer, hard: bool) {
    if peer.session.fsm.state() == SessionState::Idle {
        return;
    }
    if hard {
        peer.session
            .drive_fsm(Event::AdministrativeReset { reason: None })
            .await;
    } else {
        peer.session.handle_tcp_disconnect();
        peer.session.drive_fsm(Event::TcpConnectionFails).await;
    }
    peer.session.join_closed_writer().await;
    assert_eq!(
        peer.session.fsm.state(),
        SessionState::Idle,
        "disconnect must leave the session Idle"
    );
}
