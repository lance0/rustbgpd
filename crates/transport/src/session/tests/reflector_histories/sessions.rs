//! Establish and tear down one history peer through the real session FSM.
//!
//! `connect` builds the route-reflector local config, feeds the peer's real
//! OPEN through `OpenReceived`, and leaves the session's own OPEN and
//! KEEPALIVE queued on the loopback wire for the caller. `member` does the
//! same for one route-server member. `disconnect` drives the FSM:
//! `hard` is an administrative reset (Cease/4, no GR retention); the soft
//! path is a TCP loss (GR/LLGR retention stays eligible).
use super::rs::{V6, asn};
use super::*;
use rustbgpd_wire::constants::AS_TRANS;
use rustbgpd_wire::{
    AddPathFamily, AddPathMode, BgpRole, Capability, ExtendedNextHopFamily, GracefulRestartFamily,
    LlgrFamily, OpenMessage, OrfCapEntry, OrfCapType, OrfSendReceive, OrfType, PathsLimitFamily,
    Safi,
};

pub(super) const PEER_ASN: u32 = 65001;
pub(super) const GR_RESTART_TIME: u16 = 120;
pub(super) const LLGR_STALE_TIME: u32 = 3600;

/// The route-reflector remote OPEN: one credential profile per peer id.
///
/// All peers are iBGP in [`PEER_ASN`]. Peers 1..6 are RR clients (1 and 2
/// also act as route sources); peer 7 is the other cluster's non-client.
/// `generation > 1` sets the GR R-bit and `forwarding` sets the F-bit on
/// every advertised GR and LLGR family.
pub(super) fn remote_open(id: u8, generation: u64, forwarding: bool) -> OpenMessage {
    open(id, generation, forwarding, &families(id), PEER_ASN)
}

fn open(
    id: u8,
    generation: u64,
    forwarding: bool,
    families: &[Family],
    remote_asn: u32,
) -> OpenMessage {
    let member = remote_asn != PEER_ASN;
    let mut capabilities: Vec<Capability> = families
        .iter()
        .map(|&(afi, safi)| Capability::MultiProtocol { afi, safi })
        .collect();
    if id != 6 {
        capabilities.push(Capability::FourOctetAs { asn: remote_asn });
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
            send_receive: if member {
                AddPathMode::Receive
            } else {
                AddPathMode::Both
            },
        }]));
        if member {
            capabilities.push(Capability::PathsLimit(vec![PathsLimitFamily {
                afi: V4.0,
                safi: V4.1,
                receive_limit: 2,
            }]));
        }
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
    } else if matches!(id, 2 | 5) || (member && id == 1) {
        capabilities.push(Capability::RouteRefresh);
    }
    if member && matches!(id, 7 | 9) {
        capabilities.push(Capability::ExtendedNextHop(vec![ExtendedNextHopFamily {
            nlri_afi: V4.0,
            nlri_safi: V4.1,
            next_hop_afi: Afi::Ipv6,
        }]));
    }
    if member && id != 6 {
        capabilities.push(Capability::Role {
            role: BgpRole::RouteServerClient,
        });
    }
    OpenMessage {
        version: 4,
        my_as: u16::try_from(remote_asn).unwrap_or(AS_TRANS),
        bgp_identifier: addr(id),
        hold_time: 90,
        capabilities,
    }
}

fn peer_config(id: u8, remote_asn: u32, families: Vec<Family>) -> PeerConfig {
    let mut config = PeerConfig::new(PEER_ASN, remote_asn, CLUSTER);
    config.connect_retry_secs = 30;
    config.families = families;
    config.graceful_restart = id != 6;
    config.gr_restart_time = GR_RESTART_TIME;
    config.llgr_stale_time = if matches!(id, 5 | 6) {
        0
    } else {
        LLGR_STALE_TIME
    };
    config.prefix_orf_receive = id == 4;
    config.add_path_send = id == 3;
    if remote_asn == PEER_ASN {
        config.add_path_receive = id == 3;
    } else {
        config.local_role = (id != 6).then_some(BgpRole::RouteServer);
        config.add_path_send_max = if id == 3 { 2 } else { 0 };
    }
    config
}

/// An explicit permit-all chain so the eBGP member satisfies RFC 8212 in
/// both directions instead of inheriting an omitted policy.
fn explicit_permit() -> PolicyChain {
    PolicyChain::new(vec![Policy {
        entries: vec![retention_statement(None, PolicyAction::Permit)],
        default_action: PolicyAction::Permit,
    }])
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

fn assert_member_negotiated(session: &PeerSession, id: u8) {
    let negotiated = session
        .negotiated
        .as_ref()
        .expect("Established session has negotiated state");
    for family in [V4, V6] {
        assert!(
            negotiated.negotiated_families.contains(&family),
            "member {id}: family {family:?} was not negotiated"
        );
    }
    assert_eq!(
        negotiated.four_octet_as,
        id != 6,
        "member {id}: four-octet AS capability"
    );
    assert_eq!(
        negotiated.peer_gr_capable,
        id != 6,
        "member {id}: GR capability"
    );
    assert_eq!(
        negotiated.peer_llgr_capable,
        !matches!(id, 5 | 6),
        "member {id}: LLGR capability"
    );
    assert_eq!(
        negotiated.peer_route_refresh,
        matches!(id, 1 | 2 | 4 | 5),
        "member {id}: basic refresh capability"
    );
    assert_eq!(
        negotiated.peer_enhanced_route_refresh,
        id == 4,
        "member {id}: enhanced refresh capability"
    );
    for family in [V4, V6] {
        assert_eq!(
            negotiated.negotiated_orf_recv.contains(&family),
            id == 4,
            "member {id}: ORF receive negotiation for {family:?}"
        );
    }
    if id == 3 {
        assert_eq!(
            negotiated.add_path_families.get(&V4),
            Some(&AddPathMode::Send),
            "member 3: server sends IPv4 unicast Add-Path"
        );
        assert_eq!(
            negotiated.add_path_families.len(),
            1,
            "member 3: Add-Path is IPv4 unicast only"
        );
        assert_eq!(
            negotiated.effective_add_path_send_limits.get(&V4),
            Some(&2),
            "member 3: two paths sent"
        );
    } else {
        assert!(
            negotiated.add_path_families.is_empty(),
            "member {id}: unexpected Add-Path"
        );
        assert!(
            negotiated.peer_paths_limits.is_empty(),
            "member {id}: unexpected Paths-Limit"
        );
    }
    if matches!(id, 7 | 9) {
        assert_eq!(
            negotiated.extended_nexthop_families.get(&V4),
            Some(&Afi::Ipv6),
            "member {id}: RFC 8950 IPv4 over IPv6 next hop"
        );
        assert_eq!(
            negotiated.extended_nexthop_families.len(),
            1,
            "member {id}: Extended Next Hop is IPv4 unicast only"
        );
    } else {
        assert!(
            negotiated.extended_nexthop_families.is_empty(),
            "member {id}: unexpected Extended Next Hop"
        );
    }
    let expected_local = (id != 6).then_some(BgpRole::RouteServer);
    let expected_remote = (id != 6).then_some(BgpRole::RouteServerClient);
    assert_eq!(
        negotiated.local_role, expected_local,
        "member {id}: local RFC 9234 role"
    );
    assert_eq!(
        negotiated.remote_role, expected_remote,
        "member {id}: remote RFC 9234 role"
    );
    assert_eq!(
        negotiated.role_negotiated,
        id != 6,
        "member {id}: role negotiation"
    );
}

async fn establish(
    mut session: PeerSession,
    tx: &Tx,
    id: u8,
    generation: u64,
    open: OpenMessage,
    verify: fn(&PeerSession, u8),
) -> Peer {
    session.peer_ip = addr(id).into();
    session.config.remote_addr = std::net::SocketAddr::new(addr(id).into(), 179);
    let peer_label = session.config.peer_label();
    session.peer_label = peer_label;
    session.rib_tx = tx.clone();
    session.session_identity = SessionIdentity::primary(generation);
    session.config.local_ipv6_nexthop = Some("2001:db8::1".parse().expect("static IPv6 next hop"));

    let (local, wire) = connected_stream_pair().await;
    local
        .set_nodelay(true)
        .expect("enable TCP_NODELAY on the session socket");
    wire.set_nodelay(true)
        .expect("enable TCP_NODELAY on the peer wire");
    session.test_install_stream(local);

    session.drive_fsm(Event::ManualStart).await;
    session.drive_fsm(Event::OpenReceived(open)).await;
    session.drive_fsm(Event::KeepaliveReceived).await;
    assert_eq!(
        session.fsm.state(),
        SessionState::Established,
        "peer {id} did not reach Established"
    );
    verify(&session, id);

    Peer { wire, session }
}

/// Bring one history peer to Established through its real OPEN exchange.
///
/// The session's own OPEN and KEEPALIVE remain queued on `Peer.wire` for the
/// caller's handshake capture.
pub(super) async fn connect(tx: &Tx, id: u8, generation: u64, forwarding: bool) -> Peer {
    let config = peer_config(id, PEER_ASN, families(id));
    let llgr_stale_time = config.llgr_stale_time;
    let mut session = make_test_session_with_peer_config(config);
    session.config.cluster_id = Some(CLUSTER);
    session.config.route_reflector_client = id != 7;
    session.config.llgr_stale_time = llgr_stale_time;
    if id == 3 {
        session.export_policy = Some(validation::add_path_denied_policy());
    }
    establish(
        session,
        tx,
        id,
        generation,
        remote_open(id, generation, forwarding),
        assert_negotiated,
    )
    .await
}

/// Bring one route-server member to Established through its real OPEN
/// exchange.
///
/// The member is eBGP with explicit permit import and export chains,
/// transparent route-server mode, RFC 9234 Route Server role (except the
/// legacy member 6), RS control communities, and unset prefix limits.
pub(super) async fn member(
    tx: &Tx,
    id: u8,
    generation: u64,
    forwarding: bool,
    per_client: bool,
) -> Peer {
    let config = peer_config(id, asn(id), vec![V4, V6]);
    let stale_time = config.llgr_stale_time;
    let mut session = make_test_session_with_peer_config(config);
    session.config.llgr_stale_time = stale_time;
    let permit = explicit_permit();
    session.install_import_policy(Some(permit.clone()));
    session.export_policy = Some(permit);
    session.config.route_server_client = true;
    session.config.per_client_best = per_client;
    session.config.rs_control_communities = true;
    session.config.interpret_rfc1997 = false;
    establish(
        session,
        tx,
        id,
        generation,
        open(id, generation, forwarding, &[V4, V6], asn(id)),
        assert_member_negotiated,
    )
    .await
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
