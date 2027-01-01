//! A prepared restart on the wire: which neighbors are closed without a
//! NOTIFICATION, and that such a close loses none of the queued updates.

use super::*;

const NOTIFICATION: u8 = 3;
/// More than the socket buffers hold, so a part is still queued at the close.
const QUEUED_UPDATES: u32 = 2_000;

/// An Established session whose peer sent the Graceful Restart capability.
async fn graceful_restart_session() -> (PeerSession, mpsc::Receiver<RibUpdate>, TcpStream) {
    let (local, peer) = connected_stream_pair().await;
    let (session, rib_rx) = graceful_restart_session_on(local).await;
    (session, rib_rx, peer)
}

async fn graceful_restart_session_on(local: TcpStream) -> (PeerSession, mpsc::Receiver<RibUpdate>) {
    let (mut session, rib_rx) = make_test_session_with_rib(65001, 65002);
    session.test_install_stream(local);
    establish_test_session(&mut session, 65002).await;
    session.config.peer.graceful_restart = true;
    session.config.peer.gr_restart_time = 120;
    change_negotiated(&mut session, |negotiated| {
        negotiated.peer_gr_capable = true;
        negotiated.peer_restart_time = 120;
        negotiated
            .peer_capabilities
            .push(Capability::GracefulRestart {
                restart_state: false,
                notification: false,
                restart_time: 120,
                families: Vec::new(),
            });
    });
    (session, rib_rx)
}

fn change_negotiated(session: &mut PeerSession, change: impl FnOnce(&mut NegotiatedSession)) {
    let mut negotiated = (*session.negotiated.clone().unwrap()).clone();
    change(&mut negotiated);
    session.negotiated = Some(Arc::new(negotiated));
}

/// A session with unicast, VPN and EVPN, on a daemon that forwards for `kernel`.
fn reflects(session: &mut PeerSession, kernel: &[(Afi, Safi)]) {
    session.config.local_forwarding_state =
        Some(crate::ForwardingStateSource::Configured(kernel.to_vec()));
    change_negotiated(session, |negotiated| {
        negotiated
            .negotiated_families
            .extend([(Afi::Ipv4, Safi::MplsVpn), (Afi::L2Vpn, Safi::Evpn)]);
    });
}

fn numbered_update(number: u32) -> Bytes {
    let mut frame = vec![0_u8; 1024];
    frame[..16].fill(0xff);
    frame[16..18].copy_from_slice(&1024_u16.to_be_bytes());
    frame[18] = 2;
    frame[1020..].copy_from_slice(&number.to_be_bytes());
    Bytes::from(frame)
}

/// Queue [`QUEUED_UPDATES`], stop the session with `command`, and read as a
/// peer that closes only after our side did and, with `talks`, sends
/// KEEPALIVEs all the time. Returns everything read, and how reading ended.
async fn close_with_queued_updates(
    mut session: PeerSession,
    mut peer: TcpStream,
    command: PeerCommand,
    talks: bool,
) -> (Vec<(u8, Vec<u8>)>, std::io::Result<()>) {
    let (commands, receiver) = mpsc::channel(8);
    session.commands = receiver;
    for number in 0..QUEUED_UPDATES {
        session
            .enqueue_bulk_encoded(numbered_update(number), false)
            .unwrap();
    }
    let (mut reader, mut sender) = peer.split();
    let keepalive = rustbgpd_wire::encode_message(&Message::Keepalive).unwrap();
    let run = tokio::spawn(async move { session.run().await });
    commands.send(command).await.unwrap();
    let mut wire = Vec::new();
    let ended = {
        let read = async { reader.read_to_end(&mut wire).await.map(|_| ()) };
        let send = async {
            // Sending fails once the connection is gone; reading tells how.
            while talks && sender.write_all(&keepalive).await.is_ok() {
                tokio::task::yield_now().await;
            }
            std::future::pending::<()>().await;
        };
        tokio::select! {
            ended = read => ended,
            () = send => unreachable!(),
        }
    };
    drop(peer);
    tokio::time::timeout(Duration::from_secs(5), run)
        .await
        .expect("the session must end")
        .unwrap()
        .unwrap();
    (parse_wire_frames(&wire), ended)
}

fn updates(frames: &[(u8, Vec<u8>)]) -> Vec<u32> {
    frames
        .iter()
        .filter(|(kind, _)| *kind == 2)
        .map(|(_, frame)| u32::from_be_bytes(frame[1020..1024].try_into().unwrap()))
        .collect()
}

fn llgr(families: &[((Afi, Safi), u32)]) -> Capability {
    let listed = families
        .iter()
        .map(|&((afi, safi), stale_time)| rustbgpd_wire::LlgrFamily {
            afi,
            safi,
            forwarding_preserved: true,
            stale_time,
        });
    Capability::LongLivedGracefulRestart(listed.collect())
}

/// A neighbor can hold our routes for less than our own Long-Lived Stale Time:
/// FRR caps it at the time that it lists for the family itself, 0 by default.
/// The report counts the family that goes first. How long the neighbor may
/// hold our routes, which keeps a dynamic neighbor's identity, stays the full
/// time: BIRD does not cap it.
#[tokio::test]
async fn the_reported_time_is_no_longer_than_the_neighbors_own_stale_time() {
    const V4: (Afi, Safi) = (Afi::Ipv4, Safi::Unicast);
    const V6: (Afi, Safi) = (Afi::Ipv6, Safi::Unicast);
    let gr = Capability::GracefulRestart {
        restart_state: false,
        notification: false,
        restart_time: 120,
        families: Vec::new(),
    };
    let cases: [(&str, Vec<Capability>, u64); 10] = [
        ("no LLGR capability", vec![], 120),
        ("a helper lists no family", vec![llgr(&[])], 720),
        ("FRR by default", vec![llgr(&[(V4, 0), (V6, 0)])], 120),
        ("shorter", vec![llgr(&[(V4, 30), (V6, 30)])], 150),
        ("longer", vec![llgr(&[(V4, 3600), (V6, 3600)])], 720),
        (
            "one family is shorter",
            vec![llgr(&[(V4, 3600), (V6, 60)])],
            180,
        ),
        ("one family is not listed", vec![llgr(&[(V4, 3600)])], 120),
        (
            "listed twice",
            vec![llgr(&[(V4, 60), (V6, 90), (V4, 20)])],
            140,
        ),
        (
            "another family is not on this session",
            vec![llgr(&[(V4, 60), (V6, 60), ((Afi::Ipv4, Safi::MplsVpn), 0)])],
            180,
        ),
        (
            "the last of two capabilities counts",
            vec![llgr(&[(V4, 0), (V6, 0)]), llgr(&[(V4, 60), (V6, 60)])],
            180,
        ),
    ];
    for (name, capabilities, reported) in cases {
        let (mut session, _rib_rx, _peer) = graceful_restart_session().await;
        session.config.llgr_stale_time = 600;
        let exchanged = !capabilities.is_empty();
        change_negotiated(&mut session, |negotiated| {
            negotiated.negotiated_families = vec![V4, V6];
            negotiated.peer_capabilities = vec![gr.clone()];
            negotiated.peer_capabilities.extend(capabilities);
        });
        let negotiated = session.negotiated.clone().unwrap();
        let report = session.prepared_restart_close(&negotiated);
        assert_eq!(report.reason, "graceful restart", "{name}");
        assert_eq!(report.keeps_routes_for.as_secs(), reported, "{name}");
        assert_eq!(
            session.helper_keeps_ours_for(&negotiated),
            Some(Duration::from_secs(if exchanged { 720 } else { 120 })),
            "{name}"
        );
        // The same for a neighbor that keeps the routes through our Cease.
        change_negotiated(&mut session, |neg| neg.peer_notification_gr = true);
        let report = session.prepared_restart_close(session.negotiated.as_ref().unwrap());
        assert_eq!(report.reason, "notification graceful restart", "{name}");
        assert_eq!(report.keeps_routes_for.as_secs(), reported, "{name}");
    }
}

/// The neighbor table: what the close puts on the wire, and what the report
/// before the stop says about the same session.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one table with a row for each kind of neighbor"
)]
async fn a_prepared_restart_closes_each_kind_of_neighbor_in_its_way() {
    type Setup = fn(&mut PeerSession);
    let cases: [(&str, Setup, bool, u64, bool); 15] = [
        ("graceful restart", |_| {}, true, 120, false),
        (
            "graceful restart",
            |session| {
                session.config.llgr_stale_time = 600;
                change_negotiated(session, |negotiated| {
                    negotiated
                        .peer_capabilities
                        .push(Capability::LongLivedGracefulRestart(Vec::new()));
                });
            },
            true,
            720,
            false,
        ),
        (
            "notification graceful restart",
            |session| change_negotiated(session, |neg| neg.peer_notification_gr = true),
            false,
            120,
            false,
        ),
        (
            "no graceful restart",
            |session| change_negotiated(session, |neg| neg.peer_capabilities.clear()),
            false,
            0,
            false,
        ),
        (
            "no graceful restart",
            |session| session.config.peer.graceful_restart = false,
            false,
            0,
            false,
        ),
        (
            "routes installed in the kernel",
            |session| {
                session.config.local_forwarding_state =
                    Some(crate::config::ForwardingStateSource::Configured(vec![(
                        Afi::Ipv4,
                        Safi::Unicast,
                    )]));
            },
            false,
            0,
            true,
        ),
        (
            "graceful restart",
            |session| {
                // Another family of the daemon is in the kernel, not this one.
                session.config.local_forwarding_state =
                    Some(crate::config::ForwardingStateSource::Configured(vec![(
                        Afi::Ipv6,
                        Safi::Unicast,
                    )]));
            },
            true,
            120,
            false,
        ),
        // A reflector ends no tunnel: its EVPN and VPN neighbors keep all
        // families.
        (
            "graceful restart",
            |session| reflects(session, &[]),
            true,
            120,
            false,
        ),
        // One family that the daemon forwards for is enough: the close is the
        // same for the whole session.
        (
            "routes installed in the kernel",
            |session| reflects(session, &[(Afi::L2Vpn, Safi::Evpn)]),
            false,
            0,
            true,
        ),
        (
            "routes installed in the kernel",
            |session| reflects(session, &[(Afi::Ipv4, Safi::MplsVpn)]),
            false,
            0,
            true,
        ),
        (
            "interface-only neighbor",
            |session| session.config.interface_only = true,
            false,
            0,
            false,
        ),
        (
            "dynamic neighbor",
            |session| {
                session.config.accepted_dynamic_range =
                    Some(rustbgpd_rib::update::AcceptedDynamicRange {
                        addr: "10.0.0.0".parse().unwrap(),
                        prefix_len: 8,
                        peer_group: "members".to_string(),
                    });
            },
            false,
            0,
            false,
        ),
        // A neighbor that keeps the routes in any case: what else applies to it
        // still has to be told, and an EVPN neighbor of a reflector that ends
        // no tunnel loses nothing.
        (
            "notification graceful restart",
            |session| {
                session.config.local_forwarding_state =
                    Some(crate::config::ForwardingStateSource::Configured(vec![(
                        Afi::Ipv4,
                        Safi::Unicast,
                    )]));
                change_negotiated(session, |neg| neg.peer_notification_gr = true);
            },
            false,
            120,
            true,
        ),
        (
            "notification graceful restart",
            |session| {
                change_negotiated(session, |neg| {
                    neg.peer_notification_gr = true;
                    neg.negotiated_families.push((Afi::L2Vpn, Safi::Evpn));
                });
            },
            false,
            120,
            false,
        ),
        (
            "notification graceful restart",
            |session| {
                session.config.local_forwarding_state =
                    Some(crate::config::ForwardingStateSource::Configured(vec![(
                        Afi::L2Vpn,
                        Safi::Evpn,
                    )]));
                change_negotiated(session, |neg| {
                    neg.peer_notification_gr = true;
                    neg.negotiated_families.push((Afi::L2Vpn, Safi::Evpn));
                });
            },
            false,
            120,
            true,
        ),
    ];
    for (row, (reason, setup, without_notification, keeps, kernel_routes)) in
        cases.into_iter().enumerate()
    {
        let (mut session, _rib_rx, peer) = graceful_restart_session().await;
        setup(&mut session);
        let report = session.prepared_restart_close(session.negotiated.as_ref().unwrap());
        assert_eq!(
            report,
            crate::PreparedRestartClose {
                without_notification,
                keeps_routes_for: Duration::from_secs(keeps),
                reason,
                kernel_routes,
            },
            "row {row}"
        );
        // Unread input must not turn the FIN into a reset.
        let (frames, ended) = close_with_queued_updates(
            session,
            peer,
            PeerCommand::ShutdownForRestart,
            without_notification,
        )
        .await;
        let notified = frames.iter().any(|(kind, _)| *kind == NOTIFICATION);
        assert_eq!(notified, !without_notification, "row {row} ({reason})");
        if without_notification {
            ended.unwrap_or_else(|error| panic!("row {row}: a reset, not a FIN: {error}"));
            assert!(
                updates(&frames).into_iter().eq(0..QUEUED_UPDATES),
                "row {row}: every queued update must arrive"
            );
        }
    }
}

/// EVPN instances come and go at run time. What the daemon forwards for when it
/// stops decides, not what it forwarded for when the session came up.
#[tokio::test]
async fn a_prepared_restart_follows_evpn_instances_added_and_removed_live() {
    const EVPN: (Afi, Safi) = (Afi::L2Vpn, Safi::Evpn);
    for (before, at_stop) in [(vec![], vec![EVPN]), (vec![EVPN], vec![])] {
        let roles = Arc::new(super::forwarding_state::CommittedRoles::default());
        roles.kernel.write().unwrap().clone_from(&before);
        let (mut session, _rib_rx, peer) = graceful_restart_session().await;
        reflects(&mut session, &[]);
        session.config.local_forwarding_state =
            Some(crate::ForwardingStateSource::Live(roles.clone()));
        let keeps = |session: &PeerSession| {
            session
                .prepared_restart_close(session.negotiated.as_ref().unwrap())
                .without_notification
        };
        assert_eq!(keeps(&session), before.is_empty());
        roles.kernel.write().unwrap().clone_from(&at_stop);
        assert_eq!(keeps(&session), at_stop.is_empty());
        let (frames, _) =
            close_with_queued_updates(session, peer, PeerCommand::ShutdownForRestart, false).await;
        assert_eq!(
            frames.iter().any(|(kind, _)| *kind == NOTIFICATION),
            !at_stop.is_empty()
        );
    }
}

/// The same session on a stop that is not prepared: the Cease, as always.
#[tokio::test]
async fn an_ordinary_stop_still_sends_the_cease_to_a_graceful_restart_neighbor() {
    let (session, _rib_rx, peer) = graceful_restart_session().await;
    let (frames, _) = close_with_queued_updates(session, peer, PeerCommand::Shutdown, false).await;
    let (kind, last) = frames.last().unwrap();
    assert_eq!(*kind, NOTIFICATION);
    assert_eq!(last[19..21], [6, cease_subcode::ADMINISTRATIVE_SHUTDOWN]);
}

/// A neighbor that neither reads nor closes can't hold up the stop.
#[tokio::test]
async fn a_prepared_restart_does_not_wait_for_a_neighbor_that_never_closes() {
    let (mut session, _rib_rx, peer) = graceful_restart_session().await;
    let (commands, receiver) = mpsc::channel(8);
    session.commands = receiver;
    for number in 0..QUEUED_UPDATES * 2 {
        session
            .enqueue_bulk_encoded(numbered_update(number), false)
            .unwrap();
    }
    let run = tokio::spawn(async move { session.run().await });
    commands
        .send(PeerCommand::ShutdownForRestart)
        .await
        .unwrap();
    // The peer manager aborts a session after 500 ms; leave room for a busy
    // machine, but stay under any hold or send hold time.
    tokio::time::timeout(Duration::from_secs(5), run)
        .await
        .expect("the close must be bounded")
        .unwrap()
        .unwrap();
    drop(peer);
}

/// Our kernel takes 200 updates also when the neighbor no longer reads. That
/// neighbor may lack the last of them, so the log must not call it clean.
#[tokio::test]
async fn a_prepared_restart_warns_about_a_neighbor_that_does_not_read() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let warnings = Arc::new(AtomicUsize::new(0));
    let _subscriber = tracing::subscriber::set_default(super::next_hop::SuppressionWarnCapture(
        Arc::clone(&warnings),
        "closed without a NOTIFICATION for the prepared restart, but",
    ));
    // The first round only reaches the log line, so that a sibling test that
    // got there first without a subscriber can't hide it from the others.
    for (round, reads) in [false, true, false].into_iter().enumerate() {
        let (mut session, _rib_rx, mut peer) = graceful_restart_session().await;
        for number in 0..200 {
            session
                .enqueue_bulk_encoded(numbered_update(number), false)
                .unwrap();
        }
        let neighbor = tokio::spawn(async move {
            if reads {
                peer.read_to_end(&mut Vec::new()).await.unwrap();
            } else {
                std::future::pending::<()>().await;
            }
        });
        let _ = session
            .handle_command(PeerCommand::ShutdownForRestart)
            .await;
        neighbor.abort();
        let warned = warnings.swap(0, Ordering::SeqCst);
        if round == 0 {
            tracing::callsite::rebuild_interest_cache();
        } else {
            assert_eq!(warned, usize::from(!reads), "the neighbor reads: {reads}");
        }
    }
}

/// What the RIB handed to the session, but the session had not yet encoded,
/// goes out before the FIN too.
#[tokio::test]
async fn a_prepared_restart_sends_what_the_rib_already_handed_over() {
    let (mut session, _rib_rx, mut peer) = graceful_restart_session().await;
    let mut update = empty_outbound_update();
    update.exact_export_snapshot = Some(session.publish_export_profile());
    update.next_hop_override = vec![None].into();
    update.announce = Arc::new(vec![make_sourced_route(
        Ipv4Addr::new(10, 53, 0, 1),
        Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24),
        64_601,
    )]);
    session.outbound_tx.try_send(update).unwrap();
    let neighbor = tokio::spawn(async move {
        let mut wire = Vec::new();
        peer.read_to_end(&mut wire).await.unwrap();
        parse_wire_frames(&wire)
    });
    let _ = session
        .handle_command(PeerCommand::ShutdownForRestart)
        .await;
    let frames = neighbor.await.unwrap();
    assert!(!frames.iter().any(|(kind, _)| *kind == NOTIFICATION));
    let updates = frames.iter().filter(|(kind, _)| *kind == 2).count();
    assert_eq!(updates, 1, "the queued route must arrive: {frames:?}");
}

/// A session that is down has nothing to keep open; the stop just ends it.
#[tokio::test]
async fn a_prepared_restart_ends_a_session_that_is_not_established() {
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    let (commands, receiver) = mpsc::channel(8);
    session.commands = receiver;
    commands
        .send(PeerCommand::ShutdownForRestart)
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), session.run())
        .await
        .expect("the session must end")
        .unwrap();
}

/// On an authenticated connection the kernel signs the FIN as it does every
/// segment: the peer, which drops anything unsigned, gets the queued updates
/// and then the end of the stream.
#[tokio::test]
async fn a_prepared_restart_closes_authenticated_sessions_in_the_same_way() {
    use super::authenticated_dial::{HANDSHAKE, ao_key, bind_listen, loopback_listener};
    use crate::socket_opts::{TcpAoSocketRole, TcpAoSupport, probe_tcp_ao_support};
    use crate::{TcpAoKeyring, TransportAuthSecret};

    let mut modes = vec!["TCP MD5"];
    if probe_tcp_ao_support() == TcpAoSupport::Supported {
        modes.push("TCP-AO");
    } else {
        eprintln!("TCP MD5 only: the kernel does not support TCP-AO");
    }
    for mode in modes {
        let listener = loopback_listener();
        let md5 = TransportAuthSecret::from("close-secret");
        // The listener's key IDs mirror those of the dialing side.
        let ring = TcpAoKeyring(vec![ao_key("close-secret", 1, 2)]);
        let ao = mode == "TCP-AO";
        if ao {
            crate::socket_opts::set_tcp_ao_config(
                &listener,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                32,
                &ao_key("close-secret", 2, 1),
                TcpAoSocketRole::Listener,
            )
            .unwrap();
        } else {
            let any = "127.0.0.1:0".parse().unwrap();
            crate::socket_opts::set_tcp_md5sig(&listener, any, "close-secret").unwrap();
        }
        let addr = bind_listen(&listener);
        let listener = tokio::net::TcpListener::from_std(listener.into()).unwrap();
        let (local, accepted) = tokio::join!(
            crate::connect_authenticated(
                addr,
                (!ao).then_some(&md5),
                ao.then_some(&ring),
                "close-test",
                HANDSHAKE,
            ),
            listener.accept(),
        );
        let (session, _rib_rx) = graceful_restart_session_on(local.unwrap()).await;
        let (frames, ended) = close_with_queued_updates(
            session,
            accepted.unwrap().0,
            PeerCommand::ShutdownForRestart,
            true,
        )
        .await;
        ended.unwrap_or_else(|error| panic!("{mode}: a reset, not a FIN: {error}"));
        assert!(
            !frames.iter().any(|(kind, _)| *kind == NOTIFICATION),
            "{mode}"
        );
        assert!(updates(&frames).into_iter().eq(0..QUEUED_UPDATES), "{mode}");
    }
}

/// A slow neighbor's session may already be failing with its own Cease when
/// the restart asks it to close. It still has to go down and end its task.
#[tokio::test]
async fn a_prepared_restart_finishes_a_session_that_is_already_failing() {
    let (mut session, _rib_rx, _peer) = graceful_restart_session().await;
    session.writer_priority_tx = None;
    session.writer_join = None;
    let end = session
        .handle_command(PeerCommand::ShutdownForRestart)
        .await;
    assert_eq!(end, ControlFlow::Break(()));
    assert_ne!(session.fsm.state(), SessionState::Established);
    assert!(session.read_half.is_none());
}
