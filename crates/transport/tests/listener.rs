use std::time::Duration;

use rustbgpd_transport::BgpListener;
use tokio::net::TcpStream;
use tokio::sync::mpsc;

#[tokio::test]
async fn mutation_phase_waits_for_listener_command_admission() {
    let (accept_tx, _accept_rx) = mpsc::channel(1);
    let listener = BgpListener::bind("127.0.0.1:0".parse().unwrap(), accept_tx)
        .await
        .unwrap();
    let control = listener.tcp_ao_rotation_handle();
    let admitted = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut queued = Vec::new();
    for _ in 0..4 {
        let handle = control.clone();
        let phase = admitted.clone();
        queued.push(tokio::spawn(async move {
            handle
                .replace_inbound_auth(Vec::new(), Vec::new(), move || {
                    phase.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                })
                .await
        }));
    }
    while admitted.load(std::sync::atomic::Ordering::SeqCst) != 4 {
        tokio::task::yield_now().await;
    }

    let blocked_phase = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let phase = blocked_phase.clone();
    let blocked = tokio::spawn(async move {
        control
            .replace_inbound_auth(Vec::new(), Vec::new(), move || {
                phase.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            })
            .await
    });
    tokio::task::yield_now().await;
    assert_eq!(blocked_phase.load(std::sync::atomic::Ordering::SeqCst), 0);

    drop(listener);
    assert!(matches!(
        blocked.await.unwrap(),
        rustbgpd_transport::listener::ReloadDispatch::NotAccepted(_)
    ));
    assert_eq!(blocked_phase.load(std::sync::atomic::Ordering::SeqCst), 0);
    for task in queued {
        assert!(matches!(
            task.await.unwrap(),
            rustbgpd_transport::listener::ReloadDispatch::AcknowledgementLost
        ));
    }
}

#[cfg(target_os = "linux")]
mod inbound_auth {
    use std::io::Write;
    use std::net::{IpAddr, SocketAddr};
    use std::time::Duration;

    use rustbgpd_transport::listener::ReloadDispatch;
    use rustbgpd_transport::{
        AcceptedConnection, BgpListener, ListenerSocketOptions, Md5ListenerKey,
        TcpAoListenerOwnerKind, TtlSecurityListenerPolicy, set_gtsm, set_tcp_md5sig,
    };
    use tokio::io::AsyncReadExt;
    use tokio::sync::mpsc;

    const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
    const ACCEPT_TIMEOUT: Duration = Duration::from_secs(2);
    const READ_TIMEOUT: Duration = Duration::from_secs(1);
    const WRITE_TIMEOUT: Duration = Duration::from_secs(2);
    const ACK_TIMEOUT: Duration = Duration::from_secs(3);
    const HOLD_TIMEOUT: Duration = Duration::from_secs(5);
    const WRITER_JOIN_TIMEOUT: Duration = Duration::from_secs(6);

    async fn bind_listener(
        options: ListenerSocketOptions,
    ) -> (SocketAddr, mpsc::Receiver<AcceptedConnection>) {
        let (accept_tx, accept_rx) = mpsc::channel(4);
        let listener =
            BgpListener::bind_with_options("127.0.0.1:0".parse().unwrap(), accept_tx, options)
                .await
                .expect("listener bind with inbound auth options");
        let addr = listener.local_addr().unwrap();
        tokio::spawn(listener.run());
        (addr, accept_rx)
    }

    /// Dual-family loopback listener in the production shape: both family
    /// sockets behind one accept loop, with the complete both-family auth
    /// inventory routed per family by the transport layer.
    async fn bind_dual_listener(
        options: ListenerSocketOptions,
    ) -> (
        SocketAddr,
        SocketAddr,
        mpsc::Receiver<AcceptedConnection>,
        rustbgpd_transport::TcpAoListenerHandle,
    ) {
        let (accept_tx, accept_rx) = mpsc::channel(4);
        let listener = BgpListener::bind_dual_with_options(
            "127.0.0.1:0".parse().unwrap(),
            "[::1]:0".parse().unwrap(),
            accept_tx,
            options,
        )
        .await
        .expect("dual-family listener bind");
        let addrs = listener.local_addrs();
        let v4 = *addrs.iter().find(|addr| addr.is_ipv4()).unwrap();
        let v6 = *addrs.iter().find(|addr| addr.is_ipv6()).unwrap();
        let control = listener.tcp_ao_rotation_handle();
        tokio::spawn(listener.run());
        (v4, v6, accept_rx, control)
    }

    /// Blocking loopback client for either family. `md5_password` signs
    /// every segment for the server address; `source` binds an explicit
    /// loopback source address; `ttl` overrides the outgoing IPv4 TTL or
    /// IPv6 hop limit.
    fn connect_client(
        server: SocketAddr,
        source: Option<IpAddr>,
        md5_password: Option<&str>,
        ttl: Option<u32>,
    ) -> std::io::Result<std::net::TcpStream> {
        let domain = if server.is_ipv4() {
            socket2::Domain::IPV4
        } else {
            socket2::Domain::IPV6
        };
        let socket =
            socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
        if let Some(password) = md5_password {
            set_tcp_md5sig(&socket, server, password)?;
        }
        if let Some(ttl) = ttl {
            if server.is_ipv4() {
                socket.set_ttl_v4(ttl)?;
            } else {
                socket.set_unicast_hops_v6(ttl)?;
            }
        }
        if let Some(source) = source {
            socket.bind(&SocketAddr::new(source, 0).into())?;
        }
        socket.connect_timeout(&server.into(), CONNECT_TIMEOUT)?;
        Ok(socket.into())
    }

    async fn spawn_connect(
        server: SocketAddr,
        source: Option<IpAddr>,
        md5_password: Option<String>,
        ttl: Option<u32>,
    ) -> std::io::Result<std::net::TcpStream> {
        tokio::task::spawn_blocking(move || {
            connect_client(server, source, md5_password.as_deref(), ttl)
        })
        .await
        .expect("client connect task")
    }

    /// Connect with full GTSM enabled before the handshake. This makes the
    /// client send its SYN with TTL/Hop-Limit 255 and reject a passive-open
    /// SYN-ACK unless the listening socket also emitted it with 255.
    async fn spawn_gtsm_connect(
        server: SocketAddr,
        source: Option<IpAddr>,
    ) -> std::io::Result<std::net::TcpStream> {
        tokio::task::spawn_blocking(move || {
            let domain = if server.is_ipv4() {
                socket2::Domain::IPV4
            } else {
                socket2::Domain::IPV6
            };
            let socket =
                socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
            set_gtsm(&socket, server, std::num::NonZeroU8::MIN)?;
            if let Some(source) = source {
                socket.bind(&SocketAddr::new(source, 0).into())?;
            }
            socket.connect_timeout(&server.into(), CONNECT_TIMEOUT)?;
            Ok(socket.into())
        })
        .await
        .expect("GTSM client connect task")
    }

    async fn expect_accept(rx: &mut mpsc::Receiver<AcceptedConnection>) -> AcceptedConnection {
        tokio::time::timeout(ACCEPT_TIMEOUT, rx.recv())
            .await
            .expect("listener did not accept connection")
            .expect("accept channel closed")
    }

    fn assert_same_client(client: &std::net::TcpStream, accepted: &AcceptedConnection) {
        assert_eq!(
            accepted.peer_addr,
            client.local_addr().expect("client local address"),
            "accepted stream must belong to the connected client"
        );
    }

    type PingWriter = (
        tokio::sync::oneshot::Receiver<std::io::Result<()>>,
        std::sync::mpsc::Sender<()>,
        tokio::task::JoinHandle<()>,
    );

    /// Write `ping` from a blocking client with a bound on the socket write.
    /// The client stays open until the release channel succeeds.
    fn spawn_ping_writer(client: std::net::TcpStream) -> PingWriter {
        let (written_tx, written_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let writer = tokio::task::spawn_blocking(move || {
            let mut client = client;
            let written = client
                .set_write_timeout(Some(WRITE_TIMEOUT))
                .and_then(|()| client.write_all(b"ping"));
            let _ = written_tx.send(written);
            let _ = release_rx.recv_timeout(HOLD_TIMEOUT);
        });
        (written_rx, release_tx, writer)
    }

    async fn finish_ping_writer(
        release_tx: std::sync::mpsc::Sender<()>,
        writer: tokio::task::JoinHandle<()>,
    ) {
        let _ = release_tx.send(());
        tokio::time::timeout(WRITER_JOIN_TIMEOUT, writer)
            .await
            .expect("client writer did not exit")
            .expect("client writer task");
    }

    /// Write from the blocking client and expect the bytes to arrive on the
    /// accepted stream. The client stays open until the server releases the
    /// handshake, so scheduling delay cannot close the socket before the read.
    async fn expect_data_flows(client: std::net::TcpStream, mut accepted: AcceptedConnection) {
        assert_same_client(&client, &accepted);
        let (written_rx, release_tx, writer) = spawn_ping_writer(client);
        tokio::time::timeout(ACK_TIMEOUT, written_rx)
            .await
            .expect("client write did not finish")
            .expect("client write acknowledgement")
            .expect("client write");
        let mut buf = [0u8; 4];
        let read = tokio::time::timeout(READ_TIMEOUT, accepted.stream.read_exact(&mut buf)).await;
        finish_ping_writer(release_tx, writer).await;
        read.expect("inbound data did not arrive on the accepted connection")
            .expect("read accepted stream");
        assert_eq!(&buf, b"ping");
    }

    /// Write from the blocking client and expect the accepted stream to see
    /// nothing: the kernel must drop the client's segments. The write must
    /// succeed before the negative read starts.
    async fn expect_data_blocked(client: std::net::TcpStream, mut accepted: AcceptedConnection) {
        assert_same_client(&client, &accepted);
        let (written_rx, release_tx, writer) = spawn_ping_writer(client);
        tokio::time::timeout(ACK_TIMEOUT, written_rx)
            .await
            .expect("client write did not finish")
            .expect("client write acknowledgement")
            .expect("client write");
        let mut buf = [0u8; 4];
        let read = tokio::time::timeout(READ_TIMEOUT, accepted.stream.read_exact(&mut buf)).await;
        finish_ping_writer(release_tx, writer).await;
        assert!(
            read.is_err(),
            "inbound data from a GTSM-violating peer reached the accepted connection"
        );
    }

    fn md5_options(peer: IpAddr, prefix_len: u8, password: &str) -> ListenerSocketOptions {
        ListenerSocketOptions {
            md5_keys: vec![Md5ListenerKey {
                peer,
                prefix_len,
                password: password.into(),
                vrf: None,
            }],
            ..ListenerSocketOptions::default()
        }
    }

    /// A static neighbor's configured MD5 password must be enforced on the
    /// inbound half: an unsigned connection may not even complete the
    /// handshake, while a correctly signed one establishes and carries data
    /// (proving the accepted child inherited the key).
    #[tokio::test]
    async fn md5_host_key_rejects_unsigned_static_inbound() {
        let password = "lan902-static-secret";
        let (addr, mut accept_rx) =
            bind_listener(md5_options("127.0.0.1".parse().unwrap(), 32, password)).await;

        let unsigned = spawn_connect(addr, None, None, None).await;
        assert!(
            unsigned.is_err(),
            "unsigned inbound connection completed against an MD5-protected static neighbor"
        );

        let signed = spawn_connect(addr, None, Some(password.to_string()), None)
            .await
            .expect("signed inbound connection");
        let accepted = expect_accept(&mut accept_rx).await;
        assert!(accepted.tcp_ao_info.is_none());
        expect_data_flows(signed, accepted).await;
    }

    /// A dynamic-neighbor range's MD5 password must be enforced for every
    /// address in the range via a prefix-scoped kernel key (TCP_MD5SIG_EXT):
    /// unsigned members are rejected, signed members establish.
    #[tokio::test]
    async fn md5_prefix_key_rejects_unsigned_dynamic_inbound() {
        let password = "lan902-dynamic-secret";
        let (addr, mut accept_rx) =
            bind_listener(md5_options("127.0.0.0".parse().unwrap(), 8, password)).await;

        let unsigned = spawn_connect(addr, Some("127.0.0.2".parse().unwrap()), None, None).await;
        assert!(
            unsigned.is_err(),
            "unsigned inbound connection completed against an MD5-protected dynamic range"
        );

        let signed = spawn_connect(
            addr,
            Some("127.0.0.3".parse().unwrap()),
            Some(password.to_string()),
            None,
        )
        .await
        .expect("signed inbound connection from dynamic range");
        let accepted = expect_accept(&mut accept_rx).await;
        assert_eq!(
            accepted.peer_addr.ip(),
            "127.0.0.3".parse::<IpAddr>().unwrap()
        );
        expect_data_flows(signed, accepted).await;
    }

    /// Peer-scoped listener keys must not affect uncovered peers on the
    /// shared listener: a peer outside every configured selector stays
    /// plaintext.
    #[tokio::test]
    async fn md5_keys_leave_uncovered_peers_plaintext() {
        let (addr, mut accept_rx) = bind_listener(md5_options(
            "127.0.0.9".parse().unwrap(),
            32,
            "covered-only",
        ))
        .await;

        let plaintext = spawn_connect(addr, None, None, None)
            .await
            .expect("uncovered plaintext inbound connection");
        let accepted = expect_accept(&mut accept_rx).await;
        expect_data_flows(plaintext, accepted).await;
    }

    /// GTSM for a static neighbor: after accept, segments arriving with a
    /// TTL below 255 must be dropped in the kernel, while a compliant
    /// TTL-255 sender's data arrives.
    #[tokio::test]
    async fn ttl_security_rejects_low_ttl_static_inbound() {
        let options = ListenerSocketOptions {
            ttl_security: vec![TtlSecurityListenerPolicy {
                owner: TcpAoListenerOwnerKind::Static,
                peer: "127.0.0.1".parse().unwrap(),
                prefix_len: 32,
                hops: Some(std::num::NonZeroU8::MIN),
                vrf: None,
            }],
            ..ListenerSocketOptions::default()
        };
        let (addr, mut accept_rx) = bind_listener(options).await;

        // Default loopback TTL (64) violates strict RFC 5082 §3.2.
        let low_ttl = spawn_connect(addr, None, None, None)
            .await
            .expect("TCP handshake for low-TTL client");
        let accepted = expect_accept(&mut accept_rx).await;
        expect_data_blocked(low_ttl, accepted).await;

        let compliant = spawn_gtsm_connect(addr, None)
            .await
            .expect("GTSM TCP handshake with TTL-255 SYN-ACK");
        let accepted = expect_accept(&mut accept_rx).await;
        expect_data_flows(compliant, accepted).await;
    }

    /// A nine-hop policy accepts TTL 247 (= 256 - 9) and rejects 246. This
    /// exercises the kernel option on the accepted socket rather than only
    /// the pure threshold calculation.
    #[tokio::test]
    async fn ttl_security_hop_distance_enforces_boundary() {
        let options = ListenerSocketOptions {
            ttl_security: vec![TtlSecurityListenerPolicy {
                owner: TcpAoListenerOwnerKind::Static,
                peer: "127.0.0.1".parse().unwrap(),
                prefix_len: 32,
                hops: std::num::NonZeroU8::new(9),
                vrf: None,
            }],
            ..ListenerSocketOptions::default()
        };
        let (addr, mut accept_rx) = bind_listener(options).await;

        let below = spawn_connect(addr, None, None, Some(246))
            .await
            .expect("TCP handshake below the configured GTSM boundary");
        let accepted = expect_accept(&mut accept_rx).await;
        expect_data_blocked(below, accepted).await;

        let boundary = spawn_connect(addr, None, None, Some(247))
            .await
            .expect("TCP handshake at the configured GTSM boundary");
        let accepted = expect_accept(&mut accept_rx).await;
        expect_data_flows(boundary, accepted).await;
    }

    /// GTSM for a dynamic range, with a static exception inside it: the
    /// range member is enforced, the static neighbor resolves to its own
    /// non-enforcing policy.
    #[tokio::test]
    async fn ttl_security_dynamic_range_with_static_exception() {
        let options = ListenerSocketOptions {
            ttl_security: vec![
                TtlSecurityListenerPolicy {
                    owner: TcpAoListenerOwnerKind::Dynamic,
                    peer: "127.0.0.0".parse().unwrap(),
                    prefix_len: 8,
                    hops: Some(std::num::NonZeroU8::MIN),
                    vrf: None,
                },
                TtlSecurityListenerPolicy {
                    owner: TcpAoListenerOwnerKind::Static,
                    peer: "127.0.0.1".parse().unwrap(),
                    prefix_len: 32,
                    hops: None,
                    vrf: None,
                },
            ],
            ..ListenerSocketOptions::default()
        };
        let (addr, mut accept_rx) = bind_listener(options).await;

        let range_member = spawn_connect(addr, Some("127.0.0.7".parse().unwrap()), None, None)
            .await
            .expect("TCP handshake for dynamic-range client");
        let accepted = expect_accept(&mut accept_rx).await;
        expect_data_blocked(range_member, accepted).await;

        let static_exception = spawn_connect(addr, None, None, None)
            .await
            .expect("TCP handshake for static-exception client");
        let accepted = expect_accept(&mut accept_rx).await;
        expect_data_flows(static_exception, accepted).await;
    }

    /// Reload-time inventory replacement: a password change takes effect on
    /// the live listener (old rejected, new accepted), and removing the key
    /// returns the selector to plaintext.
    #[tokio::test]
    async fn replace_inbound_auth_swaps_and_removes_md5_keys() {
        let peer: IpAddr = "127.0.0.1".parse().unwrap();
        let (accept_tx, mut accept_rx) = mpsc::channel(4);
        let listener = BgpListener::bind_with_options(
            "127.0.0.1:0".parse().unwrap(),
            accept_tx,
            md5_options(peer, 32, "old-secret"),
        )
        .await
        .expect("listener bind with initial MD5 key");
        let addr = listener.local_addr().unwrap();
        let control = listener.tcp_ao_rotation_handle();
        tokio::spawn(listener.run());

        let signed_old = spawn_connect(addr, None, Some("old-secret".to_string()), None)
            .await
            .expect("inbound signed with the initial password");
        let accepted = expect_accept(&mut accept_rx).await;
        expect_data_flows(signed_old, accepted).await;

        let phase_calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let phase = phase_calls.clone();
        let outcome = control
            .replace_inbound_auth(
                vec![Md5ListenerKey {
                    peer,
                    prefix_len: 32,
                    password: "new-secret".into(),
                    vrf: None,
                }],
                Vec::new(),
                move || {
                    phase.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                },
            )
            .await;
        assert!(matches!(outcome, ReloadDispatch::Replied(Ok(()))));
        assert_eq!(phase_calls.load(std::sync::atomic::Ordering::SeqCst), 1);

        let stale = spawn_connect(addr, None, Some("old-secret".to_string()), None).await;
        assert!(
            stale.is_err(),
            "old password still accepted after inventory replacement"
        );
        let signed_new = spawn_connect(addr, None, Some("new-secret".to_string()), None)
            .await
            .expect("inbound signed with the replaced password");
        let accepted = expect_accept(&mut accept_rx).await;
        expect_data_flows(signed_new, accepted).await;

        let outcome = control
            .replace_inbound_auth(Vec::new(), Vec::new(), || {})
            .await;
        assert!(matches!(outcome, ReloadDispatch::Replied(Ok(()))));
        let plaintext = spawn_connect(addr, None, None, None)
            .await
            .expect("plaintext inbound after key removal");
        let accepted = expect_accept(&mut accept_rx).await;
        expect_data_flows(plaintext, accepted).await;
    }

    /// Reload-time GTSM addition must raise the already-listening socket's
    /// outbound TTL before the next passive open. The GTSM client enforces
    /// TTL 255 on the SYN-ACK, so this handshake fails against the kernel's
    /// ordinary listener default even though accepted-child setup is correct.
    #[tokio::test]
    async fn replace_inbound_auth_enables_passive_open_gtsm() {
        let (accept_tx, mut accept_rx) = mpsc::channel(4);
        let listener = BgpListener::bind_with_options(
            "127.0.0.1:0".parse().unwrap(),
            accept_tx,
            ListenerSocketOptions::default(),
        )
        .await
        .expect("listener bind without initial GTSM policy");
        let addr = listener.local_addr().unwrap();
        let control = listener.tcp_ao_rotation_handle();
        tokio::spawn(listener.run());

        let outcome = control
            .replace_inbound_auth(
                Vec::new(),
                vec![TtlSecurityListenerPolicy {
                    owner: TcpAoListenerOwnerKind::Static,
                    peer: "127.0.0.1".parse().unwrap(),
                    prefix_len: 32,
                    hops: Some(std::num::NonZeroU8::MIN),
                    vrf: None,
                }],
                || {},
            )
            .await;
        assert!(matches!(outcome, ReloadDispatch::Replied(Ok(()))));

        let client = spawn_gtsm_connect(addr, None)
            .await
            .expect("GTSM TCP handshake after live policy addition");
        let accepted = expect_accept(&mut accept_rx).await;
        expect_data_flows(client, accepted).await;
    }

    /// LAN-907: an IPv6 neighbor's MD5 password must be enforced on the
    /// inbound half of the dual-family listener — unsigned IPv6 connections
    /// are rejected in the kernel, signed ones establish — while the
    /// sibling IPv4 key on the same listener keeps protecting its own peer.
    #[tokio::test]
    async fn md5_host_key_rejects_unsigned_static_inbound_ipv6() {
        let v6_password = "lan907-v6-secret";
        let v4_password = "lan907-v4-secret";
        let options = ListenerSocketOptions {
            md5_keys: vec![
                Md5ListenerKey {
                    peer: "::1".parse().unwrap(),
                    prefix_len: 128,
                    password: v6_password.into(),
                    vrf: None,
                },
                Md5ListenerKey {
                    peer: "127.0.0.1".parse().unwrap(),
                    prefix_len: 32,
                    password: v4_password.into(),
                    vrf: None,
                },
            ],
            ..ListenerSocketOptions::default()
        };
        let (v4_addr, v6_addr, mut accept_rx, _control) = bind_dual_listener(options).await;

        let unsigned = spawn_connect(v6_addr, None, None, None).await;
        assert!(
            unsigned.is_err(),
            "unsigned inbound IPv6 connection completed against an MD5-protected neighbor"
        );

        let signed = spawn_connect(v6_addr, None, Some(v6_password.to_string()), None)
            .await
            .expect("signed inbound IPv6 connection");
        let accepted = expect_accept(&mut accept_rx).await;
        assert!(accepted.peer_addr.ip().is_ipv6());
        expect_data_flows(signed, accepted).await;

        // The IPv4 key landed on the IPv4 socket, not the IPv6 one.
        let signed_v4 = spawn_connect(v4_addr, None, Some(v4_password.to_string()), None)
            .await
            .expect("signed inbound IPv4 connection");
        let accepted = expect_accept(&mut accept_rx).await;
        assert!(accepted.peer_addr.ip().is_ipv4());
        expect_data_flows(signed_v4, accepted).await;
    }

    /// LAN-907: GTSM for an IPv6 neighbor (`IPV6_MINHOPCOUNT`): after
    /// accept, segments arriving with a hop limit below 255 must be dropped
    /// in the kernel, while a compliant hop-limit-255 sender's data arrives.
    #[tokio::test]
    async fn ttl_security_rejects_low_hop_limit_static_inbound_ipv6() {
        let options = ListenerSocketOptions {
            ttl_security: vec![TtlSecurityListenerPolicy {
                owner: TcpAoListenerOwnerKind::Static,
                peer: "::1".parse().unwrap(),
                prefix_len: 128,
                hops: Some(std::num::NonZeroU8::MIN),
                vrf: None,
            }],
            ..ListenerSocketOptions::default()
        };
        let (_v4_addr, v6_addr, mut accept_rx, _control) = bind_dual_listener(options).await;

        // Default loopback hop limit (64) violates strict RFC 5082 §3.2.
        let low_hops = spawn_connect(v6_addr, None, None, None)
            .await
            .expect("TCP handshake for low-hop-limit client");
        let accepted = expect_accept(&mut accept_rx).await;
        expect_data_blocked(low_hops, accepted).await;

        let compliant = spawn_gtsm_connect(v6_addr, None)
            .await
            .expect("GTSM TCP handshake with hop-limit-255 SYN-ACK");
        let accepted = expect_accept(&mut accept_rx).await;
        expect_data_flows(compliant, accepted).await;
    }

    /// With `gtsm_outbound_v6` and no selector yet, the IPv6 listener's
    /// SYN-ACK carries Hop Limit 255, so a GTSM client that dials in (an
    /// interface-only neighbor learned from its inbound connection) completes
    /// its handshake; without it the client drops the SYN-ACK.
    #[tokio::test]
    async fn gtsm_outbound_v6_lets_a_gtsm_client_complete_its_handshake() {
        for (outbound, completes) in [(true, true), (false, false)] {
            let options = ListenerSocketOptions {
                gtsm_outbound_v6: outbound,
                ..ListenerSocketOptions::default()
            };
            let (_v4_addr, v6_addr, mut accept_rx, _control) = bind_dual_listener(options).await;
            let connected = spawn_gtsm_connect(v6_addr, None).await;
            // Mutation-red: without the startup Hop Limit the GTSM client
            // never sees an acceptable SYN-ACK.
            assert_eq!(connected.is_ok(), completes, "gtsm_outbound_v6={outbound}");
            if completes {
                expect_data_flows(connected.unwrap(), expect_accept(&mut accept_rx).await).await;
            }
        }
    }

    /// A live raise does what `gtsm_outbound_v6` does at bind, and a later
    /// reload's inventory replacement does not lower it again.
    #[tokio::test]
    async fn a_live_gtsm_outbound_raise_survives_a_reload() {
        let (_v4_addr, v6_addr, mut accept_rx, control) =
            bind_dual_listener(ListenerSocketOptions::default()).await;
        assert!(spawn_gtsm_connect(v6_addr, None).await.is_err());
        assert!(matches!(
            control.raise_gtsm_outbound_v6().await,
            ReloadDispatch::Replied(Ok(()))
        ));
        let raised = spawn_gtsm_connect(v6_addr, None)
            .await
            .expect("GTSM TCP handshake after the raise");
        expect_data_flows(raised, expect_accept(&mut accept_rx).await).await;
        assert!(matches!(
            control
                .replace_inbound_auth(Vec::new(), Vec::new(), || {})
                .await,
            ReloadDispatch::Replied(Ok(()))
        ));
        let reloaded = spawn_gtsm_connect(v6_addr, None)
            .await
            .expect("GTSM TCP handshake after a reload");
        expect_data_flows(reloaded, expect_accept(&mut accept_rx).await).await;
    }

    /// An interface-only neighbor's learned-endpoint selector (ADR-0142):
    /// installed, low-hop-limit segments from that address on that interface
    /// are dropped in the kernel while a hop-limit-255 sender's arrive; a
    /// reload's inventory replacement keeps it; removed, the address is
    /// unrestricted again. Loopback stands in for the link: `::1` arrives on
    /// scope 0.
    #[tokio::test]
    async fn learned_ttl_security_selector_follows_the_binding() {
        let (_v4_addr, v6_addr, mut accept_rx, control) =
            bind_dual_listener(ListenerSocketOptions::default()).await;
        let selector = |ifindex| rustbgpd_transport::LearnedTtlSecuritySelector {
            address: std::net::Ipv6Addr::LOCALHOST,
            ifindex,
            hops: std::num::NonZeroU8::MIN,
        };
        let set = |selector| {
            let control = control.clone();
            async move {
                match control
                    .set_learned_ttl_security("lo".to_string(), selector)
                    .await
                {
                    ReloadDispatch::Replied(result) => result.expect("selector update"),
                    other => panic!("selector update not answered: {other:?}"),
                }
            }
        };
        set(Some(selector(0))).await;
        // A reload replaces the configured inventory, not learned selectors.
        assert!(matches!(
            control
                .replace_inbound_auth(Vec::new(), Vec::new(), || {})
                .await,
            ReloadDispatch::Replied(Ok(()))
        ));
        let low_hops = spawn_connect(v6_addr, None, None, Some(254))
            .await
            .expect("TCP handshake for a hop-limit-254 client");
        expect_data_blocked(low_hops, expect_accept(&mut accept_rx).await).await;
        let compliant = spawn_gtsm_connect(v6_addr, None)
            .await
            .expect("GTSM TCP handshake with hop-limit-255 SYN-ACK");
        expect_data_flows(compliant, expect_accept(&mut accept_rx).await).await;

        // Rebound to another interface: the old endpoint's selector is gone.
        set(Some(selector(99))).await;
        let rebound = spawn_connect(v6_addr, None, None, Some(254))
            .await
            .expect("TCP handshake after the rebind");
        expect_data_flows(rebound, expect_accept(&mut accept_rx).await).await;
        // Back on the arrival scope, so the removal below has a live
        // selector to take away.
        set(Some(selector(0))).await;
        let reinstalled = spawn_connect(v6_addr, None, None, Some(254))
            .await
            .expect("TCP handshake with the selector reinstalled");
        expect_data_blocked(reinstalled, expect_accept(&mut accept_rx).await).await;
        set(None).await;
        let unbound = spawn_connect(v6_addr, None, None, Some(254))
            .await
            .expect("TCP handshake after removal");
        expect_data_flows(unbound, expect_accept(&mut accept_rx).await).await;
    }

    /// LAN-907 reload path: `replace_inbound_auth` fans each family's MD5
    /// inventory out to its own socket. Rotating only the IPv6 password
    /// takes effect on the IPv6 socket while the IPv4 key stays enforced
    /// and untouched.
    #[tokio::test]
    async fn replace_inbound_auth_routes_families_on_dual_listener() {
        let options = ListenerSocketOptions {
            md5_keys: vec![
                Md5ListenerKey {
                    peer: "::1".parse().unwrap(),
                    prefix_len: 128,
                    password: "v6-old".into(),
                    vrf: None,
                },
                Md5ListenerKey {
                    peer: "127.0.0.1".parse().unwrap(),
                    prefix_len: 32,
                    password: "v4-secret".into(),
                    vrf: None,
                },
            ],
            ..ListenerSocketOptions::default()
        };
        let (v4_addr, v6_addr, mut accept_rx, control) = bind_dual_listener(options).await;

        let outcome = control
            .replace_inbound_auth(
                vec![
                    Md5ListenerKey {
                        peer: "::1".parse().unwrap(),
                        prefix_len: 128,
                        password: "v6-new".into(),
                        vrf: None,
                    },
                    Md5ListenerKey {
                        peer: "127.0.0.1".parse().unwrap(),
                        prefix_len: 32,
                        password: "v4-secret".into(),
                        vrf: None,
                    },
                ],
                Vec::new(),
                || {},
            )
            .await;
        assert!(matches!(outcome, ReloadDispatch::Replied(Ok(()))));

        let stale = spawn_connect(v6_addr, None, Some("v6-old".to_string()), None).await;
        assert!(
            stale.is_err(),
            "old IPv6 password still accepted after inventory replacement"
        );
        let signed_new = spawn_connect(v6_addr, None, Some("v6-new".to_string()), None)
            .await
            .expect("inbound IPv6 signed with the replaced password");
        let accepted = expect_accept(&mut accept_rx).await;
        expect_data_flows(signed_new, accepted).await;

        let v4_still = spawn_connect(v4_addr, None, Some("v4-secret".to_string()), None)
            .await
            .expect("inbound IPv4 signed with the retained password");
        let accepted = expect_accept(&mut accept_rx).await;
        expect_data_flows(v4_still, accepted).await;
    }

    fn pipelined_first_flight_bytes(peer_asn: u32, next_hop: std::net::Ipv4Addr) -> Vec<u8> {
        use rustbgpd_wire::{
            Afi, AsPath, AsPathSegment, Capability, Ipv4NlriEntry, Ipv4Prefix, Ipv4UnicastMode,
            Message, OpenMessage, Origin, PathAttribute, Safi, UpdateMessage, encode_message,
        };
        let open = Message::Open(OpenMessage {
            version: 4,
            my_as: u16::try_from(peer_asn).unwrap(),
            hold_time: 90,
            bgp_identifier: std::net::Ipv4Addr::new(10, 0, 0, 2),
            capabilities: vec![
                Capability::MultiProtocol {
                    afi: Afi::Ipv4,
                    safi: Safi::Unicast,
                },
                Capability::FourOctetAs { asn: peer_asn },
            ],
        });
        let update = Message::Update(UpdateMessage::build(
            &[Ipv4NlriEntry {
                path_id: 0,
                prefix: Ipv4Prefix::new(std::net::Ipv4Addr::new(203, 0, 113, 0), 24),
            }],
            &[],
            &[
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::AsPath(AsPath {
                    segments: vec![AsPathSegment::AsSequence(vec![peer_asn])],
                }),
                PathAttribute::NextHop(next_hop),
            ],
            true,
            false,
            Ipv4UnicastMode::Body,
        ));
        let mut flight = Vec::new();
        flight.extend_from_slice(&encode_message(&open).expect("encode OPEN"));
        flight.extend_from_slice(&encode_message(&Message::Keepalive).expect("encode KEEPALIVE"));
        flight.extend_from_slice(&encode_message(&update).expect("encode UPDATE"));
        flight
    }

    fn extract_announced_prefixes(update: rustbgpd_rib::RibUpdate) -> Vec<rustbgpd_wire::Prefix> {
        match update {
            rustbgpd_rib::RibUpdate::SessionRoutes { routes, .. } => {
                extract_announced_prefixes(*routes)
            }
            rustbgpd_rib::RibUpdate::RoutesReceived { announced, .. }
            | rustbgpd_rib::RibUpdate::WireRoutesReceived(
                rustbgpd_rib::update::WireRoutesReceived { announced, .. },
            ) => announced.into_iter().map(|route| route.prefix).collect(),
            _ => Vec::new(),
        }
    }

    fn gtsm_session_config(peer_addr: SocketAddr) -> rustbgpd_transport::TransportConfig {
        let mut peer =
            rustbgpd_fsm::PeerConfig::new(65001, 65002, std::net::Ipv4Addr::new(10, 0, 0, 1));
        peer.families = vec![(rustbgpd_wire::Afi::Ipv4, rustbgpd_wire::Safi::Unicast)];
        let mut config = rustbgpd_transport::TransportConfig::new(peer, peer_addr);
        config.ttl_security_hops = Some(std::num::NonZeroU8::MIN);
        config
    }

    /// Connect to a listening socket before `BgpListener::run()` calls
    /// `accept()`, write the entire pipelined `OPEN + KEEPALIVE + UPDATE`
    /// first flight (and optionally `shutdown(Write)`), then run `accept()`
    /// and drive `PeerHandle::spawn_inbound`.
    async fn drive_pipelined_gtsm_inbound(
        bind_addr: SocketAddr,
        selector_peer: IpAddr,
        prefix_len: u8,
        client_ttl: u32,
        half_close_after_flight: bool,
    ) -> (
        rustbgpd_transport::PeerHandle,
        mpsc::Receiver<rustbgpd_rib::RibUpdate>,
        std::net::TcpStream,
        tokio::task::JoinHandle<()>,
    ) {
        let (accept_tx, mut accept_rx) = mpsc::channel(4);
        let options = ListenerSocketOptions {
            ttl_security: vec![TtlSecurityListenerPolicy {
                owner: TcpAoListenerOwnerKind::Static,
                peer: selector_peer,
                prefix_len,
                hops: Some(std::num::NonZeroU8::MIN),
                vrf: None,
            }],
            ..ListenerSocketOptions::default()
        };
        let listener = BgpListener::bind_with_options(bind_addr, accept_tx, options)
            .await
            .expect("listener bind with GTSM selector");
        let server_addr = listener.local_addr().unwrap();

        // Client completes the 3-way handshake and queues OPEN + KEEPALIVE +
        // UPDATE in the kernel before `listener.run()` ever calls `accept()`
        // or installs `IP_MINTTL` / `IPV6_MINHOPCOUNT` on the child socket.
        let flight = pipelined_first_flight_bytes(65002, std::net::Ipv4Addr::new(192, 0, 2, 1));
        let client = tokio::task::spawn_blocking(move || {
            let mut stream =
                connect_client(server_addr, None, None, Some(client_ttl)).expect("client connect");
            stream.write_all(&flight).expect("write pipelined flight");
            stream.flush().expect("flush pipelined flight");
            if half_close_after_flight {
                stream
                    .shutdown(std::net::Shutdown::Write)
                    .expect("half-close client write side");
            }
            stream
        })
        .await
        .expect("client pipelined write task");

        // Now accept: `BgpListener::run` installs `set_gtsm` on the child,
        // after the client's first flight is already queued on that child.
        let listener_task = tokio::spawn(listener.run());
        let accepted = expect_accept(&mut accept_rx).await;

        let (rib_tx, rib_rx) = mpsc::channel(32);
        let handle = rustbgpd_transport::PeerHandle::spawn_inbound(
            gtsm_session_config(accepted.peer_addr),
            rustbgpd_telemetry::BgpMetrics::new(),
            rib_tx,
            None,
            None,
            accepted.stream,
            None,
            None,
            None,
            false,
        );
        handle.start().await.expect("start inbound session");
        (handle, rib_rx, client, listener_task)
    }

    /// Regression: a too-distant peer (TTL 254 against a 1-hop / min-TTL 255
    /// selector) that pipelines `OPEN + KEEPALIVE + UPDATE` before `accept()`
    /// installs `IP_MINTTL` must not reach `Established`, expose parsed peer
    /// OPEN state, or import any route into the RIB. A compliant TTL-255 peer
    /// using the exact same pipelined first flight must establish and import
    /// its route.
    #[tokio::test]
    async fn ttl_security_blocks_pipelined_first_flight_before_accept() {
        let (handle, mut rib_rx, _client, listener_task) = drive_pipelined_gtsm_inbound(
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1".parse().unwrap(),
            32,
            254,
            false,
        )
        .await;

        // Give the session plenty of time to send OPEN, poll TCP_INFO, and
        // (on the buggy path) drain the queued OPEN + KEEPALIVE + UPDATE.
        let unexpected = tokio::time::timeout(Duration::from_millis(500), rib_rx.recv()).await;
        assert!(
            unexpected.is_err(),
            "too-distant pipelined peer must not produce any RIB update"
        );
        let state = handle.query_state().await.expect("query low-TTL session");
        assert_eq!(
            state.fsm_state,
            rustbgpd_fsm::SessionState::OpenSent,
            "too-distant pipelined peer must remain gated in OpenSent"
        );
        assert_eq!(
            state.remote_router_id, None,
            "too-distant pipelined peer OPEN must not be parsed"
        );
        handle.shutdown().await.unwrap().unwrap();
        listener_task.abort();

        // Control: compliant TTL-255 peer with the identical pipelined first
        // flight must establish and import 203.0.113.0/24.
        let (handle, mut rib_rx, _client, listener_task) = drive_pipelined_gtsm_inbound(
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1".parse().unwrap(),
            32,
            255,
            false,
        )
        .await;
        let expected_prefix = rustbgpd_wire::Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(
            std::net::Ipv4Addr::new(203, 0, 113, 0),
            24,
        ));
        let imported = tokio::time::timeout(Duration::from_secs(5), async {
            while let Some(update) = rib_rx.recv().await {
                if extract_announced_prefixes(update).contains(&expected_prefix) {
                    return true;
                }
            }
            false
        })
        .await
        .expect("compliant TTL-255 pipelined peer timed out waiting for route import");
        assert!(
            imported,
            "compliant TTL-255 pipelined peer must import route"
        );
        let state = handle.query_state().await.expect("query compliant session");
        assert_eq!(state.fsm_state, rustbgpd_fsm::SessionState::Established);
        handle.shutdown().await.unwrap().unwrap();
        listener_task.abort();
    }

    /// A too-distant peer that pipelines `OPEN + KEEPALIVE + UPDATE + FIN`
    /// before `accept()` must also process zero pipelined bytes and tear down
    /// without reaching `Established` or importing routes.
    #[tokio::test]
    async fn ttl_security_blocks_pipelined_first_flight_with_fin_before_accept() {
        let (handle, mut rib_rx, _client, listener_task) = drive_pipelined_gtsm_inbound(
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1".parse().unwrap(),
            32,
            254,
            true,
        )
        .await;

        let unexpected = tokio::time::timeout(Duration::from_millis(500), rib_rx.recv()).await;
        assert!(
            unexpected.is_err(),
            "too-distant pipelined+FIN peer must not produce any RIB update"
        );
        let state = handle
            .query_state()
            .await
            .expect("query low-TTL+FIN session");
        assert_ne!(
            state.fsm_state,
            rustbgpd_fsm::SessionState::Established,
            "too-distant pipelined+FIN peer must not establish"
        );
        assert_eq!(
            state.remote_router_id, None,
            "too-distant pipelined+FIN peer OPEN must not be parsed"
        );
        handle.shutdown().await.unwrap().unwrap();
        listener_task.abort();

        // In-range control: a compliant TTL-255 peer that pipelines
        // OPEN + KEEPALIVE + UPDATE, reads our OPEN (acknowledging it with
        // TTL 255), and then half-closes (`TCP_CLOSE_WAIT`) must still open
        // the gate and deliver its pipelined route before observing EOF.
        let (accept_tx, mut accept_rx) = mpsc::channel(4);
        let options = ListenerSocketOptions {
            ttl_security: vec![TtlSecurityListenerPolicy {
                owner: TcpAoListenerOwnerKind::Static,
                peer: "127.0.0.1".parse().unwrap(),
                prefix_len: 32,
                hops: Some(std::num::NonZeroU8::MIN),
                vrf: None,
            }],
            ..ListenerSocketOptions::default()
        };
        let listener =
            BgpListener::bind_with_options("127.0.0.1:0".parse().unwrap(), accept_tx, options)
                .await
                .expect("listener bind with GTSM selector");
        let server_addr = listener.local_addr().unwrap();
        let flight = pipelined_first_flight_bytes(65002, std::net::Ipv4Addr::new(192, 0, 2, 1));
        let (accepted_ready_tx, accepted_ready_rx) = tokio::sync::oneshot::channel();
        let client_task = tokio::task::spawn_blocking(move || {
            use std::io::Read;
            let mut stream =
                connect_client(server_addr, None, None, Some(255)).expect("compliant client");
            stream.write_all(&flight).expect("write pipelined flight");
            stream.flush().expect("flush pipelined flight");
            let _ = accepted_ready_tx.send(());
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .expect("set read timeout");
            // Reading the daemon's OPEN ensures our TTL-255 ACK is delivered
            // before half-closing our write side into TCP_CLOSE_WAIT.
            let mut open_hdr = [0u8; 19];
            stream
                .read_exact(&mut open_hdr)
                .expect("read daemon OPEN header");
            stream
                .shutdown(std::net::Shutdown::Write)
                .expect("half-close compliant write side");
            stream
        });
        accepted_ready_rx.await.expect("client queued flight");
        let listener_task = tokio::spawn(listener.run());
        let accepted = expect_accept(&mut accept_rx).await;
        let (rib_tx, mut rib_rx) = mpsc::channel(32);
        let handle = rustbgpd_transport::PeerHandle::spawn_inbound(
            gtsm_session_config(accepted.peer_addr),
            rustbgpd_telemetry::BgpMetrics::new(),
            rib_tx,
            None,
            None,
            accepted.stream,
            None,
            None,
            None,
            false,
        );
        handle.start().await.expect("start compliant FIN session");
        let expected_prefix = rustbgpd_wire::Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(
            std::net::Ipv4Addr::new(203, 0, 113, 0),
            24,
        ));
        let imported = tokio::time::timeout(Duration::from_secs(5), async {
            while let Some(update) = rib_rx.recv().await {
                if extract_announced_prefixes(update).contains(&expected_prefix) {
                    return true;
                }
            }
            false
        })
        .await
        .expect("compliant TTL-255 pipelined+FIN peer timed out waiting for route import");
        assert!(
            imported,
            "compliant TTL-255 peer that half-closes after ACKing OPEN must still import route"
        );
        let _client = client_task.await.expect("client task");
        handle.shutdown().await.unwrap().unwrap();
        listener_task.abort();
    }

    /// Same pipelined-before-accept regression on IPv6 (`::1`, `IPV6_MINHOPCOUNT`).
    #[tokio::test]
    async fn ttl_security_blocks_pipelined_first_flight_before_accept_ipv6() {
        let (handle, mut rib_rx, _client, listener_task) = drive_pipelined_gtsm_inbound(
            "[::1]:0".parse().unwrap(),
            "::1".parse().unwrap(),
            128,
            254,
            false,
        )
        .await;

        let unexpected = tokio::time::timeout(Duration::from_millis(500), rib_rx.recv()).await;
        assert!(
            unexpected.is_err(),
            "too-distant IPv6 pipelined peer must not produce any RIB update"
        );
        let state = handle
            .query_state()
            .await
            .expect("query low-hop-limit IPv6 session");
        assert_eq!(
            state.fsm_state,
            rustbgpd_fsm::SessionState::OpenSent,
            "too-distant IPv6 pipelined peer must remain gated in OpenSent"
        );
        assert_eq!(
            state.remote_router_id, None,
            "too-distant IPv6 pipelined peer OPEN must not be parsed"
        );
        handle.shutdown().await.unwrap().unwrap();
        listener_task.abort();

        let (handle, mut rib_rx, _client, listener_task) = drive_pipelined_gtsm_inbound(
            "[::1]:0".parse().unwrap(),
            "::1".parse().unwrap(),
            128,
            255,
            false,
        )
        .await;
        let expected_prefix = rustbgpd_wire::Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(
            std::net::Ipv4Addr::new(203, 0, 113, 0),
            24,
        ));
        let imported = tokio::time::timeout(Duration::from_secs(5), async {
            while let Some(update) = rib_rx.recv().await {
                if extract_announced_prefixes(update).contains(&expected_prefix) {
                    return true;
                }
            }
            false
        })
        .await
        .expect("compliant IPv6 hop-limit 255 pipelined peer timed out waiting for route import");
        assert!(imported, "compliant IPv6 pipelined peer must import route");
        let state = handle
            .query_state()
            .await
            .expect("query compliant IPv6 session");
        assert_eq!(state.fsm_state, rustbgpd_fsm::SessionState::Established);
        handle.shutdown().await.unwrap().unwrap();
        listener_task.abort();
    }
}

#[tokio::test]
async fn socket2_backed_listener_accepts_tcp_connections() {
    let (accept_tx, mut accept_rx) = mpsc::channel(4);
    let listener = BgpListener::bind("127.0.0.1:0".parse().unwrap(), accept_tx)
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();

    let listener_task = tokio::spawn(listener.run());
    let client = TcpStream::connect(addr).await.unwrap();

    let accepted = tokio::time::timeout(Duration::from_secs(2), accept_rx.recv())
        .await
        .expect("listener did not accept connection")
        .expect("accept channel closed");

    assert_eq!(
        accepted.peer_addr.ip(),
        std::net::IpAddr::from([127, 0, 0, 1])
    );
    assert_eq!(accepted.stream.local_addr().unwrap(), addr);
    assert!(accepted.tcp_ao_info.is_none());

    drop(client);
    listener_task.abort();
}

/// LAN-907: the daemon listens on both address families, so an inbound IPv6
/// BGP connection must establish — it could not while the listener was
/// IPv4-only — and both family sockets feed the one shared accept channel.
#[tokio::test]
async fn dual_stack_listener_accepts_ipv4_and_ipv6_inbound() {
    let (accept_tx, mut accept_rx) = mpsc::channel(4);
    let listener = BgpListener::bind_dual_with_options(
        "127.0.0.1:0".parse().unwrap(),
        "[::1]:0".parse().unwrap(),
        accept_tx,
        rustbgpd_transport::ListenerSocketOptions::default(),
    )
    .await
    .expect("dual-family listener bind");
    let addrs = listener.local_addrs();
    let v6_addr = *addrs.iter().find(|addr| addr.is_ipv6()).unwrap();
    let v4_addr = *addrs.iter().find(|addr| addr.is_ipv4()).unwrap();
    tokio::spawn(listener.run());

    let _v6_client = TcpStream::connect(v6_addr)
        .await
        .expect("inbound IPv6 BGP connection must establish");
    let accepted = tokio::time::timeout(Duration::from_secs(2), accept_rx.recv())
        .await
        .expect("listener did not accept the IPv6 connection")
        .expect("accept channel closed");
    assert!(accepted.peer_addr.ip().is_ipv6());

    let _v4_client = TcpStream::connect(v4_addr)
        .await
        .expect("inbound IPv4 BGP connection must establish");
    let accepted = tokio::time::timeout(Duration::from_secs(2), accept_rx.recv())
        .await
        .expect("listener did not accept the IPv4 connection")
        .expect("accept channel closed");
    assert!(accepted.peer_addr.ip().is_ipv4());
}

/// `IPV6_V6ONLY` is set explicitly on the IPv6 socket: a v4-mapped
/// connection can never arrive through it, so the two family sockets cannot
/// race for IPv4 clients and IPv4 peers always meet the IPv4 socket's
/// kernel auth inventory. An IPv4 connection to the IPv6 socket's port must
/// never surface on the accept channel.
#[tokio::test]
async fn ipv6_socket_never_accepts_v4_mapped_connections() {
    let (accept_tx, mut accept_rx) = mpsc::channel(4);
    let listener = BgpListener::bind_dual_with_options(
        "0.0.0.0:0".parse().unwrap(),
        "[::]:0".parse().unwrap(),
        accept_tx,
        rustbgpd_transport::ListenerSocketOptions::default(),
    )
    .await
    .expect("dual-family wildcard listener bind");
    let addrs = listener.local_addrs();
    let v6_port = addrs.iter().find(|addr| addr.is_ipv6()).unwrap().port();
    tokio::spawn(listener.run());

    // With IPV6_V6ONLY=1 nothing listens on the v4 side of the IPv6 port
    // (unless an unrelated process owns it); either way our listener must
    // not accept it.
    let _ = TcpStream::connect(("127.0.0.1", v6_port)).await;
    assert!(
        tokio::time::timeout(Duration::from_millis(750), accept_rx.recv())
            .await
            .is_err(),
        "a v4-mapped connection reached the IPv6 BGP listener socket"
    );
}

/// Occupy `addr` with a plain OS listener so a family bind deterministically
/// fails with EADDRINUSE (SO_REUSEADDR does not defeat an active listener).
fn occupy(addr: std::net::SocketAddr) -> std::net::TcpListener {
    std::net::TcpListener::bind(addr).expect("occupier bind")
}

/// LAN-907 graceful degradation: when the IPv6 family cannot be bound the
/// daemon must keep serving IPv4 instead of failing startup.
#[tokio::test]
async fn dual_bind_serves_ipv4_when_ipv6_family_unavailable() {
    // Find a port where the v6 side is occupied and the v4 side is free:
    // sibling tests in this binary draw from the same ephemeral pool.
    let mut attempt = 0;
    let (listener, mut accept_rx, _occupier) = loop {
        let occupier = occupy("[::1]:0".parse().unwrap());
        let port = occupier.local_addr().unwrap().port();
        let (accept_tx, accept_rx) = mpsc::channel(4);
        match BgpListener::bind_dual_with_options(
            format!("127.0.0.1:{port}").parse().unwrap(),
            format!("[::1]:{port}").parse().unwrap(),
            accept_tx,
            rustbgpd_transport::ListenerSocketOptions::default(),
        )
        .await
        {
            Ok(listener) => break (listener, accept_rx, occupier),
            Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => {
                attempt += 1;
                assert!(attempt < 10, "no port with free v4 side found: {error}");
            }
            Err(error) => panic!("IPv6 bind failure must degrade, not fail startup: {error}"),
        }
    };
    let addrs = listener.local_addrs();
    assert_eq!(addrs.len(), 1, "exactly one family bound: {addrs:?}");
    assert!(addrs[0].is_ipv4());
    tokio::spawn(listener.run());

    let _client = TcpStream::connect(addrs[0])
        .await
        .expect("IPv4 inbound must still establish");
    let accepted = tokio::time::timeout(Duration::from_secs(2), accept_rx.recv())
        .await
        .expect("degraded listener did not accept the IPv4 connection")
        .expect("accept channel closed");
    assert!(accepted.peer_addr.ip().is_ipv4());
}

/// LAN-907 graceful degradation, mirrored: when the IPv4 family cannot be
/// bound the daemon must keep serving IPv6.
#[tokio::test]
async fn dual_bind_serves_ipv6_when_ipv4_family_unavailable() {
    // Find a port where the v4 side is occupied and the v6 side is free.
    let mut attempt = 0;
    let (listener, mut accept_rx, _occupier) = loop {
        let occupier = occupy("127.0.0.1:0".parse().unwrap());
        let port = occupier.local_addr().unwrap().port();
        let (accept_tx, accept_rx) = mpsc::channel(4);
        match BgpListener::bind_dual_with_options(
            format!("127.0.0.1:{port}").parse().unwrap(),
            format!("[::1]:{port}").parse().unwrap(),
            accept_tx,
            rustbgpd_transport::ListenerSocketOptions::default(),
        )
        .await
        {
            Ok(listener) if listener.local_addrs().len() == 1 => {
                break (listener, accept_rx, occupier);
            }
            _ => {
                attempt += 1;
                assert!(attempt < 10, "no port with free v6 side found");
            }
        }
    };
    let addrs = listener.local_addrs();
    assert!(addrs[0].is_ipv6());
    tokio::spawn(listener.run());

    let _client = TcpStream::connect(addrs[0])
        .await
        .expect("IPv6 inbound must still establish");
    let accepted = tokio::time::timeout(Duration::from_secs(2), accept_rx.recv())
        .await
        .expect("degraded listener did not accept the IPv6 connection")
        .expect("accept channel closed");
    assert!(accepted.peer_addr.ip().is_ipv6());
}

/// Both families unavailable stays fatal, exactly as a failed single-family
/// bind was before dual-family listening.
#[tokio::test]
async fn dual_bind_fails_when_both_families_unavailable() {
    let mut attempt = 0;
    let (_v4_occupier, _v6_occupier, error) = loop {
        let v4_occupier = occupy("127.0.0.1:0".parse().unwrap());
        let port = v4_occupier.local_addr().unwrap().port();
        let Ok(v6_occupier) = std::net::TcpListener::bind(format!("[::1]:{port}")) else {
            attempt += 1;
            assert!(attempt < 10, "no port occupiable on both families found");
            continue;
        };
        let (accept_tx, _accept_rx) = mpsc::channel(4);
        let error = match BgpListener::bind_dual_with_options(
            format!("127.0.0.1:{port}").parse().unwrap(),
            format!("[::1]:{port}").parse().unwrap(),
            accept_tx,
            rustbgpd_transport::ListenerSocketOptions::default(),
        )
        .await
        {
            Err(error) => error,
            Ok(_) => panic!("bind must fail when both families are unavailable"),
        };
        break (v4_occupier, v6_occupier, error);
    };
    let message = error.to_string();
    assert!(
        message.contains("both address families")
            && message.contains("IPv4")
            && message.contains("IPv6"),
        "error must name both families: {message}"
    );
}

/// A non-listening wildcard reserves the port on both loopback addresses
/// at once. `SO_REUSEADDR` lets the real listeners bind the specific IPs.
fn reserve_strict_pair() -> (tokio::net::TcpSocket, [std::net::SocketAddr; 2]) {
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.set_reuseaddr(true).unwrap();
    socket.bind(([0, 0, 0, 0], 0).into()).unwrap();
    let port = socket.local_addr().unwrap().port();
    (
        socket,
        [([127, 0, 0, 2], port).into(), ([127, 0, 0, 3], port).into()],
    )
}

#[tokio::test]
async fn strict_explicit_listener_binds_two_same_family_addresses_on_one_port() {
    let (_reservation, addresses) = reserve_strict_pair();
    let (tx, _rx) = mpsc::channel(1);
    let listener = BgpListener::bind_strict_with_options(
        addresses.to_vec(),
        tx,
        rustbgpd_transport::ListenerSocketOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(listener.local_addrs(), addresses);
}

#[tokio::test]
async fn strict_explicit_listener_rejects_an_empty_endpoint_set() {
    let (tx, _rx) = mpsc::channel(1);
    let result = BgpListener::bind_strict_with_options(
        Vec::new(),
        tx,
        rustbgpd_transport::ListenerSocketOptions::default(),
    )
    .await;
    let Err(error) = result else {
        panic!("empty strict endpoint set must fail");
    };
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
}

#[tokio::test]
async fn strict_explicit_bind_failure_releases_every_earlier_socket() {
    let (_reservation, [first, second]) = reserve_strict_pair();
    let _occupier = occupy(second);
    let (tx, _rx) = mpsc::channel(1);
    assert!(
        BgpListener::bind_strict_with_options(
            vec![first, second],
            tx,
            rustbgpd_transport::ListenerSocketOptions::default(),
        )
        .await
        .is_err()
    );
    std::net::TcpListener::bind(first).expect("earlier successful bind must be released");
}

/// TCP MSS clamps are partitioned by address family on dual-stack listeners so
/// that an IPv4 tunnel constraint does not down-clamp IPv6 listeners.
#[tokio::test]
async fn dual_stack_listener_partitions_tcp_mss_by_address_family() {
    let (accept_tx, mut accept_rx) = mpsc::channel(4);
    let options = rustbgpd_transport::ListenerSocketOptions {
        tcp_mss_v4: Some(1000),
        tcp_mss_v6: None,
        ..rustbgpd_transport::ListenerSocketOptions::default()
    };
    let listener = BgpListener::bind_dual_with_options(
        "127.0.0.1:0".parse().unwrap(),
        "[::1]:0".parse().unwrap(),
        accept_tx,
        options,
    )
    .await
    .expect("dual-family listener bind");
    let addrs = listener.local_addrs();
    let v6_addr = *addrs.iter().find(|addr| addr.is_ipv6()).unwrap();
    let v4_addr = *addrs.iter().find(|addr| addr.is_ipv4()).unwrap();
    let listener_task = tokio::spawn(listener.run());

    let _v4_client = TcpStream::connect(v4_addr)
        .await
        .expect("inbound IPv4 BGP connection must establish");
    let accepted_v4 = tokio::time::timeout(Duration::from_secs(2), accept_rx.recv())
        .await
        .expect("listener did not accept the IPv4 connection")
        .expect("accept channel closed");
    assert!(accepted_v4.peer_addr.ip().is_ipv4());
    let v4_mss = socket2::SockRef::from(&accepted_v4.stream)
        .tcp_mss()
        .unwrap();
    assert!(
        (960..=1000).contains(&v4_mss),
        "IPv4 accepted child must negotiate clamped MSS: {v4_mss}"
    );

    let _v6_client = TcpStream::connect(v6_addr)
        .await
        .expect("inbound IPv6 BGP connection must establish");
    let accepted_v6 = tokio::time::timeout(Duration::from_secs(2), accept_rx.recv())
        .await
        .expect("listener did not accept the IPv6 connection")
        .expect("accept channel closed");
    assert!(accepted_v6.peer_addr.ip().is_ipv6());
    let v6_mss = socket2::SockRef::from(&accepted_v6.stream)
        .tcp_mss()
        .unwrap();
    assert!(
        v6_mss > 1000,
        "IPv6 accepted child must not be down-clamped by IPv4 constraint: {v6_mss}"
    );

    listener_task.abort();
}
