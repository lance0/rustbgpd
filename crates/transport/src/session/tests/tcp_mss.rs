//! `TCP_MAXSEG` and the traffic class reach the active-open socket before
//! connect. The passive listener half is proven in `listener::tests`.

use super::*;

/// RFC 4271 Appendix E: BGP packets carry precedence `110` from the SYN on.
/// A socket that refuses the option still connects.
#[cfg(target_os = "linux")]
#[test]
fn rfc4271_active_socket_requests_network_control_precedence_before_connect() {
    use socket2::{Domain, Protocol, Socket, Type};

    for (domain, remote, expected) in [
        (Domain::IPV4, "192.0.2.2:179", (0xC0, None)),
        (Domain::IPV6, "[2001:db8::2]:179", (0, Some(0xC0))),
        // IPV6_TCLASS does not exist on an IPv4 socket.
        (Domain::IPV4, "[2001:db8::2]:179", (0, None)),
    ] {
        let peer = PeerConfig::new(65001, 65002, Ipv4Addr::new(192, 0, 2, 1));
        let config = TransportConfig::new(peer, remote.parse().unwrap());
        let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP)).unwrap();
        let mut at_connect = None;
        let _ = super::io::prepare_active_socket_for_test(
            socket,
            &config,
            remote,
            |_, _, _, _, _| unreachable!(),
            |socket, _| {
                at_connect = Some((socket.tos_v4()?, socket.tclass_v6().ok()));
                Err(std::io::Error::other("stop before connect"))
            },
        );
        assert_eq!(at_connect, Some(expected), "{remote}");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn active_open_installs_tcp_mss_clamp_before_connect() {
    use socket2::{Domain, Protocol, Socket, Type};
    use std::cell::Cell;

    let peer_config = PeerConfig::new(65001, 65002, Ipv4Addr::new(10, 0, 0, 1));
    let mut config = TransportConfig::new(peer_config, "192.0.2.2:179".parse().unwrap());
    config.tcp_mss = Some(1000);
    let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
    let observed = Cell::new(None);
    let result = super::io::prepare_active_socket_for_test(
        socket,
        &config,
        "192.0.2.2",
        |_, _, _, _, _| Ok(()),
        |socket, _| {
            observed.set(Some(socket.tcp_mss().unwrap()));
            Err(std::io::Error::other("stop before connect"))
        },
    );
    assert!(result.is_err());
    assert_eq!(
        observed.get(),
        Some(1000),
        "clamp must be set before connect"
    );
}
