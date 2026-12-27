use super::*;
use rustbgpd_wire::capability::{AddPathFamily as AP, AddPathMode as M};
use std::io::{ErrorKind, Read, Write};
fn grf(afi: Afi, safi: Safi) -> GracefulRestartFamily {
    GracefulRestartFamily {
        afi,
        safi,
        forwarding_preserved: true,
    }
}
fn open(id: u32, shape: &str, restarting: bool) -> OpenMessage {
    let mut fams = vec![(Afi::Ipv4, Safi::Unicast)];
    if matches!(shape, "mixed" | "rtc") || (shape == "source" && id == 3) {
        fams.extend([(Afi::Ipv6, Safi::Unicast), (Afi::Ipv4, Safi::MplsVpn)]);
        fams.extend([(Afi::L2Vpn, Safi::Evpn), (Afi::Ipv4, Safi::FlowSpec)]);
    }
    if shape == "rtc" {
        fams.push((Afi::Ipv4, Safi::RtConstrain));
    }
    let mut caps = vec![Capability::RouteRefresh];
    caps.push(Capability::FourOctetAs { asn: 65_000 });
    for &(afi, safi) in &fams {
        caps.push(Capability::MultiProtocol { afi, safi });
    }
    if shape == "add" {
        let f = AP {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            send_receive: M::Receive,
        };
        caps.push(Capability::AddPath(vec![f]));
    }
    if shape != "source" || id == 2 {
        let families = fams.iter().map(|&(a, s)| grf(a, s)).collect();
        caps.push(Capability::GracefulRestart {
            restart_state: restarting,
            notification: false,
            restart_time: 180,
            families,
        });
    }
    OpenMessage {
        version: 4,
        my_as: 65_000,
        hold_time: 180,
        bgp_identifier: ip(id),
        capabilities: caps,
    }
}
fn frame(buf: &mut BytesMut) -> Option<Message> {
    let total = usize::from(peek_message_length(buf, MAX_MESSAGE_LEN).expect("header")?);
    let mut frame = (buf.len() >= total).then(|| buf.split_to(total).freeze())?;
    Some(decode_message(&mut frame, MAX_MESSAGE_LEN).expect("decode"))
}
fn read_more(s: &mut Stream, buf: &mut BytesMut) -> bool {
    let mut tmp = [0u8; 1 << 16];
    loop {
        match s.read(&mut tmp) {
            Ok(0) => return false,
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                return true;
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(_) => return false,
        }
    }
}
pub(super) fn send(s: &mut Stream, message: Message) {
    let bytes = encode_message(&message).expect("encode");
    s.write_all(&bytes).expect("write");
}
pub(super) fn recv(s: &mut Stream, buf: &mut BytesMut) -> Option<Message> {
    loop {
        match frame(buf) {
            Some(message) => return Some(message),
            None if read_more(s, buf) => {}
            None => return None,
        }
    }
}
pub(super) fn connect(port: u16, id: u32, shape: &str, restarting: bool) -> (Stream, BytesMut) {
    let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
    let local = SocketAddr::new(ip(id).into(), 0);
    socket.bind(&local.into()).expect("bind");
    let remote = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port);
    socket.connect(&remote.into()).expect("connect");
    let mut stream: Stream = socket.into();
    stream.set_read_timeout(Some(Duration::from_secs(30))).ok();
    let request = open(id, shape, restarting);
    let required: Vec<_> = request
        .capabilities
        .iter()
        .filter_map(|c| match c {
            Capability::MultiProtocol { afi, safi } => Some((*afi, *safi)),
            _ => None,
        })
        .collect();
    send(&mut stream, Message::Open(request));
    let mut buf = BytesMut::with_capacity(1 << 16);
    loop {
        match frame(&mut buf) {
            Some(Message::Open(peer)) => {
                assert_eq!(missing_family(&peer, &required), None, "peer {id}");
                assert!(peer.capabilities.contains(&Capability::RouteRefresh));
                if id == 2 || id >= 10 {
                    assert!(peer
                        .capabilities
                        .iter()
                        .any(|c| matches!(c, Capability::GracefulRestart { .. })));
                }
                if shape == "add" {
                    assert!(peer.capabilities.iter().any(|c| matches!(c, Capability::AddPath(fs)
                        if fs.iter().any(|f| f.afi==Afi::Ipv4 && f.safi==Safi::Unicast && f.send_receive!=M::Receive))));
                }
                break;
            }
            Some(Message::Notification(n)) => panic!("open notification {n:?}"),
            Some(_) => {}
            None => assert!(read_more(&mut stream, &mut buf), "closed before OPEN"),
        }
    }
    stream.set_read_timeout(None).ok();
    send(&mut stream, Message::Keepalive);
    (stream, buf)
}
