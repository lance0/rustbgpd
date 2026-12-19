//! Test socket that answers rtnetlink requests from a closure. The daemon's
//! tests include this file too.

use std::collections::VecDeque;
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use netlink_packet_route::RouteNetlinkMessage;
use rtnetlink::Handle;
use rtnetlink::packet_core::{
    DoneMessage, NLM_F_DUMP_INTR, NLM_F_MULTIPART, NetlinkMessage, NetlinkPayload,
};
use rtnetlink::sys::{AsyncSocket, Socket, SocketAddr, protocols::NETLINK_ROUTE};

pub(super) type Message = NetlinkMessage<RouteNetlinkMessage>;
/// One reply: its payload and the netlink header flags.
pub(super) type Reply = (NetlinkPayload<RouteNetlinkMessage>, u16);

/// One dump: its rows, and whether the kernel flags it as interrupted.
pub(super) type List = (Vec<RouteNetlinkMessage>, bool);

/// A kernel that answers each link dump with the next list of `links` and
/// each address dump with the next one of `addresses`. The last one
/// repeats. Also returns how many dumps it answered.
pub(super) fn lists(links: Vec<List>, addresses: Vec<List>) -> (Handle, Arc<AtomicUsize>) {
    let dumps = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&dumps);
    let (mut links, mut addresses) = (VecDeque::from(links), VecDeque::from(addresses));
    let handle = handle(move |request| {
        count.fetch_add(1, Ordering::Relaxed);
        let lists = match &request.payload {
            NetlinkPayload::InnerMessage(RouteNetlinkMessage::GetLink(_)) => &mut links,
            NetlinkPayload::InnerMessage(RouteNetlinkMessage::GetAddress(_)) => &mut addresses,
            _ => panic!("unexpected request: {request:?}"),
        };
        if lists.len() > 1 {
            dump(lists.pop_front().unwrap())
        } else {
            dump(lists[0].clone())
        }
    });
    (handle, dumps)
}

/// The replies that make up one dump.
pub(super) fn dump((rows, interrupted): List) -> Vec<Reply> {
    let flags = if interrupted {
        NLM_F_MULTIPART | NLM_F_DUMP_INTR
    } else {
        NLM_F_MULTIPART
    };
    rows.into_iter()
        .map(NetlinkPayload::InnerMessage)
        .chain([NetlinkPayload::Done(DoneMessage::default())])
        .map(|payload| (payload, flags))
        .collect()
}

/// A connection whose kernel is `answer`. An empty answer stays silent.
/// Needs a running Tokio runtime.
pub(super) fn handle(answer: impl FnMut(&Message) -> Vec<Reply> + Send + 'static) -> Handle {
    slow(Duration::ZERO, answer)
}

/// A connection that invokes `on_send` for each request and immediately closes
/// the reply stream without answering, simulating a lost connection after the
/// kernel may or may not have applied the write.
#[allow(
    dead_code,
    reason = "included by daemon unit tests that do not exercise closed-connection replies"
)]
pub(super) fn close_after_send(on_send: impl FnMut(&Message) + Send + 'static) -> Handle {
    let mut on_send = on_send;
    let (mut connection, handle, _messages) = rtnetlink::from_socket(ScriptedSocket {
        unused: Socket::new(NETLINK_ROUTE).unwrap(),
        delay: Duration::ZERO,
        close_on_send: true,
        wire: Arc::new(Mutex::new(Wire {
            answer: Box::new(move |request| {
                on_send(request);
                Vec::new()
            }),
            replies: VecDeque::new(),
            reader: None,
            closed: false,
        })),
    });
    connection.set_forward_ack(true);
    connection.set_forward_done(true);
    tokio::spawn(connection);
    handle
}

/// Like [`handle`], without `set_forward_ack(true)`, matching `rtnetlink::new_connection()`
/// so callers using `rtnetlink::Handle`'s own builders see standard ACK completion.
#[allow(
    dead_code,
    reason = "used by evpn-linux wire-shape tests; not called by daemon unit tests"
)]
pub(super) fn handle_rtnetlink(
    answer: impl FnMut(&Message) -> Vec<Reply> + Send + 'static,
) -> Handle {
    let (connection, handle, _messages) = rtnetlink::from_socket(ScriptedSocket {
        unused: Socket::new(NETLINK_ROUTE).unwrap(),
        delay: Duration::ZERO,
        close_on_send: false,
        wire: Arc::new(Mutex::new(Wire {
            answer: Box::new(answer),
            replies: VecDeque::new(),
            reader: None,
            closed: false,
        })),
    });
    tokio::spawn(connection);
    handle
}

/// Like [`handle`], but each answer takes `delay`.
pub(super) fn slow(
    delay: Duration,
    answer: impl FnMut(&Message) -> Vec<Reply> + Send + 'static,
) -> Handle {
    let (mut connection, handle, _messages) = rtnetlink::from_socket(ScriptedSocket {
        unused: Socket::new(NETLINK_ROUTE).unwrap(),
        delay,
        close_on_send: false,
        wire: Arc::new(Mutex::new(Wire {
            answer: Box::new(answer),
            replies: VecDeque::new(),
            reader: None,
            closed: false,
        })),
    });
    connection.set_forward_ack(true);
    connection.set_forward_done(true);
    tokio::spawn(connection);
    handle
}

type Answer = dyn FnMut(&Message) -> Vec<Reply> + Send;

struct Wire {
    answer: Box<Answer>,
    replies: VecDeque<Vec<u8>>,
    reader: Option<Waker>,
    closed: bool,
}

impl Wire {
    fn deliver(&mut self, replies: Vec<Vec<u8>>) {
        self.replies.extend(replies);
        if let Some(reader) = self.reader.take() {
            reader.wake();
        }
    }
}

struct ScriptedSocket {
    unused: Socket,
    delay: Duration,
    close_on_send: bool,
    wire: Arc<Mutex<Wire>>,
}

impl AsyncSocket for ScriptedSocket {
    fn socket_ref(&self) -> &Socket {
        &self.unused
    }
    fn socket_mut(&mut self) -> &mut Socket {
        &mut self.unused
    }
    fn new(_protocol: isize) -> io::Result<Self> {
        unreachable!("the test builds the socket")
    }
    fn poll_send(&self, _cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let request = deserialize_request(buf);
        let mut wire = self.wire.lock().unwrap();
        let mut replies = Vec::new();
        for (payload, flags) in (wire.answer)(&request) {
            let mut reply = NetlinkMessage::new(request.header, payload);
            reply.header.flags = flags;
            reply.finalize();
            let mut bytes = vec![0; reply.buffer_len()];
            reply.serialize(&mut bytes);
            replies.push(bytes);
        }
        if self.close_on_send {
            wire.closed = true;
            if let Some(reader) = wire.reader.take() {
                reader.wake();
            }
        } else if self.delay.is_zero() {
            wire.deliver(replies);
        } else {
            let (wire, delay) = (Arc::clone(&self.wire), self.delay);
            tokio::spawn(async move {
                tokio::time::sleep(delay).await;
                wire.lock().unwrap().deliver(replies);
            });
        }
        Poll::Ready(Ok(buf.len()))
    }
    fn poll_send_to(
        &self,
        cx: &mut Context<'_>,
        buf: &[u8],
        _addr: &SocketAddr,
    ) -> Poll<io::Result<usize>> {
        self.poll_send(cx, buf)
    }
    fn poll_recv<B: bytes::BufMut>(
        &self,
        cx: &mut Context<'_>,
        buf: &mut B,
    ) -> Poll<io::Result<()>> {
        let mut wire = self.wire.lock().unwrap();
        if let Some(reply) = wire.replies.pop_front() {
            buf.put_slice(&reply);
            return Poll::Ready(Ok(()));
        }
        if wire.closed {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
        }
        wire.reader = Some(cx.waker().clone());
        Poll::Pending
    }
    fn poll_recv_from<B: bytes::BufMut>(
        &self,
        cx: &mut Context<'_>,
        buf: &mut B,
    ) -> Poll<io::Result<SocketAddr>> {
        self.poll_recv(cx, buf).map_ok(|()| SocketAddr::new(0, 0))
    }
    fn poll_recv_from_full(
        &self,
        _cx: &mut Context<'_>,
    ) -> Poll<io::Result<(Vec<u8>, SocketAddr)>> {
        unreachable!("netlink-proto reads with poll_recv_from")
    }
}

/// `netlink-packet-route` encodes `RouteNetlinkMessage::NewLinkProp`
/// (`RTM_NEWLINKPROP = 108`) with the `LinkMessage` wire layout, but its
/// decoder rejects type 108 as unknown; decode its body as `RTM_NEWLINK`
/// and restore `NewLinkProp` + header type so scripted sockets inspect it.
fn deserialize_request(buf: &[u8]) -> Message {
    const RTM_NEWLINK: u16 = 16;
    const RTM_NEWLINKPROP: u16 = 108;
    if buf.len() >= 6 && u16::from_ne_bytes([buf[4], buf[5]]) == RTM_NEWLINKPROP {
        let mut patched = buf.to_vec();
        patched[4..6].copy_from_slice(&RTM_NEWLINK.to_ne_bytes());
        let mut msg = Message::deserialize(&patched).unwrap();
        msg.header.message_type = RTM_NEWLINKPROP;
        if let NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewLink(link)) = msg.payload {
            msg.payload = NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewLinkProp(link));
        }
        return msg;
    }
    Message::deserialize(buf).unwrap()
}
