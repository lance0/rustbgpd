//! Test socket that answers rtnetlink requests from a closure.

use std::collections::VecDeque;
use std::io;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

use netlink_packet_core::{NetlinkMessage, NetlinkPayload};
use netlink_packet_route::RouteNetlinkMessage;
use rtnetlink::sys::{AsyncSocket, Socket, SocketAddr, protocols::NETLINK_ROUTE};

use super::request::FdbRequest;

pub(super) type Message = NetlinkMessage<RouteNetlinkMessage>;
/// One reply: its payload and the netlink header flags.
pub(super) type Reply = (NetlinkPayload<RouteNetlinkMessage>, u16);

/// A request socket whose kernel is `answer`. An empty answer stays
/// silent. Needs a running Tokio runtime.
pub(super) fn request(answer: impl FnMut(&Message) -> Vec<Reply> + Send + 'static) -> FdbRequest {
    let (mut connection, handle, _messages) = rtnetlink::from_socket(ScriptedSocket {
        unused: Socket::new(NETLINK_ROUTE).unwrap(),
        wire: Mutex::new(Wire {
            answer: Box::new(answer),
            replies: VecDeque::new(),
            reader: None,
        }),
    });
    connection.set_forward_ack(true);
    connection.set_forward_done(true);
    tokio::spawn(connection);
    FdbRequest::from_handle(handle)
}

type Answer = dyn FnMut(&Message) -> Vec<Reply> + Send;

struct Wire {
    answer: Box<Answer>,
    replies: VecDeque<Vec<u8>>,
    reader: Option<Waker>,
}

struct ScriptedSocket {
    unused: Socket,
    wire: Mutex<Wire>,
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
        let request = Message::deserialize(buf).unwrap();
        let mut wire = self.wire.lock().unwrap();
        for (payload, flags) in (wire.answer)(&request) {
            let mut reply = NetlinkMessage::new(request.header, payload);
            reply.header.flags = flags;
            reply.finalize();
            let mut bytes = vec![0; reply.buffer_len()];
            reply.serialize(&mut bytes);
            wire.replies.push_back(bytes);
        }
        if let Some(reader) = wire.reader.take() {
            reader.wake();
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
