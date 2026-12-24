//! HTTP/2 keepalive on the gRPC TCP listener, over in-memory pipes and paused
//! time: the production interval and timeout, no wall-clock wait.

use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use hyper_util::rt::TokioIo;
use rustbgpd_rib::RouteEvent;
use rustbgpd_wire::{Ipv4Prefix, Prefix};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::{broadcast, mpsc, oneshot};
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::{Channel, Endpoint, Server, Uri};
use tonic::{Code, Status, Streaming};

use crate::event_service::EventService;
use crate::gnmi;
use crate::gnmi::g_nmi_client::GNmiClient;
use crate::gnmi::g_nmi_server::GNmiServer;
use crate::gnmi_service::GnmiService;
use crate::proto;
use crate::proto::event_service_client::EventServiceClient;
use crate::proto::event_service_server::EventServiceServer;
use crate::server::{grpc_server, grpc_tcp_server};
use crate::test_support::{route_event, spawn_fake_peer_manager, spawn_fake_rib};

const INTERVAL: Duration = Duration::from_secs(30);
const TIMEOUT: Duration = Duration::from_secs(20);
/// The limit `WatchEvents` and gNMI `Subscribe` share as a number.
const SLOTS: usize = 64;
/// At 1 KiB each, more than a 64 KiB HTTP/2 window plus the pipe holds.
const BACKLOG_EVENTS: u8 = 128;

/// One server; every connection is a pipe through a relay.
struct Listener(mpsc::Sender<io::Result<DuplexStream>>);

/// Firing it drops all traffic both ways and leaves both ends open.
type Cut = oneshot::Sender<()>;

impl Listener {
    fn new(server: Server) -> (Self, broadcast::Sender<Arc<RouteEvent>>) {
        let (rib_tx, events) = spawn_fake_rib();
        let (peer_tx, _, _) = spawn_fake_peer_manager();
        let gnmi = GnmiService::with_peer_snapshot(65001, "192.0.2.1", || async { Ok(vec![]) });
        let (accept, accepted) = mpsc::channel(4);
        let mut server = server;
        tokio::spawn(
            server
                .add_service(EventServiceServer::new(EventService::new(rib_tx, peer_tx)))
                .add_service(GNmiServer::new(gnmi))
                .serve_with_incoming(ReceiverStream::new(accepted)),
        );
        (Self(accept), events)
    }

    async fn pipe(&self) -> (DuplexStream, Cut) {
        let (client, mut near) = tokio::io::duplex(8 * 1024);
        let (mut far, server) = tokio::io::duplex(8 * 1024);
        let (cut, mut cut_rx) = oneshot::channel();
        tokio::spawn(async move {
            tokio::select! {
                Ok(()) = &mut cut_rx => std::future::pending().await,
                _ = tokio::io::copy_bidirectional(&mut near, &mut far) => {}
            }
        });
        self.0.send(Ok(server)).await.unwrap();
        (client, cut)
    }

    async fn connect(&self) -> (Channel, Cut) {
        let (client, cut) = self.pipe().await;
        let mut client = Some(client);
        let channel = Endpoint::from_static("http://keepalive.test")
            .initial_stream_window_size(64 * 1024)
            .initial_connection_window_size(64 * 1024)
            .connect_with_connector(tower::service_fn(move |_: Uri| {
                let io = client.take();
                async move {
                    io.map(TokioIo::new)
                        .ok_or_else(|| io::Error::other("disconnected"))
                }
            }))
            .await
            .unwrap();
        (channel, cut)
    }
}

async fn watch(channel: &Channel) -> Result<Streaming<proto::BgpEvent>, Status> {
    EventServiceClient::new(channel.clone())
        .watch_events(proto::WatchEventsRequest {
            categories: vec![proto::EventCategory::Route as i32],
            ..Default::default()
        })
        .await
        .map(tonic::Response::into_inner)
}

async fn subscribe(channel: &Channel) -> Result<Streaming<gnmi::SubscribeResponse>, Status> {
    let elem = |name: &str, keys: &[(&str, &str)]| gnmi::PathElem {
        name: name.to_string(),
        key: keys
            .iter()
            .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
            .collect(),
    };
    let request = gnmi::SubscribeRequest {
        request: Some(gnmi::subscribe_request::Request::Subscribe(
            gnmi::SubscriptionList {
                subscription: vec![gnmi::Subscription {
                    path: Some(gnmi::Path {
                        elem: vec![
                            elem("network-instances", &[]),
                            elem("network-instance", &[("name", "DEFAULT")]),
                            elem("protocols", &[]),
                            elem("protocol", &[("identifier", "BGP"), ("name", "BGP")]),
                            elem("bgp", &[]),
                            elem("global", &[]),
                            elem("state", &[]),
                        ],
                        ..Default::default()
                    }),
                    mode: gnmi::SubscriptionMode::Sample as i32,
                    ..Default::default()
                }],
                mode: gnmi::subscription_list::Mode::Stream as i32,
                encoding: gnmi::Encoding::JsonIetf as i32,
                ..Default::default()
            },
        )),
        extension: Vec::new(),
    };
    GNmiClient::new(channel.clone())
        .subscribe(tokio_stream::once(request))
        .await
        .map(tonic::Response::into_inner)
}

/// Let every task run until all of them wait.
async fn settle() {
    tokio::time::sleep(Duration::from_millis(1)).await;
}

/// Publish until the watch tasks stop taking events: each one then waits on
/// its full response channel.
async fn fill(events: &broadcast::Sender<Arc<RouteEvent>>) {
    for octet in 0..BACKLOG_EVENTS {
        events.send(Arc::new(event(octet))).unwrap();
        settle().await;
    }
    assert!(!events.is_empty(), "the watch tasks still take events");
}

fn event(octet: u8) -> RouteEvent {
    let mut event = route_event(
        Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, octet, 0), 24)),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
    );
    // The client's HTTP/2 library gives up on a pile of unread tiny frames.
    event.reason = "x".repeat(1024);
    event
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Backlog {
    /// Nothing to send when the client vanishes.
    None,
    /// The client stopped reading its streams, then vanished.
    Window,
    /// Events kept coming after the client vanished, so the server's socket
    /// is full too and even the GOAWAY cannot leave.
    Socket,
}

#[tokio::test(start_paused = true)]
async fn vanished_watchers_free_their_slots_within_interval_plus_timeout() {
    for backlog in [Backlog::None, Backlog::Window, Backlog::Socket] {
        let (listener, events) = Listener::new(grpc_tcp_server());
        let (vanishing, cut) = listener.connect().await;
        let (other, _open) = listener.connect().await;
        let mut held = Vec::new();
        for _ in 0..SLOTS {
            held.push(watch(&vanishing).await.unwrap());
        }
        if backlog == Backlog::Window {
            fill(&events).await;
        }
        cut.send(()).unwrap();
        if backlog == Backlog::Socket {
            fill(&events).await;
        }
        let status = watch(&other).await.unwrap_err();
        assert_eq!(status.code(), Code::ResourceExhausted, "{backlog:?}");

        tokio::time::sleep(INTERVAL + TIMEOUT).await;
        settle().await;
        if let Err(status) = watch(&other).await {
            panic!("{backlog:?}: {status}");
        }
        assert_eq!(events.receiver_count(), 1, "{backlog:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn vanished_gnmi_subscribers_free_their_slots_within_interval_plus_timeout() {
    let (listener, _events) = Listener::new(grpc_tcp_server());
    let (vanishing, cut) = listener.connect().await;
    let (other, _open) = listener.connect().await;
    let mut held = Vec::new();
    for _ in 0..SLOTS {
        let mut stream = subscribe(&vanishing).await.unwrap();
        stream.message().await.unwrap().unwrap();
        held.push(stream);
    }
    cut.send(()).unwrap();
    let status = subscribe(&other).await.unwrap_err();
    assert_eq!(status.code(), Code::ResourceExhausted);

    tokio::time::sleep(INTERVAL + TIMEOUT).await;
    settle().await;
    let mut stream = subscribe(&other).await.unwrap();
    stream.message().await.unwrap().unwrap();
}

/// An idle watch, and one whose application stopped reading so that HTTP/2
/// flow control holds the server back, both stay up: the client's HTTP/2
/// layer answers PINGs in either case.
#[tokio::test(start_paused = true)]
async fn healthy_idle_and_unread_watches_outlive_many_intervals() {
    for unread in [false, true] {
        let (listener, events) = Listener::new(grpc_tcp_server());
        let (channel, _open) = listener.connect().await;
        let mut stream = watch(&channel).await.unwrap();
        if unread {
            fill(&events).await;
        }
        tokio::time::sleep(10 * (INTERVAL + TIMEOUT)).await;
        events.send(Arc::new(event(255))).unwrap();
        let mut read = 0;
        loop {
            let event = stream.message().await.unwrap().unwrap();
            if event.prefix == "10.0.255.0" {
                break;
            }
            read += 1;
        }
        assert_eq!(read > 0, unread);
    }
}

/// Reads the server's frames on a connection that answers nothing. Returns
/// when each PING arrived and when the server closed the connection.
async fn unanswered(server: Server) -> (Vec<Duration>, Option<Duration>) {
    let (listener, _events) = Listener::new(server);
    let (mut io, _open) = listener.pipe().await;
    let start = tokio::time::Instant::now();
    io.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0")
        .await
        .unwrap();
    let mut pings = Vec::new();
    let read = async {
        let mut header = [0; 9];
        while io.read_exact(&mut header).await.is_ok() {
            let len = u32::from_be_bytes([0, header[0], header[1], header[2]]);
            io.read_exact(&mut vec![0; len as usize]).await.unwrap();
            // RFC 9113 §6.7: PING is type 6.
            if header[3] == 6 {
                pings.push(start.elapsed());
            }
        }
        start.elapsed()
    };
    let closed = tokio::time::timeout(Duration::from_hours(1), read).await;
    (pings, closed.ok())
}

#[tokio::test(start_paused = true)]
async fn only_the_tcp_server_sends_pings() {
    let (pings, closed) = unanswered(grpc_tcp_server()).await;
    let [ping] = pings[..] else {
        panic!("expected one PING, got {pings:?}");
    };
    let slack = Duration::from_millis(5);
    assert!((INTERVAL..INTERVAL + slack).contains(&ping), "{ping:?}");
    let closed = closed.expect("an unanswered PING must close the connection");
    let deadline = INTERVAL + TIMEOUT;
    assert!((deadline..deadline + slack).contains(&closed), "{closed:?}");

    // The Unix socket's server builder.
    assert_eq!(unanswered(grpc_server()).await, (Vec::new(), None));
}

/// The tests here drive the two server builders, not the listeners, whose
/// setup needs the whole daemon. This pins which listener uses which.
#[test]
fn each_listener_uses_its_own_server_builder() {
    let source = include_str!("server.rs");
    let (tcp, uds) = source
        .split_once("async fn run_tcp_listener(")
        .unwrap()
        .1
        .split_once("async fn run_uds_listener(")
        .unwrap();
    let uds = uds.split_once("fn bind_uds_listener(").unwrap().0;
    assert!(tcp.contains("grpc_tcp_server()") && !tcp.contains("grpc_server()"));
    assert!(tcp.contains("admit_tcp("));
    assert!(uds.contains("grpc_server()") && !uds.contains("grpc_tcp_server()"));
}
