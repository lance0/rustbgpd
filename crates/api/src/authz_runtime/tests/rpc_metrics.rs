use std::time::Duration;

use tokio::sync::{broadcast, mpsc, watch};
use tokio::time::timeout;
use tonic::transport::Channel;

use super::*;
use crate::NeighborService;
use crate::event_service::EventService;
use crate::peer_types::{PeerManagerCommand, SessionEvent, SessionLifecycleEventType};
use crate::proto::event_service_client::EventServiceClient;
use crate::proto::event_service_server::EventServiceServer;
use crate::proto::neighbor_service_client::NeighborServiceClient;
use crate::proto::neighbor_service_server::NeighborServiceServer;
use crate::proto::{BgpEvent, EventCategory, ListNeighborsRequest, WatchEventsRequest};
use crate::test_support::session_event;

const LIST: &str = "/rustbgpd.v1.NeighborService/ListNeighbors";
const WATCH: &str = "/rustbgpd.v1.EventService/WatchEvents";
const LIMIT: Duration = Duration::from_secs(5);

fn layer(metrics: &BgpMetrics) -> GrpcAuthzLayer {
    let context = tier_test_context(
        "tcp",
        AuthTier::OperatorOnly,
        GrpcAuthnKind::None,
        "test",
        PrincipalRole::Operator,
    );
    GrpcAuthzLayer::new(context, metrics.clone())
}

pub(super) fn assert_gauge(metrics: &BgpMetrics, method: &str, active: u32) {
    let text = gather_text(metrics);
    let expected = format!("bgp_grpc_requests_in_flight{{method=\"{method}\"}} {active}");
    assert!(
        text.lines().any(|line| line == expected),
        "expected {expected}"
    );
}

pub(super) fn assert_count(metrics: &BgpMetrics, method: &str, result: &str, count: u32) {
    let text = gather_text(metrics);
    let expected = format!(
        "bgp_grpc_request_duration_seconds_count{{method=\"{method}\",result=\"{result}\"}} {count}"
    );
    assert!(
        text.lines().any(|line| line == expected),
        "expected {expected}"
    );
}

#[tokio::test]
async fn unknown_paths_share_one_label_even_without_authentication() {
    let metrics = BgpMetrics::new();
    let mut service = layer(&metrics).layer(UnimplementedService);
    for n in 0..1000 {
        let request = Request::builder()
            .uri(format!("/rustbgpd.v1.EventService/WatchEvents{n}"))
            .body(Body::empty())
            .unwrap();
        let response = service.call(request).await.unwrap();
        assert_eq!(
            Status::from_header_map(response.headers()).unwrap().code(),
            tonic::Code::Unimplemented
        );
    }
    assert_gauge(&metrics, "unknown", 0);
    assert_count(&metrics, "unknown", "error", 1000);
    for name in [
        "bgp_grpc_requests_in_flight",
        "bgp_grpc_request_duration_seconds",
    ] {
        let family = metrics
            .registry()
            .gather()
            .into_iter()
            .find(|f| f.name() == name)
            .unwrap();
        assert_eq!(family.get_metric().len(), 1, "{name}");
    }
}

#[tokio::test]
async fn unwind_and_unpolled_cancellation_each_release_only_their_own_call() {
    let metrics = BgpMetrics::new();
    let request = || Request::builder().uri(LIST).body(Body::empty()).unwrap();
    let mut service = layer(&metrics).layer(EchoService);
    let first = service.call(request());
    let mut panics = layer(&metrics).layer(tower::service_fn(
        async |_: Request<Body>| -> Result<Response<Body>, Infallible> {
            panic!("handler failed");
        },
    ));
    let second = panics.call(request());
    assert_gauge(&metrics, LIST, 2);
    assert!(tokio::spawn(second).await.unwrap_err().is_panic());
    assert_gauge(&metrics, LIST, 1);
    drop(first);
    assert_gauge(&metrics, LIST, 0);
    assert_count(&metrics, LIST, "cancelled", 2);
}

#[tokio::test]
async fn terminal_frame_releases_a_retained_body_once() {
    use hyper::body::{Body as HttpBody, Frame};

    struct Terminal(Option<Result<Frame<bytes::Bytes>, Status>>);
    impl HttpBody for Terminal {
        type Data = bytes::Bytes;
        type Error = Status;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            Poll::Ready(self.0.take())
        }
    }

    let metrics = BgpMetrics::new();
    for frame in [
        Some(Ok(Frame::trailers(http::HeaderMap::new()))),
        Some(Err(Status::internal("body failed"))),
        None,
    ] {
        let mut frame = frame;
        let mut service = layer(&metrics).layer(tower::service_fn(move |_: Request<Body>| {
            std::future::ready(Ok::<_, Infallible>(Response::new(Body::new(Terminal(
                frame.take(),
            )))))
        }));
        let request = Request::builder().uri(WATCH).body(Body::empty()).unwrap();
        let mut body = service.call(request).await.unwrap().into_body();
        assert_gauge(&metrics, WATCH, 1);
        let _ = std::future::poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await;
        assert_gauge(&metrics, WATCH, 0);
        drop(body);
        assert_gauge(&metrics, WATCH, 0);
    }
    assert_count(&metrics, WATCH, "response", 3);
}

struct Listener {
    metrics: BgpMetrics,
    channel: Channel,
    socket: std::net::TcpStream,
    commands: mpsc::Receiver<PeerManagerCommand>,
    stop: watch::Sender<bool>,
    server: tokio::task::JoinHandle<Result<(), tonic::transport::Error>>,
}

impl Listener {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let metrics = BgpMetrics::new();
        let (peers, commands) = mpsc::channel(1);
        let (rib, _) = mpsc::channel(1);
        let (stop, shutdown) = watch::channel(false);
        let events = EventService::new(rib.clone(), peers.clone()).with_shutdown(shutdown.clone());
        let neighbors = NeighborService::new(65001, AuthTier::SensitiveRead, peers, rib, None);
        let server = tokio::spawn(
            crate::server::grpc_tcp_server()
                .layer(layer(&metrics))
                .add_service(EventServiceServer::new(events))
                .add_service(NeighborServiceServer::new(neighbors))
                .serve_with_incoming_shutdown(
                    tokio_stream::wrappers::TcpListenerStream::new(listener),
                    crate::server::await_shutdown(shutdown),
                ),
        );
        // Keep a handle for a real transport shutdown without dropping the client stream.
        let socket = TcpStream::connect(addr).await.unwrap().into_std().unwrap();
        let mut client = Some(TcpStream::from_std(socket.try_clone().unwrap()).unwrap());
        let channel = Channel::from_shared(format!("http://{addr}"))
            .unwrap()
            .connect_with_connector(tower::service_fn(move |_: http::Uri| {
                let io = client.take().map(hyper_util::rt::TokioIo::new);
                async move { io.ok_or_else(|| std::io::Error::other("disconnected")) }
            }))
            .await
            .unwrap();
        Self {
            metrics,
            channel,
            socket,
            commands,
            stop,
            server,
        }
    }

    async fn open_watch(
        &mut self,
    ) -> (
        tonic::Streaming<BgpEvent>,
        broadcast::Sender<Arc<SessionEvent>>,
    ) {
        let (tx, rx) = broadcast::channel(1);
        let mut client = EventServiceClient::new(self.channel.clone());
        let call = client.watch_events(WatchEventsRequest {
            categories: vec![EventCategory::Session as i32],
            ..Default::default()
        });
        let admit = async {
            let Some(PeerManagerCommand::SubscribeSessionEvents { reply }) =
                self.commands.recv().await
            else {
                panic!("expected session subscription");
            };
            reply.send(rx).unwrap();
        };
        let (response, ()) = timeout(LIMIT, async { tokio::join!(call, admit) })
            .await
            .unwrap();
        assert_gauge(&self.metrics, WATCH, 1);
        (response.unwrap().into_inner(), tx)
    }
}

#[tokio::test]
async fn unary_status_and_client_cancellation_release_the_call() {
    let mut listener = Listener::start().await;
    let mut client = NeighborServiceClient::new(listener.channel.clone());
    let error = client
        .list_neighbors(ListNeighborsRequest {
            page_token: "no page size".into(),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(error.code(), tonic::Code::InvalidArgument);
    assert_count(&listener.metrics, LIST, "error", 1);
    assert_gauge(&listener.metrics, LIST, 0);

    // Hold the actor reply until the real client cancels its HTTP/2 stream.
    let mut reply = {
        let call = client.list_neighbors(ListNeighborsRequest::default());
        tokio::select! {
            command = listener.commands.recv() => {
                let Some(PeerManagerCommand::ListPeers { reply }) = command else { panic!("expected ListPeers") };
                assert_gauge(&listener.metrics, LIST, 1);
                reply
            }
            result = call => panic!("unexpected response: {result:?}"),
        }
    };
    timeout(LIMIT, reply.closed()).await.unwrap();
    assert_count(&listener.metrics, LIST, "cancelled", 1);
    assert_gauge(&listener.metrics, LIST, 0);
    listener.stop.send(true).unwrap();
    timeout(LIMIT, listener.server)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn watch_releases_the_body_when_tcp_breaks_mid_response() {
    let mut listener = Listener::start().await;
    let (mut stream, events) = listener.open_watch().await;
    assert_count(&listener.metrics, WATCH, "response", 1);
    events
        .send(Arc::new(session_event(
            "192.0.2.9".parse().unwrap(),
            SessionLifecycleEventType::Established,
        )))
        .unwrap();
    assert!(
        timeout(LIMIT, stream.message())
            .await
            .unwrap()
            .unwrap()
            .is_some()
    );
    assert_gauge(&listener.metrics, WATCH, 1);
    listener.socket.shutdown(std::net::Shutdown::Both).unwrap();
    timeout(LIMIT, events.closed()).await.unwrap();
    assert_gauge(&listener.metrics, WATCH, 0);
    drop(stream);
    assert_gauge(&listener.metrics, WATCH, 0);
    listener.stop.send(true).unwrap();
    timeout(LIMIT, listener.server)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn watch_counts_until_disconnect_server_eof_or_listener_stop() {
    let mut listener = Listener::start().await;
    let (stream, events) = listener.open_watch().await;
    assert_count(&listener.metrics, WATCH, "response", 1);
    drop(stream);
    timeout(LIMIT, events.closed()).await.unwrap();
    assert_gauge(&listener.metrics, WATCH, 0);

    let (mut stream, events) = listener.open_watch().await;
    drop(events);
    assert!(
        timeout(LIMIT, stream.message())
            .await
            .unwrap()
            .unwrap()
            .is_none()
    );
    assert_gauge(&listener.metrics, WATCH, 0);

    let (mut stream, _events) = listener.open_watch().await;
    listener.stop.send(true).unwrap();
    let error = timeout(LIMIT, stream.message()).await.unwrap().unwrap_err();
    assert_eq!(error.code(), tonic::Code::Unavailable);
    timeout(LIMIT, listener.server)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_gauge(&listener.metrics, WATCH, 0);
    // The shutdown error arrived in trailers, after the header observation.
    assert_count(&listener.metrics, WATCH, "response", 3);
    assert!(!gather_text(&listener.metrics).lines().any(|line| {
        line.starts_with("bgp_grpc_request_duration_seconds_count{")
            && line.contains("result=\"error\"")
    }));
}
