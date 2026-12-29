//! Real transport regressions without a daemon or privileged networking.
use super::*;
use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tonic::Response;
use tonic::transport::{Certificate, Identity, Server, ServerTlsConfig};

fn adapter(channel: Channel) -> RustbgpdMcp {
    let mut adapter = RustbgpdMcp::new(InterceptedService::new(
        channel,
        BearerInterceptor::new(None),
    ));
    adapter.read_timeout = Duration::from_secs(2);
    adapter
}

// Consume the entire request so a body-stall test cannot accidentally pass
// because connection readiness or request transmission used up the budget.
async fn stall_response(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    headers: bool,
    reached: tokio::sync::oneshot::Sender<()>,
) {
    stream
        .write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let mut preface = [0; 24];
    stream.read_exact(&mut preface).await.unwrap();
    assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    let stream_id = loop {
        let mut frame = [0; 9];
        stream.read_exact(&mut frame).await.unwrap();
        let length = u32::from_be_bytes([0, frame[0], frame[1], frame[2]]) as usize;
        stream.read_exact(&mut vec![0; length]).await.unwrap();
        let stream_id = [frame[5], frame[6], frame[7], frame[8]];
        if stream_id != [0; 4] && matches!(frame[3], 0 | 1) && frame[4] & 1 != 0 {
            break stream_id;
        }
    };
    if headers {
        // HPACK :status=200, content-type=application/grpc; END_HEADERS only.
        let block = b"\x88\x5f\x10application/grpc";
        let mut frame = vec![0, 0, 19, 1, 4];
        frame.extend(stream_id);
        frame.extend(block);
        stream.write_all(&frame).await.unwrap();
    }
    reached.send(()).unwrap();
    // The client must terminate the RPC. Keep the socket alive meanwhile.
    std::future::pending::<()>().await;
}

/// A malformed gRPC reply the generated client must decode itself.
#[derive(Clone, Copy, Debug, PartialEq)]
enum BadReply {
    HeadersThenCleanEnd,
    EndInsideFrame,
    EmptyOk,
    Undecodable,
    CompressedFlag,
    GzipHeader,
}

type ReplyParts<'a> = (&'a [u8], Option<&'a [u8]>, bool, Option<&'a [u8]>);
const BAD_HEADERS: &[u8] = b"\x88\x0f\x10\x10application/grpc";
const BAD_GZIP_HEADERS: &[u8] = b"\x88\x0f\x10\x10application/grpc\x00\x0dgrpc-encoding\x04gzip";
const BAD_TRAILERS_OK: &[u8] = b"\x00\x0bgrpc-status\x010";

fn h2_frame(kind: u8, flags: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(9 + payload.len());
    let len = u32::try_from(payload.len()).expect("test frame fits a u32 length");
    frame.extend_from_slice(&len.to_be_bytes()[1..]);
    frame.push(kind);
    frame.push(flags);
    frame.extend_from_slice(&(stream_id & 0x7fff_ffff).to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

async fn bad_reply(mut stream: impl AsyncRead + AsyncWrite + Unpin, reply: BadReply) {
    stream
        .write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let mut preface = [0; 24];
    stream.read_exact(&mut preface).await.unwrap();
    let mut header = [0; 9];
    let stream_id = loop {
        stream.read_exact(&mut header).await.unwrap();
        let len = u32::from_be_bytes([0, header[0], header[1], header[2]]) as usize;
        stream.read_exact(&mut vec![0; len]).await.unwrap();
        let id = u32::from_be_bytes([header[5], header[6], header[7], header[8]]);
        if id != 0 && matches!(header[3], 0 | 1) && header[4] & 1 != 0 {
            break id;
        }
    };
    let (headers, data, ends, trailers): ReplyParts<'_> = match reply {
        BadReply::HeadersThenCleanEnd => (BAD_HEADERS, None, true, None),
        BadReply::EndInsideFrame => (BAD_HEADERS, Some(&[0, 0, 0, 0, 4, 0x08, 0x01]), true, None),
        BadReply::EmptyOk => (BAD_HEADERS, None, false, Some(BAD_TRAILERS_OK)),
        BadReply::Undecodable => (
            BAD_HEADERS,
            Some(&[0, 0, 0, 0, 1, 0xff]),
            false,
            Some(BAD_TRAILERS_OK),
        ),
        BadReply::CompressedFlag => (
            BAD_HEADERS,
            Some(&[1, 0, 0, 0, 0]),
            false,
            Some(BAD_TRAILERS_OK),
        ),
        BadReply::GzipHeader => (
            BAD_GZIP_HEADERS,
            Some(&[0, 0, 0, 0, 0]),
            false,
            Some(BAD_TRAILERS_OK),
        ),
    };
    let mut out = h2_frame(1, 0x4, stream_id, headers);
    if let Some(data) = data {
        out.extend_from_slice(&h2_frame(0, u8::from(ends), stream_id, data));
    } else if ends {
        out.extend_from_slice(&h2_frame(0, 0x1, stream_id, &[]));
    }
    if let Some(trailers) = trailers {
        out.extend_from_slice(&h2_frame(1, 0x5, stream_id, trailers));
    }
    let _ = stream.write_all(&out).await;
}

#[tokio::test]
async fn bad_reply_bodies_map_to_a_retryable_error() {
    for reply in [
        BadReply::HeadersThenCleanEnd,
        BadReply::EndInsideFrame,
        BadReply::EmptyOk,
        BadReply::Undecodable,
        BadReply::CompressedFlag,
        BadReply::GzipHeader,
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint =
            parse_daemon_endpoint(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            bad_reply(stream, reply).await;
        });
        let mcp = adapter(TlsOptions::default().channel(&endpoint).unwrap());
        let error = tokio::time::timeout(
            Duration::from_secs(5),
            mcp.get_health(Parameters(NoParams {})),
        )
        .await
        .expect("the malformed reply must finish")
        .err()
        .expect("the malformed reply must fail");
        server.await.unwrap();
        let data = error.data.expect("error class data");
        assert_eq!(data["retryable"], true, "{reply:?}: {}", error.message);
        assert!(
            error.message.contains("no complete answer"),
            "{reply:?}: {}",
            error.message
        );
        if reply == BadReply::GzipHeader {
            assert!(
                !error.message.contains("does not have the method"),
                "{}",
                error.message
            );
            assert!(
                !error.message.contains("older than this MCP server"),
                "{}",
                error.message
            );
        }
    }
}

#[tokio::test]
async fn tcp_complete_response_deadline_before_and_after_headers() {
    for headers in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint =
            parse_daemon_endpoint(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            stall_response(stream, headers, reached_tx).await;
        });
        let mcp = adapter(TlsOptions::default().channel(&endpoint).unwrap());
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            mcp.get_health(Parameters(NoParams {})),
        )
        .await
        .expect("the read deadline must finish before the test watchdog");
        server.abort();
        assert!(server.await.unwrap_err().is_cancelled());
        reached_rx
            .await
            .expect("the mock reached the requested response phase before the deadline");
        assert!(
            result
                .err()
                .expect("stalled RPC must fail")
                .message
                .contains("daemon read response timed out")
        );
    }
}

#[cfg(unix)]
#[tokio::test]
async fn uds_complete_response_deadline_before_and_after_headers() {
    for headers in [false, true] {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("grpc.sock");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            stall_response(stream, headers, reached_tx).await;
        });
        let mcp = adapter(
            TlsOptions::default()
                .channel(&DaemonEndpoint::Uds(path))
                .unwrap(),
        );
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            mcp.get_health(Parameters(NoParams {})),
        )
        .await
        .expect("the read deadline must finish before the test watchdog");

        server.abort();
        assert!(server.await.unwrap_err().is_cancelled());
        reached_rx
            .await
            .expect("the mock reached the requested response phase before the deadline");
        assert!(
            result
                .err()
                .expect("stalled RPC must fail")
                .message
                .contains("daemon read response timed out")
        );
    }
}

#[derive(Default)]
struct Health;

#[tonic::async_trait]
impl proto::control_service_server::ControlService for Health {
    async fn check_liveness(
        &self,
        _: Request<proto::CheckLivenessRequest>,
    ) -> Result<Response<proto::CheckLivenessResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }

    async fn get_health(
        &self,
        request: Request<proto::HealthRequest>,
    ) -> Result<Response<proto::HealthResponse>, Status> {
        assert!(
            request.peer_certs().is_some_and(|certs| !certs.is_empty()),
            "mutual TLS must present a client certificate"
        );
        Ok(Response::new(proto::HealthResponse {
            healthy: true,
            ..Default::default()
        }))
    }
    async fn get_metrics(
        &self,
        _: Request<proto::MetricsRequest>,
    ) -> Result<Response<proto::MetricsResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }
    async fn shutdown(
        &self,
        _: Request<proto::ShutdownRequest>,
    ) -> Result<Response<proto::ShutdownResponse>, Status> {
        panic!("read-only adapter must never invoke shutdown")
    }
    async fn prepare_restart(
        &self,
        _: Request<proto::PrepareRestartRequest>,
    ) -> Result<Response<proto::PrepareRestartResponse>, Status> {
        panic!("read-only adapter must never prepare a restart")
    }
    async fn trigger_mrt_dump(
        &self,
        _: Request<proto::TriggerMrtDumpRequest>,
    ) -> Result<Response<proto::TriggerMrtDumpResponse>, Status> {
        panic!("read-only adapter must never invoke a dump")
    }
}

fn authority() -> (rcgen::Certificate, Issuer<'static, KeyPair>) {
    let mut params = CertificateParams::new(Vec::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let key = KeyPair::generate().unwrap();
    let cert = params.self_signed(&key).unwrap();
    (cert, Issuer::new(params, key))
}

fn leaf(issuer: &Issuer<'static, KeyPair>, usage: ExtendedKeyUsagePurpose) -> (String, String) {
    let mut params = CertificateParams::new(vec!["localhost".into(), "127.0.0.1".into()]).unwrap();
    params.extended_key_usages.push(usage);
    let key = KeyPair::generate().unwrap();
    (
        params.signed_by(&key, issuer).unwrap().pem(),
        key.serialize_pem(),
    )
}

async fn health_error_category(options: &TlsOptions, endpoint: &DaemonEndpoint) -> String {
    let error = adapter(options.channel(endpoint).unwrap())
        .get_health(Parameters(NoParams {}))
        .await
        .err()
        .expect("the TLS connection must fail");
    let data = error.data.unwrap();
    assert_eq!(data["retryable"], data["category"] == "transient");
    data["category"].as_str().unwrap().to_owned()
}

#[tokio::test]
async fn mtls_health_requires_trusted_server_and_client_identity() {
    let directory = tempfile::tempdir().unwrap();
    let (ca, issuer) = authority();
    let (server_cert, server_key) = leaf(&issuer, ExtendedKeyUsagePurpose::ServerAuth);
    let (client_cert, client_key) = leaf(&issuer, ExtendedKeyUsagePurpose::ClientAuth);
    let mut options = TlsOptions {
        ca_file: Some(directory.path().join("ca.pem")),
        cert_file: Some(directory.path().join("client.pem")),
        key_file: Some(directory.path().join("client.key")),
        server_name: Some("localhost".into()),
    };
    std::fs::write(options.ca_file.as_ref().unwrap(), ca.pem()).unwrap();
    std::fs::write(options.cert_file.as_ref().unwrap(), &client_cert).unwrap();
    std::fs::write(options.key_file.as_ref().unwrap(), &client_key).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint =
        parse_daemon_endpoint(&format!("https://{}", listener.local_addr().unwrap())).unwrap();
    let server = tokio::spawn(
        Server::builder()
            .tls_config(
                ServerTlsConfig::new()
                    .identity(Identity::from_pem(server_cert, server_key))
                    .client_ca_root(Certificate::from_pem(ca.pem())),
            )
            .unwrap()
            .add_service(proto::control_service_server::ControlServiceServer::new(
                Health,
            ))
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener)),
    );
    let result = adapter(options.channel(&endpoint).unwrap())
        .get_health(Parameters(NoParams {}))
        .await;
    assert!(result.unwrap().0.healthy);
    options.server_name = None;
    assert!(
        adapter(options.channel(&endpoint).unwrap())
            .get_health(Parameters(NoParams {}))
            .await
            .unwrap()
            .0
            .healthy
    );

    let (foreign_ca, foreign_issuer) = authority();
    std::fs::write(options.ca_file.as_ref().unwrap(), foreign_ca.pem()).unwrap();
    assert_eq!(health_error_category(&options, &endpoint).await, "auth");
    std::fs::write(options.ca_file.as_ref().unwrap(), ca.pem()).unwrap();
    let (foreign_cert, foreign_key) = leaf(&foreign_issuer, ExtendedKeyUsagePurpose::ClientAuth);
    std::fs::write(options.cert_file.as_ref().unwrap(), foreign_cert).unwrap();
    std::fs::write(options.key_file.as_ref().unwrap(), foreign_key).unwrap();
    // The refusal arrives after the client's own handshake is complete.
    for _ in 0..20 {
        assert_eq!(health_error_category(&options, &endpoint).await, "auth");
    }
    std::fs::write(options.cert_file.as_ref().unwrap(), client_cert).unwrap();
    std::fs::write(options.key_file.as_ref().unwrap(), client_key).unwrap();
    let wrong_name = TlsOptions {
        server_name: Some("wrong.invalid".into()),
        ..options
    };
    assert_eq!(health_error_category(&wrong_name, &endpoint).await, "auth");
    server.abort();
    assert!(server.await.unwrap_err().is_cancelled());
}

#[test]
fn tls_options_require_https_and_complete_credentials() {
    let https = parse_daemon_endpoint("https://localhost:50051").unwrap();
    for mask in 0..8 {
        let options = TlsOptions {
            ca_file: (mask & 1 != 0).then(|| "ca.pem".into()),
            cert_file: (mask & 2 != 0).then(|| "client.pem".into()),
            key_file: (mask & 4 != 0).then(|| "client.key".into()),
            server_name: None,
        };
        assert_eq!(options.validate(&https).is_ok(), mask == 7);
        for endpoint in [
            DaemonEndpoint::Tcp("http://localhost:50051".into()),
            DaemonEndpoint::Uds("/tmp/grpc.sock".into()),
        ] {
            assert_eq!(options.validate(&endpoint).is_ok(), mask == 0);
        }
    }
    let options = TlsOptions {
        server_name: Some("localhost".into()),
        ..Default::default()
    };
    assert!(
        options
            .validate(&DaemonEndpoint::Tcp("http://localhost:50051".into()))
            .is_err()
    );
    assert!(options.validate(&https).is_err());
}

#[test]
fn printed_mtls_config_preserves_options_without_credential_paths() {
    let mut options = TlsOptions {
        ca_file: Some("private-ca.pem".into()),
        cert_file: Some("private-client.pem".into()),
        key_file: Some("private-client.key".into()),
        server_name: Some("daemon.example".into()),
    };
    let printed = print_config("rustbgpd-mcp", "https://127.0.0.1:50051", false, &options);
    assert!(!printed.contains("private-"));
    let config: serde_json::Value = serde_json::from_str(&printed).unwrap();
    assert_eq!(
        config["mcpServers"]["rustbgpd"]["args"],
        serde_json::json!([
            "--grpc-addr",
            "https://127.0.0.1:50051",
            "--grpc-tls-ca-file",
            "/path/to/ca.pem",
            "--grpc-tls-cert-file",
            "/path/to/client.crt",
            "--grpc-tls-key-file",
            "/path/to/client.key",
            "--grpc-tls-server-name",
            "daemon.example"
        ])
    );
    options.server_name = Some(" ".into());
    assert!(
        options
            .validate(&DaemonEndpoint::Tcp("https://localhost:50051".into()))
            .is_err()
    );
}

struct AcceptedTls(tokio_rustls::server::TlsStream<tokio::net::TcpStream>);

impl tonic::transport::server::Connected for AcceptedTls {
    type ConnectInfo = ();

    fn connect_info(&self) -> Self::ConnectInfo {}
}

impl tokio::io::AsyncRead for AcceptedTls {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for AcceptedTls {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

/// Answers health with one fixed result.
struct FixedHealth(Result<(), Status>);

#[tonic::async_trait]
impl proto::control_service_server::ControlService for FixedHealth {
    async fn check_liveness(
        &self,
        _: Request<proto::CheckLivenessRequest>,
    ) -> Result<Response<proto::CheckLivenessResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }

    async fn get_health(
        &self,
        _: Request<proto::HealthRequest>,
    ) -> Result<Response<proto::HealthResponse>, Status> {
        self.0.clone()?;
        Ok(Response::new(proto::HealthResponse {
            healthy: true,
            ..Default::default()
        }))
    }

    async fn get_metrics(
        &self,
        _: Request<proto::MetricsRequest>,
    ) -> Result<Response<proto::MetricsResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }

    async fn shutdown(
        &self,
        _: Request<proto::ShutdownRequest>,
    ) -> Result<Response<proto::ShutdownResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }

    async fn prepare_restart(
        &self,
        _: Request<proto::PrepareRestartRequest>,
    ) -> Result<Response<proto::PrepareRestartResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }

    async fn trigger_mrt_dump(
        &self,
        _: Request<proto::TriggerMrtDumpRequest>,
    ) -> Result<Response<proto::TriggerMrtDumpResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }
}

#[tokio::test]
async fn mcp_client_negotiates_pq_hybrid_with_listener_without_retry() {
    use std::sync::Arc;

    use tokio_rustls::TlsAcceptor;
    use tokio_rustls::rustls::crypto::SupportedKxGroup;
    use tokio_rustls::rustls::pki_types::pem::PemObject;
    use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use tokio_rustls::rustls::server::WebPkiClientVerifier;
    use tokio_rustls::rustls::{
        HandshakeKind, NamedGroup, ProtocolVersion, RootCertStore, ServerConfig,
    };

    let directory = tempfile::tempdir().unwrap();
    let (ca, issuer) = authority();
    let (server_cert, server_key) = leaf(&issuer, ExtendedKeyUsagePurpose::ServerAuth);
    let (client_cert, client_key) = leaf(&issuer, ExtendedKeyUsagePurpose::ClientAuth);
    let options = TlsOptions {
        ca_file: Some(directory.path().join("ca.pem")),
        cert_file: Some(directory.path().join("client.pem")),
        key_file: Some(directory.path().join("client.key")),
        server_name: Some("localhost".into()),
    };
    std::fs::write(options.ca_file.as_ref().unwrap(), ca.pem()).unwrap();
    std::fs::write(options.cert_file.as_ref().unwrap(), &client_cert).unwrap();
    std::fs::write(options.key_file.as_ref().unwrap(), &client_key).unwrap();

    let provider = rustbgpd_tls::provider();
    let mut roots = RootCertStore::empty();
    let ca_certs: Vec<_> = CertificateDer::pem_slice_iter(ca.pem().as_bytes())
        .collect::<Result<_, _>>()
        .unwrap();
    roots.add_parsable_certificates(ca_certs);
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .unwrap();
    let server_certs: Vec<_> = CertificateDer::pem_slice_iter(server_cert.as_bytes())
        .collect::<Result<_, _>>()
        .unwrap();
    let server_key = PrivateKeyDer::from_pem_slice(server_key.as_bytes()).unwrap();
    let mut server_config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&tokio_rustls::rustls::version::TLS13])
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(server_certs, server_key)
        .unwrap();
    // A trusted listener without HTTP/2 is a configuration error, not a
    // temporary outage. The TLS handshake itself still succeeds.
    let no_alpn = TlsAcceptor::from(Arc::new(server_config.clone()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint =
        parse_daemon_endpoint(&format!("https://{}", listener.local_addr().unwrap())).unwrap();
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        no_alpn.accept(tcp).await.unwrap();
    });
    assert_eq!(health_error_category(&options, &endpoint).await, "auth");
    server.await.unwrap();

    server_config.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(server_config));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint =
        parse_daemon_endpoint(&format!("https://{}", listener.local_addr().unwrap())).unwrap();
    let (info_tx, info_rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let tls = acceptor.accept(tcp).await.unwrap();
        let session = tls.get_ref().1;
        assert!(
            session
                .peer_certificates()
                .is_some_and(|certs| !certs.is_empty()),
            "mutual TLS must present a client certificate"
        );
        let _ = info_tx.send((
            session.protocol_version(),
            session
                .negotiated_key_exchange_group()
                .map(SupportedKxGroup::name),
            session.handshake_kind(),
        ));
        let _ = Server::builder()
            .add_service(proto::control_service_server::ControlServiceServer::new(
                FixedHealth(Ok(())),
            ))
            .serve_with_incoming(tokio_stream::once(Ok::<_, std::io::Error>(AcceptedTls(
                tls,
            ))))
            .await;
    });

    let result = adapter(options.channel(&endpoint).unwrap())
        .get_health(Parameters(NoParams {}))
        .await;
    assert!(result.unwrap().0.healthy);

    let (version, group, kind) = info_rx.await.unwrap();
    assert_eq!(version, Some(ProtocolVersion::TLSv1_3));
    assert_eq!(group, Some(NamedGroup::X25519MLKEM768));
    assert_eq!(kind, Some(HandshakeKind::Full));
    server.abort();
}

/// Serve `router` on loopback and return an adapter for it.
async fn serve(router: tonic::transport::server::Router) -> RustbgpdMcp {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint =
        parse_daemon_endpoint(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
    tokio::spawn(
        router.serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener)),
    );
    adapter(TlsOptions::default().channel(&endpoint).unwrap())
}

/// Returns one page with a continuation token, then rejects that token.
struct ExpiringPage {
    calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

#[tonic::async_trait]
impl proto::neighbor_service_server::NeighborService for ExpiringPage {
    async fn add_neighbor(
        &self,
        _: Request<proto::AddNeighborRequest>,
    ) -> Result<Response<proto::AddNeighborResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }

    async fn delete_neighbor(
        &self,
        _: Request<proto::DeleteNeighborRequest>,
    ) -> Result<Response<proto::DeleteNeighborResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }

    async fn list_neighbors(
        &self,
        request: Request<proto::ListNeighborsRequest>,
    ) -> Result<Response<proto::ListNeighborsResponse>, Status> {
        let request = request.into_inner();
        assert_eq!(request.page_size, 1000);
        if self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
            assert_eq!(request.page_token, "");
            return Ok(Response::new(proto::ListNeighborsResponse {
                neighbors: vec![proto::NeighborState::default()],
                next_page_token: "first-page".into(),
                rib_status: proto::NeighborRibStatus::Available as i32,
                ..Default::default()
            }));
        }
        assert_eq!(request.page_token, "first-page");
        Err(Status::invalid_argument("invalid page_token"))
    }

    async fn get_neighbor_state(
        &self,
        _: Request<proto::GetNeighborStateRequest>,
    ) -> Result<Response<proto::NeighborState>, Status> {
        Err(Status::unimplemented("unused"))
    }

    async fn enable_neighbor(
        &self,
        _: Request<proto::EnableNeighborRequest>,
    ) -> Result<Response<proto::EnableNeighborResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }

    async fn disable_neighbor(
        &self,
        _: Request<proto::DisableNeighborRequest>,
    ) -> Result<Response<proto::DisableNeighborResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }

    async fn soft_reset_in(
        &self,
        _: Request<proto::SoftResetInRequest>,
    ) -> Result<Response<proto::SoftResetInResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }

    async fn refresh_outbound(
        &self,
        _: Request<proto::RefreshOutboundRequest>,
    ) -> Result<Response<proto::RefreshOutboundResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }

    async fn replay_outbound(
        &self,
        _: Request<proto::ReplayOutboundRequest>,
    ) -> Result<Response<proto::ReplayOutboundResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }

    async fn reset_neighbor(
        &self,
        _: Request<proto::ResetNeighborRequest>,
    ) -> Result<Response<proto::ResetNeighborResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }

    async fn list_dynamic_neighbors(
        &self,
        _: Request<proto::ListDynamicNeighborsRequest>,
    ) -> Result<Response<proto::ListDynamicNeighborsResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }

    async fn add_dynamic_neighbor(
        &self,
        _: Request<proto::AddDynamicNeighborRequest>,
    ) -> Result<Response<proto::AddDynamicNeighborResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }

    async fn delete_dynamic_neighbor(
        &self,
        _: Request<proto::DeleteDynamicNeighborRequest>,
    ) -> Result<Response<proto::DeleteDynamicNeighborResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }

    async fn set_graceful_shutdown(
        &self,
        _: Request<proto::SetGracefulShutdownRequest>,
    ) -> Result<Response<proto::SetGracefulShutdownResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }
}

#[tokio::test]
async fn list_peers_retrying_after_a_daemon_restart_is_not_bad_input() {
    let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mcp = serve(Server::builder().add_service(
        proto::neighbor_service_server::NeighborServiceServer::new(ExpiringPage {
            calls: std::sync::Arc::clone(&calls),
        }),
    ))
    .await;
    let error = mcp
        .list_peers(Parameters(NoParams {}))
        .await
        .err()
        .expect("the second page fails");
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2);
    let data = error.data.unwrap();
    assert_eq!(data["grpc_code"], "invalid_argument");
    assert_eq!(data["category"], "transient");
    assert_eq!(data["retryable"], true);
    assert!(
        error.message.contains("repeat the call"),
        "{}",
        error.message
    );
}

#[tokio::test]
async fn a_gate_fault_is_final_and_a_lost_connection_is_not() {
    let gate = DaemonNotReady::ShuttingDown;
    let mcp = serve(Server::builder().add_service(
        proto::control_service_server::ControlServiceServer::new(FixedHealth(Err(gate.status()))),
    ))
    .await;
    let error = mcp.get_health(Parameters(NoParams {})).await.err().unwrap();
    let data = error.data.unwrap();
    assert_eq!(data["retryable"], false);
    assert_eq!(data["reason"], gate.reason());

    // The daemon goes away before and after it starts its answer.
    for headers in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint =
            parse_daemon_endpoint(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            tokio::select! {
                () = stall_response(stream, headers, reached_tx) => {}
                _ = reached_rx => {}
            }
        });
        let mut mcp = adapter(TlsOptions::default().channel(&endpoint).unwrap());
        mcp.read_timeout = Duration::from_secs(30);
        let error = mcp.get_health(Parameters(NoParams {})).await.err().unwrap();
        server.await.unwrap();
        assert!(
            error.message.contains("no complete answer"),
            "headers {headers}: {error:?}"
        );
        assert_eq!(error.data.unwrap()["retryable"], true);
    }
}

/// The daemon's own policy service, with `answer` in place of its peer manager.
async fn policy_backend(
    mut answer: impl FnMut(rustbgpd_api::peer_types::PeerManagerCommand) + Send + 'static,
) -> RustbgpdMcp {
    let (peer_tx, mut peer_rx) = tokio::sync::mpsc::channel(8);
    tokio::spawn(async move {
        while let Some(command) = peer_rx.recv().await {
            answer(command);
        }
    });
    let service = rustbgpd_api::PolicyService::with_runtime_config_coordinator(
        rustbgpd_api::authz::AuthTier::SensitiveRead,
        peer_tx,
        None,
        None,
        rustbgpd_api::server::RuntimeConfigCoordinator::new(),
    );
    serve(
        Server::builder().add_service(proto::policy_service_server::PolicyServiceServer::new(
            service,
        )),
    )
    .await
}

#[tokio::test]
async fn explain_import_infers_the_family_and_names_the_way_out_of_too_many_paths() {
    use rustbgpd_api::peer_types::PeerManagerCommand;
    use rustbgpd_transport::{AllPathMatchLimitExceeded, SessionQueryOutcome};

    let mcp = policy_backend(|command| {
        let PeerManagerCommand::ExplainImportPolicy { path_id, reply, .. } = command else {
            panic!("unexpected peer-manager command");
        };
        let outcome = if path_id.is_none() {
            SessionQueryOutcome::Reply(Err(AllPathMatchLimitExceeded))
        } else {
            SessionQueryOutcome::SessionGone
        };
        let _ = reply.send(Some(outcome));
    })
    .await;
    let params = |prefix: &str, path_id| {
        Parameters(ExplainImportParams {
            peer_address: "192.0.2.1".into(),
            prefix: prefix.into(),
            prefix_length: 24,
            family: Family::Unspecified,
            path_id,
        })
    };
    for (prefix, family) in [
        ("172.16.0.0", "ipv4_unicast"),
        ("2001:d00::", "ipv6_unicast"),
    ] {
        let result = mcp.explain_import(params(prefix, Some(1))).await.unwrap().0;
        assert_eq!(result.family, family);
    }

    let error = mcp
        .explain_import(params("172.16.0.0", None))
        .await
        .err()
        .unwrap();
    assert_eq!(error.code, rmcp::model::ErrorCode::INVALID_PARAMS);
    assert!(error.message.contains("`path_id`"), "{error:?}");
    let data = error.data.unwrap();
    assert_eq!(data["retryable"], false);
    assert_eq!(data["grpc_code"], "resource_exhausted");
}

#[tokio::test]
async fn list_rejected_reads_one_page_of_the_size_it_returns() {
    use rustbgpd_api::peer_types::PeerManagerCommand;
    use rustbgpd_transport::{
        ImportDecisionKey, RejectedRouteEntry, RejectedRoutesReply, SessionQueryOutcome,
    };
    use rustbgpd_wire::{Afi, Ipv4Prefix, Prefix, Safi};
    use std::net::Ipv4Addr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let reads = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&reads);
    let mcp = policy_backend(move |command| {
        let PeerManagerCommand::ListRejectedRoutes {
            page_size, reply, ..
        } = command
        else {
            panic!("unexpected peer-manager command");
        };
        seen.fetch_add(1, Ordering::SeqCst);
        let entries = (0..u32::try_from(page_size.unwrap()).unwrap())
            .map(|index| {
                let address = Ipv4Addr::from(0x0a00_0000 + index);
                (
                    ImportDecisionKey {
                        afi: Afi::Ipv4,
                        safi: Safi::Unicast,
                        prefix: Prefix::V4(Ipv4Prefix::new(address, 32)),
                        path_id: 0,
                    },
                    RejectedRouteEntry {
                        reason: rustbgpd_telemetry::reason_labels::ImportRejectReason::AsPathLoop,
                        detail: None,
                        next_hop: None,
                        as_path: String::new(),
                        communities: Vec::new(),
                        communities_dropped: 0,
                        large_communities: Vec::new(),
                        large_communities_dropped: 0,
                        rpki: None,
                        aspa: None,
                        aspa_invalid_hop: None,
                        rejected_at: std::time::SystemTime::UNIX_EPOCH,
                    },
                )
            })
            .collect();
        let _ = reply.send(Some(SessionQueryOutcome::Reply(RejectedRoutesReply {
            store_instance: 1,
            enabled: true,
            capacity: 105_000,
            evictions_since_reset: 0,
            entries,
            has_more: true,
            total_count: 100_000,
        })));
    })
    .await;
    // 1000 is the most that the daemon puts in one page.
    for (call, (limit, expected)) in [(Some(5), 5), (Some(0), 100), (Some(u32::MAX), 1_000)]
        .into_iter()
        .enumerate()
    {
        let result = mcp
            .list_rejected(Parameters(ListRejectedParams {
                peer_address: "192.0.2.1".into(),
                limit,
            }))
            .await
            .unwrap()
            .0;
        assert_eq!(reads.load(Ordering::SeqCst), call + 1, "one read per call");
        assert_eq!(result.applied_limit, expected);
        assert_eq!(result.routes.len(), expected as usize);
        assert_eq!(result.total_retained, 100_000);
        assert_eq!(result.truncated_by_limit, 100_000 - u64::from(expected));
    }
}

const FOUR_MEBIBYTES: usize = 4 * 1024 * 1024;

// Exercise the real decoder without implementing every RPC on two services.
// The request is empty from the fixture's perspective: prost skips its fields.
#[derive(Clone)]
struct WideReply<T>(Arc<T>);

impl tonic::server::NamedService for WideReply<proto::ListRouteEventsResponse> {
    const NAME: &'static str = "rustbgpd.v1.RibService";
}

impl tonic::server::NamedService for WideReply<proto::ExplainEvpnRouteResponse> {
    const NAME: &'static str = "rustbgpd.v1.RibService";
}

impl<T: Clone> tonic::server::UnaryService<()> for WideReply<T>
where
    T: Send + 'static,
{
    type Response = T;
    type Future = std::future::Ready<Result<Response<T>, Status>>;

    fn call(&mut self, _: Request<()>) -> Self::Future {
        std::future::ready(Ok(Response::new((*self.0).clone())))
    }
}

impl<T: prost::Message + Clone + Send + Sync + 'static>
    tower::Service<tonic::codegen::http::Request<tonic::body::Body>> for WideReply<T>
{
    type Response = tonic::codegen::http::Response<tonic::body::Body>;
    type Error = std::convert::Infallible;
    type Future = tonic::codegen::BoxFuture<Self::Response, Self::Error>;

    fn poll_ready(
        &mut self,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: tonic::codegen::http::Request<tonic::body::Body>) -> Self::Future {
        let reply = self.clone();
        Box::pin(async move {
            let mut grpc = tonic::server::Grpc::new(tonic_prost::ProstCodec::<T, ()>::default());
            Ok(grpc.unary(reply, request).await)
        })
    }
}

async fn wide_reply<T: prost::Message + Clone + Send + Sync + 'static>(response: T) -> RustbgpdMcp
where
    WideReply<T>: tonic::server::NamedService,
{
    assert!(response.encoded_len() > FOUR_MEBIBYTES);
    serve(Server::builder().add_service(WideReply(Arc::new(response)))).await
}

#[tokio::test]
async fn oversized_policy_request_names_the_inputs_not_reply_filters() {
    let mcp = policy_backend(|_| panic!("oversized request reached the peer manager")).await;
    for source in [true, false] {
        let mut params: TestPolicyParams = serde_json::from_value(serde_json::json!({
            "rpol_source": "policy edge", "policy": "edge", "direction": "import", "limit": 1,
        }))
        .unwrap();
        let large = "x".repeat(FOUR_MEBIBYTES);
        if source {
            params.rpol_source = large;
        } else {
            params.datasets.push(PolicyDatasetInput {
                name: "routes".into(),
                entries: large,
            });
        }
        let error = mcp
            .test_policy(Parameters(params))
            .await
            .err()
            .expect("a request above 4 MiB is refused");
        assert_eq!(
            error.code,
            rmcp::model::ErrorCode::INVALID_PARAMS,
            "{error:?}"
        );
        for term in ["request", "4 MiB", "rpol_source", "datasets"] {
            assert!(error.message.contains(term), "{}", error.message);
        }
        assert!(!error.message.contains("reply"), "{}", error.message);
    }
}

#[tokio::test]
async fn oversized_evpn_reply_names_optional_lookups_to_omit() {
    let mcp = wide_reply(proto::ExplainEvpnRouteResponse {
        received_from: "x".repeat(FOUR_MEBIBYTES),
        ..Default::default()
    })
    .await;
    let error = mcp
        .explain_evpn_route(Parameters(ExplainEvpnRouteParams {
            rd: "65000:1".into(),
            key: EvpnKey::Imet {
                ethernet_tag: 0,
                originator_ip: "192.0.2.1".into(),
            },
            received_from: Some("192.0.2.1".into()),
            advertised_to: Some("192.0.2.2".into()),
        }))
        .await
        .err()
        .expect("a reply above 4 MiB is refused");
    for term in ["omit", "advertised_to", "received_from"] {
        assert!(error.message.contains(term), "{}", error.message);
    }
}

#[tokio::test]
async fn list_route_events_explains_the_reply_limit_and_narrowing_arguments() {
    let mcp = wide_reply(proto::ListRouteEventsResponse {
        events: vec![proto::RouteEvent {
            peer_address: "192.0.2.1".into(),
            reason: "r".repeat(FOUR_MEBIBYTES),
            ..Default::default()
        }],
    })
    .await;

    let error = mcp
        .list_route_events(Parameters(RouteEventsParams {
            neighbor_address: "192.0.2.1".into(),
            family: Family::Unspecified,
            prefix: String::new(),
            prefix_length: None,
            limit: 10,
        }))
        .await
        .err()
        .expect("a reply above 4 MiB is refused");
    assert_eq!(error.code, rmcp::model::ErrorCode::INTERNAL_ERROR);
    assert!(error.message.contains("4 MiB"), "{}", error.message);
    for argument in ["neighbor_address", "prefix", "limit"] {
        assert!(error.message.contains(argument), "{}", error.message);
    }
}
