use std::collections::BTreeMap;
use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, SanType,
};
use rustbgpd_telemetry::BgpMetrics;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio_rustls::rustls::server::WebPkiClientVerifier;
use tokio_rustls::rustls::{ClientConfig, RootCertStore, ServerConfig};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tonic::Status;
use tonic::body::Body;
use tonic::codegen::http::{self, Request, Response};
use tonic::transport::server::{Connected, TcpConnectInfo, TlsConnectInfo};
use tower::{Layer, Service};

use super::*;
use crate::audit::{GrpcAuditHandle, GrpcRequestSummary};
use crate::authz::{AuthTier, LOCAL_OPERATOR_PRINCIPAL, PrincipalRole, ResolvedPrincipal};
use crate::connect_info::{RustbgpdTcpConnectInfo, RustbgpdTcpStream};
use crate::test_support::metrics_text as gather_text;

mod rpc_metrics;

#[derive(Clone)]
struct EchoService;

impl Service<Request<Body>> for EchoService {
    type Response = Response<Body>;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _req: Request<Body>) -> Self::Future {
        Box::pin(async { Ok(Response::new(Body::empty())) })
    }
}

#[derive(Clone)]
struct InvalidArgumentService;

impl Service<Request<Body>> for InvalidArgumentService {
    type Response = Response<Body>;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _req: Request<Body>) -> Self::Future {
        Box::pin(async { Ok(Status::invalid_argument("bad request").into_http::<Body>()) })
    }
}

#[derive(Clone)]
struct UnimplementedService;

impl Service<Request<Body>> for UnimplementedService {
    type Response = Response<Body>;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _req: Request<Body>) -> Self::Future {
        Box::pin(async { Ok(Status::unimplemented("").into_http::<Body>()) })
    }
}

#[derive(Clone)]
struct SummaryService;

impl Service<Request<Body>> for SummaryService {
    type Response = Response<Body>;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: Request<Body>) -> Self::Future {
        let handle = req
            .extensions()
            .get::<GrpcAuditHandle>()
            .expect("auth layer should attach audit handle")
            .clone();
        Box::pin(async move {
            handle.set_summary(GrpcRequestSummary::new("candidate_toml=<redacted>"));
            Ok(Response::new(Body::empty()))
        })
    }
}

/// Errors without a reason pass only this layer. It must shorten them in the
/// headers and in the trailers that end a stream, and touch nothing else.
#[tokio::test]
async fn a_long_error_is_cut_in_headers_and_trailers() {
    use hyper::body::{Body as HttpBody, Frame};

    struct Trailers(Option<http::HeaderMap>);
    impl HttpBody for Trailers {
        type Data = bytes::Bytes;
        type Error = Status;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            Poll::Ready(self.0.take().map(|trailers| Ok(Frame::trailers(trailers))))
        }
    }

    for text in [
        "short".to_string(),
        "\u{20ac}".repeat(512),
        format!("policy {} is unknown", "\u{20ac}".repeat(9_000)),
    ] {
        let mut metadata = tonic::metadata::MetadataMap::new();
        metadata.insert("kept", "yes".parse().unwrap());
        let status = Status::with_details_and_metadata(
            tonic::Code::NotFound,
            text.clone(),
            bytes::Bytes::from_static(b"opaque\xff"),
            metadata,
        );
        for in_trailers in [false, true] {
            let status = status.clone();
            let inner = tower::service_fn(move |_: Request<Body>| {
                let mut headers = status.clone().into_http::<Body>().into_parts().0.headers;
                let mut response = Response::new(Body::empty());
                if in_trailers {
                    *response.body_mut() = Body::new(Trailers(Some(headers)));
                } else {
                    std::mem::swap(response.headers_mut(), &mut headers);
                }
                std::future::ready(Ok::<_, Infallible>(response))
            });
            let context = tier_test_context(
                "tcp",
                AuthTier::OperatorOnly,
                GrpcAuthnKind::None,
                "test",
                PrincipalRole::Operator,
            );
            let mut service = GrpcAuthzLayer::new(context, BgpMetrics::new()).layer(inner);
            let request = Request::builder()
                .uri("/rustbgpd.v1.EventService/WatchEvents")
                .body(Body::empty())
                .unwrap();
            let (head, mut body) = service.call(request).await.unwrap().into_parts();
            let headers = if in_trailers {
                std::future::poll_fn(|cx| Pin::new(&mut body).poll_frame(cx))
                    .await
                    .unwrap()
                    .unwrap()
                    .into_trailers()
                    .unwrap()
            } else {
                head.headers
            };
            let received = Status::from_header_map(&headers).unwrap();
            assert_eq!(received.code(), tonic::Code::NotFound);
            assert_eq!(received.message(), cut_error_message(text.clone()));
            assert!(received.message().len() <= 1_536);
            assert_eq!(received.details(), b"opaque\xff");
            assert_eq!(received.metadata().get("kept").unwrap(), "yes");
        }
    }
}

#[derive(Clone)]
struct RoleCaptureService(Arc<Mutex<Option<PrincipalRole>>>);

impl Service<Request<Body>> for RoleCaptureService {
    type Response = Response<Body>;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: Request<Body>) -> Self::Future {
        *self.0.lock().unwrap() = req.extensions().get::<PrincipalRole>().copied();
        Box::pin(async { Ok(Response::new(Body::empty())) })
    }
}

#[derive(Clone)]
struct PrincipalCaptureService(Arc<Mutex<Option<String>>>);

impl Service<Request<Body>> for PrincipalCaptureService {
    type Response = Response<Body>;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: Request<Body>) -> Self::Future {
        *self.0.lock().unwrap() = req
            .extensions()
            .get::<ResolvedPrincipal>()
            .map(|principal| principal.as_str().to_string());
        Box::pin(async { Ok(Response::new(Body::empty())) })
    }
}

fn roles(entries: &[(&str, PrincipalRole)]) -> Arc<BTreeMap<String, PrincipalRole>> {
    Arc::new(
        entries
            .iter()
            .map(|(principal, role)| ((*principal).to_string(), *role))
            .collect(),
    )
}

fn tier_test_context(
    listener: &str,
    max_tier: AuthTier,
    authn: GrpcAuthnKind,
    principal: &str,
    role: PrincipalRole,
) -> GrpcAuthAuditContext {
    GrpcAuthAuditContext::new(listener, max_tier, authn, principal)
        .with_roles(roles(&[(principal, role)]))
}

fn private_key(key: &KeyPair) -> PrivateKeyDer<'static> {
    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()))
}

fn test_ca() -> (Certificate, Issuer<'static, KeyPair>) {
    let mut params = CertificateParams::new(Vec::new()).expect("empty SAN list is valid for CA");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(DnType::CommonName, "rustbgpd test CA");
    params.key_usages.push(KeyUsagePurpose::DigitalSignature);
    params.key_usages.push(KeyUsagePurpose::KeyCertSign);
    params.key_usages.push(KeyUsagePurpose::CrlSign);

    let key = KeyPair::generate().unwrap();
    let cert = params.self_signed(&key).unwrap();
    (cert, Issuer::new(params, key))
}

fn signed_leaf(
    issuer: &Issuer<'static, KeyPair>,
    common_name: &str,
    sans: Vec<SanType>,
    eku: ExtendedKeyUsagePurpose,
) -> (Certificate, KeyPair) {
    let mut params = CertificateParams::new(Vec::new()).expect("empty SAN list is valid");
    params.subject_alt_names = sans;
    params
        .distinguished_name
        .push(DnType::CommonName, common_name);
    params.key_usages.push(KeyUsagePurpose::DigitalSignature);
    params.extended_key_usages.push(eku);

    let key = KeyPair::generate().unwrap();
    let cert = params.signed_by(&key, issuer).unwrap();
    (cert, key)
}

async fn tonic_tls_connect_info_with_client_cert(
    ca_cert: &Certificate,
    issuer: &Issuer<'static, KeyPair>,
    client_cert: Certificate,
    client_key: KeyPair,
) -> TlsConnectInfo<TcpConnectInfo> {
    let provider = Arc::new(tokio_rustls::rustls::crypto::aws_lc_rs::default_provider());
    let (server_cert, server_key) = signed_leaf(
        issuer,
        "localhost",
        vec![SanType::DnsName("localhost".try_into().unwrap())],
        ExtendedKeyUsagePurpose::ServerAuth,
    );

    let mut server_roots = RootCertStore::empty();
    server_roots.add(ca_cert.der().clone()).unwrap();
    let client_verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(server_roots), provider.clone())
            .build()
            .unwrap();
    let server_config = ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(vec![server_cert.der().clone()], private_key(&server_key))
        .unwrap();

    let mut client_roots = RootCertStore::empty();
    client_roots.add(ca_cert.der().clone()).unwrap();
    let client_config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(client_roots)
        .with_client_auth_cert(vec![client_cert.der().clone()], private_key(&client_key))
        .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        TlsAcceptor::from(Arc::new(server_config))
            .accept(stream)
            .await
            .unwrap()
    });

    let client_stream = TcpStream::connect(addr).await.unwrap();
    let connector = TlsConnector::from(Arc::new(client_config));
    let server_name = "localhost".to_string().try_into().unwrap();
    let client = connector.connect(server_name, client_stream).await.unwrap();
    let server = server.await.unwrap();
    let info = server.connect_info();
    drop(client);
    info
}

async fn rustbgpd_tls_connect_info_with_client_cert(
    ca_cert: &Certificate,
    issuer: &Issuer<'static, KeyPair>,
    client_cert: Certificate,
    client_key: KeyPair,
) -> TlsConnectInfo<RustbgpdTcpConnectInfo> {
    let provider = Arc::new(tokio_rustls::rustls::crypto::aws_lc_rs::default_provider());
    let (server_cert, server_key) = signed_leaf(
        issuer,
        "localhost",
        vec![SanType::DnsName("localhost".try_into().unwrap())],
        ExtendedKeyUsagePurpose::ServerAuth,
    );

    let mut server_roots = RootCertStore::empty();
    server_roots.add(ca_cert.der().clone()).unwrap();
    let client_verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(server_roots), provider.clone())
            .build()
            .unwrap();
    let server_config = ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(vec![server_cert.der().clone()], private_key(&server_key))
        .unwrap();

    let mut client_roots = RootCertStore::empty();
    client_roots.add(ca_cert.der().clone()).unwrap();
    let client_config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(client_roots)
        .with_client_auth_cert(vec![client_cert.der().clone()], private_key(&client_key))
        .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        TlsAcceptor::from(Arc::new(server_config))
            .accept(RustbgpdTcpStream::new(stream))
            .await
            .unwrap()
    });

    let client_stream = TcpStream::connect(addr).await.unwrap();
    let connector = TlsConnector::from(Arc::new(client_config));
    let server_name = "localhost".to_string().try_into().unwrap();
    let client = connector.connect(server_name, client_stream).await.unwrap();
    let server = server.await.unwrap();
    let info = server.connect_info();
    drop(client);
    info
}

#[test]
fn audit_decision_uses_static_method_tier() {
    let decision = audit_decision_for_path("/rustbgpd.v1.ControlService/Shutdown");
    assert_eq!(decision.tier, AuthTier::OperatorOnly);
    assert!(decision.known_method);
}

#[test]
fn audit_decision_treats_unknown_as_operator_only() {
    let decision = audit_decision_for_path("/rustbgpd.v1.Unknown/Nope");
    assert_eq!(decision.tier, AuthTier::OperatorOnly);
    assert!(!decision.known_method);
}

async fn retired_call(context: GrpcAuthAuditContext, bearer: Option<&str>) -> tonic::Code {
    let layer = GrpcAuthzLayer::new(context, BgpMetrics::new());
    let mut service = layer.layer(UnimplementedService);
    let mut request = Request::builder().uri("/rustbgpd.v1.RibService/ListVpnRoutes");
    if let Some(token) = bearer {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    let response = service
        .call(request.body(Body::empty()).unwrap())
        .await
        .unwrap();
    tonic::Status::from_header_map(response.headers())
        .unwrap()
        .code()
}

/// Mutation proof: without the retired-path case in
/// `audit_lookup_for_path`, the observer and the capped listener get
/// `PermissionDenied` here.
#[tokio::test]
async fn retired_paths_reach_unimplemented_for_any_authenticated_caller() {
    let observer = tier_test_context(
        "tcp://127.0.0.1:50051",
        AuthTier::OperatorOnly,
        GrpcAuthnKind::BearerToken,
        "observer.example",
        PrincipalRole::Observer,
    )
    .with_bearer_token(Some("secret"));
    assert_eq!(
        retired_call(observer.clone(), Some("secret")).await,
        tonic::Code::Unimplemented
    );
    let read_only_listener = tier_test_context(
        "tcp://127.0.0.1:50052",
        AuthTier::Read,
        GrpcAuthnKind::BearerToken,
        "operator.example",
        PrincipalRole::Operator,
    )
    .with_bearer_token(Some("secret"));
    assert_eq!(
        retired_call(read_only_listener, Some("secret")).await,
        tonic::Code::Unimplemented
    );
    assert_eq!(
        retired_call(observer, None).await,
        tonic::Code::Unauthenticated
    );

    let retired = audit_decision_for_path("/rustbgpd.v1.RibService/ListEvpnRoutes");
    assert_eq!(retired.tier, AuthTier::Read);
    assert!(!retired.known_method);
    let unknown = audit_decision_for_path("/rustbgpd.v1.RibService/ListVpnRoutesV2");
    assert_eq!(unknown.tier, AuthTier::OperatorOnly);
}

#[tokio::test]
async fn resolved_principal_extension_rides_only_mutating_calls() {
    let context = tier_test_context(
        "tcp://127.0.0.1:50051",
        AuthTier::OperatorOnly,
        GrpcAuthnKind::BearerToken,
        "ops.example",
        PrincipalRole::Operator,
    );
    for (path, expected) in [
        (
            "/rustbgpd.v1.ConfigService/ApplyConfigTransaction",
            Some("ops.example"),
        ),
        (
            "/rustbgpd.v1.ConfigService/StreamApplyConfigTransaction",
            Some("ops.example"),
        ),
        (
            "/rustbgpd.v1.ConfigService/AbortConfigTransaction",
            Some("ops.example"),
        ),
        (
            "/rustbgpd.v1.ConfigService/RollbackConfigTransaction",
            Some("ops.example"),
        ),
        ("/gnmi.gNMI/Set", Some("ops.example")),
        (
            "/rustbgpd.v1.NeighborService/AddNeighbor",
            Some("ops.example"),
        ),
        ("/rustbgpd.v1.NeighborService/ListNeighbors", None),
        ("/gnmi.gNMI/Get", None),
    ] {
        let captured = Arc::new(Mutex::new(None));
        let mut service = GrpcAuthzLayer::new(context.clone(), BgpMetrics::new())
            .layer(PrincipalCaptureService(Arc::clone(&captured)));
        let response = service
            .call(Request::builder().uri(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), http::StatusCode::OK, "{path}");
        assert_eq!(captured.lock().unwrap().as_deref(), expected, "{path}");
    }
}

#[tokio::test]
async fn audit_layer_records_metric_and_forwards_request() {
    let metrics = BgpMetrics::new();
    let context = tier_test_context(
        "tcp://127.0.0.1:50051",
        AuthTier::OperatorOnly,
        GrpcAuthnKind::BearerToken,
        "bearer-token",
        PrincipalRole::Operator,
    );
    let layer = GrpcAuthzLayer::new(context, metrics.clone());
    let mut service = layer.layer(EchoService);
    let request = Request::builder()
        .uri("/rustbgpd.v1.ControlService/GetHealth")
        .body(Body::empty())
        .unwrap();

    let response = service.call(request).await.unwrap();
    assert_eq!(response.status(), http::StatusCode::OK);

    let text = gather_text(&metrics);
    let mut decisions = text
        .lines()
        .filter(|line| line.starts_with("bgp_grpc_authz_decisions_total{"));
    assert!(decisions.next().unwrap().ends_with(" 1"));
    assert_eq!(decisions.next(), None);
    assert!(text.contains("tier=\"sensitive_read\""));
    assert!(text.contains("result=\"handler_ok\""));
    assert!(text.contains("authn=\"bearer_token\""));
    assert!(text.contains("listener_max_tier=\"operator_only\""));
}

#[tokio::test]
async fn audit_layer_records_handler_error_status() {
    let metrics = BgpMetrics::new();
    let context = tier_test_context(
        "tcp://127.0.0.1:50051",
        AuthTier::OperatorOnly,
        GrpcAuthnKind::BearerToken,
        "bearer-token",
        PrincipalRole::Operator,
    );
    let layer = GrpcAuthzLayer::new(context, metrics.clone());
    let mut service = layer.layer(InvalidArgumentService);
    let request = Request::builder()
        .uri("/rustbgpd.v1.ConfigService/DiffRuntimeConfig")
        .body(Body::empty())
        .unwrap();

    let response = service.call(request).await.unwrap();
    let status = tonic::Status::from_header_map(response.headers()).unwrap();
    assert_eq!(status.code(), tonic::Code::InvalidArgument);

    let text = gather_text(&metrics);
    assert!(text.contains("tier=\"operator_only\""));
    assert!(text.contains("result=\"handler_invalid_argument\""));
}

#[tokio::test]
async fn audit_layer_attaches_request_summary_handle() {
    let metrics = BgpMetrics::new();
    let context = tier_test_context(
        "tcp://127.0.0.1:50051",
        AuthTier::OperatorOnly,
        GrpcAuthnKind::BearerToken,
        "bearer-token",
        PrincipalRole::Operator,
    );
    let layer = GrpcAuthzLayer::new(context, metrics.clone());
    let mut service = layer.layer(SummaryService);
    let request = Request::builder()
        .uri("/rustbgpd.v1.ConfigService/DiffRuntimeConfig")
        .body(Body::empty())
        .unwrap();

    let response = service.call(request).await.unwrap();
    assert_eq!(response.status(), http::StatusCode::OK);

    let text = gather_text(&metrics);
    assert!(text.contains("result=\"handler_ok\""));
}

#[tokio::test]
async fn audit_layer_denies_method_above_listener_cap() {
    let metrics = BgpMetrics::new();
    let context = tier_test_context(
        "tcp://127.0.0.1:50051",
        AuthTier::SensitiveRead,
        GrpcAuthnKind::BearerToken,
        "bearer-token",
        PrincipalRole::Operator,
    );
    let layer = GrpcAuthzLayer::new(context, metrics.clone());
    let mut service = layer.layer(EchoService);
    let request = Request::builder()
        .uri("/rustbgpd.v1.NeighborService/AddNeighbor")
        .body(Body::empty())
        .unwrap();

    let response = service.call(request).await.unwrap();
    let status = tonic::Status::from_header_map(response.headers()).unwrap();
    assert_eq!(status.code(), tonic::Code::PermissionDenied);

    let text = gather_text(&metrics);
    assert!(text.contains("tier=\"mutating\""));
    assert!(text.contains("result=\"listener_tier_denied\""));
}

/// A read-only listener (`max_tier = "sensitive_read"`) denies every
/// inventoried `mutating` and `operator_only` method, even for an operator
/// principal, and still forwards every read.
#[tokio::test]
async fn sensitive_read_listener_denies_every_mutating_and_operator_only_method() {
    let metrics = BgpMetrics::new();
    let context = tier_test_context(
        "tcp://127.0.0.1:50051",
        AuthTier::SensitiveRead,
        GrpcAuthnKind::BearerToken,
        "bearer-token",
        PrincipalRole::Operator,
    );
    let mut service = GrpcAuthzLayer::new(context, metrics.clone()).layer(EchoService);
    let mut denied = 0;
    for method in crate::authz::METHODS {
        let request = Request::builder()
            .uri(method.path)
            .body(Body::empty())
            .unwrap();
        let response = service.call(request).await.unwrap();
        let status = tonic::Status::from_header_map(response.headers());
        if method.tier >= AuthTier::Mutating {
            assert_eq!(
                status.map(|status| status.code()),
                Some(tonic::Code::PermissionDenied),
                "{} ({}) must be denied at sensitive_read",
                method.path,
                method.tier.as_str()
            );
            denied += 1;
        } else {
            assert!(status.is_none(), "{} must be forwarded", method.path);
        }
    }
    assert_eq!(
        denied,
        crate::authz::method_count_by_tier(AuthTier::Mutating)
            + crate::authz::method_count_by_tier(AuthTier::OperatorOnly)
    );
    assert!(denied > 0);
    let text = gather_text(&metrics);
    let listener_denied: u64 = text
        .lines()
        .filter(|line| {
            line.starts_with("bgp_grpc_authz_decisions_total{")
                && line.contains("result=\"listener_tier_denied\"")
        })
        .inspect(|line| {
            assert!(
                line.contains("listener_max_tier=\"sensitive_read\""),
                "{line}"
            );
        })
        .map(|line| line.rsplit(' ').next().unwrap().parse::<u64>().unwrap())
        .sum();
    assert_eq!(listener_denied, u64::try_from(denied).unwrap());
}

/// Until the configured neighbors are registered, every change to the saved
/// configuration or to a neighbor is refused. The list of calls that stay open
/// is written out, so a new mutating method has to be placed on one side.
#[tokio::test]
async fn changes_wait_for_the_configured_neighbors() {
    const OPEN: [&str; 23] = [
        "/rustbgpd.v1.ConfigService/DiffRuntimeConfig",
        "/rustbgpd.v1.ConfigService/PlanConfigTransaction",
        "/rustbgpd.v1.ConfigService/StreamPlanConfigTransaction",
        "/rustbgpd.v1.ControlService/PrepareRestart",
        "/rustbgpd.v1.ControlService/Shutdown",
        "/rustbgpd.v1.ControlService/TriggerMrtDump",
        "/rustbgpd.v1.EvpnService/ApplyEvpnRuntime",
        "/rustbgpd.v1.EvpnService/ClearDuplicateMacQuarantine",
        "/rustbgpd.v1.EvpnService/SetEthernetSegmentDrain",
        "/rustbgpd.v1.InjectionService/AddEvpnRoute",
        "/rustbgpd.v1.InjectionService/AddFlowSpec",
        "/rustbgpd.v1.InjectionService/AddGuardedFlowSpec",
        "/rustbgpd.v1.InjectionService/AddLeasedFlowSpec",
        "/rustbgpd.v1.InjectionService/AddLeasedPath",
        "/rustbgpd.v1.InjectionService/AddPath",
        "/rustbgpd.v1.InjectionService/DeleteEvpnRoute",
        "/rustbgpd.v1.InjectionService/DeleteFlowSpec",
        "/rustbgpd.v1.InjectionService/DeleteGuardedFlowSpec",
        "/rustbgpd.v1.InjectionService/DeletePath",
        "/rustbgpd.v1.InjectionService/IssueMutationWindow",
        "/rustbgpd.v1.InjectionService/MarkReplayComplete",
        "/rustbgpd.v1.InjectionService/RenewGuardedLease",
        "/rustbgpd.v1.InjectionService/RenewLease",
    ];

    let context = tier_test_context(
        "tcp://127.0.0.1:50051",
        AuthTier::OperatorOnly,
        GrpcAuthnKind::BearerToken,
        "bearer-token",
        PrincipalRole::Operator,
    );
    let gate = crate::health_probe::DaemonGate::new();
    gate.arm_initial_roster();
    let mut service = GrpcAuthzLayer::new(context, BgpMetrics::new())
        .with_startup_gate(gate.clone())
        .layer(EchoService);
    let mut call = async |path: &str| {
        let request = Request::builder().uri(path).body(Body::empty()).unwrap();
        let response = service.call(request).await.unwrap();
        tonic::Status::from_header_map(response.headers()).map(|status| status.code())
    };

    let mut open = Vec::new();
    for method in crate::authz::METHODS {
        match call(method.path).await {
            None if method.tier >= AuthTier::Mutating => open.push(method.path),
            None => {}
            Some(code) => {
                assert_eq!(code, tonic::Code::Unavailable, "{}", method.path);
                assert!(method.tier >= AuthTier::Mutating, "{}", method.path);
            }
        }
    }
    open.sort_unstable();
    assert_eq!(open, OPEN);

    gate.complete_initial_roster();
    for method in crate::authz::METHODS {
        assert_eq!(call(method.path).await, None, "{}", method.path);
    }
}

#[tokio::test]
async fn audit_layer_denies_unknown_path_below_operator_cap() {
    let metrics = BgpMetrics::new();
    let context = tier_test_context(
        "tcp://127.0.0.1:50051",
        AuthTier::Mutating,
        GrpcAuthnKind::BearerToken,
        "bearer-token",
        PrincipalRole::Operator,
    );
    let layer = GrpcAuthzLayer::new(context, metrics);
    let mut service = layer.layer(EchoService);
    let request = Request::builder()
        .uri("/rustbgpd.v1.Unknown/Nope")
        .body(Body::empty())
        .unwrap();

    let response = service.call(request).await.unwrap();
    let status = tonic::Status::from_header_map(response.headers()).unwrap();
    assert_eq!(status.code(), tonic::Code::PermissionDenied);
}

#[tokio::test]
async fn audit_layer_authenticates_bearer_token_before_listener_cap() {
    let metrics = BgpMetrics::new();
    let context = tier_test_context(
        "tcp://127.0.0.1:50051",
        AuthTier::SensitiveRead,
        GrpcAuthnKind::BearerToken,
        "bearer-token",
        PrincipalRole::Operator,
    )
    .with_bearer_token(Some("secret"));
    let layer = GrpcAuthzLayer::new(context, metrics.clone());
    let mut service = layer.layer(EchoService);
    let request = Request::builder()
        .uri("/rustbgpd.v1.NeighborService/AddNeighbor")
        .body(Body::empty())
        .unwrap();

    let response = service.call(request).await.unwrap();
    let status = tonic::Status::from_header_map(response.headers()).unwrap();
    assert_eq!(status.code(), tonic::Code::Unauthenticated);

    let text = gather_text(&metrics);
    assert!(text.contains("result=\"authn_failed\""));
    assert!(!text.contains("listener_tier_denied"));
}

#[tokio::test]
async fn audit_layer_denies_over_cap_request_after_valid_bearer_token() {
    let metrics = BgpMetrics::new();
    let context = tier_test_context(
        "tcp://127.0.0.1:50051",
        AuthTier::SensitiveRead,
        GrpcAuthnKind::BearerToken,
        "bearer-token",
        PrincipalRole::Operator,
    )
    .with_bearer_token(Some("secret"));
    let layer = GrpcAuthzLayer::new(context, metrics.clone());
    let mut service = layer.layer(EchoService);
    let request = Request::builder()
        .uri("/rustbgpd.v1.NeighborService/AddNeighbor")
        .header("authorization", "Bearer secret")
        .body(Body::empty())
        .unwrap();

    let response = service.call(request).await.unwrap();
    let status = tonic::Status::from_header_map(response.headers()).unwrap();
    assert_eq!(status.code(), tonic::Code::PermissionDenied);

    let text = gather_text(&metrics);
    assert!(text.contains("result=\"listener_tier_denied\""));
    assert!(!text.contains("result=\"authn_failed\""));
}

#[tokio::test]
async fn aspa_diagnostics_require_authenticated_sensitive_read_access() {
    for method in ["LookupAspa", "VerifyAsPath"] {
        for (ceiling, token, expected) in [
            (AuthTier::SensitiveRead, "Bearer secret", None),
            (AuthTier::SensitiveRead, "bearer secret", None),
            (
                AuthTier::Read,
                "Bearer secret",
                Some(tonic::Code::PermissionDenied),
            ),
            (
                AuthTier::SensitiveRead,
                "Bearer wrong",
                Some(tonic::Code::Unauthenticated),
            ),
        ] {
            let context = GrpcAuthAuditContext::new(
                "tcp://127.0.0.1:50051",
                ceiling,
                GrpcAuthnKind::BearerToken,
                "observer.example",
            )
            .with_roles(roles(&[("observer.example", PrincipalRole::Observer)]))
            .with_bearer_token(Some("secret"));
            let captured = Arc::new(Mutex::new(None));
            let mut service = GrpcAuthzLayer::new(context, BgpMetrics::new())
                .layer(RoleCaptureService(Arc::clone(&captured)));
            let response = service
                .call(
                    Request::builder()
                        .uri(format!("/rustbgpd.v1.RpkiService/{method}"))
                        .header("authorization", token)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            if let Some(expected) = expected {
                assert_eq!(
                    tonic::Status::from_header_map(response.headers())
                        .unwrap()
                        .code(),
                    expected
                );
                assert!(captured.lock().unwrap().is_none());
            } else {
                assert_eq!(response.status(), http::StatusCode::OK);
                assert_eq!(*captured.lock().unwrap(), Some(PrincipalRole::Observer));
            }
        }
    }
}

#[tokio::test]
async fn tier_enforcement_allows_observer_sensitive_read() {
    let metrics = BgpMetrics::new();
    let context = GrpcAuthAuditContext::new(
        "tcp://127.0.0.1:50051",
        AuthTier::OperatorOnly,
        GrpcAuthnKind::BearerToken,
        "observer.example",
    )
    .with_roles(roles(&[("observer.example", PrincipalRole::Observer)]))
    .with_bearer_token(Some("secret"));
    let layer = GrpcAuthzLayer::new(context, metrics.clone());
    let captured = Arc::new(Mutex::new(None));
    let mut service = layer.layer(RoleCaptureService(Arc::clone(&captured)));
    for request in [
        Request::builder()
            .uri("/rustbgpd.v1.GlobalService/GetGlobal")
            .body(Body::empty())
            .unwrap(),
        Request::builder()
            .uri("/rustbgpd.v1.GlobalService/GetGlobal")
            .header("authorization", "Bearer wrong")
            .body(Body::empty())
            .unwrap(),
    ] {
        let response = service.call(request).await.unwrap();
        let status = tonic::Status::from_header_map(response.headers()).unwrap();
        assert_eq!(status.code(), tonic::Code::Unauthenticated);
        assert!(captured.lock().unwrap().is_none());
    }
    let failed_text = gather_text(&metrics);
    assert!(failed_text.contains("result=\"authn_failed\""));
    assert!(!failed_text.contains("result=\"handler_ok\""));

    let request = Request::builder()
        .uri("/rustbgpd.v1.GlobalService/GetGlobal")
        .header("authorization", "Bearer secret")
        .body(Body::empty())
        .unwrap();

    let response = service.call(request).await.unwrap();
    assert_eq!(response.status(), http::StatusCode::OK);
    assert_eq!(*captured.lock().unwrap(), Some(PrincipalRole::Observer));

    let text = gather_text(&metrics);
    assert!(text.contains("result=\"handler_ok\""));
}

/// Mutation proof: removing Tier enforcement from `tier_test_context` lets
/// the observer mutate and makes the `PermissionDenied` assertion red.
#[tokio::test]
async fn tier_enforcement_denies_mutating_for_observer() {
    let metrics = BgpMetrics::new();
    let context = tier_test_context(
        "tcp://127.0.0.1:50051",
        AuthTier::OperatorOnly,
        GrpcAuthnKind::BearerToken,
        "observer.example",
        PrincipalRole::Observer,
    )
    .with_bearer_token(Some("secret"));
    let layer = GrpcAuthzLayer::new(context, metrics.clone());
    let mut service = layer.layer(EchoService);
    let request = Request::builder()
        .uri("/rustbgpd.v1.NeighborService/AddNeighbor")
        .header("authorization", "Bearer secret")
        .body(Body::empty())
        .unwrap();

    let response = service.call(request).await.unwrap();
    let status = tonic::Status::from_header_map(response.headers()).unwrap();
    assert_eq!(status.code(), tonic::Code::PermissionDenied);

    let text = gather_text(&metrics);
    assert!(text.contains("result=\"role_tier_denied\""));
    assert!(text.contains("tier=\"mutating\""));
}

#[tokio::test]
async fn tier_enforcement_denies_operator_only_for_automation() {
    let metrics = BgpMetrics::new();
    let context = GrpcAuthAuditContext::new(
        "unix:///run/rustbgpd/grpc.sock",
        AuthTier::OperatorOnly,
        GrpcAuthnKind::Uds,
        "automation.example",
    )
    .with_roles(roles(&[("automation.example", PrincipalRole::Automation)]));
    let layer = GrpcAuthzLayer::new(context, metrics.clone());
    let mut service = layer.layer(EchoService);
    let request = Request::builder()
        .uri("/rustbgpd.v1.ControlService/Shutdown")
        .body(Body::empty())
        .unwrap();

    let response = service.call(request).await.unwrap();
    let status = tonic::Status::from_header_map(response.headers()).unwrap();
    assert_eq!(status.code(), tonic::Code::PermissionDenied);

    let text = gather_text(&metrics);
    assert!(text.contains("result=\"role_tier_denied\""));
}

#[tokio::test]
async fn tier_enforcement_allows_operator_only_for_operator() {
    let metrics = BgpMetrics::new();
    let context = GrpcAuthAuditContext::new(
        "unix:///run/rustbgpd/grpc.sock",
        AuthTier::OperatorOnly,
        GrpcAuthnKind::Uds,
        "operator.example",
    )
    .with_roles(roles(&[("operator.example", PrincipalRole::Operator)]));
    let layer = GrpcAuthzLayer::new(context, metrics.clone());
    let captured = Arc::new(Mutex::new(None));
    let mut service = layer.layer(RoleCaptureService(Arc::clone(&captured)));
    let request = Request::builder()
        .uri("/rustbgpd.v1.ControlService/Shutdown")
        .body(Body::empty())
        .unwrap();

    let response = service.call(request).await.unwrap();
    assert_eq!(response.status(), http::StatusCode::OK);
    assert_eq!(*captured.lock().unwrap(), Some(PrincipalRole::Operator));

    let text = gather_text(&metrics);
    assert!(text.contains("result=\"handler_ok\""));
}

/// `DiffRuntimeConfig`, `PlanConfigTransaction` and
/// `StreamPlanConfigTransaction` compare caller-supplied TOML with the live
/// config, which holds raw `md5_password` and `tcp_ao.key` values, so a
/// field's changed/unchanged verdict would confirm a guessed secret. Only an
/// operator may call them; observer and automation roles are denied.
#[tokio::test]
async fn config_diff_and_plan_require_operator_role() {
    const PATHS: [&str; 3] = [
        "/rustbgpd.v1.ConfigService/DiffRuntimeConfig",
        "/rustbgpd.v1.ConfigService/PlanConfigTransaction",
        "/rustbgpd.v1.ConfigService/StreamPlanConfigTransaction",
    ];
    for role in [
        PrincipalRole::Observer,
        PrincipalRole::Automation,
        PrincipalRole::Operator,
    ] {
        let metrics = BgpMetrics::new();
        let context = tier_test_context(
            "tcp://127.0.0.1:50051",
            AuthTier::OperatorOnly,
            GrpcAuthnKind::BearerToken,
            "caller.example",
            role,
        )
        .with_bearer_token(Some("secret"));
        let captured = Arc::new(Mutex::new(None));
        let mut service = GrpcAuthzLayer::new(context, metrics.clone())
            .layer(RoleCaptureService(Arc::clone(&captured)));
        for path in PATHS {
            let request = Request::builder()
                .uri(path)
                .header("authorization", "Bearer secret")
                .body(Body::empty())
                .unwrap();
            let response = service.call(request).await.unwrap();
            let status = tonic::Status::from_header_map(response.headers());
            if role == PrincipalRole::Operator {
                assert!(status.is_none(), "{path} must reach the operator handler");
                assert_eq!(response.status(), http::StatusCode::OK);
                assert_eq!(*captured.lock().unwrap(), Some(PrincipalRole::Operator));
            } else {
                assert_eq!(
                    status.map(|status| status.code()),
                    Some(tonic::Code::PermissionDenied),
                    "{path} must be denied to role {}",
                    role.as_str()
                );
                assert!(
                    captured.lock().unwrap().is_none(),
                    "{path} reached the handler"
                );
            }
        }
        let text = gather_text(&metrics);
        if role == PrincipalRole::Operator {
            assert!(text.contains("result=\"handler_ok\""));
            assert!(!text.contains("result=\"role_tier_denied\""));
        } else {
            assert!(text.contains("result=\"role_tier_denied\""));
            assert!(text.contains("tier=\"operator_only\""));
        }
    }
}

#[tokio::test]
async fn tier_enforcement_denies_unmapped_principal() {
    let metrics = BgpMetrics::new();
    let context = GrpcAuthAuditContext::new(
        "unix:///run/rustbgpd/grpc.sock",
        AuthTier::OperatorOnly,
        GrpcAuthnKind::Uds,
        "unmapped.example",
    )
    .with_roles(roles(&[]));
    let layer = GrpcAuthzLayer::new(context, metrics.clone());
    let mut service = layer.layer(EchoService);
    let request = Request::builder()
        .uri("/rustbgpd.v1.ConfigService/DiffRuntimeConfig")
        .body(Body::empty())
        .unwrap();

    let response = service.call(request).await.unwrap();
    let status = tonic::Status::from_header_map(response.headers()).unwrap();
    assert_eq!(status.code(), tonic::Code::PermissionDenied);

    let text = gather_text(&metrics);
    assert!(text.contains("result=\"principal_unmapped\""));
}

#[tokio::test]
async fn tier_enforcement_authorizes_implicit_local_operator_with_empty_roles() {
    // Owner-only UDS listener with no declared principal: the implicit
    // `local-operator` identity is operator-tier without any
    // [security.grpc.roles] entry. Red proof: removing the implicit
    // resolution denies this as principal_unmapped.
    let metrics = BgpMetrics::new();
    let context = GrpcAuthAuditContext::new(
        "unix:///run/rustbgpd/grpc.sock",
        AuthTier::OperatorOnly,
        GrpcAuthnKind::UdsOwner,
        LOCAL_OPERATOR_PRINCIPAL,
    )
    .with_roles(roles(&[]))
    .with_implicit_local_operator();
    let layer = GrpcAuthzLayer::new(context, metrics.clone());
    let captured = Arc::new(Mutex::new(None));
    let mut service = layer.layer(RoleCaptureService(Arc::clone(&captured)));
    let request = Request::builder()
        .uri("/rustbgpd.v1.ControlService/Shutdown")
        .body(Body::empty())
        .unwrap();

    let response = service.call(request).await.unwrap();
    assert_eq!(response.status(), http::StatusCode::OK);
    assert_eq!(*captured.lock().unwrap(), Some(PrincipalRole::Operator));

    let text = gather_text(&metrics);
    assert!(text.contains("result=\"handler_ok\""));
    assert!(text.contains("authn=\"uds_owner\""));
}

#[tokio::test]
async fn tier_enforcement_still_caps_implicit_local_operator_by_listener_tier() {
    // The listener max_tier ceiling applies to the implicit identity
    // exactly as it does to declared principals.
    let metrics = BgpMetrics::new();
    let context = GrpcAuthAuditContext::new(
        "unix:///run/rustbgpd/grpc.sock",
        AuthTier::SensitiveRead,
        GrpcAuthnKind::UdsOwner,
        LOCAL_OPERATOR_PRINCIPAL,
    )
    .with_roles(roles(&[]))
    .with_implicit_local_operator();
    let layer = GrpcAuthzLayer::new(context, metrics.clone());
    let mut service = layer.layer(EchoService);
    let request = Request::builder()
        .uri("/rustbgpd.v1.ControlService/Shutdown")
        .body(Body::empty())
        .unwrap();

    let response = service.call(request).await.unwrap();
    let status = tonic::Status::from_header_map(response.headers()).unwrap();
    assert_eq!(status.code(), tonic::Code::PermissionDenied);

    let text = gather_text(&metrics);
    assert!(text.contains("result=\"listener_tier_denied\""));
}

#[tokio::test]
async fn tier_enforcement_authenticates_bearer_before_role_denial() {
    let metrics = BgpMetrics::new();
    let context = GrpcAuthAuditContext::new(
        "tcp://127.0.0.1:50051",
        AuthTier::OperatorOnly,
        GrpcAuthnKind::BearerToken,
        "observer.example",
    )
    .with_roles(roles(&[("observer.example", PrincipalRole::Observer)]))
    .with_bearer_token(Some("secret"));
    let layer = GrpcAuthzLayer::new(context, metrics.clone());
    let mut service = layer.layer(EchoService);
    let request = Request::builder()
        .uri("/rustbgpd.v1.NeighborService/AddNeighbor")
        .body(Body::empty())
        .unwrap();

    let response = service.call(request).await.unwrap();
    let status = tonic::Status::from_header_map(response.headers()).unwrap();
    assert_eq!(status.code(), tonic::Code::Unauthenticated);

    let text = gather_text(&metrics);
    assert!(text.contains("result=\"authn_failed\""));
    assert!(!text.contains("result=\"role_tier_denied\""));
}

#[tokio::test]
async fn listener_cap_remains_stricter_than_operator_role() {
    let metrics = BgpMetrics::new();
    let context = GrpcAuthAuditContext::new(
        "unix:///run/rustbgpd/grpc.sock",
        AuthTier::SensitiveRead,
        GrpcAuthnKind::Uds,
        "operator.example",
    )
    .with_roles(roles(&[("operator.example", PrincipalRole::Operator)]));
    let layer = GrpcAuthzLayer::new(context, metrics.clone());
    let mut service = layer.layer(EchoService);
    let request = Request::builder()
        .uri("/rustbgpd.v1.NeighborService/AddNeighbor")
        .body(Body::empty())
        .unwrap();

    let response = service.call(request).await.unwrap();
    let status = tonic::Status::from_header_map(response.headers()).unwrap();
    assert_eq!(status.code(), tonic::Code::PermissionDenied);

    let text = gather_text(&metrics);
    assert!(text.contains("result=\"listener_tier_denied\""));
    assert!(!text.contains("result=\"role_tier_denied\""));
}

// The three denial messages are an operator-facing contract: each must
// name the principal in play and the smallest sufficient fix. Dropping
// the fix clause (the "add ... and restart" / "raise ..." tail) from
// any message turns the matching assertion red.

#[tokio::test]
async fn unmapped_denial_names_principal_and_roles_entry_fix() {
    let metrics = BgpMetrics::new();
    let context = GrpcAuthAuditContext::new(
        "unix:///run/rustbgpd/grpc.sock",
        AuthTier::OperatorOnly,
        GrpcAuthnKind::Uds,
        "ci-bot",
    )
    .with_roles(roles(&[]));
    let layer = GrpcAuthzLayer::new(context, metrics);
    let mut service = layer.layer(EchoService);
    let request = Request::builder()
        .uri("/rustbgpd.v1.GlobalService/GetGlobal")
        .body(Body::empty())
        .unwrap();

    let response = service.call(request).await.unwrap();
    let status = tonic::Status::from_header_map(response.headers()).unwrap();
    assert_eq!(status.code(), tonic::Code::PermissionDenied);
    let message = status.message();
    assert!(
        message.contains("principal \"ci-bot\" has no [security.grpc.roles] entry"),
        "message must name the unmapped principal: {message}"
    );
    assert!(
        message.contains(
            "add \"ci-bot\" = \"observer\" under [security.grpc.roles] \
             in the daemon config and restart the daemon"
        ),
        "message must carry the smallest sufficient fix: {message}"
    );
}

#[tokio::test]
async fn role_tier_denial_names_principal_current_and_required_role() {
    let metrics = BgpMetrics::new();
    let context = tier_test_context(
        "tcp://127.0.0.1:50051",
        AuthTier::OperatorOnly,
        GrpcAuthnKind::BearerToken,
        "ci-bot",
        PrincipalRole::Observer,
    );
    let layer = GrpcAuthzLayer::new(context, metrics);
    let mut service = layer.layer(EchoService);
    let request = Request::builder()
        .uri("/rustbgpd.v1.NeighborService/AddNeighbor")
        .body(Body::empty())
        .unwrap();

    let response = service.call(request).await.unwrap();
    let status = tonic::Status::from_header_map(response.headers()).unwrap();
    assert_eq!(status.code(), tonic::Code::PermissionDenied);
    let message = status.message();
    assert!(
        message.contains("principal \"ci-bot\" has role observer"),
        "message must name the principal and its current role: {message}"
    );
    assert!(
        message.contains(
            "is a mutating RPC requiring at least role automation — \
             raise the role in [security.grpc.roles] \
             in the daemon config and restart the daemon"
        ),
        "message must carry the smallest sufficient fix: {message}"
    );
}

#[tokio::test]
async fn listener_cap_denial_names_cap_and_listener_fix() {
    let metrics = BgpMetrics::new();
    let context = tier_test_context(
        "tcp://127.0.0.1:50051",
        AuthTier::SensitiveRead,
        GrpcAuthnKind::BearerToken,
        "ci-bot",
        PrincipalRole::Operator,
    );
    let layer = GrpcAuthzLayer::new(context, metrics);
    let mut service = layer.layer(EchoService);
    let request = Request::builder()
        .uri("/rustbgpd.v1.NeighborService/AddNeighbor")
        .body(Body::empty())
        .unwrap();

    let response = service.call(request).await.unwrap();
    let status = tonic::Status::from_header_map(response.headers()).unwrap();
    assert_eq!(status.code(), tonic::Code::PermissionDenied);
    let message = status.message();
    assert!(
        message.contains("listener max_tier sensitive_read does not permit mutating RPC"),
        "message must name the listener cap: {message}"
    );
    assert!(
        message.contains(
            "this cap is an intentional per-listener ceiling — raise max_tier \
             on this listener in the daemon config and restart the daemon, \
             or use a listener without the cap"
        ),
        "message must carry the smallest sufficient fix: {message}"
    );
}

#[test]
fn audit_context_debug_redacts_bearer_secret() {
    let context = GrpcAuthAuditContext::new(
        "tcp://127.0.0.1:50051",
        AuthTier::SensitiveRead,
        GrpcAuthnKind::BearerToken,
        "bearer-token",
    )
    .with_bearer_token(Some("secret"));

    let rendered = format!("{context:?}");
    assert!(rendered.contains("<redacted>"));
    assert!(!rendered.contains("secret"));
    assert!(!rendered.contains("Bearer secret"));
}

#[test]
fn mtls_principal_resolution_falls_back_without_peer_certs() {
    let context = GrpcAuthAuditContext::new(
        "tcp://127.0.0.1:50051",
        AuthTier::OperatorOnly,
        GrpcAuthnKind::Mtls,
        "mtls-unresolved",
    )
    .with_mtls_peer_principal();

    assert_eq!(
        context
            .principal_for_extensions(&http::Extensions::new())
            .as_ref(),
        "mtls-unresolved"
    );
}

#[tokio::test]
async fn mtls_principal_resolution_uses_tonic_tls_connect_info_peer_certs() {
    let (ca_cert, issuer) = test_ca();
    let (client_cert, client_key) = signed_leaf(
        &issuer,
        "alice-cn",
        vec![
            SanType::URI("rustbgpd://operator/alice".try_into().unwrap()),
            SanType::Rfc822Name("alice@example.com".try_into().unwrap()),
        ],
        ExtendedKeyUsagePurpose::ClientAuth,
    );
    let connect_info =
        tonic_tls_connect_info_with_client_cert(&ca_cert, &issuer, client_cert, client_key).await;
    let mut extensions = http::Extensions::new();
    extensions.insert(connect_info);
    let context = GrpcAuthAuditContext::new(
        "tcp://127.0.0.1:50051",
        AuthTier::OperatorOnly,
        GrpcAuthnKind::Mtls,
        "mtls-unresolved",
    )
    .with_roles(roles(&[(
        "rustbgpd://operator/alice",
        PrincipalRole::Operator,
    )]))
    .with_mtls_peer_principal();

    assert_eq!(
        context.principal_for_extensions(&extensions).as_ref(),
        "rustbgpd://operator/alice"
    );
    let captured = Arc::new(Mutex::new(None));
    let layer = GrpcAuthzLayer::new(context, BgpMetrics::new());
    let mut service = layer.layer(RoleCaptureService(Arc::clone(&captured)));
    let mut request = Request::builder()
        .uri("/rustbgpd.v1.ControlService/Shutdown")
        .body(Body::empty())
        .unwrap();
    *request.extensions_mut() = extensions;
    service.call(request).await.unwrap();
    assert_eq!(*captured.lock().unwrap(), Some(PrincipalRole::Operator));
}

#[tokio::test]
async fn mtls_principal_resolution_uses_rustbgpd_connection_cache() {
    let (ca_cert, issuer) = test_ca();
    let (client_cert, client_key) = signed_leaf(
        &issuer,
        "alice-cn",
        vec![
            SanType::URI("rustbgpd://operator/alice".try_into().unwrap()),
            SanType::Rfc822Name("alice@example.com".try_into().unwrap()),
        ],
        ExtendedKeyUsagePurpose::ClientAuth,
    );
    let connect_info =
        rustbgpd_tls_connect_info_with_client_cert(&ca_cert, &issuer, client_cert, client_key)
            .await;
    let mut extensions = http::Extensions::new();
    extensions.insert(connect_info);
    let context = GrpcAuthAuditContext::new(
        "tcp://127.0.0.1:50051",
        AuthTier::OperatorOnly,
        GrpcAuthnKind::Mtls,
        "mtls-unresolved",
    )
    .with_mtls_peer_principal();

    assert_eq!(
        context.principal_for_extensions(&extensions).as_ref(),
        "rustbgpd://operator/alice"
    );
    assert_eq!(
        context.principal_for_extensions(&extensions).as_ref(),
        "rustbgpd://operator/alice"
    );
}

/// A RIB stand-in that answers every conditional-status query with one
/// definition and returns how many it served.
fn spawn_conditional_status_rib(
    mut rib_rx: tokio::sync::mpsc::Receiver<rustbgpd_rib::RibUpdate>,
) -> tokio::task::JoinHandle<usize> {
    tokio::spawn(async move {
        let mut served = 0;
        while let Some(update) = rib_rx.recv().await {
            let rustbgpd_rib::RibUpdate::QueryConditionalAdvertisements { reply } = update else {
                panic!("unexpected RIB request");
            };
            served += 1;
            let _ = reply.send(vec![rustbgpd_rib::ConditionalAdvertisementStatus {
                name: "backup".into(),
                advertise_if: rustbgpd_rib::ConditionalAdvertiseIf::Absent,
                conditions: vec![rustbgpd_rib::ConditionEntryStatus {
                    entry: rustbgpd_policy::sets::PrefixSetEntry::exact(rustbgpd_wire::Prefix::V4(
                        rustbgpd_wire::Ipv4Prefix::new(std::net::Ipv4Addr::UNSPECIFIED, 0),
                    )),
                    state: "absent",
                    present_count: 0,
                    present_sample: vec![],
                }],
                observed: "absent",
                observed_for: std::time::Duration::from_secs(7),
                applied: "advertise",
                settle_time: std::time::Duration::from_secs(5),
                settle_remaining: None,
                selection_deferred: false,
                attached_neighbors: vec![rustbgpd_rib::PeerEndpoint::new(
                    "192.0.2.1".parse().unwrap(),
                    None,
                    None,
                )],
            }]);
        }
        served
    })
}

/// `ListConditionalAdvertisements` through a real gRPC server: an observer
/// on a `sensitive_read` listener gets the RIB's answer, and a `read`
/// listener refuses it before the RIB is asked (the method is not a pure
/// liveness read).
#[tokio::test]
async fn conditional_advertisement_status_is_a_sensitive_read() {
    use crate::proto::ListConditionalAdvertisementsRequest;
    use crate::proto::policy_service_client::PolicyServiceClient;
    use crate::proto::policy_service_server::PolicyServiceServer;
    use tokio::sync::{mpsc, oneshot};

    for (ceiling, expected) in [
        (AuthTier::SensitiveRead, None),
        (AuthTier::Read, Some(tonic::Code::PermissionDenied)),
    ] {
        let metrics = BgpMetrics::new();
        let context = tier_test_context(
            "tcp://127.0.0.1",
            ceiling,
            GrpcAuthnKind::BearerToken,
            "observer.example",
            PrincipalRole::Observer,
        )
        .with_bearer_token(Some("secret"));
        let (peer_tx, _peer_rx) = mpsc::channel(1);
        let (rib_tx, rib_rx) = mpsc::channel(1);
        let rib = spawn_conditional_status_rib(rib_rx);
        let policy = crate::policy_service::PolicyService::new(
            crate::authz::AuthTier::SensitiveRead,
            peer_tx,
            None,
            None,
        )
        .with_rib_query(rib_tx);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop_tx, stop_rx) = oneshot::channel();
        let server = tokio::spawn(
            tonic::transport::Server::builder()
                .layer(GrpcAuthzLayer::new(context, metrics.clone()))
                .add_service(PolicyServiceServer::new(policy))
                .serve_with_incoming_shutdown(
                    tokio_stream::wrappers::TcpListenerStream::new(listener),
                    async {
                        let _ = stop_rx.await;
                    },
                ),
        );
        let mut client = PolicyServiceClient::connect(format!("http://{addr}"))
            .await
            .unwrap();
        let mut request = tonic::Request::new(ListConditionalAdvertisementsRequest {});
        request
            .metadata_mut()
            .insert("authorization", "Bearer secret".parse().unwrap());
        let result = client.list_conditional_advertisements(request).await;
        match expected {
            None => {
                let response = result.unwrap().into_inner();
                assert_eq!(response.definitions.len(), 1);
                let definition = &response.definitions[0];
                assert_eq!(definition.name, "backup");
                assert_eq!(definition.applied, "advertise");
                assert_eq!(definition.observed_for_ms, 7_000);
                assert_eq!(definition.attached_neighbors.len(), 1);
                assert_eq!(definition.attached_neighbors[0].peer_address, "192.0.2.1");
            }
            Some(code) => assert_eq!(result.unwrap_err().code(), code),
        }
        let text = gather_text(&metrics);
        let result = if expected.is_none() {
            "handler_ok"
        } else {
            "listener_tier_denied"
        };
        assert!(
            text.lines()
                .any(|line| line.starts_with("bgp_grpc_authz_decisions_total{")
                    && line.contains("tier=\"sensitive_read\"")
                    && line.contains(&format!("result=\"{result}\""))),
            "{text}"
        );
        stop_tx.send(()).unwrap();
        server.await.unwrap().unwrap();
        drop(client);
        assert_eq!(
            rib.await.unwrap(),
            usize::from(expected.is_none()),
            "a refused call never reaches the RIB"
        );
    }
}

#[tokio::test]
async fn liveness_rpc_authenticates_and_respects_read_listener_cap() {
    use crate::proto::control_service_client::ControlServiceClient;
    use crate::proto::control_service_server::ControlServiceServer;
    use crate::proto::{CheckLivenessRequest, HealthRequest};
    use tokio::sync::{mpsc, oneshot, watch};

    let metrics = BgpMetrics::new();
    let context = tier_test_context(
        "tcp://127.0.0.1",
        AuthTier::Read,
        GrpcAuthnKind::BearerToken,
        "probe",
        PrincipalRole::Observer,
    )
    .with_bearer_token(Some("secret"));
    // Closed actor channels: liveness must not consult either actor.
    let (peer_tx, _) = mpsc::channel(1);
    let (rib_tx, _) = mpsc::channel(1);
    let (shutdown_tx, _) = watch::channel(false);
    let control = crate::control_service::ControlService::new(
        crate::authz::AuthTier::SensitiveRead,
        tokio::time::Instant::now(),
        metrics.clone(),
        peer_tx,
        rib_tx,
        shutdown_tx,
        None,
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = oneshot::channel();
    let server = tokio::spawn(
        tonic::transport::Server::builder()
            .layer(GrpcAuthzLayer::new(context, metrics.clone()))
            .add_service(ControlServiceServer::new(control))
            .serve_with_incoming_shutdown(
                tokio_stream::wrappers::TcpListenerStream::new(listener),
                async {
                    let _ = stop_rx.await;
                },
            ),
    );
    let mut client = ControlServiceClient::connect(format!("http://{addr}"))
        .await
        .unwrap();
    assert_eq!(
        client
            .check_liveness(CheckLivenessRequest {})
            .await
            .unwrap_err()
            .code(),
        tonic::Code::Unauthenticated
    );
    let mut request = tonic::Request::new(CheckLivenessRequest {});
    request
        .metadata_mut()
        .insert("authorization", "Bearer secret".parse().unwrap());
    let response = client.check_liveness(request).await.unwrap().into_inner();
    assert_eq!(prost::Message::encoded_len(&response), 0);
    let mut request = tonic::Request::new(HealthRequest {});
    request
        .metadata_mut()
        .insert("authorization", "Bearer secret".parse().unwrap());
    assert_eq!(
        client.get_health(request).await.unwrap_err().code(),
        tonic::Code::PermissionDenied
    );
    let liveness = "/rustbgpd.v1.ControlService/CheckLiveness";
    rpc_metrics::assert_gauge(&metrics, liveness, 0);
    rpc_metrics::assert_count(&metrics, liveness, "response", 1);
    let text = gather_text(&metrics);
    // Neither the missing token nor the over-tier request entered dispatch.
    assert_eq!(
        text.lines()
            .filter(|line| line.starts_with("bgp_grpc_requests_in_flight{"))
            .count(),
        1
    );
    assert_eq!(
        text.lines()
            .filter(|line| line.starts_with("bgp_grpc_request_duration_seconds_count{"))
            .count(),
        1
    );
    for (tier, result) in [
        ("read", "handler_ok"),
        ("read", "authn_failed"),
        ("sensitive_read", "listener_tier_denied"),
    ] {
        assert!(
            text.lines()
                .any(|line| line.starts_with("bgp_grpc_authz_decisions_total{")
                    && line.contains(&format!("tier=\"{tier}\""))
                    && line.contains(&format!("result=\"{result}\""))
                    && line.ends_with(" 1")),
            "{text}"
        );
    }
    stop_tx.send(()).unwrap();
    server.await.unwrap().unwrap();
}

fn capture_audits(
    run: impl Fn(&BgpMetrics),
    metrics: &BgpMetrics,
) -> Vec<(tracing::Level, String)> {
    use tracing::{Event, Level, Metadata, Subscriber, span};
    #[derive(Default)]
    struct Audits(Arc<Mutex<Vec<(Level, String)>>>);
    impl Subscriber for Audits {
        fn register_callsite(
            &self,
            _: &'static Metadata<'static>,
        ) -> tracing::subscriber::Interest {
            tracing::subscriber::Interest::sometimes()
        }
        fn enabled(&self, _: &Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &span::Attributes<'_>) -> span::Id {
            span::Id::from_u64(1)
        }
        fn record(&self, _: &span::Id, _: &span::Record<'_>) {}
        fn record_follows_from(&self, _: &span::Id, _: &span::Id) {}
        fn event(&self, event: &Event<'_>) {
            if event.metadata().target() == "grpc_authz" {
                self.0
                    .lock()
                    .unwrap()
                    .push((*event.metadata().level(), format!("{event:?}")));
            }
        }
        fn enter(&self, _: &span::Id) {}
        fn exit(&self, _: &span::Id) {}
    }
    let audits = Audits::default();
    let events = audits.0.clone();
    tracing::subscriber::with_default(audits, || {
        // A sibling thread can register the callsite with no subscriber just
        // as this dispatcher raises the max level from OFF. Warm it and
        // rebuild interest before measuring, with separate scratch metrics.
        run(&BgpMetrics::new());
        tracing::callsite::rebuild_interest_cache();
        events.lock().unwrap().clear();
        run(metrics);
    });
    std::mem::take(&mut *events.lock().unwrap())
}

#[test]
fn dropped_authorized_call_audits_cancellation_once() {
    let metrics = BgpMetrics::new();
    let events = capture_audits(
        |metrics| {
            let context = tier_test_context(
                "uds",
                AuthTier::OperatorOnly,
                GrpcAuthnKind::UdsOwner,
                LOCAL_OPERATOR_PRINCIPAL,
                PrincipalRole::Operator,
            );
            let mut service = GrpcAuthzLayer::new(context, metrics.clone()).layer(
                tower::service_fn(|request: Request<Body>| async move {
                    request
                        .extensions()
                        .get::<GrpcAuditHandle>()
                        .unwrap()
                        .set_summary(GrpcRequestSummary::new("candidate_toml=<redacted>"));
                    std::future::pending::<Result<Response<Body>, Infallible>>().await
                }),
            );
            let request = Request::builder()
                .uri("/rustbgpd.v1.ConfigService/ApplyConfigTransaction")
                .body(Body::empty())
                .unwrap();
            let mut call = service.call(request);
            assert!(
                call.as_mut()
                    .poll(&mut Context::from_waker(std::task::Waker::noop()))
                    .is_pending()
            );
            drop(call);
        },
        &metrics,
    );
    let text = gather_text(&metrics);
    let decisions: Vec<_> = text
        .lines()
        .filter(|line| line.starts_with("bgp_grpc_authz_decisions_total{"))
        .collect();
    assert_eq!(decisions.len(), 1, "{decisions:?}");
    assert!(decisions[0].contains("result=\"handler_cancelled\"") && decisions[0].ends_with(" 1"));
    assert_eq!(events.len(), 1, "{events:?}");
    let (level, fields) = &events[0];
    assert_eq!(*level, tracing::Level::WARN);
    for expected in [
        "handler_cancelled",
        LOCAL_OPERATOR_PRINCIPAL,
        "ApplyConfigTransaction",
        "candidate_toml=<redacted>",
    ] {
        assert!(fields.contains(expected), "{fields}");
    }
}

#[test]
fn unpolled_authorized_call_is_still_counted() {
    let metrics = BgpMetrics::new();
    let context = tier_test_context(
        "uds",
        AuthTier::OperatorOnly,
        GrpcAuthnKind::UdsOwner,
        LOCAL_OPERATOR_PRINCIPAL,
        PrincipalRole::Operator,
    );
    let mut service = GrpcAuthzLayer::new(context, metrics.clone()).layer(EchoService);
    let request = Request::builder()
        .uri("/rustbgpd.v1.ControlService/GetHealth")
        .body(Body::empty())
        .unwrap();
    drop(service.call(request));
    assert!(gather_text(&metrics).contains("result=\"handler_cancelled\""));
}

/// The access matrix sees only some handler codes. Drive every gRPC code
/// through the response classifier and the other outcomes through the layer.
#[tokio::test]
async fn audit_result_vocabulary_matches_inventory() {
    use std::collections::BTreeSet;

    let metrics = BgpMetrics::new();
    let context =
        |tier, role| tier_test_context("tcp", tier, GrpcAuthnKind::BearerToken, "caller", role);
    let request = || {
        Request::builder()
            .uri("/rustbgpd.v1.NeighborService/AddNeighbor")
            .body(Body::empty())
            .unwrap()
    };
    let operator = || context(AuthTier::OperatorOnly, PrincipalRole::Operator);
    for denied in [
        operator().with_bearer_token(Some("secret")),
        context(AuthTier::Read, PrincipalRole::Operator),
        operator().with_roles(roles(&[])),
        context(AuthTier::OperatorOnly, PrincipalRole::Observer),
    ] {
        let layer = GrpcAuthzLayer::new(denied, metrics.clone());
        layer.layer(EchoService).call(request()).await.unwrap();
    }
    let failing = tower::service_fn(|_: Request<Body>| async {
        Err::<Response<Body>, Status>(Status::internal("handler failed"))
    });
    let layer = GrpcAuthzLayer::new(operator(), metrics.clone());
    assert!(layer.layer(failing).call(request()).await.is_err());

    let families = metrics.registry().gather();
    let mut emitted: BTreeSet<_> = families
        .iter()
        .filter(|family| family.name() == "bgp_grpc_authz_decisions_total")
        .flat_map(prometheus::proto::MetricFamily::get_metric)
        .flat_map(prometheus::proto::Metric::get_label)
        .filter(|label| label.name() == "result")
        .map(prometheus::proto::LabelPair::value)
        .collect();
    for number in 0..=tonic::Code::Unauthenticated as i32 {
        let response = Status::new(tonic::Code::from_i32(number), "").into_http::<Body>();
        assert!(emitted.insert(super::decision::audit_result_for_response(&response)));
    }
    let http_error = Response::builder().status(500).body(()).unwrap();
    emitted.insert(super::decision::audit_result_for_response(&http_error));

    let inventory: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../docs/reference/v1-stable-surface.json"
    ))
    .unwrap();
    let listed: BTreeSet<_> = inventory["audit_decisions"]["fields.result"]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| value.as_str().unwrap())
        .collect();
    assert_eq!(emitted, listed);
}

#[test]
fn only_successful_read_audits_are_debug_and_all_are_counted() {
    use tracing::Level;
    let metrics = BgpMetrics::new();
    let context = tier_test_context(
        "uds",
        AuthTier::OperatorOnly,
        GrpcAuthnKind::UdsOwner,
        LOCAL_OPERATOR_PRINCIPAL,
        PrincipalRole::Operator,
    );
    let cases = [
        (
            "/rustbgpd.v1.ControlService/CheckLiveness",
            "handler_ok",
            Level::DEBUG,
        ),
        (
            "/rustbgpd.v1.ControlService/CheckLiveness",
            "authn_failed",
            Level::INFO,
        ),
        (
            "/rustbgpd.v1.ControlService/CheckLiveness",
            "principal_unmapped",
            Level::INFO,
        ),
        (
            "/rustbgpd.v1.ControlService/CheckLiveness",
            "handler_invalid_argument",
            Level::INFO,
        ),
        (
            "/rustbgpd.v1.ControlService/CheckLiveness",
            "handler_service_error",
            Level::INFO,
        ),
        (
            "/rustbgpd.v1.ControlService/GetHealth",
            "handler_ok",
            Level::INFO,
        ),
        (
            "/rustbgpd.v1.NeighborService/AddNeighbor",
            "handler_ok",
            Level::INFO,
        ),
        (
            "/rustbgpd.v1.ControlService/Shutdown",
            "handler_ok",
            Level::WARN,
        ),
    ];
    let record = |metrics: &BgpMetrics| {
        for (path, result, _) in cases {
            super::decision::record_audit_decision(
                path,
                &super::decision::audit_lookup_for_path(path),
                &context,
                LOCAL_OPERATOR_PRINCIPAL,
                metrics,
                result,
                None,
            );
        }
    };
    let events = capture_audits(record, &metrics);
    assert_eq!(
        events
            .into_iter()
            .map(|(level, _)| level)
            .collect::<Vec<_>>(),
        cases.map(|(_, _, level)| level)
    );
    assert_eq!(
        gather_text(&metrics)
            .lines()
            .filter(|line| line.starts_with("bgp_grpc_authz_decisions_total{"))
            .count(),
        cases.len()
    );
}

/// ADR-0141 §8 and ADR-0144 §1 amend ADR-0064 §7 for exactly three
/// methods: a successful `RenewLease`, `RenewGuardedLease` or
/// `IssueMutationWindow` audits at INFO; their failures and every other
/// `operator_only` result, including the guarded add and delete, stay at
/// WARN.
#[test]
fn renew_lease_success_audits_at_info_and_nothing_else_moves() {
    use super::decision::audit_level;
    use tracing::Level;

    for routine in [
        "/rustbgpd.v1.InjectionService/RenewLease",
        "/rustbgpd.v1.InjectionService/RenewGuardedLease",
        "/rustbgpd.v1.InjectionService/IssueMutationWindow",
    ] {
        assert_eq!(
            audit_level(AuthTier::OperatorOnly, routine, "handler_ok"),
            Level::INFO,
            "{routine}"
        );
        for result in [
            "handler_failed_precondition",
            "handler_resource_exhausted",
            "role_tier_denied",
            "authn_failed",
        ] {
            assert_eq!(
                audit_level(AuthTier::OperatorOnly, routine, result),
                Level::WARN,
                "{routine} {result}"
            );
        }
    }
    for path in [
        "/rustbgpd.v1.InjectionService/AddLeasedPath",
        "/rustbgpd.v1.InjectionService/AddPath",
        "/rustbgpd.v1.InjectionService/AddGuardedFlowSpec",
        "/rustbgpd.v1.InjectionService/DeleteGuardedFlowSpec",
        "/rustbgpd.v1.ControlService/Shutdown",
    ] {
        assert_eq!(
            audit_level(AuthTier::OperatorOnly, path, "handler_ok"),
            Level::WARN,
            "{path}"
        );
    }
    assert_eq!(
        audit_level(AuthTier::Read, "/x/y", "handler_ok"),
        Level::DEBUG
    );
    assert_eq!(
        audit_level(AuthTier::Mutating, "/x/y", "handler_ok"),
        Level::INFO
    );
}

#[test]
fn dynamic_bearer_uses_current_generation_without_pinned_credentials() {
    let token = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(token.path(), "secret\n").unwrap();
    let store =
        crate::credentials::CredentialStore::stage(vec![crate::credentials::CredentialSource {
            token_file: Some(token.path().to_path_buf()),
            tls: None,
        }])
        .unwrap();
    let context = GrpcAuthAuditContext::new(
        "tcp://127.0.0.1:50051",
        AuthTier::SensitiveRead,
        GrpcAuthnKind::BearerToken,
        "bearer-token",
    )
    .with_dynamic_bearer(store.clone(), 0);
    let mut valid = http::HeaderMap::new();
    valid.insert("authorization", "Bearer secret".parse().unwrap());
    assert!(
        context
            .bearer_auth_error(&valid, &http::Extensions::new())
            .is_none()
    );
    std::fs::write(token.path(), "rotated\n").unwrap();
    assert_eq!(store.reload().unwrap(), 2);
    let mut rotated = http::HeaderMap::new();
    rotated.insert("authorization", "Bearer rotated".parse().unwrap());
    assert!(
        context
            .bearer_auth_error(&rotated, &http::Extensions::new())
            .is_none()
    );
    let error = context
        .bearer_auth_error(&valid, &http::Extensions::new())
        .unwrap();
    assert_eq!(error.code(), tonic::Code::Unauthenticated);
    assert_eq!(error.message(), "invalid bearer token");
    let mut invalid = http::HeaderMap::new();
    invalid.insert("authorization", "Bearer wrong".parse().unwrap());
    let error = context
        .bearer_auth_error(&invalid, &http::Extensions::new())
        .unwrap();
    assert_eq!(error.code(), tonic::Code::Unauthenticated);
    assert_eq!(error.message(), "invalid bearer token");
}

#[tokio::test]
async fn non_ascii_bearer_header_is_rejected_as_ascii_error() {
    let context = tier_test_context(
        "tcp",
        AuthTier::OperatorOnly,
        GrpcAuthnKind::BearerToken,
        "test",
        PrincipalRole::Operator,
    )
    .with_bearer_token(Some("secret"));
    let mut service = GrpcAuthzLayer::new(context, BgpMetrics::new()).layer(EchoService);
    let mut request = Request::builder()
        .uri("/rustbgpd.v1.ControlService/CheckLiveness")
        .body(Body::empty())
        .unwrap();
    request.headers_mut().insert(
        "authorization",
        http::HeaderValue::from_bytes(b"\xff").unwrap(),
    );
    let response = service.call(request).await.unwrap();
    let status = Status::from_header_map(response.headers()).unwrap();
    assert_eq!(status.code(), tonic::Code::Unauthenticated);
    assert_eq!(status.message(), "authorization metadata must be ASCII");
}

#[tokio::test]
async fn apply_evpn_runtime_requires_operator_role() {
    let automation_ctx = tier_test_context(
        "tcp://127.0.0.1:50051",
        AuthTier::OperatorOnly,
        GrpcAuthnKind::BearerToken,
        "evpn-bot",
        PrincipalRole::Automation,
    );
    let mut automation_svc =
        GrpcAuthzLayer::new(automation_ctx, BgpMetrics::new()).layer(EchoService);
    let req = Request::builder()
        .uri("/rustbgpd.v1.EvpnService/ApplyEvpnRuntime")
        .body(Body::empty())
        .unwrap();
    let resp = automation_svc.call(req).await.unwrap();
    let status = Status::from_header_map(resp.headers())
        .expect("automation role must be denied ApplyEvpnRuntime");
    assert_eq!(status.code(), tonic::Code::PermissionDenied);
    assert!(status.message().contains("operator_only"), "{status}");

    let operator_ctx = tier_test_context(
        "tcp://127.0.0.1:50051",
        AuthTier::OperatorOnly,
        GrpcAuthnKind::BearerToken,
        "evpn-op",
        PrincipalRole::Operator,
    );
    let mut operator_svc = GrpcAuthzLayer::new(operator_ctx, BgpMetrics::new()).layer(EchoService);
    let req = Request::builder()
        .uri("/rustbgpd.v1.EvpnService/ApplyEvpnRuntime")
        .body(Body::empty())
        .unwrap();
    let resp = operator_svc.call(req).await.unwrap();
    assert!(
        Status::from_header_map(resp.headers()).is_none(),
        "operator role must be admitted to ApplyEvpnRuntime"
    );
}
