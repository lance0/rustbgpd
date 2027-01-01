//! rustbgpd-tls — TLS policy for the gRPC listener and `rbgp`
//!
//! Both ends negotiate TLS 1.3 only and offer exactly two key-exchange
//! groups: the `X25519MLKEM768` hybrid, then P-384. [`provider`] returns the
//! rustls provider that encodes that policy. Callers pass it to
//! `builder_with_provider`; nothing here reads or installs the process-default
//! provider, which other TLS users in the process still own.
//!
//! [`connect`] is the client side for `rbgp` and `rustbgpd-mcp`: it reports a
//! client certificate that the server refuses as the TLS error it is.
//!
//! Signatures, certificate verification, cipher suites and both groups are
//! the aws-lc-rs provider's — rustls's default, one BoringSSL-derived C and
//! assembly stack for the whole process.

#![deny(unsafe_code)]
#![deny(clippy::all)]
#![warn(clippy::pedantic)]

use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use hyper::Uri;
use hyper_util::client::legacy::connect::HttpConnector;
use tokio::io::{AsyncBufRead as _, AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls::crypto::{CryptoProvider, aws_lc_rs};
use tokio_rustls::rustls::pki_types::pem::PemObject as _;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio_rustls::rustls::version::TLS13;
use tokio_rustls::rustls::{ClientConfig, Error, RootCertStore};
use tower::ServiceExt as _;

/// How long [`connect`] waits for a server that stays silent after the
/// handshake. The daemon's listener never does.
const VERDICT_WAIT: Duration = Duration::from_secs(1);

/// The provider for the gRPC listener and `rbgp`: aws-lc-rs, restricted to its
/// TLS 1.3 cipher suites and to `X25519MLKEM768` then P-384.
#[must_use]
pub fn provider() -> Arc<CryptoProvider> {
    let mut provider = aws_lc_rs::default_provider();
    provider
        .cipher_suites
        .retain(|suite| suite.tls13().is_some());
    provider.kx_groups = vec![
        aws_lc_rs::kx_group::X25519MLKEM768,
        aws_lc_rs::kx_group::SECP384R1,
    ];
    Arc::new(provider)
}

/// The IP certificate identity of a scoped IPv6 host, with or without URI
/// brackets. The zone selects a local interface and is not part of an IP SAN.
/// Leave other hosts and explicit certificate names to the TLS client.
#[must_use]
pub fn scoped_ipv6_identity(host: &str) -> Option<&str> {
    let host = host
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(host);
    let (ip, zone) = host.split_once('%')?;
    if zone.is_empty() || zone.contains('%') {
        return None;
    }
    ip.parse::<std::net::Ipv6Addr>().ok()?;
    Some(ip)
}

/// The gRPC client configuration for PEM material: explicit CA trust, the
/// client certificate chain and key when given, and HTTP/2 over ALPN.
///
/// # Errors
///
/// Names the input that is not usable.
pub fn client_config(ca: &[u8], identity: Option<(&[u8], &[u8])>) -> Result<ClientConfig, String> {
    let certificates = |pem, kind| {
        CertificateDer::pem_slice_iter(pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| format!("{kind}: {error}"))
    };
    let mut roots = RootCertStore::empty();
    roots.add_parsable_certificates(certificates(ca, "CA bundle")?);
    if roots.is_empty() {
        return Err("CA bundle contains no usable certificates".into());
    }
    let builder = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&TLS13])
        .map_err(|error| error.to_string())?
        .with_root_certificates(roots);
    let mut config = match identity {
        Some((chain, key)) => {
            let chain = certificates(chain, "client certificate")?;
            let key = PrivateKeyDer::from_pem_slice(key)
                .map_err(|error| format!("client private key: {error}"))?;
            builder
                .with_client_auth_cert(chain, key)
                .map_err(|error| own_certificate_error("client certificate", &error))?
        }
        None => builder.with_no_client_auth(),
    };
    config.alpn_protocols = vec![b"h2".to_vec()];
    Ok(config)
}

/// Why rustls refuses `whose` certificate at its own end. It words that as an
/// `invalid peer certificate`, and a version 1 certificate as an internal name.
#[must_use]
pub fn own_certificate_error(whose: &str, error: &Error) -> String {
    match error {
        Error::InvalidCertificate(reason) => {
            let reason = reason.to_string();
            if reason.contains("UnsupportedCertVersion") {
                format!(
                    "{whose} is not X.509 version 3: issue it again with extensions, \
                     such as subjectAltName"
                )
            } else {
                format!("{whose} is not usable: {reason}")
            }
        }
        Error::InconsistentKeys(_) => format!("{whose}/private-key mismatch: {error}"),
        error => format!("{whose}/private-key pair is not usable: {error}"),
    }
}

/// The name to verify the server certificate against: `explicit`, or the
/// endpoint's `host` without an IPv6 zone.
///
/// # Errors
///
/// Returns the reason when the name is neither a DNS name nor an IP address.
pub fn server_name(explicit: Option<&str>, host: &str) -> Result<ServerName<'static>, String> {
    let name = explicit
        .or_else(|| scoped_ipv6_identity(host))
        .unwrap_or(host);
    ServerName::try_from(name.to_string()).map_err(|error| format!("server name {name:?}: {error}"))
}

/// Dial the host and port of `uri` over TLS and wait for the server's verdict
/// on the client certificate.
///
/// The TCP part is what tonic does for an `http://` endpoint: a name with
/// addresses of both families is tried on the second family when the first does
/// not answer at once, and several addresses of one family share `timeout`. The
/// caller limits the whole call.
///
/// A TLS 1.3 client completes its handshake before the server has checked the
/// client certificate. A request sent at that point meets a closed connection,
/// which hides the server's alert: the refusal looks like a lost connection,
/// and a change looks as if the daemon may have applied it. So this waits until
/// the server's first data or session ticket shows that it accepted the
/// client. After one second of silence the connection is used as it is.
///
/// # Errors
///
/// Returns the resolver or socket error, or the TLS error with its typed
/// [`tokio_rustls::rustls::Error`] inside.
pub async fn connect(
    connector: &TlsConnector,
    name: ServerName<'static>,
    uri: Uri,
    timeout: Duration,
) -> Result<TlsStream<TcpStream>, Box<dyn std::error::Error + Send + Sync>> {
    let dialer = dialer(HttpConnector::new(), timeout);
    let tcp = dialer.oneshot(uri).await?.into_inner();
    Ok(handshake(connector, name, tcp).await?)
}

fn dialer<R>(mut http: HttpConnector<R>, timeout: Duration) -> HttpConnector<R> {
    http.set_nodelay(true);
    http.set_connect_timeout(Some(timeout));
    http
}

async fn handshake<IO: AsyncRead + AsyncWrite + Unpin>(
    connector: &TlsConnector,
    name: ServerName<'static>,
    tcp: IO,
) -> io::Result<TlsStream<IO>> {
    let mut stream = connector.connect(name, tcp).await?;
    if stream.get_ref().1.alpn_protocol() != Some(b"h2") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            Error::NoApplicationProtocol,
        ));
    }
    let verdict = poll_fn(|cx| {
        // This leaves the data in the stream for HTTP/2. No data is the end of
        // the stream: the server closed without an alert.
        let data = Pin::new(&mut stream).poll_fill_buf(cx).map(|data| {
            if data?.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "the server closed the connection after the TLS handshake",
                ));
            }
            Ok(())
        });
        if data.is_pending() && stream.get_ref().1.tls13_tickets_received() > 0 {
            return Poll::Ready(Ok(()));
        }
        data
    });
    if let Ok(refused) = tokio::time::timeout(VERDICT_WAIT, verdict).await {
        refused?;
    }
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio_rustls::rustls::NamedGroup;

    #[test]
    fn provider_is_tls13_with_the_hybrid_then_p384() {
        let provider = provider();
        assert_eq!(
            provider
                .kx_groups
                .iter()
                .map(|group| group.name())
                .collect::<Vec<_>>(),
            [NamedGroup::X25519MLKEM768, NamedGroup::secp384r1]
        );
        assert!(
            provider
                .cipher_suites
                .iter()
                .all(|suite| suite.tls13().is_some())
        );
    }

    /// `openssl x509 -req` without extensions, as OpenSSL 3.0 writes it.
    const VERSION_1: &str = "\
-----BEGIN CERTIFICATE-----
MIIBHjCBxQIUBIImAfWE5t4N0z7Mg/OFX7bD5/MwCgYIKoZIzj0EAwIwETEPMA0G
A1UEAwwGY2xpZW50MCAXDTI3MDEwMTE4NTMzNloYDzIxMjYxMjA4MTg1MzM2WjAR
MQ8wDQYDVQQDDAZjbGllbnQwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAATu/i4J
/wwLi7kF4cPeSwrYHGsvOn3mFcLnMIBsl+Avs2hDi6DF/qFU3u3kcQNSodH76IHJ
IFcWn0++0P3qFy7PMAoGCCqGSM49BAMCA0gAMEUCIB6FNFfzsFYo7tgwVLpQZPF1
ivMJSbKsnAsY4VzlVSb4AiEA5D8UM6ACIQ+KuZUk3R5vIvLZVq8v/jJ7FURkwCgv
0eQ=
-----END CERTIFICATE-----
";

    #[test]
    fn an_unusable_client_certificate_is_named() {
        let key = rcgen::KeyPair::generate().unwrap();
        let ca = rcgen::CertificateParams::default()
            .self_signed(&key)
            .unwrap()
            .pem();
        let key = key.serialize_pem();
        let error = |certificate: &str| {
            let identity = (certificate.as_bytes(), key.as_bytes());
            client_config(ca.as_bytes(), Some(identity)).unwrap_err()
        };
        assert_eq!(
            error(VERSION_1),
            "client certificate is not X.509 version 3: issue it again with extensions, \
             such as subjectAltName"
        );
        let other = rcgen::KeyPair::generate().unwrap();
        let other = rcgen::CertificateParams::default()
            .self_signed(&other)
            .unwrap();
        let mismatch = error(&other.pem());
        assert!(
            mismatch.starts_with("client certificate/private-key mismatch: "),
            "{mismatch}"
        );
        // A key that cannot be read says nothing about the certificate.
        let identity = (
            ca.as_bytes(),
            b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n".as_slice(),
        );
        let unusable = client_config(ca.as_bytes(), Some(identity)).unwrap_err();
        assert!(
            unusable.starts_with("client certificate/private-key pair is not usable: "),
            "{unusable}"
        );
    }

    /// Serve one TLS connection in memory and return the client's view of it:
    /// the time `handshake` waited and its result, with the first byte the
    /// server sent. `None` as the greeting closes the connection instead.
    async fn dial(
        tickets: usize,
        greeting: Option<&'static [u8]>,
        trusted: bool,
    ) -> (Duration, io::Result<Option<u8>>) {
        use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio_rustls::rustls::{ServerConfig, server::WebPkiClientVerifier};

        let authority = || {
            let key = KeyPair::generate().unwrap();
            let mut params = CertificateParams::default();
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            let pem = params.self_signed(&key).unwrap().pem();
            (pem, Issuer::new(params, key))
        };
        let leaf = |issuer: &Issuer<'_, KeyPair>| {
            let key = KeyPair::generate().unwrap();
            let params = CertificateParams::new(["localhost".to_owned()]).unwrap();
            let certificate = params.signed_by(&key, issuer).unwrap();
            (certificate, key)
        };
        let (ca, issuer) = authority();
        let (_, other_issuer) = authority();
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_slice(ca.as_bytes()).unwrap())
            .unwrap();
        let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider())
            .build()
            .unwrap();
        let (certificate, key) = leaf(&issuer);
        let mut server = ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&TLS13])
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(
                vec![certificate.der().clone()],
                PrivateKeyDer::from_pem_slice(key.serialize_pem().as_bytes()).unwrap(),
            )
            .unwrap();
        server.alpn_protocols = vec![b"h2".to_vec()];
        server.send_tls13_tickets = tickets;
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
        let (client_io, server_io) = tokio::io::duplex(1 << 16);
        let server = tokio::spawn(async move {
            let Ok(mut tls) = acceptor.accept(server_io).await else {
                return;
            };
            let Some(greeting) = greeting else {
                // Sends close_notify.
                return tls.shutdown().await.unwrap();
            };
            tls.write_all(greeting).await.unwrap();
            tls.flush().await.unwrap();
            // Held open until the client is done.
            let _ = tls.read(&mut [0]).await;
        });

        let (certificate, key) = leaf(if trusted { &issuer } else { &other_issuer });
        let (certificate, key) = (certificate.pem(), key.serialize_pem());
        let config = client_config(
            ca.as_bytes(),
            Some((certificate.as_bytes(), key.as_bytes())),
        )
        .unwrap();
        let name = server_name(Some("localhost"), "127.0.0.1").unwrap();
        let started = tokio::time::Instant::now();
        let stream = handshake(&Arc::new(config).into(), name, client_io).await;
        let elapsed = started.elapsed();
        let first = match stream {
            Ok(mut stream) if greeting.is_some_and(|data| !data.is_empty()) => {
                stream.read_u8().await.map(Some)
            }
            other => other.map(|_| None),
        };
        server.await.unwrap();
        (elapsed, first)
    }

    /// Paused time moves only when both ends wait for each other.
    #[tokio::test(start_paused = true)]
    async fn the_client_waits_for_the_verdict_on_its_certificate() {
        use tokio_rustls::rustls::AlertDescription;

        let (_, refused) = dial(0, Some(b"data"), false).await;
        let error = refused.unwrap_err();
        assert!(
            matches!(
                error.get_ref().and_then(|error| error.downcast_ref()),
                Some(Error::AlertReceived(
                    AlertDescription::DecryptError | AlertDescription::UnknownCA
                ))
            ),
            "{error:?}"
        );
        // The daemon's listener sends data and no ticket.
        let (elapsed, first) = dial(0, Some(b"data"), true).await;
        assert_eq!(first.unwrap(), Some(b'd'));
        assert_eq!(elapsed, Duration::ZERO);
        // A proxy that waits for the client's request sends only a ticket.
        let (elapsed, first) = dial(1, Some(b""), true).await;
        assert_eq!(first.unwrap(), None);
        assert_eq!(elapsed, Duration::ZERO);
        // A server that sends nothing at all only costs the wait.
        let (elapsed, first) = dial(0, Some(b""), true).await;
        assert_eq!(first.unwrap(), None);
        assert!(elapsed >= VERDICT_WAIT, "{elapsed:?}");
        // One that closes at once is no connection to send a request on.
        let (_, closed) = dial(0, None, true).await;
        assert_eq!(closed.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
    }

    /// An IPv6 address that drops every packet does not use up the time for a
    /// working IPv4 one.
    #[tokio::test]
    async fn a_silent_ipv6_address_does_not_block_ipv4() {
        use hyper_util::client::legacy::connect::dns::Name;
        use std::net::SocketAddr;
        use tokio::net::{TcpListener, TcpSocket};

        let ipv4 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = ipv4.local_addr().unwrap().port();
        // The kernel drops connection attempts to a full accept queue.
        let socket = TcpSocket::new_v6().unwrap();
        socket
            .bind(SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], port)))
            .unwrap();
        let silent = socket.listen(0).unwrap();
        let ipv6 = silent.local_addr().unwrap();
        let mut queued = Vec::new();
        while let Ok(stream) =
            tokio::time::timeout(Duration::from_millis(200), TcpStream::connect(ipv6)).await
        {
            queued.push(stream.unwrap());
        }

        let addresses = [ipv6, ipv4.local_addr().unwrap()];
        let resolver =
            tower::service_fn(
                move |_: Name| async move { Ok::<_, io::Error>(addresses.into_iter()) },
            );
        let http = dialer(
            HttpConnector::new_with_resolver(resolver),
            Duration::from_mins(1),
        );
        let uri = format!("http://router.example:{port}").parse().unwrap();
        let stream = tokio::time::timeout(Duration::from_secs(30), http.oneshot(uri))
            .await
            .expect("the IPv4 address answers")
            .unwrap();
        assert_eq!(stream.inner().peer_addr().unwrap(), addresses[1]);
    }

    #[tokio::test]
    async fn an_ipv6_address_keeps_its_interface() {
        let listener = tokio::net::TcpListener::bind("[::1]:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let http = dialer(HttpConnector::new(), Duration::from_secs(30));
        let uri = format!("http://[::1%1]:{port}").parse().unwrap();
        let stream = http.oneshot(uri).await.unwrap().into_inner();
        let std::net::SocketAddr::V6(peer) = stream.peer_addr().unwrap() else {
            panic!("not an IPv6 connection");
        };
        assert_eq!(peer.port(), port);
    }
}
