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

use tokio::io::AsyncBufRead as _;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls::crypto::{CryptoProvider, aws_lc_rs};
use tokio_rustls::rustls::pki_types::pem::PemObject as _;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio_rustls::rustls::version::TLS13;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};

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
                .map_err(|error| error.to_string())?
        }
        None => builder.with_no_client_auth(),
    };
    config.alpn_protocols = vec![b"h2".to_vec()];
    Ok(config)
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

/// Dial a gRPC server over TLS and wait for its verdict on the client
/// certificate.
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
/// Returns the socket error, or the TLS error with its typed
/// [`tokio_rustls::rustls::Error`] inside.
pub async fn connect(
    connector: &TlsConnector,
    name: ServerName<'static>,
    host: &str,
    port: u16,
) -> io::Result<TlsStream<TcpStream>> {
    let tcp = TcpStream::connect((host, port)).await?;
    tcp.set_nodelay(true)?;
    let mut stream = connector.connect(name, tcp).await?;
    if stream.get_ref().1.alpn_protocol() != Some(b"h2") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            tokio_rustls::rustls::Error::NoApplicationProtocol,
        ));
    }
    let verdict = poll_fn(|cx| {
        // This leaves the data in the stream for HTTP/2.
        let data = Pin::new(&mut stream).poll_fill_buf(cx).map_ok(|_| ());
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

    /// Serve one TLS connection and return the client's view of it: the time
    /// `connect` took and its result, with the first byte the server sent.
    async fn dial(
        tickets: usize,
        greeting: &'static [u8],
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
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let Ok(mut tls) = acceptor.accept(tcp).await else {
                return;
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
        let started = std::time::Instant::now();
        let stream = connect(&Arc::new(config).into(), name, "127.0.0.1", port).await;
        let elapsed = started.elapsed();
        let first = match stream {
            Ok(mut stream) if !greeting.is_empty() => stream.read_u8().await.map(Some),
            other => other.map(|_| None),
        };
        server.await.unwrap();
        (elapsed, first)
    }

    #[tokio::test]
    async fn connect_waits_for_the_verdict_on_the_client_certificate() {
        use tokio_rustls::rustls::{AlertDescription, Error};

        let (_, refused) = dial(0, b"data", false).await;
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
        let (elapsed, first) = dial(0, b"data", true).await;
        assert_eq!(first.unwrap(), Some(b'd'));
        assert!(elapsed < VERDICT_WAIT, "{elapsed:?}");
        // A proxy that waits for the client's request sends only a ticket.
        let (elapsed, first) = dial(1, b"", true).await;
        assert_eq!(first.unwrap(), None);
        assert!(elapsed < VERDICT_WAIT, "{elapsed:?}");
        // A server that sends nothing at all only costs the wait.
        let (elapsed, first) = dial(0, b"", true).await;
        assert_eq!(first.unwrap(), None);
        assert!(elapsed >= VERDICT_WAIT, "{elapsed:?}");
    }
}
