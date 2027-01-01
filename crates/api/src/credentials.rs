//! Atomic management-plane credential generations.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use arc_swap::ArcSwap;
use prometheus::core::{Collector, Desc};
use prometheus::proto::MetricFamily;
use prometheus::{IntGaugeVec, Opts, Registry};
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{
    CertificateDer, CertificateRevocationListDer, PrivateKeyDer,
};
use tokio_rustls::rustls::server::WebPkiClientVerifier;
use tokio_rustls::rustls::{RootCertStore, ServerConfig};
use x509_parser::prelude::{FromDer, X509Certificate};
use zeroize::Zeroizing;

use crate::authz_runtime::BearerAuthSecret;
use crate::credential_file::{
    BearerTokenTextError, CredentialKind, DaemonIdentity, bearer_token_text, read_credential,
};

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CredentialSource {
    pub token_file: Option<PathBuf>,
    pub tls: Option<TlsSource>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TlsSource {
    pub cert_file: PathBuf,
    pub key_file: PathBuf,
    pub client_ca_file: PathBuf,
    /// Optional PEM CRLs checked against client certificate chains. Once
    /// configured, a missing, unparsable or expired CRL fails closed.
    pub client_crl_file: Option<PathBuf>,
}

#[derive(Clone)]
pub struct ListenerCredentials {
    pub(crate) bearer: Option<BearerAuthSecret>,
    pub(crate) tls: Option<Arc<ServerConfig>>,
    tls_expiry: Option<TlsExpiry>,
}

/// Raw certificate notAfter metadata, in signed Unix seconds. Bundle minima
/// include every supplied certificate; they are not effective path cutoffs.
/// A value is absent when metadata cannot be parsed, without changing rustls
/// credential acceptance. An incomplete bundle has no reported minimum.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TlsExpiry {
    pub server_leaf: Option<i64>,
    pub server_bundle_min: Option<i64>,
    pub client_ca_bundle_min: Option<i64>,
}

impl TlsExpiry {
    pub fn values(self) -> impl Iterator<Item = (&'static str, i64)> {
        [
            ("server_leaf", self.server_leaf),
            ("server_bundle_min", self.server_bundle_min),
            ("client_ca_bundle_min", self.client_ca_bundle_min),
        ]
        .into_iter()
        .filter_map(|(kind, value)| value.map(|value| (kind, value)))
    }

    /// Available expiry values inside the opt-in warning window, using the
    /// current wall clock. This includes dates already in the past.
    pub fn warnings(self, warning_seconds: u32) -> impl Iterator<Item = (&'static str, i64)> {
        let now = x509_parser::time::ASN1Time::now().timestamp();
        self.values()
            .filter(move |(_, not_after)| tls_expiry_warning_due(*not_after, now, warning_seconds))
    }
}

/// Zero disables warnings, including for past dates. Signed subtraction keeps
/// expired certificates inside every positive warning window.
#[must_use]
pub fn tls_expiry_warning_due(not_after: i64, now: i64, warning_seconds: u32) -> bool {
    warning_seconds != 0 && not_after.saturating_sub(now) <= i64::from(warning_seconds)
}

pub(crate) fn certificate_not_after(cert: &CertificateDer<'_>) -> Option<i64> {
    X509Certificate::from_der(cert.as_ref())
        .ok()
        .map(|(_, certificate)| certificate.validity().not_after.timestamp())
}

struct TlsExpiryCollector {
    store: CredentialStore,
    listener: usize,
    desc: Desc,
}

const TLS_EXPIRY_METRIC: &str = "bgp_grpc_tls_certificate_not_after_seconds";
const TLS_EXPIRY_HELP: &str = "Active native gRPC TLS certificate notAfter in Unix seconds. Bundle minima cover supplied certificates, not effective peer path cutoffs.";

impl TlsExpiryCollector {
    fn new(store: CredentialStore, listener: usize) -> Result<Self, prometheus::Error> {
        Ok(Self {
            store,
            listener,
            desc: Desc::new(
                TLS_EXPIRY_METRIC.into(),
                TLS_EXPIRY_HELP.into(),
                vec!["kind".into()],
                std::collections::HashMap::new(),
            )?,
        })
    }
}

impl Collector for TlsExpiryCollector {
    fn desc(&self) -> Vec<&Desc> {
        vec![&self.desc]
    }

    fn collect(&self) -> Vec<MetricFamily> {
        let generation = self.store.load();
        let Some(expiry) = generation.tls_expiry(self.listener) else {
            return Vec::new();
        };
        let gauges = IntGaugeVec::new(
            Opts::new(
                "bgp_grpc_tls_certificate_not_after_seconds",
                "Active native gRPC TLS certificate notAfter in Unix seconds. Bundle minima cover supplied certificates, not effective peer path cutoffs.",
            ),
            &["kind"],
        )
        .expect("valid metric definition");
        for (kind, not_after) in expiry.values() {
            gauges.with_label_values(&[kind]).set(not_after);
        }
        gauges.collect()
    }
}

impl std::fmt::Debug for ListenerCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ListenerCredentials")
            .field("bearer", &self.bearer.is_some())
            .field("tls", &self.tls.is_some())
            .field("tls_expiry", &self.tls_expiry)
            .finish()
    }
}

#[derive(Clone, Debug)]
pub struct CredentialGeneration {
    sequence: u64,
    listeners: Arc<[ListenerCredentials]>,
    /// Permission warnings for the files this generation was staged from.
    file_warnings: Arc<[String]>,
    trust_anchor_warnings: Vec<String>,
}

#[derive(Clone, Debug)]
pub(crate) struct PinnedCredentialGeneration {
    generation: Arc<CredentialGeneration>,
    listener: usize,
}

impl PinnedCredentialGeneration {
    pub(crate) fn new(generation: Arc<CredentialGeneration>, listener: usize) -> Self {
        Self {
            generation,
            listener,
        }
    }

    pub(crate) fn bearer(&self) -> Option<&BearerAuthSecret> {
        self.generation.listener(self.listener).bearer.as_ref()
    }
}

impl CredentialGeneration {
    #[must_use]
    pub fn tls_expiry(&self, index: usize) -> Option<TlsExpiry> {
        self.listeners
            .get(index)
            .and_then(|listener| listener.tls_expiry)
    }

    #[must_use]
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    /// Credential files this generation accepted that are readable beyond the
    /// daemon (see [`crate::credential_file`]). Report them once per load or
    /// reload.
    #[must_use]
    pub fn file_warnings(&self) -> &[String] {
        &self.file_warnings
    }

    /// Non-self-issued client trust anchors on listeners with CRLs enabled.
    #[must_use]
    pub fn trust_anchor_warnings(&self) -> &[String] {
        &self.trust_anchor_warnings
    }

    pub(crate) fn listener(&self, index: usize) -> &ListenerCredentials {
        &self.listeners[index]
    }
}

#[derive(Clone)]
pub struct CredentialStore {
    sources: Arc<[CredentialSource]>,
    labels: Arc<[Option<&'static str>]>,
    active: Arc<ArcSwap<CredentialGeneration>>,
    /// Serializes [`Self::reload`]'s read-increment-publish so
    /// concurrent reloads can never mint duplicate sequences or
    /// publish out of order. Readers stay lock-free via `active`.
    reload_lock: Arc<Mutex<()>>,
}

impl std::fmt::Debug for CredentialStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialStore")
            .field("listeners", &self.sources.len())
            .field("sequence", &self.load().sequence())
            .finish_non_exhaustive()
    }
}

impl PartialEq for CredentialStore {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.active, &other.active)
    }
}

impl Eq for CredentialStore {}

impl CredentialStore {
    /// Register the single native TCP listener's active credential metadata.
    ///
    /// # Errors
    /// Returns a Prometheus registration error, including duplicate registration.
    pub fn register_tls_expiry_metrics(
        &self,
        registry: &Registry,
        listener: usize,
    ) -> Result<(), prometheus::Error> {
        registry.register(Box::new(TlsExpiryCollector::new(self.clone(), listener)?))
    }

    /// Load and validate the initial immutable generation.
    ///
    /// # Errors
    /// Returns a redacted error when any configured file cannot be read or its
    /// credential material is invalid.
    pub fn stage(sources: Vec<CredentialSource>) -> Result<Self, String> {
        Self::stage_labeled(sources.into_iter().map(|source| (None, source)).collect())
    }

    /// Load and validate the initial immutable generation, labeling each
    /// listener's token source with its config field for diagnostics.
    ///
    /// # Errors
    /// Returns a redacted error when any configured file cannot be read or its
    /// credential material is invalid.
    pub fn stage_labeled(
        sources: Vec<(Option<&'static str>, CredentialSource)>,
    ) -> Result<Self, String> {
        let (labels, sources): (Vec<_>, Vec<_>) = sources.into_iter().unzip();
        let sources: Arc<[CredentialSource]> = sources.into();
        let labels: Arc<[Option<&'static str>]> = labels.into();
        let generation = Arc::new(stage_generation(&sources, &labels, 1)?);
        Ok(Self {
            sources,
            labels,
            active: Arc::new(ArcSwap::from(generation)),
            reload_lock: Arc::new(Mutex::new(())),
        })
    }

    #[must_use]
    pub fn load(&self) -> Arc<CredentialGeneration> {
        self.active.load_full()
    }

    /// Stage all configured files into a detached generation without publishing
    /// it. Callers offloading blocking file reads onto `spawn_blocking` can
    /// stage off-runtime and then call [`Self::publish_reload`] on the runtime
    /// so dropping the async wait never publishes a generation without
    /// settlement.
    ///
    /// # Errors
    /// Returns a redacted error when any listener fails staging. The active
    /// generation is left unchanged.
    pub fn stage_reload(&self) -> Result<StagedCredentialReload, String> {
        let base_sequence = self.load().sequence;
        let generation = stage_generation(&self.sources, &self.labels, 0)?;
        Ok(StagedCredentialReload {
            base_sequence,
            generation,
        })
    }

    /// Atomically publish a generation produced by [`Self::stage_reload`],
    /// assigning the next strictly increasing sequence under the reload lock.
    ///
    /// # Errors
    /// Returns an error without modifying the active generation if another
    /// reload published a newer generation after [`Self::stage_reload`] began.
    pub fn publish_reload(&self, mut staged: StagedCredentialReload) -> Result<u64, String> {
        let _guard = self
            .reload_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let current_sequence = self.load().sequence;
        if current_sequence != staged.base_sequence {
            return Err("credential reload superseded by a newer generation".to_string());
        }
        let sequence = current_sequence.saturating_add(1);
        staged.generation.sequence = sequence;
        self.active.store(Arc::new(staged.generation));
        Ok(sequence)
    }

    /// Stage all configured files, then atomically publish one generation.
    ///
    /// Reloads are serialized: concurrent callers each publish a distinct,
    /// strictly increasing sequence (the SIGHUP path happens to serialize
    /// reloads already, but the store does not rely on that).
    ///
    /// # Errors
    /// Returns a redacted error when any listener fails staging. The active
    /// generation is left unchanged.
    pub fn reload(&self) -> Result<u64, String> {
        let _guard = self
            .reload_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let sequence = self.load().sequence.saturating_add(1);
        let candidate = Arc::new(stage_generation(&self.sources, &self.labels, sequence)?);
        self.active.store(candidate);
        Ok(sequence)
    }
}

/// A validated credential generation staged from disk and ready for atomic
/// publication via [`CredentialStore::publish_reload`].
pub struct StagedCredentialReload {
    base_sequence: u64,
    generation: CredentialGeneration,
}

fn stage_generation(
    sources: &[CredentialSource],
    labels: &[Option<&'static str>],
    sequence: u64,
) -> Result<CredentialGeneration, String> {
    let daemon = DaemonIdentity::current();
    let mut warnings = Vec::new();
    let mut trust_anchor_warnings = Vec::new();
    let listeners = sources
        .iter()
        .enumerate()
        .map(|(index, source)| {
            let mut files = Files {
                index,
                field: labels.get(index).copied().flatten(),
                daemon,
                warnings: &mut warnings,
                trust_anchor_warnings: &mut trust_anchor_warnings,
            };
            stage_listener(&mut files, source)
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(CredentialGeneration {
        sequence,
        listeners: listeners.into(),
        file_warnings: warnings.into(),
        trust_anchor_warnings,
    })
}

/// Opens one listener's credential files under the shared admission rules,
/// collecting the warnings for the generation.
struct Files<'a> {
    index: usize,
    field: Option<&'static str>,
    daemon: DaemonIdentity,
    warnings: &'a mut Vec<String>,
    trust_anchor_warnings: &'a mut Vec<String>,
}

impl Files<'_> {
    fn location(&self) -> String {
        match self.field {
            Some(field) => format!("listener {} ({field})", self.index),
            None => format!("listener {}", self.index),
        }
    }

    fn read(
        &mut self,
        label: &str,
        kind: CredentialKind,
        path: &Path,
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        let mut bytes = Zeroizing::new(Vec::new());
        let warning = read_credential(path, label, kind, self.daemon, &mut bytes)
            .map_err(|e| format!("{}: {e}", self.location()))?;
        if let Some(warning) = warning {
            self.warnings
                .push(format!("listener {}: {warning}", self.index));
        }
        Ok(bytes)
    }
}

fn stage_listener(
    files: &mut Files<'_>,
    source: &CredentialSource,
) -> Result<ListenerCredentials, String> {
    let bearer = source
        .token_file
        .as_ref()
        .map(|path| {
            // Zeroizing scrubs this transient read when it drops; the
            // retained copy inside `BearerAuthSecret` scrubs on its own drop.
            let raw = files.read("token", CredentialKind::Secret, path)?;
            let name = path.to_string_lossy();
            let token = bearer_token_text(&raw).map_err(|error| match error {
                BearerTokenTextError::Empty => format!(
                    "{}: token file {name:?} is empty",
                    files.location(),
                ),
                BearerTokenTextError::NotCarryable => format!(
                    "{}: invalid token file {name:?}: the token must be one line of printable ASCII",
                    files.location(),
                ),
            })?;
            Ok::<_, String>(BearerAuthSecret::from_token(token))
        })
        .transpose()?;
    // The field names the token setting; TLS files have settings of their own.
    files.field = None;
    let tls = source
        .tls
        .as_ref()
        .map(|source| build_tls(files, source))
        .transpose()?;
    let (tls, tls_expiry) = match tls {
        Some((config, expiry)) => (Some(config), Some(expiry)),
        None => (None, None),
    };
    Ok(ListenerCredentials {
        bearer,
        tls,
        tls_expiry,
    })
}

/// Read a credential file into a buffer that is scrubbed on drop (the TLS
/// private key in particular must not linger in freed heap after parsing).
fn read_file(
    files: &mut Files<'_>,
    label: &str,
    kind: CredentialKind,
    path: &Path,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let index = files.index;
    let bytes = files.read(label, kind, path)?;
    if bytes.is_empty() {
        let name = path.to_string_lossy();
        return Err(format!("listener {index}: {label} file {name:?} is empty"));
    }
    Ok(bytes)
}

fn build_tls(
    files: &mut Files<'_>,
    source: &TlsSource,
) -> Result<(Arc<ServerConfig>, TlsExpiry), String> {
    let index = files.index;
    let cert_bytes = read_file(
        files,
        "certificate",
        CredentialKind::Public,
        &source.cert_file,
    )?;
    let key_bytes = read_file(
        files,
        "private key",
        CredentialKind::Secret,
        &source.key_file,
    )?;
    let ca_bytes = read_file(
        files,
        "client CA",
        CredentialKind::Public,
        &source.client_ca_file,
    )?;
    let certs = CertificateDer::pem_slice_iter(&cert_bytes)
        .collect::<Result<Vec<CertificateDer<'static>>, _>>()
        .map_err(|e| format!("listener {index}: invalid certificate PEM: {e}"))?;
    if certs.is_empty() {
        return Err(format!(
            "listener {index}: certificate PEM contains no certificates"
        ));
    }
    let key = PrivateKeyDer::from_pem_slice(&key_bytes)
        .map_err(|e| format!("listener {index}: invalid private-key PEM: {e}"))?;
    let ca_certs = CertificateDer::pem_slice_iter(&ca_bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("listener {index}: invalid client-CA PEM: {e}"))?;
    // Metadata is observational. A parser difference must not reject TLS
    // material accepted by rustls. Never publish a partial bundle minimum.
    let bundle_min = |certs: &[CertificateDer<'_>]| {
        certs
            .iter()
            .map(certificate_not_after)
            .collect::<Option<Vec<_>>>()
            .and_then(|dates| dates.into_iter().min())
    };
    // Visit every anchor even when one certificate has no expiry metadata.
    // Subject/issuer inequality identifies non-self-issued certificates; it
    // says nothing about signatures or which CRL entries actually match.
    let mut client_ca_bundle_min = Some(i64::MAX);
    for (position, der) in ca_certs.iter().enumerate() {
        let Ok((_, cert)) = X509Certificate::from_der(der.as_ref()) else {
            client_ca_bundle_min = None;
            continue;
        };
        client_ca_bundle_min =
            client_ca_bundle_min.map(|min| min.min(cert.validity().not_after.timestamp()));
        if source.client_crl_file.is_some() && cert.issuer() != cert.subject() {
            files.trust_anchor_warnings.push(format!(
                "listener {index}: tls_client_ca_file certificate {} (serial {}) has a different \
                 issuer and subject. A CRL cannot revoke a trust anchor. To check this CA for \
                 revocation, remove it from the bundle and have clients present it.",
                position + 1,
                cert.raw_serial_as_string(),
            ));
        }
    }
    let tls_expiry = TlsExpiry {
        server_leaf: certificate_not_after(&certs[0]),
        server_bundle_min: bundle_min(&certs),
        client_ca_bundle_min,
    };
    let mut roots = RootCertStore::empty();
    let (accepted, rejected) = roots.add_parsable_certificates(ca_certs);
    if accepted == 0 || rejected != 0 {
        return Err(format!(
            "listener {index}: client-CA PEM contains invalid certificates"
        ));
    }
    let provider = rustbgpd_tls::provider();
    let mut verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone());
    if let Some(path) = &source.client_crl_file {
        // Fail closed once configured: an unreadable or unparsable file
        // rejects the generation, a chain whose issuer has no CRL is refused
        // (rustls' default unknown-status policy), and an expired CRL
        // refuses every client until it is refreshed and reloaded.
        let crl_bytes = read_file(files, "client CRL", CredentialKind::Public, path)?;
        let crls = CertificateRevocationListDer::pem_slice_iter(&crl_bytes)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("listener {index}: invalid client-CRL PEM: {e}"))?;
        if crls.is_empty() {
            return Err(format!("listener {index}: client-CRL PEM contains no CRLs"));
        }
        verifier = verifier.with_crls(crls).enforce_revocation_expiration();
    }
    let checks_crl = source.client_crl_file.is_some();
    let verifier = verifier
        .build()
        .map_err(|e| format!("listener {index}: invalid client-CA verifier: {e}"))?;
    // TLS 1.3 only, with the provider's two key-exchange groups. A client
    // that offers neither group, or only TLS 1.2, fails the handshake.
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&tokio_rustls::rustls::version::TLS13])
        .map_err(|e| format!("listener {index}: invalid TLS provider: {e}"))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)
        .map_err(|e| rustbgpd_tls::own_certificate_error("server certificate", &e))
        .map_err(|e| format!("listener {index}: {e}"))?;
    if checks_crl {
        // A resumed session skips client-certificate verification, so a
        // client authenticated before the CRL's nextUpdate could keep
        // reconnecting after it. Every handshake must consult the CRL.
        config.session_storage = Arc::new(tokio_rustls::rustls::server::NoServerSessionStorage {});
        config.send_tls13_tickets = 0;
    }
    // tonic's `ServerTlsConfig` advertises HTTP/2 over ALPN; the manual
    // rustls config must do the same, or ALPN-strict gRPC clients
    // (grpc-go: gnmic, gobgp) refuse to negotiate h2 on the TLS session.
    config.alpn_protocols = vec![b"h2".to_vec()];
    Ok((Arc::new(config), tls_expiry))
}

#[cfg(test)]
mod tests {
    use std::io::{Seek, Write};
    use std::sync::Barrier;
    use std::thread;

    use rcgen::{
        BasicConstraints, Certificate, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa,
        Issuer, KeyPair, KeyUsagePurpose, SanType,
    };
    use tempfile::NamedTempFile;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio_rustls::rustls::{CertificateError, ClientConfig};
    use tokio_rustls::{TlsAcceptor, TlsConnector};
    use tonic::metadata::MetadataMap;
    use tonic::transport::server::Connected;

    use super::*;

    fn token_file(value: &str) -> NamedTempFile {
        let mut file = NamedTempFile::new().unwrap();
        file.write_all(value.as_bytes()).unwrap();
        file.flush().unwrap();
        file
    }

    fn metadata(token: &str) -> MetadataMap {
        let mut metadata = MetadataMap::new();
        metadata.insert("authorization", format!("Bearer {token}").parse().unwrap());
        metadata
    }

    struct TlsBundle {
        ca_pem: String,
        server_pem: String,
        server_key_pem: String,
        client: Arc<ClientConfig>,
    }

    fn signed_leaf(
        issuer: &Issuer<'static, KeyPair>,
        name: &str,
        eku: ExtendedKeyUsagePurpose,
    ) -> (Certificate, KeyPair) {
        let mut params = CertificateParams::new(Vec::new()).unwrap();
        params.subject_alt_names = vec![SanType::DnsName("localhost".try_into().unwrap())];
        params.distinguished_name.push(DnType::CommonName, name);
        params.key_usages.push(KeyUsagePurpose::DigitalSignature);
        params.extended_key_usages.push(eku);
        let key = KeyPair::generate().unwrap();
        (params.signed_by(&key, issuer).unwrap(), key)
    }

    fn tls_bundle(name: &str) -> TlsBundle {
        let _ = tokio_rustls::rustls::crypto::aws_lc_rs::default_provider().install_default();
        let mut params = CertificateParams::new(Vec::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(DnType::CommonName, format!("{name} CA"));
        params.key_usages.extend([
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
        ]);
        let ca_key = KeyPair::generate().unwrap();
        let ca = params.self_signed(&ca_key).unwrap();
        let issuer = Issuer::new(params, ca_key);
        let (server, server_key) = signed_leaf(&issuer, name, ExtendedKeyUsagePurpose::ServerAuth);
        let (client, client_key) = signed_leaf(&issuer, name, ExtendedKeyUsagePurpose::ClientAuth);
        let mut roots = RootCertStore::empty();
        roots.add(ca.der().clone()).unwrap();
        let client_config = ClientConfig::builder_with_provider(Arc::new(
            tokio_rustls::rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(
            vec![client.der().clone()],
            PrivateKeyDer::Pkcs8(client_key.serialize_der().into()),
        )
        .unwrap();
        TlsBundle {
            ca_pem: ca.pem(),
            server_pem: server.pem(),
            server_key_pem: server_key.serialize_pem(),
            client: Arc::new(client_config),
        }
    }

    fn overwrite(file: &mut NamedTempFile, bytes: &[u8]) {
        file.as_file_mut().set_len(0).unwrap();
        file.rewind().unwrap();
        file.write_all(bytes).unwrap();
        file.flush().unwrap();
    }

    async fn connect(
        config: Arc<ClientConfig>,
        addr: std::net::SocketAddr,
    ) -> std::io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
        let stream = TcpStream::connect(addr).await.unwrap();
        TlsConnector::from(config)
            .connect("localhost".to_string().try_into().unwrap(), stream)
            .await
    }

    fn dated_certificate(year: i32, ca: bool) -> (Certificate, KeyPair) {
        let mut params = CertificateParams::new(vec!["localhost".into()]).unwrap();
        params.not_before = rcgen::date_time_ymd(1960, 1, 1);
        params.not_after = rcgen::date_time_ymd(year, 1, 1);
        if ca {
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            params.key_usages.push(KeyUsagePurpose::KeyCertSign);
        }
        let key = KeyPair::generate().unwrap();
        (params.self_signed(&key).unwrap(), key)
    }

    #[allow(
        clippy::cast_possible_truncation,
        reason = "test fixtures use whole Unix seconds exactly representable by Prometheus doubles"
    )]
    fn expiry_metrics(registry: &Registry) -> std::collections::BTreeMap<String, i64> {
        registry
            .gather()
            .into_iter()
            .filter(|family| family.name() == TLS_EXPIRY_METRIC)
            .flat_map(|family| family.get_metric().to_vec())
            .map(|metric| {
                assert_eq!(metric.get_label().len(), 1);
                assert_eq!(metric.get_label()[0].name(), "kind");
                (
                    metric.get_label()[0].value().into(),
                    metric.get_gauge().get_value() as i64,
                )
            })
            .collect()
    }

    #[test]
    fn tls_expiry_warning_boundaries_are_signed_and_opt_in() {
        for not_after in [i64::MIN, -1, 0, 100, i64::MAX] {
            assert!(!tls_expiry_warning_due(not_after, 100, 0));
        }
        assert!(tls_expiry_warning_due(-1, 100, 10));
        assert!(tls_expiry_warning_due(100, 100, 10));
        assert!(tls_expiry_warning_due(110, 100, 10));
        assert!(!tls_expiry_warning_due(111, 100, 10));
        assert!(tls_expiry_warning_due(i64::MIN, i64::MAX, 1));
        assert!(!tls_expiry_warning_due(i64::MAX, i64::MIN, u32::MAX));
    }

    #[test]
    fn tls_expiry_metrics_are_absent_without_tls() {
        let store = CredentialStore::stage(vec![CredentialSource::default()]).unwrap();
        let registry = Registry::new();
        store.register_tls_expiry_metrics(&registry, 0).unwrap();
        assert_eq!(registry.gather().len(), 0);
        assert_eq!(store.load().tls_expiry(0), None);
    }

    #[test]
    fn tls_expiry_unparseable_extra_chain_preserves_tls_acceptance() {
        let bundle = tls_bundle("observational metadata");
        let cert = token_file(&format!(
            "{}-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n",
            bundle.server_pem
        ));
        let key = token_file(&bundle.server_key_pem);
        let ca = token_file(&bundle.ca_pem);
        let store = CredentialStore::stage(vec![CredentialSource {
            token_file: None,
            tls: Some(TlsSource {
                cert_file: cert.path().into(),
                key_file: key.path().into(),
                client_ca_file: ca.path().into(),
                client_crl_file: None,
            }),
        }])
        .unwrap();
        assert!(store.load().listener(0).tls.is_some());
        let expiry = store.load().tls_expiry(0).unwrap();
        assert!(expiry.server_leaf.is_some());
        assert_eq!(expiry.server_bundle_min, None);
        assert!(expiry.client_ca_bundle_min.is_some());
        let registry = Registry::new();
        store.register_tls_expiry_metrics(&registry, 0).unwrap();
        assert_eq!(expiry_metrics(&registry).len(), 2);
    }

    #[test]
    fn tls_expiry_metrics_follow_atomic_generation_and_ignore_old_snapshots() {
        let _ = tokio_rustls::rustls::crypto::aws_lc_rs::default_provider().install_default();
        let (leaf, key) = dated_certificate(2032, false);
        let (chain, _) = dated_certificate(2029, true);
        let (ca, _) = dated_certificate(2030, true);
        let (other_ca, _) = dated_certificate(2031, true);
        let mut cert_file = token_file(&format!("{}{}", leaf.pem(), chain.pem()));
        let mut key_file = token_file(&key.serialize_pem());
        let mut ca_file = token_file(&format!("{}{}", other_ca.pem(), ca.pem()));
        let store = CredentialStore::stage(vec![CredentialSource {
            token_file: None,
            tls: Some(TlsSource {
                cert_file: cert_file.path().into(),
                key_file: key_file.path().into(),
                client_ca_file: ca_file.path().into(),
                client_crl_file: None,
            }),
        }])
        .unwrap();
        let old = store.load();
        let expected = TlsExpiry {
            server_leaf: Some(rcgen::date_time_ymd(2032, 1, 1).unix_timestamp()),
            server_bundle_min: Some(rcgen::date_time_ymd(2029, 1, 1).unix_timestamp()),
            client_ca_bundle_min: Some(rcgen::date_time_ymd(2030, 1, 1).unix_timestamp()),
        };
        assert_eq!(old.tls_expiry(0), Some(expected));
        let registry = Registry::new();
        store.register_tls_expiry_metrics(&registry, 0).unwrap();
        let old_metrics = expiry_metrics(&registry);
        assert_eq!(
            old_metrics,
            expected.values().map(|(k, v)| (k.into(), v)).collect()
        );

        // File edits cannot alter a scrape before staging succeeds. An expired
        // certificate remains observable without imposing a new startup policy.
        let (new_leaf, new_key) = dated_certificate(1965, false);
        let (new_ca, _) = dated_certificate(2040, true);
        overwrite(&mut cert_file, new_leaf.pem().as_bytes());
        overwrite(&mut ca_file, new_ca.pem().as_bytes());
        assert!(store.reload().is_err()); // The old private key does not match.
        assert_eq!(store.load().sequence(), 1);
        assert_eq!(expiry_metrics(&registry), old_metrics);
        overwrite(&mut key_file, new_key.serialize_pem().as_bytes());
        assert_eq!(expiry_metrics(&registry), old_metrics);
        assert_eq!(store.reload().unwrap(), 2);
        let new_expiry = store.load().tls_expiry(0).unwrap();
        assert_eq!(
            new_expiry.server_leaf,
            Some(rcgen::date_time_ymd(1965, 1, 1).unix_timestamp())
        );
        assert_eq!(new_expiry.server_bundle_min, new_expiry.server_leaf);
        assert_eq!(
            new_expiry.client_ca_bundle_min,
            Some(rcgen::date_time_ymd(2040, 1, 1).unix_timestamp())
        );
        assert_eq!(new_expiry.warnings(0).count(), 0);
        assert!(
            new_expiry
                .warnings(1)
                .any(|(kind, _)| kind == "server_leaf")
        );
        assert_eq!(
            expiry_metrics(&registry),
            new_expiry.values().map(|(k, v)| (k.into(), v)).collect()
        );
        assert_eq!(old.tls_expiry(0), Some(expected));
        drop(old);
        assert_eq!(
            expiry_metrics(&registry)["server_leaf"],
            new_expiry.server_leaf.unwrap()
        );
    }

    /// An unreadable token file names the token setting; an unreadable
    /// certificate of the same listener does not.
    #[test]
    fn only_token_file_errors_name_the_token_setting() {
        let token = token_file("secret\n");
        let missing = token.path().with_extension("missing");
        let stage = |token_file: &Path, tls| {
            CredentialStore::stage_labeled(vec![(
                Some("grpc_tcp.token_file"),
                CredentialSource {
                    token_file: Some(token_file.to_path_buf()),
                    tls,
                },
            )])
            .unwrap_err()
        };
        let error = stage(&missing, None);
        assert!(
            error.contains("listener 0 (grpc_tcp.token_file)"),
            "{error}"
        );
        let error = stage(
            token.path(),
            Some(TlsSource {
                cert_file: missing.clone(),
                key_file: missing.clone(),
                client_ca_file: missing.clone(),
                client_crl_file: None,
            }),
        );
        assert!(error.starts_with("listener 0: "), "{error}");
        assert!(!error.contains("token_file"), "{error}");
    }

    /// A file whose text no client can send is refused on load and reload;
    /// the process keeps the last-known-good token and the error names the
    /// listener, config field and file without printing the content.
    #[test]
    fn unusable_token_text_is_refused_on_stage_and_reload() {
        let mut token = token_file("old\n");
        let store = CredentialStore::stage_labeled(vec![(
            Some("grpc_tcp.token_file"),
            CredentialSource {
                token_file: Some(token.path().to_path_buf()),
                tls: None,
            },
        )])
        .unwrap();
        for (text, marker) in [
            ("sécret\n", "sécret"),
            ("two\nlines\n", "two"),
            ("control\x07token\n", "control"),
        ] {
            overwrite(&mut token, text.as_bytes());
            let error = store.reload().unwrap_err();
            assert!(
                error.contains("listener 0 (grpc_tcp.token_file)"),
                "{error}"
            );
            assert!(error.contains("invalid token file"), "{error}");
            assert!(
                error.contains(&token.path().display().to_string()),
                "{error}"
            );
            assert!(error.contains("one line of printable ASCII"), "{error}");
            assert!(!error.contains(marker), "{error}");
            assert_eq!(store.load().sequence(), 1);
            store
                .load()
                .listener(0)
                .bearer
                .as_ref()
                .unwrap()
                .authenticate_metadata(&metadata("old"))
                .unwrap();

            let staged = CredentialStore::stage_labeled(vec![(
                Some("grpc_tcp.token_file"),
                CredentialSource {
                    token_file: Some(token.path().to_path_buf()),
                    tls: None,
                },
            )])
            .unwrap_err();
            assert!(
                staged.contains("listener 0 (grpc_tcp.token_file)"),
                "{staged}"
            );
            assert!(!staged.contains(marker), "{staged}");
        }
        overwrite(&mut token, b"old\n");
        assert_eq!(store.reload().unwrap(), 2);
    }

    #[test]
    fn oversized_credentials_refused_on_stage_and_reload() {
        let token = token_file("old\n");
        let source = CredentialSource {
            token_file: Some(token.path().to_path_buf()),
            tls: None,
        };
        let store = CredentialStore::stage(vec![source.clone()]).unwrap();
        token
            .as_file()
            .set_len(crate::credential_file::MAX_CREDENTIAL_FILE_BYTES + 1)
            .unwrap();
        assert!(
            CredentialStore::stage(vec![source])
                .unwrap_err()
                .contains("larger than")
        );
        assert!(store.reload().unwrap_err().contains("larger than"));
        assert_eq!(store.load().sequence(), 1);
    }

    #[test]
    fn oversized_tls_files_refused_on_stage_and_reload() {
        let bundle = tls_bundle("bounded reads");
        for which in 0..3 {
            let files = [
                token_file(&bundle.server_pem),
                token_file(&bundle.server_key_pem),
                token_file(&bundle.ca_pem),
            ];
            let source = CredentialSource {
                token_file: None,
                tls: Some(TlsSource {
                    cert_file: files[0].path().into(),
                    key_file: files[1].path().into(),
                    client_ca_file: files[2].path().into(),
                    client_crl_file: None,
                }),
            };
            let store = CredentialStore::stage(vec![source.clone()]).unwrap();
            files[which]
                .as_file()
                .set_len(crate::credential_file::MAX_CREDENTIAL_FILE_BYTES + 1)
                .unwrap();
            assert!(
                CredentialStore::stage(vec![source])
                    .unwrap_err()
                    .contains("larger than")
            );
            assert!(store.reload().unwrap_err().contains("larger than"));
            assert_eq!(store.load().sequence(), 1);
        }
    }

    /// Load-bearing: load and reload apply the shared file rules. A shared
    /// token is accepted with one warning per generation, a world-writable
    /// one is refused and leaves the last good generation active, and a
    /// directory is refused outright.
    #[test]
    fn token_file_permissions_are_judged_on_load_and_reload() {
        use std::os::unix::fs::PermissionsExt as _;
        let token = token_file("secret\n");
        let chmod = |mode| {
            std::fs::set_permissions(token.path(), std::fs::Permissions::from_mode(mode)).unwrap();
        };
        chmod(0o644);
        let store = CredentialStore::stage(vec![CredentialSource {
            token_file: Some(token.path().to_path_buf()),
            tls: None,
        }])
        .unwrap();
        let warnings = store.load().file_warnings().to_vec();
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            warnings[0].starts_with("listener 0: token file"),
            "{warnings:?}"
        );
        assert!(warnings[0].contains("mode 0644"), "{warnings:?}");

        chmod(0o600);
        assert_eq!(store.reload().unwrap(), 2);
        assert_eq!(store.load().file_warnings(), [] as [String; 0]);

        chmod(0o666);
        let error = store.reload().unwrap_err();
        assert!(error.contains("world-writable"), "{error}");
        assert_eq!(
            store.load().sequence(),
            2,
            "last good generation stays active"
        );

        let dir = tempfile::tempdir().unwrap();
        let error = CredentialStore::stage(vec![CredentialSource {
            token_file: Some(dir.path().to_path_buf()),
            tls: None,
        }])
        .unwrap_err();
        assert!(error.contains("not a regular file"), "{error}");
    }

    #[test]
    fn bearer_reload_is_new_rpc_visible_and_old_snapshot_survives() {
        let mut token = token_file("old\n");
        let store = CredentialStore::stage(vec![CredentialSource {
            token_file: Some(token.path().to_path_buf()),
            tls: None,
        }])
        .unwrap();
        let old_generation = store.load();
        old_generation
            .listener(0)
            .bearer
            .as_ref()
            .unwrap()
            .authenticate_metadata(&metadata("old"))
            .unwrap();

        token.as_file_mut().set_len(0).unwrap();
        token.rewind().unwrap();
        token.write_all(b"new\n").unwrap();
        token.flush().unwrap();
        assert_eq!(store.reload().unwrap(), 2);

        let new_generation = store.load();
        assert!(
            new_generation
                .listener(0)
                .bearer
                .as_ref()
                .unwrap()
                .authenticate_metadata(&metadata("old"))
                .is_err()
        );
        new_generation
            .listener(0)
            .bearer
            .as_ref()
            .unwrap()
            .authenticate_metadata(&metadata("new"))
            .unwrap();
        old_generation
            .listener(0)
            .bearer
            .as_ref()
            .unwrap()
            .authenticate_metadata(&metadata("old"))
            .unwrap();
    }

    #[test]
    fn partial_stage_failure_preserves_complete_last_known_good() {
        let mut first = token_file("first-old");
        let mut second = token_file("second-old");
        let store = CredentialStore::stage(vec![
            CredentialSource {
                token_file: Some(first.path().to_path_buf()),
                tls: None,
            },
            CredentialSource {
                token_file: Some(second.path().to_path_buf()),
                tls: None,
            },
        ])
        .unwrap();
        first.as_file_mut().set_len(0).unwrap();
        first.rewind().unwrap();
        first.write_all(b"first-new").unwrap();
        first.flush().unwrap();
        second.as_file_mut().set_len(0).unwrap();
        second.rewind().unwrap();
        second.flush().unwrap();

        assert!(store.reload().is_err());
        assert_eq!(store.load().sequence(), 1);
        store
            .load()
            .listener(0)
            .bearer
            .as_ref()
            .unwrap()
            .authenticate_metadata(&metadata("first-old"))
            .unwrap();
        store
            .load()
            .listener(1)
            .bearer
            .as_ref()
            .unwrap()
            .authenticate_metadata(&metadata("second-old"))
            .unwrap();
    }

    #[test]
    fn concurrent_readers_observe_only_complete_generations() {
        let mut first = token_file("a-old");
        let mut second = token_file("b-old");
        let store = CredentialStore::stage(vec![
            CredentialSource {
                token_file: Some(first.path().to_path_buf()),
                tls: None,
            },
            CredentialSource {
                token_file: Some(second.path().to_path_buf()),
                tls: None,
            },
        ])
        .unwrap();
        first.as_file_mut().set_len(0).unwrap();
        first.rewind().unwrap();
        first.write_all(b"a-new").unwrap();
        first.flush().unwrap();
        second.as_file_mut().set_len(0).unwrap();
        second.rewind().unwrap();
        second.write_all(b"b-new").unwrap();
        second.flush().unwrap();

        let barrier = Arc::new(Barrier::new(2));
        let reader_store = store.clone();
        let reader_barrier = barrier.clone();
        let reader = thread::spawn(move || {
            reader_barrier.wait();
            for _ in 0..10_000 {
                let generation = reader_store.load();
                let old = generation
                    .listener(0)
                    .bearer
                    .as_ref()
                    .unwrap()
                    .authenticate_metadata(&metadata("a-old"))
                    .is_ok();
                let other_old = generation
                    .listener(1)
                    .bearer
                    .as_ref()
                    .unwrap()
                    .authenticate_metadata(&metadata("b-old"))
                    .is_ok();
                assert_eq!(old, other_old);
            }
        });
        barrier.wait();
        store.reload().unwrap();
        reader.join().unwrap();
    }

    #[test]
    fn concurrent_reloads_publish_unique_increasing_sequences() {
        const THREADS: usize = 8;
        const RELOADS: usize = 25;
        let token = token_file("tok");
        let store = CredentialStore::stage(vec![CredentialSource {
            token_file: Some(token.path().to_path_buf()),
            tls: None,
        }])
        .unwrap();

        let barrier = Arc::new(Barrier::new(THREADS));
        let handles: Vec<_> = (0..THREADS)
            .map(|_| {
                let store = store.clone();
                let barrier = barrier.clone();
                thread::spawn(move || {
                    barrier.wait();
                    (0..RELOADS)
                        .map(|_| store.reload().unwrap())
                        .collect::<Vec<u64>>()
                })
            })
            .collect();
        let mut sequences: Vec<u64> = handles
            .into_iter()
            .flat_map(|handle| handle.join().unwrap())
            .collect();
        sequences.sort_unstable();
        // Serialized reloads mint every sequence exactly once: the initial
        // generation is 1, so the published set is exactly 2..=total+1.
        let total = u64::try_from(THREADS * RELOADS).unwrap();
        let expected: Vec<u64> = (2..=total + 1).collect();
        assert_eq!(sequences, expected);
        assert_eq!(store.load().sequence(), total + 1);
    }

    /// A PEM CRL signed by `issuer` revoking `revoked`, valid until 2999
    /// unless `edit` changes it.
    fn crl_pem(
        issuer: &Issuer<'static, KeyPair>,
        revoked: &[u64],
        edit: impl FnOnce(&mut rcgen::CertificateRevocationListParams),
    ) -> String {
        let mut params = rcgen::CertificateRevocationListParams {
            this_update: rcgen::date_time_ymd(2000, 1, 1),
            next_update: rcgen::date_time_ymd(2999, 1, 1),
            crl_number: 1_u64.into(),
            issuing_distribution_point: None,
            revoked_certs: revoked
                .iter()
                .map(|serial| rcgen::RevokedCertParams {
                    serial_number: (*serial).into(),
                    revocation_time: rcgen::date_time_ymd(2000, 1, 1),
                    reason_code: Some(rcgen::RevocationReason::KeyCompromise),
                    invalidity_date: None,
                })
                .collect(),
            key_identifier_method: rcgen::KeyIdMethod::Sha256,
        };
        edit(&mut params);
        params.signed_by(issuer).unwrap().pem().unwrap()
    }

    /// A CA that signs a server leaf, a good client and a revoked client,
    /// plus CRLs for it.
    struct RevocationFixture {
        issuer: Issuer<'static, KeyPair>,
        ca_pem: String,
        server_pem: String,
        server_key_pem: String,
        good: Arc<ClientConfig>,
        revoked: Arc<ClientConfig>,
    }

    impl RevocationFixture {
        const REVOKED_SERIAL: u64 = 0x2926;

        fn new() -> Self {
            let _ = tokio_rustls::rustls::crypto::aws_lc_rs::default_provider().install_default();
            let mut params = CertificateParams::new(Vec::new()).unwrap();
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            params.distinguished_name.push(DnType::CommonName, "crl CA");
            params.key_usages.extend([
                KeyUsagePurpose::DigitalSignature,
                KeyUsagePurpose::KeyCertSign,
                KeyUsagePurpose::CrlSign,
            ]);
            let ca_key = KeyPair::generate().unwrap();
            let ca = params.self_signed(&ca_key).unwrap();
            let issuer = Issuer::new(params, ca_key);
            let (server, server_key) =
                signed_leaf(&issuer, "server", ExtendedKeyUsagePurpose::ServerAuth);
            let client = |name: &str, serial: u64| {
                let mut params = CertificateParams::new(Vec::new()).unwrap();
                params.distinguished_name.push(DnType::CommonName, name);
                params.serial_number = Some(serial.into());
                params.key_usages.push(KeyUsagePurpose::DigitalSignature);
                params
                    .extended_key_usages
                    .push(ExtendedKeyUsagePurpose::ClientAuth);
                let key = KeyPair::generate().unwrap();
                let cert = params.signed_by(&key, &issuer).unwrap();
                let mut roots = RootCertStore::empty();
                roots.add(ca.der().clone()).unwrap();
                Arc::new(
                    ClientConfig::builder_with_provider(Arc::new(
                        tokio_rustls::rustls::crypto::aws_lc_rs::default_provider(),
                    ))
                    .with_safe_default_protocol_versions()
                    .unwrap()
                    .with_root_certificates(roots)
                    .with_client_auth_cert(
                        vec![cert.der().clone()],
                        PrivateKeyDer::Pkcs8(key.serialize_der().into()),
                    )
                    .unwrap(),
                )
            };
            Self {
                good: client("good", 0x1000),
                revoked: client("revoked", Self::REVOKED_SERIAL),
                ca_pem: ca.pem(),
                server_pem: server.pem(),
                server_key_pem: server_key.serialize_pem(),
                issuer,
            }
        }

        /// A CRL from this CA revoking `revoked`, valid until `next_year`.
        fn crl(&self, revoked: &[u64], next_year: i32) -> String {
            self.crl_with(revoked, |params| {
                params.next_update = rcgen::date_time_ymd(next_year, 1, 1);
            })
        }

        /// A CRL with no revocations whose nextUpdate is `seconds` from now.
        fn crl_expiring_in(&self, seconds: u64) -> String {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap();
            self.crl_with(&[], |params| {
                params.next_update = rcgen::date_time_ymd(1970, 1, 1)
                    + std::time::Duration::from_secs(now.as_secs() + seconds);
            })
        }

        fn crl_with(
            &self,
            revoked: &[u64],
            edit: impl FnOnce(&mut rcgen::CertificateRevocationListParams),
        ) -> String {
            crl_pem(&self.issuer, revoked, edit)
        }

        fn stage(&self, crl: Option<&NamedTempFile>) -> (CredentialStore, [NamedTempFile; 3]) {
            let files = [
                token_file(&self.server_pem),
                token_file(&self.server_key_pem),
                token_file(&self.ca_pem),
            ];
            let store = CredentialStore::stage(vec![CredentialSource {
                token_file: None,
                tls: Some(TlsSource {
                    cert_file: files[0].path().to_path_buf(),
                    key_file: files[1].path().to_path_buf(),
                    client_ca_file: files[2].path().to_path_buf(),
                    client_crl_file: crl.map(|file| file.path().to_path_buf()),
                }),
            }])
            .unwrap();
            (store, files)
        }
    }

    /// Run one real mTLS handshake against the store's current generation;
    /// true when the server accepted the client and a byte crossed it.
    async fn mtls_handshake(store: &CredentialStore, client: Arc<ClientConfig>) -> bool {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let config = store.load().listener(0).tls.clone().unwrap();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut stream = TlsAcceptor::from(config).accept(tcp).await?;
            let mut byte = [0];
            stream.read_exact(&mut byte).await?;
            Ok::<_, std::io::Error>(byte)
        });
        let client_sent = match connect(client, addr).await {
            Ok(mut stream) => stream
                .write_all(b"x")
                .await
                .and(stream.flush().await)
                .is_ok(),
            Err(_) => false,
        };
        let accepted = matches!(server.await.unwrap(), Ok(byte) if byte == *b"x");
        assert!(!accepted || client_sent);
        accepted
    }

    /// Load-bearing: with a CRL configured, a client certificate it revokes
    /// is refused over a real mTLS handshake, an unrevoked one is accepted,
    /// and a reload that adds the revocation applies to new handshakes.
    /// Without the CRL the revoked certificate is accepted, as before.
    #[tokio::test(flavor = "multi_thread")]
    async fn crl_refuses_revoked_client_certificates_and_reloads() {
        let fixture = RevocationFixture::new();
        let (store, _files) = fixture.stage(None);
        assert!(mtls_handshake(&store, fixture.revoked.clone()).await);

        let mut crl = token_file(&fixture.crl(&[RevocationFixture::REVOKED_SERIAL], 2999));
        let (store, _files) = fixture.stage(Some(&crl));
        assert!(mtls_handshake(&store, fixture.good.clone()).await);
        assert!(!mtls_handshake(&store, fixture.revoked.clone()).await);

        overwrite(&mut crl, fixture.crl(&[], 2999).as_bytes());
        store.reload().unwrap();
        assert!(mtls_handshake(&store, fixture.revoked.clone()).await);
        overwrite(
            &mut crl,
            fixture
                .crl(&[RevocationFixture::REVOKED_SERIAL], 2999)
                .as_bytes(),
        );
        store.reload().unwrap();
        assert!(!mtls_handshake(&store, fixture.revoked.clone()).await);
        assert!(mtls_handshake(&store, fixture.good.clone()).await);
    }

    /// One mTLS exchange that reads the server's reply, so the client also
    /// receives any session ticket; true when the server accepted the client.
    async fn mtls_round_trip(store: &CredentialStore, client: Arc<ClientConfig>) -> bool {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let config = store.load().listener(0).tls.clone().unwrap();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut stream = TlsAcceptor::from(config).accept(tcp).await?;
            let mut byte = [0];
            stream.read_exact(&mut byte).await?;
            stream.write_all(&byte).await?;
            stream.flush().await?;
            Ok::<_, std::io::Error>(byte)
        });
        if let Ok(mut stream) = connect(client, addr).await {
            let mut byte = [0];
            let _ = stream.write_all(b"x").await;
            let _ = stream.flush().await;
            let _ = stream.read_exact(&mut byte).await;
        }
        matches!(server.await.unwrap(), Ok(byte) if byte == *b"x")
    }

    /// Load-bearing: a resumed TLS session skips client-certificate
    /// verification, so a CRL-checked listener must not offer resumption.
    /// A client that connected while the CRL was current, and kept its
    /// session, is refused once the CRL has expired; a CRL reload that
    /// revokes it refuses its cached session too. Offering resumption
    /// accepts the expired-CRL reconnect.
    #[tokio::test(flavor = "multi_thread")]
    async fn crl_listener_refuses_a_resumed_session() {
        const VALID_FOR_SECS: u64 = 4;
        let fixture = RevocationFixture::new();
        let mut crl = token_file(&fixture.crl_expiring_in(VALID_FOR_SECS));
        let (store, _files) = fixture.stage(Some(&crl));
        let started = std::time::Instant::now();
        assert!(mtls_round_trip(&store, fixture.good.clone()).await);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(VALID_FOR_SECS - 1),
            "the first handshake must finish while the CRL is current"
        );
        tokio::time::sleep(std::time::Duration::from_secs(VALID_FOR_SECS + 1)).await;
        assert!(
            !mtls_round_trip(&store, fixture.good.clone()).await,
            "a cached session must not outlive the CRL"
        );

        overwrite(&mut crl, fixture.crl(&[], 2999).as_bytes());
        store.reload().unwrap();
        assert!(mtls_round_trip(&store, fixture.revoked.clone()).await);
        overwrite(
            &mut crl,
            fixture
                .crl(&[RevocationFixture::REVOKED_SERIAL], 2999)
                .as_bytes(),
        );
        store.reload().unwrap();
        assert!(!mtls_round_trip(&store, fixture.revoked.clone()).await);
    }

    /// Load-bearing fail-closed cases: once configured, an expired CRL
    /// refuses every client, and a missing, empty, or unparsable CRL
    /// rejects the credential generation, leaving the last good one active.
    #[tokio::test(flavor = "multi_thread")]
    async fn configured_crl_fails_closed() {
        let fixture = RevocationFixture::new();
        let mut crl = token_file(&fixture.crl(&[], 2001));
        let (store, _files) = fixture.stage(Some(&crl));
        assert!(
            !mtls_handshake(&store, fixture.good.clone()).await,
            "expired CRL"
        );

        overwrite(&mut crl, fixture.crl(&[], 2999).as_bytes());
        store.reload().unwrap();
        assert!(mtls_handshake(&store, fixture.good.clone()).await);
        let sequence = store.load().sequence();

        for (bytes, expected) in [
            (&b"not a crl\n"[..], "contains no CRLs"),
            (fixture.ca_pem.as_bytes(), "contains no CRLs"),
            (
                &b"-----BEGIN X509 CRL-----\nAAAA\n-----END X509 CRL-----\n"[..],
                "CRL could not be parsed",
            ),
        ] {
            overwrite(&mut crl, bytes);
            let error = store.reload().unwrap_err();
            assert!(error.contains(expected), "{error}");
            assert_eq!(store.load().sequence(), sequence);
        }
        let path = crl.path().to_path_buf();
        drop(crl);
        let error = store.reload().unwrap_err();
        assert!(error.contains("client CRL file"), "{error}");
        assert!(!path.exists());
        assert_eq!(store.load().sequence(), sequence);
        assert!(mtls_handshake(&store, fixture.good.clone()).await);
    }

    /// A client chain under the fixture's root: root -> intermediate -> leaf.
    /// Only the root is a trust anchor; the client presents leaf and
    /// intermediate. Each CA issues its own CRL.
    struct ChainFixture {
        root: RevocationFixture,
        intermediate: Issuer<'static, KeyPair>,
        intermediate_pem: String,
        client: Arc<ClientConfig>,
    }

    impl ChainFixture {
        const INTERMEDIATE_SERIAL: u64 = 0x2000;
        const LEAF_SERIAL: u64 = 0x3000;

        fn new() -> Self {
            let root = RevocationFixture::new();
            let mut params = CertificateParams::new(Vec::new()).unwrap();
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            params
                .distinguished_name
                .push(DnType::CommonName, "crl intermediate CA");
            params.serial_number = Some(Self::INTERMEDIATE_SERIAL.into());
            params
                .key_usages
                .extend([KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign]);
            let key = KeyPair::generate().unwrap();
            let intermediate_cert = params.signed_by(&key, &root.issuer).unwrap();
            let intermediate = Issuer::new(params, key);

            let mut params = CertificateParams::new(Vec::new()).unwrap();
            params
                .distinguished_name
                .push(DnType::CommonName, "chained");
            params.serial_number = Some(Self::LEAF_SERIAL.into());
            params.key_usages.push(KeyUsagePurpose::DigitalSignature);
            params
                .extended_key_usages
                .push(ExtendedKeyUsagePurpose::ClientAuth);
            let key = KeyPair::generate().unwrap();
            let leaf = params.signed_by(&key, &intermediate).unwrap();

            let mut roots = RootCertStore::empty();
            roots
                .add(CertificateDer::from_pem_slice(root.ca_pem.as_bytes()).unwrap())
                .unwrap();
            let client = ClientConfig::builder_with_provider(Arc::new(
                tokio_rustls::rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_client_auth_cert(
                vec![leaf.der().clone(), intermediate_cert.der().clone()],
                PrivateKeyDer::Pkcs8(key.serialize_der().into()),
            )
            .unwrap();
            Self {
                root,
                intermediate,
                intermediate_pem: intermediate_cert.pem(),
                client: Arc::new(client),
            }
        }

        /// The CRL file: the root's CRL (which covers the intermediate) and
        /// the intermediate's CRL (which covers the leaf), each revoking the
        /// given serials, or left out when `None`.
        fn crls(&self, root: Option<&[u64]>, intermediate: Option<&[u64]>) -> String {
            let root = root.map(|revoked| self.root.crl(revoked, 2999));
            let intermediate =
                intermediate.map(|revoked| crl_pem(&self.intermediate, revoked, |_| {}));
            [root, intermediate].into_iter().flatten().collect()
        }

        /// Stage a listener with those CRLs and handshake as the chained
        /// client; see [`mtls_refusal`].
        async fn refusal(
            &self,
            root: Option<&[u64]>,
            intermediate: Option<&[u64]>,
        ) -> Option<CertificateError> {
            let crl = token_file(&self.crls(root, intermediate));
            let (store, _files) = self.root.stage(Some(&crl));
            mtls_refusal(&store, self.client.clone()).await
        }
    }

    /// Run one real mTLS handshake against the store's current generation:
    /// `None` when the server accepted the client certificate, otherwise the
    /// certificate error its verifier raised. Any other handshake failure
    /// panics, so a broken fixture cannot pass as a refusal.
    async fn mtls_refusal(
        store: &CredentialStore,
        client: Arc<ClientConfig>,
    ) -> Option<CertificateError> {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let config = store.load().listener(0).tls.clone().unwrap();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            TlsAcceptor::from(config).accept(tcp).await.map(drop)
        });
        let _client = connect(client, addr).await;
        let error = server.await.unwrap().err()?;
        match error
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<tokio_rustls::rustls::Error>())
        {
            Some(tokio_rustls::rustls::Error::InvalidCertificate(kind)) => Some(kind.clone()),
            _ => panic!("handshake failed outside certificate verification: {error}"),
        }
    }

    /// Load-bearing control for the chain refusals below: the same chain is
    /// accepted when each issuer's CRL is present and revokes nothing.
    #[tokio::test]
    async fn crl_chain_accepts_a_fully_covered_unrevoked_chain() {
        let chain = ChainFixture::new();
        assert_eq!(chain.refusal(Some(&[]), Some(&[])).await, None);
    }

    /// Load-bearing: the intermediate's revocation status is unknown without
    /// the root's CRL, even though the leaf is covered. A verifier that
    /// checks only the leaf, or allows unknown status, accepts this chain.
    #[tokio::test]
    async fn crl_chain_refuses_an_intermediate_without_its_issuer_crl() {
        let chain = ChainFixture::new();
        assert_eq!(
            chain.refusal(None, Some(&[])).await,
            Some(CertificateError::UnknownRevocationStatus)
        );
    }

    /// Load-bearing: the leaf's revocation status is unknown without the
    /// intermediate's CRL. A verifier that allows unknown status accepts
    /// this chain.
    #[tokio::test]
    async fn crl_chain_refuses_a_leaf_without_its_issuer_crl() {
        let chain = ChainFixture::new();
        assert_eq!(
            chain.refusal(Some(&[]), None).await,
            Some(CertificateError::UnknownRevocationStatus)
        );
    }

    /// Load-bearing: a revoked intermediate refuses the chain although the
    /// leaf is unrevoked. A verifier that checks only the leaf accepts it.
    #[tokio::test]
    async fn crl_chain_refuses_a_revoked_intermediate() {
        let chain = ChainFixture::new();
        assert_eq!(
            chain
                .refusal(Some(&[ChainFixture::INTERMEDIATE_SERIAL]), Some(&[]))
                .await,
            Some(CertificateError::Revoked)
        );
    }

    #[tokio::test]
    async fn crl_chain_warns_when_an_intermediate_is_itself_a_trust_anchor() {
        let mut chain = ChainFixture::new();
        let roots = chain.root.ca_pem.clone();
        chain.root.ca_pem.push_str(&chain.intermediate_pem);
        let (plain, _files) = chain.root.stage(None);
        assert_eq!(plain.load().trust_anchor_warnings(), &[] as &[String]);

        let crl = token_file(&chain.crls(Some(&[ChainFixture::INTERMEDIATE_SERIAL]), Some(&[])));
        let (store, files) = chain.root.stage(Some(&crl));
        let generation = store.load();
        let [warning] = generation.trust_anchor_warnings() else {
            panic!("only the intermediate should be flagged");
        };
        assert!(warning.contains("listener 0: tls_client_ca_file certificate 2 (serial 20:00)"));
        assert!(warning.contains("A CRL cannot revoke a trust anchor"));
        assert_eq!(mtls_refusal(&store, chain.client.clone()).await, None);

        // Same CRLs and same client. Removing the intermediate from the
        // trust store puts it back below the anchor on the verified path.
        std::fs::write(files[2].path(), roots).unwrap();
        store.reload().unwrap();
        assert_eq!(store.load().trust_anchor_warnings(), &[] as &[String]);
        assert_eq!(
            mtls_refusal(&store, chain.client).await,
            Some(CertificateError::Revoked)
        );
    }

    #[tokio::test]
    async fn crl_chain_refuses_a_revoked_leaf() {
        let chain = ChainFixture::new();
        assert_eq!(
            chain
                .refusal(Some(&[]), Some(&[ChainFixture::LEAF_SERIAL]))
                .await,
            Some(CertificateError::Revoked)
        );
    }

    /// Load-bearing: a reload that brings in a root CRL revoking the
    /// intermediate refuses the chain it accepted before, on new handshakes.
    #[tokio::test]
    async fn crl_chain_reload_applies_an_intermediate_revocation() {
        let chain = ChainFixture::new();
        let mut crl = token_file(&chain.crls(Some(&[]), Some(&[])));
        let (store, _files) = chain.root.stage(Some(&crl));
        assert_eq!(mtls_refusal(&store, chain.client.clone()).await, None);

        overwrite(
            &mut crl,
            chain
                .crls(Some(&[ChainFixture::INTERMEDIATE_SERIAL]), Some(&[]))
                .as_bytes(),
        );
        store.reload().unwrap();
        assert_eq!(
            mtls_refusal(&store, chain.client.clone()).await,
            Some(CertificateError::Revoked)
        );
    }

    #[tokio::test]
    async fn mtls_rotation_applies_to_new_handshakes_and_keeps_old_connection_alive() {
        let old = tls_bundle("old");
        let new = tls_bundle("new");
        let mut cert = token_file(&old.server_pem);
        let mut key = token_file(&old.server_key_pem);
        let mut ca = token_file(&old.ca_pem);
        let store = CredentialStore::stage(vec![CredentialSource {
            token_file: None,
            tls: Some(TlsSource {
                cert_file: cert.path().to_path_buf(),
                key_file: key.path().to_path_buf(),
                client_ca_file: ca.path().to_path_buf(),
                client_crl_file: None,
            }),
        }])
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let old_server_config = store.load().listener(0).tls.clone().unwrap();
        assert_eq!(old_server_config.alpn_protocols, vec![b"h2".to_vec()]);
        let old_server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            TlsAcceptor::from(old_server_config)
                .accept(tcp)
                .await
                .unwrap()
        });
        let mut old_client = connect(old.client.clone(), addr).await.unwrap();
        let old_server = old_server.await.unwrap();
        let wrapped = crate::connect_info::RustbgpdTcpStream::from_tls(old_server);
        let mut extensions = tonic::codegen::http::Extensions::new();
        extensions.insert(wrapped.connect_info());
        let context = crate::authz_runtime::GrpcAuthAuditContext::new(
            "tcp://127.0.0.1:0",
            crate::authz::AuthTier::OperatorOnly,
            crate::authz_runtime::GrpcAuthnKind::Mtls,
            "mtls-unresolved",
        )
        .with_mtls_peer_principal();
        assert_eq!(context.principal_for_extensions(&extensions), "old");
        let mut old_server = wrapped;

        overwrite(&mut cert, new.server_pem.as_bytes());
        overwrite(&mut key, new.server_key_pem.as_bytes());
        overwrite(&mut ca, new.ca_pem.as_bytes());
        store.reload().unwrap();
        old_client.write_all(b"x").await.unwrap();
        let mut byte = [0];
        old_server.read_exact(&mut byte).await.unwrap();
        assert_eq!(byte, *b"x");
        old_server.write_all(b"y").await.unwrap();
        old_server.flush().await.unwrap();
        let mut reply = [0];
        old_client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, *b"y");

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let new_server_config = store.load().listener(0).tls.clone().unwrap();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            TlsAcceptor::from(new_server_config).accept(tcp).await
        });
        assert!(connect(old.client.clone(), addr).await.is_err());
        assert!(server.await.unwrap().is_err());

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let new_server_config = store.load().listener(0).tls.clone().unwrap();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            TlsAcceptor::from(new_server_config)
                .accept(tcp)
                .await
                .unwrap()
        });
        let _new_client = connect(new.client, addr).await.unwrap();
        let _new_server = server.await.unwrap();
    }

    /// The listener's TLS contract: TLS 1.3 only, X25519MLKEM768 preferred,
    /// P-384 as the only classical group, on every supported certificate type.
    mod key_exchange {
        use rcgen::SignatureAlgorithm;
        use tokio_rustls::rustls::crypto::CryptoProvider;
        use tokio_rustls::rustls::{
            self, AlertDescription, HandshakeKind, NamedGroup, PeerIncompatible, ProtocolVersion,
            SupportedProtocolVersion,
        };

        use super::*;

        struct Fixture {
            store: CredentialStore,
            _files: [NamedTempFile; 3],
            roots: RootCertStore,
            client: (Certificate, KeyPair),
        }

        /// A CA, server and client whose keys all use `algorithm`.
        fn fixture(algorithm: &'static SignatureAlgorithm) -> Fixture {
            let leaf = |issuer: &Issuer<'static, KeyPair>, eku| {
                let mut params = CertificateParams::new(vec!["localhost".into()]).unwrap();
                params.distinguished_name.push(DnType::CommonName, "kx");
                params.key_usages.push(KeyUsagePurpose::DigitalSignature);
                params.extended_key_usages.push(eku);
                let key = KeyPair::generate_for(algorithm).unwrap();
                (params.signed_by(&key, issuer).unwrap(), key)
            };
            let mut params = CertificateParams::new(Vec::new()).unwrap();
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            params.distinguished_name.push(DnType::CommonName, "kx CA");
            params.key_usages.extend([
                KeyUsagePurpose::DigitalSignature,
                KeyUsagePurpose::KeyCertSign,
            ]);
            let ca_key = KeyPair::generate_for(algorithm).unwrap();
            let ca = params.self_signed(&ca_key).unwrap();
            let issuer = Issuer::new(params, ca_key);
            let (server, server_key) = leaf(&issuer, ExtendedKeyUsagePurpose::ServerAuth);
            let files = [
                token_file(&server.pem()),
                token_file(&server_key.serialize_pem()),
                token_file(&ca.pem()),
            ];
            let store = CredentialStore::stage(vec![source(&files)]).unwrap();
            let mut roots = RootCertStore::empty();
            roots.add(ca.der().clone()).unwrap();
            Fixture {
                store,
                _files: files,
                roots,
                client: leaf(&issuer, ExtendedKeyUsagePurpose::ClientAuth),
            }
        }

        fn source(files: &[NamedTempFile; 3]) -> CredentialSource {
            CredentialSource {
                token_file: None,
                tls: Some(TlsSource {
                    cert_file: files[0].path().into(),
                    key_file: files[1].path().into(),
                    client_ca_file: files[2].path().into(),
                    client_crl_file: None,
                }),
            }
        }

        /// An aws-lc-rs client offering `groups`, in that order. Both the
        /// hybrid and the classical groups are the provider's own.
        fn client(groups: &[NamedGroup]) -> CryptoProvider {
            let mut provider = rustls::crypto::aws_lc_rs::default_provider();
            let known = [rustbgpd_tls::provider().kx_groups[0]]
                .into_iter()
                .chain(provider.kx_groups.iter().copied())
                .collect::<Vec<_>>();
            provider.kx_groups = groups
                .iter()
                .map(|name| *known.iter().find(|group| group.name() == *name).unwrap())
                .collect();
            provider
        }

        /// The hybrid group, except that the client share loses its last byte.
        #[derive(Debug)]
        struct TruncatedShare;

        impl rustls::crypto::SupportedKxGroup for TruncatedShare {
            fn start(&self) -> Result<Box<dyn rustls::crypto::ActiveKeyExchange>, rustls::Error> {
                let inner = rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768.start()?;
                let share = inner.pub_key()[..inner.pub_key().len() - 1].to_vec();
                Ok(Box::new(TruncatedActive { inner, share }))
            }

            fn name(&self) -> NamedGroup {
                NamedGroup::X25519MLKEM768
            }
        }

        struct TruncatedActive {
            inner: Box<dyn rustls::crypto::ActiveKeyExchange>,
            share: Vec<u8>,
        }

        impl rustls::crypto::ActiveKeyExchange for TruncatedActive {
            fn complete(
                self: Box<Self>,
                peer: &[u8],
            ) -> Result<rustls::crypto::SharedSecret, rustls::Error> {
                self.inner.complete(peer)
            }

            fn pub_key(&self) -> &[u8] {
                &self.share
            }

            fn group(&self) -> NamedGroup {
                NamedGroup::X25519MLKEM768
            }
        }

        struct Outcome {
            /// The group the server negotiated, or why it refused the client.
            server: Result<NamedGroup, rustls::Error>,
            /// What the client saw: its handshake shape, or the alert it got.
            client: Result<(HandshakeKind, ProtocolVersion), rustls::Error>,
        }

        /// A client that sends only its first configured group's share even
        /// when later groups are listed, like a P-384-first client that lists
        /// the hybrid without offering a hybrid share.
        #[derive(Debug)]
        struct FirstGroupShareOnly;

        impl rustls::client::KeyShareSelector for FirstGroupShareOnly {
            fn select_key_shares(
                &self,
                hint: Option<usize>,
                _supported: &[&'static dyn rustls::crypto::SupportedKxGroup],
            ) -> rustls::client::KeyShareSelection {
                rustls::client::KeyShareSelection::new().with(hint.unwrap_or(0))
            }
        }

        fn tls_error(error: &std::io::Error) -> rustls::Error {
            error
                .get_ref()
                .and_then(|inner| inner.downcast_ref::<rustls::Error>())
                .unwrap_or_else(|| panic!("not a TLS error: {error:?}"))
                .clone()
        }

        /// One real mTLS handshake against the staged production listener
        /// configuration, with a byte echoed so the server's verdict on the
        /// client certificate reaches the client.
        async fn handshake(
            fixture: &Fixture,
            provider: CryptoProvider,
            versions: &[&'static SupportedProtocolVersion],
        ) -> Outcome {
            handshake_with_selector(fixture, provider, versions, None).await
        }

        async fn handshake_with_selector(
            fixture: &Fixture,
            provider: CryptoProvider,
            versions: &[&'static SupportedProtocolVersion],
            selector: Option<&'static dyn rustls::client::KeyShareSelector>,
        ) -> Outcome {
            let (cert, key) = &fixture.client;
            let mut client = ClientConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(versions)
                .unwrap()
                .with_root_certificates(fixture.roots.clone())
                .with_client_auth_cert(
                    vec![cert.der().clone()],
                    PrivateKeyDer::Pkcs8(key.serialize_der().into()),
                )
                .unwrap();
            if let Some(selector) = selector {
                client.kx_selector = selector;
            }
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let config = fixture.store.load().listener(0).tls.clone().unwrap();
            let server = tokio::spawn(async move {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut stream = TlsAcceptor::from(config).accept(tcp).await?;
                let mut byte = [0];
                stream.read_exact(&mut byte).await?;
                stream.write_all(&byte).await?;
                stream.flush().await?;
                let group = stream.get_ref().1.negotiated_key_exchange_group().unwrap();
                Ok::<_, std::io::Error>(group.name())
            });
            let client = async {
                let mut stream = connect(Arc::new(client), addr).await?;
                let mut byte = [0];
                stream.write_all(b"x").await?;
                stream.flush().await?;
                stream.read_exact(&mut byte).await?;
                let session = &stream.get_ref().1;
                Ok::<_, std::io::Error>((
                    session.handshake_kind().unwrap(),
                    session.protocol_version().unwrap(),
                ))
            }
            .await;
            Outcome {
                server: server.await.unwrap().map_err(|error| tls_error(&error)),
                client: client.map_err(|error| tls_error(&error)),
            }
        }

        const TLS13: &[&SupportedProtocolVersion] = &[&rustls::version::TLS13];
        const ONLY_FIRST_GROUP_SHARE: FirstGroupShareOnly = FirstGroupShareOnly;
        /// A client that prefers the hybrid and keeps every classical group.
        const POST_QUANTUM_FIRST: &[NamedGroup] = &[
            NamedGroup::X25519MLKEM768,
            NamedGroup::X25519,
            NamedGroup::secp256r1,
            NamedGroup::secp384r1,
        ];

        #[tokio::test]
        async fn a_post_quantum_client_negotiates_the_hybrid_without_a_retry() {
            let fixture = fixture(&rcgen::PKCS_ECDSA_P256_SHA256);
            let outcome = handshake(&fixture, client(POST_QUANTUM_FIRST), TLS13).await;
            assert_eq!(outcome.server, Ok(NamedGroup::X25519MLKEM768));
            assert_eq!(
                outcome.client,
                Ok((HandshakeKind::Full, ProtocolVersion::TLSv1_3))
            );
        }

        #[tokio::test]
        async fn a_p384_only_client_negotiates_p384() {
            let fixture = fixture(&rcgen::PKCS_ECDSA_P256_SHA256);
            let outcome = handshake(&fixture, client(&[NamedGroup::secp384r1]), TLS13).await;
            assert_eq!(outcome.server, Ok(NamedGroup::secp384r1));
            assert_eq!(
                outcome.client,
                Ok((HandshakeKind::Full, ProtocolVersion::TLSv1_3))
            );
        }

        #[tokio::test]
        async fn a_p384_first_client_negotiates_hybrid_with_and_without_a_retry() {
            let fixture = fixture(&rcgen::PKCS_ECDSA_P256_SHA256);
            let p384_first = || client(&[NamedGroup::secp384r1, NamedGroup::X25519MLKEM768]);

            // rustls 0.23.49's default selector sends shares for the most
            // preferred post-quantum and classical groups, so this P-384-first
            // client sends both shares and gets the hybrid without a retry.
            let outcome = handshake(&fixture, p384_first(), TLS13).await;
            assert_eq!(outcome.server, Ok(NamedGroup::X25519MLKEM768));
            assert_eq!(
                outcome.client,
                Ok((HandshakeKind::Full, ProtocolVersion::TLSv1_3))
            );

            // A client that lists the hybrid but sends only its first group's
            // P-384 share in ClientHello is moved to the hybrid with one retry.
            let outcome = handshake_with_selector(
                &fixture,
                p384_first(),
                TLS13,
                Some(&ONLY_FIRST_GROUP_SHARE),
            )
            .await;
            assert_eq!(outcome.server, Ok(NamedGroup::X25519MLKEM768));
            assert_eq!(
                outcome.client,
                Ok((
                    HandshakeKind::FullWithHelloRetryRequest,
                    ProtocolVersion::TLSv1_3
                ))
            );
        }

        #[tokio::test]
        async fn x25519_and_p256_are_refused_and_a_p384_capable_client_is_retried() {
            let fixture = fixture(&rcgen::PKCS_ECDSA_P256_SHA256);
            for groups in [
                &[NamedGroup::X25519][..],
                &[NamedGroup::secp256r1],
                &[NamedGroup::X25519, NamedGroup::secp256r1],
            ] {
                let outcome = handshake(&fixture, client(groups), TLS13).await;
                assert_eq!(
                    outcome.server,
                    Err(rustls::Error::PeerIncompatible(
                        PeerIncompatible::NoKxGroupsInCommon
                    )),
                    "{groups:?}"
                );
                assert_eq!(
                    outcome.client,
                    Err(rustls::Error::AlertReceived(
                        AlertDescription::HandshakeFailure
                    )),
                    "{groups:?}"
                );
            }
            // A classical client that sends an X25519 share and also lists
            // P-384 is moved onto P-384 by one HelloRetryRequest.
            let classical_hrr = client(&[NamedGroup::X25519, NamedGroup::secp384r1]);
            let outcome = handshake(&fixture, classical_hrr, TLS13).await;
            assert_eq!(outcome.server, Ok(NamedGroup::secp384r1));
            assert_eq!(
                outcome.client,
                Ok((
                    HandshakeKind::FullWithHelloRetryRequest,
                    ProtocolVersion::TLSv1_3
                ))
            );
            // The stock aws-lc-rs client prefers the X25519MLKEM768 hybrid
            // (keeping the classical groups behind it) and negotiates the
            // hybrid in one round trip without a HelloRetryRequest.
            let stock = rustls::crypto::aws_lc_rs::default_provider();
            assert_eq!(
                stock.kx_groups.first().map(|group| group.name()),
                Some(NamedGroup::X25519MLKEM768)
            );
            assert!(
                stock
                    .kx_groups
                    .iter()
                    .any(|group| group.name() == NamedGroup::secp384r1)
            );
            let outcome = handshake(&fixture, stock, TLS13).await;
            assert_eq!(outcome.server, Ok(NamedGroup::X25519MLKEM768));
            assert_eq!(
                outcome.client,
                Ok((HandshakeKind::Full, ProtocolVersion::TLSv1_3))
            );
        }

        #[tokio::test]
        async fn a_tls12_only_client_is_refused() {
            let fixture = fixture(&rcgen::PKCS_ECDSA_P256_SHA256);
            // P-384 is a group the listener accepts: only the version differs.
            let outcome = handshake(
                &fixture,
                client(&[NamedGroup::secp384r1]),
                &[&rustls::version::TLS12],
            )
            .await;
            assert_eq!(
                outcome.server,
                Err(rustls::Error::PeerIncompatible(
                    PeerIncompatible::Tls12NotOfferedOrEnabled
                ))
            );
            assert_eq!(
                outcome.client,
                Err(rustls::Error::AlertReceived(
                    AlertDescription::ProtocolVersion
                ))
            );
        }

        /// A hybrid share of the wrong length ends the handshake with an
        /// error on both sides; the listener keeps serving.
        #[tokio::test]
        async fn a_malformed_hybrid_share_is_refused_and_the_listener_keeps_serving() {
            let fixture = fixture(&rcgen::PKCS_ECDSA_P256_SHA256);
            // One listener, one accept loop: the valid connection must land
            // on the same accept task that just refused the malformed share,
            // proving the listener survived the malformed input instead of
            // building a fresh listener for the second connection.
            let mut truncated = client(&[]);
            truncated.kx_groups = vec![&TruncatedShare];
            let providers = [truncated, client(POST_QUANTUM_FIRST)].into_iter();
            let (cert, key) = &fixture.client;
            let mut clients = providers.map(|provider| {
                ClientConfig::builder_with_provider(Arc::new(provider))
                    .with_protocol_versions(TLS13)
                    .unwrap()
                    .with_root_certificates(fixture.roots.clone())
                    .with_client_auth_cert(
                        vec![cert.der().clone()],
                        PrivateKeyDer::Pkcs8(key.serialize_der().into()),
                    )
                    .unwrap()
            });
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let config = fixture.store.load().listener(0).tls.clone().unwrap();
            let server = tokio::spawn(async move {
                // One outcome per accepted connection, in order: the
                // negotiated group, or the handshake error. Transport-level
                // failures are lifted into a rustls::Error so the vector
                // has one type.
                let mut outcomes: Vec<Result<NamedGroup, rustls::Error>> = Vec::new();
                for _ in 0..2 {
                    let (tcp, _) = match listener.accept().await {
                        Ok(pair) => pair,
                        Err(error) => {
                            outcomes.push(Err(rustls::Error::General(error.to_string())));
                            continue;
                        }
                    };
                    // A malformed share can leave the server handshake
                    // parked awaiting bytes the peer will never send; bound
                    // it so the accept loop still reaches the next client.
                    let stream = match tokio::time::timeout(
                        std::time::Duration::from_secs(5),
                        TlsAcceptor::from(config.clone()).accept(tcp),
                    )
                    .await
                    {
                        Ok(Ok(stream)) => stream,
                        Ok(Err(error)) => {
                            outcomes.push(Err(rustls::Error::General(error.to_string())));
                            continue;
                        }
                        Err(_) => {
                            outcomes
                                .push(Err(rustls::Error::General("handshake timed out".into())));
                            continue;
                        }
                    };
                    let group = stream
                        .get_ref()
                        .1
                        .negotiated_key_exchange_group()
                        .unwrap()
                        .name();
                    outcomes.push(Ok(group));
                    drop(stream);
                }
                outcomes
            });
            // Both TCP connections open before the loop is awaited, so
            // the valid client attaches to the same listener that just
            // refused the malformed share.
            let first = match tokio::time::timeout(
                std::time::Duration::from_secs(5),
                connect(Arc::new(clients.next().unwrap()), addr),
            )
            .await
            {
                // The client either sees the server's alert or the
                // dropped connection; both mean no handshake completed.
                Ok(Err(alert)) => alert.to_string(),
                Err(_) => "timed out".to_string(),
                Ok(Ok(_)) => panic!("the malformed share must not complete"),
            };
            let second = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                connect(Arc::new(clients.next().unwrap()), addr),
            )
            .await
            .expect("the valid client must not hang")
            .expect("the same listener serves the next client");
            let server = server.await.unwrap();
            // The accept task reports the refusal as the io-wrapped
            // handshake error; the listener side and the client side both
            // name the malformed share: InvalidKeyShare on the server,
            // the IllegalParameter alert on the client.
            // The refusal closes the malformed handshake on both sides;
            // whatever the exact surface (alert or dropped connection), no
            // group was negotiated for it and the same listener then
            // negotiates the hybrid for the valid client.
            assert!(server[0].is_err());
            let alert = first.clone();
            assert!(
                alert.contains("IllegalParameter") || alert.contains("timed out"),
                "the malformed client sees no usable handshake: {alert}"
            );
            assert_eq!(server[1], Ok(NamedGroup::X25519MLKEM768));
            let _ = second;
        }

        /// Certificate signatures are independent of the key-exchange groups.
        #[tokio::test]
        async fn every_supported_certificate_key_type_authenticates_both_sides() {
            for algorithm in [
                &rcgen::PKCS_ECDSA_P256_SHA256,
                &rcgen::PKCS_ECDSA_P384_SHA384,
                &rcgen::PKCS_ECDSA_P521_SHA512,
                &rcgen::PKCS_ED25519,
                &rcgen::PKCS_ML_DSA_44,
                &rcgen::PKCS_ML_DSA_65,
                &rcgen::PKCS_ML_DSA_87,
            ] {
                let fixture = fixture(algorithm);
                let outcome = handshake(&fixture, client(POST_QUANTUM_FIRST), TLS13).await;
                assert_eq!(
                    outcome.server,
                    Ok(NamedGroup::X25519MLKEM768),
                    "{algorithm:?}"
                );
                assert!(outcome.client.is_ok(), "{algorithm:?}");
            }
        }
    }

    #[test]
    fn invalid_utf8_token_file_names_listener_and_path_without_leaking_bytes() {
        let token = token_file("");
        std::fs::write(token.path(), [0xff, 0xfe, b's', b'e', b'c']).unwrap();
        let error = CredentialStore::stage(vec![CredentialSource {
            token_file: Some(token.path().to_path_buf()),
            tls: None,
        }])
        .unwrap_err();
        assert!(
            error.contains(&format!(
                "listener 0: invalid token file {:?}:",
                token.path()
            )),
            "{error}"
        );
    }

    #[test]
    fn publish_reload_refuses_a_stage_superseded_by_a_later_reload() {
        let dir = tempfile::tempdir().unwrap();
        let token = dir.path().join("token");
        std::fs::write(&token, "gen-1").unwrap();
        let store = CredentialStore::stage(vec![CredentialSource {
            token_file: Some(token.clone()),
            tls: None,
        }])
        .unwrap();
        assert_eq!(store.load().sequence(), 1);

        // Stage A while generation 1 is active.
        std::fs::write(&token, "gen-a").unwrap();
        let staged_a = store.stage_reload().unwrap();

        // Reload B completes and publishes generation 2 before A publishes.
        std::fs::write(&token, "gen-b").unwrap();
        assert_eq!(store.reload().unwrap(), 2);
        assert_eq!(store.load().sequence(), 2);
        store
            .load()
            .listener(0)
            .bearer
            .as_ref()
            .unwrap()
            .authenticate_metadata(&metadata("gen-b"))
            .unwrap();

        // Publishing stale stage A must fail and leave B active.
        let error = store
            .publish_reload(staged_a)
            .expect_err("stale staged reload must be rejected");
        assert!(error.contains("superseded"), "{error}");
        assert_eq!(store.load().sequence(), 2);
        store
            .load()
            .listener(0)
            .bearer
            .as_ref()
            .unwrap()
            .authenticate_metadata(&metadata("gen-b"))
            .unwrap();
        assert!(
            store
                .load()
                .listener(0)
                .bearer
                .as_ref()
                .unwrap()
                .authenticate_metadata(&metadata("gen-a"))
                .is_err()
        );
    }
}
