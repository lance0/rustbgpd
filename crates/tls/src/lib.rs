//! rustbgpd-tls — TLS policy for the gRPC listener and `rbgp`
//!
//! Both ends negotiate TLS 1.3 only and offer exactly two key-exchange
//! groups: the `X25519MLKEM768` hybrid, then P-384. [`provider`] returns the
//! rustls provider that encodes that policy. Callers pass it to
//! `builder_with_provider`; nothing here reads or installs the process-default
//! provider, which other TLS users in the process still own.
//!
//! Signatures, certificate verification, cipher suites and both groups are
//! the aws-lc-rs provider's — rustls's default, one BoringSSL-derived C and
//! assembly stack for the whole process.

#![deny(unsafe_code)]
#![deny(clippy::all)]
#![warn(clippy::pedantic)]

use std::sync::Arc;

use tokio_rustls::rustls::crypto::{CryptoProvider, aws_lc_rs};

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
}
