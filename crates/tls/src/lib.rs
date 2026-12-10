//! rustbgpd-tls — TLS policy for the gRPC listener and `rbgp`
//!
//! Both ends negotiate TLS 1.3 only and offer exactly two key-exchange
//! groups: the `X25519MLKEM768` hybrid, then P-384. [`provider`] returns the
//! rustls provider that encodes that policy. Callers pass it to
//! `builder_with_provider`; nothing here reads or installs the process-default
//! provider, which other TLS users in the process still own.
//!
//! Signatures, certificate verification, P-384 and the cipher suites are the
//! rustls `ring` provider's. The hybrid group combines ring's X25519 with
//! ML-KEM-768 from `libcrux-ml-kem`.

#![deny(unsafe_code)]
#![deny(clippy::all)]
#![warn(clippy::pedantic)]

use std::sync::{Arc, LazyLock};

use libcrux_ml_kem::mlkem768::{self, MlKem768Ciphertext, MlKem768PrivateKey, MlKem768PublicKey};
use tokio_rustls::rustls::crypto::ring::{self, kx_group};
use tokio_rustls::rustls::crypto::{
    ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SecureRandom, SharedSecret,
    SupportedKxGroup,
};
use tokio_rustls::rustls::ffdhe_groups::FfdheGroup;
use tokio_rustls::rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};
use zeroize::Zeroize;

/// ML-KEM-768 encapsulation key, the first part of a client share.
const ENCAPSULATION_KEY_LEN: usize = 1184;
/// ML-KEM-768 ciphertext, the first part of a server share.
const CIPHERTEXT_LEN: usize = 1088;
/// X25519 public key, the second part of either share.
const X25519_LEN: usize = 32;

const INVALID_KEY_SHARE: Error = Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare);

/// The provider for the gRPC listener and `rbgp`: ring, restricted to its
/// TLS 1.3 cipher suites and to [`X25519MLKEM768`] then P-384.
#[must_use]
pub fn provider() -> Arc<CryptoProvider> {
    let mut provider = ring::default_provider();
    provider
        .cipher_suites
        .retain(|suite| suite.tls13().is_some());
    provider.kx_groups = vec![X25519MLKEM768, kx_group::SECP384R1];
    Arc::new(provider)
}

/// The `X25519MLKEM768` hybrid key-exchange group (code point 0x11EC).
///
/// The ML-KEM part comes first in both key shares and in the shared secret:
///
/// - client share: ML-KEM-768 encapsulation key (1184) || X25519 public key (32)
/// - server share: ML-KEM-768 ciphertext (1088) || X25519 public key (32)
/// - shared secret: ML-KEM shared secret (32) || X25519 shared secret (32)
pub static X25519MLKEM768: &dyn SupportedKxGroup = &Hybrid;

/// ring's system random source; ML-KEM key generation and encapsulation take
/// their randomness from the caller.
static RANDOM: LazyLock<&'static dyn SecureRandom> =
    LazyLock::new(|| ring::default_provider().secure_random);

fn random<const N: usize>() -> Result<[u8; N], Error> {
    let mut bytes = [0; N];
    RANDOM.fill(&mut bytes)?;
    Ok(bytes)
}

/// Split a peer share into its ML-KEM part of `post_quantum_len` bytes and
/// its X25519 part. Any other total length is a malformed share.
fn split(share: &[u8], post_quantum_len: usize) -> Result<(&[u8], &[u8]), Error> {
    if share.len() != post_quantum_len + X25519_LEN {
        return Err(INVALID_KEY_SHARE);
    }
    Ok(share.split_at(post_quantum_len))
}

fn combine(post_quantum: &[u8], classical: &SharedSecret) -> SharedSecret {
    let mut secret = Vec::with_capacity(post_quantum.len() + X25519_LEN);
    secret.extend_from_slice(post_quantum);
    secret.extend_from_slice(classical.secret_bytes());
    // `SharedSecret` takes the buffer over and zeroizes it on drop.
    SharedSecret::from(secret)
}

#[derive(Debug)]
struct Hybrid;

impl SupportedKxGroup for Hybrid {
    /// Client side: generate both key pairs and offer both public keys.
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let classical = kx_group::X25519.start()?;
        let (decapsulation_key, encapsulation_key) =
            mlkem768::generate_key_pair(random()?).into_parts();
        let mut share = Vec::with_capacity(ENCAPSULATION_KEY_LEN + X25519_LEN);
        share.extend_from_slice(encapsulation_key.as_slice());
        share.extend_from_slice(classical.pub_key());
        Ok(Box::new(Active {
            classical,
            decapsulation_key: DecapsulationKey(decapsulation_key),
            share,
        }))
    }

    /// Server side: encapsulate to the client's ML-KEM key and complete X25519.
    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        let (encapsulation_key, classical_share) = split(client_share, ENCAPSULATION_KEY_LEN)?;
        let encapsulation_key =
            MlKem768PublicKey::try_from(encapsulation_key).map_err(|_| INVALID_KEY_SHARE)?;
        // FIPS 203 modulus check: every coefficient must be reduced mod q.
        if !mlkem768::validate_public_key(&encapsulation_key) {
            return Err(INVALID_KEY_SHARE);
        }
        let (ciphertext, post_quantum) = mlkem768::encapsulate(&encapsulation_key, random()?);
        let classical = kx_group::X25519.start_and_complete(classical_share)?;
        let mut share = Vec::with_capacity(CIPHERTEXT_LEN + X25519_LEN);
        share.extend_from_slice(ciphertext.as_slice());
        share.extend_from_slice(&classical.pub_key);
        Ok(CompletedKeyExchange {
            group: self.name(),
            pub_key: share,
            secret: combine(&post_quantum, &classical.secret),
        })
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct Active {
    classical: Box<dyn ActiveKeyExchange>,
    decapsulation_key: DecapsulationKey,
    share: Vec<u8>,
}

/// The pinned libcrux release does not clear a private key on drop.
struct DecapsulationKey(MlKem768PrivateKey);

impl Drop for DecapsulationKey {
    fn drop(&mut self) {
        self.0[0..].zeroize();
    }
}

impl ActiveKeyExchange for Active {
    /// Client side: decapsulate the server's ciphertext and complete X25519.
    fn complete(self: Box<Self>, server_share: &[u8]) -> Result<SharedSecret, Error> {
        let (ciphertext, classical_share) = split(server_share, CIPHERTEXT_LEN)?;
        let ciphertext = MlKem768Ciphertext::try_from(ciphertext).map_err(|_| INVALID_KEY_SHARE)?;
        // ML-KEM decapsulation cannot fail: a tampered ciphertext yields an
        // unrelated secret and the handshake fails at the Finished check.
        let post_quantum = mlkem768::decapsulate(&self.decapsulation_key.0, &ciphertext);
        let classical = self.classical.complete(classical_share)?;
        Ok(combine(&post_quantum, &classical))
    }

    fn pub_key(&self) -> &[u8] {
        &self.share
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert_ne!(provider.cipher_suites.len(), 0);
        assert!(
            provider
                .cipher_suites
                .iter()
                .all(|suite| suite.tls13().is_some())
        );
        assert!(X25519MLKEM768.usable_for_version(ProtocolVersion::TLSv1_3));
        assert!(!X25519MLKEM768.usable_for_version(ProtocolVersion::TLSv1_2));
    }

    #[test]
    fn both_sides_derive_the_same_secret_from_shares_of_the_specified_lengths() {
        let client = X25519MLKEM768.start().unwrap();
        assert_eq!(client.group(), NamedGroup::X25519MLKEM768);
        assert_eq!(client.pub_key().len(), ENCAPSULATION_KEY_LEN + X25519_LEN);
        let server = X25519MLKEM768.start_and_complete(client.pub_key()).unwrap();
        assert_eq!(server.group, NamedGroup::X25519MLKEM768);
        assert_eq!(server.pub_key.len(), CIPHERTEXT_LEN + X25519_LEN);
        let secret = client.complete(&server.pub_key).unwrap();
        // ml-kem768's shared secret and the X25519 secret are both 32
        // bytes; the hybrid concatenates them.
        assert_eq!(secret.secret_bytes().len(), 2 * X25519_LEN);
        assert_eq!(secret.secret_bytes(), server.secret.secret_bytes());
    }

    /// The X25519 part is last in both shares and in the secret: a separate
    /// X25519 exchange against the tail of a share reproduces the last 32
    /// bytes of the hybrid secret, on either side.
    #[test]
    fn the_x25519_part_is_last_in_the_shares_and_the_secret() {
        // An X25519-only peer answers the tail of the client share.
        let client = X25519MLKEM768.start().unwrap();
        let classical = kx_group::X25519
            .start_and_complete(&client.pub_key()[ENCAPSULATION_KEY_LEN..])
            .unwrap();
        let mut server_share = vec![0; CIPHERTEXT_LEN];
        server_share.extend_from_slice(&classical.pub_key);
        let secret = client.complete(&server_share).unwrap();
        assert_eq!(
            &secret.secret_bytes()[X25519_LEN..],
            classical.secret.secret_bytes()
        );

        // An X25519-only peer completes against the tail of the server share.
        let classical = kx_group::X25519.start().unwrap();
        let (_, encapsulation_key) = mlkem768::generate_key_pair([7; 64]).into_parts();
        let mut client_share = encapsulation_key.as_slice().to_vec();
        client_share.extend_from_slice(classical.pub_key());
        let server = X25519MLKEM768.start_and_complete(&client_share).unwrap();
        let classical = classical
            .complete(&server.pub_key[CIPHERTEXT_LEN..])
            .unwrap();
        assert_eq!(
            &server.secret.secret_bytes()[32..],
            classical.secret_bytes()
        );
    }

    /// The ML-KEM part is first: libcrux, given only the head of a share,
    /// reproduces the first 32 bytes of the hybrid secret, on either side.
    #[test]
    fn the_ml_kem_part_is_first_in_the_shares_and_the_secret() {
        let classical = kx_group::X25519.start().unwrap();
        let (decapsulation_key, encapsulation_key) =
            mlkem768::generate_key_pair([9; 64]).into_parts();
        let mut client_share = encapsulation_key.as_slice().to_vec();
        client_share.extend_from_slice(classical.pub_key());
        let server = X25519MLKEM768.start_and_complete(&client_share).unwrap();
        let ciphertext = MlKem768Ciphertext::try_from(&server.pub_key[..CIPHERTEXT_LEN]).unwrap();
        let post_quantum = mlkem768::decapsulate(&decapsulation_key, &ciphertext);
        assert_eq!(&server.secret.secret_bytes()[..32], &post_quantum[..]);

        let client = X25519MLKEM768.start().unwrap();
        let encapsulation_key =
            MlKem768PublicKey::try_from(&client.pub_key()[..ENCAPSULATION_KEY_LEN]).unwrap();
        let (ciphertext, post_quantum) = mlkem768::encapsulate(&encapsulation_key, [3; 32]);
        let classical = kx_group::X25519
            .start_and_complete(&client.pub_key()[ENCAPSULATION_KEY_LEN..])
            .unwrap();
        let mut server_share = ciphertext.as_slice().to_vec();
        server_share.extend_from_slice(&classical.pub_key);
        let secret = client.complete(&server_share).unwrap();
        assert_eq!(&secret.secret_bytes()[..32], &post_quantum[..]);
    }

    #[test]
    fn malformed_shares_are_refused_without_panicking() {
        let client_share = X25519MLKEM768.start().unwrap().pub_key().to_vec();
        let server_share = X25519MLKEM768
            .start_and_complete(&client_share)
            .unwrap()
            .pub_key;
        let wrong_lengths = |share: &[u8]| {
            let mut longer = share.to_vec();
            longer.push(0);
            vec![
                Vec::new(),
                share[..X25519_LEN].to_vec(),
                share[..share.len() - X25519_LEN].to_vec(),
                share[..share.len() - 1].to_vec(),
                longer,
            ]
        };
        for share in wrong_lengths(&client_share) {
            assert_eq!(
                X25519MLKEM768.start_and_complete(&share).err(),
                Some(INVALID_KEY_SHARE),
                "client share of {} bytes",
                share.len()
            );
        }
        for share in wrong_lengths(&server_share) {
            assert_eq!(
                X25519MLKEM768.start().unwrap().complete(&share).err(),
                Some(INVALID_KEY_SHARE),
                "server share of {} bytes",
                share.len()
            );
        }
        // The right length, but ML-KEM coefficients that are not reduced mod q.
        let mut unreduced = client_share.clone();
        unreduced[..ENCAPSULATION_KEY_LEN - 32].fill(0xff);
        assert_eq!(
            X25519MLKEM768.start_and_complete(&unreduced).err(),
            Some(INVALID_KEY_SHARE)
        );
        // A server share where a client share belongs, and the reverse.
        assert_eq!(
            X25519MLKEM768.start_and_complete(&server_share).err(),
            Some(INVALID_KEY_SHARE)
        );
        assert_eq!(
            X25519MLKEM768
                .start()
                .unwrap()
                .complete(&client_share)
                .err(),
            Some(INVALID_KEY_SHARE)
        );
    }
}
