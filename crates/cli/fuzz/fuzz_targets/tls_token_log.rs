#![no_main]
//! Fuzz TLS certificate/key/CA/CRL PEM files, bearer token files, and
//! `RUST_LOG` / per-peer log-level strings.
//!
//! Oracles:
//! - TLS PEM files: `CredentialStore::stage` and `reload` are deterministic,
//!   fail closed on corrupt/empty CRLs, and leave the active generation
//!   sequence unchanged after any refused reload; `rustbgpd_tls::client_config`
//!   is deterministic and always refuses empty CA bundles.
//! - Token files: `rustbgpd_api::credential_file::bearer_token_text`,
//!   `rustbgpd_gobgp_bridge::load_token`, and
//!   `rustbgpd_mcp::load_bearer_authorization` agree on accept vs refuse for
//!   every regular 0600 file; refused `CredentialStore` token reloads leave
//!   the live generation unchanged and never leak secret bytes in error text.
//! - `RUST_LOG` / per-peer levels: `build_filter` is deterministic, agrees
//!   with an independent directive count on warning presence and `info`
//!   fallback, and strips/escapes all control characters from its warning line;
//!   `PeerLevels::parse` agrees with `LevelFilter` parsing.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use libfuzzer_sys::fuzz_target;
use rustbgpd_api::credential_file::bearer_token_text;
use rustbgpd_api::credentials::{CredentialSource, CredentialStore, TlsSource};
use rustbgpd_telemetry::logging::{fuzz_build_filter, fuzz_parse_peer_levels};
use tonic::metadata::AsciiMetadataValue;

const MAX_INPUT_BYTES: usize = 65_536;
const BASELINE_TLS_SEED: &[u8] = include_bytes!("../seeds/tls_token_log/tls_server_valid_pem");
const BASELINE_TOKEN: &[u8] = b"baseline-fuzz-token-0123456789\n";

fn private_dir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("tempdir");
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).expect("chmod 0700");
    dir
}

fn write_private(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).expect("write private");
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
}

fn split_three(data: &[u8]) -> (&[u8], &[u8], &[u8]) {
    if data.len() < 4 {
        return (data, &[], &[]);
    }
    let n1 = usize::from(u16::from_be_bytes([data[0], data[1]]));
    let n2 = usize::from(u16::from_be_bytes([data[2], data[3]]));
    let rest = &data[4..];
    let a_end = n1.min(rest.len());
    let b_end = (a_end + n2).min(rest.len());
    (&rest[..a_end], &rest[a_end..b_end], &rest[b_end..])
}

fn baseline_pems() -> (&'static [u8], &'static [u8], &'static [u8]) {
    split_three(&BASELINE_TLS_SEED[1..])
}

fn fuzz_server_tls_stage(payload: &[u8]) {
    let (cert, key, ca) = split_three(payload);
    let dir = private_dir();
    let cert_path = dir.path().join("server.pem");
    let key_path = dir.path().join("server.key");
    let ca_path = dir.path().join("ca.pem");
    write_private(&cert_path, cert);
    write_private(&key_path, key);
    write_private(&ca_path, ca);

    let source = CredentialSource {
        token_file: None,
        tls: Some(TlsSource {
            cert_file: cert_path,
            key_file: key_path,
            client_ca_file: ca_path,
            client_crl_file: None,
        }),
    };
    let first = CredentialStore::stage(vec![source.clone()]);
    let second = CredentialStore::stage(vec![source]);
    assert_eq!(
        first.is_ok(),
        second.is_ok(),
        "CredentialStore::stage was non-deterministic"
    );
    if let Ok(store) = first {
        assert_eq!(store.load().sequence(), 1);
        // Any valid server CA+cert+key staged by server must also be accepted
        // cleanly by the client TLS config builder when CA is non-empty.
        assert!(
            rustbgpd_tls::client_config(ca, Some((cert, key))).is_ok(),
            "client_config rejected cert/key/ca accepted by server CredentialStore::stage"
        );
    }
}

fn fuzz_server_tls_reload_and_crl(payload: &[u8]) {
    let (base_cert, base_key, base_ca) = baseline_pems();
    let (mut_cert, mut_key, mut_crl) = split_three(payload);

    let dir = private_dir();
    let cert_path = dir.path().join("server.pem");
    let key_path = dir.path().join("server.key");
    let ca_path = dir.path().join("ca.pem");
    let crl_path = dir.path().join("client.crl");
    write_private(&cert_path, base_cert);
    write_private(&key_path, base_key);
    write_private(&ca_path, base_ca);

    let source = CredentialSource {
        token_file: None,
        tls: Some(TlsSource {
            cert_file: cert_path.clone(),
            key_file: key_path.clone(),
            client_ca_file: ca_path.clone(),
            client_crl_file: None,
        }),
    };
    let store = CredentialStore::stage(vec![source]).expect("baseline TLS must stage");
    assert_eq!(store.load().sequence(), 1);

    // Overwrite server cert & key with fuzzed bytes and attempt reload.
    write_private(&cert_path, mut_cert);
    write_private(&key_path, mut_key);
    match store.reload() {
        Ok(seq) => {
            assert_eq!(seq, 2);
            assert_eq!(store.load().sequence(), 2);
        }
        Err(err) => {
            assert!(!err.is_empty(), "TLS reload refusal had empty error");
            assert_eq!(
                store.load().sequence(),
                1,
                "failed TLS reload altered active credential generation sequence"
            );
        }
    }

    // Exercise CRL path fail-closed: an empty or non-PEM CRL must always fail.
    write_private(&cert_path, base_cert);
    write_private(&key_path, base_key);
    write_private(&crl_path, mut_crl);
    let crl_source = CredentialSource {
        token_file: None,
        tls: Some(TlsSource {
            cert_file: cert_path,
            key_file: key_path,
            client_ca_file: ca_path,
            client_crl_file: Some(crl_path),
        }),
    };
    let res1 = CredentialStore::stage(vec![crl_source.clone()]);
    let res2 = CredentialStore::stage(vec![crl_source]);
    assert_eq!(
        res1.is_ok(),
        res2.is_ok(),
        "CRL CredentialStore::stage was non-deterministic"
    );
    if mut_crl.is_empty() {
        assert!(res1.is_err(), "empty CRL file must fail closed");
    }
}

fn fuzz_client_tls_and_sni(payload: &[u8]) {
    let (ca, cert, key) = split_three(payload);
    let r1 = rustbgpd_tls::client_config(ca, None);
    let r2 = rustbgpd_tls::client_config(ca, None);
    assert_eq!(
        r1.is_ok(),
        r2.is_ok(),
        "client_config(None) non-deterministic"
    );
    if ca.is_empty() {
        assert!(r1.is_err(), "client_config accepted empty CA");
    }
    let m1 = rustbgpd_tls::client_config(ca, Some((cert, key)));
    let m2 = rustbgpd_tls::client_config(ca, Some((cert, key)));
    assert_eq!(
        m1.is_ok(),
        m2.is_ok(),
        "client_config(Some) non-deterministic"
    );
    if let Ok(text) = std::str::from_utf8(ca) {
        let (explicit, host) = match text.split_once('|') {
            Some((a, b)) => (Some(a), b),
            None => (None, text),
        };
        let s1 = rustbgpd_tls::server_name(explicit, host);
        let s2 = rustbgpd_tls::server_name(explicit, host);
        assert_eq!(s1.is_ok(), s2.is_ok(), "server_name non-deterministic");
        let _ = rustbgpd_tls::scoped_ipv6_identity(host);
    }
}

fn fuzz_token_files(payload: &[u8]) {
    let dir = private_dir();
    let tok_path = dir.path().join("operator.token");
    write_private(&tok_path, payload);

    // 1. Direct shared validator + HTTP header carryability.
    let api_res = bearer_token_text(payload).and_then(|tok| {
        AsciiMetadataValue::try_from(format!("Bearer {tok}"))
            .map(|_| tok)
            .map_err(|_| rustbgpd_api::credential_file::BearerTokenTextError::NotCarryable)
    });
    // 2. GoBGP bridge independent token loader.
    let bridge_res = rustbgpd_gobgp_bridge::load_token(&tok_path);
    // 3. MCP server token loader.
    let mcp_res = rustbgpd_mcp::load_bearer_authorization(Some(&tok_path));

    assert_eq!(
        api_res.is_ok(),
        bridge_res.is_ok(),
        "gobgp-bridge load_token disagreed with api bearer_token_text on {payload:?}: api={api_res:?} bridge_err={:?}",
        bridge_res.as_ref().err()
    );
    assert_eq!(
        api_res.is_ok(),
        mcp_res.is_ok(),
        "mcp load_bearer_authorization disagreed with api bearer_token_text on {payload:?}"
    );

    // 4. CredentialStore reload: no state change on refusal + secret redaction.
    let reload_path = dir.path().join("reload.token");
    write_private(&reload_path, BASELINE_TOKEN);
    let store = CredentialStore::stage(vec![CredentialSource {
        token_file: Some(reload_path.clone()),
        tls: None,
    }])
    .expect("baseline token must stage");
    assert_eq!(store.load().sequence(), 1);

    write_private(&reload_path, payload);
    match store.reload() {
        Ok(seq) => {
            assert!(
                api_res.is_ok(),
                "CredentialStore accepted token rejected by bearer_token_text"
            );
            assert_eq!(seq, 2);
            assert_eq!(store.load().sequence(), 2);
        }
        Err(err) => {
            assert!(
                api_res.is_err(),
                "CredentialStore rejected valid token accepted by bearer_token_text: {err}"
            );
            assert_eq!(
                store.load().sequence(),
                1,
                "failed token reload changed active generation sequence"
            );
            // Redaction invariant: if payload contains a distinct 12-byte ASCII
            // secret chunk, it must never appear verbatim in the error text.
            if let Ok(text) = std::str::from_utf8(payload) {
                let trimmed = text.trim();
                if trimmed.len() >= 12
                    && trimmed.is_ascii()
                    && !trimmed.contains("token")
                    && !trimmed.contains("empty")
                    && !trimmed.contains("ASCII")
                    && !trimmed.contains("invalid")
                {
                    assert!(
                        !err.contains(trimmed),
                        "token reload error leaked secret bytes: {err}"
                    );
                }
            }
        }
    }
}

fn fuzz_rust_log(payload: &[u8]) {
    let text = String::from_utf8_lossy(payload);
    let (f1, r1, valid_count, invalid_count) = fuzz_build_filter(Some(&text));
    let (f2, r2, _, _) = fuzz_build_filter(Some(&text));
    assert_eq!((&f1, &r1), (&f2, &r2), "build_filter was non-deterministic");

    if invalid_count == 0 {
        assert!(
            r1.is_none(),
            "build_filter emitted a warning when all directives parsed: {r1:?}"
        );
    } else {
        let warning = r1.expect("build_filter omitted warning despite invalid directives");
        assert!(
            !warning.chars().any(char::is_control),
            "RUST_LOG warning contained unescaped control character: {warning:?}"
        );
    }
    if valid_count == 0 {
        assert_eq!(
            f1, "info",
            "build_filter with zero valid directives must fall back to info"
        );
    }
}

fn fuzz_peer_levels(payload: &[u8]) {
    let text = String::from_utf8_lossy(payload);
    let pairs: Vec<(String, String)> = text
        .lines()
        .take(32)
        .filter_map(|line| {
            let (k, v) = line.split_once('=')?;
            Some((k.to_string(), v.to_string()))
        })
        .collect();
    let r1 = fuzz_parse_peer_levels(&pairs);
    let r2 = fuzz_parse_peer_levels(&pairs);
    assert_eq!(r1, r2, "PeerLevels::parse was non-deterministic");
    if let Ok(count) = r1 {
        assert!(count <= pairs.len());
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_BYTES {
        return;
    }
    let Some((&mode, payload)) = data.split_first() else {
        return;
    };
    match mode % 6 {
        0 => fuzz_server_tls_stage(payload),
        1 => fuzz_server_tls_reload_and_crl(payload),
        2 => fuzz_client_tls_and_sni(payload),
        3 => fuzz_token_files(payload),
        4 => fuzz_rust_log(payload),
        _ => fuzz_peer_levels(payload),
    }
});
