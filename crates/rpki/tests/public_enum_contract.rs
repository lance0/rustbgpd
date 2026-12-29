//! Downstream construction and matching contracts for the public RPKI enums.

#![deny(unsafe_code)]
#![deny(clippy::all)]
#![warn(clippy::pedantic)]

use std::collections::HashSet;
use std::sync::Arc;

use rustbgpd_rpki::aspa::ProviderAuth;
use rustbgpd_rpki::rtr_client::RtrError;
use rustbgpd_rpki::rtr_codec::{RtrDecodeError, RtrEncodeError, RtrPdu};
use rustbgpd_rpki::{
    AspaTable, AspaTableUpdate, RpkiTableUpdate, RtrClientConfig, ValidationSnapshot,
    ValidationTableUpdate, VrpTable,
};

#[test]
fn public_enum_construction_and_closed_application_matches() {
    let pdu = RtrPdu::SerialQuery {
        session_id: 7,
        serial: 42,
    };
    match &pdu {
        RtrPdu::SerialQuery { session_id, serial } => {
            assert_eq!((*session_id, *serial), (7, 42));
        }
        other => panic!("unexpected PDU: {other:?}"),
    }
    let mut bytes = Vec::new();
    pdu.encode(&mut bytes).unwrap();
    assert_eq!(RtrPdu::decode(&bytes).unwrap(), (pdu, bytes.len()));
    let mut reset_bytes = Vec::new();
    RtrPdu::ResetQuery.encode(&mut reset_bytes).unwrap();
    assert_eq!(
        RtrPdu::decode(&reset_bytes).unwrap(),
        (RtrPdu::ResetQuery, reset_bytes.len())
    );

    match RtrDecodeError::InvalidVersion(3) {
        RtrDecodeError::InvalidVersion(version) => assert_eq!(version, 3),
        other => panic!("unexpected decode error: {other:?}"),
    }
    match (RtrEncodeError::LengthOverflow {
        field: "error text",
        len: usize::MAX,
    }) {
        RtrEncodeError::LengthOverflow { field, len } => {
            assert_eq!(field, "error text");
            assert_eq!(len, usize::MAX);
        }
        other => panic!("unexpected encode error: {other:?}"),
    }
    match (RtrError::VersionMismatch {
        expected: 2,
        got: 1,
    }) {
        RtrError::VersionMismatch { expected, got } => {
            assert_eq!((expected, got), (2, 1));
        }
        other => panic!("unexpected client error: {other:?}"),
    }

    for (auth, expected) in [
        (ProviderAuth::ProviderPlus, "provider"),
        (ProviderAuth::NotProviderPlus, "non-provider"),
        (ProviderAuth::NoAttestation, "no attestation"),
    ] {
        let actual = match auth {
            ProviderAuth::ProviderPlus => "provider",
            ProviderAuth::NotProviderPlus => "non-provider",
            ProviderAuth::NoAttestation => "no attestation",
        };
        assert_eq!(actual, expected);
    }

    let server = "127.0.0.1:3323".parse().unwrap();
    let mut config = RtrClientConfig::new(server);
    assert_eq!(config.server_addr, server);
    assert_eq!(config.refresh_interval, 3600);
    assert_eq!(config.retry_interval, 600);
    assert_eq!(config.expire_interval, 7200);
    assert_eq!(config.max_expire_interval, None);
    // Another crate can still set every field.
    config.server_addr = "127.0.0.1:3324".parse().unwrap();
    config.refresh_interval = 60;
    config.retry_interval = 10;
    config.expire_interval = 600;
    config.max_expire_interval = Some(900);
    assert_eq!(config.clone().max_expire_interval, Some(900));

    let vrp_table = Arc::new(VrpTable::new(Vec::new()));
    let aspa_table = Arc::new(AspaTable::new(Vec::new()));
    let snapshot =
        ValidationSnapshot::new(Some(Arc::clone(&vrp_table)), Some(Arc::clone(&aspa_table)));
    assert!(snapshot.vrp_table.is_some());
    assert!(snapshot.aspa_table.is_some());

    let vrps = RpkiTableUpdate::new(vrp_table, None);
    let aspas = AspaTableUpdate::new(aspa_table, Some(HashSet::from([65001])));
    let combined = ValidationTableUpdate::new(Some(vrps), Some(aspas));
    assert!(combined.vrps.is_some());
    assert_eq!(
        combined
            .aspas
            .as_ref()
            .and_then(|a| a.changed_customer_asns.as_ref()),
        Some(&HashSet::from([65001]))
    );
}
