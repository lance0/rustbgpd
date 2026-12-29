#![no_main]
//! Fuzz `rbgp diff` NDJSON snapshot ingestion through the real parser.
//!
//! Arbitrary line streams within the byte and route caps return either a
//! complete snapshot or a refusal, never a panic or an over-cap result.
//! Producer goldens are pinned as seeds and keep their route counts.

use std::collections::BTreeSet;
use std::path::Path;

use libfuzzer_sys::fuzz_target;
use rustbgpctl::ribdiff::FamilyId;
use rustbgpctl::ribdiff_snapshot::parse_snapshot;

const MAX_INPUT_BYTES: u64 = 65_536;
const MAX_ROUTES: usize = 64;
const FROM_MRT: &[u8] = include_bytes!("../seeds/ribdiff_snapshot/from-mrt.ndjson");
const FROM_BMP: &[u8] = include_bytes!("../seeds/ribdiff_snapshot/from-bmp.ndjson");
const RR_FROM_BMP: &[u8] = include_bytes!("../seeds/ribdiff_snapshot/rr-from-bmp.ndjson");
const BIRD_M83: &[u8] = include_bytes!("../seeds/ribdiff_snapshot/bird-m83.ndjson");
const SESSION_VPNV4: &[u8] = include_bytes!("../seeds/ribdiff_snapshot/session-vpnv4.ndjson");
const SESSION_EVPN: &[u8] = include_bytes!("../seeds/ribdiff_snapshot/session-evpn.ndjson");
const EMPTY: &[u8] = include_bytes!("../seeds/ribdiff_snapshot/empty.ndjson");
const V1_MINIMAL: &[u8] = include_bytes!("../seeds/ribdiff_snapshot/v1-minimal.ndjson");
const MANY_ROUTES: &[u8] = include_bytes!("../seeds/ribdiff_snapshot/many-routes.ndjson");

fn retained_routes(snapshot: &rustbgpctl::ribdiff_snapshot::SnapshotData) -> usize {
    snapshot.peers.values().map(|peer| peer.records.len()).sum()
}

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_BYTES as usize {
        return;
    }
    let path = Path::new("snapshot.ndjson");
    let unfiltered = parse_snapshot(
        data,
        path,
        MAX_ROUTES,
        MAX_INPUT_BYTES,
        &[],
        &BTreeSet::new(),
        &[],
    );
    let Ok(snapshot) = unfiltered else {
        assert!(
            ![
                FROM_MRT,
                FROM_BMP,
                RR_FROM_BMP,
                BIRD_M83,
                SESSION_VPNV4,
                SESSION_EVPN,
                EMPTY,
                V1_MINIMAL
            ]
            .contains(&data),
            "the parser refused a valid seed"
        );
        // A refusal under one filter set must still exercise the filtered path
        // without panicking.
        let _ = parse_snapshot(
            data,
            path,
            MAX_ROUTES,
            MAX_INPUT_BYTES,
            &[FamilyId::IPV4_UNICAST],
            &BTreeSet::from(["192.0.2.9".parse().unwrap()]),
            &["med".to_string()],
        );
        if data == MANY_ROUTES {
            assert!(
                parse_snapshot(data, path, 65, MAX_INPUT_BYTES, &[], &BTreeSet::new(), &[]).is_ok(),
                "the 65-route seed must parse when the cap is 65"
            );
        }
        return;
    };
    let retained = retained_routes(&snapshot);
    assert!(retained <= MAX_ROUTES, "parser retained {retained} routes");

    let seed_count = if data == FROM_MRT {
        Some(3)
    } else if data == FROM_BMP {
        Some(5)
    } else if data == RR_FROM_BMP {
        Some(1)
    } else if data == BIRD_M83 {
        Some(4)
    } else if data == SESSION_VPNV4 {
        Some(1)
    } else if data == SESSION_EVPN {
        Some(5)
    } else if data == EMPTY {
        Some(0)
    } else if data == V1_MINIMAL {
        Some(1)
    } else {
        None
    };
    if let Some(expected) = seed_count {
        assert_eq!(retained, expected, "producer golden route count changed");
    }

    if let Some(scope) = snapshot.capture {
        assert!(scope.eor, "accepted a session without End-of-RIB");
        assert!(
            snapshot
                .peers
                .iter()
                .all(|(peer, bucket)| (*peer, bucket.asn) == (scope.peer, scope.peer_asn)),
            "accepted a route outside the capture scope"
        );
    }

    if retained > 0 {
        assert!(
            parse_snapshot(
                data,
                path,
                retained - 1,
                MAX_INPUT_BYTES,
                &[],
                &BTreeSet::new(),
                &[]
            )
            .is_err(),
            "parser accepted {retained} routes with max_routes {}",
            retained - 1
        );
    }
    if !data.is_empty() {
        assert!(
            parse_snapshot(
                data,
                path,
                MAX_ROUTES,
                data.len() as u64 - 1,
                &[],
                &BTreeSet::new(),
                &[]
            )
            .is_err(),
            "parser accepted {} bytes with a shorter max_input_bytes",
            data.len()
        );
    }

    if let Some(peer) = snapshot.peers.keys().next().copied() {
        let filtered = parse_snapshot(
            data,
            path,
            MAX_ROUTES,
            MAX_INPUT_BYTES,
            &[],
            &BTreeSet::from([peer]),
            &["med".to_string(), "unknown".to_string()],
        )
        .expect("a peer-filtered complete snapshot must parse");
        assert!(filtered.peers.keys().all(|address| *address == peer));
        let filtered_retained = retained_routes(&filtered);
        assert!(filtered_retained <= retained);
        assert!(filtered.peers.values().all(|bucket| {
            bucket
                .records
                .iter()
                .all(|(_, _, route)| route.attrs.med.is_none() && route.attrs.unknown.is_empty())
        }));
    }
});
