//! Opt-in replay of the cases written by `formal/aspa/Vectors.lean`.

use std::collections::BTreeMap;

use rustbgpd_rpki::aspa::ProviderAuth;
use rustbgpd_rpki::aspa_verify::{validation_context, verify, verify_detailed};
use rustbgpd_rpki::{AspaInvalidHop, AspaRecord, AspaTable, AspaVerificationResult};
use rustbgpd_wire::{AsPath, AsPathSegment, AspaValidation, BgpRole};

/// The parts of a list, where `-` is an empty one.
fn parts(field: &str, separator: char) -> impl Iterator<Item = &str> {
    field.split(separator).filter(|part| *part != "-")
}

fn asns(field: &str) -> Vec<u32> {
    field.split(',').map(|asn| asn.parse().unwrap()).collect()
}

fn hop(field: &str) -> (u32, u32) {
    let (customer, provider) = field.split_once('>').unwrap();
    (customer.parse().unwrap(), provider.parse().unwrap())
}

/// The local role for a session with this neighbor.
fn local_role(neighbor: &str) -> Option<BgpRole> {
    match neighbor {
        "unset" => None,
        "customer" => Some(BgpRole::Provider),
        "peer" => Some(BgpRole::Peer),
        "rs-client" => Some(BgpRole::RouteServer),
        "route-server" => Some(BgpRole::RouteServerClient),
        "provider" => Some(BgpRole::Customer),
        _ => panic!("bad neighbor role {neighbor}"),
    }
}

#[test]
#[ignore = "needs the cases of formal/aspa/check.sh in ASPA_VECTORS"]
fn replay_lean_cases() {
    let file = std::env::var("ASPA_VECTORS").expect("ASPA_VECTORS names the file of cases");
    let cases = std::fs::read_to_string(file).unwrap();
    let mut checked = 0;
    let mut differed: BTreeMap<&str, usize> = BTreeMap::new();
    for line in cases.lines() {
        let fields: Vec<&str> = line.split(' ').collect();
        let &[
            neighbor,
            neighbor_asn,
            path,
            table,
            pairs,
            direction,
            verdict,
            invalid_hop,
        ] = fields.as_slice()
        else {
            panic!("bad case {line}")
        };
        let path = AsPath {
            segments: parts(path, '+')
                .map(|segment| match segment.split_once(':').unwrap() {
                    ("seq", list) => AsPathSegment::AsSequence(asns(list)),
                    ("set", list) => AsPathSegment::AsSet(asns(list)),
                    _ => panic!("bad segment {segment}"),
                })
                .collect(),
        };
        let records = parts(table, ';').map(|record| {
            let (customer, providers) = record.split_once(':').unwrap();
            AspaRecord {
                customer_asn: customer.parse().unwrap(),
                provider_asns: asns(providers),
            }
        });
        let table = AspaTable::new(records.collect());
        for pair in parts(pairs, ',') {
            let (pair, expected) = pair.split_once(':').unwrap();
            let (customer, provider) = hop(pair);
            let expected = match expected {
                "P" => ProviderAuth::ProviderPlus,
                "N" => ProviderAuth::NotProviderPlus,
                "U" => ProviderAuth::NoAttestation,
                _ => panic!("bad pair {pair}"),
            };
            assert_eq!(table.authorized(customer, provider), expected, "{line}");
        }
        let expected = AspaVerificationResult {
            state: match verdict {
                "valid" => AspaValidation::Valid,
                "invalid" => AspaValidation::Invalid,
                "unknown" => AspaValidation::Unknown,
                _ => panic!("bad verdict {verdict}"),
            },
            invalid_hop: parts(invalid_hop, ' ').next().map(|pair| {
                let (customer_asn, provider_asn) = hop(pair);
                AspaInvalidHop {
                    customer_asn,
                    provider_asn,
                }
            }),
        };
        let context = validation_context(neighbor_asn.parse().unwrap(), local_role(neighbor));
        let result = verify_detailed(&path, &table, context);
        assert_eq!(verify(&path, &table, context), result.state, "{line}");
        checked += 1;
        if result != expected {
            let count = differed.entry(direction).or_default();
            *count += 1;
            if *count <= 3 {
                println!("{line}\n    Rust: {result:?}");
            }
        }
    }
    println!("checked {checked} cases, differed {differed:?}");
    assert!(checked > 0, "no cases");
    assert!(
        differed.is_empty(),
        "the Rust verdict differs from the Lean spec"
    );
}
