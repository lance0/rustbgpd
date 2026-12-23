//! Replays the cases of the Lean model in `formal/rs-control` through the
//! functions that decide and rewrite a route with control communities.
//!
//! `rs_control_vectors.txt` holds a small set. `just check-rs-control` proves the
//! model, checks that the file is current, and sets `RS_CONTROL_VECTORS` to a
//! larger set. The record format is described in `formal/rs-control/Vectors.lean`.

use rustbgpd_wire::LargeCommunity;

use super::*;
use crate::manager::distribution::rs_control::{
    ControlTagInventory, RsControlVerdicts, rs_control_prepend_count, rs_control_projection,
    rs_control_route_rewrite, rs_control_route_tagged, rs_control_suppressed,
};

/// A comma-separated list, `-` when empty.
fn list<T>(field: &str, item: impl Fn(&str) -> T) -> Vec<T> {
    let items = (field != "-").then(|| field.split(','));
    items.into_iter().flatten().map(item).collect()
}

fn asns(field: &str) -> Vec<u32> {
    list(field, |asn| asn.parse().unwrap())
}

fn standard(field: &str) -> Vec<u32> {
    list(field, |community| {
        let (admin, value) = community.split_once(':').unwrap();
        let half = |half: &str| u32::from(half.parse::<u16>().unwrap());
        (half(admin) << 16) | half(value)
    })
}

fn large(field: &str) -> Vec<LargeCommunity> {
    list(field, |community| {
        let parts: Vec<u32> = community.split(':').map(|n| n.parse().unwrap()).collect();
        let &[global_admin, local_data1, local_data2] = parts.as_slice() else {
            panic!("bad large community {community}")
        };
        LargeCommunity {
            global_admin,
            local_data1,
            local_data2,
        }
    })
}

/// What the spec says that the client receives.
#[derive(Debug, PartialEq)]
struct Sent {
    prepends: u8,
    path: Vec<u32>,
    standard: Vec<u32>,
    large: Vec<LargeCommunity>,
}

fn check(line: &str) -> Result<(), String> {
    let fields: Vec<&str> = line.split(' ').collect();
    let &[
        on,
        rs,
        peer,
        received,
        received_large,
        path,
        staged,
        staged_large,
        prepends,
        sent_path,
        sent,
        sent_large,
    ] = fields.as_slice()
    else {
        panic!("bad case {line}")
    };
    let (rs, peer): (u32, u32) = (rs.parse().unwrap(), peer.parse().unwrap());
    let session = (on == "1").then_some((rs, peer));
    let (received, received_large) = (standard(received), large(received_large));
    let expected = (prepends != "x").then(|| Sent {
        prepends: prepends.parse().unwrap(),
        path: asns(sent_path),
        standard: standard(sent),
        large: large(sent_large),
    });

    let decide = |standard: &[u32], large: &[LargeCommunity]| {
        (!rs_control_suppressed(standard, large, session))
            .then(|| session.map_or(0, |(rs, peer)| rs_control_prepend_count(large, rs, peer)))
    };
    let verdict = decide(&received, &received_large);
    let expected_verdict = expected.as_ref().map(|sent| sent.prepends);
    if verdict != expected_verdict {
        return Err(format!("verdict {verdict:?}"));
    }
    if session.is_some() {
        // The group index and the reload projection take the same decision.
        let (suppressed, prepends) =
            RsControlVerdicts::new(&received, &received_large, rs).verdict(peer);
        let indexed = (!suppressed).then_some(prepends);
        if indexed != expected_verdict {
            return Err(format!("indexed verdict {indexed:?}"));
        }
        let (standard, large) = rs_control_projection(&received, &received_large, &[rs]);
        let projected = decide(&standard, &large);
        if projected != expected_verdict {
            return Err(format!("projected verdict {projected:?}"));
        }
        // An untagged route rides the shared emission, without a verdict.
        let mut inventory = ControlTagInventory::default();
        inventory.record(&received, &received_large);
        for tagged in [
            rs_control_route_tagged(&received, &received_large, rs),
            inventory.tagged(rs),
        ] {
            if !tagged && expected_verdict != Some(0) {
                return Err("classified as untagged".to_owned());
            }
        }
    }

    let Some(expected) = expected else {
        return Ok(());
    };
    let mut route = make_route_with_as_path(
        Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24),
        Ipv4Addr::new(192, 0, 2, 1),
        asns(path),
    );
    AttrSet::edit(&mut route.attributes, |attrs| {
        attrs.push(PathAttribute::Communities(standard(staged)));
        attrs.push(PathAttribute::LargeCommunities(large(staged_large)));
    });
    rs_control_route_rewrite(&mut route, &received_large, session);
    let actual = Sent {
        prepends: expected.prepends,
        path: route.as_path().unwrap().asns().collect(),
        standard: route.communities().to_vec(),
        large: route.large_communities().to_vec(),
    };
    if actual != expected {
        return Err(format!("sent {actual:?}"));
    }
    Ok(())
}

#[test]
fn rust_agrees_with_lean_cases() {
    let cases = std::env::var_os("RS_CONTROL_VECTORS").map_or_else(
        || include_str!("rs_control_vectors.txt").to_owned(),
        |path| std::fs::read_to_string(path).unwrap(),
    );
    let differences: Vec<String> = cases
        .lines()
        .filter_map(|line| check(line).err().map(|error| format!("{error}: {line}")))
        .collect();
    let checked = cases.lines().count();
    println!("checked {checked} cases, differed {}", differences.len());
    assert!(checked >= 400);
    assert!(
        differences.is_empty(),
        "Rust differs from the Lean spec in {} of {checked} cases, first:\n{}",
        differences.len(),
        differences[..differences.len().min(5)].join("\n")
    );
}
