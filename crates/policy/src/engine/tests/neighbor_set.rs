//! A compiled neighbor set answers from an index once a list is long. The
//! answers, identities and rendering stay those of the configured lists.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::*;
use crate::engine::explain::render_expr;
use crate::ir::MatchExpr;
use crate::sets::{NEIGHBOR_LOOKUP_STEPS, NeighborSet, SharedNeighborSets};

/// The member-by-member rule that the index stands for.
fn walk(set: &NeighborSetMatch, ctx: &RouteContext<'_>) -> (bool, bool) {
    let address = ctx.peer_address.map(|a| set.addresses.contains(&a));
    let asn = ctx.peer_asn.map(|a| set.remote_asns.contains(&a));
    let group = ctx
        .peer_group
        .map(|g| set.peer_groups.iter().any(|name| name == g));
    let sides = [
        (set.addresses.is_empty(), address),
        (set.remote_asns.is_empty(), asn),
        (set.peer_groups.is_empty(), group),
    ];
    (
        sides.iter().any(|(_, held)| *held == Some(true)),
        sides.iter().any(|(empty, _)| !empty)
            && sides
                .iter()
                .all(|(empty, held)| *empty || *held == Some(false)),
    )
}

/// Addresses that are easy to confuse: an IPv4 address, the same one mapped
/// into IPv6, and an IPv6 address with the same low bytes.
fn address(n: u32) -> IpAddr {
    let v4 = Ipv4Addr::from(0x0a00_0000 + n / 3);
    match n % 3 {
        0 => v4.into(),
        1 => v4.to_ipv6_mapped().into(),
        _ => Ipv6Addr::from((0xfe80 << 112) | u128::from(u32::from(v4))).into(),
    }
}

fn peer(
    peer_address: Option<IpAddr>,
    peer_asn: Option<u32>,
    peer_group: Option<&str>,
) -> RouteContext<'_> {
    RouteContext {
        peer_address,
        peer_asn,
        peer_group,
        ..ctx(
            v4_prefix([192, 0, 2, 0], 24),
            &[],
            &[],
            &[],
            "",
            0,
            RpkiValidation::NotFound,
        )
    }
}

fn guarded(set: NeighborSetMatch) -> PolicyChain {
    let mut statement = stmt(None, PolicyAction::Deny, vec![]);
    statement.match_neighbor_set = Some(set.into());
    PolicyChain::new(vec![Policy {
        entries: vec![statement],
        default_action: PolicyAction::Permit,
    }])
}

#[test]
fn answers_equal_a_walk_over_the_lists() {
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = |bound: u32| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        u32::try_from(state % u64::from(bound)).unwrap()
    };
    let mut seen = std::collections::HashMap::new();
    for _ in 0..4_000 {
        // Members repeat and stand in any order. Lengths reach past the
        // limit for a list; a kind is often empty.
        let mut members = |bound: u32| -> Vec<u32> {
            let len = [0, 0, 1, 3, 4, 5, 9, 40][next(8) as usize];
            (0..len).map(|_| next(bound)).collect()
        };
        let set = NeighborSetMatch {
            addresses: members(60).into_iter().map(address).collect(),
            remote_asns: members(60),
            peer_groups: members(60).iter().map(|n| format!("g{n}")).collect(),
        };
        let compiled = Arc::<NeighborSet>::from(set.clone());
        assert_eq!(**compiled, set);
        assert_eq!(format!("{compiled:?}"), format!("{set:?}"));
        let chain = guarded(set.clone());
        for _ in 0..20 {
            let group = format!("g{}", next(60));
            let ctx = peer(
                (next(4) > 0).then(|| address(next(60))),
                (next(4) > 0).then(|| next(60)),
                (next(4) > 0).then_some(group.as_str()),
            );
            let expected = walk(&set, &ctx);
            let asked = (ctx.peer_address, ctx.peer_asn, ctx.peer_group);
            assert_eq!(
                (
                    compiled.matches(asked.0, asked.1, asked.2),
                    compiled.matches_ne(asked.0, asked.1, asked.2),
                ),
                expected,
                "{set:?} asked for {asked:?}"
            );
            assert_eq!(
                chain.evaluate(&ctx).action == PolicyAction::Deny,
                expected.0,
                "{set:?} asked for {asked:?} by a policy"
            );
            let longest = set.addresses.len().max(set.remote_asns.len());
            let long = longest.max(set.peer_groups.len()) > 4;
            *seen.entry((long, expected)).or_insert(0) += 1;
        }
    }
    // Short and long, each with a match, a `!=` match and neither.
    assert_eq!(seen.len(), 6, "{seen:?}");
    assert!(seen.values().all(|count| *count > 1_000), "{seen:?}");
}

#[test]
fn work_for_a_route_does_not_grow_with_the_set() {
    let steps = |n: u32| {
        let set = NeighborSetMatch {
            addresses: (0..n).map(|i| Ipv4Addr::from(i).into()).collect(),
            remote_asns: (0..n).collect(),
            peer_groups: (0..n).map(|i| format!("g{i}")).collect(),
        };
        let chain = guarded(set);
        let other = peer(
            Some(Ipv4Addr::BROADCAST.into()),
            Some(u32::MAX),
            Some("other"),
        );
        assert_eq!(chain.evaluate(&other).action, PolicyAction::Permit);
        NEIGHBOR_LOOKUP_STEPS.set(0);
        for _ in 0..10 {
            assert_eq!(chain.evaluate(&other).action, PolicyAction::Permit);
        }
        NEIGHBOR_LOOKUP_STEPS.get()
    };
    assert_eq!(steps(4), 10 * 3 * 4, "a short list is compared");
    assert_eq!(steps(5), 10 * 3, "one probe for each kind");
    assert_eq!(steps(1_000), 10 * 3, "one probe for each kind");
}

/// The bytes that a warm checkpoint stores, the text of a statement and the text
/// that explain shows keep the configured order and duplicates and know nothing of the index.
#[test]
fn a_long_set_keeps_its_identity_and_rendering() {
    let asns = vec![65_009, 65_001, 65_005, 65_001, 1, 2, 3, 4, 5, 6];
    let set = NeighborSetMatch {
        addresses: vec![address(0), address(1)],
        remote_asns: asns.clone(),
        peer_groups: vec!["edge".to_string()],
    };
    let chain = guarded(set.clone());
    let identity = String::from_utf8(chain.warm_checkpoint_identity_v1().unwrap()).unwrap();
    let stored = "NeighborSetMatch { \
                  addresses: [10.0.0.0, ::ffff:10.0.0.0], \
                  remote_asns: [65009, 65001, 65005, 65001, 1, 2, 3, 4, 5, 6], \
                  peer_groups: [\"edge\"] }";
    assert!(
        identity.contains(&format!("NeighborIn({stored})")),
        "{identity}"
    );
    // The text of the statement is part of the update-group fingerprint.
    let statement = format!("{:?}", chain.policies[0].entries[0]);
    assert!(
        statement.contains(&format!("match_neighbor_set: Some({stored})")),
        "{statement}"
    );

    let mut reordered = set.clone();
    reordered.remote_asns.swap(0, 1);
    let reordered = guarded(reordered);
    assert_ne!(chain.compiled(), reordered.compiled());
    assert_eq!(chain.compiled(), guarded(set).compiled());

    let guard = &chain.compiled().policies[0].terms[0].guard;
    assert!(matches!(guard, MatchExpr::NeighborIn(_)), "{guard:?}");
    let rendered = render_expr(guard, chain.compiled());
    let asns: Vec<_> = asns.iter().map(|n| format!("peer.asn == {n}")).collect();
    assert_eq!(
        rendered,
        format!(
            "peer.address == 10.0.0.0 || peer.address == ::ffff:10.0.0.0 || {} || \
             peer.group == \"edge\"",
            asns.join(" || ")
        )
    );
}

/// Looking for unused sets costs a constant number of checks for each new set,
/// and the entries of unused sets stay bounded over many reloads.
#[test]
fn sweeps_of_the_shared_sets_stay_linear() {
    let mut sets = SharedNeighborSets::default();
    let mut next = 0;
    let mut add = |sets: &mut SharedNeighborSets| {
        next += 1;
        let lists = NeighborSetMatch {
            remote_asns: vec![next],
            ..NeighborSetMatch::default()
        };
        NeighborSet::shared_in(sets, lists)
    };
    NEIGHBOR_LOOKUP_STEPS.set(0);
    let mut live: Vec<_> = (0..4_096).map(|_| add(&mut sets)).collect();
    let steps = NEIGHBOR_LOOKUP_STEPS.replace(0);
    assert!(steps <= 2 * live.len(), "{steps} checks");

    // Leave one free place, so that a sweep during the reloads below can free
    // no more than the one set that the reload before it replaced.
    while sets.len() + 1 < sets.capacity() {
        live.push(add(&mut sets));
    }
    NEIGHBOR_LOOKUP_STEPS.set(0);
    let reloads = 10 * live.len();
    let mut most = 0;
    for _ in 0..reloads {
        drop(add(&mut sets));
        most = most.max(sets.len());
    }
    let steps = NEIGHBOR_LOOKUP_STEPS.get();
    assert!(steps <= 3 * reloads, "{steps} checks, {reloads} reloads");
    // The table doubles only while it has room for fewer than four times the
    // sets in use. Without sweeps it would hold eleven times as many.
    assert!(most <= 8 * live.len(), "{most} entries");
    println!(
        "{} in use, {steps} checks, {reloads} reloads, {most} entries",
        live.len()
    );
    for (asn, set) in (1..).zip(&live) {
        let lists = NeighborSetMatch {
            remote_asns: vec![asn],
            ..NeighborSetMatch::default()
        };
        assert!(Arc::ptr_eq(set, &NeighborSet::shared_in(&mut sets, lists)));
    }
}
