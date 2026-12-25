//! Criterion benchmark for the import/export policy evaluation hot path.
//!
//! `evaluate_chain_with_attribution` runs once per NLRI on every inbound
//! UPDATE (and per route on export distribution), so its cost scales the
//! whole control plane under churn.
//!
//! Three benchmark groups:
//!
//! - `policy_chain_eval` — the dominant shape, a community-filter chain
//!   walked statement-by-statement at a few chain lengths, plus the
//!   early-terminate (first-statement deny) contrast that bounds the best
//!   case. This is the cross-ref regression baseline. Known step (ADR-0096):
//!   the IR tree-walk costs ~7.2 ns/statement on this walk-everything shape
//!   vs ~5.2 for the old flat-struct matcher (the And-children `Vec` is one
//!   dependent load per statement) while every other shape below improved
//!   20-50%; the ADR's deferred linearized-bytecode pass is the recovery
//!   path if a fully-walked long chain ever dominates a profile.
//! - `policy_predicate_eval` — characterizes the cost-ordered short-circuit
//!   matcher. The `regex_heavy` and `community_heavy` arms each pair an
//!   `evaluated` case (the expensive predicate runs) against a `skipped`
//!   case (a cheap predicate fails first, so the short-circuit skips it);
//!   the delta is the expensive work the short-circuit avoids, and the
//!   relative sizes tell us whether "regex last" is the right order.
//!   `prefix_miss` is the skipped case for a prefix that does not contain
//!   the route while carrying a community + AS_PATH regex that *would* match.
//!   `prefix_heavy` walks a chain whose statements all run a full prefix
//!   evaluation (mask + ge/le bounds) — its absolute cost gates whether a
//!   build-time prefix-mask precompute is worth pursuing.
//! - `set_heavy` — the ADR-0096 set-index claim measured in-repo: a
//!   1,000-prefix list as a statement chain (IR term walk) vs one
//!   indexed `PrefixInSet` IR term. See `bench_set_heavy`.
//! - `community_set` — one `.rpol` community-set probe over a route with
//!   all three community kinds: the exact-member hit and miss that pin
//!   the hash-probe path, and the same set with 40 patterns added. See
//!   `bench_community_set`.
//! - `neighbor_set` — one statement whose neighbor set does not hold the
//!   peer, by kind and number of members. See `bench_neighbor_set`.
//!
//! Run: `cargo bench -p rustbgpd-policy --bench policy_eval`
//! Compare across refs: `bench/compare-criterion.sh --package
//! rustbgpd-policy --bench policy_eval`.

use std::net::{IpAddr, Ipv4Addr};

use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};

use rustbgpd_policy::ir::{
    CompiledChain, CompiledPolicy, MatchExpr, PolicySource, SetId, Term, TermAction,
};
use rustbgpd_policy::sets::{PrefixSetEntry, SetStore};
use rustbgpd_policy::{
    AsPathRegex, CommunityMatch, NeighborSetMatch, Policy, PolicyAction, PolicyChain,
    PolicyStatement, RouteContext, RouteModifications, evaluate_chain_with_attribution,
};
use rustbgpd_wire::{AspaValidation, Ipv4Prefix, Prefix, RpkiValidation};

/// Benches link the allocator the daemon ships with, so allocation-heavy
/// paths are timed under jemalloc rather than the system allocator.
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// A statement that matches any prefix but requires a standard community
/// the benchmarked route does not carry — so evaluation checks prefix
/// (match) then community (miss) and walks on to the next statement.
/// This is the realistic "filter chain" cost: every statement is
/// examined because none short-circuits to a terminal action.
fn non_matching_community_stmt(idx: u32) -> PolicyStatement {
    PolicyStatement {
        prefix: Some(Prefix::V4(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0))),
        ge: Some(0),
        le: Some(32),
        action: PolicyAction::Permit,
        // Require a community the route lacks (route carries 65001:100).
        match_community: vec![CommunityMatch::Standard {
            value: (65500u32 << 16) | idx,
        }],
        match_as_path: None,
        match_neighbor_set: None,
        match_route_type: None,
        match_evpn_route_type: None,
        match_rpki_validation: None,
        match_aspa_validation: None,
        match_as_path_length_ge: None,
        match_as_path_length_le: None,
        match_local_pref_ge: None,
        match_local_pref_le: None,
        match_med_ge: None,
        match_med_le: None,
        match_next_hop: None,
        modifications: RouteModifications::default(),
    }
}

/// Build a chain of `len` non-matching community statements, terminating
/// in the chain's implicit default permit.
fn walk_chain(len: u32) -> PolicyChain {
    PolicyChain::new(vec![Policy {
        entries: (0..len).map(non_matching_community_stmt).collect(),
        default_action: PolicyAction::Permit,
    }])
}

/// A 32-statement chain whose **first** statement matches the route's
/// prefix and denies, followed by 31 non-matching statements that are
/// never reached. This guards short-circuit behaviour: contrasted with
/// `policy_chain_eval/32` (which walks all 32), a working early-out
/// terminates at statement 1 and costs ~the 1-statement walk, not the
/// 32-statement walk — so the trailing tail must be present for the
/// "regardless of chain length behind it" claim to mean anything.
fn early_deny_chain() -> PolicyChain {
    let mut deny = non_matching_community_stmt(0);
    deny.match_community.clear(); // match on prefix alone → Deny terminates
    deny.action = PolicyAction::Deny;
    let mut entries = vec![deny];
    entries.extend((1..32).map(non_matching_community_stmt));
    PolicyChain::new(vec![Policy {
        entries,
        default_action: PolicyAction::Permit,
    }])
}

fn bench_policy_eval(c: &mut Criterion) {
    // Backing data for the borrowed RouteContext fields. Built once;
    // the timed closure only re-runs evaluation.
    let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 20, 30, 0), 24));
    let communities: Vec<u32> = vec![(65001u32 << 16) | 0x0064];
    let as_path_str = "65001 65100 65200".to_string();
    let peer_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));

    let ctx = RouteContext {
        prefix: Some(prefix),
        next_hop: Some(peer_ip),
        extended_communities: &[],
        communities: &communities,
        large_communities: &[],
        as_path_str: &as_path_str,
        as_path: None,
        as_path_len: 3,
        origin_asn: None,
        validation_state: RpkiValidation::NotFound,
        aspa_state: AspaValidation::Unknown,
        peer_address: Some(peer_ip),
        peer_asn: Some(65001),
        peer_group: None,
        route_type: None,
        family: None,
        evpn_route_type: None,
        local_pref: Some(100),
        med: Some(50),
    };

    let mut group = c.benchmark_group("policy_chain_eval");
    for len in [1u32, 8, 32] {
        let chain = walk_chain(len);
        group.bench_with_input(BenchmarkId::from_parameter(len), &chain, |b, chain| {
            b.iter(|| {
                let (result, eval) =
                    evaluate_chain_with_attribution(Some(std::hint::black_box(chain)), &ctx);
                std::hint::black_box((result, eval));
            });
        });
    }
    group.finish();

    let early = early_deny_chain();
    c.bench_function("policy_chain_eval/early_deny", |b| {
        b.iter(|| {
            let (result, eval) =
                evaluate_chain_with_attribution(Some(std::hint::black_box(&early)), &ctx);
            std::hint::black_box((result, eval));
        });
    });
}

/// A statement with every match field unset (matches any route, Permit).
fn blank_permit() -> PolicyStatement {
    PolicyStatement {
        prefix: None,
        ge: None,
        le: None,
        action: PolicyAction::Permit,
        match_community: vec![],
        match_as_path: None,
        match_neighbor_set: None,
        match_route_type: None,
        match_evpn_route_type: None,
        match_rpki_validation: None,
        match_aspa_validation: None,
        match_as_path_length_ge: None,
        match_as_path_length_le: None,
        match_local_pref_ge: None,
        match_local_pref_le: None,
        match_med_ge: None,
        match_med_le: None,
        match_next_hop: None,
        modifications: RouteModifications::default(),
    }
}

/// Wrap a single statement in a chain that otherwise defaults to Permit.
fn single(statement: PolicyStatement) -> PolicyChain {
    PolicyChain::new(vec![Policy {
        entries: vec![statement],
        default_action: PolicyAction::Permit,
    }])
}

fn matching_prefix() -> Prefix {
    Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 20, 30, 0), 24))
}

/// A statement that matches the route's prefix and carries an AS_PATH regex
/// that matches the route's AS_PATH. When `cheap_fail`, a Tier-1 scalar the
/// route fails is added so the short-circuit returns before the regex.
fn regex_stmt(cheap_fail: bool) -> PolicyStatement {
    let mut s = blank_permit();
    s.prefix = Some(matching_prefix());
    s.ge = Some(24);
    s.le = Some(32);
    s.match_as_path = Some(AsPathRegex::new("_65100_").unwrap());
    if cheap_fail {
        s.match_local_pref_ge = Some(999); // route LOCAL_PREF is 100
    }
    s
}

/// A statement whose community criterion is present at the end of the route's
/// (large) community set, so the scan does real work. `cheap_fail` adds a
/// Tier-1 scalar miss so the short-circuit returns before the scan.
fn community_stmt(cheap_fail: bool) -> PolicyStatement {
    let mut s = blank_permit();
    s.prefix = Some(matching_prefix());
    s.ge = Some(24);
    s.le = Some(32);
    s.match_community = vec![CommunityMatch::Standard {
        value: (65001u32 << 16) | 0x0040,
    }];
    if cheap_fail {
        s.match_local_pref_ge = Some(999);
    }
    s
}

/// A statement on a network the route is not part of (prefix miss at Tier 2),
/// carrying a community filter and an AS_PATH regex that *would* match if
/// reached — so the measured cost is purely the skipped expensive work.
fn prefix_miss_stmt() -> PolicyStatement {
    let mut s = blank_permit();
    s.prefix = Some(Prefix::V4(Ipv4Prefix::new(
        Ipv4Addr::new(192, 168, 0, 0),
        16,
    )));
    s.ge = Some(16);
    s.le = Some(32);
    s.match_community = vec![CommunityMatch::Standard {
        value: (65001u32 << 16) | 0x0040,
    }];
    s.match_as_path = Some(AsPathRegex::new("_65100_").unwrap());
    s
}

/// A chain whose statements match the route's network but exclude its length
/// via ge/le, so the prefix matcher runs in full (mask + bounds) and returns
/// false — the chain walks every statement doing prefix work only.
fn prefix_heavy_chain(len: u32) -> PolicyChain {
    let entries = (0..len)
        .map(|_| {
            let mut s = blank_permit();
            s.prefix = Some(matching_prefix());
            s.ge = Some(32);
            s.le = Some(32);
            s
        })
        .collect();
    PolicyChain::new(vec![Policy {
        entries,
        default_action: PolicyAction::Permit,
    }])
}

fn predicate_ctx<'a>(
    prefix: Prefix,
    communities: &'a [u32],
    as_path_str: &'a str,
    peer_ip: IpAddr,
) -> RouteContext<'a> {
    RouteContext {
        prefix: Some(prefix),
        next_hop: Some(peer_ip),
        extended_communities: &[],
        communities,
        large_communities: &[],
        as_path_str,
        as_path: None,
        as_path_len: 3,
        origin_asn: None,
        validation_state: RpkiValidation::NotFound,
        aspa_state: AspaValidation::Unknown,
        peer_address: Some(peer_ip),
        peer_asn: Some(65001),
        peer_group: None,
        route_type: None,
        family: None,
        evpn_route_type: None,
        local_pref: Some(100),
        med: Some(50),
    }
}

fn bench_policy_predicate_eval(c: &mut Criterion) {
    let prefix = matching_prefix();
    let one_community: Vec<u32> = vec![(65001u32 << 16) | 0x0064];
    let many_communities: Vec<u32> = (1..=64u32).map(|i| (65001u32 << 16) | i).collect();
    let as_path_str = "65001 65100 65200".to_string();
    let peer_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));

    let ctx_one = predicate_ctx(prefix, &one_community, &as_path_str, peer_ip);
    let ctx_many = predicate_ctx(prefix, &many_communities, &as_path_str, peer_ip);

    let regex_eval = single(regex_stmt(false));
    let regex_skip = single(regex_stmt(true));
    let community_eval = single(community_stmt(false));
    let community_skip = single(community_stmt(true));
    let prefix_miss = single(prefix_miss_stmt());
    let prefix_heavy = prefix_heavy_chain(32);

    let mut group = c.benchmark_group("policy_predicate_eval");

    // regex_heavy: the AS_PATH regex runs vs. a cheap miss skipping it.
    group.bench_function("regex_heavy/evaluated", |b| {
        b.iter(|| {
            let r =
                evaluate_chain_with_attribution(Some(std::hint::black_box(&regex_eval)), &ctx_one);
            std::hint::black_box(r);
        });
    });
    group.bench_function("regex_heavy/skipped", |b| {
        b.iter(|| {
            let r =
                evaluate_chain_with_attribution(Some(std::hint::black_box(&regex_skip)), &ctx_one);
            std::hint::black_box(r);
        });
    });

    // community_heavy: a full community scan runs vs. a cheap miss skipping it.
    group.bench_function("community_heavy/evaluated", |b| {
        b.iter(|| {
            let r = evaluate_chain_with_attribution(
                Some(std::hint::black_box(&community_eval)),
                &ctx_many,
            );
            std::hint::black_box(r);
        });
    });
    group.bench_function("community_heavy/skipped", |b| {
        b.iter(|| {
            let r = evaluate_chain_with_attribution(
                Some(std::hint::black_box(&community_skip)),
                &ctx_many,
            );
            std::hint::black_box(r);
        });
    });

    // prefix_miss: prefix miss at Tier 2 skips a would-match community + regex.
    group.bench_function("prefix_miss", |b| {
        b.iter(|| {
            let r = evaluate_chain_with_attribution(
                Some(std::hint::black_box(&prefix_miss)),
                &ctx_many,
            );
            std::hint::black_box(r);
        });
    });

    // prefix_heavy: walk a chain doing full prefix evaluation per statement
    // (gates whether a build-time prefix-mask precompute is worth pursuing).
    group.bench_function("prefix_heavy/32", |b| {
        b.iter(|| {
            let r = evaluate_chain_with_attribution(
                Some(std::hint::black_box(&prefix_heavy)),
                &ctx_one,
            );
            std::hint::black_box(r);
        });
    });

    group.finish();
}

/// The ADR-0096 headline measurement: a 1,000-prefix customer list
/// expressed the only way TOML chains allow (1,000 statements) versus
/// a single indexed set-match IR term. Two arms over the same
/// non-member route — the worst case, where every statement (or the
/// one set probe) runs to completion:
///
/// - `ir_1000_terms` — the 1,000-statement chain through the IR
///   term walk: what existing TOML configs get automatically.
/// - `ir_prefix_set` — one `PrefixInSet` term over the interned set:
///   what the `.rpol` frontend (and any set-aware frontend) emits.
fn bench_set_heavy(c: &mut Criterion) {
    let prefixes: Vec<Prefix> = (0..1000u32)
        .map(|i| {
            Prefix::V4(Ipv4Prefix::new(
                Ipv4Addr::new(10, u8::try_from(i / 256).unwrap(), (i % 256) as u8, 0),
                24,
            ))
        })
        .collect();

    let statements: Vec<PolicyStatement> = prefixes
        .iter()
        .map(|p| {
            let mut s = blank_permit();
            s.prefix = Some(*p);
            s
        })
        .collect();
    let stmt_chain = PolicyChain::new(vec![Policy {
        entries: statements,
        default_action: PolicyAction::Deny,
    }]);

    let entries: Vec<PrefixSetEntry> = prefixes
        .iter()
        .map(|p| PrefixSetEntry {
            prefix: *p,
            ge: None,
            le: None,
        })
        .collect();
    let mut store = SetStore::new();
    let set = store.prefix_set(&entries);
    let set_chain = CompiledChain {
        policies: vec![CompiledPolicy {
            name: None,
            terms: vec![Term {
                name: None,
                guard: MatchExpr::PrefixInSet(SetId(0)),
                action: TermAction::Permit(RouteModifications::default()),
            }],
            default_action: PolicyAction::Deny,
            source: PolicySource::Toml,
            prepend_bound: 0,
            static_loop_iterations: 0,
        }],
        prefix_sets: vec![set],
        ..CompiledChain::empty()
    };

    // 172.16.0.0/24 is in no member's 10.x.y.0/24 — full walk / probe miss.
    let miss = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(172, 16, 0, 0), 24));
    let communities: Vec<u32> = Vec::new();
    let as_path_str = String::new();
    let peer_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let ctx = predicate_ctx(miss, &communities, &as_path_str, peer_ip);

    let mut group = c.benchmark_group("set_heavy");
    group.bench_function("ir_1000_terms", |b| {
        b.iter(|| {
            let r = evaluate_chain_with_attribution(Some(std::hint::black_box(&stmt_chain)), &ctx);
            std::hint::black_box(r);
        });
    });
    group.bench_function("ir_prefix_set", |b| {
        b.iter(|| {
            let r = std::hint::black_box(&set_chain).evaluate_with_attribution(&ctx);
            std::hint::black_box(r);
        });
    });
    group.finish();
}

/// A `.rpol` community-set probe (`route.any-community in tags`) against a
/// route carrying 30 standard, 5 large and 5 route-target communities.
/// The exact set holds 200 standard, 20 large and 20 RT members. `miss`
/// probes every route community of every kind; `hit` matches on the last
/// standard community. The `pattern_*` arms, registered only on builds
/// that accept community patterns, add 40 patterns to the same
/// set: 16 bucketed by ASN, 8 by value, 4 unbucketed standard patterns, 8
/// large and 4 RT patterns bucketed by global administrator.
fn bench_community_set(c: &mut Criterion) {
    use rustbgpd_wire::{ExtendedCommunity, LargeCommunity};

    let exact: Vec<String> = (0..200)
        .map(|i| format!("64500:{i}"))
        .chain((0..20).map(|i| format!("64500:{i}:1")))
        .chain((0..20).map(|i| format!("RT:64500:{i}")))
        .collect();
    // The set mixes kinds, so the probe is `route.any-community`. Builds
    // that predate it read every kind through `route.communities`, the
    // same IR node, so one file still runs on both sides of an A/B.
    let compile = |members: &[String]| {
        let source = |probe: &str| {
            format!(
                "community-set tags {{ {} }}
                 policy p {{ term t {{ if {probe} in tags {{ reject }} }} term r {{ accept }} }}",
                members.join(", ")
            )
        };
        rustbgpd_policy::rpol::compile_rpol(&source("route.any-community"), &mut SetStore::new())
            .or_else(|_| {
                rustbgpd_policy::rpol::compile_rpol(
                    &source("route.communities"),
                    &mut SetStore::new(),
                )
            })
    };
    let exact_chain = compile(&exact).expect("compiles");
    let mut patterned = exact.clone();
    patterned.extend((0..16).map(|i| format!("{}:*", 64_600 + i)));
    patterned.extend((0..8).map(|i| format!("*:{}", 600 + i)));
    patterned.extend((0..4).map(|i| format!("PRIVATE_AS:{}..{}", 1_000 + 10 * i, 1_009 + 10 * i)));
    patterned.extend((0..8).map(|i| format!("{}:1..9:*", 64_600 + i)));
    patterned.extend((0..4).map(|i| format!("RT:{}:*", 64_600 + i)));
    // Builds that predate community patterns reject the source, so the
    // same file runs there with only the exact arms (an A/B control).
    let pattern_chain = compile(&patterned).ok();

    let miss: Vec<u32> = (0..30).map(|i| (65_010 << 16) | i).collect();
    let mut hit = miss.clone();
    *hit.last_mut().unwrap() = (64_500 << 16) | 199;
    let mut pattern_hit = miss.clone();
    *pattern_hit.last_mut().unwrap() = (64_615 << 16) | 7;
    let large: Vec<LargeCommunity> = (0..5).map(|i| LargeCommunity::new(65_010, i, 1)).collect();
    let ext: Vec<ExtendedCommunity> = (0..5u64)
        .map(|i| ExtendedCommunity::new((0x02 << 48) | (65_010 << 32) | i))
        .collect();
    let as_path_str = String::new();
    let peer_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let route = |communities| RouteContext {
        large_communities: &large,
        extended_communities: &ext,
        ..predicate_ctx(matching_prefix(), communities, &as_path_str, peer_ip)
    };
    let (miss_ctx, hit_ctx) = (route(&miss), route(&hit));
    let pattern_hit_ctx = route(&pattern_hit);
    assert_eq!(exact_chain.evaluate(&miss_ctx).action, PolicyAction::Permit);
    assert_eq!(exact_chain.evaluate(&hit_ctx).action, PolicyAction::Deny);
    let mut arms = vec![
        ("exact_miss", &exact_chain, &miss_ctx),
        ("exact_hit", &exact_chain, &hit_ctx),
    ];
    if let Some(pattern_chain) = &pattern_chain {
        assert_eq!(
            pattern_chain.evaluate(&miss_ctx).action,
            PolicyAction::Permit
        );
        assert_eq!(
            pattern_chain.evaluate(&pattern_hit_ctx).action,
            PolicyAction::Deny
        );
        arms.push(("pattern_miss", pattern_chain, &miss_ctx));
        arms.push(("pattern_hit", pattern_chain, &pattern_hit_ctx));
    }

    let mut group = c.benchmark_group("community_set");
    for (label, chain, ctx) in arms {
        group.bench_function(label, |b| {
            b.iter(|| {
                let r = std::hint::black_box(chain).evaluate(ctx);
                std::hint::black_box(r);
            });
        });
    }
    group.finish();
}

/// LAN-299 value expressions: the arithmetic cost itself, and the
/// constant-action contrast proving chains that use NO arithmetic keep
/// their cost (constant expressions fold to the same IR as literals,
/// and the eval-error slot rides the walk for free). Both chains
/// compile from `.rpol` so they exercise the real frontend output.
fn bench_value_expr(c: &mut Criterion) {
    let mut store = SetStore::new();
    let constant = rustbgpd_policy::rpol::compile_rpol(
        "policy p { term t { if route.med >= 10 { set med 50; set local-pref 200; accept } } }",
        &mut store,
    )
    .expect("compiles");
    // Folded constant ACTIONS are IR-identical to the literal form
    // (guards with arithmetic keep their ValueCmp shape by design);
    // the bench then contrasts real arithmetic (field operands,
    // builtins).
    let folded = rustbgpd_policy::rpol::compile_rpol(
        "policy p { term t { if route.med >= 10 { set med 25 + 25; set local-pref 2 * 100; accept } } }",
        &mut store,
    )
    .expect("compiles");
    assert_eq!(
        constant, folded,
        "constant arithmetic actions fold to the literal IR"
    );
    let arithmetic = rustbgpd_policy::rpol::compile_rpol(
        "policy p { term t { if route.as-path.len * 10 >= route.med { set med route.med + 50; set local-pref min(route.local-pref * 2, 400); accept } } }",
        &mut store,
    )
    .expect("compiles");

    let communities: Vec<u32> = Vec::new();
    let as_path_str = String::new();
    let ctx = RouteContext {
        prefix: Some(matching_prefix()),
        next_hop: None,
        extended_communities: &[],
        communities: &communities,
        large_communities: &[],
        as_path_str: &as_path_str,
        as_path: None,
        as_path_len: 3,
        origin_asn: Some(65200),
        validation_state: RpkiValidation::NotFound,
        aspa_state: AspaValidation::Unknown,
        peer_address: None,
        peer_asn: Some(65001),
        peer_group: None,
        route_type: None,
        family: None,
        evpn_route_type: None,
        local_pref: Some(100),
        med: Some(20),
    };

    let mut group = c.benchmark_group("value_expr");
    group.bench_function("constant_actions", |b| {
        b.iter(|| {
            let r = std::hint::black_box(&constant).evaluate_with_attribution(&ctx);
            std::hint::black_box(r);
        });
    });
    group.bench_function("arithmetic_actions", |b| {
        b.iter(|| {
            let r = std::hint::black_box(&arithmetic).evaluate_with_attribution(&ctx);
            std::hint::black_box(r);
        });
    });
    group.finish();
}

/// LAN-303 bounded loops: the route-server community-scrub shape.
///
/// `probe` is today's guard idiom — one indexed set probe over the
/// route's communities (`route.communities in scrub`). `loop_guard`
/// expresses the same verdict as a per-element loop (`for c in
/// route.communities { if c in scrub { reject } }`), and `loop_scrub`
/// is the new capability the probe cannot express — removing each
/// matched community (`remove community c`). The probe/loop delta is
/// the honest per-route loop overhead (slot write + fuel decrement +
/// body walk per element); `loop_free_baseline` pins that a chain with
/// no compiled loops keeps the pre-LAN-303 cost (fuel init is one
/// register write, never decremented).
fn bench_loop_eval(c: &mut Criterion) {
    let mut store = SetStore::new();
    let probe = rustbgpd_policy::rpol::compile_rpol(
        "community-set scrub { 65000:100, 65000:200, 65000:300 }
         policy p { term t { if route.communities in scrub { reject } accept } }",
        &mut store,
    )
    .expect("compiles");
    let loop_guard = rustbgpd_policy::rpol::compile_rpol(
        "community-set scrub { 65000:100, 65000:200, 65000:300 }
         policy p { term t { for c in route.communities { if c in scrub { reject } } accept } }",
        &mut store,
    )
    .expect("compiles");
    let loop_scrub = rustbgpd_policy::rpol::compile_rpol(
        "community-set scrub { 65000:100, 65000:200, 65000:300 }
         policy p { term t { for c in route.communities { if c in scrub { remove community c } } accept } }",
        &mut store,
    )
    .expect("compiles");
    let loop_free = rustbgpd_policy::rpol::compile_rpol(
        "community-set scrub { 65000:100, 65000:200, 65000:300 }
         policy p { term t { if route.communities in scrub { set med 5 } accept } }",
        &mut store,
    )
    .expect("compiles");

    // A realistic transit route: 10 communities, one of them dirty.
    let communities: Vec<u32> = (1..=9u32)
        .map(|n| (65010 << 16) | n)
        .chain([(65000 << 16) | 200])
        .collect();
    let as_path_str = String::new();
    let peer_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let ctx = predicate_ctx(matching_prefix(), &communities, &as_path_str, peer_ip);

    let mut group = c.benchmark_group("loop_eval");
    group.bench_function("scrub_probe", |b| {
        b.iter(|| {
            let r = std::hint::black_box(&probe).evaluate(&ctx);
            std::hint::black_box(r);
        });
    });
    group.bench_function("scrub_loop_guard", |b| {
        b.iter(|| {
            let r = std::hint::black_box(&loop_guard).evaluate(&ctx);
            std::hint::black_box(r);
        });
    });
    group.bench_function("scrub_loop_remove", |b| {
        b.iter(|| {
            let r = std::hint::black_box(&loop_scrub).evaluate(&ctx);
            std::hint::black_box(r);
        });
    });
    group.bench_function("loop_free_baseline", |b| {
        b.iter(|| {
            let r = std::hint::black_box(&loop_free).evaluate(&ctx);
            std::hint::black_box(r);
        });
    });
    group.finish();
}

/// LAN-304 pure functions: the fn-heavy representative workload for
/// the ADR-0103 bytecode re-entry gate (LAN-301). `fn_calls` routes a
/// damping formula through a user `fn` from both a guard and two `set`
/// value positions (three call sites, each fully inlined at compile
/// time into caller-frame binds); `hand_inlined` writes the identical
/// arithmetic out by hand. Functions are a compile-time construct —
/// the delta between the two arms is the honest runtime cost of using
/// `fn`, and the contract says it is the cost of the equivalent `let`
/// bindings, not of any call machinery (there are no runtime frames).
fn bench_fn_eval(c: &mut Criterion) {
    let mut store = SetStore::new();
    let fn_calls = rustbgpd_policy::rpol::compile_rpol(
        "fn penalty(len: u32, weight: u32) -> u32 {
             let base = len * weight
             min(base, 1000)
         }
         policy p {
             term dampen { if penalty(route.as-path.len, 10) >= route.med { reject } }
             term pad {
                 set med penalty(route.as-path.len, 20);
                 set local-pref penalty(route.as-path.len, 30);
                 accept
             }
         }",
        &mut store,
    )
    .expect("compiles");
    let hand_inlined = rustbgpd_policy::rpol::compile_rpol(
        "policy p {
             term dampen {
                 let base = route.as-path.len * 10
                 if min(base, 1000) >= route.med { reject }
             }
             term pad {
                 let pad-med = route.as-path.len * 20
                 let pad-lp = route.as-path.len * 30
                 set med min(pad-med, 1000);
                 set local-pref min(pad-lp, 1000);
                 accept
             }
         }",
        &mut store,
    )
    .expect("compiles");

    // A route that walks both terms (guard non-match, then the pads).
    let communities: Vec<u32> = Vec::new();
    let as_path_str = "65001 65100 65200".to_string();
    let mut ctx = predicate_ctx(
        matching_prefix(),
        &communities,
        &as_path_str,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
    );
    ctx.med = Some(100); // penalty(3, 10) = 30 < 100 → dampen misses

    let mut group = c.benchmark_group("fn_eval");
    group.bench_function("fn_calls", |b| {
        b.iter(|| {
            let r = std::hint::black_box(&fn_calls).evaluate(&ctx);
            std::hint::black_box(r);
        });
    });
    group.bench_function("hand_inlined", |b| {
        b.iter(|| {
            let r = std::hint::black_box(&hand_inlined).evaluate(&ctx);
            std::hint::black_box(r);
        });
    });
    group.finish();
}

/// LAN-305 dataset parity: a dataset probe runs the SAME indexed
/// structure as its in-language set sibling (`AsnSet` here), so the
/// pair pins the per-walk pin overhead (one wait-free handle load +
/// snapshot Arc clone at walk start) as the ONLY delta — probe cost
/// itself is identical by construction. 50k members so a structural
/// regression (e.g. a scan sneaking in) would show as a step change.
fn bench_dataset_parity(c: &mut Criterion) {
    use std::sync::Arc;

    use rustbgpd_policy::datasets::{DatasetBindings, DatasetData, DatasetHandle, DatasetKind};
    use rustbgpd_policy::rpol::RpolFile;
    use rustbgpd_policy::sets::AsnSet;

    let members: Vec<u32> = (0..50_000u32).map(|i| 64_512 + i).collect();
    let member_list = members
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ");

    let mut store = SetStore::new();
    let set_chain = rustbgpd_policy::rpol::compile_rpol(
        &format!(
            "asn-set customers {{ {member_list} }}
             policy p {{ term t {{ if route.origin-as in customers {{ accept }} }} term r {{ reject }} }}"
        ),
        &mut store,
    )
    .expect("compiles");

    let file = RpolFile::parse(
        "dataset asn-set customers
         policy p { term t { if route.origin-as in customers { accept } } term r { reject } }",
    )
    .expect("compiles");
    let mut bindings = DatasetBindings::new();
    bindings.insert(Arc::new(DatasetHandle::new(
        "customers",
        DatasetKind::Asn,
        DatasetData::Asn(AsnSet::new(members.iter().copied())),
    )));
    let dataset_chain = file
        .compile_policy_bound("p", &[], &mut store, &bindings)
        .expect("policy exists")
        .expect("bindings complete");

    let communities: Vec<u32> = Vec::new();
    let as_path_str = String::new();
    let mut ctx = predicate_ctx(
        matching_prefix(),
        &communities,
        &as_path_str,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
    );
    ctx.origin_asn = Some(64_512 + 25_000); // hit
    let mut miss_ctx = ctx;
    miss_ctx.origin_asn = Some(1);

    let mut group = c.benchmark_group("dataset_parity");
    for (label, route) in [("hit", &ctx), ("miss", &miss_ctx)] {
        group.bench_function(format!("asn_set_50k_{label}"), |b| {
            b.iter(|| {
                let r = std::hint::black_box(&set_chain).evaluate(route);
                std::hint::black_box(r);
            });
        });
        group.bench_function(format!("asn_dataset_50k_{label}"), |b| {
            b.iter(|| {
                let r = std::hint::black_box(&dataset_chain).evaluate(route);
                std::hint::black_box(r);
            });
        });
    }
    group.finish();
}

/// LAN-1165 reload identity: 320 separately compiled chains whose source file
/// is reused share large set-table Arcs, while detached equal files take the
/// structural equality path. Both arms retain identical policy semantics.
fn bench_rpol_reload_equality(c: &mut Criterion) {
    use std::sync::Arc;
    use std::time::Duration;

    use rustbgpd_policy::NamedPolicy;
    use rustbgpd_policy::datasets::DatasetBindings;
    use rustbgpd_policy::rpol::RpolFile;

    fn source(changed_first: bool) -> String {
        let first = if changed_first {
            "11.0.0.0/24".to_string()
        } else {
            "10.0.0.0/24".to_string()
        };
        let members = std::iter::once(first)
            .chain((1..4_096_u32).map(|i| format!("10.{}.{}.0/24", i / 256, i % 256)))
            .collect::<Vec<_>>()
            .join(", ");
        format!(
            "prefix-set large {{ {members} }}\n\
             policy p {{ term hit {{ if route.prefix in large {{ accept }} }} term rest {{ reject }} }}"
        )
    }

    fn chain(file: &RpolFile) -> PolicyChain {
        let compiled = file
            .compile_policy_bound_cached_tables(
                "p",
                &[],
                &mut SetStore::new(),
                &DatasetBindings::new(),
            )
            .expect("policy exists")
            .expect("no datasets");
        PolicyChain::from_named(vec![NamedPolicy::from_rpol(
            "p".to_string(),
            Arc::new(compiled),
        )])
    }

    fn outer(chain: &PolicyChain) -> &Arc<CompiledChain> {
        chain.policies[0].rpol.as_ref().unwrap()
    }

    let unchanged = source(false);
    let reused_file = RpolFile::parse(&unchanged).expect("reused file parses");
    let reused_left = chain(&reused_file);
    let reused_right = chain(&reused_file);
    let detached_left = chain(&RpolFile::parse(&unchanged).expect("left parses"));
    let detached_right = chain(&RpolFile::parse(&unchanged).expect("right parses"));
    let changed = chain(&RpolFile::parse(&source(true)).expect("changed parses"));

    assert!(!Arc::ptr_eq(outer(&reused_left), outer(&reused_right)));
    assert!(Arc::ptr_eq(
        &outer(&reused_left).prefix_sets[0],
        &outer(&reused_right).prefix_sets[0]
    ));
    assert!(!Arc::ptr_eq(
        &outer(&detached_left).prefix_sets[0],
        &outer(&detached_right).prefix_sets[0]
    ));
    assert_eq!(reused_left, reused_right);
    assert_eq!(detached_left, detached_right);
    assert_ne!(reused_left, changed);

    let communities = Vec::new();
    let as_path = String::new();
    let ctx = predicate_ctx(
        Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 5, 6, 0), 24)),
        &communities,
        &as_path,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
    );
    assert_eq!(reused_left.evaluate(&ctx), detached_left.evaluate(&ctx));

    let roster = |chain: &PolicyChain| (0..320).map(|_| chain.clone()).collect::<Vec<_>>();
    let reused = (roster(&reused_left), roster(&reused_right));
    let detached = (roster(&detached_left), roster(&detached_right));
    let mut group = c.benchmark_group("rpol_reload_equality_320");
    group
        .sample_size(20)
        .measurement_time(Duration::from_secs(3));
    for (name, pair) in [("reused", &reused), ("detached", &detached)] {
        group.bench_function(name, |b| {
            b.iter(|| {
                std::hint::black_box(&pair.0)
                    .iter()
                    .zip(std::hint::black_box(&pair.1))
                    .all(|(left, right)| left == right)
            });
        });
    }
    group.finish();
}

/// Same already-rendered path and decision; vary only how many guards the
/// evaluator must visit. Compilation and rendering are outside the sample.
fn bench_as_path_set(c: &mut Criterion) {
    use rustbgpd_policy::rpol::compile_rpol;
    let mut group = c.benchmark_group("as_path_set");
    for n in [1, 8, 64, 512] {
        let patterns: Vec<_> = (0..n).map(|i| format!(r#""_{}$""#, 64500 + i)).collect();
        let members = patterns.join(", ");
        let terms: String = patterns
            .iter()
            .enumerate()
            .map(|(i, p)| format!("term t{i} {{ if route.as-path matches {p} {{ reject }} }}\n"))
            .collect();
        let individual = format!("policy p {{ {terms} }}");
        let combined = format!(
            "as-path-set paths {{ {members} }} policy p {{ term t {{ if route.as-path in paths {{ reject }} }} }}"
        );
        for (label, source) in [("terms", individual), ("set", combined)] {
            let chain = compile_rpol(&source, &mut SetStore::new()).unwrap();
            for (case, last) in [("first", 64500), ("last", 64499 + n), ("miss", 64496)] {
                let path = format!("64497 64498 {last}");
                let ctx = predicate_ctx(
                    matching_prefix(),
                    &[],
                    &path,
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                );
                assert_eq!(
                    chain.evaluate(&ctx).action == PolicyAction::Deny,
                    case != "miss"
                );
                group.bench_function(BenchmarkId::new(format!("{label}/{case}"), n), |b| {
                    b.iter(|| chain.evaluate(std::hint::black_box(&ctx)));
                });
            }
        }
    }
    group.finish();
}

/// A miss has to rule out every member, so it is the most that a set costs.
fn bench_neighbor_set(c: &mut Criterion) {
    let mut group = c.benchmark_group("neighbor_set");
    for n in [1u32, 2, 4, 8, 16, 100, 1_000] {
        let addresses = NeighborSetMatch {
            addresses: (0..n)
                .map(|i| IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + i)))
                .collect(),
            ..NeighborSetMatch::default()
        };
        let asns = NeighborSetMatch {
            remote_asns: (0..n).map(|i| 64_512 + i).collect(),
            ..NeighborSetMatch::default()
        };
        let groups = NeighborSetMatch {
            peer_groups: (0..n).map(|i| format!("customer-{i:04}")).collect(),
            ..NeighborSetMatch::default()
        };
        for (kind, set) in [("address", addresses), ("asn", asns), ("group", groups)] {
            let mut statement = blank_permit();
            statement.action = PolicyAction::Deny;
            statement.match_neighbor_set = Some(set.into());
            let chain = single(statement);
            let mut ctx = predicate_ctx(
                matching_prefix(),
                &[],
                "",
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            );
            ctx.peer_asn = Some(64_496);
            ctx.peer_group = Some("customer-none");
            assert_eq!(chain.evaluate(&ctx).action, PolicyAction::Permit);
            group.bench_function(BenchmarkId::new(kind, n), |b| {
                b.iter(|| chain.evaluate(std::hint::black_box(&ctx)));
            });
        }
    }
    group.finish();
}

criterion_group!(
    benches,
    bench_policy_eval,
    bench_policy_predicate_eval,
    bench_set_heavy,
    bench_as_path_set,
    bench_community_set,
    bench_neighbor_set,
    bench_value_expr,
    bench_loop_eval,
    bench_fn_eval,
    bench_dataset_parity,
    bench_rpol_reload_equality
);
criterion_main!(benches);
