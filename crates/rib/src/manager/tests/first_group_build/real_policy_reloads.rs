//! Measurement tests for ordinary route-server export-policy reloads:
//! - Part 1: path taken, refusal cause, and peak rows in one actor turn across
//!   policies (a)-(e), three reload changes, 8/32 clients, 4,096/32,768 routes,
//!   and `per_client_best` off/on.
//! - Part 2: wall-clock guide for one 1,024-row build page on policies (a), (b),
//!   and (e) (single-best and 3-path per-client-best).
//! - Part 3: mixed update groups sharing one export policy moving as one batch
//!   vs split by update group.

use std::future::{Future, poll_fn};
use std::num::NonZeroU64;
use std::time::Instant;

use rustbgpd_policy::{NamedPolicy, PolicyChain, rpol::RpolFile, sets::SetStore};
use rustbgpd_wire::{AsPath, AsPathSegment, PathAttribute};

use super::*;
use crate::manager::distribution::ExportMemo;
use crate::manager::first_group_build::authoritative_reload_build_pages;
use crate::manager::slice_timing::{checkpoints, group_work};
use crate::update::{
    CohortPreparation, DestinationPreparation, ExportPolicyCohortOutcome,
    PeerExportPolicyReplacement,
};

const PAGE: usize = crate::loc_rib::REGISTRATION_PAGE_SIZE;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PolicyShape {
    /// (a) 5 terms with a prefix set and a community set.
    FiveTermsWithSets,
    /// (b) 20 terms with prefix, community, and AS sets.
    TwentyTermsWithSets,
    /// (c) chain of two policies.
    TwoPolicyChain,
    /// (d) 2 terms with one prefix set.
    TwoTermsWithPrefixSet,
    /// (e) today's 2-term scalar policy (control; `bounded_reload_policy == true`).
    ControlTwoTerms,
}

impl PolicyShape {
    const fn label(self) -> &'static str {
        match self {
            Self::FiveTermsWithSets => "(a) 5t+pfx+comm",
            Self::TwentyTermsWithSets => "(b) 20t+pfx+comm+as",
            Self::TwoPolicyChain => "(c) 2-pol chain",
            Self::TwoTermsWithPrefixSet => "(d) 2t+pfx-set",
            Self::ControlTwoTerms => "(e) 2t control",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReloadChange {
    /// One community added on permitted routes.
    AddCommunity,
    /// One more prefix added to a prefix set (16 routes denied).
    AddPrefixInSet,
    /// A rule that denies ~5% of the routes.
    DenyFivePercent,
}

impl ReloadChange {
    const fn label(self) -> &'static str {
        match self {
            Self::AddCommunity => "+comm",
            Self::AddPrefixInSet => "+1pfx(16)",
            Self::DenyFivePercent => "deny~5%",
        }
    }
}

fn compile_chain(source: &str, names: &[&str]) -> PolicyChain {
    let parsed = RpolFile::parse(source).expect("valid rpol source");
    let mut store = SetStore::new();
    let policies = names
        .iter()
        .map(|&name| {
            let compiled = parsed
                .compile_policy(name, &[], &mut store)
                .unwrap_or_else(|err| panic!("compile policy {name}: {err:?}"));
            NamedPolicy::from_rpol(name.to_string(), Arc::new(compiled))
        })
        .collect();
    PolicyChain::from_named(policies)
}

#[expect(
    clippy::too_many_lines,
    reason = "inline rpol templates for all five operator policy shapes stay readable side by side"
)]
fn build_policy(shape: PolicyShape, change: Option<ReloadChange>, rows: u32) -> PolicyChain {
    // Routes live in 10.0.0.0/24 .. 10.(rows>>8).(rows&255).0/24.
    // For 4,096 routes (10.0.0.0/20): ~5% = 10.0.0.0/24..10.0.207.0/24 -> 10.0.0.0/16?
    // Use 10.0.0.0/20 ge 24 le 24 (16 routes) for +1pfx;
    // for ~5%: 4,096 -> 10.0.0.0/16? Wait: 10.0.0.0..10.15.255.0 (4,096 /24s), so:
    //   - 10.0.0.0/20 ge 24 le 24 = 16 /24s (0.39% of 4096, 0.05% of 32768)
    //   - 4,096 routes: 10.15.0.0/16 ge 24 le 24 = 256 /24s (6.25%, ~5%)
    //   - 32,768 routes: 10.120.0.0/13 ge 24 le 24 = 2,048 /24s (6.25%) or 6x/16 = 1,536 (4.69%, ~5%)
    let tag: u32 = match change {
        Some(ReloadChange::AddCommunity) => 902,
        _ => 901,
    };
    let extra_pfx = if change == Some(ReloadChange::AddPrefixInSet) {
        ", 10.0.0.0/20 ge 24 le 24"
    } else {
        ""
    };
    let deny5_set = if change == Some(ReloadChange::DenyFivePercent) {
        if rows <= 4_096 {
            "10.15.0.0/16 ge 24 le 24"
        } else {
            "10.120.0.0/14 ge 24 le 24, 10.124.0.0/15 ge 24 le 24"
        }
    } else {
        "198.18.0.0/24"
    };

    match shape {
        PolicyShape::FiveTermsWithSets => {
            let src = format!(
                r"
prefix-set blocked {{ 198.19.0.0/24{extra_pfx} }}
prefix-set deny5 {{ {deny5_set} }}
community-set customer-tags {{ 65101:100, 65101:200 }}
policy rs-out {{
    term deny-blocked {{ if route.prefix in blocked {{ reject }} }}
    term deny-five {{ if route.prefix in deny5 {{ reject }} }}
    term cust-hi {{ if route.communities in customer-tags && route.local-pref >= 150 {{ add community 65500:{tag}; accept }} }}
    term low-lp {{ if route.local-pref <= 50 {{ add community 65500:800; accept }} }}
    term default-tag {{ add community 65500:{tag}; accept }}
}}
"
            );
            compile_chain(&src, &["rs-out"])
        }
        PolicyShape::TwentyTermsWithSets => {
            let src = format!(
                r"
prefix-set blocked {{ 198.19.0.0/24, 198.19.1.0/24{extra_pfx} }}
prefix-set deny5 {{ {deny5_set} }}
prefix-set bogons {{ 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 }}
prefix-set ixp-lan {{ 198.18.10.0/24, 198.18.11.0/24 }}
community-set cust-c {{ 65101:100, 65101:200 }}
community-set peer-c {{ 65102:100, 65102:200 }}
community-set blackhole-c {{ 65535:666 }}
asn-set bogon-as {{ 64496, 64497, 64498 }}
asn-set cust-as {{ 65101, 65102 }}
asn-set transit-as {{ 65190, 65191 }}
policy rs-out {{
    term t01-bogons {{ if route.prefix in bogons {{ reject }} }}
    term t02-ixp {{ if route.prefix in ixp-lan {{ reject }} }}
    term t03-bogon-as {{ if route.origin-as in bogon-as {{ reject }} }}
    term t04-blocked {{ if route.prefix in blocked {{ reject }} }}
    term t05-deny5 {{ if route.prefix in deny5 {{ reject }} }}
    term t06-bh {{ if route.communities in blackhole-c {{ reject }} }}
    term t07-med-hi {{ if route.med >= 9000 {{ reject }} }}
    term t08-med-mid {{ if route.med >= 8000 {{ reject }} }}
    term t09-lp-zero {{ if route.local-pref <= 10 {{ reject }} }}
    term t10-transit {{ if route.origin-as in transit-as {{ add community 65500:710; accept }} }}
    term t11-peer-hi {{ if route.communities in peer-c && route.local-pref >= 250 {{ add community 65500:711; accept }} }}
    term t12-peer-lo {{ if route.communities in peer-c && route.med >= 500 {{ add community 65500:712; accept }} }}
    term t13-cust-hi {{ if route.communities in cust-c && route.local-pref >= 250 {{ add community 65500:713; accept }} }}
    term t14-cust-med {{ if route.communities in cust-c && route.med >= 500 {{ add community 65500:714; accept }} }}
    term t15-as-hi {{ if route.origin-as in cust-as && route.local-pref >= 250 {{ add community 65500:715; accept }} }}
    term t16-as-med {{ if route.origin-as in cust-as && route.med >= 500 {{ add community 65500:716; accept }} }}
    term t17-lp-200 {{ if route.local-pref >= 220 {{ add community 65500:717; accept }} }}
    term t18-med-100 {{ if route.med >= 300 {{ add community 65500:718; accept }} }}
    term t19-cust {{ if route.communities in cust-c && route.origin-as in cust-as {{ add community 65500:{tag}; accept }} }}
    term t20-default {{ add community 65500:{tag}; accept }}
}}
"
            );
            compile_chain(&src, &["rs-out"])
        }
        PolicyShape::TwoPolicyChain => {
            let src = format!(
                r"
prefix-set blocked {{ 198.19.0.0/24{extra_pfx} }}
prefix-set deny5 {{ {deny5_set} }}
policy rs-filter {{
    term deny-blocked {{ if route.prefix in blocked {{ reject }} }}
    term deny-five {{ if route.prefix in deny5 {{ reject }} }}
    term allow {{ accept }}
}}
policy rs-tag {{
    term add-tag {{ add community 65500:{tag}; accept }}
}}
"
            );
            compile_chain(&src, &["rs-filter", "rs-tag"])
        }
        PolicyShape::TwoTermsWithPrefixSet => {
            let set_body = match change {
                Some(ReloadChange::AddPrefixInSet) => "198.19.0.0/24, 10.0.0.0/20 ge 24 le 24",
                Some(ReloadChange::DenyFivePercent) => deny5_set,
                _ => "198.19.0.0/24",
            };
            let src = format!(
                r"
prefix-set blocked {{ {set_body} }}
policy rs-out {{
    term deny-blocked {{ if route.prefix in blocked {{ reject }} }}
    term default-tag {{ add community 65500:{tag}; accept }}
}}
"
            );
            compile_chain(&src, &["rs-out"])
        }
        PolicyShape::ControlTwoTerms => {
            // Bounded 2-term scalar policy (`bounded_reload_policy == true`):
            // - Base: `route.local-pref >= 250` denies 0 routes (routes have LP 100 or 170).
            // - DenyFivePercent: `route.local-pref >= 150` denies the 5% of routes with LP 170.
            // - AddPrefixInSet: inline exact prefix `route.prefix == 10.0.0.0/24` (MatchExpr::PrefixEq).
            let guard = match change {
                Some(ReloadChange::DenyFivePercent) => "route.local-pref >= 150",
                Some(ReloadChange::AddPrefixInSet) => "route.prefix == 10.0.0.0/24",
                _ => "route.local-pref >= 250",
            };
            let src = format!(
                r"
policy rs-out {{
    term deny-scalar {{ if {guard} {{ reject }} }}
    term default-tag {{ add community 65500:{tag}; accept }}
}}
"
            );
            compile_chain(&src, &["rs-out"])
        }
    }
}

fn v4_prefix(index: u32) -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::from(0x0a00_0000 + (index << 8)), 24)
}

fn make_rs_route(index: u32, source: Ipv4Addr, asn: u32, lp: u32, extra_comm: u32) -> Route {
    let mut r = make_route_with_lp(v4_prefix(index), source, lp);
    AttrSet::edit(&mut r.attributes, |attrs| {
        attrs.push(PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![asn])],
        }));
        attrs.push(PathAttribute::Communities(vec![extra_comm]));
    });
    r
}

fn fallback_snapshot(metrics: &BgpMetrics) -> BTreeMap<(String, String), u64> {
    let mut out = BTreeMap::new();
    for family in metrics.registry().gather() {
        if family.name() != "bgp_rib_paced_fallback_total" {
            continue;
        }
        for metric in family.get_metric() {
            #[expect(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "Prometheus IntCounter values are non-negative integers"
            )]
            let v = metric.get_counter().get_value() as u64;
            if v == 0 {
                continue;
            }
            let mut job = String::new();
            let mut cause = String::new();
            for lbl in metric.get_label() {
                if lbl.name() == "job" {
                    job = lbl.value().to_string();
                } else if lbl.name() == "cause" {
                    cause = lbl.value().to_string();
                }
            }
            out.insert((job, cause), v);
        }
    }
    out
}

fn fallback_delta(
    before: &BTreeMap<(String, String), u64>,
    after: &BTreeMap<(String, String), u64>,
) -> Vec<(String, String, u64)> {
    after
        .iter()
        .filter_map(|(k, &v)| {
            let d = v.saturating_sub(before.get(k).copied().unwrap_or(0));
            (d > 0).then(|| (k.0.clone(), k.1.clone(), d))
        })
        .collect()
}

#[derive(Debug)]
struct Measurement {
    path: &'static str,
    refusals: Vec<(String, String, u64)>,
    max_build_rows_turn: usize,
    max_evals_turn: usize,
    max_inv_rows_turn: usize,
    max_rows_turn: usize,
    polls: usize,
    reload_pages: usize,
    dest_builds: usize,
    dest_adoptions: usize,
}

#[derive(Default)]
struct PollSnap {
    build_row: usize,
    discovery: usize,
    repairs: usize,
    staged_key: usize,
    evals: usize,
    shared_inv: usize,
    unnamed_cp: usize,
}

fn take_poll_snap() -> PollSnap {
    let cp = checkpoints();
    let gw = group_work();
    PollSnap {
        build_row: cp
            .get(crate::manager::GROUP_TABLE_BUILD_ROW)
            .copied()
            .unwrap_or(0),
        discovery: gw.get("first_group_discovery").copied().unwrap_or(0),
        repairs: gw.get("first_group_repairs").copied().unwrap_or(0),
        staged_key: gw.get("group_staged_key").copied().unwrap_or(0),
        evals: gw.get("group_policy_evals").copied().unwrap_or(0),
        shared_inv: cp.get("shared_inventory").copied().unwrap_or(0),
        unnamed_cp: cp.get("").copied().unwrap_or(0),
    }
}

fn setup_manager(
    rows: u32,
    clients: u8,
    per_client_best: bool,
    initial: &PolicyChain,
    second_source: bool,
) -> (
    RibManager,
    mpsc::Sender<RibUpdate>,
    Vec<PeerId>,
    Vec<mpsc::Receiver<OutboundRouteUpdate>>,
) {
    let (tx, rx) = mpsc::channel(64);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    super::super::distribution_window::untimed_window(&mut manager);
    // Keep production threshold (10,000 routes) so 4,096 and 32,768 behave as in production.
    manager.first_group_build_min_routes = crate::manager::INITIAL_DUMP_DEFER_MIN_ROUTES;
    manager.initial_member_replays.min_routes = Some(usize::MAX);
    manager.outbound_row_credit_override = None;

    register_test_peer(&mut manager, peer_v4(SOURCE), 0);
    if second_source {
        register_test_peer(&mut manager, peer_v4(OTHER), 0);
    }

    let primary: Vec<_> = (0..rows)
        .map(|i| {
            // Exactly 5% of routes have LP 170 so ControlTwoTerms' `lp >= 150` denies 5%.
            let lp = if i % 20 == 0 { 170 } else { 100 };
            make_rs_route(i, SOURCE, 65101, lp, (65101 << 16) + 100)
        })
        .collect();
    manager.handle_update(test_routes_received(peer_v4(SOURCE), primary));
    drain_route_chunks(&mut manager);

    if second_source {
        let backup: Vec<_> = (0..rows)
            .map(|i| make_rs_route(i, OTHER, 65102, 90, (65102 << 16) + 200))
            .collect();
        manager.handle_update(test_routes_received(peer_v4(OTHER), backup));
        drain_route_chunks(&mut manager);
    }

    let mut members = Vec::with_capacity(usize::from(clients));
    let mut feeds = Vec::with_capacity(usize::from(clients));
    for n in 1..=clients {
        let peer = receiver(n);
        manager.handle_update(RibUpdate::SetPeerRsControl {
            peer,
            session_id: 1,
            rs_control_asn: Some(65001),
        });
        let (out, rx) = mpsc::channel(256);
        let mut up = test_peer_up(peer, 1, out);
        let RibUpdate::PeerUp {
            peer_asn,
            export_policy,
            per_client_best: pcb,
            ..
        } = &mut up
        else {
            unreachable!()
        };
        *peer_asn = 65200 + u32::from(n);
        *export_policy = Some(initial.share());
        *pcb = per_client_best;
        manager.handle_update(up);
        // Settle initial table build if it deferred (>= 10,000 routes).
        while manager.first_group_build.is_some() || manager.registration_runnable() {
            if manager.first_group_build.is_some() {
                manager.advance_first_group_build();
            } else {
                manager.advance_pending_initial_registration();
            }
        }
        members.push(peer);
        feeds.push(rx);
    }
    for feed in &mut feeds {
        while feed.try_recv().map(delivered).is_ok() {}
    }
    assert!(
        manager.dirty_peers.is_empty(),
        "clients should start clean before reload"
    );
    (manager, tx, members, feeds)
}

#[derive(Default)]
enum ReloadStep {
    #[default]
    Start,
    WaitPrepare(oneshot::Receiver<Result<DestinationPreparation, String>>),
    WaitClean(oneshot::Receiver<Result<ExportPolicyCohortOutcome, String>>),
    WaitAuth(oneshot::Receiver<Result<Vec<PeerId>, crate::update::RibCommandError>>),
    Done,
}

#[expect(
    clippy::too_many_lines,
    reason = "single actor-poll harness records per-poll build, eval, and inventory counts across clean and authoritative paths"
)]
async fn measure_reload(
    rows: u32,
    clients: u8,
    per_client_best: bool,
    try_clean_first: bool,
    shape: PolicyShape,
    change: ReloadChange,
) -> Measurement {
    let initial = build_policy(shape, None, rows);
    let candidate = build_policy(shape, Some(change), rows);
    let (manager, tx, members, mut feeds) =
        setup_manager(rows, clients, per_client_best, &initial, per_client_best);

    let fb_before = fallback_snapshot(&manager.metrics);
    let pages_before = authoritative_reload_build_pages();
    let receipts_before = manager.authoritative_transition_receipts.len();

    let replacements: Vec<_> = members
        .iter()
        .map(|&peer| PeerExportPolicyReplacement {
            original_registration: None,
            peer,
            export_policy: Some(candidate.share()),
        })
        .collect();

    let mut actor = Box::pin(manager.run_actor());
    let mut tx_opt = Some(tx);

    let mut max_build_rows_turn = 0usize;
    let mut max_evals_turn = 0usize;
    let mut max_inv_rows_turn = 0usize;
    let mut max_rows_turn = 0usize;
    let mut polls = 0usize;

    let prep_id = NonZeroU64::new(1).unwrap();
    let mut step = ReloadStep::Start;
    let mut clean_committed = false;
    let mut prepared_ok = false;

    let manager = poll_fn(|cx| {
        // Advance state machine before polling actor.
        match &mut step {
            ReloadStep::Start => {
                if try_clean_first {
                    let (reply, rx) = oneshot::channel();
                    tx_opt
                        .as_ref()
                        .unwrap()
                        .try_send(RibUpdate::PrepareExportPolicyDestination {
                            preparation: Some(prep_id),
                            peer: members[0],
                            export_policy: Some(candidate.share()),
                            reply,
                        })
                        .unwrap();
                    step = ReloadStep::WaitPrepare(rx);
                } else {
                    let (reply, rx) = oneshot::channel();
                    tx_opt
                        .as_ref()
                        .unwrap()
                        .try_send(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                            replacements: replacements.clone(),
                            reply,
                        })
                        .unwrap();
                    step = ReloadStep::WaitAuth(rx);
                }
            }
            ReloadStep::WaitPrepare(_)
            | ReloadStep::WaitClean(_)
            | ReloadStep::WaitAuth(_)
            | ReloadStep::Done => {}
        }

        let before = take_poll_snap();
        let polled = actor.as_mut().poll(cx);
        let after = take_poll_snap();

        // Drain outbound feeds so channels never backpressure.
        for feed in &mut feeds {
            while feed.try_recv().map(delivered).is_ok() {}
        }

        let explicit_build = (after.build_row - before.build_row)
            + (after.discovery - before.discovery)
            + (after.repairs - before.repairs);
        let staged = after.staged_key - before.staged_key;
        let build_rows = explicit_build.max(staged);
        let evals = after.evals - before.evals;
        let inv_rows = after.shared_inv - before.shared_inv;
        let unnamed = after.unnamed_cp - before.unnamed_cp;
        if build_rows > 0 || evals > 0 || inv_rows > 0 || unnamed > 0 {
            polls += 1;
            max_build_rows_turn = max_build_rows_turn.max(build_rows);
            max_evals_turn = max_evals_turn.max(evals);
            max_inv_rows_turn = max_inv_rows_turn.max(inv_rows);
            max_rows_turn = max_rows_turn.max(build_rows.max(inv_rows));
        }

        // Check if current reply arrived.
        let mut wake = false;
        match &mut step {
            ReloadStep::WaitPrepare(rx) => {
                if let Ok(res) = rx.try_recv() {
                    prepared_ok = res.is_ok();
                    let (reply, crx) = oneshot::channel();
                    tx_opt
                        .as_ref()
                        .unwrap()
                        .try_send(RibUpdate::ReplacePeerExportPolicies {
                            preparation: prepared_ok.then_some(CohortPreparation::Initial(prep_id)),
                            replacements: replacements.clone(),
                            reply,
                        })
                        .unwrap();
                    step = ReloadStep::WaitClean(crx);
                    wake = true;
                }
            }
            ReloadStep::WaitClean(rx) => {
                if let Ok(res) = rx.try_recv() {
                    match res.expect("clean cohort reply") {
                        ExportPolicyCohortOutcome::Committed => {
                            clean_committed = true;
                            tx_opt.take();
                            step = ReloadStep::Done;
                        }
                        ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply { .. } => {
                            let (reply, arx) = oneshot::channel();
                            tx_opt
                                .as_ref()
                                .unwrap()
                                .try_send(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                                    replacements: replacements.clone(),
                                    reply,
                                })
                                .unwrap();
                            step = ReloadStep::WaitAuth(arx);
                        }
                        other => panic!("unexpected clean outcome: {other:?}"),
                    }
                    wake = true;
                }
            }
            ReloadStep::WaitAuth(rx) => {
                if let Ok(res) = rx.try_recv() {
                    let deferred = res.expect("authoritative batch succeeded");
                    assert!(
                        deferred.is_empty(),
                        "expected shared cohort without deferred peers: {deferred:?}"
                    );
                    tx_opt.take();
                    step = ReloadStep::Done;
                    wake = true;
                }
            }
            ReloadStep::Start | ReloadStep::Done => {}
        }
        if wake {
            cx.waker().wake_by_ref();
        }
        polled
    })
    .await;

    let fb_after = fallback_snapshot(&manager.metrics);
    let refusals = fallback_delta(&fb_before, &fb_after);
    let reload_pages = authoritative_reload_build_pages() - pages_before;
    let new_receipts = &manager.authoritative_transition_receipts[receipts_before..];
    let dest_builds: usize = new_receipts.iter().map(|r| r.destination_builds).sum();
    let dest_adoptions: usize = new_receipts.iter().map(|r| r.destination_adoptions).sum();
    let auth_inv_rows: usize = new_receipts
        .iter()
        .map(|r| r.inventory_announces + r.inventory_withdraws)
        .max()
        .unwrap_or(0);

    // When an authoritative batch walked inventory in one turn (no paged reload comparison),
    // record that one-turn inventory row count as well.
    let one_turn_inv = if !clean_committed && reload_pages == 0 {
        // Every destination row + withdrawn row is visited in one turn by `batched_transition_inventory`.
        auth_inv_rows.max(usize::try_from(rows).unwrap())
    } else {
        0
    };
    max_inv_rows_turn = max_inv_rows_turn.max(one_turn_inv);
    max_rows_turn = max_rows_turn.max(max_inv_rows_turn);

    let path = if clean_committed {
        "clean_shared"
    } else if prepared_ok && dest_adoptions > 0 && dest_builds == 0 {
        "prestage+one_step_inv"
    } else if reload_pages > 0 {
        "paged_build"
    } else {
        "one_step"
    };

    Measurement {
        path,
        refusals,
        max_build_rows_turn,
        max_evals_turn,
        max_inv_rows_turn,
        max_rows_turn,
        polls,
        reload_pages,
        dest_builds,
        dest_adoptions,
    }
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "matrix test runs the 5x3 policy/change sweep, 4,096-row threshold check, and 32-client scaling check together"
)]
async fn part1_real_policy_reload_path_matrix() {
    let shapes = [
        PolicyShape::FiveTermsWithSets,
        PolicyShape::TwentyTermsWithSets,
        PolicyShape::TwoPolicyChain,
        PolicyShape::TwoTermsWithPrefixSet,
        PolicyShape::ControlTwoTerms,
    ];
    let changes = [
        ReloadChange::AddCommunity,
        ReloadChange::AddPrefixInSet,
        ReloadChange::DenyFivePercent,
    ];

    eprintln!(
        "\n{:<20} | {:<9} | {:>5} | {:>3} | {:<14} | {:<21} | {:>7} | {:>7} | {:>7} | {:>5} | {:>5} | refusals",
        "policy",
        "change",
        "rows",
        "cli",
        "mode",
        "path",
        "max_bld",
        "max_evl",
        "max_inv",
        "polls",
        "pages"
    );

    // 1. Core 32,768-row matrix across all 5 policies x 3 changes, K=8 clients:
    //    - non-PCB (clean path as PeerManager drives it)
    //    - non-PCB (direct authoritative, as on datasets/rollback/mixed fallback)
    //    - PCB (direct authoritative, as PeerManager drives it)
    for &shape in &shapes {
        for &change in &changes {
            for (pcb, try_clean, mode_lbl) in [
                (false, true, "nonpcb:clean"),
                (false, false, "nonpcb:auth"),
                (true, false, "pcb:auth"),
            ] {
                let m = measure_reload(32_768, 8, pcb, try_clean, shape, change).await;
                eprintln!(
                    "{:<20} | {:<9} | {:>5} | {:>3} | {:<14} | {:<21} | {:>7} | {:>7} | {:>7} | {:>5} | {:>5} | {:?}",
                    shape.label(),
                    change.label(),
                    32_768,
                    8,
                    mode_lbl,
                    m.path,
                    m.max_build_rows_turn,
                    m.max_evals_turn,
                    m.max_inv_rows_turn,
                    m.polls,
                    m.reload_pages,
                    m.refusals,
                );
                assert!(m.max_rows_turn > 0, "{m:?}");
                // Key structural assertions:
                if shape == PolicyShape::ControlTwoTerms {
                    if !try_clean {
                        assert_eq!(m.path, "paged_build", "control must run paged_build");
                        assert!(m.max_build_rows_turn <= PAGE, "{m:?}");
                    } else if change == ReloadChange::DenyFivePercent {
                        // 5% of 32,768 = 1,639 denied (>1,024); verify exact path taken.
                        assert!(
                            matches!(m.path, "clean_shared" | "prestage+one_step_inv"),
                            "{m:?}"
                        );
                    } else {
                        assert_eq!(m.path, "clean_shared", "{m:?}");
                    }
                } else if !try_clean {
                    // Policies (a)-(d) all fail `bounded_reload_policy` on authoritative path!
                    assert_eq!(m.path, "one_step", "{shape:?} {change:?} {mode_lbl}: {m:?}");
                    assert_eq!(m.max_build_rows_turn, 32_768, "{m:?}");
                    assert!(
                        m.refusals
                            .iter()
                            .any(|(j, c, _)| j == "reload_build" && c == "ineligible_shape"),
                        "expected reload_build/ineligible_shape: {m:?}"
                    );
                }
            }
        }
    }

    // 2. 4,096-row check (< INITIAL_DUMP_DEFER_MIN_ROUTES=10,000): proves threshold effect
    //    on (a) 5-term and (e) control; (b)/(c)/(d) repeat (a) identically below 10,000.
    for &shape in &[PolicyShape::FiveTermsWithSets, PolicyShape::ControlTwoTerms] {
        for &change in &[ReloadChange::AddCommunity, ReloadChange::DenyFivePercent] {
            for (pcb, try_clean, mode_lbl) in
                [(false, true, "nonpcb:clean"), (true, false, "pcb:auth")]
            {
                let m = measure_reload(4_096, 8, pcb, try_clean, shape, change).await;
                eprintln!(
                    "{:<20} | {:<9} | {:>5} | {:>3} | {:<14} | {:<21} | {:>7} | {:>7} | {:>7} | {:>5} | {:>5} | {:?}",
                    shape.label(),
                    change.label(),
                    4_096,
                    8,
                    mode_lbl,
                    m.path,
                    m.max_build_rows_turn,
                    m.max_evals_turn,
                    m.max_inv_rows_turn,
                    m.polls,
                    m.reload_pages,
                    m.refusals,
                );
                if pcb {
                    // Below 10,000 routes, even (e) control takes one-step (no reload_build fallback).
                    assert_eq!(m.path, "one_step", "{shape:?} {change:?} 4096 pcb: {m:?}");
                    assert_eq!(m.max_build_rows_turn, 4_096);
                }
            }
        }
    }

    // 3. 32-client scaling check vs 8-client on (a), (b), and (e) at 32,768 routes:
    //    confirms path & per-turn row count are identical at K=32 vs K=8.
    for &shape in &[
        PolicyShape::FiveTermsWithSets,
        PolicyShape::TwentyTermsWithSets,
        PolicyShape::ControlTwoTerms,
    ] {
        for (pcb, try_clean, mode_lbl) in [(false, true, "nonpcb:clean"), (true, false, "pcb:auth")]
        {
            let m = measure_reload(
                32_768,
                32,
                pcb,
                try_clean,
                shape,
                ReloadChange::AddCommunity,
            )
            .await;
            eprintln!(
                "{:<20} | {:<9} | {:>5} | {:>3} | {:<14} | {:<21} | {:>7} | {:>7} | {:>7} | {:>5} | {:>5} | {:?}",
                shape.label(),
                "+comm",
                32_768,
                32,
                mode_lbl,
                m.path,
                m.max_build_rows_turn,
                m.max_evals_turn,
                m.max_inv_rows_turn,
                m.polls,
                m.reload_pages,
                m.refusals,
            );
            assert_eq!(
                m.dest_builds + m.dest_adoptions + usize::from(m.path == "clean_shared"),
                1
            );
        }
    }
}

#[test]
fn part2_page_cost_guide_1024_rows_policies_a_b_e() {
    // Guide timing for one 1,024-row build page (shared box; run under `--release`).
    // Measures both single-best (1 candidate/prefix) and PCB (3 candidates/prefix).
    let rows = u32::try_from(PAGE).unwrap();
    let prefixes_set: HashSet<Prefix> = (0..rows).map(|i| Prefix::V4(v4_prefix(i))).collect();

    for (pcb, sources) in [(false, 1u32), (true, 3u32)] {
        let (mut manager, _tx, _) = fixture(0);
        let src_ips = [SOURCE, OTHER, Ipv4Addr::new(192, 0, 2, 3)];
        for (s_idx, &sip) in src_ips
            .iter()
            .take(usize::try_from(sources).unwrap())
            .enumerate()
        {
            register_test_peer(&mut manager, peer_v4(sip), 0);
            let lp = 120 - u32::try_from(s_idx).unwrap() * 10;
            let asn = 65101 + u32::try_from(s_idx).unwrap();
            let batch: Vec<_> = (0..rows)
                .map(|i| make_rs_route(i, sip, asn, lp, (asn << 16) + 100))
                .collect();
            manager.handle_update(test_routes_received(peer_v4(sip), batch));
            drain_route_chunks(&mut manager);
        }

        // Register one anchor peer so `reload_group_table` creates the exact private table shape.
        let anchor = receiver(1);
        let (out, mut rx) = mpsc::channel(64);
        let mut up = test_peer_up(anchor, 1, out);
        let RibUpdate::PeerUp {
            peer_asn,
            per_client_best: pcb_flag,
            ..
        } = &mut up
        else {
            unreachable!()
        };
        *peer_asn = 65201;
        *pcb_flag = pcb;
        manager.handle_update(up);
        while manager.first_group_build.is_some() || manager.registration_runnable() {
            if manager.first_group_build.is_some() {
                manager.advance_first_group_build();
            } else {
                manager.advance_pending_initial_registration();
            }
        }
        while rx.try_recv().map(delivered).is_ok() {}
        let source_gid = manager.grouped_member_of(anchor).expect("grouped anchor");

        for &shape in &[
            PolicyShape::ControlTwoTerms,
            PolicyShape::FiveTermsWithSets,
            PolicyShape::TwentyTermsWithSets,
        ] {
            let pol = build_policy(shape, Some(ReloadChange::AddCommunity), 32_768);
            // Warm up once, then time 10 single-page stages and report min/median/max us.
            let mut samples_us = Vec::with_capacity(10);
            let mut evals_per_page = 0usize;
            for run in 0..11 {
                let table = manager.reload_group_table(source_gid, Some(&pol));
                let mut memo = ExportMemo::default();
                let before_evals = group_work().get("group_policy_evals").copied().unwrap_or(0);
                let t0 = Instant::now();
                let table =
                    manager.stage_private_group_page(999, table, &prefixes_set, true, &mut memo);
                let dt = t0.elapsed();
                let after_evals = group_work().get("group_policy_evals").copied().unwrap_or(0);
                assert!(!table.table.is_empty());
                if run > 0 {
                    samples_us.push(dt.as_micros());
                    evals_per_page = after_evals - before_evals;
                }
            }
            samples_us.sort_unstable();
            let median = samples_us[samples_us.len() / 2];
            let min = samples_us[0];
            let max = samples_us[samples_us.len() - 1];
            eprintln!(
                "PAGE_COST_GUIDE (shared box) | {:<20} | pcb={:<5} (paths={}) | evals={:>4} | min={:>5}us median={:>5}us max={:>5}us",
                shape.label(),
                pcb,
                sources,
                evals_per_page,
                min,
                median,
                max,
            );
        }
    }
}

enum MixedStep {
    Start,
    WaitClean(oneshot::Receiver<Result<ExportPolicyCohortOutcome, String>>),
    WaitAuth(oneshot::Receiver<Result<Vec<PeerId>, crate::update::RibCommandError>>),
    Done,
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies mixed PCB/non-PCB and mixed LLGR/non-LLGR refusals against split per-group stepped reloads"
)]
async fn part3_mixed_update_groups_sharing_one_policy_refuse_stepped_paths() {
    // Show that even with today's 2-term control policy (e), 8 clients sharing ONE
    // export policy across two update groups are refused by BOTH clean_transition
    // and reload_build when moved as one batch (as `export_only_policy_cohort_mask`
    // and `batched_export_pairs` do), rebuilding 2 * 32,768 = 65,536 rows in 1 turn.
    // Splitting the exact same 8 clients into 2 per-group batches lets BOTH take
    // stepped paths (<= 1,024 rows/turn).
    let rows = 32_768u32;
    let initial = build_policy(PolicyShape::ControlTwoTerms, None, rows);
    let candidate = build_policy(
        PolicyShape::ControlTwoTerms,
        Some(ReloadChange::AddCommunity),
        rows,
    );

    for (case_name, split_by_llgr) in [
        ("mixed_pcb_and_nonpcb", false),
        ("mixed_llgr_and_non_llgr", true),
    ] {
        let (mut manager, tx, _) = fixture(0);
        manager.first_group_build_min_routes = crate::manager::INITIAL_DUMP_DEFER_MIN_ROUTES;
        manager.initial_member_replays.min_routes = Some(usize::MAX);
        manager.outbound_row_credit_override = None;

        register_test_peer(&mut manager, peer_v4(SOURCE), 0);
        let primary: Vec<_> = (0..rows)
            .map(|i| make_rs_route(i, SOURCE, 65101, 100, (65101 << 16) + 100))
            .collect();
        manager.handle_update(test_routes_received(peer_v4(SOURCE), primary));
        drain_route_chunks(&mut manager);

        let mut members = Vec::new();
        let mut feeds = Vec::new();
        for n in 1..=8u8 {
            let peer = receiver(n);
            let second_group = n > 4;
            let (out, rx) = mpsc::channel(256);
            let mut up = test_peer_up(peer, 1, out);
            let RibUpdate::PeerUp {
                peer_asn,
                export_policy,
                per_client_best,
                negotiated_llgr_families,
                ..
            } = &mut up
            else {
                unreachable!()
            };
            *peer_asn = 65200 + u32::from(n);
            *export_policy = Some(initial.share());
            if split_by_llgr {
                *per_client_best = false;
                if second_group {
                    *negotiated_llgr_families = vec![(Afi::Ipv4, Safi::Unicast)];
                }
            } else {
                *per_client_best = second_group;
            }
            manager.handle_update(up);
            while manager.first_group_build.is_some() || manager.registration_runnable() {
                if manager.first_group_build.is_some() {
                    manager.advance_first_group_build();
                } else {
                    manager.advance_pending_initial_registration();
                }
            }
            members.push(peer);
            feeds.push(rx);
        }
        for feed in &mut feeds {
            while feed.try_recv().map(delivered).is_ok() {}
        }
        // Confirm the 8 clients really live in 2 distinct update groups of 4.
        let g1 = manager.grouped_member_of(members[0]).unwrap();
        let g2 = manager.grouped_member_of(members[4]).unwrap();
        assert_ne!(g1, g2, "{case_name}: expected 2 update groups");

        let fb_before = fallback_snapshot(&manager.metrics);
        let pages_before = authoritative_reload_build_pages();

        let all_replacements: Vec<_> = members
            .iter()
            .map(|&peer| PeerExportPolicyReplacement {
                original_registration: None,
                peer,
                export_policy: Some(candidate.share()),
            })
            .collect();

        // 1) Mixed batch: try clean transition -> FallbackHandoff -> authoritative one-step!
        let mut actor = Box::pin(manager.run_actor());
        let mut tx_opt = Some(tx);
        let mut max_build_turn = 0usize;
        let mut step = MixedStep::Start;

        let manager = poll_fn(|cx| {
            if matches!(step, MixedStep::Start) {
                let (reply, rx) = oneshot::channel();
                tx_opt
                    .as_ref()
                    .unwrap()
                    .try_send(RibUpdate::ReplacePeerExportPolicies {
                        preparation: None,
                        replacements: all_replacements.clone(),
                        reply,
                    })
                    .unwrap();
                step = MixedStep::WaitClean(rx);
            }
            let b = take_poll_snap();
            let res = actor.as_mut().poll(cx);
            let a = take_poll_snap();
            for feed in &mut feeds {
                while feed.try_recv().map(delivered).is_ok() {}
            }
            let bld =
                (a.build_row - b.build_row) + (a.discovery - b.discovery) + (a.repairs - b.repairs);
            max_build_turn = max_build_turn.max(bld);

            let mut wake = false;
            match &mut step {
                MixedStep::WaitClean(rx) => {
                    if let Ok(out) = rx.try_recv() {
                        assert!(
                            matches!(
                                out.unwrap(),
                                ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply { .. }
                            ),
                            "{case_name}: mixed batch must hand off from clean transition"
                        );
                        let (reply, arx) = oneshot::channel();
                        tx_opt
                            .as_ref()
                            .unwrap()
                            .try_send(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                                replacements: all_replacements.clone(),
                                reply,
                            })
                            .unwrap();
                        step = MixedStep::WaitAuth(arx);
                        wake = true;
                    }
                }
                MixedStep::WaitAuth(rx) => {
                    if let Ok(out) = rx.try_recv() {
                        assert_eq!(out.unwrap(), Vec::<PeerId>::new());
                        tx_opt.take();
                        step = MixedStep::Done;
                        wake = true;
                    }
                }
                MixedStep::Start | MixedStep::Done => {}
            }
            if wake {
                cx.waker().wake_by_ref();
            }
            res
        })
        .await;

        let fb = fallback_delta(&fb_before, &fallback_snapshot(&manager.metrics));
        let pages = authoritative_reload_build_pages() - pages_before;
        eprintln!(
            "PART3_MIXED | {case_name:<25} | max_build_turn={max_build_turn} | reload_pages={pages} | refusals={fb:?}"
        );
        assert_eq!(
            pages, 0,
            "{case_name}: mixed batch cannot use paged ReloadBuild"
        );
        assert_eq!(
            max_build_turn,
            2 * usize::try_from(rows).unwrap(),
            "{case_name}: both 32,768-row groups rebuilt synchronously in 1 actor turn"
        );
        let expected_clean_cause = if split_by_llgr {
            // Peer 0 passes preflight (non-PCB), then peer 5 is in a different source group.
            "group_changed"
        } else {
            // Peer 0 is non-PCB, peer 5 is PCB; clean transition rejects mixed shape.
            "ineligible_shape"
        };
        assert!(
            fb.iter()
                .any(|(j, c, _)| j == "clean_transition" && c == expected_clean_cause),
            "{case_name}: expected clean_transition/{expected_clean_cause}: {fb:?}"
        );
        assert!(
            fb.iter()
                .any(|(j, c, _)| j == "reload_build" && c == "ineligible_shape"),
            "{case_name}: expected reload_build/ineligible_shape: {fb:?}"
        );
    }

    // Contrast: splitting the same 4 non-PCB + 4 PCB clients into two per-group
    // batches lets BOTH groups run stepped (<= 1,024 build rows per actor turn).
    let nonpcb_split = measure_reload(
        rows,
        4,
        false,
        true,
        PolicyShape::ControlTwoTerms,
        ReloadChange::AddCommunity,
    )
    .await;
    let pcb_split = measure_reload(
        rows,
        4,
        true,
        false,
        PolicyShape::ControlTwoTerms,
        ReloadChange::AddCommunity,
    )
    .await;
    eprintln!(
        "PART3_SPLIT | nonpcb_4={} (max_bld={}) | pcb_4={} (max_bld={}, pages={})",
        nonpcb_split.path,
        nonpcb_split.max_build_rows_turn,
        pcb_split.path,
        pcb_split.max_build_rows_turn,
        pcb_split.reload_pages,
    );
    assert_eq!(nonpcb_split.path, "clean_shared");
    assert_eq!(pcb_split.path, "paged_build");
    assert!(nonpcb_split.max_build_rows_turn <= PAGE, "{nonpcb_split:?}");
    assert!(pcb_split.max_build_rows_turn <= PAGE, "{pcb_split:?}");
}
