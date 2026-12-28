//! Path matrix and regression tests for ordinary route-server export-policy reloads:
//! - Part 1: path taken, refusal cause, and peak rows in one actor turn across
//!   policies (a)-(e), three reload changes, above/below threshold, 4/16 clients,
//!   and `per_client_best` off/on (all five policies use `paged_build` on
//!   authoritative paths above the threshold).
//! - Part 2: 1-page candidate and evaluation counts for `per_client_best` with
//!   8, 32, and 64 paths per prefix.
//! - Part 3: mixed update groups sharing one export policy moving as one batch
//!   vs split by update group.

use std::future::{Future, poll_fn};
use std::num::NonZeroU64;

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
const MATRIX_THRESHOLD: usize = 1_500;
const MATRIX_ROWS: u32 = 2_048;
const BELOW_ROWS: u32 = 1_024;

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
    /// (e) 2-term scalar policy (control).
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
        if rows <= 2_048 {
            "10.7.0.0/17 ge 24 le 24"
        } else if rows <= 4_096 {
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
            // 2-term scalar control policy:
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
    // Scaled threshold (`1_500`) keeps 2,048 rows above the gate (2 pages) and
    // 1,024 rows below it so the full matrix runs in a few seconds in debug.
    manager.first_group_build_min_routes = MATRIX_THRESHOLD;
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

    // 1. Core above-threshold matrix across all 5 policies x 3 changes, K=4 clients:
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
                let m = measure_reload(MATRIX_ROWS, 4, pcb, try_clean, shape, change).await;
                let ctx = format!("{} {} {mode_lbl}", shape.label(), change.label());
                assert!(
                    m.max_rows_turn > 0 && m.max_evals_turn > 0 && m.polls > 0,
                    "{ctx}: {m:?}"
                );
                assert!(m.max_inv_rows_turn > 0, "{ctx}: {m:?}");
                assert_eq!(
                    m.dest_builds + m.dest_adoptions + usize::from(m.path == "clean_shared"),
                    1,
                    "{ctx}: {m:?}"
                );
                if try_clean {
                    assert_eq!(m.path, "clean_shared", "{ctx}: {m:?}");
                } else {
                    // All five policies (a)-(e) now take the paged reload build.
                    assert_eq!(m.path, "paged_build", "{ctx}: {m:?}");
                    assert!(m.max_build_rows_turn <= PAGE, "{ctx}: {m:?}");
                    assert!(m.reload_pages >= 2, "{ctx}: {m:?}");
                    assert!(
                        !m.refusals
                            .iter()
                            .any(|(j, c, _)| j == "reload_build" && c == "ineligible_shape"),
                        "{ctx}: unexpected reload_build/ineligible_shape: {m:?}"
                    );
                }
            }
        }
    }

    // 2. Below-threshold check (< MATRIX_THRESHOLD): confirms one-step with no
    //    `reload_build` fallback on (a) 5-term and (e) control.
    for &shape in &[PolicyShape::FiveTermsWithSets, PolicyShape::ControlTwoTerms] {
        for &change in &[ReloadChange::AddCommunity, ReloadChange::DenyFivePercent] {
            for (pcb, try_clean) in [(false, true), (true, false)] {
                let m = measure_reload(BELOW_ROWS, 4, pcb, try_clean, shape, change).await;
                if pcb {
                    assert_eq!(m.path, "one_step", "{shape:?} {change:?} below pcb: {m:?}");
                    assert_eq!(m.max_build_rows_turn, usize::try_from(BELOW_ROWS).unwrap());
                    assert_eq!(m.refusals, [], "{m:?}");
                }
            }
        }
    }

    // 3. Multi-client check (K=16) on (a), (b), and (e) confirms paged build
    //    row bounds do not grow with client count.
    for &shape in &[
        PolicyShape::FiveTermsWithSets,
        PolicyShape::TwentyTermsWithSets,
        PolicyShape::ControlTwoTerms,
    ] {
        let m = measure_reload(
            MATRIX_ROWS,
            16,
            true,
            false,
            shape,
            ReloadChange::AddCommunity,
        )
        .await;
        assert_eq!(m.path, "paged_build", "{shape:?} k=16: {m:?}");
        assert!(m.max_build_rows_turn <= PAGE, "{m:?}");
        assert!(m.reload_pages >= 2, "{m:?}");
    }
}

#[test]
fn part2_pcb_many_candidate_paths_page_counts() {
    // Verify 1-page row and policy-evaluation counts for per_client_best with
    // 8, 32, and 64 candidate paths per prefix across permit and deny-all shapes.
    let rows = u32::try_from(PAGE).unwrap();
    let prefixes_set: HashSet<Prefix> = (0..rows).map(|i| Prefix::V4(v4_prefix(i))).collect();

    for paths in [8u32, 32u32, 64u32] {
        let (mut manager, _tx, _) = fixture(0);
        for s_idx in 0..paths {
            let sip = Ipv4Addr::new(
                192,
                0,
                2 + u8::try_from(s_idx / 200).unwrap(),
                1 + u8::try_from(s_idx % 200).unwrap(),
            );
            register_test_peer(&mut manager, peer_v4(sip), 0);
            let lp = 200 - s_idx;
            let asn = 65101 + s_idx;
            let batch: Vec<_> = (0..rows)
                .map(|i| make_rs_route(i, sip, asn, lp, (asn << 16) + 100))
                .collect();
            manager.handle_update(test_routes_received(peer_v4(sip), batch));
            drain_route_chunks(&mut manager);
        }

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
        *pcb_flag = true;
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

        let permit_20t = build_policy(
            PolicyShape::TwentyTermsWithSets,
            Some(ReloadChange::AddCommunity),
            MATRIX_ROWS,
        );
        let deny_all_2t = compile_chain(
            "policy p { term d { if route.local-pref >= 10 { reject } } term ok { add community 65000:1; accept } }",
            &["p"],
        );

        for (label, pol, expected_evals) in [
            ("20t_permit", permit_20t, 2 * PAGE),
            (
                "2t_deny_all",
                deny_all_2t,
                PAGE * usize::try_from(paths).unwrap(),
            ),
        ] {
            let table = manager.reload_group_table(source_gid, Some(&pol));
            let mut memo = ExportMemo::default();
            let before_evals = group_work().get("group_policy_evals").copied().unwrap_or(0);
            let _table =
                manager.stage_private_group_page(999, table, &prefixes_set, true, &mut memo);
            let evals = group_work().get("group_policy_evals").copied().unwrap_or(0) - before_evals;
            assert_eq!(evals, expected_evals, "paths={paths} {label}");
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
    let rows = MATRIX_ROWS;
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
        manager.first_group_build_min_routes = MATRIX_THRESHOLD;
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

struct CandidateBudgetGuard(usize);
impl Drop for CandidateBudgetGuard {
    fn drop(&mut self) {
        crate::loc_rib::TEST_PAGE_CANDIDATES.set(self.0);
    }
}

type GroupTableSnap = (
    BTreeMap<Prefix, (PeerId, u32, Option<Arc<AttrSet>>)>,
    BTreeSet<Prefix>,
    usize,
);

fn snapshot_group_table(manager: &RibManager, peer: PeerId, rows: u32) -> GroupTableSnap {
    let gid = manager.grouped_member_of(peer).expect("grouped member");
    let group = manager.group_ribs.get(&gid).expect("group table");
    let routes = group
        .table
        .iter()
        .map(|r| {
            (
                r.prefix,
                (r.peer, r.path_id, Some(Arc::clone(&r.attributes))),
            )
        })
        .collect();
    let all_keys: HashSet<_> = (0..rows).map(|i| Prefix::V4(v4_prefix(i))).collect();
    let denied = group
        .policy_filtered_for_member(peer, &all_keys)
        .into_iter()
        .map(|k| k.prefix)
        .collect();
    (routes, denied, group.runner_up_count())
}

/// `rows` prefixes with `paths` paths each, and a per-client-best client that
/// has its first table under `initial`.
fn multi_path_pcb_client(
    rows: u32,
    paths: u32,
    threshold: usize,
    initial: &PolicyChain,
) -> (
    RibManager,
    mpsc::Sender<RibUpdate>,
    mpsc::Receiver<OutboundRouteUpdate>,
    PeerId,
) {
    let (tx, rx) = mpsc::channel(64);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    super::super::distribution_window::untimed_window(&mut manager);
    manager.first_group_build_min_routes = threshold;
    manager.initial_member_replays.min_routes = Some(usize::MAX);
    manager.outbound_row_credit_override = None;

    for s_idx in 0..paths {
        let sip = Ipv4Addr::new(
            192,
            0,
            2 + u8::try_from(s_idx / 200).unwrap(),
            1 + u8::try_from(s_idx % 200).unwrap(),
        );
        register_test_peer(&mut manager, peer_v4(sip), 0);
        let lp = 200 - s_idx;
        let asn = 65101 + s_idx;
        let batch: Vec<_> = (0..rows)
            .map(|i| make_rs_route(i, sip, asn, lp, (asn << 16) + 100))
            .collect();
        manager.handle_update(test_routes_received(peer_v4(sip), batch));
        drain_route_chunks(&mut manager);
    }

    let anchor = receiver(1);
    let (out, mut feed) = mpsc::channel(256);
    let mut up = test_peer_up(anchor, 1, out);
    let RibUpdate::PeerUp {
        peer_asn,
        export_policy,
        per_client_best,
        ..
    } = &mut up
    else {
        unreachable!()
    };
    *peer_asn = 65201;
    *export_policy = Some(initial.share());
    *per_client_best = true;
    manager.handle_update(up);
    while manager.first_group_build.is_some() || manager.registration_runnable() {
        if manager.first_group_build.is_some() {
            manager.advance_first_group_build();
        } else {
            manager.advance_pending_initial_registration();
        }
    }
    while feed.try_recv().map(delivered).is_ok() {}
    (manager, tx, feed, anchor)
}

/// One reload: most evaluations, staged keys and peer lookups in a turn, its
/// pages, its fallbacks and the final table.
async fn run_multi_path_pcb_reload(
    rows: u32,
    paths_per_prefix: u32,
    threshold: usize,
    initial: &PolicyChain,
    candidate: &PolicyChain,
) -> (
    usize,
    usize,
    usize,
    usize,
    Vec<(String, String, u64)>,
    GroupTableSnap,
) {
    let (manager, tx, mut feed, anchor) =
        multi_path_pcb_client(rows, paths_per_prefix, threshold, initial);
    let fb_before = fallback_snapshot(&manager.metrics);
    let pages_before = authoritative_reload_build_pages();

    let mut actor = Box::pin(manager.run_actor());
    let mut tx_opt = Some(tx);
    let mut reply_rx: Option<
        oneshot::Receiver<Result<Vec<PeerId>, crate::update::RibCommandError>>,
    > = None;
    let mut max_evals_turn = 0usize;
    let mut max_staged_keys_turn = 0usize;
    let mut max_lookups_turn = 0usize;

    let manager = poll_fn(|cx| {
        if reply_rx.is_none()
            && let Some(tx) = tx_opt.as_ref()
        {
            let (reply, rx) = oneshot::channel();
            tx.try_send(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                replacements: vec![PeerExportPolicyReplacement {
                    original_registration: None,
                    peer: anchor,
                    export_policy: Some(candidate.share()),
                }],
                reply,
            })
            .unwrap();
            reply_rx = Some(rx);
        }
        let b_gw = group_work();
        let res = actor.as_mut().poll(cx);
        let a_gw = group_work();
        while feed.try_recv().map(delivered).is_ok() {}

        let evals = a_gw.get("group_policy_evals").copied().unwrap_or(0)
            - b_gw.get("group_policy_evals").copied().unwrap_or(0);
        let staged = a_gw.get("group_staged_key").copied().unwrap_or(0)
            - b_gw.get("group_staged_key").copied().unwrap_or(0);
        let lookups = a_gw
            .get("unicast_candidate_peer_lookups")
            .copied()
            .unwrap_or(0)
            - b_gw
                .get("unicast_candidate_peer_lookups")
                .copied()
                .unwrap_or(0);
        max_evals_turn = max_evals_turn.max(evals);
        max_staged_keys_turn = max_staged_keys_turn.max(staged);
        max_lookups_turn = max_lookups_turn.max(lookups);

        if let Some(rx) = &mut reply_rx
            && let Ok(out) = rx.try_recv()
        {
            assert_eq!(out.unwrap(), Vec::<PeerId>::new());
            tx_opt.take();
            reply_rx = None;
            cx.waker().wake_by_ref();
        }
        res
    })
    .await;

    let fb = fallback_delta(&fb_before, &fallback_snapshot(&manager.metrics));
    let pages = authoritative_reload_build_pages() - pages_before;
    let snap = snapshot_group_table(&manager, anchor, rows);
    (
        max_evals_turn,
        max_staged_keys_turn,
        max_lookups_turn,
        pages,
        fb,
        snap,
    )
}

#[tokio::test]
async fn pcb_reload_pages_bound_candidates_and_match_one_step() {
    // Bar: across 1, 8, 32, and 64 paths per prefix and permit, half-deny, and
    // deny-all policies, each paged reload turn evaluates at most
    // PAGE_CANDIDATE_BUDGET + paths candidates and produces the exact same
    // final table as a one-step reload.
    const BUDGET: usize = crate::loc_rib::PAGE_CANDIDATE_BUDGET;
    const ROWS: u32 = 1_536;
    const THRESHOLD: usize = 1_000;

    let initial = compile_chain(
        "policy p { term ok { add community 65500:1; accept } }",
        &["p"],
    );
    let permit = compile_chain(
        "policy p { term ok { add community 65500:2; accept } }",
        &["p"],
    );
    let deny_all = compile_chain(
        "policy p { term d { if route.local-pref >= 10 { reject } } term ok { accept } }",
        &["p"],
    );

    for paths in [1u32, 8, 32, 64] {
        // Half-deny rejects the top half of ranked LPs so the walk scans half
        // the paths before accepting.
        let cutoff = 201 - (paths / 2);
        let half_deny = compile_chain(
            &format!(
                "policy p {{ term d {{ if route.local-pref >= {cutoff} {{ reject }} }} term ok {{ add community 65500:3; accept }} }}"
            ),
            &["p"],
        );

        for (label, pol) in [
            ("permit", &permit),
            ("half_deny", &half_deny),
            ("deny_all", &deny_all),
        ] {
            let (max_evals, max_staged, _max_lookups, pages, fb, paged_snap) =
                run_multi_path_pcb_reload(ROWS, paths, THRESHOLD, &initial, pol).await;
            let expected_cap = BUDGET + usize::try_from(paths).unwrap();
            assert!(
                max_evals <= expected_cap,
                "paths={paths} {label}: max_evals={max_evals} exceeded {expected_cap} (pages={pages})"
            );
            assert!(
                max_staged <= PAGE,
                "paths={paths} {label}: max_staged={max_staged} > {PAGE}"
            );
            assert_eq!(fb, [], "paths={paths} {label}: unexpected fallback {fb:?}");
            let min_pages = (usize::try_from(ROWS).unwrap() * usize::try_from(paths).unwrap())
                .div_ceil(BUDGET)
                .max(usize::try_from(ROWS).unwrap().div_ceil(PAGE));
            assert!(
                pages >= min_pages,
                "paths={paths} {label}: expected at least {min_pages} pages, got {pages}"
            );

            // Compare final table against one-step reload (threshold above ROWS).
            if paths == 1 || paths == 64 {
                let (_, _, _, one_pages, _, one_snap) =
                    run_multi_path_pcb_reload(ROWS, paths, usize::MAX, &initial, pol).await;
                assert_eq!(one_pages, 0);
                assert_eq!(
                    paged_snap, one_snap,
                    "paths={paths} {label}: paged reload table diverged from one-step"
                );
            }
        }
    }
}

#[tokio::test]
async fn pcb_reload_single_prefix_exceeding_candidate_budget_still_makes_progress() {
    // A prefix with more candidates than N (64 paths with budget = 16) must
    // still advance one prefix per page and match one-step exactly.
    const ROWS: u32 = 8;
    let _guard = CandidateBudgetGuard(crate::loc_rib::TEST_PAGE_CANDIDATES.replace(16));
    let initial = compile_chain(
        "policy p { term ok { add community 65500:1; accept } }",
        &["p"],
    );
    let deny_all = compile_chain(
        "policy p { term d { if route.local-pref >= 10 { reject } } term ok { accept } }",
        &["p"],
    );
    let (max_evals, max_staged, _, pages, fb, paged_snap) =
        run_multi_path_pcb_reload(ROWS, 64, 4, &initial, &deny_all).await;
    assert_eq!(max_staged, 1, "oversized prefix must advance one per page");
    assert_eq!(max_evals, 64);
    assert_eq!(pages, usize::try_from(ROWS).unwrap());
    assert_eq!(fb, []);

    let (_, _, _, one_pages, _, one_snap) =
        run_multi_path_pcb_reload(ROWS, 64, usize::MAX, &initial, &deny_all).await;
    assert_eq!(one_pages, 0);
    assert_eq!(paged_snap, one_snap);
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "measures per-page peer lookups at 8 and 32 peers across a full actor reload"
)]
async fn pcb_reload_one_path_per_prefix_peer_lookups_stay_flat_with_peer_count() {
    // Condition 1: with 8 and 32 peers and 1 path per prefix, a reload page
    // must do no more per-peer Adj-RIB-In lookups than on the parent (1 per
    // prefix, flat from 8 to 32 peers).
    const ROWS: u32 = 2_048;
    const THRESHOLD: usize = 1_500;
    let initial = compile_chain(
        "policy p { term ok { add community 65500:1; accept } }",
        &["p"],
    );
    let candidate = compile_chain(
        "policy p { term ok { add community 65500:2; accept } }",
        &["p"],
    );

    let mut per_peer_counts = Vec::new();
    for num_peers in [8u32, 32] {
        let (tx, rx) = mpsc::channel(64);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        super::super::distribution_window::untimed_window(&mut manager);
        manager.first_group_build_min_routes = THRESHOLD;
        manager.initial_member_replays.min_routes = Some(usize::MAX);
        manager.outbound_row_credit_override = None;

        // Partition ROWS disjointly across `num_peers` so every prefix has
        // exactly 1 path while `self.ribs` has 8 or 32 peers.
        for p_idx in 0..num_peers {
            let sip = Ipv4Addr::new(192, 0, 2, 1 + u8::try_from(p_idx).unwrap());
            register_test_peer(&mut manager, peer_v4(sip), 0);
            let batch: Vec<_> = (0..ROWS)
                .filter(|i| i % num_peers == p_idx)
                .map(|i| make_rs_route(i, sip, 65101 + p_idx, 100, (65101 << 16) + 100))
                .collect();
            manager.handle_update(test_routes_received(peer_v4(sip), batch));
            drain_route_chunks(&mut manager);
        }

        let anchor = receiver(1);
        let (out, mut feed) = mpsc::channel(256);
        let mut up = test_peer_up(anchor, 1, out);
        let RibUpdate::PeerUp {
            peer_asn,
            export_policy,
            per_client_best,
            ..
        } = &mut up
        else {
            unreachable!()
        };
        *peer_asn = 65201;
        *export_policy = Some(initial.share());
        *per_client_best = true;
        manager.handle_update(up);
        while manager.first_group_build.is_some() || manager.registration_runnable() {
            if manager.first_group_build.is_some() {
                manager.advance_first_group_build();
            } else {
                manager.advance_pending_initial_registration();
            }
        }
        while feed.try_recv().map(delivered).is_ok() {}

        let pages_before = authoritative_reload_build_pages();
        let mut actor = Box::pin(manager.run_actor());
        let mut tx_opt = Some(tx);
        let mut reply_rx = None;
        let mut max_lookups_turn = 0usize;
        let mut total_lookups = 0usize;

        let _manager = poll_fn(|cx| {
            if reply_rx.is_none()
                && let Some(tx) = tx_opt.as_ref()
            {
                let (reply, rx) = oneshot::channel();
                tx.try_send(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                    replacements: vec![PeerExportPolicyReplacement {
                        original_registration: None,
                        peer: anchor,
                        export_policy: Some(candidate.share()),
                    }],
                    reply,
                })
                .unwrap();
                reply_rx = Some(rx);
            }
            let b = group_work()
                .get("unicast_candidate_peer_lookups")
                .copied()
                .unwrap_or(0);
            let res = actor.as_mut().poll(cx);
            let a = group_work()
                .get("unicast_candidate_peer_lookups")
                .copied()
                .unwrap_or(0);
            while feed.try_recv().map(delivered).is_ok() {}
            let d = a - b;
            max_lookups_turn = max_lookups_turn.max(d);
            total_lookups += d;
            if let Some(rx) = &mut reply_rx
                && let Ok(out) = rx.try_recv()
            {
                assert_eq!(out.unwrap(), Vec::<PeerId>::new());
                tx_opt.take();
                reply_rx = None;
                cx.waker().wake_by_ref();
            }
            res
        })
        .await;

        let pages = authoritative_reload_build_pages() - pages_before;
        assert!(pages >= 2, "peers={num_peers}: expected paged reload");
        assert!(
            max_lookups_turn <= PAGE,
            "peers={num_peers}: max peer lookups per page {max_lookups_turn} exceeded {PAGE}"
        );
        assert_eq!(
            total_lookups,
            usize::try_from(ROWS).unwrap(),
            "peers={num_peers}: expected exactly 1 peer lookup per prefix across the reload"
        );
        per_peer_counts.push((num_peers, max_lookups_turn, total_lookups));
    }
    assert_eq!(
        per_peer_counts[0].2, per_peer_counts[1].2,
        "peer lookups must stay flat from 8 to 32 peers: {per_peer_counts:?}"
    );
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies 64-path reload termination under both hot-prefix and high-rate distinct churn"
)]
async fn pcb_reload_under_constant_change_at_64_paths_terminates() {
    // Neither a few prefixes that change all the time nor many that change
    // once keep the paged reload from its commit.
    const ROWS: u32 = 1_536;
    const PATHS: u32 = 64;
    let initial = compile_chain(
        "policy p { term ok { add community 65500:1; accept } }",
        &["p"],
    );
    let deny_all = compile_chain(
        "policy p { term d { if route.local-pref >= 10 { reject } } term ok { accept } }",
        &["p"],
    );

    for (name, high_rate_distinct) in [("hot_churn", false), ("high_rate_distinct", true)] {
        let (manager, tx, mut feed, anchor) = multi_path_pcb_client(ROWS, PATHS, 1_000, &initial);
        let churn_peer = Ipv4Addr::new(192, 0, 2, 1);
        let mut actor = Box::pin(manager.run_actor());
        let mut tx_opt = Some(tx);
        let mut reply_rx = None;
        let mut polls = 0usize;
        let mut round = 0u32;

        let manager = poll_fn(|cx| {
            if reply_rx.is_none()
                && let Some(tx) = tx_opt.as_ref()
            {
                let (reply, rx) = oneshot::channel();
                tx.try_send(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                    replacements: vec![PeerExportPolicyReplacement {
                        original_registration: None,
                        peer: anchor,
                        export_policy: Some(deny_all.share()),
                    }],
                    reply,
                })
                .unwrap();
                reply_rx = Some(rx);
            } else if let Some(tx) = &tx_opt
                && round < 80
            {
                round += 1;
                let batch: Vec<_> = if high_rate_distinct {
                    let start = (round * 600) % ROWS;
                    (0..600)
                        .map(|off| {
                            make_rs_route(
                                (start + off) % ROWS,
                                churn_peer,
                                65101,
                                200 + (round % 2),
                                (65101 << 16) + 100,
                            )
                        })
                        .collect()
                } else {
                    // Constant churn on 8 hot prefixes every turn.
                    (0..8)
                        .map(|i| {
                            make_rs_route(
                                i,
                                churn_peer,
                                65101,
                                200 + (round % 2),
                                (65101 << 16) + 100,
                            )
                        })
                        .collect()
                };
                let _ = tx.try_send(test_routes_received(peer_v4(churn_peer), batch));
            }
            polls += 1;
            assert!(polls < 5_000, "{name}: reload did not terminate");
            let res = actor.as_mut().poll(cx);
            while feed.try_recv().map(delivered).is_ok() {}
            if let Some(rx) = &mut reply_rx
                && let Ok(out) = rx.try_recv()
            {
                assert_eq!(out.unwrap(), Vec::<PeerId>::new());
                tx_opt.take();
                reply_rx = None;
                cx.waker().wake_by_ref();
            }
            res
        })
        .await;

        assert_eq!(
            fallback_snapshot(&manager.metrics),
            BTreeMap::new(),
            "{name}"
        );
        let gid = manager.grouped_member_of(anchor).expect("grouped anchor");
        let group = manager.group_ribs.get(&gid).expect("group");
        assert!(
            group.table.is_empty(),
            "{name}: deny-all policy must leave group table empty"
        );
        let all_keys: HashSet<_> = (0..ROWS).map(|i| Prefix::V4(v4_prefix(i))).collect();
        let filtered: BTreeSet<_> = group
            .policy_filtered_for_member(anchor, &all_keys)
            .into_iter()
            .map(|k| k.prefix)
            .collect();
        assert_eq!(
            filtered.len(),
            usize::try_from(ROWS).unwrap(),
            "{name}: all prefixes must be recorded as policy-filtered"
        );
    }
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies single-peer 64-path Add-Path receive reload bounds and one-step table parity"
)]
async fn pcb_reload_bounds_add_path_receive_candidates_from_single_peer() {
    // One peer announcing 64 Add-Path paths per prefix must still trigger the
    // candidate cap via `unicast_multi_path_seen()` and match one-step.
    const BUDGET: usize = crate::loc_rib::PAGE_CANDIDATE_BUDGET;
    const ROWS: u32 = 512;
    const PATHS: u32 = 64;
    let initial = compile_chain(
        "policy p { term ok { add community 65500:1; accept } }",
        &["p"],
    );
    let deny_all = compile_chain(
        "policy p { term d { if route.local-pref >= 10 { reject } } term ok { accept } }",
        &["p"],
    );

    let run = |threshold: usize| {
        let initial = initial.share();
        let deny_all = deny_all.share();
        async move {
            let (tx, rx) = mpsc::channel(64);
            let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
            super::super::distribution_window::untimed_window(&mut manager);
            manager.first_group_build_min_routes = threshold;
            manager.initial_member_replays.min_routes = Some(usize::MAX);
            manager.outbound_row_credit_override = None;

            let sip = Ipv4Addr::new(192, 0, 2, 1);
            register_test_peer(&mut manager, peer_v4(sip), 0);
            for path_id in 1..=PATHS {
                let batch: Vec<_> = (0..ROWS)
                    .map(|i| {
                        let mut r = make_rs_route(i, sip, 65101, 200 - path_id, (65101 << 16) + 1);
                        r.path_id = path_id;
                        r
                    })
                    .collect();
                manager.handle_update(test_routes_received(peer_v4(sip), batch));
                drain_route_chunks(&mut manager);
            }

            let anchor = receiver(1);
            let (out, mut feed) = mpsc::channel(256);
            let mut up = test_peer_up(anchor, 1, out);
            let RibUpdate::PeerUp {
                peer_asn,
                export_policy,
                per_client_best,
                ..
            } = &mut up
            else {
                unreachable!()
            };
            *peer_asn = 65201;
            *export_policy = Some(initial);
            *per_client_best = true;
            manager.handle_update(up);
            while manager.first_group_build.is_some() || manager.registration_runnable() {
                if manager.first_group_build.is_some() {
                    manager.advance_first_group_build();
                } else {
                    manager.advance_pending_initial_registration();
                }
            }
            while feed.try_recv().map(delivered).is_ok() {}

            let pages_before = authoritative_reload_build_pages();
            let mut actor = Box::pin(manager.run_actor());
            let mut tx_opt = Some(tx);
            let mut reply_rx = None;
            let mut max_evals = 0usize;

            let manager = poll_fn(|cx| {
                if reply_rx.is_none()
                    && let Some(tx) = tx_opt.as_ref()
                {
                    let (reply, rx) = oneshot::channel();
                    tx.try_send(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                        replacements: vec![PeerExportPolicyReplacement {
                            original_registration: None,
                            peer: anchor,
                            export_policy: Some(deny_all.share()),
                        }],
                        reply,
                    })
                    .unwrap();
                    reply_rx = Some(rx);
                }
                let b = group_work().get("group_policy_evals").copied().unwrap_or(0);
                let res = actor.as_mut().poll(cx);
                let a = group_work().get("group_policy_evals").copied().unwrap_or(0);
                while feed.try_recv().map(delivered).is_ok() {}
                max_evals = max_evals.max(a - b);
                if let Some(rx) = &mut reply_rx
                    && let Ok(out) = rx.try_recv()
                {
                    assert_eq!(out.unwrap(), Vec::<PeerId>::new());
                    tx_opt.take();
                    reply_rx = None;
                    cx.waker().wake_by_ref();
                }
                res
            })
            .await;

            let pages = authoritative_reload_build_pages() - pages_before;
            (
                max_evals,
                pages,
                snapshot_group_table(&manager, anchor, ROWS),
            )
        }
    };

    let (max_evals, pages, paged_snap) = run(256).await;
    assert!(
        max_evals <= BUDGET + usize::try_from(PATHS).unwrap(),
        "Add-Path receive evals {max_evals} exceeded cap"
    );
    assert!(
        pages >= 2,
        "expected at least 2 pages for 512x64=32,768 paths, got {pages}"
    );
    let (_, one_pages, one_snap) = run(usize::MAX).await;
    assert_eq!(one_pages, 0);
    assert_eq!(paged_snap, one_snap);
}

#[test]
fn pcb_reload_flag_path_charges_one_per_single_path_prefix_and_fills_full_page() {
    // Point 2: when `unicast_multi_path_seen` is set (flag path), a prefix with
    // one candidate still costs 1 (not 0), and 1,024 single-path prefixes still
    // fill one whole page at the real 16,384 budget.
    const SINGLE_ROWS: u32 = 1_024;
    let (_tx, rx) = mpsc::channel(16);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());

    let sip = Ipv4Addr::new(192, 0, 2, 1);
    register_test_peer(&mut manager, peer_v4(sip), 0);
    let mut batch: Vec<_> = (0..SINGLE_ROWS)
        .map(|i| make_rs_route(i, sip, 65101, 100, (65101 << 16) + 1))
        .collect();
    // Flip `unicast_multi_path_seen` on an extra prefix (2 Add-Path paths).
    let extra = SINGLE_ROWS + 10;
    for path_id in [1u32, 2] {
        let mut r = make_rs_route(extra, sip, 65101, 100 - path_id, (65101 << 16) + 1);
        r.path_id = path_id;
        batch.push(r);
    }
    manager.handle_update(test_routes_received(peer_v4(sip), batch));
    drain_route_chunks(&mut manager);
    assert!(
        manager.has_unicast_multi_path(),
        "flag path must be active after storing two Add-Path paths"
    );

    // Every single-path prefix must cost 1 (not 0) on the flag path.
    for i in 0..SINGLE_ROWS {
        let p = Prefix::V4(v4_prefix(i));
        assert_eq!(
            RibManager::unicast_candidate_count_in(
                &manager.ribs,
                &manager.unicast_prefix_peers,
                &p,
                true,
            ),
            1
        );
    }

    // With a 256-candidate cap, 1,024 single-path prefixes must stop at <= 256
    // per page (proving each single-path prefix costs 1, not 0).
    {
        let _guard = CandidateBudgetGuard(crate::loc_rib::TEST_PAGE_CANDIDATES.replace(256));
        manager.loc_rib.start_registration_scan();
        let ribs = &manager.ribs;
        let prefix_peers = &manager.unicast_prefix_peers;
        let mut pages = 0usize;
        let mut seen = 0usize;
        while manager.loc_rib.registration_scan_status()
            == crate::loc_rib::RegistrationScanStatus::Scanning
        {
            let page = manager.loc_rib.take_registration_page_bounded(|p| {
                RibManager::unicast_candidate_count_in(ribs, prefix_peers, p, true)
            });
            assert!(
                page.keys.len() <= 256,
                "single-path prefix under 256 cap yielded {} keys",
                page.keys.len()
            );
            seen += page.keys.len();
            pages += 1;
        }
        manager.loc_rib.stop_registration_scan();
        assert_eq!(seen, usize::try_from(SINGLE_ROWS).unwrap() + 1);
        assert!(pages >= 4, "expected >= 4 pages under 256 cap, got {pages}");
    }

    // At the real 16,384 budget, 1,024 single-path prefixes fill one full
    // 1,024-bucket page without ending early on candidates.
    manager.loc_rib.start_registration_scan();
    let ribs = &manager.ribs;
    let prefix_peers = &manager.unicast_prefix_peers;
    let first = manager.loc_rib.take_registration_page_bounded(|p| {
        RibManager::unicast_candidate_count_in(ribs, prefix_peers, p, true)
    });
    manager.loc_rib.stop_registration_scan();
    assert_eq!(
        first.bucket_visits, PAGE,
        "1,024 single-path prefixes must fill one full bucket-page"
    );
}

/// Reload pages and fallbacks while `burst` prefixes change at once, or
/// `every` more after each poll until the reload ends.
async fn reload_pages_under_input(
    paths: u32,
    burst: u32,
    every: u32,
    candidate_limit: usize,
) -> (usize, Vec<(String, String, u64)>) {
    const ROWS: u32 = 8_192;
    const NEW: u32 = (65500 << 16) + 2;
    let _guard =
        CandidateBudgetGuard(crate::loc_rib::TEST_PAGE_CANDIDATES.replace(candidate_limit));
    let policy = |community| {
        let source =
            format!("policy p {{ term ok {{ add community 65500:{community}; accept }} }}");
        compile_chain(&source, &["p"])
    };
    let (manager, tx, mut feed, anchor) = multi_path_pcb_client(ROWS, paths, 1_000, &policy(1));
    let fallbacks = fallback_snapshot(&manager.metrics);
    let pages = authoritative_reload_build_pages();
    let (reply, mut answer) = oneshot::channel();
    tx.try_send(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
        replacements: vec![PeerExportPolicyReplacement {
            original_registration: None,
            peer: anchor,
            export_policy: Some(policy(2).share()),
        }],
        reply,
    })
    .unwrap();
    let source = Ipv4Addr::new(192, 0, 2, 1);
    let mut actor = Box::pin(manager.run_actor());
    let (mut tx, mut polls, mut changed) = (Some(tx), 0, 0);
    let manager = poll_fn(|cx| {
        cx.waker().wake_by_ref();
        let count = if polls == 1 { burst.max(every) } else { every };
        if let Some(tx) = &tx
            && polls > 0
            && count > 0
        {
            let routes = (changed..changed + count).map(|i| {
                let preference = 201 + i / ROWS % 2;
                make_rs_route(i % ROWS, source, 65101, preference, (65101 << 16) + 100)
            });
            let update = test_routes_received(peer_v4(source), routes.collect());
            changed += if tx.try_send(update).is_ok() {
                count
            } else {
                0
            };
        }
        polls += 1;
        assert!(polls < 20_000, "the reload never ends");
        let polled = actor.as_mut().poll(cx);
        while feed.try_recv().map(delivered).is_ok() {}
        if tx.is_some()
            && let Ok(refused) = answer.try_recv()
        {
            assert_eq!(refused.unwrap(), Vec::<PeerId>::new());
            tx.take();
        }
        polled
    })
    .await;
    let (routes, ..) = snapshot_group_table(&manager, anchor, ROWS);
    assert_eq!(routes.len(), usize::try_from(ROWS).unwrap());
    for (prefix, (peer, _, attributes)) in &routes {
        let best = manager.loc_rib.get(prefix).unwrap();
        let attributes = attributes.as_ref().unwrap();
        let has = |wanted: &dyn Fn(&PathAttribute) -> bool| attributes.iter().any(wanted);
        assert_eq!(best.peer, *peer, "{prefix}");
        assert!(
            has(&|a| matches!(a, PathAttribute::Communities(list) if list.contains(&NEW))),
            "{prefix}: old policy"
        );
        assert!(
            has(&|a| matches!(a, PathAttribute::LocalPref(lp) if *lp == best.local_pref())),
            "{prefix}: old path"
        );
    }
    (
        authoritative_reload_build_pages() - pages,
        fallback_delta(&fallbacks, &fallback_snapshot(&manager.metrics)),
    )
}

/// A policy founder that retires without a writer releases its interned chain
/// instead of keeping the compiled policy alive.
#[test]
fn retired_policy_founder_releases_its_interned_chain() {
    let (mut manager, _tx, _) = fixture(600);
    let chain = compile_chain("policy p { term ok { accept } }", &["p"]);
    let compiled = Arc::downgrade(chain.policies[0].rpol.as_ref().unwrap());
    let (out, _rx) = mpsc::channel(64);
    let mut up = test_peer_up(receiver(1), 1, out);
    let RibUpdate::PeerUp {
        is_ebgp,
        route_reflector_client,
        sendable_families,
        export_policy,
        ..
    } = &mut up
    else {
        unreachable!()
    };
    *is_ebgp = false;
    *route_reflector_client = true;
    *sendable_families = DUAL.to_vec();
    *export_policy = Some(chain.share());
    manager.handle_update(up);
    manager.advance_pending_initial_registration();
    assert!(manager.first_group_build.is_some(), "founder build started");
    assert!(
        compiled.upgrade().is_some(),
        "the founder's interned chain keeps its compiled policy"
    );
    manager.handle_update(RibUpdate::PeerDown {
        peer: receiver(1),
        session_id: 1,
    });
    for _ in 0..512 {
        if manager.first_group_build.is_none() {
            break;
        }
        manager.advance_first_group_build();
    }
    assert!(
        manager.first_group_build.is_none(),
        "the founder's private table retired"
    );
    drop(chain);
    assert!(
        compiled.upgrade().is_none(),
        "a retired policy founder left its compiled policy interned"
    );
}

/// The candidate limit adds pages of discovery, never a restart or a fallback.
/// Repair pages keep up with input as if there were no limit.
#[tokio::test]
async fn pcb_reload_ends_in_pages_under_input_with_many_paths() {
    // Paths and candidate limit are a sixteenth of 16, 32 and 64 paths and
    // 16,384 candidates. The pages hold the same prefixes.
    const SCALE: u32 = 16;
    const LIMIT: usize = crate::loc_rib::PAGE_CANDIDATE_BUDGET / SCALE as usize;
    // Changes at once, changes per poll, and the pages without the limit, then
    // with it at 16, 32 and 64 paths.
    let table = [
        (2_048, 0, 18, [18, 19, 34]),
        (4_096, 0, 20, [20, 21, 36]),
        (6_144, 0, 22, [22, 23, 38]),
        (8_192, 0, 11, [11, 11, 11]),
        (0, 128, 65, [65, 69, 129]),
        (0, 256, 68, [68, 72, 115]),
        (0, 512, 68, [68, 72, 107]),
        (0, 1_024, 70, [70, 74, 104]),
    ];
    for (burst, every, before, after) in table {
        let limited = [16, 32, 64].into_iter().zip(after);
        let cells = limited.map(|(paths, pages)| (paths, LIMIT, pages));
        for (paths, limit, pages) in std::iter::once((64, usize::MAX, before)).chain(cells) {
            let result = reload_pages_under_input(paths / SCALE, burst, every, limit).await;
            assert_eq!(
                result,
                (pages, vec![]),
                "{paths} paths, burst {burst}, {every} per poll, limit {limit}"
            );
        }
    }
}
