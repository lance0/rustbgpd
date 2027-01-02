use super::super::conditional_advertisement::ConditionalGate;
use super::super::helpers::{unicast_deferral_exempt, unicast_routes_equal_for_profile};
use super::super::update_groups::release_fallback::DiagnosticHead;
use super::super::update_groups::{
    GroupEvalAccumulator, PerClientBestPrefixStage, PolicyLabel, RunnerUp, capture_source_attrs,
    may_suppress,
};
use super::{
    AdjRibIn, AdjRibOut, Afi, Arc, BgpMetrics, ExplainAdvertisedRoute, ExplainDecision,
    ExplainReason, HashMap, HashSet, IpAddr, Ipv4Addr, LOCAL_PEER, LocRib, NeighborPolicyStats,
    PolicyAction, PolicyChain, PolicyFilteredRouteKey, Prefix, RibCommandError, RibManager,
    RouteContext, Safi, UnicastDistributionResult, UnicastPrefixPeers, debug,
    evaluate_chain_with_attribution, family_label, prefix_family, record_export_policy_eval,
    route_type, route_type_label, route_type_message, rr_suppression_reason,
    should_suppress_ibgp_inner, unicast_route_family, unicast_routes_equal, validate_route_aspa,
    validate_route_rpki,
};
use crate::PeerId;
use crate::best_path::ValidationRanking;
use crate::injection_lease::{InjectedKey, LeaseGeneration};
use crate::route::CONFIGURED_PATH_ID;
use crate::update::InjectOutcome;
use crate::update::Rfc1997Export;

/// [`route_type_message`], telling an own prefix of the configuration from an
/// injected route.
fn source_message(route_type: rustbgpd_policy::RouteType, configured: bool) -> &'static str {
    if configured {
        "best route is from [[networks]] in the configuration"
    } else {
        route_type_message(route_type)
    }
}

/// The policy modification list describes the policy alone. Show the
/// additional member copies and the resulting path on the export ladder.
fn explain_control_prepend(route: &crate::Route, gates: &mut Vec<crate::update::ExportGateStep>) {
    let path = route
        .as_path()
        .expect("control prepended to an AS sequence");
    gates.push(crate::update::ExportGateStep {
        gate: "rs_control_prepend",
        code: "rs_control_prepend",
        verdict: crate::update::ExportGateVerdict::Pass,
        detail: format!(
            "route-server control prepended the announcing member's ASN; AS_PATH: {}",
            path.to_aspath_string()
        ),
    });
}

fn explained_next_hop(
    route: &crate::Route,
    action: Option<&rustbgpd_policy::NextHopAction>,
    snapshot: Option<&dyn crate::update::ExactExportSnapshot>,
    gates: &mut Vec<crate::update::ExportGateStep>,
) -> IpAddr {
    if matches!(route.prefix, Prefix::V4(_))
        && route.next_hop.is_ipv6()
        && let Some(hop) = snapshot.and_then(|profile| profile.unicast_wire_next_hop(route, action))
    {
        if hop.is_ipv4()
            && matches!(
                action,
                Some(rustbgpd_policy::NextHopAction::Specific(IpAddr::V6(_)))
            )
        {
            gates.push(crate::update::ExportGateStep {
                gate: "next_hop",
                code: "ipv6_next_hop_fallback",
                verdict: crate::update::ExportGateVerdict::Pass,
                detail: crate::update::IPV6_NEXT_HOP_FALLBACK.to_string(),
            });
        }
        return hop;
    }
    route.next_hop
}

/// Gate code and message for an export-policy deny.
///
/// ADR-0112: a rejection by the reserved internal deny is a *missing* operator
/// policy, not an operator policy that rejected. It gets its own code so a
/// machine consumer never has to parse the message, and so an operator staring
/// at the ladder is not sent looking for a policy they never wrote. Config
/// validation refuses the reserved names to operator policies, so the deciding
/// member's name is proof rather than a heuristic.
pub(super) fn export_deny_attribution(
    matched_policy: Option<&str>,
    policy_label: &str,
) -> (&'static str, String) {
    if matched_policy.is_some_and(rustbgpd_policy::is_rfc8212_reserved_policy_name) {
        (
            "rfc8212_missing_export_policy",
            "RFC 8212: no explicit export policy is configured for this eBGP peer, so the \
             reserved internal deny is installed and nothing enters its Adj-RIB-Out"
                .to_string(),
        )
    } else {
        (
            "policy_denied",
            format!("export policy {policy_label:?} denied this route"),
        )
    }
}

fn single_best_policy_context<'a>(
    best: &'a crate::route::Route,
    aspath_str: &'a str,
    peer: (Option<IpAddr>, Option<u32>, Option<&'a str>),
) -> RouteContext<'a> {
    let aspath_len = best.as_path().map_or(0, rustbgpd_wire::AsPath::len);
    let origin_asn = best.as_path().and_then(rustbgpd_wire::AsPath::origin_asn);
    let (peer_address, peer_asn, peer_group) = peer;
    RouteContext {
        prefix: Some(best.prefix),
        next_hop: Some(best.next_hop),
        extended_communities: best.extended_communities(),
        communities: best.communities(),
        large_communities: best.large_communities(),
        as_path_str: aspath_str,
        as_path: best.as_path(),
        as_path_len: aspath_len,
        origin_asn,
        validation_state: best.validation_state,
        aspa_state: best.aspa_state,
        peer_address,
        peer_asn,
        peer_group,
        route_type: Some(route_type(best.origin_type)),
        family: Some(unicast_route_family(&best.prefix)),
        evpn_route_type: None,
        local_pref: best.local_pref_attr(),
        med: best.med_attr(),
    }
}

fn per_client_export_trace(
    export_pol: Option<&PolicyChain>,
    frame: Option<&rustbgpd_policy::PinnedFrame>,
    candidate: &crate::route::Route,
    needs_as_path_string: bool,
    peer: (PeerId, Option<u32>, Option<&str>),
    expected: PolicyAction,
) -> Vec<rustbgpd_policy::StatementAttribution> {
    if export_pol.is_none() {
        return Vec::new();
    }
    let aspath_str = if needs_as_path_string {
        candidate
            .as_path()
            .map_or_else(String::new, rustbgpd_wire::AsPath::to_aspath_string)
    } else {
        String::new()
    };
    let ctx = single_best_policy_context(
        candidate,
        &aspath_str,
        (Some(peer.0.addr()), peer.1, peer.2),
    );
    super::export_policy_trace(export_pol, &ctx, frame, expected)
}

impl RibManager {
    /// Replay the same policy inputs into the private build's superseded-hit bank.
    pub(in crate::manager) fn count_displaced_first_group_winner(
        old: &crate::route::Route,
        chain: &PolicyChain,
        hits: &rustbgpd_policy::PolicyHitCounters,
        memo: &mut super::ExportMemo,
    ) -> bool {
        let as_path = chain
            .requires_as_path_string()
            .then(|| memo.aspath_str(old));
        let ctx =
            single_best_policy_context(old, as_path.as_deref().unwrap_or(""), (None, None, None));
        let (_, evaluation) = chain
            .compiled()
            .evaluate_with_attribution_counting(&ctx, hits);
        #[cfg(test)]
        crate::manager::slice_timing::record_work("group_inverse_evals", 1);
        evaluation.eval_error.is_none()
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "group per-client-best export keeps group, policy, and table diff state together"
    )]
    pub(in crate::manager) fn distribute_group_per_client_best_prefix(
        ribs: &HashMap<PeerId, AdjRibIn>,
        prefix_peers: &UnicastPrefixPeers,
        ranking: ValidationRanking,
        rib_out: Option<&AdjRibOut>,
        prior: &crate::adj_rib_out::PrefixLookup<'_>,
        peer_is_rr_client: &HashMap<PeerId, bool>,
        prefix: &Prefix,
        local_only: bool,
        group_is_ebgp: bool,
        interpret_rfc1997: Rfc1997Export,
        group_is_rr_client: bool,
        group_local_role: Option<rustbgpd_wire::BgpRole>,
        cluster_id: Option<Ipv4Addr>,
        sendable: Option<&Vec<(Afi, Safi)>>,
        llgr: Option<&Vec<(Afi, Safi)>>,
        export_pol: Option<&PolicyChain>,
        memo: &mut super::ExportMemo,
        evals: &mut GroupEvalAccumulator,
        out: &mut UnicastDistributionResult<(PolicyFilteredRouteKey, Option<PolicyLabel>)>,
        otc_blocked: &mut Vec<crate::route::Route>,
    ) -> PerClientBestPrefixStage {
        Self::distribute_group_per_client_best_prefix_with_checkpoint(
            ribs,
            prefix_peers,
            ranking,
            rib_out,
            prior,
            peer_is_rr_client,
            prefix,
            local_only,
            group_is_ebgp,
            interpret_rfc1997,
            group_is_rr_client,
            group_local_role,
            cluster_id,
            sendable,
            llgr,
            export_pol,
            memo,
            evals,
            out,
            otc_blocked,
            &mut || {},
        )
    }

    #[expect(
        clippy::too_many_arguments,
        clippy::fn_params_excessive_bools,
        reason = "single-best export keeps target, policy, and Adj-RIB-Out diff state together"
    )]
    pub(in crate::manager) fn distribute_single_best_prefix(
        loc_rib: &LocRib,
        rib_out: &AdjRibOut,
        peer_is_rr_client: &HashMap<PeerId, bool>,
        prefix: &Prefix,
        local_only: bool,
        target: &mut super::ExportTarget<'_>,
        target_is_ebgp: bool,
        interpret_rfc1997: Rfc1997Export,
        rs_control_asn: Option<u32>,
        target_is_rr_client: bool,
        cluster_id: Option<Ipv4Addr>,
        sendable: Option<&Vec<(Afi, Safi)>>,
        llgr: Option<&Vec<(Afi, Safi)>>,
        export_pol: Option<&PolicyChain>,
        orf_filter: Option<&crate::orf::OrfFilterSet>,
        conditional: Option<&crate::manager::conditional_advertisement::ConditionalGate>,
        memo: &mut super::ExportMemo,
        result: &mut UnicastDistributionResult,
        force: bool,
    ) {
        Self::distribute_single_best_prefix_with_prior(
            loc_rib,
            rib_out,
            None,
            peer_is_rr_client,
            prefix,
            local_only,
            target,
            target_is_ebgp,
            interpret_rfc1997,
            rs_control_asn,
            target_is_rr_client,
            cluster_id,
            sendable,
            llgr,
            export_pol,
            orf_filter,
            conditional,
            memo,
            result,
            force,
            &mut || {},
        );
    }
}

/// What the RIB does with a batch's stored verdicts for one table kind.
enum Revalidation<T> {
    /// The session used the RIB's own table, or neither side has one.
    Keep,
    /// Recompute with the RIB's table; `None` stores the no-table verdict.
    With(Option<Arc<T>>),
}

/// Keep a batch's verdicts only when the session validated against the very
/// table the RIB holds (or neither has one). Any other combination, including
/// a session table the RIB has not installed yet, yields the RIB's verdict.
fn revalidation<T>(
    ours: Option<&Arc<T>>,
    sessions: Option<&std::sync::Weak<T>>,
) -> Revalidation<T> {
    match (ours, sessions) {
        (None, None) => Revalidation::Keep,
        (Some(ours), Some(sessions)) if std::ptr::eq(Arc::as_ptr(ours), sessions.as_ptr()) => {
            Revalidation::Keep
        }
        (ours, _) => Revalidation::With(ours.map(Arc::clone)),
    }
}

/// Candidate paths for `prefix` visible to `target_peer` under RFC 9107
/// ORR: every eligible Adj-RIB-In entry that survives split horizon and the
/// iBGP / RFC 4456 reflection rules. Shared by the ORR distribution and
/// explain paths so both rank the exact same set. Collection goes through
/// the announcing-peers reverse index so only peers that actually hold the
/// prefix are probed.
///
/// `target_peer` is `None` ONLY for the per-client-best GROUP walk
/// (ADR-0126): a group has no single target, so the split-horizon
/// exclusion is lifted out and applied per member at emit time.
#[expect(
    clippy::too_many_arguments,
    reason = "candidate collection mirrors the per-target reflection filter inputs"
)]
fn orr_candidates<'a>(
    ribs: &'a HashMap<PeerId, AdjRibIn>,
    prefix_peers: &'a UnicastPrefixPeers,
    peer_is_rr_client: &'a HashMap<PeerId, bool>,
    prefix: &'a Prefix,
    local_only: bool,
    target_peer: Option<PeerId>,
    target_is_ebgp: bool,
    target_is_rr_client: bool,
    cluster_id: Option<Ipv4Addr>,
) -> impl Iterator<Item = &'a crate::route::Route> {
    RibManager::unicast_candidates(ribs, prefix_peers, prefix, local_only).filter(move |route| {
        // Split horizon: exclude routes from the target peer
        if Some(route.peer) == target_peer {
            return false;
        }
        // iBGP split-horizon / RFC 4456 reflection
        !should_suppress_ibgp_inner(
            route.peer,
            route.origin_type,
            target_is_ebgp,
            target_is_rr_client,
            cluster_id,
            peer_is_rr_client,
        )
    })
}

/// Candidate paths for `prefix` visible to `target_peer` in the live
/// multipath / per-client-best collector: [`orr_candidates`]'
/// split-horizon and RFC 4456 reflection filter plus
/// [`multipath_candidate_suppressed`]. Shared by
/// `distribute_multipath_prefix` and the per-client-best explain arm so
/// explain walks exactly the candidate set live staging walks.
#[expect(
    clippy::too_many_arguments,
    reason = "candidate collection mirrors the per-target reflection filter inputs"
)]
fn multipath_candidates<'a>(
    ribs: &'a HashMap<PeerId, AdjRibIn>,
    prefix_peers: &'a UnicastPrefixPeers,
    peer_is_rr_client: &'a HashMap<PeerId, bool>,
    prefix: &'a Prefix,
    local_only: bool,
    target_peer: Option<PeerId>,
    target_is_ebgp: bool,
    interpret_rfc1997: Rfc1997Export,
    rs_control: Option<(u32, u32)>,
    target_is_rr_client: bool,
    cluster_id: Option<Ipv4Addr>,
    family: (Afi, Safi),
    llgr: Option<&'a Vec<(Afi, Safi)>>,
    mut on_suppressed: impl FnMut(&'a crate::route::Route, CandidateStop),
) -> impl Iterator<Item = &'a crate::route::Route> {
    orr_candidates(
        ribs,
        prefix_peers,
        peer_is_rr_client,
        prefix,
        local_only,
        target_peer,
        target_is_ebgp,
        target_is_rr_client,
        cluster_id,
    )
    .filter(move |route| {
        if let Some(stop) = candidate_stop(
            route,
            target_is_ebgp,
            interpret_rfc1997,
            rs_control,
            family,
            llgr,
        ) {
            on_suppressed(route, stop);
            return false;
        }
        true
    })
}

#[derive(Clone, Copy)]
enum CandidateStop {
    NoAdvertise,
    NoExport,
    RsControl,
    Llgr,
}

impl CandidateStop {
    fn explanation(self) -> (&'static str, &'static str, &'static str) {
        match self {
            Self::NoAdvertise => ("no_advertise", "no_advertise_suppressed", "NO_ADVERTISE"),
            Self::NoExport => (
                "no_export",
                "no_export_suppressed",
                "NO_EXPORT or NO_EXPORT_SUBCONFED",
            ),
            Self::RsControl => (
                "rs_control",
                "rs_control_suppressed",
                "route-server control community for this target",
            ),
            Self::Llgr => (
                "llgr",
                "llgr_stale_suppressed",
                "LLGR-stale route toward a peer without LLGR",
            ),
        }
    }
}

/// Per-candidate source-route export gates of the multipath / per-client-best
/// walk: RFC 1997 `NO_ADVERTISE` and `NO_EXPORT`, the RFC 7947 §2.3.2
/// route-server control gate, and the RFC 9494 §4.3 LLGR gate. A suppressed
/// candidate holds no Add-Path rank (or the per-client-best slot). Live
/// staging and both explain paths call this one predicate.
pub(in crate::manager) fn multipath_candidate_suppressed(
    route: &crate::route::Route,
    target_is_ebgp: bool,
    interpret_rfc1997: Rfc1997Export,
    rs_control: Option<(u32, u32)>,
    family: (Afi, Safi),
    llgr: Option<&Vec<(Afi, Safi)>>,
) -> bool {
    candidate_stop(
        route,
        target_is_ebgp,
        interpret_rfc1997,
        rs_control,
        family,
        llgr,
    )
    .is_some()
}

fn candidate_stop(
    route: &crate::route::Route,
    target_is_ebgp: bool,
    interpret_rfc1997: Rfc1997Export,
    rs_control: Option<(u32, u32)>,
    family: (Afi, Safi),
    llgr: Option<&Vec<(Afi, Safi)>>,
) -> Option<CandidateStop> {
    // RFC 1997: NO_ADVERTISE is selection ineligibility, not a
    // post-policy attribute rewrite. A permit policy that removes
    // the community must not make the route exportable.
    if super::no_advertise_export_suppressed(&route.attributes, interpret_rfc1997) {
        return Some(CandidateStop::NoAdvertise);
    }
    // RFC 1997: NO_EXPORT/NO_EXPORT_SUBCONFED are likewise source-route
    // ineligibility, but only toward eBGP targets in honor mode — see
    // `no_export_export_suppressed` for the source-only asymmetry.
    if super::no_export_export_suppressed(route.communities(), target_is_ebgp, interpret_rfc1997) {
        return Some(CandidateStop::NoExport);
    }
    // RFC 7947 §2.3.2: a control community forbidding announcement
    // toward this target's ASN is candidate ineligibility — a
    // suppressed sibling must not hold an Add-Path rank (or the
    // per-client-best slot). `rs_control` is `(rs_asn, peer_asn)`
    // for sessions with `rs_control_communities`, `None` otherwise.
    if let Some((rs_asn, peer_asn)) = rs_control
        && super::rs_control::rs_control_export_suppressed(
            route.communities(),
            route.large_communities(),
            rs_asn,
            peer_asn,
        )
    {
        return Some(CandidateStop::RsControl);
    }
    // RFC 9494 §4.3: each staged candidate is gated individually —
    // a stale candidate must not occupy an Add-Path rank (or the
    // filtered-best slot) toward a non-LLGR eBGP peer.
    super::llgr_stale_export_suppressed(
        route.status.is_llgr_stale(),
        route.communities(),
        family,
        target_is_ebgp,
        llgr,
    )
    .then_some(CandidateStop::Llgr)
}

/// Checkpointed live counterpart to [`orr_candidates`]. Explain keeps the
/// iterator form above; distribution collects the same candidates while
/// polling every raw Adj-RIB-In visit, including rejected routes.
#[expect(
    clippy::too_many_arguments,
    reason = "candidate collection mirrors the per-target reflection filter inputs"
)]
fn orr_candidates_with_checkpoint<'a>(
    ribs: &'a HashMap<PeerId, AdjRibIn>,
    prefix_peers: &'a UnicastPrefixPeers,
    peer_is_rr_client: &'a HashMap<PeerId, bool>,
    prefix: &'a Prefix,
    local_only: bool,
    target_peer: Option<PeerId>,
    target_is_ebgp: bool,
    target_is_rr_client: bool,
    cluster_id: Option<Ipv4Addr>,
    checkpoint: &mut impl FnMut(),
) -> Vec<&'a crate::route::Route> {
    let mut candidates = Vec::new();
    for route in RibManager::unicast_candidates(ribs, prefix_peers, prefix, local_only) {
        #[cfg(test)]
        crate::manager::slice_timing::record_work("first_pcb_gathered", 1);
        checkpoint();
        if Some(route.peer) == target_peer
            || should_suppress_ibgp_inner(
                route.peer,
                route.origin_type,
                target_is_ebgp,
                target_is_rr_client,
                cluster_id,
                peer_is_rr_client,
            )
        {
            continue;
        }
        candidates.push(route);
        checkpoint();
    }
    candidates
}

/// Checkpointed live counterpart to [`multipath_candidates`].
#[expect(
    clippy::too_many_arguments,
    reason = "candidate collection mirrors the per-target reflection filter inputs"
)]
fn multipath_candidates_with_checkpoint<'a>(
    ribs: &'a HashMap<PeerId, AdjRibIn>,
    prefix_peers: &'a UnicastPrefixPeers,
    peer_is_rr_client: &'a HashMap<PeerId, bool>,
    prefix: &'a Prefix,
    local_only: bool,
    target_peer: Option<PeerId>,
    target_is_ebgp: bool,
    interpret_rfc1997: Rfc1997Export,
    rs_control: Option<(u32, u32)>,
    target_is_rr_client: bool,
    cluster_id: Option<Ipv4Addr>,
    family: (Afi, Safi),
    llgr: Option<&'a Vec<(Afi, Safi)>>,
    checkpoint: &mut impl FnMut(),
) -> Vec<&'a crate::route::Route> {
    let mut candidates = Vec::new();
    for route in orr_candidates_with_checkpoint(
        ribs,
        prefix_peers,
        peer_is_rr_client,
        prefix,
        local_only,
        target_peer,
        target_is_ebgp,
        target_is_rr_client,
        cluster_id,
        checkpoint,
    ) {
        checkpoint();
        if multipath_candidate_suppressed(
            route,
            target_is_ebgp,
            interpret_rfc1997,
            rs_control,
            family,
            llgr,
        ) {
            continue;
        }
        candidates.push(route);
        checkpoint();
    }
    candidates
}

impl RibManager {
    /// Explain the single-best export ladder for an RFC 9107 ORR peer,
    /// an Add-Path-send peer, or an RFC 7947 §2.3.2 per-client-best
    /// peer — the per-target selection shapes
    /// the [`super::ExportTarget::Explain`] dry run of
    /// `distribute_single_best_prefix` cannot serve (their best is not
    /// the Loc-RIB best / their staging is multipath). Candidate
    /// collection is shared with live distribution (`orr_candidates` /
    /// `multipath_candidates`), and every gate reuses the same helper
    /// the live bodies call (`no_advertise_export_suppressed`,
    /// `llgr_stale_export_suppressed`, `OrfFilterSet::permits`,
    /// `rr_suppression_reason`, `routes_equal`), in the live bodies'
    /// evaluation order (family → ORF → selection → LLGR /
    /// `NO_ADVERTISE` → policy → Adj-RIB-Out diff).
    ///
    /// `per_client_best` selects the RFC 7947 §2.3.2 arm: rank the live
    /// collector's candidate set with the Loc-RIB comparator and take
    /// the first permitted candidate that passes OTC egress, recording
    /// the reasons for falling back — the same walk
    /// `distribute_multipath_prefix(send_max = 1, stage_path_id_zero)`
    /// performs live. Ignored when Add-Path send is negotiated for the
    /// prefix's family (a negotiated capability outranks the fallback,
    /// exactly like the live mode ladder).
    #[expect(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        clippy::fn_params_excessive_bools,
        reason = "explain mirrors live single-best export inputs for policy parity"
    )]
    pub(in crate::manager) fn explain_single_best_prefix(
        loc_rib: &LocRib,
        ribs: &HashMap<PeerId, AdjRibIn>,
        prefix_peers: &UnicastPrefixPeers,
        peer_is_rr_client: &HashMap<PeerId, bool>,
        rib_out: Option<&AdjRibOut>,
        prefix: Prefix,
        local_only: bool,
        target_peer: PeerId,
        target_peer_asn: Option<u32>,
        target_peer_group: Option<&str>,
        target_is_ebgp: bool,
        interpret_rfc1997: Rfc1997Export,
        rs_control_asn: Option<u32>,
        target_is_rr_client: bool,
        target_local_role: Option<rustbgpd_wire::BgpRole>,
        cluster_id: Option<Ipv4Addr>,
        sendable: Option<&Vec<(Afi, Safi)>>,
        llgr: Option<&Vec<(Afi, Safi)>>,
        orf_filter: Option<&crate::orf::OrfFilterSet>,
        conditional: Option<&crate::manager::conditional_advertisement::ConditionalGate>,
        add_path_send_max: u32,
        export_pol: Option<&PolicyChain>,
        orr: Option<(&crate::orr::OrrTopology, &crate::orr::SpfResult, IpAddr)>,
        per_client_best: bool,
        source: Option<crate::update::RouteSourceIdentity>,
        snapshot: Option<&dyn crate::update::ExactExportSnapshot>,
        local_candidate_path_id: Option<u32>,
        local_candidate_stop: &mut Option<(crate::update::ExportGateStep, Vec<String>)>,
    ) -> ExplainAdvertisedRoute {
        use crate::best_path::{
            BestPathReason, orr_interior_cost_detail, ranked_cmp_orr, ranked_cmp_orr_with_reason,
            ranked_reason_detail,
        };
        use crate::update::ExportGateVerdict::{NotApplicable, Pass, Stop};

        let ranking = loc_rib.validation_ranking();

        let mut explain = ExplainAdvertisedRoute {
            peer_scope: crate::PeerScope::capture(),
            decision: ExplainDecision::NoBestRoute,
            peer: target_peer,
            prefix,
            next_hop: None,
            path_id: 0,
            add_path_send_max,
            route_peer: None,
            route_path_id: None,
            route_peer_interface: None,
            route_type: None,
            reasons: Vec::new(),
            modifications: rustbgpd_policy::RouteModifications::default(),
            orr_vantage: None,
            orr_candidates: Vec::new(),
            deny_validation: Vec::new(),
            statements: Vec::new(),
            gates: Vec::new(),
            prefix_admission: None,
            update_group_id: None,
            already_advertised: false,
            rd: None,
            source,
        };
        let gate = |gates: &mut Vec<crate::update::ExportGateStep>,
                    g: &'static str,
                    code: &'static str,
                    verdict: crate::update::ExportGateVerdict,
                    detail: String| {
            gates.push(crate::update::ExportGateStep {
                gate: g,
                code,
                verdict,
                detail,
            });
        };

        // Sendable family — first in the live ORR/multipath bodies.
        let family = prefix_family(&prefix);
        if !sendable.is_some_and(|f| f.contains(&family)) {
            explain.decision = ExplainDecision::UnsupportedFamily;
            let message = format!("peer cannot receive {} routes", super::family_label(family));
            gate(
                &mut explain.gates,
                "family",
                "family_not_sendable",
                Stop,
                message.clone(),
            );
            explain.reasons.push(ExplainReason {
                code: "family_not_sendable",
                message,
            });
            return explain;
        }
        gate(
            &mut explain.gates,
            "family",
            "family",
            Pass,
            format!("peer negotiated {}", super::family_label(family)),
        );

        // Outbound Route Filter (RFC 5291) — before selection/policy,
        // exactly like the live bodies. Silent withdraw, not a policy
        // denial.
        if let Some(filter) = orf_filter {
            if !filter.permits(&prefix) {
                explain.decision = ExplainDecision::Deny;
                let message = "peer-pushed Outbound Route Filter (RFC 5291) does not permit \
                               this prefix"
                    .to_string();
                gate(
                    &mut explain.gates,
                    "orf",
                    "orf_filtered",
                    Stop,
                    message.clone(),
                );
                explain.reasons.push(ExplainReason {
                    code: "orf_filtered",
                    message,
                });
                return explain;
            }
            gate(
                &mut explain.gates,
                "orf",
                "orf",
                Pass,
                "peer-pushed Outbound Route Filter (RFC 5291) permits this prefix".to_string(),
            );
        } else {
            gate(
                &mut explain.gates,
                "orf",
                "orf",
                NotApplicable,
                "peer installed no Outbound Route Filter".to_string(),
            );
        }

        // Select the route to explain. An ORR-bound peer's best is NOT
        // the Loc-RIB best: rank the per-target candidate set with the
        // vantage's interior costs, exactly like
        // `distribute_orr_best_prefix` (same collection via
        // `orr_candidates`, same comparator). A plain peer explains the
        // Loc-RIB best, unchanged.
        // A deferred non-RTBH local source still explains the row it froze
        // in this peer's Adj-RIB-Out before the hold, at that row's path ID.
        let mut frozen_path_id = None;
        // One dataset pin answers the whole query: choosing a per-client
        // candidate and explaining it cannot see different dataset versions.
        let conditional_frame = conditional.and_then(ConditionalGate::export_frame);
        let owned_export_frame = super::pin_export_chain_frame(export_pol, conditional_frame);
        let export_frame = conditional_frame.or(owned_export_frame.as_ref());
        let best = if let Some(source) = source {
            let held = local_only
                && !ribs.get(&source.peer).is_some_and(|rib| {
                    rib.get(&prefix, source.path_id)
                        .is_some_and(unicast_deferral_exempt)
                });
            if held && source.peer == PeerId::LOCAL {
                frozen_path_id = rib_out
                    .and_then(|out| out.frozen_local_outbound_path_id(&prefix, source.path_id));
            }
            if held && frozen_path_id.is_none() {
                let message = "source awaits graceful-restart selection deferral".to_string();
                gate(
                    &mut explain.gates,
                    "best_route",
                    "no_best_route",
                    Stop,
                    message.clone(),
                );
                explain.reasons.push(ExplainReason {
                    code: "no_best_route",
                    message,
                });
                return explain;
            }
            if let Some((_, _, vantage)) = orr {
                explain.orr_vantage = Some(vantage);
            }
            let selected = ribs
                .get(&source.peer)
                .and_then(|rib| {
                    rib.iter_prefix(&prefix)
                        .find(|route| route.path_id == source.path_id)
                })
                .expect("source identity was validated before export explain");
            if !crate::srv6::unicast_eligible(selected) {
                explain.decision = ExplainDecision::Deny;
                gate(
                    &mut explain.gates,
                    "srv6_service",
                    "srv6_sid_invalid",
                    Stop,
                    crate::srv6::INVALID_DETAIL.to_string(),
                );
                explain.reasons.push(ExplainReason {
                    code: "srv6_sid_invalid",
                    message: crate::srv6::INVALID_DETAIL.to_string(),
                });
                return explain;
            }
            if frozen_path_id.is_some() {
                gate(
                    &mut explain.gates,
                    "best_route",
                    "selection_deferred_frozen",
                    Pass,
                    "graceful-restart selection deferral keeps this source's pre-hold \
                     advertisement frozen in the Adj-RIB-Out"
                        .to_string(),
                );
            } else {
                gate(
                    &mut explain.gates,
                    "best_route",
                    "source_selected",
                    Pass,
                    format!(
                        "selected Adj-RIB-In path from {} with inbound path ID {}",
                        source.peer, source.path_id
                    ),
                );
            }
            selected
        } else if let Some((topology, spf, vantage)) = orr {
            explain.orr_vantage = Some(vantage);
            let input_diagnostics = topology.input_diagnostics();
            if input_diagnostics.noteworthy() {
                explain.reasons.push(ExplainReason {
                    code: "orr_topology_input_diagnostics",
                    message: format!(
                        "aggregate non-decisive ORR input diagnostics; winner and decisive cost are unchanged; default-topology SPF uses {}",
                        input_diagnostics.summary()
                    ),
                });
            }
            let mut ranked: Vec<&crate::route::Route> = orr_candidates(
                ribs,
                prefix_peers,
                peer_is_rr_client,
                &prefix,
                local_only,
                Some(target_peer),
                target_is_ebgp,
                target_is_rr_client,
                cluster_id,
            )
            .collect();
            ranked.sort_by(|a, b| {
                ranked_cmp_orr(
                    a,
                    b,
                    spf.cost_to(topology, a.next_hop),
                    spf.cost_to(topology, b.next_hop),
                    ranking,
                )
            });
            explain.orr_candidates = ranked
                .iter()
                .enumerate()
                .map(|(i, route)| crate::update::OrrExplainCandidate {
                    peer: route.peer,
                    peer_interface: route.peer_interface(),
                    path_id: route.path_id,
                    next_hop: route.next_hop,
                    cost: spf.cost_to(topology, route.next_hop),
                    selected: i == 0,
                })
                .collect();
            let Some(&winner) = ranked.first() else {
                gate(
                    &mut explain.gates,
                    "best_route",
                    "no_orr_candidate",
                    Stop,
                    "no candidate for this prefix survives SRv6 eligibility / split-horizon / reflection \
                     filtering for this ORR peer"
                        .to_string(),
                );
                explain.reasons.push(ExplainReason {
                    code: "no_orr_candidate",
                    message:
                        "no candidate for this prefix survives SRv6 eligibility / split-horizon / \
                              reflection filtering for this ORR peer"
                            .to_string(),
                });
                return explain;
            };
            gate(
                &mut explain.gates,
                "best_route",
                "orr_vantage_best",
                Pass,
                format!(
                    "per-vantage best from {} ({} candidate(s) ranked from vantage {vantage})",
                    winner.peer,
                    ranked.len()
                ),
            );
            // The decision the winner had to survive vs the runner-up —
            // the per-vantage counterpart of ExplainBestPath's
            // best_reason. Rendered with the compared vantage costs when
            // the interior-cost step decided.
            if let Some(&runner_up) = ranked.get(1) {
                let (cost_w, cost_r) = (
                    spf.cost_to(topology, winner.next_hop),
                    spf.cost_to(topology, runner_up.next_hop),
                );
                let decision @ (_, reason) =
                    ranked_cmp_orr_with_reason(winner, runner_up, cost_w, cost_r, ranking);
                let detail = if reason == BestPathReason::OrrInteriorCost {
                    orr_interior_cost_detail(cost_w, cost_r)
                } else {
                    ranked_reason_detail(decision, winner, runner_up)
                };
                explain.reasons.push(ExplainReason {
                    code: reason.code(),
                    message: format!("selected over runner-up: {detail}"),
                });
            }
            winner
        } else if per_client_best && add_path_send_max == 0 {
            // RFC 7947 §2.3.2 per-client best-path: rank the exact
            // candidate set the live filtered-best collector walks
            // (`multipath_candidates` — split horizon, RFC 4456
            // reflection, per-candidate LLGR) with the Loc-RIB
            // comparator, then select the first candidate that passes export policy
            // and OTC egress — the same walk
            // `distribute_multipath_prefix(send_max = 1)` performs
            // live, with one recorded verdict per denied candidate.
            // The aggregate ladder can contain stops for different siblings.
            // Remember the step that applied to the injected path during this
            // walk: its code and detail belong to that path, not to a sibling.
            let mut record_stop = |route: &crate::route::Route,
                                   gate: &'static str,
                                   code: &'static str,
                                   detail: String,
                                   deny_validation: Vec<String>| {
                if route.peer == LOCAL_PEER && local_candidate_path_id == Some(route.path_id) {
                    *local_candidate_stop = Some((
                        crate::update::ExportGateStep {
                            gate,
                            code,
                            verdict: crate::update::ExportGateVerdict::Stop,
                            detail,
                        },
                        deny_validation,
                    ));
                }
            };
            let mut suppressed = 0_usize;
            let mut best_stop: Option<(&crate::route::Route, &'static str, usize)> = None;
            let mut ranked: Vec<&crate::route::Route> = multipath_candidates(
                ribs,
                prefix_peers,
                peer_is_rr_client,
                &prefix,
                local_only,
                Some(target_peer),
                target_is_ebgp,
                interpret_rfc1997,
                rs_control_asn.zip(target_peer_asn),
                target_is_rr_client,
                cluster_id,
                family,
                llgr,
                |route, stop| {
                    let (rung, code, mut why) = stop.explanation();
                    if matches!(stop, CandidateStop::NoAdvertise) {
                        why = super::no_advertise_stop_detail(interpret_rfc1997, why);
                    }
                    let message = format!(
                        "candidate from {} (path ID {}, next hop {}) suppressed before ranking: {why}",
                        route.peer, route.path_id, route.next_hop
                    );
                    record_stop(route, rung, code, message.clone(), Vec::new());
                    suppressed += 1;
                    if best_stop.is_none_or(|(prior, _, _)| crate::best_path::ranked_cmp(route, prior, ranking).is_lt()) {
                        best_stop = Some((route, rung, explain.reasons.len()));
                    }
                    explain.reasons.push(ExplainReason { code, message });
                },
            )
            .collect();
            ranked.sort_by(|a, b| crate::best_path::ranked_cmp(a, b, ranking));
            if ranked.is_empty() {
                if let Some((_, rung, index)) = best_stop {
                    let reason = &explain.reasons[index];
                    explain.decision = ExplainDecision::Deny;
                    gate(
                        &mut explain.gates,
                        rung,
                        reason.code,
                        Stop,
                        reason.message.clone(),
                    );
                    return explain;
                }
                let message =
                    "no candidate for this prefix survives SRv6 eligibility / split-horizon / \
                               reflection filtering for this per-client best-path peer"
                        .to_string();
                gate(
                    &mut explain.gates,
                    "best_route",
                    "no_per_client_candidate",
                    Stop,
                    message.clone(),
                );
                explain.reasons.push(ExplainReason {
                    code: "no_per_client_candidate",
                    message,
                });
                return explain;
            }
            let needs_as_path_string = export_pol.is_some_and(PolicyChain::requires_as_path_string)
                || ConditionalGate::requires_as_path_string(conditional);
            let peer_context = (target_peer, target_peer_asn, target_peer_group);
            let total = ranked.len();
            let mut winner = None;
            let mut policy_memo = super::ExportMemo::default();
            let mut first_no_advertise_suppression = None;
            let mut first_otc_blocked = None;
            let mut first_denied_candidate: Option<&crate::route::Route> = None;
            let mut conditional_suppressions = 0_usize;
            let mut first_conditional_step = None;
            for (index, &candidate) in ranked.iter().enumerate() {
                // Per-candidate export-policy verdict — the same
                // context the live per-candidate walk builds, evaluated
                // without counters (explain is a one-shot query; see
                // the tail's non-counting rationale).
                let aspath_str = if needs_as_path_string {
                    candidate
                        .as_path()
                        .map_or_else(String::new, rustbgpd_wire::AsPath::to_aspath_string)
                } else {
                    String::new()
                };
                let ctx = single_best_policy_context(
                    candidate,
                    &aspath_str,
                    (Some(target_peer.addr()), target_peer_asn, target_peer_group),
                );
                // ADR-0137: the live walk gates each candidate before the
                // export chain; a suppressed candidate falls through to the
                // next one, recorded with the conditional code.
                let conditional_verdict = ConditionalGate::evaluate(conditional, &ctx);
                if conditional_verdict.suppresses() {
                    let step = conditional_verdict.step();
                    record_stop(
                        candidate,
                        step.gate,
                        step.code,
                        step.detail.clone(),
                        Vec::new(),
                    );
                    explain.reasons.push(ExplainReason {
                        code: step.code,
                        message: format!(
                            "candidate {rank} of {total} (from {peer}, next hop {next_hop}) {detail}",
                            rank = index + 1,
                            peer = candidate.peer,
                            next_hop = candidate.next_hop,
                            detail = step.detail,
                        ),
                    });
                    conditional_suppressions += 1;
                    first_conditional_step.get_or_insert(step);
                    continue;
                }
                let otc_blocked = match export_pol {
                    Some(chain) => {
                        let super::ExportPolicyWalk {
                            result,
                            evaluation,
                            label,
                            deny_validation,
                            ..
                        } = super::evaluate_export_policy(Some(chain), &ctx, export_frame);
                        if result.action == PolicyAction::Permit {
                            let (modified, _) = policy_memo.apply(candidate, &result.modifications);
                            if super::no_advertise_export_suppressed(
                                &modified.attributes,
                                interpret_rfc1997,
                            ) {
                                record_stop(
                                    candidate,
                                    "no_advertise",
                                    "no_advertise_policy_suppressed",
                                    "export policy produced a route carrying NO_ADVERTISE; RFC 1997 \
                                     forbids advertisement to any BGP peer"
                                        .to_string(),
                                    Vec::new(),
                                );
                                if first_no_advertise_suppression.is_none() {
                                    first_no_advertise_suppression = Some((
                                        candidate,
                                        result.modifications.clone(),
                                        label.clone(),
                                    ));
                                }
                                explain.reasons.push(ExplainReason {
                                    code: "per_client_candidate_no_advertise",
                                    message: format!(
                                        "candidate {rank} of {total} (from {peer}, next hop \
                                         {next_hop}) suppressed after export policy {label:?} \
                                         added NO_ADVERTISE",
                                        rank = index + 1,
                                        peer = candidate.peer,
                                        next_hop = candidate.next_hop,
                                    ),
                                });
                                continue;
                            }
                            super::otc_egress_blocked(&modified, target_local_role)
                        } else {
                            let (code, detail) = export_deny_attribution(
                                evaluation.matched_policy.as_deref(),
                                &label,
                            );
                            let deny_validation = if code == "policy_denied" {
                                deny_validation
                            } else {
                                Vec::new()
                            };
                            record_stop(candidate, "export_policy", code, detail, deny_validation);
                            if first_denied_candidate.is_none() {
                                first_denied_candidate = Some(candidate);
                            }
                            explain.reasons.push(ExplainReason {
                                code: "per_client_candidate_denied",
                                message: format!(
                                    "candidate {rank} of {total} (from {peer}, next hop \
                                     {next_hop}) denied by export policy {label:?}",
                                    rank = index + 1,
                                    peer = candidate.peer,
                                    next_hop = candidate.next_hop,
                                ),
                            });
                            continue;
                        }
                    }
                    None => super::otc_egress_blocked(candidate, target_local_role),
                };
                if otc_blocked {
                    record_stop(
                        candidate,
                        "otc",
                        "otc_egress_blocked",
                        "route already carries Only-To-Customer and RFC 9234 forbids propagation \
                         toward this Provider, Peer, or Route Server"
                            .to_string(),
                        Vec::new(),
                    );
                    first_otc_blocked.get_or_insert((index, candidate));
                    continue;
                }
                winner = Some((index, candidate));
                break;
            }
            // With no eligible alternate, trace the first otherwise-permitted
            // route through the ordinary OTC stop, including its policy changes.
            let all_permits_blocked = winner.is_none() && first_otc_blocked.is_some();
            if winner.is_some()
                && let Some((index, candidate)) = first_otc_blocked
            {
                explain.reasons.push(ExplainReason {
                    code: "otc_egress_blocked",
                    message: format!(
                        "candidate {} of {total} (from {}) carries Only-To-Customer toward a Provider, Peer, or Route Server",
                        index + 1, candidate.peer,
                    ),
                });
            }
            let winner = winner.or(first_otc_blocked);
            // ADR-0137: with no winner, a suppressed candidate keeps its
            // conditional rung even when other candidates fell to export
            // policy or NO_ADVERTISE; the terminal outcome below names both.
            if winner.is_none()
                && let Some(step) = first_conditional_step
            {
                explain.decision = ExplainDecision::Deny;
                explain.reasons.push(ExplainReason {
                    code: step.code,
                    message: step.detail.clone(),
                });
                explain.gates.push(step);
                if conditional_suppressions == total {
                    return explain;
                }
            }
            if winner.is_none()
                && let Some((candidate, modifications, label)) = first_no_advertise_suppression
            {
                explain.decision = ExplainDecision::Deny;
                explain.modifications = modifications;
                explain.statements = per_client_export_trace(
                    export_pol,
                    export_frame,
                    candidate,
                    needs_as_path_string,
                    peer_context,
                    PolicyAction::Permit,
                );
                gate(
                    &mut explain.gates,
                    "export_policy",
                    "policy_permitted",
                    Pass,
                    format!("export policy {label:?} permitted a ranked candidate"),
                );
                let message = "no candidate is exportable; at least one export-policy Permit \
                               result carried NO_ADVERTISE, which RFC 1997 forbids advertising \
                               to any BGP peer"
                    .to_string();
                gate(
                    &mut explain.gates,
                    "no_advertise",
                    "no_advertise_policy_suppressed",
                    Stop,
                    message.clone(),
                );
                explain.reasons.push(ExplainReason {
                    code: "no_advertise_policy_suppressed",
                    message,
                });
                return explain;
            }
            let Some((rank, winner)) = winner else {
                explain.decision = ExplainDecision::Deny;
                if let Some(candidate) = first_denied_candidate {
                    explain.statements = per_client_export_trace(
                        export_pol,
                        export_frame,
                        candidate,
                        needs_as_path_string,
                        peer_context,
                        PolicyAction::Deny,
                    );
                }
                let code = if suppressed == 0 {
                    "per_client_all_denied"
                } else {
                    "per_client_none_exportable"
                };
                let message = if suppressed > 0 {
                    format!(
                        "no candidate is exportable: {suppressed} suppressed before ranking; of {total} ranked, \
                         {conditional_suppressions} suppressed by conditional advertisement, {denied} denied by export policy",
                        denied = total - conditional_suppressions,
                    )
                } else if conditional_suppressions == 0 {
                    format!(
                        "all {total} candidate(s) denied by export policy — per-client \
                         best-path (RFC 7947 §2.3.2) advertises nothing"
                    )
                } else {
                    format!(
                        "no candidate of {total} is exportable: {conditional_suppressions} \
                         suppressed by conditional advertisement, {denied} denied by export \
                         policy — per-client best-path (RFC 7947 §2.3.2) advertises nothing",
                        denied = total - conditional_suppressions,
                    )
                };
                gate(
                    &mut explain.gates,
                    "best_route",
                    code,
                    Stop,
                    message.clone(),
                );
                explain.reasons.push(ExplainReason { code, message });
                return explain;
            };
            let selection = if all_permits_blocked {
                "was permitted by export policy but all permitted candidates fail OTC egress"
            } else {
                "is the first candidate permitted by export policy and OTC egress"
            };
            gate(
                &mut explain.gates,
                "best_route",
                "per_client_best",
                Pass,
                format!(
                    "per-client best-path (RFC 7947 §2.3.2): candidate {} of {total} \
                     from {} {selection}",
                    rank + 1,
                    winner.peer
                ),
            );
            winner
        } else {
            let Some(best) = loc_rib
                .get(&prefix)
                .filter(|best| !local_only || unicast_deferral_exempt(best))
            else {
                gate(
                    &mut explain.gates,
                    "best_route",
                    "no_best_route",
                    Stop,
                    "no best route exists for this prefix".to_string(),
                );
                explain.reasons.push(ExplainReason {
                    code: "no_best_route",
                    message: "no best route exists for this prefix".to_string(),
                });
                return explain;
            };
            gate(
                &mut explain.gates,
                "best_route",
                route_type_label(route_type(best.origin_type)),
                Pass,
                format!(
                    "{} (Loc-RIB best from {})",
                    source_message(route_type(best.origin_type), best.is_configured()),
                    best.peer
                ),
            );
            best
        };

        explain.route_peer = Some(best.peer);
        explain.route_path_id = Some(best.path_id);
        explain.route_peer_interface = best.peer_interface();
        explain.route_type = Some(route_type(best.origin_type));

        // The two suppression checks below are no-ops for an ORR winner
        // (its candidate set is pre-filtered by `orr_candidates`); they
        // decide only for the Loc-RIB best of a plain peer.
        if best.peer == target_peer {
            explain.decision = ExplainDecision::Deny;
            let message = "route is suppressed by split horizon because it originated from \
                           the target peer"
                .to_string();
            gate(
                &mut explain.gates,
                "split_horizon",
                "ibgp_split_horizon",
                Stop,
                message.clone(),
            );
            explain.reasons.push(ExplainReason {
                code: "ibgp_split_horizon",
                message,
            });
            return explain;
        }
        gate(
            &mut explain.gates,
            "split_horizon",
            "split_horizon",
            Pass,
            "route did not originate from the target peer".to_string(),
        );

        if should_suppress_ibgp_inner(
            best.peer,
            best.origin_type,
            target_is_ebgp,
            target_is_rr_client,
            cluster_id,
            peer_is_rr_client,
        ) {
            explain.decision = ExplainDecision::Deny;
            let (code, message) = super::rr_suppression_reason(
                best.peer,
                best.origin_type,
                target_is_ebgp,
                target_is_rr_client,
                cluster_id,
                peer_is_rr_client,
            );
            gate(
                &mut explain.gates,
                "rr_reflection",
                code,
                Stop,
                message.to_string(),
            );
            explain.reasons.push(ExplainReason {
                code,
                message: message.to_string(),
            });
            return explain;
        }
        gate(
            &mut explain.gates,
            "rr_reflection",
            "rr_reflection",
            Pass,
            "iBGP split-horizon / RFC 4456 reflection rules permit this route".to_string(),
        );

        // RFC 9494 §4.3 — same helper the live bodies gate with.
        if super::llgr_stale_export_suppressed(
            best.status.is_llgr_stale(),
            best.communities(),
            family,
            target_is_ebgp,
            llgr,
        ) {
            explain.decision = ExplainDecision::Deny;
            let message = "LLGR-stale route suppressed toward an eBGP peer that did not \
                           advertise the Long-Lived Graceful Restart capability for this \
                           family (RFC 9494 §4.4)"
                .to_string();
            gate(
                &mut explain.gates,
                "llgr",
                "llgr_stale_suppressed",
                Stop,
                message.clone(),
            );
            explain.reasons.push(ExplainReason {
                code: "llgr_stale_suppressed",
                message,
            });
            return explain;
        }
        gate(
            &mut explain.gates,
            "llgr",
            "llgr",
            Pass,
            super::llgr_stale_pass_detail(
                best.status.is_llgr_stale(),
                best.communities(),
                family,
                target_is_ebgp,
                llgr,
            ),
        );

        // RFC 1997 — a route carrying NO_ADVERTISE is ineligible before
        // export policy, so a permit policy cannot remove the community
        // and bypass the well-known-community restriction.
        if super::no_advertise_export_suppressed(&best.attributes, interpret_rfc1997) {
            explain.decision = ExplainDecision::Deny;
            let message = super::no_advertise_stop_detail(
                interpret_rfc1997,
                "route carries NO_ADVERTISE and RFC 1997 forbids advertisement to any BGP peer",
            )
            .to_string();
            gate(
                &mut explain.gates,
                "no_advertise",
                "no_advertise_suppressed",
                Stop,
                message.clone(),
            );
            explain.reasons.push(ExplainReason {
                code: "no_advertise_suppressed",
                message,
            });
            return explain;
        }

        // RFC 1997 — NO_EXPORT/NO_EXPORT_SUBCONFED source-route
        // suppression toward an eBGP target in honor mode. Same
        // pre-policy placement as NO_ADVERTISE; the deliberate
        // difference is that no post-policy form exists (policy-added
        // NO_EXPORT is delivered).
        if super::no_export_export_suppressed(best.communities(), target_is_ebgp, interpret_rfc1997)
        {
            explain.decision = ExplainDecision::Deny;
            let message = "route carries NO_EXPORT (or NO_EXPORT_SUBCONFED) and RFC 1997 \
                           forbids advertisement to an eBGP peer"
                .to_string();
            gate(
                &mut explain.gates,
                "no_export",
                "no_export_suppressed",
                Stop,
                message.clone(),
            );
            explain.reasons.push(ExplainReason {
                code: "no_export_suppressed",
                message,
            });
            return explain;
        }
        if let Some((rs_asn, peer_asn)) = rs_control_asn.zip(target_peer_asn)
            && super::rs_control::rs_control_export_suppressed(
                best.communities(),
                best.large_communities(),
                rs_asn,
                peer_asn,
            )
        {
            explain.decision = ExplainDecision::Deny;
            let message = "route carries an RFC 7947 route-server control community that forbids announcing it toward this peer's ASN".to_string();
            gate(
                &mut explain.gates,
                "rs_control",
                "rs_control_suppressed",
                Stop,
                message.clone(),
            );
            explain.reasons.push(ExplainReason {
                code: "rs_control_suppressed",
                message,
            });
            return explain;
        }
        let aspath_str = if export_pol.is_some_and(PolicyChain::requires_as_path_string)
            || ConditionalGate::requires_as_path_string(conditional)
        {
            best.as_path()
                .map_or_else(String::new, rustbgpd_wire::AsPath::to_aspath_string)
        } else {
            String::new()
        };
        let aspath_len = best.as_path().map_or(0, rustbgpd_wire::AsPath::len);
        let origin_asn = best.as_path().and_then(rustbgpd_wire::AsPath::origin_asn);
        let ctx = RouteContext {
            prefix: Some(prefix),
            next_hop: Some(best.next_hop),
            extended_communities: best.extended_communities(),
            communities: best.communities(),
            large_communities: best.large_communities(),
            as_path_str: &aspath_str,
            as_path: best.as_path(),
            as_path_len: aspath_len,
            origin_asn,
            validation_state: best.validation_state,
            aspa_state: best.aspa_state,
            peer_address: Some(target_peer.addr()),
            peer_asn: target_peer_asn,
            peer_group: target_peer_group,
            route_type: explain.route_type,
            family: Some(unicast_route_family(&prefix)),
            evpn_route_type: None,
            local_pref: best.local_pref_attr(),
            med: best.med_attr(),
        };
        // ADR-0137: conditional advertisement, last before the export chain.
        let conditional_verdict = ConditionalGate::evaluate(conditional, &ctx);
        let conditional_step = conditional_verdict.step();
        if conditional_verdict.suppresses() {
            explain.decision = ExplainDecision::Deny;
            explain.reasons.push(ExplainReason {
                code: conditional_step.code,
                message: conditional_step.detail.clone(),
            });
            explain.gates.push(conditional_step);
            return explain;
        }
        explain.gates.push(conditional_step);
        // Explain is a one-shot operator query path: enrich the deny /
        // permit reason with stable decision attribution but do
        // NOT increment bgp_policy_routes_total or the ADR-0096
        // per-term hit counters here — the actual distribution path
        // counts each route once, and double-counting explain calls
        // would skew both metrics (hence the IR-level non-counting
        // evaluation instead of `PolicyChain::evaluate_with_attribution`).
        let super::ExportPolicyExplain {
            result,
            evaluation,
            label: policy_label,
            deny_validation,
            statements,
        } = super::explain_export_evaluation(export_pol, &ctx, export_frame);
        explain.statements = statements;
        if result.action != PolicyAction::Permit {
            explain.decision = ExplainDecision::Deny;
            let (code, message) =
                export_deny_attribution(evaluation.matched_policy.as_deref(), &policy_label);
            if code == "policy_denied" {
                explain.deny_validation = deny_validation;
            }
            gate(
                &mut explain.gates,
                "export_policy",
                code,
                Stop,
                message.clone(),
            );
            explain.reasons.push(ExplainReason { code, message });
            return explain;
        }
        if export_pol.is_some() {
            gate(
                &mut explain.gates,
                "export_policy",
                "policy_permitted",
                Pass,
                format!("export policy {policy_label:?} permitted this route"),
            );
        } else {
            gate(
                &mut explain.gates,
                "export_policy",
                "export_policy",
                NotApplicable,
                "no export policy configured (default permit)".to_string(),
            );
        }

        explain.modifications = super::effective_explain_modifications(
            result.modifications.clone(),
            &mut explain.gates,
            best.status.is_llgr_stale(),
            best.communities(),
            family,
            target_is_ebgp,
            llgr,
        );
        let mut post_policy_memo = super::ExportMemo::default();
        let (mut post_policy_candidate, post_policy_action) =
            post_policy_memo.apply(best, &result.modifications);
        if super::no_advertise_export_suppressed(
            &post_policy_candidate.attributes,
            interpret_rfc1997,
        ) {
            explain.decision = ExplainDecision::Deny;
            let message = "export policy produced a route carrying NO_ADVERTISE; RFC 1997 \
                           forbids advertisement to any BGP peer"
                .to_string();
            gate(
                &mut explain.gates,
                "no_advertise",
                "no_advertise_policy_suppressed",
                Stop,
                message.clone(),
            );
            explain.reasons.push(ExplainReason {
                code: "no_advertise_policy_suppressed",
                message,
            });
            return explain;
        }

        // RFC 7911 requires a re-advertiser to assign its own Path
        // Identifier. For a source-scoped query, derive that outbound ID
        // from the same best-first, policy-compacted walk as live Add-Path
        // distribution. Eligibility/policy failures above retain rank 0;
        // OTC and exact-wire rejection occur after assignment and therefore
        // retain the attempted outbound rank.
        if let Some(source) = source {
            // A frozen row keeps the outbound path ID it was admitted with.
            let mut ranked: Vec<&crate::route::Route> = if frozen_path_id.is_some() {
                Vec::new()
            } else {
                multipath_candidates(
                    ribs,
                    prefix_peers,
                    peer_is_rr_client,
                    &prefix,
                    local_only,
                    Some(target_peer),
                    target_is_ebgp,
                    interpret_rfc1997,
                    rs_control_asn.zip(target_peer_asn),
                    target_is_rr_client,
                    cluster_id,
                    family,
                    llgr,
                    |_, _| {},
                )
                .collect()
            };
            match orr {
                Some((topology, spf, _)) => ranked.sort_by(|a, b| {
                    ranked_cmp_orr(
                        a,
                        b,
                        spf.cost_to(topology, a.next_hop),
                        spf.cost_to(topology, b.next_hop),
                        ranking,
                    )
                }),
                None => ranked.sort_by(|a, b| crate::best_path::ranked_cmp(a, b, ranking)),
            }

            let needs_as_path_string = export_pol.is_some_and(PolicyChain::requires_as_path_string)
                || ConditionalGate::requires_as_path_string(conditional);
            // Live staging plans stable Add-Path keys, on an empty wire
            // before the peer's first commit; mirror it.
            let empty = AdjRibOut::new(target_peer);
            let mut add_path_keys =
                (add_path_send_max > 0 && frozen_path_id.is_none()).then(|| {
                    AddPathKeys::new(
                        rib_out.unwrap_or(&empty),
                        &prefix,
                        local_only,
                        ribs,
                        &mut || {},
                    )
                });
            let mut rank = 1_u32;
            let mut rank_memo = super::ExportMemo::default();
            let mut selected_rank = None;
            let mut permitted = Vec::new();
            let mut source_permitted = false;
            for candidate in ranked {
                let candidate_aspath = if needs_as_path_string {
                    candidate
                        .as_path()
                        .map_or_else(String::new, rustbgpd_wire::AsPath::to_aspath_string)
                } else {
                    String::new()
                };
                let candidate_ctx = RouteContext {
                    prefix: Some(prefix),
                    next_hop: Some(candidate.next_hop),
                    extended_communities: candidate.extended_communities(),
                    communities: candidate.communities(),
                    large_communities: candidate.large_communities(),
                    as_path_str: &candidate_aspath,
                    as_path: candidate.as_path(),
                    as_path_len: candidate.as_path().map_or(0, rustbgpd_wire::AsPath::len),
                    origin_asn: candidate
                        .as_path()
                        .and_then(rustbgpd_wire::AsPath::origin_asn),
                    validation_state: candidate.validation_state,
                    aspa_state: candidate.aspa_state,
                    peer_address: Some(target_peer.addr()),
                    peer_asn: target_peer_asn,
                    peer_group: target_peer_group,
                    route_type: Some(route_type(candidate.origin_type)),
                    family: Some(unicast_route_family(&prefix)),
                    evpn_route_type: None,
                    local_pref: candidate.local_pref_attr(),
                    med: candidate.med_attr(),
                };
                if ConditionalGate::evaluate(conditional, &candidate_ctx).suppresses() {
                    continue;
                }
                let candidate_result = match export_pol {
                    Some(chain) => match export_frame {
                        Some(frame) => {
                            frame
                                .evaluate_with_attribution(chain.compiled(), &candidate_ctx, None)
                                .0
                        }
                        None => chain.compiled().evaluate_with_attribution(&candidate_ctx).0,
                    },
                    None => rustbgpd_policy::PolicyResult::permit(),
                };
                if candidate_result.action != PolicyAction::Permit {
                    continue;
                }
                let (candidate_modified, candidate_action) =
                    rank_memo.apply(candidate, &candidate_result.modifications);
                if super::no_advertise_export_suppressed(
                    &candidate_modified.attributes,
                    interpret_rfc1997,
                ) {
                    continue;
                }
                if let Some(keys) = add_path_keys.as_ref() {
                    // Only the staged set is planned, so only it is probed;
                    // the walk goes on until the source's rank is known.
                    let limit = add_path_send_max as usize;
                    let class = if permitted.len() < limit {
                        keys.plan_class(
                            blackholing(candidate, &candidate_modified, target_local_role),
                            || {
                                exact_exportable(
                                    snapshot,
                                    candidate,
                                    &candidate_modified,
                                    rs_control_asn.zip(target_peer_asn),
                                    candidate_action.as_ref(),
                                )
                            },
                        )
                    } else {
                        Some(false)
                    };
                    permitted.push((candidate, class));
                    source_permitted |=
                        candidate.peer == source.peer && candidate.path_id == source.path_id;
                    if permitted.len() >= limit && source_permitted {
                        break;
                    }
                    continue;
                }
                if candidate.peer == source.peer && candidate.path_id == source.path_id {
                    selected_rank = Some(rank);
                    break;
                }
                rank += 1;
            }
            if let Some(keys) = add_path_keys.as_mut() {
                // Live staging plans keys over the staged set.
                let limit = add_path_send_max as usize;
                let staged = permitted.len().min(limit);
                let assigned = keys.assign_all(&permitted[..staged], limit, &mut || {});
                if let Some(index) = permitted.iter().position(|(route, _)| {
                    route.peer == source.peer && route.path_id == source.path_id
                }) {
                    rank = u32::try_from(index + 1).unwrap_or(u32::MAX);
                    selected_rank = Some(assigned.get(index).copied().unwrap_or(rank));
                }
            }
            let outbound_rank = frozen_path_id
                .or(selected_rank)
                .expect("selected source passed the same eligibility and policy gates");
            let position = if frozen_path_id.is_some() {
                outbound_rank
            } else {
                rank
            };
            if position > add_path_send_max {
                explain.decision = ExplainDecision::Deny;
                let message = format!(
                    "source is eligible at outbound rank {outbound_rank}, beyond this peer's \
                     Add-Path send_max {add_path_send_max}"
                );
                gate(
                    &mut explain.gates,
                    "add_path_send_max",
                    "beyond_send_max",
                    Stop,
                    message.clone(),
                );
                explain.reasons.push(ExplainReason {
                    code: "beyond_send_max",
                    message,
                });
                return explain;
            }
            explain.path_id = outbound_rank;
            post_policy_candidate.path_id = outbound_rank;
        }
        if let (Some(rs_asn), Some(peer_asn)) = (rs_control_asn, target_peer_asn) {
            let prepend = super::rs_control::rs_control_prepend_count(
                best.large_communities(),
                rs_asn,
                peer_asn,
            );
            if super::rs_control::apply_rs_control_egress(
                &mut post_policy_candidate,
                rs_asn,
                prepend,
            ) {
                explain_control_prepend(&post_policy_candidate, &mut explain.gates);
            }
        }
        if super::otc_egress_blocked(&post_policy_candidate, target_local_role) {
            explain.decision = ExplainDecision::Deny;
            let message = "route already carries Only-To-Customer and RFC 9234 forbids propagation toward this Provider, Peer, or Route Server".to_string();
            gate(
                &mut explain.gates,
                "otc",
                "otc_egress_blocked",
                Stop,
                message.clone(),
            );
            explain.reasons.push(ExplainReason {
                code: "otc_egress_blocked",
                message,
            });
            return explain;
        }
        if matches!(
            target_local_role,
            Some(
                rustbgpd_wire::BgpRole::Customer
                    | rustbgpd_wire::BgpRole::Peer
                    | rustbgpd_wire::BgpRole::RouteServerClient
            )
        ) {
            gate(
                &mut explain.gates,
                "otc",
                "otc",
                Pass,
                "route carries no Only-To-Customer attribute that blocks this egress role"
                    .to_string(),
            );
        } else {
            gate(
                &mut explain.gates,
                "otc",
                "otc",
                NotApplicable,
                "RFC 9234 OTC egress suppression does not apply to this local role".to_string(),
            );
        }

        explain.decision = ExplainDecision::Advertise;
        if let Some(route_type) = explain.route_type {
            let configured = explain.route_peer == Some(LOCAL_PEER)
                && explain.route_path_id == Some(CONFIGURED_PATH_ID);
            explain.reasons.push(ExplainReason {
                code: route_type_label(route_type),
                message: source_message(route_type, configured).to_string(),
            });
        }
        if export_pol.is_some() {
            explain.reasons.push(ExplainReason {
                code: "policy_permitted",
                message: format!("export policy {policy_label:?} permitted this route"),
            });
        }

        // Advertised-state diff. An Add-Path-send peer's staged set is
        // the ranked multipath top-N — the single-best (path_id 0) diff
        // below would not describe it, so the diff is skipped with a
        // pointer at the per-candidate view.
        let local_source_matches = |id| {
            rib_out.and_then(|out| out.local_export_source(&prefix, id))
                == crate::adj_rib_out::LocalExportSource::from_route(best)
        };
        if let Some(source) = source {
            let existing = rib_out.and_then(|out| out.get(&prefix, explain.path_id));
            let source_matches = source.peer == LOCAL_PEER
                || explain.path_id == 0
                || rib_out.is_some_and(|out| {
                    out.received_export_source(&prefix, explain.path_id) == source.path_id
                });
            let in_sync = source_matches
                && local_source_matches(explain.path_id)
                && existing.is_some_and(|existing| {
                    unicast_routes_equal_for_profile(
                        existing,
                        rib_out.and_then(|out| out.next_hop_override(&prefix, explain.path_id)),
                        &post_policy_candidate,
                        post_policy_action.as_ref(),
                        target_is_ebgp,
                        snapshot,
                    )
                });
            explain.already_advertised = in_sync;
            if in_sync {
                gate(
                    &mut explain.gates,
                    "adj_rib_out",
                    "already_advertised",
                    Pass,
                    "identical source path already occupies this outbound path ID — Adj-RIB-Out in \
                     sync; remote acceptance is not observable"
                        .to_string(),
                );
            } else if frozen_path_id.is_some() {
                // The peer keeps the admitted row; live staging cannot send
                // this changed source until selection resumes.
                explain.decision = ExplainDecision::NoBestRoute;
                let message = "source changed since its frozen advertisement; the peer keeps \
                               the admitted row until graceful-restart selection deferral ends"
                    .to_string();
                gate(
                    &mut explain.gates,
                    "adj_rib_out",
                    "selection_deferred",
                    Stop,
                    message.clone(),
                );
                explain.reasons.insert(
                    0,
                    ExplainReason {
                        code: "selection_deferred",
                        message,
                    },
                );
            } else if existing.is_some() {
                gate(
                    &mut explain.gates,
                    "adj_rib_out",
                    "staged_announce",
                    Pass,
                    "selected source differs from the route at this outbound path ID — would re-announce"
                        .to_string(),
                );
            } else {
                gate(
                    &mut explain.gates,
                    "adj_rib_out",
                    "staged_announce",
                    Pass,
                    "selected source is not present at this outbound path ID — would announce"
                        .to_string(),
                );
            }
        } else if add_path_send_max > 0 {
            gate(
                &mut explain.gates,
                "adj_rib_out",
                "add_path_send",
                NotApplicable,
                format!(
                    "peer negotiated Add-Path send (up to {add_path_send_max} paths); \
                     per-candidate advertisement is shown by ExplainBestPath / \
                     `rbgp rib --prefix <prefix> --explain --explain-peer <peer>`"
                ),
            );
        } else {
            // Compare the exact same post-control form as the selected-source walk.
            post_policy_candidate.path_id = 0;
            let existing = rib_out.and_then(|out| out.get(&prefix, 0));
            let in_sync = local_source_matches(0)
                && existing.is_some_and(|existing| {
                    unicast_routes_equal_for_profile(
                        existing,
                        rib_out.and_then(|out| out.next_hop_override(&prefix, 0)),
                        &post_policy_candidate,
                        post_policy_action.as_ref(),
                        target_is_ebgp,
                        snapshot,
                    )
                });
            explain.already_advertised = in_sync;
            if in_sync {
                gate(
                    &mut explain.gates,
                    "adj_rib_out",
                    "already_advertised",
                    Pass,
                    "identical route already advertised — Adj-RIB-Out in sync, no \
                     re-announcement; remote acceptance is not observable"
                        .to_string(),
                );
            } else if existing.is_some() {
                gate(
                    &mut explain.gates,
                    "adj_rib_out",
                    "staged_announce",
                    Pass,
                    "staged route differs from the advertised state — would re-announce"
                        .to_string(),
                );
            } else {
                gate(
                    &mut explain.gates,
                    "adj_rib_out",
                    "staged_announce",
                    Pass,
                    "prefix not yet advertised to this peer — would announce".to_string(),
                );
            }
        }

        explain.next_hop = Some(explained_next_hop(
            &post_policy_candidate,
            post_policy_action.as_ref(),
            snapshot,
            &mut explain.gates,
        ));
        // An unsourced Add-Path explain has no outbound key. Even a scoped
        // query can plan a different key once the wire empties. Probe the
        // selected candidate itself, never a sibling's recorded rejection.
        if (source.is_some() || add_path_send_max > 0)
            && explain.decision == ExplainDecision::Advertise
            && !exact_exportable(
                snapshot,
                best,
                &post_policy_candidate,
                None,
                post_policy_action.as_ref(),
            )
        {
            let detail = "the active session's exact wire encoder rejected this post-policy route"
                .to_string();
            explain.decision = ExplainDecision::Deny;
            explain.already_advertised = false;
            explain.reasons = vec![ExplainReason {
                code: "exact_export_rejected",
                message: detail.clone(),
            }];
            gate(
                &mut explain.gates,
                "exact_export",
                "exact_export_rejected",
                Stop,
                detail,
            );
        }
        explain
    }

    pub(super) fn process_withdraw_chunk(
        &mut self,
        peer: PeerId,
        withdrawn: Vec<(Prefix, u32)>,
        history: Option<(
            &crate::update::ReceivedRouteSource,
            crate::dampening::DampeningSource,
            usize,
        )>,
    ) {
        let active_refresh = self
            .refresh_in_progress
            .get(&peer)
            .cloned()
            .unwrap_or_default();
        let mut affected = HashSet::new();
        let mut removed = 0;
        let mut removed_stale_counts: HashMap<(Afi, Safi), usize> = HashMap::new();
        let bmp_in_post_keys = if self.bmp_in_post_wanted() {
            withdrawn.clone()
        } else {
            Vec::new()
        };

        let (rib_len, flowspec_len) = {
            let rib = self
                .ribs
                .get_mut(&peer)
                .expect("peer rib must exist before chunk processing");

            for (index, (prefix, path_id)) in withdrawn.into_iter().enumerate() {
                if let Some((source, admitted, original)) = history
                    && index < original
                    && rib.get(&prefix, path_id).is_some()
                {
                    self.dampening_history.record(
                        source,
                        admitted,
                        crate::dampening::DampeningKey { prefix, path_id },
                        crate::dampening::DampeningEvent::Withdrawal,
                    );
                }
                if rib.withdraw(&prefix, path_id) {
                    removed += 1;
                    debug!(%peer, %prefix, path_id, "withdrawn");
                    affected.insert(prefix);
                }
                let family = prefix_family(&prefix);
                if active_refresh.contains(&family)
                    && let Some(stale) = self.refresh_stale_routes.get_mut(&peer)
                    && stale.remove(&(prefix, path_id))
                {
                    *removed_stale_counts.entry(family).or_default() += 1;
                }
            }
            debug!(%peer, routes = rib.len(), "rib updated");
            (rib.unicast_lens(), rib.flowspec_lens())
        };
        self.emit_bmp_in_post_changes(peer, &bmp_in_post_keys, &[]);

        let series = self.peer_series(peer);
        crate::manager::helpers::set_bound_rib_prefixes(
            &series,
            crate::manager::helpers::UNICAST_FAMILIES,
            rib_len,
        );
        crate::manager::helpers::set_bound_rib_prefixes(
            &series,
            crate::manager::helpers::FLOWSPEC_FAMILIES,
            flowspec_len,
        );
        for ((afi, safi), count) in removed_stale_counts {
            self.decrement_refresh_stale_count(peer, afi, safi, count);
        }
        self.update_peer_refresh_metrics(peer);
        if !affected.is_empty() {
            // The chunk's caller advanced the table version before it.
            self.stamp_received_write(peer);
            // Recompute Loc-RIB now — best-path, route events, and
            // partial-progress queries stay live mid-batch — but accumulate
            // the distribution and flush it once when the batch drains, so a
            // multi-chunk flood coalesces into one outbound pass per peer.
            // The withdraw fast path skips prefixes whose best provably
            // survived (only candidates were removed).
            let changed = self.recompute_best_after_withdraw(&affected);
            self.pending_distribute_changed.extend(changed);
            self.pending_distribute_affected.extend(affected);
            // Emptying a source always starts a round at the flush, even
            // for a short last chunk. Large tables still sweep in pages.
            self.defer_unicast_attr_gc(if rib_len == [0, 0] {
                super::super::ATTR_INTERN_GC_DISPLACED_LIMIT
            } else {
                removed
            });
        }
    }

    /// The admitted head can start a chunk without opening another message's
    /// window. Inspect one available successor and leave it in its FIFO slot.
    pub(in crate::manager) fn fifo_unicast_chunk_before_barrier(
        &mut self,
        current: &super::super::intake::Primary,
    ) -> bool {
        if !super::DistributionWindow::admits(&current.update, current.shape)
            || current
                .update
                .session_peer()
                .is_none_or(|peer| !self.ribs.contains_key(&peer))
            || self.primary_read_ahead_cutoff_reached()
        {
            return false;
        }
        self.parked.peek(&mut self.rx);
        self.parked
            .classified_head()
            .is_some_and(|(next, shape)| !super::DistributionWindow::admits(next, Some(shape)))
    }

    #[expect(
        clippy::too_many_lines,
        reason = "chunk processing keeps attribute interning, stored update, and BMP batch emission together"
    )]
    pub(in crate::manager) fn process_announce_chunk(
        &mut self,
        peer: PeerId,
        mut announced: Vec<crate::route::Route>,
        validated_with: Option<&crate::update::ValidationProvenance>,
    ) {
        if let Some(down) = &self.down_next_hops {
            for route in &mut announced {
                route
                    .status
                    .set_next_hop_down(crate::manager::next_hop_down(
                        down,
                        route.origin_type,
                        route.next_hop,
                    ));
            }
        }
        let active_refresh = self
            .refresh_in_progress
            .get(&peer)
            .cloned()
            .unwrap_or_default();
        // The session computed each verdict from the same received path,
        // session context and eBGP/iBGP rule, so re-validate only when it
        // did not use the RIB's own table. The message holds weak references
        // to the session's tables, which keep their allocations from being
        // reused, so a pointer match cannot be a different table.
        let vrp = revalidation(
            self.vrp_table.as_ref(),
            validated_with.and_then(|v| v.vrp_table.as_ref()),
        );
        let aspa = revalidation(
            self.aspa_table.as_ref(),
            validated_with.and_then(|v| v.aspa_table.as_ref()),
        );
        let aspa_contexts =
            matches!(aspa, Revalidation::With(Some(_))).then(crate::route::AspaContextId::snapshot);
        let replay = self.may_refresh_gr(peer) && self.validation_walk.is_none();
        let bmp_in_post_keys: Vec<(Prefix, u32)> = if self.bmp_in_post_wanted() {
            announced
                .iter()
                .map(|route| (route.prefix, route.path_id))
                .collect()
        } else {
            Vec::new()
        };
        let mut refreshed = false;
        let mut affected = HashSet::new();
        let mut removed_stale_counts: HashMap<(Afi, Safi), usize> = HashMap::new();
        let mut displaced = 0;

        let (rib_len, flowspec_len) = {
            let rib = self
                .ribs
                .get_mut(&peer)
                .expect("peer rib must exist before chunk processing");

            for mut route in announced {
                match &vrp {
                    Revalidation::Keep => {}
                    Revalidation::With(Some(table)) => {
                        route.validation_state = validate_route_rpki(&route, table, self.local_as);
                    }
                    Revalidation::With(None) => {
                        route.validation_state = rustbgpd_wire::RpkiValidation::NotFound;
                    }
                }
                match (&aspa, &aspa_contexts) {
                    (Revalidation::With(Some(table)), Some(contexts)) => {
                        route.aspa_state = validate_route_aspa(&route, table, contexts);
                    }
                    (Revalidation::With(None), _) => {
                        route.aspa_state = rustbgpd_wire::AspaValidation::Unknown;
                    }
                    _ => {}
                }
                debug!(%peer, prefix = %route.prefix, "announced");
                let prefix = route.prefix;
                let path_id = route.path_id;
                self.attr_intern.intern(&mut route.attributes);
                if replay
                    && rib
                        .get(&prefix, path_id)
                        .is_some_and(|old| old.gr_refreshed_by(&route))
                {
                    self.loc_rib.copy_winner_staleness(&route);
                    refreshed = true;
                } else {
                    affected.insert(prefix);
                }
                displaced += usize::from(rib.insert(route));
                let family = prefix_family(&prefix);
                if active_refresh.contains(&family)
                    && let Some(stale) = self.refresh_stale_routes.get_mut(&peer)
                    && stale.resent(family, &(prefix, path_id))
                {
                    *removed_stale_counts.entry(family).or_default() += 1;
                }
            }
            debug!(%peer, routes = rib.len(), "rib updated");
            (rib.unicast_lens(), rib.flowspec_lens())
        };

        let series = self.peer_series(peer);
        crate::manager::helpers::set_bound_rib_prefixes(
            &series,
            crate::manager::helpers::UNICAST_FAMILIES,
            rib_len,
        );
        crate::manager::helpers::set_bound_rib_prefixes(
            &series,
            crate::manager::helpers::FLOWSPEC_FAMILIES,
            flowspec_len,
        );
        for ((afi, safi), count) in removed_stale_counts {
            self.decrement_refresh_stale_count(peer, afi, safi, count);
        }
        self.update_peer_refresh_metrics(peer);
        self.publish_unicast_write(peer, refreshed, !affected.is_empty());
        self.emit_bmp_in_post_changes(peer, &bmp_in_post_keys, &[]);
        if !affected.is_empty() {
            // Every inserted prefix registers in the announcing-peers
            // reverse index BEFORE recompute — the index must never
            // under-count (see the `UnicastPrefixPeers` contract).
            for prefix in &affected {
                self.register_unicast_announcer(peer, *prefix);
            }
            // Recompute Loc-RIB now — best-path, route events, and
            // partial-progress queries stay live mid-batch — but accumulate
            // the distribution and flush it once when the batch drains, so a
            // multi-chunk flood coalesces into one outbound pass per peer.
            // The announce fast path skips prefixes where every candidate
            // of this peer provably loses to the current best.
            let changed = self.recompute_best_after_announce(peer, &affected);
            self.pending_distribute_changed.extend(changed);
            self.pending_distribute_affected.extend(affected);
            self.defer_unicast_attr_gc(displaced);
            self.sync_attr_intern_gauge();
        }
    }

    pub(in crate::manager) fn handle_inject_route(
        &mut self,
        route: crate::route::Route,
        reply: tokio::sync::oneshot::Sender<Result<InjectOutcome, RibCommandError>>,
    ) {
        let result = self
            .inject_local_route(route, None)
            .map(|(outcome, _)| outcome);
        let _ = reply.send(result);
    }

    pub(in crate::manager) fn handle_inject_leased_route(
        &mut self,
        route: crate::route::Route,
        owner: &str,
        lease_seconds: u32,
        reply: tokio::sync::oneshot::Sender<
            Result<(InjectOutcome, LeaseGeneration), RibCommandError>,
        >,
    ) {
        let result = self
            .inject_local_route(route, Some((owner, lease_seconds)))
            .map(|(outcome, generation)| {
                (
                    outcome,
                    generation.expect("a leased add returns its generation"),
                )
            });
        let _ = reply.send(result);
    }

    /// Insert a local route, unowned or under `lease`. The ownership check
    /// and the lease join or start happen in this turn, before anything
    /// changes; a rejection leaves the RIB, the lease table and the wire as
    /// they were (ADR-0141).
    pub(in crate::manager) fn inject_local_route(
        &mut self,
        route: crate::route::Route,
        lease: Option<(&str, u32)>,
    ) -> Result<(InjectOutcome, Option<LeaseGeneration>), RibCommandError> {
        let prefix = route.prefix;
        let key = InjectedKey::Unicast(prefix, route.path_id);
        let present = self
            .ribs
            .get(&LOCAL_PEER)
            .is_some_and(|rib| rib.get(&prefix, route.path_id).is_some());
        let previous_tag = self.injected_owners.get(&key).cloned();
        // Ownership and capacity are decided before anything changes, so a
        // refused add leaves the RIB, the lease table and the attribute
        // intern table as they were.
        let (generation, started) = if let Some((owner, lease_seconds)) = lease {
            let (tag, started) =
                self.admit_injected_lease(&key, present, owner, lease_seconds, None)?;
            (
                Some(tag.generation),
                started.then_some((tag, lease_seconds)),
            )
        } else {
            self.check_injected_owner(&key, "")?;
            (None, None)
        };
        // Logged once the add has committed and distributed.
        let log_started = || {
            if let Some((tag, lease_seconds)) = &started {
                crate::injection_lease::log_generation_started(tag, *lease_seconds);
            }
        };
        let (outcome, displaced) = self.store_local_route(route);
        if outcome == InjectOutcome::Unchanged {
            // A new generation or owner retags the row a page lists.
            if self.injected_owners.get(&key) != previous_tag.as_ref() {
                self.stamp_received_write(LOCAL_PEER);
            }
            debug!(%prefix, ?outcome, "injected local route");
            log_started();
            return Ok((outcome, generation));
        }
        debug!(%prefix, ?outcome, "injected local route");
        let rib_len = self.ribs[&LOCAL_PEER].unicast_lens();
        self.stamp_received_write(LOCAL_PEER);
        crate::manager::helpers::set_rib_prefixes(
            &self.metrics,
            &LOCAL_PEER.to_string(),
            crate::manager::helpers::UNICAST_FAMILIES,
            rib_len,
        );

        let mut affected = HashSet::new();
        affected.insert(prefix);
        let changed = self.recompute_best(&affected);
        self.distribute_changes(&changed, &affected);
        self.defer_attr_gc(usize::from(displaced));
        self.sync_attr_intern_gauge();
        log_started();
        Ok((outcome, generation))
    }

    /// Validate and store `route` in the local Adj-RIB-In. The caller checks
    /// ownership first, and selects and distributes afterward. Returns the
    /// outcome and whether the insert displaced a stored route.
    fn store_local_route(&mut self, mut route: crate::route::Route) -> (InjectOutcome, bool) {
        let prefix = route.prefix;
        // Validate against the current VRP table, as session routes are on
        // insert and as cache revalidation later does for the local
        // Adj-RIB-In; otherwise a replacement would reset the origin state to
        // NotFound until the next covering VRP change.
        if let Some(table) = self.vrp_table.as_deref() {
            route.validation_state = validate_route_rpki(&route, table, self.local_as);
        }
        self.attr_intern.intern(&mut route.attributes);
        let rib = self
            .ribs
            .entry(LOCAL_PEER)
            .or_insert_with(|| AdjRibIn::new(LOCAL_PEER));
        // Decide from the local Adj-RIB-In, not Loc-RIB, as for FlowSpec: a
        // received route that out-selects the local one leaves Loc-RIB
        // unchanged even when the local route really was replaced. These are
        // the fields a controller sets. An identical re-add returns before
        // touching the stored route, keeping its derived state (RPKI
        // validation, receipt time) and selection exactly as they were.
        let outcome = match rib.get(&prefix, route.path_id) {
            None => InjectOutcome::Created,
            Some(old)
                if old.next_hop == route.next_hop
                    && old.link_local_next_hop == route.link_local_next_hop
                    && old.attributes == route.attributes =>
            {
                return (InjectOutcome::Unchanged, false);
            }
            Some(_) => InjectOutcome::Replaced,
        };
        let listed = route.is_configured() || rib.get(&prefix, CONFIGURED_PATH_ID).is_some();
        route.status.set_listed(listed);
        let displaced = rib.insert(route);
        self.register_unicast_announcer(LOCAL_PEER, prefix);
        (outcome, displaced)
    }

    /// Change the configured own prefixes, each stored under
    /// [`CONFIGURED_PATH_ID`]: withdraw those no longer listed, store new and
    /// changed ones, then select and distribute once. Identical rows stay
    /// untouched; an injected row only learns whether its prefix is listed.
    pub(in crate::manager) fn update_configured_routes(
        &mut self,
        routes: Vec<crate::route::Route>,
        withdrawn: &[Prefix],
    ) {
        let mut affected = HashSet::new();
        let mut retired = Vec::new();
        for prefix in withdrawn {
            if self
                .ribs
                .get_mut(&LOCAL_PEER)
                .is_some_and(|rib| rib.withdraw(prefix, CONFIGURED_PATH_ID))
            {
                affected.insert(*prefix);
                retired.push(crate::manager::ExactExportKey::Unicast(
                    *prefix,
                    CONFIGURED_PATH_ID,
                ));
            }
        }
        for route in routes {
            debug_assert!(route.is_configured());
            let prefix = route.prefix;
            if self.store_local_route(route).0 != InjectOutcome::Unchanged {
                affected.insert(prefix);
            }
        }
        if affected.is_empty() {
            return;
        }
        // Injected routes for these prefixes follow the list in selection.
        if let Some(rib) = self.ribs.get_mut(&LOCAL_PEER) {
            for prefix in &affected {
                let listed = rib.get(prefix, CONFIGURED_PATH_ID).is_some();
                rib.revalidate_prefix(
                    prefix,
                    |route| {
                        route.status.set_listed(listed);
                        (route.validation_state, route.aspa_state)
                    },
                    |_| {},
                );
            }
        }
        debug!(
            changed = affected.len(),
            withdrawn = retired.len(),
            "updated own prefixes"
        );
        self.advance_all_route_pages_except_flowspec();
        self.stamp_received_write(LOCAL_PEER);
        let unicast_lens = self.ribs[&LOCAL_PEER].unicast_lens();
        self.finish_local_unicast_changes(&affected, unicast_lens);
        self.retire_exact_export_rejections(retired);
    }

    pub(in crate::manager) fn handle_withdraw_injected(
        &mut self,
        prefix: Prefix,
        path_id: u32,
        allow_missing: bool,
        owner: &str,
        override_owner: bool,
        reply: tokio::sync::oneshot::Sender<
            Result<crate::update::InjectedRemoval, RibCommandError>,
        >,
    ) -> bool {
        let key = InjectedKey::Unicast(prefix, path_id);
        let present = self
            .ribs
            .get(&LOCAL_PEER)
            .is_some_and(|rib| rib.get(&prefix, path_id).is_some());
        if !override_owner
            && present
            && let Err(rejection) = self.check_injected_owner(&key, owner)
        {
            let _ = reply.send(Err(rejection));
            return false;
        }
        if !present {
            if allow_missing {
                let _ = reply.send(Ok(crate::update::InjectedRemoval {
                    removed: false,
                    tag: None,
                }));
            } else {
                let _ = reply.send(Err(RibCommandError::not_found(format!(
                    "prefix {prefix} not found"
                ))));
            }
            return false;
        }
        let rib = self
            .ribs
            .get_mut(&LOCAL_PEER)
            .expect("a present local route has a local Adj-RIB-In");
        if rib.withdraw(&prefix, path_id) {
            let unicast_lens = rib.unicast_lens();
            self.advance_all_route_pages_except_flowspec();
            self.stamp_received_write(LOCAL_PEER);
            let tag = self.forget_injected(&key);
            debug!(%prefix, "withdrawn injected route");
            self.finish_local_unicast_changes(&HashSet::from([prefix]), unicast_lens);
            let _ = reply.send(Ok(crate::update::InjectedRemoval { removed: true, tag }));
            return true;
        }
        if allow_missing {
            let _ = reply.send(Ok(crate::update::InjectedRemoval {
                removed: false,
                tag: None,
            }));
        } else {
            let _ = reply.send(Err(RibCommandError::not_found(format!(
                "prefix {prefix} not found"
            ))));
        }
        false
    }

    /// Publish the local Adj-RIB-In size and select and distribute after
    /// local unicast changes.
    pub(in crate::manager) fn finish_local_unicast_changes(
        &mut self,
        affected: &HashSet<Prefix>,
        unicast_lens: [usize; 2],
    ) {
        crate::manager::helpers::set_rib_prefixes(
            &self.metrics,
            &LOCAL_PEER.to_string(),
            crate::manager::helpers::UNICAST_FAMILIES,
            unicast_lens,
        );
        let touched = affected.len();
        let changed = self.recompute_best(affected);
        self.distribute_changes(&changed, affected);
        // Local distribution has already released its outbound copies.
        if unicast_lens == [0, 0] {
            self.gc_attr_intern();
        } else {
            self.defer_attr_gc(touched);
        }
        self.sync_attr_intern_gauge();
    }

    /// Multi-path distribution for a single prefix to a single peer.
    ///
    /// Collects all candidates from all Adj-RIB-In entries, filters by
    /// split-horizon/iBGP/family/policy, sorts by best-path, takes top N,
    /// and diffs against `AdjRibOut` to produce announces and withdrawals.
    ///
    /// `local_role` is the peer's RFC 9234 role: a row the OTC egress gate
    /// will block is not sent, so it never counts as blackholing.
    ///
    /// `wire` is the peer's own Adj-RIB-Out, which Add-Path keys come from.
    /// It is `rib_out` itself except when an initial dump stages against an
    /// empty view: the re-sent rows must keep the keys the peer already
    /// holds.
    ///
    /// `stage_path_id_zero` is the RFC 7947 §2.3.2 per-client best-path
    /// mode (`send_max = 1`): the first permitted candidate passing OTC is staged at
    /// `path_id 0` instead of rank 1, so Adj-RIB-Out, BMP RIB-Out, and
    /// `ListAdvertisedRoutes` present the ordinary single-best shape
    /// (the wire is already path-id-free — Add-Path send was not
    /// negotiated for this family).
    #[expect(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        clippy::fn_params_excessive_bools,
        reason = "multipath export keeps peer, policy, and Adj-RIB-Out diff state together; the bools are independent per-target mode/state flags threaded from the caller's ladder"
    )]
    pub(in crate::manager) fn distribute_multipath_prefix_with_checkpoint(
        ribs: &HashMap<PeerId, AdjRibIn>,
        prefix_peers: &UnicastPrefixPeers,
        ranking: ValidationRanking,
        rib_out: &AdjRibOut,
        wire: &AdjRibOut,
        exact_export: Option<&dyn crate::update::ExactExportEncoder>,
        local_role: Option<rustbgpd_wire::BgpRole>,
        peer_is_rr_client: &HashMap<PeerId, bool>,
        prefix: &Prefix,
        local_only: bool,
        target_peer: PeerId,
        target_peer_asn: Option<u32>,
        target_peer_group: Option<&str>,
        send_max: u32,
        stage_path_id_zero: bool,
        target_is_ebgp: bool,
        interpret_rfc1997: Rfc1997Export,
        rs_control_asn: Option<u32>,
        target_is_rr_client: bool,
        cluster_id: Option<Ipv4Addr>,
        sendable: Option<&Vec<(Afi, Safi)>>,
        llgr: Option<&Vec<(Afi, Safi)>>,
        export_pol: Option<&PolicyChain>,
        orf_filter: Option<&crate::orf::OrfFilterSet>,
        conditional: Option<&crate::manager::conditional_advertisement::ConditionalGate>,
        orr: Option<(&crate::orr::OrrTopology, &crate::orr::SpfResult)>,
        memo: &mut super::ExportMemo,
        metrics: &BgpMetrics,
        policy_stats: &mut NeighborPolicyStats,
        target_peer_label: &str,
        out: &mut UnicastDistributionResult,
        force: bool,
        checkpoint: &mut impl FnMut(),
    ) {
        use crate::best_path::{ranked_cmp, ranked_cmp_orr};

        // Sendable family check
        let family = match prefix {
            Prefix::V4(_) => (Afi::Ipv4, Safi::Unicast),
            Prefix::V6(_) => (Afi::Ipv6, Safi::Unicast),
        };
        if !sendable.is_some_and(|f| f.contains(&family)) {
            // Withdraw all previously advertised paths for this prefix
            for path_id in rib_out.path_ids_for_prefix(prefix) {
                checkpoint();
                out.withdraw.push((*prefix, path_id));
            }
            return;
        }

        // ORF check (RFC 5291): filters the prefix, not individual Add-Path
        // path-ids — gate the whole prefix once, before collecting candidates.
        if orf_filter.is_some_and(|f| !f.permits(prefix)) {
            for path_id in rib_out.path_ids_for_prefix(prefix) {
                checkpoint();
                out.withdraw.push((*prefix, path_id));
            }
            return;
        }

        // Collect all candidates across the announcing peers' Adj-RIB-Ins
        // (reverse-index probe, not an all-peers scan) — the collector is
        // shared with the per-client-best explain arm so explain walks
        // exactly this set.
        checkpoint();
        let mut candidates = multipath_candidates_with_checkpoint(
            ribs,
            prefix_peers,
            peer_is_rr_client,
            prefix,
            local_only,
            Some(target_peer),
            target_is_ebgp,
            interpret_rfc1997,
            rs_control_asn.zip(target_peer_asn),
            target_is_rr_client,
            cluster_id,
            family,
            llgr,
            checkpoint,
        );
        checkpoint();
        #[cfg(feature = "bench-internals")]
        if stage_path_id_zero {
            super::super::bench_support::bench_record_per_client_best_candidates(
                candidates.len(),
                candidates.capacity() > 0,
            );
        }

        // Sort by best-path preference (best first). A target bound to a
        // resolved ORR vantage ranks by the vantage's interior cost to
        // each NEXT_HOP first (RFC 9107 §3.1) — comparator swap only.
        match orr {
            Some((topology, spf)) => candidates.sort_by(|a, b| {
                checkpoint();
                ranked_cmp_orr(
                    a,
                    b,
                    spf.cost_to(topology, a.next_hop),
                    spf.cost_to(topology, b.next_hop),
                    ranking,
                )
            }),
            None => candidates.sort_by(|a, b| {
                checkpoint();
                ranked_cmp(a, b, ranking)
            }),
        }

        // Walk candidates and evaluate export policy; rank only picks the N
        // paths to send. Add-Path keys are planned once that set is known,
        // so paths keep their keys (see `AddPathKeys`).
        let needs_as_path_string = export_pol.is_some_and(PolicyChain::requires_as_path_string)
            || ConditionalGate::requires_as_path_string(conditional);
        let mut keys = (!stage_path_id_zero)
            .then(|| AddPathKeys::new(wire, prefix, local_only, ribs, checkpoint));
        let mut changed: smallvec::SmallVec<[_; 2]> = smallvec::SmallVec::new();
        let mut next_rank: u32 = 1;
        let mut reported_otc = false;
        let limit = if send_max == u32::MAX {
            usize::MAX
        } else {
            send_max as usize
        };
        for candidate in &candidates {
            checkpoint();
            if (next_rank as usize) > limit {
                break;
            }

            // Export policy check per-candidate
            let aspath_str = needs_as_path_string.then(|| memo.aspath_str(candidate));
            let aspath_len = candidate.as_path().map_or(0, rustbgpd_wire::AsPath::len);
            let origin_asn = candidate
                .as_path()
                .and_then(rustbgpd_wire::AsPath::origin_asn);
            let ctx = RouteContext {
                prefix: Some(*prefix),
                next_hop: Some(candidate.next_hop),
                extended_communities: candidate.extended_communities(),
                communities: candidate.communities(),
                large_communities: candidate.large_communities(),
                as_path_str: aspath_str.as_deref().unwrap_or(""),
                as_path: candidate.as_path(),
                as_path_len: aspath_len,
                origin_asn,
                validation_state: candidate.validation_state,
                aspa_state: candidate.aspa_state,
                peer_address: Some(target_peer.addr()),
                peer_asn: target_peer_asn,
                peer_group: target_peer_group,
                route_type: Some(route_type(candidate.origin_type)),
                family: Some(unicast_route_family(prefix)),
                evpn_route_type: None,
                local_pref: candidate.local_pref_attr(),
                med: candidate.med_attr(),
            };
            // ADR-0137: conditional advertisement per candidate, last before
            // the export chain. A suppressed candidate is skipped silently
            // (no rank consumed, no policy record): Add-Path withdraws its
            // path ID through the diff below, and per-client best moves on
            // to the next ranked candidate.
            checkpoint();
            if ConditionalGate::evaluate(conditional, &ctx).suppresses() {
                continue;
            }
            checkpoint();
            let (result, evaluation) =
                ConditionalGate::evaluate_export(conditional, export_pol, &ctx);
            checkpoint();
            record_export_policy_eval(metrics, policy_stats, target_peer_label, &evaluation);
            if result.action != PolicyAction::Permit {
                out.policy_filtered.push(PolicyFilteredRouteKey {
                    target_peer,
                    source_peer: candidate.peer,
                    prefix: *prefix,
                    path_id: candidate.path_id,
                });
                continue;
            }

            // Apply export modifications — the pass-scoped memo shares one
            // post-modification attribute Arc across every (route, peer)
            // with the same source attrs and equal modifications.
            checkpoint();
            let (mut modified, nh_action) = memo.apply(candidate, &result.modifications);
            checkpoint();
            if super::no_advertise_export_suppressed(&modified.attributes, interpret_rfc1997) {
                // Export policy added NO_ADVERTISE: the route is suppressed
                // by policy, so surface it through the same policy-filtered
                // accounting as the deny arm above (export explain already
                // covers this seam; live observability must too).
                out.policy_filtered.push(PolicyFilteredRouteKey {
                    target_peer,
                    source_peer: candidate.peer,
                    prefix: *prefix,
                    path_id: candidate.path_id,
                });
                continue;
            }
            // RFC 7947 §2.3.2 outbound actions per staged candidate —
            // same prepend + control-community scrub as the single-best
            // body, before the Adj-RIB-Out diff below.
            if let (Some(rs_asn), Some(peer_asn)) = (rs_control_asn, target_peer_asn) {
                let prepend = super::rs_control::rs_control_prepend_count(
                    candidate.large_communities(),
                    rs_asn,
                    peer_asn,
                );
                super::rs_control::apply_rs_control_egress(&mut modified, rs_asn, prepend);
            }
            if stage_path_id_zero && super::otc_egress_blocked(&modified, local_role) {
                if !reported_otc {
                    // The old first choice owns the diagnostic edge at slot zero.
                    modified.path_id = 0;
                    out.pcb_otc_blocked.push(modified);
                    reported_otc = true;
                }
                continue;
            }
            // A path that keeps its key stages now; the others wait until
            // every staged path has claimed what it keeps.
            match keys.as_mut().map(|keys| {
                // The commit probes with this same snapshot (see
                // `UnicastDistributionResult::exact_export_snapshot`), so a
                // profile published mid-pass cannot split the verdicts. Route
                // server control egress is already applied to `modified`.
                let class = keys.plan_class(blackholing(candidate, &modified, local_role), || {
                    if out.exact_export_snapshot.is_none() {
                        out.exact_export_snapshot =
                            exact_export.map(crate::update::ExactExportEncoder::snapshot);
                    }
                    exact_exportable(
                        out.exact_export_snapshot.as_deref(),
                        candidate,
                        &modified,
                        None,
                        nh_action.as_ref(),
                    )
                });
                keys.keep_class(candidate, class)
            }) {
                Some((_, Ok(key))) => modified.path_id = key,
                Some((blackholing, Err(own))) => {
                    changed.push((*candidate, modified, nh_action, blackholing, own));
                    next_rank += 1;
                    continue;
                }
                None => modified.path_id = 0,
            }
            stage_multipath_row(
                rib_out,
                prefix,
                candidate,
                modified,
                nh_action,
                force,
                target_is_ebgp,
                out,
                checkpoint,
            );

            next_rank += 1;
        }
        if let Some(keys) = keys.as_mut() {
            let changing: smallvec::SmallVec<[_; 4]> = changed
                .iter()
                .map(|&(_, _, _, blackholing, own)| (blackholing, own))
                .collect();
            let assigned = keys.assign_changed(&changing, limit, checkpoint);
            for ((candidate, mut modified, nh_action, _, _), key) in
                changed.into_iter().zip(assigned)
            {
                modified.path_id = key;
                stage_multipath_row(
                    rib_out,
                    prefix,
                    candidate,
                    modified,
                    nh_action,
                    force,
                    target_is_ebgp,
                    out,
                    checkpoint,
                );
            }
        }

        if stage_path_id_zero {
            // Per-client best: at most one route lives at path_id 0.
            // Withdraw any non-zero residue (e.g. a previous Add-Path
            // session's ranks), and 0 itself when no candidate was
            // permitted — an implicit replace otherwise (no spurious
            // withdraw+announce pair when the filtered best flips).
            let staged_winner = next_rank > 1;
            for path_id in rib_out.path_ids_for_prefix(prefix) {
                checkpoint();
                if path_id != 0 || !staged_winner {
                    out.withdraw.push((*prefix, path_id));
                }
            }
        } else if let Some(keys) = keys.filter(|keys| !keys.all_kept()) {
            // Withdraw only keys the plan no longer uses: every key this pass
            // assigned stays, as does a frozen row during a hold. `rib_out`
            // is the wire or an empty dump view, so a plan that kept every
            // wire row withdraws nothing.
            for path_id in rib_out.path_ids_for_prefix(prefix) {
                checkpoint();
                if keys.withdrawable(path_id) {
                    out.withdraw.push((*prefix, path_id));
                }
            }
        }
    }

    /// ADR-0126 per-client-best GROUP staging walk for one prefix: the
    /// shared-once-per-group form of the walk
    /// [`Self::distribute_multipath_prefix_with_checkpoint`] performs per peer with
    /// `send_max = 1, stage_path_id_zero = true`. Candidates are
    /// collected WITHOUT the per-target split-horizon exclusion (that
    /// stays at member emit) and walked in best-path order:
    ///
    /// - **winner** = the first export-permitted and OTC-eligible candidate, staged at
    ///   `path_id 0` against the group table (the caller's
    ///   announce/withdraw outputs, equality-suppressed as usual);
    /// - **runner-up** = the first eligible candidate whose source
    ///   differs from the winner's, returned as the exception-lane
    ///   payload;
    /// - early exit once both are found, unless one of them carries an
    ///   RFC 7947 suppression-form community
    ///   ([`super::super::update_groups::may_suppress`]). Then the walk
    ///   goes on until two permitted candidates without one, from
    ///   different sources, settle every member's selection, and returns
    ///   every permitted candidate after the winner as the RFC 7947
    ///   fallback list: an `rs_control_communities` member resolves its
    ///   slot from it, as its per-peer walk drops suppressed candidates
    ///   before ranking.
    ///
    /// Candidates sourced by a peer that already supplied a permitted
    /// candidate without a suppression-form community (in the common
    /// case, the winner's) are stepped over WITHOUT evaluation: that
    /// earlier candidate serves every member it did not source, and its
    /// source excludes them by split horizon, so no member's per-peer
    /// walk evaluates them and an evaluation here would record a verdict
    /// no per-peer path performs. Every evaluation the walk DOES perform lands in
    /// `evals` (ADR-0126 Decision 2): the winner's permit, the
    /// runner-up's permit, and every denial stepped over. Denials
    /// carry their own terminal label into `policy_filtered` — this
    /// walk evaluates several candidates per prefix, so per-key labels
    /// cannot come from the accumulator's take-last hook.
    ///
    /// `rs_control` and ORR are absent by construction: control
    /// communities diverge per TARGET (enforced at the member-emit
    /// seams over the winner and the fallback list), and ORR peers cannot be
    /// per-client-best (validation-enforced). A candidate blocked by the
    /// group-local OTC role after export policy consumes neither winner nor
    /// runner-up. Its ranked position can still determine a member's first
    /// rejection for diagnostics, independently of the path advertised.
    #[expect(
        clippy::too_many_arguments,
        reason = "group per-client-best export keeps group, policy, and table diff state together"
    )]
    pub(in crate::manager) fn distribute_group_per_client_best_prefix_with_checkpoint(
        ribs: &HashMap<PeerId, AdjRibIn>,
        prefix_peers: &UnicastPrefixPeers,
        ranking: ValidationRanking,
        rib_out: Option<&AdjRibOut>,
        prior: &crate::adj_rib_out::PrefixLookup<'_>,
        peer_is_rr_client: &HashMap<PeerId, bool>,
        prefix: &Prefix,
        local_only: bool,
        group_is_ebgp: bool,
        interpret_rfc1997: Rfc1997Export,
        group_is_rr_client: bool,
        group_local_role: Option<rustbgpd_wire::BgpRole>,
        cluster_id: Option<Ipv4Addr>,
        sendable: Option<&Vec<(Afi, Safi)>>,
        llgr: Option<&Vec<(Afi, Safi)>>,
        export_pol: Option<&PolicyChain>,
        memo: &mut super::ExportMemo,
        evals: &mut GroupEvalAccumulator,
        out: &mut UnicastDistributionResult<(PolicyFilteredRouteKey, Option<PolicyLabel>)>,
        otc_blocked: &mut Vec<crate::route::Route>,
        checkpoint: &mut impl FnMut(),
    ) -> PerClientBestPrefixStage {
        use crate::best_path::ranked_cmp;

        let family = match prefix {
            Prefix::V4(_) => (Afi::Ipv4, Safi::Unicast),
            Prefix::V6(_) => (Afi::Ipv6, Safi::Unicast),
        };
        if !sendable.is_some_and(|f| f.contains(&family)) {
            for &path_id in &prior.path_ids {
                checkpoint();
                out.withdraw.push((*prefix, path_id));
            }
            return PerClientBestPrefixStage::default();
        }

        checkpoint();
        let mut candidates = multipath_candidates_with_checkpoint(
            ribs,
            prefix_peers,
            peer_is_rr_client,
            prefix,
            local_only,
            // Split horizon lifted out — applied per member at emit.
            None,
            group_is_ebgp,
            interpret_rfc1997,
            None,
            group_is_rr_client,
            cluster_id,
            family,
            llgr,
            checkpoint,
        );
        checkpoint();
        candidates.sort_by(|a, b| {
            checkpoint();
            #[cfg(test)]
            crate::manager::slice_timing::record_work("first_pcb_comparisons", 1);
            ranked_cmp(a, b, ranking)
        });

        let needs_as_path_string = export_pol.is_some_and(PolicyChain::requires_as_path_string);
        let mut walk = PcbWalk::default();
        for candidate in candidates {
            if walk.consume(
                candidate,
                rib_out.map(|table| (table, Some(prior))),
                prefix,
                group_local_role,
                interpret_rfc1997,
                export_pol,
                needs_as_path_string,
                memo,
                evals,
                out,
                otc_blocked,
                checkpoint,
            ) {
                break;
            }
        }
        walk.finish(&prior.path_ids, prefix, out, checkpoint)
    }

    /// Single-best export tail for one prefix. `target` selects the
    /// consumer: a concrete peer (per-peer path) or an update group
    /// (shared staging with `rib_out` = the group table and split
    /// horizon lifted out to member-emit time). ONE body serves both —
    /// the per-peer path is the group path's correctness oracle
    /// (design risk 1: parameterized, never copied).
    #[expect(
        clippy::too_many_arguments,
        clippy::fn_params_excessive_bools,
        reason = "single-best export keeps target, policy, and Adj-RIB-Out diff state together"
    )]
    pub(in crate::manager) fn distribute_single_best_prefix_with_checkpoint(
        loc_rib: &LocRib,
        rib_out: &AdjRibOut,
        peer_is_rr_client: &HashMap<PeerId, bool>,
        prefix: &Prefix,
        local_only: bool,
        target: &mut super::ExportTarget<'_>,
        target_is_ebgp: bool,
        interpret_rfc1997: Rfc1997Export,
        rs_control_asn: Option<u32>,
        target_is_rr_client: bool,
        cluster_id: Option<Ipv4Addr>,
        sendable: Option<&Vec<(Afi, Safi)>>,
        llgr: Option<&Vec<(Afi, Safi)>>,
        export_pol: Option<&PolicyChain>,
        orf_filter: Option<&crate::orf::OrfFilterSet>,
        conditional: Option<&crate::manager::conditional_advertisement::ConditionalGate>,
        memo: &mut super::ExportMemo,
        result: &mut UnicastDistributionResult,
        force: bool,
        checkpoint: &mut impl FnMut(),
    ) {
        Self::distribute_single_best_prefix_with_prior(
            loc_rib,
            rib_out,
            None,
            peer_is_rr_client,
            prefix,
            local_only,
            target,
            target_is_ebgp,
            interpret_rfc1997,
            rs_control_asn,
            target_is_rr_client,
            cluster_id,
            sendable,
            llgr,
            export_pol,
            orf_filter,
            conditional,
            memo,
            result,
            force,
            checkpoint,
        );
    }

    #[expect(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        clippy::fn_params_excessive_bools,
        reason = "single-best export keeps target, policy, and Adj-RIB-Out diff state together"
    )]
    pub(in crate::manager) fn distribute_single_best_prefix_with_prior(
        loc_rib: &LocRib,
        rib_out: &AdjRibOut,
        prior: Option<&crate::adj_rib_out::PrefixLookup<'_>>,
        peer_is_rr_client: &HashMap<PeerId, bool>,
        prefix: &Prefix,
        local_only: bool,
        target: &mut super::ExportTarget<'_>,
        target_is_ebgp: bool,
        interpret_rfc1997: Rfc1997Export,
        rs_control_asn: Option<u32>,
        target_is_rr_client: bool,
        cluster_id: Option<Ipv4Addr>,
        sendable: Option<&Vec<(Afi, Safi)>>,
        llgr: Option<&Vec<(Afi, Safi)>>,
        export_pol: Option<&PolicyChain>,
        orf_filter: Option<&crate::orf::OrfFilterSet>,
        conditional: Option<&crate::manager::conditional_advertisement::ConditionalGate>,
        memo: &mut super::ExportMemo,
        result: &mut UnicastDistributionResult,
        force: bool,
        checkpoint: &mut impl FnMut(),
    ) {
        use crate::update::ExportGateVerdict::{NotApplicable, Pass, Stop};

        let resolved;
        let prior = if let Some(prior) = prior {
            prior
        } else {
            resolved = rib_out.lookup_prefix(prefix);
            &resolved
        };
        let existing_path_ids = &prior.path_ids;

        checkpoint();
        let Some(best) = loc_rib
            .get(prefix)
            .filter(|best| !local_only || unicast_deferral_exempt(best))
        else {
            target.gate("best_route", "no_best_route", Stop, || {
                "no best route exists for this prefix".to_string()
            });
            for &path_id in existing_path_ids {
                checkpoint();
                result.withdraw.push((*prefix, path_id));
            }
            return;
        };
        if let Some(trace) = target.trace() {
            trace.best_peer = Some(best.peer);
            trace.best_path_id = Some(best.path_id);
            trace.best_route_type = Some(route_type(best.origin_type));
            trace.push(
                "best_route",
                route_type_label(route_type(best.origin_type)),
                crate::update::ExportGateVerdict::Pass,
                format!(
                    "{} (Loc-RIB best from {})",
                    route_type_message(route_type(best.origin_type)),
                    best.peer
                ),
            );
        }

        // Split horizon: don't send route back to its source. Group
        // staging has no single target — the source-flip matrix applies
        // this per member at emit time.
        if target.split_horizon_peer() == Some(best.peer) {
            target.gate("split_horizon", "ibgp_split_horizon", Stop, || {
                "route is suppressed by split horizon because it originated from the target peer"
                    .to_string()
            });
            for &path_id in existing_path_ids {
                checkpoint();
                result.withdraw.push((*prefix, path_id));
            }
            return;
        }
        target.gate("split_horizon", "split_horizon", Pass, || {
            "route did not originate from the target peer".to_string()
        });

        // iBGP split-horizon / RFC 4456 reflection rules
        if should_suppress_ibgp_inner(
            best.peer,
            best.origin_type,
            target_is_ebgp,
            target_is_rr_client,
            cluster_id,
            peer_is_rr_client,
        ) {
            if let Some(trace) = target.trace() {
                let (code, detail) = rr_suppression_reason(
                    best.peer,
                    best.origin_type,
                    target_is_ebgp,
                    target_is_rr_client,
                    cluster_id,
                    peer_is_rr_client,
                );
                trace.push("rr_reflection", code, Stop, detail.to_string());
            }
            for &path_id in existing_path_ids {
                checkpoint();
                result.withdraw.push((*prefix, path_id));
            }
            return;
        }
        target.gate("rr_reflection", "rr_reflection", Pass, || {
            "iBGP split-horizon / RFC 4456 reflection rules permit this route".to_string()
        });

        // Sendable family check
        let family = prefix_family(prefix);
        if !sendable.is_some_and(|f| f.contains(&family)) {
            target.gate("family", "family_not_sendable", Stop, || {
                format!("peer cannot receive {} routes", family_label(family))
            });
            for &path_id in existing_path_ids {
                checkpoint();
                result.withdraw.push((*prefix, path_id));
            }
            return;
        }
        target.gate("family", "family", Pass, || {
            format!("peer negotiated {}", family_label(family))
        });

        // RFC 9494 §4.3: LLGR-stale best toward a non-LLGR eBGP peer is
        // suppressed (withdraw-if-present). See `llgr_stale_export_suppressed`.
        if super::llgr_stale_export_suppressed(
            best.status.is_llgr_stale(),
            best.communities(),
            family,
            target_is_ebgp,
            llgr,
        ) {
            target.gate("llgr", "llgr_stale_suppressed", Stop, || {
                "LLGR-stale route suppressed toward an eBGP peer that did not advertise the \
                 Long-Lived Graceful Restart capability for this family (RFC 9494 §4.4)"
                    .to_string()
            });
            for &path_id in existing_path_ids {
                checkpoint();
                result.withdraw.push((*prefix, path_id));
            }
            return;
        }
        target.gate("llgr", "llgr", Pass, || {
            super::llgr_stale_pass_detail(
                best.status.is_llgr_stale(),
                best.communities(),
                family,
                target_is_ebgp,
                llgr,
            )
        });

        // Outbound Route Filter check (RFC 5291): a peer-pushed prefix filter
        // applied *before* export policy. ORF denial is a silent withdraw —
        // not a policy denial — so it is deliberately not recorded in the
        // `policy_filtered` set or the export-policy counters.
        if let Some(filter) = orf_filter {
            if !filter.permits(prefix) {
                target.gate("orf", "orf_filtered", Stop, || {
                    "peer-pushed Outbound Route Filter (RFC 5291) does not permit this prefix"
                        .to_string()
                });
                for &path_id in existing_path_ids {
                    checkpoint();
                    result.withdraw.push((*prefix, path_id));
                }
                return;
            }
            target.gate("orf", "orf", Pass, || {
                "peer-pushed Outbound Route Filter (RFC 5291) permits this prefix".to_string()
            });
        } else {
            target.gate("orf", "orf", NotApplicable, || {
                "peer installed no Outbound Route Filter".to_string()
            });
        }

        // RFC 1997: NO_ADVERTISE is a pre-policy export restriction.
        // The group and private single-best paths share this body, so
        // both withdraw existing state before a policy can remove it.
        if super::no_advertise_export_suppressed(&best.attributes, interpret_rfc1997) {
            target.gate("no_advertise", "no_advertise_suppressed", Stop, || {
                super::no_advertise_stop_detail(
                    interpret_rfc1997,
                    "route carries NO_ADVERTISE and RFC 1997 forbids advertisement to any BGP peer",
                )
                .to_string()
            });
            for &path_id in existing_path_ids {
                checkpoint();
                result.withdraw.push((*prefix, path_id));
            }
            return;
        }
        // RFC 1997: NO_EXPORT/NO_EXPORT_SUBCONFED are the same pre-policy
        // source-route restriction toward an eBGP target in honor mode.
        // Deliberately no post-policy twin — policy-added NO_EXPORT is
        // delivered (see `no_export_export_suppressed`).
        if super::no_export_export_suppressed(best.communities(), target_is_ebgp, interpret_rfc1997)
        {
            target.gate("no_export", "no_export_suppressed", Stop, || {
                "route carries NO_EXPORT (or NO_EXPORT_SUBCONFED) and RFC 1997 forbids \
                     advertisement to an eBGP peer"
                    .to_string()
            });
            for &path_id in existing_path_ids {
                checkpoint();
                result.withdraw.push((*prefix, path_id));
            }
            return;
        }
        // RFC 7947 §2.3.2: route-server control communities on the SOURCE
        // route (pre-policy, like the RFC 1997 gates above) decide
        // per-target announcement. Active only for sessions with
        // `rs_control_communities` (the RS-side local ASN arrives via
        // `SetPeerRsControl`); group staging passes `None` here and
        // defers to the member-emit seams, which make the same
        // source-based decision from the captured source attributes.
        // Every other session keeps full transparency.
        if let (Some(rs_asn), (_, Some(peer_asn), _)) = (rs_control_asn, target.ctx_peer())
            && super::rs_control::rs_control_export_suppressed(
                best.communities(),
                best.large_communities(),
                rs_asn,
                peer_asn,
            )
        {
            target.gate("rs_control", "rs_control_suppressed", Stop, || {
                "route carries an RFC 7947 route-server control community that forbids \
                     announcing it toward this peer's ASN"
                    .to_string()
            });
            for &path_id in existing_path_ids {
                checkpoint();
                result.withdraw.push((*prefix, path_id));
            }
            return;
        }
        // Export policy check. Group staging passes no peer-context
        // fields: a chain that reads them disqualifies its peers from
        // grouping (`requires_peer_context`), so the verdict here is
        // target-independent by construction.
        let aspath_str = (export_pol.is_some_and(PolicyChain::requires_as_path_string)
            || ConditionalGate::requires_as_path_string(conditional))
        .then(|| memo.aspath_str(best));
        let ctx = single_best_policy_context(
            best,
            aspath_str.as_deref().unwrap_or(""),
            target.ctx_peer(),
        );
        // ADR-0137: conditional advertisement, last before the export
        // chain. Suppression is a silent withdraw like ORF, not a policy
        // denial: no `policy_filtered` record, no export counters.
        checkpoint();
        let conditional_verdict = ConditionalGate::evaluate(conditional, &ctx);
        if let Some(trace) = target.trace() {
            trace.gates.push(conditional_verdict.step());
        }
        if conditional_verdict.suppresses() {
            for &path_id in existing_path_ids {
                checkpoint();
                result.withdraw.push((*prefix, path_id));
            }
            return;
        }
        checkpoint();
        let (policy_result, evaluation) =
            target.evaluate_export_chain_in(export_pol, &ctx, conditional);
        checkpoint();
        target.record_eval(&evaluation, best.peer);
        if let Some(trace) = target.trace() {
            // Chain-default label for Permit; `<policy>:<term>` for an rpol
            // Deny, from the evaluating walk itself.
            trace.policy_label = trace.evaluated_label.take();
        }
        if policy_result.action != PolicyAction::Permit {
            if let Some(trace) = target.trace() {
                let label = trace.policy_label.clone().unwrap_or_default();
                let (code, message) =
                    export_deny_attribution(evaluation.matched_policy.as_deref(), &label);
                trace.push(
                    "export_policy",
                    code,
                    crate::update::ExportGateVerdict::Stop,
                    message,
                );
            }
            result.policy_filtered.push(PolicyFilteredRouteKey {
                target_peer: target.policy_filtered_target(),
                source_peer: best.peer,
                prefix: *prefix,
                path_id: best.path_id,
            });
            for &path_id in existing_path_ids {
                checkpoint();
                result.withdraw.push((*prefix, path_id));
            }
            return;
        }
        if let Some(trace) = target.trace() {
            // Record staged modifications only after the Permit above — a
            // denied route carries no modifications (mirrors the
            // per-client-best arm, which sets `explain.modifications`
            // after its own deny early-return).
            trace.modifications = super::effective_explain_modifications(
                policy_result.modifications.clone(),
                &mut trace.gates,
                best.status.is_llgr_stale(),
                best.communities(),
                family,
                target_is_ebgp,
                llgr,
            );
            match trace.policy_label.clone() {
                Some(label) => trace.push(
                    "export_policy",
                    "policy_permitted",
                    crate::update::ExportGateVerdict::Pass,
                    format!("export policy {label:?} permitted this route"),
                ),
                None => trace.push(
                    "export_policy",
                    "export_policy",
                    crate::update::ExportGateVerdict::NotApplicable,
                    "no export policy configured (default permit)".to_string(),
                ),
            }
        }

        // Apply export modifications to a clone. The pass-scoped memo
        // shares one post-modification attribute Arc across every
        // (route, peer) with the same source attribute set and equal
        // modifications; no-modification exports keep sharing the
        // source Arc as before.
        checkpoint();
        let (mut modified, nh_action) = memo.apply(best, &policy_result.modifications);
        checkpoint();
        modified.path_id = 0;

        // Export policy may add NO_ADVERTISE to an otherwise eligible
        // route. Enforce the resulting RFC 1997 state before committing
        // grouped or private Adj-RIB-Out state.
        if super::no_advertise_export_suppressed(&modified.attributes, interpret_rfc1997) {
            target.gate(
                "no_advertise",
                "no_advertise_policy_suppressed",
                Stop,
                || {
                    "export policy produced a route carrying NO_ADVERTISE; RFC 1997 forbids \
                     advertisement to any BGP peer"
                        .to_string()
                },
            );
            // Policy-added NO_ADVERTISE is a policy suppression: surface it
            // through the same policy-filtered accounting as the deny arm
            // above, matching the multipath body.
            result.policy_filtered.push(PolicyFilteredRouteKey {
                target_peer: target.policy_filtered_target(),
                source_peer: best.peer,
                prefix: *prefix,
                path_id: best.path_id,
            });
            for &path_id in existing_path_ids {
                checkpoint();
                result.withdraw.push((*prefix, path_id));
            }
            return;
        }

        // RFC 7947 §2.3.2 outbound actions for an enabled target: prepend
        // the announcing client's ASN toward this peer (`RS:101|102|103:*`,
        // decided on the source route like the suppression gate) and scrub
        // the control communities from the wire-bound attribute set
        // (post-policy, so policy-added control communities are scrubbed
        // too). Runs before the Adj-RIB-Out diff so advertised state and
        // re-announcement suppression see the final form.
        if let (Some(rs_asn), (_, Some(peer_asn), _)) = (rs_control_asn, target.ctx_peer()) {
            let prepend = super::rs_control::rs_control_prepend_count(
                best.large_communities(),
                rs_asn,
                peer_asn,
            );
            if super::rs_control::apply_rs_control_egress(&mut modified, rs_asn, prepend)
                && let Some(trace) = target.trace()
            {
                explain_control_prepend(&modified, &mut trace.gates);
            }
        }

        // RFC 9234 §5 egress enforcement belongs before the advertised-state
        // diff. Group staging and explain carry their group-uniform/local
        // role here; concrete peer staging has a central pre-commit backstop
        // in `try_send_and_commit_outbound_update` covering every selection
        // shape (single-best, ORR, Add-Path, and per-client-best).
        if super::otc_egress_blocked(&modified, target.local_role()) {
            target.gate("otc", "otc_egress_blocked", Stop, || {
                "route already carries Only-To-Customer and RFC 9234 forbids propagation toward this Provider, Peer, or Route Server"
                    .to_string()
            });
            target.record_otc_blocked(modified);
            for &path_id in existing_path_ids {
                checkpoint();
                result.withdraw.push((*prefix, path_id));
            }
            return;
        }
        if matches!(
            target.local_role(),
            Some(
                rustbgpd_wire::BgpRole::Customer
                    | rustbgpd_wire::BgpRole::Peer
                    | rustbgpd_wire::BgpRole::RouteServerClient
            )
        ) {
            target.gate("otc", "otc", Pass, || {
                "route carries no Only-To-Customer attribute that blocks this egress role"
                    .to_string()
            });
        } else {
            target.gate("otc", "otc", NotApplicable, || {
                "RFC 9234 OTC egress suppression does not apply to this local role".to_string()
            });
        }

        // `force` mode: bypass the AdjRibOut equality suppression so
        // currently-advertised routes re-emit even when the RIB-level
        // attribute set is unchanged. Used by RFC 8326 GShut toggle
        // where the wire change is applied in transport AFTER this
        // diff. Without `force` the dirty-peers resync would skip
        // every route that already lives in AdjRibOut, defeating the
        // whole point of `RefreshPeerOutbound`.
        let changed = force
            || rib_out.local_export_source(prefix, 0)
                != crate::adj_rib_out::LocalExportSource::from_route(best)
            || prior.route.is_none_or(|existing| {
                let old_action =
                    rib_out.next_hop_override_with_handle(prefix, modified.path_id, prior.handle);
                if matches!(target, super::ExportTarget::Group { .. }) {
                    return old_action != nh_action.as_ref()
                        || !super::routes_equal_for_target(existing, &modified, target_is_ebgp);
                }
                !unicast_routes_equal_for_profile(
                    existing,
                    old_action,
                    &modified,
                    nh_action.as_ref(),
                    target_is_ebgp,
                    target.explain_snapshot(),
                )
            });
        if let super::ExportTarget::Explain {
            trace, snapshot, ..
        } = target
        {
            trace.staged_next_hop = Some(explained_next_hop(
                &modified,
                nh_action.as_ref(),
                *snapshot,
                &mut trace.gates,
            ));
            trace.staged_path_id = modified.path_id;
            trace.suppressed_identical = !changed;
            if changed {
                trace.push(
                    "adj_rib_out",
                    "staged_announce",
                    crate::update::ExportGateVerdict::Pass,
                    if prior.route.is_some() {
                        "staged route differs from the advertised state — would re-announce"
                            .to_string()
                    } else {
                        "prefix not yet advertised to this peer — would announce".to_string()
                    },
                );
            } else {
                trace.push(
                    "adj_rib_out",
                    "already_advertised",
                    crate::update::ExportGateVerdict::Pass,
                    "identical route already advertised — Adj-RIB-Out in sync, no \
                     re-announcement; remote acceptance is not observable"
                        .to_string(),
                );
            }
        }
        if changed {
            checkpoint();
            result.record_local_source(best, modified.path_id);
            result.push_unicast(modified, nh_action, None);
        }

        // Clean up any stale multi-path entries if this prefix was previously
        // advertised via Add-Path and is now single-best.
        for &path_id in existing_path_ids {
            checkpoint();
            if path_id != 0 {
                result.withdraw.push((*prefix, path_id));
            }
        }
    }

    /// RFC 9107 ORR single-best distribution for one prefix to one peer
    /// bound to a *resolved* vantage.
    ///
    /// The best is NOT the Loc-RIB best: the candidate set is collected
    /// and filtered per target peer exactly like
    /// [`Self::distribute_multipath_prefix_with_checkpoint`] (all Adj-RIB-Ins, split
    /// horizon, iBGP/RR suppression), then the winner is picked with
    /// [`crate::best_path::ranked_cmp_orr`] using the vantage's SPF
    /// cost to each candidate's `NEXT_HOP`. The export tail (policy,
    /// modifications, Adj-RIB-Out diff) mirrors
    /// [`Self::distribute_single_best_prefix`].
    ///
    /// Deliberately NO per-(vantage, prefix) winner memo — it would be
    /// unsound: the candidate set is per-target-peer (split horizon and
    /// RR suppression drop different routes for different targets), so a
    /// memoized winner could be a route the next target must never
    /// receive. The `SpfResult`'s internal NH-cost LRU is the sound
    /// cache.
    #[expect(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        clippy::fn_params_excessive_bools,
        reason = "ORR export keeps peer, policy, and Adj-RIB-Out diff state together"
    )]
    pub(in crate::manager) fn distribute_orr_best_prefix_with_checkpoint(
        ribs: &HashMap<PeerId, AdjRibIn>,
        prefix_peers: &UnicastPrefixPeers,
        ranking: ValidationRanking,
        rib_out: &AdjRibOut,
        peer_is_rr_client: &HashMap<PeerId, bool>,
        orr_topology: &crate::orr::OrrTopology,
        orr_spf: &crate::orr::SpfResult,
        prefix: &Prefix,
        local_only: bool,
        target_peer: PeerId,
        target_peer_asn: Option<u32>,
        target_peer_group: Option<&str>,
        target_is_ebgp: bool,
        interpret_rfc1997: Rfc1997Export,
        rs_control_asn: Option<u32>,
        target_is_rr_client: bool,
        cluster_id: Option<Ipv4Addr>,
        sendable: Option<&Vec<(Afi, Safi)>>,
        llgr: Option<&Vec<(Afi, Safi)>>,
        export_pol: Option<&PolicyChain>,
        orf_filter: Option<&crate::orf::OrfFilterSet>,
        conditional: Option<&crate::manager::conditional_advertisement::ConditionalGate>,
        memo: &mut super::ExportMemo,
        metrics: &BgpMetrics,
        policy_stats: &mut NeighborPolicyStats,
        target_peer_label: &str,
        result: &mut UnicastDistributionResult,
        force: bool,
        checkpoint: &mut impl FnMut(),
    ) {
        use crate::best_path::ranked_cmp_orr;

        let existing_path_ids = rib_out.path_ids_for_prefix(prefix);

        // Sendable family check
        let family = prefix_family(prefix);
        if !sendable.is_some_and(|f| f.contains(&family)) {
            for &path_id in &existing_path_ids {
                checkpoint();
                result.withdraw.push((*prefix, path_id));
            }
            return;
        }

        // Outbound Route Filter check (RFC 5291): silent withdraw, not a
        // policy denial — see `distribute_single_best_prefix`.
        if orf_filter.is_some_and(|f| !f.permits(prefix)) {
            for &path_id in &existing_path_ids {
                checkpoint();
                result.withdraw.push((*prefix, path_id));
            }
            return;
        }

        // Collect all candidates across all Adj-RIB-In entries —
        // verbatim the multipath collector's per-target filter set.
        // Shared with the ORR explain path (`explain_single_best_prefix`)
        // so explain ranks exactly what distribution ranks.
        checkpoint();
        let candidates = orr_candidates_with_checkpoint(
            ribs,
            prefix_peers,
            peer_is_rr_client,
            prefix,
            local_only,
            Some(target_peer),
            target_is_ebgp,
            target_is_rr_client,
            cluster_id,
            checkpoint,
        );

        // Per-vantage best (RFC 9107): the vantage's interior cost to
        // each NEXT_HOP breaks ties between step 5 and step 5.5.
        let Some(best) = candidates.into_iter().min_by(|a, b| {
            checkpoint();
            ranked_cmp_orr(
                a,
                b,
                orr_spf.cost_to(orr_topology, a.next_hop),
                orr_spf.cost_to(orr_topology, b.next_hop),
                ranking,
            )
        }) else {
            for &path_id in &existing_path_ids {
                checkpoint();
                result.withdraw.push((*prefix, path_id));
            }
            return;
        };

        // RFC 9494 §4.3: a per-vantage winner can only be LLGR-stale when
        // every surviving candidate is (LLGR ranks below ordinary GR in the
        // comparator), so gating the winner suppresses exactly the
        // stale-only case toward a non-LLGR eBGP peer.
        if super::llgr_stale_export_suppressed(
            best.status.is_llgr_stale(),
            best.communities(),
            family,
            target_is_ebgp,
            llgr,
        ) {
            for &path_id in &existing_path_ids {
                checkpoint();
                result.withdraw.push((*prefix, path_id));
            }
            return;
        }

        // RFC 1997: select the per-vantage winner first, then suppress
        // that winner before policy. ORR does not fall back to its
        // runner-up merely because the selected best is NO_ADVERTISE.
        if super::no_advertise_export_suppressed(&best.attributes, interpret_rfc1997) {
            for &path_id in &existing_path_ids {
                checkpoint();
                result.withdraw.push((*prefix, path_id));
            }
            return;
        }
        // RFC 1997: NO_EXPORT winner toward an eBGP target in honor mode
        // — same winner-first placement, no runner-up fallback.
        if super::no_export_export_suppressed(best.communities(), target_is_ebgp, interpret_rfc1997)
        {
            for &path_id in &existing_path_ids {
                checkpoint();
                result.withdraw.push((*prefix, path_id));
            }
            return;
        }

        let control = rs_control_asn.zip(target_peer_asn);
        if let Some((rs_asn, peer_asn)) = control
            && super::rs_control::rs_control_export_suppressed(
                best.communities(),
                best.large_communities(),
                rs_asn,
                peer_asn,
            )
        {
            for &path_id in &existing_path_ids {
                checkpoint();
                result.withdraw.push((*prefix, path_id));
            }
            return;
        }

        // Export policy check — same tail as `distribute_single_best_prefix`.
        let aspath_str = (export_pol.is_some_and(PolicyChain::requires_as_path_string)
            || ConditionalGate::requires_as_path_string(conditional))
        .then(|| memo.aspath_str(best));
        let aspath_len = best.as_path().map_or(0, rustbgpd_wire::AsPath::len);
        let origin_asn = best.as_path().and_then(rustbgpd_wire::AsPath::origin_asn);
        let ctx = RouteContext {
            prefix: Some(*prefix),
            next_hop: Some(best.next_hop),
            extended_communities: best.extended_communities(),
            communities: best.communities(),
            large_communities: best.large_communities(),
            as_path_str: aspath_str.as_deref().unwrap_or(""),
            as_path: best.as_path(),
            as_path_len: aspath_len,
            origin_asn,
            validation_state: best.validation_state,
            aspa_state: best.aspa_state,
            peer_address: Some(target_peer.addr()),
            peer_asn: target_peer_asn,
            peer_group: target_peer_group,
            route_type: Some(route_type(best.origin_type)),
            family: Some(unicast_route_family(prefix)),
            evpn_route_type: None,
            local_pref: best.local_pref_attr(),
            med: best.med_attr(),
        };
        // ADR-0137: conditional advertisement, last before the export chain;
        // a silent withdraw. Like RFC 1997 above, ORR does not fall back to
        // its runner-up when the per-vantage winner is suppressed.
        checkpoint();
        if ConditionalGate::evaluate(conditional, &ctx).suppresses() {
            for &path_id in &existing_path_ids {
                checkpoint();
                result.withdraw.push((*prefix, path_id));
            }
            return;
        }
        checkpoint();
        let (policy_result, evaluation) =
            ConditionalGate::evaluate_export(conditional, export_pol, &ctx);
        checkpoint();
        record_export_policy_eval(metrics, policy_stats, target_peer_label, &evaluation);
        if policy_result.action != PolicyAction::Permit {
            result.policy_filtered.push(PolicyFilteredRouteKey {
                target_peer,
                source_peer: best.peer,
                prefix: *prefix,
                path_id: best.path_id,
            });
            for &path_id in &existing_path_ids {
                checkpoint();
                result.withdraw.push((*prefix, path_id));
            }
            return;
        }

        // Apply export modifications to a clone — the pass-scoped memo
        // shares one post-modification attribute Arc across every
        // (route, peer) with the same source attrs and equal
        // modifications. NOTE: this is NOT the per-(vantage, prefix)
        // winner memo the doc comment above rejects — the key here is
        // (source attribute identity, modifications value), which is
        // independent of which candidate won.
        checkpoint();
        let (mut modified, nh_action) = memo.apply(best, &policy_result.modifications);
        checkpoint();
        modified.path_id = 0;

        if super::no_advertise_export_suppressed(&modified.attributes, interpret_rfc1997) {
            // Policy-added NO_ADVERTISE is a policy suppression: record the
            // policy-filtered entry, matching the multipath and single-best
            // bodies.
            result.policy_filtered.push(PolicyFilteredRouteKey {
                target_peer,
                source_peer: best.peer,
                prefix: *prefix,
                path_id: best.path_id,
            });
            for &path_id in &existing_path_ids {
                checkpoint();
                result.withdraw.push((*prefix, path_id));
            }
            return;
        }

        if control.is_some() {
            super::rs_control::rs_control_route_rewrite(
                &mut modified,
                best.large_communities(),
                control,
            );
        }

        // `force` semantics as in `distribute_single_best_prefix`.
        let changed = force
            || rib_out.local_export_source(prefix, 0)
                != crate::adj_rib_out::LocalExportSource::from_route(best)
            || rib_out.get(prefix, 0).is_none_or(|existing| {
                !unicast_routes_equal_for_profile(
                    existing,
                    rib_out.next_hop_override(prefix, modified.path_id),
                    &modified,
                    nh_action.as_ref(),
                    target_is_ebgp,
                    None,
                )
            });
        if changed {
            checkpoint();
            result.record_local_source(best, modified.path_id);
            result.push_unicast(modified, nh_action, None);
        }

        // Clean up any stale multi-path entries if this prefix was
        // previously advertised via Add-Path and is now single-best.
        for &path_id in &existing_path_ids {
            checkpoint();
            if path_id != 0 {
                result.withdraw.push((*prefix, path_id));
            }
        }
    }
}

/// Outbound Add-Path keys for one prefix.
///
/// RFC 7911 path identifiers only distinguish paths; the peer chooses among
/// them by attributes. Rank therefore only decides which N paths are sent,
/// never their keys. The transport sends an envelope's withdraw-phase UPDATE
/// first and then one UPDATE per attribute set, so renumbering by rank could
/// leave the peer without a prefix's last blackhole between UPDATEs: moving
/// an RTBH path is a withdrawal before its re-announcement, and an ordinary
/// path announced over the RTBH path's key lands before the RTBH path's new
/// key. The plan keeps every key that can stay and lands each change as an
/// in-place replacement where it can:
///
/// - a path already on the wire keeps its key: a local injection by its
///   source path ID, a received path by its source peer and inbound path ID;
/// - a path that newly blackholes (deferral-exempt, or carrying BLACKHOLE
///   after export policy; local or received) first takes over a departing
///   blackhole row's key, so one blackhole replaces another in place; then
///   its own row's key; then a key a departing row frees, lowest first;
///   then the lowest unused key;
/// - a path that stops blackholing keeps its key unless a newly
///   blackholing path took it over first;
/// - a new key is allocated only while every row that stays (assigned,
///   frozen, or a later path's own row) fits the send limit;
/// - any other new path takes a freed key, lowest first, then the lowest
///   unused key.
///
/// A path blackholes for the plan only if the commit will send it. The RFC
/// 9234 OTC gate's drops never count. Nor, while the wire holds a blackhole
/// row, does a path the session's exact encoder rejects (an UPDATE over the
/// receiver's message ceiling, say): the commit drops it and owes its key's
/// previous row a withdrawal, which the transport sends before the sendable
/// replacement's announcement.
///
/// During a selection hold the candidate set holds only exempt local paths,
/// and a frozen row (received, or an ordinary injection still present) keeps
/// its key: the hold preserves what each session already admitted, and an
/// RTBH path on its own key is already effective, so renumbering would only
/// churn the peer and drop a valid path it is waiting on. The one exception
/// is the send budget: when a new RTBH path finds no other key within the
/// limit, it replaces a frozen row in place, since a blackhole outranks a
/// frozen path.
pub(in crate::manager) struct AddPathKeys {
    /// Local rows, sorted by source path ID.
    local_held: smallvec::SmallVec<[HeldLocalKey; 4]>,
    /// Received rows outside a hold, sorted by (peer, inbound path ID, key).
    peer_held: smallvec::SmallVec<[HeldPeerKey; 4]>,
    /// Keys whose row is leaving, each pool sorted ascending and consumed
    /// from `*_next`: blackhole rows whose intent left, then other rows.
    departing_exempt: smallvec::SmallVec<[u32; 4]>,
    /// Departing blackhole keys already taken, aligned with
    /// `departing_exempt` once it is sorted: a demoted path reclaims its own
    /// key out of order, so taking marks rather than removes.
    departing_taken: smallvec::SmallVec<[bool; 4]>,
    departing_exempt_next: usize,
    free: smallvec::SmallVec<[u32; 4]>,
    free_next: usize,
    /// Ordinary keys a promoted path left behind for an RTBH key.
    late_free: smallvec::SmallVec<[u32; 4]>,
    /// Frozen keys, only ever set during a hold; displaced from the top.
    /// A set, so a promoted path's own row joins in logarithmic time
    /// however many frozen keys sit above it.
    frozen: std::collections::BTreeSet<u32>,
    /// Every key on the wire, sorted ascending, and the fresh-key cursor.
    occupied: smallvec::SmallVec<[u32; 8]>,
    occupied_next: usize,
    next: u32,
    /// Keys this plan assigned, sorted once planning ends.
    assigned: smallvec::SmallVec<[u32; 8]>,
    /// Keys of the wire's blackholing rows, ascending; debug builds only,
    /// for the plan's invariant check.
    blackhole_keys: smallvec::SmallVec<[u32; 4]>,
    /// Some staged path blackholes; for the invariant check.
    any_blackholing: bool,
    /// The wire holds a blackholing row, so a key handover can unblackhole
    /// the prefix; only then do staged paths need an exact-export probe.
    wire_blackholes: bool,
    /// Wire rows a staged path kept; when every wire row is kept nothing is
    /// withdrawn.
    kept: usize,
    hold: bool,
}

/// A received row on the wire, by its source peer and inbound path ID.
#[derive(Clone, Copy)]
struct HeldPeerKey {
    peer: PeerId,
    /// Inbound path ID of the source route holding this wire key (`0` when
    /// inbound ID is 0 or not recorded).
    source_path_id: u32,
    key: u32,
    /// The row carries BLACKHOLE.
    blackholing: bool,
    taken: bool,
}

/// A local row on the wire, by the injection it carries.
#[derive(Clone, Copy)]
struct HeldLocalKey {
    source: u32,
    key: u32,
    /// The row blackholes: its source was deferral-exempt, or the row
    /// carries BLACKHOLE after export policy.
    blackholing: bool,
    /// An ordinary injection still present during a hold: its row stays
    /// frozen unless this pass stages the injection.
    frozen: bool,
    taken: bool,
}

impl AddPathKeys {
    /// The wire's keys for `prefix`, classified only by the row each
    /// carries, so the plan costs the wire's size, not the candidates'.
    pub(in crate::manager) fn new(
        rib_out: &AdjRibOut,
        prefix: &Prefix,
        hold: bool,
        ribs: &HashMap<PeerId, AdjRibIn>,
        checkpoint: &mut impl FnMut(),
    ) -> Self {
        let mut keys = Self {
            local_held: smallvec::SmallVec::new(),
            peer_held: smallvec::SmallVec::new(),
            departing_exempt: smallvec::SmallVec::new(),
            departing_taken: smallvec::SmallVec::new(),
            departing_exempt_next: 0,
            free: smallvec::SmallVec::new(),
            free_next: 0,
            late_free: smallvec::SmallVec::new(),
            frozen: std::collections::BTreeSet::new(),
            occupied: smallvec::SmallVec::new(),
            occupied_next: 0,
            next: 1,
            assigned: smallvec::SmallVec::new(),
            blackhole_keys: smallvec::SmallVec::new(),
            any_blackholing: false,
            wire_blackholes: false,
            kept: 0,
            hold,
        };
        // Only a hold freezes rows, by whether their injection is present.
        let local = if hold { ribs.get(&LOCAL_PEER) } else { None };
        // One prefix-index probe; a stored row's path ID is its key, and
        // only a local row needs its provenance looked up.
        for (route, received_source) in rib_out.iter_prefix_with_received_source(prefix) {
            checkpoint();
            let path_id = route.path_id;
            keys.occupied.push(path_id);
            let source = if route.peer == LOCAL_PEER {
                rib_out.local_export_source(prefix, path_id)
            } else {
                None
            };
            let carries_blackhole = route
                .communities()
                .contains(&rustbgpd_wire::COMMUNITY_BLACKHOLE);
            let blackholes =
                carries_blackhole || source.is_some_and(|source| source.deferral_exempt);
            keys.wire_blackholes |= blackholes;
            if cfg!(debug_assertions) && blackholes {
                keys.blackhole_keys.push(path_id);
            }
            if let Some(source) = source {
                keys.local_held.push(HeldLocalKey {
                    source: source.path_id,
                    key: path_id,
                    blackholing: source.deferral_exempt || carries_blackhole,
                    // The freeze backstop keeps an ordinary injection's row
                    // by its source's deferral eligibility.
                    frozen: hold
                        && !source.deferral_exempt
                        && local.is_some_and(|rib| rib.get(prefix, source.path_id).is_some()),
                    taken: false,
                });
            } else if hold {
                keys.frozen.insert(path_id);
            } else if route.peer != LOCAL_PEER {
                keys.peer_held.push(HeldPeerKey {
                    peer: route.peer,
                    source_path_id: received_source,
                    key: path_id,
                    blackholing: carries_blackhole,
                    taken: false,
                });
            } else {
                keys.free.push(path_id);
            }
        }
        keys.local_held.sort_unstable_by_key(|held| held.source);
        keys.peer_held
            .sort_unstable_by_key(|held| (held.peer, held.source_path_id, held.key));
        keys
    }

    fn take_lowest(pool: &[u32], next: &mut usize) -> Option<u32> {
        let key = pool.get(*next).copied()?;
        *next += 1;
        Some(key)
    }

    /// Whether a path may keep its own key: not when a newly blackholing
    /// path already took it over from the departing pool.
    fn claim(&mut self, own: u32) -> bool {
        match self.departing_exempt.binary_search(&own) {
            Ok(at) => !std::mem::replace(&mut self.departing_taken[at], true),
            Err(_) => true,
        }
    }

    /// The lowest departing blackhole key not yet taken.
    fn take_departing(&mut self, checkpoint: &mut impl FnMut()) -> Option<u32> {
        while self
            .departing_taken
            .get(self.departing_exempt_next)
            .is_some_and(|&taken| taken)
        {
            checkpoint();
            self.departing_exempt_next += 1;
        }
        let key = self
            .departing_exempt
            .get(self.departing_exempt_next)
            .copied()?;
        self.departing_taken[self.departing_exempt_next] = true;
        self.departing_exempt_next += 1;
        Some(key)
    }

    /// The lowest key neither on the wire nor assigned by this plan.
    fn fresh(&mut self, checkpoint: &mut impl FnMut()) -> u32 {
        loop {
            checkpoint();
            while self
                .occupied
                .get(self.occupied_next)
                .is_some_and(|&key| key < self.next)
            {
                self.occupied_next += 1;
            }
            if self.occupied.get(self.occupied_next) == Some(&self.next) {
                self.next += 1;
                continue;
            }
            let key = self.next;
            self.next += 1;
            return key;
        }
    }

    /// Keys for the staged candidates, in rank order, each with its
    /// [`Self::plan_class`]; see the type's plan.
    pub(in crate::manager) fn assign_all(
        &mut self,
        staged: &[(&crate::route::Route, Option<bool>)],
        limit: usize,
        checkpoint: &mut impl FnMut(),
    ) -> smallvec::SmallVec<[u32; 8]> {
        // Planned keys start at 1, so 0 marks a path not yet keyed.
        let mut keys: smallvec::SmallVec<[u32; 8]> = smallvec::smallvec![0; staged.len()];
        let mut changing: smallvec::SmallVec<[(bool, Option<u32>); 4]> = smallvec::SmallVec::new();
        let mut changing_at: smallvec::SmallVec<[usize; 4]> = smallvec::SmallVec::new();
        for (index, &(route, class)) in staged.iter().enumerate() {
            checkpoint();
            let (blackholing, kept) = self.keep_class(route, class);
            match kept {
                Ok(key) => keys[index] = key,
                Err(own) => {
                    changing.push((blackholing, own));
                    changing_at.push(index);
                }
            }
        }
        let changed = self.assign_changed(&changing, limit, checkpoint);
        for (&index, key) in changing_at.iter().zip(changed) {
            keys[index] = key;
        }
        debug_assert!(keys.iter().all(|&key| key != 0));
        keys
    }

    /// The key a staged path keeps, called in rank order before
    /// [`Self::assign_changed`]: a local path's row by source path ID, a
    /// received path by peer and inbound path ID. `Err` carries the path's
    /// own row's key when it changed class, `None` when it holds no row; its
    /// key is planned once every staged path has been seen.
    pub(in crate::manager) fn keep(
        &mut self,
        route: &crate::route::Route,
        blackholing: bool,
    ) -> Result<u32, Option<u32>> {
        self.any_blackholing |= blackholing;
        let (key, was) = if route.peer == LOCAL_PEER {
            let at = self.held_local(route.path_id, blackholing).ok_or(None)?;
            self.local_held[at].taken = true;
            (self.local_held[at].key, self.local_held[at].blackholing)
        } else {
            let at = self
                .held_peer(route.peer, route.path_id, blackholing)
                .ok_or(None)?;
            self.peer_held[at].taken = true;
            (self.peer_held[at].key, self.peer_held[at].blackholing)
        };
        if was == blackholing {
            self.assigned.push(key);
            self.kept += 1;
            Ok(key)
        } else {
            // A path changing class may swap keys: a newly blackholing one
            // may take over a departing blackhole key, and a demoted one's
            // blackhole key goes to a newly blackholing path first.
            if was {
                self.departing_exempt.push(key);
            }
            Err(Some(key))
        }
    }

    /// Keys for the staged paths [`Self::keep`] refused, given in rank
    /// order as (blackholing, own key) and returned in that order; see the
    /// type's plan. Call once, after every staged path went through `keep`.
    pub(in crate::manager) fn assign_changed(
        &mut self,
        changing: &[(bool, Option<u32>)],
        limit: usize,
        checkpoint: &mut impl FnMut(),
    ) -> smallvec::SmallVec<[u32; 4]> {
        let mut keys: smallvec::SmallVec<[u32; 4]> = smallvec::smallvec![0; changing.len()];
        // Steady state: every wire row kept by its own path, nothing new.
        if !changing.is_empty() || self.kept < self.local_held.len() + self.peer_held.len() {
            self.plan_changes(changing, limit, &mut keys, checkpoint);
        }
        self.assigned.sort_unstable();
        self.debug_assert_keeps_a_blackhole_key();
        keys
    }

    fn plan_changes(
        &mut self,
        changing: &[(bool, Option<u32>)],
        limit: usize,
        keys: &mut smallvec::SmallVec<[u32; 4]>,
        checkpoint: &mut impl FnMut(),
    ) {
        // Rows whose source is not staged this pass are leaving, unless
        // frozen.
        for held in &self.local_held {
            if held.taken {
                continue;
            }
            if held.frozen {
                self.frozen.insert(held.key);
            } else if held.blackholing {
                self.departing_exempt.push(held.key);
            } else {
                self.free.push(held.key);
            }
        }
        for held in self.peer_held.iter().filter(|held| !held.taken) {
            if held.blackholing {
                self.departing_exempt.push(held.key);
            } else {
                self.free.push(held.key);
            }
        }
        self.departing_exempt.sort_unstable();
        self.departing_taken = smallvec::smallvec![false; self.departing_exempt.len()];
        self.free.sort_unstable();
        // Blackholing paths first, so a departing blackhole key goes to a
        // new blackholing path before any ordinary path could take it; a
        // demoted path then reclaims its own blackhole key before any new
        // ordinary path could take it from the departing pool; rank order
        // within each class.
        let mut order: smallvec::SmallVec<[usize; 4]> = (0..changing.len()).collect();
        order.sort_by_key(|&index| {
            let (blackholing, own) = changing[index];
            (!blackholing, blackholing || own.is_none(), index)
        });
        // A changing path's own row stays until it is planned, so it is
        // reserved against the send limit.
        let mut reserved = changing.iter().filter(|(_, own)| own.is_some()).count();
        for index in order {
            checkpoint();
            let (blackholing, own) = changing[index];
            reserved -= usize::from(own.is_some());
            let key = self.changed_key(blackholing, own, limit, reserved, checkpoint);
            keys[index] = key;
            self.assigned.push(key);
        }
    }

    /// Whether the plan kept every wire row, so nothing is withdrawn.
    pub(in crate::manager) fn all_kept(&self) -> bool {
        self.kept == self.occupied.len()
    }

    /// A staged path's class for the plan: `Some(blackholing)`, or `None`
    /// for a blackholing path the session's exact encoder rejects while the
    /// wire holds a blackhole row (see the type's plan). `sendable` probes
    /// that path and runs only then, so a prefix with no blackhole row on
    /// the wire does no exact-export work here.
    pub(in crate::manager) fn plan_class(
        &self,
        blackholing: bool,
        sendable: impl FnOnce() -> bool,
    ) -> Option<bool> {
        (!(blackholing && self.wire_blackholes) || sendable()).then_some(blackholing)
    }

    /// [`Self::keep`] for a path of class `class`: a rejected path (`None`)
    /// never announces, so it holds no row, neither its own nor a same-peer
    /// sibling's, and is planned as a new ordinary path, taking only keys
    /// whose rows are leaving or are new.
    pub(in crate::manager) fn keep_class(
        &mut self,
        route: &crate::route::Route,
        class: Option<bool>,
    ) -> (bool, Result<u32, Option<u32>>) {
        match class {
            Some(blackholing) => (blackholing, self.keep(route, blackholing)),
            None => (false, Err(None)),
        }
    }

    /// The withdraw phase goes first, so a plan that withdrew every
    /// blackholing row on the wire while it still sent one would leave the
    /// prefix unblackholed until the announcement. The class handoff keeps
    /// a blackholing key whenever the plan keeps a blackholing row; only a
    /// local row without export provenance could break that, and staging
    /// records provenance for every local row it commits.
    fn debug_assert_keeps_a_blackhole_key(&self) {
        debug_assert!(
            self.blackhole_keys.is_empty()
                || !self.any_blackholing
                || self.blackhole_keys.iter().any(|key| {
                    self.assigned.binary_search(key).is_ok() || self.frozen.contains(key)
                }),
            "the plan withdraws every blackholing key {:?} while it keeps a blackholing row",
            self.blackhole_keys
        );
    }

    /// The received row `(peer, source)` holds.
    fn held_peer(&self, peer: PeerId, source: u32, blackholing: bool) -> Option<usize> {
        let first = self
            .peer_held
            .partition_point(|held| (held.peer, held.source_path_id) < (peer, source));
        let run = self.peer_held[first..]
            .iter()
            .take_while(|held| held.peer == peer && held.source_path_id == source)
            .count();
        (first..first + run)
            .find(|&at| !self.peer_held[at].taken && self.peer_held[at].blackholing == blackholing)
            .or_else(|| (first..first + run).find(|&at| !self.peer_held[at].taken))
    }

    /// The local row `source` holds. During a hold one source may hold two
    /// rows, its RTBH row and the frozen ordinary row it left: prefer the
    /// row of its current class.
    fn held_local(&self, source: u32, blackholing: bool) -> Option<usize> {
        let first = self.local_held.partition_point(|held| held.source < source);
        let rows = self.local_held[first..]
            .iter()
            .take_while(|held| held.source == source)
            .count();
        (rows > 0).then(|| {
            (first..first + rows)
                .find(|&at| self.local_held[at].blackholing == blackholing)
                .unwrap_or(first)
        })
    }

    /// The key for a path without one it keeps; `own` is its row's key
    /// when it changed class, and `reserved` counts later paths' own rows.
    fn changed_key(
        &mut self,
        blackholing: bool,
        own: Option<u32>,
        limit: usize,
        reserved: usize,
        checkpoint: &mut impl FnMut(),
    ) -> u32 {
        if let Some(key) = blackholing
            .then(|| self.take_departing(checkpoint))
            .flatten()
        {
            // The path's own ordinary row, if any, leaves instead; during a
            // hold the freeze backstop keeps it, so it stays frozen.
            if let Some(own) = own {
                if self.hold {
                    self.frozen.insert(own);
                } else {
                    self.late_free.push(own);
                }
            }
            key
        } else if let Some(key) = own.filter(|&own| self.claim(own)) {
            key
        } else if let Some(key) = Self::take_lowest(&self.free, &mut self.free_next) {
            key
        } else if let Some(key) = self.late_free.pop() {
            key
        } else if let Some(key) = self.take_departing(checkpoint) {
            key
        } else if self.assigned.len() + self.frozen.len() + reserved >= limit
            && let Some(key) = self.frozen.pop_last()
        {
            key
        } else {
            self.fresh(checkpoint)
        }
    }

    /// Whether the residue pass withdraws this wire key.
    pub(in crate::manager) fn withdrawable(&self, path_id: u32) -> bool {
        self.assigned.binary_search(&path_id).is_err() && !self.frozen.contains(&path_id)
    }
}

/// Whether the session's exact encoder sends `modified` (the post-policy
/// form of `candidate`) as live staging stages it, after RFC 7947 route
/// server control egress when `rs_control` is `(rs_asn, peer_asn)`; live
/// staging passes `None` since it has already applied the egress. Without a
/// snapshot the commit refuses the whole envelope, so nothing is known to be
/// rejected.
pub(in crate::manager) fn exact_exportable(
    snapshot: Option<&dyn crate::update::ExactExportSnapshot>,
    candidate: &crate::route::Route,
    modified: &crate::route::Route,
    rs_control: Option<(u32, u32)>,
    next_hop_override: Option<&rustbgpd_policy::NextHopAction>,
) -> bool {
    let Some(snapshot) = snapshot else {
        return true;
    };
    let probe = |route: &crate::route::Route| {
        snapshot
            .probe_announcement(crate::update::ExactExportCandidate::Unicast {
                route,
                next_hop_override,
            })
            .is_ok()
    };
    if rs_control.is_some() {
        let mut egress = modified.clone();
        super::rs_control::rs_control_route_rewrite(
            &mut egress,
            candidate.large_communities(),
            rs_control,
        );
        probe(&egress)
    } else {
        probe(modified)
    }
}

/// Whether a staged path blackholes its prefix: deferral-exempt, or
/// carrying BLACKHOLE after export policy, and not blocked by the RFC 9234
/// OTC egress gate, which drops it after planning. A blocked row taking a
/// departing blackhole key would have that key withdrawn ahead of the
/// sendable blackholing row's announcement.
pub(in crate::manager) fn blackholing(
    candidate: &crate::route::Route,
    modified: &crate::route::Route,
    local_role: Option<rustbgpd_wire::BgpRole>,
) -> bool {
    (unicast_deferral_exempt(candidate)
        || modified
            .communities()
            .contains(&rustbgpd_wire::COMMUNITY_BLACKHOLE))
        && !super::otc_egress_blocked(modified, local_role)
}

/// Stage one Add-Path or per-client-best row when it differs from what the
/// Adj-RIB-Out holds at its key. `force` bypasses the equality check — see
/// `distribute_single_best_prefix` for the `GShut` rationale.
#[expect(
    clippy::too_many_arguments,
    reason = "one staged row with its key, policy action and diff target"
)]
fn stage_multipath_row(
    rib_out: &AdjRibOut,
    prefix: &Prefix,
    candidate: &crate::route::Route,
    modified: crate::route::Route,
    nh_action: Option<rustbgpd_policy::NextHopAction>,
    force: bool,
    target_is_ebgp: bool,
    out: &mut UnicastDistributionResult,
    checkpoint: &mut impl FnMut(),
) {
    let received_source =
        (candidate.peer != LOCAL_PEER && modified.path_id != 0).then_some(candidate.path_id);
    let changed = force
        || rib_out.local_export_source(prefix, modified.path_id)
            != crate::adj_rib_out::LocalExportSource::from_route(candidate)
        || received_source.is_some_and(|source| {
            rib_out.received_export_source(prefix, modified.path_id) != source
        })
        || rib_out
            .get(prefix, modified.path_id)
            .is_none_or(|existing| {
                !unicast_routes_equal_for_profile(
                    existing,
                    rib_out.next_hop_override(prefix, modified.path_id),
                    &modified,
                    nh_action.as_ref(),
                    target_is_ebgp,
                    None,
                )
            });
    if changed {
        checkpoint();
        out.record_local_source(candidate, modified.path_id);
        out.push_unicast(modified, nh_action, received_source);
    }
}

/// Common first-permitted walk over ranked candidates. The release owner
/// retains its progress when a prefix has more paths than one poll can visit.
#[derive(Default)]
pub(super) struct PcbWalk {
    stage: PerClientBestPrefixStage,
    winner_source: Option<PeerId>,
    clean_sources: smallvec::SmallVec<[PeerId; 2]>,
    suppressible_seen: bool,
    // Two distinct unconditional sources settle every member's pre-OTC diagnostic.
    diagnostic_sources: smallvec::SmallVec<[PeerId; 2]>,
    needs_diagnostic_list: bool,
    fallback: crate::manager::update_groups::release_fallback::FallbackRows,
}

impl PcbWalk {
    pub(super) fn retire_first_group_rows(&mut self, budget: &mut usize) -> bool {
        self.fallback.retire_first_pcb_rows(budget)
    }

    #[expect(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        reason = "one ranked candidate updates the common winner, policy and fallback projection"
    )]
    pub(super) fn consume(
        &mut self,
        candidate: &crate::route::Route,
        advertised: Option<(&AdjRibOut, Option<&crate::adj_rib_out::PrefixLookup<'_>>)>,
        prefix: &Prefix,
        group_local_role: Option<rustbgpd_wire::BgpRole>,
        interpret_rfc1997: Rfc1997Export,
        export_pol: Option<&PolicyChain>,
        needs_as_path_string: bool,
        memo: &mut super::ExportMemo,
        evals: &mut GroupEvalAccumulator,
        out: &mut UnicastDistributionResult<(PolicyFilteredRouteKey, Option<PolicyLabel>)>,
        otc_blocked: &mut Vec<crate::route::Route>,
        checkpoint: &mut impl FnMut(),
    ) -> bool {
        #[cfg(test)]
        crate::manager::slice_timing::record_work("first_pcb_consumed", 1);
        checkpoint();
        if self.clean_sources.contains(&candidate.peer) {
            return false;
        }
        let aspath_str = needs_as_path_string.then(|| memo.aspath_str(candidate));
        let aspath_len = candidate.as_path().map_or(0, rustbgpd_wire::AsPath::len);
        let origin_asn = candidate
            .as_path()
            .and_then(rustbgpd_wire::AsPath::origin_asn);
        let ctx = RouteContext {
            prefix: Some(*prefix),
            next_hop: Some(candidate.next_hop),
            extended_communities: candidate.extended_communities(),
            communities: candidate.communities(),
            large_communities: candidate.large_communities(),
            as_path_str: aspath_str.as_deref().unwrap_or(""),
            as_path: candidate.as_path(),
            as_path_len: aspath_len,
            origin_asn,
            validation_state: candidate.validation_state,
            aspa_state: candidate.aspa_state,
            // Group-staged chains never read peer context — a
            // chain that does disqualifies its peers from
            // grouping (`requires_peer_context`).
            peer_address: None,
            peer_asn: None,
            peer_group: None,
            route_type: Some(route_type(candidate.origin_type)),
            family: Some(unicast_route_family(prefix)),
            evpn_route_type: None,
            local_pref: candidate.local_pref_attr(),
            med: candidate.med_attr(),
        };
        checkpoint();
        let (result, evaluation) = evaluate_chain_with_attribution(export_pol, &ctx);
        checkpoint();
        #[cfg(test)]
        crate::manager::slice_timing::record_work("first_pcb_eval_calls", 1);
        evals.record(&evaluation, candidate.peer);
        let label = evaluation.matched_policy.clone();
        let filtered_key = PolicyFilteredRouteKey {
            // Group placeholder target, restamped per member.
            target_peer: LOCAL_PEER,
            source_peer: candidate.peer,
            prefix: *prefix,
            path_id: candidate.path_id,
        };
        if result.action != PolicyAction::Permit {
            out.policy_filtered.push((filtered_key, label));
            return false;
        }
        checkpoint();
        let (mut modified, nh_action) = memo.apply(candidate, &result.modifications);
        checkpoint();
        if super::no_advertise_export_suppressed(&modified.attributes, interpret_rfc1997) {
            // Policy-added NO_ADVERTISE is a policy suppression —
            // same accounting as the deny arm, matching the
            // per-peer multipath body.
            out.policy_filtered.push((filtered_key, label));
            return false;
        }
        modified.path_id = 0;
        let suppressible = may_suppress(candidate.communities(), candidate.large_communities());
        let entry = |route, nh, label| RunnerUp {
            route,
            nh,
            source_attrs: capture_source_attrs(candidate),
            policy_label: label,
            winner_source: self.winner_source.unwrap_or(candidate.peer),
            local_source: crate::adj_rib_out::LocalExportSource::from_route(candidate),
        };
        if super::otc_role_blocks(group_local_role) {
            let can_diagnose = self.diagnostic_sources.len() < 2
                && !self.diagnostic_sources.contains(&candidate.peer);
            if can_diagnose && !suppressible {
                self.diagnostic_sources.push(candidate.peer);
            }
            if super::otc_egress_blocked(&modified, group_local_role) {
                if can_diagnose {
                    if self.fallback.otc_role.is_none() {
                        self.fallback.otc_role = group_local_role;
                        self.fallback.diagnostic_head = match (self.winner_source, suppressible) {
                            (Some(_), _) => DiagnosticHead::Winner,
                            (None, true) => DiagnosticHead::List,
                            (None, false) => DiagnosticHead::Marked,
                        };
                        if self.fallback.diagnostic_head == DiagnosticHead::Marked {
                            otc_blocked.push(modified);
                            return false;
                        }
                        otc_blocked.push(modified.clone());
                    }
                    self.needs_diagnostic_list = true;
                    self.fallback.push(entry(modified, None, None));
                }
                return false;
            }
        }
        if suppressible {
            self.suppressible_seen = true;
        } else {
            self.clean_sources.push(candidate.peer);
        }
        if let Some(winner) = self.winner_source {
            let entry = entry(modified, nh_action, label);
            // The runner-up: the first permitted candidate from another
            // source.
            let runner_up = self.stage.runner_up.is_none() && candidate.peer != winner;
            let settled = self.clean_sources.len() == 2;
            if settled && !self.suppressible_seen && !self.needs_diagnostic_list {
                // No suppression-form community on the winner or the
                // runner-up: the walk ends exactly as it always has, and
                // keeps no fallback.
                self.stage.runner_up = Some(entry);
                return true;
            }
            if runner_up {
                self.stage.runner_up = Some(entry.clone());
            }
            self.fallback.push(entry);
            if settled {
                return true;
            }
            return false;
        }
        if self.fallback.diagnostic_head != DiagnosticHead::Winner
            && self.diagnostic_sources.len() < 2
        {
            // The eligible winner follows a diagnostic candidate in the same ranked list.
            self.fallback
                .push(entry(modified.clone(), nh_action.clone(), label.clone()));
        }
        self.winner_source = Some(candidate.peer);
        self.stage.winner_label = label;
        self.stage.winner_source_attrs = capture_source_attrs(candidate);
        // A cold group's repair must store the current winner even when its
        // wire payload is identical: future replay also reads source metadata.
        let changed = advertised.is_none_or(|(rib_out, prior)| {
            if rib_out.local_export_source(prefix, 0)
                != crate::adj_rib_out::LocalExportSource::from_route(candidate)
            {
                return true;
            }
            let (existing, nh_override) = match prior {
                Some(prior) => (
                    prior.route,
                    rib_out.next_hop_override_with_handle(prefix, modified.path_id, prior.handle),
                ),
                None => (
                    rib_out.get(prefix, 0),
                    rib_out.next_hop_override(prefix, modified.path_id),
                ),
            };
            existing.is_none_or(|existing| {
                !unicast_routes_equal(existing, nh_override, &modified, nh_action.as_ref())
            })
        });
        if changed {
            checkpoint();
            out.record_local_source(candidate, modified.path_id);
            out.push_unicast(modified, nh_action, None);
        }
        false
    }

    pub(super) fn finish(
        mut self,
        existing_path_ids: &[u32],
        prefix: &Prefix,
        out: &mut UnicastDistributionResult<(PolicyFilteredRouteKey, Option<PolicyLabel>)>,
        checkpoint: &mut impl FnMut(),
    ) -> PerClientBestPrefixStage {
        // A member whose winner (or substitution) a control community
        // suppresses selects from the rest of the walk, like its per-peer
        // walk; without a suppressible candidate `[winner, runner-up]` is
        // the whole selection.
        if (self.suppressible_seen || self.needs_diagnostic_list) && !self.fallback.is_empty() {
            checkpoint();
            self.stage.rs_fallback = Some(crate::manager::update_groups::RsFallback::new(
                self.fallback,
            ));
        }
        // Same residue rule as the ungrouped per-client-best arm: at
        // most one route lives at path_id 0. Withdraw any non-zero
        // residue, and 0 itself when no candidate was permitted — an
        // implicit replace otherwise.
        let staged_winner = self.winner_source.is_some();
        for &path_id in existing_path_ids {
            checkpoint();
            if path_id != 0 || !staged_winner {
                out.withdraw.push((*prefix, path_id));
            }
        }
        self.stage
    }
}

#[cfg(test)]
mod plan_class_tests {
    use super::*;
    use crate::update::{
        ExactExportCandidate, ExactExportError, ExactExportErrorCode, ExactExportResult,
        ExactExportSnapshot,
    };

    struct Verdict(bool);

    impl ExactExportSnapshot for Verdict {
        fn owner_id(&self) -> u64 {
            0
        }

        fn generation(&self) -> u64 {
            0
        }

        fn probe_announcement(
            &self,
            _candidate: ExactExportCandidate<'_>,
        ) -> Result<ExactExportResult, ExactExportError> {
            if self.0 {
                Ok(ExactExportResult {
                    encoded_len: 64,
                    max_len: 4_096,
                    generation: 0,
                })
            } else {
                Err(ExactExportError::new(
                    ExactExportErrorCode::MessageTooLong,
                    "over the ceiling",
                ))
            }
        }

        fn as_any(&self) -> &dyn std::any::Any {
            self
        }
    }

    fn keys_over(blackhole_row: bool) -> (AddPathKeys, crate::route::Route) {
        let prefix = Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(
            Ipv4Addr::new(203, 0, 113, 7),
            32,
        ));
        let mut row = crate::test_support::make_route_with_path_id(prefix, 1);
        if blackhole_row {
            row.attributes =
                crate::attr_set::AttrSet::new(vec![rustbgpd_wire::PathAttribute::Communities(
                    vec![rustbgpd_wire::COMMUNITY_BLACKHOLE],
                )]);
        }
        let mut wire = AdjRibOut::new(row.peer);
        wire.insert(row.clone());
        let keys = AddPathKeys::new(&wire, &prefix, false, &HashMap::new(), &mut || {});
        (keys, row)
    }

    /// Only a blackholing path at a prefix whose wire holds a blackhole row
    /// is probed, and only a rejected one stops counting as blackholing.
    #[test]
    fn only_a_wire_blackhole_makes_a_blackholing_path_probe() {
        let (keys, _) = keys_over(false);
        for blackholing in [false, true] {
            assert_eq!(
                keys.plan_class(blackholing, || unreachable!(
                    "no probe without a blackhole row on the wire"
                )),
                Some(blackholing)
            );
        }
        let (keys, route) = keys_over(true);
        assert_eq!(
            keys.plan_class(false, || unreachable!("an ordinary path needs no probe")),
            Some(false)
        );
        let probe = |verdict: Option<&dyn ExactExportSnapshot>| {
            exact_exportable(verdict, &route, &route, None, None)
        };
        assert_eq!(
            keys.plan_class(true, || probe(Some(&Verdict(true)))),
            Some(true)
        );
        assert_eq!(keys.plan_class(true, || probe(Some(&Verdict(false)))), None);
        // No snapshot: the commit refuses the envelope, so nothing is known
        // to be rejected.
        assert_eq!(keys.plan_class(true, || probe(None)), Some(true));
    }

    fn test_prefix() -> Prefix {
        Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(
            Ipv4Addr::new(203, 0, 113, 7),
            24,
        ))
    }

    fn test_observer() -> PeerId {
        PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)))
    }

    fn local_row(prefix: Prefix, path_id: u32, blackhole: bool) -> crate::route::Route {
        let mut row = crate::test_support::make_route_with_path_id(prefix, path_id);
        crate::test_support::set_peer(&mut row, LOCAL_PEER);
        if blackhole {
            row.attributes =
                crate::attr_set::AttrSet::new(vec![rustbgpd_wire::PathAttribute::Communities(
                    vec![rustbgpd_wire::COMMUNITY_BLACKHOLE],
                )]);
        }
        row
    }

    fn set_local_source(wire: &mut AdjRibOut, prefix: Prefix, key: u32, source: u32, exempt: bool) {
        wire.set_local_export_source(
            (prefix, key),
            Some(crate::adj_rib_out::LocalExportSource {
                path_id: source,
                deferral_exempt: exempt,
            }),
        );
    }

    fn local_rib(prefix: Prefix, sources: &[(u32, bool)]) -> HashMap<PeerId, AdjRibIn> {
        let mut rib = AdjRibIn::new(LOCAL_PEER);
        for &(source, blackhole) in sources {
            let _ = rib.insert(local_row(prefix, source, blackhole));
        }
        let mut ribs = HashMap::new();
        ribs.insert(LOCAL_PEER, rib);
        ribs
    }

    #[test]
    fn hold_freezes_local_ordinary_row_and_keeps_exempt_key() {
        let prefix = test_prefix();
        let mut wire = AdjRibOut::new(test_observer());
        wire.insert(local_row(prefix, 1, false));
        wire.insert(local_row(prefix, 2, true));
        set_local_source(&mut wire, prefix, 1, 23, false);
        set_local_source(&mut wire, prefix, 2, 17, true);
        let ribs = local_rib(prefix, &[(23, false), (17, true)]);
        let mut keys = AddPathKeys::new(&wire, &prefix, true, &ribs, &mut || {});
        assert_eq!(keys.keep(&local_row(prefix, 17, true), true), Ok(2));
        let assigned = keys.assign_changed(&[], 10, &mut || {});
        assert!(assigned.is_empty());
        assert!(
            !keys.withdrawable(1),
            "an ordinary local row stays frozen during a hold"
        );
        assert!(!keys.withdrawable(2), "the staged exempt row keeps its key");
    }

    #[test]
    fn new_blackhole_before_promoted_blackhole_takes_the_departing_key() {
        let prefix = test_prefix();
        let mut wire = AdjRibOut::new(test_observer());
        wire.insert(local_row(prefix, 3, false));
        wire.insert(local_row(prefix, 5, true));
        set_local_source(&mut wire, prefix, 3, 11, false);
        set_local_source(&mut wire, prefix, 5, 22, true);
        let promoted = local_row(prefix, 11, false);
        let mut keys = AddPathKeys::new(&wire, &prefix, false, &HashMap::new(), &mut || {});
        assert_eq!(keys.keep(&promoted, true), Err(Some(3)));
        let assigned = keys.assign_changed(&[(true, None), (true, Some(3))], 10, &mut || {});
        assert_eq!(assigned.as_slice(), [5, 3]);
    }

    #[test]
    fn demoted_blackhole_reclaims_own_key_before_a_new_ordinary_path() {
        let prefix = test_prefix();
        let mut wire = AdjRibOut::new(test_observer());
        wire.insert(local_row(prefix, 5, true));
        set_local_source(&mut wire, prefix, 5, 22, true);
        let demoted = local_row(prefix, 22, false);
        let mut keys = AddPathKeys::new(&wire, &prefix, false, &HashMap::new(), &mut || {});
        assert_eq!(keys.keep(&demoted, false), Err(Some(5)));
        let assigned = keys.assign_changed(&[(false, None), (false, Some(5))], 10, &mut || {});
        assert_eq!(assigned.as_slice(), [1, 5]);
    }

    #[test]
    fn same_source_promoted_path_prefers_the_row_of_its_class() {
        let prefix = test_prefix();
        let mut wire = AdjRibOut::new(test_observer());
        wire.insert(local_row(prefix, 1, false));
        wire.insert(local_row(prefix, 2, true));
        set_local_source(&mut wire, prefix, 1, 17, false);
        set_local_source(&mut wire, prefix, 2, 17, true);
        let mut keys = AddPathKeys::new(&wire, &prefix, true, &HashMap::new(), &mut || {});
        assert_eq!(keys.keep(&local_row(prefix, 17, true), true), Ok(2));
    }

    #[test]
    fn ordinary_changed_path_falls_back_to_a_departing_blackhole_key() {
        let prefix = test_prefix();
        let mut wire = AdjRibOut::new(test_observer());
        wire.insert(local_row(prefix, 1, true));
        set_local_source(&mut wire, prefix, 1, 11, true);
        let mut keys = AddPathKeys::new(&wire, &prefix, false, &HashMap::new(), &mut || {});
        let assigned = keys.assign_changed(&[(false, None)], 10, &mut || {});
        assert_eq!(assigned.as_slice(), [1]);
    }

    #[test]
    fn departing_scan_skips_keys_already_claimed() {
        let prefix = test_prefix();
        let wire = AdjRibOut::new(test_observer());
        let mut keys = AddPathKeys::new(&wire, &prefix, false, &HashMap::new(), &mut || {});
        keys.departing_exempt = smallvec::smallvec![1u32, 2];
        keys.departing_taken = smallvec::smallvec![true, false];
        keys.departing_exempt_next = 0;
        let mut ticks = 0;
        let mut checkpoint = || {
            ticks += 1;
            assert!(ticks <= 8, "departing key scan did not terminate");
        };
        assert_eq!(keys.take_departing(&mut checkpoint), Some(2));
    }

    #[test]
    fn fresh_key_skips_occupied_keys_without_reusing_one() {
        let prefix = test_prefix();
        let wire = AdjRibOut::new(test_observer());
        let mut keys = AddPathKeys::new(&wire, &prefix, false, &HashMap::new(), &mut || {});
        keys.occupied = smallvec::smallvec![1u32, 3];
        keys.occupied_next = 0;
        keys.next = 3;
        let mut ticks = 0;
        let mut checkpoint = || {
            ticks += 1;
            assert!(ticks <= 8, "fresh key scan did not terminate");
        };
        assert_eq!(keys.fresh(&mut checkpoint), 4);
    }
}
