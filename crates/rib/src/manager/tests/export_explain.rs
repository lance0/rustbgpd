//! Export-explain gate-ladder tests: every export gate as the deciding
//! factor, asserted through `ExplainAdvertisedRoute` — plus the
//! differential oracle applied to explain (a grouped member and a
//! content-equivalent ungrouped peer must produce identical verdicts).
//!
//! The single-best unicast and VPN explains dry-run the very staging
//! bodies live distribution executes (`distribute_single_best_prefix` /
//! `stage_vpn_routes`) via `ExportTarget::Explain`, so these tests pin
//! the truthfulness mechanism itself.

use crate::PeerId;
use crate::test_support::peer_v4;
use rustbgpd_policy::{
    NeighborSetMatch, Policy, PolicyAction, PolicyChain, PolicyStatement, RouteModifications,
};

use super::*;
use crate::attr_set::AttrSet;
use crate::update::{ExportGateStep, ExportGateVerdict};

fn statement(prefix: Ipv4Prefix, action: PolicyAction) -> PolicyStatement {
    PolicyStatement {
        prefix: Some(Prefix::V4(prefix)),
        ge: None,
        le: None,
        action,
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

fn deny_prefix_chain(prefix: Ipv4Prefix) -> PolicyChain {
    PolicyChain::new(vec![Policy {
        entries: vec![statement(prefix, PolicyAction::Deny)],
        default_action: PolicyAction::Permit,
    }])
}

/// `deny_prefix_chain` plus a never-matching neighbor-set statement:
/// decision-equivalent for every test route, but `requires_peer_context`
/// disqualifies its peers from update-grouping — the knob the
/// grouped-vs-ungrouped differential turns.
fn deny_prefix_chain_peer_context(prefix: Ipv4Prefix) -> PolicyChain {
    let mut never_matching = statement(
        Ipv4Prefix::new(Ipv4Addr::new(192, 168, 255, 0), 24),
        PolicyAction::Deny,
    );
    never_matching.match_neighbor_set = Some(
        NeighborSetMatch {
            addresses: vec![],
            remote_asns: vec![65099],
            peer_groups: vec![],
        }
        .into(),
    );
    PolicyChain::new(vec![Policy {
        entries: vec![never_matching, statement(prefix, PolicyAction::Deny)],
        default_action: PolicyAction::Permit,
    }])
}

/// Bring up a peer and drain the initial-table `EoR`.
#[expect(
    clippy::too_many_arguments,
    reason = "explain scenarios exercise every PeerUp axis"
)]
async fn explain_peer_up(
    tx: &mpsc::Sender<RibUpdate>,
    peer: PeerId,
    sendable: Vec<(Afi, Safi)>,
    is_ebgp: bool,
    rr_client: bool,
    export_policy: Option<PolicyChain>,
    negotiated_orf_recv: Vec<(Afi, Safi)>,
    negotiated_llgr_families: Vec<(Afi, Safi)>,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let (out_tx, mut out_rx) = mpsc::channel(64);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: out_tx,
        export_policy,
        sendable_families: sendable,
        is_ebgp,
        route_reflector_client: rr_client,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv,
        negotiated_llgr_families,
    })
    .await
    .unwrap();
    drain_eor(&mut out_rx).await;
    out_rx
}

async fn add_path_explain_peer_up(
    tx: &mpsc::Sender<RibUpdate>,
    peer: PeerId,
    send_max: u32,
    export_policy: Option<PolicyChain>,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let (out_tx, mut out_rx) = mpsc::channel(64);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: out_tx,
        export_policy,
        sendable_families: ipv4_sendable(),
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: add_path_limits(ipv4_sendable(), send_max),
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    })
    .await
    .unwrap();
    drain_eor(&mut out_rx).await;
    out_rx
}

pub(super) fn deny_local_pref_at_least(threshold: u32) -> PolicyChain {
    let mut deny = statement(
        Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0),
        PolicyAction::Deny,
    );
    deny.ge = Some(0);
    deny.le = Some(32);
    deny.match_local_pref_ge = Some(threshold);
    PolicyChain::new(vec![Policy {
        entries: vec![deny],
        default_action: PolicyAction::Permit,
    }])
}

async fn feed_routes(tx: &mpsc::Sender<RibUpdate>, peer: PeerId, announced: Vec<Route>) {
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer,
        announced,
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
}

fn stopped_gate(explain: &crate::update::ExplainAdvertisedRoute) -> Option<&ExportGateStep> {
    explain
        .gates
        .iter()
        .find(|step| step.verdict == ExportGateVerdict::Stop)
}

/// The ladder shape the differential oracle compares: everything except
/// free-text detail strings.
fn gate_shape(
    explain: &crate::update::ExplainAdvertisedRoute,
) -> Vec<(&str, &str, ExportGateVerdict)> {
    explain
        .gates
        .iter()
        .map(|step| (step.gate, step.code, step.verdict))
        .collect()
}

#[tokio::test]
async fn no_best_route_stops_the_ladder_at_best_route() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let _rx_t = explain_peer_up(
        &tx,
        target,
        ipv4_sendable(),
        true,
        false,
        None,
        vec![],
        vec![],
    )
    .await;

    let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24));
    let explain = query_explain_advertised_route(&tx, target, prefix).await;
    assert_eq!(
        explain.decision,
        crate::update::ExplainDecision::NoBestRoute
    );
    let stop = stopped_gate(&explain).expect("ladder must stop");
    assert_eq!((stop.gate, stop.code), ("best_route", "no_best_route"));

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn add_path_source_explain_separates_inbound_identity_from_outbound_rank_and_adj_rib() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());
    let target = PeerId::from_addr("192.0.2.50".parse().unwrap());
    let source_a = Ipv4Addr::new(198, 51, 100, 50);
    let source_b = Ipv4Addr::new(198, 51, 100, 51);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 120, 0), 24);
    let _out_rx = add_path_explain_peer_up(&tx, target, 3, None).await;

    let mut best = make_route_with_lp(prefix, source_a, 300);
    best.path_id = 77;
    tx.send(registering_peer_up(peer_v4(source_a), 0))
        .await
        .unwrap();
    tx.send(registering_peer_up(peer_v4(source_b), 0))
        .await
        .unwrap();
    feed_routes(&tx, peer_v4(source_a), vec![best]).await;
    let mut selected = make_route_with_lp(prefix, source_b, 200);
    selected.path_id = 0;
    feed_routes(&tx, peer_v4(source_b), vec![selected]).await;

    let source = crate::update::RouteSourceIdentity {
        peer: peer_v4(source_b),
        path_id: 0,
    };
    let explain = query_explain_advertised_source(&tx, target, Prefix::V4(prefix), source)
        .await
        .unwrap();
    assert_eq!(explain.source, Some(source));
    assert_eq!(explain.route_peer, Some(peer_v4(source_b)));
    assert_eq!(explain.path_id, 2, "outbound rank is not the inbound ID");
    assert!(explain.already_advertised);
    let terminal = explain.gates.last().expect("terminal adj_rib_out gate");
    assert_eq!(
        (terminal.gate, terminal.code),
        ("adj_rib_out", "already_advertised")
    );
    // The pass describes send-side state only: it must not claim the
    // remote holds the route (BGP carries no acceptance signal).
    assert!(
        terminal
            .detail
            .contains("remote acceptance is not observable"),
        "already_advertised detail overclaims remote state: {}",
        terminal.detail
    );

    let legacy = query_explain_advertised_route(&tx, target, Prefix::V4(prefix)).await;
    assert_eq!(legacy.source, None);
    assert_eq!(legacy.route_peer, Some(peer_v4(source_a)));
    assert_eq!(legacy.add_path_send_max, 3);

    // Load-bearing proof: removing request→RIB selector plumbing makes the
    // route_peer/source assertions red; copying the inbound path ID to the
    // response makes path_id=0 instead of 2; bypassing live Adj-RIB equality
    // makes already_advertised false / removes the terminal gate.
    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn add_path_source_explain_compacts_policy_rank_and_enforces_send_max() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());
    let target = PeerId::from_addr("192.0.2.60".parse().unwrap());
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 121, 0), 24);
    let _out_rx =
        add_path_explain_peer_up(&tx, target, 1, Some(deny_local_pref_at_least(300))).await;

    let sources = [
        (Ipv4Addr::new(198, 51, 100, 60), 41, 300),
        (Ipv4Addr::new(198, 51, 100, 61), 42, 200),
        (Ipv4Addr::new(198, 51, 100, 62), 43, 100),
    ];
    for (peer, path_id, local_pref) in sources {
        let mut route = make_route_with_lp(prefix, peer, local_pref);
        route.path_id = path_id;
        tx.send(registering_peer_up(peer_v4(peer), 0))
            .await
            .unwrap();
        feed_routes(&tx, peer_v4(peer), vec![route]).await;
    }

    // An unsourced explain stops at the winner, even though another
    // candidate fills its slot after export policy.
    let winner = query_explain_advertised_route(&tx, target, Prefix::V4(prefix)).await;
    assert_eq!(winner.decision, crate::update::ExplainDecision::Deny);
    assert_eq!(winner.route_peer, Some(peer_v4(sources[0].0)));
    assert_eq!(winner.add_path_send_max, 1);

    let denied = query_explain_advertised_source(
        &tx,
        target,
        Prefix::V4(prefix),
        crate::update::RouteSourceIdentity {
            peer: peer_v4(sources[0].0),
            path_id: sources[0].1,
        },
    )
    .await
    .unwrap();
    assert_eq!(denied.decision, crate::update::ExplainDecision::Deny);
    assert_eq!(denied.path_id, 0);
    assert_eq!(
        stopped_gate(&denied).map(|step| (step.gate, step.code)),
        Some(("export_policy", "policy_denied"))
    );

    let selected = query_explain_advertised_source(
        &tx,
        target,
        Prefix::V4(prefix),
        crate::update::RouteSourceIdentity {
            peer: peer_v4(sources[1].0),
            path_id: sources[1].1,
        },
    )
    .await
    .unwrap();
    assert_eq!(selected.decision, crate::update::ExplainDecision::Advertise);
    assert_eq!(selected.path_id, 1, "policy-denied rank was compacted out");

    let beyond = query_explain_advertised_source(
        &tx,
        target,
        Prefix::V4(prefix),
        crate::update::RouteSourceIdentity {
            peer: peer_v4(sources[2].0),
            path_id: sources[2].1,
        },
    )
    .await
    .unwrap();
    assert_eq!(beyond.decision, crate::update::ExplainDecision::Deny);
    assert_eq!(beyond.path_id, 0);
    assert_eq!(
        stopped_gate(&beyond).map(|step| (step.gate, step.code)),
        Some(("add_path_send_max", "beyond_send_max"))
    );

    // Load-bearing proof: ranking before policy makes the selected path rank
    // 2 (and falsely beyond send_max); deleting policy denial makes the first
    // query advertise; deleting the cap makes the third query carry rank 2.
    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn add_path_source_explain_retains_attempted_rank_on_post_rank_otc_denial() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());
    let target = PeerId::from_addr("192.0.2.70".parse().unwrap());
    tx.send(RibUpdate::SetPeerExportContext {
        peer: target,
        session_id: 0,
        local_role: Some(rustbgpd_wire::BgpRole::Customer),
    })
    .await
    .unwrap();
    let _out_rx = add_path_explain_peer_up(&tx, target, 2, None).await;
    let source_peer = Ipv4Addr::new(198, 51, 100, 70);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 122, 0), 24);
    let mut route = make_route_with_lp(prefix, source_peer, 200);
    route.path_id = 9;
    AttrSet::edit(&mut route.attributes, |attrs| {
        attrs.push(PathAttribute::OnlyToCustomer(64512));
    });
    tx.send(registering_peer_up(peer_v4(source_peer), 0))
        .await
        .unwrap();
    feed_routes(&tx, peer_v4(source_peer), vec![route]).await;

    let explain = query_explain_advertised_source(
        &tx,
        target,
        Prefix::V4(prefix),
        crate::update::RouteSourceIdentity {
            peer: peer_v4(source_peer),
            path_id: 9,
        },
    )
    .await
    .unwrap();
    assert_eq!(explain.decision, crate::update::ExplainDecision::Deny);
    assert_eq!(explain.path_id, 1);
    assert_eq!(
        stopped_gate(&explain).map(|step| (step.gate, step.code)),
        Some(("otc", "otc_egress_blocked"))
    );

    // Load-bearing proof: assigning the outbound rank after OTC denial makes
    // path_id 0; removing the OTC precommit mirror changes the verdict.
    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn add_path_source_explain_fails_closed_for_mode_and_identity_mismatch() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());
    let classic = PeerId::from_addr("192.0.2.80".parse().unwrap());
    let add_path = PeerId::from_addr("192.0.2.81".parse().unwrap());
    let source_peer = Ipv4Addr::new(198, 51, 100, 80);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 123, 0), 24);
    let _classic_rx = explain_peer_up(
        &tx,
        classic,
        ipv4_sendable(),
        true,
        false,
        None,
        vec![],
        vec![],
    )
    .await;
    tx.send(RibUpdate::SetPeerRsControl {
        peer: add_path,
        session_id: 0,
        rs_control_asn: Some(64512),
    })
    .await
    .unwrap();
    let _add_path_rx = add_path_explain_peer_up(&tx, add_path, 2, None).await;
    tx.send(registering_peer_up(peer_v4(source_peer), 0))
        .await
        .unwrap();
    feed_routes(
        &tx,
        peer_v4(source_peer),
        vec![make_route(prefix, source_peer)],
    )
    .await;

    let source = crate::update::RouteSourceIdentity {
        peer: peer_v4(source_peer),
        path_id: 0,
    };
    assert!(matches!(
        query_explain_advertised_source(&tx, classic, Prefix::V4(prefix), source).await,
        Err(crate::update::ExplainAdvertisedRouteError::FailedPrecondition(_))
    ));
    assert!(matches!(
        query_explain_advertised_source(
            &tx,
            add_path,
            Prefix::V4(prefix),
            crate::update::RouteSourceIdentity {
                peer: peer_v4(source_peer),
                path_id: 99,
            },
        )
        .await,
        Err(crate::update::ExplainAdvertisedRouteError::NotFound(message))
            if message.contains("path ID 99")
    ));

    let controlled_prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 124, 0), 24);
    let mut controlled = make_route(controlled_prefix, source_peer);
    controlled.attributes = AttrSet::new(vec![PathAttribute::Communities(vec![65000])]);
    feed_routes(&tx, peer_v4(source_peer), vec![controlled]).await;
    let controlled =
        query_explain_advertised_source(&tx, add_path, Prefix::V4(controlled_prefix), source)
            .await
            .unwrap();
    assert_eq!(controlled.path_id, 0);
    assert_eq!(
        stopped_gate(&controlled).map(|step| (step.gate, step.code)),
        Some(("rs_control", "rs_control_suppressed"))
    );

    // Load-bearing proof: removing either fail-closed validation turns the
    // corresponding error into a fabricated candidate explanation; removing
    // the RS-control gate makes the candidate-rank walk panic instead of deny.
    drop(tx);
    handle.await.unwrap();
}

/// A classic (single-best) explain for an Add-Path-send peer skips the
/// path-0 Adj-RIB-Out diff and points at the peer-scoped view. That footer
/// must name a command `rbgp` actually has: `rib best` is not one.
#[tokio::test]
async fn add_path_send_hint_names_the_peer_scoped_explain_command() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let target = PeerId::from_addr("192.0.2.90".parse().unwrap());
    let source = Ipv4Addr::new(198, 51, 100, 90);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 125, 0), 24);
    // The single-best view still evaluates policy, even though Add-Path
    // requires a separate per-source query to explain the advertised keys.
    let mut modifying = statement(prefix, PolicyAction::Permit);
    modifying.match_as_path = Some(rustbgpd_policy::AsPathRegex::new("_65200_").unwrap());
    modifying.modifications.set_med = Some(750);
    let chain = PolicyChain::new(vec![Policy {
        entries: vec![modifying],
        default_action: PolicyAction::Deny,
    }]);
    let _out_rx = add_path_explain_peer_up(&tx, target, 2, Some(chain)).await;
    tx.send(registering_peer_up(peer_v4(source), 0))
        .await
        .unwrap();
    feed_routes(
        &tx,
        peer_v4(source),
        vec![make_route_with_as_path(prefix, source, vec![65100, 65200])],
    )
    .await;

    let explain = query_explain_advertised_route(&tx, target, Prefix::V4(prefix)).await;
    assert_eq!(explain.decision, crate::update::ExplainDecision::Advertise);
    assert_eq!(explain.modifications.set_med, Some(750));
    assert!(explain.reasons.iter().any(|r| r.code == "policy_permitted"));
    let hint = explain
        .gates
        .iter()
        .find(|step| step.gate == "adj_rib_out" && step.code == "add_path_send")
        .expect("Add-Path send peers get the single-best carve-out note");
    assert_eq!(hint.verdict, ExportGateVerdict::NotApplicable);
    assert!(
        hint.detail
            .contains("`rbgp rib --prefix <prefix> --explain --explain-peer <peer>`"),
        "hint must name the peer-scoped explain invocation: {}",
        hint.detail
    );
    assert!(
        !hint.detail.contains("rib best"),
        "`rib best` is not an rbgp command: {}",
        hint.detail
    );

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn family_gate_stops_route_for_family_mismatch() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let _rx_s = explain_peer_up(
        &tx,
        source,
        ipv4_sendable(),
        true,
        false,
        None,
        vec![],
        vec![],
    )
    .await;
    // Target negotiated IPv6 unicast only.
    let _rx_t = explain_peer_up(
        &tx,
        target,
        vec![(Afi::Ipv6, Safi::Unicast)],
        true,
        false,
        None,
        vec![],
        vec![],
    )
    .await;

    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    feed_routes(
        &tx,
        source,
        vec![make_route(prefix, Ipv4Addr::new(10, 0, 0, 1))],
    )
    .await;

    let explain = query_explain_advertised_route(&tx, target, Prefix::V4(prefix)).await;
    assert_eq!(
        explain.decision,
        crate::update::ExplainDecision::UnsupportedFamily
    );
    let stop = stopped_gate(&explain).expect("ladder must stop");
    assert_eq!((stop.gate, stop.code), ("family", "family_not_sendable"));
    assert_eq!(explain.reasons[0].code, "family_not_sendable");
    // The gates before the family rung passed, in live body order.
    let names: Vec<&str> = explain.gates.iter().map(|step| step.gate).collect();
    assert_eq!(
        names,
        ["best_route", "split_horizon", "rr_reflection", "family"]
    );

    drop(tx);
    handle.await.unwrap();
}

/// IPv6 unicast withheld by the authoritative session record for lack of
/// a next hop names `local_ipv6_nexthop` in both the family gate and the
/// reason text, on the normal dry-run path and the single-best carve-outs.
#[tokio::test]
async fn withheld_ipv6_explain_names_local_ipv6_nexthop_across_paths() {
    use crate::orr::fixtures::{A, X};
    use crate::update::{ExactExportErrorCode, ExplainDecision, RouteSourceIdentity};

    let (tx, rx) = mpsc::channel(64);
    let cluster_id = Some(Ipv4Addr::new(10, 0, 0, 100));
    let manager = RibManager::new(rx, dummy_query_rx(), None, cluster_id, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let feed = Ipv4Addr::new(10, 9, 9, 9);
    tx.send(registering_peer_up(peer_v4(feed), 0))
        .await
        .unwrap();
    feed_square_topology(&tx, feed).await;
    let _ = query_orr_status(&tx).await;
    let vantage = IpAddr::V4(Ipv4Addr::new(10, 0, A, X));

    let source = peer_v4(Ipv4Addr::new(198, 51, 100, 70));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let v6_prefix = Ipv6Prefix::new("2001:db8:70::".parse().unwrap(), 48);
    let prefix = Prefix::V6(v6_prefix);
    let mut route = make_v6_route(v6_prefix, "2001:db8:9::1".parse().unwrap());
    set_peer(&mut route, source);
    feed_routes(&tx, source, vec![route]).await;

    let v6 = (Afi::Ipv6, Safi::Unicast);
    for (name, octet, orr, per_client_best, add_path_limit) in [
        ("normal", 71u8, false, false, 0u32),
        ("add_path", 72, false, false, 2),
        ("per_client", 73, false, true, 0),
        ("orr", 74, true, false, 0),
    ] {
        let target = peer_v4(Ipv4Addr::new(192, 0, 2, octet));
        tx.send(RibUpdate::SetPeerWithheldFamilies {
            peer: target,
            session_id: 0,
            families: vec![(v6, ExactExportErrorCode::MissingIpv6NextHop)],
        })
        .await
        .unwrap();
        let (out_tx, _out_rx) = mpsc::channel(64);
        let mut up = super::lifecycle::test_peer_up(target, 0, out_tx);
        if let RibUpdate::PeerUp {
            is_ebgp,
            route_reflector_client,
            orr_vantage,
            per_client_best: pcb,
            add_path_send_families,
            ..
        } = &mut up
        {
            if orr {
                *is_ebgp = false;
                *route_reflector_client = true;
                *orr_vantage = Some(vantage);
            }
            *pcb = per_client_best;
            if add_path_limit != 0 {
                *add_path_send_families = add_path_limits([v6], add_path_limit);
            }
        }
        tx.send(up).await.unwrap();
        let explain = if add_path_limit != 0 {
            query_explain_advertised_source(
                &tx,
                target,
                prefix,
                RouteSourceIdentity {
                    peer: source,
                    path_id: 0,
                },
            )
            .await
            .unwrap()
        } else {
            query_explain_advertised_route(&tx, target, prefix).await
        };
        assert_eq!(
            explain.decision,
            ExplainDecision::UnsupportedFamily,
            "{name}"
        );
        let stop = stopped_gate(&explain).unwrap_or_else(|| panic!("{name}: ladder must stop"));
        assert_eq!(
            (stop.gate, stop.code),
            ("family", "family_not_sendable"),
            "{name}"
        );
        assert!(
            stop.detail.contains("local_ipv6_nexthop"),
            "{name}: gate detail must name the setting, got {:?}",
            stop.detail
        );
        assert_eq!(explain.reasons[0].code, "family_not_sendable", "{name}");
        assert!(
            explain.reasons[0].message.contains("local_ipv6_nexthop"),
            "{name}: reason text must name the setting, got {:?}",
            explain.reasons[0].message
        );
    }

    drop(tx);
    handle.await.unwrap();
}

/// The withheld-next-hop wording is limited to IPv6 unicast stopped at the
/// family gate. An unnegotiated family, another withheld cause, or an
/// earlier gate keeps its existing explanation.
#[tokio::test]
async fn withheld_ipv6_explain_keeps_generic_text_elsewhere() {
    use crate::update::{ExactExportErrorCode, ExplainDecision};

    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(198, 51, 100, 80));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let v6_prefix = Ipv6Prefix::new("2001:db8:80::".parse().unwrap(), 48);
    let prefix = Prefix::V6(v6_prefix);
    let mut route = make_v6_route(v6_prefix, "2001:db8:a::1".parse().unwrap());
    set_peer(&mut route, source);
    feed_routes(&tx, source, vec![route]).await;

    let v6 = (Afi::Ipv6, Safi::Unicast);
    let generic = "peer cannot receive ipv6 unicast routes";

    // Truly unnegotiated family, on both the dry-run and single-best branches.
    for (octet, per_client_best) in [(81u8, false), (82, true)] {
        let target = peer_v4(Ipv4Addr::new(192, 0, 2, octet));
        let (out_tx, _out_rx) = mpsc::channel(64);
        let mut up = super::lifecycle::test_peer_up(target, 0, out_tx);
        if let RibUpdate::PeerUp {
            per_client_best: pcb,
            ..
        } = &mut up
        {
            *pcb = per_client_best;
        }
        tx.send(up).await.unwrap();
        let explain = query_explain_advertised_route(&tx, target, prefix).await;
        assert_eq!(explain.decision, ExplainDecision::UnsupportedFamily);
        let stop = stopped_gate(&explain).expect("ladder must stop");
        assert_eq!((stop.gate, stop.code), ("family", "family_not_sendable"));
        assert_eq!(stop.detail, generic);
        assert_eq!(explain.reasons[0].code, "family_not_sendable");
        assert_eq!(explain.reasons[0].message, generic);
    }

    // Another withheld reason keeps the generic family stop.
    let other = peer_v4(Ipv4Addr::new(192, 0, 2, 83));
    tx.send(RibUpdate::SetPeerWithheldFamilies {
        peer: other,
        session_id: 0,
        families: vec![(v6, ExactExportErrorCode::Encoding)],
    })
    .await
    .unwrap();
    let (out_tx, _out_rx) = mpsc::channel(64);
    tx.send(super::lifecycle::test_peer_up(other, 0, out_tx))
        .await
        .unwrap();
    let explain = query_explain_advertised_route(&tx, other, prefix).await;
    let stop = stopped_gate(&explain).expect("ladder must stop");
    assert_eq!((stop.gate, stop.code), ("family", "family_not_sendable"));
    assert_eq!(stop.detail, generic);
    assert_eq!(explain.reasons[0].message, generic);

    // An earlier ORF-pending gate stays decisive even though the session
    // also withholds IPv6 unicast for lack of a next hop.
    let gated = peer_v4(Ipv4Addr::new(192, 0, 2, 84));
    tx.send(RibUpdate::SetPeerWithheldFamilies {
        peer: gated,
        session_id: 0,
        families: vec![(v6, ExactExportErrorCode::MissingIpv6NextHop)],
    })
    .await
    .unwrap();
    let (out_tx, _out_rx) = mpsc::channel(64);
    let mut up = super::lifecycle::test_peer_up(gated, 0, out_tx);
    if let RibUpdate::PeerUp {
        negotiated_orf_recv,
        ..
    } = &mut up
    {
        *negotiated_orf_recv = vec![v6];
    }
    tx.send(up).await.unwrap();
    let explain = query_explain_advertised_route(&tx, gated, prefix).await;
    assert_eq!(explain.decision, ExplainDecision::Deny);
    let stop = stopped_gate(&explain).expect("ladder must stop");
    assert_eq!((stop.gate, stop.code), ("orf_gate", "orf_pending"));
    assert!(!stop.detail.contains("local_ipv6_nexthop"));

    drop(tx);
    handle.await.unwrap();
}

/// The withheld-next-hop explanation reads the registered session record,
/// so a live family unlock clears it and a departing session leaves none.
#[tokio::test]
async fn withheld_ipv6_explain_clears_on_family_unlock_and_peer_down() {
    use crate::update::{ExactExportErrorCode, ExplainAdvertisedRouteError, ExplainDecision};

    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(198, 51, 100, 90));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let v6_prefix = Ipv6Prefix::new("2001:db8:90::".parse().unwrap(), 48);
    let prefix = Prefix::V6(v6_prefix);
    let mut route = make_v6_route(v6_prefix, "2001:db8:b::1".parse().unwrap());
    set_peer(&mut route, source);
    feed_routes(&tx, source, vec![route]).await;

    let v6 = (Afi::Ipv6, Safi::Unicast);
    let target = peer_v4(Ipv4Addr::new(192, 0, 2, 91));
    tx.send(RibUpdate::SetPeerWithheldFamilies {
        peer: target,
        session_id: 0,
        families: vec![(v6, ExactExportErrorCode::MissingIpv6NextHop)],
    })
    .await
    .unwrap();
    let (out_tx, _out_rx) = mpsc::channel(64);
    tx.send(super::lifecycle::test_peer_up(target, 0, out_tx))
        .await
        .unwrap();

    let explain = query_explain_advertised_route(&tx, target, prefix).await;
    let stop = stopped_gate(&explain).expect("ladder must stop");
    assert_eq!((stop.gate, stop.code), ("family", "family_not_sendable"));
    assert!(stop.detail.contains("local_ipv6_nexthop"));

    // Transport's local_ipv6_nexthop reload unlocks the live session.
    tx.send(RibUpdate::PeerFamilySendable {
        peer: target,
        session_id: 0,
        family: v6,
        add_path_send_limit: None,
    })
    .await
    .unwrap();
    let explain = query_explain_advertised_route(&tx, target, prefix).await;
    assert_eq!(explain.decision, ExplainDecision::Advertise);
    assert!(
        !explain
            .gates
            .iter()
            .any(|step| step.gate == "family" && step.code == "family_not_sendable"),
        "the unlocked family must pass the family gate"
    );

    tx.send(RibUpdate::PeerDown {
        peer: target,
        session_id: 0,
    })
    .await
    .unwrap();
    let after_down = query_explain_advertised_source(
        &tx,
        target,
        prefix,
        crate::update::RouteSourceIdentity {
            peer: source,
            path_id: 0,
        },
    )
    .await;
    assert!(
        matches!(after_down, Err(ExplainAdvertisedRouteError::NotFound(_))),
        "a departed session carries no withheld family: {after_down:?}"
    );

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn split_horizon_gate_stops_route_to_its_source() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let _rx_s = explain_peer_up(
        &tx,
        source,
        ipv4_sendable(),
        true,
        false,
        None,
        vec![],
        vec![],
    )
    .await;

    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    feed_routes(
        &tx,
        source,
        vec![make_route(prefix, Ipv4Addr::new(10, 0, 0, 1))],
    )
    .await;

    let explain = query_explain_advertised_route(&tx, source, Prefix::V4(prefix)).await;
    assert_eq!(explain.decision, crate::update::ExplainDecision::Deny);
    let stop = stopped_gate(&explain).expect("ladder must stop");
    assert_eq!(
        (stop.gate, stop.code),
        ("split_horizon", "ibgp_split_horizon")
    );
    assert_eq!(explain.reasons[0].code, "ibgp_split_horizon");

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn rr_gate_names_non_client_to_non_client_suppression() {
    let (tx, rx) = mpsc::channel(64);
    let cluster_id = Some(Ipv4Addr::new(10, 0, 0, 100));
    let manager = RibManager::new(rx, dummy_query_rx(), None, cluster_id, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    // Both iBGP non-clients under a configured cluster id.
    let _rx_s = explain_peer_up(
        &tx,
        source,
        ipv4_sendable(),
        false,
        false,
        None,
        vec![],
        vec![],
    )
    .await;
    let _rx_t = explain_peer_up(
        &tx,
        target,
        ipv4_sendable(),
        false,
        false,
        None,
        vec![],
        vec![],
    )
    .await;

    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let mut route = make_route(prefix, Ipv4Addr::new(10, 0, 0, 1));
    route.origin_type = crate::route::RouteOrigin::Ibgp;
    feed_routes(&tx, source, vec![route]).await;

    let explain = query_explain_advertised_route(&tx, target, Prefix::V4(prefix)).await;
    assert_eq!(explain.decision, crate::update::ExplainDecision::Deny);
    let stop = stopped_gate(&explain).expect("ladder must stop");
    assert_eq!(
        (stop.gate, stop.code),
        ("rr_reflection", "rr_non_client_to_non_client")
    );
    assert_eq!(explain.reasons[0].code, "rr_non_client_to_non_client");

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn reflection_to_client_does_not_filter_on_remote_cluster_id() {
    let (tx, rx) = mpsc::channel(64);
    let cluster = Some(Ipv4Addr::new(10, 0, 0, 100));
    let manager = RibManager::new(rx, dummy_query_rx(), None, cluster, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());
    let source_ip = Ipv4Addr::new(10, 0, 0, 1);
    let source = peer_v4(source_ip);
    let client_ip = Ipv4Addr::new(10, 0, 0, 2);
    let client = peer_v4(client_ip);
    let _source_rx = explain_peer_up(
        &tx,
        source,
        ipv4_sendable(),
        false,
        false,
        None,
        vec![],
        vec![],
    )
    .await;
    let mut outbound = explain_peer_up(
        &tx,
        client,
        ipv4_sendable(),
        false,
        true,
        None,
        vec![],
        vec![],
    )
    .await;
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let mut route = make_route(prefix, source_ip);
    route.origin_type = crate::route::RouteOrigin::Ibgp;
    AttrSet::edit(&mut route.attributes, |attrs| {
        attrs.push(PathAttribute::ClusterList(vec![client_ip]));
    });
    feed_routes(&tx, source, vec![route]).await;
    let explain = query_explain_advertised_route(&tx, client, Prefix::V4(prefix)).await;
    assert_eq!(explain.decision, crate::update::ExplainDecision::Advertise);
    let update = fixture_update(outbound.recv()).await;
    assert_eq!(update.announce[0].prefix, Prefix::V4(prefix));
    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn llgr_gate_stops_stale_route_toward_non_llgr_ebgp_peer() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let no_llgr = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let with_llgr = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
    let _rx_s = explain_peer_up(
        &tx,
        source,
        ipv4_sendable(),
        true,
        false,
        None,
        vec![],
        vec![],
    )
    .await;
    let _rx_a = explain_peer_up(
        &tx,
        no_llgr,
        ipv4_sendable(),
        true,
        false,
        None,
        vec![],
        vec![],
    )
    .await;
    let _rx_b = explain_peer_up(
        &tx,
        with_llgr,
        ipv4_sendable(),
        true,
        false,
        None,
        vec![],
        ipv4_sendable(),
    )
    .await;

    // Route carrying the LLGR_STALE community (an upstream helper's tag).
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let mut route = make_route(prefix, Ipv4Addr::new(10, 0, 0, 1));
    route.attributes = AttrSet::new(vec![PathAttribute::Communities(vec![
        rustbgpd_wire::COMMUNITY_LLGR_STALE,
    ])]);
    feed_routes(&tx, source, vec![route]).await;

    let denied = query_explain_advertised_route(&tx, no_llgr, Prefix::V4(prefix)).await;
    assert_eq!(denied.decision, crate::update::ExplainDecision::Deny);
    let stop = stopped_gate(&denied).expect("ladder must stop");
    assert_eq!((stop.gate, stop.code), ("llgr", "llgr_stale_suppressed"));
    assert_eq!(denied.reasons[0].code, "llgr_stale_suppressed");

    // A peer that advertised the LLGR capability for the family clears it.
    let permitted = query_explain_advertised_route(&tx, with_llgr, Prefix::V4(prefix)).await;
    assert_eq!(
        permitted.decision,
        crate::update::ExplainDecision::Advertise
    );
    assert!(stopped_gate(&permitted).is_none());
    assert!(
        permitted
            .gates
            .iter()
            .any(|step| step.gate == "llgr" && step.verdict == ExportGateVerdict::Pass)
    );

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn orf_gates_stop_pending_family_then_filtered_prefix() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let _rx_s = explain_peer_up(
        &tx,
        source,
        ipv4_sendable(),
        true,
        false,
        None,
        vec![],
        vec![],
    )
    .await;
    // Target negotiated ORF-receive: the family is gated until its
    // first ROUTE-REFRESH (RFC 5291 §6).
    let (out_tx, _rx_t) = mpsc::channel::<OutboundRouteUpdate>(64);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer: target,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: out_tx,
        export_policy: None,
        sendable_families: ipv4_sendable(),
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv: ipv4_sendable(),
        negotiated_llgr_families: vec![],
    })
    .await
    .unwrap();

    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    feed_routes(
        &tx,
        source,
        vec![make_route(prefix, Ipv4Addr::new(10, 0, 0, 1))],
    )
    .await;

    let gated = query_explain_advertised_route(&tx, target, Prefix::V4(prefix)).await;
    assert_eq!(gated.decision, crate::update::ExplainDecision::Deny);
    let stop = stopped_gate(&gated).expect("ladder must stop");
    assert_eq!((stop.gate, stop.code), ("orf_gate", "orf_pending"));

    // The peer pushes an ORF permitting only an unrelated prefix
    // (IMMEDIATE lifts the gate and installs the filter).
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(RibUpdate::PeerOrfUpdate {
        session_id: 0,
        peer: target,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
        when: WhenToRefresh::Immediate,
        groups: vec![vec![AddressPrefixOrf {
            action: OrfAction::Add,
            match_: OrfMatch::Permit,
            sequence: 10,
            min_len: 0,
            max_len: 32,
            prefix: Some(Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 99, 0, 0), 16))),
        }]],
        reply: reply_tx,
    })
    .await
    .unwrap();
    reply_rx.await.unwrap().unwrap();

    let filtered = query_explain_advertised_route(&tx, target, Prefix::V4(prefix)).await;
    assert_eq!(filtered.decision, crate::update::ExplainDecision::Deny);
    let stop = stopped_gate(&filtered).expect("ladder must stop");
    assert_eq!((stop.gate, stop.code), ("orf", "orf_filtered"));
    assert_eq!(filtered.reasons[0].code, "orf_filtered");

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn policy_deny_gate_reports_the_deciding_chain_member() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let _rx_s = explain_peer_up(
        &tx,
        source,
        ipv4_sendable(),
        true,
        false,
        None,
        vec![],
        vec![],
    )
    .await;
    let _rx_t = explain_peer_up(
        &tx,
        target,
        ipv4_sendable(),
        true,
        false,
        Some(deny_prefix_chain(prefix)),
        vec![],
        vec![],
    )
    .await;

    feed_routes(
        &tx,
        source,
        vec![make_route(prefix, Ipv4Addr::new(10, 0, 0, 1))],
    )
    .await;

    let explain = query_explain_advertised_route(&tx, target, Prefix::V4(prefix)).await;
    assert_eq!(explain.decision, crate::update::ExplainDecision::Deny);
    let stop = stopped_gate(&explain).expect("ladder must stop");
    assert_eq!((stop.gate, stop.code), ("export_policy", "policy_denied"));
    assert!(
        stop.detail.contains("denied this route"),
        "policy detail names the verdict, got {:?}",
        stop.detail
    );
    assert_eq!(explain.reasons[0].code, "policy_denied");
    // Everything before export_policy passed — LLGR and ORF present as
    // rungs (pass / not-applicable), proving the full ladder is named.
    let names: Vec<&str> = explain.gates.iter().map(|step| step.gate).collect();
    assert_eq!(
        names,
        [
            "best_route",
            "split_horizon",
            "rr_reflection",
            "family",
            "llgr",
            "orf",
            "conditional_advertisement",
            "export_policy"
        ]
    );

    drop(tx);
    handle.await.unwrap();
}

pub(super) fn missing_export_policy() -> PolicyChain {
    PolicyChain::from_named(vec![rustbgpd_policy::NamedPolicy {
        name: Some(rustbgpd_policy::RFC8212_MISSING_EXPORT_POLICY.to_string()),
        policy: Policy {
            entries: Vec::new(),
            default_action: PolicyAction::Deny,
        },
        rpol: None,
        honor_tail: false,
    }])
}

/// ADR-0112: a rejection by the reserved internal deny is attributed under its
/// own gate code, not as `policy_denied`.
///
/// The distinction is the whole point of the explain surface here — an
/// operator staring at "export policy denied this route" goes looking for the
/// policy they wrote, and there isn't one. Config validation refuses both
/// reserved names to operator policies, so the name test cannot be fooled.
/// Emitting `policy_denied` for the reserved chain makes this red.
#[tokio::test]
async fn reserved_rfc8212_export_deny_is_attributed_separately() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let families = [ipv4_sendable(), vpn_sendable(), labeled_sendable()].concat();
    let _rx_s = explain_peer_up(
        &tx,
        source,
        families.clone(),
        true,
        false,
        None,
        vec![],
        vec![],
    )
    .await;
    let _rx_t = explain_peer_up(
        &tx,
        target,
        families,
        true,
        false,
        Some(missing_export_policy()),
        vec![],
        vec![],
    )
    .await;

    feed_routes(
        &tx,
        source,
        vec![make_route(prefix, Ipv4Addr::new(10, 0, 0, 1))],
    )
    .await;

    let peer = Ipv4Addr::new(10, 0, 0, 1);
    let vpn = make_vpn_rib_route(peer, 7, 100, 100);
    let rd = vpn.nlri.route_distinguisher;
    tx.send(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![vpn],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    feed_labeled_routes(&tx, source, vec![make_labeled_rib_route(peer, 7, 200, 100)]).await;
    let labeled = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 7, 0), 24));
    for explain in [
        query_explain_advertised_route(&tx, target, Prefix::V4(prefix)).await,
        query_explain_advertised_vpn_route(&tx, target, labeled, rd).await,
        query_explain_advertised_labeled_route(&tx, target, labeled).await,
    ] {
        assert_eq!(explain.decision, crate::update::ExplainDecision::Deny);
        let stop = stopped_gate(&explain).expect("ladder must stop");
        assert_eq!(
            (stop.gate, stop.code),
            ("export_policy", "rfc8212_missing_export_policy")
        );
        assert!(
            stop.detail.contains("RFC 8212") && stop.detail.contains("no explicit export policy"),
            "the detail must say the policy is absent, not that a policy rejected: {:?}",
            stop.detail
        );
        assert_eq!(explain.reasons[0].code, "rfc8212_missing_export_policy");
        let admission = explain
            .prefix_admission
            .as_ref()
            .expect("reserved export deny");
        assert_eq!((admission.gate, admission.code), (stop.gate, stop.code));
        assert_eq!(admission.verdict, stop.verdict);
    }

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn advertised_route_reports_in_sync_and_staged_modifications() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    // Export policy that modifies MED on the way out.
    let mut modifying = statement(prefix, PolicyAction::Permit);
    modifying.modifications.set_med = Some(750);
    let chain = PolicyChain::new(vec![Policy {
        entries: vec![modifying],
        default_action: PolicyAction::Permit,
    }]);
    let _rx_s = explain_peer_up(
        &tx,
        source,
        ipv4_sendable(),
        true,
        false,
        None,
        vec![],
        vec![],
    )
    .await;
    let mut rx_t = explain_peer_up(
        &tx,
        target,
        ipv4_sendable(),
        true,
        false,
        Some(chain),
        vec![],
        vec![],
    )
    .await;

    // The source route records the interface it was learned on.
    let mut route = make_route(prefix, Ipv4Addr::new(10, 0, 0, 1));
    route.aspa_context = crate::route::AspaContextId::intern_scoped(
        rustbgpd_wire::AspaValidationContext::default(),
        Some("eth0"),
    );
    feed_routes(&tx, source, vec![route]).await;
    // Live distribution announced the (modified) route.
    let update = tokio::time::timeout(Duration::from_secs(5), rx_t.recv())
        .await
        .expect("advertised route update timed out")
        .unwrap();
    assert_eq!(update.announce.len(), 1);

    let explain = query_explain_advertised_route(&tx, target, Prefix::V4(prefix)).await;
    assert_eq!(explain.decision, crate::update::ExplainDecision::Advertise);
    assert!(stopped_gate(&explain).is_none());
    assert_eq!(explain.modifications.set_med, Some(750));
    assert_eq!(explain.route_peer, Some(source));
    assert_eq!(explain.route_peer_interface.as_deref(), Some("eth0"));
    assert_eq!(
        explain.next_hop,
        Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)))
    );
    // The staged (post-modification) route equals the advertised state:
    // the peer is in sync and the live path would suppress re-sending.
    assert!(explain.already_advertised);
    let last = explain.gates.last().expect("ladder ends at adj_rib_out");
    assert_eq!(
        (last.gate, last.code),
        ("adj_rib_out", "already_advertised")
    );

    drop(tx);
    handle.await.unwrap();
}

/// A denied route's explain trace must carry no staged modifications —
/// `distribute_single_best_prefix` records `trace.modifications` only
/// after the export policy permits, matching the per-client-best arm. A
/// permitted route in the same chain still reports its modifications.
#[tokio::test]
async fn denied_route_explain_has_no_modifications() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let denied_prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let permitted_prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);

    // One chain: deny one prefix (with configured — but dropped — mods,
    // documenting that a deny carries none), permit + modify the other.
    let mut denying = statement(denied_prefix, PolicyAction::Deny);
    denying.modifications.set_med = Some(999);
    let mut modifying = statement(permitted_prefix, PolicyAction::Permit);
    modifying.modifications.set_med = Some(750);
    let chain = PolicyChain::new(vec![Policy {
        entries: vec![denying, modifying],
        default_action: PolicyAction::Permit,
    }]);

    let _rx_s = explain_peer_up(
        &tx,
        source,
        ipv4_sendable(),
        true,
        false,
        None,
        vec![],
        vec![],
    )
    .await;
    let _rx_t = explain_peer_up(
        &tx,
        target,
        ipv4_sendable(),
        true,
        false,
        Some(chain),
        vec![],
        vec![],
    )
    .await;

    feed_routes(
        &tx,
        source,
        vec![
            make_route(denied_prefix, Ipv4Addr::new(10, 0, 0, 1)),
            make_route(permitted_prefix, Ipv4Addr::new(10, 0, 0, 1)),
        ],
    )
    .await;

    let denied = query_explain_advertised_route(&tx, target, Prefix::V4(denied_prefix)).await;
    assert_eq!(denied.decision, crate::update::ExplainDecision::Deny);
    assert!(
        denied.modifications.is_empty(),
        "denied route must carry no staged modifications, got {:?}",
        denied.modifications
    );

    let permitted = query_explain_advertised_route(&tx, target, Prefix::V4(permitted_prefix)).await;
    assert_eq!(
        permitted.decision,
        crate::update::ExplainDecision::Advertise
    );
    assert_eq!(permitted.modifications.set_med, Some(750));

    drop(tx);
    handle.await.unwrap();
}

/// The differential oracle applied to explain: an update-grouped member
/// and a content-equivalent ungrouped peer (peer-context chain, the
/// grouping disqualifier) must produce identical gate ladders and
/// verdicts for the same routes — only the group identity differs.
#[tokio::test]
async fn grouped_and_ungrouped_explains_agree() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let grouped_a = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let grouped_b = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
    let ungrouped = peer_v4(Ipv4Addr::new(10, 0, 0, 4));
    let denied_prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let permitted_prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);

    let _rx_s = explain_peer_up(
        &tx,
        source,
        ipv4_sendable(),
        true,
        false,
        None,
        vec![],
        vec![],
    )
    .await;
    let _rx_a = explain_peer_up(
        &tx,
        grouped_a,
        ipv4_sendable(),
        false,
        false,
        Some(deny_prefix_chain(denied_prefix)),
        vec![],
        vec![],
    )
    .await;
    let _rx_b = explain_peer_up(
        &tx,
        grouped_b,
        ipv4_sendable(),
        false,
        false,
        Some(deny_prefix_chain(denied_prefix)),
        vec![],
        vec![],
    )
    .await;
    let _rx_u = explain_peer_up(
        &tx,
        ungrouped,
        ipv4_sendable(),
        false,
        false,
        Some(deny_prefix_chain_peer_context(denied_prefix)),
        vec![],
        vec![],
    )
    .await;

    feed_routes(
        &tx,
        source,
        vec![
            make_route(denied_prefix, Ipv4Addr::new(10, 0, 0, 1)),
            make_route(permitted_prefix, Ipv4Addr::new(10, 0, 0, 1)),
        ],
    )
    .await;

    for prefix in [denied_prefix, permitted_prefix] {
        let grouped = query_explain_advertised_route(&tx, grouped_a, Prefix::V4(prefix)).await;
        let solo = query_explain_advertised_route(&tx, ungrouped, Prefix::V4(prefix)).await;

        assert!(
            grouped.update_group_id.is_some(),
            "content-equal chains must group"
        );
        assert!(
            solo.update_group_id.is_none(),
            "a peer-context chain must disqualify from grouping"
        );
        // Identical verdicts and ladder shape — the explain-level
        // differential oracle.
        assert_eq!(grouped.decision, solo.decision, "prefix {prefix}");
        assert_eq!(gate_shape(&grouped), gate_shape(&solo), "prefix {prefix}");
        assert_eq!(
            grouped.already_advertised, solo.already_advertised,
            "prefix {prefix}"
        );
        assert_eq!(grouped.next_hop, solo.next_hop, "prefix {prefix}");
    }

    // Spot-check the expected outcomes themselves.
    let denied = query_explain_advertised_route(&tx, grouped_a, Prefix::V4(denied_prefix)).await;
    assert_eq!(denied.decision, crate::update::ExplainDecision::Deny);
    let permitted =
        query_explain_advertised_route(&tx, grouped_a, Prefix::V4(permitted_prefix)).await;
    assert_eq!(
        permitted.decision,
        crate::update::ExplainDecision::Advertise
    );
    assert!(
        permitted.already_advertised,
        "live path already advertised it"
    );

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn vpn_rt_membership_gate_names_the_miss_and_the_match() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    // Source: VPN-only peer feeding one VPNv4 route tagged RT:65001:200.
    let _rx_s = explain_peer_up(
        &tx,
        source,
        vpn_sendable(),
        false,
        true,
        None,
        vec![],
        vec![],
    )
    .await;
    // Target: eBGP peer that negotiated VPN + RT-Constrain.
    let mut rx_t = vpn_rtc_peer_up(&tx, target).await;
    drain_strict_vpn_rtc_initial_dump(&mut rx_t).await;

    let route = make_vpn_rib_route_with_rts(Ipv4Addr::new(10, 0, 0, 1), 7, vec![rt(200)]);
    let rd = route.nlri.route_distinguisher;
    tx.send(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![route],
        withdrawn: vec![],
    })
    .await
    .unwrap();

    let inner = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 7, 0), 24));
    // Membership advertises interest in RT:65001:100 only — a miss.
    send_rtc_interest(&tx, Ipv4Addr::new(10, 0, 0, 2), &[100]).await;
    let miss = query_explain_advertised_vpn_route(&tx, target, inner, rd).await;
    assert_eq!(miss.decision, crate::update::ExplainDecision::Deny);
    assert_eq!(miss.rd, Some(rd));
    let stop = stopped_gate(&miss).expect("ladder must stop");
    assert_eq!(
        (stop.gate, stop.code),
        ("rt_membership", "rt_membership_miss")
    );
    assert_eq!(miss.reasons[0].code, "rt_membership_miss");

    // Adding interest in RT:65001:200 turns the gate into a pass and
    // the decision into Advertise.
    send_rtc_interest(&tx, Ipv4Addr::new(10, 0, 0, 2), &[200]).await;
    let hit = query_explain_advertised_vpn_route(&tx, target, inner, rd).await;
    assert_eq!(hit.decision, crate::update::ExplainDecision::Advertise);
    assert!(
        hit.gates
            .iter()
            .any(|step| step.gate == "rt_membership" && step.verdict == ExportGateVerdict::Pass)
    );
    assert_eq!(hit.route_peer, Some(source));

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn vpn_explain_without_rtc_marks_rt_gate_not_applicable() {
    let (tx, rx) = mpsc::channel(64);
    // Route reflector (cluster id set): iBGP client-to-client VPN
    // reflection is permitted.
    let cluster_id = Some(Ipv4Addr::new(10, 0, 0, 100));
    let manager = RibManager::new(rx, dummy_query_rx(), None, cluster_id, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let _rx_s = explain_peer_up(
        &tx,
        source,
        vpn_sendable(),
        false,
        true,
        None,
        vec![],
        vec![],
    )
    .await;
    let _rx_t = explain_peer_up(
        &tx,
        target,
        vpn_sendable(),
        false,
        true,
        None,
        vec![],
        vec![],
    )
    .await;

    let route = make_vpn_rib_route(Ipv4Addr::new(10, 0, 0, 1), 7, 100, 100);
    let rd = route.nlri.route_distinguisher;
    tx.send(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![route],
        withdrawn: vec![],
    })
    .await
    .unwrap();

    let inner = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 7, 0), 24));
    let explain = query_explain_advertised_vpn_route(&tx, target, inner, rd).await;
    assert_eq!(explain.decision, crate::update::ExplainDecision::Advertise);
    assert!(
        explain
            .gates
            .iter()
            .any(|step| step.gate == "rt_membership"
                && step.verdict == ExportGateVerdict::NotApplicable),
        "no RTC negotiation must render the RT gate not-applicable, gates: {:?}",
        explain.gates
    );
    assert!(
        explain.already_advertised,
        "reflected before the explain ran"
    );

    drop(tx);
    handle.await.unwrap();
}

// --- Labeled-unicast (SAFI 4) explain: the ladder is recorded by a dry
// run of `stage_labeled_routes` itself, the same body live reflection
// executes, so these tests pin the labeled truthfulness mechanism.

async fn feed_labeled_routes(
    tx: &mpsc::Sender<RibUpdate>,
    peer: PeerId,
    announced: Vec<crate::route::LabeledRibRoute>,
) {
    tx.send(RibUpdate::LabeledRoutesReceived {
        session_id: 0,
        peer,
        announced,
        withdrawn: vec![],
    })
    .await
    .unwrap();
}

fn labeled_with_communities(
    mut route: crate::route::LabeledRibRoute,
    communities: Vec<u32>,
) -> crate::route::LabeledRibRoute {
    AttrSet::edit(&mut route.attributes, |attrs| {
        attrs.push(PathAttribute::Communities(communities));
    });
    route
}

#[tokio::test]
async fn labeled_split_horizon_gate_stops_route_to_its_source() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let _rx_s = explain_peer_up(
        &tx,
        source,
        labeled_sendable(),
        true,
        false,
        None,
        vec![],
        vec![],
    )
    .await;

    let route = make_labeled_rib_route(Ipv4Addr::new(10, 0, 0, 1), 61, 100, 100);
    let prefix = route.nlri.prefix;
    feed_labeled_routes(&tx, source, vec![route]).await;

    let explain = query_explain_advertised_labeled_route(&tx, source, prefix).await;
    assert_eq!(explain.decision, crate::update::ExplainDecision::Deny);
    let stop = stopped_gate(&explain).expect("ladder must stop");
    assert_eq!(
        (stop.gate, stop.code),
        ("split_horizon", "ibgp_split_horizon")
    );
    assert_eq!(explain.reasons[0].code, "ibgp_split_horizon");

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn labeled_no_advertise_gate_stops_source_route() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let _rx_s = explain_peer_up(
        &tx,
        source,
        labeled_sendable(),
        true,
        false,
        None,
        vec![],
        vec![],
    )
    .await;
    let _rx_t = explain_peer_up(
        &tx,
        target,
        labeled_sendable(),
        true,
        false,
        None,
        vec![],
        vec![],
    )
    .await;

    let route = labeled_with_communities(
        make_labeled_rib_route(Ipv4Addr::new(10, 0, 0, 1), 62, 100, 100),
        vec![rustbgpd_wire::COMMUNITY_NO_ADVERTISE],
    );
    let prefix = route.nlri.prefix;
    feed_labeled_routes(&tx, source, vec![route]).await;

    let explain = query_explain_advertised_labeled_route(&tx, target, prefix).await;
    assert_eq!(explain.decision, crate::update::ExplainDecision::Deny);
    let stop = stopped_gate(&explain).expect("ladder must stop");
    assert_eq!(
        (stop.gate, stop.code),
        ("no_advertise", "no_advertise_suppressed")
    );
    assert_eq!(explain.reasons[0].code, "no_advertise_suppressed");
    // The full labeled ladder is named, in live body order, up to the stop.
    let names: Vec<&str> = explain.gates.iter().map(|step| step.gate).collect();
    assert_eq!(
        names,
        [
            "family",
            "best_route",
            "llgr",
            "split_horizon",
            "rr_reflection",
            "no_advertise"
        ]
    );

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn labeled_llgr_gate_stops_stale_route_toward_non_llgr_ebgp_peer() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let no_llgr = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let with_llgr = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
    let _rx_s = explain_peer_up(
        &tx,
        source,
        labeled_sendable(),
        true,
        false,
        None,
        vec![],
        vec![],
    )
    .await;
    let _rx_a = explain_peer_up(
        &tx,
        no_llgr,
        labeled_sendable(),
        true,
        false,
        None,
        vec![],
        vec![],
    )
    .await;
    let _rx_b = explain_peer_up(
        &tx,
        with_llgr,
        labeled_sendable(),
        true,
        false,
        None,
        vec![],
        labeled_sendable(),
    )
    .await;

    let route = labeled_with_communities(
        make_labeled_rib_route(Ipv4Addr::new(10, 0, 0, 1), 63, 100, 100),
        vec![rustbgpd_wire::COMMUNITY_LLGR_STALE],
    );
    let prefix = route.nlri.prefix;
    feed_labeled_routes(&tx, source, vec![route]).await;

    let denied = query_explain_advertised_labeled_route(&tx, no_llgr, prefix).await;
    assert_eq!(denied.decision, crate::update::ExplainDecision::Deny);
    let stop = stopped_gate(&denied).expect("ladder must stop");
    assert_eq!((stop.gate, stop.code), ("llgr", "llgr_stale_suppressed"));
    assert_eq!(denied.reasons[0].code, "llgr_stale_suppressed");

    // A peer that advertised the LLGR capability for the family clears it.
    let permitted = query_explain_advertised_labeled_route(&tx, with_llgr, prefix).await;
    assert_eq!(
        permitted.decision,
        crate::update::ExplainDecision::Advertise
    );
    assert!(stopped_gate(&permitted).is_none());
    assert!(
        permitted
            .gates
            .iter()
            .any(|step| step.gate == "llgr" && step.verdict == ExportGateVerdict::Pass)
    );
    assert_eq!(permitted.route_peer, Some(source));

    drop(tx);
    handle.await.unwrap();
}

/// Register an iBGP peer synchronously with an outbound queue of `capacity`.
/// The registration End-of-RIB stays queued, so a capacity of one leaves the
/// peer's next send refused.
fn grouped_resync_peer_up(
    manager: &mut RibManager,
    peer: PeerId,
    capacity: usize,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let (outbound_tx, outbound_rx) = mpsc::channel(capacity);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        peer,
        session_id: 0,
        peer_asn: 65_000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx,
        export_policy: None,
        sendable_families: ipv4_sendable(),
        is_ebgp: false,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: vec![],
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    });
    outbound_rx
}

/// Explain and the advertised listing for one peer, read in the same actor
/// state. `None` is a refusal: `FAILED_PRECONDITION` from explain, or
/// `ResyncInProgress` from the listing.
pub(super) fn grouped_resync_views(
    manager: &mut RibManager,
    peer: PeerId,
    prefix: Prefix,
) -> (Option<bool>, Option<Vec<Prefix>>) {
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::ExplainAdvertisedRoute {
        peer,
        prefix,
        rd: None,
        labeled: false,
        source: None,
        reply,
    });
    let explain = match response.try_recv().unwrap() {
        Ok(explain) => Some(explain.already_advertised),
        Err(crate::update::ExplainAdvertisedRouteError::FailedPrecondition(_)) => None,
        Err(other) => panic!("unexpected explain error: {other}"),
    };
    let (reply, mut response) = oneshot::channel();
    manager.handle_query_routes_page_versioned(
        RouteQueryScope::Advertised { peer },
        None,
        None,
        None,
        16,
        reply,
    );
    let listing = match response.try_recv().unwrap() {
        Ok(page) => Some(page.routes.iter().map(|route| route.prefix).collect()),
        Err(crate::update::RoutePageError::ResyncInProgress) => None,
        Err(other) => panic!("unexpected listing error: {other:?}"),
    };
    (explain, listing)
}

/// A grouped member whose send was refused has no record of which group
/// entries it missed. Unicast export explain and `ListAdvertisedRoutes` must
/// give the same answer in that window: both refuse while no admitted
/// baseline exists, both read a retained baseline, and both report the
/// group view once the resync is admitted. A clean sibling is unaffected.
///
/// Mutation proofs: dropping the listing's refusal makes the full member list
/// a prefix it never received; dropping the explain refusal reports it as
/// already advertised; listing the group view instead of a retained baseline
/// shows a prefix the baseline does not hold.
#[test]
fn grouped_resync_window_keeps_explain_and_advertised_listing_in_agreement() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let full = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let clean = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
    let mut full_rx = grouped_resync_peer_up(&mut manager, full, 1);
    let mut clean_rx = grouped_resync_peer_up(&mut manager, clean, 64);
    assert_eq!(clean_rx.try_recv().unwrap().end_of_rib, ipv4_sendable());
    let source = Ipv4Addr::new(192, 0, 2, 1);
    let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24));
    let Prefix::V4(v4) = prefix else {
        unreachable!()
    };

    register_test_peer(&mut manager, peer_v4(source), 0);
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: peer_v4(source),
        session_id: 0,
        announced: vec![make_route(v4, source)],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    while manager.process_next_route_chunk() {}

    let group = manager.grouped_member_of(full);
    assert!(
        group.is_some(),
        "the fixture must exercise a grouped member"
    );
    assert_eq!(group, manager.grouped_member_of(clean));
    assert!(
        manager.dirty_peers.contains(&full),
        "the full queue refused"
    );
    assert!(!manager.pending_regroup_baseline.contains_key(&full));
    assert!(!manager.dirty_peers.contains(&clean));

    assert_eq!(
        grouped_resync_views(&mut manager, clean, prefix),
        (Some(true), Some(vec![prefix])),
        "a clean member's group view is its admitted state"
    );
    assert_eq!(
        grouped_resync_views(&mut manager, full, prefix),
        (None, None),
        "unknown admitted state: neither surface may present desired state"
    );

    // A retained regroup baseline is the admitted state: both surfaces read
    // it, so a prefix the baseline lacks is neither listed nor advertised.
    manager.pending_regroup_baseline.insert(
        full,
        crate::manager::update_groups::RegroupBaseline::default(),
    );
    assert_eq!(
        grouped_resync_views(&mut manager, full, prefix),
        (Some(false), Some(vec![])),
    );
    manager.pending_regroup_baseline.remove(&full);

    while full_rx.try_recv().is_ok() {}
    while manager.resync_dirty_peers_bounded() {}
    assert!(!manager.dirty_peers.contains(&full), "resync admitted");
    assert_eq!(
        grouped_resync_views(&mut manager, full, prefix),
        (Some(true), Some(vec![prefix])),
        "after recovery both surfaces report the admitted route"
    );
    assert!(
        full_rx
            .try_recv()
            .is_ok_and(|update| update.announce.iter().any(|route| route.prefix == prefix)),
        "the resync delivered the route the listing now reports"
    );
}

#[test]
fn grouped_closed_receiver_keeps_explain_and_listing_on_admitted_state() {
    let mut actual = Vec::new();
    let mut expected = Vec::new();
    for retain_baseline in [false, true] {
        let (_tx, rx) = mpsc::channel(1);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        let destination = PeerId::from_addr("10.0.0.2".parse().unwrap());
        let mut receiver = grouped_resync_peer_up(&mut manager, destination, 16);
        while receiver.try_recv().is_ok() {}
        let source = Ipv4Addr::new(192, 0, 2, 1);
        let old = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
        let new = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
        for announced in [vec![make_route(old, source)], vec![make_route(new, source)]] {
            register_test_peer(&mut manager, peer_v4(source), 0);
            manager.handle_update(RibUpdate::RoutesReceived {
                peer: peer_v4(source),
                session_id: 0,
                announced,
                withdrawn: vec![],
                flowspec_announced: vec![],
                flowspec_withdrawn: vec![],
                evpn_announced: vec![],
                evpn_withdrawn: vec![],
                validated_with: None,
            });
            while manager.process_next_route_chunk() {}
            if !manager.outbound_channel_gone(destination) {
                assert_eq!(
                    receiver.try_recv().unwrap().announce[0].prefix,
                    Prefix::V4(old)
                );
                if retain_baseline {
                    let mut baseline = crate::manager::update_groups::RegroupBaseline::default();
                    for route in manager.grouped_advertised_routes(destination).unwrap() {
                        baseline
                            .unicast
                            .insert((route.prefix, route.path_id), route);
                    }
                    manager
                        .pending_regroup_baseline
                        .insert(destination, baseline);
                }
                receiver.close();
            }
        }
        assert!(manager.grouped_member_of(destination).is_some());
        assert!(manager.outbound_channel_gone(destination));
        assert!(!manager.dirty_peers.contains(&destination));
        for prefix in [old, new] {
            actual.push(grouped_resync_views(
                &mut manager,
                destination,
                Prefix::V4(prefix),
            ));
            expected.push(if retain_baseline {
                (Some(prefix == old), Some(vec![Prefix::V4(old)]))
            } else {
                (None, None)
            });
        }

        register_test_peer(&mut manager, peer_v4(source), 0);
        manager.handle_update(RibUpdate::RoutesReceived {
            peer: peer_v4(source),
            session_id: 0,
            announced: vec![],
            withdrawn: vec![(Prefix::V4(old), 0)],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        });
        while manager.process_next_route_chunk() {}
        actual.push(grouped_resync_views(
            &mut manager,
            destination,
            Prefix::V4(old),
        ));
        // No current candidate means no identical announcement to suppress;
        // the admitted baseline still lists the undelivered withdrawal.
        expected.push(if retain_baseline {
            (Some(false), Some(vec![Prefix::V4(old)]))
        } else {
            (None, None)
        });
    }
    assert_eq!(
        actual, expected,
        "closed members read a retained admission baseline or refuse"
    );
}

/// An exact-export stand-in that sends a unicast route only while it carries
/// at most `.0` standard communities: size-like, so a route-server control
/// scrub can bring a path under the ceiling.
struct CommunityCeiling(usize);

impl crate::update::ExactExportSnapshot for CommunityCeiling {
    fn owner_id(&self) -> u64 {
        7
    }

    fn generation(&self) -> u64 {
        0
    }

    fn probe_announcement(
        &self,
        candidate: crate::update::ExactExportCandidate<'_>,
    ) -> Result<crate::update::ExactExportResult, crate::update::ExactExportError> {
        let crate::update::ExactExportCandidate::Unicast { route, .. } = candidate else {
            unreachable!("unicast only")
        };
        if route.communities().len() > self.0 {
            return Err(crate::update::ExactExportError::new(
                crate::update::ExactExportErrorCode::MessageTooLong,
                "over the community ceiling",
            ));
        }
        Ok(crate::update::ExactExportResult {
            encoded_len: 64,
            max_len: 4_096,
            generation: 0,
        })
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

impl crate::update::ExactExportEncoder for CommunityCeiling {
    fn owner_id(&self) -> u64 {
        7
    }

    fn snapshot(&self) -> Arc<dyn crate::update::ExactExportSnapshot> {
        Arc::new(Self(self.0))
    }
}

/// Live Add-Path staging probes a blackholing path after route-server
/// control egress, which scrubs `0:X` control communities; the explain and
/// `ExplainBestPath` mirrors must probe the same form. Here the higher-ranked
/// RTBH path fits the ceiling only once scrubbed. Probed before the scrub it
/// would be rejected, give up its row, and let its same-peer sibling take
/// key 1 in the mirrors while the wire carries it at key 2.
#[test]
fn add_path_mirrors_probe_after_route_server_control_egress() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let receiver = peer_v4(Ipv4Addr::new(192, 0, 2, 4));
    let (outbound_tx, mut outbound) = mpsc::channel(16);
    // Session context is consumed at registration.
    manager.handle_update(RibUpdate::SetPeerRsControl {
        peer: receiver,
        session_id: 0,
        rs_control_asn: Some(64_512),
    });
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        peer: receiver,
        session_id: 0,
        peer_asn: 65_004,
        peer_router_id: Ipv4Addr::new(192, 0, 2, 4),
        outbound_tx,
        export_policy: None,
        sendable_families: ipv4_sendable(),
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: add_path_limits([(Afi::Ipv4, Safi::Unicast)], 2),
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    });
    manager
        .peer_export_encoders
        .insert(receiver, Arc::new(CommunityCeiling(2)));
    while outbound.try_recv().is_ok() {}

    let source = Ipv4Addr::new(10, 0, 0, 9);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 7), 32);
    let path = |path_id: u32, local_pref: u32, communities: Vec<u32>| {
        let mut route = make_route_with_lp(prefix, source, local_pref);
        route.path_id = path_id;
        AttrSet::edit(&mut route.attributes, |attributes| {
            attributes.push(PathAttribute::Communities(communities));
        });
        route
    };
    let blackhole = rustbgpd_wire::COMMUNITY_BLACKHOLE;

    register_test_peer(&mut manager, PeerId::from_addr(IpAddr::V4(source)), 0);
    // Control communities are scrubbed before the exact export probe.
    manager.handle_update(super::lifecycle::test_routes_received(
        peer_v4(source),
        vec![
            path(1, 300, vec![blackhole, 65_100, 65_101]),
            path(2, 200, vec![blackhole]),
        ],
    ));
    drain_route_chunks(&mut manager);
    let mut wire = BTreeMap::new();
    while let Ok(update) = outbound.try_recv() {
        for route in update.announce.iter() {
            wire.insert(route.path_id, route.local_pref());
        }
    }
    assert_eq!(wire, BTreeMap::from([(1, 300), (2, 200)]), "the live wire");

    let (reply, mut result) = oneshot::channel();
    manager.handle_update(RibUpdate::ExplainBestPath {
        prefix: Prefix::V4(prefix),
        peer: Some(receiver),
        reply,
    });
    let explanation = result.try_recv().unwrap().expect("known prefix");
    let advertised: BTreeMap<u32, u32> = explanation
        .candidates
        .iter()
        .map(|candidate| (candidate.route.path_id, candidate.advertised_path_id))
        .collect();
    assert_eq!(
        advertised,
        BTreeMap::from([(2, 2)]),
        "ExplainBestPath names the live key: {explanation:?}"
    );
    for (path_id, key) in [(1, 1), (2, 2)] {
        let (reply, mut response) = oneshot::channel();
        manager.handle_update(RibUpdate::ExplainAdvertisedRoute {
            peer: receiver,
            prefix: Prefix::V4(prefix),
            rd: None,
            labeled: false,
            source: Some(crate::update::RouteSourceIdentity {
                peer: PeerId::from_addr(IpAddr::V4(source)),
                path_id,
            }),
            reply,
        });
        let explain = response.try_recv().unwrap().expect("explain");
        assert_eq!(
            explain.path_id, key,
            "explain of path {path_id}: {explain:?}"
        );
    }
}

/// An encoder whose session publishes a stricter profile right after the
/// first snapshot taken once `armed`: every later snapshot rejects a route
/// carrying more than two communities.
#[derive(Default)]
struct PublishingMidPass {
    armed: std::sync::atomic::AtomicBool,
    taken: std::sync::atomic::AtomicUsize,
}

impl crate::update::ExactExportEncoder for PublishingMidPass {
    fn owner_id(&self) -> u64 {
        7
    }

    fn snapshot(&self) -> Arc<dyn crate::update::ExactExportSnapshot> {
        use std::sync::atomic::Ordering;
        let lenient =
            !self.armed.load(Ordering::SeqCst) || self.taken.fetch_add(1, Ordering::SeqCst) == 0;
        Arc::new(CommunityCeiling(if lenient { usize::MAX } else { 2 }))
    }
}

/// Add-Path key planning and the commit probe with one snapshot: a profile
/// the session publishes between them must not reject the blackholing path
/// planning handed the departing RTBH key, or the commit withdraws that key
/// ahead of the replacement's announcement.
#[test]
fn add_path_commit_probes_with_the_planning_snapshot() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let receiver = peer_v4(Ipv4Addr::new(192, 0, 2, 4));
    let (outbound_tx, mut outbound) = mpsc::channel(16);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        peer: receiver,
        session_id: 0,
        peer_asn: 65_004,
        peer_router_id: Ipv4Addr::new(192, 0, 2, 4),
        outbound_tx,
        export_policy: None,
        sendable_families: ipv4_sendable(),
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: add_path_limits([(Afi::Ipv4, Safi::Unicast)], 2),
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    });
    let encoder = Arc::new(PublishingMidPass::default());
    manager
        .peer_export_encoders
        .insert(receiver, encoder.clone());
    while outbound.try_recv().is_ok() {}

    let source = Ipv4Addr::new(10, 0, 0, 9);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 7), 32);
    let path = |path_id: u32, local_pref: u32, communities: Vec<u32>| {
        let mut route = make_route_with_lp(prefix, source, local_pref);
        route.path_id = path_id;
        AttrSet::edit(&mut route.attributes, |attributes| {
            attributes.push(PathAttribute::Communities(communities));
        });
        route
    };
    let blackhole = rustbgpd_wire::COMMUNITY_BLACKHOLE;
    let mut receive = |announced, withdrawn| {
        register_test_peer(&mut manager, PeerId::from_addr(IpAddr::V4(source)), 0);
        manager.handle_update(RibUpdate::RoutesReceived {
            peer: PeerId::from_addr(IpAddr::V4(source)),
            session_id: 0,
            announced,
            withdrawn,
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        });
        drain_route_chunks(&mut manager);
    };
    receive(vec![path(1, 100, vec![blackhole])], vec![]);
    let mut wire = BTreeMap::new();
    while let Ok(update) = outbound.try_recv() {
        for route in update.announce.iter() {
            wire.insert(route.path_id, route.local_pref());
        }
    }
    assert_eq!(wire, BTreeMap::from([(1, 100)]), "the RTBH row");

    encoder
        .armed
        .store(true, std::sync::atomic::Ordering::SeqCst);
    receive(
        vec![
            path(2, 300, vec![blackhole, 0xFDE8_0001, 0xFDE8_0002]),
            path(3, 200, vec![blackhole]),
        ],
        vec![(Prefix::V4(prefix), 1)],
    );
    let mut passes = 0;
    while let Ok(update) = outbound.try_recv() {
        passes += 1;
        for (_, path_id) in update.unicast_withdrawals() {
            wire.remove(path_id);
        }
        assert!(
            !wire.is_empty(),
            "the withdraw phase left the prefix without a blackhole: withdraw {:?}",
            update.unicast_withdrawals().collect::<Vec<_>>()
        );
        for route in update.announce.iter() {
            wire.insert(route.path_id, route.local_pref());
        }
    }
    assert_eq!(passes, 1);
    assert_eq!(
        wire,
        BTreeMap::from([(1, 300), (2, 200)]),
        "both blackholing paths sent, the higher-ranked one in place"
    );
}

/// Explain `prefix` toward a per-client-best Customer session with 64 ranked
/// candidates, and count the statement traces built for the answer.
fn explain_64_per_client_candidates(
    prefix: Ipv4Prefix,
    export_policy: PolicyChain,
    otc: bool,
) -> (crate::update::ExplainAdvertisedRoute, usize) {
    use crate::manager::distribution::{export_trace_builds, reset_export_trace_builds};

    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let target = peer_v4(Ipv4Addr::new(192, 0, 2, 181));
    let (outbound_tx, _outbound_rx) = mpsc::channel(256);
    manager.handle_update(RibUpdate::SetPeerExportContext {
        peer: target,
        session_id: 0,
        local_role: Some(rustbgpd_wire::BgpRole::Customer),
    });
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        peer: target,
        session_id: 0,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx,
        export_policy: Some(export_policy),
        sendable_families: ipv4_sendable(),
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: true,
        interpret_rfc1997: true,
        add_path_send_families: vec![],
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    });
    for index in 0..64u8 {
        let source = Ipv4Addr::new(198, 51, 100, index + 1);
        let mut route = make_route_with_lp(prefix, source, 100 + u32::from(index));
        if otc {
            AttrSet::edit(&mut route.attributes, |attrs| {
                attrs.push(PathAttribute::OnlyToCustomer(64512));
            });
        }
        register_test_peer(&mut manager, route.peer, 0);
        manager.handle_update(RibUpdate::RoutesReceived {
            session_id: 0,
            peer: route.peer,
            announced: vec![route],
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        });
        drain_route_chunks(&mut manager);
    }
    reset_export_trace_builds();
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::ExplainAdvertisedRoute {
        peer: target,
        prefix: Prefix::V4(prefix),
        rd: None,
        labeled: false,
        source: None,
        reply,
    });
    let explanation = response.try_recv().unwrap().unwrap();
    (explanation, export_trace_builds())
}

/// A per-client-best explain walks every ranked candidate through export
/// policy, but builds a statement trace only for the candidate it answers
/// with: the first denied one, the winner, or the one that OTC stops.
#[test]
fn per_client_best_explain_builds_one_trace_for_64_candidates() {
    use crate::update::ExplainDecision;

    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 181, 0), 24);
    let permit = || {
        PolicyChain::new(vec![Policy {
            entries: vec![statement(prefix, PolicyAction::Permit)],
            default_action: PolicyAction::Deny,
        }])
    };
    for (chain, otc, decision, last_gate, action) in [
        (
            deny_prefix_chain(prefix),
            false,
            ExplainDecision::Deny,
            "per_client_all_denied",
            PolicyAction::Deny,
        ),
        (
            permit(),
            true,
            ExplainDecision::Deny,
            "otc_egress_blocked",
            PolicyAction::Permit,
        ),
        (
            permit(),
            false,
            ExplainDecision::Advertise,
            "",
            PolicyAction::Permit,
        ),
    ] {
        let (explanation, traces) = explain_64_per_client_candidates(prefix, chain, otc);
        assert_eq!(traces, 1, "{last_gate}");
        assert_eq!(explanation.decision, decision);
        if !last_gate.is_empty() {
            assert_eq!(explanation.gates.last().unwrap().code, last_gate);
        }
        assert_eq!(explanation.statements.len(), 1);
        assert_eq!(explanation.statements[0].policy_name, None);
        assert_eq!(explanation.statements[0].statement_index, Some(0));
        assert_eq!(explanation.statements[0].action, action);
    }
}

/// `ExplainAdvertisedRoute`'s source-scoped Add-Path walk beside the wire,
/// for a sibling one source-route gate keeps off it. Toward an eBGP Add-Path
/// peer (AS 65000, RFC 1997 honored, no LLGR, `send_max` 2) the best path
/// (LP 300) and a clean third path (LP 100) are sent, and `gate` marks the
/// LP 200 sibling between them. Returns the third path's explanation and the
/// peer's Adj-RIB-Out for the prefix, as `source peer -> outbound path ID`.
/// The sibling holds a rank only if the collector skips the gate, which
/// pushes the third path beyond `send_max`.
fn add_path_rank_past_gated_sibling(
    rs_control_asn: Option<u32>,
    gate: impl FnOnce(&mut Route),
) -> (crate::update::ExplainAdvertisedRoute, BTreeMap<PeerId, u32>) {
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let target = PeerId::from_addr("192.0.2.140".parse().unwrap());
    manager.handle_update(RibUpdate::SetPeerRsControl {
        peer: target,
        session_id: 0,
        rs_control_asn,
    });
    let (outbound_tx, _outbound_rx) = mpsc::channel(64);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        peer: target,
        session_id: 0,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx,
        export_policy: None,
        sendable_families: ipv4_sendable(),
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: add_path_limits(ipv4_sendable(), 2),
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    });

    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 140, 0), 24);
    let third = Ipv4Addr::new(198, 51, 100, 142);
    let mut sibling = make_route_with_lp(prefix, Ipv4Addr::new(198, 51, 100, 141), 200);
    gate(&mut sibling);
    for route in [
        make_route_with_lp(prefix, Ipv4Addr::new(198, 51, 100, 140), 300),
        sibling,
        make_route_with_lp(prefix, third, 100),
    ] {
        register_test_peer(&mut manager, route.peer, 0);
        manager.handle_update(RibUpdate::RoutesReceived {
            session_id: 0,
            peer: route.peer,
            announced: vec![route],
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        });
        drain_route_chunks(&mut manager);
    }

    let prefix = Prefix::V4(prefix);
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::ExplainAdvertisedRoute {
        peer: target,
        prefix,
        rd: None,
        labeled: false,
        source: Some(crate::update::RouteSourceIdentity {
            peer: peer_v4(third),
            path_id: 0,
        }),
        reply,
    });
    let explanation = response.try_recv().unwrap().unwrap();
    let held = manager
        .adj_ribs_out
        .get(&target)
        .into_iter()
        .flat_map(AdjRibOut::iter)
        .filter(|route| route.prefix == prefix)
        .map(|route| (route.peer, route.path_id))
        .collect();
    (explanation, held)
}

/// The third path is on the wire, and the explain agrees on its path ID.
fn assert_third_path_matches_wire(
    explanation: &crate::update::ExplainAdvertisedRoute,
    held: &BTreeMap<PeerId, u32>,
) {
    assert_eq!(held.len(), 2, "best and third path only: {held:?}");
    let third = peer_v4(Ipv4Addr::new(198, 51, 100, 142));
    assert_eq!(
        explanation.decision,
        crate::update::ExplainDecision::Advertise,
        "{:?}",
        stopped_gate(explanation)
    );
    assert_eq!(Some(&explanation.path_id), held.get(&third), "{held:?}");
}

/// RFC 1997 `NO_EXPORT` toward an eBGP peer is candidate ineligibility in
/// the source-scoped Add-Path walk, as in live staging. Red proof: dropping
/// the `NO_EXPORT` check from the predicate `multipath_candidates` applies
/// ranks the sibling and pushes the third path beyond `send_max`.
#[test]
fn add_path_source_explain_skips_a_no_export_sibling_like_live_staging() {
    let (explanation, held) = add_path_rank_past_gated_sibling(None, |route| {
        AttrSet::edit(&mut route.attributes, |attrs| {
            attrs.push(PathAttribute::Communities(vec![
                rustbgpd_wire::COMMUNITY_NO_EXPORT,
            ]));
        });
    });
    assert_third_path_matches_wire(&explanation, &held);
}

/// An RFC 7947 §2.3.2 "do not announce to AS 65000" control community is
/// candidate ineligibility toward that peer in the source-scoped Add-Path
/// walk, as in live staging. Red proof: dropping the route-server control
/// check from the predicate `multipath_candidates` applies ranks the
/// sibling and pushes the third path beyond `send_max`.
#[test]
fn add_path_source_explain_skips_an_rs_control_sibling_like_live_staging() {
    let (explanation, held) = add_path_rank_past_gated_sibling(Some(64512), |route| {
        AttrSet::edit(&mut route.attributes, |attrs| {
            attrs.push(PathAttribute::Communities(vec![65000]));
        });
    });
    assert_third_path_matches_wire(&explanation, &held);
}

/// An `LLGR_STALE` sibling is candidate ineligibility toward an eBGP peer
/// that did not advertise LLGR (RFC 9494 §4.3) in the per-client-best walk,
/// as in live staging: with the best path denied by export policy the peer
/// is sent nothing, and explain says every candidate it walked was denied
/// rather than electing the stale sibling. The Add-Path fixture above cannot
/// show this gate: a stale path sorts below every fresh one and a stale
/// source stops at the ladder's own LLGR rung, so it never displaces a
/// rank. Red proof: dropping the LLGR check from the predicate
/// `multipath_candidates` applies elects the stale sibling (`llgr` stop).
#[test]
fn per_client_best_explain_skips_an_llgr_stale_sibling_like_live_staging() {
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let target = PeerId::from_addr("192.0.2.150".parse().unwrap());
    let (outbound_tx, mut outbound_rx) = mpsc::channel(64);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        peer: target,
        session_id: 0,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx,
        export_policy: Some(deny_local_pref_at_least(300)),
        sendable_families: ipv4_sendable(),
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: true,
        interpret_rfc1997: true,
        add_path_send_families: vec![],
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    });

    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 150, 0), 24);
    let mut stale = make_route_with_lp(prefix, Ipv4Addr::new(198, 51, 100, 151), 200);
    AttrSet::edit(&mut stale.attributes, |attrs| {
        attrs.push(PathAttribute::Communities(vec![
            rustbgpd_wire::COMMUNITY_LLGR_STALE,
        ]));
    });
    for route in [
        make_route_with_lp(prefix, Ipv4Addr::new(198, 51, 100, 150), 300),
        stale,
    ] {
        register_test_peer(&mut manager, route.peer, 0);
        manager.handle_update(RibUpdate::RoutesReceived {
            session_id: 0,
            peer: route.peer,
            announced: vec![route],
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        });
        drain_route_chunks(&mut manager);
    }
    let prefix = Prefix::V4(prefix);
    let mut sent = Vec::new();
    while let Ok(update) = outbound_rx.try_recv() {
        sent.extend(
            update
                .announce
                .iter()
                .filter(|route| route.prefix == prefix)
                .map(|route| route.peer),
        );
    }
    assert!(sent.is_empty(), "live staging sends nothing: {sent:?}");

    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::ExplainAdvertisedRoute {
        peer: target,
        prefix,
        rd: None,
        labeled: false,
        source: None,
        reply,
    });
    let explanation = response.try_recv().unwrap().unwrap();
    assert_eq!(explanation.decision, crate::update::ExplainDecision::Deny);
    assert_eq!(
        stopped_gate(&explanation).map(|step| (step.gate, step.code)),
        Some(("best_route", "per_client_none_exportable")),
        "{:?}",
        explanation.gates
    );
    let detail = &stopped_gate(&explanation).unwrap().detail;
    assert!(detail.contains("1 suppressed before ranking"));
    assert!(detail.contains("1 denied by export policy"));
}

/// Peer-scoped `ExplainBestPath` applies the RFC 9234 OTC egress gate live
/// Add-Path staging applies at commit: toward a session whose local role is
/// Customer, a sibling carrying OTC holds no advertised path ID, exactly
/// like the peer's Adj-RIB-Out, and a session without a role still ranks
/// it. Red proof: without the `otc_blocked` clause in
/// `handle_explain_best_path`, explain reports `{198.51.100.161: 2}`.
#[test]
fn explain_best_path_add_path_ranks_match_live_otc_egress() {
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let customer = PeerId::from_addr("192.0.2.160".parse().unwrap());
    let unscoped = PeerId::from_addr("192.0.2.162".parse().unwrap());
    let mut receivers = Vec::new();
    for (peer, local_role) in [
        (customer, Some(rustbgpd_wire::BgpRole::Customer)),
        (unscoped, None),
    ] {
        manager.handle_update(RibUpdate::SetPeerExportContext {
            peer,
            session_id: 0,
            local_role,
        });
        let (outbound_tx, outbound_rx) = mpsc::channel(64);
        receivers.push(outbound_rx);
        manager.handle_update(RibUpdate::PeerUp {
            supersedes: None,
            peer,
            session_id: 0,
            peer_asn: 65160,
            peer_router_id: Ipv4Addr::UNSPECIFIED,
            outbound_tx,
            export_policy: None,
            sendable_families: ipv4_sendable(),
            is_ebgp: true,
            route_reflector_client: false,
            sole_neighbor: false,
            orr_vantage: None,
            per_client_best: false,
            interpret_rfc1997: true,
            add_path_send_families: add_path_limits(ipv4_sendable(), 2),
            negotiated_orf_recv: vec![],
            negotiated_llgr_families: vec![],
        });
    }

    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 160, 0), 24);
    let sibling = Ipv4Addr::new(198, 51, 100, 161);
    let mut otc = make_route_with_lp(prefix, sibling, 100);
    AttrSet::edit(&mut otc.attributes, |attrs| {
        attrs.push(PathAttribute::OnlyToCustomer(64512));
    });
    for route in [
        make_route_with_lp(prefix, Ipv4Addr::new(198, 51, 100, 160), 200),
        otc,
    ] {
        register_test_peer(&mut manager, route.peer, 0);
        manager.handle_update(RibUpdate::RoutesReceived {
            session_id: 0,
            peer: route.peer,
            announced: vec![route],
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        });
        drain_route_chunks(&mut manager);
    }

    let prefix = Prefix::V4(prefix);
    let (explained, held) = explain_ranks_and_adj_rib_out(&mut manager, customer, prefix);
    assert!(held.is_empty(), "OTC egress keeps the sibling off the wire");
    assert_eq!(explained, held);
    let (explained, held) = explain_ranks_and_adj_rib_out(&mut manager, unscoped, prefix);
    assert!(held.contains_key(&peer_v4(sibling)), "{held:?}");
    assert_eq!(explained, held);
}

fn setup_exact_export_empty_wire_manager(
    sources: &[PeerId],
) -> (RibManager, PeerId, mpsc::Receiver<OutboundRouteUpdate>) {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    super::distribution_window::untimed_window(&mut manager);
    for &src in sources {
        register_test_peer(&mut manager, src, 0);
    }
    let target = peer_v4(Ipv4Addr::new(10, 0, 1, 3));
    let (out_tx, mut out_rx) = mpsc::channel(32);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        peer: target,
        session_id: 0,
        peer_asn: 65_000,
        peer_router_id: Ipv4Addr::new(10, 0, 1, 3),
        outbound_tx: out_tx,
        export_policy: None,
        sendable_families: vec![(Afi::Ipv4, Safi::Unicast)],
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: add_path_limits([(Afi::Ipv4, Safi::Unicast)], 2),
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    });
    manager
        .peer_export_encoders
        .insert(target, Arc::new(CommunityCeiling(2)));
    while out_rx.try_recv().is_ok() {}
    (manager, target, out_rx)
}

fn assert_empty_wire_exact_export_rejected(
    manager: &mut RibManager,
    target: PeerId,
    prefix: Ipv4Prefix,
    rejected_source: crate::update::RouteSourceIdentity,
) {
    assert_eq!(
        manager.adj_ribs_out[&target]
            .iter_prefix(&Prefix::V4(prefix))
            .count(),
        0,
        "wire must be empty after the update"
    );
    assert!(
        manager.peer_unexportable.get(&target).is_some_and(|r| {
            r.contains(&crate::update::ExactExportKey::Unicast(
                Prefix::V4(prefix),
                2,
            ))
        }),
        "live pass must record rejection at key 2"
    );
    let (reply, mut rx) = oneshot::channel();
    manager.handle_update(RibUpdate::ExplainAdvertisedRoute {
        peer: target,
        prefix: Prefix::V4(prefix),
        rd: None,
        labeled: false,
        source: Some(rejected_source),
        reply,
    });
    let adv = rx.try_recv().unwrap().expect("ExplainAdvertisedRoute");
    assert_eq!(
        adv.decision,
        crate::update::ExplainDecision::Deny,
        "ExplainAdvertisedRoute must report exact-export rejection: {adv:?}"
    );
    assert_eq!(
        adv.reasons.first().map(|r| r.code),
        Some("exact_export_rejected")
    );

    let (reply, mut rx) = oneshot::channel();
    manager.handle_update(RibUpdate::ExplainBestPath {
        prefix: Prefix::V4(prefix),
        peer: Some(target),
        reply,
    });
    let best = rx.try_recv().unwrap().expect("ExplainBestPath");
    assert!(
        best.candidates.iter().all(|c| c.advertised_path_id == 0),
        "ExplainBestPath must not mark the rejected path advertised: {best:?}"
    );
}

#[test]
fn unsourced_add_path_explain_probes_the_selected_route() {
    let ip = Ipv4Addr::new(10, 0, 1, 1);
    let peer = peer_v4(ip);
    let (mut manager, target, _rx) = setup_exact_export_empty_wire_manager(&[peer]);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    let mut route = make_route_with_lp(prefix, ip, 200);
    AttrSet::edit(&mut route.attributes, |attrs| {
        attrs.push(PathAttribute::Communities(vec![1, 2, 3]));
    });
    manager.handle_update(super::lifecycle::test_routes_received(peer, vec![route]));
    drain_route_chunks(&mut manager);
    let prefix = Prefix::V4(prefix);
    assert_eq!(
        manager.adj_ribs_out[&target].iter_prefix(&prefix).count(),
        0
    );
    let selected = crate::update::RouteSourceIdentity { peer, path_id: 0 };
    for source in [Some(selected), None] {
        let (reply, mut rx) = oneshot::channel();
        manager.handle_update(RibUpdate::ExplainAdvertisedRoute {
            peer: target,
            prefix,
            rd: None,
            labeled: false,
            source,
            reply,
        });
        let adv = rx.try_recv().unwrap().unwrap();
        assert_eq!(adv.decision, crate::update::ExplainDecision::Deny);
        assert_eq!(adv.reasons[0].code, "exact_export_rejected");
        assert_eq!(adv.path_id, u32::from(source.is_some()));
    }
}

/// Both two-peer and single-source multi-path cases: when one update empties
/// the wire (key 1 becomes `NO_ADVERTISE`, key 2 becomes exact-export rejected
/// and recorded under key 2), both explain paths still report the rejection
/// even though planning from an empty table assigns key 1.
#[test]
fn add_path_explain_reports_exact_export_rejection_after_wire_empties() {
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    let make = |ip: Ipv4Addr, path_id: u32, lp: u32, comms: &[u32]| {
        let mut r = make_route_with_lp(prefix, ip, lp);
        r.path_id = path_id;
        if !comms.is_empty() {
            AttrSet::edit(&mut r.attributes, |attrs| {
                attrs.push(PathAttribute::Communities(comms.to_vec()));
            });
        }
        r
    };

    // Case 1: two source peers (pre-existing on main).
    let first_ip = Ipv4Addr::new(10, 0, 1, 1);
    let second_ip = Ipv4Addr::new(10, 0, 1, 2);
    let first = peer_v4(first_ip);
    let second = peer_v4(second_ip);
    let (mut manager, target, mut out_rx) = setup_exact_export_empty_wire_manager(&[first, second]);
    manager.handle_update(super::lifecycle::test_routes_received(
        first,
        vec![make(first_ip, 0, 200, &[])],
    ));
    manager.handle_update(super::lifecycle::test_routes_received(
        second,
        vec![make(second_ip, 0, 100, &[])],
    ));
    drain_route_chunks(&mut manager);
    while out_rx.try_recv().is_ok() {}
    manager.handle_update(super::lifecycle::test_routes_received(
        first,
        vec![make(
            first_ip,
            0,
            200,
            &[rustbgpd_wire::COMMUNITY_NO_ADVERTISE],
        )],
    ));
    manager.handle_update(super::lifecycle::test_routes_received(
        second,
        vec![make(second_ip, 0, 100, &[1, 2, 3])],
    ));
    drain_route_chunks(&mut manager);
    while out_rx.try_recv().is_ok() {}
    assert_empty_wire_exact_export_rejected(
        &mut manager,
        target,
        prefix,
        crate::update::RouteSourceIdentity {
            peer: second,
            path_id: 0,
        },
    );

    // Case 2: single multi-path source (paths 7 and 9 on keys 1 and 2).
    let (mut manager, target, mut out_rx) = setup_exact_export_empty_wire_manager(&[first]);
    manager.handle_update(super::lifecycle::test_routes_received(
        first,
        vec![make(first_ip, 7, 200, &[]), make(first_ip, 9, 100, &[])],
    ));
    drain_route_chunks(&mut manager);
    while out_rx.try_recv().is_ok() {}
    manager.handle_update(super::lifecycle::test_routes_received(
        first,
        vec![
            make(first_ip, 7, 200, &[rustbgpd_wire::COMMUNITY_NO_ADVERTISE]),
            make(first_ip, 9, 100, &[1, 2, 3]),
        ],
    ));
    drain_route_chunks(&mut manager);
    while out_rx.try_recv().is_ok() {}
    assert_empty_wire_exact_export_rejected(
        &mut manager,
        target,
        prefix,
        crate::update::RouteSourceIdentity {
            peer: first,
            path_id: 9,
        },
    );
}

#[tokio::test]
async fn vpn_and_labeled_add_path_explain_refuses_an_absent_route() {
    for limit in [1, 2] {
        assert_absent_add_path_explain_refused(limit).await;
    }
}

async fn assert_absent_add_path_explain_refused(limit: u32) {
    let (tx, rx) = mpsc::channel(8);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());
    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let (out, _rx) = mpsc::channel(8);
    let mut up = registration_with_sender(target, 0, out);
    let RibUpdate::PeerUp {
        sendable_families,
        add_path_send_families,
        ..
    } = &mut up
    else {
        unreachable!()
    };
    *sendable_families = [vpn_sendable(), labeled_sendable()].concat();
    *add_path_send_families = add_path_limits(sendable_families.clone(), limit);
    tx.send(up).await.unwrap();
    let vpn = make_vpn_rib_route(Ipv4Addr::new(10, 0, 0, 1), 7, 100, 100);
    let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 7, 0), 24));
    for rd in [Some(vpn.nlri.route_distinguisher), None] {
        let (reply, result) = oneshot::channel();
        tx.send(RibUpdate::ExplainAdvertisedRoute {
            peer: target,
            prefix,
            rd,
            labeled: rd.is_none(),
            source: None,
            reply,
        })
        .await
        .unwrap();
        let result = result.await.unwrap();
        assert!(
            matches!(&result, Err(crate::update::ExplainAdvertisedRouteError::FailedPrecondition(reason)) if reason.contains("Add-Path")),
            "{result:?}"
        );
    }
    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn peer_best_path_explain_leaves_live_export_hits_alone() {
    let (tx, rx) = mpsc::channel(8);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let roster = manager.export_roster();
    let handle = tokio::spawn(manager.run());
    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let source = Ipv4Addr::new(10, 0, 0, 1);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24);
    let _rx = add_path_explain_peer_up(&tx, target, 2, Some(deny_prefix_chain(prefix))).await;
    tx.send(registering_peer_up(peer_v4(source), 0))
        .await
        .unwrap();
    tx.send(super::lifecycle::test_routes_received(
        peer_v4(source),
        vec![make_route(prefix, source)],
    ))
    .await
    .unwrap();
    let before = published_export_rows(&tx, &roster, Some(target)).await;
    assert_eq!(before[0].evals, 1);
    let answer = query_explain_best_path_for_peer(&tx, Prefix::V4(prefix), target)
        .await
        .unwrap();
    assert!(answer.best.is_some());
    let after = published_export_rows(&tx, &roster, Some(target)).await;
    assert_eq!(after[0].evals, before[0].evals);
    drop(tx);
    handle.await.unwrap();
}

/// VPN and labeled explains name the interface of the source neighbor: two
/// sources share one link-local address and each announces its own keys.
#[tokio::test]
async fn vpn_and_labeled_explains_name_the_source_interface() {
    let (tx, rx) = mpsc::channel(64);
    let cluster_id = Some(Ipv4Addr::new(10, 0, 0, 100));
    let manager = RibManager::new(rx, dummy_query_rx(), None, cluster_id, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let sources = ["eth0", "eth1"].map(|interface| {
        PeerId::allocate(crate::PeerEndpoint::new(
            "fe80::1".parse().unwrap(),
            Some(interface),
            None,
        ))
    });
    let mut outbound = Vec::new();
    for peer in [target, sources[0], sources[1]] {
        let families = [vpn_sendable(), labeled_sendable()].concat();
        outbound
            .push(explain_peer_up(&tx, peer, families, false, true, None, vec![], vec![]).await);
    }
    for (octet, peer) in (7..).zip(sources) {
        let mut vpn = make_vpn_rib_route(Ipv4Addr::new(10, 0, 0, 1), octet, 100, 100);
        vpn.peer = peer;
        let rd = vpn.nlri.route_distinguisher;
        tx.send(RibUpdate::VpnRoutesReceived {
            session_id: 0,
            peer,
            announced: vec![vpn],
            withdrawn: vec![],
        })
        .await
        .unwrap();
        let mut labeled = make_labeled_rib_route(Ipv4Addr::new(10, 0, 0, 1), octet, 200, 100);
        labeled.peer = peer;
        feed_labeled_routes(&tx, peer, vec![labeled]).await;

        let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, octet, 0), 24));
        for explain in [
            query_explain_advertised_vpn_route(&tx, target, prefix, rd).await,
            query_explain_advertised_labeled_route(&tx, target, prefix).await,
        ] {
            assert_eq!(explain.route_peer, Some(peer));
            assert_eq!(explain.route_peer_interface, peer.interface());
        }
    }

    drop(tx);
    handle.await.unwrap();
    assert!(sources.into_iter().all(PeerId::release));
}

fn as_path_accept_chain() -> PolicyChain {
    let mut accept = statement(
        Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0),
        PolicyAction::Permit,
    );
    accept.prefix = None;
    accept.match_as_path = Some(rustbgpd_policy::AsPathRegex::new("_65200_").expect("valid regex"));
    PolicyChain::new(vec![Policy {
        entries: vec![accept],
        default_action: PolicyAction::Deny,
    }])
}

fn as_path_conditional_set(peers: &[PeerId]) -> crate::ConditionalAdvertisementSet {
    use crate::{ConditionalAdvertiseIf, ConditionalAdvertisement, ConditionalAdvertisementSet};
    use rustbgpd_policy::sets::PrefixSetEntry;

    let condition = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 1), 32));
    let definition = ConditionalAdvertisement {
        name: Arc::from("aspath_conditional"),
        advertise_policy: as_path_accept_chain(),
        advertise_if: ConditionalAdvertiseIf::Present,
        condition_prefixes: vec![PrefixSetEntry::exact(condition)],
        condition_policy: None,
        settle_time: Duration::from_secs(5),
        retiring: false,
    };
    ConditionalAdvertisementSet {
        definitions: vec![definition],
        attachments: peers
            .iter()
            .map(|peer| (peer.addr().into(), vec![Arc::from("aspath_conditional")]))
            .collect(),
    }
}

struct WireNextHop(IpAddr);

impl crate::update::ExactExportSnapshot for WireNextHop {
    fn owner_id(&self) -> u64 {
        7
    }

    fn generation(&self) -> u64 {
        0
    }

    fn unicast_wire_next_hop(
        &self,
        _route: &Route,
        _action: Option<&rustbgpd_policy::NextHopAction>,
    ) -> Option<IpAddr> {
        Some(self.0)
    }

    fn probe_announcement(
        &self,
        _candidate: crate::update::ExactExportCandidate<'_>,
    ) -> Result<crate::update::ExactExportResult, crate::update::ExactExportError> {
        Ok(crate::update::ExactExportResult {
            encoded_len: 64,
            max_len: 4_096,
            generation: 0,
        })
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

impl crate::update::ExactExportEncoder for WireNextHop {
    fn owner_id(&self) -> u64 {
        7
    }

    fn snapshot(&self) -> Arc<dyn crate::update::ExactExportSnapshot> {
        Arc::new(Self(self.0))
    }
}

/// A classic IPv4 route with an IPv6 next hop explains the session's wire
/// fallback rather than the staged IPv6 value, and only an IPv6 policy
/// override actually fell back to IPv4 gets the fallback gate.
#[tokio::test]
async fn explain_next_hop_reports_ipv6_override_and_fallback_like_wire() {
    use rustbgpd_policy::NextHopAction;

    let target = PeerId::from_addr("192.0.2.110".parse().unwrap());
    let source = Ipv4Addr::new(198, 51, 100, 110);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 110), 24);
    let v6 = IpAddr::V6("2001:db8::42".parse().unwrap());
    let hop_v4 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9));
    let hop_v6 = IpAddr::V6("2001:db8::99".parse().unwrap());
    let policy = {
        let mut permit = statement(prefix, PolicyAction::Permit);
        permit.modifications.set_next_hop = Some(NextHopAction::Specific(v6));
        PolicyChain::new(vec![Policy {
            entries: vec![permit],
            default_action: PolicyAction::Deny,
        }])
    };

    for (route_v6, export_policy, hop, expect_hop, expect_fallback) in [
        (false, Some(policy.clone()), hop_v4, hop_v4, true),
        (false, Some(policy.clone()), hop_v6, hop_v6, false),
        (true, None, hop_v4, hop_v4, false),
    ] {
        let (tx, rx) = mpsc::channel(64);
        let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        let handle = tokio::spawn(manager.run());
        let (out_tx, out_rx) = mpsc::channel(16);
        let mut up = super::lifecycle::test_peer_up(target, 7, out_tx);
        if let RibUpdate::PeerUp {
            export_policy: target_policy,
            ..
        } = &mut up
        {
            *target_policy = export_policy;
        }
        tx.send(RibUpdate::SetPeerExportEncoder {
            peer: target,
            session_id: 7,
            encoder: Arc::new(WireNextHop(hop)),
        })
        .await
        .unwrap();
        tx.send(up).await.unwrap();
        let _out_rx = out_rx;
        tx.send(registering_peer_up(peer_v4(source), 0))
            .await
            .unwrap();
        let mut route = make_route(prefix, source);
        if route_v6 {
            route.next_hop = v6;
        }
        feed_routes(&tx, peer_v4(source), vec![route]).await;

        let explain = query_explain_advertised_route(&tx, target, Prefix::V4(prefix)).await;
        assert_eq!(explain.decision, crate::update::ExplainDecision::Advertise);
        assert_eq!(explain.next_hop, Some(expect_hop));
        assert_eq!(
            explain
                .gates
                .iter()
                .any(|step| step.code == "ipv6_next_hop_fallback"),
            expect_fallback,
            "route_v6={route_v6} hop={hop:?}"
        );
        drop(tx);
        handle.await.unwrap();
    }
}

/// A source-scoped explain of an ORR-bound peer still names its vantage.
#[tokio::test]
async fn source_scoped_orr_explain_keeps_its_vantage() {
    use crate::orr::fixtures::{A, X};

    let feed = Ipv4Addr::new(10, 9, 9, 9);
    let source = Ipv4Addr::new(192, 0, 2, 1);
    let target_addr = Ipv4Addr::new(10, 0, 0, 3);
    let target = peer_v4(target_addr);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(
        rx,
        dummy_query_rx(),
        None,
        Some(Ipv4Addr::new(10, 255, 0, 1)),
        BgpMetrics::new(),
    );
    let handle = tokio::spawn(manager.run());
    tx.send(registering_peer_up(peer_v4(feed), 0))
        .await
        .unwrap();
    feed_square_topology(&tx, feed).await;
    let _ = query_orr_status(&tx).await;

    let vantage = IpAddr::V4(Ipv4Addr::new(10, 0, A, X));
    let (out_tx, mut out_rx) = mpsc::channel(64);
    let mut up = super::lifecycle::test_peer_up(target, 0, out_tx);
    if let RibUpdate::PeerUp {
        is_ebgp,
        route_reflector_client,
        orr_vantage,
        add_path_send_families,
        ..
    } = &mut up
    {
        *is_ebgp = false;
        *route_reflector_client = true;
        *orr_vantage = Some(vantage);
        *add_path_send_families = add_path_limits(ipv4_sendable(), 2);
    }
    tx.send(up).await.unwrap();
    drain_eor(&mut out_rx).await;

    tx.send(registering_peer_up(peer_v4(source), 0))
        .await
        .unwrap();
    let mut route = make_route(prefix, source);
    route.next_hop = IpAddr::V4(Ipv4Addr::new(10, 0, X, A));
    route.path_id = 5;
    feed_routes(&tx, peer_v4(source), vec![route]).await;

    let explain = query_explain_advertised_source(
        &tx,
        target,
        Prefix::V4(prefix),
        crate::update::RouteSourceIdentity {
            peer: peer_v4(source),
            path_id: 5,
        },
    )
    .await
    .unwrap();
    assert_eq!(explain.decision, crate::update::ExplainDecision::Advertise);
    assert_eq!(explain.orr_vantage, Some(vantage));
    drop(tx);
    handle.await.unwrap();
}

async fn pcb_explain_peer_up(
    tx: &mpsc::Sender<RibUpdate>,
    peer: PeerId,
    policy: Option<PolicyChain>,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let (out_tx, mut out_rx) = mpsc::channel(64);
    let mut up = super::lifecycle::test_peer_up(peer, 0, out_tx);
    if let RibUpdate::PeerUp {
        per_client_best,
        export_policy,
        ..
    } = &mut up
    {
        *per_client_best = true;
        *export_policy = policy;
    }
    tx.send(up).await.unwrap();
    drain_eor(&mut out_rx).await;
    out_rx
}

/// The same AS-path predicate denies the best path while its condition is
/// absent, but permits only that path when used directly as export policy.
#[tokio::test]
async fn explain_matches_as_path_in_both_export_contexts() {
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let best = Ipv4Addr::new(198, 51, 100, 10);
    let second = Ipv4Addr::new(198, 51, 100, 11);
    let classic = peer_v4(Ipv4Addr::new(192, 0, 2, 10));
    let pcb = peer_v4(Ipv4Addr::new(192, 0, 2, 11));
    let ranked = peer_v4(Ipv4Addr::new(192, 0, 2, 12));
    for conditional in [true, false] {
        let (tx, rx) = mpsc::channel(64);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        if conditional {
            manager = manager
                .with_conditional_advertisements(as_path_conditional_set(&[classic, pcb, ranked]));
        }
        let policy = (!conditional).then(as_path_accept_chain);
        let handle = tokio::spawn(manager.run());
        let _classic = explain_peer_up(
            &tx,
            classic,
            ipv4_sendable(),
            true,
            false,
            policy.clone(),
            vec![],
            vec![],
        )
        .await;
        let _ranked = add_path_explain_peer_up(&tx, ranked, 1, policy.clone()).await;
        let _pcb = pcb_explain_peer_up(&tx, pcb, policy).await;
        for (source, asn, pref) in [(best, 65200, 200), (second, 65300, 100)] {
            tx.send(registering_peer_up(peer_v4(source), 0))
                .await
                .unwrap();
            feed_routes(
                &tx,
                peer_v4(source),
                vec![make_multipath_route(prefix, source, vec![asn], pref)],
            )
            .await;
        }
        let classic_result = query_explain_advertised_route(&tx, classic, Prefix::V4(prefix)).await;
        if conditional {
            assert_eq!(
                stopped_gate(&classic_result).unwrap().code,
                "conditional_advertisement_suppressed"
            );
        } else {
            assert_eq!(
                classic_result.decision,
                crate::update::ExplainDecision::Advertise
            );
        }
        let expected = peer_v4(if conditional { second } else { best });
        let selected = query_explain_advertised_route(&tx, pcb, Prefix::V4(prefix)).await;
        let source = query_explain_advertised_source(
            &tx,
            ranked,
            Prefix::V4(prefix),
            crate::update::RouteSourceIdentity {
                peer: expected,
                path_id: 0,
            },
        )
        .await
        .unwrap();
        assert_eq!(source.path_id, 1);
        assert!(
            source
                .reasons
                .iter()
                .any(|reason| reason.code == "ebgp_route")
        );
        if conditional {
            let suppressed = query_explain_advertised_source(
                &tx,
                ranked,
                Prefix::V4(prefix),
                crate::update::RouteSourceIdentity {
                    peer: peer_v4(best),
                    path_id: 0,
                },
            )
            .await
            .unwrap();
            assert_eq!(
                stopped_gate(&suppressed).unwrap().code,
                "conditional_advertisement_suppressed"
            );
        }
        for explain in [selected, source] {
            assert_eq!(explain.decision, crate::update::ExplainDecision::Advertise);
            assert_eq!(explain.route_peer, Some(expected));
        }
        drop(tx);
        handle.await.unwrap();
    }
}

/// A source-scoped Add-Path explain plans a blackholing candidate's key with
/// the same class live staging gives it: the departing blackhole key outranks
/// an ordinary stale key.
#[test]
fn add_path_source_explain_plans_blackholing_class_like_live_staging() {
    let controlled = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 30), 24);
    let target = PeerId::from_addr("192.0.2.30".parse().unwrap());
    let source = Ipv4Addr::new(198, 51, 100, 30);
    let stale_blackhole = Ipv4Addr::new(198, 51, 100, 31);
    let stale_plain = Ipv4Addr::new(198, 51, 100, 32);
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let (out_tx, _out_rx) = mpsc::channel(32);
    let mut up = super::lifecycle::test_peer_up(target, 0, out_tx);
    if let RibUpdate::PeerUp {
        add_path_send_families,
        ..
    } = &mut up
    {
        *add_path_send_families = add_path_limits(ipv4_sendable(), 2);
    }
    manager.handle_update(up);
    register_test_peer(&mut manager, peer_v4(source), 0);
    let mut candidate = make_route_with_lp(controlled, source, 100);
    AttrSet::edit(&mut candidate.attributes, |attrs| {
        attrs.push(PathAttribute::Communities(vec![
            rustbgpd_wire::COMMUNITY_BLACKHOLE,
        ]));
    });
    manager.handle_update(super::lifecycle::test_routes_received(
        peer_v4(source),
        vec![candidate],
    ));
    drain_route_chunks(&mut manager);

    let mut wire = AdjRibOut::new(target);
    let mut departing_blackhole = make_route_with_lp(controlled, stale_blackhole, 200);
    departing_blackhole.path_id = 1;
    AttrSet::edit(&mut departing_blackhole.attributes, |attrs| {
        attrs.push(PathAttribute::Communities(vec![
            rustbgpd_wire::COMMUNITY_BLACKHOLE,
        ]));
    });
    let mut stale_ordinary = make_route_with_lp(controlled, stale_plain, 200);
    stale_ordinary.path_id = 2;
    wire.insert(departing_blackhole);
    wire.insert(stale_ordinary);
    manager.adj_ribs_out.insert(target, wire);

    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::ExplainAdvertisedRoute {
        peer: target,
        prefix: Prefix::V4(controlled),
        rd: None,
        labeled: false,
        source: Some(crate::update::RouteSourceIdentity {
            peer: peer_v4(source),
            path_id: 0,
        }),
        reply,
    });
    let explain = response.try_recv().unwrap().unwrap();
    assert_eq!(explain.decision, crate::update::ExplainDecision::Advertise);
    assert_eq!(
        explain.path_id, 1,
        "blackholing candidate takes the departing blackhole key"
    );
}

/// The Add-Path source walk stops once the queried source is inside the send
/// limit, not on an unrelated candidate that shares only its peer or path ID.
#[test]
fn add_path_source_explain_stops_walk_only_for_the_queried_source() {
    let controlled = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 31), 24);
    let target = PeerId::from_addr("192.0.2.31".parse().unwrap());
    let first = Ipv4Addr::new(198, 51, 100, 41);
    let path7_other_peer = Ipv4Addr::new(198, 51, 100, 42);
    let source = Ipv4Addr::new(198, 51, 100, 43);
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let (out_tx, _out_rx) = mpsc::channel(32);
    let mut up = super::lifecycle::test_peer_up(target, 0, out_tx);
    if let RibUpdate::PeerUp {
        add_path_send_families,
        ..
    } = &mut up
    {
        *add_path_send_families = add_path_limits(ipv4_sendable(), 1);
    }
    manager.handle_update(up);
    for peer in [first, path7_other_peer, source] {
        register_test_peer(&mut manager, peer_v4(peer), 0);
    }
    let mut first_route = make_route_with_lp(controlled, first, 400);
    first_route.path_id = 0;
    let mut other_path7 = make_route_with_lp(controlled, path7_other_peer, 300);
    other_path7.path_id = 7;
    let mut source_path8 = make_route_with_lp(controlled, source, 200);
    source_path8.path_id = 8;
    let mut source_path7 = make_route_with_lp(controlled, source, 100);
    source_path7.path_id = 7;
    manager.handle_update(super::lifecycle::test_routes_received(
        peer_v4(first),
        vec![first_route],
    ));
    manager.handle_update(super::lifecycle::test_routes_received(
        peer_v4(path7_other_peer),
        vec![other_path7],
    ));
    manager.handle_update(super::lifecycle::test_routes_received(
        peer_v4(source),
        vec![source_path8, source_path7],
    ));
    drain_route_chunks(&mut manager);

    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::ExplainAdvertisedRoute {
        peer: target,
        prefix: Prefix::V4(controlled),
        rd: None,
        labeled: false,
        source: Some(crate::update::RouteSourceIdentity {
            peer: peer_v4(source),
            path_id: 7,
        }),
        reply,
    });
    let explain = response.try_recv().unwrap().unwrap();
    assert_eq!(explain.decision, crate::update::ExplainDecision::Deny);
    assert_eq!(explain.path_id, 0);
    assert_eq!(
        stopped_gate(&explain).map(|step| (step.gate, step.code)),
        Some(("add_path_send_max", "beyond_send_max"))
    );
}

/// A per-client-best explanation whose candidates are all suppressed before
/// ranking names the best suppressed candidate under the setting. Without
/// validation ranking that is the higher `LOCAL_PREF` path; with it, the
/// Valid path wins.
#[test]
fn per_client_export_explain_best_suppressed_route_follows_ranking() {
    use rustbgpd_rpki::{VrpEntry, VrpTable};

    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 7), 32);
    let target = peer_v4(Ipv4Addr::new(192, 0, 2, 31));
    let source_a = Ipv4Addr::new(198, 51, 100, 41);
    let source_b = Ipv4Addr::new(198, 51, 100, 42);
    for (ranking, expected_gate, expected_code) in [
        (
            crate::ValidationRanking::Off,
            "no_advertise",
            "no_advertise_suppressed",
        ),
        (
            crate::ValidationRanking::On,
            "no_export",
            "no_export_suppressed",
        ),
    ] {
        let (_tx, rx) = mpsc::channel(8);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
            .with_validation_ranking(ranking);
        let (out_tx, _out_rx) = mpsc::channel(32);
        let mut up = super::lifecycle::test_peer_up(target, 0, out_tx);
        if let RibUpdate::PeerUp {
            per_client_best, ..
        } = &mut up
        {
            *per_client_best = true;
        }
        manager.handle_update(up);
        for source in [source_a, source_b] {
            register_test_peer(&mut manager, peer_v4(source), 0);
        }
        manager.handle_rpki_cache_update(
            Arc::new(VrpTable::new(vec![VrpEntry {
                prefix: prefix.addr.into(),
                prefix_len: prefix.len,
                max_len: prefix.len,
                origin_asn: 65005,
            }])),
            None,
        );
        let mut no_advertise = make_multipath_route(prefix, source_a, vec![65001, 65003], 200);
        AttrSet::edit(&mut no_advertise.attributes, |attrs| {
            attrs.push(PathAttribute::Communities(vec![
                rustbgpd_wire::COMMUNITY_NO_ADVERTISE,
            ]));
        });
        let mut no_export = make_multipath_route(prefix, source_b, vec![65001, 65005], 100);
        AttrSet::edit(&mut no_export.attributes, |attrs| {
            attrs.push(PathAttribute::Communities(vec![
                rustbgpd_wire::COMMUNITY_NO_EXPORT,
            ]));
        });
        for (source, route) in [(source_a, no_advertise), (source_b, no_export)] {
            manager.handle_update(super::lifecycle::test_routes_received(
                peer_v4(source),
                vec![route],
            ));
        }
        drain_route_chunks(&mut manager);
        let (reply, mut explained) = oneshot::channel();
        manager.handle_update(RibUpdate::ExplainAdvertisedRoute {
            peer: target,
            prefix: Prefix::V4(prefix),
            rd: None,
            labeled: false,
            source: None,
            reply,
        });
        let explain = explained.try_recv().unwrap().unwrap();
        assert_eq!(
            explain.decision,
            crate::update::ExplainDecision::Deny,
            "{ranking:?}"
        );
        let stop = stopped_gate(&explain).expect("every candidate is suppressed");
        assert_eq!(
            (stop.gate, stop.code),
            (expected_gate, expected_code),
            "{ranking:?}"
        );
    }
}

/// A source-scoped Add-Path explanation assigns outbound path IDs in the
/// ranking order. The queried source's ID flips with the setting.
#[test]
fn source_scoped_add_path_explain_rank_follows_validation_ranking() {
    use rustbgpd_rpki::{VrpEntry, VrpTable};

    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 8), 32);
    let target = peer_v4(Ipv4Addr::new(192, 0, 2, 32));
    let source_a = Ipv4Addr::new(198, 51, 100, 43);
    let source_b = Ipv4Addr::new(198, 51, 100, 44);
    for (ranking, expected_a, expected_b) in [
        (crate::ValidationRanking::Off, 1, 2),
        (crate::ValidationRanking::On, 2, 1),
    ] {
        let (_tx, rx) = mpsc::channel(8);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
            .with_validation_ranking(ranking);
        manager.test_force_ungrouped = true;
        let (out_tx, _out_rx) = mpsc::channel(32);
        let mut up = super::lifecycle::test_peer_up(target, 0, out_tx);
        if let RibUpdate::PeerUp {
            add_path_send_families,
            ..
        } = &mut up
        {
            *add_path_send_families = add_path_limits(ipv4_sendable(), 2);
        }
        manager.handle_update(up);
        for source in [source_a, source_b] {
            register_test_peer(&mut manager, peer_v4(source), 0);
        }
        manager.handle_rpki_cache_update(
            Arc::new(VrpTable::new(vec![VrpEntry {
                prefix: prefix.addr.into(),
                prefix_len: prefix.len,
                max_len: prefix.len,
                origin_asn: 65005,
            }])),
            None,
        );
        let a = make_multipath_route(prefix, source_a, vec![65001, 65003], 200);
        let b = make_multipath_route(prefix, source_b, vec![65001, 65005], 100);
        manager.handle_update(super::lifecycle::test_routes_received(
            peer_v4(source_a),
            vec![a],
        ));
        manager.handle_update(super::lifecycle::test_routes_received(
            peer_v4(source_b),
            vec![b],
        ));
        drain_route_chunks(&mut manager);
        // Explain must assign keys from the ranked walk, not reuse keys the
        // earlier live distribution assigned before the query.
        manager.adj_ribs_out.remove(&target);
        for (source, expected) in [(source_a, expected_a), (source_b, expected_b)] {
            let (reply, mut explained) = oneshot::channel();
            manager.handle_update(RibUpdate::ExplainAdvertisedRoute {
                peer: target,
                prefix: Prefix::V4(prefix),
                rd: None,
                labeled: false,
                source: Some(crate::update::RouteSourceIdentity {
                    peer: peer_v4(source),
                    path_id: 0,
                }),
                reply,
            });
            let explain = explained.try_recv().unwrap().unwrap();
            assert_eq!(
                explain.decision,
                crate::update::ExplainDecision::Advertise,
                "{ranking:?} {source}"
            );
            assert_eq!(explain.path_id, expected, "{ranking:?} {source}");
        }
    }
}

/// Peer-scoped `ExplainBestPath` Add-Path ranks follow the ranking setting:
/// the best path and a candidate's assigned outbound path ID both move.
#[test]
fn peer_scoped_explain_best_path_ranks_add_path_candidates_by_validation() {
    use rustbgpd_rpki::{VrpEntry, VrpTable};

    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 9), 32);
    let target = peer_v4(Ipv4Addr::new(192, 0, 2, 33));
    let source_a = Ipv4Addr::new(198, 51, 100, 45);
    let source_b = Ipv4Addr::new(198, 51, 100, 46);
    let source_c = Ipv4Addr::new(198, 51, 100, 47);
    for (ranking, best, expected_c) in [
        (crate::ValidationRanking::Off, source_a, 3),
        (crate::ValidationRanking::On, source_b, 2),
    ] {
        let (_tx, rx) = mpsc::channel(8);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
            .with_validation_ranking(ranking);
        manager.test_force_ungrouped = true;
        let (out_tx, _out_rx) = mpsc::channel(32);
        let mut up = super::lifecycle::test_peer_up(target, 0, out_tx);
        if let RibUpdate::PeerUp {
            add_path_send_families,
            ..
        } = &mut up
        {
            *add_path_send_families = add_path_limits(ipv4_sendable(), 3);
        }
        manager.handle_update(up);
        for source in [source_a, source_b, source_c] {
            register_test_peer(&mut manager, peer_v4(source), 0);
        }
        manager.handle_rpki_cache_update(
            Arc::new(VrpTable::new(vec![VrpEntry {
                prefix: prefix.addr.into(),
                prefix_len: prefix.len,
                max_len: prefix.len,
                origin_asn: 65005,
            }])),
            None,
        );
        let a = make_multipath_route(prefix, source_a, vec![65001, 65003], 300);
        let b = make_multipath_route(prefix, source_b, vec![65001, 65005], 200);
        let c = make_multipath_route(prefix, source_c, vec![65001, 65005], 100);
        for (source, route) in [(source_a, a), (source_b, b), (source_c, c)] {
            manager.handle_update(super::lifecycle::test_routes_received(
                peer_v4(source),
                vec![route],
            ));
        }
        drain_route_chunks(&mut manager);
        // Explain must plan ranks from its own sorted walk.
        manager.adj_ribs_out.remove(&target);
        let (reply, mut explained) = oneshot::channel();
        manager.handle_update(RibUpdate::ExplainBestPath {
            prefix: Prefix::V4(prefix),
            peer: Some(target),
            reply,
        });
        let explain = explained.try_recv().unwrap().unwrap();
        assert_eq!(
            explain.best.as_ref().map(|route| route.peer),
            Some(peer_v4(best)),
            "{ranking:?}"
        );
        let candidate_c = explain
            .candidates
            .iter()
            .find(|candidate| candidate.route.peer == peer_v4(source_c))
            .expect("source C is a candidate");
        assert_eq!(candidate_c.advertised_path_id, expected_c, "{ranking:?}");
    }
}
