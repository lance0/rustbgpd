//! RFC 7947 §2.3.2 per-client best-path (route-server path-hiding
//! mitigation) stages the first candidate permitted by policy and OTC
//! egress at `path_id 0`. These tests pin the §2.3 scenario itself, the
//! churn/stability contract (the `OpenBGPd` `rde evaluate all` bug
//! class: spurious 2nd-best withdrawals / re-advertisements), the
//! single-best presentation shape, and the refresh/GShut replays.

use crate::PeerId;
use crate::attr_set::AttrSet;
use crate::test_support::peer_v4;
use rustbgpd_policy::{
    CommunityMatch, Policy, PolicyAction, PolicyChain, PolicyStatement, RouteModifications,
};

use super::*;

/// Community attached to the Loc-RIB best so a client chain can deny it:
/// 65000:99.
const DENIED_COMMUNITY: u32 = 0xFDE8_0063;

/// Export chain denying routes tagged `65000:99`, permitting the rest.
fn deny_tagged_chain() -> PolicyChain {
    PolicyChain::new(vec![Policy {
        entries: vec![PolicyStatement {
            prefix: None,
            ge: None,
            le: None,
            action: PolicyAction::Deny,
            match_community: vec![CommunityMatch::Standard {
                value: DENIED_COMMUNITY,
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
        }],
        default_action: PolicyAction::Permit,
    }])
}

/// An eBGP route with an AS path and optional standard communities.
fn ebgp_route(prefix: Ipv4Prefix, peer: Ipv4Addr, asns: Vec<u32>, communities: Vec<u32>) -> Route {
    let mut attributes = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(asns)],
        }),
    ];
    if !communities.is_empty() {
        attributes.push(PathAttribute::Communities(communities));
    }
    Route {
        prefix: Prefix::V4(prefix),
        next_hop: IpAddr::V4(peer),
        link_local_next_hop: None,
        next_hop_scope: None,
        peer: peer_v4(peer),
        attributes: AttrSet::new(attributes),
        received_at: crate::route::ReceivedAt::now(),
        origin_type: crate::route::RouteOrigin::Ebgp,
        peer_router_id: session_router_id(IpAddr::V4(peer)),
        is_stale: false,
        status: crate::route::PathStatus::default(),
        path_id: 0,
        validation_state: rustbgpd_wire::RpkiValidation::NotFound,
        aspa_state: rustbgpd_wire::AspaValidation::Unknown,
        received_as_path: None,
        aspa_context: crate::route::AspaContextId::DEFAULT,
    }
}

fn ebgp_route_v6(
    prefix: Ipv6Prefix,
    peer: Ipv4Addr,
    asns: Vec<u32>,
    communities: Vec<u32>,
) -> Route {
    let mut route = ebgp_route(
        Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0),
        peer,
        asns,
        communities,
    );
    route.prefix = Prefix::V6(prefix);
    route.next_hop = IpAddr::V6("2001:db8::2".parse().unwrap());
    route
}

/// Bring up an eBGP client peer (no Add-Path) with the given export
/// chain and per-client-best flag. Does NOT drain the initial dump.
async fn client_peer_up(
    tx: &mpsc::Sender<RibUpdate>,
    peer: PeerId,
    export_policy: Option<PolicyChain>,
    per_client_best: bool,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    client_peer_up_for(tx, peer, export_policy, per_client_best, Afi::Ipv4).await
}

async fn client_peer_up_for(
    tx: &mpsc::Sender<RibUpdate>,
    peer: PeerId,
    export_policy: Option<PolicyChain>,
    per_client_best: bool,
    afi: Afi,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let (out_tx, out_rx) = mpsc::channel(64);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        session_id: 0,
        peer,
        peer_asn: 65100,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: out_tx,
        export_policy,
        sendable_families: vec![(afi, Safi::Unicast)],
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best,
        interpret_rfc1997: true,
        add_path_send_families: vec![],
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();
    out_rx
}

/// Announce `routes` from `source` (each route's `peer` must equal
/// `source`).
async fn announce_from(tx: &mpsc::Sender<RibUpdate>, source: Ipv4Addr, routes: Vec<Route>) {
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(source),
        announced: routes,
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

async fn next_outbound(rx: &mut mpsc::Receiver<OutboundRouteUpdate>) -> OutboundRouteUpdate {
    delivered(
        tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("expected an outbound update within 2s")
            .expect("outbound channel open"),
    )
}

/// Round-trip a query so all prior sends are fully processed.
async fn sync(tx: &mpsc::Sender<RibUpdate>) {
    let _ = query_best_routes(tx).await;
}

const PREFIX: (Ipv4Addr, u8) = (Ipv4Addr::new(203, 0, 113, 0), 24);

fn prefix() -> Ipv4Prefix {
    Ipv4Prefix::new(PREFIX.0, PREFIX.1)
}

const SOURCE_A: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1); // Loc-RIB best (tagged)
const SOURCE_B: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2); // runner-up
const SOURCE_E: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 5); // third-best

fn best_route() -> Route {
    ebgp_route(prefix(), SOURCE_A, vec![65001], vec![DENIED_COMMUNITY])
}

fn runner_up_route() -> Route {
    ebgp_route(prefix(), SOURCE_B, vec![65002, 65002], vec![])
}

fn third_route() -> Route {
    ebgp_route(prefix(), SOURCE_E, vec![65005, 65005, 65005], vec![])
}

/// The RFC 7947 §2.3 scenario. Two candidates; the Loc-RIB best is
/// denied by the client's export chain:
/// - without `per_client_best`, the client gets NOTHING (today's
///   documented path-hiding behavior — pinned);
/// - with `per_client_best`, the client receives the runner-up, staged
///   at `path_id 0` (Adj-RIB-Out presents the single-best shape).
#[tokio::test]
async fn best_denied_single_best_hides_per_client_best_sends_runner_up() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());
    tx.send(registering_peer_up(peer_v4(SOURCE_A), 0))
        .await
        .unwrap();
    tx.send(registering_peer_up(peer_v4(SOURCE_B), 0))
        .await
        .unwrap();

    announce_from(&tx, SOURCE_A, vec![best_route()]).await;
    announce_from(&tx, SOURCE_B, vec![runner_up_route()]).await;
    sync(&tx).await;
    // Best-path sanity: A's shorter AS path wins the Loc-RIB.
    let best = query_best_routes(&tx).await;
    assert_eq!(best.len(), 1);
    assert_eq!(best[0].peer, peer_v4(SOURCE_A));

    // Single-best client: the denied best hides the prefix entirely.
    let hidden = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
    let mut hidden_rx = client_peer_up(&tx, hidden, Some(deny_tagged_chain()), false).await;
    drain_eor(&mut hidden_rx).await; // initial dump: EoR only, no routes

    // Per-client-best client: same chain, receives the runner-up.
    let mitigated = peer_v4(Ipv4Addr::new(10, 0, 0, 4));
    let mut mitigated_rx = client_peer_up(&tx, mitigated, Some(deny_tagged_chain()), true).await;
    let dump = next_outbound(&mut mitigated_rx).await;
    assert_eq!(dump.announce.len(), 1, "exactly the filtered best");
    assert_eq!(dump.announce[0].peer, peer_v4(SOURCE_B));
    assert_eq!(dump.announce[0].path_id, 0, "single-best shape");
    assert_eq!(dump.unicast_withdrawals().count(), 0);
    drain_eor(&mut mitigated_rx).await;

    // Adj-RIB-Out / ListAdvertisedRoutes present the same shape.
    let advertised = collect_advertised_routes(&tx, mitigated).await;
    assert_eq!(advertised.len(), 1);
    assert_eq!(advertised[0].peer, peer_v4(SOURCE_B));
    assert_eq!(advertised[0].path_id, 0);

    assert!(
        collect_advertised_routes(&tx, hidden).await.is_empty(),
        "path hiding pinned"
    );

    drop(tx);
    handle.await.unwrap();
}

/// The same runner-up substitution for an IPv6 prefix: the
/// single-best client stays hidden while the per-client-best client receives
/// the IPv6 runner-up at `path_id 0`.
#[tokio::test]
async fn ipv6_per_client_best_sends_runner_up_when_global_best_denied() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());
    tx.send(registering_peer_up(peer_v4(SOURCE_A), 0))
        .await
        .unwrap();
    tx.send(registering_peer_up(peer_v4(SOURCE_B), 0))
        .await
        .unwrap();
    let prefix = Ipv6Prefix::new("2001:db8:113::".parse().unwrap(), 48);
    announce_from(
        &tx,
        SOURCE_A,
        vec![ebgp_route_v6(
            prefix,
            SOURCE_A,
            vec![65001],
            vec![DENIED_COMMUNITY],
        )],
    )
    .await;
    announce_from(
        &tx,
        SOURCE_B,
        vec![ebgp_route_v6(prefix, SOURCE_B, vec![65002, 65002], vec![])],
    )
    .await;
    sync(&tx).await;

    let hidden = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
    let mut hidden_rx =
        client_peer_up_for(&tx, hidden, Some(deny_tagged_chain()), false, Afi::Ipv6).await;
    drain_eor(&mut hidden_rx).await;

    let mitigated = peer_v4(Ipv4Addr::new(10, 0, 0, 4));
    let mut mitigated_rx =
        client_peer_up_for(&tx, mitigated, Some(deny_tagged_chain()), true, Afi::Ipv6).await;
    let dump = next_outbound(&mut mitigated_rx).await;
    assert_eq!(dump.announce.len(), 1, "exactly the filtered IPv6 best");
    assert_eq!(dump.announce[0].peer, peer_v4(SOURCE_B));
    assert_eq!(dump.announce[0].prefix, Prefix::V6(prefix));
    assert_eq!(dump.announce[0].path_id, 0, "single-best shape");
    assert_eq!(dump.unicast_withdrawals().count(), 0);
    drain_eor(&mut mitigated_rx).await;
    assert!(
        collect_advertised_routes(&tx, hidden).await.is_empty(),
        "single-best path hiding applies to IPv6"
    );

    drop(tx);
    handle.await.unwrap();
}

/// A per-client-best target treats `NO_ADVERTISE` as candidate
/// ineligibility before policy. When the current winner becomes scoped,
/// the next permitted candidate replaces it at path-id 0 without a
/// withdraw/announce gap, even if policy would remove the community.
#[tokio::test]
async fn no_advertise_winner_is_replaced_by_per_client_runner_up_before_policy() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());
    tx.send(registering_peer_up(peer_v4(SOURCE_A), 0))
        .await
        .unwrap();
    tx.send(registering_peer_up(peer_v4(SOURCE_B), 0))
        .await
        .unwrap();

    let initial_best = ebgp_route(prefix(), SOURCE_A, vec![65001], vec![]);
    announce_from(&tx, SOURCE_A, vec![initial_best]).await;
    announce_from(&tx, SOURCE_B, vec![runner_up_route()]).await;
    sync(&tx).await;

    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 40));
    let mut out_rx = client_peer_up(
        &tx,
        target,
        Some(super::unicast::no_advertise_removal_chain(false)),
        true,
    )
    .await;
    let initial = next_outbound(&mut out_rx).await;
    assert_eq!(initial.announce.len(), 1);
    assert_eq!(initial.announce[0].peer, peer_v4(SOURCE_A));
    assert_eq!(initial.announce[0].path_id, 0);
    drain_eor(&mut out_rx).await;

    announce_from(
        &tx,
        SOURCE_A,
        vec![ebgp_route(
            prefix(),
            SOURCE_A,
            vec![65001],
            vec![rustbgpd_wire::COMMUNITY_NO_ADVERTISE],
        )],
    )
    .await;
    sync(&tx).await;

    let replacement = out_rx
        .try_recv()
        .map(delivered)
        .expect("runner-up replacement emitted after query synchronization");
    assert_eq!(replacement.announce.len(), 1);
    assert_eq!(replacement.announce[0].peer, peer_v4(SOURCE_B));
    assert_eq!(replacement.announce[0].path_id, 0);
    assert!(
        replacement.unicast_withdrawals().next().is_none(),
        "path-id 0 replacement is an implicit withdraw"
    );
    assert!(out_rx.try_recv().map(delivered).is_err());

    let advertised = collect_advertised_routes(&tx, target).await;
    assert_eq!(advertised.len(), 1);
    assert_eq!(advertised[0].peer, peer_v4(SOURCE_B));
    assert_eq!(advertised[0].path_id, 0);

    let (reply, response) = oneshot::channel();
    tx.send(RibUpdate::ReplacePeerExportPolicy {
        expected_registration: None,
        peer: target,
        export_policy: Some(super::unicast::no_advertise_addition_chain(false)),
        reply,
    })
    .await
    .unwrap();
    assert_eq!(response.await.unwrap(), Ok(()));
    sync(&tx).await;

    let update = out_rx
        .try_recv()
        .map(delivered)
        .expect("policy-added NO_ADVERTISE withdraws the per-client winner");
    assert!(update.announce.is_empty());
    assert_eq!(
        update.unicast_withdrawals().copied().collect::<Vec<_>>(),
        vec![(Prefix::V4(prefix()), 0)]
    );
    let response = collect_advertised_routes(&tx, target).await;
    assert!(response.is_empty());

    let explain = query_explain_advertised_route(&tx, target, Prefix::V4(prefix())).await;
    assert_eq!(explain.decision, crate::update::ExplainDecision::Deny);
    assert_eq!(
        explain.gates.last().map(|step| (step.gate, step.code)),
        Some(("no_advertise", "no_advertise_policy_suppressed"))
    );
    assert!(
        explain
            .modifications
            .communities_add
            .contains(&rustbgpd_wire::COMMUNITY_NO_ADVERTISE)
    );
    assert!(
        explain
            .reasons
            .iter()
            .any(|reason| reason.code == "per_client_candidate_no_advertise")
    );

    drop(tx);
    handle.await.unwrap();
}

/// Split horizon inside the collector: the member sourcing the Loc-RIB
/// best receives the runner-up (its own path is excluded from its
/// candidate set), where single-best would have sent nothing.
#[tokio::test]
async fn source_member_of_best_gets_runner_up() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());
    tx.send(registering_peer_up(peer_v4(SOURCE_B), 0))
        .await
        .unwrap();

    // A is an outbound per-client-best client AND the source of the best.
    let a = peer_v4(SOURCE_A);
    let mut a_rx = client_peer_up(&tx, a, None, true).await;
    drain_eor(&mut a_rx).await;

    announce_from(&tx, SOURCE_A, vec![best_route()]).await;
    sync(&tx).await;
    // Only candidate is A's own route: split horizon, nothing sent.
    assert!(
        a_rx.try_recv().map(delivered).is_err(),
        "own route never echoes back"
    );

    announce_from(&tx, SOURCE_B, vec![runner_up_route()]).await;
    sync(&tx).await;
    let update = next_outbound(&mut a_rx).await;
    assert_eq!(update.announce.len(), 1);
    assert_eq!(update.announce[0].peer, peer_v4(SOURCE_B));
    assert_eq!(update.announce[0].path_id, 0);
    assert_eq!(update.unicast_withdrawals().count(), 0);

    drop(tx);
    handle.await.unwrap();
}

/// ADR-0126: a GROUPED per-client-best member takes the dedicated
/// per-client-best explain arm, with its advertised-state diff
/// materialized from the group's `adv(m)` view — so explain for the
/// winner's source names the RUNNER-UP (the lane substitution on its
/// wire), reports it in sync, and carries the update-group identity.
#[tokio::test]
async fn grouped_source_member_explain_names_runner_up_substitution() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());
    tx.send(registering_peer_up(peer_v4(SOURCE_B), 0))
        .await
        .unwrap();

    // Two shareable-chain unicast-only per-client-best members: since
    // the classifier flip they share one mitigated group.
    let a = peer_v4(SOURCE_A);
    let e = peer_v4(SOURCE_E);
    let mut a_rx = client_peer_up(&tx, a, None, true).await;
    drain_eor(&mut a_rx).await;
    let mut e_rx = client_peer_up(&tx, e, None, true).await;
    drain_eor(&mut e_rx).await;
    let membership = |peer| {
        let tx = tx.clone();
        async move {
            let (reply_tx, reply_rx) = oneshot::channel();
            tx.send(RibUpdate::QueryPeerUpdateGroup {
                peer,
                reply: reply_tx,
            })
            .await
            .unwrap();
            reply_rx.await.unwrap()
        }
    };
    let group = membership(a).await;
    assert!(group.starts_with("group:"), "grouped member: {group}");
    assert_eq!(membership(e).await, group);

    // A sources the winner; B's route is the runner-up in the lane.
    announce_from(
        &tx,
        SOURCE_A,
        vec![ebgp_route(prefix(), SOURCE_A, vec![65001], vec![])],
    )
    .await;
    announce_from(&tx, SOURCE_B, vec![runner_up_route()]).await;
    sync(&tx).await;
    let update = next_outbound(&mut a_rx).await;
    assert_eq!(update.announce.len(), 1);
    assert_eq!(update.announce[0].peer, peer_v4(SOURCE_B));

    let explain = query_explain_advertised_route(&tx, a, Prefix::V4(prefix())).await;
    assert_eq!(explain.decision, crate::update::ExplainDecision::Advertise);
    assert_eq!(
        explain.route_peer,
        Some(peer_v4(SOURCE_B)),
        "explain for source(w) names the runner-up substitution"
    );
    assert!(
        explain.already_advertised,
        "the substitution is on the member's wire — explain must report in sync"
    );
    assert!(
        explain.update_group_id.is_some(),
        "a grouped member's explain carries its update-group identity"
    );

    // The non-source member's explain names the winner, also in sync.
    let e_update = next_outbound(&mut e_rx).await;
    assert_eq!(e_update.announce[0].peer, peer_v4(SOURCE_A));
    let explain = query_explain_advertised_route(&tx, e, Prefix::V4(prefix())).await;
    assert_eq!(explain.route_peer, Some(peer_v4(SOURCE_A)));
    assert!(explain.already_advertised);

    drop(tx);
    handle.await.unwrap();
}

/// The `OpenBGPd` `rde evaluate all` bug-class pins:
/// (a) a candidate change that does NOT alter the client's filtered
///     best produces NO re-announcement (equality suppression);
/// (b) withdrawing the current filtered best converges to the next
///     candidate as a clean implicit replace — announce only, no
///     spurious withdraw+announce pair;
/// (c) a policy "reload" with identical content produces zero wire
///     churn (the resync diffs against Adj-RIB-Out);
/// plus the `GShut` force replay re-emits the filtered best (the force
/// path deliberately bypasses the equality check).
#[tokio::test]
async fn candidate_churn_produces_minimal_deltas() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());
    tx.send(registering_peer_up(peer_v4(SOURCE_A), 0))
        .await
        .unwrap();
    tx.send(registering_peer_up(peer_v4(SOURCE_B), 0))
        .await
        .unwrap();
    tx.send(registering_peer_up(peer_v4(SOURCE_E), 0))
        .await
        .unwrap();

    announce_from(&tx, SOURCE_A, vec![best_route()]).await;
    announce_from(&tx, SOURCE_B, vec![runner_up_route()]).await;

    let client = peer_v4(Ipv4Addr::new(10, 0, 0, 4));
    let mut client_rx = client_peer_up(&tx, client, Some(deny_tagged_chain()), true).await;
    let dump = next_outbound(&mut client_rx).await;
    assert_eq!(dump.announce.len(), 1);
    assert_eq!(dump.announce[0].peer, peer_v4(SOURCE_B));
    drain_eor(&mut client_rx).await;

    // (a) new WORSE candidate: filtered best stays B — no wire traffic.
    announce_from(&tx, SOURCE_E, vec![third_route()]).await;
    sync(&tx).await;
    assert!(
        client_rx.try_recv().map(delivered).is_err(),
        "unchanged filtered best must not re-announce"
    );

    // (a) denied best changes attributes: still denied — no wire traffic.
    let mut retagged_best = best_route();
    AttrSet::edit(&mut retagged_best.attributes, |attrs| {
        attrs.push(PathAttribute::Med(50));
    });
    announce_from(&tx, SOURCE_A, vec![retagged_best]).await;
    sync(&tx).await;
    assert!(
        client_rx.try_recv().map(delivered).is_err(),
        "churn on the denied best must not leak to the client"
    );

    // (b) withdraw the filtered best: implicit replace to the next
    // candidate — announce E, withdraw NOTHING (same path_id 0).
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(SOURCE_B),
        announced: vec![],
        withdrawn: vec![(Prefix::V4(prefix()), 0)],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    sync(&tx).await;
    let update = next_outbound(&mut client_rx).await;
    assert_eq!(update.announce.len(), 1);
    assert_eq!(update.announce[0].peer, peer_v4(SOURCE_E));
    assert_eq!(update.announce[0].path_id, 0);
    assert!(
        update.unicast_withdrawals().next().is_none(),
        "filtered-best flip must be an implicit replace, not withdraw+announce"
    );
    assert!(
        client_rx.try_recv().map(delivered).is_err(),
        "exactly one update"
    );

    // (c) reload-with-unchanged-policy: replace the chain with
    // content-equal contents — the resync must be fully suppressed.
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(RibUpdate::ReplacePeerExportPolicy {
        expected_registration: None,
        peer: client,
        export_policy: Some(deny_tagged_chain()),
        reply: reply_tx,
    })
    .await
    .unwrap();
    reply_rx.await.unwrap().unwrap();
    sync(&tx).await;
    assert!(
        client_rx.try_recv().map(delivered).is_err(),
        "no-op policy reload must produce zero wire churn"
    );

    // GShut-style force replay bypasses the equality check and re-emits
    // the current filtered best unchanged.
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(RibUpdate::RefreshPeerOutbound {
        peer: client,
        reply: reply_tx,
        done: None,
    })
    .await
    .unwrap();
    reply_rx.await.unwrap().unwrap();
    let update = next_outbound(&mut client_rx).await;
    assert_eq!(update.announce.len(), 1);
    assert_eq!(update.announce[0].peer, peer_v4(SOURCE_E));
    assert_eq!(update.announce[0].path_id, 0);
    assert_eq!(update.unicast_withdrawals().count(), 0);

    drop(tx);
    handle.await.unwrap();
}

/// ROUTE-REFRESH replay re-derives the same filtered best the live path
/// staged: one announce at `path_id 0`, not the (denied) Loc-RIB best.
#[tokio::test]
async fn route_refresh_replays_filtered_best() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());
    tx.send(registering_peer_up(peer_v4(SOURCE_A), 0))
        .await
        .unwrap();
    tx.send(registering_peer_up(peer_v4(SOURCE_B), 0))
        .await
        .unwrap();

    announce_from(&tx, SOURCE_A, vec![best_route()]).await;
    announce_from(&tx, SOURCE_B, vec![runner_up_route()]).await;

    let client = peer_v4(Ipv4Addr::new(10, 0, 0, 4));
    let mut client_rx = client_peer_up(&tx, client, Some(deny_tagged_chain()), true).await;
    let dump = next_outbound(&mut client_rx).await;
    assert_eq!(dump.announce.len(), 1);
    drain_eor(&mut client_rx).await;

    tx.send(RibUpdate::RouteRefreshRequest {
        queued: Arc::default(),
        peer: client,
        session_id: 0,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    })
    .await
    .unwrap();
    let replay = next_outbound(&mut client_rx).await;
    assert_eq!(
        replay.announce.len(),
        1,
        "refresh replays the filtered best"
    );
    assert_eq!(replay.announce[0].peer, peer_v4(SOURCE_B));
    assert_eq!(replay.announce[0].path_id, 0);
    assert_eq!(replay.unicast_withdrawals().count(), 0);

    drop(tx);
    handle.await.unwrap();
}

/// An rpol chain with a named term denying `65000:99`-tagged routes —
/// the explain tests assert the term label surfaces per candidate.
fn rpol_deny_tagged_chain() -> PolicyChain {
    const RPOL: &str = r"
policy no-tagged {
    term block-tagged {
        if route.communities has 65000:99 { reject }
    }
}
";
    let file = rustbgpd_policy::rpol::RpolFile::parse(RPOL).expect("clean rpol");
    let mut store = rustbgpd_policy::sets::SetStore::new();
    let compiled = file
        .compile_policy("no-tagged", &[], &mut store)
        .expect("policy exists");
    PolicyChain::from_named(vec![rustbgpd_policy::NamedPolicy::from_rpol(
        "no-tagged".to_string(),
        Arc::new(compiled),
    )])
}

/// The slice-1 known gap, fixed: `ExplainAdvertisedRoute` for a
/// per-client-best peer dry-runs the filtered-best walk live staging
/// performs — when the Loc-RIB best is policy-denied it explains the
/// advertised runner-up (candidate ladder with per-candidate term
/// labels), not a false "denied". A single-best sibling with the same
/// chain keeps its truthful Deny.
#[tokio::test]
async fn explain_names_runner_up_selection_with_term_labels() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());
    tx.send(registering_peer_up(peer_v4(SOURCE_A), 0))
        .await
        .unwrap();
    tx.send(registering_peer_up(peer_v4(SOURCE_B), 0))
        .await
        .unwrap();

    announce_from(&tx, SOURCE_A, vec![best_route()]).await;
    announce_from(&tx, SOURCE_B, vec![runner_up_route()]).await;

    let mitigated = peer_v4(Ipv4Addr::new(10, 0, 0, 4));
    let mut mitigated_rx =
        client_peer_up(&tx, mitigated, Some(rpol_deny_tagged_chain()), true).await;
    let dump = next_outbound(&mut mitigated_rx).await;
    assert_eq!(dump.announce.len(), 1, "live sends the runner-up");
    assert_eq!(dump.announce[0].peer, peer_v4(SOURCE_B));

    let hidden = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
    let mut hidden_rx = client_peer_up(&tx, hidden, Some(rpol_deny_tagged_chain()), false).await;
    drain_eor(&mut hidden_rx).await;

    // Per-client-best explain: agrees with the wire — the runner-up IS
    // advertised, with the denied best named per candidate.
    let explain = query_explain_advertised_route(&tx, mitigated, Prefix::V4(prefix())).await;
    assert_eq!(explain.decision, crate::update::ExplainDecision::Advertise);
    assert_eq!(explain.route_peer, Some(peer_v4(SOURCE_B)));
    assert_eq!(explain.next_hop, Some(IpAddr::V4(SOURCE_B)));
    assert!(
        explain.already_advertised,
        "live already advertised the filtered best — explain must report in-sync"
    );
    let selection = explain
        .gates
        .iter()
        .find(|step| step.code == "per_client_best")
        .expect("per-client selection gate present");
    assert_eq!(selection.gate, "best_route");
    assert!(
        selection.detail.contains("candidate 2 of 2"),
        "selection names the ladder position, got {:?}",
        selection.detail
    );
    let denial = explain
        .reasons
        .iter()
        .find(|reason| reason.code == "per_client_candidate_denied")
        .expect("denied candidate recorded");
    assert!(
        denial.message.contains("no-tagged:block-tagged"),
        "per-candidate verdict names the rpol term, got {:?}",
        denial.message
    );
    assert!(
        denial.message.contains("candidate 1 of 2"),
        "denial names the rank, got {:?}",
        denial.message
    );
    // The winner's own policy gate passed with the chain named.
    assert!(
        explain
            .gates
            .iter()
            .any(|step| step.code == "policy_permitted"),
        "winner passes the export-policy rung"
    );

    // Single-best sibling: same chain, truthful Deny (path hiding).
    let hidden_explain = query_explain_advertised_route(&tx, hidden, Prefix::V4(prefix())).await;
    assert_eq!(
        hidden_explain.decision,
        crate::update::ExplainDecision::Deny
    );
    assert!(
        hidden_explain
            .reasons
            .iter()
            .any(|reason| reason.code == "policy_denied"),
        "single-best explain unchanged"
    );

    drop(tx);
    handle.await.unwrap();
}

/// Every candidate denied: the explain ladder stops at selection with
/// one recorded verdict per candidate — mirroring the live walk, which
/// stages nothing.
#[tokio::test]
async fn explain_reports_every_denied_candidate_when_nothing_is_advertised() {
    const RPOL: &str = r"
policy deny-all {
    term block-everything { reject }
}
";
    let file = rustbgpd_policy::rpol::RpolFile::parse(RPOL).expect("clean rpol");
    let mut store = rustbgpd_policy::sets::SetStore::new();
    let compiled = file
        .compile_policy("deny-all", &[], &mut store)
        .expect("policy exists");
    let chain = PolicyChain::from_named(vec![rustbgpd_policy::NamedPolicy::from_rpol(
        "deny-all".to_string(),
        Arc::new(compiled),
    )]);

    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());
    tx.send(registering_peer_up(peer_v4(SOURCE_A), 0))
        .await
        .unwrap();
    tx.send(registering_peer_up(peer_v4(SOURCE_B), 0))
        .await
        .unwrap();

    announce_from(&tx, SOURCE_A, vec![best_route()]).await;
    announce_from(&tx, SOURCE_B, vec![runner_up_route()]).await;

    let client = peer_v4(Ipv4Addr::new(10, 0, 0, 4));
    let mut client_rx = client_peer_up(&tx, client, Some(chain), true).await;
    drain_eor(&mut client_rx).await; // nothing staged: EoR only

    let explain = query_explain_advertised_route(&tx, client, Prefix::V4(prefix())).await;
    assert_eq!(explain.decision, crate::update::ExplainDecision::Deny);
    let stop = explain
        .gates
        .iter()
        .find(|step| step.verdict == crate::update::ExportGateVerdict::Stop)
        .expect("ladder stops");
    assert_eq!(
        (stop.gate, stop.code),
        ("best_route", "per_client_all_denied")
    );
    let denials: Vec<_> = explain
        .reasons
        .iter()
        .filter(|reason| reason.code == "per_client_candidate_denied")
        .collect();
    assert_eq!(denials.len(), 2, "one verdict per candidate");
    assert!(
        denials
            .iter()
            .all(|reason| reason.message.contains("deny-all:block-everything")),
        "each verdict names the term"
    );

    drop(tx);
    handle.await.unwrap();
}

/// With no denying chain, per-client-best selects the same route
/// single-best would — the modes agree on the common path (differential
/// pin against mode drift, design risk 4).
#[tokio::test]
async fn agrees_with_single_best_when_policy_permits_the_best() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());
    tx.send(registering_peer_up(peer_v4(SOURCE_A), 0))
        .await
        .unwrap();
    tx.send(registering_peer_up(peer_v4(SOURCE_B), 0))
        .await
        .unwrap();

    announce_from(&tx, SOURCE_A, vec![best_route()]).await;
    announce_from(&tx, SOURCE_B, vec![runner_up_route()]).await;

    let plain = peer_v4(Ipv4Addr::new(10, 0, 0, 6));
    let mut plain_rx = client_peer_up(&tx, plain, None, false).await;
    let plain_dump = next_outbound(&mut plain_rx).await;
    drain_eor(&mut plain_rx).await;

    let pcb = peer_v4(Ipv4Addr::new(10, 0, 0, 7));
    let mut pcb_rx = client_peer_up(&tx, pcb, None, true).await;
    let pcb_dump = next_outbound(&mut pcb_rx).await;
    drain_eor(&mut pcb_rx).await;

    assert_eq!(plain_dump.announce.len(), 1);
    assert_eq!(pcb_dump.announce.len(), 1);
    assert_eq!(plain_dump.announce[0].peer, pcb_dump.announce[0].peer);
    assert_eq!(plain_dump.announce[0].prefix, pcb_dump.announce[0].prefix);
    assert_eq!(plain_dump.announce[0].path_id, 0);
    assert_eq!(pcb_dump.announce[0].path_id, 0);

    drop(tx);
    handle.await.unwrap();
}

/// An export denial or a policy-added `NO_ADVERTISE` wins before the OTC
/// check. With no export policy the same input has only the OTC exclusion.
#[tokio::test]
async fn otc_fallback_preserves_policy_denials_and_no_policy_explain() {
    for private in [false, true] {
        let (tx, rx) = mpsc::channel(64);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        manager.test_force_ungrouped = private;
        let handle = tokio::spawn(manager.run());
        tx.send(registering_peer_up(peer_v4(SOURCE_A), 0))
            .await
            .unwrap();
        let mut marked = best_route();
        AttrSet::edit(&mut marked.attributes, |attrs| {
            attrs.push(PathAttribute::OnlyToCustomer(65001));
        });
        announce_from(&tx, SOURCE_A, vec![marked]).await;
        let prefix = Prefix::V4(prefix());
        for (n, chain, expected) in [
            (1, Some(deny_tagged_chain()), "per_client_all_denied"),
            (
                2,
                Some(super::unicast::no_advertise_addition_chain(false)),
                "no_advertise_policy_suppressed",
            ),
            (3, None, "otc_egress_blocked"),
        ] {
            let target = peer_v4(Ipv4Addr::new(192, 0, 2, n));
            tx.send(RibUpdate::SetPeerExportContext {
                peer: target,
                session_id: 0,
                local_role: Some(rustbgpd_wire::BgpRole::Peer),
            })
            .await
            .unwrap();
            let mut out = client_peer_up(&tx, target, chain, true).await;
            sync(&tx).await;
            let mut blocked = Vec::new();
            while let Ok(update) = out.try_recv() {
                assert!(update.announce.is_empty());
                assert!(update.unicast_withdrawals().next().is_none());
                blocked.extend(update.otc_blocked.iter().map(|route| route.peer));
            }
            let explain = query_explain_advertised_route(&tx, target, prefix).await;
            assert_eq!(explain.update_group_id.is_none(), private);
            assert_eq!(explain.decision, crate::update::ExplainDecision::Deny);
            assert_eq!(
                explain.gates.last().unwrap().code,
                expected,
                "private {private}, client {n}"
            );
            if n == 3 {
                assert_eq!(blocked, [peer_v4(SOURCE_A)]);
                tx.send(registering_peer_up(peer_v4(SOURCE_B), 0))
                    .await
                    .unwrap();
                announce_from(&tx, SOURCE_B, vec![runner_up_route()]).await;
                sync(&tx).await;
                let result = query_explain_advertised_route(&tx, target, prefix).await;
                assert_eq!(result.route_peer, Some(peer_v4(SOURCE_B)));
                assert_eq!(result.decision, crate::update::ExplainDecision::Advertise);
                assert!(result.already_advertised);
            } else {
                assert!(
                    blocked.is_empty(),
                    "the earlier policy decision owns this rejection"
                );
            }
        }
        drop(tx);
        handle.await.unwrap();
    }
}

#[tokio::test]
async fn otc_fallback_private_rearms_diagnostic_while_alternate_stays_advertised() {
    let (tx, rx) = mpsc::channel(64);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    manager.test_force_ungrouped = true;
    let handle = tokio::spawn(manager.run());
    for source in [SOURCE_A, SOURCE_B] {
        tx.send(registering_peer_up(peer_v4(source), 0))
            .await
            .unwrap();
    }
    let target = peer_v4(Ipv4Addr::new(192, 0, 2, 3));
    tx.send(RibUpdate::SetPeerExportContext {
        peer: target,
        session_id: 0,
        local_role: Some(rustbgpd_wire::BgpRole::Peer),
    })
    .await
    .unwrap();
    let mut out = client_peer_up(&tx, target, Some(deny_tagged_chain()), true).await;
    drain_eor(&mut out).await;
    announce_from(&tx, SOURCE_B, vec![runner_up_route()]).await;
    let alternate = next_outbound(&mut out).await;
    assert_eq!(alternate.announce[0].peer, peer_v4(SOURCE_B));

    // Only the better path changes. Policy denial clears the OTC diagnostic
    // edge without a wire delta, so the next block must report it again.
    for denied in [false, true, false] {
        let mut best = ebgp_route(
            prefix(),
            SOURCE_A,
            vec![65001],
            if denied {
                vec![DENIED_COMMUNITY]
            } else {
                vec![]
            },
        );
        AttrSet::edit(&mut best.attributes, |attrs| {
            attrs.push(PathAttribute::OnlyToCustomer(65001));
        });
        announce_from(&tx, SOURCE_A, vec![best]).await;
        sync(&tx).await;
        let mut blocked = Vec::new();
        while let Ok(update) = out.try_recv() {
            assert!(update.announce.is_empty());
            assert!(update.unicast_withdrawals().next().is_none());
            blocked.extend(
                update
                    .otc_blocked
                    .iter()
                    .map(|route| (route.peer, route.path_id)),
            );
        }
        let expected = (!denied).then_some((peer_v4(SOURCE_A), 0));
        assert!(blocked.into_iter().eq(expected));
    }
    assert_eq!(
        collect_advertised_routes(&tx, target).await[0].peer,
        peer_v4(SOURCE_B)
    );
    drop(tx);
    handle.await.unwrap();
}

/// A grouped per-client-best export policy that matches an AS-path regex needs
/// the rendered path string, not an empty placeholder, when it stages a page.
#[tokio::test]
async fn pcb_release_policy_uses_the_rendered_as_path_string() {
    let chain = super::policy::deny_as_path_65200();
    assert!(chain.requires_as_path_string());
    let (tx, rx) = mpsc::channel(64);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    manager.first_group_build_min_routes = 1;
    let handle = tokio::spawn(manager.run());
    tx.send(registering_peer_up(peer_v4(SOURCE_A), 0))
        .await
        .unwrap();
    tx.send(registering_peer_up(peer_v4(SOURCE_B), 0))
        .await
        .unwrap();
    let denied = ebgp_route(prefix(), SOURCE_A, vec![65200], vec![]);
    let allowed = ebgp_route(prefix(), SOURCE_B, vec![65001, 65001], vec![]);
    announce_from(&tx, SOURCE_A, vec![denied]).await;
    announce_from(&tx, SOURCE_B, vec![allowed]).await;
    sync(&tx).await;

    let client = peer_v4(Ipv4Addr::new(10, 0, 0, 9));
    let mut client_rx = client_peer_up(&tx, client, Some(chain), true).await;
    let mut announced = Vec::new();
    loop {
        let update = next_outbound(&mut client_rx).await;
        announced.extend(update.announce.iter().map(|route| route.peer));
        if !update.end_of_rib.is_empty() {
            break;
        }
    }
    assert_eq!(
        announced,
        vec![peer_v4(SOURCE_B)],
        "the AS-path regex must deny the shorter-path candidate"
    );
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(RibUpdate::QueryPeerUpdateGroup {
        peer: client,
        reply: reply_tx,
    })
    .await
    .unwrap();
    let group = reply_rx.await.unwrap();
    assert!(
        group.starts_with("group:"),
        "per-client-best member groups: {group}"
    );
    drop(tx);
    handle.await.unwrap();
}

/// A per-client-best group built during a selection hold admits local RTBH
/// hosts and excludes received candidates, even when the received path has
/// the higher local preference.
#[test]
fn pcb_build_during_selection_hold_keeps_only_the_local_exempt_candidate() {
    use super::lifecycle::{test_peer_up, test_routes_received};
    let family = (Afi::Ipv4, Safi::Unicast);
    let waiter = peer_v4(Ipv4Addr::new(192, 0, 2, 220));
    let source_addr = Ipv4Addr::new(198, 51, 100, 220);
    let source = peer_v4(source_addr);
    let host = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 220), 32);
    let (_tx, rx) = mpsc::channel(64);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_secs(60),
            waiters: vec![SelectionDeferralWaiterConfig {
                peer: waiter.into(),
                families: vec![family],
            }],
        });
    manager.first_group_build_min_routes = 1;
    manager.initial_member_replays.min_routes = Some(usize::MAX);
    manager.handle_update(registering_peer_up(source, 0));
    let received = make_route_with_lp(host, source_addr, 200);
    manager.handle_update(test_routes_received(source, vec![received]));
    drain_route_chunks(&mut manager);
    for message in receive_only_waiter(waiter, 7, &[family]) {
        manager.handle_update(message);
    }
    assert!(manager.selection_deferred(family));

    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::InjectRoute {
        route: local_route(Prefix::V4(host), 100),
        reply,
    });
    response.try_recv().unwrap().unwrap();
    let client = peer_v4(Ipv4Addr::new(192, 0, 2, 221));
    let (out_tx, _out_rx) = mpsc::channel(16);
    let mut up = test_peer_up(client, 9, out_tx);
    if let RibUpdate::PeerUp {
        per_client_best,
        sendable_families,
        ..
    } = &mut up
    {
        *per_client_best = true;
        *sendable_families = vec![family];
    }
    manager.handle_update(up);
    for _ in 0..256 {
        if manager.grouped_member_of(client).is_some() {
            break;
        }
        manager.advance_pending_initial_registration();
    }
    let group = manager
        .grouped_member_of(client)
        .expect("registered client");
    let mut walk = crate::manager::distribution::release_pcb::ReleasePcb::default();
    let prepared = manager
        .poll_release_pcb(group, Prefix::V4(host), &mut walk, &mut 128)
        .expect("two candidates fit in one poll");
    let winner = manager.group_ribs[&group]
        .table
        .get(&Prefix::V4(host), 0)
        .unwrap();
    assert_eq!(winner.peer, PeerId::LOCAL);
    assert!(prepared.rows.announce.is_empty());
    assert_eq!(prepared.rows.withdraw, vec![], "the local winner stays");
    assert!(prepared.stage.runner_up.is_none());
}
