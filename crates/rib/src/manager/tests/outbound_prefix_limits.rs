//! Outbound unicast prefix accounting (ADR-0113).
//!
//! Two layers: the pure per-family batch helper, and the export seam that
//! feeds it. Nothing outside these tests configures a limit, so the seam
//! tests also pin the unlimited path that every peer takes today.

mod admission_edges;
mod clean_release;
mod client_view;
mod model_cases;
mod recovery;
mod unsent_recovery;

use crate::PeerId;
use crate::test_support::peer_v4;
use std::collections::HashSet;
use std::num::NonZeroU32;
use std::sync::Arc;

use rustbgpd_wire::RouteRefreshSubtype;

use super::super::route_refresh::{FamilyReplayKind, FamilyReplayOutcome};
use super::*;
use crate::manager::outbound_prefix_limits::{
    BatchAdmission, OutboundPrefixLimits, admit_batch,
    assert_grouped_admitted_storage_is_family_typed,
};
use crate::update::{
    OutboundPrefixLimitConfig, OutboundPrefixLimitFamilyState, OutboundPrefixLimitOwner,
    OutboundPrefixLimitPair, OutboundPrefixLimitViolation,
};

fn v4(octet: u8) -> Prefix {
    Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, octet), 32))
}

fn v6(segment: u16) -> Prefix {
    Prefix::V6(Ipv6Prefix::new(
        Ipv6Addr::new(0x2001, 0xdb8, 0, segment, 0, 0, 0, 1),
        128,
    ))
}

fn limit(n: u32) -> NonZeroU32 {
    NonZeroU32::new(n).expect("test limits are non-zero")
}

/// Structural proof plus exact mixed-AFI behavior for the compact retained
/// inventory. Replacing either typed field with `HashSet<Prefix>` makes the
/// witness fail to compile before this behavioral test can run.
#[test]
fn grouped_admitted_storage_is_family_typed_and_mixed_afi_exact() {
    let mut limits = OutboundPrefixLimits::default();
    assert_grouped_admitted_storage_is_family_typed(&limits);
    limits.family_mut(Afi::Ipv4).expect("IPv4 is limited").limit = Some(limit(2));
    limits.family_mut(Afi::Ipv6).expect("IPv6 is limited").limit = Some(limit(2));

    limits.grouped_extend(Afi::Ipv4, [v4(1), v4(2), v4(2)]);
    limits.grouped_extend(Afi::Ipv6, [v6(1), v6(2), v6(2)]);
    assert_eq!(limits.grouped_len(Afi::Ipv4), 2);
    assert_eq!(limits.grouped_len(Afi::Ipv6), 2);
    for prefix in [v4(1), v4(2), v6(1), v6(2)] {
        assert!(limits.grouped_contains(&prefix));
        assert!(limits.admits_grouped(&prefix));
    }
    assert!(!limits.grouped_contains(&v4(3)));
    assert!(!limits.grouped_contains(&v6(3)));
    assert!(!limits.admits_grouped(&v4(3)));
    assert!(!limits.admits_grouped(&v6(3)));

    limits.grouped_remove(&v4(1));
    assert_eq!(limits.grouped_len(Afi::Ipv4), 1);
    assert_eq!(limits.grouped_len(Afi::Ipv6), 2);
    assert!(!limits.grouped_contains(&v4(1)));
    assert!(limits.grouped_contains(&v6(1)));

    limits.grouped_clear_with_checkpoint(Afi::Ipv6, &mut || {});
    assert_eq!(limits.grouped_len(Afi::Ipv4), 1);
    assert_eq!(limits.grouped_len(Afi::Ipv6), 0);
    assert!(limits.grouped_contains(&v4(2)));
    assert!(!limits.grouped_contains(&v6(2)));

    limits.family_mut(Afi::Ipv6).expect("IPv6 is limited").limit = None;
    assert!(
        limits.admits_grouped(&v6(3)),
        "an unlimited family admits without retained inventory"
    );
}

// --- pure batch admission ---

/// Load-bearing break: admitting unconditionally lets the third prefix
/// through; counting the whole batch against the cap blocks the first two.
#[test]
fn net_new_prefixes_past_the_cap_are_blocked_and_the_rest_pass() {
    let announced = [v4(1), v4(2), v4(3)];
    let verdict = admit_batch(limit(2), 0, &HashSet::new(), &announced, |_| false);
    assert_eq!(
        verdict,
        BatchAdmission {
            admitted: HashSet::from([v4(1), v4(2)]),
            blocked: HashSet::from([v4(3)]),
        }
    );
}

/// Load-bearing break: gating announcements for already-admitted prefixes
/// (an attribute change or an extra path identity) blocks them at the cap.
#[test]
fn announcements_for_admitted_prefixes_pass_at_the_cap() {
    let admitted = HashSet::from([v4(1), v4(2)]);
    let announced = [v4(1), v4(2)];
    let verdict = admit_batch(limit(2), 2, &HashSet::new(), &announced, |prefix| {
        admitted.contains(prefix)
    });
    assert_eq!(verdict, BatchAdmission::default());
}

/// Load-bearing break: evaluating announcements before withdrawals blocks
/// the new prefix even though the batch is net-neutral at the cap.
#[test]
fn a_withdrawal_frees_its_slot_before_announcements_are_considered() {
    let admitted = HashSet::from([v4(1), v4(2)]);
    let freed = HashSet::from([v4(1)]);
    let announced = [v4(3)];
    let verdict = admit_batch(limit(2), 2, &freed, &announced, |prefix| {
        admitted.contains(prefix)
    });
    assert_eq!(
        verdict,
        BatchAdmission {
            admitted: HashSet::from([v4(3)]),
            blocked: HashSet::new(),
        }
    );
}

/// Load-bearing break: counting route identities instead of prefixes spends
/// one slot per path and blocks the second and third identities.
#[test]
fn every_path_identity_for_one_prefix_shares_a_single_slot() {
    // Three RFC 7911 identities for one NLRI, none advertised yet.
    let announced = [v4(1), v4(1), v4(1)];
    let verdict = admit_batch(limit(1), 0, &HashSet::new(), &announced, |_| false);
    assert_eq!(
        verdict,
        BatchAdmission {
            admitted: HashSet::from([v4(1)]),
            blocked: HashSet::new(),
        }
    );
}

/// A prefix whose last path leaves and which the same batch re-announces is
/// net-new again: it takes the slot its own withdrawal freed.
#[test]
fn a_freed_prefix_reannounced_in_the_same_batch_retakes_its_slot() {
    let admitted = HashSet::from([v4(1)]);
    let freed = HashSet::from([v4(1)]);
    let announced = [v4(1)];
    let verdict = admit_batch(limit(1), 1, &freed, &announced, |prefix| {
        admitted.contains(prefix)
    });
    assert_eq!(
        verdict,
        BatchAdmission {
            admitted: HashSet::from([v4(1)]),
            blocked: HashSet::new(),
        }
    );
}

// --- export seam ---

fn register_peer(manager: &mut RibManager, peer: PeerId) -> mpsc::Receiver<OutboundRouteUpdate> {
    register_peer_with_families(manager, peer, &ipv4_sendable())
}

pub(super) fn register_peer_with_families(
    manager: &mut RibManager,
    peer: PeerId,
    sendable_families: &[(Afi, Safi)],
) -> mpsc::Receiver<OutboundRouteUpdate> {
    register_peer_with_selection(manager, peer, sendable_families, false, 0)
}

fn register_peer_with_selection(
    manager: &mut RibManager,
    peer: PeerId,
    sendable_families: &[(Afi, Safi)],
    per_client_best: bool,
    add_path_send_max: u32,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let (outbound_tx, mut outbound_rx) = mpsc::channel(64);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        peer,
        session_id: 0,
        peer_asn: 65_000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx,
        export_policy: None,
        sendable_families: sendable_families.to_vec(),
        is_ebgp: false,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best,
        interpret_rfc1997: true,
        add_path_send_families: if add_path_send_max > 0 {
            add_path_limits(sendable_families.to_vec(), add_path_send_max)
        } else {
            vec![]
        },
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    });
    let eor = outbound_rx
        .try_recv()
        .map(delivered)
        .expect("registration end-of-rib");
    assert_eq!(eor.end_of_rib, sendable_families);
    outbound_rx
}

fn set_ipv4_limit(manager: &mut RibManager, peer: PeerId, cap: u32) {
    manager
        .outbound_prefix_limits
        .entry(peer)
        .or_default()
        .family_mut(Afi::Ipv4)
        .expect("IPv4 unicast is a limited family")
        .limit = Some(limit(cap));
}

pub(super) fn announce(manager: &mut RibManager, source: PeerId, announced: Vec<Route>) {
    register_test_peer(manager, source, 0);

    manager.handle_update(RibUpdate::RoutesReceived {
        peer: source,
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
}

pub(super) fn withdraw(manager: &mut RibManager, source: PeerId, withdrawn: Vec<(Prefix, u32)>) {
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: source,
        session_id: 0,
        announced: vec![],
        withdrawn,
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    while manager.process_next_route_chunk() {}
}

/// Prefixes the peer's envelopes leave advertised, i.e. announced and not
/// later withdrawn.
fn wire_prefixes(outbound_rx: &mut mpsc::Receiver<OutboundRouteUpdate>) -> HashSet<Prefix> {
    let mut advertised = HashSet::new();
    while let Ok(update) = outbound_rx.try_recv().map(delivered) {
        for route in update.announce.iter() {
            advertised.insert(route.prefix);
        }
        for (prefix, _) in update.unicast_withdrawals() {
            advertised.remove(prefix);
        }
    }
    advertised
}

fn source_routes(source: Ipv4Addr, octets: &[u8]) -> Vec<Route> {
    octets
        .iter()
        .map(|octet| {
            crate::test_support::make_route(
                Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, *octet), 32),
                source,
            )
        })
        .collect()
}

fn source_v6_routes(source: Ipv6Addr, segments: &[u16]) -> Vec<Route> {
    segments
        .iter()
        .map(|segment| {
            let Prefix::V6(prefix) = v6(*segment) else {
                unreachable!("v6 constructs an IPv6 prefix")
            };
            make_v6_route(prefix, source)
        })
        .collect()
}

pub(super) fn explain_export(
    manager: &mut RibManager,
    peer: PeerId,
    prefix: Prefix,
) -> crate::update::ExplainAdvertisedRoute {
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::ExplainAdvertisedRoute {
        peer,
        prefix,
        rd: None,
        labeled: false,
        source: None,
        reply,
    });
    response.try_recv().unwrap().unwrap()
}

pub(super) fn advertised_prefixes(manager: &mut RibManager, peer: PeerId) -> HashSet<Prefix> {
    let (reply, mut response) = oneshot::channel();
    manager.handle_query_routes_page_versioned(
        crate::update::RouteQueryScope::Advertised { peer },
        None,
        None,
        None,
        16,
        reply,
    );
    response
        .try_recv()
        .unwrap()
        .unwrap()
        .routes
        .into_iter()
        .map(|route| route.prefix)
        .collect()
}

fn export_explain_limit_fixture(
    ungrouped: bool,
    per_client_best: bool,
) -> (
    RibManager,
    PeerId,
    HashSet<Prefix>,
    [mpsc::Receiver<OutboundRouteUpdate>; 2],
) {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    manager.test_force_ungrouped = ungrouped;
    let peer = peer_v4(Ipv4Addr::new(10, 113, 0, 1));
    let sibling = peer_v4(Ipv4Addr::new(10, 113, 0, 2));
    let mut peer_rx =
        register_peer_with_selection(&mut manager, peer, &ipv4_sendable(), per_client_best, 0);
    let mut sibling_rx =
        register_peer_with_selection(&mut manager, sibling, &ipv4_sendable(), per_client_best, 0);
    set_ipv4_limit(&mut manager, peer, 2);
    let source = Ipv4Addr::new(192, 0, 2, 113);
    announce(
        &mut manager,
        peer_v4(source),
        source_routes(source, &[1, 2, 3]),
    );

    assert_eq!(manager.grouped_member_of(peer).is_none(), ungrouped);
    if !ungrouped {
        assert_eq!(
            manager.grouped_member_of(peer),
            manager.grouped_member_of(sibling)
        );
    }
    let advertised = wire_prefixes(&mut peer_rx);
    assert_eq!(advertised.len(), 2);
    assert_eq!(advertised_prefixes(&mut manager, peer), advertised);
    assert_eq!(
        wire_prefixes(&mut sibling_rx),
        HashSet::from([v4(1), v4(2), v4(3)])
    );
    // These queries exercise live admission; receiver closure is a separate
    // lifecycle transition that must remain under the caller's control.
    (manager, peer, advertised, [peer_rx, sibling_rx])
}

/// Removing the commit overlay reports Advertise for a prefix absent from the
/// same peer's advertised listing. Both staging ladders and storage shapes run.
#[test]
fn export_explain_denies_withheld_prefix_at_outbound_limit() {
    use crate::update::{ExplainDecision, ExportGateVerdict, OUTBOUND_PREFIX_LIMIT_REACHED};

    for ungrouped in [false, true] {
        for per_client_best in [false, true] {
            let (mut manager, peer, advertised, _receivers) =
                export_explain_limit_fixture(ungrouped, per_client_best);
            let withheld = [v4(1), v4(2), v4(3)]
                .into_iter()
                .find(|prefix| !advertised.contains(prefix))
                .unwrap();
            let explanation = explain_export(&mut manager, peer, withheld);
            assert_eq!(explanation.decision, ExplainDecision::Deny);
            assert!(!explanation.already_advertised);
            let stop = explanation.gates.last().unwrap();
            assert_eq!(stop.gate, "outbound_prefix_limit");
            assert_eq!(stop.code, OUTBOUND_PREFIX_LIMIT_REACHED);
            assert_eq!(stop.verdict, ExportGateVerdict::Stop);
            let admission = explanation
                .prefix_admission
                .as_ref()
                .expect("prefix admission reports the full limit");
            assert_eq!(admission.gate, "outbound_prefix_limit");
            assert_eq!(admission.code, OUTBOUND_PREFIX_LIMIT_REACHED);
            assert_eq!(admission.verdict, ExportGateVerdict::Stop);
            assert!(stop.detail.contains("ipv4_unicast"));
            assert!(stop.detail.contains("limit 2, usage 2"));
            assert!(stop.detail.contains(&peer.to_string()));
            assert_eq!(explanation.reasons[0].code, OUTBOUND_PREFIX_LIMIT_REACHED);
            let diff = explanation
                .gates
                .iter()
                .find(|step| step.gate == "adj_rib_out")
                .unwrap();
            assert_eq!(diff.code, "staged_announce");
            assert!(!advertised_prefixes(&mut manager, peer).contains(&withheld));
        }
    }
}

/// An ORF-pending peer still reports the prefix limit separately; the ORF
/// branch returns before the commit overlay runs.
#[test]
fn orf_pending_reports_prefix_admission_at_outbound_limit() {
    use crate::update::{ExplainDecision, OUTBOUND_PREFIX_LIMIT_REACHED};

    let (mut manager, peer, advertised, _receivers) = export_explain_limit_fixture(false, false);
    let withheld = [v4(1), v4(2), v4(3)]
        .into_iter()
        .find(|prefix| !advertised.contains(prefix))
        .unwrap();
    manager
        .peer_orf_pending
        .insert(peer, HashSet::from([(Afi::Ipv4, Safi::Unicast)]));
    let explanation = explain_export(&mut manager, peer, withheld);
    assert_eq!(explanation.decision, ExplainDecision::Deny);
    let last = explanation.gates.last().unwrap();
    assert_eq!((last.gate, last.code), ("orf_gate", "orf_pending"));
    let admission = explanation
        .prefix_admission
        .as_ref()
        .expect("limit still blocks a new prefix after ORF clears");
    assert_eq!(admission.code, OUTBOUND_PREFIX_LIMIT_REACHED);
}

/// A denied best path still reports the full outbound prefix limit as its own
/// prefix-admission stop, so the CLI knows a permitted sibling cannot pass.
#[test]
fn export_explain_reports_prefix_admission_when_best_path_is_policy_denied() {
    use crate::update::{ExplainDecision, OUTBOUND_PREFIX_LIMIT_REACHED};

    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer = peer_v4(Ipv4Addr::new(10, 113, 0, 1));
    let (outbound_tx, mut outbound_rx) = mpsc::channel(64);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        peer,
        session_id: 0,
        peer_asn: 65_000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx,
        export_policy: Some(super::export_explain::deny_local_pref_at_least(200)),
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
    let eor = outbound_rx
        .try_recv()
        .map(delivered)
        .expect("registration end-of-rib");
    assert_eq!(eor.end_of_rib, ipv4_sendable());
    set_ipv4_limit(&mut manager, peer, 1);

    // Fill the only slot with another prefix.
    announce(
        &mut manager,
        peer_v4(Ipv4Addr::new(192, 0, 2, 113)),
        source_routes(Ipv4Addr::new(192, 0, 2, 113), &[9]),
    );
    // Same new prefix: the higher-local-pref path is denied by policy, the
    // sibling is permitted, and the outbound limit still blocks admission.
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 1), 32);
    let denied =
        crate::test_support::make_route_with_lp(prefix, Ipv4Addr::new(192, 0, 2, 114), 200);
    let permitted =
        crate::test_support::make_route_with_lp(prefix, Ipv4Addr::new(192, 0, 2, 115), 100);
    announce(
        &mut manager,
        peer_v4(Ipv4Addr::new(192, 0, 2, 114)),
        vec![denied],
    );
    announce(
        &mut manager,
        peer_v4(Ipv4Addr::new(192, 0, 2, 115)),
        vec![permitted],
    );

    let explanation = explain_export(&mut manager, peer, Prefix::V4(prefix));
    assert_eq!(explanation.decision, ExplainDecision::Deny);
    assert_eq!(explanation.reasons[0].code, "policy_denied");
    assert!(
        explanation
            .gates
            .iter()
            .all(|step| step.gate != "outbound_prefix_limit"),
        "the candidate's own ladder stops at export policy"
    );
    let admission = explanation
        .prefix_admission
        .as_ref()
        .expect("the full prefix limit is reported separately");
    assert_eq!(admission.gate, "outbound_prefix_limit");
    assert_eq!(admission.code, OUTBOUND_PREFIX_LIMIT_REACHED);
    assert!(admission.detail.contains("limit 1, usage 1"));
}

#[test]
fn export_explain_allows_admitted_prefix_at_outbound_limit() {
    for ungrouped in [false, true] {
        for per_client_best in [false, true] {
            let (mut manager, peer, advertised, _receivers) =
                export_explain_limit_fixture(ungrouped, per_client_best);
            let admitted = *advertised.iter().next().unwrap();
            let explanation = explain_export(&mut manager, peer, admitted);
            assert_eq!(
                explanation.decision,
                crate::update::ExplainDecision::Advertise
            );
            assert!(explanation.already_advertised);
            assert!(explanation.prefix_admission.is_none());
            assert!(
                explanation
                    .gates
                    .iter()
                    .all(|step| { step.verdict != crate::update::ExportGateVerdict::Stop })
            );
            assert!(advertised_prefixes(&mut manager, peer).contains(&admitted));
        }
    }
}

/// A limited grouped member in a regroup-baseline window: the advertised
/// listing reads the baseline and explain applies the outbound limit to the
/// same admitted state, so an admitted prefix is listed and already
/// advertised while the withheld one is neither listed nor admitted.
#[test]
fn baseline_window_listing_and_explain_agree_at_outbound_limit() {
    use crate::update::{ExplainDecision, OUTBOUND_PREFIX_LIMIT_REACHED};

    for per_client_best in [false, true] {
        let (mut manager, peer, advertised, _receivers) =
            export_explain_limit_fixture(false, per_client_best);
        // Capture the admitted projection as a regroup does, then hold the
        // member dirty so both surfaces must read the baseline.
        let mut baseline = crate::manager::update_groups::RegroupBaseline::default();
        for route in manager.grouped_advertised_routes(peer).unwrap() {
            baseline
                .unicast
                .insert((route.prefix, route.path_id), route);
        }
        manager.pending_regroup_baseline.insert(peer, baseline);
        manager.dirty_peers.insert(peer);
        assert_eq!(advertised_prefixes(&mut manager, peer), advertised);
        for prefix in [v4(1), v4(2), v4(3)] {
            let explanation = explain_export(&mut manager, peer, prefix);
            if advertised.contains(&prefix) {
                assert_eq!(explanation.decision, ExplainDecision::Advertise);
                assert!(explanation.already_advertised, "{prefix}");
            } else {
                assert_eq!(explanation.decision, ExplainDecision::Deny);
                assert!(!explanation.already_advertised);
                assert_eq!(
                    explanation.gates.last().unwrap().code,
                    OUTBOUND_PREFIX_LIMIT_REACHED
                );
            }
        }
    }
}

#[test]
fn export_explain_outbound_limit_preserves_earlier_exact_rejection() {
    for ungrouped in [false, true] {
        let (mut manager, peer, advertised, _receivers) =
            export_explain_limit_fixture(ungrouped, false);
        let withheld = [v4(1), v4(2), v4(3)]
            .into_iter()
            .find(|prefix| !advertised.contains(prefix))
            .unwrap();
        manager.set_exact_export_rejection(
            peer,
            crate::update::ExactExportKey::Unicast(withheld, 0),
            true,
        );
        let explanation = explain_export(&mut manager, peer, withheld);
        assert_eq!(explanation.decision, crate::update::ExplainDecision::Deny);
        assert_eq!(explanation.gates.last().unwrap().gate, "exact_export");
        assert_eq!(explanation.reasons[0].code, "exact_export_rejected");
    }
}

#[test]
fn export_explain_allows_existing_add_path_slots_at_outbound_limit() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    manager.test_force_ungrouped = true;
    let peer = peer_v4(Ipv4Addr::new(10, 113, 0, 1));
    let mut outbound_rx =
        register_peer_with_selection(&mut manager, peer, &ipv4_sendable(), false, 2);
    set_ipv4_limit(&mut manager, peer, 1);
    let sources = [Ipv4Addr::new(192, 0, 2, 113), Ipv4Addr::new(192, 0, 2, 114)];
    for source in sources {
        announce(&mut manager, peer_v4(source), source_routes(source, &[1]));
    }
    assert_eq!(wire_prefixes(&mut outbound_rx), HashSet::from([v4(1)]));
    assert_eq!(
        manager.adj_ribs_out[&peer].iter_prefix(&v4(1)).count(),
        2,
        "two advertised Add-Path slots must share the one admitted prefix"
    );
    assert_eq!(manager.outbound_family_usage(peer, Afi::Ipv4, false), 1);

    for source in sources {
        let (reply, mut response) = oneshot::channel();
        manager.handle_update(RibUpdate::ExplainAdvertisedRoute {
            peer,
            prefix: v4(1),
            rd: None,
            labeled: false,
            source: Some(crate::update::RouteSourceIdentity {
                peer: peer_v4(source),
                path_id: 0,
            }),
            reply,
        });
        let explanation = response.try_recv().unwrap().unwrap();
        assert_eq!(
            explanation.decision,
            crate::update::ExplainDecision::Advertise
        );
        assert!(explanation.already_advertised);
        assert!(
            explanation
                .gates
                .iter()
                .all(|step| { step.verdict != crate::update::ExportGateVerdict::Stop })
        );
    }
}

#[test]
fn saved_add_path_ranks_free_capacity_only_on_the_last_withdrawal() {
    use crate::manager::update_groups::admitted_recovery::Key;

    let old = v4(1);
    let replacement = v4(2);
    for (withdrawals, admit) in [
        (&[(old, 2)][..], false),
        (&[(old, 1)][..], false),
        (&[(old, 1), (old, 2)][..], true),
    ] {
        let (_tx, rx) = mpsc::channel(1);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        let peer = peer_v4(Ipv4Addr::new(10, 113, 0, 9));
        set_ipv4_limit(&mut manager, peer, 1);

        // During a private handoff the prefix set accounts for the slot,
        // but only the saved keys say how many paths the receiver holds.
        manager
            .outbound_prefix_limits
            .get_mut(&peer)
            .unwrap()
            .grouped_extend(Afi::Ipv4, [old]);
        let proof = &mut manager.pending_group_admitted;
        proof
            .begin_capture_with_checkpoint(peer, &mut |_| {})
            .unwrap();
        for rank in [1, 2] {
            proof.push_capture(peer, Key::Unicast(old, rank)).unwrap();
        }
        proof.seal_capture(peer).unwrap();

        // Open a blocking episode before replacing the old prefix.
        let source = Ipv4Addr::new(192, 0, 2, 1);
        let mut blocked = Arc::new(source_routes(source, &[3]));
        assert!(manager.enforce_outbound_prefix_limits(
            peer,
            false,
            None,
            &mut blocked,
            &mut Arc::new(vec![None]),
            &mut Vec::new(),
            &mut std::borrow::Cow::Borrowed(&[]),
            None,
        ));
        assert!(blocked.is_empty());

        let mut announce = Arc::new(source_routes(source, &[2]));
        manager.enforce_outbound_prefix_limits(
            peer,
            false,
            None,
            &mut announce,
            &mut Arc::new(vec![None]),
            &mut Vec::new(),
            &mut std::borrow::Cow::Borrowed(withdrawals),
            None,
        );
        assert_eq!(!announce.is_empty(), admit, "{withdrawals:?}");
        let limits = &manager.outbound_prefix_limits[&peer];
        assert_eq!(limits.grouped_contains(&old), !admit);
        assert_eq!(limits.grouped_contains(&replacement), admit);
        // A replacement fills the slot in this batch. There is no
        // headroom to retry the blocked prefix.
        assert_eq!(manager.outbound_limit_recovery_for(peer), [] as [Afi; 0]);
    }
}

#[test]
fn proofless_receipt_frees_a_tracked_prefix_still_held_by_the_proof() {
    use crate::manager::update_groups::admitted_recovery::Key;

    let old = v4(1);
    let replacement = v4(2);
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer = peer_v4(Ipv4Addr::new(10, 113, 0, 12));
    set_ipv4_limit(&mut manager, peer, 1);
    manager
        .outbound_prefix_limits
        .get_mut(&peer)
        .unwrap()
        .grouped_extend(Afi::Ipv4, [old]);
    let proof = &mut manager.pending_group_admitted;
    proof
        .begin_capture_with_checkpoint(peer, &mut |_| {})
        .unwrap();
    for rank in [1, 2] {
        proof.push_capture(peer, Key::Unicast(old, rank)).unwrap();
    }
    proof.seal_capture(peer).unwrap();

    let source = Ipv4Addr::new(192, 0, 2, 12);
    let mut freed = crate::fast_hash::FastSet::default();
    freed.insert(old);
    let mut announce: Arc<Vec<Route>> = Arc::new(source_routes(source, &[2]));
    manager.enforce_outbound_prefix_limits(
        peer,
        false,
        None,
        &mut announce,
        &mut Arc::new(vec![None]),
        &mut Vec::new(),
        &mut std::borrow::Cow::Borrowed(&[(old, 1)]),
        Some(&freed),
    );
    assert_eq!(
        announce.len(),
        1,
        "the proofless receipt frees the withdrawn prefix's slot"
    );
    let limits = &manager.outbound_prefix_limits[&peer];
    assert!(!limits.grouped_contains(&old));
    assert!(limits.grouped_contains(&replacement));
}

#[test]
fn unknown_distinct_prefix_counts_are_limited_per_family() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer = peer_v4(Ipv4Addr::new(10, 113, 0, 10));
    let _outbound_rx = register_peer(&mut manager, peer);
    let session = manager.outbound_session_ids[&peer];
    let record = manager
        .newest_live_session_mut(peer, session)
        .expect("registration left a live session");
    record.selection_initial_pending = true;
    record.selection_initial_admitted = [1, 1, 0, 0, 1, usize::MAX, 0, 0];
    record.selection_initial_admitted_valid = true;

    assert!(
        manager.outbound_family_usage(peer, Afi::Ipv4, true) < usize::MAX,
        "IPv4 has a known distinct-prefix count"
    );
    assert_eq!(
        manager.outbound_family_usage(peer, Afi::Ipv6, true),
        usize::MAX,
        "an unknown IPv6 distinct-prefix count must stay unknown"
    );
}

#[test]
fn limited_usage_reads_the_member_admitted_count() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer = peer_v4(Ipv4Addr::new(10, 113, 0, 11));
    let mut limits = OutboundPrefixLimits::default();
    limits.family_mut(Afi::Ipv4).expect("IPv4 is limited").limit = Some(limit(1));
    limits.grouped_extend(Afi::Ipv4, [v4(1)]);
    manager.outbound_prefix_limits.insert(peer, limits);

    for grouped in [false, true] {
        assert_eq!(
            manager.outbound_family_usage(peer, Afi::Ipv4, grouped),
            1,
            "a limited family's usage is its admitted member count"
        );
    }
}

#[test]
fn source_excluded_route_does_not_consume_grouped_capacity() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer = peer_v4(Ipv4Addr::new(10, 113, 0, 9));
    set_ipv4_limit(&mut manager, peer, 1);

    let IpAddr::V4(peer_source) = peer.addr() else {
        unreachable!()
    };
    let own_route = crate::test_support::make_route(
        Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 9), 32),
        peer_source,
    );
    let effective_route = crate::test_support::make_route(
        Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 10), 32),
        Ipv4Addr::new(192, 0, 2, 113),
    );
    let mut announce: Arc<Vec<Route>> = vec![own_route.clone(), effective_route.clone()].into();
    let mut next_hop_override = vec![None, None].into();

    assert!(!manager.enforce_outbound_prefix_limits(
        peer,
        true,
        Some(peer),
        &mut announce,
        &mut next_hop_override,
        &mut Vec::new(),
        &mut std::borrow::Cow::Borrowed(&[]),
        None,
    ));
    assert_eq!(announce.len(), 2);
    assert_eq!(announce[0].prefix, own_route.prefix);
    assert_eq!(announce[0].peer, own_route.peer);
    assert_eq!(announce[1].prefix, effective_route.prefix);
    assert_eq!(announce[1].peer, effective_route.peer);
    let limits = manager.outbound_prefix_limits.get(&peer).unwrap();
    assert_eq!(limits.grouped_len(Afi::Ipv4), 1);
    assert!(limits.grouped_contains(&effective_route.prefix));
    assert!(!limits.grouped_contains(&Prefix::V4(Ipv4Prefix::new(
        Ipv4Addr::new(203, 0, 113, 9),
        32,
    ))));
}

/// Inertness: with no limit configured — the state of every peer today —
/// the export path advertises exactly what it advertised before this
/// accounting existed, and allocates no admission state.
#[test]
fn an_unlimited_peer_admits_every_prefix_and_allocates_no_admission_state() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    manager.test_force_ungrouped = true;
    let peer = peer_v4(Ipv4Addr::new(10, 113, 0, 1));
    let mut outbound_rx = register_peer(&mut manager, peer);

    let source = Ipv4Addr::new(192, 0, 2, 113);
    announce(
        &mut manager,
        peer_v4(source),
        source_routes(source, &[1, 2, 3]),
    );

    assert_eq!(
        wire_prefixes(&mut outbound_rx),
        HashSet::from([v4(1), v4(2), v4(3)])
    );
    assert_eq!(
        manager.adj_ribs_out.get(&peer).map_or(0, AdjRibOut::len),
        3,
        "the unlimited path must commit every advertised route"
    );
    assert!(
        manager.outbound_prefix_limits.is_empty(),
        "an unlimited peer must not allocate per-peer admission state"
    );
}

/// Load-bearing break: dropping the enforcement call from the commit seam
/// puts all three prefixes on the wire and in Adj-RIB-Out.
#[test]
fn an_ungrouped_peer_at_its_cap_blocks_the_excess_prefix() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    manager.test_force_ungrouped = true;
    let peer = peer_v4(Ipv4Addr::new(10, 113, 0, 1));
    let mut outbound_rx = register_peer(&mut manager, peer);
    set_ipv4_limit(&mut manager, peer, 2);

    let source = Ipv4Addr::new(192, 0, 2, 113);
    announce(
        &mut manager,
        peer_v4(source),
        source_routes(source, &[1, 2, 3]),
    );

    let advertised = wire_prefixes(&mut outbound_rx);
    assert_eq!(advertised.len(), 2, "only the cap may reach the wire");
    let committed: HashSet<Prefix> = manager
        .adj_ribs_out
        .get(&peer)
        .expect("a limited ungrouped peer keeps its private Adj-RIB-Out")
        .iter()
        .map(|route| route.prefix)
        .collect();
    assert_eq!(
        committed, advertised,
        "a blocked prefix must never enter Adj-RIB-Out"
    );
    assert!(
        manager
            .outbound_prefix_limits
            .get(&peer)
            .and_then(|limits| limits.family(Afi::Ipv4))
            .is_some_and(|family| family.blocking),
        "blocking a net-new prefix opens the family's episode"
    );
}

/// Removing prefix-limit enforcement from the forced-resync commit seam makes
/// the second prefix appear in the refreshed wire set.
#[test]
fn operator_force_refresh_preserves_outbound_prefix_cap() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    manager.test_force_ungrouped = true;
    let peer = peer_v4(Ipv4Addr::new(10, 113, 0, 1));
    let mut outbound_rx = register_peer(&mut manager, peer);
    set_ipv4_limit(&mut manager, peer, 1);

    let source = Ipv4Addr::new(192, 0, 2, 113);
    announce(
        &mut manager,
        peer_v4(source),
        source_routes(source, &[1, 2]),
    );
    let admitted = wire_prefixes(&mut outbound_rx);
    assert_eq!(admitted.len(), 1);

    let (reply, mut result) = oneshot::channel();
    manager.handle_refresh_peer_outbound(peer, reply, None);
    assert_eq!(result.try_recv().unwrap(), Ok(()));
    assert_eq!(
        wire_prefixes(&mut outbound_rx),
        admitted,
        "a forced refresh must not bypass the installed outbound cap"
    );
}

/// The refresh can recover .2 before .3 takes the last slot. Allowing a
/// small UPDATE past that request changes the *final* advertised table.
#[tokio::test(start_paused = true)]
async fn refresh_and_incoming_update_compete_for_the_last_slot_in_fifo_order() {
    for (private, pcb) in [(false, false), (false, true), (true, false)] {
        for update_first in [false, true] {
            let (tx, rx) = mpsc::channel(8);
            let mut m = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
            m.test_force_ungrouped = private;
            let peer = peer_v4(Ipv4Addr::new(10, 113, 0, 1));
            let mut out = register_peer_with_selection(&mut m, peer, &ipv4_sendable(), pcb, 0);
            let source = Ipv4Addr::new(192, 0, 2, 113);
            let src = peer_v4(source);
            let cap = 10_001;
            set_ipv4_limit(&mut m, peer, cap);
            let mut initial = source_routes(source, &[1]);
            initial.extend(
                (0..cap - 1).map(|i| {
                    make_route(Ipv4Prefix::new(Ipv4Addr::from(0x0a00_0000 + i), 32), source)
                }),
            );
            announce(&mut m, src, initial);
            let mut view = wire_prefixes(&mut out);
            assert_eq!(view.len(), cap as usize);
            assert_eq!(m.grouped_member_of(peer).is_none(), private);
            announce(&mut m, src, source_routes(source, &[2]));
            assert!(wire_prefixes(&mut out).is_empty());
            withdraw(&mut m, src, vec![(v4(1), 0)]);
            assert_eq!(m.outbound_limit_recovery_for(peer), vec![Afi::Ipv4]);
            assert_eq!(m.loc_rib.len(), cap as usize);
            let refresh = RibUpdate::RouteRefreshRequest {
                queued: Arc::new(true.into()),
                peer,
                session_id: 0,
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
            };
            let update = super::lifecycle::test_routes_received(src, source_routes(source, &[3]));
            let mut queue = [refresh, update];
            if update_first {
                queue.reverse();
            }
            for op in queue {
                tx.try_send(op).unwrap();
            }
            let mut markers = Vec::new();
            let mut receive = || {
                while let Ok(msg) = out.try_recv().map(delivered) {
                    for (key, _) in msg.unicast_withdrawals() {
                        assert!(view.remove(key));
                    }
                    view.extend(msg.announce.iter().map(|route| route.prefix));
                    markers.extend_from_slice(&msg.refresh_markers);
                }
            };
            receive();
            while m.drain_ready_updates().await {
                receive();
            }
            assert!(m.drain_outbound_limit_recovery());
            receive();
            assert!(!m.outbound_limit_recovery_pending());
            assert_eq!(super::inbound_overtake::overtakes(&m), []);
            let advertised: HashSet<_> = if private {
                m.adj_ribs_out[&peer].iter().map(|r| r.prefix).collect()
            } else {
                m.grouped_advertised_routes(peer)
                    .unwrap()
                    .into_iter()
                    .map(|r| r.prefix)
                    .collect()
            };
            assert_eq!(advertised, view);
            assert_eq!(view.len(), cap as usize);
            assert!(!view.contains(&v4(1)));
            assert_eq!(
                markers,
                [
                    (Afi::Ipv4, Safi::Unicast, RouteRefreshSubtype::BoRR),
                    (Afi::Ipv4, Safi::Unicast, RouteRefreshSubtype::EoRR)
                ]
            );
            assert_eq!(view.contains(&v4(2)), !update_first);
            assert_eq!(view.contains(&v4(3)), update_first);
        }
    }
}

/// A withdrawal at the cap frees its slot, and the freed capacity is
/// re-offered to intent the limiter previously blocked — without an
/// inventory of blocked prefixes.
#[test]
fn freed_capacity_readmits_previously_blocked_intent() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    manager.test_force_ungrouped = true;
    let peer = peer_v4(Ipv4Addr::new(10, 113, 0, 1));
    let mut outbound_rx = register_peer(&mut manager, peer);
    set_ipv4_limit(&mut manager, peer, 2);

    let source = Ipv4Addr::new(192, 0, 2, 113);
    announce(
        &mut manager,
        peer_v4(source),
        source_routes(source, &[1, 2, 3]),
    );
    let advertised = wire_prefixes(&mut outbound_rx);
    assert_eq!(advertised.len(), 2);
    let blocked = *[v4(1), v4(2), v4(3)]
        .iter()
        .find(|prefix| !advertised.contains(prefix))
        .expect("one prefix is over the cap");
    let admitted = *advertised.iter().next().expect("the cap admitted two");

    // Withdrawing an admitted prefix frees exactly one slot and schedules a
    // family-scoped resync, which re-derives the blocked prefix from current
    // Loc-RIB intent.
    //
    // Load-bearing break: scheduling a peer-wide resync instead re-derives
    // every family this peer carries, not the one that regained capacity.
    withdraw(&mut manager, peer_v4(source), vec![(admitted, 0)]);
    assert_eq!(
        manager.outbound_limit_recovery_for(peer),
        vec![Afi::Ipv4],
        "freed capacity during an episode must schedule one family-scoped resync"
    );
    while manager.resync_dirty_peers_bounded() {}

    let recovered = wire_prefixes(&mut outbound_rx);
    assert!(
        recovered.contains(&blocked),
        "the freed slot must go to previously blocked intent"
    );
    assert_eq!(
        manager
            .adj_ribs_out
            .get(&peer)
            .map_or(0, |rib| rib.unicast_prefix_count(Afi::Ipv4)),
        2,
        "recovery must not exceed the cap"
    );
}

/// One limited member must not fragment its update group: the sibling keeps
/// the shared payload and both stay in the same group.
///
/// Load-bearing break: putting the limit in `GroupKey`, or filtering the
/// shared payload instead of the member's final vector, changes the
/// sibling's advertised set or splits the group.
#[test]
fn a_limited_group_member_blocks_alone() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let limited = peer_v4(Ipv4Addr::new(10, 113, 0, 1));
    let sibling = peer_v4(Ipv4Addr::new(10, 113, 0, 2));
    let mut limited_rx = register_peer(&mut manager, limited);
    let mut sibling_rx = register_peer(&mut manager, sibling);
    set_ipv4_limit(&mut manager, limited, 2);

    let source = Ipv4Addr::new(192, 0, 2, 113);
    announce(
        &mut manager,
        peer_v4(source),
        source_routes(source, &[1, 2, 3]),
    );

    let group = manager.grouped_member_of(limited);
    assert!(
        group.is_some(),
        "the fixture must exercise the grouped path"
    );
    assert_eq!(
        group,
        manager.grouped_member_of(sibling),
        "a limit must not split the update group"
    );
    assert_eq!(
        wire_prefixes(&mut sibling_rx),
        HashSet::from([v4(1), v4(2), v4(3)]),
        "an unlimited sibling keeps the full shared payload"
    );
    let advertised = wire_prefixes(&mut limited_rx);
    assert_eq!(
        advertised.len(),
        2,
        "only the cap reaches the limited member"
    );
    let limits = manager
        .outbound_prefix_limits
        .get(&limited)
        .expect("the limited member owns admission state");
    assert_eq!(limits.grouped_len(Afi::Ipv4), advertised.len());
    assert!(
        advertised
            .iter()
            .all(|prefix| limits.grouped_contains(prefix)),
        "the member's bounded admitted set is its advertised projection"
    );
}

/// Admission is per session generation: teardown reaps it on the same seam
/// as the rest of the peer's outbound state.
///
/// Load-bearing mutation proof: removing
/// `outbound_limit_control.reap_peer(peer)` from the `PeerDown` path leaves
/// this generation's queued IPv4 recovery behind and makes the final
/// empty-intent assertion red.
#[test]
fn peer_teardown_clears_admission_state() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    manager.test_force_ungrouped = true;
    let peer = peer_v4(Ipv4Addr::new(10, 113, 0, 1));
    let mut outbound_rx = register_peer(&mut manager, peer);
    set_ipv4_limit(&mut manager, peer, 2);

    let source = Ipv4Addr::new(192, 0, 2, 113);
    announce(
        &mut manager,
        peer_v4(source),
        source_routes(source, &[1, 2, 3]),
    );
    let advertised = wire_prefixes(&mut outbound_rx);
    assert!(manager.outbound_prefix_limits.contains_key(&peer));
    let admitted = *advertised.iter().next().expect("the cap admitted prefixes");
    withdraw(&mut manager, peer_v4(source), vec![(admitted, 0)]);
    assert_eq!(
        manager.outbound_limit_recovery_for(peer),
        vec![Afi::Ipv4],
        "the fixture must own pending recovery before teardown"
    );

    manager.handle_update(RibUpdate::PeerDown {
        peer,
        session_id: 0,
    });
    assert!(
        !manager.outbound_prefix_limits.contains_key(&peer),
        "a reconnecting generation must start with empty admission state"
    );
    assert_eq!(
        manager.outbound_limit_recovery_for(peer),
        vec![],
        "PeerDown must reap the departing generation's recovery intent"
    );
}

// --- configuration, transaction, and observability ---

pub(super) fn limit_config(
    neighbors: &[(PeerId, Option<u32>, Option<u32>)],
    groups: &[(&str, Option<u32>, Option<u32>)],
) -> OutboundPrefixLimitConfig {
    let pair = |ipv4: Option<u32>, ipv6: Option<u32>| OutboundPrefixLimitPair {
        ipv4: ipv4.map(limit),
        ipv6: ipv6.map(limit),
    };
    OutboundPrefixLimitConfig {
        neighbors: neighbors
            .iter()
            .map(|(peer, ipv4, ipv6)| (peer.endpoint().expect("a live peer"), pair(*ipv4, *ipv6)))
            .collect(),
        interfaces: std::collections::HashMap::new(),
        groups: groups
            .iter()
            .map(|(name, ipv4, ipv6)| ((*name).to_string(), pair(*ipv4, *ipv6)))
            .collect(),
    }
}

pub(super) fn prepare(
    manager: &mut RibManager,
    txn: u64,
    config: OutboundPrefixLimitConfig,
) -> Result<(), Vec<OutboundPrefixLimitViolation>> {
    let (reply, mut rx) = tokio::sync::oneshot::channel();
    manager.handle_update(RibUpdate::PrepareOutboundPrefixLimits { txn, config, reply });
    rx.try_recv().expect("prepare replies synchronously")
}

pub(super) fn apply(manager: &mut RibManager, txn: u64, activate: bool) -> Result<(), String> {
    let (reply, mut rx) = tokio::sync::oneshot::channel();
    manager.handle_update(RibUpdate::ApplyOutboundPrefixLimits {
        txn,
        activate,
        reply,
    });
    rx.try_recv().expect("apply replies synchronously")
}

pub(super) fn stage(manager: &mut RibManager, txn: u64) -> Result<(), String> {
    let (reply, mut rx) = tokio::sync::oneshot::channel();
    manager.handle_update(RibUpdate::StageOutboundPrefixLimits { txn, reply });
    rx.try_recv().unwrap()
}

#[test]
fn staged_mixed_edit_only_recovers_the_peer_whose_capacity_opens() {
    for commit in [false, true] {
        let (_tx, rx) = mpsc::channel(1);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        let a = peer_v4(Ipv4Addr::new(10, 113, 0, 1));
        let b = peer_v4(Ipv4Addr::new(10, 113, 0, 2));
        let mut clients = [
            register_peer(&mut manager, a),
            register_peer(&mut manager, b),
        ];
        let config = |x, y| limit_config(&[(a, Some(x), None), (b, Some(y), None)], &[]);
        install(&mut manager, 1, config(1, 2));
        prepare(&mut manager, 2, config(2, 1)).unwrap();
        stage(&mut manager, 2).unwrap();
        assert!(apply(&mut manager, 1, true).is_err());
        let source = Ipv4Addr::new(192, 0, 2, 113);
        announce(
            &mut manager,
            peer_v4(source),
            source_routes(source, &[1, 2]),
        );
        while manager.resync_dirty_peers_bounded() {}
        let admitted = clients.each_mut().map(wire_prefixes);
        for (index, peer) in [a, b].into_iter().enumerate() {
            assert_eq!(ipv4_row(&manager, peer).limit, Some(1));
            assert_eq!(admitted[index].len(), 1);
            assert!(ipv4_row(&manager, peer).blocking);
        }
        apply(&mut manager, 2, commit).unwrap();
        while manager.resync_dirty_peers_bounded() {}
        apply(&mut manager, 2, commit).unwrap();
        while manager.resync_dirty_peers_bounded() {}
        for (index, peer) in [a, b].into_iter().enumerate() {
            let opens = (peer == a) == commit;
            let row = ipv4_row(&manager, peer);
            assert_eq!(row.limit, Some(if opens { 2 } else { 1 }));
            assert_eq!(row.usage, if opens { 2 } else { 1 });
            let mut recovered = Vec::new();
            while let Ok(envelope) = clients[index].try_recv() {
                let update = delivered(envelope);
                assert_eq!(update.unicast_withdrawals().count(), 0);
                recovered.extend(
                    update
                        .announce
                        .iter()
                        .map(|r| r.prefix)
                        .filter(|p| !admitted[index].contains(p)),
                );
            }
            assert_eq!(recovered.len(), usize::from(opens));
        }
    }
}

/// The removal of a deleted neighbor's limit can wait until a reload that adds
/// the neighbor again has staged its limits, or has ended. It removes the old
/// limit only.
#[test]
fn a_late_removal_leaves_the_limit_a_reload_brings() {
    for (commit, after_the_end) in [(false, false), (false, true), (true, false), (true, true)] {
        let (_tx, rx) = mpsc::channel(1);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        let peer = peer_v4(Ipv4Addr::new(10, 113, 0, 1));
        let config = |cap| limit_config(&[(peer, Some(cap), None)], &[]);
        let removal = RibUpdate::ForgetOutboundPrefixLimit {
            txn: 2,
            owner: OutboundPrefixLimitOwner::Neighbor(peer.endpoint().unwrap()),
        };
        install(&mut manager, 1, config(1));
        prepare(&mut manager, 3, config(5)).unwrap();
        stage(&mut manager, 3).unwrap();
        if after_the_end {
            apply(&mut manager, 3, commit).unwrap();
            manager.handle_update(removal);
        } else {
            manager.handle_update(removal);
            let _client = register_peer(&mut manager, peer);
            assert_eq!(ipv4_row(&manager, peer).limit, Some(5), "commit={commit}");
            apply(&mut manager, 3, commit).unwrap();
        }
        let _client = register_peer(&mut manager, peer);
        let expected = commit.then_some(5);
        let limit = ipv4_row(&manager, peer).limit;
        assert_eq!(limit, expected, "{commit} {after_the_end}");
    }
}

#[test]
fn staged_limit_uses_both_resolved_groups_on_registration_and_flap() {
    for commit in [false, true] {
        let (_tx, rx) = mpsc::channel(1);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        let peer = peer_v4(Ipv4Addr::new(10, 113, 0, 1));
        install(
            &mut manager,
            1,
            limit_config(&[], &[("old", Some(2), None), ("new", Some(3), None)]),
        );
        let source = Ipv4Addr::new(192, 0, 2, 113);
        announce(
            &mut manager,
            peer_v4(source),
            source_routes(source, &[1, 2, 3]),
        );
        let up = |manager: &mut RibManager, session_id, name: &str| {
            manager.handle_update(RibUpdate::SetPeerPolicyContext {
                peer,
                session_id,
                peer_group: Some(name.into()),
            });
            let (tx, rx) = mpsc::channel(64);
            manager.handle_update(super::lifecycle::session_peer_up(
                peer,
                session_id,
                tx,
                ipv4_sendable(),
            ));
            rx
        };
        let mut original = up(&mut manager, 1, "old");
        assert_eq!(wire_prefixes(&mut original).len(), 2);
        prepare(
            &mut manager,
            2,
            limit_config(&[], &[("old", Some(3), None), ("new", Some(1), None)]),
        )
        .unwrap();
        stage(&mut manager, 2).unwrap();
        assert_eq!(ipv4_row(&manager, peer).limit, Some(2));
        // A reassignment replaces the session. Its new group resolves
        // lower than the usage checked for the previous session.
        for id in [2, 3] {
            manager.handle_update(RibUpdate::PeerDown {
                peer,
                session_id: id - 1,
            });
            let mut rx = up(&mut manager, id, "new");
            assert_eq!(ipv4_row(&manager, peer).limit, Some(1));
            assert_eq!(wire_prefixes(&mut rx).len(), 1);
            if id == 3 {
                apply(&mut manager, 2, commit).unwrap();
                while manager.resync_dirty_peers_bounded() {}
                assert_eq!(
                    ipv4_row(&manager, peer).limit,
                    Some(if commit { 1 } else { 3 })
                );
                // One was sent already.
                assert_eq!(wire_prefixes(&mut rx).len(), if commit { 0 } else { 2 });
            }
        }
    }
}

#[test]
fn staged_release_refreshes_capacity_gauges_before_recovery() {
    for commit in [false, true] {
        let (_tx, rx) = mpsc::channel(1);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        let peer = peer_v4(Ipv4Addr::new(10, 113, 0, 1));
        let _client = register_peer(&mut manager, peer);
        let config = |cap| limit_config(&[(peer, Some(cap), None)], &[]);
        install(&mut manager, 1, config(if commit { 1 } else { 2 }));
        prepare(&mut manager, 2, config(if commit { 2 } else { 1 })).unwrap();
        stage(&mut manager, 2).unwrap();
        let check = |manager: &RibManager, expected| {
            for name in ["bgp_outbound_prefix_limit", "bgp_outbound_prefix_headroom"] {
                assert_eq!(
                    capacity_gauge(&manager.metrics, name, peer, "ipv4_unicast"),
                    Some(expected),
                    "{name}, commit={commit}"
                );
            }
        };
        check(&manager, 1.0);
        apply(&mut manager, 2, commit).unwrap();
        check(&manager, 2.0);
    }
}

#[test]
fn staging_rechecks_admitted_usage_when_a_withdrawal_missed() {
    let (mut manager, member, _held) = member_holding_a_pending_withdrawal(&[1], Some(1));
    let refused = stage(&mut manager, 1).expect_err("the writer still holds both prefixes");
    assert!(refused.contains("advertises 2 prefixes"), "{refused}");
    assert_eq!(ipv4_row(&manager, member).limit, None);
    assert!(apply(&mut manager, 1, true).is_err());
}

#[test]
fn staged_registration_resolves_inheritance_before_comparing_caps() {
    for commit in [false, true] {
        let (_tx, rx) = mpsc::channel(1);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        let peer = peer_v4(Ipv4Addr::new(10, 113, 0, 1));
        let other = peer_v4(Ipv4Addr::new(10, 113, 0, 2));
        install(
            &mut manager,
            1,
            limit_config(&[], &[("edge", Some(1), None)]),
        );
        prepare(
            &mut manager,
            2,
            limit_config(&[(peer, Some(3), Some(2))], &[]),
        )
        .unwrap();
        stage(&mut manager, 2).unwrap();
        for client in [peer, other] {
            manager.handle_update(RibUpdate::SetPeerPolicyContext {
                peer: client,
                session_id: 0,
                peer_group: Some("edge".into()),
            });
        }
        let _first = register_peer(&mut manager, peer);
        let _second = register_peer(&mut manager, other);
        assert_eq!(ipv4_row(&manager, peer).limit, Some(1));
        assert_eq!(family_row(&manager, peer, "ipv6_unicast").limit, Some(2));
        assert_eq!(ipv4_row(&manager, other).limit, Some(1));
        apply(&mut manager, 2, commit).unwrap();
        assert_eq!(
            ipv4_row(&manager, peer).limit,
            Some(if commit { 3 } else { 1 })
        );
        assert_eq!(
            family_row(&manager, peer, "ipv6_unicast").limit,
            commit.then_some(2)
        );
        assert_eq!(ipv4_row(&manager, other).limit, (!commit).then_some(1));
    }
}

#[test]
fn staged_raise_and_release_bound_target_visits_without_scanning_inventory() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    for k in [8u8, 32] {
        let (_tx, rx) = mpsc::channel(1);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        let peers: Vec<_> = (1..=k)
            .map(|i| peer_v4(Ipv4Addr::new(10, 113, 0, i)))
            .collect();
        let _receivers: Vec<_> = peers
            .iter()
            .map(|&p| register_peer(&mut manager, p))
            .collect();
        let config = |n| {
            limit_config(
                &peers
                    .iter()
                    .map(|&p| (p, Some(n), None))
                    .collect::<Vec<_>>(),
                &[],
            )
        };
        install(&mut manager, 1, config(1));
        let source = Ipv4Addr::new(192, 0, 2, 113);
        announce(
            &mut manager,
            peer_v4(source),
            source_routes(source, &[1, 2]),
        );
        prepare(&mut manager, 2, config(2)).unwrap();
        let visits = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&visits);
        manager.replacement_readiness_test_hook = Some(Arc::new(move |tag| match tag {
            "outbound_limit_install_targets" => {
                observed.fetch_add(1, Ordering::Relaxed);
            }
            "outbound_limit_install_inventory" | "outbound_limit_seed_proof_count" => {
                panic!("raise scanned inventory")
            }
            _ => {}
        }));
        stage(&mut manager, 2).unwrap();
        // Include the source. At most one walk each to resolve, check,
        // install and retire writers, plus two retirement checkpoints.
        let bound = 4 * (peers.len() + 1) + 2;
        assert!(visits.swap(0, Ordering::Relaxed) <= bound);
        apply(&mut manager, 2, true).unwrap();
        assert!(visits.load(Ordering::Relaxed) <= bound);
        for peer in peers {
            assert_eq!(ipv4_row(&manager, peer).limit, Some(2));
        }
    }
}

pub(super) fn outbound_limit_actor_samples(
    metrics: &BgpMetrics,
) -> std::collections::BTreeMap<String, u64> {
    metrics
        .registry()
        .gather()
        .into_iter()
        .find(|family| family.name() == "bgp_rib_outbound_prefix_limit_actor_duration_seconds")
        .expect("outbound prefix-limit actor histogram is registered")
        .get_metric()
        .iter()
        .map(|metric| {
            let operation = metric
                .get_label()
                .iter()
                .find(|label| label.name() == "operation")
                .expect("operation label exists")
                .value()
                .to_owned();
            (operation, metric.get_histogram().get_sample_count())
        })
        .collect()
}

fn install(manager: &mut RibManager, txn: u64, config: OutboundPrefixLimitConfig) {
    prepare(manager, txn, config).expect("preflight passes");
    apply(manager, txn, true).expect("activation passes");
}

fn ipv4_row(manager: &RibManager, peer: PeerId) -> OutboundPrefixLimitFamilyState {
    family_row(manager, peer, "ipv4_unicast")
}

fn family_row(manager: &RibManager, peer: PeerId, family: &str) -> OutboundPrefixLimitFamilyState {
    manager
        .outbound_prefix_limit_rows(peer)
        .into_iter()
        .find(|row| row.family == family)
        .expect("a registered peer reports both unicast families")
}

fn manager_with_queued_ipv4_recovery(
    metrics: BgpMetrics,
    peer_octet: u8,
) -> (RibManager, PeerId, mpsc::Receiver<OutboundRouteUpdate>) {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, metrics);
    manager.test_force_ungrouped = true;
    let peer = peer_v4(Ipv4Addr::new(10, 113, 0, peer_octet));
    let mut outbound_rx = register_peer(&mut manager, peer);
    install(&mut manager, 1, limit_config(&[(peer, Some(1), None)], &[]));
    let source = Ipv4Addr::new(192, 0, 2, peer_octet);
    announce(
        &mut manager,
        peer_v4(source),
        source_routes(source, &[41, 42]),
    );
    assert_eq!(wire_prefixes(&mut outbound_rx).len(), 1);
    assert!(ipv4_row(&manager, peer).blocking);
    install(&mut manager, 2, limit_config(&[(peer, Some(2), None)], &[]));
    assert_eq!(manager.outbound_limit_recovery_for(peer), vec![Afi::Ipv4]);
    (manager, peer, outbound_rx)
}

/// Load-bearing break: removing either active-attempt observation leaves the
/// `apply` count short; observing discard, missing, superseded, or idempotent
/// branches makes one of the exact zero/two assertions red.
#[test]
fn only_an_active_outbound_limit_apply_attempt_records_an_apply_batch() {
    let metrics = BgpMetrics::new();
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, metrics.clone());
    manager.test_force_ungrouped = true;
    let peer = peer_v4(Ipv4Addr::new(10, 113, 0, 1));
    let _outbound_rx = register_peer(&mut manager, peer);

    assert_eq!(
        outbound_limit_actor_samples(&metrics),
        std::collections::BTreeMap::from([("apply".to_string(), 0), ("recovery".to_string(), 0),]),
        "peer registration is not a prefix-limit apply or recovery batch"
    );
    assert!(apply(&mut manager, 10, false).is_ok());
    assert!(apply(&mut manager, 10, true).is_err());
    prepare(
        &mut manager,
        11,
        limit_config(&[(peer, Some(4), None)], &[]),
    )
    .expect("first preflight passes");
    prepare(
        &mut manager,
        12,
        limit_config(&[(peer, Some(3), None)], &[]),
    )
    .expect("replacement preflight passes");
    assert!(
        apply(&mut manager, 11, true).is_err(),
        "the first transaction was superseded"
    );
    assert_eq!(
        outbound_limit_actor_samples(&metrics)["apply"],
        0,
        "inactive paths must not publish actor work"
    );

    prepare(
        &mut manager,
        13,
        limit_config(&[(peer, Some(1), None)], &[]),
    )
    .expect("the empty peer passes preflight");
    let source = Ipv4Addr::new(192, 0, 2, 113);
    announce(
        &mut manager,
        peer_v4(source),
        source_routes(source, &[1, 2]),
    );
    assert!(
        apply(&mut manager, 13, true).is_err(),
        "the active apply recheck catches post-prepare growth"
    );
    assert_eq!(
        outbound_limit_actor_samples(&metrics)["apply"],
        1,
        "the live precondition scan is real actor work even when it rejects"
    );

    prepare(
        &mut manager,
        12,
        limit_config(&[(peer, Some(3), None)], &[]),
    )
    .expect("a fresh preflight passes after the superseded request");
    apply(&mut manager, 12, true).expect("the prepared transaction activates");
    assert_eq!(outbound_limit_actor_samples(&metrics)["apply"], 2);
    assert_eq!(outbound_limit_actor_samples(&metrics)["recovery"], 0);

    apply(&mut manager, 12, true).expect("an activation retry is idempotent");
    assert_eq!(
        outbound_limit_actor_samples(&metrics)["apply"],
        2,
        "an idempotent retry must not publish a second batch"
    );
}

/// Load-bearing break: removing the production recovery observation leaves
/// `recovery` at zero; observing an empty drain makes either zero/one
/// assertion red.
#[test]
fn only_a_real_withheld_prefix_recovery_records_a_recovery_batch() {
    let metrics = BgpMetrics::new();
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, metrics.clone());
    manager.test_force_ungrouped = true;
    let peer = peer_v4(Ipv4Addr::new(10, 113, 0, 1));
    let mut outbound_rx = register_peer(&mut manager, peer);
    install(&mut manager, 1, limit_config(&[(peer, Some(2), None)], &[]));
    let source = Ipv4Addr::new(192, 0, 2, 113);
    announce(
        &mut manager,
        peer_v4(source),
        source_routes(source, &[1, 2, 3]),
    );
    assert_eq!(wire_prefixes(&mut outbound_rx).len(), 2);
    assert!(!manager.drain_outbound_limit_recovery());
    assert_eq!(outbound_limit_actor_samples(&metrics)["recovery"], 0);

    install(&mut manager, 2, limit_config(&[(peer, Some(3), None)], &[]));
    assert_eq!(manager.outbound_limit_recovery_for(peer), vec![Afi::Ipv4]);
    assert!(manager.drain_outbound_limit_recovery());
    assert_eq!(wire_prefixes(&mut outbound_rx).len(), 1);
    assert_eq!(outbound_limit_actor_samples(&metrics)["apply"], 2);
    assert_eq!(outbound_limit_actor_samples(&metrics)["recovery"], 1);

    assert!(!manager.drain_outbound_limit_recovery());
    assert_eq!(
        outbound_limit_actor_samples(&metrics)["recovery"],
        1,
        "an empty queue must not publish another batch"
    );
}

/// One resync turn may re-derive one live peer/family and no more. The
/// remainder stays in peer-address order, and every completed slice commits
/// advertised state, gauges, and one actor-duration sample before yielding.
///
/// Load-bearing breaks: restoring `mem::take` plus nested peer/family loops
/// recovers every peer on the first turn; selecting from hash iteration loses
/// the asserted order; bypassing the common outbound commit loses its
/// per-slice Adj-RIB-Out and capacity-gauge truth.
#[test]
fn recovery_ticks_slice_peers_in_order_and_keep_each_slice_truthful() {
    let metrics = BgpMetrics::new();
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, metrics.clone());
    manager.test_force_ungrouped = true;
    let peers = [1, 2, 3].map(|host| peer_v4(Ipv4Addr::new(10, 113, 0, host)));
    let mut outbound = peers
        .into_iter()
        .map(|peer| register_peer(&mut manager, peer))
        .collect::<Vec<_>>();
    install(
        &mut manager,
        1,
        limit_config(
            &[
                (peers[0], Some(1), None),
                (peers[1], Some(1), None),
                (peers[2], Some(1), None),
            ],
            &[],
        ),
    );
    let source = Ipv4Addr::new(192, 0, 2, 114);
    announce(
        &mut manager,
        peer_v4(source),
        source_routes(source, &[11, 12]),
    );
    for receiver in &mut outbound {
        assert_eq!(wire_prefixes(receiver).len(), 1);
    }

    install(
        &mut manager,
        2,
        limit_config(
            &[
                (peers[0], Some(2), None),
                (peers[1], Some(2), None),
                (peers[2], Some(2), None),
            ],
            &[],
        ),
    );
    for peer in peers {
        assert_eq!(manager.outbound_limit_recovery_for(peer), vec![Afi::Ipv4]);
    }

    for completed in 0..peers.len() {
        assert!(
            manager.resync_dirty_peers_bounded(),
            "one nonempty recovery slice reports actor work"
        );
        for (index, peer) in peers.into_iter().enumerate() {
            let recovered = index <= completed;
            assert_eq!(
                manager.outbound_limit_recovery_for(peer),
                if recovered { vec![] } else { vec![Afi::Ipv4] },
                "the ordered remainder must begin after slice {completed}"
            );
            assert_eq!(
                manager
                    .adj_ribs_out
                    .get(&peer)
                    .map_or(0, |rib| rib.unicast_prefix_count(Afi::Ipv4)),
                if recovered { 2 } else { 1 },
                "Adj-RIB-Out must reflect exactly the slices completed so far"
            );
            let row = ipv4_row(&manager, peer);
            assert_eq!(row.usage, if recovered { 2 } else { 1 });
            assert_eq!(row.blocking, !recovered);
            assert_eq!(
                capacity_gauge(&metrics, "bgp_outbound_prefix_usage", peer, "ipv4_unicast"),
                Some(if recovered { 2.0 } else { 1.0 })
            );
            assert_eq!(
                capacity_gauge(
                    &metrics,
                    "bgp_outbound_prefix_blocking",
                    peer,
                    "ipv4_unicast"
                ),
                Some(if recovered { 0.0 } else { 1.0 })
            );
            assert_eq!(
                wire_prefixes(&mut outbound[index]).len(),
                usize::from(index == completed),
                "only this turn's peer may receive a replay"
            );
        }
        assert_eq!(
            outbound_limit_actor_samples(&metrics)["recovery"],
            u64::try_from(completed + 1).expect("three slices fit in u64"),
            "each nonempty slice records exactly one recovery duration"
        );
    }
    assert!(!manager.outbound_limit_recovery_pending());
    assert!(!manager.resync_dirty_peers_bounded());
}

/// A full lowest-address peer keeps its recovery entry and place without
/// spending a turn, so each healthy successor commits on the next turn. Once
/// its channel has room the retained intent retries and commits.
///
/// Load-bearing breaks: selecting a full peer consumes turns and returns
/// false; dropping the retained entry loses durability; selecting a healthy
/// peer ahead of the queue head breaks order; draining more than one slice
/// touches a later receiver early; failing to wrap loses the retry; bypassing
/// transactional replay or completion breaks its wire truth or leaves pending
/// intent.
#[test]
fn backpressured_recovery_rotates_past_healthy_peers_and_retries() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    manager.test_force_ungrouped = true;
    let peers = [1, 2, 3, 4].map(|host| peer_v4(Ipv4Addr::new(10, 113, 0, host)));
    let mut outbound = peers
        .into_iter()
        .map(|peer| register_peer(&mut manager, peer))
        .collect::<Vec<_>>();
    let limits = |cap| limit_config(&peers.map(|peer| (peer, Some(cap), None)), &[]);
    install(&mut manager, 1, limits(1));
    let source = Ipv4Addr::new(192, 0, 2, 120);
    announce(
        &mut manager,
        peer_v4(source),
        source_routes(source, &[61, 62]),
    );
    for receiver in &mut outbound {
        drop(wire_prefixes(receiver));
    }
    install(&mut manager, 2, limits(2));

    let blocked_tx = manager
        .outbound_peers
        .get(&peers[0])
        .expect("lowest-address peer stays registered")
        .clone();
    while blocked_tx.try_send(OutboundRouteUpdate::default()).is_ok() {}

    assert!(
        manager.outbound_limit_recovery_pending(),
        "the full peer must retain its durable recovery intent"
    );
    assert_eq!(
        manager.outbound_limit_recovery_for(peers[0]),
        vec![Afi::Ipv4],
        "the full peer keeps its place in the queue"
    );

    for healthy_index in 1..peers.len() {
        assert!(
            manager.drain_outbound_limit_recovery(),
            "healthy peer {healthy_index} must commit on the next turn"
        );
        for (receiver_index, receiver) in outbound.iter_mut().enumerate().skip(1) {
            assert_eq!(
                wire_prefixes(receiver).len(),
                usize::from(receiver_index == healthy_index),
                "one turn may replay only healthy peer {healthy_index}"
            );
        }
    }
    assert_eq!(
        manager.outbound_limit_recovery_for(peers[0]),
        vec![Afi::Ipv4],
        "the full peer's intent must survive while healthy peers commit"
    );

    drop(wire_prefixes(&mut outbound[0]));
    assert!(
        manager.drain_outbound_limit_recovery(),
        "the failed peer must retry after capacity returns"
    );
    assert_eq!(
        wire_prefixes(&mut outbound[0]).len(),
        1,
        "the retry must send the withheld prefix"
    );
    assert!(
        !manager.outbound_limit_recovery_pending(),
        "all intent must be complete after the retry"
    );
}

/// A stale queue head is discarded without spending the tick or disturbing
/// either live sibling. The next live peer still completes, and its ordered
/// successor remains queued.
///
/// Load-bearing break: returning immediately for a departed peer parks both
/// siblings; replaying the whole remainder also touches the final sibling.
#[test]
fn a_departed_recovery_head_is_skipped_without_affecting_live_siblings() {
    stale_recovery_head_is_skipped(false);
}

#[test]
fn a_closed_recovery_head_is_pruned_before_live_siblings_replay() {
    stale_recovery_head_is_skipped(true);
}

fn stale_recovery_head_is_skipped(closed_registration: bool) {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    manager.test_force_ungrouped = true;
    let peers = [
        IpAddr::V4(Ipv4Addr::new(10, 113, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 113, 0, 2)),
        IpAddr::V4(Ipv4Addr::new(10, 113, 0, 3)),
    ];
    let mut outbound = peers
        .into_iter()
        .map(|peer| register_peer(&mut manager, PeerId::from_addr(peer)))
        .collect::<Vec<_>>();
    install(
        &mut manager,
        1,
        limit_config(
            &[
                (PeerId::from_addr(peers[0]), Some(1), None),
                (PeerId::from_addr(peers[1]), Some(1), None),
                (PeerId::from_addr(peers[2]), Some(1), None),
            ],
            &[],
        ),
    );
    let source = Ipv4Addr::new(192, 0, 2, 115);
    announce(
        &mut manager,
        peer_v4(source),
        source_routes(source, &[21, 22]),
    );
    for receiver in &mut outbound {
        assert_eq!(wire_prefixes(receiver).len(), 1);
    }
    install(
        &mut manager,
        2,
        limit_config(
            &[
                (PeerId::from_addr(peers[0]), Some(2), None),
                (PeerId::from_addr(peers[1]), Some(2), None),
                (PeerId::from_addr(peers[2]), Some(2), None),
            ],
            &[],
        ),
    );

    drop(outbound.remove(0));
    if !closed_registration {
        manager.outbound_peers.remove(&PeerId::from_addr(peers[0]));
    }
    let before = closed_registration.then(|| ipv4_row(&manager, PeerId::from_addr(peers[0])));
    assert!(manager.resync_tick_pending());
    assert!(manager.drain_outbound_limit_recovery());
    assert_eq!(
        manager.outbound_limit_recovery_for(PeerId::from_addr(peers[0])),
        vec![]
    );
    assert_eq!(
        manager.outbound_limit_recovery_for(PeerId::from_addr(peers[1])),
        vec![]
    );
    assert_eq!(
        manager.outbound_limit_recovery_for(PeerId::from_addr(peers[2])),
        vec![Afi::Ipv4]
    );
    assert_eq!(wire_prefixes(&mut outbound[0]).len(), 1);
    assert_eq!(wire_prefixes(&mut outbound[1]), HashSet::new());
    assert_eq!(ipv4_row(&manager, PeerId::from_addr(peers[1])).usage, 2);
    assert_eq!(ipv4_row(&manager, PeerId::from_addr(peers[2])).usage, 1);
    assert!(manager.drain_outbound_limit_recovery());
    assert_eq!(wire_prefixes(&mut outbound[0]), HashSet::new());
    assert_eq!(wire_prefixes(&mut outbound[1]).len(), 1);
    assert!(!manager.outbound_limit_recovery_pending());
    assert!(!manager.resync_tick_pending());
    // A send to the closed head would bump this counter in the same branch
    // that logs the recovery WARN; the counter has no process-wide callsite
    // interest cache to go blind.
    assert!(
        counter_metric_value(&manager.metrics, "bgp_outbound_route_drops_total", &[]).abs()
            < f64::EPSILON
    );
    if let Some(before) = before {
        assert_eq!(
            ipv4_row(&manager, PeerId::from_addr(peers[0])).usage,
            before.usage
        );
        assert_eq!(
            ipv4_row(&manager, PeerId::from_addr(peers[0])).blocking,
            before.blocking
        );
    }
    assert_eq!(
        manager
            .outbound_peers
            .contains_key(&PeerId::from_addr(peers[0])),
        closed_registration
    );
}

#[test]
fn gated_closed_recovery_is_cleaned_once_without_clearing_protocol_gates() {
    for selection_gate in [false, true] {
        let (mut manager, peer, receiver) = manager_with_queued_ipv4_recovery(BgpMetrics::new(), 8);
        let family = (Afi::Ipv4, Safi::Unicast);
        if selection_gate {
            manager = manager.with_selection_deferral(SelectionDeferralConfig {
                timeout: std::time::Duration::from_mins(1),
                waiters: vec![SelectionDeferralWaiterConfig {
                    peer: PeerId::from_addr("10.113.1.8".parse().unwrap()).into(),
                    families: ipv4_sendable(),
                }],
            });
            super::arm_selection_waiter(
                &mut manager,
                PeerId::from_addr("10.113.1.8".parse().unwrap()),
                &ipv4_sendable(),
            );
        } else {
            manager
                .peer_orf_pending
                .entry(peer)
                .or_default()
                .insert(family);
        }
        assert!(
            !manager.resync_tick_pending(),
            "live gated recovery stays parked"
        );
        drop(receiver);
        assert!(
            manager.resync_tick_pending(),
            "closed gated recovery needs one cleanup tick"
        );
        let before = ipv4_row(&manager, peer);
        assert!(!manager.drain_outbound_limit_recovery());
        assert!(!manager.outbound_limit_recovery_pending());
        assert!(!manager.resync_tick_pending());
        assert!(
            manager.outbound_peers.contains_key(&peer),
            "PeerDown still owns teardown"
        );
        assert_eq!(ipv4_row(&manager, peer).usage, before.usage);
        assert_eq!(ipv4_row(&manager, peer).blocking, before.blocking);
        if selection_gate {
            assert!(manager.selection_convergence_held(family));
        } else {
            assert!(manager.peer_orf_pending[&peer].contains(&family));
        }
        assert!(
            counter_metric_value(&manager.metrics, "bgp_outbound_route_drops_total", &[]).abs()
                < f64::EPSILON
        );
    }
}

/// Internal recovery is a family-only export replay, not a route-refresh
/// protocol exchange. IPv4 recovery neither replays IPv6 nor emits `EoR`,
/// `BoRR`, or `EoRR`, while both family latches and Adj-RIB-Out stay exact.
///
/// Load-bearing breaks: calling the public refresh response replays protocol
/// markers; widening the family replays IPv6 and clears its blocking latch.
#[test]
fn ipv4_recovery_is_family_only_and_emits_no_refresh_or_eor_markers() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    manager.test_force_ungrouped = true;
    let peer = peer_v4(Ipv4Addr::new(10, 113, 0, 4));
    let mut outbound_rx = register_peer_with_families(&mut manager, peer, &dual_stack_sendable());
    install(
        &mut manager,
        1,
        limit_config(&[(peer, Some(1), Some(1))], &[]),
    );
    let source4 = Ipv4Addr::new(192, 0, 2, 116);
    announce(
        &mut manager,
        peer_v4(source4),
        source_routes(source4, &[31, 32]),
    );
    let source6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 116, 0, 0, 0, 1);
    announce(
        &mut manager,
        PeerId::from_addr(IpAddr::V6(source6)),
        source_v6_routes(source6, &[31, 32]),
    );
    assert_eq!(wire_prefixes(&mut outbound_rx).len(), 2);
    assert!(ipv4_row(&manager, peer).blocking);
    assert!(family_row(&manager, peer, "ipv6_unicast").blocking);

    install(
        &mut manager,
        2,
        limit_config(&[(peer, Some(2), Some(2))], &[]),
    );
    assert_eq!(
        manager.outbound_limit_recovery_for(peer),
        vec![Afi::Ipv4, Afi::Ipv6],
        "family order is deterministic"
    );
    assert!(manager.drain_outbound_limit_recovery());
    assert_eq!(
        manager.outbound_limit_recovery_for(peer),
        vec![Afi::Ipv6],
        "one turn must leave the sibling family queued"
    );
    let replay = outbound_rx
        .try_recv()
        .map(delivered)
        .expect("IPv4 recovery is enqueued");
    assert!(
        replay
            .announce
            .iter()
            .all(|route| matches!(route.prefix, Prefix::V4(_))),
        "the IPv4 slice must not replay IPv6"
    );
    assert_eq!(replay.announce.len(), 1);
    assert!(replay.end_of_rib.is_empty(), "recovery is not an EoR");
    assert!(
        replay.refresh_markers.is_empty(),
        "recovery is not a BoRR/EoRR exchange"
    );
    assert!(outbound_rx.try_recv().map(delivered).is_err());
    assert_eq!(
        manager
            .adj_ribs_out
            .get(&peer)
            .map_or(0, |rib| rib.unicast_prefix_count(Afi::Ipv4)),
        2
    );
    assert_eq!(
        manager
            .adj_ribs_out
            .get(&peer)
            .map_or(0, |rib| rib.unicast_prefix_count(Afi::Ipv6)),
        1
    );
    assert!(!ipv4_row(&manager, peer).blocking);
    assert!(
        family_row(&manager, peer, "ipv6_unicast").blocking,
        "the untouched IPv6 episode remains open"
    );
}

/// Selection-held recovery remains internal, keeps its latch and queue entry,
/// and does not arm a polling loop while the gate cannot run. Releasing the
/// gate makes the same intent runnable without a second capacity event.
///
/// Load-bearing breaks: routing recovery through peer-refresh deferral
/// populates `selection_deferred_refresh`; treating all queued intent as
/// runnable spins the resync timer while the selection gate is held.
#[test]
fn selection_held_recovery_parks_without_protocol_state_or_timer_spin() {
    let metrics = BgpMetrics::new();
    let (manager, peer, mut outbound_rx) = manager_with_queued_ipv4_recovery(metrics.clone(), 5);
    let waiter = peer_v4(Ipv4Addr::new(10, 113, 1, 5));
    let mut manager = manager.with_selection_deferral(SelectionDeferralConfig {
        timeout: std::time::Duration::from_mins(1),
        waiters: vec![SelectionDeferralWaiterConfig {
            peer: waiter.into(),
            families: ipv4_sendable(),
        }],
    });
    super::arm_selection_waiter(&mut manager, waiter, &ipv4_sendable());
    assert!(manager.selection_convergence_held((Afi::Ipv4, Safi::Unicast)));
    assert!(!manager.resync_tick_pending());
    assert_eq!(
        manager.send_route_refresh_response_inner(
            peer,
            Afi::Ipv4,
            Safi::Unicast,
            FamilyReplayKind::PrefixLimitRecovery,
        ),
        FamilyReplayOutcome::Deferred
    );
    assert!(!manager.drain_outbound_limit_recovery());
    assert_eq!(manager.outbound_limit_recovery_for(peer), vec![Afi::Ipv4]);
    assert!(ipv4_row(&manager, peer).blocking);
    assert!(
        !manager
            .selection_deferred_refresh
            .values()
            .any(|peers| peers.contains(&peer)),
        "internal recovery must not become a deferred peer refresh"
    );
    assert!(!manager.pending_refresh.contains_key(&peer));
    assert!(!manager.dirty_peers.contains(&peer));
    assert_eq!(outbound_limit_actor_samples(&metrics)["recovery"], 0);
    assert_eq!(
        capacity_gauge(
            &metrics,
            "bgp_outbound_prefix_blocking",
            peer,
            "ipv4_unicast"
        ),
        Some(1.0)
    );

    manager.expire_selection_deferral();
    drop(wire_prefixes(&mut outbound_rx));
    assert!(!manager.selection_convergence_held((Afi::Ipv4, Safi::Unicast)));
    assert!(
        manager.resync_tick_pending(),
        "gate release makes the retained recovery runnable"
    );
    assert!(manager.drain_outbound_limit_recovery());
    assert_eq!(manager.outbound_limit_recovery_for(peer), vec![]);
    assert_eq!(outbound_limit_actor_samples(&metrics)["recovery"], 1);
}

/// A full outbound channel defers internal recovery without rebuilding the
/// replay or handing off to dirty resync. The queue and blocking/gauge truth
/// survive, and the ordinary retry can commit once capacity returns.
///
/// Load-bearing breaks: removing the capacity guard rebuilds export and drops
/// each tick; consuming queued intent before capacity returns loses recovery;
/// using a peer refresh emits protocol markers instead of an internal replay.
#[test]
fn backpressured_recovery_stays_internal_and_retries_transactionally() {
    let metrics = BgpMetrics::new();
    let (mut manager, peer, mut outbound_rx) =
        manager_with_queued_ipv4_recovery(metrics.clone(), 6);
    let outbound_tx = manager
        .outbound_peers
        .get(&peer)
        .expect("peer stays registered")
        .clone();
    while outbound_tx.try_send(OutboundRouteUpdate::default()).is_ok() {}

    let exported = manager.export_policy_counters[&peer]
        .snapshot()
        .export_policy_routes_permitted;
    let drops = counter_metric_value(&metrics, "bgp_outbound_route_drops_total", &[]);
    for _ in 0..3 {
        assert!(manager.outbound_channel_full(peer));
        assert!(!manager.resync_dirty_peers_bounded());
        assert_eq!(
            manager.export_policy_counters[&peer]
                .snapshot()
                .export_policy_routes_permitted,
            exported,
            "a full channel must not rebuild the family export replay"
        );
        assert!(
            (counter_metric_value(&metrics, "bgp_outbound_route_drops_total", &[]) - drops).abs()
                < f64::EPSILON,
            "a full channel must not attempt another send"
        );
        assert_eq!(manager.outbound_limit_recovery_for(peer), vec![Afi::Ipv4]);
        assert!(
            manager.resync_tick_pending(),
            "recovery must re-arm the timer"
        );
        assert!(ipv4_row(&manager, peer).blocking);
        assert_eq!(ipv4_row(&manager, peer).usage, 1);
        assert_eq!(
            capacity_gauge(
                &metrics,
                "bgp_outbound_prefix_blocking",
                peer,
                "ipv4_unicast"
            ),
            Some(1.0)
        );
        assert_eq!(
            capacity_gauge(&metrics, "bgp_outbound_prefix_usage", peer, "ipv4_unicast"),
            Some(1.0)
        );
        assert!(!manager.pending_refresh.contains_key(&peer));
        assert!(!manager.dirty_peers.contains(&peer));
        assert_eq!(outbound_limit_actor_samples(&metrics)["recovery"], 0);
    }

    drop(wire_prefixes(&mut outbound_rx));
    assert!(manager.resync_dirty_peers_bounded());
    assert_eq!(manager.outbound_limit_recovery_for(peer), vec![]);
    let replay = outbound_rx
        .try_recv()
        .map(delivered)
        .expect("capacity permits the family replay");
    assert_eq!(replay.announce.len(), 1, "only the withheld prefix");
    assert!([v4(41), v4(42)].contains(&replay.announce[0].prefix));
    assert_eq!(replay.end_of_rib.len(), 0);
    assert_eq!(replay.refresh_markers.len(), 0);
    assert!(
        outbound_rx.try_recv().map(delivered).is_err(),
        "only one replay is enqueued"
    );
    assert_eq!(ipv4_row(&manager, peer).usage, 2);
    assert!(!ipv4_row(&manager, peer).blocking);
    assert_eq!(
        manager.export_policy_counters[&peer]
            .snapshot()
            .export_policy_routes_permitted,
        exported + 1
    );
    assert_eq!(outbound_limit_actor_samples(&metrics)["recovery"], 1);
    assert!(!manager.resync_tick_pending());
    assert!(!manager.resync_dirty_peers_bounded());
    assert!(outbound_rx.try_recv().map(delivered).is_err());
    assert_eq!(
        manager.export_policy_counters[&peer]
            .snapshot()
            .export_policy_routes_permitted,
        exported + 1
    );
}

/// An RFC 5291 initial-advertisement gate parks recovery without lifting the
/// gate. A real peer refresh still lifts it and emits normal RFC 2918/7313
/// control markers; only then does retained internal recovery become runnable.
///
/// Load-bearing breaks: treating recovery as a peer refresh removes the ORF
/// gate and emits control markers; suppressing markers globally breaks the
/// asserted public refresh envelope.
#[test]
fn orf_pending_recovery_waits_for_a_normal_peer_refresh() {
    let metrics = BgpMetrics::new();
    let (mut manager, peer, mut outbound_rx) =
        manager_with_queued_ipv4_recovery(metrics.clone(), 7);
    let family = (Afi::Ipv4, Safi::Unicast);
    manager
        .peer_orf_pending
        .entry(peer)
        .or_default()
        .insert(family);

    assert!(!manager.resync_tick_pending());
    assert_eq!(
        manager.send_route_refresh_response_inner(
            peer,
            family.0,
            family.1,
            FamilyReplayKind::PrefixLimitRecovery,
        ),
        FamilyReplayOutcome::Deferred
    );
    assert!(!manager.drain_outbound_limit_recovery());
    assert_eq!(manager.outbound_limit_recovery_for(peer), vec![Afi::Ipv4]);
    assert!(
        manager
            .peer_orf_pending
            .get(&peer)
            .is_some_and(|pending| pending.contains(&family))
    );
    assert!(ipv4_row(&manager, peer).blocking);
    assert!(!manager.pending_refresh.contains_key(&peer));
    assert!(!manager.dirty_peers.contains(&peer));
    assert_eq!(outbound_limit_actor_samples(&metrics)["recovery"], 0);

    manager.send_route_refresh_response(peer, family.0, family.1);
    let peer_refresh = outbound_rx
        .try_recv()
        .map(delivered)
        .expect("peer refresh is enqueued");
    assert_eq!(peer_refresh.end_of_rib, vec![family]);
    assert_eq!(
        peer_refresh.refresh_markers,
        vec![
            (family.0, family.1, RouteRefreshSubtype::BoRR),
            (family.0, family.1, RouteRefreshSubtype::EoRR),
        ]
    );
    assert!(
        !manager
            .peer_orf_pending
            .get(&peer)
            .is_some_and(|pending| pending.contains(&family)),
        "only the peer refresh lifts the ORF gate"
    );
    assert!(manager.resync_tick_pending());

    assert!(manager.drain_outbound_limit_recovery());
    let recovery = outbound_rx
        .try_recv()
        .map(delivered)
        .expect("internal recovery is enqueued");
    assert_eq!(recovery.end_of_rib.len(), 0);
    assert_eq!(recovery.refresh_markers.len(), 0);
    assert_eq!(manager.outbound_limit_recovery_for(peer), vec![]);
    assert_eq!(outbound_limit_actor_samples(&metrics)["recovery"], 1);
}

/// A GR-deferred `EoR` belongs to peer-refresh/gate-release protocol state.
/// Internal recovery commits its family without inspecting, consuming, or
/// flushing that deferral.
///
/// Load-bearing break: sharing the peer-refresh epilogue removes
/// the ORF table hold and emits or queues a genuine `EoR`.
#[test]
fn recovery_does_not_consume_or_flush_a_gr_deferred_eor() {
    let metrics = BgpMetrics::new();
    let (mut manager, peer, mut outbound_rx) =
        manager_with_queued_ipv4_recovery(metrics.clone(), 8);
    let family = (Afi::Ipv4, Safi::Unicast);
    manager.owe_eor_behind_orf_table(peer, family);

    assert!(manager.drain_outbound_limit_recovery());
    let recovery = outbound_rx
        .try_recv()
        .map(delivered)
        .expect("internal recovery is enqueued");
    assert_eq!(recovery.end_of_rib.len(), 0);
    assert_eq!(recovery.refresh_markers.len(), 0);
    assert!(
        manager.eor_behind_orf_table(peer).contains(&family),
        "internal recovery must leave GR protocol deferral untouched"
    );
    assert_eq!(manager.eor_pending(peer), HashSet::from([family]));
    assert_eq!(manager.outbound_limit_recovery_for(peer), vec![]);
    assert_eq!(outbound_limit_actor_samples(&metrics)["recovery"], 1);
}

/// A dynamic child has no neighbor entry: it inherits its configured group,
/// and a neighbor entry overrides that group for its own peer.
///
/// Load-bearing break: resolving only neighbor entries leaves every accepted
/// dynamic child unlimited no matter what its group configures.
#[test]
fn a_registration_inherits_its_peer_group_unless_the_neighbor_overrides_it() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    manager.test_force_ungrouped = true;
    let inheriting = peer_v4(Ipv4Addr::new(10, 113, 0, 1));
    let overriding = peer_v4(Ipv4Addr::new(10, 113, 0, 2));
    for peer in [inheriting, overriding] {
        manager.handle_update(RibUpdate::SetPeerPolicyContext {
            peer,
            session_id: 0,
            peer_group: Some("clients".to_string()),
        });
    }
    install(
        &mut manager,
        1,
        limit_config(
            &[(overriding, Some(9), None)],
            &[("clients", Some(2), None)],
        ),
    );

    // Registration resolves before the initial feed, so the cap applies to it.
    let mut inheriting_rx = register_peer(&mut manager, inheriting);
    let _overriding_rx = register_peer(&mut manager, overriding);
    let source = Ipv4Addr::new(192, 0, 2, 113);
    announce(
        &mut manager,
        peer_v4(source),
        source_routes(source, &[1, 2, 3]),
    );

    assert_eq!(wire_prefixes(&mut inheriting_rx).len(), 2);
    assert_eq!(ipv4_row(&manager, inheriting).limit, Some(2));
    assert_eq!(ipv4_row(&manager, overriding).limit, Some(9));
}

/// A replacement's group must be installed before its first table dump,
/// including when the old session ends between the context and `PeerUp`.
#[test]
fn replacement_peer_policy_context_limits_initial_dump() {
    for old_ends_first in [false, true] {
        let (_tx, rx) = mpsc::channel(1);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        manager.test_force_ungrouped = true;
        let peer = PeerId::from_addr("10.113.0.1".parse().unwrap());
        let mut old_rx = register_peer(&mut manager, peer);
        install(
            &mut manager,
            1,
            limit_config(&[], &[("clients", Some(1), None)]),
        );
        let source = Ipv4Addr::new(192, 0, 2, 113);
        announce(
            &mut manager,
            peer_v4(source),
            source_routes(source, &[1, 2, 3]),
        );
        assert_eq!(
            wire_prefixes(&mut old_rx).len(),
            3,
            "unlimited control receives all routes"
        );
        manager.handle_update(RibUpdate::SetPeerPolicyContext {
            peer,
            session_id: 1,
            peer_group: Some("clients".into()),
        });
        if old_ends_first {
            manager.handle_update(RibUpdate::PeerDown {
                peer,
                session_id: 0,
            });
        }
        let (new_tx, mut new_rx) = mpsc::channel(64);
        manager.handle_update(super::lifecycle::session_peer_up(
            peer,
            1,
            new_tx,
            ipv4_sendable(),
        ));
        assert_eq!(
            wire_prefixes(&mut new_rx).len(),
            1,
            "replacement initial dump must use its group cap"
        );
        assert_eq!(ipv4_row(&manager, peer).limit, Some(1));
    }
}

/// Re-registering one session keeps its policy identity unless explicitly
/// cleared; a different session cannot inherit that identity implicitly.
#[test]
fn repeated_peer_up_preserves_only_matching_policy_context() {
    for session_id in [0, 7] {
        for (next_id, ungroup, stage_ungroup) in [
            (session_id, false, false),
            (session_id, true, false),
            (session_id, false, true),
            (session_id + 1, false, false),
        ] {
            let (_tx, rx) = mpsc::channel(1);
            let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
            manager.test_force_ungrouped = true;
            let peer = PeerId::from_addr("10.113.0.1".parse().unwrap());
            install(
                &mut manager,
                1,
                limit_config(&[], &[("clients", Some(1), None)]),
            );
            let source = Ipv4Addr::new(192, 0, 2, 113);
            announce(
                &mut manager,
                peer_v4(source),
                source_routes(source, &[1, 2, 3]),
            );
            manager.handle_update(RibUpdate::SetPeerPolicyContext {
                peer,
                session_id,
                peer_group: Some("clients".into()),
            });
            let (initial_tx, mut initial_rx) = mpsc::channel(64);
            manager.handle_update(super::lifecycle::session_peer_up(
                peer,
                session_id,
                initial_tx,
                ipv4_sendable(),
            ));
            assert_eq!(wire_prefixes(&mut initial_rx).len(), 1);
            if ungroup {
                manager.handle_update(RibUpdate::SetPeerPolicyContext {
                    peer,
                    session_id,
                    peer_group: None,
                });
            }
            if stage_ungroup {
                // A staged explicit None must outrank a retained live group.
                manager
                    .pending_peer_policy_context
                    .insert((peer, session_id), None);
            }
            let (next_tx, mut next_rx) = mpsc::channel(64);
            manager.handle_update(super::lifecycle::session_peer_up(
                peer,
                next_id,
                next_tx,
                ipv4_sendable(),
            ));
            let keeps_group = next_id == session_id && !ungroup && !stage_ungroup;
            assert_eq!(
                wire_prefixes(&mut next_rx).len(),
                if keeps_group { 1 } else { 3 },
                "initial dump must reflect matching session policy context",
            );
            assert_eq!(ipv4_row(&manager, peer).limit, keeps_group.then_some(1));
        }
    }
}

/// Load-bearing break: mutating any peer before every affected peer passes
/// preflight lets a group-wide lowering land on the members that fit and
/// leaves the running configuration disagreeing with admission state.
#[test]
fn a_lowering_below_current_usage_rejects_the_whole_edit() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    manager.test_force_ungrouped = true;
    let over = peer_v4(Ipv4Addr::new(10, 113, 0, 1));
    let under = peer_v4(Ipv4Addr::new(10, 113, 0, 2));
    let mut over_rx = register_peer(&mut manager, over);
    let mut under_rx = register_peer(&mut manager, under);
    let source = Ipv4Addr::new(192, 0, 2, 113);
    announce(
        &mut manager,
        peer_v4(source),
        source_routes(source, &[1, 2, 3]),
    );
    drop(wire_prefixes(&mut over_rx));
    drop(wire_prefixes(&mut under_rx));
    // Only the direct edit is over usage; the inherited one is not.
    install(
        &mut manager,
        1,
        limit_config(&[], &[("clients", Some(5), None)]),
    );

    let violations = prepare(
        &mut manager,
        2,
        limit_config(&[(over, Some(1), None)], &[("clients", Some(5), None)]),
    )
    .expect_err("a maximum below current usage must be refused");
    assert_eq!(violations.len(), 1);
    assert_eq!(violations[0].peer, over);
    assert_eq!(violations[0].usage, 3);
    assert_eq!(violations[0].requested, 1);

    assert!(
        manager.outbound_prefix_limits.is_empty(),
        "a rejected edit must not install admission state on any peer"
    );
    assert_eq!(
        manager.adj_ribs_out.get(&over).map(AdjRibOut::len),
        Some(3),
        "a rejected lowering is not an implicit pruning policy"
    );
    assert!(apply(&mut manager, 2, true).is_err());
}

/// A stale apply must leave the newer prepared transaction available for its
/// own activation.
///
/// Load-bearing break: taking the prepared slot before checking its identity
/// makes the final activation fail because the stale apply consumed txn 2.
#[test]
fn a_stale_apply_preserves_the_newer_prepared_transaction() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    manager.test_force_ungrouped = true;
    let peer = peer_v4(Ipv4Addr::new(10, 113, 0, 1));
    let _outbound_rx = register_peer(&mut manager, peer);

    prepare(&mut manager, 1, limit_config(&[(peer, Some(1), None)], &[]))
        .expect("first preflight passes");
    prepare(&mut manager, 2, limit_config(&[(peer, Some(2), None)], &[]))
        .expect("newer preflight replaces the first");

    assert!(apply(&mut manager, 1, true).is_err());
    apply(&mut manager, 2, true).expect("newer transaction still activates");
    assert_eq!(ipv4_row(&manager, peer).limit, Some(2));
}

/// A raise re-derives only the affected family; activation is idempotent by
/// transaction identity, and a superseded identity is refused.
///
/// Load-bearing break: omitting recovery leaves the freed capacity unused
/// because blocked intent is deliberately never inventoried.
#[test]
fn a_raise_schedules_one_family_scoped_recovery_and_activates_once() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    manager.test_force_ungrouped = true;
    let peer = peer_v4(Ipv4Addr::new(10, 113, 0, 1));
    let mut outbound_rx = register_peer(&mut manager, peer);
    install(
        &mut manager,
        1,
        limit_config(&[(peer, Some(2), Some(4))], &[]),
    );

    let source = Ipv4Addr::new(192, 0, 2, 113);
    announce(
        &mut manager,
        peer_v4(source),
        source_routes(source, &[1, 2, 3]),
    );
    assert_eq!(wire_prefixes(&mut outbound_rx).len(), 2);
    assert!(ipv4_row(&manager, peer).blocking);

    install(
        &mut manager,
        2,
        limit_config(&[(peer, Some(3), Some(4))], &[]),
    );
    assert_eq!(
        manager.outbound_limit_recovery_for(peer),
        vec![Afi::Ipv4],
        "a raise re-derives only the family it raised"
    );
    while manager.resync_dirty_peers_bounded() {}
    assert_eq!(wire_prefixes(&mut outbound_rx).len(), 1);
    let row = ipv4_row(&manager, peer);
    assert_eq!((row.usage, row.limit, row.headroom), (3, Some(3), Some(0)));
    assert!(
        !row.blocking,
        "a resync that blocks nothing ends the episode"
    );

    // Idempotent by identity: a retry or boot repair applies nothing twice,
    // and the superseded identity 1 can no longer be activated.
    assert!(apply(&mut manager, 2, true).is_ok());
    assert!(apply(&mut manager, 1, true).is_err());
}

/// Removing a maximum drops the numeric API surface rather than reporting a
/// stale finite value, and releases the bounded member set.
#[test]
fn removing_a_maximum_reports_unlimited_without_inventing_a_number() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    manager.test_force_ungrouped = true;
    let peer = peer_v4(Ipv4Addr::new(10, 113, 0, 1));
    let mut outbound_rx = register_peer(&mut manager, peer);
    install(&mut manager, 1, limit_config(&[(peer, Some(2), None)], &[]));
    let source = Ipv4Addr::new(192, 0, 2, 113);
    announce(
        &mut manager,
        peer_v4(source),
        source_routes(source, &[1, 2, 3]),
    );
    assert_eq!(wire_prefixes(&mut outbound_rx).len(), 2);

    install(&mut manager, 2, limit_config(&[], &[]));
    while manager.resync_dirty_peers_bounded() {}
    let row = ipv4_row(&manager, peer);
    assert_eq!(row.limit, None, "an unlimited family reports no maximum");
    assert_eq!(row.headroom, None);
    assert_eq!(row.usage, 3);
    assert!(!row.blocking);
    assert!(
        manager.outbound_prefix_limits.is_empty(),
        "a peer with no remaining maximum returns to the unlimited state shape"
    );
}

/// One peer/family capacity gauge, or `None` when the series is absent.
fn capacity_gauge(metrics: &BgpMetrics, name: &str, peer: PeerId, family: &str) -> Option<f64> {
    let peer = peer.to_string();
    let gathered = metrics.registry().gather();
    let gauge = gathered.iter().find(|group| group.name() == name)?;
    gauge
        .get_metric()
        .iter()
        .find(|metric| {
            metric
                .get_label()
                .iter()
                .any(|label| label.name() == "peer" && label.value() == peer)
                && metric
                    .get_label()
                    .iter()
                    .any(|label| label.name() == "family" && label.value() == family)
        })
        .map(|metric| metric.get_gauge().get_value())
}

/// A blocking family's gauges must agree with the admitted truth the API
/// reports, in the same snapshot.
///
/// Load-bearing break: publishing them at the enforcement seam — which runs
/// before the Adj-RIB-Out commit — exports a scrape that contradicts itself,
/// `usage 0` and `headroom 2` on a family that is withholding prefixes.
#[test]
fn a_blocking_family_publishes_the_committed_usage_not_the_pre_batch_one() {
    let metrics = BgpMetrics::new();
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, metrics.clone());
    manager.test_force_ungrouped = true;
    let peer = peer_v4(Ipv4Addr::new(10, 113, 0, 1));
    let mut outbound_rx = register_peer(&mut manager, peer);
    set_ipv4_limit(&mut manager, peer, 2);

    let source = Ipv4Addr::new(192, 0, 2, 113);
    announce(
        &mut manager,
        peer_v4(source),
        source_routes(source, &[1, 2, 3]),
    );
    assert_eq!(wire_prefixes(&mut outbound_rx).len(), 2);

    let row = ipv4_row(&manager, peer);
    assert_eq!((row.usage, row.headroom, row.blocking), (2, Some(0), true));
    for (name, want) in [
        ("bgp_outbound_prefix_usage", 2.0),
        ("bgp_outbound_prefix_headroom", 0.0),
        ("bgp_outbound_prefix_blocking", 1.0),
    ] {
        assert_eq!(
            capacity_gauge(&metrics, name, peer, "ipv4_unicast"),
            Some(want),
            "{name} must report the same admitted truth as the neighbor API"
        );
    }
}

/// A limited grouped member advertises its admitted projection, and its
/// unlimited sibling keeps reporting the whole group table.
///
/// Load-bearing break: leaving the grouped advertised projection as raw
/// group intent makes `rbgp rib advertised` list prefixes the limiter
/// withheld, contradicting the peer's own usage row in the same snapshot.
#[test]
fn a_limited_grouped_member_reports_only_what_it_advertised() {
    let metrics = BgpMetrics::new();
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, metrics.clone());
    let member = peer_v4(Ipv4Addr::new(10, 113, 0, 1));
    let sibling = peer_v4(Ipv4Addr::new(10, 113, 0, 2));
    let mut member_rx = register_peer(&mut manager, member);
    let mut sibling_rx = register_peer(&mut manager, sibling);
    install(
        &mut manager,
        1,
        limit_config(&[(member, Some(2), None)], &[]),
    );

    let source = Ipv4Addr::new(192, 0, 2, 113);
    announce(
        &mut manager,
        peer_v4(source),
        source_routes(source, &[1, 2, 3]),
    );
    let advertised = wire_prefixes(&mut member_rx);
    assert_eq!(advertised.len(), 2);
    assert_eq!(wire_prefixes(&mut sibling_rx).len(), 3);
    assert!(manager.grouped_member_of(member).is_some());

    let projected: HashSet<Prefix> = manager
        .grouped_advertised_routes(member)
        .expect("a grouped member synthesizes its advertised view")
        .into_iter()
        .map(|route| route.prefix)
        .collect();
    assert_eq!(
        projected, advertised,
        "the advertised projection must not list withheld prefixes"
    );
    assert_eq!(manager.grouped_advertised_count(member), Some(2));
    assert_eq!(
        manager.grouped_advertised_count(sibling),
        Some(3),
        "one member's cap must not shrink an unlimited sibling's projection"
    );
    assert_eq!(
        capacity_gauge(
            &metrics,
            "bgp_outbound_prefix_usage",
            sibling,
            "ipv4_unicast"
        ),
        Some(3.0),
        "an unlimited family still publishes live usage"
    );

    // Raising the member's maximum recovers the withheld prefix over the
    // shared fanout without touching the sibling. The integration receipt
    // cannot observe this path — a peer-group edit reshapes its static
    // members before the recovery can be seen — so it is pinned here.
    let withheld = *[v4(1), v4(2), v4(3)]
        .iter()
        .find(|prefix| !advertised.contains(prefix))
        .expect("one prefix is over the cap");
    let member_tx = manager.outbound_peers[&member].clone();
    while member_tx.try_send(OutboundRouteUpdate::default()).is_ok() {}
    install(
        &mut manager,
        2,
        limit_config(&[(member, Some(3), None)], &[]),
    );
    let exported = manager.export_policy_counters[&member]
        .snapshot()
        .export_policy_routes_permitted;
    let drops = counter_metric_value(&metrics, "bgp_outbound_route_drops_total", &[]);
    for _ in 0..3 {
        assert!(!manager.resync_dirty_peers_bounded());
        assert_eq!(
            manager.export_policy_counters[&member]
                .snapshot()
                .export_policy_routes_permitted,
            exported
        );
        assert!(
            (counter_metric_value(&metrics, "bgp_outbound_route_drops_total", &[]) - drops).abs()
                < f64::EPSILON
        );
        assert_eq!(manager.outbound_limit_recovery_for(member), vec![Afi::Ipv4]);
        assert!(manager.resync_tick_pending());
        assert_eq!(manager.grouped_advertised_count(member), Some(2));
    }
    drop(wire_prefixes(&mut member_rx));
    while manager.resync_dirty_peers_bounded() {}
    let recovered = wire_prefixes(&mut member_rx);
    assert!(
        recovered.contains(&withheld),
        "a grouped member's raise must deliver the withheld prefix"
    );
    assert_eq!(manager.grouped_advertised_count(member), Some(3));
    assert_eq!(
        wire_prefixes(&mut sibling_rx),
        HashSet::new(),
        "the recovery resync must not churn the shared group's other members"
    );
}

/// Install a candidate through the running actor's own message channel,
/// the way the reload and transaction paths do.
async fn install_over_channel(
    tx: &mpsc::Sender<RibUpdate>,
    txn: u64,
    config: OutboundPrefixLimitConfig,
) {
    let (reply, prepared) = tokio::sync::oneshot::channel();
    tx.send(RibUpdate::PrepareOutboundPrefixLimits { txn, config, reply })
        .await
        .expect("the manager is running");
    prepared
        .await
        .expect("prepare replies")
        .expect("preflight passes");
    let (reply, applied) = tokio::sync::oneshot::channel();
    tx.send(RibUpdate::ApplyOutboundPrefixLimits {
        txn,
        activate: true,
        reply,
    })
    .await
    .expect("the manager is running");
    applied
        .await
        .expect("apply replies")
        .expect("activation passes");
}

/// Accumulate the peer's advertised prefixes until `want` of them are on the
/// wire.
async fn wire_prefixes_until(
    outbound_rx: &mut mpsc::Receiver<OutboundRouteUpdate>,
    want: usize,
) -> HashSet<Prefix> {
    let mut advertised = HashSet::new();
    while advertised.len() < want {
        let update = outbound_rx
            .recv()
            .await
            .map(delivered)
            .expect("the session stays up");
        for route in update.announce.iter() {
            advertised.insert(route.prefix);
        }
        for (prefix, _) in update.unicast_withdrawals() {
            advertised.remove(prefix);
        }
    }
    advertised
}

/// A raise must put the withheld prefixes on the wire under the manager's
/// own event loop, with nothing else happening on the daemon. The second
/// peer needs a second timer tick, so this also proves that a sliced
/// remainder re-arms the ordinary resync timer and eventually drains.
///
/// Load-bearing breaks: scheduling recovery without arming its own drive
/// parks both peers; removing the post-slice re-arm recovers the first peer
/// and parks the ordered remainder.
#[tokio::test]
async fn a_raise_delivers_the_withheld_prefixes_on_a_quiescent_daemon() {
    tokio::time::pause();
    let (tx, rx) = mpsc::channel(64);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    manager.test_force_ungrouped = true;
    let handle = tokio::spawn(manager.run());

    let peers = [
        IpAddr::V4(Ipv4Addr::new(10, 113, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 113, 0, 2)),
    ];
    install_over_channel(
        &tx,
        1,
        limit_config(
            &[
                (PeerId::from_addr(peers[0]), Some(1), None),
                (PeerId::from_addr(peers[1]), Some(1), None),
            ],
            &[],
        ),
    )
    .await;

    let mut outbound = Vec::new();
    for peer in peers {
        let (outbound_tx, outbound_rx) = mpsc::channel(64);
        tx.send(RibUpdate::PeerUp {
            supersedes: None,
            peer: PeerId::from_addr(peer),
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
        })
        .await
        .expect("the manager is running");
        outbound.push(outbound_rx);
    }

    let source = Ipv4Addr::new(192, 0, 2, 113);

    tx.send(registering_peer_up(peer_v4(source), 0))
        .await
        .unwrap();
    tx.send(RibUpdate::RoutesReceived {
        peer: peer_v4(source),
        session_id: 0,
        announced: source_routes(source, &[1, 2]),
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .expect("the manager is running");

    for receiver in &mut outbound {
        tokio::time::timeout(
            std::time::Duration::from_secs(30),
            wire_prefixes_until(receiver, 1),
        )
        .await
        .expect("the cap admits one prefix");
    }

    install_over_channel(
        &tx,
        2,
        limit_config(
            &[
                (PeerId::from_addr(peers[0]), Some(2), None),
                (PeerId::from_addr(peers[1]), Some(2), None),
            ],
            &[],
        ),
    )
    .await;

    for (index, receiver) in outbound.iter_mut().enumerate() {
        let recovered = tokio::time::timeout(
            std::time::Duration::from_secs(30),
            wire_prefixes_until(receiver, 1),
        )
        .await;
        assert!(
            recovered.is_ok_and(|advertised| advertised.len() == 1),
            "peer {index} must recover without unrelated dirty-peer work"
        );
    }

    drop(tx);
    handle.await.expect("the manager shuts down cleanly");
}

/// A formerly unlimited grouped member materializes its advertised
/// projection as the bounded admitted set, and a regroup carries that
/// ownership rather than resetting it.
///
/// Load-bearing break: resetting admission during either handoff loses the
/// member's advertised prefixes and re-offers their slots as fresh capacity.
#[test]
fn a_grouped_member_materializes_and_carries_its_admitted_set() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let member = peer_v4(Ipv4Addr::new(10, 113, 0, 1));
    let sibling = peer_v4(Ipv4Addr::new(10, 113, 0, 2));
    let mut member_rx = register_peer(&mut manager, member);
    let _sibling_rx = register_peer(&mut manager, sibling);
    let source = Ipv4Addr::new(192, 0, 2, 113);
    announce(
        &mut manager,
        peer_v4(source),
        source_routes(source, &[1, 2, 3]),
    );
    let advertised = wire_prefixes(&mut member_rx);
    assert_eq!(advertised.len(), 3);
    assert!(manager.grouped_member_of(member).is_some());

    // Preflight walks the unlimited member's projection; activation turns it
    // into the bounded set.
    install(
        &mut manager,
        1,
        limit_config(&[(member, Some(3), None)], &[]),
    );
    let admitted = manager
        .outbound_prefix_limits
        .get(&member)
        .expect("the newly limited member owns admission state");
    assert_eq!(admitted.grouped_len(Afi::Ipv4), advertised.len());
    assert!(
        advertised
            .iter()
            .all(|prefix| admitted.grouped_contains(prefix))
    );
    assert_eq!(ipv4_row(&manager, member).usage, 3);

    // Leaving the group hands ownership back to the private prefix index; the
    // reported usage is unchanged across the handoff.
    manager.test_force_ungrouped = true;
    manager.recompute_update_group(member);
    while manager.resync_dirty_peers_bounded() {}
    assert!(manager.grouped_member_of(member).is_none());
    assert_eq!(
        ipv4_row(&manager, member).usage,
        3,
        "a regroup neither forgets an advertisement nor frees capacity"
    );
    assert!(
        manager
            .outbound_prefix_limits
            .get(&member)
            .is_some_and(|limits| limits.grouped_len(Afi::Ipv4) == 0),
        "the private table is authoritative again, so the member set is released"
    );
}

/// Every outbound permit of `peer`'s writer, so its next send fails until
/// they are dropped.
pub(super) fn fill_writer(
    manager: &RibManager,
    peer: PeerId,
) -> Vec<tokio::sync::mpsc::OwnedPermit<OutboundRouteUpdate>> {
    let sender = manager.outbound_peers[&peer].clone();
    std::iter::from_fn(|| sender.clone().try_reserve_owned().ok()).collect()
}

/// Fold delivered envelopes into the prefixes the peer holds.
pub(super) fn apply_to_wire(
    outbound_rx: &mut mpsc::Receiver<OutboundRouteUpdate>,
    wire: &mut HashSet<Prefix>,
) {
    while let Ok(update) = outbound_rx.try_recv().map(delivered) {
        for (prefix, _) in update.unicast_withdrawals() {
            assert!(wire.remove(prefix), "no unknown withdrawal of {prefix}");
        }
        for route in update.announce.iter() {
            wire.insert(route.prefix);
        }
    }
}

/// An unlimited grouped member that holds a prefix the group no longer
/// wants: it was sent 203.0.113.1 and .2, its writer then filled, and .2
/// was withdrawn. Its admission proof still holds both, and a first limit
/// seeds from that proof, so the member already has two of the limit's
/// slots although the group's desired view has one prefix.
fn member_holding_a_pending_withdrawal(
    announced_before_prepare: &[u8],
    prepare_limit: Option<u32>,
) -> (
    RibManager,
    PeerId,
    Vec<tokio::sync::mpsc::OwnedPermit<OutboundRouteUpdate>>,
) {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let member = peer_v4(Ipv4Addr::new(10, 113, 0, 1));
    let mut member_rx = register_peer(&mut manager, member);
    let source = Ipv4Addr::new(192, 0, 2, 113);
    let mut wire = HashSet::new();
    announce(
        &mut manager,
        peer_v4(source),
        source_routes(source, announced_before_prepare),
    );
    apply_to_wire(&mut member_rx, &mut wire);
    if let Some(cap) = prepare_limit {
        prepare(
            &mut manager,
            1,
            limit_config(&[(member, Some(cap), None)], &[]),
        )
        .expect("the member fits the limit when it is prepared");
    }
    let rest: Vec<u8> = [1, 2]
        .into_iter()
        .filter(|octet| !announced_before_prepare.contains(octet))
        .collect();
    if !rest.is_empty() {
        announce(&mut manager, peer_v4(source), source_routes(source, &rest));
    }
    apply_to_wire(&mut member_rx, &mut wire);
    assert_eq!(
        wire,
        HashSet::from([v4(1), v4(2)]),
        "the member was sent both prefixes"
    );
    assert!(manager.grouped_member_of(member).is_some());
    let held = fill_writer(&manager, member);
    withdraw(&mut manager, peer_v4(source), vec![(v4(2), 0)]);
    assert!(
        manager.dirty_peers.contains(&member),
        "the withdrawal missed"
    );
    let proof = manager
        .pending_group_admitted
        .get(&member)
        .expect("a complete admission proof");
    assert_eq!(proof.len(), 2, "the proof holds both sent prefixes");
    assert_eq!(
        ipv4_row(&manager, member).usage,
        1,
        "the group's desired view has one prefix"
    );
    (manager, member, held)
}

/// Prepare measures the set install would seed, so a reload whose limit
/// the member's actual admission already exceeds is refused with no
/// mutation, instead of installing a limit the member is over at once.
#[test]
fn prepare_refuses_a_limit_below_what_a_grouped_member_was_sent() {
    let (mut manager, member, held) = member_holding_a_pending_withdrawal(&[1, 2], None);
    let violations = prepare(
        &mut manager,
        1,
        limit_config(&[(member, Some(1), None)], &[]),
    )
    .expect_err("the member holds two prefixes");
    assert_eq!(violations.len(), 1);
    assert_eq!(violations[0].peer, member);
    assert_eq!(violations[0].usage, 2);
    assert_eq!(violations[0].requested, 1);
    assert!(
        manager.outbound_prefix_limits.is_empty(),
        "a refused edit installs no admission state"
    );
    assert!(
        apply(&mut manager, 1, true).is_err(),
        "nothing was prepared"
    );
    drop(held);
}

/// The apply-time recheck reads the same seeded set: a limit prepared while
/// the member fit is refused when, by apply, the member holds more.
#[test]
fn apply_refuses_a_prepared_limit_a_grouped_member_has_since_outgrown() {
    let (mut manager, member, held) = member_holding_a_pending_withdrawal(&[1], Some(1));
    let refused = apply(&mut manager, 1, true).expect_err("the member now holds two prefixes");
    assert!(refused.contains("advertises 2 prefixes"), "{refused}");
    assert!(
        manager.outbound_prefix_limits.is_empty(),
        "a refused apply installs no admission state"
    );
    assert_eq!(ipv4_row(&manager, member).limit, None);
    drop(held);
}

/// A limit installed on a grouped member dirty behind a full writer starts
/// from what it was sent and stays equal to its wire to convergence. P and
/// R were sent; with the writer full, Q is announced and R withdrawn, the
/// limit is installed, then Q is withdrawn before release. The member's
/// usage is its two held prefixes before release and P alone after, and
/// so is its Adj-RIB-Out gauge. Seeding nothing, the group's desired view,
/// or the proof narrowed to the desired view all miscount one side.
fn assert_seeded_member_counts_its_wire(ipv6: bool) {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let member = peer_v4(Ipv4Addr::new(10, 113, 0, 1));
    let mut member_rx = register_peer_with_families(&mut manager, member, &dual_stack_sendable());
    let (source, routes, prefix, label) = if ipv6 {
        let source = Ipv6Addr::new(0x2001, 0xdb8, 0, 113, 0, 0, 0, 1);
        (
            PeerId::from_addr(IpAddr::V6(source)),
            source_v6_routes(source, &[1, 2, 3]),
            (|segment| v6(u16::from(segment))) as fn(u8) -> Prefix,
            "ipv6_unicast",
        )
    } else {
        let source = Ipv4Addr::new(192, 0, 2, 113);
        (
            peer_v4(source),
            source_routes(source, &[1, 2, 3]),
            v4 as fn(u8) -> Prefix,
            "ipv4_unicast",
        )
    };
    let (p, r, q) = (prefix(1), prefix(2), prefix(3));
    announce(&mut manager, source, routes[..2].to_vec());
    let mut wire = HashSet::new();
    apply_to_wire(&mut member_rx, &mut wire);
    assert_eq!(wire, HashSet::from([p, r]), "{label}");
    assert!(manager.grouped_member_of(member).is_some());

    let held = fill_writer(&manager, member);
    announce(&mut manager, source, routes[2..].to_vec());
    withdraw(&mut manager, source, vec![(r, 0)]);
    assert!(manager.dirty_peers.contains(&member), "{label}");
    assert!(
        manager.pending_group_admitted.get(&member).is_some(),
        "{label}"
    );
    let config = if ipv6 {
        limit_config(&[(member, None, Some(8))], &[])
    } else {
        limit_config(&[(member, Some(8), None)], &[])
    };
    install(&mut manager, 1, config);
    let before = family_row(&manager, member, label).usage;
    withdraw(&mut manager, source, vec![(q, 0)]);

    drop(held);
    while manager.resync_dirty_peers_bounded() {}
    apply_to_wire(&mut member_rx, &mut wire);
    assert!(!manager.dirty_peers.contains(&member), "{label}");
    let after = family_row(&manager, member, label).usage;
    let gauge = capacity_gauge(&manager.metrics, "bgp_rib_adj_out_prefixes", member, label);
    assert!(
        before == 2
            && wire == HashSet::from([p])
            && after == 1
            && gauge.is_some_and(|gauge| (gauge - 1.0).abs() < f64::EPSILON),
        "{label}: usage {before} while the member held {{P, R}}; after release usage {after} \
         and Adj-RIB-Out gauge {gauge:?} for wire {wire:?}"
    );
}

#[test]
fn an_ipv4_limit_seeded_from_a_proof_counts_the_wire_to_convergence() {
    assert_seeded_member_counts_its_wire(false);
}

#[test]
fn an_ipv6_limit_seeded_from_a_proof_counts_the_wire_to_convergence() {
    assert_seeded_member_counts_its_wire(true);
}

/// Prepare walks a proof-backed member's admission proof, so it runs under
/// a readiness owner: each forced checkpoint of that walk answers the
/// readiness query queued at the previous one, and the last is answered
/// before Prepare replies.
#[test]
fn prepare_answers_readiness_while_it_measures_a_proof() {
    let (mut manager, member, held) = member_holding_a_pending_withdrawal(&[1, 2], None);
    let expected = manager.loc_rib.len();
    let (readiness_tx, readiness_rx) = mpsc::channel(1);
    manager.readiness_rx = Some(readiness_rx);
    manager.flush_poll_budget = Duration::ZERO;
    let pending = Arc::new(std::sync::Mutex::new(
        None::<oneshot::Receiver<Result<usize, crate::RibReadinessError>>>,
    ));
    let stages = Arc::new(std::sync::Mutex::new(Vec::<&'static str>::new()));
    manager.replacement_readiness_test_hook = Some(Arc::new({
        let pending = Arc::clone(&pending);
        let stages = Arc::clone(&stages);
        move |stage| {
            if let Some(mut response) = pending.lock().unwrap().take() {
                assert_eq!(
                    response
                        .try_recv()
                        .expect("the previous checkpoint answered readiness")
                        .unwrap(),
                    expected
                );
            }
            stages.lock().unwrap().push(stage);
            let (reply, response) = oneshot::channel();
            readiness_tx
                .try_send(crate::RibReadinessQuery::LocRibCount {
                    reply,
                    enqueued: Instant::now(),
                })
                .unwrap();
            *pending.lock().unwrap() = Some(response);
        }
    }));
    let (reply, mut result) = oneshot::channel();
    manager.handle_update(RibUpdate::PrepareOutboundPrefixLimits {
        txn: 1,
        config: limit_config(&[(member, Some(8), None)], &[]),
        reply,
    });
    manager.replacement_readiness_test_hook = None;
    assert_eq!(result.try_recv().unwrap(), Ok(()));
    let walked = stages
        .lock()
        .unwrap()
        .iter()
        .filter(|stage| **stage == "outbound_limit_seed_proof_count")
        .count();
    assert_eq!(
        walked, 2,
        "the proof walk is bracketed by forced checkpoints"
    );
    let last = pending.lock().unwrap().take();
    assert_eq!(
        last.expect("Prepare must install a readiness owner")
            .try_recv()
            .expect("the last checkpoint answered readiness")
            .unwrap(),
        expected
    );
    drop(held);
}

/// A proof seed reserves this family's distinct proof prefixes, which the
/// apply-time recheck measured, not every key of the proof: a member whose
/// proof holds only IPv6 reserves nothing for IPv4.
#[test]
fn a_proof_seed_reserves_only_its_own_family() {
    const PREFIXES: u16 = 64;
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let member = peer_v4(Ipv4Addr::new(10, 113, 0, 1));
    let mut member_rx = register_peer_with_families(&mut manager, member, &dual_stack_sendable());
    let source = Ipv6Addr::new(0x2001, 0xdb8, 0, 113, 0, 0, 0, 1);
    let source_peer = PeerId::from_addr(IpAddr::V6(source));
    let segments: Vec<u16> = (1..=PREFIXES).collect();
    announce(
        &mut manager,
        source_peer,
        source_v6_routes(source, &segments),
    );
    let mut wire = HashSet::new();
    apply_to_wire(&mut member_rx, &mut wire);
    assert_eq!(wire.len(), usize::from(PREFIXES));
    let held = fill_writer(&manager, member);
    announce(
        &mut manager,
        source_peer,
        source_v6_routes(source, &[PREFIXES + 1]),
    );
    let proof = manager
        .pending_group_admitted
        .get(&member)
        .expect("a complete admission proof");
    assert_eq!(proof.len(), usize::from(PREFIXES));
    install(
        &mut manager,
        1,
        limit_config(&[(member, Some(1000), Some(1000))], &[]),
    );
    let limits = &manager.outbound_prefix_limits[&member];
    assert_eq!(limits.grouped_len(Afi::Ipv4), 0);
    assert_eq!(
        limits.grouped_capacity(Afi::Ipv4),
        0,
        "an IPv4 seed with no IPv4 proof prefix reserves nothing"
    );
    assert_eq!(limits.grouped_len(Afi::Ipv6), usize::from(PREFIXES));
    assert!(
        limits.grouped_capacity(Afi::Ipv6) < 2 * usize::from(PREFIXES),
        "the IPv6 seed reserves its distinct prefixes, not the limit"
    );
    drop(held);
}

/// Acceptance: two neighbors on one link-local address, on different
/// interfaces, each get only their own configured outbound maximum. eth0 is
/// capped at one prefix and blocks the second; eth1, configured with no
/// maximum, keeps exporting both. Keyed by address, eth0's cap lands on eth1.
#[test]
fn same_address_neighbors_keep_their_own_outbound_maximum() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    manager.test_force_ungrouped = true;
    let scoped = |name: &str| {
        PeerId::allocate(crate::PeerEndpoint::new(
            "fe80::1".parse().unwrap(),
            Some(name),
            None,
        ))
    };
    let (eth0, eth1) = (scoped("eth0"), scoped("eth1"));
    let mut eth0_rx = register_peer(&mut manager, eth0);
    let mut eth1_rx = register_peer(&mut manager, eth1);
    install(&mut manager, 1, limit_config(&[(eth0, Some(1), None)], &[]));

    let source = Ipv4Addr::new(192, 0, 2, 113);
    announce(
        &mut manager,
        peer_v4(source),
        source_routes(source, &[1, 2]),
    );
    assert_eq!(
        wire_prefixes(&mut eth0_rx).len(),
        1,
        "eth0 is capped at one"
    );
    assert!(ipv4_row(&manager, eth0).blocking);
    assert_eq!(wire_prefixes(&mut eth1_rx).len(), 2, "eth1 has no maximum");
    assert!(!ipv4_row(&manager, eth1).blocking);
    assert!(eth0.release() && eth1.release());
}

/// On a fabric that reuses one link-local address,
/// a lowering refusal and an export explain name each blocking session by
/// its scope, `fe80::1%eth0` or `interface:swp1`, not the bare address
/// both share.
#[test]
fn outbound_limit_refusal_names_the_scoped_session() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    manager.test_force_ungrouped = true;
    let shared = || "fe80::1".parse().unwrap();
    let scoped = PeerId::allocate(crate::PeerEndpoint::new(shared(), Some("eth0"), None));
    let learned =
        PeerId::allocate_interface_only(crate::PeerEndpoint::new(shared(), Some("swp1"), None));
    let _receivers = [
        register_peer(&mut manager, scoped),
        register_peer(&mut manager, learned),
    ];
    let config = |cap: u32| {
        let mut config = limit_config(&[(scoped, Some(cap), None)], &[]);
        config.interfaces.insert(
            "swp1".to_owned(),
            OutboundPrefixLimitPair {
                ipv4: Some(limit(cap)),
                ipv6: None,
            },
        );
        config
    };
    install(&mut manager, 1, config(2));
    let source = Ipv4Addr::new(192, 0, 2, 214);
    announce(
        &mut manager,
        peer_v4(source),
        source_routes(source, &[1, 2, 3]),
    );

    // Mutation-red: the bare address names both sessions alike.
    let mut refusals: Vec<String> = prepare(&mut manager, 2, config(1))
        .unwrap_err()
        .iter()
        .map(ToString::to_string)
        .collect();
    refusals.sort();
    assert_eq!(
        refusals,
        [
            "fe80::1%eth0 ipv4_unicast advertises 2 prefixes, above the requested maximum 1",
            "interface:swp1 ipv4_unicast advertises 2 prefixes, above the requested maximum 1",
        ]
    );
    for (peer, label) in [(scoped, "fe80::1%eth0"), (learned, "interface:swp1")] {
        let withheld = [v4(1), v4(2), v4(3)]
            .into_iter()
            .find(|prefix| !advertised_prefixes(&mut manager, peer).contains(prefix))
            .unwrap();
        let reason = &explain_export(&mut manager, peer, withheld).reasons[0].message;
        assert!(reason.contains(&format!("for peer {label}:")), "{reason}");
    }
    assert!(scoped.release() && learned.release());
}

/// ADR-0142: an interface-only neighbor's per-neighbor maxima are keyed by
/// its interface. Each endpoint learned there takes them at registration,
/// a rebind's new endpoint included; an endpoint entry still wins; and a
/// lowering below a bound peer's usage is refused like any other.
#[test]
fn an_interface_entry_limits_every_endpoint_learned_on_its_interface() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    manager.test_force_ungrouped = true;
    let learned = |address: &str| {
        PeerId::allocate(crate::PeerEndpoint::new(
            address.parse().unwrap(),
            Some("swp1"),
            None,
        ))
    };
    let interface = |cap: u32| {
        let mut config = limit_config(&[], &[]);
        config.interfaces.insert(
            "swp1".to_owned(),
            OutboundPrefixLimitPair {
                ipv4: Some(limit(cap)),
                ipv6: None,
            },
        );
        config
    };
    install(&mut manager, 1, interface(1));

    // Mutation-red: without the interface lookup the learned peer is
    // unlimited.
    let bound = learned("fe80::2");
    let mut outbound_rx = register_peer(&mut manager, bound);
    assert_eq!(ipv4_row(&manager, bound).limit, Some(1));
    let rebound = learned("fe80::3");
    let _rebound_rx = register_peer(&mut manager, rebound);
    assert_eq!(ipv4_row(&manager, rebound).limit, Some(1), "a rebind too");

    // At a cap of 2 the bound peer advertises two prefixes; lowering the
    // interface's cap below that usage is refused.
    install(&mut manager, 2, interface(2));
    let source = Ipv4Addr::new(192, 0, 2, 211);
    announce(
        &mut manager,
        peer_v4(source),
        source_routes(source, &[1, 2, 3]),
    );
    assert_eq!(wire_prefixes(&mut outbound_rx).len(), 2, "capped at 2");
    assert_eq!(ipv4_row(&manager, bound).usage, 2);
    let violations = prepare(&mut manager, 3, interface(1)).unwrap_err();
    assert!(
        violations.iter().any(|violation| violation.peer == bound),
        "{violations:?}"
    );

    // An endpoint entry overrides the interface entry.
    let mut config = interface(2);
    config.neighbors.insert(
        rebound.endpoint().unwrap(),
        OutboundPrefixLimitPair {
            ipv4: Some(limit(5)),
            ipv6: None,
        },
    );
    install(&mut manager, 4, config);
    assert_eq!(ipv4_row(&manager, rebound).limit, Some(5));
}

/// Each family resolves on its own: an entry that sets one family leaves the
/// other to its peer group, whether the entry is an endpoint's or an
/// interface-only neighbor's interface entry.
#[test]
fn a_single_family_override_keeps_the_groups_other_family() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    manager.test_force_ungrouped = true;
    let bound = PeerId::allocate(crate::PeerEndpoint::new(
        "fe80::2".parse().unwrap(),
        Some("swp1"),
        None,
    ));
    let configured = peer_v4(Ipv4Addr::new(10, 113, 0, 7));
    for peer in [bound, configured] {
        manager.handle_update(RibUpdate::SetPeerPolicyContext {
            peer,
            session_id: 0,
            peer_group: Some("fabric".to_string()),
        });
    }
    let mut config = limit_config(
        &[(configured, Some(3), None)],
        &[("fabric", None, Some(200))],
    );
    config.interfaces.insert(
        "swp1".to_owned(),
        OutboundPrefixLimitPair {
            ipv4: Some(limit(4)),
            ipv6: None,
        },
    );
    install(&mut manager, 1, config);
    let _bound_rx = register_peer(&mut manager, bound);
    let _configured_rx = register_peer(&mut manager, configured);

    // Mutation-red: an override replacing the whole group pair leaves IPv6
    // unlimited.
    for (peer, ipv4) in [(bound, 4), (configured, 3)] {
        assert_eq!(ipv4_row(&manager, peer).limit, Some(ipv4));
        assert_eq!(family_row(&manager, peer, "ipv6_unicast").limit, Some(200));
    }
}

/// Peer-scoped `ExplainBestPath` applies the ADR-0113 commit gate live
/// Add-Path staging applies: at an IPv4 cap of 1, the second prefix holds
/// no advertised path ID, exactly like the peer's Adj-RIB-Out, while the
/// admitted prefix keeps its IDs. Red proof: without the
/// `outbound_limit_withholds` clause in `handle_explain_best_path`, explain
/// reports `{192.0.2.114: 2}` for the withheld prefix.
#[test]
fn explain_best_path_add_path_ranks_match_the_outbound_prefix_limit() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    manager.test_force_ungrouped = true;
    let peer = peer_v4(Ipv4Addr::new(10, 113, 0, 1));
    let mut outbound_rx =
        register_peer_with_selection(&mut manager, peer, &ipv4_sendable(), false, 2);
    set_ipv4_limit(&mut manager, peer, 1);
    let sources = [Ipv4Addr::new(192, 0, 2, 113), Ipv4Addr::new(192, 0, 2, 114)];
    for octet in [1, 2] {
        for source in sources {
            announce(
                &mut manager,
                peer_v4(source),
                source_routes(source, &[octet]),
            );
        }
    }
    assert_eq!(wire_prefixes(&mut outbound_rx), HashSet::from([v4(1)]));

    let (explained, held) = super::explain_ranks_and_adj_rib_out(&mut manager, peer, v4(2));
    assert!(held.is_empty(), "the cap withholds the second prefix");
    assert_eq!(explained, held);
    assert_eq!(
        explain_export(&mut manager, peer, v4(2)).decision,
        crate::update::ExplainDecision::Deny
    );
    let (explained, held) = super::explain_ranks_and_adj_rib_out(&mut manager, peer, v4(1));
    assert!(!held.is_empty(), "the admitted prefix keeps its slots");
    assert_eq!(explained, held);
}

fn dual_sendable() -> Vec<(Afi, Safi)> {
    vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)]
}

struct StatFleet {
    manager: RibManager,
    member: PeerId,
    sibling: PeerId,
    member_rx: mpsc::Receiver<OutboundRouteUpdate>,
    sibling_rx: mpsc::Receiver<OutboundRouteUpdate>,
}

/// A dual-stack grouped fleet: `member` may carry a unicast cap, `sibling`
/// never does. Both sources feed three routes per family through the
/// production receive path.
fn stat_fleet(v4: Option<u32>, v6: Option<u32>, ungrouped: bool) -> StatFleet {
    stat_fleet_with_role(v4, v6, ungrouped, None)
}

fn stat_fleet_with_role(
    v4: Option<u32>,
    v6: Option<u32>,
    ungrouped: bool,
    local_role: Option<rustbgpd_wire::BgpRole>,
) -> StatFleet {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    manager.test_force_ungrouped = ungrouped;
    let member = peer_v4(Ipv4Addr::new(10, 113, 0, 1));
    let sibling = peer_v4(Ipv4Addr::new(10, 113, 0, 2));
    if let Some(role) = local_role {
        for peer in [member, sibling] {
            manager.handle_update(RibUpdate::SetPeerExportContext {
                peer,
                session_id: 0,
                local_role: Some(role),
            });
        }
    }
    let member_rx = register_peer_with_families(&mut manager, member, &dual_sendable());
    let sibling_rx = register_peer_with_families(&mut manager, sibling, &dual_sendable());
    if v4.is_some() || v6.is_some() {
        install(&mut manager, 1, limit_config(&[(member, v4, v6)], &[]));
    }
    let source_v4 = Ipv4Addr::new(192, 0, 2, 113);
    announce(
        &mut manager,
        peer_v4(source_v4),
        source_routes(source_v4, &[1, 2, 3]),
    );
    let source_v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0x113, 0, 0, 0, 1);
    announce(
        &mut manager,
        PeerId::from_addr(std::net::IpAddr::V6(source_v6)),
        source_v6_routes(source_v6, &[1, 2, 3]),
    );
    StatFleet {
        manager,
        member,
        sibling,
        member_rx,
        sibling_rx,
    }
}

fn sent_families(prefixes: &HashSet<Prefix>) -> (usize, usize) {
    (
        prefixes
            .iter()
            .filter(|prefix| matches!(prefix, Prefix::V4(_)))
            .count(),
        prefixes
            .iter()
            .filter(|prefix| matches!(prefix, Prefix::V6(_)))
            .count(),
    )
}

fn bmp_stat17(manager: &mut RibManager, peer: PeerId) -> (u64, u64) {
    (
        super::exportability::bmp_advertised(manager, peer, (Afi::Ipv4, Safi::Unicast)),
        super::exportability::bmp_advertised(manager, peer, (Afi::Ipv6, Safi::Unicast)),
    )
}

fn advertised_count_query(manager: &mut RibManager, peer: PeerId) -> usize {
    let (reply, mut count) = oneshot::channel();
    manager.handle_update(RibUpdate::QueryAdvertisedCount { peer, reply });
    count.try_recv().unwrap()
}

/// The four operator-facing numbers for one member must agree with the
/// outbound messages that member actually received: BMP statistic 17 (per
/// family), the listed advertised routes, the advertised count, and the
/// limit's own usage row.
fn assert_queries_match_wire(
    fleet: &mut StatFleet,
    label: &str,
) -> (HashSet<Prefix>, HashSet<Prefix>) {
    let member_sent = wire_prefixes(&mut fleet.member_rx);
    let sibling_sent = wire_prefixes(&mut fleet.sibling_rx);
    let (member_v4, member_v6) = sent_families(&member_sent);
    let (sibling_v4, sibling_v6) = sent_families(&sibling_sent);

    assert_eq!(
        bmp_stat17(&mut fleet.manager, fleet.member),
        (member_v4 as u64, member_v6 as u64),
        "{label}: BMP stat 17 must match the decoded outbound messages"
    );
    assert_eq!(
        bmp_stat17(&mut fleet.manager, fleet.sibling),
        (sibling_v4 as u64, sibling_v6 as u64),
        "{label}: an unlimited sibling reports its own decoded messages"
    );
    assert_eq!(
        advertised_prefixes(&mut fleet.manager, fleet.member),
        member_sent,
        "{label}: listed advertised routes"
    );
    assert_eq!(
        advertised_count_query(&mut fleet.manager, fleet.member),
        member_sent.len(),
        "{label}: advertised count"
    );
    assert_eq!(
        usize::try_from(ipv4_row(&fleet.manager, fleet.member).usage).unwrap(),
        member_v4,
        "{label}: IPv4 limit usage"
    );
    assert_eq!(
        usize::try_from(family_row(&fleet.manager, fleet.member, "ipv6_unicast").usage).unwrap(),
        member_v6,
        "{label}: IPv6 limit usage"
    );
    (member_sent, sibling_sent)
}

/// A limited grouped member's BMP statistic 17 must be its admitted
/// projection, not the shared group table that still stages the withheld
/// routes. Controls cover an unlimited sibling, a cap below usage, no cap,
/// and an ungrouped peer; the IPv6-only cap pins the family-slot mapping.
#[test]
fn bmp_stat17_matches_decoded_wire_for_limited_grouped_members() {
    let mut fleet = stat_fleet(Some(2), None, false);
    assert!(fleet.manager.grouped_member_of(fleet.member).is_some());
    let (member, sibling) = assert_queries_match_wire(&mut fleet, "ipv4-limited");
    assert_eq!(sent_families(&member), (2, 3));
    assert_eq!(sent_families(&sibling), (3, 3));
    assert_eq!(ipv4_row(&fleet.manager, fleet.member).limit, Some(2));
    assert!(ipv4_row(&fleet.manager, fleet.member).blocking);

    let mut fleet = stat_fleet(None, Some(1), false);
    let (member, _) = assert_queries_match_wire(&mut fleet, "ipv6-limited");
    assert_eq!(sent_families(&member), (3, 1));

    let mut fleet = stat_fleet(Some(5), None, false);
    let (member, _) = assert_queries_match_wire(&mut fleet, "below-limit");
    assert_eq!(sent_families(&member), (3, 3));

    let mut fleet = stat_fleet(None, None, false);
    let (member, _) = assert_queries_match_wire(&mut fleet, "no-limit");
    assert_eq!(sent_families(&member), (3, 3));

    let mut fleet = stat_fleet(Some(2), None, true);
    assert!(fleet.manager.grouped_member_of(fleet.member).is_none());
    let (member, _) = assert_queries_match_wire(&mut fleet, "ungrouped");
    assert_eq!(sent_families(&member), (2, 3));
}

/// The saved admission proof branch reports the proof's own counts, so it
/// stays exact for a limited member and must not take the limited-family
/// substitution applied to the shared-table branch.
#[test]
fn bmp_stat17_uses_saved_admission_proof_for_limited_grouped_member() {
    let mut fleet = stat_fleet(Some(2), None, false);
    let member_sent = wire_prefixes(&mut fleet.member_rx);
    assert_eq!(sent_families(&member_sent), (2, 3));
    let mut checkpoint = |_: bool| {};
    fleet
        .manager
        .pending_group_admitted
        .begin_capture_with_checkpoint(fleet.member, &mut checkpoint)
        .expect("the member's proof starts capturing");
    for prefix in &member_sent {
        fleet
            .manager
            .pending_group_admitted
            .push_capture(
                fleet.member,
                crate::manager::update_groups::admitted_recovery::Key::Unicast(*prefix, 0),
            )
            .expect("the admitted key is captured");
    }
    fleet
        .manager
        .pending_group_admitted
        .seal_capture(fleet.member)
        .expect("the proof seals");
    let session = fleet.manager.outbound_session_ids[&fleet.member];
    let record = fleet
        .manager
        .newest_live_session_mut(fleet.member, session)
        .expect("registration left a live session");
    record.selection_initial_pending = true;
    record.selection_initial_admitted = [2, 3, 0, 0, 2, 3, 0, 0];
    record.selection_initial_admitted_valid = true;
    assert_eq!(
        fleet.manager.initial_group_admitted_counts(fleet.member),
        Some([2, 3, 0, 0, 2, 3, 0, 0])
    );

    assert_eq!(
        bmp_stat17(&mut fleet.manager, fleet.member),
        (2, 3),
        "a saved admission proof stays the reported truth"
    );
    assert_eq!(
        advertised_count_query(&mut fleet.manager, fleet.member),
        member_sent.len()
    );
    assert_eq!(
        advertised_prefixes(&mut fleet.manager, fleet.member),
        member_sent
    );
}

/// An RFC 9234 OTC-attributed route is refused at this customer-role group's
/// egress gate, so neither member receives it and statistic 17 must not count
/// it even while the limited member substitutes its admitted projection.
#[test]
fn bmp_stat17_excludes_otc_blocked_routes_for_limited_grouped_member() {
    let mut fleet =
        stat_fleet_with_role(Some(9), None, false, Some(rustbgpd_wire::BgpRole::Customer));
    assert!(fleet.manager.grouped_member_of(fleet.member).is_some());
    let source = Ipv4Addr::new(192, 0, 2, 114);
    let mut otc =
        crate::test_support::make_route(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 4), 32), source);
    crate::attr_set::AttrSet::edit(&mut otc.attributes, |attrs| {
        attrs.push(PathAttribute::OnlyToCustomer(64_512));
    });
    announce(&mut fleet.manager, peer_v4(source), vec![otc]);
    let (member, sibling) = assert_queries_match_wire(&mut fleet, "otc-blocked");
    assert_eq!(sent_families(&member), (3, 3));
    assert_eq!(sent_families(&sibling), (3, 3));
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReceiverMode {
    Grouped,
    Private,
    PerClientBest,
    AddPath,
}

const RECEIVER_MODES: [ReceiverMode; 4] = [
    ReceiverMode::Grouped,
    ReceiverMode::Private,
    ReceiverMode::PerClientBest,
    ReceiverMode::AddPath,
];

impl ReceiverMode {
    fn register(
        self,
        manager: &mut RibManager,
        peer: PeerId,
    ) -> mpsc::Receiver<OutboundRouteUpdate> {
        if self == Self::Private {
            manager.test_force_ungrouped = true;
        }
        register_peer_with_selection(
            manager,
            peer,
            &ipv4_sendable(),
            self == Self::PerClientBest,
            if self == Self::AddPath { 2 } else { 0 },
        )
    }
}

type WireRows = BTreeMap<(Prefix, u32), (PeerId, u32)>;

fn read_wire(rx: &mut mpsc::Receiver<OutboundRouteUpdate>, rows: &mut WireRows) {
    while let Ok(update) = rx.try_recv().map(delivered) {
        for key in update.unicast_withdrawals() {
            assert!(rows.remove(key).is_some(), "withdrew unsent route {key:?}");
        }
        for route in update.announce.iter() {
            rows.insert(
                (route.prefix, route.path_id),
                (route.peer, route.local_pref()),
            );
        }
    }
}

fn settle_limit(manager: &mut RibManager) {
    for _ in 0..64 {
        while manager.drain_outbound_limit_recovery() {}
        if !manager.resync_tick_pending() {
            break;
        }
        manager.resync_dirty_peers_bounded();
    }
}

fn distinct_prefixes(rows: &WireRows) -> BTreeSet<Prefix> {
    rows.keys().map(|(prefix, _)| *prefix).collect()
}

fn route_with_preference(source: Ipv4Addr, n: u8, local_pref: u32) -> Route {
    let Prefix::V4(prefix) = v4(n) else {
        unreachable!("v4 builds an IPv4 prefix");
    };
    make_route_with_lp(prefix, source, local_pref)
}

fn send_route(manager: &mut RibManager, source: Ipv4Addr, n: u8, local_pref: u32) {
    announce(
        manager,
        peer_v4(source),
        vec![route_with_preference(source, n, local_pref)],
    );
}

fn withdraw_prefix(manager: &mut RibManager, source: Ipv4Addr, n: u8) {
    withdraw(manager, peer_v4(source), vec![(v4(n), 0)]);
}

const FIRST_SOURCE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 11);
const SECOND_SOURCE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 12);

fn receiver_manager(
    mode: ReceiverMode,
) -> (RibManager, PeerId, mpsc::Receiver<OutboundRouteUpdate>) {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer = peer_v4(Ipv4Addr::new(10, 113, 0, 1));
    let out = mode.register(&mut manager, peer);
    (manager, peer, out)
}

#[test]
fn a_better_path_replaces_an_admitted_prefix_and_a_worse_path_restores_it() {
    for mode in RECEIVER_MODES {
        let (mut manager, peer, mut out) = receiver_manager(mode);
        install(&mut manager, 1, limit_config(&[(peer, Some(1), None)], &[]));
        let mut rows = WireRows::new();
        send_route(&mut manager, FIRST_SOURCE, 1, 100);
        send_route(&mut manager, FIRST_SOURCE, 2, 100);
        settle_limit(&mut manager);
        read_wire(&mut out, &mut rows);
        assert_eq!(
            distinct_prefixes(&rows),
            BTreeSet::from([v4(1)]),
            "{mode:?}"
        );
        withdraw_prefix(&mut manager, FIRST_SOURCE, 2);
        settle_limit(&mut manager);
        read_wire(&mut out, &mut rows);
        assert_eq!(
            distinct_prefixes(&rows),
            BTreeSet::from([v4(1)]),
            "{mode:?}"
        );
        send_route(&mut manager, FIRST_SOURCE, 2, 100);
        for preference in [200, 50] {
            send_route(&mut manager, SECOND_SOURCE, 1, preference);
            send_route(&mut manager, SECOND_SOURCE, 2, preference);
            settle_limit(&mut manager);
            read_wire(&mut out, &mut rows);
            assert_eq!(
                distinct_prefixes(&rows),
                BTreeSet::from([v4(1)]),
                "{mode:?}"
            );
            assert_eq!(
                rows.len(),
                if mode == ReceiverMode::AddPath { 2 } else { 1 },
                "{mode:?}, preference {preference}"
            );
            if mode != ReceiverMode::AddPath {
                let winner = if preference > 100 {
                    peer_v4(SECOND_SOURCE)
                } else {
                    peer_v4(FIRST_SOURCE)
                };
                assert!(
                    rows.values()
                        .all(|&(source, pref)| source == winner && pref == preference.max(100)),
                    "{mode:?}, preference {preference}: {rows:?}"
                );
            }
            assert_eq!(ipv4_row(&manager, peer).usage, 1, "{mode:?}");
        }
        withdraw_prefix(&mut manager, FIRST_SOURCE, 1);
        settle_limit(&mut manager);
        read_wire(&mut out, &mut rows);
        assert_eq!(
            distinct_prefixes(&rows),
            BTreeSet::from([v4(1)]),
            "{mode:?}"
        );
        withdraw_prefix(&mut manager, SECOND_SOURCE, 1);
        settle_limit(&mut manager);
        read_wire(&mut out, &mut rows);
        assert_eq!(
            distinct_prefixes(&rows),
            BTreeSet::from([v4(2)]),
            "{mode:?}"
        );
        manager.handle_update(RibUpdate::RouteRefreshRequest {
            queued: Arc::new(true.into()),
            peer,
            session_id: 0,
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
        });
        settle_limit(&mut manager);
        read_wire(&mut out, &mut rows);
        assert_eq!(
            distinct_prefixes(&rows),
            BTreeSet::from([v4(2)]),
            "{mode:?}"
        );
        install(&mut manager, 2, limit_config(&[(peer, Some(3), None)], &[]));
        send_route(&mut manager, FIRST_SOURCE, 1, 150);
        send_route(&mut manager, FIRST_SOURCE, 1, 90);
        settle_limit(&mut manager);
        read_wire(&mut out, &mut rows);
        assert_eq!(
            distinct_prefixes(&rows),
            BTreeSet::from([v4(1), v4(2)]),
            "{mode:?}"
        );
        assert_eq!(ipv4_row(&manager, peer).usage, 2, "{mode:?}");
        assert!(
            prepare(&mut manager, 3, limit_config(&[(peer, Some(1), None)], &[]),).is_err(),
            "{mode:?}: lowering below usage must fail"
        );
    }
}

#[test]
fn staged_limit_before_a_late_session_aborts_to_the_full_table() {
    for mode in RECEIVER_MODES {
        let (_tx, rx) = mpsc::channel(1);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        let peer = peer_v4(Ipv4Addr::new(10, 113, 0, 1));
        prepare(&mut manager, 1, limit_config(&[(peer, Some(1), None)], &[]))
            .expect("prepare before the session registers");
        let mut out = mode.register(&mut manager, peer);
        let mut rows = WireRows::new();
        for n in 1..=3 {
            send_route(&mut manager, FIRST_SOURCE, n, 100);
        }
        settle_limit(&mut manager);
        read_wire(&mut out, &mut rows);
        assert_eq!(
            distinct_prefixes(&rows),
            BTreeSet::from([v4(1), v4(2), v4(3)]),
            "{mode:?}"
        );
        assert_eq!(ipv4_row(&manager, peer).limit, None, "{mode:?}");
        stage(&mut manager, 1).expect("the prepared limit stages on the late session");
        assert_eq!(ipv4_row(&manager, peer).limit, Some(1), "{mode:?}");
        send_route(&mut manager, FIRST_SOURCE, 4, 100);
        settle_limit(&mut manager);
        read_wire(&mut out, &mut rows);
        assert_eq!(
            distinct_prefixes(&rows),
            BTreeSet::from([v4(1), v4(2), v4(3)]),
            "{mode:?}"
        );
        assert_eq!(ipv4_row(&manager, peer).usage, 3, "{mode:?}");
        apply(&mut manager, 1, false).expect("the staged limit aborts");
        settle_limit(&mut manager);
        read_wire(&mut out, &mut rows);
        assert_eq!(
            distinct_prefixes(&rows),
            BTreeSet::from([v4(1), v4(2), v4(3), v4(4)]),
            "{mode:?}"
        );
        assert_eq!(ipv4_row(&manager, peer).limit, None, "{mode:?}");
        assert_eq!(ipv4_row(&manager, peer).usage, 4, "{mode:?}");
    }
}

/// The outbound limit is reported on `prefix_admission` whichever route is
/// the best path. With ranking off the policy-denied Invalid path is best;
/// with ranking on the Valid path is best and the limit is the only stop.
#[test]
fn export_explain_prefix_admission_follows_validation_ranking() {
    use crate::update::{ExplainDecision, OUTBOUND_PREFIX_LIMIT_REACHED};
    use rustbgpd_rpki::{VrpEntry, VrpTable};

    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 1), 32);
    let denied = Ipv4Addr::new(192, 0, 2, 114);
    let permitted = Ipv4Addr::new(192, 0, 2, 115);
    let peer = peer_v4(Ipv4Addr::new(10, 113, 0, 1));
    for (ranking, winner) in [
        (crate::ValidationRanking::Off, denied),
        (crate::ValidationRanking::On, permitted),
    ] {
        let (_tx, rx) = mpsc::channel(1);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
            .with_validation_ranking(ranking);
        let mut policy = deny_default_prefix_chain();
        let entry = &mut policy.policies[0].policy.entries[0];
        entry.prefix = None;
        entry.match_rpki_validation = Some(RpkiValidation::Invalid);
        let (outbound_tx, mut outbound_rx) = mpsc::channel(64);
        manager.handle_update(RibUpdate::PeerUp {
            supersedes: None,
            peer,
            session_id: 0,
            peer_asn: 65_000,
            peer_router_id: Ipv4Addr::UNSPECIFIED,
            outbound_tx,
            export_policy: Some(policy),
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
        let eor = outbound_rx
            .try_recv()
            .map(delivered)
            .expect("registration end-of-rib");
        assert_eq!(eor.end_of_rib, ipv4_sendable());
        set_ipv4_limit(&mut manager, peer, 1);
        manager.handle_rpki_cache_update(
            Arc::new(VrpTable::new(vec![VrpEntry {
                prefix: prefix.addr.into(),
                prefix_len: prefix.len,
                max_len: prefix.len,
                origin_asn: 65005,
            }])),
            None,
        );
        announce(
            &mut manager,
            peer_v4(Ipv4Addr::new(192, 0, 2, 113)),
            source_routes(Ipv4Addr::new(192, 0, 2, 113), &[9]),
        );
        let denied_route = make_multipath_route(prefix, denied, vec![65001, 65003], 200);
        let permitted_route = make_multipath_route(prefix, permitted, vec![65001, 65005], 100);
        announce(&mut manager, peer_v4(denied), vec![denied_route]);
        announce(&mut manager, peer_v4(permitted), vec![permitted_route]);
        let explanation = explain_export(&mut manager, peer, Prefix::V4(prefix));
        assert_eq!(explanation.route_peer, Some(peer_v4(winner)), "{ranking:?}");
        assert_eq!(explanation.decision, ExplainDecision::Deny, "{ranking:?}");
        let admission = explanation
            .prefix_admission
            .as_ref()
            .expect("the full limit is reported separately");
        assert_eq!(admission.code, OUTBOUND_PREFIX_LIMIT_REACHED, "{ranking:?}");
        if ranking == crate::ValidationRanking::Off {
            assert_eq!(explanation.reasons[0].code, "policy_denied", "{ranking:?}");
            assert_eq!(explanation.deny_validation, ["rpki_invalid"], "{ranking:?}");
        } else {
            assert_eq!(
                explanation.reasons[0].code, OUTBOUND_PREFIX_LIMIT_REACHED,
                "{ranking:?}"
            );
            assert_eq!(
                explanation.gates.last().unwrap().gate,
                "outbound_prefix_limit",
                "{ranking:?}"
            );
            assert_eq!(
                explanation.deny_validation,
                Vec::<String>::new(),
                "{ranking:?}"
            );
        }
    }
}
