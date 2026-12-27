use super::*;
use crate::manager::tests::cursor_presize::{prefix_dataset, rpol_chain};
use crate::manager::tests::local_route_export::allowed_dataset_chain;
use rustbgpd_policy::PolicyChain;

fn start_policy(
    manager: &mut RibManager,
    policy: PolicyChain,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let (tx, rx) = mpsc::channel(64);
    let mut up = test_peer_up(receiver(1), 1, tx);
    let RibUpdate::PeerUp {
        export_policy,
        is_ebgp,
        route_reflector_client,
        sendable_families,
        ..
    } = &mut up
    else {
        unreachable!()
    };
    *export_policy = Some(policy);
    *is_ebgp = false;
    *route_reflector_client = true;
    *sendable_families = DUAL.to_vec();
    manager.handle_update(up);
    rx
}

fn reach_fallback(manager: &mut RibManager) {
    for _ in 0..64 {
        if manager.live_sessions[&receiver(1)]
            .last()
            .unwrap()
            .registration_policy_fallback
        {
            assert!(!manager.outbound_peers.contains_key(&receiver(1)));
            return;
        }
        assert!(
            manager.first_group_build.is_some(),
            "the current founder must take the authoritative path"
        );
        manager.advance_pending_initial_registration();
    }
    panic!("private policy build did not relinquish the slot");
}

#[test]
fn policy_founder_rechecks_a_dataset_changed_after_a_page() {
    let (mut manager, _tx, inventory) = fixture(1200);
    let (chain, handle) = allowed_dataset_chain(
        "policy p { term t { if route.prefix in allowed { reject } accept } }",
        false,
    );
    let mut rx = start_policy(&mut manager, chain);
    let rejected = staged_keys(&mut manager, &inventory)[0][0];
    assert_eq!(handle.refresh(prefix_dataset([rejected])), Some(2));
    reach_fallback(&mut manager);
    assert!(rx.is_empty());
    finish(&mut manager);
    let group = &manager.group_ribs[&manager.grouped_member_of(receiver(1)).unwrap()];
    assert!(group.table.get(&rejected, 0).is_none());
    assert_eq!(group.table.len(), inventory.len() - 1);
    assert_eq!(
        retained_policy_rejection_keys(&manager, receiver(1))
            .iter()
            .map(|key| key.prefix)
            .collect::<Vec<_>>(),
        [rejected]
    );
    assert_eq!(
        manager
            .export_policy_for(receiver(1))
            .unwrap()
            .hit_counters()
            .evals(),
        inventory.len() as u64
    );
    assert!(
        std::iter::from_fn(|| rx.try_recv().ok())
            .all(|update| update.announce.iter().all(|row| row.prefix != rejected))
    );
}

/// An export-policy command that names the founder of a running build changes
/// the policy the build evaluates, as the session's own report does: the build
/// retires under one `group_changed` cause and the founder installs the new
/// policy.
#[test]
fn policy_founder_rebuilds_for_a_commanded_policy() {
    let (mut manager, _tx, inventory) = fixture(1200);
    let bindings = rustbgpd_policy::datasets::DatasetBindings::new();
    let mut rx = start_policy(
        &mut manager,
        rpol_chain("policy p { term t { accept } }", &bindings),
    );
    staged_keys(&mut manager, &inventory);
    let commanded = rpol_chain("policy p { term t { reject } }", &bindings);
    for _ in 0..2 {
        let (reply, _response) = tokio::sync::oneshot::channel();
        manager.handle_update(RibUpdate::RestorePeerExportPoliciesAuthoritatively {
            replacements: vec![crate::update::PeerExportPolicyReplacement {
                original_registration: None,
                peer: receiver(1),
                export_policy: Some(commanded.clone()),
            }],
            reply,
        });
    }
    assert_paced_fallbacks(
        &manager.metrics,
        &[("first_group_build", "group_changed", 1.0)],
    );
    reach_fallback(&mut manager);
    finish(&mut manager);
    assert_eq!(manager.export_chains[&receiver(1)], Some(commanded));
    assert!(std::iter::from_fn(|| rx.try_recv().ok()).all(|update| update.announce.is_empty()));
}

pub(super) fn route_without_origin_as(prefix: Prefix, local_pref: u32) -> Route {
    let mut no_origin_as = route(prefix, OTHER, local_pref);
    AttrSet::edit(&mut no_origin_as.attributes, |attrs| {
        let path = attrs
            .iter_mut()
            .find_map(|attr| match attr {
                PathAttribute::AsPath(path) => Some(path),
                _ => None,
            })
            .unwrap();
        path.segments = vec![AsPathSegment::AsSet(vec![65001])];
    });
    no_origin_as
}

fn export_errors(manager: &RibManager) -> f64 {
    counter_metric_value(
        &manager.metrics,
        "bgp_policy_eval_errors_total",
        &[("direction", "export"), ("kind", "absent-operand")],
    )
}

fn shared_export_failure(per_client: bool) {
    let (mut manager, _tx, _) = fixture(0);
    let chain = rpol_chain(
        "policy p { term t { set med route.origin-as; accept } }",
        &rustbgpd_policy::datasets::DatasetBindings::new(),
    );
    let mut clients = [1, 2].map(|n| {
        let (tx, rx) = mpsc::channel(8);
        let mut up = test_peer_up(receiver(n), 1, tx);
        let RibUpdate::PeerUp {
            export_policy,
            per_client_best,
            ..
        } = &mut up
        else {
            unreachable!()
        };
        *export_policy = Some(chain.clone());
        *per_client_best = per_client;
        manager.handle_update(up);
        rx
    });
    finish(&mut manager);
    let gid = manager.grouped_member_of(receiver(1)).unwrap();
    assert_eq!(manager.grouped_member_of(receiver(2)), Some(gid));
    let prefix = prefixes(1)[0];
    let mut input = route(prefix, SOURCE, 100);
    input.origin_type = crate::route::RouteOrigin::Ibgp;
    input.attributes = AttrSet::new(vec![PathAttribute::AsPath(AsPath { segments: vec![] })]);
    manager.handle_update(test_routes_received(peer_v4(SOURCE), vec![input]));
    drain_route_chunks(&mut manager);
    for rx in &mut clients {
        assert!(std::iter::from_fn(|| rx.try_recv().ok()).all(|u| u.announce.is_empty()));
    }
    let hits = manager
        .export_policy_for(receiver(1))
        .unwrap()
        .hit_counters()
        .clone();
    assert_eq!(hits.eval_errors(), 1);
    assert_eq!(export_errors(&manager), 1.0);
    let (reply, mut response) = oneshot::channel();
    manager.handle_explain_advertised_route(receiver(2), prefix, None, false, None, reply);
    assert_eq!(
        response.try_recv().unwrap().unwrap().decision,
        crate::update::ExplainDecision::Deny
    );
    assert_eq!(hits.eval_errors(), 1);
    assert_eq!(export_errors(&manager), 1.0);
}

#[test]
fn grouped_export_failure_counts_once() {
    shared_export_failure(false);
}

#[test]
fn grouped_per_client_export_failure_counts_once() {
    shared_export_failure(true);
}

#[test]
fn policy_founder_discards_superseded_evaluation_error() {
    let (mut manager, _tx, inventory) = fixture(1200);
    // An AS_SET-only route cannot supply the origin ASN to this action.
    let chain = rpol_chain(
        "policy p { term t { set med route.origin-as; accept } }",
        &rustbgpd_policy::datasets::DatasetBindings::new(),
    );
    let _rx = start_policy(&mut manager, chain);
    let changed = staged_keys(&mut manager, &inventory)[0][0];
    manager.handle_update(test_routes_received(
        peer_v4(OTHER),
        vec![route_without_origin_as(changed, 160)],
    ));
    drain_route_chunks(&mut manager);
    manager.advance_first_group_build();
    assert!(!manager.first_group_contains(changed));
    manager.handle_update(test_routes_received(
        peer_v4(OTHER),
        vec![route(changed, OTHER, 125)],
    ));
    drain_route_chunks(&mut manager);
    reach_fallback(&mut manager);
    finish(&mut manager);
    let group = &manager.group_ribs[&manager.grouped_member_of(receiver(1)).unwrap()];
    assert_eq!(group.table.get(&changed, 0).unwrap().local_pref(), 125);
    let hits = manager
        .export_policy_for(receiver(1))
        .unwrap()
        .hit_counters();
    assert_eq!(hits.evals(), inventory.len() as u64);
    assert_eq!(hits.eval_errors(), 0);
    assert!(hits.last_error().is_none());
    assert_eq!(export_errors(&manager), 0.0);
}

#[test]
fn policy_founder_replays_latest_router_id_after_wire_equal_repair() {
    let (mut manager, _tx, inventory) = fixture(1200);
    let chain = rpol_chain(
        "policy p { term t { accept } }",
        &rustbgpd_policy::datasets::DatasetBindings::new(),
    );
    let mut rx = start_policy(&mut manager, chain);
    let changed = staged_keys(&mut manager, &inventory)[0][0];
    let router_id = Ipv4Addr::new(203, 0, 113, 91);
    // The first update queues repair. Before its turn the source restores
    // its wire attributes, with different metadata from the staged winner.
    for pref in [150, 100] {
        let mut next = route(changed, SOURCE, pref);
        next.peer_router_id = router_id;
        manager.handle_update(test_routes_received(peer_v4(SOURCE), vec![next]));
        drain_route_chunks(&mut manager);
    }
    assert_eq!(
        manager.loc_rib.get(&changed).unwrap().peer_router_id,
        router_id
    );
    for _ in 0..64 {
        manager.advance_pending_initial_registration();
        assert!(
            !manager.live_sessions[&receiver(1)]
                .last()
                .unwrap()
                .registration_policy_fallback
        );
        if manager.grouped_member_of(receiver(1)).is_some() {
            break;
        }
    }
    let group = &manager.group_ribs[&manager.grouped_member_of(receiver(1)).unwrap()];
    assert_eq!(
        group.table.get(&changed, 0).unwrap().peer_router_id,
        router_id
    );
    let mut replayed = Vec::new();
    while let Ok(update) = rx.try_recv() {
        replayed.extend(
            update
                .announce
                .iter()
                .filter(|route| route.prefix == changed)
                .map(|route| route.peer_router_id),
        );
    }
    assert_eq!(replayed, [router_id]);
    assert_eq!(
        manager
            .export_policy_for(receiver(1))
            .unwrap()
            .hit_counters()
            .evals(),
        inventory.len() as u64
    );
}

#[test]
fn policy_founder_reconnect_gets_a_fresh_scan_while_fallback_retires() {
    let (mut manager, _tx, inventory) = fixture(1200);
    let (chain, handle) = allowed_dataset_chain(
        "policy p { term t { if route.prefix in allowed { reject } accept } }",
        false,
    );
    let old = start_policy(&mut manager, chain.clone());
    let rejected = staged_keys(&mut manager, &inventory)[0][0];
    assert_eq!(handle.refresh(prefix_dataset([rejected])), Some(2));
    reach_fallback(&mut manager);
    assert!(manager.first_group_retiring_slots().is_some());
    // Same numeric session ID, distinct sender. The old fallback decision
    // cannot bypass pacing for this replacement session.
    let current = start_policy(&mut manager, chain);
    staged_keys(&mut manager, &inventory);
    assert!(old.is_empty() && current.is_empty());
    finish(&mut manager);
    assert!(old.is_empty() && !current.is_empty());
    let group = &manager.group_ribs[&manager.grouped_member_of(receiver(1)).unwrap()];
    assert!(group.table.get(&rejected, 0).is_none());
    assert_eq!(group.table.len(), inventory.len() - 1);
}

#[test]
fn policy_founder_uses_authoritative_order_for_multiple_errors() {
    let (mut manager, _tx, inventory) = fixture(1200);
    let chain = rpol_chain(
        "policy p { term first { if route.local-pref == 160 { set med route.origin-as; accept } } term second { set med route.origin-as; accept } }",
        &rustbgpd_policy::datasets::DatasetBindings::new(),
    );
    let [a, b] = prefixes(42);
    manager.handle_update(test_routes_received(
        peer_v4(OTHER),
        vec![
            route_without_origin_as(a, 160),
            route_without_origin_as(b, 170),
        ],
    ));
    drain_route_chunks(&mut manager);
    let _rx = start_policy(&mut manager, chain);
    assert!(manager.first_group_build.is_some());
    reach_fallback(&mut manager);
    finish(&mut manager);
    let hits = manager
        .export_policy_for(receiver(1))
        .unwrap()
        .hit_counters();
    assert_eq!(hits.evals(), inventory.len() as u64);
    assert_eq!(hits.eval_errors(), 2);
    assert!(hits.last_error().is_some());
    assert_eq!(export_errors(&manager), 2.0);
    assert_eq!(
        retained_policy_rejection_keys(&manager, receiver(1)).len(),
        2
    );
}

#[test]
fn peer_context_policy_founder_never_starts_a_paced_build() {
    let (mut manager, _tx, inventory) = fixture(1200);
    // receiver(1) is 198.51.100.1. A group evaluation has no peer address, so
    // sharing a staged table would permit what this session's chain rejects.
    let chain = rpol_chain(
        "policy p { term t { if peer.address == 198.51.100.1 { reject } } term r { accept } }",
        &rustbgpd_policy::datasets::DatasetBindings::new(),
    );
    assert!(chain.requires_peer_context());
    let mut rx = start_policy(&mut manager, chain);
    assert!(
        manager.first_group_build.is_none(),
        "a peer-context chain must not start a paced group build"
    );
    finish(&mut manager);
    assert!(manager.first_group_build.is_none());
    assert!(manager.grouped_member_of(receiver(1)).is_none());
    let announced = std::iter::from_fn(|| rx.try_recv().ok())
        .map(|update| update.announce.len())
        .sum::<usize>();
    assert_eq!(announced, 0, "every route is rejected for this peer");
    assert_eq!(
        retained_policy_rejection_keys(&manager, receiver(1)).len(),
        inventory.len()
    );
}

#[test]
fn policy_founder_with_two_errors_falls_back_after_its_first_page() {
    use crate::loc_rib::REGISTRATION_PAGE_SIZE;
    use crate::manager::slice_timing::group_work;

    let (mut manager, _tx, inventory) = fixture(4096);
    let chain = rpol_chain(
        "policy p { term t { set med route.origin-as; accept } }",
        &rustbgpd_policy::datasets::DatasetBindings::new(),
    );
    // Every fourth winner has no origin AS, so any page evaluates several errors.
    let broken: Vec<_> = inventory
        .keys()
        .step_by(4)
        .map(|&prefix| route_without_origin_as(prefix, 160))
        .collect();
    let errors = broken.len() as u64;
    manager.handle_update(test_routes_received(peer_v4(OTHER), broken));
    drain_route_chunks(&mut manager);
    let before = group_work();
    let _rx = start_policy(&mut manager, chain);
    assert!(manager.first_group_build.is_some());
    reach_fallback(&mut manager);
    let discovered = group_work()
        .get("first_group_discovery")
        .copied()
        .unwrap_or(0)
        - before.get("first_group_discovery").copied().unwrap_or(0);
    assert!(
        discovered <= REGISTRATION_PAGE_SIZE,
        "fell back after {discovered} bucket visits of {} routes",
        inventory.len()
    );
    finish(&mut manager);
    let hits = manager
        .export_policy_for(receiver(1))
        .unwrap()
        .hit_counters();
    assert_eq!(hits.evals(), inventory.len() as u64);
    assert_eq!(hits.eval_errors(), errors);
}
