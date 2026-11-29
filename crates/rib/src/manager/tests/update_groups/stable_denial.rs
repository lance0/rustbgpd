//! The clean policy transition preserves stable single-best export denials.
use super::commit_source_retirement::{RS_ASN, one_prefix_chain};
use super::*;

fn policy(tag: u32, denied: u8, name: &str) -> PolicyChain {
    let mut terms = one_prefix_chain(tag).policies;
    terms[0].name = Some(name.to_owned());
    terms[0]
        .policy
        .entries
        .insert(0, deny_statement(fixture_prefix(denied)));
    PolicyChain::from_named(terms)
}

fn prepare(manager: &mut RibManager, peer: PeerId, next: &PolicyChain) -> (usize, usize) {
    let source = manager.grouped_member_of(peer).unwrap();
    let (reply, mut result) = oneshot::channel();
    manager.begin_destination_prestage(peer, Some(next), reply);
    let destination = manager
        .pending_destination_prestage
        .as_ref()
        .unwrap()
        .destination;
    while manager.pending_destination_prestage.is_some() {
        manager.advance_destination_prestage();
    }
    result.try_recv().unwrap().unwrap();
    (source, destination)
}

fn transition(manager: &mut RibManager, peers: &[PeerId], policy: &PolicyChain) -> bool {
    let _reply = start_clean_transition(manager, peers, policy);
    loop {
        match step_parked_transition(manager).1 {
            "committed" => return true,
            "fallback" => return false,
            "continue" => {}
            result => panic!("unexpected transition result {result}"),
        }
    }
}

fn changed_source(manager: &mut RibManager, peer: PeerId, prefix: u8) {
    let IpAddr::V4(addr) = peer.addr() else {
        unreachable!()
    };
    let route = crate::test_support::make_route_with_lp(fixture_prefix(prefix), addr, 900);
    manager.handle_update(RibUpdate::RoutesReceived {
        session_id: 0,
        peer,
        announced: vec![route],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    while manager.process_next_route_chunk() {}
}

fn withdraw_source(manager: &mut RibManager, peer: PeerId, prefix: u8) {
    manager.handle_update(RibUpdate::RoutesReceived {
        session_id: 0,
        peer,
        announced: vec![],
        withdrawn: vec![(Prefix::V4(fixture_prefix(prefix)), 0)],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    while manager.process_next_route_chunk() {}
}

fn rejected_identities(
    manager: &RibManager,
    peer: PeerId,
) -> HashSet<crate::manager::PolicyFilteredRouteKey> {
    manager
        .policy_filtered_routes
        .get(&peer)
        .into_iter()
        .flat_map(|history| history.values())
        .flat_map(crate::manager::PolicyFilteredBucket::iter)
        .copied()
        .collect()
}

fn degraded_count(manager: &RibManager) -> f64 {
    counter_metric_value(
        &manager.metrics,
        "bgp_rib_policy_transition_inventory_rejections_total",
        &[],
    )
}

fn one_turn_fallbacks(manager: &RibManager) -> f64 {
    manager
        .metrics
        .registry()
        .gather()
        .iter()
        .find(|family| family.name() == "bgp_rib_paced_fallback_total")
        .unwrap()
        .get_metric()
        .iter()
        .map(|row| row.get_counter().get_value())
        .sum()
}

/// Count the production authoritative denial scope on both fleet sizes. The
/// parent falls back, so send the actual authoritative replacement after its
/// refusal; otherwise a withheld reply could masquerade as zero work.
#[test]
fn stable_denial_scope_work_is_flat_for_eight_and_thirty_two_members() {
    let old = policy(0xFDE8_2101, 3, "export");
    let new = policy(0xFDE8_2102, 3, "export");
    let mut work = Vec::new();
    let probes = |stage| {
        crate::manager::slice_timing::group_work()
            .get(stage)
            .copied()
            .unwrap_or(0)
    };
    let mut compared = Vec::new();
    for members in [8, 32] {
        let (mut manager, peers, _writers) =
            direct_clean_transition_fixture(&old, members, 32, None, Some(RS_ASN));
        let shared = probes("clean_denial_identity_probes");
        let targets = probes("clean_target_denial_probes");
        let (source, _) = prepare(&mut manager, peers[0], &new);
        crate::manager::reset_distinct_reload_visits();
        let clean = transition(&mut manager, &peers, &new);
        if !clean {
            let (reply, mut result) = oneshot::channel();
            manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                replacements: batch_replacements(&peers, &new),
                reply,
            });
            assert_eq!(result.try_recv().unwrap(), Ok(vec![]));
        }
        compared.push((
            probes("clean_denial_identity_probes") - shared,
            probes("clean_target_denial_probes") - targets,
        ));
        let (loc, destination, _) = crate::manager::distinct_reload_visits();
        work.push((
            members,
            clean,
            loc,
            destination,
            manager.transition_source_retiring() == Some(source),
        ));
    }
    eprintln!(
        "(members, clean commit, denial-scope Loc-RIB reads, destination reads, paged old table) {work:?}"
    );
    assert_eq!(work, [(8, true, 0, 0, true), (32, true, 0, 0, true)]);
    assert_eq!(
        compared,
        [(2, 8), (2, 32)],
        "two shared comparisons per cohort and one target-specific history lookup per member"
    );
}

#[test]
fn stable_denial_keeps_target_history_and_replays_named_counters_after_source_churn() {
    let old = policy(0xFDE8_2101, 3, "export");
    let new = policy(0xFDE8_2102, 3, "export");
    let (mut manager, peers, _writers) =
        direct_clean_transition_fixture(&old, 4, 12, None, Some(RS_ASN));
    prepare(&mut manager, peers[0], &new);
    changed_source(&mut manager, peers[0], 3);
    changed_source(&mut manager, peers[1], 4);
    let event = manager.next_route_event_id;
    let counter = |manager: &RibManager, peer: PeerId, action: &str, label: &str| {
        counter_metric_value(
            &manager.metrics,
            "bgp_policy_routes_total",
            &[
                ("action", action),
                ("direction", "export"),
                ("peer", &peer.addr().to_string()),
                ("policy", label),
            ],
        )
    };
    let counts = |manager: &RibManager, peer| {
        (
            counter(manager, peer, "deny", "export"),
            counter(manager, peer, "permit", "chain_default_permit"),
        )
    };
    let before: Vec<_> = peers.iter().map(|&p| counts(&manager, p)).collect();
    assert!(transition(&mut manager, &peers, &new));
    for (i, &peer) in peers.iter().enumerate() {
        let expected = if i == 0 {
            HashSet::new()
        } else {
            HashSet::from([crate::manager::PolicyFilteredRouteKey {
                prefix: Prefix::V4(fixture_prefix(3)),
                path_id: 0,
                source_peer: peers[0],
                target_peer: peer,
            }])
        };
        assert_eq!(rejected_identities(&manager, peer), expected);
        let (reply, mut result) = oneshot::channel();
        manager.handle_update(RibUpdate::ExplainAdvertisedRoute {
            peer,
            prefix: Prefix::V4(fixture_prefix(3)),
            rd: None,
            labeled: false,
            source: None,
            reply,
        });
        let explain = result.try_recv().unwrap().unwrap();
        assert_eq!(explain.peer, peer);
        assert_eq!(
            (explain.route_peer, explain.route_path_id),
            (Some(peers[0]), Some(0))
        );
        assert_eq!(explain.decision, crate::update::ExplainDecision::Deny);
        let gate = if i == 0 {
            "ibgp_split_horizon"
        } else {
            "policy_denied"
        };
        assert!(explain.reasons.iter().any(|reason| reason.code == gate));
        let (denials, permits) = counts(&manager, peer);
        assert_eq!(denials - before[i].0, if i == 0 { 0.0 } else { 1.0 });
        assert_eq!(permits - before[i].1, if i == 1 { 10.0 } else { 11.0 });
    }
    assert_eq!(
        manager.next_route_event_id, event,
        "a stable denial must not repeat its event"
    );
    assert_eq!(degraded_count(&manager), 0.0);
}

/// The clean commit and authoritative batch must leave identical per-member
/// denial identities, policy counters and route-event counts.
#[test]
fn stable_denial_history_counters_and_events_match_authoritative_apply() {
    #[derive(Clone, Copy, Debug)]
    enum Change {
        Stable,
        SourceChanged,
        SourceWithdrawn,
    }

    let old = policy(0xFDE8_2101, 3, "export");
    let new = policy(0xFDE8_2102, 3, "export");
    for scenario in [
        Change::Stable,
        Change::SourceChanged,
        Change::SourceWithdrawn,
    ] {
        let mut results = Vec::new();
        for clean in [true, false] {
            let (mut manager, peers, _writers) =
                direct_clean_transition_fixture(&old, 4, 12, None, Some(RS_ASN));
            if clean {
                prepare(&mut manager, peers[0], &new);
            }
            match scenario {
                Change::SourceChanged => {
                    changed_source(&mut manager, peers[0], 3);
                    changed_source(&mut manager, peers[1], 4);
                }
                Change::SourceWithdrawn => {
                    changed_source(&mut manager, peers[0], 3);
                    withdraw_source(&mut manager, peers[0], 3);
                }
                Change::Stable => {}
            }
            let event_before = manager.next_route_event_id;
            if clean {
                assert!(
                    transition(&mut manager, &peers, &new),
                    "scenario {scenario:?}"
                );
            } else {
                let (reply, mut result) = oneshot::channel();
                manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                    replacements: batch_replacements(&peers, &new),
                    reply,
                });
                assert_eq!(result.try_recv().unwrap(), Ok(vec![]));
            }
            let state = peers
                .iter()
                .map(|&p| {
                    (
                        rejected_identities(&manager, p),
                        manager.export_policy_counters[&p].snapshot(),
                    )
                })
                .collect::<Vec<_>>();
            results.push((state, manager.next_route_event_id - event_before));
        }
        assert_eq!(results[0], results[1], "scenario {scenario:?}");
    }
}

#[test]
fn stable_denial_falls_back_before_emission_for_a_different_key_label_or_target_history() {
    let old = policy(0xFDE8_2101, 3, "old");
    for (key, label, corrupt_history) in [(4, "old", false), (3, "new", false), (3, "old", true)] {
        let new = policy(0xFDE8_2102, key, label);
        let (mut manager, peers, mut writers) =
            direct_clean_transition_fixture(&old, 4, 12, None, Some(RS_ASN));
        let (source, _) = prepare(&mut manager, peers[0], &new);
        let one_turn_before = one_turn_fallbacks(&manager);
        if corrupt_history {
            manager.policy_filtered_routes.remove(&peers[2]);
        }
        assert!(!transition(&mut manager, &peers, &new));
        assert!(
            peers
                .iter()
                .all(|&peer| manager.grouped_member_of(peer) == Some(source))
        );
        assert!(writers.iter_mut().all(|writer| writer.try_recv().is_err()));
        assert_eq!(degraded_count(&manager), 1.0);
        assert_eq!(
            one_turn_fallbacks(&manager),
            one_turn_before,
            "a clean refusal does not select the caller’s authoritative execution path"
        );
    }
}

/// After inventory refusal, the authoritative owner can still stage the new
/// table in pages. Closing a writer in between selects its synchronous path.
#[tokio::test]
async fn stable_denial_refusal_counts_one_turn_only_when_authoritative_apply_selects_it() {
    use crate::manager::first_group_build::authoritative_reload_build_pages;

    let old = deny_chain(fixture_prefix(3));
    let new = deny_chain(fixture_prefix(4));
    for close_writer in [false, true] {
        let (mut manager, peers, mut writers) =
            direct_clean_transition_fixture(&old, 4, 12, None, Some(RS_ASN));
        prepare(&mut manager, peers[0], &new);
        manager.first_group_build_min_routes = 1;
        let metrics = manager.metrics.clone();
        let (tx, rx) = mpsc::channel(4);
        manager.rx = rx;
        let actor = tokio::spawn(manager.run());

        let (reply, result) = oneshot::channel();
        tx.send(RibUpdate::ReplacePeerExportPolicies {
            replacements: batch_replacements(&peers, &new),
            reply,
        })
        .await
        .unwrap();
        assert_eq!(
            result.await.unwrap().unwrap(),
            crate::update::ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply
        );
        let rejected = || {
            counter_metric_value(
                &metrics,
                "bgp_rib_policy_transition_inventory_rejections_total",
                &[],
            )
        };
        assert_metric(rejected(), 1.0, "one refused inventory");
        assert_metric(
            policy_transition_outcome_total(&metrics, "fallback_handoff"),
            1.0,
            "clean terminal handoff",
        );
        assert_paced_fallbacks(&metrics, &[]);

        // Match PeerManager's discard then authoritative apply sequence. A
        // writer can close after the clean reply and before the next admission.
        tx.send(RibUpdate::DiscardPreparedExportPolicyDestination {
            peer: peers[0],
            export_policy: Some(new.clone()),
        })
        .await
        .unwrap();
        if close_writer {
            writers[0].close();
        }
        let before = authoritative_reload_build_pages();
        let (reply, result) = oneshot::channel();
        tx.send(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements: batch_replacements(&peers, &new),
            reply,
        })
        .await
        .unwrap();
        let failed_peers = result.await.unwrap().unwrap();
        let pages = authoritative_reload_build_pages() - before;
        if close_writer {
            assert_eq!(pages, 0);
            assert_paced_fallbacks(&metrics, &[("reload_build", "source_changed", 1.0)]);
        } else {
            assert_eq!(failed_peers, Vec::<PeerId>::new());
            assert!(
                pages > 0,
                "the authoritative destination used a paged build"
            );
            assert_paced_fallbacks(&metrics, &[]);
        }
        assert_metric(
            rejected(),
            1.0,
            "authoritative work must not repeat the clean rejection",
        );
        drop(tx);
        actor.await.unwrap();
    }
}

#[test]
fn stable_denial_full_writer_keeps_every_members_policy_history_and_counters() {
    let old = policy(0xFDE8_2101, 3, "export");
    let new = policy(0xFDE8_2102, 3, "export");
    let (mut manager, peers, mut writers) =
        direct_clean_transition_fixture(&old, 4, 12, None, Some(RS_ASN));
    let (source, _) = prepare(&mut manager, peers[0], &new);
    let full = &manager.outbound_peers[peers.last().unwrap()];
    let held = (0..full.capacity())
        .map(|_| full.clone().try_reserve_owned().unwrap())
        .collect::<Vec<_>>();
    let records = |m: &RibManager| {
        peers
            .iter()
            .map(|&p| {
                (
                    rejected_identities(m, p),
                    m.export_policy_counters[&p].snapshot(),
                )
            })
            .collect::<Vec<_>>()
    };
    let before = records(&manager);
    let event = manager.next_route_event_id;
    assert!(!transition(&mut manager, &peers, &new));
    assert!(
        peers
            .iter()
            .all(|&peer| manager.grouped_member_of(peer) == Some(source))
    );
    assert!(writers.iter_mut().all(|writer| writer.try_recv().is_err()));
    assert_eq!(before, records(&manager));
    assert_eq!(event, manager.next_route_event_id);
    assert_eq!(
        degraded_count(&manager),
        0.0,
        "writer refusal has a distinct cause"
    );
    drop(held);
}
