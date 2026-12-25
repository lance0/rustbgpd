//! The clean policy transition preserves stable single-best export denials.
mod new_denials;
mod new_permits;

use super::commit_source_retirement::{RS_ASN, drain_retirement, one_prefix_chain};
use super::*;
use crate::manager::PolicyFilteredBucket::{Many, One};
use crate::manager::PolicyFilteredRouteKey;
use crate::manager::initial_member_replay::PacedFallbackCause;
use crate::manager::slice_timing::group_work;
use rustbgpd_policy::CommunityMatch;

/// Each policy in this module denies a route carrying this community.
const DENY: u32 = 0xFDE8_0666;
/// Ordinary communities. A value below 65,536 would be a route-server control.
const TAGS: [u32; 3] = [0xFDE8_0007, 0xFDE8_0008, 0xFDE8_0009];
const OLD: u32 = 0xFDE8_2101;
const NEW: u32 = 0xFDE8_2102;

/// `fixture_prefix` for tables of more than 256 rows.
fn row(index: u32) -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::from(0xC633_0000 + (index << 8)), 24)
}

fn deny_tagged(community: u32) -> PolicyStatement {
    let mut deny = deny_statement(fixture_prefix(0));
    deny.prefix = None;
    deny.match_community = vec![CommunityMatch::Standard { value: community }];
    deny
}

/// Tags only row 0. Denies `denied` and every `DENY` row under one name.
fn policy(tag: u32, denied: u8, name: &str) -> PolicyChain {
    let mut terms = one_prefix_chain(tag).policies;
    terms[0].name = Some(name.to_owned());
    let denials = [deny_statement(fixture_prefix(denied)), deny_tagged(DENY)];
    terms[0].policy.entries.splice(0..0, denials);
    PolicyChain::from_named(terms)
}

/// Run the parked transition. A handoff returns the cause its owner counts.
fn transition(
    manager: &mut RibManager,
    peers: &[PeerId],
    policy: &PolicyChain,
) -> Result<(), PacedFallbackCause> {
    use crate::manager::distribution::CleanPolicyTransitionAdvance as Advance;

    let _reply = start_clean_transition(manager, peers, policy);
    let mut pending = manager.pending_clean_policy_transition.take().unwrap();
    loop {
        match manager.advance_clean_policy_transition(pending) {
            Advance::Continue(next) => pending = next,
            Advance::Committed(mut done) => {
                manager.with_replacement_readiness_age(done.elapsed(), |manager| {
                    done.retire_inputs(manager);
                });
                return Ok(());
            }
            Advance::Fallback(mut failed, cause) => {
                failed.discard_uncommitted_transition(manager).unwrap();
                return Err(cause);
            }
        }
    }
}

/// Prepare the destination. A refused pair starts no inventory, so unlike
/// `complete_prestage` this does not require one.
fn prepare_table(manager: &mut RibManager, peer: PeerId, policy: &PolicyChain) {
    let (reply, mut result) = oneshot::channel();
    manager.begin_destination_prestage(peer, Some(policy), reply);
    while manager.pending_destination_prestage.is_some() {
        manager.advance_destination_prestage();
    }
    result.try_recv().unwrap().unwrap();
}

fn authoritative(manager: &mut RibManager, peers: &[PeerId], policy: &PolicyChain) {
    let (reply, mut result) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
        replacements: batch_replacements(peers, policy),
        reply,
    });
    for _ in 0..256 {
        run_held_reload(manager);
        if manager.first_group_build.is_some() {
            manager.advance_first_group_build();
        } else if manager.optional_destination_retirement_active() {
            manager.advance_optional_destination_retirement();
        } else {
            break;
        }
    }
    assert_eq!(result.try_recv().unwrap(), Ok(vec![]));
}

fn send_routes(
    manager: &mut RibManager,
    peer: PeerId,
    announced: Vec<Route>,
    withdrawn: Vec<Prefix>,
) {
    manager.handle_update(RibUpdate::RoutesReceived {
        session_id: 0,
        peer,
        announced,
        withdrawn: withdrawn.into_iter().map(|prefix| (prefix, 0)).collect(),
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    while manager.process_next_route_chunk() {}
}

fn changed_source(manager: &mut RibManager, peer: PeerId, prefix: u8) {
    let IpAddr::V4(addr) = peer.addr() else {
        unreachable!()
    };
    let route = crate::test_support::make_route_with_lp(fixture_prefix(prefix), addr, 900);
    send_routes(manager, peer, vec![route], vec![]);
}

fn tagged_route(index: u32, communities: Vec<u32>) -> Route {
    let mut route = make_route_with_lp(row(index), OVERLAP_SOURCE, 100);
    let mut attributes: Vec<PathAttribute> = route.attributes.iter().cloned().collect();
    attributes.push(PathAttribute::Communities(communities));
    route.attributes = AttrSet::new(attributes);
    route
}

fn tagged_row(manager: &mut RibManager, index: u32, communities: Vec<u32>) {
    churn_fixture_source(manager, vec![tagged_route(index, communities)], vec![]);
}

fn rejected_identities(manager: &RibManager, peer: PeerId) -> HashSet<PolicyFilteredRouteKey> {
    manager
        .policy_filtered_routes
        .get(&peer)
        .into_iter()
        .flat_map(|history| history.values())
        .flat_map(crate::manager::PolicyFilteredBucket::iter)
        .copied()
        .collect()
}

/// Rows after split horizon, withdrawals and End-of-RIB markers of one envelope.
type Envelope = (
    BTreeMap<(Prefix, u32), (PeerId, IpAddr, u32, Vec<u32>)>,
    BTreeSet<(Prefix, u32)>,
    Vec<(Afi, Safi)>,
);

fn envelopes(writer: &mut mpsc::Receiver<OutboundRouteUpdate>) -> Vec<Envelope> {
    let mut sent = Vec::new();
    while let Ok(update) = writer.try_recv().map(delivered) {
        assert!(update.next_hop_override.iter().all(Option::is_none));
        let rows = update
            .announce
            .iter()
            .enumerate()
            .filter(|(index, _)| update.announces(*index))
            .map(|(_, route)| {
                let tags = route.communities().to_vec();
                let value = (route.peer, route.next_hop, route.local_pref(), tags);
                ((route.prefix, route.path_id), value)
            })
            .collect();
        let withdrawn = update.unicast_withdrawals().copied().collect();
        sent.push((rows, withdrawn, update.end_of_rib));
    }
    sent
}

fn discard(writers: &mut [mpsc::Receiver<OutboundRouteUpdate>]) {
    for writer in writers {
        envelopes(writer);
    }
}

/// The fixture parks after each stride. Count the busiest poll, not an
/// average which could hide a whole-table fallback behind cheap pages.
async fn peak_work(manager: RibManager) -> [usize; 5] {
    let mut actor = Box::pin(manager.run_actor());
    let mut peak = [0; 5];
    let mut previous = group_work();
    std::future::poll_fn(|cx| {
        let result = actor.as_mut().poll(cx);
        let current = group_work();
        for (max, stage) in peak.iter_mut().zip([
            "group_staged_key",
            "prepared_inventory_slots",
            "clean_denial_identity_probes",
            "clean_target_denial_probes",
            "shared_transition_member_commits",
        ]) {
            let visits = current.get(stage).copied().unwrap_or(0)
                - previous.get(stage).copied().unwrap_or(0);
            *max = visits.max(*max);
        }
        previous = current;
        result.map(|_| peak)
    })
    .await
}

#[tokio::test]
async fn stable_denial_work_is_flat_in_members_and_rows() {
    check_denial_work(policy(OLD, 3, "export"), policy(NEW, 3, "export"), 0, 0).await;
}

#[tokio::test]
async fn renamed_denial_work_is_flat_in_members_and_rows() {
    check_denial_work(policy(OLD, 3, "export"), policy(OLD, 3, "renamed"), 0, 0).await;
}

async fn counted_replacement(
    mut manager: RibManager,
    peers: &[PeerId],
    new: &PolicyChain,
) -> (bool, [usize; 5]) {
    let (tx, rx) = mpsc::channel(8);
    manager.rx = rx;
    let actor = tokio::spawn(peak_work(manager));
    let (reply, result) = oneshot::channel();
    tx.send(RibUpdate::PrepareExportPolicyDestination {
        preparation: None,
        peer: peers[0],
        export_policy: Some(new.clone()),
        reply,
    })
    .await
    .unwrap();
    result.await.unwrap().unwrap();
    let (reply, result) = oneshot::channel();
    tx.send(RibUpdate::ReplacePeerExportPolicies {
        preparation: None,
        replacements: batch_replacements(peers, new),
        reply,
    })
    .await
    .unwrap();
    let committed =
        result.await.unwrap().unwrap() == crate::update::ExportPolicyCohortOutcome::Committed;
    if !committed {
        tx.send(RibUpdate::DiscardPreparedExportPolicyDestination {
            prepared_batch: None,
            peer: peers[0],
            export_policy: Some(new.clone()),
        })
        .await
        .unwrap();
        let (reply, result) = oneshot::channel();
        tx.send(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements: batch_replacements(peers, new),
            reply,
        })
        .await
        .unwrap();
        assert_eq!(result.await.unwrap(), Ok(vec![]));
    }
    drop(tx);
    (committed, actor.await.unwrap())
}

fn check_filter_envelopes(sent: &[Envelope], rename: bool, additions: usize, withdrawals: usize) {
    if rename {
        assert!(sent.is_empty(), "rename changed the wire: {sent:?}");
        return;
    }
    let announcements = additions > 0 || withdrawals == 0;
    assert_eq!(
        sent.len(),
        usize::from(announcements) + usize::from(withdrawals > 0)
    );
    if announcements {
        let (announced, withdrawn, _) = &sent[0];
        if additions == 0 {
            assert_eq!(announced.len(), 1, "only row 0 changes");
            assert_eq!(announced[&(Prefix::V4(row(0)), 0)].3, [NEW]);
        } else {
            assert_eq!(
                announced.keys().copied().collect::<Vec<_>>(),
                new_permits::keys(additions)
            );
        }
        assert!(withdrawn.is_empty());
    }
    if withdrawals > 0 {
        let expected = (8..8 + u32::try_from(withdrawals).unwrap())
            .map(|i| (Prefix::V4(row(i)), 0))
            .collect::<BTreeSet<_>>();
        let (announced, withdrawn, _) = sent.last().unwrap();
        assert_eq!(withdrawn, &expected);
        assert!(announced.is_empty());
    }
}

/// Count the real commands, as the actor runs them, at two fleet and two table
/// sizes. If the clean command hands off, continue with the peer manager's
/// discard and authoritative command, so the fallback's work is counted too.
async fn check_denial_work(
    old: PolicyChain,
    new: PolicyChain,
    additions: usize,
    withdrawals: usize,
) {
    let rename = new.policies[0].name.as_deref() == Some("renamed");
    let retained = usize::from(withdrawals == 0);
    let old_denials = retained + additions;
    let new_denials = retained + withdrawals;
    let mut failed = Vec::new();
    for (members, rows) in [(8, 1024), (8, 4096), (32, 1024), (32, 4096)] {
        let (mut manager, peers, mut writers) =
            direct_clean_transition_fixture(&old, members, 0, None, Some(RS_ASN));
        // Finish the source's deferred registration on the empty table.
        // Otherwise the actor also builds its initial table during the reload.
        manager.advance_pending_initial_registration();
        for first in (0..rows).step_by(1024) {
            let page =
                (first..first + 1024).map(|i| make_route_with_lp(row(i), OVERLAP_SOURCE, 100));
            churn_fixture_source(&mut manager, page.collect(), vec![]);
            discard(&mut writers);
        }
        assert_eq!(manager.loc_rib.len(), rows as usize);
        let metrics = manager.metrics.clone();
        let before = group_work();
        crate::manager::reset_distinct_reload_visits();
        let (committed, peak) = Box::pin(counted_replacement(manager, &peers, &new)).await;
        let after = group_work();
        let work = |stage: &str| {
            after.get(stage).copied().unwrap_or(0) - before.get(stage).copied().unwrap_or(0)
        };
        let reverse = crate::manager::distinct_reload_visits();
        let handoffs = policy_transition_outcome_total(&metrics, "fallback_handoff");
        let shared = work("clean_denial_identity_probes");
        let targets = work("clean_target_denial_probes");
        let paged = work("first_group_retired_slots");
        let in_turn = work("group_table_retired_rows");
        let staged = work("group_staged_key");
        println!(
            "members={members} rows={rows} staged={staged} peak={peak:?} committed={committed} handoffs={handoffs} \
             reverse={reverse} identity_checks={shared} \
             history_checks={targets} old_rows_retired_paged={paged} in_turn={in_turn}"
        );
        for writer in &mut writers {
            check_filter_envelopes(&envelopes(writer), rename, additions, withdrawals);
        }
        // Two shared comparisons and one history lookup per old denial per member.
        let observed = (
            committed, reverse, shared, targets, paged, in_turn, staged, peak,
        );
        let expected = (
            true,
            0,
            2 * new_denials,
            members * old_denials,
            rows as usize - old_denials,
            0,
            rows as usize,
            [
                1,
                1,
                new_denials,
                old_denials,
                if additions + withdrawals == 0 { 8 } else { 1 },
            ],
        );
        if observed == expected {
            assert_paced_fallbacks(&metrics, &[]);
            assert_metric(handoffs, 0.0, "handoffs");
            assert_metric(
                policy_transition_outcome_total(&metrics, "committed"),
                1.0,
                "clean commits",
            );
        } else {
            failed.push((members, rows, observed, expected));
        }
    }
    assert_eq!(failed, [], "(members, rows, observed, expected)");
}

fn export_count(manager: &RibManager, peer: PeerId, action: &str, label: &str) -> f64 {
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
}

#[test]
fn stable_denial_keeps_target_history_and_replays_named_counters_after_source_churn() {
    let old = policy(OLD, 3, "export");
    let new = policy(NEW, 3, "renamed");
    let (mut manager, peers, _writers) =
        direct_clean_transition_fixture(&old, 4, 12, None, Some(RS_ASN));
    // Keep a large unchanged denial set beside the row that becomes the
    // receiver's own. Only that receiver must lose one history row and hit.
    let extra = 1024;
    let routes = (12..12 + extra)
        .map(|index| tagged_route(index, vec![DENY]))
        .collect();
    churn_fixture_source(&mut manager, routes, vec![]);
    complete_prestage(&mut manager, peers[0], &new);
    changed_source(&mut manager, peers[0], 3);
    changed_source(&mut manager, peers[1], 4);
    let event = manager.next_route_event_id;
    let counts = |manager: &RibManager, peer| {
        (
            export_count(manager, peer, "deny", "renamed"),
            export_count(manager, peer, "permit", "chain_default_permit"),
        )
    };
    let before: Vec<_> = peers.iter().map(|&p| counts(&manager, p)).collect();
    assert_eq!(transition(&mut manager, &peers, &new), Ok(()));
    for (i, &peer) in peers.iter().enumerate() {
        let expected = if i == 0 {
            HashSet::new()
        } else {
            HashSet::from([PolicyFilteredRouteKey {
                prefix: Prefix::V4(fixture_prefix(3)),
                path_id: 0,
                source_peer: peers[0],
                target_peer: peer,
            }])
        };
        let mut history = rejected_identities(&manager, peer);
        for index in 12..12 + extra {
            assert!(history.remove(&PolicyFilteredRouteKey {
                prefix: Prefix::V4(row(index)),
                path_id: 0,
                source_peer: peer_v4(OVERLAP_SOURCE),
                target_peer: peer,
            }));
        }
        assert_eq!(history, expected);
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
        assert_eq!(
            denials - before[i].0,
            f64::from(extra) + if i == 0 { 0.0 } else { 1.0 }
        );
        assert_eq!(permits - before[i].1, if i == 1 { 10.0 } else { 11.0 });
    }
    assert_eq!(
        manager.next_route_event_id, event,
        "a stable denial must not repeat its event"
    );
}

fn named_filter(name: &str, term: &str) -> PolicyChain {
    let source = format!(
        "policy {name} {{ term {term} {{ if route.prefix == 198.51.3.0/24 {{ reject }} }} \
         term rest {{ accept }} }}"
    );
    let compiled = rustbgpd_policy::rpol::RpolFile::parse(&source)
        .unwrap()
        .compile_policy(name, &[], &mut rustbgpd_policy::sets::SetStore::new())
        .unwrap();
    PolicyChain::from_named(vec![rustbgpd_policy::NamedPolicy::from_rpol(
        name.to_owned(),
        Arc::new(compiled),
    )])
}

/// Use the real acknowledgement and publication point in both directions.
async fn apply_filter(
    mut manager: RibManager,
    peers: &[PeerId],
    target: &PolicyChain,
    clean: bool,
    restore: bool,
) -> RibManager {
    use crate::update::{
        ExportPolicyCohortOutcome, ExportPolicyRestoreOutcome, PeerExportPolicyRestoreReceipt,
    };

    if clean {
        prepare_table(&mut manager, peers[0], target);
    }
    let (tx, rx) = mpsc::channel(1);
    manager.rx = rx;
    let actor = tokio::spawn(manager.run_actor());
    let replacements = batch_replacements(peers, target);
    if restore {
        let receipts = if clean {
            let (reply, result) = oneshot::channel();
            tx.send(RibUpdate::RestorePeerExportPolicies {
                replacements,
                reply,
            })
            .await
            .unwrap();
            let ExportPolicyRestoreOutcome::Committed(receipts) = result.await.unwrap().unwrap()
            else {
                panic!("a rename must not hand back the restore");
            };
            receipts
        } else {
            let (reply, result) = oneshot::channel();
            tx.send(RibUpdate::RestorePeerExportPoliciesAuthoritatively {
                replacements,
                reply,
            })
            .await
            .unwrap();
            result.await.unwrap().unwrap()
        };
        assert_eq!(receipts.len(), peers.len());
        for (receipt, expected) in receipts.iter().zip(peers.iter().rev()) {
            assert!(
                matches!(receipt, PeerExportPolicyRestoreReceipt::Restored { peer, .. } if peer == expected)
            );
        }
    } else if clean {
        let (reply, result) = oneshot::channel();
        tx.send(RibUpdate::ReplacePeerExportPolicies {
            preparation: None,
            replacements,
            reply,
        })
        .await
        .unwrap();
        assert_eq!(
            result.await.unwrap().unwrap(),
            ExportPolicyCohortOutcome::Committed
        );
    } else {
        let (reply, result) = oneshot::channel();
        tx.send(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements,
            reply,
        })
        .await
        .unwrap();
        assert_eq!(result.await.unwrap(), Ok(vec![]));
    }
    drop(tx);
    actor.await.unwrap()
}

#[tokio::test]
async fn renamed_denial_and_rollback_match_authoritative_exports() {
    let mut results = Vec::new();
    for clean in [false, true] {
        let old = named_filter("prior", "block");
        let new = named_filter("revised", "exclude");
        let (mut manager, peers, mut writers) =
            direct_clean_transition_fixture(&old, 4, 12, None, Some(RS_ASN));
        let event = manager.next_route_event_id;
        let mut observations = Vec::new();
        for (restore, target, name, term) in [
            (false, &new, "revised", "exclude"),
            (true, &old, "prior", "block"),
        ] {
            manager = Box::pin(apply_filter(manager, &peers, target, clean, restore)).await;
            assert_eq!(manager.next_route_event_id, event);
            let roster = manager.export_roster().load();
            for (&peer, writer) in peers.iter().zip(&mut writers) {
                assert_eq!(envelopes(writer), []);
                let hits = roster.for_peer(peer).unwrap();
                let terms = hits.term_hit_rows();
                assert_eq!(terms[0].policy.as_deref(), Some(name));
                assert_eq!(terms[0].term.as_deref(), Some(term));
                assert_eq!(terms[0].hits, 1);
                let (reply, mut result) = oneshot::channel();
                manager.handle_update(RibUpdate::ExplainAdvertisedRoute {
                    peer,
                    prefix: Prefix::V4(row(3)),
                    rd: None,
                    labeled: false,
                    source: None,
                    reply,
                });
                let explain = result.try_recv().unwrap().unwrap();
                assert_eq!(explain.decision, crate::update::ExplainDecision::Deny);
                assert_eq!(
                    explain.reasons[0].message,
                    format!("export policy \"{name}:{term}\" denied this route")
                );
                let advertised: BTreeMap<_, _> = manager
                    .grouped_advertised_routes(peer)
                    .unwrap()
                    .into_iter()
                    .map(|r| ((r.prefix, r.path_id), (r.peer, r.next_hop, r.attributes)))
                    .collect();
                assert_eq!(advertised.len(), 11);
                assert!(!advertised.contains_key(&(Prefix::V4(row(3)), 0)));
                let history = rejected_identities(&manager, peer);
                assert_eq!(history.len(), 1);
                let counts = [
                    export_count(&manager, peer, "deny", "prior"),
                    export_count(&manager, peer, "deny", "revised"),
                    export_count(&manager, peer, "permit", "chain_default_permit"),
                ];
                let rounds = if restore { 3.0 } else { 2.0 };
                assert_eq!(counts, [rounds - 1.0, 1.0, 11.0 * rounds]);
                observations.push((
                    advertised,
                    history,
                    terms,
                    hits.evals(),
                    counts,
                    manager.export_policy_counters[&peer].snapshot(),
                ));
            }
        }
        results.push(observations);
    }
    assert_eq!(results[0], results[1]);
}

/// Change routes after preparation, or not at all, then compare a prepared
/// clean commit, a clean commit that walks under the fence and the
/// authoritative batch. Everything each receiver and operator can observe,
/// and the state that schedules later work, must match.
#[test]
fn stable_denial_commit_matches_authoritative_wire_history_counters_and_duties() {
    type Change = fn(&mut RibManager, &[PeerId]);
    let changes: [(&str, Change); 7] = [
        ("stable", |_, _| {}),
        ("a member becomes the denied source", |manager, peers| {
            changed_source(manager, peers[0], 3);
            changed_source(manager, peers[1], 4);
        }),
        ("that source leaves", |manager, peers| {
            changed_source(manager, peers[0], 3);
            let denied = Prefix::V4(fixture_prefix(3));
            send_routes(manager, peers[0], vec![], vec![denied]);
        }),
        ("both policies deny another row", |manager, _| {
            tagged_row(manager, 4, vec![DENY]);
        }),
        ("a denied row is replaced", |manager, _| {
            tagged_row(manager, 4, vec![DENY]);
            tagged_row(manager, 4, vec![TAGS[0]]);
        }),
        ("the last denial leaves", |manager, _| {
            churn_fixture_source(manager, vec![], vec![Prefix::V4(fixture_prefix(3))]);
        }),
        // The prepared payload holds only row 0, so this replaces, removes
        // and appends payload rows and their retained lengths.
        ("the announced rows change", |manager, _| {
            tagged_row(manager, 0, vec![TAGS[0]]);
            churn_fixture_source(manager, vec![], vec![Prefix::V4(fixture_prefix(0))]);
            tagged_row(manager, 0, vec![TAGS[1]]);
            tagged_row(manager, 40, vec![TAGS[2]]);
        }),
    ];
    let (old, new) = (policy(OLD, 3, "export"), policy(NEW, 3, "export"));
    for (change, apply) in changes {
        let mut results = Vec::new();
        for path in ["prepared", "fenced", "authoritative"] {
            let (mut manager, peers, mut writers) =
                direct_clean_transition_fixture(&old, 4, 12, None, Some(RS_ASN));
            if path == "prepared" {
                complete_prestage(&mut manager, peers[0], &new);
            }
            apply(&mut manager, &peers);
            discard(&mut writers);
            let event = manager.next_route_event_id;
            if path == "authoritative" {
                authoritative(&mut manager, &peers, &new);
            } else {
                let result = transition(&mut manager, &peers, &new);
                assert_eq!(result, Ok(()), "{change}, {path}");
            }
            let members: Vec<_> = peers
                .iter()
                .zip(&mut writers)
                .map(|(peer, writer)| {
                    let duties = [
                        manager.dirty_peers.contains(peer),
                        manager.force_outbound_peers.contains(peer),
                        manager.eor.owes_peer(*peer),
                        manager.pending_regroup_baseline.contains_key(peer),
                        manager.pending_extra_withdraws.contains_key(peer),
                    ];
                    (
                        envelopes(writer),
                        rejected_identities(&manager, *peer),
                        manager.export_policy_counters[peer].snapshot(),
                        manager.grouped_advertised_unicast_lens(*peer),
                        duties,
                    )
                })
                .collect();
            assert!(members.iter().all(|member| member.0.len() == 1), "{change}");
            results.push((members, manager.next_route_event_id - event));
        }
        assert_eq!(results[0], results[2], "prepared: {change}");
        assert_eq!(results[1], results[2], "fenced walk: {change}");
    }
}

/// With and without a prepared inventory, no difference reaches a writer.
fn assert_refused_before_emission(
    (old, new): (&PolicyChain, &PolicyChain),
    name: &str,
    change: impl Fn(&mut RibManager, &[PeerId]),
) {
    for prepared in [true, false] {
        let (mut manager, peers, mut writers) =
            direct_clean_transition_fixture(old, 4, 12, None, Some(RS_ASN));
        let source = manager.grouped_member_of(peers[0]).unwrap();
        if prepared {
            prepare_table(&mut manager, peers[0], new);
        }
        change(&mut manager, &peers);
        discard(&mut writers);
        assert_eq!(
            transition(&mut manager, &peers, new),
            Err(PacedFallbackCause::InventoryRejected),
            "{name}, prepared {prepared}"
        );
        for (peer, writer) in peers.iter().zip(&mut writers) {
            assert_eq!(manager.grouped_member_of(*peer), Some(source));
            assert_eq!(envelopes(writer), []);
        }
    }
}

#[test]
fn stable_denial_refuses_a_different_target_history_even_after_a_rename() {
    let old = policy(OLD, 3, "old");
    let new = policy(NEW, 3, "new");
    assert_refused_before_emission((&old, &new), "history", |manager, peers| {
        manager.policy_filtered_routes.remove(&peers[2]);
    });
}

/// A denied row has no advertised slot to log. The live destination must
/// supply the label even if it only changed after preparation.
#[test]
fn renamed_denial_uses_the_deciding_policy_after_preparation() {
    // Both chains deny row 3 in their last policy. Once the row is tagged,
    // each denies it in its own first policy, under another label.
    let chain = |tag, first: &str| {
        let mut terms = policy(tag, 3, "last").policies;
        let mut named = terms[0].clone();
        named.name = Some(first.to_owned());
        named.policy.entries = vec![deny_tagged(TAGS[0])];
        named.policy.default_action = PolicyAction::Permit;
        terms.insert(0, named);
        PolicyChain::from_named(terms)
    };
    let (old, new) = (chain(OLD, "before"), chain(NEW, "after"));
    let (mut manager, peers, _writers) =
        direct_clean_transition_fixture(&old, 4, 12, None, Some(RS_ASN));
    complete_prestage(&mut manager, peers[0], &new);
    assert_eq!(
        transition(&mut manager, &peers, &new),
        Ok(()),
        "equal labels before the change"
    );
    let (mut manager, peers, mut writers) =
        direct_clean_transition_fixture(&old, 4, 12, None, Some(RS_ASN));
    complete_prestage(&mut manager, peers[0], &new);
    tagged_row(&mut manager, 3, vec![TAGS[0]]);
    discard(&mut writers);
    let event = manager.next_route_event_id;
    assert_eq!(transition(&mut manager, &peers, &new), Ok(()));
    assert_eq!(manager.next_route_event_id, event);
    for (&peer, writer) in peers.iter().zip(&mut writers) {
        assert_metric(
            export_count(&manager, peer, "deny", "after"),
            1.0,
            "new label",
        );
        let sent = envelopes(writer);
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].0.len(), 1);
        assert_eq!(sent[0].0[&(Prefix::V4(row(0)), 0)].3, [NEW]);
        assert!(sent[0].1.is_empty());
    }
}

#[test]
fn new_denial_rechecks_a_verdict_that_changes_after_preparation() {
    // Only the new chain denies a row with the first tag.
    let old = policy(OLD, 3, "export");
    let mut terms = policy(NEW, 3, "export").policies;
    terms[0].policy.entries.insert(0, deny_tagged(TAGS[0]));
    let new = PolicyChain::from_named(terms);
    let (mut manager, peers, mut writers) =
        direct_clean_transition_fixture(&old, 4, 12, None, Some(RS_ASN));
    prepare_table(&mut manager, peers[0], &new);
    tagged_row(&mut manager, 5, vec![TAGS[0]]);
    discard(&mut writers);
    assert_eq!(transition(&mut manager, &peers, &new), Ok(()));
    for writer in &mut writers {
        let sent = envelopes(writer);
        assert_eq!(sent.len(), 2);
        assert_eq!(sent[0].0[&(Prefix::V4(row(0)), 0)].3, [NEW]);
        assert_eq!(sent[1].1, BTreeSet::from([(Prefix::V4(row(5)), 0)]));
    }
}

/// Crossing the former limit must not force a handoff, even on the return
/// trip after the ordered source has been replaced by a hashed table.
#[tokio::test]
async fn stable_denial_accepts_both_layouts_past_the_old_limit() {
    use crate::manager::first_group_build::authoritative_reload_build_pages;

    // A shape that the paged build accepts: one guard, then one tag.
    let chain = |tag| {
        let mut deny = deny_statement(fixture_prefix(0));
        deny.prefix = None;
        deny.match_local_pref_le = Some(50);
        let mut chain = community_chain(tag);
        chain.policies[0].policy.entries.insert(0, deny);
        PolicyChain::from_named(chain.policies)
    };
    let (first, old, new) = (chain(OLD - 1), chain(OLD), chain(NEW));
    for (ordered, denials) in [(false, 56), (false, 57), (true, 64), (true, 65)] {
        let (mut manager, peers, mut writers) =
            direct_clean_transition_fixture(&first, 4, 0, None, Some(RS_ASN));
        let routes = (0..80).map(|index| {
            let preference = if index < denials { 50 } else { 100 };
            make_route_with_lp(row(index), OVERLAP_SOURCE, preference)
        });
        churn_fixture_source(&mut manager, routes.collect(), vec![]);
        let pages = authoritative_reload_build_pages();
        if ordered {
            manager.first_group_build_min_routes = 1;
            let (tx, rx) = mpsc::channel(1);
            manager.rx = rx;
            let actor = tokio::spawn(manager.run_actor());
            let (reply, result) = oneshot::channel();
            tx.send(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                replacements: batch_replacements(&peers, &old),
                reply,
            })
            .await
            .unwrap();
            assert_eq!(result.await.unwrap(), Ok(vec![]));
            drop(tx);
            manager = actor.await.unwrap();
        } else {
            authoritative(&mut manager, &peers, &old);
        }
        assert_eq!(authoritative_reload_build_pages() > pages, ordered);
        discard(&mut writers);
        prepare_table(&mut manager, peers[0], &new);
        let case = format!("ordered {ordered}, {denials} denials");
        assert_eq!(transition(&mut manager, &peers, &new), Ok(()), "{case}");
        for (peer, writer) in peers.iter().zip(&mut writers) {
            let history = rejected_identities(&manager, *peer).len();
            assert_eq!(history, denials as usize, "{case}");
            let sent: usize = envelopes(writer).iter().map(|update| update.0.len()).sum();
            assert_eq!(sent, 80 - denials as usize, "{case}");
        }
        if ordered {
            // The commit left its members on an ordinary table.
            drain_retirement(&mut manager);
            prepare_table(&mut manager, peers[0], &old);
            assert_eq!(transition(&mut manager, &peers, &old), Ok(()), "{case}");
        }
    }
}

#[test]
fn stable_denial_over_the_limit_hands_off_before_any_writer_changes() {
    let (old, new) = (policy(OLD, 3, "export"), policy(NEW, 3, "export"));
    let (mut manager, peers, mut writers) =
        direct_clean_transition_fixture(&old, 2, 12, None, Some(RS_ASN));
    // Row 3 plus these rows exceeds even the ordered-table limit by one.
    let routes = (12..12 + 16_384)
        .map(|index| tagged_route(index, vec![DENY]))
        .collect();
    churn_fixture_source(&mut manager, routes, vec![]);
    discard(&mut writers);
    prepare_table(&mut manager, peers[0], &new);
    assert_eq!(
        transition(&mut manager, &peers, &new),
        Err(PacedFallbackCause::InventoryRejected)
    );
    for writer in &mut writers {
        assert_eq!(envelopes(writer), []);
    }
    authoritative(&mut manager, &peers, &new);
    while manager.advance_denial_records() {}
    for (&peer, writer) in peers.iter().zip(&mut writers) {
        assert_eq!(rejected_identities(&manager, peer).len(), 16_385);
        let sent = envelopes(writer);
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].0[&(Prefix::V4(fixture_prefix(0)), 0)].3, [NEW]);
    }
}

/// Every term of the per-member history check must hold. Only the exact
/// history can come from live distribution, so write the others directly.
#[test]
fn stable_denial_history_must_match_the_group_for_this_target() {
    let policy = policy(OLD, 3, "export");
    let (mut manager, peers, _writers) =
        direct_clean_transition_fixture(&policy, 4, 12, None, Some(RS_ASN));
    // The group denies row 3 from the member under test and row 4 from another peer.
    changed_source(&mut manager, peers[0], 3);
    tagged_row(&mut manager, 4, vec![DENY]);
    let group = manager.grouped_member_of(peers[0]).unwrap();
    let (own, other) = (Prefix::V4(row(3)), Prefix::V4(row(4)));
    let exact = PolicyFilteredRouteKey {
        prefix: other,
        path_id: 0,
        source_peer: peer_v4(OVERLAP_SOURCE),
        target_peer: peers[0],
    };
    let of = |edit: fn(&mut PolicyFilteredRouteKey, &[PeerId])| {
        let mut key = exact;
        edit(&mut key, &peers);
        key
    };
    assert_eq!(
        rejected_identities(&manager, peers[0]),
        HashSet::from([exact])
    );
    assert!(manager.clean_denial_history_matches(peers[0], group));
    for (case, rows) in [
        ("missing", vec![]),
        ("extra", vec![(other, One(exact)), (own, One(exact))]),
        ("set of one", vec![(other, Many(HashSet::from([exact])))]),
        (
            "target",
            vec![(other, One(of(|key, peers| key.target_peer = peers[1])))],
        ),
        (
            "source",
            vec![(other, One(of(|key, peers| key.source_peer = peers[1])))],
        ),
        ("path ID", vec![(other, One(of(|key, _| key.path_id = 7)))]),
        ("row filed under another prefix", {
            let mut key = exact;
            key.prefix = own;
            vec![(other, One(key))]
        }),
        ("the member's own row instead", {
            let mut key = exact;
            (key.prefix, key.source_peer) = (own, peers[0]);
            vec![(own, One(key))]
        }),
    ] {
        manager
            .policy_filtered_routes
            .insert(peers[0], rows.into_iter().collect());
        assert!(
            !manager.clean_denial_history_matches(peers[0], group),
            "{case}"
        );
    }
}

/// With no denial in either group, a clean commit still clears a history that
/// live distribution left behind.
#[test]
fn stable_denial_check_still_clears_stale_history_when_no_denial_remains() {
    let (old, new) = (policy(OLD, 200, "export"), policy(NEW, 200, "export"));
    let (mut manager, peers, _writers) =
        direct_clean_transition_fixture(&old, 4, 12, None, Some(RS_ASN));
    complete_prestage(&mut manager, peers[0], &new);
    let prefix = Prefix::V4(row(100));
    let stale = One(PolicyFilteredRouteKey {
        prefix,
        path_id: 0,
        source_peer: peer_v4(OVERLAP_SOURCE),
        target_peer: peers[2],
    });
    manager
        .policy_filtered_routes
        .insert(peers[2], [(prefix, stale)].into());
    assert_eq!(transition(&mut manager, &peers, &new), Ok(()));
    assert!(manager.policy_filtered_routes.is_empty());
}

/// Per-client-best groups never reach the stable-denial proof.
#[test]
fn per_client_best_cohort_with_a_stable_denial_still_hands_off() {
    let (_ingress, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let old = policy(OLD, 3, "export");
    let mut writers = Vec::new();
    let peers = [1, 2].map(|last| peer_v4(Ipv4Addr::new(10, 42, 0, last)));
    for (owner, peer) in (1..).zip(peers) {
        manager.handle_update(RibUpdate::SetPeerExportEncoder {
            peer,
            session_id: 0,
            encoder: super::super::exportability::MockExactExportEncoder::accepting(owner),
        });
        let (tx, writer) = mpsc::channel(8);
        let mut up = super::super::lifecycle::test_peer_up(peer, 0, tx);
        let RibUpdate::PeerUp {
            export_policy,
            per_client_best,
            ..
        } = &mut up
        else {
            unreachable!()
        };
        (*export_policy, *per_client_best) = (Some(old.clone()), true);
        manager.handle_update(up);
        writers.push(writer);
    }
    tagged_row(&mut manager, 0, vec![]);
    tagged_row(&mut manager, 3, vec![]);
    discard(&mut writers);
    let group = manager.grouped_member_of(peers[0]).unwrap();
    assert!(manager.group_ribs[&group].per_client_best);
    assert!(manager.group_ribs[&group].has_policy_filtered_routes());
    let before = group_work();
    assert_eq!(
        transition(&mut manager, &peers, &policy(NEW, 3, "export")),
        Err(PacedFallbackCause::IneligibleShape)
    );
    assert_eq!(before, group_work(), "no proof or staging ran");
    assert!(writers.iter_mut().all(|writer| writer.try_recv().is_err()));
    assert_eq!(manager.grouped_member_of(peers[1]), Some(group));
}

/// After inventory refusal, the authoritative owner can still stage the new
/// table in pages. A writer that closes in between is handed back alone.
#[tokio::test]
async fn stable_denial_refusal_pages_past_a_closed_writer() {
    use crate::manager::first_group_build::authoritative_reload_build_pages;

    let old = deny_chain(fixture_prefix(3));
    let new = deny_chain(fixture_prefix(4));
    for close_writer in [false, true] {
        let (mut manager, peers, mut writers) =
            direct_clean_transition_fixture(&old, 4, 12, None, Some(RS_ASN));
        // Incomplete OLD history still forces an authoritative restamp.
        manager.policy_filtered_routes.remove(&peers[1]);
        prepare_table(&mut manager, peers[0], &new);
        manager.first_group_build_min_routes = 1;
        let metrics = manager.metrics.clone();
        let (tx, rx) = mpsc::channel(4);
        manager.rx = rx;
        let actor = tokio::spawn(manager.run());

        let (reply, result) = oneshot::channel();
        tx.send(RibUpdate::ReplacePeerExportPolicies {
            preparation: None,
            replacements: batch_replacements(&peers, &new),
            reply,
        })
        .await
        .unwrap();
        assert_eq!(
            result.await.unwrap().unwrap(),
            crate::update::ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply {
                prepared_batch: None
            }
        );
        assert_metric(
            policy_transition_outcome_total(&metrics, "fallback_handoff"),
            1.0,
            "clean terminal handoff",
        );
        let rejected = ("clean_transition", "inventory_rejected", 1.0);
        assert_paced_fallbacks(&metrics, &[rejected]);

        // Match PeerManager's discard then authoritative apply sequence. A
        // writer can close after the clean reply and before the next admission.
        tx.send(RibUpdate::DiscardPreparedExportPolicyDestination {
            prepared_batch: None,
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
        assert_eq!(failed_peers, &peers[..usize::from(close_writer)]);
        assert!(
            pages > 0,
            "the authoritative destination used a paged build"
        );
        if close_writer {
            assert_paced_fallbacks(
                &metrics,
                &[
                    rejected,
                    ("authoritative_cohort", "writer_unavailable", 1.0),
                ],
            );
        } else {
            assert_paced_fallbacks(&metrics, &[rejected]);
        }
        drop(tx);
        actor.await.unwrap();
    }
}

#[test]
fn stable_denial_full_writer_keeps_every_members_policy_history_and_counters() {
    check_full_writer(&policy(OLD, 3, "export"), &policy(NEW, 3, "renamed"));
}

fn check_full_writer(old: &PolicyChain, new: &PolicyChain) {
    let (mut manager, peers, mut writers) =
        direct_clean_transition_fixture(old, 4, 12, None, Some(RS_ASN));
    let (source, _) = complete_prestage(&mut manager, peers[0], new);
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
    assert_eq!(
        transition(&mut manager, &peers, new),
        Err(PacedFallbackCause::WriterUnavailable)
    );
    assert!(
        peers
            .iter()
            .all(|&peer| manager.grouped_member_of(peer) == Some(source))
    );
    assert!(writers.iter_mut().all(|writer| writer.try_recv().is_err()));
    assert_eq!(before, records(&manager));
    assert_eq!(event, manager.next_route_event_id);
    drop(held);
}

/// Four members on `policy`; row 4 is denied to all of them. The third member
/// restarts gracefully, and row 4 leaves before the member is back.
fn denied_row_leaves_during_a_restart(
    policy: &PolicyChain,
) -> (
    RibManager,
    Vec<PeerId>,
    Vec<mpsc::Receiver<OutboundRouteUpdate>>,
) {
    let (mut manager, peers, mut writers) =
        direct_clean_transition_fixture(policy, 4, 12, None, None);
    tagged_row(&mut manager, 4, vec![DENY]);
    let peer = peers[2];
    let rows = |manager: &RibManager| {
        let denied = rejected_identities(manager, peer);
        denied.iter().map(|key| key.prefix).collect::<HashSet<_>>()
    };
    let kept = rows(&manager);
    assert!(kept.contains(&Prefix::V4(row(4))), "{kept:?}");
    manager.handle_update(RibUpdate::PeerGracefulRestart {
        peer,
        session_id: 0,
        restart_time: 120,
        stale_routes_time: 360,
        gr_families: ipv4_sendable(),
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: vec![],
        llgr_stale_time: 0,
    });
    churn_fixture_source(&mut manager, vec![], vec![Prefix::V4(row(4))]);
    manager.handle_update(RibUpdate::SetPeerExportEncoder {
        peer,
        session_id: 1,
        encoder: Arc::new(CohortExactEncoder {
            owner: 3,
            profile: 42,
            max_len: 65_535,
            generation: AtomicUsize::new(0),
            advance_generation: false,
            probes: Arc::default(),
            reuses: Arc::default(),
        }),
    });
    let (outbound_tx, outbound_rx) = mpsc::channel(8);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        peer,
        session_id: 1,
        peer_asn: 65_000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx,
        export_policy: Some(policy.clone()),
        sendable_families: ipv4_sendable(),
        is_ebgp: false,
        route_reflector_client: true,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: vec![],
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    });
    writers[2] = outbound_rx;
    discard(&mut writers);
    assert_eq!(rows(&manager), &kept - &HashSet::from([Prefix::V4(row(4))]));
    (manager, peers, writers)
}

/// The restarted member's denials are those of its new session only, so the
/// next policy move of its group has nothing to refuse.
#[test]
fn a_denied_row_gone_during_a_restart_leaves_the_next_policy_move_clean() {
    let (old, new) = (policy(OLD, 200, "export"), policy(NEW, 200, "export"));
    let (mut manager, peers, _writers) = denied_row_leaves_during_a_restart(&old);
    prepare_table(&mut manager, peers[0], &new);
    assert_eq!(transition(&mut manager, &peers, &new), Ok(()));
}

#[test]
fn a_denied_row_that_returns_after_a_restart_is_reported_again() {
    let policy = policy(OLD, 200, "export");
    let (mut manager, peers, _writers) = denied_row_leaves_during_a_restart(&policy);
    let mut events = manager.route_events_tx.subscribe();
    tagged_row(&mut manager, 4, vec![DENY]);
    let mut denied = Vec::new();
    while let Ok(event) = events.try_recv() {
        if event.event_type == RouteEventType::PolicyFiltered {
            denied.push((event.prefix, event.target_peer));
        }
    }
    denied.sort_unstable();
    let expected = peers
        .iter()
        .map(|peer| (Prefix::V4(row(4)), Some(peer.addr())));
    assert_eq!(denied, expected.collect::<Vec<_>>());
}

/// A clean transition copies the source's denials from the clients' records.
/// While the records of the previous reload are still written in pages, it is
/// refused, and the authoritative reload that replaces it ends with the
/// routes and records of a clean transition that came later.
#[test]
fn a_clean_transition_waits_for_the_denial_records() {
    const ROWS: u32 = 64;
    let (old, denying, next) = (
        one_prefix_chain(OLD),
        policy(OLD, 3, "export"),
        policy(NEW, 3, "export"),
    );
    let run = |early: bool| {
        crate::loc_rib::TEST_PAGE_ROWS.set(8);
        let (mut manager, peers, mut writers) =
            direct_clean_transition_fixture(&old, 3, 0, None, None);
        manager.advance_pending_initial_registration();
        let tags = |index| if index % 2 == 1 { vec![DENY] } else { vec![] };
        let rows = (0..ROWS).map(|index| tagged_route(index, tags(index)));
        churn_fixture_source(&mut manager, rows.collect(), vec![]);
        let mut wires = vec![BTreeMap::new(); peers.len()];
        let mut read = |writers: &mut [mpsc::Receiver<OutboundRouteUpdate>]| {
            for (writer, wire) in writers.iter_mut().zip(&mut wires) {
                for (announced, withdrawn, _) in envelopes(writer) {
                    wire.extend(announced);
                    wire.retain(|key, _| !withdrawn.contains(key));
                }
            }
        };
        read(&mut writers);
        authoritative(&mut manager, &peers, &denying);
        assert!(manager.denial_record_pending(peers[2]));
        while !early && manager.advance_denial_records() {}
        prepare_table(&mut manager, peers[0], &next);
        let outcome = transition(&mut manager, &peers, &next);
        if early {
            assert_eq!(outcome, Err(PacedFallbackCause::InventoryRejected));
            authoritative(&mut manager, &peers, &next);
        } else {
            assert_eq!(outcome, Ok(()));
        }
        while manager.advance_denial_records() {}
        read(&mut writers);
        let records: Vec<_> = peers
            .iter()
            .map(|&peer| rejected_identities(&manager, peer))
            .collect();
        assert!(
            records
                .iter()
                .all(|record| record.len() == ROWS as usize / 2)
        );
        assert!(wires.iter().all(|wire| wire.len() == ROWS as usize / 2));
        assert_eq!(wires[0][&(Prefix::V4(row(0)), 0)].3, [NEW]);
        (records, wires)
    };
    assert_eq!(run(true), run(false));
}
