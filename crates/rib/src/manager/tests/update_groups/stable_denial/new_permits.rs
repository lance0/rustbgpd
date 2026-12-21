//! A filter edit releases one or more denials without withdrawing an old winner.
use super::*;
use crate::manager::tests::outbound_prefix_limits::{apply, limit_config, prepare};

/// Ten terms: row 3 stays denied, up to eight other /24s are released.
fn filter(additions: u8) -> PolicyChain {
    let mut terms = community_chain(OLD).policies;
    terms[0].name = Some("export".into());
    let entries = &mut terms[0].policy.entries;
    entries.splice(
        0..0,
        (0..9).map(|i| {
            if i <= additions {
                deny_statement(fixture_prefix(3 + i))
            } else {
                deny_tagged(DENY + u32::from(i))
            }
        }),
    );
    PolicyChain::from_named(terms)
}

pub(super) fn keys(additions: usize) -> Vec<(Prefix, u32)> {
    (4..4 + u32::try_from(additions).unwrap())
        .map(|i| (Prefix::V4(row(i)), 0))
        .collect()
}

#[tokio::test]
async fn one_new_permit_stages_once() {
    check_denial_work(filter(1), filter(0), 1, 0).await;
}

#[tokio::test]
async fn several_new_permits_stage_once() {
    check_denial_work(filter(4), filter(0), 4, 0).await;
}

#[test]
fn full_writer_refuses_before_any_member_moves() {
    check_full_writer(&filter(1), &filter(0));
}

#[test]
fn complete_old_admission_does_not_authorize_an_addition_over_the_limit() {
    let (old, new) = (filter(1), filter(0));
    let (mut manager, peers, mut writers) =
        direct_clean_transition_fixture(&old, 4, 12, None, Some(RS_ASN));
    let limited = peers[2];
    prepare(
        &mut manager,
        1,
        limit_config(&[(limited, Some(10), None)], &[]),
    )
    .unwrap();
    apply(&mut manager, 1, true).unwrap();
    assert!(manager.clean_admission_complete(limited));
    assert_eq!(
        manager.grouped_advertised_routes(limited).unwrap().len(),
        10
    );
    let source = manager.grouped_member_of(limited);
    prepare_table(&mut manager, peers[0], &new);
    assert_eq!(
        transition(&mut manager, &peers, &new),
        Err(PacedFallbackCause::IneligibleShape)
    );
    for (&peer, writer) in peers.iter().zip(&mut writers) {
        assert_eq!(manager.grouped_member_of(peer), source);
        assert_eq!(envelopes(writer), []);
        assert_eq!(rejected_identities(&manager, peer).len(), 2);
    }
}

#[test]
fn new_permits_stop_at_one_production_slice() {
    let bound = u32::try_from(crate::manager::POLICY_TRANSITION_PRODUCTION_ROUTE_SLICE).unwrap();
    for count in [bound, bound + 1] {
        let (old, new) = (policy(OLD, 3, "export"), one_prefix_chain(OLD));
        let (mut manager, peers, mut writers) =
            direct_clean_transition_fixture(&old, 2, 0, None, Some(RS_ASN));
        churn_fixture_source(
            &mut manager,
            (0..count).map(|i| tagged_route(i, vec![DENY])).collect(),
            vec![],
        );
        prepare_table(&mut manager, peers[0], &new);
        let result = transition(&mut manager, &peers, &new);
        if count == bound {
            assert_eq!(result, Ok(()));
            for writer in &mut writers {
                let sent = envelopes(writer);
                assert_eq!(sent.len(), 1);
                assert_eq!(sent[0].0.len(), count as usize);
            }
        } else {
            assert_eq!(result, Err(PacedFallbackCause::InventoryRejected));
            assert!(writers.iter_mut().all(|writer| writer.try_recv().is_err()));
        }
    }
}

#[test]
fn exchange_all_releases_at_the_cap_before_counting_replacements() {
    let bound = u32::try_from(crate::manager::POLICY_TRANSITION_PRODUCTION_ROUTE_SLICE).unwrap();
    let (old, new) = (policy(OLD, 3, "export"), one_prefix_chain(OLD));
    for (exchange, limited) in [(false, false), (true, false), (true, true)] {
        let (mut manager, peers, mut writers) =
            direct_clean_transition_fixture(&old, 2, 0, None, Some(RS_ASN));
        // Start with one page admitted and one page denied. Neither set
        // includes the fixture's special prefix 3.
        let admitted = 4..4 + bound;
        let prior = admitted.end..admitted.end + bound;
        let next = prior.end..prior.end + bound;
        churn_fixture_source(
            &mut manager,
            admitted
                .map(|i| tagged_route(i, vec![TAGS[0]]))
                .chain(prior.clone().map(|i| tagged_route(i, vec![DENY])))
                .collect(),
            vec![],
        );
        discard(&mut writers);
        if limited {
            prepare(
                &mut manager,
                1,
                limit_config(&[(peers[1], Some(bound), None)], &[]),
            )
            .unwrap();
            apply(&mut manager, 1, true).unwrap();
            assert!(manager.clean_admission_complete(peers[1]));
            assert_eq!(
                manager.grouped_advertised_routes(peers[1]).unwrap().len(),
                bound as usize
            );
        }
        let (source, dest) = complete_prestage(&mut manager, peers[0], &new);
        if exchange {
            churn_fixture_source(
                &mut manager,
                next.clone().map(|i| tagged_route(i, vec![DENY])).collect(),
                prior.clone().map(|i| Prefix::V4(row(i))).collect(),
            );
        }
        let logged = manager.group_ribs[&dest]
            .inventory_log
            .as_ref()
            .unwrap()
            .len();
        assert_eq!(logged, if exchange { 2 * bound as usize } else { 0 });
        assert!(writers.iter().all(mpsc::Receiver::is_empty));
        let result = transition(&mut manager, &peers, &new);
        if limited {
            // The inventory must pass. Only member admission can refuse the
            // changed key set and hand it to the authoritative limiter.
            assert_eq!(result, Err(PacedFallbackCause::IneligibleShape));
            assert!(
                peers
                    .iter()
                    .all(|&p| manager.grouped_member_of(p) == Some(source))
            );
            assert!(writers.iter().all(mpsc::Receiver::is_empty));
        } else {
            assert_eq!(result, Ok(()));
            let expected: BTreeSet<_> = (if exchange { next } else { prior })
                .map(|i| (Prefix::V4(row(i)), 0))
                .collect();
            for writer in &mut writers {
                let sent = envelopes(writer);
                assert_eq!(sent.len(), 1);
                assert_eq!(sent[0].0.keys().copied().collect::<BTreeSet<_>>(), expected);
                assert!(sent[0].1.is_empty());
            }
        }
    }
}

#[test]
fn already_ineligible_addition_rejects_on_first_inventory_poll_without_repair() {
    use crate::manager::distribution::CleanPolicyTransitionAdvance;

    let limit = u32::try_from(crate::manager::POLICY_TRANSITION_PRODUCTION_ROUTE_SLICE).unwrap();
    let old = policy(OLD, 3, "export");
    let new = community_chain(NEW);
    let (mut manager, peers, mut writers) =
        direct_clean_transition_fixture(&old, 8, 0, None, Some(RS_ASN));
    churn_fixture_source(&mut manager, vec![tagged_route(4, vec![TAGS[0]])], vec![]);
    discard(&mut writers);
    let (source, _) = complete_prestage(&mut manager, peers[0], &new);
    let saved = manager.prestaged_inventory.as_ref().unwrap().announce.len();
    assert!(saved > 0);
    // One more than the production slice, denied by the old policy and
    // permitted by the new one: the frozen table-size gap already rejects.
    let rows = (5..=5 + limit)
        .map(|i| tagged_route(i, vec![DENY]))
        .collect();
    churn_fixture_source(&mut manager, rows, vec![]);

    let _reply = start_clean_transition(&mut manager, &peers, &new);
    let mut pending = manager.pending_clean_policy_transition.take().unwrap();
    let mut polls = 0;
    let mut processed = 0;
    let mut appended = 0;
    loop {
        polls += usize::from(pending.in_build_inventory());
        let step = manager.advance_clean_policy_transition(pending);
        if let Some(inventory) = &manager.prestaged_inventory {
            processed = processed.max(inventory.repair_keys());
            appended = appended.max(inventory.announce.len().saturating_sub(saved));
        }
        match step {
            CleanPolicyTransitionAdvance::Continue(next) => pending = next,
            CleanPolicyTransitionAdvance::Fallback(mut failed, cause) => {
                assert_eq!(cause, PacedFallbackCause::InventoryRejected);
                failed.discard_uncommitted_transition(&mut manager).unwrap();
                break;
            }
            CleanPolicyTransitionAdvance::Committed(_) => panic!("over-limit reload committed"),
        }
    }
    assert!(
        writers.iter().all(mpsc::Receiver::is_empty),
        "the rejected pair must not write to members"
    );
    assert!(
        peers
            .iter()
            .all(|&p| manager.grouped_member_of(p) == Some(source)),
        "the rejected pair must not move members"
    );
    drain_retirement(&mut manager);
    assert!(
        polls == 1 && processed == 0 && appended == 0,
        "ineligible pair: {polls} inventory polls, {processed} dirty keys, {appended} appended rows"
    );
}

#[test]
fn rejected_repair_retires_over_limit_payload_in_pages() {
    check_rejected_repair(false);
}

#[test]
fn rejected_repair_retires_control_drift_payload_in_pages() {
    check_rejected_repair(true);
}

fn check_rejected_repair(drift: bool) {
    use crate::loc_rib::REGISTRATION_PAGE_SIZE as PAGE;

    let limit = u32::try_from(crate::manager::POLICY_TRANSITION_PRODUCTION_ROUTE_SLICE).unwrap();
    for members in [8, 32] {
        let old = policy(OLD, 3, "export");
        let new = community_chain(NEW);
        let (mut manager, peers, mut writers) =
            direct_clean_transition_fixture(&old, members, 0, None, Some(RS_ASN));
        // Distinct attributes let us count released payload references,
        // independently of any work charged for the detached group.
        let end = 4 + u32::try_from(2 * PAGE).unwrap();
        for start in (4..end).step_by(256) {
            let rows = (start..(start + 256).min(end))
                .map(|i| tagged_route(i, vec![0xFDE9_0000 + i]))
                .collect();
            churn_fixture_source(&mut manager, rows, vec![]);
            discard(&mut writers);
        }
        let (source, dest) = complete_prestage(&mut manager, peers[0], &new);
        let saved = &manager.prestaged_inventory.as_ref().unwrap().announce;
        assert_eq!(saved.len(), 2 * PAGE);
        let attrs: Vec<_> = saved
            .iter()
            .map(|r| Arc::downgrade(&r.attributes))
            .collect();
        let cause = if drift {
            // One failed row is removed during compaction. The remaining
            // rows must not move into a builder just to be dropped.
            let key = (saved.last().unwrap().prefix, 0);
            let group = manager.group_ribs.get_mut(&source).unwrap();
            group.set_source_attrs_for_test(
                key,
                AttrSet::new(vec![PathAttribute::Communities(vec![65_000])]),
            );
            group.inventory_log.as_mut().unwrap().insert(key, None);
            PacedFallbackCause::RsControlChanged
        } else {
            let rows = (end..=end + limit)
                .map(|i| tagged_route(i, vec![DENY]))
                .collect();
            churn_fixture_source(&mut manager, rows, vec![]);
            PacedFallbackCause::InventoryRejected
        };
        let refs = || {
            attrs
                .iter()
                .map(std::sync::Weak::strong_count)
                .sum::<usize>()
        };
        let before = refs();
        assert_eq!(transition(&mut manager, &peers, &new), Err(cause));
        assert_eq!(before - refs(), usize::from(drift), "fallback: {cause:?}");
        assert!(writers.iter().all(mpsc::Receiver::is_empty));
        assert!(
            peers
                .iter()
                .all(|&p| manager.grouped_member_of(p) == Some(source))
        );
        assert!(!manager.group_ribs.contains_key(&dest));
        assert!(manager.group_ribs[&source].inventory_log.is_none());
        // An over-limit pair never appended a suffix. In both cases the
        // first retirement page releases saved payload references.
        let remaining = refs();
        assert_eq!(manager.advance_optional_destination_retirement(), PAGE);
        assert_eq!(remaining - refs(), PAGE);
        drain_retirement(&mut manager);
        assert!(before - refs() >= 2 * PAGE);
    }
}

#[test]
fn encoder_rejects_a_newly_permitted_row_before_commit() {
    let (old, new) = (filter(1), filter(0));
    let (mut manager, peers, mut writers) =
        direct_clean_transition_fixture(&old, 4, 12, None, Some(RS_ASN));
    prepare_table(&mut manager, peers[0], &new);
    let encoder = crate::manager::tests::exportability::MockExactExportEncoder::accepting(9);
    let key = crate::update::ExactExportKey::Unicast(Prefix::V4(row(4)), 0);
    encoder.set_profile(9, [key.clone()]);
    manager
        .peer_export_encoders
        .insert(peers[3], encoder.clone());
    assert_eq!(
        transition(&mut manager, &peers, &new),
        Err(PacedFallbackCause::ExactExport)
    );
    assert!(encoder.probed().contains(&key));
    assert!(writers.iter_mut().all(|writer| writer.try_recv().is_err()));
    for peer in peers {
        assert_eq!(rejected_identities(&manager, peer).len(), 2);
    }
}

#[test]
fn history_must_match_old_even_when_the_last_denial_goes_away() {
    assert_refused_before_emission(
        (&filter(0), &community_chain(OLD)),
        "missing history",
        |manager, peers| {
            manager.policy_filtered_routes.remove(&peers[1]);
        },
    );
}

#[test]
fn inbound_path_is_not_the_zero_outbound_path() {
    let (old, new) = (filter(1), filter(0));
    let (mut manager, peers, mut writers) =
        direct_clean_transition_fixture(&old, 4, 0, None, Some(RS_ASN));
    let mut route = tagged_route(4, vec![TAGS[0]]);
    route.path_id = 17;
    churn_fixture_source(&mut manager, vec![route], vec![]);
    prepare_table(&mut manager, peers[0], &new);
    assert_eq!(transition(&mut manager, &peers, &new), Ok(()));
    for (&peer, writer) in peers.iter().zip(&mut writers) {
        let sent = envelopes(writer);
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].0.keys().copied().collect::<Vec<_>>(), keys(1));
        assert!(!manager.policy_filtered_routes.contains_key(&peer));
    }
}

#[derive(Clone, Copy, Debug)]
enum Churn {
    None,
    Before,
    Seam,
}

pub(super) fn change() -> RibUpdate {
    RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(OVERLAP_SOURCE),
        announced: vec![tagged_route(6, vec![TAGS[1]])],
        withdrawn: vec![(Prefix::V4(row(7)), 0)],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    }
}

pub(super) fn commit_with_seam(manager: &mut RibManager, peers: &[PeerId], new: &PolicyChain) {
    let (tx, rx) = mpsc::channel(1);
    manager.rx = rx;
    let mut reply = start_clean_transition(manager, peers, new);
    while manager
        .pending_clean_policy_transition
        .as_ref()
        .unwrap()
        .sealed_pair()
        .is_none()
    {
        assert_eq!(step_parked_transition(manager).1, "continue");
    }
    tx.try_send(change()).unwrap();
    assert!(manager.admit_clean_transition_seam());
    while manager.pending_clean_policy_transition.is_some() {
        assert_ne!(step_parked_transition(manager).1, "fallback");
    }
    assert_eq!(
        reply.try_recv().unwrap(),
        Ok(crate::update::ExportPolicyCohortOutcome::Committed)
    );
}

#[test]
fn compare_prepared_and_fenced_to_authoritative() {
    for churn in [Churn::None, Churn::Before, Churn::Seam] {
        compare(churn);
    }
}

fn compare(churn: Churn) {
    let (old, new) = (filter(4), filter(0));
    let mut results = Vec::new();
    for path in ["authoritative", "prepared", "fenced"] {
        let (mut manager, peers, mut writers) =
            direct_clean_transition_fixture(&old, 4, 12, None, Some(RS_ASN));
        changed_source(&mut manager, peers[0], 4);
        tagged_row(&mut manager, 5, vec![65_000]); // 0:65000 suppresses every fixture member.
        if path == "prepared" {
            prepare_table(&mut manager, peers[0], &new);
        }
        if matches!(churn, Churn::Before) {
            manager.handle_update(change());
            while manager.process_next_route_chunk() {}
        }
        discard(&mut writers);
        let event = manager.next_route_event_id;
        let fenced_rows = || {
            group_work()
                .get("fenced_inventory_rows")
                .copied()
                .unwrap_or(0)
        };
        let before = fenced_rows();
        if path == "authoritative" {
            authoritative(&mut manager, &peers, &new);
            if matches!(churn, Churn::Seam) {
                manager.handle_update(change());
                while manager.process_next_route_chunk() {}
            }
        } else if matches!(churn, Churn::Seam) {
            commit_with_seam(&mut manager, &peers, &new);
        } else {
            assert_eq!(
                transition(&mut manager, &peers, &new),
                Ok(()),
                "{path} {churn:?}"
            );
        }
        assert_eq!(fenced_rows() > before, path == "fenced", "{path} {churn:?}");
        // A seam UPDATE changes the Loc-RIB even while the pair is sealed.
        // Neither releasing the denials nor catching up may re-emit one.
        let mut events: Vec<_> = manager
            .route_event_history
            .iter()
            .filter(|e| e.event_id >= event)
            .map(|e| (e.prefix, e.event_type))
            .collect();
        events.sort_unstable();
        if matches!(churn, Churn::Seam) {
            use crate::event::RouteEventType::{BestChanged, Withdrawn};
            assert_eq!(
                events,
                [
                    (Prefix::V4(row(6)), BestChanged),
                    (Prefix::V4(row(7)), Withdrawn)
                ],
                "{path}"
            );
        } else {
            assert_eq!(events, [], "{path} {churn:?}");
        }
        let mut members = Vec::new();
        for (&peer, writer) in peers.iter().zip(&mut writers) {
            let sent: Vec<_> = envelopes(writer)
                .into_iter()
                .filter(|(rows, gone, eor)| !rows.is_empty() || !gone.is_empty() || !eor.is_empty())
                .collect();
            let advertised: BTreeMap<_, _> = manager
                .grouped_advertised_routes(peer)
                .unwrap()
                .into_iter()
                .map(|r| ((r.prefix, r.path_id), (r.peer, r.next_hop, r.attributes)))
                .collect();
            let history = rejected_identities(&manager, peer);
            assert_eq!(history.len(), 1);
            assert_eq!(history.iter().next().unwrap().prefix, Prefix::V4(row(3)));
            assert_eq!(
                advertised.contains_key(&(Prefix::V4(row(4)), 0)),
                peer != peers[0]
            );
            assert!(!advertised.contains_key(&(Prefix::V4(row(5)), 0)));
            assert_eq!(
                advertised.contains_key(&(Prefix::V4(row(7)), 0)),
                matches!(churn, Churn::None)
            );
            assert!(
                sent.iter()
                    .all(|(rows, _, _)| !rows.contains_key(&(Prefix::V4(row(5)), 0)))
            );
            members.push((
                sent,
                advertised,
                history,
                manager.export_policy_counters[&peer].snapshot(),
                export_count(&manager, peer, "deny", "export"),
                export_count(&manager, peer, "permit", "chain_default_permit"),
            ));
        }
        results.push(members);
    }
    assert_eq!(results[1], results[0], "prepared {churn:?}");
    assert_eq!(results[2], results[0], "fenced {churn:?}");
}
