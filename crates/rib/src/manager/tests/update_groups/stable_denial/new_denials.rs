//! A single-best filter edit withdraws old advertisements, with or without additions.
use super::*;
use crate::manager::tests::outbound_prefix_limits::{apply, limit_config, prepare};

/// Ten terms: deny the given /24s, pad with community matches, tag the rest.
fn filter(denied: std::ops::Range<u8>) -> PolicyChain {
    let mut terms = community_chain(OLD).policies;
    terms[0].name = Some("export".into());
    let guards = denied
        .map(|i| deny_statement(fixture_prefix(i)))
        .chain((0..).map(|i| deny_tagged(DENY + i)))
        .take(9);
    terms[0].policy.entries.splice(0..0, guards);
    PolicyChain::from_named(terms)
}

#[tokio::test]
async fn swap_one_denied_prefix() {
    check_denial_work(filter(4..5), filter(8..9), 1, 1).await;
}

#[tokio::test]
async fn release_two_and_deny_four() {
    check_denial_work(filter(4..6), filter(8..12), 2, 4).await;
}

#[tokio::test]
async fn withdraw_without_announcements() {
    check_denial_work(filter(4..4), filter(8..12), 0, 4).await;
}

#[test]
fn both_directions_share_one_slice() {
    let bound = u32::try_from(crate::manager::POLICY_TRANSITION_PRODUCTION_ROUTE_SLICE).unwrap();
    for count in [bound + 1, bound] {
        let chain = |tag| {
            let mut terms = community_chain(OLD).policies;
            terms[0].policy.entries.insert(0, deny_tagged(tag));
            PolicyChain::from_named(terms)
        };
        let (old, new) = (chain(TAGS[0]), chain(TAGS[1]));
        let (mut manager, peers, mut writers) =
            direct_clean_transition_fixture(&old, 2, 0, None, Some(RS_ASN));
        let rows = (0..count)
            .map(|i| tagged_route(i, vec![TAGS[usize::from(i >= bound / 2)]]))
            .collect();
        churn_fixture_source(&mut manager, rows, vec![]);
        discard(&mut writers);
        prepare_table(&mut manager, peers[0], &new);
        let result = transition(&mut manager, &peers, &new);
        if count > bound {
            assert_eq!(result, Err(PacedFallbackCause::InventoryRejected));
            assert!(writers.iter_mut().all(|writer| writer.try_recv().is_err()));
        } else {
            assert_eq!(result, Ok(()));
            for writer in &mut writers {
                let sent = envelopes(writer);
                assert_eq!(sent.len(), 2);
                assert_eq!(sent[0].0.len(), bound as usize / 2);
                assert_eq!(sent[1].1.len(), bound as usize / 2);
            }
        }
    }
}

#[test]
fn withdrawal_reservation_precedes_every_install() {
    check_full_writer(&filter(4..4), &filter(8..9));
    let (old, new) = (filter(4..5), filter(8..9));
    let (mut manager, peers, mut writers) =
        direct_clean_transition_fixture(&old, 4, 12, None, Some(RS_ASN));
    let (source, _) = complete_prestage(&mut manager, peers[0], &new);
    let last = manager.outbound_peers[&peers[3]].clone();
    let _held = last.try_reserve_many(last.capacity() - 1).unwrap();
    let event = manager.next_route_event_id;
    assert_eq!(
        transition(&mut manager, &peers, &new),
        Err(PacedFallbackCause::WriterUnavailable)
    );
    assert_eq!(manager.next_route_event_id, event);
    for (&peer, writer) in peers.iter().zip(&mut writers) {
        assert_eq!(manager.grouped_member_of(peer), Some(source));
        assert_eq!(envelopes(writer), []);
        assert_eq!(
            rejected_identities(&manager, peer)
                .iter()
                .next()
                .unwrap()
                .prefix,
            Prefix::V4(row(4))
        );
    }
}

#[test]
fn withdrawal_only_validates_the_writer_generation() {
    let (old, new) = (filter(4..4), filter(8..9));
    let (mut manager, peers, mut writers) =
        direct_clean_transition_fixture(&old, 4, 12, None, Some(RS_ASN));
    let (source, _) = complete_prestage(&mut manager, peers[0], &new);
    manager.peer_export_encoders.insert(
        peers[3],
        Arc::new(CohortExactEncoder {
            owner: 4,
            profile: 42,
            max_len: 65_535,
            generation: AtomicUsize::new(0),
            advance_generation: true,
            probes: Arc::default(),
            reuses: Arc::default(),
        }),
    );
    assert_eq!(
        transition(&mut manager, &peers, &new),
        Err(PacedFallbackCause::SourceChanged)
    );
    for (&peer, writer) in peers.iter().zip(&mut writers) {
        assert_eq!(manager.grouped_member_of(peer), Some(source));
        assert_eq!(envelopes(writer), []);
        assert_eq!(writer.capacity(), writer.max_capacity());
        assert!(rejected_identities(&manager, peer).is_empty());
    }
}

#[test]
fn first_denial_must_not_be_hidden_by_stale_history() {
    assert_refused_before_emission(
        (&filter(4..4), &filter(8..9)),
        "stale history",
        |manager, peers| {
            let prefix = Prefix::V4(row(8));
            let key = PolicyFilteredRouteKey {
                prefix,
                path_id: 0,
                source_peer: peer_v4(OVERLAP_SOURCE),
                target_peer: peers[2],
            };
            manager
                .policy_filtered_routes
                .insert(peers[2], [(prefix, One(key))].into());
        },
    );
}

#[test]
fn changing_keys_requires_fresh_limit_admission_even_for_a_shrink() {
    for old in [filter(4..4), filter(4..5)] {
        let new = filter(8..9);
        let (mut manager, peers, mut writers) =
            direct_clean_transition_fixture(&old, 4, 12, None, Some(RS_ASN));
        let limited = peers[2];
        prepare(
            &mut manager,
            1,
            limit_config(&[(limited, Some(12), None)], &[]),
        )
        .unwrap();
        apply(&mut manager, 1, true).unwrap();
        assert!(manager.clean_admission_complete(limited));
        let (source, _) = complete_prestage(&mut manager, peers[0], &new);
        assert_eq!(
            transition(&mut manager, &peers, &new),
            Err(PacedFallbackCause::IneligibleShape)
        );
        for (&peer, writer) in peers.iter().zip(&mut writers) {
            assert_eq!(manager.grouped_member_of(peer), Some(source));
            assert_eq!(envelopes(writer), []);
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Edit {
    Swap,
    Before,
    Seam,
    NoAdvertise,
}

#[test]
fn withdrawals_match_authoritative_exports() {
    for edit in [Edit::Swap, Edit::Before, Edit::Seam, Edit::NoAdvertise] {
        compare(edit);
    }
}

fn compare(edit: Edit) {
    let old = filter(4..6);
    let mut terms = filter(6..10).policies;
    terms[0].name = Some("revised".into());
    if edit == Edit::NoAdvertise {
        let first = &mut terms[0].policy.entries[0];
        first.action = PolicyAction::Permit;
        first
            .modifications
            .communities_add
            .push(rustbgpd_wire::COMMUNITY_NO_ADVERTISE);
    }
    let new = PolicyChain::from_named(terms);
    let mut results = Vec::new();
    for path in ["authoritative", "prepared", "fenced"] {
        let (mut manager, peers, mut writers) =
            direct_clean_transition_fixture(&old, 4, 12, None, Some(RS_ASN));
        changed_source(&mut manager, peers[0], 8);
        tagged_row(&mut manager, 9, vec![65_000]); // 0:65000 was suppressed on every socket.
        if path == "prepared" {
            complete_prestage(&mut manager, peers[0], &new);
        }
        if edit == Edit::Before {
            manager.handle_update(new_permits::change());
            while manager.process_next_route_chunk() {}
        }
        discard(&mut writers);
        let event = manager.next_route_event_id;
        if path == "authoritative" {
            authoritative(&mut manager, &peers, &new);
            if edit == Edit::Seam {
                manager.handle_update(new_permits::change());
                while manager.process_next_route_chunk() {}
            }
        } else if edit == Edit::Seam {
            new_permits::commit_with_seam(&mut manager, &peers, &new);
        } else {
            assert_eq!(
                transition(&mut manager, &peers, &new),
                Ok(()),
                "{path} {edit:?}"
            );
        }
        let mut events: Vec<_> = manager
            .route_event_history
            .iter()
            .filter(|e| e.event_id >= event)
            .map(|e| (e.event_type, e.prefix, e.peer, e.target_peer, e.path_id))
            .collect();
        events.sort_unstable();
        let mut members = vec![];
        for (&peer, writer) in peers.iter().zip(&mut writers) {
            let sent = envelopes(writer);
            let advertised: BTreeMap<_, _> = manager
                .grouped_advertised_routes(peer)
                .unwrap()
                .into_iter()
                .map(|r| ((r.prefix, r.path_id), (r.peer, r.next_hop, r.attributes)))
                .collect();
            let history = rejected_identities(&manager, peer);
            for i in 6..10 {
                let prefix = Prefix::V4(row(i));
                let own = i == 8 && peer == peers[0];
                let present = i != 7 || !matches!(edit, Edit::Before | Edit::Seam);
                assert!(!advertised.contains_key(&(prefix, 0)));
                assert_eq!(history.iter().any(|k| k.prefix == prefix), !own && present);
                let denied = events
                    .iter()
                    .filter(|(kind, p, _, target, _)| {
                        *kind == crate::event::RouteEventType::PolicyFiltered
                            && *p == prefix
                            && *target == Some(peer.addr())
                    })
                    .count();
                assert_eq!(
                    denied,
                    usize::from(!own && (i != 7 || edit != Edit::Before)),
                    "{edit:?} {path} {peer} {i}"
                );
                assert!(sent.iter().all(|s| !s.0.contains_key(&(prefix, 0))));
                let withdrawals = sent.iter().filter(|s| s.1.contains(&(prefix, 0))).count();
                assert_eq!(
                    withdrawals,
                    usize::from(!own && i != 9 && (i != 7 || edit != Edit::Before))
                );
            }
            members.push((
                sent,
                advertised,
                history,
                manager.export_policy_counters[&peer].snapshot(),
                export_count(&manager, peer, "deny", "revised"),
                export_count(&manager, peer, "permit", "revised"),
            ));
        }
        results.push((events, members));
    }
    assert_eq!(results[1], results[0], "prepared {edit:?}");
    assert_eq!(results[2], results[0], "fenced {edit:?}");
}
