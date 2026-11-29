//! The unfenced prestage builds a memberless destination's RFC 7947 control
//! index, so the first rs-control member of a clean commit does not index the
//! whole table inside the fence.

use super::commit_source_retirement::{
    RS_ASN, commit_fenced, one_prefix_chain, rs_fixture, source_route,
};
use super::*;

/// The work-count regression: the first rs-control member indexes no row in
/// the fence at any table size, and installs the prestaged index as built.
#[test]
fn fenced_commit_indexes_no_control_row() {
    for rows in [8_u8, 32] {
        let (mut manager, peers, _receivers) = rs_fixture(2, rows);
        let next = one_prefix_chain(0xFDE8_2102);
        let (_, destination) = complete_prestage(&mut manager, peers[0], &next);
        assert!(
            !manager.group_ribs[&destination].prestaged_rs_index_current(),
            "only the fenced take marks the index exact"
        );
        let fenced = commit_fenced(&mut manager, &peers, &next);
        assert_eq!(
            fenced.get("pcb_rs_index_keys").copied().unwrap_or(0),
            0,
            "{rows} rows: {fenced:?}"
        );
        let group = &manager.group_ribs[&destination];
        assert!(
            !group.prestaged_rs_index_current(),
            "the first member consumed it"
        );
        assert_eq!(
            group.rs_index_rows().len(),
            2,
            "both tagged rows are indexed"
        );
        assert_eq!(group.rs_index_rows(), group.fresh_rs_index_rows());
    }
}

#[derive(Clone, Copy, Debug)]
enum Writer {
    None,
    /// `apply_delta`: a new row carrying the suppression form.
    AnnounceTagged,
    /// `apply_delta`: a tagged row withdrawn.
    WithdrawTagged,
    /// `apply_delta`: an untagged row replaced by a tagged one.
    TagWithChange,
    /// `apply_delta`: a tagged row replaced by an untagged one.
    UntagWithChange,
    /// `commit_rs_transitions`: the staged row is unchanged and only its
    /// source-control input gains the tag.
    TagOnly,
    /// `commit_rs_transitions`: the source-control input loses the tag.
    UntagOnly,
}

fn write(manager: &mut RibManager, writer: Writer) {
    let (announced, withdrawn) = match writer {
        Writer::None => return,
        Writer::AnnounceTagged => (vec![source_route(200, 100, true)], vec![]),
        Writer::WithdrawTagged => (vec![], vec![Prefix::V4(fixture_prefix(1))]),
        Writer::TagWithChange => (vec![source_route(3, 300, true)], vec![]),
        Writer::UntagWithChange => (vec![source_route(2, 300, false)], vec![]),
        Writer::TagOnly => (vec![source_route(4, 100, true)], vec![]),
        Writer::UntagOnly => (vec![source_route(1, 100, false)], vec![]),
    };
    churn_fixture_source(manager, announced, withdrawn);
}

/// The oracle: the control index the prestage walk builds, re-indexed for
/// every logged key at the take, equals a fresh in-fence build of the same
/// table, for churn by each writer that can change an index input, landing
/// both mid-walk and after the walk. The commit then installs it as built.
#[test]
fn prestaged_control_index_matches_fresh_build_under_each_writer() {
    for writer in [
        Writer::None,
        Writer::AnnounceTagged,
        Writer::WithdrawTagged,
        Writer::TagWithChange,
        Writer::UntagWithChange,
        Writer::TagOnly,
        Writer::UntagOnly,
    ] {
        for mid_walk in [true, false] {
            let what = format!("{writer:?}, mid-walk {mid_walk}");
            let (mut manager, peers, _receivers) = rs_fixture(2, 8);
            let next = one_prefix_chain(0xFDE8_2102);
            let source = manager.grouped_member_of(peers[0]).unwrap();
            let (reply, mut response) = oneshot::channel();
            manager.begin_destination_prestage(peers[0], Some(&next), reply);
            let destination = manager
                .pending_destination_prestage
                .as_ref()
                .unwrap()
                .destination;
            // One-route slices: each advance is one walk step.
            let mut walked = 0;
            while manager.pending_destination_prestage.is_some() {
                manager.advance_destination_prestage();
                if manager.prestaged_inventory.is_some() {
                    walked += 1;
                    if mid_walk && walked == 4 {
                        write(&mut manager, writer);
                    }
                }
            }
            response.try_recv().unwrap().unwrap();
            if !mid_walk {
                write(&mut manager, writer);
            }
            let fenced = commit_fenced(&mut manager, &peers, &next);
            assert!(
                fenced.get("pcb_rs_index_keys").copied().unwrap_or(0) <= 2,
                "{what}: only logged keys are re-indexed in the fence: {fenced:?}"
            );
            assert!(!manager.group_ribs.contains_key(&source), "{what}");
            let group = &manager.group_ribs[&destination];
            assert_eq!(group.rs_index_rows(), group.fresh_rs_index_rows(), "{what}");
        }
    }
}

/// A write after the take, or a fallback after it, withdraws the index's
/// claim to be exact: a later first member rebuilds it as before.
#[test]
fn prestaged_control_index_is_invalidated_by_a_later_write_or_a_fallback() {
    let (mut manager, peers, _receivers) = rs_fixture(2, 8);
    let next = one_prefix_chain(0xFDE8_2102);
    let (source, destination) = complete_prestage(&mut manager, peers[0], &next);
    assert!(matches!(
        manager.take_prestaged_transition_inventory(source, destination, &[RS_ASN]),
        super::super::super::update_groups::PrestagedInventoryOutcome::Ready(..)
    ));
    assert!(manager.group_ribs[&destination].prestaged_rs_index_current());
    write(&mut manager, Writer::TagWithChange);
    assert!(!manager.group_ribs[&destination].prestaged_rs_index_current());

    // A Validate fallback after the take: a member's encoder changed owner.
    let (mut manager, peers, _receivers) = rs_fixture(2, 8);
    let (_, destination) = complete_prestage(&mut manager, peers[0], &next);
    let _response = start_clean_transition(&mut manager, &peers, &next);
    while manager
        .pending_clean_policy_transition
        .as_ref()
        .unwrap()
        .poll_kind()
        .as_str()
        != "finalize"
    {
        assert_eq!(step_parked_transition(&mut manager).1, "continue");
    }
    assert!(manager.group_ribs[&destination].prestaged_rs_index_current());
    manager.peer_export_encoders.insert(
        peers[0],
        Arc::new(CohortExactEncoder {
            owner: 99,
            profile: 42,
            max_len: 65_535,
            generation: AtomicUsize::new(0),
            advance_generation: false,
            probes: Arc::new(AtomicUsize::new(0)),
            reuses: Arc::new(AtomicUsize::new(0)),
        }),
    );
    assert_eq!(step_parked_transition(&mut manager).1, "fallback");
    // The fallback discards the memberless destination with its index.
    assert!(!manager.group_ribs.contains_key(&destination));
}
