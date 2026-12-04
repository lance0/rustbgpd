use super::super::update_groups::{
    community_chain, start_clean_transition, step_parked_transition,
};
use super::*;
use crate::update::ExportPolicyCohortOutcome;

/// Two rows: `0:RS` suppresses one for every member, so each install charges
/// a full test route slice (one visit). The other must reach every member.
fn commit_polls(size: usize, budget: Duration) -> usize {
    const OLD: u32 = 0xFC00_0001;
    const NEW: u32 = 0xFC00_0011;
    let (_tx, mut manager) = manager();
    manager.paced_elapsed_for_test = Some(Duration::ZERO);
    let peers: Vec<_> = (0..size).map(member).collect();
    let mut receivers = members(&mut manager, size, true, Some(&community_chain(OLD)));
    let source = manager.grouped_member_of(peers[0]).unwrap();
    let mut update = routes_from(external(), 0, 1, 2);
    let RibUpdate::RoutesReceived { announced, .. } = &mut update else {
        unreachable!()
    };
    AttrSet::edit(&mut announced[0].attributes, |attrs| {
        attrs.push(PathAttribute::Communities(vec![RS_AS]));
    });
    manager.handle_update(update);
    drain_route_chunks(&mut manager);

    let check_wire = |receivers: &mut [mpsc::Receiver<OutboundRouteUpdate>], tag| {
        for (index, rx) in receivers.iter_mut().enumerate() {
            let mut delivered = Vec::new();
            while let Ok(update) = rx.try_recv() {
                for (row, route) in update.announce.iter().enumerate() {
                    if update.announces(row) {
                        assert!(route.communities().contains(&tag), "member {index}");
                        delivered.push(route.prefix);
                    }
                }
            }
            assert_eq!(delivered, [Prefix::V4(prefix(1, 1))], "member {index}");
        }
    };
    check_wire(&mut receivers, OLD);

    let mut response = start_clean_transition(&mut manager, &peers, &community_chain(NEW));
    while manager
        .pending_clean_policy_transition
        .as_ref()
        .unwrap()
        .phase_name()
        != "commit"
    {
        assert_eq!(step_parked_transition(&mut manager).1, "continue");
    }
    manager.flush_poll_budget = budget;
    let due = tokio::time::Instant::now();
    manager.service_deadline = Some(due);
    let mut polls = 0;
    loop {
        polls += 1;
        let (kind, outcome) = step_parked_transition(&mut manager);
        assert_eq!(kind, "commit");
        assert_eq!(manager.service_deadline, Some(due), "service is still owed");
        if outcome == "committed" {
            break;
        }
        assert_eq!(outcome, "continue");
        assert!(polls < size, "commit did not progress at K={size}");
    }
    assert_eq!(
        response.try_recv().unwrap(),
        Ok(ExportPolicyCohortOutcome::Committed)
    );
    let destination = manager.grouped_member_of(peers[0]).unwrap();
    assert_ne!(destination, source);
    for peer in peers {
        assert_eq!(manager.grouped_member_of(peer), Some(destination));
    }
    check_wire(&mut receivers, NEW);
    polls
}

#[test]
fn light_members_share_a_commit_poll_despite_due_service() {
    // This counts polls, not milliseconds. Leave ample headroom on slow hosts.
    let polls = [SMALL, LARGE].map(|size| commit_polls(size, Duration::from_secs(60)));
    assert_eq!(polls, [1, 1], "commit polls at K={SMALL},{LARGE}");
}

#[test]
fn spent_budget_parks_between_light_member_strides() {
    let polls = [SMALL, LARGE].map(|size| commit_polls(size, Duration::ZERO));
    assert_eq!(polls, [SMALL, LARGE], "one charged member per poll");
}

/// With no RS install visits, eight members fit a work-count stride. The
/// production budget must still cut it short after the fifth 6 ms member.
#[test]
fn positive_budget_ends_inside_a_light_member_stride() {
    use super::super::update_groups::direct_clean_transition_manager;

    // At K=10 the last member crosses the budget too: settlement gets its
    // own fenced poll, without another wire delivery or an early reply.
    for (size, expected) in [
        (SMALL, &[5, 3][..]),
        (LARGE, &[5, 5, 5, 5, 5, 5, 2][..]),
        (10, &[5, 5, 0][..]),
    ] {
        let (mut manager, peers, mut receivers) = direct_clean_transition_manager(size, 1, None);
        let mut response = start_clean_transition(&mut manager, &peers, &community_chain(42));
        while manager
            .pending_clean_policy_transition
            .as_ref()
            .unwrap()
            .commit_cursor()
            .is_none()
        {
            assert_eq!(step_parked_transition(&mut manager).1, "continue");
        }
        manager.flush_poll_budget = crate::manager::FLUSH_POLL_BUDGET;
        manager.commit_member_cost_for_test = Some(Duration::from_millis(6));
        manager.service_deadline = Some(tokio::time::Instant::now());
        for (index, &count) in expected.iter().enumerate() {
            let last = index + 1 == expected.len();
            assert_eq!(
                step_parked_transition(&mut manager),
                ("commit", if last { "committed" } else { "continue" })
            );
            let delivered = receivers
                .iter_mut()
                .filter_map(|rx| rx.try_recv().ok())
                .count();
            assert_eq!(delivered, count, "K={size}, commit poll {index}");
            if !last {
                assert!(!manager.offer_paced_service(), "commit is still fenced");
                assert_eq!(
                    response.try_recv(),
                    Err(oneshot::error::TryRecvError::Empty)
                );
            }
        }
        assert_eq!(
            response.try_recv().unwrap(),
            Ok(ExportPolicyCohortOutcome::Committed)
        );
    }
}
