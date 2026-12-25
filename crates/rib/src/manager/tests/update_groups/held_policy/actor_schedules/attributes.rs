use super::*;
use crate::manager::distribution::HeldPolicyPage;

mod abort;

// One stable, one newly eligible and two alternately denied rows per family.
fn pair(n: u32) -> [Prefix; 2] {
    [
        Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from(0x0a00_0000 + n), 32)),
        Prefix::V6(Ipv6Prefix::new(
            Ipv6Addr::from((0x2001_0db8_7700_u128 << 80) | u128::from(n)),
            128,
        )),
    ]
}

fn rules(tag: u32, denied: u32) -> Policy {
    let [Prefix::V4(v4), v6] = pair(denied) else {
        unreachable!()
    };
    let mut deny_v6 = deny_statement(v4);
    deny_v6.prefix = Some(v6);
    let mut permit = deny_statement(v4);
    permit.prefix = None;
    permit.action = PolicyAction::Permit;
    permit.modifications.communities_add.push(tag);
    Policy {
        entries: vec![deny_statement(v4), deny_v6, permit],
        default_action: PolicyAction::Deny,
    }
}

fn policy(tag: u32, denied: u32) -> PolicyChain {
    PolicyChain::new(vec![rules(tag, denied)])
}

fn source_rows() -> Vec<Route> {
    (0..4)
        .flat_map(pair)
        .map(|p| match p {
            Prefix::V4(p) => make_route(p, SOURCE),
            Prefix::V6(p) => {
                let mut r = make_v6_route(p, Ipv6Addr::LOCALHOST);
                set_peer(&mut r, peer_v4(SOURCE));
                r
            }
        })
        .collect()
}

fn initial_fleet() -> BatchedPcbFleet {
    let (mut fleet, clients) = seed(0, false);
    let initial: Vec<_> = clients[0].routes.keys().map(|k| k.0).collect();
    fleet.manager.handle_update(input(source_rows(), &initial));
    drain_route_chunks(&mut fleet.manager);
    replace(&mut fleet.manager, &fleet.members, &policy(OLD, 3));
    configure(&mut fleet, &[(FIRST, &[FAMILY, V6])]);
    fleet
}

#[derive(Clone, Copy, Debug)]
enum Order {
    Regroup,
    Isolate,
    PrivatePolicy,
    Attach,
    ReleaseBoth,
    Mixed(u32),
}

// Change eligibility, not the desired attributes on these routes.
fn leave_group(m: &mut RibManager, peer: PeerId, order: Order) {
    match order {
        Order::Isolate => m.handle_update(RibUpdate::PeerSlowState {
            peer,
            session_id: 0,
            slow: true,
        }),
        Order::PrivatePolicy => {
            let mut next = rules(NEW, 0);
            let mut other = deny_statement(Ipv4Prefix::new(Ipv4Addr::LOCALHOST, 32));
            other.match_neighbor_set = Some(
                NeighborSetMatch {
                    addresses: vec![],
                    remote_asns: vec![65099],
                    peer_groups: vec![],
                }
                .into(),
            );
            next.entries.insert(0, other);
            m.replace_peer_export_policy_synchronously(peer, Some(PolicyChain::new(vec![next])))
                .unwrap();
        }
        Order::Attach => {
            let (reply, mut rx) = oneshot::channel();
            m.handle_update(RibUpdate::InstallConditionalAdvertisements {
                set: crate::ConditionalAdvertisementSet {
                    definitions: vec![crate::ConditionalAdvertisement {
                        name: Arc::from("backup"),
                        advertise_policy: deny_all_chain(),
                        advertise_if: crate::ConditionalAdvertiseIf::Present,
                        condition_prefixes: vec![rustbgpd_policy::sets::PrefixSetEntry::exact(
                            pair(2)[0],
                        )],
                        condition_policy: None,
                        settle_time: Duration::ZERO,
                        retiring: false,
                    }],
                    attachments: [(peer.addr().into(), vec![Arc::from("backup")])]
                        .into_iter()
                        .collect(),
                },
                prior_gates: std::collections::BTreeMap::new(),
                swapping_datasets: vec![],
                reply,
            });
            rx.try_recv().unwrap();
        }
        _ => unreachable!(),
    }
    assert!(m.grouped_member_of(peer).is_none());
}

fn change_again(
    m: &mut RibManager,
    peer: PeerId,
    open: usize,
    order: Order,
    mut read: impl FnMut(),
) -> (u32, u32) {
    if matches!(order, Order::Isolate | Order::PrivatePolicy | Order::Attach) {
        // OLD ran; the clean member hasn't seen a single new body yet.
        for _ in 0..POLLS {
            if matches!(
                m.held_policy_page(peer, open),
                Some(HeldPolicyPage::Current(_))
            ) {
                break;
            }
            m.advance_unicast_release();
        }
        assert!(matches!(
            m.held_policy_page(peer, open),
            Some(HeldPolicyPage::Current(_))
        ));
        assert!(!m.dirty_peers.contains(&peer));
        leave_group(m, peer, order);
        return (NEW, 0);
    }
    // Same tag, different denials. A snapshot of the first destination
    // would now compare equal on the stable row although the writer has OLD.
    m.replace_peer_export_policy_synchronously(peer, Some(policy(NEW, 1)))
        .unwrap();
    read();
    if matches!(order, Order::ReleaseBoth) {
        m.expire_selection_deferral();
    }
    let Order::Mixed(mut state) = order else {
        return (NEW, 1);
    };
    let mut last = (NEW, 1);
    for _ in 0..6 {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        if state & 1 != 0 && m.unicast_release_runnable() {
            m.advance_unicast_release();
        }
        last = (
            [NEW, OLD, CHANGED][(state >> 12) as usize % 3],
            (state >> 20) % 3,
        );
        let next = policy(last.0, last.1);
        match (state >> 8) % 3 {
            0 => m
                .replace_peer_export_policy_synchronously(peer, Some(next))
                .unwrap(),
            1 => {
                let pending = m
                    .apply_export_policy_replacements_deferring_residual(batch_replacements(
                        &[peer],
                        &next,
                    ))
                    .unwrap();
                finish_paced_replacements(m, pending, &next);
            }
            _ => finish_paced_replacements(m, vec![peer], &next),
        }
        read();
    }
    last
}

fn run(open: (Afi, Safi), capped: bool, order: Order) {
    let mut fleet = initial_fleet();
    let peer = fleet.members[0];
    let m = &mut fleet.manager;
    let (messages, _rx) = waiter(FIRST, 11, &[FAMILY, V6]);
    for message in messages {
        m.handle_update(message);
    }
    for f in [FAMILY, V6] {
        m.owe_eor(peer, f);
    }
    let mut wire = Wire::new();
    let mut markers = [0; 2];
    let mut read = || {
        while let Ok(u) = fleet.receivers[0].try_recv().map(delivered) {
            observe(&mut wire, &u, |_, _, _| {});
            for &family in &u.end_of_rib {
                markers[usize::from(family == V6)] += 1;
            }
        }
    };
    read();
    replace(m, &[peer], &policy(NEW, 0));
    if capped {
        m.pending_group_admitted.set_test_peer_limit(0);
    }
    m.handle_update(eor(FIRST, 11, open));
    read();
    let (tag, denied) = change_again(m, peer, usize::from(open == V6), order, &mut read);
    let mut missing = false;
    for _ in 0..POLLS {
        if m.unicast_release_runnable() {
            missing |= m.grouped_member_of(peer).is_some()
                && m.initial_group_admitted(peer).is_none()
                && (0..2).any(|i| {
                    matches!(
                        m.held_policy_page(peer, i),
                        Some(HeldPolicyPage::Current(_))
                    )
                });
            m.advance_unicast_release();
        } else if m.selection_deferred_any() {
            if capped && matches!(order, Order::Regroup) {
                assert!(m.held_policy_retry_parked(peer));
                assert!(!m.resync_tick_pending());
            }
            m.expire_selection_deferral();
        } else if m.next_late_release_join().is_some() {
            m.recover_late_release_join();
        } else if m.resync_tick_pending() {
            m.resync_dirty_peers(true);
        } else {
            break;
        }
        read();
    }
    assert!(!m.unicast_release_runnable() && m.dirty_peers.is_empty() && !m.resync_tick_pending());
    if matches!(order, Order::ReleaseBoth) {
        assert!(missing, "no missing proof");
    }
    assert_eq!(markers, [1, 1]);
    let expected: Wire = (0..4)
        .filter(|n| *n != denied)
        .flat_map(pair)
        .map(|p| ((p, 0), vec![tag]))
        .collect();
    assert_eq!(
        wire, expected,
        "open={open:?} capped={capped} order={order:?}"
    );
}

#[test]
fn refused_current_page_after_a_regroup_leaves_no_old_attributes() {
    for capped in [false, true] {
        for open in [V6, FAMILY] {
            run(open, capped, Order::Regroup);
        }
    }
}

#[test]
fn slow_isolation_during_current_does_not_seed_unsent_attributes() {
    for capped in [false, true] {
        run(V6, capped, Order::Isolate);
    }
}

#[test]
fn private_policy_during_current_does_not_seed_unsent_attributes() {
    run(V6, false, Order::PrivatePolicy);
}

#[test]
fn conditional_attachment_during_current_does_not_seed_unsent_attributes() {
    run(V6, false, Order::Attach);
}

#[test]
fn current_without_proof_replays_attributes_after_both_old_sweeps() {
    run(V6, true, Order::ReleaseBoth);
}

#[test]
fn mixed_policy_changes_match_current_attributes() {
    for i in 1..=100 {
        run(if i % 2 == 0 { V6 } else { FAMILY }, true, Order::Mixed(i));
    }
}
