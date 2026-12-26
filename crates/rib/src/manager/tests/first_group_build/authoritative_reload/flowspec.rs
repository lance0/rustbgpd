//! Private rule export at the unicast commit boundary.
use super::*;
use crate::manager::tests::{
    exportability::MockExactExportEncoder, outbound_prefix_limits::fill_writer,
};
use crate::update::ExactExportKey;
use rustbgpd_wire::{FlowSpecComponent, FlowSpecPrefix};

const FLOW: (Afi, Safi) = (Afi::Ipv4, Safi::FlowSpec);

fn receive(manager: &mut RibManager, rules: Vec<FlowSpecRoute>) {
    let mut input = test_routes_received(peer_v4(SOURCE), vec![]);
    let RibUpdate::RoutesReceived {
        flowspec_announced, ..
    } = &mut input
    else {
        unreachable!()
    };
    *flowspec_announced = rules;
    manager.handle_update(input);
    drain_route_chunks(manager);
}

fn client(manager: &mut RibManager) -> Feed {
    let mut rx = join(
        manager,
        receiver(1),
        1,
        &[DUAL[0], FLOW, (Afi::Ipv4, Safi::FlowSpecVpn)],
    );
    super::super::finish(manager);
    while rx.try_recv().is_ok() {}
    rx
}

fn finish(manager: &mut RibManager, mut reply: Reply) {
    assert!(manager.first_group_build.is_some());
    for _ in 0..64 {
        manager.advance_first_group_build();
        if reply.received() {
            return;
        }
    }
    panic!("reload did not finish");
}

#[test]
fn rule_budget_counts_selected_keys_once_not_once_per_view() {
    for (count, advertised) in [(1024_u32, true), (1025, true), (1025, false)] {
        let (mut manager, _tx, _) = fixture(4);
        let mut rx = if advertised {
            client(&mut manager)
        } else {
            // This client receives no IPv4 rules. The old table
            // cannot stand in for the selected-key budget.
            join(
                &mut manager,
                receiver(1),
                1,
                &[DUAL[0], (Afi::Ipv6, Safi::FlowSpec)],
            )
        };
        super::super::finish(&mut manager);
        receive(
            &mut manager,
            (0..count)
                .map(|i| {
                    let mut rule = make_flowspec_route(SOURCE);
                    rule.rule.components = vec![FlowSpecComponent::DestinationPrefix(
                        FlowSpecPrefix::V4(Ipv4Prefix::new(Ipv4Addr::from(0xc000_0000 + i), 32)),
                    )];
                    rule
                })
                .collect(),
        );
        while rx.try_recv().is_ok() {}
        assert_eq!(
            manager.adj_ribs_out[&receiver(1)].flowspec_len(),
            if advertised { count as usize } else { 0 }
        );
        let (op, reply) = command(&community_chain(NEW), false, 1);
        manager.handle_update(op);
        if count == 1024 {
            finish(&mut manager, reply);
            assert_eq!(rx.try_recv().unwrap().announce.len(), 4);
            let update = rx.try_recv().unwrap();
            assert_eq!(update.flowspec_announce.len(), 1024);
            assert!(
                update
                    .flowspec_announce
                    .iter()
                    .all(|r| r.communities().contains(&NEW))
            );
        } else {
            assert!(manager.first_group_build.is_none());
            assert_paced_fallbacks(
                &manager.metrics,
                &[("authoritative_cohort", "ineligible_shape", 1.0)],
            );
            let Reply::Forward(mut response) = reply else {
                unreachable!()
            };
            assert_eq!(response.try_recv().unwrap().unwrap(), [receiver(1)]);
        }
    }
}

#[test]
fn one_free_slot_cannot_publish_half_a_mixed_move() {
    let (mut manager, _tx, _) = fixture(4);
    let mut rx = client(&mut manager);
    receive(&mut manager, vec![make_flowspec_route(SOURCE)]);
    assert_eq!(rx.try_recv().unwrap().flowspec_announce.len(), 1);
    let peer = receiver(1);
    let old = manager.grouped_member_of(peer);
    let mut permits = fill_writer(&manager, peer);
    drop(permits.pop().unwrap());
    let (op, Reply::Forward(mut reply)) = command(&community_chain(NEW), false, 1) else {
        unreachable!()
    };
    manager.handle_update(op);
    assert!(manager.first_group_build.is_some());
    for _ in 0..64 {
        if manager.first_group_build.is_none() {
            break;
        }
        manager.advance_first_group_build();
    }
    assert_eq!(reply.try_recv().unwrap().unwrap(), [peer]);
    assert_paced_fallbacks(
        &manager.metrics,
        &[("authoritative_cohort", "writer_unavailable", 1.0)],
    );
    assert_eq!(manager.grouped_member_of(peer), old);
    assert!(manager.export_policy_for(peer).is_none());
    assert!(rx.is_empty());
    assert_eq!(rx.capacity(), 1);
}

#[test]
fn restore_respects_the_encoder_and_keeps_vpn_rules_distinct() {
    let (mut manager, _tx, _) = fixture(4);
    let peer = receiver(1);
    let encoder = MockExactExportEncoder::accepting(1);
    manager.handle_update(RibUpdate::SetPeerExportEncoder {
        peer,
        session_id: 1,
        encoder: encoder.clone(),
    });
    let mut rx = client(&mut manager);
    let rule = make_flowspec_route(SOURCE);
    let mut vpn = rule.clone();
    vpn.rd = Some(RouteDistinguisher([0, 0, 0xfb, 0xf4, 0, 0, 0, 41]));
    receive(&mut manager, vec![rule.clone(), vpn.clone()]);
    assert_eq!(rx.try_recv().unwrap().flowspec_announce.len(), 2);
    encoder.set_profile(2, [ExactExportKey::FlowSpec(rule.selection_key())]);
    let (op, reply) = command(&community_chain(OLD), true, 1);
    manager.handle_update(op);
    finish(&mut manager, reply);
    assert_eq!(rx.try_recv().unwrap().announce.len(), 4);
    let rules = rx.try_recv().unwrap();
    assert_eq!(rules.flowspec_withdraw, [rule.selection_key()]);
    assert_eq!(rules.flowspec_announce.len(), 1);
    assert_eq!(
        rules.flowspec_announce[0].selection_key(),
        vpn.selection_key()
    );
    assert!(rules.flowspec_announce[0].communities().contains(&OLD));
    assert_eq!(manager.adj_ribs_out[&peer].flowspec_len(), 1);
}

#[test]
fn newly_validated_rule_uses_the_commit_policy() {
    let (manager, _tx, _) = fixture(1500);
    let mut manager = manager.with_flowspec_validation(65000);
    let mut rx = client(&mut manager);
    let mut rule = make_flowspec_route(SOURCE);
    rule.attributes = AttrSet::new(vec![PathAttribute::AsPath(AsPath {
        segments: vec![AsPathSegment::AsSequence(vec![65001])],
    })]);
    let mut cover = make_route(Ipv4Prefix::new(Ipv4Addr::new(192, 0, 0, 0), 16), SOURCE);
    cover.attributes = Arc::clone(&rule.attributes);
    receive(&mut manager, vec![rule]);
    while manager.process_flowspec_validation_chunk() {}
    assert_eq!(manager.loc_rib.flowspec_len(), 0);
    let (op, reply) = command(&community_chain(NEW), false, 1);
    manager.handle_update(op);
    manager.advance_first_group_build();
    assert!(manager.first_group_build.is_some());
    manager.handle_update(test_routes_received(peer_v4(SOURCE), vec![cover]));
    drain_route_chunks(&mut manager);
    while manager.process_flowspec_validation_chunk() {}
    assert_eq!(manager.loc_rib.flowspec_len(), 1);
    let mut old = 0;
    while let Ok(update) = rx.try_recv() {
        old += update.flowspec_announce.len();
    }
    assert_eq!(old, 1);
    finish(&mut manager, reply);
    assert_eq!(rx.try_recv().unwrap().announce.len(), 1501);
    assert!(
        rx.try_recv().unwrap().flowspec_announce[0]
            .communities()
            .contains(&NEW)
    );
}

#[test]
fn a_rule_only_hold_delays_learned_rules_until_release() {
    let (manager, _tx, _) = fixture(4);
    let waiter = receiver(9);
    let mut manager = manager.with_selection_deferral(SelectionDeferralConfig {
        timeout: Duration::from_mins(1),
        waiters: vec![SelectionDeferralWaiterConfig {
            peer: waiter.into(),
            families: vec![FLOW],
        }],
    });
    for update in receive_only_waiter(waiter, 1, &[FLOW]) {
        manager.handle_update(update);
    }
    assert!(manager.selection_deferred(FLOW));
    let mut rx = client(&mut manager);
    receive(&mut manager, vec![make_flowspec_route(SOURCE)]);
    let (op, reply) = command(&community_chain(NEW), false, 1);
    manager.handle_update(op);
    finish(&mut manager, reply);
    assert_eq!(rx.try_recv().unwrap().announce.len(), 4);
    assert!(rx.is_empty());
    manager.handle_update(RibUpdate::EndOfRib {
        peer: waiter,
        session_id: 1,
        afi: FLOW.0,
        safi: FLOW.1,
    });
    drain_unicast_release(&mut manager);
    drain_resync_ticks(&mut manager);
    assert!(!manager.selection_deferred(FLOW));
    let mut sent = 0;
    while let Ok(update) = rx.try_recv() {
        for rule in &update.flowspec_announce {
            assert!(rule.communities().contains(&NEW));
            sent += 1;
        }
    }
    assert_eq!(sent, 1);
}

#[test]
fn a_reload_of_mixed_clients_waits_for_another_first_table() {
    let (mut manager, _tx, expected) = fixture(1500);
    receive(&mut manager, vec![make_flowspec_route(SOURCE)]);
    let mut feeds: Vec<_> = MOVERS
        .map(|n| {
            let rx = join(&mut manager, receiver(n), 1, &[DUAL[0], DUAL[1], FLOW]);
            super::super::finish(&mut manager);
            rx
        })
        .into();
    // A client with its own policy starts another table.
    let (out, _founder) = mpsc::channel(64);
    let mut up = test_peer_up(receiver(100), 1, out);
    let RibUpdate::PeerUp {
        is_ebgp,
        route_reflector_client,
        sendable_families,
        export_policy,
        ..
    } = &mut up
    else {
        unreachable!()
    };
    *is_ebgp = false;
    *route_reflector_client = true;
    *sendable_families = DUAL.to_vec();
    *export_policy = Some(community_chain(THIRD));
    manager.handle_update(up);
    staged_keys(&mut manager, &expected);
    assert!(manager.first_group_build.is_some() && !manager.accepted_reload_build());
    for rx in &mut feeds {
        while rx.try_recv().is_ok() {}
    }

    let (op, mut reply) = command(&community_chain(NEW), false, 2);
    manager.handle_update(op);
    assert!(!reply.received(), "the reload did not wait");
    assert_eq!(manager.first_group_deferred_intents.len(), 1);
    super::super::finish(&mut manager);
    let waiting = manager.take_first_group_deferred_intent();
    manager.handle_update(waiting.expect("the waiting reload"));
    assert!(manager.accepted_reload_build());
    finish(&mut manager, reply);
    assert_paced_fallbacks(&manager.metrics, &[]);
    for rx in &mut feeds {
        let (mut routes, mut rules) = (0, 0);
        while let Ok(update) = rx.try_recv() {
            assert!(
                update
                    .announce
                    .iter()
                    .all(|r| r.communities().contains(&NEW))
            );
            let sent = &update.flowspec_announce;
            assert!(sent.iter().all(|r| r.communities().contains(&NEW)));
            routes += update.announce.len();
            rules += sent.len();
        }
        assert_eq!((routes, rules), (expected.len(), 1));
    }
}

/// A `FlowSpec` rule that was refused is stopped and then permitted again. The
/// refusal ends in between, whatever makes the RIB look at the rule, so the
/// next one is counted.
#[test]
fn a_stopped_flowspec_rule_is_no_longer_refused() {
    use crate::manager::tests::exportability::message_too_long_rejections;

    for way in ["reload", "update", "resync", "refresh"] {
        let (mut manager, _tx, _) = fixture(4);
        let peer = receiver(1);
        let encoder = MockExactExportEncoder::accepting(1);
        manager.handle_update(RibUpdate::SetPeerExportEncoder {
            peer,
            session_id: 1,
            encoder: encoder.clone(),
        });
        let mut rx = client(&mut manager);
        let rule = |communities| {
            let mut rule = make_flowspec_route(SOURCE);
            rule.attributes = route(prefixes(0)[0], SOURCE, 170).attributes;
            crate::attr_set::AttrSet::edit(&mut rule.attributes, |attributes| {
                attributes.push(PathAttribute::Communities(communities));
            });
            rule
        };
        let key = ExactExportKey::FlowSpec(rule(vec![]).selection_key());
        encoder.set_profile(2, [key.clone()]);
        receive(&mut manager, vec![rule(vec![1])]);
        let mut read = |manager: &RibManager| {
            while let Ok(update) = rx.try_recv().map(delivered) {
                assert!(update.flowspec_announce.is_empty(), "{way}");
                assert!(update.flowspec_withdraw.is_empty(), "{way}");
            }
            let refused = manager.peer_unexportable.get(&peer);
            let refused = refused.is_some_and(|keys| keys.contains(&key));
            let counted = message_too_long_rejections(manager, peer, "ipv4_flowspec");
            (refused, counted.to_string())
        };
        assert_eq!(read(&manager), (true, "1".to_owned()), "{way}");
        for (tag, expected) in [(NEW, (false, "1")), (OLD, (true, "2"))] {
            match way {
                "reload" => {
                    let (op, reply) = command(&policy(tag), false, 1);
                    manager.handle_update(op);
                    finish(&mut manager, reply);
                    while manager.optional_destination_retirement_active() {
                        manager.advance_optional_destination_retirement();
                    }
                }
                "update" => {
                    let stop = if tag == NEW { 0xffff_ff02 } else { 2 };
                    receive(&mut manager, vec![rule(vec![stop])]);
                }
                _ => {
                    // The policy changes before the RIB looks at the rule.
                    manager.export_chains.insert(peer, Some(policy(tag)));
                    if way == "resync" {
                        manager.mark_outbound_dirty(peer);
                        drain_resync_ticks(&mut manager);
                    } else {
                        manager.handle_update(RibUpdate::RouteRefreshRequest {
                            peer,
                            session_id: 1,
                            afi: FLOW.0,
                            queued: Arc::default(),
                            safi: FLOW.1,
                        });
                    }
                }
            }
            let (refused, counted) = expected;
            assert_eq!(
                read(&manager),
                (refused, counted.to_owned()),
                "{way}, {tag:#x}"
            );
        }
    }
}
