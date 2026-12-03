use super::*;

#[test]
fn held_policy_move_resends_a_lost_rtbh_withdrawal_on_the_new_session() {
    let mut manager = manager_with_dormant_waiter();
    let resident = Ipv4Addr::new(192, 0, 2, 84);
    let observer = peer_v4(OBSERVER);
    let (_old_tx, mut old_rx, _) = register(&mut manager, 82, true, false);
    let (_resident_tx, mut resident_rx, _) =
        register_peer(&mut manager, resident, 84, true, false, false);
    let rtbh = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let kept = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 3), 32);
    let key = (Prefix::V4(rtbh), 0);
    let kept_key = (Prefix::V4(kept), 0);
    let deny = deny_prefixes_chain(&[key.0]);
    manager
        .replace_peer_export_policy_synchronously(peer_v4(resident), Some(deny.clone()))
        .unwrap();
    let destination = manager.grouped_member_of(peer_v4(resident)).unwrap();
    assert_ne!(manager.grouped_member_of(observer), Some(destination));

    let mut rib = PeerRib::new();
    apply(&mut old_rx, &mut rib, None);
    // K is an aggregate: its local BLACKHOLE community, not host length,
    // makes its withdrawal eligible in the hold.
    inject_rtbh(&mut manager, rtbh);
    inject_rtbh(&mut manager, kept);
    assert_eq!(apply(&mut old_rx, &mut rib, None), 0);
    assert_eq!(rib.get(&key), Some(&false));
    assert_eq!(rib.get(&kept_key), Some(&false));
    let mut resident_rib = PeerRib::new();
    apply(&mut resident_rx, &mut resident_rib, None);
    assert!(!resident_rib.contains_key(&key));
    assert_eq!(resident_rib.get(&kept_key), Some(&false));
    let _waiter = connect(&mut manager, WAITER, 64, true, false);
    assert!(manager.selection_deferred(FAMILY));

    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
        replacements: vec![crate::update::PeerExportPolicyReplacement {
            peer: observer,
            export_policy: Some(deny),
            original_registration: None,
        }],
        reply,
    });
    assert_eq!(response.try_recv().unwrap().unwrap(), [] as [PeerId; 0]);
    assert_eq!(manager.grouped_member_of(observer), Some(destination));

    // The old session ends before its queued bytes reach the helper. Inspect
    // its discarded envelopes, but do not apply them to the receiver's RIB.
    old_rx.close();
    clean_end(&mut manager, 82);
    assert!(
        std::iter::from_fn(|| old_rx.try_recv().ok())
            .any(|u| u.unicast_withdrawals().any(|k| *k == key)),
        "the policy move must have queued K's withdrawal on the old writer"
    );
    drop(old_rx);
    for stale in rib.values_mut() {
        *stale = true;
    }
    delete(&mut manager, rtbh);
    let (_new_tx, mut new_rx, _) = register(&mut manager, 182, true, false);
    let mut withdrawn = false;
    let mut markers = 0;
    for _ in 0..=8 {
        markers += apply_observing(&mut new_rx, &mut rib, Some(kept_key), |update, _| {
            withdrawn |= update.unicast_withdrawals().any(|k| *k == key);
        });
        if !manager.resync_tick_pending() {
            break;
        }
        manager.resync_dirty_peers_bounded();
    }
    assert!(manager.selection_deferred(FAMILY));
    assert_eq!(markers, 0);
    assert_eq!(rib.get(&kept_key), Some(&false), "live RTBH was re-sent");
    assert!(withdrawn, "new writer did not withdraw K; peer: {rib:?}");
    assert!(!rib.contains_key(&key));
}
