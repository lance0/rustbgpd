//! An RTBH that a client read is replaced by an ordinary route or deleted,
//! the client drops before it reads the change, and any replacement goes
//! away. The RTBH must leave the returning client inside the hold. Each
//! test names the only record of the RTBH that its history leaves.

use super::*;

const V6: (Afi, Safi) = (Afi::Ipv6, Safi::Unicast);
const MATE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 84);
const V6_WAITER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 86);

#[derive(Clone, Copy, Debug)]
enum Replacement {
    /// A received route takes over when the RTBH is deleted.
    Learned,
    /// The API injects the same aggregate without the BLACKHOLE community.
    Injected,
    /// Nothing takes over when the RTBH is deleted.
    Nothing,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Shape {
    /// No update group: the client's own record names the RTBH.
    Private,
    /// The RTBH reached the client in a shared policy change, which leaves
    /// no private copy of its source: only the group's record names it.
    AdmittedByPolicy,
    /// A policy change denies the RTBH, and the replacement arrives with a
    /// later change while IPv6 is held: only the record made for that
    /// change names the RTBH.
    HeldPolicyChange,
}

/// Move the client and its group mate to one policy.
fn set_policy(manager: &mut RibManager, denied: &[Prefix]) {
    set_policy_of(manager, &[peer_v4(OBSERVER), peer_v4(MATE)], denied, false);
}

/// Move all of `peers` together, `clean` for the path without a hand-back.
fn set_policy_of(manager: &mut RibManager, peers: &[PeerId], denied: &[Prefix], clean: bool) {
    // The emptied group and the records of the last change go first.
    while manager.advance_denial_records() {}
    while manager.optional_destination_retirement_active() {
        manager.advance_optional_destination_retirement();
    }
    let policy = deny_prefixes_chain(denied);
    if clean {
        let mut response = super::update_groups::start_clean_transition(manager, peers, &policy);
        while manager.pending_clean_policy_transition.is_some() {
            super::update_groups::step_parked_transition(manager);
        }
        assert_eq!(
            response.try_recv().unwrap(),
            Ok(crate::update::ExportPolicyCohortOutcome::Committed)
        );
        return;
    }
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
        replacements: super::update_groups::batch_replacements(peers, &policy),
        reply,
    });
    // A hold hands the clients back for one command each.
    let pending = response.try_recv().unwrap().unwrap();
    if !pending.is_empty() {
        assert!(
            manager.selection_deferred(FAMILY),
            "handed back {pending:?}"
        );
        let (reply, mut response) = oneshot::channel();
        manager.handle_update(RibUpdate::ApplyPacedExportPolicies {
            replacements: super::update_groups::batch_replacements(&pending, &policy),
            cost: None,
            reply,
        });
        assert_eq!(response.try_recv().unwrap().unwrap().pending, vec![]);
    }
}

fn displaced_rtbh_leaves(shape: Shape, replacement: Replacement) {
    let case = format!("{shape:?} {replacement:?}");
    let waiters = [(WAITER, FAMILY), (V6_WAITER, V6)];
    let (_tx, rx) = mpsc::channel(16);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_secs(60),
            waiters: waiters
                .map(|(peer, family)| SelectionDeferralWaiterConfig {
                    peer: peer_v4(peer).into(),
                    families: vec![family],
                })
                .to_vec(),
        });
    let _source = connect_waiter_for(&mut manager, SOURCE, &[FAMILY]);
    let _mate = connect_waiter_for(&mut manager, MATE, &[FAMILY, V6]);
    let mut old = if shape == Shape::Private {
        register(&mut manager, 82, false, false).1
    } else {
        connect_waiter_for(&mut manager, OBSERVER, &[FAMILY, V6])
    };
    let rtbh = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    let kept = host(1, 1);
    let (key, kept_key) = ((Prefix::V4(rtbh), 0), (Prefix::V4(kept), 0));
    if shape == Shape::AdmittedByPolicy {
        set_policy(&mut manager, &[key.0]);
    }
    if let Replacement::Learned = replacement {
        announce(&mut manager, [rtbh]);
    }
    inject_rtbh(&mut manager, rtbh);
    inject_rtbh(&mut manager, kept);
    if shape == Shape::AdmittedByPolicy {
        set_policy(&mut manager, &[]);
    }
    let mut rib = PeerRib::new();
    apply(&mut old, &mut rib, None);
    assert!(rib.contains_key(&key), "{case}: the client reads the RTBH");

    // Nothing from here to the end of the session reaches the client.
    if shape == Shape::HeldPolicyChange {
        set_policy(&mut manager, &[key.0]);
    }
    match replacement {
        Replacement::Learned | Replacement::Nothing => delete(&mut manager, rtbh),
        Replacement::Injected => inject_with_communities(&mut manager, rtbh, vec![]),
    }
    let _v6 = connect_waiter_for(&mut manager, V6_WAITER, &[V6]);
    assert!(manager.selection_deferred(V6) && !manager.selection_deferred(FAMILY));
    if shape == Shape::HeldPolicyChange {
        set_policy(&mut manager, &[]);
    }
    let sent: Vec<_> = std::iter::from_fn(|| old.try_recv().ok())
        .flat_map(|update| update.announce.to_vec())
        .filter(|route| route.prefix == key.0)
        .collect();
    let queued = usize::from(!matches!(replacement, Replacement::Nothing));
    assert_eq!(sent.len(), queued, "{case}: queued replacements");
    assert!(
        sent.iter()
            .all(|route| !super::super::helpers::unicast_deferral_exempt(route))
    );
    clean_end(&mut manager, 82);
    drop(old);
    for stale in rib.values_mut() {
        *stale = true;
    }
    match replacement {
        Replacement::Learned => withdraw_received(&mut manager, rtbh),
        Replacement::Injected => delete(&mut manager, rtbh),
        Replacement::Nothing => {}
    }
    let _v4 = connect_waiter_for(&mut manager, WAITER, &[FAMILY]);
    assert!(manager.selection_deferred(FAMILY));
    let mut new = connect_waiter_for(&mut manager, OBSERVER, &[FAMILY, V6]);
    for _ in 0..4 {
        manager.resync_dirty_peers_bounded();
        assert_eq!(apply(&mut new, &mut rib, Some(kept_key)), 0, "{case}");
    }
    assert!(manager.selection_deferred(FAMILY), "{case}");
    assert!(!rib.contains_key(&key), "{case}: the deleted RTBH stays");
    assert_eq!(rib.get(&kept_key), Some(&false), "{case}");
}

#[test]
fn private_client_drops_a_displaced_rtbh() {
    displaced_rtbh_leaves(Shape::Private, Replacement::Learned);
    displaced_rtbh_leaves(Shape::Private, Replacement::Injected);
    displaced_rtbh_leaves(Shape::Private, Replacement::Nothing);
}

#[test]
fn client_admitted_by_policy_drops_a_displaced_rtbh() {
    displaced_rtbh_leaves(Shape::AdmittedByPolicy, Replacement::Learned);
    displaced_rtbh_leaves(Shape::AdmittedByPolicy, Replacement::Injected);
    displaced_rtbh_leaves(Shape::AdmittedByPolicy, Replacement::Nothing);
}

#[test]
fn client_drops_an_rtbh_displaced_by_a_learned_route_in_a_held_policy_change() {
    displaced_rtbh_leaves(Shape::HeldPolicyChange, Replacement::Learned);
}

#[test]
fn client_drops_an_rtbh_displaced_by_an_injected_route_in_a_held_policy_change() {
    displaced_rtbh_leaves(Shape::HeldPolicyChange, Replacement::Injected);
}

/// What a policy change sends the client before the hold, and what changes
/// about that route in the hold.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Sent {
    /// A learned route follows a denied RTBH. Its source withdraws it.
    LearnedThenWithdrawn,
    /// A learned route follows a denied RTBH. The next policy denies it.
    LearnedThenDenied,
    /// An RTBH, which is then deleted.
    RtbhThenDeleted,
}

/// A hold keeps the learned route at the client until the release, and lets
/// the RTBH go at once, whatever the client had before the policy change.
fn hold_after_a_shared_policy_change(sent: Sent, clean: bool) {
    let case = format!("{sent:?} clean={clean}");
    let policy = |manager: &mut RibManager, denied: &[Prefix]| {
        set_policy_of(manager, &[peer_v4(OBSERVER), peer_v4(MATE)], denied, clean);
    };
    let mut manager = manager_with_dormant_waiter();
    let _source = connect_waiter_for(&mut manager, SOURCE, &[FAMILY]);
    let _mate = connect_waiter_for(&mut manager, MATE, &[FAMILY]);
    let mut client = connect_waiter_for(&mut manager, OBSERVER, &[FAMILY]);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    let key = (Prefix::V4(prefix), 0);
    let mut rib = PeerRib::new();
    announce(&mut manager, [prefix]);
    if sent == Sent::RtbhThenDeleted {
        policy(&mut manager, &[key.0]);
        inject_rtbh(&mut manager, prefix);
    } else {
        inject_rtbh(&mut manager, prefix);
        policy(&mut manager, &[key.0]);
        delete(&mut manager, prefix);
    }
    apply(&mut client, &mut rib, None);
    assert!(!rib.contains_key(&key), "{case}: the policy denies it");
    policy(&mut manager, &[]);
    apply(&mut client, &mut rib, None);
    assert!(rib.contains_key(&key), "{case}: the policy sends it");

    let _waiter = connect_waiter_for(&mut manager, WAITER, &[FAMILY]);
    assert!(manager.selection_deferred(FAMILY));
    match sent {
        Sent::LearnedThenWithdrawn => withdraw_received(&mut manager, prefix),
        Sent::LearnedThenDenied => set_policy(&mut manager, &[key.0]),
        Sent::RtbhThenDeleted => {
            withdraw_received(&mut manager, prefix);
            delete(&mut manager, prefix);
        }
    }
    let keep = (sent != Sent::RtbhThenDeleted).then_some(key);
    for _ in 0..4 {
        manager.resync_dirty_peers_bounded();
        apply(&mut client, &mut rib, keep);
    }
    assert_eq!(
        rib.contains_key(&key),
        keep.is_some(),
        "{case}: in the hold"
    );
    manager.expire_selection_deferral();
    for _ in 0..4 {
        manager.resync_dirty_peers_bounded();
        apply(&mut client, &mut rib, None);
    }
    assert!(!rib.contains_key(&key), "{case}: after the release");
}

#[test]
fn a_learned_route_sent_after_a_denied_rtbh_stays_in_a_hold() {
    for clean in [false, true] {
        hold_after_a_shared_policy_change(Sent::LearnedThenWithdrawn, clean);
        hold_after_a_shared_policy_change(Sent::LearnedThenDenied, clean);
    }
}

#[test]
fn an_rtbh_sent_by_a_policy_change_leaves_in_a_hold() {
    for clean in [false, true] {
        hold_after_a_shared_policy_change(Sent::RtbhThenDeleted, clean);
    }
}

/// Reading which routes a policy change injected into its clients' tables
/// costs one walk of those routes, however many clients move together. The
/// next change does not copy the withdrawn ones for each client either.
#[test]
fn a_shared_policy_change_reads_injected_routes_once_for_all_clients() {
    const ROUTES: usize = 64;
    let measure = |clients: usize, clean: bool| {
        let mut manager = manager_with_dormant_waiter();
        let peers: Vec<_> = (0..clients)
            .map(|n| Ipv4Addr::new(192, 0, 2, 100 + u8::try_from(n).unwrap()))
            .collect();
        let mut receivers: Vec<_> = peers
            .iter()
            .map(|&peer| connect_waiter_for(&mut manager, peer, &[FAMILY]))
            .collect();
        let peers: Vec<_> = peers.into_iter().map(peer_v4).collect();
        let routes: Vec<_> = (0..ROUTES).map(|index| host(1, index)).collect();
        for &route in &routes {
            inject_rtbh(&mut manager, route);
            for client in &mut receivers {
                while client.try_recv().is_ok() {}
            }
        }
        let denied: Vec<_> = routes.iter().map(|&route| Prefix::V4(route)).collect();
        let mut work = Vec::new();
        for denied in [&denied[..], &[], &denied[..1]] {
            let read = || {
                let count = |work: super::super::work_scaling::Work, stage| {
                    work.get(stage).copied().unwrap_or(0)
                };
                [
                    count(crate::manager::slice_timing::group_work(), "moved_source"),
                    count(crate::manager::slice_timing::checkpoints(), "group_leave"),
                ]
            };
            let before = read();
            set_policy_of(&mut manager, &peers, denied, clean);
            let after = read();
            work.push([after[0] - before[0], after[1] - before[1]]);
            for client in &mut receivers {
                while client.try_recv().is_ok() {}
            }
        }
        work
    };
    for clean in [false, true] {
        let (small, large) = (measure(8, clean), measure(32, clean));
        assert_eq!(small, large, "clean={clean}");
        assert!(small[1][0] >= ROUTES, "clean={clean}: {small:?}");
    }
}
