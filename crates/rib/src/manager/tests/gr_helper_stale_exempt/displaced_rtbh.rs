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
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
        replacements: super::update_groups::batch_replacements(
            &[peer_v4(OBSERVER), peer_v4(MATE)],
            &deny_prefixes_chain(denied),
        ),
        reply,
    });
    assert_eq!(response.try_recv().unwrap(), Ok(vec![]));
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
