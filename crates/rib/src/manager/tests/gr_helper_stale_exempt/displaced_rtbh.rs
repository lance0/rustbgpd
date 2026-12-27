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
    /// The client's own route is the best one, so its group's table does not
    /// name the RTBH it gets instead. A policy change denies both: only the
    /// record made for this client names the RTBH.
    BehindOwnRoute,
}

/// Move the client and its group mate to one policy.
fn set_policy(manager: &mut RibManager, denied: &[Prefix]) {
    set_policy_of(manager, &[peer_v4(OBSERVER), peer_v4(MATE)], denied, false);
}

/// Move all of `peers` together, `clean` for the path without a hand-back.
fn set_policy_of(manager: &mut RibManager, peers: &[PeerId], denied: &[Prefix], clean: bool) {
    // The emptied group and the records of the last change go first.
    while manager.advance_denial_scans() {}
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
    let behind_own = shape == Shape::BehindOwnRoute;
    let _mate = connect_client(&mut manager, MATE, &[FAMILY, V6], behind_own);
    let mut old = if shape == Shape::Private {
        register(&mut manager, 82, false, false).1
    } else {
        connect_client(&mut manager, OBSERVER, &[FAMILY, V6], behind_own)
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
    if behind_own {
        announce_from(&mut manager, OBSERVER, 200, [rtbh]);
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
    if matches!(shape, Shape::HeldPolicyChange | Shape::BehindOwnRoute) {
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
    let mut new = connect_client(&mut manager, OBSERVER, &[FAMILY, V6], behind_own);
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

#[test]
fn client_drops_an_rtbh_that_a_policy_change_took_from_behind_its_own_route() {
    displaced_rtbh_leaves(Shape::BehindOwnRoute, Replacement::Nothing);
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
    /// The same, at a client whose own route is the best one. Only this
    /// client gets the RTBH.
    RtbhBehindOwnRouteThenDeleted,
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
    let behind_own = sent == Sent::RtbhBehindOwnRouteThenDeleted;
    let rtbh = behind_own || sent == Sent::RtbhThenDeleted;
    let _mate = connect_client(&mut manager, MATE, &[FAMILY], behind_own);
    let mut client = connect_client(&mut manager, OBSERVER, &[FAMILY], behind_own);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    let key = (Prefix::V4(prefix), 0);
    let mut rib = PeerRib::new();
    announce(&mut manager, [prefix]);
    if behind_own {
        announce_from(&mut manager, OBSERVER, 200, [prefix]);
    }
    if rtbh {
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
        Sent::RtbhThenDeleted | Sent::RtbhBehindOwnRouteThenDeleted => {
            withdraw_received(&mut manager, prefix);
            delete(&mut manager, prefix);
        }
    }
    let keep = (!rtbh).then_some(key);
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
    hold_after_a_shared_policy_change(Sent::RtbhBehindOwnRouteThenDeleted, false);
}

/// Reading which routes a policy change injected into its clients' tables
/// costs one walk of those routes, however many clients move together.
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
                let work = crate::manager::slice_timing::group_work();
                work.get("moved_source").copied().unwrap_or(0)
            };
            let before = read();
            set_policy_of(&mut manager, &peers, denied, clean);
            let after = read();
            work.push(after - before);
            for client in &mut receivers {
                while client.try_recv().is_ok() {}
            }
        }
        work
    };
    for clean in [false, true] {
        let (small, large) = (measure(8, clean), measure(32, clean));
        assert_eq!(small, large, "clean={clean}");
        assert!(small[1] >= ROUTES, "clean={clean}: {small:?}");
    }
}

/// Connect a restart-helper client of AS `asn` under `policy`; `controls`
/// makes it a per-client-best client that follows control communities.
fn connect_under(
    manager: &mut RibManager,
    address: Ipv4Addr,
    policy: &[Prefix],
    asn: u32,
    controls: bool,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let peer = peer_v4(address);
    let session_id = u64::from(address.octets()[3]);
    manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
        peer,
        session_id,
        peer_restart_state: false,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: preserved([FAMILY]),
        peer_enhanced_refresh: true,
        peer_llgr_families: vec![],
        local_llgr_stale_time: 0,
    });
    if controls {
        manager.handle_update(RibUpdate::SetPeerRsControl {
            peer,
            session_id,
            rs_control_asn: Some(65000),
        });
    }
    let (tx, rx) = mpsc::channel(64);
    let mut up = super::super::lifecycle::test_peer_up(peer, session_id, tx);
    if let RibUpdate::PeerUp {
        sendable_families,
        export_policy,
        per_client_best,
        peer_asn,
        is_ebgp,
        ..
    } = &mut up
    {
        *sendable_families = vec![FAMILY];
        *export_policy = (!policy.is_empty()).then(|| deny_prefixes_chain(policy));
        *per_client_best = controls;
        *peer_asn = asn;
        *is_ebgp = true;
    }
    manager.handle_update(up);
    rx
}

/// End `address`'s session, take the learned route away, and let the client
/// return in a hold. Returns whether it still has `key` in the hold.
fn has_key_in_the_next_hold(
    manager: &mut RibManager,
    address: Ipv4Addr,
    key: (Prefix, u32),
    end: impl FnOnce(&mut RibManager),
    reconnect: impl FnOnce(&mut RibManager) -> mpsc::Receiver<OutboundRouteUpdate>,
) -> bool {
    clean_end_of(manager, address, u64::from(address.octets()[3]));
    end(manager);
    let _waiter = connect_waiter_for(manager, WAITER, &[FAMILY]);
    assert!(manager.selection_deferred(FAMILY));
    let mut new = reconnect(manager);
    let mut rib = PeerRib::from([(key, true)]);
    for _ in 0..4 {
        manager.resync_dirty_peers_bounded();
        assert_eq!(apply(&mut new, &mut rib, None), 0, "in the hold");
    }
    rib.contains_key(&key)
}

/// Two clients that had an RTBH join the group of one that never had it. A
/// learned route follows at the same prefix. After the clients' next flap,
/// the RTBH leaves those that had it, and the third keeps the learned route
/// until the release.
#[test]
fn a_client_that_never_had_an_rtbh_keeps_the_learned_route_after_others_join_it() {
    const THIRD: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 87);
    let other = [Prefix::V4(host(7, 1))];
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    let key = (Prefix::V4(prefix), 0);
    for clean in [false, true] {
        for (client, had_rtbh) in [(THIRD, false), (OBSERVER, true)] {
            let mut manager = manager_with_dormant_waiter();
            let _source = connect_waiter_for(&mut manager, SOURCE, &[FAMILY]);
            let _mate = connect_under(&mut manager, MATE, &[], 65002, false);
            let _client = connect_under(&mut manager, OBSERVER, &[], 65002, false);
            inject_rtbh(&mut manager, prefix);
            delete(&mut manager, prefix);
            let _third = connect_under(&mut manager, THIRD, &other, 65002, false);
            let group = manager.grouped_member_of(peer_v4(THIRD));
            assert_ne!(group, manager.grouped_member_of(peer_v4(MATE)));
            set_policy_of(
                &mut manager,
                &[peer_v4(OBSERVER), peer_v4(MATE)],
                &other,
                clean,
            );
            for peer in [OBSERVER, MATE, THIRD] {
                assert_eq!(manager.grouped_member_of(peer_v4(peer)), group);
            }
            announce(&mut manager, [prefix]);
            let has = has_key_in_the_next_hold(
                &mut manager,
                client,
                key,
                |manager| withdraw_received(manager, prefix),
                |manager| connect_under(manager, client, &other, 65002, false),
            );
            assert_eq!(has, !had_rtbh, "{client} clean={clean}");
        }
    }
}

/// A control community hides the learned winner from one client, which gets
/// the RTBH behind it. A policy change denies both, and the client drops
/// before it reads that. The RTBH must leave it inside the hold.
#[test]
fn an_rtbh_behind_a_route_hidden_by_controls_leaves_after_a_policy_change() {
    let prefix = host(9, 1);
    let key = (Prefix::V4(prefix), 0);
    let mut manager = manager_with_dormant_waiter();
    let _source = connect_waiter_for(&mut manager, SOURCE, &[FAMILY]);
    let mut mate = connect_under(&mut manager, MATE, &[], 65005, true);
    let mut client = connect_under(&mut manager, OBSERVER, &[], 65004, true);
    let mut route = make_route_with_lp(prefix, SOURCE, 100);
    AttrSet::edit(&mut route.attributes, |attributes| {
        attributes.push(PathAttribute::Communities(vec![65004]));
    });
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: peer_v4(SOURCE),
        session_id: u64::from(SOURCE.octets()[3]),
        announced: vec![route],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(&mut manager);
    let mut local = make_route_with_lp(prefix, SOURCE, 50);
    set_peer(&mut local, crate::PeerId::LOCAL);
    local.origin_type = crate::route::RouteOrigin::Local;
    let (reply, mut result) = oneshot::channel();
    manager.handle_update(RibUpdate::InjectRoute {
        route: local,
        reply,
    });
    result.try_recv().unwrap().unwrap();
    for (rx, injected) in [(&mut mate, false), (&mut client, true)] {
        let last = std::iter::from_fn(|| rx.try_recv().ok())
            .flat_map(|update| update.announce.to_vec())
            .last()
            .unwrap();
        assert_eq!(last.peer == crate::PeerId::LOCAL, injected);
    }
    set_policy(&mut manager, &[key.0]);
    let has = has_key_in_the_next_hold(
        &mut manager,
        OBSERVER,
        key,
        |manager| {
            delete(manager, prefix);
            withdraw_received(manager, prefix);
        },
        |manager| connect_under(manager, OBSERVER, &[key.0], 65004, true),
    );
    assert!(!has, "the denied RTBH stays");
}

/// The encoder refuses an injected route for one client. A policy change
/// that leaves the route alone does not record it as sent.
#[test]
fn a_policy_change_does_not_record_a_refused_injected_route_as_sent() {
    let mut manager = manager_with_dormant_waiter();
    let (refused, sent) = (host(1, 1), host(1, 2));
    let _mate = connect_under(&mut manager, MATE, &[], 65002, false);
    let encoder = super::super::exportability::MockExactExportEncoder::accepting(1);
    encoder.set_profile(2, [ExactExportKey::Unicast(Prefix::V4(refused), 0)]);
    manager.handle_update(RibUpdate::SetPeerExportEncoder {
        peer: peer_v4(OBSERVER),
        session_id: u64::from(OBSERVER.octets()[3]),
        encoder,
    });
    let _client = connect_under(&mut manager, OBSERVER, &[], 65002, false);
    inject_rtbh(&mut manager, refused);
    inject_rtbh(&mut manager, sent);
    let recorded = |manager: &RibManager| {
        [refused, sent].map(|prefix| {
            manager.adj_ribs_out[&peer_v4(OBSERVER)]
                .local_export_source(&Prefix::V4(prefix), 0)
                .is_some()
        })
    };
    assert_eq!(recorded(&manager), [false, true]);
    set_policy(&mut manager, &[Prefix::V4(host(7, 1))]);
    assert!(manager.peer_unexportable.contains_key(&peer_v4(OBSERVER)));
    assert_eq!(recorded(&manager), [false, true], "after the change");
}

/// In a per-client-best group the paths of one injected prefix share a slot:
/// more paths cost no more lookups.
#[test]
fn a_policy_change_reads_each_injected_prefix_once() {
    let measure = |paths: u32| {
        let mut manager = manager_with_dormant_waiter();
        let clients = [OBSERVER, MATE];
        let _rx = clients.map(|peer| connect_under(&mut manager, peer, &[], 65002, true));
        for path_id in 1..=paths {
            let mut route = make_route(host(1, 1), SOURCE);
            set_peer(&mut route, crate::PeerId::LOCAL);
            route.origin_type = crate::route::RouteOrigin::Local;
            route.path_id = path_id;
            let (reply, mut result) = oneshot::channel();
            manager.handle_update(RibUpdate::InjectRoute { route, reply });
            result.try_recv().unwrap().unwrap();
        }
        let read = || {
            let work = crate::manager::slice_timing::group_work();
            work.get("moved_source").copied().unwrap_or(0)
        };
        let before = read();
        set_policy(&mut manager, &[Prefix::V4(host(7, 1))]);
        read() - before
    };
    let one = measure(1);
    assert!(one > 0);
    assert_eq!(measure(8), one);
}

/// Reading the injected rows can use up the poll: no client moves in it.
#[test]
fn a_policy_change_yields_after_reading_the_injected_routes() {
    let mut manager = manager_with_dormant_waiter();
    let peers = [OBSERVER, MATE];
    let _rx = peers.map(|peer| connect_under(&mut manager, peer, &[], 65002, false));
    inject_rtbh(&mut manager, host(1, 1));
    manager.flush_poll_budget = Duration::ZERO;
    let policy = deny_prefixes_chain(&[Prefix::V4(host(7, 1))]);
    let mut response = super::super::update_groups::start_clean_transition(
        &mut manager,
        &peers.map(peer_v4),
        &policy,
    );
    let read = || {
        let work = crate::manager::slice_timing::group_work();
        ["moved_source", "shared_transition_member_commits"]
            .map(|stage| work.get(stage).copied().unwrap_or(0))
    };
    let mut steps = Vec::new();
    while manager.pending_clean_policy_transition.is_some() {
        let before = read();
        super::super::update_groups::step_parked_transition(&mut manager);
        let after = read();
        steps.push([after[0] > before[0], after[1] > before[1]]);
    }
    assert_eq!(
        response.try_recv().unwrap(),
        Ok(crate::update::ExportPolicyCohortOutcome::Committed)
    );
    assert!(
        steps.contains(&[true, false]) && steps.contains(&[false, true]),
        "{steps:?}"
    );
    assert!(!steps.contains(&[true, true]), "{steps:?}");
}

/// Clients that had an RTBH join an empty group. Then others that never had
/// it join the same group.
#[test]
fn a_second_cohort_that_never_had_an_rtbh_keeps_the_learned_route() {
    const THIRD: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 87);
    const FOURTH: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 88);
    let (other, before) = ([Prefix::V4(host(7, 1))], [Prefix::V4(host(7, 2))]);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    let key = (Prefix::V4(prefix), 0);
    for clean in [false, true] {
        let mut manager = manager_with_dormant_waiter();
        let _source = connect_waiter_for(&mut manager, SOURCE, &[FAMILY]);
        let _mate = connect_under(&mut manager, MATE, &[], 65002, false);
        let _client = connect_under(&mut manager, OBSERVER, &[], 65002, false);
        inject_rtbh(&mut manager, prefix);
        delete(&mut manager, prefix);
        let _third = connect_under(&mut manager, THIRD, &before, 65002, false);
        let _fourth = connect_under(&mut manager, FOURTH, &before, 65002, false);
        for pair in [[OBSERVER, MATE], [THIRD, FOURTH]] {
            set_policy_of(&mut manager, &pair.map(peer_v4), &other, clean);
        }
        let group = manager.grouped_member_of(peer_v4(THIRD));
        assert_eq!(group, manager.grouped_member_of(peer_v4(MATE)));
        announce(&mut manager, [prefix]);
        let has = has_key_in_the_next_hold(
            &mut manager,
            THIRD,
            key,
            |manager| withdraw_received(manager, prefix),
            |manager| connect_under(manager, THIRD, &other, 65002, false),
        );
        assert!(has, "clean={clean}: the client never had the RTBH");
    }
}

/// A control community keeps an RTBH from one client of a group. A policy
/// change takes it from all of them, and a learned route follows at the same
/// prefix. After its next flap that client keeps the learned route in a hold.
#[test]
fn a_client_that_controls_kept_from_an_rtbh_keeps_the_learned_route() {
    let other = [Prefix::V4(host(7, 1))];
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    let key = (Prefix::V4(prefix), 0);
    for (client, asn, had_rtbh) in [(OBSERVER, 65004, false), (MATE, 65005, true)] {
        let mut manager = manager_with_dormant_waiter();
        let _source = connect_waiter_for(&mut manager, SOURCE, &[FAMILY]);
        let mut clients = [(OBSERVER, 65004), (MATE, 65005)]
            .map(|(peer, asn)| (peer, connect_under(&mut manager, peer, &[], asn, true)));
        let communities = vec![rustbgpd_wire::COMMUNITY_BLACKHOLE, 65004];
        inject_with_communities(&mut manager, prefix, communities);
        for (peer, rx) in &mut clients {
            let sent = std::iter::from_fn(|| rx.try_recv().ok())
                .any(|update| update.announce.iter().any(|route| route.prefix == key.0));
            assert_eq!(sent, *peer == MATE);
        }
        set_policy(&mut manager, &[key.0]);
        delete(&mut manager, prefix);
        set_policy(&mut manager, &other);
        announce(&mut manager, [prefix]);
        let has = has_key_in_the_next_hold(
            &mut manager,
            client,
            key,
            |manager| withdraw_received(manager, prefix),
            |manager| connect_under(manager, client, &other, asn, true),
        );
        assert_eq!(has, !had_rtbh, "{client}");
    }
}

/// A policy change that takes many RTBHs away looks them up for each client
/// that moves. Those lookups are no more than the two tables have rows; the
/// rest of the clients move on their own.
#[test]
fn a_policy_change_bounds_the_withdrawn_rtbhs_it_looks_up() {
    for clients in [8, 32] {
        let mut manager = manager_with_dormant_waiter();
        // The smallest table that is not moved in one turn.
        manager.initial_member_replays.min_routes = Some(1);
        let routes = manager.initial_member_replay_min_routes();
        let peers: Vec<_> = (0..clients)
            .map(|n| Ipv4Addr::new(192, 0, 2, 100 + n))
            .collect();
        let mut receivers: Vec<_> = peers
            .iter()
            .map(|&peer| connect_waiter_for(&mut manager, peer, &[FAMILY]))
            .collect();
        let peers: Vec<_> = peers.into_iter().map(peer_v4).collect();
        let prefixes: Vec<_> = (0..routes).map(|index| host(1, index)).collect();
        for &prefix in &prefixes {
            inject_rtbh(&mut manager, prefix);
            for client in &mut receivers {
                while client.try_recv().is_ok() {}
            }
        }
        let denied: Vec<_> = prefixes.iter().map(|&prefix| Prefix::V4(prefix)).collect();
        let policy = deny_prefixes_chain(&denied);
        let read = || {
            let work = crate::manager::slice_timing::group_work();
            ["moved_source", "moved_ledger"].map(|stage| work.get(stage).copied().unwrap_or(0))
        };
        let before = read();
        let (reply, mut response) = oneshot::channel();
        let command = RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements: super::super::update_groups::batch_replacements(&peers, &policy),
            reply,
        };
        manager.handle_update(command);
        while manager.first_group_build.is_some() {
            manager.advance_first_group_build();
        }
        let after = read();
        let pending = response.try_recv().unwrap().unwrap();
        let moved = peers.len() - pending.len();
        // The new table is empty.
        assert_eq!(
            [after[0] - before[0], after[1] - before[1], moved],
            [routes, routes, 1],
            "clients={clients}"
        );
    }
}

/// In a hold, a policy change leaves a client with the ordinary routes of its
/// old policy. Its record still names them, not those of the new policy.
#[test]
fn a_policy_change_in_a_hold_keeps_the_record_of_the_routes_that_stay() {
    let mut manager = manager_with_dormant_waiter();
    let _mate = connect_waiter_for(&mut manager, MATE, &[FAMILY]);
    let mut client = connect_waiter_for(&mut manager, OBSERVER, &[FAMILY]);
    let [stays, waits] =
        [0, 1].map(|index| Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 128 * index), 25));
    let (stays_key, waits_key) = ((Prefix::V4(stays), 0), (Prefix::V4(waits), 0));
    set_policy(&mut manager, &[waits_key.0]);
    inject_with_communities(&mut manager, stays, vec![]);
    inject_with_communities(&mut manager, waits, vec![]);
    let _waiter = connect_waiter_for(&mut manager, WAITER, &[FAMILY]);
    assert!(manager.selection_deferred(FAMILY));
    set_policy(&mut manager, &[stays_key.0]);
    let mut rib = PeerRib::new();
    apply(&mut client, &mut rib, None);
    assert_eq!(rib.keys().copied().collect::<Vec<_>>(), [stays_key]);
    let recorded: Vec<_> = manager.adj_ribs_out[&peer_v4(OBSERVER)]
        .local_export_sources()
        .map(|(key, _)| *key)
        .collect();
    assert_eq!(recorded, [stays_key]);
}

/// A client that joins a group after the group lost an RTBH never had it.
#[test]
fn a_client_that_joins_after_an_rtbh_left_keeps_the_learned_route() {
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    let key = (Prefix::V4(prefix), 0);
    let mut manager = manager_with_dormant_waiter();
    let _source = connect_waiter_for(&mut manager, SOURCE, &[FAMILY]);
    let _mate = connect_under(&mut manager, MATE, &[], 65002, false);
    inject_rtbh(&mut manager, prefix);
    delete(&mut manager, prefix);
    let mut client = connect_under(&mut manager, OBSERVER, &[], 65002, false);
    announce(&mut manager, [prefix]);
    let mut rib = PeerRib::new();
    apply(&mut client, &mut rib, None);
    assert!(rib.contains_key(&key));
    let has = has_key_in_the_next_hold(
        &mut manager,
        OBSERVER,
        key,
        |manager| withdraw_received(manager, prefix),
        |manager| connect_under(manager, OBSERVER, &[], 65002, false),
    );
    assert!(has, "the client never had the RTBH");
}

/// An RTBH came and went before two clients connected. They then leave for
/// another group, which must not give them the old group's withdrawal.
#[test]
fn clients_that_change_groups_in_a_hold_keep_the_learned_route() {
    const THIRD: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 87);
    let other = [Prefix::V4(host(7, 1))];
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    let key = (Prefix::V4(prefix), 0);
    for clean in [false, true] {
        let mut manager = manager_with_dormant_waiter();
        let _source = connect_waiter_for(&mut manager, SOURCE, &[FAMILY]);
        let _mate = connect_under(&mut manager, MATE, &[], 65002, false);
        inject_rtbh(&mut manager, prefix);
        delete(&mut manager, prefix);
        let _client = connect_under(&mut manager, OBSERVER, &[], 65002, false);
        let _third = connect_under(&mut manager, THIRD, &[], 65002, false);
        let group = |manager: &RibManager, peer| manager.grouped_member_of(peer_v4(peer)).unwrap();
        assert_eq!(group(&manager, OBSERVER), group(&manager, MATE));
        announce(&mut manager, [prefix]);
        set_policy_of(&mut manager, &[OBSERVER, THIRD].map(peer_v4), &other, clean);
        assert_ne!(group(&manager, OBSERVER), group(&manager, MATE));
        let has = has_key_in_the_next_hold(
            &mut manager,
            OBSERVER,
            key,
            |manager| withdraw_received(manager, prefix),
            |manager| connect_under(manager, OBSERVER, &other, 65002, false),
        );
        assert!(has, "clean={clean}: the client never had the RTBH");
    }
}

/// A control community hides the RTBH from one client, which gets the learned
/// route behind it.
#[test]
fn a_client_that_an_rtbh_is_hidden_from_keeps_the_learned_route() {
    let prefix = host(9, 1);
    let key = (Prefix::V4(prefix), 0);
    let mut manager = manager_with_dormant_waiter();
    let _source = connect_waiter_for(&mut manager, SOURCE, &[FAMILY]);
    let _mate = connect_under(&mut manager, MATE, &[], 65005, true);
    let mut client = connect_under(&mut manager, OBSERVER, &[], 65004, true);
    announce_with_lp(&mut manager, prefix, 50);
    suppress_member_rtbh(&mut manager, prefix);
    let last = std::iter::from_fn(|| client.try_recv().ok())
        .flat_map(|update| {
            assert_eq!(update.unicast_withdrawals().count(), 0);
            update.announce.to_vec()
        })
        .last()
        .unwrap();
    assert_eq!(last.peer, peer_v4(SOURCE));
    let table = &manager.group_ribs[&manager.grouped_member_of(peer_v4(OBSERVER)).unwrap()].table;
    assert!(
        table
            .local_export_source(&key.0, 0)
            .is_some_and(|source| source.deferral_exempt)
    );
    let has = has_key_in_the_next_hold(
        &mut manager,
        OBSERVER,
        key,
        |manager| {
            delete(manager, prefix);
            withdraw_received(manager, prefix);
        },
        |manager| connect_under(manager, OBSERVER, &[], 65004, true),
    );
    assert!(has, "the client never had the RTBH");
}

fn announce_with_lp(manager: &mut RibManager, prefix: Ipv4Prefix, local_pref: u32) {
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: peer_v4(SOURCE),
        session_id: u64::from(SOURCE.octets()[3]),
        announced: vec![make_route_with_lp(prefix, SOURCE, local_pref)],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(manager);
}
