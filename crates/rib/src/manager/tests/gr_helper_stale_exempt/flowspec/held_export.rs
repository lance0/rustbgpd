//! Inside a hold a learned rule can turn into one that a client may no
//! longer have. The client's normal export check decides that: it withdraws
//! the rule at once from a client that may not have it, and every other
//! change waits for the release. Received VPN rules never reach the RIB, so
//! only the two global families are covered.

use super::*;

/// Accepts neither long-lived stale rules nor, as an external peer,
/// `NO_EXPORT` ones.
const EXTERNAL: Ipv4Addr = OBSERVER;
/// External and capable of long-lived graceful restart.
const LONG_LIVED: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 84);
/// Internal, and not capable of long-lived graceful restart.
const INTERNAL: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 86);
/// Internal, and a client of this route reflector.
const REFLECTED: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 87);
const CLIENTS: [Ipv4Addr; 3] = [EXTERNAL, LONG_LIVED, INTERNAL];
/// The external client's export policy rejects rules that carry this (65000:666).
const REJECTED: u32 = 0xfde8_029a;

/// What turns the rule into one that some clients may not have.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Reason {
    /// The source sends the rule again with this community.
    Community(u32),
    /// The source leaves and its rules become long-lived stale.
    LongLivedStale,
    /// The external client's policy changes and denies the rule.
    PolicyDenies,
    /// The external client's policy changes and adds `NO_ADVERTISE`.
    PolicyAddsNoAdvertise,
}

const REASONS: [(Reason, &[Ipv4Addr]); 8] = [
    (
        Reason::Community(rustbgpd_wire::COMMUNITY_NO_ADVERTISE),
        &CLIENTS,
    ),
    (
        Reason::Community(rustbgpd_wire::COMMUNITY_NO_EXPORT),
        &[EXTERNAL, LONG_LIVED],
    ),
    (
        Reason::Community(rustbgpd_wire::COMMUNITY_NO_EXPORT_SUBCONFED),
        &[EXTERNAL, LONG_LIVED],
    ),
    (
        Reason::Community(rustbgpd_wire::COMMUNITY_LLGR_STALE),
        &[EXTERNAL],
    ),
    (Reason::Community(REJECTED), &[EXTERNAL]),
    (Reason::LongLivedStale, &[EXTERNAL]),
    (Reason::PolicyDenies, &[EXTERNAL]),
    (Reason::PolicyAddsNoAdvertise, &[EXTERNAL]),
];

/// The external client's export policy: rejects [`REJECTED`], then applies
/// `action` to every rule.
fn policy(action: Option<rustbgpd_policy::PolicyAction>, add: &[u32]) -> PolicyChain {
    let mut chain = private_policy(None);
    let entries = &mut chain.policies[0].policy.entries;
    let mut reject = entries[0].clone();
    reject.match_neighbor_set = None;
    let mut every = reject.clone();
    reject.match_community = vec![rustbgpd_policy::CommunityMatch::Standard { value: REJECTED }];
    entries.push(reject);
    if let Some(action) = action {
        every.action = action;
        every.modifications.communities_add = add.to_vec();
        entries.push(every);
    }
    PolicyChain::from_named(chain.policies)
}

fn learned(afi: Afi) -> FlowSpecRoute {
    let mut route = rule(Case { afi, ..PLAIN }, 1, peer_v4(SOURCE));
    route.peer = peer_v4(SOURCE);
    route
}

type Clients = Vec<(Ipv4Addr, mpsc::Receiver<OutboundRouteUpdate>)>;

fn connect_client(
    manager: &mut RibManager,
    client: Ipv4Addr,
    family: (Afi, Safi),
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let peer = peer_v4(client);
    let session_id = u64::from(client.octets()[3]);
    manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
        peer,
        session_id,
        peer_restart_state: false,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: vec![],
        peer_enhanced_refresh: false,
        peer_llgr_families: vec![],
        local_llgr_stale_time: 0,
    });
    let (tx, rx) = mpsc::channel(16);
    let mut up = super::super::lifecycle::test_peer_up(peer, session_id, tx);
    if let RibUpdate::PeerUp {
        sendable_families,
        negotiated_llgr_families,
        export_policy,
        is_ebgp,
        route_reflector_client,
        ..
    } = &mut up
    {
        *sendable_families = vec![FAMILY, family];
        *is_ebgp = ![INTERNAL, REFLECTED].contains(&client);
        *route_reflector_client = client == REFLECTED;
        if client == LONG_LIVED {
            *negotiated_llgr_families = vec![family];
        }
        if client == EXTERNAL {
            *export_policy = Some(policy(None, &[]));
        }
    }
    manager.handle_update(up);
    rx
}

/// The source, whose rules survive a restart. `reflected` makes it internal:
/// a reflector client or not.
fn connect_source(
    manager: &mut RibManager,
    family: (Afi, Safi),
    reflected: Option<bool>,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let peer = peer_v4(SOURCE);
    let session_id = u64::from(SOURCE.octets()[3]);
    manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
        peer,
        session_id,
        peer_restart_state: false,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: preserved([family]),
        peer_enhanced_refresh: false,
        peer_llgr_families: vec![long_lived(family)],
        local_llgr_stale_time: 120,
    });
    let (tx, rx) = mpsc::channel(16);
    let mut up = super::super::lifecycle::test_peer_up(peer, session_id, tx);
    if let RibUpdate::PeerUp {
        sendable_families,
        is_ebgp,
        route_reflector_client,
        ..
    } = &mut up
    {
        *sendable_families = vec![family];
        *is_ebgp = reflected.is_none();
        *route_reflector_client = reflected == Some(true);
    }
    manager.handle_update(up);
    rx
}

fn set_policy(manager: &mut RibManager, chain: &PolicyChain) {
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
        replacements: super::super::update_groups::batch_replacements(&[peer_v4(EXTERNAL)], chain),
        reply,
    });
    let pending = response.try_recv().unwrap().unwrap();
    super::super::update_groups::finish_paced_replacements(manager, pending, chain);
}

fn long_lived((afi, safi): (Afi, Safi)) -> rustbgpd_wire::LlgrFamily {
    rustbgpd_wire::LlgrFamily {
        afi,
        safi,
        forwarding_preserved: true,
        stale_time: 120,
    }
}

fn apply_reason(manager: &mut RibManager, reason: Reason, route: &FlowSpecRoute) {
    let mut route = route.clone();
    match reason {
        Reason::Community(community) => {
            AttrSet::edit(&mut route.attributes, |attrs| {
                attrs.push(PathAttribute::Communities(vec![community]));
            });
            learn(manager, vec![route]);
        }
        Reason::LongLivedStale => {
            let family = route.family();
            manager.handle_update(RibUpdate::PeerGracefulRestart {
                peer: peer_v4(SOURCE),
                session_id: u64::from(SOURCE.octets()[3]),
                restart_time: 0,
                stale_routes_time: 360,
                gr_families: vec![family],
                peer_notification_gr: false,
                peer_llgr_capable: true,
                peer_llgr_families: vec![long_lived(family)],
                llgr_stale_time: 120,
            });
            drain_source_departure(manager);
            let row = manager.ribs[&peer_v4(SOURCE)].get_flowspec(&route.key());
            assert!(row.unwrap().is_llgr_stale);
        }
        Reason::PolicyDenies => {
            set_policy(
                manager,
                &policy(Some(rustbgpd_policy::PolicyAction::Deny), &[]),
            );
        }
        Reason::PolicyAddsNoAdvertise => {
            let add = [rustbgpd_wire::COMMUNITY_NO_ADVERTISE];
            set_policy(
                manager,
                &policy(Some(rustbgpd_policy::PolicyAction::Permit), &add),
            );
        }
    }
}

/// Each change a client is sent: the announced attributes and stale mark,
/// or `None` for a withdrawal.
type Changes = Vec<Option<(Vec<PathAttribute>, bool)>>;

fn changes(manager: &mut RibManager, clients: &mut Clients) -> HashMap<Ipv4Addr, Changes> {
    drain_resync_ticks(manager);
    clients
        .iter_mut()
        .map(|(client, rx)| {
            let mut all = vec![];
            while let Ok(update) = rx.try_recv() {
                all.extend(update.flowspec_withdraw.iter().map(|_| None));
                all.extend(
                    update
                        .flowspec_announce
                        .iter()
                        .map(|route| Some((route.attributes.to_vec(), route.is_llgr_stale))),
                );
            }
            (*client, all)
        })
        .collect()
}

/// The change arrives inside the hold, or with no hold at all. `full` keeps
/// every writer full until the change is over. Returns what each client is
/// sent for the change and, with a hold, at its release.
fn history(
    afi: Afi,
    reason: Reason,
    hold: bool,
    full: bool,
    lift: bool,
) -> [HashMap<Ipv4Addr, Changes>; 2] {
    let route = learned(afi);
    let family = route.family();
    let mut manager = holding_manager(family);
    let mut _source = connect_waiter_for(&mut manager, SOURCE, &[family]);
    let mut clients: Clients = CLIENTS
        .map(|client| (client, connect_client(&mut manager, client, family)))
        .into();
    learn(&mut manager, vec![route.clone()]);
    for (client, sent) in changes(&mut manager, &mut clients) {
        assert_eq!(sent.len(), 1, "{client} reads the rule before the hold");
        assert!(sent[0].is_some());
    }
    let _waiter = hold.then(|| connect_waiter_for(&mut manager, WAITER, &[family]));
    assert_eq!(manager.selection_deferred(family), hold);
    let occupied = full
        .then(|| CLIENTS.map(|client| occupy(&manager.outbound_peers[&peer_v4(client)].clone())));
    apply_reason(&mut manager, reason, &route);
    if hold && !full && matches!(reason, Reason::Community(_)) {
        // Rules that wait never reach the commit gate, which would refuse
        // the whole update and leave the repair to a resync.
        assert!(manager.dirty_peers.is_empty(), "{afi:?} {reason:?}");
    }
    drain_resync_ticks(&mut manager);
    drop(occupied);
    let changed = changes(&mut manager, &mut clients);
    if lift {
        // The rule may go to everyone again. That is new to a client that
        // lost it, so it waits like any other received rule.
        if reason == Reason::LongLivedStale {
            _source = connect_source(&mut manager, family, None);
        }
        set_policy(&mut manager, &policy(None, &[]));
        learn(&mut manager, vec![route]);
        for (client, sent) in changes(&mut manager, &mut clients) {
            assert_eq!(sent, [], "{afi:?} {reason:?} {client}");
        }
    }
    if hold {
        release(&mut manager, family);
        assert!(!manager.selection_deferred(family));
    }
    [changed, changes(&mut manager, &mut clients)]
}

#[test]
fn rule_a_client_may_no_longer_have_leaves_at_once() {
    for afi in [Afi::Ipv4, Afi::Ipv6] {
        for (reason, barred) in REASONS {
            for full in [false, true] {
                let case = format!("{afi:?} {reason:?} full={full}");
                let [direct, _] = history(afi, reason, false, full, false);
                let [held, released] = history(afi, reason, true, full, false);
                for client in CLIENTS {
                    let case = format!("{case} {client}");
                    // Without a hold the source's departure can show too.
                    let direct = direct[&client].last();
                    if barred.contains(&client) {
                        assert_eq!(direct, Some(&None), "{case}: no hold");
                        assert_eq!(held[&client], [None], "{case}: in the hold");
                        assert_eq!(released[&client], [], "{case}: at the release");
                    } else {
                        assert!(!matches!(direct, Some(None)), "{case}: no hold");
                        assert_eq!(held[&client], [], "{case}: in the hold");
                        assert_eq!(released[&client].last(), direct, "{case}");
                        assert!(released[&client].len() <= 1, "{case}");
                    }
                }
            }
        }
    }
}

/// A client that lost the rule gets it back at the release if the reason
/// went away inside the hold. The others see nothing at all.
#[test]
fn rule_allowed_again_inside_the_hold_returns_at_the_release() {
    for afi in [Afi::Ipv4, Afi::Ipv6] {
        for (reason, barred) in REASONS {
            let [held, released] = history(afi, reason, true, false, true);
            for client in CLIENTS {
                let case = format!("{afi:?} {reason:?} {client}");
                let lost = barred.contains(&client);
                assert_eq!(held[&client].len(), usize::from(lost), "{case}");
                let expected: Changes = lost
                    .then(|| Some((learned(afi).attributes.to_vec(), false)))
                    .into_iter()
                    .collect();
                assert_eq!(released[&client], expected, "{case}");
            }
        }
    }
}

/// The client read an injected rule and then the learned one, and left. If
/// it may not have the learned rule now, it is told so when it returns.
#[test]
fn returning_client_drops_a_rule_it_may_no_longer_have() {
    for afi in [Afi::Ipv4, Afi::Ipv6] {
        for (reason, barred) in REASONS {
            for while_away in [true, false] {
                let case = format!("{afi:?} {reason:?} while_away={while_away}");
                let policy_change =
                    matches!(reason, Reason::PolicyDenies | Reason::PolicyAddsNoAdvertise);
                if while_away && policy_change {
                    continue; // The new session would replace the policy.
                }
                let route = learned(afi);
                let (key, family) = (route.selection_key(), route.family());
                let mut manager = holding_manager(family);
                let _source = connect_waiter_for(&mut manager, SOURCE, &[family]);
                let mut old = connect_client(&mut manager, EXTERNAL, family);
                learn(&mut manager, vec![route.clone()]);
                inject(
                    &mut manager,
                    rule(Case { afi, ..PLAIN }, 1, crate::PeerId::LOCAL),
                );
                let (reply, mut response) = oneshot::channel();
                manager.handle_withdraw_flowspec(key.clone(), false, "", false, None, reply);
                assert!(response.try_recv().unwrap().unwrap().removed);
                drain_resync_ticks(&mut manager);
                let mut rules = Rules::new();
                read(&mut old, &mut rules, family, &[]);
                assert_eq!(rules[&key].0, peer_v4(SOURCE), "{case}");
                let _waiter = connect_waiter_for(&mut manager, WAITER, &[family]);
                end_session(&mut manager, family);
                if while_away {
                    apply_reason(&mut manager, reason, &route);
                }
                let mut clients = vec![(EXTERNAL, connect_client(&mut manager, EXTERNAL, family))];
                if !while_away {
                    let before = changes(&mut manager, &mut clients);
                    assert_eq!(before[&EXTERNAL], [], "{case}");
                    apply_reason(&mut manager, reason, &route);
                }
                let sent = changes(&mut manager, &mut clients);
                assert!(manager.eor_withheld(peer_v4(EXTERNAL), family), "{case}");
                let expected: Changes = barred
                    .contains(&EXTERNAL)
                    .then_some(None)
                    .into_iter()
                    .collect();
                assert_eq!(sent[&EXTERNAL], expected, "{case}");
            }
        }
    }
}

/// The same for an injected rule that the client read in its last session:
/// the rule is still injected, but this client may not have it any more.
#[test]
fn returning_client_drops_an_injected_rule_it_may_no_longer_have() {
    for afi in [Afi::Ipv4, Afi::Ipv6] {
        for (reason, barred) in REASONS {
            if reason == Reason::LongLivedStale {
                continue;
            }
            let case = format!("{afi:?} {reason:?}");
            let mut route = rule(Case { afi, ..PLAIN }, 1, crate::PeerId::LOCAL);
            let family = route.family();
            let mut manager = holding_manager(family);
            let mut old = connect_client(&mut manager, EXTERNAL, family);
            inject(&mut manager, route.clone());
            drain_resync_ticks(&mut manager);
            let mut rules = Rules::new();
            read(&mut old, &mut rules, family, &[]);
            assert_eq!(rules.len(), 1, "{case}");
            let _waiter = connect_waiter_for(&mut manager, WAITER, &[family]);
            end_session(&mut manager, family);
            if let Reason::Community(community) = reason {
                AttrSet::edit(&mut route.attributes, |attrs| {
                    attrs.push(PathAttribute::Communities(vec![community]));
                });
                inject(&mut manager, route);
                let mut clients = vec![(EXTERNAL, connect_client(&mut manager, EXTERNAL, family))];
                let sent = changes(&mut manager, &mut clients);
                assert_eq!(
                    sent[&EXTERNAL].contains(&None),
                    barred.contains(&EXTERNAL),
                    "{case}"
                );
                assert_eq!(sent[&EXTERNAL].len(), 1, "{case}");
            } else {
                let mut clients = vec![(EXTERNAL, connect_client(&mut manager, EXTERNAL, family))];
                let sent = changes(&mut manager, &mut clients);
                assert_eq!(sent[&EXTERNAL].len(), 1, "{case}: sent again");
                apply_reason(&mut manager, reason, &route);
                let sent = changes(&mut manager, &mut clients);
                assert_eq!(sent[&EXTERNAL], [None], "{case}");
            }
            assert!(manager.eor_withheld(peer_v4(EXTERNAL), family), "{case}");
        }
    }
}

/// The source restarts with the other reflector role. Only an internal
/// client that is not a reflector client may lose or gain its rules.
#[test]
fn rule_of_a_source_that_changes_its_reflector_role() {
    const RECEIVERS: [Ipv4Addr; 3] = [EXTERNAL, INTERNAL, REFLECTED];
    for afi in [Afi::Ipv4, Afi::Ipv6] {
        for hold in [false, true] {
            for (reflected, resend) in [(true, true), (true, false), (false, true), (false, false)]
            {
                let case = format!("{afi:?} hold={hold} now={reflected} resend={resend}");
                let mut route = learned(afi);
                route.origin_type = crate::route::RouteOrigin::Ibgp;
                let family = route.family();
                let mut manager = holding_manager(family);
                manager.cluster_id = Some(Ipv4Addr::new(192, 0, 2, 1));
                let _old = connect_source(&mut manager, family, Some(!reflected));
                let mut clients: Clients = RECEIVERS
                    .map(|client| (client, connect_client(&mut manager, client, family)))
                    .into();
                learn(&mut manager, vec![route.clone()]);
                let before = changes(&mut manager, &mut clients);
                for client in RECEIVERS {
                    let reads = client != INTERNAL || !reflected;
                    assert_eq!(before[&client].len(), usize::from(reads), "{case} {client}");
                }
                let _waiter = hold.then(|| connect_waiter_for(&mut manager, WAITER, &[family]));
                manager.handle_update(RibUpdate::PeerGracefulRestart {
                    peer: peer_v4(SOURCE),
                    session_id: u64::from(SOURCE.octets()[3]),
                    restart_time: 120,
                    stale_routes_time: 360,
                    gr_families: vec![family],
                    peer_notification_gr: false,
                    peer_llgr_capable: true,
                    peer_llgr_families: vec![long_lived(family)],
                    llgr_stale_time: 120,
                });
                drain_source_departure(&mut manager);
                let _new = connect_source(&mut manager, family, Some(reflected));
                if resend {
                    learn(&mut manager, vec![route.clone()]);
                }
                let changed = changes(&mut manager, &mut clients);
                assert_eq!(manager.selection_deferred(family), hold, "{case}");
                if hold {
                    release(&mut manager, family);
                }
                let released = changes(&mut manager, &mut clients);
                for client in RECEIVERS {
                    let case = format!("{case} {client}");
                    let (changed, released) = (&changed[&client], &released[&client]);
                    if client != INTERNAL {
                        assert!(!changed.contains(&None), "{case}");
                        assert!(!released.contains(&None), "{case}");
                        assert!(!hold || changed.is_empty(), "{case}");
                    } else if reflected {
                        // New to this client, so it waits for the release.
                        assert_eq!(changed.is_empty(), hold, "{case}");
                        assert_eq!(released.len(), usize::from(hold), "{case}");
                        assert!(!changed.contains(&None) && !released.contains(&None));
                    } else {
                        assert_eq!(changed.last(), Some(&None), "{case}");
                        assert!(!hold || changed.len() == 1, "{case}");
                        assert_eq!(*released, [], "{case}");
                    }
                }
            }
        }
    }
}

/// The client is back with a full writer, inside its End-of-RIB window. The
/// rule that it kept from the last session is still wanted, so it stays.
/// Then the policy changes while a resync waits for the writer, and that
/// resync is paged. If the new policy bars the rule, the client must not keep
/// it until the window ends.
#[tokio::test(start_paused = true)]
#[expect(clippy::too_many_lines, reason = "one session's history in order")]
async fn a_policy_change_in_pages_drops_a_kept_rule_that_it_bars() {
    for barred in [true, false] {
        crate::loc_rib::TEST_PAGE_ROWS.set(4);
        let injected = rule(PLAIN, 1, crate::PeerId::LOCAL);
        let (key, family) = (injected.selection_key(), injected.family());
        let client = peer_v4(OBSERVER);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
        let mut manager = RibManager::new(
            mpsc::channel(8).1,
            dummy_query_rx(),
            None,
            None,
            BgpMetrics::new(),
        )
        .with_eor_grace(crate::EorGraceConfig {
            peers: vec![crate::EorGracePeerConfig {
                peer: client.into(),
                deadline,
                families: vec![family],
            }],
            replay_owners: vec![],
        });
        manager.initial_member_replays.min_routes = Some(1);
        manager.initial_dump_defer_min_routes = 1;
        let host = |n| Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, n), 32));
        let bars = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 1), 32));
        let before = deny_prefixes_chain(&[host(250)]);
        let after = deny_prefixes_chain(&[if barred { bars } else { host(251) }]);
        let _source = connect_waiter_for(&mut manager, SOURCE, &[family]);
        let receive = |manager: &mut RibManager, hosts: std::ops::Range<u8>| {
            let rows = hosts
                .map(|n| {
                    let mut row = make_route_with_lp(Ipv4Prefix::new(SOURCE, 32), SOURCE, 100);
                    row.prefix = host(n);
                    row
                })
                .collect();
            manager.handle_update(super::super::lifecycle::test_session_routes_received(
                peer_v4(SOURCE),
                u64::from(SOURCE.octets()[3]),
                rows,
            ));
            drain_route_chunks(manager);
        };
        receive(&mut manager, 0..40);
        let connect = |manager: &mut RibManager, session_id, full| {
            let families = [FAMILY, family];
            let export = Some(before.clone());
            connect_with(manager, session_id, &families, full, true, export)
        };
        let settle = |manager: &mut RibManager| {
            for _ in 0..200 {
                manager.wake_initial_member_replay();
                manager.advance_pending_initial_registration();
                manager.resync_dirty_peers_bounded();
            }
        };
        // Another client already has the table that the client moves to.
        let (other, _other) = mpsc::channel(64);
        let mut up = super::super::lifecycle::test_peer_up(peer_v4(INTERNAL), 1, other);
        if let RibUpdate::PeerUp {
            sendable_families,
            export_policy,
            ..
        } = &mut up
        {
            *sendable_families = vec![FAMILY, family];
            *export_policy = Some(after.clone());
        }
        manager.handle_update(up);
        let (_old, mut old, _) = connect(&mut manager, SESSION, false);
        inject(&mut manager, injected.clone());
        settle(&mut manager);
        let mut rules = Rules::new();
        read(&mut old, &mut rules, family, &[]);
        assert_eq!(rules.len(), 1);
        end_session(&mut manager, family);
        let (writer, mut new, full) = connect(&mut manager, SESSION + 1, true);
        settle(&mut manager);
        assert!(manager.is_initial_member_replay(client), "a paged join");
        // The writer has room again. The next change checks the kept rule:
        // it is still wanted, and its turn to go out has not come.
        drop(full);
        receive(&mut manager, 40..41);
        // The pages end. The rule waits for the next tick.
        for _ in 0..60 {
            manager.wake_initial_member_replay();
            manager.advance_pending_initial_registration();
            read(&mut new, &mut rules, family, &[]);
        }
        assert!(!manager.is_initial_member_replay(client));

        let full = occupy(&writer);
        let (reply, _response) = oneshot::channel();
        manager.handle_update(RibUpdate::RefreshPeerOutbound {
            peer: client,
            reply,
            done: None,
        });
        let (reply, mut response) = oneshot::channel();
        manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements: super::super::update_groups::batch_replacements(&[client], &after),
            reply,
        });
        let pending = response.try_recv().unwrap().unwrap();
        super::super::update_groups::finish_paced_replacements(&mut manager, pending, &after);
        let carried = manager.helper_stale_exempt.get(&client);
        assert!(
            carried.is_some_and(|carried| carried.settled),
            "{carried:?}"
        );
        drop(full);
        manager.resync_dirty_peers_bounded();
        assert!(manager.is_member_reconcile(client), "a paged resync");
        for _ in 0..60 {
            manager.wake_initial_member_replay();
            manager.advance_pending_initial_registration();
            manager.resync_dirty_peers_bounded();
            read(&mut new, &mut rules, family, &[]);
        }
        assert!(!manager.is_initial_member_replay(client));
        assert!(manager.eor_withheld(client, family), "inside the window");
        assert_eq!(rules.contains_key(&key), !barred, "barred: {barred}");
    }
}
