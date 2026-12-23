//! An injected `FlowSpec` rule that is deleted, or whose lease expires, while
//! a GR helper's session ends must leave the helper inside the next session's
//! hold, as an RTBH does.

use std::collections::HashMap;
use std::num::NonZeroU64;

use super::*;
use crate::injection_lease::{GuardedFence, LeaseConflict, LeaseGeneration};
use crate::route::{FlowSpecKey, FlowSpecRoute};
use crate::update::{InjectOutcome, RibCommandError};

mod held_export;
mod held_learned;
mod pages;

const SESSION: u64 = 82;

/// When the rule is removed, relative to the client's flap and the hold.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Removed {
    /// Behind a full writer, before the hold and the flap.
    BeforeTheHold,
    /// Behind a full writer, inside the hold and before the flap.
    BehindAFullWriter,
    /// Its withdrawal is queued and dropped with the session.
    Unread,
    /// Inside the hold, while the client is away.
    WhileAway,
    /// While the client is away, before the hold starts.
    WhileAwayBeforeTheHold,
    /// After the client is back, before its table is admitted.
    BeforeTheTable,
}

#[derive(Clone, Copy, Debug)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent dimensions of one test history"
)]
struct Case {
    afi: Afi,
    vpn: bool,
    removed: Removed,
    leased: bool,
    /// A learned rule for the same key waits in the hold.
    learned: bool,
    grouped: bool,
}

/// The client's rules, each with its source and whether it is stale.
type Rules = HashMap<FlowSpecKey, (PeerId, bool)>;

fn rule(case: Case, host: u8, peer: PeerId) -> FlowSpecRoute {
    let mut route = make_flowspec_route(SOURCE);
    route.afi = case.afi;
    let prefix = match case.afi {
        Afi::Ipv6 => rustbgpd_wire::FlowSpecPrefix::V6(rustbgpd_wire::Ipv6PrefixOffset {
            prefix: Ipv6Prefix::new(format!("2001:db8::{host}").parse().unwrap(), 128),
            offset: 0,
        }),
        _ => rustbgpd_wire::FlowSpecPrefix::V4(Ipv4Prefix::new(
            Ipv4Addr::new(198, 51, 100, host),
            32,
        )),
    };
    route.rule.components = vec![rustbgpd_wire::FlowSpecComponent::DestinationPrefix(prefix)];
    route.rd = case.vpn.then_some(rustbgpd_wire::RouteDistinguisher([
        0, 0, 0xfb, 0xf4, 0, 0, 0, 40,
    ]));
    if peer == crate::PeerId::LOCAL {
        route.peer = peer;
        route.origin_type = crate::route::RouteOrigin::Local;
        route.peer_router_id = Ipv4Addr::UNSPECIFIED;
        // Preferred over the learned rule.
        route.attributes = AttrSet::new(vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath { segments: vec![] }),
            PathAttribute::LocalPref(200),
        ]);
    }
    route
}

/// Applies every queued update; `kept` stays at the client after each one.
fn read(
    rx: &mut mpsc::Receiver<OutboundRouteUpdate>,
    rules: &mut Rules,
    family: (Afi, Safi),
    kept: &[FlowSpecKey],
) -> usize {
    let mut markers = 0;
    while let Ok(update) = rx.try_recv() {
        assert!(
            (update.flowspec_withdraw.is_empty() && update.flowspec_announce.is_empty())
                || update.exact_export_snapshot.is_some(),
            "a route-bearing envelope needs its export snapshot"
        );
        for key in &update.flowspec_withdraw {
            rules.remove(key);
        }
        for route in &update.flowspec_announce {
            rules.insert(route.selection_key(), (route.peer, false));
        }
        if update.end_of_rib.contains(&family) {
            markers += 1;
            rules.retain(|_, (_, stale)| !*stale);
        }
        for key in kept {
            assert!(rules.contains_key(key), "a kept rule left the client");
        }
    }
    markers
}

fn connect(
    manager: &mut RibManager,
    session_id: u64,
    family: (Afi, Safi),
    grouped: bool,
    full: bool,
) -> Session {
    // The unicast family gives the client an update group.
    let export = (!grouped).then(|| private_policy(None));
    connect_with(manager, session_id, &[FAMILY, family], full, true, export)
}

fn connect_with(
    manager: &mut RibManager,
    session_id: u64,
    families: &[(Afi, Safi)],
    full: bool,
    helper: bool,
    export: Option<rustbgpd_policy::PolicyChain>,
) -> Session {
    connect_gr(manager, session_id, families, full, helper, export, vec![])
}

/// [`connect_with`] for a client whose own End-of-RIB `gr_families` promise.
fn connect_gr(
    manager: &mut RibManager,
    session_id: u64,
    families: &[(Afi, Safi)],
    full: bool,
    helper: bool,
    export: Option<rustbgpd_policy::PolicyChain>,
    gr_families: Vec<(Afi, Safi)>,
) -> Session {
    let client = peer_v4(OBSERVER);
    manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
        peer: client,
        session_id,
        peer_restart_state: false,
        peer_gr_helper: helper,
        peer_restart_time: 120,
        peer_gr_families: gr_families,
        peer_enhanced_refresh: false,
        peer_llgr_families: vec![],
        local_llgr_stale_time: 0,
    });
    let (tx, rx) = mpsc::channel(16);
    let occupied = if full { occupy(&tx) } else { Vec::new() };
    let mut up = super::super::lifecycle::test_peer_up(client, session_id, tx.clone());
    if let RibUpdate::PeerUp {
        sendable_families,
        export_policy,
        ..
    } = &mut up
    {
        *sendable_families = families.to_vec();
        *export_policy = export;
    }
    manager.handle_update(up);
    (tx, rx, occupied)
}

fn inject(manager: &mut RibManager, route: FlowSpecRoute) {
    let (reply, mut response) = oneshot::channel();
    manager.handle_inject_flowspec(route, reply);
    response.try_recv().unwrap().unwrap();
}

/// [`inject`], under a five-second lease if the case has one.
fn inject_as(manager: &mut RibManager, case: Case, route: FlowSpecRoute) {
    if !case.leased {
        return inject(manager, route);
    }
    let (reply, mut response) = oneshot::channel();
    manager.handle_inject_leased_flowspec(route, "owner", 5, reply);
    response.try_recv().unwrap().unwrap();
}

async fn remove(manager: &mut RibManager, case: Case, key: FlowSpecKey) {
    if case.leased {
        tokio::time::advance(Duration::from_secs(5)).await;
        let (expired, _) = manager.injection_leases().take_expired();
        assert_eq!(expired.len(), 1);
        manager.handle_expire_injection_leases(&expired);
    } else {
        let (reply, mut response) = oneshot::channel();
        manager.handle_withdraw_flowspec(key, false, "", false, None, reply);
        response.try_recv().unwrap().unwrap();
    }
}

/// A manager whose hold on `family` starts when the waiter connects.
fn holding_manager(family: (Afi, Safi)) -> RibManager {
    RibManager::new(
        mpsc::channel(8).1,
        dummy_query_rx(),
        None,
        Some(Ipv4Addr::new(10, 255, 0, 254)),
        BgpMetrics::new(),
    )
    .with_selection_deferral(SelectionDeferralConfig {
        timeout: Duration::from_secs(60),
        waiters: vec![SelectionDeferralWaiterConfig {
            peer: peer_v4(WAITER).into(),
            families: vec![family],
        }],
    })
}

fn learn(manager: &mut RibManager, flowspec_announced: Vec<FlowSpecRoute>) {
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: peer_v4(SOURCE),
        session_id: u64::from(SOURCE.octets()[3]),
        announced: vec![],
        withdrawn: vec![],
        flowspec_announced,
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(manager);
}

pub(super) fn end_session(manager: &mut RibManager, family: (Afi, Safi)) {
    end_session_id(manager, SESSION, family);
}

fn end_session_id(manager: &mut RibManager, session_id: u64, family: (Afi, Safi)) {
    manager.handle_update(RibUpdate::PeerGracefulRestart {
        peer: peer_v4(OBSERVER),
        session_id,
        restart_time: 120,
        stale_routes_time: 360,
        gr_families: vec![family],
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: vec![],
        llgr_stale_time: 0,
    });
    drain_source_departure(manager);
}

fn release(manager: &mut RibManager, family: (Afi, Safi)) {
    manager.handle_update(RibUpdate::EndOfRib {
        peer: peer_v4(WAITER),
        session_id: u64::from(WAITER.octets()[3]),
        afi: family.0,
        safi: family.1,
    });
}

/// Runs one history; `Err` says what is wrong at the client.
async fn flap(case: Case) -> Result<(), &'static str> {
    let family = rule(case, 1, peer_v4(SOURCE)).family();
    let mut manager = holding_manager(family);
    let _source = connect_waiter_for(&mut manager, SOURCE, &[family]);
    let removed = rule(case, 1, crate::PeerId::LOCAL);
    let kept = rule(case, 2, crate::PeerId::LOCAL);
    let ordinary = rule(case, 3, peer_v4(SOURCE));
    let mut announced = vec![ordinary.clone()];
    if case.learned {
        announced.push(rule(case, 1, peer_v4(SOURCE)));
    }
    learn(&mut manager, announced);

    let (old_tx, mut old_rx, _) = connect(&mut manager, SESSION, family, case.grouped, false);
    inject_as(&mut manager, case, removed.clone());
    inject(&mut manager, kept.clone());
    manager.resync_dirty_peers_bounded();
    let mut rules = Rules::new();
    read(&mut old_rx, &mut rules, family, &[]);
    let removed = removed.selection_key();
    let never_leave = [kept.selection_key(), ordinary.selection_key()];
    assert_eq!(rules[&removed], (crate::PeerId::LOCAL, false), "{case:?}");
    assert_eq!(rules.len(), 3, "{case:?}");

    let mut waiter = None;
    let mut full = Vec::new();
    if case.removed == Removed::BeforeTheHold {
        full = occupy(&old_tx);
        remove(&mut manager, case, removed.clone()).await;
    }
    if case.removed != Removed::WhileAwayBeforeTheHold {
        waiter = Some(connect_waiter_for(&mut manager, WAITER, &[family]));
    }
    match case.removed {
        Removed::BehindAFullWriter => {
            full = occupy(&old_tx);
            remove(&mut manager, case, removed.clone()).await;
        }
        Removed::Unread => remove(&mut manager, case, removed.clone()).await,
        _ => {}
    }
    end_session(&mut manager, family);
    drop((full, old_tx, old_rx));
    for (_, stale) in rules.values_mut() {
        *stale = true;
    }
    if matches!(
        case.removed,
        Removed::WhileAway | Removed::WhileAwayBeforeTheHold
    ) {
        remove(&mut manager, case, removed.clone()).await;
    }
    let _waiter = waiter.unwrap_or_else(|| connect_waiter_for(&mut manager, WAITER, &[family]));
    let (_new_tx, mut new_rx, occupied) = connect(
        &mut manager,
        SESSION + 1,
        family,
        case.grouped,
        case.removed == Removed::BeforeTheTable,
    );
    if case.removed == Removed::BeforeTheTable {
        remove(&mut manager, case, removed.clone()).await;
    }
    drop(occupied);
    let mut markers = 0;
    for _ in 0..6 {
        manager.resync_dirty_peers_bounded();
        markers += read(&mut new_rx, &mut rules, family, &never_leave);
    }
    assert!(manager.selection_deferred(family), "{case:?}");
    assert_eq!(markers, 0, "{case:?}: End-of-RIB waits for the release");
    assert_eq!(rules[&never_leave[0]], (crate::PeerId::LOCAL, false));
    if rules.contains_key(&removed) {
        return Err("the removed rule stays in the hold");
    }
    assert!(!manager.resync_tick_pending(), "{case:?}: the timer stops");

    release(&mut manager, family);
    for _ in 0..6 {
        manager.resync_dirty_peers_bounded();
        markers += read(&mut new_rx, &mut rules, family, &never_leave);
    }
    assert_eq!(markers, 1, "{case:?}");
    let source = peer_v4(SOURCE);
    let mut expected = Rules::from([
        (kept.selection_key(), (crate::PeerId::LOCAL, false)),
        (ordinary.selection_key(), (source, false)),
    ]);
    if case.learned {
        expected.insert(removed, (source, false));
    }
    if rules != expected {
        return Err("wrong table after the release");
    }
    assert!(manager.helper_stale_exempt.is_empty(), "{case:?}");
    assert!(manager.hold_exempt_withdrawn.is_empty(), "{case:?}");
    Ok(())
}

/// Red without the carry: every history keeps the removed rule until the
/// release.
#[tokio::test(start_paused = true)]
async fn removed_flowspec_rule_leaves_a_returning_helper_inside_the_hold() {
    let mut failed = Vec::new();
    for (afi, vpn) in [
        (Afi::Ipv4, false),
        (Afi::Ipv6, false),
        (Afi::Ipv4, true),
        (Afi::Ipv6, true),
    ] {
        for removed in [
            Removed::BeforeTheHold,
            Removed::BehindAFullWriter,
            Removed::Unread,
            Removed::WhileAway,
            Removed::WhileAwayBeforeTheHold,
            Removed::BeforeTheTable,
        ] {
            for bits in 0..8 {
                let case = Case {
                    afi,
                    vpn,
                    removed,
                    leased: bits & 1 != 0,
                    learned: bits & 2 != 0,
                    grouped: bits & 4 != 0,
                };
                if let Err(reason) = flap(case).await {
                    failed.push(format!("{case:?}: {reason}"));
                }
            }
        }
    }
    assert!(failed.is_empty(), "{} failed: {failed:#?}", failed.len());
}

const PLAIN: Case = Case {
    afi: Afi::Ipv4,
    vpn: false,
    removed: Removed::WhileAway,
    leased: false,
    learned: false,
    grouped: false,
};

/// Ticks until nothing more is sent; `kept` stays at the client throughout.
fn settle(
    manager: &mut RibManager,
    rx: &mut mpsc::Receiver<OutboundRouteUpdate>,
    rules: &mut Rules,
    family: (Afi, Safi),
    kept: &[FlowSpecKey],
) -> usize {
    (0..4)
        .map(|_| {
            manager.resync_dirty_peers_bounded();
            read(rx, rules, family, kept)
        })
        .sum()
}

/// A rule injected again before, while or after the client returns is never
/// withdrawn, even when the removal is already on record.
#[tokio::test]
async fn reinjected_flowspec_rule_never_leaves_the_helper() {
    for unread_removal in [false, true] {
        for full in [false, true] {
            // Injected again: while away, before the table, after a settle.
            for again in 0..3 {
                let injected = rule(PLAIN, 1, crate::PeerId::LOCAL);
                let (family, key) = (injected.family(), injected.selection_key());
                let label = format!("unread {unread_removal}, full {full}, again {again}");
                let mut manager = holding_manager(family);
                let (_old_tx, mut old_rx, _) = connect(&mut manager, SESSION, family, false, false);
                let _waiter = connect_waiter_for(&mut manager, WAITER, &[family]);
                let mut rules = Rules::new();
                inject(&mut manager, injected.clone());
                read(&mut old_rx, &mut rules, family, &[]);
                if unread_removal {
                    remove(&mut manager, PLAIN, key.clone()).await;
                }
                end_session(&mut manager, family);
                rules.get_mut(&key).unwrap().1 = true;
                if !unread_removal {
                    remove(&mut manager, PLAIN, key.clone()).await;
                }
                if again == 0 {
                    inject(&mut manager, injected.clone());
                }
                let (_new_tx, mut new_rx, occupied) =
                    connect(&mut manager, SESSION + 1, family, false, full);
                if again == 1 {
                    // The replay may already be queued, and is not yet read.
                    inject(&mut manager, injected.clone());
                }
                drop(occupied);
                let kept = [key.clone()];
                let keep = if again == 2 { &[][..] } else { &kept[..] };
                settle(&mut manager, &mut new_rx, &mut rules, family, keep);
                if again == 2 {
                    assert!(rules.is_empty(), "{label}: the removed rule left");
                    inject(&mut manager, injected);
                    read(&mut new_rx, &mut rules, family, &kept);
                }
                assert!(manager.selection_deferred(family), "{label}");
                assert_eq!(rules[&key], (crate::PeerId::LOCAL, false), "{label}");
                assert!(manager.helper_stale_exempt.is_empty(), "{label}");
                release(&mut manager, family);
                let markers = settle(&mut manager, &mut new_rx, &mut rules, family, &kept);
                assert_eq!(markers, 1, "{label}");
                assert_eq!(rules[&key], (crate::PeerId::LOCAL, false), "{label}");
            }
        }
    }
}

/// Only a returning Graceful Restart helper that negotiated the family again
/// gets a withdrawal for a rule removed while it was away.
#[tokio::test]
async fn other_returning_clients_get_no_extra_flowspec_withdrawal() {
    let injected = rule(PLAIN, 1, crate::PeerId::LOCAL);
    let (family, key) = (injected.family(), injected.selection_key());
    for (helper, holds, families) in [
        (true, true, vec![FAMILY, family]),
        (false, true, vec![FAMILY, family]),
        (true, true, vec![FAMILY]),
        // Without a hold in this process there is nothing to bridge.
        (true, false, vec![FAMILY, family]),
    ] {
        let label = format!("helper {helper}, holds {holds}, {families:?}");
        let mut manager = holding_manager(family);
        if !holds {
            manager.selection_deferral = None;
        }
        let all = [FAMILY, family];
        let (_old_tx, mut old_rx, _) =
            connect_with(&mut manager, SESSION, &all, false, helper, None);
        let _waiter = connect_waiter_for(&mut manager, WAITER, &[family]);
        inject(&mut manager, injected.clone());
        read(&mut old_rx, &mut Rules::new(), family, &[]);
        end_session(&mut manager, family);
        assert_eq!(
            !manager.helper_stale_exempt.is_empty(),
            helper && holds,
            "{label}"
        );
        remove(&mut manager, PLAIN, key.clone()).await;
        let (_new_tx, mut new_rx, _) =
            connect_with(&mut manager, SESSION + 1, &families, false, helper, None);
        let mut withdrawn = 0;
        for _ in 0..4 {
            manager.resync_dirty_peers_bounded();
            while let Ok(update) = new_rx.try_recv() {
                withdrawn += update.flowspec_withdraw.len();
            }
        }
        let expected = helper && holds && families.contains(&family);
        assert_eq!(withdrawn, usize::from(expected), "{label}");
    }
}

/// The record goes with the hold when the client never returns, and with the
/// neighbor when it is deleted.
#[tokio::test]
async fn flowspec_carry_is_released_without_a_return() {
    for deleted in [false, true] {
        let injected = rule(PLAIN, 1, crate::PeerId::LOCAL);
        let family = injected.family();
        let mut manager = holding_manager(family);
        let (_old_tx, _old_rx, _) = connect(&mut manager, SESSION, family, false, false);
        let _waiter = connect_waiter_for(&mut manager, WAITER, &[family]);
        inject(&mut manager, injected);
        end_session(&mut manager, family);
        assert_eq!(
            manager.helper_stale_exempt[&peer_v4(OBSERVER)].keys.len(),
            1
        );
        if deleted {
            manager.handle_update(RibUpdate::PeerDeleted {
                peer: peer_v4(OBSERVER),
                label: None,
                keep_series: false,
            });
            assert!(manager.selection_deferred(family));
        } else {
            release(&mut manager, family);
        }
        assert!(manager.helper_stale_exempt.is_empty(), "deleted {deleted}");
        assert!(
            manager.hold_exempt_withdrawn.is_empty(),
            "deleted {deleted}"
        );
    }
}

/// The checkpoints of one flush for a returned client that holds one removed
/// rule, while `others` rules are injected that it never got.
async fn returned_flush_work(others: u8) -> usize {
    let injected = rule(PLAIN, 1, crate::PeerId::LOCAL);
    let (family, key) = (injected.family(), injected.selection_key());
    let mut manager = holding_manager(family);
    let (_old_tx, _old_rx, _) = connect(&mut manager, SESSION, family, false, false);
    let _waiter = connect_waiter_for(&mut manager, WAITER, &[family]);
    inject(&mut manager, injected);
    end_session(&mut manager, family);
    for host in 0..others {
        inject(&mut manager, rule(PLAIN, 10 + host, crate::PeerId::LOCAL));
    }
    remove(&mut manager, PLAIN, key.clone()).await;
    let (_new_tx, _new_rx, occupied) = connect(&mut manager, SESSION + 1, family, false, true);
    drop(occupied);
    assert_eq!(
        manager.helper_stale_exempt[&peer_v4(OBSERVER)].keys,
        [key.into()].into()
    );
    let work = super::super::work_scaling::checkpoints_in(|| {
        manager.flush_helper_stale_exempt(&HashSet::new());
    });
    work["checkpoints"]
}

#[tokio::test]
async fn returned_flush_walks_only_the_clients_own_flowspec_record() {
    let few = returned_flush_work(8).await;
    assert!(few > 0);
    assert_eq!(returned_flush_work(64).await, few);
}

/// A learned rule the client was sent after the injected one was withdrawn is
/// the client's to keep, although the withdrawal is still on record.
#[tokio::test]
async fn learned_flowspec_rule_sent_after_the_removal_stays_at_the_helper() {
    let learned = rule(PLAIN, 1, peer_v4(SOURCE));
    let (family, key) = (learned.family(), learned.selection_key());
    let mut manager = holding_manager(family);
    let _source = connect_waiter_for(&mut manager, SOURCE, &[family]);
    let (_old_tx, mut old_rx, _) = connect(&mut manager, SESSION, family, false, false);
    let mut rules = Rules::new();
    inject(&mut manager, rule(PLAIN, 1, crate::PeerId::LOCAL));
    remove(&mut manager, PLAIN, key.clone()).await;
    assert!(!manager.hold_exempt_withdrawn.is_empty());
    learn(&mut manager, vec![learned]);
    read(&mut old_rx, &mut rules, family, &[]);
    assert_eq!(rules[&key], (peer_v4(SOURCE), false));

    let _waiter = connect_waiter_for(&mut manager, WAITER, &[family]);
    end_session(&mut manager, family);
    rules.get_mut(&key).unwrap().1 = true;
    let (_new_tx, mut new_rx, _) = connect(&mut manager, SESSION + 1, family, false, false);
    let kept = [key.clone()];
    settle(&mut manager, &mut new_rx, &mut rules, family, &kept);
    assert!(manager.selection_deferred(family));
    assert_eq!(rules[&key], (peer_v4(SOURCE), true));
    release(&mut manager, family);
    settle(&mut manager, &mut new_rx, &mut rules, family, &kept);
    assert_eq!(rules[&key], (peer_v4(SOURCE), false));
}

/// The new session may not have a rule that is still injected, so the stale
/// copy leaves at once. No timer keeps running for it.
#[tokio::test(start_paused = true)]
async fn denied_flowspec_rule_leaves_the_returning_helper_at_once() {
    for leased in [false, true] {
        let case = Case { leased, ..PLAIN };
        let injected = rule(case, 1, crate::PeerId::LOCAL);
        let (family, key) = (injected.family(), injected.selection_key());
        let mut manager = holding_manager(family);
        let (_old_tx, mut old_rx, _) = connect(&mut manager, SESSION, family, false, false);
        let mut rules = Rules::new();
        let _waiter = connect_waiter_for(&mut manager, WAITER, &[family]);
        inject_as(&mut manager, case, injected);
        read(&mut old_rx, &mut rules, family, &[]);
        end_session(&mut manager, family);
        rules.get_mut(&key).unwrap().1 = true;

        // The new session's export policy denies every rule.
        let any = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0));
        let mut deny = deny_prefixes_chain(&[any]);
        deny.policies[0].policy.entries[0].prefix = None;
        let deny = rustbgpd_policy::PolicyChain::from_named(deny.policies);
        let families = [FAMILY, family];
        let (_new_tx, mut new_rx, _) = connect_with(
            &mut manager,
            SESSION + 1,
            &families,
            false,
            true,
            Some(deny),
        );
        settle(&mut manager, &mut new_rx, &mut rules, family, &[]);
        assert!(manager.selection_deferred(family));
        assert!(rules.is_empty(), "leased {leased}: {rules:?}");
        assert!(manager.helper_stale_exempt.is_empty());
        assert!(!manager.resync_tick_pending(), "the timer stops");

        remove(&mut manager, case, key).await;
        assert_eq!(
            settle(&mut manager, &mut new_rx, &mut rules, family, &[]),
            0
        );
        assert!(rules.is_empty(), "leased {leased}: {rules:?}");
    }
}

/// The End-of-RIB grace window, and the wait for a neighbor that has not
/// returned, need no selection hold and no other client.
#[tokio::test(start_paused = true)]
async fn removed_flowspec_rule_leaves_a_returning_helper_inside_grace() {
    for (leased, sources) in [(false, false), (true, false), (false, true), (true, true)] {
        let case = Case { leased, ..PLAIN };
        let family = rule(case, 1, crate::PeerId::LOCAL).family();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
        let manager = RibManager::new(
            mpsc::channel(8).1,
            dummy_query_rx(),
            None,
            None,
            BgpMetrics::new(),
        );
        let mut manager = if sources {
            let source = SelectionDeferralWaiterConfig {
                peer: peer_v4(WAITER).into(),
                families: vec![family],
            };
            manager.with_eor_source_wait([source], tokio::time::Instant::now(), deadline)
        } else {
            manager.with_eor_grace(crate::EorGraceConfig {
                peers: vec![crate::EorGracePeerConfig {
                    peer: peer_v4(OBSERVER).into(),
                    deadline,
                    families: vec![family],
                }],
                replay_owners: vec![],
            })
        };
        let (mut rx, mut rules, live, _tx) = only_client_flap(&mut manager, case, vec![]).await;
        let markers = settle(&mut manager, &mut rx, &mut rules, family, &live);
        assert_eq!(markers, 0, "the End-of-RIB is held");
        let sent = Rules::from([(live[0].clone(), (crate::PeerId::LOCAL, false))]);
        assert_eq!(rules, sent, "leased {leased}");
        manager.expire_eor_holds(deadline);
        let markers = settle(&mut manager, &mut rx, &mut rules, family, &live);
        assert_eq!((markers, &rules), (1, &sent), "leased {leased}");
        assert!(manager.helper_stale_exempt.is_empty());
    }
}

/// A hold that waits only for the client that drops ends with its session, so
/// the End-of-RIB of the next session removes the rule at once.
#[tokio::test(start_paused = true)]
async fn hold_waiting_only_for_the_dropped_client_ends_with_it() {
    let family = rule(PLAIN, 1, crate::PeerId::LOCAL).family();
    let mut manager = RibManager::new(
        mpsc::channel(8).1,
        dummy_query_rx(),
        None,
        None,
        BgpMetrics::new(),
    )
    .with_selection_deferral(SelectionDeferralConfig {
        timeout: Duration::from_secs(60),
        waiters: vec![SelectionDeferralWaiterConfig {
            peer: peer_v4(OBSERVER).into(),
            families: vec![family],
        }],
    });
    let (mut rx, mut rules, live, _tx) = only_client_flap(&mut manager, PLAIN, vec![family]).await;
    assert!(!manager.selection_deferred(family));
    let markers = settle(&mut manager, &mut rx, &mut rules, family, &live);
    let sent = Rules::from([(live[0].clone(), (crate::PeerId::LOCAL, false))]);
    assert_eq!((markers, rules), (1, sent));
    assert!(manager.helper_stale_exempt.is_empty());
}

/// The only client gets two rules, drops, loses one of them and returns.
async fn only_client_flap(
    manager: &mut RibManager,
    case: Case,
    gr_families: Vec<(Afi, Safi)>,
) -> (
    mpsc::Receiver<OutboundRouteUpdate>,
    Rules,
    [FlowSpecKey; 1],
    mpsc::Sender<OutboundRouteUpdate>,
) {
    let removed = rule(case, 1, crate::PeerId::LOCAL);
    let live = rule(case, 2, crate::PeerId::LOCAL);
    let (family, key) = (removed.family(), removed.selection_key());
    let mut rules = Rules::new();
    let families = [FAMILY, family];
    let (_old_tx, mut old_rx, _) = connect_gr(
        manager,
        SESSION,
        &families,
        false,
        true,
        None,
        gr_families.clone(),
    );
    inject_as(manager, case, removed);
    inject(manager, live.clone());
    assert_eq!(read(&mut old_rx, &mut rules, family, &[]), 0, "held");
    assert_eq!(rules.len(), 2);
    end_session(manager, family);
    for (_, stale) in rules.values_mut() {
        *stale = true;
    }
    remove(manager, case, key).await;
    let (tx, rx, _) = connect_gr(
        manager,
        SESSION + 1,
        &families,
        false,
        true,
        None,
        gr_families,
    );
    (rx, rules, [live.selection_key()], tx)
}

/// A second session loss before the client reads the withdrawal: the third
/// session sends it again.
#[tokio::test]
async fn flowspec_withdrawal_dropped_by_a_second_flap_is_resent() {
    let injected = rule(PLAIN, 1, crate::PeerId::LOCAL);
    let (family, key) = (injected.family(), injected.selection_key());
    let mut manager = holding_manager(family);
    let (_old_tx, mut old_rx, _) = connect(&mut manager, SESSION, family, false, false);
    let _waiter = connect_waiter_for(&mut manager, WAITER, &[family]);
    let mut rules = Rules::new();
    inject(&mut manager, injected);
    read(&mut old_rx, &mut rules, family, &[]);
    end_session(&mut manager, family);
    remove(&mut manager, PLAIN, key).await;
    let (_second_tx, second_rx, _) = connect(&mut manager, SESSION + 1, family, false, false);
    manager.resync_dirty_peers_bounded();
    assert!(
        manager.helper_stale_exempt.is_empty(),
        "the second session queued the withdrawal"
    );
    drop(second_rx);
    end_session_id(&mut manager, SESSION + 1, family);
    let (_third_tx, mut third_rx, _) = connect(&mut manager, SESSION + 2, family, false, false);
    settle(&mut manager, &mut third_rx, &mut rules, family, &[]);
    assert!(manager.selection_deferred(family));
    assert!(rules.is_empty(), "{rules:?}");
}

/// A returned client that caught up behind a hold is still dirty. It gets no
/// withdrawal for a family it did not negotiate again.
#[tokio::test]
async fn caught_up_client_without_the_family_gets_no_flowspec_withdrawal() {
    let injected = rule(PLAIN, 1, crate::PeerId::LOCAL);
    let (family, key) = (injected.family(), injected.selection_key());
    let both = [FAMILY, family];
    let mut manager = RibManager::new(
        mpsc::channel(8).1,
        dummy_query_rx(),
        None,
        None,
        BgpMetrics::new(),
    )
    .with_selection_deferral(SelectionDeferralConfig {
        timeout: Duration::from_secs(60),
        waiters: vec![SelectionDeferralWaiterConfig {
            peer: peer_v4(WAITER).into(),
            families: both.to_vec(),
        }],
    });
    let client = peer_v4(OBSERVER);
    let (_old_tx, _old_rx, _) = connect_with(&mut manager, SESSION, &both, false, true, None);
    inject(&mut manager, injected);
    end_session(&mut manager, family);
    remove(&mut manager, PLAIN, key).await;
    let (_new_tx, mut new_rx, occupied) =
        connect_with(&mut manager, SESSION + 1, &[FAMILY], true, true, None);
    assert!(manager.dirty_peers.contains(&client));
    let _waiter = connect_waiter_for(&mut manager, WAITER, &both);
    drop(occupied);
    for _ in 0..4 {
        manager.resync_dirty_peers_bounded();
        while let Ok(update) = new_rx.try_recv() {
            assert_eq!(update.flowspec_withdraw, []);
        }
    }
    assert!(manager.dirty_peers.contains(&client) && manager.selection_partial_caught_up(client));
    assert!(manager.helper_stale_exempt.is_empty());
}

/// A scoped IPv4 session without Extended Next Hop cannot encode even
/// withdrawals. Keep the key for a capable reconnect inside the same hold.
fn withheld_ipv4_withdrawal(awaited: bool) {
    const V6: (Afi, Safi) = (Afi::Ipv6, Safi::Unicast);
    let mut manager = if awaited {
        let start = tokio::time::Instant::now();
        let missing = SelectionDeferralWaiterConfig {
            peer: peer_v4(WAITER).into(),
            families: vec![FAMILY],
        };
        RibManager::new(
            mpsc::channel(8).1,
            dummy_query_rx(),
            None,
            Some(Ipv4Addr::new(10, 255, 0, 254)),
            BgpMetrics::new(),
        )
        .with_eor_source_wait([missing], start, start + Duration::from_secs(60))
    } else {
        holding_manager(FAMILY)
    };
    let (_old_tx, mut old_rx, _) =
        connect_with(&mut manager, SESSION, &[FAMILY], false, true, None);
    let _waiter = (!awaited).then(|| connect_waiter_for(&mut manager, WAITER, &[FAMILY]));
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 12), 32);
    let key = (Prefix::V4(prefix), 0);
    let mut rib = PeerRib::new();
    inject_rtbh(&mut manager, prefix);
    apply(&mut old_rx, &mut rib, None);
    assert!(rib.contains_key(&key));
    end_session(&mut manager, FAMILY);
    delete(&mut manager, prefix);

    manager.handle_update(RibUpdate::SetPeerWithheldFamilies {
        peer: peer_v4(OBSERVER),
        session_id: SESSION + 1,
        families: vec![(
            FAMILY,
            crate::ExactExportErrorCode::Ipv4RequiresExtendedNextHop,
        )],
    });
    let (_blocked_tx, mut blocked, _) =
        connect_with(&mut manager, SESSION + 1, &[V6], false, true, None);
    for _ in 0..4 {
        manager.resync_dirty_peers_bounded();
        assert_eq!(apply(&mut blocked, &mut rib, Some(key)), 0);
    }
    assert!(!manager.resync_tick_pending());
    end_session_id(&mut manager, SESSION + 1, FAMILY);
    let (_new_tx, mut new_rx, _) =
        connect_with(&mut manager, SESSION + 2, &[FAMILY], false, true, None);
    manager.resync_dirty_peers_bounded();
    assert_eq!(count_withdrawals(&mut new_rx, &mut rib, key), (1, 0));
    assert!(manager.eor_withheld(peer_v4(OBSERVER), FAMILY));
}

#[test]
fn withheld_ipv4_withdrawal_waits_for_a_capable_session() {
    withheld_ipv4_withdrawal(false);
    withheld_ipv4_withdrawal(true);
}

/// A family that is negotiated but withheld from export, as IPv6 without a
/// usable next hop, still takes withdrawals.
#[test]
fn withheld_family_still_withdraws_a_deleted_rtbh_from_a_returning_helper() {
    const V6: (Afi, Safi) = (Afi::Ipv6, Safi::Unicast);
    let mut manager = holding_manager(V6);
    let (_old_tx, mut old_rx, _) = connect(&mut manager, SESSION, V6, false, false);
    let _waiter = connect_waiter_for(&mut manager, WAITER, &[V6]);
    let key = inject_v6_rtbh(&mut manager, "2001:db8:1::2");
    let mut rib = PeerRib::new();
    apply(&mut old_rx, &mut rib, None);
    assert!(rib.contains_key(&key));
    end_session(&mut manager, V6);
    let (reply, mut result) = oneshot::channel();
    manager.handle_update(RibUpdate::WithdrawInjected {
        prefix: key.0,
        path_id: 0,
        allow_missing: false,
        owner: String::new(),
        override_owner: false,
        reply,
    });
    assert!(result.try_recv().unwrap().unwrap().removed);
    manager.handle_update(RibUpdate::SetPeerWithheldFamilies {
        peer: peer_v4(OBSERVER),
        session_id: SESSION + 1,
        families: vec![(V6, crate::ExactExportErrorCode::MissingIpv6NextHop)],
    });
    let (_new_tx, mut new_rx, _) =
        connect_with(&mut manager, SESSION + 1, &[FAMILY], false, true, None);
    for _ in 0..4 {
        manager.resync_dirty_peers_bounded();
        apply(&mut new_rx, &mut rib, None);
    }
    assert!(manager.selection_deferred(V6));
    assert!(!rib.contains_key(&key), "{rib:?}");
    assert!(manager.helper_stale_exempt.is_empty());
}

const RT: u64 = 0x0002_fbf4_0000_0309;

fn preferred_rule(
    case: Case,
    host: u8,
    peer: PeerId,
    local_pref: u32,
    communities: Vec<u32>,
) -> FlowSpecRoute {
    let mut route = rule(case, host, peer);
    let mut attrs = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath { segments: vec![] }),
        PathAttribute::LocalPref(local_pref),
    ];
    if !communities.is_empty() {
        attrs.push(PathAttribute::Communities(communities));
    }
    if route.rd.is_some() {
        attrs.push(PathAttribute::ExtendedCommunities(vec![
            ExtendedCommunity::new(RT),
        ]));
    }
    route.attributes = AttrSet::new(attrs);
    route
}

fn receive_routes(
    manager: &mut RibManager,
    peer: PeerId,
    session_id: u64,
    announced: Vec<FlowSpecRoute>,
    withdrawn: Vec<FlowSpecKey>,
) {
    manager.handle_update(RibUpdate::RoutesReceived {
        session_id,
        peer,
        announced: vec![],
        withdrawn: vec![],
        flowspec_announced: announced,
        flowspec_withdrawn: withdrawn,
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(manager);
}

fn refresh(manager: &mut RibManager, session_id: u64, family: (Afi, Safi)) {
    manager.handle_update(RibUpdate::RouteRefreshRequest {
        queued: Arc::default(),
        peer: peer_v4(OBSERVER),
        session_id,
        afi: family.0,
        safi: family.1,
    });
}

fn inject_leased(
    manager: &mut RibManager,
    route: FlowSpecRoute,
    owner: &str,
    lease_seconds: u32,
) -> Result<(InjectOutcome, LeaseGeneration), RibCommandError> {
    let (reply, mut response) = oneshot::channel();
    manager.handle_inject_leased_flowspec(route, owner, lease_seconds, reply);
    response.try_recv().unwrap()
}

fn inject_guarded(
    manager: &mut RibManager,
    route: FlowSpecRoute,
    owner: &str,
    lease_seconds: u32,
    fence: GuardedFence,
) -> Result<(InjectOutcome, LeaseGeneration), RibCommandError> {
    let (reply, mut response) = oneshot::channel();
    manager.handle_inject_guarded_flowspec(route, owner, lease_seconds, fence, reply);
    response.try_recv().unwrap()
}

fn withdraw_guarded(
    manager: &mut RibManager,
    key: FlowSpecKey,
    owner: &str,
    revision: u64,
) -> Result<bool, RibCommandError> {
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::WithdrawGuardedFlowSpec {
        key,
        owner: owner.to_owned(),
        revision: NonZeroU64::new(revision).unwrap(),
        reply,
    });
    response.try_recv().unwrap().map(|removal| removal.removed)
}

#[track_caller]
fn assert_conflict<T: std::fmt::Debug>(
    result: Result<T, RibCommandError>,
    expected: LeaseConflict,
) {
    match result {
        Err(RibCommandError::FailedPrecondition(conflict, _)) => assert_eq!(conflict, expected),
        other => panic!("expected {expected:?}, got {other:?}"),
    }
}

fn masked_local_case(afi: Afi, grouped: bool) {
    let case = Case { afi, ..PLAIN };
    let family = (afi, Safi::FlowSpec);
    let families = [FAMILY, family];
    let export = (!grouped).then(|| private_policy(None));
    let mut manager = RibManager::new(
        mpsc::channel(32).1,
        dummy_query_rx(),
        None,
        None,
        BgpMetrics::new(),
    );
    manager.handle_update(registering_peer_up(peer_v4(SOURCE), 0));
    let (_old_tx, mut rx, _old_permits) = connect_gr(
        &mut manager,
        SESSION,
        &families,
        false,
        true,
        export.clone(),
        vec![],
    );
    let mut rules = Rules::new();
    let _ = read(&mut rx, &mut rules, family, &[]);

    let local = preferred_rule(case, 1, crate::PeerId::LOCAL, 100, vec![]);
    let learned = preferred_rule(case, 1, peer_v4(SOURCE), 300, vec![]);
    let key = local.selection_key();
    receive_routes(
        &mut manager,
        peer_v4(SOURCE),
        0,
        vec![learned.clone()],
        vec![],
    );
    read(&mut rx, &mut rules, family, &[]);
    assert_eq!(
        rules,
        Rules::from([(key.clone(), (peer_v4(SOURCE), false))])
    );

    inject(&mut manager, local.clone());
    assert!(rx.try_recv().is_err(), "masked injection sends nothing");
    refresh(&mut manager, SESSION, family);
    assert!(
        read(&mut rx, &mut rules, family, &[]) > 0,
        "refresh answered"
    );
    assert_eq!(
        rules,
        Rules::from([(key.clone(), (peer_v4(SOURCE), false))])
    );

    let replaced = preferred_rule(case, 1, crate::PeerId::LOCAL, 90, vec![(65000 << 16) | 1]);
    inject(&mut manager, replaced);
    assert!(rx.try_recv().is_err(), "masked replacement sends nothing");
    let (reply, mut response) = oneshot::channel();
    manager.handle_withdraw_flowspec(key.clone(), false, "", false, None, reply);
    assert!(response.try_recv().unwrap().unwrap().removed);
    assert!(rx.try_recv().is_err(), "masked deletion sends nothing");

    inject(&mut manager, local);
    assert!(rx.try_recv().is_err());
    receive_routes(&mut manager, peer_v4(SOURCE), 0, vec![], vec![key.clone()]);
    read(&mut rx, &mut rules, family, &[]);
    assert_eq!(
        rules,
        Rules::from([(key.clone(), (crate::PeerId::LOCAL, false))])
    );
    refresh(&mut manager, SESSION, family);
    assert!(
        read(&mut rx, &mut rules, family, &[]) > 0,
        "refresh answered"
    );
    assert_eq!(
        rules,
        Rules::from([(key.clone(), (crate::PeerId::LOCAL, false))])
    );

    receive_routes(&mut manager, peer_v4(SOURCE), 0, vec![learned], vec![]);
    read(&mut rx, &mut rules, family, &[]);
    assert_eq!(
        rules,
        Rules::from([(key.clone(), (peer_v4(SOURCE), false))])
    );

    manager.handle_update(RibUpdate::PeerDown {
        peer: peer_v4(OBSERVER),
        session_id: SESSION,
    });
    let (_new_tx, mut new_rx, _new_permits) = connect_gr(
        &mut manager,
        SESSION + 1,
        &families,
        false,
        true,
        export,
        vec![],
    );
    let mut new_rules = Rules::new();
    read(&mut new_rx, &mut new_rules, family, &[]);
    assert_eq!(new_rules, Rules::from([(key, (peer_v4(SOURCE), false))]));
}

#[test]
fn masked_local_rule_lifecycle_matches_steady_state() {
    for afi in [Afi::Ipv4, Afi::Ipv6] {
        for grouped in [false, true] {
            masked_local_case(afi, grouped);
        }
    }
}

async fn expire_leased_rule(
    manager: &mut RibManager,
    rx: &mut mpsc::Receiver<OutboundRouteUpdate>,
    rules: &mut Rules,
    family: (Afi, Safi),
    leased: FlowSpecRoute,
    masked: bool,
) {
    tokio::time::advance(Duration::from_secs(3)).await;
    let (expired, _) = manager.injection_leases().take_expired();
    assert!(
        expired.is_empty(),
        "lease expired before renewal: {expired:?}"
    );
    assert_eq!(
        inject_leased(manager, leased, "ctl", 5).unwrap().0,
        InjectOutcome::Unchanged
    );
    assert!(rx.try_recv().is_err(), "renewal sends nothing");
    tokio::time::advance(Duration::from_secs(6)).await;
    let (expired, _) = manager.injection_leases().take_expired();
    assert_eq!(expired.len(), 1);
    manager.handle_expire_injection_leases(&expired);
    if masked {
        assert!(rx.try_recv().is_err(), "masked expiry sends nothing");
    } else {
        read(rx, rules, family, &[]);
    }
}

fn assert_reconnected_keeps_local(
    manager: &mut RibManager,
    families: &[(Afi, Safi)],
    family: (Afi, Safi),
    expected: FlowSpecKey,
) {
    manager.handle_update(RibUpdate::PeerDown {
        peer: peer_v4(OBSERVER),
        session_id: SESSION,
    });
    let (_new_tx, mut new_rx, _new_permits) = connect_gr(
        manager,
        SESSION + 1,
        families,
        false,
        true,
        Some(private_policy(None)),
        vec![],
    );
    let mut rules = Rules::new();
    read(&mut new_rx, &mut rules, family, &[]);
    assert_eq!(
        rules,
        Rules::from([(expected, (crate::PeerId::LOCAL, false))])
    );
}

async fn leased_expiry_case(afi: Afi, vpn: bool, masked: bool) {
    let case = Case { afi, vpn, ..PLAIN };
    let family = preferred_rule(case, 1, crate::PeerId::LOCAL, 200, vec![]).family();
    let families = vec![FAMILY, family];
    let mut manager = RibManager::new(
        mpsc::channel(32).1,
        dummy_query_rx(),
        None,
        None,
        BgpMetrics::new(),
    );
    let (_old_tx, mut rx, _old_permits) = connect_gr(
        &mut manager,
        SESSION,
        &families,
        false,
        true,
        Some(private_policy(None)),
        vec![],
    );
    let mut rules = Rules::new();
    let _ = read(&mut rx, &mut rules, family, &[]);
    if masked {
        manager.handle_update(registering_peer_up(peer_v4(SOURCE), 0));
    }

    let leased = preferred_rule(case, 1, crate::PeerId::LOCAL, 200, vec![]);
    let sibling = preferred_rule(case, 2, crate::PeerId::LOCAL, 100, vec![]);
    let sibling_key = sibling.selection_key();
    inject(&mut manager, sibling);
    assert_eq!(
        inject_leased(&mut manager, leased.clone(), "ctl", 5)
            .unwrap()
            .0,
        InjectOutcome::Created
    );
    read(&mut rx, &mut rules, family, &[]);
    assert_eq!(
        rules,
        Rules::from([
            (leased.selection_key(), (crate::PeerId::LOCAL, false)),
            (sibling_key.clone(), (crate::PeerId::LOCAL, false)),
        ])
    );
    let mut learned = None;
    if masked {
        let received = preferred_rule(case, 1, peer_v4(SOURCE), 300, vec![]);
        receive_routes(
            &mut manager,
            peer_v4(SOURCE),
            0,
            vec![received.clone()],
            vec![],
        );
        read(&mut rx, &mut rules, family, &[]);
        assert_eq!(
            rules,
            Rules::from([
                (received.selection_key(), (peer_v4(SOURCE), false)),
                (sibling_key.clone(), (crate::PeerId::LOCAL, false)),
            ])
        );
        learned = Some(received);
    }

    expire_leased_rule(&mut manager, &mut rx, &mut rules, family, leased, masked).await;
    if let Some(learned) = &learned {
        receive_routes(
            &mut manager,
            peer_v4(SOURCE),
            0,
            vec![],
            vec![learned.selection_key()],
        );
        read(&mut rx, &mut rules, family, &[]);
    }
    assert_eq!(
        rules,
        Rules::from([(sibling_key.clone(), (crate::PeerId::LOCAL, false))])
    );

    assert_reconnected_keeps_local(&mut manager, &families, family, sibling_key);
}

#[tokio::test(start_paused = true)]
async fn leased_local_rule_expiry_matches_steady_state() {
    for afi in [Afi::Ipv4, Afi::Ipv6] {
        for vpn in [false, true] {
            leased_expiry_case(afi, vpn, false).await;
            if !vpn {
                leased_expiry_case(afi, vpn, true).await;
            }
        }
    }
}

async fn guarded_hold_case(afi: Afi, vpn: bool) {
    let case = Case { afi, vpn, ..PLAIN };
    let original = preferred_rule(case, 1, crate::PeerId::LOCAL, 200, vec![]);
    let changed = preferred_rule(case, 1, crate::PeerId::LOCAL, 200, vec![(65000 << 16) | 7]);
    let family = original.family();
    let mut manager = holding_manager(family);
    let (_old_tx, mut rx, _old_permits) = connect(&mut manager, SESSION, family, false, false);
    let mut rules = Rules::new();
    let _ = read(&mut rx, &mut rules, family, &[]);
    let _waiter = connect_waiter_for(&mut manager, WAITER, &[family]);
    assert!(manager.selection_deferred(family));

    let (window, _) = manager.injection_leases().issue_window("ctl", 120).unwrap();
    let fence = |revision| GuardedFence {
        window,
        revision: NonZeroU64::new(revision).unwrap(),
    };
    let key = original.selection_key();
    assert_eq!(
        inject_guarded(&mut manager, original, "ctl", 5, fence(1))
            .unwrap()
            .0,
        InjectOutcome::Created
    );
    read(&mut rx, &mut rules, family, &[]);
    assert_eq!(
        rules,
        Rules::from([(key.clone(), (crate::PeerId::LOCAL, false))])
    );

    assert_conflict(
        inject_guarded(&mut manager, changed.clone(), "ctl", 5, fence(2)),
        LeaseConflict::RevisionMismatch,
    );
    assert_conflict(
        inject_guarded(&mut manager, changed.clone(), "ctl", 5, fence(1)),
        LeaseConflict::RevisionMismatch,
    );
    assert_conflict(
        withdraw_guarded(&mut manager, key.clone(), "ctl", 2),
        LeaseConflict::RevisionMismatch,
    );
    assert!(rx.try_recv().is_err(), "refused mutations send nothing");

    assert!(withdraw_guarded(&mut manager, key.clone(), "ctl", 1).unwrap());
    read(&mut rx, &mut rules, family, &[]);
    assert!(rules.is_empty(), "guarded delete is immediate in the hold");
    assert_eq!(
        inject_guarded(&mut manager, changed, "ctl", 5, fence(2))
            .unwrap()
            .0,
        InjectOutcome::Created
    );
    read(&mut rx, &mut rules, family, &[]);
    assert_eq!(rules, Rules::from([(key, (crate::PeerId::LOCAL, false))]));

    tokio::time::advance(Duration::from_secs(5)).await;
    let (expired, _) = manager.injection_leases().take_expired();
    assert_eq!(expired.len(), 1);
    manager.handle_expire_injection_leases(&expired);
    read(&mut rx, &mut rules, family, &[]);
    assert!(rules.is_empty(), "guarded expiry is immediate in the hold");
    assert!(manager.selection_deferred(family));

    release(&mut manager, family);
    for _ in 0..4 {
        manager.resync_dirty_peers_bounded();
        read(&mut rx, &mut rules, family, &[]);
    }
    assert!(!manager.selection_deferred(family));
    assert!(rules.is_empty());
}

#[tokio::test(start_paused = true)]
async fn guarded_local_rule_hold_and_expiry_match_steady_state() {
    for afi in [Afi::Ipv4, Afi::Ipv6] {
        for vpn in [false, true] {
            guarded_hold_case(afi, vpn).await;
        }
    }
}
