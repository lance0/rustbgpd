//! A fenced walk of one source's received view (`Received { peer: Some }`)
//! is refused by a change to that source's unicast rows, or by a
//! selection-release edge of a family the reply shows, and by nothing else.
//! Every page of such a walk reports its first page's version.
//!
//! Each writer test opens nonterminal walks of two sources, runs the real
//! writer on one, and requires that walk to restart while the other
//! finishes with its first page's version and its exact rows.

use super::*;
use crate::injection_lease::LeaseGeneration;
use crate::update::family_route_query_filter;
use crate::{InjectOutcome, RibCommandError};
use std::time::Duration;

const A: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const B: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
const V4: (Afi, Safi) = (Afi::Ipv4, Safi::Unicast);
const V6: (Afi, Safi) = (Afi::Ipv6, Safi::Unicast);

fn manager() -> RibManager {
    RibManager::new(
        mpsc::channel(1).1,
        dummy_query_rx(),
        None,
        None,
        BgpMetrics::new(),
    )
}

fn scope(peer: PeerId) -> RouteQueryScope {
    RouteQueryScope::Received { peer: Some(peer) }
}

fn host(octet: u8) -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, octet), 32)
}

fn v6_host(index: u16) -> Ipv6Prefix {
    Ipv6Prefix::new(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, index), 128)
}

/// `source`'s route to `host(octet)`, origin AS `asn`, local preference 100.
fn row(source: Ipv4Addr, octet: u8, asn: u32) -> Route {
    make_route_with_as_path(host(octet), source, vec![asn])
}

fn v6_row(source: Ipv4Addr, index: u16) -> Route {
    let mut route = make_v6_route(
        v6_host(index),
        Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0, 0, 0, 1),
    );
    route.peer = peer_v4(source);
    route
}

fn with_local_pref(mut route: Route, local_pref: u32) -> Route {
    route.attributes = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65001])],
        }),
        PathAttribute::LocalPref(local_pref),
    ]);
    route
}

fn local_route(octet: u8) -> Route {
    let mut route = make_route(host(octet), Ipv4Addr::UNSPECIFIED);
    route.peer = LOCAL_PEER;
    route.origin_type = crate::route::RouteOrigin::Local;
    route.peer_router_id = Ipv4Addr::UNSPECIFIED;
    route.attributes = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath { segments: vec![] }),
        PathAttribute::NextHop(Ipv4Addr::UNSPECIFIED),
    ]);
    route
}

/// Rows compared field by field; `Route` has no `PartialEq`.
fn rendered(routes: &[Route]) -> Vec<String> {
    routes.iter().map(|route| format!("{route:?}")).collect()
}

/// A page of `peer`'s view under `filter`, as `direct_page_at` reads one.
fn filtered_page(
    manager: &mut RibManager,
    peer: PeerId,
    filter: Option<&RouteQueryFilter>,
    after: Option<RouteQueryKey>,
    expected_version: Option<RoutePageVersion>,
) -> Result<RoutePage, RoutePageError> {
    let (reply, mut response) = oneshot::channel();
    manager.handle_query_routes_page_in_mode(
        scope(peer),
        filter,
        after,
        expected_version,
        false,
        1,
        reply,
    );
    response
        .try_recv()
        .expect("route page handler replies synchronously")
}

/// A nonterminal first page of a fenced walk of `peer`'s view.
fn open(manager: &mut RibManager, peer: PeerId) -> RoutePage {
    let page = direct_page(manager, scope(peer), None, 1);
    assert!(
        page.has_more,
        "{peer}: the fixture needs a nonterminal page"
    );
    page
}

/// Continue `first`'s walk to its end. Every page reports the first page's
/// version and total.
fn resume(
    manager: &mut RibManager,
    peer: PeerId,
    first: &RoutePage,
) -> Result<Vec<Route>, RoutePageError> {
    resume_filtered(manager, peer, None, first)
}

fn resume_filtered(
    manager: &mut RibManager,
    peer: PeerId,
    filter: Option<&RouteQueryFilter>,
    first: &RoutePage,
) -> Result<Vec<Route>, RoutePageError> {
    let mut rows = first.routes.clone();
    let mut after = first.routes.last().map(route_query_key);
    loop {
        let page = filtered_page(manager, peer, filter, after, Some(first.version))?;
        assert_eq!(
            page.version, first.version,
            "a continuation reports its anchor"
        );
        assert_eq!(page.total, first.total, "a continuation reports its total");
        after = page.routes.last().map(route_query_key);
        rows.extend(page.routes);
        if !page.has_more {
            return Ok(rows);
        }
    }
}

/// Every row of `peer`'s view, by a fresh fenced walk.
fn walk(manager: &mut RibManager, peer: PeerId) -> Vec<Route> {
    let first = direct_page(manager, scope(peer), None, 1);
    if !first.has_more {
        return first.routes;
    }
    resume(manager, peer, &first).expect("a walk with no writer between pages finishes")
}

/// The writer contract: `writer` restarts `written`'s outstanding walk and
/// leaves `other`'s to finish with its anchor and exact rows. Returns the
/// written source's view afterwards.
fn fences_only(
    manager: &mut RibManager,
    written: PeerId,
    other: PeerId,
    writer: impl FnOnce(&mut RibManager),
) -> Vec<Route> {
    let other_rows = rendered(&walk(manager, other));
    let written_page = open(manager, written);
    let other_page = open(manager, other);
    writer(manager);
    assert_eq!(
        resume(manager, written, &written_page).map(|_| ()),
        Err(RoutePageError::Invalidated),
        "the written source's walk must restart"
    );
    assert_eq!(
        rendered(&resume(manager, other, &other_page).expect("another source's walk finishes")),
        other_rows
    );
    walk(manager, written)
}

/// A negative control: `peer`'s walk continues across `event`.
fn continues(manager: &mut RibManager, peer: PeerId, event: impl FnOnce(&mut RibManager)) {
    let rows = rendered(&walk(manager, peer));
    let page = open(manager, peer);
    event(manager);
    assert_eq!(
        rendered(&resume(manager, peer, &page).expect("not a write to this source")),
        rows
    );
}

fn prefixes(routes: &[Route]) -> Vec<(Prefix, u32)> {
    routes.iter().map(|r| (r.prefix, r.path_id)).collect()
}

/// A and B each hold `host(1..=3)`, B's as the better path.
fn two_sources() -> (RibManager, PeerId, PeerId) {
    let mut manager = manager();
    let (a, b) = (peer_v4(A), peer_v4(B));
    receive_direct(
        &mut manager,
        a,
        (1..=3)
            .map(|o| with_local_pref(row(A, o, 65001), 50))
            .collect(),
        vec![],
    );
    receive_direct(
        &mut manager,
        b,
        (1..=3).map(|o| row(B, o, 65002)).collect(),
        vec![],
    );
    stamp_by_withdraw(&mut manager, a, A);
    stamp_by_withdraw(&mut manager, b, B);
    (manager, a, b)
}

/// Leave `peer`'s last write a withdraw chunk, so a writer test that
/// announces sees an accepted continuation, not a never-stamped source,
/// when the announce misses its stamp.
fn stamp_by_withdraw(manager: &mut RibManager, peer: PeerId, addr: Ipv4Addr) {
    receive_direct(manager, peer, vec![row(addr, EXTRA, 65009)], vec![]);
    receive_direct(manager, peer, vec![], vec![(Prefix::V4(host(EXTRA)), 0)]);
}

/// A key the fixtures add and remove again before any walk opens.
const EXTRA: u8 = 250;

fn inject(manager: &mut RibManager, route: Route) -> Result<InjectOutcome, RibCommandError> {
    let (reply, mut rx) = oneshot::channel();
    manager.handle_update(RibUpdate::InjectRoute { route, reply });
    rx.try_recv().unwrap()
}

fn inject_leased(
    manager: &mut RibManager,
    route: Route,
    owner: &str,
) -> Result<(InjectOutcome, LeaseGeneration), RibCommandError> {
    let (reply, mut rx) = oneshot::channel();
    manager.handle_update(RibUpdate::InjectLeasedRoute {
        route,
        owner: owner.to_string(),
        lease_seconds: 5,
        reply,
    });
    rx.try_recv().unwrap()
}

fn withdraw_injected(manager: &mut RibManager, octet: u8, allow_missing: bool) -> bool {
    let (reply, mut rx) = oneshot::channel();
    manager.handle_update(RibUpdate::WithdrawInjected {
        prefix: Prefix::V4(host(octet)),
        path_id: 0,
        allow_missing,
        owner: String::new(),
        override_owner: false,
        reply,
    });
    rx.try_recv().unwrap().unwrap().removed
}

/// LOCAL holds three unowned routes; B holds `host(1..=3)`.
fn local_and_source() -> (RibManager, PeerId) {
    let mut manager = manager();
    for octet in 1..=3 {
        inject(&mut manager, local_route(octet)).unwrap();
    }
    // Local intent's last write is a withdraw, as in `stamp_by_withdraw`.
    inject(&mut manager, local_route(EXTRA)).unwrap();
    assert!(withdraw_injected(&mut manager, EXTRA, false));
    let b = peer_v4(B);
    receive_direct(
        &mut manager,
        b,
        (1..=3).map(|o| row(B, o, 65002)).collect(),
        vec![],
    );
    stamp_by_withdraw(&mut manager, b, B);
    (manager, b)
}

// Writers 1-2: UPDATE withdraw and announce chunks.

#[test]
fn withdrawing_one_add_path_sibling_fences_only_that_source() {
    let (mut manager, a, b) = two_sources();
    let sibling = |path_id| Route {
        path_id,
        ..with_local_pref(row(A, 9, 65001), 50)
    };
    receive_direct(&mut manager, a, vec![sibling(1), sibling(2)], vec![]);
    let after = fences_only(&mut manager, a, b, |manager| {
        receive_direct(manager, a, vec![], vec![(Prefix::V4(host(9)), 2)]);
    });
    assert!(prefixes(&after).contains(&(Prefix::V4(host(9)), 1)));
    assert!(!prefixes(&after).contains(&(Prefix::V4(host(9)), 2)));
}

#[test]
fn a_losing_same_key_replacement_fences_only_that_source() {
    let (mut manager, a, b) = two_sources();
    let after = fences_only(&mut manager, a, b, |manager| {
        receive_direct(
            manager,
            a,
            vec![with_local_pref(row(A, 2, 65001), 40)],
            vec![],
        );
    });
    let replaced = after
        .iter()
        .find(|route| route.prefix == Prefix::V4(host(2)))
        .unwrap();
    assert!(format!("{:?}", replaced.attributes).contains("LocalPref(40)"));
    assert_eq!(
        manager.loc_rib.get(&Prefix::V4(host(2))).unwrap().peer,
        b,
        "the replacement still loses; only the stored row changed"
    );
}

/// The next chunk of one UPDATE stamps again: a walk opened between two
/// chunks restarts after the second.
#[test]
fn each_chunk_of_a_message_fences_a_walk_opened_between_chunks() {
    let mut manager = manager();
    let (a, b) = (peer_v4(A), peer_v4(B));
    let rows: Vec<_> = (0..1_100).map(|n| make_indexed_route(n, A)).collect();
    let withdrawn: Vec<_> = rows.iter().map(|r| (r.prefix, 0)).collect();
    receive_direct(&mut manager, a, rows, vec![]);
    receive_direct(
        &mut manager,
        b,
        (1..=3).map(|o| row(B, o, 65002)).collect(),
        vec![],
    );
    let b_rows = rendered(&walk(&mut manager, b));
    let before = open(&mut manager, a);
    let b_page = open(&mut manager, b);
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: a,
        session_id: 0,
        announced: vec![],
        withdrawn,
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    if manager.ribs[&a].len() == 1_100 {
        assert!(manager.process_next_route_chunk());
    }
    assert_eq!(manager.ribs[&a].len(), 1_100 - 1_024, "between chunks");
    assert_eq!(
        resume(&mut manager, a, &before).map(|_| ()),
        Err(RoutePageError::Invalidated)
    );
    let between = open(&mut manager, a);
    drain_route_chunks(&mut manager);
    assert!(manager.ribs.get(&a).is_none_or(AdjRibIn::is_empty));
    assert_eq!(
        resume(&mut manager, a, &between).map(|_| ()),
        Err(RoutePageError::Invalidated),
        "the second chunk restarts a walk opened after the first"
    );
    assert_eq!(rendered(&resume(&mut manager, b, &b_page).unwrap()), b_rows);
}

/// Export-only changes never touch a received view.
#[test]
fn an_export_policy_change_continues_a_received_walk() {
    let (mut manager, a, _) = two_sources();
    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 99));
    let _target_rx = peer_up_direct(&mut manager, target);
    continues(&mut manager, a, |manager| {
        let (reply, mut rx) = oneshot::channel();
        manager.handle_update(RibUpdate::ReplacePeerExportPolicy {
            peer: target,
            expected_registration: None,
            export_policy: Some(deny_all_export()),
            reply,
        });
        rx.try_recv().unwrap().unwrap();
    });
}

fn deny_all_export() -> rustbgpd_policy::PolicyChain {
    rustbgpd_policy::PolicyChain::new(vec![rustbgpd_policy::Policy {
        entries: vec![],
        default_action: rustbgpd_policy::PolicyAction::Deny,
    }])
}

// Writers 3-6: local intent on LOCAL_PEER (0.0.0.0).

#[test]
fn a_local_add_fences_local_intent_only() {
    let (mut manager, b) = local_and_source();
    let after = fences_only(&mut manager, LOCAL_PEER, b, |manager| {
        assert_eq!(
            inject(manager, local_route(4)).unwrap(),
            InjectOutcome::Created
        );
    });
    assert_eq!(after.len(), 4);
    // Neither an identical re-add nor a refused add writes the view.
    continues(&mut manager, LOCAL_PEER, |manager| {
        assert_eq!(
            inject(manager, local_route(4)).unwrap(),
            InjectOutcome::Unchanged
        );
    });
    inject_leased(&mut manager, local_route(5), "ctl").unwrap();
    continues(&mut manager, LOCAL_PEER, |manager| {
        assert!(inject(manager, local_route(5)).is_err(), "an owned key");
    });
}

/// An identical leased re-add after the generation died retags the row;
/// joining the live generation, renewing it, and the late expiry of the
/// dead generation that spares the retagged keys do not.
#[tokio::test(start_paused = true)]
async fn a_lease_retag_with_an_unchanged_body_fences_local_intent() {
    let (mut manager, b) = local_and_source();
    let (_, dead) = inject_leased(&mut manager, local_route(4), "ctl").unwrap();
    inject_leased(&mut manager, local_route(5), "ctl").unwrap();
    tokio::time::advance(Duration::from_secs(6)).await;
    let mut retagged = None;
    fences_only(&mut manager, LOCAL_PEER, b, |manager| {
        let (outcome, generation) = inject_leased(manager, local_route(4), "ctl").unwrap();
        assert_eq!(outcome, InjectOutcome::Unchanged);
        assert_ne!(generation, dead);
        retagged = Some(generation);
    });
    let live = retagged.unwrap();
    // Retag the second key too, so the dead generation holds no row.
    inject_leased(&mut manager, local_route(5), "ctl").unwrap();
    continues(&mut manager, LOCAL_PEER, |manager| {
        let (outcome, generation) = inject_leased(manager, local_route(4), "ctl").unwrap();
        assert_eq!((outcome, generation), (InjectOutcome::Unchanged, live));
        assert!(manager.injection_leases().renew("ctl", live, 30).is_some());
        let (expired, _) = manager.injection_leases().take_expired();
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].generation, dead);
        manager.handle_update(RibUpdate::ExpireInjectionLeases { leases: expired });
    });
    assert_eq!(walk(&mut manager, LOCAL_PEER).len(), 5);
}

#[test]
fn withdrawing_local_intent_fences_local_intent_only() {
    let (mut manager, b) = local_and_source();
    let after = fences_only(&mut manager, LOCAL_PEER, b, |manager| {
        assert!(withdraw_injected(manager, 2, false));
    });
    assert_eq!(
        prefixes(&after),
        vec![(Prefix::V4(host(1)), 0), (Prefix::V4(host(3)), 0)]
    );
    continues(&mut manager, LOCAL_PEER, |manager| {
        assert!(!withdraw_injected(manager, 2, true), "already absent");
    });
}

#[tokio::test(start_paused = true)]
async fn lease_expiry_fences_local_intent_only() {
    let (mut manager, b) = local_and_source();
    inject_leased(&mut manager, local_route(4), "ctl").unwrap();
    inject_leased(&mut manager, local_route(5), "ctl").unwrap();
    tokio::time::advance(Duration::from_secs(6)).await;
    let after = fences_only(&mut manager, LOCAL_PEER, b, |manager| {
        let (expired, _) = manager.injection_leases().take_expired();
        assert_eq!(expired.len(), 1);
        manager.handle_update(RibUpdate::ExpireInjectionLeases { leases: expired });
    });
    assert_eq!(after.len(), 3, "the unowned routes stay");

    // A FlowSpec-only expiry changes no unicast row.
    let (reply, mut rx) = oneshot::channel();
    let mut rule = make_flowspec_route(Ipv4Addr::UNSPECIFIED);
    rule.peer = LOCAL_PEER;
    rule.origin_type = crate::route::RouteOrigin::Local;
    manager.handle_update(RibUpdate::InjectLeasedFlowSpec {
        route: rule,
        owner: "rules".to_string(),
        lease_seconds: 5,
        reply,
    });
    rx.try_recv().unwrap().unwrap();
    tokio::time::advance(Duration::from_secs(6)).await;
    continues(&mut manager, LOCAL_PEER, |manager| {
        let (expired, _) = manager.injection_leases().take_expired();
        assert_eq!(expired.len(), 1);
        manager.handle_update(RibUpdate::ExpireInjectionLeases { leases: expired });
        assert_eq!(manager.ribs[&LOCAL_PEER].flowspec_len(), 0);
    });
}

// Writer 7: the source's Adj-RIB-In is cleared or replaced.

#[derive(Clone, Copy, Debug)]
enum Clear {
    Down,
    Delete,
    Rebind,
    Replacement,
    GracefulDetach,
}

fn clear(manager: &mut RibManager, peer: PeerId, how: Clear) {
    let session_id = manager.current_session_id(peer).unwrap_or(0);
    match how {
        Clear::Down => manager.handle_update(RibUpdate::PeerDown { peer, session_id }),
        Clear::Delete => {
            manager.handle_update(RibUpdate::PeerDown { peer, session_id });
            manager.handle_update(RibUpdate::PeerDeleted {
                peer,
                label: None,
                keep_series: false,
            });
        }
        Clear::Rebind => manager.handle_update(RibUpdate::RebindPeer {
            peer,
            endpoint: crate::PeerEndpoint::new("fe80::9".parse().unwrap(), Some("swp1"), None),
        }),
        Clear::Replacement => {
            let _rx = peer_up_direct_with_options(manager, peer, session_id + 1, vec![]);
        }
        Clear::GracefulDetach => {
            manager.handle_update(RibUpdate::PeerGracefulRestart {
                session_id,
                peer,
                restart_time: 120,
                stale_routes_time: 120,
                gr_families: vec![V4],
                peer_notification_gr: false,
                peer_llgr_capable: false,
                peer_llgr_families: vec![],
                llgr_stale_time: 0,
            });
            manager.sweep_gr_stale(peer);
        }
    }
}

/// A cleared source refuses its old walk before and after the same rows
/// return. The other neighbor shares A's address on another interface.
#[test]
fn clearing_a_source_refuses_its_walk_before_and_after_repopulation() {
    for how in [
        Clear::Down,
        Clear::Delete,
        Clear::Rebind,
        Clear::Replacement,
        Clear::GracefulDetach,
    ] {
        let mut manager = manager();
        let [a, b] = ["swp1", "swp2"].map(|interface| {
            PeerId::allocate(crate::PeerEndpoint::new(
                "fe80::1".parse().unwrap(),
                Some(interface),
                None,
            ))
        });
        let rows = |peer: PeerId, from: Ipv4Addr| -> Vec<Route> {
            (1..=3)
                .map(|o| {
                    let mut route = row(from, o, 65001);
                    set_peer(&mut route, peer);
                    route
                })
                .collect()
        };
        receive_direct(&mut manager, a, rows(a, A), vec![]);
        receive_direct(&mut manager, b, rows(b, B), vec![]);
        let b_rows = rendered(&walk(&mut manager, b));
        let a_page = open(&mut manager, a);
        let b_page = open(&mut manager, b);
        clear(&mut manager, a, how);
        assert!(
            manager.ribs.get(&a).is_none_or(AdjRibIn::is_empty),
            "{how:?}: the source's rows are gone"
        );
        assert_eq!(
            resume(&mut manager, a, &a_page).map(|_| ()),
            Err(RoutePageError::Invalidated),
            "{how:?}: before repopulation"
        );
        receive_direct(&mut manager, a, rows(a, A), vec![]);
        assert_eq!(walk(&mut manager, a).len(), 3, "{how:?}");
        assert_eq!(
            resume(&mut manager, a, &a_page).map(|_| ()),
            Err(RoutePageError::Invalidated),
            "{how:?}: after the same rows returned"
        );
        assert_eq!(
            rendered(&resume(&mut manager, b, &b_page).unwrap()),
            b_rows,
            "{how:?}: the same address on another interface is another source"
        );
        for peer in [a, b] {
            manager.handle_update(RibUpdate::PeerDown {
                peer,
                session_id: manager.current_session_id(peer).unwrap_or(0),
            });
            manager.handle_update(RibUpdate::PeerDeleted {
                peer,
                label: None,
                keep_series: false,
            });
            assert!(peer.release());
        }
    }
}

/// A superseded session's late end is discarded and leaves the survivor's
/// rows, and its walk, alone.
#[test]
fn a_discarded_superseded_session_end_continues_the_survivor() {
    let mut manager = manager();
    let a = peer_v4(A);
    register_test_peer(&mut manager, a, 1);
    let mut replacement = registering_peer_up(a, 2);
    if let RibUpdate::PeerUp { supersedes, .. } = &mut replacement {
        *supersedes = std::num::NonZeroU64::new(1);
    }
    manager.handle_update(replacement);
    receive_direct(
        &mut manager,
        a,
        (1..=3).map(|o| row(A, o, 65001)).collect(),
        vec![],
    );
    continues(&mut manager, a, |manager| {
        manager.handle_update(RibUpdate::PeerDown {
            peer: a,
            session_id: 1,
        });
    });
}

// Writers 8-11: GR and LLGR retention.

fn graceful_restart(manager: &mut RibManager, peer: PeerId, llgr: &[(Afi, Safi)]) {
    let session_id = manager.current_session_id(peer).unwrap_or(0);
    manager.handle_update(RibUpdate::PeerGracefulRestart {
        session_id,
        peer,
        restart_time: 120,
        stale_routes_time: 120,
        gr_families: vec![V4, V6],
        peer_notification_gr: false,
        peer_llgr_capable: !llgr.is_empty(),
        peer_llgr_families: llgr
            .iter()
            .map(|&(afi, safi)| rustbgpd_wire::LlgrFamily {
                afi,
                safi,
                forwarding_preserved: true,
                stale_time: 3600,
            })
            .collect(),
        llgr_stale_time: if llgr.is_empty() { 0 } else { 7200 },
    });
}

/// A reconnected session that re-advertised `host(1..=2)` of A's three rows.
fn reconnect_refreshing_two(manager: &mut RibManager, a: PeerId) {
    let _rx = peer_up_direct_with_options(manager, a, 1, vec![]);
    receive_direct(
        manager,
        a,
        (1..=2)
            .map(|o| with_local_pref(row(A, o, 65001), 50))
            .collect(),
        vec![],
    );
}

#[test]
fn entering_graceful_restart_fences_only_that_source() {
    let (mut manager, a, b) = two_sources();
    let after = fences_only(&mut manager, a, b, |manager| {
        graceful_restart(manager, a, &[]);
    });
    assert!(after.iter().all(|route| route.is_stale));
}

#[test]
fn the_gr_timer_sweep_fences_only_that_source() {
    let (mut manager, a, b) = two_sources();
    graceful_restart(&mut manager, a, &[]);
    reconnect_refreshing_two(&mut manager, a);
    let after = fences_only(&mut manager, a, b, |manager| manager.sweep_gr_stale(a));
    assert_eq!(
        prefixes(&after),
        vec![(Prefix::V4(host(1)), 0), (Prefix::V4(host(2)), 0)],
        "the refreshed rows stay"
    );
}

/// A session replacing a still-registered one during a graceful restart
/// retains the replaced session's rows as stale (RFC 4724 section 4.2).
#[test]
fn a_consecutive_restart_fences_only_that_source() {
    let (mut manager, a, b) = two_sources();
    graceful_restart(&mut manager, a, &[]);
    reconnect_refreshing_two(&mut manager, a);
    let after = fences_only(&mut manager, a, b, |manager| {
        let mut replacement = registering_peer_up(a, 2);
        if let RibUpdate::PeerUp { supersedes, .. } = &mut replacement {
            *supersedes = std::num::NonZeroU64::new(1);
        }
        manager.handle_update(replacement);
    });
    assert!(!after.is_empty() && after.iter().all(|route| route.is_stale));
}

fn llgr_source() -> (RibManager, PeerId, PeerId) {
    let (mut manager, a, b) = two_sources();
    receive_direct(
        &mut manager,
        a,
        (1..=2).map(|i| v6_row(A, i)).collect(),
        vec![],
    );
    graceful_restart(&mut manager, a, &[V4, V6]);
    (manager, a, b)
}

#[test]
fn llgr_promotion_fences_only_that_source() {
    let (mut manager, a, b) = llgr_source();
    let after = fences_only(&mut manager, a, b, |manager| manager.sweep_gr_stale(a));
    assert_eq!(after.len(), 5);
    assert!(
        after
            .iter()
            .all(|r| r.status.is_llgr_stale() && !r.is_stale)
    );
}

/// A live session of `peer` whose OPEN lists both families for graceful
/// restart and `llgr` for long-lived graceful restart.
fn llgr_session(manager: &mut RibManager, peer: PeerId, session_id: u64, llgr: &[(Afi, Safi)]) {
    let families = || {
        llgr.iter()
            .map(|&(afi, safi)| rustbgpd_wire::LlgrFamily {
                afi,
                safi,
                forwarding_preserved: true,
                stale_time: 3600,
            })
            .collect()
    };
    manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
        peer,
        session_id,
        peer_restart_state: true,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: preserved([V4, V6]),
        peer_enhanced_refresh: false,
        peer_llgr_families: families(),
        local_llgr_stale_time: 3600,
    });
    let mut up = registering_peer_up(peer, session_id);
    if let RibUpdate::PeerUp {
        negotiated_llgr_families,
        ..
    } = &mut up
    {
        *negotiated_llgr_families = llgr.to_vec();
    }
    manager.handle_update(up);
}

/// The active session of a collision ends and the registration fails back to
/// the survivor, whose OPEN does not list IPv4 for long-lived graceful
/// restart: the IPv4 rows go at once (RFC 9494 section 4.2), the IPv6 rows
/// stay, and the failback's version advance comes after that removal.
#[test]
fn a_failback_that_removes_an_unlisted_family_fences_only_that_source() {
    let (mut manager, a, b) = llgr_source();
    llgr_session(&mut manager, a, 2, &[V6]);
    llgr_session(&mut manager, a, 3, &[V4, V6]);
    assert_eq!(manager.current_session_id(a), Some(3));
    manager.sweep_gr_stale(a);
    assert_eq!(manager.llgr_peers[&a].len(), 2, "both families long-lived");
    let after = fences_only(&mut manager, a, b, |manager| {
        manager.handle_update(RibUpdate::PeerDown {
            peer: a,
            session_id: 3,
        });
    });
    assert_eq!(manager.current_session_id(a), Some(2), "failed back");
    assert_eq!(after.len(), 2, "only the IPv6 rows remain");
    assert!(after.iter().all(|r| matches!(r.prefix, Prefix::V6(_))));
}

#[test]
fn the_llgr_timer_sweep_of_one_family_fences_only_that_source() {
    let (mut manager, a, b) = llgr_source();
    manager.sweep_gr_stale(a);
    let after = fences_only(&mut manager, a, b, |manager| {
        manager.sweep_llgr_stale(a, &[V4]);
    });
    assert_eq!(after.len(), 2, "only the IPv6 rows remain");
    assert!(after.iter().all(|r| matches!(r.prefix, Prefix::V6(_))));
}

// Writers 12-13: End-of-RIB and enhanced route refresh.

#[test]
fn an_end_of_rib_that_removes_stale_rows_fences_only_that_source() {
    let (mut manager, a, b) = two_sources();
    continues(&mut manager, a, |manager| {
        manager.handle_update(RibUpdate::EndOfRib {
            peer: a,
            session_id: 0,
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
        });
    });
    graceful_restart(&mut manager, a, &[]);
    reconnect_refreshing_two(&mut manager, a);
    let after = fences_only(&mut manager, a, b, |manager| {
        manager.handle_update(RibUpdate::EndOfRib {
            peer: a,
            session_id: 1,
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
        });
    });
    assert_eq!(
        prefixes(&after),
        vec![(Prefix::V4(host(1)), 0), (Prefix::V4(host(2)), 0)]
    );
    assert!(after.iter().all(|route| !route.is_stale));
}

fn refresh_window(manager: &mut RibManager, a: PeerId) {
    manager.handle_update(RibUpdate::BeginRouteRefresh {
        peer: a,
        session_id: 0,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    });
    receive_direct(
        manager,
        a,
        (1..=2)
            .map(|o| with_local_pref(row(A, o, 65001), 50))
            .collect(),
        vec![],
    );
}

#[test]
fn an_end_of_route_refresh_that_sweeps_fences_only_that_source() {
    for timeout in [false, true] {
        let (mut manager, a, b) = two_sources();
        let end = move |manager: &mut RibManager| {
            manager.handle_update(if timeout {
                RibUpdate::RouteRefreshTimeout {
                    peer: a,
                    session_id: 0,
                    afi: Afi::Ipv4,
                    safi: Safi::Unicast,
                }
            } else {
                RibUpdate::EndRouteRefresh {
                    peer: a,
                    session_id: 0,
                    afi: Afi::Ipv4,
                    safi: Safi::Unicast,
                }
            });
        };
        continues(&mut manager, a, end);
        refresh_window(&mut manager, a);
        let after = fences_only(&mut manager, a, b, end);
        assert_eq!(
            prefixes(&after),
            vec![(Prefix::V4(host(1)), 0), (Prefix::V4(host(2)), 0)],
            "timeout={timeout}"
        );
    }
}

// Writers 14-15: RPKI and ASPA verdicts.

fn vrp(octet: u8, asn: u32) -> rustbgpd_rpki::VrpEntry {
    rustbgpd_rpki::VrpEntry {
        prefix: IpAddr::V4(host(octet).addr),
        prefix_len: 32,
        max_len: 32,
        origin_asn: asn,
    }
}

fn rpki_update(
    manager: &mut RibManager,
    table: &[rustbgpd_rpki::VrpEntry],
    delta: Option<Vec<rustbgpd_rpki::VrpEntry>>,
) {
    manager.handle_update(RibUpdate::ValidationTables {
        update: rustbgpd_rpki::RpkiTableUpdate::new(
            Arc::new(rustbgpd_rpki::VrpTable::new(table.to_vec())),
            delta,
        )
        .into(),
        admission: None,
    });
}

fn stamps(manager: &RibManager) -> HashMap<PeerId, Option<RoutePageVersion>> {
    manager
        .ribs
        .iter()
        .map(|(peer, rib)| (*peer, rib.last_unicast_write))
        .collect()
}

fn stamped_since(
    manager: &RibManager,
    before: &HashMap<PeerId, Option<RoutePageVersion>>,
) -> BTreeSet<PeerId> {
    stamps(manager)
        .into_iter()
        .filter(|(peer, stamp)| before.get(peer) != Some(stamp))
        .map(|(peer, _)| peer)
        .collect()
}

/// A and B share `host(2)` with different origins: a delta that flips
/// only A's verdict fences only A, though it revisits B's row.
#[test]
fn an_rpki_verdict_change_fences_only_the_sources_it_changed() {
    let (mut manager, a, b) = two_sources();
    let mut local = local_route(2);
    local.attributes = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65003])],
        }),
        PathAttribute::NextHop(Ipv4Addr::UNSPECIFIED),
    ]);
    inject(&mut manager, local).unwrap();
    inject(&mut manager, local_route(7)).unwrap();
    // The first table rescans every row: B's host(2) Valid, A's and
    // LOCAL's Invalid. The delta below leaves LOCAL's Invalid.
    rpki_update(&mut manager, &[vrp(2, 65002)], None);
    let after = fences_only(&mut manager, a, b, |manager| {
        let before = stamps(manager);
        rpki_update(
            manager,
            &[vrp(2, 65002), vrp(2, 65001)],
            Some(vec![vrp(2, 65001)]),
        );
        assert_eq!(stamped_since(manager, &before), BTreeSet::from([a]));
    });
    assert_eq!(
        after
            .iter()
            .find(|r| r.prefix == Prefix::V4(host(2)))
            .unwrap()
            .validation_state,
        RpkiValidation::Valid
    );
    // A no-op update stamps no source.
    let before = stamps(&manager);
    rpki_update(&mut manager, &[vrp(2, 65002), vrp(2, 65001)], None);
    assert!(stamped_since(&manager, &before).is_empty());
    // Dropping both VRPs changes every source holding host(2), LOCAL too.
    let before = stamps(&manager);
    rpki_update(&mut manager, &[], None);
    assert_eq!(
        stamped_since(&manager, &before),
        BTreeSet::from([a, b, LOCAL_PEER])
    );
}

fn aspa_row(source: Ipv4Addr, octet: u8, path: Vec<u32>) -> Route {
    let neighbor = path[0];
    let mut route = make_route_with_as_path(host(octet), source, path);
    route.aspa_context =
        crate::route::AspaContextId::intern(rustbgpd_wire::AspaValidationContext {
            neighbor_asn: Some(neighbor),
            local_role: Some(rustbgpd_wire::BgpRole::Customer),
            first_as_check_exempt: false,
        });
    route
}

fn aspa_update(manager: &mut RibManager, records: &[(u32, u32)]) {
    manager.handle_update(RibUpdate::ValidationTables {
        update: rustbgpd_rpki::AspaTableUpdate::new(
            Arc::new(rustbgpd_rpki::AspaTable::new(
                records
                    .iter()
                    .map(|&(customer_asn, provider)| rustbgpd_rpki::AspaRecord {
                        customer_asn,
                        provider_asns: vec![provider],
                    })
                    .collect(),
            )),
            None,
        )
        .into(),
        admission: None,
    });
}

/// A full ASPA update revisits every row: only the source whose verdict
/// moved is fenced.
#[test]
fn an_aspa_verdict_change_fences_only_the_sources_it_changed() {
    let mut manager = manager();
    let (a, b) = (peer_v4(A), peer_v4(B));
    receive_direct(
        &mut manager,
        a,
        (1..=3)
            .map(|o| aspa_row(A, o, vec![65004, 65003, 65002, 65001]))
            .collect(),
        vec![],
    );
    receive_direct(
        &mut manager,
        b,
        (1..=3)
            .map(|o| aspa_row(B, o, vec![65014, 65013, 65012, 65011]))
            .collect(),
        vec![],
    );
    let chain = [
        (65004, 65003),
        (65003, 65002),
        (65002, 65001),
        (65014, 65013),
        (65013, 65012),
        (65012, 65011),
    ];
    aspa_update(&mut manager, &chain);
    assert!(
        walk(&mut manager, a)
            .iter()
            .chain(&walk(&mut manager, b))
            .all(|r| r.aspa_state == rustbgpd_wire::AspaValidation::Valid)
    );
    let after = fences_only(&mut manager, a, b, |manager| {
        let before = stamps(manager);
        aspa_update(manager, &chain[1..]);
        assert_eq!(stamped_since(manager, &before), BTreeSet::from([a]));
    });
    assert!(
        after
            .iter()
            .all(|r| r.aspa_state != rustbgpd_wire::AspaValidation::Valid)
    );
    let before = stamps(&manager);
    aspa_update(&mut manager, &chain[1..]);
    assert!(stamped_since(&manager, &before).is_empty(), "no-op update");
}

// Writers 16-17: selection-release start and finish.

const RELEASE_SOURCE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

fn release_page(
    manager: &mut RibManager,
    peer: PeerId,
    accept_releasing: bool,
    filter: Option<RouteQueryFilter>,
    cursor: Option<(RouteQueryKey, RoutePageVersion)>,
) -> oneshot::Receiver<Result<RoutePage, RoutePageError>> {
    let (reply, response) = oneshot::channel();
    let (after, expected_version) = cursor.unzip();
    manager.serve_general_query(RibUpdate::QueryRoutesPage {
        accept_releasing,
        live: false,
        scope: scope(peer),
        filter,
        after,
        expected_version,
        page_size: 1,
        reply,
    });
    response
}

fn cursor(page: &RoutePage) -> (RouteQueryKey, RoutePageVersion) {
    (route_query_key(page.routes.last().unwrap()), page.version)
}

/// A held IPv4 release source and an ordinary source B with rows in both
/// families, whose view the release never writes.
fn held_release() -> (RibManager, PeerId, PeerId) {
    let mut manager = super::super::paced_selection_release::gated_source(mpsc::channel(1).1);
    let source = peer_v4(RELEASE_SOURCE);
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: source,
        session_id: 1,
        announced: (0..2_049)
            .map(|n| make_indexed_route(n, RELEASE_SOURCE))
            .collect(),
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(&mut manager);
    let b = peer_v4(B);
    receive_direct(
        &mut manager,
        b,
        (1..=3)
            .map(|o| row(B, o, 65002))
            .chain((1..=3).map(|i| v6_row(B, i)))
            .collect(),
        vec![],
    );
    let held = make_indexed_route(0, RELEASE_SOURCE).prefix;
    assert!(
        manager.loc_rib.get(&held).is_none(),
        "IPv4 selection is held"
    );
    (manager, source, b)
}

fn start_release(manager: &mut RibManager, source: PeerId) {
    manager.handle_update(RibUpdate::EndOfRib {
        peer: source,
        session_id: 1,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    });
    assert!(manager.unicast_release_in_progress(Afi::Ipv4));
}

fn finish_release(manager: &mut RibManager) {
    while manager.unicast_release_in_progress(Afi::Ipv4) {
        manager.advance_unicast_release();
    }
}

fn ipv6_only() -> RouteQueryFilter {
    family_route_query_filter(Afi::Ipv6, |route: &Route| {
        matches!(route.prefix, Prefix::V6(_))
    })
}

/// The release start edge refuses an IPv4-visible walk opened before it,
/// with `accept_releasing`; a walk that shows only IPv6 continues.
#[test]
fn a_release_start_fences_walks_that_show_the_family() {
    let (mut manager, source, b) = held_release();
    let before = stamps(&manager);
    let shown = release_page(&mut manager, b, true, None, None)
        .try_recv()
        .unwrap()
        .unwrap();
    let masked_filter = ipv6_only();
    let masked = filtered_page(&mut manager, b, Some(&masked_filter), None, None).unwrap();
    assert_eq!(shown.releasing, [false, false]);
    start_release(&mut manager, source);
    assert!(matches!(
        release_page(&mut manager, b, true, None, Some(cursor(&shown))).try_recv(),
        Ok(Err(RoutePageError::Invalidated))
    ));
    assert_eq!(
        resume_filtered(&mut manager, b, Some(&masked_filter), &masked)
            .unwrap()
            .len(),
        3
    );
    // Within the releasing phase a walk continues.
    let during = release_page(&mut manager, b, true, None, None)
        .try_recv()
        .unwrap()
        .unwrap();
    assert_eq!(during.releasing, [true, false]);
    let next = release_page(&mut manager, b, true, None, Some(cursor(&during)))
        .try_recv()
        .unwrap()
        .unwrap();
    assert_eq!(next.version, during.version);
    finish_release(&mut manager);
    assert!(
        stamped_since(&manager, &before).is_empty(),
        "a release edge writes no source"
    );
}

/// The finish edge refuses a walk opened during the release; a masked walk
/// continues across both edges.
#[test]
fn a_release_finish_fences_walks_that_show_the_family() {
    let (mut manager, source, b) = held_release();
    let masked_filter = ipv6_only();
    let masked = filtered_page(&mut manager, b, Some(&masked_filter), None, None).unwrap();
    start_release(&mut manager, source);
    let during = release_page(&mut manager, b, true, None, None)
        .try_recv()
        .unwrap()
        .unwrap();
    assert_eq!(during.releasing, [true, false]);
    finish_release(&mut manager);
    assert!(matches!(
        release_page(&mut manager, b, true, None, Some(cursor(&during))).try_recv(),
        Ok(Err(RoutePageError::Invalidated))
    ));
    assert_eq!(
        resume_filtered(&mut manager, b, Some(&masked_filter), &masked)
            .unwrap()
            .len(),
        3
    );
}

/// Without `accept_releasing`, a continuation of a family that started
/// releasing waits for the release, then is refused.
#[tokio::test(start_paused = true)]
async fn a_held_continuation_waits_for_the_release_then_restarts() {
    let (manager_tx, rx) = mpsc::channel(8);
    let mut manager = super::super::paced_selection_release::gated_source(rx);
    let source = peer_v4(RELEASE_SOURCE);
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: source,
        session_id: 1,
        announced: (0..2_049)
            .map(|n| make_indexed_route(n, RELEASE_SOURCE))
            .collect(),
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(&mut manager);
    let b = peer_v4(B);
    receive_direct(
        &mut manager,
        b,
        (1..=3).map(|o| row(B, o, 65002)).collect(),
        vec![],
    );
    let first = release_page(&mut manager, b, false, None, None)
        .try_recv()
        .unwrap()
        .unwrap();
    start_release(&mut manager, source);
    let mut held = release_page(&mut manager, b, false, None, Some(cursor(&first)));
    assert!(matches!(
        held.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    let task = tokio::spawn(manager.run_actor());
    assert!(matches!(held.await, Ok(Err(RoutePageError::Invalidated))));
    drop(manager_tx);
    drop(task.await.unwrap());
}

/// A release holds back only the reads of its own family: a filtered page or
/// an explain of another one is answered meanwhile.
#[test]
fn a_release_holds_filtered_and_explain_reads_of_its_family_only() {
    let (mut manager, source, b) = held_release();
    start_release(&mut manager, source);
    let v4 = Prefix::V4(host(1));
    let v6 = Prefix::V6(v6_host(1));
    for (filter, held) in [
        (
            crate::update::ordered_route_query_filter(Some(Afi::Ipv4), None),
            true,
        ),
        (
            crate::update::ordered_route_query_filter(Some(Afi::Ipv6), None),
            false,
        ),
        (ipv6_only(), false),
        (
            family_route_query_filter(Afi::Ipv4, |r| matches!(r.prefix, Prefix::V4(_))),
            true,
        ),
        (crate::update::prefix_route_query_filter(v4, |_| true), true),
        (
            crate::update::prefix_route_query_filter(v6, |_| true),
            false,
        ),
    ] {
        let page = RibUpdate::QueryRoutesPage {
            accept_releasing: false,
            live: false,
            scope: scope(b),
            filter: Some(filter),
            after: None,
            expected_version: None,
            page_size: 1,
            reply: oneshot::channel().0,
        };
        assert_eq!(manager.release_fences_read(&page), held);
    }
    for (rd, labeled, held) in [
        (None, false, true),
        (Some(RouteDistinguisher::ZERO), false, false),
        (None, true, false),
    ] {
        let explain = RibUpdate::ExplainAdvertisedRoute {
            peer: b,
            prefix: v4,
            rd,
            labeled,
            source: None,
            reply: oneshot::channel().0,
        };
        assert_eq!(manager.release_fences_read(&explain), held);
    }
}

// Compatibility and work-count bars.

/// A consumer that joins a peer's Received capture with a Best capture
/// compares their first-page versions: they agree on a quiet table, and
/// an unrelated change between the two captures keeps them apart, so the
/// join is retried rather than certified.
#[test]
fn received_and_best_anchors_agree_only_on_a_quiet_table() {
    let (mut manager, a, b) = two_sources();
    let received = open(&mut manager, a);
    let best = direct_page(&mut manager, RouteQueryScope::Best, None, 1);
    assert_eq!(received.version, best.version, "a quiet capture pair joins");

    let received = open(&mut manager, a);
    receive_direct(&mut manager, b, vec![row(B, 9, 65002)], vec![]);
    let best = direct_page(&mut manager, RouteQueryScope::Best, None, 1);
    assert_ne!(received.version, best.version);
    let continued = resume(&mut manager, a, &received).expect("B's change is not A's");
    assert_eq!(continued.len(), 3);
    let best_again = direct_page(&mut manager, RouteQueryScope::Best, None, 1);
    assert_ne!(
        received.version, best_again.version,
        "the continued capture keeps its anchor"
    );

    let received = open(&mut manager, a);
    let best = direct_page(&mut manager, RouteQueryScope::Best, None, 1);
    assert_eq!(received.version, best.version, "the quiet retry joins");
}

/// One source's UPDATE stamps only that source, at 8 and 32 sources.
#[test]
fn one_sources_update_stamps_only_that_source_at_any_fleet_size() {
    for (sources, rows) in [(8_u8, 1_024_u32), (32, 4_096)] {
        let mut manager = manager();
        let per_source = rows / u32::from(sources);
        let addrs: Vec<_> = (1..=sources)
            .map(|n| Ipv4Addr::new(10, 255, 0, n))
            .collect();
        for (index, addr) in (0_u32..).zip(&addrs) {
            receive_direct(
                &mut manager,
                peer_v4(*addr),
                (0..per_source)
                    .map(|n| make_indexed_route(index * per_source + n, *addr))
                    .collect(),
                vec![],
            );
        }
        let before = stamps(&manager);
        receive_direct(
            &mut manager,
            peer_v4(addrs[0]),
            vec![make_indexed_route(rows + 1, addrs[0])],
            vec![],
        );
        assert_eq!(
            stamped_since(&manager, &before),
            BTreeSet::from([peer_v4(addrs[0])]),
            "{sources} sources"
        );
    }
}

/// A walk of N scoped rows at 1,000 per page takes N/1,000 requests and
/// no restart while another source changes before every continuation; a
/// change to the walked source refuses the next continuation.
#[test]
fn a_large_walk_finishes_under_another_sources_churn() {
    for rows in [10_000_u32, 100_000] {
        let mut manager = manager();
        let (a, b) = (peer_v4(A), peer_v4(B));
        receive_direct(
            &mut manager,
            a,
            (0..rows).map(|n| make_indexed_route(n, A)).collect(),
            vec![],
        );
        receive_direct(&mut manager, b, vec![row(B, 1, 65002)], vec![]);
        let mut requests = 0;
        let mut seen = 0;
        let mut after = None;
        let mut anchor = None;
        loop {
            let page = direct_page_at(&mut manager, scope(a), after, anchor, 1_000)
                .expect("another source's churn never refuses the walk");
            requests += 1;
            seen += page.routes.len();
            assert_eq!(*anchor.get_or_insert(page.version), page.version);
            if !page.has_more {
                break;
            }
            after = page.routes.last().map(route_query_key);
            receive_direct(
                &mut manager,
                b,
                vec![row(B, u8::try_from(requests % 200).unwrap() + 2, 65002)],
                vec![],
            );
        }
        assert_eq!((requests, seen), (rows / 1_000, rows as usize));

        let page = direct_page_at(&mut manager, scope(a), None, None, 1_000).unwrap();
        receive_direct(&mut manager, a, vec![make_indexed_route(rows, A)], vec![]);
        assert_eq!(
            direct_page_at(
                &mut manager,
                scope(a),
                page.routes.last().map(route_query_key),
                Some(page.version),
                1_000,
            )
            .unwrap_err(),
            RoutePageError::Invalidated
        );
    }
}
