use super::*;
use crate::test_support::peer_v4;

pub(super) mod paged;

/// Direct handler tests have no actor loop. Service only a timer the
/// operation actually armed, after checking the immediate route state.
pub(super) fn collect_scheduled_attributes(manager: &mut RibManager) {
    if let Some(deadline) = manager.attr_intern_gc_deadline {
        assert!(deadline <= tokio::time::Instant::now() + ATTR_INTERN_GC_INTERVAL);
        manager.gc_attr_intern_on_timer();
    }
}

#[test]
fn evpn_withdraw_gcs_attr_intern_under_mac_mobility() {
    // Regression: RFC 7432 §7.7 MAC Mobility re-advertises the SAME EVPN route
    // key with a fresh attribute set on every move (the sequence number carried
    // in the MAC Mobility extended community increments each time). `insert_evpn`
    // interns each distinct attribute set, so the EVPN withdraw paths MUST GC the
    // intern table — otherwise every move permanently orphans one interned set
    // and the table grows unbounded under sustained mobility (observed as a
    // ~258 MB/h RSS leak on every node, RR included, in the M67 link-drain soak).
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    manager.ribs.insert(peer, AdjRibIn::new(peer));

    // Churn well past the bounded event-history ring so an unbounded intern
    // table is unmistakable: pre-fix this grows one orphaned interned set per
    // move (→ `moves` sets); post-fix the withdraw GC reclaims every set not
    // still referenced by the ring, so it plateaus at/below the ring capacity.
    let moves = u32::try_from(EVPN_ROUTE_EVENT_HISTORY_CAPACITY).unwrap() + 2000;
    for seq in 0..moves {
        // Same key, distinct attribute set per "move" — `Med(seq)` stands in
        // for the incrementing MAC Mobility sequence so each set interns anew.
        let mut route = make_evpn_imet(Ipv4Addr::new(10, 0, 0, 1), 100);
        route.attributes = AttrSet::new(vec![PathAttribute::Med(seq)]);
        let key = route.key();
        manager.process_evpn_announce_chunk(peer, vec![route]);
        manager.process_evpn_withdraw_chunk(peer, vec![key]);
    }

    let intern = manager.attr_intern.len();
    assert!(
        intern <= EVPN_ROUTE_EVENT_HISTORY_CAPACITY,
        "EVPN attribute intern table grew unbounded under MAC-mobility churn: \
         {intern} interned sets after {moves} moves (must stay bounded by the \
         {EVPN_ROUTE_EVENT_HISTORY_CAPACITY}-entry event-history ring)"
    );
    assert_eq!(
        manager.ribs[&peer].evpn_len(),
        0,
        "every churned route was withdrawn from the Adj-RIB-In"
    );
}

#[test]
fn evpn_announce_replace_reclaims_attr_intern() {
    // The dominant M67 leak path: MAC Mobility re-advertises the SAME key with
    // a fresh attribute set on every move *without* an intervening withdraw
    // (the route is replaced in place, e.g. by originator re-injection). The
    // announce path must reclaim the stranded interned set or steady-state
    // re-advertise churn leaks unbounded.
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    manager.ribs.insert(peer, AdjRibIn::new(peer));

    let moves = u32::try_from(EVPN_ROUTE_EVENT_HISTORY_CAPACITY + ATTR_INTERN_GC_DISPLACED_LIMIT)
        .unwrap()
        + 2000;
    for seq in 0..moves {
        let mut route = make_evpn_imet(Ipv4Addr::new(10, 0, 0, 1), 100);
        route.attributes = AttrSet::new(vec![PathAttribute::Med(seq)]);
        manager.process_evpn_announce_chunk(peer, vec![route]);
    }

    let intern = manager.attr_intern.len();
    // Bounded by the event-history ring, the single live route, the in-flight
    // event and the displaced sets still waiting for the amortized sweep;
    // pre-fix this grew to `moves`.
    let bound = EVPN_ROUTE_EVENT_HISTORY_CAPACITY + ATTR_INTERN_GC_DISPLACED_LIMIT + 16;
    assert!(
        intern <= bound,
        "EVPN re-advertise (replace, no withdraw) churn leaked the intern table: \
         {intern} interned sets after {moves} replaces (must stay bounded near the \
         {EVPN_ROUTE_EVENT_HISTORY_CAPACITY}-entry event-history ring, <= {bound})"
    );
    assert_eq!(
        manager.ribs[&peer].evpn_len(),
        1,
        "the same key collapses to a single live route"
    );
}

#[test]
fn handle_withdraw_evpn_gcs_attr_intern_for_injected_routes() {
    // Companion to the above for the locally-injected origination path
    // (`RibUpdate::WithdrawEvpn` -> `handle_withdraw_evpn`): re-originating a
    // MAC route on every mobility move churns a fresh interned set in the
    // LOCAL_PEER Adj-RIB-In, which must be GC'd on withdraw.
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());

    for seq in 0..64u32 {
        let mut route = make_evpn_imet(Ipv4Addr::new(10, 0, 0, 1), 100);
        route.attributes = AttrSet::new(vec![PathAttribute::Med(seq)]);
        let key = route.key();
        manager.attr_intern.intern(&mut route.attributes);
        manager
            .ribs
            .entry(LOCAL_PEER)
            .or_insert_with(|| AdjRibIn::new(LOCAL_PEER))
            .insert_evpn(route);
        let (reply_tx, _reply_rx) = oneshot::channel();
        manager.handle_withdraw_evpn(key, crate::update::LocalEvpnOrigin::Native, reply_tx);
    }

    let intern = manager.attr_intern.len();
    assert!(
        intern <= 1,
        "injected EVPN re-origination leaked the intern table: {intern} sets (expected <= 1)"
    );
}

#[test]
fn unicast_withdraw_reclaims_selected_attr_intern_after_loc_rib_recompute() {
    // Pure withdraw of the current best path must GC after Loc-RIB recompute:
    // before that recompute, the selected-route Arc keeps the withdrawn
    // attribute set alive and a pre-recompute GC cannot reclaim it.
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    manager.handle_update(registering_peer_up(peer, 0));
    manager.ribs.insert(peer, AdjRibIn::new(peer));

    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24);
    let mut route = make_route(prefix, Ipv4Addr::new(10, 0, 0, 1));
    route.attributes = AttrSet::new(vec![PathAttribute::Med(100)]);
    manager.process_announce_chunk(peer, vec![route], None);
    assert_eq!(
        manager.loc_rib.get(&Prefix::V4(prefix)).map(|r| r.peer),
        Some(peer)
    );
    assert_eq!(manager.attr_intern.len(), 1);

    manager.handle_update(RibUpdate::RoutesReceived {
        session_id: 0,
        peer,
        announced: vec![],
        withdrawn: vec![(Prefix::V4(prefix), 0)],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(&mut manager);

    assert_eq!(
        manager.ribs[&peer].len(),
        0,
        "withdraw batch must remove the route from Adj-RIB-In"
    );
    assert!(
        manager.loc_rib.get(&Prefix::V4(prefix)).is_none(),
        "withdraw recompute must remove the selected Loc-RIB clone"
    );
    assert_eq!(
        manager.attr_intern.len(),
        0,
        "post-recompute GC must reclaim the withdrawn route's interned attributes"
    );
}

#[test]
fn unicast_inject_replace_reclaims_attr_intern_after_loc_rib_recompute() {
    // The local injection path can replace the same prefix repeatedly without
    // an intervening withdraw. GC must run after recompute drops the selected
    // Loc-RIB clone of the previous local route; otherwise the final replaced
    // attribute set survives until one more unrelated GC event.
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());

    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let moves = 5000u32;
    for seq in 0..moves {
        let mut route = make_route(prefix, Ipv4Addr::new(10, 0, 0, 1));
        route.attributes = AttrSet::new(vec![PathAttribute::Med(seq)]);
        let (reply_tx, _reply_rx) = oneshot::channel();
        manager.handle_inject_route(route, reply_tx);
    }

    assert_eq!(
        manager.loc_rib.get(&Prefix::V4(prefix)).map(|r| r.peer),
        Some(peer_v4(Ipv4Addr::new(10, 0, 0, 1)))
    );
    collect_scheduled_attributes(&mut manager);
    assert_eq!(
        manager.attr_intern.len(),
        1,
        "injected unicast re-originations must leave only the live route's interned attrs"
    );
}

#[test]
fn unicast_withdraw_injected_reclaims_attr_intern_after_loc_rib_recompute() {
    // Withdrawing the selected local route must GC after recompute, because
    // the Loc-RIB clone keeps its interned attribute set alive during the
    // Adj-RIB-In removal itself.
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());

    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let mut route = make_route(prefix, Ipv4Addr::new(10, 0, 0, 1));
    route.attributes = AttrSet::new(vec![PathAttribute::Med(100)]);
    let (reply_tx, _reply_rx) = oneshot::channel();
    manager.handle_inject_route(route, reply_tx);
    assert_eq!(manager.attr_intern.len(), 1);

    let (reply_tx, _reply_rx) = oneshot::channel();
    manager.handle_withdraw_injected(Prefix::V4(prefix), 0, false, "", false, reply_tx);

    assert!(
        manager.loc_rib.get(&Prefix::V4(prefix)).is_none(),
        "withdrawing the injected route must recompute it out of the Loc-RIB"
    );
    assert_eq!(
        manager.attr_intern.len(),
        0,
        "withdraw-injected must reclaim the selected route's interned attrs"
    );
}

#[test]
fn llgr_eor_reclaims_stale_clear_attr_intern_after_loc_rib_recompute() {
    // LLGR promotion injects a local LLGR_STALE community through COW while
    // the Loc-RIB still holds the selected pre-promotion Arc. EoR later strips
    // that local community through another COW. The EoR path must GC after the
    // Loc-RIB recompute drops the stale selected-route clone, otherwise the old
    // interned set survives until an unrelated future GC event.
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    manager.ribs.insert(peer, AdjRibIn::new(peer));

    let prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    let mut route = make_route(prefix, Ipv4Addr::new(10, 0, 0, 1));
    route.attributes = AttrSet::new(vec![PathAttribute::Med(100)]);
    manager.process_announce_chunk(peer, vec![route], None);
    assert_eq!(
        manager.loc_rib.get(&Prefix::V4(prefix)).map(|r| r.peer),
        Some(peer)
    );
    assert_eq!(manager.attr_intern.len(), 1);

    manager.handle_update(RibUpdate::PeerGracefulRestart {
        session_id: 0,
        peer,
        restart_time: 120,
        stale_routes_time: 120,
        gr_families: vec![(Afi::Ipv4, Safi::Unicast)],
        peer_notification_gr: false,
        peer_llgr_capable: true,
        peer_llgr_families: vec![rustbgpd_wire::LlgrFamily {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            forwarding_preserved: true,
            stale_time: 3600,
        }],
        llgr_stale_time: 3600,
    });
    manager.handle_update(registering_peer_up(peer, 0));
    manager.sweep_gr_stale(peer);
    assert!(
        manager
            .ribs
            .get(&peer)
            .and_then(|rib| rib.iter().next())
            .is_some_and(|route| route.status.is_llgr_stale()),
        "GR expiry should promote the retained route into LLGR stale state"
    );
    assert_eq!(
        manager.attr_intern.len(),
        1,
        "GR expiry must replace the pre-promotion set with one canonical live LLGR set"
    );

    // Re-advertise the route during the LLGR window: RFC 4724 §4.1 (via
    // RFC 9494 §4.2) removes any route still LLGR-stale at End-of-RIB, so
    // only a re-advertised route exercises the retained-route stale-clear
    // path this test pins.
    let mut readvertised = make_route(prefix, Ipv4Addr::new(10, 0, 0, 1));
    readvertised.attributes = AttrSet::new(vec![PathAttribute::Med(100)]);
    manager.process_announce_chunk(peer, vec![readvertised], None);

    manager.handle_update(RibUpdate::EndOfRib {
        session_id: 0,
        peer,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    });

    assert!(
        manager
            .ribs
            .get(&peer)
            .and_then(|rib| rib.iter().next())
            .is_some_and(|route| !route.status.is_llgr_stale()),
        "End-of-RIB should clear LLGR stale on the retained route"
    );
    assert_eq!(
        manager.attr_intern.len(),
        1,
        "only the re-advertised route's live interned set survives EoR — the \
         orphaned pre-promotion set stays reclaimed"
    );
}

#[test]
fn llgr_promotion_preserves_global_attribute_sharing() {
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    manager.ribs.insert(peer, AdjRibIn::new(peer));

    let prefixes = [
        Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24),
        Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24),
    ];
    let routes = prefixes
        .into_iter()
        .map(|prefix| {
            let mut route = make_route(prefix, Ipv4Addr::new(10, 0, 0, 1));
            route.attributes = AttrSet::new(vec![PathAttribute::Med(100)]);
            route
        })
        .collect();
    manager.process_announce_chunk(peer, routes, None);

    manager.handle_update(RibUpdate::PeerGracefulRestart {
        session_id: 0,
        peer,
        restart_time: 120,
        stale_routes_time: 120,
        gr_families: vec![(Afi::Ipv4, Safi::Unicast)],
        peer_notification_gr: false,
        peer_llgr_capable: true,
        peer_llgr_families: vec![rustbgpd_wire::LlgrFamily {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            forwarding_preserved: true,
            stale_time: 3600,
        }],
        llgr_stale_time: 3600,
    });
    manager.sweep_gr_stale(peer);

    let rib = &manager.ribs[&peer];
    let first = rib
        .iter_prefix(&Prefix::V4(prefixes[0]))
        .next()
        .expect("first promoted route");
    let second = rib
        .iter_prefix(&Prefix::V4(prefixes[1]))
        .next()
        .expect("second promoted route");
    assert!(first.status.is_llgr_stale() && second.status.is_llgr_stale());
    assert!(
        Arc::ptr_eq(&first.attributes, &second.attributes),
        "identical LLGR_STALE transformations must remain globally interned"
    );
}

#[test]
fn gr_expiry_reclaims_stale_attr_intern_after_loc_rib_recompute() {
    // Plain GR expiry removes the route from Adj-RIB-In while the selected
    // Loc-RIB clone still holds the interned attribute Arc. The second GC must
    // run after recompute drops that clone; otherwise one set survives per
    // expired selected route.
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    manager.ribs.insert(peer, AdjRibIn::new(peer));

    let prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    let mut route = make_route(prefix, Ipv4Addr::new(10, 0, 0, 1));
    route.attributes = AttrSet::new(vec![PathAttribute::Med(100)]);
    manager.process_announce_chunk(peer, vec![route], None);
    assert_eq!(
        manager.loc_rib.get(&Prefix::V4(prefix)).map(|r| r.peer),
        Some(peer)
    );
    assert_eq!(manager.attr_intern.len(), 1);

    manager.handle_update(RibUpdate::PeerGracefulRestart {
        session_id: 0,
        peer,
        restart_time: 120,
        stale_routes_time: 120,
        gr_families: vec![(Afi::Ipv4, Safi::Unicast)],
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: vec![],
        llgr_stale_time: 0,
    });
    let (outbound_tx, _outbound_rx) = mpsc::channel(8);
    manager.outbound_peers.insert(peer, outbound_tx);
    manager.sweep_gr_stale(peer);

    assert!(
        manager.loc_rib.get(&Prefix::V4(prefix)).is_none(),
        "GR expiry should remove the stale route from the Loc-RIB"
    );
    assert_eq!(
        manager.attr_intern.len(),
        0,
        "GR expiry must reclaim the selected route's interned attrs after recompute"
    );
}

#[test]
fn unicast_announce_replace_reclaims_attr_intern() {
    // Unicast analogue of `evpn_announce_replace_reclaims_attr_intern`: a peer
    // re-advertises the SAME prefix with a fresh attribute set on every update
    // (e.g. MED / AS-path oscillation) and never withdraws it. Each distinct
    // set interns, so the announce path must reclaim the set stranded by the
    // in-place replacement — otherwise steady-state re-advertise churn leaks
    // unbounded. The GC fires only when a replacement occurred, so the
    // all-new-keys initial-load flood pays nothing.
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    manager.ribs.insert(peer, AdjRibIn::new(peer));

    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24);
    let moves = 5000u32;
    for seq in 0..moves {
        let mut route = make_route(prefix, Ipv4Addr::new(10, 0, 0, 1));
        route.attributes = AttrSet::new(vec![PathAttribute::Med(seq)]);
        manager.process_announce_chunk(peer, vec![route], None);
    }

    assert_eq!(
        manager.ribs[&peer].len(),
        1,
        "the same prefix collapses to one live route"
    );
    collect_scheduled_attributes(&mut manager);
    assert_eq!(
        manager.attr_intern.len(),
        1,
        "only the live route's set should remain after {moves} replaces"
    );
}

#[test]
fn bgpls_withdraw_reclaims_attr_intern_after_loc_rib_recompute() {
    // BGP-LS routes use the same per-peer attribute intern table as unicast
    // and EVPN. A pure withdraw must GC after the affected Loc-RIB key is
    // recomputed; otherwise the selected route clone keeps the withdrawn
    // attribute set alive during the sweep and leaves one orphan behind per
    // churn cycle.
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer_addr = Ipv4Addr::new(10, 0, 0, 1);
    let peer = peer_v4(peer_addr);
    manager.ribs.insert(peer, AdjRibIn::new(peer));

    let moves = 256u32;
    for seq in 0..moves {
        let route = make_bgpls_route(peer_addr, 24, seq);
        let key = route.key();
        manager.handle_bgpls_routes_received(peer, vec![route], vec![]);
        manager.handle_bgpls_routes_received(peer, vec![], vec![key]);
    }

    assert_eq!(
        manager.ribs[&peer].bgpls_len(),
        0,
        "every churned BGP-LS route was withdrawn from the Adj-RIB-In"
    );
    assert_eq!(
        manager.loc_rib.iter_bgpls().count(),
        0,
        "every churned BGP-LS route was removed from the Loc-RIB"
    );
    collect_scheduled_attributes(&mut manager);
    assert_eq!(
        manager.attr_intern.len(),
        0,
        "BGP-LS pure-withdraw churn leaked the intern table: {} interned sets after {moves} withdraws",
        manager.attr_intern.len()
    );
}

#[test]
fn bgpls_pure_add_records_global_attr_intern_size() {
    // Intern-size telemetry must move on growth, not only on later
    // replacement/withdraw GC. BGP-LS is representative of the RR-only
    // families handled in manager/mod.rs: insert_* returns "replaced", so a
    // first-time route add grows the intern table while `needs_intern_gc`
    // remains false.
    let (_tx, rx) = mpsc::channel(8);
    let metrics = BgpMetrics::new();
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, metrics.clone());
    let peer_addr = Ipv4Addr::new(10, 0, 0, 1);
    let peer = peer_v4(peer_addr);
    manager.ribs.insert(peer, AdjRibIn::new(peer));

    let route = make_bgpls_route(peer_addr, 24, 100);
    manager.handle_bgpls_routes_received(peer, vec![route], vec![]);

    assert_eq!(
        manager.attr_intern.len(),
        1,
        "the pure add should grow the global intern table"
    );
    let gauge = gauge_metric_value(&metrics, "bgp_rib_attr_intern_global_size", &[]);
    assert!(
        (gauge - 1.0).abs() < f64::EPSILON,
        "pure-add growth must be visible in the exported global gauge"
    );
}

#[test]
fn graceful_restart_entry_gcs_attr_intern_after_family_prune() {
    // A GR-down that preserves some families keeps the peer Adj-RIB-In shell
    // alive. If EVPN is not preserved, that GR entry prunes EVPN routes through
    // a direct removal path; the associated interned attribute sets must be
    // reclaimed immediately rather than leaking until a future unrelated
    // withdraw happens to run GC for this peer.
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let rib = manager
        .ribs
        .entry(peer)
        .or_insert_with(|| AdjRibIn::new(peer));

    for seq in 0..64u32 {
        let mut route = make_evpn_imet(Ipv4Addr::new(10, 0, 0, 1), 100 + seq);
        route.attributes = AttrSet::new(vec![PathAttribute::Med(seq)]);
        manager.attr_intern.intern(&mut route.attributes);
        rib.insert_evpn(route);
    }
    assert_eq!(manager.attr_intern.len(), 64);

    manager.handle_update(RibUpdate::PeerGracefulRestart {
        peer,
        session_id: 0,
        restart_time: 120,
        stale_routes_time: 120,
        gr_families: vec![(Afi::Ipv4, Safi::Unicast)],
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: vec![],
        llgr_stale_time: 0,
    });

    let rib = manager
        .ribs
        .get(&peer)
        .expect("GR-preserved peer shell should stay alive");
    assert_eq!(rib.evpn_len(), 0, "EVPN was not GR-preserved");
    assert_eq!(
        manager.attr_intern.len(),
        0,
        "GR family pruning must reclaim EVPN attribute intern entries"
    );
}

#[test]
fn graceful_restart_entry_gcs_attr_intern_for_loc_rib_selected_bgpls() {
    // BGP-LS is never GR-preserved, so a GR-down withdraws all of a peer's
    // BGP-LS routes. Unlike the EVPN prune test above (which inserts directly
    // into the Adj-RIB-In), these routes are SELECTED into the Loc-RIB via the
    // receive path, so the Loc-RIB holds a second Arc clone of each interned
    // attribute set. GC must therefore run AFTER the GR-entry Loc-RIB recompute;
    // otherwise the gc that runs before it is a no-op for every selected route
    // (strong_count is still 2) and each GR cycle leaks one interned set per
    // BGP-LS route.
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer_addr = Ipv4Addr::new(10, 0, 0, 1);
    let peer = peer_v4(peer_addr);
    manager.ribs.insert(peer, AdjRibIn::new(peer));

    let count = 64u32;
    for seq in 0..count {
        // Distinct payload suffix => distinct key; distinct LOCAL_PREF =>
        // distinct interned attribute set, so each route is selected into the
        // Loc-RIB carrying its own Arc clone.
        let route = make_bgpls_route(peer_addr, u8::try_from(seq).unwrap(), 100 + seq);
        manager.handle_bgpls_routes_received(peer, vec![route], vec![]);
    }
    assert_eq!(manager.attr_intern.len(), count as usize);
    assert_eq!(manager.loc_rib.iter_bgpls().count(), count as usize);

    manager.handle_update(RibUpdate::PeerGracefulRestart {
        peer,
        session_id: 0,
        restart_time: 120,
        stale_routes_time: 120,
        gr_families: vec![(Afi::Ipv4, Safi::Unicast)],
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: vec![],
        llgr_stale_time: 0,
    });

    let rib = manager
        .ribs
        .get(&peer)
        .expect("GR-preserved peer shell should stay alive");
    assert_eq!(rib.bgpls_len(), 0, "BGP-LS is never GR-preserved");
    assert_eq!(
        manager.loc_rib.iter_bgpls().count(),
        0,
        "GR entry withdraws BGP-LS from the Loc-RIB"
    );
    assert_eq!(
        manager.attr_intern.len(),
        0,
        "GR entry must reclaim the interned attribute sets of the Loc-RIB-selected \
         BGP-LS routes it withdraws (gc must run after the Loc-RIB recompute)"
    );
}

#[test]
fn enhanced_route_refresh_bgpls_eorr_gcs_attr_intern_for_swept_route() {
    // An Enhanced Route Refresh that sweeps an omitted BGP-LS route at EoRR must
    // reclaim that route's interned attribute set. The swept route was selected
    // into the Loc-RIB, so the Loc-RIB held a second Arc clone; GC must run
    // AFTER finish_route_refresh's Loc-RIB recompute, not before it. The two
    // routes carry DISTINCT attributes so the swept route has its own interned
    // set (identical attributes would share one set kept alive by the survivor,
    // masking the leak).
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer_addr = Ipv4Addr::new(10, 0, 0, 1);
    let peer = peer_v4(peer_addr);
    manager.ribs.insert(peer, AdjRibIn::new(peer));

    let survivor = make_bgpls_route(peer_addr, 21, 100);
    let omitted = make_bgpls_route(peer_addr, 22, 200);
    manager.handle_bgpls_routes_received(peer, vec![survivor.clone(), omitted], vec![]);
    assert_eq!(manager.attr_intern.len(), 2);

    manager.handle_update(registering_peer_up(peer, 0));
    manager.handle_update(RibUpdate::BeginRouteRefresh {
        session_id: 0,
        peer,
        afi: Afi::BgpLs,
        safi: Safi::BgpLs,
    });
    // Reannounce only the survivor; the omitted route stays stale and is swept.
    manager.handle_bgpls_routes_received(peer, vec![survivor], vec![]);
    manager.handle_update(RibUpdate::EndRouteRefresh {
        session_id: 0,
        peer,
        afi: Afi::BgpLs,
        safi: Safi::BgpLs,
    });

    assert_eq!(
        manager.loc_rib.iter_bgpls().count(),
        1,
        "EoRR sweeps the omitted BGP-LS route, leaving only the survivor"
    );
    assert_eq!(
        manager.attr_intern.len(),
        1,
        "EoRR sweep must reclaim the swept route's interned attribute set \
         (gc must run after finish_route_refresh's Loc-RIB recompute)"
    );
}

#[test]
fn enhanced_route_refresh_vpn_eorr_gcs_attr_intern_for_swept_route() {
    // Same ordering hazard as the BGP-LS test above, for SAFI 128: the swept
    // VPN route was selected into the Loc-RIB, so its interned attribute set
    // has a second Arc clone until finish_route_refresh's Loc-RIB recompute
    // drops it. GC must run after that recompute. Distinct LOCAL_PREF values
    // give each route its own interned set so the leak can't be masked.
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer_addr = Ipv4Addr::new(10, 0, 0, 1);
    let peer = peer_v4(peer_addr);
    manager.ribs.insert(peer, AdjRibIn::new(peer));

    let survivor = make_vpn_rib_route(peer_addr, 21, 100, 100);
    let omitted = make_vpn_rib_route(peer_addr, 22, 100, 200);
    manager.handle_vpn_routes_received(peer, vec![survivor.clone(), omitted], vec![]);
    assert_eq!(manager.attr_intern.len(), 2);

    manager.handle_update(registering_peer_up(peer, 0));
    manager.handle_update(RibUpdate::BeginRouteRefresh {
        session_id: 0,
        peer,
        afi: Afi::Ipv4,
        safi: Safi::MplsVpn,
    });
    // Reannounce only the survivor; the omitted route stays stale and is swept.
    manager.handle_vpn_routes_received(peer, vec![survivor], vec![]);
    manager.handle_update(RibUpdate::EndRouteRefresh {
        session_id: 0,
        peer,
        afi: Afi::Ipv4,
        safi: Safi::MplsVpn,
    });

    assert_eq!(
        manager.loc_rib.iter_vpn().count(),
        1,
        "EoRR sweeps the omitted VPN route, leaving only the survivor"
    );
    assert_eq!(
        manager.attr_intern.len(),
        1,
        "EoRR sweep must reclaim the swept VPN route's interned attribute set \
         (gc must run after finish_route_refresh's Loc-RIB recompute)"
    );
}

#[test]
fn cross_peer_identical_attrs_share_one_global_intern_entry() {
    // The LAN-336 premise: two RR clients advertising the same route carry
    // byte-identical attribute sets (reflection preserves NEXT_HOP). The
    // global table must collapse both peers' allocations to ONE entry, and
    // both stored routes must share that allocation (Arc pointer equality
    // across Adj-RIB-Ins — per-peer tables could never produce this).
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer1 = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let peer2 = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    manager.ribs.insert(peer1, AdjRibIn::new(peer1));
    manager.ribs.insert(peer2, AdjRibIn::new(peer2));

    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24);
    let attrs = vec![PathAttribute::Med(100), PathAttribute::LocalPref(200)];

    let mut r1 = make_route(prefix, Ipv4Addr::new(10, 0, 0, 1));
    r1.attributes = AttrSet::new(attrs.clone());
    let mut r2 = make_route(prefix, Ipv4Addr::new(10, 0, 0, 2));
    r2.attributes = AttrSet::new(attrs);
    assert!(!Arc::ptr_eq(&r1.attributes, &r2.attributes));

    manager.process_announce_chunk(peer1, vec![r1], None);
    manager.process_announce_chunk(peer2, vec![r2], None);

    assert_eq!(
        manager.attr_intern.len(),
        1,
        "identical attribute sets from two peers must intern to one entry"
    );
    let a1 = &manager.ribs[&peer1]
        .get(&Prefix::V4(prefix), 0)
        .unwrap()
        .attributes;
    let a2 = &manager.ribs[&peer2]
        .get(&Prefix::V4(prefix), 0)
        .unwrap()
        .attributes;
    assert!(
        Arc::ptr_eq(a1, a2),
        "both peers' stored routes must share one allocation"
    );
    // Referenced by: intern table + peer1 route + peer2 route + the
    // Loc-RIB selected clone. The point: >= 3 proves cross-peer sharing.
    assert!(Arc::strong_count(a1) >= 3);
}

#[test]
fn cross_peer_churn_keeps_global_intern_table_flat_and_teardown_reclaims() {
    // Reclaim proof for the global table (same discipline as the slab
    // slot-reuse test): steady-state replace churn across two peers must
    // leave one entry per live attribute set after collection — a table
    // that only grows is a soak-killer. Afterwards, tearing down one peer
    // keeps the shared entries alive (the other peer still references
    // them); tearing down the last peer drops the table to zero.
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer1 = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let peer2 = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    manager.ribs.insert(peer1, AdjRibIn::new(peer1));
    manager.ribs.insert(peer2, AdjRibIn::new(peer2));

    let n = 64u8;
    let cycles = 10u32;
    for cycle in 0..cycles {
        for (peer, nh) in [
            (peer1, Ipv4Addr::new(10, 0, 0, 1)),
            (peer2, Ipv4Addr::new(10, 0, 0, 2)),
        ] {
            let routes: Vec<_> = (0..n)
                .map(|i| {
                    let prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, i, 0), 24);
                    let mut route = make_route(prefix, nh);
                    // Per-prefix-unique, cross-peer-identical, rotated
                    // every cycle so each cycle replaces every set.
                    route.attributes = AttrSet::new(vec![
                        PathAttribute::Med(u32::from(i)),
                        PathAttribute::LocalPref(cycle),
                    ]);
                    route
                })
                .collect();
            manager.process_announce_chunk(peer, routes, None);
        }
        collect_scheduled_attributes(&mut manager);
        assert_eq!(
            manager.attr_intern.len(),
            usize::from(n),
            "cycle {cycle}: one global entry per live attribute set — \
             replaced sets must be reclaimed, cross-peer duplicates merged"
        );
    }

    manager.handle_peer_deleted(peer2, None, false);
    assert_eq!(
        manager.attr_intern.len(),
        usize::from(n),
        "peer2 teardown must NOT reclaim sets peer1's routes still share"
    );
    manager.handle_peer_deleted(peer1, None, false);
    assert_eq!(
        manager.attr_intern.len(),
        0,
        "tearing down the last referencing peer must empty the table"
    );
}

fn diverse_unicast_fixture(metrics: BgpMetrics) -> (RibManager, mpsc::Sender<RibUpdate>, PeerId) {
    let (tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, metrics);
    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    manager.ribs.insert(peer, AdjRibIn::new(peer));
    let routes = (0..=ATTR_INTERN_GC_DISPLACED_LIMIT)
        .map(|index| diverse_unicast_route(index, u32::try_from(index).unwrap()))
        .collect::<Vec<_>>();
    for chunk in routes.chunks(ROUTES_RECEIVED_CHUNK_SIZE) {
        manager.process_announce_chunk(peer, chunk.to_vec(), None);
    }
    (manager, tx, peer)
}

fn diverse_unicast_route(index: usize, med: u32) -> Route {
    let prefix = Ipv4Prefix::new(
        Ipv4Addr::from(0x0a00_0000 + u32::try_from(index).unwrap()),
        32,
    );
    let mut route = make_route(prefix, Ipv4Addr::new(10, 0, 0, 1));
    route.attributes = AttrSet::new(vec![PathAttribute::Med(med)]);
    route
}

fn diverse_injected_route(index: usize, med: u32) -> Route {
    let mut route = diverse_unicast_route(index, med);
    set_peer(&mut route, LOCAL_PEER);
    route.origin_type = crate::route::RouteOrigin::Local;
    route
}

fn diverse_injected_fixture(metrics: BgpMetrics) -> (RibManager, mpsc::Sender<RibUpdate>) {
    let (tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, metrics);
    for index in 0..=ATTR_INTERN_GC_DISPLACED_LIMIT {
        let (reply, mut response) = oneshot::channel();
        manager.handle_inject_route(
            diverse_injected_route(index, u32::try_from(index).unwrap()),
            reply,
        );
        response.try_recv().unwrap().unwrap();
    }
    (manager, tx)
}

/// Keep the inventory fixed while one route alternates between two live sets.
#[tokio::test(start_paused = true)]
async fn small_attr_gc_bounds_visits_per_displaced_route() {
    use crate::attr_intern::GC_VISITS;

    let mut work = Vec::new();
    for sets in [64, 256, 1024, 3000, 4096] {
        let (_tx, rx) = mpsc::channel(8);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
        manager.ribs.insert(peer, AdjRibIn::new(peer));
        let held = paged::populate(&mut manager, sets);
        manager.process_announce_chunk(peer, vec![diverse_unicast_route(0, 0)], None);

        let limit = manager
            .attr_intern
            .capacity()
            .min(ATTR_INTERN_GC_DISPLACED_LIMIT);
        let visits = GC_VISITS.get();
        for i in 1..=limit {
            let route = diverse_unicast_route(0, u32::from(i % 2 != 0));
            manager.process_announce_chunk(peer, vec![route], None);
        }
        assert_eq!(manager.attr_intern.len(), held.len());
        assert_eq!(manager.attr_intern_gc_displaced, 0);
        work.push((held.len(), limit, GC_VISITS.get() - visits));
    }
    assert!(
        work.iter()
            .all(|&(sets, displaced, visits)| visits == sets && visits <= displaced),
        "(sets, displacements, occupied slots scanned): {work:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn small_attr_gc_reclaims_by_first_deadline_while_idle() {
    let (tx, rx) = mpsc::channel(8);
    let metrics = BgpMetrics::new();
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, metrics.clone());
    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    manager.ribs.insert(peer, AdjRibIn::new(peer));
    for med in [0, 1] {
        manager.process_announce_chunk(peer, vec![diverse_unicast_route(0, med)], None);
    }
    tokio::time::advance(Duration::from_millis(500)).await;
    let current = diverse_unicast_route(0, 2);
    let prefix = current.prefix;
    manager.process_announce_chunk(peer, vec![current], None);
    let gauge = || gauge_metric_value(&metrics, "bgp_rib_attr_intern_global_size", &[]);
    assert!((gauge() - 3.0).abs() < f64::EPSILON);
    let actor = tokio::spawn(manager.run_actor());
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_millis(499)).await;
    tokio::task::yield_now().await;
    assert!((gauge() - 3.0).abs() < f64::EPSILON);
    tokio::time::advance(Duration::from_millis(1)).await;
    tokio::task::yield_now().await;
    assert!((gauge() - 1.0).abs() < f64::EPSILON);
    drop(tx);
    let manager = actor.await.unwrap();
    assert!(manager.attr_intern_gc_deadline.is_none());
    assert_eq!(manager.loc_rib.get(&prefix).unwrap().med_attr(), Some(2));
}

#[tokio::test(start_paused = true)]
async fn identical_unicast_reannouncements_do_not_schedule_attr_gc() {
    let (mut manager, _tx, peer) = diverse_unicast_fixture(BgpMetrics::new());
    let repeats = (0..64)
        .map(|i| diverse_unicast_route(i, u32::try_from(i).unwrap()))
        .collect();
    manager.process_announce_chunk(peer, repeats, None);
    assert_eq!(manager.attr_intern_gc_displaced, 0);
    assert!(manager.attr_intern_gc_deadline.is_none());

    manager.process_announce_chunk(peer, vec![diverse_unicast_route(0, 100_000)], None);
    assert_eq!(manager.attr_intern_gc_displaced, 1);
    assert!(manager.attr_intern_gc_deadline.is_some());
}

#[tokio::test(start_paused = true)]
async fn injected_attr_gc_bounds_replacements_without_delaying_visibility() {
    let (mut manager, _tx) = diverse_injected_fixture(BgpMetrics::new());
    let live_sets = ATTR_INTERN_GC_DISPLACED_LIMIT + 1;
    for index in 1..=ATTR_INTERN_GC_DISPLACED_LIMIT {
        let route = diverse_injected_route(0, 100_000 + u32::try_from(index).unwrap());
        let expected = Arc::clone(&route.attributes);
        let prefix = route.prefix;
        let (reply, mut response) = oneshot::channel();
        manager.handle_inject_route(route, reply);
        response.try_recv().unwrap().unwrap();
        assert_eq!(
            manager.ribs[&LOCAL_PEER]
                .get(&prefix, 0)
                .unwrap()
                .attributes,
            expected
        );
        assert_eq!(manager.loc_rib.get(&prefix).unwrap().attributes, expected);
        if index < ATTR_INTERN_GC_DISPLACED_LIMIT {
            assert_eq!(manager.attr_intern.len(), live_sets + index);
            assert_eq!(manager.attr_intern_gc_displaced, index);
        }
    }
    assert_eq!(manager.attr_intern.len(), live_sets);
    assert_eq!(manager.attr_intern_gc_displaced, 0);
    assert!(manager.attr_intern_gc_deadline.is_none());
}

#[tokio::test(start_paused = true)]
async fn injected_attr_gc_reclaims_replacements_on_idle_deadline() {
    let metrics = BgpMetrics::new();
    let (mut manager, tx) = diverse_injected_fixture(metrics.clone());
    let live_sets = ATTR_INTERN_GC_DISPLACED_LIMIT + 1;
    let (reply, mut response) = oneshot::channel();
    manager.handle_inject_route(diverse_injected_route(0, 100_000), reply);
    response.try_recv().unwrap().unwrap();
    assert_eq!(manager.attr_intern.len(), live_sets + 1);
    let actor = tokio::spawn(manager.run());
    tokio::task::yield_now().await;
    tokio::time::advance(ATTR_INTERN_GC_INTERVAL).await;
    tokio::task::yield_now().await;
    let observed = gauge_metric_value(&metrics, "bgp_rib_attr_intern_global_size", &[]);
    assert!((observed - f64::from(u32::try_from(live_sets).unwrap())).abs() < f64::EPSILON);
    drop(tx);
    actor.await.unwrap();
}

/// Withdraw injected routes `0..count`, checking visibility and the bounded
/// collection points along the way.
fn withdraw_injected(manager: &mut RibManager, count: usize) {
    for index in 0..count {
        let prefix = diverse_injected_route(index, 0).prefix;
        let (reply, mut response) = oneshot::channel();
        manager.handle_withdraw_injected(prefix, 0, false, "", false, reply);
        response.try_recv().unwrap().unwrap();
        assert!(manager.ribs[&LOCAL_PEER].get(&prefix, 0).is_none());
        assert!(manager.loc_rib.get(&prefix).is_none());
        if index == 0 {
            // The first withdrawal is visible at once but its attributes wait.
            assert_eq!(
                manager.attr_intern.len(),
                ATTR_INTERN_GC_DISPLACED_LIMIT + 1
            );
            assert_eq!(manager.attr_intern_gc_displaced, 1);
        }
        if index == ATTR_INTERN_GC_DISPLACED_LIMIT - 1 {
            // The displaced-count bound collects with one route still live.
            assert_eq!(manager.attr_intern.len(), 1);
            assert_eq!(manager.attr_intern_gc_displaced, 0);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn injected_attr_gc_withdrawal_leaving_routes_stays_bounded() {
    let metrics = BgpMetrics::new();
    let (mut manager, tx) = diverse_injected_fixture(metrics.clone());
    withdraw_injected(&mut manager, ATTR_INTERN_GC_DISPLACED_LIMIT);
    assert_eq!(manager.ribs[&LOCAL_PEER].len(), 1);
    assert_eq!(manager.attr_intern.len(), 1);
    assert_eq!(manager.attr_intern_gc_displaced, 0);
    let actor = tokio::spawn(manager.run());
    tokio::task::yield_now().await;
    tokio::time::advance(ATTR_INTERN_GC_INTERVAL).await;
    tokio::task::yield_now().await;
    assert!(
        (gauge_metric_value(&metrics, "bgp_rib_attr_intern_global_size", &[]) - 1.0).abs()
            < f64::EPSILON
    );
    drop(tx);
    actor.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn injected_attr_gc_final_withdrawal_collects_immediately() {
    let metrics = BgpMetrics::new();
    let (mut manager, tx) = diverse_injected_fixture(metrics.clone());
    withdraw_injected(&mut manager, ATTR_INTERN_GC_DISPLACED_LIMIT + 1);
    // The withdrawal that empties the table follows the session rule: no
    // retained attribute, no pending displaced count, no armed deadline.
    assert_eq!(manager.ribs[&LOCAL_PEER].len(), 0);
    assert_eq!(manager.attr_intern.len(), 0);
    assert_eq!(manager.attr_intern_gc_displaced, 0);
    assert_eq!(manager.attr_intern_gc_deadline, None);
    assert!(
        gauge_metric_value(&metrics, "bgp_rib_attr_intern_global_size", &[]).abs() < f64::EPSILON
    );
    let (reply, mut response) = oneshot::channel();
    manager.handle_withdraw_injected(
        diverse_injected_route(0, 0).prefix,
        0,
        false,
        "",
        false,
        reply,
    );
    assert!(matches!(
        response.try_recv().unwrap(),
        Err(crate::RibCommandError::NotFound(_))
    ));
    assert_eq!(manager.attr_intern_gc_displaced, 0);
    assert_eq!(manager.attr_intern_gc_deadline, None);
    let actor = tokio::spawn(manager.run());
    tokio::task::yield_now().await;
    tokio::time::advance(ATTR_INTERN_GC_INTERVAL).await;
    tokio::task::yield_now().await;
    assert!(
        gauge_metric_value(&metrics, "bgp_rib_attr_intern_global_size", &[]).abs() < f64::EPSILON
    );
    drop(tx);
    actor.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn unicast_attr_gc_bounds_displaced_sets_and_preserves_current_routes() {
    let (mut manager, _tx, peer) = diverse_unicast_fixture(BgpMetrics::new());
    let live_sets = ATTR_INTERN_GC_DISPLACED_LIMIT + 1;
    for index in 1..=ATTR_INTERN_GC_DISPLACED_LIMIT {
        let route = diverse_unicast_route(0, 100_000 + u32::try_from(index).unwrap());
        let expected = Arc::clone(&route.attributes);
        let prefix = route.prefix;
        manager.process_announce_chunk(peer, vec![route], None);
        assert_eq!(
            manager.ribs[&peer].get(&prefix, 0).unwrap().attributes,
            expected
        );
        assert_eq!(manager.loc_rib.get(&prefix).unwrap().attributes, expected);
        if index < ATTR_INTERN_GC_DISPLACED_LIMIT {
            assert_eq!(manager.attr_intern.len(), live_sets + index);
            assert_eq!(manager.attr_intern_gc_displaced, index);
        }
    }
    assert_eq!(manager.attr_intern.len(), live_sets);
    assert_eq!(manager.attr_intern_gc_displaced, 0);
    assert!(manager.attr_intern_gc_deadline.is_none());
}

#[tokio::test(start_paused = true)]
async fn unicast_attr_gc_reclaims_when_actor_is_idle() {
    let metrics = BgpMetrics::new();
    let (mut manager, tx, peer) = diverse_unicast_fixture(metrics.clone());
    let live_sets = ATTR_INTERN_GC_DISPLACED_LIMIT + 1;
    manager.process_announce_chunk(peer, vec![diverse_unicast_route(0, 100_000)], None);
    assert_eq!(manager.attr_intern.len(), live_sets + 1);
    let actor = tokio::spawn(manager.run());
    tokio::task::yield_now().await;
    tokio::time::advance(ATTR_INTERN_GC_INTERVAL).await;
    tokio::task::yield_now().await;
    let observed = gauge_metric_value(&metrics, "bgp_rib_attr_intern_global_size", &[]);
    assert!((observed - f64::from(u32::try_from(live_sets).unwrap())).abs() < f64::EPSILON);
    assert_eq!(
        histogram_sample_counts_by_label(
            &metrics,
            "bgp_rib_actor_work_duration_seconds",
            "work_unit"
        )["attribute_gc"],
        1,
        "idle collection is visible outside the route-chunk timing",
    );
    drop(tx);
    actor.await.unwrap();
}

/// Adj-RIB-Out still holds the old sets until the distribution window closes.
/// Drain the writer after each UPDATE so no later input can mask a missed sweep.
#[tokio::test(start_paused = true)]
async fn unicast_attr_gc_after_distribution_reclaims_the_last_window() {
    use super::lifecycle::{test_peer_up, test_routes_received};

    for padding in [0, crate::fast_hash::SHARD_SPLIT_AT + 1] {
        let (tx, rx) = mpsc::channel(8);
        let metrics = BgpMetrics::new();
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, metrics.clone());
        let held = paged::populate(&mut manager, u32::try_from(padding).unwrap());
        let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
        let client = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
        register_test_peer(&mut manager, source, 0);
        let (out, mut writer) = mpsc::channel(8);
        manager.handle_update(test_peer_up(client, 1, out));
        while writer.try_recv().is_ok() {}
        let actor = tokio::spawn(manager.run_actor());
        let routes = vec![
            diverse_unicast_route(0, 100_000),
            diverse_unicast_route(1, 100_001),
        ];
        let prefixes = [routes[0].prefix, routes[1].prefix];
        tx.send(test_routes_received(source, routes)).await.unwrap();
        assert_eq!(writer.recv().await.unwrap().announce.len(), 2);

        let live = u32::try_from(held.len()).unwrap();
        let check_sets = |extra: u32| {
            let sets = gauge_metric_value(&metrics, "bgp_rib_attr_intern_global_size", &[]);
            assert!((sets - f64::from(live + extra)).abs() < f64::EPSILON);
        };
        tx.send(test_routes_received(
            source,
            vec![diverse_unicast_route(0, 200_000)],
        ))
        .await
        .unwrap();
        assert_eq!(writer.recv().await.unwrap().announce.len(), 1);
        tokio::time::sleep(2 * ATTR_INTERN_GC_INTERVAL).await;
        check_sets(2);

        for (prefix, remaining) in prefixes.into_iter().zip([1, 0]) {
            let mut update = test_routes_received(source, vec![]);
            let RibUpdate::RoutesReceived { withdrawn, .. } = &mut update else {
                unreachable!()
            };
            withdrawn.push((prefix, 0));
            tx.send(update).await.unwrap();
            let delta = writer.recv().await.unwrap();
            assert_eq!(delta.unicast_withdrawals().count(), 1);
            drop(delta);
            tokio::time::sleep(2 * ATTR_INTERN_GC_INTERVAL).await;
            check_sets(remaining);
        }
        drop(tx);
        let manager = actor.await.unwrap();
        assert_eq!(manager.attr_intern.len(), held.len());
        assert!(manager.attr_intern_gc_deadline.is_none());
        if padding != 0 {
            let counts = histogram_sample_counts_by_label(
                &metrics,
                "bgp_rib_actor_work_duration_seconds",
                "work_unit",
            );
            assert_eq!(counts["attribute_gc"], 3 * crate::fast_hash::SHARDS as u64);
        }
    }
}

/// The empty tail closes the window that drops the old outbound attributes.
/// No later message should be needed to wake the newly armed collection.
#[tokio::test(start_paused = true)]
async fn unicast_attr_gc_fires_after_an_empty_window_tail() {
    use super::lifecycle::{test_peer_up, test_routes_received};

    let (tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    super::distribution_window::untimed_window(&mut manager);
    let held = paged::populate(&mut manager, 6_000);
    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    register_test_peer(&mut manager, source, 0);
    let (out, mut writer) = mpsc::channel(8);
    manager.handle_update(test_peer_up(peer_v4(Ipv4Addr::new(10, 0, 0, 2)), 1, out));
    while writer.try_recv().is_ok() {}
    let actor = tokio::spawn(manager.run_actor());
    let update = |med| test_routes_received(source, vec![diverse_unicast_route(0, med)]);
    tx.try_send(update(100_000)).unwrap();
    assert_eq!(writer.recv().await.unwrap().announce.len(), 1);
    tokio::time::sleep(3 * ATTR_INTERN_GC_INTERVAL).await;

    // Both messages must be ready before the actor takes the replacement.
    tx.try_send(update(200_000)).unwrap();
    tx.try_send(test_routes_received(source, vec![])).unwrap();
    assert_eq!(writer.recv().await.unwrap().announce.len(), 1);
    tokio::time::sleep(3 * ATTR_INTERN_GC_INTERVAL).await;
    drop(tx);
    let manager = actor.await.unwrap();
    assert_eq!(manager.attr_intern.len(), held.len() + 1);
    assert!(manager.attr_intern_gc_deadline.is_none());
}

#[tokio::test(start_paused = true)]
async fn unicast_attr_gc_withdraw_all_reaches_floor_without_waiting() {
    let (mut manager, _tx, peer) = diverse_unicast_fixture(BgpMetrics::new());
    let withdrawals = (0..=ATTR_INTERN_GC_DISPLACED_LIMIT)
        .map(|index| (diverse_unicast_route(index, 0).prefix, 0))
        .collect::<Vec<_>>();

    register_test_peer(&mut manager, peer, 0);
    manager.handle_update(RibUpdate::RoutesReceived {
        session_id: 0,
        peer,
        announced: vec![],
        withdrawn: withdrawals,
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    while manager.process_next_route_chunk() {}
    assert!(manager.ribs[&peer].is_empty());
    assert!(manager.loc_rib.is_empty());
    assert!(manager.attr_intern.is_empty());
    assert!(manager.attr_intern_gc_deadline.is_none());
}

#[tokio::test(start_paused = true)]
async fn unicast_attr_gc_keeps_held_attributes_canonical() {
    let (mut manager, _tx, peer) = diverse_unicast_fixture(BgpMetrics::new());
    let original = diverse_unicast_route(0, 0);
    let held = Arc::clone(
        &manager.ribs[&peer]
            .get(&original.prefix, 0)
            .unwrap()
            .attributes,
    );
    manager.process_announce_chunk(peer, vec![diverse_unicast_route(0, 100_000)], None);
    tokio::time::advance(ATTR_INTERN_GC_INTERVAL).await;
    // Expiry on an active UPDATE takes the same full sweep as the idle timer.
    manager.process_announce_chunk(peer, vec![diverse_unicast_route(0, 100_001)], None);
    let mut equal = Arc::new(held.as_ref().clone());
    manager.attr_intern.intern(&mut equal);
    assert!(
        Arc::ptr_eq(&equal, &held),
        "a live external reference stays canonical"
    );
    drop(equal);
    drop(held);
    manager.gc_attr_intern();
    assert_eq!(
        manager.attr_intern.len(),
        ATTR_INTERN_GC_DISPLACED_LIMIT + 1
    );
}

#[tokio::test(start_paused = true)]
async fn unicast_attr_gc_amortizes_sparse_large_capacity_tables() {
    let (mut manager, _tx, peer) = diverse_unicast_fixture(BgpMetrics::new());
    for index in ATTR_INTERN_GC_DISPLACED_LIMIT + 1..=2 * ATTR_INTERN_GC_DISPLACED_LIMIT {
        manager.process_announce_chunk(
            peer,
            vec![diverse_unicast_route(index, u32::try_from(index).unwrap())],
            None,
        );
    }

    register_test_peer(&mut manager, peer, 0);
    manager.handle_update(RibUpdate::RoutesReceived {
        session_id: 0,
        peer,
        announced: vec![],
        withdrawn: (1..=2 * ATTR_INTERN_GC_DISPLACED_LIMIT)
            .map(|index| (diverse_unicast_route(index, 0).prefix, 0))
            .collect(),
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    while manager.process_next_route_chunk() {}
    assert_eq!(manager.attr_intern.len(), 1);
    assert!(manager.attr_intern.capacity() > ATTR_INTERN_GC_DISPLACED_LIMIT);
    manager.process_announce_chunk(peer, vec![diverse_unicast_route(0, 100_000)], None);
    assert_eq!(
        manager.attr_intern.len(),
        2,
        "sparse capacity still defers collection"
    );
    assert_eq!(manager.attr_intern_gc_displaced, 1);
    assert!(manager.attr_intern_gc_deadline.is_some());
    tokio::time::advance(ATTR_INTERN_GC_INTERVAL).await;
    manager.process_announce_chunk(peer, vec![diverse_unicast_route(0, 100_001)], None);
    assert_eq!(manager.attr_intern.len(), 1);
}

/// Batches that each displace one row of a typed family, against a table
/// larger than the displaced limit: sweeps are bounded by that
/// limit and the deadline, not by the batch count. `exact` also pins the table
/// size, for families whose displaced sets nothing else retains.
async fn assert_typed_family_sweeps_are_deferred(
    exact: bool,
    mut replace: impl FnMut(&mut RibManager, PeerId, u32),
    mut withdraw: impl FnMut(&mut RibManager, PeerId, u32),
) {
    let (mut manager, _tx, peer) = diverse_unicast_fixture(BgpMetrics::new());
    assert!(manager.attr_intern.capacity() > ATTR_INTERN_GC_DISPLACED_LIMIT);
    replace(&mut manager, peer, 0);
    let floor = manager.attr_intern.len();
    let before = manager.attr_intern.sweeps;
    let batches = 2 * ATTR_INTERN_GC_DISPLACED_LIMIT;
    for batch in 1..=batches {
        replace(&mut manager, peer, u32::try_from(batch).unwrap());
        assert_eq!(
            manager.attr_intern.sweeps - before,
            batch / ATTR_INTERN_GC_DISPLACED_LIMIT,
            "batch {batch}: one sweep per displaced limit, not one per batch"
        );
        assert_eq!(
            manager.attr_intern_gc_displaced,
            batch % ATTR_INTERN_GC_DISPLACED_LIMIT
        );
        if exact {
            assert_eq!(
                manager.attr_intern.len(),
                floor + batch % ATTR_INTERN_GC_DISPLACED_LIMIT
            );
        }
    }
    assert!(manager.attr_intern_gc_deadline.is_none());

    // A withdrawal waits the same way, and the deadline collects it on the
    // next displacing batch (the idle actor's timer takes the same sweep).
    let last = u32::try_from(batches).unwrap();
    withdraw(&mut manager, peer, last);
    replace(&mut manager, peer, last + 1);
    assert_eq!(manager.attr_intern.sweeps - before, 2);
    assert_eq!(manager.attr_intern_gc_displaced, 1);
    assert!(manager.attr_intern_gc_deadline.is_some());
    if exact {
        assert_eq!(manager.attr_intern.len(), floor + 1);
    }
    tokio::time::advance(ATTR_INTERN_GC_INTERVAL).await;
    replace(&mut manager, peer, last + 2);
    assert_eq!(manager.attr_intern.sweeps - before, 3);
    assert_eq!(manager.attr_intern_gc_displaced, 0);
    assert!(manager.attr_intern_gc_deadline.is_none());
    if exact {
        assert_eq!(manager.attr_intern.len(), floor);
    }
}

const TYPED_PEER: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);

#[tokio::test(start_paused = true)]
async fn vpn_receive_defers_attr_intern_sweeps() {
    assert_typed_family_sweeps_are_deferred(
        true,
        |manager, peer, seq| {
            let route = make_vpn_rib_route(TYPED_PEER, 21, 100, seq);
            manager.handle_vpn_routes_received(peer, vec![route], vec![]);
        },
        |manager, peer, seq| {
            let key = make_vpn_rib_route(TYPED_PEER, 21, 100, seq).key();
            manager.handle_vpn_routes_received(peer, vec![], vec![key]);
        },
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn labeled_receive_defers_attr_intern_sweeps() {
    assert_typed_family_sweeps_are_deferred(
        true,
        |manager, peer, seq| {
            let route = make_labeled_rib_route(TYPED_PEER, 21, 100, seq);
            manager.handle_labeled_routes_received(peer, vec![route], vec![]);
        },
        |manager, peer, seq| {
            let key = make_labeled_rib_route(TYPED_PEER, 21, 100, seq).key();
            manager.handle_labeled_routes_received(peer, vec![], vec![key]);
        },
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn rtc_receive_defers_attr_intern_sweeps() {
    assert_typed_family_sweeps_are_deferred(
        true,
        |manager, peer, seq| {
            let route = make_rtc_rib_route(TYPED_PEER, 21, seq);
            manager.handle_rtc_routes_received(peer, vec![route], vec![]);
        },
        |manager, peer, seq| {
            let key = make_rtc_rib_route(TYPED_PEER, 21, seq).key();
            manager.handle_rtc_routes_received(peer, vec![], vec![key]);
        },
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn bgpls_receive_defers_attr_intern_sweeps() {
    assert_typed_family_sweeps_are_deferred(
        true,
        |manager, peer, seq| {
            let route = make_bgpls_route(TYPED_PEER, 24, seq);
            manager.handle_bgpls_routes_received(peer, vec![route], vec![]);
        },
        |manager, peer, seq| {
            let key = make_bgpls_route(TYPED_PEER, 24, seq).key();
            manager.handle_bgpls_routes_received(peer, vec![], vec![key]);
        },
    )
    .await;
}

fn typed_evpn_route(seq: u32) -> EvpnRibRoute {
    let mut route = make_evpn_imet(TYPED_PEER, 100);
    route.attributes = AttrSet::new(vec![PathAttribute::LocalPref(seq)]);
    route
}

// The EVPN event history retains displaced sets, so these pin the sweeps and
// the displaced count but not the table size.
#[tokio::test(start_paused = true)]
async fn evpn_receive_defers_attr_intern_sweeps() {
    assert_typed_family_sweeps_are_deferred(
        false,
        |manager, peer, seq| manager.process_evpn_announce_chunk(peer, vec![typed_evpn_route(seq)]),
        |manager, peer, seq| {
            manager.process_evpn_withdraw_chunk(peer, vec![typed_evpn_route(seq).key()]);
        },
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn evpn_injection_defers_attr_intern_sweeps() {
    assert_typed_family_sweeps_are_deferred(
        false,
        |manager, _peer, seq| {
            let (reply, mut response) = oneshot::channel();
            manager.handle_inject_evpn(
                typed_evpn_route(seq),
                crate::update::LocalEvpnOrigin::Api,
                reply,
            );
            response.try_recv().unwrap().unwrap();
        },
        |manager, _peer, seq| {
            let (reply, mut response) = oneshot::channel();
            manager.handle_withdraw_evpn(
                typed_evpn_route(seq).key(),
                crate::update::LocalEvpnOrigin::Api,
                reply,
            );
            response.try_recv().unwrap().unwrap();
        },
    )
    .await;
}

#[test]
fn graceful_restart_entry_sweeps_attr_intern_once_after_all_recomputes() {
    // Each non-retained typed family's selected routes hold a Loc-RIB clone
    // until that family's recompute, so one sweep after the last recompute
    // reclaims what a sweep per family did.
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer = peer_v4(TYPED_PEER);
    manager.ribs.insert(peer, AdjRibIn::new(peer));
    manager.handle_vpn_routes_received(
        peer,
        vec![make_vpn_rib_route(TYPED_PEER, 21, 100, 1)],
        vec![],
    );
    manager.handle_labeled_routes_received(
        peer,
        vec![make_labeled_rib_route(TYPED_PEER, 21, 100, 2)],
        vec![],
    );
    manager.handle_rtc_routes_received(peer, vec![make_rtc_rib_route(TYPED_PEER, 21, 3)], vec![]);
    manager.handle_bgpls_routes_received(peer, vec![make_bgpls_route(TYPED_PEER, 24, 4)], vec![]);
    manager.process_evpn_announce_chunk(peer, vec![typed_evpn_route(5)]);
    manager.process_announce_chunk(peer, vec![diverse_unicast_route(0, 6)], None);
    assert_eq!(manager.attr_intern.len(), 6);

    let before = manager.attr_intern.sweeps;
    manager.handle_update(RibUpdate::PeerGracefulRestart {
        peer,
        session_id: 0,
        restart_time: 120,
        stale_routes_time: 120,
        gr_families: vec![(Afi::Ipv4, Safi::Unicast)],
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: vec![],
        llgr_stale_time: 0,
    });
    assert_eq!(manager.attr_intern.sweeps - before, 1);
    assert_eq!(manager.attr_intern_gc_displaced, 0);
    assert!(manager.attr_intern_gc_deadline.is_none());
    // The retained unicast route, and the EVPN set its event history holds.
    assert_eq!(manager.attr_intern.len(), 2);
}

/// Permit, adding `community`, for EVPN route type `evpn_route_type` (or
/// every route).
fn add_community_statement(
    evpn_route_type: Option<u8>,
    community: u32,
) -> rustbgpd_policy::PolicyStatement {
    use rustbgpd_policy::{PolicyAction, PolicyStatement, RouteModifications};
    PolicyStatement {
        prefix: None,
        ge: None,
        le: None,
        action: PolicyAction::Permit,
        match_community: vec![],
        match_as_path: None,
        match_neighbor_set: None,
        match_route_type: None,
        match_evpn_route_type: evpn_route_type,
        match_rpki_validation: None,
        match_aspa_validation: None,
        match_as_path_length_ge: None,
        match_as_path_length_le: None,
        match_local_pref_ge: None,
        match_local_pref_le: None,
        match_med_ge: None,
        match_med_le: None,
        match_next_hop: None,
        modifications: RouteModifications {
            communities_add: vec![community],
            ..RouteModifications::default()
        },
    }
}

fn add_community_chain(
    entries: Vec<rustbgpd_policy::PolicyStatement>,
) -> rustbgpd_policy::PolicyChain {
    rustbgpd_policy::PolicyChain::new(vec![rustbgpd_policy::Policy {
        entries,
        default_action: rustbgpd_policy::PolicyAction::Permit,
    }])
}

fn evpn_add_community_policy(community: u32) -> rustbgpd_policy::PolicyChain {
    add_community_chain(vec![add_community_statement(None, community)])
}

const EXPORT_COMMUNITY_A: u32 = (65400 << 16) + 1000;
const EXPORT_COMMUNITY_B: u32 = (65400 << 16) + 2000;

/// Each update carries just one key: sharing must survive the staging pass.
/// A peer-dependent term keeps VPN receivers off the shared group path.
fn typed_export_receivers(
    family: &[(Afi, Safi)],
    receivers: u8,
    modify: bool,
) -> (RibManager, Vec<mpsc::Receiver<OutboundRouteUpdate>>) {
    let mut manager = RibManager::new(
        mpsc::channel(8).1,
        dummy_query_rx(),
        None,
        None,
        BgpMetrics::new(),
    );
    let mut outputs = Vec::new();
    for i in 1..=receivers {
        let (tx, mut rx) = mpsc::channel(16);
        let peer = peer_v4(Ipv4Addr::new(10, 1, 0, i));
        let mut up = super::lifecycle::test_peer_up(peer, 0, tx);
        let RibUpdate::PeerUp {
            export_policy,
            sendable_families,
            peer_asn,
            ..
        } = &mut up
        else {
            unreachable!()
        };
        let mut term = add_community_statement(
            None,
            if i == 1 {
                EXPORT_COMMUNITY_B
            } else {
                EXPORT_COMMUNITY_A
            },
        );
        term.match_neighbor_set = Some(
            rustbgpd_policy::NeighborSetMatch {
                addresses: Vec::new(),
                remote_asns: vec![*peer_asn],
                peer_groups: Vec::new(),
            }
            .into(),
        );
        if modify {
            *export_policy = Some(add_community_chain(vec![term]));
        } else if i % 2 == 0 {
            // Cover a matching permit with no edits as well as no policy.
            term.modifications = rustbgpd_policy::RouteModifications::default();
            *export_policy = Some(add_community_chain(vec![term]));
        }
        family.clone_into(sendable_families);
        manager.handle_update(up);
        while rx.try_recv().is_ok() {}
        outputs.push(rx);
    }
    (manager, outputs)
}

macro_rules! typed_export_test {
    ($test:ident, $families:ident, $receive:ident, $ann:ident, $wd:ident, $make:expr) => {
        #[test]
        fn $test() {
            let mut counts = Vec::new();
            for k in [8, 32] {
                let source = Ipv4Addr::new(10, 0, 0, 1);
                let peer = peer_v4(source);
                let work = || {
                    let counts = crate::manager::slice_timing::group_work();
                    ["typed_export_starts", "export_intern_lookups"]
                        .map(|name| counts.get(name).copied().unwrap_or_default())
                };
                {
                    let (mut manager, mut receivers) =
                        typed_export_receivers(&$families(), k, false);
                    let before = work();
                    manager.$receive(peer, vec![$make(source, 1), $make(source, 2)], vec![]);
                    for rx in &mut receivers {
                        let update = rx.try_recv().unwrap();
                        assert_eq!(update.$ann.len(), 2);
                        assert!(update.$ann.iter().all(|row| row.communities().is_empty()));
                    }
                    assert_eq!(work(), before, "plain sends must bypass sharing");
                }
                let (mut manager, mut receivers) = typed_export_receivers(&$families(), k, true);
                let before = work();
                let mut live = HashMap::new();
                for i in [1, 2] {
                    let route = $make(source, i);
                    let key = route.key();
                    manager.$receive(peer, vec![route], vec![]);
                    for (index, rx) in receivers.iter_mut().enumerate() {
                        let update = rx.try_recv().unwrap();
                        let [row] = update.$ann.as_slice() else {
                            panic!("expected one announcement")
                        };
                        assert_eq!(row.key(), key);
                        assert_eq!(
                            row.communities(),
                            &[if index == 0 {
                                EXPORT_COMMUNITY_B
                            } else {
                                EXPORT_COMMUNITY_A
                            }]
                        );
                        live.insert(
                            Arc::as_ptr(&row.attributes),
                            Arc::downgrade(&row.attributes),
                        );
                    }
                }
                let after = work();
                assert!(after[0] > before[0] && after[1] > before[1]);
                counts.push(live.len());
                assert!(live.values().all(|set| set.upgrade().is_some()));
                for i in [1, 2] {
                    let key = $make(source, i).key();
                    manager.$receive(peer, vec![], vec![key.clone()]);
                    for rx in &mut receivers {
                        assert_eq!(rx.try_recv().unwrap().$wd, std::slice::from_ref(&key));
                    }
                }
                assert!(live.values().all(|set| set.upgrade().is_none()));
            }
            assert_eq!(counts, [2, 2], "live allocations for two policy outcomes");
        }
    };
}

typed_export_test!(
    typed_export_vpn,
    vpn_sendable,
    handle_vpn_routes_received,
    vpn_announce,
    vpn_withdraw,
    |src, i| make_vpn_rib_route(src, i, 100, 100)
);
typed_export_test!(
    typed_export_labeled,
    labeled_sendable,
    handle_labeled_routes_received,
    labeled_announce,
    labeled_withdraw,
    |src, i| make_labeled_rib_route(src, i, 100, 100)
);
typed_export_test!(
    typed_export_rtc,
    rtc_sendable,
    handle_rtc_routes_received,
    rtc_announce,
    rtc_withdraw,
    |src, i| make_rtc_rib_route(src, i, 100)
);
typed_export_test!(
    typed_export_bgpls,
    bgpls_sendable,
    handle_bgpls_routes_received,
    bgpls_announce,
    bgpls_withdraw,
    |src, i| make_bgpls_route(src, i, 100)
);

#[test]
fn typed_export_partial_page_retirement_checkpoints() {
    let mut index = crate::manager::distribution::ExportIntern::default();
    // A multi-key stage that stops before one page leaves its memo entries for
    // `retire` instead of retiring them at a page boundary.
    let mut export = crate::manager::distribution::TypedExport::new(Some(&mut index), 2);
    let mut modified = AttrSet::new(vec![PathAttribute::Med(100)]);
    let mods = rustbgpd_policy::RouteModifications {
        set_med: Some(200),
        ..rustbgpd_policy::RouteModifications::default()
    };
    let _ = export.apply(&mut modified, &mods, &mut || {});
    let mut checkpoints = 0;
    export.retire(&mut || checkpoints += 1);
    assert!(
        checkpoints > 0,
        "a capped partial page must retire its memo entries behind checkpoints"
    );
}

/// One source and three private eBGP EVPN receivers, each with its own export
/// policy. The source announces two keys with the same inbound attribute set.
/// By default two receivers add community A on export and one adds B.
struct EvpnExportFixture {
    manager: RibManager,
    source: PeerId,
    receivers: [PeerId; 3],
    keys: Vec<rustbgpd_wire::EvpnRouteKey>,
    outbound: Vec<mpsc::Receiver<OutboundRouteUpdate>>,
}

fn evpn_export_fixture() -> EvpnExportFixture {
    evpn_export_fixture_with(
        [
            evpn_add_community_policy(EXPORT_COMMUNITY_A),
            evpn_add_community_policy(EXPORT_COMMUNITY_A),
            evpn_add_community_policy(EXPORT_COMMUNITY_B),
        ],
        [100, 200].map(|tag| make_evpn_imet(Ipv4Addr::new(10, 0, 0, 1), tag)),
    )
}

fn evpn_export_fixture_with(
    receiver_policies: [rustbgpd_policy::PolicyChain; 3],
    routes: impl Into<Vec<EvpnRibRoute>>,
) -> EvpnExportFixture {
    evpn_export_fixture_for_receivers(
        [2, 3, 4].map(|host| peer_v4(Ipv4Addr::new(10, 0, 0, host))),
        receiver_policies,
        routes,
    )
}

fn evpn_export_fixture_for_receivers(
    receivers: [PeerId; 3],
    receiver_policies: [rustbgpd_policy::PolicyChain; 3],
    routes: impl Into<Vec<EvpnRibRoute>>,
) -> EvpnExportFixture {
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let policies = std::iter::once(None).chain(receiver_policies.map(Some));
    let mut outbound = Vec::new();
    for ((peer, export_policy), peer_asn) in std::iter::once(source)
        .chain(receivers)
        .zip(policies)
        .zip(65101..)
    {
        let (outbound_tx, outbound_rx) = mpsc::channel(4096);
        manager.handle_update(RibUpdate::PeerUp {
            supersedes: None,
            per_client_best: false,
            interpret_rfc1997: true,
            session_id: 0,
            peer,
            peer_asn,
            peer_router_id: Ipv4Addr::UNSPECIFIED,
            outbound_tx,
            export_policy,
            sendable_families: evpn_sendable(),
            is_ebgp: true,
            route_reflector_client: false,
            sole_neighbor: false,
            orr_vantage: None,
            add_path_send_families: vec![],
            negotiated_orf_recv: Vec::new(),
            negotiated_llgr_families: Vec::new(),
        });
        outbound.push(outbound_rx);
    }
    manager.ribs.insert(source, AdjRibIn::new(source));
    let routes: Vec<_> = routes.into();
    let keys = routes.iter().map(EvpnRibRoute::key).collect();
    if !routes.is_empty() {
        manager.process_evpn_announce_chunk(source, routes);
    }
    EvpnExportFixture {
        manager,
        source,
        receivers,
        keys,
        outbound,
    }
}

impl EvpnExportFixture {
    fn exported(&self, receiver: usize, key: usize) -> EvpnRibRoute {
        self.manager.adj_ribs_out[&self.receivers[receiver]]
            .get_evpn(&self.keys[key])
            .expect("receiver must hold the exported EVPN route")
            .clone()
    }
}

#[test]
fn evpn_export_equal_policy_output_shares_one_interned_allocation() {
    let fixture = evpn_export_fixture();
    let first = fixture.exported(0, 0);
    assert!(first.communities().contains(&EXPORT_COMMUNITY_A));
    for (receiver, key) in [(0, 1), (1, 0), (1, 1)] {
        assert!(
            Arc::ptr_eq(
                &first.attributes,
                &fixture.exported(receiver, key).attributes
            ),
            "receiver {receiver} key {key}: equal post-policy EVPN attributes \
             must share one interned allocation across rows and peers"
        );
    }
}

#[test]
fn evpn_export_distinct_policy_output_stays_distinct() {
    let fixture = evpn_export_fixture();
    let a = fixture.exported(0, 0);
    let b = fixture.exported(2, 0);
    assert!(!Arc::ptr_eq(&a.attributes, &b.attributes));
    assert_ne!(a.attributes, b.attributes);
    assert!(a.communities().contains(&EXPORT_COMMUNITY_A));
    assert!(!a.communities().contains(&EXPORT_COMMUNITY_B));
    assert!(b.communities().contains(&EXPORT_COMMUNITY_B));
    assert!(!b.communities().contains(&EXPORT_COMMUNITY_A));
    assert!(Arc::ptr_eq(
        &b.attributes,
        &fixture.exported(2, 1).attributes
    ));
}

#[test]
fn evpn_export_same_source_with_different_policy_outcomes_stays_distinct() {
    // One staging call sees both routes with one interned source set, but the
    // policy modifies them differently by EVPN route type.
    let split = || {
        add_community_chain(vec![
            add_community_statement(Some(3), EXPORT_COMMUNITY_A),
            add_community_statement(Some(6), EXPORT_COMMUNITY_B),
        ])
    };
    let source = Ipv4Addr::new(10, 0, 0, 1);
    let fixture = evpn_export_fixture_with(
        [split(), split(), split()],
        [make_evpn_imet(source, 100), make_evpn_smet(source, 0)],
    );
    let imet = fixture.exported(0, 0);
    let smet = fixture.exported(0, 1);
    assert!(imet.communities().contains(&EXPORT_COMMUNITY_A));
    assert!(!imet.communities().contains(&EXPORT_COMMUNITY_B));
    assert!(smet.communities().contains(&EXPORT_COMMUNITY_B));
    assert!(!smet.communities().contains(&EXPORT_COMMUNITY_A));
    assert_eq!(imet.attributes, fixture.exported(1, 0).attributes);
    assert_eq!(smet.attributes, fixture.exported(2, 1).attributes);
}

#[test]
fn evpn_export_single_use_reuses_an_already_shared_outcome() {
    // A later chunk carries one route with the same source set: its outcome
    // occurs once in each staging call but is already interned.
    let mut fixture = evpn_export_fixture();
    let shared = fixture.exported(0, 0);
    let route = make_evpn_imet(Ipv4Addr::new(10, 0, 0, 1), 300);
    let key = route.key();
    let source = fixture.source;
    fixture
        .manager
        .process_evpn_announce_chunk(source, vec![route]);
    let single = fixture.manager.adj_ribs_out[&fixture.receivers[1]]
        .get_evpn(&key)
        .expect("exported")
        .clone();
    assert!(Arc::ptr_eq(&single.attributes, &shared.attributes));
}

#[test]
fn evpn_export_unique_policy_outcomes_stay_out_of_the_intern_table() {
    // Each receiver's outcome for each route occurs once per staging call
    // and nowhere else: interning them would grow the global table, and every
    // sweep of it, by the receiver count for no sharing.
    let source = Ipv4Addr::new(10, 0, 0, 1);
    let routes = [(100, 1), (200, 2)].map(|(tag, med)| {
        let mut route = make_evpn_imet(source, tag);
        route.attributes = AttrSet::new(vec![PathAttribute::Med(med)]);
        route
    });
    let fixture = evpn_export_fixture_with(
        [
            evpn_add_community_policy(EXPORT_COMMUNITY_A),
            evpn_add_community_policy(EXPORT_COMMUNITY_B),
            evpn_add_community_policy((65400 << 16) + 3000),
        ],
        routes,
    );
    assert_eq!(
        fixture.manager.attr_intern.len(),
        2,
        "the inbound sets only"
    );
    for receiver in 0..3 {
        for key in 0..2 {
            let exported = fixture.exported(receiver, key);
            assert_eq!(exported.communities().len(), 1);
            assert!(
                fixture
                    .manager
                    .attr_intern
                    .get(&exported.attributes)
                    .is_none()
            );
        }
    }
}

#[test]
fn evpn_export_interned_policy_output_reclaimed_after_withdrawal() {
    let mut fixture = evpn_export_fixture();
    let exported = [0, 2].map(|receiver| Arc::downgrade(&fixture.exported(receiver, 0).attributes));
    // The transport consumes announce envelopes; only Adj-RIB-Out rows and
    // the table may still hold the exported sets.
    for rx in &mut fixture.outbound {
        while rx.try_recv().is_ok() {}
    }
    let source = fixture.source;
    let keys = fixture.keys.clone();
    fixture.manager.process_evpn_withdraw_chunk(source, keys);
    for receiver in fixture.receivers {
        assert_eq!(fixture.manager.adj_ribs_out[&receiver].evpn_len(), 0);
    }
    for weak in exported {
        assert!(
            weak.upgrade().is_none(),
            "withdrawal GC must reclaim interned post-policy EVPN attributes"
        );
    }
}

impl EvpnExportFixture {
    /// Stand in for the transport consuming every queued envelope, so only
    /// Adj-RIB-Out rows and the intern table may still hold exported sets.
    fn drain_outbound(&mut self) {
        for rx in &mut self.outbound {
            while rx.try_recv().is_ok() {}
        }
    }

    fn exported_sets(&self, key: usize) -> Vec<std::sync::Weak<AttrSet>> {
        (0..self.receivers.len())
            .map(|receiver| Arc::downgrade(&self.exported(receiver, key).attributes))
            .collect()
    }

    fn intern_gauge(&self) -> f64 {
        gauge_metric_value(
            &self.manager.metrics,
            "bgp_rib_attr_intern_global_size",
            &[],
        )
    }
}

#[tokio::test(start_paused = true)]
async fn evpn_export_gc_counts_mixed_private_commits() {
    let mut fixture = evpn_export_fixture();
    for peer in std::iter::once(fixture.source).chain(fixture.receivers) {
        fixture
            .manager
            .handle_peer_family_sendable(peer, 0, (Afi::Ipv4, Safi::Unicast), None);
    }
    fixture.drain_outbound();
    let _live_sets: Vec<_> = (0..=ATTR_INTERN_GC_DISPLACED_LIMIT)
        .map(|index| {
            let mut attrs = AttrSet::new(vec![PathAttribute::Med(
                100_000 + u32::try_from(index).unwrap(),
            )]);
            fixture.manager.attr_intern.intern(&mut attrs);
            attrs
        })
        .collect();
    assert!(fixture.manager.attr_intern.capacity() > ATTR_INTERN_GC_DISPLACED_LIMIT);
    assert_eq!(fixture.manager.attr_intern_gc_displaced, 0);
    let receiver = fixture.receivers[0];
    let mut replacement = fixture.exported(0, 0);
    replacement.attributes = AttrSet::new(vec![PathAttribute::Med(7)]);
    let new = make_evpn_imet(Ipv4Addr::new(10, 0, 0, 1), 300);
    let new_key = new.key();
    let missing = make_evpn_imet(Ipv4Addr::new(10, 0, 0, 1), 400).key();
    fixture
        .manager
        .try_send_and_commit_outbound_update(
            receiver,
            super::super::distribution::OutboundCommitBatch {
                evpn_announce: vec![replacement, new.clone(), new].into(),
                evpn_withdraw: vec![fixture.keys[1], missing],
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(
        fixture.manager.attr_intern_gc_displaced, 3,
        "one existing replacement, one duplicate new key, and one existing withdrawal"
    );
    assert_eq!(
        fixture.manager.attr_intern_gc_deadline,
        Some(tokio::time::Instant::now() + ATTR_INTERN_GC_INTERVAL)
    );
    let advertised = &fixture.manager.adj_ribs_out[&receiver];
    assert_eq!(advertised.evpn_len(), 2);
    assert_eq!(
        advertised.get_evpn(&fixture.keys[0]).unwrap().med_attr(),
        Some(7)
    );
    assert!(advertised.get_evpn(&new_key).is_some());
    assert!(advertised.get_evpn(&fixture.keys[1]).is_none());
    assert!(advertised.get_evpn(&missing).is_none());

    let gc_deadline = fixture.manager.attr_intern_gc_deadline;
    let unicast = make_route(
        Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24),
        Ipv4Addr::new(10, 0, 0, 1),
    );
    let prefix = unicast.prefix;
    fixture.manager.handle_update(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: fixture.source,
        announced: vec![unicast],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    while fixture.manager.process_next_route_chunk() {}
    assert!(
        fixture
            .manager
            .grouped_advertised_routes(receiver)
            .unwrap()
            .iter()
            .any(|route| route.prefix == prefix)
    );
    let advertised = &fixture.manager.adj_ribs_out[&receiver];
    assert_eq!(advertised.evpn_len(), 2);
    assert_eq!(fixture.manager.attr_intern_gc_displaced, 3);
    assert_eq!(fixture.manager.attr_intern_gc_deadline, gc_deadline);
}

#[test]
fn evpn_export_policy_replacements_keep_the_intern_table_steady() {
    // Static inputs, repeated export-policy replacements: each generation's
    // sets lose their rows and must leave the table, not accumulate.
    let mut fixture = evpn_export_fixture();
    for generation in 0..4_u32 {
        fixture.drain_outbound();
        let previous = fixture.exported_sets(0);
        let community = (65401 << 16) + generation;
        for receiver in fixture.receivers {
            fixture
                .manager
                .replace_peer_export_policy_synchronously(
                    receiver,
                    Some(evpn_add_community_policy(community)),
                )
                .unwrap();
        }
        assert!(fixture.exported(0, 0).communities().contains(&community));
        collect_scheduled_attributes(&mut fixture.manager);
        assert!(
            previous.iter().all(|weak| weak.upgrade().is_none()),
            "generation {generation}: replaced export sets must be reclaimed"
        );
        // The inbound set and the one shared outcome.
        assert_eq!(
            fixture.manager.attr_intern.len(),
            2,
            "generation {generation}"
        );
        assert!(
            (fixture.intern_gauge() - 2.0).abs() < f64::EPSILON,
            "generation {generation}: the gauge follows the table"
        );
    }
}

#[test]
fn evpn_export_sets_reclaimed_when_a_paced_withdrawal_completes() {
    // When fanout parks after the first receiver, the later receivers
    // still hold their rows. Their commits must also count toward GC.
    let mut fixture = evpn_export_fixture();
    let exported = fixture.exported_sets(0);
    fixture.drain_outbound();
    fixture.manager.flush_poll_budget = Duration::ZERO;
    let source = fixture.source;
    let keys = fixture.keys.clone();
    fixture
        .manager
        .ingest_evpn_withdraw_chunk(source, keys, true);
    assert!(
        fixture.manager.pending_evpn_fanout.is_some(),
        "the fanout parks between receivers"
    );
    while fixture.manager.advance_evpn_fanout() {}
    for receiver in fixture.receivers {
        assert_eq!(fixture.manager.adj_ribs_out[&receiver].evpn_len(), 0);
    }
    assert!(
        exported.iter().all(|weak| weak.upgrade().is_none()),
        "the completed fanout must reclaim every receiver's export set"
    );
}

#[test]
fn evpn_export_sets_reclaimed_on_same_key_replacement() {
    let mut fixture = evpn_export_fixture();
    let exported = fixture.exported_sets(0);
    fixture.drain_outbound();
    let source = fixture.source;
    let routes = [100, 200].map(|tag| {
        let mut route = make_evpn_imet(Ipv4Addr::new(10, 0, 0, 1), tag);
        route.attributes = AttrSet::new(vec![PathAttribute::Med(7)]);
        route
    });
    fixture
        .manager
        .process_evpn_announce_chunk(source, Vec::from(routes));
    assert_eq!(fixture.exported(0, 0).med_attr(), Some(7));
    assert!(
        exported.iter().all(|weak| weak.upgrade().is_none()),
        "replaced rows must release their export sets"
    );
}

#[test]
fn evpn_export_no_advertise_outcome_leaves_no_interned_set() {
    let no_advertise = || evpn_add_community_policy(rustbgpd_wire::COMMUNITY_NO_ADVERTISE);
    let fixture = evpn_export_fixture_with(
        [no_advertise(), no_advertise(), no_advertise()],
        [100, 200].map(|tag| make_evpn_imet(Ipv4Addr::new(10, 0, 0, 1), tag)),
    );
    for receiver in fixture.receivers {
        assert_eq!(fixture.manager.adj_ribs_out[&receiver].evpn_len(), 0);
    }
    assert_eq!(
        fixture.manager.attr_intern.len(),
        1,
        "only the inbound set: the suppressed outcome has no row to hold it"
    );
    assert!((fixture.intern_gauge() - 1.0).abs() < f64::EPSILON);
}

#[test]
fn evpn_export_gauge_tracks_sets_interned_by_paced_continuations() {
    // Distinct outcomes per receiver: the receivers served after the fanout
    // parks intern new sets after the chunk's own gauge refresh.
    let source = Ipv4Addr::new(10, 0, 0, 1);
    let mut fixture = evpn_export_fixture_with(
        [
            evpn_add_community_policy(EXPORT_COMMUNITY_A),
            evpn_add_community_policy(EXPORT_COMMUNITY_B),
            evpn_add_community_policy((65400 << 16) + 3000),
        ],
        [100, 200].map(|tag| make_evpn_imet(source, tag)),
    );
    fixture.drain_outbound();
    fixture.manager.flush_poll_budget = Duration::ZERO;
    // Two routes share the new source set, so each receiver's outcome
    // recurs and is interned.
    let routes = [300, 301].map(|tag| {
        let mut route = make_evpn_imet(source, tag);
        route.attributes = AttrSet::new(vec![PathAttribute::Med(7)]);
        route
    });
    let peer = fixture.source;
    fixture
        .manager
        .ingest_evpn_announce_chunk(peer, Vec::from(routes), true);
    assert!(fixture.manager.pending_evpn_fanout.is_some());
    while fixture.manager.advance_evpn_fanout() {}
    // Two inbound sets, each with three outcomes.
    assert_eq!(fixture.manager.attr_intern.len(), 8);
    assert!(
        (fixture.intern_gauge() - 8.0).abs() < f64::EPSILON,
        "gauge {} must equal the table length",
        fixture.intern_gauge()
    );
}

/// One route per chunk, from a source set no earlier load interned.
fn trickle_route(tag: u32) -> EvpnRibRoute {
    let mut route = make_evpn_imet(Ipv4Addr::new(10, 0, 0, 1), tag);
    route.attributes = AttrSet::new(vec![PathAttribute::Med(9)]);
    route
}

#[test]
fn evpn_export_single_route_updates_share_across_receivers() {
    // MAC/IP trickle: every chunk carries one route, so no outcome recurs
    // within a staging call. Receivers with an equal outcome must still
    // share it.
    let mut fixture = evpn_export_fixture_with(
        [
            evpn_add_community_policy(EXPORT_COMMUNITY_A),
            evpn_add_community_policy(EXPORT_COMMUNITY_A),
            evpn_add_community_policy(EXPORT_COMMUNITY_A),
        ],
        Vec::new(),
    );
    assert_eq!(fixture.manager.attr_intern.len(), 0, "nothing primed");
    let source = fixture.source;
    let keys: Vec<_> = (300..303).map(|tag| trickle_route(tag).key()).collect();
    for tag in 300..303 {
        fixture
            .manager
            .process_evpn_announce_chunk(source, vec![trickle_route(tag)]);
        fixture.drain_outbound();
    }
    let row = |receiver: usize, key: &rustbgpd_wire::EvpnRouteKey| {
        Arc::clone(
            &fixture.manager.adj_ribs_out[&fixture.receivers[receiver]]
                .get_evpn(key)
                .expect("exported")
                .attributes,
        )
    };
    let first = row(0, &keys[0]);
    assert!(first.iter().any(
        |attr| matches!(attr, PathAttribute::Communities(c) if c.contains(&EXPORT_COMMUNITY_A))
    ));
    for receiver in 0..3 {
        for key in &keys {
            assert!(
                Arc::ptr_eq(&first, &row(receiver, key)),
                "receiver {receiver}: single-route updates must share the equal outcome"
            );
        }
    }
    // The inbound set and the one shared outcome.
    assert_eq!(fixture.manager.attr_intern.len(), 2);
}

#[test]
fn evpn_export_single_route_updates_share_across_scoped_receivers() {
    let receivers = ["swp1", "swp2", "swp3"].map(|interface| {
        PeerId::allocate(crate::PeerEndpoint::new(
            "fe80::1".parse().unwrap(),
            Some(interface),
            None,
        ))
    });
    assert_eq!(receivers[0].addr(), receivers[1].addr());
    assert_ne!(receivers[0], receivers[1]);
    let mut fixture = evpn_export_fixture_for_receivers(
        receivers,
        [
            evpn_add_community_policy(EXPORT_COMMUNITY_A),
            evpn_add_community_policy(EXPORT_COMMUNITY_A),
            evpn_add_community_policy(EXPORT_COMMUNITY_B),
        ],
        Vec::new(),
    );
    assert_eq!(fixture.manager.attr_intern.len(), 0, "nothing primed");
    for tag in 300..303 {
        let route = trickle_route(tag);
        fixture.keys = vec![route.key()];
        fixture
            .manager
            .process_evpn_announce_chunk(fixture.source, vec![route]);
        fixture.drain_outbound();
        let first = fixture.exported(0, 0);
        assert!(
            Arc::ptr_eq(&first.attributes, &fixture.exported(1, 0).attributes),
            "equal outcomes from distinct scoped receivers must share"
        );
        assert_ne!(first.attributes, fixture.exported(2, 0).attributes);
        assert_eq!(
            fixture.manager.attr_intern.len(),
            2,
            "only inbound and shared output; repeated receiver-unique output stays uninterned"
        );
    }
}

#[test]
fn evpn_export_repeated_processing_does_not_promote_receiver_unique_outcomes() {
    // Each receiver's outcome is its own. Re-announcing the same key to the
    // same receivers is repeated processing, not sharing: those outcomes must
    // stay out of the table however often they recur.
    let mut fixture = evpn_export_fixture_with(
        [
            evpn_add_community_policy(EXPORT_COMMUNITY_A),
            evpn_add_community_policy(EXPORT_COMMUNITY_B),
            evpn_add_community_policy((65400 << 16) + 3000),
        ],
        Vec::new(),
    );
    let source = fixture.source;
    let keys: Vec<_> = (300..304).map(|tag| trickle_route(tag).key()).collect();
    for cycle in 0..3 {
        // One route per chunk while the earlier rows stay live: each receiver
        // produces its own outcome again and again.
        for tag in 300..304 {
            fixture
                .manager
                .process_evpn_announce_chunk(source, vec![trickle_route(tag)]);
            fixture.drain_outbound();
            assert_eq!(
                fixture.manager.attr_intern.len(),
                1,
                "cycle {cycle}, route {tag}: the inbound set only"
            );
        }
        fixture
            .manager
            .process_evpn_withdraw_chunk(source, keys.clone());
        fixture.drain_outbound();
    }
}
