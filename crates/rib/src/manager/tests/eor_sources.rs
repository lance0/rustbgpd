//! End-of-RIB toward Graceful Restart helpers waits for the configured
//! Graceful Restart neighbors after a planned restart, on a paused clock.
//!
//! `X` is the neighbor that is waited for and `HELPER` an RFC 4724 §4.2
//! helper that keeps the previous session's routes stale until End-of-RIB.
//! As in the daemon, the selection gate is built from the same roster.

use std::collections::BTreeMap;

use rustbgpd_wire::RouteRefreshSubtype;
use tokio::time::Instant;

use super::run_shutdown;
use super::*;
use crate::EorGraceTarget;
use crate::manager::eor_hold::EorHold;
use crate::manager::eor_sources::EOR_SOURCE_RETURN_LIMIT as LIMIT;
use crate::update::OutboundRouteUpdate;

mod conditions;
mod flowspec_rules;
mod model_cases;

const V4: (Afi, Safi) = (Afi::Ipv4, Safi::Unicast);
const V6: (Afi, Safi) = (Afi::Ipv6, Safi::Unicast);
const RTC: (Afi, Safi) = (Afi::Ipv4, Safi::RtConstrain);
/// Remaining restart-marker window at daemon start.
const MARKER: Duration = Duration::from_secs(120);
const MS: Duration = Duration::from_millis(1);
const PAGE: usize = crate::manager::RESYNC_PEERS_PER_TICK;
const X: PeerId = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
const HELPER: PeerId = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
/// Not part of the planned restart's roster unless a test says so.
const OTHER: PeerId = peer_v4(Ipv4Addr::new(10, 0, 0, 3));

type Output = mpsc::Receiver<OutboundRouteUpdate>;

fn prefix(octet: u8) -> Prefix {
    Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, octet, 0), 24))
}

fn source(
    peer: impl Into<EorGraceTarget>,
    families: &[(Afi, Safi)],
) -> SelectionDeferralWaiterConfig {
    SelectionDeferralWaiterConfig {
        peer: peer.into(),
        families: families.to_vec(),
    }
}

/// A planned restart, started now, whose roster is `sources`.
fn install(manager: RibManager, sources: Vec<SelectionDeferralWaiterConfig>) -> RibManager {
    let start = Instant::now();
    manager
        .with_selection_deferral(SelectionDeferralConfig {
            timeout: MARKER,
            waiters: sources.clone(),
        })
        .with_eor_source_wait(sources, start, start + MARKER)
}

fn cold() -> RibManager {
    let (_tx, rx) = mpsc::channel(8);
    RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
}

fn planned(sources: Vec<SelectionDeferralWaiterConfig>) -> RibManager {
    install(cold(), sources)
}

#[tokio::test(start_paused = true)]
async fn restart_warning_counts_every_source_but_samples_names() {
    let sources = (1..=17)
        .map(|n| source(peer_v4(Ipv4Addr::new(192, 0, 2, n)), &[V4]))
        .collect();
    let mut manager = planned(sources);
    let events = Arc::new(std::sync::Mutex::new(Vec::new()));
    let _guard = CaptureSubscriber {
        level: tracing::Level::WARN,
        events: Arc::clone(&events),
    }
    .scoped();
    manager.expire_eor_sources(Instant::now() + LIMIT);
    let events = events.lock().unwrap();
    let warning = events
        .iter()
        .find(|e| e.0.contains_key("neighbors"))
        .unwrap();
    assert_eq!(warning.0["count"], "17");
    assert_eq!(warning.0["neighbors"].split(',').count(), 16);
}

/// What one session's OPEN says about Graceful Restart.
#[derive(Clone)]
struct Open {
    /// Graceful Restart families; `None` without the capability.
    gr: Option<Vec<(Afi, Safi)>>,
    restarting: bool,
    enhanced_refresh: bool,
    families: Vec<(Afi, Safi)>,
}

fn open(families: &[(Afi, Safi)]) -> Open {
    Open {
        gr: Some(families.to_vec()),
        restarting: false,
        enhanced_refresh: true,
        families: families.to_vec(),
    }
}

/// FRR's default: the capability lists no family.
fn helper_only() -> Open {
    Open {
        gr: Some(vec![]),
        ..open(&[V4])
    }
}

fn session(peer: PeerId, session_id: u64, open: Open) -> ([RibUpdate; 2], Output) {
    let (outbound_tx, outbound_rx) = mpsc::channel(256);
    let mut up = super::lifecycle::test_peer_up(peer, session_id, outbound_tx);
    if let RibUpdate::PeerUp {
        sendable_families, ..
    } = &mut up
    {
        *sendable_families = open.families;
    }
    (
        [
            RibUpdate::SetPeerGracefulRestartContext {
                peer,
                session_id,
                peer_restart_state: open.restarting,
                peer_gr_helper: open.gr.is_some(),
                peer_restart_time: 120,
                peer_gr_families: preserved(open.gr.unwrap_or_default()),
                peer_enhanced_refresh: open.enhanced_refresh,
                peer_llgr_families: vec![],
                local_llgr_stale_time: 0,
            },
            up,
        ],
        outbound_rx,
    )
}

fn up(manager: &mut RibManager, peer: PeerId, session_id: u64, open: Open) -> Output {
    let (messages, output) = session(peer, session_id, open);
    for message in messages {
        manager.handle_update(message);
    }
    output
}

fn end_of_rib(peer: PeerId, session_id: u64, (afi, safi): (Afi, Safi)) -> RibUpdate {
    RibUpdate::EndOfRib {
        peer,
        session_id,
        afi,
        safi,
    }
}

fn down(manager: &mut RibManager, peer: PeerId, session_id: u64) {
    manager.handle_update(RibUpdate::PeerDown { peer, session_id });
    drain_source_departure(manager);
}

fn delete(manager: &mut RibManager, peer: PeerId, keep_series: bool) {
    manager.handle_update(RibUpdate::PeerDeleted {
        peer,
        label: None,
        keep_series,
    });
    drain_source_departure(manager);
}

fn routes(peer: PeerId, session_id: u64, announced: &[u8], withdrawn: &[u8]) -> RibUpdate {
    let route = |&octet: &u8| {
        let Prefix::V4(prefix) = prefix(octet) else {
            unreachable!()
        };
        let mut route = make_route(prefix, Ipv4Addr::new(10, 0, 0, 1));
        set_peer(&mut route, peer);
        route
    };
    RibUpdate::RoutesReceived {
        peer,
        session_id,
        announced: announced.iter().map(route).collect(),
        withdrawn: withdrawn.iter().map(|&octet| (prefix(octet), 0)).collect(),
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    }
}

fn feed(manager: &mut RibManager, peer: PeerId, session_id: u64, add: &[u8], remove: &[u8]) {
    manager.handle_update(routes(peer, session_id, add, remove));
    drain_route_chunks(manager);
}

/// Run every marker turn the event loop's release timer would.
fn tick(manager: &mut RibManager) {
    for _ in 0..64 {
        if !manager.marker_release_pending() {
            return;
        }
        manager.service_marker_release_backlog(PAGE);
    }
    panic!("released markers never drain");
}

fn queued_eors(output: &mut Output) -> Vec<(Afi, Safi)> {
    std::iter::from_fn(|| output.try_recv().ok())
        .flat_map(|update| update.end_of_rib)
        .collect()
}

/// The End-of-RIB families sent on `output` once pending releases ran.
fn eors(manager: &mut RibManager, output: &mut Output) -> Vec<(Afi, Safi)> {
    tick(manager);
    manager.assert_eor_settled();
    queued_eors(output)
}

/// Advance the clock and run the shared hold timer.
async fn after(manager: &mut RibManager, elapsed: Duration) {
    tokio::time::advance(elapsed).await;
    manager.expire_eor_holds(Instant::now());
}

/// The helper's table: each route, and whether it is still stale.
#[derive(Debug)]
struct Table(BTreeMap<Prefix, bool>);

impl Table {
    fn stale(octets: &[u8]) -> Self {
        Self(octets.iter().map(|&octet| (prefix(octet), true)).collect())
    }

    /// Apply what arrived; `kept` must be present after every message.
    /// Returns the number of End-of-RIB markers.
    fn read(&mut self, output: &mut Output, kept: &[u8]) -> usize {
        let mut markers = 0;
        while let Ok(update) = output.try_recv() {
            markers += self.apply(&update, kept);
        }
        markers
    }

    fn apply(&mut self, update: &OutboundRouteUpdate, kept: &[u8]) -> usize {
        for (prefix, _) in update.unicast_withdrawals() {
            self.0.remove(prefix);
        }
        for route in update.announce.iter() {
            self.0.insert(route.prefix, false);
        }
        let marker = update.end_of_rib.contains(&V4);
        if marker {
            self.0.retain(|_, stale| !*stale);
        }
        for &octet in kept {
            assert!(
                self.0.contains_key(&prefix(octet)),
                "route {octet} left the helper: {self:?}"
            );
        }
        usize::from(marker)
    }
}

async fn sync(tx: &mpsc::Sender<RibUpdate>) {
    let (reply, rx) = oneshot::channel();
    tx.send(RibUpdate::QueryAdvertisedCount {
        peer: HELPER,
        reply,
    })
    .await
    .unwrap();
    rx.await.unwrap();
}

/// The running actor, in both return orders: the helper never loses a route
/// `X` resends, and End-of-RIB follows `X`'s table at once.
#[tokio::test(start_paused = true)]
async fn returning_source_reaches_the_helper_before_end_of_rib() {
    for helper_first in [true, false] {
        let (tx, rx) = mpsc::channel(64);
        let manager = install(
            RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new()),
            vec![source(X, &[V4]), source(HELPER, &[V4])],
        );
        let start = Instant::now();
        let actor = tokio::spawn(manager.run());
        // `X` still has 7; it withdrew 8 while the daemon was away.
        let mut table = Table::stale(&[7, 8]);
        let (helper, mut output) = session(HELPER, 1, helper_only());
        let (returned, _x) = session(X, 1, open(&[V4]));
        let (mut helper, mut returned) = (Some(helper), Some(returned));
        for step in 0..2 {
            if (step == 0) == helper_first {
                for message in helper.take().unwrap() {
                    tx.send(message).await.unwrap();
                }
                tx.send(end_of_rib(HELPER, 1, V4)).await.unwrap();
            } else {
                tokio::time::advance(Duration::from_secs(5)).await;
                for message in returned.take().unwrap() {
                    tx.send(message).await.unwrap();
                }
                sync(&tx).await;
                assert_eq!(table.read(&mut output, &[7, 8]), 0);
                tx.send(routes(X, 1, &[7], &[])).await.unwrap();
                tx.send(end_of_rib(X, 1, V4)).await.unwrap();
            }
        }
        while table.0.contains_key(&prefix(8)) {
            table.apply(&output.recv().await.unwrap(), &[7]);
        }
        assert_eq!(table.0, BTreeMap::from([(prefix(7), false)]));
        assert!(start.elapsed() < Duration::from_secs(6));
        drop(tx);
        actor.await.unwrap();
    }
}

/// A route refresh that came during the wait is answered right behind the
/// End-of-RIB, not at the next one-second resync tick. With `sources` false
/// only route selection waits, and the refresh with it.
#[tokio::test(start_paused = true)]
async fn refresh_inside_the_wait_is_answered_behind_end_of_rib() {
    let families = [V4, (Afi::L2Vpn, Safi::Evpn), (Afi::Ipv4, Safi::MplsVpn)];
    for (family, sources) in families.into_iter().flat_map(|f| [(f, true), (f, false)]) {
        let (tx, rx) = mpsc::channel(64);
        let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        let waiters = vec![source(X, &[family]), source(HELPER, &[family])];
        let manager = if sources {
            install(manager, waiters)
        } else {
            manager.with_selection_deferral(SelectionDeferralConfig {
                timeout: MARKER,
                waiters,
            })
        };
        let actor = tokio::spawn(manager.run());
        let (helper, mut output) = session(HELPER, 1, open(&[family]));
        let (returned, _x) = session(X, 1, open(&[family]));
        for message in helper.into_iter().chain(returned) {
            tx.send(message).await.unwrap();
        }
        tx.send(end_of_rib(HELPER, 1, family)).await.unwrap();
        tx.send(RibUpdate::RouteRefreshRequest {
            peer: HELPER,
            session_id: 1,
            afi: family.0,
            safi: family.1,
            queued: Arc::new(std::sync::atomic::AtomicBool::new(true)),
        })
        .await
        .unwrap();
        // Between two ticks, so that neither one is due by chance.
        tokio::time::sleep(Duration::from_millis(5_300)).await;
        while let Ok(update) = output.try_recv() {
            assert!(update.end_of_rib.is_empty() && update.refresh_markers.is_empty());
        }
        let end = Instant::now();
        tx.send(end_of_rib(X, 1, family)).await.unwrap();
        let mut marker = false;
        loop {
            let update = output.recv().await.unwrap();
            marker |= update.end_of_rib.contains(&family);
            if !update.refresh_markers.is_empty() {
                break;
            }
        }
        assert!(marker, "{family:?}, {sources}: answered before End-of-RIB");
        let waited = end.elapsed();
        assert!(
            waited <= Duration::from_millis(20),
            "{family:?}, {sources}: {waited:?}"
        );
        drop(tx);
        actor.await.unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn source_that_flaps_before_its_end_of_rib_is_waited_for_again() {
    let mut manager = planned(vec![source(X, &[V4])]);
    let mut helper = up(&mut manager, HELPER, 1, helper_only());
    let _x = up(&mut manager, X, 1, open(&[V4]));
    feed(&mut manager, X, 1, &[7], &[]);
    down(&mut manager, X, 1);
    assert_eq!(eors(&mut manager, &mut helper), []);
    // The old session's marker proves nothing.
    manager.handle_update(end_of_rib(X, 1, V4));
    assert_eq!(eors(&mut manager, &mut helper), []);
    let _x = up(&mut manager, X, 2, open(&[V4]));
    assert_eq!(eors(&mut manager, &mut helper), []);
    manager.handle_update(end_of_rib(X, 2, V4));
    assert_eq!(eors(&mut manager, &mut helper), [V4]);

    // Done is final: a later flap of `X` holds nothing back.
    down(&mut manager, X, 2);
    down(&mut manager, HELPER, 1);
    let mut helper = up(&mut manager, HELPER, 2, helper_only());
    assert_eq!(eors(&mut manager, &mut helper), [V4]);
}

/// The return limit is not renewed by a flap: past it, a session that ends
/// before its End-of-RIB is no longer waited for, and the log names it.
#[tokio::test(start_paused = true)]
async fn source_that_flaps_after_the_limit_is_not_waited_for() {
    let captured = Arc::new(std::sync::Mutex::new(Vec::new()));
    for (elapsed, sent, named) in [
        (LIMIT, vec![V4], vec![X.to_string()]),
        (LIMIT.checked_sub(MS).unwrap(), vec![], vec![]),
    ] {
        let mut manager = planned(vec![source(X, &[V4])]);
        let mut helper = up(&mut manager, HELPER, 1, helper_only());
        let _x = up(&mut manager, X, 1, open(&[V4]));
        after(&mut manager, elapsed).await;
        assert_eq!(eors(&mut manager, &mut helper), []);
        captured.lock().unwrap().clear();
        let capture = CaptureSubscriber {
            level: tracing::Level::WARN,
            events: Arc::clone(&captured),
        }
        .scoped();
        down(&mut manager, X, 1);
        drop(capture);
        let events = captured.lock().unwrap();
        let message = "planned restart: End-of-RIB no longer waits for these Graceful Restart neighbors; when End-of-RIB reaches a helper, it removes the routes it still holds stale from before the restart";
        let logged: Vec<_> = events
            .iter()
            .filter(|event| event.0.get("message").is_some_and(|m| m == message))
            .collect();
        if named.is_empty() {
            assert!(logged.is_empty(), "{events:?}");
        } else {
            assert_eq!(logged.len(), 1, "{events:?}");
            assert_eq!(logged[0].0["neighbors"], named.join(","));
            assert_eq!(logged[0].0["count"], named.len().to_string());
            assert!(logged[0].1.contains("count"));
        }
        assert_eq!(eors(&mut manager, &mut helper), sent);
    }
}

/// Only negotiation, not the peer's list of retained families, tells us
/// which tables a helper will send.
#[tokio::test(start_paused = true)]
async fn startup_waits_for_negotiated_tables_not_peer_restart_families() {
    let both = open(&[V4, V6]);
    let without = |gr| Open { gr, ..both.clone() };
    let restarting = Open {
        restarting: true,
        ..both.clone()
    };
    for (case, answer, released) in [
        ("no capability", without(None), vec![V4, V6]),
        ("IPv4 not negotiated", open(&[V6]), vec![V4]),
        ("IPv4 absent from GR", without(Some(vec![V6])), vec![]),
        ("helper only", without(Some(vec![])), vec![]),
        ("Restart State", restarting, vec![V4, V6]),
        ("both families", both.clone(), vec![]),
    ] {
        let mut manager = planned(vec![source(X, &[V4, V6])]);
        let mut helper = up(&mut manager, HELPER, 1, both.clone());
        assert_eq!(eors(&mut manager, &mut helper), [], "{case}");
        let _x = up(&mut manager, X, 1, answer);
        for family in [V4, V6] {
            let waits = !released.contains(&family);
            assert_eq!(
                manager.selection_deferred(family),
                waits,
                "{case} {family:?}"
            );
            assert_eq!(
                manager.eor_sources_awaited(Some(family)),
                waits,
                "{case} {family:?}"
            );
        }
        let sent = eors(&mut manager, &mut helper);
        assert_eq!(sent.len(), released.len(), "{case}");
        assert!(
            released.iter().all(|family| sent.contains(family)),
            "{case}"
        );
        for family in [V4, V6] {
            if !released.contains(&family) {
                manager.handle_update(end_of_rib(X, 1, family));
                drain_unicast_release(&mut manager);
                assert_eq!(eors(&mut manager, &mut helper), [family], "{case}");
            }
        }
    }
}

/// The missing local next hop stops export to X, not import from X.
#[tokio::test(start_paused = true)]
async fn withheld_family_waits_for_the_current_helper_only_session() {
    let captured = Arc::new(std::sync::Mutex::new(Vec::new()));
    let capture = CaptureSubscriber {
        level: tracing::Level::INFO,
        events: Arc::clone(&captured),
    }
    .scoped();
    tracing::callsite::rebuild_interest_cache();
    let mut manager = planned(vec![source(X, &[V6])]);
    drop(capture);
    {
        let events = captured.lock().unwrap();
        let message = "planned restart: End-of-RIB toward Graceful Restart helpers waits for the configured Graceful Restart neighbors to return";
        let logged: Vec<_> = events
            .iter()
            .filter(|event| event.0.get("message").is_some_and(|m| m == message))
            .collect();
        assert_eq!(logged.len(), 1, "{events:?}");
        assert_eq!(
            logged[0].0["return_limit_secs"],
            LIMIT.as_secs().to_string()
        );
        assert!(logged[0].1.contains("return_limit_secs"));
    }
    let mut helper = up(&mut manager, HELPER, 1, open(&[V6]));
    manager.handle_update(RibUpdate::SetPeerWithheldFamilies {
        peer: X,
        session_id: 2,
        families: vec![(V6, crate::update::ExactExportErrorCode::MissingIpv6NextHop)],
    });
    let _x = up(&mut manager, X, 2, helper_only());
    manager.handle_update(end_of_rib(X, 1, V6));
    manager.handle_update(end_of_rib(X, 2, V4));
    assert!(manager.selection_deferred(V6));
    assert!(manager.eor_sources_awaited(Some(V6)));
    assert_eq!(eors(&mut manager, &mut helper), []);
    manager.handle_update(end_of_rib(X, 2, V6));
    drain_unicast_release(&mut manager);
    assert_eq!(eors(&mut manager, &mut helper), [V6]);
}

/// A helper-only source can still be sending its initial routes. Its first
/// announcement must not win selection and trigger an incomplete dump.
#[tokio::test(start_paused = true)]
async fn helper_only_table_is_selected_before_our_marker_not_before_its_own() {
    let mut manager = planned(vec![source(X, &[V4])]);
    let mut helper = up(&mut manager, HELPER, 1, helper_only());
    let _x = up(&mut manager, X, 1, helper_only());
    let mut table = Table::stale(&[7, 8]);
    feed(&mut manager, X, 1, &[7], &[]);
    tick(&mut manager);
    assert!(manager.loc_rib.get(&prefix(7)).is_none());
    assert_eq!(table.read(&mut helper, &[7, 8]), 0);
    feed(&mut manager, X, 1, &[8], &[]);
    manager.handle_update(end_of_rib(X, 1, V4));
    drain_unicast_release(&mut manager);
    tick(&mut manager);
    assert_eq!(table.read(&mut helper, &[7, 8]), 1);
    assert_eq!(
        table.0,
        BTreeMap::from([(prefix(7), false), (prefix(8), false)])
    );
}

/// Deleted while away or back: a deleted neighbor resends nothing.
#[tokio::test(start_paused = true)]
async fn deleted_source_is_not_waited_for() {
    for back in [false, true] {
        let mut manager = planned(vec![source(X, &[V4])]);
        let mut helper = up(&mut manager, HELPER, 1, helper_only());
        let _x = back.then(|| up(&mut manager, X, 1, open(&[V4])));
        assert_eq!(eors(&mut manager, &mut helper), []);
        delete(&mut manager, X, false);
        assert_eq!(eors(&mut manager, &mut helper), [V4], "back {back}");
        assert!(manager.next_eor_hold_deadline().is_none());
    }
}

/// A neighbor deleted and added again gets a new handle, which no planned
/// restart covers.
#[tokio::test(start_paused = true)]
async fn source_deleted_and_added_again_is_not_waited_for() {
    let endpoint = || crate::PeerEndpoint::new("10.0.0.9".parse().unwrap(), None, None);
    let old = PeerId::allocate(endpoint());
    let mut manager = planned(vec![source(old, &[V4])]);
    let mut helper = up(&mut manager, HELPER, 1, helper_only());
    assert_eq!(eors(&mut manager, &mut helper), []);
    delete(&mut manager, old, false);
    manager.handle_update(RibUpdate::ReleasePeer { peer: old });
    let new = PeerId::allocate(endpoint());
    assert_eq!(eors(&mut manager, &mut helper), [V4]);
    let _x = up(&mut manager, new, 1, open(&[V6]));
    let mut later = up(&mut manager, OTHER, 1, helper_only());
    assert_eq!(eors(&mut manager, &mut later), [V4]);
    assert!(new.release());
}

/// Disabling a neighbor that has not returned tells the RIB nothing, so it
/// counts as missing. Disabling one that is back ends its session: missing
/// again, still only until the limit.
#[tokio::test(start_paused = true)]
async fn disabled_source_is_waited_for_until_the_limit() {
    for back in [false, true] {
        let mut manager = planned(vec![source(X, &[V4])]);
        let mut helper = up(&mut manager, HELPER, 1, helper_only());
        if back {
            let _x = up(&mut manager, X, 1, open(&[V4]));
            down(&mut manager, X, 1);
        }
        after(&mut manager, LIMIT.checked_sub(MS).unwrap()).await;
        assert_eq!(eors(&mut manager, &mut helper), [], "back {back}");
        after(&mut manager, MS).await;
        assert_eq!(eors(&mut manager, &mut helper), [V4], "back {back}");
    }
}

/// The limit counts from daemon start whoever connects when, ends the wait
/// for missing neighbors only, and never outlives the restart marker.
#[tokio::test(start_paused = true)]
async fn missing_source_is_waited_for_until_the_limit() {
    let mut manager = planned(vec![source(X, &[V4]), source(OTHER, &[V4])]);
    let start = Instant::now();
    assert_eq!(
        manager.next_eor_hold_deadline(),
        Some(start + Duration::from_secs(30)),
        "the contract bound is 30 seconds, not whatever the constant says"
    );
    after(&mut manager, Duration::from_secs(20)).await;
    let mut helper = up(&mut manager, HELPER, 1, helper_only());
    assert_eq!(
        manager.next_eor_hold_deadline(),
        Some(start + Duration::from_secs(30))
    );
    let _other = up(&mut manager, OTHER, 1, open(&[V4]));
    after(&mut manager, Duration::from_secs(10)).await;
    assert_eq!(eors(&mut manager, &mut helper), [], "`OTHER` is back");
    assert_eq!(manager.next_eor_hold_deadline(), Some(start + MARKER));
    manager.handle_update(end_of_rib(OTHER, 1, V4));
    assert_eq!(eors(&mut manager, &mut helper), [V4]);
    assert!(manager.next_eor_hold_deadline().is_none());

    let start = Instant::now();
    let marker = start + LIMIT / 3;
    let short = cold().with_eor_source_wait([source(X, &[V4])], start, marker);
    assert_eq!(short.next_eor_source_deadline(), Some(marker));
}

/// A neighbor that is back but still sending is not cut off at the return
/// limit, only at the restart-marker deadline.
#[tokio::test(start_paused = true)]
async fn slow_table_is_waited_for_until_the_marker_deadline() {
    let mut manager = planned(vec![source(X, &[V4])]);
    let mut helper = up(&mut manager, HELPER, 1, helper_only());
    after(&mut manager, LIMIT.checked_sub(MS).unwrap()).await;
    let _x = up(&mut manager, X, 1, open(&[V4]));
    after(&mut manager, MS).await;
    after(&mut manager, MARKER.checked_sub(LIMIT + MS).unwrap()).await;
    assert_eq!(eors(&mut manager, &mut helper), []);
    after(&mut manager, MS).await;
    assert!(!manager.eor_sources_awaited(None));
    manager.expire_selection_deferral();
    assert_eq!(eors(&mut manager, &mut helper), [V4]);
}

/// Exercise the running actor's timers: a helper that connects just before
/// the return limit gets only the remainder of the original marker window.
#[tokio::test(start_paused = true)]
async fn silent_helper_only_source_cannot_extend_the_marker_deadline() {
    let (tx, rx) = mpsc::channel(32);
    let start = Instant::now();
    let mut manager = install(
        RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new()),
        vec![source(X, &[V4])],
    );
    let mut helper = up(&mut manager, HELPER, 1, helper_only());
    after(&mut manager, LIMIT.checked_sub(MS).unwrap()).await;
    let _x = up(&mut manager, X, 1, helper_only());
    after(&mut manager, MARKER.checked_sub(LIMIT).unwrap()).await;
    assert!(manager.selection_deferred(V4));
    assert_eq!(manager.next_eor_source_deadline(), Some(start + MARKER));
    assert_eq!(
        manager.next_selection_deferral_deadline(),
        Some(start + MARKER)
    );
    assert_eq!(eors(&mut manager, &mut helper), []);

    let actor = tokio::spawn(manager.run());
    sync(&tx).await;
    tokio::time::advance(MS).await;
    sync(&tx).await;
    let (reply, state) = oneshot::channel();
    tx.send(RibUpdate::QueryPeerOutboundState { peer: X, reply })
        .await
        .unwrap();
    let state = state.await.unwrap();
    assert_eq!(state.selection_deferral[0].release_reason, "timer");
    assert_eq!(start.elapsed(), MARKER);
    // The hold is over; the actor services released markers in pages.
    tokio::time::advance(crate::manager::DIRTY_RESYNC_BACKLOG_INTERVAL).await;
    sync(&tx).await;
    sync(&tx).await;
    assert_eq!(queued_eors(&mut helper), [V4]);
    drop(tx);
    actor.await.unwrap();
}

/// Shutting down inside the wait must not send the End-of-RIB it holds: the
/// helper would drop what `X` has not resent.
#[tokio::test(start_paused = true)]
async fn second_planned_restart_inside_the_wait_sends_no_end_of_rib() {
    let mut manager = planned(vec![source(X, &[V4])]);
    let mut helper = up(&mut manager, HELPER, 1, helper_only());
    let mut table = Table::stale(&[7]);
    run_shutdown(manager, super::ShutdownSignal::BeginClose, vec![]);
    assert_eq!(table.read(&mut helper, &[7]), 0);

    // The next process waits again, from its own start.
    manager = planned(vec![source(X, &[V4])]);
    let mut helper = up(&mut manager, HELPER, 1, helper_only());
    assert_eq!(table.read(&mut helper, &[7]), 0);
    let _x = up(&mut manager, X, 1, open(&[V4]));
    feed(&mut manager, X, 1, &[7], &[]);
    manager.handle_update(end_of_rib(X, 1, V4));
    tick(&mut manager);
    assert_eq!(table.read(&mut helper, &[7]), 1);
    assert_eq!(table.0, BTreeMap::from([(prefix(7), false)]));
}

/// An interface-only neighbor is waited for by its interface: across an
/// endpoint change, until its End-of-RIB or its removal.
#[tokio::test(start_paused = true)]
async fn interface_only_source_is_waited_for_by_its_interface() {
    let roster = || vec![source(EorGraceTarget::Interface("swp1".into()), &[V4])];
    let endpoint =
        |address: &str| crate::PeerEndpoint::new(address.parse().unwrap(), Some("swp1"), None);
    for removed in [false, true] {
        let mut manager = planned(roster());
        let mut helper = up(&mut manager, HELPER, 1, helper_only());
        let bound = PeerId::allocate_interface_only(endpoint("fe80::1"));
        let _x = up(&mut manager, bound, 1, open(&[V4]));
        down(&mut manager, bound, 1);
        // The neighbor came back with another address.
        delete(&mut manager, bound, true);
        manager.handle_update(RibUpdate::RebindPeer {
            peer: bound,
            endpoint: endpoint("fe80::2"),
        });
        assert_eq!(eors(&mut manager, &mut helper), []);
        if removed {
            delete(&mut manager, bound, false);
        } else {
            let _x = up(&mut manager, bound, 2, open(&[V4]));
            assert_eq!(eors(&mut manager, &mut helper), []);
            manager.handle_update(end_of_rib(bound, 2, V4));
        }
        assert_eq!(eors(&mut manager, &mut helper), [V4], "removed {removed}");
        assert!(bound.release());
    }

    // Removed before it was ever bound.
    let mut manager = planned(roster());
    let mut helper = up(&mut manager, HELPER, 1, helper_only());
    assert_eq!(eors(&mut manager, &mut helper), []);
    manager.handle_update(RibUpdate::RetireEorGraceInterface {
        interface: "swp1".into(),
    });
    assert_eq!(eors(&mut manager, &mut helper), [V4]);
}

/// Only End-of-RIB waits: routes and withdrawals of the other neighbors, and
/// what `X` has sent so far, leave as they arrive.
#[tokio::test(start_paused = true)]
async fn routes_and_withdrawals_do_not_wait() {
    let mut manager = planned(vec![source(X, &[V4])]);
    let _other = up(&mut manager, OTHER, 1, helper_only());
    feed(&mut manager, OTHER, 1, &[1, 2], &[]);
    let mut helper = up(&mut manager, HELPER, 1, helper_only());
    let mut table = Table::stale(&[1, 7]);
    assert_eq!(table.read(&mut helper, &[1, 7]), 0);
    assert!(!table.0[&prefix(1)], "the initial table is sent");
    feed(&mut manager, OTHER, 1, &[3], &[2]);
    assert_eq!(table.read(&mut helper, &[1, 3, 7]), 0);
    assert!(!table.0.contains_key(&prefix(2)));
    assert!(
        manager
            .eor_holds(HELPER, V4)
            .contains(EorHold::RouteSources)
    );
}

/// A receiver with Restart State waits for our End-of-RIB (RFC 4724 §4.1);
/// one without Graceful Restart keeps nothing stale.
#[tokio::test(start_paused = true)]
async fn receivers_that_are_not_helpers_get_end_of_rib_at_once() {
    let mut manager = planned(vec![source(X, &[V4])]);
    let restarting = Open {
        restarting: true,
        ..open(&[V4])
    };
    let no_restart = Open {
        gr: None,
        ..open(&[V4])
    };
    for (peer, answer) in [(HELPER, restarting), (OTHER, no_restart)] {
        let mut output = up(&mut manager, peer, 1, answer);
        assert_eq!(queued_eors(&mut output), [V4]);
    }
    // The same peer as a helper is held.
    down(&mut manager, HELPER, 1);
    let mut output = up(&mut manager, HELPER, 2, helper_only());
    assert_eq!(eors(&mut manager, &mut output), []);
}

/// A peer may hold its VPN routes back until our RT-Constrain End-of-RIB.
#[tokio::test(start_paused = true)]
async fn rt_constrain_end_of_rib_does_not_wait() {
    let mut manager = planned(vec![source(X, &[V4, RTC])]);
    let mut helper = up(&mut manager, HELPER, 1, open(&[V4, RTC]));
    assert_eq!(eors(&mut manager, &mut helper), [RTC]);
}

/// A cold start installs no wait, and an empty roster is none either.
#[tokio::test(start_paused = true)]
async fn cold_start_sends_end_of_rib_at_once() {
    for build in [cold, || planned(vec![])] {
        let mut manager = build();
        let mut helper = up(&mut manager, HELPER, 1, helper_only());
        assert_eq!(queued_eors(&mut helper), [V4]);
        assert!(manager.next_eor_hold_deadline().is_none());
    }
}

/// A second restart before the first is finished loses routes: the helper
/// still holds stale ones, and what a source has not sent yet is missing.
#[tokio::test(start_paused = true)]
async fn an_unfinished_restart_is_reported_until_the_helpers_have_every_route() {
    assert_eq!(cold().restart_recovery(), None);
    let mut manager = planned(vec![source(X, &[V4])]);
    assert!(manager.restart_recovery().is_some(), "nobody is back");
    let mut helper = up(&mut manager, HELPER, 1, helper_only());
    let _x = up(&mut manager, X, 1, open(&[V4]));
    feed(&mut manager, X, 1, &[7], &[]);
    assert!(manager.restart_recovery().is_some(), "X has not finished");
    manager.handle_update(end_of_rib(X, 1, V4));
    assert_eq!(eors(&mut manager, &mut helper), [V4]);
    assert_eq!(manager.restart_recovery(), None);
}

/// `/readyz` asks the RIB for this count and needs only an answer.
#[tokio::test(start_paused = true)]
async fn readiness_is_answered_during_the_wait() {
    let (tx, rx) = mpsc::channel(8);
    let (readiness, readiness_rx) = mpsc::channel(2);
    let manager = install(
        RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new()),
        vec![source(X, &[V4])],
    )
    .with_readiness_queries(readiness_rx);
    let actor = tokio::spawn(manager.run());
    let (messages, mut helper) = session(HELPER, 1, helper_only());
    for message in messages {
        tx.send(message).await.unwrap();
    }
    sync(&tx).await;
    let (reply, answer) = oneshot::channel();
    readiness
        .send(crate::RibReadinessQuery::LocRibCount {
            reply,
            enqueued: std::time::Instant::now(),
        })
        .await
        .unwrap();
    assert_eq!(answer.await.unwrap().unwrap(), 0);
    assert_eq!(queued_eors(&mut helper), [], "still waiting");
    drop((tx, readiness));
    actor.await.unwrap();
}

/// A refresh inside the wait follows the rule of every held End-of-RIB: no
/// `BoRR` may precede the initial End-of-RIB (RFC 7313 §4), so the request is
/// kept and answered right behind it. Changed routes still flow meanwhile.
#[tokio::test(start_paused = true)]
async fn route_refresh_during_the_wait_is_answered_behind_end_of_rib() {
    let mut manager = planned(vec![source(X, &[V4])]);
    let _other = up(&mut manager, OTHER, 1, helper_only());
    feed(&mut manager, OTHER, 1, &[1], &[]);
    let mut helper = up(&mut manager, HELPER, 1, helper_only());
    // Each update's route count, End-of-RIB count and refresh markers.
    let read = |manager: &mut RibManager, output: &mut Output| {
        tick(manager);
        manager.resync_dirty_peers_bounded();
        std::iter::from_fn(|| output.try_recv().ok().map(delivered))
            .map(|update| {
                let markers = update.refresh_markers.iter().map(|marker| marker.2);
                (
                    update.announce.len(),
                    update.end_of_rib.len(),
                    markers.collect(),
                )
            })
            .collect::<Vec<(usize, usize, Vec<_>)>>()
    };
    assert_eq!(read(&mut manager, &mut helper), [(1, 0, vec![])]);
    manager.handle_update(RibUpdate::RouteRefreshRequest {
        peer: HELPER,
        session_id: 1,
        afi: V4.0,
        safi: V4.1,
        queued: Arc::default(),
    });
    assert_eq!(read(&mut manager, &mut helper), []);
    feed(&mut manager, OTHER, 1, &[2], &[]);
    assert_eq!(read(&mut manager, &mut helper), [(1, 0, vec![])]);
    after(&mut manager, LIMIT).await;
    let mut wire = read(&mut manager, &mut helper);
    wire.extend(read(&mut manager, &mut helper));
    let refreshed = vec![RouteRefreshSubtype::BoRR, RouteRefreshSubtype::EoRR];
    // The session sends the answer's own End-of-RIB only to a peer without
    // enhanced refresh.
    assert_eq!(wire, [(0, 1, vec![]), (2, 1, refreshed)]);
}

/// A collision survivor may have sent its End-of-RIB before it lost its
/// place. One that can refresh is waited for until its refresh ends; one
/// that cannot is not waited for.
#[tokio::test(start_paused = true)]
async fn collision_survivor_is_waited_for_until_its_refresh_ends() {
    for enhanced_refresh in [true, false] {
        let mut manager = planned(vec![source(X, &[V4])]);
        let answer = Open {
            enhanced_refresh,
            ..helper_only()
        };
        let _first = up(&mut manager, X, 1, answer);
        let _second = up(&mut manager, X, 2, open(&[V4]));
        down(&mut manager, X, 2);
        assert_eq!(manager.selection_convergence_held(V4), enhanced_refresh);
        assert_eq!(
            manager.eor_sources_awaited(Some(V4)),
            enhanced_refresh,
            "enhanced refresh {enhanced_refresh}"
        );
        let end = || RibUpdate::EndRouteRefresh {
            peer: X,
            session_id: 1,
            afi: V4.0,
            safi: V4.1,
        };
        manager.handle_update(end());
        assert_eq!(
            manager.eor_sources_awaited(Some(V4)),
            enhanced_refresh,
            "an end without a begin proves nothing"
        );
        manager.handle_update(RibUpdate::BeginRouteRefresh {
            peer: X,
            session_id: 1,
            afi: V4.0,
            safi: V4.1,
        });
        manager.handle_update(end());
        assert!(!manager.eor_sources_awaited(None));
        assert!(!manager.selection_convergence_held(V4));
    }
}

/// A whole enhanced refresh that adds nothing.
fn refresh(manager: &mut RibManager, peer: PeerId, session_id: u64, family: (Afi, Safi)) {
    let (afi, safi) = family;
    manager.handle_update(RibUpdate::BeginRouteRefresh {
        peer,
        session_id,
        afi,
        safi,
    });
    manager.handle_update(RibUpdate::EndRouteRefresh {
        peer,
        session_id,
        afi,
        safi,
    });
}

/// The End-of-RIB a survivor still owed when it took over ends a table whose
/// first part we dropped with the session that replaced it. RFC 7313 has the
/// peer send it ahead of the refresh, so only the refresh brings the rest.
#[tokio::test(start_paused = true)]
async fn collision_survivors_own_end_of_rib_does_not_replace_its_refresh() {
    for answer in [open(&[V4]), helper_only()] {
        let (mut manager, mut helper, _first) = survivor(&answer, false);
        let mut table = Table::stale(&[7, 8]);
        tick(&mut manager);
        assert_eq!(table.read(&mut helper, &[8]), 0);
        feed(&mut manager, X, 1, &[8], &[]);
        manager.handle_update(end_of_rib(X, 1, V4));
        tick(&mut manager);
        assert_eq!(table.read(&mut helper, &[8]), 0, "route 7 is not back");
        let (peer, session_id, (afi, safi)) = (X, 1, V4);
        manager.handle_update(RibUpdate::BeginRouteRefresh {
            peer,
            session_id,
            afi,
            safi,
        });
        feed(&mut manager, X, 1, &[7, 8], &[]);
        manager.handle_update(RibUpdate::EndRouteRefresh {
            peer,
            session_id,
            afi,
            safi,
        });
        tick(&mut manager);
        assert_eq!(table.read(&mut helper, &[7, 8]), 1);
    }
}

/// A wait whose selection hold is over, and X back on its first session after
/// a second one replaced it: we dropped the route 7 it had sent.
fn survivor(answer: &Open, refuse: bool) -> (RibManager, Output, Output) {
    let mut manager = planned(vec![source(X, &[V4]), source(OTHER, &[V4])]);
    let helper = up(&mut manager, HELPER, 1, helper_only());
    let _other = up(&mut manager, OTHER, 1, open(&[V4]));
    manager.handle_update(end_of_rib(OTHER, 1, V4));
    drain_unicast_release(&mut manager);
    let first = up(&mut manager, X, 1, answer.clone());
    feed(&mut manager, X, 1, &[7], &[]);
    if refuse {
        let writer = manager.outbound_peers[&X].clone();
        while writer.try_send(OutboundRouteUpdate::default()).is_ok() {}
    }
    let _second = up(&mut manager, X, 2, answer.clone());
    down(&mut manager, X, 2);
    assert_eq!(manager.pending_inbound_refresh.contains_key(&X), refuse);
    (manager, helper, first)
}

/// A refresh that cannot be asked for or is never answered holds our
/// End-of-RIB until the marker deadline, past the return limit. Without
/// enhanced refresh the survivor is not waited for at all.
#[tokio::test(start_paused = true)]
async fn unanswered_survivor_refresh_ends_at_the_deadline() {
    for refuse in [false, true] {
        let (mut manager, mut helper, _first) = survivor(&helper_only(), refuse);
        manager.handle_update(end_of_rib(X, 1, V4));
        assert_eq!(eors(&mut manager, &mut helper), [], "refused {refuse}");
        after(&mut manager, LIMIT).await;
        assert_eq!(eors(&mut manager, &mut helper), [], "refused {refuse}");
        after(&mut manager, MARKER).await;
        assert_eq!(eors(&mut manager, &mut helper), [V4], "refused {refuse}");
    }
    let answer = Open {
        enhanced_refresh: false,
        ..helper_only()
    };
    let (mut manager, mut helper, _first) = survivor(&answer, false);
    assert_eq!(eors(&mut manager, &mut helper), [V4]);
}

/// A survivor that drops during its refresh is missing again: until the
/// return limit, or until the End-of-RIB of its next session.
#[tokio::test(start_paused = true)]
async fn survivor_that_drops_during_its_refresh_is_missing_again() {
    for returns in [true, false] {
        let (mut manager, mut helper, _first) = survivor(&helper_only(), false);
        let mut table = Table::stale(&[7, 8]);
        let (peer, session_id, (afi, safi)) = (X, 1, V4);
        manager.handle_update(RibUpdate::BeginRouteRefresh {
            peer,
            session_id,
            afi,
            safi,
        });
        feed(&mut manager, X, 1, &[7], &[]);
        down(&mut manager, X, 1);
        tick(&mut manager);
        assert_eq!(table.read(&mut helper, &[8]), 0);
        if returns {
            let _next = up(&mut manager, X, 3, helper_only());
            feed(&mut manager, X, 3, &[7, 8], &[]);
            tick(&mut manager);
            assert_eq!(table.read(&mut helper, &[7, 8]), 0);
            manager.handle_update(end_of_rib(X, 3, V4));
            tick(&mut manager);
            assert_eq!(table.read(&mut helper, &[7, 8]), 1);
        } else {
            after(&mut manager, LIMIT).await;
            assert_eq!(eors(&mut manager, &mut helper), [V4]);
        }
    }
}

/// A second collision drops what the refresh had restored, so its end no
/// longer counts. The survivor owes another refresh.
#[tokio::test(start_paused = true)]
async fn second_collision_starts_the_survivors_refresh_over() {
    let (mut manager, mut helper, _first) = survivor(&helper_only(), false);
    let mut table = Table::stale(&[7, 8]);
    let (peer, session_id, (afi, safi)) = (X, 1, V4);
    manager.handle_update(RibUpdate::BeginRouteRefresh {
        peer,
        session_id,
        afi,
        safi,
    });
    feed(&mut manager, X, 1, &[7], &[]);
    let _third = up(&mut manager, X, 3, helper_only());
    down(&mut manager, X, 3);
    feed(&mut manager, X, 1, &[8], &[]);
    manager.handle_update(RibUpdate::EndRouteRefresh {
        peer,
        session_id,
        afi,
        safi,
    });
    manager.handle_update(end_of_rib(X, 1, V4));
    tick(&mut manager);
    assert_eq!(table.read(&mut helper, &[8]), 0, "route 7 is not back");
    feed(&mut manager, X, 1, &[7], &[]);
    refresh(&mut manager, X, 1, V4);
    tick(&mut manager);
    assert_eq!(table.read(&mut helper, &[]), 1);
}

/// The first neighbor to return ends the selection hold if it owes no
/// End-of-RIB, and the table of one that returns later is selected as it
/// arrives. Our End-of-RIB still waits for that table.
#[tokio::test(start_paused = true)]
async fn an_excluded_first_neighbor_ends_the_selection_hold_not_the_wait() {
    let absent = Open {
        gr: None,
        ..open(&[V4])
    };
    let restarting = Open {
        restarting: true,
        ..open(&[V4])
    };
    for (first, answer) in [
        (absent.clone(), open(&[V4])),
        (restarting.clone(), open(&[V4])),
        (absent, helper_only()),
        (restarting, helper_only()),
    ] {
        let mut manager = planned(vec![source(X, &[V4]), source(OTHER, &[V4])]);
        let mut helper = up(&mut manager, HELPER, 1, helper_only());
        let mut table = Table::stale(&[7, 8]);
        let _other = up(&mut manager, OTHER, 1, first);
        drain_unicast_release(&mut manager);
        let _x = up(&mut manager, X, 1, answer);
        assert!(!manager.selection_deferred(V4));
        feed(&mut manager, X, 1, &[7], &[]);
        tick(&mut manager);
        assert_eq!(table.read(&mut helper, &[7, 8]), 0);
        assert!(!table.0[&prefix(7)], "selected ahead of X's End-of-RIB");
        feed(&mut manager, X, 1, &[8], &[]);
        manager.handle_update(end_of_rib(X, 1, V4));
        tick(&mut manager);
        assert_eq!(table.read(&mut helper, &[7, 8]), 1);
    }
}

/// We never ask for a refresh of VPN `FlowSpec`, so no refresh end can come.
#[tokio::test(start_paused = true)]
async fn collision_survivor_is_not_waited_for_in_a_family_we_never_refresh() {
    const VPN_FLOWSPEC: (Afi, Safi) = (Afi::Ipv4, Safi::FlowSpecVpn);
    let mut manager = planned(vec![source(X, &[V4, VPN_FLOWSPEC])]);
    let _first = up(&mut manager, X, 1, open(&[V4, VPN_FLOWSPEC]));
    let _second = up(&mut manager, X, 2, open(&[V4, VPN_FLOWSPEC]));
    assert!(manager.eor_sources_awaited(Some(VPN_FLOWSPEC)));
    down(&mut manager, X, 2);
    assert!(manager.eor_sources_awaited(Some(V4)));
    assert!(!manager.eor_sources_awaited(Some(VPN_FLOWSPEC)));
}

/// The end of the wait queues every held marker and sends none itself; each
/// timer turn then sends at most one page, whatever the receiver count.
#[tokio::test(start_paused = true)]
async fn released_markers_leave_in_bounded_pages() {
    for (receivers, expired) in [(8_u8, false), (8, true), (32, false), (32, true)] {
        let mut manager = planned(vec![source(X, &[V4])]);
        let mut outputs: Vec<_> = (0..receivers)
            .map(|index| {
                let peer = peer_v4(Ipv4Addr::new(10, 1, 0, index));
                up(&mut manager, peer, 1, helper_only())
            })
            .collect();
        let mut sent = || -> usize {
            outputs
                .iter_mut()
                .map(|output| queued_eors(output).len())
                .sum()
        };
        if expired {
            after(&mut manager, LIMIT).await;
        } else {
            delete(&mut manager, X, false);
        }
        assert_eq!(sent(), 0);
        let (mut total, mut turns) = (0, 0);
        while manager.marker_release_pending() {
            manager.service_marker_release_backlog(PAGE);
            let page = sent();
            assert!((1..=PAGE).contains(&page), "{page} markers in one turn");
            total += page;
            turns += 1;
        }
        assert_eq!(total, usize::from(receivers));
        assert!(turns <= usize::from(receivers).div_ceil(PAGE / 2));
    }
}

/// The end of the wait walks the owed markers once and frees at most one page
/// of the deleted routes kept for the helpers; later turns free the rest.
#[tokio::test(start_paused = true)]
async fn the_end_of_the_wait_frees_kept_routes_in_bounded_pages() {
    const ROWS: u32 = 1_500;
    let page = crate::outbound_credit::CHUNK_ROWS;
    let kept = |manager: &RibManager| -> usize {
        manager
            .hold_exempt_withdrawn
            .values()
            .map(std::collections::BTreeSet::len)
            .sum()
    };
    for receivers in [8_u8, 32] {
        // Selection was released before; only the wait holds End-of-RIB.
        let start = Instant::now();
        let sources = [source(X, &[V4]), source(OTHER, &[V6])];
        let mut manager = cold().with_eor_source_wait(sources, start, start + MARKER);
        let mut outputs = Vec::new();
        for index in 0..receivers {
            let peer = peer_v4(Ipv4Addr::new(10, 1, 0, index));
            let open = Open {
                families: vec![V4, V6],
                ..helper_only()
            };
            outputs.push(up(&mut manager, peer, 1, open));
            manager.record_hold_exempt_withdrawn(
                peer,
                (0..ROWS).map(|index| {
                    let host = Ipv4Prefix::new(Ipv4Addr::from(0x0a02_0000 + index), 32);
                    (Prefix::V4(host), 0)
                }),
                "helper_stale_exempt",
            );
        }
        drain_unicast_release(&mut manager);
        let receivers = usize::from(receivers);
        let all = receivers * usize::try_from(ROWS).unwrap();

        // IPv4 ends first: each helper still owes IPv6, so nothing is freed.
        let work = super::work_scaling::checkpoints_in(|| delete(&mut manager, X, false));
        assert_eq!(work.get("released_marker_queue"), Some(&(2 * receivers)));
        while manager.marker_release_pending() {
            manager.service_marker_release_backlog(PAGE);
        }
        drain_unicast_release(&mut manager);
        assert_eq!(kept(&manager), all);

        // IPv6 ends the wait.
        let work = super::work_scaling::checkpoints_in(|| delete(&mut manager, OTHER, false));
        assert_eq!(work.get("released_marker_queue"), Some(&receivers));
        let mut left = kept(&manager);
        assert!(all - left <= page, "{} freed by the release", all - left);
        while manager.unicast_release_runnable() {
            manager.advance_unicast_release();
            let now = kept(&manager);
            assert!(left - now <= page, "{} freed in one turn", left - now);
            left = now;
        }
        assert_eq!(left, 0);
    }
}

/// The limit passes while a departed neighbor's withdrawals are still being
/// sent: End-of-RIB follows them.
#[tokio::test(start_paused = true)]
async fn limit_inside_a_departure_keeps_end_of_rib_behind_its_withdrawals() {
    let mut manager = planned(vec![source(X, &[V4])]);
    manager.outbound_row_credit_override = None;
    super::distribution_window::untimed_window(&mut manager);
    let _other = up(&mut manager, OTHER, 1, helper_only());
    let octets: Vec<u8> = (0..=255).collect();
    feed(&mut manager, OTHER, 1, &octets, &[]);
    let mut helper = up(&mut manager, HELPER, 1, helper_only());
    let mut table = Table::stale(&[]);
    table.read(&mut helper, &[]);
    assert_eq!(table.0.len(), octets.len());
    manager.handle_update(RibUpdate::PeerDown {
        peer: OTHER,
        session_id: 1,
    });
    assert!(manager.source_departure.is_some());
    after(&mut manager, LIMIT).await;
    manager.settle_eor_now(HELPER);
    assert_eq!(table.read(&mut helper, &[]), 0);
    drain_source_departure(&mut manager);
    tick(&mut manager);
    assert_eq!(table.read(&mut helper, &[]), 1);
    assert!(table.0.is_empty());
}

/// The awaited neighbor drops after the limit with a table that is turned
/// stale in pages: End-of-RIB follows the last page, and the routes kept for
/// the helper are freed in pages of their own.
#[tokio::test(start_paused = true)]
async fn source_lost_after_the_limit_ends_the_wait_behind_its_paged_restart() {
    const ROWS: u32 = 2_500;
    let page = crate::outbound_credit::CHUNK_ROWS;
    let start = Instant::now();
    let mut manager = cold().with_eor_source_wait([source(X, &[V4])], start, start + MARKER);
    manager.retention_page_rows = 16;
    let _x = up(&mut manager, X, 1, open(&[V4]));
    let octets: Vec<u8> = (0..=255).collect();
    feed(&mut manager, X, 1, &octets, &[]);
    let mut helper = up(&mut manager, HELPER, 1, helper_only());
    let mut table = Table::stale(&octets);
    assert_eq!(table.read(&mut helper, &octets), 0);
    let owner = HELPER;
    let host = |index| Ipv4Prefix::new(Ipv4Addr::from(0x0a02_0000 + index), 32);
    manager.record_hold_exempt_withdrawn(
        owner,
        (0..ROWS).map(|index| (Prefix::V4(host(index)), 0)),
        "helper_stale_exempt",
    );
    after(&mut manager, LIMIT).await;

    manager.handle_update(RibUpdate::PeerGracefulRestart {
        peer: X,
        session_id: 1,
        restart_time: 120,
        stale_routes_time: 360,
        peer_notification_gr: false,
        gr_families: vec![(V4.0, V4.1)],
        peer_llgr_capable: false,
        peer_llgr_families: vec![],
        llgr_stale_time: 0,
    });
    assert!(manager.paging_retention());
    assert!(!manager.eor_sources_awaited(None));
    while manager.source_departure.is_some() {
        manager.settle_eor_now(HELPER);
        assert_eq!(table.read(&mut helper, &octets), 0, "before its last page");
        manager.advance_source_departure();
    }
    tick(&mut manager);
    assert_eq!(table.read(&mut helper, &octets), 1);
    let kept = |manager: &RibManager| {
        let ledger = manager.hold_exempt_withdrawn.get(&owner);
        ledger.map_or(0, std::collections::BTreeSet::len)
    };
    let mut left = kept(&manager);
    assert!(usize::try_from(ROWS).unwrap() - left <= page);
    while manager.unicast_release_runnable() {
        manager.advance_unicast_release();
        assert!(left - kept(&manager) <= page);
        left = kept(&manager);
    }
    assert_eq!(left, 0);
}

/// A hold on IPv4 End-of-RIB ends while the helper is still dirty for IPv6
/// alone, whose selection gate is closed: its IPv4 table was sent, so the
/// marker leaves now and not with IPv6.
#[tokio::test(start_paused = true)]
async fn helper_dirty_for_a_gated_sibling_gets_its_marker_when_the_hold_ends() {
    for hold in [None, Some(EorHold::RouteSources), Some(EorHold::Grace)] {
        let start = Instant::now();
        let mut sources = vec![source(OTHER, &[V4, V6])];
        let mut manager = cold().with_selection_deferral(SelectionDeferralConfig {
            timeout: MARKER,
            waiters: sources.clone(),
        });
        if hold == Some(EorHold::RouteSources) {
            sources.push(source(X, &[V4]));
        }
        manager = manager.with_eor_source_wait(sources, start, start + MARKER);
        if hold == Some(EorHold::Grace) {
            manager = manager.with_eor_grace(crate::EorGraceConfig {
                peers: vec![crate::EorGracePeerConfig {
                    peer: HELPER.into(),
                    deadline: start + LIMIT,
                    families: vec![V4],
                }],
                replay_owners: vec![],
            });
        }
        let both = Open {
            families: vec![V4, V6],
            ..helper_only()
        };
        let mut helper = up(&mut manager, HELPER, 1, both);
        let _other = up(&mut manager, OTHER, 1, open(&[V4, V6]));
        feed(&mut manager, OTHER, 1, &[1], &[]);
        // A full writer refuses an injected blackhole and leaves it dirty.
        let writer = manager.outbound_peers[&HELPER].clone();
        while writer.try_send(OutboundRouteUpdate::default()).is_ok() {}
        super::gr_helper_stale_exempt::inject_rtbh(
            &mut manager,
            Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 2), 32),
        );
        assert_eq!(queued_eors(&mut helper), []);
        let resync = |manager: &mut RibManager, helper: &mut Output| {
            let mut sent = Vec::new();
            for _ in 0..5 {
                manager.resync_dirty_peers_bounded();
                sent.extend(eors(manager, helper));
            }
            sent
        };
        assert_eq!(resync(&mut manager, &mut helper), []);
        manager.handle_update(end_of_rib(OTHER, 1, V4));
        drain_unicast_release(&mut manager);
        let mut sent = resync(&mut manager, &mut helper);
        if hold.is_some() {
            assert_eq!(sent, [], "{hold:?}");
            assert!(manager.dirty_peers.contains(&HELPER), "{hold:?}");
            after(&mut manager, LIMIT).await;
            sent = eors(&mut manager, &mut helper);
        }
        assert_eq!(sent, [V4], "{hold:?}");
        manager.handle_update(end_of_rib(OTHER, 1, V6));
        drain_unicast_release(&mut manager);
        assert_eq!(resync(&mut manager, &mut helper), [V6], "{hold:?}");
    }
}

/// A helper dirty only for IPv6, whose selection gate is closed, asks for its
/// IPv4 table again. The answer follows the IPv4 End-of-RIB and not IPv6,
/// whether the wait for a neighbor or a full writer deferred it, and a
/// request for the held IPv6 neither travels with it nor keeps the timer busy.
#[tokio::test(start_paused = true)]
async fn refresh_of_a_released_family_does_not_wait_for_a_gated_sibling() {
    use rustbgpd_wire::RouteRefreshSubtype::{BoRR, EoRR};
    for awaited in [false, true] {
        let start = Instant::now();
        let mut sources = vec![source(OTHER, &[V4, V6])];
        let mut manager = cold().with_selection_deferral(SelectionDeferralConfig {
            timeout: MARKER,
            waiters: sources.clone(),
        });
        if awaited {
            sources.push(source(X, &[V4]));
        }
        manager = manager.with_eor_source_wait(sources, start, start + MARKER);
        let both = Open {
            families: vec![V4, V6],
            ..helper_only()
        };
        let mut helper = up(&mut manager, HELPER, 1, both);
        let _other = up(&mut manager, OTHER, 1, open(&[V4, V6]));
        feed(&mut manager, OTHER, 1, &[1], &[]);
        let writer = manager.outbound_peers[&HELPER].clone();
        while writer.try_send(OutboundRouteUpdate::default()).is_ok() {}
        super::gr_helper_stale_exempt::inject_rtbh(
            &mut manager,
            Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 2), 32),
        );
        // Everything sent, as (End-of-RIB families, refresh markers), without
        // the End-of-RIB an answer carries for peers that lack the markers.
        let mut run = |manager: &mut RibManager| {
            let (mut ends, mut markers) = (Vec::new(), Vec::new());
            for turn in 0..6 {
                while let Ok(update) = helper.try_recv() {
                    if update.refresh_markers.is_empty() {
                        ends.extend(update.end_of_rib);
                    }
                    markers.extend(update.refresh_markers);
                }
                tick(manager);
                assert!(
                    turn == 0 || !manager.resync_dirty_peers(true).backlog,
                    "spins"
                );
            }
            (ends, markers)
        };
        assert_eq!(run(&mut manager), (vec![], vec![]));
        manager.handle_update(end_of_rib(OTHER, 1, V4));
        drain_unicast_release(&mut manager);
        let ends = if awaited { vec![] } else { vec![V4] };
        assert_eq!(run(&mut manager), (ends, vec![]));
        assert!(manager.dirty_peers.contains(&HELPER));

        while !awaited && writer.try_send(OutboundRouteUpdate::default()).is_ok() {}
        for (afi, safi) in [V4, V6] {
            manager.handle_update(RibUpdate::RouteRefreshRequest {
                peer: HELPER,
                session_id: 1,
                queued: std::sync::Arc::default(),
                afi,
                safi,
            });
        }
        assert!(manager.resync_tick_pending(), "awaited {awaited}");
        let answer = |family: (Afi, Safi)| [BoRR, EoRR].map(|mark| (family.0, family.1, mark));
        if awaited {
            assert_eq!(run(&mut manager), (vec![], vec![]));
            after(&mut manager, LIMIT).await;
        }
        let ends = if awaited { vec![V4] } else { vec![] };
        assert_eq!(
            run(&mut manager),
            (ends, answer(V4).to_vec()),
            "awaited {awaited}"
        );
        assert!(manager.dirty_peers.contains(&HELPER));
        assert!(!manager.resync_tick_pending(), "awaited {awaited}");

        manager.handle_update(end_of_rib(OTHER, 1, V6));
        drain_unicast_release(&mut manager);
        assert_eq!(run(&mut manager), (vec![V6], answer(V6).to_vec()));
    }
}

/// A source that finished IPv4 still has a session: past the return limit it
/// is waited for in IPv6.
#[tokio::test(start_paused = true)]
async fn finished_family_leaves_its_sibling_waited_for() {
    // No selection gate, which would hold IPv6 as well.
    let start = Instant::now();
    let wait = [source(X, &[V4, V6])];
    let mut manager = cold().with_eor_source_wait(wait, start, start + MARKER);
    let both = Open {
        families: vec![V4, V6],
        ..helper_only()
    };
    let mut helper = up(&mut manager, HELPER, 1, both);
    let _x = up(&mut manager, X, 1, open(&[V4, V6]));
    manager.handle_update(end_of_rib(X, 1, V4));
    assert_eq!(eors(&mut manager, &mut helper), [V4]);
    after(&mut manager, LIMIT).await;
    assert_eq!(eors(&mut manager, &mut helper), [], "X still sends IPv6");
    manager.handle_update(end_of_rib(X, 1, V6));
    assert_eq!(eors(&mut manager, &mut helper), [V6]);
}

/// The table an ORF receiver unlocks during the wait is not held; one
/// End-of-RIB follows at the limit.
#[tokio::test(start_paused = true)]
async fn orf_table_does_not_wait() {
    use rustbgpd_wire::{AddressPrefixOrf, OrfAction, OrfMatch, WhenToRefresh};
    let mut manager = planned(vec![source(X, &[V4])]);
    let _other = up(&mut manager, OTHER, 1, helper_only());
    feed(&mut manager, OTHER, 1, &[1], &[]);
    manager.peer_may_hold_stale.insert(HELPER);
    let ([context, mut peer_up], mut helper) = session(HELPER, 1, helper_only());
    if let RibUpdate::PeerUp {
        negotiated_orf_recv,
        ..
    } = &mut peer_up
    {
        *negotiated_orf_recv = vec![V4];
    }
    manager.handle_update(context);
    manager.handle_update(peer_up);
    let mut table = Table::stale(&[1, 7]);
    assert_eq!(table.read(&mut helper, &[1, 7]), 0);
    let (reply, _response) = oneshot::channel();
    manager.handle_update(RibUpdate::PeerOrfUpdate {
        peer: HELPER,
        session_id: 1,
        afi: V4.0,
        safi: V4.1,
        when: WhenToRefresh::Immediate,
        groups: vec![vec![AddressPrefixOrf {
            action: OrfAction::Add,
            match_: OrfMatch::Permit,
            sequence: 1,
            min_len: 0,
            max_len: 32,
            prefix: Some(Prefix::V4(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0))),
        }]],
        reply,
    });
    for _ in 0..3 {
        manager.resync_dirty_peers_bounded();
    }
    assert_eq!(table.read(&mut helper, &[1, 7]), 0);
    assert!(!table.0[&prefix(1)], "the unlocked table was held");
    after(&mut manager, LIMIT).await;
    tick(&mut manager);
    manager.resync_dirty_peers_bounded();
    assert_eq!(table.read(&mut helper, &[1]), 1);
}

const MODEL_FAMILIES: [(Afi, Safi); 3] = [V4, V6, (Afi::L2Vpn, Safi::Evpn)];

/// The documented rules: who is waited for in each family, and whether it
/// has a session.
#[derive(Clone, Debug, Default)]
struct Rules([BTreeMap<PeerId, bool>; 3]);

impl Rules {
    fn arrives(&mut self, peer: PeerId, open: &Open, survivor: bool) {
        for (family, waiting) in MODEL_FAMILIES.iter().zip(&mut self.0) {
            if open.restarting
                || open.gr.is_none()
                || !open.families.contains(family)
                || (survivor && !open.enhanced_refresh)
            {
                waiting.remove(&peer);
            } else if let Some(up) = waiting.get_mut(&peer) {
                *up = true;
            }
        }
    }

    fn leaves(&mut self, peer: PeerId, elapsed: Duration) {
        for waiting in &mut self.0 {
            if elapsed >= LIMIT {
                waiting.remove(&peer);
            } else if let Some(up) = waiting.get_mut(&peer) {
                *up = false;
            }
        }
    }

    fn deleted(&mut self, peer: PeerId) {
        for waiting in &mut self.0 {
            waiting.remove(&peer);
        }
    }

    fn clock(&mut self, elapsed: Duration) {
        for waiting in &mut self.0 {
            waiting.retain(|_, up| elapsed < MARKER && (*up || elapsed < LIMIT));
        }
    }
}

struct Live {
    id: u64,
    open: Open,
    output: Output,
    marked: [usize; 3],
    survivor: bool,
}

impl Live {
    /// Each family's marker was sent once if nothing holds it, else never.
    fn check_markers(&mut self, rules: &Rules, context: &str) {
        let helper = self.open.gr.is_some() && !self.open.restarting;
        let sent = queued_eors(&mut self.output);
        for (index, family) in MODEL_FAMILIES.iter().enumerate() {
            self.marked[index] += sent.iter().filter(|sent| *sent == family).count();
            let held = helper && !rules.0[index].is_empty();
            assert_eq!(
                self.marked[index],
                usize::from(!held),
                "{context}: {family:?}: {rules:?}"
            );
        }
    }
}

fn random_open(roll: &mut impl FnMut(usize) -> usize) -> Open {
    Open {
        gr: match roll(8) {
            0 => None,
            1 => Some(vec![]),
            _ => Some(
                MODEL_FAMILIES
                    .into_iter()
                    .filter(|_| roll(4) != 0)
                    .collect(),
            ),
        },
        restarting: roll(6) == 0,
        enhanced_refresh: roll(2) == 0,
        families: MODEL_FAMILIES.to_vec(),
    }
}

/// Random histories against [`Rules`]: every session gets each family's
/// End-of-RIB exactly once, as soon as nobody is awaited, and none before.
#[tokio::test(start_paused = true)]
async fn random_histories_send_each_marker_once_and_on_time() {
    let mut survivors = 0;
    for seed in 1..=super::orr_and_held_first_table::setting("EOR_HISTORIES", 150) {
        let mut rng = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        let mut roll = |n: usize| {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            usize::try_from(rng % u64::try_from(n).unwrap()).unwrap()
        };
        let peers = [1, 2, 3, 4, 5].map(|octet| peer_v4(Ipv4Addr::new(10, 0, 0, octet)));
        let start = Instant::now();
        let mut rules = Rules::default();
        let mut roster = Vec::new();
        for &peer in &peers[..3] {
            let mut families = Vec::new();
            for (family, waiting) in MODEL_FAMILIES.iter().zip(&mut rules.0) {
                if roll(3) != 0 {
                    families.push(*family);
                    waiting.insert(peer, false);
                }
            }
            roster.push(source(peer, &families));
        }
        let mut manager = cold().with_eor_source_wait(roster, start, start + MARKER);
        let mut live: BTreeMap<PeerId, Vec<Live>> = BTreeMap::new();
        for step in 0..40_u64 {
            let peer = peers[roll(5)];
            let sessions = live.entry(peer).or_default();
            match roll(10) {
                0..=2 if sessions.len() < 2 => {
                    let open = random_open(&mut roll);
                    let output = up(&mut manager, peer, step + 1, open.clone());
                    rules.arrives(peer, &open, false);
                    sessions.push(Live {
                        id: step + 1,
                        open,
                        output,
                        marked: [0; 3],
                        survivor: false,
                    });
                }
                3..=5 if !sessions.is_empty() => {
                    let (which, family) = (roll(sessions.len()), roll(3));
                    let Live { id, survivor, .. } = sessions[which];
                    let ends = !survivor || roll(2) == 0;
                    if survivor && ends {
                        refresh(&mut manager, peer, id, MODEL_FAMILIES[family]);
                    } else {
                        manager.handle_update(end_of_rib(peer, id, MODEL_FAMILIES[family]));
                    }
                    // A survivor finishes only with its refresh.
                    if ends && which + 1 == sessions.len() {
                        rules.0[family].remove(&peer);
                    }
                }
                6 | 7 if !sessions.is_empty() => {
                    let which = roll(sessions.len());
                    let current = which + 1 == sessions.len();
                    down(&mut manager, peer, sessions.remove(which).id);
                    match sessions.last_mut() {
                        Some(survivor) if current => {
                            survivors += 1;
                            survivor.survivor = true;
                            rules.arrives(peer, &survivor.open, true);
                        }
                        None => rules.leaves(peer, start.elapsed()),
                        Some(_) => {}
                    }
                }
                8 if roll(3) == 0 => {
                    for gone in sessions.drain(..).rev() {
                        down(&mut manager, peer, gone.id);
                    }
                    delete(&mut manager, peer, false);
                    rules.deleted(peer);
                }
                9 => {
                    after(&mut manager, Duration::from_secs([1, 5, 10, 40][roll(4)])).await;
                    rules.clock(start.elapsed());
                }
                _ => continue,
            }
            tick(&mut manager);
            manager.resync_dirty_peers_bounded();
            tick(&mut manager);
            manager.assert_eor_settled();
            for (peer, sessions) in &mut live {
                // A replaced session and a failed-back one follow other rules.
                if let Some(session) = sessions.last_mut().filter(|last| !last.survivor) {
                    let context = format!("seed {seed}, step {step}, toward {peer}");
                    session.check_markers(&rules, &context);
                }
            }
        }
    }
    assert!(survivors > 0);
}

const V4_FS: (Afi, Safi) = (Afi::Ipv4, Safi::FlowSpec);
const V6_FS: (Afi, Safi) = (Afi::Ipv6, Safi::FlowSpec);

fn as_path_attr(asn: u32) -> rustbgpd_wire::PathAttribute {
    rustbgpd_wire::PathAttribute::AsPath(rustbgpd_wire::AsPath {
        segments: vec![rustbgpd_wire::AsPathSegment::AsSequence(vec![asn])],
    })
}

fn rfc9117_v4_flowspec(peer: Ipv4Addr, asn: u32) -> FlowSpecRoute {
    let mut route = make_flowspec_route(peer);
    route.attributes = AttrSet::new(vec![as_path_attr(asn)]);
    route
}

fn rfc9117_v6_flowspec(peer: Ipv4Addr, asn: u32) -> FlowSpecRoute {
    use rustbgpd_wire::{FlowSpecComponent, FlowSpecPrefix, FlowSpecRule, Ipv6PrefixOffset};
    let prefix = Ipv6Prefix::new("2001:db8:1::".parse().unwrap(), 48);
    let mut route = make_flowspec_route(peer);
    route.afi = Afi::Ipv6;
    route.rule = FlowSpecRule {
        components: vec![FlowSpecComponent::DestinationPrefix(FlowSpecPrefix::V6(
            Ipv6PrefixOffset { prefix, offset: 0 },
        ))],
    };
    route.attributes = AttrSet::new(vec![as_path_attr(asn)]);
    route
}

fn rfc9117_v4_cover(peer: Ipv4Addr, asn: u32) -> Route {
    let mut route = make_route(Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24), peer);
    route.attributes = AttrSet::new(vec![as_path_attr(asn)]);
    route
}

fn rfc9117_v6_cover(peer: Ipv4Addr, asn: u32) -> Route {
    let mut route = make_v6_route(
        Ipv6Prefix::new("2001:db8:1::".parse().unwrap(), 48),
        "2001:db8::1".parse().unwrap(),
    );
    set_peer(&mut route, peer_v4(peer));
    route.attributes = AttrSet::new(vec![as_path_attr(asn)]);
    route
}

fn feed_flowspec(
    peer: PeerId,
    session_id: u64,
    announced: Vec<FlowSpecRoute>,
    withdrawn: Vec<crate::route::FlowSpecKey>,
) -> RibUpdate {
    RibUpdate::RoutesReceived {
        peer,
        session_id,
        announced: vec![],
        withdrawn: vec![],
        flowspec_announced: announced,
        flowspec_withdrawn: withdrawn,
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    }
}

fn feed_unicast(peer: PeerId, session_id: u64, announced: Vec<Route>) -> RibUpdate {
    RibUpdate::RoutesReceived {
        peer,
        session_id,
        announced,
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    }
}

#[tokio::test(start_paused = true)]
async fn flowspec_rfc9117_eor_waits_for_unicast_after_planned_restart() {
    for ipv6 in [false, true] {
        let (uc, fs) = if ipv6 { (V6, V6_FS) } else { (V4, V4_FS) };
        let (tx, rx) = mpsc::channel(64);
        let manager = install(
            RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
                .with_flowspec_validation(65_000),
            vec![source(X, &[uc, fs])],
        );
        let actor = tokio::spawn(manager.run());

        let (helper_msgs, mut helper_out) = session(HELPER, 1, open(&[uc, fs]));
        for msg in helper_msgs {
            tx.send(msg).await.unwrap();
        }
        tx.send(end_of_rib(HELPER, 1, uc)).await.unwrap();
        tx.send(end_of_rib(HELPER, 1, fs)).await.unwrap();

        let (source_msgs, _source_out) = session(X, 1, open(&[uc, fs]));
        for msg in source_msgs {
            tx.send(msg).await.unwrap();
        }

        let x_addr = Ipv4Addr::new(10, 0, 0, 1);
        let fs_route = if ipv6 {
            rfc9117_v6_flowspec(x_addr, 65_001)
        } else {
            rfc9117_v4_flowspec(x_addr, 65_001)
        };
        let expected_rule = fs_route.rule.clone();
        tx.send(feed_flowspec(X, 1, vec![fs_route], vec![]))
            .await
            .unwrap();
        tx.send(end_of_rib(X, 1, fs)).await.unwrap();
        sync(&tx).await;
        tokio::time::advance(Duration::from_millis(200)).await;
        sync(&tx).await;

        let mut eor_before_unicast = false;
        while let Ok(update) = helper_out.try_recv() {
            if update.end_of_rib.contains(&fs) {
                eor_before_unicast = true;
            }
        }
        assert!(
            !eor_before_unicast,
            "ipv6={ipv6}: FlowSpec EoR must wait for unicast convergence"
        );

        let cover = if ipv6 {
            rfc9117_v6_cover(x_addr, 65_001)
        } else {
            rfc9117_v4_cover(x_addr, 65_001)
        };
        tx.send(feed_unicast(X, 1, vec![cover])).await.unwrap();
        tx.send(end_of_rib(X, 1, uc)).await.unwrap();
        sync(&tx).await;
        tokio::time::advance(Duration::from_millis(200)).await;
        sync(&tx).await;

        let mut announced_at = None;
        let mut eor_at = None;
        let mut seq = 0usize;
        while let Ok(update) = helper_out.try_recv() {
            if update
                .flowspec_announce
                .iter()
                .any(|r| r.rule == expected_rule)
            {
                announced_at.get_or_insert(seq);
            }
            if update.end_of_rib.contains(&fs) {
                eor_at.get_or_insert(seq);
            }
            seq += 1;
        }
        drop(tx);
        actor.await.unwrap();

        assert!(
            announced_at.is_some() && eor_at.is_some() && announced_at <= eor_at,
            "ipv6={ipv6}: validated FlowSpec rule ({announced_at:?}) must precede EoR ({eor_at:?})"
        );
    }
}

/// Drain marker ticks plus any `FlowSpec` owed-cursor steps, then collect End-of-RIB markers.
fn drain_flowspec_eors(manager: &mut RibManager, output: &mut Output) -> Vec<(Afi, Safi)> {
    for _ in 0..64 {
        tick(manager);
        if !manager.owing_runnable() {
            break;
        }
        manager.resync_dirty_peers_bounded();
    }
    tick(manager);
    manager.assert_eor_settled();
    queued_eors(output)
}

#[tokio::test(start_paused = true)]
async fn flowspec_rfc9117_eor_source_never_returns_releases_at_return_limit() {
    let mut manager =
        planned(vec![source(X, &[V4]), source(OTHER, &[V4_FS])]).with_flowspec_validation(65_000);
    let mut helper = up(&mut manager, HELPER, 1, open(&[V4, V4_FS]));
    let _other = up(&mut manager, OTHER, 1, open(&[V4_FS]));
    manager.handle_update(end_of_rib(OTHER, 1, V4_FS));
    // Unicast source X never returns: FlowSpec EoR waits until the 30s limit.
    assert_eq!(drain_flowspec_eors(&mut manager, &mut helper), []);
    after(&mut manager, LIMIT.saturating_sub(MS)).await;
    assert_eq!(drain_flowspec_eors(&mut manager, &mut helper), []);
    after(&mut manager, MS).await;
    assert!(eors(&mut manager, &mut helper).contains(&V4_FS));
}

#[tokio::test(start_paused = true)]
async fn flowspec_rfc9117_eor_flowspec_only_source_does_not_wait_for_absent_unicast() {
    let mut manager = planned(vec![source(X, &[V4_FS])]).with_flowspec_validation(65_000);
    let mut helper = up(&mut manager, HELPER, 1, open(&[V4_FS]));
    let _x = up(&mut manager, X, 1, open(&[V4_FS]));
    assert_eq!(drain_flowspec_eors(&mut manager, &mut helper), []);
    manager.handle_update(end_of_rib(X, 1, V4_FS));
    assert_eq!(drain_flowspec_eors(&mut manager, &mut helper), [V4_FS]);
}

#[tokio::test(start_paused = true)]
async fn flowspec_rfc9117_eor_flowspec_only_client_still_waits_for_unicast() {
    let (tx, rx) = mpsc::channel(64);
    let manager = install(
        RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
            .with_flowspec_validation(65_000),
        vec![source(X, &[V4, V4_FS])],
    );
    let actor = tokio::spawn(manager.run());

    // Client negotiates FlowSpec only (no unicast).
    let (helper_msgs, mut helper_out) = session(HELPER, 1, open(&[V4_FS]));
    for msg in helper_msgs {
        tx.send(msg).await.unwrap();
    }
    tx.send(end_of_rib(HELPER, 1, V4_FS)).await.unwrap();

    let (source_msgs, _source_out) = session(X, 1, open(&[V4, V4_FS]));
    for msg in source_msgs {
        tx.send(msg).await.unwrap();
    }
    let x_addr = Ipv4Addr::new(10, 0, 0, 1);
    let fs_route = rfc9117_v4_flowspec(x_addr, 65_001);
    let expected_rule = fs_route.rule.clone();
    tx.send(feed_flowspec(X, 1, vec![fs_route], vec![]))
        .await
        .unwrap();
    tx.send(end_of_rib(X, 1, V4_FS)).await.unwrap();
    sync(&tx).await;
    tokio::time::advance(Duration::from_millis(200)).await;
    sync(&tx).await;
    assert_eq!(queued_eors(&mut helper_out), []);

    tx.send(feed_unicast(X, 1, vec![rfc9117_v4_cover(x_addr, 65_001)]))
        .await
        .unwrap();
    tx.send(end_of_rib(X, 1, V4)).await.unwrap();
    sync(&tx).await;
    tokio::time::advance(Duration::from_millis(200)).await;
    sync(&tx).await;

    let mut saw_rule = false;
    let mut saw_eor = false;
    while let Ok(update) = helper_out.try_recv() {
        if update
            .flowspec_announce
            .iter()
            .any(|r| r.rule == expected_rule)
        {
            assert!(!saw_eor, "rule must precede EoR");
            saw_rule = true;
        }
        if update.end_of_rib.contains(&V4_FS) {
            saw_eor = true;
        }
    }
    drop(tx);
    actor.await.unwrap();
    assert!(saw_rule && saw_eor);
}

#[tokio::test(start_paused = true)]
async fn flowspec_rfc9117_eor_wakes_when_pending_rule_is_withdrawn() {
    let mut manager = planned(vec![source(X, &[V4, V4_FS])]).with_flowspec_validation(65_000);
    let mut helper = up(&mut manager, HELPER, 1, open(&[V4, V4_FS]));
    let _x = up(&mut manager, X, 1, open(&[V4, V4_FS]));
    let x_addr = Ipv4Addr::new(10, 0, 0, 1);

    // Unicast cover finishes first so FlowSpec rule enters pending validation.
    manager.handle_update(feed_unicast(X, 1, vec![rfc9117_v4_cover(x_addr, 65_001)]));
    drain_route_chunks(&mut manager);
    manager.handle_update(end_of_rib(X, 1, V4));
    while manager.unicast_release_runnable() {
        manager.advance_unicast_release();
    }
    assert_eq!(eors(&mut manager, &mut helper), [V4]);

    let fs_route = rfc9117_v4_flowspec(x_addr, 65_001);
    let fs_key = fs_route.selection_key();
    manager.handle_update(feed_flowspec(X, 1, vec![fs_route], vec![]));
    drain_route_chunks(&mut manager);
    manager.handle_update(end_of_rib(X, 1, V4_FS));
    // Drain FlowSpec cursor debt so RestartInputs is the sole remaining hold.
    assert_eq!(drain_flowspec_eors(&mut manager, &mut helper), []);
    let holds = manager.eor_holds(HELPER, V4_FS);
    assert_eq!(
        EorHold::ALL
            .into_iter()
            .filter(|&h| holds.contains(h))
            .collect::<Vec<_>>(),
        vec![EorHold::RestartInputs]
    );
    assert!(manager.restart_recovery().is_some(), "the helper waits");

    // Withdrawing the rule cancels its pending validation immediately inside
    // `sync_flowspec_validation` and wakes FlowSpec EoR without another step.
    manager.handle_update(feed_flowspec(X, 1, vec![], vec![fs_key]));
    drain_route_chunks(&mut manager);
    assert!(!manager.flowspec_validation_pending_for(Afi::Ipv4));
    assert_eq!(eors(&mut manager, &mut helper), [V4_FS]);
    // Nothing is left to do, though the restart window is still open.
    assert!(manager.flowspec_validation_window_open());
    assert_eq!(manager.restart_recovery(), None);
}

#[tokio::test(start_paused = true)]
async fn flowspec_rfc9117_eor_wakes_when_unicast_change_invalidates_rule() {
    let (tx, rx) = mpsc::channel(64);
    let manager = install(
        RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
            .with_flowspec_validation(65_000),
        vec![source(X, &[V4, V4_FS])],
    );
    let actor = tokio::spawn(manager.run());

    let (helper_msgs, mut helper_out) = session(HELPER, 1, open(&[V4, V4_FS]));
    for msg in helper_msgs {
        tx.send(msg).await.unwrap();
    }
    let (source_msgs, _x_out) = session(X, 1, open(&[V4, V4_FS]));
    for msg in source_msgs {
        tx.send(msg).await.unwrap();
    }
    let (other_msgs, _o_out) = session(OTHER, 1, open(&[V4]));
    for msg in other_msgs {
        tx.send(msg).await.unwrap();
    }

    let x_addr = Ipv4Addr::new(10, 0, 0, 1);
    let o_addr = Ipv4Addr::new(10, 0, 0, 3);
    let fs_route = rfc9117_v4_flowspec(x_addr, 65_001);
    tx.send(feed_flowspec(X, 1, vec![fs_route], vec![]))
        .await
        .unwrap();
    tx.send(end_of_rib(X, 1, V4_FS)).await.unwrap();

    // Unicast cover from X plus conflicting more-specific from OTHER (different neighbor AS).
    let mut conflicting = make_route(Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 25), o_addr);
    conflicting.attributes = AttrSet::new(vec![as_path_attr(65_002)]);
    tx.send(feed_unicast(OTHER, 1, vec![conflicting]))
        .await
        .unwrap();
    tx.send(feed_unicast(X, 1, vec![rfc9117_v4_cover(x_addr, 65_001)]))
        .await
        .unwrap();
    tx.send(end_of_rib(X, 1, V4)).await.unwrap();
    sync(&tx).await;
    tokio::time::advance(Duration::from_millis(200)).await;
    sync(&tx).await;

    let mut announced = 0usize;
    let mut saw_fs_eor = false;
    while let Ok(update) = helper_out.try_recv() {
        announced += update.flowspec_announce.len();
        if update.end_of_rib.contains(&V4_FS) {
            saw_fs_eor = true;
        }
    }
    drop(tx);
    actor.await.unwrap();
    assert_eq!(announced, 0, "invalid rule must not be announced");
    assert!(
        saw_fs_eor,
        "FlowSpec EoR must release after rule validates invalid"
    );
}

#[tokio::test(start_paused = true)]
async fn flowspec_rfc9117_eor_source_flaps_and_restart_window_caps_validation() {
    // Part A: unicast source flaps before 30s -> stays held; past 30s -> releases.
    let mut manager =
        planned(vec![source(X, &[V4]), source(OTHER, &[V4_FS])]).with_flowspec_validation(65_000);
    let mut helper = up(&mut manager, HELPER, 1, open(&[V4, V4_FS]));
    let _o = up(&mut manager, OTHER, 1, open(&[V4_FS]));
    manager.handle_update(end_of_rib(OTHER, 1, V4_FS));
    let _x = up(&mut manager, X, 1, open(&[V4]));
    down(&mut manager, X, 1);
    assert_eq!(drain_flowspec_eors(&mut manager, &mut helper), []);
    let _x = up(&mut manager, X, 2, open(&[V4]));
    after(&mut manager, LIMIT).await;
    assert_eq!(drain_flowspec_eors(&mut manager, &mut helper), []);
    down(&mut manager, X, 2);
    assert!(eors(&mut manager, &mut helper).contains(&V4_FS));

    // Part B: pending FlowSpec validation still open at restart deadline is bounded by MARKER.
    let mut manager = planned(vec![source(X, &[V4, V4_FS])]).with_flowspec_validation(65_000);
    let mut helper = up(&mut manager, HELPER, 1, open(&[V4, V4_FS]));
    let _x = up(&mut manager, X, 1, open(&[V4, V4_FS]));
    let x_addr = Ipv4Addr::new(10, 0, 0, 1);
    manager.handle_update(feed_unicast(X, 1, vec![rfc9117_v4_cover(x_addr, 65_001)]));
    drain_route_chunks(&mut manager);
    manager.handle_update(end_of_rib(X, 1, V4));
    while manager.unicast_release_runnable() {
        manager.advance_unicast_release();
    }
    assert_eq!(eors(&mut manager, &mut helper), [V4]);

    manager.handle_update(feed_flowspec(
        X,
        1,
        vec![rfc9117_v4_flowspec(x_addr, 65_001)],
        vec![],
    ));
    drain_route_chunks(&mut manager);
    manager.handle_update(end_of_rib(X, 1, V4_FS));
    assert_eq!(drain_flowspec_eors(&mut manager, &mut helper), []);
    let holds = manager.eor_holds(HELPER, V4_FS);
    assert_eq!(
        EorHold::ALL
            .into_iter()
            .filter(|&h| holds.contains(h))
            .collect::<Vec<_>>(),
        vec![EorHold::RestartInputs]
    );

    // At the restart deadline pending FlowSpec validation gets its bounded
    // post-window grace; without validation chunks the 10 s limit releases EOR.
    after(&mut manager, MARKER).await;
    assert_eq!(eors(&mut manager, &mut helper), []);
    after(&mut manager, crate::manager::FLOWSPEC_EOR_VALIDATION_GRACE).await;
    assert_eq!(eors(&mut manager, &mut helper), [V4_FS]);
}

#[tokio::test(start_paused = true)]
async fn flowspec_rfc9117_ordinary_session_outside_restart_does_not_wait() {
    let mut manager = cold().with_flowspec_validation(65_000);
    let _x = up(&mut manager, X, 1, open(&[V4, V4_FS]));
    let x_addr = Ipv4Addr::new(10, 0, 0, 1);
    manager.handle_update(feed_unicast(X, 1, vec![rfc9117_v4_cover(x_addr, 65_001)]));
    drain_route_chunks(&mut manager);
    manager.handle_update(feed_flowspec(
        X,
        1,
        vec![rfc9117_v4_flowspec(x_addr, 65_001)],
        vec![],
    ));
    drain_route_chunks(&mut manager);
    // Validation is pending, but there is no planned restart: new session gets EoR at once.
    assert!(manager.flowspec_validation_pending_for(Afi::Ipv4));
    let mut client = up(&mut manager, HELPER, 1, open(&[V4, V4_FS]));
    assert!(queued_eors(&mut client).contains(&V4_FS));
    manager.assert_eor_settled();
}

#[tokio::test(start_paused = true)]
async fn flowspec_validation_off_unchanged_and_injected_rules_announce_during_hold() {
    // Validation off: FlowSpec EoR does not wait for unicast.
    let mut off = planned(vec![source(X, &[V4, V4_FS])]);
    let mut off_helper = up(&mut off, HELPER, 1, open(&[V4, V4_FS]));
    let _x = up(&mut off, X, 1, open(&[V4, V4_FS]));
    off.handle_update(end_of_rib(X, 1, V4_FS));
    assert_eq!(drain_flowspec_eors(&mut off, &mut off_helper), [V4_FS]);

    // Validation on: locally injected FlowSpec rules still go out while FlowSpec EoR waits for unicast.
    let mut on = planned(vec![source(X, &[V4, V4_FS])]).with_flowspec_validation(65_000);
    let mut on_helper = up(&mut on, HELPER, 1, open(&[V4, V4_FS]));
    let _x = up(&mut on, X, 1, open(&[V4, V4_FS]));
    on.handle_update(end_of_rib(X, 1, V4_FS));
    assert_eq!(drain_flowspec_eors(&mut on, &mut on_helper), []);

    let mut injected = make_flowspec_route(Ipv4Addr::UNSPECIFIED);
    injected.origin_type = crate::RouteOrigin::Local;
    injected.peer = PeerId::LOCAL;
    let expected_rule = injected.rule.clone();
    let (reply, reply_rx) = oneshot::channel();
    on.handle_update(RibUpdate::InjectFlowSpec {
        route: injected,
        reply,
    });
    reply_rx.await.unwrap().unwrap();
    let mut saw_injected = false;
    let mut saw_eor = false;
    while let Ok(update) = on_helper.try_recv() {
        if update
            .flowspec_announce
            .iter()
            .any(|r| r.rule == expected_rule)
        {
            saw_injected = true;
        }
        if update.end_of_rib.contains(&V4_FS) {
            saw_eor = true;
        }
    }
    assert!(
        saw_injected,
        "injected FlowSpec rule must announce during the hold"
    );
    assert!(
        !saw_eor,
        "FlowSpec EoR must stay held until unicast converges"
    );
    on.assert_eor_settled();
}

struct FlowSpecRandomSession {
    id: u64,
    open: Open,
    output: Output,
    marked: [usize; 4],
    survivor: bool,
}

fn verify_flowspec_random_markers(
    live: &mut BTreeMap<PeerId, Vec<FlowSpecRandomSession>>,
    waiting: &[BTreeMap<PeerId, bool>; 4],
    families: &[(Afi, Safi); 4],
    seed: u64,
    step: u64,
) {
    for (peer, sessions) in live {
        let Some(session) = sessions.last_mut().filter(|last| !last.survivor) else {
            continue;
        };
        let helper = session.open.gr.is_some() && !session.open.restarting;
        let sent = queued_eors(&mut session.output);
        for (idx, family) in families.iter().enumerate() {
            session.marked[idx] += sent.iter().filter(|s| *s == family).count();
            let unicast_held = match idx {
                2 => !waiting[0].is_empty(),
                3 => !waiting[1].is_empty(),
                _ => false,
            };
            let held = helper && (!waiting[idx].is_empty() || unicast_held);
            assert_eq!(
                session.marked[idx],
                usize::from(!held),
                "seed {seed}, step {step}, toward {peer}, {family:?}: {waiting:?}"
            );
        }
    }
}

fn apply_flowspec_random_open(
    waiting: &mut [BTreeMap<PeerId, bool>; 4],
    families: &[(Afi, Safi); 4],
    peer: PeerId,
    open: &Open,
    failback: bool,
) {
    for (family, map) in families.iter().zip(waiting) {
        if open.restarting
            || open.gr.is_none()
            || !open.families.contains(family)
            || (failback && !open.enhanced_refresh)
        {
            map.remove(&peer);
        } else if let Some(up_flag) = map.get_mut(&peer) {
            *up_flag = true;
        }
    }
}

const FLOWSPEC_RANDOM_FAMILIES: [(Afi, Safi); 4] = [V4, V6, V4_FS, V6_FS];

struct FlowSpecRandomRun {
    manager: RibManager,
    peers: [PeerId; 5],
    start: Instant,
    waiting: [BTreeMap<PeerId, bool>; 4],
    live: BTreeMap<PeerId, Vec<FlowSpecRandomSession>>,
}

impl FlowSpecRandomRun {
    fn close_session(&mut self, peer: PeerId, which: usize) {
        let sessions = self.live.entry(peer).or_default();
        let current = which + 1 == sessions.len();
        let removed = sessions.remove(which);
        down(&mut self.manager, peer, removed.id);
        match sessions.last_mut() {
            Some(last) if current => {
                last.survivor = true;
                apply_flowspec_random_open(
                    &mut self.waiting,
                    &FLOWSPEC_RANDOM_FAMILIES,
                    peer,
                    &last.open,
                    true,
                );
            }
            None => {
                let elapsed = self.start.elapsed();
                for map in &mut self.waiting {
                    if elapsed >= LIMIT {
                        map.remove(&peer);
                    } else if let Some(up_flag) = map.get_mut(&peer) {
                        *up_flag = false;
                    }
                }
            }
            Some(_) => {}
        }
    }

    async fn step(&mut self, step: u64, roll: &mut impl FnMut(usize) -> usize) -> bool {
        let peer = self.peers[roll(5)];
        let sessions = self.live.entry(peer).or_default();
        match roll(10) {
            0..=2 if sessions.len() < 2 => {
                let open = Open {
                    gr: match roll(8) {
                        0 => None,
                        1 => Some(vec![]),
                        _ => Some(
                            FLOWSPEC_RANDOM_FAMILIES
                                .into_iter()
                                .filter(|_| roll(4) != 0)
                                .collect(),
                        ),
                    },
                    restarting: roll(6) == 0,
                    enhanced_refresh: roll(2) == 0,
                    families: FLOWSPEC_RANDOM_FAMILIES.to_vec(),
                };
                let output = up(&mut self.manager, peer, step + 1, open.clone());
                apply_flowspec_random_open(
                    &mut self.waiting,
                    &FLOWSPEC_RANDOM_FAMILIES,
                    peer,
                    &open,
                    false,
                );
                sessions.push(FlowSpecRandomSession {
                    id: step + 1,
                    open,
                    output,
                    marked: [0; 4],
                    survivor: false,
                });
            }
            3..=5 if !sessions.is_empty() => {
                let (which, family) = (roll(sessions.len()), roll(4));
                let (id, survivor) = (sessions[which].id, sessions[which].survivor);
                let ends = !survivor || roll(2) == 0;
                if survivor && ends {
                    refresh(
                        &mut self.manager,
                        peer,
                        id,
                        FLOWSPEC_RANDOM_FAMILIES[family],
                    );
                } else {
                    self.manager.handle_update(end_of_rib(
                        peer,
                        id,
                        FLOWSPEC_RANDOM_FAMILIES[family],
                    ));
                }
                if ends && which + 1 == sessions.len() {
                    self.waiting[family].remove(&peer);
                }
            }
            6 | 7 if !sessions.is_empty() => {
                let which = roll(sessions.len());
                self.close_session(peer, which);
            }
            8 if roll(3) == 0 => {
                for session in sessions.drain(..).rev() {
                    down(&mut self.manager, peer, session.id);
                }
                delete(&mut self.manager, peer, false);
                for map in &mut self.waiting {
                    map.remove(&peer);
                }
            }
            9 => {
                after(
                    &mut self.manager,
                    Duration::from_secs([1, 5, 10, 40][roll(4)]),
                )
                .await;
                let elapsed = self.start.elapsed();
                for map in &mut self.waiting {
                    map.retain(|_, up_flag| elapsed < MARKER && (*up_flag || elapsed < LIMIT));
                }
            }
            _ => return false,
        }
        true
    }
}

#[tokio::test(start_paused = true)]
async fn random_histories_with_rfc9117_hold_flowspec_behind_unicast() {
    for seed in 1..=super::orr_and_held_first_table::setting("EOR_HISTORIES", 150) {
        let mut rng = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        let mut roll = |n: usize| {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            usize::try_from(rng % u64::try_from(n).unwrap()).unwrap()
        };
        let peers = [1, 2, 3, 4, 5].map(|octet| peer_v4(Ipv4Addr::new(10, 0, 0, octet)));
        let start = Instant::now();
        let mut waiting: [BTreeMap<PeerId, bool>; 4] = Default::default();
        let mut roster = Vec::new();
        for &peer in &peers[..3] {
            let mut families = Vec::new();
            for (family, map) in FLOWSPEC_RANDOM_FAMILIES.iter().zip(&mut waiting) {
                if roll(3) != 0 {
                    families.push(*family);
                    map.insert(peer, false);
                }
            }
            roster.push(source(peer, &families));
        }
        let manager = cold()
            .with_flowspec_validation(65_000)
            .with_eor_source_wait(roster, start, start + MARKER);
        let mut run = FlowSpecRandomRun {
            manager,
            peers,
            start,
            waiting,
            live: BTreeMap::new(),
        };
        for step in 0..40_u64 {
            if !run.step(step, &mut roll).await {
                continue;
            }
            tick(&mut run.manager);
            run.manager.resync_dirty_peers_bounded();
            tick(&mut run.manager);
            run.manager.assert_eor_settled();
            verify_flowspec_random_markers(
                &mut run.live,
                &run.waiting,
                &FLOWSPEC_RANDOM_FAMILIES,
                seed,
                step,
            );
        }
    }
}
