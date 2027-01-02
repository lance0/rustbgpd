//! The End-of-RIB hold set: an owed marker leaves only from the release
//! that empties its hold set, never from a timer or another reason's
//! release while a reason is still present.
//!
//! The exhaustive test arms every combination of the five reasons one
//! plain session can carry. The EVPN feed and owed-key reasons need their
//! own producers and are pinned in `evpn_complete_feed` and
//! `outbound_owing`.

mod marker_cadence;

use super::*;
use crate::manager::eor_hold::EorHold;
use crate::{
    EorGraceConfig, EorGracePeerConfig, SelectionDeferralConfig, SelectionDeferralWaiterConfig,
};

const FAMILY: (Afi, Safi) = (Afi::Ipv4, Safi::MplsVpn);
const V4: (Afi, Safi) = (Afi::Ipv4, Safi::Unicast);
const V6: (Afi, Safi) = (Afi::Ipv6, Safi::Unicast);
const SOURCE: PeerId = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
const TARGET: PeerId = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
const OTHER: PeerId = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
const WINDOW: Duration = Duration::from_secs(10);
const REASONS: [EorHold; 6] = [
    EorHold::Selection,
    EorHold::RtMembership,
    EorHold::Grace,
    EorHold::RouteSources,
    EorHold::OrfTable,
    EorHold::Resync,
];

fn connect(
    manager: &mut RibManager,
    peer: PeerId,
    session_id: u64,
    family: (Afi, Safi),
) -> mpsc::Receiver<OutboundRouteUpdate> {
    connect_with(manager, peer, session_id, vec![family])
}

fn connect_with(
    manager: &mut RibManager,
    peer: PeerId,
    session_id: u64,
    families: Vec<(Afi, Safi)>,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
        peer,
        session_id,
        peer_restart_state: false,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: preserved(families.clone()),
        peer_enhanced_refresh: true,
        peer_llgr_families: vec![],
        local_llgr_stale_time: 0,
    });
    let (outbound_tx, outbound_rx) = mpsc::channel(16);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        peer,
        session_id,
        peer_asn: 65_000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx,
        export_policy: None,
        sendable_families: families,
        is_ebgp: false,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: vec![],
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    });
    outbound_rx
}

/// End-of-RIB markers for `FAMILY` among everything queued on `rx`.
fn markers(rx: &mut mpsc::Receiver<OutboundRouteUpdate>) -> usize {
    std::iter::from_fn(|| rx.try_recv().ok())
        .map(|update| {
            update
                .end_of_rib
                .iter()
                .filter(|family| **family == FAMILY)
                .count()
        })
        .sum()
}

/// A manager whose `TARGET` session owes `FAMILY`'s marker under exactly
/// the reasons in `held`.
fn held_by(held: &[EorHold]) -> (RibManager, mpsc::Receiver<OutboundRouteUpdate>) {
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    if held.contains(&EorHold::Selection) {
        manager = manager.with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_mins(2),
            waiters: vec![SelectionDeferralWaiterConfig {
                peer: SOURCE.into(),
                families: vec![FAMILY],
            }],
        });
    }
    if held.contains(&EorHold::Grace) {
        manager = manager.with_eor_grace(EorGraceConfig {
            peers: vec![EorGracePeerConfig {
                peer: TARGET.into(),
                deadline: tokio::time::Instant::now() + WINDOW,
                families: vec![FAMILY],
            }],
            replay_owners: vec![],
        });
    }
    if held.contains(&EorHold::RouteSources) {
        let start = tokio::time::Instant::now();
        let missing = SelectionDeferralWaiterConfig {
            peer: OTHER.into(),
            families: vec![FAMILY],
        };
        manager = manager.with_eor_source_wait([missing], start, start + WINDOW);
    }
    if held.contains(&EorHold::Selection) {
        // The waiter's session arms the gate; the receiver never reads.
        std::mem::forget(connect(&mut manager, SOURCE, 1, FAMILY));
    }
    let mut output = connect(&mut manager, TARGET, 2, FAMILY);
    // Without a withholding reason the initial dump sent the marker; the
    // session then owes it again, as after any later event.
    markers(&mut output);
    manager.owe_eor(TARGET, FAMILY);
    if held.contains(&EorHold::RtMembership) {
        manager.hold_eor_for_rt_membership(TARGET, tokio::time::Instant::now() + WINDOW);
    }
    if held.contains(&EorHold::OrfTable) {
        manager.owe_eor_behind_orf_table(TARGET, FAMILY);
    }
    if held.contains(&EorHold::Resync) {
        manager.dirty_peers.insert(TARGET);
    }
    (manager, output)
}

fn assert_holds(manager: &RibManager, expected: &[EorHold], case: &str) {
    let holds = manager.eor_holds(TARGET, FAMILY);
    for hold in EorHold::ALL {
        assert_eq!(
            holds.contains(hold),
            expected.contains(&hold),
            "{case}: {hold:?} in {holds:?}"
        );
    }
}

/// Everything that may offer the marker without releasing a reason of
/// this case: a bare settle, the tick's marker lane, and the release of
/// each reason that is not present.
fn poke(manager: &mut RibManager, present: &[EorHold]) {
    manager.settle_eor_now(TARGET);
    manager.retry_eor_markers_bounded();
    for reason in REASONS {
        // The shared hold timer ends every deadline-backed reason, so it
        // is poked only when none is present.
        let timer_shared = timed(reason) && present.iter().copied().any(timed);
        if !present.contains(&reason) && !timer_shared {
            release(manager, reason);
        }
    }
}

/// Whether the shared hold timer ends `reason`.
fn timed(reason: EorHold) -> bool {
    matches!(
        reason,
        EorHold::RtMembership | EorHold::Grace | EorHold::RouteSources
    )
}

/// End `reason` the way production does. The deadline-backed reasons end
/// through the shared hold timer, and the marker ticks follow it.
fn release(manager: &mut RibManager, reason: EorHold) {
    use crate::manager::eor_hold::EorTrigger;
    match reason {
        EorHold::Selection => manager.expire_selection_deferral(),
        EorHold::RtMembership | EorHold::Grace | EorHold::RouteSources => {
            manager.expire_eor_holds(tokio::time::Instant::now() + WINDOW);
            manager.service_marker_release_backlog(RESYNC_PEERS_PER_TICK);
        }
        EorHold::OrfTable => manager.release_eor_orf_table(TARGET, [FAMILY], EorTrigger::Release),
        EorHold::Resync => {
            manager.dirty_peers.remove(&TARGET);
            manager.resync_settles_eor(TARGET, None);
        }
        EorHold::SourceDeparture
        | EorHold::RestartInputs
        | EorHold::InitialReplay
        | EorHold::EvpnFeed
        | EorHold::OwedKeys
        | EorHold::Writer => unreachable!(),
    }
}

/// Every non-empty combination of the six reasons, released one step at a
/// time in an order that varies by combination: no marker leaves while a
/// reason remains, whatever else is poked or expires, and exactly one
/// leaves with the release of the last reason.
#[tokio::test(start_paused = true)]
async fn a_marker_leaves_only_from_the_release_that_empties_its_hold_set() {
    for mask in 1_usize..(1 << REASONS.len()) {
        let held: Vec<EorHold> = REASONS
            .into_iter()
            .enumerate()
            .filter(|(bit, _)| mask & (1 << bit) != 0)
            .map(|(_, reason)| reason)
            .collect();
        let case = format!("{held:?}");
        let (mut manager, mut output) = held_by(&held);
        assert_holds(&manager, &held, &case);
        // The timer step ends every deadline-backed reason at once.
        let mut steps: Vec<Vec<EorHold>> = Vec::new();
        let deadlines: Vec<EorHold> = held
            .iter()
            .copied()
            .filter(|&reason| timed(reason))
            .collect();
        if !deadlines.is_empty() {
            steps.push(deadlines);
        }
        steps.extend(
            held.iter()
                .copied()
                .filter(|&reason| !timed(reason))
                .map(|reason| vec![reason]),
        );
        let turn = mask % steps.len();
        steps.rotate_left(turn);
        let mut present = held.clone();
        for step in steps {
            if !step.iter().any(|reason| present.contains(reason)) {
                continue;
            }
            poke(&mut manager, &present);
            assert_eq!(
                markers(&mut output),
                0,
                "{case}: sent while {present:?} held"
            );
            assert!(manager.eor.owes(TARGET, FAMILY), "{case}: dropped unsent");
            assert_holds(&manager, &present, &case);
            release(&mut manager, step[0]);
            present.retain(|reason| !step.contains(reason));
            if step.contains(&EorHold::Selection) {
                // This empty inventory has a free writer: selection release's
                // final pass also admits its pending resync, under other holds.
                present.retain(|reason| *reason != EorHold::Resync);
            }
            assert_holds(&manager, &present, &case);
            assert_eq!(
                markers(&mut output),
                usize::from(present.is_empty()),
                "{case}: only the last effective release sends"
            );
        }
        assert!(!manager.eor.owes(TARGET, FAMILY), "{case}");
        poke(&mut manager, &[]);
        assert_eq!(markers(&mut output), 0, "{case}: sent twice");
    }

    // Combined holds for the reasons absent from `REASONS` above:
    // SourceDeparture, OwedKeys, Writer, InitialReplay (with rewind and
    // replacement session), and test-only EvpnFeed, each cleared in both orders.
    for other_first in [false, true] {
        check_source_departure_with_grace(other_first);
        check_owed_keys_with_grace(other_first);
        check_writer_with_source_departure(other_first);
        check_initial_replay_with_grace(other_first, false);
        check_initial_replay_with_grace(other_first, true);
        check_evpn_feed_with_grace_test_only(other_first);
    }
    check_initial_replay_replacement_session();
}

fn family_markers(rx: &mut mpsc::Receiver<OutboundRouteUpdate>, family: (Afi, Safi)) -> usize {
    std::iter::from_fn(|| rx.try_recv().ok())
        .map(|u| u.end_of_rib.iter().filter(|&&f| f == family).count())
        .sum()
}

fn v4_grace_manager(peer: PeerId, deadline: tokio::time::Instant) -> RibManager {
    let (_tx, rx) = mpsc::channel(8);
    let mut m = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_eor_grace(EorGraceConfig {
            peers: vec![EorGracePeerConfig {
                peer: peer.into(),
                deadline,
                families: vec![V4],
            }],
            replay_owners: vec![],
        });
    m.outbound_row_credit_override = None;
    super::distribution_window::untimed_window(&mut m);
    m
}

fn connect_v4_with_cap(
    manager: &mut RibManager,
    peer: PeerId,
    session_id: u64,
    cap: usize,
    private_policy: bool,
    supersedes: Option<u64>,
) -> (
    mpsc::Sender<OutboundRouteUpdate>,
    mpsc::Receiver<OutboundRouteUpdate>,
) {
    manager.handle_update(RibUpdate::SetPeerExportEncoder {
        peer,
        session_id,
        encoder: super::exportability::ReusableExactExportEncoder::new(1, 1),
    });
    manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
        peer,
        session_id,
        peer_restart_state: false,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: preserved([V4]),
        peer_enhanced_refresh: true,
        peer_llgr_families: vec![],
        local_llgr_stale_time: 0,
    });
    let (tx, rx) = mpsc::channel(cap);
    let mut up = super::lifecycle::test_peer_up(peer, session_id, tx.clone());
    if let RibUpdate::PeerUp {
        supersedes: sup,
        is_ebgp,
        route_reflector_client,
        export_policy,
        ..
    } = &mut up
    {
        *sup = supersedes.and_then(std::num::NonZeroU64::new);
        *is_ebgp = false;
        *route_reflector_client = true;
        if private_policy {
            *export_policy = Some(super::update_groups::peer_context_chain());
        }
    }
    manager.handle_update(up);
    (tx, rx)
}

fn announce_v4_bulk(manager: &mut RibManager, source: PeerId, session_id: u64, count: u16) {
    let routes = (0..count)
        .map(|i| {
            let p = Ipv4Prefix::new(
                Ipv4Addr::new(
                    10,
                    60,
                    u8::try_from(i / 256).unwrap(),
                    u8::try_from(i % 256).unwrap(),
                ),
                32,
            );
            let mut r = make_route(p, Ipv4Addr::new(10, 0, 0, 1));
            r.peer = source;
            r
        })
        .collect();
    manager.handle_update(RibUpdate::RoutesReceived {
        session_id,
        peer: source,
        announced: routes,
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(manager);
}

const INITIAL_REPLAY_ROWS: u16 = 1200;

fn drive(
    m: &mut RibManager,
    limit: usize,
    label: &str,
    mut done: impl FnMut(&RibManager) -> bool,
    mut step: impl FnMut(&mut RibManager),
) {
    for _ in 0..limit {
        if done(m) {
            return;
        }
        step(m);
    }
    assert!(done(m), "{label}: did not settle within {limit} turns");
}

fn finish_source_departure(m: &mut RibManager) {
    drive(
        m,
        512,
        "source_departure",
        |m| m.source_departure.is_none(),
        RibManager::advance_source_departure,
    );
    drive(
        m,
        64,
        "marker_release_backlog",
        |m| !m.marker_release_pending(),
        |m| {
            m.service_marker_release_backlog(RESYNC_PEERS_PER_TICK);
        },
    );
}

fn check_source_departure_with_grace(grace_first: bool) {
    let deadline = tokio::time::Instant::now() + WINDOW;
    let mut m = v4_grace_manager(TARGET, deadline);
    std::mem::forget(connect(&mut m, SOURCE, 1, V4));
    let (_tx, mut out) = connect_v4_with_cap(&mut m, TARGET, 2, 256, true, None);
    announce_v4_bulk(&mut m, SOURCE, 1, 260);
    assert_eq!(family_markers(&mut out, V4), 0);

    m.handle_update(RibUpdate::PeerDown {
        peer: SOURCE,
        session_id: 1,
    });
    assert!(m.source_departure.is_some());
    assert!(m.eor_holds(TARGET, V4).contains(EorHold::Grace));
    assert!(m.eor_holds(TARGET, V4).contains(EorHold::SourceDeparture));

    let mut withdrawals = 0usize;
    let mut total_eors = 0usize;
    let mut drain_checking_order = |out: &mut mpsc::Receiver<OutboundRouteUpdate>,
                                    expect_eor: bool| {
        let before = total_eors;
        while let Ok(u) = out.try_recv().map(delivered) {
            for _ in u.unicast_withdrawals() {
                assert_eq!(total_eors, 0, "withdrawal after EoR");
                withdrawals += 1;
            }
            total_eors += u.end_of_rib.iter().filter(|&&f| f == V4).count();
        }
        assert_eq!(
            total_eors - before,
            usize::from(expect_eor),
            "grace_first={grace_first}"
        );
    };
    if grace_first {
        m.expire_eor_grace(deadline);
        m.settle_eor_now(TARGET);
        m.retry_eor_markers_bounded();
        drain_checking_order(&mut out, false);
        assert!(m.eor_holds(TARGET, V4).contains(EorHold::SourceDeparture));
        finish_source_departure(&mut m);
        drain_checking_order(&mut out, true);
    } else {
        finish_source_departure(&mut m);
        m.settle_eor_now(TARGET);
        m.retry_eor_markers_bounded();
        drain_checking_order(&mut out, false);
        assert!(m.eor_holds(TARGET, V4).contains(EorHold::Grace));
        m.expire_eor_grace(deadline);
        drain_checking_order(&mut out, true);
    }
    assert_eq!(withdrawals, 260);
    assert!(!m.eor.owes(TARGET, V4));
    m.settle_eor_now(TARGET);
    m.retry_eor_markers_bounded();
    assert_eq!(family_markers(&mut out, V4), 0, "sent twice");
}

fn check_owed_keys_with_grace(grace_first: bool) {
    let deadline = tokio::time::Instant::now() + WINDOW;
    let mut m = v4_grace_manager(TARGET, deadline);
    std::mem::forget(connect(&mut m, SOURCE, 1, V4));
    let (tx, mut out) = connect_v4_with_cap(&mut m, TARGET, 2, 16, true, None);
    assert_eq!(family_markers(&mut out, V4), 0);

    let permits: Vec<_> = std::iter::from_fn(|| tx.clone().try_reserve_owned().ok()).collect();
    announce(&mut m, SOURCE, 1, 7);
    drop(permits);
    assert!(m.eor_holds(TARGET, V4).contains(EorHold::Grace));
    assert!(m.eor_holds(TARGET, V4).contains(EorHold::OwedKeys));

    let mut route_seen = false;
    let mut total_eors = 0usize;
    let mut drain =
        |out: &mut mpsc::Receiver<OutboundRouteUpdate>, expect_eor: bool, route_seen: &mut bool| {
            let before = total_eors;
            while let Ok(u) = out.try_recv().map(delivered) {
                if u.announce.iter().any(|r| r.prefix == v4_prefix(7)) {
                    assert_eq!(total_eors, 0, "route after EoR");
                    *route_seen = true;
                }
                total_eors += u.end_of_rib.iter().filter(|&&f| f == V4).count();
            }
            assert_eq!(
                total_eors - before,
                usize::from(expect_eor),
                "grace_first={grace_first}"
            );
        };
    if grace_first {
        m.expire_eor_grace(deadline);
        m.settle_eor_now(TARGET);
        m.retry_eor_markers_bounded();
        drain(&mut out, false, &mut route_seen);
        assert!(m.eor_holds(TARGET, V4).contains(EorHold::OwedKeys));
        drive(
            &mut m,
            512,
            "owed_keys_resync",
            |m| !m.owes(TARGET, V4),
            |m| {
                m.resync_dirty_peers_bounded();
            },
        );
        drain(&mut out, true, &mut route_seen);
    } else {
        drive(
            &mut m,
            512,
            "owed_keys_resync",
            |m| !m.owes(TARGET, V4),
            |m| {
                m.resync_dirty_peers_bounded();
            },
        );
        m.settle_eor_now(TARGET);
        m.retry_eor_markers_bounded();
        drain(&mut out, false, &mut route_seen);
        assert!(route_seen && m.eor_holds(TARGET, V4).contains(EorHold::Grace));
        m.expire_eor_grace(deadline);
        drain(&mut out, true, &mut route_seen);
    }
    assert!(route_seen && !m.eor.owes(TARGET, V4));
    m.retry_eor_markers_bounded();
    assert_eq!(family_markers(&mut out, V4), 0, "sent twice");
}

fn check_writer_with_source_departure(writer_first: bool) {
    let deadline = tokio::time::Instant::now() + WINDOW;
    let mut m = v4_grace_manager(TARGET, deadline);
    std::mem::forget(connect(&mut m, SOURCE, 1, V4));
    let (tx, mut out) = connect_v4_with_cap(&mut m, TARGET, 2, 256, true, None);
    announce_v4_bulk(&mut m, SOURCE, 1, 260);
    assert_eq!(family_markers(&mut out, V4), 0);

    // Grace expires while writer is full, then a resync-style retry (`retry_refused=true`)
    // leaves TARGET held by ONLY EorHold::Writer (not Resync).
    let permits: Vec<_> = std::iter::from_fn(|| tx.clone().try_reserve_owned().ok()).collect();
    m.expire_eor_grace(deadline);
    m.dirty_peers.remove(&TARGET);
    m.settle_eor_behind_resync(TARGET);
    assert!(m.eor_holds(TARGET, V4).contains(EorHold::Writer));
    assert!(!m.eor_holds(TARGET, V4).contains(EorHold::Resync));
    assert_eq!(family_markers(&mut out, V4), 0);

    // Source disconnects while Writer is still held: both holds are active.
    m.handle_update(RibUpdate::PeerDown {
        peer: SOURCE,
        session_id: 1,
    });
    assert!(m.source_departure.is_some());
    assert!(m.eor_holds(TARGET, V4).contains(EorHold::Writer));
    assert!(m.eor_holds(TARGET, V4).contains(EorHold::SourceDeparture));

    let mut withdrawals = 0usize;
    let mut total_eors = 0usize;
    let mut drain_with_order = |out: &mut mpsc::Receiver<OutboundRouteUpdate>| {
        let before = total_eors;
        while let Ok(u) = out.try_recv().map(delivered) {
            for _ in u.unicast_withdrawals() {
                assert_eq!(total_eors, 0, "withdrawal after EoR");
                withdrawals += 1;
            }
            total_eors += u.end_of_rib.iter().filter(|&&f| f == V4).count();
        }
        total_eors - before
    };
    if writer_first {
        drop(permits);
        m.retry_eor_markers_bounded();
        assert_eq!(drain_with_order(&mut out), 0, "held by SourceDeparture");
        finish_source_departure(&mut m);
        assert_eq!(drain_with_order(&mut out), 1);
    } else {
        finish_source_departure(&mut m);
        assert!(m.eor_holds(TARGET, V4).contains(EorHold::Writer));
        assert_eq!(drain_with_order(&mut out), 0, "still full");
        drop(permits);
        let mut eors = 0;
        drive(
            &mut m,
            512,
            "writer_and_eor_settle",
            |m| !m.owes(TARGET, V4) && !m.eor.owes(TARGET, V4),
            |m| {
                m.resync_dirty_peers_bounded();
                m.retry_eor_markers_bounded();
                drive(
                    m,
                    64,
                    "marker_release_backlog",
                    |m| !m.marker_release_pending(),
                    |m| {
                        m.service_marker_release_backlog(RESYNC_PEERS_PER_TICK);
                    },
                );
                eors += drain_with_order(&mut out);
            },
        );
        assert_eq!(eors, 1);
    }
    assert_eq!(withdrawals, 260, "writer_first={writer_first}");
    assert!(!m.eor.owes(TARGET, V4));
    m.retry_eor_markers_bounded();
    assert_eq!(family_markers(&mut out, V4), 0, "sent twice");
}

fn setup_initial_replay_with_grace(
    deadline: tokio::time::Instant,
) -> (
    RibManager,
    mpsc::Receiver<OutboundRouteUpdate>,
    HashSet<Prefix>,
) {
    let mut m = v4_grace_manager(TARGET, deadline);
    m.initial_member_replays.min_routes = Some(1);
    std::mem::forget(connect(&mut m, SOURCE, 1, V4));
    let (_founder_tx, mut founder_rx) = connect_v4_with_cap(&mut m, OTHER, 1, 256, false, None);
    announce_v4_bulk(&mut m, SOURCE, 1, INITIAL_REPLAY_ROWS);
    while founder_rx.try_recv().is_ok() {}
    let (_tx, mut out) = connect_v4_with_cap(&mut m, TARGET, 2, 256, false, None);
    let mut announced = HashSet::new();
    let drain_setup = |out: &mut mpsc::Receiver<OutboundRouteUpdate>,
                       announced: &mut HashSet<Prefix>| {
        while let Ok(u) = out.try_recv().map(delivered) {
            assert!(
                !u.end_of_rib.contains(&V4),
                "unexpected EoR while starting initial replay"
            );
            for r in u.announce.iter() {
                announced.insert(r.prefix);
            }
        }
    };
    drain_setup(&mut out, &mut announced);
    for _ in 0..64 {
        if m.is_initial_member_replay(TARGET) && !announced.is_empty() {
            break;
        }
        m.advance_pending_initial_registration();
        drain_setup(&mut out, &mut announced);
    }
    assert!(
        m.is_initial_member_replay(TARGET) && !announced.is_empty(),
        "start_initial_replay: did not settle within 64 turns"
    );
    assert!(m.eor_holds(TARGET, V4).contains(EorHold::Grace));
    assert!(m.eor_holds(TARGET, V4).contains(EorHold::InitialReplay));
    (m, out, announced)
}

fn check_initial_replay_with_grace(grace_first: bool, rewind: bool) {
    let deadline = tokio::time::Instant::now() + WINDOW;
    let (mut m, mut out, setup_announced) = setup_initial_replay_with_grace(deadline);
    if rewind {
        let (reply, mut res) = oneshot::channel();
        m.handle_update(RibUpdate::RefreshPeerOutbound {
            peer: TARGET,
            reply,
            done: None,
        });
        res.try_recv().unwrap().unwrap();
        assert!(m.is_initial_member_replay(TARGET));
    }
    let drain_replay = |m: &mut RibManager, out: &mut mpsc::Receiver<OutboundRouteUpdate>| {
        let mut eors = 0;
        let mut announced = HashSet::new();
        drive(
            m,
            512,
            "initial_member_replay",
            |m| !m.is_initial_member_replay(TARGET),
            |m| {
                m.service_initial_member_replay();
                while let Ok(u) = out.try_recv().map(delivered) {
                    for r in u.announce.iter() {
                        assert_eq!(eors, 0, "route after EoR");
                        announced.insert(r.prefix);
                    }
                    eors += u.end_of_rib.iter().filter(|&&f| f == V4).count();
                }
            },
        );
        while let Ok(u) = out.try_recv().map(delivered) {
            for r in u.announce.iter() {
                assert_eq!(eors, 0, "route after EoR");
                announced.insert(r.prefix);
            }
            eors += u.end_of_rib.iter().filter(|&&f| f == V4).count();
        }
        (eors, announced)
    };
    let expected_remaining = if rewind {
        usize::from(INITIAL_REPLAY_ROWS)
    } else {
        usize::from(INITIAL_REPLAY_ROWS) - setup_announced.len()
    };
    if grace_first {
        m.expire_eor_grace(deadline);
        m.settle_eor_now(TARGET);
        m.retry_eor_markers_bounded();
        assert_eq!(family_markers(&mut out, V4), 0, "held by InitialReplay");
        let (eors, announced) = drain_replay(&mut m, &mut out);
        assert_eq!(eors, 1, "grace_first rewind={rewind}");
        assert_eq!(
            announced.len(),
            expected_remaining,
            "grace_first rewind={rewind}"
        );
        assert_eq!(
            setup_announced.union(&announced).count(),
            usize::from(INITIAL_REPLAY_ROWS),
            "grace_first rewind={rewind}"
        );
    } else {
        let (eors, announced) = drain_replay(&mut m, &mut out);
        assert_eq!(eors, 0, "held by Grace rewind={rewind}");
        assert_eq!(
            announced.len(),
            expected_remaining,
            "!grace_first rewind={rewind}"
        );
        assert_eq!(
            setup_announced.union(&announced).count(),
            usize::from(INITIAL_REPLAY_ROWS),
            "!grace_first rewind={rewind}"
        );
        assert!(m.eor_holds(TARGET, V4).contains(EorHold::Grace));
        m.expire_eor_grace(deadline);
        assert_eq!(family_markers(&mut out, V4), 1, "rewind={rewind}");
    }
    assert!(!m.eor.owes(TARGET, V4));
    m.retry_eor_markers_bounded();
    assert_eq!(family_markers(&mut out, V4), 0, "sent twice");
}

fn check_initial_replay_replacement_session() {
    let deadline = tokio::time::Instant::now() + WINDOW;
    let (mut m, mut old_out, _setup_announced) = setup_initial_replay_with_grace(deadline);
    // Replace the replaying session mid-flight: old gets 0 EoRs; new finishes with 1.
    let (_new_tx, mut new_out) = connect_v4_with_cap(&mut m, TARGET, 3, 256, false, Some(2));
    assert_eq!(family_markers(&mut old_out, V4), 0, "superseded session");
    let mut eors = 0;
    let mut announced = HashSet::new();
    drive(
        &mut m,
        512,
        "initial_replay_replacement",
        |m| !m.is_initial_member_replay(TARGET) && !m.registration_runnable(),
        |m| {
            m.advance_pending_initial_registration();
            while let Ok(u) = new_out.try_recv().map(delivered) {
                for r in u.announce.iter() {
                    assert_eq!(eors, 0, "route after EoR");
                    announced.insert(r.prefix);
                }
                eors += u.end_of_rib.iter().filter(|&&f| f == V4).count();
            }
        },
    );
    assert_eq!(
        (eors, announced.len()),
        (0, usize::from(INITIAL_REPLAY_ROWS))
    );
    m.expire_eor_grace(deadline);
    assert_eq!(family_markers(&mut new_out, V4), 1);
    assert_eq!(family_markers(&mut old_out, V4), 0);
    assert!(!m.eor.owes(TARGET, V4));
}

/// Test-only: `GroupRibOut::owns_evpn` is `false` in production and only
/// enabled via `set_evpn_ownership_for_test(true)` inside `evpn_group_storage`.
fn check_evpn_feed_with_grace_test_only(grace_first: bool) {
    const EVPN: (Afi, Safi) = (Afi::L2Vpn, Safi::Evpn);
    let deadline = tokio::time::Instant::now() + WINDOW;
    let (mut m, peer, gid, mut out) = super::evpn_group_storage::fixture();
    let route = super::evpn_group_storage::received(1);
    super::evpn_group_storage::stage(&mut m, gid, &route);
    m = m.with_eor_grace(EorGraceConfig {
        peers: vec![EorGracePeerConfig {
            peer: peer.into(),
            deadline,
            families: vec![EVPN],
        }],
        replay_owners: vec![],
    });
    m.eor_grace_classify_session(peer, true, false);
    m.owe_eor(peer, EVPN);
    assert!(m.eor_holds(peer, EVPN).contains(EorHold::Grace));
    assert!(m.eor_holds(peer, EVPN).contains(EorHold::EvpnFeed));

    let mut evpn_seen = false;
    let mut total_eors = 0usize;
    let mut drain =
        |out: &mut mpsc::Receiver<OutboundRouteUpdate>, expect_eor: bool, evpn_seen: &mut bool| {
            let before = total_eors;
            while let Ok(u) = out.try_recv().map(delivered) {
                if !u.evpn_announce.is_empty() {
                    assert_eq!(total_eors, 0, "EVPN route after EoR");
                    *evpn_seen = true;
                }
                total_eors += u.end_of_rib.iter().filter(|&&f| f == EVPN).count();
            }
            assert_eq!(
                total_eors - before,
                usize::from(expect_eor),
                "grace_first={grace_first}"
            );
        };
    if grace_first {
        m.expire_eor_grace(deadline);
        m.settle_eor_now(peer);
        m.retry_eor_markers_bounded();
        drain(&mut out, false, &mut evpn_seen);
        assert!(m.eor_holds(peer, EVPN).contains(EorHold::EvpnFeed));
        m.mark_outbound_dirty(peer);
        m.resync_dirty_peers_bounded();
        drain(&mut out, true, &mut evpn_seen);
    } else {
        m.mark_outbound_dirty(peer);
        m.resync_dirty_peers_bounded();
        drain(&mut out, false, &mut evpn_seen);
        assert!(evpn_seen && m.eor_holds(peer, EVPN).contains(EorHold::Grace));
        m.expire_eor_grace(deadline);
        drain(&mut out, true, &mut evpn_seen);
    }
    assert!(evpn_seen && !m.eor.owes(peer, EVPN));
    m.retry_eor_markers_bounded();
    assert_eq!(family_markers(&mut out, EVPN), 0, "sent twice");
}

/// A refused send is the one state the resync tick may end: the marker
/// stays owed with only the writer reason, and the tick's marker lane
/// retries it once the writer has room.
#[tokio::test(start_paused = true)]
async fn a_refused_marker_waits_for_the_tick_with_only_the_writer_reason() {
    let (mut manager, mut output) = held_by(&[EorHold::RtMembership]);
    let sender = manager.outbound_peers[&TARGET].clone();
    while sender.try_send(OutboundRouteUpdate::default()).is_ok() {}
    release(&mut manager, EorHold::RtMembership);
    // Model the resync admitting the last data slot. The marker behind it
    // still meets a full writer, so only its writer hold remains.
    assert!(manager.dirty_peers.remove(&TARGET));
    manager.settle_eor_behind_resync(TARGET);
    assert_eq!(markers(&mut output), 0);
    assert_holds(&manager, &[EorHold::Writer], "refused");
    manager.retry_eor_markers_bounded();
    assert_eq!(markers(&mut output), 1);
    assert!(!manager.eor.owes(TARGET, FAMILY));
}

/// The test-build check after every actor turn: a marker owed with an
/// empty hold set and a live writer was left behind by a release that did
/// not settle it.
#[test]
#[should_panic(expected = "is owed with no hold and was not sent")]
fn the_end_of_turn_check_rejects_a_ready_unsent_marker() {
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let _output = connect(&mut manager, TARGET, 2, V4);
    manager.owe_eor(TARGET, V4);
    manager.handle_update(RibUpdate::RetireEorGraceInterface {
        interface: "swp9".into(),
    });
}

fn plain_manager() -> RibManager {
    let (_tx, rx) = mpsc::channel(8);
    RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
}

fn v4_prefix(octet: u8) -> Prefix {
    Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, octet), 32))
}

fn announce(manager: &mut RibManager, source: PeerId, session_id: u64, octet: u8) {
    let mut route = make_route(
        Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, octet), 32),
        Ipv4Addr::new(10, 0, 0, 1),
    );
    route.peer = source;
    manager.handle_update(RibUpdate::RoutesReceived {
        session_id,
        peer: source,
        announced: vec![route],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(manager);
}

/// A marker a release found behind a pending forced resync, then that
/// resync's pass. Returns what the pass delivered, in order.
fn forced_resync_with_marker(
    manager: &mut RibManager,
    output: &mut mpsc::Receiver<OutboundRouteUpdate>,
) -> Vec<OutboundRouteUpdate> {
    while output.try_recv().is_ok() {}
    manager.owe_eor(TARGET, V4);
    manager.force_outbound_peers.insert(TARGET);
    manager.settle_eor_now(TARGET);
    assert!(output.try_recv().is_err(), "the forced resync comes first");
    assert!(manager.eor_holds(TARGET, V4).contains(EorHold::Resync));
    manager.distribute_resync_request();
    assert!(!manager.force_outbound_peers.contains(&TARGET));
    assert!(!manager.eor.owes(TARGET, V4));
    assert!(!manager.resync_tick_pending());
    std::iter::from_fn(|| output.try_recv().ok()).collect()
}

/// A forced resync holds the markers a release finds behind it, and its
/// admission sends them on the slot it reserved. Before, only the resync
/// tick sent a marker left behind a force-only resync. This is the exit of
/// a resync whose view is empty.
#[test]
fn a_forced_resync_sends_the_marker_it_held() {
    let mut manager = plain_manager();
    let mut output = connect(&mut manager, TARGET, 2, V4);
    let sent = forced_resync_with_marker(&mut manager, &mut output);
    let markers: Vec<_> = sent.iter().flat_map(|update| &update.end_of_rib).collect();
    assert_eq!(markers, [&V4]);
}

/// The same through the exit that commits routes: the marker follows the
/// forced resync's re-announcement in the delivered order.
#[test]
fn a_forced_resync_sends_the_marker_behind_the_routes_it_commits() {
    let mut manager = plain_manager();
    std::mem::forget(connect(&mut manager, SOURCE, 1, V4));
    let mut output = connect(&mut manager, TARGET, 2, V4);
    announce(&mut manager, SOURCE, 1, 7);
    let sent = forced_resync_with_marker(&mut manager, &mut output);
    let routes = sent
        .iter()
        .position(|update| {
            update
                .announce
                .iter()
                .any(|route| route.prefix == v4_prefix(7))
        })
        .expect("the forced resync re-announces the route");
    let marker = sent
        .iter()
        .position(|update| update.end_of_rib.contains(&V4))
        .expect("the marker is sent in the same pass");
    assert!(routes < marker, "the marker follows the forced table");
    assert_eq!(sent.iter().flat_map(|update| &update.end_of_rib).count(), 1);
}

/// The same through the exit that finds nothing to send: the only route is
/// the receiver's own, so the forced resync is unchanged and the marker is
/// all it delivers.
#[test]
fn a_forced_resync_with_nothing_to_send_still_sends_the_marker() {
    let mut manager = plain_manager();
    let mut output = connect(&mut manager, TARGET, 2, V4);
    announce(&mut manager, TARGET, 2, 9);
    let sent = forced_resync_with_marker(&mut manager, &mut output);
    assert!(sent.iter().all(|update| update.announce.is_empty()));
    let markers: Vec<_> = sent.iter().flat_map(|update| &update.end_of_rib).collect();
    assert_eq!(markers, [&V4]);
}

/// Which exit the forced resync under the gate takes.
#[derive(Clone, Copy, Debug)]
enum ForcedExit {
    /// Nothing in the table.
    EmptyView,
    /// Only the receiver's own route: nothing to send.
    NoDiff,
    /// Another peer's route: the pass commits its re-announcement.
    Commit,
}

/// `TARGET` joins while the IPv6 gate is dormant, its IPv4 marker held by a
/// grace window; the waiter then arms the gate. IPv4 is never deferred, so
/// its routes flow.
fn kept_force_bit_fixture(exit: ForcedExit) -> (RibManager, mpsc::Receiver<OutboundRouteUpdate>) {
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_mins(2),
            waiters: vec![SelectionDeferralWaiterConfig {
                peer: SOURCE.into(),
                families: vec![V6],
            }],
        })
        .with_eor_grace(EorGraceConfig {
            peers: vec![EorGracePeerConfig {
                peer: TARGET.into(),
                deadline: tokio::time::Instant::now() + WINDOW,
                families: vec![V4],
            }],
            replay_owners: vec![],
        });
    let mut output = connect_with(&mut manager, TARGET, 2, vec![V4, V6]);
    match exit {
        ForcedExit::EmptyView => {}
        ForcedExit::NoDiff => announce(&mut manager, TARGET, 2, 9),
        ForcedExit::Commit => {
            std::mem::forget(connect(&mut manager, OTHER, 3, V4));
            announce(&mut manager, OTHER, 3, 7);
        }
    }
    std::mem::forget(connect(&mut manager, SOURCE, 1, V6));
    assert!(manager.selection_resync_held(TARGET), "{exit:?}");
    assert!(!manager.dirty_peers.contains(&TARGET), "{exit:?}");
    while output.try_recv().is_ok() {}
    assert_eq!(manager.eor_pending(TARGET), HashSet::from([V4]), "{exit:?}");
    (manager, output)
}

/// Complete the selection pages, then run the dirty-ring successor for each
/// eligible peer. A sibling gate may keep a peer parked after its own resync.
fn finish_release_resyncs(manager: &mut RibManager) {
    drain_unicast_release(manager);
    for _ in 0..manager.dirty_peers.len() {
        if manager
            .dirty_peers
            .iter()
            .any(|&peer| manager.dirty_unit_due(peer))
        {
            manager.resync_dirty_peers_bounded();
        }
    }
}

/// A forced resync that runs while a selection gate defers one of the
/// peer's families keeps its force bit for that family. The bit is not a
/// pending resync for the rest: another family's marker leaves in the turn
/// its own hold ends, with no tick, whichever exit the forced pass took
/// (empty view, nothing to send, or a commit with routes). The gate's
/// release hands the deferred forced resync to the dirty ring.
#[tokio::test(start_paused = true)]
async fn a_force_bit_kept_for_a_deferred_family_holds_no_other_marker() {
    for exit in [
        ForcedExit::EmptyView,
        ForcedExit::NoDiff,
        ForcedExit::Commit,
    ] {
        let (mut manager, mut output) = kept_force_bit_fixture(exit);
        let (reply, _response) = oneshot::channel();
        manager.handle_update(RibUpdate::RefreshPeerOutbound {
            peer: TARGET,
            reply,
            done: None,
        });
        assert!(
            manager.force_outbound_peers.contains(&TARGET),
            "{exit:?}: kept for IPv6"
        );
        assert!(manager.selection_partial_caught_up(TARGET), "{exit:?}");
        assert!(!manager.dirty_peers.contains(&TARGET), "{exit:?}");
        let resent = std::iter::from_fn(|| output.try_recv().ok())
            .filter(|update| !update.announce.is_empty())
            .count();
        assert_eq!(
            resent,
            usize::from(matches!(exit, ForcedExit::Commit)),
            "{exit:?}"
        );

        // The grace window ends on a static table: no pass, no tick.
        manager.expire_eor_holds(tokio::time::Instant::now() + WINDOW);
        assert_eq!(
            markers_of(&mut output, V4),
            1,
            "{exit:?}: leaves with its own release"
        );
        assert!(manager.force_outbound_peers.contains(&TARGET), "{exit:?}");

        manager.expire_selection_deferral();
        finish_release_resyncs(&mut manager);
        assert!(
            !manager.force_outbound_peers.contains(&TARGET),
            "{exit:?}: the gate's successor runs the deferred forced resync"
        );
        assert!(!manager.dirty_peers.contains(&TARGET), "{exit:?}");
        assert!(!manager.resync_tick_pending(), "{exit:?}");
    }
}

/// A marker that a pending forced resync holds leaves from the exit where
/// that resync catches up under the gate, whichever exit it is, and is not
/// left for the tick.
#[tokio::test(start_paused = true)]
async fn a_forced_resync_that_catches_up_under_the_gate_sends_the_marker_it_held() {
    for exit in [
        ForcedExit::EmptyView,
        ForcedExit::NoDiff,
        ForcedExit::Commit,
    ] {
        let (mut manager, mut output) = kept_force_bit_fixture(exit);
        // A forced resync is requested and not yet run.
        manager.set_selection_partial_caught_up(TARGET, false);
        manager.force_outbound_peers.insert(TARGET);
        manager.expire_eor_holds(tokio::time::Instant::now() + WINDOW);
        assert_eq!(
            markers_of(&mut output, V4),
            0,
            "{exit:?}: the forced resync comes first"
        );
        assert!(
            manager.eor_holds(TARGET, V4).contains(EorHold::Resync),
            "{exit:?}"
        );

        manager.distribute_resync_request();
        assert!(manager.selection_partial_caught_up(TARGET), "{exit:?}");
        assert!(
            manager.force_outbound_peers.contains(&TARGET),
            "{exit:?}: kept for IPv6"
        );
        let sent: Vec<_> = std::iter::from_fn(|| output.try_recv().ok()).collect();
        assert_eq!(
            sent.last().map(|update| update.end_of_rib.as_slice()),
            Some([V4].as_slice()),
            "{exit:?}: the marker follows the forced pass"
        );
        assert!(!manager.eor.owes(TARGET, V4), "{exit:?}");
    }
}

/// A receiver of [`late_armed_gate`]: peer, session and its families.
type GateReceiver<'a> = (PeerId, u64, &'a [(Afi, Safi)]);

/// A late-armed gate: each of `receivers` joins with its own families
/// while the gate for `families` is dormant, its markers held by a grace
/// window, then the waiter `SOURCE` arms the gate and sends one IPv4 route
/// under the hold. The grace windows are then ended, so only the gate holds
/// the markers.
fn late_armed_gate(
    families: &[(Afi, Safi)],
    receivers: &[GateReceiver<'_>],
) -> (RibManager, Vec<mpsc::Receiver<OutboundRouteUpdate>>) {
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_mins(2),
            waiters: vec![SelectionDeferralWaiterConfig {
                peer: SOURCE.into(),
                families: families.to_vec(),
            }],
        })
        .with_eor_grace(EorGraceConfig {
            peers: receivers
                .iter()
                .map(|&(peer, _, own)| EorGracePeerConfig {
                    peer: peer.into(),
                    deadline: tokio::time::Instant::now() + WINDOW,
                    families: own.to_vec(),
                })
                .collect(),
            replay_owners: vec![],
        });
    let mut outputs: Vec<_> = receivers
        .iter()
        .map(|&(peer, session, own)| connect_with(&mut manager, peer, session, own.to_vec()))
        .collect();
    std::mem::forget(connect_with(&mut manager, SOURCE, 1, families.to_vec()));
    announce(&mut manager, SOURCE, 1, 7);
    manager.expire_eor_holds(tokio::time::Instant::now() + WINDOW);
    for (output, &(peer, _, _)) in outputs.iter_mut().zip(receivers) {
        assert_eq!(markers_of(output, V4), 0, "the gate holds the marker");
        assert!(manager.eor.owes(peer, V4));
        assert!(manager.selection_resync_held(peer));
    }
    (manager, outputs)
}

/// A dormant selection gate tracks both non-unicast peers that owe a marker.
/// One peer's earlier grace window ends and sends its marker first; the
/// later gate release must still send the remaining peer's marker.
#[tokio::test(start_paused = true)]
async fn selection_release_still_sends_a_peer_left_after_another_discharged() {
    let (_tx, rx) = mpsc::channel(8);
    let start = tokio::time::Instant::now();
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_mins(2),
            waiters: vec![SelectionDeferralWaiterConfig {
                peer: SOURCE.into(),
                families: vec![FAMILY],
            }],
        })
        .with_eor_grace(EorGraceConfig {
            peers: vec![
                EorGracePeerConfig {
                    peer: TARGET.into(),
                    deadline: start + WINDOW,
                    families: vec![FAMILY],
                },
                EorGracePeerConfig {
                    peer: OTHER.into(),
                    deadline: start + WINDOW + WINDOW,
                    families: vec![FAMILY],
                },
            ],
            replay_owners: vec![],
        });
    let mut target = connect_with(&mut manager, TARGET, 2, vec![FAMILY]);
    let mut other = connect_with(&mut manager, OTHER, 3, vec![FAMILY]);
    assert_eq!(markers_of(&mut target, FAMILY), 0);
    assert_eq!(markers_of(&mut other, FAMILY), 0);
    assert!(manager.eor.owes(TARGET, FAMILY));
    assert!(manager.eor.owes(OTHER, FAMILY));

    // TARGET's earlier window ends while the gate is still dormant and
    // OTHER's marker is still held, so TARGET discharges first.
    manager.expire_eor_holds(start + WINDOW);
    assert_eq!(markers_of(&mut target, FAMILY), 1);
    assert!(!manager.eor.owes(TARGET, FAMILY));
    assert_eq!(markers_of(&mut other, FAMILY), 0);
    assert!(manager.eor.owes(OTHER, FAMILY));

    // The waiter arms the gate while OTHER remains owed. End OTHER's grace
    // under the gate, so only the gate keeps its marker.
    std::mem::forget(connect_with(&mut manager, SOURCE, 1, vec![FAMILY]));
    assert!(manager.selection_convergence_held(FAMILY));
    manager.expire_eor_holds(start + WINDOW + WINDOW);
    assert_eq!(markers_of(&mut other, FAMILY), 0);
    assert!(manager.eor.owes(OTHER, FAMILY));

    manager.expire_selection_deferral();
    manager.service_marker_release_backlog(RESYNC_PEERS_PER_TICK);
    assert_eq!(markers_of(&mut other, FAMILY), 1);
    assert!(!manager.eor.owes(OTHER, FAMILY));
}

/// End-of-RIB markers for `family` among everything queued on `rx`.
fn markers_of(rx: &mut mpsc::Receiver<OutboundRouteUpdate>, family: (Afi, Safi)) -> usize {
    std::iter::from_fn(|| rx.try_recv().ok())
        .map(|update| update.end_of_rib.iter().filter(|f| **f == family).count())
        .sum()
}

/// Force a resync of `peer` under the gate: it runs for what the gate
/// allows and keeps its force bit for the deferred family.
fn force_under_the_gate(manager: &mut RibManager, peer: PeerId) {
    let (reply, _response) = oneshot::channel();
    manager.handle_update(RibUpdate::RefreshPeerOutbound {
        peer,
        reply,
        done: None,
    });
    assert!(manager.force_outbound_peers.contains(&peer), "kept");
    assert!(!manager.dirty_peers.contains(&peer));
}

fn source_end_of_rib(manager: &mut RibManager, family: (Afi, Safi)) {
    manager.handle_update(RibUpdate::EndOfRib {
        peer: SOURCE,
        session_id: 1,
        afi: family.0,
        safi: family.1,
    });
}

/// The released route and then the family's End-of-RIB, in that order, in
/// what `output` delivered.
fn assert_route_precedes_marker(output: &mut mpsc::Receiver<OutboundRouteUpdate>, case: &str) {
    let sent: Vec<_> = std::iter::from_fn(|| output.try_recv().ok()).collect();
    let route = sent
        .iter()
        .position(|update| {
            update
                .announce
                .iter()
                .any(|route| route.prefix == v4_prefix(7))
        })
        .unwrap_or_else(|| panic!("{case}: the released route is sent"));
    let marker = sent
        .iter()
        .position(|update| update.end_of_rib.contains(&V4))
        .unwrap_or_else(|| panic!("{case}: the End-of-RIB is sent on release or its resync"));
    assert!(
        route <= marker,
        "{case}: the End-of-RIB (envelope {marker}) left before the released route (envelope {route})"
    );
    assert_eq!(
        sent.iter()
            .flat_map(|update| update.announce.iter())
            .filter(|route| route.prefix == v4_prefix(7))
            .count(),
        1,
        "{case}: the released route is announced once"
    );
    assert_eq!(
        sent.iter()
            .flat_map(|update| &update.end_of_rib)
            .filter(|family| **family == V4)
            .count(),
        1,
        "{case}: one End-of-RIB"
    );
}

/// A gate ends while a receiver keeps a deferred force bit and owes the
/// family's End-of-RIB. The deferred forced resync runs after the release, and the marker still follows the routes the release selects: the
/// gate stays armed until they are admitted. By the timer and by the
/// waiter's End-of-RIB.
#[tokio::test(start_paused = true)]
async fn a_gate_release_sends_the_released_routes_before_the_marker_of_a_forced_peer() {
    for by_timer in [true, false] {
        let case = if by_timer { "timer" } else { "all End-of-RIB" };
        let (mut manager, mut outputs) = late_armed_gate(&[V4], &[(TARGET, 2, &[V4])]);
        let mut output = outputs.remove(0);
        force_under_the_gate(&mut manager, TARGET);
        while output.try_recv().is_ok() {}
        if by_timer {
            manager.expire_selection_deferral();
        } else {
            source_end_of_rib(&mut manager, V4);
        }
        finish_release_resyncs(&mut manager);
        assert!(!manager.selection_convergence_held(V4), "{case}");
        assert!(!manager.force_outbound_peers.contains(&TARGET), "{case}");
        assert_route_precedes_marker(&mut output, case);
        assert!(!manager.eor.owes(TARGET, V4), "{case}");
        assert!(!manager.resync_tick_pending(), "{case}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_refused_release_keeps_the_force_and_marker_until_the_writer_recovers() {
    let (mut manager, mut outputs) = late_armed_gate(&[V4], &[(TARGET, 2, &[V4])]);
    let mut output = outputs.remove(0);
    force_under_the_gate(&mut manager, TARGET);
    while output.try_recv().is_ok() {}
    let writer = manager.outbound_peers[&TARGET].clone();
    let occupied: Vec<_> = std::iter::from_fn(|| writer.clone().try_reserve_owned().ok()).collect();
    assert!(manager.outbound_channel_full(TARGET));

    manager.expire_selection_deferral();

    assert!(manager.force_outbound_peers.contains(&TARGET));
    assert!(manager.dirty_peers.contains(&TARGET));
    assert!(manager.eor.owes(TARGET, V4));
    assert!(
        output.try_recv().is_err(),
        "neither rows nor EoR bypass the writer"
    );
    drop(occupied);
    manager.resync_dirty_peers_bounded();

    assert_route_precedes_marker(&mut output, "writer recovered after release");
    assert!(!manager.force_outbound_peers.contains(&TARGET));
    assert!(!manager.dirty_peers.contains(&TARGET));
    assert!(!manager.eor.owes(TARGET, V4));
    assert!(!manager.resync_tick_pending());
}

/// The same while a second family of the receiver is still deferred, so
/// its own forced resync stays deferred and only another receiver's makes
/// the release run its empty pass. The released family's marker follows
/// its routes; the other family's marker and the force bit wait for their
/// own gate.
#[tokio::test(start_paused = true)]
async fn a_gate_release_keeps_route_before_marker_while_another_family_is_deferred() {
    let (mut manager, mut outputs) =
        late_armed_gate(&[V4, V6], &[(TARGET, 2, &[V4, V6]), (OTHER, 3, &[V4])]);
    let mut other = outputs.remove(1);
    let mut output = outputs.remove(0);
    force_under_the_gate(&mut manager, TARGET);
    force_under_the_gate(&mut manager, OTHER);
    while output.try_recv().is_ok() {}
    while other.try_recv().is_ok() {}
    source_end_of_rib(&mut manager, V4);
    finish_release_resyncs(&mut manager);
    assert!(!manager.selection_convergence_held(V4));
    assert!(manager.selection_convergence_held(V6));
    assert_route_precedes_marker(&mut output, "second family deferred");
    assert_route_precedes_marker(&mut other, "forced peer beside it");
    assert_eq!(manager.eor_pending(TARGET), HashSet::from([V6]));
    assert!(
        manager.force_outbound_peers.contains(&TARGET),
        "kept for IPv6"
    );
    assert!(!manager.force_outbound_peers.contains(&OTHER));
}

/// The same for a dirty receiver with no force bit that the release wakes,
/// while another receiver's deferred forced resync makes the release run
/// its empty pass first.
#[tokio::test(start_paused = true)]
async fn a_gate_release_keeps_route_before_marker_for_a_woken_dirty_peer() {
    let (mut manager, mut outputs) =
        late_armed_gate(&[V4], &[(OTHER, 3, &[V4]), (TARGET, 2, &[V4])]);
    let mut forced = outputs.remove(1);
    let mut output = outputs.remove(0);
    force_under_the_gate(&mut manager, TARGET);
    manager.mark_outbound_dirty(OTHER);
    manager.resync_dirty_peers_bounded();
    assert!(
        manager.dirty_peers.contains(&OTHER),
        "dirty for the deferred family"
    );
    assert!(!manager.force_outbound_peers.contains(&OTHER));
    while output.try_recv().is_ok() {}
    while forced.try_recv().is_ok() {}
    manager.expire_selection_deferral();
    finish_release_resyncs(&mut manager);
    assert_route_precedes_marker(&mut output, "woken dirty peer");
    assert_route_precedes_marker(&mut forced, "forced peer");
    assert!(!manager.dirty_peers.contains(&OTHER));
}

/// An IPv4 GR-helper session that Add-Path send keeps out of an update
/// group.
fn connect_ungrouped(
    manager: &mut RibManager,
    peer: PeerId,
    session_id: u64,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
        peer,
        session_id,
        peer_restart_state: false,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: preserved([V4]),
        peer_enhanced_refresh: true,
        peer_llgr_families: vec![],
        local_llgr_stale_time: 0,
    });
    let (outbound_tx, outbound_rx) = mpsc::channel(16);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        peer,
        session_id,
        peer_asn: 65_000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx,
        export_policy: None,
        sendable_families: vec![V4],
        is_ebgp: false,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: add_path_limits([V4], 2),
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    });
    outbound_rx
}

/// A receiver that is dirty when its gate ends is resynced by the release
/// pass, under the gate, and then owes nothing but the marker the gate
/// held: no replay of the family is walked for it. Here its ordinary rows
/// are at its row credit, so that replay would be refused and the receiver
/// marked dirty again, for a second copy of its table on a later tick.
#[tokio::test(start_paused = true)]
async fn a_peer_resynced_by_the_release_pass_gets_its_marker_and_no_second_table() {
    const FEED: PeerId = peer_v4(Ipv4Addr::new(10, 0, 0, 4));
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_mins(2),
            waiters: vec![SelectionDeferralWaiterConfig {
                peer: SOURCE.into(),
                families: vec![V4],
            }],
        })
        .with_eor_grace(EorGraceConfig {
            peers: vec![EorGracePeerConfig {
                peer: TARGET.into(),
                deadline: tokio::time::Instant::now() + WINDOW,
                families: vec![V4],
            }],
            replay_owners: vec![],
        });
    manager.outbound_row_credit_override = Some(1);
    let mut output = connect_ungrouped(&mut manager, TARGET, 2);
    assert!(manager.grouped_member_of(TARGET).is_none(), "ungrouped");
    while output.try_recv().is_ok() {}
    // One ordinary row the receiver never drains: its credit is spent.
    std::mem::forget(connect_with(&mut manager, FEED, 4, vec![V4]));
    announce(&mut manager, FEED, 4, 9);
    let undrained: Vec<_> = std::iter::from_fn(|| output.try_recv().ok()).collect();
    assert!(manager.outbound_credit_exhausted(TARGET));
    // The waiter arms the gate and announces under it; grace then ends.
    std::mem::forget(connect_with(&mut manager, SOURCE, 1, vec![V4]));
    announce(&mut manager, SOURCE, 1, 7);
    manager.expire_eor_holds(tokio::time::Instant::now() + WINDOW);
    manager.mark_outbound_dirty(TARGET);
    assert!(output.try_recv().is_err(), "the gate holds the marker");
    assert!(manager.eor.owes(TARGET, V4));

    manager.expire_selection_deferral();
    finish_release_resyncs(&mut manager);

    assert!(!manager.dirty_peers.contains(&TARGET), "resynced once");
    assert!(!manager.eor.owes(TARGET, V4));
    assert!(manager.outbound_credit_exhausted(TARGET), "still spent");
    assert_route_precedes_marker(&mut output, "resynced under the gate");
    // The resync's envelopes are gone; nothing asks for the table again.
    for _ in 0..3 {
        manager.resync_dirty_peers_bounded();
    }
    assert!(output.try_recv().is_err(), "no second table");
    assert!(!manager.resync_tick_pending());
    drop(undrained);
}

/// The same for a group member that joined under the armed gate, so it
/// still carries the record of what its held initial table admitted: the
/// release pass resyncs it, the marker follows, and the record is retired
/// without the replay that would have checked the table against it.
#[tokio::test(start_paused = true)]
async fn a_group_member_resynced_by_the_release_pass_gets_its_marker_and_no_second_table() {
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_mins(2),
            waiters: vec![SelectionDeferralWaiterConfig {
                peer: SOURCE.into(),
                families: vec![V4],
            }],
        });
    // One route is selected before the gate arms, one is held under it.
    std::mem::forget(connect_with(&mut manager, OTHER, 3, vec![V4]));
    announce(&mut manager, OTHER, 3, 9);
    std::mem::forget(connect_with(&mut manager, SOURCE, 1, vec![V4]));
    announce(&mut manager, SOURCE, 1, 7);
    let mut output = connect_with(&mut manager, TARGET, 2, vec![V4]);
    assert!(manager.grouped_member_of(TARGET).is_some(), "grouped");
    assert_eq!(markers_of(&mut output, V4), 0, "the gate holds the marker");
    manager.mark_outbound_dirty(TARGET);
    assert!(manager.pending_group_admitted.contains_key(&TARGET));

    manager.expire_selection_deferral();
    finish_release_resyncs(&mut manager);

    assert!(!manager.dirty_peers.contains(&TARGET), "resynced once");
    assert!(!manager.pending_group_admitted.contains_key(&TARGET));
    assert_route_precedes_marker(&mut output, "group member resynced under the gate");
    for _ in 0..3 {
        manager.resync_dirty_peers_bounded();
    }
    assert!(output.try_recv().is_err(), "no second table");
    assert!(!manager.resync_tick_pending());
}

/// The table a peer holds after everything queued on `rx` is applied to
/// `table`, and what it held when IPv4's End-of-RIB arrived.
fn apply_until_marker(
    rx: &mut mpsc::Receiver<OutboundRouteUpdate>,
    table: &mut std::collections::BTreeSet<Prefix>,
    at_marker: &mut Vec<std::collections::BTreeSet<Prefix>>,
) {
    while let Ok(update) = rx.try_recv() {
        for (prefix, _) in update.unicast_withdrawals() {
            table.remove(prefix);
        }
        table.extend(update.announce.iter().map(|route| route.prefix));
        if update.end_of_rib.contains(&V4) {
            at_marker.push(table.clone());
        }
    }
}

/// A receiver joins while IPv4 is deferred, so its initial table leaves
/// out what the gate holds back, and then needs a dirty or a forced resync
/// during the hold. The release pass resyncs it and only the marker
/// follows: that resync must have delivered the whole family, exactly as
/// the release delivers it to a receiver that stayed clean. Grouped and
/// ungrouped; with a row selected before the gate armed (the member's
/// record of what it was sent exists) and without one (it does not).
#[tokio::test(start_paused = true)]
async fn a_peer_resynced_by_the_release_pass_holds_the_whole_family_at_its_marker() {
    const FEED: PeerId = peer_v4(Ipv4Addr::new(10, 0, 0, 4));
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Pending {
        /// Marked dirty just before the gate ends.
        Dirty,
        /// Dirty, with a resync that already ran for what the gate allowed.
        DirtyHeld,
        /// An operator's forced resync under the gate.
        Forced,
    }
    let cases = [true, false].into_iter().flat_map(|grouped| {
        [
            (grouped, Pending::Dirty, true),
            (grouped, Pending::Dirty, false),
            (grouped, Pending::DirtyHeld, true),
            (grouped, Pending::Forced, true),
        ]
    });
    for (grouped, pending, selected_before) in cases {
        let case = format!("grouped {grouped}, {pending:?}, selected before {selected_before}");
        let (_tx, rx) = mpsc::channel(8);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
            .with_selection_deferral(SelectionDeferralConfig {
                timeout: Duration::from_mins(2),
                waiters: vec![SelectionDeferralWaiterConfig {
                    peer: SOURCE.into(),
                    families: vec![V4],
                }],
            });
        let mut expected = std::collections::BTreeSet::from([v4_prefix(7)]);
        if selected_before {
            std::mem::forget(connect_with(&mut manager, FEED, 4, vec![V4]));
            announce(&mut manager, FEED, 4, 9);
            expected.insert(v4_prefix(9));
        }
        std::mem::forget(connect_with(&mut manager, SOURCE, 1, vec![V4]));
        announce(&mut manager, SOURCE, 1, 7);
        let join = |manager: &mut RibManager, peer: PeerId, session_id: u64| {
            if grouped {
                connect_with(manager, peer, session_id, vec![V4])
            } else {
                connect_ungrouped(manager, peer, session_id)
            }
        };
        let mut resynced = join(&mut manager, TARGET, 2);
        let mut clean = join(&mut manager, OTHER, 3);
        assert_eq!(
            manager.grouped_member_of(TARGET).is_some(),
            grouped,
            "{case}"
        );
        let (mut resynced_table, mut clean_table) = Default::default();
        let (mut resynced_at_marker, mut clean_at_marker) = (Vec::new(), Vec::new());
        apply_until_marker(&mut resynced, &mut resynced_table, &mut resynced_at_marker);
        apply_until_marker(&mut clean, &mut clean_table, &mut clean_at_marker);
        assert!(
            !resynced_table.contains(&v4_prefix(7)) && resynced_at_marker.is_empty(),
            "{case}: the gate holds the route and the marker"
        );
        assert!(
            resynced_table.is_empty() && clean_table.is_empty(),
            "{case}: the initial table leaves the deferred family out"
        );
        match pending {
            Pending::Dirty => {
                manager.mark_outbound_dirty(TARGET);
            }
            Pending::DirtyHeld => {
                manager.mark_outbound_dirty(TARGET);
                manager.resync_dirty_peers_bounded();
            }
            Pending::Forced => {
                let (reply, _response) = oneshot::channel();
                manager.handle_update(RibUpdate::RefreshPeerOutbound {
                    peer: TARGET,
                    reply,
                    done: None,
                });
            }
        }
        // An ungrouped receiver's resync under the gate has nothing left
        // to wait for, so it is clean again when the gate ends.
        assert_eq!(
            manager.dirty_peers.contains(&TARGET) || manager.force_outbound_peers.contains(&TARGET),
            grouped || pending == Pending::Dirty,
            "{case}: whether the resync is still pending at the release"
        );
        // The session writes what the held resync sent, so its operation
        // is over before the gate ends.
        apply_until_marker(&mut resynced, &mut resynced_table, &mut resynced_at_marker);
        assert!(resynced_at_marker.is_empty(), "{case}: still held");

        manager.expire_selection_deferral();
        drain_resync_ticks(&mut manager);

        apply_until_marker(&mut resynced, &mut resynced_table, &mut resynced_at_marker);
        apply_until_marker(&mut clean, &mut clean_table, &mut clean_at_marker);
        assert_eq!(
            clean_at_marker,
            vec![expected.clone()],
            "{case}: clean receiver"
        );
        assert_eq!(
            resynced_at_marker, clean_at_marker,
            "{case}: the resynced receiver holds what the clean one does at its End-of-RIB"
        );
        assert!(!manager.dirty_peers.contains(&TARGET), "{case}");
        assert!(!manager.force_outbound_peers.contains(&TARGET), "{case}");
    }
}

/// The same for a receiver a second deferred family keeps dirty: the
/// release pass resyncs it for the released family, whose marker follows
/// in the release turn, and it is not woken for that family again.
#[tokio::test(start_paused = true)]
async fn a_dirty_peer_held_by_another_family_gets_the_released_marker_once() {
    let (mut manager, mut outputs) = late_armed_gate(&[V4, V6], &[(TARGET, 2, &[V4, V6])]);
    let mut output = outputs.remove(0);
    manager.mark_outbound_dirty(TARGET);
    manager.resync_dirty_peers_bounded();
    assert!(manager.dirty_peers.contains(&TARGET), "held by both gates");
    while output.try_recv().is_ok() {}

    source_end_of_rib(&mut manager, V4);
    finish_release_resyncs(&mut manager);

    assert!(manager.selection_convergence_held(V6));
    assert_route_precedes_marker(&mut output, "dirty for IPv6");
    assert!(manager.dirty_peers.contains(&TARGET), "kept for IPv6");
    assert_eq!(manager.eor_pending(TARGET), HashSet::from([V6]));
    for _ in 0..3 {
        manager.resync_dirty_peers_bounded();
    }
    assert!(output.try_recv().is_err(), "no second partial resync");
}

/// A dirty peer resyncs IPv4 after the producer seals but before the marker
/// walk reaches it. If its writer then refuses the marker, its IPv6 hold
/// keeps the resync parked while the marker retries on its own.
#[tokio::test(start_paused = true)]
async fn refused_release_marker_retries_behind_a_partial_sibling_resync() {
    check_partial_sibling_marker(false);
}

#[tokio::test(start_paused = true)]
async fn a_missed_delta_parks_the_partial_sibling_marker() {
    check_partial_sibling_marker(true);
}

fn check_partial_sibling_marker(miss_delta: bool) {
    let families = [V4, V6];
    let receivers: Vec<_> = (1..=48u8)
        .map(|index| {
            (
                peer_v4(Ipv4Addr::new(192, 0, 2, index)),
                u64::from(index) + 10,
                families.as_slice(),
            )
        })
        .collect();
    let (mut manager, mut outputs) = late_armed_gate(&families, &receivers);
    source_end_of_rib(&mut manager, V4);
    while manager.selection_convergence_held(V4) {
        assert!(manager.unicast_release_runnable());
        manager.advance_unicast_release();
    }
    let index = receivers
        .iter()
        .position(|(peer, _, _)| manager.release_marker_pending(*peer, V4))
        .expect("pending marker page");
    let peer = receivers[index].0;
    let output = &mut outputs[index];
    manager.mark_outbound_dirty(peer);
    manager.resync_dirty_peers_bounded();
    assert!(manager.selection_partial_caught_up(peer));
    assert_eq!(markers_of(output, V4), 0);
    let writer = manager.outbound_peers[&peer].clone();
    let occupied: Vec<_> = std::iter::from_fn(|| writer.clone().try_reserve_owned().ok()).collect();
    drain_unicast_release(&mut manager);
    assert!(manager.eor.owes(peer, V4));
    assert!(manager.selection_partial_caught_up(peer));
    assert!(manager.marker_retry_pending());
    if miss_delta {
        // Already dirty for IPv6: a second missed delta invalidates IPv4's
        // table receipt before the marker ring gets another turn.
        manager.mark_outbound_dirty(peer);
        assert!(!manager.selection_partial_caught_up(peer));
        assert!(
            !manager.marker_retry_pending(),
            "the resync now owns the marker"
        );
        drop(occupied);
        manager.retry_eor_markers_bounded();
        assert_eq!(markers_of(output, V4), 0);
        manager.resync_dirty_peers_bounded();
        assert_eq!(markers_of(output, V4), 1);
        return;
    }
    drop(occupied);
    let builds = manager.adj_rib_out_commit_stats.resync_builds;
    manager.resync_dirty_peers_bounded();
    assert_eq!(manager.adj_rib_out_commit_stats.resync_builds, builds);
    let marker = output.try_recv().unwrap();
    assert!(marker.announce.is_empty());
    assert_eq!(marker.end_of_rib, [V4]);
    assert_eq!(manager.eor_pending(peer), HashSet::from([V6]));
    assert!(output.try_recv().is_err());
}

/// A session whose IPv4 is behind the RFC 5291 §6 gate (it negotiated ORF
/// receive and has not refreshed), with its first End-of-RIB already sent.
fn orf_gated(manager: &mut RibManager) -> mpsc::Receiver<OutboundRouteUpdate> {
    let (outbound_tx, mut output) = mpsc::channel(16);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        peer: TARGET,
        session_id: 2,
        peer_asn: 65_000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx,
        export_policy: None,
        sendable_families: vec![V4],
        is_ebgp: false,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: vec![],
        negotiated_orf_recv: vec![V4],
        negotiated_llgr_families: vec![],
    });
    assert!(manager.peer_orf_pending[&TARGET].contains(&V4));
    assert_eq!(
        markers_of(&mut output, V4),
        1,
        "the honest-empty marker is immediate"
    );
    output
}

/// A marker of a family still behind the ORF gate, with no hold of its own
/// and no refused send, is what the tick would wait on until the peer
/// refreshes. The peer's ROUTE-REFRESH is the release: it lifts the gate,
/// and the marker follows its answer's table in that turn.
#[test]
fn a_refresh_releases_the_marker_of_an_orf_gated_family() {
    let mut manager = plain_manager();
    let mut output = orf_gated(&mut manager);
    manager.owe_eor(TARGET, V4);
    manager.handle_update(RibUpdate::RouteRefreshRequest {
        peer: TARGET,
        session_id: 2,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
        queued: Arc::new(std::sync::atomic::AtomicBool::new(true)),
    });
    assert!(
        !manager.peer_orf_pending.contains_key(&TARGET),
        "the gate lifted"
    );
    assert_eq!(markers_of(&mut output, V4), 1);
    assert!(!manager.eor.owes(TARGET, V4));
    assert!(!manager.resync_tick_pending());
}

/// A negotiated family withheld for lack of next-hop has no ORF table to
/// flood. Its first refresh must wake any refused honest-empty marker
/// before the deferred response can start.
#[tokio::test(start_paused = true)]
async fn a_withheld_family_refresh_wakes_its_refused_marker() {
    let mut manager = plain_manager().with_selection_deferral(SelectionDeferralConfig {
        timeout: Duration::from_mins(2),
        waiters: vec![SelectionDeferralWaiterConfig {
            peer: SOURCE.into(),
            families: vec![V6],
        }],
    });
    let _source = connect(&mut manager, SOURCE, 1, V6);
    assert!(manager.selection_convergence_held(V6));
    manager.handle_update(RibUpdate::SetPeerWithheldFamilies {
        peer: TARGET,
        session_id: 2,
        families: vec![(V6, crate::update::ExactExportErrorCode::MissingIpv6NextHop)],
    });
    let (sender, mut output) = mpsc::channel(8);
    let mut up = registering_peer_up(TARGET, 2);
    let RibUpdate::PeerUp {
        outbound_tx,
        sendable_families,
        negotiated_orf_recv,
        ..
    } = &mut up
    else {
        unreachable!()
    };
    *outbound_tx = sender.clone();
    *sendable_families = vec![V4];
    *negotiated_orf_recv = vec![V6];
    manager.handle_update(up);
    assert_eq!(markers_of(&mut output, V6), 0);
    assert!(manager.eor.owes(TARGET, V6));

    let occupied: Vec<_> = std::iter::from_fn(|| sender.clone().try_reserve_owned().ok()).collect();
    source_end_of_rib(&mut manager, V6);
    drain_unicast_release(&mut manager);
    assert!(manager.eor_holds(TARGET, V6).contains(EorHold::Writer));
    assert!(
        !manager.marker_retry_pending(),
        "the ORF gate is still closed"
    );
    drop(occupied);

    manager.handle_update(RibUpdate::RouteRefreshRequest {
        peer: TARGET,
        session_id: 2,
        afi: V6.0,
        safi: V6.1,
        queued: Arc::new(std::sync::atomic::AtomicBool::new(true)),
    });
    assert!(manager.pending_refresh[&TARGET].contains(&V6));
    assert!(
        manager.marker_retry_pending(),
        "the empty marker can now go first"
    );
    manager.retry_eor_markers_bounded();
    assert_eq!(markers_of(&mut output, V6), 1);
    assert!(!manager.eor.owes(TARGET, V6));
}

/// The check after an actor turn is stricter than the fallback about that
/// gate: the tick waits for it, so a marker left behind it would stay
/// invisible until the peer refreshed. A release sends such a marker at
/// once, so the check rejects one that was not sent.
#[test]
#[should_panic(expected = "is owed with no hold and was not sent")]
fn the_end_of_turn_check_rejects_an_unsent_marker_behind_the_orf_gate() {
    let mut manager = plain_manager();
    let _output = orf_gated(&mut manager);
    manager.owe_eor(TARGET, V4);
    manager.handle_update(RibUpdate::RetireEorGraceInterface {
        interface: "swp9".into(),
    });
}

/// The fallback itself keeps the tick's rule: it does not send a marker
/// while its family is behind the gate.
#[test]
fn the_tick_fallback_waits_for_the_orf_gate() {
    let mut manager = plain_manager();
    let mut output = orf_gated(&mut manager);
    manager.eor.allow_unsettled = true;
    manager.owe_eor(TARGET, V4);
    manager.resync_dirty_peers_bounded();
    assert_eq!(markers_of(&mut output, V4), 0);
    assert_eq!(manager.eor.unsettled_tick_finds, 0);
    assert!(manager.eor.owes(TARGET, V4));
}

/// `owe_eor` refreshes the retry index. The next pass can therefore find
/// and report this unsent marker even though no writer refused it.
#[test]
fn the_tick_sends_an_unsettled_marker_and_reports_it() {
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let mut output = connect(&mut manager, TARGET, 2, V4);
    while output.try_recv().is_ok() {}
    manager.eor.allow_unsettled = true;
    manager.owe_eor(TARGET, V4);
    assert!(manager.resync_tick_pending());
    let captured = Arc::new(std::sync::Mutex::new(Vec::new()));
    let capture = CaptureSubscriber {
        level: tracing::Level::WARN,
        events: Arc::clone(&captured),
    }
    .scoped();
    tracing::callsite::rebuild_interest_cache();
    manager.resync_dirty_peers_bounded();
    drop(capture);
    {
        let events = captured.lock().unwrap();
        let message =
            "End-of-RIB left to the resync tick: the release of its last hold did not send it";
        let logged: Vec<_> = events
            .iter()
            .filter(|event| event.0.get("message").is_some_and(|m| m == message))
            .collect();
        assert_eq!(logged.len(), 1, "{events:?}");
        assert_eq!(logged[0].0["peer"], TARGET.to_string());
        assert_eq!(logged[0].0["families"], "[(Ipv4, Unicast)]");
    }
    assert_eq!(output.try_recv().unwrap().end_of_rib, [V4]);
    assert_eq!(manager.eor.unsettled_tick_finds, 1);
    assert!(!manager.eor.owes(TARGET, V4));
    assert!(!manager.resync_tick_pending());
}

#[test]
#[should_panic(expected = "is owed with no hold and was not sent")]
fn the_tick_check_rejects_a_missed_release_outside_the_retry_index() {
    let (mut manager, _output) = held_by(&[EorHold::Resync]);
    manager.refresh_eor_retry(TARGET);
    assert_holds(&manager, &[EorHold::Resync], "held");
    assert!(!manager.marker_retry_pending());

    // Inject a missed release *and* a missed index refresh. No retry is
    // scheduled. Even driving a tick by hand must trip the end-of-turn check.
    assert!(manager.dirty_peers.remove(&TARGET));
    assert_holds(&manager, &[], "after the skipped release");
    assert!(manager.eor_retry_pending(TARGET));
    assert!(!manager.resync_tick_pending());
    manager.resync_dirty_peers_bounded();
}

/// Without the opt-in, a test build fails as soon as the fallback finds a
/// marker, so a test that drives ticks directly cannot pass through it.
#[test]
#[should_panic(expected = "was left to the resync tick")]
fn the_tick_fallback_fails_a_test_that_did_not_opt_in() {
    let mut manager = plain_manager();
    let _output = connect(&mut manager, TARGET, 2, V4);
    manager.owe_eor(TARGET, V4);
    manager.retry_eor_markers_bounded();
}

/// A refused marker is the tick's ordinary retry and is not reported.
#[tokio::test(start_paused = true)]
async fn the_tick_does_not_report_a_refused_marker() {
    let (mut manager, mut output) = held_by(&[EorHold::RtMembership]);
    let sender = manager.outbound_peers[&TARGET].clone();
    while sender.try_send(OutboundRouteUpdate::default()).is_ok() {}
    release(&mut manager, EorHold::RtMembership);
    assert!(manager.dirty_peers.remove(&TARGET));
    manager.settle_eor_behind_resync(TARGET);
    assert_eq!(markers(&mut output), 0);
    manager.retry_eor_markers_bounded();
    assert_eq!(markers(&mut output), 1);
    assert_eq!(manager.eor.unsettled_tick_finds, 0);
}

/// The fallback reports a marker it finds whether or not the writer takes
/// it: a refused send becomes an ordinary retry, which is not reported
/// again.
#[test]
fn the_tick_reports_an_unsettled_marker_even_when_the_writer_refuses_it() {
    let mut manager = plain_manager();
    let mut output = connect(&mut manager, TARGET, 2, V4);
    while output.try_recv().is_ok() {}
    manager.eor.allow_unsettled = true;
    manager.owe_eor(TARGET, V4);
    let sender = manager.outbound_peers[&TARGET].clone();
    while sender.try_send(OutboundRouteUpdate::default()).is_ok() {}
    manager.retry_eor_markers_bounded();
    assert_eq!(manager.eor.unsettled_tick_finds, 1);
    assert!(manager.eor_holds(TARGET, V4).contains(EorHold::Writer));
    while output.try_recv().is_ok() {}
    manager.retry_eor_markers_bounded();
    assert_eq!(output.try_recv().unwrap().end_of_rib, [V4]);
    assert_eq!(
        manager.eor.unsettled_tick_finds, 1,
        "the retry is not reported"
    );
}

/// Releasing IPv4 must not replay a parked receiver's VPN inventory when
/// that receiver negotiated only IPv6 unicast and VPN.
#[test]
fn an_unrelated_family_release_does_not_replay_a_caught_up_receiver() {
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(
        rx,
        dummy_query_rx(),
        None,
        Some(Ipv4Addr::new(10, 0, 0, 100)),
        BgpMetrics::new(),
    )
    .with_selection_deferral(SelectionDeferralConfig {
        timeout: Duration::from_mins(2),
        waiters: vec![SelectionDeferralWaiterConfig {
            peer: OTHER.into(),
            families: vec![V4, V6],
        }],
    });
    let _source = connect_with(&mut manager, SOURCE, 1, vec![V4, FAMILY]);
    let (outbound_tx, mut output) = mpsc::channel(16);
    let mut up = super::lifecycle::test_peer_up(TARGET, 2, outbound_tx);
    if let RibUpdate::PeerUp {
        sendable_families,
        is_ebgp,
        route_reflector_client,
        ..
    } = &mut up
    {
        *sendable_families = vec![V6, FAMILY];
        *is_ebgp = false;
        *route_reflector_client = true;
    }
    manager.handle_update(up);
    while output.try_recv().map(delivered).is_ok() {}
    let route = make_vpn_rib_route(Ipv4Addr::new(10, 0, 0, 1), 31, 100, 100);
    let key = route.key();
    manager.handle_update(RibUpdate::VpnRoutesReceived {
        peer: SOURCE,
        session_id: 1,
        announced: vec![route],
        withdrawn: vec![],
    });
    drain_route_chunks(&mut manager);
    let initial: Vec<_> = std::iter::from_fn(|| output.try_recv().ok())
        .map(delivered)
        .collect();
    assert_eq!(
        initial
            .iter()
            .flat_map(|update| update.vpn_announce.iter())
            .map(VpnRibRoute::key)
            .collect::<Vec<_>>(),
        [key]
    );
    let _waiter = connect_with(&mut manager, OTHER, 3, vec![V4, V6]);
    assert!(manager.selection_deferred(V4));
    assert!(manager.selection_deferred(V6));
    announce(&mut manager, SOURCE, 1, 7);
    force_under_the_gate(&mut manager, TARGET);
    let forced: Vec<_> = std::iter::from_fn(|| output.try_recv().ok())
        .map(delivered)
        .collect();
    assert_eq!(
        forced
            .iter()
            .flat_map(|update| update.vpn_announce.iter())
            .count(),
        1
    );
    assert!(manager.selection_partial_caught_up(TARGET));

    manager.handle_update(RibUpdate::EndOfRib {
        peer: OTHER,
        session_id: 3,
        afi: V4.0,
        safi: V4.1,
    });

    assert!(!manager.selection_deferred(V4));
    assert!(manager.selection_deferred(V6));
    let sent: Vec<_> = std::iter::from_fn(|| output.try_recv().ok())
        .map(delivered)
        .collect();
    assert!(
        sent.iter().all(|update| update.vpn_announce.is_empty()),
        "an unrelated release must not replay the VPN table"
    );
    assert!(manager.selection_partial_caught_up(TARGET));
    assert!(manager.force_outbound_peers.contains(&TARGET));
    assert!(!manager.dirty_peers.contains(&TARGET));
    assert!(!manager.resync_pending(TARGET));
}

/// Release owes only the marker. A full writer refuses it until the next retry.
fn refuse_final_marker(
    manager: &mut RibManager,
    peer: PeerId,
    output: &mut mpsc::Receiver<OutboundRouteUpdate>,
) {
    let sender = manager.outbound_peers[&peer].clone();
    while sender.try_send(OutboundRouteUpdate::default()).is_ok() {}
    manager.owe_eor(peer, V4);
    manager.settle_unicast_release_eor(peer, V4, false);
    assert!(manager.eor_holds(peer, V4).contains(EorHold::Writer));
    assert!(!manager.dirty_peers.contains(&peer));
    assert_eq!(markers_of(output, V4), 0);
}

#[test]
fn a_newly_dirty_peer_parks_its_refused_marker_until_resync() {
    let mut manager = plain_manager();
    let mut output = connect(&mut manager, TARGET, 1, V4);
    assert_eq!(markers_of(&mut output, V4), 1);
    refuse_final_marker(&mut manager, TARGET, &mut output);
    assert!(manager.marker_retry_pending());

    manager.mark_outbound_dirty(TARGET);
    assert!(
        !manager.marker_retry_pending(),
        "resync owns the refused marker"
    );
    manager.retry_eor_markers_bounded();
    assert_eq!(markers_of(&mut output, V4), 0);
    manager.resync_dirty_peers_bounded();
    assert_eq!(markers_of(&mut output, V4), 1);
}

#[tokio::test(start_paused = true)]
async fn marker_retry_bounds_examined_peers_and_quiesces_held_debt() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    const HELD: usize = 448;
    const LIMIT: usize = crate::manager::RESYNC_PEERS_PER_TICK;
    let mut manager = plain_manager();
    let cap = tokio::time::Instant::now() + WINDOW;
    let mut outputs = Vec::with_capacity(HELD);
    for n in 0..HELD {
        let [hi, lo] = u16::try_from(n).unwrap().to_be_bytes();
        let peer = peer_v4(Ipv4Addr::new(192, 0, hi, lo));
        let mut output = connect(&mut manager, peer, 1, FAMILY);
        assert_eq!(markers(&mut output), 1);
        manager.hold_eor_for_rt_membership(peer, cap);
        manager.owe_eor(peer, FAMILY);
        outputs.push((peer, output));
    }
    // This sender sorts after every held peer and enters retry last.
    let last = peer_v4(Ipv4Addr::new(198, 51, 100, 1));
    let mut ready = connect(&mut manager, last, 1, V4);
    assert_eq!(markers_of(&mut ready, V4), 1);
    refuse_final_marker(&mut manager, last, &mut ready);

    let examined = Arc::new(AtomicUsize::new(0));
    let eligibility = Arc::new(AtomicUsize::new(0));
    manager.marker_retry_test_hook = Some(Arc::new({
        let examined = Arc::clone(&examined);
        let eligibility = Arc::clone(&eligibility);
        move |seam| {
            if seam == "evpn_marker_candidate" {
                examined.fetch_add(1, Ordering::Relaxed);
            } else if seam == "evpn_marker_eligibility" {
                eligibility.fetch_add(1, Ordering::Relaxed);
            }
        }
    }));
    assert!(manager.resync_tick_pending());
    let arm_visits = examined.swap(0, Ordering::Relaxed);
    assert_eq!(eligibility.load(Ordering::Relaxed), 0);
    manager.retry_eor_markers_bounded();
    let tick_visits = examined.swap(0, Ordering::Relaxed);
    eprintln!(
        "marker peer checks with {HELD} held: timer arm {arm_visits}, execution {tick_visits}"
    );
    assert_eq!(arm_visits, 0);
    assert!((1..=LIMIT).contains(&tick_visits));
    assert!((1..=LIMIT).contains(&eligibility.swap(0, Ordering::Relaxed)));
    assert_eq!(markers_of(&mut ready, V4), 1);
    assert!(!manager.eor.owes(last, V4));
    for (peer, output) in &mut outputs {
        assert!(manager.eor.owes(*peer, FAMILY));
        assert_eq!(markers(output), 0);
    }

    // All remaining debts are held. Idle turns neither arm the timer nor
    // revisit the held roster. A local release still reaches its marker.
    for _ in 0..2 {
        assert!(!manager.resync_tick_pending());
        manager.retry_eor_markers_bounded();
    }
    assert_eq!(examined.load(Ordering::Relaxed), 0);
    assert_eq!(eligibility.load(Ordering::Relaxed), 0);
    let (first, output) = &mut outputs[0];
    manager.end_rt_membership_hold(*first);
    assert_eq!(markers(output), 1);
    assert!(!manager.eor.owes(*first, FAMILY));
    assert!(!manager.resync_tick_pending());
}

#[test]
fn refused_final_marker_stays_with_its_sender_on_same_id_replacement() {
    let mut manager = plain_manager();
    let mut old = connect(&mut manager, TARGET, 7, V4);
    assert_eq!(markers_of(&mut old, V4), 1);
    refuse_final_marker(&mut manager, TARGET, &mut old);
    assert!(manager.resync_tick_pending());

    let mut replacement = connect(&mut manager, TARGET, 7, V6);
    manager.retry_eor_markers_bounded();
    let sent: Vec<_> = std::iter::from_fn(|| replacement.try_recv().map(delivered).ok())
        .flat_map(|update| update.end_of_rib)
        .collect();
    assert_eq!(sent, [V6]);
    assert_eq!(markers_of(&mut old, V4), 0);
    assert!(manager.eor_pending(TARGET).is_empty());
    assert!(!manager.resync_tick_pending());
}

#[test]
fn peer_down_disarms_refused_marker_before_same_id_same_family_reconnect() {
    let mut manager = plain_manager();
    let mut old = connect(&mut manager, TARGET, 7, V4);
    assert_eq!(markers_of(&mut old, V4), 1);
    refuse_final_marker(&mut manager, TARGET, &mut old);
    assert!(manager.marker_retry_pending());

    manager.handle_update(RibUpdate::PeerDown {
        peer: TARGET,
        session_id: 7,
    });
    assert!(
        !manager.marker_retry_pending(),
        "teardown must disarm the old writer's retry before another tick or registration"
    );
    let mut fresh = connect(&mut manager, TARGET, 7, V4);
    assert_eq!(markers_of(&mut fresh, V4), 1);
    manager.retry_eor_markers_bounded();
    assert_eq!(markers_of(&mut fresh, V4), 0);
    assert_eq!(markers_of(&mut old, V4), 0);
}

#[test]
fn a_new_refused_marker_behind_the_pass_cursor_waits_for_the_next_pass() {
    let mut manager = plain_manager();
    let mut blocked = Vec::new();
    for host in 10..=18 {
        let peer = peer_v4(Ipv4Addr::new(192, 0, 2, host));
        let mut output = connect(&mut manager, peer, 1, V4);
        assert_eq!(markers_of(&mut output, V4), 1);
        refuse_final_marker(&mut manager, peer, &mut output);
        let sender = &manager.outbound_peers[&peer];
        while sender.try_send(OutboundRouteUpdate::default()).is_ok() {}
        blocked.push((peer, output));
    }
    assert!(manager.retry_eor_markers_bounded(), "nine peers, one slice");
    let cursor = manager.evpn_marker_cursor.expect("retry cursor advanced");
    let newcomer = peer_v4(Ipv4Addr::new(192, 0, 2, 1));
    assert!(newcomer < cursor);
    let mut ready = connect(&mut manager, newcomer, 2, V4);
    assert_eq!(markers_of(&mut ready, V4), 1);
    refuse_final_marker(&mut manager, newcomer, &mut ready);
    // The open pass finishes with the ninth peer and does not wrap: a
    // wrap would offer the first eight full writers twice in one pass.
    let visits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    manager.marker_retry_test_hook = Some(Arc::new({
        let visits = Arc::clone(&visits);
        move |seam| {
            if seam == "evpn_marker_candidate" {
                visits.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        }
    }));
    assert!(!manager.retry_eor_markers_bounded());
    assert_eq!(visits.swap(0, std::sync::atomic::Ordering::Relaxed), 1);
    assert_eq!(manager.evpn_marker_cursor, None);
    assert_eq!(markers_of(&mut ready, V4), 0);
    assert!(manager.marker_retry_pending());
    // The next pass starts at the lowest peer.
    assert!(manager.retry_eor_markers_bounded());
    assert_eq!(visits.load(std::sync::atomic::Ordering::Relaxed), 8);
    assert_eq!(markers_of(&mut ready, V4), 1);
    assert!(!manager.eor.owes(newcomer, V4));
    for (peer, mut output) in blocked {
        assert_eq!(markers_of(&mut output, V4), 0);
        assert!(manager.eor.owes(peer, V4));
    }
}

/// A finished RT-Constrain replay belongs to its own hold. When the session
/// ends or a new hold replaces it, before or after the family's release, the
/// receipt goes too, so the new session's marker still waits for its routes.
#[test]
fn a_finished_rt_membership_replay_does_not_settle_a_later_hold() {
    for (published, session_ended) in [(false, false), (false, true), (true, false), (true, true)] {
        let mut manager = plain_manager();
        let cap = tokio::time::Instant::now() + WINDOW;
        manager.hold_eor_for_rt_membership(TARGET, cap);
        manager.rt_membership_completed_while_deferred(TARGET);
        if published {
            manager.publish_rebuilt_rt_memberships();
            assert!(manager.released_rt_membership_pending());
        }
        if session_ended {
            manager.forget_eor(TARGET);
        } else {
            manager.hold_eor_for_rt_membership(TARGET, cap);
        }
        assert!(!manager.released_rt_membership_pending());
        assert_eq!(manager.service_released_rt_membership(8), 0);
        assert_eq!(manager.eor.rt_membership_held(TARGET), !session_ended);
    }
}
