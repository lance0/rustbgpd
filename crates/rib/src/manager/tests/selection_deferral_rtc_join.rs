use super::*;
use crate::update::OutboundRouteUpdate;

const VPN: (Afi, Safi) = (Afi::Ipv4, Safi::MplsVpn);
const RTC: (Afi, Safi) = (Afi::Ipv4, Safi::RtConstrain);
const SOURCE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 61);
const OBSERVER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 62);
const WAITER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 63);
const LATE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 64);
const SOURCE_SESSION: u64 = 161;
const WAITER_SESSION: u64 = 163;
const LATE_SESSION: u64 = 164;

pub(super) fn connect(
    manager: &mut RibManager,
    address: Ipv4Addr,
    session_id: u64,
    families: &[(Afi, Safi)],
    gr_families: &[(Afi, Safi)],
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let peer = peer_v4(address);
    manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
        peer,
        session_id,
        peer_restart_state: false,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: preserved(gr_families.to_vec()),
        peer_enhanced_refresh: true,
        peer_llgr_families: vec![],
        local_llgr_stale_time: 0,
    });
    let (outbound_tx, outbound_rx) = mpsc::channel(64);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        peer,
        session_id,
        peer_asn: 65000,
        peer_router_id: address,
        outbound_tx,
        export_policy: None,
        sendable_families: families.to_vec(),
        is_ebgp: true,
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

fn interest(manager: &mut RibManager, address: Ipv4Addr, session_id: u64) {
    manager.handle_update(RibUpdate::RtcRoutesReceived {
        peer: peer_v4(address),
        session_id,
        announced: vec![make_rtc_rib_route(address, 100, 100)],
        withdrawn: vec![],
    });
    drain_route_chunks(manager);
}

fn eor(manager: &mut RibManager, address: Ipv4Addr, session_id: u64, family: (Afi, Safi)) {
    manager.handle_update(RibUpdate::EndOfRib {
        peer: peer_v4(address),
        session_id,
        afi: family.0,
        safi: family.1,
    });
}

fn assert_vpn_still_held(receiver: &mut mpsc::Receiver<OutboundRouteUpdate>) {
    while let Ok(update) = receiver.try_recv() {
        assert!(
            update.vpn_announce.is_empty(),
            "VPN route escaped the active selection hold"
        );
        assert_eq!(update.vpn_withdraw, [] as [crate::route::VpnRibRouteKey; 0]);
        assert!(!update.end_of_rib.contains(&VPN));
    }
}

#[test]
fn rtc_interest_added_during_vpn_hold_survives_an_empty_dirty_resync() {
    let (_tx, rx) = mpsc::channel(16);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_secs(60),
            waiters: vec![SelectionDeferralWaiterConfig {
                peer: peer_v4(WAITER).into(),
                families: vec![VPN],
            }],
        });
    let _source_rx = connect(&mut manager, SOURCE, SOURCE_SESSION, &[VPN], &[]);
    let mut observer_rx = connect(&mut manager, OBSERVER, 162, &[VPN, RTC], &[]);
    interest(&mut manager, OBSERVER, 162);
    eor(&mut manager, OBSERVER, 162, RTC);
    let route = make_vpn_rib_route_with_rts(SOURCE, 73, vec![rt(100)]);
    let key = route.key();
    manager.handle_update(RibUpdate::VpnRoutesReceived {
        peer: peer_v4(SOURCE),
        session_id: SOURCE_SESSION,
        announced: vec![route],
        withdrawn: vec![],
    });
    drain_route_chunks(&mut manager);
    assert!(!manager.selection_deferred(VPN));
    let mut preselected = vec![];
    while let Ok(update) = observer_rx.try_recv() {
        preselected.extend(update.vpn_announce.iter().map(VpnRibRoute::key));
    }
    assert_eq!(
        preselected,
        vec![key.clone()],
        "the canonical group already owns the frozen VPN row"
    );

    let _waiter_rx = connect(&mut manager, WAITER, WAITER_SESSION, &[VPN], &[VPN]);
    assert!(manager.selection_deferred(VPN));
    let late = peer_v4(LATE);
    let mut late_rx = connect(&mut manager, LATE, LATE_SESSION, &[VPN, RTC], &[]);
    let gid = manager
        .vpn_grouped_member_of(late)
        .expect("VPN+RTC member is grouped");
    assert_eq!(manager.vpn_grouped_member_of(peer_v4(OBSERVER)), Some(gid));
    assert_eq!(manager.group_ribs[&gid].table.vpn_len(), 1);
    assert!(!manager.peer_rt_membership[&late].matches_any(&[rt(100)]));
    assert_vpn_still_held(&mut late_rx);
    eprintln!(
        "late empty-interest initial: dirty={} initial_pending={} proof={}",
        manager.dirty_peers.contains(&late),
        manager.retain_initial_group_admitted(late),
        manager.pending_group_admitted.contains_record(late),
    );

    // The new RTC interest now covers the preselected route, but it cannot
    // cross VPN selection; its refused delta enters ordinary dirty recovery.
    interest(&mut manager, LATE, LATE_SESSION);
    assert!(manager.peer_rt_membership[&late].matches_any(&[rt(100)]));
    assert!(
        manager.dirty_peers.contains(&late),
        "the selection-held membership delta must not count as admission"
    );
    assert_vpn_still_held(&mut late_rx);
    manager.distribute_resync_request();
    assert!(manager.selection_deferred(VPN));
    assert_vpn_still_held(&mut late_rx);
    eprintln!(
        "after held dirty resync: dirty={} initial_pending={} proof={}",
        manager.dirty_peers.contains(&late),
        manager.retain_initial_group_admitted(late),
        manager.pending_group_admitted.contains_record(late),
    );
    // Complete the independent RTC membership marker before the VPN gate.
    eor(&mut manager, LATE, LATE_SESSION, RTC);
    assert!(manager.eor_pending(late).contains(&VPN));
    assert_vpn_still_held(&mut late_rx);

    eor(&mut manager, WAITER, WAITER_SESSION, VPN);
    assert!(!manager.selection_convergence_held(VPN));
    // A still-dirty member may finish on its ordinary retry after release.
    // Drive that retry rather than requiring synchronous clean admission.
    manager.distribute_resync_request();
    let mut announced = vec![];
    let mut vpn_eors = 0;
    while let Ok(update) = late_rx.try_recv() {
        assert!(
            update.vpn_withdraw.is_empty(),
            "the late member held no VPN route to withdraw"
        );
        for route in update.vpn_announce.iter() {
            assert_eq!(vpn_eors, 0, "VPN data must precede its initial EoR");
            announced.push(route.key());
        }
        if update.end_of_rib.contains(&VPN) {
            assert_eq!(
                announced,
                vec![key.clone()],
                "VPN EoR overtook the newly eligible frozen row"
            );
            vpn_eors += 1;
        }
    }
    assert_eq!(announced, vec![key]);
    assert_eq!(vpn_eors, 1);
    assert!(!manager.dirty_peers.contains(&late));
    assert!(!manager.eor_pending(late).contains(&VPN));
    assert!(!manager.retain_initial_group_admitted(late));
    assert!(!manager.pending_group_admitted.contains_record(late));
}

const HELPER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 65);
const OTHER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 66);
const HELPER_SESSION: u64 = 165;
const OTHER_SESSION: u64 = 166;

/// How RT-Constrain selection ends in [`rtc_deferral_outlasting_the_hold_cap`].
enum RtcRelease {
    /// The other waiter's RT-Constrain End-of-RIB completes the gate.
    OtherEor,
    /// The `Selection_Deferral_Timer` expires.
    Timer,
}

/// The updates queued toward a receiver: its VPN routes and VPN End-of-RIB
/// count, with every route required to precede the first marker.
fn vpn_output(
    receiver: &mut mpsc::Receiver<OutboundRouteUpdate>,
) -> (Vec<crate::route::VpnRibRouteKey>, usize) {
    let mut announced = vec![];
    let mut eors = 0;
    while let Ok(update) = receiver.try_recv() {
        assert_eq!(update.vpn_withdraw, [] as [crate::route::VpnRibRouteKey; 0]);
        for route in update.vpn_announce.iter() {
            assert_eq!(eors, 0, "VPN route behind its End-of-RIB");
            announced.push(route.key());
        }
        eors += usize::from(update.end_of_rib.contains(&VPN));
    }
    (announced, eors)
}

/// A planned restart defers VPN and RT-Constrain selection for waiters
/// `HELPER` (a GR helper for us) and `OTHER`. `HELPER` completes both
/// families and `OTHER` completes VPN only, so VPN selection releases while
/// RT-Constrain selection stays deferred past the RFC 4684 §6 cap.
/// `HELPER`'s RT-Constrain End-of-RIB already arrived, so the cap must not
/// send it an empty VPN End-of-RIB: as a GR helper (RFC 4724 §4.2) it would
/// sweep every VPN route it kept from us. Its marker follows the routes
/// the RT-Constrain release admits.
async fn rtc_deferral_outlasting_the_hold_cap(release: RtcRelease) {
    let (_tx, rx) = mpsc::channel(16);
    let waiter = |address| SelectionDeferralWaiterConfig {
        peer: peer_v4(address).into(),
        families: vec![VPN, RTC],
    };
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_secs(120),
            waiters: vec![waiter(HELPER), waiter(OTHER)],
        });
    let _source_rx = connect(&mut manager, SOURCE, SOURCE_SESSION, &[VPN], &[]);
    let mut helper_rx = connect(
        &mut manager,
        HELPER,
        HELPER_SESSION,
        &[VPN, RTC],
        &[VPN, RTC],
    );
    let _other_rx = connect(&mut manager, OTHER, OTHER_SESSION, &[VPN, RTC], &[VPN, RTC]);
    let route = make_vpn_rib_route_with_rts(SOURCE, 74, vec![rt(100)]);
    let key = route.key();
    manager.handle_update(RibUpdate::VpnRoutesReceived {
        peer: peer_v4(SOURCE),
        session_id: SOURCE_SESSION,
        announced: vec![route],
        withdrawn: vec![],
    });
    drain_route_chunks(&mut manager);

    tokio::time::advance(Duration::from_secs(1)).await;
    interest(&mut manager, HELPER, HELPER_SESSION);
    eor(&mut manager, HELPER, HELPER_SESSION, RTC);
    eor(&mut manager, HELPER, HELPER_SESSION, VPN);
    eor(&mut manager, OTHER, OTHER_SESSION, VPN);
    assert!(!manager.selection_convergence_held(VPN));
    assert!(manager.selection_deferred(RTC));
    manager.distribute_resync_request();
    assert_eq!(
        vpn_output(&mut helper_rx),
        (vec![], 0),
        "the empty membership admits nothing, and the hold keeps the marker"
    );

    tokio::time::advance(crate::manager::RTC_EOR_HOLD_CAP).await;
    manager.expire_eor_holds(tokio::time::Instant::now());
    manager.distribute_resync_request();
    assert_eq!(
        vpn_output(&mut helper_rx),
        (vec![], 0),
        "the cap sent a VPN End-of-RIB to a peer whose RT-Constrain End-of-RIB \
         already arrived, before RT-Constrain selection released"
    );
    // `OTHER`'s hold expired at the cap; `HELPER`'s completed hold left the
    // cap index when its End-of-RIB arrived, so no expired cap stays behind
    // to re-arm the hold timer on every turn.
    assert_eq!(manager.eor.next_rt_membership_cap(), None);

    match release {
        RtcRelease::OtherEor => eor(&mut manager, OTHER, OTHER_SESSION, RTC),
        RtcRelease::Timer => {
            tokio::time::advance(Duration::from_secs(60)).await;
            manager.expire_selection_deferral();
        }
    }
    assert!(!manager.selection_deferred(RTC));
    manager.distribute_resync_request();
    assert_eq!(vpn_output(&mut helper_rx), (vec![key], 1));
    assert!(!manager.eor.rt_membership_held(peer_v4(HELPER)));
    manager.expire_eor_holds(tokio::time::Instant::now());
    manager.distribute_resync_request();
    assert_eq!(
        vpn_output(&mut helper_rx),
        (vec![], 0),
        "the released hold sends no second End-of-RIB"
    );
}

#[tokio::test(start_paused = true)]
async fn rtc_hold_cap_waits_for_deferred_rtc_release_after_rtc_eor() {
    rtc_deferral_outlasting_the_hold_cap(RtcRelease::OtherEor).await;
}

#[tokio::test(start_paused = true)]
async fn rtc_selection_timeout_ends_a_completed_rt_membership_hold() {
    rtc_deferral_outlasting_the_hold_cap(RtcRelease::Timer).await;
}

/// The cap's own job under the same deferral: a waiter that never sends its
/// RT-Constrain End-of-RIB gets its VPN End-of-RIB at the cap.
#[tokio::test(start_paused = true)]
async fn rtc_hold_cap_releases_a_peer_without_rtc_eor_during_deferral() {
    let (_tx, rx) = mpsc::channel(16);
    let waiter = |address| SelectionDeferralWaiterConfig {
        peer: peer_v4(address).into(),
        families: vec![VPN, RTC],
    };
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_secs(120),
            waiters: vec![waiter(HELPER), waiter(OTHER)],
        });
    let mut helper_rx = connect(
        &mut manager,
        HELPER,
        HELPER_SESSION,
        &[VPN, RTC],
        &[VPN, RTC],
    );
    let _other_rx = connect(&mut manager, OTHER, OTHER_SESSION, &[VPN, RTC], &[VPN, RTC]);
    interest(&mut manager, HELPER, HELPER_SESSION);
    eor(&mut manager, HELPER, HELPER_SESSION, VPN);
    eor(&mut manager, OTHER, OTHER_SESSION, VPN);
    assert!(!manager.selection_convergence_held(VPN));
    assert!(manager.selection_deferred(RTC));

    let before_cap = crate::manager::RTC_EOR_HOLD_CAP
        .checked_sub(Duration::from_secs(1))
        .unwrap();
    tokio::time::advance(before_cap).await;
    manager.expire_eor_holds(tokio::time::Instant::now());
    assert_eq!(vpn_output(&mut helper_rx), (vec![], 0));
    tokio::time::advance(Duration::from_secs(1)).await;
    manager.expire_eor_holds(tokio::time::Instant::now());
    assert_eq!(vpn_output(&mut helper_rx), (vec![], 1));
    assert!(!manager.eor.rt_membership_held(peer_v4(HELPER)));
}
