//! Read work between physical actor polls, including a cold group's build.
use std::future::{Future, poll_fn};

use super::policy_work::{Build, snapshot};
use super::*;
use crate::loc_rib::REGISTRATION_PAGE_SIZE as PAGE;

const FAMILIES: [(Afi, Safi); 2] = [(Afi::Ipv4, Safi::Unicast), (Afi::Ipv4, Safi::MplsVpn)];
const WORK: &[&str] = &[
    "discovery",
    "group_staged_key",
    "initial_member_replay_visits",
    "initial_member_replay_units",
];

const RTC: (Afi, Safi) = (Afi::Ipv4, Safi::RtConstrain);
const WITH_RTC: [(Afi, Safi); 3] = [FAMILIES[0], FAMILIES[1], RTC];

// Preserve a real per-client filter, without feeding the measured actor a
// membership change or relying on its wall-clock EOR cap.
fn retain_interest(m: &mut RibManager, n: u8) {
    let peer = receiver(n);
    let mut rx = join(m, peer, 0, &WITH_RTC);
    while rx.try_recv().is_ok() {}
    m.handle_update(RibUpdate::RtcRoutesReceived {
        peer,
        session_id: 0,
        announced: vec![make_rtc_rib_route(MEMBER(n), 100, 100)],
        withdrawn: vec![],
    });
    while rx.try_recv().is_ok() {}
    m.handle_update(RibUpdate::PeerGracefulRestart {
        peer,
        session_id: 0,
        restart_time: 120,
        stale_routes_time: 360,
        gr_families: WITH_RTC.to_vec(),
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: vec![],
        llgr_stale_time: 0,
    });
    assert!(m.in_graceful_restart(peer));
}

fn mixed_table(rows: u32, clients: u8, rtc: bool) -> (RibManager, mpsc::Sender<RibUpdate>) {
    let (mut manager, tx, _) = fixture(0);
    manager.initial_member_replays.min_routes = None;
    manager.cluster_id = Some(Ipv4Addr::new(10, 0, 0, 254));
    if rtc {
        for n in 1..=clients {
            retain_interest(&mut manager, n);
        }
    }
    let routes = (0..rows)
        .map(|i| {
            let prefix = Ipv4Prefix::new(Ipv4Addr::from(0x0b00_0000 + i), 32);
            route(Prefix::V4(prefix), SOURCE, 100)
        })
        .collect();
    manager.handle_update(test_routes_received(peer_v4(SOURCE), routes));
    manager.handle_update(RibUpdate::VpnRoutesReceived {
        peer: peer_v4(SOURCE),
        session_id: 0,
        announced: if rtc {
            vec![
                make_vpn_rib_route_with_rts(SOURCE, 35, vec![rt(100)]),
                make_vpn_rib_route_with_rts(SOURCE, 36, vec![rt(200)]),
            ]
        } else {
            vec![make_vpn_rib_route(SOURCE, 35, 100, 120)]
        },
        withdrawn: vec![],
    });
    drain_route_chunks(&mut manager);
    (manager, tx)
}

async fn mixed_polls(rows: u32, clients: u8, rtc: bool) {
    let (manager, tx) = mixed_table(rows, clients, rtc);
    let mut feeds = Vec::new();
    for n in 1..=clients {
        let (out, rx) = mpsc::channel(32);
        let mut up = test_peer_up(receiver(n), 1, out);
        let RibUpdate::PeerUp {
            is_ebgp,
            route_reflector_client,
            sendable_families,
            ..
        } = &mut up
        else {
            unreachable!()
        };
        *is_ebgp = false;
        *route_reflector_client = true;
        *sendable_families = if rtc {
            WITH_RTC.to_vec()
        } else {
            FAMILIES.to_vec()
        };
        tx.try_send(up).unwrap();
        feeds.push((rx, 0, 0, Vec::new(), 0));
    }
    let mut tx = Some(tx);
    let mut actor = Box::pin(manager.run_actor());
    let mut build = Build::default();
    let mut peak = 0;
    let mut lookups = 0;
    poll_fn(|cx| {
        let before = snapshot();
        let result = actor.as_mut().poll(cx);
        let after = snapshot();
        let delta = |name: &str| {
            after.get(name).copied().unwrap_or_default()
                - before.get(name).copied().unwrap_or_default()
        };
        // start_initial_replay_policy's cfg(test) oracle walks every route
        // once per enrollment. Count every lookup outside that assertion.
        let oracle = delta("paged_initial_replays") * rows as usize;
        lookups = lookups.max(delta("adj_rib_out_prefix_lookup") - oracle);
        build.record(&before, after, WORK);
        let mut sent = 0;
        for (rx, uc, vpn, markers, defaults) in &mut feeds {
            while let Ok(u) = rx.try_recv().map(delivered) {
                if rtc {
                    *defaults += u
                        .rtc_announce
                        .iter()
                        .filter(|r| r.nlri.is_default())
                        .count();
                    assert!(u.rtc_announce.is_empty() || markers.is_empty());
                    if !u.vpn_announce.is_empty() {
                        assert_eq!(markers.as_slice(), [RTC]);
                        assert_eq!(u.vpn_announce[0].extended_communities(), [rt(100)]);
                    }
                    if !u.announce.is_empty() {
                        assert_eq!(markers.as_slice(), [RTC, FAMILIES[1]]);
                    }
                }
                sent += u.announce.len();
                *uc += u.announce.len();
                *vpn += u.vpn_announce.len();
                markers.extend_from_slice(&u.end_of_rib);
            }
        }
        peak = peak.max(sent);
        if feeds.iter().all(|f| f.3.len() >= 2 + usize::from(rtc)) && tx.take().is_some() {
            cx.waker().wake_by_ref();
        }
        result
    })
    .await;
    eprintln!(
        "mixed {rows} x {clients}: delivered peak {peak}, rtc={rtc}, work {:?}",
        build.peak
    );
    assert!(peak <= PAGE, "unicast rows in one poll: {peak}");
    assert!(lookups <= 2 * PAGE, "prefix lookups in one poll: {lookups}");
    assert_eq!(build.peak["discovery"], PAGE);
    assert_eq!(build.peak["admitted_proof_visits"], PAGE);
    assert_eq!(build.peak["encoded_rows"], PAGE);
    assert!(build.peak["prefix_walk_keys"] <= 2 * PAGE);
    for (_, uc, vpn, markers, defaults) in feeds {
        assert_eq!((uc, vpn), (rows as usize, 1));
        assert_eq!(defaults, usize::from(rtc));
        if rtc {
            assert_eq!(markers, [RTC, FAMILIES[1], FAMILIES[0]]);
        } else {
            assert_eq!(markers, [FAMILIES[1], FAMILIES[0]]);
        }
    }
    assert_page_work(&build, rows, clients);
}

fn assert_page_work(build: &Build, rows: u32, clients: u8) {
    for stage in WORK {
        assert!(build.peak[stage] <= PAGE, "{stage}: {build:?}");
    }
    assert_eq!(build.peak["initial_member_proof_walk_rows"], PAGE);
    assert_eq!(build.peak["initial_member_replay_units"], PAGE);
    assert_eq!(
        build.total["initial_member_replay_units"],
        rows as usize * usize::from(clients)
    );
    assert!(build.total["discovery"] >= rows as usize);
}

#[tokio::test]
async fn mixed_first_table_bounds_unicast_per_poll() {
    mixed_polls(10_000, 3, false).await;
}

#[tokio::test]
#[ignore = "scale check: more than six million delivered routes"]
async fn mixed_first_table_scale() {
    for rows in [32_000, 128_000] {
        for clients in [8, 32] {
            mixed_polls(rows, clients, false).await;
        }
    }
}

#[tokio::test]
async fn rtc_first_table_bounds_unicast_per_poll() {
    mixed_polls(10_000, 3, true).await;
}

#[tokio::test]
#[ignore = "scale check: more than six million delivered routes"]
async fn rtc_first_table_scale() {
    for rows in [32_000, 128_000] {
        for clients in [8, 32] {
            mixed_polls(rows, clients, true).await;
        }
    }
}

#[tokio::test(start_paused = true)]
async fn strict_empty_vpn_end_waits_for_both_the_snapshot_and_rtc_completion() {
    for cap_first in [false, true] {
        let (mut m, _tx, _) = fixture(1152);
        m.cluster_id = Some(Ipv4Addr::new(10, 0, 0, 254));
        m.initial_member_replays.min_routes = Some(1);
        m.handle_update(RibUpdate::VpnRoutesReceived {
            peer: peer_v4(SOURCE),
            session_id: 0,
            announced: vec![make_vpn_rib_route_with_rts(SOURCE, 1, vec![rt(100)])],
            withdrawn: vec![],
        });
        let peer = receiver(1);
        let mut rx = join(&mut m, peer, 1, &WITH_RTC);
        finish(&mut m);
        assert!(m.is_initial_member_replay(peer));
        let deadline = m.next_eor_hold_deadline().unwrap();
        if cap_first {
            m.expire_eor_holds(deadline);
        }
        let mut ends = vec![];
        let mut unicast = 0;
        let mut default = false;
        for _ in 0..64 {
            m.wake_initial_member_replay();
            m.advance_pending_initial_registration();
            while let Ok(u) = rx.try_recv() {
                assert!(u.vpn_announce.is_empty() && u.vpn_withdraw.is_empty());
                for row in &u.rtc_announce {
                    assert!(row.nlri.is_default() && row.peer == PeerId::LOCAL && !default);
                    default = true;
                }
                if !u.announce.is_empty() {
                    assert!(ends.contains(&RTC));
                    unicast += u.announce.len();
                }
                for &family in &u.end_of_rib {
                    assert!(default);
                    if family == FAMILIES[0] {
                        assert_eq!(unicast, 1152);
                    }
                    if family == FAMILIES[1] {
                        assert!(!m.preparing_initial_replay(peer));
                    }
                    ends.push(family);
                }
            }
            if !m.is_initial_member_replay(peer) {
                break;
            }
        }
        assert!(!m.is_initial_member_replay(peer));
        assert_eq!(m.grouped_vpn_advertised_count(peer), Some(0));
        if cap_first {
            assert_eq!(ends, [RTC, FAMILIES[1], FAMILIES[0]]);
        } else {
            assert_eq!(ends, [RTC, FAMILIES[0]]);
            m.handle_update(RibUpdate::EndOfRib {
                peer,
                session_id: 1,
                afi: RTC.0,
                safi: RTC.1,
            });
            assert_eq!(rx.try_recv().unwrap().end_of_rib, [FAMILIES[1]]);
            m.expire_eor_holds(deadline);
        }
        assert!(rx.try_recv().is_err());
    }
}

// Two riders can alternate in step with two-chunk messages. A VPN turn
// awaiting a batch boundary must not go to the back at every open batch.
#[test]
fn both_mixed_riders_send_vpn_under_continuing_two_chunk_input() {
    let (mut m, _tx, _) = fixture(2_048);
    m.cluster_id = Some(Ipv4Addr::new(10, 0, 0, 254));
    m.initial_member_replays.min_routes = Some(1);
    m.handle_update(RibUpdate::VpnRoutesReceived {
        peer: peer_v4(SOURCE),
        session_id: 0,
        announced: vec![make_vpn6_rib_route_with_rts(SOURCE, 1, vec![rt(1)])],
        withdrawn: vec![],
    });
    let vpn6 = (Afi::Ipv6, Safi::MplsVpn);
    let mut a = join(&mut m, receiver(1), 1, &[DUAL[0], vpn6]);
    finish(&mut m);
    let mut b = join(&mut m, receiver(2), 1, &[DUAL[0], vpn6]);
    assert!(m.is_initial_member_replay(receiver(1)) && m.is_initial_member_replay(receiver(2)));
    let mut seen = [false; 2];
    for turn in 0..32 {
        if !m.process_next_route_chunk() {
            // Only IPv6 unicast changes. Neither member receives those routes.
            let rows = (0..=1024)
                .map(|i| route(prefixes(i)[1], OTHER, 200 + turn))
                .collect();
            m.handle_update(test_routes_received(peer_v4(OTHER), rows));
        }
        m.wake_initial_member_replay();
        m.advance_pending_initial_registration();
        for (n, rx) in [&mut a, &mut b].into_iter().enumerate() {
            while let Ok(u) = rx.try_recv() {
                if !u.vpn_announce.is_empty() {
                    assert!(!seen[n]);
                    assert_eq!(
                        u.vpn_announce[0].key(),
                        make_vpn6_rib_route_with_rts(SOURCE, 1, vec![rt(1)]).key()
                    );
                    assert_eq!(
                        m.grouped_vpn_advertised_lens(receiver(u8::try_from(n + 1).unwrap())),
                        Some([0, 1])
                    );
                }
                if u.end_of_rib.contains(&vpn6) {
                    assert!(!seen[n]);
                    seen[n] = true;
                }
                assert!(u.announce.is_empty() || seen[n]);
            }
        }
        if seen == [true; 2] {
            return;
        }
    }
    panic!("VPN End-of-RIB waits behind two-chunk input: {seen:?}");
}
