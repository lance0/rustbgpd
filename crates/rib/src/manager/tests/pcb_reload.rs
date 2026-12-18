//! Count full walks, including the paced handback, and check every receiver's winner.
use super::lifecycle::{test_peer_up, test_routes_received};
use super::update_groups::{batch_replacements, community_chain, finish_paced_replacements};
use super::*;

const RS: u32 = 64512;
const OLD: u32 = 0xfde8_000b;
const NEW: u32 = 0xfde8_000c;
const WIN: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const ALT: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);

fn prefix(i: u16) -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::from(0x0a00_0000 + u32::from(i)), 32)
}

fn reload(k: u8, rows: u16, tagged: Ipv4Addr, suppress: Option<u32>) -> (usize, usize) {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let mut members = Vec::new();
    let mut feeds = Vec::new();
    for i in 1..=k {
        let peer = peer_v4(Ipv4Addr::new(198, 51, 100, i));
        manager.handle_update(RibUpdate::SetPeerRsControl {
            peer,
            session_id: 1,
            rs_control_asn: Some(RS),
        });
        let (out, rx) = mpsc::channel(64);
        let mut up = test_peer_up(peer, 1, out);
        let RibUpdate::PeerUp {
            export_policy,
            peer_asn,
            per_client_best,
            ..
        } = &mut up
        else {
            unreachable!()
        };
        *peer_asn = 64600 + u32::from(i);
        *export_policy = Some(community_chain(OLD));
        *per_client_best = true;
        manager.handle_update(up);
        members.push(peer);
        feeds.push(rx);
    }
    for (src, lp) in [(WIN, 200), (ALT, 100)] {
        register_test_peer(&mut manager, peer_v4(src), 0);
        let routes = (0..rows)
            .map(|i| {
                let mut route = make_route_with_lp(prefix(i), src, lp);
                if src == tagged
                    && i % 10 < 7
                    && let Some(target) = suppress
                {
                    AttrSet::edit(&mut route.attributes, |attrs| {
                        attrs.push(PathAttribute::Communities(vec![target]));
                    });
                }
                route
            })
            .collect();
        manager.handle_update(test_routes_received(peer_v4(src), routes));
        drain_route_chunks(&mut manager);
        for rx in &mut feeds {
            while rx.try_recv().map(delivered).is_ok() {}
        }
    }
    assert!(manager.dirty_peers.is_empty());
    let policy = community_chain(NEW);
    let (reply, mut response) = oneshot::channel();
    let command = RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
        replacements: batch_replacements(&members, &policy),
        reply,
    };
    let exceptions = match suppress {
        None => 0,
        Some(_) if tagged == ALT => members.len(),
        Some(RS) => members.len(),
        Some(_) => 1,
    };
    let builds = || {
        crate::manager::slice_timing::group_work()
            .get("synchronous_group_builds")
            .copied()
            .unwrap_or_default()
    };
    let before = builds();
    let ((), work) = grouped_move_work::measured(|| {
        manager.handle_update(command);
        let pending = response.try_recv().unwrap().unwrap();
        while manager.optional_destination_retirement_active() {
            manager.advance_optional_destination_retirement();
        }
        assert_eq!(pending, members[..exceptions]);
        finish_paced_replacements(&mut manager, pending, &policy);
    });
    assert_eq!(
        manager
            .policy_transition_stats
            .batched_authoritative_shared_members,
        members.len() - exceptions
    );
    assert!(manager.dirty_peers.is_empty());
    if tagged == ALT {
        assert_eq!(builds() - before, 1, "build only on the paced walk");
    }
    check_winners(&mut feeds, rows, if tagged == ALT { 0 } else { exceptions });
    (
        work.total("baseline table rows"),
        work.total("resync table rows"),
    )
}

fn check_winners(feeds: &mut [mpsc::Receiver<OutboundRouteUpdate>], rows: u16, exceptions: usize) {
    for (ix, rx) in feeds.iter_mut().enumerate() {
        let mut received = HashMap::new();
        while let Ok(update) = rx.try_recv().map(delivered) {
            assert_eq!(update.unicast_withdrawals().count(), 0);
            for (j, route) in update.announce.iter().enumerate() {
                if update.announces(j) {
                    assert!(route.communities().contains(&NEW));
                    assert!(received.insert(route.prefix, route.peer).is_none());
                }
            }
        }
        for i in 0..rows {
            let source = if ix < exceptions && i % 10 < 7 {
                ALT
            } else {
                WIN
            };
            assert_eq!(received[&Prefix::V4(prefix(i))], peer_v4(source));
        }
        assert_eq!(received.len(), usize::from(rows));
    }
}

#[test]
fn only_suppression_targets_walk_the_table() {
    for suppress in [None, Some(64601)] {
        for rows in [1024, 4096] {
            let small = reload(8, rows, WIN, suppress);
            let large = reload(32, rows, WIN, suppress);
            eprintln!("rows={rows} suppress={suppress:?} K8={small:?} K32={large:?}");
            let bound = if suppress.is_some() {
                usize::from(rows)
            } else {
                0
            };
            assert_eq!(small, large);
            assert!(large.0 <= bound && large.1 <= bound);
        }
    }
}

#[test]
fn suppressing_every_winner_keeps_each_clients_alternate() {
    reload(8, 32, WIN, Some(RS));
}

#[test]
fn tagged_runner_up_skips_the_speculative_build() {
    for k in [8, 32] {
        let rows = usize::from(k) * 1024;
        assert_eq!(reload(k, 1024, ALT, Some(64601)), (rows, rows));
    }
}
