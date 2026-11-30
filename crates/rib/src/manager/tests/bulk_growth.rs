//! Count existing route-index entries moved or rehashed in a physical actor poll.
use super::lifecycle::test_peer_up;
use super::timer_cutoffs::received;
use super::*;
use crate::test_support::{ANNOUNCER_MOVES, DENIAL_REHASHED, WINNER_MOVES};
use rustbgpd_policy::{Policy, PolicyAction, PolicyChain};
use std::future::Future;
use std::task::{Context, Waker};

const SOURCE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

#[derive(Debug, Clone, Copy)]
enum Layout {
    Clustered,
    Scattered,
}

fn host_routes(first: usize, count: usize, layout: Layout) -> Vec<Route> {
    (first..first + count)
        .map(|row| {
            let row = u32::try_from(row).unwrap();
            let idx = match layout {
                Layout::Clustered => row,
                Layout::Scattered => row.wrapping_mul(0x9e_3779) & 0x0f_ffff,
            };
            let host = Ipv4Addr::from(0x1400_0000 + (idx << 8));
            make_route(Ipv4Prefix::new(host, 24), SOURCE)
        })
        .collect()
}

fn work() -> [usize; 3] {
    [
        ANNOUNCER_MOVES.get(),
        WINNER_MOVES.get(),
        DENIAL_REHASHED.get(),
    ]
}

fn fixture(
    members: u8,
) -> (
    mpsc::Sender<RibUpdate>,
    RibManager,
    Vec<mpsc::Receiver<OutboundRouteUpdate>>,
) {
    let (tx, rx) = mpsc::channel(32);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let mut channels = Vec::new();
    for member in 0..=members + 2 {
        let address = if member == 0 {
            SOURCE
        } else {
            Ipv4Addr::new(192, 0, 2, member + 1)
        };
        let (out, receiver) = mpsc::channel(1024);
        let mut up = test_peer_up(peer_v4(address), 1, out);
        if member > members {
            let RibUpdate::PeerUp { export_policy, .. } = &mut up else {
                unreachable!()
            };
            let mut deny = super::update_groups::deny_statement(Ipv4Prefix::new(
                Ipv4Addr::UNSPECIFIED,
                u8::from(member != members + 1),
            ));
            deny.le = Some(32);
            *export_policy = Some(PolicyChain::new(vec![Policy {
                entries: vec![deny],
                default_action: PolicyAction::Permit,
            }]));
        }
        manager.handle_update(up);
        channels.push(receiver);
    }
    (tx, manager, channels)
}

async fn batch(members: u8, resident: usize, incoming: usize, layout: Layout) -> [usize; 3] {
    let (tx, manager, mut channels) = fixture(members);
    let mut actor = Box::pin(manager.run());
    let mut measure = async |first, count| {
        tx.try_send(received(SOURCE, 1, host_routes(first, count, layout)))
            .unwrap();
        let (reply, mut barrier) = oneshot::channel();
        tx.try_send(RibUpdate::QueryLocRibCount { reply }).unwrap();
        let mut peak = [0; 3];
        for _ in 0..512 {
            tokio::task::yield_now().await;
            let before = work();
            assert!(
                actor
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
            let after = work();
            for i in 0..3 {
                peak[i] = peak[i].max(after[i] - before[i]);
            }
            for channel in &mut channels {
                while channel.try_recv().is_ok() {}
            }
            if let Ok(rows) = barrier.try_recv() {
                assert_eq!(rows, first + count);
                return peak;
            }
        }
        panic!("actor count barrier did not complete for {first}+{count}");
    };
    // Settle each ordinary update and flush group staging before measuring the next.
    for first in (0..resident).step_by(900) {
        measure(first, (resident - first).min(900)).await;
    }
    measure(resident, incoming).await
}

#[tokio::test]
async fn bulk_index_inserts_bound_resident_rehash_work() {
    let mut failures = Vec::new();
    for members in [8, 32] {
        for capacity in [896, 3584] {
            let steady = batch(members, capacity - 16, 8, Layout::Clustered).await;
            let growth = batch(members, capacity, 8, Layout::Clustered).await;
            eprintln!(
                "members={members} resident={capacity} rows=8 [announcer moves, winner moves, denial rehashes] steady={steady:?} growth={growth:?}"
            );
            assert_eq!(steady[1..], [0, 0]);
            if growth[0] > steady[0] + 8 || growth[1] > 8 || growth[2] > 16 {
                failures.push((members, capacity, growth));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "revisited resident keys in one actor poll: {failures:?}"
    );
}

#[tokio::test]
#[ignore = "large physical work-count receipt"]
async fn indexed_bulk_post_split_actor_counts() {
    let mut failures = Vec::new();
    for (members, resident) in [
        (8, 56_600),
        (32, 56_600),
        (8, 113_900),
        (32, 113_900),
        (8, 458_001),
    ] {
        let growth = batch(members, resident, 900, Layout::Clustered).await;
        eprintln!(
            "members={members} resident={resident} rows=900 [announcer moves, winner moves, denial rehashes] growth={growth:?}"
        );
        if growth[0] > 900 * 4 || growth[1] > 900 || growth[2] > 1800 {
            failures.push((members, resident, growth));
        }
    }
    assert!(failures.is_empty(), "resident index work: {failures:?}");
}

#[tokio::test]
#[ignore = "large physical work-count receipt"]
async fn scattered_bulk_indices_do_bounded_work_at_both_fleet_sizes() {
    for members in [8, 32] {
        for resident in [56_600, 113_900] {
            let measured = batch(members, resident, 900, Layout::Scattered).await;
            eprintln!(
                "scattered members={members} resident={resident} rows=900 moves={measured:?}"
            );
            let page = crate::prefix_pages::PAGE_SIZE;
            assert!(measured[0] <= 900 * 2 * page && measured[1] <= 900 * 2 * page);
            assert_eq!(measured[2], 0);
        }
    }
}

// This observes the final addresses of every resident payload, including
// B-tree node splits in the directory, outside the measured actor turn.
fn addresses(manager: &RibManager, prefixes: &[Prefix]) -> Vec<[usize; 4]> {
    prefixes
        .iter()
        .map(|key| {
            let announce = manager.unicast_prefix_peers.prefixes.get(key).unwrap();
            let best = manager.loc_rib.get(key).unwrap();
            let mut denials = manager
                .group_ribs
                .iter()
                .filter_map(|(id, g)| g.denial_address(key).map(|addr| (*id, addr)))
                .collect::<Vec<_>>();
            denials.sort_unstable();
            assert_eq!(denials.len(), 2);
            [
                std::ptr::from_ref(announce).addr(),
                std::ptr::from_ref(best).addr(),
                denials[0].1,
                denials[1].1,
            ]
        })
        .collect()
}

fn movements(before: &[[usize; 4]], after: &[[usize; 4]]) -> [usize; 4] {
    assert_eq!(before.len(), after.len());
    std::array::from_fn(|i| {
        before
            .iter()
            .zip(after)
            .filter(|(a, b)| a[i] != b[i])
            .count()
    })
}

// Compare addresses around an ordinary public-channel UPDATE. This counts
// distinct incumbents ending at a new address, including ordered-node moves.
// It cannot see a value moving twice and ending up at its original address.
#[tokio::test]
#[ignore = "large physical work-count receipt"]
async fn actual_bulk_growth_changes_only_local_incumbent_addresses() {
    for layout in [Layout::Clustered, Layout::Scattered] {
        for members in [8, 32] {
            for resident in [56_600, 113_900] {
                let (tx, mut manager, mut channels) = fixture(members);
                let mut keys = Vec::with_capacity(resident);
                for start in (0..resident).step_by(900) {
                    let rows = host_routes(start, (resident - start).min(900), layout);
                    keys.extend(rows.iter().map(|row| row.prefix));
                    manager.handle_update(received(SOURCE, 1, rows));
                    drain_route_chunks(&mut manager);
                    for channel in &mut channels {
                        while channel.try_recv().is_ok() {}
                    }
                }
                let before = addresses(&manager, &keys);
                tx.try_send(received(SOURCE, 1, host_routes(resident, 900, layout)))
                    .unwrap();
                let (reply, barrier) = oneshot::channel();
                tx.try_send(RibUpdate::QueryLocRibCount { reply }).unwrap();
                drop(tx);
                let manager = Box::pin(manager.run_actor()).await;
                assert_eq!(barrier.await.unwrap(), resident + 900);
                let moved = movements(&before, &addresses(&manager, &keys));
                eprintln!(
                    "{layout:?} members={members} resident={resident} rows=900 changed incumbent addresses [announcer, winner, denial1, denial2]={moved:?}"
                );
                assert!(
                    moved.iter().all(|&n| n < resident / 2),
                    "moved {moved:?} of {resident} incumbents"
                );
            }
        }
    }
}

#[tokio::test]
async fn sparse_singletons_promote_only_the_touched_pages() {
    let count = 3584;
    let rows: Vec<_> = (0..count)
        .map(|i| {
            make_route(
                Ipv4Prefix::new(Ipv4Addr::from(0x1400_0000 + ((i * 128) << 8)), 24),
                SOURCE,
            )
        })
        .collect();
    let keys: Vec<_> = rows.iter().map(|r| r.prefix).collect();
    let (tx, mut manager, _receivers) = fixture(8);
    for chunk in rows.chunks(900) {
        manager.handle_update(received(SOURCE, 1, chunk.to_vec()));
        drain_route_chunks(&mut manager);
    }
    let before = addresses(&manager, &keys);
    let fresh = (0..8)
        .map(|i| {
            make_route(
                Ipv4Prefix::new(Ipv4Addr::from(0x1400_0000 + ((i * 128 + 1) << 8)), 24),
                SOURCE,
            )
        })
        .collect();
    tx.try_send(received(SOURCE, 1, fresh)).unwrap();
    let (reply, barrier) = oneshot::channel();
    tx.try_send(RibUpdate::QueryLocRibCount { reply }).unwrap();
    drop(tx);
    let manager = Box::pin(manager.run_actor()).await;
    assert_eq!(barrier.await.unwrap(), keys.len() + 8);
    let after = addresses(&manager, &keys);
    let moved = movements(&before, &after);
    eprintln!(
        "3584 singleton pages, eight second-key inserts, surviving addresses changed [announcer, winner, denial1, denial2]: {moved:?}"
    );
    assert_eq!(&moved[..2], &[8, 8]);
    // Only a bounded number of resident denial rows can move in B-tree nodes.
    assert!(moved[2..].iter().all(|&n| n < 8 * 64));

    let mut manager = manager;
    let (tx, rx) = mpsc::channel(4);
    manager.rx = rx;
    let fresh = (0..64)
        .map(|i| {
            make_route(
                Ipv4Prefix::new(Ipv4Addr::from(0x1400_0000 + ((i * 128 + 64) << 8)), 24),
                SOURCE,
            )
        })
        .collect();
    tx.try_send(received(SOURCE, 1, fresh)).unwrap();
    let (reply, barrier) = oneshot::channel();
    tx.try_send(RibUpdate::QueryLocRibCount { reply }).unwrap();
    drop(tx);
    let manager = Box::pin(manager.run_actor()).await;
    assert_eq!(barrier.await.unwrap(), keys.len() + 72);
    let directory = movements(&after, &addresses(&manager, &keys));
    eprintln!("64 fresh sparse directory keys, resident addresses changed: {directory:?}");
    assert!(directory.iter().all(|&m| m > 0 && m < 64 * 16));
}
