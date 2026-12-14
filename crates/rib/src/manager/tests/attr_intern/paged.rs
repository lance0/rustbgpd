//! Count actual retain visits between physical polls of the RIB future.
use std::cell::Cell;
use std::future::{Future, poll_fn};
use std::task::Poll;

use super::super::{inbound_overtake, lifecycle::test_routes_received};
use super::*;
use crate::attr_intern::GC_VISITS;
use crate::fast_hash::{SHARD_SPLIT_AT, SHARDS};

fn attrs(i: u32) -> Arc<AttrSet> {
    AttrSet::new(vec![PathAttribute::Med(i)])
}

pub(in crate::manager::tests) fn populate(manager: &mut RibManager, n: u32) -> Vec<Arc<AttrSet>> {
    (0..n)
        .map(|i| {
            let mut set = attrs(i);
            manager.attr_intern.intern(&mut set);
            set
        })
        .collect()
}

fn fixture(n: u32) -> (RibManager, Vec<Arc<AttrSet>>) {
    let mut manager = RibManager::new(
        mpsc::channel(1).1,
        dummy_query_rx(),
        None,
        None,
        BgpMetrics::new(),
    );
    let held = populate(&mut manager, n);
    (manager, held)
}

#[derive(Debug, Clone, Copy)]
enum Trigger {
    Limit,
    Deadline,
    Departure,
    Busy,
}

async fn poll_round(n: u32, trigger: Trigger) {
    thread_local! { static ROWS: Cell<usize> = const { Cell::new(0) }; }
    let addr = inbound_overtake::source(0);
    let peer = peer_v4(addr);
    let (tx, mut manager, _, _wires) = inbound_overtake::wired_fleet(
        1,
        if matches!(trigger, Trigger::Departure) {
            8
        } else {
            0
        },
    );
    let input = |count: u32| {
        test_routes_received(
            peer,
            (0..count)
                .map(|i| make_route(inbound_overtake::prefix(i), addr))
                .collect(),
        )
    };
    let mut held = populate(&mut manager, n);
    held.truncate(held.len() - 4096);
    match trigger {
        Trigger::Limit => {
            manager.handle_update(input(1));
            drain_route_chunks(&mut manager);
            manager.defer_attr_gc(ATTR_INTERN_GC_DISPLACED_LIMIT - 1);
            let mut replacement = make_route(inbound_overtake::prefix(0), addr);
            replacement.attributes = attrs(n);
            tx.try_send(test_routes_received(peer, vec![replacement]))
                .unwrap();
        }
        Trigger::Deadline => manager.defer_attr_gc(1),
        Trigger::Departure => {
            manager.handle_update(input(2048));
            drain_route_chunks(&mut manager);
            manager.handle_update(RibUpdate::PeerDown {
                peer,
                session_id: 0,
            });
            assert!(manager.source_departure.is_some());
        }
        Trigger::Busy => {
            manager.handle_update(input(
                u32::try_from(ROUTES_RECEIVED_CHUNK_SIZE * 2 * SHARDS).unwrap(),
            ));
            manager.defer_attr_gc(ATTR_INTERN_GC_DISPLACED_LIMIT);
        }
    }
    manager.actor_turn_check = Some(|m| ROWS.set(m.loc_rib.len()));
    let metrics = manager.metrics.clone();
    let mut actor = Box::pin(manager.run_actor());
    let mut pages = 0;
    let mut total = 0;
    let mut last = None;
    for poll in 0..2 * SHARDS + 32 {
        GC_VISITS.set(0);
        assert!(
            poll_fn(|cx| Poll::Ready(actor.as_mut().poll(cx)))
                .await
                .is_pending()
        );
        let visits = GC_VISITS.get();
        assert!(
            visits <= n as usize / 8 + 256,
            "{trigger:?} n={n} poll {poll}: {visits} visits"
        );
        if visits != 0 {
            if matches!(trigger, Trigger::Busy) {
                let rows = ROWS.get();
                assert!(
                    last.is_none_or(|prev| rows > prev),
                    "no chunk between pages at {rows} rows"
                );
                assert!(poll < 2 * SHARDS, "sweep delayed to poll {poll}");
                last = Some(rows);
            }
            total += visits;
            pages += 1;
            if pages == SHARDS {
                break;
            }
        }
        if poll == 0 && matches!(trigger, Trigger::Deadline) {
            tokio::time::advance(ATTR_INTERN_GC_INTERVAL).await;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(pages, SHARDS, "{trigger:?}: incomplete sweep");
    assert!(total >= n as usize, "{trigger:?}: only {total} visits");
    let gauge = gauge_metric_value(&metrics, "bgp_rib_attr_intern_global_size", &[]);
    assert!(
        (f64::from(n - 4096)..=f64::from(n - 4096 + 2)).contains(&gauge),
        "{trigger:?}: {gauge}"
    );
}

#[tokio::test(start_paused = true)]
async fn one_page_per_poll_on_displacement_limit() {
    for n in [64_000, 256_000] {
        poll_round(n, Trigger::Limit).await;
    }
}

#[tokio::test(start_paused = true)]
async fn one_page_per_poll_on_idle_deadline() {
    for n in [64_000, 256_000] {
        poll_round(n, Trigger::Deadline).await;
    }
}

#[tokio::test(start_paused = true)]
async fn one_page_per_poll_after_paced_departure() {
    for n in [64_000, 256_000] {
        poll_round(n, Trigger::Departure).await;
    }
}

#[tokio::test(start_paused = true)]
async fn pending_chunks_and_pages_alternate() {
    poll_round(64_000, Trigger::Busy).await;
}

#[tokio::test(start_paused = true)]
async fn deaths_in_visited_shards_are_collected_after_quiet() {
    let (mut m, mut held) = fixture(64_000);
    m.begin_peer_attribute_gc_round();
    for _ in 0..SHARDS / 2 {
        m.gc_attr_intern_on_timer();
    }
    held.truncate(63_800);
    m.defer_attr_gc(200);
    for _ in 0..SHARDS / 2 {
        m.gc_attr_intern_on_timer();
    }
    assert!(
        m.attr_intern.len() > held.len(),
        "fixture missed earlier shards"
    );
    tokio::time::advance(ATTR_INTERN_GC_INTERVAL).await;
    for _ in 0..SHARDS {
        if m.attr_intern_gc_deadline
            .is_none_or(|at| at > tokio::time::Instant::now())
        {
            break;
        }
        m.gc_attr_intern_on_timer();
    }
    assert_eq!(m.attr_intern.len(), held.len());
    assert!(m.attr_intern_gc_deadline.is_none());
}

#[test]
fn a_large_batch_costs_at_most_two_rounds() {
    let (mut m, mut held) = fixture(128_000);
    held.truncate(28_000);
    m.defer_attr_gc(100_000);
    for _ in 0..2 * SHARDS {
        if m.attr_intern_gc_deadline.is_none() {
            break;
        }
        m.gc_attr_intern_on_timer();
    }
    assert_eq!(m.attr_intern.len(), held.len());
    assert!(
        m.attr_intern_gc_deadline.is_none(),
        "still due after two rounds"
    );
}

#[test]
fn repeated_departures_do_not_starve_the_last_shard() {
    let (mut m, mut held) = fixture(64_000);
    held.truncate(32_000);
    for _ in 0..SHARDS {
        m.begin_peer_attribute_gc_round();
        m.gc_attr_intern_on_timer();
    }
    assert_eq!(m.attr_intern.len(), held.len());
    drop(held);
    for _ in 0..SHARDS {
        assert!(m.attr_intern_gc_deadline.is_some());
        m.gc_attr_intern_on_timer();
    }
    assert!(m.attr_intern.is_empty());
    assert!(m.attr_intern_gc_deadline.is_none());
}

#[test]
fn split_before_first_page_keeps_revived_sets_and_removes_dead_ones() {
    let (mut m, held) = fixture(u32::try_from(SHARD_SPLIT_AT).unwrap());
    assert!(!m.attr_intern.gc_split());
    m.defer_attr_gc(1);
    assert!(m.attr_intern_gc_deadline.is_some());
    drop(held);
    let mut extra = attrs(99_999);
    m.attr_intern.intern(&mut extra);
    assert!(m.attr_intern.gc_split());
    m.gc_attr_intern_on_timer();
    let mut revived = (0..128)
        .map(attrs)
        .find(|set| m.attr_intern.get(set).is_some())
        .unwrap();
    let original = Arc::downgrade(&m.attr_intern.get(&revived).unwrap());
    m.attr_intern.intern(&mut revived);
    assert!(original.ptr_eq(&Arc::downgrade(&revived)));
    for _ in 1..SHARDS {
        m.gc_attr_intern_on_timer();
    }
    assert_eq!(m.attr_intern.len(), 2);
    for set in [revived, extra] {
        assert!(Arc::ptr_eq(&set, &m.attr_intern.get(&set).unwrap()));
    }
}

#[test]
fn quiet_round_matches_a_full_sweep_after_churn() {
    const N: u32 = 24_000;
    for mut seed in [37_u32, 123, 451, 997] {
        let (mut paged, first) = fixture(N);
        let (mut full, second) = fixture(N);
        let mut live: Vec<_> = first.into_iter().zip(second).map(Some).collect();
        paged.begin_peer_attribute_gc_round();
        for _ in 0..SHARDS {
            for _ in 0..512 {
                seed ^= seed << 13;
                seed ^= seed >> 17;
                seed ^= seed << 5;
                let i = seed % N;
                let slot = &mut live[i as usize];
                if slot.take().is_some() {
                    paged.defer_attr_gc(1);
                } else {
                    let (mut x, mut y) = (attrs(i), attrs(i));
                    paged.attr_intern.intern(&mut x);
                    full.attr_intern.intern(&mut y);
                    *slot = Some((x, y));
                }
            }
            paged.gc_attr_intern_on_timer();
        }
        for _ in 0..SHARDS {
            if paged.attr_intern_gc_deadline.is_none() {
                break;
            }
            paged.gc_attr_intern_on_timer();
        }
        full.gc_attr_intern();
        for i in 0..N {
            let key = attrs(i);
            assert_eq!(
                paged.attr_intern.get(&key),
                full.attr_intern.get(&key),
                "set {i}"
            );
        }
    }
}
