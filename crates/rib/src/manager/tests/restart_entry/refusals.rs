//! A departure drops the refusals of the routes it withdraws, a bounded part
//! of them in each turn.

use super::super::selection_deferral_dirty_rtbh::{WAITER, manager_with_dormant_waiter};
use super::pages::Driven;
use super::*;
use crate::manager::ROUTES_RECEIVED_CHUNK_SIZE as PAGE;
use crate::manager::source_departure::QUIET_PAGE_RECEIVER_KEYS;
use crate::update::ExactExportKey;
use std::sync::atomic::{AtomicUsize, Ordering};

/// The backup source also announces the first rows, so their refusals stay.
const BACKED: u32 = 4;

/// Most refusal entries read in one poll by a departure of `count` rows, of
/// which every client refused the first `refused`. With `live` the clients
/// refused as many routes of another source instead, which all stay.
async fn departure_reads(
    receives: Receives,
    grouped: bool,
    live: bool,
    clients: u32,
    refused: u32,
    count: u32,
) -> usize {
    let mut manager = new_manager();
    let keys: HashSet<_> = (0..refused)
        .flat_map(|row| (0..=2).map(move |id| ExactExportKey::Unicast(Prefix::V4(prefix(row)), id)))
        .collect();
    let mut out = Vec::new();
    for index in 0..clients {
        let encoder = MockExactExportEncoder::accepting(41);
        encoder.set_profile(41, keys.clone());
        manager.handle_update(RibUpdate::SetPeerExportEncoder {
            peer: peer_v4(client(index)),
            session_id: 1,
            encoder,
        });
        let (tx, rx) = mpsc::channel(4096);
        let mut up = peer_up(client(index), 1, receives, tx);
        let RibUpdate::PeerUp { export_policy, .. } = &mut up else {
            unreachable!()
        };
        // Half of the clients have a private table, or none.
        *export_policy =
            (!grouped && index % 2 == 0).then(super::update_groups::peer_context_chain);
        manager.handle_update(up);
        out.push(rx);
    }
    let (stay, first) = if live { (count, count) } else { (BACKED, 0) };
    announce(&mut manager, OTHER, rows(OTHER, stay, 50));
    let leaving = rows(SOURCE, first + count, 100).split_off(first as usize);
    announce(&mut manager, SOURCE, leaving);
    for index in 0..clients {
        let refusals = &manager.peer_unexportable[&peer_v4(client(index))];
        assert!(refusals.len() >= refused as usize, "{}", refusals.len());
    }
    let reads = Arc::new(AtomicUsize::new(0));
    manager.replacement_readiness_test_hook = Some(Arc::new({
        let reads = Arc::clone(&reads);
        move |stage| {
            let read = usize::from(stage == "exact_rejection_retirement");
            reads.fetch_add(read, Ordering::Relaxed);
        }
    }));
    let (tx, mut driven) = Driven::new(manager);
    tx.try_send(RibUpdate::PeerDown {
        peer: peer_v4(SOURCE),
        session_id: 1,
    })
    .unwrap();
    drop(tx);
    let mut peak = 0;
    while driven.end.is_none() {
        driven.poll().await;
        peak = peak.max(reads.swap(0, Ordering::Relaxed));
    }
    let manager = driven.end.unwrap();
    assert_eq!(manager.loc_rib.len(), stay as usize);
    for index in 0..clients {
        let left: BTreeSet<_> = manager.peer_unexportable[&peer_v4(client(index))]
            .iter()
            .map(|key| match key {
                ExactExportKey::Unicast(prefix, _) => *prefix,
                other => panic!("{other:?}"),
            })
            .collect();
        let kept: BTreeSet<_> = (0..stay.min(refused))
            .map(|row| Prefix::V4(prefix(row)))
            .collect();
        assert_eq!(left, kept, "client {index}");
        while let Ok(update) = out[index as usize].try_recv().map(delivered) {
            for (gone, _) in update.unicast_withdrawals() {
                assert!(
                    (first.max(refused)..first + count).any(|row| Prefix::V4(prefix(row)) == *gone)
                );
            }
        }
    }
    peak
}

/// No turn of a departure reads more of the clients' refusals than a small
/// multiple of the page size, or the lookups that one page may cost if its
/// clients share a table, however many routes were refused.
#[tokio::test(start_paused = true)]
async fn a_departure_reads_a_bounded_part_of_the_refusals_in_each_turn() {
    let mut read = Vec::new();
    for (receives, grouped, live) in [
        (Receives::Winner, true, false),
        (Receives::Winner, true, true),
        (Receives::Winner, false, false),
        (Receives::AddPath, false, false),
    ] {
        // Clients with a private table: a few times the page size.
        let limit = if grouped {
            QUIET_PAGE_RECEIVER_KEYS
        } else {
            5 * PAGE
        };
        for (clients, refused, count) in [(32, 300, 2048), (32, 4096, 4096)] {
            let peak = departure_reads(receives, grouped, live, clients, refused, count).await;
            read.push((
                receives, grouped, live, clients, refused, count, peak, limit,
            ));
        }
    }
    assert!(
        read.iter().all(|(.., peak, limit)| peak <= limit),
        "(receives, grouped, live, clients, refused, rows, most in one turn, allowed): {read:?}"
    );
}

/// The pages look up no refusals if a neighbor's many paths make that dearer
/// than a page allows, or if a selection hold keeps prefixes off the pages.
/// The turns after the last page then prune whole sets.
#[tokio::test(start_paused = true)]
async fn refusals_that_pages_cannot_look_up_are_pruned_after_the_last_page() {
    for (path_id, hold, looked_up) in [(1, false, true), (5000, false, false), (1, true, false)] {
        let mut manager = manager_with_dormant_waiter();
        let _out = join(&mut manager, 0, Receives::Winner);
        let _other = join(&mut manager, 1, Receives::Winner);
        // A hold from the start leaves the IPv4 prefixes without a best route.
        if hold {
            arm_selection_waiter(&mut manager, peer_v4(WAITER), &[(Afi::Ipv4, Safi::Unicast)]);
        }
        assert_eq!(manager.selection_deferred_any(), hold);
        let v6 = (0..200).map(|row| {
            let net = Ipv6Addr::new(0x2001, 0xdb8, row, 0, 0, 0, 0, 0);
            make_v6_route(Ipv6Prefix::new(net, 48), "2001:db8::1".parse().unwrap())
        });
        let v6 = v6.map(|route| Route {
            peer: peer_v4(SOURCE),
            ..route
        });
        let routes = rows(SOURCE, 4096, 100).into_iter().chain(v6);
        announce(&mut manager, SOURCE, routes.collect());
        for index in 0..2 {
            for row in 0..2048 {
                let key = ExactExportKey::Unicast(Prefix::V4(prefix(row)), path_id);
                manager.set_exact_export_rejection(peer_v4(client(index)), key, true);
            }
        }
        manager.handle_update(RibUpdate::PeerDown {
            peer: peer_v4(SOURCE),
            session_id: 1,
        });
        let work = manager.source_departure.as_ref().expect("paged departure");
        assert_eq!(!work.refusals.looked_up.is_empty(), looked_up);
        drain_source_departure(&mut manager);
        assert!(manager.peer_unexportable.is_empty());
    }
}

/// A teardown whose prefixes are all held starts no departure, so it ends the
/// refusals itself.
#[tokio::test(start_paused = true)]
async fn a_teardown_without_a_departure_ends_the_refusals() {
    let mut manager = manager_with_dormant_waiter();
    let _out = join(&mut manager, 0, Receives::Winner);
    arm_selection_waiter(&mut manager, peer_v4(WAITER), &[(Afi::Ipv4, Safi::Unicast)]);
    announce(&mut manager, SOURCE, rows(SOURCE, 512, 100));
    for row in 0..512 {
        let key = ExactExportKey::Unicast(Prefix::V4(prefix(row)), 0);
        manager.set_exact_export_rejection(peer_v4(client(0)), key, true);
    }
    manager.peer_down_teardown_inner(peer_v4(SOURCE), true);
    let delivers = (manager.source_departure.as_ref()).is_some_and(|work| !work.private_only);
    assert!(!delivers);
    assert!(manager.peer_unexportable.is_empty());
}

/// A departure also ends the refusals of the source's other families, for a
/// client with few refusals and one with more than a turn reads.
#[tokio::test(start_paused = true)]
async fn a_departure_ends_the_refusals_of_every_family() {
    let mut manager = new_manager();
    let _out: Vec<_> = (0..8)
        .map(|index| join(&mut manager, index, Receives::Winner))
        .collect();
    let kept: Vec<_> = (0..1500)
        .map(|row| ExactExportKey::Unicast(Prefix::V4(prefix(100_000 + row)), 0))
        .collect();
    let others = (0..1500).map(|row| make_route(prefix(100_000 + row), OTHER));
    announce(&mut manager, OTHER, others.collect());
    register_test_peer(&mut manager, peer_v4(SOURCE), 1);
    let flowspec = make_flowspec_route(SOURCE);
    let evpn = make_evpn_imet(SOURCE, 7);
    let ended = [
        ExactExportKey::FlowSpec(flowspec.selection_key()),
        ExactExportKey::Evpn(evpn.key()),
        ExactExportKey::Unicast(Prefix::V4(prefix(3)), 0),
    ];
    let mut update = received(SOURCE, 1, rows(SOURCE, 4096, 100));
    let RibUpdate::RoutesReceived {
        flowspec_announced,
        evpn_announced,
        ..
    } = &mut update
    else {
        unreachable!()
    };
    flowspec_announced.push(flowspec);
    evpn_announced.push(evpn);
    manager.handle_update(update);
    drain_route_chunks(&mut manager);
    for (index, kept) in [&kept[..], &kept[..5]].into_iter().enumerate() {
        for key in kept.iter().chain(&ended) {
            let client = peer_v4(client(u32::try_from(index).unwrap()));
            manager.set_exact_export_rejection(client, key.clone(), true);
        }
    }
    manager.handle_update(RibUpdate::PeerDown {
        peer: peer_v4(SOURCE),
        session_id: 1,
    });
    assert!(manager.source_departure.is_some());
    drain_source_departure(&mut manager);
    for (index, kept) in [&kept[..], &kept[..5]].into_iter().enumerate() {
        let client = peer_v4(client(u32::try_from(index).unwrap()));
        let left: HashSet<_> = kept.iter().cloned().collect();
        assert_eq!(manager.peer_unexportable[&client], left);
    }
}
