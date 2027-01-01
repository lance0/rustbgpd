use std::{net::Ipv4Addr, sync::Arc, time::Instant};

use rustbgpd_telemetry::BgpMetrics;
use rustbgpd_wire::{Ipv4Prefix, MplsLabelEntry, RouteDistinguisher, VpnNlri, VpnPrefix};
use tokio::sync::mpsc;

use super::{NextHopAction, PrivateTables, RegroupBaseline, RibManager, Table, VpnRibRoute};
use crate::loc_rib::REGISTRATION_PAGE_SIZE;
use crate::test_support::make_route;

#[test]
fn regroup_retirement_pages_next_hop_overrides_and_vpn() {
    let page = REGISTRATION_PAGE_SIZE;
    let mut baseline = RegroupBaseline::default();
    let peer = Ipv4Addr::new(192, 0, 2, 1);
    let route = make_route(Ipv4Prefix::new(peer, 32), peer);
    let old = Arc::downgrade(&route.attributes);
    for index in 0..2 * page - 2 {
        let addr = Ipv4Addr::from(0x0a00_0000 + u32::try_from(index).unwrap());
        if index < page {
            let mut unicast = route.clone();
            unicast.prefix = rustbgpd_wire::Prefix::V4(Ipv4Prefix::new(addr, 32));
            let key = (unicast.prefix, 0);
            baseline.unicast.insert(key, unicast);
            baseline
                .next_hop_overrides
                .insert(key, NextHopAction::Self_);
        }
        let vpn = VpnRibRoute {
            nlri: VpnNlri {
                labels: vec![MplsLabelEntry::try_new(100, 0, true).unwrap()],
                route_distinguisher: RouteDistinguisher::new([0, 0, 0, 0, 0, 0, 0, 1]),
                prefix: VpnPrefix::v4(addr, 32).unwrap(),
            },
            next_hop: route.next_hop,
            link_local_next_hop: None,
            next_hop_scope: None,
            peer: route.peer,
            attributes: Arc::clone(&route.attributes),
            received_at: Instant::now(),
            origin_type: route.origin_type,
            peer_router_id: route.peer_router_id,
            is_stale: false,
            status: crate::route::PathStatus::default(),
            path_id: 0,
        };
        baseline.vpn.insert(vpn.nlri.key(), vpn);
    }
    drop(route);

    let mut tables = PrivateTables::default();
    tables.add_baseline(baseline);
    let mut manager = RibManager::new(
        mpsc::channel(1).1,
        mpsc::channel(1).1,
        None,
        None,
        BgpMetrics::new(),
    );
    assert_eq!(old.strong_count(), 3 * page - 2);

    // The first two map releases each spend a unit that would otherwise free a row.
    for (overrides, routes) in [(page, 2 * page - 2), (1, 2 * page - 2), (0, page), (0, 0)] {
        assert_eq!(tables.retire_page(&mut manager), page);
        let Some(Table::Regroup(maps)) = tables.0.front() else {
            panic!("the final VPN allocation still needs its release");
        };
        assert_eq!(
            maps.next_hops.as_ref().map_or(0, ExactSizeIterator::len),
            overrides
        );
        assert_eq!(old.strong_count(), routes);
    }
    assert_eq!(tables.retire_page(&mut manager), 1);
    assert!(tables.is_empty());
}

/// Merging two partly retired tables keeps one parked readiness owner and
/// records the other at once. No owner is lost.
#[test]
fn appending_parked_tables_records_both_readiness_owners() {
    let page = REGISTRATION_PAGE_SIZE;
    let parked = |manager: &mut RibManager, first: u32| {
        let peer = Ipv4Addr::new(192, 0, 2, 1);
        let mut table = crate::adj_rib_out::AdjRibOut::new(crate::PeerId::LOCAL);
        for index in 0..2 * u32::try_from(page).unwrap() {
            let prefix = Ipv4Prefix::new(Ipv4Addr::from(first + index), 32);
            table.insert(make_route(prefix, peer));
        }
        let mut tables = PrivateTables::default();
        tables.add_outbound(table);
        tables.retire_page(manager);
        assert!(!tables.is_empty());
        tables
    };
    let mut manager = RibManager::new(
        mpsc::channel(1).1,
        mpsc::channel(1).1,
        None,
        None,
        BgpMetrics::new(),
    );
    let mut job = parked(&mut manager, 0x0a00_0000);
    let joined = parked(&mut manager, 0x0b00_0000);
    assert!(manager.replacement_readiness_receipts.is_empty());
    job.append(joined).finish(&mut manager);
    assert_eq!(manager.replacement_readiness_receipts.len(), 1);
    while !job.is_empty() {
        job.retire_page(&mut manager);
    }
    // Each table's remaining pages get their own owner after the first finishes.
    assert_eq!(manager.replacement_readiness_receipts.len(), 3);
    assert!(manager.replacement_readiness.is_none());
}
