//! A startup hold on one unicast family beside the other family's sessions.

use super::*;

const V4: (Afi, Safi) = (Afi::Ipv4, Safi::Unicast);
const V6: (Afi, Safi) = (Afi::Ipv6, Safi::Unicast);
const SOURCE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const V6_WAITER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);

fn update(peer: Ipv4Addr, announced: Vec<Route>) -> RibUpdate {
    RibUpdate::RoutesReceived {
        peer: peer_v4(peer),
        session_id: 1,
        announced,
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    }
}

fn end_of_rib(peer: Ipv4Addr, (afi, safi): (Afi, Safi)) -> RibUpdate {
    RibUpdate::EndOfRib {
        peer: peer_v4(peer),
        session_id: 1,
        afi,
        safi,
    }
}

fn client_up(
    address: Ipv4Addr,
    families: &[(Afi, Safi)],
) -> (RibUpdate, mpsc::Receiver<OutboundRouteUpdate>) {
    let (tx, rx) = mpsc::channel(4096);
    let mut up = registration_with_sender(peer_v4(address), 1, tx);
    let RibUpdate::PeerUp {
        sendable_families, ..
    } = &mut up
    else {
        unreachable!()
    };
    *sendable_families = families.to_vec();
    (up, rx)
}

/// Both families wait for one session each. The IPv4 one is up.
fn manager(rx: mpsc::Receiver<RibUpdate>) -> RibManager {
    let waiter = |address, family| SelectionDeferralWaiterConfig {
        peer: peer_v4(address).into(),
        families: vec![family],
    };
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_mins(2),
            waiters: vec![waiter(SOURCE, V4), waiter(V6_WAITER, V6)],
        });
    for update in receive_only_waiter(peer_v4(SOURCE), 1, &[V4]) {
        manager.handle_update(update);
    }
    manager
}

/// Rows and End-of-RIB markers in arrival order. A marker must follow every
/// row of its family.
#[derive(Default)]
struct Wire {
    rows: BTreeSet<Prefix>,
    markers: Vec<(Afi, Safi)>,
    repeats: usize,
    largest: usize,
}

impl Wire {
    fn take(&mut self, update: &OutboundRouteUpdate) {
        assert_eq!(update.unicast_withdrawals().count(), 0);
        self.largest = self.largest.max(update.announce.len());
        for route in update.announce.iter() {
            if !self.rows.insert(route.prefix) {
                self.repeats += 1;
                continue;
            }
            assert!(
                !self
                    .markers
                    .contains(&crate::manager::helpers::prefix_family(&route.prefix)),
                "a row followed its family's End-of-RIB"
            );
        }
        self.markers.extend(&update.end_of_rib);
    }
}

fn v4_rows(rows: u32) -> Vec<Route> {
    (0..rows).map(|n| make_indexed_route(n, SOURCE)).collect()
}

/// The first IPv6 session arms the IPv6 hold after the IPv4 clients have
/// registered. Those clients have nothing to record for it: a record would
/// be searched and sorted again on every page of their IPv4 release.
#[test]
fn a_second_family_hold_adds_no_work_to_the_first_familys_release() {
    for rows in [2_000, 8_000] {
        let (_tx, rx) = mpsc::channel(8);
        let mut manager = manager(rx);
        let mut clients: Vec<_> = (0..4)
            .map(|n| {
                let address = Ipv4Addr::new(192, 0, 2, 10 + n);
                let (up, rx) = client_up(address, &[V4]);
                manager.handle_update(up);
                assert!(manager.grouped_member_of(peer_v4(address)).is_some());
                (rx, Wire::default())
            })
            .collect();
        for update in receive_only_waiter(peer_v4(V6_WAITER), 1, &[V6]) {
            manager.handle_update(update);
        }
        assert!(manager.selection_deferred(V4) && manager.selection_deferred(V6));

        manager.handle_update(update(SOURCE, v4_rows(rows)));
        drain_route_chunks(&mut manager);
        let visits = || {
            crate::manager::slice_timing::group_work()
                .get("admitted_proof_visits")
                .copied()
                .unwrap_or(0)
        };
        let before = visits();
        manager.handle_update(end_of_rib(SOURCE, V4));
        drain_unicast_release(&mut manager);
        assert!(!manager.selection_convergence_held(V4) && manager.selection_deferred(V6));
        assert_eq!(visits() - before, 0, "record visits for {rows} rows");
        for (rx, wire) in &mut clients {
            while let Ok(update) = rx.try_recv() {
                wire.take(&update);
            }
            assert_eq!(wire.rows.len(), usize::try_from(rows).unwrap());
            assert_eq!((wire.markers.as_slice(), wire.repeats), (&[V4][..], 0));
        }
    }
}
