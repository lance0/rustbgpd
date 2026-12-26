//! The advertised count of a client that joined while IPv6 waits and that has
//! no record of its routes. Its group has 20 IPv6 routes that it was not sent.

use super::*;

struct Late {
    m: RibManager,
    tx: mpsc::Sender<OutboundRouteUpdate>,
    rx: mpsc::Receiver<OutboundRouteUpdate>,
    /// What it was sent and still has.
    rows: BTreeSet<Prefix>,
    vpn: usize,
    _first: mpsc::Receiver<OutboundRouteUpdate>,
}

fn v4_from_other(rows: u32) -> Vec<Route> {
    let mut rows = v4_rows(rows);
    for row in &mut rows {
        set_peer(row, peer_v4(OTHER));
    }
    rows
}

impl Late {
    fn join() -> Self {
        Self::join_held(&[(V6_WAITER, V6)])
    }

    /// The client joins after these neighbors came up, and nothing of their
    /// families is released yet.
    fn join_held(waiters: &[(Ipv4Addr, (Afi, Safi))]) -> Self {
        let (_tx, rx) = mpsc::channel(64);
        let mut m = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
            .with_selection_deferral(SelectionDeferralConfig {
                timeout: Duration::from_mins(2),
                waiters: (waiters.iter())
                    .map(|&(peer, family)| SelectionDeferralWaiterConfig {
                        peer: peer_v4(peer).into(),
                        families: vec![family],
                    })
                    .collect(),
            });
        let vpn = (Afi::Ipv4, Safi::MplsVpn);
        m.handle_update(registering_peer_up(peer_v4(OTHER), 1));
        let (up, first) = client_up(CLIENTS[1], &[V4, V6, vpn]);
        m.handle_update(up);
        m.handle_update(update(OTHER, v4_from_other(20)));
        m.handle_update(update(OTHER, early_v6()));
        drain_route_chunks(&mut m);
        m.pending_group_admitted.set_test_daemon_limit(0);
        for &(peer, family) in waiters {
            for update in receive_only_waiter(peer_v4(peer), 1, &[family]) {
                m.handle_update(update);
            }
        }
        let (tx, rx) = mpsc::channel(64);
        let mut up = registration_with_sender(peer_v4(CLIENTS[0]), 1, tx.clone());
        let RibUpdate::PeerUp {
            sendable_families, ..
        } = &mut up
        else {
            unreachable!()
        };
        *sendable_families = vec![V4, V6, vpn];
        m.handle_update(up);
        let mut late = Self {
            m,
            tx,
            rx,
            rows: BTreeSet::new(),
            vpn: 0,
            _first: first,
        };
        late.check("joined");
        late
    }

    fn connect(&mut self, session_id: u64) {
        let (tx, rx) = mpsc::channel(64);
        let mut up = registration_with_sender(peer_v4(CLIENTS[0]), session_id, tx.clone());
        let RibUpdate::PeerUp {
            sendable_families, ..
        } = &mut up
        else {
            unreachable!()
        };
        *sendable_families = vec![V4, V6, (Afi::Ipv4, Safi::MplsVpn)];
        self.m.handle_update(up);
        (self.tx, self.rx) = (tx, rx);
    }

    fn change(&mut self, announced: Vec<Route>, gone: &[Prefix]) {
        let mut message = update(OTHER, announced);
        let RibUpdate::RoutesReceived { withdrawn, .. } = &mut message else {
            unreachable!()
        };
        withdrawn.extend(gone.iter().map(|&prefix| (prefix, 0)));
        self.m.handle_update(message);
        drain_route_chunks(&mut self.m);
    }

    /// The counts of the client after it was sent `row`, taken from its group.
    fn level(&self, row: &Route) -> Option<[usize; 8]> {
        let peer = peer_v4(CLIENTS[0]);
        let receipt = self.m.initial_group_admitted_counts(peer).unwrap();
        let rows = std::slice::from_ref(row);
        self.m.level_admitted_counts(peer, receipt, rows, &[], None)
    }

    fn read(&mut self) {
        while let Ok(update) = self.rx.try_recv() {
            for (prefix, _) in update.unicast_withdrawals() {
                self.rows.remove(prefix);
            }
            self.rows
                .extend(update.announce.iter().map(|route| route.prefix));
            self.vpn += update.vpn_announce.len();
        }
    }

    /// The count, its query and both gauges name what the client has.
    fn check(&mut self, when: &str) {
        self.read();
        let peer = peer_v4(CLIENTS[0]);
        let is_v6 = |prefix: &&Prefix| matches!(prefix, Prefix::V6(_));
        let v6 = self.rows.iter().filter(is_v6).count();
        let lens = [self.rows.len() - v6, v6];
        assert_eq!(
            self.m.grouped_advertised_unicast_lens(peer),
            Some(lens),
            "{when}"
        );
        let shown = self.m.neighbor_rib_snapshot(peer).advertised_count;
        assert_eq!(shown, self.rows.len(), "{when}");
        let label = peer.label();
        for (family, len) in ["ipv4_unicast", "ipv6_unicast"].into_iter().zip(lens) {
            let labels = [("peer", label.as_str()), ("family", family)];
            let gauge = gauge_metric_value(&self.m.metrics, "bgp_rib_adj_out_prefixes", &labels);
            assert_eq!(
                gauge,
                f64::from(u32::try_from(len).unwrap()),
                "{when}: {family}"
            );
        }
        assert_eq!(
            self.m.grouped_vpn_advertised_lens(peer),
            Some([self.vpn, 0]),
            "{when}"
        );
    }
}

fn other_next_hop(mut route: Route) -> Route {
    route.next_hop = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
    route
}

/// Only a family that nothing holds gives the client the count of its group.
#[test]
fn a_waiting_family_does_not_give_the_count_of_its_group() {
    let late = Late::join();
    assert_eq!(late.level(&early_v6()[0]), None);
    let counts = late.level(&v4_from_other(1)[0]).unwrap();
    assert_eq!(counts[..6], [20, 0, 0, 0, 20, 0]);
}

#[test]
fn the_count_follows_the_released_family_while_the_other_one_waits() {
    let rows = v4_from_other(23);
    let prefix = |at: usize| rows[at].prefix;
    let mut late = Late::join();
    late.change(vec![other_next_hop(rows[0].clone())], &[]);
    late.check("changed");
    late.change(vec![rows[20].clone()], &[]);
    late.check("new");
    late.change(vec![], &[prefix(1)]);
    late.check("withdrawn");
    late.change(vec![rows[21].clone()], &[prefix(2)]);
    late.check("new and withdrawn");
    late.m.handle_update(RibUpdate::VpnRoutesReceived {
        peer: peer_v4(OTHER),
        session_id: 1,
        announced: vec![make_vpn_rib_route(OTHER, 1, 100, 100)],
        withdrawn: vec![],
    });
    drain_route_chunks(&mut late.m);
    late.check("VPN route");
    late.change(vec![rows[22].clone()], &[prefix(3)]);
    late.check("new and withdrawn after a VPN route");
    assert_eq!((late.rows.len(), late.vpn), (20, 1));
    assert!(late.m.selection_deferred(V6));
}

/// A client with a full writer misses a route. The group's count is not its
/// count then, and is again once a resync has sent the route.
#[test]
fn a_full_writer_does_not_get_the_count_of_its_group() {
    let rows = v4_from_other(22);
    let mut late = Late::join();
    let blocked = late.tx.clone();
    let blocked = blocked.try_reserve_many(blocked.capacity()).unwrap();
    late.change(vec![rows[20].clone()], &[]);
    let peer = peer_v4(CLIENTS[0]);
    assert!(late.m.dirty_peers.contains(&peer));
    late.check("full writer");
    assert_eq!(late.level(&rows[1]), None, "its group has a route more");
    drop(blocked);
    late.change(vec![rows[21].clone()], &[rows[0].prefix]);
    late.check("room again");
    drain_resync_ticks(&mut late.m);
    late.check("resynced");
    assert_eq!(late.rows.len(), 21);
}

/// While its release runs, the group has IPv4 routes that the client was not
/// sent yet.
#[test]
fn a_running_release_does_not_give_the_count_of_its_group() {
    let mut late = Late::join_held(&[(SOURCE, V4), (V6_WAITER, V6)]);
    late.m.handle_update(end_of_rib(SOURCE, V4));
    let lens = late.m.grouped_exportable_unicast_lens(peer_v4(CLIENTS[0]));
    assert_eq!((late.rows.len(), lens), (0, Some([20, 20])));
    assert!(!late.m.selection_deferred(V4) && late.m.unicast_release_in_progress(Afi::Ipv4));
    assert_eq!(late.level(&v4_from_other(1)[0]), None);
}

/// A client that connects with a maximum has the rows that it lets through,
/// not all that its group has.
#[test]
fn a_maximum_limits_the_count_taken_from_the_group() {
    use crate::manager::tests::outbound_prefix_limits::{apply, limit_config, prepare};
    let rows = v4_from_other(23);
    let mut late = Late::join();
    let peer = peer_v4(CLIENTS[0]);
    late.m.handle_update(RibUpdate::PeerDown {
        peer,
        session_id: 1,
    });
    let config = limit_config(&[(peer, Some(21), None)], &[]);
    prepare(&mut late.m, 1, config).unwrap();
    apply(&mut late.m, 1, true).unwrap();
    late.rows.clear();
    late.connect(2);
    late.check("connected");
    for row in &rows[20..] {
        late.change(vec![row.clone()], &[]);
        late.check("new");
    }
    assert_eq!(late.rows.len(), 21);
    late.change(vec![other_next_hop(rows[0].clone())], &[]);
    late.check("changed");
    assert!(late.m.selection_deferred(V6) && !late.m.dirty_peers.contains(&peer));
}

/// The group has VPN-IPv6 routes from before the wait for that family.
#[test]
fn a_waiting_vpn_family_does_not_give_the_count_of_its_group() {
    let vpn = |routes| RibUpdate::VpnRoutesReceived {
        peer: peer_v4(OTHER),
        session_id: 1,
        announced: routes,
        withdrawn: vec![],
    };
    let vpn6 = (Afi::Ipv6, Safi::MplsVpn);
    let families = [V4, V6, (Afi::Ipv4, Safi::MplsVpn), vpn6];
    let (_tx, rx) = mpsc::channel(64);
    let mut m = manager_waiting_for(rx, &[(V6_WAITER, vpn6)]);
    m.handle_update(registering_peer_up(peer_v4(OTHER), 1));
    let (up, _first) = client_up(CLIENTS[1], &families);
    m.handle_update(up);
    m.handle_update(vpn(vec![make_vpn6_rib_route_with_rts(OTHER, 1, vec![])]));
    drain_route_chunks(&mut m);
    m.pending_group_admitted.set_test_daemon_limit(0);
    for update in receive_only_waiter(peer_v4(V6_WAITER), 1, &[vpn6]) {
        m.handle_update(update);
    }
    let (up, _client) = client_up(CLIENTS[0], &families);
    m.handle_update(up);
    m.handle_update(vpn(vec![make_vpn_rib_route(OTHER, 1, 100, 100)]));
    drain_route_chunks(&mut m);
    assert!(m.selection_deferred(vpn6) && m.admission_proof_refused(peer_v4(CLIENTS[0])));
    let counts = m.grouped_vpn_advertised_lens(peer_v4(CLIENTS[0]));
    assert_eq!(counts, Some([1, 0]));
}

/// A client that joined while VPN-IPv4 waits still lacks the group's old
/// routes of that family when the release starts. It waits for its turn
/// behind other clients, and IPv6 is held on.
#[test]
fn a_client_behind_a_vpn_release_does_not_get_the_count_of_its_group() {
    use crate::manager::tests::outbound_prefix_limits::{apply, limit_config, prepare};
    let vpn4 = (Afi::Ipv4, Safi::MplsVpn);
    let families = [V4, V6, vpn4];
    let vpn_waiter = Ipv4Addr::new(192, 0, 2, 10);
    let vpn = |ids: &[u8], preference| RibUpdate::VpnRoutesReceived {
        peer: peer_v4(OTHER),
        session_id: 1,
        announced: ids
            .iter()
            .map(|&id| make_vpn_rib_route(OTHER, id, 100, preference))
            .collect(),
        withdrawn: vec![],
    };
    let (_tx, rx) = mpsc::channel(64);
    let mut m = manager_waiting_for(rx, &[(vpn_waiter, vpn4), (V6_WAITER, V6)]);
    m.handle_update(registering_peer_up(peer_v4(OTHER), 1));
    let (up, _first) = client_up(CLIENTS[1], &families);
    m.handle_update(up);
    m.handle_update(vpn(&[1, 2, 3], 100));
    m.handle_update(update(OTHER, early_v6()));
    drain_route_chunks(&mut m);
    m.pending_group_admitted.set_test_daemon_limit(0);
    for (waiter, family) in [(vpn_waiter, vpn4), (V6_WAITER, V6)] {
        for update in receive_only_waiter(peer_v4(waiter), 1, &[family]) {
            m.handle_update(update);
        }
    }
    // The release serves eight clients at a time.
    let mut others = Vec::new();
    for host in 20..30 {
        let (up, rx) = client_up(Ipv4Addr::new(192, 0, 2, host), &families);
        m.handle_update(up);
        others.push(rx);
    }
    let peer = peer_v4(CLIENTS[0]);
    let (up, mut rx) = client_up(CLIENTS[0], &families);
    m.handle_update(up);
    let mut keys = BTreeSet::new();
    let mut check = |m: &RibManager, sent: usize, shown: usize, when: &str| {
        while let Ok(update) = rx.try_recv() {
            assert!(update.announce.is_empty(), "{when}");
            assert!(update.vpn_withdraw.is_empty(), "{when}");
            keys.extend(
                update
                    .vpn_announce
                    .iter()
                    .map(|row| format!("{:?}", row.key())),
            );
        }
        assert_eq!(keys.len(), sent, "{when}");
        let counts = m.grouped_vpn_advertised_lens(peer);
        assert_eq!(counts, Some([shown, 0]), "{when}");
    };
    check(&m, 0, 0, "joined");
    m.handle_update(vpn(&[4], 100));
    drain_route_chunks(&mut m);
    check(&m, 0, 0, "waits");
    m.handle_update(end_of_rib(vpn_waiter, vpn4));
    check(&m, 1, 1, "release started");
    for (id, preference, sent, shown) in [
        (5, 100, 2, 2),
        (1, 200, 3, 3),
        // Sent again, so counted again.
        (5, 200, 3, 4),
        (5, 100, 3, 5),
        // Never above the count of the group.
        (5, 200, 3, 5),
    ] {
        m.handle_update(vpn(&[id], preference));
        drain_route_chunks(&mut m);
        assert!(m.eor.release_pending(peer, vpn4) && !m.dirty_peers.contains(&peer));
        check(&m, sent, shown, &format!("route {id}"));
    }
    drain_resync_ticks(&mut m);
    assert!(m.selection_deferred(V6) && !m.eor.release_pending(peer, vpn4));
    check(&m, 5, 5, "released");
    assert_eq!(m.neighbor_rib_snapshot(peer).advertised_count, 0);
    let limits = limit_config(&[(peer, None, Some(5))], &[]);
    prepare(&mut m, 1, limits).unwrap();
    apply(&mut m, 1, true).unwrap();
}

const VPN4: (Afi, Safi) = (Afi::Ipv4, Safi::MplsVpn);
const VPN6: (Afi, Safi) = (Afi::Ipv6, Safi::MplsVpn);
const VPN_WAITER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);

fn waiting_client(
    held: (Afi, Safi),
    limited: bool,
) -> (
    RibManager,
    mpsc::Receiver<OutboundRouteUpdate>,
    mpsc::Receiver<OutboundRouteUpdate>,
) {
    use crate::manager::tests::outbound_prefix_limits::{apply, limit_config, prepare};

    let families = [V4, V6, VPN4, VPN6];
    let waiters = [(VPN_WAITER, VPN4), (V6_WAITER, held)];
    let (_tx, rx) = mpsc::channel(64);
    let mut m = manager_waiting_for(rx, &waiters);
    let peer = peer_v4(CLIENTS[0]);
    if limited {
        let config = limit_config(&[(peer, Some(8), None)], &[]);
        prepare(&mut m, 1, config).unwrap();
        apply(&mut m, 1, true).unwrap();
    }
    m.handle_update(registering_peer_up(peer_v4(OTHER), 1));
    let (up, first) = client_up(CLIENTS[1], &families);
    m.handle_update(up);
    m.handle_update(update(OTHER, v4_from_other(20)));
    m.handle_update(update(OTHER, early_v6()));
    m.handle_update(RibUpdate::VpnRoutesReceived {
        peer: peer_v4(OTHER),
        session_id: 1,
        announced: vec![
            make_vpn_rib_route(OTHER, 1, 100, 100),
            make_vpn6_rib_route_with_rts(OTHER, 1, vec![]),
        ],
        withdrawn: vec![],
    });
    drain_route_chunks(&mut m);
    m.pending_group_admitted.set_test_daemon_limit(0);
    for (waiter, family) in waiters {
        for message in receive_only_waiter(peer_v4(waiter), 1, &[family]) {
            m.handle_update(message);
        }
    }
    let (up, rx) = client_up(CLIENTS[0], &families);
    m.handle_update(up);
    assert!(m.admission_proof_refused(peer));
    (m, rx, first)
}

/// A missing key record forces a resend at the client's VPN release turn.
/// Check the view against actual admissions, including the last family's turn.
fn release_turn(first: (Afi, Safi), last: (Afi, Safi), limited: bool, leave: bool) {
    let other = if first == VPN4 { last } else { first };
    let (mut m, mut rx, _first) = waiting_client(other, limited);
    let peer = peer_v4(CLIENTS[0]);
    let mut rows = BTreeSet::new();
    let mut vpns = [false; 2];
    let mut check = |m: &RibManager, when: &str| {
        while let Ok(message) = rx.try_recv() {
            for (prefix, _) in message.unicast_withdrawals() {
                rows.remove(prefix);
            }
            rows.extend(message.announce.iter().map(|row| row.prefix));
            assert_eq!(message.vpn_withdraw, [], "{when}");
            for row in message.vpn_announce.iter() {
                vpns[usize::from(row.afi_safi() == VPN6)] = true;
            }
        }
        let v6 = rows.iter().filter(|p| matches!(p, Prefix::V6(_))).count();
        let sent = [rows.len() - v6, v6];
        assert_eq!(
            m.neighbor_rib_snapshot(peer).advertised_count,
            rows.len(),
            "{when}"
        );
        let label = peer.label();
        for (family, count) in ["ipv4_unicast", "ipv6_unicast"].into_iter().zip(sent) {
            let labels = [("peer", label.as_str()), ("family", family)];
            let gauge = gauge_metric_value(&m.metrics, "bgp_rib_adj_out_prefixes", &labels);
            assert_eq!(
                gauge,
                f64::from(u32::try_from(count).unwrap()),
                "{when}: {family}"
            );
        }
        if m.grouped_member_of(peer).is_some() {
            assert_eq!(
                m.grouped_advertised_unicast_lens(peer),
                Some(sent),
                "{when}"
            );
            assert_eq!(
                m.grouped_vpn_advertised_lens(peer),
                Some(vpns.map(usize::from)),
                "{when}"
            );
        }
        (sent, vpns)
    };
    check(&m, "joined");
    for family in [first, last] {
        let waiter = if family == VPN4 {
            VPN_WAITER
        } else {
            V6_WAITER
        };
        m.handle_update(end_of_rib(waiter, family));
        drain_unicast_release(&mut m);
        drain_resync_ticks(&mut m);
        let (sent, vpn) = check(&m, &format!("released {family:?}"));
        if family == first {
            assert!(m.selection_deferred(last));
            assert_eq!(vpn, [last != VPN4, last != VPN6]);
            if leave {
                m.handle_update(RibUpdate::PeerSlowState {
                    peer,
                    session_id: 1,
                    slow: true,
                });
                while m.slow_handoff_runnable() {
                    m.advance_slow_handoff();
                }
                drain_resync_ticks(&mut m);
                assert!(m.grouped_member_of(peer).is_none());
                check(&m, "left group");
            }
        } else {
            assert_eq!(sent, if limited { [8, 20] } else { [20, 20] });
            assert_eq!(vpn, [true, true]);
        }
    }
}

#[test]
fn vpn_release_turn_while_ipv4_waits() {
    release_turn(VPN4, V4, false, false);
}

#[test]
fn unicast_release_turn_while_vpn_waits() {
    release_turn(V6, VPN4, false, false);
}

#[test]
fn vpn_release_turn_while_vpn6_waits() {
    release_turn(VPN4, VPN6, false, false);
}

#[test]
fn vpn_release_turn_with_a_maximum() {
    release_turn(VPN4, V6, true, false);
}

#[test]
fn vpn_release_turn_before_leaving_the_group() {
    release_turn(VPN4, V6, false, true);
}
