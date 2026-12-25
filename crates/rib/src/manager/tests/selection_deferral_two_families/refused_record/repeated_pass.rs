//! Changes beside a hold go to a client without a record as they come. They
//! do not cost another pass of every released family.

use super::*;

const VPN: (Afi, Safi) = (Afi::Ipv4, Safi::MplsVpn);
const VPN_WAITER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 3);
const OLD: u8 = 200;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Change {
    V4,
    V4Leaves,
    Vpn,
    VpnLeaves,
    /// A blackhole of the held family that is not a host route comes.
    Wide,
    WideGone,
}

fn vpn_update(m: &mut RibManager, tag: Option<u32>, rows: std::ops::Range<u8>) {
    let rows = rows.map(|n| make_vpn_rib_route(OTHER, n, 100, tag.unwrap_or(100)));
    let (mut announced, mut withdrawn) = (vec![], vec![]);
    if tag.is_some() {
        announced.extend(rows);
    } else {
        withdrawn.extend(rows.map(|row| row.key()));
    }
    m.handle_update(RibUpdate::VpnRoutesReceived {
        peer: peer_v4(OTHER),
        session_id: 1,
        announced,
        withdrawn,
    });
}

fn v4_update(m: &mut RibManager, tag: Option<u32>, rows: std::ops::Range<u32>) {
    let rows = rows.map(|n| {
        let mut route = make_indexed_route(n, OTHER);
        set_peer(&mut route, peer_v4(OTHER));
        let mut attributes = route.attributes.to_vec();
        attributes.push(PathAttribute::Communities(vec![tag.unwrap_or(1)]));
        route.attributes = AttrSet::new(attributes);
        route
    });
    let mut message = update(OTHER, vec![]);
    let RibUpdate::RoutesReceived {
        announced,
        withdrawn,
        ..
    } = &mut message
    else {
        unreachable!()
    };
    if tag.is_some() {
        announced.extend(rows);
    } else {
        withdrawn.extend(rows.map(|row| (row.prefix, 0)));
    }
    m.handle_update(message);
    drain_route_chunks(m);
}

fn wide_blackhole(n: u8) -> Route {
    let mut route = blackhole(true);
    let address = Ipv6Addr::new(0x2001, 0xdb8, 0xf000 + u16::from(n), 0, 0, 0, 0, 0);
    route.prefix = Prefix::V6(Ipv6Prefix::new(address, 64));
    route
}

#[derive(Default)]
struct Client {
    unicast: BTreeSet<Prefix>,
    vpn: BTreeSet<String>,
    /// Routes and withdrawals.
    received: usize,
}

fn read(
    m: &mut RibManager,
    clients: &mut [(mpsc::Receiver<OutboundRouteUpdate>, Client)],
    ticks: usize,
) -> Vec<usize> {
    for _ in 0..ticks {
        m.resync_dirty_peers_bounded();
        m.service_initial_member_replay();
        for (rx, client) in &mut *clients {
            while let Ok(update) = rx.try_recv() {
                for (prefix, _) in update.unicast_withdrawals() {
                    client.unicast.remove(prefix);
                    client.received += 1;
                }
                for key in &update.vpn_withdraw {
                    client.vpn.remove(&format!("{key:?}"));
                    client.received += 1;
                }
                client.received += update.announce.len() + update.vpn_announce.len();
                let rows = update.announce.iter().map(|route| route.prefix);
                client.unicast.extend(rows);
                let rows = update.vpn_announce.iter();
                client
                    .vpn
                    .extend(rows.map(|row| format!("{:?}", row.key())));
            }
        }
    }
    clients.iter().map(|(_, client)| client.received).collect()
}

/// Ten changes, one per tick, with one family held.
fn ten_changes(families: &[(Afi, Safi)], held: (Afi, Safi), change: Change, room: usize) {
    let context = format!("{change:?} with {held:?} held, client {families:?}, room {room}");
    let waiter = if held == VPN { VPN_WAITER } else { V6_WAITER };
    let (_tx, rx) = mpsc::channel(64);
    let mut m = manager_waiting_for(rx, &[(waiter, held)]);
    m.handle_update(registering_peer_up(peer_v4(OTHER), 1));
    let mut clients = CLIENTS.map(|client| {
        let (up, rx) = client_up(client, families);
        m.handle_update(up);
        assert!(m.grouped_member_of(peer_v4(client)).is_some());
        (rx, Client::default())
    });
    v4_update(&mut m, Some(1), 0..OLD.into());
    vpn_update(&mut m, Some(100), 0..OLD);
    read(&mut m, &mut clients, 2);
    m.pending_group_admitted.set_test_daemon_limit(room);
    for update in receive_only_waiter(peer_v4(waiter), 1, &[held]) {
        m.handle_update(update);
    }
    // The first changes may cost the one whole pass.
    vpn_update(&mut m, Some(200), 0..1);
    v4_update(&mut m, Some(2), 0..1);
    if change == Change::WideGone {
        (0..10).for_each(|n| {
            let (reply, _) = oneshot::channel();
            let route = wide_blackhole(n);
            m.handle_update(RibUpdate::InjectRoute { route, reply });
        });
    }
    let before = read(&mut m, &mut clients, 4);
    assert!(m.selection_deferred(held), "{context}");
    for n in 0..10u8 {
        let at = u32::from(n);
        match change {
            Change::V4 => v4_update(&mut m, Some(10 + at), 5..6),
            Change::V4Leaves => v4_update(&mut m, None, 5 + at..6 + at),
            Change::Vpn => vpn_update(&mut m, Some(300 + at), 5..6),
            Change::VpnLeaves => vpn_update(&mut m, None, 5 + n..6 + n),
            Change::Wide => {
                let (reply, _) = oneshot::channel();
                let route = wide_blackhole(n);
                m.handle_update(RibUpdate::InjectRoute { route, reply });
            }
            Change::WideGone => {
                let (reply, _) = oneshot::channel();
                m.handle_update(RibUpdate::WithdrawInjected {
                    prefix: wide_blackhole(n).prefix,
                    path_id: 0,
                    allow_missing: true,
                    owner: String::new(),
                    override_owner: false,
                    reply,
                });
            }
        }
        read(&mut m, &mut clients, 1);
    }
    let after = read(&mut m, &mut clients, 4);
    let sent: Vec<_> = after.iter().zip(before).map(|(a, b)| a - b).collect();
    let most = if room == 0 && matches!(change, Change::Wide | Change::WideGone) {
        // Without a count it can wait for the release.
        0..=10
    } else {
        10..=10
    };
    assert!(
        sent.iter().all(|sent| most.contains(sent)),
        "{context}: {sent:?} routes for 10 changes"
    );

    let check = |clients: &[(_, Client)], released: bool| {
        let left = |leaves| usize::from(OLD) - if change == leaves { 10 } else { 0 };
        let carried = |family| usize::from(families.contains(&family));
        let v4 = left(Change::V4Leaves) * carried(V4);
        let vpn = left(Change::VpnLeaves) * carried(VPN);
        let v6 = if change == Change::Wide { 10 } else { 0 };
        for (_, client) in clients {
            let v6_rows = client
                .unicast
                .iter()
                .filter(|key| matches!(key, Prefix::V6(_)));
            let got = v6_rows.count();
            assert!(got == v6 || !released, "{context}: {got} blackholes");
            assert_eq!(client.unicast.len() - got, v4, "{context}: IPv4");
            assert_eq!(client.vpn.len(), vpn, "{context}: VPN");
        }
    };
    check(&clients, false);
    m.handle_update(end_of_rib(waiter, held));
    drain_unicast_release(&mut m);
    read(&mut m, &mut clients, 8);
    assert!(!m.selection_deferred_any(), "{context}");
    check(&clients, true);
}

fn every_change(room: usize) {
    let all = [V4, V6, VPN];
    for change in [Change::V4, Change::V4Leaves, Change::Vpn, Change::VpnLeaves] {
        ten_changes(&all, V6, change, room);
        if matches!(change, Change::V4 | Change::V4Leaves) {
            ten_changes(&all, VPN, change, room);
            ten_changes(&[V4, VPN], VPN, change, room);
        } else {
            ten_changes(&[V6, VPN], V6, change, room);
        }
    }
    for change in [Change::Wide, Change::WideGone] {
        ten_changes(&all, V6, change, room);
        ten_changes(&[V4, V6], V6, change, room);
    }
}

#[test]
fn a_change_beside_a_hold_goes_alone_to_clients_with_records() {
    every_change(usize::MAX);
}

#[test]
fn a_change_beside_a_hold_goes_alone_to_clients_without_records() {
    every_change(0);
}
