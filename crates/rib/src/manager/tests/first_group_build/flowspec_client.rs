//! A client with IPv4 unicast and `FlowSpec`: its unicast table goes out in
//! pages, and at most 1,024 rules go out beside the first of them.
use super::reflector_pair::{
    During, Pair, behind_a_page, drive, halves, reflector, registration, whole_tables,
};
use super::*;
use crate::loc_rib::REGISTRATION_PAGE_SIZE;
use crate::manager::tests::lifecycle::test_session_routes_received;
use crate::route::{FlowSpecKey, FlowSpecRoute, RouteOrigin};

const FAMILIES: [(Afi, Safi); 2] = [DUAL[0], (Afi::Ipv4, Safi::FlowSpec)];

pub(super) fn rule(n: usize, pref: u32) -> FlowSpecRoute {
    let mut rule = make_flowspec_route(OTHER);
    let address = Ipv4Addr::from(0x0a00_0000 + u32::try_from(n).unwrap());
    rule.rule.components = vec![rustbgpd_wire::FlowSpecComponent::DestinationPrefix(
        rustbgpd_wire::FlowSpecPrefix::V4(Ipv4Prefix::new(address, 32)),
    )];
    rule.origin_type = RouteOrigin::Ibgp;
    AttrSet::edit(&mut rule.attributes, |attrs| {
        attrs.push(PathAttribute::LocalPref(pref));
    });
    rule
}

/// The rules in effect, by number and preference.
type Rules = BTreeMap<usize, u32>;

/// Announce and withdraw what makes `now` the rules in effect.
fn change(manager: &mut RibManager, before: &Rules, now: &Rules) {
    let mut update = test_session_routes_received(peer_v4(OTHER), 1, vec![]);
    let RibUpdate::RoutesReceived {
        flowspec_announced,
        flowspec_withdrawn,
        ..
    } = &mut update
    else {
        unreachable!()
    };
    for (&n, &pref) in now {
        if before.get(&n) != Some(&pref) {
            flowspec_announced.push(rule(n, pref));
        }
    }
    for &n in before.keys().filter(|n| !now.contains_key(n)) {
        flowspec_withdrawn.push(rule(n, 0).selection_key());
    }
    manager.handle_update(update);
    drain_route_chunks(manager);
    assert_eq!(manager.loc_rib.flowspec_len(), now.len());
}

fn joins(
    manager: &mut RibManager,
    n: u8,
    capacity: usize,
) -> (Pair, mpsc::Receiver<OutboundRouteUpdate>) {
    let (out, rx) = mpsc::channel(capacity);
    manager.handle_update(registration(receiver(n), 1, true, &FAMILIES, out));
    (Pair::default(), rx)
}

fn few(rules: usize, pref: u32) -> Rules {
    (0..rules).map(|n| (n, pref)).collect()
}

fn keyed(rules: &Rules) -> HashMap<FlowSpecKey, Option<u32>> {
    let row = |(&n, &pref)| (rule(n, pref).selection_key(), Some(pref));
    rules.iter().map(row).collect()
}

#[test]
fn a_flowspec_client_gets_its_table_and_its_resync_one_page_per_turn() {
    for pages in [8, 32] {
        for members in [8, 32] {
            let rows = pages * u16::try_from(REGISTRATION_PAGE_SIZE).unwrap();
            let (mut manager, _tx) = reflector(&halves(rows), true);
            // A tick's time is spent after one client.
            manager.flush_poll_budget = Duration::ZERO;
            let rules = few(REGISTRATION_PAGE_SIZE, 100);
            change(&mut manager, &Rules::new(), &rules);
            let mut clients: Vec<_> = (1..=members).map(|n| joins(&mut manager, n, 64)).collect();
            let whole = whole_tables(&manager);
            let join = drive(&mut manager, &mut clients);
            for n in 1..=members {
                manager.mark_outbound_dirty(receiver(n));
            }
            let resync = drive(&mut manager, &mut clients);
            eprintln!("pages={pages} members={members}: join {join:?}, resync {resync:?}");
            for (read, sent) in [join, resync] {
                assert!(read <= REGISTRATION_PAGE_SIZE, "read {read} rows");
                // One page, and the rules of one client.
                assert!(sent <= 2 * REGISTRATION_PAGE_SIZE, "sent {sent} rows");
            }
            for (client, _) in &clients {
                assert_eq!(client.table.len(), usize::from(rows));
                assert_eq!(client.rules, keyed(&rules));
                assert_eq!(client.ends, FAMILIES);
            }
            assert_eq!(whole_tables(&manager), whole);
            assert_paced_fallbacks(&manager.metrics, &[]);
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Event {
    /// There was no rule before.
    First,
    Replace,
    Withdraw,
    /// More rules than fit beside a page.
    Grow,
}

/// The client's table when it joins after every change, in one step.
fn one_step(rows: u16, rules: &Rules) -> Pair {
    let (mut manager, _tx) = reflector(&halves(rows), false);
    change(&mut manager, &Rules::new(), rules);
    let mut client = [joins(&mut manager, 1, 4096)];
    drive(&mut manager, &mut client);
    std::mem::take(&mut client[0].0)
}

#[test]
fn rules_that_change_between_pages_leave_a_new_sessions_table() {
    let rows = 4 * u16::try_from(REGISTRATION_PAGE_SIZE).unwrap();
    for during in [During::Build, During::Join, During::Resync] {
        for event in [Event::First, Event::Replace, Event::Withdraw, Event::Grow] {
            for capacity in [1, 64] {
                let context = format!("{during:?}, {event:?}, room for {capacity}");
                let (mut manager, _tx) = reflector(&halves(rows), true);
                let mut rules = few(if event == Event::First { 0 } else { 3 }, 100);
                change(&mut manager, &Rules::new(), &rules);
                let mut clients = vec![joins(&mut manager, 1, 64)];
                if during != During::Build {
                    drive(&mut manager, &mut clients);
                    clients.push(joins(&mut manager, 2, capacity));
                }
                if during == During::Resync {
                    drive(&mut manager, &mut clients);
                    manager.mark_outbound_dirty(receiver(2));
                    // Only what the client holds still names this rule.
                    let before = rules.clone();
                    rules.pop_last();
                    change(&mut manager, &before, &rules);
                    manager.resync_dirty_peers_bounded();
                }
                behind_a_page(&mut manager, during);
                let before = rules.clone();
                match event {
                    Event::First => rules = few(3, 100),
                    Event::Replace => rules = few(1, 200).into_iter().chain([(1, 100)]).collect(),
                    Event::Withdraw => {
                        rules.pop_first();
                    }
                    Event::Grow => rules = few(REGISTRATION_PAGE_SIZE + 1, 100),
                }
                change(&mut manager, &before, &rules);
                drive(&mut manager, &mut clients);
                let want = one_step(rows, &rules);
                assert_eq!(want.rules, keyed(&rules), "{context}");
                for (client, _) in &clients {
                    assert_eq!(client.table, want.table, "{context}");
                    assert_eq!(client.rules, want.rules, "{context}");
                    assert_eq!(client.ends, want.ends, "{context}");
                }
                if during != During::Resync {
                    let (client, _) = clients.last().unwrap();
                    assert_eq!(client.at_end, want.at_end, "{context}");
                }
                let expected: &[_] = match (during, event) {
                    (During::Build, Event::Grow) => &[
                        ("first_group_build", "source_changed", 1.0),
                        ("initial_replay", "ineligible_shape", 1.0),
                    ],
                    _ => &[],
                };
                assert_paced_fallbacks(&manager.metrics, expected);
            }
        }
    }
}

// The replay sends them in turn with its pages, so the tick has no work.
#[test]
fn rules_owed_beside_a_replay_go_out_once_the_writer_has_room() {
    let rows = 4 * u16::try_from(REGISTRATION_PAGE_SIZE).unwrap();
    let (mut manager, _tx) = reflector(&halves(rows), true);
    let before = few(3, 100);
    change(&mut manager, &Rules::new(), &before);
    let mut clients = vec![joins(&mut manager, 1, 64)];
    drive(&mut manager, &mut clients);
    clients.push(joins(&mut manager, 2, 1));
    behind_a_page(&mut manager, During::Join);
    let rules = few(3, 200);
    change(&mut manager, &before, &rules);
    let (client, rx) = &mut clients[1];
    client.read(rx);
    assert!(manager.is_initial_member_replay(receiver(2)));
    assert!(manager.owing(receiver(2)).is_some(), "the rules are owed");
    assert!(!manager.owing_tick_due());
    manager.wake_initial_member_replay();
    manager.advance_pending_initial_registration();
    let (client, rx) = &mut clients[1];
    client.read(rx);
    assert!(manager.is_initial_member_replay(receiver(2)));
    assert_eq!(client.rules, keyed(&rules));
    drive(&mut manager, &mut clients);
    let want = one_step(rows, &rules);
    for (client, _) in &clients {
        assert_eq!(client.table, want.table);
        assert_eq!(client.rules, want.rules);
        assert_eq!(client.ends, want.ends);
    }
}

// The RIB has few rules left, but a client that fell behind still holds many:
// its withdrawals do not fit beside a page. With few rules, a resync and a
// forced resend are paged.
#[test]
fn a_resync_is_paged_only_if_the_rules_the_client_holds_fit() {
    let rows = 4 * u16::try_from(REGISTRATION_PAGE_SIZE).unwrap();
    for (held, forced) in [(REGISTRATION_PAGE_SIZE + 1, false), (3, false), (3, true)] {
        let one_turn = held > REGISTRATION_PAGE_SIZE;
        let (mut manager, _tx) = reflector(&halves(rows), true);
        let many = few(held, 100);
        change(&mut manager, &Rules::new(), &many);
        let mut clients = vec![joins(&mut manager, 1, 64), joins(&mut manager, 2, 1)];
        drive(&mut manager, &mut clients);
        // Both joins, and a resync of the client whose writer was full.
        let refused = |manager: &RibManager, resyncs: f64| {
            let expected = [
                ("grouped_resync", "ineligible_shape", resyncs),
                ("initial_replay", "ineligible_shape", 2.0),
            ];
            let expected = if one_turn { &expected[..] } else { &[] };
            assert_paced_fallbacks(&manager.metrics, expected);
        };
        refused(&manager, 1.0);
        let whole = whole_tables(&manager);
        let left = few(2, 100);
        if forced {
            change(&mut manager, &many, &left);
            drive(&mut manager, &mut clients);
            // The client must get every rule again after each request, also
            // if the pages of the first one have not started.
            for _ in 0..2 {
                let (reply, mut result) = oneshot::channel();
                let (client, rx) = &mut clients[1];
                client.read(rx);
                client.rules.clear();
                manager.handle_update(RibUpdate::RefreshPeerOutbound {
                    peer: receiver(2),
                    reply,
                    done: None,
                });
                result.try_recv().unwrap().unwrap();
                assert!(manager.is_member_reconcile(receiver(2)));
            }
        } else {
            // The first change fills the writer of the second client.
            let mut filler = many.clone();
            filler.insert(0, 200);
            change(&mut manager, &many, &filler);
            manager.mark_outbound_dirty(receiver(2));
            change(&mut manager, &filler, &left);
            assert_eq!(manager.adj_ribs_out[&receiver(2)].flowspec_len(), held);
            // The resync starts while the writer is still full.
            manager.resync_dirty_peers_bounded();
            assert_eq!(manager.is_member_reconcile(receiver(2)), !one_turn);
        }
        drive(&mut manager, &mut clients);
        let context = format!("{held} rules, forced: {forced}");
        assert_eq!(whole_tables(&manager) > whole, one_turn, "{context}");
        refused(&manager, 2.0);
        for (client, _) in &clients {
            assert_eq!(client.table.len(), usize::from(rows), "{context}");
            assert_eq!(client.rules, keyed(&left), "{context}");
        }
    }
}

// Rules that keep crossing the limit end a build each time. A waiting client
// still gets its table after a few of them.
#[test]
fn rules_that_keep_crossing_the_limit_do_not_keep_a_client_waiting() {
    let rows = 16 * u16::try_from(REGISTRATION_PAGE_SIZE).unwrap();
    let fits = few(REGISTRATION_PAGE_SIZE, 100);
    let grown = few(REGISTRATION_PAGE_SIZE + 1, 100);
    let turn = |manager: &mut RibManager| {
        manager.wake_initial_member_replay();
        manager.advance_pending_initial_registration();
    };
    for period in [1, 2, 3, 5] {
        let (mut manager, _tx) = reflector(&halves(rows), true);
        change(&mut manager, &Rules::new(), &fits);
        let (mut client, mut rx) = joins(&mut manager, 1, 4096);
        for _ in 0..8 {
            (0..period).for_each(|_| turn(&mut manager));
            change(&mut manager, &fits, &grown);
            turn(&mut manager);
            change(&mut manager, &grown, &fits);
        }
        client.read(&mut rx);
        assert_eq!(client.ends, FAMILIES, "every {period} turns");
        assert_eq!(client.table.len(), usize::from(rows));
        assert_eq!(client.rules, keyed(&fits));
    }
}

// Each resend builds an update from every rule in the RIB. Rules of a family
// that the client did not negotiate leave its pages alone, but they count
// when an operator asks for its table again, as they do for a new client.
#[test]
fn a_resend_between_pages_counts_the_rules_in_the_rib() {
    let rows = 4 * u16::try_from(REGISTRATION_PAGE_SIZE).unwrap();
    for more in [REGISTRATION_PAGE_SIZE - 2, REGISTRATION_PAGE_SIZE - 1] {
        let (mut manager, _tx) = reflector(&halves(rows), true);
        let rules = few(2, 100);
        change(&mut manager, &Rules::new(), &rules);
        let mut clients = [joins(&mut manager, 1, 64), joins(&mut manager, 2, 64)];
        drive(&mut manager, &mut clients);
        let peer = receiver(2);
        let force = |manager: &mut RibManager| {
            let (reply, mut result) = oneshot::channel();
            manager.handle_update(RibUpdate::RefreshPeerOutbound {
                peer,
                reply,
                done: None,
            });
            result.try_recv().unwrap().unwrap();
        };
        force(&mut manager);
        let (client, rx) = &mut clients[1];
        client.read(rx);
        client.rules.clear();
        let mut update = test_session_routes_received(peer_v4(OTHER), 1, vec![]);
        let RibUpdate::RoutesReceived {
            flowspec_announced, ..
        } = &mut update
        else {
            unreachable!()
        };
        for n in 0..more {
            let mut other = rule(n, 100);
            let address = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, u16::try_from(n).unwrap());
            other.afi = Afi::Ipv6;
            other.rule.components = vec![rustbgpd_wire::FlowSpecComponent::DestinationPrefix(
                rustbgpd_wire::FlowSpecPrefix::V6(rustbgpd_wire::Ipv6PrefixOffset {
                    prefix: Ipv6Prefix::new(address, 128),
                    offset: 0,
                }),
            )];
            flowspec_announced.push(other);
        }
        manager.handle_update(update);
        drain_route_chunks(&mut manager);
        assert!(manager.is_member_reconcile(peer) && !manager.dirty_peers.contains(&peer));
        force(&mut manager);
        let fits = more + rules.len() <= REGISTRATION_PAGE_SIZE;
        assert_eq!(manager.is_member_reconcile(peer), fits, "{more} more rules");
        drive(&mut manager, &mut clients);
        for (client, _) in &clients {
            assert_eq!(client.table.len(), usize::from(rows), "{more} more rules");
            assert_eq!(client.rules, keyed(&rules), "{more} more rules");
        }
    }
}
