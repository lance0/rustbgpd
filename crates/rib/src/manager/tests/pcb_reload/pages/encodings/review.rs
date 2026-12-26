//! Review: next hops, families and local routes that change the length of a
//! message, policies that make rows longer, and writers without room.
use super::*;

const LOCAL_KEYS: u16 = 6;

thread_local! {
    pub(super) static RICH: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// What the next hop and the family add to a message.
pub(super) fn extra(route: &Route, next_hop: Option<&NextHopAction>) -> usize {
    if !RICH.get() {
        return 0;
    }
    let hop = match next_hop {
        None => 0,
        Some(NextHopAction::Self_) => 3,
        Some(_) => 6,
    };
    hop + if matches!(route.prefix, Prefix::V6(_)) {
        2
    } else {
        0
    }
}

fn rich(tag: u32, salt: u32, rows: u16) -> PolicyChain {
    let mut chain = community_chain(tag).policies;
    let base = chain[0].policy.entries[0].clone();
    let mut entries = Vec::new();
    if salt % 3 != 0 {
        let mut deny = deny_statement(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0));
        deny.prefix = None;
        if salt % 3 == 1 {
            deny.match_local_pref_le = Some(150);
        } else {
            deny.match_local_pref_ge = Some(350);
        }
        entries.push(deny);
    }
    for i in 0..rows {
        let hash = hash([salt, i.into(), 5]);
        let mut entry = base.clone();
        entry.prefix = Some(path_key(i));
        match hash % 12 {
            0 => entry.modifications.set_next_hop = Some(NextHopAction::Self_),
            1 => {
                entry.modifications.set_next_hop = Some(NextHopAction::Specific(IpAddr::V4(
                    Ipv4Addr::new(9, 9, 9, 9),
                )));
            }
            // Rows that only the policy makes long, some only with a next hop.
            2 if hash / 12 % 40 < salt % 4 => entry.modifications.set_med = Some(4096 - 1),
            3 if hash / 12 % 40 < salt % 4 => {
                entry.modifications.set_med = Some(4096 - 4);
                entry.modifications.set_next_hop = Some(NextHopAction::Self_);
            }
            4 if hash / 12 % 60 < salt % 4 => entry.modifications.set_med = Some(65535 - 1),
            // Rows that the policy makes short.
            5 | 6 => entry.modifications.set_med = Some(90),
            _ => continue,
        }
        entries.push(entry);
    }
    entries.push(base);
    chain[0].policy.entries = entries;
    PolicyChain::from_named(chain)
}

fn local(manager: &mut RibManager, model: &mut Model, salt: u32) {
    let i = u16::try_from(salt % u32::from(LOCAL_KEYS)).unwrap() * 9;
    let (reply, _result) = oneshot::channel();
    if salt / 8 % 3 == 0 {
        manager.handle_update(RibUpdate::WithdrawInjected {
            prefix: path_key(i),
            path_id: 0,
            allow_missing: true,
            owner: String::new(),
            override_owner: true,
            reply: oneshot::channel().0,
        });
    } else {
        let mut route = make_route_with_lp(prefix(i), Ipv4Addr::UNSPECIFIED, 100 + salt / 32 % 400);
        route.prefix = path_key(i);
        route.peer = PeerId::LOCAL;
        route.origin_type = crate::route::RouteOrigin::Local;
        if salt / 64 % 2 == 0 {
            AttrSet::edit(&mut route.attributes, |attrs| {
                attrs.push(PathAttribute::Communities(vec![
                    rustbgpd_wire::COMMUNITY_BLACKHOLE,
                ]));
            });
        }
        let encoders = model.encoders.as_ref().unwrap();
        encoders.set_length(&mut route, [salt, i.into(), 99]);
        manager.handle_update(RibUpdate::InjectRoute { route, reply });
    }
    drain_route_chunks(manager);
}

fn settle(manager: &mut RibManager) {
    for turn in 0.. {
        assert!(turn < 1000);
        if manager.source_departure.is_some() {
            manager.advance_source_departure();
        } else if manager.optional_destination_retirement_active() {
            manager.advance_optional_destination_retirement();
        } else if manager.first_group_build.is_some() {
            manager.advance_first_group_build();
        } else if manager.registration_runnable() {
            manager.advance_pending_initial_registration();
        } else {
            break;
        }
    }
}

type Permits = Vec<mpsc::OwnedPermit<OutboundRouteUpdate>>;

/// Leave `room` places in the queue of one client.
fn fill(manager: &RibManager, n: u8, room: usize) -> Permits {
    let Some(sender) = manager.outbound_peers.get(&client(n)) else {
        return Vec::new();
    };
    (room..sender.capacity())
        .map(|_| sender.clone().try_reserve_owned().unwrap())
        .collect()
}

fn history(case: u32) -> (Outcome, Vec<bool>, usize) {
    const ROWS: u16 = 64;
    let profile = Profile {
        control: case % 3 == 0,
        ..PER_CLIENT_BEST
    };
    let mut model = model(case, ROWS, profile, rich(OLD, hash([case, 1, 1]), ROWS));
    model.encoders = Some(Encoders {
        seed: case,
        clients: BTreeMap::new(),
        sent: Vec::new(),
    });
    let (mut manager, _primary, mut model) = full_pages(|| install(5, model));
    full_pages(|| {
        for k in 0..4 {
            local(&mut manager, &mut model, hash([case, k, 44]));
        }
    });
    model.read();
    TEST_PAGE_ROWS.set(8);
    let proof_state = |manager: &RibManager| {
        let mut counts = paced_fallbacks(&manager.metrics);
        counts.retain(|(job, cause, _)| job == "reload_build" && cause == "proof_state");
        counts.first().map_or(0.0, |count| count.2)
    };
    let (mut pending, mut checked, mut moves, mut short) = (vec![], vec![], vec![], 0);
    for (round, tag) in (0..).zip([NEW, THIRD, OLD]) {
        let before = proof_state(&manager);
        model.policy = rich(tag, hash([case, round, 2]), ROWS);
        let (command, mut response) = reload_command(&model.peers(), &model.policy);
        manager.handle_update(command);
        assert!(manager.first_group_build.is_some(), "case {case}");
        let mut permits = Vec::new();
        for step in 0.. {
            if manager.first_group_build.is_none() {
                break;
            }
            model.read();
            model.encoders.as_mut().unwrap().sent.clear();
            manager.advance_first_group_build();
            let salt = hash([case, round, step]);
            if step == INPUT_PAGES && salt % 4 == 0 {
                // Room for the shared rows and not for the client's own.
                let n = 1 + u8::try_from(salt / 4 % 5).unwrap();
                permits = fill(&manager, n, (salt / 32 % 3) as usize);
                short += usize::from(!permits.is_empty());
            }
            if step >= INPUT_PAGES || salt.is_multiple_of(4) {
                continue;
            }
            assert!(
                manager.first_group_build.is_some(),
                "case {case} page {step}"
            );
            if salt.is_multiple_of(7) {
                model.encoders.as_ref().unwrap().change(salt / 8);
            }
            if salt / 4 % 3 == 0 {
                local(&mut manager, &mut model, salt / 16);
            } else {
                for message in model.send(INPUT[salt as usize / 64 % 3], salt / 256) {
                    manager.handle_update(message);
                    drain_route_chunks(&mut manager);
                }
            }
        }
        model.read();
        moves.push(std::mem::take(&mut model.encoders.as_mut().unwrap().sent));
        drop(permits);
        let back = response.try_recv().unwrap().unwrap();
        checked.push(proof_state(&manager) > before);
        full_pages(|| {
            let events = [
                Event::ClientJoins,
                Event::ClientLeaves,
                Event::ClientFlaps,
                Event::SourceLeaves,
            ];
            if let Some(&event) = events.get((case + round) as usize % 9) {
                for message in model.send(event, 0) {
                    manager.handle_update(message);
                    drain_route_chunks(&mut manager);
                }
                settle(&mut manager);
            }
            walk_pending(&mut manager, &mut model, back.clone());
        });
        pending.push(back);
    }
    let refused = manager.peer_unexportable.iter();
    let refused = refused.flat_map(|(peer, keys)| keys.iter().map(move |key| (peer, key)));
    let mut refused: Vec<_> = refused.map(|row| format!("{row:?}")).collect();
    refused.sort_unstable();
    let mut fallbacks = paced_fallbacks(&manager.metrics);
    fallbacks.retain(|(_, cause, _)| cause != "proof_state");
    let outcome = Outcome {
        pending,
        moves,
        tables: tables(&manager),
        wires: model.clients.into_values().map(|(_, wire)| wire).collect(),
        refused,
        fallbacks,
    };
    (outcome, checked, short)
}

#[test]
fn review_paged_check_matches_the_old_check() {
    let get = |name: &str, or| std::env::var(name).map_or(or, |n| n.parse().unwrap());
    let (first, cases) = (get("REVIEW_FIRST", 0), get("REVIEW_CASES", 100));
    RICH.set(true);
    let (mut met, mut short) = ([[0; 2]; 2], 0);
    for case in first..first + cases {
        let [(paged, checked, n), (at_commit, _, _)] = [false, true].map(|at_commit| {
            ENCODE_AT_COMMIT.set(at_commit);
            history(case)
        });
        ENCODE_AT_COMMIT.set(false);
        short += n;
        assert_eq!(paged.pending, at_commit.pending, "case {case}");
        assert_eq!(paged.fallbacks, at_commit.fallbacks, "case {case}");
        assert_eq!(paged.moves, at_commit.moves, "case {case}");
        assert_eq!(paged.refused, at_commit.refused, "case {case}");
        assert!(paged == at_commit, "case {case}: tables differ");
        for (pending, checked) in paged.pending.iter().zip(checked) {
            met[usize::from(checked)][usize::from(!pending.is_empty())] += 1;
        }
    }
    RICH.set(false);
    eprintln!(
        "[pages, whole table] by [all moved, some handed back]: {met:?}; {short} without room"
    );
}

/// Control communities keep the two best paths from client 1. Its third path
/// is long only under the new policy, and no other client is sent it. The last turn adds that row to the move,
/// so no page encoded it, and the client's limit has to be checked there.
#[test]
fn a_row_that_the_last_turn_adds_is_checked_there() {
    const ROWS: u16 = 512;
    for limit in [4096, 65535] {
        let old = community_chain(OLD);
        let mut exchange = Exchange::with_clients(&old, &[1, 2, 3], PER_CLIENT_BEST);
        for (owner, &member) in (1..).zip(&exchange.members) {
            let limit = if owner == 1 { limit } else { 65535 };
            let encoder = LengthEncoder::new(owner, limit);
            exchange
                .manager
                .peer_export_encoders
                .insert(member, encoder);
        }
        for (source, pref) in [(3, 200), (4, 150), (5, 100)] {
            let routes = (0..ROWS).map(|i| {
                let mut route = make_route_with_lp(prefix(i), source_address(source), pref);
                if i == 7 && source != 5 {
                    AttrSet::edit(&mut route.attributes, |attrs| {
                        attrs.push(PathAttribute::Communities(vec![64601]));
                    });
                }
                route
            });
            let peer = peer_v4(source_address(source));
            let update = test_routes_received(peer, routes.collect());
            exchange.manager.handle_update(update);
            drain_route_chunks(&mut exchange.manager);
        }
        exchange.read();
        let key = (Prefix::V4(prefix(7)), 0);
        assert_eq!(exchange.wire[0][&key].0, peer_v4(source_address(5)));
        exchange.manager.first_group_build_min_routes = 1;
        let mut policies = community_chain(NEW).policies;
        let entries = &mut policies[0].policy.entries;
        let mut long = entries[0].clone();
        long.prefix = Some(key.0);
        long.match_local_pref_le = Some(100);
        long.modifications.set_med = Some(5000);
        entries.insert(0, long);
        let policy = PolicyChain::from_named(policies);
        let (command, mut response) = reload_command(&exchange.members, &policy);
        exchange.manager.handle_update(command);
        while exchange.manager.first_group_build.is_some() {
            exchange.manager.advance_first_group_build();
        }
        exchange.read();
        let refused = if limit == 4096 {
            &exchange.members[..1]
        } else {
            &[]
        };
        assert_eq!(response.try_recv().unwrap().unwrap(), refused);
        let sent = &exchange.wire[0][&key].1;
        let long = sent.contains(&PathAttribute::Med(5000));
        assert_eq!(long, limit == 65535);
    }
}

/// One route is too long for every client. How many rows does the last turn
/// encode, by the number of clients, with and without the pages?
#[test]
fn a_route_too_long_for_all_clients_is_counted() {
    const ROWS: u16 = 1024;
    for at_commit in [true, false] {
        let mut work = Vec::new();
        for clients in [8, 32] {
            let ids: Vec<u8> = (1..=clients).collect();
            let old = community_chain(OLD);
            let mut exchange = Exchange::with_clients(&old, &ids, PER_CLIENT_BEST);
            for (owner, &member) in (1..).zip(&exchange.members) {
                let encoder = LengthEncoder::new(owner, 4096);
                exchange
                    .manager
                    .peer_export_encoders
                    .insert(member, encoder);
            }
            let source = source_address(5);
            let rows = (0..ROWS).map(|i| make_route_with_lp(prefix(i), source, 100));
            let update = test_routes_received(peer_v4(source), rows.collect());
            exchange.manager.handle_update(update);
            drain_route_chunks(&mut exchange.manager);
            exchange.read();
            exchange.manager.first_group_build_min_routes = 1;
            let mut policies = community_chain(NEW).policies;
            let entries = &mut policies[0].policy.entries;
            let mut long = entries[0].clone();
            long.prefix = Some(Prefix::V4(prefix(7)));
            long.modifications.set_med = Some(5000);
            entries.insert(0, long);
            let policy = PolicyChain::from_named(policies);
            ENCODE_AT_COMMIT.set(at_commit);
            let (command, mut response) = reload_command(&exchange.members, &policy);
            exchange.manager.handle_update(command);
            let encoded = || {
                crate::manager::slice_timing::group_work()
                    .get("encoded_rows")
                    .copied()
                    .unwrap_or(0)
            };
            let mut before = encoded();
            while exchange.manager.first_group_build.is_some() {
                before = encoded();
                exchange.manager.advance_first_group_build();
            }
            ENCODE_AT_COMMIT.set(false);
            assert_eq!(response.try_recv().unwrap().unwrap(), exchange.members);
            work.push(encoded() - before);
        }
        eprintln!("whole table at commit {at_commit}: rows for 8 and 32 clients {work:?}");
        // Each other client tries the refused row, not the table.
        assert!(work[1] <= work[0] + 48, "{work:?}");
    }
}
