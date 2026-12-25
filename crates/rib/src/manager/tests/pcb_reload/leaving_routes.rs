//! A reload that denies routes withdraws each one from the clients that had
//! it, and finds these clients without a search per client.
use super::*;
use crate::manager::slice_timing;
use crate::manager::tests::exportability::MockExactExportEncoder;

const PROFILES: [Profile; 4] = [
    Profile {
        per_client_best: false,
        control: false,
    },
    Profile {
        per_client_best: false,
        control: true,
    },
    Profile {
        per_client_best: true,
        control: false,
    },
    PER_CLIENT_BEST,
];

/// Every member moves in the shared step.
fn reload(exchange: &mut Exchange, policy: &PolicyChain) {
    let members = exchange.members.clone();
    let (reply, mut response) = oneshot::channel();
    exchange
        .manager
        .handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements: batch_replacements(&members, policy),
            reply,
        });
    assert_eq!(response.try_recv().unwrap(), Ok(vec![]));
}

/// The table searches of a reload that denies [`PATHS`] routes without
/// control communities. Half of the best paths come from the second client,
/// and every route has another path from a neighbor outside the group.
fn searches(clients: u8, profile: Profile) -> usize {
    let clients: Vec<u8> = (1..=clients).collect();
    let mut exchange = Exchange::with_clients(&community_chain(OLD), &clients, profile);
    for (source, step, preference) in [(2, 2, 300), (3, 1, 200), (4, 1, 100)] {
        let address = source_address(source);
        let rows = (0..PATHS).step_by(step);
        let mut update = test_routes_received(peer_v4(address), vec![]);
        if let RibUpdate::RoutesReceived { announced, .. } = &mut update {
            announced.extend(rows.map(|i| make_route_with_lp(prefix(i), address, preference)));
        }
        exchange.manager.handle_update(update);
        drain_route_chunks(&mut exchange.manager);
    }
    exchange.read();
    let all = usize::from(PATHS);
    let second = if profile.per_client_best {
        all
    } else {
        all / 2
    };
    let had: Vec<usize> = exchange.wire.iter().map(Wire::len).collect();
    assert_eq!(had[..3], [all, second, all]);
    let work = || {
        slice_timing::group_work()
            .get("withdrawn_row_search")
            .copied()
    };
    let before = work().unwrap_or(0);
    reload(&mut exchange, &denying(NEW, |_| {}));
    let searched = work().unwrap_or(0) - before;
    exchange.read();
    assert!(exchange.wire.iter().all(Wire::is_empty));
    searched
}

#[test]
fn a_withdrawn_route_is_searched_once_for_all_clients() {
    for profile in PROFILES {
        let searched = [8, 32].map(|clients| searches(clients, profile));
        assert_eq!(searched, [usize::from(PATHS); 2], "{profile:?}");
    }
}

/// Random paths of clients and other neighbors, with control communities, and
/// a client whose session cannot carry some of them. Each client gets exactly
/// one withdrawal for a route that it had and has no more, and none for any
/// other route.
#[test]
fn each_client_loses_exactly_the_routes_it_had() {
    let mut withdrawn = [0; PROFILES.len()];
    for seed in 0..12 {
        for (profile, withdrawn) in PROFILES.into_iter().zip(&mut withdrawn) {
            // The route's own communities decide, also where the policy
            // removes them.
            let mut old = community_chain(OLD);
            if seed % 3 == 1 {
                let mut chain = old.policies;
                chain[0].policy.entries[0].modifications.communities_remove =
                    (64601..=64605).chain([RS]).collect();
                old = PolicyChain::from_named(chain);
            }
            let new = denying(OLD, |entry| match seed % 4 {
                0 => {}
                1 => entry.match_local_pref_le = Some(200),
                2 => entry.match_local_pref_ge = Some(250),
                _ => entry.match_local_pref_ge = Some(350),
            });
            // The last client refuses these routes, so it never gets them.
            let refusing = MockExactExportEncoder::accepting(1);
            let keys = (0..PATHS).filter(|i| i % 11 == 0);
            refusing.set_profile(2, keys.map(|i| ExactExportKey::Unicast(path_key(i), 0)));
            let start = |policy: &PolicyChain| {
                let mut exchange = Exchange::with_clients(policy, &[1, 2, 3, 5], profile);
                let peer = peer_v4(Ipv4Addr::new(198, 51, 100, 4));
                let (messages, feed) = client_up(4, 0, policy, profile);
                let encoder = RibUpdate::SetPeerExportEncoder {
                    peer,
                    session_id: 0,
                    encoder: refusing.clone(),
                };
                for message in std::iter::once(encoder).chain(messages) {
                    exchange.manager.handle_update(message);
                }
                exchange.members.push(peer);
                exchange.feeds.push(feed);
                exchange.wire.push(Wire::new());
                exchange.announce(seed, |_| true);
                exchange
            };
            let mut moved = start(&old);
            let before = moved.wire.clone();
            let refused = |key: &(Prefix, u32)| key.0 == path_key(0) || key.0 == path_key(11);
            assert!(before[2].keys().any(refused) && !before[4].keys().any(refused));
            let fresh = start(&new);
            let members = moved.members.clone();
            let (reply, mut response) = oneshot::channel();
            moved
                .manager
                .handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                    replacements: batch_replacements(&members, &new),
                    reply,
                });
            let rest = response.try_recv().unwrap().unwrap();
            let shared: Vec<_> = members.iter().map(|peer| !rest.contains(peer)).collect();
            for (ix, rx) in moved.feeds.iter_mut().enumerate() {
                if !shared[ix] {
                    continue;
                }
                let mut lost: Vec<(Prefix, u32)> = Vec::new();
                while let Ok(update) = rx.try_recv().map(delivered) {
                    lost.extend(update.unicast_withdrawals());
                }
                lost.sort_unstable();
                let gone = before[ix]
                    .keys()
                    .filter(|key| !fresh.wire[ix].contains_key(key));
                let gone: Vec<_> = gone.copied().collect();
                assert_eq!(lost, gone, "seed {seed} {profile:?} client {ix}");
                *withdrawn += lost.len();
            }
        }
    }
    eprintln!("withdrawn by profile: {withdrawn:?}");
    assert!(withdrawn.iter().all(|&n| n > 3000), "{withdrawn:?}");
}
