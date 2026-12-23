//! Every client keeps its own record of the paths its policy denies, written
//! in the turn that moves it.
use super::*;
use crate::manager::slice_timing::checkpoint_count;

/// Paths of this preference are denied by one policy and not by the other.
const DENIED: u32 = 1000;

fn source(s: u8) -> PeerId {
    peer_v4(Ipv4Addr::new(203, 0, 113, s))
}

fn records(manager: &RibManager, peer: PeerId) -> HashSet<(PeerId, Prefix)> {
    let keys = retained_policy_rejection_keys(manager, peer);
    keys.iter()
        .map(|key| (key.source_peer, key.prefix))
        .collect()
}

struct Reload {
    /// Records written or removed by the shared move and by each client's own
    /// step after it.
    steps: Vec<usize>,
    visits: usize,
    per_client: usize,
    handed_back: usize,
}

/// `clients` under `old`, with a path of every source for every route.
fn installed(
    clients: u8,
    rows: u16,
    sources: u8,
    deny: fn(u16, u8) -> bool,
    old: &PolicyChain,
) -> Exchange {
    let ids: Vec<u8> = (1..=clients).collect();
    let mut exchange = Exchange::with_clients(old, &ids, PER_CLIENT_BEST);
    for s in 1..=sources {
        register_test_peer(&mut exchange.manager, source(s), 0);
        let routes = (0..rows).map(|i| {
            let pref = u32::from(s) + if deny(i, s) { DENIED } else { 100 };
            make_route_with_lp(prefix(i), Ipv4Addr::new(203, 0, 113, s), pref)
        });
        let update = test_routes_received(source(s), routes.collect());
        exchange.manager.handle_update(update);
        drain_route_chunks(&mut exchange.manager);
        exchange.read();
    }
    exchange
}

/// Move `clients` to or from a policy that denies the paths `deny` selects
/// and compare each of them with the first, which always shares.
fn reload(clients: u8, rows: u16, sources: u8, deny: fn(u16, u8) -> bool, on: bool) -> Reload {
    let (plain, denying) = (
        community_chain(OLD),
        denying(NEW, |entry| entry.match_local_pref_ge = Some(DENIED)),
    );
    let (old, new) = if on {
        (plain, denying)
    } else {
        (denying, plain)
    };
    let mut exchange = installed(clients, rows, sources, deny, &old);
    let members = exchange.members.clone();
    let counters = |manager: &RibManager| -> Vec<_> {
        let count = |peer| manager.export_policy_counters[peer].snapshot();
        members.iter().map(count).collect()
    };
    let written = |manager: &RibManager| -> Vec<usize> {
        let count = |&peer| records(manager, peer).len();
        members.iter().map(count).collect()
    };
    let changed = |before: &[usize], after: &[usize]| -> usize {
        let each = before.iter().zip(after);
        each.map(|(before, after)| before.abs_diff(*after)).sum()
    };
    let (counted, mut before) = (counters(&exchange.manager), written(&exchange.manager));
    let manager = &mut exchange.manager;
    manager.first_group_build_min_routes = 1;
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
        replacements: batch_replacements(&members, &new),
        reply,
    });
    let mut visits = 0;
    while manager.first_group_build.is_some() {
        assert_eq!(written(manager), before);
        let start = checkpoint_count();
        manager.advance_first_group_build();
        visits = checkpoint_count() - start;
    }
    let mut pending = response.try_recv().unwrap().unwrap();
    let handed_back = pending.len();
    assert_eq!(pending, members[members.len() - handed_back..]);
    let mut steps = Vec::new();
    loop {
        let after = written(manager);
        steps.push(changed(&before, &after));
        before = after;
        while manager.optional_destination_retirement_active() {
            manager.advance_optional_destination_retirement();
        }
        if pending.is_empty() {
            break;
        }
        let replacements = batch_replacements(&pending, &new);
        let outcome = manager.apply_paced_export_policies(replacements, None, false);
        pending = outcome.unwrap().pending;
    }
    assert!(manager.dirty_peers.is_empty());
    let handed: &[_] = &[(
        "authoritative_cohort",
        "ineligible_shape",
        f64::from(u32::try_from(handed_back).unwrap()),
    )];
    assert_paced_fallbacks_where(
        &manager.metrics,
        |job| job == "authoritative_cohort",
        if handed_back == 0 { &[] } else { handed },
    );
    let expected: HashSet<_> = (0..rows)
        .flat_map(|i| (1..=sources).map(move |s| (i, s)))
        .filter(|&(i, s)| deny(i, s) && on)
        .map(|(i, s)| (source(s), Prefix::V4(prefix(i))))
        .collect();
    let counts: Vec<_> = counters(manager)
        .iter()
        .zip(&counted)
        .map(|(now, before)| {
            (
                now.export_policy_routes_permitted - before.export_policy_routes_permitted,
                now.export_policy_routes_denied - before.export_policy_routes_denied,
            )
        })
        .collect();
    for (ix, &member) in members.iter().enumerate() {
        assert_eq!(records(manager, member), expected, "client {ix}");
        assert_eq!(counts[ix], counts[0], "client {ix}");
    }
    exchange.read();
    for (ix, wire) in exchange.wire.iter().enumerate() {
        assert_eq!(wire.len(), usize::from(rows), "client {ix}");
        assert_eq!(wire, &exchange.wire[0], "client {ix}");
    }
    Reload {
        steps,
        visits,
        per_client: (0..rows)
            .map(|i| (1..=sources).filter(|&s| deny(i, s)).count())
            .sum(),
        handed_back,
    }
}

/// With more denied paths than routes, one turn writes one client's records
/// however many clients move, and the others take a step each. Forgetting
/// records is cheap, so a policy that stops denying moves everybody at once.
#[test]
fn a_step_writes_the_denied_paths_of_one_client() {
    let [few, many] = [8, 32].map(|clients| {
        let work = reload(clients, 1024, 8, |_, s| s > 2, true);
        eprintln!("clients={clients} steps={:?} {}", work.steps, work.visits);
        assert_eq!(work.per_client, 6 * 1024);
        assert_eq!(work.steps, vec![work.per_client; usize::from(clients)]);
        let forget = reload(clients, 1024, 8, |_, s| s > 2, false);
        eprintln!(
            "clients={clients} forget={:?} {}",
            forget.steps, forget.visits
        );
        assert_eq!(forget.steps, [work.per_client * usize::from(clients)]);
        work.visits
    });
    assert!(many <= few + few / 10, "{few} {many}");
}

/// A few percent of denied paths hand no client back, however many share.
#[test]
fn a_few_denied_paths_leave_every_client_sharing() {
    for clients in [8, 32, 128] {
        for on in [true, false] {
            let few = |i: u16, s: u8| (u32::from(i) * 31 + u32::from(s) * 17) % 100 < 3;
            let work = reload(clients, 2048, 8, few, on);
            eprintln!(
                "on={on} clients={clients} per client={} handed back={} visits={}",
                work.per_client, work.handed_back, work.visits
            );
            assert_eq!(work.handed_back, 0);
        }
    }
}
