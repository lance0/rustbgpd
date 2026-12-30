//! Count registry scans, not the separate peer roster and table sweeps.

use super::registry_history::join;
use super::*;
use crate::manager::grouped_move_work::measured;

const UNITS: [&str; 8] = [
    "intern chain slots",
    "group key comparisons",
    "group gauge visits",
    "reclaim chain release slots",
    "reclaim group key visits",
    "existing chain slots",
    "existing group slots",
    "reclaim retained chain slots",
];

#[derive(Clone, Copy, Debug)]
enum Action {
    Join,
    Reconnect,
    Unchanged,
    Changed,
}

fn visits(action: Action, clients: usize, retired: usize) -> [usize; UNITS.len()] {
    let initial = if matches!(action, Action::Join) {
        1
    } else {
        clients
    };
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let mut policy = community_chain(0xfde8_2101);
    let peers: Vec<_> = (0..initial)
        .map(|i| peer_v4(Ipv4Addr::new(10, 47, 0, u8::try_from(i).unwrap())))
        .collect();
    let mut receivers: Vec<_> = peers
        .iter()
        .map(|&peer| join(&mut manager, peer, 1, None, Some(policy.clone())))
        .collect();
    if retired != 0 {
        // Also retire group zero. On the old registry even the first live
        // match must then walk all the preceding empty slots.
        manager.update_groups.add_retired_groups(retired - 1);
        policy = community_chain(0xfde8_2102);
        manager
            .apply_export_policy_replacements_synchronously(batch_replacements(&peers, &policy))
            .unwrap();
    }
    assert_eq!(manager.grouped_member_of(peers[0]), Some(retired));
    let ((), work) = measured(|| match action {
        Action::Join => {
            for i in 0..clients {
                let peer = peer_v4(Ipv4Addr::new(10, 47, 1, u8::try_from(i).unwrap()));
                receivers.push(join(&mut manager, peer, 1, None, Some(policy.clone())));
            }
        }
        Action::Reconnect => {
            for &peer in &peers {
                receivers.push(join(&mut manager, peer, 2, Some(1), Some(policy.clone())));
            }
        }
        Action::Changed | Action::Unchanged => {
            if matches!(action, Action::Changed) {
                policy = community_chain(0xfde8_2103);
            }
            let residual = manager
                .apply_export_policy_replacements_deferring_residual(batch_replacements(
                    &peers, &policy,
                ))
                .unwrap();
            assert_eq!(residual, Vec::<PeerId>::new());
        }
    });
    let counts = UNITS.map(|unit| work.total(unit));
    eprintln!("{action:?} clients={clients} retired={retired} visits={counts:?}");
    assert!(counts[0] >= clients && counts[1] >= clients);
    counts
}

fn check(action: Action) {
    let [small, middle, large] = [8, 16, 32].map(|clients| {
        let rows = [0, 1_000, 20_000].map(|retired| visits(action, clients, retired));
        assert_eq!(rows, [rows[0]; 3], "{action:?} clients={clients}");
        rows[0]
    });
    // Compare work per additional client. The first mover creates the
    // destination, so it checks one fewer key than every subsequent mover.
    for (i, unit) in UNITS.iter().enumerate() {
        assert_eq!(
            large[i] - middle[i],
            2 * (middle[i] - small[i]),
            "{action:?} {unit}: {small:?} -> {middle:?} -> {large:?}"
        );
    }
}

#[test]
fn join_existing_group() {
    check(Action::Join);
}

#[test]
fn reconnect_every_client() {
    check(Action::Reconnect);
}

#[test]
fn unchanged_command() {
    check(Action::Unchanged);
}

#[test]
fn changed_command() {
    check(Action::Changed);
}
