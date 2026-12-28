//! A recovery offers a client only what it was not sent, and only until its
//! maximum is full.

use rustbgpd_policy::datasets::DatasetBindings;

use super::super::cursor_presize::rpol_chain;
use super::super::exportability::MockExactExportEncoder;
use super::*;

const TAGGED: u32 = 65001 << 16 | 1;
const DENY_TAGGED: &str =
    "policy p { term t { if route.communities has 65001:1 { reject } accept } }";

fn prefix(n: u32) -> Prefix {
    let address = Ipv4Addr::from(0x0b00_0000 + n);
    Prefix::V4(Ipv4Prefix::new(address, 32))
}

fn route(source: Ipv4Addr, n: u32, local_pref: u32, tagged: bool) -> Route {
    let mut route = route_with_preference(source, 0, local_pref);
    route.prefix = prefix(n);
    if tagged {
        AttrSet::edit(&mut route.attributes, |attrs| {
            attrs.push(PathAttribute::Communities(vec![TAGGED]));
        });
    }
    route
}

/// Two clients that the routes `refused` can't be sent to.
fn clients(
    mode: ReceiverMode,
    refused: &[u32],
) -> (
    RibManager,
    [PeerId; 2],
    [mpsc::Receiver<OutboundRouteUpdate>; 2],
) {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peers = [1, 2].map(|n| peer_v4(Ipv4Addr::new(10, 113, 0, n)));
    let outs = peers.map(|peer| {
        let encoder = MockExactExportEncoder::accepting(1);
        let paths = refused.iter().flat_map(|&n| (0..3).map(move |id| (n, id)));
        encoder.set_profile(
            1,
            paths.map(|(n, id)| ExactExportKey::Unicast(prefix(n), id)),
        );
        manager.handle_update(RibUpdate::SetPeerExportEncoder {
            peer,
            session_id: 0,
            encoder,
        });
        mode.register(&mut manager, peer)
    });
    (manager, peers, outs)
}

/// The work of a recovery follows what the client lacks, not its table.
#[test]
fn a_freed_place_costs_the_same_in_a_large_table() {
    for mode in RECEIVER_MODES {
        let work = [500, 5000].map(|rows| {
            let (mut manager, peer, mut out) = receiver_manager(mode);
            install(
                &mut manager,
                1,
                limit_config(&[(peer, Some(rows), None)], &[]),
            );
            let table = (0..rows * 2).map(|n| route(FIRST_SOURCE, n, 100, false));
            announce(&mut manager, peer_v4(FIRST_SOURCE), table.collect());
            settle_limit(&mut manager);
            let mut sent = WireRows::new();
            read_wire(&mut out, &mut sent);
            let mut most = 0;
            for turn in 0..9 {
                let gone = *sent.keys().next().unwrap();
                withdraw(&mut manager, peer_v4(FIRST_SOURCE), vec![(gone.0, 0)]);
                let before = crate::manager::slice_timing::checkpoint_count();
                assert!(manager.drain_outbound_limit_recovery());
                let steps = crate::manager::slice_timing::checkpoint_count() - before;
                // The first one reads past the routes of the first table.
                most = most.max(if turn == 0 { 0 } else { steps });
                settle_limit(&mut manager);
                let mut update = WireRows::from([(gone, sent[&gone])]);
                read_wire(&mut out, &mut update);
                assert_eq!(update.len(), 1, "{mode:?}: one route takes the place");
                sent.remove(&gone);
                sent.extend(update);
                assert_eq!(sent.len(), rows as usize, "{mode:?}");
                assert!(ipv4_row(&manager, peer).blocking, "{mode:?}");
            }
            most
        });
        println!("{mode:?} {work:?}");
        assert!(work[1] < 600, "{mode:?}: {work:?}");
    }
}

/// Routes that policy or the wire format refuses do not take the place of a
/// withheld one, wherever the scan finds them.
#[test]
fn a_recovery_reads_past_refused_routes() {
    for mode in RECEIVER_MODES {
        for good in 0..40 {
            let refused: Vec<_> = (0..20).filter(|&n| n != good).collect();
            let (mut manager, [peer, _], [mut out, _]) = clients(mode, &refused);
            let policy = rpol_chain(DENY_TAGGED, &DatasetBindings::new());
            manager
                .replace_peer_export_policy_synchronously(peer, Some(policy))
                .unwrap();
            install(&mut manager, 1, limit_config(&[(peer, Some(1), None)], &[]));
            let first = route(FIRST_SOURCE, 99, 100, false);
            announce(&mut manager, peer_v4(FIRST_SOURCE), vec![first]);
            let rest = (0..40).map(|n| route(FIRST_SOURCE, n, 100, n >= 20 && n != good));
            announce(&mut manager, peer_v4(FIRST_SOURCE), rest.collect());
            settle_limit(&mut manager);
            let mut sent = WireRows::new();
            read_wire(&mut out, &mut sent);
            assert_eq!(distinct_prefixes(&sent), BTreeSet::from([prefix(99)]));
            assert!(ipv4_row(&manager, peer).blocking);
            withdraw(&mut manager, peer_v4(FIRST_SOURCE), vec![(prefix(99), 0)]);
            // A second replay waits until the client has read the first.
            for _ in 0..3 {
                settle_limit(&mut manager);
                read_wire(&mut out, &mut sent);
            }
            let wanted = BTreeSet::from([prefix(good)]);
            assert_eq!(distinct_prefixes(&sent), wanted, "{mode:?} {good}");
            assert!(!ipv4_row(&manager, peer).blocking, "{mode:?} {good}");
        }
    }
}

/// A recovery decides nothing about a refused route that it did not reach.
#[test]
fn a_recovery_keeps_the_refusals_it_does_not_reach() {
    for mode in RECEIVER_MODES {
        let (mut manager, [peer, _], [mut out, _]) = clients(mode, &[0]);
        install(&mut manager, 1, limit_config(&[(peer, Some(1), None)], &[]));
        for n in [0, 1] {
            let row = route(FIRST_SOURCE, n, 100, false);
            announce(&mut manager, peer_v4(FIRST_SOURCE), vec![row]);
        }
        let rest = (2..60).map(|n| route(FIRST_SOURCE, n, 100, false));
        announce(&mut manager, peer_v4(FIRST_SOURCE), rest.collect());
        settle_limit(&mut manager);
        let mut sent = WireRows::new();
        read_wire(&mut out, &mut sent);
        let refused = manager.peer_unexportable[&peer].clone();
        assert_eq!(refused.len(), 1, "{mode:?}");
        for _ in 0..20 {
            let gone = *sent.keys().next().unwrap();
            withdraw(&mut manager, peer_v4(FIRST_SOURCE), vec![(gone.0, 0)]);
            // A recovery that stops at a route more than the room is one too.
            let samples = |manager: &RibManager| {
                super::outbound_limit_actor_samples(&manager.metrics)["recovery"]
            };
            let mut expected = samples(&manager);
            while manager.drain_outbound_limit_recovery() {
                expected += 1;
            }
            assert_eq!(samples(&manager), expected, "{mode:?}");
            settle_limit(&mut manager);
            read_wire(&mut out, &mut sent);
            assert_eq!(distinct_prefixes(&sent).len(), 1, "{mode:?}");
            assert_eq!(manager.peer_unexportable[&peer], refused, "{mode:?}");
        }
    }
}

/// A recovery counts the policy verdicts of the routes it looks at, for a
/// client of a group as for a private one, and not those of the whole table.
#[test]
fn a_recovery_counts_the_routes_it_looks_at() {
    for mode in RECEIVER_MODES {
        let (mut manager, [peer, _], [mut out, _]) = clients(mode, &[]);
        let policy = rpol_chain(DENY_TAGGED, &DatasetBindings::new());
        manager
            .replace_peer_export_policy_synchronously(peer, Some(policy))
            .unwrap();
        install(&mut manager, 1, limit_config(&[(peer, Some(4), None)], &[]));
        let rows = (0..12).map(|n| route(FIRST_SOURCE, n, 100, n >= 9));
        announce(&mut manager, peer_v4(FIRST_SOURCE), rows.collect());
        settle_limit(&mut manager);
        let mut sent = WireRows::new();
        read_wire(&mut out, &mut sent);
        let counts = |manager: &RibManager| {
            let stats = manager.export_policy_counters[&peer].snapshot();
            let peer = peer.to_string();
            let metric = |(policy, action)| {
                let labels = [
                    ("peer", peer.as_str()),
                    ("policy", policy),
                    ("direction", "export"),
                    ("action", action),
                ];
                counter_metric_value(&manager.metrics, "bgp_policy_routes_total", &labels)
                    .to_string()
            };
            let verdicts = [
                stats.export_policy_routes_permitted,
                stats.export_policy_routes_denied,
            ];
            assert_eq!(
                verdicts.map(|count| count.to_string()),
                [("chain_default_permit", "permit"), ("p", "deny")].map(metric)
            );
            verdicts
        };
        let mut before = counts(&manager);
        let mut recover = |manager: &mut RibManager, rows| {
            settle_limit(manager);
            read_wire(&mut out, &mut sent);
            assert_eq!(distinct_prefixes(&sent).len(), rows, "{mode:?}");
            let now = counts(manager);
            let change = [now[0] - before[0], now[1] - before[1]];
            before = now;
            change
        };
        // Room for two of the five withheld: the scan stops at the third.
        install(&mut manager, 2, limit_config(&[(peer, Some(6), None)], &[]));
        let [permitted, denied] = recover(&mut manager, 6);
        assert_eq!(permitted, 3, "{mode:?}");
        assert!(denied <= 3, "{mode:?}: {denied}");
        // Room for all: the scan also passes each denied route once.
        install(
            &mut manager,
            3,
            limit_config(&[(peer, Some(20), None)], &[]),
        );
        assert_eq!(recover(&mut manager, 9), [3, 3], "{mode:?}");
    }
}

/// A recovery of a client of a group counts the denied routes while it scans
/// the table: they cost nothing after the scan.
#[test]
fn a_grouped_recovery_passes_the_denied_routes_once() {
    const SCAN: &str = "limit_recovery_scan";
    for mode in [ReceiverMode::Grouped, ReceiverMode::PerClientBest] {
        let work = [300, 3000].map(|denied| {
            let (mut manager, [peer, _], [mut out, _]) = clients(mode, &[]);
            let policy = rpol_chain(DENY_TAGGED, &DatasetBindings::new());
            manager
                .replace_peer_export_policy_synchronously(peer, Some(policy))
                .unwrap();
            assert!(manager.grouped_member_of(peer).is_some(), "{mode:?}");
            install(&mut manager, 1, limit_config(&[(peer, Some(4), None)], &[]));
            let rows = (0..5 + denied).map(|n| route(FIRST_SOURCE, n, 100, n >= 5));
            announce(&mut manager, peer_v4(FIRST_SOURCE), rows.collect());
            settle_limit(&mut manager);
            let mut sent = WireRows::new();
            read_wire(&mut out, &mut sent);
            assert_eq!(sent.len(), 4, "{mode:?}");
            install(&mut manager, 2, limit_config(&[(peer, Some(9), None)], &[]));
            let work = super::super::work_scaling::checkpoints_in(|| {
                assert!(manager.drain_outbound_limit_recovery());
            });
            read_wire(&mut out, &mut sent);
            assert_eq!(sent.len(), 5, "{mode:?}");
            assert!(work[SCAN] >= denied as usize, "{mode:?}: {work:?}");
            work["checkpoints"] - work[SCAN]
        });
        assert_eq!(work[0], work[1], "{mode:?}");
    }
}

/// After a source has left, a client can still have more routes than the
/// Loc-RIB: the withheld ones are found all the same.
#[test]
fn a_recovery_finds_withheld_routes_of_a_client_that_is_behind() {
    for mode in RECEIVER_MODES {
        let (mut manager, peer, mut out) = receiver_manager(mode);
        install(&mut manager, 1, limit_config(&[(peer, Some(3), None)], &[]));
        let rows = (0..5).map(|n| route(FIRST_SOURCE, n, 100, false));
        announce(&mut manager, peer_v4(FIRST_SOURCE), rows.collect());
        settle_limit(&mut manager);
        let mut sent = WireRows::new();
        read_wire(&mut out, &mut sent);
        let sent = distinct_prefixes(&sent);
        for &gone in &sent {
            manager.loc_rib.recompute(gone, std::iter::empty());
        }
        let unsent = manager.unsent_prefixes(peer, Afi::Ipv4);
        let unsent: BTreeSet<_> = unsent.map(|(_, prefix)| prefix).collect();
        let withheld: BTreeSet<_> = (0..5).map(prefix).collect();
        assert_eq!(unsent, &withheld - &sent, "{mode:?}");
        assert_eq!(unsent.len(), 2, "{mode:?}");
    }
}

struct Rng(u64);

impl Rng {
    /// splitmix64.
    fn below(&mut self, bound: u32) -> u32 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        u32::try_from((z ^ (z >> 31)) % u64::from(bound)).unwrap()
    }
}

/// One client with a maximum and one without. After each settled step the
/// first has the second's routes, as many as fit.
fn history(mode: ReceiverMode, seed: u64) {
    const KEYS: u32 = 24;
    let mut rng = Rng(seed);
    let refused: Vec<_> = (0..KEYS).filter(|_| rng.below(6) == 0).collect();
    let (mut manager, [peer, twin], [mut out, mut twin_out]) = clients(mode, &refused);
    let mut sent = WireRows::new();
    let mut all = WireRows::new();
    let mut maximum = Some(1 + rng.below(KEYS));
    let mut txn = 1;
    install(
        &mut manager,
        txn,
        limit_config(&[(peer, maximum, None)], &[]),
    );
    for step in 0..60 {
        for _ in 0..=rng.below(3) {
            let source = [FIRST_SOURCE, SECOND_SOURCE][rng.below(2) as usize];
            match rng.below(12) {
                0..=3 => {
                    let start = rng.below(KEYS);
                    let rows = (start..KEYS.min(start + 1 + rng.below(12)))
                        .map(|n| route(source, n, 100 + rng.below(3), rng.below(5) == 0))
                        .collect();
                    announce(&mut manager, peer_v4(source), rows);
                }
                4..=8 => {
                    let gone = (0..=rng.below(3)).map(|_| (prefix(rng.below(KEYS)), 0));
                    let gone = gone.collect();
                    withdraw(&mut manager, peer_v4(source), gone);
                }
                9 => {
                    let next = (rng.below(6) != 0).then(|| 1 + rng.below(KEYS));
                    txn += 1;
                    if prepare(&mut manager, txn, limit_config(&[(peer, next, None)], &[])).is_ok()
                    {
                        apply(&mut manager, txn, true).unwrap();
                        maximum = next;
                    }
                }
                10 => {
                    let policy = (rng.below(2) == 0)
                        .then(|| rpol_chain(DENY_TAGGED, &DatasetBindings::new()));
                    for client in [peer, twin] {
                        manager
                            .replace_peer_export_policy_synchronously(client, policy.clone())
                            .unwrap();
                    }
                }
                _ => manager.handle_update(RibUpdate::RouteRefreshRequest {
                    queued: Arc::new(true.into()),
                    peer,
                    session_id: 0,
                    afi: Afi::Ipv4,
                    safi: Safi::Unicast,
                }),
            }
            // A step can leave the recovery behind, or some of its messages
            // unread.
            if rng.below(3) == 0 {
                manager.drain_outbound_limit_recovery();
            }
        }
        for _ in 0..8 {
            settle_limit(&mut manager);
            read_wire(&mut out, &mut sent);
            read_wire(&mut twin_out, &mut all);
        }
        let context = format!("{mode:?} seed {seed} step {step}");
        assert!(!manager.outbound_limit_recovery_pending(), "{context}");
        let has = distinct_prefixes(&sent);
        let wants = distinct_prefixes(&all);
        // Both have the same paths. Their Add-Path IDs can differ.
        let paths = |rows: &WireRows| -> BTreeSet<_> {
            let held = rows.iter().filter(|((prefix, _), _)| has.contains(prefix));
            held.map(|((prefix, _), row)| (*prefix, *row)).collect()
        };
        assert_eq!(paths(&sent), paths(&all), "{context}");
        let most = maximum.map_or(usize::MAX, |maximum| maximum as usize);
        assert_eq!(has.len(), wants.len().min(most), "{context}");
        let row = ipv4_row(&manager, peer);
        assert_eq!(row.usage, has.len() as u64, "{context}");
        // A full client keeps the mark if the withheld routes go away.
        let short = has.len() < wants.len();
        assert!(row.blocking >= short, "{context}");
        assert!(!row.blocking || short || has.len() == most, "{context}");
        let gauge = |name| capacity_gauge(&manager.metrics, name, peer, "ipv4_unicast");
        assert_eq!(
            gauge("bgp_outbound_prefix_blocking"),
            Some(f64::from(u8::from(row.blocking))),
            "{context}"
        );
    }
}

#[test]
fn random_histories_fill_the_maximum() {
    let seeds = std::env::var("LIMIT_HISTORIES").map_or(25, |seeds| seeds.parse().unwrap());
    for mode in RECEIVER_MODES {
        for seed in 0..seeds {
            history(mode, seed);
        }
    }
}
