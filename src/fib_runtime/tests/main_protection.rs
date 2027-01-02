use super::recursive::{cover, round};
use super::*;
use crate::fib::{prefix_of, prefix_range};

fn prefix(text: &str) -> Prefix {
    let (addr, len) = text.split_once('/').unwrap();
    prefix_of(ip(addr), len.parse().unwrap())
}

fn holds(prefix: Prefix, addr: IpAddr) -> bool {
    let (first, last) = prefix_range(prefix);
    (first..=last).contains(&addr)
}

/// A neighbor that registers during a pass is in no list of that pass. An
/// addition could take over its path, a withdrawal can't.
#[tokio::test]
async fn a_neighbor_that_registers_during_a_pass_stops_additions_to_main() {
    let config = main_config(200);
    let [there, new] = [v4(24), v4(25)].map(|prefix| route(prefix, ip("192.0.2.1")));
    let mut fib = FakeFib::default();
    let mut owned = FibOwnedState::default();
    // Nobody, before the kernel read, and during it.
    for (registers, wanted, expected) in [
        ("never", vec![&there], vec![there.prefix]),
        ("before", vec![&there, &new], vec![there.prefix]),
        ("during", vec![&there, &new], vec![there.prefix]),
        ("before", vec![&new], vec![]),
        ("during", vec![&new], vec![]),
        ("never", vec![&new], vec![new.prefix]),
    ] {
        let changed = Arc::new(std::sync::atomic::AtomicBool::new(registers == "before"));
        fib.on_dump = (registers == "during").then(|| changed.clone());
        let rib = rib_with_changing_peer_groups(
            wanted.into_iter().cloned().collect(),
            BTreeMap::new(),
            changed,
        );
        reconcile_config_for_test(config.clone(), rib, &mut fib, &mut owned).await;
        let rows: Vec<_> = fib.kernel.routes.keys().map(|key| key.prefix).collect();
        assert_eq!(rows, expected, "{registers}");
    }
}

struct Family {
    connected: &'static str,
    /// Routes of the host, each through one of the gateways, or absent.
    statics: [&'static str; 2],
    gateways: [&'static str; 2],
    /// What BGP announces, and the next hops it gives.
    routes: [&'static str; 6],
    hops: [&'static str; 3],
    neighbors: [&'static str; 2],
}

const FAMILIES: [Family; 2] = [
    Family {
        connected: "192.0.2.0/24",
        statics: ["198.51.100.0/24", "198.51.100.9/32"],
        gateways: ["192.0.2.1", "192.0.2.129"],
        routes: [
            "192.0.2.0/25",
            "192.0.2.128/25",
            "198.51.100.0/25",
            "198.51.100.128/25",
            "198.51.100.8/29",
            "203.0.113.0/24",
        ],
        hops: ["198.51.100.9", "198.51.100.200", "192.0.2.77"],
        neighbors: ["192.0.2.200", "198.51.100.100"],
    },
    Family {
        connected: "2001:db8::/64",
        statics: ["2001:db8:2::/64", "2001:db8:2::9/128"],
        gateways: ["2001:db8::1", "2001:db8:0:0:8000::1"],
        routes: [
            "2001:db8::/65",
            "2001:db8:0:0:8000::/65",
            "2001:db8:2::/65",
            "2001:db8:2:0:8000::/65",
            "2001:db8:2::8/125",
            "2001:db8:3::/48",
        ],
        hops: ["2001:db8:2::9", "2001:db8:2:0:8000::9", "2001:db8::77"],
        neighbors: ["2001:db8:0:0:8000::99", "2001:db8:2::100"],
    },
];

#[derive(Clone, Copy, Debug, Default)]
struct Wanted {
    statics: [Option<usize>; 2],
    /// The next hop of each announced route.
    routes: [Option<usize>; 6],
    neighbors: [bool; 2],
}

impl Family {
    /// The host's own longest route to an address, and its gateway.
    fn path(&self, state: &Wanted, addr: IpAddr) -> Option<(u8, Option<IpAddr>)> {
        let statics = (self.statics.iter().zip(state.statics))
            .filter_map(|(text, gateway)| Some((prefix(text), Some(ip(self.gateways[gateway?])))));
        std::iter::once((prefix(self.connected), None))
            .chain(statics)
            .filter(|(prefix, _)| holds(*prefix, addr))
            .map(|(prefix, gateway)| (prefix.prefix_len(), gateway))
            .max_by_key(|(len, _)| *len)
    }

    fn neighbors(&self, state: &Wanted) -> impl Iterator<Item = IpAddr> {
        (self.neighbors.iter().zip(state.neighbors))
            .filter(|(_, up)| *up)
            .map(|(addr, _)| ip(addr))
    }
}

/// Random routes, next hops, neighbors and host routes, with a recursive
/// lookup, against the real kernel. No route of ours may carry an address that
/// the host reaches itself and BGP needs: a neighbor, also one that registers
/// while the pass runs, a next hop as BGP gives it, and the gateway it
/// resolves to. Everything else that BGP wants has to be there.
/// `MAIN_TABLE_SEEDS=FIRST..END` selects the histories.
#[expect(
    clippy::too_many_lines,
    reason = "one history: the change, the pass, and what must be there"
)]
#[tokio::test]
async fn netns_main_table_keeps_the_paths_of_neighbors_and_next_hops() {
    if !netns_gate() {
        return;
    }
    if !is_inner_netns() {
        let ns = NetnsFixture::create("main-paths");
        setup_ipv6_unicast_netns(&ns);
        run_inner_netns(
            &ns,
            "main_protection::netns_main_table_keeps_the_paths_of_neighbors_and_next_hops",
        );
        return;
    }
    let seeds = std::env::var("MAIN_TABLE_SEEDS").unwrap_or_else(|_| "0..4".to_string());
    let (first, end) = seeds.split_once("..").unwrap();
    let mut cfg = main_config(200);
    cfg.tables[0].resolve_via_table = Some(254);
    let link = ifindex("fib0");
    let (mut kept_out, mut installed, mut late) = (0, 0, 0);
    for seed in first.parse::<u64>().unwrap()..end.parse().unwrap() {
        let mut random_state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
        let mut random = |bound: usize| {
            random_state ^= random_state << 13;
            random_state ^= random_state >> 7;
            random_state ^= random_state << 17;
            usize::try_from(random_state >> 32).unwrap() % bound
        };
        let mut fib = LinuxUnicastFib::connect(metrics()).unwrap();
        let mut owned = FibOwnedState::default();
        let mut pending = UnresolvedHolds::default();
        let (status, _) = watch::channel(Arc::default());
        let mut state = [Wanted::default(); 2];
        for step in 0..60 {
            // What the pass reads first. A neighbor can change after that.
            let known = state;
            let mut churn = false;
            for _ in 0..=random(3) {
                let index = random(2);
                let (family, now) = (&FAMILIES[index], &mut state[index]);
                match random(6) {
                    0 => {
                        let index = random(2);
                        let gateway = [None, Some(0), Some(1)][random(3)];
                        let (text, before) = (family.statics[index], now.statics[index]);
                        if before.is_some() {
                            run("ip", &["route", "del", text, "metric", "50"]);
                        }
                        if let Some(gateway) = gateway {
                            let via = family.gateways[gateway];
                            let row = ["route", "add", text, "via", via, "dev", "fib0"];
                            run("ip", &[&row[..], &["onlink", "metric", "50"]].concat());
                        }
                        now.statics[index] = gateway;
                    }
                    1 => {
                        let index = random(2);
                        now.neighbors[index] = !now.neighbors[index];
                        churn = true;
                    }
                    _ => now.routes[random(6)] = [None, Some(0), Some(1), Some(2)][random(4)],
                }
            }
            // Half of the changes of neighbors come before the pass.
            churn &= random(2) == 0;
            let listed = if churn { known } else { state };
            let mut routes = Vec::new();
            let mut answers = Vec::new();
            let mut groups = BTreeMap::new();
            let mut protected: BTreeSet<IpAddr> = (owned.routes.values())
                .flat_map(|route| route.target.next_hops.iter().map(|hop| hop.addr))
                .collect();
            for (index, family) in FAMILIES.iter().enumerate() {
                let now = &state[index];
                for addr in family.neighbors(&listed[index]) {
                    groups.insert(PeerId::from_addr(addr), "dynamic".to_string());
                    protected.insert(addr);
                }
                for (text, hop) in family.routes.iter().zip(now.routes) {
                    if let Some(hop) = hop.map(|hop| ip(family.hops[hop])) {
                        // No route of the host leads to this peer.
                        let peer = ip("203.0.114.1");
                        routes.push(route_from_peer(
                            prefix(text),
                            hop,
                            RouteOrigin::Ebgp,
                            0,
                            peer,
                        ));
                        protected.insert(hop);
                        if let Some((_, gateway)) = family.path(now, hop) {
                            protected.insert(gateway.unwrap_or(hop));
                        }
                    }
                }
                answers.extend(family.hops.map(ip).map(|hop| {
                    let found = family.path(now, hop).map(|(len, gateway)| {
                        let mut cover = cover(gateway);
                        cover.prefix_len = len;
                        cover.members[0].ifindex = link;
                        cover
                    });
                    (hop, found)
                }));
            }
            pending.resolution.update(round(254, answers));
            let before = ours_in_main();
            let others = rows_of_others();
            let churning = Arc::new(std::sync::atomic::AtomicBool::new(churn));
            assert!(
                reconcile_once_with_events(
                    &cfg,
                    &rib_with_changing_peer_groups(routes, groups, churning),
                    &mut fib,
                    &metrics(),
                    &status,
                    &broadcast::channel(1).0,
                    &mut owned,
                    &mut pending,
                    HeldRetry::All,
                    &CancellationToken::new(),
                )
                .await
            );
            let at = format!("seed {seed} step {step}: churn {churn} listed {listed:?} {state:?}");
            assert_eq!(rows_of_others(), others, "{at}");
            let now = ours_in_main();
            for (family, state) in FAMILIES.iter().zip(&state) {
                // The model: every route that has a path and takes over none.
                for (text, hop) in family.routes.iter().zip(state.routes) {
                    let path = hop.and_then(|hop| family.path(state, ip(family.hops[hop])));
                    let takes_over = protected.iter().any(|&addr| {
                        holds(prefix(text), addr)
                            && (family.path(state, addr))
                                .is_some_and(|(len, _)| len < prefix(text).prefix_len())
                    });
                    let expected =
                        path.is_some() && !takes_over && (!churn || before.contains(*text));
                    assert_eq!(now.contains(*text), expected, "{text}, {at}");
                    kept_out += usize::from(path.is_some() && takes_over);
                    installed += usize::from(expected);
                    late += usize::from(path.is_some() && !takes_over && !expected);
                }
                // The kernel: who carries each address that BGP needs.
                let hops = (state.routes.iter().flatten()).map(|hop| ip(family.hops[*hop]));
                let needed: BTreeSet<_> = (hops.clone())
                    .chain(hops.filter_map(|hop| family.path(state, hop)?.1))
                    .chain(family.neighbors(state))
                    .filter(|addr| family.path(state, *addr).is_some())
                    .collect();
                for addr in needed {
                    let text = addr.to_string();
                    let found = run("ip", &["route", "get", "fibmatch", &text]).stdout;
                    let found = String::from_utf8(found).unwrap();
                    // The next pass withdraws a route that was there before
                    // the neighbor.
                    let old = churn
                        && !protected.contains(&addr)
                        && before.contains(found.split(' ').next().unwrap());
                    assert!(!found.contains("proto 201") || old, "{addr}: {found}, {at}");
                }
            }
        }
        // Leave an empty table to the next history.
        for (family, state) in FAMILIES.iter().zip(&state) {
            for (text, gateway) in family.statics.iter().zip(state.statics) {
                if gateway.is_some() {
                    run("ip", &["route", "del", text, "metric", "50"]);
                }
            }
        }
        reconcile_once(
            &cfg,
            &rib_with_routes(Vec::new()),
            &mut fib,
            &metrics(),
            &status,
            &mut owned,
            &CancellationToken::new(),
        )
        .await;
        assert_eq!(ours_in_main(), BTreeSet::new());
    }
    assert!(kept_out > 0 && installed > 0 && late > 0);
    println!("kept out {kept_out}, installed {installed}, put off {late}");
}
