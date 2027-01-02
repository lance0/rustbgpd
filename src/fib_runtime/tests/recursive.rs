use super::*;
use crate::kernel_next_hop::{Cover, Key, Member, Snapshot};
use netlink_packet_route::route::{RouteProtocol, RouteType};

fn recursive_config() -> FibRuntimeConfig {
    let mut cfg = config();
    cfg.tables[0].resolve_via_table = Some(254);
    cfg
}

pub(super) fn cover(gateway: Option<IpAddr>) -> Cover {
    Cover {
        prefix_len: 24,
        metric: 10,
        protocol: RouteProtocol::Static,
        kind: RouteType::Unicast,
        live: true,
        members: vec![Member {
            gateway,
            ifindex: 7,
            weight: 1,
        }],
    }
}

pub(super) fn round(
    table: u32,
    entries: impl IntoIterator<Item = (IpAddr, Option<Cover>)>,
) -> Snapshot {
    Snapshot {
        routes: Arc::new(
            entries
                .into_iter()
                .map(|(addr, c)| (Key { table, addr }, c))
                .collect(),
        ),
        started: None,
        completed: Some(tokio::time::Instant::now()),
        degraded: false,
    }
}

#[derive(Default)]
struct Router {
    fib: FakeFib,
    owned: FibOwnedState,
    holds: UnresolvedHolds,
}

impl Router {
    async fn full(
        &mut self,
        cfg: &FibRuntimeConfig,
        rib: &mpsc::Sender<RibUpdate>,
    ) -> watch::Sender<Arc<FibStatusRows>> {
        let (status, _) = watch::channel(Arc::default());
        assert!(
            reconcile_once_with_events(
                cfg,
                rib,
                &mut self.fib,
                &metrics(),
                &status,
                &broadcast::channel(1).0,
                &mut self.owned,
                &mut self.holds,
                HeldRetry::All,
                &CancellationToken::new()
            )
            .await
        );
        status
    }
}

#[tokio::test]
async fn connected_bytes_ecmp_dedup_and_link_local_scope() {
    let mut cfg = recursive_config();
    cfg.tables[0].maximum_paths = Some(2);
    let mut router = Router::default();
    let a = ip("198.51.100.10");
    let b = ip("198.51.100.20");
    let gateway = ip("192.0.2.1");
    let prefix = v4(24);
    let mut connected = cover(None);
    connected.prefix_len = 24;
    router
        .holds
        .resolution
        .update(round(254, [(a, Some(connected))]));
    let rib = rib_with_routes(vec![route(prefix, a)]);
    router.full(&cfg, &rib).await;
    let row = &router.owned.routes[&key(prefix)];
    assert_eq!(
        build_route_message(row),
        build_route_message(&fib_route(prefix, a))
    );
    let rib = rib_with_routes(vec![route(prefix, a), route(prefix, b)]);
    let via = cover(Some(gateway));
    router
        .holds
        .resolution
        .update(round(254, [(a, Some(via.clone())), (b, Some(via.clone()))]));
    let status = router.full(&cfg, &rib).await;
    assert_eq!(status.borrow()[0].next_hops.as_slice(), &[gateway]);
    let mut multiple = via.clone();
    let link_local = ip("fe80::1");
    multiple.members.push(Member {
        gateway: Some(link_local),
        ifindex: 42,
        weight: 3,
    });
    router
        .holds
        .resolution
        .update(round(254, [(a, Some(multiple)), (b, Some(via))]));
    router.full(&cfg, &rib).await;
    let row = &router.owned.routes[&key(prefix)];
    let saved = PersistedFibRoute::from(row).into_route().unwrap();
    let dumped = extract_gateway(&build_route_message(row).unwrap()).unwrap();
    assert_eq!(saved.target, dumped);
    assert_eq!(
        dumped.next_hops,
        [
            FibNextHop::scoped(gateway, 7),
            FibNextHop {
                weight: 3,
                ..FibNextHop::scoped(link_local, 42)
            }
        ]
    );
}

#[tokio::test]
async fn negative_covers_never_fall_back_to_main() {
    let mut cfg = recursive_config();
    cfg.tables[0].resolve_via_table = Some(1000);
    cfg.tables[0].maximum_paths = Some(2);
    let mut router = Router::default();
    let a = ip("198.51.100.10");
    let b = ip("198.51.100.20");
    let rib = rib_with_routes(vec![route(v4(24), a), route(v4(24), b)]);
    let via = cover(Some(ip("192.0.2.1")));
    router
        .holds
        .resolution
        .update(round(254, [(a, Some(via.clone()))]));
    let status = router.full(&cfg, &rib).await;
    assert_eq!(status.borrow()[0].reason, "next_hop_lookup_pending");
    for (answer, reason) in [
        (
            Some(Cover {
                prefix_len: 0,
                ..via.clone()
            }),
            "next_hop_default_route",
        ),
        (
            Some(Cover {
                kind: RouteType::BlackHole,
                ..via.clone()
            }),
            "next_hop_non_unicast",
        ),
        (
            Some(Cover {
                members: Vec::new(),
                ..via.clone()
            }),
            "next_hop_unusable",
        ),
        (None, "next_hop_no_route"),
    ] {
        router
            .holds
            .resolution
            .update(round(1000, [(a, answer.clone()), (b, answer.clone())]));
        let status = router.full(&cfg, &rib).await;
        assert_eq!(status.borrow()[0].reason, reason);
        assert!(router.fib.kernel.routes.is_empty());
        // One lost path must not take the other equal-cost path with it.
        for answers in [
            [(a, answer.clone()), (b, Some(via.clone()))],
            [(a, Some(via.clone())), (b, answer)],
        ] {
            router.holds.resolution.update(round(1000, answers));
            let status = router.full(&cfg, &rib).await;
            assert_eq!(status.borrow()[0].reason, "owned");
            assert_eq!(
                status.borrow()[0].next_hops.as_slice(),
                &[ip("192.0.2.1")],
                "{reason}"
            );
        }
    }
}

/// Groups change while a pass reads the RIB, so it keeps the installed rows.
/// Their gateways are no BGP next hops: looked up, they could lose the route.
#[tokio::test]
async fn peer_group_churn_keeps_recursive_routes_and_their_next_hop() {
    let mut cfg = recursive_config();
    cfg.tables[0].allowed_peer_groups = vec!["transit".to_string()];
    let (hop, gateway) = (ip("198.51.100.10"), ip("192.0.2.1"));
    let row = route(v4(24), hop);
    let (peer, rows) = (row.peer, vec![row]);
    let mut router = Router::default();
    // The gateway is also the next hop of other routes, and has no route.
    let answers = |gateway| [(hop, Some(cover(Some(gateway)))), (ip("192.0.2.1"), None)];
    router.holds.resolution.update(round(254, answers(gateway)));
    let quiet = Arc::default();
    let rib = rib_with_peer_group_churn(rows.clone(), peer, "transit", quiet);
    router.full(&cfg, &rib).await;
    assert_eq!(router.owned.routes[&key(v4(24))].target.primary(), gateway);
    // The neighbor leaves the group, and the groups change again meanwhile.
    let churn = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let rib = rib_with_peer_group_churn(rows, peer, "other", churn);
    router.fib.applied.clear();
    for _ in 0..2 {
        let status = router.full(&cfg, &rib).await;
        assert_eq!(router.fib.applied, [] as [FibOp; 0]);
        assert!(status.borrow().iter().any(|row| row.reason == "owned"));
    }
    // A new path to the BGP next hop still asks for the route.
    let moved = round(254, answers(ip("192.0.2.3")));
    router.holds.resolution.update(moved);
    let mut asked = Vec::new();
    router.holds.resolution.wave(|prefix| asked.push(prefix));
    assert_eq!(asked, [v4(24)]);
}

/// A next hop without an answer yet must not hold back the other paths.
#[tokio::test]
async fn equal_cost_paths_do_not_wait_for_a_pending_member() {
    let mut cfg = recursive_config();
    cfg.tables[0].maximum_paths = Some(3);
    let [a, b, c] = ["198.51.100.10", "198.51.100.20", "198.51.100.30"].map(ip);
    let via = |gateway| Some(cover(Some(ip(gateway))));
    let installed = |router: &Router| {
        let row = router.fib.kernel.routes.get(&key(v4(24)))?;
        Some(row.target.next_hops.iter().map(|hop| hop.addr).collect())
    };
    let mut router = Router::default();
    let rib = rib_with_routes(vec![route(v4(24), a), route(v4(24), b)]);
    let answers = [(a, via("192.0.2.1")), (b, via("192.0.2.2"))];
    router.holds.resolution.update(round(254, answers));
    router.full(&cfg, &rib).await;
    assert_eq!(
        installed(&router),
        Some(vec![ip("192.0.2.1"), ip("192.0.2.2")])
    );
    // B lost its path, and C is new.
    let rib = rib_with_routes(vec![route(v4(24), a), route(v4(24), b), route(v4(24), c)]);
    let answers = [(a, via("192.0.2.1")), (b, None)];
    router.holds.resolution.update(round(254, answers));
    router.full(&cfg, &rib).await;
    assert_eq!(installed(&router), Some(vec![ip("192.0.2.1")]));
    // Nothing usable is known: keep what is installed until C has an answer.
    router
        .holds
        .resolution
        .update(round(254, [(a, None), (b, None)]));
    router.full(&cfg, &rib).await;
    assert_eq!(installed(&router), Some(vec![ip("192.0.2.1")]));
    let answers = [(a, None), (b, None), (c, None)];
    router.holds.resolution.update(round(254, answers));
    router.full(&cfg, &rib).await;
    assert_eq!(installed(&router), None);
}

#[test]
fn flapping_next_hops_do_not_starve_the_last_routes() {
    let hops = [ip("198.51.100.10"), ip("198.51.100.20")];
    let mut intent = FibIntent::default();
    for n in 0..10_000u16 {
        let [high, low] = n.to_be_bytes();
        let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, high, low, 0), 24));
        let hop = hops[usize::from(n % 2)];
        intent.routes.insert(key(prefix), fib_route(prefix, hop));
    }
    let mut resolution = resolution::Resolution::default();
    let owned = FibOwnedState::default();
    resolution.project(&recursive_config(), &mut intent, &owned, None);
    let mut visited = BTreeMap::<Prefix, usize>::new();
    // Both answers change before every wave of 2,048 routes.
    for wave in 0..20u8 {
        let via = Some(cover(Some(IpAddr::from([192, 0, 2, wave]))));
        resolution.update(round(254, hops.map(|hop| (hop, via.clone()))));
        resolution.wave(|prefix| *visited.entry(prefix).or_default() += 1);
    }
    assert_eq!(visited.len(), 10_000);
    assert!(visited.values().all(|&n| n >= 3));
    // After the last change every route is visited again, also those before
    // the place where the interrupted walk went on.
    visited.clear();
    resolution.update(round(254, hops.map(|hop| (hop, Some(cover(None))))));
    for _ in 0..12 {
        resolution.wave(|prefix| *visited.entry(prefix).or_default() += 1);
    }
    assert_eq!(visited.len(), 10_000);
    resolution.wave(|_| panic!("nothing is owed"));
}

#[tokio::test]
async fn routes_without_a_usable_next_hop_share_one_status_value() {
    let hop = ip("198.51.100.10");
    let mut router = Router::default();
    router.holds.resolution.update(round(254, [(hop, None)]));
    let rows = (24..32).map(|len| route(v4(len), hop)).collect();
    router
        .full(&recursive_config(), &rib_with_routes(rows))
        .await;
    let rows: Vec<_> = router.holds.resolution.blocked.values().collect();
    assert_eq!(rows.len(), 8);
    for row in &rows {
        assert_eq!(row.reason.as_str(), "next_hop_no_route");
        assert!(Arc::ptr_eq(row.shared_value(), rows[0].shared_value()));
    }
}

#[tokio::test]
async fn random_igp_histories_match_fresh_start_without_new_full_reads() {
    let cfg = recursive_config();
    let mut live = Router::default();
    live.fib.delta_current = true;
    let hops = [
        ip("198.51.100.10"),
        ip("198.51.100.20"),
        ip("198.51.100.30"),
    ];
    let rows = (0..24u8)
        .map(|n| {
            route(
                Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, n, 0), 24)),
                hops[usize::from(n % 3)],
            )
        })
        .collect();
    let (rib, reads, _) = rib_with_events(rows);
    let status = live.full(&cfg, &rib).await;
    let mut queue = delta::Queue::default();
    queue.after_pass(
        true,
        &mut live.fib,
        &cfg,
        &live.owned,
        &live.holds,
        &status.borrow(),
    );
    let mut answers = hops.map(|a| (a, Some(cover(None))));
    let mut seed = 0x1234_5678_u32;
    for step in 0..64 {
        seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        let n = (seed as usize >> 16) % hops.len();
        answers[n].1 = match seed % 4 {
            0 => None,
            1 => Some(cover(None)),
            2 => Some(cover(Some(ip("192.0.2.1")))),
            _ => Some(cover(Some(ip("192.0.2.3")))),
        };
        let snapshot = round(254, answers.clone());
        let mut failed = round(254, hops.map(|addr| (addr, None)));
        failed.degraded = true;
        live.holds.resolution.update(failed);
        live.holds
            .resolution
            .wave(|_| panic!("failed dump scheduled a withdrawal"));
        live.holds.resolution.update(snapshot.clone());
        let mut window = RouteEventWindow::new();
        let mut count = 0;
        live.holds.resolution.wave(|prefix| {
            count += 1;
            queue.enqueue(Some(prefix), &mut window);
        });
        assert!(count <= if step == 0 { 24 } else { 8 });
        if queue.pending() {
            assert!(
                queue
                    .apply(
                        &cfg,
                        &rib,
                        &mut live.fib,
                        &metrics(),
                        &status,
                        &broadcast::channel(1).0,
                        &mut live.owned,
                        &mut live.holds,
                        &CancellationToken::new(),
                        None,
                    )
                    .await,
                "step {step}"
            );
        }
        let mut fresh = Router::default();
        fresh.holds.resolution.update(snapshot);
        let reference = fresh.full(&cfg, &rib).await;
        assert_eq!(
            live.fib.kernel.routes, fresh.fib.kernel.routes,
            "step {step}"
        );
        assert_eq!(*status.borrow(), *reference.borrow(), "step {step}");
    }
    assert_eq!(live.fib.dump_calls, 1);
    assert_eq!(reads.load(Ordering::SeqCst), 65);
}

/// Routes come and go and next hops move around a limit. Only a change that
/// crosses it, or starts above it, may read the whole RIB and kernel again.
#[expect(
    clippy::too_many_lines,
    reason = "one history: changes, the small update, and the comparison"
)]
#[tokio::test]
async fn limited_histories_read_everything_only_at_the_limit() {
    const LIMIT: usize = 12;
    let mut cfg = recursive_config();
    cfg.tables[0].max_routes = Some(12);
    // More routes than the limit in a table without one.
    let mut open = cfg.tables[0].clone();
    open.name = "open".to_string();
    open.table_id = 1001;
    open.max_routes = None;
    cfg.tables.push(open);
    let prefix = |n: usize| {
        let [_, n] = u16::try_from(n).unwrap().to_be_bytes();
        Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, n, 0), 24))
    };
    // Every fifth prefix is denied.
    let dir = tempfile::tempdir().unwrap();
    let selected = (0..20).filter(|n| n % 5 != 4);
    let list = selected.fold(String::new(), |list, n| format!("{list}10.0.{n}.0/24\n"));
    let snapshot = policy_snapshot(dir.path(), &list);
    let hops = ["198.51.100.10", "198.51.100.20", "198.51.100.30"].map(ip);
    let (mut small, mut whole) = (0, 0);
    for seed in 1..=20u32 {
        let mut state = seed;
        let with_policy = seed % 2 == 0;
        for table in &mut cfg.tables {
            table.policy = with_policy.then(|| "install".to_string());
        }
        cfg.policies = Policies::resolve(&cfg.tables, Some(&snapshot)).unwrap();
        let mut next = |bound: usize| {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (state as usize >> 16) % bound
        };
        let mut live = Router::default();
        live.fib.delta_current = true;
        let mut queue = delta::Queue::default();
        let (mut status, _) = watch::channel(Arc::default());
        let mut answers = hops.map(|hop| (hop, Some(cover(None))));
        let mut paths: BTreeMap<usize, IpAddr> = (0..9).map(|n| (n, hops[n % 3])).collect();
        let mut over = false;
        for step in 0..80 {
            let mut window = RouteEventWindow::new();
            if step > 0 {
                for _ in 0..=next(3) {
                    let n = next(20);
                    if next(2) == 0 && paths.remove(&n).is_some() {
                    } else {
                        paths.insert(n, hops[next(3)]);
                    }
                    queue.enqueue(Some(prefix(n)), &mut window);
                }
                if next(3) == 0 {
                    answers[next(3)].1 = match next(3) {
                        0 => None,
                        1 => Some(cover(None)),
                        _ => Some(cover(Some(ip("192.0.2.1")))),
                    };
                }
            }
            let snapshot = round(254, answers.clone());
            live.holds.resolution.update(snapshot.clone());
            live.holds
                .resolution
                .wave(|prefix| queue.enqueue(Some(prefix), &mut window));
            let rows = paths.iter().map(|(&n, &hop)| route(prefix(n), hop));
            // A local route is rejected for its next hop, not by limit or policy.
            let rows = rows.chain([route(prefix(30), ip("0.0.0.0"))]);
            let (rib, reads, _) = rib_with_events(rows.collect());
            let (metrics, token) = (metrics(), CancellationToken::new());
            let done = queue.pending()
                && queue
                    .apply(
                        &cfg,
                        &rib,
                        &mut live.fib,
                        &metrics,
                        &status,
                        &broadcast::channel(1).0,
                        &mut live.owned,
                        &mut live.holds,
                        &token,
                        None,
                    )
                    .await;
            let at = format!("seed {seed} step {step}: {} routes", paths.len());
            let permitted = paths.keys().filter(|n| !with_policy || **n % 5 != 4);
            let was_over = std::mem::replace(&mut over, permitted.count() > LIMIT);
            if done {
                small += 1;
                assert!(!over, "{at}");
                assert_eq!(reads.load(Ordering::SeqCst), 0, "{at}");
            } else {
                whole += 1;
                assert!(step == 0 || over || was_over, "{at}");
                status = live.full(&cfg, &rib).await;
                let rows = status.borrow().clone();
                queue.after_pass(true, &mut live.fib, &cfg, &live.owned, &live.holds, &rows);
            }
            let kernel = &live.fib.kernel.routes;
            let limited = kernel.keys().filter(|key| key.table_id == 1000).count();
            assert!(limited <= LIMIT, "{at}");
            if !over {
                let mut fresh = Router::default();
                fresh.holds.resolution.update(snapshot);
                let reference = fresh.full(&cfg, &rib).await;
                assert_eq!(*kernel, fresh.fib.kernel.routes, "{at}");
                // Small updates list new rejections by prefix, not by table.
                let sorted = |rows: &FibStatusRows| {
                    let mut rows: Vec<_> = rows.iter().cloned().collect();
                    rows.sort_by_key(|row| {
                        (
                            row.state != FibRuntimeState::Rejected,
                            status_route_key(row),
                        )
                    });
                    rows
                };
                let (live, fresh) = (sorted(&status.borrow()), sorted(&reference.borrow()));
                assert_eq!(live, fresh, "{at}");
            }
        }
    }
    assert!(small > 400 && whole > 200, "{small} small, {whole} whole");
}

/// A small update does not read the rows of other programs, which decide in
/// the main table.
#[tokio::test]
async fn the_main_table_takes_no_small_updates() {
    for (table_id, expected) in [(1000, true), (MAIN_TABLE, false)] {
        let mut cfg = config();
        cfg.tables[0].table_id = table_id;
        cfg.tables[0].max_routes = Some(10);
        let mut live = Router::default();
        live.fib.delta_current = true;
        let rib = rib_with_routes(vec![route(v4(24), ip("192.0.2.1"))]);
        let status = live.full(&cfg, &rib).await;
        let mut queue = delta::Queue::default();
        let rows = status.borrow().clone();
        queue.after_pass(true, &mut live.fib, &cfg, &live.owned, &live.holds, &rows);
        queue.enqueue(Some(v4(24)), &mut RouteEventWindow::new());
        let done = queue.pending()
            && queue
                .apply(
                    &cfg,
                    &rib,
                    &mut live.fib,
                    &metrics(),
                    &status,
                    &broadcast::channel(1).0,
                    &mut live.owned,
                    &mut live.holds,
                    &CancellationToken::new(),
                    None,
                )
                .await;
        assert_eq!(done, expected, "table {table_id}");
    }
}

#[tokio::test]
async fn upgrade_v0904_and_crash_after_delta_before_gateway_moves_again() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("fib-owned.json");
    let mut cfg = recursive_config();
    cfg.owned_state_path = Some(path.clone());
    // v0.90.4 v5: no base generation, protocol or resolver fields.
    write_private_fixture(&path, r#"{"version":5,"tables":[{"name":"edge","table_id":1000,"metric":200,"families":["ipv4_unicast","ipv6_unicast"],"allowed_peer_groups":[],"allowed_neighbors":[],"max_routes":null}],"routes":[{"table_name":"edge","table_id":1000,"metric":200,"prefix_addr":"203.0.113.0","prefix_len":24,"next_hop":"192.0.2.1","next_hops":["192.0.2.1"],"weights":[1],"next_hop_ifindexes":[0],"peer":"198.51.100.1","origin_type":"ebgp","path_id":0}]}"#).unwrap();
    let mut router = Router {
        owned: load_owned_state(&cfg),
        ..Router::default()
    };
    let k = key(v4(24));
    let old = router.owned.routes[&k].clone();
    assert_eq!(old.target.primary(), ip("192.0.2.1"));
    router.fib.kernel.routes.insert(
        k,
        FibKernelRoute {
            protocol: old.protocol,
            target: old.target.clone(),
        },
    );
    router.owned.recovery = Some(FibRecovery {
        until_boot_ms: u64::MAX,
        waiting: [true, false],
    });
    router.owned.routes.get_mut(&k).unwrap().replay = Replay::Awaited;
    router.full(&cfg, &rib_with_routes(Vec::new())).await;
    assert!(router.owned.routes[&k].held());
    let hop = ip("198.51.100.10");
    let rib = rib_with_routes(vec![route(k.prefix, hop)]);
    router.full(&cfg, &rib).await;
    assert_eq!(router.fib.applied, [] as [FibOp; 0]);
    router
        .holds
        .resolution
        .update(round(254, [(hop, Some(cover(Some(ip("192.0.2.3")))))]));
    router.full(&cfg, &rib).await;
    let previous = router.owned.routes[&k].clone();
    assert_eq!(previous.target.primary(), ip("192.0.2.3"));
    let desired = fib_route(k.prefix, ip("192.0.2.4"));
    let op = FibOp::Replace {
        previous,
        desired: desired.clone(),
    };
    delta_receipt::Journal::default()
        .stage(&cfg, &router.owned, &[op])
        .unwrap();
    router.fib.kernel.routes.get_mut(&k).unwrap().target = desired.target.clone();
    router.owned = load_owned_state(&cfg);
    assert_eq!(router.owned.in_flight[&k].target, desired.target);
    let final_hop = ip("192.0.2.5");
    router
        .holds
        .resolution
        .update(round(254, [(hop, Some(cover(Some(final_hop))))]));
    router.full(&cfg, &rib).await;
    assert_eq!(router.fib.kernel.routes[&k].target.primary(), final_hop);
    keep_for_next_start(&cfg, &mut router.owned, &metrics());
    cfg.tables[0].resolve_via_table = None;
    assert_eq!(
        load_owned_state(&cfg).routes[&k].target.primary(),
        final_hop
    );
}

#[tokio::test]
async fn recursive_limit_still_freezes_and_releases_growth() {
    let mut cfg = recursive_config();
    cfg.tables[0].max_routes = Some(1);
    let mut router = Router::default();
    let hop = ip("198.51.100.10");
    let gateway = ip("192.0.2.1");
    router
        .holds
        .resolution
        .update(round(254, [(hop, Some(cover(Some(gateway))))]));
    router
        .full(
            &cfg,
            &rib_with_routes(vec![route(v4(24), hop), route(v4(25), hop)]),
        )
        .await;
    assert!(router.fib.kernel.routes.is_empty());
    router
        .full(&cfg, &rib_with_routes(vec![route(v4(24), hop)]))
        .await;
    assert_eq!(
        router.fib.kernel.routes[&key(v4(24))].target.primary(),
        gateway
    );
}

async fn wait_status(
    rx: &mut watch::Receiver<Arc<FibStatusRows>>,
    prefix: Prefix,
    reason: &str,
    hop: IpAddr,
) {
    let result = tokio::time::timeout(
        Duration::from_secs(5),
        rx.wait_for(|rows| {
            rows.iter().any(|row| {
                row.prefix == prefix && row.reason.as_str() == reason && row.next_hop == Some(hop)
            })
        }),
    )
    .await
    .map(|answer| answer.is_ok());
    assert!(
        matches!(result, Ok(true)),
        "{prefix} {reason} {hop}: {:?}",
        rx.borrow()
    );
}

fn setup_underlay() {
    // The same destination in main must not answer for the configured VRF.
    run(
        "ip",
        &["link", "add", "blue", "type", "vrf", "table", "2001"],
    );
    run("ip", &["link", "set", "blue", "up"]);
    run("ip", &["link", "add", "blue0", "type", "dummy"]);
    run("ip", &["link", "set", "blue0", "master", "blue"]);
    run("ip", &["link", "set", "blue0", "up"]);
    run("ip", &["addr", "add", "192.0.2.10/24", "dev", "blue0"]);
    run(
        "ip",
        &[
            "route",
            "add",
            "198.51.100.10/32",
            "via",
            "192.0.2.5",
            "dev",
            "fib0",
        ],
    );
    run(
        "ip",
        &[
            "route",
            "add",
            "table",
            "2001",
            "default",
            "via",
            "192.0.2.3",
            "dev",
            "blue0",
        ],
    );
    run(
        "ip",
        &[
            "-6",
            "route",
            "add",
            "2001:db8:2::1/128",
            "via",
            "fe80::1",
            "dev",
            "fib0",
        ],
    );
}

#[tokio::test]
async fn netns_recursive_next_hops() {
    if !netns_gate() {
        return;
    }
    if !is_inner_netns() {
        let ns = NetnsFixture::create("recursive");
        setup_ipv6_unicast_netns(&ns);
        run_inner_netns(&ns, "recursive::netns_recursive_next_hops");
        return;
    }
    setup_underlay();
    let mut cfg = recursive_config();
    cfg.tables[0].families = vec!["ipv4_unicast".into()];
    cfg.tables[0].table_id = 2001;
    cfg.tables[0].resolve_via_table = Some(2001);
    let mut v6_table = table("v6", 2002, 200, &["ipv6_unicast"]);
    v6_table.resolve_via_table = Some(254);
    cfg.tables.push(v6_table);
    let hop = ip("198.51.100.10");
    let (rib, reads, _) =
        rib_with_events(vec![route(v4(24), hop), route(v6(64), ip("2001:db8:2::1"))]);
    let (tx, mut rx) = watch::channel(Arc::default());
    let handle = spawn_with_fib(
        cfg,
        rib.clone(),
        rib,
        LinuxUnicastFib::connect(metrics()).unwrap(),
        metrics(),
        tx,
        broadcast::channel(1).0,
        CancellationToken::new(),
        None,
    );
    wait_status(&mut rx, v4(24), "next_hop_default_route", hop).await;
    wait_status(&mut rx, v6(64), "owned", ip("fe80::1")).await;
    assert!(route_show_v6(2002, "2001:db8:1::/64").contains("via fe80::1 dev fib0"));
    for gateway in ["192.0.2.1", "192.0.2.4"] {
        run(
            "ip",
            &[
                "route",
                "replace",
                "table",
                "2001",
                "198.51.100.10/32",
                "via",
                gateway,
                "dev",
                "blue0",
                "metric",
                "10",
            ],
        );
        wait_status(&mut rx, v4(24), "owned", ip(gateway)).await;
        assert!(route_show(2001, "203.0.113.0/24").contains(&format!("via {gateway} dev blue0")));
    }
    run(
        "ip",
        &[
            "route",
            "replace",
            "blackhole",
            "198.51.100.10/32",
            "table",
            "2001",
            "metric",
            "10",
        ],
    );
    wait_status(&mut rx, v4(24), "next_hop_non_unicast", hop).await;
    assert_eq!(route_show(2001, "203.0.113.0/24").trim(), "");
    run(
        "ip",
        &[
            "route",
            "replace",
            "table",
            "2001",
            "198.51.100.10/32",
            "via",
            "192.0.2.1",
            "dev",
            "blue0",
            "metric",
            "10",
        ],
    );
    wait_status(&mut rx, v4(24), "owned", ip("192.0.2.1")).await;
    assert_eq!(
        reads.load(Ordering::SeqCst),
        1,
        "IGP changes triggered a full RIB walk"
    );
    handle.shutdown().await;
    assert_eq!(route_show(2001, "203.0.113.0/24").trim(), "");
}

/// The pass for a new table set fails after it rebuilt the resolver state.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn netns_recursive_refused_edit_still_follows_the_kernel() {
    if !netns_gate() {
        return;
    }
    if !is_inner_netns() {
        let ns = NetnsFixture::create("recurse-edit");
        setup_unicast_netns(&ns);
        run_inner_netns(
            &ns,
            "recursive::netns_recursive_refused_edit_still_follows_the_kernel",
        );
        return;
    }
    let via = |gateway| {
        let route = format!("route replace 198.51.100.10/32 via {gateway} dev fib0");
        run("ip", &route.split(' ').collect::<Vec<_>>());
    };
    via("192.0.2.5");
    let hop = ip("198.51.100.10");
    let cfg = recursive_config();
    let mut edited = cfg.tables.clone();
    edited[0].resolve_via_table = None;
    let fail_next_dump = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let fib = FakeFib {
        fail_next_dump: Some(Arc::clone(&fail_next_dump)),
        ..FakeFib::default()
    };
    let (rib, _, _) = rib_with_events(vec![route(v4(24), hop)]);
    let (tx, mut rx) = watch::channel(Arc::default());
    let handle = spawn_with_fib(
        cfg,
        rib.clone(),
        rib,
        fib,
        metrics(),
        tx,
        broadcast::channel(1).0,
        CancellationToken::new(),
        None,
    );
    wait_status(&mut rx, v4(24), "owned", ip("192.0.2.5")).await;
    fail_next_dump.store(true, Ordering::SeqCst);
    let (reply, outcome) = oneshot::channel();
    let command = FibRuntimeCommand::OwnedReplaceTables {
        tables: edited,
        reply,
    };
    handle.command_sender().send(command).await.unwrap();
    assert!(matches!(
        outcome.await.unwrap(),
        OwnedFibReplaceOutcome::RejectedNoEffect(_)
    ));
    // Long before the next periodic pass.
    via("192.0.2.4");
    wait_status(&mut rx, v4(24), "owned", ip("192.0.2.4")).await;
    handle.shutdown().await;
}

fn wait_route(needles: &[&str]) {
    for _ in 0..100 {
        let shown = route_show(2001, "198.51.100.0/24");
        if needles.iter().all(|needle| shown.contains(needle)) {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("{needles:?}: {}", route_show(2001, "198.51.100.0/24"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn netns_recursive_own_cover_and_exact_links() {
    if !netns_gate() {
        return;
    }
    if !is_inner_netns() {
        let ns = NetnsFixture::create("recurse-links");
        setup_unicast_netns(&ns);
        run_inner_netns(&ns, "recursive::netns_recursive_own_cover_and_exact_links");
        return;
    }
    let ip_cmd = |args: &str| run("ip", &args.split(' ').collect::<Vec<_>>());
    ip_cmd("link add fib1 type dummy");
    ip_cmd("link set fib1 up");
    ip_cmd("addr add 203.0.113.1/32 dev fib1");
    ip_cmd("route add 192.0.2.0/24 dev fib0 table 2001");
    ip_cmd("route add 198.51.0.0/16 via 192.0.2.1 dev fib0 table 2001");
    let mut cfg = recursive_config();
    cfg.tables[0].table_id = 2001;
    cfg.tables[0].resolve_via_table = Some(2001);
    let own = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24));
    // This route covers its own next hop as soon as it is installed.
    let (rib, _, _) = rib_with_events(vec![route(own, ip("198.51.100.10"))]);
    let (tx, mut rx) = watch::channel(Arc::default());
    let handle = spawn_with_fib(
        cfg,
        rib.clone(),
        rib,
        LinuxUnicastFib::connect(metrics()).unwrap(),
        metrics(),
        tx,
        broadcast::channel(1).0,
        CancellationToken::new(),
        None,
    );
    wait_status(&mut rx, own, "owned", ip("192.0.2.1")).await;
    rx.mark_unchanged();
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(!rx.has_changed().unwrap(), "{:?}", rx.borrow());
    // No subnet of the destination table holds this gateway.
    ip_cmd("route replace 198.51.0.0/16 via 10.255.0.9 dev fib1 onlink table 2001");
    wait_route(&["via 10.255.0.9 dev fib1"]);
    ip_cmd("route replace 198.51.0.0/16 via 10.255.0.9 dev fib0 onlink table 2001");
    wait_route(&["via 10.255.0.9 dev fib0"]);
    ip_cmd(
        "route replace 198.51.0.0/16 table 2001 nexthop via 10.255.0.9 dev fib0 onlink \
         nexthop via 10.255.0.9 dev fib1 onlink",
    );
    wait_route(&["via 10.255.0.9 dev fib0", "via 10.255.0.9 dev fib1"]);
    handle.shutdown().await;
    assert_eq!(route_show(2001, "198.51.100.0/24").trim(), "");
}

/// Groups, next hops and the routes of other programs change, often while a
/// pass reads the RIB. Such a pass keeps our rows in the main table without a
/// new lookup, but a row of another program must still take ours out.
/// `MAIN_TABLE_SEEDS=FIRST..END` selects the histories.
#[cfg(target_os = "linux")]
#[expect(
    clippy::too_many_lines,
    reason = "one history: the change, the pass, and what must be there"
)]
#[tokio::test]
async fn netns_recursive_main_table_gives_way_during_group_changes() {
    if !netns_gate() {
        return;
    }
    if !is_inner_netns() {
        let ns = NetnsFixture::create("main-groups");
        setup_ipv6_unicast_netns(&ns);
        run_inner_netns(
            &ns,
            "recursive::netns_recursive_main_table_gives_way_during_group_changes",
        );
        return;
    }
    let seeds = std::env::var("MAIN_TABLE_SEEDS").unwrap_or_else(|_| "0..4".to_string());
    let (first, end) = seeds.split_once("..").unwrap();
    let mut cfg = main_config(200);
    cfg.tables[0].resolve_via_table = Some(254);
    cfg.tables[0].allowed_peer_groups = vec!["transit".to_string()];
    let hops = ["198.51.100.10", "2001:db8:2::1"].map(ip);
    let gateways = [["192.0.2.1", "192.0.2.3"], ["2001:db8::1", "2001:db8::3"]];
    let prefixes: [(Prefix, usize); 4] = [(v4(24), 0), (v6(64), 1), (v4(25), 0), (v6(65), 1)];
    let (mut gave_way, mut stayed, mut kept_old_gateway) = (0, 0, 0);
    for seed in first.parse::<u64>().unwrap()..end.parse().unwrap() {
        let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
        let mut random = |bound: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            usize::try_from(state >> 32).unwrap() % bound
        };
        let mut fib = LinuxUnicastFib::connect(metrics()).unwrap();
        let mut owned = FibOwnedState::default();
        let mut holds = UnresolvedHolds::default();
        let (status, _) = watch::channel(Arc::default());
        let (mut wanted, mut member, mut gateway) = ([true; 4], true, Some(0));
        let mut theirs = BTreeSet::new();
        let mut toggle = |index: usize, metric: &'static str| {
            let (prefix, v6) = prefixes[index];
            let (family, via) = [("-4", "192.0.2.9"), ("-6", "2001:db8::9")][v6];
            let known = theirs.remove(&(index, metric));
            let verb = if known { "del" } else { "add" };
            let prefix = prefix.to_string();
            let row = [family, "route", verb, &prefix, "via", via, "metric", metric];
            run("ip", &row);
            if !known {
                theirs.insert((index, metric));
            }
            theirs.clone()
        };
        let mut others = BTreeSet::new();
        for step in 0..40 {
            let mut churn = step > 3 && random(2) == 0;
            match if step < 4 { step } else { 4 + random(5) } {
                0 => {}
                // The neighbor leaves the group, and another program installs
                // one of the prefixes before the pass reads the kernel.
                1 => {
                    (member, churn) = (false, true);
                    others = toggle(0, "50");
                }
                // It comes back, and then the next hop moves during a change.
                2 => member = true,
                3 => (gateway, churn) = (Some(1), true),
                4 => member = !member,
                5 => gateway = [None, Some(0), Some(1)][random(3)],
                6 => {
                    let index = random(4);
                    wanted[index] = !wanted[index];
                }
                _ => others = toggle(random(4), ["50", "900"][random(2)]),
            }
            holds.resolution.update(round(
                254,
                [0, 1].map(|family| {
                    let found = gateway.map(|n: usize| {
                        let mut cover = cover(Some(ip(gateways[family][n])));
                        cover.members[0].ifindex = ifindex("fib0");
                        cover
                    });
                    (hops[family], found)
                }),
            ));
            let routes: Vec<_> = (0..4)
                .filter(|index| wanted[*index])
                .map(|index| route(prefixes[index].0, hops[prefixes[index].1]))
                .collect();
            let peer = route(v4(24), hops[0]).peer;
            let group = if member { "transit" } else { "other" };
            let churning = Arc::new(std::sync::atomic::AtomicBool::new(churn));
            let (before, foreign) = (our_gateways_in_main(), rows_of_others());
            assert!(
                reconcile_once_with_events(
                    &cfg,
                    &rib_with_peer_group_churn(routes, peer, group, churning),
                    &mut fib,
                    &metrics(),
                    &status,
                    &broadcast::channel(1).0,
                    &mut owned,
                    &mut holds,
                    HeldRetry::All,
                    &CancellationToken::new(),
                )
                .await
            );
            let at = format!(
                "seed {seed} step {step}: churn {churn} member {member} gateway {gateway:?} \
                 wanted {wanted:?} others {others:?}"
            );
            assert_eq!(rows_of_others(), foreign, "{at}");
            let now = our_gateways_in_main();
            for (index, (prefix, v6)) in prefixes.iter().enumerate() {
                let name = prefix.to_string();
                let other = others.iter().any(|(theirs, _)| *theirs == index);
                let was = before.contains_key(&name);
                // While groups change nothing is added. A row goes if the next
                // hop of a route that still belongs here has no path.
                let passes = if churn {
                    was && !(member && gateway.is_none())
                } else {
                    member && gateway.is_some()
                };
                let expected = !other && wanted[index] && passes;
                assert_eq!(now.contains_key(&name), expected, "{name}, {at}");
                if churn {
                    gave_way += usize::from(was && other);
                    stayed += usize::from(expected && !member);
                    if expected {
                        assert_eq!(now[&name], before[&name], "{name}, {at}");
                        let moved = gateway.is_some_and(|n| now[&name] != gateways[*v6][n]);
                        kept_old_gateway += usize::from(moved);
                    }
                } else if expected {
                    assert_eq!(now[&name], gateways[*v6][gateway.unwrap()], "{name}, {at}");
                }
            }
        }
        // Leave an empty table to the next history.
        for (index, metric) in others {
            toggle(index, metric);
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
    assert!(gave_way > 0 && stayed > 0 && kept_old_gateway > 0);
    println!("gave way {gave_way}, stayed {stayed}, old gateway {kept_old_gateway}");
}

/// Run in the same isolated kernel fixture as the recursive reader, but
/// subscribe as a reflector. Each edit alone must beat the periodic read.
#[tokio::test]
async fn netns_tracking_route_and_link_wakes() {
    if !netns_gate() {
        return;
    }
    if !is_inner_netns() {
        let ns = NetnsFixture::create("tracking");
        setup_ipv6_unicast_netns(&ns);
        run_inner_netns(&ns, "recursive::netns_tracking_route_and_link_wakes");
        return;
    }
    let (requests, mut snapshots) = crate::kernel_next_hop::spawn_tracking();
    let keys = ["198.51.100.10", "2001:db8:2::1"].map(|addr| Key {
        table: 254,
        addr: ip(addr),
    });
    requests.send_replace(Arc::new(keys.into()));
    tokio::time::timeout(Duration::from_secs(3), snapshots.changed())
        .await
        .unwrap()
        .unwrap();
    assert!(!snapshots.borrow().degraded);
    for key in keys {
        for action in ["add", "del"] {
            run(
                "ip",
                &["route", action, &key.addr.to_string(), "dev", "fib0"],
            );
            tokio::time::timeout(
                Duration::from_millis(400),
                snapshots
                    .wait_for(|s| !s.degraded && s.routes[&key].is_some() == (action == "add")),
            )
            .await
            .expect("route event before the safety poll")
            .unwrap();
        }
    }
    // Linux drops the IPv4 routes of a deleted nexthop object silently.
    let addr = keys[0].addr.to_string();
    run("ip", &["nexthop", "add", "id", "9", "dev", "fib0"]);
    run("ip", &["route", "add", &addr, "nhid", "9"]);
    for (up, delete) in [(true, None), (false, Some(["nexthop", "del", "id", "9"]))] {
        if let Some(args) = &delete {
            run("ip", args);
        }
        tokio::time::timeout(
            Duration::from_millis(400),
            snapshots.wait_for(|s| !s.degraded && s.routes[&keys[0]].is_some() == up),
        )
        .await
        .expect("nexthop event before the safety poll")
        .unwrap();
    }
    // A pure link attribute change emits no route message.
    run("ip", &["link", "set", "fib0", "alias", "rr-test"]);
    tokio::time::timeout(Duration::from_millis(400), snapshots.changed())
        .await
        .expect("link event before the safety poll")
        .unwrap();
    assert!(!snapshots.borrow().degraded);
    // Neither a request nor an event shortens the rest between two reads.
    let begun = std::time::Instant::now();
    for _ in 0..3 {
        requests.send_modify(|_| {});
        snapshots.changed().await.unwrap();
    }
    assert!(begun.elapsed() >= Duration::from_millis(200));
}
