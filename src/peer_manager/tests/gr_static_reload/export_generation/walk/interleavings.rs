//! One route or session event on either side of a gate install or an export
//! hold release. The tables must end as those of a session that starts with
//! the configuration in force and learns only the routes that are left. The
//! walk above ends each step with a Route Refresh, which would repair a stale
//! export; this reads the tables without one.
use super::*;
use rustbgpd_rib::update::RouteQueryScope;

#[derive(Clone, Copy, Debug)]
enum Event {
    Add,
    Withdraw,
    Down,
    Restart,
    Refresh,
    Inject,
}

fn condition() -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::new(172, 16, 0, 0), 24)
}

async fn inject(tx: &mpsc::Sender<RibUpdate>) {
    let route = route_from_peer(
        Prefix::V4(condition()),
        "192.0.2.1".parse().unwrap(),
        rustbgpd_rib::RouteOrigin::Local,
        0,
        IpAddr::V4(Ipv4Addr::UNSPECIFIED),
    );
    let (reply, done) = oneshot::channel();
    tx.send(RibUpdate::InjectRoute { route, reply })
        .await
        .unwrap();
    done.await.unwrap().unwrap();
}

impl Event {
    async fn deliver(
        self,
        tx: &mpsc::Sender<RibUpdate>,
    ) -> Option<mpsc::Receiver<OutboundRouteUpdate>> {
        let peer = observer_peer();
        let afi = Afi::Ipv4;
        let safi = Safi::Unicast;
        let message = match self {
            Self::Add => update(&[condition()], &[]),
            Self::Withdraw => update(&[], &[condition(), offer(0)[0]]),
            Self::Down => RibUpdate::PeerDown {
                peer,
                session_id: 1,
            },
            Self::Refresh => RibUpdate::RouteRefreshRequest {
                peer,
                session_id: 1,
                afi,
                safi,
                queued: Arc::new(AtomicBool::new(true)),
            },
            Self::Inject => {
                inject(tx).await;
                return None;
            }
            Self::Restart => {
                tx.send(RibUpdate::PeerGracefulRestart {
                    peer,
                    session_id: 1,
                    restart_time: 120,
                    stale_routes_time: 300,
                    gr_families: vec![(afi, safi)],
                    peer_notification_gr: true,
                    peer_llgr_capable: false,
                    peer_llgr_families: vec![],
                    llgr_stale_time: 0,
                })
                .await
                .unwrap();
                assert_eq!(peer_retention(tx, peer).await.stale_routes, 3);
                let receiver = register_observer(tx).await;
                tx.send(update(&[condition(), offer(0)[1]], &[]))
                    .await
                    .unwrap();
                tx.send(RibUpdate::EndOfRib {
                    peer,
                    session_id: 1,
                    afi,
                    safi,
                })
                .await
                .unwrap();
                return Some(receiver);
            }
        };
        tx.send(message).await.unwrap();
        None
    }

    async fn replay(self, tx: &mpsc::Sender<RibUpdate>) {
        let routes = offer(0);
        let survivors = match self {
            Self::Add => vec![routes[0], routes[1], routes[2], condition()],
            Self::Withdraw => routes[1..].to_vec(),
            Self::Restart => vec![routes[1], condition()],
            Self::Down => {
                tx.send(RibUpdate::PeerDown {
                    peer: observer_peer(),
                    session_id: 1,
                })
                .await
                .unwrap();
                return;
            }
            Self::Inject | Self::Refresh => routes.to_vec(),
        };
        tx.send(update(&survivors, &[])).await.unwrap();
        if matches!(self, Self::Inject) {
            inject(tx).await;
        }
    }
}

// Edit the definitions, not the neighbor record: a direct neighbor edit
// mixed with a policy change is not a live-policy transaction.
fn transaction_config(shape: Shape) -> Config {
    let action = if shape.chain == 0 { "permit" } else { "deny" };
    let when = if shape.gate == 0 { "absent" } else { "present" };
    load_test_config(&format!(
        r#"{BASE}
[policy.definitions.out]
default_action = "{action}"
[policy.conditional_advertisements.backup]
advertise_policy = "pass"
advertise_if = "{when}"
condition_prefixes = ["172.16.0.0/24"]
settle_time = 0
{CLIENT}
export_policy_chain = ["out"]
conditional_advertisements = ["backup"]
"#
    ))
}

async fn start(shape: Shape, generation: bool, seed: u64) -> Walk {
    let dir = tempfile::tempdir().unwrap();
    let initial = if generation {
        let file = shape.write(dir.path(), false);
        Config::load_with_diagnostics(file.to_str().unwrap()).unwrap()
    } else {
        transaction_config(shape)
    };
    let (mut f, socket) = Box::pin(client(&initial)).await;
    f.mgr.reconcile_conditional_advertisements().await;
    Walk {
        f,
        socket,
        buf: BytesMut::new(),
        dir,
        random: Random(seed),
    }
}

async fn change_at(walk: &mut Walk, next: Shape, change: Change, event: Event, cut: usize) {
    let current = walk.f.mgr.current_config.clone();
    let fails = change == Change::RolledBackReload;
    let (candidate, datasets) = match change {
        Change::Reload | Change::RolledBackReload => next.stage(walk.dir.path(), fails, &current),
        Change::Transaction | Change::RolledBackTransaction => {
            let candidate = transaction_config(next);
            let diff = crate::config::diff_config(&current, &candidate);
            let class = crate::config::classify_config_transaction_v1(&diff);
            assert!(class.is_committable(), "{class:?}");
            (candidate, PreparedDatasetGeneration::default())
        }
    };
    let (tx, mut rx) = mpsc::channel(64);
    let rib = std::mem::replace(&mut walk.f.mgr.rib_tx, tx);
    // Only the manager's commands take this detour. The other session can
    // still enqueue directly. Put both on one FIFO without a scheduling race.
    // Manager-owned background senders can outlive a generation. Finish
    // after the last acknowledged command, not when all senders disappear.
    let (complete, mut completed) = oneshot::channel();
    let relay = async {
        let mut delivered = false;
        let mut receiver = None;
        loop {
            let command = tokio::select! {
                biased;
                Some(command) = rx.recv() => command,
                result = &mut completed => { result.unwrap(); break; }
            };
            let here = !delivered
                && if cut < 2 {
                    matches!(command, RibUpdate::InstallConditionalAdvertisements { .. })
                } else {
                    matches!(&command, RibUpdate::SetExportReloadHolds { peers, .. } if peers.is_empty())
                };
            if here && cut.is_multiple_of(2) {
                receiver = event.deliver(&rib).await;
            }
            rib.send(command).await.unwrap();
            if here && !cut.is_multiple_of(2) {
                receiver = event.deliver(&rib).await;
            }
            delivered |= here;
        }
        assert!(delivered, "{change:?} missed cut {cut}");
        receiver
    };
    let apply = async {
        match change {
            Change::Reload | Change::RolledBackReload => {
                walk.reload(candidate, datasets, fails).await;
            }
            Change::Transaction | Change::RolledBackTransaction => {
                walk.transaction(candidate, change == Change::Transaction)
                    .await;
            }
        }
        walk.f.mgr.rib_tx = walk.f.rib_tx.clone();
        complete.send(()).unwrap();
    };
    let ((), replacement) = tokio::join!(apply, relay);
    if let Some(receiver) = replacement {
        walk.f.observer.updates = receiver;
    }
    walk.f.mgr.run_due_reconciles().await;
}

/// What a row says apart from the peer handles and times of its own instance.
type Row = (Prefix, IpAddr, IpAddr, bool, Arc<rustbgpd_rib::AttrSet>);

async fn table(f: &Retained, scope: RouteQueryScope) -> Vec<Row> {
    let (reply, result) = oneshot::channel();
    f.rib_tx
        .send(RibUpdate::QueryRoutesPage {
            accept_releasing: false,
            live: false,
            scope,
            filter: None,
            after: None,
            expected_version: None,
            page_size: 16,
            reply,
        })
        .await
        .unwrap();
    let page = result.await.unwrap().unwrap();
    assert!(!page.has_more);
    let rows = page.routes.into_iter().map(|route| {
        let peer = route.peer.addr();
        let (next_hop, stale) = (route.next_hop, route.is_stale);
        (route.prefix, peer, next_hop, stale, route.attributes)
    });
    rows.collect()
}

async fn conditions(f: &Retained) -> Vec<rustbgpd_rib::ConditionalAdvertisementStatus> {
    let (reply, result) = oneshot::channel();
    f.rib_tx
        .send(RibUpdate::QueryConditionalAdvertisements { reply })
        .await
        .unwrap();
    let mut rows = result.await.unwrap();
    for row in &mut rows {
        // The observation started at different instants. All gates use zero debounce.
        row.observed_for = Duration::ZERO;
    }
    rows.sort_by(|a, b| a.name.cmp(&b.name));
    rows
}

/// Removing a retiring gate schedules a dirty-peer resync. Advance the RIB
/// clock, not the route stream: a refresh could repair the state under test.
async fn await_exports(side: &Retained, label: &str) {
    for _ in 0..=3 {
        let (reply, result) = oneshot::channel();
        side.rib_tx
            .send(RibUpdate::QueryOutboundConvergence { reply })
            .await
            .unwrap();
        if result.await.unwrap().pending_peers == 0 {
            return;
        }
        tokio::time::advance(Duration::from_secs(1)).await;
    }
    panic!("{label}: outbound resync still pending");
}

async fn compare(actual: &Retained, fresh: &Retained, label: &str) {
    use RouteQueryScope::{Advertised, Best, Received};
    tokio::time::pause();
    await_exports(actual, label).await;
    await_exports(fresh, label).await;
    tokio::time::resume();
    assert_eq!(conditions(actual).await, conditions(fresh).await, "{label}");
    let observer = observer_peer();
    let scopes = |f: &Retained| {
        let peer = f.source_peer;
        let received = Received {
            peer: Some(observer),
        };
        let to_observer = Advertised { peer: observer };
        [Best, received, Advertised { peer }, to_observer]
    };
    for (scope, expected) in scopes(actual).into_iter().zip(scopes(fresh)) {
        let rows = table(actual, scope).await;
        assert_eq!(rows, table(fresh, expected).await, "{label}: {scope:?}");
        if let Advertised { peer } = scope {
            let count = advertised_count(&actual.rib_tx, peer).await;
            assert_eq!(count, rows.len(), "{label}");
        }
    }
}

async fn history(seed: u64) {
    let mut random = Random(seed);
    let change = [
        Change::Reload,
        Change::RolledBackReload,
        Change::Transaction,
        Change::RolledBackTransaction,
    ][random.below(4)];
    let generation = matches!(change, Change::Reload | Change::RolledBackReload);
    let (old, next) = if generation {
        let old = Shape {
            chain: random.below(4),
            gate: 1 + random.below(4),
            list: 1 + u8::try_from(random.below(2)).unwrap(),
            knob: random.below(2) == 0,
        };
        let next = Shape {
            chain: random.below(4),
            gate: (old.gate + 1 + random.below(4)) % 5,
            list: if random.below(2) == 0 {
                3 - old.list
            } else {
                old.list
            },
            knob: !old.knob,
        };
        (old, next)
    } else {
        let old = Shape {
            chain: random.below(2),
            gate: random.below(2),
            list: 1,
            knob: false,
        };
        (
            old,
            Shape {
                chain: 1 - old.chain,
                gate: 1 - old.gate,
                ..old
            },
        )
    };
    let event = [
        Event::Add,
        Event::Withdraw,
        Event::Down,
        Event::Restart,
        Event::Refresh,
        Event::Inject,
    ][random.below(6)];
    let cut = random.below(if generation { 4 } else { 2 });
    let label = format!("seed {seed}: {old:?} -> {next:?} {change:?} {event:?} cut {cut}");
    let mut live = Box::pin(start(old, generation, seed)).await;
    let mut initial = offer(0).to_vec();
    if matches!(event, Event::Withdraw) {
        initial.push(condition());
    }
    live.f.rib_tx.send(update(&initial, &[])).await.unwrap();
    await_loc_rib_count(&live.f.rib_tx, 1 + initial.len()).await;
    Box::pin(change_at(&mut live, next, change, event, cut)).await;
    let settled = if matches!(change, Change::Reload | Change::Transaction) {
        next
    } else {
        old
    };
    let fresh = Box::pin(start(settled, generation, seed)).await;
    event.replay(&fresh.f.rib_tx).await;
    Box::pin(compare(&live.f, &fresh.f, &label)).await;
    live.f.rib_task.abort();
    fresh.f.rib_task.abort();
}

#[tokio::test]
async fn reload_any_time_matches_a_fresh_exporter() {
    for seed in 1..=crate::test_support::reload_histories(12) {
        tokio::time::timeout(Duration::from_secs(10), Box::pin(history(seed)))
            .await
            .unwrap_or_else(|_| panic!("seed {seed} did not settle"));
    }
}
