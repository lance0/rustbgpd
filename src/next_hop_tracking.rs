//! Linux underlay preference for reflectors. The shared reader supplies the
//! longest cover; never search behind a rejected or too-broad winner.
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use netlink_packet_route::route::{RouteProtocol, RouteType};
use rustbgpd_rib::RibManager;
use rustbgpd_rib::manager::{NEXT_HOP_EXPIRY, NextHopVerdicts};
use rustbgpd_telemetry::{BgpMetrics, NextHopTrackingGauges};
use rustbgpd_wire::Prefix;
use tokio::sync::watch;
use tokio::time::Instant;

use crate::kernel_next_hop::{self, Cover, Key, Snapshot};

// One and five seconds of reads every 500 ms; a large table is read less often
// and takes longer. The margin keeps a read that
// ends a little early from costing another one.
const LOSS_HOLD: Duration = Duration::from_millis(900);
/// Longer than the loss, so an exit that flaps moves its routes once.
const RECOVERY_HOLD: Duration = Duration::from_millis(4_900);
type Inventory = Arc<HashMap<IpAddr, u8>>;

const MAIN: u32 = 254;
/// Linux looks here first. An own address has no main-table route in IPv4.
const LOCAL: u32 = 255;

fn keys(addr: IpAddr) -> [Key; 2] {
    [MAIN, LOCAL].map(|table| Key { table, addr })
}

fn reachable(snapshot: &Snapshot, addr: IpAddr, min_len: u8) -> bool {
    let [main, local] = keys(addr).map(|key| snapshot.routes[&key].as_ref());
    local.is_some_and(|cover| cover.kind == RouteType::Local)
        || main.is_some_and(|cover| usable(cover, min_len))
}

fn usable(cover: &Cover, min_len: u8) -> bool {
    cover.kind == RouteType::Unicast
        && cover.protocol != RouteProtocol::Bgp
        && cover.prefix_len >= min_len
        && cover.live
}

#[derive(Default)]
struct Hold {
    stable: NextHopVerdicts,
    // Each entry is the first complete observation opposite to the installed
    // bit. Only a later confirming round can commit the change.
    pending: HashMap<IpAddr, Instant>,
}

impl Hold {
    fn retain(&mut self, wanted: &Inventory) {
        self.pending.retain(|addr, _| wanted.contains_key(addr));
        if self
            .stable
            .down
            .iter()
            .any(|addr| !wanted.contains_key(addr))
        {
            Arc::make_mut(&mut self.stable.down).retain(|addr| wanted.contains_key(addr));
        }
    }

    fn all_down(&self, wanted: &Inventory) -> bool {
        !wanted.is_empty() && self.stable.down.len() == wanted.len()
    }

    fn observe(&mut self, wanted: &Inventory, snapshot: &Snapshot, since: Instant) -> bool {
        if snapshot.degraded {
            // A failed read is no evidence. It starts a loss over, but not a
            // recovery: route churn can interrupt a dump every few seconds,
            // and would hold a good next hop down for as long.
            self.pending
                .retain(|addr, _| self.stable.down.contains(addr));
            return false;
        }
        let Some(at) = snapshot.completed else {
            return false;
        };
        // A round begun for an older inventory cannot confirm a missing key.
        if at < since
            || snapshot.routes.len() != wanted.len() * 2
            || wanted
                .keys()
                .any(|&addr| !snapshot.routes.contains_key(&keys(addr)[0]))
        {
            return false;
        }
        if self
            .stable
            .completed
            .is_some_and(|last| at >= last + NEXT_HOP_EXPIRY)
        {
            *self = Self::default();
        }
        // At start and after an expired answer nothing is known yet: take what
        // Linux has now. An address that joins later waits like the rest.
        let first = self.stable.completed.is_none();
        for (&addr, &len) in wanted.as_ref() {
            let wait = |lost| if lost { LOSS_HOLD } else { RECOVERY_HOLD };
            let lost = !reachable(snapshot, addr, len);
            if lost == self.stable.down.contains(&addr) {
                self.pending.remove(&addr);
            } else if first || at >= *self.pending.entry(addr).or_insert(at) + wait(lost) {
                self.pending.remove(&addr);
                let down = Arc::make_mut(&mut self.stable.down);
                if lost {
                    down.insert(addr);
                } else {
                    down.remove(&addr);
                }
            }
        }
        self.stable.completed = Some(at);
        true
    }
}

async fn run(
    mut inventory: watch::Receiver<Inventory>,
    answers: watch::Sender<NextHopVerdicts>,
    requests: watch::Sender<Arc<HashSet<Key>>>,
    mut snapshots: watch::Receiver<Snapshot>,
    gauges: NextHopTrackingGauges,
) {
    let mut wanted = Inventory::default();
    let mut since = Instant::now();
    let mut hold = Hold::default();
    let mut reading = true;
    loop {
        tokio::select! {
            biased;
            () = answers.closed() => return,
            changed = inventory.changed() => {
                if changed.is_err() { return; }
                let next = inventory.borrow_and_update().clone();
                if next == wanted { continue; }
                since = Instant::now();
                let was_all_down = hold.all_down(&wanted);
                wanted = next;
                hold.retain(&wanted);
                // The last reachable one may have left with its routes.
                if !was_all_down && hold.all_down(&wanted) {
                    log_changes(&HashSet::new(), &hold.stable.down, wanted.len());
                }
                if wanted.is_empty() {
                    gauges.degraded.set(0);
                    hold = Hold::default();
                } else if !reading {
                    gauges.degraded.set(1);
                }
                gauges.publish(wanted.len(), hold.stable.down.len());
                answers.send_replace(hold.stable.clone());
                requests.send_replace(Arc::new(wanted.keys().copied().flat_map(keys).collect()));
            }
            changed = snapshots.changed(), if reading => {
                if changed.is_err() {
                    gauges.degraded.set(i64::from(!wanted.is_empty()));
                    reading = false;
                    continue;
                }
                let snapshot = snapshots.borrow_and_update().clone();
                if wanted.is_empty() { continue; }
                let before = Arc::clone(&hold.stable.down);
                if hold.observe(&wanted, &snapshot, since) {
                    gauges.degraded.set(0);
                    gauges.publish(wanted.len(), hold.stable.down.len());
                    log_changes(&before, &hold.stable.down, wanted.len());
                    answers.send_replace(hold.stable.clone());
                } else if snapshot.degraded { gauges.degraded.set(1); }
            }
            // The RIB drops the answer at this moment by itself. Say so.
            () = tokio::time::sleep_until(
                hold.stable.completed.unwrap_or(since) + NEXT_HOP_EXPIRY
            ), if hold.stable.completed.is_some() => {
                let unreachable = std::mem::take(&mut hold).stable.down.len();
                gauges.publish(wanted.len(), 0);
                answers.send_replace(hold.stable.clone());
                if unreachable > 0 {
                    tracing::warn!(
                        watched = wanted.len(),
                        unreachable,
                        "kernel next-hop reads keep failing, so unreachable next hops count as reachable again"
                    );
                }
            }
        }
    }
}

/// One line per change, naming a few addresses. The hold bounds the rate.
fn log_changes(before: &HashSet<IpAddr>, after: &HashSet<IpAddr>, watched: usize) {
    let some = |of: &HashSet<IpAddr>, without: &HashSet<IpAddr>| {
        let mut list: Vec<_> = of.difference(without).copied().collect();
        list.sort_unstable();
        list.truncate(8);
        list
    };
    let (lost, back) = (some(after, before), some(before, after));
    if lost.is_empty() && back.is_empty() {
        return;
    }
    let unreachable = after.len();
    if unreachable == watched {
        tracing::warn!(
            watched,
            ?lost,
            "every tracked next hop is unreachable; \
             check this host's routes and the [global.next_hop_tracking] ranges"
        );
    } else {
        tracing::info!(
            watched,
            unreachable,
            ?lost,
            ?back,
            "tracked next hops changed"
        );
    }
}

/// Start a reader only when at least one address family is watched.
///
/// # Panics
/// If called twice for the same metrics registry (a daemon wiring error).
#[must_use]
pub fn attach(manager: RibManager, ranges: Vec<Prefix>, metrics: &BgpMetrics) -> RibManager {
    if ranges.is_empty() {
        return manager;
    }
    let gauges = metrics.register_next_hop_tracking();
    let (inventory, watched) = watch::channel(Inventory::default());
    let (answers, latest) = watch::channel(NextHopVerdicts::default());
    let (requests, snapshots) = kernel_next_hop::spawn(kernel_next_hop::Ignore::default());
    tokio::spawn(run(watched, answers, requests, snapshots, gauges));
    manager.with_next_hop_tracking(ranges, inventory, latest)
}

#[cfg(test)]
mod histories;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kernel_next_hop::Member;

    pub(super) fn route() -> Cover {
        Cover {
            prefix_len: 24,
            metric: 0,
            protocol: RouteProtocol::Static,
            kind: RouteType::Unicast,
            live: true,
            members: vec![Member {
                gateway: None,
                ifindex: 7,
                weight: 1,
            }],
        }
    }

    fn seen(addr: IpAddr, main: Option<Cover>) -> Arc<HashMap<Key, Option<Cover>>> {
        let [main_key, local_key] = keys(addr);
        Arc::new(HashMap::from([(main_key, main), (local_key, None)]))
    }

    #[test]
    fn qualified_underlay_needs_a_usable_non_bgp_cover_at_the_watched_length() {
        let mut r = route();
        assert!(usable(&r, 24));
        assert!(!usable(&r, 25));
        r.prefix_len = 0;
        assert!(!usable(&r, 1));
        r.prefix_len = 128;
        assert!(usable(&r, 64));
        r.protocol = RouteProtocol::Bgp;
        assert!(!usable(&r, 64));
        r.protocol = RouteProtocol::Static;
        for kind in [
            RouteType::Unreachable,
            RouteType::BlackHole,
            RouteType::Prohibit,
        ] {
            r.kind = kind;
            assert!(!usable(&r, 64));
        }
        r.kind = RouteType::Unicast;
        r.members.clear();
        assert!(usable(&r, 64), "a labeled leg still forwards");
        r.live = false;
        assert!(!usable(&r, 64));
    }

    #[test]
    fn an_own_address_is_reachable_without_a_main_table_route() {
        let addr = "192.0.2.1".parse().unwrap();
        let mut snapshot = Snapshot {
            routes: seen(addr, None),
            ..Snapshot::default()
        };
        assert!(!reachable(&snapshot, addr, 32));
        let mut own = route();
        own.kind = RouteType::Local;
        Arc::make_mut(&mut snapshot.routes).insert(keys(addr)[1], Some(own));
        assert!(reachable(&snapshot, addr, 32));
    }

    #[test]
    fn a_loss_waits_one_second_and_a_recovery_five() {
        let addr = "192.0.2.1".parse().unwrap();
        let wanted = Arc::new(HashMap::from([(addr, 24)]));
        let start = Instant::now();
        let mut hold = Hold::default();
        let read = |ms, up: bool| Snapshot {
            routes: seen(addr, up.then(route)),
            completed: Some(start + Duration::from_millis(ms)),
            degraded: false,
        };
        assert!(!hold.observe(&wanted, &Snapshot::default(), start));
        assert!(!hold.observe(&wanted, &read(0, false), start + LOSS_HOLD));
        assert!(hold.stable.completed.is_none());
        // Reads from, to (inclusive), what they see; then whether the address
        // is down before the last of them, and after it.
        for (from, to, up, before, after) in [
            (0, 0, false, true, true), // the first answer applies at once
            (500, 5_000, true, true, true),
            (5_500, 5_500, false, true, true), // starts the recovery over
            (6_000, 11_000, true, true, false),
            (11_500, 12_000, false, false, false),
            (12_500, 12_500, true, false, false), // starts the loss over
            (13_000, 14_000, false, false, true),
        ] {
            for ms in (from..=to).step_by(500) {
                assert!(hold.observe(&wanted, &read(ms, up), start));
                let down = if ms == to { after } else { before };
                assert_eq!(hold.stable.down.contains(&addr), down, "{ms}");
            }
        }
        // A failed read renews nothing. A recovery goes on, a loss starts over.
        let stable = hold.stable.clone();
        let fail = |hold: &mut Hold, ms| {
            let failed = Snapshot {
                degraded: true,
                ..read(ms, true)
            };
            let last = hold.stable.completed;
            assert!(!hold.observe(&wanted, &failed, start));
            assert_eq!(hold.stable.completed, last);
        };
        for ms in (14_500..19_500).step_by(1_000) {
            assert!(hold.observe(&wanted, &read(ms, true), start));
            assert!(Arc::ptr_eq(&stable.down, &hold.stable.down), "{ms}");
            fail(&mut hold, ms + 500);
        }
        assert!(hold.observe(&wanted, &read(19_500, true), start));
        assert!(hold.stable.down.is_empty());
        assert!(hold.observe(&wanted, &read(20_000, false), start));
        fail(&mut hold, 20_500);
        for ms in [21_000, 21_500, 22_000] {
            assert!(hold.observe(&wanted, &read(ms, false), start));
            assert_eq!(hold.stable.down.contains(&addr), ms == 22_000);
        }
        // After an expired answer nothing stands: take the new one at once.
        assert!(hold.observe(&wanted, &read(32_000, true), start));
        assert!(hold.stable.down.is_empty());
        assert!(hold.observe(&wanted, &read(42_000, false), start));
        assert!(hold.stable.down.contains(&addr));
        // An address that joins later waits for its loss.
        let late = "192.0.2.2".parse().unwrap();
        let both = Arc::new(HashMap::from([(addr, 24), (late, 24)]));
        for ms in [42_500, 43_000, 43_500] {
            let mut read = read(ms, false);
            Arc::make_mut(&mut read.routes).extend(keys(late).map(|key| (key, None)));
            assert!(hold.observe(&both, &read, start));
            assert_eq!(hold.stable.down.contains(&late), ms == 43_500);
        }
        hold.retain(&Inventory::default());
        assert!(hold.pending.is_empty() && hold.stable.down.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn reader_failure_preserves_last_answer_without_renewing_its_age() {
        let addr = "2001:db8::1".parse().unwrap();
        let (inventory, watched) = watch::channel(Inventory::default());
        let (answers, mut latest) = watch::channel(NextHopVerdicts::default());
        let (requests, mut wanted) = watch::channel(Arc::default());
        let (source, snapshots) = watch::channel(Snapshot::default());
        let metrics = BgpMetrics::new();
        let gauges = metrics.register_next_hop_tracking();
        let owner = tokio::spawn(run(watched, answers, requests, snapshots, gauges.clone()));
        inventory.send_replace(Arc::new(HashMap::from([(addr, 64)])));
        wanted.changed().await.unwrap();
        assert_eq!(wanted.borrow().as_ref(), &HashSet::from(keys(addr)));
        latest.changed().await.unwrap();
        source.send_replace(Snapshot {
            routes: seen(addr, None),
            completed: Some(Instant::now()),
            degraded: false,
        });
        latest.changed().await.unwrap();
        let at = latest.borrow().completed;
        assert!(latest.borrow().down.contains(&addr));
        drop(source);
        tokio::time::sleep(Duration::from_millis(9_999)).await;
        assert_eq!(gauges.degraded.get(), 1);
        assert_eq!(latest.borrow().completed, at);
        assert!(latest.borrow().down.contains(&addr));
        // The gauge follows what selection still uses.
        assert_eq!(gauges.unreachable.get(), 1);
        tokio::time::sleep(Duration::from_millis(2)).await;
        assert!(latest.borrow().completed.is_none() && latest.borrow().down.is_empty());
        assert_eq!((gauges.watched.get(), gauges.unreachable.get()), (1, 0));
        assert_eq!(gauges.degraded.get(), 1);
        drop(latest);
        owner.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn losing_the_last_reachable_next_hop_with_its_routes_warns_once() {
        let (log, _guard) = crate::test_support::capture_json_log();
        let warnings = || {
            crate::test_support::json_log_rows(&log)
                .into_iter()
                .filter(|row| row["level"] == "WARN")
                .map(|row| row["fields"].clone())
                .collect::<Vec<_>>()
        };
        let [a, b, c] = ["192.0.2.1", "192.0.2.2", "192.0.2.3"].map(|ip| ip.parse().unwrap());
        let watch_only = |addrs: &[IpAddr]| {
            Arc::new(
                addrs
                    .iter()
                    .map(|&addr| (addr, 24))
                    .collect::<HashMap<_, _>>(),
            )
        };
        let (inventory, watched) = watch::channel(Inventory::default());
        let (answers, mut latest) = watch::channel(NextHopVerdicts::default());
        let (requests, _wanted) = watch::channel(Arc::default());
        let (source, snapshots) = watch::channel(Snapshot::default());
        let gauges = BgpMetrics::new().register_next_hop_tracking();
        let owner = tokio::spawn(run(watched, answers, requests, snapshots, gauges));
        inventory.send_replace(watch_only(&[a, b, c]));
        latest.changed().await.unwrap();
        let mut routes = HashMap::new();
        for (addr, main) in [(a, None), (b, Some(route())), (c, None)] {
            routes.extend(seen(addr, main).as_ref().clone());
        }
        source.send_replace(Snapshot {
            routes: Arc::new(routes),
            completed: Some(Instant::now()),
            degraded: false,
        });
        latest.changed().await.unwrap();
        assert_eq!(latest.borrow().down.as_ref(), &HashSet::from([a, c]));
        assert_eq!(warnings(), Vec::<serde_json::Value>::new());
        // The last route over B goes: what is left is all down.
        inventory.send_replace(watch_only(&[a, c]));
        latest.changed().await.unwrap();
        let seen = warnings();
        assert_eq!(seen.len(), 1, "{seen:?}");
        assert_eq!(seen[0]["watched"], 2);
        assert_eq!(seen[0]["lost"], "[192.0.2.1, 192.0.2.3]");
        // Still all down, so nothing new to say. Nor without any next hop.
        for left in [&[a][..], &[]] {
            inventory.send_replace(watch_only(left));
            latest.changed().await.unwrap();
        }
        assert_eq!(warnings().len(), 1);
        drop(latest);
        owner.await.unwrap();
    }
}
