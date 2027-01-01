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

const HOLD: Duration = Duration::from_secs(1);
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

    fn observe(&mut self, wanted: &Inventory, snapshot: &Snapshot, since: Instant) -> bool {
        if snapshot.degraded {
            self.pending.clear();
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
        for (&addr, &len) in wanted.as_ref() {
            let lost = !reachable(snapshot, addr, len);
            if lost == self.stable.down.contains(&addr) {
                self.pending.remove(&addr);
            } else if at >= *self.pending.entry(addr).or_insert(at) + HOLD {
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
    loop {
        tokio::select! {
            biased;
            () = answers.closed() => return,
            changed = inventory.changed() => {
                if changed.is_err() { return; }
                let next = inventory.borrow_and_update().clone();
                if next == wanted { continue; }
                since = Instant::now();
                wanted = next;
                hold.retain(&wanted);
                if wanted.is_empty() { gauges.degraded.set(0); hold = Hold::default(); }
                gauges.publish(wanted.len(), hold.stable.down.len());
                answers.send_replace(hold.stable.clone());
                requests.send_replace(Arc::new(wanted.keys().copied().flat_map(keys).collect()));
            }
            changed = snapshots.changed() => {
                if changed.is_err() {
                    gauges.degraded.set(i64::from(!wanted.is_empty()));
                    return; // The RIB expires the last answer independently.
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
            "every tracked next hop is unreachable, so tracking changes no selection; \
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
    let (requests, snapshots) = kernel_next_hop::spawn();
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
    fn losses_and_recoveries_need_confirmation_and_errors_do_not_renew_them() {
        let addr = "192.0.2.1".parse().unwrap();
        let wanted = Arc::new(HashMap::from([(addr, 24)]));
        let start = Instant::now();
        let mut hold = Hold::default();
        let round = |n, cover| Snapshot {
            routes: seen(addr, cover),
            completed: Some(start + HOLD * n),
            degraded: false,
        };
        assert!(!hold.observe(&wanted, &Snapshot::default(), start));
        assert!(!hold.observe(&wanted, &round(0, None), start + HOLD));
        for (n, cover) in [(1, None), (2, Some(route())), (3, None)] {
            assert!(hold.observe(&wanted, &round(n, cover), start));
            assert!(hold.stable.down.is_empty());
        }
        assert!(hold.observe(&wanted, &round(4, None), start));
        assert!(hold.stable.down.contains(&addr));
        let stable = hold.stable.clone();
        assert!(!hold.observe(
            &wanted,
            &Snapshot {
                degraded: true,
                ..round(5, Some(route()))
            },
            start
        ));
        assert_eq!(hold.stable.completed, stable.completed);
        assert!(hold.observe(&wanted, &round(6, Some(route())), start));
        assert!(Arc::ptr_eq(&stable.down, &hold.stable.down));
        assert!(hold.observe(&wanted, &round(7, Some(route())), start));
        assert!(hold.stable.down.is_empty());
        assert!(hold.observe(&wanted, &round(8, None), start));
        assert!(hold.observe(&wanted, &round(9, None), start));
        assert!(hold.stable.down.contains(&addr));
        assert!(hold.observe(&wanted, &round(20, None), start));
        assert!(
            hold.stable.down.is_empty(),
            "an expired answer needs a fresh hold"
        );
        hold.retain(&Inventory::default());
        assert!(hold.pending.is_empty());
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
        for _ in 0..2 {
            tokio::time::advance(HOLD).await;
            source.send_replace(Snapshot {
                routes: seen(addr, None),
                completed: Some(Instant::now()),
                degraded: false,
            });
            latest.changed().await.unwrap();
        }
        let at = latest.borrow().completed;
        assert!(latest.borrow().down.contains(&addr));
        drop(source);
        owner.await.unwrap();
        assert_eq!(gauges.degraded.get(), 1);
        assert_eq!(latest.borrow().completed, at);
        assert!(latest.borrow().down.contains(&addr));
    }
}
