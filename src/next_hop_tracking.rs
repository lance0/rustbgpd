//! Linux underlay preference for reflectors. The shared reader supplies the
//! longest cover; never search behind a rejected or too-broad winner.
use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use netlink_packet_route::route::{RouteProtocol, RouteType};
use rustbgpd_api::rib_service::NextHopQuery;
use rustbgpd_rib::RibManager;
use rustbgpd_rib::manager::{NEXT_HOP_EXPIRY, NextHopVerdicts};
use rustbgpd_telemetry::{BgpMetrics, NextHopTrackingGauges};
use rustbgpd_wire::Prefix;
use tokio::sync::watch;
use tokio::time::Instant;

use crate::kernel_next_hop::{self, Cover, Key, Snapshot};

// Do not move clients for a delete/add pair during IGP convergence.
const LOSS_HOLD: Duration = Duration::from_millis(200);
/// Later losses can extend the hold of the first one to this, not further.
const LOSS_GROUP: Duration = Duration::from_millis(600);
/// Longer than the loss, so an exit that flaps moves its routes once.
const RECOVERY_HOLD: Duration = Duration::from_millis(4_900);
type Inventory = Arc<std::collections::BTreeMap<IpAddr, rustbgpd_rib::manager::NextHopUsage>>;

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
    rejection(cover, min_len).is_none()
}

fn rejection(cover: &Cover, min_len: u8) -> Option<&'static str> {
    if cover.kind != RouteType::Unicast {
        Some("non_unicast")
    } else if cover.protocol == RouteProtocol::Bgp {
        Some("bgp_cover")
    } else if cover.prefix_len < min_len {
        Some("too_broad")
    } else if !cover.live {
        Some("no_live_leg")
    } else {
        None
    }
}

#[derive(Default)]
struct Hold {
    stable: NextHopVerdicts,
    last: Snapshot,
    changed: HashMap<IpAddr, u64>,
    // Each entry is the first complete observation opposite to the installed
    // bit. Only a later confirming round can commit the change.
    pending: HashMap<IpAddr, Instant>,
    confirm: Option<Instant>,
}

impl Hold {
    fn read(&self, wanted: &Inventory, query: NextHopQuery) {
        use std::ops::Bound::{Excluded, Included, Unbounded};
        let exact = query.address;
        let start = query.after.map_or_else(
            || exact.map_or(Unbounded, Included),
            |(addr, _)| Excluded(addr),
        );
        query.answer(
            wanted
                .range((start, exact.map_or(Unbounded, Included)))
                .map(|(&addr, usage)| {
                    let [main, local] =
                        keys(addr).map(|k| self.last.routes.get(&k).and_then(Option::as_ref));
                    let own = local.filter(|c| c.kind == RouteType::Local);
                    let down = self.stable.down.contains(&addr);
                    let at = self.changed.get(&addr).copied().unwrap_or_default();
                    // A failed read restarts loss confirmation without replacing
                    // the last complete observation shown here.
                    let observed_down =
                        own.is_none() && !main.is_some_and(|c| usable(c, usage.min_len));
                    let verdict = match (at, down, observed_down != down) {
                        (0, _, _) => ("unknown", "pending"),
                        (_, true, true) => ("unreachable", "recovery_pending"),
                        (_, false, true) => ("reachable", "loss_pending"),
                        (_, true, false) => (
                            "unreachable",
                            main.and_then(|c| rejection(c, usage.min_len))
                                .unwrap_or("no_route"),
                        ),
                        _ if own.is_some() => ("reachable", "local"),
                        _ => ("reachable", "underlay"),
                    };
                    kernel_next_hop::entry(
                        addr,
                        None,
                        if at == 0 { None } else { own.or(main) },
                        verdict,
                        at,
                        usage.paths,
                        usage
                            .prefixes
                            .iter()
                            .take(if exact.is_some() { 8 } else { 0 })
                            .map(ToString::to_string)
                            .collect(),
                    )
                }),
        );
    }

    fn retain(&mut self, wanted: &Inventory) {
        self.pending.retain(|addr, _| wanted.contains_key(addr));
        self.changed.retain(|addr, _| wanted.contains_key(addr));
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
        self.confirm = None;
        if snapshot.degraded {
            // A failed read is no evidence. It starts a loss over, but not a
            // recovery: route churn can interrupt a dump every few seconds,
            // and would hold a good next hop down for as long.
            self.pending
                .retain(|addr, _| self.stable.down.contains(addr));
            return false;
        }
        let (Some(started), Some(at)) = (snapshot.started, snapshot.completed) else {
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
        let now = kernel_next_hop::now_secs();
        for (&addr, usage) in wanted.as_ref() {
            let changed = self.changed.entry(addr).or_insert(now);
            if keys(addr)
                .iter()
                .any(|k| self.last.routes.get(k) != snapshot.routes.get(k))
            {
                *changed = now;
            }
            if reachable(snapshot, addr, usage.min_len) == self.stable.down.contains(&addr) {
                self.pending.entry(addr).or_insert(at);
            } else {
                self.pending.remove(&addr);
            }
        }
        // A routing daemon that stops or starts changes its routes one by one,
        // and a read can fall in between. Losses that wait at the same time
        // and returns within one loss hold count together, or routes would
        // move to an exit for a moment only because its own change was read
        // later. The RIB walks at most once a second, so that moment is long.
        let down = Arc::clone(&self.stable.down);
        let [mut losses, mut returns] = [BTreeSet::new(), BTreeSet::new()];
        for (addr, &seen) in &self.pending {
            if down.contains(addr) {
                returns.insert(seen);
            } else {
                losses.insert(seen);
            }
        }
        let losses = losses
            .first()
            .zip(losses.last())
            .map(|(&first, &last)| (last + LOSS_HOLD).min(first + LOSS_GROUP));
        self.pending.retain(|addr, &mut seen| {
            let lost = !down.contains(addr);
            let deadline = if lost {
                // The limit never shortens the hold of a late one.
                losses.unwrap_or(seen).max(seen + LOSS_HOLD)
            } else {
                let newest = returns.range(..=seen + LOSS_HOLD).next_back();
                *newest.unwrap_or(&seen) + RECOVERY_HOLD
            };
            // The start of the read counts: a slow one may have passed this
            // route long before it ended.
            if !first && started < deadline {
                if lost {
                    self.confirm = Some(self.confirm.map_or(deadline, |when| when.min(deadline)));
                }
                return true;
            }
            self.changed.insert(*addr, now);
            let down = Arc::make_mut(&mut self.stable.down);
            if lost {
                down.insert(*addr);
            } else {
                down.remove(addr);
            }
            false
        });
        self.last = snapshot.clone();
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
    mut reads: tokio::sync::mpsc::Receiver<NextHopQuery>,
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
                if next.keys().eq(wanted.keys()) { wanted = next; continue; }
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
            // Ask for a fresh observation, never commit from a timer alone.
            () = tokio::time::sleep_until(hold.confirm.unwrap_or(since)), if reading && hold.confirm.is_some() => {
                hold.confirm = None;
                requests.send_modify(|_| {});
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
            Some(query) = reads.recv() => hold.read(&wanted, query),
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
pub fn attach(
    manager: RibManager,
    ranges: Vec<Prefix>,
    metrics: &BgpMetrics,
    reads: tokio::sync::mpsc::Receiver<NextHopQuery>,
) -> RibManager {
    if ranges.is_empty() {
        return manager;
    }
    let gauges = metrics.register_next_hop_tracking();
    let (inventory, watched) = watch::channel(Inventory::default());
    let (answers, latest) = watch::channel(NextHopVerdicts::default());
    let (requests, snapshots) = kernel_next_hop::spawn_tracking();
    tokio::spawn(run(watched, answers, requests, snapshots, gauges, reads));
    manager.with_next_hop_tracking(ranges, inventory, latest)
}

#[cfg(test)]
mod histories;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kernel_next_hop::Member;

    fn watched_addresses(addrs: &[IpAddr], min_len: u8) -> Inventory {
        Arc::new(
            addrs
                .iter()
                .map(|&addr| {
                    (
                        addr,
                        rustbgpd_rib::manager::NextHopUsage {
                            min_len,
                            ..Default::default()
                        },
                    )
                })
                .collect(),
        )
    }

    #[test]
    fn grouped_loss_stays_pending_until_a_read_starts_after_both_holds() {
        let exits = ["192.0.2.1", "192.0.2.2"].map(|s| s.parse().unwrap());
        let wanted = watched_addresses(&exits, 24);
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let mut hold = Hold::default();
        for (began, ended, losses, reasons) in [
            (0, 0, 0, ["underlay", "underlay"]),
            (1, 1, 1, ["loss_pending", "underlay"]),
            (200, 201, 2, ["loss_pending"; 2]),
            (400, 401, 2, ["loss_pending"; 2]),
            (401, 402, 2, ["no_route"; 2]),
        ] {
            let mut routes = HashMap::new();
            for (i, addr) in exits.into_iter().enumerate() {
                routes.extend(
                    keys(addr).map(|key| (key, (key.table == MAIN && i >= losses).then(route))),
                );
            }
            let snapshot = Snapshot {
                routes: Arc::new(routes),
                started: Some(at(began)),
                completed: Some(at(ended)),
                degraded: false,
            };
            assert!(hold.observe(&wanted, &snapshot, start));
            let (reply, mut rx) = tokio::sync::oneshot::channel();
            hold.read(
                &wanted,
                NextHopQuery {
                    address: None,
                    after: None,
                    reply,
                },
            );
            let rows = rx.try_recv().unwrap();
            assert_eq!(
                rows.iter().map(|r| r.reason.as_str()).collect::<Vec<_>>(),
                reasons,
                "read at {began}"
            );
        }
    }

    #[test]
    fn losses_that_overlap_count_together_but_wait_six_hundred_ms_at_most() {
        let exits = ["192.0.2.1", "192.0.2.2", "192.0.2.3"].map(|s| s.parse().unwrap());
        let wanted = watched_addresses(&exits, 24);
        let start = Instant::now();
        // Each read: its time, then which exits it misses and which are down.
        let check = |reads: &[(u64, [u8; 3], [u8; 3])]| {
            let mut hold = Hold::default();
            for &(ms, missing, down) in reads {
                let at = start + Duration::from_millis(ms);
                let mut routes = HashMap::new();
                for (addr, missing) in exits.into_iter().zip(missing) {
                    routes.extend(seen(addr, (missing == 0).then(route)).as_ref().clone());
                }
                let snapshot = Snapshot {
                    routes: Arc::new(routes),
                    started: Some(at),
                    completed: Some(at),
                    degraded: false,
                };
                assert!(hold.observe(&wanted, &snapshot, start));
                let now = exits.map(|addr| u8::from(hold.stable.down.contains(&addr)));
                assert_eq!(now, down, "read at {ms}");
            }
            hold.confirm.map(|at| at - start)
        };
        // The second loss joins the first, and the third joins both.
        let confirm = check(&[
            (0, [0, 0, 0], [0, 0, 0]),
            (1_000, [1, 0, 0], [0, 0, 0]),
            (1_150, [1, 1, 0], [0, 0, 0]),
            (1_300, [1, 1, 1], [0, 0, 0]),
            (1_400, [1, 1, 1], [0, 0, 0]),
            (1_499, [1, 1, 1], [0, 0, 0]),
            (1_500, [1, 1, 1], [1, 1, 1]),
        ]);
        assert_eq!(confirm, None);
        // The other two flap in turn. They hold the first exit for 600 ms at
        // most, and a late loss still needs its own 200 ms.
        let confirm = check(&[
            (0, [0, 0, 0], [0, 0, 0]),
            (1_000, [1, 0, 0], [0, 0, 0]),
            (1_150, [1, 1, 0], [0, 0, 0]),
            (1_300, [1, 0, 1], [0, 0, 0]),
            (1_450, [1, 1, 0], [0, 0, 0]),
            (1_599, [1, 1, 0], [0, 0, 0]),
            (1_600, [1, 1, 0], [1, 0, 0]),
        ]);
        assert_eq!(confirm, Some(Duration::from_millis(1_650)));
    }

    #[test]
    fn next_hop_view_follows_confirmation_not_a_single_loss() {
        let addr = "192.0.2.5".parse().unwrap();
        let wanted = watched_addresses(&[addr], 24);
        let read = |hold: &Hold| {
            let (reply, mut rx) = tokio::sync::oneshot::channel();
            hold.read(
                &wanted,
                NextHopQuery {
                    address: Some(addr),
                    after: None,
                    reply,
                },
            );
            rx.try_recv().unwrap().pop().unwrap()
        };
        let now = Instant::now();
        let mut hold = Hold::default();
        assert_eq!(read(&hold).state, "unknown");
        for (time, cover, state, reason) in [
            (now, Some(route()), "reachable", "underlay"),
            (
                now + Duration::from_millis(1),
                None,
                "reachable",
                "loss_pending",
            ),
            (
                now + Duration::from_millis(1) + 2 * LOSS_HOLD,
                None,
                "unreachable",
                "no_route",
            ),
        ] {
            let snapshot = Snapshot {
                routes: seen(addr, cover),
                started: Some(time),
                completed: Some(time),
                degraded: false,
            };
            assert!(hold.observe(&wanted, &snapshot, now));
            let row = read(&hold);
            assert_eq!((row.state.as_str(), row.reason.as_str()), (state, reason));
            assert_ne!(row.changed_at, 0);
            if reason == "loss_pending" {
                let failed = Snapshot {
                    degraded: true,
                    ..Snapshot::default()
                };
                assert!(!hold.observe(&wanted, &failed, now));
                let retained = read(&hold);
                assert_eq!(retained, row);
                // The last loss is still visible, but a fresh pair of reads
                // must confirm it after the failure.
                let next = Snapshot {
                    started: Some(time + LOSS_HOLD),
                    completed: Some(time + LOSS_HOLD),
                    ..snapshot
                };
                assert!(hold.observe(&wanted, &next, now));
                assert_eq!(read(&hold).reason, "loss_pending");
            }
        }
    }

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
    fn loss_requires_two_hundred_ms_and_recovery_about_five_seconds() {
        let addr = "192.0.2.1".parse().unwrap();
        let wanted = watched_addresses(&[addr], 24);
        let start = Instant::now();
        let mut hold = Hold::default();
        let read = |ms, up: bool| Snapshot {
            routes: seen(addr, up.then(route)),
            started: Some(start + Duration::from_millis(ms)),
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
            (11_500, 11_500, false, false, false),
            (12_500, 12_500, true, false, false), // starts the loss over
            (13_000, 13_500, false, false, true),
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
        for ms in [21_000, 21_199, 21_200] {
            assert!(hold.observe(&wanted, &read(ms, false), start));
            assert_eq!(hold.stable.down.contains(&addr), ms == 21_200);
        }
        // After an expired answer nothing stands: take the new one at once.
        assert!(hold.observe(&wanted, &read(32_000, true), start));
        assert!(hold.stable.down.is_empty());
        assert!(hold.observe(&wanted, &read(42_000, false), start));
        assert!(hold.stable.down.contains(&addr));
        // An address that joins later waits for its loss.
        let late = "192.0.2.2".parse().unwrap();
        let both = watched_addresses(&[addr, late], 24);
        for ms in [42_500, 42_699, 42_700] {
            let mut read = read(ms, false);
            Arc::make_mut(&mut read.routes).extend(keys(late).map(|key| (key, None)));
            assert!(hold.observe(&both, &read, start));
            assert_eq!(hold.stable.down.contains(&late), ms == 42_700);
        }
        hold.retain(&Inventory::default());
        assert!(hold.pending.is_empty() && hold.stable.down.is_empty());
    }

    #[test]
    fn a_slow_read_that_began_within_the_hold_confirms_no_loss() {
        let addr = "192.0.2.1".parse().unwrap();
        let wanted = watched_addresses(&[addr], 24);
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let mut hold = Hold::default();
        let mut read = |started, completed, up: bool| {
            let snapshot = Snapshot {
                routes: seen(addr, up.then(route)),
                started: Some(at(started)),
                completed: Some(at(completed)),
                degraded: false,
            };
            assert!(hold.observe(&wanted, &snapshot, start));
            (hold.stable.down.contains(&addr), hold.confirm)
        };
        assert_eq!(read(0, 1, true), (false, None));
        assert_eq!(read(500, 510, false), (false, Some(at(710))));
        // It passed the route soon after 610 ms. That may be back since.
        assert_eq!(read(610, 760, false), (false, Some(at(710))));
        assert_eq!(read(860, 870, true), (false, None));
        assert_eq!(read(900, 910, false), (false, Some(at(1_110))));
        assert_eq!(read(1_110, 1_120, false), (true, None));
    }

    #[tokio::test(start_paused = true)]
    async fn confirm_loss_by_reading_again_even_without_another_event() {
        let addr = "192.0.2.1".parse().unwrap();
        let (inventory, watched) = watch::channel(Inventory::default());
        let (answers, mut latest) = watch::channel(NextHopVerdicts::default());
        let (requests, mut wanted) = watch::channel(Arc::default());
        let (source, snapshots) = watch::channel(Snapshot::default());
        let gauges = BgpMetrics::new().register_next_hop_tracking();
        let (reads, queries) = tokio::sync::mpsc::channel(1);
        let owner = tokio::spawn(run(
            watched,
            answers,
            requests,
            snapshots,
            gauges.clone(),
            queries,
        ));
        inventory.send_replace(watched_addresses(&[addr], 24));
        wanted.changed().await.unwrap();
        latest.changed().await.unwrap();
        let read = |up: bool| {
            source.send_replace(Snapshot {
                routes: seen(addr, up.then(route)),
                started: Some(Instant::now()),
                completed: Some(Instant::now()),
                degraded: false,
            });
        };
        read(true);
        latest.changed().await.unwrap();
        for restored in [true, false] {
            let start = Instant::now();
            read(false);
            latest.changed().await.unwrap();
            tokio::time::advance(Duration::from_millis(199)).await;
            // A census changes counts during the loss, without another kernel request,
            // an early verdict, or moving the original confirmation deadline.
            let mut updated = watched_addresses(&[addr], 24);
            Arc::get_mut(&mut updated)
                .unwrap()
                .get_mut(&addr)
                .unwrap()
                .paths = 17;
            inventory.send_replace(updated);
            let (reply, result) = tokio::sync::oneshot::channel();
            reads
                .send(NextHopQuery {
                    address: Some(addr),
                    after: None,
                    reply,
                })
                .await
                .unwrap();
            let row = result.await.unwrap().pop().unwrap();
            assert_eq!(
                (row.state.as_str(), row.reason.as_str(), row.routes),
                ("reachable", "loss_pending", 17)
            );
            assert!(!latest.has_changed().unwrap());
            assert!(!wanted.has_changed().unwrap());
            assert!(latest.borrow().down.is_empty());
            if restored {
                read(true);
                latest.changed().await.unwrap();
                tokio::time::sleep(Duration::from_millis(100)).await;
                assert!(!wanted.has_changed().unwrap());
                assert!(latest.borrow().down.is_empty());
                continue;
            }
            tokio::time::timeout(Duration::from_millis(5), wanted.changed())
                .await
                .unwrap()
                .unwrap();
            assert!(start.elapsed() >= Duration::from_millis(200));
            assert!(latest.borrow().down.is_empty());
            read(false);
            latest.changed().await.unwrap();
            assert!(latest.borrow().down.contains(&addr));
            assert_eq!(gauges.unreachable.get(), 1);
            tokio::time::sleep(Duration::from_secs(1)).await;
            assert!(!wanted.has_changed().unwrap());
        }
        drop(latest);
        owner.await.unwrap();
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
        let owner = tokio::spawn(run(
            watched,
            answers,
            requests,
            snapshots,
            gauges.clone(),
            tokio::sync::mpsc::channel(1).1,
        ));
        inventory.send_replace(watched_addresses(&[addr], 64));
        wanted.changed().await.unwrap();
        assert_eq!(wanted.borrow().as_ref(), &HashSet::from(keys(addr)));
        latest.changed().await.unwrap();
        source.send_replace(Snapshot {
            routes: seen(addr, None),
            started: Some(Instant::now()),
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
        let watch_only = |addrs: &[IpAddr]| watched_addresses(addrs, 24);
        let (inventory, watched) = watch::channel(Inventory::default());
        let (answers, mut latest) = watch::channel(NextHopVerdicts::default());
        let (requests, _wanted) = watch::channel(Arc::default());
        let (source, snapshots) = watch::channel(Snapshot::default());
        let gauges = BgpMetrics::new().register_next_hop_tracking();
        let owner = tokio::spawn(run(
            watched,
            answers,
            requests,
            snapshots,
            gauges,
            tokio::sync::mpsc::channel(1).1,
        ));
        inventory.send_replace(watch_only(&[a, b, c]));
        latest.changed().await.unwrap();
        let mut routes = HashMap::new();
        for (addr, main) in [(a, None), (b, Some(route())), (c, None)] {
            routes.extend(seen(addr, main).as_ref().clone());
        }
        source.send_replace(Snapshot {
            routes: Arc::new(routes),
            started: Some(Instant::now()),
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
