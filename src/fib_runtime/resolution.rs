//! A dependency is a BGP next hop, never the gateway written to a receipt.
//! Keep dependencies even when a negative answer removes the kernel row.
use super::{FibRouteKey, FibRuntimeStatus};
use std::collections::BTreeMap;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Resolution {
    pub(super) blocked: BTreeMap<FibRouteKey, FibRuntimeStatus>,
    #[cfg(target_os = "linux")]
    pub(super) index: linux::Index,
}

#[cfg(target_os = "linux")]
pub(super) use linux::Source;

#[cfg(target_os = "linux")]
mod linux {
    use super::super::{
        FibIntent, FibOwnedState, FibRuntimeConfig, FibRuntimeState, status_for_route,
    };
    use super::{BTreeMap, FibRouteKey, Resolution};
    use crate::fib::{
        FibNextHop, FibNextHopScope, FibRouteTarget, FibRouteValueSharer, FibTableKey,
        fib_next_hop_installable, is_ipv6_link_local,
    };
    use crate::kernel_next_hop::{self, Cover, Ignore, Key, OwnRows, Snapshot};
    use netlink_packet_route::route::RouteType;
    use rustbgpd_wire::Prefix;
    use std::collections::BTreeSet;
    use std::{
        collections::{HashMap, HashSet},
        sync::Arc,
    };
    use tokio::sync::watch;

    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub(in crate::fib_runtime) struct Index {
        inputs: BTreeMap<FibRouteKey, (u32, FibRouteTarget)>,
        users: HashMap<Key, BTreeSet<FibRouteKey>>,
        answers: Arc<HashMap<Key, Option<Cover>>>,
        changed: bool,
        pending: BTreeSet<Key>,
        walk: Option<(Key, FibRouteKey)>,
        served: Option<Key>,
    }

    struct Subscription {
        own: Vec<OwnRows>,
        keys: watch::Sender<Arc<HashSet<Key>>>,
        updates: watch::Receiver<Snapshot>,
    }

    #[derive(Default)]
    pub(in crate::fib_runtime) struct Source(Option<Subscription>);

    impl Source {
        pub(in crate::fib_runtime) fn sync(
            &mut self,
            config: &FibRuntimeConfig,
            resolution: &mut Resolution,
        ) {
            let index = &mut resolution.index;
            if index.users.is_empty() {
                self.0 = None;
                if !index.answers.is_empty() {
                    index.answers = Arc::default();
                }
                return;
            }
            if self.0.is_some() && !index.changed {
                return;
            }
            index.changed = false;
            let own: Vec<_> = config
                .tables
                .iter()
                .map(|t| OwnRows {
                    table: t.table_id,
                    metric: t.metric,
                    protocol: t.protocol,
                })
                .collect();
            if self.0.as_ref().is_some_and(|sub| sub.own != own) {
                self.0 = None;
            }
            let sub = self.0.get_or_insert_with(|| {
                let (keys, updates) = kernel_next_hop::spawn(Ignore {
                    own: own.clone(),
                    no_carrier: true,
                });
                Subscription { own, keys, updates }
            });
            let current = sub.keys.borrow();
            if current.len() == index.users.len()
                && current.iter().all(|k| index.users.contains_key(k))
            {
                return;
            }
            drop(current);
            sub.keys
                .send_replace(Arc::new(index.users.keys().copied().collect()));
        }

        /// The last kernel read failed: routes follow older answers, if any.
        pub(in crate::fib_runtime) fn failing(&self) -> bool {
            self.0
                .as_ref()
                .is_some_and(|sub| sub.updates.borrow().degraded)
        }

        pub(in crate::fib_runtime) async fn next(&mut self) -> Option<Snapshot> {
            let Some(sub) = &mut self.0 else {
                return std::future::pending().await;
            };
            if sub.updates.changed().await.is_err() {
                self.0 = None;
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                return None;
            }
            Some(sub.updates.borrow_and_update().clone())
        }
    }

    impl Resolution {
        pub(in crate::fib_runtime) fn update(&mut self, snapshot: Snapshot) {
            if snapshot.degraded || snapshot.completed.is_none() {
                return;
            }
            let previous = std::mem::replace(&mut self.index.answers, snapshot.routes);
            let mut lost = Vec::new();
            let mut found = Vec::new();
            for (key, users) in &self.index.users {
                let answer = self.index.answers.get(key);
                let before = previous.get(key);
                if answer == before {
                    continue;
                }
                self.index.pending.insert(*key);
                match (
                    before.map(|c| usable(c.as_ref())),
                    answer.map(|c| usable(c.as_ref())),
                ) {
                    (None | Some(Ok(_)), Some(Err(reason))) => {
                        lost.push((key, users.len(), reason));
                    }
                    (Some(Err(reason)), Some(Ok(_))) => found.push((key, users.len(), reason)),
                    _ => {}
                }
            }
            // One line per kernel read, however many next hops changed in it.
            if let Some((key, _, reason)) = lost.first() {
                tracing::warn!(
                    next_hops = lost.len(),
                    routes = lost.iter().map(|(_, routes, _)| routes).sum::<usize>(),
                    example = %key.addr,
                    table = key.table,
                    reason,
                    "BGP next hops have no usable kernel path"
                );
            }
            if let Some((key, _, _)) = found.first() {
                tracing::info!(
                    next_hops = found.len(),
                    routes = found.iter().map(|(_, routes, _)| routes).sum::<usize>(),
                    example = %key.addr,
                    table = key.table,
                    "BGP next hops have a usable kernel path again"
                );
            }
        }

        // A large fan-out must not overflow the bounded delta queue or hold
        // up control commands. Resume by route identity, not a saved offset.
        // A next hop that changes again during its walk is walked once more
        // after the others: a restart would never reach its last routes.
        pub(in crate::fib_runtime) fn wave(&mut self, mut dirty: impl FnMut(Prefix)) {
            use std::ops::Bound::{Excluded, Unbounded};
            let index = &mut self.index;
            let mut budget = 2048;
            loop {
                let (next, start) = if let Some((next, last)) = index.walk.take() {
                    (next, Excluded(last))
                } else {
                    let after = index.served.map_or(Unbounded, Excluded);
                    let Some(&next) = index
                        .pending
                        .range((after, Unbounded))
                        .next()
                        .or_else(|| index.pending.first())
                    else {
                        return;
                    };
                    index.pending.remove(&next);
                    index.served = Some(next);
                    (next, Unbounded)
                };
                for &key in index
                    .users
                    .get(&next)
                    .into_iter()
                    .flat_map(|users| users.range((start, Unbounded)))
                {
                    dirty(key.prefix);
                    budget -= 1;
                    if budget == 0 {
                        index.walk = Some((next, key));
                        return;
                    }
                }
            }
        }
    }

    impl Index {
        fn forget(&mut self, key: FibRouteKey) {
            if let Some((table, target)) = self.inputs.remove(&key) {
                for hop in &target.next_hops {
                    let lookup = Key {
                        table,
                        addr: hop.addr,
                    };
                    if let Some(users) = self.users.get_mut(&lookup) {
                        users.remove(&key);
                        if users.is_empty() {
                            self.users.remove(&lookup);
                            self.changed = true;
                        }
                    }
                }
            }
        }

        fn track(&mut self, key: FibRouteKey, table: u32, target: &FibRouteTarget) {
            for hop in &target.next_hops {
                if !is_ipv6_link_local(hop.addr) {
                    let lookup = Key {
                        table,
                        addr: hop.addr,
                    };
                    let users = self.users.entry(lookup).or_default();
                    self.changed |= users.is_empty();
                    users.insert(key);
                }
            }
            self.inputs.insert(key, (table, target.clone()));
        }
    }

    const PENDING: &str = "next_hop_lookup_pending";

    fn usable(cover: Option<&Cover>) -> Result<&Cover, &'static str> {
        match cover {
            None => Err("next_hop_no_route"),
            Some(c) if c.prefix_len == 0 => Err("next_hop_default_route"),
            Some(c) if c.kind != RouteType::Unicast => Err("next_hop_non_unicast"),
            Some(c) if c.members.is_empty() => Err("next_hop_unusable"),
            Some(c) => Ok(c),
        }
    }

    fn resolve(
        index: &Index,
        table: u32,
        prefix: Prefix,
        target: &FibRouteTarget,
    ) -> Result<FibRouteTarget, &'static str> {
        let mut members = Vec::new();
        let mut best = None;
        let mut reason = "next_hop_unusable";
        let mut pending = false;
        for &hop in &target.next_hops {
            let selected = hop == target.primary_next_hop();
            let start = members.len();
            if is_ipv6_link_local(hop.addr) {
                members.push(hop);
            } else {
                let key = Key {
                    table,
                    addr: hop.addr,
                };
                // Traffic can still use the other equal-cost paths.
                let Some(cover) = index.answers.get(&key) else {
                    pending = true;
                    continue;
                };
                let cover = match usable(cover.as_ref()) {
                    Ok(cover) => cover,
                    Err(why) => {
                        if selected {
                            reason = why;
                        }
                        continue;
                    }
                };
                for leg in &cover.members {
                    let addr = leg.gateway.unwrap_or(hop.addr);
                    let resolved = FibNextHop {
                        addr,
                        // The same gateway can exist on several links, or on
                        // none of the subnets the destination table knows.
                        scope: leg.gateway.map(|_| FibNextHopScope {
                            ifindex: leg.ifindex,
                        }),
                        weight: hop.weight.saturating_mul(leg.weight).min(256),
                    };
                    if fib_next_hop_installable(prefix, &resolved).is_ok() {
                        members.push(resolved);
                    }
                }
            }
            if selected {
                best = members.get(start).copied();
            }
        }
        let best =
            best.or(members.first().copied())
                .ok_or(if pending { PENDING } else { reason })?;
        let resolved = FibRouteTarget::from_set_with_best_hop(best, members);
        if resolved.next_hops.len() > 256 {
            return Err("next_hop_too_many_members");
        }
        Ok(resolved)
    }

    impl Resolution {
        /// A full pass rebuilds the index. Exact reads replace only the named
        /// keys, including withdrawals and changes of BGP next hop.
        pub(in crate::fib_runtime) fn project(
            &mut self,
            config: &FibRuntimeConfig,
            intent: &mut FibIntent,
            owned: &FibOwnedState,
            dirty: Option<&BTreeSet<Prefix>>,
        ) {
            let mut previous = BTreeMap::new();
            if let Some(prefixes) = dirty {
                for table in &config.tables {
                    if table.resolve_via_table.is_none() {
                        continue;
                    }
                    for &prefix in prefixes {
                        let key = FibRouteKey {
                            table_id: table.table_id,
                            metric: table.metric,
                            prefix,
                        };
                        self.index.forget(key);
                        self.blocked.remove(&key);
                    }
                }
            } else {
                self.index.pending.clear();
                self.index.walk = None;
                previous = std::mem::take(&mut self.index.inputs);
                self.index.users.clear();
                self.blocked.clear();
                self.index.changed = true;
            }
            let lookups: BTreeMap<_, _> = config
                .tables
                .iter()
                .filter_map(|t| {
                    Some((
                        FibTableKey {
                            table_id: t.table_id,
                            metric: t.metric,
                        },
                        t.resolve_via_table?,
                    ))
                })
                .collect();
            if lookups.is_empty() {
                return;
            }
            // A row kept without a new answer from the RIB still follows its BGP
            // next hops.
            for (key, (table, target)) in previous {
                if intent.retained_keys.contains(&key)
                    && !intent.routes.contains_key(&key)
                    && lookups.get(&key.table_key()) == Some(&table)
                {
                    self.index.track(key, table, &target);
                }
            }
            let mut values = FibRouteValueSharer::default();
            let mut last: Option<(u32, FibRouteTarget, Result<FibRouteTarget, &'static str>)> =
                None;
            intent.routes.retain(|&key, row| {
                let Some(&table) = lookups.get(&key.table_key()) else {
                    return true;
                };
                self.index.track(key, table, &row.target);
                let result = match &last {
                    Some((previous_table, input, result))
                        if *previous_table == table
                            && input == &row.target
                            && input.primary_next_hop() == row.target.primary_next_hop() =>
                    {
                        result.clone()
                    }
                    _ => {
                        let result = resolve(&self.index, table, key.prefix, &row.target);
                        last = Some((table, row.target.clone(), result.clone()));
                        result
                    }
                };
                match result {
                    Ok(target) => {
                        if target != row.target
                            || target.primary_next_hop() != row.target.primary_next_hop()
                        {
                            row.set_target(target);
                            *row = values.reuse(row.clone());
                        }
                        true
                    }
                    Err(PENDING) if owned.routes.contains_key(&key) => {
                        // Unknown is not a withdrawal, nor permission to repair
                        // an absent row from a receipt.
                        owned.routes[&key].mark_held();
                        if let Some(other) = owned.in_flight.get(&key) {
                            other.mark_held();
                        }
                        intent.retained_keys.insert(key);
                        false
                    }
                    Err(reason) => {
                        self.blocked.insert(
                            key,
                            status_for_route(row, FibRuntimeState::Unresolved, reason),
                        );
                        false
                    }
                }
            });
        }
    }

    #[cfg(test)]
    #[test]
    fn a_failing_lookup_is_reported_until_it_recovers_or_is_not_needed() {
        let key = Key {
            table: 254,
            addr: "198.51.100.10".parse().unwrap(),
        };
        let mut resolution = Resolution::default();
        resolution.index.users.insert(key, BTreeSet::new());
        let (keys, _requests) = watch::channel(Arc::default());
        let (published, updates) = watch::channel(Snapshot::default());
        let mut source = Source(Some(Subscription {
            own: Vec::new(),
            keys,
            updates,
        }));
        assert!(!source.failing());
        published.send_modify(|last| last.degraded = true);
        assert!(source.failing());
        published.send_modify(|last| last.degraded = false);
        assert!(!source.failing());
        published.send_modify(|last| last.degraded = true);
        resolution.index.users.clear();
        source.sync(&crate::fib_runtime::tests::config(), &mut resolution);
        assert!(!source.failing());
    }
}
