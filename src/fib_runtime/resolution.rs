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
        FibIntent, FibOwnedState, FibRuntimeConfig, FibRuntimeState, matches_route_status,
        status_for_route, status_for_route_in,
    };
    use super::{BTreeMap, FibRouteKey, FibRuntimeStatus, Resolution};
    use crate::fib::{
        FibNextHop, FibNextHopScope, FibRoute, FibRouteTarget, FibRouteValueSharer, FibTableKey,
        fib_next_hop_installable, is_ipv6_link_local,
    };
    use crate::kernel_next_hop::{self, Cover, Ignore, Key, OwnRows, Snapshot};
    use netlink_packet_route::route::RouteType;
    use rustbgpd_wire::Prefix;
    use std::collections::{BTreeSet, btree_map::Entry};
    use std::{
        collections::{HashMap, HashSet},
        net::IpAddr,
        sync::Arc,
    };
    use tokio::sync::watch;

    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub(in crate::fib_runtime) struct Index {
        inputs: BTreeMap<FibRouteKey, (u32, FibRouteTarget)>,
        users: HashMap<Key, BTreeSet<FibRouteKey>>,
        answers: Arc<HashMap<Key, Option<Cover>>>,
        changed: bool,
        // A full pass can change which kernel routes are ours.
        own_changed: bool,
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
            owned: &FibOwnedState,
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
            let own = match &self.0 {
                Some(sub) if !index.own_changed => sub.own.clone(),
                _ => own_rows(config, owned),
            };
            index.own_changed = false;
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

    /// A route can still carry the protocol of an earlier configuration, for
    /// example after Linux refused its replacement.
    fn own_rows(config: &FibRuntimeConfig, owned: &FibOwnedState) -> Vec<OwnRows> {
        let mut own: Vec<_> = config
            .tables
            .iter()
            .map(|t| OwnRows {
                table: t.table_id,
                metric: t.metric,
                protocol: t.protocol,
            })
            .collect();
        for route in owned.routes.values().chain(owned.in_flight.values()) {
            let row = OwnRows {
                table: route.key.table_id,
                metric: route.key.metric,
                protocol: route.protocol,
            };
            if !own.contains(&row) {
                own.push(row);
            }
        }
        own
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

        /// The BGP next hops of all tracked routes, also of those that wait or
        /// have no path.
        pub(in crate::fib_runtime) fn next_hops(&self) -> impl Iterator<Item = IpAddr> + '_ {
            self.index.users.keys().map(|key| key.addr)
        }
    }

    impl Index {
        pub(in crate::fib_runtime) fn recheck_own_rows(&mut self) {
            self.changed = true;
            self.own_changed = true;
        }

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

    /// Most blocked routes differ only in their prefix: share the last value of
    /// the same table and reason, or at least its labels.
    fn blocked_status(
        shown: &mut BTreeMap<(FibTableKey, &'static str), FibRuntimeStatus>,
        row: &FibRoute,
        reason: &'static str,
    ) -> FibRuntimeStatus {
        let state = FibRuntimeState::Unresolved;
        let last = shown.entry((row.key.table_key(), reason));
        let status = match &last {
            Entry::Occupied(last) if matches_route_status(last.get(), row, state, reason) => {
                let value = Arc::clone(last.get().shared_value());
                FibRuntimeStatus::with_shared_value(row.key.prefix, value)
            }
            Entry::Occupied(last) => {
                let last = last.get();
                status_for_route_in(row, last.table_name.clone(), state, last.reason.clone())
            }
            Entry::Vacant(_) => status_for_route(row, state, reason),
        };
        last.insert_entry(status.clone());
        status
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
                self.index.recheck_own_rows();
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
            let mut shown = BTreeMap::new();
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
                        self.blocked
                            .insert(key, blocked_status(&mut shown, row, reason));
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
        source.sync(
            &crate::fib_runtime::tests::config(),
            &FibOwnedState::default(),
            &mut resolution,
        );
        assert!(!source.failing());
    }

    /// Linux can refuse the replacement after a change of `protocol`. The old
    /// route stays and may cover its own next hop.
    #[cfg(test)]
    #[tokio::test]
    async fn owned_rows_of_an_earlier_protocol_never_answer() {
        use crate::test_support::{fib_route_key, ip};
        let prefix = Prefix::V4(rustbgpd_wire::Ipv4Prefix::new([203, 0, 113, 0].into(), 24));
        let old = crate::fib::FibRoute::new(
            fib_route_key(prefix),
            "edge".to_string(),
            FibRouteTarget::single(ip("203.0.113.9")),
            ip("198.51.100.1"),
            rustbgpd_rib::route::AspaContextId::DEFAULT,
            rustbgpd_rib::RouteOrigin::Ebgp,
            0,
        );
        let mut config = crate::fib_runtime::tests::config();
        config.tables[0].resolve_via_table = Some(1000);
        config.tables[0].protocol = 188;
        let mut owned = FibOwnedState::default();
        let row = |protocol| OwnRows {
            table: 1000,
            metric: old.key.metric,
            protocol,
        };
        let mut resolution = Resolution::default();
        let mut source = Source::default();
        let mut own = |owned: &FibOwnedState| {
            let mut intent = FibIntent::default();
            intent.routes.insert(old.key, old.clone());
            resolution.project(&config, &mut intent, owned, None);
            source.sync(&config, owned, &mut resolution);
            source.0.as_ref().unwrap().own.clone()
        };
        assert_eq!(own(&owned), [row(188)]);
        owned.in_flight.insert(old.key, old.clone());
        assert_eq!(own(&owned), [row(188), row(old.protocol)]);
        owned.routes = std::mem::take(&mut owned.in_flight);
        assert_eq!(own(&owned), [row(188), row(old.protocol)]);
        owned.routes.clear();
        assert_eq!(own(&owned), [row(188)]);
    }
}
