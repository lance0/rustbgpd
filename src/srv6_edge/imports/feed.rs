//! The RIB owns all path data. Keep only matching RD identities and the
//! destinations of the previous projection so RT changes remove old winners.
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound::{Excluded, Unbounded};

use rustbgpd_rib::{RibUpdate, VpnRibRoute};
use rustbgpd_wire::{RouteDistinguisher, VpnPrefix, VpnRouteKey};
use tokio::sync::{broadcast, oneshot};

use super::{PAGE, Table};
use crate::config::srv6_import::{ImportPolicy, VpnImportRejectReason};
use crate::srv6_edge::Rib;

#[derive(Default)]
struct Scope {
    // Sorted. Most prefixes have one RD, some have tens of thousands.
    rds: Vec<RouteDistinguisher>,
    tables: Vec<u32>,
    projected: bool,
}

enum Walk {
    // Subscribe before reading the first page: inserts behind the slot
    // cursor, including slot reuse, are replayed after the walk.
    Discover(Option<usize>),
    Refresh(Option<VpnPrefix>),
    Live,
}

pub(super) struct Feed {
    rx: broadcast::Receiver<VpnRouteKey>,
    policy: ImportPolicy,
    index: BTreeMap<VpnPrefix, Scope>,
    walk: Walk,
}

impl Feed {
    pub async fn subscribe(rib: &Rib, policy: ImportPolicy) -> Result<Self, String> {
        let (reply, answer) = oneshot::channel();
        rib.send(RibUpdate::SubscribeVpnChanges { reply })
            .await
            .map_err(|_| "RIB closed")?;
        Ok(Self {
            rx: answer.await.map_err(|_| "VPN subscription lost")?,
            policy,
            index: BTreeMap::new(),
            walk: Walk::Discover(None),
        })
    }
    pub(super) fn replace_policy(&mut self, policy: ImportPolicy) {
        self.policy = policy;
        self.walk = Walk::Discover(None);
    }
    pub(super) fn update_policy(&mut self, policy: ImportPolicy) {
        self.policy = policy;
    }
    pub(super) fn rewalk(&mut self) {
        self.walk = Walk::Discover(None);
    }
    pub(super) fn prune_tables(&mut self, live: &BTreeSet<u32>) {
        self.index.retain(|_, scope| {
            scope.tables.retain(|id| live.contains(id));
            !scope.projected || !scope.tables.is_empty()
        });
    }
    pub async fn next(&mut self) -> Result<Vec<VpnRouteKey>, String> {
        if !matches!(self.walk, Walk::Live) {
            return Ok(Vec::new());
        }
        let mut keys = Vec::with_capacity(PAGE);
        match self.rx.recv().await {
            Ok(key) => keys.push(key),
            Err(broadcast::error::RecvError::Lagged(_)) => return Ok(self.overrun()),
            Err(broadcast::error::RecvError::Closed) => return Err("VPN feed closed".into()),
        }
        while keys.len() < PAGE {
            match self.rx.try_recv() {
                Ok(key) => keys.push(key),
                Err(broadcast::error::TryRecvError::Empty) => break,
                Err(broadcast::error::TryRecvError::Closed) => return Err("VPN feed closed".into()),
                Err(broadcast::error::TryRecvError::Lagged(_)) => return Ok(self.overrun()),
            }
        }
        Ok(keys)
    }
    fn overrun(&mut self) -> Vec<VpnRouteKey> {
        tracing::warn!("VPN import feed overrun; walking selected routes");
        self.rx = self.rx.resubscribe();
        self.walk = Walk::Discover(None);
        Vec::new()
    }
    fn remember(&mut self, key: VpnRouteKey) {
        let rds = &mut self.index.entry(key.prefix).or_default().rds;
        if let Err(at) = rds.binary_search(&key.route_distinguisher) {
            rds.insert(at, key.route_distinguisher);
        }
    }

    pub async fn apply(
        &mut self,
        rib: &Rib,
        keys: Vec<VpnRouteKey>,
        tables: &mut BTreeMap<u32, Table>,
    ) -> Result<(), String> {
        let prefixes: BTreeSet<_> = match self.walk {
            Walk::Discover(after) => {
                let (reply, answer) = oneshot::channel();
                rib.send(RibUpdate::QueryVpnBestPage { after, reply })
                    .await
                    .map_err(|_| "RIB closed")?;
                let (rows, next) = answer.await.map_err(|_| "VPN page lost")?;
                for row in rows {
                    if self.policy.accepts(&row) {
                        self.remember(row.nlri.key());
                    }
                }
                self.walk = next.map_or(Walk::Refresh(None), |cursor| Walk::Discover(Some(cursor)));
                return Ok(());
            }
            Walk::Refresh(after) => {
                let keys: BTreeSet<_> = self
                    .index
                    .range((after.map_or(Unbounded, Excluded), Unbounded))
                    .take(PAGE)
                    .map(|(&k, _)| k)
                    .collect();
                self.walk = if keys.len() < PAGE {
                    Walk::Live
                } else {
                    Walk::Refresh(keys.last().copied())
                };
                keys
            }
            Walk::Live => keys
                .into_iter()
                .map(|key| {
                    self.remember(key);
                    key.prefix
                })
                .collect(),
        };
        let mut query = Vec::with_capacity(prefixes.len());
        for &prefix in &prefixes {
            let scope = self.index.get_mut(&prefix).expect("indexed prefix");
            query.extend(scope.rds.drain(..).map(|route_distinguisher| VpnRouteKey {
                prefix,
                route_distinguisher,
            }));
        }
        let mut rows = Vec::<VpnRibRoute>::new();
        for chunk in query.chunks(1000) {
            let (reply, answer) = oneshot::channel();
            rib.send(RibUpdate::QueryVpnBest {
                keys: chunk.to_vec(),
                reply,
            })
            .await
            .map_err(|_| "RIB closed")?;
            rows.extend(
                answer
                    .await
                    .map_err(|_| "VPN selection lost")?
                    .into_iter()
                    .filter(|r| self.policy.accepts(r)),
            );
            tokio::task::yield_now().await;
        }
        for row in &rows {
            self.remember(row.nlri.key());
        }
        self.project(prefixes, &rows, tables);
        Ok(())
    }

    fn project(
        &mut self,
        prefixes: BTreeSet<VpnPrefix>,
        rows: &[VpnRibRoute],
        tables: &mut BTreeMap<u32, Table>,
    ) {
        let projection = self.policy.project(rows);
        let mut changes = BTreeMap::new();
        for &prefix in &prefixes {
            for table in self
                .index
                .get_mut(&prefix)
                .expect("indexed")
                .tables
                .drain(..)
            {
                changes.insert((prefix, table), (None, Vec::new()));
            }
        }
        for route in projection.routes {
            changes
                .entry((route.route.prefix, route.table_id))
                .or_default()
                .0 = Some(route.sid);
        }
        for rejection in projection.rejections {
            changes
                .entry((rejection.route.prefix, rejection.table_id))
                .or_default()
                .1
                .push(reason(&rejection.reason));
        }
        for ((prefix, id), (sid, rejected)) in changes {
            let Some(table) = tables.get_mut(&id) else {
                continue;
            };
            if sid.is_some() || !rejected.is_empty() {
                self.index
                    .get_mut(&prefix)
                    .expect("indexed")
                    .tables
                    .push(id);
            }
            table.select(prefix, sid, rejected);
        }
        for p in prefixes {
            if self.index[&p].rds.is_empty() {
                self.index.remove(&p);
            } else {
                self.index.get_mut(&p).expect("indexed").projected = true;
            }
        }
    }
}

fn reason(error: &VpnImportRejectReason) -> &'static str {
    use VpnImportRejectReason as R;
    match error {
        R::MissingPrefixSid => "missing_prefix_sid",
        R::MalformedPrefixSid(_) => "malformed_prefix_sid",
        R::MissingL3Service => "missing_l3_service",
        R::MissingSidInformation => "missing_sid_information",
        R::MissingSidStructure => "missing_sid_structure",
        R::AmbiguousSidStructure => "ambiguous_sid_structure",
        R::InvalidSidStructure => "invalid_sid_structure",
        R::MissingLabel => "missing_label",
        R::LabelOutOfRange => "invalid_label",
        R::UnsupportedBehavior(_) => "unsupported_behavior",
        R::BehaviorFamilyMismatch { .. } => "behavior_family_mismatch",
        R::LocalSid => "local_sid",
    }
}
