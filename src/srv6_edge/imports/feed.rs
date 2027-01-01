//! The RIB owns all path data. Keep only matching RD identities and the
//! destinations of the previous projection so RT changes remove old winners.
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound::{Excluded, Unbounded};

use rustbgpd_rib::{RibUpdate, VpnRibRoute};
use rustbgpd_wire::{RouteDistinguisher, VpnPrefix, VpnRouteKey};
use tokio::sync::{broadcast, oneshot};
use tokio::time::{Instant, timeout_at};

use super::{PAGE, Table};
use crate::config::srv6_import::{ImportPolicy, VpnImportRejectReason};
use crate::evpn_ack::RIB_ACK_TIMEOUT;
use crate::srv6_edge::Rib;

#[derive(Default)]
struct Scope {
    // Sorted. Most prefixes have one RD, some have tens of thousands.
    rds: Vec<RouteDistinguisher>,
    tables: Vec<u32>,
    projected: bool,
}

/// A question the RIB still owes an answer to. A later turn waits for that
/// answer: asking again would join the end of a slow queue every time.
type Asked<T> = Option<oneshot::Receiver<T>>;
type Changes = broadcast::Receiver<VpnRouteKey>;
type Page = (Vec<VpnRibRoute>, Option<usize>);

// None once the deadline has passed. The question then stays in `asked`.
async fn ask<T>(
    asked: &mut Asked<T>,
    rib: &Rib,
    deadline: Instant,
    question: impl FnOnce(oneshot::Sender<T>) -> RibUpdate,
) -> Result<Option<T>, String> {
    if asked.is_none() {
        let Ok(slot) = timeout_at(deadline, rib.reserve()).await else {
            tracing::warn!("VPN import read admission timed out; retrying");
            return Ok(None);
        };
        let (reply, answer) = oneshot::channel();
        slot.map_err(|_| "RIB closed")?.send(question(reply));
        *asked = Some(answer);
    }
    let Ok(answer) = timeout_at(deadline, asked.as_mut().expect("asked")).await else {
        tracing::warn!("VPN import read reply timed out; still waiting");
        return Ok(None);
    };
    *asked = None;
    answer
        .map(Some)
        .map_err(|_| "VPN import read dropped".into())
}

enum Walk {
    // Subscribe before reading the first page: inserts behind the slot
    // cursor, including slot reuse, are replayed after the walk.
    Discover(Option<usize>, Asked<Page>),
    Refresh(Option<VpnPrefix>),
    Live,
}

/// The destinations of one turn. They keep their index entries until the last
/// answer, so a new walk may drop a half-read batch.
struct Batch {
    prefixes: BTreeSet<VpnPrefix>,
    query: Vec<VpnRouteKey>,
    read: usize,
    asked: Asked<Vec<VpnRibRoute>>,
    rows: Vec<VpnRibRoute>,
}

pub(super) struct Feed {
    // None until the RIB has answered the subscription.
    rx: Option<Changes>,
    subscribing: Asked<Changes>,
    policy: ImportPolicy,
    index: BTreeMap<VpnPrefix, Scope>,
    walk: Walk,
    batch: Option<Batch>,
}

impl Feed {
    pub async fn subscribe(rib: &Rib, policy: ImportPolicy) -> Result<Self, String> {
        let mut feed = Self {
            rx: None,
            subscribing: None,
            policy,
            index: BTreeMap::new(),
            walk: Walk::Discover(None, None),
            batch: None,
        };
        feed.connect(rib, Instant::now() + RIB_ACK_TIMEOUT).await?;
        Ok(feed)
    }
    // False while the RIB has not answered the subscription.
    async fn connect(&mut self, rib: &Rib, deadline: Instant) -> Result<bool, String> {
        if self.rx.is_none() {
            self.rx = ask(&mut self.subscribing, rib, deadline, |reply| {
                RibUpdate::SubscribeVpnChanges { reply }
            })
            .await?;
        }
        Ok(self.rx.is_some())
    }
    pub(super) fn replace_policy(&mut self, policy: ImportPolicy) {
        self.policy = policy;
        self.rewalk();
    }
    pub(super) fn update_policy(&mut self, policy: ImportPolicy) {
        self.policy = policy;
    }
    pub(super) fn rewalk(&mut self) {
        self.walk = Walk::Discover(None, None);
        self.batch = None;
    }
    pub(super) fn prune_tables(&mut self, live: &BTreeSet<u32>) {
        let batch = self.batch.as_ref();
        self.index.retain(|prefix, scope| {
            scope.tables.retain(|id| live.contains(id));
            !scope.projected
                || !scope.tables.is_empty()
                || batch.is_some_and(|b| b.prefixes.contains(prefix))
        });
    }
    pub async fn next(&mut self) -> Result<Vec<VpnRouteKey>, String> {
        let (Walk::Live, None, Some(rx)) = (&self.walk, &self.batch, &mut self.rx) else {
            return Ok(Vec::new());
        };
        let mut keys = Vec::with_capacity(PAGE);
        match rx.recv().await {
            Ok(key) => keys.push(key),
            Err(broadcast::error::RecvError::Lagged(_)) => return Ok(self.overrun()),
            Err(broadcast::error::RecvError::Closed) => return Err("VPN feed closed".into()),
        }
        while keys.len() < PAGE {
            match rx.try_recv() {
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
        self.rx = self.rx.as_ref().map(Changes::resubscribe);
        self.rewalk();
        Vec::new()
    }
    fn remember(&mut self, key: VpnRouteKey) {
        let rds = &mut self.index.entry(key.prefix).or_default().rds;
        if let Err(at) = rds.binary_search(&key.route_distinguisher) {
            rds.insert(at, key.route_distinguisher);
        }
    }

    /// One turn. A RIB that answers late costs the turn its deadline, never
    /// the position: the next turn waits for the same answer.
    pub async fn apply(
        &mut self,
        rib: &Rib,
        keys: Vec<VpnRouteKey>,
        tables: &mut BTreeMap<u32, Table>,
    ) -> Result<(), String> {
        let deadline = Instant::now() + RIB_ACK_TIMEOUT;
        if !self.connect(rib, deadline).await? {
            return Ok(());
        }
        if self.batch.is_none() {
            let prefixes: BTreeSet<_> = match &mut self.walk {
                Walk::Discover(after, asked) => {
                    let after = *after;
                    let page = ask(asked, rib, deadline, |reply| RibUpdate::QueryVpnBestPage {
                        after,
                        reply,
                    });
                    let Some((rows, next)) = page.await? else {
                        return Ok(());
                    };
                    for row in rows {
                        if self.policy.accepts(&row) {
                            self.remember(row.nlri.key());
                        }
                    }
                    self.walk = next.map_or(Walk::Refresh(None), |cursor| {
                        Walk::Discover(Some(cursor), None)
                    });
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
                let rds = &self.index[&prefix].rds;
                query.extend(rds.iter().map(|&route_distinguisher| VpnRouteKey {
                    prefix,
                    route_distinguisher,
                }));
            }
            self.batch = Some(Batch {
                prefixes,
                query,
                read: 0,
                asked: None,
                rows: Vec::new(),
            });
        }
        let batch = self.batch.as_mut().expect("set above");
        while batch.read < batch.query.len() {
            let end = batch.query.len().min(batch.read + 1000);
            let keys = &batch.query[batch.read..end];
            let answer = ask(&mut batch.asked, rib, deadline, |reply| {
                RibUpdate::QueryVpnBest {
                    keys: keys.to_vec(),
                    reply,
                }
            });
            let Some(rows) = answer.await? else {
                return Ok(());
            };
            batch.read = end;
            batch
                .rows
                .extend(rows.into_iter().filter(|r| self.policy.accepts(r)));
            tokio::task::yield_now().await;
        }
        let Batch { prefixes, rows, .. } = self.batch.take().expect("set above");
        for prefix in &prefixes {
            self.index.get_mut(prefix).expect("indexed").rds.clear();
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
