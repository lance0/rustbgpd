//! Prometheus metrics for session, RIB, policy, EVPN, GR, and RPKI counters/gauges.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv6Addr};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, OnceLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use crate::reason_labels::{PacedFallbackCause, PacedJob};
use prometheus::{
    HistogramOpts, HistogramVec, IntCounter, IntCounterVec, IntGauge, IntGaugeVec, Opts, Registry,
    core::{Collector, Desc, Metric},
    proto::MetricFamily,
};

/// BMP source-drop reasons written by the session and peer manager, reaped by
/// `BgpMetrics::reap_non_rib_peer_series`.
const BMP_SESSION_SOURCE_DROP_REASONS: [&str; 5] = [
    "channel_full",
    "channel_closed",
    "state_query_timeout",
    "no_stats_available",
    "encode_error",
];

/// BMP source-drop reasons written by the RIB post-policy Adj-RIB-In tap,
/// reaped by `BgpMetrics::reap_rib_peer_series`.
const BMP_RIB_SOURCE_DROP_REASONS: [&str; 3] = [
    "batch_over_limit",
    "rib_in_post_channel_full",
    "rib_in_post_channel_closed",
];

/// Log lines dropped by the log writer. Process-wide like the log output
/// itself: logging starts before any [`BgpMetrics`], and each registers it.
pub(crate) static LOG_LINES_DROPPED: LazyLock<IntCounter> = LazyLock::new(|| {
    IntCounter::with_opts(Opts::new(
        "bgp_log_lines_dropped_total",
        "Log lines, gRPC audit lines included, that could not be written: the reader of the daemon's output had stalled and the log queue was full, or the write failed.",
    ))
    .expect("valid metric definition")
});

// ── Indexed per-peer metric vectors ───────────────────────────────
//
// A deletion must not collect a whole family: a `PeerVec` keeps a
// peer-label -> child index that the prometheus builder fills on a miss
// (`MetricVecBuilder::build` runs once per child, under the live vec's
// write lock). A hit costs what it did before: one hash and one read lock.
// The live vec is what the registry gathers. The factory vec only builds
// the child; `build` removes it from the factory at once, so the factory
// holds nothing between builds, and every series exists once, in the live
// vec and in the index.
//
// Lock order: a build takes the live vec, then the factory vec, then the
// index. Reaping selects the peer's entries under the index lock, releases
// it, then removes from the live vec. Never hold the index across a vec
// lock.
//
// Removal order is index first, then the live vec: a child rebuilt between
// the two is indexed and live; the reverse order can leave it live but no
// longer indexed.
//
// A series removed by one caller while another is re-creating it can leave a
// detached child in the index until that peer's next reap. It is never
// scraped, and a later removal of the same labels drops it.

type PeerChildIndex<M> = Arc<Mutex<std::collections::HashMap<Box<str>, Vec<M>>>>;

fn peer_label_position(label_names: &[&str]) -> usize {
    label_names
        .iter()
        .position(|name| *name == "peer")
        .expect("peer-labeled metric vector must declare a peer label")
}

fn rebuild_label_values<M: Metric>(child: &M, label_names: &[String]) -> Vec<String> {
    let metric = child.metric();
    label_names
        .iter()
        .map(|name| {
            metric
                .get_label()
                .iter()
                .find(|label| label.name() == name.as_str())
                .map(|label| label.value().to_owned())
                .unwrap_or_default()
        })
        .collect()
}

fn child_has_label<M: Metric>(child: &M, name: &str, value: &str) -> bool {
    child
        .metric()
        .get_label()
        .iter()
        .any(|label| label.name() == name && label.value() == value)
}

fn index_child<M>(index: &PeerChildIndex<M>, peer: &str, child: M) {
    match index
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .entry(Box::<str>::from(peer))
    {
        std::collections::hash_map::Entry::Occupied(mut slot) => slot.get_mut().push(child),
        std::collections::hash_map::Entry::Vacant(slot) => {
            slot.insert(vec![child]);
        }
    }
}

/// The concrete vec a peer family builds children from. It holds no child
/// between builds.
pub(crate) trait PeerFactory<M>: Clone + Send + Sync + Sized {
    fn create_factory(opts: Opts, label_names: &[&str]) -> prometheus::Result<Self>;
    fn child(&self, vals: &[&str]) -> prometheus::Result<M>;
    fn metric_type() -> prometheus::proto::MetricType;
}

impl PeerFactory<IntCounter> for IntCounterVec {
    fn create_factory(opts: Opts, label_names: &[&str]) -> prometheus::Result<Self> {
        Self::new(opts, label_names)
    }

    fn child(&self, vals: &[&str]) -> prometheus::Result<IntCounter> {
        let child = self.get_metric_with_label_values(vals)?;
        self.remove_label_values(vals)?;
        Ok(child)
    }

    fn metric_type() -> prometheus::proto::MetricType {
        prometheus::proto::MetricType::COUNTER
    }
}

impl PeerFactory<IntGauge> for IntGaugeVec {
    fn create_factory(opts: Opts, label_names: &[&str]) -> prometheus::Result<Self> {
        Self::new(opts, label_names)
    }

    fn child(&self, vals: &[&str]) -> prometheus::Result<IntGauge> {
        let child = self.get_metric_with_label_values(vals)?;
        self.remove_label_values(vals)?;
        Ok(child)
    }

    fn metric_type() -> prometheus::proto::MetricType {
        prometheus::proto::MetricType::GAUGE
    }
}

#[derive(Clone)]
struct Recording<F, M> {
    factory: F,
    index: PeerChildIndex<M>,
    peer_index: usize,
}

impl<F, M> prometheus::core::MetricVecBuilder for Recording<F, M>
where
    F: PeerFactory<M>,
    M: Metric + Clone,
{
    type M = M;
    type P = Opts;

    fn build<V: AsRef<str>>(&self, _: &Opts, vals: &[V]) -> prometheus::Result<M> {
        let vals: Vec<&str> = vals.iter().map(AsRef::as_ref).collect();
        let child = self.factory.child(&vals)?;
        let peer = vals[self.peer_index];
        index_child(&self.index, peer, child.clone());
        Ok(child)
    }
}

pub(crate) struct PeerVec<F, M>
where
    F: PeerFactory<M>,
    M: Metric + Clone,
{
    live: prometheus::core::MetricVec<Recording<F, M>>,
    index: PeerChildIndex<M>,
    label_names: Arc<Vec<String>>,
    peer_index: usize,
}

pub(crate) type PeerCounterVec = PeerVec<IntCounterVec, IntCounter>;
pub(crate) type PeerGaugeVec = PeerVec<IntGaugeVec, IntGauge>;

impl<F, M> Clone for PeerVec<F, M>
where
    F: PeerFactory<M>,
    M: Metric + Clone,
{
    fn clone(&self) -> Self {
        Self {
            live: self.live.clone(),
            index: Arc::clone(&self.index),
            label_names: Arc::clone(&self.label_names),
            peer_index: self.peer_index,
        }
    }
}

impl<F, M> std::fmt::Debug for PeerVec<F, M>
where
    F: PeerFactory<M>,
    M: Metric + Clone,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PeerVec")
    }
}

impl<F, M> Collector for PeerVec<F, M>
where
    F: PeerFactory<M>,
    M: Metric + Clone,
{
    fn desc(&self) -> Vec<&Desc> {
        self.live.desc()
    }

    fn collect(&self) -> Vec<MetricFamily> {
        self.live.collect()
    }
}

impl<F, M> PeerVec<F, M>
where
    F: PeerFactory<M>,
    M: Metric + Clone,
{
    pub(crate) fn new(opts: Opts, label_names: &[&str]) -> prometheus::Result<Self> {
        let peer_index = peer_label_position(label_names);
        let index: PeerChildIndex<M> = Arc::new(Mutex::new(std::collections::HashMap::new()));
        let opts =
            opts.variable_labels(label_names.iter().map(|name| (*name).to_owned()).collect());
        let factory = F::create_factory(opts.clone(), label_names)?;
        let live = prometheus::core::MetricVec::create(
            F::metric_type(),
            Recording {
                factory,
                index: Arc::clone(&index),
                peer_index,
            },
            opts,
        )?;
        Ok(Self {
            live,
            index,
            label_names: Arc::new(label_names.iter().map(|name| (*name).to_owned()).collect()),
            peer_index,
        })
    }

    pub(crate) fn with_label_values<V: AsRef<str> + std::fmt::Debug>(&self, vals: &[V]) -> M {
        self.live.with_label_values(vals)
    }

    pub(crate) fn remove_label_values<V: AsRef<str> + std::fmt::Debug>(
        &self,
        vals: &[V],
    ) -> prometheus::Result<()> {
        let peer = vals[self.peer_index].as_ref().to_owned();
        {
            let mut index = self
                .index
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(children) = index.get_mut(peer.as_str()) {
                let names = &self.label_names;
                children.retain(|child| {
                    #[cfg(test)]
                    INDEX_CHILD_READS.set(INDEX_CHILD_READS.get() + 1);
                    let metric = child.metric();
                    !names.iter().zip(vals).all(|(name, value)| {
                        metric.get_label().iter().any(|label| {
                            label.name() == name.as_str() && label.value() == value.as_ref()
                        })
                    })
                });
                if children.is_empty() {
                    index.remove(peer.as_str());
                }
            }
        }
        self.live.remove_label_values(vals)
    }

    fn take_index(&self, peer: &str) -> Vec<M> {
        self.index
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(peer)
            .unwrap_or_default()
    }

    /// Take this family's children matching `label == value` out of `peer`'s
    /// index entry, leaving the rest in place. Releasing the key only when
    /// the entry is empty lets another actor's reap of the same peer
    /// proceed without either one restoring the other's children.
    fn take_where(&self, peer: &str, label: &str, value: &str) -> Vec<M> {
        self.take_by(peer, |child| child_has_label(child, label, value))
    }

    /// Take the children of `peer` whose full label tuple, in declaration
    /// order, is in `identities`: one pass under the index lock however many
    /// identities are asked for.
    fn take_identities(
        &self,
        peer: &str,
        identities: &std::collections::HashSet<Vec<String>>,
    ) -> Vec<M> {
        self.take_by(peer, |child| {
            identities.contains(&rebuild_label_values(child, &self.label_names))
        })
    }

    fn take_by(&self, peer: &str, mut selected: impl FnMut(&M) -> bool) -> Vec<M> {
        let mut index = self
            .index
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(children) = index.get_mut(peer) else {
            return Vec::new();
        };
        let mut matching = Vec::new();
        children.retain(|child| {
            #[cfg(test)]
            INDEX_CHILD_READS.set(INDEX_CHILD_READS.get() + 1);
            if selected(child) {
                matching.push(child.clone());
                false
            } else {
                true
            }
        });
        if children.is_empty() {
            index.remove(peer);
        }
        matching
    }

    /// Remove every series this peer owns in the family.
    pub(crate) fn reap_peer(&self, peer: &str) -> usize {
        let entries = self.take_index(peer);
        self.reap_entries(&entries)
    }

    /// Remove this peer's series whose `label` equals `value`.
    pub(crate) fn reap_peer_where(&self, peer: &str, label: &str, value: &str) -> usize {
        let matching = self.take_where(peer, label, value);
        self.reap_entries(&matching)
    }

    /// Reap one writer's reasons in a single pass over this peer's children.
    fn reap_reasons(&self, peer: &str, reasons: &[&str]) {
        let matching = self.take_by(peer, |child| {
            child
                .metric()
                .get_label()
                .iter()
                .any(|label| label.name() == "reason" && reasons.contains(&label.value()))
        });
        self.reap_entries(&matching);
    }

    /// Remove `peer`'s series whose label tuples are in `identities`.
    pub(crate) fn reap_peer_identities(
        &self,
        peer: &str,
        identities: &std::collections::HashSet<Vec<String>>,
    ) -> usize {
        let matching = self.take_identities(peer, identities);
        self.reap_entries(&matching)
    }

    fn reap_entries(&self, entries: &[M]) -> usize {
        let mut removed = 0;
        for child in entries {
            #[cfg(test)]
            REAP_SERIES_VISITED.set(REAP_SERIES_VISITED.get() + 1);
            let vals = rebuild_label_values(child, &self.label_names);
            if self.live.remove_label_values(&vals).is_ok() {
                removed += 1;
            }
        }
        removed
    }

    #[cfg(test)]
    fn index_len(&self, peer: &str) -> usize {
        self.index
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(peer)
            .map_or(0, Vec::len)
    }
}

// Attribute sets can outlive a RIB and cross task boundaries. Count their
// lifetimes process-wide, without storing a registry handle in every set.
static LIVE_EXPORT_ATTR_SETS: LazyLock<IntGauge> = LazyLock::new(|| {
    IntGauge::with_opts(Opts::new(
        "bgp_rib_export_attr_sets",
        "Live export-modified attribute sets in this process. Separate copies count separately; shared references count once.",
    ))
    .expect("valid metric definition")
});

/// One live allocation produced by export policy, regardless of owner count.
pub struct LiveExportAttrSet(());

impl Default for LiveExportAttrSet {
    fn default() -> Self {
        LIVE_EXPORT_ATTR_SETS.inc();
        Self(())
    }
}

impl Drop for LiveExportAttrSet {
    fn drop(&mut self) {
        LIVE_EXPORT_ATTR_SETS.dec();
    }
}

/// Compatibility view of the canonical decisions that handed an owed cursor to resync.
struct OwingFallbacks {
    descriptor: IntCounter,
    sources: Vec<IntCounter>,
}

impl Collector for OwingFallbacks {
    fn desc(&self) -> Vec<&Desc> {
        self.descriptor.desc()
    }

    fn collect(&self) -> Vec<MetricFamily> {
        use prometheus::core::Number;
        let mut families = self.descriptor.collect();
        let mut sample = prometheus::proto::Counter::default();
        sample.set_value(
            self.sources
                .iter()
                .map(|counter| counter.get().into_f64())
                .sum(),
        );
        families[0].mut_metric()[0].set_counter(sample);
        families
    }
}

#[derive(Debug)]
struct SessionNotificationDepthCollector {
    current: Arc<AtomicI64>,
    high_watermark: Arc<AtomicI64>,
    descs: Vec<Desc>,
}

impl SessionNotificationDepthCollector {
    fn new(current: Arc<AtomicI64>, high_watermark: Arc<AtomicI64>) -> Self {
        let descs = vec![
            Desc::new(
                "bgp_session_notification_outstanding".to_string(),
                "Current session notifications from sender entry through successful PeerManager dequeue, including synchronous in-flight reservations and queued notifications".to_string(),
                Vec::new(),
                std::collections::HashMap::new(),
            )
            .expect("valid metric descriptor"),
            Desc::new(
                "bgp_session_notification_outstanding_high_watermark".to_string(),
                "Monotonic daemon-lifetime high-water mark of session notifications outstanding until process restart".to_string(),
                Vec::new(),
                std::collections::HashMap::new(),
            )
            .expect("valid metric descriptor"),
        ];
        Self {
            current,
            high_watermark,
            descs,
        }
    }
}

impl Collector for SessionNotificationDepthCollector {
    fn desc(&self) -> Vec<&Desc> {
        self.descs.iter().collect()
    }

    fn collect(&self) -> Vec<MetricFamily> {
        let current = self.current.load(Ordering::Acquire);
        let high_watermark = self.high_watermark.load(Ordering::Acquire).max(current);
        let current_gauge = IntGauge::new(
            "bgp_session_notification_outstanding",
            "Current session notifications from sender entry through successful PeerManager dequeue, including synchronous in-flight reservations and queued notifications",
        )
        .expect("valid metric definition");
        current_gauge.set(current);
        let high_watermark_gauge = IntGauge::new(
            "bgp_session_notification_outstanding_high_watermark",
            "Monotonic daemon-lifetime high-water mark of session notifications outstanding until process restart",
        )
        .expect("valid metric definition");
        high_watermark_gauge.set(high_watermark);
        let mut families = current_gauge.collect();
        families.extend(high_watermark_gauge.collect());
        families
    }
}

/// Per-cache age of the last accepted RTR End of Data, computed at scrape
/// time from a monotonic [`Instant`] rather than exported as wall-clock time.
#[derive(Debug)]
struct RpkiCacheEndOfDataAgeCollector {
    accepted_at: Arc<Mutex<BTreeMap<String, Instant>>>,
    desc: Desc,
}

impl RpkiCacheEndOfDataAgeCollector {
    fn new(accepted_at: Arc<Mutex<BTreeMap<String, Instant>>>) -> Self {
        Self {
            accepted_at,
            desc: Desc::new(
                "bgp_rpki_cache_end_of_data_age_seconds".to_string(),
                "Seconds since this cache's last accepted RTR End of Data, computed at scrape time from the daemon's monotonic clock; present only while the cache has a retained contribution (removed on flush or expiry). The client effective expire may refer to a newer transaction during resync".to_string(),
                vec!["cache".to_string()],
                std::collections::HashMap::new(),
            )
            .expect("valid metric descriptor"),
        }
    }
}

impl Collector for RpkiCacheEndOfDataAgeCollector {
    fn desc(&self) -> Vec<&Desc> {
        vec![&self.desc]
    }

    fn collect(&self) -> Vec<MetricFamily> {
        let accepted_at = self
            .accepted_at
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let ages = IntGaugeVec::new(
            Opts::new(
                "bgp_rpki_cache_end_of_data_age_seconds",
                "Seconds since this cache's last accepted RTR End of Data, computed at scrape time from the daemon's monotonic clock; present only while the cache has a retained contribution (removed on flush or expiry). The client effective expire may refer to a newer transaction during resync",
            ),
            &["cache"],
        )
        .expect("valid metric definition");
        for (cache, at) in &accepted_at {
            ages.with_label_values(&[cache])
                .set(i64::try_from(at.elapsed().as_secs()).unwrap_or(i64::MAX));
        }
        ages.collect()
    }
}

/// Longest `description` or `peer_group` label value `bgp_peer_info`
/// exports, in characters; longer configured values are truncated.
pub const PEER_INFO_LABEL_MAX_CHARS: usize = 128;

/// Scrub one free-text `bgp_peer_info` label value: drop control
/// characters (newlines, tabs, escapes), trim surrounding whitespace, and
/// bound the result to [`PEER_INFO_LABEL_MAX_CHARS`] characters.
#[must_use]
pub fn scrub_info_label(value: &str) -> String {
    value
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .chars()
        .take(PEER_INFO_LABEL_MAX_CHARS)
        .collect()
}

/// Canonical `peer` label value of a numbered neighbor: its bare IP
/// address.
///
/// **Every** `peer`-labeled series exported by this crate uses one value
/// per neighbor — `"192.0.2.1"`, `"2001:db8::1"` — so that `by (peer)`
/// aggregations return one series per peer and joins across metric
/// families (session ⇄ RIB ⇄ policy) match. An IPv6 link-local
/// neighbor's value is scoped instead, `"fe80::1%eth0"`, built by
/// [`scoped_peer_label`]: every emitter passes its neighbor's own value,
/// so two neighbors sharing one link-local address never share a series.
/// Producing the label any other way, in particular stringifying a
/// `SocketAddr` and picking up the `:179` endpoint port, splits every
/// such query silently:
/// Prometheus reports no error for a join that matches nothing.
///
/// Route this through here rather than calling `to_string()` at the
/// emission site, so there is one place to grep and one place to
/// change. [`non_canonical_peer_labels`] enforces the invariant over a
/// live registry.
#[must_use]
pub fn peer_label(addr: IpAddr) -> String {
    addr.to_string()
}

/// Start of the `peer` label value of every neighbor in a VRF.
pub const VRF_LABEL_PREFIX: &str = "vrf=";

/// Add `metrics` to `family`. A neighbor's session and its RIB can both count
/// in one series, as they do for a neighbor of the global table: it then shows
/// their sum, never twice.
fn add_metrics(
    family: &mut prometheus::proto::MetricFamily,
    metrics: Vec<prometheus::proto::Metric>,
) {
    use prometheus::proto::{Counter, Gauge, MetricType};

    let kind = family.get_field_type();
    let mut all = family.take_metric();
    all.extend(metrics);
    // The order of `Registry::gather`, whose label names are sorted.
    all.sort_by(|a, b| {
        let (a, b) = (a.get_label(), b.get_label());
        (a.len().cmp(&b.len())).then_with(|| {
            (a.iter().map(prometheus::proto::LabelPair::value))
                .cmp(b.iter().map(prometheus::proto::LabelPair::value))
        })
    });
    all.dedup_by(|next, shown| {
        if next.get_label() != shown.get_label() {
            return false;
        }
        match kind {
            MetricType::COUNTER => {
                let mut sum = Counter::default();
                sum.set_value(shown.get_counter().get_value() + next.get_counter().get_value());
                shown.set_counter(sum);
            }
            MetricType::GAUGE => {
                let mut sum = Gauge::default();
                sum.set_value(shown.get_gauge().get_value() + next.get_gauge().get_value());
                shown.set_gauge(sum);
            }
            // No other kind has a `peer` label.
            _ => {}
        }
        true
    });
    family.set_metric(all);
}

/// Canonical `peer` label value of a neighbor at `addr`, scoped to
/// `interface` when it has one (an IPv6 link-local neighbor):
/// `"fe80::1%eth0"`. A numbered neighbor's value is [`peer_label`]. The value
/// of a neighbor in a VRF starts with its name: `"vrf=blue/192.0.2.1"`.
#[must_use]
pub fn scoped_peer_label(addr: IpAddr, interface: Option<&str>, vrf: Option<&str>) -> String {
    let label = match interface {
        Some(interface) => format!("{addr}%{interface}"),
        None => peer_label(addr),
    };
    match vrf {
        Some(vrf) => format!("{VRF_LABEL_PREFIX}{vrf}/{label}"),
        None => label,
    }
}

/// Canonical `peer` label value of an interface-only neighbor (ADR-0142):
/// `"interface:swp1"`. It names the interface, not the learned address, so
/// the neighbor keeps one series when its peer's address changes.
#[must_use]
pub fn interface_peer_label(interface: &str) -> String {
    format!("interface:{interface}")
}

/// Every `peer` label value in `registry` that is neither the canonical
/// [`peer_label`] form, a scoped IPv6 link-local `addr%if` value, nor an
/// interface-only neighbor's `interface:<name>` ([`interface_peer_label`]), as
/// `(family_name, peer_value)` pairs.
///
/// An empty result means the invariant holds. Exposed (not test-only)
/// so crates that drive real sessions can assert it against the
/// registry those sessions actually wrote to.
#[must_use]
pub fn non_canonical_peer_labels(registry: &Registry) -> Vec<(String, String)> {
    let mut offenders = Vec::new();
    for family in registry.gather() {
        for metric in family.get_metric() {
            for label in metric.get_label() {
                if label.name() != "peer" {
                    continue;
                }
                let value = label.value();
                let address = value
                    .strip_prefix(VRF_LABEL_PREFIX)
                    .and_then(|scoped| scoped.split_once('/'))
                    .map_or(
                        value,
                        |(vrf, address)| if vrf.is_empty() { value } else { address },
                    );
                let canonical = match address.split_once('%') {
                    None if address.starts_with("interface:") => address.len() > "interface:".len(),
                    None => address.parse::<IpAddr>().is_ok(),
                    Some((address, interface)) => {
                        !interface.is_empty()
                            && address
                                .parse::<Ipv6Addr>()
                                .is_ok_and(|address| address.is_unicast_link_local())
                    }
                };
                if !canonical {
                    offenders.push((family.name().to_owned(), value.to_owned()));
                }
            }
        }
    }
    offenders.sort_unstable();
    offenders.dedup();
    offenders
}

/// Monotonic id distinguishing `BgpMetrics` instances (tests create
/// several on one thread). Clones share the id — they share the
/// underlying metric vecs, so a memoized counter handle stays valid
/// across clones.
static NEXT_METRICS_INSTANCE_ID: AtomicU64 = AtomicU64::new(0);

/// Bumped once after a reap batch actually removes policy-route children,
/// invalidating every thread's [`POLICY_ROUTES_MEMO`]. Without this, a
/// memoized handle would keep incrementing a child detached from the
/// vec — invisible to scrapes — instead of re-resolving (and thereby
/// recreating, from zero) the series like `with_label_values` does.
static POLICY_ROUTES_REAP_EPOCH: AtomicU64 = AtomicU64::new(0);

/// Installed policy/action identities reachable for selected
/// `(peer, direction)` metric scopes.
///
/// This is deliberately specific to `bgp_policy_routes_total`: the outer key
/// selects exact scopes eligible for retirement and the inner set preserves
/// every policy/action tuple that the installed chains can still emit.
pub type PolicyRoutesReachability = BTreeMap<(String, String), BTreeSet<(String, String)>>;

/// Set a gauge whose series exists only while its count is not 0.
fn set_or_remove(gauge: &IntGaugeVec, labels: &[&str], count: i64) {
    if count == 0 {
        let _ = gauge.remove_label_values(labels);
    } else {
        gauge.with_label_values(labels).set(count);
    }
}

/// Labels of one max-prefix bound: `family` is `aggregate` or a canonical
/// family label, `stage` is `accepted` (after import policy) or `received`
/// (before it).
fn max_prefix_label_values<'a>(peer: &'a str, family: &'a str, stage: &'a str) -> [&'a str; 3] {
    debug_assert!(matches!(
        (family, stage),
        ("ipv4_unicast" | "ipv6_unicast", "accepted" | "received")
            | (
                "aggregate"
                    | "l3vpn_ipv4_unicast"
                    | "l3vpn_ipv6_unicast"
                    | "ipv4_labeled_unicast"
                    | "ipv6_labeled_unicast"
                    | "l2vpn_evpn"
                    | "ipv4_flowspec"
                    | "ipv6_flowspec"
                    | "rtc"
                    | "linkstate"
                    | "linkstate_vpn",
                "accepted"
            )
    ));
    [peer, family, stage]
}

/// Current unix time in whole seconds, saturating at the `i64` gauge
/// range (0 if the clock reads before the epoch).
fn unix_now_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Closed `state` vocabulary of `evpn_es_auto_esi_state`: `ready`, then
/// every not-ready reason code an `auto-lacp` segment can report.
#[must_use]
pub const fn evpn_es_auto_esi_states() -> &'static [&'static str] {
    &[
        "ready",
        "not_found",
        "not_bond",
        "not_lacp_mode",
        "down",
        "no_active_aggregator",
        "no_partner",
        "netlink_error",
        "esi_collision",
        "reconverge_failed",
    ]
}

/// Closed `state` vocabulary of `evpn_es_core_isolation_state` (ADR-0140
/// decision 7).
#[must_use]
pub const fn evpn_es_core_isolation_states() -> &'static [&'static str] {
    &[
        "released",
        "startup_hold",
        "isolated",
        "recovering",
        "backstop_released",
        "suppressed_no_peer",
        "overridden",
        "ownership_ambiguous",
        "uplink_overlap",
        "action_failed",
        "disabled",
    ]
}

/// Closed `signal` vocabulary of `evpn_core_isolated`.
const EVPN_CORE_ISOLATION_SIGNALS: [&str; 2] = ["sessions", "uplinks"];

/// Bounded label contract for aggregate ORR topology-input diagnostics.
const ORR_INPUT_CLASSIFICATIONS: [&str; 5] = [
    "included_default",
    "excluded_nondefault",
    "malformed_topology",
    "malformed_attribute_29",
    "default_with_ignored_flex_algo",
];

/// Exact RFC 4271 FSM state vocabulary exported by
/// `bgp_peer_session_state`.
const SESSION_STATES: [&str; 6] = [
    "idle",
    "connect",
    "active",
    "open_sent",
    "open_confirm",
    "established",
];

/// Shared wall-clock buckets for synchronous work on the single RIB actor.
const RIB_ACTOR_DURATION_BUCKETS: [f64; 13] = [
    0.001, 0.005, 0.010, 0.025, 0.050, 0.100, 0.200, 0.500, 1.0, 2.5, 5.0, 10.0, 30.0,
];

/// The shared actor buckets plus the 2 s aggregate read deadline, so every
/// operator-read caller budget (100 ms per-peer query, 500 ms explain, 2 s
/// aggregate/read) is an exact edge and an over-budget share is a bucket
/// subtraction. Kept separate so released actor families keep their layout.
fn operator_query_wait_buckets() -> Vec<f64> {
    let mut buckets = RIB_ACTOR_DURATION_BUCKETS.to_vec();
    buckets.push(2.0);
    buckets.sort_by(f64::total_cmp);
    buckets
}

/// Closed `scope` labels of `bgp_rib_outbound_owed_drain_step_seconds`.
const OWED_DRAIN_STEP_SCOPES: [&str; 3] = ["cursor", "keyed", "whole"];

/// The shared actor buckets plus 250 ms, so the 50 ms step bound and the
/// 250 ms turn bound are both exact edges. Used by the owed-drain step,
/// actor turn and actor work histograms; the other actor families keep the
/// shared layout.
fn actor_buckets_with_250ms() -> Vec<f64> {
    let mut buckets = RIB_ACTOR_DURATION_BUCKETS.to_vec();
    buckets.push(0.250);
    buckets.sort_by(f64::total_cmp);
    buckets
}

/// Closed operation labels for outbound prefix-limit actor work.
const OUTBOUND_PREFIX_LIMIT_ACTOR_OPERATIONS: [&str; 2] = ["apply", "recovery"];
/// `server` label of `bgp_management_server_crashes_total` for the
/// metrics/readiness HTTP server.
const MANAGEMENT_SERVER_METRICS: &str = "metrics";
/// The same label for the gRPC server.
const MANAGEMENT_SERVER_GRPC: &str = "grpc";
/// `task` label of `bgp_rpki_task_restarts_total` for the VRP manager.
pub const RPKI_TASK_VRP_MANAGER: &str = "vrp_manager";
/// The same label for the forwarder of the VRP and ASPA tables.
pub const RPKI_TASK_VRP_FORWARDER: &str = "vrp_forwarder";
/// Every `task` label of `bgp_rpki_task_restarts_total`.
pub const RPKI_TASKS: [&str; 2] = [RPKI_TASK_VRP_MANAGER, RPKI_TASK_VRP_FORWARDER];
/// `limit` label of `bgp_rpki_rtr_record_limit_refusals_total` for
/// `[rpki] max_records_per_cache`.
pub const RPKI_RECORD_LIMIT_PER_CACHE: &str = "per_cache";
/// `limit` label of `bgp_rpki_rtr_record_limit_refusals_total` for
/// `[rpki] max_records_total`.
pub const RPKI_RECORD_LIMIT_TOTAL: &str = "total";
/// Every `limit` label of `bgp_rpki_rtr_record_limit_refusals_total`.
pub const RPKI_RECORD_LIMITS: [&str; 2] = [RPKI_RECORD_LIMIT_PER_CACHE, RPKI_RECORD_LIMIT_TOTAL];

/// Closed `work_unit` vocabulary of
/// `bgp_rib_actor_work_duration_seconds`. The RIB passes the enum, never a
/// string literal, so a typo cannot create an unseeded series.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RibActorWorkUnit {
    RouteChunk,
    DistributeFlush,
    ExactExportRetire,
    AttributeGc,
    FlowspecValidation,
    SourceDepartureInput,
    SourceDeparturePrivate,
}

impl RibActorWorkUnit {
    pub const ALL: [Self; 7] = [
        Self::RouteChunk,
        Self::DistributeFlush,
        Self::ExactExportRetire,
        Self::AttributeGc,
        Self::FlowspecValidation,
        Self::SourceDepartureInput,
        Self::SourceDeparturePrivate,
    ];

    /// The `work_unit` label value. Byte-stable: the label values are a
    /// compatibility surface, pinned by test.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RouteChunk => "route_chunk",
            Self::DistributeFlush => "distribute_flush",
            Self::ExactExportRetire => "exact_export_retire",
            Self::AttributeGc => "attribute_gc",
            Self::FlowspecValidation => "flowspec_validation",
            Self::SourceDepartureInput => "source_departure_input",
            Self::SourceDeparturePrivate => "source_departure_private",
        }
    }
}

/// The `RIB_ACTOR_WORK_UNITS` label strings, in
/// [`RibActorWorkUnit::ALL`] order; the pinning test asserts they equal
/// `as_str` of every variant.
const RIB_ACTOR_WORK_UNITS: [&str; RibActorWorkUnit::ALL.len()] = [
    "route_chunk",
    "distribute_flush",
    "exact_export_retire",
    "attribute_gc",
    "flowspec_validation",
    "source_departure_input",
    "source_departure_private",
];

/// Closed labels for the actor seam that served a readiness query.
const RIB_READINESS_QUERY_SEAMS: [&str; 4] = [
    "actor_loop",
    "peer_teardown",
    "policy_transition_fence",
    "route_selection",
];

/// Closed labels for the current or latest completed command's operator-read policy marker.
const PEER_MANAGER_OPERATOR_QUERY_SEAMS: [&str; 5] = [
    "unfenced",
    "prestage",
    "forward_transition",
    "commit_batches",
    "rollback",
];

/// Closed outcome vocabulary for settled SIGHUP reload tasks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SighupReloadOutcome {
    Complete,
    KnownPartial,
    RejectedNoEffect,
    TaskFailed,
}

impl SighupReloadOutcome {
    const ALL: [Self; 4] = [
        Self::Complete,
        Self::KnownPartial,
        Self::RejectedNoEffect,
        Self::TaskFailed,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::KnownPartial => "known_partial",
            Self::RejectedNoEffect => "rejected_no_effect",
            Self::TaskFailed => "task_failed",
        }
    }
}

/// Closed outcome vocabulary for actor-owned RIB policy transitions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RibPolicyTransitionOutcome {
    Committed,
    FallbackHandoff,
    FallbackCleanupError,
}

impl RibPolicyTransitionOutcome {
    const ALL: [Self; 3] = [
        Self::Committed,
        Self::FallbackHandoff,
        Self::FallbackCleanupError,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Committed => "committed",
            Self::FallbackHandoff => "fallback_handoff",
            Self::FallbackCleanupError => "fallback_cleanup_error",
        }
    }
}

/// Closed subscriber vocabulary for `NETLINK_ROUTE` receive-buffer overruns.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NetlinkSubscriber {
    /// EVPN Ethernet-segment link-carrier watcher.
    LinkCarrier,
    /// General FIB kernel-route watcher.
    GeneralFib,
    /// BLACKHOLE-discard kernel-route watcher.
    BlackholeDiscard,
    /// Fast external failover link/address watcher.
    FastExternalFailover,
    /// EVPN dataplane neighbor/link/route watcher.
    Evpn,
}

impl NetlinkSubscriber {
    const ALL: [Self; 5] = [
        Self::LinkCarrier,
        Self::GeneralFib,
        Self::BlackholeDiscard,
        Self::FastExternalFailover,
        Self::Evpn,
    ];

    /// Stable Prometheus actor-label value for this bounded subscriber.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LinkCarrier => "link_carrier",
            Self::GeneralFib => "general_fib",
            Self::BlackholeDiscard => "blackhole_discard",
            Self::FastExternalFailover => "fast_external_failover",
            Self::Evpn => "evpn",
        }
    }
}

/// Closed `kind` vocabulary of `bgp_rib_actor_turn_duration_seconds`: the
/// inbound RIB message class one actor turn handled. The RIB maps every
/// message variant here with an exhaustive match.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RibActorTurnKind {
    Routes,
    EndOfRib,
    PeerUp,
    PeerDown,
    PeerLifecycle,
    PeerState,
    OutboundPolicy,
    OutboundReplay,
    RouteRefresh,
    Injection,
    Validation,
    Dampening,
    Query,
}

impl RibActorTurnKind {
    pub const ALL: [Self; 13] = [
        Self::Routes,
        Self::EndOfRib,
        Self::PeerUp,
        Self::PeerDown,
        Self::PeerLifecycle,
        Self::PeerState,
        Self::OutboundPolicy,
        Self::OutboundReplay,
        Self::RouteRefresh,
        Self::Injection,
        Self::Validation,
        Self::Dampening,
        Self::Query,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Routes => "routes",
            Self::EndOfRib => "end_of_rib",
            Self::PeerUp => "peer_up",
            Self::PeerDown => "peer_down",
            Self::PeerLifecycle => "peer_lifecycle",
            Self::PeerState => "peer_state",
            Self::OutboundPolicy => "outbound_policy",
            Self::OutboundReplay => "outbound_replay",
            Self::RouteRefresh => "route_refresh",
            Self::Injection => "injection",
            Self::Validation => "validation",
            Self::Dampening => "dampening",
            Self::Query => "query",
        }
    }
}

/// Closed `seam` vocabulary of `bgp_rib_inbound_overtake_total`: where the
/// RIB actor admitted a small unicast UPDATE ahead of queued session work.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RibInboundOvertakeSeam {
    /// Between two key pages of a paced source departure.
    Departure,
    /// Between queued updates while paced work is pending.
    Drain,
    /// At the ordinary receive, with no paced work pending.
    Receive,
}

impl RibInboundOvertakeSeam {
    pub const ALL: [Self; 3] = [Self::Departure, Self::Drain, Self::Receive];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Departure => "departure",
            Self::Drain => "drain",
            Self::Receive => "receive",
        }
    }
}

/// Closed label vocabulary for stale session-scoped RIB messages.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StaleSessionMessageKind {
    Routes,
    BgpLs,
    Vpn,
    Labeled,
    Rtc,
    Eor,
    Refresh,
    Orf,
    SlowPeer,
    FamilySendable,
}

impl StaleSessionMessageKind {
    pub const ALL: [Self; 10] = [
        Self::Routes,
        Self::BgpLs,
        Self::Vpn,
        Self::Labeled,
        Self::Rtc,
        Self::Eor,
        Self::Refresh,
        Self::Orf,
        Self::SlowPeer,
        Self::FamilySendable,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Routes => "routes",
            Self::BgpLs => "bgpls",
            Self::Vpn => "vpn",
            Self::Labeled => "labeled",
            Self::Rtc => "rtc",
            Self::Eor => "eor",
            Self::Refresh => "refresh",
            Self::Orf => "orf",
            Self::SlowPeer => "slow_peer",
            Self::FamilySendable => "family_sendable",
        }
    }
}

/// One memoized `bgp_policy_routes_total` child handle.
///
/// `record_policy_routes` fires once per route × policy evaluation —
/// O(peers × prefixes) on a distribution pass, per-NLRI on ingest —
/// and `with_label_values` pays a `RwLock` read + four label-string
/// hashes + a map probe every time. The evaluation loops are
/// synchronous and label-uniform in the common case, so a single-slot
/// thread-local memo (plain string compares, no lock) absorbs almost
/// every resolve. Cloned children share the underlying atomic, so
/// increments through the memo are indistinguishable from
/// `with_label_values(..).inc()` to `gather()`.
// Limit: a single slot — alternating label sets within one loop fall
// back to per-call resolution (today's cost); widen to a tiny LRU if a
// profile ever shows thrash.
struct PolicyRoutesMemo {
    instance: u64,
    reap_epoch: u64,
    peer: String,
    policy: String,
    direction: String,
    action: String,
    counter: IntCounter,
}

thread_local! {
    static POLICY_ROUTES_MEMO: RefCell<Option<PolicyRoutesMemo>> = const { RefCell::new(None) };
}

#[cfg(test)]
thread_local! {
    // Count wildcard-reap work without relying on load-sensitive timings.
    static REAP_SERIES_VISITED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    // Count child label reads made while holding a peer index lock.
    static INDEX_CHILD_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Registered metric handles shared by each public handle clone.
#[derive(Debug)]
struct BgpMetricsInner {
    registry: Registry,
    /// See [`BgpMetrics::render_slot`].
    render_slot: Arc<tokio::sync::Semaphore>,
    /// See [`BgpMetrics::show_vrf_neighbors_of`].
    vrf_tables: std::sync::OnceLock<BgpMetrics>,
    /// See [`NEXT_METRICS_INSTANCE_ID`].
    instance_id: u64,
    /// See [`RibPeerSeries`]: advanced after every removal of a series a
    /// binding may hold.
    peer_series_epoch: AtomicU64,
    rib_policy_batch: AtomicU64,
    /// See [`BgpMetrics::rib_series_resolves`].
    series_resolves: AtomicU64,

    // ── Session ────────────────────────────────────────────────────
    state_transitions: PeerCounterVec,
    session_flaps: PeerCounterVec,
    session_established: PeerCounterVec,
    peer_admin_enabled: PeerGaugeVec,
    max_prefix_latched: PeerGaugeVec,
    session_crash_latched: PeerGaugeVec,
    session_task_crashes: PeerCounterVec,
    peer_session_established: PeerGaugeVec,
    peer_session_state: PeerGaugeVec,
    peer_info: PeerGaugeVec,
    // Exact last-published labels, owned with the family across peer replacements.
    // Always lock this map before modifying peer_info; no family scans under the lock.
    peer_info_labels: Mutex<BTreeMap<(String, String), [String; 3]>>,
    session_down: PeerCounterVec,
    stale_timer_events: PeerCounterVec,
    session_notification_outstanding_value: Arc<AtomicI64>,
    session_notification_outstanding_high_watermark_value: Arc<AtomicI64>,

    // ── Dynamic-neighbor capacity ─────────────────────────────────
    dynamic_neighbor_slots_used: IntGauge,
    dynamic_neighbor_slots_limit: IntGauge,
    dynamic_neighbor_slots_headroom: IntGauge,
    dynamic_neighbor_retained_until: PeerGaugeVec,
    inbound_connections_dropped: IntCounterVec,
    bmp_identity_conflicts: IntCounterVec,
    bmp_identity_excluded_neighbors: IntGauge,

    // ── Interface-only neighbors (ADR-0142) ───────────────────────
    unnumbered_peer_address_info: PeerGaugeVec,
    unnumbered_address_changes: PeerCounterVec,
    unnumbered_ra_conflicts: PeerCounterVec,
    unnumbered_ra_dropped: IntCounterVec,
    unnumbered_ra_socket_open_failures: IntCounter,

    // ── BFD (RFC 5880, ADR-0067) ───────────────────────────────────
    bfd_session_up: PeerGaugeVec,
    bfd_session_flaps_total: PeerCounterVec,
    bfd_transmit_drops_total: IntCounter,

    // ── gNMI dial-out (LAN-471) ────────────────────────────────────
    gnmi_dialout_connected: IntGaugeVec,
    gnmi_dialout_resync_total: IntCounterVec,
    gnmi_dialout_queue_depth: IntGaugeVec,
    gnmi_dialout_last_publish_timestamp: IntGaugeVec,

    // ── Notifications ──────────────────────────────────────────────
    notifications_sent: PeerCounterVec,
    notifications_received: PeerCounterVec,

    // ── Messages ───────────────────────────────────────────────────
    messages_sent: PeerCounterVec,
    messages_received: PeerCounterVec,

    // ── Outbound queue (per-peer writer back-pressure) ─────────────
    peer_outbound_queue_depth: PeerGaugeVec,
    peer_outbound_writer_bytes: PeerGaugeVec,
    outbound_writer_bytes: IntGauge,
    peer_slow: PeerGaugeVec,
    bmp_stream_diverged: PeerGaugeVec,
    rejected_routes_retained: PeerGaugeVec,
    import_retained_routes: PeerGaugeVec,
    rejected_route_retention_evictions: PeerCounterVec,
    import_explain_cache_evictions: PeerCounterVec,
    rfc8212_missing_import_policy: PeerGaugeVec,
    rfc8212_missing_export_policy: PeerGaugeVec,

    // ── RIB ──────────────────────────────────────────────────────
    rib_prefixes: PeerGaugeVec,
    rib_adj_out_prefixes: PeerGaugeVec,
    rib_loc_prefixes: IntGaugeVec,
    /// `rib_loc_prefixes` children for IPv4 then IPv6 unicast, which every
    /// selection pass republishes. The family set is closed and nothing
    /// removes these series, so each is resolved once, on first use.
    rib_loc_unicast: [OnceLock<IntGauge>; 2],
    rib_attr_intern_global_size: IntGauge,
    injection_lease_expiries: IntCounterVec,
    injection_leases: IntGauge,
    route_event_history_depth: IntGauge,
    route_event_history_capacity: IntGauge,

    // ── ORR (RFC 9107, ADR-0095) ────────────────────────────────
    orr_spf_runs_total: IntCounter,
    orr_topology_nodes: IntGauge,
    orr_topology_links: IntGauge,
    orr_unresolved_vantages: IntGauge,
    orr_input_objects: IntGaugeVec,

    // ── Event streams ───────────────────────────────────────────
    event_stream_lagged: IntCounterVec,
    event_stream_subscribers: IntGaugeVec,
    session_event_source_dropped: IntCounterVec,
    session_event_history_evicted: IntCounter,
    grpc_authz_decisions: IntCounterVec,
    grpc_request_duration_seconds: HistogramVec,
    grpc_requests_in_flight: IntGaugeVec,
    grpc_credential_reloads: IntCounterVec,
    grpc_tls_handshake_failures: IntCounterVec,
    sighup_reload_outcomes: IntCounterVec,
    sighup_signals_coalesced: IntCounter,
    config_transaction_lifecycle: IntCounterVec,

    // ── Policy ──────────────────────────────────────────────────
    max_prefix_usage: PeerGaugeVec,
    max_prefix_limit: PeerGaugeVec,
    max_prefix_headroom: PeerGaugeVec,
    max_prefix_exceeded: PeerCounterVec,
    max_prefix_blocking: PeerGaugeVec,
    max_prefix_blocked: PeerCounterVec,
    max_prefix_warning: PeerCounterVec,
    add_path_receive_limit_attempts: PeerCounterVec,
    outbound_prefix_usage: PeerGaugeVec,
    outbound_prefix_limit: PeerGaugeVec,
    outbound_prefix_headroom: PeerGaugeVec,
    outbound_prefix_blocking: PeerGaugeVec,
    outbound_prefix_blocked: PeerCounterVec,
    orf_capacity_rejections: PeerCounterVec,

    // ── RIB drops ───────────────────────────────────────────────
    outbound_route_drops: PeerCounterVec,
    outbound_eor_deferrals: PeerCounterVec,
    outbound_commit_refusals: PeerCounterVec,
    inbound_rib_backpressure: PeerCounterVec,
    hold_timer_rearmed_pending_input: PeerCounterVec,
    send_hold_expirations: PeerCounterVec,

    // ── RIB distribution health ─────────────────────────────────
    rib_outbound_registered_peers: IntGauge,
    rib_outbound_registration_replaced: PeerCounterVec,
    rib_stale_peer_down_ignored: PeerCounterVec,
    rib_stale_session_message_ignored: PeerCounterVec,
    rib_outbound_registration_failover: PeerCounterVec,
    rib_dirty_resync: IntCounterVec,
    rib_outbound_owing_flips: IntCounter,
    rib_outbound_eviction_recovery_seconds: HistogramVec,
    rib_outbound_owed_drain_step_seconds: HistogramVec,
    rib_outbound_dirty_peers: IntGauge,
    rib_outbound_credit_rows: IntGauge,
    rib_outbound_credit_units: IntGauge,
    rib_outbound_operations_live: IntGauge,
    rib_outbound_dirty_oldest_seconds: IntGauge,
    rib_outbound_registration_pending_peers: IntGauge,
    rib_outbound_registration_pending_oldest_seconds: IntGauge,
    rib_ingest_channel_depth: IntGauge,
    rib_policy_transition_in_progress: IntGauge,
    rib_policy_transition_last_duration_milliseconds: IntGauge,
    rib_policy_transition_actor_poll_duration_seconds: HistogramVec,
    rib_policy_transition_outcomes: IntCounterVec,
    readiness_probe_failures: IntCounterVec,
    systemd_watchdog_pings_skipped: IntCounter,
    rib_stalled: IntGauge,
    management_server_crashes: IntCounterVec,
    rib_outbound_prefix_limit_actor_duration_seconds: HistogramVec,
    rib_route_refresh_actor_duration_seconds: HistogramVec,
    rib_actor_work_duration_seconds: HistogramVec,
    rib_actor_turn_duration_seconds: HistogramVec,
    /// Children of the two actor histograms, by `RIB_ACTOR_WORK_UNITS` and
    /// `RibActorTurnKind::ALL` position. Both label sets are closed and
    /// nothing removes these series, so each child is resolved once.
    rib_actor_work_children: [OnceLock<prometheus::Histogram>; RIB_ACTOR_WORK_UNITS.len()],
    rib_actor_turn_children: [OnceLock<prometheus::Histogram>; RibActorTurnKind::ALL.len()],
    rib_readiness_query_wait_seconds: HistogramVec,
    peer_manager_operator_query_wait_seconds: HistogramVec,
    stall: StallMetrics,

    // ── Update groups (shared outbound staging) ─────────────────
    update_groups: IntGauge,
    update_group_members: IntGaugeVec,
    peer_update_group: PeerGaugeVec,
    update_group_regroups: IntCounter,
    update_group_fallback_peers: IntGauge,
    update_group_residue_entries: IntGauge,
    update_group_recovery_entries: IntGauge,
    update_group_recovery_bytes: IntGauge,
    update_group_recovery_peak_bytes: IntGauge,
    update_group_recovery_limit_bytes: IntGaugeVec,
    update_group_recovery_fallback: IntCounterVec,
    rib_paced_fallback: IntCounterVec,
    rib_inbound_overtake: IntCounterVec,
    update_group_runner_up_entries: IntGauge,
    update_group_interned_chains: IntGauge,
    update_group_keys: IntGauge,
    exact_export_rejections: PeerCounterVec,
    export_family_suppressed: PeerCounterVec,
    blackhole_discard_installed: IntCounter,
    blackhole_discard_withdrawn: IntCounter,
    blackhole_discard_adopted: IntCounter,
    blackhole_discard_reaped: IntCounter,
    blackhole_discard_rejected: IntCounterVec,
    blackhole_discard_kernel_failures: IntCounterVec,
    blackhole_discard_active: IntGauge,
    fib_routes_installed: IntCounter,
    fib_routes_withdrawn: IntCounter,
    fib_routes_rejected: IntCounterVec,
    fib_routes_unresolved: IntGauge,
    fib_next_hop_lookup_failing: IntGauge,
    fib_kernel_failures: IntCounterVec,
    fib_owned_state_persist_failures: IntCounter,
    fib_consecutive_planning_failures: IntGauge,
    dataplane_reconcile_planning_failures: IntCounterVec,
    kernel_route_notify_dropped: IntCounterVec,
    kernel_route_notify_subscription_failures: IntCounterVec,
    netlink_subscription_overruns: IntCounterVec,

    // ── Loop detection ─────────────────────────────────────────
    as_path_loop_detected: PeerCounterVec,
    rr_loop_detected: PeerCounterVec,
    bgpls_nlri_discarded: PeerCounterVec,
    vpn_flowspec_nlri_discarded: PeerCounterVec,
    path_attribute_discarded: PeerCounterVec,
    evpn_nlri_discarded: PeerCounterVec,
    evpn_nlri_discarded_by_type: PeerCounterVec,
    evpn_recovery_provenance_exhausted: IntCounterVec,
    update_malformed: PeerCounterVec,
    update_malformed_causes: PeerCounterVec,
    otc_routes_blocked: PeerCounterVec,
    next_hop_ownership_blocked: PeerCounterVec,
    role_mismatch: PeerCounterVec,

    // ── Policy chain evaluation ────────────────────────────────
    policy_routes: PeerCounterVec,

    // ── Graceful Restart ──────────────────────────────────────
    gr_active_peers: PeerGaugeVec,
    gr_stale_routes: PeerGaugeVec,
    gr_timer_expired: PeerCounterVec,
    gr_eor_grace_released: PeerCounterVec,
    selection_deferral_active: IntGaugeVec,
    selection_deferral_waiters: IntGaugeVec,
    selection_deferral_releases: IntCounterVec,
    selection_deferral_timeouts: IntCounterVec,
    selection_deferral_ledger_overflows: IntCounterVec,

    // ── RPKI ───────────────────────────────────────────────────
    rpki_vrp_count: IntGaugeVec,
    rpki_cache_records: IntGaugeVec,
    rpki_cache_record_drop: IntGaugeVec,
    rpki_cache_effective_expire_seconds: IntGaugeVec,
    rpki_cache_end_of_data_ready: IntGaugeVec,
    rpki_cache_connected: IntGaugeVec,
    rpki_rtr_client_restarts: IntCounterVec,
    rpki_rtr_record_limit_refusals: IntCounterVec,
    rpki_cache_resync_pending: IntGaugeVec,
    rpki_task_restarts: IntCounterVec,
    rpki_cache_end_of_data_accepted_at: Arc<Mutex<BTreeMap<String, Instant>>>,

    // ── ASPA ───────────────────────────────────────────────────
    aspa_records: IntGauge,

    // ── Validation-cache import refresh ───────────────────────
    validation_import_refreshes: IntCounterVec,

    // ── Policy dataset refresh failures (LAN-305) ─────────────
    policy_dataset_refresh_errors: IntCounterVec,
    policy_eval_errors: IntCounterVec,

    // ── Policy artifact freshness (ADR-0110) ──────────────────
    policy_generation_loaded_timestamp: IntGauge,
    policy_dataset_loaded_timestamp: IntGaugeVec,
    conditional_advertisement_condition: IntGaugeVec,
    conditional_advertisement_permitted: IntGaugeVec,
    conditional_advertisement_transitions: IntCounterVec,

    // ── Enhanced Route Refresh ────────────────────────────────
    route_refresh_in_progress: PeerGaugeVec,
    route_refresh_stale_entries: PeerGaugeVec,

    // ── EVPN ───────────────────────────────────────────────────
    evpn_local_originations: IntCounterVec,
    evpn_local_origination_errors: IntCounterVec,
    evpn_local_observations_dropped: IntCounterVec,
    evpn_duplicate_ip_moves: IntCounterVec,
    evpn_duplicate_ip_threshold_exceeded: IntCounterVec,
    evpn_duplicate_mac_moves: IntCounterVec,
    evpn_duplicate_mac_first_move_timestamp: IntGaugeVec,
    evpn_duplicate_mac_threshold_exceeded: IntCounterVec,
    evpn_duplicate_mac_quarantine_active: IntGaugeVec,
    evpn_df_role: IntGaugeVec,
    evpn_es_ac_gate: IntGaugeVec,
    evpn_es_auto_esi_state: IntGaugeVec,
    evpn_es_core_isolation_state: IntGaugeVec,
    evpn_core_isolated: IntGaugeVec,
    evpn_df_role_changes: IntCounterVec,
    evpn_es_drained: IntGaugeVec,
    evpn_ip_vrf_observed_routes: IntGaugeVec,
    evpn_ip_vrf_observed_routes_filtered: IntCounterVec,
    evpn_ip_vrf_origination_suppressed: IntCounterVec,
    evpn_ip_vrf_originated_routes: IntGaugeVec,
    evpn_ip_vrf_installed_routes: IntGaugeVec,
    evpn_ip_vrf_remote_prefix_drops: IntGaugeVec,
    evpn_l2_remote_route_drops: IntGaugeVec,
    evpn_current_apply_failures: IntGaugeVec,
    evpn_managed_netdev_state: IntGaugeVec,
    evpn_fdb_nhg_drift_members_repaired: IntCounter,
    evpn_fdb_nhg_drift_groups_replaced: IntCounter,
    evpn_fdb_nhg_drift_l3_fdb_repaired: IntCounter,
    evpn_fdb_nhg_orphans_cleaned: IntCounter,
    evpn_fdb_nhg_drift_disabled: IntCounter,
    evpn_fdb_nhg_census_deferred: IntCounter,
    evpn_fdb_nhg_pending_deletes: IntGaugeVec,
    evpn_fdb_single_dst_adopted: IntCounter,
    evpn_fdb_single_dst_reaped: IntCounter,
    evpn_l3_route_adopted: IntCounter,
    evpn_l3_route_reaped: IntCounter,
    evpn_l3_neighbor_adopted: IntCounter,
    evpn_l3_neighbor_reaped: IntCounter,
    evpn_l3vxlan_fdb_adopted: IntCounter,
    evpn_l3vxlan_fdb_reaped: IntCounter,
    evpn_single_active_backup_swaps: IntCounter,
    evpn_single_active_teardowns: IntCounter,
    evpn_single_active_backup_active: IntGauge,
    evpn_foreign_replaces_blocked: IntCounter,
    evpn_foreign_deletes_skipped: IntCounter,
    evpn_foreign_owned_relinquished: IntCounter,
    evpn_foreign_nhid_range_conflicts: IntCounter,

    // ── EVPN runtime apply (ADR-0063, #268 decomposition) ──────────
    evpn_runtime_decomposed_fail_stops: IntCounter,

    // ── BMP exporter ───────────────────────────────────────────
    bmp_source_drops: PeerCounterVec,
    bmp_loc_rib_source_drops: IntCounterVec,
    bmp_collector_drops: IntCounterVec,
    bmp_collector_connected: IntGaugeVec,
    bmp_replay_attempts: IntCounterVec,
    bmp_control_event_drops: IntCounterVec,
    bmp_loc_rib_dump_live_buffer_depth: IntGaugeVec,
    bmp_loc_rib_dump_live_buffer_high_watermark: IntGaugeVec,
    bmp_switch_pending: IntGauge,

    // ── MRT dump export ────────────────────────────────────────
    mrt_dump_interval_seconds: IntGauge,
    mrt_last_dump_success_timestamp: IntGauge,
    mrt_last_dump_duration_milliseconds: IntGauge,
    mrt_dump_bytes_written: IntCounter,
    mrt_dump_failures: IntCounterVec,
}

/// One writer's handles on its peer's `bgp_peer_outbound_writer_bytes`
/// series and on `bgp_outbound_writer_bytes`; see
/// [`BgpMetrics::outbound_writer_bytes_gauges`].
#[derive(Clone, Debug)]
pub struct OutboundWriterBytesGauges {
    peer: IntGauge,
    total: IntGauge,
}

impl OutboundWriterBytesGauges {
    /// Move both gauges by the same `delta`, so they always agree.
    pub fn add(&self, delta: i64) {
        self.peer.add(delta);
        self.total.add(delta);
    }
}

/// Prometheus metrics for the BGP daemon.
///
/// All metrics are registered against an explicit [`Registry`], not the
/// global default. This keeps tests isolated and gives the caller full
/// control over metric lifetime and exposition.
///
/// Label values are plain strings — this crate has no dependency on
/// `rustbgpd-fsm` or `rustbgpd-wire`.  Callers pass `state.as_str()`,
/// `"keepalive"`, etc.
///
/// The `peer` label is the one exception: it has a single canonical
/// form per neighbor, produced by [`peer_label`] or, for a link-local
/// neighbor, [`scoped_peer_label`], and enforced by
/// [`non_canonical_peer_labels`]. Never stringify a `SocketAddr` into it.
///
/// **Adding a `peer`-labeled Vec metric?** Add it to the reap list in
/// [`Self::reap_peer_series`] too, so the series are removed when the
/// peer is deleted. If the RIB writes it, add it to
/// [`Self::reap_rib_peer_series`] as well. Families without a `peer` label are process-global
/// (or keyed by another identity such as VNI or VRF) and are
/// intentionally not reaped — except `collector`-labeled BMP families,
/// which [`Self::reap_bmp_collector_series`] and
/// [`Self::reap_bmp_loc_rib_dump_live_buffer`] remove on BMP manager
/// teardown.
#[derive(Debug, Clone)]
pub struct BgpMetrics(Arc<BgpMetricsInner>);

/// What `[global.next_hop_tracking]` reports about its kernel reads.
#[derive(Clone, Debug)]
pub struct NextHopTrackingGauges {
    pub degraded: IntGauge,
    pub watched: IntGauge,
    pub unreachable: IntGauge,
}

impl NextHopTrackingGauges {
    /// Publish how many next hops are watched and how many of them are down.
    pub fn publish(&self, watched: usize, unreachable: usize) {
        self.watched.set(i64::try_from(watched).unwrap_or(i64::MAX));
        self.unreachable
            .set(i64::try_from(unreachable).unwrap_or(i64::MAX));
    }
}

impl BgpMetrics {
    /// Serial of the most recently activated RIB export-policy batch. A peer manager
    /// observes it before admission and after that command's acknowledgement.
    #[must_use]
    pub fn rib_policy_batch(&self) -> u64 {
        self.0.rib_policy_batch.load(Ordering::Acquire)
    }

    /// Called once by the RIB for each clean or authoritative batch it executes.
    #[must_use]
    pub fn start_rib_policy_batch(&self) -> u64 {
        self.0.rib_policy_batch.fetch_add(1, Ordering::Release) + 1
    }

    /// Create a new metrics instance with a fresh [`Registry`].
    ///
    /// # Panics
    ///
    /// Panics if metric registration fails (programming error, not runtime).
    #[must_use]
    pub fn new() -> Self {
        Self::with_registry(Registry::new())
    }

    /// Create a new metrics instance registered against the given
    /// [`Registry`].
    ///
    /// # Panics
    ///
    /// Panics if metric registration fails.
    #[must_use]
    #[expect(
        clippy::too_many_lines,
        reason = "the constructor keeps the complete metric inventory and registration wiring together"
    )]
    pub fn with_registry(registry: Registry) -> Self {
        #[cfg(target_os = "linux")]
        registry
            .register(Box::new(
                prometheus::process_collector::ProcessCollector::for_self(),
            ))
            .expect("process collector registration");

        let build_info = IntGaugeVec::new(
            Opts::new("bgp_build_info", "Running rustbgpd version"),
            &["version"],
        )
        .expect("valid metric definition");
        build_info
            .with_label_values(&[env!("CARGO_PKG_VERSION")])
            .set(1);
        registry
            .register(Box::new(build_info))
            .expect("build info registration");

        let state_transitions = PeerCounterVec::new(
            Opts::new(
                "bgp_session_state_transitions_total",
                "Total BGP session state transitions",
            ),
            &["peer", "from", "to"],
        )
        .expect("valid metric definition");
        let session_notification_outstanding_value = Arc::new(AtomicI64::new(0));
        let session_notification_outstanding_high_watermark_value = Arc::new(AtomicI64::new(0));

        let session_flaps = PeerCounterVec::new(
            Opts::new(
                "bgp_session_flaps_total",
                "Total BGP session flaps (transitions out of Established)",
            ),
            &["peer"],
        )
        .expect("valid metric definition");

        let session_established = PeerCounterVec::new(
            Opts::new(
                "bgp_session_established_total",
                "Total times a BGP session reached Established",
            ),
            &["peer"],
        )
        .expect("valid metric definition");

        let peer_admin_enabled = PeerGaugeVec::new(
            Opts::new(
                "bgp_peer_admin_enabled",
                "Effective peer administrative state (1 = enabled, 0 = disabled by \
                 operator, latched off by a max-prefix shutdown or repeated \
                 session-task crashes, or held by a dampening capacity block)",
            ),
            &["peer", "interface"],
        )
        .expect("valid metric definition");

        let session_task_crashes = PeerCounterVec::new(
            Opts::new(
                "bgp_session_task_crashes_total",
                "Session tasks of this peer or of its inbound collision candidates \
                 that ended without a shutdown request (a panic or a run-loop error)",
            ),
            &["peer", "interface"],
        )
        .expect("valid metric definition");

        let max_prefix_latched = PeerGaugeVec::new(
            Opts::new(
                "bgp_max_prefix_latched",
                "Peer latched off by a max-prefix shutdown (1 = latched until explicit \
                 enable, or until the timed hold-down expires into a successful restart \
                 or, under strict BFD, into the BFD withhold; 0 = not latched)",
            ),
            &["peer", "interface"],
        )
        .expect("valid metric definition");

        let session_crash_latched = PeerGaugeVec::new(
            Opts::new(
                "bgp_session_crash_latched",
                "Peer latched off by repeated session-task crashes (1 = latched disabled \
                 until an explicit enable; 0 = not latched)",
            ),
            &["peer", "interface"],
        )
        .expect("valid metric definition");

        let peer_session_established = PeerGaugeVec::new(
            Opts::new(
                "bgp_peer_session_established",
                "Active-primary BGP session state (1 = Established, 0 = not Established)",
            ),
            &["peer", "interface"],
        )
        .expect("valid metric definition");

        let peer_session_state = PeerGaugeVec::new(
            Opts::new(
                "bgp_peer_session_state",
                "Active-primary BGP FSM state as an exact six-row one-hot gauge",
            ),
            &["peer", "interface", "state"],
        )
        .expect("valid metric definition");

        let peer_info = PeerGaugeVec::new(
            Opts::new(
                "bgp_peer_info",
                "Configured peer identity for dashboard and alert joins (always 1)",
            ),
            &[
                "peer",
                "interface",
                "remote_asn",
                "description",
                "peer_group",
            ],
        )
        .expect("valid metric definition");

        let session_down = PeerCounterVec::new(
            Opts::new(
                "bgp_session_down_total",
                "Established active-primary sessions that ended, by bounded teardown reason",
            ),
            &["peer", "interface", "reason"],
        )
        .expect("valid metric definition");

        let bfd_session_up = PeerGaugeVec::new(
            Opts::new(
                "bfd_session_up",
                "BFD session state per peer (1 = Up, 0 = not Up)",
            ),
            &["peer"],
        )
        .expect("valid metric definition");

        let gnmi_dialout_connected = IntGaugeVec::new(
            Opts::new(
                "gnmi_dialout_connected",
                "gNMI dial-out collector connection state per configured target \
                 (1 = Publish stream established, 0 = disconnected/retrying)",
            ),
            &["target"],
        )
        .expect("valid metric definition");

        let gnmi_dialout_resync_total = IntCounterVec::new(
            Opts::new(
                "gnmi_dialout_resync_total",
                "Established gNMI dial-out sessions that ended and will trigger a fresh snapshot resync, per configured target",
            ),
            &["target"],
        )
        .expect("valid metric definition");

        let gnmi_dialout_queue_depth = IntGaugeVec::new(
            Opts::new(
                "gnmi_dialout_queue_depth",
                "SubscribeResponse items waiting in the bounded gNMI dial-out queue, per configured target",
            ),
            &["target"],
        )
        .expect("valid metric definition");

        let gnmi_dialout_last_publish_timestamp = IntGaugeVec::new(
            Opts::new(
                "gnmi_dialout_last_publish_timestamp_seconds",
                "Unix time the most recent SubscribeResponse was handed to the gNMI dial-out transport, per configured target; 0 until the first publish",
            ),
            &["target"],
        )
        .expect("valid metric definition");

        let bfd_session_flaps_total = PeerCounterVec::new(
            Opts::new(
                "bfd_session_flaps_total",
                "Total BFD session flaps (transitions out of Up)",
            ),
            &["peer"],
        )
        .expect("valid metric definition");

        let bfd_transmit_drops_total = IntCounter::new(
            "bfd_transmit_drops_total",
            "BFD control packets dropped because the UDP send failed or would block",
        )
        .expect("valid metric definition");

        let stale_timer_events = PeerCounterVec::new(
            Opts::new(
                "bgp_fsm_stale_timer_events_total",
                "FSM timer-expired events that arrived in a state where the corresponding timer should not be running. Non-zero values point at a daemon-side timer-management bug; the FSM ignores these events rather than tearing the session down.",
            ),
            &["peer", "state", "timer"],
        )
        .expect("valid metric definition");

        let dynamic_neighbor_slots_used = IntGauge::new(
            "bgp_dynamic_neighbor_slots_used",
            "Dynamic neighbors currently consuming process-global admission slots, including disabled max-prefix recovery targets.",
        )
        .expect("valid metric definition");

        let dynamic_neighbor_slots_limit = IntGauge::new(
            "bgp_dynamic_neighbor_slots_limit",
            "Configured process-global dynamic-neighbor admission limit.",
        )
        .expect("valid metric definition");

        let dynamic_neighbor_slots_headroom = IntGauge::new(
            "bgp_dynamic_neighbor_slots_headroom",
            "Remaining process-global dynamic-neighbor admission slots before the configured limit.",
        )
        .expect("valid metric definition");

        let dynamic_neighbor_retained_until = PeerGaugeVec::new(
            Opts::new(
                "bgp_dynamic_neighbor_retained_until_timestamp_seconds",
                "An idle dynamic neighbor kept with its admission slot for graceful restart retention, \
                 in Unix seconds: retention its_routes while the RIB retains its routes (the RIB's next \
                 GR or LLGR deadline), our_routes while it may retain ours (the latest it can). Removed \
                 when the neighbor reconnects or is deleted.",
            ),
            &["peer", "range", "retention"],
        )
        .expect("valid metric definition");

        let bmp_identity_conflicts = IntCounterVec::new(
            Opts::new(
                "bgp_bmp_identity_conflicts_total",
                "Neighbors admitted at an address another BMP-monitored neighbor holds (link-local neighbors on different interfaces), by outcome: refused before the session starts, or excluded from BMP because every collector sets on_identity_conflict = \"exclude\".",
            ),
            &["outcome"],
        )
        .expect("valid metric definition");
        for outcome in ["refused", "excluded"] {
            bmp_identity_conflicts.with_label_values(&[outcome]);
        }
        let bmp_identity_excluded_neighbors = IntGauge::new(
            "bgp_bmp_identity_excluded_neighbors",
            "Neighbors whose sessions currently report nothing to BMP because another monitored neighbor holds their address.",
        )
        .expect("valid metric definition");

        let inbound_connections_dropped = IntCounterVec::new(
            Opts::new(
                "bgp_inbound_connections_dropped_total",
                "Inbound connections dropped on accept or later as a collision candidate, by bounded reason: unconfigured, rate_limited, dynamic_limit, notification_backoff, rib_cleanup_pending, bfd_unavailable, or session_state_unknown.",
            ),
            &["reason"],
        )
        .expect("valid metric definition");
        // Zero baseline per reason, so `increase()` sees the first drop even
        // when a burst ends before the series would otherwise be scraped.
        for reason in crate::reason_labels::InboundConnectionDropReason::ALL {
            inbound_connections_dropped.with_label_values(&[reason.as_str()]);
        }

        let unnumbered_peer_address_info = PeerGaugeVec::new(
            Opts::new(
                "bgp_unnumbered_peer_address_info",
                "The IPv6 link-local address bound to an interface-only neighbor (ADR-0142); always 1, one series while an address is bound.",
            ),
            &["peer", "interface", "address"],
        )
        .expect("valid metric definition");
        let unnumbered_address_changes = PeerCounterVec::new(
            Opts::new(
                "bgp_unnumbered_address_changes_total",
                "Times an interface-only neighbor was bound to a different peer address than the one it last used.",
            ),
            &["peer"],
        )
        .expect("valid metric definition");
        let unnumbered_ra_conflicts = PeerCounterVec::new(
            Opts::new(
                "bgp_unnumbered_ra_conflicts_total",
                "A second router seen on an interface-only neighbor's link, from a Router Advertisement or an inbound connection, while another address holds the binding.",
            ),
            &["peer"],
        )
        .expect("valid metric definition");
        let unnumbered_ra_dropped = IntCounterVec::new(
            Opts::new(
                "bgp_unnumbered_ra_dropped_total",
                "Router Solicitations and Advertisements discarded by interface-only neighbor discovery, by bounded reason.",
            ),
            &["reason"],
        )
        .expect("valid metric definition");
        let unnumbered_ra_socket_open_failures = IntCounter::new(
            "bgp_unnumbered_ra_socket_open_failures_total",
            "Failed opens of an interface's raw ICMPv6 discovery socket; each is retried with backoff.",
        )
        .expect("valid metric definition");

        let notifications_sent = PeerCounterVec::new(
            Opts::new(
                "bgp_notifications_sent_total",
                "Total BGP NOTIFICATION messages accepted by the writer, not completed writes",
            ),
            &["peer", "code", "subcode"],
        )
        .expect("valid metric definition");

        let notifications_received = PeerCounterVec::new(
            Opts::new(
                "bgp_notifications_received_total",
                "Total BGP NOTIFICATION messages received",
            ),
            &["peer", "code", "subcode"],
        )
        .expect("valid metric definition");

        let messages_sent = PeerCounterVec::new(
            Opts::new("bgp_messages_sent_total", "Total BGP messages queued by type, including periodic KEEPALIVE write attempts; not completed writes"),
            &["peer", "type"],
        )
        .expect("valid metric definition");

        let messages_received = PeerCounterVec::new(
            Opts::new(
                "bgp_messages_received_total",
                "Total BGP messages received by type (unknown: a type this build cannot handle)",
            ),
            &["peer", "type"],
        )
        .expect("valid metric definition");

        let rib_prefixes = PeerGaugeVec::new(
            Opts::new(
                "bgp_rib_prefixes",
                "Paths in a peer's Adj-RIB-In by canonical family, with each \
                 Add-Path path counted individually. Covers ipv4_unicast, \
                 ipv6_unicast, l2vpn_evpn, ipv4_flowspec, ipv6_flowspec and \
                 locally injected l3vpn_ipv4_flowspec and l3vpn_ipv6_flowspec \
                 at peer 0.0.0.0; \
                 other families are not counted.",
            ),
            &["peer", "family"],
        )
        .expect("valid metric definition");

        let rib_adj_out_prefixes = PeerGaugeVec::new(
            Opts::new(
                "bgp_rib_adj_out_prefixes",
                "Number of prefixes in Adj-RIB-Out per peer and canonical family",
            ),
            &["peer", "family"],
        )
        .expect("valid metric definition");

        let rib_loc_prefixes = IntGaugeVec::new(
            Opts::new(
                "bgp_rib_loc_prefixes",
                "Number of prefixes in the Loc-RIB per canonical family",
            ),
            &["family"],
        )
        .expect("valid metric definition");

        let peer_outbound_queue_depth = PeerGaugeVec::new(
            Opts::new(
                "bgp_peer_outbound_queue_depth",
                "Coalesced update frames buffered for a peer's outbound writer. \
                 Sampled at batch granularity on enqueue (growth) and on writer \
                 drain (shrink); a value pinned near the writer's bulk-buffer \
                 capacity marks a slow or stuck client that is not draining our \
                 output during convergence.",
            ),
            &["peer"],
        )
        .expect("valid metric definition");

        let peer_outbound_writer_bytes = PeerGaugeVec::new(
            Opts::new(
                "bgp_peer_outbound_writer_bytes",
                "Encoded UPDATE and marker bytes a peer's session has handed its \
                 outbound writer that have not yet been written to the socket. The \
                 session stops taking outbound work from the RIB while this is at its \
                 per-peer budget, and resumes as the peer reads.",
            ),
            &["peer"],
        )
        .expect("valid metric definition");
        let outbound_writer_bytes = IntGauge::new(
            "bgp_outbound_writer_bytes",
            "Sum of bgp_peer_outbound_writer_bytes over every session.",
        )
        .expect("valid metric definition");

        let peer_slow = PeerGaugeVec::new(
            Opts::new(
                "bgp_peer_slow",
                "1 while a peer is flagged slow: Established and alive but \
                 persistently not draining its outbound queue (backlog above \
                 the configured threshold for the configured duration). \
                 Cleared on drain and on session teardown.",
            ),
            &["peer"],
        )
        .expect("valid metric definition");

        let bmp_stream_diverged = PeerGaugeVec::new(
            Opts::new(
                "bmp_stream_diverged",
                "1 while BMP Peer Up is pending or a dropped Route Monitoring event requires a peer-state reset.",
            ),
            &["peer"],
        )
        .expect("valid metric definition");

        let import_retained_routes = PeerGaugeVec::new(
            Opts::new(
                "bgp_import_retained_routes",
                "IPv4 and IPv6 unicast routes a neighbor sent that the \
                 session keeps under retain_pre_policy, accepted, rejected, \
                 or withheld by an accepted-prefix or path limit. Absent \
                 while the setting is off.",
            ),
            &["peer"],
        )
        .expect("valid metric definition");

        let rejected_routes_retained = PeerGaugeVec::new(
            Opts::new(
                "bgp_rejected_routes_retained",
                "Rejected inbound routes currently retained for the \
                 looking-glass filtered-route surface, per peer. \
                 Bounded by [policy.reject_retention] capacity; refreshed on \
                 every retention mutation and reset on session reset.",
            ),
            &["peer"],
        )
        .expect("valid metric definition");

        let rejected_route_retention_evictions = PeerCounterVec::new(
            Opts::new(
                "bgp_rejected_route_retention_evictions_total",
                "Rejected inbound routes displaced from the bounded retention store, per peer.",
            ),
            &["peer"],
        )
        .expect("valid metric definition");

        let import_explain_cache_evictions = PeerCounterVec::new(
            Opts::new(
                "bgp_import_explain_cache_evictions_total",
                "Import-policy decisions evicted from the bounded explain cache, per peer.",
            ),
            &["peer"],
        )
        .expect("valid metric definition");

        let rfc8212_missing_import_policy = PeerGaugeVec::new(
            Opts::new(
                "bgp_rfc8212_missing_import_policy",
                "1 when [global] ebgp_requires_policy is on, this session is \
                 external, and no explicit operator import policy is \
                 configured, so the ADR-0112 reserved internal deny chain is \
                 installed and no received route from this peer becomes \
                 eligible in any negotiated family. 0 otherwise, including \
                 for iBGP and while enforcement is off. Read from the chain \
                 installed on the peer and refreshed wherever that chain is \
                 installed or replaced.",
            ),
            &["peer"],
        )
        .expect("valid metric definition");

        let rfc8212_missing_export_policy = PeerGaugeVec::new(
            Opts::new(
                "bgp_rfc8212_missing_export_policy",
                "1 when [global] ebgp_requires_policy is on, this session is \
                 external, and no explicit operator export policy is \
                 configured, so the ADR-0112 reserved internal deny chain is \
                 installed and nothing enters this peer's Adj-RIB-Out in any \
                 negotiated family. 0 otherwise, including for iBGP and while \
                 enforcement is off.",
            ),
            &["peer"],
        )
        .expect("valid metric definition");

        let rib_attr_intern_global_size = IntGauge::new(
            "bgp_rib_attr_intern_global_size",
            "Unique attribute sets in the daemon-wide cross-peer intern table. Reclaim sweeps drop entries no route references; refreshed at every insert/remove batch seam.",
        )
        .expect("valid metric definition");

        let injection_lease_expiries = IntCounterVec::new(
            Opts::new(
                "bgp_injection_lease_expiries_total",
                "Injection lease generations that expired, including empty leases (ADR-0141). The owner label takes at most 64 values per process, then _other.",
            ),
            &["owner"],
        )
        .expect("valid metric definition");
        let injection_leases = IntGauge::new(
            "bgp_injection_leases",
            "Injection lease owners in the lease table, live or awaiting expiry (ADR-0141).",
        )
        .expect("valid metric definition");

        let route_event_history_depth = IntGauge::new(
            "bgp_route_event_history_depth",
            "Current number of unicast route events retained in the bounded in-memory route-event history ring.",
        )
        .expect("valid metric definition");

        let route_event_history_capacity = IntGauge::new(
            "bgp_route_event_history_capacity",
            "Fixed capacity (4096) of the bounded in-memory unicast route-event history ring.",
        )
        .expect("valid metric definition");

        let orr_spf_runs_total = IntCounter::new(
            "bgp_orr_spf_runs_total",
            "RFC 9107 ORR SPF computations (one per distinct resolved vantage per BGP-LS topology rebuild and per newly bound resolved vantage) since the daemon started. Stops rising, but keeps its value, when no orr_vantage is configured.",
        )
        .expect("valid metric definition");

        let orr_topology_nodes = IntGauge::new(
            "bgp_orr_topology_nodes",
            "Nodes in the cached RFC 9107 ORR topology graph (BGP-LS Adj-RIB-In union). Zero while no orr_vantage is configured.",
        )
        .expect("valid metric definition");

        let orr_topology_links = IntGauge::new(
            "bgp_orr_topology_links",
            "Usable directed links (carrying an IGP Metric) in the cached RFC 9107 ORR topology graph. Zero while no orr_vantage is configured.",
        )
        .expect("valid metric definition");

        let orr_unresolved_vantages = IntGauge::new(
            "bgp_orr_unresolved_vantages",
            "Configured RFC 9107 ORR vantages that do not resolve to a BGP-LS topology node (their peers fall back to the standard best path).",
        )
        .expect("valid metric definition");

        let orr_input_objects = IntGaugeVec::new(
            Opts::new(
                "bgp_orr_input_objects",
                "BGP-LS inputs considered by the RFC 9107 ORR default-topology builder, by one of five fixed classifications. Flex-Algorithm inputs remain included in the default total and are also counted by their ignored-data subset label.",
            ),
            &["classification"],
        )
        .expect("valid metric definition");
        for classification in ORR_INPUT_CLASSIFICATIONS {
            orr_input_objects
                .with_label_values(&[classification])
                .set(0);
        }

        let event_stream_lagged = IntCounterVec::new(
            Opts::new(
                "bgp_event_stream_lagged_total",
                "Events missed by live stream subscribers or shared event bridges by service and source.",
            ),
            &["service", "source"],
        )
        .expect("valid metric definition");

        let event_stream_subscribers = IntGaugeVec::new(
            Opts::new(
                "bgp_event_stream_subscribers",
                "Current live event-stream subscriber count by service and source.",
            ),
            &["service", "source"],
        )
        .expect("valid metric definition");

        let session_event_source_dropped = IntCounterVec::new(
            Opts::new(
                "bgp_session_event_source_dropped_total",
                "Session events dropped before peer-manager publication, by bounded kind and reason.",
            ),
            &["kind", "reason"],
        )
        .expect("valid metric definition");
        for kind in ["state_change", "notification"] {
            for reason in ["channel_full", "channel_closed"] {
                session_event_source_dropped
                    .with_label_values(&[kind, reason])
                    .inc_by(0);
            }
        }

        let session_event_history_evicted = IntCounter::new(
            "bgp_session_event_history_evicted_total",
            "Session lifecycle events evicted from the bounded ListSessionEvents history ring.",
        )
        .expect("valid metric definition");

        let grpc_authz_decisions = IntCounterVec::new(
            Opts::new(
                "bgp_grpc_authz_decisions_total",
                "ADR-0064 gRPC authorization tier decisions by bounded listener and decision labels.",
            ),
            &["tier", "result", "authn", "listener_max_tier"],
        )
        .expect("valid metric definition");
        let grpc_request_duration_seconds = HistogramVec::new(
            HistogramOpts::new(
                "bgp_grpc_request_duration_seconds",
                "Seconds from gRPC dispatch to response headers or earlier failure or cancellation. Excludes stream lifetime and final trailer status.",
            )
            .buckets(vec![0.001, 0.01, 0.1, 0.5, 2.0, 10.0]),
            &["method", "result"],
        )
        .expect("valid metric definition");
        let grpc_requests_in_flight = IntGaugeVec::new(
            Opts::new(
                "bgp_grpc_requests_in_flight",
                "Dispatched gRPC calls still awaiting a response or serving a response body, including open streams.",
            ),
            &["method"],
        )
        .expect("valid metric definition");
        let grpc_tls_handshake_failures = IntCounterVec::new(
            Opts::new(
                "bgp_grpc_tls_handshake_failures_total",
                "Rejected inbound gRPC TLS handshakes by bounded reason, before request authorization.",
            ),
            &["reason"],
        )
        .expect("valid metric definition");
        for reason in crate::reason_labels::GrpcTlsHandshakeFailureReason::ALL {
            grpc_tls_handshake_failures.with_label_values(&[reason.as_str()]);
        }
        let grpc_credential_reloads = IntCounterVec::new(
            Opts::new(
                "bgp_grpc_credential_reloads_total",
                "Management-plane credential reload attempts by bounded outcome label.",
            ),
            &["outcome"],
        )
        .expect("valid metric definition");
        let sighup_reload_outcomes = IntCounterVec::new(
            Opts::new(
                "bgp_sighup_reload_outcomes_total",
                "SIGHUP reload tasks by bounded terminal outcome.",
            ),
            &["outcome"],
        )
        .expect("valid metric definition");
        for outcome in SighupReloadOutcome::ALL {
            sighup_reload_outcomes.with_label_values(&[outcome.as_str()]);
        }
        let sighup_signals_coalesced = IntCounter::new(
            "bgp_sighup_signals_coalesced_total",
            "SIGHUP notifications the daemon receives during a reload. Several signals can arrive as one notification.",
        )
        .expect("valid metric definition");

        let config_transaction_lifecycle = IntCounterVec::new(
            Opts::new(
                "bgp_config_transaction_lifecycle_total",
                "Confirmed config transaction lifecycle transitions by bounded operation and outcome labels.",
            ),
            &["operation", "outcome"],
        )
        .expect("valid metric definition");

        let max_prefix_exceeded = PeerCounterVec::new(
            Opts::new(
                "bgp_max_prefix_exceeded_total",
                "Max-prefix shutdowns for this peer, family and stage; the per-prefix Add-Path receive cap is not counted.",
            ),
            &["peer", "family", "stage"],
        )
        .expect("valid metric definition");

        let max_prefix_blocking = PeerGaugeVec::new(
            Opts::new(
                "bgp_max_prefix_blocking",
                "1 while an inbound max-prefix block episode is open for this peer, family and stage.",
            ),
            &["peer", "family", "stage"],
        )
        .expect("valid metric definition");

        let max_prefix_blocked = PeerCounterVec::new(
            Opts::new(
                "bgp_max_prefix_blocked_total",
                "Inbound max-prefix block episodes opened for this peer, family and stage, counted once when the first net-new prefix is withheld.",
            ),
            &["peer", "family", "stage"],
        )
        .expect("valid metric definition");

        let max_prefix_warning = PeerCounterVec::new(
            Opts::new(
                "bgp_max_prefix_warning_total",
                "Max-prefix warning-threshold crossings, one per crossing per family and stage.",
            ),
            &["peer", "family", "stage"],
        )
        .expect("valid metric definition");

        let add_path_receive_limit_attempts = PeerCounterVec::new(
            Opts::new(
                "bgp_add_path_receive_limit_attempts_total",
                "Net-new Add-Path receive IDs attempted beyond the per-prefix cap; repeated withheld IDs count again, admitted-ID replacements do not.",
            ),
            &["peer", "family", "action"],
        )
        .expect("valid metric definition");

        let max_prefix_usage = PeerGaugeVec::new(
            Opts::new(
                "bgp_max_prefix_usage",
                "Current count toward the max-prefix limit at the indicated stage.",
            ),
            &["peer", "family", "stage"],
        )
        .expect("valid metric definition");

        let max_prefix_limit = PeerGaugeVec::new(
            Opts::new(
                "bgp_max_prefix_limit",
                "Finite configured maximum for max-prefix enforcement; absent when unlimited.",
            ),
            &["peer", "family", "stage"],
        )
        .expect("valid metric definition");

        let max_prefix_headroom = PeerGaugeVec::new(
            Opts::new(
                "bgp_max_prefix_headroom",
                "Remaining capacity before the max-prefix limit at the indicated stage; absent when unlimited.",
            ),
            &["peer", "family", "stage"],
        )
        .expect("valid metric definition");

        // ADR-0113 outbound unicast capacity. Bounded to peer × the two
        // limited unicast families; a per-prefix label would reproduce the
        // unbounded state the limit exists to contain.
        let outbound_prefix_usage = PeerGaugeVec::new(
            Opts::new(
                "bgp_outbound_prefix_usage",
                "Distinct prefixes admitted into this peer's advertised unicast state; absent while recovery leaves usage unknown.",
            ),
            &["peer", "family"],
        )
        .expect("valid metric definition");

        let outbound_prefix_limit = PeerGaugeVec::new(
            Opts::new(
                "bgp_outbound_prefix_limit",
                "Finite configured outbound prefix maximum; absent when unlimited.",
            ),
            &["peer", "family"],
        )
        .expect("valid metric definition");

        let outbound_prefix_headroom = PeerGaugeVec::new(
            Opts::new(
                "bgp_outbound_prefix_headroom",
                "Remaining admissible prefixes before the finite outbound maximum; absent when unlimited or recovery leaves usage unknown.",
            ),
            &["peer", "family"],
        )
        .expect("valid metric definition");

        let outbound_prefix_blocking = PeerGaugeVec::new(
            Opts::new(
                "bgp_outbound_prefix_blocking",
                "1 while an outbound prefix-limit blocking episode is open for this peer and family.",
            ),
            &["peer", "family"],
        )
        .expect("valid metric definition");

        let outbound_prefix_blocked = PeerCounterVec::new(
            Opts::new(
                "bgp_outbound_prefix_blocked_total",
                "Net-new prefixes dropped from a peer's outbound vector by its configured maximum.",
            ),
            &["peer", "family"],
        )
        .expect("valid metric definition");

        let orf_capacity_rejections = PeerCounterVec::new(
            Opts::new(
                "bgp_orf_capacity_rejections_total",
                "Address-Prefix ORF updates rejected because an ADD would exceed the per-peer family entry cap; the installed filter is retained.",
            ),
            &["peer", "family"],
        )
        .expect("valid metric definition");

        let outbound_route_drops = PeerCounterVec::new(
            Opts::new(
                "bgp_outbound_route_drops_total",
                "Outbound BGP work of any address family not handed to the peer writer because its channel was full or closed, or the peer had none. The RIB sends it again later while the session is up.",
            ),
            &["peer"],
        )
        .expect("valid metric definition");

        let outbound_eor_deferrals = PeerCounterVec::new(
            Opts::new(
                "bgp_outbound_eor_deferrals_total",
                "End-of-RIB markers not handed to the peer writer because its channel was full or closed; the marker stays pending and is retried after the peer's next resync.",
            ),
            &["peer"],
        )
        .expect("valid metric definition");

        let outbound_commit_refusals = PeerCounterVec::new(
            Opts::new(
                "bgp_outbound_commit_refusals_total",
                "Outbound transactions refused fail-closed before reaching the peer writer, by bounded reason; the RIB marks the peer dirty and resyncs it once the condition clears.",
            ),
            &["peer", "reason"],
        )
        .expect("valid metric definition");

        let inbound_rib_backpressure = PeerCounterVec::new(
            Opts::new(
                "bgp_inbound_rib_backpressure_total",
                "Park episodes started by an inbound route message or prefix-filter (ORF) update \
                 the session had to hold: the RIB channel was full (cause=channel_full, \
                 ADR-0078), or bulk route input queued across all sessions had reached its bound \
                 (cause=fleet_budget). The session stops reading its socket until the RIB admits \
                 it, and TCP receive-window backpressure paces the sender.",
            ),
            &["peer", "cause"],
        )
        .expect("valid metric definition");

        let hold_timer_rearmed_pending_input = PeerCounterVec::new(
            Opts::new(
                "bgp_hold_timer_rearmed_pending_input_total",
                "Hold-timer expiries converted to re-arms because unprocessed peer input was \
                 pending, or deferred within the bounded budget of a wait for RIB admission — \
                 the local daemon was the bottleneck, not the peer (ADR-0078).",
            ),
            &["peer"],
        )
        .expect("valid metric definition");

        let send_hold_expirations = PeerCounterVec::new(
            Opts::new(
                "bgp_send_hold_expirations_total",
                "RFC 9687 send-hold expirations reported by the writer, including those \
                 reported after the session ended for another reason.",
            ),
            &["peer"],
        )
        .expect("valid metric definition");

        let rib_outbound_registered_peers = IntGauge::new(
            "bgp_rib_outbound_registered_peers",
            "Peers currently registered with the RIB manager for outbound route \
             distribution. An Established session whose peer is missing here has a \
             wedged advertisement path: keepalives still flow (writer-owned) but no \
             UPDATE can ever reach the peer until a new session re-registers.",
        )
        .expect("valid metric definition");

        let rib_outbound_registration_replaced = PeerCounterVec::new(
            Opts::new(
                "bgp_rib_outbound_registration_replaced_total",
                "PeerUp re-registrations that replaced a still-registered outbound \
                 sender for the same peer address — two sessions for one peer \
                 overlapped (collision window). The replacement resets the prior \
                 session's RIB state; its stale PeerDown is discarded by session \
                 identity (see bgp_rib_stale_peer_down_ignored_total).",
            ),
            &["peer"],
        )
        .expect("valid metric definition");

        let rib_stale_peer_down_ignored = PeerCounterVec::new(
            Opts::new(
                "bgp_rib_stale_peer_down_ignored_total",
                "PeerDown / PeerGracefulRestart events discarded because their \
                 session id did not match the registered session for the peer — \
                 a stale teardown from a superseded session (collision loser \
                 processed after the winner's PeerUp) — or because no session is \
                 registered while a different session owns graceful-restart \
                 retention. The surviving session's state is untouched.",
            ),
            &["peer"],
        )
        .expect("valid metric definition");

        let rib_stale_session_message_ignored = PeerCounterVec::new(
            Opts::new(
                "bgp_rib_stale_session_message_ignored_total",
                format!(
                    "Session-scoped RIB messages (the combined unicast / FlowSpec / EVPN \
                 RoutesReceived envelope; separate BGP-LS, VPN, labeled-unicast, and \
                 RT-Constrain route-message variants; \
                 End-of-RIB; route-refresh begin/end/request; ORF updates; \
                 PeerSlowState slow-peer updates; or a family \
                 made sendable mid-session) discarded \
                 because their session is superseded or the peer has no \
                 registered session. Unregistered messages cannot change \
                 routes retained under Graceful Restart. A deferred PeerUp \
                 already owns ingress. The registered session's state is \
                 untouched. `kind` is one of: {}.",
                    StaleSessionMessageKind::ALL
                        .iter()
                        .map(|kind| kind.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            ),
            &["peer", "kind"],
        )
        .expect("valid metric definition");

        let rib_outbound_registration_failover = PeerCounterVec::new(
            Opts::new(
                "bgp_rib_outbound_registration_failover_total",
                "Outbound registrations failed over to another live session for \
                 the same peer address after the active session's \
                 PeerDown/PeerGracefulRestart — the symmetric collision \
                 interleaving where the loser's PeerUp replaced the winner's \
                 registration before the loser went down. The survivor is \
                 excluded from any re-armed startup selection wait only when \
                 its stamped identity is exact and unambiguous, re-registered, \
                 re-sent the initial table, and asked for a best-effort inbound \
                 ROUTE-REFRESH.",
            ),
            &["peer"],
        )
        .expect("valid metric definition");

        let rib_dirty_resync = IntCounterVec::new(
            Opts::new(
                "bgp_rib_dirty_resync_total",
                "Dirty-peer resync timer outcomes: 'still_dirty' (a tick left \
                 at least one peer dirty, or another retry, and the timer \
                 re-arms), 'owing' (a tick left only owed private-family keys \
                 and the timer re-arms) or 'cleared' \
                 (a tick drained the work, or the loop saw a message handler drain \
                 it; drains on early-continue loop paths may go uncounted).",
            ),
            &["outcome"],
        )
        .expect("valid metric definition");
        // Every outcome exists at 0 from startup, so the first increment of
        // each one is a visible `increase()` rather than a new series.
        for outcome in ["cleared", "still_dirty", "owing"] {
            rib_dirty_resync.with_label_values(&[outcome]);
        }

        let rib_outbound_owing_fallback = IntCounter::new(
            "bgp_rib_outbound_owing_fallback_total",
            "Sum of paced fallback decisions for owed-row recovery, including release and departure cursor evictions.",
        )
        .expect("valid metric definition");
        let rib_outbound_owing_flips = IntCounter::new(
            "bgp_rib_outbound_owing_flips_total",
            "Private families a peer began to owe whole: its owed-key set \
             outgrew its byte cap, a FlowSpec, BGP-LS or RT-Constrain \
             pass found spent credit, a full channel, or an End-of-RIB retry \
             that must precede data, or a selection release owed it the family. \
             Every family except RT-Constrain then drains in bounded steps.",
        )
        .expect("valid metric definition");
        let rib_outbound_eviction_recovery_seconds = HistogramVec::new(
            HistogramOpts::new(
                "bgp_rib_outbound_eviction_recovery_seconds",
                "Wall-clock duration of one receiver's whole-table recovery build after preflight, \
                 through commit handling and cleanup, by data commit outcome (processed or commit_refused). \
                 Covers owed-row cap evictions and post-release rebuilds for EVPN, BGP-LS or \
                 labeled-unicast state that a dirty resync deferred during a selection hold.",
            )
            .buckets(actor_buckets_with_250ms()),
            &["outcome"],
        )
        .expect("valid metric definition");
        for outcome in ["processed", "commit_refused"] {
            rib_outbound_eviction_recovery_seconds.with_label_values(&[outcome]);
        }
        let rib_outbound_owed_drain_step_seconds = HistogramVec::new(
            HistogramOpts::new(
                "bgp_rib_outbound_owed_drain_step_seconds",
                "Wall-clock duration of one owed-route drain step toward one receiver on the RIB actor, by scope: cursor (up to 1,024 keys of a unicast, labeled-unicast, VPN, EVPN, FlowSpec or BGP-LS family owed whole, a charged ordinary envelope), keyed (up to 1,024 keys of an owed-key set), whole (one whole-family pass of RT-Constrain, including one absorbed for a waiting End-of-RIB).",
            )
            .buckets(actor_buckets_with_250ms()),
            &["scope"],
        )
        .expect("valid metric definition");
        for scope in OWED_DRAIN_STEP_SCOPES {
            rib_outbound_owed_drain_step_seconds.with_label_values(&[scope]);
        }

        let rib_outbound_dirty_peers = IntGauge::new(
            "bgp_rib_outbound_dirty_peers",
            "Peers awaiting an outbound resync: marked dirty, still getting a resync or \
             policy reload in pages, or with an export policy change frozen by a \
             restart hold. Sampled once per RIB manager loop iteration.",
        )
        .expect("valid metric definition");
        let rib_outbound_dirty_oldest_seconds = IntGauge::new(
            "bgp_rib_outbound_dirty_oldest_seconds",
            "Age in whole seconds of the oldest wait counted in \
             bgp_rib_outbound_dirty_peers (0 when no peer waits), sampled once per RIB \
             manager loop iteration. It ends when the resync or its pages complete, \
             including the pages that follow a restart hold.",
        )
        .expect("valid metric definition");
        let rib_outbound_credit_rows = IntGauge::new(
            "bgp_rib_outbound_credit_rows",
            "Unweighted private-family rows held by ordinary outbound envelopes queued for \
             or being sent by sessions, all peers. Sampled once per RIB manager loop iteration.",
        )
        .expect("valid metric definition");
        let rib_outbound_credit_units = IntGauge::new(
            "bgp_rib_outbound_credit_units",
            "Credit in use by ordinary outbound envelopes, all peers. Each private row \
             costs one unit except large FlowSpec rules, which cost multiple units. \
             Sampled once per RIB manager loop iteration.",
        )
        .expect("valid metric definition");
        let rib_outbound_operations_live = IntGauge::new(
            "bgp_rib_outbound_operations_live",
            "Whole-table outbound operations (initial dump, refresh, resync, complete \
             EVPN feed, replay) whose envelopes are still queued or being sent, all \
             peers; at most one per peer. Sampled once per RIB manager loop iteration.",
        )
        .expect("valid metric definition");
        let rib_outbound_registration_pending_peers = IntGauge::new(
            "bgp_rib_outbound_registration_pending_peers",
            "Established sessions the RIB holds a live-session record for but has not \
             yet registered for outbound distribution (an initial registration deferred \
             behind queued imports, or one that never completed), sampled at most once \
             per second by the RIB manager loop.",
        )
        .expect("valid metric definition");
        let rib_outbound_registration_pending_oldest_seconds = IntGauge::new(
            "bgp_rib_outbound_registration_pending_oldest_seconds",
            "Age in whole seconds of the oldest outbound registration wait counted by \
             bgp_rib_outbound_registration_pending_peers (0 when none is pending), sampled \
             at most once per second. A wait starts at the session's PeerUp, or at a \
             collision failback onto a survivor whose earlier registration had completed, \
             and ends when the registration completes or the session goes down. \
             Import deferral has no fixed bound: this is an investigation signal, not a \
             readiness condition.",
        )
        .expect("valid metric definition");

        let rib_ingest_channel_depth = IntGauge::new(
            "bgp_rib_ingest_channel_depth",
            "Queued RibUpdate messages (not routes) waiting for the RIB manager: the \
             ingest channel plus up to 1,024 that the manager has read ahead, sampled \
             once per manager loop iteration. Producers (sessions, local originators) \
             block only when the channel itself is full; a sustained reading at or \
             above the channel capacity means it is full or close to full.",
        )
        .expect("valid metric definition");

        let rib_policy_transition_in_progress = IntGauge::new(
            "bgp_rib_policy_transition_in_progress",
            "Whether the RIB actor currently owns an atomic export-policy transition (1 = in progress, 0 = idle). Mutations and most route updates wait while this is 1, and general RIB queries wait during commit batches. The dedicated readiness lane remains responsive but reports stalled once ownership reaches 30 seconds.",
        )
        .expect("valid metric definition");

        let rib_policy_transition_last_duration_milliseconds = IntGauge::new(
            "bgp_rib_policy_transition_last_duration_milliseconds",
            "Monotonic elapsed duration in milliseconds of the most recently completed actor-owned export-policy transition.",
        )
        .expect("valid metric definition");

        let rib_policy_transition_actor_poll_duration_seconds = HistogramVec::new(
            HistogramOpts::new(
                "bgp_rib_policy_transition_actor_poll_duration_seconds",
                "Wall-clock duration of each real export-policy transition actor poll, partitioned by bounded work, complete prefix snapshot, pre-commit validation (finalize), or a bounded member commit/flush batch (commit, including affected-peer retries in the terminal batch).",
            )
            .buckets(RIB_ACTOR_DURATION_BUCKETS.to_vec()),
            &["poll_kind"],
        )
        .expect("valid metric definition");
        for poll_kind in ["bounded", "prefix_snapshot", "finalize", "commit"] {
            let _ =
                rib_policy_transition_actor_poll_duration_seconds.with_label_values(&[poll_kind]);
        }
        let rib_policy_transition_outcomes = IntCounterVec::new(
            Opts::new(
                "bgp_rib_policy_transition_total",
                "Actor-owned RIB export-policy transitions by bounded terminal outcome.",
            ),
            &["outcome"],
        )
        .expect("valid metric definition");
        for outcome in RibPolicyTransitionOutcome::ALL {
            rib_policy_transition_outcomes.with_label_values(&[outcome.as_str()]);
        }
        let readiness_probe_failures = IntCounterVec::new(
            Opts::new(
                "bgp_readiness_probe_failures_total",
                "Failed /readyz probes, one per 503 response, by bounded reason: deadline, peer_manager_unavailable, peer_manager_timeout, rib_unavailable, rib_timeout, rib_stalled or daemon_unavailable.",
            ),
            &["reason"],
        )
        .expect("valid metric definition");
        for reason in crate::reason_labels::ReadinessProbeFailureReason::ALL {
            readiness_probe_failures.with_label_values(&[reason.as_str()]);
        }
        let systemd_watchdog_pings_skipped = IntCounter::new(
            "bgp_systemd_watchdog_pings_skipped_total",
            "Liveness samples that withheld the systemd WATCHDOG=1 ping because PeerManager or the RIB gave no answer within the sample deadline, or the notify socket refused the ping.",
        )
        .expect("valid metric definition");

        let rib_stalled = IntGauge::new(
            "bgp_rib_stalled",
            "1 while the RIB actor's latest periodic sample got a stalled readiness answer (one unit of work running 30 seconds or more), 0 after a ready answer. Set by the daemon's periodic sampler (every 5 seconds, independent of /readyz requests) and unchanged when a sample gets no answer; stays 0 where no sampler runs.",
        )
        .expect("valid metric definition");

        let management_server_crashes = IntCounterVec::new(
            Opts::new(
                "bgp_management_server_crashes_total",
                "Unexpected exits and failed starts of a management server, by server: metrics (the /metrics, /readyz and /livez HTTP server) or grpc (the gRPC server, all listeners). The daemon restarts the server in place unless it is shutting down.",
            ),
            &["server"],
        )
        .expect("valid metric definition");
        management_server_crashes.with_label_values(&[MANAGEMENT_SERVER_METRICS]);
        management_server_crashes.with_label_values(&[MANAGEMENT_SERVER_GRPC]);

        let rib_outbound_prefix_limit_actor_duration_seconds = HistogramVec::new(
            HistogramOpts::new(
                "bgp_rib_outbound_prefix_limit_actor_duration_seconds",
                "Wall-clock duration of real synchronous outbound prefix-limit work on the RIB actor, partitioned by complete apply or scheduled recovery batch.",
            )
            .buckets(RIB_ACTOR_DURATION_BUCKETS.to_vec()),
            &["operation"],
        )
        .expect("valid metric definition");
        for operation in OUTBOUND_PREFIX_LIMIT_ACTOR_OPERATIONS {
            rib_outbound_prefix_limit_actor_duration_seconds.with_label_values(&[operation]);
        }

        let rib_route_refresh_actor_duration_seconds = HistogramVec::new(
            HistogramOpts::new(
                "bgp_rib_route_refresh_actor_duration_seconds",
                "Wall-clock duration of accepted inbound Enhanced Route Refresh actor work, partitioned by BoRR snapshot (begin), EoRR finish (eorr), or timeout finish (timeout).",
            )
            .buckets(RIB_ACTOR_DURATION_BUCKETS.to_vec()),
            &["operation"],
        )
        .expect("valid metric definition");
        for operation in ["begin", "eorr", "timeout"] {
            rib_route_refresh_actor_duration_seconds.with_label_values(&[operation]);
        }

        let rib_actor_work_duration_seconds = HistogramVec::new(
            HistogramOpts::new(
                "bgp_rib_actor_work_duration_seconds",
                "Wall-clock duration of RIB actor work components: `route_chunk` covers chunk construction and processing excluding its drained-batch tail, `distribute_flush` covers one outbound pass for a distribution window (one route batch plus any already-queued unicast route messages that joined it, so one observation can cover many UPDATE messages) including its internal readiness servicing, `exact_export_retire` covers the rejection retirement when that window settles, `attribute_gc` covers deadline-triggered attribute collection outside ingest chunks, and `flowspec_validation` covers a receive-side validation slice including completed selection/distribution. `source_departure_input` covers one page of a detached unicast source input or conflict index, or of retained routes that a restart marks stale or that a stale timer or End-of-RIB ends, including selection, and `source_departure_private` covers one page of a departed peer's detached advertised routes, regroup baseline, OTC records, exact export rejections and eligible last-member group tables on disconnect, including graceful restart; ordinary teardown also frees export-denial history; cleanup that finishes in the teardown turn records none. Correlate with readiness waits; component durations do not bound probe latency or cover all actor work.",
            )
            .buckets(actor_buckets_with_250ms()),
            &["work_unit"],
        )
        .expect("valid metric definition");
        for work_unit in RIB_ACTOR_WORK_UNITS {
            rib_actor_work_duration_seconds.with_label_values(&[work_unit]);
        }

        let rib_actor_turn_duration_seconds = HistogramVec::new(
            HistogramOpts::new(
                "bgp_rib_actor_turn_duration_seconds",
                "Wall-clock duration of one RIB actor turn: the synchronous handling of one inbound RIB message, by message kind. A turn never yields, so it is one actor poll's share; readiness queries answered at checkpoints inside the turn are included. Operator summaries answered from a synchronous replacement's frozen projection are not observed as query; their time belongs to whichever turn or work unit holds the replacement. VPN, BGP-LS, labeled and RTC routes are processed and distributed inside their routes turn; unicast, FlowSpec and EVPN routes are only admitted there, and their chunks and distribution windows are bgp_rib_actor_work_duration_seconds route_chunk and distribute_flush units. Later policy-transition polls are in bgp_rib_policy_transition_actor_poll_duration_seconds. Other timer expiries (GR/LLGR stale sweeps, refresh windows, End-of-RIB holds, selection deferral, conditional advertisement), dirty-resync ticks, destination pre-staging and deferred initial dumps are not message turns and no histogram covers the whole unit (see bgp_rib_actor_slice_seconds). Answers which message kind holds the actor.",
            )
            .buckets(actor_buckets_with_250ms()),
            &["kind"],
        )
        .expect("valid metric definition");
        for kind in RibActorTurnKind::ALL {
            rib_actor_turn_duration_seconds.with_label_values(&[kind.as_str()]);
        }

        let rib_readiness_query_wait_seconds = HistogramVec::new(
            HistogramOpts::new(
                "bgp_rib_readiness_query_wait_seconds",
                "Wall-clock delay from admission to the dedicated RIB readiness lane until actor service, partitioned by the serving seam: `actor_loop` includes ordinary drains, in-pass ingest servicing, and the registration, regroup and outbound-teardown units that run with no policy transition; `policy_transition_fence` is the synchronous replacement checkpoint; `route_selection` is synchronous work that changes selected routes (selection-deferral release, graceful-restart entry and stale sweeps, FlowSpec validation, local injection and route-refresh finish); `peer_teardown` collects source keys and recomputes/distributes their removal. Observed even if the caller has timed out, but not if canceled before admission or never served. Excludes admission wait, prior peer-manager work, and reply delivery.",
            )
            .buckets(RIB_ACTOR_DURATION_BUCKETS.to_vec()),
            &["seam"],
        )
        .expect("valid metric definition");
        for seam in RIB_READINESS_QUERY_SEAMS {
            rib_readiness_query_wait_seconds.with_label_values(&[seam]);
        }
        let peer_manager_operator_query_wait_seconds = HistogramVec::new(
            HistogramOpts::new(
                "bgp_peer_manager_operator_query_wait_seconds",
                "Wall-clock delay from send on the peer manager's operator-read lane until actor service begins, including bounded-channel admission wait. The seam is the current or latest completed command's policy marker: unfenced, prestage (preflight through session setup), forward_transition, commit_batches, or rollback. Markers include trailing command work; waits are recorded once, not split by cause. Observed after caller timeout if served; sends canceled before admission and reads never drained contribute no sample. Excludes work before send, service execution, and reply delivery.",
            )
            .buckets(operator_query_wait_buckets()),
            &["seam"],
        )
        .expect("valid metric");
        for seam in PEER_MANAGER_OPERATOR_QUERY_SEAMS {
            peer_manager_operator_query_wait_seconds.with_label_values(&[seam]);
        }

        let update_groups = IntGauge::new(
            "bgp_update_groups",
            "Update groups with at least one member peer in the RIB manager's \
             live shared outbound-staging registry.",
        )
        .expect("valid metric definition");

        let update_group_members = IntGaugeVec::new(
            Opts::new(
                "bgp_update_group_members",
                "Member peers per update group. The group label is the registry's \
                 live group id; a group's series is removed when its last member \
                 leaves.",
            ),
            &["group"],
        )
        .expect("valid metric definition");

        let peer_update_group = PeerGaugeVec::new(
            Opts::new(
                "bgp_peer_update_group",
                "The live update-group id a peer currently belongs to \
                 (matches the `group` label of bgp_update_group_members). \
                 Grouped peers carry their group id (0, 1, 2, …); the sentinel \
                 -1 marks a private path (peer-context policy, Add-Path send, \
                 per-client best, ORR vantage, negotiated ORF, conditional \
                 advertisement, or recoverable slow-peer isolation). Refreshed \
                 on every membership change; removed when the peer's outbound \
                 registration ends.",
            ),
            &["peer"],
        )
        .expect("valid metric definition");

        let update_group_regroups = IntCounter::new(
            "bgp_update_group_regroups_total",
            "Times an already-registered peer's update-group membership changed \
             (moved between groups, between grouped and ungrouped, or changed its \
             ungrouped fallback reason). A no-op policy reload that reinstalls \
             content-identical chains must NOT increment this: content-equality \
             keying keeps the group key stable.",
        )
        .expect("valid metric definition");

        let update_group_fallback_peers = IntGauge::new(
            "bgp_update_group_fallback_peers",
            "Peers using private distribution due to peer-context policy, \
             Add-Path send, per-client best on a session that has no unicast \
             family or also has VPNv4, VPNv6 or RT-Constrain, ORR vantage, \
             negotiated ORF, conditional advertisement, or recoverable \
             slow-peer isolation. \
             Reasons surface in neighbor status.",
        )
        .expect("valid metric definition");

        let update_group_residue_entries = IntGauge::new(
            "bgp_update_group_residue_entries",
            "Shared unicast and VPN withdrawal entries plus pending extra \
             withdrawals per update-group member. Shared entries can grow \
             while any member is behind and clear when none are behind. \
             A member's own entries clear when it catches up or its session ends.",
        )
        .expect("valid metric definition");

        let update_group_recovery_entries = IntGauge::new(
            "bgp_update_group_recovery_entries",
            "Unicast/VPN admitted keys currently retained by transient update-group recovery, including captures in progress.",
        ).expect("valid metric definition");
        let update_group_recovery_bytes = IntGauge::new(
            "bgp_update_group_recovery_bytes",
            "Retained unicast/VPN recovery capacity charge: ledger and owned headers plus exact reserved metadata/key capacities; excludes allocator bookkeeping and RSS.",
        ).expect("valid metric definition");
        let update_group_recovery_peak_bytes = IntGauge::new(
            "bgp_update_group_recovery_peak_bytes",
            "Highest unicast/VPN recovery capacity reservation charge, including overlapping replacement allocations and reservations rolled back on allocation refusal; not measured RSS.",
        ).expect("valid metric definition");
        let update_group_recovery_limit_bytes = IntGaugeVec::new(
            Opts::new(
                "bgp_update_group_recovery_limit_bytes",
                "Fixed unicast/VPN recovery capacity caps compared with the recovery \
                 charge: scope 'peer' (one peer's proof) or 'daemon' (all retained proofs).",
            ),
            &["scope"],
        )
        .expect("valid metric definition");
        let update_group_recovery_fallback = IntCounterVec::new(
            Opts::new("bgp_update_group_recovery_fallback_total",
                "Update-group recoveries entering conservative unicast/VPN withdrawal fallback because complete admitted proof is unavailable."),
            &["cause"],
        ).expect("valid metric definition");
        for cause in crate::reason_labels::UpdateGroupRecoveryFallbackCause::ALL {
            update_group_recovery_fallback.with_label_values(&[cause.as_str()]);
        }
        let rib_paced_fallback = IntCounterVec::new(
            Opts::new(
                "bgp_rib_paced_fallback_total",
                "RIB paced and grouped fallback decisions to decline a path or cache entry, restart, finish a prefix over budget, or hand work to recovery, by job and cause.",
            ),
            &["job", "cause"],
        )
        .expect("valid metric definition");
        let mut owing_sources = Vec::new();
        for job in PacedJob::ALL {
            for cause in PacedFallbackCause::ALL {
                let counter = rib_paced_fallback.with_label_values(&[job.as_str(), cause.as_str()]);
                if job == PacedJob::OwedRows
                    || (cause == PacedFallbackCause::OwedRowCap
                        && matches!(job, PacedJob::ReleaseFanout | PacedJob::SourceDeparture))
                {
                    owing_sources.push(counter);
                }
            }
        }

        let rib_inbound_overtake = IntCounterVec::new(
            Opts::new(
                "bgp_rib_inbound_overtake_total",
                "Small unicast UPDATEs the RIB admitted ahead of other sessions' \
                 queued bring-up, teardown and route messages or, on large tables, \
                 unicast refresh requests, by the seam that admitted them.",
            ),
            &["seam"],
        )
        .expect("valid metric definition");
        for seam in RibInboundOvertakeSeam::ALL {
            rib_inbound_overtake.with_label_values(&[seam.as_str()]);
        }

        let update_group_runner_up_entries = IntGauge::new(
            "bgp_update_group_runner_up_entries",
            "Exception-lane runner-up entries currently staged across \
             per-client-best update groups (RFC 7947 path-hiding mitigation \
             inside shared staging). Populated only for prefixes with a \
             distinct-source permitted runner-up, so it tracks announcement \
             overlap: O(overlapped prefixes), never O(members).",
        )
        .expect("valid metric definition");

        let update_group_interned_chains = IntGauge::new(
            "bgp_update_group_interned_chains",
            "Export-chain contents currently retained by the update-group \
             registry for live groups and policy transitions. Unused compiled \
             policy payloads are released after their final group or transition.",
        )
        .expect("valid metric definition");

        let update_group_keys = IntGauge::new(
            "bgp_update_group_keys",
            "Update-group fingerprint IDs allocated since process start. \
             Retired IDs are never reassigned. \
             Reinstalling a retired policy creates a new chain and group ID.",
        )
        .expect("valid metric definition");

        let exact_export_rejections = PeerCounterVec::new(
            Opts::new(
                "bgp_exact_export_rejections_total",
                "Post-policy route announcements rejected before Adj-RIB-Out commit because their exact one-route wire form is not exportable, by peer, negotiated AFI/SAFI family, and bounded reason.",
            ),
            &["peer", "family", "reason"],
        )
        .expect("valid metric definition");

        let export_family_suppressed = PeerCounterVec::new(
            Opts::new(
                "bgp_export_family_suppressed_total",
                "Session establishments at which a negotiated address family was withheld from export, by peer, family, and bounded reason. Counted once per establishment, not per route; a reload that restores the family's export does not reset the session or move the counter.",
            ),
            &["peer", "family", "reason"],
        )
        .expect("valid metric definition");

        let blackhole_discard_installed = IntCounter::new(
            "bgp_blackhole_discard_installed_total",
            "RFC 7999 BLACKHOLE kernel discard routes successfully installed.",
        )
        .expect("valid metric definition");

        let blackhole_discard_withdrawn = IntCounter::new(
            "bgp_blackhole_discard_withdrawn_total",
            "Daemon-owned RFC 7999 BLACKHOLE kernel discard routes successfully removed.",
        )
        .expect("valid metric definition");

        let blackhole_discard_adopted = IntCounter::new(
            "bgp_blackhole_discard_adopted_total",
            "Marker-matching RFC 7999 BLACKHOLE kernel discard routes adopted by the startup sweep (ADR-0079).",
        )
        .expect("valid metric definition");

        let blackhole_discard_reaped = IntCounter::new(
            "bgp_blackhole_discard_reaped_total",
            "Adopted-but-unclaimed RFC 7999 BLACKHOLE kernel discard routes reaped after the post-startup deferral.",
        )
        .expect("valid metric definition");

        let blackhole_discard_rejected = IntCounterVec::new(
            Opts::new(
                "bgp_blackhole_discard_rejected_total",
                "RFC 7999 BLACKHOLE routes rejected before kernel discard install by reason.",
            ),
            &["reason"],
        )
        .expect("valid metric definition");
        for reason in [
            "active_limit_exceeded",
            "install_rate_limited",
            "not_ebgp",
            "broad_prefix",
        ] {
            blackhole_discard_rejected
                .with_label_values(&[reason])
                .inc_by(0);
        }

        let blackhole_discard_kernel_failures = IntCounterVec::new(
            Opts::new(
                "bgp_blackhole_discard_kernel_failures_total",
                "Kernel failures while applying RFC 7999 BLACKHOLE discard routes by action.",
            ),
            &["action"],
        )
        .expect("valid metric definition");

        let blackhole_discard_active = IntGauge::new(
            "bgp_blackhole_discard_active",
            "Receipt-authorized RFC 7999 BLACKHOLE discard rows currently active, including adopted rows pending reaping.",
        )
        .expect("valid metric definition");

        let fib_routes_installed = IntCounter::new(
            "bgp_fib_routes_installed_total",
            "General unicast FIB routes successfully installed or replaced.",
        )
        .expect("valid metric definition");

        let fib_routes_withdrawn = IntCounter::new(
            "bgp_fib_routes_withdrawn_total",
            "Daemon-owned general unicast FIB routes successfully removed.",
        )
        .expect("valid metric definition");

        let fib_routes_rejected = IntCounterVec::new(
            Opts::new(
                "bgp_fib_routes_rejected_total",
                "General unicast FIB route candidates rejected before kernel install by reason.",
            ),
            &["reason"],
        )
        .expect("valid metric definition");

        let fib_routes_unresolved = IntGauge::new(
            "bgp_fib_routes_unresolved",
            "General unicast FIB Add/Replace targets held after Linux returned the route-level unreachable errno: ENETUNREACH or EHOSTUNREACH for an all-unscoped, same-family, non-link-local target, or ENETDOWN for a target with a scoped IPv6 link-local next hop on a down interface.",
        )
        .expect("valid metric definition");

        let fib_next_hop_lookup_failing = IntGauge::new(
            "bgp_fib_next_hop_lookup_failing",
            "1 while the kernel next-hop lookup for [[fib_tables]] with resolve_via_table fails and its last answers stay in use, otherwise 0.",
        )
        .expect("valid metric definition");

        let fib_kernel_failures = IntCounterVec::new(
            Opts::new(
                "bgp_fib_kernel_failures_total",
                "Kernel failures while applying general unicast FIB routes by action.",
            ),
            &["action"],
        )
        .expect("valid metric definition");

        let fib_owned_state_persist_failures = IntCounter::new(
            "bgp_fib_owned_state_persist_failures_total",
            "Failed writes of the general unicast FIB crash-recovery owned-state \
             file. While writes fail, route installs and replacements are held.",
        )
        .expect("valid metric definition");

        let fib_consecutive_planning_failures = IntGauge::new(
            "bgp_fib_consecutive_planning_failures",
            "Consecutive general FIB planning failures, capped at three; a complete active plan or idle worker clears the gauge.",
        )
        .expect("valid metric definition");

        let dataplane_reconcile_planning_failures = IntCounterVec::new(
            Opts::new(
                "bgp_dataplane_reconcile_planning_failures_total",
                "Pre-kernel dataplane reconcile planning failures by actor and bounded reason.",
            ),
            &["actor", "reason"],
        )
        .expect("valid metric definition");
        for actor in ["general_fib", "blackhole_discard"] {
            for reason in ["send_failed", "reply_dropped", "query_failed", "timeout"] {
                dataplane_reconcile_planning_failures.with_label_values(&[actor, reason]);
            }
        }

        let kernel_route_notify_dropped = IntCounterVec::new(
            Opts::new(
                "bgp_kernel_route_notify_dropped_total",
                "Kernel route-event wake messages dropped before reaching the \
                 general-FIB or BLACKHOLE reconciler. The periodic reconcile \
                 backstop still repairs level-triggered drift; non-zero values \
                 mean event-driven repair is degraded under pressure.",
            ),
            &["actor", "reason"],
        )
        .expect("valid metric definition");

        let kernel_route_notify_subscription_failures = IntCounterVec::new(
            Opts::new(
                "bgp_kernel_route_notify_subscription_failures_total",
                "Failed NETLINK_ROUTE multicast group subscriptions for the \
                 kernel route-event wake feed. The actor keeps running with \
                 degraded kernel-drift or link-up repair; the periodic reconcile \
                 backstop still applies.",
            ),
            &["actor", "group"],
        )
        .expect("valid metric definition");

        let netlink_subscription_overruns = IntCounterVec::new(
            Opts::new(
                "bgp_netlink_subscription_overruns_total",
                "NETLINK_ROUTE receive-buffer overrun notifications by bounded actor. \
                 Each increment proves that one or more multicast notifications may have been \
                 lost; it is not a dropped-message count and does not prove that a later \
                 periodic reconcile repaired the resulting drift.",
            ),
            &["actor"],
        )
        .expect("valid metric definition");
        for subscriber in NetlinkSubscriber::ALL {
            netlink_subscription_overruns.with_label_values(&[subscriber.as_str()]);
        }

        let as_path_loop_detected = PeerCounterVec::new(
            Opts::new(
                "bgp_as_path_loop_detected_total",
                "Total announced NLRI of any address family rejected due to AS_PATH loop detection",
            ),
            &["peer"],
        )
        .expect("valid metric definition");

        let rr_loop_detected = PeerCounterVec::new(
            Opts::new(
                "bgp_rr_loop_detected_total",
                "Total updates rejected due to route reflector loop detection",
            ),
            &["peer"],
        )
        .expect("valid metric definition");

        let bgpls_nlri_discarded = PeerCounterVec::new(
            Opts::new(
                "bgp_bgpls_nlri_discarded_total",
                "Total known BGP-LS NLRIs discarded for noncanonical descriptors (RFC 9552); the session is preserved",
            ),
            &["peer"],
        )
        .expect("valid metric definition");

        let vpn_flowspec_nlri_discarded = PeerCounterVec::new(
            Opts::new(
                "bgp_vpn_flowspec_nlri_discarded_total",
                "Total received VPN FlowSpec (AFI 1 or 2 / SAFI 134) NLRIs decoded and discarded; only local origination is supported",
            ),
            &["peer"],
        )
        .expect("valid metric definition");

        let path_attribute_discarded = PeerCounterVec::new(
            Opts::new(
                "bgp_path_attribute_discarded_total",
                "Inbound path-attribute occurrences discarded by configured route-server policy or the RFC 7606 external-neighbor rule",
            ),
            &["peer", "type_code"],
        )
        .expect("valid metric definition");

        let evpn_nlri_discarded = PeerCounterVec::new(
            Opts::new(
                "bgp_evpn_nlri_discarded_total",
                "Total unrecognized or unsupported EVPN NLRIs discarded by peer while the session is preserved (RFC 7606 §5.4)",
            ),
            &["peer"],
        )
        .expect("valid metric definition");

        let evpn_nlri_discarded_by_type = PeerCounterVec::new(
            Opts::new(
                "bgp_evpn_nlri_discarded_by_type_total",
                "Unrecognized or unsupported EVPN NLRIs discarded by peer and assigned decimal route type, or other (RFC 7606 §5.4)",
            ),
            &["peer", "route_type"],
        )
        .expect("valid metric definition");

        let evpn_recovery_provenance_exhausted = IntCounterVec::new(
            Opts::new(
                "bgp_evpn_recovery_provenance_exhausted_total",
                "EVPN recovery-provenance reset requests accepted by the captured connection",
            ),
            &["cause"],
        )
        .expect("valid metric definition");
        for cause in crate::reason_labels::EvpnRecoveryExhaustionCause::ALL {
            evpn_recovery_provenance_exhausted.with_label_values(&[cause.as_str()]);
        }

        let update_malformed = PeerCounterVec::new(
            Opts::new(
                "bgp_update_malformed_total",
                "Malformed UPDATE messages by the RFC 7606 disposition applied: \
                 disposition ∈ {attribute_discard, treat_as_withdraw, \
                 session_reset}. One increment per malformed UPDATE, labeled \
                 with the strongest-action disposition that governed it \
                 (RFC 7606 §3 (h)), including the §5.2 no-reachable-NLRI \
                 session-reset escalation.",
            ),
            &["peer", "disposition"],
        )
        .expect("valid metric definition");

        let update_malformed_causes = PeerCounterVec::new(
            Opts::new(
                "bgp_update_malformed_causes_total",
                "Reported malformed UPDATE causes by attribute type, bounded reason, and final applied disposition. Multiple causes may be reported per UPDATE.",
            ),
            &["peer", "type_code", "reason", "disposition"],
        ).expect("valid metric definition");

        let otc_routes_blocked = PeerCounterVec::new(
            Opts::new(
                "bgp_otc_routes_blocked_total",
                "RFC 9234 Only-to-Customer unicast routes blocked by bounded peer and reason labels.",
            ),
            &["peer", "reason"],
        )
        .expect("valid metric definition");

        let next_hop_ownership_blocked = PeerCounterVec::new(
            Opts::new(
                "bgp_next_hop_ownership_blocked_total",
                "Strict-peer next-hop ownership unicast announcements rejected before import policy (ADR-0107), by bounded peer and reason labels; counts every rejected route independently of WARN gating.",
            ),
            &["peer", "reason"],
        )
        .expect("valid metric definition");

        let role_mismatch = PeerCounterVec::new(
            Opts::new(
                "bgp_role_mismatch_total",
                "RFC 9234 OPEN-time Role-Mismatch rejections (NOTIFICATION 2/11). \
                 local_role is provider, route_server, route_server_client, \
                 customer, peer, or none; remote_role is one of those or \
                 unrecognized when the OPEN carries only unassigned or \
                 wrong-length Role values.",
            ),
            &["peer", "local_role", "remote_role"],
        )
        .expect("valid metric definition");

        let policy_routes = PeerCounterVec::new(
            Opts::new(
                "bgp_policy_routes_total",
                "Routes evaluated through a policy chain, attributed to the denying \
                 member or nonempty-chain default Permit. Labels: peer (bounded by neighbor \
                 count), policy (configured denying name, \"chain_default_permit\" for a \
                 nonempty-chain Permit, or \"inline\" for an anonymous denial or absent / empty chain), \
                 direction ∈ {import, export}, action ∈ {permit, \
                 deny}. Cardinality is bounded by config — no per-clause \
                 reason label in v1.",
            ),
            &["peer", "policy", "direction", "action"],
        )
        .expect("valid metric definition");

        let gr_active_peers = PeerGaugeVec::new(
            Opts::new(
                "bgp_gr_active_peers",
                "Whether this peer has an active graceful-restart or LLGR retention phase (1 = active, 0 = not)",
            ),
            &["peer"],
        )
        .expect("valid metric definition");

        let gr_stale_routes = PeerGaugeVec::new(
            Opts::new(
                "bgp_gr_stale_routes",
                "Routes currently held GR- or LLGR-stale across all families",
            ),
            &["peer"],
        )
        .expect("valid metric definition");

        let gr_timer_expired = PeerCounterVec::new(
            Opts::new(
                "bgp_gr_timer_expired_total",
                "Number of graceful restart timer expirations",
            ),
            &["peer"],
        )
        .expect("valid metric definition");

        let gr_eor_grace_released = PeerCounterVec::new(
            Opts::new(
                "bgp_gr_eor_grace_released_total",
                "End-of-RIB grace windows that ended after a planned restart and released any held End-of-RIB toward the peer, by bounded reason (deadline, replay_complete).",
            ),
            &["peer", "reason"],
        )
        .expect("valid metric definition");

        let selection_deferral_active = IntGaugeVec::new(
            Opts::new(
                "bgp_selection_deferral_active",
                "Whether a planned restart still holds an address family (1 = held). It ends once no peer blocks it and the pages of the last source are done, or at the selection-deferral deadline.",
            ),
            &["family"],
        )
        .expect("valid metric definition");

        let selection_deferral_waiters = IntGaugeVec::new(
            Opts::new(
                "bgp_selection_deferral_waiters",
                "Peers that a planned restart still waits for in an address family, for their End-of-RIB or for their answer to a route refresh.",
            ),
            &["family"],
        )
        .expect("valid metric definition");

        let selection_deferral_releases = IntCounterVec::new(
            Opts::new(
                "bgp_selection_deferral_releases_total",
                "RFC 4724 selection-deferral releases by address family and bounded reason.",
            ),
            &["family", "reason"],
        )
        .expect("valid metric definition");

        let selection_deferral_timeouts = IntCounterVec::new(
            Opts::new(
                "bgp_selection_deferral_timeouts_total",
                "RFC 4724 selection-deferral timer expirations by address family.",
            ),
            &["family"],
        )
        .expect("valid metric definition");

        let selection_deferral_ledger_overflows = IntCounterVec::new(
            Opts::new(
                "bgp_selection_deferral_ledger_overflows_total",
                "RFC 4724 selection-deferral families that exceeded the bounded identity ledger and required a complete release sweep.",
            ),
            &["family"],
        )
        .expect("valid metric definition");

        let rpki_vrp_count = IntGaugeVec::new(
            Opts::new(
                "bgp_rpki_vrps",
                "Number of RPKI VRP entries by address family identifier (ipv4 or ipv6)",
            ),
            &["afi"],
        )
        .expect("valid metric definition");

        let rpki_cache_records = IntGaugeVec::new(
            Opts::new(
                "bgp_rpki_cache_records",
                "Retained records from this cache before merging: distinct IPv4 or IPv6 VRPs or ASPA customer ASNs",
            ),
            &["cache", "kind"],
        )
        .expect("valid metric definition");

        let rpki_cache_record_drop = IntGaugeVec::new(
            Opts::new(
                "bgp_rpki_cache_record_drop",
                "Whether the retained record total is still more than 2% below its value before a large drop",
            ),
            &["cache"],
        )
        .expect("valid metric definition");

        let rpki_cache_effective_expire_seconds = IntGaugeVec::new(
            Opts::new(
                "bgp_rpki_cache_effective_expire_seconds",
                "Effective RTR expire interval per cache: the cache-advertised End of Data expire after the RFC 8210 two-day maximum and the configured max_expire_interval ceiling",
            ),
            &["cache"],
        )
        .expect("valid metric definition");

        let rpki_cache_end_of_data_ready = IntGaugeVec::new(
            Opts::new(
                "bgp_rpki_cache_end_of_data_ready",
                "Whether this cache has a retained contribution from an accepted, complete, validated RTR End of Data transaction (1 ready, 0 not ready); not connectivity, merged-table availability, or policy readiness",
            ),
            &["cache"],
        )
        .expect("valid metric definition");

        let rpki_cache_connected = IntGaugeVec::new(
            Opts::new(
                "bgp_rpki_cache_connected",
                "Whether an RTR session to this configured cache is currently established (1 connected, 0 not connected); not End-of-Data readiness: an ordinary disconnect retains the contribution until the effective expire, while a flush (fatal Error Report, corrupt data) drops it at once",
            ),
            &["cache"],
        )
        .expect("valid metric definition");

        let rpki_rtr_client_restarts = IntCounterVec::new(
            Opts::new(
                "bgp_rpki_rtr_client_restarts_total",
                "Times the RTR client of this configured cache panicked and restarted its session; each restart is handled as an ordinary session loss: the contribution is retained until the effective expire and the client reconnects after the retry interval with a Reset Query",
            ),
            &["cache"],
        )
        .expect("valid metric definition");

        let rpki_rtr_record_limit_refusals = IntCounterVec::new(
            Opts::new(
                "bgp_rpki_rtr_record_limit_refusals_total",
                "RTR refusals when retained records and pending transfers exceed a limit: per_cache (max_records_per_cache) or total (max_records_total). Applied updates count distinct VRPs and current ASPA providers per cache. The cache keeps its last accepted data and retries with a Reset Query",
            ),
            &["cache", "limit"],
        )
        .expect("valid metric definition");

        let rpki_cache_resync_pending = IntGaugeVec::new(
            Opts::new(
                "bgp_rpki_cache_resync_pending",
                "Whether the VRP manager is waiting for a full table from this configured cache after losing one of its updates to a recovered panic (1 waiting, 0 not); while 1 the cache's last applied VRPs and ASPAs stay in use, unrefreshed, until that data's own expiry, and its serial deltas are dropped",
            ),
            &["cache"],
        )
        .expect("valid metric definition");

        let rpki_task_restarts = IntCounterVec::new(
            Opts::new(
                "bgp_rpki_task_restarts_total",
                "Panics the RPKI VRP manager (vrp_manager) or the validation-table forwarder (vrp_forwarder) recovered from in place; BGP sessions are not affected and the validation tables in use are kept",
            ),
            &["task"],
        )
        .expect("valid metric definition");
        for task in RPKI_TASKS {
            rpki_task_restarts.with_label_values(&[task]);
        }

        let rpki_cache_end_of_data_accepted_at = Arc::new(Mutex::new(BTreeMap::new()));

        let aspa_records = IntGauge::new(
            "bgp_aspa_records",
            "Number of ASPA customer records in the merged table",
        )
        .expect("valid metric definition");

        let validation_import_refreshes = IntCounterVec::new(
            Opts::new(
                "bgp_validation_import_refreshes_total",
                "Validation-cache-triggered inbound Route Refresh work by dependency and bounded outcome.",
            ),
            &["dependency", "outcome"],
        )
        .expect("valid metric definition");

        let policy_dataset_refresh_errors = IntCounterVec::new(
            Opts::new(
                "bgp_policy_dataset_refresh_errors_total",
                "Policy dataset refresh failures by dataset; the prior snapshot keeps serving probes.",
            ),
            &["dataset"],
        )
        .expect("valid metric definition");

        let policy_eval_errors = IntCounterVec::new(
            Opts::new(
                "bgp_policy_eval_errors_total",
                "Policy evaluation errors (ADR-0103 Decision 4 fail-closed rail) \
                 by direction and error kind (the closed EvalErrorKind label set: \
                 absent-operand, absent-prepend-operand, fuel-exhausted, ...). \
                 Import and export count each failed evaluation once, even when \
                 an update group shares the result across clients. Condition \
                 counts a conditional-advertisement condition_policy candidate \
                 (ADR-0137) that is neither a match nor a miss. Per-chain counts \
                 and the failing policy/term are on `rbgp policy stats`, not labels.",
            ),
            &["direction", "kind"],
        )
        .expect("valid metric definition");
        for direction in ["import", "export", "condition"] {
            for kind in [
                "divide-by-zero",
                "remainder-by-zero",
                "absent-operand",
                "absent-prepend-operand",
                "unbound-local",
                "fuel-exhausted",
                "loop-limit-exceeded",
                "stray-loop-control",
                "prepend-limit-exceeded",
                "dataset-unpinned",
            ] {
                policy_eval_errors
                    .with_label_values(&[direction, kind])
                    .inc_by(0);
            }
        }

        let policy_generation_loaded_timestamp = IntGauge::new(
            "bgp_policy_generation_loaded_timestamp_seconds",
            "Unix time of the last accepted policy change (initial load, \
             SIGHUP reload, config transaction, or a successful runtime policy \
             catalog edit or rpol sync). A rejected change keeps the prior \
             generation live and does NOT advance this timestamp, so \
             `time() - <this>` is the age of the last policy the daemon \
             actually accepted.",
        )
        .expect("valid metric definition");

        let policy_dataset_loaded_timestamp = IntGaugeVec::new(
            Opts::new(
                "bgp_policy_dataset_loaded_timestamp_seconds",
                "Unix time the named external policy dataset last swapped in a \
                 loaded generation (initial load or refresh). A failed refresh \
                 keeps the prior snapshot serving and does NOT advance this \
                 timestamp.",
            ),
            &["dataset"],
        )
        .expect("valid metric definition");

        let conditional_advertisement_condition = IntGaugeVec::new(
            Opts::new(
                "bgp_conditional_advertisement_condition",
                "Observed condition of a conditional advertisement (ADR-0137) as a \
                 state set: one series per state (present, absent, unknown); the \
                 current state's series is 1 and the others are 0.",
            ),
            &["name", "state"],
        )
        .expect("valid metric definition");

        let conditional_advertisement_permitted = IntGaugeVec::new(
            Opts::new(
                "bgp_conditional_advertisement_permitted",
                "Applied gate of a conditional advertisement (ADR-0137): 1 when its \
                 controlled routes may be advertised, 0 when suppressed or pending.",
            ),
            &["name", "advertise_if"],
        )
        .expect("valid metric definition");

        let conditional_advertisement_transitions = IntCounterVec::new(
            Opts::new(
                "bgp_conditional_advertisement_transitions_total",
                "Changes to the applied state of a conditional advertisement (ADR-0137).",
            ),
            &["name"],
        )
        .expect("valid metric definition");

        let route_refresh_in_progress = PeerGaugeVec::new(
            Opts::new(
                "bgp_route_refresh_in_progress",
                "Active inbound Enhanced Route Refresh windows by peer and AFI/SAFI (1 = active, 0 = inactive).",
            ),
            &["peer", "family"],
        )
        .expect("valid metric definition");

        let route_refresh_stale_entries = PeerGaugeVec::new(
            Opts::new(
                "bgp_route_refresh_stale_entries",
                "Routes still awaiting replacement during an inbound Enhanced Route Refresh window by peer and AFI/SAFI.",
            ),
            &["peer", "family"],
        )
        .expect("valid metric definition");

        let evpn_local_originations = IntCounterVec::new(
            Opts::new(
                "evpn_local_originations_total",
                "Successful locally-originated EVPN Type 2 route actions by action (inject, withdraw)",
            ),
            &["action"],
        )
        .expect("valid metric definition");

        let evpn_local_origination_errors = IntCounterVec::new(
            Opts::new(
                "evpn_local_origination_errors_total",
                "Failed locally-originated EVPN Type 2 route actions by action (inject, withdraw)",
            ),
            &["action"],
        )
        .expect("valid metric definition");

        let evpn_local_observations_dropped = IntCounterVec::new(
            Opts::new(
                "evpn_local_observations_dropped_total",
                "Kernel local-MAC observations dropped before reaching the EVPN originator by reason",
            ),
            &["reason"],
        )
        .expect("valid metric definition");

        let evpn_duplicate_ip_moves = IntCounterVec::new(
            Opts::new(
                "evpn_duplicate_ip_moves_total",
                "EVPN conflicting IP ownership observations by VNI",
            ),
            &["vni"],
        )
        .expect("valid metric definition");
        let evpn_duplicate_ip_threshold_exceeded = IntCounterVec::new(
            Opts::new(
                "evpn_duplicate_ip_threshold_exceeded_total",
                "EVPN detect-only duplicate-IP M/N threshold crossings by VNI",
            ),
            &["vni"],
        )
        .expect("valid metric definition");

        let evpn_duplicate_mac_moves = IntCounterVec::new(
            Opts::new(
                "evpn_duplicate_mac_moves_total",
                "EVPN MAC mobility contention events detected by VNI and MAC. At most 256 MACs have their own label value; the others share _other.",
            ),
            &["vni", "mac"],
        )
        .expect("valid metric definition");

        let evpn_duplicate_mac_first_move_timestamp = IntGaugeVec::new(
            Opts::new(
                "evpn_duplicate_mac_first_move_timestamp_seconds",
                "Unix timestamp of the first EVPN MAC mobility contention event observed for a VNI and MAC",
            ),
            &["vni", "mac"],
        )
        .expect("valid metric definition");

        let evpn_duplicate_mac_threshold_exceeded = IntCounterVec::new(
            Opts::new(
                "evpn_duplicate_mac_threshold_exceeded_total",
                "EVPN duplicate-MAC M/N threshold crossings by VNI, MAC, and configured action",
            ),
            &["vni", "mac", "action"],
        )
        .expect("valid metric definition");

        let evpn_duplicate_mac_quarantine_active = IntGaugeVec::new(
            Opts::new(
                "evpn_duplicate_mac_quarantine_active",
                "1 while local Type 2 origination is suppressed for an EVPN duplicate-MAC key; 0 after recovery. mac=_other holds the number of suppressed MACs without their own label value.",
            ),
            &["vni", "mac"],
        )
        .expect("valid metric definition");

        let evpn_df_role = IntGaugeVec::new(
            Opts::new(
                "evpn_df_role",
                "EVPN Designated Forwarder role per (ESI, VNI, role): 1 indicates the active role for the local PE, 0 indicates inactive. While the (esi, vni) is present, two label combinations exist — role=df and role=nondf — exactly one of which is 1.",
            ),
            &["esi", "vni", "role"],
        )
        .expect("valid metric definition");

        let evpn_es_ac_gate = IntGaugeVec::new(
            Opts::new(
                "evpn_es_ac_gate",
                "Single-active EVPN attachment-circuit gate state per (ESI, state): 1 indicates the current state of the bound AC port gate. States: blocked (non-DF for every member VNI or drained; whole port disabled), forwarding (DF; port forwarding), mixed-roles (RFC 8584 service carving split the DF roles across member VNIs — the port stays forwarding and only BUM flood flags enforce; partial enforcement). Rows exist only for single-active segments with an interface binding.",
            ),
            &["esi", "state"],
        )
        .expect("valid metric definition");

        let evpn_es_auto_esi_state = IntGaugeVec::new(
            Opts::new(
                "evpn_es_auto_esi_state",
                "Readiness of each esi = \"auto-lacp\" Ethernet Segment as a state set \
                 per (interface, state): the current state's series is 1 and the others \
                 are 0. state=ready means the segment originates under the RFC 7432 type 1 \
                 ESI derived from the bond's LACP partner; every other state is the \
                 not-ready reason (not_found, not_bond, not_lacp_mode, down, \
                 no_active_aggregator, no_partner, netlink_error, esi_collision), \
                 for which the segment originates nothing, or \
                 reconverge_failed: applying the round failed and is retried, and the \
                 previous ESI binding and its routes may still be originated. \
                 interface is the configured bond name. Series are removed when the \
                 segment leaves the config.",
            ),
            &["interface", "state"],
        )
        .expect("valid metric definition");

        let evpn_es_core_isolation_state = IntGaugeVec::new(
            Opts::new(
                "evpn_es_core_isolation_state",
                "ADR-0140 core-isolation hold of each bound Ethernet Segment as a state \
                 set per (interface, state): the current state's series is 1 and the \
                 others are 0. released: no hold. startup_hold: the boot hold keeps the \
                 CE-facing members administratively down. isolated: the PE is \
                 core-isolated and holds them down. recovering: the core is back and \
                 the hold waits for EVPN sync and the settle time. backstop_released: \
                 the backstop released the hold before EVPN synced. suppressed_no_peer: \
                 isolation did not hold the segment because it had no remote ES peer. \
                 overridden: another writer raised a held member. ownership_ambiguous: \
                 a receipt entry no longer matches its link, which is left down. \
                 uplink_overlap: an uplink is, is enslaved under, or is stacked on this \
                 binding and is excluded from the signal. action_failed: an admin-state write or \
                 receipt publication failed. disabled: [evpn_core_isolation] is off. \
                 interface is the bound link name. Series are removed when the binding \
                 leaves the config, except that an interface whose release is still \
                 failing keeps its action_failed or ownership_ambiguous series until \
                 nothing it owns is left down.",
            ),
            &["interface", "state"],
        )
        .expect("valid metric definition");

        let evpn_core_isolated = IntGaugeVec::new(
            Opts::new(
                "evpn_core_isolated",
                "ADR-0140 core-isolation signal, 1 when it holds: signal=sessions has \
                 no Established and no GR/LLGR-stale L2VPN/EVPN session; signal=uplinks \
                 has every configured uplink (after excluding links under a bound \
                 interface) without carrier. The PE is core-isolated when either is 1.",
            ),
            &["signal"],
        )
        .expect("valid metric definition");

        let evpn_df_role_changes = IntCounterVec::new(
            Opts::new(
                "evpn_df_role_changes_total",
                "EVPN Designated Forwarder role transitions per (ESI, VNI). Bumps every time the local PE flips between DF and NonDF for that (ESI, VNI). Useful for spotting unstable elections.",
            ),
            &["esi", "vni"],
        )
        .expect("valid metric definition");

        let evpn_es_drained = IntGaugeVec::new(
            Opts::new(
                "evpn_es_drained",
                "EVPN Ethernet Segment drain reasons per (ESI, reason): 1 while that \
                 drain reason is held, 0 after it is released (ADR-0085 decision 2). \
                 reason=operator is the SetEthernetSegmentDrain RPC; reason=link is the \
                 interface-binding carrier drain. The segment is drained while ANY \
                 reason is 1. Series are removed when the ESI leaves the config.",
            ),
            &["esi", "reason"],
        )
        .expect("valid metric definition");

        let evpn_ip_vrf_observed_routes = IntGaugeVec::new(
            Opts::new(
                "evpn_ip_vrf_observed_routes",
                "Kernel routes currently observed in each configured EVPN IP-VRF \
                 `table_id` that survive the Gate 9 slice 6a classifier (eligible for \
                 Type 5 origination). Label `vrf` is the live operator-facing IP-VRF \
                 name; the series is removed when the IP-VRF leaves the config.",
            ),
            &["vrf"],
        )
        .expect("valid metric definition");

        let evpn_ip_vrf_observed_routes_filtered = IntCounterVec::new(
            Opts::new(
                "evpn_ip_vrf_observed_routes_filtered_total",
                "Kernel routes filtered by the EVPN IP-VRF observation classifier \
                 (Gate 9 slice 6a), per VRF and drop reason. `reason` ∈ \
                 {installed_by_routing_daemon, output_device_is_l3vxlan, \
                 non_forwardable_type, link_local_or_multicast, malformed}.",
            ),
            &["vrf", "reason"],
        )
        .expect("valid metric definition");

        let evpn_l2_remote_route_drops = IntGaugeVec::new(
            Opts::new(
                "evpn_l2_remote_route_drops",
                "Current remote EVPN Type 1 EAD-per-EVI, Type 2 and Type 3 IMET \
                 routes that select a local L2VNI (by VNI and route target, or a \
                 VLAN-aware bundle member by route target and Ethernet Tag) but are \
                 skipped at VTEP projection, by local VNI and bounded reason \
                 (ethernet_tag_mismatch, vni_mismatch, multihoming_unsupported). The \
                 routes stay in Adj-RIB-In and are still reflected.",
            ),
            &["vni", "reason"],
        )
        .expect("valid metric definition");

        let evpn_current_apply_failures = IntGaugeVec::new(
            Opts::new(
                "evpn_current_apply_failures",
                "Still-current Linux EVPN apply failures: L2 operations, including suppressed and backoff-deferred ones, and L3 writes that the kernel refuses (kind 'l3', by L3VNI). VNI is 'unscoped' for bridge-port and managed-netdev operations.",
            ),
            &["vni", "kind", "class"],
        )
        .expect("valid metric definition");

        let evpn_ip_vrf_origination_suppressed = IntCounterVec::new(
            Opts::new(
                "evpn_ip_vrf_origination_suppressed_total",
                "EVPN Type 5 origination candidates suppressed (Gate 9 slice 6b), \
                 per VRF and reason. `reason` ∈ {not_ready, family_mismatch, \
                 invalid_overlay_index}. The `not_ready` arm bumps once per pending \
                 observation each reconcile pass while the VRF is NotReady so the \
                 operator can see why a route is not on the wire.",
            ),
            &["vrf", "reason"],
        )
        .expect("valid metric definition");

        let evpn_ip_vrf_originated_routes = IntGaugeVec::new(
            Opts::new(
                "evpn_ip_vrf_originated_routes",
                "Locally-originated EVPN Type 5 routes currently advertised from \
                 each IP-VRF (Gate 9 slice 6b). Matches the L3 originator's \
                 in-flight set after each reconcile pass — same value as the \
                 gRPC `IpVrfState.originated_routes_count` field.",
            ),
            &["vrf"],
        )
        .expect("valid metric definition");

        let evpn_ip_vrf_installed_routes = IntGaugeVec::new(
            Opts::new(
                "evpn_ip_vrf_installed_routes",
                "Remote EVPN Type 5 routes currently installed in each IP-VRF's \
                 kernel route table (Gate 9 slice 6c). Updated on every reconcile \
                 pass from the L3 reconciler's owned-set bookkeeping; label `vrf` is \
                 the live operator name and the series is removed when the IP-VRF \
                 leaves the config.",
            ),
            &["vrf"],
        )
        .expect("valid metric definition");

        let evpn_ip_vrf_remote_prefix_drops = IntGaugeVec::new(
            Opts::new(
                "evpn_ip_vrf_remote_prefix_drops",
                "Current remote EVPN Type 5 projection drops by IP-VRF and bounded \
                 reason. Reasons include overlay-index recursive-resolution failures, \
                 RT misses, missing Router MAC, self-originated rows, and L3VNI \
                 mismatches. The special vrf label `_unscoped` covers drops that \
                 happen before the route can be tied to a configured IP-VRF.",
            ),
            &["vrf", "reason"],
        )
        .expect("valid metric definition");

        let evpn_managed_netdev_state = IntGaugeVec::new(
            Opts::new(
                "evpn_managed_netdev_state",
                "ADR-0091 managed EVPN netdev state gauge. Exactly one state label \
                 is 1 for each current (class, name, desired) tuple; stale tuples \
                 are removed when they leave the dataplane report. Detailed reason \
                 text is exposed via ListManagedNetdevs/rbgp, not as a Prometheus \
                 label, to keep cardinality bounded.",
            ),
            &["class", "name", "desired", "state"],
        )
        .expect("valid metric definition");

        let evpn_fdb_nhg_drift_members_repaired = IntCounter::new(
            "evpn_fdb_nhg_drift_members_repaired_total",
            "FDB-NHG per-VTEP member nexthops repaired by ADR-0059 drift recovery.",
        )
        .expect("valid metric definition");

        let evpn_fdb_nhg_drift_groups_replaced = IntCounter::new(
            "evpn_fdb_nhg_drift_groups_replaced_total",
            "FDB nexthop groups re-created or replaced by ADR-0059 drift recovery.",
        )
        .expect("valid metric definition");

        let evpn_fdb_nhg_drift_l3_fdb_repaired = IntCounter::new(
            "evpn_fdb_nhg_drift_l3_fdb_repaired_total",
            "L3VXLAN Router-MAC FDB rows (group-backed or single-destination) repaired after kernel drift.",
        )
        .expect("valid metric definition");

        let evpn_fdb_nhg_orphans_cleaned = IntCounter::new(
            "evpn_fdb_nhg_orphans_cleaned_total",
            "Adopted / unreferenced rustbgpd-tagged FDB nexthops cleaned up by ADR-0059 GC.",
        )
        .expect("valid metric definition");

        let evpn_fdb_nhg_drift_disabled = IntCounter::new(
            "evpn_fdb_nhg_drift_disabled_total",
            "Permanent drift-dump failures that disabled ADR-0059 FDB-NHG drift recovery for this daemon instance.",
        )
        .expect("valid metric definition");

        let evpn_fdb_nhg_census_deferred = IntCounter::new(
            "evpn_fdb_nhg_census_deferred_total",
            "Nexthop reference checks that failed or timed out; cleanup was put off.",
        )
        .expect("valid metric definition");

        let evpn_fdb_nhg_pending_deletes = IntGaugeVec::new(
            Opts::new(
                "evpn_fdb_nhg_pending_deletes",
                "Retired FDB nexthop IDs waiting for garbage collection, by layer (l2, l3) and reason (held_by_reference, delete_failed, pending).",
            ),
            &["layer", "reason"],
        )
        .expect("valid metric definition");

        let evpn_fdb_single_dst_adopted = IntCounter::new(
            "evpn_fdb_single_dst_adopted_total",
            "Single-dst extern_learn FDB rows adopted at startup from a previous daemon lifetime (ADR-0079).",
        )
        .expect("valid metric definition");

        let evpn_fdb_single_dst_reaped = IntCounter::new(
            "evpn_fdb_single_dst_reaped_total",
            "Adopted single-dst FDB rows reaped after the ADR-0079 deferral because no EVPN route re-claimed them.",
        )
        .expect("valid metric definition");

        let evpn_l3_route_adopted = IntCounter::new(
            "evpn_l3_route_adopted_total",
            "Proto-bgp onlink routes in configured IP-VRF tables adopted from a previous daemon lifetime (ADR-0079).",
        )
        .expect("valid metric definition");

        let evpn_l3_route_reaped = IntCounter::new(
            "evpn_l3_route_reaped_total",
            "Adopted IP-VRF routes reaped after the ADR-0079 deferral because no Type 5 re-claimed them.",
        )
        .expect("valid metric definition");

        let evpn_l3_neighbor_adopted = IntCounter::new(
            "evpn_l3_neighbor_adopted_total",
            "Permanent extern_learn L3 neighbors on managed L3VXLAN devices adopted from a previous daemon lifetime (ADR-0079).",
        )
        .expect("valid metric definition");

        let evpn_l3_neighbor_reaped = IntCounter::new(
            "evpn_l3_neighbor_reaped_total",
            "Adopted L3 neighbors reaped after the ADR-0079 deferral because no Type 5 re-claimed them.",
        )
        .expect("valid metric definition");

        let evpn_l3vxlan_fdb_adopted = IntCounter::new(
            "evpn_l3vxlan_fdb_adopted_total",
            "Extern_learn L3VXLAN FDB rows adopted from a previous daemon lifetime (ADR-0079).",
        )
        .expect("valid metric definition");

        let evpn_l3vxlan_fdb_reaped = IntCounter::new(
            "evpn_l3vxlan_fdb_reaped_total",
            "Adopted L3VXLAN FDB rows reaped after the ADR-0079 deferral because no Type 5 re-claimed them.",
        )
        .expect("valid metric definition");

        let evpn_single_active_backup_swaps = IntCounter::new(
            "evpn_single_active_backup_swaps_total",
            "Single-active FDB nexthop groups atomically swapped to the backup PE on \
             EAD-per-ES mass-withdraw (ADR-0083: one NLM_F_REPLACE retargets every \
             MAC behind the group; rows untouched).",
        )
        .expect("valid metric definition");

        let evpn_single_active_teardowns = IntCounter::new(
            "evpn_single_active_teardowns_total",
            "Single-active FDB nexthop groups torn down with their MAC rows (ADR-0083 \
             ordered teardown: rows removed before the group, standby GC'd with the \
             intent). Covers the no-survivor mass-withdraw flush and the \
             degrade-to-single-dst conversion.",
        )
        .expect("valid metric definition");

        let evpn_foreign_replaces_blocked = IntCounter::new(
            "evpn_foreign_replaces_blocked_total",
            "EVPN dataplane installs/replaces withheld because an exact-key foreign kernel row exists (fail-closed).",
        )
        .expect("valid metric definition");

        let evpn_foreign_deletes_skipped = IntCounter::new(
            "evpn_foreign_deletes_skipped_total",
            "EVPN dataplane deletes skipped during withdrawal/NotReady/shutdown because the live kernel row is no longer rustbgpd's.",
        )
        .expect("valid metric definition");

        let evpn_foreign_owned_relinquished = IntCounter::new(
            "evpn_foreign_owned_relinquished_total",
            "EVPN dataplane owned keys relinquished after a live snapshot showed a foreign writer replaced the row.",
        )
        .expect("valid metric definition");

        let evpn_foreign_nhid_range_conflicts = IntCounter::new(
            "evpn_foreign_nhid_range_conflicts_total",
            "Foreign kernel nexthop objects found inside a rustbgpd-reserved NHID range (shape conflict; fail-closed quarantine). Counted once per conflicting ID.",
        )
        .expect("valid metric definition");

        let evpn_single_active_backup_active = IntGauge::new(
            "evpn_single_active_backup_active",
            "Number of (VNI, ESI, EthernetTag) single-active groups currently retargeted at \
             their backup PE (the ADR-0083 post-failover window: the origin VTEP \
             withdrew its EAD-per-ES, eligible survivors remain, and the new active \
             PE has not yet re-advertised the MACs). Non-zero values are expected \
             during failover; retargeted traffic drops at the backup egress until \
             the segment's DF re-election unblocks its AC.",
        )
        .expect("valid metric definition");

        let evpn_runtime_decomposed_fail_stops = IntCounter::new(
            "evpn_runtime_decomposed_fail_stops_total",
            "Mid-sequence failures of a #268-decomposed EVPN runtime apply that pinned \
             the coordinator (mutation_state=Failed). Fail-stop: earlier decomposed \
             generations stay committed; the operator must fix the candidate and \
             re-SIGHUP / re-apply to converge the remainder.",
        )
        .expect("valid metric definition");

        let bmp_source_drops = PeerCounterVec::new(
            Opts::new(
                "bmp_source_drops_total",
                "Per-peer BMP events or periodic reports dropped before BmpManager by reason \
                 (channel_full, channel_closed, state_query_timeout, no_stats_available, encode_error, \
                 batch_over_limit, rib_in_post_channel_full, rib_in_post_channel_closed)",
            ),
            &["peer", "reason"],
        )
        .expect("valid metric definition");

        let bmp_loc_rib_source_drops = IntCounterVec::new(
            Opts::new(
                "bmp_loc_rib_source_drops_total",
                "RFC 9069 Loc-RIB source losses by event (route_monitoring, stats) and reason (channel_full, channel_closed, encode_error); an unencodable announcement is replaced by a withdrawal",
            ),
            &["event", "reason"],
        )
        .expect("valid metric definition");
        for event in ["route_monitoring", "stats"] {
            for reason in ["channel_full", "channel_closed"] {
                bmp_loc_rib_source_drops
                    .with_label_values(&[event, reason])
                    .inc_by(0);
            }
        }
        bmp_loc_rib_source_drops
            .with_label_values(&["route_monitoring", "encode_error"])
            .inc_by(0);

        let bmp_collector_drops = IntCounterVec::new(
            Opts::new(
                "bmp_collector_drops_total",
                "BMP per-collector failures by phase (fan_out, loc_rib_dump, rib_in_post_dump) and bounded channel/buffer/request/reply reason; fan_out channel failures automatically reset that collector generation",
            ),
            &["collector", "phase", "reason"],
        )
        .expect("valid metric definition");

        let bmp_collector_connected = IntGaugeVec::new(
            Opts::new(
                "bmp_collector_connected",
                "Whether the BMP collector connection is established (1 connected, 0 not connected); present from startup for each configured collector and removed when a live change removes it",
            ),
            &["collector"],
        )
        .expect("valid metric definition");

        let bmp_replay_attempts = IntCounterVec::new(
            Opts::new(
                "bmp_replay_attempts_total",
                "Peer Up cache replay attempts on initial BMP collector connections and reconnects, including empty caches",
            ),
            &["collector"],
        )
        .expect("valid metric definition");

        let bmp_control_event_drops = IntCounterVec::new(
            Opts::new(
                "bmp_control_event_drops_total",
                "BMP control events (collector_connected, collector_bootstrap_complete, collector_disconnected) that failed to reach the manager, by bounded channel failure reason",
            ),
            &["collector", "kind", "reason"],
        )
        .expect("valid metric definition");

        let bmp_loc_rib_dump_live_buffer_depth = IntGaugeVec::new(
            Opts::new(
                "bmp_loc_rib_dump_live_buffer_depth",
                "Current live Loc-RIB rows buffered behind collector bootstrap or dump",
            ),
            &["collector"],
        )
        .expect("valid metric definition");
        let bmp_loc_rib_dump_live_buffer_high_watermark = IntGaugeVec::new(
            Opts::new(
                "bmp_loc_rib_dump_live_buffer_high_watermark",
                "Highest live Loc-RIB buffer depth observed in the current collector generation",
            ),
            &["collector"],
        )
        .expect("valid metric definition");

        let bmp_switch_pending = IntGauge::new(
            "bmp_switch_pending",
            "1 while an accepted live BMP collector change is still being applied; 0 once the newest configuration is applied, including from startup.",
        )
        .expect("valid metric definition");

        // ── MRT dump export ──────────────────────────────────────
        let mrt_dump_interval_seconds = IntGauge::new(
            "mrt_dump_interval_seconds",
            "Configured seconds between periodic MRT TABLE_DUMP_V2 dumps \
             ([mrt] dump_interval); 0 when [mrt] is not configured.",
        )
        .expect("valid metric definition");
        let mrt_last_dump_success_timestamp = IntGauge::new(
            "mrt_last_dump_success_timestamp_seconds",
            "Unix time the last MRT dump (periodic or on-demand) was written \
             and published successfully. 0 until the first success after \
             start; a failed dump does NOT advance it, so `time() - <this>` \
             is the age of the newest dump file.",
        )
        .expect("valid metric definition");
        let mrt_last_dump_duration_milliseconds = IntGauge::new(
            "mrt_last_dump_duration_milliseconds",
            "Wall-clock duration of the last successful MRT dump from trigger \
             to published file (RIB snapshot, encode, write, rename).",
        )
        .expect("valid metric definition");
        let mrt_dump_bytes_written = IntCounter::new(
            "mrt_dump_bytes_written_total",
            "Bytes of MRT dump files published on disk (post-compression).",
        )
        .expect("valid metric definition");
        let mrt_dump_failures = IntCounterVec::new(
            Opts::new(
                "mrt_dump_failures_total",
                "MRT dumps that failed, by bounded stage (preflight, snapshot, \
                 encode, write). Caller-canceled on-demand dumps are not \
                 counted.",
            ),
            &["stage"],
        )
        .expect("valid metric definition");

        registry
            .register(Box::new(state_transitions.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(SessionNotificationDepthCollector::new(
                Arc::clone(&session_notification_outstanding_value),
                Arc::clone(&session_notification_outstanding_high_watermark_value),
            )))
            .expect("metric not already registered");
        registry
            .register(Box::new(session_flaps.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(session_established.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(peer_admin_enabled.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(max_prefix_latched.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(session_crash_latched.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(session_task_crashes.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(peer_session_established.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(peer_session_state.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(peer_info.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(session_down.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(bfd_session_up.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(bfd_session_flaps_total.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(bfd_transmit_drops_total.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(gnmi_dialout_connected.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(gnmi_dialout_resync_total.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(gnmi_dialout_queue_depth.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(gnmi_dialout_last_publish_timestamp.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(stale_timer_events.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(dynamic_neighbor_slots_used.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(dynamic_neighbor_slots_limit.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(dynamic_neighbor_slots_headroom.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(dynamic_neighbor_retained_until.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(inbound_connections_dropped.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(unnumbered_address_changes.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(unnumbered_ra_conflicts.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(unnumbered_ra_dropped.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(unnumbered_peer_address_info.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(unnumbered_ra_socket_open_failures.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(bmp_identity_conflicts.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(bmp_identity_excluded_neighbors.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(notifications_sent.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(notifications_received.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(messages_sent.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(messages_received.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(rib_prefixes.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(rib_adj_out_prefixes.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(rib_loc_prefixes.clone()))
            .expect("metric not already registered");
        // VPN FlowSpec is published only once a rule changes;
        // materialize both zeros so the families are visible from startup.
        for family in ["l3vpn_ipv4_flowspec", "l3vpn_ipv6_flowspec"] {
            rib_loc_prefixes.with_label_values(&[family]).set(0);
        }
        registry
            .register(Box::new(peer_outbound_queue_depth.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(peer_outbound_writer_bytes.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(outbound_writer_bytes.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(peer_slow.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(bmp_stream_diverged.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(rejected_routes_retained.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(import_retained_routes.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(rejected_route_retention_evictions.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(import_explain_cache_evictions.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(rfc8212_missing_import_policy.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(rfc8212_missing_export_policy.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(rib_attr_intern_global_size.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(LIVE_EXPORT_ATTR_SETS.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(injection_lease_expiries.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(injection_leases.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(route_event_history_depth.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(route_event_history_capacity.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(orr_spf_runs_total.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(orr_topology_nodes.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(orr_topology_links.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(orr_unresolved_vantages.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(orr_input_objects.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(event_stream_lagged.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(event_stream_subscribers.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(session_event_source_dropped.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(session_event_history_evicted.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(grpc_authz_decisions.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(grpc_request_duration_seconds.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(grpc_requests_in_flight.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(grpc_tls_handshake_failures.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(grpc_credential_reloads.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(sighup_reload_outcomes.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(sighup_signals_coalesced.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(config_transaction_lifecycle.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(max_prefix_usage.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(max_prefix_limit.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(max_prefix_headroom.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(max_prefix_exceeded.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(max_prefix_blocking.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(max_prefix_blocked.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(max_prefix_warning.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(add_path_receive_limit_attempts.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(outbound_prefix_usage.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(outbound_prefix_limit.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(outbound_prefix_headroom.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(outbound_prefix_blocking.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(outbound_prefix_blocked.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(orf_capacity_rejections.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(outbound_route_drops.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(outbound_eor_deferrals.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(outbound_commit_refusals.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(inbound_rib_backpressure.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(hold_timer_rearmed_pending_input.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(send_hold_expirations.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(rib_outbound_registered_peers.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(rib_outbound_registration_replaced.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(rib_stale_peer_down_ignored.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(rib_stale_session_message_ignored.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(rib_outbound_registration_failover.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(rib_dirty_resync.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(OwingFallbacks {
                descriptor: rib_outbound_owing_fallback,
                sources: owing_sources,
            }))
            .expect("metric not already registered");
        registry
            .register(Box::new(rib_outbound_owing_flips.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(rib_outbound_eviction_recovery_seconds.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(rib_outbound_owed_drain_step_seconds.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(rib_ingest_channel_depth.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(rib_outbound_dirty_peers.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(rib_outbound_credit_rows.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(rib_outbound_credit_units.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(rib_outbound_operations_live.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(rib_outbound_dirty_oldest_seconds.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(rib_outbound_registration_pending_peers.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(
                rib_outbound_registration_pending_oldest_seconds.clone(),
            ))
            .expect("metric not already registered");
        registry
            .register(Box::new(rib_policy_transition_in_progress.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(
                rib_policy_transition_last_duration_milliseconds.clone(),
            ))
            .expect("metric not already registered");
        registry
            .register(Box::new(
                rib_policy_transition_actor_poll_duration_seconds.clone(),
            ))
            .expect("metric not already registered");
        registry
            .register(Box::new(rib_policy_transition_outcomes.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(readiness_probe_failures.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(systemd_watchdog_pings_skipped.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(rib_stalled.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(LOG_LINES_DROPPED.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(management_server_crashes.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(
                rib_outbound_prefix_limit_actor_duration_seconds.clone(),
            ))
            .expect("metric not already registered");
        registry
            .register(Box::new(rib_route_refresh_actor_duration_seconds.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(rib_actor_work_duration_seconds.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(rib_actor_turn_duration_seconds.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(rib_readiness_query_wait_seconds.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(peer_manager_operator_query_wait_seconds.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(update_groups.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(update_group_members.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(peer_update_group.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(update_group_regroups.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(update_group_fallback_peers.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(update_group_residue_entries.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(update_group_recovery_entries.clone()))
            .expect("register update group recovery entries");
        registry
            .register(Box::new(update_group_recovery_bytes.clone()))
            .expect("register update group recovery bytes");
        registry
            .register(Box::new(update_group_recovery_peak_bytes.clone()))
            .expect("register update group recovery peak bytes");
        registry
            .register(Box::new(update_group_recovery_fallback.clone()))
            .expect("register update group recovery fallback");
        registry
            .register(Box::new(rib_paced_fallback.clone()))
            .expect("register rib paced fallback");
        registry
            .register(Box::new(rib_inbound_overtake.clone()))
            .expect("register rib inbound overtake");
        registry
            .register(Box::new(update_group_recovery_limit_bytes.clone()))
            .expect("register update group recovery limits");
        registry
            .register(Box::new(update_group_runner_up_entries.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(update_group_interned_chains.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(update_group_keys.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(exact_export_rejections.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(export_family_suppressed.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(blackhole_discard_installed.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(blackhole_discard_withdrawn.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(blackhole_discard_adopted.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(blackhole_discard_reaped.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(blackhole_discard_rejected.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(blackhole_discard_kernel_failures.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(blackhole_discard_active.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(fib_routes_installed.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(fib_routes_withdrawn.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(fib_routes_rejected.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(fib_routes_unresolved.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(fib_next_hop_lookup_failing.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(fib_kernel_failures.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(fib_owned_state_persist_failures.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(fib_consecutive_planning_failures.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(dataplane_reconcile_planning_failures.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(kernel_route_notify_dropped.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(kernel_route_notify_subscription_failures.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(netlink_subscription_overruns.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(as_path_loop_detected.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(rr_loop_detected.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(bgpls_nlri_discarded.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(vpn_flowspec_nlri_discarded.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(path_attribute_discarded.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(evpn_nlri_discarded.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(evpn_nlri_discarded_by_type.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(evpn_recovery_provenance_exhausted.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(update_malformed.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(update_malformed_causes.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(otc_routes_blocked.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(next_hop_ownership_blocked.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(role_mismatch.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(policy_routes.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(gr_active_peers.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(gr_stale_routes.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(gr_timer_expired.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(gr_eor_grace_released.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(selection_deferral_active.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(selection_deferral_waiters.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(selection_deferral_releases.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(selection_deferral_timeouts.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(selection_deferral_ledger_overflows.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(rpki_vrp_count.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(rpki_cache_records.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(rpki_cache_record_drop.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(rpki_cache_effective_expire_seconds.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(rpki_cache_end_of_data_ready.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(rpki_cache_connected.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(rpki_rtr_client_restarts.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(rpki_rtr_record_limit_refusals.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(rpki_cache_resync_pending.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(rpki_task_restarts.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(RpkiCacheEndOfDataAgeCollector::new(Arc::clone(
                &rpki_cache_end_of_data_accepted_at,
            ))))
            .expect("metric not already registered");
        registry
            .register(Box::new(aspa_records.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(validation_import_refreshes.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(policy_dataset_refresh_errors.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(policy_eval_errors.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(policy_generation_loaded_timestamp.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(policy_dataset_loaded_timestamp.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(conditional_advertisement_condition.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(conditional_advertisement_permitted.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(conditional_advertisement_transitions.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(route_refresh_in_progress.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(route_refresh_stale_entries.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(evpn_local_originations.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(evpn_local_origination_errors.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(evpn_local_observations_dropped.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(evpn_duplicate_ip_moves.clone()))
            .expect("register metric");
        registry
            .register(Box::new(evpn_duplicate_ip_threshold_exceeded.clone()))
            .expect("register metric");
        registry
            .register(Box::new(evpn_duplicate_mac_moves.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(evpn_duplicate_mac_first_move_timestamp.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(evpn_duplicate_mac_threshold_exceeded.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(evpn_duplicate_mac_quarantine_active.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(evpn_df_role.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(evpn_es_ac_gate.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(evpn_es_auto_esi_state.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(evpn_es_core_isolation_state.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(evpn_core_isolated.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(evpn_df_role_changes.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(evpn_es_drained.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(evpn_ip_vrf_observed_routes.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(evpn_ip_vrf_observed_routes_filtered.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(evpn_ip_vrf_origination_suppressed.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(evpn_ip_vrf_originated_routes.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(evpn_ip_vrf_installed_routes.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(evpn_ip_vrf_remote_prefix_drops.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(evpn_l2_remote_route_drops.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(evpn_current_apply_failures.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(evpn_managed_netdev_state.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(evpn_fdb_nhg_drift_members_repaired.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(evpn_fdb_nhg_drift_groups_replaced.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(evpn_fdb_nhg_drift_l3_fdb_repaired.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(evpn_fdb_nhg_orphans_cleaned.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(evpn_fdb_nhg_drift_disabled.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(evpn_fdb_nhg_census_deferred.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(evpn_fdb_nhg_pending_deletes.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(evpn_fdb_single_dst_adopted.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(evpn_fdb_single_dst_reaped.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(evpn_l3_route_adopted.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(evpn_l3_route_reaped.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(evpn_l3_neighbor_adopted.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(evpn_l3_neighbor_reaped.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(evpn_l3vxlan_fdb_adopted.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(evpn_l3vxlan_fdb_reaped.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(evpn_single_active_backup_swaps.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(evpn_single_active_teardowns.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(evpn_foreign_replaces_blocked.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(evpn_foreign_deletes_skipped.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(evpn_foreign_owned_relinquished.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(evpn_foreign_nhid_range_conflicts.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(evpn_single_active_backup_active.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(evpn_runtime_decomposed_fail_stops.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(bmp_source_drops.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(bmp_loc_rib_source_drops.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(bmp_collector_drops.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(bmp_collector_connected.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(bmp_replay_attempts.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(bmp_control_event_drops.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(bmp_loc_rib_dump_live_buffer_depth.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(
                bmp_loc_rib_dump_live_buffer_high_watermark.clone(),
            ))
            .expect("metric not already registered");
        registry
            .register(Box::new(bmp_switch_pending.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(mrt_dump_interval_seconds.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(mrt_last_dump_success_timestamp.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(mrt_last_dump_duration_milliseconds.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(mrt_dump_bytes_written.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(mrt_dump_failures.clone()))
            .expect("metric not already registered");

        #[cfg(feature = "jemalloc")]
        registry
            .register(Box::new(jemalloc_stats::JemallocCollector::new()))
            .expect("metric not already registered");
        let stall = StallMetrics::new(&registry);

        Self(Arc::new(BgpMetricsInner {
            registry,
            render_slot: Arc::new(tokio::sync::Semaphore::new(1)),
            vrf_tables: std::sync::OnceLock::new(),
            instance_id: NEXT_METRICS_INSTANCE_ID.fetch_add(1, Ordering::Relaxed),
            peer_series_epoch: AtomicU64::new(0),
            rib_policy_batch: AtomicU64::new(0),
            series_resolves: AtomicU64::new(0),
            state_transitions,
            session_notification_outstanding_value,
            session_notification_outstanding_high_watermark_value,
            session_flaps,
            session_established,
            peer_admin_enabled,
            max_prefix_latched,
            session_crash_latched,
            session_task_crashes,
            peer_session_established,
            peer_session_state,
            peer_info,
            peer_info_labels: Mutex::new(BTreeMap::new()),
            session_down,
            stale_timer_events,
            dynamic_neighbor_slots_used,
            dynamic_neighbor_slots_limit,
            dynamic_neighbor_slots_headroom,
            dynamic_neighbor_retained_until,
            inbound_connections_dropped,
            unnumbered_peer_address_info,
            unnumbered_address_changes,
            unnumbered_ra_conflicts,
            unnumbered_ra_dropped,
            unnumbered_ra_socket_open_failures,
            bmp_identity_conflicts,
            bmp_identity_excluded_neighbors,
            bfd_session_up,
            bfd_session_flaps_total,
            bfd_transmit_drops_total,
            gnmi_dialout_connected,
            gnmi_dialout_resync_total,
            gnmi_dialout_queue_depth,
            gnmi_dialout_last_publish_timestamp,
            notifications_sent,
            notifications_received,
            messages_sent,
            messages_received,
            peer_outbound_queue_depth,
            peer_outbound_writer_bytes,
            outbound_writer_bytes,
            peer_slow,
            bmp_stream_diverged,
            rejected_routes_retained,
            import_retained_routes,
            rejected_route_retention_evictions,
            import_explain_cache_evictions,
            rfc8212_missing_import_policy,
            rfc8212_missing_export_policy,
            rib_prefixes,
            rib_adj_out_prefixes,
            rib_loc_prefixes,
            rib_loc_unicast: Default::default(),
            rib_attr_intern_global_size,
            injection_lease_expiries,
            injection_leases,
            route_event_history_depth,
            route_event_history_capacity,
            orr_spf_runs_total,
            orr_topology_nodes,
            orr_topology_links,
            orr_unresolved_vantages,
            orr_input_objects,
            event_stream_lagged,
            event_stream_subscribers,
            session_event_source_dropped,
            session_event_history_evicted,
            grpc_authz_decisions,
            grpc_request_duration_seconds,
            grpc_requests_in_flight,
            grpc_credential_reloads,
            grpc_tls_handshake_failures,
            sighup_reload_outcomes,
            sighup_signals_coalesced,
            config_transaction_lifecycle,
            max_prefix_usage,
            max_prefix_limit,
            max_prefix_headroom,
            max_prefix_exceeded,
            max_prefix_blocking,
            max_prefix_blocked,
            max_prefix_warning,
            add_path_receive_limit_attempts,
            outbound_prefix_usage,
            outbound_prefix_limit,
            outbound_prefix_headroom,
            outbound_prefix_blocking,
            outbound_prefix_blocked,
            orf_capacity_rejections,
            outbound_route_drops,
            outbound_eor_deferrals,
            outbound_commit_refusals,
            inbound_rib_backpressure,
            hold_timer_rearmed_pending_input,
            send_hold_expirations,
            rib_outbound_registered_peers,
            rib_outbound_registration_replaced,
            rib_stale_peer_down_ignored,
            rib_stale_session_message_ignored,
            rib_outbound_registration_failover,
            rib_dirty_resync,
            rib_outbound_owing_flips,
            rib_outbound_eviction_recovery_seconds,
            rib_outbound_owed_drain_step_seconds,
            rib_outbound_dirty_peers,
            rib_outbound_credit_rows,
            rib_outbound_credit_units,
            rib_outbound_operations_live,
            rib_outbound_dirty_oldest_seconds,
            rib_outbound_registration_pending_peers,
            rib_outbound_registration_pending_oldest_seconds,
            rib_ingest_channel_depth,
            rib_policy_transition_in_progress,
            rib_policy_transition_last_duration_milliseconds,
            rib_policy_transition_actor_poll_duration_seconds,
            rib_policy_transition_outcomes,
            readiness_probe_failures,
            systemd_watchdog_pings_skipped,
            rib_stalled,
            management_server_crashes,
            rib_outbound_prefix_limit_actor_duration_seconds,
            rib_route_refresh_actor_duration_seconds,
            rib_actor_work_duration_seconds,
            rib_actor_turn_duration_seconds,
            rib_actor_work_children: Default::default(),
            rib_actor_turn_children: Default::default(),
            rib_readiness_query_wait_seconds,
            peer_manager_operator_query_wait_seconds,
            stall,
            update_groups,
            update_group_members,
            peer_update_group,
            update_group_regroups,
            update_group_fallback_peers,
            update_group_residue_entries,
            update_group_recovery_entries,
            update_group_recovery_bytes,
            update_group_recovery_peak_bytes,
            update_group_recovery_limit_bytes,
            update_group_recovery_fallback,
            rib_paced_fallback,
            rib_inbound_overtake,
            update_group_runner_up_entries,
            update_group_interned_chains,
            update_group_keys,
            exact_export_rejections,
            export_family_suppressed,
            blackhole_discard_installed,
            blackhole_discard_withdrawn,
            blackhole_discard_adopted,
            blackhole_discard_reaped,
            blackhole_discard_rejected,
            blackhole_discard_kernel_failures,
            blackhole_discard_active,
            fib_routes_installed,
            fib_routes_withdrawn,
            fib_routes_rejected,
            fib_routes_unresolved,
            fib_next_hop_lookup_failing,
            fib_kernel_failures,
            fib_owned_state_persist_failures,
            fib_consecutive_planning_failures,
            dataplane_reconcile_planning_failures,
            kernel_route_notify_dropped,
            kernel_route_notify_subscription_failures,
            netlink_subscription_overruns,
            as_path_loop_detected,
            rr_loop_detected,
            bgpls_nlri_discarded,
            vpn_flowspec_nlri_discarded,
            path_attribute_discarded,
            evpn_nlri_discarded,
            evpn_nlri_discarded_by_type,
            evpn_recovery_provenance_exhausted,
            update_malformed,
            update_malformed_causes,
            otc_routes_blocked,
            next_hop_ownership_blocked,
            role_mismatch,
            policy_routes,
            gr_active_peers,
            gr_stale_routes,
            gr_timer_expired,
            gr_eor_grace_released,
            selection_deferral_active,
            selection_deferral_waiters,
            selection_deferral_releases,
            selection_deferral_timeouts,
            selection_deferral_ledger_overflows,
            rpki_vrp_count,
            rpki_cache_records,
            rpki_cache_record_drop,
            rpki_cache_effective_expire_seconds,
            rpki_cache_end_of_data_ready,
            rpki_cache_connected,
            rpki_rtr_client_restarts,
            rpki_rtr_record_limit_refusals,
            rpki_cache_resync_pending,
            rpki_task_restarts,
            rpki_cache_end_of_data_accepted_at,
            aspa_records,
            validation_import_refreshes,
            policy_dataset_refresh_errors,
            policy_eval_errors,
            policy_generation_loaded_timestamp,
            policy_dataset_loaded_timestamp,
            conditional_advertisement_condition,
            conditional_advertisement_permitted,
            conditional_advertisement_transitions,
            route_refresh_in_progress,
            route_refresh_stale_entries,
            evpn_local_originations,
            evpn_local_origination_errors,
            evpn_local_observations_dropped,
            evpn_duplicate_ip_moves,
            evpn_duplicate_ip_threshold_exceeded,
            evpn_duplicate_mac_moves,
            evpn_duplicate_mac_first_move_timestamp,
            evpn_duplicate_mac_threshold_exceeded,
            evpn_duplicate_mac_quarantine_active,
            evpn_df_role,
            evpn_es_ac_gate,
            evpn_es_auto_esi_state,
            evpn_es_core_isolation_state,
            evpn_core_isolated,
            evpn_df_role_changes,
            evpn_es_drained,
            evpn_ip_vrf_observed_routes,
            evpn_ip_vrf_observed_routes_filtered,
            evpn_ip_vrf_origination_suppressed,
            evpn_ip_vrf_originated_routes,
            evpn_ip_vrf_installed_routes,
            evpn_ip_vrf_remote_prefix_drops,
            evpn_l2_remote_route_drops,
            evpn_current_apply_failures,
            evpn_managed_netdev_state,
            evpn_fdb_nhg_drift_members_repaired,
            evpn_fdb_nhg_drift_groups_replaced,
            evpn_fdb_nhg_drift_l3_fdb_repaired,
            evpn_fdb_nhg_orphans_cleaned,
            evpn_fdb_nhg_drift_disabled,
            evpn_fdb_nhg_census_deferred,
            evpn_fdb_nhg_pending_deletes,
            evpn_fdb_single_dst_adopted,
            evpn_fdb_single_dst_reaped,
            evpn_l3_route_adopted,
            evpn_l3_route_reaped,
            evpn_l3_neighbor_adopted,
            evpn_l3_neighbor_reaped,
            evpn_l3vxlan_fdb_adopted,
            evpn_l3vxlan_fdb_reaped,
            evpn_single_active_backup_swaps,
            evpn_single_active_teardowns,
            evpn_single_active_backup_active,
            evpn_foreign_replaces_blocked,
            evpn_foreign_deletes_skipped,
            evpn_foreign_owned_relinquished,
            evpn_foreign_nhid_range_conflicts,
            evpn_runtime_decomposed_fail_stops,
            bmp_source_drops,
            bmp_loc_rib_source_drops,
            bmp_collector_drops,
            bmp_collector_connected,
            bmp_replay_attempts,
            bmp_control_event_drops,
            bmp_loc_rib_dump_live_buffer_depth,
            bmp_loc_rib_dump_live_buffer_high_watermark,
            bmp_switch_pending,
            mrt_dump_interval_seconds,
            mrt_last_dump_success_timestamp,
            mrt_last_dump_duration_milliseconds,
            mrt_dump_bytes_written,
            mrt_dump_failures,
        }))
    }

    /// Register the next-hop tracking gauges only on reflectors using it.
    ///
    /// # Panics
    /// If startup installs two readers on the same registry.
    #[must_use]
    pub fn register_next_hop_tracking(&self) -> NextHopTrackingGauges {
        let next_hop_tracking_degraded = IntGauge::new(
            "bgp_next_hop_tracking_degraded",
            "Whether the reflector's latest kernel next-hop read failed or the reader stopped",
        )
        .expect("static metric");
        let next_hop_tracking_watched = IntGauge::new(
            "bgp_next_hop_tracking_watched",
            "Next hops of received routes inside the configured tracking ranges",
        )
        .expect("static metric");
        let next_hop_tracking_unreachable = IntGauge::new(
            "bgp_next_hop_tracking_unreachable",
            "Watched next hops known to be unreachable",
        )
        .expect("static metric");
        self.0
            .registry
            .register(Box::new(next_hop_tracking_degraded.clone()))
            .expect("one reader per daemon");
        self.0
            .registry
            .register(Box::new(next_hop_tracking_watched.clone()))
            .expect("one reader per daemon");
        self.0
            .registry
            .register(Box::new(next_hop_tracking_unreachable.clone()))
            .expect("one reader per daemon");
        NextHopTrackingGauges {
            degraded: next_hop_tracking_degraded,
            watched: next_hop_tracking_watched,
            unreachable: next_hop_tracking_unreachable,
        }
    }

    /// The underlying Prometheus registry, for gathering metrics.
    #[must_use]
    pub fn registry(&self) -> &Registry {
        &self.0.registry
    }

    /// One whole-registry render in flight per metrics instance, shared by
    /// every clone: the daemon's HTTP scrapes and `GetMetrics` calls.
    #[must_use]
    pub fn render_slot(&self) -> &Arc<tokio::sync::Semaphore> {
        &self.0.render_slot
    }

    /// Add the per-neighbor series of `tables` to every scrape of this
    /// instance. The RIBs of the VRFs write there: each sets the daemon-wide
    /// series of a RIB as if it were alone, and those are never shown. Only
    /// the first call counts.
    pub fn show_vrf_neighbors_of(&self, tables: &Self) {
        let _ = self.0.vrf_tables.set(tables.clone());
    }

    /// Everything a scrape shows: this registry, and from the one of
    /// [`Self::show_vrf_neighbors_of`] the series of neighbors in a VRF.
    #[must_use]
    pub fn gather(&self) -> Vec<prometheus::proto::MetricFamily> {
        let mut families = self.0.registry.gather();
        let Some(tables) = self.0.vrf_tables.get() else {
            return families;
        };
        let in_vrf = |metric: &prometheus::proto::Metric| {
            (metric.get_label().iter())
                .any(|label| label.name() == "peer" && label.value().starts_with(VRF_LABEL_PREFIX))
        };
        for mut extra in tables.0.registry.gather() {
            extra.mut_metric().retain(in_vrf);
            if extra.get_metric().is_empty() {
                continue;
            }
            match families.binary_search_by(|family| family.name().cmp(extra.name())) {
                Err(at) => families.insert(at, extra),
                Ok(at) => add_metrics(&mut families[at], extra.take_metric()),
            }
        }
        families
    }

    /// Reserve one session notification before its lossless channel send.
    pub fn reserve_session_notification(&self) {
        let outstanding = self
            .0
            .session_notification_outstanding_value
            .fetch_add(1, Ordering::AcqRel)
            + 1;
        self.0
            .session_notification_outstanding_high_watermark_value
            .fetch_max(outstanding, Ordering::AcqRel);
    }

    /// Release one reservation after dequeue or a failed channel send.
    pub fn release_session_notification(&self) {
        let released = self.0.session_notification_outstanding_value.try_update(
            Ordering::AcqRel,
            Ordering::Acquire,
            |current| current.checked_sub(1).filter(|next| *next >= 0),
        );
        debug_assert!(
            released.is_ok(),
            "session notification accounting underflow"
        );
    }

    /// Publish the authoritative process-global dynamic-neighbor slot state.
    pub fn set_dynamic_neighbor_capacity(&self, used: usize, limit: u32) {
        let used = i64::try_from(used).unwrap_or(i64::MAX);
        self.0.dynamic_neighbor_slots_used.set(used);
        self.0.dynamic_neighbor_slots_limit.set(i64::from(limit));
        self.0.dynamic_neighbor_slots_headroom.set(i64::from(
            limit.saturating_sub(u32::try_from(used).unwrap_or(u32::MAX)),
        ));
    }

    /// Publish a retained idle dynamic neighbor's retentions in Unix
    /// seconds, replacing any it had: `its_routes_until` while the RIB
    /// retains its routes, `our_routes_until` while it may retain ours.
    pub fn set_dynamic_neighbor_retention(
        &self,
        peer: &str,
        range: &str,
        its_routes_until: Option<u64>,
        our_routes_until: Option<u64>,
    ) {
        for (retention, until) in [
            ("its_routes", its_routes_until),
            ("our_routes", our_routes_until),
        ] {
            let labels = [peer, range, retention];
            match until {
                Some(until) => self
                    .0
                    .dynamic_neighbor_retained_until
                    .with_label_values(&labels)
                    .set(i64::try_from(until).unwrap_or(i64::MAX)),
                // Absent already is fine.
                None => {
                    let _ = self
                        .0
                        .dynamic_neighbor_retained_until
                        .remove_label_values(&labels);
                }
            }
        }
    }

    /// Remove a dynamic neighbor's retention series for `range`.
    pub fn clear_dynamic_neighbor_retention(&self, peer: &str, range: &str) {
        self.set_dynamic_neighbor_retention(peer, range, None, None);
    }

    /// Record a BMP identity conflict at admission: `excluded` when every
    /// collector excludes, otherwise `refused`.
    pub fn record_bmp_identity_conflict(&self, excluded: bool) {
        self.0
            .bmp_identity_conflicts
            .with_label_values(&[if excluded { "excluded" } else { "refused" }])
            .inc();
    }

    /// Publish how many neighbors are currently left out of BMP.
    pub fn set_bmp_identity_excluded_neighbors(&self, count: usize) {
        self.0
            .bmp_identity_excluded_neighbors
            .set(i64::try_from(count).unwrap_or(i64::MAX));
    }

    /// Record an inbound connection drop, on accept or later, by bounded
    /// reason (ADR-0120). `reason` is the canonical typed drop
    /// vocabulary — never a source address.
    pub fn record_inbound_connection_drop(
        &self,
        reason: crate::reason_labels::InboundConnectionDropReason,
    ) {
        self.0
            .inbound_connections_dropped
            .with_label_values(&[reason.as_str()])
            .inc();
    }

    /// Publish the address bound to an interface-only neighbor, replacing
    /// `previous` (the address it was bound to before, if any). `None`
    /// removes the series: the neighbor has no bound address.
    pub fn set_unnumbered_peer_address(
        &self,
        peer: &str,
        interface: &str,
        previous: Option<&str>,
        address: Option<&str>,
    ) {
        if let Some(previous) = previous.filter(|previous| Some(*previous) != address) {
            let _ = self
                .0
                .unnumbered_peer_address_info
                .remove_label_values(&[peer, interface, previous]);
        }
        if let Some(address) = address {
            self.0
                .unnumbered_peer_address_info
                .with_label_values(&[peer, interface, address])
                .set(1);
        }
    }

    /// Count an interface-only neighbor bound to a new peer address.
    pub fn record_unnumbered_address_change(&self, peer: &str) {
        self.0
            .unnumbered_address_changes
            .with_label_values(&[peer])
            .inc();
    }

    /// Count `count` sightings of a second router on an interface-only
    /// neighbor's link.
    pub fn record_unnumbered_ra_conflicts(&self, peer: &str, count: u64) {
        self.0
            .unnumbered_ra_conflicts
            .with_label_values(&[peer])
            .inc_by(count);
    }

    /// Count an RS or RA discarded by discovery; `reason` is bounded.
    pub fn record_unnumbered_ra_drop(&self, reason: &str) {
        self.0
            .unnumbered_ra_dropped
            .with_label_values(&[reason])
            .inc();
    }

    /// Count a failed open of a discovery socket.
    pub fn record_unnumbered_ra_socket_open_failure(&self) {
        self.0.unnumbered_ra_socket_open_failures.inc();
    }

    // ── Per-peer series reaping ────────────────────────────────────

    /// Remove every series whose `peer` label equals `peer`, across all
    /// peer-labeled metric families (gauges and counters alike).
    ///
    /// Call this only when a peer is **deleted** — never on a session
    /// flap or admin disable, where the peer still exists and must keep
    /// its history. Removing a label set makes Prometheus mark the
    /// series stale at the next scrape; if the same peer is later
    /// re-added, its counters restart from zero, which `rate()` /
    /// `increase()` handle as an ordinary counter reset.
    ///
    /// Matching is exact on the label string, so `peer` must be the
    /// neighbor's canonical value ([`peer_label`] or
    /// [`scoped_peer_label`]) — the same one every emission site uses. A
    /// neighbor sharing a link-local address keeps its own series. One
    /// call reaps the peer everywhere; a peer with no live series is a
    /// no-op.
    ///
    /// REAP LIST — keep in sync with the `peer`-labeled Vec fields on
    /// [`BgpMetrics`] (see the struct doc comment): a family the RIB writes
    /// goes in [`Self::reap_rib_peer_series`], every other one in
    /// [`Self::reap_non_rib_peer_series`].
    pub fn reap_peer_series(&self, peer: &str) {
        self.reap_non_rib_peer_series(peer);
        self.reap_rib_peer_series(peer);
    }

    /// Remove the series of `peer` in every family the RIB does not write:
    /// the peer manager's, the session's and the BFD runtime's, and the
    /// session's `direction="import"` policy routes. A static neighbor
    /// replacing a retained dynamic member reaps these before its session
    /// starts, and leaves the member's RIB series to the member.
    pub fn reap_non_rib_peer_series(&self, peer: &str) {
        self.0.state_transitions.reap_peer(peer);
        self.0.session_flaps.reap_peer(peer);
        self.0.session_established.reap_peer(peer);
        self.0.peer_admin_enabled.reap_peer(peer);
        self.0.max_prefix_latched.reap_peer(peer);
        self.0.session_crash_latched.reap_peer(peer);
        self.0.session_task_crashes.reap_peer(peer);
        self.0.peer_session_established.reap_peer(peer);
        self.0.peer_session_state.reap_peer(peer);
        {
            let mut identities = self
                .0
                .peer_info_labels
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let keys: Vec<_> = identities
                .range((peer.to_owned(), String::new())..)
                .take_while(|((address, _), _)| address == peer)
                .map(|(key, _)| key.clone())
                .collect();
            for key in keys {
                if let Some([asn, description, group]) = identities.remove(&key) {
                    let _ = self.0.peer_info.remove_label_values(&[
                        peer,
                        &key.1,
                        &asn,
                        &description,
                        &group,
                    ]);
                }
            }
        }
        self.0.session_down.reap_peer(peer);
        self.0.stale_timer_events.reap_peer(peer);
        self.0.bfd_session_up.reap_peer(peer);
        self.0.bfd_session_flaps_total.reap_peer(peer);
        self.0.unnumbered_peer_address_info.reap_peer(peer);
        self.0.unnumbered_address_changes.reap_peer(peer);
        self.0.unnumbered_ra_conflicts.reap_peer(peer);
        self.0.notifications_sent.reap_peer(peer);
        self.0.notifications_received.reap_peer(peer);
        self.0.messages_sent.reap_peer(peer);
        self.0.messages_received.reap_peer(peer);
        self.0.peer_outbound_queue_depth.reap_peer(peer);
        self.0.peer_outbound_writer_bytes.reap_peer(peer);
        self.0.peer_slow.reap_peer(peer);
        self.0.bmp_stream_diverged.reap_peer(peer);
        self.0.rejected_routes_retained.reap_peer(peer);
        self.0.import_retained_routes.reap_peer(peer);
        self.0.rejected_route_retention_evictions.reap_peer(peer);
        self.0.import_explain_cache_evictions.reap_peer(peer);
        self.0.rfc8212_missing_import_policy.reap_peer(peer);
        self.0.rfc8212_missing_export_policy.reap_peer(peer);
        self.0.dynamic_neighbor_retained_until.reap_peer(peer);
        self.0.max_prefix_usage.reap_peer(peer);
        self.0.max_prefix_limit.reap_peer(peer);
        self.0.max_prefix_headroom.reap_peer(peer);
        self.0.max_prefix_exceeded.reap_peer(peer);
        self.0.max_prefix_blocking.reap_peer(peer);
        self.0.max_prefix_blocked.reap_peer(peer);
        self.0.max_prefix_warning.reap_peer(peer);
        self.0.add_path_receive_limit_attempts.reap_peer(peer);
        self.0.inbound_rib_backpressure.reap_peer(peer);
        self.0.hold_timer_rearmed_pending_input.reap_peer(peer);
        self.0.send_hold_expirations.reap_peer(peer);
        self.0.export_family_suppressed.reap_peer(peer);
        self.0.as_path_loop_detected.reap_peer(peer);
        self.0.rr_loop_detected.reap_peer(peer);
        self.0.bgpls_nlri_discarded.reap_peer(peer);
        self.0.vpn_flowspec_nlri_discarded.reap_peer(peer);
        self.0.path_attribute_discarded.reap_peer(peer);
        self.0.evpn_nlri_discarded.reap_peer(peer);
        self.0.evpn_nlri_discarded_by_type.reap_peer(peer);
        self.0.update_malformed.reap_peer(peer);
        self.0.update_malformed_causes.reap_peer(peer);
        self.0.otc_routes_blocked.reap_peer(peer);
        self.0.next_hop_ownership_blocked.reap_peer(peer);
        self.0.role_mismatch.reap_peer(peer);
        let policy_routes_removed =
            self.0
                .policy_routes
                .reap_peer_where(peer, "direction", "import");
        self.0
            .bmp_source_drops
            .reap_reasons(peer, &BMP_SESSION_SOURCE_DROP_REASONS);
        // Invalidate memoized policy-routes handles AFTER the removal:
        // every memo taken before this point (including one resolved
        // mid-reap, whose series the loop above may just have removed)
        // carries an older epoch and re-resolves on next use — a stale
        // handle must never keep incrementing a child detached from the
        // vec. An increment racing the removal itself can still be
        // lost, exactly as a bare `with_label_values` racing
        // `remove_label_values` could before the memo existed.
        if policy_routes_removed > 0 {
            POLICY_ROUTES_REAP_EPOCH.fetch_add(1, Ordering::Release);
            self.retire_peer_series_bindings();
        }
    }

    /// Remove the series of `peer` that the RIB writes, and only those.
    ///
    /// The RIB calls this when it handles a deleted neighbor's
    /// `PeerDeleted`, after its own teardown emissions. The peer manager has
    /// already reaped every family with [`Self::reap_peer_series`] when it
    /// deleted the neighbor, after joining its session. By the time the RIB
    /// handles the deletion, a new neighbor at the same address may have
    /// started and emitted its own peer-manager and session series, so this
    /// reap leaves those families alone. The new neighbor's RIB series come
    /// after the deletion in the RIB's order, so reaping these families
    /// cannot remove them.
    ///
    /// BMP source drops have separate reasons per writer. The session counts
    /// `direction="import"` policy routes and the RIB `direction="export"`,
    /// so only the export series go here. The session seeds zero
    /// `bgp_exact_export_rejections_total` series and the RIB increments
    /// them: the whole family goes here, and the RIB seeds a session's zero
    /// series again when it registers the session, which it handles after
    /// any earlier deletion under the label.
    ///
    /// RIB REAP LIST: every `peer`-labelled family the RIB writes, and no
    /// other. The RIB crate's static census fails when they drift.
    pub fn reap_rib_peer_series(&self, peer: &str) {
        let inner = &self.0;
        // The families a `RibPeerSeries` binds go first, so bindings are
        // retired right after their children are removed rather than after
        // the scans of every other family: a write between the two lands on
        // a removed child.
        let rib_in = inner.rib_prefixes.reap_peer(peer);
        let adj_rib_out = inner.rib_adj_out_prefixes.reap_peer(peer);
        let update_group = inner.peer_update_group.reap_peer(peer);
        let usage = inner.outbound_prefix_usage.reap_peer(peer);
        let blocking = inner.outbound_prefix_blocking.reap_peer(peer);
        // As in `reap_peer_series`: invalidate memoized handles after the
        // removal.
        let policy_routes = inner
            .policy_routes
            .reap_peer_where(peer, "direction", "export");
        if policy_routes > 0 {
            POLICY_ROUTES_REAP_EPOCH.fetch_add(1, Ordering::Release);
        }
        if rib_in + adj_rib_out + usage + blocking + update_group + policy_routes > 0 {
            self.retire_peer_series_bindings();
        }
        inner.gr_active_peers.reap_peer(peer);
        inner.gr_stale_routes.reap_peer(peer);
        inner.gr_timer_expired.reap_peer(peer);
        inner.gr_eor_grace_released.reap_peer(peer);
        inner.route_refresh_in_progress.reap_peer(peer);
        inner.route_refresh_stale_entries.reap_peer(peer);
        inner.outbound_prefix_limit.reap_peer(peer);
        inner.outbound_prefix_headroom.reap_peer(peer);
        inner.outbound_prefix_blocked.reap_peer(peer);
        inner.orf_capacity_rejections.reap_peer(peer);
        inner.outbound_route_drops.reap_peer(peer);
        inner.outbound_eor_deferrals.reap_peer(peer);
        inner.outbound_commit_refusals.reap_peer(peer);
        inner.rib_outbound_registration_replaced.reap_peer(peer);
        inner.rib_outbound_registration_failover.reap_peer(peer);
        inner.rib_stale_peer_down_ignored.reap_peer(peer);
        inner.rib_stale_session_message_ignored.reap_peer(peer);
        inner.exact_export_rejections.reap_peer(peer);
        inner
            .bmp_source_drops
            .reap_reasons(peer, &BMP_RIB_SOURCE_DROP_REASONS);
    }

    /// Make every [`RibPeerSeries`] binding of this registry resolve its
    /// children again. Call it after removing a series a binding may hold,
    /// never before: a binding resolved between the two would keep the
    /// removed child.
    fn retire_peer_series_bindings(&self) {
        self.0.peer_series_epoch.fetch_add(1, Ordering::Release);
    }

    /// Retire policy-route counter identities that selected installed scopes
    /// can no longer emit.
    ///
    /// The metric family is collected once, surviving children are untouched,
    /// and memoized handles are invalidated exactly once after a batch that
    /// actually removed at least one child. Returning to a retired identity
    /// therefore creates a fresh counter starting at zero.
    pub fn reap_unreachable_policy_routes(&self, reachable: &PolicyRoutesReachability) -> usize {
        use prometheus::core::Collector;

        let reachable: BTreeMap<_, _> = reachable
            .iter()
            .map(|((peer, direction), set)| ((peer.clone(), direction.clone()), set))
            .collect();
        let mut retired: BTreeMap<String, std::collections::HashSet<Vec<String>>> = BTreeMap::new();
        for family in self.0.policy_routes.collect() {
            for metric in family.get_metric() {
                let labels = metric.get_label();
                let value = |name: &str| {
                    labels
                        .iter()
                        .find(|label| label.name() == name)
                        .map(prometheus::proto::LabelPair::value)
                };
                let (Some(peer), Some(policy), Some(direction), Some(action)) = (
                    value("peer"),
                    value("policy"),
                    value("direction"),
                    value("action"),
                ) else {
                    continue;
                };
                let scope = (peer.to_owned(), direction.to_owned());
                let Some(scope_reachable) = reachable.get(&scope) else {
                    continue;
                };
                if !scope_reachable.contains(&(policy.to_owned(), action.to_owned())) {
                    retired.entry(peer.to_owned()).or_default().insert(vec![
                        peer.to_owned(),
                        policy.to_owned(),
                        direction.to_owned(),
                        action.to_owned(),
                    ]);
                }
            }
        }

        let removed: usize = retired
            .iter()
            .map(|(peer, identities)| self.0.policy_routes.reap_peer_identities(peer, identities))
            .sum();
        if removed > 0 {
            POLICY_ROUTES_REAP_EPOCH.fetch_add(1, Ordering::Release);
            self.retire_peer_series_bindings();
        }
        removed
    }

    /// Remove the exact configured-peer gauge identity, together with the
    /// per-peer event counters provisioning seeds at zero.
    ///
    /// Unlike [`Self::reap_peer_series`], this preserves a scoped sibling
    /// with the same link-local address on another interface.
    pub fn reap_peer_identity_series(&self, peer: &str, interface: &str) {
        let labels = &[peer, interface];
        let _ = self.0.peer_admin_enabled.remove_label_values(labels);
        let _ = self.0.max_prefix_latched.remove_label_values(labels);
        let _ = self.0.session_crash_latched.remove_label_values(labels);
        let _ = self.0.session_task_crashes.remove_label_values(labels);
        let _ = self.0.peer_session_established.remove_label_values(labels);
        // The provisionally seeded event counters belong to the same
        // identity: a failed start must not leave zero series behind for
        // a peer that was never installed.
        let _ = self.0.send_hold_expirations.remove_label_values(&[peer]);
        self.0.max_prefix_exceeded.reap_peer(peer);
        self.0.session_flaps.reap_peer(peer);
        self.0.session_established.reap_peer(peer);
        self.0.bmp_source_drops.reap_peer(peer);
        // A provisional primary may already have claimed its writer gauges.
        self.0.peer_slow.reap_peer(peer);
        self.0.peer_outbound_queue_depth.reap_peer(peer);
        {
            let mut identities = self
                .0
                .peer_info_labels
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some([asn, description, group]) =
                identities.remove(&(peer.to_owned(), interface.to_owned()))
            {
                let _ = self.0.peer_info.remove_label_values(&[
                    peer,
                    interface,
                    &asn,
                    &description,
                    &group,
                ]);
            }
        }
        for state in SESSION_STATES {
            let _ = self
                .0
                .peer_session_state
                .remove_label_values(&[peer, interface, state]);
        }
        for reason in crate::reason_labels::SessionDownReason::ALL {
            let _ = self
                .0
                .session_down
                .remove_label_values(&[peer, interface, reason.as_str()]);
        }
    }

    /// Remove every series of one Vec metric whose labels equal every
    /// `(label, value)` pair in `matches`.
    ///
    /// The prometheus crate has no wildcard removal —
    /// `remove_label_values` needs the exact, complete label-value
    /// tuple in the declared label order. So: collect the family proto,
    /// select the metrics whose `label` label matches, rebuild each full
    /// tuple in the order of the family's declared `variable_labels`
    /// (the proto sorts label pairs by name, which may differ), and
    /// remove them one by one.
    fn reap_label_series_from_vec<T: prometheus::core::MetricVecBuilder>(
        vec: &prometheus::core::MetricVec<T>,
        matches: &[(&str, &str)],
    ) -> usize {
        use prometheus::core::Collector;

        let descs = vec.desc();
        let Some(desc) = descs.first() else {
            return 0;
        };
        let mut removed = 0;
        for family in vec.collect() {
            for metric in family.get_metric() {
                #[cfg(test)]
                REAP_SERIES_VISITED.set(REAP_SERIES_VISITED.get() + 1);
                let labels = metric.get_label();
                if !matches.iter().all(|(label, value)| {
                    labels
                        .iter()
                        .any(|pair| pair.name() == *label && pair.value() == *value)
                }) {
                    continue;
                }
                // Every declared variable label must be present on the
                // metric; a missing one would make the rebuilt tuple
                // alias a different series whose label value is
                // legitimately empty, so skip rather than guess.
                let Some(values) = desc
                    .variable_labels
                    .iter()
                    .map(|name| {
                        labels
                            .iter()
                            .find(|label| label.name() == name.as_str())
                            .map(prometheus::proto::LabelPair::value)
                    })
                    .collect::<Option<Vec<&str>>>()
                else {
                    continue;
                };
                // Removal can only fail for a tuple that no longer
                // exists (e.g. removed concurrently) — ignore.
                if vec.remove_label_values(&values).is_ok() {
                    removed += 1;
                }
            }
        }
        removed
    }

    // ── Recording methods ──────────────────────────────────────────

    /// Record a session state transition.
    ///
    /// Automatically increments the flap counter when leaving
    /// `"established"` and the established counter when entering it.
    pub fn record_state_transition(&self, peer: &str, from: &str, to: &str) {
        self.0
            .state_transitions
            .with_label_values(&[peer, from, to])
            .inc();

        if from == "established" {
            self.0.session_flaps.with_label_values(&[peer]).inc();
        }
        if to == "established" {
            self.0.session_established.with_label_values(&[peer]).inc();
        }
    }

    /// Publish the effective administrative state: 0 covers an operator
    /// disable, a max-prefix shutdown latch, and a repeated session-task
    /// crash latch.
    pub fn set_peer_admin_enabled(&self, peer: &str, interface: &str, enabled: bool) {
        self.0
            .peer_admin_enabled
            .with_label_values(&[peer, interface])
            .set(i64::from(enabled));
    }

    /// Publish whether a max-prefix shutdown latch holds this exact peer off.
    pub fn set_max_prefix_latched(&self, peer: &str, interface: &str, latched: bool) {
        self.0
            .max_prefix_latched
            .with_label_values(&[peer, interface])
            .set(i64::from(latched));
    }

    /// Publish whether a repeated session-task crash latch holds this exact
    /// peer off.
    pub fn set_session_crash_latched(&self, peer: &str, interface: &str, latched: bool) {
        self.0
            .session_crash_latched
            .with_label_values(&[peer, interface])
            .set(i64::from(latched));
    }

    /// Count one session task of this exact peer that ended without a
    /// shutdown request.
    pub fn record_session_task_crash(&self, peer: &str, interface: &str) {
        self.0
            .session_task_crashes
            .with_label_values(&[peer, interface])
            .inc();
    }

    /// Export this exact peer's session-task crash counter, at 0 when it has
    /// none yet, so the first crash is an increase.
    pub fn seed_session_task_crashes(&self, peer: &str, interface: &str) {
        let _ = self
            .0
            .session_task_crashes
            .with_label_values(&[peer, interface]);
    }

    /// Seed the per-peer event counters that page through `increase()` at
    /// zero, so a series born by its first event still pages: without the
    /// zero series, `increase()` cannot see the increment that creates a
    /// series, and the peer's first event never fires the alert.
    ///
    /// These counters are written only by the session and the peer manager,
    /// which are reaped together when the neighbor is deleted;
    /// `bgp_max_prefix_exceeded_total` carries family and stage labels and is
    /// seeded per configured bound through
    /// [`Self::sync_max_prefix_exceeded_bounds`];
    /// `bgp_outbound_route_drops_total` is RIB-written and is seeded where
    /// the RIB binds the session's source context, after any earlier
    /// deletion under the label was handled (the same ordering
    /// `bgp_exact_export_rejections_total` relies on).
    pub fn seed_per_peer_alert_counters(&self, peer: &str) {
        let _ = self.0.send_hold_expirations.with_label_values(&[peer]);
        let _ = self.0.session_flaps.with_label_values(&[peer]);
        let _ = self.0.session_established.with_label_values(&[peer]);
    }

    /// Seed the session and peer-manager BMP source-drop counters at 0 when a
    /// neighbor starts on a daemon with BMP configured, so `BmpSourceDrops`
    /// sees the first drop. The RIB seeds its own reasons when its post-policy
    /// context registers.
    pub fn seed_bmp_peer_source_drops(&self, peer: &str) {
        for reason in BMP_SESSION_SOURCE_DROP_REASONS {
            let _ = self.0.bmp_source_drops.with_label_values(&[peer, reason]);
        }
    }

    /// Seed the RIB-owned BMP source-drop counters at 0 when a session's
    /// post-policy Adj-RIB-In context registers, after any earlier deletion
    /// of the label, so `BmpSourceDrops` sees the first drop.
    pub fn seed_bmp_rib_source_drops(&self, peer: &str) {
        for reason in BMP_RIB_SOURCE_DROP_REASONS {
            let _ = self.0.bmp_source_drops.with_label_values(&[peer, reason]);
        }
    }

    /// Seed RIB-written event counters before the first drop or GR expiry.
    /// `increase()` and `rate()` need an earlier sample of the same series.
    pub fn seed_rib_peer_event_counters(&self, peer: &str) {
        let _ = self.0.outbound_route_drops.with_label_values(&[peer]);
        let _ = self.0.gr_timer_expired.with_label_values(&[peer]);
    }

    /// Publish the configured identity of one exact `(peer, interface)` peer
    /// for `group_left` joins from dashboards and alert rules.
    ///
    /// The last published label tuple is retained with the family, allowing
    /// exact replacement without scanning unrelated peers. Any changed prior
    /// `bgp_peer_info` series for that identity is removed first,
    /// so a reconfigured description or peer group, or an ASN learned from
    /// OPEN on an accept-any dynamic range, never leaves a stale identity
    /// beside the current one. `description` and `peer_group` are scrubbed
    /// by [`scrub_info_label`].
    pub fn set_peer_info(
        &self,
        peer: &str,
        interface: &str,
        remote_asn: u32,
        description: &str,
        peer_group: &str,
    ) {
        let labels = [
            remote_asn.to_string(),
            scrub_info_label(description),
            scrub_info_label(peer_group),
        ];
        let mut identities = self
            .0
            .peer_info_labels
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let prior = identities.insert((peer.to_owned(), interface.to_owned()), labels.clone());
        if let Some(prior) = prior
            && prior != labels
        {
            let [asn, description, group] = prior;
            let _ = self.0.peer_info.remove_label_values(&[
                peer,
                interface,
                &asn,
                &description,
                &group,
            ]);
        }
        let [asn, description, group] = &labels;
        self.0
            .peer_info
            .with_label_values(&[peer, interface, asn, description, group])
            .set(1);
    }

    /// Publish whether the active-primary session is Established.
    pub fn set_peer_session_established(&self, peer: &str, interface: &str, established: bool) {
        self.0
            .peer_session_established
            .with_label_values(&[peer, interface])
            .set(i64::from(established));
    }

    /// Materialize the exact six-row active-primary FSM state vector.
    ///
    /// Reset non-current states to 0, then set `current` to 1. This call
    /// never writes a second `1` before clearing the others. Overlapping
    /// callers of the same labels can still interleave, so a scrape may
    /// observe sum > 1. Clearing a previously different current state can
    /// leave a brief all-zero window; republishing the same current state
    /// does not.
    /// Calling this before `Start` makes a never-established peer visible as `idle=1`.
    ///
    /// An unknown state is rejected without changing the last valid vector;
    /// accepting it would publish an invalid all-zero vector.
    pub fn set_peer_session_state(&self, peer: &str, interface: &str, current: &str) {
        debug_assert!(
            SESSION_STATES.contains(&current),
            "session state must use the exact bounded FSM vocabulary"
        );
        if !SESSION_STATES.contains(&current) {
            tracing::warn!(
                peer,
                interface,
                state = current,
                "unknown BGP session state; one-hot gauge left unchanged"
            );
            return;
        }
        for state in SESSION_STATES {
            if state != current {
                self.0
                    .peer_session_state
                    .with_label_values(&[peer, interface, state])
                    .set(0);
            }
        }
        self.0
            .peer_session_state
            .with_label_values(&[peer, interface, current])
            .set(1);
        for reason in crate::reason_labels::SessionDownReason::ALL {
            let _counter =
                self.0
                    .session_down
                    .with_label_values(&[peer, interface, reason.as_str()]);
        }
    }

    /// Record one classified active-primary Established-session teardown.
    pub fn record_session_down(
        &self,
        peer: &str,
        interface: &str,
        reason: crate::reason_labels::SessionDownReason,
    ) {
        self.0
            .session_down
            .with_label_values(&[peer, interface, reason.as_str()])
            .inc();
    }

    /// Set the gNMI dial-out connection gauge for a configured target.
    /// Refreshed on BOTH transitions (connect and disconnect) so the series
    /// always reflects the live Publish-stream state. The first call for a
    /// target also materializes its resync counter and publish-observability
    /// gauges at zero without incrementing them, making failed-dial targets
    /// visible on `/metrics`.
    pub fn set_gnmi_dialout_connected(&self, target: &str, connected: bool) {
        let _resync_counter = self
            .0
            .gnmi_dialout_resync_total
            .with_label_values(&[target]);
        let queue_depth = self.0.gnmi_dialout_queue_depth.with_label_values(&[target]);
        let _last_publish = self
            .0
            .gnmi_dialout_last_publish_timestamp
            .with_label_values(&[target]);
        if !connected {
            queue_depth.set(0);
        }
        self.0
            .gnmi_dialout_connected
            .with_label_values(&[target])
            .set(i64::from(connected));
    }

    /// Count an established dial-out session ending before its fresh-snapshot
    /// reconnect. Connection attempts that never establish do not call this.
    pub fn record_gnmi_dialout_resync(&self, target: &str) {
        self.0
            .gnmi_dialout_resync_total
            .with_label_values(&[target])
            .inc();
    }

    /// Publish the current bounded `SubscribeResponse` queue depth for one
    /// dial-out target.
    pub fn set_gnmi_dialout_queue_depth(&self, target: &str, depth: usize) {
        self.0
            .gnmi_dialout_queue_depth
            .with_label_values(&[target])
            .set(i64::try_from(depth).unwrap_or(i64::MAX));
    }

    /// Record one `SubscribeResponse` being handed to the dial-out transport.
    /// Without a collector acknowledgement this is the narrowest observable
    /// successful-publish boundary; it does not claim remote application.
    pub fn record_gnmi_dialout_publish(&self, target: &str) {
        self.0
            .gnmi_dialout_last_publish_timestamp
            .with_label_values(&[target])
            .set(unix_now_seconds());
    }

    /// Reap the dial-out metric series for a target removed from the config
    /// (SIGHUP reload), so `/metrics` stops exporting stale targets.
    pub fn remove_gnmi_dialout_target(&self, target: &str) {
        let _ = self.0.gnmi_dialout_connected.remove_label_values(&[target]);
        let _ = self
            .0
            .gnmi_dialout_resync_total
            .remove_label_values(&[target]);
        let _ = self
            .0
            .gnmi_dialout_queue_depth
            .remove_label_values(&[target]);
        let _ = self
            .0
            .gnmi_dialout_last_publish_timestamp
            .remove_label_values(&[target]);
    }

    /// Remove BFD series when an attachment is removed, preserving the peer's
    /// BGP history. Do not call for a session flap or neighbor admin disable.
    pub fn reap_bfd_series(&self, peer: &str) {
        self.0.bfd_session_up.reap_peer(peer);
        self.0.bfd_session_flaps_total.reap_peer(peer);
    }

    /// Count a BFD control packet the UDP socket did not accept.
    pub fn record_bfd_transmit_drop(&self) {
        self.0.bfd_transmit_drops_total.inc();
    }

    /// Record a BFD session state change: set the per-peer up gauge and count a
    /// flap on any transition out of Up.
    pub fn record_bfd_state(&self, peer: &str, is_up: bool, was_up: bool) {
        self.0
            .bfd_session_up
            .with_label_values(&[peer])
            .set(i64::from(is_up));
        if was_up && !is_up {
            self.0
                .bfd_session_flaps_total
                .with_label_values(&[peer])
                .inc();
        }
    }

    /// Record an FSM stale-timer event (timer-expired in a state where
    /// the corresponding timer should not be running). The FSM ignores
    /// these rather than tearing the session down; the counter exists
    /// so they don't disappear silently.
    pub fn record_stale_timer_event(&self, peer: &str, state: &str, timer: &str) {
        self.0
            .stale_timer_events
            .with_label_values(&[peer, state, timer])
            .inc();
    }

    /// Record a NOTIFICATION sent to a peer.
    pub fn record_notification_sent(&self, peer: &str, code: &str, subcode: &str) {
        self.0
            .notifications_sent
            .with_label_values(&[peer, code, subcode])
            .inc();
    }

    /// Record a NOTIFICATION received from a peer.
    ///
    /// IANA-assigned `(code, subcode)` pairs use their decimal wire values;
    /// reserved or unassigned codes map to `("other", "other")`, and assigned
    /// codes with reserved or unassigned subcodes map to `(code, "other")`.
    pub fn record_notification_received(&self, peer: &str, code: u8, subcode: u8) {
        let (code, subcode) = notification_received_labels(code, subcode);
        self.0
            .notifications_received
            .with_label_values(&[peer, code, subcode])
            .inc();
    }

    /// Record a BGP message sent to a peer.
    pub fn record_message_sent(&self, peer: &str, msg_type: &str) {
        self.0
            .messages_sent
            .with_label_values(&[peer, msg_type])
            .inc();
    }

    /// Record a BGP message received from a peer.
    pub fn record_message_received(&self, peer: &str, msg_type: &str) {
        self.0
            .messages_received
            .with_label_values(&[peer, msg_type])
            .inc();
    }

    /// Total BGP messages (received, sent) for `peer`, summed across
    /// every message type recorded by
    /// [`record_message_received`](Self::record_message_received) /
    /// [`record_message_sent`](Self::record_message_sent) — so
    /// writer-task cadence KEEPALIVEs are included. Counters are
    /// daemon-lifetime (Prometheus semantics), not session-scoped.
    /// Reading instantiates any missing `{peer, type}` series at 0,
    /// which is harmless: the label set is the closed type list below
    /// times peers already labeled by the record paths.
    #[must_use]
    pub fn peer_message_totals(&self, peer: &str) -> (u64, u64) {
        // Closed set of `type` label values used by the record sites.
        const MESSAGE_TYPES: [&str; 5] = [
            "open",
            "keepalive",
            "update",
            "notification",
            "route_refresh",
        ];
        let sum = |vec: &PeerCounterVec| -> u64 {
            MESSAGE_TYPES
                .iter()
                .map(|ty| vec.with_label_values(&[peer, ty]).get())
                .sum()
        };
        (sum(&self.0.messages_received), sum(&self.0.messages_sent))
    }

    /// Set the number of prefixes in Adj-RIB-In for a peer/AFI-SAFI.
    pub fn set_rib_prefixes(&self, peer: &str, family: &str, count: i64) {
        self.0
            .rib_prefixes
            .with_label_values(&[peer, family])
            .set(count);
    }

    /// Set the number of prefixes in Adj-RIB-Out for a peer/AFI-SAFI.
    pub fn set_adj_rib_out_prefixes(&self, peer: &str, family: &str, count: i64) {
        self.0
            .rib_adj_out_prefixes
            .with_label_values(&[peer, family])
            .set(count);
    }

    /// Start a new owner's slow flag and queue depth. Detach the old
    /// children so neither its session nor its writer can update these
    /// samples or recreate them after peer removal.
    #[must_use]
    pub fn claim_outbound_gauges(&self, peer: &str) -> (IntGauge, IntGauge) {
        let claim = |family: &PeerGaugeVec| {
            family.reap_peer(peer);
            family.with_label_values(&[peer])
        };
        (
            claim(&self.0.peer_slow),
            claim(&self.0.peer_outbound_queue_depth),
        )
    }

    /// Set the coalesced-frame backlog buffered for a peer's outbound
    /// writer. Sampled at batch granularity — once per enqueue batch and
    /// once per writer drain pass — never per BGP message.
    pub fn set_peer_outbound_queue_depth(&self, peer: &str, depth: i64) {
        self.0
            .peer_outbound_queue_depth
            .with_label_values(&[peer])
            .set(depth);
    }

    /// Handles on `peer`'s writer-bytes gauge and the all-session total,
    /// for one writer to hold for its lifetime. Its series exists from here
    /// at zero. A writer that outlives the reap of its peer's series updates
    /// a detached handle, so it cannot recreate the series with a stale
    /// offset.
    #[must_use]
    pub fn outbound_writer_bytes_gauges(&self, peer: &str) -> OutboundWriterBytesGauges {
        OutboundWriterBytesGauges {
            peer: self.0.peer_outbound_writer_bytes.with_label_values(&[peer]),
            total: self.0.outbound_writer_bytes.clone(),
        }
    }

    /// Read a peer's writer-bytes gauge. Test/diagnostic helper.
    #[must_use]
    pub fn peer_outbound_writer_bytes(&self, peer: &str) -> i64 {
        self.0
            .peer_outbound_writer_bytes
            .with_label_values(&[peer])
            .get()
    }

    /// Read the all-session writer-bytes total. Test/diagnostic helper.
    #[must_use]
    pub fn outbound_writer_bytes(&self) -> i64 {
        self.0.outbound_writer_bytes.get()
    }

    /// Read a peer's outbound-queue-depth gauge. Test/diagnostic helper.
    #[must_use]
    pub fn peer_outbound_queue_depth(&self, peer: &str) -> i64 {
        self.0
            .peer_outbound_queue_depth
            .with_label_values(&[peer])
            .get()
    }

    /// Set a peer's slow-peer flag gauge (`bgp_peer_slow`): 1 while the
    /// peer is flagged slow, 0 otherwise. Refreshed on BOTH transitions
    /// (into slow and out of slow) and on session teardown, so the flag
    /// can never stay latched for a peer that recovered.
    pub fn set_peer_slow(&self, peer: &str, slow: bool) {
        self.0
            .peer_slow
            .with_label_values(&[peer])
            .set(i64::from(slow));
    }

    /// Read a peer's slow-peer flag gauge. Test/diagnostic helper.
    #[must_use]
    pub fn peer_slow(&self, peer: &str) -> i64 {
        self.0.peer_slow.with_label_values(&[peer]).get()
    }

    /// Publish whether a peer's BMP stream is awaiting divergence repair.
    pub fn set_bmp_stream_diverged(&self, peer: &str, diverged: bool) {
        self.0
            .bmp_stream_diverged
            .with_label_values(&[peer])
            .set(i64::from(diverged));
    }

    /// Read a peer's BMP divergence latch. Test/diagnostic helper.
    #[must_use]
    pub fn bmp_stream_diverged(&self, peer: &str) -> i64 {
        self.0.bmp_stream_diverged.with_label_values(&[peer]).get()
    }

    /// Set a peer's retained rejected-route count
    /// (`bgp_rejected_routes_retained`, LAN-472). Refreshed on every
    /// retention-store mutation — inserts, accept/withdraw removals,
    /// and the session-reset clear — so the gauge tracks the store in
    /// both directions and can never stay latched.
    pub fn set_rejected_routes_retained(&self, peer: &str, count: usize) {
        self.0
            .rejected_routes_retained
            .with_label_values(&[peer])
            .set(i64::try_from(count).unwrap_or(i64::MAX));
    }

    /// Detach any previous holder so its final reset cannot touch the new session.
    #[must_use]
    pub fn claim_import_retained_routes(&self, peer: &str) -> IntGauge {
        self.0.import_retained_routes.reap_peer(peer);
        self.0.import_retained_routes.with_label_values(&[peer])
    }
    /// Set how many pre-policy routes a session keeps
    /// (`bgp_import_retained_routes`), or drop the series when it keeps none
    /// because the setting is off.
    pub fn set_import_retained_routes(&self, peer: &str, count: Option<usize>) {
        let gauge = &self.0.import_retained_routes;
        match count {
            Some(count) => gauge
                .with_label_values(&[peer])
                .set(i64::try_from(count).unwrap_or(i64::MAX)),
            None => {
                gauge.reap_peer(peer);
            }
        }
    }

    /// Read a peer's retained rejected-route gauge. Test/diagnostic
    /// helper.
    #[must_use]
    pub fn rejected_routes_retained(&self, peer: &str) -> i64 {
        self.0
            .rejected_routes_retained
            .with_label_values(&[peer])
            .get()
    }

    /// Record one genuine displacement from a peer's retained-reject LRU.
    pub fn record_rejected_route_eviction(&self, peer: &str) {
        self.0
            .rejected_route_retention_evictions
            .with_label_values(&[peer])
            .inc();
    }

    /// Read a peer's cumulative retained-reject eviction counter.
    #[must_use]
    pub fn rejected_route_retention_evictions(&self, peer: &str) -> u64 {
        self.0
            .rejected_route_retention_evictions
            .with_label_values(&[peer])
            .get()
    }

    /// Record `count` decisions evicted from a peer's import explain cache.
    pub fn record_import_explain_cache_evictions(&self, peer: &str, count: u64) {
        self.0
            .import_explain_cache_evictions
            .with_label_values(&[peer])
            .inc_by(count);
    }

    /// Read a peer's cumulative import explain cache eviction counter.
    #[must_use]
    pub fn import_explain_cache_evictions(&self, peer: &str) -> u64 {
        self.0
            .import_explain_cache_evictions
            .with_label_values(&[peer])
            .get()
    }

    /// Set both ADR-0112 RFC 8212 directional gauges for one peer.
    ///
    /// Written as one call because the caller derives both verdicts from the
    /// same installed chains in the same place: splitting it invites a path
    /// that refreshes one direction and leaves the other latched at a stale
    /// value.
    pub fn set_rfc8212_missing_policy(&self, peer: &str, import: bool, export: bool) {
        self.0
            .rfc8212_missing_import_policy
            .with_label_values(&[peer])
            .set(i64::from(import));
        self.0
            .rfc8212_missing_export_policy
            .with_label_values(&[peer])
            .set(i64::from(export));
    }

    /// Read a peer's RFC 8212 missing-import gauge. Test/diagnostic helper.
    #[must_use]
    pub fn rfc8212_missing_import_policy(&self, peer: &str) -> i64 {
        self.0
            .rfc8212_missing_import_policy
            .with_label_values(&[peer])
            .get()
    }

    /// Read a peer's RFC 8212 missing-export gauge. Test/diagnostic helper.
    #[must_use]
    pub fn rfc8212_missing_export_policy(&self, peer: &str) -> i64 {
        self.0
            .rfc8212_missing_export_policy
            .with_label_values(&[peer])
            .get()
    }

    /// Set the number of prefixes in the Loc-RIB for an AFI/SAFI.
    pub fn set_loc_rib_prefixes(&self, family: &str, count: i64) {
        let inner = &self.0;
        let slot = match family {
            "ipv4_unicast" => 0,
            "ipv6_unicast" => 1,
            _ => {
                inner
                    .rib_loc_prefixes
                    .with_label_values(&[family])
                    .set(count);
                return;
            }
        };
        inner.rib_loc_unicast[slot]
            .get_or_init(|| {
                inner.series_resolves.fetch_add(1, Ordering::Relaxed);
                inner.rib_loc_prefixes.with_label_values(&[family])
            })
            .set(count);
    }

    /// Set the number of unique attribute sets in the daemon-wide
    /// cross-peer intern table (LAN-336). O(1). Refreshed at every
    /// insert/remove batch seam so reclaim regressions surface as a
    /// monotonic slope, never a stale flat line.
    pub fn set_rib_attr_intern_global_size(&self, count: i64) {
        self.0.rib_attr_intern_global_size.set(count);
    }

    /// Count one expired injection lease generation (ADR-0141). The caller
    /// bounds the owner label.
    pub fn record_injection_lease_expiry(&self, owner: &str) {
        self.0
            .injection_lease_expiries
            .with_label_values(&[owner])
            .inc();
    }

    /// Set the number of injection lease owners in the lease table.
    pub fn set_injection_leases(&self, count: i64) {
        self.0.injection_leases.set(count);
    }

    /// Set the number of retained events in the bounded route-event
    /// history ring.
    pub fn set_route_event_history_depth(&self, count: i64) {
        self.0.route_event_history_depth.set(count);
    }

    /// Set the configured capacity of the bounded route-event history
    /// ring.
    pub fn set_route_event_history_capacity(&self, count: i64) {
        self.0.route_event_history_capacity.set(count);
    }

    /// Record one RFC 9107 ORR SPF computation.
    pub fn record_orr_spf_run(&self) {
        self.0.orr_spf_runs_total.inc();
    }

    /// Set the cached ORR topology node count.
    pub fn set_orr_topology_nodes(&self, count: i64) {
        self.0.orr_topology_nodes.set(count);
    }

    /// Set the cached ORR topology usable-link count.
    pub fn set_orr_topology_links(&self, count: i64) {
        self.0.orr_topology_links.set(count);
    }

    /// Set the number of configured ORR vantages that do not resolve to
    /// a topology node.
    pub fn set_orr_unresolved_vantages(&self, count: i64) {
        self.0.orr_unresolved_vantages.set(count);
    }

    /// Set all five fixed ORR input-classification series. Calling this with
    /// the default diagnostics resets every series to zero when ORR is idle.
    pub fn set_orr_input_diagnostics(&self, values: [u64; 5]) {
        for (classification, value) in ORR_INPUT_CLASSIFICATIONS.iter().zip(values) {
            self.0
                .orr_input_objects
                .with_label_values(&[classification])
                .set(i64::try_from(value).unwrap_or(i64::MAX));
        }
    }

    /// Record events missed by a live subscriber or a shared event bridge.
    pub fn record_event_stream_lagged(&self, service: &str, source: &str, missed: u64) {
        if missed == 0 {
            return;
        }
        self.0
            .event_stream_lagged
            .with_label_values(&[service, source])
            .inc_by(missed);
    }

    /// Record one session lifecycle event evicted from the bounded history ring.
    pub fn record_session_event_history_evicted(&self) {
        self.0.session_event_history_evicted.inc();
    }

    /// Record one session state change dropped because its source channel was full.
    pub fn record_session_state_change_source_channel_full(&self) {
        self.0
            .session_event_source_dropped
            .with_label_values(&["state_change", "channel_full"])
            .inc();
    }

    /// Record one session state change dropped because its source channel was closed.
    pub fn record_session_state_change_source_channel_closed(&self) {
        self.0
            .session_event_source_dropped
            .with_label_values(&["state_change", "channel_closed"])
            .inc();
    }

    /// Record one session notification dropped because its source channel was full.
    pub fn record_session_notification_source_channel_full(&self) {
        self.0
            .session_event_source_dropped
            .with_label_values(&["notification", "channel_full"])
            .inc();
    }

    /// Record one session notification dropped because its source channel was closed.
    pub fn record_session_notification_source_channel_closed(&self) {
        self.0
            .session_event_source_dropped
            .with_label_values(&["notification", "channel_closed"])
            .inc();
    }

    /// Seed the event-stream lag counter at 0 for a live watcher or shared
    /// bridge so Prometheus `increase()` sees the first loss.
    pub fn seed_event_stream_lagged(&self, service: &str, source: &str) {
        let _ = self
            .0
            .event_stream_lagged
            .with_label_values(&[service, source]);
    }

    /// Increment the current live event-stream subscriber gauge and seed the
    /// matching lag counter at 0.
    pub fn inc_event_stream_subscriber(&self, service: &str, source: &str) {
        self.seed_event_stream_lagged(service, source);
        self.0
            .event_stream_subscribers
            .with_label_values(&[service, source])
            .inc();
    }

    /// Decrement the current live event-stream subscriber gauge.
    pub fn dec_event_stream_subscriber(&self, service: &str, source: &str) {
        self.0
            .event_stream_subscribers
            .with_label_values(&[service, source])
            .dec();
    }

    /// Create a guard that increments the live event-stream subscriber
    /// gauge and decrements it when the stream is dropped.
    #[must_use]
    pub fn event_stream_subscriber_guard(
        &self,
        service: &'static str,
        source: &'static str,
    ) -> EventStreamSubscriberGuard {
        self.inc_event_stream_subscriber(service, source);
        EventStreamSubscriberGuard {
            metrics: self.clone(),
            service,
            source,
        }
    }

    /// Count an admitted RPC until its response body ends or is dropped.
    /// Use the static inventory path or `unknown`, never the request URI.
    #[must_use]
    pub fn grpc_request_guard(&self, method: &'static str) -> GrpcRequestGuard {
        let gauge = self.0.grpc_requests_in_flight.with_label_values(&[method]);
        gauge.inc();
        GrpcRequestGuard(gauge)
    }

    /// Observe time to headers or earlier termination for an admitted RPC.
    /// Use the same inventory label as [`Self::grpc_request_guard`] and
    /// `response`, `error` or `cancelled` for the result at this boundary.
    pub fn observe_grpc_request_duration(
        &self,
        method: &'static str,
        result: &'static str,
        elapsed: std::time::Duration,
    ) {
        self.0
            .grpc_request_duration_seconds
            .with_label_values(&[method, result])
            .observe(elapsed.as_secs_f64());
    }

    /// Record an ADR-0064 gRPC authorization decision.
    ///
    /// Raw paths, listener addresses and principals belong in structured
    /// logs, not Prometheus labels.
    pub fn record_grpc_authz_decision(
        &self,
        tier: &str,
        result: &str,
        authn: &str,
        listener_max_tier: &str,
    ) {
        self.0
            .grpc_authz_decisions
            .with_label_values(&[tier, result, authn, listener_max_tier])
            .inc();
    }

    /// Record one rejected inbound TLS handshake, before request authorization.
    /// Certificate contents, principals, and listener/peer addresses are never labels.
    pub fn record_grpc_tls_handshake_failure(
        &self,
        reason: crate::reason_labels::GrpcTlsHandshakeFailureReason,
    ) {
        self.0
            .grpc_tls_handshake_failures
            .with_label_values(&[reason.as_str()])
            .inc();
    }

    /// Record a credential-generation reload attempt. The only labels are
    /// `success` and `failure`; listener paths and errors remain in logs.
    pub fn record_grpc_credential_reload(&self, outcome: &str) {
        debug_assert!(matches!(outcome, "success" | "failure"));
        self.0
            .grpc_credential_reloads
            .with_label_values(&[outcome])
            .inc();
    }

    /// Record one SIGHUP reload task terminal outcome.
    pub fn record_sighup_reload_outcome(&self, outcome: SighupReloadOutcome) {
        self.0
            .sighup_reload_outcomes
            .with_label_values(&[outcome.as_str()])
            .inc();
    }

    /// Record one SIGHUP notification the daemon received during a reload.
    pub fn record_sighup_signal_coalesced(&self) {
        self.0.sighup_signals_coalesced.inc();
    }

    /// Record a confirmed config transaction lifecycle transition.
    ///
    /// Labels are deliberately bounded:
    /// - `operation`: `"confirm"`, `"abort"`, `"auto_revert"`, or
    ///   `"boot_revert"` (unconfirmed journal reverted at daemon startup).
    /// - `outcome`: `"success"` or `"failure"`.
    pub fn record_config_transaction_lifecycle(&self, operation: &str, outcome: &str) {
        debug_assert!(
            matches!(
                operation,
                "confirm" | "abort" | "auto_revert" | "boot_revert"
            ),
            "unbounded config-transaction lifecycle operation label: {operation:?}"
        );
        debug_assert!(
            matches!(outcome, "success" | "failure"),
            "unbounded config-transaction lifecycle outcome label: {outcome:?}"
        );
        self.0
            .config_transaction_lifecycle
            .with_label_values(&[operation, outcome])
            .inc();
    }

    /// Align `bgp_max_prefix_exceeded_total` series for `peer` with the
    /// configured bounds: seed each configured bound at zero and remove
    /// series for bounds no longer configured. An existing count for a bound
    /// that stays configured is preserved.
    pub fn sync_max_prefix_exceeded_bounds<'a, I>(&self, peer: &str, bounds: I)
    where
        I: IntoIterator<Item = (&'a str, &'a str)>,
        I::IntoIter: Clone,
    {
        let counters = &self.0.max_prefix_exceeded;
        let bounds = bounds.into_iter();
        // Only this peer's previously configured bounds can disappear.
        // Replay the small scope iterator rather than copying label strings.
        let removed = counters.take_by(peer, |child| {
            let metric = child.metric();
            let label = |name: &str| {
                metric
                    .get_label()
                    .iter()
                    .find(|label| label.name() == name)
                    .map(prometheus::proto::LabelPair::value)
            };
            let pair = label("family").zip(label("stage"));
            !bounds.clone().any(|bound| Some(bound) == pair)
        });
        counters.reap_entries(&removed);
        for (family, stage) in bounds {
            counters.with_label_values(&max_prefix_label_values(peer, family, stage));
        }
    }

    /// Record one max-prefix shutdown for the failed peer, family and stage.
    pub fn record_max_prefix_exceeded(&self, peer: &str, family: &str, stage: &str) {
        self.0
            .max_prefix_exceeded
            .with_label_values(&max_prefix_label_values(peer, family, stage))
            .inc();
    }

    /// Count one net-new Add-Path ID attempted beyond the cap. Repeated
    /// withheld IDs count again; an admitted-ID replacement does not.
    pub fn record_add_path_receive_limit_attempt(&self, peer: &str, family: &str, action: &str) {
        debug_assert!(matches!(
            family,
            "ipv4_unicast"
                | "ipv6_unicast"
                | "l3vpn_ipv4_unicast"
                | "l3vpn_ipv6_unicast"
                | "ipv4_labeled_unicast"
                | "ipv6_labeled_unicast"
        ));
        debug_assert!(matches!(action, "shutdown" | "block" | "warning"));
        self.0
            .add_path_receive_limit_attempts
            .with_label_values(&[peer, family, action])
            .inc();
    }

    /// Publish one authoritative max-prefix accounting bound.
    ///
    /// `family` is deliberately bounded to the aggregate and the families
    /// whose independent limits are enforced by the session actor; only the
    /// unicast families have a `received` stage.
    /// An unlimited bound keeps its usage series but removes limit, headroom,
    /// and blocking instead of manufacturing a misleading zero.
    pub fn set_max_prefix_capacity(
        &self,
        peer: &str,
        family: &str,
        stage: &str,
        usage: usize,
        limit: Option<u32>,
    ) {
        let labels = max_prefix_label_values(peer, family, stage);
        let usage = i64::try_from(usage).unwrap_or(i64::MAX);
        self.0
            .max_prefix_usage
            .with_label_values(&labels)
            .set(usage);
        if let Some(limit) = limit {
            self.0
                .max_prefix_limit
                .with_label_values(&labels)
                .set(i64::from(limit));
            self.0
                .max_prefix_headroom
                .with_label_values(&labels)
                .set(i64::from(
                    limit.saturating_sub(u32::try_from(usage).unwrap_or(u32::MAX)),
                ));
        } else {
            let _ = self.0.max_prefix_limit.remove_label_values(&labels);
            let _ = self.0.max_prefix_headroom.remove_label_values(&labels);
            let _ = self.0.max_prefix_blocking.remove_label_values(&labels);
        }
    }

    /// Remove one bound's usage, limit, and headroom series for a peer. The
    /// received bounds use this while unset: without one the session does
    /// not track rejected identities, so no usage is published.
    pub fn remove_max_prefix_capacity(&self, peer: &str, family: &str, stage: &str) {
        let labels = max_prefix_label_values(peer, family, stage);
        let _ = self.0.max_prefix_usage.remove_label_values(&labels);
        let _ = self.0.max_prefix_limit.remove_label_values(&labels);
        let _ = self.0.max_prefix_headroom.remove_label_values(&labels);
        let _ = self.0.max_prefix_blocking.remove_label_values(&labels);
    }

    /// Publish whether an inbound `block` episode is open for one bound.
    pub fn set_max_prefix_blocking(&self, peer: &str, family: &str, stage: &str, blocking: bool) {
        self.0
            .max_prefix_blocking
            .with_label_values(&max_prefix_label_values(peer, family, stage))
            .set(i64::from(blocking));
    }

    /// Count one net-new prefix withheld by a full bound under `block`.
    /// Carries no prefix label: the withheld set is the unbounded quantity
    /// the limit exists to contain.
    pub fn record_max_prefix_blocked(&self, peer: &str, family: &str, stage: &str) {
        self.0
            .max_prefix_blocked
            .with_label_values(&max_prefix_label_values(peer, family, stage))
            .inc();
    }

    /// Count one warning-threshold crossing for a bound.
    pub fn record_max_prefix_warning(&self, peer: &str, family: &str, stage: &str) {
        self.0
            .max_prefix_warning
            .with_label_values(&max_prefix_label_values(peer, family, stage))
            .inc();
    }

    /// Remove every max-prefix capacity series owned by one live session.
    ///
    /// This is narrower than [`Self::reap_peer_series`]: session teardown
    /// must not erase durable peer counters such as max-prefix exceed events.
    pub fn reap_max_prefix_capacity(&self, peer: &str) {
        self.0.max_prefix_usage.reap_peer(peer);
        self.0.max_prefix_limit.reap_peer(peer);
        self.0.max_prefix_headroom.reap_peer(peer);
        self.0.max_prefix_blocking.reap_peer(peer);
    }

    /// Publish one peer's outbound unicast capacity for one family
    /// (ADR-0113). Mirrors [`Self::set_max_prefix_capacity`]: an unlimited
    /// family keeps usage and blocking but removes limit and headroom
    /// rather than exporting a stale finite value.
    pub fn set_outbound_prefix_capacity(
        &self,
        peer: &str,
        family: &str,
        usage: usize,
        limit: Option<u32>,
        blocking: bool,
    ) {
        debug_assert!(matches!(family, "ipv4_unicast" | "ipv6_unicast"));
        let labels = [peer, family];
        if usage == usize::MAX {
            if self
                .0
                .outbound_prefix_usage
                .remove_label_values(&labels)
                .is_ok()
            {
                self.retire_peer_series_bindings();
            }
            let _ = self.0.outbound_prefix_headroom.remove_label_values(&labels);
        } else {
            self.0
                .outbound_prefix_usage
                .with_label_values(&labels)
                .set(i64::try_from(usage).unwrap_or(i64::MAX));
        }
        self.0
            .outbound_prefix_blocking
            .with_label_values(&labels)
            .set(i64::from(blocking));
        if let Some(limit) = limit {
            self.0
                .outbound_prefix_limit
                .with_label_values(&labels)
                .set(i64::from(limit));
            if usage != usize::MAX {
                self.0
                    .outbound_prefix_headroom
                    .with_label_values(&labels)
                    .set(i64::from(
                        limit.saturating_sub(u32::try_from(usage).unwrap_or(u32::MAX)),
                    ));
            }
        } else {
            let _ = self.0.outbound_prefix_limit.remove_label_values(&labels);
            let _ = self.0.outbound_prefix_headroom.remove_label_values(&labels);
        }
    }

    /// [`Self::set_outbound_prefix_capacity`] for a family that was already
    /// unlimited: its limit and headroom series are absent, so the frequent
    /// per-envelope refresh skips removing them (a failed removal formats an
    /// error message).
    pub fn set_outbound_prefix_usage(
        &self,
        peer: &str,
        family: &str,
        usage: usize,
        blocking: bool,
    ) {
        debug_assert!(matches!(family, "ipv4_unicast" | "ipv6_unicast"));
        let labels = [peer, family];
        if usage == usize::MAX {
            if self
                .0
                .outbound_prefix_usage
                .remove_label_values(&labels)
                .is_ok()
            {
                self.retire_peer_series_bindings();
            }
        } else {
            self.0
                .outbound_prefix_usage
                .with_label_values(&labels)
                .set(i64::try_from(usage).unwrap_or(i64::MAX));
        }
        self.0
            .outbound_prefix_blocking
            .with_label_values(&labels)
            .set(i64::from(blocking));
    }

    /// Count net-new prefixes one batch dropped for a peer and family.
    /// Deliberately carries no prefix label: the blocked set is exactly the
    /// unbounded quantity ADR-0113 refuses to inventory.
    pub fn record_outbound_prefix_blocked(&self, peer: &str, family: &str, blocked: u64) {
        debug_assert!(matches!(family, "ipv4_unicast" | "ipv6_unicast"));
        self.0
            .outbound_prefix_blocked
            .with_label_values(&[peer, family])
            .inc_by(blocked);
    }

    /// Remove every outbound capacity gauge owned by one live session.
    /// The blocked-attempt counter is durable peer history and survives, as
    /// `max_prefix_exceeded` does across an inbound teardown.
    ///
    /// The family set is closed (see [`Self::set_outbound_prefix_capacity`]),
    /// so exact tuples are removed instead of scanning every peer's series:
    /// each departure in a burst of session downs must not cost O(peers).
    pub fn reap_outbound_prefix_capacity(&self, peer: &str) {
        let mut bound_removed = false;
        for family in ["ipv4_unicast", "ipv6_unicast"] {
            let labels = [peer, family];
            bound_removed |= self
                .0
                .outbound_prefix_usage
                .remove_label_values(&labels)
                .is_ok();
            let _ = self.0.outbound_prefix_limit.remove_label_values(&labels);
            let _ = self.0.outbound_prefix_headroom.remove_label_values(&labels);
            bound_removed |= self
                .0
                .outbound_prefix_blocking
                .remove_label_values(&labels)
                .is_ok();
        }
        if bound_removed {
            self.retire_peer_series_bindings();
        }
    }

    /// Record a rejected ORF update, preserving the installed family filter.
    pub fn record_orf_capacity_rejection(&self, peer: &str, family: &str) {
        debug_assert!(matches!(family, "ipv4_unicast" | "ipv6_unicast"));
        self.0
            .orf_capacity_rejections
            .with_label_values(&[peer, family])
            .inc();
    }

    /// Record outbound work of any family that the peer writer channel did
    /// not accept (full or closed).
    pub fn record_outbound_route_drop(&self, peer: &str) {
        self.0.outbound_route_drops.with_label_values(&[peer]).inc();
    }

    /// Record an End-of-RIB marker the peer writer channel did not accept.
    /// An End-of-RIB is not route work, so it is not counted as a route drop.
    pub fn record_outbound_eor_deferral(&self, peer: &str) {
        self.0
            .outbound_eor_deferrals
            .with_label_values(&[peer])
            .inc();
    }

    /// Export every refusal reason for `peer` at zero.
    pub fn initialize_outbound_commit_refusal_series(&self, peer: &str) {
        for reason in crate::reason_labels::OutboundCommitRefusal::ALL {
            let _ = self
                .0
                .outbound_commit_refusals
                .with_label_values(&[peer, reason.as_str()]);
        }
    }

    /// Record an outbound transaction refused before the peer writer.
    pub fn record_outbound_commit_refusal(
        &self,
        peer: &str,
        reason: crate::reason_labels::OutboundCommitRefusal,
    ) {
        self.0
            .outbound_commit_refusals
            .with_label_values(&[peer, reason.as_str()])
            .inc();
    }

    /// Record a park episode: an inbound route message or ORF update is
    /// held, for a full RIB channel or the fleet-wide ingest bound (ADR-0078:
    /// the session parks input instead of dropping).
    pub fn record_inbound_rib_backpressure(
        &self,
        peer: &str,
        cause: crate::reason_labels::InboundRibBackpressureCause,
    ) {
        self.0
            .inbound_rib_backpressure
            .with_label_values(&[peer, cause.as_str()])
            .inc();
    }

    /// Record a hold-timer expiry converted to a re-arm because
    /// unprocessed peer input was pending (ADR-0078).
    pub fn record_hold_timer_rearmed_pending_input(&self, peer: &str) {
        self.0
            .hold_timer_rearmed_pending_input
            .with_label_values(&[peer])
            .inc();
    }

    /// Count a writer's send-hold expiry even if its session already ended.
    pub fn record_send_hold_expiration(&self, peer: &str) {
        self.0
            .send_hold_expirations
            .with_label_values(&[peer])
            .inc();
    }

    /// Set the number of peers currently registered with the RIB manager
    /// for outbound route distribution.
    pub fn set_rib_outbound_registered_peers(&self, count: i64) {
        self.0.rib_outbound_registered_peers.set(count);
    }

    /// Set the number of update groups with at least one member.
    pub fn set_update_groups(&self, count: i64) {
        self.0.update_groups.set(count);
    }

    /// Set the member count of one update group.
    pub fn set_update_group_members(&self, group: &str, count: i64) {
        self.0
            .update_group_members
            .with_label_values(&[group])
            .set(count);
    }

    /// Remove an emptied update group's member-count series.
    pub fn remove_update_group_members(&self, group: &str) {
        // Removal fails only if the series never existed — fine either way.
        let _ = self.0.update_group_members.remove_label_values(&[group]);
    }

    /// Sentinel value of [`Self::set_peer_update_group`] for a peer on the
    /// ungrouped (per-peer) fallback path. Real group ids start at 0, so a
    /// negative value cannot collide with one.
    pub const UPDATE_GROUP_UNGROUPED: i64 = -1;

    /// Set the update-group id a peer currently belongs to. Pass the
    /// stable group id for a grouped peer (matching the `group` label of
    /// [`Self::set_update_group_members`]) or [`Self::UPDATE_GROUP_UNGROUPED`]
    /// for a fallback/ungrouped peer.
    pub fn set_peer_update_group(&self, peer: &str, group_id: i64) {
        self.0
            .peer_update_group
            .with_label_values(&[peer])
            .set(group_id);
    }

    /// Remove a peer's update-group series when its outbound membership ends.
    pub fn remove_peer_update_group(&self, peer: &str) {
        if self
            .0
            .peer_update_group
            .remove_label_values(&[peer])
            .is_ok()
        {
            self.retire_peer_series_bindings();
        }
    }

    /// Read a peer's update-group-id gauge. Test/diagnostic helper.
    #[must_use]
    pub fn peer_update_group(&self, peer: &str) -> i64 {
        self.0.peer_update_group.with_label_values(&[peer]).get()
    }

    /// Record an update-group membership change for a registered peer.
    pub fn record_update_group_regroup(&self) {
        self.0.update_group_regroups.inc();
    }

    /// Set the number of peers on the ungrouped (per-peer) fallback path.
    pub fn set_update_group_fallback_peers(&self, count: i64) {
        self.0.update_group_fallback_peers.set(count);
    }

    /// Set the total withdrawal-residue entry count (group tombstones +
    /// per-member pending extra withdraws) held for dirty update-group
    /// members.
    pub fn set_update_group_residue_entries(&self, count: i64) {
        self.0.update_group_residue_entries.set(count);
    }

    /// Set the transient common-family recovery key inventory.
    pub fn set_update_group_recovery_entries(&self, count: i64) {
        self.0.update_group_recovery_entries.set(count);
    }

    /// Set the retained recovery capacity charge, not allocator bytes or RSS.
    pub fn set_update_group_recovery_bytes(&self, count: i64) {
        self.0.update_group_recovery_bytes.set(count);
    }

    /// Set the high-water capacity reservation charge, including overlap.
    pub fn set_update_group_recovery_peak_bytes(&self, count: i64) {
        self.0.update_group_recovery_peak_bytes.set(count);
    }

    /// Export the fixed per-peer and per-daemon recovery capacity caps.
    pub fn set_update_group_recovery_limit_bytes(&self, peer: i64, daemon: i64) {
        let limits = &self.0.update_group_recovery_limit_bytes;
        limits.with_label_values(&["peer"]).set(peer);
        limits.with_label_values(&["daemon"]).set(daemon);
    }

    /// Record entry into a conservative common-family recovery fallback.
    pub fn record_update_group_recovery_fallback(
        &self,
        cause: crate::reason_labels::UpdateGroupRecoveryFallbackCause,
    ) {
        self.0
            .update_group_recovery_fallback
            .with_label_values(&[cause.as_str()])
            .inc();
    }

    /// Record one small UPDATE admitted ahead of queued session work.
    pub fn record_rib_inbound_overtake(&self, seam: RibInboundOvertakeSeam) {
        self.0
            .rib_inbound_overtake
            .with_label_values(&[seam.as_str()])
            .inc();
    }

    /// Record one paced RIB refusal, restart or recovery handoff.
    pub fn record_rib_paced_fallback(
        &self,
        job: crate::reason_labels::PacedJob,
        cause: crate::reason_labels::PacedFallbackCause,
    ) {
        self.0
            .rib_paced_fallback
            .with_label_values(&[job.as_str(), cause.as_str()])
            .inc();
    }

    /// Set the total exception-lane runner-up entry count across
    /// per-client-best update groups (ADR-0126).
    pub fn set_update_group_runner_up_entries(&self, count: i64) {
        self.0.update_group_runner_up_entries.set(count);
    }

    /// Set the number of export-chain payloads currently retained by the
    /// update-group registry for live groups and transitions.
    pub fn set_update_group_interned_chains(&self, count: i64) {
        self.0.update_group_interned_chains.set(count);
    }

    /// Set the number of update-group fingerprint keys created
    /// (append-only for the process lifetime).
    pub fn set_update_group_keys(&self, count: i64) {
        self.0.update_group_keys.set(count);
    }

    /// Record a route rejected by the session's exact one-route export
    /// probe before the RIB commits it to Adj-RIB-Out.
    ///
    /// `family` uses the daemon's bounded OpenConfig-style AFI/SAFI labels;
    /// `reason` is the canonical typed exact-export vocabulary.
    pub fn record_exact_export_rejection(
        &self,
        peer: &str,
        family: &str,
        reason: crate::reason_labels::ExactExportReason,
    ) {
        let family = Self::exact_export_family_label(family);
        let reason = reason.as_str();
        self.0
            .exact_export_rejections
            .with_label_values(&[peer, family, reason])
            .inc();
    }

    /// Record a session establishment that withholds a negotiated family from
    /// export, e.g. eBGP IPv6 unicast over IPv4 transport with no usable IPv6
    /// next hop. The family stays withheld until a reload supplies what it
    /// lacks, which restores export without a session reset. The routes are
    /// never offered to the exact-export probe, so
    /// [`Self::record_exact_export_rejection`] does not see them.
    pub fn record_export_family_suppressed(
        &self,
        peer: &str,
        family: &str,
        reason: crate::reason_labels::ExactExportReason,
    ) {
        // Callers pass a canonical family literal; the v1 checker traces it.
        debug_assert_eq!(Self::exact_export_family_label(family), family);
        self.0
            .export_family_suppressed
            .with_label_values(&[peer, family, reason.as_str()])
            .inc();
    }

    /// Materialize the zero series [`Self::record_export_family_suppressed`]
    /// can move, so a range query sees the first session's increment.
    pub fn initialize_export_family_suppressed_series(
        &self,
        peer: &str,
        family: &str,
        reason: crate::reason_labels::ExactExportReason,
    ) {
        // Callers pass a canonical family literal; the v1 checker traces it.
        debug_assert_eq!(Self::exact_export_family_label(family), family);
        self.0
            .export_family_suppressed
            .with_label_values(&[peer, family, reason.as_str()])
            .inc_by(0);
    }

    /// The canonical exact-export family label for `family`, or
    /// `"unknown"` for a family outside the configured vocabulary. Public
    /// so a cross-crate test can pin the label set against the wire
    /// crate's one family list.
    #[must_use]
    pub fn exact_export_family_label(family: &str) -> &str {
        match family {
            "ipv4_unicast"
            | "ipv6_unicast"
            | "ipv4_flowspec"
            | "ipv6_flowspec"
            | "l2vpn_evpn"
            | "linkstate"
            | "linkstate_vpn"
            | "l3vpn_ipv4_unicast"
            | "l3vpn_ipv6_unicast"
            | "ipv4_labeled_unicast"
            | "ipv6_labeled_unicast"
            | "rtc"
            | "l3vpn_ipv4_flowspec"
            | "l3vpn_ipv6_flowspec" => family,
            _ => "unknown",
        }
    }

    /// Materialize zero-valued exact-export rejection children for one peer's
    /// configured, supported families.
    ///
    /// Prometheus range functions need a pre-event sample to observe the first
    /// increment. Families and reasons remain bounded by the same canonical
    /// vocabularies used by [`Self::record_exact_export_rejection`].
    pub fn initialize_exact_export_rejection_series<'a>(
        &self,
        peer: &str,
        families: impl IntoIterator<Item = &'a str>,
    ) {
        use crate::reason_labels::ExactExportReason;
        for family in families {
            let family = Self::exact_export_family_label(family);
            let label_stack_family = matches!(
                family,
                "l3vpn_ipv4_unicast"
                    | "l3vpn_ipv6_unicast"
                    | "ipv4_labeled_unicast"
                    | "ipv6_labeled_unicast"
            );
            for reason in ExactExportReason::ALL {
                // Only label-stack families can hit the label-count reason;
                // skip a zero series that can never move.
                if reason == ExactExportReason::MultipleLabelsNotNegotiated && !label_stack_family {
                    continue;
                }
                // Only IPv4 unicast needs the session's own IPv4 next hop.
                if reason == ExactExportReason::MissingIpv4NextHop && family != "ipv4_unicast" {
                    continue;
                }
                self.0
                    .exact_export_rejections
                    .with_label_values(&[peer, family, reason.as_str()])
                    .inc_by(0);
            }
        }
    }

    /// Record a `PeerUp` that replaced a still-registered outbound sender
    /// for the same peer address (two sessions overlapped — collision
    /// window).
    pub fn record_rib_outbound_registration_replaced(&self, peer: &str) {
        self.0
            .rib_outbound_registration_replaced
            .with_label_values(&[peer])
            .inc();
    }

    /// Record a `PeerDown`/`PeerGracefulRestart` discarded because its
    /// session id did not match the registered session for the peer (a
    /// stale teardown from a superseded session).
    pub fn record_rib_stale_peer_down_ignored(&self, peer: &str) {
        self.0
            .rib_stale_peer_down_ignored
            .with_label_values(&[peer])
            .inc();
    }

    /// Record a session-scoped RIB message (the combined unicast / `FlowSpec` /
    /// EVPN routes envelope; separate BGP-LS, VPN, labeled-unicast, and
    /// RT-Constrain route variants; End-of-RIB; route-refresh
    /// begin/end/request; ORF update; or slow-peer state)
    /// discarded because its session is superseded or the peer has no
    /// registered session. A deferred live session already owns ingress.
    ///
    pub fn record_rib_stale_session_message_ignored(
        &self,
        peer: &str,
        kind: StaleSessionMessageKind,
    ) {
        self.0
            .rib_stale_session_message_ignored
            .with_label_values(&[peer, kind.as_str()])
            .inc();
    }

    /// Record an outbound registration failover: the active session for a
    /// peer address went down while another live session for the same
    /// address remained, and the registration was handed to the survivor
    /// instead of being torn down (collision-window interleaving where the
    /// loser's `PeerUp` replaced the winner's registration).
    pub fn record_rib_outbound_registration_failover(&self, peer: &str) {
        self.0
            .rib_outbound_registration_failover
            .with_label_values(&[peer])
            .inc();
    }

    /// Record a dirty-peer resync timer fire.
    ///
    /// `outcome` is bounded: `"cleared"`, `"still_dirty"` or `"owing"`.
    pub fn record_rib_dirty_resync(&self, outcome: &str) {
        debug_assert!(
            matches!(outcome, "cleared" | "still_dirty" | "owing"),
            "unbounded dirty-resync outcome label: {outcome:?}"
        );
        self.0.rib_dirty_resync.with_label_values(&[outcome]).inc();
    }

    /// Record a private family a peer began to owe whole.
    pub fn record_rib_outbound_owing_flip(&self) {
        self.0.rib_outbound_owing_flips.inc();
    }

    /// Observe one receiver's eviction or deferred EVPN recovery build.
    /// A refused data commit still incurred the build cost. Preflight refusals did not.
    pub fn observe_rib_outbound_eviction_recovery(
        &self,
        commit_refused: bool,
        duration: std::time::Duration,
    ) {
        let outcome = if commit_refused {
            "commit_refused"
        } else {
            "processed"
        };
        self.0
            .rib_outbound_eviction_recovery_seconds
            .with_label_values(&[outcome])
            .observe(duration.as_secs_f64());
    }

    /// Observe one owed-route drain step toward one receiver. `scope` is
    /// `cursor`, `keyed` or `whole`.
    pub fn observe_rib_outbound_owed_drain_step(&self, scope: &str, duration: std::time::Duration) {
        debug_assert!(
            OWED_DRAIN_STEP_SCOPES.contains(&scope),
            "unbounded owed-drain step scope label: {scope:?}"
        );
        self.0
            .rib_outbound_owed_drain_step_seconds
            .with_label_values(&[scope])
            .observe(duration.as_secs_f64());
    }

    /// Record one terminal actor-owned RIB export-policy transition.
    pub fn record_rib_policy_transition_outcome(&self, outcome: RibPolicyTransitionOutcome) {
        self.0
            .rib_policy_transition_outcomes
            .with_label_values(&[outcome.as_str()])
            .inc();
    }

    /// Record one failed `/readyz` probe.
    pub fn record_readiness_probe_failure(
        &self,
        reason: crate::reason_labels::ReadinessProbeFailureReason,
    ) {
        self.0
            .readiness_probe_failures
            .with_label_values(&[reason.as_str()])
            .inc();
    }

    /// Record one liveness sample that withheld the systemd watchdog ping.
    pub fn record_systemd_watchdog_ping_skipped(&self) {
        self.0.systemd_watchdog_pings_skipped.inc();
    }

    /// Record one crash of the metrics/readiness HTTP server: an unexpected
    /// exit or a failed start.
    pub fn record_metrics_server_crash(&self) {
        self.0
            .management_server_crashes
            .with_label_values(&[MANAGEMENT_SERVER_METRICS])
            .inc();
    }

    /// Record one crash of the gRPC server: an unexpected exit of a run, or a
    /// restart whose listeners could not start.
    pub fn record_grpc_server_crash(&self) {
        self.0
            .management_server_crashes
            .with_label_values(&[MANAGEMENT_SERVER_GRPC])
            .inc();
    }

    /// Publish whether the latest RIB sample was a stalled readiness answer.
    pub fn set_rib_stalled(&self, stalled: bool) {
        self.0.rib_stalled.set(i64::from(stalled));
    }

    /// Set sampled raw rows, weighted credit units and live whole-table operations.
    pub fn set_rib_outbound_credit(&self, rows: i64, units: i64, operations: i64) {
        self.0.rib_outbound_credit_rows.set(rows);
        self.0.rib_outbound_credit_units.set(units);
        self.0.rib_outbound_operations_live.set(operations);
    }

    /// Read the row-credit-in-use gauge. Test/diagnostic helper.
    #[must_use]
    pub fn rib_outbound_credit_rows(&self) -> i64 {
        self.0.rib_outbound_credit_rows.get()
    }

    /// Read the live whole-table operation gauge. Test/diagnostic helper.
    #[must_use]
    pub fn rib_outbound_operations_live(&self) -> i64 {
        self.0.rib_outbound_operations_live.get()
    }

    /// Set the sampled number of peers awaiting an outbound resync.
    pub fn set_rib_outbound_dirty_peers(&self, count: i64) {
        self.0.rib_outbound_dirty_peers.set(count);
    }

    /// Set the sampled age of the oldest wait for an outbound resync.
    pub fn set_rib_outbound_dirty_oldest_seconds(&self, seconds: i64) {
        self.0.rib_outbound_dirty_oldest_seconds.set(seconds);
    }

    /// Set the sampled number of Established sessions awaiting outbound
    /// registration and the age of the oldest such wait.
    pub fn set_rib_outbound_registration_pending(&self, peers: i64, oldest_seconds: i64) {
        self.0.rib_outbound_registration_pending_peers.set(peers);
        self.0
            .rib_outbound_registration_pending_oldest_seconds
            .set(oldest_seconds);
    }

    /// Set the sampled depth of the RIB manager ingest channel.
    pub fn set_rib_ingest_channel_depth(&self, depth: i64) {
        self.0.rib_ingest_channel_depth.set(depth);
    }

    /// Record a successful RFC 7999 kernel discard install.
    pub fn record_blackhole_discard_installed(&self) {
        self.0.blackhole_discard_installed.inc();
    }

    /// Record a successful RFC 7999 kernel discard removal.
    pub fn record_blackhole_discard_withdrawn(&self) {
        self.0.blackhole_discard_withdrawn.inc();
    }

    /// Record a marker-matching kernel discard route adopted by the
    /// ADR-0079 startup sweep.
    pub fn record_blackhole_discard_adopted(&self) {
        self.0.blackhole_discard_adopted.inc();
    }

    /// Record an adopted-but-unclaimed kernel discard route reaped after
    /// the post-startup deferral.
    pub fn record_blackhole_discard_reaped(&self) {
        self.0.blackhole_discard_reaped.inc();
    }

    /// Record a rejected RFC 7999 kernel-discard candidate.
    ///
    /// `reason` is expected to be `broad_prefix`, `not_ebgp`,
    /// `active_limit_exceeded`, or `install_rate_limited`.
    pub fn record_blackhole_discard_rejected(&self, reason: &str) {
        self.0
            .blackhole_discard_rejected
            .with_label_values(&[reason])
            .inc();
    }

    /// Record a kernel apply failure for RFC 7999 discard state.
    ///
    /// `action` is expected to be `setup`, `install`, `remove`, or `dump`.
    pub fn record_blackhole_discard_kernel_failure(&self, action: &str) {
        self.0
            .blackhole_discard_kernel_failures
            .with_label_values(&[action])
            .inc();
    }

    /// Set the number of receipt-authorized BLACKHOLE rows.
    pub fn set_blackhole_discard_active(&self, active: usize) {
        self.0
            .blackhole_discard_active
            .set(i64::try_from(active).unwrap_or(i64::MAX));
    }

    /// Record a successful general unicast FIB route install or replace.
    pub fn record_fib_route_installed(&self) {
        self.0.fib_routes_installed.inc();
    }

    /// Record a successful daemon-owned general unicast FIB route removal.
    pub fn record_fib_route_withdrawn(&self) {
        self.0.fib_routes_withdrawn.inc();
    }

    /// Record a rejected general unicast FIB route candidate.
    pub fn record_fib_route_rejected(&self, reason: &str) {
        self.record_fib_routes_rejected(reason, 1);
    }

    /// Record `count` rejected general unicast FIB route candidates for `reason`.
    pub fn record_fib_routes_rejected(&self, reason: &str, count: u64) {
        if count > 0 {
            self.0
                .fib_routes_rejected
                .with_label_values(&[reason])
                .inc_by(count);
        }
    }

    /// Set the number of desired general-FIB routes currently held because
    /// Linux returned the family-specific route-level unreachable errno for
    /// their unscoped, same-family, non-link-local next-hops.
    pub fn set_fib_routes_unresolved(&self, count: usize) {
        self.0
            .fib_routes_unresolved
            .set(i64::try_from(count).unwrap_or(i64::MAX));
    }

    /// Set whether the kernel next-hop lookup of the general FIB fails, so
    /// that routes follow its last complete answers.
    pub fn set_fib_next_hop_lookup_failing(&self, failing: bool) {
        self.0.fib_next_hop_lookup_failing.set(i64::from(failing));
    }

    /// Record a kernel apply failure for general unicast FIB state.
    ///
    /// `action` is expected to be `setup`, `dump`, `install`, `replace`, or `remove`.
    pub fn record_fib_kernel_failure(&self, action: &str) {
        self.0
            .fib_kernel_failures
            .with_label_values(&[action])
            .inc();
    }

    /// Record a failed write of the general unicast FIB owned-state file.
    pub fn record_fib_owned_state_persist_failure(&self) {
        self.0.fib_owned_state_persist_failures.inc();
    }

    /// Record a failed planning attempt. Only the general FIB worker writes this gauge.
    pub fn record_fib_planning_failure(&self) {
        let streak = &self.0.fib_consecutive_planning_failures;
        if streak.get() < 3 {
            streak.inc();
        }
    }

    /// Clear the streak after a complete active plan or when no work remains.
    pub fn reset_fib_planning_failures(&self) {
        self.0.fib_consecutive_planning_failures.set(0);
    }

    /// Record one pre-kernel dataplane reconcile planning failure.
    pub fn record_dataplane_reconcile_planning_failure(&self, actor: &str, reason: &str) {
        debug_assert!(matches!(actor, "general_fib" | "blackhole_discard"));
        debug_assert!(matches!(
            reason,
            "send_failed" | "reply_dropped" | "query_failed" | "timeout"
        ));
        self.0
            .dataplane_reconcile_planning_failures
            .with_label_values(&[actor, reason])
            .inc();
    }

    /// Record a dropped kernel route-event wake.
    ///
    /// `actor` is bounded: `"general_fib"` or `"blackhole_discard"`.
    /// `reason` is bounded: `"channel_full"`.
    pub fn record_kernel_route_notify_drop(&self, actor: &str, reason: &str) {
        debug_assert!(
            matches!(actor, "general_fib" | "blackhole_discard"),
            "unbounded kernel route-notify actor label: {actor:?}"
        );
        debug_assert!(
            matches!(reason, "channel_full"),
            "unbounded kernel route-notify drop reason label: {reason:?}"
        );
        self.0
            .kernel_route_notify_dropped
            .with_label_values(&[actor, reason])
            .inc();
    }

    /// Record a failed route-notify multicast-group subscription.
    ///
    /// `actor` is bounded: `"general_fib"` or `"blackhole_discard"`.
    /// `group` is bounded: `"ipv4_route"`, `"ipv6_route"`, or `"link"`.
    pub fn record_kernel_route_notify_subscription_failure(&self, actor: &str, group: &str) {
        debug_assert!(
            matches!(actor, "general_fib" | "blackhole_discard"),
            "unbounded kernel route-notify actor label: {actor:?}"
        );
        debug_assert!(
            matches!(group, "ipv4_route" | "ipv6_route" | "link"),
            "unbounded kernel route-notify group label: {group:?}"
        );
        self.0
            .kernel_route_notify_subscription_failures
            .with_label_values(&[actor, group])
            .inc();
    }

    /// Record one observed `NETLINK_ROUTE` receive-buffer overrun notification.
    ///
    /// The subscriber vocabulary is type-bounded to the socket owners.
    /// One notification proves that at least one multicast event may have been
    /// lost, but does not reveal the drop count.
    pub fn record_netlink_subscription_overrun(&self, subscriber: NetlinkSubscriber) {
        self.0
            .netlink_subscription_overruns
            .with_label_values(&[subscriber.as_str()])
            .inc();
    }

    /// Record `AS_PATH` loop detection: increment by the number of rejected
    /// announced NLRI, across every address family.
    pub fn record_as_path_loop_detected(&self, peer: &str, count: u64) {
        self.0
            .as_path_loop_detected
            .with_label_values(&[peer])
            .inc_by(count);
    }

    /// Record a route reflector loop detection event. The metric has
    /// no `reason` label; the caller's log line distinguishes the
    /// two loop signals via
    /// [`crate::reason_labels::RrLoopReason`].
    pub fn record_rr_loop_detected(&self, peer: &str) {
        self.0.rr_loop_detected.with_label_values(&[peer]).inc();
    }

    /// Record recoverable BGP-LS NLRI discards (RFC 9552): increment by the
    /// number of known NLRIs dropped for noncanonical descriptors while
    /// the session was preserved.
    pub fn record_bgpls_nlri_discarded(&self, peer: &str, count: u64) {
        self.0
            .bgpls_nlri_discarded
            .with_label_values(&[peer])
            .inc_by(count);
    }

    /// Record received VPN `FlowSpec` (AFI 1 or 2 / SAFI 134) NLRIs, announced or
    /// withdrawn, that were decoded and discarded before the Adj-RIB-In.
    pub fn record_vpn_flowspec_nlri_discarded(&self, peer: &str, count: u64) {
        self.0
            .vpn_flowspec_nlri_discarded
            .with_label_values(&[peer])
            .inc_by(count);
    }

    /// Record inbound path-attribute discards by wire type code: the
    /// configured list, and RFC 7606 §7.9/§7.10 external-neighbor removals.
    pub fn record_path_attribute_discarded(&self, peer: &str, type_code: u8, count: u64) {
        self.0
            .path_attribute_discarded
            .with_label_values(&[peer, &type_code.to_string()])
            .inc_by(count);
    }

    /// Record EVPN typed NLRIs discarded under RFC 7606 §5.4 while the
    /// session and supported NLRIs in the same attribute remain usable.
    pub fn record_evpn_nlri_discarded(&self, peer: &str, count: u64) {
        self.0
            .evpn_nlri_discarded
            .with_label_values(&[peer])
            .inc_by(count);
    }

    /// Record EVPN discards in both the peer aggregate and per-type counter.
    ///
    /// IANA-assigned EVPN route types (`1`–`11`) use their decimal wire value;
    /// reserved or unassigned route types map to `"other"`.
    pub fn record_evpn_nlri_discarded_by_type(&self, peer: &str, route_type: u8, count: u64) {
        self.record_evpn_nlri_discarded(peer, count);
        self.0
            .evpn_nlri_discarded_by_type
            .with_label_values(&[peer, evpn_route_type_label(route_type)])
            .inc_by(count);
    }

    /// Count a reset accepted by its captured EVPN connection, never a
    /// queued, stale or refused request. The cause vocabulary is closed.
    pub fn record_evpn_recovery_provenance_exhausted(
        &self,
        cause: crate::reason_labels::EvpnRecoveryExhaustionCause,
    ) {
        self.0
            .evpn_recovery_provenance_exhausted
            .with_label_values(&[cause.as_str()])
            .inc();
    }

    /// Record a malformed UPDATE by the RFC 7606 disposition applied.
    ///
    /// One call per malformed UPDATE, at the point the final
    /// disposition is decided — the caller has already applied the
    /// §3 (h) strongest-action rule across the UPDATE's malformed
    /// attributes. The `disposition` label value is the canonical
    /// [`crate::reason_labels::MalformedUpdateDisposition`] string —
    /// typed here so the vocabulary cannot drift between surfaces.
    pub fn record_update_malformed(
        &self,
        peer: &str,
        disposition: crate::reason_labels::MalformedUpdateDisposition,
    ) {
        self.0
            .update_malformed
            .with_label_values(&[peer, disposition.as_str()])
            .inc();
    }

    /// Record one reported cause using the UPDATE's final applied disposition.
    ///
    /// IANA-assigned path attribute type codes use their decimal wire value,
    /// `None` maps to `none` for unattributable failures, and reserved or
    /// unassigned type codes map to `other`. Children are created only on
    /// observation; session resets retain them, and configured peer removal
    /// reaps them with the other peer counters.
    pub fn record_update_malformed_cause(
        &self,
        peer: &str,
        type_code: Option<u8>,
        reason: crate::reason_labels::MalformedUpdateReason,
        disposition: crate::reason_labels::MalformedUpdateDisposition,
    ) {
        let type_code = malformed_update_type_code_label(type_code);
        self.0
            .update_malformed_causes
            .with_label_values(&[peer, type_code, reason.as_str(), disposition.as_str()])
            .inc();
    }

    /// Materialize zero-valued malformed-UPDATE children for every canonical
    /// RFC 7606 disposition for one peer.
    pub fn initialize_update_malformed_series(&self, peer: &str) {
        for disposition in crate::reason_labels::MalformedUpdateDisposition::ALL {
            self.0
                .update_malformed
                .with_label_values(&[peer, disposition.as_str()])
                .inc_by(0);
        }
    }

    /// Record RFC 9234 OTC route-leak blocking. The `reason` label
    /// value is the canonical
    /// [`crate::reason_labels::OtcBlockReason`] string — typed here
    /// so the vocabulary cannot drift between surfaces.
    pub fn record_otc_routes_blocked(
        &self,
        peer: &str,
        reason: crate::reason_labels::OtcBlockReason,
        count: u64,
    ) {
        self.0
            .otc_routes_blocked
            .with_label_values(&[peer, reason.as_str()])
            .inc_by(count);
    }

    /// Record strict-peer next-hop ownership blocking. The `reason` label
    /// value is the canonical
    /// [`crate::reason_labels::NextHopOwnershipBlockReason`] string — typed
    /// here so the vocabulary cannot drift between surfaces.
    pub fn record_next_hop_ownership_blocked(
        &self,
        peer: &str,
        reason: crate::reason_labels::NextHopOwnershipBlockReason,
        count: u64,
    ) {
        self.0
            .next_hop_ownership_blocked
            .with_label_values(&[peer, reason.as_str()])
            .inc_by(count);
    }

    /// Record RFC 9234 OPEN-time Role-Mismatch rejection.
    ///
    /// `local_role` and `remote_role` are bounded strings — one of
    /// `{provider, route_server, route_server_client, customer, peer,
    /// unrecognized, none}`, the seven values the operator docs list;
    /// absent roles (peer didn't advertise, or we didn't configure)
    /// become `"none"`.
    pub fn record_role_mismatch(&self, peer: &str, local_role: &str, remote_role: &str) {
        self.0
            .role_mismatch
            .with_label_values(&[peer, local_role, remote_role])
            .inc();
    }

    /// Record a route evaluated through a policy chain, attributed to
    /// its denying member or nonempty-chain default Permit.
    ///
    /// - `peer`: bounded by neighbor count.
    /// - `policy`: configured denying policy, `chain_default_permit`,
    ///   or `"inline"` for an anonymous deny / absent / empty chain.
    /// - `direction`: `"import"` or `"export"`.
    /// - `action`: `"permit"` or `"deny"`.
    ///
    /// Cardinality stays bounded by config (no free-form labels).
    /// Hot path (fires per route × policy evaluation): a thread-local
    /// single-slot memo of the resolved child skips the prometheus
    /// `RwLock` + label hashing when consecutive calls carry the same
    /// labels — see `PolicyRoutesMemo`. Totals and label sets are
    /// identical to unmemoized `with_label_values(..).inc()`.
    pub fn record_policy_routes(&self, peer: &str, policy: &str, direction: &str, action: &str) {
        let reap_epoch = POLICY_ROUTES_REAP_EPOCH.load(Ordering::Acquire);
        POLICY_ROUTES_MEMO.with_borrow_mut(|memo| {
            if let Some(m) = memo
                && m.instance == self.0.instance_id
                && m.reap_epoch == reap_epoch
                && m.peer == peer
                && m.policy == policy
                && m.direction == direction
                && m.action == action
            {
                m.counter.inc();
                return;
            }
            let counter = self
                .0
                .policy_routes
                .with_label_values(&[peer, policy, direction, action]);
            counter.inc();
            *memo = Some(PolicyRoutesMemo {
                instance: self.0.instance_id,
                reap_epoch,
                peer: peer.to_owned(),
                policy: policy.to_owned(),
                direction: direction.to_owned(),
                action: action.to_owned(),
                counter,
            });
        });
    }

    /// Bulk variant of [`Self::record_policy_routes`]: add `n` evaluations
    /// in one call. Used by the update-group fanout, which evaluates the
    /// export chain once per (group, prefix) and replays the verdict to
    /// each member as an integer add instead of per-(prefix × peer)
    /// counter lookups. Totals and label sets are identical to calling
    /// `record_policy_routes` `n` times.
    pub fn record_policy_routes_by(
        &self,
        peer: &str,
        policy: &str,
        direction: &str,
        action: &str,
        n: u64,
    ) {
        if n == 0 {
            return;
        }
        self.0
            .policy_routes
            .with_label_values(&[peer, policy, direction, action])
            .inc_by(n);
    }

    /// Set the GR active flag for a peer (1 = in GR, 0 = not).
    pub fn set_gr_active(&self, peer: &str, active: bool) {
        self.0
            .gr_active_peers
            .with_label_values(&[peer])
            .set(i64::from(active));
    }

    /// Set the number of stale routes for a GR peer.
    pub fn set_gr_stale_routes(&self, peer: &str, count: i64) {
        self.0.gr_stale_routes.with_label_values(&[peer]).set(count);
    }

    /// Record a GR timer expiration for a peer.
    pub fn record_gr_timer_expired(&self, peer: &str) {
        self.0.gr_timer_expired.with_label_values(&[peer]).inc();
    }

    /// Record a peer's End-of-RIB grace window releasing its held markers.
    pub fn record_gr_eor_grace_released(
        &self,
        peer: &str,
        reason: crate::reason_labels::GrEorGraceReleaseReason,
    ) {
        self.0
            .gr_eor_grace_released
            .with_label_values(&[peer, reason.as_str()])
            .inc();
    }

    /// Set whether restarting-speaker route selection is deferred for a family.
    pub fn set_selection_deferral_active(&self, family: &str, active: bool) {
        self.0
            .selection_deferral_active
            .with_label_values(&[family])
            .set(i64::from(active));
    }

    /// Set the number of startup-frozen peers still blocking a family.
    pub fn set_selection_deferral_waiters(&self, family: &str, count: i64) {
        self.0
            .selection_deferral_waiters
            .with_label_values(&[family])
            .set(count);
    }

    /// Record release of one family gate (`all_eor`, `collision_refresh`,
    /// `all_excluded`, or `timer`).
    pub fn record_selection_deferral_release(&self, family: &str, reason: &str) {
        self.0
            .selection_deferral_releases
            .with_label_values(&[family, reason])
            .inc();
    }

    /// Record expiry of one family `Selection_Deferral_Timer`.
    pub fn record_selection_deferral_timeout(&self, family: &str) {
        self.0
            .selection_deferral_timeouts
            .with_label_values(&[family])
            .inc();
    }

    /// Record a family entering bounded-ledger release fallback.
    pub fn record_selection_deferral_ledger_overflow(&self, family: &str) {
        self.0
            .selection_deferral_ledger_overflows
            .with_label_values(&[family])
            .inc();
    }

    /// Materialize zero-valued timeout and ledger-overflow children for one
    /// active selection-deferral family.
    pub fn initialize_selection_deferral_failure_series(&self, family: &str) {
        self.0
            .selection_deferral_timeouts
            .with_label_values(&[family])
            .inc_by(0);
        self.0
            .selection_deferral_ledger_overflows
            .with_label_values(&[family])
            .inc_by(0);
    }

    /// Set RPKI VRP count by address family.
    pub fn set_rpki_vrp_count(&self, af: &str, count: i64) {
        self.0.rpki_vrp_count.with_label_values(&[af]).set(count);
    }

    /// Publish one retained contribution (IPv4 VRPs, IPv6 VRPs, ASPA
    /// customers) or remove its series on flush or expiry.
    pub fn set_rpki_cache_records(&self, cache: &str, counts: Option<[usize; 3]>, low: bool) {
        self.set_rpki_cache_count(cache, "ipv4", counts.map(|c| c[0]));
        self.set_rpki_cache_count(cache, "ipv6", counts.map(|c| c[1]));
        self.set_rpki_cache_count(cache, "aspa", counts.map(|c| c[2]));
        if counts.is_some() {
            self.0
                .rpki_cache_record_drop
                .with_label_values(&[cache])
                .set(i64::from(low));
        } else {
            let _ = self.0.rpki_cache_record_drop.remove_label_values(&[cache]);
        }
    }

    fn set_rpki_cache_count(&self, cache: &str, kind: &str, count: Option<usize>) {
        if let Some(count) = count {
            self.0
                .rpki_cache_records
                .with_label_values(&[cache, kind])
                .set(i64::try_from(count).unwrap_or(i64::MAX));
        } else {
            let _ = self
                .0
                .rpki_cache_records
                .remove_label_values(&[cache, kind]);
        }
    }

    /// Set the effective RTR expire interval (seconds) for one cache,
    /// labelled by its canonical `IP:port`.
    pub fn set_rpki_cache_effective_expire_seconds(&self, cache: &str, secs: u64) {
        self.0
            .rpki_cache_effective_expire_seconds
            .with_label_values(&[cache])
            .set(i64::try_from(secs).unwrap_or(i64::MAX));
    }

    /// Set whether one RPKI cache has a retained, validated End-of-Data
    /// contribution. This is cache readiness, not connectivity.
    pub fn set_rpki_cache_end_of_data_ready(&self, cache: &str, ready: bool) {
        self.0
            .rpki_cache_end_of_data_ready
            .with_label_values(&[cache])
            .set(i64::from(ready));
    }

    /// Set whether an RTR session to one configured cache is established.
    /// This is connectivity, not End-of-Data readiness.
    pub fn set_rpki_cache_connected(&self, cache: &str, connected: bool) {
        self.0
            .rpki_cache_connected
            .with_label_values(&[cache])
            .set(i64::from(connected));
    }

    /// Create one cache's RTR client restart counter at zero, so the series
    /// exists before the first restart.
    pub fn seed_rpki_rtr_client_restarts(&self, cache: &str) {
        let _ = self.0.rpki_rtr_client_restarts.with_label_values(&[cache]);
    }

    /// Count one restart of a cache's RTR client after a panic.
    pub fn record_rpki_rtr_client_restart(&self, cache: &str) {
        self.0
            .rpki_rtr_client_restarts
            .with_label_values(&[cache])
            .inc();
    }

    /// Seed one cache's record-limit refusal counter at zero for both limits.
    pub fn seed_rpki_rtr_record_limit_refusals(&self, cache: &str) {
        for limit in RPKI_RECORD_LIMITS {
            let _ = self
                .0
                .rpki_rtr_record_limit_refusals
                .with_label_values(&[cache, limit]);
        }
    }

    /// Count one RTR session refusal for a configured record limit.
    pub fn record_rpki_rtr_record_limit_refusal(&self, cache: &str, limit: &str) {
        self.0
            .rpki_rtr_record_limit_refusals
            .with_label_values(&[cache, limit])
            .inc();
    }

    /// Set whether the VRP manager is waiting for a full table from one
    /// configured cache after losing one of its updates.
    pub fn set_rpki_cache_resync_pending(&self, cache: &str, pending: bool) {
        self.0
            .rpki_cache_resync_pending
            .with_label_values(&[cache])
            .set(i64::from(pending));
    }

    /// Count one panic an RPKI task recovered from. `task` is one of
    /// [`RPKI_TASKS`].
    pub fn record_rpki_task_restart(&self, task: &'static str) {
        self.0.rpki_task_restarts.with_label_values(&[task]).inc();
    }

    /// Record the monotonic instant of one cache's last accepted End of Data
    /// (`Some`), or remove its age series when the retained contribution is
    /// dropped by a flush or expiry (`None`). The exported age is computed
    /// from this instant at scrape time.
    pub fn set_rpki_cache_end_of_data_accepted_at(
        &self,
        cache: &str,
        accepted_at: Option<Instant>,
    ) {
        let mut caches = self
            .0
            .rpki_cache_end_of_data_accepted_at
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match accepted_at {
            Some(at) => {
                caches.insert(cache.to_string(), at);
            }
            None => {
                caches.remove(cache);
            }
        }
    }

    /// Set ASPA record count.
    pub fn set_aspa_records(&self, count: i64) {
        self.0.aspa_records.set(count);
    }

    /// Record validation-cache-triggered import re-evaluation work.
    ///
    /// Labels are bounded:
    /// - `dependency`: `"rpki"` or `"aspa"`.
    /// - `outcome`: `"eligible"`, `"refreshed"`, `"skipped_not_established"`,
    ///   `"skipped_state_unknown"`, `"failed"`, and with RFC 9324 local
    ///   re-evaluation `"revalidated_locally"` or `"fallback_refresh"`.
    pub fn record_validation_import_refresh(&self, dependency: &str, outcome: &str, count: u64) {
        self.0
            .validation_import_refreshes
            .with_label_values(&[dependency, outcome])
            .inc_by(count);
    }

    /// Count one failed policy-dataset refresh (LAN-305). The label is
    /// bounded by the config's declared dataset names.
    pub fn record_policy_dataset_refresh_error(&self, dataset: &str) {
        self.0
            .policy_dataset_refresh_errors
            .with_label_values(&[dataset])
            .inc();
    }

    /// Record a successful full policy apply (initial load, SIGHUP
    /// reload, or config transaction): stamp the current unix time.
    ///
    /// Never called on a rejected load — staleness alerting depends on
    /// the timestamp freezing while the prior generation stays live.
    pub fn record_policy_generation_loaded(&self) {
        self.0
            .policy_generation_loaded_timestamp
            .set(unix_now_seconds());
    }

    /// Read the last successfully accepted full policy generation timestamp.
    ///
    /// Returns zero until the first generation is accepted. Rejected loads do
    /// not advance the underlying gauge.
    #[must_use]
    pub fn policy_generation_loaded_timestamp_seconds(&self) -> i64 {
        self.0.policy_generation_loaded_timestamp.get()
    }

    /// Record a successful load/swap of the named external policy
    /// dataset: stamp the current unix time. The label is bounded by
    /// the config's declared dataset names.
    ///
    /// Never called on a failed refresh — the prior snapshot keeps
    /// serving and the timestamp keeps its last-accepted value.
    pub fn record_policy_dataset_loaded(&self, dataset: &str) {
        self.0
            .policy_dataset_loaded_timestamp
            .with_label_values(&[dataset])
            .set(unix_now_seconds());
    }

    /// Publish one conditional advertisement's observed condition as a
    /// state set (ADR-0137): `state` is `present`, `absent`, or `unknown`.
    /// Labels are bounded by configured definition names.
    pub fn set_conditional_advertisement_condition(&self, name: &str, state: &str) {
        for candidate in ["present", "absent", "unknown"] {
            self.0
                .conditional_advertisement_condition
                .with_label_values(&[name, candidate])
                .set(i64::from(candidate == state));
        }
    }

    /// Publish one conditional advertisement's applied gate (ADR-0137).
    pub fn set_conditional_advertisement_permitted(
        &self,
        name: &str,
        advertise_if: &str,
        permitted: bool,
    ) {
        self.0
            .conditional_advertisement_permitted
            .with_label_values(&[name, advertise_if])
            .set(i64::from(permitted));
    }

    /// Count one change to a conditional advertisement's applied state.
    pub fn record_conditional_advertisement_transition(&self, name: &str) {
        self.0
            .conditional_advertisement_transitions
            .with_label_values(&[name])
            .inc();
    }

    /// Drop every series of a conditional advertisement whose definition
    /// was removed, or whose `advertise_if` label is being replaced.
    pub fn reap_conditional_advertisement_series(
        &self,
        name: &str,
        advertise_if: &str,
        keep_condition: bool,
    ) {
        let _ = self
            .0
            .conditional_advertisement_permitted
            .remove_label_values(&[name, advertise_if]);
        if keep_condition {
            return;
        }
        for state in ["present", "absent", "unknown"] {
            let _ = self
                .0
                .conditional_advertisement_condition
                .remove_label_values(&[name, state]);
        }
        let _ = self
            .0
            .conditional_advertisement_transitions
            .remove_label_values(&[name]);
    }

    /// Drop the per-dataset series (loaded-timestamp gauge and
    /// refresh-failure counter) for a dataset removed from config, so
    /// the exposition stops advertising freshness for a dataset that
    /// no longer exists.
    pub fn reap_policy_dataset_series(&self, dataset: &str) {
        let _ = self
            .0
            .policy_dataset_loaded_timestamp
            .remove_label_values(&[dataset]);
        let _ = self
            .0
            .policy_dataset_refresh_errors
            .remove_label_values(&[dataset]);
    }

    /// Count one policy evaluation error (LAN-301, ADR-0103 Decision 4).
    /// Labels are bounded and closed:
    /// - `direction`: `"import"` or `"export"`, or `"condition"` for a
    ///   conditional-advertisement `condition_policy` candidate (ADR-0137),
    ///   which leaves the observed condition `unknown` instead of denying.
    /// - `kind`: an `EvalErrorKind` stable label (`"absent-operand"`,
    ///   `"absent-prepend-operand"`, `"fuel-exhausted"`, ...).
    ///
    /// Error path only — the evaluator's hot path never reaches this.
    pub fn record_policy_eval_error(&self, direction: &str, kind: &str) {
        self.record_policy_eval_errors(direction, kind, 1);
    }

    /// Publish a batch of failed evaluations, not the number of recipients.
    pub fn record_policy_eval_errors(&self, direction: &str, kind: &str, count: u64) {
        self.0
            .policy_eval_errors
            .with_label_values(&[direction, kind])
            .inc_by(count);
    }

    /// Set whether an inbound Enhanced Route Refresh window is active.
    ///
    /// `family` is expected to be a bounded family label such as
    /// `"ipv4_unicast"`, `"ipv6_flowspec"`, or `"l2vpn_evpn"`.
    pub fn set_route_refresh_in_progress(&self, peer: &str, family: &str, active: bool) {
        self.0
            .route_refresh_in_progress
            .with_label_values(&[peer, family])
            .set(i64::from(active));
    }

    /// Set whether the RIB actor currently owns an atomic export-policy
    /// transition.
    pub fn set_rib_policy_transition_in_progress(&self, active: bool) {
        self.0
            .rib_policy_transition_in_progress
            .set(i64::from(active));
    }

    /// Retain the monotonic elapsed duration of the most recently completed
    /// export-policy transition.
    pub fn set_rib_policy_transition_last_duration(&self, duration: std::time::Duration) {
        self.0
            .rib_policy_transition_last_duration_milliseconds
            .set(i64::try_from(duration.as_millis()).unwrap_or(i64::MAX));
    }

    /// Observe one real export-policy transition actor poll.
    ///
    /// `poll_kind` is one of the bounded `bounded`, `prefix_snapshot`, or
    /// `finalize` values supplied by the RIB transition state machine.
    pub fn observe_rib_policy_transition_actor_poll(
        &self,
        poll_kind: &str,
        duration: std::time::Duration,
    ) {
        self.0
            .rib_policy_transition_actor_poll_duration_seconds
            .with_label_values(&[poll_kind])
            .observe(duration.as_secs_f64());
    }

    /// Observe one real outbound prefix-limit apply batch on the RIB actor.
    pub fn observe_rib_outbound_prefix_limit_apply(&self, duration: std::time::Duration) {
        self.0
            .rib_outbound_prefix_limit_actor_duration_seconds
            .with_label_values(&["apply"])
            .observe(duration.as_secs_f64());
    }

    /// Observe one real outbound prefix-limit recovery batch on the RIB actor.
    pub fn observe_rib_outbound_prefix_limit_recovery(&self, duration: std::time::Duration) {
        self.0
            .rib_outbound_prefix_limit_actor_duration_seconds
            .with_label_values(&["recovery"])
            .observe(duration.as_secs_f64());
    }

    /// Observe one accepted inbound Enhanced Route Refresh stale-inventory
    /// snapshot performed by the RIB actor.
    pub fn observe_rib_route_refresh_begin_actor_duration(&self, duration: std::time::Duration) {
        self.0
            .rib_route_refresh_actor_duration_seconds
            .with_label_values(&["begin"])
            .observe(duration.as_secs_f64());
    }

    /// Observe one active inbound Enhanced Route Refresh finisher performed by
    /// the RIB actor.
    pub fn observe_rib_route_refresh_finish_actor_duration(
        &self,
        timed_out: bool,
        duration: std::time::Duration,
    ) {
        self.0
            .rib_route_refresh_actor_duration_seconds
            .with_label_values(&[if timed_out { "timeout" } else { "eorr" }])
            .observe(duration.as_secs_f64());
    }

    /// Observe one RIB actor work component.
    ///
    /// `work_unit` is a [`RibActorWorkUnit`], the closed vocabulary of the
    /// `bgp_rib_actor_work_duration_seconds` `work_unit` label. Components
    /// may service readiness internally or run consecutively; their
    /// durations do not bound readiness latency.
    ///
    /// # Panics
    ///
    /// Panics if `work_unit` is not in [`RibActorWorkUnit::ALL`]; the enum
    /// is closed, so every variant is.
    pub fn observe_rib_actor_work(
        &self,
        work_unit: RibActorWorkUnit,
        duration: std::time::Duration,
    ) {
        let inner = &self.0;
        let label = work_unit.as_str();
        let slot = RibActorWorkUnit::ALL
            .iter()
            .position(|candidate| *candidate == work_unit)
            .expect("every RibActorWorkUnit is in ALL");
        inner.rib_actor_work_children[slot]
            .get_or_init(|| {
                inner.series_resolves.fetch_add(1, Ordering::Relaxed);
                inner
                    .rib_actor_work_duration_seconds
                    .with_label_values(&[label])
            })
            .observe(duration.as_secs_f64());
    }

    /// Observe one RIB actor turn: the synchronous handling of one inbound
    /// message of `kind`.
    pub fn observe_rib_actor_turn(&self, kind: RibActorTurnKind, duration: std::time::Duration) {
        let inner = &self.0;
        let Some(slot) = RibActorTurnKind::ALL
            .iter()
            .position(|candidate| *candidate == kind)
        else {
            inner
                .rib_actor_turn_duration_seconds
                .with_label_values(&[kind.as_str()])
                .observe(duration.as_secs_f64());
            return;
        };
        inner.rib_actor_turn_children[slot]
            .get_or_init(|| {
                inner.series_resolves.fetch_add(1, Ordering::Relaxed);
                inner
                    .rib_actor_turn_duration_seconds
                    .with_label_values(&[kind.as_str()])
            })
            .observe(duration.as_secs_f64());
    }

    /// Observe how long one readiness query waited between enqueue and service.
    ///
    /// `seam` is one of the bounded `actor_loop`, `policy_transition_fence`,
    /// `route_selection`, or `peer_teardown` values naming the drain that
    /// served the query.
    pub fn observe_rib_readiness_query_wait(&self, seam: &str, duration: std::time::Duration) {
        self.0
            .rib_readiness_query_wait_seconds
            .with_label_values(&[seam])
            .observe(duration.as_secs_f64());
    }

    /// Observe how long one operator-lane read waited between send and
    /// peer-manager service begins, including bounded-channel admission wait.
    ///
    /// `seam` is one of the bounded `unfenced`, `prestage`,
    /// `forward_transition`, `commit_batches` or `rollback` values naming
    /// the current or latest completed command's policy marker. It includes
    /// trailing command work, not a causal split of the wait.
    pub fn observe_peer_manager_operator_query_wait(
        &self,
        seam: &str,
        duration: std::time::Duration,
    ) {
        self.0
            .peer_manager_operator_query_wait_seconds
            .with_label_values(&[seam])
            .observe(duration.as_secs_f64());
    }

    /// Set how many entries are still awaiting replacement in an inbound
    /// Enhanced Route Refresh window.
    pub fn set_route_refresh_stale_entries(&self, peer: &str, family: &str, count: i64) {
        self.0
            .route_refresh_stale_entries
            .with_label_values(&[peer, family])
            .set(count);
    }

    /// Record a successful locally-originated EVPN Type 2 action.
    ///
    /// `action` is expected to be `inject` or `withdraw`.
    pub fn record_evpn_local_origination(&self, action: &str) {
        self.0
            .evpn_local_originations
            .with_label_values(&[action])
            .inc();
    }

    /// Record a failed locally-originated EVPN Type 2 action.
    ///
    /// `action` is expected to be `inject` or `withdraw`.
    pub fn record_evpn_local_origination_error(&self, action: &str) {
        self.0
            .evpn_local_origination_errors
            .with_label_values(&[action])
            .inc();
    }

    /// Record a kernel local-MAC observation dropped before the
    /// originator received it.
    ///
    /// `reason` is expected to be `channel_full` or `channel_closed`.
    pub fn record_evpn_local_observation_drop(&self, reason: &str) {
        self.0
            .evpn_local_observations_dropped
            .with_label_values(&[reason])
            .inc();
    }

    /// Record a conflicting IP ownership observation. IP identity stays in
    /// structured diagnostics rather than unbounded metric labels.
    pub fn record_evpn_duplicate_ip_move(&self, vni: u32) {
        self.0
            .evpn_duplicate_ip_moves
            .with_label_values(&[&vni.to_string()])
            .inc();
    }

    /// Record a detect-only duplicate-IP threshold crossing.
    pub fn record_evpn_duplicate_ip_threshold_exceeded(&self, vni: u32) {
        self.0
            .evpn_duplicate_ip_threshold_exceeded
            .with_label_values(&[&vni.to_string()])
            .inc();
    }

    /// Record a detected EVPN duplicate-MAC / mobility contention
    /// event for one `(VNI, MAC)`.
    pub fn record_evpn_duplicate_mac_move(&self, vni: u32, mac: &str) {
        let vni = vni.to_string();
        self.0
            .evpn_duplicate_mac_moves
            .with_label_values(&[vni.as_str(), mac])
            .inc();
        let first_seen = self
            .0
            .evpn_duplicate_mac_first_move_timestamp
            .with_label_values(&[vni.as_str(), mac]);
        if first_seen.get() == 0 {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
            first_seen.set(now);
        }
    }

    /// Record that a `(VNI, MAC)` exceeded the configured duplicate-MAC
    /// M/N threshold. `action` is the operator-selected action label
    /// (`detect` or `suppress_local`).
    pub fn record_evpn_duplicate_mac_threshold_exceeded(&self, vni: u32, mac: &str, action: &str) {
        let vni = vni.to_string();
        self.0
            .evpn_duplicate_mac_threshold_exceeded
            .with_label_values(&[vni.as_str(), mac, action])
            .inc();
    }

    /// Set the number of active local-origin quarantines under one `mac`
    /// label: 0 or 1 for a MAC, any number for the shared `_other` value.
    pub fn set_evpn_duplicate_mac_quarantines(&self, vni: u32, mac: &str, count: i64) {
        let vni = vni.to_string();
        self.0
            .evpn_duplicate_mac_quarantine_active
            .with_label_values(&[vni.as_str(), mac])
            .set(count);
    }

    /// Remove every duplicate-MAC series of one `(VNI, mac label)`.
    pub fn remove_evpn_duplicate_mac_series(&self, vni: u32, mac: &str) {
        let vni = vni.to_string();
        let key = [vni.as_str(), mac];
        let _ = self.0.evpn_duplicate_mac_moves.remove_label_values(&key);
        let _ = self
            .0
            .evpn_duplicate_mac_first_move_timestamp
            .remove_label_values(&key);
        let _ = self
            .0
            .evpn_duplicate_mac_quarantine_active
            .remove_label_values(&key);
        for action in ["detect", "suppress_local"] {
            let _ = self
                .0
                .evpn_duplicate_mac_threshold_exceeded
                .remove_label_values(&[vni.as_str(), mac, action]);
        }
    }

    /// Set the EVPN Designated Forwarder role gauge for a
    /// `(ESI, VNI)`. Sets `role="df"` to 1 and `role="nondf"` to 0
    /// (or vice versa) so `PromQL evpn_df_role{role="df"} == 1`
    /// finds active DFs. Caller passes the canonical ESI text form
    /// (`XX:XX:XX:XX:XX:XX:XX:XX:XX:XX`) and `is_df`.
    pub fn set_evpn_df_role(&self, esi: &str, vni: u32, is_df: bool) {
        let vni = vni.to_string();
        self.0
            .evpn_df_role
            .with_label_values(&[esi, vni.as_str(), "df"])
            .set(i64::from(is_df));
        self.0
            .evpn_df_role
            .with_label_values(&[esi, vni.as_str(), "nondf"])
            .set(i64::from(!is_df));
    }

    /// Remove both current roles for a departed member, keeping its transition counter.
    pub fn remove_evpn_df_role(&self, esi: &str, vni: u32) {
        let vni = vni.to_string();
        for role in ["df", "nondf"] {
            let _ = self
                .0
                .evpn_df_role
                .remove_label_values(&[esi, vni.as_str(), role]);
        }
    }

    /// Set the single-active AC-gate state gauge for one ESI: the
    /// named state's label combination reads 1, the other two read 0.
    pub fn set_evpn_es_ac_gate(&self, esi: &str, state: &str) {
        const KNOWN: [&str; 3] = ["blocked", "forwarding", "mixed-roles"];
        debug_assert!(KNOWN.contains(&state), "unknown AC-gate state {state:?}");
        if !KNOWN.contains(&state) {
            tracing::warn!("unknown AC-gate state label {state:?}; gauge left untouched");
            return;
        }
        for candidate in KNOWN {
            self.0
                .evpn_es_ac_gate
                .with_label_values(&[esi, candidate])
                .set(i64::from(candidate == state));
        }
    }

    /// Remove the single-active AC-gate gauge of one ESI (segment
    /// removed / unbound / flipped to all-active).
    pub fn remove_evpn_es_ac_gate(&self, esi: &str) {
        for state in ["blocked", "forwarding", "mixed-roles"] {
            let _ = self.0.evpn_es_ac_gate.remove_label_values(&[esi, state]);
        }
    }

    /// Publish one `auto-lacp` Ethernet Segment's readiness as a state
    /// set: `state` is `ready` or a not-ready reason from
    /// [`evpn_es_auto_esi_states`].
    ///
    /// As [`Self::set_peer_session_state`]: every non-current state is
    /// reset to 0 before `state` is set to 1, so this call never makes a
    /// second series read 1. A scrape between the two steps can see a
    /// brief all-zero vector, which reads as not ready, never as two
    /// states at once. An unknown state leaves every series at 0.
    pub fn set_evpn_es_auto_esi_state(&self, interface: &str, state: &str) {
        let states = evpn_es_auto_esi_states();
        debug_assert!(states.contains(&state), "unknown auto-lacp state {state:?}");
        for candidate in states.iter().filter(|candidate| **candidate != state) {
            self.0
                .evpn_es_auto_esi_state
                .with_label_values(&[interface, candidate])
                .set(0);
        }
        if states.contains(&state) {
            self.0
                .evpn_es_auto_esi_state
                .with_label_values(&[interface, state])
                .set(1);
        }
    }

    /// Drop every state series of an `auto-lacp` segment that left the config.
    pub fn remove_evpn_es_auto_esi_state(&self, interface: &str) {
        for state in evpn_es_auto_esi_states() {
            let _ = self
                .0
                .evpn_es_auto_esi_state
                .remove_label_values(&[interface, state]);
        }
    }

    /// Publish one bound interface's core-isolation hold state as a state
    /// set, with the same no-two-at-1 discipline as
    /// [`Self::set_evpn_es_auto_esi_state`]. `state` is one of
    /// [`evpn_es_core_isolation_states`].
    pub fn set_evpn_es_core_isolation_state(&self, interface: &str, state: &str) {
        let states = evpn_es_core_isolation_states();
        debug_assert!(
            states.contains(&state),
            "unknown core-isolation state {state:?}"
        );
        for candidate in states.iter().filter(|candidate| **candidate != state) {
            self.0
                .evpn_es_core_isolation_state
                .with_label_values(&[interface, candidate])
                .set(0);
        }
        if states.contains(&state) {
            self.0
                .evpn_es_core_isolation_state
                .with_label_values(&[interface, state])
                .set(1);
        }
    }

    /// Drop every core-isolation state series of a binding that left the
    /// config.
    pub fn remove_evpn_es_core_isolation_state(&self, interface: &str) {
        for state in evpn_es_core_isolation_states() {
            let _ = self
                .0
                .evpn_es_core_isolation_state
                .remove_label_values(&[interface, state]);
        }
    }

    /// Drop both core-isolation signal series, so a disabled or removed
    /// `[evpn_core_isolation]` leaves no stale value behind.
    pub fn clear_evpn_core_isolated(&self) {
        for signal in EVPN_CORE_ISOLATION_SIGNALS {
            let _ = self.0.evpn_core_isolated.remove_label_values(&[signal]);
        }
    }

    /// Publish the two ADR-0140 core-isolation signals.
    pub fn set_evpn_core_isolated(&self, sessions: bool, uplinks: bool) {
        for (signal, value) in EVPN_CORE_ISOLATION_SIGNALS.iter().zip([sessions, uplinks]) {
            self.0
                .evpn_core_isolated
                .with_label_values(&[signal])
                .set(i64::from(value));
        }
    }

    /// Record an EVPN DF role transition for `(ESI, VNI)`.
    pub fn record_evpn_df_role_change(&self, esi: &str, vni: u32) {
        let vni = vni.to_string();
        self.0
            .evpn_df_role_changes
            .with_label_values(&[esi, vni.as_str()])
            .inc();
    }

    /// Set the EVPN Ethernet Segment drain gauge for one `(esi,
    /// reason)` pair (ADR-0085 decision 2). `reason` is the lowercase
    /// drain-reason string (`operator` / `link`). Series stay present
    /// at 0 after a release so operators can see the transition;
    /// removal is reserved for the ESI leaving the config
    /// ([`Self::remove_evpn_es_drained`]).
    pub fn set_evpn_es_drained(&self, esi: &str, reason: &str, drained: bool) {
        self.0
            .evpn_es_drained
            .with_label_values(&[esi, reason])
            .set(i64::from(drained));
    }

    /// Drop every `evpn_es_drained` series for an ESI that left the
    /// `[[ethernet_segments]]` config (ADR-0084 GC). Removing an
    /// unknown label set is a no-op.
    pub fn remove_evpn_es_drained(&self, esi: &str, reasons: &[&str]) {
        for reason in reasons {
            let _ = self.0.evpn_es_drained.remove_label_values(&[esi, reason]);
        }
    }

    /// Set the EVPN IP-VRF observed-routes gauge for one VRF (Gate 9
    /// slice 6a). Call from the daemon's `DataplaneReport` subscriber
    /// once per pass per VRF; the value is the latest count of routes
    /// surviving the classifier.
    pub fn set_evpn_ip_vrf_observed_routes(&self, vrf: &str, count: i64) {
        self.0
            .evpn_ip_vrf_observed_routes
            .with_label_values(&[vrf])
            .set(count);
    }

    /// Increment the EVPN IP-VRF filtered-routes counter for one
    /// `(vrf, reason)` by the given delta (Gate 9 slice 6a).
    pub fn add_evpn_ip_vrf_observed_routes_filtered(&self, vrf: &str, reason: &str, delta: u64) {
        if delta == 0 {
            return;
        }
        self.0
            .evpn_ip_vrf_observed_routes_filtered
            .with_label_values(&[vrf, reason])
            .inc_by(delta);
    }

    /// Increment the EVPN Type 5 origination-suppressed counter for
    /// one `(vrf, reason)` by the given delta (Gate 9 slice 6b).
    /// `reason ∈ {not_ready, family_mismatch, invalid_overlay_index}`.
    pub fn add_evpn_ip_vrf_origination_suppressed(&self, vrf: &str, reason: &str, delta: u64) {
        if delta == 0 {
            return;
        }
        self.0
            .evpn_ip_vrf_origination_suppressed
            .with_label_values(&[vrf, reason])
            .inc_by(delta);
    }

    /// Set the originated-routes gauge for one VRF (Gate 9 slice 6b).
    /// Matches the gRPC `IpVrfState.originated_routes_count` field —
    /// the count of locally-originated Type 5 routes currently
    /// advertised by the L3 originator for that VRF.
    pub fn set_evpn_ip_vrf_originated_routes(&self, vrf: &str, count: i64) {
        self.0
            .evpn_ip_vrf_originated_routes
            .with_label_values(&[vrf])
            .set(count);
    }

    /// Remove the originated-routes gauge for a VRF that left the
    /// configuration.
    pub fn remove_evpn_ip_vrf_originated_routes(&self, vrf: &str) {
        let _ = self
            .0
            .evpn_ip_vrf_originated_routes
            .remove_label_values(&[vrf]);
    }

    /// Set the installed-routes gauge for one VRF (Gate 9 slice 6c).
    pub fn set_evpn_ip_vrf_installed_routes(&self, vrf: &str, count: i64) {
        self.0
            .evpn_ip_vrf_installed_routes
            .with_label_values(&[vrf])
            .set(count);
    }

    /// Remove the observed-routes gauge for a VRF that is no longer in the
    /// current reconcile pass (runtime delete).
    pub fn remove_evpn_ip_vrf_observed_routes(&self, vrf: &str) {
        let _ = self
            .0
            .evpn_ip_vrf_observed_routes
            .remove_label_values(&[vrf]);
    }

    /// Remove the installed-routes gauge for a VRF that is no longer in the
    /// current reconcile pass (runtime delete).
    pub fn remove_evpn_ip_vrf_installed_routes(&self, vrf: &str) {
        let _ = self
            .0
            .evpn_ip_vrf_installed_routes
            .remove_label_values(&[vrf]);
    }

    /// Set the current Type 5 projection-drop gauge for one bounded
    /// `(vrf, reason)` label pair. A count of 0 removes the series.
    pub fn set_evpn_ip_vrf_remote_prefix_drops(&self, vrf: &str, reason: &str, count: i64) {
        set_or_remove(
            &self.0.evpn_ip_vrf_remote_prefix_drops,
            &[vrf, reason],
            count,
        );
    }

    /// Set the current L2 VTEP projection-drop gauge for one bounded
    /// `(vni, reason)` label pair (ADR-0092 amendment D). A count of 0
    /// removes the series.
    pub fn set_evpn_l2_remote_route_drops(&self, vni: u32, reason: &str, count: i64) {
        set_or_remove(
            &self.0.evpn_l2_remote_route_drops,
            &[&vni.to_string(), reason],
            count,
        );
    }

    /// Publish a closed-label current apply-failure count.
    pub fn set_evpn_current_apply_failures(&self, vni: &str, kind: &str, class: &str, count: i64) {
        self.0
            .evpn_current_apply_failures
            .with_label_values(&[vni, kind, class])
            .set(count);
    }

    /// Remove a resolved or retired label tuple from the current gauge.
    pub fn remove_evpn_current_apply_failures(&self, vni: &str, kind: &str, class: &str) {
        let _ = self
            .0
            .evpn_current_apply_failures
            .remove_label_values(&[vni, kind, class]);
    }

    /// Set one ADR-0091 managed-netdev state gauge tuple.
    pub fn set_evpn_managed_netdev_state(
        &self,
        class: &str,
        name: &str,
        desired: bool,
        state: &str,
        value: i64,
    ) {
        let desired = if desired { "true" } else { "false" };
        self.0
            .evpn_managed_netdev_state
            .with_label_values(&[class, name, desired, state])
            .set(value);
    }

    /// Remove one ADR-0091 managed-netdev state gauge tuple.
    pub fn remove_evpn_managed_netdev_state(
        &self,
        class: &str,
        name: &str,
        desired: bool,
        state: &str,
    ) {
        let desired = if desired { "true" } else { "false" };
        let _ = self
            .0
            .evpn_managed_netdev_state
            .remove_label_values(&[class, name, desired, state]);
    }

    /// Increment repaired FDB-NHG per-VTEP member counter.
    pub fn add_evpn_fdb_nhg_drift_members_repaired(&self, delta: u64) {
        if delta == 0 {
            return;
        }
        self.0.evpn_fdb_nhg_drift_members_repaired.inc_by(delta);
    }

    /// Increment re-created / replaced FDB-NHG group counter.
    pub fn add_evpn_fdb_nhg_drift_groups_replaced(&self, delta: u64) {
        if delta == 0 {
            return;
        }
        self.0.evpn_fdb_nhg_drift_groups_replaced.inc_by(delta);
    }

    /// Increment repaired L3VXLAN Router-MAC FDB row counter.
    pub fn add_evpn_fdb_nhg_drift_l3_fdb_repaired(&self, delta: u64) {
        if delta == 0 {
            return;
        }
        self.0.evpn_fdb_nhg_drift_l3_fdb_repaired.inc_by(delta);
    }

    /// Increment cleaned FDB-NHG orphan counter.
    pub fn add_evpn_fdb_nhg_orphans_cleaned(&self, delta: u64) {
        if delta == 0 {
            return;
        }
        self.0.evpn_fdb_nhg_orphans_cleaned.inc_by(delta);
    }

    /// Increment permanent drift-disable counter.
    pub fn add_evpn_fdb_nhg_drift_disabled(&self, delta: u64) {
        if delta == 0 {
            return;
        }
        self.0.evpn_fdb_nhg_drift_disabled.inc_by(delta);
    }

    /// Increment nexthop garbage-collection census-deferred counter.
    pub fn add_evpn_fdb_nhg_census_deferred(&self, delta: u64) {
        if delta == 0 {
            return;
        }
        self.0.evpn_fdb_nhg_census_deferred.inc_by(delta);
    }

    /// Set the current count of retired FDB nexthop IDs waiting for garbage
    /// collection for `(layer, reason)`.
    pub fn set_evpn_fdb_nhg_pending_deletes(&self, layer: &str, reason: &str, value: i64) {
        self.0
            .evpn_fdb_nhg_pending_deletes
            .with_label_values(&[layer, reason])
            .set(value);
    }

    /// Increment the ADR-0079 single-dst FDB adoption counter.
    pub fn add_evpn_fdb_single_dst_adopted(&self, delta: u64) {
        if delta == 0 {
            return;
        }
        self.0.evpn_fdb_single_dst_adopted.inc_by(delta);
    }

    /// Increment the ADR-0079 single-dst FDB reap counter.
    pub fn add_evpn_fdb_single_dst_reaped(&self, delta: u64) {
        if delta == 0 {
            return;
        }
        self.0.evpn_fdb_single_dst_reaped.inc_by(delta);
    }

    /// Increment the ADR-0079 adopted IP-VRF route counter.
    pub fn add_evpn_l3_route_adopted(&self, delta: u64) {
        if delta == 0 {
            return;
        }
        self.0.evpn_l3_route_adopted.inc_by(delta);
    }

    /// Increment the ADR-0079 reaped IP-VRF route counter.
    pub fn add_evpn_l3_route_reaped(&self, delta: u64) {
        if delta == 0 {
            return;
        }
        self.0.evpn_l3_route_reaped.inc_by(delta);
    }

    /// Increment the ADR-0079 adopted L3 neighbor counter.
    pub fn add_evpn_l3_neighbor_adopted(&self, delta: u64) {
        if delta == 0 {
            return;
        }
        self.0.evpn_l3_neighbor_adopted.inc_by(delta);
    }

    /// Increment the ADR-0079 reaped L3 neighbor counter.
    pub fn add_evpn_l3_neighbor_reaped(&self, delta: u64) {
        if delta == 0 {
            return;
        }
        self.0.evpn_l3_neighbor_reaped.inc_by(delta);
    }

    /// Increment the ADR-0079 adopted L3VXLAN FDB row counter.
    pub fn add_evpn_l3vxlan_fdb_adopted(&self, delta: u64) {
        if delta == 0 {
            return;
        }
        self.0.evpn_l3vxlan_fdb_adopted.inc_by(delta);
    }

    /// Increment the ADR-0079 reaped L3VXLAN FDB row counter.
    pub fn add_evpn_l3vxlan_fdb_reaped(&self, delta: u64) {
        if delta == 0 {
            return;
        }
        self.0.evpn_l3vxlan_fdb_reaped.inc_by(delta);
    }

    /// Increment the ADR-0083 single-active backup-swap counter.
    pub fn add_evpn_single_active_backup_swaps(&self, delta: u64) {
        if delta == 0 {
            return;
        }
        self.0.evpn_single_active_backup_swaps.inc_by(delta);
    }

    /// Increment the ADR-0083 single-active ordered-teardown counter.
    pub fn add_evpn_single_active_teardowns(&self, delta: u64) {
        if delta == 0 {
            return;
        }
        self.0.evpn_single_active_teardowns.inc_by(delta);
    }

    /// Increment the LAN-283 foreign-blocked replace counter.
    pub fn add_evpn_foreign_replaces_blocked(&self, delta: u64) {
        if delta == 0 {
            return;
        }
        self.0.evpn_foreign_replaces_blocked.inc_by(delta);
    }

    /// Increment the LAN-283 foreign-spared delete counter.
    pub fn add_evpn_foreign_deletes_skipped(&self, delta: u64) {
        if delta == 0 {
            return;
        }
        self.0.evpn_foreign_deletes_skipped.inc_by(delta);
    }

    /// Increment the LAN-283 foreign-takeover relinquish counter.
    pub fn add_evpn_foreign_owned_relinquished(&self, delta: u64) {
        if delta == 0 {
            return;
        }
        self.0.evpn_foreign_owned_relinquished.inc_by(delta);
    }

    /// Increment the LAN-290 reserved-NHID-range conflict counter.
    pub fn add_evpn_foreign_nhid_range_conflicts(&self, delta: u64) {
        if delta == 0 {
            return;
        }
        self.0.evpn_foreign_nhid_range_conflicts.inc_by(delta);
    }

    /// Increment the #268 decomposed-apply fail-stop counter: a
    /// mid-sequence decomposed step pinned the coordinator
    /// (`mutation_state=Failed`), leaving earlier generations committed.
    pub fn add_evpn_runtime_decomposed_fail_stops(&self, delta: u64) {
        if delta == 0 {
            return;
        }
        self.0.evpn_runtime_decomposed_fail_stops.inc_by(delta);
    }

    /// Set the ADR-0083 backup-window gauge: how many
    /// `(VNI, ESI, EthernetTag)` single-active groups are currently
    /// retargeted at their backup PE.
    pub fn set_evpn_single_active_backup_active(&self, value: i64) {
        self.0.evpn_single_active_backup_active.set(value);
    }

    /// Publish the configured MRT dump cadence so dump age can be
    /// alerted on relative to it (`MrtDumpStale` in the alert pack).
    pub fn set_mrt_dump_interval_seconds(&self, seconds: u64) {
        self.0
            .mrt_dump_interval_seconds
            .set(i64::try_from(seconds).unwrap_or(i64::MAX));
    }

    /// Record a successfully published MRT dump: stamp the current unix
    /// time, the end-to-end duration, and the bytes put on disk.
    pub fn record_mrt_dump_success(&self, bytes_written: u64, duration: std::time::Duration) {
        self.0
            .mrt_last_dump_success_timestamp
            .set(unix_now_seconds());
        self.0
            .mrt_last_dump_duration_milliseconds
            .set(i64::try_from(duration.as_millis()).unwrap_or(i64::MAX));
        self.0.mrt_dump_bytes_written.inc_by(bytes_written);
    }

    /// Record a failed MRT dump by bounded `stage` (`preflight`,
    /// `snapshot`, `encode`, `write`). Never called for a caller-canceled
    /// on-demand dump.
    pub fn record_mrt_dump_failure(&self, stage: &str) {
        self.0.mrt_dump_failures.with_label_values(&[stage]).inc();
    }

    /// Record a per-peer BMP event or periodic report dropped before it reaches
    /// `BmpManager`.
    pub fn record_bmp_source_drop(&self, peer: &str, reason: &str) {
        self.0
            .bmp_source_drops
            .with_label_values(&[peer, reason])
            .inc();
    }

    /// Count a lost Loc-RIB event (`channel_full` or `channel_closed`) or
    /// a live or dump announcement replaced by a withdrawal (`encode_error`).
    pub fn record_bmp_loc_rib_source_drop(&self, event: &str, reason: &str) {
        self.0
            .bmp_loc_rib_source_drops
            .with_label_values(&[event, reason])
            .inc();
    }

    /// Record `count` BMP messages dropped at the BmpManager→BmpClient
    /// channel. `count = 1` for fan-out drops; replay aborts pass the
    /// remaining cached-PeerUp count so an early break still surfaces
    /// every skipped message.
    pub fn record_bmp_collector_drop(
        &self,
        collector: &str,
        phase: &str,
        reason: &str,
        count: u64,
    ) {
        self.0
            .bmp_collector_drops
            .with_label_values(&[collector, phase, reason])
            .inc_by(count);
    }

    /// Publish whether the BMP collector connection is established.
    pub fn set_bmp_collector_connected(&self, collector: &str, connected: bool) {
        self.0
            .bmp_collector_connected
            .with_label_values(&[collector])
            .set(i64::from(connected));
    }

    /// Record a PeerUp-cache replay attempt for a reconnected BMP collector.
    pub fn record_bmp_replay_attempt(&self, collector: &str) {
        self.0
            .bmp_replay_attempts
            .with_label_values(&[collector])
            .inc();
    }

    /// Record a BMP control event (e.g., `CollectorConnected`) that
    /// failed to reach the manager. `reason` is one of `channel_full`,
    /// `channel_closed`, or `channel_timeout`. When this counter is non-zero
    /// the manager has not processed the corresponding connection phase.
    pub fn record_bmp_control_event_drop(&self, collector: &str, kind: &str, reason: &str) {
        self.0
            .bmp_control_event_drops
            .with_label_values(&[collector, kind, reason])
            .inc();
    }

    /// Publish whether the accepted BMP configuration still awaits live
    /// application. The peer manager sets this true synchronously when a
    /// reload or transaction changes the target, and the reconciliation worker
    /// clears it when the newest revision is applied.
    pub fn set_bmp_switch_pending(&self, pending: bool) {
        self.0.bmp_switch_pending.set(i64::from(pending));
    }

    /// Whether the accepted BMP configuration still awaits live application.
    #[must_use]
    pub fn bmp_switch_pending(&self) -> bool {
        self.0.bmp_switch_pending.get() != 0
    }

    /// Reset live-buffer gauges for a newly validated collector generation.
    pub fn reset_bmp_loc_rib_dump_live_buffer(&self, collector: &str) {
        self.0
            .bmp_loc_rib_dump_live_buffer_depth
            .with_label_values(&[collector])
            .set(0);
        self.0
            .bmp_loc_rib_dump_live_buffer_high_watermark
            .with_label_values(&[collector])
            .set(0);
    }

    /// Observe a live-buffer depth, updating both current and generation HWM.
    pub fn observe_bmp_loc_rib_dump_live_buffer(&self, collector: &str, depth: usize) {
        let value = i64::try_from(depth).unwrap_or(i64::MAX);
        self.0
            .bmp_loc_rib_dump_live_buffer_depth
            .with_label_values(&[collector])
            .set(value);
        let high = self
            .0
            .bmp_loc_rib_dump_live_buffer_high_watermark
            .with_label_values(&[collector]);
        if value > high.get() {
            high.set(value);
        }
    }

    /// Clear only the current live-buffer depth after storage is discarded.
    pub fn clear_bmp_loc_rib_dump_live_buffer(&self, collector: &str) {
        self.0
            .bmp_loc_rib_dump_live_buffer_depth
            .with_label_values(&[collector])
            .set(0);
    }

    /// Remove the exact collector's live-buffer series.
    pub fn reap_bmp_loc_rib_dump_live_buffer(&self, collector: &str) {
        let labels = &[collector];
        let _ = self
            .0
            .bmp_loc_rib_dump_live_buffer_depth
            .remove_label_values(labels);
        let _ = self
            .0
            .bmp_loc_rib_dump_live_buffer_high_watermark
            .remove_label_values(labels);
    }

    /// Seed per-collector BMP drop counters and the connected gauge at 0 when
    /// a collector starts so Prometheus alerts and the metrics reference see
    /// the collector before its first connection or drop.
    pub fn seed_bmp_collector_alert_counters(&self, collector: &str) {
        let _ = self
            .0
            .bmp_collector_connected
            .with_label_values(&[collector]);
        for (phase, reason) in [
            ("fan_out", "channel_full"),
            ("fan_out", "channel_closed"),
            ("loc_rib_dump", "live_buffer_full"),
            ("loc_rib_dump", "request_timeout"),
            ("loc_rib_dump", "request_closed"),
            ("loc_rib_dump", "reply_timeout"),
            ("loc_rib_dump", "reply_closed"),
            ("loc_rib_dump", "channel_timeout"),
            ("loc_rib_dump", "channel_closed"),
            ("loc_rib_dump", "flush_timeout"),
            ("loc_rib_dump", "flush_closed"),
            ("rib_in_post_dump", "live_buffer_full"),
            ("rib_in_post_dump", "request_timeout"),
            ("rib_in_post_dump", "request_closed"),
            ("rib_in_post_dump", "reply_timeout"),
            ("rib_in_post_dump", "reply_closed"),
            ("rib_in_post_dump", "channel_timeout"),
            ("rib_in_post_dump", "channel_closed"),
            ("rib_in_post_dump", "flush_timeout"),
            ("rib_in_post_dump", "flush_closed"),
        ] {
            let _ = self
                .0
                .bmp_collector_drops
                .with_label_values(&[collector, phase, reason]);
        }
        for (kind, reason) in [
            ("collector_connected", "channel_full"),
            ("collector_connected", "channel_closed"),
            ("collector_connected", "channel_timeout"),
            ("collector_bootstrap_complete", "channel_full"),
            ("collector_bootstrap_complete", "channel_closed"),
            ("collector_bootstrap_complete", "channel_timeout"),
            ("collector_disconnected", "channel_full"),
            ("collector_disconnected", "channel_closed"),
        ] {
            let _ = self
                .0
                .bmp_control_event_drops
                .with_label_values(&[collector, kind, reason]);
        }
    }

    /// Remove every collector-labeled BMP counter series for `collector`.
    ///
    /// Counterpart of [`Self::reap_bmp_loc_rib_dump_live_buffer`] for the
    /// counter families, called from the same collector-teardown site
    /// (`BmpManager`'s `Drop`) so a collector that leaves the config does
    /// not keep its series alive in a long-lived registry.
    pub fn reap_bmp_collector_series(&self, collector: &str) {
        Self::reap_label_series_from_vec(&self.0.bmp_collector_drops, &[("collector", collector)]);
        Self::reap_label_series_from_vec(
            &self.0.bmp_collector_connected,
            &[("collector", collector)],
        );
        Self::reap_label_series_from_vec(&self.0.bmp_replay_attempts, &[("collector", collector)]);
        Self::reap_label_series_from_vec(
            &self.0.bmp_control_event_drops,
            &[("collector", collector)],
        );
    }
}

impl Default for BgpMetrics {
    fn default() -> Self {
        Self::new()
    }
}

/// Stall buckets: 1 ms to 2 s, dense around the 25, 50, 100, 200 (the
/// readiness deadline) and 500 ms edges.
const STALL_DURATION_BUCKETS: [f64; 25] = [
    0.001, 0.0025, 0.005, 0.01, 0.015, 0.02, 0.025, 0.03, 0.04, 0.05, 0.06, 0.075, 0.1, 0.125,
    0.15, 0.2, 0.25, 0.3, 0.4, 0.5, 0.6, 0.75, 1.0, 1.5, 2.0,
];

/// Closed `stage` labels of the RIB actor slice metrics. `ActorPoll` is one
/// whole poll of the actor task; the others collapse the readiness
/// checkpoint names that label slices within a poll.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RibActorSliceStage {
    ActorPoll,
    Selection,
    Retirement,
    UpdateGroup,
    Flowspec,
    Refresh,
    Other,
}

impl RibActorSliceStage {
    pub const ALL: [Self; 7] = [
        Self::ActorPoll,
        Self::Selection,
        Self::Retirement,
        Self::UpdateGroup,
        Self::Flowspec,
        Self::Refresh,
        Self::Other,
    ];

    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ActorPoll => "actor_poll",
            Self::Selection => "selection",
            Self::Retirement => "retirement",
            Self::UpdateGroup => "update_group",
            Self::Flowspec => "flowspec",
            Self::Refresh => "refresh",
            Self::Other => "other",
        }
    }
}

/// Direct stall measurements: RIB actor slices and tokio scheduling delay.
#[derive(Debug)]
struct StallMetrics {
    rib_actor_slice_seconds: HistogramVec,
    rib_actor_slice_max_microseconds: IntGaugeVec,
    /// Per-stage maximum in microseconds since the previous render.
    rib_actor_slice_max_micros: Arc<[AtomicU64; 7]>,
    /// The single child of the unlabelled lateness family.
    runtime_scheduler_lateness: prometheus::Histogram,
    runtime_worker_busy_microseconds: IntCounterVec,
}

impl StallMetrics {
    fn new(registry: &Registry) -> Self {
        let rib_actor_slice_seconds = HistogramVec::new(
            HistogramOpts::new(
                "bgp_rib_actor_slice_seconds",
                "Wall-clock duration of RIB actor slices. `stage=\"actor_poll\"` is one whole poll of the actor task, measured in wall-clock time; it includes executor handoffs (block_in_place) during which other tasks run, so it is not uninterrupted worker occupancy. The other stages split each poll at every 64th readiness checkpoint and at the poll end, labelling each slice by the most recent checkpoint at or before its end; a gap between two checkpoints is never split.",
            )
            .buckets(STALL_DURATION_BUCKETS.to_vec()),
            &["stage"],
        )
        .expect("valid metric definition");
        let rib_actor_slice_max_microseconds = IntGaugeVec::new(
            Opts::new(
                "bgp_rib_actor_slice_max_microseconds",
                "Longest RIB actor slice per stage, in microseconds, since the previous metrics render (any /metrics scrape or GetMetrics call); 0 when no slice of that stage completed.",
            ),
            &["stage"],
        )
        .expect("valid metric definition");
        for stage in RibActorSliceStage::ALL {
            rib_actor_slice_seconds.with_label_values(&[stage.as_str()]);
            rib_actor_slice_max_microseconds.with_label_values(&[stage.as_str()]);
        }
        let runtime_scheduler_lateness_seconds = HistogramVec::new(
            HistogramOpts::new(
                "bgp_runtime_scheduler_lateness_seconds",
                "Delay between the scheduled and the actual wake of a 10 ms tokio interval probe. Samples above the timer's 1 ms resolution mean every runtime worker was busy or blocked, delaying all ready tasks.",
            )
            .buckets(STALL_DURATION_BUCKETS.to_vec()),
            &[],
        )
        .expect("valid metric definition");
        let runtime_scheduler_lateness =
            runtime_scheduler_lateness_seconds.with_label_values::<&str>(&[]);
        let runtime_worker_busy_microseconds = IntCounterVec::new(
            Opts::new(
                "bgp_runtime_worker_busy_microseconds_total",
                "Microseconds each tokio runtime worker spent busy (not parked), from the runtime's stable metrics; rate() / 1e6 is the busy ratio. The probe refreshes it every 10 ms.",
            ),
            &["worker"],
        )
        .expect("valid metric definition");
        registry
            .register(Box::new(rib_actor_slice_seconds.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(rib_actor_slice_max_microseconds.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(runtime_scheduler_lateness_seconds.clone()))
            .expect("metric not already registered");
        registry
            .register(Box::new(runtime_worker_busy_microseconds.clone()))
            .expect("metric not already registered");
        Self {
            rib_actor_slice_seconds,
            rib_actor_slice_max_microseconds,
            rib_actor_slice_max_micros: Arc::default(),
            runtime_scheduler_lateness,
            runtime_worker_busy_microseconds,
        }
    }
}

/// One RIB peer's `peer` label and the children of the series the RIB
/// updates on its Adj-RIB-Out commits and membership changes: advertised
/// prefixes, outbound prefix usage and blocking, export policy-route counts
/// and the update-group id.
///
/// The RIB binds one per outbound registration
/// ([`BgpMetrics::rib_peer_series`]), so a commit neither formats the label
/// nor resolves a child through the vec's lock and label hash. Every update
/// first compares the registry's series epoch, which each removal of a
/// series in these families advances after the removal. A binding resolved
/// before it drops its children and resolves them again, recreating the
/// series as `with_label_values` does; a child kept past the removal would
/// be detached from its vec, and no scrape would show its updates.
#[derive(Debug)]
pub struct RibPeerSeries {
    metrics: BgpMetrics,
    label: String,
    bound: Mutex<BoundPeerSeries>,
}

/// The children a [`RibPeerSeries`] resolved under one series epoch.
#[derive(Debug, Default)]
struct BoundPeerSeries {
    epoch: u64,
    /// IPv4 then IPv6 unicast, which every route chunk writes.
    rib_in_unicast: [Option<IntGauge>; 2],
    rib_in: Vec<(&'static str, IntGauge)>,
    /// IPv4 then IPv6 unicast, which every route-bearing commit writes.
    adj_rib_out_unicast: [Option<IntGauge>; 2],
    adj_rib_out: Vec<(&'static str, IntGauge)>,
    /// IPv4 then IPv6 unicast, the only outbound-limited families.
    outbound_usage: [Option<IntGauge>; 2],
    outbound_blocking: [Option<IntGauge>; 2],
    update_group: Option<IntGauge>,
    policy_routes: Vec<(String, &'static str, &'static str, IntCounter)>,
}

/// The `family` child `resolve` returns, resolved once into `slots`. Each
/// resolve counts in `resolves`.
fn bound_gauge<'a>(
    slots: &'a mut Vec<(&'static str, IntGauge)>,
    resolves: &AtomicU64,
    family: &'static str,
    resolve: impl FnOnce() -> IntGauge,
) -> &'a IntGauge {
    let at = slots
        .iter()
        .position(|(bound, _)| *bound == family)
        .unwrap_or_else(|| {
            resolves.fetch_add(1, Ordering::Relaxed);
            slots.push((family, resolve()));
            slots.len() - 1
        });
    &slots[at].1
}

/// The child `resolve` returns, resolved once into `slot`. Each resolve
/// counts in `resolves`.
fn bound_slot<'a>(
    slot: &'a mut Option<IntGauge>,
    resolves: &AtomicU64,
    resolve: impl FnOnce() -> IntGauge,
) -> &'a IntGauge {
    slot.get_or_insert_with(|| {
        resolves.fetch_add(1, Ordering::Relaxed);
        resolve()
    })
}

impl RibPeerSeries {
    /// The canonical `peer` label value this binding publishes under.
    #[must_use]
    pub fn label(&self) -> &str {
        &self.label
    }

    /// The children resolved since the registry's last series removal.
    fn bound(&self) -> std::sync::MutexGuard<'_, BoundPeerSeries> {
        let mut bound = self
            .bound
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let epoch = self.metrics.0.peer_series_epoch.load(Ordering::Acquire);
        if bound.epoch != epoch {
            *bound = BoundPeerSeries {
                epoch,
                ..BoundPeerSeries::default()
            };
        }
        bound
    }

    /// [`BgpMetrics::set_rib_prefixes`] through the binding.
    pub fn set_rib_prefixes(&self, family: &'static str, count: i64) {
        let inner = &self.metrics.0;
        let resolve = || inner.rib_prefixes.with_label_values(&[&self.label, family]);
        let mut bound = self.bound();
        let gauge = match family {
            "ipv4_unicast" | "ipv6_unicast" => bound_slot(
                &mut bound.rib_in_unicast[usize::from(family == "ipv6_unicast")],
                &inner.series_resolves,
                resolve,
            ),
            _ => bound_gauge(&mut bound.rib_in, &inner.series_resolves, family, resolve),
        };
        gauge.set(count);
    }

    /// [`BgpMetrics::set_adj_rib_out_prefixes`] through the binding.
    pub fn set_adj_rib_out_prefixes(&self, family: &'static str, count: i64) {
        let inner = &self.metrics.0;
        let resolve = || {
            inner
                .rib_adj_out_prefixes
                .with_label_values(&[&self.label, family])
        };
        let mut bound = self.bound();
        let gauge = match family {
            "ipv4_unicast" | "ipv6_unicast" => bound_slot(
                &mut bound.adj_rib_out_unicast[usize::from(family == "ipv6_unicast")],
                &inner.series_resolves,
                resolve,
            ),
            _ => bound_gauge(
                &mut bound.adj_rib_out,
                &inner.series_resolves,
                family,
                resolve,
            ),
        };
        gauge.set(count);
    }

    /// [`BgpMetrics::set_outbound_prefix_usage`] through the binding, for
    /// each `(family, usage, blocking)`. An unknown usage removes the usage
    /// series, through the unbound path.
    pub fn set_outbound_prefix_usage(
        &self,
        rows: impl IntoIterator<Item = (&'static str, usize, bool)>,
    ) {
        let inner = &self.metrics.0;
        let mut bound = self.bound();
        for (family, usage, blocking) in rows {
            debug_assert!(matches!(family, "ipv4_unicast" | "ipv6_unicast"));
            let slot = usize::from(family == "ipv6_unicast");
            if usage == usize::MAX {
                self.metrics
                    .set_outbound_prefix_usage(&self.label, family, usage, blocking);
                // The removal retires this binding's children only from its
                // next call: a later row for the family in this one must not
                // write to the removed child.
                bound.outbound_usage[slot] = None;
                continue;
            }
            let labels = [self.label.as_str(), family];
            bound_slot(
                &mut bound.outbound_usage[slot],
                &inner.series_resolves,
                || inner.outbound_prefix_usage.with_label_values(&labels),
            )
            .set(i64::try_from(usage).unwrap_or(i64::MAX));
            bound_slot(
                &mut bound.outbound_blocking[slot],
                &inner.series_resolves,
                || inner.outbound_prefix_blocking.with_label_values(&labels),
            )
            .set(i64::from(blocking));
        }
    }

    /// [`BgpMetrics::set_peer_update_group`] through the binding.
    pub fn set_peer_update_group(&self, group_id: i64) {
        let inner = &self.metrics.0;
        let mut bound = self.bound();
        bound_slot(&mut bound.update_group, &inner.series_resolves, || {
            inner.peer_update_group.with_label_values(&[&self.label])
        })
        .set(group_id);
    }

    /// [`BgpMetrics::record_policy_routes_by`] through the binding.
    pub fn record_policy_routes_by(
        &self,
        policy: &str,
        direction: &'static str,
        action: &'static str,
        n: u64,
    ) {
        if n == 0 {
            return;
        }
        let inner = &self.metrics.0;
        let mut bound = self.bound();
        let slots = &mut bound.policy_routes;
        let at = slots
            .iter()
            .position(|(bound_policy, bound_direction, bound_action, _)| {
                bound_policy == policy && *bound_direction == direction && *bound_action == action
            })
            .unwrap_or_else(|| {
                inner.series_resolves.fetch_add(1, Ordering::Relaxed);
                let counter = inner.policy_routes.with_label_values(&[
                    &self.label,
                    policy,
                    direction,
                    action,
                ]);
                slots.push((policy.to_owned(), direction, action, counter));
                slots.len() - 1
            });
        slots[at].3.inc_by(n);
    }
}

impl BgpMetrics {
    /// Bind the RIB-written series of the peer labelled `label` for one
    /// outbound registration (see [`RibPeerSeries`]). `label` is the
    /// neighbor's canonical value, as every other emitter passes it.
    #[must_use]
    pub fn rib_peer_series(&self, label: String) -> RibPeerSeries {
        RibPeerSeries {
            metrics: self.clone(),
            label,
            bound: Mutex::default(),
        }
    }

    /// How many children the RIB actor's bindings ([`RibPeerSeries`]) and
    /// cached per-update series of this registry have resolved through their
    /// vecs: a work count for tests, which stays flat while they reuse their
    /// children.
    #[doc(hidden)]
    #[must_use]
    pub fn rib_series_resolves(&self) -> u64 {
        self.0.series_resolves.load(Ordering::Relaxed)
    }
}

/// Single-owner accumulator for RIB actor slices. `observe` is local and
/// lock-free; `flush` publishes to the shared histogram and maximum.
#[derive(Debug)]
pub struct RibActorSliceRecorder {
    local: Vec<prometheus::local::LocalHistogram>,
    max: [std::time::Duration; 7],
    shared_max: Arc<[AtomicU64; 7]>,
}

impl RibActorSliceRecorder {
    pub fn observe(&mut self, stage: RibActorSliceStage, duration: std::time::Duration) {
        let index = stage as usize;
        self.local[index].observe(duration.as_secs_f64());
        self.max[index] = self.max[index].max(duration);
    }

    pub fn flush(&mut self) {
        for (index, local) in self.local.iter().enumerate() {
            local.flush();
            let max = std::mem::take(&mut self.max[index]);
            if !max.is_zero() {
                let micros = u64::try_from(max.as_micros()).unwrap_or(u64::MAX);
                self.shared_max[index].fetch_max(micros, Ordering::Relaxed);
            }
        }
    }
}

impl BgpMetrics {
    /// A recorder for one RIB actor's slices.
    #[must_use]
    pub fn rib_actor_slice_recorder(&self) -> RibActorSliceRecorder {
        let stall = &self.0.stall;
        RibActorSliceRecorder {
            local: RibActorSliceStage::ALL
                .iter()
                .map(|stage| {
                    stall
                        .rib_actor_slice_seconds
                        .with_label_values(&[stage.as_str()])
                        .local()
                })
                .collect(),
            max: [std::time::Duration::ZERO; 7],
            shared_max: Arc::clone(&stall.rib_actor_slice_max_micros),
        }
    }

    /// Publish and reset the since-last-render maxima. Call once per render,
    /// immediately before gathering the registry.
    pub fn publish_render_window_maxima(&self) {
        let stall = &self.0.stall;
        for stage in RibActorSliceStage::ALL {
            let micros =
                stall.rib_actor_slice_max_micros[stage as usize].swap(0, Ordering::Relaxed);
            stall
                .rib_actor_slice_max_microseconds
                .with_label_values(&[stage.as_str()])
                .set(i64::try_from(micros).unwrap_or(i64::MAX));
        }
    }

    pub fn observe_runtime_scheduler_lateness(&self, lateness: std::time::Duration) {
        self.0
            .stall
            .runtime_scheduler_lateness
            .observe(lateness.as_secs_f64());
    }

    /// Busy-microsecond counters for runtime workers `0..workers`, created
    /// now so every worker series exists before its first update.
    #[must_use]
    pub fn runtime_worker_busy_counters(&self, workers: usize) -> Vec<IntCounter> {
        (0..workers)
            .map(|worker| {
                self.0
                    .stall
                    .runtime_worker_busy_microseconds
                    .with_label_values(&[&worker.to_string()])
            })
            .collect()
    }
}

/// One in-flight RPC. Move it from the handler future to the response body.
#[derive(Debug)]
pub struct GrpcRequestGuard(IntGauge);

impl Drop for GrpcRequestGuard {
    fn drop(&mut self) {
        self.0.dec();
    }
}

/// RAII subscriber-count guard for live event streams.
#[derive(Debug)]
pub struct EventStreamSubscriberGuard {
    metrics: BgpMetrics,
    service: &'static str,
    source: &'static str,
}

impl Drop for EventStreamSubscriberGuard {
    fn drop(&mut self) {
        self.metrics
            .dec_event_stream_subscriber(self.service, self.source);
    }
}

/// jemalloc allocator statistics, refreshed at scrape time.
///
/// A custom [`prometheus::core::Collector`] rather than plain gauges:
/// `Registry::gather()` calls `collect()` on every scrape, so the
/// values are always current without any refresh plumbing in the
/// daemon. Compiled only under the `jemalloc` feature — the same
/// feature that installs jemalloc as the global allocator — so a
/// glibc-malloc build registers nothing.
#[cfg(feature = "jemalloc")]
mod jemalloc_stats {
    use prometheus::IntGauge;
    use prometheus::core::{Collector, Desc};
    use prometheus::proto::MetricFamily;
    use tikv_jemalloc_ctl::{epoch, stats};

    pub(super) struct JemallocCollector {
        allocated: IntGauge,
        active: IntGauge,
        resident: IntGauge,
        mapped: IntGauge,
        descs: Vec<Desc>,
    }

    impl JemallocCollector {
        pub(super) fn new() -> Self {
            let allocated = IntGauge::new(
                "jemalloc_allocated_bytes",
                "Bytes allocated by the application (jemalloc stats.allocated).",
            )
            .expect("valid metric definition");
            let active = IntGauge::new(
                "jemalloc_active_bytes",
                "Bytes in active pages allocated by the application (jemalloc stats.active); allocated plus allocator fragmentation.",
            )
            .expect("valid metric definition");
            let resident = IntGauge::new(
                "jemalloc_resident_bytes",
                "Bytes in physically resident data pages mapped by the allocator (jemalloc stats.resident); jemalloc's contribution to RSS.",
            )
            .expect("valid metric definition");
            let mapped = IntGauge::new(
                "jemalloc_mapped_bytes",
                "Bytes in active extents mapped by the allocator (jemalloc stats.mapped).",
            )
            .expect("valid metric definition");
            let descs = allocated
                .desc()
                .into_iter()
                .chain(active.desc())
                .chain(resident.desc())
                .chain(mapped.desc())
                .cloned()
                .collect();
            Self {
                allocated,
                active,
                resident,
                mapped,
                descs,
            }
        }
    }

    fn saturating(v: usize) -> i64 {
        i64::try_from(v).unwrap_or(i64::MAX)
    }

    impl Collector for JemallocCollector {
        fn desc(&self) -> Vec<&Desc> {
            self.descs.iter().collect()
        }

        fn collect(&self) -> Vec<MetricFamily> {
            // jemalloc caches its stats; advancing the epoch refreshes
            // them. On any mallctl error keep the last-seen values —
            // a scrape must never fail on allocator introspection.
            if epoch::advance().is_ok() {
                if let Ok(v) = stats::allocated::read() {
                    self.allocated.set(saturating(v));
                }
                if let Ok(v) = stats::active::read() {
                    self.active.set(saturating(v));
                }
                if let Ok(v) = stats::resident::read() {
                    self.resident.set(saturating(v));
                }
                if let Ok(v) = stats::mapped::read() {
                    self.mapped.set(saturating(v));
                }
            }
            let mut families = self.allocated.collect();
            families.extend(self.active.collect());
            families.extend(self.resident.collect());
            families.extend(self.mapped.collect());
            families
        }
    }
}

/// Label value used for reserved or unassigned wire-derived metric fields.
pub const WIRE_OTHER_LABEL: &str = "other";

/// Map a wire BGP NOTIFICATION `(code, subcode)` pair to bounded metric labels.
///
/// Assigned IANA error codes (`1`–`9`) and their assigned subcodes (matching
/// `docs/reference/notification-registry.md`) emit decimal strings. Reserved or
/// unassigned error codes map to `("other", "other")`; assigned codes with
/// reserved or unassigned subcodes map to `(code, "other")`, except that
/// legacy Cease without a reason retains its distinct `6/0` series.
#[must_use]
pub const fn notification_received_labels(code: u8, subcode: u8) -> (&'static str, &'static str) {
    let code_label = match code {
        1 => "1",
        2 => "2",
        3 => "3",
        4 => "4",
        5 => "5",
        6 => "6",
        7 => "7",
        8 => "8",
        9 => "9",
        _ => return (WIRE_OTHER_LABEL, WIRE_OTHER_LABEL),
    };
    let subcode_label = match (code, subcode) {
        (1..=6 | 8 | 9, 0) => "0",
        (1..=3 | 5..=7, 1) => "1",
        (1..=3 | 5..=6, 2) => "2",
        (1..=3 | 5..=6, 3) => "3",
        (2..=3 | 6, 4) => "4",
        (2..=3 | 6, 5) => "5",
        (2..=3 | 6, 6) => "6",
        (2..=3 | 6, 7) => "7",
        (2..=3 | 6, 8) => "8",
        (2..=3 | 6, 9) => "9",
        (2..=3 | 6, 10) => "10",
        (2..=3, 11) => "11",
        _ => WIRE_OTHER_LABEL,
    };
    (code_label, subcode_label)
}

/// Map an optional BGP path attribute `type_code` to a bounded metric label.
///
/// `None` maps to `"none"`, IANA-assigned path attribute codes (active,
/// temporary, and deprecated: `1..=42`, `128..=129`, `241..=243`) map to
/// decimal strings, and reserved or unassigned values map to `"other"`.
#[must_use]
pub const fn malformed_update_type_code_label(type_code: Option<u8>) -> &'static str {
    let Some(code) = type_code else {
        return "none";
    };
    match code {
        1 => "1",
        2 => "2",
        3 => "3",
        4 => "4",
        5 => "5",
        6 => "6",
        7 => "7",
        8 => "8",
        9 => "9",
        10 => "10",
        11 => "11",
        12 => "12",
        13 => "13",
        14 => "14",
        15 => "15",
        16 => "16",
        17 => "17",
        18 => "18",
        19 => "19",
        20 => "20",
        21 => "21",
        22 => "22",
        23 => "23",
        24 => "24",
        25 => "25",
        26 => "26",
        27 => "27",
        28 => "28",
        29 => "29",
        30 => "30",
        31 => "31",
        32 => "32",
        33 => "33",
        34 => "34",
        35 => "35",
        36 => "36",
        37 => "37",
        38 => "38",
        39 => "39",
        40 => "40",
        41 => "41",
        42 => "42",
        128 => "128",
        129 => "129",
        241 => "241",
        242 => "242",
        243 => "243",
        _ => WIRE_OTHER_LABEL,
    }
}

/// Map a wire EVPN NLRI `route_type` to a bounded metric label.
///
/// IANA-assigned EVPN route types (`1`–`11`) map to decimal strings; reserved
/// (`0`) and unassigned (`12`–`255`) values map to `"other"`.
#[must_use]
pub const fn evpn_route_type_label(route_type: u8) -> &'static str {
    match route_type {
        1 => "1",
        2 => "2",
        3 => "3",
        4 => "4",
        5 => "5",
        6 => "6",
        7 => "7",
        8 => "8",
        9 => "9",
        10 => "10",
        11 => "11",
        _ => WIRE_OTHER_LABEL,
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::sync::Mutex;

    use prometheus::Encoder;

    /// Epoch assertions and peer reaps share one process-global memo epoch.
    /// Serialize only tests that can advance it; production remains lock-free.
    static POLICY_ROUTES_REAP_TEST_LOCK: Mutex<()> = Mutex::new(());

    fn unlabeled_gauge(metrics: &BgpMetrics, name: &str) -> f64 {
        metrics
            .registry()
            .gather()
            .into_iter()
            .find(|family| family.name() == name)
            .and_then(|family| family.get_metric().first().cloned())
            .map(|metric| metric.get_gauge().get_value())
            .unwrap()
    }

    fn assert_unlabeled_gauge(metrics: &BgpMetrics, name: &str, expected: f64) {
        let actual = unlabeled_gauge(metrics, name);
        assert!((actual - expected).abs() < f64::EPSILON, "{name}: {actual}");
    }

    #[test]
    fn session_notification_depth_metrics_register_unlabeled_at_zero() {
        let metrics = BgpMetrics::new();
        assert_unlabeled_gauge(&metrics, "bgp_session_notification_outstanding", 0.0);
        assert_unlabeled_gauge(
            &metrics,
            "bgp_session_notification_outstanding_high_watermark",
            0.0,
        );
        let mut encoded = Vec::new();
        prometheus::TextEncoder::new()
            .encode(&metrics.registry().gather(), &mut encoded)
            .unwrap();
        let encoded = String::from_utf8(encoded).unwrap();
        assert!(encoded.contains("# HELP bgp_session_notification_outstanding Current session notifications from sender entry through successful PeerManager dequeue, including synchronous in-flight reservations and queued notifications"));
        assert!(encoded.contains("# TYPE bgp_session_notification_outstanding gauge"));
        assert!(encoded.contains("# HELP bgp_session_notification_outstanding_high_watermark Monotonic daemon-lifetime high-water mark of session notifications outstanding until process restart"));
        assert!(
            encoded.contains("# TYPE bgp_session_notification_outstanding_high_watermark gauge")
        );
    }

    #[test]
    fn session_notification_depth_atomic_lifecycle_is_monotonic() {
        let metrics = BgpMetrics::new();
        metrics.reserve_session_notification();
        metrics.reserve_session_notification();
        metrics.release_session_notification();
        assert_unlabeled_gauge(&metrics, "bgp_session_notification_outstanding", 1.0);
        assert_unlabeled_gauge(
            &metrics,
            "bgp_session_notification_outstanding_high_watermark",
            2.0,
        );
        assert!(
            unlabeled_gauge(
                &metrics,
                "bgp_session_notification_outstanding_high_watermark"
            ) >= unlabeled_gauge(&metrics, "bgp_session_notification_outstanding")
        );
        metrics.release_session_notification();
        assert_unlabeled_gauge(&metrics, "bgp_session_notification_outstanding", 0.0);
        assert_unlabeled_gauge(
            &metrics,
            "bgp_session_notification_outstanding_high_watermark",
            2.0,
        );
    }

    use super::*;

    /// Helper: gather all metrics from the registry as text.
    fn gather_text(m: &BgpMetrics) -> String {
        let encoder = prometheus::TextEncoder::new();
        let families = m.registry().gather();
        let mut buf = Vec::new();
        encoder.encode(&families, &mut buf).unwrap();
        String::from_utf8(buf).unwrap()
    }

    #[test]
    fn build_info_reports_only_the_running_version_on_first_scrape() {
        let text = gather_text(&BgpMetrics::new());
        assert!(
            text.lines()
                .any(|line| line == "# TYPE bgp_build_info gauge")
        );
        let mut samples = text
            .lines()
            .filter(|line| line.starts_with("bgp_build_info"));
        let version = env!("CARGO_PKG_VERSION");
        let expected = format!("bgp_build_info{{version=\"{version}\"}} 1");
        assert_eq!(samples.next(), Some(expected.as_str()));
        assert_eq!(samples.next(), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn process_collector_is_registered_on_private_registry() {
        let metrics = BgpMetrics::new();
        let samples = metrics
            .registry()
            .gather()
            .into_iter()
            .filter(|family| family.name() == "process_start_time_seconds")
            .flat_map(|family| family.get_metric().to_vec())
            .collect::<Vec<_>>();

        assert_eq!(samples.len(), 1);
        assert!(samples[0].get_gauge().get_value() > 0.0);
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn metrics_handle_is_one_pointer() {
        assert_eq!(std::mem::size_of::<BgpMetrics>(), 8);
    }

    #[test]
    fn clones_share_one_inventory_and_survive_either_drop_order() {
        let original = BgpMetrics::new();
        let clone = original.clone();
        assert!(Arc::ptr_eq(&original.0, &clone.0));
        clone.record_message_sent("192.0.2.1", "update");
        drop(clone);
        assert!(
            gather_text(&original)
                .contains(r#"bgp_messages_sent_total{peer="192.0.2.1",type="update"} 1"#)
        );
        let survivor = original.clone();
        drop(original);
        survivor.record_message_sent("192.0.2.1", "update");
        let families = survivor.registry().gather();
        let family = families
            .iter()
            .filter(|family| family.name() == "bgp_messages_sent_total")
            .collect::<Vec<_>>();
        assert_eq!(family.len(), 1);
        assert_eq!(family[0].get_metric().len(), 1);
        assert!((family[0].get_metric()[0].get_counter().get_value() - 2.0).abs() < f64::EPSILON);
    }
    #[test]
    fn independent_instances_isolate_policy_memo_and_registry_lifetime() {
        let first = BgpMetrics::new();
        let second = BgpMetrics::new();
        first.record_policy_routes("192.0.2.1", "term-a", "import", "permit");
        second.record_policy_routes("192.0.2.1", "term-a", "import", "permit");
        second.record_policy_routes("192.0.2.1", "term-a", "import", "permit");
        assert_ne!(first.0.instance_id, second.0.instance_id);
        assert!(gather_text(&first).contains("bgp_policy_routes_total{action=\"permit\",direction=\"import\",peer=\"192.0.2.1\",policy=\"term-a\"} 1"));
        assert!(gather_text(&second).contains("bgp_policy_routes_total{action=\"permit\",direction=\"import\",peer=\"192.0.2.1\",policy=\"term-a\"} 2"));
    }

    #[test]
    fn concurrent_clones_publish_exact_total() {
        let metrics = BgpMetrics::new();
        let workers: Vec<_> = (0..4)
            .map(|_| {
                let metrics = metrics.clone();
                std::thread::spawn(move || {
                    for _ in 0..250 {
                        metrics.record_message_received("192.0.2.1", "update");
                    }
                })
            })
            .collect();
        for worker in workers {
            worker.join().unwrap();
        }
        assert_eq!(
            metrics
                .0
                .messages_received
                .with_label_values(&["192.0.2.1", "update"])
                .get(),
            1_000
        );
    }

    #[test]
    fn new_creates_metrics_at_zero() {
        let m = BgpMetrics::new();
        let text = gather_text(&m);
        // Dynamic peer-label vectors remain absent until observed.
        assert!(!text.contains("bgp_session_state_transitions_total"));
    }

    #[test]
    fn telemetry_loss_help_matches_exported_contracts() {
        let m = BgpMetrics::new();
        m.record_outbound_route_drop("192.0.2.1");
        let text = gather_text(&m);

        assert!(text.lines().any(|line| {
            line == "# HELP bgp_outbound_route_drops_total Outbound BGP work of any address family not handed to the peer writer because its channel was full or closed, or the peer had none. The RIB sends it again later while the session is up."
        }));
    }

    /// Load-bearing registration proof: removing any one scalar metric makes
    /// its required process-global family disappear from the gathered surface.
    #[test]
    fn dynamic_neighbor_capacity_metric_families_are_process_global() {
        let metrics = BgpMetrics::new();
        let families = metrics.registry().gather();
        for name in [
            "bgp_dynamic_neighbor_slots_used",
            "bgp_dynamic_neighbor_slots_limit",
            "bgp_dynamic_neighbor_slots_headroom",
        ] {
            let family = families
                .iter()
                .find(|family| family.name() == name)
                .unwrap_or_else(|| panic!("{name} must be registered"));
            assert_eq!(family.get_metric().len(), 1, "{name} has one global series");
            assert!(
                family.get_metric()[0].get_label().is_empty(),
                "{name} must remain label-free"
            );
        }
    }

    /// Load-bearing telemetry API proof: removing the setter or saturating
    /// headroom calculation breaks an exact scalar.
    #[test]
    fn dynamic_neighbor_capacity_metrics_publish_values() {
        let metrics = BgpMetrics::new();
        metrics.set_dynamic_neighbor_capacity(3, 5);

        assert_eq!(metrics.0.dynamic_neighbor_slots_used.get(), 3);
        assert_eq!(metrics.0.dynamic_neighbor_slots_limit.get(), 5);
        assert_eq!(metrics.0.dynamic_neighbor_slots_headroom.get(), 2);

        metrics.set_dynamic_neighbor_capacity(6, 5);
        assert_eq!(
            metrics.0.dynamic_neighbor_slots_headroom.get(),
            0,
            "headroom saturates instead of reporting a negative capacity"
        );
    }

    #[test]
    fn new_materializes_exactly_five_zero_orr_input_series() {
        let m = BgpMetrics::new();
        let family = m
            .registry()
            .gather()
            .into_iter()
            .find(|family| family.name() == "bgp_orr_input_objects")
            .expect("ORR input diagnostic metric registered");
        let observed: std::collections::BTreeMap<_, _> = family
            .get_metric()
            .iter()
            .map(|metric| {
                assert_eq!(metric.get_label().len(), 1, "only classification label");
                assert_eq!(metric.get_label()[0].name(), "classification");
                (
                    metric.get_label()[0].value().to_owned(),
                    metric.get_gauge().get_value(),
                )
            })
            .collect();
        assert_eq!(observed.len(), ORR_INPUT_CLASSIFICATIONS.len());
        for classification in ORR_INPUT_CLASSIFICATIONS {
            assert!(
                observed
                    .get(classification)
                    .is_some_and(|value| value.abs() < f64::EPSILON),
                "{classification} starts at zero"
            );
        }
    }

    /// LAN-322: the per-peer totals sum every message type in both
    /// directions and stay scoped to the queried peer.
    #[test]
    fn peer_message_totals_sums_all_types_per_peer() {
        let m = BgpMetrics::new();
        m.record_message_received("10.0.0.1", "open");
        m.record_message_received("10.0.0.1", "keepalive");
        m.record_message_received("10.0.0.1", "update");
        m.record_message_received("10.0.0.1", "notification");
        m.record_message_received("10.0.0.1", "route_refresh");
        m.record_message_sent("10.0.0.1", "keepalive");
        m.record_message_sent("10.0.0.1", "keepalive");
        // A different peer's traffic must not leak into the totals.
        m.record_message_received("10.0.0.2", "update");

        assert_eq!(m.peer_message_totals("10.0.0.1"), (5, 2));
        assert_eq!(m.peer_message_totals("10.0.0.2"), (1, 0));
        assert_eq!(m.peer_message_totals("10.0.0.3"), (0, 0));
    }

    #[test]
    fn state_transition_increments_counter() {
        let m = BgpMetrics::new();
        m.record_state_transition("10.0.0.1", "idle", "connect");
        m.record_state_transition("10.0.0.1", "idle", "connect");

        let val =
            m.0.state_transitions
                .with_label_values(&["10.0.0.1", "idle", "connect"])
                .get();
        assert_eq!(val, 2);
    }

    #[test]
    fn flap_counter_increments_when_leaving_established() {
        let m = BgpMetrics::new();
        m.record_state_transition("10.0.0.1", "established", "idle");

        let flaps = m.0.session_flaps.with_label_values(&["10.0.0.1"]).get();
        assert_eq!(flaps, 1);
    }

    #[test]
    fn peer_truth_gauges_use_exact_identity_and_empty_unscoped_interface() {
        let m = BgpMetrics::new();
        m.set_peer_admin_enabled("192.0.2.1", "", true);
        m.set_peer_session_established("192.0.2.1", "", false);
        m.set_peer_session_state("192.0.2.1", "", "idle");
        m.set_peer_admin_enabled("fe80::1", "eth0", true);
        m.set_max_prefix_latched("fe80::1", "eth0", false);
        m.set_peer_session_established("fe80::1", "eth0", true);
        m.set_peer_session_state("fe80::1", "eth0", "established");
        m.set_peer_admin_enabled("fe80::1", "eth1", false);
        m.set_max_prefix_latched("fe80::1", "eth1", true);
        m.set_peer_session_established("fe80::1", "eth1", false);
        m.set_peer_session_state("fe80::1", "eth1", "idle");

        let text = gather_text(&m);
        assert!(text.contains(r#"bgp_peer_admin_enabled{interface="",peer="192.0.2.1"} 1"#));
        assert!(text.contains(r#"bgp_peer_session_established{interface="",peer="192.0.2.1"} 0"#));
        assert!(
            text.contains(r#"bgp_peer_session_established{interface="eth0",peer="fe80::1"} 1"#)
        );
        assert!(text.contains(r#"bgp_max_prefix_latched{interface="eth1",peer="fe80::1"} 1"#));

        m.reap_peer_identity_series("fe80::1", "eth0");
        let text = gather_text(&m);
        assert!(!text.contains(r#"interface="eth0",peer="fe80::1""#));
        assert!(text.contains(r#"interface="eth1",peer="fe80::1""#));
        assert!(text.contains(r#"bgp_max_prefix_latched{interface="eth1",peer="fe80::1"} 1"#));
        assert_eq!(
            text.matches(r#"interface="eth1",peer="fe80::1",state="#)
                .count(),
            6
        );
        assert_eq!(
            text.matches(r#"interface="eth1",peer="fe80::1",reason="#)
                .count(),
            6
        );
    }

    #[test]
    fn bmp_source_drops_survive_a_late_deletion_by_the_other_owner() {
        let m = BgpMetrics::new();
        let peer = "198.51.100.1";
        let series =
            |reason: &str| format!(r#"bmp_source_drops_total{{peer="{peer}",reason="{reason}"}}"#);
        m.seed_bmp_peer_source_drops(peer);
        m.seed_bmp_rib_source_drops(peer);
        let initial = gather_text(&m);
        for reason in [
            "batch_over_limit",
            "rib_in_post_channel_full",
            "rib_in_post_channel_closed",
        ] {
            assert!(
                initial.contains(&format!("{} 0", series(reason))),
                "missing baseline for {reason}"
            );
        }
        m.record_bmp_source_drop(peer, "channel_full");
        m.reap_rib_peer_series(peer);
        let session = gather_text(&m);
        assert!(session.contains(&format!("{} 1", series("channel_full"))));
        assert!(!session.contains(&series("batch_over_limit")));

        m.record_bmp_source_drop(peer, "rib_in_post_channel_closed");
        m.reap_non_rib_peer_series(peer);
        let rib = gather_text(&m);
        assert!(!rib.contains(&series("channel_full")));
        assert!(rib.contains(&format!("{} 1", series("rib_in_post_channel_closed"))));
    }

    #[test]
    fn failed_start_leaves_no_seeded_counter_behind() {
        let m = BgpMetrics::new();
        for peer in ["fe80::1%eth0", "fe80::1%eth1"] {
            m.seed_per_peer_alert_counters(peer);
            m.seed_bmp_peer_source_drops(peer);
        }
        m.reap_peer_identity_series("fe80::1%eth0", "eth0");
        let text = gather_text(&m);
        assert!(!text.contains("fe80::1%eth0"), "{text}");
        for family in [
            "bgp_session_flaps_total",
            "bgp_session_established_total",
            "bmp_source_drops_total",
        ] {
            assert!(text.contains(&format!("{family}{{peer=\"fe80::1%eth1\"")));
        }
    }

    #[test]
    fn peer_info_publication_does_not_scan_existing_peers() {
        let m = BgpMetrics::new();
        for index in 1..=32 {
            m.set_peer_info(&format!("192.0.2.{index}"), "", 64496, "member", "");
        }
        REAP_SERIES_VISITED.set(0);
        m.set_peer_info("192.0.2.33", "", 64496, "new", "members");
        m.set_peer_info("192.0.2.1", "", 64497, "renamed", "other");
        m.reap_peer_identity_series("192.0.2.2", "");
        assert_eq!(REAP_SERIES_VISITED.get(), 0);
        assert_eq!(gather_text(&m).matches("bgp_peer_info{").count(), 32);
    }

    #[test]
    fn peer_info_replaces_prior_identity_and_reaps_exactly() {
        let m = BgpMetrics::new();
        m.set_peer_info("192.0.2.1", "", 64496, "Example Member", "members");
        m.set_peer_info("fe80::1", "eth0", 64497, "Scoped A", "");
        m.set_peer_info("fe80::1", "eth1", 64498, "Scoped B", "");
        m.set_peer_info("fe80::10", "eth0", 64499, "Other address", "");

        let text = gather_text(&m);
        assert!(text.contains(
            r#"bgp_peer_info{description="Example Member",interface="",peer="192.0.2.1",peer_group="members",remote_asn="64496"} 1"#
        ));

        // A reconfigured description and a learned ASN replace the series
        // for that exact identity instead of accumulating beside it.
        m.clone()
            .set_peer_info("192.0.2.1", "", 64499, "Renamed\n Member", "new group");
        let text = gather_text(&m);
        assert!(!text.contains(r#"description="Example Member""#));
        assert!(text.contains(
            r#"bgp_peer_info{description="Renamed Member",interface="",peer="192.0.2.1",peer_group="new group",remote_asn="64499"} 1"#
        ));
        assert_eq!(text.matches(r"bgp_peer_info{").count(), 4);

        // The exact identity reap spares the scoped sibling; the bare
        // address reap removes whatever remains for the address.
        m.reap_peer_identity_series("fe80::1", "eth0");
        let text = gather_text(&m);
        assert!(!text.contains(r#"description="Scoped A""#));
        assert!(text.contains(r#"description="Scoped B""#));
        m.reap_peer_series("fe80::1");
        let text = gather_text(&m);
        assert!(!text.contains(r#"peer="fe80::1""#));
        assert!(text.contains(r#"description="Renamed Member""#));

        // Recreate an identical tuple after either kind of reap, then change
        // it again. Deleted rows must not leave retained identity state behind.
        assert_eq!(m.0.peer_info_labels.lock().unwrap().len(), 2);
        assert!(text.contains(r#"description="Other address""#));
        for (interface, asn, description) in
            [("eth0", 64497, "Scoped A"), ("eth1", 64498, "Scoped B")]
        {
            m.set_peer_info("fe80::1", interface, asn, description, "");
            m.set_peer_info("fe80::1", interface, 64498, "Scoped B", "group");
        }
        assert_eq!(gather_text(&m).matches("bgp_peer_info{").count(), 4);
        m.reap_peer_identity_series("fe80::1", "eth0");
        m.reap_peer_identity_series("fe80::1", "eth1");
        m.reap_peer_series("192.0.2.1");
        m.reap_peer_series("fe80::10");
        assert!(m.0.peer_info_labels.lock().unwrap().is_empty());
        assert!(!gather_text(&m).contains("bgp_peer_info{"));
    }

    #[test]
    fn peer_info_scrubs_control_characters_and_bounds_free_text_labels() {
        assert_eq!(
            scrub_info_label("  Example\tMember\n\u{7f} "),
            "ExampleMember"
        );
        assert_eq!(scrub_info_label("\u{1b}[31mred\u{1b}[0m"), "[31mred[0m");
        assert_eq!(scrub_info_label(""), "");
        let long = "é".repeat(PEER_INFO_LABEL_MAX_CHARS + 1);
        let bounded = scrub_info_label(&long);
        assert_eq!(bounded.chars().count(), PEER_INFO_LABEL_MAX_CHARS);
        assert_eq!(bounded, "é".repeat(PEER_INFO_LABEL_MAX_CHARS));
        let exact = "x".repeat(PEER_INFO_LABEL_MAX_CHARS);
        assert_eq!(scrub_info_label(&exact), exact);

        let m = BgpMetrics::new();
        m.set_peer_info("192.0.2.1", "", 0, "line one\nline two", "grp\u{0}");
        let text = gather_text(&m);
        assert!(text.contains(
            r#"bgp_peer_info{description="line oneline two",interface="",peer="192.0.2.1",peer_group="grp",remote_asn="0"} 1"#
        ));
    }

    #[test]
    fn exact_export_rejections_use_bounded_labels_and_are_peer_reaped() {
        use crate::reason_labels::ExactExportReason;

        let m = BgpMetrics::new();
        m.record_exact_export_rejection(
            "10.0.0.1",
            "ipv4_unicast",
            ExactExportReason::MessageTooLong,
        );
        m.record_exact_export_rejection(
            "10.0.0.1",
            "ipv4_unicast",
            ExactExportReason::MessageTooLong,
        );
        m.record_exact_export_rejection("10.0.0.1", "invented-family", ExactExportReason::Encoding);
        m.record_exact_export_rejection("10.0.0.2", "l2vpn_evpn", ExactExportReason::Encoding);
        for family in ["l3vpn_ipv4_flowspec", "l3vpn_ipv6_flowspec"] {
            m.record_exact_export_rejection("10.0.0.2", family, ExactExportReason::Encoding);
            assert_eq!(
                m.0.exact_export_rejections
                    .with_label_values(&["10.0.0.2", family, "encoding"])
                    .get(),
                1,
                "VPN families retain their canonical labels"
            );
        }

        assert_eq!(
            m.0.exact_export_rejections
                .with_label_values(&["10.0.0.1", "ipv4_unicast", "message_too_long"])
                .get(),
            2
        );
        assert_eq!(
            m.0.exact_export_rejections
                .with_label_values(&["10.0.0.1", "unknown", "encoding"])
                .get(),
            1,
            "unexpected family values must collapse instead of growing cardinality"
        );

        m.reap_peer_series("10.0.0.1");
        let text = gather_text(&m);
        assert!(!text.contains("peer=\"10.0.0.1\""));
        assert!(text.contains(
            "bgp_exact_export_rejections_total{family=\"l2vpn_evpn\",peer=\"10.0.0.2\",reason=\"encoding\"} 1"
        ));
    }

    #[test]
    fn blackhole_kernel_failure_counter_accepts_production_labels() {
        let m = BgpMetrics::new();
        m.record_blackhole_discard_kernel_failure("setup");
        m.record_blackhole_discard_kernel_failure("dump");

        assert_eq!(
            m.0.blackhole_discard_kernel_failures
                .with_label_values(&["setup"])
                .get(),
            1
        );
        assert_eq!(
            m.0.blackhole_discard_kernel_failures
                .with_label_values(&["dump"])
                .get(),
            1
        );
    }

    #[test]
    fn blackhole_active_gauge_tracks_receipt_authorized_rows() {
        let m = BgpMetrics::new();
        m.set_blackhole_discard_active(7);
        assert_eq!(m.0.blackhole_discard_active.get(), 7);
    }

    #[test]
    fn fib_route_counters_register_expected_labels() {
        let m = BgpMetrics::new();
        assert_eq!(m.0.fib_routes_unresolved.get(), 0);
        m.set_fib_routes_unresolved(2);
        assert_eq!(m.0.fib_routes_unresolved.get(), 2);
        m.set_fib_routes_unresolved(0);
        m.record_fib_route_installed();
        m.record_fib_route_withdrawn();
        m.record_fib_route_rejected("foreign_route_exists");
        m.record_fib_routes_rejected("peer_not_allowed", 42);
        m.record_fib_routes_rejected("peer_not_allowed", 0);
        m.record_fib_kernel_failure("setup");
        m.record_fib_kernel_failure("dump");

        assert_eq!(m.0.fib_routes_installed.get(), 1);
        assert_eq!(m.0.fib_routes_withdrawn.get(), 1);
        assert_eq!(m.0.fib_routes_unresolved.get(), 0);
        assert_eq!(
            m.0.fib_routes_rejected
                .with_label_values(&["foreign_route_exists"])
                .get(),
            1
        );
        assert_eq!(
            m.0.fib_routes_rejected
                .with_label_values(&["peer_not_allowed"])
                .get(),
            42
        );
        assert_eq!(
            m.0.fib_kernel_failures.with_label_values(&["setup"]).get(),
            1
        );
        assert_eq!(
            m.0.fib_kernel_failures.with_label_values(&["dump"]).get(),
            1
        );
    }

    #[test]
    fn dataplane_planning_failure_labels_are_fully_bounded() {
        let m = BgpMetrics::new();
        for actor in ["general_fib", "blackhole_discard"] {
            for reason in ["send_failed", "reply_dropped", "query_failed", "timeout"] {
                assert_eq!(
                    m.0.dataplane_reconcile_planning_failures
                        .with_label_values(&[actor, reason])
                        .get(),
                    0
                );
                m.record_dataplane_reconcile_planning_failure(actor, reason);
            }
        }
        let family = m
            .registry()
            .gather()
            .into_iter()
            .find(|family| family.name() == "bgp_dataplane_reconcile_planning_failures_total")
            .expect("planning failure family registered");
        assert_eq!(family.get_metric().len(), 8);
        assert!(
            family
                .get_metric()
                .iter()
                .all(|metric| { (metric.get_counter().get_value() - 1.0).abs() < f64::EPSILON })
        );
    }

    #[test]
    fn kernel_route_notify_counters_use_bounded_labels() {
        let m = BgpMetrics::new();

        m.record_kernel_route_notify_drop("general_fib", "channel_full");
        m.record_kernel_route_notify_drop("general_fib", "channel_full");
        m.record_kernel_route_notify_subscription_failure("blackhole_discard", "ipv4_route");
        m.record_kernel_route_notify_subscription_failure("blackhole_discard", "ipv6_route");

        assert_eq!(
            m.0.kernel_route_notify_dropped
                .with_label_values(&["general_fib", "channel_full"])
                .get(),
            2
        );
        assert_eq!(
            m.0.kernel_route_notify_subscription_failures
                .with_label_values(&["blackhole_discard", "ipv4_route"])
                .get(),
            1
        );
        assert_eq!(
            m.0.kernel_route_notify_subscription_failures
                .with_label_values(&["blackhole_discard", "ipv6_route"])
                .get(),
            1
        );
    }

    #[test]
    fn netlink_subscription_overruns_materialize_exact_bounded_zero_series() {
        let m = BgpMetrics::new();

        let family = m
            .registry()
            .gather()
            .into_iter()
            .find(|family| family.name() == "bgp_netlink_subscription_overruns_total")
            .expect("netlink overrun metric registered");
        let observed: std::collections::BTreeMap<_, _> = family
            .get_metric()
            .iter()
            .map(|metric| {
                assert_eq!(metric.get_label().len(), 1, "only actor label");
                assert_eq!(metric.get_label()[0].name(), "actor");
                (
                    metric.get_label()[0].value().to_owned(),
                    metric.get_counter().get_value(),
                )
            })
            .collect();
        assert_eq!(observed.len(), NetlinkSubscriber::ALL.len());
        for subscriber in NetlinkSubscriber::ALL {
            assert_eq!(observed.get(subscriber.as_str()), Some(&0.0));
        }

        m.record_netlink_subscription_overrun(NetlinkSubscriber::GeneralFib);
        m.record_netlink_subscription_overrun(NetlinkSubscriber::GeneralFib);
        m.record_netlink_subscription_overrun(NetlinkSubscriber::LinkCarrier);
        assert_eq!(
            m.0.netlink_subscription_overruns
                .with_label_values(&["general_fib"])
                .get(),
            2
        );
        assert_eq!(
            m.0.netlink_subscription_overruns
                .with_label_values(&["link_carrier"])
                .get(),
            1
        );
        assert_eq!(
            m.0.netlink_subscription_overruns
                .with_label_values(&["blackhole_discard"])
                .get(),
            0
        );
    }

    #[test]
    fn rpki_cache_end_of_data_readiness_is_registered_and_label_scoped() {
        let m = BgpMetrics::new();
        m.set_rpki_cache_end_of_data_ready("192.0.2.10:3323", false);
        m.set_rpki_cache_end_of_data_ready("192.0.2.11:3323", true);
        let text = gather_text(&m);
        assert!(text.contains(
            "# HELP bgp_rpki_cache_end_of_data_ready Whether this cache has a retained contribution from an accepted, complete, validated RTR End of Data transaction (1 ready, 0 not ready); not connectivity, merged-table availability, or policy readiness"
        ));
        assert!(text.contains("bgp_rpki_cache_end_of_data_ready{cache=\"192.0.2.10:3323\"} 0"));
        assert!(text.contains("bgp_rpki_cache_end_of_data_ready{cache=\"192.0.2.11:3323\"} 1"));
    }

    #[test]
    fn rpki_cache_effective_expire_is_registered_and_label_scoped() {
        let m = BgpMetrics::new();
        m.set_rpki_cache_effective_expire_seconds("192.0.2.10:3323", 1800);
        m.set_rpki_cache_effective_expire_seconds("192.0.2.11:3323", 7200);
        let text = gather_text(&m);
        assert!(text.contains(
            "# HELP bgp_rpki_cache_effective_expire_seconds Effective RTR expire interval per cache: the cache-advertised End of Data expire after the RFC 8210 two-day maximum and the configured max_expire_interval ceiling",
        ));
        assert!(
            text.contains(
                "bgp_rpki_cache_effective_expire_seconds{cache=\"192.0.2.10:3323\"} 1800"
            )
        );
        assert!(
            text.contains(
                "bgp_rpki_cache_effective_expire_seconds{cache=\"192.0.2.11:3323\"} 7200"
            )
        );
    }

    #[test]
    fn rpki_cache_connectivity_is_registered_and_distinct_from_readiness() {
        let m = BgpMetrics::new();
        m.set_rpki_cache_connected("192.0.2.10:3323", false);
        m.set_rpki_cache_end_of_data_ready("192.0.2.10:3323", true);
        let text = gather_text(&m);
        assert!(text.contains(
            "# HELP bgp_rpki_cache_connected Whether an RTR session to this configured cache is currently established (1 connected, 0 not connected); not End-of-Data readiness: an ordinary disconnect retains the contribution until the effective expire, while a flush (fatal Error Report, corrupt data) drops it at once"
        ));
        assert!(text.contains("bgp_rpki_cache_connected{cache=\"192.0.2.10:3323\"} 0"));
        assert!(text.contains("bgp_rpki_cache_end_of_data_ready{cache=\"192.0.2.10:3323\"} 1"));
    }

    #[test]
    fn rpki_cache_records_map_kinds_and_remove_series_without_retained_data() {
        const CACHE: &str = "192.0.2.10:3323";
        let m = BgpMetrics::new();
        let text = gather_text(&m);
        assert!(!text.contains("bgp_rpki_cache_records{"));
        assert!(!text.contains("bgp_rpki_cache_record_drop{"));

        m.set_rpki_cache_records(CACHE, Some([4, 5, 3]), true);
        let text = gather_text(&m);
        assert!(text.contains(&format!(
            "bgp_rpki_cache_records{{cache=\"{CACHE}\",kind=\"ipv4\"}} 4"
        )));
        assert!(text.contains(&format!(
            "bgp_rpki_cache_records{{cache=\"{CACHE}\",kind=\"ipv6\"}} 5"
        )));
        assert!(text.contains(&format!(
            "bgp_rpki_cache_records{{cache=\"{CACHE}\",kind=\"aspa\"}} 3"
        )));
        assert!(text.contains(&format!(
            "bgp_rpki_cache_record_drop{{cache=\"{CACHE}\"}} 1"
        )));

        m.set_rpki_cache_records(CACHE, Some([4, 5, 3]), false);
        assert!(gather_text(&m).contains(&format!(
            "bgp_rpki_cache_record_drop{{cache=\"{CACHE}\"}} 0"
        )));

        m.set_rpki_cache_records(CACHE, None, false);
        let text = gather_text(&m);
        assert!(!text.contains(&format!("bgp_rpki_cache_records{{cache=\"{CACHE}\"")));
        assert!(!text.contains(&format!("bgp_rpki_cache_record_drop{{cache=\"{CACHE}\"")));
    }

    #[test]
    fn rpki_task_restarts_are_seeded_at_zero_and_resync_pending_is_per_cache() {
        let m = BgpMetrics::new();
        let seeded = gather_text(&m);
        for task in RPKI_TASKS {
            let line = format!("bgp_rpki_task_restarts_total{{task=\"{task}\"}} 0");
            assert!(seeded.contains(&line), "missing {line}");
        }
        m.record_rpki_task_restart(RPKI_TASK_VRP_MANAGER);
        m.set_rpki_cache_resync_pending("192.0.2.10:3323", true);
        m.set_rpki_cache_resync_pending("192.0.2.11:3323", false);
        let text = gather_text(&m);
        assert!(text.contains("bgp_rpki_task_restarts_total{task=\"vrp_manager\"} 1"));
        assert!(text.contains("bgp_rpki_task_restarts_total{task=\"vrp_forwarder\"} 0"));
        assert!(text.contains("bgp_rpki_cache_resync_pending{cache=\"192.0.2.10:3323\"} 1"));
        assert!(text.contains("bgp_rpki_cache_resync_pending{cache=\"192.0.2.11:3323\"} 0"));
    }

    #[test]
    fn rpki_rtr_record_limit_refusals_are_seeded_and_counted_per_cache_and_limit() {
        let m = BgpMetrics::new();
        m.seed_rpki_rtr_record_limit_refusals("192.0.2.10:3323");
        let seeded = gather_text(&m);
        assert!(
            seeded.contains(
                "bgp_rpki_rtr_record_limit_refusals_total{cache=\"192.0.2.10:3323\",limit=\"per_cache\"} 0"
            ),
            "{seeded}"
        );
        assert!(
            seeded.contains(
                "bgp_rpki_rtr_record_limit_refusals_total{cache=\"192.0.2.10:3323\",limit=\"total\"} 0"
            ),
            "{seeded}"
        );
        m.record_rpki_rtr_record_limit_refusal("192.0.2.10:3323", RPKI_RECORD_LIMIT_PER_CACHE);
        let text = gather_text(&m);
        assert!(
            text.contains(
                "bgp_rpki_rtr_record_limit_refusals_total{cache=\"192.0.2.10:3323\",limit=\"per_cache\"} 1"
            ),
            "{text}"
        );
        assert!(
            text.contains(
                "bgp_rpki_rtr_record_limit_refusals_total{cache=\"192.0.2.10:3323\",limit=\"total\"} 0"
            ),
            "{text}"
        );
    }

    #[test]
    fn rpki_rtr_client_restarts_are_seeded_at_zero_and_counted_per_cache() {
        let m = BgpMetrics::new();
        m.seed_rpki_rtr_client_restarts("192.0.2.10:3323");
        m.seed_rpki_rtr_client_restarts("192.0.2.11:3323");
        let seeded = gather_text(&m);
        assert!(seeded.contains("bgp_rpki_rtr_client_restarts_total{cache=\"192.0.2.10:3323\"} 0"));
        m.record_rpki_rtr_client_restart("192.0.2.10:3323");
        let text = gather_text(&m);
        assert!(text.contains("bgp_rpki_rtr_client_restarts_total{cache=\"192.0.2.10:3323\"} 1"));
        assert!(text.contains("bgp_rpki_rtr_client_restarts_total{cache=\"192.0.2.11:3323\"} 0"));
    }

    #[test]
    fn rpki_cache_end_of_data_age_advances_resets_and_is_removed() {
        const CACHE: &str = "192.0.2.10:3323";
        let age = |m: &BgpMetrics| -> Option<i64> {
            let prefix = format!("bgp_rpki_cache_end_of_data_age_seconds{{cache=\"{CACHE}\"}} ");
            gather_text(m)
                .lines()
                .find_map(|line| line.strip_prefix(prefix.as_str()))
                .map(|value| value.parse().expect("integer age"))
        };
        let m = BgpMetrics::new();
        assert_eq!(age(&m), None, "no series before the first End of Data");

        let accepted = std::time::Instant::now()
            .checked_sub(std::time::Duration::from_secs(100))
            .expect("monotonic clock is past 100 s");
        m.set_rpki_cache_end_of_data_accepted_at(CACHE, Some(accepted));
        let text = gather_text(&m);
        assert!(text.contains(
            "# HELP bgp_rpki_cache_end_of_data_age_seconds Seconds since this cache's last accepted RTR End of Data, computed at scrape time"
        ));
        assert!(text.contains("# TYPE bgp_rpki_cache_end_of_data_age_seconds gauge"));
        let first = age(&m).expect("series after End of Data");
        assert!(
            first >= 100,
            "age {first} must count from the accepted instant"
        );

        // Scrape-time computation: the age advances with no further update.
        std::thread::sleep(std::time::Duration::from_millis(1100));
        let later = age(&m).expect("series still present");
        assert!(
            later > first,
            "age must advance between scrapes: {first} -> {later}"
        );

        // A new End of Data restarts the age.
        m.set_rpki_cache_end_of_data_accepted_at(CACHE, Some(std::time::Instant::now()));
        let reset = age(&m).expect("series after the new End of Data");
        assert!(
            reset < first,
            "a new End of Data must restart the age: {reset}"
        );

        // A flush or expiry removes the series instead of leaving a stale age.
        m.set_rpki_cache_end_of_data_accepted_at(CACHE, None);
        assert_eq!(age(&m), None, "flushed cache must not keep an age series");
    }

    #[test]
    fn zero_baseline_alert_counters_appear_before_and_increment_on_first_loss() {
        let m = BgpMetrics::new();
        let peer = "198.51.100.1";
        let collector = "198.51.100.9:11019";

        // Global bounded counters and histograms appear at 0 immediately.
        let before = gather_text(&m);
        for line in [
            r#"bmp_loc_rib_source_drops_total{event="route_monitoring",reason="channel_full"} 0"#,
            r#"bmp_loc_rib_source_drops_total{event="route_monitoring",reason="encode_error"} 0"#,
            r#"bgp_policy_eval_errors_total{direction="export",kind="absent-operand"} 0"#,
            r#"bgp_blackhole_discard_rejected_total{reason="active_limit_exceeded"} 0"#,
            r#"bgp_blackhole_discard_rejected_total{reason="install_rate_limited"} 0"#,
            r#"bgp_rib_policy_transition_actor_poll_duration_seconds_count{poll_kind="finalize"} 0"#,
        ] {
            assert!(before.contains(line), "missing baseline {line}");
        }

        // Dynamic scopes seed at 0 when their neighbor, collector, or watcher starts.
        m.seed_per_peer_alert_counters(peer);
        assert!(
            !gather_text(&m).contains("bmp_source_drops_total"),
            "non-BMP peer seeding must not create bmp_source_drops_total"
        );
        m.seed_bmp_peer_source_drops(peer);
        m.seed_bmp_collector_alert_counters(collector);
        let _guard = m.event_stream_subscriber_guard("watch_events", "route");
        let seeded = gather_text(&m);
        for line in [
            r#"bgp_event_stream_lagged_total{service="watch_events",source="route"} 0"#,
            r#"bmp_source_drops_total{peer="198.51.100.1",reason="channel_full"} 0"#,
            r#"bgp_session_flaps_total{peer="198.51.100.1"} 0"#,
            r#"bmp_collector_drops_total{collector="198.51.100.9:11019",phase="fan_out",reason="channel_full"} 0"#,
            r#"bmp_control_event_drops_total{collector="198.51.100.9:11019",kind="collector_connected",reason="channel_timeout"} 0"#,
            r#"bmp_collector_connected{collector="198.51.100.9:11019"} 0"#,
        ] {
            assert!(seeded.contains(line), "missing seeded baseline {line}");
        }
        m.set_bmp_collector_connected(collector, true);
        assert!(
            gather_text(&m)
                .contains(r#"bmp_collector_connected{collector="198.51.100.9:11019"} 1"#),
            "connected gauge did not update"
        );

        // First loss/error moves each series from 0 to nonzero.
        m.record_event_stream_lagged("watch_events", "route", 100);
        m.record_bmp_source_drop(peer, "channel_full");
        m.record_bmp_loc_rib_source_drop("route_monitoring", "channel_full");
        m.record_bmp_collector_drop(collector, "fan_out", "channel_full", 1);
        m.record_bmp_control_event_drop(collector, "collector_connected", "channel_timeout");
        m.record_policy_eval_error("export", "absent-operand");
        m.record_blackhole_discard_rejected("active_limit_exceeded");
        m.record_state_transition(peer, "established", "idle");
        m.observe_rib_policy_transition_actor_poll(
            "finalize",
            std::time::Duration::from_millis(300),
        );

        let after = gather_text(&m);
        for line in [
            r#"bgp_event_stream_lagged_total{service="watch_events",source="route"} 100"#,
            r#"bmp_source_drops_total{peer="198.51.100.1",reason="channel_full"} 1"#,
            r#"bmp_loc_rib_source_drops_total{event="route_monitoring",reason="channel_full"} 1"#,
            r#"bmp_collector_drops_total{collector="198.51.100.9:11019",phase="fan_out",reason="channel_full"} 1"#,
            r#"bmp_control_event_drops_total{collector="198.51.100.9:11019",kind="collector_connected",reason="channel_timeout"} 1"#,
            r#"bgp_policy_eval_errors_total{direction="export",kind="absent-operand"} 1"#,
            r#"bgp_blackhole_discard_rejected_total{reason="active_limit_exceeded"} 1"#,
            r#"bgp_session_flaps_total{peer="198.51.100.1"} 1"#,
            r#"bgp_rib_policy_transition_actor_poll_duration_seconds_count{poll_kind="finalize"} 1"#,
        ] {
            assert!(after.contains(line), "missing post-loss sample {line}");
        }

        // Reaping removes per-peer and per-collector series cleanly.
        m.reap_peer_series(peer);
        m.reap_bmp_collector_series(collector);
        let reaped = gather_text(&m);
        assert!(!reaped.contains(peer), "peer series leaked after reap");
        assert!(
            !reaped.contains(collector),
            "collector series leaked after reap"
        );
    }

    #[test]
    fn event_stream_lagged_counter_accumulates_missed_events() {
        let m = BgpMetrics::new();

        m.record_event_stream_lagged("watch_events", "route", 3);
        m.record_event_stream_lagged("watch_events", "route", 2);
        m.record_event_stream_lagged("watch_events", "session", 0);

        assert_eq!(
            m.0.event_stream_lagged
                .with_label_values(&["watch_events", "route"])
                .get(),
            5
        );
        assert_eq!(
            m.0.event_stream_lagged
                .with_label_values(&["watch_events", "session"])
                .get(),
            0
        );
    }

    #[test]
    fn session_event_history_eviction_counter_exports_and_increments() {
        let m = BgpMetrics::new();
        m.record_session_event_history_evicted();
        m.record_session_event_history_evicted();
        assert!(gather_text(&m).contains("bgp_session_event_history_evicted_total 2"));
    }

    #[test]
    fn session_event_source_drop_series_are_bounded_and_accumulate_independently() {
        let m = BgpMetrics::new();

        let samples = m
            .registry()
            .gather()
            .into_iter()
            .find(|family| family.name() == "bgp_session_event_source_dropped_total")
            .expect("session event source-drop metric registered")
            .get_metric()
            .iter()
            .map(|metric| {
                assert_eq!(metric.get_label().len(), 2, "kind and reason labels");
                (
                    (
                        metric.get_label()[0].value().to_owned(),
                        metric.get_label()[1].value().to_owned(),
                    ),
                    metric.get_counter().get_value(),
                )
            })
            .collect::<std::collections::BTreeMap<_, _>>();
        assert_eq!(
            samples,
            std::collections::BTreeMap::from([
                (
                    ("notification".to_string(), "channel_closed".to_string()),
                    0.0
                ),
                (
                    ("notification".to_string(), "channel_full".to_string()),
                    0.0
                ),
                (
                    ("state_change".to_string(), "channel_closed".to_string()),
                    0.0
                ),
                (
                    ("state_change".to_string(), "channel_full".to_string()),
                    0.0
                ),
            ])
        );

        m.record_session_state_change_source_channel_full();
        m.record_session_state_change_source_channel_full();
        m.record_session_state_change_source_channel_closed();
        m.record_session_notification_source_channel_full();
        m.record_session_notification_source_channel_closed();
        assert_eq!(
            m.0.session_event_source_dropped
                .with_label_values(&["state_change", "channel_full"])
                .get(),
            2
        );
        assert_eq!(
            m.0.session_event_source_dropped
                .with_label_values(&["state_change", "channel_closed"])
                .get(),
            1
        );
        assert_eq!(
            m.0.session_event_source_dropped
                .with_label_values(&["notification", "channel_full"])
                .get(),
            1
        );
        assert_eq!(
            m.0.session_event_source_dropped
                .with_label_values(&["notification", "channel_closed"])
                .get(),
            1
        );
    }

    #[test]
    fn event_stream_subscriber_guard_tracks_lifecycle() {
        let m = BgpMetrics::new();

        {
            let _guard = m.event_stream_subscriber_guard("watch_events", "route");
            assert_eq!(
                m.0.event_stream_subscribers
                    .with_label_values(&["watch_events", "route"])
                    .get(),
                1
            );
        }

        assert_eq!(
            m.0.event_stream_subscribers
                .with_label_values(&["watch_events", "route"])
                .get(),
            0
        );
    }

    #[test]
    fn grpc_tls_handshake_failures_have_only_fixed_reason_labels() {
        use crate::reason_labels::GrpcTlsHandshakeFailureReason;
        let metrics = BgpMetrics::new();
        for reason in GrpcTlsHandshakeFailureReason::ALL {
            let counter = metrics
                .0
                .grpc_tls_handshake_failures
                .with_label_values(&[reason.as_str()]);
            assert_eq!(counter.get(), 0);
            metrics.record_grpc_tls_handshake_failure(reason);
            assert_eq!(counter.get(), 1);
        }
        let families = metrics.registry().gather();
        let family = families
            .iter()
            .find(|family| family.name() == "bgp_grpc_tls_handshake_failures_total")
            .unwrap();
        assert_eq!(family.get_metric().len(), 8);
        for metric in family.get_metric() {
            assert_eq!(metric.get_label().len(), 1);
            assert_eq!(metric.get_label()[0].name(), "reason");
        }
    }

    #[test]
    fn grpc_authz_decision_counter_uses_bounded_labels() {
        let m = BgpMetrics::new();
        m.record_grpc_authz_decision("operator_only", "audit_forward", "mtls", "operator_only");
        m.record_grpc_authz_decision("operator_only", "audit_forward", "mtls", "operator_only");

        assert_eq!(
            m.0.grpc_authz_decisions
                .with_label_values(&["operator_only", "audit_forward", "mtls", "operator_only"])
                .get(),
            2
        );

        let text = gather_text(&m);
        assert!(text.contains("bgp_grpc_authz_decisions_total"));
        assert!(!text.contains("rustbgpd.v1.ControlService"));
    }

    #[test]
    fn grpc_credential_reload_counter_uses_only_outcome() {
        let m = BgpMetrics::new();
        m.record_grpc_credential_reload("success");
        m.record_grpc_credential_reload("failure");
        let text = gather_text(&m);
        assert!(text.contains("bgp_grpc_credential_reloads_total{outcome=\"success\"} 1"));
        assert!(text.contains("bgp_grpc_credential_reloads_total{outcome=\"failure\"} 1"));
    }

    #[test]
    fn sighup_reload_outcomes_preinitialize_and_increment_exact_rows() {
        let m = BgpMetrics::new();
        let initial = gather_text(&m);
        for outcome in SighupReloadOutcome::ALL {
            assert!(initial.contains(&format!(
                "bgp_sighup_reload_outcomes_total{{outcome=\"{}\"}} 0",
                outcome.as_str()
            )));
            m.record_sighup_reload_outcome(outcome);
        }
        let incremented = gather_text(&m);
        for outcome in SighupReloadOutcome::ALL {
            assert!(incremented.contains(&format!(
                "bgp_sighup_reload_outcomes_total{{outcome=\"{}\"}} 1",
                outcome.as_str()
            )));
        }
    }

    #[test]
    fn sighup_signals_coalesced_is_a_plain_counter() {
        let m = BgpMetrics::new();
        let initial = gather_text(&m);
        assert!(initial.contains("bgp_sighup_signals_coalesced_total 0"));
        assert!(!initial.contains("outcome=\"coalesced\""));

        m.record_sighup_signal_coalesced();
        m.record_sighup_signal_coalesced();
        let text = gather_text(&m);
        assert!(text.contains("bgp_sighup_signals_coalesced_total 2"));
        assert!(!text.contains("outcome=\"coalesced\""));
        for outcome in [
            "complete",
            "known_partial",
            "rejected_no_effect",
            "task_failed",
        ] {
            assert!(text.contains(&format!(
                "bgp_sighup_reload_outcomes_total{{outcome=\"{outcome}\"}} 0"
            )));
        }
    }

    #[test]
    fn config_transaction_lifecycle_counter_uses_bounded_labels() {
        let m = BgpMetrics::new();
        m.record_config_transaction_lifecycle("confirm", "success");
        m.record_config_transaction_lifecycle("abort", "failure");
        m.record_config_transaction_lifecycle("auto_revert", "success");

        assert_eq!(
            m.0.config_transaction_lifecycle
                .with_label_values(&["confirm", "success"])
                .get(),
            1
        );
        assert_eq!(
            m.0.config_transaction_lifecycle
                .with_label_values(&["abort", "failure"])
                .get(),
            1
        );
        assert_eq!(
            m.0.config_transaction_lifecycle
                .with_label_values(&["auto_revert", "success"])
                .get(),
            1
        );

        let text = gather_text(&m);
        assert!(text.contains("bgp_config_transaction_lifecycle_total"));
        assert!(text.contains(r#"operation="confirm""#));
        assert!(text.contains(r#"outcome="failure""#));
        assert!(!text.contains("confirm_id"));
    }

    #[test]
    fn next_hop_ownership_blocked_counter_uses_bounded_reason_label() {
        use crate::reason_labels::NextHopOwnershipBlockReason;

        let m = BgpMetrics::new();
        for reason in NextHopOwnershipBlockReason::ALL {
            m.record_next_hop_ownership_blocked("10.0.0.2", reason, 1);
            assert_eq!(
                m.0.next_hop_ownership_blocked
                    .with_label_values(&["10.0.0.2", reason.as_str()])
                    .get(),
                1,
                "canonical reason {} must be recorded on its own series",
                reason.as_str()
            );
        }
        m.record_next_hop_ownership_blocked(
            "10.0.0.2",
            NextHopOwnershipBlockReason::ForeignNextHop,
            2,
        );
        assert_eq!(
            m.0.next_hop_ownership_blocked
                .with_label_values(&["10.0.0.2", "foreign_next_hop"])
                .get(),
            3
        );
    }

    #[test]
    fn otc_routes_blocked_counter_uses_bounded_reason_label() {
        use crate::reason_labels::OtcBlockReason;

        let m = BgpMetrics::new();
        m.record_otc_routes_blocked("10.0.0.2", OtcBlockReason::IngressPeerMismatch, 2);
        m.record_otc_routes_blocked("10.0.0.2", OtcBlockReason::IngressPeerMismatch, 3);

        assert_eq!(
            m.0.otc_routes_blocked
                .with_label_values(&["10.0.0.2", "ingress_peer_mismatch"])
                .get(),
            5
        );
    }

    /// Walks the full canonical OTC reason vocabulary through the
    /// recorder: every contract value must be accepted and must land
    /// on a series labeled with exactly its canonical string.
    #[test]
    fn otc_routes_blocked_accepts_every_canonical_reason() {
        use crate::reason_labels::OtcBlockReason;

        let m = BgpMetrics::new();
        for reason in OtcBlockReason::ALL {
            m.record_otc_routes_blocked("10.0.0.2", reason, 1);
            assert_eq!(
                m.0.otc_routes_blocked
                    .with_label_values(&["10.0.0.2", reason.as_str()])
                    .get(),
                1,
                "canonical reason {} must be recorded on its own series",
                reason.as_str()
            );
        }
    }

    #[test]
    fn policy_routes_counter_uses_bounded_labels() {
        let m = BgpMetrics::new();
        // Three permits + one deny against the same import policy.
        m.record_policy_routes("10.0.0.2", "ingress-filter", "import", "permit");
        m.record_policy_routes("10.0.0.2", "ingress-filter", "import", "permit");
        m.record_policy_routes("10.0.0.2", "ingress-filter", "import", "permit");
        m.record_policy_routes("10.0.0.2", "ingress-filter", "import", "deny");
        // An export policy on the same peer.
        m.record_policy_routes("10.0.0.2", "egress-clean", "export", "permit");
        // An inline policy on a different peer.
        m.record_policy_routes("10.0.0.3", "inline", "import", "deny");

        assert_eq!(
            m.0.policy_routes
                .with_label_values(&["10.0.0.2", "ingress-filter", "import", "permit"])
                .get(),
            3
        );
        assert_eq!(
            m.0.policy_routes
                .with_label_values(&["10.0.0.2", "ingress-filter", "import", "deny"])
                .get(),
            1
        );
        assert_eq!(
            m.0.policy_routes
                .with_label_values(&["10.0.0.3", "inline", "import", "deny"])
                .get(),
            1
        );

        let text = gather_text(&m);
        assert!(text.contains("bgp_policy_routes_total"));
        assert!(text.contains(r#"policy="ingress-filter""#));
        assert!(text.contains(r#"direction="import""#));
        assert!(text.contains(r#"action="deny""#));
    }

    /// LAN-301: the eval-error counter aggregates by direction and
    /// closed error kind — no peer label, so no reap discipline needed.
    #[test]
    fn policy_eval_errors_counter_uses_direction_and_kind() {
        let m = BgpMetrics::new();
        m.record_policy_eval_error("import", "absent-operand");
        m.record_policy_eval_error("import", "absent-operand");
        m.record_policy_eval_error("export", "fuel-exhausted");

        assert_eq!(
            m.0.policy_eval_errors
                .with_label_values(&["import", "absent-operand"])
                .get(),
            2
        );
        assert_eq!(
            m.0.policy_eval_errors
                .with_label_values(&["export", "fuel-exhausted"])
                .get(),
            1
        );
        let text = gather_text(&m);
        assert!(text.contains("bgp_policy_eval_errors_total"));
        assert!(text.contains(r#"kind="absent-operand""#));
    }

    /// ADR-0110 freshness gauges: a successful apply stamps a nonzero
    /// unix time, the dataset series is labeled by dataset name, and
    /// reaping a removed dataset drops BOTH its series (loaded
    /// timestamp and refresh-failure counter).
    #[test]
    fn policy_freshness_timestamps_stamp_and_reap() {
        let m = BgpMetrics::new();
        assert_eq!(m.policy_generation_loaded_timestamp_seconds(), 0);
        m.record_policy_generation_loaded();
        let generation_loaded_at = m.policy_generation_loaded_timestamp_seconds();
        assert!(generation_loaded_at > 0);

        m.record_policy_dataset_loaded("customers");
        m.record_policy_dataset_refresh_error("customers");
        assert!(
            m.0.policy_dataset_loaded_timestamp
                .with_label_values(&["customers"])
                .get()
                > 0
        );
        let text = gather_text(&m);
        assert!(text.contains("bgp_policy_generation_loaded_timestamp_seconds"));
        assert!(
            text.contains(r#"bgp_policy_dataset_loaded_timestamp_seconds{dataset="customers"}"#)
        );
        assert!(text.contains(r#"bgp_policy_dataset_refresh_errors_total{dataset="customers"}"#));

        m.reap_policy_dataset_series("customers");
        let text = gather_text(&m);
        assert!(!text.contains(r#"dataset="customers""#));
        // The unlabeled generation timestamp is untouched by dataset reaps.
        assert_eq!(
            m.policy_generation_loaded_timestamp_seconds(),
            generation_loaded_at
        );
    }

    /// Reaping a peer must invalidate the thread-local memoized counter
    /// handle: a later record for the same labels re-resolves (series
    /// recreated from zero), never increments the detached child.
    #[test]
    fn policy_routes_memo_invalidated_by_reap() {
        let _reap_guard = POLICY_ROUTES_REAP_TEST_LOCK.lock().unwrap();
        let m = BgpMetrics::new();
        m.record_policy_routes("10.0.0.2", "ingress-filter", "import", "permit");
        m.record_policy_routes("10.0.0.2", "ingress-filter", "import", "permit");

        m.reap_peer_series("10.0.0.2");
        assert!(
            !gather_text(&m).contains("bgp_policy_routes_total{"),
            "reap must remove the peer's policy-routes series"
        );

        // Same labels again — must land on a fresh series, not the
        // memoized pre-reap child.
        m.record_policy_routes("10.0.0.2", "ingress-filter", "import", "permit");
        assert_eq!(
            m.0.policy_routes
                .with_label_values(&["10.0.0.2", "ingress-filter", "import", "permit"])
                .get(),
            1,
            "post-reap series restarts from zero and receives the increment"
        );
    }

    #[test]
    fn policy_routes_batch_reap_is_exact_and_invalidates_memo_once() {
        let _reap_guard = POLICY_ROUTES_REAP_TEST_LOCK.lock().unwrap();
        let m = BgpMetrics::new();
        let peer = "10.0.0.2";
        let other = "10.0.0.3";

        for _ in 0..2 {
            m.record_policy_routes(peer, "renamed-v1", "import", "deny");
            m.record_policy_routes(peer, "renamed-v2", "import", "deny");
        }
        for _ in 0..5 {
            m.record_policy_routes(peer, "keep", "import", "deny");
        }
        m.record_policy_routes(peer, "keep", "import", "permit");
        m.record_policy_routes(peer, "renamed-v1", "export", "deny");
        m.record_policy_routes(other, "renamed-v1", "import", "deny");
        m.record_policy_routes(peer, "bulk-old", "import", "deny");
        // Keep this identity in the single-slot memo when the batch removes it.
        m.record_policy_routes(peer, "memo-old", "import", "deny");
        m.record_policy_routes(peer, "memo-old", "import", "deny");

        let reachable = PolicyRoutesReachability::from([(
            (peer.to_string(), "import".to_string()),
            BTreeSet::from([("keep".to_string(), "deny".to_string())]),
        )]);
        let before_epoch = POLICY_ROUTES_REAP_EPOCH.load(Ordering::Acquire);
        assert_eq!(m.reap_unreachable_policy_routes(&reachable), 5);
        assert_eq!(
            POLICY_ROUTES_REAP_EPOCH.load(Ordering::Acquire),
            before_epoch + 1,
            "one batch with removals advances the memo epoch exactly once"
        );
        assert_eq!(m.reap_unreachable_policy_routes(&reachable), 0);
        assert_eq!(
            POLICY_ROUTES_REAP_EPOCH.load(Ordering::Acquire),
            before_epoch + 1,
            "a no-op batch must not advance the epoch"
        );

        assert_eq!(
            m.0.policy_routes
                .with_label_values(&[peer, "keep", "import", "deny"])
                .get(),
            5,
            "a surviving child keeps its exact monotonic value"
        );
        assert_eq!(
            m.0.policy_routes
                .with_label_values(&[peer, "renamed-v1", "export", "deny"])
                .get(),
            1,
            "an unselected direction is isolated"
        );
        assert_eq!(
            m.0.policy_routes
                .with_label_values(&[other, "renamed-v1", "import", "deny"])
                .get(),
            1,
            "an unselected peer is isolated"
        );
        assert!(
            !gather_text(&m).contains(
                "bgp_policy_routes_total{action=\"permit\",direction=\"import\",peer=\"10.0.0.2\",policy=\"keep\"}"
            ),
            "policy identity alone is insufficient: action is part of reachability"
        );

        m.record_policy_routes(peer, "memo-old", "import", "deny");
        assert_eq!(
            m.0.policy_routes
                .with_label_values(&[peer, "memo-old", "import", "deny"])
                .get(),
            1,
            "a memoized retired identity returns on a fresh child"
        );
        m.record_policy_routes_by(peer, "bulk-old", "import", "deny", 7);
        assert_eq!(
            m.0.policy_routes
                .with_label_values(&[peer, "bulk-old", "import", "deny"])
                .get(),
            7,
            "a bulk-recorded retired identity returns at the requested increment"
        );
    }

    /// Two `BgpMetrics` instances on one thread (the ubiquitous test
    /// topology) must not cross-increment through the shared
    /// thread-local memo, while clones of ONE instance share it.
    #[test]
    fn policy_routes_memo_is_per_instance_but_shared_across_clones() {
        let a = BgpMetrics::new();
        let b = BgpMetrics::new();
        let a2 = a.clone();

        a.record_policy_routes("10.0.0.2", "p", "import", "permit");
        b.record_policy_routes("10.0.0.2", "p", "import", "permit");
        a2.record_policy_routes("10.0.0.2", "p", "import", "permit");

        assert_eq!(
            a.0.policy_routes
                .with_label_values(&["10.0.0.2", "p", "import", "permit"])
                .get(),
            2,
            "instance A counts its own and its clone's increment"
        );
        assert_eq!(
            b.0.policy_routes
                .with_label_values(&["10.0.0.2", "p", "import", "permit"])
                .get(),
            1,
            "instance B must not absorb increments memoized for A"
        );
    }

    #[test]
    fn validation_import_refresh_counter_uses_bounded_labels() {
        let m = BgpMetrics::new();
        m.record_validation_import_refresh("rpki", "eligible", 3);
        m.record_validation_import_refresh("rpki", "refreshed", 2);
        m.record_validation_import_refresh("rpki", "skipped_not_established", 1);
        m.record_validation_import_refresh("rpki", "skipped_state_unknown", 1);
        m.record_validation_import_refresh("aspa", "failed", 1);

        assert_eq!(
            m.0.validation_import_refreshes
                .with_label_values(&["rpki", "eligible"])
                .get(),
            3
        );
        assert_eq!(
            m.0.validation_import_refreshes
                .with_label_values(&["rpki", "refreshed"])
                .get(),
            2
        );
        assert_eq!(
            m.0.validation_import_refreshes
                .with_label_values(&["rpki", "skipped_not_established"])
                .get(),
            1
        );
        assert_eq!(
            m.0.validation_import_refreshes
                .with_label_values(&["rpki", "skipped_state_unknown"])
                .get(),
            1
        );
        assert_eq!(
            m.0.validation_import_refreshes
                .with_label_values(&["aspa", "failed"])
                .get(),
            1
        );

        let text = gather_text(&m);
        assert!(text.contains("bgp_validation_import_refreshes_total"));
        assert!(text.contains(r#"dependency="rpki""#));
        assert!(text.contains(r#"outcome="skipped_not_established""#));
        assert!(text.contains(r#"outcome="skipped_state_unknown""#));
    }

    #[test]
    fn aspa_records_exports_only_the_correct_gauge_name() {
        let m = BgpMetrics::new();
        m.set_aspa_records(3);

        let text = gather_text(&m);
        assert!(text.contains("bgp_aspa_records 3"));
        // The misnamed `_total` alias is gone; a gauge must not carry it.
        assert!(!text.contains("bgp_aspa_records_total"));
    }

    #[test]
    fn route_refresh_gauges_use_peer_and_family_labels() {
        let m = BgpMetrics::new();
        m.set_route_refresh_in_progress("10.0.0.1", "ipv4_unicast", true);
        m.set_route_refresh_stale_entries("10.0.0.1", "ipv4_unicast", 42);
        m.set_route_refresh_in_progress("10.0.0.1", "ipv4_unicast", false);
        m.set_route_refresh_stale_entries("10.0.0.1", "ipv4_unicast", 0);

        assert_eq!(
            m.0.route_refresh_in_progress
                .with_label_values(&["10.0.0.1", "ipv4_unicast"])
                .get(),
            0
        );
        assert_eq!(
            m.0.route_refresh_stale_entries
                .with_label_values(&["10.0.0.1", "ipv4_unicast"])
                .get(),
            0
        );

        let text = gather_text(&m);
        assert!(text.contains("bgp_route_refresh_in_progress"));
        assert!(text.contains("bgp_route_refresh_stale_entries"));
        assert!(text.contains(r#"family="ipv4_unicast""#));
    }

    #[test]
    fn policy_transition_gauges_are_process_global_and_retain_terminal_duration() {
        let m = BgpMetrics::new();
        m.set_rib_policy_transition_in_progress(true);
        assert_eq!(m.0.rib_policy_transition_in_progress.get(), 1);

        m.set_rib_policy_transition_last_duration(std::time::Duration::from_millis(1_234));
        m.set_rib_policy_transition_in_progress(false);
        assert_eq!(m.0.rib_policy_transition_in_progress.get(), 0);
        assert_eq!(
            m.0.rib_policy_transition_last_duration_milliseconds.get(),
            1_234
        );

        let text = gather_text(&m);
        assert!(text.contains("bgp_rib_policy_transition_in_progress 0"));
        assert!(text.contains("bgp_rib_policy_transition_last_duration_milliseconds 1234"));
    }

    #[test]
    fn policy_transition_outcomes_preinitialize_and_increment_exact_rows() {
        let m = BgpMetrics::new();
        let initial = gather_text(&m);
        for outcome in RibPolicyTransitionOutcome::ALL {
            assert!(initial.contains(&format!(
                "bgp_rib_policy_transition_total{{outcome=\"{}\"}} 0",
                outcome.as_str()
            )));
            m.record_rib_policy_transition_outcome(outcome);
        }
        let incremented = gather_text(&m);
        for outcome in RibPolicyTransitionOutcome::ALL {
            assert!(incremented.contains(&format!(
                "bgp_rib_policy_transition_total{{outcome=\"{}\"}} 1",
                outcome.as_str()
            )));
        }
    }

    /// The duplicate dynamic-limit counter is gone; the labeled drop series
    /// is its only export.
    #[test]
    fn dynamic_limit_drops_export_only_the_labeled_series() {
        use crate::reason_labels::InboundConnectionDropReason;
        let m = BgpMetrics::new();
        m.record_inbound_connection_drop(InboundConnectionDropReason::DynamicLimit);

        let text = gather_text(&m);
        assert!(text.contains("bgp_inbound_connections_dropped_total{reason=\"dynamic_limit\"} 1"));
        assert!(!text.contains("bgp_dynamic_neighbor_limit_rejections_total"));
    }

    #[test]
    fn inbound_connection_drop_help_lists_every_reason() {
        use crate::reason_labels::InboundConnectionDropReason;
        let metrics = BgpMetrics::new();
        let text = gather_text(&metrics);
        let help = text
            .lines()
            .find(|line| line.starts_with("# HELP bgp_inbound_connections_dropped_total "))
            .unwrap();
        for reason in InboundConnectionDropReason::ALL {
            assert!(
                help.contains(reason.as_str()),
                "HELP omits {reason}: {help}"
            );
        }
    }

    #[test]
    fn inbound_connection_drops_preinitialize_every_reason() {
        use crate::reason_labels::InboundConnectionDropReason;
        let m = BgpMetrics::new();
        let initial = gather_text(&m);
        for reason in InboundConnectionDropReason::ALL {
            assert!(
                initial.contains(&format!(
                    "bgp_inbound_connections_dropped_total{{reason=\"{}\"}} 0",
                    reason.as_str()
                )),
                "missing zero baseline for {reason}"
            );
        }
        m.record_inbound_connection_drop(InboundConnectionDropReason::NotificationBackoff);
        assert!(
            gather_text(&m).contains(
                "bgp_inbound_connections_dropped_total{reason=\"notification_backoff\"} 1"
            )
        );
    }

    #[test]
    fn readiness_probe_failures_preinitialize_and_increment_exact_rows() {
        use crate::reason_labels::ReadinessProbeFailureReason;
        let m = BgpMetrics::new();
        let initial = gather_text(&m);
        for reason in ReadinessProbeFailureReason::ALL {
            assert!(initial.contains(&format!(
                "bgp_readiness_probe_failures_total{{reason=\"{}\"}} 0",
                reason.as_str()
            )));
            m.record_readiness_probe_failure(reason);
        }
        let incremented = gather_text(&m);
        for reason in ReadinessProbeFailureReason::ALL {
            assert!(incremented.contains(&format!(
                "bgp_readiness_probe_failures_total{{reason=\"{}\"}} 1",
                reason.as_str()
            )));
        }
    }

    #[test]
    fn management_server_crashes_export_at_zero_and_count() {
        let m = BgpMetrics::new();
        let row = "\nbgp_management_server_crashes_total{server=\"metrics\"} ";
        let grpc = "\nbgp_management_server_crashes_total{server=\"grpc\"} ";
        assert!(gather_text(&m).contains(&format!("{row}0\n")));
        assert!(gather_text(&m).contains(&format!("{grpc}0\n")));
        m.record_metrics_server_crash();
        assert!(gather_text(&m).contains(&format!("{row}1\n")));
        assert!(gather_text(&m).contains(&format!("{grpc}0\n")));
        m.record_grpc_server_crash();
        assert!(gather_text(&m).contains(&format!("{grpc}1\n")));
    }

    #[test]
    fn rib_stalled_exports_at_zero_and_follows_the_sample() {
        let m = BgpMetrics::new();
        assert!(gather_text(&m).contains("\nbgp_rib_stalled 0\n"));
        m.set_rib_stalled(true);
        assert!(gather_text(&m).contains("\nbgp_rib_stalled 1\n"));
        m.set_rib_stalled(false);
        assert!(gather_text(&m).contains("\nbgp_rib_stalled 0\n"));
    }

    #[test]
    fn systemd_watchdog_skips_export_at_zero_and_increment() {
        let m = BgpMetrics::new();
        assert!(gather_text(&m).contains("\nbgp_systemd_watchdog_pings_skipped_total 0\n"));
        m.record_systemd_watchdog_ping_skipped();
        assert!(gather_text(&m).contains("\nbgp_systemd_watchdog_pings_skipped_total 1\n"));
    }

    #[test]
    fn policy_transition_poll_histogram_has_bounded_labels_and_custom_buckets() {
        let m = BgpMetrics::new();
        for poll_kind in ["bounded", "prefix_snapshot", "finalize", "commit"] {
            m.observe_rib_policy_transition_actor_poll(
                poll_kind,
                std::time::Duration::from_millis(12),
            );
        }

        let family = m
            .registry()
            .gather()
            .into_iter()
            .find(|family| family.name() == "bgp_rib_policy_transition_actor_poll_duration_seconds")
            .expect("policy-transition poll histogram is registered");
        let observed: std::collections::BTreeMap<_, _> = family
            .get_metric()
            .iter()
            .map(|metric| {
                let poll_kind = metric
                    .get_label()
                    .iter()
                    .find(|label| label.name() == "poll_kind")
                    .expect("poll_kind label exists")
                    .value()
                    .to_owned();
                let histogram = metric.get_histogram();
                let buckets = histogram
                    .get_bucket()
                    .iter()
                    .map(|bucket| bucket.upper_bound().to_bits())
                    .collect::<Vec<_>>();
                (poll_kind, (histogram.get_sample_count(), buckets))
            })
            .collect();
        let expected_buckets = RIB_ACTOR_DURATION_BUCKETS.map(f64::to_bits).to_vec();

        assert_eq!(
            observed.keys().map(String::as_str).collect::<Vec<_>>(),
            ["bounded", "commit", "finalize", "prefix_snapshot"]
        );
        for (poll_kind, (sample_count, buckets)) in observed {
            assert_eq!(sample_count, 1, "one sample for {poll_kind}");
            assert_eq!(buckets, expected_buckets, "custom buckets for {poll_kind}");
        }
    }

    /// Load-bearing break: removing either closed-label initialization or
    /// registry registration makes a fresh scrape omit the expected series.
    #[test]
    fn outbound_prefix_limit_actor_histogram_registers_closed_zeroed_labels() {
        let m = BgpMetrics::new();
        let family = m
            .registry()
            .gather()
            .into_iter()
            .find(|family| family.name() == "bgp_rib_outbound_prefix_limit_actor_duration_seconds")
            .expect("outbound prefix-limit actor histogram is registered");
        let observed: std::collections::BTreeMap<_, _> = family
            .get_metric()
            .iter()
            .map(|metric| {
                let operation = metric
                    .get_label()
                    .iter()
                    .find(|label| label.name() == "operation")
                    .expect("operation label exists")
                    .value()
                    .to_owned();
                let histogram = metric.get_histogram();
                let buckets = histogram
                    .get_bucket()
                    .iter()
                    .map(|bucket| bucket.upper_bound().to_bits())
                    .collect::<Vec<_>>();
                (operation, (histogram.get_sample_count(), buckets))
            })
            .collect();
        let expected_buckets = RIB_ACTOR_DURATION_BUCKETS.map(f64::to_bits).to_vec();

        assert_eq!(
            observed.keys().map(String::as_str).collect::<Vec<_>>(),
            OUTBOUND_PREFIX_LIMIT_ACTOR_OPERATIONS
        );
        for (operation, (sample_count, buckets)) in observed {
            assert_eq!(sample_count, 0, "fresh {operation} series is zeroed");
            assert_eq!(buckets, expected_buckets, "actor buckets for {operation}");
        }
    }

    #[test]
    fn route_refresh_actor_duration_histogram_has_closed_zeroed_labels_and_actor_buckets() {
        let m = BgpMetrics::new();

        let family = m
            .registry()
            .gather()
            .into_iter()
            .find(|family| family.name() == "bgp_rib_route_refresh_actor_duration_seconds")
            .expect("route-refresh actor duration histogram is registered");
        let observed: std::collections::BTreeMap<_, _> = family
            .get_metric()
            .iter()
            .map(|metric| {
                let operation = metric
                    .get_label()
                    .iter()
                    .find(|label| label.name() == "operation")
                    .expect("operation label exists")
                    .value()
                    .to_owned();
                let histogram = metric.get_histogram();
                let buckets = histogram
                    .get_bucket()
                    .iter()
                    .map(|bucket| bucket.upper_bound().to_bits())
                    .collect::<Vec<_>>();
                (operation, (histogram.get_sample_count(), buckets))
            })
            .collect();
        let expected_buckets = [
            0.001, 0.005, 0.010, 0.025, 0.050, 0.100, 0.200, 0.500, 1.0, 2.5, 5.0, 10.0, 30.0,
        ]
        .map(f64::to_bits)
        .to_vec();

        assert_eq!(
            observed.keys().map(String::as_str).collect::<Vec<_>>(),
            ["begin", "eorr", "timeout"],
            "destructive break: a new operation label would make the metric's bounded cardinality untrue"
        );
        for (operation, (sample_count, buckets)) in observed {
            assert_eq!(
                sample_count, 0,
                "destructive break: registration must expose a zeroed {operation} series before any refresh work"
            );
            assert_eq!(
                buckets, expected_buckets,
                "destructive break: route-refresh actor latency must retain the shared actor bucket contract"
            );
        }
    }

    /// Load-bearing break: dropping either the closed-label initialization or
    /// the registry registration makes a fresh scrape omit a work unit, so a
    /// soak could read "no long units" from a series that was never emitted.
    #[test]
    fn rib_actor_work_histogram_registers_closed_zeroed_labels_and_actor_buckets() {
        let m = BgpMetrics::new();
        let observed =
            gathered_histogram_series(&m, "bgp_rib_actor_work_duration_seconds", "work_unit");
        let expected_buckets: Vec<u64> = actor_buckets_with_250ms()
            .into_iter()
            .map(f64::to_bits)
            .collect();
        assert!(
            expected_buckets.contains(&0.250_f64.to_bits()),
            "250 ms edge"
        );

        assert_eq!(
            observed.keys().map(String::as_str).collect::<Vec<_>>(),
            [
                "attribute_gc",
                "distribute_flush",
                "exact_export_retire",
                "flowspec_validation",
                "route_chunk",
                "source_departure_input",
                "source_departure_private"
            ]
        );
        for (work_unit, (sample_count, buckets)) in &observed {
            assert_eq!(*sample_count, 0, "fresh {work_unit} series is zeroed");
            assert_eq!(*buckets, expected_buckets, "actor buckets for {work_unit}");
        }

        // The 200 ms readiness deadline must be an exact bucket edge, or the
        // over-deadline share can only be interpolated.
        assert!(expected_buckets.contains(&0.200_f64.to_bits()));

        m.observe_rib_actor_work(
            RibActorWorkUnit::DistributeFlush,
            std::time::Duration::from_millis(12),
        );
        let observed =
            gathered_histogram_series(&m, "bgp_rib_actor_work_duration_seconds", "work_unit");
        assert_eq!(observed["distribute_flush"].0, 1);
        assert_eq!(observed["route_chunk"].0, 0);
    }

    /// The step and turn bounds a drain is judged on must be exact bucket
    /// edges, and every scope must exist at 0 so "no long step" is never
    /// read from a missing series.
    #[test]
    fn owed_drain_step_histogram_registers_closed_scopes_and_bound_edges() {
        let m = BgpMetrics::new();
        let family = "bgp_rib_outbound_owed_drain_step_seconds";
        let observed = gathered_histogram_series(&m, family, "scope");
        assert_eq!(
            observed.keys().map(String::as_str).collect::<Vec<_>>(),
            ["cursor", "keyed", "whole"]
        );
        let edges: Vec<u64> = actor_buckets_with_250ms()
            .into_iter()
            .map(f64::to_bits)
            .collect();
        assert!(edges.contains(&0.050_f64.to_bits()));
        assert!(edges.contains(&0.250_f64.to_bits()));
        for (scope, (sample_count, buckets)) in &observed {
            assert_eq!(*sample_count, 0, "fresh {scope} series is zeroed");
            assert_eq!(*buckets, edges, "step buckets for {scope}");
        }
        m.observe_rib_outbound_owed_drain_step("cursor", std::time::Duration::from_millis(4));
        let observed = gathered_histogram_series(&m, family, "scope");
        assert_eq!(observed["cursor"].0, 1);
        assert_eq!(observed["whole"].0, 0);
    }

    /// Dropping the closed-label initialization or the registration makes a
    /// fresh scrape omit a kind, so a receipt could read "no slow peer-down
    /// turns" from a series that was never emitted.
    #[test]
    fn rib_actor_turn_histogram_registers_closed_zeroed_labels_and_actor_buckets() {
        let m = BgpMetrics::new();
        let observed = gathered_histogram_series(&m, "bgp_rib_actor_turn_duration_seconds", "kind");
        let expected_buckets: Vec<u64> = actor_buckets_with_250ms()
            .into_iter()
            .map(f64::to_bits)
            .collect();
        assert!(
            expected_buckets.contains(&0.250_f64.to_bits()),
            "250 ms edge"
        );

        let mut kinds = RibActorTurnKind::ALL.map(RibActorTurnKind::as_str).to_vec();
        kinds.sort_unstable();
        assert_eq!(
            observed.keys().map(String::as_str).collect::<Vec<_>>(),
            kinds
        );
        for (kind, (sample_count, buckets)) in &observed {
            assert_eq!(*sample_count, 0, "fresh {kind} series is zeroed");
            assert_eq!(*buckets, expected_buckets, "actor buckets for {kind}");
        }

        m.observe_rib_actor_turn(
            RibActorTurnKind::PeerDown,
            std::time::Duration::from_millis(70),
        );
        let observed = gathered_histogram_series(&m, "bgp_rib_actor_turn_duration_seconds", "kind");
        assert_eq!(observed["peer_down"].0, 1);
        assert_eq!(observed["peer_up"].0, 0);
    }

    #[test]
    fn rib_actor_turn_kinds_match_operations_inventory() {
        let operations = repo_doc("docs/reference/operations.md");
        let row = operations
            .lines()
            .find(|line| line.starts_with("| `bgp_rib_actor_turn_duration_seconds{kind}` |"))
            .expect("actor-turn metric row exists");
        let inventory = RibActorTurnKind::ALL
            .iter()
            .map(|kind| format!("`{}`", kind.as_str()))
            .collect::<Vec<_>>()
            .join(", ");
        assert!(row.contains(&format!("The closed `kind` set is {inventory}.")));
    }

    #[test]
    fn rib_readiness_query_wait_histogram_registers_closed_zeroed_labels() {
        let m = BgpMetrics::new();
        let observed =
            gathered_histogram_series(&m, "bgp_rib_readiness_query_wait_seconds", "seam");
        let expected_buckets = RIB_ACTOR_DURATION_BUCKETS.map(f64::to_bits).to_vec();

        assert_eq!(
            observed.keys().map(String::as_str).collect::<Vec<_>>(),
            RIB_READINESS_QUERY_SEAMS
        );
        for (seam, (sample_count, buckets)) in &observed {
            assert_eq!(*sample_count, 0, "fresh {seam} series is zeroed");
            assert_eq!(*buckets, expected_buckets, "actor buckets for {seam}");
        }

        m.observe_rib_readiness_query_wait("actor_loop", std::time::Duration::from_millis(250));
        let observed =
            gathered_histogram_series(&m, "bgp_rib_readiness_query_wait_seconds", "seam");
        assert_eq!(observed["actor_loop"].0, 1);
        assert_eq!(observed["policy_transition_fence"].0, 0);
        assert_eq!(observed["route_selection"].0, 0);
        assert_eq!(observed["peer_teardown"].0, 0);
    }

    #[test]
    fn stall_metrics_start_zeroed_and_publish_on_flush_and_render() {
        let m = BgpMetrics::new();
        let max = |stage: &str| {
            m.registry()
                .gather()
                .into_iter()
                .find(|family| family.name() == "bgp_rib_actor_slice_max_microseconds")
                .expect("max gauge registered")
                .get_metric()
                .iter()
                .find(|metric| metric.get_label()[0].value() == stage)
                .map(|metric| metric.get_gauge().get_value())
                .expect("pre-initialised stage")
        };
        let slices = gathered_histogram_series(&m, "bgp_rib_actor_slice_seconds", "stage");
        let stages: Vec<_> = RibActorSliceStage::ALL
            .map(RibActorSliceStage::as_str)
            .into();
        let mut sorted = stages.clone();
        sorted.sort_unstable();
        assert_eq!(
            slices.keys().map(String::as_str).collect::<Vec<_>>(),
            sorted
        );
        let expected_buckets = STALL_DURATION_BUCKETS.map(f64::to_bits).to_vec();
        for (stage, (count, buckets)) in &slices {
            assert_eq!(*count, 0, "fresh {stage} series is zeroed");
            assert_eq!(*buckets, expected_buckets, "stall buckets for {stage}");
        }
        for stage in &stages {
            assert!(max(stage).abs() < f64::EPSILON);
        }
        let lateness = m
            .registry()
            .gather()
            .into_iter()
            .find(|family| family.name() == "bgp_runtime_scheduler_lateness_seconds")
            .expect("lateness histogram registered");
        assert_eq!(lateness.get_metric().len(), 1);
        assert_eq!(
            lateness.get_metric()[0].get_histogram().get_sample_count(),
            0
        );

        let mut recorder = m.rib_actor_slice_recorder();
        recorder.observe(
            RibActorSliceStage::ActorPoll,
            std::time::Duration::from_millis(3),
        );
        recorder.observe(
            RibActorSliceStage::ActorPoll,
            std::time::Duration::from_millis(120),
        );
        let unflushed = gathered_histogram_series(&m, "bgp_rib_actor_slice_seconds", "stage");
        assert_eq!(
            unflushed["actor_poll"].0, 0,
            "observations stay local until flush"
        );
        recorder.flush();
        let flushed = gathered_histogram_series(&m, "bgp_rib_actor_slice_seconds", "stage");
        assert_eq!(flushed["actor_poll"].0, 2);
        assert_eq!(flushed["other"].0, 0);

        m.publish_render_window_maxima();
        assert!((max("actor_poll") - 120_000.0).abs() < f64::EPSILON);
        m.publish_render_window_maxima();
        assert!(
            max("actor_poll").abs() < f64::EPSILON,
            "a render resets the window"
        );
    }

    #[test]
    fn peer_manager_operator_query_wait_histogram_registers_closed_zeroed_labels() {
        let m = BgpMetrics::new();
        let family = "bgp_peer_manager_operator_query_wait_seconds";
        let observed = gathered_histogram_series(&m, family, "seam");
        let expected_buckets = operator_query_wait_buckets()
            .into_iter()
            .map(f64::to_bits)
            .collect::<Vec<_>>();

        let mut expected_seams = PEER_MANAGER_OPERATOR_QUERY_SEAMS.to_vec();
        expected_seams.sort_unstable();
        assert_eq!(
            observed.keys().map(String::as_str).collect::<Vec<_>>(),
            expected_seams
        );
        for (seam, (sample_count, buckets)) in &observed {
            assert_eq!(*sample_count, 0, "fresh {seam} series is zeroed");
            assert_eq!(*buckets, expected_buckets, "actor buckets for {seam}");
        }
        // The caller budgets are exact bucket edges, on top of the shared
        // actor layout.
        let buckets = operator_query_wait_buckets();
        for edge in [0.1, 0.5, 2.0] {
            assert!(buckets.contains(&edge), "{edge} s edge");
        }
        assert!(buckets.windows(2).all(|pair| pair[0] < pair[1]));
        assert!(
            RIB_ACTOR_DURATION_BUCKETS
                .iter()
                .all(|edge| buckets.contains(edge))
        );

        m.observe_peer_manager_operator_query_wait("rollback", std::time::Duration::from_secs(3));
        let observed = gathered_histogram_series(&m, family, "seam");
        assert_eq!(observed["rollback"].0, 1);
        assert_eq!(observed["unfenced"].0, 0);
    }

    /// Sample counts and bucket bounds per label value of one histogram family.
    fn gathered_histogram_series(
        metrics: &BgpMetrics,
        family_name: &str,
        label: &str,
    ) -> std::collections::BTreeMap<String, (u64, Vec<u64>)> {
        metrics
            .registry()
            .gather()
            .into_iter()
            .find(|family| family.name() == family_name)
            .unwrap_or_else(|| panic!("{family_name} is registered"))
            .get_metric()
            .iter()
            .map(|metric| {
                let value = metric
                    .get_label()
                    .iter()
                    .find(|candidate| candidate.name() == label)
                    .unwrap_or_else(|| panic!("{label} label exists"))
                    .value()
                    .to_owned();
                let histogram = metric.get_histogram();
                let buckets = histogram
                    .get_bucket()
                    .iter()
                    .map(|bucket| bucket.upper_bound().to_bits())
                    .collect::<Vec<_>>();
                (value, (histogram.get_sample_count(), buckets))
            })
            .collect()
    }

    #[test]
    fn role_mismatch_counter_uses_bounded_role_labels() {
        let m = BgpMetrics::new();
        // Both Provider — incompatible (RFC 9234 Table 2 forbids).
        m.record_role_mismatch("10.0.0.7", "provider", "provider");
        m.record_role_mismatch("10.0.0.7", "provider", "provider");
        // Strict mode: we configured Customer but peer didn't advertise Role.
        m.record_role_mismatch("10.0.0.8", "customer", "none");

        assert_eq!(
            m.0.role_mismatch
                .with_label_values(&["10.0.0.7", "provider", "provider"])
                .get(),
            2
        );
        assert_eq!(
            m.0.role_mismatch
                .with_label_values(&["10.0.0.8", "customer", "none"])
                .get(),
            1
        );

        // The metric should render in the registry's text output.
        let text = gather_text(&m);
        assert!(text.contains("bgp_role_mismatch_total"));
        assert!(text.contains(r#"local_role="provider""#));
        assert!(text.contains(r#"remote_role="none""#));
    }

    #[test]
    fn route_event_history_gauges_set_depth_and_capacity() {
        let m = BgpMetrics::new();

        m.set_route_event_history_capacity(4096);
        m.set_route_event_history_depth(17);

        assert_eq!(m.0.route_event_history_capacity.get(), 4096);
        assert_eq!(m.0.route_event_history_depth.get(), 17);
    }

    #[test]
    fn flap_counter_does_not_increment_for_other_transitions() {
        let m = BgpMetrics::new();
        m.record_state_transition("10.0.0.1", "idle", "connect");
        m.record_state_transition("10.0.0.1", "connect", "open_sent");

        let flaps = m.0.session_flaps.with_label_values(&["10.0.0.1"]).get();
        assert_eq!(flaps, 0);
    }

    #[test]
    fn established_counter_increments_when_entering_established() {
        let m = BgpMetrics::new();
        m.record_state_transition("10.0.0.1", "open_confirm", "established");

        let est =
            m.0.session_established
                .with_label_values(&["10.0.0.1"])
                .get();
        assert_eq!(est, 1);
    }

    #[test]
    fn notification_sent_counter() {
        let m = BgpMetrics::new();
        m.record_notification_sent("10.0.0.1", "2", "2");
        m.record_notification_sent("10.0.0.1", "2", "2");
        m.record_notification_sent("10.0.0.1", "6", "0");

        let open_err =
            m.0.notifications_sent
                .with_label_values(&["10.0.0.1", "2", "2"])
                .get();
        assert_eq!(open_err, 2);

        let cease =
            m.0.notifications_sent
                .with_label_values(&["10.0.0.1", "6", "0"])
                .get();
        assert_eq!(cease, 1);
    }

    #[test]
    fn notification_received_counter() {
        let m = BgpMetrics::new();
        m.record_notification_received("10.0.0.2", 4, 0);

        let val =
            m.0.notifications_received
                .with_label_values(&["10.0.0.2", "4", "0"])
                .get();
        assert_eq!(val, 1);
    }

    #[test]
    fn message_sent_counter() {
        let m = BgpMetrics::new();
        m.record_message_sent("10.0.0.1", "open");
        m.record_message_sent("10.0.0.1", "keepalive");
        m.record_message_sent("10.0.0.1", "keepalive");

        let open =
            m.0.messages_sent
                .with_label_values(&["10.0.0.1", "open"])
                .get();
        assert_eq!(open, 1);

        let ka =
            m.0.messages_sent
                .with_label_values(&["10.0.0.1", "keepalive"])
                .get();
        assert_eq!(ka, 2);
    }

    #[test]
    fn message_received_counter() {
        let m = BgpMetrics::new();
        m.record_message_received("10.0.0.2", "update");

        let val =
            m.0.messages_received
                .with_label_values(&["10.0.0.2", "update"])
                .get();
        assert_eq!(val, 1);
    }

    #[test]
    fn rib_prefixes_gauge() {
        let m = BgpMetrics::new();
        m.set_rib_prefixes("10.0.0.1", "all", 42);

        let val =
            m.0.rib_prefixes
                .with_label_values(&["10.0.0.1", "all"])
                .get();
        assert_eq!(val, 42);

        m.set_rib_prefixes("10.0.0.1", "all", 0);
        let val =
            m.0.rib_prefixes
                .with_label_values(&["10.0.0.1", "all"])
                .get();
        assert_eq!(val, 0);
    }

    #[test]
    fn rib_attr_intern_global_size_gauge_is_daemon_wide() {
        let m = BgpMetrics::new();
        m.set_rib_attr_intern_global_size(7);
        assert_eq!(m.0.rib_attr_intern_global_size.get(), 7);
        m.set_rib_attr_intern_global_size(3);
        assert_eq!(m.0.rib_attr_intern_global_size.get(), 3);
    }

    #[test]
    fn per_peer_isolation() {
        let m = BgpMetrics::new();
        m.record_state_transition("10.0.0.1", "idle", "connect");
        m.record_state_transition("10.0.0.2", "idle", "connect");

        let p1 =
            m.0.state_transitions
                .with_label_values(&["10.0.0.1", "idle", "connect"])
                .get();
        let p2 =
            m.0.state_transitions
                .with_label_values(&["10.0.0.2", "idle", "connect"])
                .get();
        assert_eq!(p1, 1);
        assert_eq!(p2, 1);
    }

    #[test]
    fn gather_produces_valid_text() {
        let m = BgpMetrics::new();
        m.record_state_transition("10.0.0.1", "idle", "connect");
        m.record_message_sent("10.0.0.1", "open");

        let text = gather_text(&m);
        assert!(text.contains("bgp_session_state_transitions_total"));
        assert!(text.contains("bgp_messages_sent_total"));
        assert!(text.contains("10.0.0.1"));
    }

    #[test]
    fn duplicate_ip_metrics_are_cumulative_and_vni_scoped() {
        let m = BgpMetrics::new();
        m.record_evpn_duplicate_ip_move(100);
        m.record_evpn_duplicate_ip_move(100);
        m.record_evpn_duplicate_ip_move(200);
        m.record_evpn_duplicate_ip_threshold_exceeded(100);
        let text = gather_text(&m);
        assert!(text.contains("evpn_duplicate_ip_moves_total{vni=\"100\"} 2"));
        assert!(text.contains("evpn_duplicate_ip_moves_total{vni=\"200\"} 1"));
        assert!(text.contains("evpn_duplicate_ip_threshold_exceeded_total{vni=\"100\"} 1"));
    }

    fn assert_duplicate_mac_metrics(m: &BgpMetrics, first_move_timestamp: i64, text: &str) {
        assert_eq!(
            m.0.evpn_duplicate_mac_moves
                .with_label_values(&["100", "02:aa:bb:cc:dd:01"])
                .get(),
            2
        );
        assert!(
            first_move_timestamp > 0,
            "first move timestamp should be set"
        );
        assert_eq!(
            m.0.evpn_duplicate_mac_first_move_timestamp
                .with_label_values(&["100", "02:aa:bb:cc:dd:01"])
                .get(),
            first_move_timestamp,
            "first move timestamp should not change on later moves"
        );
        assert_eq!(
            m.0.evpn_duplicate_mac_threshold_exceeded
                .with_label_values(&["100", "02:aa:bb:cc:dd:01", "detect"])
                .get(),
            1
        );
        assert_eq!(
            m.0.evpn_duplicate_mac_quarantine_active
                .with_label_values(&["100", "02:aa:bb:cc:dd:01"])
                .get(),
            1
        );
        assert!(
            text.contains(
                "evpn_duplicate_mac_moves_total{mac=\"02:aa:bb:cc:dd:01\",vni=\"100\"} 2"
            ) || text.contains(
                "evpn_duplicate_mac_moves_total{vni=\"100\",mac=\"02:aa:bb:cc:dd:01\"} 2"
            )
        );
        assert!(
            text.contains(
                "evpn_duplicate_mac_first_move_timestamp_seconds{mac=\"02:aa:bb:cc:dd:01\",vni=\"100\"}"
            ) || text.contains(
                "evpn_duplicate_mac_first_move_timestamp_seconds{vni=\"100\",mac=\"02:aa:bb:cc:dd:01\"}"
            )
        );
        assert!(
            text.contains(
                "evpn_duplicate_mac_threshold_exceeded_total{action=\"detect\",mac=\"02:aa:bb:cc:dd:01\",vni=\"100\"} 1"
            ) || text.contains(
                "evpn_duplicate_mac_threshold_exceeded_total{vni=\"100\",mac=\"02:aa:bb:cc:dd:01\",action=\"detect\"} 1"
            )
        );
        assert!(
            text.contains(
                "evpn_duplicate_mac_quarantine_active{mac=\"02:aa:bb:cc:dd:01\",vni=\"100\"} 1"
            ) || text.contains(
                "evpn_duplicate_mac_quarantine_active{vni=\"100\",mac=\"02:aa:bb:cc:dd:01\"} 1"
            )
        );
    }

    #[test]
    fn evpn_local_origination_counters_are_exported() {
        let m = BgpMetrics::new();
        m.record_evpn_local_origination("inject");
        m.record_evpn_local_origination("withdraw");
        m.record_evpn_local_origination_error("inject");
        m.record_evpn_local_origination_error("withdraw");
        m.record_evpn_local_observation_drop("channel_full");
        m.record_evpn_local_observation_drop("channel_closed");
        m.record_evpn_duplicate_mac_move(100, "02:aa:bb:cc:dd:01");
        let first_move_timestamp =
            m.0.evpn_duplicate_mac_first_move_timestamp
                .with_label_values(&["100", "02:aa:bb:cc:dd:01"])
                .get();
        m.record_evpn_duplicate_mac_move(100, "02:aa:bb:cc:dd:01");
        m.record_evpn_duplicate_mac_threshold_exceeded(100, "02:aa:bb:cc:dd:01", "detect");
        m.set_evpn_duplicate_mac_quarantines(100, "02:aa:bb:cc:dd:01", 1);

        assert_eq!(
            m.0.evpn_local_originations
                .with_label_values(&["inject"])
                .get(),
            1
        );
        assert_eq!(
            m.0.evpn_local_originations
                .with_label_values(&["withdraw"])
                .get(),
            1
        );
        assert_eq!(
            m.0.evpn_local_origination_errors
                .with_label_values(&["inject"])
                .get(),
            1
        );
        assert_eq!(
            m.0.evpn_local_origination_errors
                .with_label_values(&["withdraw"])
                .get(),
            1
        );
        assert_eq!(
            m.0.evpn_local_observations_dropped
                .with_label_values(&["channel_full"])
                .get(),
            1
        );
        assert_eq!(
            m.0.evpn_local_observations_dropped
                .with_label_values(&["channel_closed"])
                .get(),
            1
        );
        let text = gather_text(&m);
        assert!(text.contains("evpn_local_originations_total{action=\"inject\"} 1"));
        assert!(text.contains("evpn_local_originations_total{action=\"withdraw\"} 1"));
        assert!(text.contains("evpn_local_origination_errors_total{action=\"inject\"} 1"));
        assert!(text.contains("evpn_local_origination_errors_total{action=\"withdraw\"} 1"));
        assert!(text.contains("evpn_local_observations_dropped_total{reason=\"channel_full\"} 1"));
        assert!(
            text.contains("evpn_local_observations_dropped_total{reason=\"channel_closed\"} 1")
        );
        assert_duplicate_mac_metrics(&m, first_move_timestamp, &text);
    }

    #[test]
    fn evpn_fdb_nhg_drift_counters_are_exported() {
        let m = BgpMetrics::new();
        m.add_evpn_fdb_nhg_drift_members_repaired(2);
        m.add_evpn_fdb_nhg_drift_groups_replaced(3);
        m.add_evpn_fdb_nhg_drift_l3_fdb_repaired(8);
        m.add_evpn_fdb_nhg_orphans_cleaned(4);
        m.add_evpn_fdb_nhg_drift_disabled(1);
        m.add_evpn_fdb_nhg_census_deferred(7);
        m.add_evpn_fdb_single_dst_adopted(5);
        m.add_evpn_fdb_single_dst_reaped(6);
        m.set_evpn_fdb_nhg_pending_deletes("l2", "held_by_reference", 3);
        m.set_evpn_fdb_nhg_pending_deletes("l2", "delete_failed", 1);
        m.set_evpn_fdb_nhg_pending_deletes("l3", "held_by_reference", 2);

        assert_eq!(m.0.evpn_fdb_nhg_drift_members_repaired.get(), 2);
        assert_eq!(m.0.evpn_fdb_nhg_drift_groups_replaced.get(), 3);
        assert_eq!(m.0.evpn_fdb_nhg_drift_l3_fdb_repaired.get(), 8);
        assert_eq!(m.0.evpn_fdb_nhg_orphans_cleaned.get(), 4);
        assert_eq!(m.0.evpn_fdb_nhg_drift_disabled.get(), 1);
        assert_eq!(m.0.evpn_fdb_nhg_census_deferred.get(), 7);
        assert_eq!(m.0.evpn_fdb_single_dst_adopted.get(), 5);
        assert_eq!(m.0.evpn_fdb_single_dst_reaped.get(), 6);

        let text = gather_text(&m);
        assert!(text.contains("evpn_fdb_nhg_drift_members_repaired_total 2"));
        assert!(text.contains("evpn_fdb_nhg_drift_groups_replaced_total 3"));
        assert!(text.contains("evpn_fdb_nhg_drift_l3_fdb_repaired_total 8"));
        assert!(text.contains("evpn_fdb_nhg_orphans_cleaned_total 4"));
        assert!(text.contains("evpn_fdb_nhg_census_deferred_total 7"));
        assert!(text.contains("evpn_fdb_single_dst_adopted_total 5"));
        assert!(text.contains("evpn_fdb_single_dst_reaped_total 6"));
        assert!(text.contains("evpn_fdb_nhg_drift_disabled_total 1"));
        assert!(
            text.contains(
                "evpn_fdb_nhg_pending_deletes{layer=\"l2\",reason=\"held_by_reference\"} 3"
            )
        );
        assert!(
            text.contains("evpn_fdb_nhg_pending_deletes{layer=\"l2\",reason=\"delete_failed\"} 1")
        );
        assert!(
            text.contains(
                "evpn_fdb_nhg_pending_deletes{layer=\"l3\",reason=\"held_by_reference\"} 2"
            )
        );
    }

    #[test]
    fn evpn_l3_adoption_counters_are_exported() {
        let m = BgpMetrics::new();
        m.add_evpn_l3_route_adopted(1);
        m.add_evpn_l3_route_reaped(2);
        m.add_evpn_l3_neighbor_adopted(3);
        m.add_evpn_l3_neighbor_reaped(4);
        m.add_evpn_l3vxlan_fdb_adopted(5);
        m.add_evpn_l3vxlan_fdb_reaped(6);

        assert_eq!(m.0.evpn_l3_route_adopted.get(), 1);
        assert_eq!(m.0.evpn_l3_route_reaped.get(), 2);
        assert_eq!(m.0.evpn_l3_neighbor_adopted.get(), 3);
        assert_eq!(m.0.evpn_l3_neighbor_reaped.get(), 4);
        assert_eq!(m.0.evpn_l3vxlan_fdb_adopted.get(), 5);
        assert_eq!(m.0.evpn_l3vxlan_fdb_reaped.get(), 6);

        let text = gather_text(&m);
        assert!(text.contains("evpn_l3_route_adopted_total 1"));
        assert!(text.contains("evpn_l3_route_reaped_total 2"));
        assert!(text.contains("evpn_l3_neighbor_adopted_total 3"));
        assert!(text.contains("evpn_l3_neighbor_reaped_total 4"));
        assert!(text.contains("evpn_l3vxlan_fdb_adopted_total 5"));
        assert!(text.contains("evpn_l3vxlan_fdb_reaped_total 6"));
    }

    #[test]
    fn evpn_foreign_state_counters_are_exported() {
        let m = BgpMetrics::new();
        m.add_evpn_foreign_replaces_blocked(1);
        m.add_evpn_foreign_deletes_skipped(2);
        m.add_evpn_foreign_owned_relinquished(3);

        assert_eq!(m.0.evpn_foreign_replaces_blocked.get(), 1);
        assert_eq!(m.0.evpn_foreign_deletes_skipped.get(), 2);
        assert_eq!(m.0.evpn_foreign_owned_relinquished.get(), 3);

        let text = gather_text(&m);
        assert!(text.contains("evpn_foreign_replaces_blocked_total 1"));
        assert!(text.contains("evpn_foreign_deletes_skipped_total 2"));
        assert!(text.contains("evpn_foreign_owned_relinquished_total 3"));
    }

    #[test]
    fn evpn_managed_netdev_state_gauge_is_exported_and_removed() {
        let m = BgpMetrics::new();
        m.set_evpn_managed_netdev_state("bridge", "br100", true, "owned-safe", 1);
        let text = gather_text(&m);
        assert!(
            text.contains(
                "evpn_managed_netdev_state{class=\"bridge\",name=\"br100\",desired=\"true\",state=\"owned-safe\"} 1"
            ) || text.contains(
                "evpn_managed_netdev_state{class=\"bridge\",desired=\"true\",name=\"br100\",state=\"owned-safe\"} 1"
            )
        );

        m.remove_evpn_managed_netdev_state("bridge", "br100", true, "owned-safe");
        let text = gather_text(&m);
        assert!(!text.contains("evpn_managed_netdev_state{"));
    }

    #[test]
    fn evpn_single_active_metrics_are_exported() {
        let m = BgpMetrics::new();
        m.add_evpn_single_active_backup_swaps(2);
        m.add_evpn_single_active_teardowns(1);
        m.set_evpn_single_active_backup_active(3);

        assert_eq!(m.0.evpn_single_active_backup_swaps.get(), 2);
        assert_eq!(m.0.evpn_single_active_teardowns.get(), 1);
        assert_eq!(m.0.evpn_single_active_backup_active.get(), 3);

        let text = gather_text(&m);
        assert!(text.contains("evpn_single_active_backup_swaps_total 2"));
        assert!(text.contains("evpn_single_active_teardowns_total 1"));
        assert!(text.contains("evpn_single_active_backup_active 3"));

        // The gauge must converge back down (failover window closed).
        m.set_evpn_single_active_backup_active(0);
        let text = gather_text(&m);
        assert!(text.contains("evpn_single_active_backup_active 0"));
    }

    #[test]
    fn evpn_runtime_decomposed_fail_stops_is_exported() {
        let m = BgpMetrics::new();
        m.add_evpn_runtime_decomposed_fail_stops(1);
        assert_eq!(m.0.evpn_runtime_decomposed_fail_stops.get(), 1);
        let text = gather_text(&m);
        assert!(text.contains("evpn_runtime_decomposed_fail_stops_total 1"));
    }

    #[test]
    fn evpn_ip_vrf_remote_prefix_drop_gauge_is_exported() {
        let m = BgpMetrics::new();
        m.set_evpn_ip_vrf_remote_prefix_drops("blue", "unresolved_overlay_index_gateway", 2);
        m.set_evpn_ip_vrf_remote_prefix_drops("_unscoped", "no_matching_ip_vrf", 1);

        assert_eq!(
            m.0.evpn_ip_vrf_remote_prefix_drops
                .with_label_values(&["blue", "unresolved_overlay_index_gateway"])
                .get(),
            2
        );
        assert_eq!(
            m.0.evpn_ip_vrf_remote_prefix_drops
                .with_label_values(&["_unscoped", "no_matching_ip_vrf"])
                .get(),
            1
        );

        let text = gather_text(&m);
        assert!(
            text.contains(
                "evpn_ip_vrf_remote_prefix_drops{reason=\"unresolved_overlay_index_gateway\",vrf=\"blue\"} 2"
            ) || text.contains(
                "evpn_ip_vrf_remote_prefix_drops{vrf=\"blue\",reason=\"unresolved_overlay_index_gateway\"} 2"
            )
        );
    }

    #[test]
    fn evpn_l2_remote_route_drop_gauge_is_exported() {
        let m = BgpMetrics::new();
        m.set_evpn_l2_remote_route_drops(100, "ethernet_tag_mismatch", 3);

        let text = gather_text(&m);
        assert!(
            text.contains(
                "evpn_l2_remote_route_drops{reason=\"ethernet_tag_mismatch\",vni=\"100\"} 3"
            ),
            "{text}"
        );
    }

    #[test]
    fn current_apply_failure_gauge_uses_bounded_labels_and_removes_resolved_rows() {
        let m = BgpMetrics::new();
        m.set_evpn_current_apply_failures("100", "fdb", "permanent", 2);
        m.set_evpn_current_apply_failures("unscoped", "bum_port", "transient", 1);
        let text = gather_text(&m);
        assert!(text.contains("evpn_current_apply_failures{"));
        assert!(text.contains("vni=\"unscoped\""));
        assert!(!text.contains("mac="));
        m.remove_evpn_current_apply_failures("100", "fdb", "permanent");
        m.remove_evpn_current_apply_failures("unscoped", "bum_port", "transient");
        assert!(!gather_text(&m).contains("evpn_current_apply_failures{"));
    }

    #[test]
    fn adj_rib_out_prefixes_gauge() {
        let m = BgpMetrics::new();
        m.set_adj_rib_out_prefixes("10.0.0.1", "ipv4_unicast", 5);

        let val =
            m.0.rib_adj_out_prefixes
                .with_label_values(&["10.0.0.1", "ipv4_unicast"])
                .get();
        assert_eq!(val, 5);
    }

    #[test]
    fn loc_rib_prefixes_gauge() {
        let m = BgpMetrics::new();
        m.set_loc_rib_prefixes("ipv4_unicast", 42);

        let val =
            m.0.rib_loc_prefixes
                .with_label_values(&["ipv4_unicast"])
                .get();
        assert_eq!(val, 42);
    }

    #[test]
    fn max_prefix_exceeded_counter() {
        let m = BgpMetrics::new();
        m.record_max_prefix_exceeded("10.0.0.1", "aggregate", "accepted");
        m.record_max_prefix_exceeded("10.0.0.1", "aggregate", "accepted");
        m.record_max_prefix_exceeded("10.0.0.1", "ipv6_unicast", "received");

        let text = gather_text(&m);
        assert!(text.contains(
            r#"bgp_max_prefix_exceeded_total{family="aggregate",peer="10.0.0.1",stage="accepted"} 2"#
        ));
        assert!(text.contains(
            r#"bgp_max_prefix_exceeded_total{family="ipv6_unicast",peer="10.0.0.1",stage="received"} 1"#
        ));
    }

    #[test]
    fn sync_max_prefix_exceeded_bounds_preserves_kept_and_reaps_removed() {
        let m = BgpMetrics::new();
        m.sync_max_prefix_exceeded_bounds(
            "10.0.0.1",
            [("aggregate", "accepted"), ("ipv6_unicast", "received")],
        );
        m.record_max_prefix_exceeded("10.0.0.1", "aggregate", "accepted");

        m.sync_max_prefix_exceeded_bounds(
            "10.0.0.1",
            [("aggregate", "accepted"), ("ipv4_unicast", "accepted")],
        );

        let text = gather_text(&m);
        assert!(text.contains(
            r#"bgp_max_prefix_exceeded_total{family="aggregate",peer="10.0.0.1",stage="accepted"} 1"#
        ));
        assert!(text.contains(
            r#"bgp_max_prefix_exceeded_total{family="ipv4_unicast",peer="10.0.0.1",stage="accepted"} 0"#
        ));
        assert!(!text.contains(r#"family="ipv6_unicast""#));
    }

    #[test]
    fn as_path_loop_detected_counter_increments_by_rejected_nlri() {
        let m = BgpMetrics::new();
        m.record_as_path_loop_detected("10.0.0.1", 3);
        m.record_as_path_loop_detected("10.0.0.1", 2);

        let val =
            m.0.as_path_loop_detected
                .with_label_values(&["10.0.0.1"])
                .get();
        assert_eq!(val, 5);
    }

    #[test]
    fn loc_rib_vpn_flowspec_series_starts_at_zero() {
        let m = BgpMetrics::new();
        let family = m
            .registry()
            .gather()
            .into_iter()
            .find(|family| family.name() == "bgp_rib_loc_prefixes")
            .expect("bgp_rib_loc_prefixes is gathered");
        for label in ["l3vpn_ipv4_flowspec", "l3vpn_ipv6_flowspec"] {
            let vpn: Vec<_> = family
                .get_metric()
                .iter()
                .filter(|metric| {
                    metric
                        .get_label()
                        .iter()
                        .any(|value| value.name() == "family" && value.value() == label)
                })
                .map(|metric| metric.get_gauge().get_value())
                .collect();
            assert_eq!(vpn, [0.0], "{label}");
        }
    }

    #[test]
    fn bgpls_nlri_discarded_counter_increments_by_discarded_nlris() {
        let m = BgpMetrics::new();
        m.record_bgpls_nlri_discarded("10.0.0.1", 2);
        m.record_bgpls_nlri_discarded("10.0.0.1", 1);

        let val =
            m.0.bgpls_nlri_discarded
                .with_label_values(&["10.0.0.1"])
                .get();
        assert_eq!(val, 3);
    }

    #[test]
    fn evpn_nlri_discarded_counter_increments_by_discarded_nlris() {
        let m = BgpMetrics::new();
        m.record_evpn_nlri_discarded("10.0.0.1", 2);
        m.record_evpn_nlri_discarded("10.0.0.1", 3);

        let val =
            m.0.evpn_nlri_discarded
                .with_label_values(&["10.0.0.1"])
                .get();
        assert_eq!(val, 5);
    }

    #[test]
    fn evpn_recovery_reset_counter_has_only_typed_fixed_causes() {
        use crate::reason_labels::EvpnRecoveryExhaustionCause;
        let metrics = BgpMetrics::new();
        metrics.record_evpn_recovery_provenance_exhausted(EvpnRecoveryExhaustionCause::PeerLimit);
        metrics.record_evpn_recovery_provenance_exhausted(
            EvpnRecoveryExhaustionCause::CaptureUnavailable,
        );
        let families = metrics.0.registry.gather();
        let family = families
            .iter()
            .find(|family| family.name() == "bgp_evpn_recovery_provenance_exhausted_total")
            .unwrap();
        assert_eq!(
            family.get_metric().len(),
            EvpnRecoveryExhaustionCause::ALL.len()
        );
        for metric in family.get_metric() {
            assert_eq!(metric.get_label().len(), 1);
            assert_eq!(metric.get_label()[0].name(), "cause");
            let cause = metric.get_label()[0].value();
            assert!(
                EvpnRecoveryExhaustionCause::ALL
                    .iter()
                    .any(|known| known.as_str() == cause)
            );
            assert_eq!(
                metric.get_counter().get_value(),
                if [
                    EvpnRecoveryExhaustionCause::PeerLimit.as_str(),
                    EvpnRecoveryExhaustionCause::CaptureUnavailable.as_str()
                ]
                .contains(&cause)
                {
                    1.0
                } else {
                    0.0
                }
            );
        }
    }

    #[test]
    fn malformed_causes_are_lazy_bounded_and_reaped() {
        use crate::reason_labels::{MalformedUpdateDisposition, MalformedUpdateReason};
        let _reap_guard = POLICY_ROUTES_REAP_TEST_LOCK.lock().unwrap();
        let m = BgpMetrics::new();
        m.initialize_update_malformed_series("10.0.0.1");
        assert!(
            !m.registry()
                .gather()
                .iter()
                .any(|family| family.name() == "bgp_update_malformed_causes_total")
        );
        for type_code in [None, Some(1), Some(255)] {
            for reason in MalformedUpdateReason::ALL {
                for disposition in MalformedUpdateDisposition::ALL {
                    m.record_update_malformed_cause("10.0.0.1", type_code, reason, disposition);
                }
            }
        }
        let families = m.registry().gather();
        let family = families
            .iter()
            .find(|family| family.name() == "bgp_update_malformed_causes_total")
            .unwrap();
        assert_eq!(family.get_metric().len(), 3 * 15 * 3);
        for metric in family.get_metric() {
            assert!((metric.get_counter().get_value() - 1.0).abs() < f64::EPSILON);
        }
        m.record_state_transition("10.0.0.1", "established", "idle");
        m.initialize_update_malformed_series("10.0.0.1");
        assert_eq!(
            m.0.update_malformed_causes
                .with_label_values(&["10.0.0.1", "none", "other", "session_reset"])
                .get(),
            1
        );
        m.reap_peer_series("10.0.0.1");
        assert!(
            !m.registry()
                .gather()
                .iter()
                .any(|family| family.name() == "bgp_update_malformed_causes_total")
        );
    }

    #[test]
    fn update_malformed_counter_tracks_each_disposition_separately() {
        let m = BgpMetrics::new();
        for disposition in crate::reason_labels::MalformedUpdateDisposition::ALL {
            m.record_update_malformed("10.0.0.1", disposition);
        }
        m.record_update_malformed(
            "10.0.0.1",
            crate::reason_labels::MalformedUpdateDisposition::TreatAsWithdraw,
        );

        for (disposition, expected) in [
            ("attribute_discard", 1),
            ("treat_as_withdraw", 2),
            ("session_reset", 1),
        ] {
            assert_eq!(
                m.0.update_malformed
                    .with_label_values(&["10.0.0.1", disposition])
                    .get(),
                expected,
                "disposition {disposition}"
            );
        }
    }

    #[test]
    fn rr_loop_detected_counter_increments_per_update() {
        let m = BgpMetrics::new();
        m.record_rr_loop_detected("10.0.0.1");
        m.record_rr_loop_detected("10.0.0.1");

        let val = m.0.rr_loop_detected.with_label_values(&["10.0.0.1"]).get();
        assert_eq!(val, 2);
    }

    #[test]
    fn with_registry_uses_provided_registry() {
        let reg = Registry::new();
        let m = BgpMetrics::with_registry(reg);
        m.record_state_transition("10.0.0.1", "idle", "connect");

        let families = m.registry().gather();
        assert_ne!(families, [] as [prometheus::proto::MetricFamily; 0]);
    }

    #[test]
    fn mrt_dump_metrics_record_success_failure_and_interval() {
        let m = BgpMetrics::new();
        assert_eq!(m.0.mrt_last_dump_success_timestamp.get(), 0);

        m.set_mrt_dump_interval_seconds(7200);
        assert_eq!(m.0.mrt_dump_interval_seconds.get(), 7200);

        let before = unix_now_seconds();
        m.record_mrt_dump_success(1234, std::time::Duration::from_millis(250));
        assert!(m.0.mrt_last_dump_success_timestamp.get() >= before);
        assert_eq!(m.0.mrt_last_dump_duration_milliseconds.get(), 250);
        assert_eq!(m.0.mrt_dump_bytes_written.get(), 1234);

        let stamp = m.0.mrt_last_dump_success_timestamp.get();
        m.record_mrt_dump_failure("write");
        m.record_mrt_dump_failure("write");
        m.record_mrt_dump_failure("snapshot");
        assert_eq!(m.0.mrt_dump_failures.with_label_values(&["write"]).get(), 2);
        assert_eq!(
            m.0.mrt_dump_failures.with_label_values(&["snapshot"]).get(),
            1
        );
        assert_eq!(
            m.0.mrt_last_dump_success_timestamp.get(),
            stamp,
            "a failure must not advance the success timestamp"
        );

        let text = gather_text(&m);
        assert!(text.contains("mrt_dump_interval_seconds 7200"));
        assert!(text.contains("mrt_dump_bytes_written_total 1234"));
        assert!(text.contains("mrt_dump_failures_total{stage=\"write\"} 2"));
    }

    #[test]
    fn bmp_source_drop_counter() {
        let m = BgpMetrics::new();
        m.record_bmp_source_drop("10.0.0.1", "channel_full");
        m.record_bmp_source_drop("10.0.0.1", "channel_full");
        m.record_bmp_source_drop("10.0.0.2", "channel_closed");
        m.record_bmp_source_drop("10.0.0.3", "state_query_timeout");
        m.record_bmp_source_drop("10.0.0.4", "no_stats_available");

        let full =
            m.0.bmp_source_drops
                .with_label_values(&["10.0.0.1", "channel_full"])
                .get();
        assert_eq!(full, 2);

        let closed =
            m.0.bmp_source_drops
                .with_label_values(&["10.0.0.2", "channel_closed"])
                .get();
        assert_eq!(closed, 1);

        let state_unknown =
            m.0.bmp_source_drops
                .with_label_values(&["10.0.0.3", "state_query_timeout"])
                .get();
        assert_eq!(state_unknown, 1);

        let no_stats =
            m.0.bmp_source_drops
                .with_label_values(&["10.0.0.4", "no_stats_available"])
                .get();
        assert_eq!(no_stats, 1);
    }

    #[test]
    fn bmp_switch_pending_tracks_pending_and_settled() {
        let m = BgpMetrics::new();
        assert!(!m.bmp_switch_pending());
        let text = gather_text(&m);
        assert!(
            text.lines().any(|line| line == "bmp_switch_pending 0"),
            "unlabelled gauge must be exported at 0 from startup: {text}"
        );

        m.set_bmp_switch_pending(true);
        assert!(m.bmp_switch_pending());
        let text = gather_text(&m);
        assert!(
            text.lines().any(|line| line == "bmp_switch_pending 1"),
            "pending switch must be visible at 1: {text}"
        );

        m.set_bmp_switch_pending(false);
        assert!(!m.bmp_switch_pending());
        let text = gather_text(&m);
        assert!(
            text.lines().any(|line| line == "bmp_switch_pending 0"),
            "settled switch must return to 0: {text}"
        );
    }

    #[test]
    fn bmp_live_buffer_gauges_reset_observe_clear_and_reap_exact_series() {
        let m = BgpMetrics::new();
        let first = "127.0.0.1:11000";
        let sibling = "127.0.0.1:11001";
        for collector in [first, sibling] {
            m.reset_bmp_loc_rib_dump_live_buffer(collector);
        }
        m.observe_bmp_loc_rib_dump_live_buffer(first, 1);
        m.observe_bmp_loc_rib_dump_live_buffer(first, 3);
        m.observe_bmp_loc_rib_dump_live_buffer(first, 2);
        m.observe_bmp_loc_rib_dump_live_buffer(sibling, 7);
        assert_eq!(
            m.0.bmp_loc_rib_dump_live_buffer_depth
                .with_label_values(&[first])
                .get(),
            2
        );
        assert_eq!(
            m.0.bmp_loc_rib_dump_live_buffer_high_watermark
                .with_label_values(&[first])
                .get(),
            3
        );

        m.clear_bmp_loc_rib_dump_live_buffer(first);
        assert_eq!(
            m.0.bmp_loc_rib_dump_live_buffer_depth
                .with_label_values(&[first])
                .get(),
            0
        );
        assert_eq!(
            m.0.bmp_loc_rib_dump_live_buffer_high_watermark
                .with_label_values(&[first])
                .get(),
            3
        );
        m.reset_bmp_loc_rib_dump_live_buffer(first);
        assert_eq!(
            m.0.bmp_loc_rib_dump_live_buffer_high_watermark
                .with_label_values(&[first])
                .get(),
            0
        );

        m.reap_bmp_loc_rib_dump_live_buffer(first);
        let text = gather_text(&m);
        assert!(!text.contains("collector=\"127.0.0.1:11000\""));
        assert!(text.contains("collector=\"127.0.0.1:11001\""));
    }

    #[test]
    fn bmp_loc_rib_source_drop_counter() {
        let m = BgpMetrics::new();
        m.record_bmp_loc_rib_source_drop("route_monitoring", "channel_full");
        m.record_bmp_loc_rib_source_drop("route_monitoring", "channel_full");
        m.record_bmp_loc_rib_source_drop("stats", "channel_closed");

        assert_eq!(
            m.0.bmp_loc_rib_source_drops
                .with_label_values(&["route_monitoring", "channel_full"])
                .get(),
            2
        );
        assert_eq!(
            m.0.bmp_loc_rib_source_drops
                .with_label_values(&["stats", "channel_closed"])
                .get(),
            1
        );
    }

    #[test]
    fn bmp_collector_drop_counter() {
        let m = BgpMetrics::new();
        m.record_bmp_collector_drop("127.0.0.1:5000", "fan_out", "channel_full", 1);
        m.record_bmp_collector_drop("127.0.0.1:5000", "fan_out", "channel_full", 1);
        // A batched drop counts every message that was skipped, not just
        // one; `phase` is one of the documented values (fan_out,
        // loc_rib_dump, rib_in_post_dump).
        m.record_bmp_collector_drop("127.0.0.1:5000", "fan_out", "channel_full", 7);

        let fan_out =
            m.0.bmp_collector_drops
                .with_label_values(&["127.0.0.1:5000", "fan_out", "channel_full"])
                .get();
        assert_eq!(fan_out, 9);
    }

    #[test]
    fn bmp_control_event_drop_counter() {
        let m = BgpMetrics::new();
        m.record_bmp_control_event_drop("127.0.0.1:5000", "collector_connected", "channel_timeout");
        m.record_bmp_control_event_drop("127.0.0.1:5000", "collector_connected", "channel_closed");
        m.record_bmp_control_event_drop("127.0.0.1:5000", "collector_connected", "channel_timeout");

        let timeouts =
            m.0.bmp_control_event_drops
                .with_label_values(&["127.0.0.1:5000", "collector_connected", "channel_timeout"])
                .get();
        assert_eq!(timeouts, 2);

        let closed =
            m.0.bmp_control_event_drops
                .with_label_values(&["127.0.0.1:5000", "collector_connected", "channel_closed"])
                .get();
        assert_eq!(closed, 1);
    }

    #[test]
    fn rib_distribution_health_metrics() {
        let m = BgpMetrics::new();

        m.set_rib_outbound_registered_peers(3);
        m.record_rib_outbound_registration_replaced("10.0.0.1");
        m.record_rib_outbound_registration_replaced("10.0.0.1");
        m.record_rib_stale_peer_down_ignored("10.0.0.1");
        for kind in StaleSessionMessageKind::ALL {
            m.record_rib_stale_session_message_ignored("10.0.0.1", kind);
        }
        m.record_rib_stale_session_message_ignored("10.0.0.1", StaleSessionMessageKind::Routes);
        m.record_rib_outbound_registration_failover("10.0.0.1");
        m.record_rib_dirty_resync("still_dirty");
        m.record_rib_dirty_resync("cleared");
        m.set_rib_ingest_channel_depth(17);

        assert_eq!(m.0.rib_outbound_registered_peers.get(), 3);
        assert_eq!(
            m.0.rib_outbound_registration_replaced
                .with_label_values(&["10.0.0.1"])
                .get(),
            2
        );
        assert_eq!(
            m.0.rib_stale_peer_down_ignored
                .with_label_values(&["10.0.0.1"])
                .get(),
            1
        );
        assert_eq!(
            m.0.rib_stale_session_message_ignored
                .with_label_values(&["10.0.0.1", "routes"])
                .get(),
            2
        );
        assert_eq!(
            m.0.rib_stale_session_message_ignored
                .with_label_values(&["10.0.0.1", "eor"])
                .get(),
            1
        );
        assert_eq!(
            m.0.rib_stale_session_message_ignored
                .with_label_values(&["10.0.0.1", "slow_peer"])
                .get(),
            1
        );
        let help = m
            .registry()
            .gather()
            .into_iter()
            .find(|family| family.name() == "bgp_rib_stale_session_message_ignored_total")
            .expect("stale-session metric is registered")
            .help()
            .to_owned();
        assert!(help.ends_with(&format!(
            "`kind` is one of: {}.",
            StaleSessionMessageKind::ALL
                .iter()
                .map(|kind| kind.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        )));
        assert_eq!(
            m.0.rib_outbound_registration_failover
                .with_label_values(&["10.0.0.1"])
                .get(),
            1
        );
        assert_eq!(
            m.0.rib_dirty_resync
                .with_label_values(&["still_dirty"])
                .get(),
            1
        );
        assert_eq!(
            m.0.rib_dirty_resync.with_label_values(&["cleared"]).get(),
            1
        );
        assert_eq!(m.0.rib_ingest_channel_depth.get(), 17);
    }

    /// `increase()` cannot see the first increment of a series created by that
    /// increment, so both outcomes must exist at 0 from startup.
    #[test]
    fn dirty_resync_outcomes_are_exported_at_zero_before_any_tick() {
        let text = gather_text(&BgpMetrics::new());
        for outcome in ["cleared", "still_dirty", "owing"] {
            let series = format!("bgp_rib_dirty_resync_total{{outcome=\"{outcome}\"}} 0");
            assert!(text.lines().any(|line| line == series), "missing {series}");
        }
    }

    fn repo_doc(path: &str) -> String {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(std::path::Path::parent)
            .expect("telemetry crate is under the repository root");
        std::fs::read_to_string(root.join(path)).expect("repository document is readable")
    }

    #[test]
    fn stale_session_message_kinds_match_operations_inventory() {
        let operations = repo_doc("docs/reference/operations.md");
        let row = operations
            .lines()
            .find(|line| {
                line.starts_with("| `bgp_rib_stale_session_message_ignored_total{peer,kind}` |")
            })
            .expect("stale-session metric row exists");
        let inventory = StaleSessionMessageKind::ALL
            .iter()
            .map(|kind| format!("`{}`", kind.as_str()))
            .collect::<Vec<_>>()
            .join(", ");
        assert!(row.contains(&format!("`kind` labels: {inventory}.")));
    }

    #[test]
    fn stale_session_message_kinds_match_roadmap_inventory() {
        let roadmap = repo_doc("docs/project/roadmap.md");
        let paragraph = roadmap
            .split("\n\n")
            .find(|text| {
                text.contains("`bgp_rib_stale_session_message_ignored_total{peer,kind}` counter")
            })
            .expect("stale-session metric paragraph exists");
        let inventory = StaleSessionMessageKind::ALL
            .iter()
            .map(|kind| kind.as_str())
            .collect::<Vec<_>>()
            .join("/");
        assert!(paragraph.contains(&format!("`kind` ∈ {inventory})")));
    }

    /// Populate every peer-labeled family for `peer` through the public
    /// recording surface. Doubles as the sync guard for the reap list:
    /// if a future peer-labeled family is added here but not to
    /// `reap_peer_series`, `reap_peer_series_removes_every_peer_labeled_family`
    /// fails.
    /// The families added after the original census helper.
    fn populate_recent_peer_families(m: &BgpMetrics, peer: &str) {
        m.record_add_path_receive_limit_attempt(peer, "ipv4_unicast", "shutdown");
        m.set_max_prefix_blocking(peer, "aggregate", "accepted", true);
        m.record_max_prefix_blocked(peer, "aggregate", "accepted");
        m.record_max_prefix_warning(peer, "ipv4_unicast", "accepted");
        m.seed_session_task_crashes(peer, "");
    }

    #[allow(
        clippy::too_many_lines,
        reason = "the census helper lists each peer family once"
    )]
    fn populate_all_peer_families(m: &BgpMetrics, peer: &str) {
        // state_transitions + session_flaps + session_established
        m.record_state_transition(peer, "open_confirm", "established");
        m.record_state_transition(peer, "established", "idle");
        m.set_peer_admin_enabled(peer, "", true);
        m.set_max_prefix_latched(peer, "", false);
        m.set_session_crash_latched(peer, "", false);
        m.set_peer_session_established(peer, "", false);
        m.set_peer_session_state(peer, "", "established");
        m.set_peer_info(peer, "", 64496, "Example Member", "members");
        m.record_session_down(
            peer,
            "",
            crate::reason_labels::SessionDownReason::TransportError,
        );
        m.record_stale_timer_event(peer, "idle", "hold");
        m.set_unnumbered_peer_address(peer, "swp1", None, Some("fe80::2"));
        m.record_unnumbered_address_change(peer);
        m.record_unnumbered_ra_conflicts(peer, 1);
        m.record_bfd_state(peer, true, false);
        m.record_bfd_state(peer, false, true); // bfd flap counter
        m.record_notification_sent(peer, "6", "0");
        m.record_notification_received(peer, 4, 0);
        m.record_message_sent(peer, "keepalive");
        m.record_message_received(peer, "update");
        m.set_rib_prefixes(peer, "ipv4_unicast", 42);
        m.set_adj_rib_out_prefixes(peer, "ipv4_unicast", 7);
        m.set_peer_outbound_queue_depth(peer, 3);
        m.outbound_writer_bytes_gauges(peer).add(3);
        m.set_peer_slow(peer, true);
        m.set_bmp_stream_diverged(peer, true);
        m.set_rejected_routes_retained(peer, 4);
        m.set_import_retained_routes(peer, Some(4));
        m.record_rejected_route_eviction(peer);
        m.record_import_explain_cache_evictions(peer, 1);
        m.set_rfc8212_missing_policy(peer, true, true);
        m.set_peer_update_group(peer, 1);
        m.set_dynamic_neighbor_retention(peer, "192.0.2.0/24", Some(1), Some(2));
        m.set_max_prefix_capacity(peer, "aggregate", "accepted", 80, Some(100));
        m.set_outbound_prefix_capacity(peer, "ipv4_unicast", 5, Some(8), true);
        m.record_outbound_prefix_blocked(peer, "ipv4_unicast", 2);
        m.record_orf_capacity_rejection(peer, "ipv4_unicast");
        m.record_max_prefix_exceeded(peer, "aggregate", "accepted");
        populate_recent_peer_families(m, peer);
        m.record_outbound_route_drop(peer);
        m.record_outbound_eor_deferral(peer);
        m.record_outbound_commit_refusal(
            peer,
            crate::reason_labels::OutboundCommitRefusal::SelectionGate,
        );
        m.record_inbound_rib_backpressure(
            peer,
            crate::reason_labels::InboundRibBackpressureCause::FleetBudget,
        );
        m.record_hold_timer_rearmed_pending_input(peer);
        m.record_send_hold_expiration(peer);
        m.record_exact_export_rejection(
            peer,
            "ipv4_unicast",
            crate::reason_labels::ExactExportReason::MessageTooLong,
        );
        m.record_export_family_suppressed(
            peer,
            "ipv6_unicast",
            crate::reason_labels::ExactExportReason::MissingIpv6NextHop,
        );
        m.record_rib_outbound_registration_replaced(peer);
        m.record_rib_stale_peer_down_ignored(peer);
        m.record_rib_stale_session_message_ignored(peer, StaleSessionMessageKind::Routes);
        m.record_rib_outbound_registration_failover(peer);
        m.record_as_path_loop_detected(peer, 3);
        m.record_rr_loop_detected(peer);
        m.record_bgpls_nlri_discarded(peer, 2);
        m.record_vpn_flowspec_nlri_discarded(peer, 1);
        m.record_path_attribute_discarded(peer, 4, 1);
        m.record_evpn_nlri_discarded_by_type(peer, 7, 1);
        m.record_evpn_nlri_discarded_by_type(peer, 255, 2);
        m.record_update_malformed_cause(
            peer,
            Some(2),
            crate::reason_labels::MalformedUpdateReason::AsSetProhibited,
            crate::reason_labels::MalformedUpdateDisposition::TreatAsWithdraw,
        );
        m.record_update_malformed(
            peer,
            crate::reason_labels::MalformedUpdateDisposition::TreatAsWithdraw,
        );
        m.record_otc_routes_blocked(
            peer,
            crate::reason_labels::OtcBlockReason::IngressPeerMismatch,
            2,
        );
        m.record_next_hop_ownership_blocked(
            peer,
            crate::reason_labels::NextHopOwnershipBlockReason::ForeignNextHop,
            2,
        );
        m.record_role_mismatch(peer, "provider", "provider");
        m.record_policy_routes(peer, "ingress-filter", "import", "permit");
        m.set_gr_active(peer, true);
        m.set_gr_stale_routes(peer, 5);
        m.record_gr_timer_expired(peer);
        m.record_gr_eor_grace_released(
            peer,
            crate::reason_labels::GrEorGraceReleaseReason::Deadline,
        );
        m.set_route_refresh_in_progress(peer, "ipv4_unicast", true);
        m.set_route_refresh_stale_entries(peer, "ipv4_unicast", 9);
        m.record_bmp_source_drop(peer, "channel_full");
    }

    /// Series (family name + label set) in the registry whose `peer`
    /// label equals `peer`.
    fn series_for_peer(m: &BgpMetrics, peer: &str) -> Vec<String> {
        m.registry()
            .gather()
            .into_iter()
            .flat_map(|family| {
                let name = family.name().to_string();
                family
                    .get_metric()
                    .iter()
                    .filter(|metric| {
                        metric
                            .get_label()
                            .iter()
                            .any(|label| label.name() == "peer" && label.value() == peer)
                    })
                    .map(|_| name.clone())
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    /// The per-peer index must not grow when one series is repeatedly
    /// created and removed.
    #[test]
    fn creating_and_removing_one_series_keeps_at_most_one_index_entry() {
        let m = BgpMetrics::with_registry(Registry::new());
        let vals = ["10.0.0.1", "idle", "connect"];
        for _ in 0..1000 {
            m.0.state_transitions.with_label_values(&vals).inc();
            m.0.state_transitions.remove_label_values(&vals).unwrap();
        }
        assert_eq!(m.0.state_transitions.index_len("10.0.0.1"), 0);
        m.0.state_transitions.with_label_values(&vals).inc();
        assert_eq!(m.0.state_transitions.index_len("10.0.0.1"), 1);
    }

    /// The peer manager reaps the import direction while the RIB actor reaps
    /// the export direction of the same peer. Selecting one direction must
    /// leave the other's index entry in place so neither reap restores the
    /// other's removed series.
    #[test]
    fn direction_reaps_of_one_peer_do_not_restore_each_other() {
        let m = BgpMetrics::with_registry(Registry::new());
        let peer = "10.0.0.1";
        m.record_policy_routes(peer, "ingress-filter", "import", "permit");
        m.record_policy_routes(peer, "egress-filter", "export", "permit");
        // The peer manager selects import; the RIB actor's export reap runs
        // before the import removal, then the import removal runs.
        let import = m.0.policy_routes.take_where(peer, "direction", "import");
        m.0.policy_routes
            .reap_peer_where(peer, "direction", "export");
        m.0.policy_routes.reap_entries(&import);
        assert_eq!(
            m.0.policy_routes.index_len(peer),
            0,
            "neither direction may stay in the index"
        );
        assert!(
            series_for_peer(&m, peer).is_empty(),
            "neither direction may stay in the scrape: {:?}",
            series_for_peer(&m, peer)
        );
    }

    /// Re-adding a reaped peer starts its counters at zero and gathers
    /// again.
    #[test]
    fn reaped_peer_series_restarts_at_zero_and_gathers_again() {
        let m = BgpMetrics::with_registry(Registry::new());
        let peer = "10.0.0.1";
        m.record_message_sent(peer, "update");
        m.record_message_sent(peer, "update");
        m.reap_peer_series(peer);
        assert!(
            !gather_text(&m).contains("bgp_messages_sent_total{"),
            "the reaped series is gone from the scrape"
        );
        m.record_message_sent(peer, "update");
        assert_eq!(
            m.0.messages_sent.with_label_values(&[peer, "update"]).get(),
            1
        );
        assert!(gather_text(&m).contains("bgp_messages_sent_total{"));
    }

    /// Retiring every policy series of one peer reads each indexed child once
    /// under the index lock, not once per retired identity.
    #[test]
    fn policy_routes_batch_reap_reads_each_child_once() {
        let _reap_guard = POLICY_ROUTES_REAP_TEST_LOCK.lock().unwrap();
        let reads = |identities: usize| {
            let m = BgpMetrics::with_registry(Registry::new());
            for n in 0..identities {
                m.record_policy_routes("10.0.0.2", &format!("old-{n}"), "import", "deny");
            }
            let reachable = PolicyRoutesReachability::from([(
                ("10.0.0.2".to_string(), "import".to_string()),
                BTreeSet::new(),
            )]);
            INDEX_CHILD_READS.set(0);
            assert_eq!(m.reap_unreachable_policy_routes(&reachable), identities);
            assert_eq!(m.0.policy_routes.index_len("10.0.0.2"), 0);
            INDEX_CHILD_READS.get()
        };
        for identities in [32, 128] {
            assert!(
                reads(identities) <= identities,
                "retiring {identities} identities must read each child at most once"
            );
        }
    }

    /// Deleting one peer must not visit series that belong to other peers:
    /// the work is the same with 8 and with 32 peers present.
    #[test]
    fn reap_visits_no_more_series_as_the_fleet_grows() {
        fn visited(peers: usize) -> usize {
            let m = BgpMetrics::with_registry(Registry::new());
            for index in 0..peers {
                populate_all_peer_families(&m, &format!("10.0.{}.{}", index / 250, index % 250));
            }
            REAP_SERIES_VISITED.set(0);
            m.reap_peer_series("10.0.0.0");
            REAP_SERIES_VISITED.get()
        }
        let _reap_guard = POLICY_ROUTES_REAP_TEST_LOCK.lock().unwrap();
        assert_eq!(
            visited(8),
            visited(32),
            "one deletion must not scan the whole fleet's series"
        );
    }

    #[test]
    fn reap_peer_series_removes_every_peer_labeled_family() {
        let _reap_guard = POLICY_ROUTES_REAP_TEST_LOCK.lock().unwrap();
        let m = BgpMetrics::new();
        populate_all_peer_families(&m, "10.0.0.1");
        populate_all_peer_families(&m, "10.0.0.2");
        // 94 peer-labeled series; state transitions, EVPN discard types
        // and dynamic-neighbor retentions hold two each, while exact
        // state and down-reason vocabularies materialize six rows each.
        assert_eq!(series_for_peer(&m, "10.0.0.1").len(), 94);

        m.reap_peer_series("10.0.0.1");

        let leftovers = series_for_peer(&m, "10.0.0.1");
        assert!(
            leftovers.is_empty(),
            "peer-labeled families not reaped: {leftovers:?}"
        );
        // The other peer's series are untouched.
        assert_eq!(series_for_peer(&m, "10.0.0.2").len(), 94);
    }

    /// The sample lines of the families a [`RibPeerSeries`] writes.
    fn rib_peer_series_lines(m: &BgpMetrics) -> Vec<String> {
        gather_text(m)
            .lines()
            .filter(|line| {
                [
                    "bgp_rib_adj_out_prefixes{",
                    "bgp_outbound_prefix_usage{",
                    "bgp_outbound_prefix_blocking{",
                    "bgp_policy_routes_total{",
                    "bgp_peer_update_group{",
                    "bgp_rib_prefixes{",
                ]
                .iter()
                .any(|family| line.starts_with(family))
            })
            .map(str::to_owned)
            .collect()
    }

    /// A binding resolves its children again after every kind of removal of
    /// their series: the RIB's deletion reap, the peer manager's full reap,
    /// the session-down capacity reap, an unknown usage written through
    /// another binding of the label, an unknown usage republished with a
    /// limit (as a limited peer's capacity refresh does), an update-group
    /// removal, and a policy-route retirement. Each write after a removal
    /// shows in the scrape with its value. Red proofs: skipping the epoch
    /// comparison in `RibPeerSeries::bound` keeps the removed children, and
    /// the series stay absent; so does dropping the epoch advance of
    /// `set_outbound_prefix_capacity` or `remove_peer_update_group`.
    #[test]
    fn rib_peer_series_resolves_again_after_series_removal() {
        let _reap_guard = POLICY_ROUTES_REAP_TEST_LOCK.lock().unwrap();
        let m = BgpMetrics::new();
        let peer = "10.0.0.9";
        let series = m.rib_peer_series(peer.to_owned());
        let publish = |n: u8| {
            series.set_adj_rib_out_prefixes("ipv4_unicast", i64::from(n));
            series.set_outbound_prefix_usage([(
                "ipv4_unicast",
                usize::from(n),
                n.is_multiple_of(2),
            )]);
            series.set_peer_update_group(i64::from(n));
            series.set_rib_prefixes("ipv4_unicast", i64::from(n) + 100);
            series.record_policy_routes_by("export-v4", "export", "permit", 1);
        };
        let expect = |n: u8, policy: u64| {
            let blocking = u8::from(n.is_multiple_of(2));
            assert_eq!(
                rib_peer_series_lines(&m),
                [
                    format!(
                        r#"bgp_outbound_prefix_blocking{{family="ipv4_unicast",peer="{peer}"}} {blocking}"#
                    ),
                    format!(
                        r#"bgp_outbound_prefix_usage{{family="ipv4_unicast",peer="{peer}"}} {n}"#
                    ),
                    format!(r#"bgp_peer_update_group{{peer="{peer}"}} {n}"#),
                    format!(
                        r#"bgp_policy_routes_total{{action="permit",direction="export",peer="{peer}",policy="export-v4"}} {policy}"#
                    ),
                    format!(
                        r#"bgp_rib_adj_out_prefixes{{family="ipv4_unicast",peer="{peer}"}} {n}"#
                    ),
                    format!(
                        r#"bgp_rib_prefixes{{family="ipv4_unicast",peer="{peer}"}} {}"#,
                        u16::from(n) + 100
                    ),
                ]
            );
        };
        publish(3);
        expect(3, 1);

        m.reap_rib_peer_series(peer);
        assert_eq!(rib_peer_series_lines(&m), Vec::<String>::new());
        publish(4);
        expect(4, 1);

        m.reap_peer_series(peer);
        publish(5);
        expect(5, 1);

        m.reap_outbound_prefix_capacity(peer);
        publish(6);
        expect(6, 2);

        m.rib_peer_series(peer.to_owned())
            .set_outbound_prefix_usage([("ipv4_unicast", usize::MAX, false)]);
        publish(7);
        expect(7, 3);

        m.set_outbound_prefix_capacity(peer, "ipv4_unicast", usize::MAX, Some(10), false);
        publish(8);
        expect(8, 4);

        m.remove_peer_update_group(peer);
        publish(9);
        expect(9, 5);

        let retire_export = PolicyRoutesReachability::from([(
            (peer.to_owned(), "export".to_owned()),
            BTreeSet::new(),
        )]);
        assert_eq!(m.reap_unreachable_policy_routes(&retire_export), 1);
        publish(10);
        expect(10, 1);
    }

    /// The Loc-RIB unicast gauges and the actor work and turn histograms
    /// resolve each child once and then reuse it: repeated writes add no
    /// resolves, and the scrape matches the unbound vec writes. Red proof:
    /// resolving the child on every write adds a resolve per write.
    #[test]
    fn closed_set_rib_actor_series_resolve_once() {
        let m = BgpMetrics::new();
        let reference = BgpMetrics::new();
        let before = m.rib_series_resolves();
        for round in 1..=3_u8 {
            let count = i64::from(round) * 10;
            m.set_loc_rib_prefixes("ipv4_unicast", count);
            m.set_loc_rib_prefixes("ipv6_unicast", count + 1);
            m.observe_rib_actor_work(
                RibActorWorkUnit::RouteChunk,
                std::time::Duration::from_millis(u64::from(round)),
            );
            m.observe_rib_actor_turn(
                RibActorTurnKind::Routes,
                std::time::Duration::from_millis(2),
            );
            reference
                .0
                .rib_loc_prefixes
                .with_label_values(&["ipv4_unicast"])
                .set(count);
            reference
                .0
                .rib_loc_prefixes
                .with_label_values(&["ipv6_unicast"])
                .set(count + 1);
            reference
                .0
                .rib_actor_work_duration_seconds
                .with_label_values(&["route_chunk"])
                .observe(std::time::Duration::from_millis(u64::from(round)).as_secs_f64());
            reference
                .0
                .rib_actor_turn_duration_seconds
                .with_label_values(&[RibActorTurnKind::Routes.as_str()])
                .observe(std::time::Duration::from_millis(2).as_secs_f64());
        }
        assert_eq!(m.rib_series_resolves() - before, 4, "one resolve per child");
        let families = |m: &BgpMetrics| -> Vec<String> {
            gather_text(m)
                .lines()
                .filter(|line| {
                    line.starts_with("bgp_rib_loc_prefixes{")
                        || line.starts_with("bgp_rib_actor_work_duration_seconds")
                        || line.starts_with("bgp_rib_actor_turn_duration_seconds")
                })
                .map(str::to_owned)
                .collect()
        };
        assert_eq!(families(&m), families(&reference));
    }

    /// The `work_unit` label values are a compatibility surface: the enum
    /// exists so a typo cannot create an unseeded series, and this pins the
    /// emitted labels byte-for-byte and their coverage of every variant.
    #[test]
    fn rib_actor_work_unit_labels_are_the_pinned_strings() {
        const PINNED: [(&str, &str); 7] = [
            ("route_chunk", "RouteChunk"),
            ("distribute_flush", "DistributeFlush"),
            ("exact_export_retire", "ExactExportRetire"),
            ("attribute_gc", "AttributeGc"),
            ("flowspec_validation", "FlowspecValidation"),
            ("source_departure_input", "SourceDepartureInput"),
            ("source_departure_private", "SourceDeparturePrivate"),
        ];
        for (label, _) in PINNED {
            assert!(
                RIB_ACTOR_WORK_UNITS.contains(&label),
                "work-unit label {label} fell out of the seeded set"
            );
        }
        let all: Vec<&str> = RibActorWorkUnit::ALL
            .iter()
            .map(|unit| unit.as_str())
            .collect();
        assert_eq!(
            all,
            PINNED.map(|(label, _)| label),
            "every variant's as_str must be byte-identical to the pinned labels"
        );
    }

    #[test]
    fn rib_peer_series_usage_after_an_unknown_usage_in_one_call() {
        let m = BgpMetrics::new();
        let peer = "10.0.0.8";
        let series = m.rib_peer_series(peer.to_owned());
        series.set_outbound_prefix_usage([
            ("ipv4_unicast", 3, false),
            ("ipv4_unicast", usize::MAX, false),
            ("ipv4_unicast", 7, false),
        ]);
        let unbound = BgpMetrics::new();
        for usage in [3, usize::MAX, 7] {
            unbound.set_outbound_prefix_usage(peer, "ipv4_unicast", usage, false);
        }
        let lines = rib_peer_series_lines(&m);
        assert!(lines.contains(&format!(
            r#"bgp_outbound_prefix_usage{{family="ipv4_unicast",peer="{peer}"}} 7"#
        )));
        assert_eq!(lines, rib_peer_series_lines(&unbound));
    }

    fn publish_bound_and_unbound(bindings: &[RibPeerSeries], unbound: &BgpMetrics, round: u8) {
        for (index, binding) in (0u8..).zip(bindings) {
            let n = round * 10 + index;
            let peer = binding.label();
            binding.set_adj_rib_out_prefixes("ipv4_unicast", i64::from(n));
            binding.set_adj_rib_out_prefixes("l2vpn_evpn", i64::from(n + 1));
            binding.set_outbound_prefix_usage([("ipv6_unicast", usize::from(n), round % 2 == 1)]);
            binding.set_peer_update_group(i64::from(round));
            binding.set_rib_prefixes("ipv4_unicast", i64::from(n) + 5);
            binding.set_rib_prefixes("l2vpn_evpn", i64::from(n) + 6);
            binding.record_policy_routes_by("inline", "export", "deny", u64::from(n));
            unbound.set_adj_rib_out_prefixes(peer, "ipv4_unicast", i64::from(n));
            unbound.set_adj_rib_out_prefixes(peer, "l2vpn_evpn", i64::from(n + 1));
            unbound.set_outbound_prefix_usage(peer, "ipv6_unicast", usize::from(n), round % 2 == 1);
            unbound.set_peer_update_group(peer, i64::from(round));
            unbound.set_rib_prefixes(peer, "ipv4_unicast", i64::from(n) + 5);
            unbound.set_rib_prefixes(peer, "l2vpn_evpn", i64::from(n) + 6);
            unbound.record_policy_routes_by(peer, "inline", "export", "deny", u64::from(n));
        }
    }

    /// Bound writes scrape byte-identically to the unbound writers through a
    /// membership churn: one member departs (session-down and deletion
    /// reaps) and rejoins with a new binding, while another member's series
    /// are reaped under its live binding. Red proof: skipping the epoch
    /// comparison in `RibPeerSeries::bound` leaves the live member's series
    /// absent from the bound scrape.
    #[test]
    fn rib_peer_series_scrape_matches_the_unbound_writers_through_churn() {
        let _reap_guard = POLICY_ROUTES_REAP_TEST_LOCK.lock().unwrap();
        let bound = BgpMetrics::new();
        let unbound = BgpMetrics::new();
        let peers = ["10.0.0.1", "10.0.0.2", "fe80::1%eth0"];
        let mut bindings: Vec<_> = peers
            .iter()
            .map(|peer| bound.rib_peer_series((*peer).to_owned()))
            .collect();
        publish_bound_and_unbound(&bindings, &unbound, 1);
        assert_eq!(
            rib_peer_series_lines(&bound),
            rib_peer_series_lines(&unbound)
        );

        for m in [&bound, &unbound] {
            m.reap_outbound_prefix_capacity(peers[1]);
            m.reap_rib_peer_series(peers[1]);
            m.reap_peer_series(peers[0]);
        }
        let departed = rib_peer_series_lines(&bound);
        assert_eq!(departed, rib_peer_series_lines(&unbound));
        assert!(
            departed
                .iter()
                .all(|line| !line.contains(peers[0]) && !line.contains(peers[1]))
        );

        bindings[1] = bound.rib_peer_series(peers[1].to_owned());
        publish_bound_and_unbound(&bindings, &unbound, 2);
        let rejoined = rib_peer_series_lines(&bound);
        assert_eq!(rejoined.len(), 24, "{rejoined:#?}");
        assert_eq!(rejoined, rib_peer_series_lines(&unbound));
    }

    /// Load-bearing finite/unlimited proof: removing either finite gauge
    /// update, the saturating headroom calculation, or the unlimited removal
    /// leaves an exact value or absence assertion red.
    #[test]
    fn max_prefix_capacity_keeps_unlimited_distinct_from_zero() {
        let m = BgpMetrics::new();
        let peer = "10.0.0.1";

        m.set_max_prefix_capacity(peer, "aggregate", "accepted", 80, Some(100));
        m.set_max_prefix_blocking(peer, "aggregate", "accepted", true);
        m.set_max_prefix_capacity(peer, "ipv4_unicast", "accepted", 12, None);

        let text = gather_text(&m);
        assert!(text.contains(
            r#"bgp_max_prefix_usage{family="aggregate",peer="10.0.0.1",stage="accepted"} 80"#
        ));
        assert!(text.contains(
            r#"bgp_max_prefix_limit{family="aggregate",peer="10.0.0.1",stage="accepted"} 100"#
        ));
        assert!(text.contains(
            r#"bgp_max_prefix_headroom{family="aggregate",peer="10.0.0.1",stage="accepted"} 20"#
        ));
        assert!(text.contains(
            r#"bgp_max_prefix_usage{family="ipv4_unicast",peer="10.0.0.1",stage="accepted"} 12"#
        ));
        assert!(!text.contains(
            r#"bgp_max_prefix_limit{family="ipv4_unicast",peer="10.0.0.1",stage="accepted"}"#
        ));
        assert!(!text.contains(
            r#"bgp_max_prefix_headroom{family="ipv4_unicast",peer="10.0.0.1",stage="accepted"}"#
        ));

        m.set_max_prefix_capacity(peer, "aggregate", "accepted", 101, None);
        let text = gather_text(&m);
        assert!(text.contains(
            r#"bgp_max_prefix_usage{family="aggregate",peer="10.0.0.1",stage="accepted"} 101"#
        ));
        assert!(!text.contains(
            r#"bgp_max_prefix_limit{family="aggregate",peer="10.0.0.1",stage="accepted"}"#
        ));
        assert!(!text.contains(
            r#"bgp_max_prefix_headroom{family="aggregate",peer="10.0.0.1",stage="accepted"}"#
        ));
        assert!(!text.contains(
            r#"bgp_max_prefix_blocking{family="aggregate",peer="10.0.0.1",stage="accepted"}"#
        ));
    }

    /// The pre-policy unicast bounds keep the canonical family and move the
    /// policy stage into its own label, so they join RIB gauges on `family`.
    #[test]
    fn max_prefix_received_scope_splits_into_family_and_stage() {
        let m = BgpMetrics::new();
        let peer = "10.0.0.1";
        m.set_max_prefix_capacity(peer, "ipv6_unicast", "received", 7, Some(10));
        m.record_max_prefix_warning(peer, "ipv6_unicast", "received");
        m.set_max_prefix_capacity(peer, "l2vpn_evpn", "accepted", 3, Some(5));

        let text = gather_text(&m);
        for line in [
            r#"bgp_max_prefix_usage{family="ipv6_unicast",peer="10.0.0.1",stage="received"} 7"#,
            r#"bgp_max_prefix_headroom{family="ipv6_unicast",peer="10.0.0.1",stage="received"} 3"#,
            r#"bgp_max_prefix_warning_total{family="ipv6_unicast",peer="10.0.0.1",stage="received"} 1"#,
            r#"bgp_max_prefix_limit{family="l2vpn_evpn",peer="10.0.0.1",stage="accepted"} 5"#,
        ] {
            assert!(text.contains(line), "missing {line}");
        }
        assert!(!text.contains("_received\""));

        m.remove_max_prefix_capacity(peer, "ipv6_unicast", "received");
        assert!(!gather_text(&m).contains(r#"bgp_max_prefix_usage{family="ipv6_unicast""#));
    }

    /// Load-bearing session-reap proof: replacing the narrow reap with a zero
    /// write leaves live capacity series, while using the broad peer reap also
    /// deletes the durable exceed counter; either mutation makes this red.
    #[test]
    fn max_prefix_capacity_reap_spares_peer_history() {
        let m = BgpMetrics::new();
        let peer = "10.0.0.1";
        m.set_max_prefix_capacity(peer, "aggregate", "accepted", 80, Some(100));
        m.sync_max_prefix_exceeded_bounds(
            peer,
            [("aggregate", "accepted"), ("ipv6_unicast", "received")],
        );
        m.record_max_prefix_exceeded(peer, "aggregate", "accepted");

        m.reap_max_prefix_capacity(peer);

        let text = gather_text(&m);
        assert!(!text.contains("bgp_max_prefix_usage"));
        assert!(!text.contains("bgp_max_prefix_limit"));
        assert!(!text.contains("bgp_max_prefix_headroom"));
        assert!(text.contains(
            r#"bgp_max_prefix_exceeded_total{family="aggregate",peer="10.0.0.1",stage="accepted"} 1"#
        ));
        assert!(text.contains(
            r#"bgp_max_prefix_exceeded_total{family="ipv6_unicast",peer="10.0.0.1",stage="received"} 0"#
        ));
    }

    /// ADR-0113: a family that becomes unlimited must DROP its numeric
    /// series, and teardown must reap the gauges while the blocked-attempt
    /// counter survives as peer history.
    ///
    /// Load-bearing break: writing 0 instead of removing leaves a finite
    /// maximum of zero in the exposition, which reads as "advertise nothing".
    #[test]
    fn outbound_prefix_capacity_drops_numeric_series_when_a_family_goes_unlimited() {
        let m = BgpMetrics::new();
        let peer = "10.0.0.1";
        m.set_outbound_prefix_capacity(peer, "ipv4_unicast", 5, Some(8), true);
        m.record_outbound_prefix_blocked(peer, "ipv4_unicast", 3);
        let text = gather_text(&m);
        assert!(
            text.contains(r#"bgp_outbound_prefix_limit{family="ipv4_unicast",peer="10.0.0.1"} 8"#)
        );
        assert!(
            text.contains(
                r#"bgp_outbound_prefix_headroom{family="ipv4_unicast",peer="10.0.0.1"} 3"#
            )
        );
        assert!(
            text.contains(
                r#"bgp_outbound_prefix_blocking{family="ipv4_unicast",peer="10.0.0.1"} 1"#
            )
        );

        m.set_outbound_prefix_capacity(peer, "ipv4_unicast", 9, None, false);
        let text = gather_text(&m);
        assert!(!text.contains("bgp_outbound_prefix_limit{"));
        assert!(!text.contains("bgp_outbound_prefix_headroom{"));
        assert!(
            text.contains(r#"bgp_outbound_prefix_usage{family="ipv4_unicast",peer="10.0.0.1"} 9"#)
        );

        m.set_outbound_prefix_capacity("10.0.0.2", "ipv6_unicast", 4, Some(8), false);
        REAP_SERIES_VISITED.set(0);
        m.reap_outbound_prefix_capacity(peer);
        assert_eq!(
            REAP_SERIES_VISITED.get(),
            0,
            "reaping one peer must not scan other peers' series"
        );
        let text = gather_text(&m);
        assert!(
            text.contains(r#"bgp_outbound_prefix_usage{family="ipv6_unicast",peer="10.0.0.2"} 4"#)
        );
        m.reap_outbound_prefix_capacity("10.0.0.2");
        let text = gather_text(&m);
        assert!(!text.contains("bgp_outbound_prefix_usage{"));
        assert!(!text.contains("bgp_outbound_prefix_limit{"));
        assert!(!text.contains("bgp_outbound_prefix_blocking{"));
        assert!(text.contains(
            r#"bgp_outbound_prefix_blocked_total{family="ipv4_unicast",peer="10.0.0.1"} 3"#
        ));
    }

    #[test]
    fn outbound_prefix_unknown_capacity_omits_numeric_usage_and_recovers() {
        let m = BgpMetrics::new();
        let peer = "10.0.0.1";
        m.set_outbound_prefix_capacity(peer, "ipv4_unicast", 1, Some(2), true);
        m.set_outbound_prefix_capacity(peer, "ipv4_unicast", usize::MAX, Some(2), true);
        let text = gather_text(&m);
        assert!(!text.contains("bgp_outbound_prefix_usage{"));
        assert!(!text.contains("bgp_outbound_prefix_headroom{"));
        assert!(
            text.contains(r#"bgp_outbound_prefix_limit{family="ipv4_unicast",peer="10.0.0.1"} 2"#)
        );
        assert!(
            text.contains(
                r#"bgp_outbound_prefix_blocking{family="ipv4_unicast",peer="10.0.0.1"} 1"#
            )
        );
        m.set_outbound_prefix_capacity(peer, "ipv4_unicast", 1, Some(2), false);
        let text = gather_text(&m);
        assert!(
            text.contains(r#"bgp_outbound_prefix_usage{family="ipv4_unicast",peer="10.0.0.1"} 1"#)
        );
        assert!(
            text.contains(
                r#"bgp_outbound_prefix_headroom{family="ipv4_unicast",peer="10.0.0.1"} 1"#
            )
        );
        m.set_outbound_prefix_capacity(peer, "ipv4_unicast", usize::MAX, None, false);
        let text = gather_text(&m);
        assert!(!text.contains("bgp_outbound_prefix_usage{"));
        assert!(!text.contains("bgp_outbound_prefix_limit{"));
        assert!(!text.contains("bgp_outbound_prefix_headroom{"));
        m.set_outbound_prefix_usage(peer, "ipv4_unicast", 2, false);
        assert!(
            gather_text(&m)
                .contains(r#"bgp_outbound_prefix_usage{family="ipv4_unicast",peer="10.0.0.1"} 2"#)
        );
        m.set_outbound_prefix_usage(peer, "ipv4_unicast", usize::MAX, false);
        assert!(!gather_text(&m).contains("bgp_outbound_prefix_usage{"));
    }

    #[test]
    fn reap_bfd_series_preserves_bgp_history_and_other_peers() {
        let m = BgpMetrics::new();
        populate_all_peer_families(&m, "10.0.0.1");
        m.record_bfd_state("10.0.0.2", true, false);
        let without_bfd = |text: String| {
            text.lines()
                .filter(|line| line.contains("peer=") && !line.contains("bfd_session_"))
                .map(str::to_owned)
                .collect::<Vec<_>>()
        };
        let before = without_bfd(gather_text(&m));
        m.reap_bfd_series("10.0.0.1");
        m.reap_bfd_series("10.0.0.1"); // Idempotent after removal.
        let text = gather_text(&m);
        assert!(!text.contains(r#"bfd_session_up{peer="10.0.0.1"}"#));
        assert!(!text.contains(r#"bfd_session_flaps_total{peer="10.0.0.1"}"#));
        assert!(text.contains(r#"bfd_session_up{peer="10.0.0.2"} 1"#));
        assert_eq!(without_bfd(text), before);
        m.record_bfd_state("10.0.0.1", true, false);
        assert!(gather_text(&m).contains(r#"bfd_session_up{peer="10.0.0.1"} 1"#));
    }

    #[test]
    fn reap_peer_series_spares_other_peers_and_global_counters() {
        let m = BgpMetrics::new();
        // One gauge family, one counter family, one multi-label family,
        // for two peers each.
        m.set_gr_active("10.0.0.1", true);
        m.set_gr_active("10.0.0.2", true);
        m.record_max_prefix_exceeded("10.0.0.1", "aggregate", "accepted");
        m.record_max_prefix_exceeded("10.0.0.2", "aggregate", "accepted");
        m.record_state_transition("10.0.0.1", "idle", "connect");
        m.record_state_transition("10.0.0.1", "open_confirm", "established");
        m.record_state_transition("10.0.0.2", "idle", "connect");
        // Process-global counters must be untouched.
        m.record_fib_route_installed();

        m.reap_peer_series("10.0.0.1");

        let text = gather_text(&m);
        assert!(
            !text.contains("10.0.0.1"),
            "reaped peer still present in exposition:\n{text}"
        );
        assert!(text.contains(r#"bgp_gr_active_peers{peer="10.0.0.2"} 1"#));
        assert!(text.contains(
            r#"bgp_max_prefix_exceeded_total{family="aggregate",peer="10.0.0.2",stage="accepted"} 1"#
        ));
        assert!(text.contains(r#"peer="10.0.0.2""#));
        assert!(text.contains("bgp_fib_routes_installed_total 1"));
    }

    #[test]
    fn reap_peer_series_removes_all_label_combinations_for_peer() {
        let m = BgpMetrics::new();
        // Multi-label family with several combinations per peer.
        m.record_message_sent("10.0.0.1", "open");
        m.record_message_sent("10.0.0.1", "keepalive");
        m.record_message_sent("10.0.0.1", "update");
        m.record_message_sent("10.0.0.2", "keepalive");

        m.reap_peer_series("10.0.0.1");

        let family = m
            .registry()
            .gather()
            .into_iter()
            .find(|f| f.name() == "bgp_messages_sent_total")
            .expect("family present");
        assert_eq!(family.get_metric().len(), 1);
        assert!(
            family.get_metric()[0]
                .get_label()
                .iter()
                .any(|l| l.name() == "peer" && l.value() == "10.0.0.2")
        );
    }

    #[test]
    fn orf_capacity_counter_has_bounded_family_labels_and_is_reaped() {
        let m = BgpMetrics::new();
        m.record_orf_capacity_rejection("10.0.0.1", "ipv4_unicast");
        m.record_orf_capacity_rejection("10.0.0.1", "ipv6_unicast");
        m.record_orf_capacity_rejection("10.0.0.2", "ipv4_unicast");
        assert!(gather_text(&m).contains(
            "bgp_orf_capacity_rejections_total{family=\"ipv6_unicast\",peer=\"10.0.0.1\"} 1"
        ));
        m.reap_peer_series("10.0.0.1");
        let text = gather_text(&m);
        assert!(!text.contains("10.0.0.1"));
        assert!(text.contains(
            "bgp_orf_capacity_rejections_total{family=\"ipv4_unicast\",peer=\"10.0.0.2\"} 1"
        ));
    }

    #[test]
    fn reap_peer_series_without_series_is_noop() {
        let m = BgpMetrics::new();
        // Nothing recorded at all — must not panic.
        m.reap_peer_series("192.0.2.99");
        // Series exist, but none for the reaped peer.
        m.record_state_transition("10.0.0.1", "idle", "connect");
        m.reap_peer_series("192.0.2.99");
        assert_eq!(
            m.0.state_transitions
                .with_label_values(&["10.0.0.1", "idle", "connect"])
                .get(),
            1
        );
        // Reaping the same peer twice is also a no-op.
        m.reap_peer_series("10.0.0.1");
        m.reap_peer_series("10.0.0.1");
        let text = gather_text(&m);
        assert!(!text.contains("10.0.0.1"));
    }

    #[test]
    fn writer_bytes_total_follows_each_peers_published_change() {
        let m = BgpMetrics::new();
        let first = m.outbound_writer_bytes_gauges("10.0.0.1");
        first.add(5);
        m.outbound_writer_bytes_gauges("10.0.0.2").add(7);
        first.add(-3);
        assert_eq!(m.peer_outbound_writer_bytes("10.0.0.1"), 2);
        assert_eq!(m.peer_outbound_writer_bytes("10.0.0.2"), 7);
        assert_eq!(m.outbound_writer_bytes(), 9);
        m.set_rib_outbound_credit(11, 16, 2);
        assert_eq!(m.rib_outbound_credit_rows(), 11);
        assert_eq!(m.rib_outbound_operations_live(), 2);
        m.initialize_outbound_commit_refusal_series("10.0.0.1");
        let text = gather_text(&m);
        assert!(
            text.lines()
                .any(|line| line == "bgp_rib_outbound_credit_units 16")
        );
        for reason in crate::reason_labels::OutboundCommitRefusal::ALL {
            let series = format!(
                "bgp_outbound_commit_refusals_total{{peer=\"10.0.0.1\",reason=\"{}\"}} 0",
                reason.as_str()
            );
            assert!(text.contains(&series), "missing {series}");
        }
    }

    #[test]
    fn bmp_replay_attempts_counter() {
        let m = BgpMetrics::new();
        m.record_bmp_replay_attempt("127.0.0.1:5000");
        m.record_bmp_replay_attempt("127.0.0.1:5000");
        m.record_bmp_replay_attempt("127.0.0.1:5001");

        let a =
            m.0.bmp_replay_attempts
                .with_label_values(&["127.0.0.1:5000"])
                .get();
        assert_eq!(a, 2);

        let b =
            m.0.bmp_replay_attempts
                .with_label_values(&["127.0.0.1:5001"])
                .get();
        assert_eq!(b, 1);
    }

    #[cfg(feature = "jemalloc")]
    #[test]
    fn jemalloc_gauges_registered_and_scrapable() {
        let m = BgpMetrics::new();
        let text = gather_text(&m);
        for name in [
            "jemalloc_allocated_bytes",
            "jemalloc_active_bytes",
            "jemalloc_resident_bytes",
            "jemalloc_mapped_bytes",
        ] {
            assert!(text.contains(name), "{name} missing from scrape:\n{text}");
        }
    }

    // ── `peer` label-format invariant ──────────────────────────────
    //
    // Metric labels are a public API. A `peer` label emitted in two
    // formats splits `sum by (peer)` into two series per peer and makes
    // every `by (peer)` join across the two groups return empty —
    // silently, because Prometheus raises no error for a join that
    // matches nothing. These tests pin the one canonical format across
    // the whole peer-labeled surface rather than spot-checking it.

    /// Names of every gathered family carrying at least one `peer`
    /// label, sorted and deduplicated.
    fn peer_labeled_families(m: &BgpMetrics) -> Vec<String> {
        let mut names: Vec<String> = m
            .registry()
            .gather()
            .into_iter()
            .filter(|family| {
                family
                    .get_metric()
                    .iter()
                    .any(|metric| metric.get_label().iter().any(|l| l.name() == "peer"))
            })
            .map(|family| family.name().to_owned())
            .collect();
        names.sort();
        names.dedup();
        names
    }

    /// The complete `peer`-labeled surface, as emitted by
    /// `populate_all_peer_families`.
    ///
    /// Adding a `peer`-labeled family means adding it here, to
    /// `populate_all_peer_families`, and to
    /// [`BgpMetrics::reap_peer_series`] — the three are cross-checked
    /// by the tests below.
    // A family declared but never recorded is invisible to
    // `gather()`, so no runtime check can catch one that is added and
    // left unpopulated; this list plus the struct doc comment is the
    // practical ceiling. The metric-consumer check refuses a raw vec
    // with a peer label.
    const PEER_LABELED_FAMILIES: [&str; 81] = [
        "bfd_session_flaps_total",
        "bfd_session_up",
        "bgp_add_path_receive_limit_attempts_total",
        "bgp_as_path_loop_detected_total",
        "bgp_bgpls_nlri_discarded_total",
        "bgp_dynamic_neighbor_retained_until_timestamp_seconds",
        "bgp_evpn_nlri_discarded_by_type_total",
        "bgp_evpn_nlri_discarded_total",
        "bgp_exact_export_rejections_total",
        "bgp_export_family_suppressed_total",
        "bgp_fsm_stale_timer_events_total",
        "bgp_gr_active_peers",
        "bgp_gr_eor_grace_released_total",
        "bgp_gr_stale_routes",
        "bgp_gr_timer_expired_total",
        "bgp_hold_timer_rearmed_pending_input_total",
        "bgp_import_explain_cache_evictions_total",
        "bgp_import_retained_routes",
        "bgp_inbound_rib_backpressure_total",
        "bgp_max_prefix_blocked_total",
        "bgp_max_prefix_blocking",
        "bgp_max_prefix_exceeded_total",
        "bgp_max_prefix_headroom",
        "bgp_max_prefix_latched",
        "bgp_max_prefix_limit",
        "bgp_max_prefix_usage",
        "bgp_max_prefix_warning_total",
        "bgp_messages_received_total",
        "bgp_messages_sent_total",
        "bgp_next_hop_ownership_blocked_total",
        "bgp_notifications_received_total",
        "bgp_notifications_sent_total",
        "bgp_orf_capacity_rejections_total",
        "bgp_otc_routes_blocked_total",
        "bgp_outbound_commit_refusals_total",
        "bgp_outbound_eor_deferrals_total",
        "bgp_outbound_prefix_blocked_total",
        "bgp_outbound_prefix_blocking",
        "bgp_outbound_prefix_headroom",
        "bgp_outbound_prefix_limit",
        "bgp_outbound_prefix_usage",
        "bgp_outbound_route_drops_total",
        "bgp_path_attribute_discarded_total",
        "bgp_peer_admin_enabled",
        "bgp_peer_info",
        "bgp_peer_outbound_queue_depth",
        "bgp_peer_outbound_writer_bytes",
        "bgp_peer_session_established",
        "bgp_peer_session_state",
        "bgp_peer_slow",
        "bgp_peer_update_group",
        "bgp_policy_routes_total",
        "bgp_rejected_route_retention_evictions_total",
        "bgp_rejected_routes_retained",
        "bgp_rfc8212_missing_export_policy",
        "bgp_rfc8212_missing_import_policy",
        "bgp_rib_adj_out_prefixes",
        "bgp_rib_outbound_registration_failover_total",
        "bgp_rib_outbound_registration_replaced_total",
        "bgp_rib_prefixes",
        "bgp_rib_stale_peer_down_ignored_total",
        "bgp_rib_stale_session_message_ignored_total",
        "bgp_role_mismatch_total",
        "bgp_route_refresh_in_progress",
        "bgp_route_refresh_stale_entries",
        "bgp_rr_loop_detected_total",
        "bgp_send_hold_expirations_total",
        "bgp_session_crash_latched",
        "bgp_session_down_total",
        "bgp_session_established_total",
        "bgp_session_flaps_total",
        "bgp_session_state_transitions_total",
        "bgp_session_task_crashes_total",
        "bgp_unnumbered_address_changes_total",
        "bgp_unnumbered_peer_address_info",
        "bgp_unnumbered_ra_conflicts_total",
        "bgp_update_malformed_causes_total",
        "bgp_update_malformed_total",
        "bgp_vpn_flowspec_nlri_discarded_total",
        "bmp_source_drops_total",
        "bmp_stream_diverged",
    ];

    #[test]
    fn peer_labeled_family_surface_matches_the_pinned_list() {
        let m = BgpMetrics::with_registry(Registry::new());
        populate_all_peer_families(&m, &peer_label(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))));

        // Names, not just a count: the format assertion below is only
        // as good as the set of families it walks, so pin that set.
        assert_eq!(
            peer_labeled_families(&m),
            PEER_LABELED_FAMILIES,
            "peer-labeled family surface drifted from the pinned list"
        );
    }

    #[test]
    fn every_peer_labeled_series_uses_the_canonical_bare_address() {
        let m = BgpMetrics::with_registry(Registry::new());
        for addr in [
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            IpAddr::V6("2001:db8::1".parse().unwrap()),
        ] {
            populate_all_peer_families(&m, &peer_label(addr));
        }

        assert_eq!(
            non_canonical_peer_labels(m.registry()),
            Vec::<(String, String)>::new(),
            "every peer label must be the bare address form built by peer_label()"
        );
    }

    /// An interface-only neighbor's `interface:<name>` value is canonical
    /// in every family; an empty name or another prefix is not.
    #[test]
    fn interface_only_peer_labels_are_canonical() {
        let m = BgpMetrics::with_registry(Registry::new());
        let swp1 = interface_peer_label("swp1");
        assert_eq!(swp1, "interface:swp1");
        populate_all_peer_families(&m, &swp1);
        assert_eq!(non_canonical_peer_labels(m.registry()), Vec::new());
        // Mutation-red: accepting any prefix lets a malformed value through.
        m.record_unnumbered_ra_conflicts("interface:", 1);
        m.record_unnumbered_ra_conflicts("iface:swp1", 1);
        assert_eq!(
            non_canonical_peer_labels(m.registry()),
            [
                (
                    "bgp_unnumbered_ra_conflicts_total".to_owned(),
                    "iface:swp1".to_owned()
                ),
                (
                    "bgp_unnumbered_ra_conflicts_total".to_owned(),
                    "interface:".to_owned()
                ),
            ]
        );
    }

    /// One address series per interface-only neighbor: a new address
    /// replaces the previous one, and `None` removes it.
    #[test]
    fn unnumbered_peer_address_series_follows_the_binding() {
        let m = BgpMetrics::with_registry(Registry::new());
        let swp1 = interface_peer_label("swp1");
        m.set_unnumbered_peer_address(&swp1, "swp1", None, Some("fe80::2"));
        m.set_unnumbered_peer_address(&swp1, "swp1", Some("fe80::2"), Some("fe80::3"));
        let text = gather_text(&m);
        assert!(!text.contains(r#"address="fe80::2""#), "{text}");
        assert!(
            text.contains(r#"bgp_unnumbered_peer_address_info{address="fe80::3",interface="swp1",peer="interface:swp1"} 1"#),
            "{text}"
        );
        m.set_unnumbered_peer_address(&swp1, "swp1", Some("fe80::3"), None);
        assert!(!gather_text(&m).contains("bgp_unnumbered_peer_address_info{"));
    }

    /// Every distinct `peer` label value across the registry.
    fn peer_label_values(m: &BgpMetrics) -> BTreeSet<String> {
        m.registry()
            .gather()
            .iter()
            .flat_map(|family| family.get_metric().iter())
            .flat_map(|metric| metric.get_label().iter())
            .filter(|label| label.name() == "peer")
            .map(|label| label.value().to_owned())
            .collect()
    }

    /// Two neighbors on one link-local address, each emitting under its own
    /// scoped value, keep separate series in every peer-labeled family:
    /// message totals stay per neighbor, and deleting one reaps only its
    /// series. Nothing maps a bare address to a scoped value, so neither
    /// can take over the other's series.
    #[test]
    fn same_address_neighbors_keep_separate_series_in_every_family() {
        let _reap_guard = POLICY_ROUTES_REAP_TEST_LOCK.lock().unwrap();
        let m = BgpMetrics::with_registry(Registry::new());
        let address: IpAddr = "fe80::1".parse().unwrap();
        let eth0 = scoped_peer_label(address, Some("eth0"), None);
        let eth1 = scoped_peer_label(address, Some("eth1"), None);
        assert_eq!(
            (eth0.as_str(), eth1.as_str()),
            ("fe80::1%eth0", "fe80::1%eth1")
        );
        populate_all_peer_families(&m, &eth0);
        populate_all_peer_families(&m, &eth1);
        m.record_message_sent(&eth1, "update");

        assert_eq!(peer_labeled_families(&m), PEER_LABELED_FAMILIES);
        assert_eq!(
            peer_label_values(&m),
            BTreeSet::from([eth0.clone(), eth1.clone()]),
        );
        assert_eq!(
            non_canonical_peer_labels(m.registry()),
            Vec::<(String, String)>::new()
        );
        assert_eq!(m.peer_message_totals(&eth0), (1, 1));
        assert_eq!(m.peer_message_totals(&eth1), (1, 2));

        m.reap_peer_series(&eth0);
        assert_eq!(peer_label_values(&m), BTreeSet::from([eth1.clone()]));
        assert_eq!(m.peer_message_totals(&eth1), (1, 2));
    }

    /// Numbered neighbors keep the bare address.
    #[test]
    fn scoped_peer_label_is_bare_without_an_interface() {
        let numbered: IpAddr = "2001:db8::1".parse().unwrap();
        assert_eq!(
            scoped_peer_label(numbered, None, None),
            peer_label(numbered)
        );
    }

    #[test]
    fn a_vrf_neighbor_has_its_own_canonical_label() {
        let m = BgpMetrics::with_registry(Registry::new());
        let numbered = scoped_peer_label("192.0.2.1".parse().unwrap(), None, Some("blue"));
        let scoped = scoped_peer_label("fe80::1".parse().unwrap(), Some("eth0"), Some("blue"));
        assert_eq!(numbered, "vrf=blue/192.0.2.1");
        assert_eq!(scoped, "vrf=blue/fe80::1%eth0");
        for peer in [numbered.as_str(), scoped.as_str()] {
            m.record_message_sent(peer, "keepalive");
        }
        assert_eq!(non_canonical_peer_labels(m.registry()), []);
        for peer in ["vrf=/192.0.2.1", "vrf=blue", "vrf=blue/192.0.2.1:179"] {
            m.record_message_sent(peer, "keepalive");
        }
        assert_eq!(non_canonical_peer_labels(m.registry()).len(), 3);
    }

    #[test]
    fn non_canonical_peer_labels_accepts_only_scoped_link_local_values() {
        let m = BgpMetrics::with_registry(Registry::new());
        for peer in [
            "fe80::1%eth0",
            "fe80::1%",
            "2001:db8::1%eth0",
            "192.0.2.1%eth0",
        ] {
            m.record_message_sent(peer, "keepalive");
        }
        assert_eq!(
            non_canonical_peer_labels(m.registry()),
            ["192.0.2.1%eth0", "2001:db8::1%eth0", "fe80::1%"]
                .map(|peer| ("bgp_messages_sent_total".to_owned(), peer.to_owned()))
                .to_vec()
        );
    }

    #[test]
    fn non_canonical_peer_labels_rejects_the_transport_endpoint_form() {
        // Negative control: the checker is worth nothing unless it
        // fails on the `addr:port` format this normalization retired.
        let m = BgpMetrics::with_registry(Registry::new());
        m.record_message_sent("192.0.2.1:179", "update");
        m.set_rib_prefixes("[2001:db8::1]:179", "all", 1);
        m.set_rib_prefixes("192.0.2.1", "all", 1);

        assert_eq!(
            non_canonical_peer_labels(m.registry()),
            vec![
                (
                    "bgp_messages_sent_total".to_owned(),
                    "192.0.2.1:179".to_owned()
                ),
                (
                    "bgp_rib_prefixes".to_owned(),
                    "[2001:db8::1]:179".to_owned()
                ),
            ]
        );
    }
    #[test]
    fn common_recovery_metrics_use_exact_bounded_causes_and_charges() {
        use crate::reason_labels::UpdateGroupRecoveryFallbackCause;
        let metrics = BgpMetrics::new();
        metrics.set_update_group_recovery_entries(3);
        metrics.set_update_group_recovery_bytes(128);
        metrics.set_update_group_recovery_peak_bytes(256);
        metrics
            .record_update_group_recovery_fallback(UpdateGroupRecoveryFallbackCause::MissingProof);
        let families = metrics.registry().gather();
        for (name, expected) in [
            ("bgp_update_group_recovery_entries", 3.0),
            ("bgp_update_group_recovery_bytes", 128.0),
            ("bgp_update_group_recovery_peak_bytes", 256.0),
        ] {
            let family = families
                .iter()
                .find(|family| family.name() == name)
                .unwrap();
            assert_eq!(family.get_metric().len(), 1);
            assert_eq!(family.get_metric()[0].get_label(), []);
            assert_eq!(family.get_metric()[0].get_gauge().get_value(), expected);
        }
        let family = families
            .iter()
            .find(|family| family.name() == "bgp_update_group_recovery_fallback_total")
            .unwrap();
        assert_eq!(
            family.get_metric().len(),
            UpdateGroupRecoveryFallbackCause::ALL.len()
        );
        for cause in UpdateGroupRecoveryFallbackCause::ALL {
            let metric = family
                .get_metric()
                .iter()
                .find(|metric| metric.get_label()[0].value() == cause.as_str())
                .unwrap();
            assert_eq!(metric.get_label().len(), 1);
            assert_eq!(metric.get_label()[0].name(), "cause");
            let expected = if cause == UpdateGroupRecoveryFallbackCause::MissingProof {
                1.0
            } else {
                0.0
            };
            assert_eq!(metric.get_counter().get_value(), expected);
        }
    }

    #[test]
    fn inbound_overtake_counter_exports_every_seam() {
        let metrics = BgpMetrics::new();
        metrics.record_rib_inbound_overtake(RibInboundOvertakeSeam::Departure);
        let families = metrics.registry().gather();
        let family = families
            .iter()
            .find(|family| family.name() == "bgp_rib_inbound_overtake_total")
            .unwrap();
        assert_eq!(family.get_metric().len(), RibInboundOvertakeSeam::ALL.len());
        for metric in family.get_metric() {
            let seam = metric.get_label()[0].value();
            assert_eq!(
                metric.get_counter().get_value(),
                f64::from(u8::from(seam == "departure"))
            );
        }
    }

    #[test]
    fn paced_fallback_counter_exports_every_job_and_cause() {
        use crate::reason_labels::{PacedFallbackCause, PacedJob};
        let metrics = BgpMetrics::new();
        metrics.record_rib_paced_fallback(PacedJob::InitialReplay, PacedFallbackCause::Lag);
        metrics.record_rib_paced_fallback(PacedJob::ReleaseSelection, PacedFallbackCause::Lag);
        let families = metrics.registry().gather();
        let family = families
            .iter()
            .find(|family| family.name() == "bgp_rib_paced_fallback_total")
            .unwrap();
        assert_eq!(
            family.get_metric().len(),
            PacedJob::ALL.len() * PacedFallbackCause::ALL.len()
        );
        for metric in family.get_metric() {
            let labels = metric.get_label();
            assert_eq!(labels.len(), 2);
            assert_eq!(labels[0].name(), "cause");
            assert_eq!(labels[1].name(), "job");
            let hit = labels[0].value() == "lag"
                && matches!(labels[1].value(), "initial_replay" | "release_selection");
            assert_eq!(metric.get_counter().get_value(), f64::from(u8::from(hit)));
        }
    }

    #[test]
    fn legacy_owing_fallback_sums_only_cursor_handoffs() {
        use crate::reason_labels::{PacedFallbackCause as Cause, PacedJob as Job};
        let metrics = BgpMetrics::new();
        let value = || {
            metrics
                .registry()
                .gather()
                .into_iter()
                .find(|family| family.name() == "bgp_rib_outbound_owing_fallback_total")
                .unwrap()
                .get_metric()[0]
                .get_counter()
                .get_value()
        };
        assert_eq!(value(), 0.0);
        for (job, cause) in [
            (Job::OwedRows, Cause::OutboundCredit),
            (Job::ReleaseFanout, Cause::OwedRowCap),
            (Job::SourceDeparture, Cause::OwedRowCap),
        ] {
            metrics.record_rib_paced_fallback(job, cause);
        }
        metrics.record_rib_paced_fallback(Job::ReleaseFanout, Cause::OutboundCredit);
        metrics.record_rib_paced_fallback(Job::CleanTransition, Cause::GroupChanged);
        assert_eq!(value(), 3.0);
    }

    #[test]
    fn recovery_limits_and_dirty_peers_export_set_values() {
        let metrics = BgpMetrics::new();
        metrics.set_update_group_recovery_limit_bytes(64, 512);
        metrics.set_rib_outbound_dirty_peers(3);
        metrics.set_rib_outbound_dirty_oldest_seconds(42);
        metrics.set_rib_outbound_registration_pending(2, 301);
        let text = gather_text(&metrics);
        for series in [
            "bgp_update_group_recovery_limit_bytes{scope=\"peer\"} 64",
            "bgp_update_group_recovery_limit_bytes{scope=\"daemon\"} 512",
            "bgp_rib_outbound_dirty_peers 3",
            "bgp_rib_outbound_dirty_oldest_seconds 42",
            "bgp_rib_outbound_registration_pending_peers 2",
            "bgp_rib_outbound_registration_pending_oldest_seconds 301",
        ] {
            assert!(text.lines().any(|line| line == series), "missing {series}");
        }
    }

    #[test]
    fn zero_bulk_policy_route_records_create_no_series() {
        let metrics = BgpMetrics::new();
        metrics.record_policy_routes_by("10.0.0.1", "inline", "import", "permit", 0);
        assert!(!gather_text(&metrics).contains("bgp_policy_routes_total{"));

        let series = metrics.rib_peer_series("10.0.0.2".to_owned());
        series.record_policy_routes_by("inline", "export", "deny", 0);
        assert!(!gather_text(&metrics).contains("bgp_policy_routes_total{"));

        metrics.record_policy_routes_by("10.0.0.1", "inline", "import", "permit", 2);
        series.record_policy_routes_by("inline", "export", "deny", 3);
        assert_eq!(
            metrics
                .0
                .policy_routes
                .with_label_values(&["10.0.0.1", "inline", "import", "permit"])
                .get(),
            2
        );
        assert_eq!(
            metrics
                .0
                .policy_routes
                .with_label_values(&["10.0.0.2", "inline", "export", "deny"])
                .get(),
            3
        );
    }

    #[test]
    fn wire_derived_labels_collapse_unassigned_values_to_other() {
        use crate::reason_labels::{MalformedUpdateDisposition, MalformedUpdateReason};
        let m = BgpMetrics::new();
        m.record_notification_received("10.0.0.1", 0, 0);
        m.record_notification_received("10.0.0.1", 255, 42);
        m.record_notification_received("10.0.0.1", 6, 0);
        m.record_notification_received("10.0.0.1", 6, 42);
        m.record_notification_received("10.0.0.1", 6, 10);
        m.record_update_malformed_cause(
            "10.0.0.1",
            Some(0),
            MalformedUpdateReason::UnrecognizedWellKnown,
            MalformedUpdateDisposition::TreatAsWithdraw,
        );
        m.record_update_malformed_cause(
            "10.0.0.1",
            Some(100),
            MalformedUpdateReason::UnrecognizedWellKnown,
            MalformedUpdateDisposition::TreatAsWithdraw,
        );
        m.record_update_malformed_cause(
            "10.0.0.1",
            Some(255),
            MalformedUpdateReason::UnrecognizedWellKnown,
            MalformedUpdateDisposition::TreatAsWithdraw,
        );
        m.record_update_malformed_cause(
            "10.0.0.1",
            Some(128),
            MalformedUpdateReason::OptionalAttribute,
            MalformedUpdateDisposition::AttributeDiscard,
        );
        m.record_evpn_nlri_discarded_by_type("10.0.0.1", 0, 1);
        m.record_evpn_nlri_discarded_by_type("10.0.0.1", 99, 2);
        m.record_evpn_nlri_discarded_by_type("10.0.0.1", 255, 3);
        m.record_evpn_nlri_discarded_by_type("10.0.0.1", 7, 4);
        let text = gather_text(&m);
        assert!(
            text.contains(
                r#"bgp_notifications_received_total{code="other",peer="10.0.0.1",subcode="other"} 2"#
            ),
            "{text}"
        );
        assert!(
            text.contains(
                r#"bgp_notifications_received_total{code="6",peer="10.0.0.1",subcode="0"} 1"#
            ),
            "{text}"
        );
        assert!(
            text.contains(
                r#"bgp_notifications_received_total{code="6",peer="10.0.0.1",subcode="other"} 1"#
            ),
            "{text}"
        );
        assert!(
            text.contains(
                r#"bgp_notifications_received_total{code="6",peer="10.0.0.1",subcode="10"} 1"#
            ),
            "{text}"
        );
        assert!(
            text.contains(
                r#"bgp_update_malformed_causes_total{disposition="treat_as_withdraw",peer="10.0.0.1",reason="unrecognized_well_known",type_code="other"} 3"#
            ),
            "{text}"
        );
        assert!(
            text.contains(
                r#"bgp_update_malformed_causes_total{disposition="attribute_discard",peer="10.0.0.1",reason="optional_attribute",type_code="128"} 1"#
            ),
            "{text}"
        );
        assert!(
            text.contains(
                r#"bgp_evpn_nlri_discarded_by_type_total{peer="10.0.0.1",route_type="other"} 6"#
            ),
            "{text}"
        );
        assert!(
            text.contains(
                r#"bgp_evpn_nlri_discarded_by_type_total{peer="10.0.0.1",route_type="7"} 4"#
            ),
            "{text}"
        );
    }

    /// The RIBs of the VRFs add their neighbors to a scrape and nothing else:
    /// every other series keeps its name, labels and value, and appears once.
    #[test]
    fn a_scrape_adds_the_neighbors_of_the_vrfs_only() {
        let addr: IpAddr = "192.0.2.2".parse().unwrap();
        let global = scoped_peer_label(addr, None, None);
        let blue = scoped_peer_label(addr, None, Some("blue"));
        let red = scoped_peer_label(addr, None, Some("red"));
        let series = |families: &[prometheus::proto::MetricFamily]| {
            let mut series = Vec::new();
            for family in families {
                for metric in family.get_metric() {
                    let text = format!("{metric:?}");
                    series.push((family.name().to_string(), metric.get_label().to_vec(), text));
                }
            }
            series
        };

        let main = BgpMetrics::new();
        main.set_rib_prefixes(&global, "ipv4_unicast", 7);
        main.set_loc_rib_prefixes("ipv4_unicast", 7);
        main.record_state_transition(&blue, "Idle", "Connect");
        main.record_outbound_route_drop(&blue);
        let before = series(&main.gather());

        let tables = BgpMetrics::new();
        main.show_vrf_neighbors_of(&tables);
        // What each RIB writes as if it were alone.
        tables.set_loc_rib_prefixes("ipv4_unicast", 99);
        // No neighbor of the global table belongs here.
        tables.set_rib_prefixes(&global, "ipv4_unicast", 99);
        tables.set_rib_prefixes(&blue, "ipv4_unicast", 1);
        tables.set_rib_prefixes(&red, "ipv4_unicast", 2);
        tables.record_outbound_route_drop(&blue);
        let families = main.gather();
        let after = series(&families);

        assert!(families.is_sorted_by(|a, b| a.name() < b.name()));
        let mut unique = std::collections::HashSet::new();
        for (name, labels, _) in &after {
            assert!(unique.insert(format!("{name}{labels:?}")), "{name} twice");
        }
        let in_vrf = |labels: &[prometheus::proto::LabelPair]| {
            labels
                .iter()
                .any(|label| label.value().starts_with(VRF_LABEL_PREFIX))
        };
        let without_vrfs = |all: &[(String, Vec<_>, String)]| {
            // The process figures move by themselves between two scrapes.
            let kept = (all.iter())
                .filter(|(name, labels, _)| !in_vrf(labels) && !name.starts_with("process_"));
            kept.cloned().collect::<Vec<_>>()
        };
        assert_eq!(without_vrfs(&before), without_vrfs(&after));

        let value = |name: &str, peer: &str| {
            let family = families
                .iter()
                .find(|family| family.name() == name)
                .unwrap();
            let metric = (family.get_metric().iter())
                .find(|metric| metric.get_label().iter().any(|label| label.value() == peer))
                .unwrap();
            metric.get_gauge().get_value() + metric.get_counter().get_value()
        };
        for (peer, count) in [(&global, 7.0), (&blue, 1.0), (&red, 2.0)] {
            assert!((value("bgp_rib_prefixes", peer) - count).abs() < f64::EPSILON);
        }
        // A series both registries hold shows their sum.
        assert!((value("bgp_outbound_route_drops_total", &blue) - 2.0).abs() < f64::EPSILON);
    }
}
