use crate::PeerId;
use crate::test_support::peer_v4;
use std::any::Any;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, RwLock};

use super::*;
use crate::attr_set::AttrSet;
use crate::manager::distribution::OutboundCommitBatch;
use crate::update::{
    ExactExportCandidate, ExactExportEncoder, ExactExportError, ExactExportErrorCode,
    ExactExportKey, ExactExportResult, ExactExportSnapshot,
};

#[derive(Clone, PartialEq)]
struct MockExportConfig {
    generation: u64,
    rejected: HashSet<ExactExportKey>,
    refusal: Option<ExactExportError>,
    required_scope: Option<crate::route::NextHopScope>,
    equivalent_next_hop_actions: bool,
}

pub(super) struct MockExactExportEncoder {
    config: RwLock<MockExportConfig>,
    /// One snapshot until the profile changes, as a session has.
    current: Mutex<Option<Arc<MockExactExportSnapshot>>>,
    probed: Arc<Mutex<Vec<ExactExportKey>>>,
    probe_batches: Arc<AtomicUsize>,
}

impl MockExactExportEncoder {
    pub(super) fn accepting(generation: u64) -> Arc<Self> {
        Arc::new(Self {
            config: RwLock::new(MockExportConfig {
                generation,
                rejected: HashSet::new(),
                refusal: None,
                required_scope: None,
                equivalent_next_hop_actions: false,
            }),
            current: Mutex::new(None),
            probed: Arc::new(Mutex::new(Vec::new())),
            probe_batches: Arc::new(AtomicUsize::new(0)),
        })
    }

    /// Accepting profile under which every next-hop action encodes the same
    /// bytes, so action-only changes are provably wire-equivalent.
    pub(super) fn equivalent_next_hop_actions(generation: u64) -> Arc<Self> {
        let encoder = Self::accepting(generation);
        encoder.config.write().unwrap().equivalent_next_hop_actions = true;
        encoder
    }

    pub(super) fn set_profile(
        &self,
        generation: u64,
        rejected: impl IntoIterator<Item = ExactExportKey>,
    ) {
        *self.config.write().unwrap() = MockExportConfig {
            generation,
            rejected: rejected.into_iter().collect(),
            refusal: None,
            required_scope: None,
            equivalent_next_hop_actions: false,
        };
    }

    pub(super) fn probed(&self) -> Vec<ExactExportKey> {
        self.probed.lock().unwrap().clone()
    }

    fn probe_batch_count(&self) -> usize {
        self.probe_batches.load(Ordering::Relaxed)
    }
}

struct MockExactExportSnapshot {
    config: MockExportConfig,
    probed: Arc<Mutex<Vec<ExactExportKey>>>,
    probe_batches: Arc<AtomicUsize>,
}

impl ExactExportSnapshot for MockExactExportSnapshot {
    fn owner_id(&self) -> u64 {
        1
    }

    fn generation(&self) -> u64 {
        self.config.generation
    }

    fn unicast_next_hop_actions_equal(
        &self,
        route: &Route,
        old: Option<&rustbgpd_policy::NextHopAction>,
        new: Option<&rustbgpd_policy::NextHopAction>,
    ) -> bool {
        old == new
            || (self.config.equivalent_next_hop_actions
                && !self
                    .config
                    .rejected
                    .contains(&ExactExportKey::Unicast(route.prefix, route.path_id)))
    }

    fn probe_announcement(
        &self,
        candidate: ExactExportCandidate<'_>,
    ) -> Result<ExactExportResult, ExactExportError> {
        let key = candidate.key();
        self.probed.lock().unwrap().push(key.clone());
        if let Some(error) = &self.config.refusal {
            return Err(error.clone());
        }
        if let Some(scope) = &self.config.required_scope
            && let ExactExportCandidate::Unicast { route, .. } = candidate
            && route.next_hop_scope.as_deref() != Some(scope)
        {
            return Err(ExactExportError::new(
                ExactExportErrorCode::MissingIpv6NextHop,
                "fixture link-local next hop is outside the destination interface scope",
            ));
        }
        if self.config.rejected.contains(&key) {
            return Err(ExactExportError::new(
                ExactExportErrorCode::MessageTooLong,
                "fixture route exceeds the classic message ceiling ".repeat(16),
            ));
        }
        Ok(ExactExportResult {
            encoded_len: 64,
            max_len: 65_535,
            generation: self.config.generation,
        })
    }

    fn probe_announcements(
        &self,
        candidates: &[ExactExportCandidate<'_>],
    ) -> Vec<Result<ExactExportResult, ExactExportError>> {
        self.probe_announcements_with_checkpoint(candidates, &mut || {})
    }

    fn probe_announcements_with_checkpoint(
        &self,
        candidates: &[ExactExportCandidate<'_>],
        checkpoint: &mut dyn FnMut(),
    ) -> Vec<Result<ExactExportResult, ExactExportError>> {
        self.probe_batches.fetch_add(1, Ordering::Relaxed);
        candidates
            .iter()
            .copied()
            .inspect(|_| checkpoint())
            .map(|candidate| self.probe_announcement(candidate))
            .collect()
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// Gives `peer`'s session an encoder that refuses `prefixes`, whatever their
/// path IDs are.
pub(super) fn refuse_prefixes(
    peer: PeerId,
    session_id: u64,
    prefixes: impl IntoIterator<Item = Prefix>,
) -> RibUpdate {
    let encoder = MockExactExportEncoder::accepting(1);
    let keys = |prefix| (0..8).map(move |id| ExactExportKey::Unicast(prefix, id));
    encoder.set_profile(1, prefixes.into_iter().flat_map(keys));
    RibUpdate::SetPeerExportEncoder {
        peer,
        session_id,
        encoder,
    }
}

/// Refuses each unicast route with an odd local preference.
struct OddPreferences;

pub(super) fn refuse_odd_preferences(peer: PeerId, session_id: u64) -> RibUpdate {
    RibUpdate::SetPeerExportEncoder {
        peer,
        session_id,
        encoder: Arc::new(OddPreferences),
    }
}

impl ExactExportSnapshot for OddPreferences {
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }

    fn owner_id(&self) -> u64 {
        2
    }

    fn generation(&self) -> u64 {
        1
    }

    fn unicast_next_hop_actions_equal(
        &self,
        _: &Route,
        old: Option<&rustbgpd_policy::NextHopAction>,
        new: Option<&rustbgpd_policy::NextHopAction>,
    ) -> bool {
        old == new
    }

    fn probe_announcement(
        &self,
        candidate: ExactExportCandidate<'_>,
    ) -> Result<ExactExportResult, ExactExportError> {
        if let ExactExportCandidate::Unicast { route, .. } = candidate
            && route.local_pref() % 2 == 1
        {
            return Err(ExactExportError::new(
                ExactExportErrorCode::MessageTooLong,
                "too long",
            ));
        }
        Ok(ExactExportResult {
            encoded_len: 64,
            max_len: 65_535,
            generation: 1,
        })
    }
}

impl ExactExportEncoder for OddPreferences {
    fn owner_id(&self) -> u64 {
        2
    }

    fn snapshot(&self) -> Arc<dyn ExactExportSnapshot> {
        Arc::new(Self)
    }
}

impl ExactExportEncoder for MockExactExportEncoder {
    fn owner_id(&self) -> u64 {
        1
    }

    fn snapshot(&self) -> Arc<dyn ExactExportSnapshot> {
        let config = self.config.read().unwrap();
        let mut current = self.current.lock().unwrap();
        let same = current.as_ref().filter(|now| now.config == *config);
        let snapshot = same.cloned().unwrap_or_else(|| {
            Arc::new(MockExactExportSnapshot {
                config: config.clone(),
                probed: Arc::clone(&self.probed),
                probe_batches: Arc::clone(&self.probe_batches),
            })
        });
        *current = Some(Arc::clone(&snapshot));
        snapshot
    }
}

pub(super) struct ReusableExactExportEncoder {
    owner_id: u64,
    wire_profile: u64,
    encoded_len: usize,
    /// Bytes added per unit of the third octet of an IPv4 VPN prefix.
    vpn_step: usize,
    max_len: usize,
    wrong_reuse_cardinality: bool,
    probed: Arc<AtomicUsize>,
}

impl ReusableExactExportEncoder {
    pub(super) fn new(owner_id: u64, wire_profile: u64) -> Arc<Self> {
        Arc::new(Self {
            owner_id,
            wire_profile,
            encoded_len: 64,
            vpn_step: 0,
            max_len: 4_096,
            wrong_reuse_cardinality: false,
            probed: Arc::new(AtomicUsize::new(0)),
        })
    }

    fn with_wrong_reuse_cardinality(owner_id: u64, wire_profile: u64) -> Arc<Self> {
        Arc::new(Self {
            owner_id,
            wire_profile,
            encoded_len: 64,
            vpn_step: 0,
            max_len: 4_096,
            wrong_reuse_cardinality: true,
            probed: Arc::new(AtomicUsize::new(0)),
        })
    }

    pub(super) fn with_limits(
        owner_id: u64,
        wire_profile: u64,
        encoded_len: usize,
        max_len: usize,
    ) -> Arc<Self> {
        Arc::new(Self {
            owner_id,
            wire_profile,
            encoded_len,
            vpn_step: 0,
            max_len,
            wrong_reuse_cardinality: false,
            probed: Arc::new(AtomicUsize::new(0)),
        })
    }

    /// VPN routes of different length: `10.0.N.0/24` takes `64 + 8 * N` bytes.
    pub(super) fn with_vpn_lengths(owner_id: u64, wire_profile: u64, max_len: usize) -> Arc<Self> {
        Arc::new(Self {
            owner_id,
            wire_profile,
            encoded_len: 64,
            vpn_step: 8,
            max_len,
            wrong_reuse_cardinality: false,
            probed: Arc::new(AtomicUsize::new(0)),
        })
    }

    pub(super) fn probe_count(&self) -> usize {
        self.probed.load(Ordering::Relaxed)
    }
}

struct ReusableExactExportSnapshot {
    owner_id: u64,
    wire_profile: u64,
    encoded_len: usize,
    /// Bytes added per unit of the third octet of an IPv4 VPN prefix.
    vpn_step: usize,
    max_len: usize,
    wrong_reuse_cardinality: bool,
    probed: Arc<AtomicUsize>,
}

impl ReusableExactExportSnapshot {
    fn result_for_len(&self, encoded_len: usize) -> Result<ExactExportResult, ExactExportError> {
        if encoded_len > self.max_len {
            return Err(ExactExportError::new(
                ExactExportErrorCode::MessageTooLong,
                format_args!(
                    "fixture UPDATE is {encoded_len} bytes; maximum is {} bytes",
                    self.max_len
                ),
            ));
        }
        Ok(ExactExportResult {
            encoded_len,
            max_len: self.max_len,
            generation: 1,
        })
    }
}

impl ExactExportSnapshot for ReusableExactExportSnapshot {
    fn owner_id(&self) -> u64 {
        self.owner_id
    }

    fn generation(&self) -> u64 {
        1
    }

    fn probe_announcement(
        &self,
        candidate: ExactExportCandidate<'_>,
    ) -> Result<ExactExportResult, ExactExportError> {
        self.probed.fetch_add(1, Ordering::Relaxed);
        let units = match candidate {
            ExactExportCandidate::Vpn(route) => match route.nlri.prefix {
                rustbgpd_wire::VpnPrefix::V4 { addr, .. } => usize::from(addr.octets()[2]),
                rustbgpd_wire::VpnPrefix::V6 { .. } => 0,
            },
            _ => 0,
        };
        self.result_for_len(self.encoded_len + self.vpn_step * units)
    }

    fn reuse_successful_probes(
        &self,
        source: &dyn ExactExportSnapshot,
        encoded_lengths: &[usize],
    ) -> Option<Vec<Result<ExactExportResult, ExactExportError>>> {
        let source = source.as_any().downcast_ref::<Self>()?;
        (self.wire_profile == source.wire_profile).then(|| {
            if self.wrong_reuse_cardinality {
                return Vec::new();
            }
            encoded_lengths
                .iter()
                .map(|encoded_len| self.result_for_len(*encoded_len))
                .collect()
        })
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl ExactExportEncoder for ReusableExactExportEncoder {
    fn owner_id(&self) -> u64 {
        self.owner_id
    }

    fn snapshot(&self) -> Arc<dyn ExactExportSnapshot> {
        Arc::new(ReusableExactExportSnapshot {
            owner_id: self.owner_id,
            wire_profile: self.wire_profile,
            encoded_len: self.encoded_len,
            vpn_step: self.vpn_step,
            max_len: self.max_len,
            wrong_reuse_cardinality: self.wrong_reuse_cardinality,
            probed: Arc::clone(&self.probed),
        })
    }
}

struct WrongCardinalityBatchEncoder {
    probed: Arc<Mutex<Vec<ExactExportKey>>>,
}

struct WrongCardinalityBatchSnapshot {
    probed: Arc<Mutex<Vec<ExactExportKey>>>,
}

impl ExactExportSnapshot for WrongCardinalityBatchSnapshot {
    fn owner_id(&self) -> u64 {
        2
    }

    fn generation(&self) -> u64 {
        1
    }

    fn probe_announcement(
        &self,
        candidate: ExactExportCandidate<'_>,
    ) -> Result<ExactExportResult, ExactExportError> {
        self.probed.lock().unwrap().push(candidate.key());
        Ok(ExactExportResult {
            encoded_len: 64,
            max_len: 4_096,
            generation: 1,
        })
    }

    fn probe_announcements(
        &self,
        _candidates: &[ExactExportCandidate<'_>],
    ) -> Vec<Result<ExactExportResult, ExactExportError>> {
        Vec::new()
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl ExactExportEncoder for WrongCardinalityBatchEncoder {
    fn owner_id(&self) -> u64 {
        2
    }

    fn snapshot(&self) -> Arc<dyn ExactExportSnapshot> {
        Arc::new(WrongCardinalityBatchSnapshot {
            probed: Arc::clone(&self.probed),
        })
    }
}

#[derive(Default)]
struct ExactBatch {
    announce: Vec<Route>,
    withdraw: Vec<(Prefix, u32)>,
    flowspec_announce: Vec<FlowSpecRoute>,
    flowspec_withdraw: Vec<crate::route::FlowSpecKey>,
    evpn_announce: Vec<EvpnRibRoute>,
    evpn_withdraw: Vec<rustbgpd_wire::EvpnRouteKey>,
    bgpls_announce: Vec<BgpLsRibRoute>,
    bgpls_withdraw: Vec<BgpLsRouteKey>,
    vpn_announce: Vec<VpnRibRoute>,
    vpn_withdraw: Vec<crate::route::VpnRibRouteKey>,
    labeled_announce: Vec<crate::route::LabeledRibRoute>,
    labeled_withdraw: Vec<crate::route::LabeledRibRouteKey>,
    rtc_announce: Vec<crate::route::RtcRibRoute>,
    rtc_withdraw: Vec<crate::route::RtcRibRouteKey>,
}

fn test_manager() -> RibManager {
    let (_tx, rx) = mpsc::channel(1);
    RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
}

fn observe_group_prior_materialization(manager: &mut RibManager) -> Arc<AtomicUsize> {
    let visits = Arc::new(AtomicUsize::new(0));
    manager.replacement_readiness_test_hook = Some(Arc::new({
        let visits = Arc::clone(&visits);
        move |stage| {
            if stage == "group_prior_materialization" {
                visits.fetch_add(1, Ordering::Relaxed);
            }
        }
    }));
    visits
}

fn register_exact_target(
    manager: &mut RibManager,
    peer: PeerId,
    encoder: Arc<dyn ExactExportEncoder>,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let (tx, rx) = mpsc::channel(16);
    manager.outbound_peers.insert(peer, tx);
    manager.peer_export_encoders.insert(peer, encoder);
    rx
}

fn commit_batch(manager: &mut RibManager, peer: PeerId, batch: ExactBatch) -> bool {
    let next_hop_override = vec![None; batch.announce.len()].into();
    manager
        .try_send_and_commit_outbound_update(
            peer,
            OutboundCommitBatch {
                withdraw: batch.withdraw,
                flowspec_announce: batch.flowspec_announce,
                flowspec_withdraw: batch.flowspec_withdraw,
                evpn_announce: batch.evpn_announce.into(),
                evpn_withdraw: batch.evpn_withdraw,
                bgpls_announce: batch.bgpls_announce,
                bgpls_withdraw: batch.bgpls_withdraw,
                vpn_announce: batch.vpn_announce.into(),
                vpn_withdraw: batch.vpn_withdraw,
                labeled_announce: batch.labeled_announce,
                labeled_withdraw: batch.labeled_withdraw,
                rtc_announce: batch.rtc_announce,
                rtc_withdraw: batch.rtc_withdraw,
                ..OutboundCommitBatch::with_unicast(batch.announce.into(), next_hop_override)
            },
        )
        .is_ok()
}

fn commit_shared_unicast_with_cache(
    manager: &mut RibManager,
    peer: PeerId,
    announce: Arc<Vec<Route>>,
    next_hop_override: Arc<Vec<Option<rustbgpd_policy::NextHopAction>>>,
    group_prior: HashSet<ExactExportKey>,
    cache: &mut crate::manager::distribution::SharedUnicastProbeCache,
) -> bool {
    commit_shared_unicast_with_precommit(
        manager,
        peer,
        announce,
        next_hop_override,
        group_prior,
        cache,
        None,
    )
}

fn commit_shared_unicast_with_precommit(
    manager: &mut RibManager,
    peer: PeerId,
    announce: Arc<Vec<Route>>,
    next_hop_override: Arc<Vec<Option<rustbgpd_policy::NextHopAction>>>,
    group_prior: HashSet<ExactExportKey>,
    cache: &mut crate::manager::distribution::SharedUnicastProbeCache,
    lazy_group_prior: Option<crate::manager::distribution::LazyCleanGroupPrior<'_>>,
) -> bool {
    manager
        .try_send_and_commit_outbound_update_with_group_prior(
            peer,
            OutboundCommitBatch::with_unicast(announce, next_hop_override),
            group_prior.into_iter().collect(),
            Some(crate::manager::distribution::SharedUnicastPrecommit {
                group_id: 7,
                probe_cache: cache,
                lazy_group_prior,
                paced_job: crate::manager::initial_member_replay::PacedJob::GroupedDistribution,
            }),
        )
        .is_ok()
}

#[test]
fn lazy_clean_group_prior_falls_back_when_identity_or_stage_is_missing() {
    let target = peer_v4(Ipv4Addr::new(192, 0, 2, 40));
    let staged: HashMap<usize, Vec<crate::manager::update_groups::GroupDelta>> = HashMap::new();

    // Restoring either former `expect` makes one of these missing-input
    // cases panic instead of selecting the eager exact-reconciliation path.
    assert!(
        crate::manager::distribution::resolve_lazy_clean_group_prior(
            true,
            target,
            None,
            |group_id| staged.get(&group_id).map(Vec::as_slice),
        )
        .is_none()
    );
    assert!(
        crate::manager::distribution::resolve_lazy_clean_group_prior(
            true,
            target,
            Some(7),
            |group_id| staged.get(&group_id).map(Vec::as_slice),
        )
        .is_none()
    );
}

#[test]
fn lazy_clean_group_prior_defers_only_for_a_resolved_eligible_stage() {
    let source = peer_v4(Ipv4Addr::new(198, 51, 100, 41));
    let target = peer_v4(Ipv4Addr::new(192, 0, 2, 41));
    let route = make_route(
        Ipv4Prefix::new(Ipv4Addr::new(203, 0, 116, 0), 24),
        Ipv4Addr::new(198, 51, 100, 41),
    );
    let staged = HashMap::from([(
        7,
        vec![crate::manager::update_groups::GroupDelta {
            local_source: None,
            prefix: route.prefix,
            path_id: route.path_id,
            new: Some((route.clone(), None)),
            old_source: Some(source),
            prior_source_attrs: None,
            prior: None,
            policy_label: None,
            source_attrs: None,
            lane: None,
        }],
    )]);

    // Always selecting the eager path makes the eligible assertion fail;
    // ignoring eligibility makes the second assertion fail.
    let resolved = crate::manager::distribution::resolve_lazy_clean_group_prior(
        true,
        target,
        Some(7),
        |group_id| staged.get(&group_id).map(Vec::as_slice),
    )
    .expect("an eligible existing stage must be deferred");
    assert_eq!(resolved.peer, target);
    assert_eq!(resolved.deltas.len(), 1);
    assert_eq!(resolved.deltas[0].prefix, route.prefix);
    assert!(
        crate::manager::distribution::resolve_lazy_clean_group_prior(
            false,
            target,
            Some(7),
            |group_id| staged.get(&group_id).map(Vec::as_slice),
        )
        .is_none()
    );
}

fn refused_rows(
    manager: &mut RibManager,
    peer: PeerId,
    encoder: &MockExactExportEncoder,
    refusal: ExactExportError,
    afi: Afi,
    rows: std::ops::Range<u32>,
) {
    encoder.config.write().unwrap().refusal = Some(refusal);
    let announce = rows
        .map(|i| {
            if afi == Afi::Ipv4 {
                make_route(
                    Ipv4Prefix::new(i.into(), 32),
                    Ipv4Addr::new(198, 51, 100, 1),
                )
            } else {
                make_v6_route(
                    Ipv6Prefix::new(u128::from(i).into(), 128),
                    "fe80::1".parse().unwrap(),
                )
            }
        })
        .collect();
    assert!(commit_batch(
        manager,
        peer,
        ExactBatch {
            announce,
            ..ExactBatch::default()
        }
    ));
}

#[tokio::test]
async fn next_hop_refusal_warns_once_per_session_family_and_cause() {
    let peer = peer_v4(Ipv4Addr::new(192, 0, 2, 1));
    let mut manager = test_manager();
    let events = Arc::new(Mutex::new(Vec::new()));
    let _guard = CaptureSubscriber {
        level: tracing::Level::WARN,
        events: events.clone(),
    }
    .scoped();
    tracing::callsite::rebuild_interest_cache();
    let enhe = ExactExportError::new(
        ExactExportErrorCode::Ipv4RequiresExtendedNextHop,
        "requires Extended Next Hop",
    );
    let no_local = ExactExportError::no_local_ipv6("no usable local IPv6 next-hop");
    let scoped = ExactExportError::link_local_scope(
        "link-local next hop cannot be advertised outside its interface scope",
    );
    let (negotiate, set_local, global) = (
        "negotiate Extended Next Hop",
        "local_ipv6_nexthop",
        "global IPv6 next hop",
    );
    // The third session has the same reason label in both families. The
    // fourth has no IPv6 address for next-hop self over a whole IPv6 table.
    for (session_id, v4, action, v6, remedy) in [
        (1, &enhe, negotiate, &scoped, global),
        (2, &enhe, negotiate, &scoped, global),
        (3, &no_local, set_local, &scoped, global),
        (4, &enhe, negotiate, &no_local, set_local),
    ] {
        let encoder = MockExactExportEncoder::accepting(7);
        manager.handle_update(RibUpdate::SetPeerExportEncoder {
            peer,
            session_id,
            encoder: encoder.clone(),
        });
        let (tx, _rx) = mpsc::channel(16);
        let mut up = registration_with_sender(peer, session_id, tx);
        if let RibUpdate::PeerUp {
            sendable_families, ..
        } = &mut up
        {
            *sendable_families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
        }
        manager.handle_update(up);
        assert!(events.lock().unwrap().is_empty());
        let rejected = |manager: &RibManager| {
            counter_metric_value(
                &manager.metrics,
                "bgp_exact_export_rejections_total",
                &[
                    ("peer", &peer.label()),
                    ("family", "ipv4_unicast"),
                    ("reason", v4.code().as_str()),
                ],
            )
        };
        let send = |manager: &mut RibManager, refusal: &ExactExportError, afi, rows| {
            refused_rows(manager, peer, &encoder, refusal.clone(), afi, rows);
        };
        let before = rejected(&manager);
        send(&mut manager, v4, Afi::Ipv4, 0..10_000);
        let first = events.lock().unwrap().len();
        assert_eq!(manager.peer_unexportable[&peer].len(), 10_000);
        assert!((rejected(&manager) - before - 10_000.0).abs() < f64::EPSILON);
        // A new export profile is not another session.
        encoder.set_profile(8, []);
        send(&mut manager, v4, Afi::Ipv4, 10_000..10_002);
        let next = events.lock().unwrap().len();
        send(&mut manager, v6, Afi::Ipv6, 0..10_000);
        // Another cause in the same family has its own warning.
        let (other, other_remedy) = if v6 == &scoped {
            (&no_local, set_local)
        } else {
            (&scoped, global)
        };
        send(&mut manager, other, Afi::Ipv6, 10_000..20_000);
        send(&mut manager, v6, Afi::Ipv6, 20_000..20_002);
        let warnings = std::mem::take(&mut *events.lock().unwrap());
        assert_eq!(
            (first, next - first, warnings.len() - next),
            (1, 0, 2),
            "session {session_id}"
        );
        for (event, (family, reason, remedy)) in warnings.iter().zip([
            ("ipv4_unicast", v4.code(), action),
            ("ipv6_unicast", v6.code(), remedy),
            ("ipv6_unicast", other.code(), other_remedy),
        ]) {
            assert_eq!(
                event.0["message"],
                "session cannot export routes with this next hop"
            );
            assert_eq!(event.0["peer"], peer.to_string());
            assert_eq!(event.0["family"], family);
            assert_eq!(event.0["reason"], reason.as_str());
            assert!(event.0["action"].contains(remedy));
            assert!(!event.0.contains_key("identity"));
        }
        manager.handle_update(RibUpdate::PeerDown { peer, session_id });
        events.lock().unwrap().clear();
    }
}

#[test]
fn reused_session_id_with_a_new_writer_rearms_the_next_hop_warning() {
    let peer = peer_v4(Ipv4Addr::new(192, 0, 2, 1));
    let mut manager = test_manager();
    let events = Arc::new(Mutex::new(Vec::new()));
    let _guard = CaptureSubscriber {
        level: tracing::Level::WARN,
        events: events.clone(),
    }
    .scoped();
    tracing::callsite::rebuild_interest_cache();
    // A new channel can replace the previous writer before its PeerDown.
    for start in [0, 2] {
        let encoder = MockExactExportEncoder::accepting(7);
        manager.handle_update(RibUpdate::SetPeerExportEncoder {
            peer,
            session_id: 7,
            encoder: encoder.clone(),
        });
        let (tx, _rx) = mpsc::channel(16);
        manager.handle_update(registration_with_sender(peer, 7, tx));
        events.lock().unwrap().clear();
        refused_rows(
            &mut manager,
            peer,
            &encoder,
            ExactExportError::new(
                ExactExportErrorCode::Ipv4RequiresExtendedNextHop,
                "requires Extended Next Hop",
            ),
            Afi::Ipv4,
            start..start + 2,
        );
        let warnings = events.lock().unwrap();
        assert_eq!(warnings.len(), 1, "writer starting at {start}");
        assert_eq!(warnings[0].0["family"], "ipv4_unicast");
    }
}

#[tokio::test]
async fn individual_export_errors_warn_at_powers_of_two() {
    let peer = peer_v4(Ipv4Addr::new(192, 0, 2, 1));
    let mut manager = test_manager();
    let encoder = MockExactExportEncoder::accepting(1);
    manager.handle_update(RibUpdate::SetPeerExportEncoder {
        peer,
        session_id: 7,
        encoder: encoder.clone(),
    });
    let (tx, _rx) = mpsc::channel(16);
    let mut up = registration_with_sender(peer, 7, tx);
    if let RibUpdate::PeerUp {
        sendable_families, ..
    } = &mut up
    {
        sendable_families.push((Afi::Ipv6, Safi::Unicast));
    }
    manager.handle_update(up);
    let events = Arc::new(Mutex::new(Vec::new()));
    let _guard = CaptureSubscriber {
        level: tracing::Level::WARN,
        events: events.clone(),
    }
    .scoped();
    tracing::callsite::rebuild_interest_cache();
    for (code, rows) in [
        (ExactExportErrorCode::MessageTooLong, 0..2),
        (ExactExportErrorCode::MissingIpv6NextHop, 2..4),
    ] {
        refused_rows(
            &mut manager,
            peer,
            &encoder,
            ExactExportError::new(code, "bad route"),
            Afi::Ipv6,
            rows,
        );
        let warnings = std::mem::take(&mut *events.lock().unwrap());
        assert_eq!(warnings.len(), 2);
        for warning in &warnings {
            assert_eq!(
                warning.0["message"],
                "route rejected before Adj-RIB-Out commit because its exact wire form is unexportable"
            );
            assert_eq!(warning.0["reason"], code.as_str());
            assert_eq!(warning.0["peer"], peer.to_string());
            assert_eq!(warning.0["profile_generation"], "1");
        }
        assert_ne!(warnings[0].0["identity"], warnings[1].0["identity"]);
    }
    // One receiver of a neighbor's table: far fewer lines than routes.
    refused_rows(
        &mut manager,
        peer,
        &encoder,
        ExactExportError::new(ExactExportErrorCode::MessageTooLong, "bad route"),
        Afi::Ipv6,
        4..104,
    );
    let counts: Vec<_> = events
        .lock()
        .unwrap()
        .iter()
        .map(|warning| warning.0["refused_routes"].clone())
        .collect();
    assert_eq!(counts, ["4", "8", "16", "32", "64"]);
}

#[test]
fn advised_next_hop_rejection_logs_debug_with_exact_message() {
    let peer = peer_v4(Ipv4Addr::new(192, 0, 2, 1));
    let mut manager = test_manager();
    let encoder = MockExactExportEncoder::accepting(1);
    let _rx = register_exact_target(&mut manager, peer, encoder.clone());
    let events = Arc::new(Mutex::new(Vec::new()));
    let _guard = CaptureSubscriber {
        level: tracing::Level::DEBUG,
        events: events.clone(),
    }
    .scoped();
    tracing::callsite::rebuild_interest_cache();
    let code = ExactExportErrorCode::Ipv4RequiresExtendedNextHop;
    refused_rows(
        &mut manager,
        peer,
        &encoder,
        ExactExportError::new(code, "requires Extended Next Hop"),
        Afi::Ipv4,
        0..1,
    );
    let events = events.lock().unwrap();
    let message =
        "route rejected before Adj-RIB-Out commit because its exact wire form is unexportable";
    let rejected: Vec<_> = events
        .iter()
        .filter(|event| event.0.get("message").is_some_and(|m| m == message))
        .collect();
    assert_eq!(rejected.len(), 1, "{events:?}");
    let fields = &rejected[0].0;
    assert_eq!(fields["peer"], peer.to_string());
    assert_eq!(fields["reason"], code.as_str());
    assert_eq!(fields["detail"], "requires Extended Next Hop");
    assert_eq!(fields["profile_generation"], "1");
    assert!(fields.contains_key("identity"));
}

#[test]
fn exact_export_error_detail_is_bounded_by_unicode_scalars() {
    let error = ExactExportError::new(ExactExportErrorCode::Encoding, "xé".repeat(300));
    assert_eq!(error.detail().chars().count(), 256);
    assert!(error.detail().is_char_boundary(error.detail().len()));
}

#[tokio::test]
async fn private_route_rejection_withdraws_once_then_recovers() {
    let peer = peer_v4(Ipv4Addr::new(192, 0, 2, 1));
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let route = make_route(prefix, Ipv4Addr::new(198, 51, 100, 1));
    let key = ExactExportKey::Unicast(route.prefix, route.path_id);
    let encoder = MockExactExportEncoder::accepting(11);
    let mut manager = test_manager();
    let mut rx = register_exact_target(&mut manager, peer, encoder.clone());

    assert!(commit_batch(
        &mut manager,
        peer,
        ExactBatch {
            announce: vec![route.clone()],
            ..ExactBatch::default()
        }
    ));
    let accepted = rx.recv().await.map(delivered).unwrap();
    assert_eq!(accepted.announce.len(), 1);
    assert_eq!(accepted.announce[0].prefix, route.prefix);
    assert_eq!(accepted.announce[0].peer, route.peer);
    assert_eq!(accepted.exact_export_snapshot.unwrap().generation(), 11);
    assert!(manager.adj_ribs_out[&peer].get(&route.prefix, 0).is_some());

    encoder.set_profile(12, [key.clone()]);
    assert!(commit_batch(
        &mut manager,
        peer,
        ExactBatch {
            announce: vec![route.clone()],
            ..ExactBatch::default()
        }
    ));
    let rejected = rx.recv().await.map(delivered).unwrap();
    assert!(rejected.announce.is_empty());
    assert_eq!(
        rejected.unicast_withdrawals().copied().collect::<Vec<_>>(),
        vec![(route.prefix, 0)]
    );
    assert_eq!(rejected.exact_export_snapshot.unwrap().generation(), 12);
    assert!(manager.adj_ribs_out[&peer].get(&route.prefix, 0).is_none());
    assert_eq!(
        manager.peer_unexportable[&peer],
        HashSet::from([key.clone()])
    );

    assert!(commit_batch(
        &mut manager,
        peer,
        ExactBatch {
            announce: vec![route.clone()],
            ..ExactBatch::default()
        }
    ));
    let repeated = rx.recv().await.map(delivered).unwrap();
    assert!(repeated.announce.is_empty());
    assert!(
        repeated.unicast_withdrawals().next().is_none(),
        "repeated rejection is quiet"
    );
    assert!(manager.adj_ribs_out[&peer].get(&route.prefix, 0).is_none());

    encoder.set_profile(13, []);
    assert!(commit_batch(
        &mut manager,
        peer,
        ExactBatch {
            announce: vec![route.clone()],
            ..ExactBatch::default()
        }
    ));
    let recovered = rx.recv().await.map(delivered).unwrap();
    assert_eq!(recovered.announce.len(), 1);
    assert_eq!(recovered.announce[0].prefix, route.prefix);
    assert_eq!(recovered.announce[0].peer, route.peer);
    assert_eq!(recovered.unicast_withdrawals().count(), 0);
    assert_eq!(recovered.exact_export_snapshot.unwrap().generation(), 13);
    assert!(!manager.peer_unexportable.contains_key(&peer));
    assert!(manager.adj_ribs_out[&peer].get(&route.prefix, 0).is_some());
}

#[test]
fn post_otc_withdrawal_only_skips_exact_probe_and_keeps_snapshot() {
    let peer = peer_v4(Ipv4Addr::new(192, 0, 2, 61));
    let route = make_route(
        Ipv4Prefix::new(Ipv4Addr::new(203, 0, 116, 0), 24),
        Ipv4Addr::new(198, 51, 100, 61),
    );
    let key = ExactExportKey::Unicast(route.prefix, route.path_id);
    let encoder = MockExactExportEncoder::accepting(61);
    let mut manager = test_manager();
    let mut rx = register_exact_target(&mut manager, peer, encoder.clone());

    assert!(commit_batch(
        &mut manager,
        peer,
        ExactBatch {
            announce: vec![route.clone()],
            ..ExactBatch::default()
        }
    ));
    assert_eq!(rx.try_recv().map(delivered).unwrap().announce.len(), 1);
    let initial_probe_batches = encoder.probe_batch_count();
    assert!(manager.adj_ribs_out[&peer].get(&route.prefix, 0).is_some());

    manager
        .peer_local_roles
        .insert(peer, Some(rustbgpd_wire::BgpRole::Customer));
    let mut otc_blocked = route.clone();
    AttrSet::edit(&mut otc_blocked.attributes, |attrs| {
        attrs.push(rustbgpd_wire::PathAttribute::OnlyToCustomer(64_512));
    });
    manager.adj_rib_out_commit_stats = AdjRibOutCommitStats::default();
    let mut cache = crate::manager::distribution::SharedUnicastProbeCache::default();
    assert!(commit_shared_unicast_with_precommit(
        &mut manager,
        peer,
        vec![otc_blocked].into(),
        vec![None].into(),
        HashSet::from([key]),
        &mut cache,
        None,
    ));

    let withdrawn = rx.try_recv().map(delivered).unwrap();
    let snapshot = withdrawn
        .exact_export_snapshot
        .as_ref()
        .expect("post-OTC withdrawal retains the concrete snapshot");
    assert_eq!((snapshot.owner_id(), snapshot.generation()), (1, 61));
    assert!(withdrawn.announce.is_empty());
    assert_eq!(
        withdrawn.unicast_withdrawals().copied().collect::<Vec<_>>(),
        vec![(route.prefix, route.path_id)]
    );
    assert_eq!(
        encoder.probe_batch_count(),
        initial_probe_batches,
        "an announcement removed by OTC must not issue an empty exact batch"
    );
    assert_eq!(manager.adj_rib_out_commit_stats.exact_probe_batches, 0);
    assert_eq!(manager.adj_rib_out_commit_stats.exact_probe_candidates, 0);
    assert_eq!(manager.adj_rib_out_commit_stats.successful_commits, 1);
    assert_eq!(manager.adj_rib_out_commit_stats.successful_enqueues, 1);
    assert!(manager.adj_ribs_out[&peer].get(&route.prefix, 0).is_none());
    assert!(!manager.peer_unexportable.contains_key(&peer));
    assert!(
        rx.try_recv().map(delivered).is_err(),
        "the commit enqueues exactly once"
    );
}

#[tokio::test]
async fn every_route_family_is_probed_before_commit() {
    let peer = peer_v4(Ipv4Addr::new(192, 0, 2, 2));
    let source = Ipv4Addr::new(198, 51, 100, 2);
    let unicast = make_route(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 1, 0), 24), source);
    let flowspec = make_flowspec_route(source);
    let evpn = make_evpn_imet(source, 101);
    let bgpls = make_bgpls_route(source, 0x41, 100);
    let vpn = make_vpn_rib_route(source, 41, 1041, 100);
    let labeled = make_labeled_rib_route(source, 42, 1042, 100);
    let rtc = make_rtc_rib_route(source, 43, 100);
    let withdrawal = (
        Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 2, 0), 24)),
        0,
    );
    let expected = HashSet::from([
        ExactExportKey::Unicast(unicast.prefix, unicast.path_id),
        ExactExportKey::FlowSpec(flowspec.selection_key()),
        ExactExportKey::Evpn(evpn.key()),
        ExactExportKey::BgpLs(bgpls.key()),
        ExactExportKey::Vpn(vpn.key()),
        ExactExportKey::Labeled(labeled.key()),
        ExactExportKey::Rtc(rtc.key()),
    ]);
    for key in &expected {
        assert!(
            key.bounded_log_identity().len() <= 96,
            "diagnostic identity must stay bounded: {}",
            key.bounded_log_identity()
        );
    }

    let mut outcomes = Vec::new();
    for force_slow in [false, true] {
        let encoder = MockExactExportEncoder::accepting(21);
        let mut manager = test_manager();
        manager.test_force_exact_export_slow_path = force_slow;
        let mut rx = register_exact_target(&mut manager, peer, encoder.clone());
        assert!(commit_batch(
            &mut manager,
            peer,
            ExactBatch {
                announce: vec![unicast.clone()],
                withdraw: vec![withdrawal],
                flowspec_announce: vec![flowspec.clone()],
                evpn_announce: vec![evpn.clone()],
                bgpls_announce: vec![bgpls.clone()],
                vpn_announce: vec![vpn.clone()],
                labeled_announce: vec![labeled.clone()],
                rtc_announce: vec![rtc.clone()],
                ..ExactBatch::default()
            }
        ));

        let update = rx.recv().await.map(delivered).unwrap();
        assert_eq!(update.announce.len(), 1);
        assert_eq!(
            update.unicast_withdrawals().copied().collect::<Vec<_>>(),
            vec![withdrawal]
        );
        assert_eq!(update.flowspec_announce.len(), 1);
        assert_eq!(update.evpn_announce.len(), 1);
        assert_eq!(update.bgpls_announce.len(), 1);
        assert_eq!(update.vpn_announce.len(), 1);
        assert_eq!(update.labeled_announce.len(), 1);
        assert_eq!(update.rtc_announce.len(), 1);
        assert_eq!(
            encoder.probe_batch_count(),
            1,
            "mixed announcements and withdrawals retain one nonempty exact batch"
        );
        assert_eq!(
            encoder.probed().into_iter().collect::<HashSet<_>>(),
            expected
        );
        assert_eq!(
            manager.test_exact_export_fast_path_hits,
            u64::from(!force_slow)
        );
        let snapshot = update.exact_export_snapshot.as_ref().unwrap();
        assert_eq!((snapshot.owner_id(), snapshot.generation()), (1, 21));
        assert!(manager.peer_unexportable.is_empty());
        outcomes.push(format!(
            "{:?}",
            (
                &update.announce,
                update.unicast_withdrawals().collect::<Vec<_>>(),
                &update.next_hop_override,
                &update.flowspec_announce,
                &update.evpn_announce,
                &update.bgpls_announce,
                &update.vpn_announce,
                &update.labeled_announce,
                &update.rtc_announce,
            )
        ));
    }
    assert_eq!(outcomes[0], outcomes[1]);
}

#[tokio::test]
async fn batched_probe_results_filter_the_matching_family_in_order() {
    let peer = peer_v4(Ipv4Addr::new(192, 0, 2, 22));
    let source = Ipv4Addr::new(198, 51, 100, 22);
    let unicast = make_route(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 22, 0), 24), source);
    let flowspec = make_flowspec_route(source);
    let evpn = make_evpn_imet(source, 221);
    let bgpls = make_bgpls_route(source, 0x42, 200);
    let vpn = make_vpn_rib_route(source, 44, 2044, 200);
    let labeled = make_labeled_rib_route(source, 45, 2045, 200);
    let rtc = make_rtc_rib_route(source, 46, 200);
    let rejected = HashSet::from([
        ExactExportKey::FlowSpec(flowspec.selection_key()),
        ExactExportKey::BgpLs(bgpls.key()),
        ExactExportKey::Labeled(labeled.key()),
    ]);
    let encoder = MockExactExportEncoder::accepting(22);
    encoder.set_profile(22, rejected.clone());
    let mut manager = test_manager();
    let mut rx = register_exact_target(&mut manager, peer, encoder);

    assert!(commit_batch(
        &mut manager,
        peer,
        ExactBatch {
            announce: vec![unicast],
            flowspec_announce: vec![flowspec],
            evpn_announce: vec![evpn],
            bgpls_announce: vec![bgpls],
            vpn_announce: vec![vpn],
            labeled_announce: vec![labeled],
            rtc_announce: vec![rtc],
            ..ExactBatch::default()
        }
    ));
    let update = rx.recv().await.map(delivered).unwrap();
    assert_eq!(update.announce.len(), 1);
    assert!(update.flowspec_announce.is_empty());
    assert_eq!(update.evpn_announce.len(), 1);
    assert!(update.bgpls_announce.is_empty());
    assert_eq!(update.vpn_announce.len(), 1);
    assert!(update.labeled_announce.is_empty());
    assert_eq!(update.rtc_announce.len(), 1);
    assert_eq!(manager.peer_unexportable[&peer], rejected);
}

#[test]
fn route_bearing_commit_without_encoder_fails_closed() {
    let peer = peer_v4(Ipv4Addr::new(192, 0, 2, 3));
    let route = make_route(
        Ipv4Prefix::new(Ipv4Addr::new(10, 0, 2, 0), 24),
        Ipv4Addr::new(198, 51, 100, 3),
    );
    let mut manager = test_manager();
    let (tx, mut rx) = mpsc::channel(1);
    manager.outbound_peers.insert(peer, tx);

    assert!(!commit_batch(
        &mut manager,
        peer,
        ExactBatch {
            announce: vec![route],
            ..ExactBatch::default()
        }
    ));
    assert!(!manager.adj_ribs_out.contains_key(&peer));
    assert!(rx.try_recv().map(delivered).is_err());
}

#[test]
fn mismatched_unicast_payload_is_unrepresentable_and_nonretryable() {
    let peer = peer_v4(Ipv4Addr::new(192, 0, 2, 34));
    let route = make_route(
        Ipv4Prefix::new(Ipv4Addr::new(10, 0, 34, 0), 24),
        Ipv4Addr::new(198, 51, 100, 34),
    );
    let encoder = MockExactExportEncoder::accepting(34);
    let mut manager = test_manager();
    let mut rx = register_exact_target(&mut manager, peer, encoder.clone());

    let announcements_longer = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        manager.try_send_and_commit_outbound_update(
            peer,
            OutboundCommitBatch::with_unicast(vec![route].into(), Vec::new().into()),
        )
    }));
    assert!(announcements_longer.is_err());

    let overrides_longer = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        manager.try_send_and_commit_outbound_update(
            peer,
            OutboundCommitBatch::with_unicast(Vec::new().into(), vec![None].into()),
        )
    }));
    assert!(overrides_longer.is_err());
    assert_eq!(encoder.probed().len(), 0);
    assert!(!manager.adj_ribs_out.contains_key(&peer));
    assert!(!manager.dirty_peers.contains(&peer));
    assert!(rx.try_recv().map(delivered).is_err());
}

#[tokio::test]
async fn malformed_batch_probe_cardinality_falls_back_to_scalar() {
    let peer = peer_v4(Ipv4Addr::new(192, 0, 2, 33));
    let route = make_route(
        Ipv4Prefix::new(Ipv4Addr::new(10, 0, 33, 0), 24),
        Ipv4Addr::new(198, 51, 100, 33),
    );
    let key = ExactExportKey::Unicast(route.prefix, route.path_id);
    let probed = Arc::new(Mutex::new(Vec::new()));
    let encoder = Arc::new(WrongCardinalityBatchEncoder {
        probed: Arc::clone(&probed),
    });
    let mut manager = test_manager();
    let mut rx = register_exact_target(&mut manager, peer, encoder);

    assert!(commit_batch(
        &mut manager,
        peer,
        ExactBatch {
            announce: vec![route],
            ..ExactBatch::default()
        }
    ));
    assert_eq!(rx.recv().await.map(delivered).unwrap().announce.len(), 1);
    assert_eq!(*probed.lock().unwrap(), vec![key]);
}

#[test]
fn missing_encoder_does_not_consume_retry_state() {
    let peer = peer_v4(Ipv4Addr::new(192, 0, 2, 4));
    let route = make_route(
        Ipv4Prefix::new(Ipv4Addr::new(10, 0, 3, 0), 24),
        Ipv4Addr::new(198, 51, 100, 4),
    );
    let key = ExactExportKey::Unicast(route.prefix, route.path_id);
    let mut manager = test_manager();
    let (tx, _rx) = mpsc::channel(1);
    manager.outbound_peers.insert(peer, tx);
    manager
        .peer_unexportable
        .insert(peer, HashSet::from([key.clone()]));
    manager
        .pending_otc_blocked
        .entry(peer)
        .or_default()
        .insert((route.prefix, route.path_id), route.clone());

    assert!(!commit_batch(
        &mut manager,
        peer,
        ExactBatch {
            withdraw: vec![(route.prefix, route.path_id)],
            ..ExactBatch::default()
        }
    ));
    assert!(manager.peer_unexportable[&peer].contains(&key));
    assert!(manager.pending_otc_blocked[&peer].contains_key(&(route.prefix, route.path_id)));
}

#[test]
fn rejection_pruning_follows_sparse_overlay_liveness() {
    let target = peer_v4(Ipv4Addr::new(192, 0, 2, 5));
    let source = peer_v4(Ipv4Addr::new(198, 51, 100, 5));
    let mut route = make_route(
        Ipv4Prefix::new(Ipv4Addr::new(10, 0, 4, 0), 24),
        Ipv4Addr::new(198, 51, 100, 5),
    );
    route.path_id = 42;
    // The rejected overlay records the outbound single-best identity, not
    // the source's inbound Add-Path ID.
    let key = ExactExportKey::Unicast(route.prefix, 0);
    let mut bgpls = make_bgpls_route(Ipv4Addr::new(198, 51, 100, 5), 0x55, 100);
    bgpls.path_id = 77;
    let bgpls_inbound_key = bgpls.key();
    let bgpls_key = ExactExportKey::BgpLs(bgpls_inbound_key.clone()).nlri_identity();
    let mut manager = test_manager();
    let mut rib = AdjRibIn::new(source);
    rib.insert(route.clone());
    rib.insert_bgpls(bgpls);
    manager.ribs.insert(source, rib);
    manager.register_unicast_announcer(source, route.prefix);
    manager
        .peer_unexportable
        .insert(target, HashSet::from([key.clone(), bgpls_key.clone()]));

    manager.prune_exact_export_rejections();
    assert!(manager.peer_unexportable[&target].contains(&key));
    assert!(manager.peer_unexportable[&target].contains(&bgpls_key));

    manager.retire_exact_export_rejections([ExactExportKey::Unicast(route.prefix, 42)]);
    assert!(
        manager.peer_unexportable[&target].contains(&key),
        "a surviving source path must retain the outbound rejection"
    );
    manager.retire_exact_export_rejections([ExactExportKey::BgpLs(bgpls_inbound_key.clone())]);
    assert!(
        manager.peer_unexportable[&target].contains(&bgpls_key),
        "opaque-family liveness must ignore the inbound Add-Path ID"
    );

    manager
        .ribs
        .get_mut(&source)
        .unwrap()
        .withdraw(&route.prefix, 42);
    manager.retire_exact_export_rejections([ExactExportKey::Unicast(route.prefix, 42)]);
    assert!(!manager.peer_unexportable[&target].contains(&key));
    manager
        .ribs
        .get_mut(&source)
        .unwrap()
        .withdraw_bgpls(&bgpls_inbound_key);
    manager.retire_exact_export_rejections([ExactExportKey::BgpLs(bgpls_inbound_key)]);
    assert!(!manager.peer_unexportable.contains_key(&target));
}

async fn peer_up_with_encoder(
    tx: &mpsc::Sender<RibUpdate>,
    peer: PeerId,
    encoder: Arc<dyn ExactExportEncoder>,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    tx.send(RibUpdate::SetPeerExportEncoder {
        peer,
        session_id: 7,
        encoder,
    })
    .await
    .unwrap();
    let (out_tx, mut out_rx) = mpsc::channel(64);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 7,
        peer,
        peer_asn: 65_100,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: out_tx,
        export_policy: None,
        sendable_families: ipv4_sendable(),
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: Vec::new(),
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();
    drain_eor(&mut out_rx).await;
    out_rx
}

#[tokio::test]
async fn confirmed_ipv6_unlock_probes_restored_table_once() {
    let (tx, rx) = mpsc::channel(32);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let actor = tokio::spawn(manager.run());
    let peer = peer_v4(Ipv4Addr::new(192, 0, 2, 81));
    let encoder = ReusableExactExportEncoder::new(81, 81);
    let ipv6 = (Afi::Ipv6, Safi::Unicast);
    tx.send(RibUpdate::SetPeerWithheldFamilies {
        peer,
        session_id: 7,
        families: vec![(ipv6, ExactExportErrorCode::MissingIpv6NextHop)],
    })
    .await
    .unwrap();
    let mut outbound = peer_up_with_encoder(&tx, peer, encoder.clone()).await;
    let source = Ipv4Addr::new(198, 51, 100, 81);
    let v4 = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let v6 = Ipv6Prefix::new("2001:db8:81::".parse().unwrap(), 48);
    let mut route = make_route(v4, source);
    route.prefix = Prefix::V6(v6);

    tx.send(registering_peer_up(peer_v4(source), 0))
        .await
        .unwrap();
    tx.send(RibUpdate::RoutesReceived {
        peer: peer_v4(source),
        session_id: 0,
        announced: vec![route],
        withdrawn: Vec::new(),
        flowspec_announced: Vec::new(),
        flowspec_withdrawn: Vec::new(),
        evpn_announced: Vec::new(),
        evpn_withdrawn: Vec::new(),
        validated_with: None,
    })
    .await
    .unwrap();
    query_best_routes(&tx).await;
    assert_eq!(encoder.probe_count(), 0, "withheld table stays unprobed");

    tx.send(RibUpdate::PeerFamilySendable {
        peer,
        session_id: 7,
        family: ipv6,
        add_path_send_limit: None,
    })
    .await
    .unwrap();
    let update = fixture_update(outbound.recv()).await;
    assert_eq!(update.announce.len(), 1, "restored route exported");
    assert_eq!(update.announce[0].prefix, Prefix::V6(v6));
    assert_eq!(encoder.probe_count(), 1, "one route, one encode probe");

    // Stale session unlock does not re-encode the table.
    tx.send(RibUpdate::PeerFamilySendable {
        peer,
        session_id: 8,
        family: ipv6,
        add_path_send_limit: None,
    })
    .await
    .unwrap();
    query_best_routes(&tx).await;
    assert_eq!(encoder.probe_count(), 1, "stale session unlock is ignored");

    // The old unconditional refresh forced the same table through a second
    // encode even though Adj-RIB-Out already held its route.
    let (reply, response) = tokio::sync::oneshot::channel();
    tx.send(RibUpdate::RefreshPeerOutbound {
        peer,
        reply,
        done: None,
    })
    .await
    .unwrap();
    response.await.unwrap().unwrap();
    assert_eq!(
        encoder.probe_count(),
        2,
        "control demonstrates duplicate work"
    );
    drop(tx);
    actor.await.unwrap();
}

async fn vpn_peer_up_with_encoder(
    tx: &mpsc::Sender<RibUpdate>,
    peer: PeerId,
    encoder: Arc<dyn ExactExportEncoder>,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    tx.send(RibUpdate::SetPeerExportEncoder {
        peer,
        session_id: 9,
        encoder,
    })
    .await
    .unwrap();
    let (out_tx, mut out_rx) = mpsc::channel(64);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 9,
        peer,
        peer_asn: 65_100,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: out_tx,
        export_policy: None,
        sendable_families: vpn_sendable(),
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: Vec::new(),
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();
    drain_eor(&mut out_rx).await;
    out_rx
}

async fn add_path_peer_up_with_encoder(
    tx: &mpsc::Sender<RibUpdate>,
    peer: PeerId,
    encoder: Arc<dyn ExactExportEncoder>,
    send_max: u32,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    tx.send(RibUpdate::SetPeerExportEncoder {
        peer,
        session_id: 8,
        encoder,
    })
    .await
    .unwrap();
    let (out_tx, mut out_rx) = mpsc::channel(64);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 8,
        peer,
        peer_asn: 65_100,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: out_tx,
        export_policy: None,
        sendable_families: ipv4_sendable(),
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: add_path_limits(ipv4_sendable(), send_max),
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();
    drain_eor(&mut out_rx).await;
    out_rx
}

async fn advertised_count(tx: &mpsc::Sender<RibUpdate>, peer: PeerId) -> usize {
    let (reply, result) = oneshot::channel();
    tx.send(RibUpdate::QueryAdvertisedCount { peer, reply })
        .await
        .unwrap();
    result.await.unwrap()
}

async fn advertised_families(
    tx: &mpsc::Sender<RibUpdate>,
    peer: PeerId,
) -> Vec<((Afi, Safi), u64)> {
    let (reply, result) = oneshot::channel();
    tx.send(RibUpdate::QueryNeighborRibSnapshots {
        peers: vec![peer],
        comparison: None,
        include_retained: crate::update::RetainedRows::None,
        reply,
    })
    .await
    .unwrap();
    result
        .await
        .unwrap()
        .snapshots
        .remove(0)
        .advertised_families
}

async fn advertised_routes(tx: &mpsc::Sender<RibUpdate>, peer: PeerId) -> Vec<Route> {
    collect_advertised_routes(tx, peer).await
}

async fn update_group(tx: &mpsc::Sender<RibUpdate>, peer: PeerId) -> String {
    let (reply, result) = oneshot::channel();
    tx.send(RibUpdate::QueryPeerUpdateGroup { peer, reply })
        .await
        .unwrap();
    result.await.unwrap()
}

#[test]
fn cached_success_rechecks_target_ceiling_and_emits_owed_withdrawal() {
    let source = peer_v4(Ipv4Addr::new(192, 0, 2, 40));
    let limited = peer_v4(Ipv4Addr::new(192, 0, 2, 41));
    let source_encoder = ReusableExactExportEncoder::with_limits(40, 77, 512, 4_096);
    let limited_encoder = ReusableExactExportEncoder::with_limits(41, 77, 512, 128);
    let mut manager = test_manager();
    let mut source_rx = register_exact_target(&mut manager, source, source_encoder.clone());
    let mut limited_rx = register_exact_target(&mut manager, limited, limited_encoder.clone());

    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 116, 0), 24);
    let route = make_route(prefix, Ipv4Addr::new(198, 51, 100, 40));
    let key = ExactExportKey::Unicast(route.prefix, route.path_id);
    let route_identity = (route.prefix, route.path_id);
    let announce: Arc<Vec<Route>> = vec![route].into();
    let next_hop_override: Arc<Vec<Option<rustbgpd_policy::NextHopAction>>> = vec![None].into();
    let mut cache = crate::manager::distribution::SharedUnicastProbeCache::default();

    assert!(commit_shared_unicast_with_cache(
        &mut manager,
        source,
        Arc::clone(&announce),
        Arc::clone(&next_hop_override),
        HashSet::new(),
        &mut cache,
    ));
    let source_update = source_rx.try_recv().map(delivered).unwrap();
    assert_eq!(source_update.announce.len(), 1);
    assert_eq!(source_update.unicast_withdrawals().count(), 0);
    assert_eq!(source_encoder.probe_count(), 1);

    assert!(commit_shared_unicast_with_cache(
        &mut manager,
        limited,
        Arc::clone(&announce),
        Arc::clone(&next_hop_override),
        HashSet::from([key.clone()]),
        &mut cache,
    ));
    let limited_update = limited_rx.try_recv().map(delivered).unwrap();
    assert!(limited_update.announce.is_empty());
    assert_eq!(
        limited_update
            .unicast_withdrawals()
            .copied()
            .collect::<Vec<_>>(),
        vec![route_identity]
    );
    assert!(manager.peer_unexportable[&limited].contains(&key));
    assert_eq!(
        limited_encoder.probe_count(),
        0,
        "the limited target must reject by rechecking the cached encoded length"
    );
}

#[test]
fn clean_group_all_success_preserves_shared_payload_and_target_snapshot_fence() {
    let source = peer_v4(Ipv4Addr::new(198, 51, 100, 42));
    let target = peer_v4(Ipv4Addr::new(192, 0, 2, 42));
    let encoder = ReusableExactExportEncoder::new(4_242, 17);
    let mut manager = test_manager();
    let mut rx = register_exact_target(&mut manager, target, encoder);
    let route = make_route(
        Ipv4Prefix::new(Ipv4Addr::new(203, 0, 117, 0), 24),
        Ipv4Addr::new(198, 51, 100, 42),
    );
    let deltas = [crate::manager::update_groups::GroupDelta {
        local_source: None,
        prefix: route.prefix,
        path_id: route.path_id,
        new: Some((route.clone(), None)),
        old_source: Some(source),
        prior_source_attrs: None,
        prior: None,
        policy_label: None,
        source_attrs: None,
        lane: None,
    }];
    let announce: Arc<Vec<Route>> = vec![route].into();
    let next_hop_override: Arc<Vec<Option<rustbgpd_policy::NextHopAction>>> = vec![None].into();
    let mut cache = crate::manager::distribution::SharedUnicastProbeCache::default();

    assert!(commit_shared_unicast_with_precommit(
        &mut manager,
        target,
        Arc::clone(&announce),
        Arc::clone(&next_hop_override),
        HashSet::new(),
        &mut cache,
        Some(crate::manager::distribution::LazyCleanGroupPrior {
            peer: target,
            deltas: &deltas,
        }),
    ));
    let update = rx.try_recv().map(delivered).unwrap();
    assert!(Arc::ptr_eq(&update.announce, &announce));
    assert!(Arc::ptr_eq(&update.next_hop_override, &next_hop_override));
    let snapshot = update.exact_export_snapshot.unwrap();
    assert_eq!(snapshot.owner_id(), 4_242);
    assert_eq!(snapshot.generation(), 1);
    assert!(!manager.peer_unexportable.contains_key(&target));
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one fixture keeps prior delivery, grouped ownership, cached rejection and the owed withdrawal together"
)]
fn clean_group_cached_failure_materializes_prior_and_emits_owed_withdrawal() {
    let source = peer_v4(Ipv4Addr::new(192, 0, 2, 43));
    let limited = peer_v4(Ipv4Addr::new(192, 0, 2, 44));
    let source_encoder = ReusableExactExportEncoder::with_limits(43, 88, 8_192, 65_535);
    let limited_encoder = ReusableExactExportEncoder::with_limits(44, 88, 8_192, 4_096);
    let mut manager = test_manager();
    let mut source_rx = register_exact_target(&mut manager, source, source_encoder.clone());
    let mut limited_rx =
        register_exact_target(&mut manager, limited, MockExactExportEncoder::accepting(1));
    let route = make_route(
        Ipv4Prefix::new(Ipv4Addr::new(203, 0, 118, 0), 24),
        Ipv4Addr::new(198, 51, 100, 43),
    );
    let key = ExactExportKey::Unicast(route.prefix, route.path_id);
    let route_identity = (route.prefix, route.path_id);
    let mut old_route = route.clone();
    AttrSet::edit(&mut old_route.attributes, |attrs| {
        attrs.push(rustbgpd_wire::PathAttribute::Med(1));
    });
    assert!(commit_batch(
        &mut manager,
        limited,
        ExactBatch {
            announce: vec![old_route.clone()],
            ..ExactBatch::default()
        },
    ));
    assert_eq!(
        limited_rx.try_recv().map(delivered).unwrap().announce.len(),
        1
    );
    manager
        .peer_export_encoders
        .insert(limited, limited_encoder.clone());
    let prefixes = HashSet::from([route.prefix]);
    let mut memo = crate::manager::distribution::ExportMemo::default();
    manager
        .peer_sendable_families
        .insert(limited, vec![(Afi::Ipv4, Safi::Unicast)]);
    manager
        .loc_rib
        .recompute(old_route.prefix, std::iter::once(&old_route));
    manager.ensure_group_table(7, limited);
    manager.update_groups.members.insert(
        limited,
        crate::manager::update_groups::GroupMembership::Grouped(7),
    );
    manager
        .group_ribs
        .get_mut(&7)
        .unwrap()
        .members
        .insert(limited);
    assert_eq!(manager.grouped_member_of(limited), Some(7));
    manager
        .loc_rib
        .recompute(route.prefix, std::iter::once(&route));
    let deltas = manager
        .stage_update_groups(&prefixes, &prefixes, &mut memo, None)
        .0
        .remove(&7)
        .unwrap()
        .deltas;
    assert!(
        deltas[0].prior.is_none(),
        "plain groups retain no boxed old slot"
    );
    assert_eq!(deltas[0].old_source, Some(old_route.peer));
    assert!(
        deltas[0].prior_source_attrs.is_none(),
        "untagged source has no sparse control residue"
    );
    manager.adj_ribs_out.remove(&limited);
    let announce: Arc<Vec<Route>> = vec![route].into();
    let next_hop_override: Arc<Vec<Option<rustbgpd_policy::NextHopAction>>> = vec![None].into();
    let mut cache = crate::manager::distribution::SharedUnicastProbeCache::default();

    assert!(commit_shared_unicast_with_cache(
        &mut manager,
        source,
        Arc::clone(&announce),
        Arc::clone(&next_hop_override),
        HashSet::new(),
        &mut cache,
    ));
    assert_eq!(
        source_rx.try_recv().map(delivered).unwrap().announce.len(),
        1
    );
    assert!(
        !manager.adj_ribs_out.contains_key(&limited),
        "the owed withdrawal must depend on the lazy group prior, not a private fallback"
    );
    let prior_visits = observe_group_prior_materialization(&mut manager);
    assert!(manager.with_replacement_readiness(|manager| {
        commit_shared_unicast_with_precommit(
            manager,
            limited,
            Arc::clone(&announce),
            Arc::clone(&next_hop_override),
            HashSet::new(),
            &mut cache,
            Some(crate::manager::distribution::LazyCleanGroupPrior {
                peer: limited,
                deltas: &deltas,
            }),
        )
    }));
    let limited_update = limited_rx.try_recv().map(delivered).unwrap();
    assert!(limited_update.announce.is_empty());
    assert_eq!(
        limited_update
            .unicast_withdrawals()
            .copied()
            .collect::<Vec<_>>(),
        vec![route_identity]
    );
    assert!(manager.peer_unexportable[&limited].contains(&key));
    assert!(prior_visits.load(Ordering::Relaxed) > 0);
    assert_eq!(source_encoder.probe_count(), 1);
    assert_eq!(
        limited_encoder.probe_count(),
        0,
        "the target must apply its ceiling to the shared encoded length"
    );
}

#[test]
fn clean_plain_shared_withdrawal_skips_prior_materialization() {
    let member = PeerId::from_addr(Ipv4Addr::new(10, 220, 4, 7).into());
    let source = Ipv4Addr::new(192, 0, 2, 1);
    let route = make_route(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 118, 1), 32), source);
    let key = (route.prefix, route.path_id);
    let mut manager = test_manager();
    manager.loc_rib.recompute(key.0, std::iter::once(&route));
    let (outbound, mut receiver) = mpsc::channel(16);
    manager.handle_update(super::update_groups_recovery::peer_up(
        member, outbound, None,
    ));
    let delivered = receiver.try_recv().map(delivered).unwrap();
    assert_eq!(delivered.announce.len(), 1);
    assert_eq!(
        (delivered.announce[0].prefix, delivered.announce[0].path_id),
        key
    );
    while receiver.try_recv().is_ok() {}
    let gid = manager.grouped_member_of(member).unwrap();
    assert!(!manager.group_ribs[&gid].per_client_best);
    assert!(!manager.peer_rs_control.contains_key(&member));
    assert!(!manager.peer_unexportable.contains_key(&member));
    assert!(!manager.outbound_prefix_limits.contains_key(&member));
    assert!(manager.pending_group_admitted.get(&member).is_none());
    assert!(manager.loc_rib.recompute(key.0, std::iter::empty()));
    let prefixes = HashSet::from([key.0]);
    let stage = manager
        .stage_update_groups(
            &prefixes,
            &prefixes,
            &mut crate::manager::distribution::ExportMemo::default(),
            None,
        )
        .0
        .remove(&gid)
        .unwrap();
    assert_eq!(stage.shared_withdraw.as_slice(), &[key]);
    assert!(stage.shared_applies_to(member));
    let prior_visits = observe_group_prior_materialization(&mut manager);
    let mut cache = crate::manager::distribution::SharedUnicastProbeCache::default();
    assert!(manager.with_replacement_readiness(|manager| {
        manager
            .try_send_and_commit_outbound_update_with_group_prior(
                member,
                OutboundCommitBatch {
                    shared_withdraw: Some(crate::SharedWithdrawals::from_shared(
                        &stage.shared_withdraw,
                    )),
                    ..OutboundCommitBatch::with_unicast(
                        Arc::clone(&stage.shared_announce),
                        Arc::clone(&stage.shared_nh),
                    )
                },
                crate::fast_hash::FastSet::default(),
                Some(crate::manager::distribution::SharedUnicastPrecommit {
                    group_id: gid,
                    probe_cache: &mut cache,
                    lazy_group_prior: Some(crate::manager::distribution::LazyCleanGroupPrior {
                        peer: member,
                        deltas: &stage.deltas,
                    }),
                    paced_job: crate::manager::initial_member_replay::PacedJob::GroupedDistribution,
                }),
            )
            .is_ok()
    }));
    let withdrawn = receiver.try_recv().unwrap();
    assert_eq!(
        withdrawn.unicast_withdrawals().copied().collect::<Vec<_>>(),
        vec![key]
    );
    assert!(withdrawn.announce.is_empty());
    assert!(Arc::ptr_eq(
        withdrawn.shared_withdraw.as_shared().unwrap(),
        &stage.shared_withdraw
    ));
    assert_eq!(withdrawn.withdraw.capacity(), 0);
    assert_eq!(prior_visits.load(Ordering::Relaxed), 0);
    assert!(receiver.try_recv().is_err());
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one scenario pins prior rejection, sibling isolation and retained shared ownership"
)]
fn shared_withdrawal_filter_is_member_local() {
    let mut manager = test_manager();
    let members = [
        peer_v4(Ipv4Addr::new(10, 220, 4, 8)),
        peer_v4(Ipv4Addr::new(10, 220, 4, 9)),
    ];
    let routes = [1, 2].map(|octet| {
        make_route(
            Ipv4Prefix::new(Ipv4Addr::new(203, 0, 118, octet), 32),
            Ipv4Addr::new(192, 0, 2, 1),
        )
    });
    let keys = routes.each_ref().map(|route| (route.prefix, route.path_id));
    let prior = keys.map(|(prefix, path_id)| ExactExportKey::Unicast(prefix, path_id));
    for route in &routes {
        manager
            .loc_rib
            .recompute(route.prefix, std::iter::once(route));
    }
    let mut receivers = members.map(|member| {
        let (outbound, mut receiver) = mpsc::channel(16);
        manager.handle_update(super::update_groups_recovery::peer_up(
            member, outbound, None,
        ));
        assert_eq!(receiver.try_recv().unwrap().announce.len(), 2);
        while receiver.try_recv().is_ok() {}
        receiver
    });
    let gid = manager.grouped_member_of(members[0]).unwrap();
    assert_eq!(manager.grouped_member_of(members[1]), Some(gid));
    let encoder = MockExactExportEncoder::accepting(1);
    encoder.set_profile(2, [ExactExportKey::Unicast(keys[0].0, keys[0].1)]);
    manager.peer_export_encoders.insert(members[1], encoder);
    assert!(
        manager
            .try_send_and_commit_outbound_update_with_group_prior(
                members[1],
                OutboundCommitBatch {
                    force_unicast_replay: true,
                    ..OutboundCommitBatch::with_unicast(
                        vec![routes[0].clone()].into(),
                        vec![None].into()
                    )
                },
                prior.iter().cloned().collect(),
                None,
            )
            .is_ok()
    );
    assert_eq!(
        receivers[1]
            .try_recv()
            .unwrap()
            .unicast_withdrawals()
            .copied()
            .collect::<Vec<_>>(),
        vec![keys[0]]
    );
    for key in &keys {
        assert!(manager.loc_rib.recompute(key.0, std::iter::empty()));
    }
    let prefixes = keys.iter().map(|key| key.0).collect();
    let stage = manager
        .stage_update_groups(
            &prefixes,
            &prefixes,
            &mut crate::manager::distribution::ExportMemo::default(),
            None,
        )
        .0
        .remove(&gid)
        .unwrap();
    let staged = stage.shared_withdraw.as_ref().clone();
    assert_eq!(
        staged.iter().copied().collect::<HashSet<_>>(),
        HashSet::from(keys)
    );
    for member in members {
        assert!(
            manager
                .try_send_and_commit_outbound_update_with_group_prior(
                    member,
                    OutboundCommitBatch {
                        shared_withdraw: Some(crate::SharedWithdrawals::from_shared(
                            &stage.shared_withdraw
                        )),
                        ..OutboundCommitBatch::default()
                    },
                    prior.iter().cloned().collect(),
                    None,
                )
                .is_ok()
        );
    }
    let clean = receivers[0].try_recv().unwrap();
    let filtered = receivers[1].try_recv().unwrap();
    assert_eq!(
        clean.unicast_withdrawals().copied().collect::<Vec<_>>(),
        staged
    );
    assert!(Arc::ptr_eq(
        clean.shared_withdraw.as_shared().unwrap(),
        &stage.shared_withdraw
    ));
    assert_eq!(clean.withdraw.capacity(), 0);
    assert_eq!(
        filtered.unicast_withdrawals().copied().collect::<Vec<_>>(),
        vec![keys[1]]
    );
    assert!(filtered.shared_withdraw.is_empty());
    assert_eq!(stage.shared_withdraw.as_slice(), staged.as_slice());
    assert!(!manager.peer_unexportable.contains_key(&members[1]));
}

#[test]
fn shared_withdrawal_keeps_an_exact_rejection_suffix() {
    let member = peer_v4(Ipv4Addr::new(10, 220, 4, 10));
    let mut manager = test_manager();
    let routes = [3, 4].map(|octet| {
        make_route(
            Ipv4Prefix::new(Ipv4Addr::new(203, 0, 118, octet), 32),
            Ipv4Addr::new(192, 0, 2, 1),
        )
    });
    let keys = routes.each_ref().map(|route| (route.prefix, route.path_id));
    for route in &routes {
        manager
            .loc_rib
            .recompute(route.prefix, std::iter::once(route));
    }
    let (outbound, mut receiver) = mpsc::channel(16);
    manager.handle_update(super::update_groups_recovery::peer_up(
        member, outbound, None,
    ));
    assert_eq!(receiver.try_recv().unwrap().announce.len(), 2);
    while receiver.try_recv().is_ok() {}
    let gid = manager.grouped_member_of(member).unwrap();
    let encoder = MockExactExportEncoder::accepting(1);
    encoder.set_profile(2, [ExactExportKey::Unicast(keys[1].0, keys[1].1)]);
    manager.peer_export_encoders.insert(member, encoder);
    assert!(manager.loc_rib.recompute(keys[0].0, std::iter::empty()));
    let mut changed = routes[1].clone();
    AttrSet::edit(&mut changed.attributes, |attrs| {
        attrs.push(rustbgpd_wire::PathAttribute::Med(42));
    });
    assert!(
        manager
            .loc_rib
            .recompute(changed.prefix, std::iter::once(&changed))
    );
    let prefixes = keys.iter().map(|key| key.0).collect();
    let stage = manager
        .stage_update_groups(
            &prefixes,
            &prefixes,
            &mut crate::manager::distribution::ExportMemo::default(),
            None,
        )
        .0
        .remove(&gid)
        .unwrap();
    assert_eq!(stage.shared_withdraw.as_slice(), &[keys[0]]);
    assert_eq!(stage.shared_announce.len(), 1);
    assert!(
        manager
            .try_send_and_commit_outbound_update_with_group_prior(
                member,
                OutboundCommitBatch {
                    shared_withdraw: Some(crate::SharedWithdrawals::from_shared(
                        &stage.shared_withdraw
                    )),
                    ..OutboundCommitBatch::with_unicast(
                        Arc::clone(&stage.shared_announce),
                        Arc::clone(&stage.shared_nh)
                    )
                },
                keys.iter()
                    .map(|&(prefix, path_id)| ExactExportKey::Unicast(prefix, path_id))
                    .collect(),
                None,
            )
            .is_ok()
    );
    let update = receiver.try_recv().unwrap();
    assert!(update.announce.is_empty());
    assert_eq!(
        update.unicast_withdrawals().copied().collect::<Vec<_>>(),
        keys
    );
    assert!(Arc::ptr_eq(
        update.shared_withdraw.as_shared().unwrap(),
        &stage.shared_withdraw
    ));
    assert_eq!(update.withdraw, vec![keys[1]]);
    assert_eq!(
        update.withdraw.capacity(),
        1,
        "the detached shared prefix is freed promptly"
    );
    assert_eq!(stage.shared_withdraw.as_slice(), &[keys[0]]);
}

#[test]
fn clean_group_overlay_blocks_fast_path_and_retains_unrelated_family() {
    let source = peer_v4(Ipv4Addr::new(198, 51, 100, 45));
    let target = peer_v4(Ipv4Addr::new(192, 0, 2, 45));
    let encoder = ReusableExactExportEncoder::new(45, 19);
    let mut manager = test_manager();
    let mut rx = register_exact_target(&mut manager, target, encoder);
    let route = make_route(
        Ipv4Prefix::new(Ipv4Addr::new(203, 0, 119, 0), 24),
        Ipv4Addr::new(198, 51, 100, 45),
    );
    let route_key = ExactExportKey::Unicast(route.prefix, route.path_id);
    let unrelated_key = ExactExportKey::FlowSpec(
        make_flowspec_route(Ipv4Addr::new(198, 51, 100, 45)).selection_key(),
    );
    manager.set_exact_export_rejection(target, route_key.clone(), true);
    manager.set_exact_export_rejection(target, unrelated_key.clone(), true);
    let deltas = [crate::manager::update_groups::GroupDelta {
        local_source: None,
        prefix: route.prefix,
        path_id: route.path_id,
        new: Some((route.clone(), None)),
        old_source: Some(source),
        prior_source_attrs: None,
        prior: None,
        policy_label: None,
        source_attrs: None,
        lane: None,
    }];
    let announce: Arc<Vec<Route>> = vec![route].into();
    let next_hop_override: Arc<Vec<Option<rustbgpd_policy::NextHopAction>>> = vec![None].into();
    let mut cache = crate::manager::distribution::SharedUnicastProbeCache::default();

    assert!(commit_shared_unicast_with_precommit(
        &mut manager,
        target,
        announce,
        next_hop_override,
        HashSet::new(),
        &mut cache,
        Some(crate::manager::distribution::LazyCleanGroupPrior {
            peer: target,
            deltas: &deltas,
        }),
    ));
    assert_eq!(rx.try_recv().map(delivered).unwrap().announce.len(), 1);
    let overlay = &manager.peer_unexportable[&target];
    assert!(!overlay.contains(&route_key));
    assert!(overlay.contains(&unrelated_key));
}

#[tokio::test]
async fn grouped_shared_unicast_probes_once_per_compatible_wire_profile() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let mut receivers = Vec::new();
    let mut encoders = Vec::new();
    for octet in 10..74 {
        let peer = peer_v4(Ipv4Addr::new(192, 0, 2, octet));
        let encoder = ReusableExactExportEncoder::new(u64::from(octet), u64::from(octet % 2));
        receivers.push(peer_up_with_encoder(&tx, peer, encoder.clone()).await);
        encoders.push(encoder);
        assert_eq!(update_group(&tx, peer).await, "group:0");
    }

    let source = Ipv4Addr::new(198, 51, 100, 1);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);

    tx.send(registering_peer_up(peer_v4(source), 0))
        .await
        .unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(source),
        announced: vec![make_route(prefix, source)],
        withdrawn: Vec::new(),
        flowspec_announced: Vec::new(),
        flowspec_withdrawn: Vec::new(),
        evpn_announced: Vec::new(),
        evpn_withdrawn: Vec::new(),
        validated_with: None,
    })
    .await
    .unwrap();

    for receiver in &mut receivers {
        assert_eq!(fixture_update(receiver.recv()).await.announce.len(), 1);
    }
    assert_eq!(
        encoders
            .iter()
            .map(|encoder| encoder.probe_count())
            .sum::<usize>(),
        2,
        "64 grouped members across two compatible wire profiles should require two encodes"
    );

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn grouped_shared_unicast_does_not_reuse_when_snapshot_refuses() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let a = peer_v4(Ipv4Addr::new(192, 0, 2, 20));
    let b = peer_v4(Ipv4Addr::new(192, 0, 2, 21));
    let encoder_a = MockExactExportEncoder::accepting(41);
    let encoder_b = MockExactExportEncoder::accepting(41);
    let mut receiver_a = peer_up_with_encoder(&tx, a, encoder_a.clone()).await;
    let mut receiver_b = peer_up_with_encoder(&tx, b, encoder_b.clone()).await;
    assert_eq!(update_group(&tx, a).await, "group:0");
    assert_eq!(update_group(&tx, b).await, "group:0");

    let source = Ipv4Addr::new(198, 51, 100, 2);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 114, 0), 24);

    tx.send(registering_peer_up(peer_v4(source), 0))
        .await
        .unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(source),
        announced: vec![make_route(prefix, source)],
        withdrawn: Vec::new(),
        flowspec_announced: Vec::new(),
        flowspec_withdrawn: Vec::new(),
        evpn_announced: Vec::new(),
        evpn_withdrawn: Vec::new(),
        validated_with: None,
    })
    .await
    .unwrap();

    assert_eq!(
        receiver_a
            .recv()
            .await
            .map(delivered)
            .unwrap()
            .announce
            .len(),
        1
    );
    assert_eq!(
        receiver_b
            .recv()
            .await
            .map(delivered)
            .unwrap()
            .announce
            .len(),
        1
    );
    assert_eq!(
        encoder_a.probed().len() + encoder_b.probed().len(),
        2,
        "the trait's default refusal must preserve one exact probe per member"
    );

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn grouped_shared_unicast_falls_back_on_wrong_reuse_cardinality() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let a = peer_v4(Ipv4Addr::new(192, 0, 2, 30));
    let b = peer_v4(Ipv4Addr::new(192, 0, 2, 31));
    let encoder_a = ReusableExactExportEncoder::with_wrong_reuse_cardinality(30, 9);
    let encoder_b = ReusableExactExportEncoder::with_wrong_reuse_cardinality(31, 9);
    let mut receiver_a = peer_up_with_encoder(&tx, a, encoder_a.clone()).await;
    let mut receiver_b = peer_up_with_encoder(&tx, b, encoder_b.clone()).await;
    assert_eq!(update_group(&tx, a).await, "group:0");
    assert_eq!(update_group(&tx, b).await, "group:0");

    let source = Ipv4Addr::new(198, 51, 100, 3);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 115, 0), 24);

    tx.send(registering_peer_up(peer_v4(source), 0))
        .await
        .unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(source),
        announced: vec![make_route(prefix, source)],
        withdrawn: Vec::new(),
        flowspec_announced: Vec::new(),
        flowspec_withdrawn: Vec::new(),
        evpn_announced: Vec::new(),
        evpn_withdrawn: Vec::new(),
        validated_with: None,
    })
    .await
    .unwrap();

    assert_eq!(
        receiver_a
            .recv()
            .await
            .map(delivered)
            .unwrap()
            .announce
            .len(),
        1
    );
    assert_eq!(
        receiver_b
            .recv()
            .await
            .map(delivered)
            .unwrap()
            .announce
            .len(),
        1
    );
    assert_eq!(
        encoder_a.probe_count() + encoder_b.probe_count(),
        2,
        "wrong reuse cardinality must fall back to each target's exact batch probe"
    );

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn grouped_link_local_scope_change_withdraws_and_restores_with_fixed_profile() {
    let (tx, rx) = mpsc::channel(32);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());
    let target = peer_v4(Ipv4Addr::new(192, 0, 2, 10));
    let source = Ipv4Addr::new(198, 51, 100, 10);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let encoder = MockExactExportEncoder::accepting(1);
    encoder.config.write().unwrap().required_scope = Some(crate::route::NextHopScope {
        interface: Arc::from("eth1"),
        ifindex: 7,
    });
    let mut out_rx = peer_up_with_encoder(&tx, target, encoder.clone()).await;
    let mut route = make_route(prefix, source);
    route.next_hop = "fe80::1".parse().unwrap();
    tx.send(registering_peer_up(peer_v4(source), 0))
        .await
        .unwrap();
    // Only the source scope changes: no profile replacement or route refresh
    // may be needed to withdraw and restore the same peer/key/next-hop.
    for (step, ifindex) in [7, 8, 7, 7].into_iter().enumerate() {
        route.next_hop_scope = Some(Box::new(crate::route::NextHopScope {
            interface: Arc::from("eth1"),
            ifindex,
        }));

        tx.send(RibUpdate::RoutesReceived {
            session_id: 0,
            peer: peer_v4(source),
            announced: vec![route.clone()],
            withdrawn: Vec::new(),
            flowspec_announced: Vec::new(),
            flowspec_withdrawn: Vec::new(),
            evpn_announced: Vec::new(),
            evpn_withdrawn: Vec::new(),
            validated_with: None,
        })
        .await
        .unwrap();
        let best = query_best_routes(&tx).await;
        assert_eq!(best.len(), 1);
        assert_eq!(best[0].next_hop_scope, route.next_hop_scope);
        if step == 3 {
            assert!(matches!(
                out_rx.try_recv().map(delivered),
                Err(mpsc::error::TryRecvError::Empty)
            ));
            continue;
        }
        let update = out_rx
            .try_recv()
            .map(delivered)
            .expect("scope change reaches outbound state");
        if ifindex == 7 {
            assert_eq!(update.announce.len(), 1);
            assert_eq!(update.announce[0].next_hop_scope, route.next_hop_scope);
            assert_eq!(update.unicast_withdrawals().count(), 0);
            assert_eq!(advertised_count(&tx, target).await, 1);
        } else {
            assert!(update.announce.is_empty());
            assert_eq!(
                update.unicast_withdrawals().copied().collect::<Vec<_>>(),
                vec![(route.prefix, route.path_id)]
            );
            assert_eq!(advertised_count(&tx, target).await, 0);
        }
        assert_eq!(encoder.snapshot().generation(), 1);
    }
    drop(tx);
    handle.await.unwrap();
}

/// A refresh must withdraw a previously delivered row when its exact probe
/// starts failing, but never withdraw an already rejected row again. Removing
/// lazy current-group prior materialization makes the first refresh fail.
#[tokio::test]
async fn grouped_refresh_probe_failure_withdraws_once_and_recovers_like_private() {
    let mut streams = Vec::new();
    for force_ungrouped in [false, true] {
        let (tx, rx) = mpsc::channel(64);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        manager.test_force_ungrouped = force_ungrouped;
        let handle = tokio::spawn(manager.run());
        let peer = peer_v4(Ipv4Addr::new(192, 0, 2, 51));
        let source = Ipv4Addr::new(198, 51, 100, 51);
        let delivered = make_route(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24), source);
        let rejected = make_route(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 114, 0), 24), source);
        let delivered_key = ExactExportKey::Unicast(delivered.prefix, delivered.path_id);
        let rejected_key = ExactExportKey::Unicast(rejected.prefix, rejected.path_id);
        let encoder = MockExactExportEncoder::accepting(51);
        encoder.set_profile(51, [rejected_key.clone()]);
        let mut output = peer_up_with_encoder(&tx, peer, encoder.clone()).await;
        if !force_ungrouped {
            assert_eq!(update_group(&tx, peer).await, "group:0");
        }

        tx.send(registering_peer_up(peer_v4(source), 0))
            .await
            .unwrap();
        tx.send(RibUpdate::RoutesReceived {
            session_id: 0,
            peer: peer_v4(source),
            announced: vec![delivered.clone(), rejected],
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        })
        .await
        .unwrap();
        let initial = fixture_delivery(output.recv()).await.unwrap();
        assert_eq!(initial.announce.len(), 1);
        assert_eq!(advertised_count(&tx, peer).await, 1);
        encoder.set_profile(52, [delivered_key, rejected_key]);
        let mut stream = Vec::new();
        for phase in 0..3 {
            if phase == 2 {
                encoder.set_profile(53, []);
            }
            let queued = Arc::new(std::sync::atomic::AtomicBool::new(true));
            tx.send(RibUpdate::RouteRefreshRequest {
                peer,
                session_id: 7,
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
                queued: Arc::clone(&queued),
            })
            .await
            .unwrap();
            let refresh = fixture_delivery(output.recv()).await.unwrap();
            assert!(!queued.load(Ordering::Acquire));
            assert_eq!(refresh.end_of_rib, ipv4_sendable());
            assert_eq!(
                refresh.refresh_markers,
                vec![
                    (
                        Afi::Ipv4,
                        Safi::Unicast,
                        rustbgpd_wire::RouteRefreshSubtype::BoRR
                    ),
                    (
                        Afi::Ipv4,
                        Safi::Unicast,
                        rustbgpd_wire::RouteRefreshSubtype::EoRR
                    ),
                ]
            );
            if phase == 0 {
                assert_eq!(
                    refresh.unicast_withdrawals().copied().collect::<Vec<_>>(),
                    vec![(delivered.prefix, delivered.path_id)]
                );
            } else {
                assert_eq!(
                    refresh.unicast_withdrawals().copied().collect::<Vec<_>>(),
                    Vec::new()
                );
            }
            let expected = if phase == 2 { 2 } else { 0 };
            assert_eq!(refresh.announce.len(), expected);
            assert_eq!(advertised_count(&tx, peer).await, expected);
            stream.push(super::update_groups_oracle::normalize(&refresh));
        }
        streams.push(stream);
        drop(tx);
        handle.await.unwrap();
    }
    assert_eq!(streams[0], streams[1]);
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one scenario covers grouped rejection, source flip, regroup, explain, and projections"
)]
async fn grouped_classic_rejection_is_a_member_local_overlay_across_source_flip_and_regroup() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let classic = peer_v4(Ipv4Addr::new(192, 0, 2, 10));
    let extended = peer_v4(Ipv4Addr::new(192, 0, 2, 11));
    let source_a = Ipv4Addr::new(198, 51, 100, 10);
    let source_b = Ipv4Addr::new(198, 51, 100, 11);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let route_a = make_route_with_lp(prefix, source_a, 100);
    let route_b = make_route_with_lp(prefix, source_b, 200);
    let key = ExactExportKey::Unicast(route_a.prefix, route_a.path_id);
    let classic_encoder = MockExactExportEncoder::accepting(31);
    classic_encoder.set_profile(31, [key]);
    let extended_encoder = MockExactExportEncoder::accepting(32);
    let mut classic_rx = peer_up_with_encoder(&tx, classic, classic_encoder).await;
    let mut extended_rx = peer_up_with_encoder(&tx, extended, extended_encoder).await;
    assert_eq!(update_group(&tx, classic).await, "group:0");
    assert_eq!(update_group(&tx, extended).await, "group:0");

    tx.send(registering_peer_up(peer_v4(source_a), 0))
        .await
        .unwrap();

    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(source_a),
        announced: vec![route_a],
        withdrawn: Vec::new(),
        flowspec_announced: Vec::new(),
        flowspec_withdrawn: Vec::new(),
        evpn_announced: Vec::new(),
        evpn_withdrawn: Vec::new(),
        validated_with: None,
    })
    .await
    .unwrap();
    let classic_first = fixture_update(classic_rx.recv()).await;
    let extended_first = fixture_update(extended_rx.recv()).await;
    assert!(classic_first.announce.is_empty());
    assert_eq!(extended_first.announce.len(), 1);
    assert_eq!(advertised_count(&tx, classic).await, 0);
    assert_eq!(advertised_count(&tx, extended).await, 1);
    assert!(advertised_routes(&tx, classic).await.is_empty());
    assert_eq!(advertised_routes(&tx, extended).await.len(), 1);
    let classic_explain = query_explain_advertised_route(&tx, classic, Prefix::V4(prefix)).await;
    assert_eq!(
        classic_explain.decision,
        crate::update::ExplainDecision::Deny
    );
    assert_eq!(
        classic_explain.gates.last().map(|gate| gate.code),
        Some("exact_export_rejected")
    );
    let extended_explain = query_explain_advertised_route(&tx, extended, Prefix::V4(prefix)).await;
    assert_eq!(
        extended_explain.decision,
        crate::update::ExplainDecision::Advertise
    );

    // Replacing the group-table winner must not erase the classic member's
    // rejection overlay just because the source peer changed.

    tx.send(registering_peer_up(peer_v4(source_b), 0))
        .await
        .unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(source_b),
        announced: vec![route_b],
        withdrawn: Vec::new(),
        flowspec_announced: Vec::new(),
        flowspec_withdrawn: Vec::new(),
        evpn_announced: Vec::new(),
        evpn_withdrawn: Vec::new(),
        validated_with: None,
    })
    .await
    .unwrap();
    let classic_flip = fixture_update(classic_rx.recv()).await;
    let extended_flip = fixture_update(extended_rx.recv()).await;
    assert!(classic_flip.announce.is_empty());
    assert_eq!(classic_flip.unicast_withdrawals().count(), 0);
    assert_eq!(extended_flip.announce.len(), 1);
    assert_eq!(extended_flip.announce[0].peer, peer_v4(source_b));
    assert_eq!(advertised_count(&tx, classic).await, 0);
    assert_eq!(
        advertised_routes(&tx, extended).await[0].peer,
        peer_v4(source_b)
    );

    // A content change moves only the classic peer to a new group. Its
    // one-shot old-view diff and its new group projection must both retain
    // the exact-export rejection rather than resurrecting the route.
    let unrelated = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 99, 0, 0), 16));
    let (reply, result) = oneshot::channel();
    tx.send(RibUpdate::ReplacePeerExportPolicy {
        expected_registration: None,
        peer: classic,
        export_policy: Some(deny_prefixes_chain(&[unrelated])),
        reply,
    })
    .await
    .unwrap();
    assert_eq!(result.await.unwrap(), Ok(()));
    assert_ne!(
        update_group(&tx, classic).await,
        update_group(&tx, extended).await
    );
    assert_eq!(advertised_count(&tx, classic).await, 0);
    assert!(advertised_routes(&tx, classic).await.is_empty());
    assert_eq!(advertised_count(&tx, extended).await, 1);

    let (reply, result) = oneshot::channel();
    tx.send(RibUpdate::QueryBmpPeerStats { reply })
        .await
        .unwrap();
    let counts = result.await.unwrap().adj_rib_out_post;
    assert_eq!(counts[&classic].len(), 0);
    assert_eq!(counts[&extended], vec![((Afi::Ipv4, Safi::Unicast), 1)]);

    // Remove the non-best source, then the remaining best. The grouped table
    // owes a withdrawal only to the extended peer; the classic member's
    // rejected overlay must suppress a duplicate wire withdrawal before the
    // targeted retirement pass clears the now-dead identity.
    for source in [source_a, source_b] {
        tx.send(RibUpdate::RoutesReceived {
            session_id: 0,
            peer: peer_v4(source),
            announced: Vec::new(),
            withdrawn: vec![(Prefix::V4(prefix), 0)],
            flowspec_announced: Vec::new(),
            flowspec_withdrawn: Vec::new(),
            evpn_announced: Vec::new(),
            evpn_withdrawn: Vec::new(),
            validated_with: None,
        })
        .await
        .unwrap();
        let _ = advertised_count(&tx, classic).await;
    }
    let extended_withdraw = fixture_update(extended_rx.recv()).await;
    assert_eq!(
        extended_withdraw
            .unicast_withdrawals()
            .copied()
            .collect::<Vec<_>>(),
        vec![(Prefix::V4(prefix), 0)]
    );
    if let Ok(Some(classic_update)) =
        tokio::time::timeout(Duration::from_millis(25), classic_rx.recv()).await
    {
        assert!(
            classic_update.unicast_withdrawals().next().is_none(),
            "a route rejected before commit must never receive a duplicate withdrawal"
        );
    }
    assert_eq!(advertised_count(&tx, classic).await, 0);
    assert_eq!(advertised_count(&tx, extended).await, 0);

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn grouped_vpn_force_rejection_withdraws_stale_route_once() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let target = peer_v4(Ipv4Addr::new(192, 0, 2, 30));
    let sibling = peer_v4(Ipv4Addr::new(192, 0, 2, 31));
    let source = peer_v4(Ipv4Addr::new(198, 51, 100, 30));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let route = make_vpn_rib_route(Ipv4Addr::new(198, 51, 100, 30), 30, 1030, 100);
    let key = route.key();
    let exact_key = ExactExportKey::Vpn(key.clone());
    let target_encoder = MockExactExportEncoder::accepting(51);
    let sibling_encoder = MockExactExportEncoder::accepting(52);
    let mut target_rx = vpn_peer_up_with_encoder(&tx, target, target_encoder.clone()).await;
    let mut sibling_rx = vpn_peer_up_with_encoder(&tx, sibling, sibling_encoder).await;
    let group = update_group(&tx, target).await;
    assert!(group.starts_with("group:"));
    assert_eq!(update_group(&tx, sibling).await, group);

    tx.send(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![route],
        withdrawn: Vec::new(),
    })
    .await
    .unwrap();
    assert_eq!(
        target_rx
            .recv()
            .await
            .map(delivered)
            .unwrap()
            .vpn_announce
            .len(),
        1
    );
    assert_eq!(
        sibling_rx
            .recv()
            .await
            .map(delivered)
            .unwrap()
            .vpn_announce
            .len(),
        1
    );

    // A GShut-style forced refresh changes the wire attributes. If the
    // refreshed route no longer fits, the grouped peer must withdraw the
    // previously-advertised identity rather than leave its old attributes
    // resident indefinitely.
    target_encoder.set_profile(53, [exact_key.clone()]);
    let (reply, result) = oneshot::channel();
    tx.send(RibUpdate::RefreshPeerOutbound {
        peer: target,
        reply,
        done: None,
    })
    .await
    .unwrap();
    assert_eq!(result.await.unwrap(), Ok(()));
    let rejected_refresh = fixture_update(target_rx.recv()).await;
    assert!(rejected_refresh.vpn_announce.is_empty());
    assert_eq!(rejected_refresh.vpn_withdraw, vec![key.clone()]);

    // The later source withdrawal retires the rejected overlay. It must not
    // require (or emit) a second wire withdrawal: the forced-refresh reject
    // already removed the stale route.
    tx.send(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: source,
        announced: Vec::new(),
        withdrawn: vec![key.clone()],
    })
    .await
    .unwrap();
    assert_eq!(
        fixture_update(sibling_rx.recv()).await.vpn_withdraw,
        vec![key]
    );
    let (reply, result) = oneshot::channel();
    tx.send(RibUpdate::TestQueryVpnAdvertised {
        peer: target,
        reply,
    })
    .await
    .unwrap();
    assert_eq!(result.await.unwrap().len(), 0);

    if let Ok(Some(update)) =
        tokio::time::timeout(Duration::from_millis(25), target_rx.recv()).await
    {
        assert!(
            update.vpn_withdraw.is_empty(),
            "withdrawal must be emitted once"
        );
    }

    drop(tx);
    handle.await.unwrap();
}

/// Exact precommit must remove an old `VPNv4` advertisement when its replacement
/// changes next-hop encoding and the target's snapshot rejects that encoding.
#[tokio::test]
async fn grouped_vpn_ineligible_replacement_withdraws_previous_advertisement() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());
    let target = peer_v4(Ipv4Addr::new(192, 0, 2, 30));
    let sibling = peer_v4(Ipv4Addr::new(192, 0, 2, 31));
    let source = Ipv4Addr::new(198, 51, 100, 30);
    let mut route = make_vpn_rib_route(source, 30, 1030, 100);
    let key = route.key();
    let target_encoder = MockExactExportEncoder::accepting(51);
    let mut target_rx = vpn_peer_up_with_encoder(&tx, target, target_encoder.clone()).await;
    let mut sibling_rx =
        vpn_peer_up_with_encoder(&tx, sibling, MockExactExportEncoder::accepting(52)).await;
    assert_eq!(
        update_group(&tx, target).await,
        update_group(&tx, sibling).await
    );

    tx.send(registering_peer_up(peer_v4(source), 0))
        .await
        .unwrap();
    tx.send(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: peer_v4(source),
        announced: vec![route.clone()],
        withdrawn: Vec::new(),
    })
    .await
    .unwrap();
    assert_eq!(fixture_update(target_rx.recv()).await.vpn_announce.len(), 1);
    assert_eq!(
        fixture_update(sibling_rx.recv()).await.vpn_announce.len(),
        1
    );

    // The transport's real snapshot tests pin the RFC 8950 rejection. Here
    // the same exact-precommit failure is applied to a changed route, without
    // an explicit source withdrawal or a forced outbound refresh.
    target_encoder.set_profile(53, [ExactExportKey::Vpn(key.clone())]);
    route.next_hop = "2001:db8::7".parse().unwrap();
    tx.send(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: peer_v4(source),
        announced: vec![route],
        withdrawn: Vec::new(),
    })
    .await
    .unwrap();
    let rejected = fixture_update(target_rx.recv()).await;
    assert!(rejected.vpn_announce.is_empty());
    assert_eq!(rejected.vpn_withdraw, vec![key.clone()]);
    let accepted = fixture_update(sibling_rx.recv()).await;
    assert_eq!(accepted.vpn_announce.len(), 1);
    assert!(accepted.vpn_announce[0].next_hop.is_ipv6());
    assert_eq!(accepted.vpn_withdraw.len(), 0);
    let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 30, 0), 24));
    let rd = key.nlri_key.route_distinguisher;
    let denied = query_explain_advertised_vpn_route(&tx, target, prefix, rd).await;
    assert_eq!(denied.decision, crate::update::ExplainDecision::Deny);
    assert!(!denied.already_advertised);
    assert_eq!(denied.reasons[0].code, "exact_export_rejected");
    let allowed = query_explain_advertised_vpn_route(&tx, sibling, prefix, rd).await;
    assert_eq!(allowed.decision, crate::update::ExplainDecision::Advertise);
    assert!(allowed.already_advertised);
    let (reply, result) = oneshot::channel();
    tx.send(RibUpdate::QueryBmpPeerStats { reply })
        .await
        .unwrap();
    let counts = result.await.unwrap().adj_rib_out_post;
    assert_eq!(counts[&target].len(), 0);
    assert_eq!(counts[&sibling], vec![((Afi::Ipv4, Safi::MplsVpn), 1)]);
    assert_eq!(advertised_families(&tx, target).await, []);
    assert_eq!(advertised_count(&tx, sibling).await, 0);
    assert_eq!(
        advertised_families(&tx, sibling).await,
        [((Afi::Ipv4, Safi::MplsVpn), 1)]
    );

    tx.send(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: peer_v4(source),
        announced: Vec::new(),
        withdrawn: vec![key.clone()],
    })
    .await
    .unwrap();
    assert_eq!(
        fixture_update(sibling_rx.recv()).await.vpn_withdraw,
        vec![key]
    );
    if let Ok(Some(update)) =
        tokio::time::timeout(Duration::from_millis(25), target_rx.recv()).await
    {
        assert!(
            update.vpn_withdraw.is_empty(),
            "the rejected replacement already withdrew the route"
        );
    }
    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn add_path_explain_does_not_mark_exact_rejected_rank_as_advertised() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());
    let target = peer_v4(Ipv4Addr::new(192, 0, 2, 20));
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 18, 0, 0), 24);
    let encoder = MockExactExportEncoder::accepting(41);
    encoder.set_profile(41, [ExactExportKey::Unicast(Prefix::V4(prefix), 2)]);
    let _out_rx = add_path_peer_up_with_encoder(&tx, target, encoder, 3).await;

    for (source, local_pref) in [
        (Ipv4Addr::new(198, 51, 100, 20), 300),
        (Ipv4Addr::new(198, 51, 100, 21), 200),
        (Ipv4Addr::new(198, 51, 100, 22), 100),
    ] {
        tx.send(registering_peer_up(peer_v4(source), 0))
            .await
            .unwrap();
        tx.send(RibUpdate::RoutesReceived {
            session_id: 0,
            peer: peer_v4(source),
            announced: vec![make_route_with_lp(prefix, source, local_pref)],
            withdrawn: Vec::new(),
            flowspec_announced: Vec::new(),
            flowspec_withdrawn: Vec::new(),
            evpn_announced: Vec::new(),
            evpn_withdrawn: Vec::new(),
            validated_with: None,
        })
        .await
        .unwrap();
    }
    let _ = advertised_count(&tx, target).await;
    let explain = query_explain_best_path_for_peer(&tx, Prefix::V4(prefix), target)
        .await
        .expect("known peer");
    let rejected = explain
        .candidates
        .iter()
        .find(|candidate| candidate.route.peer == peer_v4(Ipv4Addr::new(198, 51, 100, 21)))
        .expect("rank-two candidate");
    assert_eq!(rejected.advertised_path_id, 0);

    let selected = query_explain_advertised_source(
        &tx,
        target,
        Prefix::V4(prefix),
        crate::update::RouteSourceIdentity {
            peer: peer_v4(Ipv4Addr::new(198, 51, 100, 21)),
            path_id: 0,
        },
    )
    .await
    .unwrap();
    assert_eq!(selected.decision, crate::update::ExplainDecision::Deny);
    assert_eq!(selected.path_id, 2, "exact denial retains attempted rank");
    assert_eq!(
        selected.gates.last().map(|step| (step.gate, step.code)),
        Some(("exact_export", "exact_export_rejected"))
    );

    // Load-bearing proof: removing the exact-export overlay makes this
    // candidate advertise; assigning rank after the overlay makes path_id 0.

    drop(tx);
    handle.await.unwrap();
}

#[test]
fn action_only_admitted_residue_survives_refusal_and_rejection() {
    use rustbgpd_policy::NextHopAction;
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let target = PeerId::from_addr("192.0.2.2".parse().unwrap());
    let (outbound, mut receiver) = mpsc::channel(1);
    let encoder = MockExactExportEncoder::accepting(1);
    manager.outbound_peers.insert(target, outbound);
    manager.peer_export_encoders.insert(target, encoder.clone());
    let route = make_route(
        Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24),
        Ipv4Addr::new(192, 0, 2, 1),
    );
    let key = ExactExportKey::Unicast(route.prefix, route.path_id);
    let batch =
        |action| OutboundCommitBatch::with_unicast(vec![route.clone()].into(), vec![action].into());
    assert!(
        manager
            .try_send_and_commit_outbound_update(target, batch(Some(NextHopAction::Self_)))
            .is_ok()
    );
    // The old announcement occupies the sole queue slot. Refusing the new
    // action, including an exact-refusal profile, cannot publish desired state.
    encoder.set_profile(2, [key]);
    assert!(
        manager
            .try_send_and_commit_outbound_update(target, batch(None))
            .is_err()
    );
    assert_eq!(
        manager.adj_ribs_out[&target].next_hop_override(&route.prefix, route.path_id),
        Some(&NextHopAction::Self_)
    );
    assert_eq!(
        receiver
            .try_recv()
            .map(delivered)
            .unwrap()
            .next_hop_override
            .as_ref(),
        &[Some(NextHopAction::Self_)]
    );
    assert!(
        manager
            .try_send_and_commit_outbound_update(target, batch(None))
            .is_ok()
    );
    let rejected = receiver.try_recv().map(delivered).unwrap();
    assert!(rejected.announce.is_empty());
    assert_eq!(
        rejected.unicast_withdrawals().copied().collect::<Vec<_>>(),
        vec![(route.prefix, route.path_id)]
    );
    assert_eq!(
        manager.adj_ribs_out[&target].next_hop_override(&route.prefix, route.path_id),
        None
    );
    assert!(
        manager.adj_ribs_out[&target]
            .get(&route.prefix, route.path_id)
            .is_none()
    );
    encoder.set_profile(3, []);
    assert!(
        manager
            .try_send_and_commit_outbound_update(target, batch(None))
            .is_ok()
    );
    assert_eq!(
        receiver
            .try_recv()
            .map(delivered)
            .unwrap()
            .next_hop_override
            .as_ref(),
        &[None]
    );
    assert!(
        manager
            .try_send_and_commit_outbound_update(target, batch(Some(NextHopAction::Self_)))
            .is_ok()
    );
    assert_eq!(
        receiver
            .try_recv()
            .map(delivered)
            .unwrap()
            .next_hop_override
            .as_ref(),
        &[Some(NextHopAction::Self_)]
    );
}

/// Admission-only fixture: transport separately proves the immutable profile's
/// equality answer against final bytes. A proven no-op does not need a queue
/// slot and must retain the admitted action rather than publishing desired state.
#[test]
fn action_only_equivalent_form_needs_no_queue_admission() {
    use rustbgpd_policy::NextHopAction;
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let target = PeerId::from_addr("192.0.2.2".parse().unwrap());
    let (outbound, mut receiver) = mpsc::channel(1);
    let encoder = MockExactExportEncoder::accepting(1);
    encoder.config.write().unwrap().equivalent_next_hop_actions = true;
    manager.outbound_peers.insert(target, outbound);
    manager.peer_export_encoders.insert(target, encoder.clone());
    let route = make_route(
        Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24),
        Ipv4Addr::new(192, 0, 2, 1),
    );
    let batch =
        |action| OutboundCommitBatch::with_unicast(vec![route.clone()].into(), vec![action].into());
    assert!(
        manager
            .try_send_and_commit_outbound_update(target, batch(Some(NextHopAction::Self_)))
            .is_ok()
    );
    assert!(
        manager
            .try_send_and_commit_outbound_update(target, batch(None))
            .is_ok(),
        "byte-equivalent action needs no queue slot"
    );
    assert_eq!(
        manager.adj_ribs_out[&target].next_hop_override(&route.prefix, route.path_id),
        Some(&NextHopAction::Self_)
    );
    assert_eq!(
        receiver
            .try_recv()
            .map(delivered)
            .unwrap()
            .next_hop_override
            .as_ref(),
        &[Some(NextHopAction::Self_)]
    );
    assert!(
        receiver.try_recv().map(delivered).is_err(),
        "no empty envelope may be enqueued"
    );
    let mut replay = batch(None);
    replay.force_unicast_replay = true;
    assert!(
        manager
            .try_send_and_commit_outbound_update(target, replay)
            .is_ok(),
        "explicit family replay must re-emit the current action even when its bytes are equal"
    );
    assert_eq!(
        receiver
            .try_recv()
            .map(delivered)
            .unwrap()
            .next_hop_override
            .as_ref(),
        &[None]
    );
    assert_eq!(
        manager.adj_ribs_out[&target].next_hop_override(&route.prefix, route.path_id),
        None
    );
    // The existing GShut/ORF force indicator also bypasses ordinary action
    // equivalence until the force pass has successfully emitted its routes.
    manager.force_outbound_peers.insert(target);
    assert!(
        manager
            .try_send_and_commit_outbound_update(target, batch(Some(NextHopAction::Self_)))
            .is_ok()
    );
    assert_eq!(
        receiver
            .try_recv()
            .map(delivered)
            .unwrap()
            .next_hop_override
            .as_ref(),
        &[Some(NextHopAction::Self_)]
    );
    manager.force_outbound_peers.remove(&target);
    encoder.set_profile(2, [ExactExportKey::Unicast(route.prefix, route.path_id)]);
    encoder.config.write().unwrap().equivalent_next_hop_actions = true;
    assert!(
        manager
            .try_send_and_commit_outbound_update(target, batch(None))
            .is_ok(),
        "failed comparison must still run final refusal probe"
    );
    let rejected = receiver.try_recv().map(delivered).unwrap();
    assert!(rejected.announce.is_empty());
    assert_eq!(
        rejected.unicast_withdrawals().copied().collect::<Vec<_>>(),
        vec![(route.prefix, route.path_id)]
    );
}

#[test]
fn rejected_private_vpn_payload_retires_at_each_checkpoint() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let encoder = MockExactExportEncoder::accepting(1);
    let peer = peer_v4(Ipv4Addr::new(10, 252, 4, 1));
    let mut receiver = register_exact_target(&mut manager, peer, encoder.clone());
    let routes: Vec<_> = (0..128)
        .map(|n| make_vpn_rib_route(Ipv4Addr::new(192, 0, 2, 252), n, 100, 100))
        .collect();
    encoder.set_profile(
        1,
        routes.iter().map(|route| ExactExportKey::Vpn(route.key())),
    );
    let weak: Vec<_> = routes
        .iter()
        .map(|route| Arc::downgrade(&route.attributes))
        .collect();
    let retired = Arc::new(Mutex::new(Vec::new()));
    manager.replacement_readiness_test_hook = Some(Arc::new({
        let retired = Arc::clone(&retired);
        move |site| {
            if site == "exact_vpn_payload_retirement" {
                retired.lock().unwrap().push(
                    weak.iter()
                        .filter(|attrs| attrs.strong_count() == 0)
                        .count(),
                );
            }
        }
    }));
    assert!(
        manager
            .try_send_and_commit_outbound_update(
                peer,
                OutboundCommitBatch {
                    vpn_announce: routes.into(),
                    ..OutboundCommitBatch::default()
                }
            )
            .is_ok()
    );
    let update = receiver.try_recv().map(delivered).unwrap();
    assert!(update.vpn_announce.is_empty() && update.vpn_withdraw.is_empty());
    let mut retired = retired.lock().unwrap().clone();
    retired.dedup();
    assert_eq!(
        retired,
        (0..=128).collect::<Vec<_>>(),
        "each released route must be followed by a checkpoint"
    );
}

#[test]
fn rejected_private_evpn_payload_retires_at_each_checkpoint() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let encoder = MockExactExportEncoder::accepting(1);
    let peer = peer_v4(Ipv4Addr::new(10, 252, 4, 1));
    let mut receiver = register_exact_target(&mut manager, peer, encoder.clone());
    let routes: Vec<_> = (0..128)
        .map(|n| make_evpn_imet(Ipv4Addr::new(192, 0, 2, 252), n))
        .collect();
    encoder.set_profile(
        1,
        routes.iter().map(|route| ExactExportKey::Evpn(route.key())),
    );
    let weak: Vec<_> = routes
        .iter()
        .map(|route| Arc::downgrade(&route.attributes))
        .collect();
    let retired = Arc::new(Mutex::new(Vec::new()));
    manager.replacement_readiness_test_hook = Some(Arc::new({
        let retired = Arc::clone(&retired);
        move |site| {
            if site == "exact_evpn_payload_retirement" {
                retired.lock().unwrap().push(
                    weak.iter()
                        .filter(|attrs| attrs.strong_count() == 0)
                        .count(),
                );
            }
        }
    }));
    assert!(
        manager
            .try_send_and_commit_outbound_update(
                peer,
                OutboundCommitBatch {
                    evpn_announce: routes.into(),
                    ..OutboundCommitBatch::default()
                }
            )
            .is_ok()
    );
    let update = receiver.try_recv().map(delivered).unwrap();
    assert!(update.evpn_announce.is_empty() && update.evpn_withdraw.is_empty());
    let mut retired = retired.lock().unwrap().clone();
    retired.dedup();
    assert_eq!(
        retired,
        (0..=128).collect::<Vec<_>>(),
        "each released route must be followed by a checkpoint"
    );
}

/// A clean grouped member's operator replay re-probes its table: a route its
/// encoder now rejects is owed a withdrawal only because the replay's grouped
/// prior (the member's advertised view) shows it was sent. Only a peer
/// refresh of a plain group defers that prior to the probe; operator replay
/// takes it eagerly. Red proof: skipping the eager prior for operator replay
/// leaves the rejected route on the member.
#[test]
fn grouped_operator_replay_withdraws_a_newly_rejected_route() {
    let mut manager = test_manager();
    let member = peer_v4(Ipv4Addr::new(192, 0, 2, 45));
    let sibling = peer_v4(Ipv4Addr::new(192, 0, 2, 46));
    let member_encoder = MockExactExportEncoder::accepting(1);
    let mut receivers = Vec::new();
    for (peer, encoder) in [
        (member, Arc::clone(&member_encoder)),
        (sibling, MockExactExportEncoder::accepting(1)),
    ] {
        manager.handle_update(RibUpdate::SetPeerExportEncoder {
            peer,
            session_id: 7,
            encoder,
        });
        let (outbound_tx, mut outbound_rx) = mpsc::channel(16);
        manager.handle_update(RibUpdate::PeerUp {
            supersedes: None,
            per_client_best: false,
            interpret_rfc1997: true,
            session_id: 7,
            peer,
            peer_asn: 65_100,
            peer_router_id: Ipv4Addr::UNSPECIFIED,
            outbound_tx,
            export_policy: None,
            sendable_families: ipv4_sendable(),
            is_ebgp: false,
            route_reflector_client: true,
            sole_neighbor: false,
            orr_vantage: None,
            add_path_send_families: Vec::new(),
            negotiated_orf_recv: Vec::new(),
            negotiated_llgr_families: Vec::new(),
        });
        while outbound_rx.try_recv().is_ok() {}
        receivers.push(outbound_rx);
    }
    let mut member_rx = receivers.remove(0);
    assert!(manager.grouped_member_of(member).is_some());
    assert_eq!(
        manager.grouped_member_of(member),
        manager.grouped_member_of(sibling)
    );
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 119, 0), 24);
    let source = Ipv4Addr::new(198, 51, 100, 45);

    register_test_peer(&mut manager, peer_v4(source), 0);
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: peer_v4(source),
        session_id: 0,
        announced: vec![make_route(prefix, source)],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    while manager.process_next_route_chunk() {}
    let announced = member_rx.try_recv().expect("the route reached the member");
    assert_eq!(announced.announce.len(), 1);

    member_encoder.set_profile(2, [ExactExportKey::Unicast(Prefix::V4(prefix), 0)]);
    let (replay, _enrolled) = rustbgpd_bmp::BmpReplay::new(Duration::from_secs(5));
    let (ack, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplayPeerOutbound {
        peer: member,
        session_id: 7,
        families: ipv4_sendable(),
        replay,
        reply: ack,
    });
    response.try_recv().unwrap().unwrap();
    let mut withdrawn = Vec::new();
    while let Ok(update) = member_rx.try_recv() {
        assert!(update.announce.is_empty(), "the rejected route stays off");
        withdrawn.extend(update.unicast_withdrawals().copied());
    }
    assert_eq!(withdrawn, vec![(Prefix::V4(prefix), 0)]);
}

/// Register `peer` for `family` on session 7 with an exact-export encoder;
/// a GR `waiter` arms the configured selection hold.
fn sync_peer_up(
    manager: &mut RibManager,
    peer: PeerId,
    family: (Afi, Safi),
    encoder: Option<Arc<dyn ExactExportEncoder>>,
    waiter: bool,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    if let Some(encoder) = encoder {
        manager.handle_update(RibUpdate::SetPeerExportEncoder {
            peer,
            session_id: 7,
            encoder,
        });
    }
    manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
        peer,
        session_id: 7,
        peer_restart_state: false,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: if waiter { preserved([family]) } else { vec![] },
        peer_enhanced_refresh: true,
        peer_llgr_families: vec![],
        local_llgr_stale_time: 0,
    });
    let (outbound_tx, outbound_rx) = mpsc::channel(64);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 7,
        peer,
        peer_asn: 65_100,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx,
        export_policy: None,
        sendable_families: vec![family],
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: Vec::new(),
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    });
    outbound_rx
}

/// `peer`'s BMP Adj-RIB-Out (post-policy) count for `family`.
pub(super) fn bmp_advertised(manager: &mut RibManager, peer: PeerId, family: (Afi, Safi)) -> u64 {
    let (reply, mut result) = oneshot::channel();
    manager.handle_update(RibUpdate::QueryBmpPeerStats { reply });
    let counts = result.try_recv().unwrap().adj_rib_out_post;
    counts.get(&peer).map_or(0, |families| {
        families
            .iter()
            .find(|(counted, _)| *counted == family)
            .map_or(0, |(_, count)| *count)
    })
}

const DEFERRED_UNICAST: (Afi, Safi) = (Afi::Ipv4, Safi::Unicast);
const DEFERRED_VPN: (Afi, Safi) = (Afi::Ipv4, Safi::MplsVpn);
const DEFERRED_EVPN: (Afi, Safi) = (Afi::L2Vpn, Safi::Evpn);

/// Rows of `family` announced and withdrawn in `updates`.
fn family_rows(updates: &[OutboundRouteUpdate], family: (Afi, Safi)) -> (usize, usize) {
    updates
        .iter()
        .fold((0, 0), |(announced, withdrawn), update| match family {
            DEFERRED_VPN => (
                announced + update.vpn_announce.len(),
                withdrawn + update.vpn_withdraw.len(),
            ),
            DEFERRED_EVPN => (
                announced + update.evpn_announce.len(),
                withdrawn + update.evpn_withdraw.len(),
            ),
            _ => (
                announced + update.announce.len(),
                withdrawn + update.unicast_withdrawals().count(),
            ),
        })
}

/// RFC 4724 selection deferral freezes a Loc-RIB best whose only source
/// withdraws. A group member's exact-export rejection of that frozen row
/// must outlive the source. Otherwise, after an identical re-announcement
/// leaves the best unchanged at release, the grouped view counts a route the
/// member was never sent. The per-peer path is the reference. Without a
/// re-announcement the release withdraws the row from the accepting peer
/// only, and the rejection retires with it in the same pass. A non-waiter's
/// End-of-RIB inside the hold runs the full rejection prune, which must keep
/// the frozen row's rejection too. The hold releases on its timer or on the
/// waiter's End-of-RIB.
#[expect(
    clippy::too_many_lines,
    reason = "one hold lifecycle checks every advertised surface of both paths"
)]
fn assert_deferred_frozen_rejection_stays_exact(
    family: (Afi, Safi),
    force_ungrouped: bool,
    reannounce: bool,
    release_by_eor: bool,
) {
    let case = format!(
        "{family:?} force_ungrouped={force_ungrouped} reannounce={reannounce} \
         release_by_eor={release_by_eor}"
    );
    let waiter = peer_v4(Ipv4Addr::new(192, 0, 2, 83));
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_secs(60),
            waiters: vec![SelectionDeferralWaiterConfig {
                peer: waiter.into(),
                families: vec![family],
            }],
        });
    manager.test_force_ungrouped = force_ungrouped;
    let classic = peer_v4(Ipv4Addr::new(192, 0, 2, 10));
    let extended = peer_v4(Ipv4Addr::new(192, 0, 2, 11));
    let source = Ipv4Addr::new(198, 51, 100, 10);
    register_test_peer(&mut manager, peer_v4(source), 0);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let route = make_route_with_lp(prefix, source, 100);
    let vpn_route = make_vpn_rib_route(source, 30, 1030, 100);
    let evpn_route = make_evpn_imet(source, 30);
    let key = match family {
        DEFERRED_VPN => ExactExportKey::Vpn(vpn_route.key()),
        DEFERRED_EVPN => ExactExportKey::Evpn(evpn_route.key()),
        _ => ExactExportKey::Unicast(route.prefix, route.path_id),
    };
    let rejecting = MockExactExportEncoder::accepting(31);
    rejecting.set_profile(31, [key]);
    let mut classic_rx = sync_peer_up(&mut manager, classic, family, Some(rejecting), false);
    let accepting = MockExactExportEncoder::accepting(32);
    let mut extended_rx = sync_peer_up(&mut manager, extended, family, Some(accepting), false);
    if family == DEFERRED_EVPN {
        assert!(manager.evpn_grouped_member_of(classic).is_none(), "{case}");
    } else {
        assert_eq!(
            manager.grouped_member_of(classic).is_some(),
            !force_ungrouped,
            "{case}"
        );
    }
    let source_update = |manager: &mut RibManager, announce: bool| {
        manager.handle_update(if family == DEFERRED_VPN {
            RibUpdate::VpnRoutesReceived {
                session_id: 0,
                peer: peer_v4(source),
                announced: if announce {
                    vec![vpn_route.clone()]
                } else {
                    vec![]
                },
                withdrawn: if announce {
                    vec![]
                } else {
                    vec![vpn_route.key()]
                },
            }
        } else {
            let evpn = family == DEFERRED_EVPN;
            RibUpdate::RoutesReceived {
                session_id: 0,
                peer: peer_v4(source),
                announced: if announce && !evpn {
                    vec![route.clone()]
                } else {
                    vec![]
                },
                withdrawn: if announce || evpn {
                    vec![]
                } else {
                    vec![(Prefix::V4(prefix), 0)]
                },
                flowspec_announced: Vec::new(),
                flowspec_withdrawn: Vec::new(),
                evpn_announced: if announce && evpn {
                    vec![evpn_route.clone()]
                } else {
                    vec![]
                },
                evpn_withdrawn: if !announce && evpn {
                    vec![evpn_route.key()]
                } else {
                    vec![]
                },
                validated_with: None,
            }
        });
        drain_route_chunks(manager);
    };
    let frozen = |manager: &RibManager| match family {
        DEFERRED_VPN => manager.loc_rib.get_vpn(&vpn_route.nlri.key()).is_some(),
        DEFERRED_EVPN => manager.loc_rib.get_evpn(&evpn_route.key()).is_some(),
        _ => manager.loc_rib.get(&Prefix::V4(prefix)).is_some(),
    };
    source_update(&mut manager, true);
    assert_eq!(bmp_advertised(&mut manager, classic, family), 0, "{case}");
    assert_eq!(bmp_advertised(&mut manager, extended, family), 1, "{case}");
    assert!(manager.peer_unexportable.contains_key(&classic), "{case}");

    let _waiter = sync_peer_up(&mut manager, waiter, family, None, true);
    assert!(manager.selection_deferred(family), "{case}");
    source_update(&mut manager, false);
    assert!(
        frozen(&manager),
        "{case}: the hold freezes the withdrawn best"
    );
    assert_eq!(bmp_advertised(&mut manager, classic, family), 0, "{case}");
    let end_of_rib = |peer| RibUpdate::EndOfRib {
        peer,
        session_id: 7,
        afi: family.0,
        safi: family.1,
    };
    let prunes = manager.test_exact_export_full_prune_calls;
    // Only the End-of-RIB of a source that restarted ends routes.
    manager.gr_peers.insert(extended, HashSet::from([family]));
    manager.handle_update(end_of_rib(extended));
    assert!(
        manager.test_exact_export_full_prune_calls > prunes,
        "{case}: the non-waiter's End-of-RIB ran the full prune"
    );
    assert!(manager.selection_deferred(family), "{case}: still held");
    assert!(
        manager.peer_unexportable.contains_key(&classic),
        "{case}: the prune keeps the frozen row's rejection"
    );
    if reannounce {
        source_update(&mut manager, true);
    }
    if release_by_eor {
        manager.handle_update(end_of_rib(waiter));
        drain_route_chunks(&mut manager);
    } else {
        manager.expire_selection_deferral();
    }
    assert!(!manager.selection_deferred(family), "{case}");
    assert_eq!(frozen(&manager), reannounce, "{case}");
    drain_resync_ticks(&mut manager);

    assert_eq!(
        bmp_advertised(&mut manager, classic, family),
        0,
        "{case}: the classic peer was never sent the route"
    );
    assert_eq!(
        bmp_advertised(&mut manager, extended, family),
        u64::from(reannounce),
        "{case}"
    );
    if family == DEFERRED_UNICAST {
        let (reply, mut result) = oneshot::channel();
        manager.handle_update(RibUpdate::QueryAdvertisedCount {
            peer: classic,
            reply,
        });
        assert_eq!(result.try_recv().unwrap(), 0, "{case}");
    }
    let classic_sent: Vec<_> = std::iter::from_fn(|| classic_rx.try_recv().ok()).collect();
    assert_eq!(
        family_rows(&classic_sent, family),
        (0, 0),
        "{case}: the classic peer is neither sent nor withdrawn the route"
    );
    let extended_sent: Vec<_> = std::iter::from_fn(|| extended_rx.try_recv().ok()).collect();
    assert_eq!(
        family_rows(&extended_sent, family),
        (1, usize::from(!reannounce)),
        "{case}"
    );
    assert_eq!(
        manager.peer_unexportable.contains_key(&classic),
        reannounce,
        "{case}: the rejection lives exactly as long as the route"
    );
}

#[test]
fn deferred_frozen_unicast_rejection_keeps_the_grouped_view_exact() {
    for force_ungrouped in [false, true] {
        for reannounce in [true, false] {
            for release_by_eor in [false, true] {
                assert_deferred_frozen_rejection_stays_exact(
                    DEFERRED_UNICAST,
                    force_ungrouped,
                    reannounce,
                    release_by_eor,
                );
            }
        }
    }
}

#[test]
fn deferred_frozen_vpn_rejection_keeps_the_grouped_view_exact() {
    for force_ungrouped in [false, true] {
        for reannounce in [true, false] {
            for release_by_eor in [false, true] {
                assert_deferred_frozen_rejection_stays_exact(
                    DEFERRED_VPN,
                    force_ungrouped,
                    reannounce,
                    release_by_eor,
                );
            }
        }
    }
}

/// Private EVPN, the production path: a release that drops the frozen row
/// retires its rejection in the same pass.
#[test]
fn deferred_frozen_private_evpn_rejection_retires_at_release() {
    for reannounce in [true, false] {
        for release_by_eor in [false, true] {
            assert_deferred_frozen_rejection_stays_exact(
                DEFERRED_EVPN,
                false,
                reannounce,
                release_by_eor,
            );
        }
    }
}

/// Labeled unicast is per-peer, so its wire and counts never include a
/// rejected route, but the advertised-route explain reads the rejection
/// overlay. A labeled Loc-RIB row frozen by a selection hold keeps its
/// rejection through the source's withdrawal and an in-hold End-of-RIB
/// prune, so explain still reports `exact_export_rejected` after an
/// identical re-announcement; without one, the release retires it.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one hold lifecycle checks the overlay and explain for both release outcomes"
)]
fn deferred_frozen_labeled_rejection_keeps_the_explain_exact() {
    let family = (Afi::Ipv4, Safi::LabeledUnicast);
    for reannounce in [true, false] {
        let case = format!("reannounce={reannounce}");
        let waiter = peer_v4(Ipv4Addr::new(192, 0, 2, 83));
        let (_tx, rx) = mpsc::channel(1);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
            .with_selection_deferral(SelectionDeferralConfig {
                timeout: Duration::from_secs(60),
                waiters: vec![SelectionDeferralWaiterConfig {
                    peer: waiter.into(),
                    families: vec![family],
                }],
            });
        let classic = peer_v4(Ipv4Addr::new(192, 0, 2, 10));
        let source = Ipv4Addr::new(198, 51, 100, 10);
        let route = make_labeled_rib_route(source, 30, 1030, 100);
        let prefix = route.nlri.prefix;
        let key = ExactExportKey::Labeled(route.key());
        let rejecting = MockExactExportEncoder::accepting(31);
        rejecting.set_profile(31, [key.clone()]);
        let mut classic_rx = sync_peer_up(&mut manager, classic, family, Some(rejecting), false);
        let send = |manager: &mut RibManager, announce: bool| {
            register_test_peer(manager, peer_v4(source), 0);
            manager.handle_update(RibUpdate::LabeledRoutesReceived {
                peer: peer_v4(source),
                session_id: 0,
                announced: if announce {
                    vec![route.clone()]
                } else {
                    vec![]
                },
                withdrawn: if announce { vec![] } else { vec![route.key()] },
            });
        };
        let rejected = |manager: &RibManager| {
            manager
                .peer_unexportable
                .get(&classic)
                .is_some_and(|keys| keys.contains(&key))
        };
        let explain = |manager: &mut RibManager| {
            let (reply, mut result) = oneshot::channel();
            manager.handle_update(RibUpdate::ExplainAdvertisedRoute {
                peer: classic,
                prefix,
                rd: None,
                labeled: true,
                source: None,
                reply,
            });
            result.try_recv().unwrap().unwrap()
        };
        send(&mut manager, true);
        assert!(rejected(&manager), "{case}: the encoder rejected the route");

        let _waiter = sync_peer_up(&mut manager, waiter, family, None, true);
        assert!(manager.selection_deferred(family), "{case}");
        send(&mut manager, false);
        assert!(
            manager.loc_rib.get_labeled(&prefix).is_some(),
            "{case}: the hold freezes the withdrawn best"
        );
        let prunes = manager.test_exact_export_full_prune_calls;
        manager.gr_peers.insert(classic, HashSet::from([family]));
        manager.handle_update(RibUpdate::EndOfRib {
            peer: classic,
            session_id: 7,
            afi: family.0,
            safi: family.1,
        });
        assert!(
            manager.test_exact_export_full_prune_calls > prunes,
            "{case}: the End-of-RIB ran the full prune"
        );
        assert!(manager.selection_deferred(family), "{case}: still held");
        assert!(
            rejected(&manager),
            "{case}: the frozen row keeps its rejection"
        );
        if reannounce {
            send(&mut manager, true);
        }
        manager.expire_selection_deferral();
        assert!(!manager.selection_deferred(family), "{case}");
        assert_eq!(
            manager.loc_rib.get_labeled(&prefix).is_some(),
            reannounce,
            "{case}"
        );
        assert_eq!(
            rejected(&manager),
            reannounce,
            "{case}: the rejection lives exactly as long as the route"
        );
        if reannounce {
            let explanation = explain(&mut manager);
            assert_eq!(
                explanation.decision,
                crate::update::ExplainDecision::Deny,
                "{case}"
            );
            assert_eq!(
                explanation.gates.last().map(|gate| gate.code),
                Some("exact_export_rejected"),
                "{case}"
            );
        }
        let announced: usize = std::iter::from_fn(|| classic_rx.try_recv().ok())
            .map(|update| update.labeled_announce.len())
            .sum();
        assert_eq!(
            announced, 0,
            "{case}: the classic peer is never sent the route"
        );
    }
}

const OVERLAY_SOURCE: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 20);

fn overlay_prefix(index: u32) -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::from(0x0A00_0000 + (index << 8)), 24)
}

fn overlay_key(index: u32) -> ExactExportKey {
    ExactExportKey::Unicast(Prefix::V4(overlay_prefix(index)), 0)
}

fn overlay_source_update(
    manager: &mut RibManager,
    announced: &[u32],
    withdrawn: &[u32],
    local_pref: u32,
) {
    manager.handle_update(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(OVERLAY_SOURCE),
        announced: announced
            .iter()
            .map(|&index| make_route_with_lp(overlay_prefix(index), OVERLAY_SOURCE, local_pref))
            .collect(),
        withdrawn: withdrawn
            .iter()
            .map(|&index| (Prefix::V4(overlay_prefix(index)), 0))
            .collect(),
        flowspec_announced: Vec::new(),
        flowspec_withdrawn: Vec::new(),
        evpn_announced: Vec::new(),
        evpn_withdrawn: Vec::new(),
        validated_with: None,
    });
    drain_route_chunks(manager);
}

/// One source feeding `routes` IPv4 prefixes through ordinary ingest to a
/// target whose encoder rejects the first `rejected` of them.
fn rejection_overlay_fixture(
    routes: u32,
    rejected: u32,
) -> (
    RibManager,
    PeerId,
    Arc<MockExactExportEncoder>,
    mpsc::Receiver<OutboundRouteUpdate>,
) {
    let mut manager = test_manager();
    let target = peer_v4(Ipv4Addr::new(192, 0, 2, 20));
    register_test_peer(&mut manager, peer_v4(OVERLAY_SOURCE), 0);
    let encoder = MockExactExportEncoder::accepting(41);
    encoder.set_profile(41, (0..rejected).map(overlay_key));
    let rx = sync_peer_up(
        &mut manager,
        target,
        DEFERRED_UNICAST,
        Some(encoder.clone()),
        false,
    );
    overlay_source_update(&mut manager, &(0..routes).collect::<Vec<_>>(), &[], 100);
    assert_eq!(
        manager.peer_unexportable[&target],
        (0..rejected).map(overlay_key).collect::<HashSet<_>>()
    );
    (manager, target, encoder, rx)
}

/// The End-of-RIB of a source that restarted: no other one ends routes.
fn overlay_end_of_rib(manager: &mut RibManager, peer: PeerId, session_id: u64) {
    manager
        .gr_peers
        .insert(peer, HashSet::from([(Afi::Ipv4, Safi::Unicast)]));
    manager.handle_update(RibUpdate::EndOfRib {
        peer,
        session_id,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    });
}

/// With a rejection present, the End-of-RIB of an unrelated peer and an
/// unrelated peer going down decide the rejection's liveness from the
/// rejected identities. The reads they spend must not grow with the table.
#[test]
fn lifecycle_rejection_prune_reads_follow_the_overlay_not_the_table() {
    const TABLES: u64 = 5;
    let reads = |routes: u32| {
        let (mut manager, target, _encoder, _rx) = rejection_overlay_fixture(routes, 1);
        let others: Vec<_> = (30..33)
            .map(|host| peer_v4(Ipv4Addr::new(192, 0, 2, host)))
            .collect();
        let _receivers: Vec<_> = others
            .iter()
            .map(|&peer| {
                let encoder = MockExactExportEncoder::accepting(42);
                sync_peer_up(&mut manager, peer, DEFERRED_UNICAST, Some(encoder), false)
            })
            .collect();
        let mut per_event = Vec::new();
        let mut measure = |manager: &mut RibManager, event: &dyn Fn(&mut RibManager)| {
            let before = manager.test_exact_export_liveness_reads;
            event(manager);
            per_event.push(manager.test_exact_export_liveness_reads - before);
        };
        for &peer in &others {
            measure(&mut manager, &|manager| {
                overlay_end_of_rib(manager, peer, 7);
            });
        }
        measure(&mut manager, &|manager| {
            manager.handle_update(RibUpdate::PeerDown {
                peer: others[0],
                session_id: 7,
            });
        });
        assert_eq!(
            manager.peer_unexportable[&target],
            HashSet::from([overlay_key(0)]),
            "the live route keeps its rejection"
        );
        per_event
    };
    let small = reads(8);
    assert_eq!(small.len(), 4);
    assert!(
        small.iter().all(|reads| (1..=1 + TABLES).contains(reads)),
        "each event reads at most the rejected identity and one row per table: {small:?}"
    );
    assert_eq!(
        small,
        reads(512),
        "the reads per event must not follow the table size"
    );
}

#[derive(Clone, Copy)]
pub(super) enum UnindexedRejectionFamily {
    FlowSpec,
    BgpLs,
    Rtc,
}

impl UnindexedRejectionFamily {
    fn afi_safi(self) -> (Afi, Safi) {
        match self {
            Self::FlowSpec => (Afi::Ipv4, Safi::FlowSpec),
            Self::BgpLs => (Afi::BgpLs, Safi::BgpLs),
            Self::Rtc => (Afi::Ipv4, Safi::RtConstrain),
        }
    }

    pub(super) fn flowspec_route(source: Ipv4Addr, id: u32) -> FlowSpecRoute {
        let mut route = make_flowspec_route(source);
        route.rule.components = vec![rustbgpd_wire::FlowSpecComponent::DestinationPrefix(
            rustbgpd_wire::FlowSpecPrefix::V4(Ipv4Prefix::new(
                Ipv4Addr::new(
                    10,
                    45,
                    u8::try_from(id >> 8).unwrap(),
                    u8::try_from(id & 0xff).unwrap(),
                ),
                32,
            )),
        )];
        route
    }

    fn rejected_keys(self, source: Ipv4Addr, withdrawn: u32) -> HashSet<ExactExportKey> {
        (0..withdrawn)
            .map(|id| match self {
                Self::FlowSpec => {
                    ExactExportKey::FlowSpec(Self::flowspec_route(source, id).selection_key())
                }
                Self::BgpLs => ExactExportKey::BgpLs(
                    make_bgpls_route(source, u8::try_from(id).unwrap(), 100).key(),
                ),
                Self::Rtc => ExactExportKey::Rtc(
                    make_rtc_rib_route(source, u16::try_from(id + 1).unwrap(), 100).key(),
                ),
            })
            .collect()
    }

    fn announce(
        self,
        manager: &mut RibManager,
        peer: PeerId,
        source: Ipv4Addr,
        ids: impl Iterator<Item = u32>,
    ) {
        let update = match self {
            Self::FlowSpec => RibUpdate::RoutesReceived {
                session_id: 0,
                peer,
                announced: vec![],
                withdrawn: vec![],
                flowspec_announced: ids.map(|id| Self::flowspec_route(source, id)).collect(),
                flowspec_withdrawn: vec![],
                evpn_announced: vec![],
                evpn_withdrawn: vec![],
                validated_with: None,
            },
            Self::BgpLs => RibUpdate::BgpLsRoutesReceived {
                session_id: 0,
                peer,
                announced: ids
                    .map(|id| make_bgpls_route(source, u8::try_from(id).unwrap(), 100))
                    .collect(),
                withdrawn: vec![],
            },
            Self::Rtc => RibUpdate::RtcRoutesReceived {
                session_id: 0,
                peer,
                announced: ids
                    .map(|id| make_rtc_rib_route(source, u16::try_from(id + 1).unwrap(), 100))
                    .collect(),
                withdrawn: vec![],
            },
        };
        manager.handle_update(update);
        drain_route_chunks(manager);
    }

    fn withdraw(self, manager: &mut RibManager, peer: PeerId, source: Ipv4Addr, withdrawn: u32) {
        let update = match self {
            Self::FlowSpec => RibUpdate::RoutesReceived {
                session_id: 0,
                peer,
                announced: vec![],
                withdrawn: vec![],
                flowspec_announced: vec![],
                flowspec_withdrawn: (0..withdrawn)
                    .map(|id| Self::flowspec_route(source, id).selection_key())
                    .collect(),
                evpn_announced: vec![],
                evpn_withdrawn: vec![],
                validated_with: None,
            },
            Self::BgpLs => RibUpdate::BgpLsRoutesReceived {
                session_id: 0,
                peer,
                announced: vec![],
                withdrawn: (0..withdrawn)
                    .map(|id| make_bgpls_route(source, u8::try_from(id).unwrap(), 100).key())
                    .collect(),
            },
            Self::Rtc => RibUpdate::RtcRoutesReceived {
                session_id: 0,
                peer,
                announced: vec![],
                withdrawn: (0..withdrawn)
                    .map(|id| make_rtc_rib_route(source, u16::try_from(id + 1).unwrap(), 100).key())
                    .collect(),
            },
        };
        manager.handle_update(update);
        drain_route_chunks(manager);
    }
    fn expected_visits(self) -> u64 {
        match self {
            // Without a path ID the keyed probe settles every rule.
            Self::FlowSpec => 0,
            Self::BgpLs => 128,
            // 2 sources * 64 remaining rows plus the local default RTC row in `LOCAL_PEER`.
            Self::Rtc => 129,
        }
    }
}

fn assert_targeted_unindexed_rejection_retirement_flat(family: UnindexedRejectionFamily) {
    const SOURCES: u32 = 2;
    const LIVE_ROWS: u32 = 64;
    let reads = |withdrawn: u32| -> (u64, u64) {
        let mut manager = test_manager();
        let target = peer_v4(Ipv4Addr::new(192, 0, 2, 20));
        let source_ip = |index: u32| Ipv4Addr::new(198, 51, 100, u8::try_from(index + 1).unwrap());
        let rejected_keys = family.rejected_keys(source_ip(0), withdrawn);
        let encoder = MockExactExportEncoder::accepting(41);
        encoder.set_profile(41, rejected_keys.clone());
        let mut target_rx = sync_peer_up(
            &mut manager,
            target,
            family.afi_safi(),
            Some(encoder),
            false,
        );
        for index in 0..SOURCES {
            let ip = source_ip(index);
            let peer = peer_v4(ip);
            register_test_peer(&mut manager, peer, 0);
            let base = withdrawn + index * LIVE_ROWS;
            let mut ids: Vec<u32> = (0..LIVE_ROWS).map(|offset| base + offset).collect();
            if index == 0 {
                ids.extend(0..withdrawn);
            }
            family.announce(&mut manager, peer, ip, ids.into_iter());
        }
        while target_rx.try_recv().is_ok() {}
        assert_eq!(manager.peer_unexportable[&target], rejected_keys);
        // All three families retire unoffered keys during staging. Keep the
        // writer full so the lifecycle sweep still has real work to do.
        let full = super::outbound_prefix_limits::fill_writer(&manager, target);
        let before = manager.test_exact_export_liveness_reads;
        let visits_before = manager
            .test_exact_export_liveness_row_visits
            .load(std::sync::atomic::Ordering::Relaxed);
        family.withdraw(&mut manager, peer_v4(source_ip(0)), source_ip(0), withdrawn);
        assert!(!manager.peer_unexportable.contains_key(&target));
        drop(full);
        (
            manager.test_exact_export_liveness_reads - before,
            manager
                .test_exact_export_liveness_row_visits
                .load(std::sync::atomic::Ordering::Relaxed)
                - visits_before,
        )
    };
    let (reads8, visits8) = reads(8);
    let (reads32, visits32) = reads(32);
    let expected = family.expected_visits();
    assert_eq!(
        visits8, expected,
        "retiring 8 dead identities should visit every received row at most once"
    );
    assert_eq!(
        visits32, expected,
        "retiring 32 dead identities should visit every received row at most once"
    );
    assert_eq!(
        visits8, visits32,
        "row visits must stay flat between 8 and 32 withdrawn identities"
    );
    assert!(
        reads8 < reads32,
        "the keyed probes stay counted separately from row visits ({reads8} -> {reads32})"
    );
}

#[test]
fn targeted_unindexed_rejection_retirement_reads_rows_once_flat_in_withdrawn() {
    assert_targeted_unindexed_rejection_retirement_flat(UnindexedRejectionFamily::FlowSpec);
}

#[test]
fn targeted_bgpls_rejection_retirement_reads_rows_once_flat_in_withdrawn() {
    assert_targeted_unindexed_rejection_retirement_flat(UnindexedRejectionFamily::BgpLs);
}

#[test]
fn targeted_rtc_rejection_retirement_reads_rows_once_flat_in_withdrawn() {
    assert_targeted_unindexed_rejection_retirement_flat(UnindexedRejectionFamily::Rtc);
}

/// Every whole-overlay lifecycle prune sweep removes a rejection whose route is
/// gone and keeps one whose route is live. (Enhanced Route Refresh window
/// expiry uses targeted retirement of its own swept keys instead of a whole-
/// overlay prune; see `exact_export_lifecycle`.)
#[test]
fn lifecycle_sweeps_prune_dead_rejections_and_keep_live_ones() {
    type Event = fn(&mut RibManager, PeerId);
    let events: [(&str, Event); 5] = [
        ("end-of-rib", |manager, peer| {
            overlay_end_of_rib(manager, peer, 7);
        }),
        ("peer down", |manager, peer| {
            manager.handle_update(RibUpdate::PeerDown {
                peer,
                session_id: 7,
            });
        }),
        ("gr expiry", RibManager::sweep_gr_stale),
        ("llgr expiry", |manager, peer| {
            let now = tokio::time::Instant::now();
            manager
                .llgr_stale_deadlines
                .insert((peer, DEFERRED_UNICAST.0, DEFERRED_UNICAST.1), now);
            manager.sweep_expired_llgr_stale(now);
        }),
        ("llgr family expiry", |manager, peer| {
            manager.sweep_llgr_stale(peer, &[]);
        }),
    ];
    let mut wrong = Vec::new();
    for (case, event) in events {
        let (mut manager, target, _encoder, _rx) = rejection_overlay_fixture(4, 1);
        let bystander = peer_v4(Ipv4Addr::new(192, 0, 2, 30));
        let encoder = MockExactExportEncoder::accepting(42);
        let _bystander_rx = sync_peer_up(
            &mut manager,
            bystander,
            DEFERRED_UNICAST,
            Some(encoder),
            false,
        );
        manager.set_exact_export_rejection(target, overlay_key(900), true);
        event(&mut manager, bystander);
        if manager.peer_unexportable.get(&target) != Some(&HashSet::from([overlay_key(0)])) {
            wrong.push(case);
        }
    }
    assert!(wrong.is_empty(), "sweeps with a wrong overlay: {wrong:?}");
}

/// The graceful-restart stale sweep at End-of-RIB removes the rejection of a
/// route the restarted source did not send again, keeps the rejection of one
/// it did, and never sends the rejecting target either route.
#[test]
fn gr_end_of_rib_sweep_retires_only_the_unrefreshed_rejection() {
    let (mut manager, target, _encoder, mut rx) = rejection_overlay_fixture(4, 2);
    let source = peer_v4(OVERLAY_SOURCE);
    manager.handle_update(RibUpdate::PeerGracefulRestart {
        session_id: 0,
        peer: source,
        restart_time: 120,
        stale_routes_time: 120,
        gr_families: vec![DEFERRED_UNICAST],
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: Vec::new(),
        llgr_stale_time: 0,
    });
    manager.handle_update(registering_peer_up(source, 0));
    assert_eq!(manager.peer_unexportable[&target].len(), 2);
    overlay_source_update(&mut manager, &[1, 2, 3], &[], 100);

    overlay_end_of_rib(&mut manager, source, 0);
    drain_route_chunks(&mut manager);

    assert!(
        manager
            .loc_rib
            .get(&Prefix::V4(overlay_prefix(0)))
            .is_none()
    );
    assert_eq!(
        manager.peer_unexportable[&target],
        HashSet::from([overlay_key(1)])
    );
    let sent: Vec<_> = std::iter::from_fn(|| rx.try_recv().ok()).collect();
    let rejected = [overlay_key(0), overlay_key(1)];
    for update in &sent {
        for route in update.announce.iter() {
            assert!(!rejected.contains(&ExactExportKey::Unicast(route.prefix, 0)));
        }
        for (prefix, _) in update.unicast_withdrawals() {
            assert!(!rejected.contains(&ExactExportKey::Unicast(*prefix, 0)));
        }
    }
}

/// A rejection added while one exists is kept by the next sweep, and a
/// rejection the target's encoder stops raising clears without one.
#[test]
fn lifecycle_sweep_keeps_an_added_rejection_and_a_cleared_one_stays_cleared() {
    let (mut manager, target, encoder, mut rx) = rejection_overlay_fixture(4, 1);
    let bystander = peer_v4(Ipv4Addr::new(192, 0, 2, 30));
    let accepting = MockExactExportEncoder::accepting(42);
    let _bystander_rx = sync_peer_up(
        &mut manager,
        bystander,
        DEFERRED_UNICAST,
        Some(accepting),
        false,
    );

    encoder.set_profile(43, [overlay_key(0), overlay_key(9)]);
    overlay_source_update(&mut manager, &[9], &[], 100);
    let both = HashSet::from([overlay_key(0), overlay_key(9)]);
    assert_eq!(manager.peer_unexportable[&target], both);
    let reads = manager.test_exact_export_liveness_reads;
    overlay_end_of_rib(&mut manager, bystander, 7);
    assert_eq!(manager.peer_unexportable[&target], both);
    assert!(manager.test_exact_export_liveness_reads - reads >= 2);

    overlay_source_update(&mut manager, &[], &[9], 100);
    assert_eq!(
        manager.peer_unexportable[&target],
        HashSet::from([overlay_key(0)]),
        "a withdrawn route's rejection retires with it"
    );
    encoder.set_profile(44, []);
    overlay_source_update(&mut manager, &[0], &[], 200);
    assert!(!manager.peer_unexportable.contains_key(&target));
    let reads = manager.test_exact_export_liveness_reads;
    overlay_end_of_rib(&mut manager, bystander, 7);
    assert!(!manager.peer_unexportable.contains_key(&target));
    assert_eq!(manager.test_exact_export_liveness_reads, reads);
    let announced: Vec<_> = std::iter::from_fn(|| rx.try_recv().ok())
        .flat_map(|update| {
            update
                .announce
                .iter()
                .map(|route| route.prefix)
                .collect::<Vec<_>>()
        })
        .collect();
    assert!(announced.contains(&Prefix::V4(overlay_prefix(0))));
    assert!(!announced.contains(&Prefix::V4(overlay_prefix(9))));
}

/// A refusal can move between VPN families with the same total. Compare each
/// family projection to the target's delivered keys across the swap.
#[test]
fn grouped_vpn_refusal_counts_follow_the_delivered_family() {
    use super::lifecycle::test_peer_up;
    let mut manager = test_manager();
    let source = Ipv4Addr::new(198, 51, 100, 30);
    register_test_peer(&mut manager, peer_v4(source), 0);
    let peer = peer_v4(Ipv4Addr::new(192, 0, 2, 30));
    let v4 = make_vpn_rib_route(source, 30, 1030, 100);
    let v6 = make_vpn6_rib_route_with_rts(source, 1, vec![rt(100)]);
    let encoder = MockExactExportEncoder::accepting(1);
    manager.handle_update(RibUpdate::SetPeerExportEncoder {
        peer,
        session_id: 1,
        encoder: encoder.clone(),
    });
    let (out, mut rx) = mpsc::channel(32);
    let mut up = test_peer_up(peer, 1, out);
    if let RibUpdate::PeerUp {
        sendable_families, ..
    } = &mut up
    {
        *sendable_families = vec![(Afi::Ipv4, Safi::MplsVpn), (Afi::Ipv6, Safi::MplsVpn)];
    }
    manager.handle_update(up);
    assert!(manager.vpn_grouped_member_of(peer).is_some());

    let mut wire = HashSet::new();
    for (generation, refused, visible) in [(1, &v6, &v4), (2, &v4, &v6)] {
        encoder.set_profile(generation, [ExactExportKey::Vpn(refused.key())]);
        let mut announced = vec![v4.clone(), v6.clone()];
        for route in &mut announced {
            AttrSet::edit(&mut route.attributes, |attrs| {
                attrs.push(PathAttribute::Communities(vec![
                    u32::try_from(generation).unwrap(),
                ]));
            });
        }
        manager.handle_update(RibUpdate::VpnRoutesReceived {
            peer: peer_v4(source),
            session_id: 0,
            announced,
            withdrawn: vec![],
        });
        drain_route_chunks(&mut manager);
        while let Ok(update) = rx.try_recv() {
            let update = delivered(update);
            for key in update.vpn_withdraw {
                assert!(wire.remove(&key), "withdrew an unadvertised key");
            }
            wire.extend(update.vpn_announce.iter().map(VpnRibRoute::key));
        }
        assert_eq!(wire, HashSet::from([visible.key()]));
        assert_eq!(manager.grouped_vpn_advertised_count(peer), Some(1));
        let (reply, mut result) = oneshot::channel();
        manager.handle_update(RibUpdate::QueryVpnRoutesPage {
            scope: RouteQueryScope::Advertised { peer },
            after: None,
            filter: None,
            expected_version: None,
            page_size: 2,
            reply,
        });
        let page = result.try_recv().unwrap().unwrap();
        assert_eq!(page.total, 1);
        let queried: HashSet<_> = page.routes.iter().map(VpnRibRoute::key).collect();
        assert_eq!(queried, wire);
        for (afi, label) in [
            (Afi::Ipv4, "l3vpn_ipv4_unicast"),
            (Afi::Ipv6, "l3vpn_ipv6_unicast"),
        ] {
            let expected = u32::from(visible.key().afi_safi().0 == afi);
            assert_eq!(
                bmp_advertised(&mut manager, peer, (afi, Safi::MplsVpn)),
                u64::from(expected)
            );
            let gauge = gauge_metric_value(
                &manager.metrics,
                "bgp_rib_adj_out_prefixes",
                &[("peer", &peer.label()), ("family", label)],
            );
            assert!(
                (gauge - f64::from(expected)).abs() < f64::EPSILON,
                "{label} gauge {gauge}"
            );
        }
    }
}

fn vpn_route_at(source: Ipv4Addr, index: u32) -> VpnRibRoute {
    let mut route = make_vpn_rib_route(source, 0, 100, 100);
    let ip = Ipv4Addr::from(0x0A00_0000 | (index << 8));
    route.nlri.prefix = VpnPrefix::v4(ip, 24).unwrap();
    route
}

fn labeled_route_at(source: Ipv4Addr, index: u32) -> crate::route::LabeledRibRoute {
    let mut route = make_labeled_rib_route(source, 0, 200, 100);
    let ip = Ipv4Addr::from(0x0A00_0000 | (index << 8));
    route.nlri.prefix = Prefix::V4(Ipv4Prefix::new(ip, 24));
    route
}

fn setup_refusal_manager(
    source: Ipv4Addr,
    peer_ip: Ipv4Addr,
    sendable_families: Vec<(Afi, Safi)>,
    rejected: impl IntoIterator<Item = ExactExportKey>,
    private: bool,
    channel_cap: usize,
    add_path_send_families: Vec<((Afi, Safi), u32)>,
) -> (
    RibManager,
    mpsc::Receiver<RibUpdate>,
    mpsc::Receiver<OutboundRouteUpdate>,
) {
    let (tx, rx) = mpsc::channel(16);
    drop(tx);
    let mut manager = RibManager::new(
        rx,
        dummy_query_rx(),
        None,
        Some(Ipv4Addr::new(10, 255, 0, 1)),
        BgpMetrics::new(),
    );
    let peer = peer_v4(peer_ip);
    manager.handle_update(registering_peer_up(peer_v4(source), 0));
    let encoder = MockExactExportEncoder::accepting(1);
    encoder.set_profile(1, rejected);
    manager.handle_update(RibUpdate::SetPeerExportEncoder {
        peer,
        session_id: 1,
        encoder: Arc::clone(&encoder) as _,
    });
    let (out, out_rx) = mpsc::channel(channel_cap);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        peer,
        session_id: 1,
        peer_asn: 65_001,
        peer_router_id: peer_ip,
        outbound_tx: out,
        export_policy: None,
        add_path_send_families,
        sendable_families,
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    });
    if private {
        manager.handle_update(RibUpdate::PeerSlowState {
            peer,
            session_id: 1,
            slow: true,
        });
    }
    let (_keep, dummy_rx) = mpsc::channel(1);
    (manager, dummy_rx, out_rx)
}

pub(super) fn message_too_long_rejections(manager: &RibManager, peer: PeerId, family: &str) -> f64 {
    counter_metric_value(
        &manager.metrics,
        "bgp_exact_export_rejections_total",
        &[
            ("peer", &peer.label()),
            ("family", family),
            ("reason", ExactExportErrorCode::MessageTooLong.as_str()),
        ],
    )
}

#[tokio::test]
async fn refused_bgpls_and_rtc_count_again_after_policy_denial() {
    use rustbgpd_policy::{Policy, PolicyAction, PolicyChain};

    let source = Ipv4Addr::new(192, 0, 2, 10);
    let peer_ip = Ipv4Addr::new(10, 0, 1, 1);
    let peer = peer_v4(peer_ip);
    let bgpls = make_bgpls_route(source, 1, 100);
    let rtc = make_rtc_rib_route(source, 43, 100);
    for (afi, safi, label, key, update) in [
        (
            Afi::BgpLs,
            Safi::BgpLs,
            "linkstate",
            ExactExportKey::BgpLs(bgpls.key()),
            RibUpdate::BgpLsRoutesReceived {
                peer: peer_v4(source),
                session_id: 0,
                announced: vec![bgpls],
                withdrawn: vec![],
            },
        ),
        (
            Afi::Ipv4,
            Safi::RtConstrain,
            "rtc",
            ExactExportKey::Rtc(rtc.key()),
            RibUpdate::RtcRoutesReceived {
                peer: peer_v4(source),
                session_id: 0,
                announced: vec![rtc],
                withdrawn: vec![],
            },
        ),
    ] {
        let (mut manager, _dummy, mut out_rx) = setup_refusal_manager(
            source,
            peer_ip,
            vec![(afi, safi)],
            [key.clone()],
            true,
            16,
            vec![],
        );
        let marked = |m: &RibManager| {
            m.peer_unexportable
                .get(&peer)
                .is_some_and(|keys| keys.contains(&key))
        };
        manager.handle_update(update);
        assert!(marked(&manager), "{label}");
        manager.handle_update(RibUpdate::RouteRefreshRequest {
            peer,
            session_id: 1,
            afi,
            safi,
            queued: Arc::default(),
        });
        while out_rx.try_recv().is_ok() {}
        assert_eq!(
            (
                marked(&manager),
                message_too_long_rejections(&manager, peer, label)
            ),
            (true, 1.0),
            "{label} retry"
        );
        let mut replace = |m: &mut RibManager, export_policy| {
            let (reply, _done) = oneshot::channel();
            m.handle_update(RibUpdate::ReplacePeerExportPolicy {
                peer,
                expected_registration: None,
                export_policy,
                reply,
            });
            while out_rx.try_recv().is_ok() {}
            super::drain_resync_ticks(m);
        };
        replace(
            &mut manager,
            Some(PolicyChain::new(vec![Policy {
                entries: vec![],
                default_action: PolicyAction::Deny,
            }])),
        );
        let denied = marked(&manager);
        replace(&mut manager, None);
        assert_eq!(
            (
                denied,
                marked(&manager),
                message_too_long_rejections(&manager, peer, label)
            ),
            (false, true, 2.0),
            "{label}"
        );
    }
}

/// Refused private VPN and labeled unicast routes must not remain in
/// `peer_unexportable` once export policy denies them while they stay live,
/// and re-permitting them must count a fresh refusal episode.
#[tokio::test]
async fn refused_private_vpn_and_labeled_keys_retire_when_policy_denies() {
    use rustbgpd_policy::{Policy, PolicyAction, PolicyChain};

    let mut stmt = super::update_groups::deny_statement(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0));
    stmt.prefix = None;
    stmt.action = PolicyAction::Deny;
    let deny_all = PolicyChain::new(vec![Policy {
        entries: vec![stmt],
        default_action: PolicyAction::Deny,
    }]);

    let source = Ipv4Addr::new(192, 0, 2, 10);
    let peer_ip = Ipv4Addr::new(10, 0, 1, 1);
    let peer = peer_v4(peer_ip);
    let vpn_route = make_vpn_rib_route(source, 0, 100, 100);
    let labeled_route = make_labeled_rib_route(source, 0, 200, 100);
    let vpn_key = ExactExportKey::Vpn(vpn_route.key());
    let labeled_key = ExactExportKey::Labeled(labeled_route.key());
    let (mut manager, _dummy, mut out_rx) = setup_refusal_manager(
        source,
        peer_ip,
        vec![
            (Afi::Ipv4, Safi::MplsVpn),
            (Afi::Ipv4, Safi::LabeledUnicast),
        ],
        [vpn_key.clone(), labeled_key.clone()],
        true,
        16,
        vec![],
    );
    manager.handle_update(RibUpdate::VpnRoutesReceived {
        peer: peer_v4(source),
        session_id: 0,
        announced: vec![vpn_route],
        withdrawn: vec![],
    });
    manager.handle_update(RibUpdate::LabeledRoutesReceived {
        peer: peer_v4(source),
        session_id: 0,
        announced: vec![labeled_route],
        withdrawn: vec![],
    });
    while out_rx.try_recv().is_ok() {}
    assert!(manager.peer_unexportable[&peer].contains(&vpn_key));
    assert!(manager.peer_unexportable[&peer].contains(&labeled_key));
    assert!(
        (message_too_long_rejections(&manager, peer, "l3vpn_ipv4_unicast") - 1.0).abs()
            < f64::EPSILON
    );
    assert!(
        (message_too_long_rejections(&manager, peer, "ipv4_labeled_unicast") - 1.0).abs()
            < f64::EPSILON
    );

    let (reply, _done) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPolicy {
        peer,
        expected_registration: None,
        export_policy: Some(deny_all),
        reply,
    });
    while out_rx.try_recv().is_ok() {}
    assert!(
        !manager.peer_unexportable.contains_key(&peer),
        "denied private VPN and labeled refusals must retire: {:?}",
        manager.peer_unexportable.get(&peer)
    );

    let (reply, _done) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPolicy {
        peer,
        expected_registration: None,
        export_policy: None,
        reply,
    });
    while out_rx.try_recv().is_ok() {}
    assert!(
        (message_too_long_rejections(&manager, peer, "l3vpn_ipv4_unicast") - 2.0).abs()
            < f64::EPSILON,
        "re-permitted VPN refusal must record a new rejection episode"
    );
    assert!(
        (message_too_long_rejections(&manager, peer, "ipv4_labeled_unicast") - 2.0).abs()
            < f64::EPSILON,
        "re-permitted labeled refusal must record a new rejection episode"
    );
}

/// A refused IPv4 route of a private client, with one path per prefix or with
/// Add-Path, is forgotten once export policy denies it, and a route the policy
/// still permits stays refused.
#[tokio::test]
async fn refused_private_unicast_routes_retire_when_policy_denies() {
    let family = (Afi::Ipv4, Safi::Unicast);
    let source = Ipv4Addr::new(192, 0, 2, 10);
    let peer_ip = Ipv4Addr::new(10, 0, 1, 1);
    let peer = peer_v4(peer_ip);
    for add_path in [vec![], vec![(family, 2)]] {
        let prefixes = [1, 2].map(|n| Ipv4Prefix::new(Ipv4Addr::new(198, 51, n, 0), 24));
        let path_id = u32::from(!add_path.is_empty());
        let keys = prefixes.map(|prefix| ExactExportKey::Unicast(Prefix::V4(prefix), path_id));
        let (mut manager, _dummy, mut out_rx) = setup_refusal_manager(
            source,
            peer_ip,
            vec![family],
            keys.clone(),
            true,
            16,
            add_path,
        );
        assert!(manager.grouped_member_of(peer).is_none());
        manager.handle_update(RibUpdate::RoutesReceived {
            peer: peer_v4(source),
            session_id: 0,
            announced: prefixes.map(|prefix| make_route(prefix, source)).to_vec(),
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        });
        drain_route_chunks(&mut manager);
        let mut replace = |policy| {
            let (reply, _done) = oneshot::channel();
            manager.handle_update(RibUpdate::ReplacePeerExportPolicy {
                peer,
                expected_registration: None,
                export_policy: policy,
                reply,
            });
            while let Ok(update) = out_rx.try_recv().map(delivered) {
                assert!(update.announce.is_empty() && update.withdraw.is_empty());
            }
            (
                manager.peer_unexportable[&peer].clone(),
                message_too_long_rejections(&manager, peer, "ipv4_unicast").to_string(),
            )
        };
        let deny = deny_prefixes_chain(&[Prefix::V4(prefixes[0])]);
        assert_eq!(
            replace(Some(deny)),
            (HashSet::from([keys[1].clone()]), "2".to_string()),
            "path ID {path_id}: denied"
        );
        assert_eq!(
            replace(None),
            (HashSet::from(keys), "3".to_string()),
            "path ID {path_id}: permitted again"
        );
    }
}

/// A refused route of a private client is forgotten once the client's own
/// prefix filter excludes it, or the client's role stops it, and is counted
/// again when it is offered again.
#[tokio::test]
async fn refused_private_unicast_routes_retire_when_a_filter_or_role_stops_them() {
    let family = (Afi::Ipv4, Safi::Unicast);
    let source = Ipv4Addr::new(192, 0, 2, 10);
    let peer_ip = Ipv4Addr::new(10, 0, 1, 1);
    let peer = peer_v4(peer_ip);
    let route = make_indexed_route(1, source);
    let mut to_customers = route.clone();
    AttrSet::edit(&mut to_customers.attributes, |attrs| {
        attrs.push(PathAttribute::OnlyToCustomer(65_002));
    });
    let filter = |match_| {
        let (reply, _done) = oneshot::channel();
        RibUpdate::PeerOrfUpdate {
            peer,
            session_id: 1,
            afi: family.0,
            safi: family.1,
            when: rustbgpd_wire::WhenToRefresh::Immediate,
            groups: vec![vec![rustbgpd_wire::AddressPrefixOrf {
                action: rustbgpd_wire::OrfAction::Add,
                match_,
                sequence: 1,
                min_len: 0,
                max_len: 32,
                prefix: Some(Prefix::V4(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0))),
            }]],
            reply,
        }
    };
    let received = |route: &Route| {
        let routes = vec![route.clone()];
        lifecycle::test_session_routes_received(peer_v4(source), 0, routes)
    };
    for add_path in [vec![], vec![(family, 2)]] {
        let path_id = u32::from(!add_path.is_empty());
        let key = ExactExportKey::Unicast(route.prefix, path_id);
        for (stop, offer) in [
            (
                filter(rustbgpd_wire::OrfMatch::Deny),
                filter(rustbgpd_wire::OrfMatch::Permit),
            ),
            (received(&to_customers), received(&route)),
        ] {
            let (mut manager, _dummy, mut out_rx) = setup_refusal_manager(
                source,
                peer_ip,
                vec![family],
                [key.clone()],
                true,
                16,
                add_path.clone(),
            );
            manager
                .peer_local_roles
                .insert(peer, Some(rustbgpd_wire::BgpRole::Customer));
            for (step, (update, refused, counted)) in [
                (received(&route), true, 1.0),
                (stop, false, 1.0),
                (offer, true, 2.0),
            ]
            .into_iter()
            .enumerate()
            {
                manager.handle_update(update);
                drain_route_chunks(&mut manager);
                assert_eq!(
                    (
                        (manager.peer_unexportable.get(&peer))
                            .is_some_and(|refusals| refusals.contains(&key)),
                        message_too_long_rejections(&manager, peer, "ipv4_unicast"),
                    ),
                    (refused, counted),
                    "path ID {path_id}, step {step}"
                );
                while let Ok(update) = out_rx.try_recv().map(delivered) {
                    assert!(update.announce.is_empty() && update.withdraw.is_empty());
                }
            }
        }
    }
}

/// One changed route of a private client costs the same with 100 and with
/// 10,000 refused routes beside it.
#[tokio::test]
async fn private_unicast_refusal_work_is_flat() {
    let family = (Afi::Ipv4, Safi::Unicast);
    let source = Ipv4Addr::new(192, 0, 2, 10);
    let peer_ip = Ipv4Addr::new(10, 0, 1, 1);
    let peer = peer_v4(peer_ip);
    let work = [100, 10_000].map(|refused: u32| {
        let route = make_indexed_route(0, source);
        let key = ExactExportKey::Unicast(route.prefix, 0);
        let (mut manager, _dummy, mut out_rx) = setup_refusal_manager(
            source,
            peer_ip,
            vec![family],
            [key.clone()],
            true,
            16,
            vec![],
        );
        let mut announce = |manager: &mut RibManager, route| {
            let before = crate::manager::slice_timing::checkpoint_count();
            manager.handle_update(RibUpdate::RoutesReceived {
                peer: peer_v4(source),
                session_id: 0,
                announced: vec![route],
                withdrawn: vec![],
                flowspec_announced: vec![],
                flowspec_withdrawn: vec![],
                evpn_announced: vec![],
                evpn_withdrawn: vec![],
                validated_with: None,
            });
            drain_route_chunks(manager);
            while out_rx.try_recv().is_ok() {}
            crate::manager::slice_timing::checkpoint_count() - before
        };
        announce(&mut manager, route.clone());
        assert!(manager.peer_unexportable[&peer].contains(&key));
        for index in 1..=refused {
            let other = make_indexed_route(index, source);
            let other = ExactExportKey::Unicast(other.prefix, 0);
            manager.set_exact_export_rejection(peer, other, true);
        }
        let mut suppressed = route;
        AttrSet::edit(&mut suppressed.attributes, |attrs| {
            attrs.push(PathAttribute::Communities(vec![0xFFFF_FF02]));
        });
        let work = announce(&mut manager, suppressed);
        assert!(!manager.peer_unexportable[&peer].contains(&key));
        assert_eq!(manager.peer_unexportable[&peer].len(), refused as usize);
        work
    });
    assert_eq!(work[0], work[1]);
}

/// Refused VPN routes (private and dirty grouped RTC) must not remain in
/// `peer_unexportable` once the peer's RT-Constrain filter drops their RTs,
/// and re-subscribing must count a fresh refusal episode.
#[tokio::test]
async fn refused_vpn_keys_retire_when_rtc_filter_drops_them() {
    for private in [true, false] {
        let source = Ipv4Addr::new(192, 0, 2, 10);
        let peer_ip = Ipv4Addr::new(10, 0, 1, 2);
        let peer = peer_v4(peer_ip);
        let mut vpn_route = make_vpn_rib_route(source, 0, 100, 100);
        AttrSet::edit(&mut vpn_route.attributes, |attrs| {
            attrs.push(PathAttribute::ExtendedCommunities(vec![rt(100)]));
        });
        let vpn_key = ExactExportKey::Vpn(vpn_route.key());
        let (mut manager, _dummy, mut out_rx) = setup_refusal_manager(
            source,
            peer_ip,
            vec![(Afi::Ipv4, Safi::MplsVpn), (Afi::Ipv4, Safi::RtConstrain)],
            [vpn_key.clone()],
            private,
            1,
            vec![],
        );
        assert_eq!(manager.vpn_grouped_member_of(peer).is_some(), !private);
        let interest = make_rtc_rib_route(peer_ip, 100, 100);
        let interest_key = interest.key();
        manager.handle_update(RibUpdate::RtcRoutesReceived {
            peer,
            session_id: 1,
            announced: vec![interest.clone()],
            withdrawn: vec![],
        });
        while out_rx.try_recv().is_ok() {}
        manager.handle_update(RibUpdate::VpnRoutesReceived {
            peer: peer_v4(source),
            session_id: 0,
            announced: vec![vpn_route],
            withdrawn: vec![],
        });
        while out_rx.try_recv().is_ok() {}
        assert!(manager.peer_unexportable[&peer].contains(&vpn_key));
        assert!(
            (message_too_long_rejections(&manager, peer, "l3vpn_ipv4_unicast") - 1.0).abs()
                < f64::EPSILON
        );

        if !private {
            manager.mark_outbound_dirty(peer);
        }
        manager.handle_update(RibUpdate::RtcRoutesReceived {
            peer,
            session_id: 1,
            announced: vec![],
            withdrawn: vec![interest_key],
        });
        while out_rx.try_recv().is_ok() {}
        manager.resync_dirty_peers(true);
        while out_rx.try_recv().is_ok() {}
        assert!(
            !manager.peer_unexportable.contains_key(&peer),
            "private={private}: RT-filtered VPN refusal must retire: {:?}",
            manager.peer_unexportable.get(&peer)
        );

        manager.handle_update(RibUpdate::RtcRoutesReceived {
            peer,
            session_id: 1,
            announced: vec![interest],
            withdrawn: vec![],
        });
        while out_rx.try_recv().is_ok() {}
        manager.resync_dirty_peers(true);
        while out_rx.try_recv().is_ok() {}
        assert!(
            (message_too_long_rejections(&manager, peer, "l3vpn_ipv4_unicast") - 2.0).abs()
                < f64::EPSILON,
            "private={private}: re-subscribed VPN refusal must record a new rejection episode"
        );
    }
}

fn single_change_refusal_work(refused_count: u32, labeled: bool, private: bool) -> usize {
    let source = Ipv4Addr::new(192, 0, 2, 10);
    let peer_ip = Ipv4Addr::new(10, 0, 1, 3);
    let peer = peer_v4(peer_ip);
    let family = if labeled {
        (Afi::Ipv4, Safi::LabeledUnicast)
    } else {
        (Afi::Ipv4, Safi::MplsVpn)
    };
    let mut rejected = Vec::with_capacity(refused_count as usize + 1);
    let mut vpn_initial = Vec::new();
    let mut labeled_initial = Vec::new();
    for i in 0..=refused_count {
        if labeled {
            let route = labeled_route_at(source, i);
            rejected.push(ExactExportKey::Labeled(route.key()));
            labeled_initial.push(route);
        } else {
            let route = vpn_route_at(source, i);
            rejected.push(ExactExportKey::Vpn(route.key()));
            vpn_initial.push(route);
        }
    }
    let target_key = rejected[0].clone();
    let (mut manager, _dummy, mut out_rx) =
        setup_refusal_manager(source, peer_ip, vec![family], rejected, private, 16, vec![]);
    if !labeled {
        assert_eq!(manager.vpn_grouped_member_of(peer).is_some(), !private);
    }
    if labeled {
        manager.handle_update(RibUpdate::LabeledRoutesReceived {
            peer: peer_v4(source),
            session_id: 0,
            announced: labeled_initial,
            withdrawn: vec![],
        });
    } else {
        manager.handle_update(RibUpdate::VpnRoutesReceived {
            peer: peer_v4(source),
            session_id: 0,
            announced: vpn_initial,
            withdrawn: vec![],
        });
    }
    while out_rx.try_recv().is_ok() {}
    assert_eq!(
        manager.peer_unexportable[&peer].len(),
        refused_count as usize + 1
    );

    // Change only route 0 so NO_ADVERTISE suppresses it while the other
    // `refused_count` refused routes remain untouched.
    let before = crate::manager::slice_timing::checkpoint_count();
    if labeled {
        let mut suppressed = labeled_route_at(source, 0);
        AttrSet::edit(&mut suppressed.attributes, |attrs| {
            attrs.push(PathAttribute::Communities(vec![0xFFFF_FF02]));
        });
        manager.handle_update(RibUpdate::LabeledRoutesReceived {
            peer: peer_v4(source),
            session_id: 0,
            announced: vec![suppressed],
            withdrawn: vec![],
        });
    } else {
        let mut suppressed = vpn_route_at(source, 0);
        AttrSet::edit(&mut suppressed.attributes, |attrs| {
            attrs.push(PathAttribute::Communities(vec![0xFFFF_FF02]));
        });
        manager.handle_update(RibUpdate::VpnRoutesReceived {
            peer: peer_v4(source),
            session_id: 0,
            announced: vec![suppressed],
            withdrawn: vec![],
        });
    }
    let work = crate::manager::slice_timing::checkpoint_count() - before;
    assert!(!manager.peer_unexportable[&peer].contains(&target_key));
    assert_eq!(
        manager.peer_unexportable[&peer].len(),
        refused_count as usize
    );
    work
}

fn vpn_resync_refusal_work(count: u32, private: bool) -> usize {
    use rustbgpd_policy::{CommunityMatch, Policy, PolicyAction, PolicyChain};

    let denied_community = 0xFDE8_029A;
    let mut deny_stmt =
        super::update_groups::deny_statement(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0));
    deny_stmt.prefix = None;
    deny_stmt.match_community = vec![CommunityMatch::Standard {
        value: denied_community,
    }];
    deny_stmt.action = PolicyAction::Deny;
    let deny_tagged = PolicyChain::new(vec![Policy {
        entries: vec![deny_stmt],
        default_action: PolicyAction::Permit,
    }]);

    let source = Ipv4Addr::new(192, 0, 2, 10);
    let peer_ip = Ipv4Addr::new(10, 0, 1, 4);
    let peer = peer_v4(peer_ip);
    // Three equal slices of `count` routes:
    //   [0..count)           refused, later denied by policy reload
    //   [count..2*count)     refused, stays permitted (re-announced + re-refused)
    //   [2*count..3*count)   accepted, stays permitted
    let mut routes = Vec::with_capacity(count as usize * 3);
    let mut rejected = Vec::with_capacity(count as usize * 2);
    for i in 0..(count * 3) {
        let mut route = vpn_route_at(source, i);
        if i < count {
            AttrSet::edit(&mut route.attributes, |attrs| {
                attrs.push(PathAttribute::Communities(vec![denied_community]));
            });
        }
        if i < count * 2 {
            rejected.push(ExactExportKey::Vpn(route.key()));
        }
        routes.push(route);
    }
    let (mut manager, _dummy, mut out_rx) = setup_refusal_manager(
        source,
        peer_ip,
        vec![(Afi::Ipv4, Safi::MplsVpn)],
        rejected,
        private,
        16,
        vec![],
    );
    assert_eq!(manager.vpn_grouped_member_of(peer).is_some(), !private);
    manager.handle_update(RibUpdate::VpnRoutesReceived {
        peer: peer_v4(source),
        session_id: 0,
        announced: routes,
        withdrawn: vec![],
    });
    while out_rx.try_recv().is_ok() {}
    assert_eq!(manager.peer_unexportable[&peer].len(), count as usize * 2);

    let before = crate::manager::slice_timing::checkpoint_count();
    let (reply, _done) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPolicy {
        peer,
        expected_registration: None,
        export_policy: Some(deny_tagged),
        reply,
    });
    while out_rx.try_recv().is_ok() {}
    manager.resync_dirty_peers(true);
    while out_rx.try_recv().is_ok() {}
    let work = crate::manager::slice_timing::checkpoint_count() - before;
    assert_eq!(manager.peer_unexportable[&peer].len(), count as usize);
    work
}

/// One changed VPN or labeled route must do flat work whether the peer holds
/// 100 or 10,000 refused keys, and a full resync must scale linearly.
#[tokio::test]
async fn vpn_and_labeled_refusal_retirement_work_is_flat_and_resync_linear() {
    for (labeled, private) in [(false, true), (false, false), (true, true)] {
        let small = single_change_refusal_work(100, labeled, private);
        let large = single_change_refusal_work(10_000, labeled, private);
        assert_eq!(
            large, small,
            "labeled={labeled} private={private}: single-route work grew with refused keys ({small} -> {large})"
        );
    }
    for private in [true, false] {
        let small = vpn_resync_refusal_work(100, private);
        let large = vpn_resync_refusal_work(1_000, private);
        assert!(
            large <= small * 12,
            "private={private}: resync work grew super-linearly from 100 to 1000 ({small} -> {large})"
        );
    }
}

/// Both paths of an Add-Path client are refused. When policy stops the second,
/// its refusal ends and the first, which is still offered, stays.
#[tokio::test]
async fn an_add_path_refusal_ends_with_its_own_path() {
    use rustbgpd_policy::{CommunityMatch, Policy, PolicyAction, PolicyChain};

    const DENIED: u32 = 0xFDE8_029A;
    let mut deny = super::update_groups::deny_statement(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0));
    deny.prefix = None;
    deny.match_community = vec![CommunityMatch::Standard { value: DENIED }];
    let policy = PolicyChain::new(vec![Policy {
        entries: vec![deny],
        default_action: PolicyAction::Permit,
    }]);
    let first = Ipv4Addr::new(192, 0, 2, 10);
    let second = Ipv4Addr::new(192, 0, 2, 11);
    let peer_ip = Ipv4Addr::new(10, 0, 1, 5);
    for labeled in [false, true] {
        let key = |path_id| {
            if labeled {
                let mut key = make_labeled_rib_route(first, 0, 200, 100).key();
                key.path_id = path_id;
                ExactExportKey::Labeled(key)
            } else {
                let mut key = make_vpn_rib_route(first, 0, 100, 100).key();
                key.path_id = path_id;
                ExactExportKey::Vpn(key)
            }
        };
        let family = if labeled {
            (Afi::Ipv4, Safi::LabeledUnicast)
        } else {
            (Afi::Ipv4, Safi::MplsVpn)
        };
        let (mut manager, _dummy, mut out_rx) = setup_refusal_manager(
            first,
            peer_ip,
            vec![family],
            [key(1), key(2)],
            true,
            16,
            vec![(family, 2)],
        );
        manager.handle_update(registering_peer_up(peer_v4(second), 0));
        manager.handle_update(RibUpdate::ReplacePeerExportPolicy {
            peer: peer_v4(peer_ip),
            expected_registration: None,
            export_policy: Some(policy.clone()),
            reply: oneshot::channel().0,
        });
        let mut announce = |source: Ipv4Addr, local_pref, communities: Vec<u32>| {
            let tag = |attributes: &mut Arc<AttrSet>| {
                AttrSet::edit(attributes, |attrs| {
                    attrs.push(PathAttribute::Communities(communities));
                });
            };
            manager.handle_update(if labeled {
                let mut route = make_labeled_rib_route(source, 0, 200, local_pref);
                tag(&mut route.attributes);
                RibUpdate::LabeledRoutesReceived {
                    peer: peer_v4(source),
                    session_id: 0,
                    announced: vec![route],
                    withdrawn: vec![],
                }
            } else {
                let mut route = make_vpn_rib_route(source, 0, 100, local_pref);
                tag(&mut route.attributes);
                RibUpdate::VpnRoutesReceived {
                    peer: peer_v4(source),
                    session_id: 0,
                    announced: vec![route],
                    withdrawn: vec![],
                }
            });
            while out_rx.try_recv().is_ok() {}
            manager.peer_unexportable[&peer_v4(peer_ip)].clone()
        };
        announce(first, 200, vec![]);
        assert_eq!(
            announce(second, 100, vec![]),
            HashSet::from([key(1), key(2)])
        );
        assert_eq!(announce(second, 100, vec![DENIED]), HashSet::from([key(1)]));
    }
}

/// A client that is behind leaves its update group with a withdrawal to come
/// for a route it was refused. The refusal outlives the private client's
/// staging of that route, so the client gets no withdrawal of a route it never
/// had, and ends with the resync.
#[tokio::test]
async fn a_refusal_outlives_staging_until_the_owed_withdrawal_is_dropped() {
    let source = Ipv4Addr::new(192, 0, 2, 10);
    let peer_ip = Ipv4Addr::new(10, 0, 1, 6);
    let peer = peer_v4(peer_ip);
    let refused = vpn_route_at(source, 0);
    let key = ExactExportKey::Vpn(refused.key());
    let vpn = vec![(Afi::Ipv4, Safi::MplsVpn)];
    let (mut manager, _dummy, mut out_rx) =
        setup_refusal_manager(source, peer_ip, vpn, [key.clone()], false, 1, vec![]);
    assert!(manager.vpn_grouped_member_of(peer).is_some());
    // No room for a record of what the client has.
    manager.pending_group_admitted.set_test_daemon_limit(0);
    let suppressed = |med| {
        let mut route = refused.clone();
        AttrSet::edit(&mut route.attributes, |attrs| {
            attrs.push(PathAttribute::Communities(vec![0xFFFF_FF02]));
            attrs.push(PathAttribute::Med(med));
        });
        route
    };
    let announce = |manager: &mut RibManager, route: VpnRibRoute| {
        manager.handle_update(RibUpdate::VpnRoutesReceived {
            peer: peer_v4(source),
            session_id: 0,
            announced: vec![route],
            withdrawn: vec![],
        });
    };
    while out_rx.try_recv().is_ok() {}
    announce(&mut manager, refused.clone());
    // The first route fills the writer and the second leaves the client behind.
    announce(&mut manager, vpn_route_at(source, 1));
    announce(&mut manager, vpn_route_at(source, 2));
    assert!(manager.dirty_peers.contains(&peer));
    announce(&mut manager, suppressed(1));
    manager.handle_update(RibUpdate::PeerSlowState {
        peer,
        session_id: 1,
        slow: true,
    });
    assert!(manager.vpn_grouped_member_of(peer).is_none());
    assert!(
        manager.pending_extra_withdraws[&peer]
            .vpn
            .contains(&refused.nlri.key())
    );

    announce(&mut manager, suppressed(2));
    assert!(manager.peer_unexportable[&peer].contains(&key));
    while out_rx.try_recv().is_ok() {}
    manager.resync_dirty_peers(true);
    let resync = delivered(out_rx.try_recv().expect("resync"));
    assert_eq!(resync.vpn_announce.len(), 2);
    assert_eq!(resync.vpn_withdraw, []);
    assert!(!manager.peer_unexportable.contains_key(&peer));
}

/// A high path ID that another client was refused adds no work for a client
/// with one VPN path and unicast Add-Path without a limit, nor for a client
/// with VPN Add-Path without a limit.
#[tokio::test]
async fn a_high_path_id_elsewhere_adds_no_vpn_refusal_lookups() {
    for (family, held) in [(Safi::Unicast, 1_000), (Safi::MplsVpn, 1)] {
        let (low, high) = refusal_work_beside_a_high_path_id((Afi::Ipv4, family), held);
        assert_eq!(high, low, "{family:?}");
    }
}

/// The checkpoints of one changed VPN route for a client that has `held`
/// refused routes and Add-Path without a limit for `add_path`, before and
/// after another client is refused a path ID of 5,000.
fn refusal_work_beside_a_high_path_id(add_path: (Afi, Safi), held: u32) -> (usize, usize) {
    let source = Ipv4Addr::new(192, 0, 2, 10);
    let peer_ip = Ipv4Addr::new(10, 0, 1, 7);
    let unicast = (Afi::Ipv4, Safi::Unicast);
    let vpn = (Afi::Ipv4, Safi::MplsVpn);
    let (mut manager, _dummy, mut out_rx) = setup_refusal_manager(
        source,
        peer_ip,
        vec![unicast, vpn],
        [],
        true,
        16,
        vec![(add_path, u32::MAX)],
    );
    let mut announce = |manager: &mut RibManager, route: VpnRibRoute| {
        let before = crate::manager::slice_timing::checkpoint_count();
        manager.handle_update(RibUpdate::VpnRoutesReceived {
            peer: peer_v4(source),
            session_id: 0,
            announced: vec![route],
            withdrawn: vec![],
        });
        while out_rx.try_recv().is_ok() {}
        crate::manager::slice_timing::checkpoint_count() - before
    };
    let refuse = |manager: &mut RibManager, client, index, path_id| {
        let mut key = vpn_route_at(source, index).key();
        key.path_id = path_id;
        manager.set_exact_export_rejection(peer_v4(client), ExactExportKey::Vpn(key), true);
    };
    for index in 0..held {
        refuse(&mut manager, peer_ip, 10 + index, 0);
    }
    announce(&mut manager, vpn_route_at(source, 0));
    let low = announce(&mut manager, vpn_route_at(source, 1));
    refuse(&mut manager, Ipv4Addr::new(10, 0, 1, 99), 9, 5_000);
    (low, announce(&mut manager, vpn_route_at(source, 2)))
}

/// A refused route of a grouped client stops while the client is behind. A
/// route refresh of its family ends the refusal, and a new refusal counts.
#[tokio::test]
async fn a_grouped_vpn_refresh_ends_a_stopped_refusal() {
    let source = Ipv4Addr::new(192, 0, 2, 10);
    let peer_ip = Ipv4Addr::new(10, 0, 1, 9);
    let peer = peer_v4(peer_ip);
    let vpn = (Afi::Ipv4, Safi::MplsVpn);
    let refused = vpn_route_at(source, 0);
    let key = ExactExportKey::Vpn(refused.key());
    let (mut manager, _dummy, mut out_rx) =
        setup_refusal_manager(source, peer_ip, vec![vpn], [key.clone()], false, 1, vec![]);
    assert!(manager.vpn_grouped_member_of(peer).is_some());
    let mut suppressed = refused.clone();
    AttrSet::edit(&mut suppressed.attributes, |attrs| {
        attrs.push(PathAttribute::Communities(vec![0xFFFF_FF02]));
    });
    let announce = |manager: &mut RibManager, route: VpnRibRoute| {
        manager.handle_update(RibUpdate::VpnRoutesReceived {
            peer: peer_v4(source),
            session_id: 0,
            announced: vec![route],
            withdrawn: vec![],
        });
    };
    let refresh = |manager: &mut RibManager| {
        manager.handle_update(RibUpdate::RouteRefreshRequest {
            peer,
            session_id: 1,
            afi: vpn.0,
            safi: vpn.1,
            queued: Arc::default(),
        });
    };
    while out_rx.try_recv().is_ok() {}
    announce(&mut manager, refused.clone());
    announce(&mut manager, vpn_route_at(source, 1));
    announce(&mut manager, vpn_route_at(source, 2));
    announce(&mut manager, suppressed);
    assert!(manager.dirty_peers.contains(&peer));
    refresh(&mut manager);
    assert!(
        manager.peer_unexportable[&peer].contains(&key),
        "full writer"
    );

    let mut other_family = refused.key();
    other_family.nlri_key.prefix = VpnPrefix::v6("2001:db8::".parse().unwrap(), 32).unwrap();
    let other_family = ExactExportKey::Vpn(other_family);
    manager.set_exact_export_rejection(peer, other_family.clone(), true);
    while out_rx.try_recv().is_ok() {}
    refresh(&mut manager);
    assert_eq!(delivered(out_rx.try_recv().unwrap()).vpn_announce.len(), 2);
    assert_eq!(
        manager.peer_unexportable[&peer],
        HashSet::from([other_family])
    );

    let before = message_too_long_rejections(&manager, peer, "l3vpn_ipv4_unicast");
    while out_rx.try_recv().is_ok() {}
    manager.resync_dirty_peers(true);
    while out_rx.try_recv().is_ok() {}
    announce(&mut manager, refused);
    assert!(manager.peer_unexportable[&peer].contains(&key));
    let after = message_too_long_rejections(&manager, peer, "l3vpn_ipv4_unicast");
    assert!((after - before - 1.0).abs() < f64::EPSILON);
}

/// A refusal of a route that policy stopped stays until an update that says so
/// is sent: not while the writer is full, nor when the built resync is turned
/// down. A route refresh ends it as well.
#[tokio::test]
async fn a_stopped_refusal_stays_until_the_update_is_sent() {
    use rustbgpd_policy::{CommunityMatch, Policy, PolicyAction, PolicyChain};

    const DENIED: u32 = 0xFDE8_029A;
    let mut deny = super::update_groups::deny_statement(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0));
    deny.prefix = None;
    deny.match_community = vec![CommunityMatch::Standard { value: DENIED }];
    let policy = PolicyChain::new(vec![Policy {
        entries: vec![deny],
        default_action: PolicyAction::Permit,
    }]);
    let source = Ipv4Addr::new(192, 0, 2, 10);
    let peer_ip = Ipv4Addr::new(10, 0, 1, 8);
    let peer = peer_v4(peer_ip);
    let vpn = (Afi::Ipv4, Safi::MplsVpn);
    let mut refused = vpn_route_at(source, 0);
    AttrSet::edit(&mut refused.attributes, |attrs| {
        attrs.push(PathAttribute::Communities(vec![DENIED]));
    });
    let key = ExactExportKey::Vpn(refused.key());
    let (mut manager, _dummy, mut out_rx) =
        setup_refusal_manager(source, peer_ip, vec![vpn], [key.clone()], true, 1, vec![]);
    while out_rx.try_recv().is_ok() {}
    let marked = |manager: &RibManager| {
        (manager.peer_unexportable.get(&peer)).is_some_and(|keys| keys.contains(&key))
    };
    // The second route finds the writer full.
    for route in [refused, vpn_route_at(source, 1), vpn_route_at(source, 2)] {
        manager.handle_update(RibUpdate::VpnRoutesReceived {
            peer: peer_v4(source),
            session_id: 0,
            announced: vec![route],
            withdrawn: vec![],
        });
    }
    manager.handle_update(RibUpdate::ReplacePeerExportPolicy {
        peer,
        expected_registration: None,
        export_policy: Some(policy),
        reply: oneshot::channel().0,
    });
    assert!(manager.dirty_peers.contains(&peer));
    assert!(marked(&manager), "full writer");

    while out_rx.try_recv().is_ok() {}
    let encoder = manager.peer_export_encoders.remove(&peer).unwrap();
    manager.resync_dirty_peers(true);
    assert!(out_rx.try_recv().is_err());
    assert!(marked(&manager), "resync turned down");

    manager.peer_export_encoders.insert(peer, encoder);
    manager.resync_dirty_peers(true);
    assert_eq!(delivered(out_rx.try_recv().unwrap()).vpn_announce.len(), 2);
    assert!(!marked(&manager), "resync sent");

    while out_rx.try_recv().is_ok() {}
    manager.set_exact_export_rejection(peer, key.clone(), true);
    manager.handle_update(RibUpdate::RouteRefreshRequest {
        peer,
        session_id: 1,
        afi: vpn.0,
        safi: vpn.1,
        queued: Arc::default(),
    });
    assert_eq!(delivered(out_rx.try_recv().unwrap()).vpn_announce.len(), 2);
    assert!(!marked(&manager), "refresh sent");
}

/// A refused VPN route is replaced by one whose `SRv6` service cannot be used.
/// The refusal ends, also for a client that was behind and has caught up.
#[tokio::test]
async fn a_refusal_of_an_unusable_private_vpn_route_ends_after_a_resync() {
    let source = Ipv4Addr::new(192, 0, 2, 10);
    let peer_ip = Ipv4Addr::new(10, 0, 1, 1);
    let peer = peer_v4(peer_ip);
    for behind in [false, true] {
        let route = make_vpn_rib_route(source, 0, 100, 100);
        let key = ExactExportKey::Vpn(route.key());
        let (mut manager, _dummy, mut out_rx) = setup_refusal_manager(
            source,
            peer_ip,
            vec![(Afi::Ipv4, Safi::MplsVpn)],
            [key.clone()],
            true,
            16,
            vec![],
        );
        let receive = |manager: &mut RibManager, route| {
            manager.handle_update(RibUpdate::VpnRoutesReceived {
                peer: peer_v4(source),
                session_id: 0,
                announced: vec![route],
                withdrawn: vec![],
            });
        };
        receive(&mut manager, route.clone());
        while out_rx.try_recv().is_ok() {}
        assert!(manager.peer_unexportable[&peer].contains(&key));

        if behind {
            // One unread row uses up the client's credit.
            manager.outbound_row_credit_override = Some(1);
            receive(&mut manager, make_vpn_rib_route(source, 1, 100, 100));
            manager.mark_outbound_dirty(peer);
        }
        let mut unusable = route;
        AttrSet::edit(&mut unusable.attributes, |attributes| {
            attributes.push(crate::srv6::tests::unusable_service());
        });
        assert!(!crate::srv6::vpn_eligible(&unusable));
        receive(&mut manager, unusable);
        while out_rx.try_recv().is_ok() {}
        super::drain_resync_ticks(&mut manager);
        assert!(!manager.dirty_peers.contains(&peer));
        assert_eq!(
            manager.peer_unexportable.get(&peer),
            None,
            "behind {behind}"
        );
    }
}

/// One source can have many paths of a prefix that no client can be offered.
/// The check for a route that is left has a checkpoint for each of them.
#[test]
fn the_check_for_a_live_route_has_a_checkpoint_for_each_path() {
    let source = Ipv4Addr::new(198, 51, 100, 1);
    let peer = peer_v4(source);
    let checkpoints = |paths: u32| {
        let prefix = Ipv4Prefix::new(Ipv4Addr::new(10, 0, 1, 0), 24);
        let mut rib = AdjRibIn::new(peer);
        let mut unicast = make_route(prefix, source);
        let mut vpn = make_vpn_rib_route(source, 1, 100, 100);
        for attributes in [&mut unicast.attributes, &mut vpn.attributes] {
            AttrSet::edit(attributes, |attributes| {
                attributes.push(crate::srv6::tests::unusable_service());
            });
        }
        for path_id in 1..=paths {
            unicast.path_id = path_id;
            vpn.path_id = path_id;
            rib.insert(unicast.clone());
            rib.insert_vpn(vpn.clone());
        }
        let mut manager = test_manager();
        manager.ribs.insert(peer, rib);
        manager.register_unicast_announcer(peer, Prefix::V4(prefix));
        let keys = [
            ExactExportKey::Unicast(Prefix::V4(prefix), 0),
            ExactExportKey::Vpn(vpn.key()),
        ];
        keys.map(|key| {
            let mut passed = 0;
            assert!(!manager.exact_export_nlri_is_live(&key, &mut || passed += 1));
            passed
        })
    };
    assert_eq!(checkpoints(8), [9, 9]);
    assert_eq!(checkpoints(32), [33, 33]);
}

/// An `advertise_policy` that reads the AS-path string gates a single-best
/// peer's response through the live staging context: while the definition is
/// pending, a matching route stays withheld.
#[test]
fn single_best_conditional_advertise_policy_reads_the_as_path() {
    use crate::{ConditionalAdvertiseIf, ConditionalAdvertisement, ConditionalAdvertisementSet};
    use rustbgpd_policy::rpol::RpolFile;
    use rustbgpd_policy::sets::{PrefixSetEntry, SetStore};

    let compiled = RpolFile::parse(
        r#"policy viapath { term t { if route.as-path matches "65200$" { accept } } term rest { reject } }"#,
    )
    .unwrap()
    .compile_policy("viapath", &[], &mut SetStore::new())
    .unwrap();
    let advertise_policy =
        rustbgpd_policy::PolicyChain::from_named(vec![rustbgpd_policy::NamedPolicy::from_rpol(
            "viapath".to_string(),
            Arc::new(compiled),
        )]);
    let controlled = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let condition = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 1), 32));
    let definition = ConditionalAdvertisement {
        name: Arc::from("conditional"),
        advertise_policy,
        advertise_if: ConditionalAdvertiseIf::Present,
        condition_prefixes: vec![PrefixSetEntry::exact(condition)],
        condition_policy: None,
        settle_time: Duration::from_secs(5),
        retiring: false,
    };
    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let set = ConditionalAdvertisementSet {
        definitions: vec![definition],
        attachments: [(target.addr().into(), vec![Arc::from("conditional")])]
            .into_iter()
            .collect(),
    };
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_conditional_advertisements(set);

    let source = Ipv4Addr::new(198, 51, 100, 2);
    manager.handle_update(registering_peer_up(peer_v4(source), 0));
    manager.handle_update(super::lifecycle::test_routes_received(
        peer_v4(source),
        vec![make_route_with_as_path(controlled, source, vec![65200])],
    ));
    drain_route_chunks(&mut manager);

    let (out, mut out_rx) = mpsc::channel(8);
    let mut up = super::lifecycle::test_peer_up(target, 0, out);
    if let RibUpdate::PeerUp {
        sendable_families, ..
    } = &mut up
    {
        *sendable_families = ipv4_sendable();
    }
    manager.handle_update(up);
    drain_route_chunks(&mut manager);

    assert!(
        manager.adj_ribs_out.get(&target).is_none_or(|rib| rib
            .iter()
            .all(|route| route.prefix != Prefix::V4(controlled))),
        "pending conditional gate must withhold the AS-path-matched route"
    );
    while let Ok(update) = out_rx.try_recv() {
        assert!(
            update
                .announce
                .iter()
                .all(|route| route.prefix != Prefix::V4(controlled)),
            "pending conditional gate announced the AS-path-matched route"
        );
    }
}

/// `exact_exportable` probes the route after route-server control egress:
/// the announcing ASN prepended and the control community scrubbed.
#[test]
fn exact_exportable_probes_the_route_server_control_egress_form() {
    use rustbgpd_wire::{AsPathSegment, LargeCommunity};

    struct RequiresEgress;

    impl ExactExportSnapshot for RequiresEgress {
        fn owner_id(&self) -> u64 {
            1
        }

        fn generation(&self) -> u64 {
            1
        }

        fn probe_announcement(
            &self,
            candidate: ExactExportCandidate<'_>,
        ) -> Result<ExactExportResult, ExactExportError> {
            let ExactExportCandidate::Unicast { route, .. } = candidate else {
                panic!("unicast candidate");
            };
            let asns: Vec<u32> = route
                .as_path()
                .map(|path| {
                    path.segments
                        .iter()
                        .flat_map(|segment| match segment {
                            AsPathSegment::AsSequence(asns) | AsPathSegment::AsSet(asns) => {
                                asns.iter().copied()
                            }
                        })
                        .collect()
                })
                .unwrap_or_default();
            if matches!(asns.as_slice(), [65100, 65100, 65100, 64510])
                && route.large_communities().is_empty()
            {
                Ok(ExactExportResult {
                    encoded_len: 64,
                    max_len: 4096,
                    generation: 1,
                })
            } else {
                Err(ExactExportError::new(
                    ExactExportErrorCode::MessageTooLong,
                    "route was probed before route-server control egress",
                ))
            }
        }

        fn as_any(&self) -> &dyn Any {
            self
        }
    }

    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let mut route =
        make_route_with_as_path(prefix, Ipv4Addr::new(198, 51, 100, 1), vec![65100, 64510]);
    AttrSet::edit(&mut route.attributes, |attrs| {
        attrs.push(PathAttribute::LargeCommunities(vec![LargeCommunity::new(
            65000, 102, 65001,
        )]));
    });
    let modified = route.clone();
    assert!(crate::manager::distribution::exact_exportable(
        Some(&RequiresEgress),
        &route,
        &modified,
        Some((65000, 65001)),
        None,
    ));
    assert!(!crate::manager::distribution::exact_exportable(
        Some(&RequiresEgress),
        &route,
        &modified,
        None,
        None,
    ));
}

/// Export explain checks the Add-Path send ceiling of the requested family:
/// labeled unicast must not consult the `VPNv4` limit, or the reverse.
#[test]
fn vpn_and_labeled_add_path_explain_checks_its_own_family() {
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let (out, _out_rx) = mpsc::channel(8);
    let mut up = registration_with_sender(target, 0, out);
    if let RibUpdate::PeerUp {
        sendable_families,
        add_path_send_families,
        ..
    } = &mut up
    {
        *sendable_families = [vpn_sendable(), labeled_sendable()].concat();
        *add_path_send_families = add_path_limits(labeled_sendable(), 1);
    }
    manager.handle_update(up);

    let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 7, 0), 24));
    let rd = make_vpn_rib_route(Ipv4Addr::new(198, 51, 100, 1), 7, 100, 100)
        .nlri
        .route_distinguisher;

    let (reply, mut response) = oneshot::channel();
    manager.handle_explain_advertised_route(target, prefix, Some(rd), false, None, reply);
    let vpn = response.try_recv().unwrap();
    assert!(
        vpn.is_ok(),
        "Vpn explain must not apply the labeled Add-Path limit: {vpn:?}"
    );

    let (reply, mut response) = oneshot::channel();
    manager.handle_explain_advertised_route(target, prefix, None, true, None, reply);
    let labeled = response.try_recv().unwrap();
    assert!(
        matches!(
            labeled,
            Err(crate::update::ExplainAdvertisedRouteError::FailedPrecondition(ref reason))
                if reason.contains("Add-Path")
        ),
        "labeled explain must apply its own Add-Path limit: {labeled:?}"
    );
}

/// A grouped VPN member that retains its initial admission is explainable
/// only while its admitted baseline exists.
#[test]
fn vpn_grouped_explain_requires_an_admitted_baseline_when_retained() {
    let mut manager = test_manager();
    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let _out = sync_peer_up(&mut manager, peer, (Afi::Ipv4, Safi::MplsVpn), None, false);
    assert!(manager.vpn_grouped_member_of(peer).is_some());

    let session_id = manager.outbound_session_ids[&peer];
    manager
        .newest_live_session_mut(peer, session_id)
        .expect("live session")
        .selection_initial_pending = true;
    assert!(manager.retain_initial_group_admitted(peer));

    let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 41, 0), 24));
    let rd = make_vpn_rib_route(Ipv4Addr::new(198, 51, 100, 41), 41, 100, 100)
        .nlri
        .route_distinguisher;
    let explain = |manager: &mut RibManager| {
        let (reply, mut response) = oneshot::channel();
        manager.handle_explain_advertised_route(peer, prefix, Some(rd), false, None, reply);
        response.try_recv().expect("synchronous reply")
    };

    manager
        .pending_group_admitted
        .insert_empty(peer)
        .expect("empty baseline");
    assert!(manager.initial_group_admitted(peer).is_some());
    assert!(
        explain(&mut manager).is_ok(),
        "an admitted VPN baseline must answer export explain"
    );

    manager.release_group_admitted_keys(peer);
    assert!(manager.retain_initial_group_admitted(peer));
    assert!(manager.initial_group_admitted(peer).is_none());
    let refused = explain(&mut manager);
    assert!(
        matches!(
            refused,
            Err(crate::update::ExplainAdvertisedRouteError::FailedPrecondition(ref reason))
                if reason.contains("resynchronizing")
        ),
        "retained grouped VPN admission without a baseline must refuse: {refused:?}"
    );
}
