//! SIGHUP reload and config-persistence bridge support.
//!
//! This module owns the runtime config reload pipeline that used to live in
//! `main.rs`: gRPC config-event persistence, restart-required field pinning,
//! and ordered peer-manager reconciliation.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use rustbgpd_api::owner_publication::{
    OWNER_PUBLICATION_TIMEOUT, dispatch_configured_owner_publication,
};
use rustbgpd_api::peer_types::{
    CatalogMutationError, ConfigEvent, ConfigPersistAck, ConfigPersistError, FibTableSnapshot,
    HonorKnobPartial, OwnedCatalogMutation, OwnedCatalogMutationOutcome, OwnedHotUpdatePeerOutcome,
    PeerManagerCommand, PeerManagerNeighborConfig, PeerReconcileAuthority, PeerReconcileEffect,
};
use rustbgpd_api::peer_types::{
    ConfigPersistCommitOutcome, ConfiguredOwnerPublicationOperation,
    ConfiguredOwnerPublicationReceipt,
};
use rustbgpd_api::peer_types::{HonorPolicyRow, HonorPolicyRows, RemoteAsnMode, SequentialHonor};
use tokio::sync::{mpsc, oneshot, watch};
use tracing::{error, info, warn};

use rustbgpd_api::gnmi_dialout::DialoutTarget;
use rustbgpd_api::runtime_config_settlement::{
    OwnedRuntimeConfigOperation, OwnedRuntimeConfigOutcome, RuntimeConfigFenceReason,
    RuntimeConfigSettlementPhase,
};
use rustbgpd_transport::listener::ReloadDispatch;
use rustbgpd_transport::{
    TcpAoKeyring, TcpAoListenerGeneration, TcpAoListenerHandle, TcpAoListenerKey,
    TcpAoListenerOwnerKind, TcpAoRotationGeneration, TcpAoRotationOperation, TcpAoRotationPhase,
    TcpAoRotationStatus,
};

use crate::config::{
    self, AcceptedConfigSnapshot, Config, copy_evpn_runtime_fields,
    pin_unreconciled_daemon_runtime_fields,
};
use crate::config_persister::ConfigMutation;
use crate::config_transaction_control::{changed_dynamic_groups, send_bounce_dynamic_range_peers};
use crate::evpn_runtime_converger::{
    EVPN_REPAIR_NEEDS_RESTART, EvpnRuntimeReloadApply, EvpnRuntimeReloadTerminal,
    EvpnRuntimeRepairNeed,
};
use crate::fib_runtime::{FibRuntimeCommand, OwnedFibReplaceOutcome};
use crate::peer_manager::{InternalCommand, ReloadGenerationOutcome};
use crate::policy_admin::{
    self, CatalogKind, apply_config_event, apply_config_events, catalog_config_error,
    precheck_catalog_delete,
};

#[cfg(debug_assertions)]
fn sighup_ack_fault(point: &str) -> bool {
    std::env::var("RUSTBGPD_TEST_SIGHUP_ACK_LOSS").is_ok_and(|value| value == point)
}

#[cfg(not(debug_assertions))]
fn sighup_ack_fault(_point: &str) -> bool {
    false
}

/// Monotonic identity for one outbound prefix-limit transaction. Activation
/// is idempotent by it, so a retry cannot apply two recovery transitions.
pub(crate) fn next_outbound_prefix_limit_txn() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

async fn dispatch_rib_step<T, E>(
    rib_tx: &mpsc::Sender<rustbgpd_rib::RibUpdate>,
    build: impl FnOnce(oneshot::Sender<Result<T, E>>) -> rustbgpd_rib::RibUpdate,
) -> ReloadDispatch<Result<T, E>, String> {
    let (reply_tx, reply_rx) = oneshot::channel();
    let permit = match rib_tx.reserve().await {
        Ok(permit) => permit,
        Err(error) => return ReloadDispatch::NotAccepted(error.to_string()),
    };
    permit.send(build(reply_tx));
    match reply_rx.await {
        Ok(result) => ReloadDispatch::Replied(result),
        Err(_) => ReloadDispatch::AcknowledgementLost,
    }
}

async fn dispatch_rib_mutation_step<T, E>(
    rib_tx: &mpsc::Sender<rustbgpd_rib::RibUpdate>,
    progress: &SighupMutationProgress<'_>,
    build: impl FnOnce(oneshot::Sender<Result<T, E>>) -> rustbgpd_rib::RibUpdate,
) -> ReloadDispatch<Result<T, E>, String> {
    let (reply_tx, reply_rx) = oneshot::channel();
    let permit = match rib_tx.reserve().await {
        Ok(permit) => permit,
        Err(error) => return ReloadDispatch::NotAccepted(error.to_string()),
    };
    progress.begin_mutation();
    permit.send(build(reply_tx));
    match reply_rx.await {
        Ok(result) => ReloadDispatch::Replied(result),
        Err(_) => ReloadDispatch::AcknowledgementLost,
    }
}

/// Preflight `config`'s outbound prefix maxima across every live peer and
/// hold them as an inactive prepared transaction (ADR-0113).
///
/// Nothing is applied: the running maxima, admission state, Adj-RIB-Out, and
/// wire state are untouched whether this succeeds or not. Failure names every
/// peer, family, current usage, and requested maximum that blocks the edit.
pub(crate) async fn prepare_outbound_prefix_limits(
    rib_tx: &mpsc::Sender<rustbgpd_rib::RibUpdate>,
    txn: u64,
    config: &Config,
) -> Result<(), String> {
    match dispatch_rib_step(rib_tx, |reply| {
        rustbgpd_rib::RibUpdate::PrepareOutboundPrefixLimits {
            txn,
            config: config.outbound_prefix_limits(),
            reply,
        }
    })
    .await
    {
        ReloadDispatch::Replied(Ok(())) => Ok(()),
        ReloadDispatch::Replied(Err(violations)) => Err(format!(
            "outbound prefix limit rejected: {}",
            violations
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("; ")
        )),
        ReloadDispatch::NotAccepted(_) => Err("RIB manager unavailable".to_string()),
        ReloadDispatch::AcknowledgementLost => {
            Err("RIB manager dropped the outbound prefix-limit preflight".to_string())
        }
    }
}

async fn dispatch_limit_finish(
    rib_tx: &mpsc::Sender<rustbgpd_rib::RibUpdate>,
    txn: u64,
    activate: bool,
) -> ReloadDispatch<Result<(), String>, String> {
    dispatch_rib_step(rib_tx, |reply| {
        rustbgpd_rib::RibUpdate::ApplyOutboundPrefixLimits {
            txn,
            activate,
            reply,
        }
    })
    .await
}

/// Hold the tighter of the running and the prepared maxima until
/// [`finish_outbound_prefix_limits`]. `Err(None)` is a lost acknowledgement.
pub(crate) async fn stage_outbound_prefix_limits(
    rib_tx: &mpsc::Sender<rustbgpd_rib::RibUpdate>,
    txn: u64,
) -> Result<(), Option<String>> {
    match dispatch_rib_step(rib_tx, |reply| {
        rustbgpd_rib::RibUpdate::StageOutboundPrefixLimits { txn, reply }
    })
    .await
    {
        ReloadDispatch::Replied(result) => result.map_err(Some),
        ReloadDispatch::NotAccepted(_) => Err(Some("RIB manager unavailable".to_string())),
        ReloadDispatch::AcknowledgementLost => Err(None),
    }
}

/// Activate (or discard) a prepared outbound prefix-limit transaction.
pub(crate) async fn finish_outbound_prefix_limits(
    rib_tx: &mpsc::Sender<rustbgpd_rib::RibUpdate>,
    txn: u64,
    activate: bool,
) -> Result<(), String> {
    match dispatch_limit_finish(rib_tx, txn, activate).await {
        ReloadDispatch::NotAccepted(_) => Err("RIB manager unavailable".to_string()),
        ReloadDispatch::Replied(result) => result,
        ReloadDispatch::AcknowledgementLost => {
            Err("RIB manager dropped the outbound prefix-limit activation".to_string())
        }
    }
}

/// Preflight and activate `config`'s outbound prefix maxima as one
/// transaction.
///
/// Startup can activate directly. Generation reloads stage tightenings
/// before the peer walk, and persisted transactions wait for durability.
pub(crate) async fn apply_outbound_prefix_limits(
    rib_tx: &mpsc::Sender<rustbgpd_rib::RibUpdate>,
    config: &Config,
) -> Result<(), String> {
    let txn = next_outbound_prefix_limit_txn();
    match prepare_outbound_prefix_limits(rib_tx, txn, config).await {
        Ok(()) => finish_outbound_prefix_limits(rib_tx, txn, true).await,
        Err(error) => {
            let _ = finish_outbound_prefix_limits(rib_tx, txn, false).await;
            Err(error)
        }
    }
}

/// SIGHUP wrapper around [`apply_outbound_prefix_limits`]: skip the RIB
/// round-trips entirely when the desired maxima equal the live ones.
///
/// LAN-888: the preflight is two awaited sends through the RIB manager's
/// update channel, FIFO behind any in-flight redistribution backlog — on
/// repeat IRR-scale reloads in per-client-best mode that queue wait
/// dominated the whole SIGHUP→snapshot window (~78 s of a ~79 s reload).
/// The ADR-0113 check only ever rejects a *lowering* below current
/// advertised usage, so an unchanged limit set cannot be rejected and the
/// preflight is a no-op by construction; activation would re-install the
/// identical set. The common rpol-content-only reload therefore never
/// touches the RIB here.
#[cfg(test)]
pub(crate) async fn apply_outbound_prefix_limits_if_changed(
    rib_tx: &mpsc::Sender<rustbgpd_rib::RibUpdate>,
    live: &Config,
    desired: &Config,
) -> Result<(), String> {
    if live.outbound_prefix_limits() == desired.outbound_prefix_limits() {
        info!("outbound prefix maxima unchanged; skipping RIB preflight");
        return Ok(());
    }
    apply_outbound_prefix_limits(rib_tx, desired).await
}

fn honor_policy_rows(config: &Config) -> HonorPolicyRows {
    let mut rows = HonorPolicyRows::new();
    for peer in config.neighbors.all() {
        #[cfg(test)]
        scoped_honor::visit_source_row();
        let addr = (!peer.is_interface_only())
            .then(|| peer.address.parse().expect("validated neighbor address"));
        let statements = |rules: &[crate::config::PolicyStatementConfig]| {
            let iter = rules.iter();
            #[cfg(test)]
            let iter = iter.inspect(|_| scoped_honor::visit_source_statement());
            iter.map(policy_admin::config_statement_to_api).collect()
        };
        rows.insert(
            (addr, peer.interface.clone(), peer.vrf()),
            HonorPolicyRow {
                remote_asn: peer.remote_asn.resolve(config.global.asn),
                asn_mode: match peer.remote_asn {
                    crate::config::RemoteAsn::Asn(_) => RemoteAsnMode::Numeric,
                    crate::config::RemoteAsn::External => RemoteAsnMode::External,
                    crate::config::RemoteAsn::Internal => RemoteAsnMode::Internal,
                },
                peer_group: peer.peer_group.clone(),
                import_names: peer.import_policy_chain.clone(),
                export_names: peer.export_policy_chain.clone(),
                import: statements(&peer.import_policy),
                export: statements(&peer.export_policy),
            },
        );
    }
    rows
}

/// Build a `PeerManagerNeighborConfig` from transport config components.
pub(crate) fn build_peer_mgr_config(
    resolved: &config::ResolvedNeighbor,
) -> PeerManagerNeighborConfig {
    let tc = &resolved.transport_config;
    PeerManagerNeighborConfig {
        address: tc.remote_addr.ip(),
        interface: tc.peer_interface.clone(),
        vrf: tc.vrf.clone(),
        scope_id: tc.peer_scope_id,
        remote_asn: tc.peer.remote_asn,
        remote_asn_external: tc.peer.remote_asn_external,
        description: resolved.label.clone(),
        peer_group: resolved.peer_group.clone(),
        local_address: resolved.local_address,
        local_asn: resolved.local_asn,
        local_asn_mode: resolved.local_asn_mode,
        session_options: tc.session_options,
        admin_down: resolved.admin_down.clone(),
        restore_admin_enabled: None,
        restore_graceful_shutdown: false,
        restore_max_prefix_countdown: None,
        restore_deleted_incidents: None,
        hold_time: Some(tc.peer.hold_time),
        min_hold_time: tc.peer.min_hold_time,
        send_hold_time: Some(tc.peer.send_hold_time),
        max_prefixes: tc.max_prefixes,
        max_prefixes_ipv4: tc.max_prefixes_ipv4,
        max_prefixes_ipv6: tc.max_prefixes_ipv6,
        max_prefixes_received_ipv4: tc.max_prefixes_received_ipv4,
        max_prefixes_received_ipv6: tc.max_prefixes_received_ipv6,
        max_prefixes_family: tc.max_prefixes_family,
        max_prefix_action: tc.max_prefix_action,
        max_prefix_warning_percent: tc.max_prefix_warning_percent,
        max_prefix_restart_seconds: resolved.max_prefix_restart_seconds,
        md5_password: tc.md5_password.clone(),
        tcp_ao: tc.tcp_ao.clone(),
        tcp_mss: tc.tcp_mss,
        ttl_security_hops: tc.ttl_security_hops,
        families: tc.peer.families.clone(),
        required_families: tc.peer.required_families.clone(),
        graceful_restart: tc.peer.graceful_restart,
        gr_restart_time: tc.peer.gr_restart_time,
        gr_peer_restart_time_max: tc.gr_peer_restart_time_max,
        gr_stale_routes_time: tc.gr_stale_routes_time,
        llgr_stale_time: tc.llgr_stale_time,
        gr_restart_eligible: false,
        local_ipv6_nexthop: tc.local_ipv6_nexthop,
        route_reflector_client: tc.route_reflector_client,
        orr_vantage: tc.orr_vantage,
        route_server_client: tc.route_server_client,
        send_non_transitive_extended_communities: tc.send_non_transitive_extended_communities,
        per_client_best: tc.per_client_best,
        next_hop_ownership_strict_peer: tc.next_hop_ownership_strict_peer,
        slow_peer_threshold_pct: tc.slow_peer_threshold_pct,
        slow_peer_duration: tc.slow_peer_duration,
        slow_peer_isolation: tc.slow_peer_isolation,
        fast_external_failover: tc.fast_external_failover,
        interpret_rfc1997: tc.interpret_rfc1997,
        accept_origin_validation_state: tc.accept_origin_validation_state,
        retain_pre_policy: tc.retain_pre_policy,
        rs_control_communities: tc.rs_control_communities,
        remove_private_as: tc.remove_private_as,
        discard_path_attributes: tc.discard_path_attributes.clone(),
        add_path_receive: tc.peer.add_path_receive,
        add_path_send: tc.peer.add_path_send,
        add_path_send_max: tc.peer.add_path_send_max,
        paths_limit_receive_max: tc.peer.paths_limit_receive_max,
        local_role: tc.peer.local_role,
        strict_role: tc.peer.strict_role,
        prefix_orf_receive: tc.peer.prefix_orf_receive,
        disable_ipv4_unicast: tc.peer.disable_ipv4_unicast,
        link_local_next_hop: tc.peer.link_local_next_hop,
        import_policy: resolved.import_policy.clone(),
        export_policy: resolved.export_policy.clone(),
    }
}

/// One reconcile-step failure during a SIGHUP reload, surfaced in
/// the structured failure log when the new config is rejected.
#[derive(Clone, Debug)]
pub(crate) struct ReloadStepFailure {
    /// Which delta bucket the command came from
    /// (e.g., `"policy.set"`, `"peer_group.delete"`).
    pub(crate) bucket: &'static str,
    /// Identifier of the affected object (policy / peer-group / set name,
    /// or neighbor address). Empty for global-chain operations.
    pub(crate) target: String,
    /// Human-readable failure reason.
    pub(crate) error: ReloadStepError,
}

#[derive(Clone, Debug)]
pub(crate) enum ReloadStepError {
    NotAccepted(String),
    Rejected(String),
    /// The config file did not load.
    NotLoaded(crate::config::LoadFailure),
    AcknowledgementLost,
}

impl From<String> for ReloadStepError {
    fn from(error: String) -> Self {
        Self::Rejected(error)
    }
}

impl std::fmt::Display for ReloadStepError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotAccepted(error) | Self::Rejected(error) => formatter.write_str(error),
            Self::NotLoaded(failure) => formatter.write_str(&failure.text),
            Self::AcknowledgementLost => formatter.write_str("acknowledgement lost"),
        }
    }
}

#[derive(Clone)]
pub(crate) struct SighupReloadPlan {
    pub(crate) baseline_runtime: Config,
    pub(crate) desired: Arc<AcceptedConfigSnapshot>,
    /// Honor-knob steps an earlier SIGHUP left known-partial.
    pub(crate) honor_redrive: HonorRedrive,
    /// The RFC 4456 cluster id the daemon started with (the RIB's reflection
    /// mode), passed in like the live listener settings because the baseline
    /// is rebuilt from TOML and cannot carry it.
    pub(crate) running_cluster_id: Option<std::net::Ipv4Addr>,
}

const HONOR_GRACEFUL_SHUTDOWN_BUCKET: &str = "honor_graceful_shutdown.apply";
const HONOR_BLACKHOLE_BUCKET: &str = "honor_blackhole.apply";

/// Honor-knob steps that left EBGP peers behind. A sequential SIGHUP re-sends
/// each owed step with the unchanged knob value, and the peer manager
/// retargets only the peers still behind its snapshot. The SIGHUP lane carries
/// it from one settled reload into the next, including a coalesced follow-up.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct HonorRedrive {
    pub(crate) graceful_shutdown: bool,
    pub(crate) blackhole: bool,
}

impl HonorRedrive {
    /// The re-drive still owed after an acknowledged reload. Only a run of
    /// the step settles it: a step that ran is owed exactly when it named
    /// failures. A step that never ran keeps its prior debt, whether an
    /// earlier step stopped the reload or the reload took the generation
    /// route. A generation can settle `complete` while it skips a dynamic
    /// peer whose chains do not resolve, so its receipt does not prove the
    /// honor tail reached every peer; the next re-drive leaves settled peers
    /// untouched. A rejected or fenced reload has no runtime effect; keep the
    /// prior value.
    pub(crate) fn after(self, completion: &SighupCompletion, trace: &SighupReloadTrace) -> Self {
        let failures: &[ReloadStepFailure] = match completion {
            SighupCompletion::Complete => &[],
            SighupCompletion::KnownPartial { failures } => failures,
        };
        let owed = |bucket: &'static str, prior: bool| {
            if failures.iter().any(|failure| failure.bucket == bucket) {
                return true;
            }
            let ran = trace.applied.contains(&SighupEffect {
                bucket,
                target: "[global]".to_string(),
            });
            prior && !ran
        };
        Self {
            graceful_shutdown: owed(HONOR_GRACEFUL_SHUTDOWN_BUCKET, self.graceful_shutdown),
            blackhole: owed(HONOR_BLACKHOLE_BUCKET, self.blackhole),
        }
    }
}

/// One reload's typed effect ledger. The owner retains only a bounded projection
/// after settlement; this transient set records acknowledgements as they happen.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct SighupEffect {
    pub(crate) bucket: &'static str,
    pub(crate) target: String,
}

/// The applied receipt target that names a BMP collector switch still
/// running after its accepted configuration. The configuration is applied;
/// only the collector convergence is pending. The stored receipt keeps this
/// text, so it speaks of the moment it was written.
pub(crate) const BMP_SWITCH_PENDING_TARGET: &str =
    "BMP collector switch had not finished at this point; see bmp_switch_pending";

#[derive(Clone, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each independent finalizer effect is recorded only after its own snapshot or manager acknowledgement"
)]
pub(crate) struct SighupReloadTrace {
    pub(crate) route: Option<&'static str>,
    pub(crate) rejection_target: Option<String>,
    pub(crate) dynamic_replacement_pending: bool,
    pub(crate) dynamic_limit_snapshot_pending: bool,
    pub(crate) dialout_targets_pending: bool,
    pub(crate) bmp_pending: bool,
    pub(crate) srv6_effects_pending: Vec<SighupEffect>,
    pub(crate) explain_snapshot_pending: bool,
    pub(crate) reject_retention_snapshot_pending: bool,
    pub(crate) networks_snapshot_pending: bool,
    /// Schema paths observed on this attempt, without values or row indices.
    pub(crate) pending_restart_required_fields: BTreeSet<String>,
    /// Held BFD profiles whose last configured user this reload detaches.
    /// Their next-reload advice is recorded only once the runtime settles.
    pub(crate) bfd_reload_again: config::BfdProfileUsers,
    pub(crate) planned: BTreeSet<SighupEffect>,
    pub(crate) applied: BTreeSet<SighupEffect>,
}

/// Named `SRv6` VPN-edge effects for the reload receipt. Rows compare by name;
/// reordering a section is not a change.
fn srv6_reload_effects(current: &Config, new: &Config) -> Vec<(&'static str, String)> {
    use std::collections::BTreeMap;
    let mut effects = Vec::new();
    let old_vrfs: BTreeMap<&str, &config::VrfConfig> = current
        .vrfs
        .iter()
        .map(|vrf| (vrf.name.as_str(), vrf))
        .collect();
    let new_vrfs: BTreeMap<&str, &config::VrfConfig> = new
        .vrfs
        .iter()
        .map(|vrf| (vrf.name.as_str(), vrf))
        .collect();
    for (name, vrf) in &new_vrfs {
        match old_vrfs.get(name) {
            None => effects.push(("vrf.add", (*name).to_string())),
            Some(old) if *old != *vrf => effects.push(("vrf.change", (*name).to_string())),
            Some(_) => {}
        }
    }
    for name in old_vrfs.keys().filter(|name| !new_vrfs.contains_key(*name)) {
        effects.push(("vrf.delete", (*name).to_string()));
    }
    let old_locators: BTreeMap<&str, &config::Srv6LocatorConfig> = current
        .srv6_locators
        .iter()
        .map(|locator| (locator.name.as_str(), locator))
        .collect();
    let new_locators: BTreeMap<&str, &config::Srv6LocatorConfig> = new
        .srv6_locators
        .iter()
        .map(|locator| (locator.name.as_str(), locator))
        .collect();
    for (name, locator) in &new_locators {
        match old_locators.get(name) {
            None => effects.push(("srv6_locator.add", (*name).to_string())),
            Some(old) if *old != *locator => {
                effects.push(("srv6_locator.change", (*name).to_string()));
            }
            Some(_) => {}
        }
    }
    for name in old_locators
        .keys()
        .filter(|name| !new_locators.contains_key(*name))
    {
        effects.push(("srv6_locator.delete", (*name).to_string()));
    }
    if current.srv6 != new.srv6 {
        effects.push(("srv6.change", "[srv6]".to_string()));
    }
    effects
}

impl SighupReloadTrace {
    pub(crate) fn plan(&mut self, bucket: &'static str, target: impl Into<String>) {
        self.planned.insert(SighupEffect {
            bucket,
            target: target.into(),
        });
    }

    pub(crate) fn applied(&mut self, bucket: &'static str, target: impl Into<String>) {
        self.applied.insert(SighupEffect {
            bucket,
            target: target.into(),
        });
    }

    fn unapply(&mut self, bucket: &'static str, target: &str) {
        self.applied.remove(&SighupEffect {
            bucket,
            target: target.to_string(),
        });
    }

    fn unplan(&mut self, bucket: &'static str, target: &str) {
        self.planned.remove(&SighupEffect {
            bucket,
            target: target.to_string(),
        });
    }

    /// Record in the settled receipt that the accepted BMP configuration is
    /// live while its collector switch continues in the background. This is
    /// an applied effect because the config is accepted; it names convergence,
    /// not an unapplied change.
    pub(crate) fn settle_bmp_switch(&mut self, pending: bool) {
        let effect = SighupEffect {
            bucket: "bmp.switch",
            target: BMP_SWITCH_PENDING_TARGET.to_string(),
        };
        if pending {
            self.applied.insert(effect);
        } else {
            self.applied.remove(&effect);
        }
    }
}

pub(crate) type SighupReloadTraceHandle = Arc<Mutex<SighupReloadTrace>>;

#[cfg(test)]
thread_local! {
    static NEIGHBOR_KEYS_PARSED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The runtime key of a validated neighbor. Parses the address.
fn neighbor_peer_key(neighbor: &config::Neighbor) -> rustbgpd_api::peer_types::PeerKey {
    #[cfg(test)]
    NEIGHBOR_KEYS_PARSED.set(NEIGHBOR_KEYS_PARSED.get() + 1);
    rustbgpd_api::peer_types::PeerKey::new(
        neighbor
            .address
            .parse()
            .expect("validated neighbor address"),
        neighbor.interface.clone(),
        neighbor.vrf(),
    )
}

fn neighbor_trace_target(neighbor: &config::Neighbor) -> String {
    neighbor_peer_key(neighbor).to_string()
}

#[derive(Clone)]
pub(crate) struct SighupAuthority {
    /// Sequential reconciliation changes the peer table before the snapshot
    /// used for learned-address admission. Keep preflight protection until
    /// the manager adopts the snapshot or this authority is dropped.
    pub(crate) admission_hold: Arc<()>,
    pub(crate) runtime: Config,
    pub(crate) desired: Arc<AcceptedConfigSnapshot>,
    pub(crate) dialout_targets: Vec<DialoutTarget>,
    pub(crate) completion: SighupCompletion,
    pub(crate) deletions: Vec<policy_admin::CatalogDeletion>,
}

#[derive(Clone, Debug)]
pub(crate) enum SighupCompletion {
    Complete,
    KnownPartial { failures: Vec<ReloadStepFailure> },
}

#[derive(Clone, Debug)]
pub(crate) enum SighupReloadError {
    CoordinatorClosed,
    Failed(ReloadStepFailure),
}

impl From<rustbgpd_api::server::RuntimeConfigCoordinatorClosed> for SighupReloadError {
    fn from(_: rustbgpd_api::server::RuntimeConfigCoordinatorClosed) -> Self {
        Self::CoordinatorClosed
    }
}

impl std::fmt::Display for SighupReloadError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CoordinatorClosed => formatter.write_str("runtime config coordinator is closed"),
            Self::Failed(failure) => write!(
                formatter,
                "{} {}: {}",
                failure.bucket, failure.target, failure.error
            ),
        }
    }
}

impl SighupReloadError {
    pub(crate) fn preflight(
        bucket: &'static str,
        error: impl Into<crate::config::LoadFailure>,
    ) -> Self {
        let failure = error.into();
        let error = if failure.located.is_empty() {
            ReloadStepError::Rejected(failure.text)
        } else {
            ReloadStepError::NotLoaded(failure)
        };
        sighup_error(bucket, String::new(), error)
    }

    pub(crate) fn step(bucket: &'static str, error: ReloadStepError) -> Self {
        sighup_error(bucket, String::new(), error)
    }
}

#[expect(clippy::large_enum_variant, reason = "T288 keeps authority unboxed")]
pub(crate) enum SighupReloadOutcome {
    CleanNoEffect(SighupReloadError),
    Acknowledged(SighupAuthority),
    RecoveryFenced {
        error: SighupReloadError,
        reason: RuntimeConfigFenceReason,
    },
}

struct SighupMutationProgress<'a> {
    operation: Option<&'a OwnedRuntimeConfigOperation>,
    accepted_effect: bool,
    completion: SighupCompletion,
    deletions: Vec<policy_admin::CatalogDeletion>,
    trace: Option<SighupReloadTraceHandle>,
    /// The inbound inventory this reload applied to the live listener and the
    /// pre-reload inventory; a later failing step reconciles the listener
    /// with the partial authority before settling.
    listener_applied: Option<(
        TcpAoListenerHandle,
        config::ListenerInboundInventory,
        config::ListenerInboundInventory,
    )>,
    /// The outbound maxima the RIB has, also when this reload changes none,
    /// and the pre-reload ones; a later failing step gives the RIB the
    /// partial authority's maxima before settling.
    outbound_limits_applied: Option<(
        mpsc::Sender<rustbgpd_rib::RibUpdate>,
        rustbgpd_rib::OutboundPrefixLimitConfig,
        rustbgpd_rib::OutboundPrefixLimitConfig,
    )>,
}

/// The failure target for the one policy-session snapshot dispatch, naming
/// exactly the sections this reload changed.
pub(crate) fn policy_snapshot_sync_target(
    explain_changed: bool,
    reject_retention_changed: bool,
) -> String {
    match (explain_changed, reject_retention_changed) {
        (false, true) => "[policy.reject_retention]".to_string(),
        (true, true) => "[policy.explain], [policy.reject_retention]".to_string(),
        _ => "[policy.explain]".to_string(),
    }
}

impl<'a> SighupMutationProgress<'a> {
    fn new(operation: Option<&'a OwnedRuntimeConfigOperation>, accepted_effect: bool) -> Self {
        let progress = Self {
            operation,
            accepted_effect,
            completion: SighupCompletion::Complete,
            deletions: Vec::new(),
            trace: None,
            listener_applied: None,
            outbound_limits_applied: None,
        };
        if accepted_effect && let Some(operation) = operation {
            operation.mark_sighup_accepted_effect();
        }
        progress
    }

    fn begin_mutation(&self) {
        if let Some(operation) = self.operation {
            operation.advance_phase(RuntimeConfigSettlementPhase::Mutating);
        }
    }

    fn mark_accepted_effect(&mut self) {
        self.accepted_effect = true;
        if let Some(operation) = self.operation {
            operation.mark_sighup_accepted_effect();
        }
    }

    fn pending_restart(&self, field: &str) {
        if let Some(trace) = &self.trace {
            trace
                .lock()
                .expect("SIGHUP trace poisoned")
                .pending_restart_required_fields
                .insert(field.to_owned());
        }
    }

    fn report_restart_changes(&self, section: &str, changes: &[config::FieldChange]) {
        if changes.is_empty() {
            return;
        }
        let fields = changes
            .iter()
            .map(config::FieldChange::render)
            .collect::<Vec<_>>()
            .join(", ");
        error!(fields = %fields, "{section} changed — requires full restart to take effect");

        if let Some(trace) = &self.trace {
            let mut trace = trace.lock().expect("SIGHUP trace poisoned");
            for change in changes {
                let mut path = section.to_owned();
                if change.field != section {
                    // Keep the receipt bounded by schema size, even when many
                    // cache servers, keys or collectors changed the same field.
                    for part in change.field.split('.') {
                        path.push('.');
                        if let Some((name, _index)) = part.split_once('[') {
                            path.push_str(name);
                            path.push_str("[]");
                        } else {
                            path.push_str(part);
                        }
                    }
                }
                trace.pending_restart_required_fields.insert(path);
            }
        }
    }

    fn pending_evpn_restart(&self, current: &Config, desired: &Config) {
        let Some(trace) = &self.trace else { return };
        let mut trace = trace.lock().expect("SIGHUP trace poisoned");
        for (changed, field) in [
            (
                config::evpn_instances_changed(current, desired),
                "[[evpn_instances]]",
            ),
            (
                config::evpn_ip_vrfs_changed(current, desired),
                "[[evpn_ip_vrfs]]",
            ),
            (
                current.ethernet_segments != desired.ethernet_segments,
                "[[ethernet_segments]]",
            ),
            (
                current.evpn_core_isolation != desired.evpn_core_isolation,
                "[evpn_core_isolation]",
            ),
        ] {
            if changed {
                trace
                    .pending_restart_required_fields
                    .insert(field.to_owned());
            } else {
                // An RPC between preflight and sequential apply may have
                // brought a previously held section in line with the file.
                trace.pending_restart_required_fields.remove(field);
            }
        }
    }

    fn pending_ip_vrf_identity_changes(&self, committed: &Config, desired: &Config) {
        if self.trace.is_none() || committed.evpn_ip_vrfs == desired.evpn_ip_vrfs {
            return;
        }
        let old_by_name: BTreeMap<_, _> = committed
            .evpn_ip_vrfs
            .iter()
            .map(|vrf| (vrf.name.as_str(), vrf))
            .collect();
        for new in &desired.evpn_ip_vrfs {
            let Some(old) = old_by_name.get(new.name.as_str()) else {
                continue;
            };
            // These kernel-object identity changes are permanently excluded by
            // validate_single_ip_vrf_redefine. Other rejections can be retried.
            for (changed, field) in [
                (old.vni != new.vni, "[[evpn_ip_vrfs]].vni"),
                (
                    old.vrf_device != new.vrf_device,
                    "[[evpn_ip_vrfs]].vrf_device",
                ),
                (
                    old.l3vxlan_device != new.l3vxlan_device,
                    "[[evpn_ip_vrfs]].l3vxlan_device",
                ),
                (old.table_id != new.table_id, "[[evpn_ip_vrfs]].table_id"),
            ] {
                if changed {
                    self.pending_restart(field);
                }
            }
        }
    }

    fn record_applied(&mut self, bucket: &'static str, target: impl Into<String>) {
        self.mark_accepted_effect();
        if let Some(trace) = &self.trace {
            trace
                .lock()
                .expect("SIGHUP trace poisoned")
                .applied(bucket, target);
        }
    }

    /// Report a planned effect that a session has not taken, for the receipt
    /// to list as unapplied: the stop of a disabled neighbor, or the new
    /// settings of a dynamic member that was left up.
    fn record_unapplied(&self, bucket: &'static str, target: impl Into<String>) {
        if let Some(trace) = &self.trace {
            let mut trace = trace.lock().expect("SIGHUP trace poisoned");
            trace.plan(bucket, target);
        }
    }

    /// Record a step failure that leaves the reload running.
    fn record_partial(&mut self, failure: ReloadStepFailure) {
        match &mut self.completion {
            SighupCompletion::Complete => {
                self.completion = SighupCompletion::KnownPartial {
                    failures: vec![failure],
                };
            }
            SighupCompletion::KnownPartial { failures } => failures.push(failure),
        }
    }

    fn record_recovery_step(&self, reload_step: &'static str) {
        if let Some(operation) = self.operation {
            operation.record_sighup_recovery_step(reload_step);
        }
    }
}

#[cfg(test)]
impl std::fmt::Debug for SighupReloadOutcome {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CleanNoEffect(error) => write!(formatter, "CleanNoEffect({error})"),
            Self::Acknowledged(authority) => {
                write!(formatter, "Acknowledged({:?})", authority.completion)
            }
            Self::RecoveryFenced { error, reason } => {
                write!(formatter, "RecoveryFenced({error}, {reason:?})")
            }
        }
    }
}

#[cfg(test)]
impl SighupReloadOutcome {
    fn as_ref(&self) -> Option<&SighupAuthority> {
        match self {
            Self::Acknowledged(authority) => Some(authority),
            Self::CleanNoEffect(_) | Self::RecoveryFenced { .. } => None,
        }
    }
    fn expect(self, message: &str) -> SighupAuthority {
        match self {
            Self::Acknowledged(authority) => authority,
            Self::CleanNoEffect(error) | Self::RecoveryFenced { error, .. } => {
                panic!("{message}: {error}")
            }
        }
    }

    fn is_some(&self) -> bool {
        matches!(self, Self::Acknowledged(_))
    }

    fn is_none(&self) -> bool {
        matches!(self, Self::CleanNoEffect(_))
    }
}

#[cfg(test)]
impl std::ops::Deref for SighupAuthority {
    type Target = Config;

    fn deref(&self) -> &Self::Target {
        &self.runtime
    }
}

fn sighup_error(
    bucket: &'static str,
    target: impl Into<String>,
    error: ReloadStepError,
) -> SighupReloadError {
    SighupReloadError::Failed(ReloadStepFailure {
        bucket,
        target: target.into(),
        error,
    })
}

fn clean_reload_failure(bucket: &'static str, error: impl Into<String>) -> SighupReloadOutcome {
    SighupReloadOutcome::CleanNoEffect(sighup_error(
        bucket,
        String::new(),
        ReloadStepError::Rejected(error.into()),
    ))
}

fn fenced_reload_failure(
    progress: &SighupMutationProgress<'_>,
    bucket: &'static str,
    error: ReloadStepError,
    reason: RuntimeConfigFenceReason,
) -> SighupReloadOutcome {
    progress.record_recovery_step(bucket);
    SighupReloadOutcome::RecoveryFenced {
        error: sighup_error(bucket, String::new(), error),
        reason,
    }
}

fn preflight_dispatch_failure(bucket: &'static str, error: ReloadStepError) -> SighupReloadOutcome {
    SighupReloadOutcome::CleanNoEffect(sighup_error(bucket, String::new(), error))
}

async fn tcp_ao_awaiting_peer_outcome(
    progress: &SighupMutationProgress<'_>,
    mut runtime: Config,
    desired: &Arc<AcceptedConfigSnapshot>,
    desired_file_path: Option<&std::path::PathBuf>,
    awaiting_error: ReloadStepError,
    marker: ReloadDispatch<std::io::Result<()>, std::io::Error>,
) -> SighupReloadOutcome {
    match marker {
        ReloadDispatch::Replied(Ok(())) => {
            runtime.file_path = desired_file_path.cloned();
            runtime
                .source_file_target
                .clone_from(&desired.config_ref().source_file_target);
            acknowledge_partial(
                progress,
                runtime,
                desired,
                ReloadStepFailure {
                    bucket: "tcp_ao.awaiting_peer",
                    target: String::new(),
                    error: awaiting_error,
                },
            )
            .await
        }
        ReloadDispatch::AcknowledgementLost => fenced_reload_failure(
            progress,
            "tcp_ao.awaiting_peer_marker",
            ReloadStepError::AcknowledgementLost,
            RuntimeConfigFenceReason::AcknowledgementLost,
        ),
        ReloadDispatch::NotAccepted(error) => fenced_reload_failure(
            progress,
            "tcp_ao.awaiting_peer_marker",
            ReloadStepError::NotAccepted(error.to_string()),
            RuntimeConfigFenceReason::KnownDivergence,
        ),
        ReloadDispatch::Replied(Err(error)) => fenced_reload_failure(
            progress,
            "tcp_ao.awaiting_peer_marker",
            ReloadStepError::Rejected(error.to_string()),
            RuntimeConfigFenceReason::KnownDivergence,
        ),
    }
}

fn acknowledged_reload(
    runtime: Config,
    desired: Arc<AcceptedConfigSnapshot>,
    dialout_targets: Vec<DialoutTarget>,
    completion: SighupCompletion,
    deletions: Vec<policy_admin::CatalogDeletion>,
) -> SighupReloadOutcome {
    SighupReloadOutcome::Acknowledged(SighupAuthority {
        admission_hold: Arc::default(),
        runtime,
        desired,
        dialout_targets,
        completion,
        deletions,
    })
}

/// A partial reload may have kept a user the candidate would have removed.
fn settle_bfd_reload_again(trace: &SighupReloadTraceHandle, authority: &SighupAuthority) {
    let candidates = std::mem::take(
        &mut trace
            .lock()
            .expect("SIGHUP trace poisoned")
            .bfd_reload_again,
    );
    if candidates.is_empty() {
        return;
    }
    let detached = match authority.completion {
        SighupCompletion::Complete => candidates,
        SighupCompletion::KnownPartial { .. } => {
            config::split_held_bfd_profiles(candidates, &authority.runtime).1
        }
    };
    if !detached.is_empty() {
        trace
            .lock()
            .expect("SIGHUP trace poisoned")
            .pending_restart_required_fields
            .insert(config::BFD_PROFILES_RELOAD_AGAIN.to_owned());
        warn!("{}", config::bfd_reload_again_message(&detached));
    }
}

struct TcpAoRotationPlan {
    generation: TcpAoRotationGeneration,
    operation: TcpAoRotationOperation,
    current_listener_keys: Vec<TcpAoListenerKey>,
    listener_keys: Vec<TcpAoListenerKey>,
    current_static_keyrings: Vec<(rustbgpd_api::peer_types::PeerKey, TcpAoKeyring)>,
    static_keyrings: Vec<(rustbgpd_api::peer_types::PeerKey, TcpAoKeyring)>,
}

enum TcpAoReloadPlan {
    Unchanged,
    Rotation(TcpAoRotationPlan),
    Unsupported(String),
}

fn keyring_is_append_only<T: PartialEq>(
    current: &[T],
    desired: &[T],
    current_selected: Option<usize>,
    desired_selected: Option<usize>,
) -> bool {
    desired.starts_with(current) && current_selected == desired_selected
}

fn selected_config_key_index(keyring: &config::TcpAoKeyringConfig) -> Option<usize> {
    keyring
        .0
        .iter()
        .position(|key| key.preferred)
        .or_else(|| keyring.0.iter().position(|key| !key.deprecated))
}

fn selected_transport_key_index(keyring: &TcpAoKeyring) -> Option<usize> {
    keyring
        .0
        .iter()
        .position(|key| key.preferred)
        .or_else(|| keyring.0.iter().position(|key| !key.deprecated))
}

fn transport_key_core_eq(
    current: &rustbgpd_transport::TcpAoConfig,
    desired: &rustbgpd_transport::TcpAoConfig,
) -> bool {
    current.key == desired.key
        && current.send_id == desired.send_id
        && current.recv_id == desired.recv_id
        && current.algorithm == desired.algorithm
}

fn config_key_core_eq(current: &config::TcpAoConfig, desired: &config::TcpAoConfig) -> bool {
    current.key == desired.key
        && current.send_id == desired.send_id
        && current.recv_id == desired.recv_id
        && current.algorithm == desired.algorithm
}

fn transport_keyring_is_selection(current: &TcpAoKeyring, desired: &TcpAoKeyring) -> bool {
    let desired_selected = selected_transport_key_index(desired);
    current.0.len() == desired.0.len()
        && current.0.iter().zip(&desired.0).all(|(current, desired)| {
            transport_key_core_eq(current, desired) && (!current.deprecated || desired.deprecated)
        })
        && selected_transport_key_index(current) != desired_selected
        && desired_selected.is_some_and(|index| desired.0[index].preferred)
}

fn config_keyring_is_selection(
    current: &config::TcpAoKeyringConfig,
    desired: &config::TcpAoKeyringConfig,
) -> bool {
    let desired_selected = selected_config_key_index(desired);
    current.0.len() == desired.0.len()
        && current.0.iter().zip(&desired.0).all(|(current, desired)| {
            config_key_core_eq(current, desired) && (!current.deprecated || desired.deprecated)
        })
        && selected_config_key_index(current) != desired_selected
        && desired_selected.is_some_and(|index| desired.0[index].preferred)
}

fn ordered_survivor_indices<T: PartialEq>(current: &[T], desired: &[T]) -> Option<Vec<usize>> {
    if desired.is_empty() || desired.len() >= current.len() {
        return None;
    }
    let mut survivors = Vec::with_capacity(desired.len());
    let mut search_from = 0;
    for desired_entry in desired {
        let matches = current
            .iter()
            .enumerate()
            .skip(search_from)
            .filter(|(_, current_entry)| *current_entry == desired_entry)
            .map(|(index, _)| index)
            .collect::<Vec<_>>();
        if matches.len() != 1 {
            return None;
        }
        survivors.push(matches[0]);
        search_from = matches[0] + 1;
    }
    Some(survivors)
}

fn transport_keyring_is_deletion(current: &TcpAoKeyring, desired: &TcpAoKeyring) -> bool {
    let Some(survivors) = ordered_survivor_indices(&current.0, &desired.0) else {
        return false;
    };
    current.selected() == desired.selected()
        && current
            .0
            .iter()
            .enumerate()
            .all(|(index, key)| survivors.contains(&index) || key.deprecated)
}

fn config_keyring_is_deletion(
    current: &config::TcpAoKeyringConfig,
    desired: &config::TcpAoKeyringConfig,
) -> bool {
    let Some(survivors) = ordered_survivor_indices(&current.0, &desired.0) else {
        return false;
    };
    selected_config_key_index(current)
        .zip(selected_config_key_index(desired))
        .is_some_and(|(current_index, desired_index)| {
            current.0[current_index] == desired.0[desired_index]
        })
        && current
            .0
            .iter()
            .enumerate()
            .all(|(index, key)| survivors.contains(&index) || key.deprecated)
}

/// Complete listener inbound-auth inventory (TCP MD5 keys + GTSM selectors)
/// for one config snapshot, built from the same per-neighbor / per-range
/// builders the startup bind path uses.
#[expect(
    clippy::too_many_lines,
    reason = "the compiler must validate static and dynamic owner inventories together before issuing one immutable generation plan"
)]
fn prepare_tcp_ao_rotation_plan(
    current: &Config,
    desired: &Config,
    listener_status: &TcpAoRotationStatus,
) -> Result<TcpAoReloadPlan, String> {
    // Static TCP-AO does not inherit from peer groups. Its config-only
    // inventory needs peer identity and keys, not a current interface index.
    let static_map = |config: &Config| {
        config
            .neighbors
            .iter()
            .filter_map(|neighbor| {
                let keyring = config::transport_tcp_ao_keyring(neighbor.tcp_ao.as_ref()?);
                Some(
                    neighbor
                        .address
                        .parse::<IpAddr>()
                        .map(|address| {
                            (
                                rustbgpd_api::peer_types::PeerKey::new(
                                    address,
                                    neighbor.interface.clone(),
                                    neighbor.vrf(),
                                ),
                                keyring,
                            )
                        })
                        .map_err(|error| {
                            format!(
                                "invalid TCP-AO neighbor address {:?}: {error}",
                                neighbor.address
                            )
                        }),
                )
            })
            .collect::<Result<BTreeMap<_, _>, String>>()
    };
    let current_static = static_map(current)?;
    let desired_static = static_map(desired)?;
    if current_static.keys().collect::<Vec<_>>() != desired_static.keys().collect::<Vec<_>>() {
        return Ok(TcpAoReloadPlan::Unsupported(
            "live TCP-AO rotation may not add or remove a protected static owner".to_string(),
        ));
    }

    let dynamic_map = |source: &Config| {
        source
            .dynamic_neighbors
            .iter()
            .filter_map(|range| {
                let keyring = range.tcp_ao.as_ref()?;
                let selector = config::effective_prefix_str(&range.prefix)?;
                Some((selector, keyring.clone()))
            })
            .collect::<BTreeMap<(IpAddr, u8), config::TcpAoKeyringConfig>>()
    };
    let current_dynamic = dynamic_map(current);
    let desired_dynamic = dynamic_map(desired);
    if current_dynamic.keys().collect::<Vec<_>>() != desired_dynamic.keys().collect::<Vec<_>>() {
        return Ok(TcpAoReloadPlan::Unsupported(
            "live TCP-AO rotation may not add, remove, or move a protected dynamic owner"
                .to_string(),
        ));
    }

    let mut saw_add_only = false;
    let mut saw_selection = false;
    let mut saw_delete = false;
    for (peer, old) in &current_static {
        let new = &desired_static[peer];
        if old == new {
            continue;
        }
        if keyring_is_append_only(
            &old.0,
            &new.0,
            selected_transport_key_index(old),
            selected_transport_key_index(new),
        ) && !new.0[old.0.len()..].iter().any(|key| key.preferred)
        {
            saw_add_only = true;
        } else if transport_keyring_is_selection(old, new) {
            saw_selection = true;
        } else if transport_keyring_is_deletion(old, new) {
            saw_delete = true;
        } else {
            return Ok(TcpAoReloadPlan::Unsupported(format!(
                "protected static peer {peer} changes an existing key, order, removal, or unsupported metadata"
            )));
        }
    }
    for (selector, old) in &current_dynamic {
        let new = &desired_dynamic[selector];
        if old == new {
            continue;
        }
        if keyring_is_append_only(
            &old.0,
            &new.0,
            selected_config_key_index(old),
            selected_config_key_index(new),
        ) && !new.0[old.0.len()..].iter().any(|key| key.preferred)
        {
            saw_add_only = true;
        } else if config_keyring_is_selection(old, new) {
            saw_selection = true;
        } else if config_keyring_is_deletion(old, new) {
            saw_delete = true;
        } else {
            return Ok(TcpAoReloadPlan::Unsupported(format!(
                "protected dynamic owner {}/{} changes an existing key, order, removal, or unsupported metadata",
                selector.0, selector.1
            )));
        }
    }
    if usize::from(saw_add_only) + usize::from(saw_selection) + usize::from(saw_delete) > 1 {
        return Ok(TcpAoReloadPlan::Unsupported(
            "one TCP-AO generation may perform only one of add, select, or delete".to_string(),
        ));
    }
    let recovering_operation = match listener_status.phase {
        TcpAoRotationPhase::AddOnly | TcpAoRotationPhase::AddOnlyFailed => {
            Some(TcpAoRotationOperation::AddOnly)
        }
        TcpAoRotationPhase::Selecting
        | TcpAoRotationPhase::AwaitingPeer
        | TcpAoRotationPhase::SelectionFailed => Some(TcpAoRotationOperation::Selection),
        TcpAoRotationPhase::Deleting | TcpAoRotationPhase::DeleteFailed => {
            Some(TcpAoRotationOperation::Delete)
        }
        TcpAoRotationPhase::Idle => None,
    };
    let operation = if saw_delete {
        Some(TcpAoRotationOperation::Delete)
    } else if saw_selection {
        Some(TcpAoRotationOperation::Selection)
    } else if saw_add_only {
        Some(TcpAoRotationOperation::AddOnly)
    } else {
        recovering_operation
    };
    let Some(operation) = operation else {
        return Ok(TcpAoReloadPlan::Unchanged);
    };
    if recovering_operation.is_some_and(|retained| retained != operation) {
        return Ok(TcpAoReloadPlan::Unsupported(
            "TCP-AO retry changed the retained generation operation or full desired inventory"
                .to_string(),
        ));
    }

    let generation = if recovering_operation.is_some() {
        listener_status.desired
    } else {
        listener_status
            .applied
            .next()
            .ok_or_else(|| "TCP-AO rotation generation exhausted".to_string())?
    };
    // The generation carries the complete both-family listener inventory;
    // the transport layer routes each key to the family socket it can
    // actually protect.
    let listener_key =
        |(peer, keyring): (&rustbgpd_api::peer_types::PeerKey, &TcpAoKeyring)| TcpAoListenerKey {
            owner: TcpAoListenerOwnerKind::Static,
            peer: peer.address,
            prefix_len: if peer.address.is_ipv4() { 32 } else { 128 },
            config: keyring.clone(),
        };
    let mut listener_keys: Vec<TcpAoListenerKey> = desired_static
        .iter()
        .map(listener_key)
        .chain(
            desired
                .dynamic_neighbors
                .iter()
                .filter_map(crate::tcp_ao_listener_key_for_dynamic_range),
        )
        .collect();
    listener_keys.sort_by_key(|key| {
        let owner = match key.owner {
            TcpAoListenerOwnerKind::Static => 0_u8,
            TcpAoListenerOwnerKind::Dynamic => 1_u8,
        };
        (key.peer, key.prefix_len, owner)
    });
    let mut current_listener_keys = current_static
        .iter()
        .map(listener_key)
        .chain(
            current
                .dynamic_neighbors
                .iter()
                .filter_map(crate::tcp_ao_listener_key_for_dynamic_range),
        )
        .collect::<Vec<_>>();
    current_listener_keys.sort_by_key(|key| {
        let owner = match key.owner {
            TcpAoListenerOwnerKind::Static => 0_u8,
            TcpAoListenerOwnerKind::Dynamic => 1_u8,
        };
        (key.peer, key.prefix_len, owner)
    });
    let current_static_keyrings = current_static.into_iter().collect();
    let static_keyrings = desired_static.into_iter().collect();
    Ok(TcpAoReloadPlan::Rotation(TcpAoRotationPlan {
        generation,
        operation,
        current_listener_keys,
        listener_keys,
        current_static_keyrings,
        static_keyrings,
    }))
}

/// Whether a candidate's TCP-AO edits compile to an ordered live rotation
/// with no retained listener generation. That is the shape SIGHUP commits
/// without pinning either the static or the dynamic pass; `--diff` shares the
/// check so both report the edit instead of a restart pin.
pub(crate) fn tcp_ao_live_rotation_candidate(current: &Config, desired: &Config) -> bool {
    matches!(
        prepare_tcp_ao_rotation_plan(current, desired, &TcpAoRotationStatus::default()),
        Ok(TcpAoReloadPlan::Rotation(_))
    )
}

async fn send_tcp_ao_preflight(
    peer_mgr_tx: &mpsc::Sender<PeerManagerCommand>,
    plan: &TcpAoRotationPlan,
) -> Result<(), ReloadStepError> {
    step_result(
        dispatch_peer_step(peer_mgr_tx, |reply| {
            PeerManagerCommand::PreflightTcpAoRotation {
                generation: plan.generation,
                operation: plan.operation,
                listener_keys: plan.listener_keys.clone(),
                current_listener_keys: plan.current_listener_keys.clone(),
                static_keyrings: plan.static_keyrings.clone(),
                current_static_keyrings: plan.current_static_keyrings.clone(),
                reply,
            }
        })
        .await,
    )
}

async fn send_tcp_ao_apply(
    peer_mgr_tx: &mpsc::Sender<PeerManagerCommand>,
    plan: &TcpAoRotationPlan,
    progress: &mut SighupMutationProgress<'_>,
) -> Result<(), ReloadStepError> {
    peer_step(peer_mgr_tx, progress, |reply| {
        PeerManagerCommand::ApplyTcpAoRotation {
            generation: plan.generation,
            operation: plan.operation,
            listener_keys: plan.listener_keys.clone(),
            current_listener_keys: plan.current_listener_keys.clone(),
            static_keyrings: plan.static_keyrings.clone(),
            current_static_keyrings: plan.current_static_keyrings.clone(),
            reply,
        }
    })
    .await
}

async fn mark_tcp_ao_failed(
    peer_mgr_tx: &mpsc::Sender<PeerManagerCommand>,
    generation: TcpAoRotationGeneration,
    operation: TcpAoRotationOperation,
    error: String,
    progress: &SighupMutationProgress<'_>,
) {
    let result = step_result(
        dispatch_actor_mutation_step(peer_mgr_tx, progress, |reply| {
            PeerManagerCommand::MarkTcpAoRotationFailed {
                generation,
                operation,
                error,
                reply,
            }
        })
        .await,
    );
    if let Err(mark_error) = result {
        warn!(%mark_error, "failed to publish TCP-AO rotation failure to peer status");
    }
}

/// Index a config's static neighbors, so a pass over another config's
/// neighbors does not search the whole list for each one.
fn neighbors_by_key(
    config: &Config,
) -> std::collections::HashMap<config::NeighborKey<'_>, &config::Neighbor> {
    config
        .neighbors
        .iter()
        .map(|neighbor| (config::neighbor_key(neighbor), neighbor))
        .collect()
}

fn copy_tcp_ao_runtime_fields(target: &mut Config, source: &Config) {
    let desired_by_key = neighbors_by_key(source);
    for neighbor in &mut target.neighbors {
        if let Some(desired) = desired_by_key.get(&config::neighbor_key(neighbor)) {
            neighbor.tcp_ao.clone_from(&desired.tcp_ao);
        }
    }
    for range in &mut target.dynamic_neighbors {
        let selector = config::effective_prefix_str(&range.prefix);
        if let Some(desired) = source
            .dynamic_neighbors
            .iter()
            .find(|candidate| config::effective_prefix_str(&candidate.prefix) == selector)
        {
            range.tcp_ao.clone_from(&desired.tcp_ao);
        }
    }
}

/// Give `target` the outbound maxima the RIB now holds from `source`. A
/// neighbor or peer group that `source` removes has none there, so `target`
/// drops them too: if a later step fails before the removal, going back to
/// the old maximum is a lowering that needs its own usage check.
fn copy_outbound_prefix_limit_fields(target: &mut Config, source: &Config) {
    let desired_by_key = neighbors_by_key(source);
    for neighbor in &mut target.neighbors {
        (
            neighbor.max_prefixes_out_ipv4_unicast,
            neighbor.max_prefixes_out_ipv6_unicast,
        ) = desired_by_key
            .get(&config::neighbor_key(neighbor))
            .map(|desired| {
                (
                    desired.max_prefixes_out_ipv4_unicast,
                    desired.max_prefixes_out_ipv6_unicast,
                )
            })
            .unwrap_or_default();
    }
    for (name, group) in &mut target.peer_groups {
        let desired = source.peer_groups.get(name);
        group.max_prefixes_out_ipv4_unicast =
            desired.and_then(|desired| desired.max_prefixes_out_ipv4_unicast);
        group.max_prefixes_out_ipv6_unicast =
            desired.and_then(|desired| desired.max_prefixes_out_ipv6_unicast);
    }
}

async fn dispatch_actor_step<T>(
    peer_mgr_tx: &mpsc::Sender<PeerManagerCommand>,
    build: impl FnOnce(oneshot::Sender<T>) -> PeerManagerCommand,
) -> ReloadDispatch<T, String> {
    let (reply_tx, reply_rx) = oneshot::channel();
    let permit = match peer_mgr_tx.reserve().await {
        Ok(permit) => permit,
        Err(error) => return ReloadDispatch::NotAccepted(error.to_string()),
    };
    permit.send(build(reply_tx));
    match reply_rx.await {
        Ok(result) => ReloadDispatch::Replied(result),
        Err(_) => ReloadDispatch::AcknowledgementLost,
    }
}

async fn dispatch_peer_step<E>(
    peer_mgr_tx: &mpsc::Sender<PeerManagerCommand>,
    build: impl FnOnce(oneshot::Sender<Result<(), E>>) -> PeerManagerCommand,
) -> ReloadDispatch<Result<(), E>, String> {
    dispatch_actor_step(peer_mgr_tx, build).await
}

async fn dispatch_actor_mutation_step<T, C>(
    peer_mgr_tx: &mpsc::Sender<C>,
    progress: &SighupMutationProgress<'_>,
    build: impl FnOnce(oneshot::Sender<T>) -> C,
) -> ReloadDispatch<T, String> {
    let (reply_tx, reply_rx) = oneshot::channel();
    let permit = match peer_mgr_tx.reserve().await {
        Ok(permit) => permit,
        Err(error) => return ReloadDispatch::NotAccepted(error.to_string()),
    };
    progress.begin_mutation();
    permit.send(build(reply_tx));
    match reply_rx.await {
        Ok(result) => ReloadDispatch::Replied(result),
        Err(_) => ReloadDispatch::AcknowledgementLost,
    }
}

fn step_result<E: std::fmt::Display>(
    dispatch: ReloadDispatch<Result<(), E>, String>,
) -> Result<(), ReloadStepError> {
    match dispatch {
        ReloadDispatch::NotAccepted(error) => Err(ReloadStepError::NotAccepted(error)),
        ReloadDispatch::Replied(Ok(())) => Ok(()),
        ReloadDispatch::Replied(Err(error)) => Err(ReloadStepError::Rejected(error.to_string())),
        ReloadDispatch::AcknowledgementLost => Err(ReloadStepError::AcknowledgementLost),
    }
}

async fn peer_step<E: std::fmt::Display>(
    peer_mgr_tx: &mpsc::Sender<PeerManagerCommand>,
    progress: &mut SighupMutationProgress<'_>,
    build: impl FnOnce(oneshot::Sender<Result<(), E>>) -> PeerManagerCommand,
) -> Result<(), ReloadStepError> {
    let dispatch = dispatch_actor_mutation_step(peer_mgr_tx, progress, build).await;
    if matches!(dispatch, ReloadDispatch::Replied(Ok(()))) {
        progress.mark_accepted_effect();
    }
    step_result(dispatch)
}

enum OwnedStepFailure {
    Partial(ReloadStepError),
    Fenced {
        error: ReloadStepError,
        reason: RuntimeConfigFenceReason,
    },
}

async fn catalog_step(
    peer_mgr_tx: &mpsc::Sender<PeerManagerCommand>,
    progress: &mut SighupMutationProgress<'_>,
    mutation: OwnedCatalogMutation,
) -> Result<(), OwnedStepFailure> {
    let dispatch = dispatch_actor_mutation_step(peer_mgr_tx, progress, |reply| {
        PeerManagerCommand::OwnedCatalogMutation { mutation, reply }
    })
    .await;
    catalog_outcome(progress, dispatch, |outcome| (outcome, ()))
}

/// Apply one group definition on the sequential route. The reload has
/// already converged the listener inventory, so the peer manager must not
/// apply the RPC restart-required guard for `md5_password` / `ttl_security`.
async fn sequential_group_step(
    peer_mgr_tx: &mpsc::Sender<PeerManagerCommand>,
    progress: &mut SighupMutationProgress<'_>,
    name: &str,
    definition: rustbgpd_api::peer_types::PeerGroupDefinition,
) -> Result<(), OwnedStepFailure> {
    let dispatch = dispatch_actor_mutation_step(peer_mgr_tx, progress, |reply| {
        PeerManagerCommand::SequentialSetPeerGroup {
            name: name.to_string(),
            definition: Box::new(definition),
            reply,
        }
    })
    .await;
    catalog_outcome(progress, dispatch, |outcome| (outcome, ()))
}

async fn sequential_delete_step(
    tx: Option<&mpsc::Sender<InternalCommand>>,
    progress: &mut SighupMutationProgress<'_>,
    working: &mut Config,
    removed: &mut Arc<std::collections::BTreeSet<String>>,
    kind: CatalogKind,
    name: &str,
) -> Result<(), OwnedStepFailure> {
    kind.validate_delete(working, name)
        .map_err(|error| OwnedStepFailure::Partial(ReloadStepError::Rejected(error.to_string())))?;
    let dispatch = if let Some(tx) = tx {
        dispatch_actor_mutation_step(tx, progress, |reply| {
            InternalCommand::SequentialCatalogDelete {
                input: if kind == CatalogKind::Group {
                    crate::peer_manager::SequentialDeleteInput::Group(name.into())
                } else {
                    crate::peer_manager::SequentialDeleteInput::Policies {
                        rows: honor_policy_rows(working),
                        removed_groups: Arc::clone(removed),
                        removed_policy: (kind == CatalogKind::Policy).then(|| name.into()),
                    }
                },
                reply,
            }
        })
        .await
    } else {
        ReloadDispatch::NotAccepted("peer manager internal channel unavailable".into())
    };
    let affected = catalog_outcome(progress, dispatch, |receipt| receipt)?;
    kind.remove(working, name);
    if kind == CatalogKind::Group {
        Arc::make_mut(removed).insert(name.into());
    }
    progress.deletions.push(policy_admin::CatalogDeletion {
        kind,
        name: name.into(),
        affected,
    });
    Ok(())
}

fn catalog_outcome<T, V>(
    progress: &mut SighupMutationProgress<'_>,
    dispatch: ReloadDispatch<T, String>,
    unpack: impl FnOnce(T) -> (OwnedCatalogMutationOutcome, V),
) -> Result<V, OwnedStepFailure> {
    let (outcome, value) = match dispatch {
        ReloadDispatch::Replied(reply) => unpack(reply),
        ReloadDispatch::NotAccepted(error) => {
            return Err(OwnedStepFailure::Partial(ReloadStepError::NotAccepted(
                error,
            )));
        }
        ReloadDispatch::AcknowledgementLost => {
            return Err(OwnedStepFailure::Fenced {
                error: ReloadStepError::AcknowledgementLost,
                reason: RuntimeConfigFenceReason::AcknowledgementLost,
            });
        }
    };
    match outcome {
        OwnedCatalogMutationOutcome::Success => {
            progress.mark_accepted_effect();
            Ok(value)
        }
        OwnedCatalogMutationOutcome::RejectedNoEffect(error)
        | OwnedCatalogMutationOutcome::FullyCompensated(error) => Err(OwnedStepFailure::Partial(
            ReloadStepError::Rejected(error.to_string()),
        )),
        OwnedCatalogMutationOutcome::CompensationAmbiguous(error) => {
            Err(OwnedStepFailure::Fenced {
                error: ReloadStepError::Rejected(error.to_string()),
                reason: RuntimeConfigFenceReason::KnownDivergence,
            })
        }
    }
}

async fn owned_step_failure(
    progress: &SighupMutationProgress<'_>,
    working_config: Config,
    desired: &Arc<AcceptedConfigSnapshot>,
    bucket: &'static str,
    target: String,
    failure: OwnedStepFailure,
) -> SighupReloadOutcome {
    match failure {
        OwnedStepFailure::Partial(error) => {
            acknowledge_partial(
                progress,
                working_config,
                desired,
                ReloadStepFailure {
                    bucket,
                    target,
                    error,
                },
            )
            .await
        }
        OwnedStepFailure::Fenced { error, reason } => {
            fenced_reload_failure(progress, bucket, error, reason)
        }
    }
}

async fn hot_peer_step(
    peer_mgr_tx: &mpsc::Sender<PeerManagerCommand>,
    progress: &mut SighupMutationProgress<'_>,
    config: PeerManagerNeighborConfig,
) -> Result<(), OwnedStepFailure> {
    let peer = config.key();
    match dispatch_actor_mutation_step(peer_mgr_tx, progress, |reply| {
        PeerManagerCommand::HotUpdatePeer { config, reply }
    })
    .await
    {
        ReloadDispatch::NotAccepted(error) => Err(OwnedStepFailure::Partial(
            ReloadStepError::NotAccepted(error),
        )),
        ReloadDispatch::Replied(OwnedHotUpdatePeerOutcome::Success { stop_pending }) => {
            progress.mark_accepted_effect();
            if stop_pending {
                progress.record_unapplied("neighbors.stop", peer.to_string());
            }
            Ok(())
        }
        ReloadDispatch::Replied(OwnedHotUpdatePeerOutcome::RejectedNoEffect(error)) => Err(
            OwnedStepFailure::Partial(ReloadStepError::Rejected(error.to_string())),
        ),
        ReloadDispatch::Replied(OwnedHotUpdatePeerOutcome::KnownDivergence(error)) => {
            Err(OwnedStepFailure::Fenced {
                error: ReloadStepError::Rejected(error.to_string()),
                reason: RuntimeConfigFenceReason::KnownDivergence,
            })
        }
        ReloadDispatch::AcknowledgementLost => Err(OwnedStepFailure::Fenced {
            error: ReloadStepError::AcknowledgementLost,
            reason: RuntimeConfigFenceReason::AcknowledgementLost,
        }),
    }
}

fn listener_step<T>(
    dispatch: ReloadDispatch<std::io::Result<T>, std::io::Error>,
) -> Result<T, ReloadStepError> {
    match dispatch {
        ReloadDispatch::NotAccepted(error) => Err(ReloadStepError::NotAccepted(error.to_string())),
        ReloadDispatch::Replied(Ok(value)) => Ok(value),
        ReloadDispatch::Replied(Err(error)) => Err(ReloadStepError::Rejected(error.to_string())),
        ReloadDispatch::AcknowledgementLost => Err(ReloadStepError::AcknowledgementLost),
    }
}

fn listener_mutation_step<T>(
    dispatch: ReloadDispatch<std::io::Result<T>, std::io::Error>,
    progress: &mut SighupMutationProgress<'_>,
) -> Result<T, ReloadStepError> {
    if matches!(dispatch, ReloadDispatch::Replied(Ok(_))) {
        progress.mark_accepted_effect();
    }
    listener_step(dispatch)
}

/// Read the peer manager's current runtime config snapshot.
///
/// SIGHUP callers take the shared runtime-config coordinator before calling
/// this helper, so any transaction that acquired the same lock first has
/// already staged its accepted snapshot. That makes the returned config the
/// correct live baseline for reload diffing.
#[cfg(test)]
pub(crate) async fn runtime_config_snapshot(
    peer_mgr_tx: &mpsc::Sender<PeerManagerCommand>,
) -> Result<Config, String> {
    let (reply_tx, reply_rx) = oneshot::channel();
    peer_mgr_tx
        .send(PeerManagerCommand::RuntimeConfigSnapshot { reply: reply_tx })
        .await
        .map_err(|e| format!("send to peer manager failed: {e}"))?;
    let snapshot = reply_rx
        .await
        .map_err(|e| format!("peer manager dropped runtime snapshot reply: {e}"))??;
    let mut config = Config::load_toml_with_diagnostics(&snapshot.toml, "runtime config snapshot")?;
    config.policy.rpol_files = snapshot.rpol_files;
    config.policy.rpol = snapshot.rpol;
    Ok(config)
}

/// Reconstruct the SIGHUP runtime baseline without rereading external sources.
pub(crate) async fn runtime_config_snapshot_accepted(
    peer_mgr_tx: &mpsc::Sender<PeerManagerCommand>,
    accepted: &AcceptedConfigSnapshot,
    live_bindings: &rustbgpd_policy::datasets::DatasetBindings,
) -> ReloadDispatch<Result<Config, String>, String> {
    let (reply_tx, reply_rx) = oneshot::channel();
    let permit = match peer_mgr_tx.reserve().await {
        Ok(permit) => permit,
        Err(error) => return ReloadDispatch::NotAccepted(error.to_string()),
    };
    permit.send(PeerManagerCommand::RuntimeConfigSnapshot { reply: reply_tx });
    let reply = reply_rx.await;
    if sighup_ack_fault("runtime_snapshot") {
        return ReloadDispatch::AcknowledgementLost;
    }
    match reply {
        Ok(Ok(snapshot)) => ReloadDispatch::Replied(accepted.runtime_config_without_sources(
            &snapshot.toml,
            &snapshot.rpol_files,
            snapshot.rpol,
            live_bindings,
        )),
        Ok(Err(error)) => ReloadDispatch::Replied(Err(error)),
        Err(_) => ReloadDispatch::AcknowledgementLost,
    }
}

/// Reconstruct the transaction-editing document without external-source reads
/// or policy resolution. Unlike the SIGHUP baseline above, this value is only
/// serialized or edited before the executor performs its normal validation.
/// The document cannot hold the compiled `.rpol` policies that run with it, so
/// they are returned beside it for a caller that restores this config later.
pub(crate) async fn transaction_config_snapshot_accepted(
    peer_mgr_tx: &mpsc::Sender<PeerManagerCommand>,
    accepted: &AcceptedConfigSnapshot,
) -> Result<(Config, rustbgpd_policy::rpol::RpolPolicySet), String> {
    let (reply_tx, reply_rx) = oneshot::channel();
    peer_mgr_tx
        .send(PeerManagerCommand::RuntimeConfigSnapshot { reply: reply_tx })
        .await
        .map_err(|e| format!("send to peer manager failed: {e}"))?;
    let snapshot = reply_rx
        .await
        .map_err(|e| format!("peer manager dropped runtime snapshot reply: {e}"))??;
    let config =
        accepted.transaction_config_without_sources(&snapshot.toml, &snapshot.rpol_files)?;
    Ok((config, snapshot.rpol))
}

fn fib_table_snapshots(tables: &[config::FibTableConfig]) -> Vec<FibTableSnapshot> {
    tables
        .iter()
        .map(|table| FibTableSnapshot {
            name: table.name.clone(),
            table_id: table.table_id,
            metric: table.metric,
            protocol: table.protocol,
            resolve_via_table: table.resolve_via_table,
            families: table.families.clone(),
            allowed_peer_groups: table.allowed_peer_groups.clone(),
            policy: table.policy.clone(),
            allow_default_route: table.allow_default_route,
            preferred_sources: table.preferred_sources.clone(),
            allowed_neighbors: table.allowed_neighbors.clone(),
            max_routes: table.max_routes,
            maximum_paths: table.maximum_paths,
            maximum_paths_ebgp: table.maximum_paths_ebgp,
            maximum_paths_ibgp: table.maximum_paths_ibgp,
        })
        .collect()
}

fn take_config_event_ack(event: &mut ConfigEvent) -> Option<ConfigPersistAck> {
    match event {
        ConfigEvent::FibTablesReplaced { ack, .. }
        | ConfigEvent::PresenceAwareNeighborAdded { ack, .. }
        | ConfigEvent::NeighborDeleted { ack, .. }
        | ConfigEvent::InterfaceOnlyNeighborDeleted { ack, .. }
        | ConfigEvent::DynamicNeighborAdded { ack, .. }
        | ConfigEvent::DynamicNeighborDeleted { ack, .. }
        | ConfigEvent::ConfigTransactionCommitted { ack, .. }
        | ConfigEvent::SetPolicy { ack, .. }
        | ConfigEvent::DeletePolicy { ack, .. }
        | ConfigEvent::SetNeighborSet { ack, .. }
        | ConfigEvent::DeleteNeighborSet { ack, .. }
        | ConfigEvent::SetGlobalImportChain { ack, .. }
        | ConfigEvent::SetGlobalExportChain { ack, .. }
        | ConfigEvent::ClearGlobalImportChain { ack, .. }
        | ConfigEvent::ClearGlobalExportChain { ack, .. }
        | ConfigEvent::SetNeighborImportChain { ack, .. }
        | ConfigEvent::SetNeighborExportChain { ack, .. }
        | ConfigEvent::ClearNeighborImportChain { ack, .. }
        | ConfigEvent::ClearNeighborExportChain { ack, .. }
        | ConfigEvent::SetPeerGroup { ack, .. }
        | ConfigEvent::DeletePeerGroup { ack, .. }
        | ConfigEvent::SetNeighborPeerGroup { ack, .. }
        | ConfigEvent::ClearNeighborPeerGroup { ack, .. } => ack.take(),
    }
}

async fn set_pm_fib_tables_snapshot(
    peer_mgr_tx: &mpsc::Sender<PeerManagerCommand>,
    tables: &[config::FibTableConfig],
) -> ReloadDispatch<(), String> {
    dispatch_actor_step(peer_mgr_tx, |reply| {
        PeerManagerCommand::SetFibTablesSnapshot {
            tables: fib_table_snapshots(tables),
            reply,
        }
    })
    .await
}

/// What the bridge should do with its held snapshot after an acknowledged
/// config event.
enum AckedPersistOutcome {
    /// Publication settled. Authority adoption must precede the reply.
    /// The candidate is on disk; adopt it as the bridge snapshot.
    Settled {
        outcome: ConfigPersistCommitOutcome,
        reply: oneshot::Sender<ConfigPersistCommitOutcome>,
    },
    /// Staging was rejected or the runtime owner discarded its stage.
    /// Nothing was written; keep the previous snapshot.
    Rejected,
    /// The persister is gone; the bridge has nothing left to do.
    PersisterLost,
}

async fn persister_round_trip(
    rx: oneshot::Receiver<ConfigPersistCommitOutcome>,
) -> Result<ConfigPersistCommitOutcome, ()> {
    rx.await.map_err(|_| ())
}

/// Drive one acknowledged config event through the persister.
///
/// The two-phase form is the contract that makes a rejected mutation
/// invisible: the candidate is durably staged and acknowledged *before* the
/// caller touches runtime state, so a persistence failure is reported while
/// the live sessions, their counters, and their metric series are still
/// untouched. The caller then either returns its commit channel — publishing
/// the staged write — or drops it, discarding the stage.
async fn persist_acknowledged(
    mutation_tx: &mpsc::Sender<ConfigMutation>,
    candidate: Arc<AcceptedConfigSnapshot>,
    ack: ConfigPersistAck,
) -> AckedPersistOutcome {
    let (reply, principal, staged_commit) = match ack {
        ConfigPersistAck::Immediate(reply) => (reply, None, false),
        ConfigPersistAck::Staged {
            staged,
            commit,
            principal,
        } => {
            let (stage_ack_tx, stage_ack_rx) = oneshot::channel();
            if mutation_tx
                .send(ConfigMutation::StageConfigAck(
                    Arc::clone(&candidate),
                    stage_ack_tx,
                ))
                .await
                .is_err()
            {
                let _ = staged.send(Err(ConfigPersistError::Write(
                    "config persister unavailable".to_string(),
                )));
                return AckedPersistOutcome::PersisterLost;
            }
            let stage_result = stage_ack_rx
                .await
                .map_err(|_| "config persister dropped staging acknowledgement".to_string())
                .and_then(|result| result);
            let stage_ok = stage_result.is_ok();
            let _ = staged.send(stage_result.map_err(ConfigPersistError::Write));
            if !stage_ok {
                return AckedPersistOutcome::Rejected;
            }

            // The caller is applying its runtime change. A dropped commit channel
            // means that apply failed, or the caller is gone: either way the staged
            // write must not land.
            // A dropped commit channel proves the runtime owner never asked
            // the persister to publish this stage.
            let Ok(reply) = commit.await else {
                let _ = mutation_tx.send(ConfigMutation::DiscardStagedConfig).await;
                return AckedPersistOutcome::Rejected;
            };
            (reply, principal, true)
        }
    };

    if !staged_commit {
        // Single-phase: the caller owns its own apply/rollback executor and
        // asked for one durable write with one acknowledgement.
        let (persist_ack_tx, persist_ack_rx) = oneshot::channel();
        if let Err(error) = mutation_tx
            .send(ConfigMutation::ReplaceConfigAck(candidate, persist_ack_tx))
            .await
        {
            let ConfigMutation::ReplaceConfigAck(_, persist_ack) = error.0 else {
                unreachable!("rejected mutation must be ReplaceConfigAck")
            };
            let _ = persist_ack.send(ConfigPersistCommitOutcome::NotPublished(
                "persister rejected replacement pre-publication".to_string(),
            ));
        }
        return match persister_round_trip(persist_ack_rx).await {
            Ok(outcome) => AckedPersistOutcome::Settled { outcome, reply },
            Err(()) => AckedPersistOutcome::PersisterLost,
        };
    }

    let (commit_ack_tx, commit_ack_rx) = oneshot::channel();
    if let Err(error) = mutation_tx
        .send(ConfigMutation::CommitStagedConfig(commit_ack_tx, principal))
        .await
    {
        let ConfigMutation::CommitStagedConfig(commit_ack, _) = error.0 else {
            unreachable!("rejected mutation must be CommitStagedConfig")
        };
        let _ = commit_ack.send(ConfigPersistCommitOutcome::NotPublished(
            "persister rejected staged commit pre-publication".to_string(),
        ));
    }
    match persister_round_trip(commit_ack_rx).await {
        Ok(outcome) => AckedPersistOutcome::Settled { outcome, reply },
        Err(()) => AckedPersistOutcome::PersisterLost,
    }
}

/// Bridge between gRPC config events, SIGHUP-driven snapshot
/// replacements, and the on-disk persister. The bridge owns the
/// authoritative pre-persist snapshot — both inputs route through
/// here so the snapshot, the persister, and downstream consumers
/// stay consistent.
///
/// Two inputs:
///   * `event_rx` — per-mutation events from the gRPC layer. Each
///     event is folded onto the bridge-held snapshot via
///     `apply_config_event`, then the full result is forwarded to
///     the persister as `ReplaceConfig`.
///   * `bridge_replace_rx` — SIGHUP-reloaded desired snapshots. The
///     bridge swaps its held snapshot and forwards a no-persist
///     refresh to the persister so future gRPC mutations apply on top
///     of the operator's edited TOML without writing a pinned runtime
///     snapshot back to disk.
///
/// Replacement is `biased` over events so a backlog of events
/// cannot delay reload visibility — without this, an operator who
/// SIGHUPs while gRPC is hammering policy mutations would see the
/// reload sit behind the queue and the next mutation would still
/// apply to the stale pre-reload base.
///
/// Persister send failure (`mutation_tx` closed or full past the
/// task's tolerance) terminates the bridge — the persister task is
/// dead, the daemon is shutting down, and there's nothing useful
/// left to do here.
pub(crate) struct AcceptedBridgeReplacement {
    snapshot: Arc<AcceptedConfigSnapshot>,
    adopted: oneshot::Sender<ReloadDispatch<(), String>>,
}

#[cfg(test)]
impl AcceptedBridgeReplacement {
    pub(crate) fn for_test(
        snapshot: Arc<AcceptedConfigSnapshot>,
        adopted: oneshot::Sender<ReloadDispatch<(), String>>,
    ) -> Self {
        Self { snapshot, adopted }
    }

    pub(crate) fn into_adoption_reply(self) -> oneshot::Sender<ReloadDispatch<(), String>> {
        self.adopted
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "single serialized bridge loop makes authority adoption ordering explicit"
)]
pub(crate) async fn run_config_bridge_accepted(
    mut event_rx: mpsc::Receiver<rustbgpd_api::peer_types::ConfigEvent>,
    mut bridge_replace_rx: mpsc::Receiver<AcceptedBridgeReplacement>,
    mutation_tx: mpsc::Sender<ConfigMutation>,
    accepted_tx: watch::Sender<Arc<AcceptedConfigSnapshot>>,
) {
    let mut current = accepted_tx.borrow().clone();
    let mut event_rx_open = true;
    let mut bridge_replace_rx_open = true;
    loop {
        if !event_rx_open && !bridge_replace_rx_open {
            break;
        }

        tokio::select! {
            biased;
            replace = bridge_replace_rx.recv(), if bridge_replace_rx_open => {
                match replace {
                    Some(replacement) => {
                        let new_snapshot = replacement.snapshot;
                        let permit = match mutation_tx.reserve().await {
                            Ok(permit) => permit,
                            Err(error) => {
                                let _ = replacement.adopted.send(ReloadDispatch::NotAccepted(error.to_string()));
                                break;
                            }
                        };
                        let (persister_adopted, persister_adopted_rx) = oneshot::channel();
                        permit.send(ConfigMutation::AdoptReloadSnapshot {
                            snapshot: Arc::clone(&new_snapshot),
                            adopted: persister_adopted,
                        });
                        if persister_adopted_rx.await.is_err() {
                            let _ = replacement.adopted.send(ReloadDispatch::AcknowledgementLost);
                            break;
                        }
                        crate::log_config_advisories(
                            new_snapshot.config_ref(),
                            Some(current.config_ref()),
                        );
                        current = new_snapshot;
                        accepted_tx.send_replace(Arc::clone(&current));
                        if sighup_ack_fault("bridge") {
                            drop(replacement.adopted);
                            continue;
                        }
                        let _ = replacement.adopted.send(ReloadDispatch::Replied(()));
                    }
                    None => bridge_replace_rx_open = false,
                }
            }
            event = event_rx.recv(), if event_rx_open => {
                match event {
                    Some(mut event) => {
                        let event_ack = take_config_event_ack(&mut event);
                        // Apply to a candidate clone and commit only on success,
                        // so a validation failure can't leave the live snapshot
                        // partially mutated (poisoned) for the next event.
                        let candidate_result = if let ConfigEvent::ConfigTransactionCommitted {
                            candidate_toml,
                            ..
                        } = &event
                        {
                            current.derive_toml_without_sources(
                                candidate_toml,
                                "committed config transaction",
                            )
                            .map_err(CatalogMutationError::invalid)
                        } else if let Err(error) =
                            precheck_catalog_delete(current.config_ref(), &event)
                        {
                            Err(error)
                        } else {
                            let mut candidate = current.config();
                            match apply_config_event(&mut candidate, &event) {
                                Ok(()) => current
                                    .derive_config(candidate)
                                    .map_err(CatalogMutationError::invalid),
                                // Staging now runs before the caller's runtime
                                // change, so this is where a bad request is
                                // caught. Carry the same typed error the
                                // runtime apply would have produced so the
                                // caller keeps its NOT_FOUND / INVALID_ARGUMENT
                                // answer instead of reporting a persistence
                                // fault for a request that was simply wrong.
                                Err(error) => Err(catalog_config_error(error)),
                            }
                        };
                        let candidate = match candidate_result {
                            Ok(candidate) => candidate,
                            Err(error) => {
                            error!(error = %error, "rejected config event before persistence");
                            if let Some(ack) = event_ack {
                                match ack {
                                    ConfigPersistAck::Staged { staged, .. } => {
                                        let _ = staged.send(Err(ConfigPersistError::Rejected(error)));
                                    }
                                    ConfigPersistAck::Immediate(reply) => {
                                        let _ = reply.send(ConfigPersistCommitOutcome::NotPublished(
                                            error.to_string(),
                                        ));
                                    }
                                }
                            }
                            continue;
                            }
                        };
                        let Some(ack) = event_ack else {
                            error!("dropping config event without persistence acknowledgement");
                            continue;
                        };
                        match persist_acknowledged(&mutation_tx, Arc::clone(&candidate), ack).await {
                            AckedPersistOutcome::Settled { outcome, reply } => {
                                // The candidate is on disk; adopt it as the bridge snapshot.
                                if matches!(
                                    outcome,
                                    ConfigPersistCommitOutcome::PublishedDurable
                                        | ConfigPersistCommitOutcome::PublicationAmbiguous(_)
                                ) {
                                    crate::log_config_advisories(
                                        candidate.config_ref(),
                                        Some(current.config_ref()),
                                    );
                                    current = candidate;
                                    accepted_tx.send_replace(Arc::clone(&current));
                                }
                                // Both bridge and persister authority are
                                // updated before the owner can observe the
                                // terminal publication result.
                                let _ = reply.send(outcome);
                            }
                            // Nothing was written; keep the previous snapshot.
                            AckedPersistOutcome::Rejected => {}
                            AckedPersistOutcome::PersisterLost => break,
                        }
                    }
                    None => event_rx_open = false,
                }
            }
        }
    }
}

#[cfg(test)]
pub(crate) async fn run_config_bridge(
    event_rx: mpsc::Receiver<rustbgpd_api::peer_types::ConfigEvent>,
    bridge_replace_rx: mpsc::UnboundedReceiver<Box<Config>>,
    mutation_tx: mpsc::Sender<ConfigMutation>,
    initial: Config,
) {
    let initial = AcceptedConfigSnapshot::from_config_for_test(initial);
    let (accepted_tx, _accepted_rx) = watch::channel(Arc::clone(&initial));
    let (replace_tx, accepted_replace_rx) = mpsc::channel(1);
    tokio::spawn(async move {
        let mut bridge_replace_rx = bridge_replace_rx;
        while let Some(config) = bridge_replace_rx.recv().await {
            let (adopted, _adopted_rx) = oneshot::channel();
            if replace_tx
                .send(AcceptedBridgeReplacement {
                    snapshot: initial
                        .derive_config(*config)
                        .expect("test config serializes"),
                    adopted,
                })
                .await
                .is_err()
            {
                break;
            }
        }
    });
    run_config_bridge_accepted(event_rx, accepted_replace_rx, mutation_tx, accepted_tx).await;
}

/// Acknowledge a freshly reloaded authority across every runtime consumer.
///
/// Order matters. Both private control lanes are lossless capacity-one
/// channels; a send can fail only on receiver-drop (the owning peer-manager
/// or bridge task is dead). Sending the peer
/// manager first means the authoritative runtime view always advances
/// first.
///
/// The bridge — not a direct persister send — is the right
/// destination for the reloaded desired snapshot. `reload_config`
/// may pin restart-required fields back in the runtime snapshot, but
/// the bridge/persister must refresh their base from the operator's
/// edited TOML without writing the pinned runtime view back to disk.
/// Otherwise an edit-then-restart workflow gets destroyed by SIGHUP
/// and the next gRPC mutation applies to the wrong base.
///
/// Both `Err` returns name the failing stage (`peer_mgr_snapshot` or
/// `config_bridge`) so the caller's log line carries actionable
/// context. The "in-memory config not advanced" decision is the
/// caller's — leaving it explicit at the call site keeps the SIGHUP
/// retry semantics readable.
///
/// This remains async because it waits for both the peer-manager snapshot
/// assignment and the bridge's accepted-snapshot adoption acknowledgements.
#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "one owned finalizer carries the runtime snapshot and trace through ordered acknowledgements"
)]
pub(crate) async fn finalize_sighup_authority(
    operation: &OwnedRuntimeConfigOperation,
    peer_mgr_tx: &mpsc::Sender<PeerManagerCommand>,
    publication: ConfiguredOwnerPublicationReceipt,
    mut authority: SighupAuthority,
    peer_mgr_internal_tx: &mpsc::Sender<InternalCommand>,
    bridge_replace_tx: &mpsc::Sender<AcceptedBridgeReplacement>,
    dialout_manager: &Arc<tokio::sync::Mutex<rustbgpd_api::gnmi_dialout::DialoutManager>>,
    trace: Option<&SighupReloadTraceHandle>,
) -> OwnedRuntimeConfigOutcome<SighupAuthority, SighupReloadError> {
    operation.advance_phase(RuntimeConfigSettlementPhase::SettlingRollback);
    let fenced = |bucket, reason, fence_reason| {
        operation.record_sighup_recovery_step(bucket);
        OwnedRuntimeConfigOutcome::Fenced {
            error: SighupReloadError::Failed(ReloadStepFailure {
                bucket,
                target: String::new(),
                error: reason,
            }),
            reason: fence_reason,
        }
    };
    // Acknowledge the snapshot so the caller (holding the FIB coordinator lock)
    // doesn't release the lock until the peer manager has actually assigned
    // `current_config`. Otherwise a following gRPC FIB-table CRUD could enqueue
    // its own snapshot on the separate peer-manager channel and have it
    // overtaken by this one, reverting the just-applied table set.
    let (ack_tx, ack_rx) = oneshot::channel();
    if peer_mgr_internal_tx
        .send(InternalCommand::ReplaceConfigSnapshot {
            config: Box::new(authority.runtime.clone()),
            deletions: std::mem::take(&mut authority.deletions),
            ack: Some(ack_tx),
        })
        .await
        .is_err()
    {
        return fenced(
            "peer_mgr_snapshot",
            ReloadStepError::NotAccepted("peer manager snapshot command was not accepted".into()),
            RuntimeConfigFenceReason::KnownDivergence,
        );
    }
    match ack_rx.await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => {
            return fenced(
                "peer_mgr_snapshot",
                ReloadStepError::Rejected(error),
                RuntimeConfigFenceReason::KnownDivergence,
            );
        }
        Err(_) => {
            return fenced(
                "peer_mgr_snapshot",
                ReloadStepError::AcknowledgementLost,
                RuntimeConfigFenceReason::AcknowledgementLost,
            );
        }
    }
    operation.mark_sighup_accepted_effect();
    if let Some(trace) = trace {
        let mut trace = trace.lock().expect("SIGHUP trace poisoned");
        let srv6_pending = std::mem::take(&mut trace.srv6_effects_pending);
        for effect in srv6_pending {
            trace.applied(effect.bucket, effect.target);
        }
        if trace.dynamic_replacement_pending {
            trace.applied("dynamic_neighbors.replace", "[[dynamic_neighbors]]");
        }
        if trace.bmp_pending {
            trace.applied("bmp.apply", "[bmp]");
        }
        if trace.dynamic_limit_snapshot_pending {
            trace.applied("dynamic_neighbor_limit.apply", "[global]");
        }
        if trace.explain_snapshot_pending {
            trace.applied("policy.explain.sync", "[policy.explain]");
        }
        if trace.reject_retention_snapshot_pending {
            trace.applied("policy.explain.sync", "[policy.reject_retention]");
        }
        if trace.networks_snapshot_pending {
            trace.applied("networks.apply", "[[networks]]");
        }
    }
    let (adopted, adopted_rx) = oneshot::channel();
    if bridge_replace_tx
        .send(AcceptedBridgeReplacement {
            snapshot: Arc::clone(&authority.desired),
            adopted,
        })
        .await
        .is_err()
    {
        return fenced(
            "config_bridge",
            ReloadStepError::NotAccepted("config bridge adoption was not accepted".into()),
            RuntimeConfigFenceReason::KnownDivergence,
        );
    }
    match adopted_rx.await {
        Ok(ReloadDispatch::Replied(())) => operation.mark_sighup_accepted_effect(),
        Ok(ReloadDispatch::NotAccepted(error)) => {
            return fenced(
                "config_persister",
                ReloadStepError::NotAccepted(error),
                RuntimeConfigFenceReason::KnownDivergence,
            );
        }
        Ok(ReloadDispatch::AcknowledgementLost) | Err(_) => {
            return fenced(
                "config_bridge",
                ReloadStepError::AcknowledgementLost,
                RuntimeConfigFenceReason::AcknowledgementLost,
            );
        }
    }

    // Per-peer `log_level` is a LIVE field (reload matrix): replace the
    // live per-peer levels so edits reach running sessions without a
    // restart. This is the single choke point every successful reload flows
    // through, so it catches a log_level change regardless of which diff
    // bucket carried it. Levels come from the operator's on-disk `desired`
    // config (the live intent for this live field); the `RUST_LOG` base is
    // not touched. Reapplying identical levels is a no-op; a malformed level
    // leaves the live levels untouched. A failure here leaves the adopted
    // config and tracing projection divergent, so the owner fences rather
    // than claiming acknowledged authority.
    if let Err(error) =
        rustbgpd_telemetry::reload_per_peer_levels(&authority.desired.per_peer_log_levels())
    {
        return fenced(
            "peer_tracing",
            ReloadStepError::Rejected(error.to_string()),
            RuntimeConfigFenceReason::KnownDivergence,
        );
    }

    dialout_manager
        .lock()
        .await
        .apply(&authority.dialout_targets);
    if let Some(trace) = trace {
        let mut trace = trace.lock().expect("SIGHUP trace poisoned");
        if trace.dialout_targets_pending {
            trace.applied("gnmi_dialout.apply", "[gnmi_dialout]");
        }
    }
    if let Err((error, reason)) = dispatch_configured_owner_publication(
        peer_mgr_tx,
        OWNER_PUBLICATION_TIMEOUT,
        None,
        ConfiguredOwnerPublicationOperation::Publish(publication),
    )
    .await
    .settlement_result()
    {
        return fenced(
            "configured_owner_publication",
            ReloadStepError::Rejected(error.to_string()),
            reason,
        );
    }
    if let Some(trace) = trace {
        settle_bfd_reload_again(trace, &authority);
    }
    OwnedRuntimeConfigOutcome::AcknowledgedAuthority(authority)
}

/// Reload configuration from disk and reconcile runtime state.
///
/// Applies in dependency order:
/// 1. Add or change neighbor sets, named policies, peer groups, then
///    global chain references — additions and edits first so later
///    referrers resolve cleanly.
/// 2. Reconcile `[[neighbors]]` (existing path).
/// 3. Hot-apply implicit receiver-behavior knobs if they changed.
/// 4. Remove obsolete peer groups, named policies, and neighbor sets
///    in reverse-dependency order so a `still referenced` rejection
///    doesn't fire transiently.
///
/// Most `[global]` fields, `[rpki]`, `[mrt]`, and
/// `[global.telemetry.grpc_*]` sections still require a full restart;
/// this function logs them and pins the in-memory snapshot back to the
/// live listener state for the gRPC sections (so the next reload keeps
/// comparing against what the listener actually serves).
#[cfg(test)]
fn explicit_tier_test_toml(source: &str) -> String {
    if source.contains("[security.grpc") {
        source.to_string()
    } else {
        crate::test_support::tier_authorized_uds_test_config(source)
    }
}

#[cfg(test)]
fn write_tier_test_config(path: &std::path::Path, source: &str) {
    std::fs::write(path, explicit_tier_test_toml(source)).unwrap();
}

#[cfg(test)]
fn load_tier_test_config(path: &std::path::Path) -> Config {
    let source = std::fs::read_to_string(path).unwrap();
    write_tier_test_config(path, &source);
    let config = Config::load_with_diagnostics(path.to_str().unwrap()).unwrap();
    crate::test_support::assert_tier_authorized_test_config(&config);
    config
}

#[cfg(test)]
fn load_tier_test_toml(source: &str, source_name: &str) -> Config {
    let source = explicit_tier_test_toml(source);
    let config = Config::load_toml_with_diagnostics(&source, source_name).unwrap();
    crate::test_support::assert_tier_authorized_test_config(&config);
    config
}

#[cfg(test)]
pub(crate) async fn reload_config(
    config_path: &str,
    current: &Config,
    live_grpc_tcp: Option<&config::GrpcTcpListenerConfig>,
    live_grpc_uds: Option<&config::GrpcUdsListenerConfig>,
    peer_mgr_tx: &mpsc::Sender<PeerManagerCommand>,
    fib_cmd_tx: Option<&mpsc::Sender<FibRuntimeCommand>>,
    evpn_runtime_apply: Option<&EvpnRuntimeReloadApply>,
) -> SighupReloadOutcome {
    reload_config_recorded(
        config_path,
        current,
        live_grpc_tcp,
        live_grpc_uds,
        peer_mgr_tx,
        fib_cmd_tx,
        evpn_runtime_apply,
        None,
    )
    .await
}

#[cfg(test)]
#[expect(
    clippy::too_many_arguments,
    reason = "test driver accepts the optional SIGHUP receipt"
)]
async fn reload_config_recorded(
    config_path: &str,
    current: &Config,
    live_grpc_tcp: Option<&config::GrpcTcpListenerConfig>,
    live_grpc_uds: Option<&config::GrpcUdsListenerConfig>,
    peer_mgr_tx: &mpsc::Sender<PeerManagerCommand>,
    fib_cmd_tx: Option<&mpsc::Sender<FibRuntimeCommand>>,
    evpn_runtime_apply: Option<&EvpnRuntimeReloadApply>,
    trace: Option<SighupReloadTraceHandle>,
) -> SighupReloadOutcome {
    reload_config_recorded_with_internal(
        config_path,
        current,
        live_grpc_tcp,
        live_grpc_uds,
        peer_mgr_tx,
        None,
        fib_cmd_tx,
        evpn_runtime_apply,
        trace,
        None,
    )
    .await
}

/// [`reload_config_recorded`] carrying the peer manager's internal channel so
/// a generation step can run, as production does.
#[cfg(test)]
#[expect(
    clippy::too_many_arguments,
    reason = "test helper mirrors the recorded reload's optional channel set"
)]
async fn reload_config_recorded_with_internal(
    config_path: &str,
    current: &Config,
    live_grpc_tcp: Option<&config::GrpcTcpListenerConfig>,
    live_grpc_uds: Option<&config::GrpcUdsListenerConfig>,
    peer_mgr_tx: &mpsc::Sender<PeerManagerCommand>,
    peer_mgr_internal_tx: Option<&mpsc::Sender<InternalCommand>>,
    fib_cmd_tx: Option<&mpsc::Sender<FibRuntimeCommand>>,
    evpn_runtime_apply: Option<&EvpnRuntimeReloadApply>,
    trace: Option<SighupReloadTraceHandle>,
    running_cluster_id: Option<std::net::Ipv4Addr>,
) -> SighupReloadOutcome {
    let config_path = std::path::Path::new(config_path);
    let source = std::fs::read_to_string(config_path).unwrap();
    write_tier_test_config(config_path, &source);
    let desired = Arc::new(
        AcceptedConfigSnapshot::load_for_reload(
            config_path,
            &AcceptedConfigSnapshot::from_config_for_test(current.clone()),
            &current.policy.dataset_bindings,
        )
        .expect("test reload config must parse"),
    );
    Box::pin(reload_config_with_tcp_ao_recorded(
        SighupReloadPlan {
            baseline_runtime: current.clone(),
            desired,
            honor_redrive: HonorRedrive::default(),
            running_cluster_id,
        },
        live_grpc_tcp,
        live_grpc_uds,
        peer_mgr_tx,
        peer_mgr_internal_tx,
        None,
        fib_cmd_tx,
        evpn_runtime_apply,
        None,
        None,
        trace,
    ))
    .await
}
#[cfg(test)]
#[expect(
    clippy::too_many_arguments,
    reason = "the wrapper keeps the existing reload handle set for callers without a receipt"
)]
pub(crate) async fn reload_config_with_tcp_ao(
    plan: SighupReloadPlan,
    live_grpc_tcp: Option<&config::GrpcTcpListenerConfig>,
    live_grpc_uds: Option<&config::GrpcUdsListenerConfig>,
    peer_mgr_tx: &mpsc::Sender<PeerManagerCommand>,
    peer_mgr_internal_tx: Option<&mpsc::Sender<InternalCommand>>,
    rib_tx: Option<&mpsc::Sender<rustbgpd_rib::RibUpdate>>,
    fib_cmd_tx: Option<&mpsc::Sender<FibRuntimeCommand>>,
    evpn_runtime_apply: Option<&EvpnRuntimeReloadApply>,
    tcp_ao_listener: Option<&TcpAoListenerHandle>,
    operation: Option<&OwnedRuntimeConfigOperation>,
) -> SighupReloadOutcome {
    reload_config_with_tcp_ao_recorded(
        plan,
        live_grpc_tcp,
        live_grpc_uds,
        peer_mgr_tx,
        peer_mgr_internal_tx,
        rib_tx,
        fib_cmd_tx,
        evpn_runtime_apply,
        tcp_ao_listener,
        operation,
        None,
    )
    .await
}

#[expect(
    clippy::too_many_arguments,
    reason = "the recorded reload threads the caller's live handles without a new context struct"
)]
pub(crate) async fn reload_config_with_tcp_ao_recorded(
    plan: SighupReloadPlan,
    live_grpc_tcp: Option<&config::GrpcTcpListenerConfig>,
    live_grpc_uds: Option<&config::GrpcUdsListenerConfig>,
    peer_mgr_tx: &mpsc::Sender<PeerManagerCommand>,
    peer_mgr_internal_tx: Option<&mpsc::Sender<InternalCommand>>,
    rib_tx: Option<&mpsc::Sender<rustbgpd_rib::RibUpdate>>,
    fib_cmd_tx: Option<&mpsc::Sender<FibRuntimeCommand>>,
    evpn_runtime_apply: Option<&EvpnRuntimeReloadApply>,
    tcp_ao_listener: Option<&TcpAoListenerHandle>,
    operation: Option<&OwnedRuntimeConfigOperation>,
    trace: Option<SighupReloadTraceHandle>,
) -> SighupReloadOutcome {
    // The settle path awaits a listener restore, which makes the whole reload
    // future large; keep it boxed so every caller's stack frame stays small.
    let outcome = Box::pin(async {
        let admission_hold = Arc::default();
        let adds_vrf = has_new_vrf(&plan.baseline_runtime, plan.desired.config_ref());
        let mut outcome = Box::pin(reload_config_with_tcp_ao_recorded_inner(
            plan,
            &admission_hold,
            live_grpc_tcp,
            live_grpc_uds,
            peer_mgr_tx,
            peer_mgr_internal_tx,
            rib_tx,
            fib_cmd_tx,
            evpn_runtime_apply,
            tcp_ao_listener,
            operation,
            trace.clone(),
        ))
        .await;
        if let SighupReloadOutcome::Acknowledged(authority) = &mut outcome {
            authority.admission_hold = admission_hold;
            if let (Some(trace), Some(tx)) = (&trace, peer_mgr_internal_tx) {
                recheck_pending_stops(trace, tx).await;
            }
        } else if adds_vrf && let Some(tx) = peer_mgr_internal_tx {
            // The preflight may have opened it; the file is not in force.
            let _ = tx.send(InternalCommand::ParkVrfs).await;
        }
        outcome
    })
    .await;
    if let SighupReloadOutcome::Acknowledged(authority) = &outcome {
        for handle in authority.runtime.policy.dataset_bindings.handles() {
            handle.clear_error();
        }
    }
    outcome
}

/// Later sequential steps can outlast a stop that found no room at first.
/// Drop each one its session has taken since, as the generation does before
/// it replies. Without an answer the receipt keeps them all.
async fn recheck_pending_stops(
    trace: &SighupReloadTraceHandle,
    tx: &mpsc::Sender<InternalCommand>,
) {
    let recorded = {
        let trace = trace.lock().expect("SIGHUP trace poisoned");
        trace.route == Some("sequential")
            && (trace.planned.iter()).any(|effect| effect.bucket == "neighbors.stop")
    };
    let (reply, pending) = oneshot::channel();
    if !recorded
        || tx
            .send(InternalCommand::PendingStops { reply })
            .await
            .is_err()
    {
        return;
    }
    if let Ok(pending) = pending.await {
        let pending: BTreeSet<_> = pending.iter().map(ToString::to_string).collect();
        (trace.lock().expect("SIGHUP trace poisoned").planned)
            .retain(|effect| effect.bucket != "neighbors.stop" || pending.contains(&effect.target));
    }
}

#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "the recorded reload keeps the existing ordered executor and its optional receipt together"
)]
async fn reload_config_with_tcp_ao_recorded_inner(
    plan: SighupReloadPlan,
    admission_hold: &Arc<()>,
    live_grpc_tcp: Option<&config::GrpcTcpListenerConfig>,
    live_grpc_uds: Option<&config::GrpcUdsListenerConfig>,
    peer_mgr_tx: &mpsc::Sender<PeerManagerCommand>,
    peer_mgr_internal_tx: Option<&mpsc::Sender<InternalCommand>>,
    rib_tx: Option<&mpsc::Sender<rustbgpd_rib::RibUpdate>>,
    fib_cmd_tx: Option<&mpsc::Sender<FibRuntimeCommand>>,
    evpn_runtime_apply: Option<&EvpnRuntimeReloadApply>,
    tcp_ao_listener: Option<&TcpAoListenerHandle>,
    operation: Option<&OwnedRuntimeConfigOperation>,
    trace: Option<SighupReloadTraceHandle>,
) -> SighupReloadOutcome {
    let current = &plan.baseline_runtime;
    let desired_snapshot = plan.desired;
    let mut progress = SighupMutationProgress::new(operation, false);
    progress.trace = trace;
    // LAN-305: parse dataset contents against the running binding schema, but
    // stage changed data and refresh errors on detached candidate handles.
    // Shared live handles are committed only after the complete no-side-effect
    // preflight below, so a rejected authentication-boundary reload cannot
    // leak new policy data into running chains.
    let mut desired_config = desired_snapshot.config();
    // Later comparisons see no change in a setting that the file only writes
    // out with its default value.
    let mut new_config = config::keep_running_form(&desired_config, current).into_owned();

    let honor_graceful_shutdown_changed =
        new_config.global.honor_graceful_shutdown != current.global.honor_graceful_shutdown;
    let mut honor_blackhole_changed =
        new_config.global.honor_blackhole != current.global.honor_blackhole;
    let blackhole_fib_reload_touches_spawn_gate =
        current.global.install_blackhole_discard || new_config.global.install_blackhole_discard;

    // Flag sections that require restart at ERROR, the documented level for
    // a restart-required edit.
    // Listener settings belong to the sockets captured at startup. Compare
    // against that authority if the reconstructed runtime snapshot differs.
    {
        let mut live_global = std::borrow::Cow::Borrowed(&current.global);
        if live_global.telemetry.grpc_tcp.as_ref() != live_grpc_tcp {
            live_global.to_mut().telemetry.grpc_tcp = live_grpc_tcp.cloned();
        }
        if live_global.telemetry.grpc_uds.as_ref() != live_grpc_uds {
            live_global.to_mut().telemetry.grpc_uds = live_grpc_uds.cloned();
        }
        let mut global_changes =
            config::global_restart_required_changes(&live_global, &new_config.global);
        // RFC 4456: the RIB's reflection mode is fixed at startup. Report a
        // candidate that would enable it through a derived id on every SIGHUP
        // until a restart, using the startup constant rather than the
        // TOML-rebuilt baseline.
        if new_config.global.cluster_id.is_none()
            && live_global.cluster_id.is_none()
            && plan.running_cluster_id.is_none()
            && new_config.cluster_id().is_some()
        {
            global_changes.push(config::derived_cluster_id_change());
        }
        progress.report_restart_changes("[global]", &global_changes);
    }
    progress.report_restart_changes(
        "[rpki]",
        &config::rpki_restart_required_changes(current.rpki.as_ref(), new_config.rpki.as_ref()),
    );
    progress.report_restart_changes(
        "[mrt]",
        &config::mrt_restart_required_changes(current.mrt.as_ref(), new_config.mrt.as_ref()),
    );
    if new_config.flowspec != current.flowspec {
        progress.pending_restart("[flowspec].validation");
        error!(
            "[flowspec] changed — receive-side feasibility validation is configured \
             once at startup. Restart rustbgpd to apply; the RIB keeps its \
             startup validation mode until then."
        );
    }

    // Surface gRPC listener / TLS changes specifically and pin the
    // returned snapshot's listener fields back to what the live
    // listener is actually serving. Two reasons we don't just warn
    // and let the snapshot advance:
    //   1. Without pinning, a SIGHUP that only touches grpc_tcp
    //      moves the in-memory config to the new declared state.
    //      The next reload then compares against the already-
    //      updated snapshot and stops warning, even though the live
    //      listener is still on the prior security mode (cert
    //      rotation, plaintext-to-mTLS migration, etc.).
    //   2. Drift detection should remain observable across every
    //      reload until the daemon is actually restarted.
    if new_config.global.telemetry.grpc_tcp.as_ref() != live_grpc_tcp {
        error!(
            "[global.telemetry.grpc_tcp] differs from the live listener \
             (address / token / TLS / expiry warning window): live listener is unchanged. \
             Restart rustbgpd to apply listener setting changes. Credential \
             bytes behind unchanged token/TLS paths rotate independently \
             on SIGHUP."
        );
    }
    if new_config.global.telemetry.grpc_uds.as_ref() != live_grpc_uds {
        error!(
            "[global.telemetry.grpc_uds] differs from the live listener \
             (path / mode / token): live listener is unchanged. Restart \
             rustbgpd to apply."
        );
    }

    // Pin the remaining startup-owned daemon inventory before validation or
    // any external apply. The desired snapshot still carries the edited TOML
    // so restart intent is preserved and the same drift remains visible on
    // every reload.
    if config::unnumbered_settings_changed(current, &new_config) {
        error!(
            "[global.unnumbered] changed: Router Advertisement discovery takes its settings \
             when it starts. Restart rustbgpd to apply them; interface-only [[neighbors]] \
             still follow this reload."
        );
    }
    pin_unreconciled_daemon_runtime_fields(&mut new_config, current);
    let srv6_runtime_change = config::pin_srv6_runtime_fields(&mut new_config, current);
    new_config.global.telemetry.grpc_tcp = live_grpc_tcp.cloned();
    new_config.global.telemetry.grpc_uds = live_grpc_uds.cloned();
    let (static_mss_pinned, interface_mss_pinned) =
        config::pin_reload_tcp_mss(&mut new_config, current);
    if static_mss_pinned || !interface_mss_pinned.is_empty() {
        progress.pending_restart("[[neighbors]] / [peer_groups.*].tcp_mss");
    }
    if static_mss_pinned {
        error!(
            "tcp_mss differs from the live static-neighbor/listener snapshot: active-open and \
             passive-listener sockets install TCP_MAXSEG only when created. Restart rustbgpd \
             to add, remove, or change a neighbor or peer-group tcp_mss. The running snapshot \
             keeps its startup values for this reload."
        );
    }
    for interface in interface_mss_pinned {
        error!(
            interface,
            "the effective tcp_mss of the interface-only neighbor on this interface changed: \
             sockets take the clamp only when created. Restart rustbgpd to apply it; the \
             running neighbor is kept for this reload."
        );
    }

    // Compile the immutable TCP-AO candidate before TCP-AO inventory pinning,
    // but do not touch a socket or session yet. The fully pinned runtime
    // candidate must pass validation below before the first external mutation.
    let tcp_ao_rotation_plan = if let Some(listener) = tcp_ao_listener {
        match prepare_tcp_ao_rotation_plan(current, &new_config, &listener.status()) {
            Ok(plan) => plan,
            Err(error) => {
                error!(%error, "failed to compile TCP-AO rotation generation");
                return clean_reload_failure("tcp_ao.plan", error);
            }
        }
    } else {
        TcpAoReloadPlan::Unchanged
    };
    if let TcpAoReloadPlan::Unsupported(reason) = &tcp_ao_rotation_plan {
        let retained = tcp_ao_listener.is_some_and(|listener| {
            matches!(
                listener.status().phase,
                TcpAoRotationPhase::AddOnly
                    | TcpAoRotationPhase::AddOnlyFailed
                    | TcpAoRotationPhase::Selecting
                    | TcpAoRotationPhase::AwaitingPeer
                    | TcpAoRotationPhase::SelectionFailed
                    | TcpAoRotationPhase::Deleting
                    | TcpAoRotationPhase::DeleteFailed
            )
        });
        if retained {
            error!(%reason, "TCP-AO reload changed a retained immutable generation; halting before unrelated reload work");
            return clean_reload_failure("tcp_ao.plan", reason.clone());
        }
        error!(%reason, "TCP-AO reload is outside the ordered live-rotation phases; retaining restart-pinned runtime inventory");
    }
    let tcp_ao_rotation_candidate = matches!(&tcp_ao_rotation_plan, TcpAoReloadPlan::Rotation(_));

    // TCP-AO edits outside the successfully committed ordered rotation shapes remain
    // pinned. Static and dynamic pinning run in separate passes, so their
    // combination can synthesize a new authentication-boundary conflict.
    // For example, a desired reload may remove a protected dynamic range and
    // add a plaintext static peer inside it; restoring the live range must
    // not then hot-add that peer without AO. Reject before EVPN or any other
    // runtime actor can mutate so a rejected reload leaves no partial state.
    let tcp_ao_pins = if tcp_ao_rotation_candidate {
        config::TcpAoPins::default()
    } else {
        config::pin_tcp_ao_startup_only_runtime(&mut new_config, current)
    };
    if tcp_ao_pins.neighbors > 0 {
        for field in &tcp_ao_pins.held {
            progress.pending_restart(field);
        }
        error!(
            neighbors = tcp_ao_pins.neighbors,
            "[[neighbors]].tcp_ao is outside the live ordered rotation shapes: \
             restart rustbgpd to add/remove owners or edit/reorder keys. Only deprecated, \
             unselected keys can be deleted live, and add/select/delete cannot be combined. \
             {}",
            config::tcp_ao_pin_message(&tcp_ao_pins.held)
        );
    }

    let pinned_dynamic_tcp_ao = if tcp_ao_rotation_candidate {
        0
    } else {
        match config::pin_dynamic_tcp_ao_startup_only(&mut new_config, current) {
            Ok(count) => count,
            Err(reason) => {
                progress.pending_restart("[[dynamic_neighbors]].tcp_ao");
                error!(
                    reason,
                    "refusing reload before changing dynamic authentication"
                );
                return clean_reload_failure("reload.validate", reason);
            }
        }
    };
    if pinned_dynamic_tcp_ao > 0 {
        progress.pending_restart("[[dynamic_neighbors]].tcp_ao");
        error!(
            ranges = pinned_dynamic_tcp_ao,
            "[[dynamic_neighbors]].tcp_ao is outside the live ordered rotation shapes: \
             protected range CRUD and overlapping replacements remain pinned to the live \
             snapshot. Restart rustbgpd to add, remove, move, edit, or reorder \
             dynamic TCP-AO keys; only deprecated, unselected keys can be deleted live, \
             and add/select/delete cannot be combined. Only tcp_ao stays at the live \
             value; every other co-edited range field (description, peer group, remote \
             ASN, bfd, ...) still applies on this reload."
        );
    }

    let (profiles, held) = config::BfdProfileDiff::project(current, &mut new_config);
    let (held, reload_again) = config::split_held_bfd_profiles(held, &new_config);
    if !held.is_empty() {
        progress.pending_restart("[[bfd_profiles]]");
        error!(
            "{}; keeping their running definitions",
            config::bfd_profile_message(&held)
        );
    }
    if !reload_again.is_empty()
        && let Some(trace) = &progress.trace
    {
        trace
            .lock()
            .expect("SIGHUP trace poisoned")
            .bfd_reload_again = reload_again;
    }

    // Validate the *combined* runtime projection. Both a held IP-VRF and a
    // startup-managed VRF can still own a table the file gives to the FIB.
    let binding_changes = config::managed_svd_binding_changes(current, &new_config);
    let svd_pinned = !binding_changes.is_empty();
    // `ApplyEvpnRuntime` may hold EVPN tables that the peer-manager snapshot
    // does not carry; compare and pin against the committed model.
    let mut running = current.clone();
    if let Some(apply) = evpn_runtime_apply {
        apply.copy_committed_evpn_fields_to(&mut running);
    }
    let mut evpn_restart_pinned = false;
    if svd_pinned {
        for change in &binding_changes {
            progress.pending_restart(change);
            error!("{change} requires restart; keeping the committed EVPN runtime model");
        }
        copy_evpn_runtime_fields(&mut new_config, &running);
        progress.pending_evpn_restart(&new_config, &desired_config);
        evpn_restart_pinned = true;
    }
    if !evpn_restart_pinned && config::evpn_runtime_config_changed(&new_config, &running) {
        let evpn_change_class = config::classify_evpn_runtime_change(&running, &new_config);
        let evpn_actors = match evpn_runtime_apply {
            Some(apply) => apply.evpn_actors(),
            None => config::EvpnActors::of(&running),
        };
        if evpn_actors.missing_for(evpn_change_class, &running, &new_config) {
            error!(
                "EVPN runtime config differs but needs an actor that the daemon starts only \
                 for its startup configuration; restart rustbgpd to apply [[evpn_instances]], \
                 [[evpn_ip_vrfs]], [[ethernet_segments]], or [evpn_core_isolation] edits. \
                 The running EVPN tables stay until then."
            );
            progress.pending_evpn_restart(&running, &desired_config);
            copy_evpn_runtime_fields(&mut new_config, &running);
            evpn_restart_pinned = true;
        }
    }
    if config::pin_managed_netdevs(&mut new_config, current) {
        progress.pending_restart("[managed_netdevs]");
        error!(
            "[managed_netdevs] changed — the ADR-0091 managed-netdev lifecycle \
             reads this table once at startup. Restart rustbgpd to apply; the \
             dataplane keeps reconciling the startup netdev set until then. \
             Changing a protected attribute of an existing link is not \
             repaired by a restart (ADR-0091); delete the link first."
        );
    }
    if desired_config.apply_bum_enforcement != current.apply_bum_enforcement {
        progress.pending_restart("apply_bum_enforcement");
        error!(
            "apply_bum_enforcement differs from the live config: the \
             EVPN dataplane reconciler read this startup-only setting \
             when it was spawned. Restart rustbgpd to apply the Gate 8b \
             kernel-enforcement opt-in."
        );
    }
    // Restart-required sections resolved once at startup: without an
    // explicit pin, a SIGHUP would silently advance the in-memory
    // snapshot to the new declared state while the running subsystem
    // keeps the startup values — the next reload then stops warning
    // even though nothing was applied. Pin each back to the live
    // startup snapshot (the operator's edit survives in the desired
    // on-disk config for the next restart).
    if desired_config.security != current.security {
        progress.pending_restart("[security.grpc]");
        error!(
            "[security.grpc] changed — gRPC authorization enforcement and roles \
             are resolved once at startup when listeners are built. Restart \
             rustbgpd to apply; the live listeners keep their startup \
             authorization until then."
        );
    }
    if desired_config.inbound_admission != current.inbound_admission {
        progress.pending_restart("[inbound_admission]");
        error!(
            "[inbound_admission] changed — the ADR-0120 accept-path limiter is \
             built once at startup. Restart rustbgpd to apply; inbound admission \
             keeps its startup configuration until then."
        );
    }
    let srv6_restart_sections = srv6_runtime_change.restart_sections();
    if !srv6_restart_sections.is_empty() {
        for section in &srv6_restart_sections {
            progress.pending_restart(section);
        }
        error!(
            sections = %srv6_restart_sections.join(", "),
            "SRv6 or VRF settings include changes that require a restart — the pinned fields \
             stay at their running values; live edits in the same file still apply"
        );
    }
    // `[[fib_tables]]` is hot-applied to the running FIB reconciler below
    // (after the honor knobs), ack-gated on the actor accepting the new set —
    // see the FIB hot-apply step.
    // The TCP-AO dependency pin can already have restored part of global.
    // Report the operator's declared values while pinning the runtime candidate.
    let discard_fields = [
        (
            desired_config.global.install_blackhole_discard
                != current.global.install_blackhole_discard,
            "[global].install_blackhole_discard",
        ),
        (
            desired_config.global.allow_blackhole_broad_prefixes
                != current.global.allow_blackhole_broad_prefixes,
            "[global].allow_blackhole_broad_prefixes",
        ),
        (
            desired_config.global.blackhole_discard_max_active
                != current.global.blackhole_discard_max_active,
            "[global].blackhole_discard_max_active",
        ),
        (
            desired_config
                .global
                .blackhole_discard_install_rate_per_minute
                != current.global.blackhole_discard_install_rate_per_minute,
            "[global].blackhole_discard_install_rate_per_minute",
        ),
        (
            desired_config.global.blackhole_discard_install_burst
                != current.global.blackhole_discard_install_burst,
            "[global].blackhole_discard_install_burst",
        ),
    ];
    if discard_fields.iter().any(|(changed, _)| *changed) {
        for (changed, field) in discard_fields {
            if changed {
                progress.pending_restart(field);
            }
        }
        error!(
            "[global] BLACKHOLE FIB discard settings differ from the live config: \
             the RFC 7999 kernel-discard reconciler is spawned only at startup. \
             Restart rustbgpd to apply install_blackhole_discard, \
             allow_blackhole_broad_prefixes, blackhole_discard_max_active, \
             blackhole_discard_install_rate_per_minute, or \
             blackhole_discard_install_burst edits."
        );
    }
    if blackhole_fib_reload_touches_spawn_gate && honor_blackhole_changed {
        progress.pending_restart("[global].honor_blackhole");
        error!(
            "[global] honor_blackhole differs from the live config while \
             BLACKHOLE FIB discard is configured: the RFC 7999 \
             kernel-discard reconciler is spawned only at startup from \
             honor_blackhole && install_blackhole_discard. Restart \
             rustbgpd to apply this edit."
        );
        honor_blackhole_changed = false;
    }
    if config::rfc8212_posture_requires_restart(&desired_config, current) {
        let (desired, live) = (desired_config.rfc8212_posture(), current.rfc8212_posture());
        if desired.config_epoch_effective != live.config_epoch_effective {
            progress.pending_restart("config_epoch");
        }
        if desired.policy_effective != live.policy_effective {
            progress.pending_restart("[global].ebgp_requires_policy");
        }
        error!(
            "config_epoch or [global].ebgp_requires_policy differs from the live config: \
             the ADR-0112/0119 RFC 8212 posture is read once at startup. Restart rustbgpd \
             to change it. The complete running epoch/policy tuple is kept at its startup \
             value for this reload."
        );
    }

    // Loading the candidate read every credential file that it names. A pinned
    // listener can name files that the candidate no longer does, and those can
    // be gone: publishing the credentials reads them after the reload.
    if let Err(error) = new_config.validate_structure() {
        let error = config::pinned_config_error(&error);
        let message = match binding_changes.first() {
            Some(change) => format!("{change} requires restart; {error}"),
            None => error,
        };
        error!(error = %message, "reload pinning produced an invalid runtime configuration; refusing reload before any runtime actor mutation");
        return clean_reload_failure("reload.validate", message);
    }
    // An EVPN change that waits for a restart leaves the running tables in
    // place. `diff_config_with` checks the same; what only the coordinator can
    // refuse is checked after its answer.
    let conflict = if !config::evpn_runtime_config_changed(&new_config, &running) {
        config::fib_table_handoff_error(&new_config, &running)
    } else if evpn_runtime_apply.is_none()
        || config::classify_evpn_runtime_change(&running, &new_config).is_restart_required()
    {
        let mut held = new_config.clone();
        copy_evpn_runtime_fields(&mut held, &running);
        held.validate_structure()
            .err()
            .map(|error| {
                progress.pending_evpn_restart(&running, &new_config);
                config::pinned_config_error(&error)
            })
            .or_else(|| config::fib_table_handoff_error(&held, &running))
    } else {
        config::fib_table_handoff_error(&new_config, &running)
    };
    if let Some(message) = conflict {
        error!(error = %message, "refusing the reload before any runtime change");
        return clean_reload_failure("reload.validate", message);
    }

    let dialout_targets = match config::gnmi_dialout_targets(&new_config) {
        Ok(targets) => targets,
        Err(error) => return clean_reload_failure("gnmi_dialout.plan", error),
    };

    let dataset_commit = desired_config.prepare_staged_datasets(&current.policy.dataset_bindings);
    let dataset_commit_pending = !dataset_commit.is_empty();
    new_config.policy.dataset_bindings = desired_config.policy.dataset_bindings.clone();
    new_config.policy.dataset_events = desired_config.policy.dataset_events.clone();

    // An honor step an earlier SIGHUP left known-partial runs again with the
    // unchanged knob value. Only the sequential route reaches the step; a
    // generation re-resolves every live peer on its own, and the re-drive is
    // not a knob change, so it does not enter route classification.
    let honor_graceful_shutdown_step =
        honor_graceful_shutdown_changed || plan.honor_redrive.graceful_shutdown;
    let honor_blackhole_step = honor_blackhole_changed || plan.honor_redrive.blackhole;
    if plan.honor_redrive != HonorRedrive::default() {
        info!(
            graceful_shutdown = plan.honor_redrive.graceful_shutdown,
            blackhole = plan.honor_redrive.blackhole,
            "reload: retrying the EBGP peers an earlier SIGHUP's honor-knob step left behind"
        );
    }
    let dynamic_neighbor_limit_changed =
        new_config.global.dynamic_neighbor_limit != current.global.dynamic_neighbor_limit;
    if dynamic_neighbor_limit_changed {
        info!(
            prior = current.effective_dynamic_neighbor_limit(),
            next = new_config.effective_dynamic_neighbor_limit(),
            "reload: [global].dynamic_neighbor_limit changed"
        );
    }

    let policy_diff = config::diff_policy(&current.policy, &new_config.policy);
    let peer_group_diff = config::diff_peer_groups(&current.peer_groups, &new_config.peer_groups);
    let diff = config::diff_neighbors(&current.neighbors, &new_config.neighbors);

    let neighbors_unchanged =
        diff.added.is_empty() && diff.removed.is_empty() && diff.changed.is_empty();
    let peer_groups_unchanged = peer_group_diff.added.is_empty()
        && peer_group_diff.removed.is_empty()
        && peer_group_diff.changed.is_empty();
    // ADR-0073: `[policy.explain]` (enabled / cache_size) and
    // `[policy.reject_retention]` (enabled / capacity) are read when a
    // session reaches Established, so a reload of either section applies at
    // each peer's next session and needs no restart: the record lists it as
    // applied, and live sessions keep their current behavior until they
    // re-establish. The diff machinery
    // tracks neighbors / policy chains / peer-groups, not these
    // per-session knobs, so detect them explicitly rather than letting a
    // section-only reload report "no changes detected".
    let explain_changed = current.policy.explain != new_config.policy.explain;
    let reject_retention_changed =
        current.policy.reject_retention != new_config.policy.reject_retention;
    let policy_snapshot_changed = explain_changed || reject_retention_changed;
    let fib_tables_changed = config::fib_tables_changed(current, &new_config);
    if fib_tables_changed && fib_cmd_tx.is_none() {
        progress.pending_restart("[[fib_tables]]");
    }
    let dynamic_neighbors_changed = new_config.dynamic_neighbors != current.dynamic_neighbors;
    // Against the snapshot, as in the preview: a change that only
    // `ApplyEvpnRuntime` made is no edit of the file.
    let evpn_runtime_pending =
        !evpn_restart_pinned && config::evpn_runtime_config_changed(&new_config, current);
    // A repair is not an EVPN table change: it must not enter
    // `evpn_runtime_pending`, which also decides the route and would reject a
    // neighbor or policy reload. The sequential path still plans the step,
    // because `apply_config_if_changed` converges a repairable pending change
    // there. A `Restart` need is not planned: the reload cannot fix it.
    let evpn_repair_pending = !svd_pinned
        && evpn_runtime_apply
            .is_some_and(|apply| apply.repair_need() == EvpnRuntimeRepairNeed::Repair);
    // The listener inbound-auth inventory is config-derived, so the family
    // is known even where no listener handle is attached; only the
    // replacement itself needs the handle.
    let current_inventory = match config::listener_inbound_auth_inventory(current) {
        Ok(inventory) => inventory,
        Err(error) => {
            error!(%error, "failed to compute the live listener inbound-auth inventory");
            return clean_reload_failure("listener_auth.plan", error);
        }
    };
    let desired_inventory = match config::listener_inbound_auth_inventory(&new_config) {
        Ok(inventory) => inventory,
        Err(error) => {
            error!(%error, "failed to compute the desired listener inbound-auth inventory");
            return clean_reload_failure("listener_auth.plan", error);
        }
    };
    let listener_inventory_changed = current_inventory != desired_inventory;
    let listener_auth_edited =
        config::listener_inbound_auth_edited(&current_inventory, &desired_inventory);
    let listener_replacement = (listener_inventory_changed && tcp_ao_listener.is_some())
        .then_some((desired_inventory, current_inventory));
    let policy_generation_changed = !policy_diff.definitions_added.is_empty()
        || !policy_diff.definitions_removed.is_empty()
        || !policy_diff.definitions_changed.is_empty()
        || !policy_diff.neighbor_sets_added.is_empty()
        || !policy_diff.neighbor_sets_removed.is_empty()
        || !policy_diff.neighbor_sets_changed.is_empty()
        || policy_diff.import_chain_changed
        || policy_diff.export_chain_changed
        || !policy_diff.conditional_advertisements_changed.is_empty()
        || policy_diff.route_flap_dampening_changed
        || policy_diff.rpol_changed;
    let dataset_events_pending = !new_config.policy.dataset_events.swapped.is_empty()
        || !new_config.policy.dataset_events.failed.is_empty();

    // One shared classification decides the executor before the first
    // credential, listener, session, or catalog effect.
    let bmp_pending =
        !config::bmp_reload_changes(current.bmp.as_ref(), new_config.bmp.as_ref()).is_empty();
    let route = config::classify_sighup_reload(config::SighupReloadFamilies {
        // ADR-0142: the generation's adopted candidate carries the
        // interface-only set the peer manager reconciles its ports to.
        generation: !neighbors_unchanged
            || !peer_groups_unchanged
            || policy_generation_changed
            || config::interface_only_neighbors_changed(current, &new_config),
        bfd_members: !profiles.is_empty()
            || config::bfd_member_attachments_changed(current, &new_config),
        datasets: dataset_commit_pending || dataset_events_pending,
        dataset_bindings: policy_diff.datasets_changed
            || current.policy.dataset_bindings != new_config.policy.dataset_bindings,
        // A range's `bfd` is a BFD member change, settled by the generation.
        dynamic_ranges: config::dynamic_ranges_changed_apart_from_bfd(current, &new_config),
        evpn_runtime: evpn_runtime_pending,
        fib_tables: fib_tables_changed,
        honor_knobs: honor_graceful_shutdown_changed || honor_blackhole_changed,
        tcp_ao: tcp_ao_rotation_candidate,
        listener_auth: listener_auth_edited,
        dynamic_range_bfd: config::dynamic_range_bfd_changed(current, &new_config),
        bmp: bmp_pending,
    });
    let route = config::reject_unappliable_sequential_reload(route, current, &new_config)
        .naming_bfd_profiles(&profiles)
        .naming_fib_policies(&config::fib_policy_reload_order(current, &new_config));
    info!(route = %route.describe(), "reload route classified");
    let old_map: std::collections::HashMap<config::NeighborKey<'_>, &config::Neighbor> = current
        .neighbors
        .iter()
        .map(|neighbor| (config::neighbor_key(neighbor), neighbor))
        .collect();
    let mut hot_changed = Vec::new();
    let mut rebuild_changed = Vec::new();
    let mut comparison = config::NeighborComparison::default();
    let mut config_only = std::collections::HashMap::new();
    for neighbor in &diff.changed {
        let key = config::neighbor_key(neighbor);
        let old = old_map[&key];
        // A sequential reload has already applied the groups by the time it
        // reaches the member edits. The generation route has its own plan.
        if matches!(route, config::SighupReloadRoute::Sequential { .. })
            && comparison.unchanged(&new_config, old, &new_config, neighbor)
        {
            config_only.insert(key, neighbor);
            continue;
        }
        let hot = config::neighbor_change_hot_applicable_in(&new_config, old, neighbor);
        if hot {
            hot_changed.push(neighbor);
        } else {
            rebuild_changed.push(neighbor.clone());
        }
    }
    // Validate the exact executor's fresh socket identities before listener,
    // RIB, or peer effects.
    let actions = match &route {
        config::SighupReloadRoute::Rejected { .. } => Vec::new(),
        config::SighupReloadRoute::Generation => {
            match config::plan_reload_peer_actions(current, &new_config) {
                Ok(actions) => actions,
                Err(error) => return clean_reload_failure("generation.plan", error.to_string()),
            }
        }
        config::SighupReloadRoute::Sequential { .. } => {
            for neighbor in diff.added.iter().chain(&rebuild_changed) {
                if let Err(error) = new_config.resolve_neighbor(neighbor) {
                    return clean_reload_failure("neighbors.preflight", error.to_string());
                }
            }
            for name in &peer_group_diff.changed {
                let Some(old) = current.peer_groups.get(name) else {
                    continue;
                };
                let Some(new) = new_config.peer_groups.get(name) else {
                    continue;
                };
                if config::peer_group_change_hot_applicable_in(current, old, new) {
                    continue;
                }
                // Group changes precede member removal/reassignment, so the
                // existing members, including those leaving, are reshaped.
                for neighbor in current
                    .neighbors
                    .iter()
                    .filter(|neighbor| neighbor.peer_group.as_ref() == Some(name))
                {
                    if comparison.unchanged(current, neighbor, &new_config, neighbor) {
                        continue;
                    }
                    if let Err(error) = Config::validate_neighbor_interface(neighbor) {
                        return clean_reload_failure("neighbors.preflight", error);
                    }
                }
            }
            Vec::new()
        }
    };
    // Every dataset change takes the generation route or is rejected, so the
    // sequential path has none to apply.
    let generation_datasets = if matches!(&route, config::SighupReloadRoute::Generation) {
        match dataset_commit.prepare_generation(current, &new_config) {
            Ok(datasets) => Some(datasets),
            Err(error) => return clean_reload_failure("generation.datasets", error),
        }
    } else {
        None
    };
    if let Some(trace) = &progress.trace {
        let mut trace = trace.lock().expect("SIGHUP trace poisoned");
        if matches!(
            &route,
            config::SighupReloadRoute::Generation | config::SighupReloadRoute::Sequential { .. }
        ) {
            for (bucket, target) in srv6_reload_effects(current, &new_config) {
                trace.srv6_effects_pending.push(SighupEffect {
                    bucket,
                    target: target.clone(),
                });
                trace.plan(bucket, target);
            }
            if dynamic_neighbor_limit_changed {
                trace.plan("dynamic_neighbor_limit.apply", "[global]");
            }
            if current.gnmi_dialout != new_config.gnmi_dialout {
                trace.plan("gnmi_dialout.apply", "[gnmi_dialout]");
            }
            if bmp_pending {
                trace.plan("bmp.apply", "[bmp]");
            }
            if explain_changed {
                trace.plan("policy.explain.sync", "[policy.explain]");
            }
            if reject_retention_changed {
                trace.plan("policy.explain.sync", "[policy.reject_retention]");
            }
            if current.networks != new_config.networks {
                trace.plan("networks.apply", "[[networks]]");
            }
        }
        match &route {
            config::SighupReloadRoute::Rejected { reasons } => {
                trace.rejection_target = reasons.iter().find_map(|reason| match reason.as_str() {
                    "[[dynamic_neighbors]]" | "[[fib_tables]]" => Some(reason.clone()),
                    config::DYNAMIC_RANGE_BFD_REJECTION => {
                        Some("[[dynamic_neighbors]]".to_string())
                    }
                    "EVPN runtime tables" => Some("[[evpn_instances]]".to_string()),
                    "[global] honor_graceful_shutdown / honor_blackhole" => {
                        Some("[global]".to_string())
                    }
                    _ => None,
                });
            }
            config::SighupReloadRoute::Generation => {
                trace.route = Some("generation");
                trace.plan("generation.apply", "[config]");
                if let Some((desired_inventory, prior_inventory)) = &listener_replacement {
                    let staged =
                        config::listener_inbound_auth_staged(prior_inventory, desired_inventory);
                    if &staged != prior_inventory {
                        trace.plan("listener_auth.apply", "[neighbors]");
                    }
                    if &staged != desired_inventory {
                        trace.plan("listener_auth.withdraw", "[neighbors]");
                    }
                }
                if rib_tx.is_some()
                    && current.outbound_prefix_limits() != new_config.outbound_prefix_limits()
                {
                    trace.plan("prefix_limit.activate", "[neighbors]");
                }
            }
            config::SighupReloadRoute::Sequential { .. } => {
                trace.route = Some("sequential");
                if tcp_ao_rotation_candidate {
                    trace.plan("tcp_ao.apply", "[neighbors]");
                }
                if listener_replacement.is_some() {
                    trace.plan("listener_auth.apply", "[neighbors]");
                }
                if (evpn_runtime_pending || evpn_repair_pending) && evpn_runtime_apply.is_some() {
                    trace.plan("evpn_runtime.apply", "[[evpn_instances]]");
                }
                if rib_tx.is_some()
                    && current.outbound_prefix_limits() != new_config.outbound_prefix_limits()
                {
                    trace.plan("prefix_limit.activate", "[neighbors]");
                }
                if policy_diff.rpol_changed {
                    trace.plan("policy.rpol.sync", "[policy] rpol_files");
                }
                for name in &policy_diff.neighbor_sets_added {
                    trace.plan("neighbor_set.add", name.clone());
                }
                for name in &policy_diff.neighbor_sets_changed {
                    trace.plan("neighbor_set.change", name.clone());
                }
                for name in &policy_diff.definitions_added {
                    trace.plan("policy.add", name.clone());
                }
                for name in &policy_diff.definitions_changed {
                    trace.plan("policy.change", name.clone());
                }
                for name in &peer_group_diff.added {
                    trace.plan("peer_group.add", name.clone());
                }
                for name in &peer_group_diff.changed {
                    trace.plan("peer_group.change", name.clone());
                }
                if policy_diff.import_chain_changed {
                    trace.plan("global_chain.import", "[policy.import_chain]");
                }
                if policy_diff.export_chain_changed {
                    trace.plan("global_chain.export", "[policy.export_chain]");
                }
                if dynamic_neighbors_changed {
                    trace.plan("dynamic_neighbors.replace", "[[dynamic_neighbors]]");
                }
                for neighbor in &hot_changed {
                    trace.plan("neighbors.hot_update", neighbor_trace_target(neighbor));
                }
                for neighbor in diff.added.iter().chain(&rebuild_changed) {
                    trace.plan("neighbors.reconcile", neighbor_trace_target(neighbor));
                }
                for peer in &diff.removed {
                    trace.plan("neighbors.reconcile", peer.to_string());
                }
                if honor_graceful_shutdown_step {
                    trace.plan(HONOR_GRACEFUL_SHUTDOWN_BUCKET, "[global]");
                }
                if honor_blackhole_step {
                    trace.plan(HONOR_BLACKHOLE_BUCKET, "[global]");
                }
                if fib_tables_changed && fib_cmd_tx.is_some() {
                    trace.plan("fib_tables.apply", "[[fib_tables]]");
                }
                for name in &peer_group_diff.removed {
                    trace.plan("peer_group.delete", name.clone());
                }
                for name in &policy_diff.definitions_removed {
                    trace.plan("policy.delete", name.clone());
                }
                for name in &policy_diff.neighbor_sets_removed {
                    trace.plan("neighbor_set.delete", name.clone());
                }
            }
        }
    }
    #[cfg(target_os = "linux")]
    if !matches!(route, config::SighupReloadRoute::Rejected { .. })
        && let Some(error) = crate::vrf_runtime::wrong_device_table(current, &new_config).await
    {
        return generation_step_rejected("vrf.preflight", error);
    }
    if !matches!(route, config::SighupReloadRoute::Rejected { .. })
        && let Some(internal_tx) = peer_mgr_internal_tx
        && unnumbered_preflight_needed(current, &new_config)
        && let Some(outcome) =
            unnumbered_reload_preflight(internal_tx, &new_config, admission_hold).await
    {
        return outcome;
    }
    // A range added with `bfd` has no session yet: its socket family opens
    // here, before the first effect, so its first accept never waits.
    if matches!(route, config::SighupReloadRoute::Sequential { .. })
        && config::dynamic_range_bfd_added(current, &new_config)
        && let Some(internal_tx) = peer_mgr_internal_tx
        && let Some(outcome) =
            dynamic_bfd_socket_preflight(&progress, internal_tx, &new_config).await
    {
        return outcome;
    }
    match route {
        config::SighupReloadRoute::Rejected { reasons }
            if reasons
                .iter()
                .any(|reason| reason == config::DYNAMIC_RANGE_BFD_REJECTION) =>
        {
            error!(
                reasons = %reasons.join("; "),
                "reload rejected before any effect: a [[dynamic_neighbors]] range's bfd \
                 settles with a reload generation, which other range edits cannot share; \
                 apply them in separate reloads (the candidate file is unchanged and the \
                 running generation is retained)"
            );
            return clean_reload_failure(
                "reload.preflight",
                format!("unsupported compound candidate: {}", reasons.join("; ")),
            );
        }
        config::SighupReloadRoute::Rejected { reasons } => {
            error!(
                reasons = %reasons.join("; "),
                "reload rejected before any effect: static-neighbor, peer-group, or policy \
                 changes cannot share one reload with these families; apply them in a \
                 separate reload (the candidate file is unchanged and the running \
                 generation is retained)"
            );
            return clean_reload_failure(
                "reload.preflight",
                format!(
                    "unsupported compound candidate; reload these families on their own: {}",
                    reasons.join("; ")
                ),
            );
        }
        config::SighupReloadRoute::Generation => {
            if let Some(apply) = evpn_runtime_apply {
                match apply.repair_need() {
                    EvpnRuntimeRepairNeed::None => {}
                    // A reload cannot repair while the SVD binding change in
                    // the file requires a restart, so do not advise one.
                    EvpnRuntimeRepairNeed::Repair if svd_pinned => warn!(
                        "EVPN runtime still holds part of an earlier failed change; this \
                         reload's generation path does not touch it, and the SVD binding \
                         change in the file requires a restart before a reload can repair it."
                    ),
                    EvpnRuntimeRepairNeed::Repair => warn!(
                        "EVPN runtime still holds part of an earlier failed change; this \
                         reload's generation path does not touch it. Send SIGHUP again \
                         without neighbor, peer-group, policy or dataset changes to repair it."
                    ),
                    EvpnRuntimeRepairNeed::Restart => warn!("{EVPN_REPAIR_NEEDS_RESTART}"),
                }
            }
            return Box::pin(reload_generation_route(
                &mut progress,
                current,
                new_config,
                desired_snapshot,
                dialout_targets,
                peer_mgr_internal_tx,
                rib_tx,
                tcp_ao_listener.zip(listener_replacement),
                actions,
                generation_datasets.expect("generation datasets were prepared before planning"),
            ))
            .await;
        }
        config::SighupReloadRoute::Sequential { reasons } if !reasons.is_empty() => {
            warn!(
                reasons = %reasons.join("; "),
                "static-neighbor, peer-group, or policy changes run on the sequential \
                 reload path without generation compensation because the candidate \
                 also changes these families"
            );
        }
        config::SighupReloadRoute::Sequential { .. } => {}
    }

    // TCP-AO rotation is the first fallible external apply. The
    // complete pinned candidate is valid now; preflight every managed session,
    // then commit listener and session inventories in that order.
    let mut tcp_ao_rotation_applied = false;
    if let TcpAoReloadPlan::Rotation(plan) = &tcp_ao_rotation_plan {
        let listener = tcp_ao_listener.expect("TCP-AO plan requires a listener handle");
        let desired_listener =
            TcpAoListenerGeneration::new(plan.generation, plan.listener_keys.clone());
        let listener_preflight = match plan.operation {
            TcpAoRotationOperation::AddOnly => {
                listener.preflight_add_only(desired_listener.clone()).await
            }
            TcpAoRotationOperation::Selection => {
                listener.preflight_selection(desired_listener.clone()).await
            }
            TcpAoRotationOperation::Delete => {
                listener.preflight_delete(desired_listener.clone()).await
            }
        };
        if let Err(error) = listener_step(listener_preflight) {
            mark_tcp_ao_failed(
                peer_mgr_tx,
                plan.generation,
                plan.operation,
                error.to_string(),
                &progress,
            )
            .await;
            error!(error = %error, "TCP-AO generation rejected during complete listener kernel preflight");
            return preflight_dispatch_failure("tcp_ao.listener_preflight", error);
        }
        if let Err(error) = send_tcp_ao_preflight(peer_mgr_tx, plan).await {
            error!(error = %error, "TCP-AO generation rejected during global session preflight");
            return preflight_dispatch_failure("tcp_ao.peer_preflight", error);
        }
        let listener_apply = match plan.operation {
            TcpAoRotationOperation::AddOnly => {
                listener
                    .apply_add_only(desired_listener, || progress.begin_mutation())
                    .await
            }
            TcpAoRotationOperation::Selection => {
                listener
                    .begin_selection(desired_listener, || progress.begin_mutation())
                    .await
            }
            TcpAoRotationOperation::Delete => {
                listener
                    .apply_delete(desired_listener, || progress.begin_mutation())
                    .await
            }
        };
        if let Err(error) = listener_mutation_step(listener_apply, &mut progress) {
            mark_tcp_ao_failed(
                peer_mgr_tx,
                plan.generation,
                plan.operation,
                error.to_string(),
                &progress,
            )
            .await;
            error!(error = %error, "TCP-AO generation failed on listener; retry the identical generation unless the error reports failed exact prior-inventory restoration, in which case restart rustbgpd");
            let reason = if matches!(error, ReloadStepError::AcknowledgementLost) {
                RuntimeConfigFenceReason::AcknowledgementLost
            } else {
                RuntimeConfigFenceReason::KnownDivergence
            };
            return fenced_reload_failure(&progress, "tcp_ao.listener_apply", error, reason);
        }
        if let Err(error) = send_tcp_ao_apply(peer_mgr_tx, plan, &mut progress).await {
            if plan.operation == TcpAoRotationOperation::Selection
                && matches!(&error, ReloadStepError::Rejected(message) if message.starts_with(crate::peer_manager::TCP_AO_AWAITING_PEER_PREFIX))
            {
                let marker = listener
                    .mark_awaiting_peer(plan.generation, error.to_string(), || {
                        progress.begin_mutation();
                    })
                    .await;
                if matches!(&marker, ReloadDispatch::Replied(Ok(()))) {
                    info!(error = %error, generation = plan.generation.as_u64(), "TCP-AO successor selected; peer-use observation remains pending until a later identical SIGHUP");
                } else {
                    warn!(
                        awaiting_error = %error,
                        marker = ?marker,
                        generation = plan.generation.as_u64(),
                        "TCP-AO listener awaiting-peer marker was not authoritatively acknowledged"
                    );
                }
                return tcp_ao_awaiting_peer_outcome(
                    &progress,
                    current.clone(),
                    &desired_snapshot,
                    desired_config.file_path.as_ref(),
                    error,
                    marker,
                )
                .await;
            }
            if let Err(marker_error) = listener_step(
                listener
                    .mark_dependent_failure(plan.generation, error.to_string(), || {
                        progress.begin_mutation();
                    })
                    .await,
            ) {
                warn!(error = %marker_error, "TCP-AO listener dependent-failure marker was not acknowledged; staged generation remains globally uncommitted");
            }
            error!(error = %error, "TCP-AO generation failed on an established session; listener accepts remain generation-fenced until retry");
            let reason = if matches!(error, ReloadStepError::AcknowledgementLost) {
                RuntimeConfigFenceReason::AcknowledgementLost
            } else {
                RuntimeConfigFenceReason::KnownDivergence
            };
            return fenced_reload_failure(&progress, "tcp_ao.peer_apply", error, reason);
        }
        if plan.operation == TcpAoRotationOperation::Selection
            && let Err(error) = listener_step(
                listener
                    .finalize_selection(plan.generation, || progress.begin_mutation())
                    .await,
            )
        {
            mark_tcp_ao_failed(
                peer_mgr_tx,
                plan.generation,
                plan.operation,
                error.to_string(),
                &progress,
            )
            .await;
            error!(error = %error, "TCP-AO session cohort observed successor use, but listener metadata commit failed; retrying the identical generation is required");
            let reason = if matches!(error, ReloadStepError::AcknowledgementLost) {
                RuntimeConfigFenceReason::AcknowledgementLost
            } else {
                RuntimeConfigFenceReason::KnownDivergence
            };
            return fenced_reload_failure(&progress, "tcp_ao.listener_finalize", error, reason);
        }
        if let Err(error) = listener_step(
            listener
                .acknowledge_global_commit(plan.generation, || progress.begin_mutation())
                .await,
        ) {
            mark_tcp_ao_failed(
                peer_mgr_tx,
                plan.generation,
                plan.operation,
                error.to_string(),
                &progress,
            )
            .await;
            error!(error = %error, "TCP-AO generation reached sessions but listener global commit acknowledgement failed; retrying the same immutable generation is required");
            let reason = if matches!(error, ReloadStepError::AcknowledgementLost) {
                RuntimeConfigFenceReason::AcknowledgementLost
            } else {
                RuntimeConfigFenceReason::KnownDivergence
            };
            return fenced_reload_failure(&progress, "tcp_ao.listener_commit", error, reason);
        }
        tcp_ao_rotation_applied = true;
        progress.record_applied("tcp_ao.apply", "[neighbors]");
        info!(
            generation = plan.generation.as_u64(),
            operation = ?plan.operation,
            "TCP-AO generation applied to listener and established sessions"
        );
    }

    // Listener inbound MD5/GTSM inventory follows the same config → listener
    // flow as the TCP-AO keys above, but as a plain converging replacement:
    // an MD5 password change is inherently session-disruptive, so there is no
    // multi-generation rotation to preserve. The listener is updated before
    // sessions reconcile so a bounced peer's inbound reconnect already meets
    // the new inventory.
    if let (Some(listener), Some((desired_inventory, prior_inventory))) =
        (tcp_ao_listener, listener_replacement)
    {
        {
            let applied_inventory = desired_inventory.clone();
            let (md5_keys, ttl_security) = desired_inventory;
            if let Err(error) = listener_mutation_step(
                listener
                    .replace_inbound_auth(md5_keys, ttl_security, || progress.begin_mutation())
                    .await,
                &mut progress,
            ) {
                error!(
                    error = %error,
                    "listener inbound MD5/GTSM inventory replacement failed; \
                     refusing reload (retrying the identical reload converges)"
                );
                let reason = if matches!(error, ReloadStepError::AcknowledgementLost) {
                    RuntimeConfigFenceReason::AcknowledgementLost
                } else {
                    RuntimeConfigFenceReason::KnownDivergence
                };
                return fenced_reload_failure(&progress, "listener_auth.apply", error, reason);
            }
            progress.record_applied("listener_auth.apply", "[neighbors]");
            progress.listener_applied =
                Some((listener.clone(), applied_inventory, prior_inventory.clone()));
            info!("listener inbound MD5/GTSM inventory replaced");
        }
    }

    let mut evpn_held = false;
    if let Some(apply) = evpn_runtime_apply {
        let evpn_operation = operation.cloned();
        let attempt = apply
            .apply_config_if_changed(
                &new_config,
                move |new, live| {
                    !evpn_restart_pinned && config::evpn_runtime_config_changed(new, live)
                },
                svd_pinned,
                move || {
                    if let Some(operation) = evpn_operation.as_ref() {
                        operation.advance_phase(RuntimeConfigSettlementPhase::Mutating);
                    }
                },
            )
            .await;
        match attempt.terminal {
            EvpnRuntimeReloadTerminal::Applied(result) => {
                progress.record_applied("evpn_runtime.apply", "[[evpn_instances]]");
                info!(
                    outcome = ?result.outcome,
                    message = %result.message,
                    "reload: EVPN runtime model hot-applied through ADR-0063 coordinator"
                );
            }
            EvpnRuntimeReloadTerminal::Unchanged => {
                // ApplyEvpnRuntime may have committed other EVPN changes
                // since the peer-manager snapshot. Never replay that snapshot.
                if evpn_restart_pinned
                    && config::evpn_runtime_config_changed(&new_config, &attempt.baseline)
                {
                    copy_evpn_runtime_fields(&mut new_config, &attempt.baseline);
                    progress.pending_evpn_restart(&new_config, &desired_config);
                    evpn_held = true;
                }
                if let Some(trace) = &progress.trace {
                    trace
                        .lock()
                        .expect("SIGHUP trace poisoned")
                        .unplan("evpn_runtime.apply", "[[evpn_instances]]");
                }
            }
            EvpnRuntimeReloadTerminal::RejectedNoEffect(error)
                if !config::evpn_runtime_config_changed(&new_config, &attempt.baseline) =>
            {
                // Nothing changed the EVPN tables: the apply ran only to
                // repair a pending partial. A refusal left the model
                // untouched, so keep the repair pending and let the rest of
                // the reload continue as with `Unchanged`.
                warn!(
                    error = ?error,
                    "reload: EVPN runtime repair was refused without effect; the earlier \
                     partial change stays pending, and the rest of this reload continues"
                );
                copy_evpn_runtime_fields(&mut new_config, &attempt.baseline);
                if let Some(trace) = &progress.trace {
                    trace
                        .lock()
                        .expect("SIGHUP trace poisoned")
                        .unplan("evpn_runtime.apply", "[[evpn_instances]]");
                }
            }
            EvpnRuntimeReloadTerminal::RejectedNoEffect(error) => {
                error!(
                    error = ?error,
                    "reload: EVPN runtime model differs but the ADR-0063 coordinator \
                     rejected the candidate; runtime EVPN snapshot unchanged. \
                     Split unsupported mixed edits or restart rustbgpd for \
                     restart-required EVPN identity changes."
                );
                progress.pending_ip_vrf_identity_changes(&attempt.baseline, &new_config);
                copy_evpn_runtime_fields(&mut new_config, &attempt.baseline);
                let failure = ReloadStepFailure {
                    bucket: "evpn_runtime.apply",
                    target: String::new(),
                    error: ReloadStepError::Rejected(format!("{error:?}")),
                };
                let mut running = current.clone();
                copy_evpn_runtime_fields(&mut running, &attempt.baseline);
                // A conflict with the running EVPN tables hides the other
                // edits from the diff; the check below names it.
                if !progress.accepted_effect
                    && new_config.validate_structure().is_ok()
                    && !config::diff_config_with(
                        &running,
                        &new_config,
                        tcp_ao_live_rotation_candidate,
                    )
                    .has_any_changes()
                {
                    return SighupReloadOutcome::CleanNoEffect(SighupReloadError::Failed(failure));
                }
                progress.completion = SighupCompletion::KnownPartial {
                    failures: vec![failure],
                };
                evpn_held = true;
            }
            EvpnRuntimeReloadTerminal::KnownPartial(error)
            | EvpnRuntimeReloadTerminal::KnownDivergence(error) => {
                error!(
                    error = ?error,
                    "reload: EVPN runtime apply changed or degraded coordinator authority; \
                     fencing before later reload mutations"
                );
                return fenced_reload_failure(
                    &progress,
                    "evpn_runtime.apply",
                    ReloadStepError::Rejected(format!("{error:?}")),
                    RuntimeConfigFenceReason::KnownDivergence,
                );
            }
            EvpnRuntimeReloadTerminal::PublicationAmbiguous(error) => {
                error!(
                    error = ?error,
                    "reload: EVPN runtime apply publication is ambiguous; \
                     fencing before later reload mutations"
                );
                return fenced_reload_failure(
                    &progress,
                    "evpn_runtime.apply",
                    ReloadStepError::Rejected(format!("{error:?}")),
                    RuntimeConfigFenceReason::PublicationAmbiguous,
                );
            }
        }
    } else if !evpn_restart_pinned && config::evpn_runtime_config_changed(&new_config, &running) {
        progress.pending_evpn_restart(&running, &new_config);
        error!(
            "EVPN runtime config differs but the ADR-0063 coordinator is unavailable; \
             restart rustbgpd to apply [[evpn_instances]], [[evpn_ip_vrfs]], or \
             [[ethernet_segments]] edits."
        );
        copy_evpn_runtime_fields(&mut new_config, &running);
        evpn_held = true;
    }
    if !policy_diff.has_changes()
        && peer_groups_unchanged
        && neighbors_unchanged
        && !honor_graceful_shutdown_step
        && !honor_blackhole_step
        && !dynamic_neighbors_changed
        && !fib_tables_changed
    {
        if let Some(trace) = &progress.trace {
            let mut trace = trace.lock().expect("SIGHUP trace poisoned");
            trace.dynamic_limit_snapshot_pending = dynamic_neighbor_limit_changed;
            trace.dialout_targets_pending = current.gnmi_dialout != new_config.gnmi_dialout;
            trace.bmp_pending = bmp_pending;
            trace.networks_snapshot_pending = current.networks != new_config.networks;
        }
        if policy_snapshot_changed {
            if let Some(trace) = &progress.trace {
                let mut trace = trace.lock().expect("SIGHUP trace poisoned");
                trace.explain_snapshot_pending = explain_changed;
                trace.reject_retention_snapshot_pending = reject_retention_changed;
            }
        } else if dynamic_neighbor_limit_changed {
            info!(
                limit = new_config.effective_dynamic_neighbor_limit(),
                "config reloaded — [global].dynamic_neighbor_limit updated"
            );
        } else {
            info!("config reloaded — no neighbor / policy / peer-group changes detected");
        }
        return acknowledged_reload(
            new_config,
            desired_snapshot,
            dialout_targets,
            progress.completion,
            progress.deletions,
        );
    }

    // `working_config` is the authoritative runtime projection. Each
    // acknowledged actor effect advances it. A known failure returns that
    // explicit known-partial authority for composite finalization; a lost
    // acknowledgement or non-authoritative reconcile fences instead.
    let mut working_config = current.clone();
    if tcp_ao_rotation_applied {
        copy_tcp_ao_runtime_fields(&mut working_config, &new_config);
    }
    // `current` came from the runtime snapshot round-trip
    // (`load_toml_with_diagnostics`), which never carries a
    // `file_path`. The advanced in-memory config main.rs keeps after
    // this reload must still know where the config file lives, or the
    // NEXT SIGHUP reloads from an empty path and fails ("failed to
    // read : No such file or directory"). Stamp it from the
    // just-loaded desired config (which was read from `config_path`).
    working_config
        .file_path
        .clone_from(&desired_config.file_path);
    working_config
        .source_file_target
        .clone_from(&desired_config.source_file_target);
    // EVPN runtime edits are applied before the staged peer-manager/FIB
    // sequence. Carry their accepted-or-pinned state into partial snapshots
    // returned by authoritative partial receipts.
    copy_evpn_runtime_fields(&mut working_config, &new_config);
    config::copy_srv6_runtime_fields(&mut working_config, &new_config);

    // The validation above saw the EVPN tables of the file. The running ones
    // can own a kernel table that the file gives to `[[fib_tables]]`.
    if evpn_held && let Err(error) = new_config.validate_structure() {
        return acknowledge_partial(
            &progress,
            working_config,
            &desired_snapshot,
            ReloadStepFailure {
                bucket: "reload.validate",
                target: String::new(),
                error: ReloadStepError::Rejected(format!(
                    "{error}. The EVPN change was not applied, and this edit conflicts with the \
                     running EVPN configuration: change both with a restart"
                )),
            },
        )
        .await;
    }

    if let Some(rib_tx) = rib_tx {
        let prior = current.outbound_prefix_limits();
        progress.outbound_limits_applied = Some((rib_tx.clone(), prior.clone(), prior));
    }
    if let Some(rib_tx) = rib_tx
        && current.outbound_prefix_limits() != new_config.outbound_prefix_limits()
    {
        let txn = next_outbound_prefix_limit_txn();
        let preparation = dispatch_rib_step(rib_tx, |reply| {
            rustbgpd_rib::RibUpdate::PrepareOutboundPrefixLimits {
                txn,
                config: new_config.outbound_prefix_limits(),
                reply,
            }
        })
        .await;
        let preparation = match preparation {
            ReloadDispatch::NotAccepted(error) => Err(ReloadStepError::NotAccepted(error)),
            ReloadDispatch::Replied(Ok(())) => Ok(()),
            ReloadDispatch::Replied(Err(violations)) => Err(ReloadStepError::Rejected(format!(
                "outbound prefix limit rejected: {}",
                violations
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join("; ")
            ))),
            ReloadDispatch::AcknowledgementLost => Err(ReloadStepError::AcknowledgementLost),
        };
        if let Err(error) = preparation {
            return acknowledge_partial(
                &progress,
                working_config,
                &desired_snapshot,
                ReloadStepFailure {
                    bucket: "prefix_limit.prepare",
                    target: String::new(),
                    error,
                },
            )
            .await;
        }

        let activation = dispatch_rib_mutation_step(rib_tx, &progress, |reply| {
            rustbgpd_rib::RibUpdate::ApplyOutboundPrefixLimits {
                txn,
                activate: true,
                reply,
            }
        })
        .await;
        let activation = match activation {
            ReloadDispatch::NotAccepted(error) => Err(ReloadStepError::NotAccepted(error)),
            ReloadDispatch::Replied(Ok(())) => {
                progress.record_applied("prefix_limit.activate", "[neighbors]");
                progress.outbound_limits_applied = Some((
                    rib_tx.clone(),
                    new_config.outbound_prefix_limits(),
                    current.outbound_prefix_limits(),
                ));
                Ok(())
            }
            ReloadDispatch::Replied(Err(error)) => Err(ReloadStepError::Rejected(error)),
            ReloadDispatch::AcknowledgementLost => Err(ReloadStepError::AcknowledgementLost),
        };
        if let Err(error) = activation {
            return acknowledge_partial(
                &progress,
                working_config,
                &desired_snapshot,
                ReloadStepFailure {
                    bucket: "prefix_limit.activate",
                    target: String::new(),
                    error,
                },
            )
            .await;
        }
        copy_outbound_prefix_limit_fields(&mut working_config, &new_config);
    }

    // `[[dynamic_neighbors]]` edits are applied by the peer manager's
    // accept-matcher rebuild when the returned snapshot is swapped in
    // (`ReplaceConfigSnapshot` re-parses the ranges; see #338) — there is
    // no per-range reconcile step below that can fail. Carry the new
    // range set into the snapshot here; without this the swap re-parses
    // the OLD ranges, the edit silently never takes effect, and every
    // subsequent SIGHUP re-detects (and re-drops) the same diff.
    if dynamic_neighbors_changed {
        working_config
            .dynamic_neighbors
            .clone_from(&new_config.dynamic_neighbors);
        if let Some(trace) = &progress.trace {
            trace
                .lock()
                .expect("SIGHUP trace poisoned")
                .dynamic_replacement_pending = true;
        }
        info!(
            ranges = new_config.dynamic_neighbors.len(),
            "reload: [[dynamic_neighbors]] updated; accept-matcher rebuilds on the \
             config snapshot swap"
        );
    }
    if dynamic_neighbor_limit_changed {
        working_config.global.dynamic_neighbor_limit = new_config.global.dynamic_neighbor_limit;
        if let Some(trace) = &progress.trace {
            trace
                .lock()
                .expect("SIGHUP trace poisoned")
                .dynamic_limit_snapshot_pending = true;
        }
    }
    if current.gnmi_dialout != new_config.gnmi_dialout {
        working_config
            .gnmi_dialout
            .clone_from(&new_config.gnmi_dialout);
        if let Some(trace) = &progress.trace {
            trace
                .lock()
                .expect("SIGHUP trace poisoned")
                .dialout_targets_pending = true;
        }
    }

    // ADR-0073: `working_config` starts from `current` and only absorbs
    // the reconciled (hot-applied) ConfigEvents, none of which touch
    // `[policy.explain]`. So on a mixed reload — explain changed
    // alongside neighbor/policy/peer-group edits — the returned snapshot
    // would otherwise keep the *old* explain settings, contradicting the
    // restart-required-per-peer warning (new sessions read the snapshot
    // and must see the new values). Copy the new explain block in
    // explicitly. Safe: no ConfigEvent mutates `policy.explain`, and the
    // explain-only reload already returns `new_config` directly above.
    if policy_snapshot_changed {
        // Push the new policy-session snapshot to the peer manager *before* any
        // reconcile step below constructs a session. `build_transport_config`
        // reads `[policy.explain]` from the peer manager's `current_config`,
        // which is otherwise replaced only after this whole reload completes.
        // Without this, a peer re-added by a
        // neighbor reconcile or peer-group change in *this same* reload would
        // be built with the stale explain settings. Sent on the same FIFO
        // command channel and awaited, so it is applied before every
        // subsequent step. A send failure means the peer manager is gone and
        // returns the authority accumulated before this step.
        let outcome = dispatch_actor_mutation_step(peer_mgr_tx, &progress, |reply| {
            PeerManagerCommand::SyncExplainConfig {
                enabled: new_config.policy.explain.enabled,
                cache_size: new_config.policy.explain.cache_size,
                reject_retention_enabled: new_config.policy.reject_retention.enabled,
                reject_retention_capacity: new_config.policy.reject_retention.capacity,
                reply,
            }
        })
        .await;
        match outcome {
            ReloadDispatch::Replied(()) => {
                if explain_changed {
                    progress.record_applied("policy.explain.sync", "[policy.explain]");
                }
                if reject_retention_changed {
                    progress.record_applied("policy.explain.sync", "[policy.reject_retention]");
                }
                working_config.policy.explain = new_config.policy.explain.clone();
                working_config.policy.reject_retention = new_config.policy.reject_retention.clone();
            }
            ReloadDispatch::NotAccepted(error) => {
                return acknowledge_partial(
                    &progress,
                    working_config,
                    &desired_snapshot,
                    ReloadStepFailure {
                        bucket: "policy.explain.sync",
                        target: policy_snapshot_sync_target(
                            explain_changed,
                            reject_retention_changed,
                        ),
                        error: ReloadStepError::NotAccepted(error),
                    },
                )
                .await;
            }
            ReloadDispatch::AcknowledgementLost => {
                return acknowledge_partial(
                    &progress,
                    working_config,
                    &desired_snapshot,
                    ReloadStepFailure {
                        bucket: "policy.explain.sync",
                        target: policy_snapshot_sync_target(
                            explain_changed,
                            reject_retention_changed,
                        ),
                        error: ReloadStepError::AcknowledgementLost,
                    },
                )
                .await;
            }
        }
    }

    // ADR-0096: sync the compiled `.rpol` registry BEFORE any chain /
    // neighbor / peer-group step below resolves policies — those
    // resolve inside the peer manager against its `current_config`,
    // which must already carry the new registry for chains that
    // reference (new or edited) rpol policies. The command itself
    // re-resolves every live peer's chains and Route-Refreshes the
    // materially changed ones, so an rpol-content-only reload is fully
    // applied by this single step.
    if policy_diff.rpol_changed {
        // LAN-888: stamp the registry-clone cost and the dispatch moment.
        // The gap between this line and the peer manager's receipt log is
        // pure command-channel queue wait — the only piece of the
        let clone_started = Instant::now();
        let snapshot = new_config.policy.rpol_snapshot();
        info!(
            clone_ms = u64::try_from(clone_started.elapsed().as_millis()).unwrap_or(u64::MAX),
            "rpol policy sync dispatched"
        );
        let result = catalog_step(
            peer_mgr_tx,
            &mut progress,
            OwnedCatalogMutation::SyncRpolPolicies(snapshot),
        )
        .await;
        match result {
            // LAN-284: adopt the candidate registry into the runtime
            // snapshot ONLY after the peer manager committed it. The
            // manager's own sync is two-phase (a rejected sync leaves
            // its `current_config` and every live chain on the old
            // registry), so absorbing the candidate before the ack
            // would ship the REJECTED registry to the runtime snapshot
            // via the authoritative partial receipt — new sessions
            // would then resolve against a registry no live session
            // runs. On failure the candidate survives only as on-disk
            // `.rpol` intent; the next successful reload adopts it.
            Ok(()) => {
                progress.record_applied("policy.rpol.sync", "[policy] rpol_files");
                working_config
                    .policy
                    .adopt_rpol(new_config.policy.rpol_snapshot());
                info!("reload: rpol policy registry synced");
            }
            Err(failure) => {
                return owned_step_failure(
                    &progress,
                    working_config,
                    &desired_snapshot,
                    "policy.rpol.sync",
                    "[policy] rpol_files".to_string(),
                    failure,
                )
                .await;
            }
        }
    }

    // 1. Neighbor sets (no upstream dependencies) — add and change.
    for name in policy_diff
        .neighbor_sets_added
        .iter()
        .chain(policy_diff.neighbor_sets_changed.iter())
    {
        let bucket = if policy_diff.neighbor_sets_added.contains(name) {
            "neighbor_set.add"
        } else {
            "neighbor_set.change"
        };
        // The diff said this neighbor_set is added/changed, so the
        // new config must contain it. A `None` here means the
        // diff and the config snapshot disagree — treat as halt.
        let Some(definition) = policy_admin::named_neighbor_set_from_config(&new_config, name)
        else {
            return acknowledge_partial(
                &progress,
                working_config,
                &desired_snapshot,
                ReloadStepFailure {
                    bucket,
                    target: name.clone(),
                    error: format!(
                        "internal: neighbor_set {name:?} present in diff but not resolvable from new config"
                    ).into(),
                },
            ).await;
        };
        let event = ConfigEvent::SetNeighborSet {
            name: name.clone(),
            definition: definition.clone(),
            ack: None,
        };
        match catalog_step(
            peer_mgr_tx,
            &mut progress,
            OwnedCatalogMutation::SetNeighborSet {
                name: name.clone(),
                definition,
            },
        )
        .await
        {
            Ok(()) => {
                progress.record_applied(bucket, name.clone());
                if let Err(error) = apply_config_event(&mut working_config, &event) {
                    return acknowledge_partial(
                        &progress,
                        working_config,
                        &desired_snapshot,
                        ReloadStepFailure {
                            bucket,
                            target: name.clone(),
                            error: format!(
                                "applied at peer manager but local snapshot rejected the event: {error}"
                            ).into(),
                        },
                    ).await;
                }
                info!(name = %name, %bucket, "reload: neighbor_set applied");
            }
            Err(failure) => {
                return owned_step_failure(
                    &progress,
                    working_config,
                    &desired_snapshot,
                    bucket,
                    name.clone(),
                    failure,
                )
                .await;
            }
        }
    }

    // 2. Named policy definitions (may reference neighbor_sets). One snapshot
    // apply resolves and refreshes a peer once even when it references
    // several changed definitions.
    let definition_names: Vec<String> = policy_diff
        .definitions_added
        .iter()
        .chain(policy_diff.definitions_changed.iter())
        .cloned()
        .collect();
    if !definition_names.is_empty() {
        let mut events = Vec::with_capacity(definition_names.len());
        let mut mutations = Vec::with_capacity(definition_names.len());
        for name in &definition_names {
            let bucket = if policy_diff.definitions_added.contains(name) {
                "policy.add"
            } else {
                "policy.change"
            };
            let Some(definition) = policy_admin::named_policy_from_config(&new_config, name) else {
                return acknowledge_partial(
                    &progress,
                    working_config,
                    &desired_snapshot,
                    ReloadStepFailure {
                        bucket,
                        target: name.clone(),
                        error: format!(
                            "internal: policy {name:?} present in diff but not resolvable from new config"
                        )
                        .into(),
                    },
                )
                .await;
            };
            events.push(ConfigEvent::SetPolicy {
                name: name.clone(),
                definition: definition.clone(),
                ack: None,
            });
            mutations.push((name.clone(), definition));
        }
        let failure_bucket = if policy_diff.definitions_added.contains(&definition_names[0]) {
            "policy.add"
        } else {
            "policy.change"
        };
        if let Err(failure) = catalog_step(
            peer_mgr_tx,
            &mut progress,
            OwnedCatalogMutation::SetPolicies {
                definitions: mutations,
            },
        )
        .await
        {
            return owned_step_failure(
                &progress,
                working_config,
                &desired_snapshot,
                failure_bucket,
                definition_names.join(","),
                failure,
            )
            .await;
        }
        for name in &definition_names {
            let bucket = if policy_diff.definitions_added.contains(name) {
                "policy.add"
            } else {
                "policy.change"
            };
            progress.record_applied(bucket, name.clone());
        }
        if let Err(error) = apply_config_events(&mut working_config, &events) {
            return acknowledge_partial(
                &progress,
                working_config,
                &desired_snapshot,
                ReloadStepFailure {
                    bucket: failure_bucket,
                    target: definition_names.join(","),
                    error: format!(
                        "applied at peer manager but local snapshot rejected the batch: {error}"
                    )
                    .into(),
                },
            )
            .await;
        }
        for name in &definition_names {
            let bucket = if policy_diff.definitions_added.contains(name) {
                "policy.add"
            } else {
                "policy.change"
            };
            info!(name = %name, %bucket, "reload: policy applied");
        }
    }

    // 3. Peer groups (may reference policies).
    for name in peer_group_diff
        .added
        .iter()
        .chain(peer_group_diff.changed.iter())
    {
        let bucket = if peer_group_diff.added.contains(name) {
            "peer_group.add"
        } else {
            "peer_group.change"
        };
        let Some(definition) = policy_admin::named_peer_group_from_config(&new_config, name) else {
            return acknowledge_partial(
                &progress,
                working_config,
                &desired_snapshot,
                ReloadStepFailure {
                    bucket,
                    target: name.clone(),
                    error: format!(
                        "internal: peer_group {name:?} present in diff but not resolvable from new config"
                    ).into(),
                },
            ).await;
        };
        let event = ConfigEvent::SetPeerGroup {
            name: name.clone(),
            definition: definition.clone(),
            ack: None,
        };
        match sequential_group_step(peer_mgr_tx, &mut progress, name, definition).await {
            Ok(()) => {
                progress.record_applied(bucket, name.clone());
                if let Err(error) = apply_config_event(&mut working_config, &event) {
                    return acknowledge_partial(
                        &progress,
                        working_config,
                        &desired_snapshot,
                        ReloadStepFailure {
                            bucket,
                            target: name.clone(),
                            error: format!(
                                "applied at peer manager but local snapshot rejected the event: {error}"
                            ).into(),
                        },
                    ).await;
                }
                info!(name = %name, %bucket, "reload: peer_group applied");
            }
            Err(failure) => {
                return owned_step_failure(
                    &progress,
                    working_config,
                    &desired_snapshot,
                    bucket,
                    name.clone(),
                    failure,
                )
                .await;
            }
        }
    }

    // 4. Global named chains (reference named policies — must come
    //    after any new definitions are registered).
    if policy_diff.import_chain_changed {
        let chain = new_config.policy.import_chain.clone();
        let event = if chain.is_empty() {
            ConfigEvent::ClearGlobalImportChain { ack: None }
        } else {
            ConfigEvent::SetGlobalImportChain {
                policy_names: chain.clone(),
                ack: None,
            }
        };
        let res = if chain.is_empty() {
            catalog_step(
                peer_mgr_tx,
                &mut progress,
                OwnedCatalogMutation::ClearGlobalImportChain,
            )
            .await
        } else {
            catalog_step(
                peer_mgr_tx,
                &mut progress,
                OwnedCatalogMutation::SetGlobalImportChain {
                    policy_names: chain,
                },
            )
            .await
        };
        match res {
            Ok(()) => {
                progress.record_applied("global_chain.import", "[policy.import_chain]");
                if let Err(error) = apply_config_event(&mut working_config, &event) {
                    return acknowledge_partial(
                        &progress,
                        working_config,
                        &desired_snapshot,
                        ReloadStepFailure {
                            bucket: "global_chain.import",
                            target: String::new(),
                            error: format!(
                                "applied at peer manager but local snapshot rejected the event: {error}"
                            ).into(),
                        },
                    ).await;
                }
                info!("reload: global import_chain applied");
            }
            Err(failure) => {
                return owned_step_failure(
                    &progress,
                    working_config,
                    &desired_snapshot,
                    "global_chain.import",
                    String::new(),
                    failure,
                )
                .await;
            }
        }
    }
    if policy_diff.export_chain_changed {
        let chain = new_config.policy.export_chain.clone();
        let event = if chain.is_empty() {
            ConfigEvent::ClearGlobalExportChain { ack: None }
        } else {
            ConfigEvent::SetGlobalExportChain {
                policy_names: chain.clone(),
                ack: None,
            }
        };
        let res = if chain.is_empty() {
            catalog_step(
                peer_mgr_tx,
                &mut progress,
                OwnedCatalogMutation::ClearGlobalExportChain,
            )
            .await
        } else {
            catalog_step(
                peer_mgr_tx,
                &mut progress,
                OwnedCatalogMutation::SetGlobalExportChain {
                    policy_names: chain,
                },
            )
            .await
        };
        match res {
            Ok(()) => {
                progress.record_applied("global_chain.export", "[policy.export_chain]");
                if let Err(error) = apply_config_event(&mut working_config, &event) {
                    return acknowledge_partial(
                        &progress,
                        working_config,
                        &desired_snapshot,
                        ReloadStepFailure {
                            bucket: "global_chain.export",
                            target: String::new(),
                            error: format!(
                                "applied at peer manager but local snapshot rejected the event: {error}"
                            ).into(),
                        },
                    ).await;
                }
                info!("reload: global export_chain applied");
            }
            Err(failure) => {
                return owned_step_failure(
                    &progress,
                    working_config,
                    &desired_snapshot,
                    "global_chain.export",
                    String::new(),
                    failure,
                )
                .await;
            }
        }
    }

    // 5. Neighbor reconciliation. Only fires when the neighbor list
    //    itself moved; steps 1–4 already reshaped runtime state for
    //    inheritance-driven impact on existing neighbors.
    //
    //    LAN-341: changed neighbors are partitioned by the reload-matrix
    //    impact of their changed-field set. A neighbor whose every
    //    changed field is `live` (hot-applied) is updated in place via
    //    `HotUpdatePeer` — no session-task delete/re-add, no flap. Any
    //    session-reset or unknown-impact field keeps the neighbor on the
    //    existing `ReconcilePeers` rebuild path.
    if !neighbors_unchanged {
        if !config_only.is_empty() {
            for member in &mut working_config.neighbors {
                if let Some(next) = config_only.get(&config::neighbor_key(member)) {
                    member.clone_from(next);
                }
            }
        }
        for n in &diff.changed {
            if config_only.contains_key(&config::neighbor_key(n)) {
                info!(peer = %n.log_name(), "neighbor changed (configuration only)");
                continue;
            }
            let old_n = old_map.get(&config::neighbor_key(n)).copied();
            let hot = old_n.is_some_and(|old_n| {
                config::neighbor_change_hot_applicable_in(&new_config, old_n, n)
            });
            if let Some(old_n) = old_n {
                let changes: Vec<String> = config::describe_neighbor_changes(old_n, n)
                    .iter()
                    .map(config::FieldChange::render)
                    .collect();
                info!(
                    peer = %n.log_name(),
                    changes = %changes.join(", "),
                    apply = if hot { "hot-apply in place" } else { "session rebuild" },
                    "neighbor changed"
                );
            }
        }
        info!(
            added = diff.added.len(),
            removed = diff.removed.len(),
            hot_applied = hot_changed.len(),
            rebuilt = rebuild_changed.len(),
            "reconciling neighbors after config reload"
        );
        for n in &diff.added {
            info!(peer = %n.log_name(), asn = %n.remote_asn, "neighbor added");
        }
        for addr in &diff.removed {
            info!(peer = %addr, "neighbor removed");
        }

        // Only actual additions/rebuilds need newly resolved socket identity.
        // Hot payloads carry fields only; the manager retains its accepted scope.
        let peer_configs = diff
            .added
            .iter()
            .chain(&rebuild_changed)
            .map(|neighbor| new_config.resolve_neighbor(neighbor))
            .collect::<Result<Vec<_>, _>>();
        let hot_configs = hot_changed
            .iter()
            .map(|neighbor| new_config.resolve_neighbor_hot_fields(neighbor))
            .collect::<Result<Vec<_>, _>>();
        let (peer_configs, hot_configs) =
            match peer_configs.and_then(|peers| hot_configs.map(|hot| (peers, hot))) {
                Ok(configs) => configs,
                Err(e) => {
                    return acknowledge_partial(
                        &progress,
                        working_config,
                        &desired_snapshot,
                        ReloadStepFailure {
                            bucket: "neighbors.resolve",
                            target: "changed neighbor resolution".to_string(),
                            error: ReloadStepError::Rejected(e.to_string()),
                        },
                    )
                    .await;
                }
            };
        let peer_map: std::collections::HashMap<config::StaticNeighborKey, _> = peer_configs
            .into_iter()
            .map(|neighbor| {
                (
                    (
                        neighbor.transport_config.remote_addr.ip().to_string(),
                        neighbor.transport_config.peer_interface.clone(),
                        neighbor.transport_config.vrf.clone(),
                    ),
                    neighbor,
                )
            })
            .collect();
        let resolve = |neighbors: &[config::Neighbor]| -> Vec<PeerManagerNeighborConfig> {
            neighbors
                .iter()
                .filter_map(|n| peer_map.get(&n.identity()).map(build_peer_mgr_config))
                .collect()
        };

        // Hot-applicable-only changes first: each peer is updated in
        // place (session task untouched), and its entry in the honest
        // working snapshot advances per peer on success. A failure halts
        // like any other reload step — safe, because a hot update never
        // deletes anything, and the stale snapshot entry makes the next
        // SIGHUP re-detect and retry the same in-place update.
        for (n, neighbor) in hot_changed.into_iter().zip(hot_configs) {
            let cfg = build_peer_mgr_config(&neighbor);
            if let Err(failure) = Box::pin(hot_peer_step(peer_mgr_tx, &mut progress, cfg)).await {
                return owned_step_failure(
                    &progress,
                    working_config,
                    &desired_snapshot,
                    "neighbors.hot_update",
                    neighbor_trace_target(n),
                    failure,
                )
                .await;
            }
            progress.record_applied("neighbors.hot_update", neighbor_trace_target(n));
            if let Some(entry) = working_config
                .neighbors
                .iter_mut()
                .find(|w| config::neighbor_key(w) == config::neighbor_key(n))
            {
                *entry = n.clone();
            }
            info!(peer = %n.log_name(), "reload: neighbor hot-applied in place");
        }

        let needs_rebuild_pass =
            !diff.added.is_empty() || !diff.removed.is_empty() || !rebuild_changed.is_empty();
        if needs_rebuild_pass {
            let (reply_tx, reply_rx) = oneshot::channel();
            let permit = match peer_mgr_tx.reserve().await {
                Ok(permit) => permit,
                Err(error) => {
                    return acknowledge_partial(
                        &progress,
                        working_config,
                        &desired_snapshot,
                        ReloadStepFailure {
                            bucket: "neighbors.reconcile",
                            target: String::new(),
                            error: ReloadStepError::NotAccepted(error.to_string()),
                        },
                    )
                    .await;
                }
            };
            progress.begin_mutation();
            permit.send(PeerManagerCommand::ReconcilePeers {
                added: resolve(&diff.added),
                removed: diff.removed.clone(),
                changed: resolve(&rebuild_changed),
                reply: reply_tx,
            });
            if sighup_ack_fault("reconcile") {
                drop(reply_rx);
                return fenced_reload_failure(
                    &progress,
                    "neighbors.reconcile",
                    ReloadStepError::AcknowledgementLost,
                    RuntimeConfigFenceReason::AcknowledgementLost,
                );
            }
            match reply_rx.await {
                Ok(reconcile) => {
                    if reconcile.authority == PeerReconcileAuthority::Diverged {
                        return fenced_reload_failure(
                            &progress,
                            "neighbors.reconcile",
                            ReloadStepError::Rejected(
                                "peer reconcile returned non-authoritative state".into(),
                            ),
                            RuntimeConfigFenceReason::KnownDivergence,
                        );
                    }
                    // One reply carries every effect, so one pass over each
                    // list applies them all to the snapshot.
                    let desired: HashMap<_, _> = new_config
                        .neighbors
                        .iter()
                        .map(|neighbor| (neighbor_peer_key(neighbor), neighbor))
                        .collect();
                    let mut settled = HashSet::new();
                    let mut installed = Vec::new();
                    for effect in &reconcile.effects {
                        progress.mark_accepted_effect();
                        let key = match effect {
                            PeerReconcileEffect::Added(key)
                            | PeerReconcileEffect::Removed(key)
                            | PeerReconcileEffect::Replaced(key)
                            | PeerReconcileEffect::RemovedForFailedReplacement(key) => key,
                        };
                        let effect_bucket = if matches!(
                            effect,
                            PeerReconcileEffect::RemovedForFailedReplacement(_)
                        ) {
                            "neighbors.removed_for_failed_replacement"
                        } else {
                            "neighbors.reconcile"
                        };
                        progress.record_applied(effect_bucket, key.to_string());
                        settled.insert(key);
                        if matches!(
                            effect,
                            PeerReconcileEffect::Added(_) | PeerReconcileEffect::Replaced(_)
                        ) {
                            installed.extend(desired.get(key).copied().cloned());
                        }
                    }
                    working_config
                        .neighbors
                        .retain(|neighbor| !settled.contains(&neighbor_peer_key(neighbor)));
                    working_config.neighbors.extend(installed);
                    for failure in &reconcile.failures {
                        warn!(
                            bucket = "neighbors.reconcile",
                            target = %failure.peer,
                            kind = ?failure.kind,
                            error = %failure.error,
                            "config reload step failed"
                        );
                    }
                    if let Some(failure) = reconcile.failures.first() {
                        return acknowledge_partial(
                            &progress,
                            working_config,
                            &desired_snapshot,
                            ReloadStepFailure {
                                bucket: "neighbors.reconcile",
                                target: failure.peer.to_string(),
                                error: ReloadStepError::Rejected(failure.error.clone()),
                            },
                        )
                        .await;
                    }
                }
                Err(_) => {
                    return fenced_reload_failure(
                        &progress,
                        "neighbors.reconcile",
                        ReloadStepError::AcknowledgementLost,
                        RuntimeConfigFenceReason::AcknowledgementLost,
                    );
                }
            }
        }
    }

    // 6. Hot-apply implicit receiver behavior. This must run after
    //    policy/peer-group/global-chain edits and neighbor reconcile
    //    so the peer manager recomputes effective chains from the
    //    same live snapshot the rest of this reload has just shaped.
    if honor_graceful_shutdown_step {
        let enabled = new_config.global.honor_graceful_shutdown;
        let dispatch = dispatch_actor_mutation_step(peer_mgr_tx, &progress, |reply| {
            PeerManagerCommand::SequentialHonor {
                setting: SequentialHonor::GracefulShutdown(enabled),
                rows: Box::new(honor_policy_rows(&working_config)),
                reply,
            }
        })
        .await;
        working_config = match settle_honor_step(
            &mut progress,
            working_config,
            &desired_snapshot,
            HONOR_GRACEFUL_SHUTDOWN_BUCKET,
            dispatch,
        )
        .await
        {
            Ok(config) => config,
            Err(outcome) => return *outcome,
        };
        working_config.global.honor_graceful_shutdown = enabled;
        if honor_graceful_shutdown_changed {
            info!(
                enabled,
                "reload: [global] honor_graceful_shutdown hot-applied"
            );
        } else {
            info!("reload: [global] honor_graceful_shutdown re-drove the EBGP peers left behind");
        }
    }
    if honor_blackhole_step {
        let enabled = new_config.global.honor_blackhole;
        let dispatch = dispatch_actor_mutation_step(peer_mgr_tx, &progress, |reply| {
            PeerManagerCommand::SequentialHonor {
                setting: SequentialHonor::Blackhole(enabled),
                rows: Box::new(honor_policy_rows(&working_config)),
                reply,
            }
        })
        .await;
        working_config = match settle_honor_step(
            &mut progress,
            working_config,
            &desired_snapshot,
            HONOR_BLACKHOLE_BUCKET,
            dispatch,
        )
        .await
        {
            Ok(config) => config,
            Err(outcome) => return *outcome,
        };
        working_config.global.honor_blackhole = enabled;
        if honor_blackhole_changed {
            info!(enabled, "reload: [global] honor_blackhole hot-applied");
        } else {
            info!("reload: [global] honor_blackhole re-drove the EBGP peers left behind");
        }
    }

    // 6b. [[fib_tables]] hot-apply. Unlike the honor knobs above, FIB programs
    //     kernel state, so the snapshot advances ONLY after the actor
    //     acknowledges the new desired set — no best-effort advance on failure.
    if fib_tables_changed {
        match fib_cmd_tx {
            Some(tx) => {
                let (reply_tx, reply_rx) = oneshot::channel();
                let permit = match tx.reserve().await {
                    Ok(permit) => permit,
                    Err(error) => {
                        return acknowledge_partial(
                            &progress,
                            working_config,
                            &desired_snapshot,
                            ReloadStepFailure {
                                bucket: "fib_tables.apply",
                                target: "[[fib_tables]]".to_string(),
                                error: ReloadStepError::NotAccepted(error.to_string()),
                            },
                        )
                        .await;
                    }
                };
                progress.begin_mutation();
                permit.send(FibRuntimeCommand::OwnedReplaceTables {
                    tables: new_config.global_fib_tables(),
                    reply: reply_tx,
                });
                match reply_rx.await {
                    Ok(OwnedFibReplaceOutcome::Applied) => {
                        progress.record_applied("fib_tables.apply", "[[fib_tables]]");
                        working_config.set_global_fib_tables(new_config.global_fib_tables());
                        match set_pm_fib_tables_snapshot(
                            peer_mgr_tx,
                            &new_config.global_fib_tables(),
                        )
                        .await
                        {
                            ReloadDispatch::Replied(()) => {
                                progress.mark_accepted_effect();
                                info!(
                                    tables = new_config.fib_tables.len(),
                                    "reload: [[fib_tables]] hot-applied"
                                );
                            }
                            ReloadDispatch::NotAccepted(error) => {
                                return acknowledge_partial(
                                    &progress,
                                    working_config,
                                    &desired_snapshot,
                                    ReloadStepFailure {
                                        bucket: "fib_tables.snapshot",
                                        target: "[[fib_tables]]".to_string(),
                                        error: ReloadStepError::NotAccepted(error),
                                    },
                                )
                                .await;
                            }
                            ReloadDispatch::AcknowledgementLost => {
                                return acknowledge_partial(
                                    &progress,
                                    working_config,
                                    &desired_snapshot,
                                    ReloadStepFailure {
                                        bucket: "fib_tables.snapshot",
                                        target: "[[fib_tables]]".to_string(),
                                        error: ReloadStepError::AcknowledgementLost,
                                    },
                                )
                                .await;
                            }
                        }
                    }
                    Ok(OwnedFibReplaceOutcome::RejectedNoEffect(error)) => {
                        return acknowledge_partial(
                            &progress,
                            working_config,
                            &desired_snapshot,
                            ReloadStepFailure {
                                bucket: "fib_tables.apply",
                                target: "[[fib_tables]]".to_string(),
                                error: ReloadStepError::Rejected(error),
                            },
                        )
                        .await;
                    }
                    Ok(OwnedFibReplaceOutcome::CompensationAmbiguous(error)) => {
                        return fenced_reload_failure(
                            &progress,
                            "fib_tables.apply",
                            ReloadStepError::Rejected(error),
                            RuntimeConfigFenceReason::KnownDivergence,
                        );
                    }
                    Err(_) => {
                        return fenced_reload_failure(
                            &progress,
                            "fib_tables.apply",
                            ReloadStepError::AcknowledgementLost,
                            RuntimeConfigFenceReason::AcknowledgementLost,
                        );
                    }
                }
            }
            None if current.global_fib_tables().is_empty() => {
                error!(
                    "[[fib_tables]] added from an empty config: the FIB reconciler is not \
                     running (it is spawned only when at least one table is present at \
                     startup). Restart rustbgpd to start the FIB runtime."
                );
            }
            None => {
                error!(
                    "[[fib_tables]] differs but the FIB runtime is unavailable (it did not \
                     spawn at startup — non-Linux platform or netlink setup failure). \
                     Restart rustbgpd to apply [[fib_tables]] edits."
                );
            }
        }
    }

    // 7. Removals in reverse-dependency order so `still referenced`
    //    rejections don't fire transiently. Peer-group deletes have
    //    to happen after neighbor reconcile if any obsolete neighbors
    //    were members; same for policy / neighbor-set deletes vs
    //    peer-group deletes.
    let mut removal_history = None;
    for (kind, names) in [
        (CatalogKind::Group, &peer_group_diff.removed),
        (CatalogKind::Policy, &policy_diff.definitions_removed),
        (CatalogKind::NeighborSet, &policy_diff.neighbor_sets_removed),
    ] {
        for name in names {
            let removed = removal_history.get_or_insert_with(Arc::default);
            let bucket = kind.bucket();
            if let Err(failure) = sequential_delete_step(
                peer_mgr_internal_tx,
                &mut progress,
                &mut working_config,
                removed,
                kind,
                name,
            )
            .await
            {
                return owned_step_failure(
                    &progress,
                    working_config,
                    &desired_snapshot,
                    bucket,
                    name.clone(),
                    failure,
                )
                .await;
            }
            progress.record_applied(bucket, name.clone());
            info!(name = %name, bucket, "reload: catalog item removed");
        }
    }

    // Route Refresh for peers whose import policy moved fires
    // automatically inside `PeerManager::update_runtime_policies`
    // for any peer (static or dynamic) on policy / peer-group /
    // chain edits — the SetPolicy / SetPeerGroup / chain commands
    // above land at the owned catalog handler, which calls
    // `update_runtime_policies` per affected peer, which now issues
    // `soft_reset_in` when the import policy materially changed.
    // That covers gRPC mutations and SIGHUP with one mechanism, and
    // reaches dynamic peers (which live only in the manager's
    // runtime table, not in `[[neighbors]]`). A soft-reset failure
    // there bubbles up through the SetPolicy / etc command result
    // handled above, returning an authoritative partial receipt so the
    // failure is surfaced rather than logged-and-forgotten.

    let groups = changed_dynamic_groups(current, &working_config);
    let left = send_bounce_dynamic_range_peers(peer_mgr_tx, Vec::new(), Vec::new(), groups).await;
    for member in &left.kept {
        progress.record_unapplied("neighbors.left_running", member);
    }
    if left.unchecked {
        progress.record_unapplied("neighbors.left_running", "unknown (check not completed)");
    }

    config::copy_vrfs(&mut working_config, &new_config, false);
    if bmp_pending {
        working_config.bmp.clone_from(&new_config.bmp);
        if let Some(trace) = &progress.trace {
            trace.lock().expect("SIGHUP trace poisoned").bmp_pending = true;
        }
    }

    // Last, so that a reload that stops earlier keeps originating what it did,
    // and new own prefixes meet the new export policy. The RIB gets them when
    // the peer manager adopts this snapshot.
    if current.networks != new_config.networks {
        working_config.networks.clone_from(&new_config.networks);
        if let Some(trace) = &progress.trace {
            trace
                .lock()
                .expect("SIGHUP trace poisoned")
                .networks_snapshot_pending = true;
        }
    }

    info!("config reload complete");
    acknowledged_reload(
        working_config,
        desired_snapshot,
        dialout_targets,
        progress.completion,
        progress.deletions,
    )
}

/// A generation-route step rejected the candidate with the prior generation
/// retained: the structured `bucket` line the sequential path logs for a
/// stopped step, then a clean rejection whose error the owner logs once.
fn generation_step_rejected(bucket: &'static str, error: String) -> SighupReloadOutcome {
    error!(
        bucket,
        target = "",
        "config reload stopped at this step; the prior runtime generation is retained"
    );
    clean_reload_failure(bucket, error)
}

/// The effects the generation route applies outside the peer manager, each
/// restored from a retained live value when the manager does not settle.
struct GenerationSideEffects<'a> {
    limits: Option<(&'a mpsc::Sender<rustbgpd_rib::RibUpdate>, u64)>,
    listener_prior: Option<(&'a TcpAoListenerHandle, config::ListenerInboundInventory)>,
}

impl GenerationSideEffects<'_> {
    /// Restore the listener inventory and the outbound maxima, then report
    /// `error` as a clean rejection; a failed restore fences instead.
    async fn restore_then_reject(
        self,
        progress: &SighupMutationProgress<'_>,
        bucket: &'static str,
        error: String,
    ) -> SighupReloadOutcome {
        let mut failures = Vec::new();
        let mut reason = RuntimeConfigFenceReason::KnownDivergence;
        if let Some((listener, (md5_keys, ttl_security))) = self.listener_prior {
            match listener_step(
                listener
                    .replace_inbound_auth(md5_keys, ttl_security, || {})
                    .await,
            ) {
                Ok(()) => {
                    if let Some(trace) = &progress.trace {
                        trace
                            .lock()
                            .expect("SIGHUP trace poisoned")
                            .unapply("listener_auth.apply", "[neighbors]");
                    }
                }
                Err(restore_error) => {
                    failures.push(format!("listener inbound inventory: {restore_error}"));
                }
            }
        }
        if let Some((rib_tx, txn)) = self.limits {
            match step_result(dispatch_limit_finish(rib_tx, txn, false).await) {
                Ok(()) => {
                    if let Some(trace) = &progress.trace {
                        trace
                            .lock()
                            .expect("SIGHUP trace poisoned")
                            .unapply("prefix_limit.activate", "[neighbors]");
                    }
                }
                Err(restore_error) => {
                    if matches!(restore_error, ReloadStepError::AcknowledgementLost) {
                        reason = RuntimeConfigFenceReason::AcknowledgementLost;
                    }
                    failures.push(format!("outbound prefix maxima: {restore_error}"));
                }
            }
        }
        if failures.is_empty() {
            return generation_step_rejected(bucket, error);
        }
        error!(
            failures = %failures.join("; "),
            "prior listener or RIB state could not be restored after the generation was rejected"
        );
        fenced_reload_failure(
            progress,
            "generation.restore",
            ReloadStepError::Rejected(format!(
                "{error}; restoring prior state failed: {}",
                failures.join("; ")
            )),
            reason,
        )
    }
}

fn has_new_vrf(current: &Config, candidate: &Config) -> bool {
    (candidate.plain_vrfs()).any(|vrf| current.plain_vrf(&vrf.name).is_none())
}

/// Whether the peer manager's ADR-0142 preflight has anything to check in
/// a reload to `candidate`: a neighbor with an interface, interface-only or
/// static link-local, which needs `CAP_NET_RAW` and the link monitor if it is
/// the first interface-only one, or may share its address with a live
/// endpoint. Any edit can change what such neighbors may share (a feature on
/// the neighbor or its peer group), so an unchanged neighbor counts too.
///
/// A new VRF is opened there too.
fn unnumbered_preflight_needed(current: &Config, candidate: &Config) -> bool {
    has_new_vrf(current, candidate)
        || !candidate.neighbors.interface_only().is_empty()
        || candidate
            .neighbors
            .iter()
            .any(|neighbor| neighbor.interface.is_some())
}

/// ADR-0142: the peer manager accepts the candidate before either
/// executor's first effect, so its refusal (`CAP_NET_RAW`, the link monitor,
/// a shared-address conflict) leaves nothing to compensate. Learned
/// admission stays closed to the candidate's static link-local addresses
/// while `hold` lives. `Some` is the clean rejection to return.
async fn unnumbered_reload_preflight(
    peer_mgr_internal_tx: &mpsc::Sender<InternalCommand>,
    candidate: &Config,
    hold: &Arc<()>,
) -> Option<SighupReloadOutcome> {
    let (reply_tx, reply_rx) = oneshot::channel();
    let preflight = InternalCommand::PreflightReloadGeneration {
        candidate: Box::new(candidate.clone()),
        route: Arc::downgrade(hold),
        reply: reply_tx,
    };
    if peer_mgr_internal_tx.send(preflight).await.is_err() {
        return Some(generation_step_rejected(
            "unnumbered.preflight",
            "peer manager unavailable for the interface-only preflight".to_string(),
        ));
    }
    match reply_rx.await {
        Ok(Ok(())) => None,
        Ok(Err(error)) => Some(generation_step_rejected("unnumbered.preflight", error)),
        Err(_) => Some(generation_step_rejected(
            "unnumbered.preflight",
            "peer manager dropped the interface-only preflight reply".to_string(),
        )),
    }
}

/// Open the socket families of the BFD ranges `candidate` adds. A family
/// that cannot open rejects the reload with no effect; a lost acknowledgement
/// fences it, as the generation does. A family opened by a reload that
/// fails later stays open and inert. `Some` is the outcome to return.
async fn dynamic_bfd_socket_preflight(
    progress: &SighupMutationProgress<'_>,
    peer_mgr_internal_tx: &mpsc::Sender<InternalCommand>,
    candidate: &Config,
) -> Option<SighupReloadOutcome> {
    use crate::peer_manager::DynamicBfdSocketOutcome;
    let (reply_tx, reply_rx) = oneshot::channel();
    let Ok(permit) = peer_mgr_internal_tx.reserve().await else {
        return Some(generation_step_rejected(
            "dynamic_bfd.sockets",
            "peer manager unavailable for the dynamic-range BFD socket preflight".to_string(),
        ));
    };
    progress.begin_mutation();
    permit.send(InternalCommand::OpenDynamicBfdSockets {
        candidate: Box::new(candidate.clone()),
        reply: reply_tx,
    });
    match reply_rx.await {
        Ok(DynamicBfdSocketOutcome::Ready) => None,
        Ok(DynamicBfdSocketOutcome::Rejected(error)) => {
            Some(generation_step_rejected("dynamic_bfd.sockets", error))
        }
        Ok(DynamicBfdSocketOutcome::Ambiguous(error)) => Some(fenced_reload_failure(
            progress,
            "dynamic_bfd.sockets",
            ReloadStepError::Rejected(error),
            RuntimeConfigFenceReason::KnownDivergence,
        )),
        Err(_) => Some(fenced_reload_failure(
            progress,
            "dynamic_bfd.sockets",
            ReloadStepError::AcknowledgementLost,
            RuntimeConfigFenceReason::AcknowledgementLost,
        )),
    }
}

/// The generation route: one resolved candidate, one owned peer-manager
/// operation, one acknowledgement. The outbound prefix maxima and the
/// listener inbound inventory are the only effects outside the peer manager;
/// stage tightenings first, but release extra export capacity only after
/// the peer manager accepts the generation.
#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "the generation route threads the same live handles as the sequential reload and keeps its two side effects, dispatch, and restore classification in one flow"
)]
async fn reload_generation_route(
    progress: &mut SighupMutationProgress<'_>,
    current: &Config,
    mut new_config: Config,
    desired_snapshot: Arc<AcceptedConfigSnapshot>,
    dialout_targets: Vec<DialoutTarget>,
    peer_mgr_internal_tx: Option<&mpsc::Sender<InternalCommand>>,
    rib_tx: Option<&mpsc::Sender<rustbgpd_rib::RibUpdate>>,
    listener_replacement: Option<(
        &TcpAoListenerHandle,
        (
            config::ListenerInboundInventory,
            config::ListenerInboundInventory,
        ),
    )>,
    actions: Vec<config::ReloadPeerAction>,
    datasets: config::PreparedDatasetGeneration,
) -> SighupReloadOutcome {
    let Some(peer_mgr_internal_tx) = peer_mgr_internal_tx else {
        return generation_step_rejected(
            "generation.dispatch",
            "peer manager generation executor unavailable".to_string(),
        );
    };
    let bmp_pending =
        !config::bmp_reload_changes(current.bmp.as_ref(), new_config.bmp.as_ref()).is_empty();
    let mut effects = GenerationSideEffects {
        limits: None,
        listener_prior: None,
    };

    // Outbound maxima: ADR-0113 preflight rejects a lowering below current
    // advertised usage before any session is touched.
    let limits_rib_tx =
        rib_tx.filter(|_| current.outbound_prefix_limits() != new_config.outbound_prefix_limits());
    if let Some(rib_tx) = limits_rib_tx {
        let txn = next_outbound_prefix_limit_txn();
        if let Err(error) = prepare_outbound_prefix_limits(rib_tx, txn, &new_config).await {
            let _ = finish_outbound_prefix_limits(rib_tx, txn, false).await;
            return generation_step_rejected("prefix_limit.prepare", error);
        }
        let activation = dispatch_rib_mutation_step(rib_tx, progress, |reply| {
            rustbgpd_rib::RibUpdate::StageOutboundPrefixLimits { txn, reply }
        })
        .await;
        match activation {
            ReloadDispatch::Replied(Ok(())) => {
                progress.record_applied("prefix_limit.activate", "[neighbors]");
            }
            ReloadDispatch::Replied(Err(error)) | ReloadDispatch::NotAccepted(error) => {
                return generation_step_rejected("prefix_limit.activate", error);
            }
            ReloadDispatch::AcknowledgementLost => {
                return fenced_reload_failure(
                    progress,
                    "prefix_limit.activate",
                    ReloadStepError::AcknowledgementLost,
                    RuntimeConfigFenceReason::AcknowledgementLost,
                );
            }
        }
        effects.limits = Some((rib_tx, txn));
    }

    // Listener inbound inventory: stage the candidate's keys and selectors
    // together with every prior one the candidate drops before sessions are
    // touched, so an added peer's inbound connection meets its MD5 key or
    // GTSM selector and a removed peer keeps its own until its session is
    // gone. The dropped entries are withdrawn only after the generation
    // settles. In-place authentication edits never reach this route.
    let mut listener_trim = None;
    if let Some((listener, (desired_inventory, prior_inventory))) = listener_replacement {
        let staged = config::listener_inbound_auth_staged(&prior_inventory, &desired_inventory);
        if staged != prior_inventory {
            let (md5_keys, ttl_security) = staged.clone();
            if let Err(error) = listener_mutation_step(
                listener
                    .replace_inbound_auth(md5_keys, ttl_security, || progress.begin_mutation())
                    .await,
                progress,
            ) {
                error!(error = %error, "listener inbound inventory replacement failed before the generation");
                let reason = if matches!(error, ReloadStepError::AcknowledgementLost) {
                    RuntimeConfigFenceReason::AcknowledgementLost
                } else {
                    RuntimeConfigFenceReason::KnownDivergence
                };
                return fenced_reload_failure(progress, "listener_auth.apply", error, reason);
            }
            progress.record_applied("listener_auth.apply", "[neighbors]");
            effects.listener_prior = Some((listener, prior_inventory));
        }
        if staged != desired_inventory {
            listener_trim = Some((listener, desired_inventory));
        }
    }

    let (reply_tx, reply_rx) = oneshot::channel();
    let permit = match peer_mgr_internal_tx.reserve().await {
        Ok(permit) => permit,
        Err(error) => {
            return effects
                .restore_then_reject(progress, "generation.dispatch", error.to_string())
                .await;
        }
    };
    progress.begin_mutation();
    permit.send(InternalCommand::ApplyReloadGeneration {
        operation_id: progress.operation.map(OwnedRuntimeConfigOperation::id),
        candidate: Box::new(new_config.clone()),
        actions,
        datasets,
        reply: reply_tx,
    });
    // The session-table acknowledgement fault keeps its `reconcile` name on
    // this route so the real-daemon fail-stop proof covers both executors.
    if sighup_ack_fault("generation") || sighup_ack_fault("reconcile") {
        drop(reply_rx);
        return fenced_reload_failure(
            progress,
            "generation.apply",
            ReloadStepError::AcknowledgementLost,
            RuntimeConfigFenceReason::AcknowledgementLost,
        );
    }
    match reply_rx.await {
        Ok(ReloadGenerationOutcome::Applied(receipt)) => {
            progress.record_applied("generation.apply", "[config]");
            for peer in &receipt.stops_pending {
                progress.record_unapplied("neighbors.stop", peer.to_string());
            }
            for member in &receipt.left_running {
                progress.record_unapplied("neighbors.left_running", member);
            }
            // The next reload stages dataset contents against the running handles.
            if let Some(datasets) = receipt.datasets.clone() {
                new_config.policy.dataset_bindings = datasets;
            }
            if let Some((rib_tx, txn)) = effects.limits
                && let Err(error) = step_result(dispatch_limit_finish(rib_tx, txn, true).await)
            {
                let reason = if matches!(error, ReloadStepError::AcknowledgementLost) {
                    RuntimeConfigFenceReason::AcknowledgementLost
                } else {
                    RuntimeConfigFenceReason::KnownDivergence
                };
                return fenced_reload_failure(progress, "prefix_limit.activate", error, reason);
            }
            if let Some(trace) = &progress.trace {
                let mut trace = trace.lock().expect("SIGHUP trace poisoned");
                trace.dynamic_limit_snapshot_pending = current.global.dynamic_neighbor_limit
                    != new_config.global.dynamic_neighbor_limit;
                trace.dialout_targets_pending = current.gnmi_dialout != new_config.gnmi_dialout;
                trace.bmp_pending = bmp_pending;
                trace.networks_snapshot_pending = current.networks != new_config.networks;
                trace.explain_snapshot_pending =
                    current.policy.explain != new_config.policy.explain;
                trace.reject_retention_snapshot_pending =
                    current.policy.reject_retention != new_config.policy.reject_retention;
            }
            let listener_trim_needed = listener_trim.is_some();
            // The removed sessions are gone: withdraw their listener keys and
            // selectors. A failure leaves only entries for addresses that are
            // no longer configured, which the peer manager refuses anyway, so
            // the adopted generation stands as a known partial.
            if let Some((listener, (md5_keys, ttl_security))) = listener_trim
                && let Err(error) = listener_mutation_step(
                    listener
                        .replace_inbound_auth(md5_keys, ttl_security, || progress.begin_mutation())
                        .await,
                    progress,
                )
            {
                error!(%receipt, error = %error, "reload generation applied, but withdrawing removed neighbors' listener MD5/GTSM entries failed");
                return acknowledge_partial(
                    progress,
                    new_config,
                    &desired_snapshot,
                    ReloadStepFailure {
                        bucket: "listener_auth.withdraw",
                        target: String::new(),
                        error,
                    },
                )
                .await;
            }
            if listener_trim_needed {
                progress.record_applied("listener_auth.withdraw", "[neighbors]");
            }
            info!(%receipt, "config reload complete (one runtime generation)");
            acknowledged_reload(
                new_config,
                desired_snapshot,
                dialout_targets,
                SighupCompletion::Complete,
                Vec::new(),
            )
        }
        Ok(ReloadGenerationOutcome::RejectedNoEffect(error)) => {
            error!(%error, "reload generation rejected before any peer effect");
            effects
                .restore_then_reject(progress, "generation.apply", error)
                .await
        }
        Ok(ReloadGenerationOutcome::FullyCompensated(undone)) => {
            for peer in &undone.stops_pending {
                progress.record_unapplied("neighbors.stop", peer.to_string());
            }
            error!(
                error = %undone.error,
                "reload generation failed; the peer manager restored the prior generation and the candidate file is left for correction"
            );
            effects
                .restore_then_reject(progress, "generation.apply", undone.error)
                .await
        }
        Ok(ReloadGenerationOutcome::CompensationAmbiguous(error)) => {
            error!(%error, "reload generation left runtime state uncertain; fencing");
            fenced_reload_failure(
                progress,
                "generation.apply",
                ReloadStepError::Rejected(error),
                RuntimeConfigFenceReason::KnownDivergence,
            )
        }
        Err(_) => fenced_reload_failure(
            progress,
            "generation.apply",
            ReloadStepError::AcknowledgementLost,
            RuntimeConfigFenceReason::AcknowledgementLost,
        ),
    }
}

/// Settle one honor-knob fan-out reply. The peer manager installs the knob in
/// its snapshot even when some EBGP peers keep their prior chains, so a
/// partial reply still advances the runtime view (the caller does that on
/// `Ok`) and names each such peer in the known-partial receipt. The reload
/// continues: the fan-out is best-effort by contract.
async fn settle_honor_step(
    progress: &mut SighupMutationProgress<'_>,
    working_config: Config,
    desired_snapshot: &Arc<AcceptedConfigSnapshot>,
    bucket: &'static str,
    dispatch: ReloadDispatch<Result<(), HonorKnobPartial>, String>,
) -> Result<Config, Box<SighupReloadOutcome>> {
    match dispatch {
        ReloadDispatch::Replied(Ok(())) => {
            progress.record_applied(bucket, "[global]");
            Ok(working_config)
        }
        ReloadDispatch::Replied(Err(partial)) => {
            warn!(
                bucket,
                error = %partial,
                "reload: [global] honor knob installed, but some peer updates or retained-route \
                 withdrawals are unconfirmed; the next SIGHUP retargets them"
            );
            progress.record_applied(bucket, "[global]");
            for (peer, reason) in partial.failed {
                let target = peer.to_string();
                if let Some(trace) = &progress.trace {
                    trace
                        .lock()
                        .expect("SIGHUP trace poisoned")
                        .plan(bucket, target.clone());
                }
                progress.record_partial(ReloadStepFailure {
                    bucket,
                    target,
                    error: ReloadStepError::Rejected(reason),
                });
            }
            Ok(working_config)
        }
        ReloadDispatch::AcknowledgementLost => Err(Box::new(fenced_reload_failure(
            progress,
            bucket,
            ReloadStepError::AcknowledgementLost,
            RuntimeConfigFenceReason::AcknowledgementLost,
        ))),
        ReloadDispatch::NotAccepted(error) => Err(Box::new(
            acknowledge_partial(
                progress,
                working_config,
                desired_snapshot,
                ReloadStepFailure {
                    bucket,
                    target: "[global]".to_string(),
                    error: ReloadStepError::NotAccepted(error),
                },
            )
            .await,
        )),
    }
}

/// Record the terminal known SIGHUP step failure, retaining earlier failures,
/// and return explicit known-partial authority. Composite finalization must acknowledge the same
/// peer-manager snapshot, bridge/persister snapshot, tracing projection, and
/// dial-out targets before the owner can settle.
///
/// Compare listener inbound inventories without regard to order. Order
/// follows config neighbor order, and a reconcile re-pushes a replaced member
/// at the end, so an equal key set can arrive in a different order; the
/// kernel's selector set is unordered.
fn listener_inventory_matches(
    left: &config::ListenerInboundInventory,
    right: &config::ListenerInboundInventory,
) -> bool {
    let normalize = |inventory: &config::ListenerInboundInventory| {
        let mut md5 = inventory.0.clone();
        md5.sort_by_key(|key| (key.peer, key.prefix_len));
        let mut ttl = inventory.1.clone();
        ttl.sort_by_key(|policy| {
            (
                policy.peer,
                policy.prefix_len,
                policy.hops.map(std::num::NonZeroU8::get),
            )
        });
        (md5, ttl)
    };
    normalize(left) == normalize(right)
}

/// The RIB took the whole file's outbound maxima before the later steps. A
/// neighbor or peer group that did not follow, or a neighbor whose
/// replacement failed after its removal, is not in the partial authority, so
/// no later reload would see its maximum to remove it: give the RIB the
/// partial authority's maxima. A dynamic member at the address of a neighbor
/// with a higher maximum can already be above what it goes back to, and the
/// RIB does not refuse the others for it. `Some` is the fence to return.
async fn restore_partial_outbound_limits(
    progress: &SighupMutationProgress<'_>,
    working_config: &Config,
) -> Option<SighupReloadOutcome> {
    let (rib_tx, applied, prior) = progress.outbound_limits_applied.as_ref()?;
    let target = working_config.outbound_prefix_limits();
    if target == *applied {
        return None;
    }
    let undone = target == *prior;
    let restored = dispatch_rib_step(rib_tx, |reply| {
        rustbgpd_rib::RibUpdate::RestoreOutboundPrefixLimits {
            txn: next_outbound_prefix_limit_txn(),
            config: target,
            reply,
        }
    })
    .await;
    if let Err(error) = step_result(restored) {
        let reason = match error {
            ReloadStepError::AcknowledgementLost => RuntimeConfigFenceReason::AcknowledgementLost,
            _ => RuntimeConfigFenceReason::KnownDivergence,
        };
        return Some(fenced_reload_failure(
            progress,
            "prefix_limit.activate",
            error,
            reason,
        ));
    }
    if undone && let Some(trace) = &progress.trace {
        trace
            .lock()
            .expect("SIGHUP trace poisoned")
            .unapply("prefix_limit.activate", "[neighbors]");
    }
    None
}

async fn acknowledge_partial(
    progress: &SighupMutationProgress<'_>,
    working_config: Config,
    desired_config: &Arc<AcceptedConfigSnapshot>,
    failure: ReloadStepFailure,
) -> SighupReloadOutcome {
    error!(
        bucket = failure.bucket,
        target = %failure.target,
        error = %failure.error,
        "config reload stopped at this step; settling the acknowledged partial runtime authority before another reload may begin"
    );
    // A step after `listener_auth.apply` failed: the live listener carries the
    // inventory this reload applied, while the receipt adopts `working_config`
    // as the partial authority. Reconcile the listener with that authority's
    // inventory through the same owned settlement executor as every other
    // step. A step that already moved MD5/GTSM-bearing state into
    // `working_config` leaves the applied set as the target; a later step
    // failing before that reconciles the listener back instead. The commit
    // point of the listener effect is this apply's acknowledgement; the
    // durable commit point is config publication.
    if let Some((listener, applied, prior)) = progress.listener_applied.clone() {
        let target = match config::listener_inbound_auth_inventory(&working_config) {
            Ok(inventory) => inventory,
            Err(error) => {
                error!(
                    error = %error,
                    failed_step = failure.bucket,
                    "cannot compute the partial runtime's listener inventory; fencing"
                );
                return fenced_reload_failure(
                    progress,
                    "listener_auth.restore",
                    ReloadStepError::Rejected(format!(
                        "listener inbound inventory for the partial runtime after {}: {error}",
                        failure.bucket
                    )),
                    RuntimeConfigFenceReason::KnownDivergence,
                );
            }
        };
        if !listener_inventory_matches(&target, &applied) {
            match listener_step(
                listener
                    .replace_inbound_auth(target.0.clone(), target.1.clone(), || {})
                    .await,
            ) {
                Ok(()) => {
                    // The record follows the listener: a reconciled set equal
                    // to the pre-reload inventory means the reload's listener
                    // effect was undone; any other set still carries it.
                    if listener_inventory_matches(&target, &prior)
                        && let Some(trace) = &progress.trace
                    {
                        trace
                            .lock()
                            .expect("SIGHUP trace poisoned")
                            .unapply("listener_auth.apply", "[neighbors]");
                    }
                }
                Err(error) => {
                    // A lost reply is an unknown outcome, not a proven
                    // failure: the listener may hold either inventory while
                    // the durable config is still the prior one. Fence rather
                    // than claim a clean rejection.
                    error!(
                        error = %error,
                        failed_step = failure.bucket,
                        "listener inbound inventory restore did not settle; fencing"
                    );
                    return fenced_reload_failure(
                        progress,
                        "listener_auth.restore",
                        ReloadStepError::Rejected(format!(
                            "listener inbound inventory restore after {}: {error}",
                            failure.bucket
                        )),
                        RuntimeConfigFenceReason::KnownDivergence,
                    );
                }
            }
        }
    }
    if matches!(failure.error, ReloadStepError::AcknowledgementLost) {
        progress.record_recovery_step(failure.bucket);
        return SighupReloadOutcome::RecoveryFenced {
            error: SighupReloadError::Failed(failure),
            reason: RuntimeConfigFenceReason::AcknowledgementLost,
        };
    }
    if !progress.accepted_effect {
        return SighupReloadOutcome::CleanNoEffect(SighupReloadError::Failed(failure));
    }
    let dialout_targets = config::gnmi_dialout_targets(&working_config).unwrap_or_default();
    let mut failures = match &progress.completion {
        SighupCompletion::Complete => Vec::new(),
        SighupCompletion::KnownPartial { failures } => failures.clone(),
    };
    failures.push(failure);
    if let Some(fenced) = restore_partial_outbound_limits(progress, &working_config).await {
        return fenced;
    }
    acknowledged_reload(
        working_config,
        Arc::clone(desired_config),
        dialout_targets,
        SighupCompletion::KnownPartial { failures },
        progress.deletions.clone(),
    )
}

#[cfg(test)]
mod tests {
    mod evpn_actors;
    mod limit_histories;
    mod vrfs;

    use std::fmt::Write as _;
    use std::path::PathBuf;

    use super::*;
    use crate::RuntimeConfigCoordinator;
    use crate::config_persister::ConfigPersister;
    use crate::peer_manager::{PeerManager, TransactionConfigScope};
    use crate::test_support::{
        assert_tier_authorized_test_config, tier_authorized_uds_test_config,
    };
    use rustbgpd_telemetry::BgpMetrics;

    async fn read_last_sighup_via_rpc(
        state: &crate::LastSighupReloadState,
    ) -> Option<rustbgpd_api::proto::SighupReloadRecord> {
        use rustbgpd_api::proto::config_service_server::ConfigService as _;

        let (peer_mgr_tx, _peer_mgr_rx) = mpsc::channel(1);
        let state = Arc::clone(state);
        let service = rustbgpd_api::ConfigService::new(
            rustbgpd_api::authz::AuthTier::SensitiveRead,
            peer_mgr_tx,
        )
        .with_last_sighup_reload(Some(Arc::new(move || {
            let record = state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            rustbgpd_api::proto::GetLastSighupReloadResponse {
                record,
                convergence: None,
            }
        })));
        service
            .get_last_sighup_reload(tonic::Request::new(
                rustbgpd_api::proto::GetLastSighupReloadRequest {},
            ))
            .await
            .unwrap()
            .into_inner()
            .record
    }

    #[test]
    fn dataplane_readiness_remains_startup_only_on_reload() {
        let current: Config = toml::from_str(
            r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"
"#,
        )
        .unwrap();
        let mut candidate = current.clone();
        candidate.global.telemetry.dataplane_readiness = true;
        assert!(config::diff_config(&current, &candidate).has_restart_required_changes());
        pin_unreconciled_daemon_runtime_fields(&mut candidate, &current);
        assert!(!candidate.global.telemetry.dataplane_readiness);
    }

    fn unique_temp_path(name: &str) -> PathBuf {
        // A timestamp suffix is not unique under parallel test load (two
        // tests can share a clock tick and then race truncating writes, so
        // one parses the other's half-written file as empty). tempfile
        // creates the file with a random name and O_EXCL; keep() hands the
        // path to the callers, which write and remove it themselves.
        tempfile::Builder::new()
            .prefix(&format!("rustbgpd-{name}-"))
            .suffix(".toml")
            .tempfile()
            .unwrap()
            .into_temp_path()
            .keep()
            .unwrap()
    }

    macro_rules! assert_not_published {
        ($outcome:expr $(,)?) => {
            assert!(matches!(
                $outcome,
                AckedPersistOutcome::Settled {
                    outcome: ConfigPersistCommitOutcome::NotPublished(_),
                    ..
                }
            ))
        };
    }

    #[test]
    fn reload_fixtures_keep_every_explicit_tier_preparation_seam() {
        let source = include_str!("reload.rs");
        let legacy_toml = concat!("enforcement = \"", "legacy\"");
        let legacy_variant = concat!("GrpcEnforcementConfig::", "Legacy");
        let expected_seams = [
            (concat!("explicit_tier", "_test_toml("), 4),
            // +1: the unspecified set_next_hop reload test writes its candidate.
            // +2: the generation preflight test writes its prior and candidate.
            // +2: the same-address BMP reload test writes both of its files.
            // +2: so does the excluded same-address pair reload test.
            // +3: the interface-only maxima test writes its prior, raise and
            // lowering.
            // +4: the two honor partial fan-out tests write their prior and
            // candidate.
            // +2: the static TCP-AO pin test writes its prior and candidate.
            // +1: the EVPN/RTC export set_next_hop reload test writes its
            // candidate.
            // +2: the pinned-TCP-AO hot-global test writes its prior and
            // candidate.
            // +2: the unchanged-maxima generation writes its prior and candidate.
            (concat!("write_tier", "_test_config("), 58),
            // +2: the two honor partial fan-out tests load their prior.
            // +1: the static TCP-AO pin test loads its prior.
            // +1: the pinned-TCP-AO hot-global test loads its prior.
            // +1: the unchanged-maxima generation loads its prior.
            // +2: the partial-repair reload tests load their initial file.
            // +1: the refused-repair reload test loads its initial file.
            // +1: the first-step divergence generation test loads its initial
            // file.
            (concat!("load_tier", "_test_config("), 49),
            // +4: the two config-bridge advisory tests load their prior and
            // candidate.
            // +2: the two TCP-AO pin tests for new and inherited chains.
            (concat!("load_tier", "_test_toml("), 15),
            (concat!("tier_authorized_uds", "_test_config("), 4),
            (concat!("assert_tier_authorized", "_test_config("), 13),
        ];

        assert!(!source.contains(legacy_toml));
        assert!(!source.contains(legacy_variant));
        for (seam, expected) in expected_seams {
            assert_eq!(
                source.matches(seam).count(),
                expected,
                "reload fixture preparation seam {seam} drifted"
            );
        }
    }

    fn dataset_reload_dir(config_toml: &str, dataset: &str) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("policies")).unwrap();
        std::fs::create_dir(dir.path().join("datasets")).unwrap();
        std::fs::write(
            dir.path().join("policies/core.rpol"),
            r"
dataset asn-set customers
policy origin-guard {
    term customers { if route.origin-as in customers { accept } }
    term rest { reject }
}
",
        )
        .unwrap();
        std::fs::write(dir.path().join("datasets/customers.list"), dataset).unwrap();
        let config_path = dir.path().join("config.toml");
        write_tier_test_config(&config_path, config_toml);
        let config = Config::load_with_diagnostics(config_path.to_str().unwrap()).unwrap();
        assert_tier_authorized_test_config(&config);
        dir
    }

    #[derive(Clone)]
    struct TestEvpnRuntimeConverger {
        results: std::sync::Arc<
            std::sync::Mutex<
                std::collections::VecDeque<
                    Result<(), crate::evpn_runtime_converger::DaemonEvpnRuntimeConvergeError>,
                >,
            >,
        >,
    }

    impl crate::evpn_runtime_converger::DaemonEvpnRuntimeConverger for TestEvpnRuntimeConverger {
        fn converge<'a>(
            &'a self,
            _current: &'a rustbgpd_evpn::EvpnRuntimeModel,
            _candidate: &'a rustbgpd_evpn::EvpnRuntimeCandidate,
            _plan: &'a rustbgpd_evpn::EvpnRuntimePlan,
        ) -> crate::evpn_runtime_converger::DaemonEvpnRuntimeConvergeFuture<'a> {
            let result = self.results.lock().unwrap().pop_front().unwrap_or(Ok(()));
            Box::pin(async move { result })
        }
    }

    fn evpn_reload_apply(
        initial: &Config,
        result: Result<(), crate::evpn_runtime_converger::DaemonEvpnRuntimeConvergeError>,
    ) -> (
        crate::evpn_runtime_converger::EvpnRuntimeReloadApply,
        std::sync::Arc<std::sync::Mutex<rustbgpd_evpn::EvpnRuntimeCoordinator>>,
    ) {
        evpn_reload_apply_sequence(initial, vec![result])
    }

    fn evpn_reload_apply_sequence(
        initial: &Config,
        results: Vec<Result<(), crate::evpn_runtime_converger::DaemonEvpnRuntimeConvergeError>>,
    ) -> (
        crate::evpn_runtime_converger::EvpnRuntimeReloadApply,
        std::sync::Arc<std::sync::Mutex<rustbgpd_evpn::EvpnRuntimeCoordinator>>,
    ) {
        let coordinator = std::sync::Arc::new(std::sync::Mutex::new(
            rustbgpd_evpn::EvpnRuntimeCoordinator::new(
                initial.resolve_evpn_instances().unwrap(),
                initial.resolve_evpn_ip_vrfs().unwrap(),
                initial.resolve_ethernet_segments().unwrap(),
            ),
        ));
        let apply_lock = std::sync::Arc::new(tokio::sync::Mutex::new(()));
        let converger = std::sync::Arc::new(TestEvpnRuntimeConverger {
            results: std::sync::Arc::new(std::sync::Mutex::new(results.into())),
        });
        (
            crate::evpn_runtime_converger::EvpnRuntimeReloadApply::new(
                coordinator.clone(),
                apply_lock,
                converger,
                initial.clone(),
            ),
            coordinator,
        )
    }

    const EVPN_VNI_100_TOML: &str = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.1"
"#;

    const EVPN_VNI_100_200_TOML: &str = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.1"

[[evpn_instances]]
vni = 200
rd = "65000:200"
route_targets = ["65000:200"]
local_vtep_ip = "10.0.0.1"
"#;

    const SVD_DEVICE: &str = r#"
[managed_netdevs]
owner_token = "leaf-1"
[[managed_netdevs.svd_vxlans]]
name = "vx-svd"
bridge = "br100"
"#;

    fn managed_svd_source(second: Option<u32>) -> String {
        let additional = second.map_or_else(String::new, |vni| {
            format!(
                "\n[[evpn_instances]]\nvni = {vni}\nrd = \"65000:{vni}\"\n\
             route_targets = [\"65000:{vni}\"]\nlocal_vtep_ip = \"10.0.0.1\"\n\
             bridge = \"br100\"\nbridge_vlan = 20\n"
            )
        });
        format!(
            "{EVPN_VNI_100_TOML}\nbridge = \"br100\"\nbridge_vlan = 10\n{additional}{SVD_DEVICE}"
        )
    }

    async fn check_managed_svd_reload(old: Option<u32>, new: Option<u32>, expected: &str) {
        let source = managed_svd_source(old);
        let initial = load_config_from_toml("svd-start", &source);
        let (apply, coordinator) = evpn_reload_apply(&initial, Ok(()));
        // A newer API baseline has changed an RT without changing any binding.
        let live = load_config_from_toml("svd-api", &source.replace("65000:100", "65001:100"));
        apply.apply_config(&live).await.unwrap();
        let generation = coordinator.lock().unwrap().model().generation();
        let desired = managed_svd_source(new)
            .replace("asn = 65001", "asn = 65001\ndynamic_neighbor_limit = 149");
        let candidate = load_config_from_toml("svd-target", &desired);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, &desired).unwrap();
        let (tx, _rx) = mpsc::channel(1);
        let trace: SighupReloadTraceHandle = Arc::default();
        let authority = reload_config_recorded(
            path.to_str().unwrap(),
            &initial,
            initial.global.telemetry.grpc_tcp.as_ref(),
            initial.global.telemetry.grpc_uds.as_ref(),
            &tx,
            None,
            Some(&apply),
            Some(trace.clone()),
        )
        .await
        .expect("independent hot edit must be accepted");
        assert_eq!(coordinator.lock().unwrap().model().generation(), generation);
        assert_eq!(authority.runtime.evpn_instances, live.evpn_instances);
        assert_eq!(authority.desired.evpn_instances, candidate.evpn_instances);
        assert_eq!(authority.runtime.effective_dynamic_neighbor_limit(), 149);
        let record = crate::last_sighup_record(
            std::time::SystemTime::now(),
            &Ok(Ok(authority)),
            &trace.lock().unwrap(),
        );
        assert!(
            record
                .pending_restart_required_fields
                .iter()
                .any(|field| field.contains("vx-svd") && field.contains(expected)),
            "{record:?}"
        );
        // The independent limit is credited later, at snapshot publication.
        // A pinned EVPN change is neither an attempted nor a failed apply.
        assert!(
            record
                .applied
                .iter()
                .chain(&record.unapplied)
                .all(|effect| effect.bucket != "evpn_runtime.apply")
        );
        let diff = config::diff_config(&initial, &candidate);
        assert_eq!(diff.reload_validation_error, None);
        let text = config::format_config_diff(&diff);
        assert!(text.contains("vx-svd") && text.contains(expected), "{text}");
        let json = config::config_diff_json_value(&diff);
        assert_eq!(json["restart_required"]["evpn_instances_changed"], true);
        assert!(json["restart_required"].to_string().contains(expected));
    }

    #[tokio::test]
    async fn managed_svd_reload_add() {
        check_managed_svd_reload(None, Some(200), "VLAN 20 -> VNI 200").await;
    }

    #[tokio::test]
    async fn managed_svd_reload_remove() {
        check_managed_svd_reload(Some(200), None, "VLAN 20 -> VNI 200").await;
    }

    #[tokio::test]
    async fn managed_svd_reload_remap() {
        check_managed_svd_reload(Some(200), Some(300), "VLAN 20 -> VNI 300").await;
    }

    const BLUE_IP_VRF: &str = r#"
[[evpn_ip_vrfs]]
name = "tenant-blue"
vni = 5000
rd = "65000:5000"
route_targets = ["65000:5000"]
local_vtep_ip = "10.0.0.100"
router_mac = "02:00:00:00:00:01"
vrf_device = "vrf-blue"
l3vxlan_device = "vni5000"
table_id = 5000
"#;

    const MANAGED_BLUE_VRF: &str =
        "\n[[managed_netdevs.vrfs]]\nname = \"vrf-blue\"\ntable_id = 5000\n";

    fn conflicting_svd_remap() -> String {
        managed_svd_source(Some(300))
            + "\n[[fib_tables]]\nname = \"edge\"\ntable_id = 5000\nmetric = 200\n"
    }

    #[tokio::test]
    async fn managed_svd_pin_rejects_fib_collision_before_dispatch() {
        check_pinned_table(BLUE_IP_VRF, "[[evpn_ip_vrfs]]").await;
        check_pinned_table(MANAGED_BLUE_VRF, "[managed_netdevs]").await;
    }

    #[test]
    fn managed_svd_diff_refuses_held_ip_vrf_table() {
        check_pinned_table_diff(BLUE_IP_VRF, "evpn_ip_vrfs_changed");
    }

    #[test]
    fn managed_svd_diff_refuses_held_managed_vrf_table() {
        check_pinned_table_diff(MANAGED_BLUE_VRF, "managed_netdevs_changed");
    }

    fn check_pinned_table_diff(owner: &str, restart_field: &str) {
        let initial = load_config_from_toml("svd-start", &(managed_svd_source(Some(200)) + owner));
        let desired = conflicting_svd_remap();
        let candidate = load_config_from_toml("svd-target", &desired);
        let diff = config::diff_config(&initial, &candidate);
        assert!(
            diff.reload_validation_error
                .as_deref()
                .is_some_and(|error| error.contains("5000"))
        );
        assert!(matches!(
            diff.sighup_route,
            config::SighupReloadRoute::Rejected { .. }
        ));
        let text = config::format_config_diff(&diff);
        assert!(
            text.contains("reload.validate") && !text.contains("Reload-applied changes:"),
            "{text}"
        );
        let json = config::config_diff_json_value(&diff);
        assert_eq!(json["reload_applied"], serde_json::json!({}));
        assert_eq!(json["restart_required"][restart_field], true, "{json}");
        assert!(
            json["restart_required"]["managed_svd_binding_changes"]
                .to_string()
                .contains("vx-svd")
        );
    }

    async fn check_pinned_table(owner: &str, field: &str) {
        let source = managed_svd_source(Some(200));
        let initial = load_config_from_toml("svd-start", &(source + owner));
        let (apply, coordinator) = evpn_reload_apply(&initial, Ok(()));
        let generation = coordinator.lock().unwrap().model().generation();
        let desired = conflicting_svd_remap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, desired).unwrap();
        let (tx, mut rx) = mpsc::channel(1);
        let (fib, mut fib_rx) = mpsc::channel(1);
        let trace: SighupReloadTraceHandle = Arc::default();
        let outcome = tokio::select! {
            outcome = reload_config_recorded(
                path.to_str().unwrap(), &initial, None, None, &tx, Some(&fib),
                Some(&apply), Some(trace.clone()),
            ) => outcome,
            _ = fib_rx.recv() => panic!("FIB actor received the held IP-VRF's table"),
            _ = rx.recv() => panic!("peer manager received an invalid candidate"),
        };
        let SighupReloadOutcome::CleanNoEffect(error) = outcome else {
            panic!("invalid pinned runtime must be rejected");
        };
        let message = error.to_string();
        for detail in ["vx-svd", "restart", "5000", "fib_tables"] {
            assert!(message.contains(detail), "{message}");
        }
        assert_eq!(coordinator.lock().unwrap().model().generation(), generation);
        assert!(
            trace
                .lock()
                .unwrap()
                .pending_restart_required_fields
                .contains(field)
        );
    }

    #[tokio::test]
    async fn managed_svd_receipt_uses_committed_ip_vrfs() {
        let source = managed_svd_source(Some(200));
        let initial = load_config_from_toml("svd-start", &source);
        let (apply, _) = evpn_reload_apply(&initial, Ok(()));
        let live = load_config_from_toml("svd-api", &(source + BLUE_IP_VRF));
        apply.apply_config(&live).await.unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let (tx, _rx) = mpsc::channel(1);
        for (vrfs, held) in [("", true), (BLUE_IP_VRF, false)] {
            std::fs::write(&path, managed_svd_source(Some(300)) + vrfs).unwrap();
            let trace: SighupReloadTraceHandle = Arc::default();
            let authority = reload_config_recorded(
                path.to_str().unwrap(),
                &initial,
                None,
                None,
                &tx,
                None,
                Some(&apply),
                Some(trace.clone()),
            )
            .await
            .expect("remap must be pinned");
            assert_eq!(authority.runtime.evpn_ip_vrfs, live.evpn_ip_vrfs);
            let record = crate::last_sighup_record(
                std::time::SystemTime::now(),
                &Ok(Ok(authority)),
                &trace.lock().unwrap(),
            );
            assert_eq!(
                record
                    .pending_restart_required_fields
                    .iter()
                    .any(|field| field == "[[evpn_ip_vrfs]]"),
                held,
                "{record:?}"
            );
        }
    }

    #[tokio::test]
    async fn managed_svd_diff_allows_independent_generation_and_same_bindings() {
        let source = managed_svd_source(None);
        let initial = load_config_from_toml("svd-start", &source);
        let desired = format!(
            "{}\n[[neighbors]]\naddress = \"192.0.2.2\"\nremote_asn = 65002\n",
            managed_svd_source(Some(200))
        );
        let candidate = load_config_from_toml("svd-generation", &desired);
        let diff = config::diff_config(&initial, &candidate);
        assert_eq!(diff.sighup_route, config::SighupReloadRoute::Generation);
        let unchanged = load_config_from_toml("svd-rt", &source.replace("65000:100", "65001:100"));
        let diff = config::diff_config(&initial, &unchanged);
        assert_eq!(
            diff.evpn_runtime_change_class,
            config::EvpnRuntimeChangeClass::ReloadApplied
        );
        let (apply, _) = evpn_reload_apply(&initial, Ok(()));
        apply.apply_config(&unchanged).await.unwrap();
        let (tx, _rx) = mpsc::channel(1);
        let (internal, actor) = spawn_generation_mock(Vec::new(), None);
        let outcome = reload_config_with_tcp_ao(
            SighupReloadPlan {
                baseline_runtime: initial.clone(),
                desired: AcceptedConfigSnapshot::from_config_for_test(candidate.clone()),
                honor_redrive: HonorRedrive::default(),
                running_cluster_id: None,
            },
            initial.global.telemetry.grpc_tcp.as_ref(),
            initial.global.telemetry.grpc_uds.as_ref(),
            &tx,
            Some(&internal),
            None,
            None,
            Some(&apply),
            None,
            None,
        )
        .await;
        drop(internal);
        let calls = actor.await.unwrap();
        let runtime = outcome.expect("independent neighbor generation");
        assert_eq!(calls.len(), 1);
        assert_eq!(runtime.evpn_instances, unchanged.evpn_instances);
        assert_eq!(runtime.neighbors, candidate.neighbors);
    }

    const EVPN_VNI_100_200_300_TOML: &str = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.1"

[[evpn_instances]]
vni = 200
rd = "65000:200"
route_targets = ["65000:200"]
local_vtep_ip = "10.0.0.1"

[[evpn_instances]]
vni = 300
rd = "65000:300"
route_targets = ["65000:300"]
local_vtep_ip = "10.0.0.1"
"#;

    #[tokio::test]
    async fn bounded_control_lanes_apply_capacity_one_fifo_backpressure() {
        use tokio::time::{Duration, timeout};

        let config = load_config_from_toml("bounded-control-lane", baseline_toml());
        let (internal_tx, mut internal_rx) = mpsc::channel(1);
        let (first_ack, first_ack_rx) = oneshot::channel();
        internal_tx
            .send(InternalCommand::ReplaceConfigSnapshot {
                config: Box::new(config.clone()),
                deletions: Vec::new(),
                ack: Some(first_ack),
            })
            .await
            .unwrap();
        let (second_ack, second_ack_rx) = oneshot::channel();
        let mut second = Box::pin(internal_tx.send(InternalCommand::ReplaceConfigSnapshot {
            config: Box::new(config.clone()),
            deletions: Vec::new(),
            ack: Some(second_ack),
        }));
        assert!(
            timeout(Duration::from_millis(10), &mut second)
                .await
                .is_err()
        );
        let InternalCommand::ReplaceConfigSnapshot { ack, .. } = internal_rx.recv().await.unwrap()
        else {
            panic!("first internal command must retain its identity");
        };
        ack.unwrap().send(Ok(())).unwrap();
        second.await.unwrap();
        let InternalCommand::ReplaceConfigSnapshot { ack, .. } = internal_rx.recv().await.unwrap()
        else {
            panic!("second internal command must retain its identity");
        };
        ack.unwrap().send(Ok(())).unwrap();
        first_ack_rx.await.unwrap().unwrap();
        second_ack_rx.await.unwrap().unwrap();

        let snapshot = AcceptedConfigSnapshot::from_config_for_test(config);
        let (replace_tx, mut replace_rx) = mpsc::channel(1);
        let (first_adopted, first_adopted_rx) = oneshot::channel();
        replace_tx
            .send(AcceptedBridgeReplacement {
                snapshot: Arc::clone(&snapshot),
                adopted: first_adopted,
            })
            .await
            .unwrap();
        let (second_adopted, second_adopted_rx) = oneshot::channel();
        let mut second = Box::pin(replace_tx.send(AcceptedBridgeReplacement {
            snapshot,
            adopted: second_adopted,
        }));
        assert!(
            timeout(Duration::from_millis(10), &mut second)
                .await
                .is_err()
        );
        let first = replace_rx.recv().await.unwrap();
        first.adopted.send(ReloadDispatch::Replied(())).unwrap();
        second.await.unwrap();
        let second = replace_rx.recv().await.unwrap();
        second.adopted.send(ReloadDispatch::Replied(())).unwrap();
        assert!(matches!(
            first_adopted_rx.await.unwrap(),
            ReloadDispatch::Replied(())
        ));
        assert!(matches!(
            second_adopted_rx.await.unwrap(),
            ReloadDispatch::Replied(())
        ));
    }

    #[test]
    fn bounded_control_lane_source_inventory_is_closed() {
        let main = include_str!("main.rs");
        let reload = include_str!("reload.rs");
        let transaction = include_str!("config_transaction_control.rs");
        assert!(
            main.contains("let (peer_mgr_internal_tx, peer_mgr_internal_rx) = mpsc::channel(1)")
        );
        assert!(main.contains("let (bridge_replace_tx, bridge_replace_rx) = mpsc::channel(1)"));
        assert!(reload.contains("mpsc::Receiver<AcceptedBridgeReplacement>"));
        assert!(reload.contains("mpsc::Sender<AcceptedBridgeReplacement>"));
        assert!(!reload.contains(concat!(
            "mpsc::Unbounded",
            "Sender<AcceptedBridgeReplacement>"
        )));
        assert!(!reload.contains(concat!(
            "mpsc::Unbounded",
            "Receiver<AcceptedBridgeReplacement>"
        )));
        assert!(!transaction.contains(concat!("mpsc::Unbounded", "Sender<InternalCommand>")));
        assert!(!transaction.contains(concat!("mpsc::Unbounded", "Receiver<InternalCommand>")));
        assert!(!reload.contains(concat!("try_", "send(AcceptedBridgeReplacement")));
        assert!(!transaction.contains(concat!("try_", "send(InternalCommand")));
        assert!(reload.contains(concat!("mpsc::Unbounded", "Receiver<Box<Config>>")));
    }

    #[tokio::test]
    async fn sighup_runtime_baseline_reads_peer_manager_snapshot_after_typed_stage() {
        let initial = load_config_from_toml("runtime-baseline-initial", baseline_toml());
        let mut candidate = initial.clone();
        candidate.neighbors[0].hold_time = Some(45);

        let (tx, rx) = mpsc::channel(16);
        let (internal_tx, internal_rx) = mpsc::channel(1);
        let (rib_tx, mut rib_rx) = mpsc::channel(64);
        let manager = PeerManager::new_with_config(
            rx,
            internal_rx,
            65001,
            "10.0.0.1".parse().unwrap(),
            None,
            None,
            BgpMetrics::new(),
            rib_tx,
            None,
            None,
            initial,
        );
        let handle = tokio::spawn(manager.run());
        let Some(rustbgpd_rib::RibUpdate::PublishDampeningOwners { reply, .. }) =
            rib_rx.recv().await
        else {
            panic!("expected initial configured-owner publication");
        };
        reply.send(Ok(())).unwrap();

        let (stage_tx, stage_rx) = oneshot::channel();
        internal_tx
            .send(InternalCommand::StageTransactionConfig {
                candidate: Box::new(candidate),
                scope: TransactionConfigScope::Full,
                reply: stage_tx,
            })
            .await
            .unwrap();
        let rollback_token = stage_rx.await.unwrap().unwrap();
        drop(rollback_token);

        let snapshot = runtime_config_snapshot(&tx).await.unwrap();
        assert_eq!(snapshot.neighbors[0].hold_time, Some(45));

        tx.send(PeerManagerCommand::Shutdown).await.unwrap();
        handle.await.unwrap();
    }

    #[tokio::test]
    async fn runtime_config_snapshot_errors_when_peer_manager_is_gone() {
        let (tx, rx) = mpsc::channel(1);
        drop(rx);

        let error = runtime_config_snapshot(&tx).await.unwrap_err();
        assert!(error.contains("send to peer manager failed"), "{error}");
    }

    /// SIGHUP that adds mTLS to `grpc_tcp` must NOT advance the
    /// in-memory config's `grpc_tcp` field — the live listener is
    /// still serving the prior config (no listener rebind on
    /// reload), so the runtime snapshot has to keep pointing at the
    /// live state. Without this, future reloads compare against the
    /// already-mutated snapshot and the drift error stops firing.
    #[expect(
        clippy::too_many_lines,
        reason = "one fixture proves plaintext bearer startup and later mTLS drift pinning"
    )]
    #[tokio::test]
    async fn reload_pins_grpc_tcp_to_live_listener_snapshot() {
        let path = unique_temp_path("reload-grpc-tcp-pin");
        let token = unique_temp_path("reload-grpc-token");
        std::fs::write(&token, "test-bearer-token\n").unwrap();

        // Initial config: grpc_tcp present but plaintext (no TLS).
        std::fs::write(
            &path,
            format!(
                r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[global.telemetry.grpc_tcp]
address = "0.0.0.0:50051"
token_file = {token:?}
principal = "rustbgpd://operator/test-only"

[security.grpc]
enforcement = "tier"

[security.grpc.roles]
"rustbgpd://operator/test-only" = "operator"

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
hold_time = 90
"#,
                token = token.to_str().unwrap(),
            ),
        )
        .unwrap();

        let initial = load_tier_test_config(&path);
        assert_tier_authorized_test_config(&initial);
        let live_grpc_tcp = initial.global.telemetry.grpc_tcp.clone();
        let live_grpc_uds = initial.global.telemetry.grpc_uds.clone();
        let live_tcp = live_grpc_tcp.as_ref().unwrap();
        assert!(
            live_tcp.tls_cert_file.is_none()
                && live_tcp.tls_key_file.is_none()
                && live_tcp.tls_client_ca_file.is_none(),
            "initial listener must be plaintext"
        );

        // Operator overwrites the file with an mTLS-enabled config.
        // Validation now reads PEM material at config load, so the
        // paths must point at real PEM-shaped files.
        let cert = unique_temp_path("reload-pin-cert.pem");
        let key = unique_temp_path("reload-pin-key.pem");
        let ca = unique_temp_path("reload-pin-ca.pem");
        std::fs::write(
            &cert,
            "-----BEGIN CERTIFICATE-----\nMIIBstub\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        std::fs::write(
            &key,
            "-----BEGIN PRIVATE KEY-----\nMIIBstub\n-----END PRIVATE KEY-----\n",
        )
        .unwrap();
        std::fs::write(
            &ca,
            "-----BEGIN CERTIFICATE-----\nMIIBstub\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        let mtls_toml = format!(
            r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[global.telemetry.grpc_tcp]
address = "0.0.0.0:50051"
token_file = {token:?}
tls_cert_file = {cert:?}
tls_key_file = {key:?}
tls_client_ca_file = {ca:?}
tls_expiry_warning_seconds = 604800

[security.grpc]
enforcement = "tier"

[security.grpc.roles]
"rustbgpd://operator/test-only" = "operator"

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
hold_time = 90
"#,
            cert = cert.to_str().unwrap(),
            key = key.to_str().unwrap(),
            ca = ca.to_str().unwrap(),
            token = token.to_str().unwrap(),
        );
        std::fs::write(&path, mtls_toml).unwrap();

        let (peer_mgr_tx, _peer_mgr_rx) = mpsc::channel(8);
        let returned = reload_config(
            path.to_str().unwrap(),
            &initial,
            live_grpc_tcp.as_ref(),
            live_grpc_uds.as_ref(),
            &peer_mgr_tx,
            None,
            None,
        )
        .await
        .expect("reload should return a config even when grpc_tcp drifts");
        assert_tier_authorized_test_config(&returned);
        assert_eq!(
            returned
                .global
                .telemetry
                .grpc_tcp
                .as_ref()
                .unwrap()
                .tls_expiry_warning_seconds,
            0
        );
        assert_eq!(
            returned
                .desired
                .global
                .telemetry
                .grpc_tcp
                .as_ref()
                .unwrap()
                .tls_expiry_warning_seconds,
            604_800
        );
        assert_eq!(
            returned.desired.security.grpc.enforcement,
            crate::config::GrpcEnforcementConfig::Tier
        );
        assert_eq!(
            returned
                .desired
                .security
                .grpc
                .roles
                .get("rustbgpd://operator/test-only"),
            Some(&crate::config::GrpcRoleConfig::Operator)
        );

        // The returned config's grpc_tcp MUST equal the live listener
        // snapshot, NOT the new declared mTLS config. Otherwise a
        // second reload would compare new declared vs already-updated
        // snapshot and stop warning.
        assert_eq!(
            returned.global.telemetry.grpc_tcp, live_grpc_tcp,
            "reload must pin grpc_tcp to the live listener snapshot until the daemon restarts"
        );
        assert!(
            returned
                .global
                .telemetry
                .grpc_tcp
                .as_ref()
                .is_some_and(|cfg| cfg.tls_cert_file.is_none()),
            "returned grpc_tcp must NOT carry the newly declared TLS material"
        );

        std::fs::remove_file(&path).ok();
        std::fs::remove_file(&cert).ok();
        std::fs::remove_file(&key).ok();
        std::fs::remove_file(&ca).ok();
        std::fs::remove_file(&token).ok();
    }

    /// Regression: `[[dynamic_neighbors]]` edits must be carried into the
    /// runtime snapshot returned by `reload_config`. The accept-matcher is
    /// rebuilt from that snapshot when finalization swaps it into
    /// the peer manager (#338) — previously the main reload path never
    /// copied the new range set into `working_config`, so the swap
    /// re-parsed the OLD ranges, the SIGHUP edit silently never took
    /// effect, and every later SIGHUP re-detected (and re-dropped) the
    /// same diff.
    #[tokio::test]
    async fn reload_carries_dynamic_neighbor_edits_into_runtime_snapshot() {
        let path = unique_temp_path("reload-dynamic-neighbors");

        let base = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[peer_groups.fabric]
hold_time = 90
"#;
        std::fs::write(
            &path,
            format!(
                r#"{base}
[[dynamic_neighbors]]
prefix = "192.0.2.0/24"
peer_group = "fabric"
remote_asn = 65002
"#
            ),
        )
        .unwrap();
        let initial = load_tier_test_config(&path);
        let live_grpc_tcp = initial.global.telemetry.grpc_tcp.clone();
        let live_grpc_uds = initial.global.telemetry.grpc_uds.clone();
        assert_eq!(initial.dynamic_neighbors.len(), 1);

        // Edit the existing range and add a second one.
        std::fs::write(
            &path,
            format!(
                r#"{base}
[[dynamic_neighbors]]
prefix = "192.0.3.0/24"
peer_group = "fabric"
remote_asn = 65002

[[dynamic_neighbors]]
prefix = "198.51.100.0/24"
peer_group = "fabric"
remote_asn = 65003
"#
            ),
        )
        .unwrap();

        let (peer_mgr_tx, _peer_mgr_rx) = mpsc::channel(8);
        let returned = reload_config(
            path.to_str().unwrap(),
            &initial,
            live_grpc_tcp.as_ref(),
            live_grpc_uds.as_ref(),
            &peer_mgr_tx,
            None,
            None,
        )
        .await
        .expect("reload should produce a runtime snapshot");

        assert_eq!(
            returned.dynamic_neighbors.len(),
            2,
            "runtime snapshot must carry the edited [[dynamic_neighbors]] set"
        );
        assert_eq!(returned.dynamic_neighbors[0].prefix, "192.0.3.0/24");
        assert_eq!(returned.dynamic_neighbors[1].prefix, "198.51.100.0/24");
        // Convergence: a second reload diffing against the returned
        // snapshot must see no remaining [[dynamic_neighbors]] delta.
        let second = reload_config(
            path.to_str().unwrap(),
            &returned,
            live_grpc_tcp.as_ref(),
            live_grpc_uds.as_ref(),
            &peer_mgr_tx,
            None,
            None,
        )
        .await
        .expect("second reload should succeed");
        assert_eq!(
            second.dynamic_neighbors, returned.dynamic_neighbors,
            "second reload must converge with no dynamic-neighbor delta"
        );

        std::fs::remove_file(&path).ok();
    }

    /// If the ADR-0063 coordinator is not available to SIGHUP, edits to
    /// `[[evpn_instances]]` must NOT advance the in-memory config's
    /// `evpn_instances` field. Without pinning, the next reload would
    /// compare against the already-mutated snapshot and the drift error
    /// would silently stop firing — operators would believe their edits
    /// had taken effect when the EVPN runtime stayed on the prior set.
    #[tokio::test]
    async fn reload_pins_evpn_instances_to_startup_snapshot() {
        let path = unique_temp_path("reload-evpn-pin");

        // Initial config: one EVPN instance.
        std::fs::write(
            &path,
            r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.1"
"#,
        )
        .unwrap();

        let initial = load_tier_test_config(&path);
        let live_grpc_tcp = initial.global.telemetry.grpc_tcp.clone();
        let live_grpc_uds = initial.global.telemetry.grpc_uds.clone();
        assert_eq!(initial.evpn_instances.len(), 1);
        assert_eq!(initial.evpn_instances[0].vni, 100);

        // Operator rewrites the file: VNI changes, RTs expand, a new
        // instance appears. With no coordinator hook supplied to
        // `reload_config`, the reload path must surface the drift and pin
        // the snapshot.
        std::fs::write(
            &path,
            r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100", "65000:200"]
local_vtep_ip = "10.0.0.1"

[[evpn_instances]]
vni = 200
rd = "65000:200"
route_targets = ["65000:200"]
local_vtep_ip = "10.0.0.1"
"#,
        )
        .unwrap();

        let (peer_mgr_tx, _peer_mgr_rx) = mpsc::channel(8);
        let returned = reload_config(
            path.to_str().unwrap(),
            &initial,
            live_grpc_tcp.as_ref(),
            live_grpc_uds.as_ref(),
            &peer_mgr_tx,
            None,
            None,
        )
        .await
        .expect("reload should return a config even when only evpn_instances drift");

        // The returned config's evpn_instances MUST equal the startup
        // snapshot, NOT the new declared block. Otherwise a second
        // reload would compare new declared vs already-updated snapshot
        // and stop warning.
        assert_eq!(
            returned.evpn_instances, initial.evpn_instances,
            "reload must pin evpn_instances to the startup snapshot until the daemon restarts"
        );
        assert_eq!(
            returned.evpn_instances.len(),
            1,
            "second instance must NOT have advanced into the runtime snapshot"
        );
        assert_eq!(
            returned.evpn_instances[0].route_targets.len(),
            1,
            "RT-list expansion must NOT have advanced into the runtime snapshot"
        );

        std::fs::remove_file(&path).ok();
    }

    #[tokio::test]
    async fn reload_hot_applies_evpn_runtime_when_coordinator_accepts() {
        let path = unique_temp_path("reload-evpn-hot-apply");
        std::fs::write(
            &path,
            r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.1"
"#,
        )
        .unwrap();
        let initial = load_tier_test_config(&path);
        let live_grpc_tcp = initial.global.telemetry.grpc_tcp.clone();
        let live_grpc_uds = initial.global.telemetry.grpc_uds.clone();
        let (apply, coordinator) = evpn_reload_apply(&initial, Ok(()));

        std::fs::write(
            &path,
            r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.1"

[[evpn_instances]]
vni = 200
rd = "65000:200"
route_targets = ["65000:200"]
local_vtep_ip = "10.0.0.1"
"#,
        )
        .unwrap();

        let (peer_mgr_tx, _peer_mgr_rx) = mpsc::channel(8);
        let returned = reload_config(
            path.to_str().unwrap(),
            &initial,
            live_grpc_tcp.as_ref(),
            live_grpc_uds.as_ref(),
            &peer_mgr_tx,
            None,
            Some(&apply),
        )
        .await
        .expect("reload should hot-apply coordinator-supported EVPN runtime edits");

        let added = rustbgpd_evpn::EvpnInstanceId::new(200).unwrap();
        assert_eq!(
            returned.evpn_instances.len(),
            2,
            "accepted EVPN runtime apply should advance the returned runtime snapshot"
        );
        assert!(
            coordinator
                .lock()
                .unwrap()
                .model()
                .instances()
                .get(added)
                .is_some(),
            "EVPN coordinator should commit the SIGHUP candidate"
        );
        std::fs::remove_file(&path).ok();
    }

    /// A restart-required daemon identity edit must not leak into a concurrent
    /// hot EVPN apply. Auto-derived route targets consume the local ASN, so the
    /// coordinator must resolve the candidate from the pinned runtime snapshot
    /// while the raw edit remains visible in the desired snapshot.
    #[tokio::test]
    async fn reload_evpn_auto_derived_rt_uses_pinned_runtime_asn() {
        let path = unique_temp_path("reload-evpn-pinned-asn");
        std::fs::write(
            &path,
            r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.1"
"#,
        )
        .unwrap();
        let initial = load_config_from_toml(
            "reload-evpn-pinned-asn-startup",
            &std::fs::read_to_string(&path).unwrap(),
        );
        let live_grpc_tcp = initial.global.telemetry.grpc_tcp.clone();
        let live_grpc_uds = initial.global.telemetry.grpc_uds.clone();
        let (apply, coordinator) = evpn_reload_apply(&initial, Ok(()));

        std::fs::write(
            &path,
            r#"
[global]
asn = 65100
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.1"

[[evpn_instances]]
vni = 200
rd = "65000:200"
auto_derive_route_target = true
local_vtep_ip = "10.0.0.1"
"#,
        )
        .unwrap();

        let (peer_mgr_tx, _peer_mgr_rx) = mpsc::channel(8);
        let returned = reload_config(
            path.to_str().unwrap(),
            &initial,
            live_grpc_tcp.as_ref(),
            live_grpc_uds.as_ref(),
            &peer_mgr_tx,
            None,
            Some(&apply),
        )
        .await
        .expect("combined ASN and EVPN edit should retain both snapshots");

        assert_eq!(
            returned.global.asn, 65001,
            "runtime identity must retain the startup ASN"
        );
        assert_eq!(
            returned.desired.global.asn, 65100,
            "the restart-required ASN edit must remain visible as desired drift"
        );

        let added = rustbgpd_evpn::EvpnInstanceId::new(200).unwrap();
        let coordinator = coordinator.lock().unwrap();
        let instance = coordinator
            .model()
            .instances()
            .get(added)
            .expect("the concurrent hot EVPN addition must commit");
        let route_targets = instance
            .route_targets
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>();
        assert_eq!(
            route_targets,
            ["65001:268435656"],
            "auto-derived route targets must use the pinned startup ASN"
        );

        std::fs::remove_file(&path).ok();
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "reload hot-apply test keeps initial/candidate EVPN TOML fixtures inline"
    )]
    async fn reload_hot_applies_additive_evpn_runtime_build_up() {
        let path = unique_temp_path("reload-evpn-additive-hot-apply");
        std::fs::write(
            &path,
            r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.1"
ip_vrf = "tenant-blue"
advertise_svi_mac = true

[[evpn_ip_vrfs]]
name = "tenant-blue"
vni = 5000
rd = "65000:5000"
route_targets = ["65000:5000"]
local_vtep_ip = "10.0.0.100"
router_mac = "02:00:00:00:00:01"
vrf_device = "vrf-blue"
l3vxlan_device = "vni5000"
table_id = 5000

[[ethernet_segments]]
esi = "00:00:00:00:00:00:00:00:00:01"
member_vnis = [100]
originator_ip = "10.0.0.1"
"#,
        )
        .unwrap();
        let initial = load_tier_test_config(&path);
        let live_grpc_tcp = initial.global.telemetry.grpc_tcp.clone();
        let live_grpc_uds = initial.global.telemetry.grpc_uds.clone();
        let (apply, coordinator) = evpn_reload_apply(&initial, Ok(()));

        std::fs::write(
            &path,
            r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.1"
ip_vrf = "tenant-blue"
advertise_svi_mac = true

[[evpn_instances]]
vni = 200
rd = "65000:200"
route_targets = ["65000:200"]
local_vtep_ip = "10.0.0.1"
ip_vrf = "tenant-green"
advertise_svi_mac = true

[[evpn_ip_vrfs]]
name = "tenant-blue"
vni = 5000
rd = "65000:5000"
route_targets = ["65000:5000"]
local_vtep_ip = "10.0.0.100"
router_mac = "02:00:00:00:00:01"
vrf_device = "vrf-blue"
l3vxlan_device = "vni5000"
table_id = 5000

[[evpn_ip_vrfs]]
name = "tenant-green"
vni = 6000
rd = "65000:6000"
route_targets = ["65000:6000"]
local_vtep_ip = "10.0.0.101"
router_mac = "02:00:00:00:00:02"
vrf_device = "vrf-green"
l3vxlan_device = "vni6000"
table_id = 6000

[[ethernet_segments]]
esi = "00:00:00:00:00:00:00:00:00:01"
member_vnis = [100]
originator_ip = "10.0.0.1"

[[ethernet_segments]]
esi = "00:00:00:00:00:00:00:00:00:02"
member_vnis = [200]
originator_ip = "10.0.0.1"
"#,
        )
        .unwrap();

        let (peer_mgr_tx, _peer_mgr_rx) = mpsc::channel(8);
        let returned = reload_config(
            path.to_str().unwrap(),
            &initial,
            live_grpc_tcp.as_ref(),
            live_grpc_uds.as_ref(),
            &peer_mgr_tx,
            None,
            Some(&apply),
        )
        .await
        .expect("reload should hot-apply additive EVPN runtime build-up");

        let added = rustbgpd_evpn::EvpnInstanceId::new(200).unwrap();
        assert_eq!(returned.evpn_instances.len(), 2);
        assert_eq!(returned.evpn_ip_vrfs.len(), 2);
        assert_eq!(returned.ethernet_segments.len(), 2);
        let guard = coordinator.lock().unwrap();
        assert!(guard.model().instances().get(added).is_some());
        assert!(guard.model().ip_vrfs().get("tenant-green").is_some());
        assert_eq!(guard.model().ethernet_segments().len(), 2);
        std::fs::remove_file(&path).ok();
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "reload hot-apply test keeps initial/candidate EVPN TOML fixtures inline"
    )]
    async fn reload_fences_decomposed_evpn_failure_before_later_command() {
        // #268: an ES delete + its (surviving) member L2VNI redefine + a new
        // L2VNI add in ONE SIGHUP. Pure shape planning decomposes the mixed
        // whole before mutation begins; the delete commits, then the redefine
        // fails with compensation. The earlier committed delete still requires
        // the reload to fence before the later honor-graceful-shutdown mutation.
        let path = unique_temp_path("reload-evpn-decomposed-mixed");
        std::fs::write(
            &path,
            r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.1"

[[ethernet_segments]]
esi = "00:00:00:00:00:00:00:00:00:01"
member_vnis = [100]
originator_ip = "10.0.0.1"
"#,
        )
        .unwrap();
        let initial = load_tier_test_config(&path);
        let live_grpc_tcp = initial.global.telemetry.grpc_tcp.clone();
        let live_grpc_uds = initial.global.telemetry.grpc_uds.clone();
        let (apply, coordinator) = evpn_reload_apply_sequence(
            &initial,
            vec![
                Ok(()),
                Err(
                    crate::evpn_runtime_converger::DaemonEvpnRuntimeConvergeError::Failed(
                        rustbgpd_evpn::EvpnRuntimeConvergeError::new(
                            "decomposed redefine failed after effects",
                        ),
                    ),
                ),
            ],
        );

        std::fs::write(
            &path,
            r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
honor_graceful_shutdown = true

[global.telemetry]
log_format = "json"

[[evpn_instances]]
vni = 100
rd = "65000:101"
route_targets = ["65000:101"]
local_vtep_ip = "10.0.0.1"

[[evpn_instances]]
vni = 200
rd = "65000:200"
route_targets = ["65000:200"]
local_vtep_ip = "10.0.0.1"
"#,
        )
        .unwrap();

        let (peer_mgr_tx, mut peer_mgr_rx) = mpsc::channel(8);
        let outcome = reload_config(
            path.to_str().unwrap(),
            &initial,
            live_grpc_tcp.as_ref(),
            live_grpc_uds.as_ref(),
            &peer_mgr_tx,
            None,
            Some(&apply),
        )
        .await;

        assert!(matches!(
            outcome,
            SighupReloadOutcome::RecoveryFenced {
                reason: RuntimeConfigFenceReason::KnownDivergence,
                ..
            }
        ));
        assert!(matches!(
            peer_mgr_rx.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Empty)
        ));
        let guard = coordinator.lock().unwrap();
        assert_eq!(
            guard.model().generation().as_u64(),
            2,
            "the committed delete remains authoritative after the later step fails"
        );
        assert_eq!(guard.model().ethernet_segments().len(), 0);
        assert_eq!(
            guard.model().mutation_state(),
            rustbgpd_evpn::EvpnRuntimeMutationState::Idle,
            "the failed step was compensated, but the earlier generation committed"
        );
        assert_eq!(
            guard
                .model()
                .instances()
                .get(rustbgpd_evpn::EvpnInstanceId::new(100).unwrap())
                .unwrap()
                .rd
                .to_string(),
            "65000:100"
        );
        assert!(
            guard
                .model()
                .instances()
                .get(rustbgpd_evpn::EvpnInstanceId::new(200).unwrap())
                .is_none()
        );
        std::fs::remove_file(&path).ok();
    }

    #[tokio::test]
    async fn reload_retains_hot_applied_evpn_runtime_with_later_steps() {
        let path = unique_temp_path("reload-evpn-hot-apply-plus-honor");
        std::fs::write(
            &path,
            r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.1"
"#,
        )
        .unwrap();
        let initial = load_tier_test_config(&path);
        let live_grpc_tcp = initial.global.telemetry.grpc_tcp.clone();
        let live_grpc_uds = initial.global.telemetry.grpc_uds.clone();
        let (apply, coordinator) = evpn_reload_apply(&initial, Ok(()));

        std::fs::write(
            &path,
            r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
honor_graceful_shutdown = true

[global.telemetry]
log_format = "json"

[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.1"

[[evpn_instances]]
vni = 200
rd = "65000:200"
route_targets = ["65000:200"]
local_vtep_ip = "10.0.0.1"
"#,
        )
        .unwrap();

        let (peer_mgr_tx, mut peer_mgr_rx) = mpsc::channel(8);
        let peer_mgr = tokio::spawn(async move {
            match peer_mgr_rx.recv().await {
                Some(PeerManagerCommand::SequentialHonor {
                    setting: SequentialHonor::GracefulShutdown(enabled),
                    reply,
                    ..
                }) => {
                    let _ = reply.send(Ok(()));
                    enabled
                }
                _ => panic!("expected SetHonorGracefulShutdown command"),
            }
        });
        let returned = reload_config(
            path.to_str().unwrap(),
            &initial,
            live_grpc_tcp.as_ref(),
            live_grpc_uds.as_ref(),
            &peer_mgr_tx,
            None,
            Some(&apply),
        )
        .await
        .expect("reload should keep earlier EVPN runtime apply in the final snapshot");

        let added = rustbgpd_evpn::EvpnInstanceId::new(200).unwrap();
        assert!(
            returned.global.honor_graceful_shutdown,
            "later hot-applied reload steps should still advance"
        );
        assert_eq!(
            returned.evpn_instances.len(),
            2,
            "final reload snapshot must retain the already-committed EVPN runtime apply"
        );
        assert!(
            coordinator
                .lock()
                .unwrap()
                .model()
                .instances()
                .get(added)
                .is_some(),
            "coordinator should commit the EVPN candidate"
        );
        assert!(
            peer_mgr.await.unwrap(),
            "peer manager command must carry enabled=true"
        );
        std::fs::remove_file(&path).ok();
    }

    #[tokio::test]
    async fn reload_rejects_evpn_without_advancing_runtime_snapshot() {
        let path = unique_temp_path("reload-evpn-hot-apply-reject");
        std::fs::write(
            &path,
            r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.1"
"#,
        )
        .unwrap();
        let initial = load_tier_test_config(&path);
        let live_grpc_tcp = initial.global.telemetry.grpc_tcp.clone();
        let live_grpc_uds = initial.global.telemetry.grpc_uds.clone();
        let (apply, coordinator) = evpn_reload_apply(
            &initial,
            Err(
                crate::evpn_runtime_converger::DaemonEvpnRuntimeConvergeError::Unsupported(
                    "split unsupported mixed edits".to_string(),
                ),
            ),
        );

        std::fs::write(
            &path,
            r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.1"

[[evpn_instances]]
vni = 200
rd = "65000:200"
route_targets = ["65000:200"]
local_vtep_ip = "10.0.0.1"
"#,
        )
        .unwrap();

        let (peer_mgr_tx, _peer_mgr_rx) = mpsc::channel(8);
        let outcome = reload_config(
            path.to_str().unwrap(),
            &initial,
            live_grpc_tcp.as_ref(),
            live_grpc_uds.as_ref(),
            &peer_mgr_tx,
            None,
            Some(&apply),
        )
        .await;

        let added = rustbgpd_evpn::EvpnInstanceId::new(200).unwrap();
        assert!(matches!(outcome, SighupReloadOutcome::CleanNoEffect(_)));
        assert!(
            coordinator
                .lock()
                .unwrap()
                .model()
                .instances()
                .get(added)
                .is_none(),
            "EVPN coordinator must not commit the rejected SIGHUP candidate"
        );
        std::fs::remove_file(&path).ok();
    }

    #[tokio::test]
    async fn reload_compares_evpn_against_committed_runtime_baseline() {
        let path = unique_temp_path("reload-evpn-committed-baseline");
        std::fs::write(&path, EVPN_VNI_100_TOML).unwrap();
        let initial = load_tier_test_config(&path);
        let live_grpc_tcp = initial.global.telemetry.grpc_tcp.clone();
        let live_grpc_uds = initial.global.telemetry.grpc_uds.clone();
        let (apply, coordinator) = evpn_reload_apply(&initial, Ok(()));
        let runtime_config = load_config_from_toml("runtime-evpn-add", EVPN_VNI_100_200_TOML);
        apply
            .apply_config(&runtime_config)
            .await
            .expect("test runtime apply should commit VNI 200");

        std::fs::write(&path, EVPN_VNI_100_TOML).unwrap();
        let (peer_mgr_tx, _peer_mgr_rx) = mpsc::channel(8);
        let returned = reload_config(
            path.to_str().unwrap(),
            &initial,
            live_grpc_tcp.as_ref(),
            live_grpc_uds.as_ref(),
            &peer_mgr_tx,
            None,
            Some(&apply),
        )
        .await
        .expect("reload should compare against the accepted EVPN runtime baseline");

        let removed = rustbgpd_evpn::EvpnInstanceId::new(200).unwrap();
        assert_eq!(
            returned.evpn_instances, initial.evpn_instances,
            "SIGHUP should not skip EVPN reconciliation just because the peer-manager snapshot is stale"
        );
        assert!(
            coordinator
                .lock()
                .unwrap()
                .model()
                .instances()
                .get(removed)
                .is_none(),
            "SIGHUP file state should converge the committed EVPN runtime model"
        );
        std::fs::remove_file(&path).ok();
    }

    /// One L2VNI and one Ethernet Segment with its link binding.
    const EVPN_ONE_ES_TOML: &str = r#"
[global]
asn = 65000
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.1"

[[ethernet_segments]]
esi = "00:00:00:00:00:00:00:00:00:01"
member_vnis = [100]
originator_ip = "10.0.0.1"
interface = "bond0"
"#;

    /// A mixed edit that decomposes into three steps: delete the segment,
    /// redefine L2VNI 100, add L2VNI 200.
    const EVPN_MIXED_DECOMPOSED_TOML: &str = r#"
[global]
asn = 65000
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[evpn_instances]]
vni = 100
rd = "65000:101"
route_targets = ["65000:101"]
local_vtep_ip = "10.0.0.1"

[[evpn_instances]]
vni = 200
rd = "65000:200"
route_targets = ["65000:200"]
local_vtep_ip = "10.0.0.1"
"#;

    #[derive(Clone, Default)]
    struct CapturedLog(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for CapturedLog {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl CapturedLog {
        fn capture(&self) -> tracing::subscriber::DefaultGuard {
            let writer = self.clone();
            crate::test_support::capture_logs(
                tracing_subscriber::fmt()
                    .with_ansi(false)
                    .with_writer(move || writer.clone())
                    .finish(),
            )
        }

        fn text(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
        }
    }

    /// A fully compensated second-step failure: the committed model stays
    /// authoritative, so the coordinator remains idle and repairable.
    fn decomposed_second_step_failure()
    -> crate::evpn_runtime_converger::DaemonEvpnRuntimeConvergeError {
        crate::evpn_runtime_converger::DaemonEvpnRuntimeConvergeError::Failed(
            rustbgpd_evpn::EvpnRuntimeConvergeError::new("second decomposed step failed"),
        )
    }

    /// An unrestored step failure: the live state is unknown and only a
    /// restart returns a known model.
    fn decomposed_unrestored_failure()
    -> crate::evpn_runtime_converger::DaemonEvpnRuntimeConvergeError {
        crate::evpn_runtime_converger::DaemonEvpnRuntimeConvergeError::KnownDivergence(
            rustbgpd_evpn::EvpnRuntimeConvergeError::new("decomposed step not restored"),
        )
    }

    /// Run the mixed candidate endpoint-to-endpoint over `initial` and leave
    /// the first decomposed step committed.
    async fn leave_a_partial_decomposed_apply(
        apply: &crate::evpn_runtime_converger::EvpnRuntimeReloadApply,
    ) {
        let mixed = load_config_from_toml("reload-evpn-mixed", EVPN_MIXED_DECOMPOSED_TOML);
        apply
            .apply_config(&mixed)
            .await
            .expect_err("the second decomposed step must fail");
        assert!(apply.needs_repair());
    }

    #[tokio::test]
    async fn reload_of_the_original_file_repairs_a_partial_evpn_runtime_apply() {
        let path = unique_temp_path("reload-evpn-partial-repair");
        std::fs::write(&path, EVPN_ONE_ES_TOML).unwrap();
        let initial = load_tier_test_config(&path);
        let live_grpc_tcp = initial.global.telemetry.grpc_tcp.clone();
        let live_grpc_uds = initial.global.telemetry.grpc_uds.clone();
        let (apply, coordinator) = evpn_reload_apply_sequence(
            &initial,
            vec![Ok(()), Err(decomposed_second_step_failure())],
        );
        let original = coordinator.lock().unwrap().model().clone();
        leave_a_partial_decomposed_apply(&apply).await;
        let partial = coordinator.lock().unwrap().model().clone();
        assert_ne!(partial, original, "the first step must have committed");

        let (peer_mgr_tx, _peer_mgr_rx) = mpsc::channel(8);
        let returned = reload_config(
            path.to_str().unwrap(),
            &initial,
            live_grpc_tcp.as_ref(),
            live_grpc_uds.as_ref(),
            &peer_mgr_tx,
            None,
            Some(&apply),
        )
        .await
        .expect("reloading the original file must repair the partial model");

        assert!(!apply.needs_repair());
        assert_eq!(returned.evpn_instances, initial.evpn_instances);
        let repair = coordinator.lock().unwrap().model().clone();
        assert_eq!(
            repair.instances(),
            original.instances(),
            "the running model must match the file again"
        );
        assert_eq!(repair.ip_vrfs(), original.ip_vrfs());
        assert_eq!(repair.ethernet_segments(), original.ethernet_segments());
        assert_ne!(repair.generation(), partial.generation());
        std::fs::remove_file(&path).ok();
    }

    #[tokio::test]
    async fn generation_reload_warns_about_a_pending_evpn_repair() {
        let path = unique_temp_path("reload-evpn-partial-generation-warn");
        std::fs::write(&path, EVPN_ONE_ES_TOML).unwrap();
        let initial = load_tier_test_config(&path);
        let live_grpc_tcp = initial.global.telemetry.grpc_tcp.clone();
        let live_grpc_uds = initial.global.telemetry.grpc_uds.clone();
        let (apply, _coordinator) = evpn_reload_apply_sequence(
            &initial,
            vec![Ok(()), Err(decomposed_second_step_failure())],
        );
        leave_a_partial_decomposed_apply(&apply).await;

        // A neighbor add takes the generation route and leaves the EVPN
        // tables (and the pending repair) alone.
        std::fs::write(
            &path,
            format!(
                "{EVPN_ONE_ES_TOML}\n[[neighbors]]\naddress = \"10.0.0.2\"\nremote_asn = 65002\n"
            ),
        )
        .unwrap();

        let log = CapturedLog::default();
        let _guard = log.capture();

        let (peer_mgr_tx, _peer_mgr_rx) = mpsc::channel(8);
        let (internal_tx, internal_handle) =
            spawn_generation_mock(vec![GenerationReply::Applied], None);
        let outcome = reload_config_recorded_with_internal(
            path.to_str().unwrap(),
            &initial,
            live_grpc_tcp.as_ref(),
            live_grpc_uds.as_ref(),
            &peer_mgr_tx,
            Some(&internal_tx),
            None,
            Some(&apply),
            None,
            None,
        )
        .await;
        drop(internal_tx);
        let _calls = internal_handle.await.unwrap();

        assert!(
            outcome.is_some(),
            "a pending EVPN repair must not reject a neighbor reload: {outcome:?}"
        );
        assert!(
            apply.needs_repair(),
            "the generation route does not touch the EVPN runtime"
        );
        let text = log.text();
        assert!(
            text.contains("EVPN runtime still holds part of an earlier failed change"),
            "the reload must warn about the pending repair; captured: {text}"
        );
        std::fs::remove_file(&path).ok();
    }

    #[tokio::test]
    async fn generation_reload_warns_about_an_unrepaired_first_step() {
        let path = unique_temp_path("reload-evpn-first-step-generation-warn");
        std::fs::write(&path, EVPN_ONE_ES_TOML).unwrap();
        let initial = load_tier_test_config(&path);
        let live_grpc_tcp = initial.global.telemetry.grpc_tcp.clone();
        let live_grpc_uds = initial.global.telemetry.grpc_uds.clone();
        let (apply, _coordinator) =
            evpn_reload_apply_sequence(&initial, vec![Err(decomposed_unrestored_failure())]);
        let mixed = load_config_from_toml("reload-evpn-first-step", EVPN_MIXED_DECOMPOSED_TOML);
        apply
            .apply_config(&mixed)
            .await
            .expect_err("step 1 diverges");
        assert!(apply.needs_repair());

        // A neighbor add takes the generation route with the EVPN tables
        // unchanged.
        std::fs::write(
            &path,
            format!(
                "{EVPN_ONE_ES_TOML}\n[[neighbors]]\naddress = \"10.0.0.2\"\nremote_asn = 65002\n"
            ),
        )
        .unwrap();
        let log = CapturedLog::default();
        let _guard = log.capture();
        let (peer_mgr_tx, _peer_mgr_rx) = mpsc::channel(8);
        let (internal_tx, internal_handle) =
            spawn_generation_mock(vec![GenerationReply::Applied], None);
        let outcome = reload_config_recorded_with_internal(
            path.to_str().unwrap(),
            &initial,
            live_grpc_tcp.as_ref(),
            live_grpc_uds.as_ref(),
            &peer_mgr_tx,
            Some(&internal_tx),
            None,
            Some(&apply),
            None,
            None,
        )
        .await;
        drop(internal_tx);
        let _calls = internal_handle.await.unwrap();

        assert!(
            outcome.is_some(),
            "an unknown EVPN state must not reject the neighbor reload: {outcome:?}"
        );
        assert!(apply.needs_repair());
        let text = log.text();
        assert!(
            text.contains("Restart rustbgpd to return to a known model"),
            "the generation route must warn for a restart; captured: {text}"
        );
        assert!(
            !text.contains("Send SIGHUP again"),
            "the generation route must not advise a repair it does not run: {text}"
        );
        std::fs::remove_file(&path).ok();
    }

    #[tokio::test]
    async fn refused_evpn_repair_does_not_block_an_unrelated_sequential_reload() {
        let path = unique_temp_path("reload-evpn-refused-repair");
        std::fs::write(&path, EVPN_ONE_ES_TOML).unwrap();
        let initial = load_tier_test_config(&path);
        let live_grpc_tcp = initial.global.telemetry.grpc_tcp.clone();
        let live_grpc_uds = initial.global.telemetry.grpc_uds.clone();
        let (apply, coordinator) = evpn_reload_apply_sequence(
            &initial,
            vec![
                Ok(()),
                Err(decomposed_second_step_failure()),
                Err(decomposed_second_step_failure()),
            ],
        );
        leave_a_partial_decomposed_apply(&apply).await;
        assert_eq!(
            coordinator.lock().unwrap().model().mutation_state(),
            rustbgpd_evpn::EvpnRuntimeMutationState::Idle,
            "a fully compensated step leaves a known, repairable model"
        );

        // An unrelated sequential setting: no EVPN table change and no
        // neighbor or policy generation.
        std::fs::write(
            &path,
            EVPN_ONE_ES_TOML.replace(
                "listen_port = 179",
                "listen_port = 179\ndynamic_neighbor_limit = 17",
            ),
        )
        .unwrap();
        let log = CapturedLog::default();
        let _guard = log.capture();
        let (peer_mgr_tx, _peer_mgr_rx) = mpsc::channel(8);
        let returned = reload_config(
            path.to_str().unwrap(),
            &initial,
            live_grpc_tcp.as_ref(),
            live_grpc_uds.as_ref(),
            &peer_mgr_tx,
            None,
            Some(&apply),
        )
        .await
        .expect("a refused repair must not fail the rest of the reload");

        assert_eq!(
            returned.global.dynamic_neighbor_limit,
            Some(17),
            "the unrelated sequential change still applies"
        );
        assert!(
            matches!(returned.completion, SighupCompletion::Complete),
            "a refused repair must not mark the reload partial: {:?}",
            returned.completion
        );
        assert!(apply.needs_repair(), "the refused repair must stay pending");
        assert_eq!(
            coordinator.lock().unwrap().model().mutation_state(),
            rustbgpd_evpn::EvpnRuntimeMutationState::Idle
        );
        let text = log.text();
        assert!(
            text.contains("EVPN runtime repair was refused without effect"),
            "the refusal must be reported; captured: {text}"
        );
        std::fs::remove_file(&path).ok();
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "one SIGHUP matrix checks compensation, failed rollback, lost acknowledgement, and shutdown"
    )]
    async fn reload_evpn_converge_failures_classify_compensation_and_fence_uncertainty() {
        use crate::evpn_runtime_converger::DaemonEvpnRuntimeConvergeError as ConvergeError;
        use rustbgpd_evpn::{EvpnRuntimeConvergeError, EvpnRuntimeMutationState};

        for (failure, compensated) in [
            (
                ConvergeError::Failed(EvpnRuntimeConvergeError::new("rollback acknowledged")),
                true,
            ),
            (
                ConvergeError::KnownDivergence(EvpnRuntimeConvergeError::new("rollback failed")),
                false,
            ),
            (
                ConvergeError::KnownDivergence(EvpnRuntimeConvergeError::new(
                    "apply acknowledgement lost",
                )),
                false,
            ),
            (
                ConvergeError::InterruptedByShutdown(EvpnRuntimeConvergeError::new(
                    "published state not restored",
                )),
                false,
            ),
        ] {
            let path = unique_temp_path("reload-evpn-compensation");
            std::fs::write(&path, EVPN_VNI_100_TOML).unwrap();
            let initial = load_tier_test_config(&path);
            let (apply, coordinator) = evpn_reload_apply(&initial, Err(failure));
            std::fs::write(&path, EVPN_VNI_100_200_TOML).unwrap();
            let (peer_mgr_tx, mut peer_mgr_rx) = mpsc::channel(8);
            let reload_path = path.clone();
            let reload = async move {
                reload_config(
                    reload_path.to_str().unwrap(),
                    &initial,
                    initial.global.telemetry.grpc_tcp.as_ref(),
                    initial.global.telemetry.grpc_uds.as_ref(),
                    &peer_mgr_tx,
                    None,
                    Some(&apply),
                )
                .await
            };
            if compensated {
                let settlement = crate::RuntimeConfigSettlementWatchdog::new();
                let runtime_lock = crate::RuntimeConfigCoordinator::new();
                let result = settlement
                    .execute_owned(
                        crate::RuntimeConfigOperationKind::Sighup,
                        runtime_lock.clone(),
                        crate::DaemonGate::new(),
                        crate::OwnedRuntimeConfigRequestContext::detached().response_attached(),
                        move |operation| async move {
                            operation.advance_phase(RuntimeConfigSettlementPhase::Mutating);
                            let outcome = reload.await;
                            let SighupReloadOutcome::CleanNoEffect(error) = outcome else {
                                panic!("fully acknowledged compensation must settle cleanly: {outcome:?}");
                            };
                            OwnedRuntimeConfigOutcome::<SighupAuthority, _>::CleanNoEffect(Err(error))
                        },
                    )
                    .await;
                assert!(result.is_err());
                assert!(settlement.owner_fence_reason().is_none());
                let _permit = runtime_lock
                    .try_acquire()
                    .expect("clean failure releases mutation admission");
                assert_eq!(
                    crate::sighup_reload_metric_outcome(&Ok(result)),
                    crate::SighupReloadMetricOutcome::RejectedNoEffect
                );
            } else {
                let outcome = reload.await;
                assert!(
                    matches!(
                        outcome,
                        SighupReloadOutcome::RecoveryFenced {
                            reason: RuntimeConfigFenceReason::KnownDivergence,
                            ..
                        }
                    ),
                    "uncertain effects must fence: {outcome:?}"
                );
            }
            assert!(
                peer_mgr_rx.try_recv().is_err(),
                "no later reload command may run"
            );
            let guard = coordinator.lock().unwrap();
            assert_eq!(guard.model().generation().as_u64(), 1);
            assert_eq!(
                guard.model().mutation_state(),
                if compensated {
                    EvpnRuntimeMutationState::Idle
                } else {
                    EvpnRuntimeMutationState::Failed
                }
            );
            drop(guard);
            std::fs::remove_file(path).unwrap();
        }
    }

    #[tokio::test]
    async fn rejected_ip_vrf_reload_reports_only_changed_kernel_identity_fields() {
        let source = format!("{EVPN_VNI_100_TOML}{BLUE_IP_VRF}");
        let initial = load_config_from_toml("reload-ip-vrf-identity", &source);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        for (before, after, expected) in [
            (
                "table_id = 5000",
                "table_id = 5001",
                Some("[[evpn_ip_vrfs]].table_id"),
            ),
            ("vni = 5000", "vni = 5001", Some("[[evpn_ip_vrfs]].vni")),
            ("vrf-blue", "vrf-green", Some("[[evpn_ip_vrfs]].vrf_device")),
            (
                "vni5000",
                "vni5001",
                Some("[[evpn_ip_vrfs]].l3vxlan_device"),
            ),
            ("02:00:00:00:00:01", "02:00:00:00:00:02", None),
        ] {
            // The real coordinator refuses each identity edit before converge.
            // The router MAC edit reaches converge and fails with acknowledged rollback.
            let converge = if expected.is_some() {
                Ok(())
            } else {
                Err(
                    crate::evpn_runtime_converger::DaemonEvpnRuntimeConvergeError::Failed(
                        rustbgpd_evpn::EvpnRuntimeConvergeError::new("rollback acknowledged"),
                    ),
                )
            };
            let (apply, _coordinator) = evpn_reload_apply(&initial, converge);
            std::fs::write(&path, source.replace(before, after)).unwrap();
            let (peer_mgr_tx, peer_mgr_rx) = mpsc::channel(1);
            drop(peer_mgr_rx);
            let trace: SighupReloadTraceHandle = Arc::default();
            let outcome = reload_config_recorded(
                path.to_str().unwrap(),
                &initial,
                initial.global.telemetry.grpc_tcp.as_ref(),
                initial.global.telemetry.grpc_uds.as_ref(),
                &peer_mgr_tx,
                None,
                Some(&apply),
                Some(Arc::clone(&trace)),
            )
            .await;
            let SighupReloadOutcome::CleanNoEffect(error) = outcome else {
                panic!("{before}: expected the coordinator to reject the reload");
            };
            let record = crate::last_sighup_record(
                std::time::SystemTime::now(),
                &Ok(Err(error)),
                &trace.lock().unwrap(),
            );
            assert_eq!(record.outcome, "rejected_no_effect");
            assert_eq!(record.failure_bucket, "evpn_runtime.apply");
            assert_eq!(
                record.pending_restart_required_fields.as_slice(),
                expected.as_slice(),
                "{before}"
            );
        }
    }

    #[tokio::test]
    async fn reload_rejected_evpn_keeps_independent_changes_and_reports_partial() {
        use crate::evpn_runtime_converger::DaemonEvpnRuntimeConvergeError as ConvergeError;
        for failure in [
            ConvergeError::Unsupported("unsupported candidate".into()),
            ConvergeError::Failed(rustbgpd_evpn::EvpnRuntimeConvergeError::new(
                "rollback acknowledged",
            )),
        ] {
            let path = unique_temp_path("reload-evpn-rejected-plus-honor");
            std::fs::write(&path, EVPN_VNI_100_TOML).unwrap();
            let initial = load_tier_test_config(&path);
            let (apply, coordinator) = evpn_reload_apply(&initial, Err(failure));
            std::fs::write(
                &path,
                EVPN_VNI_100_200_TOML
                    .replace("asn = 65001", "asn = 65001\nhonor_graceful_shutdown = true"),
            )
            .unwrap();
            let (peer_mgr_tx, mut peer_mgr_rx) = mpsc::channel(8);
            let peer_mgr = tokio::spawn(async move {
                let Some(PeerManagerCommand::SequentialHonor {
                    setting: SequentialHonor::GracefulShutdown(enabled),
                    reply,
                    ..
                }) = peer_mgr_rx.recv().await
                else {
                    panic!("expected independent honor knob change");
                };
                assert!(enabled);
                reply.send(Ok(())).unwrap();
            });
            let authority = reload_config(
                path.to_str().unwrap(),
                &initial,
                initial.global.telemetry.grpc_tcp.as_ref(),
                initial.global.telemetry.grpc_uds.as_ref(),
                &peer_mgr_tx,
                None,
                Some(&apply),
            )
            .await
            .expect("independent reload change must still apply");
            assert!(authority.runtime.global.honor_graceful_shutdown);
            assert_eq!(authority.runtime.evpn_instances, initial.evpn_instances);
            assert!(
                matches!(&authority.completion, SighupCompletion::KnownPartial { failures }
                if failures.len() == 1 && failures[0].bucket == "evpn_runtime.apply")
            );
            assert_eq!(
                crate::sighup_reload_metric_outcome(&Ok(Ok(authority))),
                crate::SighupReloadMetricOutcome::KnownPartial
            );
            assert_eq!(
                coordinator.lock().unwrap().model().mutation_state(),
                rustbgpd_evpn::EvpnRuntimeMutationState::Idle
            );
            peer_mgr.await.unwrap();
            std::fs::remove_file(path).unwrap();
        }
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "one controlled actor interleaving covers both FIB rejection variants and the retained RPC receipt"
    )]
    async fn reload_partial_receipt_preserves_evpn_rejection_before_later_failure() {
        for reject_fib in [false, true] {
            let path = unique_temp_path("reload-evpn-partial-receipt");
            let fib_table = "\n[[fib_tables]]\nname = \"edge\"\ntable_id = 100\nmetric = 200\n";
            std::fs::write(&path, format!("{EVPN_VNI_100_TOML}{fib_table}")).unwrap();
            let initial = load_tier_test_config(&path);
            let (apply, coordinator) = evpn_reload_apply(
                &initial,
                Err(
                    crate::evpn_runtime_converger::DaemonEvpnRuntimeConvergeError::Failed(
                        rustbgpd_evpn::EvpnRuntimeConvergeError::new("rollback acknowledged"),
                    ),
                ),
            );
            std::fs::write(
                &path,
                format!("{EVPN_VNI_100_200_TOML}{fib_table}")
                    .replace("asn = 65001", "asn = 65001\nhonor_graceful_shutdown = true")
                    .replace("metric = 200", "metric = 201"),
            )
            .unwrap();
            let (peer_mgr_tx, mut peer_mgr_rx) = mpsc::channel(8);
            let (fib_tx, mut fib_rx) = mpsc::channel(8);
            let trace: SighupReloadTraceHandle = Arc::new(Mutex::new(SighupReloadTrace::default()));
            let state: crate::LastSighupReloadState = Arc::new(Mutex::new(None));
            let (held_tx, held_rx) = tokio::sync::oneshot::channel();
            let (release_tx, release_rx) = tokio::sync::oneshot::channel();
            let actor = tokio::spawn(async move {
                let Some(PeerManagerCommand::SequentialHonor {
                    setting: SequentialHonor::GracefulShutdown(_),
                    reply,
                    ..
                }) = peer_mgr_rx.recv().await
                else {
                    panic!("expected accepted honor change before FIB failure");
                };
                if !reject_fib {
                    // Close admission before acknowledging the preceding effect.
                    fib_rx.close();
                }
                held_tx.send(()).unwrap();
                release_rx.await.unwrap();
                reply.send(Ok(())).unwrap();
                if reject_fib {
                    let Some(FibRuntimeCommand::OwnedReplaceTables { reply, .. }) =
                        fib_rx.recv().await
                    else {
                        panic!("expected table change after honor change");
                    };
                    reply
                        .send(OwnedFibReplaceOutcome::RejectedNoEffect(
                            "FIB rejected without effect".into(),
                        ))
                        .unwrap();
                }
            });
            let reload_path = path.clone();
            let reload_initial = initial.clone();
            let reload_trace = Arc::clone(&trace);
            let reload = tokio::spawn(async move {
                reload_config_recorded(
                    reload_path.to_str().unwrap(),
                    &reload_initial,
                    reload_initial.global.telemetry.grpc_tcp.as_ref(),
                    reload_initial.global.telemetry.grpc_uds.as_ref(),
                    &peer_mgr_tx,
                    Some(&fib_tx),
                    Some(&apply),
                    Some(reload_trace),
                )
                .await
            });
            held_rx.await.unwrap();
            // A held reload publishes nothing; the read is still served.
            assert_eq!(read_last_sighup_via_rpc(&state).await, None);
            release_tx.send(()).unwrap();
            let authority = reload
                .await
                .unwrap()
                .expect("accepted honor change must retain partial authority");
            actor.await.unwrap();
            assert_eq!(authority.runtime.evpn_instances, initial.evpn_instances);
            assert!(authority.runtime.global.honor_graceful_shutdown);
            assert_eq!(authority.runtime.fib_tables, initial.fib_tables);
            let SighupCompletion::KnownPartial { failures } = &authority.completion else {
                panic!("expected partial receipt");
            };
            assert_eq!(
                failures
                    .iter()
                    .map(|failure| failure.bucket)
                    .collect::<Vec<_>>(),
                vec!["evpn_runtime.apply", "fib_tables.apply"],
            );
            assert!(matches!(failures[0].error, ReloadStepError::Rejected(_)));
            assert_eq!(
                matches!(failures[1].error, ReloadStepError::Rejected(_)),
                reject_fib,
            );
            assert_eq!(
                coordinator.lock().unwrap().model().mutation_state(),
                rustbgpd_evpn::EvpnRuntimeMutationState::Idle,
            );
            let record = crate::last_sighup_record(
                std::time::SystemTime::now(),
                &Ok(Ok(authority.clone())),
                &trace.lock().unwrap(),
            );
            crate::publish_last_sighup(&state, record.clone());
            let published = read_last_sighup_via_rpc(&state).await.unwrap();
            assert_eq!(published.outcome, "known_partial");
            assert_eq!(published, record);
            assert_eq!(record.outcome, "known_partial");
            assert_eq!(record.route, "sequential");
            assert_eq!(record.reason_code, "step_rejected");
            assert_eq!(record.failure_target, "[[evpn_instances]]");
            assert_eq!(record.applied_total, 1);
            assert_eq!(record.applied[0].bucket, "honor_graceful_shutdown.apply");
            assert_eq!(record.unapplied_total, 2);
            assert!(
                record
                    .unapplied
                    .iter()
                    .any(|effect| effect.bucket == "fib_tables.apply")
            );
            std::fs::remove_file(path).unwrap();
        }
    }

    #[tokio::test]
    async fn evpn_already_converged_is_not_an_unapplied_reload_operation() {
        let path = unique_temp_path("reload-evpn-already-converged-receipt");
        std::fs::write(&path, EVPN_VNI_100_TOML).unwrap();
        let initial = load_tier_test_config(&path);
        let (apply, _coordinator) = evpn_reload_apply_sequence(&initial, vec![Ok(())]);
        let candidate = load_config_from_toml("already-converged-evpn", EVPN_VNI_100_200_TOML);
        apply
            .apply_config(&candidate)
            .await
            .expect("runtime EVPN apply should settle before stale snapshot reload");
        std::fs::write(&path, EVPN_VNI_100_200_TOML).unwrap();
        let (peer_mgr_tx, _peer_mgr_rx) = mpsc::channel(8);
        let trace: SighupReloadTraceHandle = Arc::new(Mutex::new(SighupReloadTrace::default()));
        let authority = reload_config_recorded(
            path.to_str().unwrap(),
            &initial,
            initial.global.telemetry.grpc_tcp.as_ref(),
            initial.global.telemetry.grpc_uds.as_ref(),
            &peer_mgr_tx,
            None,
            Some(&apply),
            Some(Arc::clone(&trace)),
        )
        .await
        .expect("already-converged EVPN candidate should settle");
        assert_eq!(authority.runtime.evpn_instances, candidate.evpn_instances);
        assert!(trace.lock().unwrap().planned.is_empty());
        assert!(trace.lock().unwrap().applied.is_empty());
        std::fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn reload_failed_evpn_candidate_fences_at_committed_runtime_baseline() {
        let path = unique_temp_path("reload-evpn-reject-committed-baseline");
        std::fs::write(&path, EVPN_VNI_100_TOML).unwrap();
        let initial = load_tier_test_config(&path);
        let live_grpc_tcp = initial.global.telemetry.grpc_tcp.clone();
        let live_grpc_uds = initial.global.telemetry.grpc_uds.clone();
        let (apply, coordinator) = evpn_reload_apply_sequence(
            &initial,
            vec![
                Ok(()),
                Err(
                    crate::evpn_runtime_converger::DaemonEvpnRuntimeConvergeError::KnownDivergence(
                        rustbgpd_evpn::EvpnRuntimeConvergeError::new(
                            "test convergence failure after committed baseline",
                        ),
                    ),
                ),
            ],
        );
        let runtime_config =
            load_config_from_toml("runtime-evpn-add-for-reject", EVPN_VNI_100_200_TOML);
        apply
            .apply_config(&runtime_config)
            .await
            .expect("test runtime apply should commit VNI 200");

        std::fs::write(&path, EVPN_VNI_100_200_300_TOML).unwrap();
        let (peer_mgr_tx, _peer_mgr_rx) = mpsc::channel(8);
        let outcome = reload_config(
            path.to_str().unwrap(),
            &initial,
            live_grpc_tcp.as_ref(),
            live_grpc_uds.as_ref(),
            &peer_mgr_tx,
            None,
            Some(&apply),
        )
        .await;

        assert!(matches!(
            outcome,
            SighupReloadOutcome::RecoveryFenced {
                reason: RuntimeConfigFenceReason::KnownDivergence,
                ..
            }
        ));

        let committed = rustbgpd_evpn::EvpnInstanceId::new(200).unwrap();
        let rejected = rustbgpd_evpn::EvpnInstanceId::new(300).unwrap();
        assert!(
            coordinator
                .lock()
                .unwrap()
                .model()
                .instances()
                .get(committed)
                .is_some(),
            "previously committed EVPN runtime state should stay committed"
        );
        assert!(
            coordinator
                .lock()
                .unwrap()
                .model()
                .instances()
                .get(rejected)
                .is_none(),
            "failed EVPN reload candidate must not commit"
        );
        std::fs::remove_file(&path).ok();
    }

    /// SIGHUP that edits `[[evpn_ip_vrfs]]` must not advance the
    /// in-memory snapshot when the ADR-0063 coordinator hook is absent.
    /// Letting reload adopt the new table would make the next reload stop
    /// reporting drift even though no Type 5 / L3VNI runtime state changed.
    #[tokio::test]
    async fn reload_pins_evpn_ip_vrfs_to_startup_snapshot() {
        let path = unique_temp_path("reload-evpn-ip-vrf-pin");

        std::fs::write(
            &path,
            r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[evpn_ip_vrfs]]
name = "tenant-blue"
vni = 5000
rd = "65000:5000"
route_targets = ["65000:5000"]
local_vtep_ip = "10.0.0.1"
router_mac = "02:00:00:00:00:01"
vrf_device = "vrf-blue"
l3vxlan_device = "vni5000"
table_id = 5000
"#,
        )
        .unwrap();

        let initial = load_tier_test_config(&path);
        let live_grpc_tcp = initial.global.telemetry.grpc_tcp.clone();
        let live_grpc_uds = initial.global.telemetry.grpc_uds.clone();
        assert_eq!(initial.evpn_ip_vrfs.len(), 1);
        assert_eq!(initial.evpn_ip_vrfs[0].name, "tenant-blue");

        std::fs::write(
            &path,
            r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[evpn_ip_vrfs]]
name = "tenant-blue"
vni = 5000
rd = "65000:5000"
route_targets = ["65000:5000", "65000:6000"]
local_vtep_ip = "10.0.0.1"
router_mac = "02:00:00:00:00:01"
vrf_device = "vrf-blue"
l3vxlan_device = "vni5000"
table_id = 5000

[[evpn_ip_vrfs]]
name = "tenant-red"
vni = 5001
rd = "65000:5001"
route_targets = ["65000:5001"]
local_vtep_ip = "10.0.0.1"
router_mac = "02:00:00:00:00:02"
vrf_device = "vrf-red"
l3vxlan_device = "vni5001"
table_id = 5001
"#,
        )
        .unwrap();

        let (peer_mgr_tx, _peer_mgr_rx) = mpsc::channel(8);
        let returned = reload_config(
            path.to_str().unwrap(),
            &initial,
            live_grpc_tcp.as_ref(),
            live_grpc_uds.as_ref(),
            &peer_mgr_tx,
            None,
            None,
        )
        .await
        .expect("reload should return a config even when only evpn_ip_vrfs drift");

        assert_eq!(
            returned.evpn_ip_vrfs, initial.evpn_ip_vrfs,
            "reload must pin evpn_ip_vrfs to the startup snapshot until restart"
        );
        assert_eq!(
            returned.evpn_ip_vrfs.len(),
            1,
            "new IP-VRF must not advance into the runtime snapshot"
        );
        assert_eq!(
            returned.evpn_ip_vrfs[0].route_targets.len(),
            1,
            "RT-list expansion must not advance into the runtime snapshot"
        );

        std::fs::remove_file(&path).ok();
    }

    /// SIGHUP must still pin EVPN surfaces that remain startup-only or
    /// lack an ADR-0063 coordinator hook: the Ethernet Segment table in
    /// this test and the kernel-enforcement opt-in. Otherwise a reload
    /// would advance `current`, the actor would still be on its startup
    /// state, and the next reload would stop reporting drift.
    ///
    /// Drives the diff by flipping `apply_bum_enforcement` from
    /// explicit `false` (operator opt-out) to the v0.23.0 default
    /// `true`, which is the upgrade-path scenario operators on the
    /// older posture hit after the production-default flip.
    #[tokio::test]
    async fn reload_pins_ethernet_segments_and_bum_enforcement_to_startup_snapshot() {
        let path = unique_temp_path("reload-evpn-gate8-pin");

        std::fs::write(
            &path,
            r#"
apply_bum_enforcement = false

[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.1"
"#,
        )
        .unwrap();

        let initial = load_tier_test_config(&path);
        let live_grpc_tcp = initial.global.telemetry.grpc_tcp.clone();
        let live_grpc_uds = initial.global.telemetry.grpc_uds.clone();
        assert_eq!(initial.ethernet_segments.len(), 0);
        assert!(
            !initial.apply_bum_enforcement,
            "explicit `apply_bum_enforcement = false` must override the v0.23.0 default"
        );

        std::fs::write(
            &path,
            r#"
apply_bum_enforcement = true

[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.1"

[[ethernet_segments]]
esi = "00:00:00:00:00:00:00:00:00:01"
member_vnis = [100]
originator_ip = "10.0.0.1"
"#,
        )
        .unwrap();

        let (peer_mgr_tx, _peer_mgr_rx) = mpsc::channel(8);
        let returned = reload_config(
            path.to_str().unwrap(),
            &initial,
            live_grpc_tcp.as_ref(),
            live_grpc_uds.as_ref(),
            &peer_mgr_tx,
            None,
            None,
        )
        .await
        .expect("reload should return a config even when only Gate 8 surfaces drift");

        assert_eq!(
            returned.ethernet_segments, initial.ethernet_segments,
            "reload must pin ethernet_segments to the startup snapshot until restart"
        );
        assert_eq!(
            returned.apply_bum_enforcement, initial.apply_bum_enforcement,
            "reload must pin apply_bum_enforcement to the startup snapshot until restart"
        );

        std::fs::remove_file(&path).ok();
    }

    #[tokio::test]
    async fn reload_hot_applies_honor_graceful_shutdown() {
        let path = unique_temp_path("reload-honor-gshut-hot-apply");

        // Initial: honor knob OFF (default).
        std::fs::write(
            &path,
            r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
hold_time = 90
"#,
        )
        .unwrap();
        let initial = load_tier_test_config(&path);
        let live_grpc_tcp = initial.global.telemetry.grpc_tcp.clone();
        let live_grpc_uds = initial.global.telemetry.grpc_uds.clone();
        assert!(!initial.global.honor_graceful_shutdown);

        // Operator rewrites: turns the knob ON. Reload must advance
        // the runtime snapshot and ask the peer manager to recompute
        // EBGP runtime policies so the implicit chain-tail rule lands
        // on already-running sessions.
        std::fs::write(
            &path,
            r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
honor_graceful_shutdown = true

[global.telemetry]
log_format = "json"

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
hold_time = 90
"#,
        )
        .unwrap();

        let (peer_mgr_tx, mut peer_mgr_rx) = mpsc::channel(8);
        let peer_mgr = tokio::spawn(async move {
            match peer_mgr_rx.recv().await {
                Some(PeerManagerCommand::SequentialHonor {
                    setting: SequentialHonor::GracefulShutdown(enabled),
                    reply,
                    ..
                }) => {
                    let _ = reply.send(Ok(()));
                    enabled
                }
                _ => panic!("expected SetHonorGracefulShutdown command"),
            }
        });
        let returned = reload_config(
            path.to_str().unwrap(),
            &initial,
            live_grpc_tcp.as_ref(),
            live_grpc_uds.as_ref(),
            &peer_mgr_tx,
            None,
            None,
        )
        .await
        .expect("reload should hot-apply honor_graceful_shutdown");

        assert!(
            returned.global.honor_graceful_shutdown,
            "reload must advance honor_graceful_shutdown after peer manager hot-apply succeeds"
        );
        assert!(
            peer_mgr.await.unwrap(),
            "peer manager command must carry enabled=true"
        );

        std::fs::remove_file(&path).ok();
    }

    #[tokio::test]
    async fn reload_hot_applies_honor_blackhole() {
        let path = unique_temp_path("reload-honor-blackhole-hot-apply");

        std::fs::write(
            &path,
            r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
hold_time = 90
"#,
        )
        .unwrap();
        let initial = load_tier_test_config(&path);
        let live_grpc_tcp = initial.global.telemetry.grpc_tcp.clone();
        let live_grpc_uds = initial.global.telemetry.grpc_uds.clone();
        assert!(!initial.global.honor_blackhole);

        std::fs::write(
            &path,
            r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
honor_blackhole = true

[global.telemetry]
log_format = "json"

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
hold_time = 90
"#,
        )
        .unwrap();

        let (peer_mgr_tx, mut peer_mgr_rx) = mpsc::channel(8);
        let peer_mgr = tokio::spawn(async move {
            match peer_mgr_rx.recv().await {
                Some(PeerManagerCommand::SequentialHonor {
                    setting: SequentialHonor::Blackhole(enabled),
                    reply,
                    ..
                }) => {
                    let _ = reply.send(Ok(()));
                    enabled
                }
                _ => panic!("expected SetHonorBlackhole command"),
            }
        });
        let returned = reload_config(
            path.to_str().unwrap(),
            &initial,
            live_grpc_tcp.as_ref(),
            live_grpc_uds.as_ref(),
            &peer_mgr_tx,
            None,
            None,
        )
        .await
        .expect("reload should hot-apply honor_blackhole");

        assert!(
            returned.global.honor_blackhole,
            "reload must advance honor_blackhole after peer manager hot-apply succeeds"
        );
        assert!(
            peer_mgr.await.unwrap(),
            "peer manager command must carry enabled=true"
        );

        std::fs::remove_file(&path).ok();
    }

    #[tokio::test]
    async fn honor_knob_admission_failure_keeps_the_runtime_snapshot() {
        for (knob, bucket) in [
            ("honor_graceful_shutdown", "honor_graceful_shutdown.apply"),
            ("honor_blackhole", "honor_blackhole.apply"),
        ] {
            let path = unique_temp_path("reload-honor-admission-rejected");
            write_tier_test_config(&path, baseline_toml());
            let initial = load_tier_test_config(&path);
            write_tier_test_config(
                &path,
                &baseline_toml().replace("asn = 65001", &format!("asn = 65001\n{knob} = true")),
            );
            let (peer_mgr_tx, peer_mgr_rx) = mpsc::channel(1);
            drop(peer_mgr_rx);
            let trace: SighupReloadTraceHandle = Arc::new(Mutex::new(SighupReloadTrace::default()));
            let outcome = reload_config_recorded(
                path.to_str().unwrap(),
                &initial,
                initial.global.telemetry.grpc_tcp.as_ref(),
                initial.global.telemetry.grpc_uds.as_ref(),
                &peer_mgr_tx,
                None,
                None,
                Some(Arc::clone(&trace)),
            )
            .await;
            let SighupReloadOutcome::CleanNoEffect(SighupReloadError::Failed(failure)) = outcome
            else {
                panic!("unadmitted honor change must not advance authority: {outcome:?}");
            };
            assert_eq!(failure.bucket, bucket);
            assert!(matches!(failure.error, ReloadStepError::NotAccepted(_)));
            assert_eq!(trace.lock().unwrap().applied.len(), 0);
            assert!(
                trace
                    .lock()
                    .unwrap()
                    .planned
                    .iter()
                    .any(|effect| effect.bucket == bucket)
            );
            std::fs::remove_file(path).unwrap();
        }
    }

    /// A best-effort honor fan-out that leaves peers on their prior chains
    /// still installs the knob, but the receipt is known-partial and names
    /// each such peer instead of reporting the step applied.
    #[tokio::test]
    async fn honor_knob_partial_fan_out_is_receipted_known_partial() {
        for (knob, bucket) in [
            ("honor_graceful_shutdown", "honor_graceful_shutdown.apply"),
            ("honor_blackhole", "honor_blackhole.apply"),
        ] {
            let path = unique_temp_path("reload-honor-partial-fan-out");
            write_tier_test_config(&path, baseline_toml());
            let initial = load_tier_test_config(&path);
            write_tier_test_config(
                &path,
                &baseline_toml().replace("asn = 65001", &format!("asn = 65001\n{knob} = true")),
            );
            let failed = [
                rustbgpd_api::peer_types::PeerKey::new("10.0.0.2".parse().unwrap(), None, None),
                rustbgpd_api::peer_types::PeerKey::new("10.0.0.9".parse().unwrap(), None, None),
            ];
            let partial = HonorKnobPartial {
                targeted: 3,
                failed: failed
                    .iter()
                    .map(|peer| (peer.clone(), "hot-apply: session timed out".to_string()))
                    .collect(),
            };
            let (peer_mgr_tx, mut peer_mgr_rx) = mpsc::channel(1);
            let actor = tokio::spawn(async move {
                let PeerManagerCommand::SequentialHonor {
                    setting:
                        SequentialHonor::GracefulShutdown(true) | SequentialHonor::Blackhole(true),
                    reply,
                    ..
                } = peer_mgr_rx.recv().await.expect("honor command")
                else {
                    panic!("expected an enabled honor command");
                };
                reply.send(Err(partial)).unwrap();
            });
            let trace: SighupReloadTraceHandle = Arc::new(Mutex::new(SighupReloadTrace::default()));
            let outcome = reload_config_recorded(
                path.to_str().unwrap(),
                &initial,
                initial.global.telemetry.grpc_tcp.as_ref(),
                initial.global.telemetry.grpc_uds.as_ref(),
                &peer_mgr_tx,
                None,
                None,
                Some(Arc::clone(&trace)),
            )
            .await;
            actor.await.unwrap();
            let SighupReloadOutcome::Acknowledged(authority) = outcome else {
                panic!("{knob}: an installed knob must settle with authority: {outcome:?}");
            };
            // The snapshot advance is unchanged: the runtime view mirrors the
            // peer manager, which installed the knob.
            assert!(if knob == "honor_blackhole" {
                authority.runtime.global.honor_blackhole
            } else {
                authority.runtime.global.honor_graceful_shutdown
            });
            let SighupCompletion::KnownPartial { failures } = &authority.completion else {
                panic!("{knob}: a partial fan-out must not be receipted complete");
            };
            assert_eq!(
                failures
                    .iter()
                    .map(|failure| (failure.bucket, failure.target.as_str()))
                    .collect::<Vec<_>>(),
                vec![(bucket, "10.0.0.2"), (bucket, "10.0.0.9")],
            );
            assert!(
                failures
                    .iter()
                    .all(|failure| matches!(failure.error, ReloadStepError::Rejected(_)))
            );
            let record = crate::last_sighup_record(
                std::time::SystemTime::now(),
                &Ok(Ok(authority.clone())),
                &trace.lock().unwrap(),
            );
            assert_eq!(record.outcome, "known_partial");
            assert_eq!(record.reason_code, "step_rejected");
            assert_eq!(record.failure_bucket, bucket);
            assert_eq!(record.failure_target, "10.0.0.2");
            assert_eq!(
                record
                    .applied
                    .iter()
                    .map(|effect| (effect.bucket.as_str(), effect.target.as_str()))
                    .collect::<Vec<_>>(),
                vec![(bucket, "[global]")],
            );
            assert_eq!(
                record
                    .unapplied
                    .iter()
                    .map(|effect| (effect.bucket.as_str(), effect.target.as_str()))
                    .collect::<Vec<_>>(),
                vec![(bucket, "10.0.0.2"), (bucket, "10.0.0.9")],
            );
            std::fs::remove_file(path).unwrap();
        }
    }

    /// A partial honor step does not halt the reload: the next step still
    /// runs and is receipted applied beside the left-behind peer.
    #[tokio::test]
    async fn honor_knob_partial_fan_out_lets_the_reload_continue() {
        let path = unique_temp_path("reload-honor-partial-continues");
        write_tier_test_config(&path, baseline_toml());
        let initial = load_tier_test_config(&path);
        write_tier_test_config(
            &path,
            &baseline_toml().replace(
                "asn = 65001",
                "asn = 65001\nhonor_graceful_shutdown = true\nhonor_blackhole = true",
            ),
        );
        let (peer_mgr_tx, mut peer_mgr_rx) = mpsc::channel(1);
        let actor = tokio::spawn(async move {
            let Some(PeerManagerCommand::SequentialHonor {
                setting: SequentialHonor::GracefulShutdown(_),
                reply,
                ..
            }) = peer_mgr_rx.recv().await
            else {
                panic!("expected the graceful-shutdown step first");
            };
            reply
                .send(Err(HonorKnobPartial {
                    targeted: 1,
                    failed: vec![(
                        rustbgpd_api::peer_types::PeerKey::new(
                            "10.0.0.2".parse().unwrap(),
                            None,
                            None,
                        ),
                        "route refresh owed".to_string(),
                    )],
                }))
                .unwrap();
            let Some(PeerManagerCommand::SequentialHonor {
                setting: SequentialHonor::Blackhole(enabled),
                reply,
                ..
            }) = peer_mgr_rx.recv().await
            else {
                panic!("a partial graceful-shutdown step must not halt the reload");
            };
            assert!(enabled);
            reply.send(Ok(())).unwrap();
        });
        let trace: SighupReloadTraceHandle = Arc::new(Mutex::new(SighupReloadTrace::default()));
        let outcome = reload_config_recorded(
            path.to_str().unwrap(),
            &initial,
            initial.global.telemetry.grpc_tcp.as_ref(),
            initial.global.telemetry.grpc_uds.as_ref(),
            &peer_mgr_tx,
            None,
            None,
            Some(Arc::clone(&trace)),
        )
        .await;
        // A halted reload never sends the next step; the closed channel then
        // fails the actor instead of leaving it waiting.
        drop(peer_mgr_tx);
        actor.await.unwrap();
        let SighupReloadOutcome::Acknowledged(authority) = outcome else {
            panic!("expected partial authority: {outcome:?}");
        };
        assert!(authority.runtime.global.honor_graceful_shutdown);
        assert!(authority.runtime.global.honor_blackhole);
        let SighupCompletion::KnownPartial { failures } = &authority.completion else {
            panic!("the left-behind peer must keep the receipt partial");
        };
        assert_eq!(
            failures
                .iter()
                .map(|failure| (failure.bucket, failure.target.as_str()))
                .collect::<Vec<_>>(),
            vec![("honor_graceful_shutdown.apply", "10.0.0.2")],
        );
        let trace = trace.lock().unwrap();
        for bucket in ["honor_graceful_shutdown.apply", "honor_blackhole.apply"] {
            assert!(trace.applied.contains(&SighupEffect {
                bucket,
                target: "[global]".to_string(),
            }));
        }
        drop(trace);
        std::fs::remove_file(path).unwrap();
    }

    /// After a known-partial honor step, the next SIGHUP with an unchanged
    /// file re-sends that step's command; the SIGHUP lane carries the debt as
    /// `HonorRedrive` from one settled reload into the next. A re-drive that
    /// fails again stays known-partial and owed; one the peers acknowledge
    /// settles complete and clears the debt, and then an unchanged SIGHUP
    /// sends nothing.
    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "one test walks the toggle, failed re-drive, healing re-drive and quiet reload in order"
    )]
    async fn honor_partial_is_redriven_by_the_next_unchanged_sighup() {
        for graceful in [true, false] {
            let bucket = if graceful {
                HONOR_GRACEFUL_SHUTDOWN_BUCKET
            } else {
                HONOR_BLACKHOLE_BUCKET
            };
            let mut runtime = load_config_from_toml("honor-redrive", baseline_toml());
            let mut desired = runtime.clone();
            if graceful {
                desired.global.honor_graceful_shutdown = true;
            } else {
                desired.global.honor_blackhole = true;
            }
            let mut redrive = HonorRedrive::default();
            // Per round, whether the step leaves the peer behind; `None`
            // expects no command. The knob toggle and the first re-drive
            // leave it behind, the second re-drive heals it.
            for (round, left_behind) in [Some(true), Some(true), Some(false), None]
                .into_iter()
                .enumerate()
            {
                let (peer_mgr_tx, mut peer_mgr_rx) = mpsc::channel(1);
                let actor = tokio::spawn(async move {
                    let command = peer_mgr_rx.recv().await;
                    let Some(left_behind) = left_behind else {
                        assert!(
                            command.is_none(),
                            "round {round}: nothing owed, nothing sent"
                        );
                        return;
                    };
                    let reply = match (graceful, command) {
                        (
                            true,
                            Some(PeerManagerCommand::SequentialHonor {
                                setting: SequentialHonor::GracefulShutdown(enabled),
                                reply,
                                ..
                            }),
                        )
                        | (
                            false,
                            Some(PeerManagerCommand::SequentialHonor {
                                setting: SequentialHonor::Blackhole(enabled),
                                reply,
                                ..
                            }),
                        ) => {
                            assert!(enabled, "a re-drive keeps the knob value");
                            reply
                        }
                        _ => panic!("round {round}: expected the {bucket} command"),
                    };
                    let result = if left_behind {
                        Err(HonorKnobPartial {
                            targeted: 1,
                            failed: vec![(
                                rustbgpd_api::peer_types::PeerKey::new(
                                    "10.0.0.2".parse().unwrap(),
                                    None,
                                    None,
                                ),
                                "hot-apply: session timed out".to_string(),
                            )],
                        })
                    } else {
                        Ok(())
                    };
                    reply.send(result).unwrap();
                });
                let trace: SighupReloadTraceHandle =
                    Arc::new(Mutex::new(SighupReloadTrace::default()));
                let outcome = reload_config_with_tcp_ao_recorded(
                    SighupReloadPlan {
                        running_cluster_id: None,
                        baseline_runtime: runtime.clone(),
                        desired: AcceptedConfigSnapshot::from_config_for_test(desired.clone()),
                        honor_redrive: redrive,
                    },
                    runtime.global.telemetry.grpc_tcp.as_ref(),
                    runtime.global.telemetry.grpc_uds.as_ref(),
                    &peer_mgr_tx,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    Some(Arc::clone(&trace)),
                )
                .await;
                // An unsent command closes the channel and fails the actor.
                drop(peer_mgr_tx);
                actor.await.unwrap();
                let SighupReloadOutcome::Acknowledged(authority) = outcome else {
                    panic!("{bucket} round {round}: expected authority: {outcome:?}");
                };
                let trace = trace.lock().unwrap().clone();
                redrive = redrive.after(&authority.completion, &trace);
                let owed = HonorRedrive {
                    graceful_shutdown: graceful,
                    blackhole: !graceful,
                };
                if left_behind == Some(true) {
                    let SighupCompletion::KnownPartial { failures } = &authority.completion else {
                        panic!("{bucket} round {round}: a left-behind peer keeps it partial");
                    };
                    assert_eq!(
                        failures
                            .iter()
                            .map(|failure| (failure.bucket, failure.target.as_str()))
                            .collect::<Vec<_>>(),
                        vec![(bucket, "10.0.0.2")],
                    );
                    assert_eq!(redrive, owed, "{bucket} round {round}");
                } else {
                    assert!(
                        matches!(authority.completion, SighupCompletion::Complete),
                        "{bucket} round {round}: {:?}",
                        authority.completion
                    );
                    assert_eq!(
                        trace.applied.contains(&SighupEffect {
                            bucket,
                            target: "[global]".to_string(),
                        }),
                        left_behind.is_some(),
                        "{bucket} round {round}"
                    );
                    assert_eq!(redrive, HonorRedrive::default(), "{bucket} round {round}");
                }
                runtime = authority.runtime;
            }
        }
    }

    /// Only a run of the honor step settles its debt. A reload stopped before
    /// the step keeps it, and so does a generation, complete or partial for
    /// an unrelated reason: a generation can skip an unresolvable dynamic
    /// peer and still settle complete. A step that ran clean clears it.
    #[test]
    fn honor_redrive_follows_only_steps_that_ran() {
        let owed = HonorRedrive {
            graceful_shutdown: true,
            blackhole: true,
        };
        let partial = |bucket: &'static str| SighupCompletion::KnownPartial {
            failures: vec![ReloadStepFailure {
                bucket,
                target: "10.0.0.2".to_string(),
                error: ReloadStepError::Rejected("down".to_string()),
            }],
        };
        let mut generation = SighupReloadTrace::default();
        generation.applied("generation.apply", "[config]");
        for (completion, trace) in [
            (partial("neighbors.reconcile"), SighupReloadTrace::default()),
            (SighupCompletion::Complete, generation.clone()),
            (partial("listener_auth.withdraw"), generation),
        ] {
            assert_eq!(owed.after(&completion, &trace), owed, "{completion:?}");
        }
        let mut ran = SighupReloadTrace::default();
        ran.applied(HONOR_BLACKHOLE_BUCKET, "[global]");
        let blackhole_settled = HonorRedrive {
            graceful_shutdown: true,
            blackhole: false,
        };
        assert_eq!(
            owed.after(&partial("neighbors.reconcile"), &ran),
            blackhole_settled
        );
        assert_eq!(
            owed.after(&SighupCompletion::Complete, &ran),
            blackhole_settled
        );
    }

    async fn assert_honor_reply_loss_fences(graceful: bool, bucket: &'static str) {
        let current = load_config_from_toml("honor-reply-loss", baseline_toml());
        let mut desired = current.clone();
        if graceful {
            desired.global.honor_graceful_shutdown = true;
        } else {
            desired.global.honor_blackhole = true;
        }
        let (peer_mgr_tx, mut peer_mgr_rx) = mpsc::channel(1);
        let actor = tokio::spawn(async move {
            match (graceful, peer_mgr_rx.recv().await.expect("honor command")) {
                (
                    true,
                    PeerManagerCommand::SequentialHonor {
                        setting: SequentialHonor::GracefulShutdown(_),
                        reply,
                        ..
                    },
                )
                | (
                    false,
                    PeerManagerCommand::SequentialHonor {
                        setting: SequentialHonor::Blackhole(_),
                        reply,
                        ..
                    },
                ) => drop(reply),
                _ => panic!("unexpected honor command"),
            }
        });
        let outcome = reload_config_with_tcp_ao(
            SighupReloadPlan {
                running_cluster_id: None,
                baseline_runtime: current,
                desired: AcceptedConfigSnapshot::from_config_for_test(desired),
                honor_redrive: HonorRedrive::default(),
            },
            None,
            None,
            &peer_mgr_tx,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .await;
        actor.await.unwrap();
        assert!(matches!(
            outcome,
            SighupReloadOutcome::RecoveryFenced {
                error: SighupReloadError::Failed(ReloadStepFailure {
                    bucket: actual,
                    error: ReloadStepError::AcknowledgementLost,
                    ..
                }),
                reason: RuntimeConfigFenceReason::AcknowledgementLost,
            } if actual == bucket
        ));
    }

    #[tokio::test]
    async fn honor_graceful_shutdown_reply_loss_recovery_fences() {
        assert_honor_reply_loss_fences(true, "honor_graceful_shutdown.apply").await;
    }

    #[tokio::test]
    async fn honor_blackhole_reply_loss_recovery_fences() {
        assert_honor_reply_loss_fences(false, "honor_blackhole.apply").await;
    }

    const FIB_ONE_TABLE_TOML: &str = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[fib_tables]]
name = "edge"
table_id = 100
metric = 200
"#;

    const FIB_TWO_TABLES_TOML: &str = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[fib_tables]]
name = "edge"
table_id = 100
metric = 200

[[fib_tables]]
name = "edge2"
table_id = 101
metric = 200
"#;

    #[tokio::test]
    async fn reload_hot_applies_fib_tables_when_actor_present() {
        let path = unique_temp_path("reload-fib-tables-hot-apply");
        std::fs::write(&path, FIB_ONE_TABLE_TOML).unwrap();
        let initial = load_tier_test_config(&path);
        let tcp = initial.global.telemetry.grpc_tcp.clone();
        let uds = initial.global.telemetry.grpc_uds.clone();
        assert_eq!(initial.fib_tables.len(), 1);

        std::fs::write(&path, FIB_TWO_TABLES_TOML).unwrap();

        let (peer_mgr_tx, mut peer_mgr_rx) = mpsc::channel(8);
        let peer_mgr = tokio::spawn(async move {
            match peer_mgr_rx.recv().await {
                Some(PeerManagerCommand::SetFibTablesSnapshot { tables, reply }) => {
                    let len = tables.len();
                    let _ = reply.send(());
                    len
                }
                _ => panic!("expected SetFibTablesSnapshot"),
            }
        });
        let (fib_tx, mut fib_rx) = mpsc::channel(8);
        let actor = tokio::spawn(async move {
            match fib_rx.recv().await {
                Some(FibRuntimeCommand::OwnedReplaceTables { tables, reply }) => {
                    let _ = reply.send(OwnedFibReplaceOutcome::Applied);
                    tables.len()
                }
                Some(FibRuntimeCommand::GetTables { .. }) => panic!("unexpected GetTables"),
                None => panic!("expected OwnedReplaceTables"),
            }
        });

        let trace = Arc::new(Mutex::new(SighupReloadTrace::default()));
        let returned = reload_config_recorded(
            path.to_str().unwrap(),
            &initial,
            tcp.as_ref(),
            uds.as_ref(),
            &peer_mgr_tx,
            Some(&fib_tx),
            None,
            Some(Arc::clone(&trace)),
        )
        .await
        .expect("reload should hot-apply fib_tables");

        assert_eq!(
            returned.fib_tables.len(),
            2,
            "snapshot advances only after the actor acks the new table set"
        );
        assert_eq!(actor.await.unwrap(), 2, "actor received the new table set");
        assert_eq!(
            peer_mgr.await.unwrap(),
            2,
            "peer-manager snapshot is refreshed before reload continues"
        );
        assert!(
            trace
                .lock()
                .unwrap()
                .pending_restart_required_fields
                .is_empty()
        );
        std::fs::remove_file(&path).ok();
    }

    #[tokio::test]
    async fn reload_does_not_advance_fib_tables_when_actor_unreachable() {
        let path = unique_temp_path("reload-fib-tables-actor-gone");
        std::fs::write(&path, FIB_ONE_TABLE_TOML).unwrap();
        let initial = load_tier_test_config(&path);
        let tcp = initial.global.telemetry.grpc_tcp.clone();
        let uds = initial.global.telemetry.grpc_uds.clone();
        std::fs::write(&path, FIB_TWO_TABLES_TOML).unwrap();

        let (peer_mgr_tx, _peer_mgr_rx) = mpsc::channel(8);
        let (fib_tx, fib_rx) = mpsc::channel::<FibRuntimeCommand>(8);
        drop(fib_rx); // actor gone — the send fails, so the snapshot must not advance

        let outcome = reload_config(
            path.to_str().unwrap(),
            &initial,
            tcp.as_ref(),
            uds.as_ref(),
            &peer_mgr_tx,
            Some(&fib_tx),
            None,
        )
        .await;
        assert!(matches!(outcome, SighupReloadOutcome::CleanNoEffect(_)));
        std::fs::remove_file(&path).ok();
    }

    #[tokio::test]
    async fn reload_does_not_advance_fib_tables_when_runtime_absent() {
        let path = unique_temp_path("reload-fib-tables-absent");
        std::fs::write(&path, FIB_ONE_TABLE_TOML).unwrap();
        let initial = load_tier_test_config(&path);
        let tcp = initial.global.telemetry.grpc_tcp.clone();
        let uds = initial.global.telemetry.grpc_uds.clone();
        std::fs::write(&path, FIB_TWO_TABLES_TOML).unwrap();

        let (peer_mgr_tx, _peer_mgr_rx) = mpsc::channel(8);
        // fib_cmd_tx = None: the FIB runtime never spawned. `current` already has
        // tables, so this hits the "runtime unavailable; restart required" branch
        // — it must log + revert, never advance the snapshot.
        let trace = Arc::new(Mutex::new(SighupReloadTrace::default()));
        let returned = reload_config_recorded(
            path.to_str().unwrap(),
            &initial,
            tcp.as_ref(),
            uds.as_ref(),
            &peer_mgr_tx,
            None,
            None,
            Some(Arc::clone(&trace)),
        )
        .await
        .expect("reload returns a config when the FIB runtime is absent");

        assert_eq!(
            returned.fib_tables.len(),
            1,
            "absent FIB runtime must not advance the snapshot"
        );
        assert_eq!(
            trace.lock().unwrap().pending_restart_required_fields,
            BTreeSet::from(["[[fib_tables]]".to_string()])
        );
        std::fs::remove_file(&path).ok();
    }

    const FIB_NO_TABLES_TOML: &str = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"
"#;

    #[tokio::test]
    async fn reload_fib_tables_from_empty_config_requires_restart() {
        // 0→N with no FIB runtime running (started empty): the explicit
        // restart-required-to-start branch. The snapshot must not advance.
        let path = unique_temp_path("reload-fib-tables-from-empty");
        std::fs::write(&path, FIB_NO_TABLES_TOML).unwrap();
        let initial = load_tier_test_config(&path);
        let tcp = initial.global.telemetry.grpc_tcp.clone();
        let uds = initial.global.telemetry.grpc_uds.clone();
        assert_eq!(initial.fib_tables.len(), 0);

        std::fs::write(&path, FIB_ONE_TABLE_TOML).unwrap();

        let (peer_mgr_tx, _peer_mgr_rx) = mpsc::channel(8);
        let returned = reload_config(
            path.to_str().unwrap(),
            &initial,
            tcp.as_ref(),
            uds.as_ref(),
            &peer_mgr_tx,
            None,
            None,
        )
        .await
        .expect("reload returns a config when FIB must be started from empty");

        assert!(
            returned.fib_tables.is_empty(),
            "0→N from an empty config is restart-required; snapshot must not advance"
        );
        std::fs::remove_file(&path).ok();
    }

    #[tokio::test]
    async fn reload_does_not_advance_fib_tables_when_actor_reports_failure() {
        // The actor acks Err (e.g. a removed table's withdraw failed, or a
        // pre-plan RIB/dump bail) → reload must NOT advance the snapshot.
        let path = unique_temp_path("reload-fib-tables-actor-err");
        std::fs::write(&path, FIB_ONE_TABLE_TOML).unwrap();
        let initial = load_tier_test_config(&path);
        let tcp = initial.global.telemetry.grpc_tcp.clone();
        let uds = initial.global.telemetry.grpc_uds.clone();
        std::fs::write(&path, FIB_TWO_TABLES_TOML).unwrap();

        let (peer_mgr_tx, _peer_mgr_rx) = mpsc::channel(8);
        let (fib_tx, mut fib_rx) = mpsc::channel(8);
        let actor = tokio::spawn(async move {
            if let Some(FibRuntimeCommand::OwnedReplaceTables { reply, .. }) = fib_rx.recv().await {
                let _ = reply.send(OwnedFibReplaceOutcome::RejectedNoEffect(
                    "simulated reconcile failure".to_string(),
                ));
            }
        });

        let outcome = reload_config(
            path.to_str().unwrap(),
            &initial,
            tcp.as_ref(),
            uds.as_ref(),
            &peer_mgr_tx,
            Some(&fib_tx),
            None,
        )
        .await;
        assert!(matches!(outcome, SighupReloadOutcome::CleanNoEffect(_)));
        let _ = actor.await;
        std::fs::remove_file(&path).ok();
    }

    #[tokio::test]
    async fn reload_pins_blackhole() {
        let path = unique_temp_path("reload-pins-honor-blackhole-with-fib");

        std::fs::write(
            &path,
            r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
honor_blackhole = true
install_blackhole_discard = true
blackhole_discard_max_active = 10
blackhole_discard_install_rate_per_minute = 20
blackhole_discard_install_burst = 5

[global.telemetry]
log_format = "json"

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
hold_time = 90
"#,
        )
        .unwrap();
        let initial = load_tier_test_config(&path);
        let live_grpc_tcp = initial.global.telemetry.grpc_tcp.clone();
        let live_grpc_uds = initial.global.telemetry.grpc_uds.clone();

        std::fs::write(
            &path,
            r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
honor_blackhole = false
install_blackhole_discard = true
blackhole_discard_max_active = 11
blackhole_discard_install_rate_per_minute = 21
blackhole_discard_install_burst = 6

[global.telemetry]
log_format = "json"

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
hold_time = 90
"#,
        )
        .unwrap();

        let (peer_mgr_tx, _peer_mgr_rx) = mpsc::channel(8);
        let returned = reload_config(
            path.to_str().unwrap(),
            &initial,
            live_grpc_tcp.as_ref(),
            live_grpc_uds.as_ref(),
            &peer_mgr_tx,
            None,
            None,
        )
        .await
        .expect("reload should pin honor_blackhole to the startup FIB snapshot");

        assert!(
            returned.global.honor_blackhole,
            "honor_blackhole must stay pinned while the FIB reconciler is running"
        );
        assert!(returned.global.install_blackhole_discard);
        assert_eq!(returned.global.blackhole_discard_max_active, Some(10));
        assert_eq!(
            returned.global.blackhole_discard_install_rate_per_minute,
            Some(20)
        );
        assert_eq!(returned.global.blackhole_discard_install_burst, Some(5));

        std::fs::remove_file(&path).ok();
    }

    #[tokio::test]
    async fn reload_hot_applies_graceful_shutdown_and_blackhole_together() {
        let path = unique_temp_path("reload-honor-gshut-blackhole-hot-apply");

        std::fs::write(
            &path,
            r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
hold_time = 90
"#,
        )
        .unwrap();
        let initial = load_tier_test_config(&path);
        let live_grpc_tcp = initial.global.telemetry.grpc_tcp.clone();
        let live_grpc_uds = initial.global.telemetry.grpc_uds.clone();
        assert!(!initial.global.honor_graceful_shutdown);
        assert!(!initial.global.honor_blackhole);

        std::fs::write(
            &path,
            r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
honor_graceful_shutdown = true
honor_blackhole = true

[global.telemetry]
log_format = "json"

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
hold_time = 90
"#,
        )
        .unwrap();

        let (peer_mgr_tx, mut peer_mgr_rx) = mpsc::channel(8);
        let peer_mgr = tokio::spawn(async move {
            let mut commands = Vec::new();
            for _ in 0..2 {
                match peer_mgr_rx.recv().await {
                    Some(PeerManagerCommand::SequentialHonor {
                        setting: SequentialHonor::GracefulShutdown(enabled),
                        reply,
                        ..
                    }) => {
                        let _ = reply.send(Ok(()));
                        commands.push(("gshut", enabled));
                    }
                    Some(PeerManagerCommand::SequentialHonor {
                        setting: SequentialHonor::Blackhole(enabled),
                        reply,
                        ..
                    }) => {
                        let _ = reply.send(Ok(()));
                        commands.push(("blackhole", enabled));
                    }
                    _ => panic!("unexpected peer manager command"),
                }
            }
            commands
        });
        let returned = reload_config(
            path.to_str().unwrap(),
            &initial,
            live_grpc_tcp.as_ref(),
            live_grpc_uds.as_ref(),
            &peer_mgr_tx,
            None,
            None,
        )
        .await
        .expect("reload should hot-apply both honor knobs");

        assert!(returned.global.honor_graceful_shutdown);
        assert!(returned.global.honor_blackhole);
        assert_eq!(
            peer_mgr.await.unwrap(),
            vec![("gshut", true), ("blackhole", true)]
        );

        std::fs::remove_file(&path).ok();
    }

    /// Tag string identifying the kind of `PeerManagerCommand` the
    /// mock observed during a reload — used by reload tests to
    /// assert the right sequence of commands fired without coupling
    /// to the full command struct.
    fn cmd_tag(cmd: &PeerManagerCommand) -> String {
        match cmd {
            PeerManagerCommand::OwnedCatalogMutation { mutation, .. } => match mutation {
                OwnedCatalogMutation::SetPolicy { name, .. } => format!("SetPolicy({name})"),
                OwnedCatalogMutation::SetPolicies { definitions } => format!(
                    "SetPolicies({})",
                    definitions
                        .iter()
                        .map(|(name, _)| name.as_str())
                        .collect::<Vec<_>>()
                        .join(",")
                ),
                OwnedCatalogMutation::DeletePolicy { name } => format!("DeletePolicy({name})"),
                OwnedCatalogMutation::SetNeighborSet { name, .. } => {
                    format!("SetNeighborSet({name})")
                }
                OwnedCatalogMutation::DeleteNeighborSet { name } => {
                    format!("DeleteNeighborSet({name})")
                }
                OwnedCatalogMutation::SetPeerGroup { name, .. } => {
                    format!("SetPeerGroup({name})")
                }
                OwnedCatalogMutation::DeletePeerGroup { name } => {
                    format!("DeletePeerGroup({name})")
                }
                OwnedCatalogMutation::SetGlobalImportChain { policy_names } => {
                    format!("SetGlobalImportChain({})", policy_names.join(","))
                }
                OwnedCatalogMutation::SetGlobalExportChain { policy_names } => {
                    format!("SetGlobalExportChain({})", policy_names.join(","))
                }
                OwnedCatalogMutation::ClearGlobalImportChain => {
                    "ClearGlobalImportChain".to_string()
                }
                OwnedCatalogMutation::ClearGlobalExportChain => {
                    "ClearGlobalExportChain".to_string()
                }
                OwnedCatalogMutation::SyncRpolPolicies(snapshot) => {
                    format!("SyncRpolPolicies({})", snapshot.rpol.policies.len())
                }
                _ => "OwnedCatalogMutation".to_string(),
            },
            PeerManagerCommand::HotUpdatePeer { config, .. } => {
                format!("HotUpdatePeer({})", config.address)
            }
            PeerManagerCommand::ReconcilePeers {
                added,
                removed,
                changed,
                ..
            } => {
                format!(
                    "ReconcilePeers(+{},-{},~{})",
                    added.len(),
                    removed.len(),
                    changed.len(),
                )
            }
            PeerManagerCommand::SoftResetIn { peer, .. } => {
                format!("SoftResetIn({peer})")
            }
            PeerManagerCommand::SyncExplainConfig {
                enabled,
                cache_size,
                ..
            } => {
                format!("SyncExplainConfig(enabled={enabled},cache_size={cache_size})")
            }
            PeerManagerCommand::SetFibTablesSnapshot { tables, .. } => {
                format!("SetFibTablesSnapshot({})", tables.len())
            }
            PeerManagerCommand::SequentialSetPeerGroup { name, .. } => {
                format!("SequentialSetPeerGroup({name})")
            }
            PeerManagerCommand::SequentialHonor {
                setting: SequentialHonor::GracefulShutdown(enabled),
                ..
            } => {
                format!("SetHonorGracefulShutdown({enabled})")
            }
            PeerManagerCommand::SequentialHonor {
                setting: SequentialHonor::Blackhole(enabled),
                ..
            } => {
                format!("SetHonorBlackhole({enabled})")
            }
            _ => "Other".to_string(),
        }
    }

    #[tokio::test]
    async fn owned_catalog_ambiguity_and_accepted_reply_loss_fence() {
        let mutations = [
            OwnedCatalogMutation::DeletePolicy {
                name: "policy".to_string(),
            },
            OwnedCatalogMutation::DeleteNeighborSet {
                name: "set".to_string(),
            },
            OwnedCatalogMutation::DeletePeerGroup {
                name: "group".to_string(),
            },
            OwnedCatalogMutation::ClearGlobalImportChain,
        ];
        for mutation in mutations {
            let (tx, mut rx) = mpsc::channel(1);
            tokio::spawn(async move {
                let Some(PeerManagerCommand::OwnedCatalogMutation { reply, .. }) = rx.recv().await
                else {
                    panic!("expected owned catalog mutation");
                };
                let _ = reply.send(OwnedCatalogMutationOutcome::CompensationAmbiguous(
                    CatalogMutationError::internal("injected ambiguous compensation"),
                ));
            });
            let mut progress = SighupMutationProgress::new(None, false);
            assert!(matches!(
                catalog_step(&tx, &mut progress, mutation).await,
                Err(OwnedStepFailure::Fenced {
                    reason: RuntimeConfigFenceReason::KnownDivergence,
                    ..
                })
            ));
        }

        for mutation in [
            OwnedCatalogMutation::DeletePolicy {
                name: "reply-loss".to_string(),
            },
            OwnedCatalogMutation::SyncRpolPolicies(config::PolicyConfig::default().rpol_snapshot()),
        ] {
            let (tx, mut rx) = mpsc::channel(1);
            tokio::spawn(async move {
                let Some(PeerManagerCommand::OwnedCatalogMutation { reply, .. }) = rx.recv().await
                else {
                    panic!("expected owned catalog mutation");
                };
                drop(reply);
            });
            let mut progress = SighupMutationProgress::new(None, false);
            assert!(matches!(
                catalog_step(&tx, &mut progress, mutation).await,
                Err(OwnedStepFailure::Fenced {
                    reason: RuntimeConfigFenceReason::AcknowledgementLost,
                    ..
                })
            ));
        }
    }

    #[tokio::test]
    async fn rejected_and_compensated_catalog_outcomes_do_not_claim_authority() {
        for outcome in [
            OwnedCatalogMutationOutcome::RejectedNoEffect(CatalogMutationError::internal(
                "injected rejection",
            )),
            OwnedCatalogMutationOutcome::FullyCompensated(CatalogMutationError::internal(
                "injected compensation",
            )),
        ] {
            let (tx, mut rx) = mpsc::channel(1);
            tokio::spawn(async move {
                let Some(PeerManagerCommand::OwnedCatalogMutation { reply, .. }) = rx.recv().await
                else {
                    panic!("expected owned catalog mutation");
                };
                let _ = reply.send(outcome);
            });
            let mut progress = SighupMutationProgress::new(None, false);
            assert!(matches!(
                catalog_step(
                    &tx,
                    &mut progress,
                    OwnedCatalogMutation::DeletePolicy {
                        name: "rejected".to_string(),
                    },
                )
                .await,
                Err(OwnedStepFailure::Partial(_))
            ));
            assert!(!progress.accepted_effect);
        }
    }

    #[tokio::test]
    async fn owned_hot_update_reply_loss_fences() {
        let (tx, mut rx) = mpsc::channel(1);
        tokio::spawn(async move {
            let Some(PeerManagerCommand::HotUpdatePeer { reply, .. }) = rx.recv().await else {
                panic!("expected hot update");
            };
            drop(reply);
        });
        let mut progress = SighupMutationProgress::new(None, false);
        let config = load_config_from_toml("hot-reply-loss", baseline_toml());
        let resolved = config.resolved_neighbors().unwrap().remove(0);
        assert!(matches!(
            hot_peer_step(&tx, &mut progress, build_peer_mgr_config(&resolved),).await,
            Err(OwnedStepFailure::Fenced {
                reason: RuntimeConfigFenceReason::AcknowledgementLost,
                ..
            })
        ));
    }

    #[tokio::test]
    async fn preflight_ack_loss_is_clean_and_runtime_snapshot_retries() {
        for bucket in ["tcp_ao.listener_preflight", "tcp_ao.peer_preflight"] {
            assert!(matches!(
                preflight_dispatch_failure(bucket, ReloadStepError::AcknowledgementLost),
                SighupReloadOutcome::CleanNoEffect(_)
            ));
        }
        let progress = SighupMutationProgress::new(None, false);
        assert!(matches!(
            fenced_reload_failure(
                &progress,
                "tcp_ao.peer_apply",
                ReloadStepError::AcknowledgementLost,
                RuntimeConfigFenceReason::AcknowledgementLost,
            ),
            SighupReloadOutcome::RecoveryFenced {
                reason: RuntimeConfigFenceReason::AcknowledgementLost,
                ..
            }
        ));

        let config = load_config_from_toml("snapshot-retry", baseline_toml());
        let accepted = AcceptedConfigSnapshot::from_config_for_test(config.clone());
        let bindings = config.policy.dataset_bindings.clone();
        let (tx, mut rx) = mpsc::channel(1);
        tokio::spawn(async move {
            if let Some(PeerManagerCommand::RuntimeConfigSnapshot { reply }) = rx.recv().await {
                drop(reply);
            }
            if let Some(PeerManagerCommand::RuntimeConfigSnapshot { reply }) = rx.recv().await {
                let _ = reply.send(Ok(rustbgpd_api::peer_types::RuntimeConfigSnapshotReply {
                    toml: toml::to_string(&config).unwrap(),
                    rpol_files: Vec::new(),
                    rpol: rustbgpd_policy::rpol::RpolPolicySet::default(),
                }));
            }
        });
        assert!(matches!(
            runtime_config_snapshot_accepted(&tx, &accepted, &bindings).await,
            ReloadDispatch::AcknowledgementLost
        ));
        assert!(matches!(
            runtime_config_snapshot_accepted(&tx, &accepted, &bindings).await,
            ReloadDispatch::Replied(Ok(_))
        ));
    }

    /// Drive sequential reloads against the given initial+next TOML and return
    /// the outcomes plus commands the mock peer manager observed, in order.
    /// Replies `Ok(())` to every command that carries a reply channel.
    /// Tag for an internal-channel command, mirroring `cmd_tag`.
    fn internal_tag(command: &InternalCommand) -> String {
        match command {
            InternalCommand::ApplyReloadGeneration { actions, .. } => {
                let count = |kind: config::ReloadPeerActionKind| {
                    actions.iter().filter(|action| action.kind == kind).count()
                };
                format!(
                    "ApplyReloadGeneration(hot={},replace={},add={},remove={})",
                    count(config::ReloadPeerActionKind::HotUpdate),
                    count(config::ReloadPeerActionKind::Replace),
                    count(config::ReloadPeerActionKind::Add),
                    count(config::ReloadPeerActionKind::Remove),
                )
            }
            InternalCommand::ReplaceConfigSnapshot { .. } => "ReplaceConfigSnapshot".to_string(),
            _ => "InternalCommand".to_string(),
        }
    }

    /// Scripted reply for one `ApplyReloadGeneration`.
    #[derive(Clone, Copy)]
    enum GenerationReply {
        /// Refuse the ADR-0142 preflight that precedes the generation.
        PreflightRejected(&'static str),
        Applied,
        /// Bind changed dataset contents in new handles instead of publishing.
        AppliedWithNewHandles,
        /// Every hot-updated peer is disabled with its stop still in line, and
        /// a dynamic member keeps what it runs.
        AppliedStopsPending,
        RejectedNoEffect(&'static str),
        FullyCompensated(&'static str),
        CompensationAmbiguous(&'static str),
        DropReply,
    }

    struct GenerationCall {
        candidate: Config,
        actions: Vec<config::ReloadPeerAction>,
    }

    /// Spawn an internal-channel mock: records each generation command and
    /// answers with the next scripted reply (`Applied` once the script runs
    /// out). The receipt counts follow the actions it received.
    fn spawn_generation_mock(
        script: Vec<GenerationReply>,
        tags: Option<std::sync::Arc<std::sync::Mutex<Vec<String>>>>,
    ) -> (
        mpsc::Sender<InternalCommand>,
        tokio::task::JoinHandle<Vec<GenerationCall>>,
    ) {
        use crate::peer_manager::generation::{CompensatedGeneration, ReloadGenerationReceipt};

        let (tx, mut rx) = mpsc::channel::<InternalCommand>(8);
        let handle = tokio::spawn(async move {
            let mut script = std::collections::VecDeque::from(script);
            let mut calls = Vec::new();
            while let Some(command) = rx.recv().await {
                // The preflight is answered, not tagged: it has no effect.
                if let InternalCommand::PreflightReloadGeneration { reply, .. } = command {
                    let refusal = match script.front() {
                        Some(GenerationReply::PreflightRejected(error)) => Some(*error),
                        _ => None,
                    };
                    if refusal.is_some() {
                        script.pop_front();
                    }
                    let _ = reply.send(refusal.map_or(Ok(()), |error| Err(error.to_string())));
                    continue;
                }
                if let Some(tags) = &tags {
                    tags.lock().unwrap().push(internal_tag(&command));
                }
                let InternalCommand::ApplyReloadGeneration {
                    mut candidate,
                    actions,
                    mut datasets,
                    reply,
                    ..
                } = command
                else {
                    continue;
                };
                let count = |kind: config::ReloadPeerActionKind| {
                    actions.iter().filter(|action| action.kind == kind).count()
                };
                let next = script.pop_front().unwrap_or(GenerationReply::Applied);
                let bound = matches!(next, GenerationReply::AppliedWithNewHandles).then(|| {
                    datasets.rebind(&mut candidate);
                    candidate.policy.dataset_bindings.clone()
                });
                let outcome = match next {
                    GenerationReply::PreflightRejected(_) => {
                        panic!("a preflight refusal scripted for a generation")
                    }
                    GenerationReply::Applied
                    | GenerationReply::AppliedWithNewHandles
                    | GenerationReply::AppliedStopsPending => {
                        drop(datasets.publish());
                        Some(ReloadGenerationOutcome::Applied(ReloadGenerationReceipt {
                            stops_pending: actions
                                .iter()
                                .filter(|action| {
                                    matches!(next, GenerationReply::AppliedStopsPending)
                                        && action.kind == config::ReloadPeerActionKind::HotUpdate
                                })
                                .map(|action| action.key.clone())
                                .collect(),
                            left_running: matches!(next, GenerationReply::AppliedStopsPending)
                                .then(|| "10.0.0.9 (policy and session settings)".to_owned())
                                .into_iter()
                                .collect(),
                            policy_updated: 0,
                            hot_updated: count(config::ReloadPeerActionKind::HotUpdate),
                            replaced: count(config::ReloadPeerActionKind::Replace),
                            added: count(config::ReloadPeerActionKind::Add),
                            removed: count(config::ReloadPeerActionKind::Remove),
                            datasets: bound,
                            reset_sessions: Vec::new(),
                            rebuilt: Vec::new(),
                            prior: None,
                        }))
                    }
                    GenerationReply::RejectedNoEffect(error) => {
                        Some(ReloadGenerationOutcome::RejectedNoEffect(error.to_string()))
                    }
                    GenerationReply::FullyCompensated(error) => Some(
                        ReloadGenerationOutcome::FullyCompensated(CompensatedGeneration {
                            error: error.to_string(),
                            stops_pending: Vec::new(),
                        }),
                    ),
                    GenerationReply::CompensationAmbiguous(error) => Some(
                        ReloadGenerationOutcome::CompensationAmbiguous(error.to_string()),
                    ),
                    GenerationReply::DropReply => None,
                };
                calls.push(GenerationCall {
                    candidate: *candidate,
                    actions,
                });
                match outcome {
                    Some(outcome) => {
                        let _ = reply.send(outcome);
                    }
                    None => drop(reply),
                }
            }
            calls
        });
        (tx, handle)
    }

    /// `reload_config` with a generation executor and optional RIB attached.
    #[expect(
        clippy::too_many_arguments,
        reason = "test driver mirrors the production reload handle set"
    )]
    async fn reload_config_generation(
        config_path: &str,
        current: &Config,
        live_grpc_tcp: Option<&config::GrpcTcpListenerConfig>,
        live_grpc_uds: Option<&config::GrpcUdsListenerConfig>,
        peer_mgr_tx: &mpsc::Sender<PeerManagerCommand>,
        peer_mgr_internal_tx: &mpsc::Sender<InternalCommand>,
        rib_tx: Option<&mpsc::Sender<rustbgpd_rib::RibUpdate>>,
        fib_cmd_tx: Option<&mpsc::Sender<FibRuntimeCommand>>,
    ) -> SighupReloadOutcome {
        let config_path = std::path::Path::new(config_path);
        let source = std::fs::read_to_string(config_path).unwrap();
        // The driver never writes an already tier-authorized file, so a
        // read-only config directory exercises the production path.
        if explicit_tier_test_toml(&source) != source {
            write_tier_test_config(config_path, &source);
        }
        let prior = AcceptedConfigSnapshot::from_config_for_test(current.clone());
        let desired = Arc::new(
            AcceptedConfigSnapshot::load_for_reload(
                config_path,
                &prior,
                &current.policy.dataset_bindings,
            )
            .expect("test reload config must parse"),
        );
        reload_config_with_tcp_ao(
            SighupReloadPlan {
                running_cluster_id: None,
                baseline_runtime: current.clone(),
                desired,
                honor_redrive: HonorRedrive::default(),
            },
            live_grpc_tcp,
            live_grpc_uds,
            peer_mgr_tx,
            Some(peer_mgr_internal_tx),
            rib_tx,
            fib_cmd_tx,
            None,
            None,
            None,
        )
        .await
    }

    /// One generation reload of `new_toml` against a running `initial_toml`
    /// through a generation mock scripted with `reply`: the outcome, the
    /// peer-manager command tags (none for the generation route), and the
    /// generation calls the executor saw.
    async fn drive_generation(
        initial_toml: &str,
        new_toml: &str,
        reply: GenerationReply,
    ) -> (SighupReloadOutcome, Vec<String>, Vec<GenerationCall>) {
        drive_generation_with_trace(initial_toml, new_toml, reply, None).await
    }

    async fn drive_generation_with_trace(
        initial_toml: &str,
        new_toml: &str,
        reply: GenerationReply,
        trace: Option<SighupReloadTraceHandle>,
    ) -> (SighupReloadOutcome, Vec<String>, Vec<GenerationCall>) {
        let path = unique_temp_path("reload-generation");
        write_tier_test_config(&path, initial_toml);
        let current = Config::load_with_diagnostics(path.to_str().unwrap()).unwrap();
        let live_grpc_tcp = current.global.telemetry.grpc_tcp.clone();
        let live_grpc_uds = current.global.telemetry.grpc_uds.clone();
        write_tier_test_config(&path, new_toml);
        let tags = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let (peer_mgr_tx, mut peer_mgr_rx) = mpsc::channel::<PeerManagerCommand>(64);
        let mock_tags = tags.clone();
        let mock = tokio::spawn(async move {
            use rustbgpd_api::peer_types::PeerReconcileOutcome;
            while let Some(cmd) = peer_mgr_rx.recv().await {
                mock_tags.lock().unwrap().push(cmd_tag(&cmd));
                // The sequential route's steps are acknowledged so a
                // candidate that keeps that route completes.
                match cmd {
                    PeerManagerCommand::OwnedCatalogMutation { reply, .. }
                    | PeerManagerCommand::SequentialSetPeerGroup { reply, .. } => {
                        let _ = reply.send(OwnedCatalogMutationOutcome::Success);
                    }
                    PeerManagerCommand::ReconcilePeers {
                        added,
                        removed,
                        changed,
                        reply,
                    } => {
                        let effects = removed
                            .into_iter()
                            .map(PeerReconcileEffect::Removed)
                            .chain(added.into_iter().map(|peer| {
                                PeerReconcileEffect::Added(rustbgpd_api::peer_types::PeerKey::new(
                                    peer.address,
                                    peer.interface,
                                    None,
                                ))
                            }))
                            .chain(changed.into_iter().map(|peer| {
                                PeerReconcileEffect::Replaced(
                                    rustbgpd_api::peer_types::PeerKey::new(
                                        peer.address,
                                        peer.interface,
                                        None,
                                    ),
                                )
                            }))
                            .collect();
                        let _ = reply.send(PeerReconcileOutcome {
                            effects,
                            ..PeerReconcileOutcome::default()
                        });
                    }
                    PeerManagerCommand::SyncExplainConfig { reply, .. } => {
                        let _ = reply.send(());
                    }
                    _ => {}
                }
            }
        });
        let (internal_tx, generation) = spawn_generation_mock(vec![reply], Some(tags.clone()));
        let outcome = reload_config_recorded_with_internal(
            path.to_str().unwrap(),
            &current,
            live_grpc_tcp.as_ref(),
            live_grpc_uds.as_ref(),
            &peer_mgr_tx,
            Some(&internal_tx),
            None,
            None,
            trace,
            None,
        )
        .await;
        drop(peer_mgr_tx);
        drop(internal_tx);
        mock.await.unwrap();
        let calls = generation.await.unwrap();
        std::fs::remove_file(&path).ok();
        let tags = tags.lock().unwrap().clone();
        (outcome, tags, calls)
    }

    async fn drive_scoped_reload(
        initial: &str,
        desired: &str,
        with_listener: bool,
    ) -> (SighupReloadOutcome, Vec<String>, Vec<GenerationCall>) {
        let current = load_config_from_toml("scoped-prior", initial);
        let desired = load_config_from_toml("scoped-desired", desired);
        let (peer_tx, mut peer_rx) = mpsc::channel(8);
        let peer_task = tokio::spawn(async move {
            let mut tags = Vec::new();
            while let Some(command) = peer_rx.recv().await {
                tags.push(cmd_tag(&command));
                match command {
                    PeerManagerCommand::HotUpdatePeer { config, reply } => {
                        assert_eq!(
                            config.scope_id, None,
                            "comparison scope cannot leave hot projection"
                        );
                        let _ = reply.send(OwnedHotUpdatePeerOutcome::Success {
                            stop_pending: false,
                        });
                    }
                    PeerManagerCommand::ReconcilePeers {
                        added,
                        removed,
                        changed,
                        reply,
                    } => {
                        assert!(added.is_empty() && removed.is_empty());
                        let effects = changed
                            .into_iter()
                            .map(|config| {
                                PeerReconcileEffect::Replaced(
                                    rustbgpd_api::peer_types::PeerKey::new(
                                        config.address,
                                        config.interface,
                                        None,
                                    ),
                                )
                            })
                            .collect();
                        let _ = reply.send(rustbgpd_api::peer_types::PeerReconcileOutcome {
                            effects,
                            ..Default::default()
                        });
                    }
                    PeerManagerCommand::OwnedCatalogMutation { reply, .. }
                    | PeerManagerCommand::SequentialSetPeerGroup { reply, .. } => {
                        let _ = reply.send(OwnedCatalogMutationOutcome::Success);
                    }
                    PeerManagerCommand::SyncExplainConfig { reply, .. } => {
                        let _ = reply.send(());
                    }
                    PeerManagerCommand::BounceDynamicRangePeers { ranges, reply, .. } => {
                        assert!(ranges.is_empty(), "a reload resets no member");
                        let _ = reply
                            .send(rustbgpd_api::peer_types::DynamicPeerBounceOutcome::default());
                    }
                    other => panic!("unexpected scoped reload command: {}", cmd_tag(&other)),
                }
            }
            tags
        });
        let (internal_tx, generation) = spawn_generation_mock(Vec::new(), None);
        let (accept_tx, _accept_rx) = mpsc::channel(1);
        let listener =
            rustbgpd_transport::BgpListener::bind("127.0.0.1:0".parse().unwrap(), accept_tx)
                .await
                .unwrap();
        let handle = listener.tcp_ao_rotation_handle();
        let listener_task = tokio::spawn(listener.run());
        let outcome = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            reload_config_with_tcp_ao(
                SighupReloadPlan {
                    running_cluster_id: None,
                    baseline_runtime: current,
                    desired: AcceptedConfigSnapshot::from_config_for_test(desired),
                    honor_redrive: HonorRedrive::default(),
                },
                None,
                None,
                &peer_tx,
                Some(&internal_tx),
                None,
                None,
                None,
                with_listener.then_some(&handle),
                None,
            ),
        )
        .await;
        drop(internal_tx);
        drop(peer_tx);
        let calls = generation.await.unwrap();
        listener_task.abort();
        let _ = listener_task.await;
        let tags = peer_task.await.unwrap();
        (
            outcome.expect("reload must not wait for an unexpected mutation"),
            tags,
            calls,
        )
    }

    /// A sequential SIGHUP that adds a `[[dynamic_neighbors]]` range running
    /// BFD asks the peer manager to open its socket family before its first
    /// effect: a family that cannot open rejects the reload with no effect,
    /// and an unacknowledged opening fences it. A range without BFD asks
    /// nothing.
    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "one fixture drives the rejected, fenced, lost, applied and no-BFD outcomes"
    )]
    async fn adding_a_bfd_range_opens_its_socket_family_before_any_effect() {
        use crate::peer_manager::DynamicBfdSocketOutcome;
        let initial = format!(
            "{}\n[[bfd_profiles]]\nname = \"fast\"\n\n[peer_groups.fabric]\nhold_time = 90\n",
            baseline_toml()
        );
        let range = "\n[[dynamic_neighbors]]\nprefix = \"10.9.0.0/24\"\npeer_group = \"fabric\"\n";
        let current = load_config_from_toml("bfd-range-prior", &initial);
        let with_bfd = load_config_from_toml(
            "bfd-range-desired",
            &format!("{initial}{range}bfd = {{ profile = \"fast\" }}\n"),
        );
        let without_bfd =
            load_config_from_toml("plain-range-desired", &format!("{initial}{range}"));
        let run = |desired: Config, reply: Option<DynamicBfdSocketOutcome>| {
            let current = current.clone();
            async move {
                let (peer_tx, mut peer_rx) = mpsc::channel::<PeerManagerCommand>(8);
                let peer_task = tokio::spawn(async move {
                    let mut tags = Vec::new();
                    while let Some(command) = peer_rx.recv().await {
                        tags.push(cmd_tag(&command));
                    }
                    tags
                });
                let (internal_tx, mut internal_rx) = mpsc::channel::<InternalCommand>(8);
                let internal_task = tokio::spawn(async move {
                    let mut asked = 0;
                    let mut reply = reply;
                    while let Some(command) = internal_rx.recv().await {
                        if let InternalCommand::OpenDynamicBfdSockets { reply: tx, .. } = command {
                            asked += 1;
                            if let Some(outcome) = reply.take() {
                                let _ = tx.send(outcome);
                            }
                        }
                    }
                    asked
                });
                let outcome = tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    reload_config_with_tcp_ao(
                        SighupReloadPlan {
                            running_cluster_id: None,
                            baseline_runtime: current,
                            desired: AcceptedConfigSnapshot::from_config_for_test(desired),
                            honor_redrive: HonorRedrive::default(),
                        },
                        None,
                        None,
                        &peer_tx,
                        Some(&internal_tx),
                        None,
                        None,
                        None,
                        None,
                        None,
                    ),
                )
                .await
                .expect("the reload settles");
                drop((peer_tx, internal_tx));
                (
                    outcome,
                    internal_task.await.unwrap(),
                    peer_task.await.unwrap(),
                )
            }
        };

        let (outcome, asked, effects) = run(
            with_bfd.clone(),
            Some(DynamicBfdSocketOutcome::Rejected("address in use".into())),
        )
        .await;
        assert!(
            matches!(outcome, SighupReloadOutcome::CleanNoEffect(_)),
            "{outcome:?}"
        );
        assert_eq!((asked, effects.len()), (1, 0), "{effects:?}");

        let (outcome, _, _) = run(
            with_bfd.clone(),
            Some(DynamicBfdSocketOutcome::Ambiguous("lost".into())),
        )
        .await;
        assert!(
            matches!(outcome, SighupReloadOutcome::RecoveryFenced { .. }),
            "{outcome:?}"
        );
        let (outcome, _, _) = run(with_bfd.clone(), None).await;
        assert!(
            matches!(
                outcome,
                SighupReloadOutcome::RecoveryFenced {
                    reason: RuntimeConfigFenceReason::AcknowledgementLost,
                    ..
                }
            ),
            "{outcome:?}"
        );

        // Mutation-red: without the preflight the add proceeds unasked.
        let (outcome, asked, _) = run(with_bfd, Some(DynamicBfdSocketOutcome::Ready)).await;
        assert!(
            matches!(outcome, SighupReloadOutcome::Acknowledged(_)),
            "{outcome:?}"
        );
        assert_eq!(asked, 1);
        let (outcome, asked, _) = run(without_bfd, None).await;
        assert!(
            matches!(outcome, SighupReloadOutcome::Acknowledged(_)),
            "{outcome:?}"
        );
        assert_eq!(asked, 0, "a range without BFD needs no socket");
    }

    fn accepted_missing_interface_toml() -> String {
        // Model a previously accepted interface without changing host networking.
        assert!(nix::net::if_::if_nametoindex("rbgp-missing").is_err());
        format!(
            "{}\n[[bfd_profiles]]\nname = \"fast\"\n\n[[neighbors]]\naddress = \"fe80::5\"\ninterface = \"rbgp-missing\"\nremote_asn = 65005\nbfd = {{ profile = \"fast\" }}\n",
            baseline_toml()
        )
    }

    #[tokio::test]
    async fn reload_unrelated_policy_retains_accepted_peer_on_missing_interface() {
        let initial = accepted_missing_interface_toml();
        let desired =
            format!("{initial}\n[policy.definitions.unrelated]\ndefault_action = \"permit\"\n");
        for with_listener in [false, true] {
            let (outcome, tags, calls) =
                drive_scoped_reload(&initial, &desired, with_listener).await;
            assert!(
                matches!(&outcome, SighupReloadOutcome::Acknowledged(_)),
                "unrelated policy must reach generation application despite the missing accepted interface; outcome={outcome:?}, tags={tags:?}, generation_calls={}",
                calls.len()
            );
            assert!(tags.is_empty(), "no sequential peer mutations");
            assert_eq!(calls.len(), 1);
            assert!(
                calls[0].actions.is_empty(),
                "accepted session stays untouched"
            );
            assert!(
                calls[0]
                    .candidate
                    .policy
                    .definitions
                    .contains_key("unrelated")
            );
        }
    }

    #[tokio::test]
    async fn reload_sequential_auth_and_hot_edit_preserve_missing_interface() {
        let initial = accepted_missing_interface_toml();
        let desired = initial
            .replace(
                "hold_time = 90",
                "hold_time = 90\nmd5_password = \"new-secret\"",
            )
            .replace(
                "remote_asn = 65005",
                "remote_asn = 65005\ndescription = \"new description\"",
            );
        for with_listener in [false, true] {
            let (outcome, tags, calls) =
                drive_scoped_reload(&initial, &desired, with_listener).await;
            let accepted =
                outcome.expect("auth and hot edit must apply despite unrelated missing interface");
            assert!(calls.is_empty(), "auth compound remains sequential");
            assert_eq!(
                accepted
                    .neighbors
                    .iter()
                    .find(|neighbor| neighbor.address == "fe80::5")
                    .unwrap()
                    .description
                    .as_deref(),
                Some("new description")
            );
            assert!(
                tags.iter().any(|tag| tag.starts_with("HotUpdatePeer")),
                "{tags:?}"
            );
            assert!(
                tags.iter().any(|tag| tag.starts_with("ReconcilePeers")),
                "{tags:?}"
            );
        }
    }

    /// The reload is complete, and its record names the disabled neighbor
    /// whose session has not stopped yet and the member left running.
    #[tokio::test]
    async fn complete_generation_record_names_a_stop_in_line() {
        let initial = load_config_from_toml("stop-pending-prior", baseline_toml());
        let path = unique_temp_path("stop-pending");
        let down = baseline_toml().replace("hold_time = 90", "hold_time = 90\nadmin_down = true");
        std::fs::write(&path, down).unwrap();
        let (peer_mgr_tx, _peer_mgr_rx) = mpsc::channel(8);
        let (internal_tx, generation) =
            spawn_generation_mock(vec![GenerationReply::AppliedStopsPending], None);
        let trace: SighupReloadTraceHandle = Arc::default();
        let authority = reload_config_recorded_with_internal(
            path.to_str().unwrap(),
            &initial,
            initial.global.telemetry.grpc_tcp.as_ref(),
            initial.global.telemetry.grpc_uds.as_ref(),
            &peer_mgr_tx,
            Some(&internal_tx),
            None,
            None,
            Some(Arc::clone(&trace)),
            None,
        )
        .await
        .expect("the reload is applied");
        drop(internal_tx);
        generation.await.unwrap();
        let record = crate::last_sighup_record(
            std::time::SystemTime::now(),
            &Ok(Ok(authority)),
            &trace.lock().unwrap(),
        );
        assert_eq!(record.outcome, "complete");
        let unapplied: Vec<_> = record
            .unapplied
            .iter()
            .map(|effect| (effect.bucket.as_str(), effect.target.as_str()))
            .collect();
        let left = "10.0.0.9 (policy and session settings)";
        let want = [
            ("neighbors.left_running", left),
            ("neighbors.stop", "10.0.0.2"),
        ];
        assert_eq!(unapplied, want);
        std::fs::remove_file(path).unwrap();
    }

    /// A rebuild that halts leaves exactly the settled neighbors in the
    /// partial snapshot, and settling one more neighbor costs the same with
    /// any number of them.
    #[tokio::test]
    async fn halted_rebuild_settles_each_neighbor_with_constant_work() {
        use std::fmt::Write as _;
        let config = |rows: &[(usize, &str)]| {
            let mut toml = "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\n\
                 listen_port = 179\n[global.telemetry]\nprometheus_addr = \"127.0.0.1:9179\"\n\
                 log_format = \"json\"\n"
                .to_string();
            for (row, secret) in rows {
                write!(
                    toml,
                    "[[neighbors]]\naddress = \"10.0.1.{row}\"\nremote_asn = 65002\n\
                     md5_password = \"{secret}\"\n"
                )
                .unwrap();
            }
            load_config_from_toml("halted-rebuild", &toml)
        };
        let mut work = Vec::new();
        for count in [8, 16, 32] {
            // The first neighbor is removed, the second fails, the third loses
            // its old session only, and one more is added.
            let old: Vec<_> = (1..=count).map(|row| (row, "old")).collect();
            let new: Vec<_> = (2..=count + 1).map(|row| (row, "new")).collect();
            let key = |row| {
                rustbgpd_api::peer_types::PeerKey::new(
                    format!("10.0.1.{row}").parse().unwrap(),
                    None,
                    None,
                )
            };
            let effects = std::iter::once(PeerReconcileEffect::Removed(key(1)))
                .chain([PeerReconcileEffect::RemovedForFailedReplacement(key(3))])
                .chain((4..=count).map(|row| PeerReconcileEffect::Replaced(key(row))))
                .chain([PeerReconcileEffect::Added(key(count + 1))])
                .collect();
            let failure = rustbgpd_api::peer_types::ReconcileFailure {
                kind: rustbgpd_api::peer_types::ReconcileFailureKind::ChangeRemove,
                peer: key(2),
                error: "injected".into(),
            };
            let (peer_mgr_tx, mut peer_mgr_rx) = mpsc::channel(8);
            let actor = tokio::spawn(async move {
                let command = peer_mgr_rx.recv().await.unwrap();
                let PeerManagerCommand::ReconcilePeers { reply, .. } = command else {
                    panic!("unexpected {}", cmd_tag(&command));
                };
                let outcome = rustbgpd_api::peer_types::PeerReconcileOutcome {
                    effects,
                    failures: vec![failure],
                    ..Default::default()
                };
                reply.send(outcome).unwrap();
            });
            NEIGHBOR_KEYS_PARSED.set(0);
            let outcome = reload_config_with_tcp_ao_recorded(
                SighupReloadPlan {
                    running_cluster_id: None,
                    baseline_runtime: config(&old),
                    desired: AcceptedConfigSnapshot::from_config_for_test(config(&new)),
                    honor_redrive: HonorRedrive::default(),
                },
                None,
                None,
                &peer_mgr_tx,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
            )
            .await;
            work.push(NEIGHBOR_KEYS_PARSED.get());
            actor.await.unwrap();
            let SighupReloadOutcome::Acknowledged(authority) = outcome else {
                panic!("a halted rebuild yields partial authority: {outcome:?}");
            };
            assert!(matches!(
                authority.completion,
                SighupCompletion::KnownPartial { .. }
            ));
            let settled: Vec<_> = authority
                .runtime
                .neighbors
                .iter()
                .map(|n| (n.address.clone(), n.md5_password.clone().unwrap()))
                .collect();
            let expected: Vec<_> = std::iter::once((2, "old"))
                .chain((4..=count + 1).map(|row| (row, "new")))
                .map(|(row, secret)| (format!("10.0.1.{row}"), secret.to_string()))
                .collect();
            assert_eq!(settled, expected);
        }
        assert_eq!(work[2] - work[1], 2 * (work[1] - work[0]), "{work:?}");
    }

    #[tokio::test]
    async fn scoped_hot_updates_keep_distinct_receipt_identities() {
        let scoped = |address: &str, interface: &str, description: &str| {
            format!(
                "\n[[neighbors]]\naddress = \"{address}\"\ninterface = \"{interface}\"\nremote_asn = 65002\ndescription = \"{description}\"\n"
            )
        };
        let initial_toml = format!(
            "{}{}{}",
            baseline_toml(),
            scoped("fe80::2", "rbgp-scoped-a", "old"),
            scoped("fe80::3", "rbgp-scoped-b", "old")
        );
        let desired_toml = format!(
            "{}{}{}",
            baseline_toml().replace(
                "hold_time = 90",
                "hold_time = 90\nmd5_password = \"new-secret\""
            ),
            scoped("fe80::2", "rbgp-scoped-a", "new"),
            scoped("fe80::3", "rbgp-scoped-b", "new")
        );
        let initial = load_config_from_toml("scoped-receipt-prior", &initial_toml);
        let desired = load_config_from_toml("scoped-receipt-desired", &desired_toml);
        let (peer_mgr_tx, mut peer_mgr_rx) = mpsc::channel(8);
        let actor = tokio::spawn(async move {
            let mut seen = Vec::new();
            while let Some(command) = peer_mgr_rx.recv().await {
                let PeerManagerCommand::HotUpdatePeer { config, reply } = command else {
                    panic!("hot updates must stop before auth reconcile");
                };
                seen.push(config.interface.clone());
                let outcome = if seen.len() == 1 {
                    OwnedHotUpdatePeerOutcome::Success { stop_pending: true }
                } else {
                    OwnedHotUpdatePeerOutcome::RejectedNoEffect(
                        rustbgpd_api::peer_types::PeerLifecycleError::Internal(
                            "injected second peer rejection".to_string(),
                        ),
                    )
                };
                reply.send(outcome).unwrap();
            }
            seen
        });
        let trace: SighupReloadTraceHandle = Arc::new(Mutex::new(SighupReloadTrace::default()));
        let outcome = reload_config_with_tcp_ao_recorded(
            SighupReloadPlan {
                running_cluster_id: None,
                baseline_runtime: initial,
                desired: AcceptedConfigSnapshot::from_config_for_test(desired),
                honor_redrive: HonorRedrive::default(),
            },
            None,
            None,
            &peer_mgr_tx,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(Arc::clone(&trace)),
        )
        .await;
        drop(peer_mgr_tx);
        let seen = actor.await.unwrap();
        assert_eq!(seen.len(), 2);
        let SighupReloadOutcome::Acknowledged(authority) = outcome else {
            panic!("first accepted hot update should yield partial authority: {outcome:?}");
        };
        let SighupCompletion::KnownPartial { failures } = &authority.completion else {
            panic!("expected one rejected hot update");
        };
        let trace = trace.lock().unwrap();
        let mut owed = trace.planned.difference(&trace.applied);
        let stop = owed.find(|effect| effect.bucket == "neighbors.stop");
        assert!(stop.is_some_and(|stop| stop.target.ends_with(seen[0].as_deref().unwrap())));
        let planned: Vec<_> = trace
            .planned
            .iter()
            .filter(|effect| effect.bucket == "neighbors.hot_update")
            .map(|effect| effect.target.as_str())
            .collect();
        let applied: Vec<_> = trace
            .applied
            .iter()
            .filter(|effect| effect.bucket == "neighbors.hot_update")
            .map(|effect| effect.target.as_str())
            .collect();
        assert_eq!(planned, ["fe80::2%rbgp-scoped-a", "fe80::3%rbgp-scoped-b"]);
        assert_eq!(applied.len(), 1);
        assert!(applied[0].ends_with(seen[0].as_deref().unwrap()));
        let unapplied: Vec<_> = planned
            .iter()
            .copied()
            .filter(|target| !applied.contains(target))
            .collect();
        assert_eq!(unapplied.len(), 1);
        assert_eq!(failures[0].target, unapplied[0]);
    }

    #[tokio::test]
    async fn reload_missing_interface_replacement_rejects_before_any_route_effect() {
        let initial = accepted_missing_interface_toml();
        for with_listener in [false, true] {
            for auth_change in [false, true] {
                // The valid earlier peer edit must not apply before a later
                // replacement fails. Auth edits select the sequential route.
                let desired = initial
                    .replace(
                        "hold_time = 90",
                        if auth_change {
                            "hold_time = 45\nmd5_password = \"new-secret\""
                        } else {
                            "hold_time = 45"
                        },
                    )
                    .replace("remote_asn = 65005", "remote_asn = 65015");
                let (outcome, tags, calls) =
                    drive_scoped_reload(&initial, &desired, with_listener).await;
                let SighupReloadOutcome::CleanNoEffect(SighupReloadError::Failed(failure)) =
                    outcome
                else {
                    panic!("unresolved replacement must be rejected before effects");
                };
                assert_eq!(
                    failure.bucket,
                    if auth_change {
                        "neighbors.preflight"
                    } else {
                        "generation.plan"
                    }
                );
                assert!(failure.error.to_string().contains("rbgp-missing"));
                assert!(tags.is_empty(), "no earlier peer/auth mutation: {tags:?}");
                assert!(calls.is_empty(), "no generation dispatch");
            }
        }
    }

    async fn assert_same_settings_retain_missing_interface(group_edit: bool) {
        let initial = accepted_missing_interface_toml()
            .replace(
                "[[bfd_profiles]]",
                if group_edit {
                    "[peer_groups.edge]\n\n[[bfd_profiles]]"
                } else {
                    "[peer_groups.edge]\nhold_time = 90\n\n[[bfd_profiles]]"
                },
            )
            .replace(
                "remote_asn = 65005",
                if group_edit {
                    "remote_asn = 65005\npeer_group = \"edge\"\nhold_time = 90"
                } else {
                    "remote_asn = 65005\npeer_group = \"edge\""
                },
            );
        // Only the first (IPv4) member changes authentication. The missing
        // member's effective hold time stays 90, so it needs no fresh scope.
        let desired = initial.replacen(
            "hold_time = 90",
            "hold_time = 90\nmd5_password = \"new-secret\"",
            1,
        );
        let desired = if group_edit {
            desired.replace(
                "[peer_groups.edge]\n",
                "[peer_groups.edge]\nhold_time = 90\n",
            )
        } else {
            desired.replace(
                "peer_group = \"edge\"",
                "peer_group = \"edge\"\nhold_time = 90",
            )
        };
        let current_config = load_config_from_toml("raw-equal-prior", &initial);
        let desired_config = load_config_from_toml("raw-equal-desired", &desired);
        let actions = config::plan_reload_peer_actions(&current_config, &desired_config).unwrap();
        assert!(
            actions
                .iter()
                .all(|action| action.key.address != "fe80::5".parse::<IpAddr>().unwrap()),
            "effective generation planning deliberately has no action for this member"
        );
        for with_listener in [true, false] {
            let (outcome, tags, calls) =
                drive_scoped_reload(&initial, &desired, with_listener).await;
            let accepted = outcome.expect("the missing interface is not rebuilt");
            let member = accepted
                .neighbors
                .iter()
                .find(|n| n.address == "fe80::5")
                .unwrap();
            assert_eq!(member.hold_time, Some(90));
            assert_eq!(accepted.peer_groups["edge"].hold_time, Some(90));
            assert!(
                tags.iter().any(|tag| tag == "ReconcilePeers(+0,-0,~1)"),
                "{tags:?}"
            );
            assert!(calls.is_empty());
        }
    }

    #[tokio::test]
    async fn reload_sequential_explicit_member_default_retains_missing_interface() {
        assert_same_settings_retain_missing_interface(false).await;
    }

    #[tokio::test]
    async fn reload_sequential_overridden_group_edit_retains_missing_interface() {
        assert_same_settings_retain_missing_interface(true).await;
    }

    #[tokio::test]
    async fn reload_new_or_changed_interface_rejects_before_any_effect() {
        let initial = accepted_missing_interface_toml();
        for with_listener in [false, true] {
            for desired in [
                format!(
                    "{initial}\n[[neighbors]]\naddress = \"fe80::6\"\ninterface = \"rbgp-missing\"\nremote_asn = 65006\n"
                ),
                initial.replace("rbgp-missing", "rbgp-missing2"),
            ] {
                let (outcome, tags, calls) =
                    drive_scoped_reload(&initial, &desired, with_listener).await;
                assert!(matches!(outcome, SighupReloadOutcome::CleanNoEffect(_)));
                assert_eq!(tags.len(), 0);
                assert!(calls.is_empty());
            }
        }
    }

    /// A generation-class candidate combined with a family the generation
    /// executor cannot compensate is rejected before any credential,
    /// session, or catalog effect: no peer-manager command, no generation
    /// command, and the candidate file stays for the operator.
    #[tokio::test]
    async fn reload_rejects_unsupported_compound_candidates_before_any_effect() {
        let member_edit = baseline_toml().replace("hold_time = 90", "hold_time = 45");
        for (family, extra, reason) in [
            (
                "dynamic ranges",
                "\n[peer_groups.ranges]\nhold_time = 30\n[[dynamic_neighbors]]\nprefix = \"192.0.2.0/24\"\npeer_group = \"ranges\"\nremote_asn = 65100\n",
                "[[dynamic_neighbors]]",
            ),
            (
                "honor knobs",
                "\n[global]\nhonor_graceful_shutdown = false\n",
                "honor_graceful_shutdown",
            ),
            (
                "evpn runtime",
                "\n[[evpn_instances]]\nvni = 100\nrd = \"65000:100\"\nroute_targets = [\"65000:100\"]\nlocal_vtep_ip = \"10.0.0.1\"\n",
                "EVPN runtime tables",
            ),
        ] {
            let (initial, candidate) = if family == "evpn runtime" {
                let initial = format!(
                    "{}\n[[evpn_instances]]\nvni = 200\nrd = \"65000:200\"\n\
                     route_targets = [\"65000:200\"]\nlocal_vtep_ip = \"10.0.0.1\"\n",
                    baseline_toml()
                );
                let candidate = format!(
                    "{}\n[[evpn_instances]]\nvni = 100\nrd = \"65000:100\"\n\
                     route_targets = [\"65000:100\"]\nlocal_vtep_ip = \"10.0.0.1\"\n",
                    initial.replace("hold_time = 90", "hold_time = 45")
                );
                (initial, candidate)
            } else if family == "honor knobs" {
                let candidate = member_edit
                    .replace("asn = 65001", "asn = 65001\nhonor_graceful_shutdown = true");
                (baseline_toml().to_string(), candidate)
            } else {
                (baseline_toml().to_string(), format!("{member_edit}{extra}"))
            };
            let (outcome, tags, calls) =
                drive_generation(&initial, &candidate, GenerationReply::Applied).await;
            let SighupReloadOutcome::CleanNoEffect(SighupReloadError::Failed(failure)) = &outcome
            else {
                panic!("{family}: expected a clean preflight rejection");
            };
            assert_eq!(failure.bucket, "reload.preflight", "{family}");
            assert!(
                failure.error.to_string().contains(reason),
                "{family}: {}",
                failure.error
            );
            assert!(
                tags.is_empty(),
                "{family}: no command may reach any actor: {tags:?}"
            );
            assert!(calls.is_empty(), "{family}");
        }
    }

    #[tokio::test]
    async fn rejected_compound_reload_builds_redacted_api_receipt() {
        let path = unique_temp_path("reload-rejected-receipt");
        let initial = format!(
            "{}\n[[rpki.cache_servers]]\naddress = \"127.0.0.1:3323\"\nmd5_password = \"old-secret\"\n\
             [[rpki.cache_servers]]\naddress = \"127.0.0.2:3323\"\nmd5_password = \"old-secret\"\n",
            baseline_toml()
        );
        write_tier_test_config(&path, &initial);
        let current = load_tier_test_config(&path);
        let candidate = format!(
            "{}\n[peer_groups.ranges]\nhold_time = 30\n[[dynamic_neighbors]]\nprefix = \"192.0.2.0/24\"\npeer_group = \"ranges\"\nremote_asn = 65100\n",
            initial
                .replace("old-secret", "new-secret")
                .replace("hold_time = 90", "hold_time = 45")
                .replace("listen_port = 179", "listen_port = 180")
        );
        write_tier_test_config(&path, &candidate);
        let (peer_mgr_tx, mut peer_mgr_rx) = mpsc::channel(1);
        let trace: SighupReloadTraceHandle = Arc::new(Mutex::new(SighupReloadTrace::default()));
        let outcome = reload_config_recorded(
            path.to_str().unwrap(),
            &current,
            current.global.telemetry.grpc_tcp.as_ref(),
            current.global.telemetry.grpc_uds.as_ref(),
            &peer_mgr_tx,
            None,
            None,
            Some(Arc::clone(&trace)),
        )
        .await;
        let SighupReloadOutcome::CleanNoEffect(error) = outcome else {
            panic!("compound candidate must reject before any effect");
        };
        assert!(peer_mgr_rx.try_recv().is_err());
        let record = crate::last_sighup_record(
            std::time::SystemTime::now(),
            &Ok(Err(error)),
            &trace.lock().unwrap(),
        );
        assert_eq!(record.outcome, "rejected_no_effect");
        assert_eq!(record.route, "");
        assert_eq!(record.reason_code, "unsupported_compound");
        assert_eq!(record.failure_bucket, "reload.preflight");
        assert_eq!(record.failure_target, "[[dynamic_neighbors]]");
        assert_eq!(
            record.pending_restart_required_fields,
            [
                "[global].listen_port",
                "[rpki].cache_servers[].md5_password"
            ]
        );
        assert_eq!(record.applied_total, 0);
        assert_eq!(record.unapplied_total, 0);
        let state: crate::LastSighupReloadState = Arc::new(Mutex::new(None));
        crate::publish_last_sighup(&state, record.clone());
        assert_eq!(read_last_sighup_via_rpc(&state).await.unwrap(), record);

        write_tier_test_config(&path, &initial);
        let noop_trace: SighupReloadTraceHandle =
            Arc::new(Mutex::new(SighupReloadTrace::default()));
        let noop = reload_config_recorded(
            path.to_str().unwrap(),
            &current,
            current.global.telemetry.grpc_tcp.as_ref(),
            current.global.telemetry.grpc_uds.as_ref(),
            &peer_mgr_tx,
            None,
            None,
            Some(Arc::clone(&noop_trace)),
        )
        .await
        .expect("unchanged candidate should settle without effect");
        let noop_record = crate::last_sighup_record(
            std::time::SystemTime::now(),
            &Ok(Ok(noop)),
            &noop_trace.lock().unwrap(),
        );
        crate::publish_last_sighup(&state, noop_record.clone());
        let published = read_last_sighup_via_rpc(&state).await.unwrap();
        assert_eq!(published, noop_record);
        assert_eq!(published.outcome, "complete");
        assert_eq!(
            published.pending_restart_required_fields,
            Vec::<String>::new()
        );
        assert_eq!(published.applied_total, 0);
        assert_eq!(published.unapplied_total, 0);
        std::fs::remove_file(path).unwrap();
    }

    /// Table order means nothing, so a reload must take the route that the
    /// config diff announces: a neighbor edit beside reordered rows is still
    /// one generation, and rows that only moved reach no actor.
    #[tokio::test]
    async fn reload_of_reordered_tables_takes_the_announced_route() {
        const FIB: [&str; 2] = [
            "[[fib_tables]]\nname = \"edge\"\ntable_id = 100\nmetric = 200\n",
            "[[fib_tables]]\nname = \"core\"\ntable_id = 101\nmetric = 200\n",
        ];
        const INSTANCES: [&str; 2] = [
            "[[evpn_instances]]\nvni = 100\nrd = \"65000:100\"\nroute_targets = [\"65000:100\"]\nlocal_vtep_ip = \"10.0.0.1\"\n",
            "[[evpn_instances]]\nvni = 200\nrd = \"65000:200\"\nroute_targets = [\"65000:200\"]\nlocal_vtep_ip = \"10.0.0.1\"\n",
        ];
        const VRFS: [&str; 2] = [
            "[[evpn_ip_vrfs]]\nname = \"blue\"\nvni = 5000\nrd = \"65000:5000\"\nroute_targets = [\"65000:5000\"]\nlocal_vtep_ip = \"10.0.0.1\"\nrouter_mac = \"02:00:00:00:00:01\"\nvrf_device = \"vrf-blue\"\nl3vxlan_device = \"vni5000\"\ntable_id = 5000\n",
            "[[evpn_ip_vrfs]]\nname = \"red\"\nvni = 5001\nrd = \"65000:5001\"\nroute_targets = [\"65000:5001\"]\nlocal_vtep_ip = \"10.0.0.1\"\nrouter_mac = \"02:00:00:00:00:01\"\nvrf_device = \"vrf-red\"\nl3vxlan_device = \"vni5001\"\ntable_id = 5001\n",
        ];
        let base = baseline_toml();
        let edited = base.replace("hold_time = 90", "hold_time = 45");
        for (tables, [first, second]) in [
            ("fib", FIB),
            ("evpn instances", INSTANCES),
            ("ip vrfs", VRFS),
        ] {
            for (neighbor_edit, actors) in [(true, true), (false, true), (false, false)] {
                let case = format!("{tables}, neighbor edit {neighbor_edit}, actors {actors}");
                let path = unique_temp_path("reload-reordered-tables");
                std::fs::write(&path, format!("{base}\n{first}\n{second}")).unwrap();
                let initial = load_tier_test_config(&path);
                let next = if neighbor_edit { &edited } else { base };
                std::fs::write(&path, format!("{next}\n{second}\n{first}")).unwrap();
                let announced =
                    config::diff_config(&initial, &load_tier_test_config(&path)).sighup_route;

                let (peer_mgr_tx, mut peer_mgr_rx) = mpsc::channel(8);
                let (internal_tx, generation) = spawn_generation_mock(Vec::new(), None);
                let (fib_tx, mut fib_rx) = mpsc::channel(8);
                // A converge call would fence the reload.
                let (evpn, _coordinator) = evpn_reload_apply(
                    &initial,
                    Err(
                        crate::evpn_runtime_converger::DaemonEvpnRuntimeConvergeError::KnownDivergence(
                            rustbgpd_evpn::EvpnRuntimeConvergeError::new("tables only moved"),
                        ),
                    ),
                );
                let trace: SighupReloadTraceHandle =
                    Arc::new(Mutex::new(SighupReloadTrace::default()));
                let outcome = reload_config_recorded_with_internal(
                    path.to_str().unwrap(),
                    &initial,
                    initial.global.telemetry.grpc_tcp.as_ref(),
                    initial.global.telemetry.grpc_uds.as_ref(),
                    &peer_mgr_tx,
                    Some(&internal_tx),
                    actors.then_some(&fib_tx),
                    actors.then_some(&evpn),
                    Some(Arc::clone(&trace)),
                    initial.cluster_id(),
                )
                .await;
                drop((peer_mgr_tx, internal_tx, fib_tx));
                std::fs::remove_file(&path).unwrap();

                match &outcome {
                    SighupReloadOutcome::CleanNoEffect(error) => {
                        panic!("{case}: announced {announced:?}, but the reload refused: {error}")
                    }
                    SighupReloadOutcome::Acknowledged(settled) => assert!(
                        matches!(settled.completion, SighupCompletion::Complete),
                        "{case}"
                    ),
                    SighupReloadOutcome::RecoveryFenced { .. } => {
                        panic!("{case}: the reload fenced")
                    }
                }
                let calls = generation.await.unwrap();
                assert_eq!(calls.len(), usize::from(neighbor_edit), "{case}");
                assert_eq!(
                    announced == config::SighupReloadRoute::Generation,
                    neighbor_edit,
                    "{case}: {announced:?}"
                );
                assert!(peer_mgr_rx.recv().await.is_none(), "{case}");
                assert!(fib_rx.recv().await.is_none(), "{case}");
                let trace = trace.lock().unwrap();
                assert!(trace.pending_restart_required_fields.is_empty(), "{case}");
                if !neighbor_edit {
                    assert!(trace.planned.is_empty(), "{case}");
                    assert!(trace.applied.is_empty(), "{case}");
                }
            }
        }
    }

    #[tokio::test]
    async fn reload_rejects_fib_table_and_peer_group_compound_before_any_effect() {
        let initial_toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[peer_groups.fabric]
hold_time = 90

[[fib_tables]]
name = "edge"
table_id = 100
metric = 200
allowed_peer_groups = ["fabric"]
"#;
        let next_toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[fib_tables]]
name = "edge"
table_id = 100
metric = 200
"#;
        let path = unique_temp_path("reload-fib-pg-compound");
        std::fs::write(&path, initial_toml).unwrap();
        let initial = load_tier_test_config(&path);
        let tcp = initial.global.telemetry.grpc_tcp.clone();
        let uds = initial.global.telemetry.grpc_uds.clone();
        write_tier_test_config(&path, next_toml);

        let (peer_mgr_tx, mut peer_mgr_rx) = mpsc::channel::<PeerManagerCommand>(8);
        let peer_mgr = tokio::spawn(async move {
            let mut tags = Vec::new();
            while let Some(cmd) = peer_mgr_rx.recv().await {
                tags.push(cmd_tag(&cmd));
            }
            tags
        });
        let (fib_tx, mut fib_rx) = mpsc::channel(8);
        let (internal_tx, generation) = spawn_generation_mock(Vec::new(), None);
        let outcome = reload_config_generation(
            path.to_str().unwrap(),
            &initial,
            tcp.as_ref(),
            uds.as_ref(),
            &peer_mgr_tx,
            &internal_tx,
            None,
            Some(&fib_tx),
        )
        .await;
        drop(peer_mgr_tx);
        drop(internal_tx);
        drop(fib_tx);
        let SighupReloadOutcome::CleanNoEffect(SighupReloadError::Failed(failure)) = &outcome
        else {
            panic!("expected a clean preflight rejection");
        };
        assert_eq!(failure.bucket, "reload.preflight");
        assert!(
            failure.error.to_string().contains("[[fib_tables]]"),
            "{}",
            failure.error
        );
        assert_eq!(peer_mgr.await.unwrap().len(), 0);
        assert!(generation.await.unwrap().is_empty());
        assert!(
            fib_rx.recv().await.is_none(),
            "the FIB actor must see nothing"
        );
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            tier_authorized_uds_test_config(next_toml),
            "the desired file stays for the operator"
        );
        std::fs::remove_file(&path).ok();
    }

    /// Content, file-mapping, and neighbor changes share a generation;
    /// malformed input rejects without changing the live dataset snapshot
    /// while recording the failure reason in its status.
    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "one file-backed fixture compares content, mapping, and invalid-input candidates through the same reload caller"
    )]
    async fn reload_dataset_neighbor_generation_accepts_mapping_changes() {
        let initial_toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"
[policy]
rpol_files = ["policies/core.rpol"]
[policy.datasets.customers]
path = "datasets/customers.list"
[[neighbors]]
address = "192.0.2.1"
remote_asn = 65002
import_policy_chain = ["origin-guard"]
"#;
        for variant in ["content", "binding", "malformed"] {
            let dir = dataset_reload_dir(initial_toml, "64500\n");
            let config_path = dir.path().join("config.toml");
            let initial = Config::load_with_diagnostics(config_path.to_str().unwrap()).unwrap();
            let live =
                std::sync::Arc::clone(initial.policy.dataset_bindings.get("customers").unwrap());
            let accepted = AcceptedConfigSnapshot::load(&config_path, None).unwrap();
            std::fs::write(dir.path().join("datasets/customers.list"), "64500\n64999\n").unwrap();
            std::fs::write(
                dir.path().join("datasets/customers-next.list"),
                "64500\n64999\n",
            )
            .unwrap();
            if variant == "malformed" {
                std::fs::write(
                    dir.path().join("datasets/customers.list"),
                    "invalid ASN input",
                )
                .unwrap();
            }
            let source = if variant == "binding" {
                initial_toml.replace("datasets/customers.list", "datasets/customers-next.list")
            } else {
                initial_toml.to_string()
            };
            write_tier_test_config(
                &config_path,
                &format!("{source}\n[[neighbors]]\naddress = \"192.0.2.99\"\nremote_asn = 65099\n"),
            );
            let (peer_mgr_tx, mut peer_mgr_rx) = mpsc::channel(8);
            let mock = tokio::spawn(async move {
                let mut tags = Vec::new();
                while let Some(command) = peer_mgr_rx.recv().await {
                    tags.push(cmd_tag(&command));
                }
                tags
            });
            let (internal_tx, generation) = spawn_generation_mock(Vec::new(), None);
            let desired = Arc::new(
                AcceptedConfigSnapshot::load_for_reload(
                    &config_path,
                    &accepted,
                    &initial.policy.dataset_bindings,
                )
                .unwrap(),
            );
            let outcome = reload_config_with_tcp_ao(
                SighupReloadPlan {
                    running_cluster_id: None,
                    baseline_runtime: initial.clone(),
                    desired,
                    honor_redrive: HonorRedrive::default(),
                },
                initial.global.telemetry.grpc_tcp.as_ref(),
                initial.global.telemetry.grpc_uds.as_ref(),
                &peer_mgr_tx,
                Some(&internal_tx),
                None,
                None,
                None,
                None,
                None,
            )
            .await;
            drop(peer_mgr_tx);
            drop(internal_tx);
            assert_eq!(mock.await.unwrap().len(), 0);
            let calls = generation.await.unwrap();
            if variant == "malformed" {
                let SighupReloadOutcome::CleanNoEffect(SighupReloadError::Failed(failure)) =
                    &outcome
                else {
                    panic!("expected clean malformed-input rejection: {outcome:?}")
                };
                assert_eq!(failure.bucket, "generation.datasets");
                assert!(
                    live.status()
                        .last_error
                        .as_deref()
                        .is_some_and(|reason| reason.contains("expected an ASN")),
                    "preflight rejection records the dataset reason: {:?}",
                    live.status()
                );
                assert!(calls.is_empty());
                assert_eq!(live.pin().generation, 1);
                assert_eq!(live.pin().data.records(), 1);
            } else {
                outcome.expect("content or mapping plus neighbor changes use the generation");
                assert_eq!(calls.len(), 1);
                assert_eq!(calls[0].actions.len(), 1);
                assert_eq!(calls[0].actions[0].kind, config::ReloadPeerActionKind::Add);
                assert!(
                    Arc::ptr_eq(
                        calls[0]
                            .candidate
                            .policy
                            .dataset_bindings
                            .get("customers")
                            .unwrap(),
                        &live
                    ),
                    "{variant}: a mapping change keeps the live handle"
                );
                assert_eq!(live.pin().generation, 2);
                assert_eq!(live.pin().data.records(), 2);
            }
        }
    }

    /// A route-server member join or leave is one neighbor plus its own
    /// datasets. Both directions take the generation route with the
    /// binding set carried in the adopted candidate; a newly declared
    /// dataset that fails to load rejects at candidate load, before the
    /// coordinator runs.
    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "one file-backed fixture drives the join, leave, and malformed-join candidates through the same reload caller"
    )]
    async fn reload_dataset_binding_add_and_remove_use_the_generation() {
        let initial_toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"
[policy]
rpol_files = ["policies/core.rpol"]
[policy.datasets.customers]
path = "datasets/customers.list"
[[neighbors]]
address = "192.0.2.1"
remote_asn = 65002
import_policy_chain = ["origin-guard"]
"#;
        let member_toml = r#"
[policy.datasets.client-99-origins]
path = "datasets/client-99-origins.list"
[policy.datasets.client-99-prefixes]
path = "datasets/client-99-prefixes.list"
[[neighbors]]
address = "192.0.2.99"
remote_asn = 65099
import_policy_chain = ["client-99"]
"#;
        let member_rpol = r"
dataset asn-set client-99-origins
dataset prefix-set client-99-prefixes
policy client-99 {
    term origins { if route.origin-as in client-99-origins { accept } }
    term prefixes { if route.prefix in client-99-prefixes { accept } }
    term rest { reject }
}
";
        let dir = dataset_reload_dir(initial_toml, "64500\n");
        let config_path = dir.path().join("config.toml");
        let rpol_path = dir.path().join("policies/core.rpol");
        let base_rpol = std::fs::read_to_string(&rpol_path).unwrap();
        let initial = Config::load_with_diagnostics(config_path.to_str().unwrap()).unwrap();
        let live = Arc::clone(initial.policy.dataset_bindings.get("customers").unwrap());
        std::fs::write(
            dir.path().join("datasets/client-99-origins.list"),
            "65099\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("datasets/client-99-prefixes.list"),
            "203.0.113.0/24\n",
        )
        .unwrap();

        let run = |current: &Config| {
            let config_path = config_path.clone();
            let current = current.clone();
            async move {
                let (peer_mgr_tx, mut peer_mgr_rx) = mpsc::channel(8);
                let mock = tokio::spawn(async move {
                    let mut tags = Vec::new();
                    while let Some(command) = peer_mgr_rx.recv().await {
                        tags.push(cmd_tag(&command));
                    }
                    tags
                });
                let (internal_tx, generation) = spawn_generation_mock(Vec::new(), None);
                let outcome = reload_config_generation(
                    config_path.to_str().unwrap(),
                    &current,
                    current.global.telemetry.grpc_tcp.as_ref(),
                    current.global.telemetry.grpc_uds.as_ref(),
                    &peer_mgr_tx,
                    &internal_tx,
                    None,
                    None,
                )
                .await;
                drop(peer_mgr_tx);
                drop(internal_tx);
                (outcome, mock.await.unwrap(), generation.await.unwrap())
            }
        };

        // Join: one added neighbor and its two datasets.
        std::fs::write(&rpol_path, format!("{base_rpol}{member_rpol}")).unwrap();
        write_tier_test_config(&config_path, &format!("{initial_toml}{member_toml}"));
        let (outcome, tags, calls) = run(&initial).await;
        let joined = outcome.expect("member join settles as a generation");
        assert!(tags.is_empty(), "{tags:?}");
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].actions.len(), 1);
        assert_eq!(calls[0].actions[0].kind, config::ReloadPeerActionKind::Add);
        let bindings = &calls[0].candidate.policy.dataset_bindings;
        assert_eq!(bindings.len(), 3);
        assert!(bindings.get("client-99-origins").is_some());
        assert!(bindings.get("client-99-prefixes").is_some());
        assert!(Arc::ptr_eq(bindings.get("customers").unwrap(), &live));
        assert_eq!(joined.runtime.policy.dataset_bindings, *bindings);
        assert_eq!(
            live.pin().generation,
            1,
            "an unchanged bystander dataset is untouched"
        );

        // Leave: the same neighbor and datasets removed again.
        std::fs::write(&rpol_path, &base_rpol).unwrap();
        write_tier_test_config(&config_path, initial_toml);
        let (outcome, tags, calls) = run(&joined.runtime).await;
        let left = outcome.expect("member leave settles as a generation");
        assert!(tags.is_empty(), "{tags:?}");
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].actions.len(), 1);
        assert_eq!(
            calls[0].actions[0].kind,
            config::ReloadPeerActionKind::Remove
        );
        assert_eq!(left.runtime.policy.dataset_bindings.len(), 1);
        assert!(Arc::ptr_eq(
            left.runtime
                .policy
                .dataset_bindings
                .get("customers")
                .unwrap(),
            &live
        ));

        // Join with a malformed new dataset: rejected at candidate load.
        std::fs::write(
            dir.path().join("datasets/client-99-origins.list"),
            "invalid ASN input",
        )
        .unwrap();
        std::fs::write(&rpol_path, format!("{base_rpol}{member_rpol}")).unwrap();
        write_tier_test_config(&config_path, &format!("{initial_toml}{member_toml}"));
        let accepted = AcceptedConfigSnapshot::from_config_for_test(left.runtime.clone());
        let Err(error) = AcceptedConfigSnapshot::load_for_reload(
            &config_path,
            &accepted,
            &left.runtime.policy.dataset_bindings,
        ) else {
            panic!("a newly declared dataset must load cleanly");
        };
        assert!(
            error.contains("client-99-origins") && error.contains("cannot load"),
            "{error}"
        );
        assert_eq!(live.pin().generation, 1);
        assert!(live.status().last_error.is_none());
        assert_eq!(
            std::fs::read_to_string(&config_path).unwrap(),
            tier_authorized_uds_test_config(&format!("{initial_toml}{member_toml}")),
            "the desired file stays for the operator"
        );
    }

    /// Dataset content changes, `.rpol` edits, and their combination use the
    /// generation route. Invalid datasets are rejected before live effects.
    #[tokio::test]
    async fn reload_routes_rpol_edits_by_dataset_content_identity() {
        let initial_toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"
[policy]
rpol_files = ["policies/core.rpol"]
[policy.datasets.customers]
path = "datasets/customers.list"
[[neighbors]]
address = "192.0.2.1"
remote_asn = 65002
import_policy_chain = ["origin-guard"]
"#;
        let dir = dataset_reload_dir(initial_toml, "64500\n");
        let config_path = dir.path().join("config.toml");
        let initial = Config::load_with_diagnostics(config_path.to_str().unwrap()).unwrap();
        let rpol_path = dir.path().join("policies/core.rpol");
        let edited_rpol = std::fs::read_to_string(&rpol_path)
            .unwrap()
            .replace("term rest { reject }", "term rest { set med 5; reject }");

        let run = |initial: &Config| {
            let config_path = config_path.clone();
            let initial = initial.clone();
            async move {
                let (peer_mgr_tx, mut peer_mgr_rx) = mpsc::channel(8);
                let mock = tokio::spawn(async move {
                    let mut tags = Vec::new();
                    while let Some(command) = peer_mgr_rx.recv().await {
                        tags.push(cmd_tag(&command));
                    }
                    tags
                });
                let (internal_tx, generation) = spawn_generation_mock(Vec::new(), None);
                let outcome = reload_config_generation(
                    config_path.to_str().unwrap(),
                    &initial,
                    initial.global.telemetry.grpc_tcp.as_ref(),
                    initial.global.telemetry.grpc_uds.as_ref(),
                    &peer_mgr_tx,
                    &internal_tx,
                    None,
                    None,
                )
                .await;
                drop(peer_mgr_tx);
                drop(internal_tx);
                (outcome, mock.await.unwrap(), generation.await.unwrap())
            }
        };

        // rpol-only with unchanged dataset content: generation.
        std::fs::write(&rpol_path, &edited_rpol).unwrap();
        let (outcome, tags, calls) = run(&initial).await;
        let adopted = outcome.expect("rpol-only reload settles as a generation");
        assert!(tags.is_empty(), "{tags:?}");
        assert_eq!(calls.len(), 1);
        assert!(
            calls[0].actions.is_empty(),
            "policy movement is not a session action"
        );

        // rpol plus dataset content also uses the generation.
        let compound_rpol = edited_rpol.replace("med 5", "med 6");
        std::fs::write(&rpol_path, &compound_rpol).unwrap();
        std::fs::write(dir.path().join("datasets/customers.list"), "64500\n64999\n").unwrap();
        let (outcome, tags, calls) = run(&adopted.runtime).await;
        let compound = outcome.expect("rpol and dataset contents settle together");
        assert_eq!(tags.len(), 0);
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].actions.len(), 0);

        // Dataset-only changes keep the same owned publication route.
        std::fs::write(dir.path().join("datasets/customers.list"), "64500\n65000\n").unwrap();
        let (outcome, tags, calls) = run(&compound.runtime).await;
        let dataset = outcome.expect("dataset-only refresh uses the generation route");
        assert_eq!(tags.len(), 0);
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].actions.len(), 0);
        assert_eq!(
            dataset
                .policy
                .dataset_bindings
                .get("customers")
                .unwrap()
                .pin()
                .generation,
            3
        );
    }

    /// Listener inbound authentication rides on neighbor records, so a
    /// candidate that changes it keeps the sequential path (with its
    /// reconcile) instead of being rejected or sent to the generation.
    #[tokio::test]
    async fn reload_listener_auth_change_with_member_edit_stays_sequential() {
        let candidate = format!(
            "{}\n[[neighbors]]\naddress = \"10.0.0.3\"\nremote_asn = 65003\n",
            baseline_toml().replace(
                "hold_time = 90",
                "hold_time = 90\nmd5_password = \"secret\""
            )
        );
        let (outcome, tags, calls) =
            drive_generation(baseline_toml(), &candidate, GenerationReply::Applied).await;
        outcome.expect("sequential reload succeeds");
        assert_eq!(tags, vec!["ReconcilePeers(+1,-0,~1)".to_string()]);
        assert!(calls.is_empty());
    }

    #[tokio::test]
    async fn sequential_rpol_change_cannot_precede_dynamic_rs_control() {
        let dir = tempfile::tempdir().unwrap();
        let config = |auth: bool, rs: bool, action: &str| {
            let policy = dir.path().join(format!("{action}.rpol"));
            std::fs::write(
                &policy,
                format!("policy members-out {{ term all {{ {action} }} }}"),
            )
            .unwrap();
            let base = if auth {
                baseline_toml().replace("hold_time = 90", "hold_time = 90\nttl_security = true")
            } else {
                baseline_toml().to_owned()
            };
            format!(
                r#"{base}
[policy]
rpol_files = [{policy:?}]
[peer_groups.members]
route_server_client = {rs}
export_policy_chain = ["members-out"]
[[dynamic_neighbors]]
prefix = "10.9.0.0/24"
peer_group = "members"
remote_asn = 65030
"#
            )
        };
        let initial = config(false, false, "reject");
        let desired = config(true, true, "accept");
        let prior = load_config_from_toml("prior-rs", &initial);
        let diff = config::diff_config(&prior, &load_config_from_toml("desired-rs", &desired));
        let config::SighupReloadRoute::Rejected { reasons } = &diff.sighup_route else {
            panic!("unexpected --diff route: {:?}", diff.sighup_route);
        };
        assert!(config::format_config_diff(&diff).contains(&reasons[0]));
        let (outcome, tags, calls) =
            drive_generation(&initial, &desired, GenerationReply::Applied).await;
        let SighupReloadOutcome::CleanNoEffect(SighupReloadError::Failed(failure)) = outcome else {
            panic!("expected refusal before catalog and listener changes: {outcome:?}");
        };
        assert_eq!(failure.bucket, "reload.preflight");
        let message = failure.error.to_string();
        assert!(message.contains(&reasons[0]), "{message}");
        assert!(
            message.contains("both policy and export settings"),
            "{message}"
        );
        assert!(
            message.contains("reload listener inbound MD5/GTSM inventory separately"),
            "{message}"
        );
        assert!(
            message.contains("reload the policy and export settings together"),
            "{message}"
        );
        assert!(tags.is_empty() && calls.is_empty());
        for (rs, action) in [(true, "reject"), (false, "accept")] {
            let control = config(true, rs, action);
            let (outcome, tags, calls) =
                drive_generation(&initial, &control, GenerationReply::Applied).await;
            outcome.expect("one half alone stays sequential");
            assert!(calls.is_empty());
            assert!(
                tags.iter().any(|tag| if rs {
                    tag.starts_with("SequentialSetPeerGroup")
                } else {
                    tag.starts_with("SyncRpolPolicies")
                }),
                "{tags:?}"
            );
        }
        let together = config(false, true, "accept");
        let (outcome, _, calls) =
            drive_generation(&initial, &together, GenerationReply::Applied).await;
        outcome.expect("paired edit without auth uses the generation");
        assert_eq!(calls.len(), 1);
    }

    /// The sequential route applies a group edit step by step, and its record
    /// names a member that the finished reload leaves running, or says that
    /// the check got no answer.
    #[tokio::test]
    async fn complete_sequential_record_names_a_member_left_running() {
        let initial = format!("{}\n[peer_groups.edge]\nhold_time = 90\n", baseline_toml());
        // The neighbor MD5 change keeps the candidate on the sequential route.
        let desired = initial
            .replace(
                "remote_asn = 65002\nhold_time = 90",
                "remote_asn = 65002\nhold_time = 90\nmd5_password = \"secret\"",
            )
            .replace(
                "[peer_groups.edge]\nhold_time = 90",
                "[peer_groups.edge]\nhold_time = 45",
            );
        let current = load_config_from_toml("sequential-left", &initial);
        let path = unique_temp_path("sequential-left-running");
        std::fs::write(&path, desired).unwrap();
        for answered in [true, false] {
            let (peer_mgr_tx, mut peer_mgr_rx) = mpsc::channel(8);
            let mock = tokio::spawn(async move {
                while let Some(command) = peer_mgr_rx.recv().await {
                    match command {
                        PeerManagerCommand::SequentialSetPeerGroup { reply, .. } => {
                            let _ = reply.send(OwnedCatalogMutationOutcome::Success);
                        }
                        PeerManagerCommand::ReconcilePeers { changed, reply, .. } => {
                            let effects = changed.into_iter().map(|peer| {
                                PeerReconcileEffect::Replaced(
                                    rustbgpd_api::peer_types::PeerKey::new(
                                        peer.address,
                                        peer.interface,
                                        None,
                                    ),
                                )
                            });
                            let _ = reply.send(rustbgpd_api::peer_types::PeerReconcileOutcome {
                                effects: effects.collect(),
                                ..Default::default()
                            });
                        }
                        PeerManagerCommand::BounceDynamicRangePeers {
                            ranges,
                            groups,
                            reply,
                            ..
                        } if answered => {
                            assert!(ranges.is_empty(), "a reload resets no member");
                            assert_eq!(groups, ["edge"]);
                            let _ =
                                reply.send(rustbgpd_api::peer_types::DynamicPeerBounceOutcome {
                                    kept: vec!["10.0.0.9 (session settings)".into()],
                                    ..Default::default()
                                });
                        }
                        _ => {}
                    }
                }
            });
            let (internal_tx, generation) = spawn_generation_mock(vec![], None);
            let trace: SighupReloadTraceHandle = Arc::default();
            let authority = reload_config_recorded_with_internal(
                path.to_str().unwrap(),
                &current,
                current.global.telemetry.grpc_tcp.as_ref(),
                current.global.telemetry.grpc_uds.as_ref(),
                &peer_mgr_tx,
                Some(&internal_tx),
                None,
                None,
                Some(Arc::clone(&trace)),
                None,
            )
            .await
            .expect("the reload is applied");
            drop((internal_tx, peer_mgr_tx));
            mock.await.unwrap();
            assert!(generation.await.unwrap().is_empty(), "stays sequential");
            let record = crate::last_sighup_record(
                std::time::SystemTime::now(),
                &Ok(Ok(authority)),
                &trace.lock().unwrap(),
            );
            assert_eq!(record.outcome, "complete");
            let unapplied: Vec<_> = (record.unapplied.iter())
                .map(|effect| (effect.bucket.as_str(), effect.target.as_str()))
                .collect();
            let want = if answered {
                "10.0.0.9 (session settings)"
            } else {
                "unknown (check not completed)"
            };
            assert_eq!(unapplied, [("neighbors.left_running", want)]);
        }
        std::fs::remove_file(path).unwrap();
    }

    /// The sequential route applies a group edit through the `SetPeerGroup`
    /// definition, so the group's config-file-only fields must survive it,
    /// and a candidate that changes one of them must be rejected before any
    /// effect rather than reported applied while the running group keeps
    /// the old value.
    #[tokio::test]
    async fn reload_sequential_peer_group_edit_keeps_config_file_only_fields() {
        let initial = format!(
            "{}\n[peer_groups.edge]\nhold_time = 90\nrole = \"provider\"\nstrict_role = true\n\n\
             [[neighbors]]\naddress = \"10.0.0.3\"\nremote_asn = 65003\npeer_group = \"edge\"\n",
            baseline_toml()
        );
        // The neighbor MD5 change keeps the candidate on the sequential route.
        let desired = initial
            .replace(
                "remote_asn = 65002\nhold_time = 90",
                "remote_asn = 65002\nhold_time = 90\nmd5_password = \"secret\"",
            )
            .replace(
                "[peer_groups.edge]\nhold_time = 90",
                "[peer_groups.edge]\nhold_time = 45",
            );
        let (outcome, tags, calls) =
            drive_generation(&initial, &desired, GenerationReply::Applied).await;
        let accepted = outcome.expect("sequential reload succeeds");
        assert!(calls.is_empty(), "auth compound remains sequential");
        assert!(
            tags.contains(&"SequentialSetPeerGroup(edge)".to_string()),
            "{tags:?}"
        );
        let group = &accepted.peer_groups["edge"];
        assert_eq!(group.hold_time, Some(45));
        assert_eq!(group.role, Some(config::BgpRoleConfig::Provider));
        assert_eq!(group.strict_role, Some(true));

        let desired = desired.replace("strict_role = true", "strict_role = false");
        let (outcome, tags, calls) =
            drive_generation(&initial, &desired, GenerationReply::Applied).await;
        let SighupReloadOutcome::CleanNoEffect(SighupReloadError::Failed(failure)) = outcome else {
            panic!("unexpressed group field change must reject before effects: {outcome:?}");
        };
        assert_eq!(failure.bucket, "reload.preflight");
        let error = failure.error.to_string();
        assert!(
            error.contains("peer group \"edge\" strict_role changed together with"),
            "{error}"
        );
        assert!(tags.is_empty(), "no peer/auth mutation: {tags:?}");
        assert!(calls.is_empty());

        // An added group's outbound limit has no existing group for the
        // outbound-limit step to update, so it rejects as well.
        let desired = desired
            .replace("strict_role = false", "strict_role = true")
            .replace(
                "[[neighbors]]\naddress = \"10.0.0.3\"",
                "[peer_groups.core]\nmax_prefixes_out_ipv4_unicast = 100\n\n[[neighbors]]\naddress = \"10.0.0.3\"",
            );
        let (outcome, tags, calls) =
            drive_generation(&initial, &desired, GenerationReply::Applied).await;
        let SighupReloadOutcome::CleanNoEffect(SighupReloadError::Failed(failure)) = outcome else {
            panic!("added group outbound limit must reject before effects: {outcome:?}");
        };
        let error = failure.error.to_string();
        assert!(
            error.contains(
                "peer group \"core\" max_prefixes_out_ipv4_unicast changed together with"
            ),
            "{error}"
        );
        assert!(tags.is_empty(), "no peer/auth mutation: {tags:?}");
        assert!(calls.is_empty());
    }

    /// The generation executor restored the prior generation: the reload is
    /// a clean rejection, never a known-partial receipt, and an identical
    /// retry re-derives the same plan.
    #[tokio::test]
    async fn reload_generation_failure_is_clean_and_retries_identically() {
        let new_toml = format!(
            "{baseline}\n[policy.definitions.block-private]\ndefault_action = \"deny\"\n\n[[neighbors]]\naddress = \"10.0.0.99\"\nremote_asn = 65099\nhold_time = 90\n",
            baseline = baseline_toml()
        );
        let path = unique_temp_path("reload-generation-retry");
        write_tier_test_config(&path, baseline_toml());
        let initial = Config::load_with_diagnostics(path.to_str().unwrap()).unwrap();
        write_tier_test_config(&path, &new_toml);
        let candidate_bytes = std::fs::read(&path).unwrap();
        let (peer_mgr_tx, mut peer_mgr_rx) = mpsc::channel::<PeerManagerCommand>(8);
        let mock = tokio::spawn(async move {
            let mut tags = Vec::new();
            while let Some(cmd) = peer_mgr_rx.recv().await {
                tags.push(cmd_tag(&cmd));
            }
            tags
        });
        let (internal_tx, generation) = spawn_generation_mock(
            vec![
                GenerationReply::FullyCompensated("add 10.0.0.99: injected"),
                GenerationReply::Applied,
            ],
            None,
        );

        let rejected = reload_config_generation(
            path.to_str().unwrap(),
            &initial,
            initial.global.telemetry.grpc_tcp.as_ref(),
            initial.global.telemetry.grpc_uds.as_ref(),
            &peer_mgr_tx,
            &internal_tx,
            None,
            None,
        )
        .await;
        assert!(
            matches!(
                &rejected,
                SighupReloadOutcome::CleanNoEffect(SighupReloadError::Failed(failure))
                    if failure.bucket == "generation.apply"
                        && failure.error.to_string().contains("injected")
            ),
            "{rejected:?}"
        );
        assert_eq!(std::fs::read(&path).unwrap(), candidate_bytes);

        let adopted = reload_config_generation(
            path.to_str().unwrap(),
            &initial,
            initial.global.telemetry.grpc_tcp.as_ref(),
            initial.global.telemetry.grpc_uds.as_ref(),
            &peer_mgr_tx,
            &internal_tx,
            None,
            None,
        )
        .await
        .expect("identical retry settles");
        assert!(adopted.policy.definitions.contains_key("block-private"));
        assert_eq!(adopted.neighbors.len(), 2);
        assert!(matches!(adopted.completion, SighupCompletion::Complete));
        drop(peer_mgr_tx);
        drop(internal_tx);
        assert_eq!(mock.await.unwrap().len(), 0);
        let calls = generation.await.unwrap();
        assert_eq!(calls.len(), 2);
        assert_eq!(
            calls[0].actions, calls[1].actions,
            "the retry re-derives the same plan"
        );
        assert_eq!(calls[0].candidate, calls[1].candidate);
        std::fs::remove_file(&path).ok();
    }

    /// Lost acknowledgement and failed compensation never claim restoration.
    #[tokio::test]
    async fn reload_generation_ack_loss_and_ambiguous_compensation_fence() {
        let candidate = baseline_toml().replace("hold_time = 90", "hold_time = 45");
        for (reply, reason) in [
            (
                GenerationReply::DropReply,
                RuntimeConfigFenceReason::AcknowledgementLost,
            ),
            (
                GenerationReply::CompensationAmbiguous("restore failed"),
                RuntimeConfigFenceReason::KnownDivergence,
            ),
        ] {
            let log = CapturedLog::default();
            let _guard = log.capture();
            let (outcome, _tags, calls) =
                drive_generation(baseline_toml(), &candidate, reply).await;
            assert_eq!(calls.len(), 1);
            let text = log.text();
            let message = "reload generation left runtime state uncertain; fencing";
            if reason == RuntimeConfigFenceReason::KnownDivergence {
                assert!(text.contains(message), "{text}");
                assert!(text.contains("error=restore failed"), "{text}");
            } else {
                assert!(!text.contains(message), "{text}");
            }
            match outcome {
                SighupReloadOutcome::RecoveryFenced {
                    error: SighupReloadError::Failed(failure),
                    reason: fenced,
                } => {
                    assert_eq!(failure.bucket, "generation.apply");
                    assert_eq!(fenced, reason);
                }
                other => panic!("expected a fence: {other:?}"),
            }
        }
    }

    /// `peer`'s live IPv6-unicast outbound maximum row in the real RIB,
    /// once its usage reaches `usage`.
    async fn ipv6_outbound_row(
        rib_tx: &mpsc::Sender<rustbgpd_rib::RibUpdate>,
        peer: rustbgpd_rib::PeerId,
        usage: u64,
    ) -> rustbgpd_rib::OutboundPrefixLimitFamilyState {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let (reply, rx) = tokio::sync::oneshot::channel();
                rib_tx
                    .send(rustbgpd_rib::RibUpdate::QueryPeerOutboundState { peer, reply })
                    .await
                    .unwrap();
                let row = rx
                    .await
                    .unwrap()
                    .outbound_prefix_limits
                    .into_iter()
                    .find(|row| row.family == "ipv6_unicast")
                    .expect("a registered peer reports IPv6 unicast");
                if row.usage == usage {
                    return row;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the bound peer's IPv6 usage settles")
    }

    /// Register `peer` with the real RIB as an IPv6-unicast session that
    /// accepts every route; the receiver must stay alive.
    async fn register_ipv6_rib_peer(
        rib_tx: &mpsc::Sender<rustbgpd_rib::RibUpdate>,
        peer: rustbgpd_rib::PeerId,
        peer_asn: u32,
        is_ebgp: bool,
    ) -> mpsc::Receiver<rustbgpd_rib::OutboundRouteUpdate> {
        let (outbound_tx, outbound_rx) = mpsc::channel(64);
        rib_tx
            .send(rustbgpd_rib::RibUpdate::SetPeerExportEncoder {
                peer,
                session_id: 0,
                encoder: Arc::new(crate::test_support::AnyExport),
            })
            .await
            .unwrap();
        rib_tx
            .send(rustbgpd_rib::RibUpdate::PeerUp {
                supersedes: None,
                peer,
                session_id: 0,
                peer_asn,
                peer_router_id: std::net::Ipv4Addr::UNSPECIFIED,
                outbound_tx,
                export_policy: None,
                sendable_families: vec![(rustbgpd_wire::Afi::Ipv6, rustbgpd_wire::Safi::Unicast)],
                is_ebgp,
                route_reflector_client: false,
                sole_neighbor: false,
                orr_vantage: None,
                per_client_best: false,
                interpret_rfc1997: true,
                add_path_send_families: Vec::new(),
                negotiated_orf_recv: Vec::new(),
                negotiated_llgr_families: Vec::new(),
            })
            .await
            .unwrap();
        outbound_rx
    }

    /// Announce `2001:db8:<block>::/48` for each block from the eBGP
    /// `source` into the real RIB.
    async fn announce_ipv6_blocks(
        rib_tx: &mpsc::Sender<rustbgpd_rib::RibUpdate>,
        source: &str,
        blocks: std::ops::RangeInclusive<u16>,
    ) {
        let source: IpAddr = source.parse().unwrap();
        let announced = blocks
            .map(|block| {
                crate::test_support::route_from_peer(
                    rustbgpd_wire::Prefix::V6(rustbgpd_wire::Ipv6Prefix::new(
                        std::net::Ipv6Addr::new(0x2001, 0xdb8, block, 0, 0, 0, 0, 0),
                        48,
                    )),
                    "2001:db8::2".parse().unwrap(),
                    rustbgpd_rib::RouteOrigin::Ebgp,
                    0,
                    source,
                )
            })
            .collect();
        rib_tx
            .send(rustbgpd_rib::RibUpdate::RoutesReceived {
                peer: rustbgpd_rib::PeerId::from_addr(source),
                session_id: 0,
                announced,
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

    /// ADR-0142 + ADR-0113: a SIGHUP edit to a bound interface-only
    /// neighbor's own outbound maximum reaches the RIB through its interface
    /// entry. A raise applies and fills the new capacity; a lowering below
    /// the bound peer's usage is refused before any effect.
    #[tokio::test]
    async fn sighup_edits_a_bound_interface_only_neighbors_own_outbound_maximum() {
        use rustbgpd_rib::{PeerEndpoint, PeerId};

        let config_with = |cap: u32| {
            format!(
                "{}\n[[neighbors]]\ninterface = \"swp1\"\nremote_asn = \"external\"\n\
                 families = [\"ipv6_unicast\"]\nmax_prefixes_out_ipv6_unicast = {cap}\n",
                baseline_toml()
            )
        };
        let path = unique_temp_path("reload-interface-only-maxima");
        write_tier_test_config(&path, &config_with(2));
        let initial = Config::load_with_diagnostics(path.to_str().unwrap()).unwrap();

        let (rib_tx, rib_rx) = mpsc::channel(64);
        let (_query_tx, query_rx) = mpsc::channel(1);
        let rib = tokio::spawn(
            rustbgpd_rib::RibManager::new(rib_rx, query_rx, None, None, BgpMetrics::new()).run(),
        );
        apply_outbound_prefix_limits(&rib_tx, &initial)
            .await
            .unwrap();
        let source = PeerId::from_addr("10.0.0.2".parse().unwrap());
        let bound = PeerId::allocate_interface_only(PeerEndpoint::new(
            "fe80::2".parse().unwrap(),
            Some("swp1"),
            None,
        ));
        // The source is eBGP so its routes reach an iBGP peer; that peer
        // needs no export policy (RFC 8212).
        let _outbound = [
            register_ipv6_rib_peer(&rib_tx, source, 65002, true).await,
            register_ipv6_rib_peer(&rib_tx, bound, 65001, false).await,
        ];
        announce_ipv6_blocks(&rib_tx, "10.0.0.2", 1..=3).await;
        // Mutation-red: without the interface entry the bound peer is
        // unlimited and takes all three.
        let row = ipv6_outbound_row(&rib_tx, bound, 2).await;
        assert_eq!((row.limit, row.blocking), (Some(2), true));

        let (peer_mgr_tx, _peer_mgr_rx) = mpsc::channel::<PeerManagerCommand>(8);
        let (internal_tx, generation) = spawn_generation_mock(Vec::new(), None);
        write_tier_test_config(&path, &config_with(3));
        let outcome = reload_config_generation(
            path.to_str().unwrap(),
            &initial,
            None,
            None,
            &peer_mgr_tx,
            &internal_tx,
            Some(&rib_tx),
            None,
        )
        .await;
        let SighupReloadOutcome::Acknowledged(_) = outcome else {
            panic!("the raise must apply: {outcome:?}");
        };
        let row = ipv6_outbound_row(&rib_tx, bound, 3).await;
        assert_eq!((row.limit, row.blocking), (Some(3), false));

        let raised = Config::load_with_diagnostics(path.to_str().unwrap()).unwrap();
        write_tier_test_config(&path, &config_with(1));
        let outcome = reload_config_generation(
            path.to_str().unwrap(),
            &raised,
            None,
            None,
            &peer_mgr_tx,
            &internal_tx,
            Some(&rib_tx),
            None,
        )
        .await;
        let SighupReloadOutcome::CleanNoEffect(SighupReloadError::Failed(failure)) = &outcome
        else {
            panic!("the lowering must be refused: {outcome:?}");
        };
        assert_eq!(failure.bucket, "prefix_limit.prepare");
        assert!(
            failure
                .error
                .to_string()
                .contains("interface:swp1 ipv6_unicast advertises 3"),
            "the refusal names the bound peer: {}",
            failure.error
        );
        let row = ipv6_outbound_row(&rib_tx, bound, 3).await;
        assert_eq!(row.limit, Some(3), "the live maximum is unchanged");

        drop(internal_tx);
        assert_eq!(
            generation.await.unwrap().len(),
            1,
            "only the raise reached the generation"
        );
        drop(rib_tx);
        rib.await.unwrap();
        std::fs::remove_file(&path).ok();
    }

    /// Stage the stricter maxima and settle the same transaction after
    /// the generation. An unconfirmed restore still fences.
    #[expect(
        clippy::too_many_lines,
        reason = "one scenario drives the settled, rejected, and fenced restore outcomes end to end"
    )]
    #[tokio::test]
    async fn reload_generation_restores_outbound_prefix_limits_after_rejection() {
        let candidate = baseline_toml().replace(
            "hold_time = 90",
            "hold_time = 45\nmax_prefixes_out_ipv4_unicast = 100",
        );
        for (reply, restore_ok) in [
            (
                GenerationReply::FullyCompensated("member replace: injected"),
                true,
            ),
            (GenerationReply::RejectedNoEffect("rejected"), true),
            (GenerationReply::Applied, true),
            (GenerationReply::Applied, false),
            (
                GenerationReply::FullyCompensated("member replace: injected"),
                false,
            ),
        ] {
            let path = unique_temp_path("reload-generation-limits");
            write_tier_test_config(&path, baseline_toml());
            let initial = Config::load_with_diagnostics(path.to_str().unwrap()).unwrap();
            write_tier_test_config(&path, &candidate);
            let (rib_tx, mut rib_rx) = mpsc::channel::<rustbgpd_rib::RibUpdate>(8);
            let rib = tokio::spawn(async move {
                let mut seen = Vec::new();
                while let Some(update) = rib_rx.recv().await {
                    match update {
                        rustbgpd_rib::RibUpdate::PrepareOutboundPrefixLimits {
                            config,
                            reply,
                            ..
                        } => {
                            let limit = config
                                .neighbors
                                .get(&"10.0.0.2".parse::<IpAddr>().unwrap().into())
                                .and_then(|pair| pair.ipv4);
                            seen.push(format!("prepare({limit:?})"));
                            let _ = reply.send(Ok(()));
                        }
                        rustbgpd_rib::RibUpdate::StageOutboundPrefixLimits { reply, .. } => {
                            seen.push("stage".to_string());
                            let _ = reply.send(Ok(()));
                        }
                        rustbgpd_rib::RibUpdate::ApplyOutboundPrefixLimits {
                            activate,
                            reply,
                            ..
                        } => {
                            seen.push(format!("apply(activate={activate})"));
                            if restore_ok {
                                let _ = reply.send(Ok(()));
                            }
                        }
                        _ => {}
                    }
                }
                seen
            });
            let (peer_mgr_tx, _peer_mgr_rx) = mpsc::channel::<PeerManagerCommand>(8);
            let (internal_tx, generation) = spawn_generation_mock(vec![reply], None);
            let desired = Arc::new(
                AcceptedConfigSnapshot::load_for_reload(
                    &path,
                    &AcceptedConfigSnapshot::from_config_for_test(initial.clone()),
                    &initial.policy.dataset_bindings,
                )
                .unwrap(),
            );
            let trace: SighupReloadTraceHandle = Arc::new(Mutex::new(SighupReloadTrace::default()));
            let outcome = reload_config_with_tcp_ao_recorded(
                SighupReloadPlan {
                    running_cluster_id: None,
                    baseline_runtime: initial.clone(),
                    desired,
                    honor_redrive: HonorRedrive::default(),
                },
                initial.global.telemetry.grpc_tcp.as_ref(),
                initial.global.telemetry.grpc_uds.as_ref(),
                &peer_mgr_tx,
                Some(&internal_tx),
                Some(&rib_tx),
                None,
                None,
                None,
                None,
                Some(Arc::clone(&trace)),
            )
            .await;
            drop(rib_tx);
            drop(internal_tx);
            let seen = rib.await.unwrap();
            assert_eq!(generation.await.unwrap().len(), 1);
            match (reply, restore_ok) {
                (GenerationReply::Applied, false) => {
                    assert!(matches!(
                        outcome,
                        SighupReloadOutcome::RecoveryFenced {
                            reason: RuntimeConfigFenceReason::AcknowledgementLost,
                            ..
                        }
                    ));
                }
                (GenerationReply::Applied, true) => {
                    outcome.expect("generation settles");
                    assert!(
                        trace
                            .lock()
                            .unwrap()
                            .applied
                            .iter()
                            .any(|effect| { effect.bucket == "prefix_limit.activate" })
                    );
                    assert_eq!(
                        seen,
                        vec!["prepare(Some(100))", "stage", "apply(activate=true)"]
                    );
                }
                (_, true) => {
                    assert!(
                        !trace
                            .lock()
                            .unwrap()
                            .applied
                            .iter()
                            .any(|effect| { effect.bucket == "prefix_limit.activate" })
                    );
                    assert!(
                        matches!(
                            &outcome,
                            SighupReloadOutcome::CleanNoEffect(SighupReloadError::Failed(failure))
                                if failure.bucket == "generation.apply"
                        ),
                        "{outcome:?}"
                    );
                    assert_eq!(
                        seen,
                        vec!["prepare(Some(100))", "stage", "apply(activate=false)"],
                        "the prior maxima are restored from the retained live config"
                    );
                }
                (_, false) => {
                    assert!(
                        trace
                            .lock()
                            .unwrap()
                            .applied
                            .iter()
                            .any(|effect| { effect.bucket == "prefix_limit.activate" })
                    );
                    assert!(
                        matches!(
                            &outcome,
                            SighupReloadOutcome::RecoveryFenced {
                                error: SighupReloadError::Failed(failure),
                                reason: RuntimeConfigFenceReason::AcknowledgementLost,
                            } if failure.bucket == "generation.restore"
                        ),
                        "{outcome:?}"
                    );
                }
            }
            std::fs::remove_file(&path).ok();
        }
    }

    /// The ADR-0142 preflight runs before the generation route's first
    /// effect outside the peer manager. Refusing the first interface-only
    /// neighbor (no `CAP_NET_RAW`) beside an outbound-maxima change is a
    /// clean rejection with the maxima never activated, so there is nothing
    /// to restore and no restore failure to fence on.
    #[tokio::test]
    async fn reload_generation_preflight_refuses_before_outbound_prefix_limits() {
        let candidate = format!(
            "{}\n[[neighbors]]\ninterface = \"swp9\"\nremote_asn = \"external\"\n\
             families = [\"ipv6_unicast\"]\n",
            baseline_toml().replace(
                "hold_time = 90",
                "hold_time = 45\nmax_prefixes_out_ipv4_unicast = 100",
            )
        );
        let path = unique_temp_path("reload-generation-preflight");
        write_tier_test_config(&path, baseline_toml());
        let initial = Config::load_with_diagnostics(path.to_str().unwrap()).unwrap();
        write_tier_test_config(&path, &candidate);
        let (rib_tx, mut rib_rx) = mpsc::channel::<rustbgpd_rib::RibUpdate>(8);
        let rib = tokio::spawn(async move {
            let mut seen = 0;
            while rib_rx.recv().await.is_some() {
                seen += 1;
            }
            seen
        });
        let (peer_mgr_tx, _peer_mgr_rx) = mpsc::channel::<PeerManagerCommand>(8);
        let (internal_tx, generation) = spawn_generation_mock(
            vec![GenerationReply::PreflightRejected(
                "interface-only neighbor discovery needs CAP_NET_RAW",
            )],
            None,
        );
        let desired = Arc::new(
            AcceptedConfigSnapshot::load_for_reload(
                &path,
                &AcceptedConfigSnapshot::from_config_for_test(initial.clone()),
                &initial.policy.dataset_bindings,
            )
            .unwrap(),
        );
        let trace: SighupReloadTraceHandle = Arc::new(Mutex::new(SighupReloadTrace::default()));
        let outcome = reload_config_with_tcp_ao_recorded(
            SighupReloadPlan {
                running_cluster_id: None,
                baseline_runtime: initial.clone(),
                desired,
                honor_redrive: HonorRedrive::default(),
            },
            initial.global.telemetry.grpc_tcp.as_ref(),
            initial.global.telemetry.grpc_uds.as_ref(),
            &peer_mgr_tx,
            Some(&internal_tx),
            Some(&rib_tx),
            None,
            None,
            None,
            None,
            Some(Arc::clone(&trace)),
        )
        .await;
        drop(rib_tx);
        drop(internal_tx);
        // Mutation-red: with the preflight inside the generation only, the
        // maxima are prepared and activated before the refusal.
        assert_eq!(rib.await.unwrap(), 0, "no RIB effect");
        assert!(generation.await.unwrap().is_empty(), "never dispatched");
        assert!(
            matches!(
                &outcome,
                SighupReloadOutcome::CleanNoEffect(SighupReloadError::Failed(failure))
                    if failure.bucket == "unnumbered.preflight"
                        && failure.error.to_string().contains("CAP_NET_RAW")
            ),
            "{outcome:?}"
        );
        assert!(trace.lock().unwrap().applied.is_empty());
        std::fs::remove_file(&path).ok();
    }

    /// The ADR-0142 preflight also precedes the sequential route, which an
    /// MD5 change keeps: a static link-local add a learned endpoint holds,
    /// beside an MD5 change on another neighbor, and MD5 enabled on a static
    /// link-local neighbor that was already running, which may share its
    /// address with a learned one, are both refused before the listener
    /// authentication swap or any peer mutation.
    #[tokio::test]
    async fn sequential_reload_refuses_a_duplicate_link_local_add_before_listener_auth() {
        let link_local =
            "\n[[neighbors]]\naddress = \"fe80::2\"\ninterface = \"lo\"\nremote_asn = 65003\n";
        let md5 = |toml: &str, after: &str| {
            toml.replace(after, &format!("{after}\nmd5_password = \"secret\""))
        };
        let with_link_local = format!("{}{link_local}", baseline_toml());
        // Mutation-red: with the preflight only for an added static
        // neighbor, the second case swaps listener authentication first.
        for (prior, desired) in [
            (
                baseline_toml().to_string(),
                md5(&with_link_local, "hold_time = 90"),
            ),
            (
                with_link_local.clone(),
                md5(&with_link_local, "remote_asn = 65003"),
            ),
        ] {
            let current = load_config_from_toml("seq-preflight-prior", &prior);
            let desired = load_config_from_toml("seq-preflight-desired", &desired);
            let (peer_tx, mut peer_rx) = mpsc::channel::<PeerManagerCommand>(8);
            let peer_task = tokio::spawn(async move {
                let mut tags = Vec::new();
                while let Some(command) = peer_rx.recv().await {
                    tags.push(cmd_tag(&command));
                }
                tags
            });
            let (internal_tx, generation) = spawn_generation_mock(
                vec![GenerationReply::PreflightRejected(
                    "duplicate_link_local_address: neighbor fe80::2%lo uses fe80::2, which the \
                 interface-only neighbor on swp1 holds",
                )],
                None,
            );
            let (accept_tx, _accept_rx) = mpsc::channel(1);
            let listener =
                rustbgpd_transport::BgpListener::bind("127.0.0.1:0".parse().unwrap(), accept_tx)
                    .await
                    .unwrap();
            let handle = listener.tcp_ao_rotation_handle();
            let listener_task = tokio::spawn(listener.run());
            let trace: SighupReloadTraceHandle = Arc::new(Mutex::new(SighupReloadTrace::default()));
            let outcome = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                reload_config_with_tcp_ao_recorded(
                    SighupReloadPlan {
                        running_cluster_id: None,
                        baseline_runtime: current,
                        desired: AcceptedConfigSnapshot::from_config_for_test(desired),
                        honor_redrive: HonorRedrive::default(),
                    },
                    None,
                    None,
                    &peer_tx,
                    Some(&internal_tx),
                    None,
                    None,
                    None,
                    Some(&handle),
                    None,
                    Some(Arc::clone(&trace)),
                ),
            )
            .await
            .expect("the reload settles");
            drop(internal_tx);
            drop(peer_tx);
            assert!(generation.await.unwrap().is_empty(), "no generation");
            listener_task.abort();
            let _ = listener_task.await;
            let tags = peer_task.await.unwrap();
            // Mutation-red: with the preflight on the generation route only, the
            // sequential route swaps listener authentication first.
            assert!(
                matches!(
                    &outcome,
                    SighupReloadOutcome::CleanNoEffect(SighupReloadError::Failed(failure))
                        if failure.bucket == "unnumbered.preflight"
                            && failure.error.to_string().contains("duplicate_link_local_address")
                ),
                "{outcome:?}"
            );
            assert!(tags.is_empty(), "no peer mutation: {tags:?}");
            let trace = trace.lock().unwrap();
            assert!(
                !trace
                    .applied
                    .iter()
                    .any(|effect| effect.bucket == "listener_auth.apply"),
                "listener authentication unchanged"
            );
            assert!(trace.applied.is_empty(), "no effect at all");
        }
    }

    /// The generation route never writes: a read-only config directory
    /// works for both a settled and a rejected generation, and every file
    /// is byte-identical afterwards.
    #[tokio::test]
    async fn reload_generation_leaves_a_read_only_config_directory_byte_identical() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let rpol_path = dir.path().join("members.rpol");
        std::fs::write(
            &rpol_path,
            "policy edge-in { term all { set local-pref 150; accept } }",
        )
        .unwrap();
        let config_path = dir.path().join("config.toml");
        let toml = format!(
            "{}\n[policy]\nrpol_files = [{:?}]\nimport_chain = [\"edge-in\"]\n",
            baseline_toml(),
            rpol_path.to_str().unwrap(),
        );
        write_tier_test_config(&config_path, &toml);
        let initial = Config::load_with_diagnostics(config_path.to_str().unwrap()).unwrap();
        std::fs::write(
            &rpol_path,
            "policy edge-in { term all { set local-pref 250; accept } }",
        )
        .unwrap();
        write_tier_test_config(
            &config_path,
            &toml.replace("hold_time = 90", "hold_time = 45"),
        );
        let before: Vec<(PathBuf, Vec<u8>)> = [&config_path, &rpol_path]
            .into_iter()
            .map(|path| (path.clone(), std::fs::read(path).unwrap()))
            .collect();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o555)).unwrap();
        for path in [&config_path, &rpol_path] {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o444)).unwrap();
        }

        let (peer_mgr_tx, _peer_mgr_rx) = mpsc::channel::<PeerManagerCommand>(8);
        let (internal_tx, generation) = spawn_generation_mock(
            vec![
                GenerationReply::FullyCompensated("injected"),
                GenerationReply::Applied,
            ],
            None,
        );
        let mut outcomes = Vec::new();
        for _ in 0..2 {
            outcomes.push(
                reload_config_generation(
                    config_path.to_str().unwrap(),
                    &initial,
                    initial.global.telemetry.grpc_tcp.as_ref(),
                    initial.global.telemetry.grpc_uds.as_ref(),
                    &peer_mgr_tx,
                    &internal_tx,
                    None,
                    None,
                )
                .await,
            );
        }
        drop(internal_tx);
        assert_eq!(generation.await.unwrap().len(), 2);
        assert!(
            outcomes[0].is_none(),
            "first generation is rejected cleanly"
        );
        let adopted = outcomes.pop().unwrap().expect("second generation settles");
        assert_eq!(adopted.neighbors[0].hold_time, Some(45));
        let chain = adopted
            .import_chain()
            .expect("chain resolves")
            .expect("chain configured");
        let ctx = rustbgpd_policy::RouteContext {
            prefix: None,
            next_hop: None,
            extended_communities: &[],
            communities: &[],
            large_communities: &[],
            as_path_str: "",
            as_path: None,
            as_path_len: 0,
            origin_asn: None,
            validation_state: rustbgpd_wire::RpkiValidation::NotFound,
            aspa_state: rustbgpd_wire::AspaValidation::Unknown,
            peer_address: None,
            peer_asn: None,
            peer_group: None,
            route_type: None,
            family: None,
            evpn_route_type: None,
            local_pref: None,
            med: None,
        };
        assert_eq!(chain.evaluate(&ctx).modifications.set_local_pref, Some(250));
        for (path, bytes) in &before {
            assert_eq!(&std::fs::read(path).unwrap(), bytes, "{}", path.display());
        }
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    async fn drive_reloads(
        initial_toml: &str,
        new_toml: &str,
        reloads: usize,
    ) -> (Vec<SighupReloadOutcome>, Vec<String>) {
        drive_reloads_traced(initial_toml, new_toml, reloads, None).await
    }

    async fn drive_reloads_traced(
        initial_toml: &str,
        new_toml: &str,
        reloads: usize,
        trace: Option<SighupReloadTraceHandle>,
    ) -> (Vec<SighupReloadOutcome>, Vec<String>) {
        drive_reloads_traced_with_running(initial_toml, new_toml, reloads, trace, None).await
    }

    async fn drive_reloads_traced_with_running(
        initial_toml: &str,
        new_toml: &str,
        reloads: usize,
        trace: Option<SighupReloadTraceHandle>,
        running_cluster_id: Option<std::net::Ipv4Addr>,
    ) -> (Vec<SighupReloadOutcome>, Vec<String>) {
        drive_reloads_with_policy_sync(
            initial_toml,
            new_toml,
            reloads,
            trace,
            running_cluster_id,
            None,
        )
        .await
    }

    enum SyncFault {
        RejectRpol,
        LoseExplainAck,
    }

    #[expect(
        clippy::too_many_lines,
        reason = "the driver loop mirrors the production reload sequence and options"
    )]
    async fn drive_reloads_with_policy_sync(
        initial_toml: &str,
        new_toml: &str,
        reloads: usize,
        trace: Option<SighupReloadTraceHandle>,
        running_cluster_id: Option<std::net::Ipv4Addr>,
        fault: Option<SyncFault>,
    ) -> (Vec<SighupReloadOutcome>, Vec<String>) {
        let path = unique_temp_path("reload-driver");
        write_tier_test_config(&path, initial_toml);
        let mut current = Config::load_with_diagnostics(path.to_str().unwrap()).unwrap();
        assert_tier_authorized_test_config(&current);
        let live_grpc_tcp = current.global.telemetry.grpc_tcp.clone();
        let live_grpc_uds = current.global.telemetry.grpc_uds.clone();

        write_tier_test_config(&path, new_toml);

        let tags = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let (peer_mgr_tx, mut peer_mgr_rx) = mpsc::channel::<PeerManagerCommand>(64);
        let mock_tags = tags.clone();
        let mock = tokio::spawn(async move {
            use rustbgpd_api::peer_types::PeerReconcileOutcome;
            while let Some(cmd) = peer_mgr_rx.recv().await {
                mock_tags.lock().unwrap().push(cmd_tag(&cmd));
                match cmd {
                    PeerManagerCommand::OwnedCatalogMutation {
                        mutation: OwnedCatalogMutation::SyncRpolPolicies(_),
                        reply,
                        ..
                    } if matches!(fault, Some(SyncFault::RejectRpol)) => {
                        let _ = reply.send(OwnedCatalogMutationOutcome::RejectedNoEffect(
                            CatalogMutationError::NotFound("missing policy".into()),
                        ));
                    }
                    PeerManagerCommand::OwnedCatalogMutation { reply, .. } => {
                        let _ = reply.send(OwnedCatalogMutationOutcome::Success);
                    }
                    PeerManagerCommand::SoftResetIn { reply, .. } => {
                        let _ = reply.send(Ok(()));
                    }
                    PeerManagerCommand::ReconcilePeers {
                        added,
                        removed,
                        changed,
                        reply,
                    } => {
                        let effects = removed
                            .into_iter()
                            .map(PeerReconcileEffect::Removed)
                            .chain(added.into_iter().map(|peer| {
                                PeerReconcileEffect::Added(rustbgpd_api::peer_types::PeerKey::new(
                                    peer.address,
                                    peer.interface,
                                    None,
                                ))
                            }))
                            .chain(changed.into_iter().map(|peer| {
                                PeerReconcileEffect::Replaced(
                                    rustbgpd_api::peer_types::PeerKey::new(
                                        peer.address,
                                        peer.interface,
                                        None,
                                    ),
                                )
                            }))
                            .collect();
                        let _ = reply.send(PeerReconcileOutcome {
                            effects,
                            ..PeerReconcileOutcome::default()
                        });
                    }
                    PeerManagerCommand::SetFibTablesSnapshot { reply, .. } => {
                        let _ = reply.send(());
                    }
                    PeerManagerCommand::SyncExplainConfig { reply, .. } => {
                        if matches!(fault, Some(SyncFault::LoseExplainAck)) {
                            drop(reply);
                        } else {
                            let _ = reply.send(());
                        }
                    }
                    PeerManagerCommand::SequentialHonor {
                        setting: SequentialHonor::GracefulShutdown(_),
                        reply,
                        ..
                    }
                    | PeerManagerCommand::SequentialHonor {
                        setting: SequentialHonor::Blackhole(_),
                        reply,
                        ..
                    } => {
                        let _ = reply.send(Ok(()));
                    }
                    _ => {}
                }
            }
        });
        let (internal_tx, generation) = spawn_generation_mock(Vec::new(), Some(tags.clone()));

        let mut outcomes = Vec::with_capacity(reloads);
        for _ in 0..reloads {
            let returned = reload_config_recorded_with_internal(
                path.to_str().unwrap(),
                &current,
                live_grpc_tcp.as_ref(),
                live_grpc_uds.as_ref(),
                &peer_mgr_tx,
                Some(&internal_tx),
                None,
                None,
                trace.clone(),
                running_cluster_id,
            )
            .await;
            if let Some(config) = returned.as_ref() {
                assert_tier_authorized_test_config(config);
                assert_tier_authorized_test_config(&config.desired);
                current = config.runtime.clone();
            }
            outcomes.push(returned);
        }
        drop(peer_mgr_tx);
        drop(internal_tx);
        mock.await.unwrap();
        generation.await.unwrap();
        std::fs::remove_file(&path).ok();
        let tags = tags.lock().unwrap().clone();
        (outcomes, tags)
    }

    async fn drive_reload(
        initial_toml: &str,
        new_toml: &str,
    ) -> (SighupReloadOutcome, Vec<String>) {
        let (mut outcomes, tags) = drive_reloads(initial_toml, new_toml, 1).await;
        (outcomes.pop().unwrap(), tags)
    }

    /// LAN-888: a reload whose outbound prefix maxima equal the live
    /// ones must not touch the RIB at all — the closed channel here
    /// fails any attempted round-trip. A changed maximum must reach
    /// for the RIB and surface its unavailability.
    #[tokio::test]
    async fn unchanged_outbound_prefix_limits_skip_the_rib_preflight() {
        let (rib_tx, rib_rx) = mpsc::channel::<rustbgpd_rib::RibUpdate>(1);
        drop(rib_rx);
        let path = unique_temp_path("unchanged-generation-maxima");
        write_tier_test_config(&path, baseline_toml());
        let initial = load_tier_test_config(&path);
        write_tier_test_config(
            &path,
            &baseline_toml().replace("hold_time = 90", "hold_time = 45"),
        );
        let (internal, generation) = spawn_generation_mock(vec![GenerationReply::Applied], None);
        let (pm, _rx) = mpsc::channel(1);
        reload_config_generation(
            path.to_str().unwrap(),
            &initial,
            initial.global.telemetry.grpc_tcp.as_ref(),
            initial.global.telemetry.grpc_uds.as_ref(),
            &pm,
            &internal,
            Some(&rib_tx),
            None,
        )
        .await
        .expect("unchanged maxima need no RIB round trip");
        drop(internal);
        assert_eq!(generation.await.unwrap().len(), 1);
        std::fs::remove_file(path).unwrap();
        let live =
            Config::load_toml_with_diagnostics(baseline_toml(), "limits-preflight-live").unwrap();
        let desired_same =
            Config::load_toml_with_diagnostics(baseline_toml(), "limits-preflight-same").unwrap();
        apply_outbound_prefix_limits_if_changed(&rib_tx, &live, &desired_same)
            .await
            .expect("unchanged maxima must skip the RIB preflight entirely");

        let raised = baseline_toml().replace(
            "hold_time = 90",
            "hold_time = 90\nmax_prefixes_out_ipv4_unicast = 100",
        );
        let desired_raised =
            Config::load_toml_with_diagnostics(&raised, "limits-preflight-raised").unwrap();
        let error = apply_outbound_prefix_limits_if_changed(&rib_tx, &live, &desired_raised)
            .await
            .expect_err("changed maxima must attempt the RIB preflight");
        assert!(error.contains("RIB manager unavailable"), "{error}");
    }

    /// ADR-0096: an rpol-content-only reload is one generation whose
    /// candidate carries the new compiled registry (the executor re-resolves
    /// live chains against it) and adopts that registry into the returned
    /// snapshot; the TOML itself is byte-identical, so no session action
    /// is derived.
    #[tokio::test]
    async fn reload_rpol_content_change_syncs_registry() {
        let rpol_path = unique_temp_path("reload-rpol-file");
        std::fs::write(
            &rpol_path,
            "policy edge-in { term all { set local-pref 150; accept } }",
        )
        .unwrap();
        let toml = format!(
            "{}\n[policy]\nrpol_files = [{:?}]\nimport_chain = [\"edge-in\"]\n",
            baseline_toml(),
            rpol_path.to_str().unwrap(),
        );

        let path = unique_temp_path("reload-rpol-config");
        std::fs::write(&path, &toml).unwrap();
        let initial = Config::load_with_diagnostics(path.to_str().unwrap()).unwrap();
        let live_grpc_tcp = initial.global.telemetry.grpc_tcp.clone();
        let live_grpc_uds = initial.global.telemetry.grpc_uds.clone();

        // Edit ONLY the .rpol file; the TOML is unchanged.
        std::fs::write(
            &rpol_path,
            "policy edge-in { term all { set local-pref 250; accept } }",
        )
        .unwrap();

        let (peer_mgr_tx, _peer_mgr_rx) = mpsc::channel::<PeerManagerCommand>(64);
        let (internal_tx, generation) = spawn_generation_mock(Vec::new(), None);
        let returned = reload_config_generation(
            path.to_str().unwrap(),
            &initial,
            live_grpc_tcp.as_ref(),
            live_grpc_uds.as_ref(),
            &peer_mgr_tx,
            &internal_tx,
            None,
            None,
        )
        .await;
        drop(internal_tx);
        let calls = generation.await.unwrap();
        assert_eq!(calls.len(), 1, "an rpol-only edit is one generation");
        assert_eq!(calls[0].actions.len(), 0);

        // The returned snapshot resolves chains against the NEW
        // compiled registry: the edited local-pref value evaluates.
        let reloaded = returned.expect("reload completes");
        let chain = reloaded
            .import_chain()
            .expect("chain resolves")
            .expect("chain configured");
        let ctx = rustbgpd_policy::RouteContext {
            prefix: None,
            next_hop: None,
            extended_communities: &[],
            communities: &[],
            large_communities: &[],
            as_path_str: "",
            as_path: None,
            as_path_len: 0,
            origin_asn: None,
            validation_state: rustbgpd_wire::RpkiValidation::NotFound,
            aspa_state: rustbgpd_wire::AspaValidation::Unknown,
            peer_address: None,
            peer_asn: None,
            peer_group: None,
            route_type: None,
            family: None,
            evpn_route_type: None,
            local_pref: None,
            med: None,
        };
        let result = chain.evaluate(&ctx);
        assert_eq!(result.modifications.set_local_pref, Some(250));

        std::fs::remove_file(&path).ok();
        std::fs::remove_file(&rpol_path).ok();
    }

    #[tokio::test]
    async fn sequential_rpol_reload_round_trips_load_settings_in_one_pass() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("extra");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("lib.rpol"), "prefix-set lab { 192.0.2.0/24 }").unwrap();
        let entry = dir.path().join("entry.rpol");
        std::fs::write(
            &entry,
            "import \"lib.rpol\"\npolicy p { term t { if route.prefix in lab { accept } } }",
        )
        .unwrap();
        // Changing an existing listener selector forces the sequential route.
        let base = baseline_toml();
        let with_root = format!(
            "{}\n[policy]\nrpol_files = [{entry:?}]\nrpol_roots = [{root:?}]\n\
             rpol_max_graph_bytes = 2097152\nrequire_passing_tests = true\n",
            base.replace("hold_time = 90", "hold_time = 90\nttl_security = true")
        );
        for (from, to) in [(base, with_root.as_str()), (with_root.as_str(), base)] {
            let (result, tags) = drive_reload(from, to).await;
            let reloaded = result.expect("sequential reload completes");
            assert!(tags.iter().any(|tag| tag.starts_with("SyncRpolPolicies")));
            let desired = load_config_from_toml("rpol-desired", to);
            let exported = reloaded
                .effective_redacted()
                .effective_redacted_toml()
                .unwrap();
            let checked = Config::load_toml_with_diagnostics(&exported, "effective.toml")
                .expect("the effective config must resolve the same imports");
            assert_eq!(checked.policy, desired.policy);
            assert!(!config::diff_config(&reloaded, &desired).has_any_changes());

            // Commit a prior step so rejection returns the partial runtime
            // snapshot rather than a clean no-effect result.
            let mixed = format!("{to}\n[policy.explain]\nenabled = true\n");
            let (mut outcomes, _) = drive_reloads_with_policy_sync(
                from,
                &mixed,
                1,
                None,
                None,
                Some(SyncFault::RejectRpol),
            )
            .await;
            let partial = outcomes.pop().unwrap().expect("known partial authority");
            assert!(matches!(
                partial.completion,
                SighupCompletion::KnownPartial { .. }
            ));
            let mut expected = load_config_from_toml("rpol-prior", from).policy;
            expected.explain.enabled = true;
            assert_eq!(partial.policy, expected);
        }
    }

    /// LAN-300: the rpol reload identity covers the whole resolved
    /// module graph. Editing ONLY an imported leaf (main file and TOML
    /// byte-identical) reads as an rpol content change — the reload
    /// sends `SyncRpolPolicies` and the returned snapshot evaluates
    /// the new leaf content. Reloading again with nothing touched is
    /// content-equal: no command fires (the #775 skip's input).
    #[tokio::test]
    async fn reload_rpol_imported_leaf_edit_syncs_and_untouched_graph_is_a_noop() {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        let leaf_path = dir.join("leaf.rpol");
        std::fs::write(&leaf_path, "prefix-set drop-list { 127.0.0.0/8 le 32 }").unwrap();
        let main_path = dir.join("main.rpol");
        std::fs::write(
            &main_path,
            "import \"leaf.rpol\"\n\
             policy edge-in { term drop { if route.prefix in drop-list { reject } } }",
        )
        .unwrap();
        let toml = format!(
            "{}\n[policy]\nrpol_files = [{:?}]\nimport_chain = [\"edge-in\"]\n",
            baseline_toml(),
            main_path.to_str().unwrap(),
        );
        let path = dir.join("config.toml");
        std::fs::write(&path, &toml).unwrap();
        let initial = Config::load_with_diagnostics(path.to_str().unwrap()).unwrap();
        let live_grpc_tcp = initial.global.telemetry.grpc_tcp.clone();
        let live_grpc_uds = initial.global.telemetry.grpc_uds.clone();

        // Edit ONLY the imported leaf; main.rpol and the TOML are
        // byte-identical.
        std::fs::write(&leaf_path, "prefix-set drop-list { 192.0.2.0/24 le 32 }").unwrap();

        let run = |initial: Config| {
            let live_grpc_tcp = live_grpc_tcp.clone();
            let live_grpc_uds = live_grpc_uds.clone();
            let path = path.clone();
            async move {
                let (peer_mgr_tx, _peer_mgr_rx) = mpsc::channel::<PeerManagerCommand>(64);
                let (internal_tx, generation) = spawn_generation_mock(Vec::new(), None);
                let returned = reload_config_generation(
                    path.to_str().unwrap(),
                    &initial,
                    live_grpc_tcp.as_ref(),
                    live_grpc_uds.as_ref(),
                    &peer_mgr_tx,
                    &internal_tx,
                    None,
                    None,
                )
                .await;
                drop(internal_tx);
                let calls = generation.await.unwrap();
                (returned, calls.len())
            }
        };

        let (returned, generations) = run(initial).await;
        assert_eq!(
            generations, 1,
            "a leaf-module edit is an rpol content change and one generation"
        );
        let reloaded = returned.expect("reload completes");
        let chain = reloaded
            .import_chain()
            .expect("chain resolves")
            .expect("chain configured");
        let ctx = |addr: &str, len: u8| rustbgpd_policy::RouteContext {
            prefix: Some(rustbgpd_wire::Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(
                addr.parse().unwrap(),
                len,
            ))),
            next_hop: None,
            extended_communities: &[],
            communities: &[],
            large_communities: &[],
            as_path_str: "",
            as_path: None,
            as_path_len: 0,
            origin_asn: None,
            validation_state: rustbgpd_wire::RpkiValidation::NotFound,
            aspa_state: rustbgpd_wire::AspaValidation::Unknown,
            peer_address: None,
            peer_asn: None,
            peer_group: None,
            route_type: None,
            family: None,
            evpn_route_type: None,
            local_pref: None,
            med: None,
        };
        // The NEW leaf content decides: 192.0.2.0/24 now rejects,
        // 127.0.0.0/8 no longer does.
        assert_eq!(
            chain.evaluate(&ctx("192.0.2.0", 24)).action,
            rustbgpd_policy::PolicyAction::Deny
        );
        assert_eq!(
            chain.evaluate(&ctx("127.0.0.0", 8)).action,
            rustbgpd_policy::PolicyAction::Permit
        );

        // Round 2: nothing touched — the resolved graph is
        // content-equal, so no rpol sync (or any other command) fires.
        let (returned, generations) = run(reloaded.runtime.clone()).await;
        assert!(returned.is_some(), "no-op reload completes");
        assert_eq!(generations, 0, "untouched module graph is a no-op");
    }

    /// `[policy] require_passing_tests`: a SIGHUP candidate whose own
    /// in-language test fails is refused at candidate load with the knob on,
    /// before any generation is dispatched, and applied with the knob off. A
    /// passing candidate applies both ways.
    #[tokio::test]
    async fn reload_require_passing_tests_gates_failing_rpol_candidates() {
        let source = |guard: &str| {
            format!(
                "policy edge-in {{ term bogons {{ if route.prefix == {guard} {{ reject }} }} }}\n\
                 test edge-in-drops-loopback {{\n\
                     route {{ prefix 127.0.0.0/8 }}\n\
                     expect edge-in == reject\n\
                 }}\n"
            )
        };
        for require in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let dir = dir.path();
            let rpol_path = dir.join("edge.rpol");
            std::fs::write(&rpol_path, source("127.0.0.0/8")).unwrap();
            let toml = format!(
                "{}\n[policy]\nrpol_files = [{:?}]\nrequire_passing_tests = {require}\n\
                 import_chain = [\"edge-in\"]\n",
                baseline_toml(),
                rpol_path.to_str().unwrap(),
            );
            let path = dir.join("config.toml");
            std::fs::write(&path, &toml).unwrap();
            let initial = Config::load_with_diagnostics(path.to_str().unwrap()).unwrap();
            let live_grpc_tcp = initial.global.telemetry.grpc_tcp.clone();
            let live_grpc_uds = initial.global.telemetry.grpc_uds.clone();
            let run = |current: Config| {
                let live_grpc_tcp = live_grpc_tcp.clone();
                let live_grpc_uds = live_grpc_uds.clone();
                let path = path.clone();
                async move {
                    let (peer_mgr_tx, _peer_mgr_rx) = mpsc::channel::<PeerManagerCommand>(64);
                    let (internal_tx, generation) = spawn_generation_mock(Vec::new(), None);
                    let returned = reload_config_generation(
                        path.to_str().unwrap(),
                        &current,
                        live_grpc_tcp.as_ref(),
                        live_grpc_uds.as_ref(),
                        &peer_mgr_tx,
                        &internal_tx,
                        None,
                        None,
                    )
                    .await;
                    drop(internal_tx);
                    (returned, generation.await.unwrap().len())
                }
            };

            // A passing edit: a second bogon joins the guard and the
            // pinned route is still rejected.
            std::fs::write(
                &rpol_path,
                source("127.0.0.0/8 || route.prefix == 10.0.0.0/8"),
            )
            .unwrap();
            let (returned, generations) = run(initial).await;
            assert_eq!(generations, 1, "require={require}: passing edit applies");
            let current = returned.expect("passing candidate reloads").runtime;

            // A failing edit: the guard no longer covers the tested route.
            std::fs::write(&rpol_path, source("192.0.2.0/24")).unwrap();
            if require {
                let accepted = AcceptedConfigSnapshot::from_config_for_test(current.clone());
                let Err(error) = AcceptedConfigSnapshot::load_for_reload(
                    &path,
                    &accepted,
                    &current.policy.dataset_bindings,
                ) else {
                    panic!("a failing in-language test must refuse the candidate");
                };
                assert!(error.contains("edge.rpol"), "{error}");
                assert!(error.contains("test \"edge-in-drops-loopback\""), "{error}");
                assert!(error.contains("expected reject, got accept"), "{error}");
            } else {
                let (returned, generations) = run(current).await;
                assert_eq!(
                    generations, 1,
                    "knob off: the failing candidate still applies"
                );
                assert!(returned.is_some());
            }
        }
    }

    /// LAN-284: a REJECTED rpol sync must not publish the candidate
    /// registry to the runtime snapshot. Sessions created after the
    /// failed reload resolve chains from that snapshot, so it has to
    /// keep evaluating the OLD policy decision; the candidate survives
    /// only as on-disk intent and a subsequent successful reload adopts
    /// it. Asserted at decision level (evaluated local-pref), not
    /// registry-pointer level.
    #[expect(
        clippy::too_many_lines,
        reason = "one scenario drives two full reload rounds (rejected, then adopted) end to end"
    )]
    #[tokio::test]
    async fn reload_rpol_sync_failure_keeps_old_registry_until_a_successful_retry() {
        let rpol_path = unique_temp_path("reload-rpol-fail-file");
        std::fs::write(
            &rpol_path,
            "policy edge-in { term all { set local-pref 150; accept } }",
        )
        .unwrap();
        let toml = format!(
            "{}\n[policy]\nrpol_files = [{:?}]\nimport_chain = [\"edge-in\"]\n",
            baseline_toml(),
            rpol_path.to_str().unwrap(),
        );
        let path = unique_temp_path("reload-rpol-fail-config");
        std::fs::write(&path, &toml).unwrap();
        let initial = Config::load_with_diagnostics(path.to_str().unwrap()).unwrap();
        let live_grpc_tcp = initial.global.telemetry.grpc_tcp.clone();
        let live_grpc_uds = initial.global.telemetry.grpc_uds.clone();

        // Operator edits ONLY the .rpol file; the TOML is unchanged.
        std::fs::write(
            &rpol_path,
            "policy edge-in { term all { set local-pref 250; accept } }",
        )
        .unwrap();

        let ctx = rustbgpd_policy::RouteContext {
            prefix: None,
            next_hop: None,
            extended_communities: &[],
            communities: &[],
            large_communities: &[],
            as_path_str: "",
            as_path: None,
            as_path_len: 0,
            origin_asn: None,
            validation_state: rustbgpd_wire::RpkiValidation::NotFound,
            aspa_state: rustbgpd_wire::AspaValidation::Unknown,
            peer_address: None,
            peer_asn: None,
            peer_group: None,
            route_type: None,
            family: None,
            evpn_route_type: None,
            local_pref: None,
            med: None,
        };

        // Reload 1: the peer manager REJECTS the sync (its own two-phase
        // apply rolled back, so live sessions keep the old chains).
        let (peer_mgr_tx, _peer_mgr_rx) = mpsc::channel::<PeerManagerCommand>(64);
        let (internal_tx, generation) = spawn_generation_mock(
            vec![GenerationReply::RejectedNoEffect(
                "mid-apply chain resolution failed",
            )],
            None,
        );
        let rejected = reload_config_generation(
            path.to_str().unwrap(),
            &initial,
            live_grpc_tcp.as_ref(),
            live_grpc_uds.as_ref(),
            &peer_mgr_tx,
            &internal_tx,
            None,
            None,
        )
        .await;
        drop(internal_tx);
        assert_eq!(generation.await.unwrap().len(), 1);
        assert!(matches!(
            rejected,
            SighupReloadOutcome::CleanNoEffect(SighupReloadError::Failed(ReloadStepFailure {
                bucket: "generation.apply",
                error: ReloadStepError::Rejected(_),
                ..
            }))
        ));

        // A session created after the rejected no-effect reload still resolves
        // the OLD decision.
        let chain = initial
            .import_chain()
            .expect("chain resolves")
            .expect("chain configured");
        assert_eq!(chain.evaluate(&ctx).modifications.set_local_pref, Some(150));

        // Reload 2 (operator retries; peer manager now accepts): the
        // diff re-detects the on-disk candidate against the reverted
        // runtime snapshot and adopts it for everyone.
        let current = initial.clone();
        let (peer_mgr_tx, _peer_mgr_rx) = mpsc::channel::<PeerManagerCommand>(64);
        let (internal_tx, generation) = spawn_generation_mock(Vec::new(), None);
        let adopted = reload_config_generation(
            path.to_str().unwrap(),
            &current,
            live_grpc_tcp.as_ref(),
            live_grpc_uds.as_ref(),
            &peer_mgr_tx,
            &internal_tx,
            None,
            None,
        )
        .await
        .expect("retry reload completes");
        drop(internal_tx);
        assert_eq!(
            generation.await.unwrap().len(),
            1,
            "retry must re-detect the rpol change and apply it as one generation"
        );
        let chain = adopted
            .import_chain()
            .expect("chain resolves")
            .expect("chain configured");
        assert_eq!(chain.evaluate(&ctx).modifications.set_local_pref, Some(250));

        std::fs::remove_file(&path).ok();
        std::fs::remove_file(&rpol_path).ok();
    }

    fn baseline_toml() -> &'static str {
        static BASELINE: std::sync::OnceLock<String> = std::sync::OnceLock::new();
        BASELINE.get_or_init(|| {
            tier_authorized_uds_test_config(
                r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
hold_time = 90
"#,
            )
        })
    }

    fn load_config_from_toml(name: &str, toml: &str) -> Config {
        let path = unique_temp_path(name);
        write_tier_test_config(&path, toml);
        let config = Config::load_with_diagnostics(path.to_str().unwrap()).unwrap();
        assert_tier_authorized_test_config(&config);
        std::fs::remove_file(&path).ok();
        config
    }

    /// A supported append-only nonpreferred successor is an ordered live
    /// rotation; SIGHUP does not pin it, so the preview must route it
    /// sequentially rather than report a generation-class restart pin.
    #[test]
    fn diff_preview_routes_a_live_ao_rotation_sequentially() {
        let old = load_config_from_toml(
            "ao-live-old",
            &baseline_toml().replace(
                "hold_time = 90",
                "hold_time = 90\ntcp_ao = { key = \"old\", send_id = 1, recv_id = 11, algorithm = \"hmac(sha256)\" }",
            ),
        );
        let new = load_config_from_toml(
            "ao-live-new",
            &baseline_toml().replace(
                "hold_time = 90",
                r#"hold_time = 120
tcp_ao = [
  { key = "old", send_id = 1, recv_id = 11, algorithm = "hmac(sha256)" },
  { key = "successor", send_id = 2, recv_id = 12, algorithm = "hmac(sha256)" },
]"#,
            ),
        );
        let diff = config::diff_config_with(&old, &new, tcp_ao_live_rotation_candidate);
        assert!(diff.neighbor_tcp_ao_changed);
        assert!(
            !diff.neighbor_tcp_ao_pinned,
            "a supported live rotation must not be reported as pinned"
        );
        assert_eq!(
            diff.sighup_route,
            config::SighupReloadRoute::Sequential {
                reasons: vec!["TCP-AO keyring rotation".to_string()]
            }
        );
        assert!(diff.has_reload_applied_changes(), "hold_time applies");
        // The neighbor's own entry agrees with the summary.
        let impact = |diff: &config::ConfigDiff| {
            let json = config::config_diff_json_value(diff);
            let changes = &json["reload_applied"]["neighbors"]["changed"][0]["changes"];
            let ao = (changes.as_array().unwrap().iter()).find(|c| c["field"] == "tcp_ao");
            (
                json["summary"]["restart_required"].clone(),
                ao.unwrap()["impact"].clone(),
            )
        };
        assert_eq!(impact(&diff), (false.into(), "hot_applied".into()));
        let text = config::format_config_diff(&diff);
        assert!(
            text.contains("tcp_ao: <changed>  [live key rotation]"),
            "{text}"
        );
        let mut transaction = diff;
        transaction.expect_transaction_resets();
        assert_eq!(
            impact(&transaction),
            (true.into(), "restart_required".into())
        );
    }

    /// The `tcp_mss` pin keeps a protected neighbor that the file removes or
    /// withholds one that it adds, so the planner has no rotation left to
    /// run. A second neighbor's rotation still runs.
    #[test]
    fn diff_preview_plans_tcp_ao_after_the_tcp_mss_pin() {
        let key = |id: u8| {
            format!(
                r#"{{ key = "k{id}", send_id = {id}, recv_id = {id}, algorithm = "hmac(sha256)" }}"#
            )
        };
        let owner = format!(
            "\n[[neighbors]]\naddress = \"10.0.0.3\"\nremote_asn = 65003\ntcp_mss = 1200\ntcp_ao = {}\n",
            key(1)
        );
        let base = |keys: &str| {
            baseline_toml().replace(
                "hold_time = 90",
                &format!("hold_time = 90\ntcp_ao = {keys}"),
            )
        };
        let (one, two) = (key(1), format!("[{}, {}]", key(1), key(2)));
        let with_owner = |keys: &str| base(keys) + &owner;
        for (old, new, rotates) in [
            (with_owner(&one), base(&one), false),
            (base(&one), with_owner(&one), false),
            (with_owner(&one), base(&two), true),
        ] {
            let old = load_config_from_toml("ao-mss-old", &old);
            let mut new = load_config_from_toml("ao-mss-new", &new);
            let diff = config::diff_config_with(&old, &new, tcp_ao_live_rotation_candidate);
            assert!(diff.neighbor_tcp_ao_changed && diff.tcp_mss_changed);
            let families = config::SighupReloadFamilies::from_diff(&diff);
            assert_eq!(families.tcp_ao, rotates);
            let text = config::format_config_diff(&diff);
            assert_eq!(text.contains("tcp_ao rotation"), rotates, "{text}");
            // The same order as the reload itself.
            config::pin_reload_tcp_mss(&mut new, &old);
            let plan = prepare_tcp_ao_rotation_plan(&old, &new, &TcpAoRotationStatus::default());
            assert_eq!(matches!(plan, Ok(TcpAoReloadPlan::Rotation(_))), rotates);
            let json = config::config_diff_json_value(&diff);
            assert_eq!(json["restart_required"]["neighbor_tcp_ao_changed"], true);
            assert_eq!(json["reload_applied"]["neighbor_tcp_ao_changed"], rotates);
        }

        let range = |keys: &str| {
            format!(
                "{}\n[peer_groups.ranges]\n[[dynamic_neighbors]]\nprefix = \"192.0.2.0/24\"\n\
                 peer_group = \"ranges\"\nremote_asn = 65100\ntcp_ao = {keys}\n",
                baseline_toml()
            )
        };
        let old = load_config_from_toml("range-old", &range(&one));
        let new = load_config_from_toml("range-new", &(range(&two) + &owner));
        let diff = config::diff_config_with(&old, &new, tcp_ao_live_rotation_candidate);
        let json = config::config_diff_json_value(&diff);
        for (section, rotates) in [("reload_applied", true), ("restart_required", false)] {
            assert_eq!(json[section]["dynamic_neighbor_tcp_ao_changed"], rotates);
            assert_eq!(json[section]["neighbor_tcp_ao_changed"], !rotates);
        }
        let text = config::format_config_diff(&diff);
        assert!(
            text.contains("[[dynamic_neighbors]].tcp_ao rotation"),
            "{text}"
        );
        assert!(!text.contains("[[neighbors]].tcp_ao rotation"), "{text}");
    }

    #[test]
    fn tcp_ao_plan_accepts_only_append_only_nonpreferred_successor() {
        let initial = baseline_toml().replace(
            "hold_time = 90",
            "hold_time = 90\ntcp_ao = { key = \"old\", send_id = 1, recv_id = 11, algorithm = \"hmac(sha256)\" }",
        );
        let candidate = baseline_toml().replace(
            "hold_time = 90",
            r#"hold_time = 90
tcp_ao = [
  { key = "old", send_id = 1, recv_id = 11, algorithm = "hmac(sha256)" },
  { key = "successor", send_id = 2, recv_id = 12, algorithm = "hmac(sha256)" }
]"#,
        );
        let current = Config::load_toml_with_diagnostics(&initial, "current").unwrap();
        let desired = Config::load_toml_with_diagnostics(&candidate, "desired").unwrap();
        let plan =
            prepare_tcp_ao_rotation_plan(&current, &desired, &TcpAoRotationStatus::default())
                .unwrap();
        let TcpAoReloadPlan::Rotation(plan) = plan else {
            panic!("append-only successor should compile as a live generation");
        };
        assert_eq!(plan.generation.as_u64(), 2);
        assert_eq!(plan.static_keyrings.len(), 1);
        assert_eq!(plan.static_keyrings[0].1.0.len(), 2);
    }

    #[test]
    fn tcp_ao_plan_selects_installed_successor_and_reuses_awaiting_generation() {
        let current_toml = baseline_toml().replace(
            "hold_time = 90",
            r#"hold_time = 90
tcp_ao = [
  { key = "old", send_id = 1, recv_id = 11, algorithm = "hmac(sha256)" },
  { key = "successor", send_id = 2, recv_id = 12, algorithm = "hmac(sha256)" }
]"#,
        );
        let desired_toml = baseline_toml().replace(
            "hold_time = 90",
            r#"hold_time = 90
tcp_ao = [
  { key = "old", send_id = 1, recv_id = 11, algorithm = "hmac(sha256)", deprecated = true },
  { key = "successor", send_id = 2, recv_id = 12, algorithm = "hmac(sha256)", preferred = true }
]"#,
        );
        let current = Config::load_toml_with_diagnostics(&current_toml, "current").unwrap();
        let desired = Config::load_toml_with_diagnostics(&desired_toml, "desired").unwrap();
        let TcpAoReloadPlan::Rotation(plan) =
            prepare_tcp_ao_rotation_plan(&current, &desired, &TcpAoRotationStatus::default())
                .unwrap()
        else {
            panic!("installed successor selection should compile as a live generation");
        };
        assert_eq!(plan.operation, TcpAoRotationOperation::Selection);
        assert_eq!(plan.generation, TcpAoRotationGeneration::new(2).unwrap());

        let awaiting = TcpAoRotationStatus {
            desired: plan.generation,
            applied: TcpAoRotationGeneration::STARTUP,
            phase: TcpAoRotationPhase::AwaitingPeer,
            last_error: Some("awaiting successor traffic".to_string()),
        };
        let TcpAoReloadPlan::Rotation(retry) =
            prepare_tcp_ao_rotation_plan(&current, &desired, &awaiting).unwrap()
        else {
            panic!("awaiting selection should retain the same generation");
        };
        assert_eq!(retry.operation, TcpAoRotationOperation::Selection);
        assert_eq!(retry.generation, plan.generation);
        assert_eq!(retry.listener_keys, plan.listener_keys);
        assert_eq!(retry.static_keyrings, plan.static_keyrings);
    }

    #[tokio::test]
    async fn tcp_ao_awaiting_peer_acknowledges_baseline_authority_for_identical_retry() {
        let current_toml = baseline_toml().replace(
            "hold_time = 90",
            r#"hold_time = 90
tcp_ao = [
  { key = "old", send_id = 1, recv_id = 11, algorithm = "hmac(sha256)" },
  { key = "successor", send_id = 2, recv_id = 12, algorithm = "hmac(sha256)" }
]"#,
        );
        let desired_toml = baseline_toml().replace(
            "hold_time = 90",
            r#"hold_time = 90
tcp_ao = [
  { key = "old", send_id = 1, recv_id = 11, algorithm = "hmac(sha256)", deprecated = true },
  { key = "successor", send_id = 2, recv_id = 12, algorithm = "hmac(sha256)", preferred = true }
]"#,
        );
        let mut current = Config::load_toml_with_diagnostics(&current_toml, "current").unwrap();
        current.file_path = Some(PathBuf::from("/runtime/baseline.toml"));
        let mut desired = Config::load_toml_with_diagnostics(&desired_toml, "desired").unwrap();
        desired.file_path = Some(PathBuf::from("/operator/candidate.toml"));
        let desired_snapshot = AcceptedConfigSnapshot::from_config_for_test(desired.clone());
        let mut progress = SighupMutationProgress::new(None, false);
        progress.mark_accepted_effect();
        let detail = format!(
            "{} peer 10.0.0.2 has not observed successor traffic",
            crate::peer_manager::TCP_AO_AWAITING_PEER_PREFIX
        );

        let outcome = tcp_ao_awaiting_peer_outcome(
            &progress,
            current.clone(),
            &desired_snapshot,
            desired.file_path.as_ref(),
            ReloadStepError::Rejected(detail.clone()),
            ReloadDispatch::Replied(Ok(())),
        )
        .await;
        let SighupReloadOutcome::Acknowledged(authority) = outcome else {
            panic!("acknowledged awaiting-peer marker must not recovery-fence");
        };
        assert_eq!(authority.runtime.neighbors, current.neighbors);
        assert_eq!(authority.runtime.file_path, desired.file_path);
        assert_eq!(authority.desired.config().neighbors, desired.neighbors);
        let SighupCompletion::KnownPartial { failures } = &authority.completion else {
            panic!("awaiting-peer must retain a known-partial receipt");
        };
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].bucket, "tcp_ao.awaiting_peer");
        assert_eq!(failures[0].error.to_string(), detail);

        let metrics = BgpMetrics::new();
        let classified = crate::sighup_reload_metric_outcome(&Ok(Ok(authority.clone())));
        metrics.record_sighup_reload_outcome(classified);
        let family = metrics
            .registry()
            .gather()
            .into_iter()
            .find(|family| family.name() == "bgp_sighup_reload_outcomes_total")
            .expect("SIGHUP outcome family registered");
        let mut outcomes = std::collections::BTreeSet::new();
        for metric in family.get_metric() {
            let outcome = metric
                .get_label()
                .iter()
                .find(|label| label.name() == "outcome")
                .expect("outcome label")
                .value();
            assert!(outcomes.insert(outcome), "duplicate {outcome} row");
            let expected = if outcome == "known_partial" { 1.0 } else { 0.0 };
            assert!(
                (metric.get_counter().get_value() - expected).abs() < f64::EPSILON,
                "unexpected {outcome} SIGHUP outcome count"
            );
        }
        assert_eq!(
            outcomes,
            std::collections::BTreeSet::from([
                "complete",
                "known_partial",
                "rejected_no_effect",
                "task_failed",
            ])
        );

        let awaiting = TcpAoRotationStatus {
            desired: TcpAoRotationGeneration::new(2).unwrap(),
            applied: TcpAoRotationGeneration::STARTUP,
            phase: TcpAoRotationPhase::AwaitingPeer,
            last_error: Some("awaiting successor traffic".to_string()),
        };
        let TcpAoReloadPlan::Rotation(retry) = prepare_tcp_ao_rotation_plan(
            &authority.runtime,
            &authority.desired.config(),
            &awaiting,
        )
        .unwrap() else {
            panic!("acknowledged awaiting authority must retry the retained selection");
        };
        assert_eq!(retry.operation, TcpAoRotationOperation::Selection);
        assert_eq!(retry.generation, awaiting.desired);
    }

    #[tokio::test]
    async fn tcp_ao_awaiting_peer_marker_uncertainty_still_recovery_fences() {
        let current = Config::load_toml_with_diagnostics(baseline_toml(), "current").unwrap();
        let desired = AcceptedConfigSnapshot::from_config_for_test(current.clone());
        let mut progress = SighupMutationProgress::new(None, false);
        progress.mark_accepted_effect();
        let awaiting = || {
            ReloadStepError::Rejected(format!(
                "{} waiting",
                crate::peer_manager::TCP_AO_AWAITING_PEER_PREFIX
            ))
        };

        let lost = tcp_ao_awaiting_peer_outcome(
            &progress,
            current.clone(),
            &desired,
            current.file_path.as_ref(),
            awaiting(),
            ReloadDispatch::AcknowledgementLost,
        )
        .await;
        assert!(matches!(
            lost,
            SighupReloadOutcome::RecoveryFenced {
                reason: RuntimeConfigFenceReason::AcknowledgementLost,
                ..
            }
        ));
        for marker in [
            ReloadDispatch::NotAccepted(std::io::Error::other("listener stopped")),
            ReloadDispatch::Replied(Err(std::io::Error::other("generation rejected"))),
        ] {
            assert!(matches!(
                tcp_ao_awaiting_peer_outcome(
                    &progress,
                    current.clone(),
                    &desired,
                    current.file_path.as_ref(),
                    awaiting(),
                    marker,
                )
                .await,
                SighupReloadOutcome::RecoveryFenced {
                    reason: RuntimeConfigFenceReason::KnownDivergence,
                    ..
                }
            ));
        }
    }

    #[test]
    fn tcp_ao_plan_deletes_only_deprecated_unselected_keys_and_reuses_failure_generation() {
        let current_toml = baseline_toml().replace(
            "hold_time = 90",
            r#"hold_time = 90
tcp_ao = [
  { key = "old", send_id = 1, recv_id = 11, algorithm = "hmac(sha256)", deprecated = true },
  { key = "successor", send_id = 2, recv_id = 12, algorithm = "hmac(sha256)", preferred = true }
]"#,
        );
        let desired_toml = baseline_toml().replace(
            "hold_time = 90",
            r#"hold_time = 90
tcp_ao = [
  { key = "successor", send_id = 2, recv_id = 12, algorithm = "hmac(sha256)", preferred = true }
]"#,
        );
        let current = Config::load_toml_with_diagnostics(&current_toml, "current").unwrap();
        let desired = Config::load_toml_with_diagnostics(&desired_toml, "desired").unwrap();
        let TcpAoReloadPlan::Rotation(plan) =
            prepare_tcp_ao_rotation_plan(&current, &desired, &TcpAoRotationStatus::default())
                .unwrap()
        else {
            panic!("deprecated predecessor deletion should compile as a live generation");
        };
        assert_eq!(plan.operation, TcpAoRotationOperation::Delete);
        assert_eq!(plan.current_static_keyrings[0].1.0.len(), 2);
        assert_eq!(plan.static_keyrings[0].1.0.len(), 1);

        let failed = TcpAoRotationStatus {
            desired: plan.generation,
            applied: TcpAoRotationGeneration::STARTUP,
            phase: TcpAoRotationPhase::DeleteFailed,
            last_error: Some("injected session failure".to_string()),
        };
        let TcpAoReloadPlan::Rotation(retry) =
            prepare_tcp_ao_rotation_plan(&current, &desired, &failed).unwrap()
        else {
            panic!("failed deletion should retain its exact generation");
        };
        assert_eq!(retry.operation, TcpAoRotationOperation::Delete);
        assert_eq!(retry.generation, plan.generation);
        assert_eq!(retry.current_listener_keys, plan.current_listener_keys);
        assert_eq!(retry.listener_keys, plan.listener_keys);

        let unsafe_current = current_toml.replace("deprecated = true", "deprecated = false");
        let unsafe_current =
            Config::load_toml_with_diagnostics(&unsafe_current, "unsafe-current").unwrap();
        assert!(matches!(
            prepare_tcp_ao_rotation_plan(
                &unsafe_current,
                &desired,
                &TcpAoRotationStatus::default()
            )
            .unwrap(),
            TcpAoReloadPlan::Unsupported(_)
        ));

        let current_v6 = Config::load_toml_with_diagnostics(
            &current_toml.replace("10.0.0.2", "2001:db8::2"),
            "current-v6",
        )
        .unwrap();
        let desired_v6 = Config::load_toml_with_diagnostics(
            &desired_toml.replace("10.0.0.2", "2001:db8::2"),
            "desired-v6",
        )
        .unwrap();
        let TcpAoReloadPlan::Rotation(opposite_family) =
            prepare_tcp_ao_rotation_plan(&current_v6, &desired_v6, &TcpAoRotationStatus::default())
                .unwrap()
        else {
            panic!("opposite-family static deletion must still compile as a live generation");
        };
        assert_eq!(opposite_family.operation, TcpAoRotationOperation::Delete);
        // LAN-907: the generation carries the complete both-family listener
        // inventory; the transport layer routes the IPv6 owner to the IPv6
        // family socket instead of silently dropping it.
        assert_eq!(opposite_family.current_listener_keys.len(), 1);
        assert_eq!(
            opposite_family.current_listener_keys[0].peer.to_string(),
            "2001:db8::2"
        );
        assert_eq!(opposite_family.current_listener_keys[0].config.0.len(), 2);
        assert_eq!(opposite_family.listener_keys.len(), 1);
        assert_eq!(opposite_family.listener_keys[0].config.0.len(), 1);
        assert_eq!(opposite_family.current_static_keyrings[0].1.0.len(), 2);
        assert_eq!(opposite_family.static_keyrings[0].1.0.len(), 1);
    }

    #[test]
    fn tcp_ao_plan_reuses_failed_generation_and_rejects_selection_change() {
        let initial = baseline_toml().replace(
            "hold_time = 90",
            "hold_time = 90\ntcp_ao = { key = \"old\", send_id = 1, recv_id = 11, algorithm = \"hmac(sha256)\" }",
        );
        let candidate = baseline_toml().replace(
            "hold_time = 90",
            r#"hold_time = 90
tcp_ao = [
  { key = "old", send_id = 1, recv_id = 11, algorithm = "hmac(sha256)" },
  { key = "successor", send_id = 2, recv_id = 12, algorithm = "hmac(sha256)" }
]"#,
        );
        let current = Config::load_toml_with_diagnostics(&initial, "current").unwrap();
        let desired = Config::load_toml_with_diagnostics(&candidate, "desired").unwrap();
        let failed_generation = TcpAoRotationGeneration::new(2).unwrap();
        let status = TcpAoRotationStatus {
            desired: failed_generation,
            applied: TcpAoRotationGeneration::STARTUP,
            phase: TcpAoRotationPhase::AddOnlyFailed,
            last_error: Some("session apply failed".to_string()),
        };
        let TcpAoReloadPlan::Rotation(retry) =
            prepare_tcp_ao_rotation_plan(&current, &desired, &status).unwrap()
        else {
            panic!("failed add-only generation should remain retryable");
        };
        assert_eq!(retry.generation, failed_generation);

        let lost_marker_status = TcpAoRotationStatus {
            desired: failed_generation,
            applied: TcpAoRotationGeneration::STARTUP,
            phase: TcpAoRotationPhase::AddOnly,
            last_error: None,
        };
        let TcpAoReloadPlan::Rotation(retry) =
            prepare_tcp_ao_rotation_plan(&current, &desired, &lost_marker_status).unwrap()
        else {
            panic!("unacknowledged listener generation should remain retryable");
        };
        assert_eq!(retry.generation, failed_generation);

        let selected = candidate.replace(
            "algorithm = \"hmac(sha256)\" }\n]",
            "algorithm = \"hmac(sha256)\", preferred = true }\n]",
        );
        let selected = Config::load_toml_with_diagnostics(&selected, "selected").unwrap();
        assert!(matches!(
            prepare_tcp_ao_rotation_plan(&current, &selected, &TcpAoRotationStatus::default())
                .unwrap(),
            TcpAoReloadPlan::Unsupported(_)
        ));
    }

    #[test]
    fn tcp_ao_equal_config_recovers_unacknowledged_commit_then_allows_later_append() {
        let two_keys = baseline_toml().replace(
            "hold_time = 90",
            r#"hold_time = 90
tcp_ao = [
  { key = "old", send_id = 1, recv_id = 11, algorithm = "hmac(sha256)" },
  { key = "successor", send_id = 2, recv_id = 12, algorithm = "hmac(sha256)" }
]"#,
        );
        let current = Config::load_toml_with_diagnostics(&two_keys, "current").unwrap();
        let desired = Config::load_toml_with_diagnostics(&two_keys, "desired").unwrap();
        let generation_two = TcpAoRotationGeneration::new(2).unwrap();
        for phase in [
            TcpAoRotationPhase::AddOnly,
            TcpAoRotationPhase::AddOnlyFailed,
        ] {
            let unacknowledged = TcpAoRotationStatus {
                desired: generation_two,
                applied: TcpAoRotationGeneration::STARTUP,
                phase,
                last_error: (phase == TcpAoRotationPhase::AddOnlyFailed)
                    .then(|| "injected commit rejection".to_string()),
            };
            let TcpAoReloadPlan::Rotation(recovery) =
                prepare_tcp_ao_rotation_plan(&current, &desired, &unacknowledged).unwrap()
            else {
                panic!("equal config must recover the staged listener generation");
            };
            assert_eq!(recovery.generation, generation_two);
            assert_eq!(recovery.static_keyrings[0].1.0.len(), 2);
        }

        let three_keys = two_keys.replace(
            "  { key = \"successor\", send_id = 2, recv_id = 12, algorithm = \"hmac(sha256)\" }\n]",
            "  { key = \"successor\", send_id = 2, recv_id = 12, algorithm = \"hmac(sha256)\" },\n  { key = \"later\", send_id = 3, recv_id = 13, algorithm = \"hmac(sha256)\" }\n]",
        );
        let later = Config::load_toml_with_diagnostics(&three_keys, "later").unwrap();
        let committed = TcpAoRotationStatus {
            desired: generation_two,
            applied: generation_two,
            phase: TcpAoRotationPhase::Idle,
            last_error: None,
        };
        let TcpAoReloadPlan::Rotation(next) =
            prepare_tcp_ao_rotation_plan(&current, &later, &committed).unwrap()
        else {
            panic!("later append should not remain fenced after recovery");
        };
        assert_eq!(next.generation, TcpAoRotationGeneration::new(3).unwrap());
        assert_eq!(next.static_keyrings[0].1.0.len(), 3);
    }

    #[test]
    fn config_diff_json_includes_hot_applied_global_flags() {
        let old = load_config_from_toml("diff-json-old", baseline_toml());
        let new_toml = baseline_toml().replace(
            "listen_port = 179",
            "listen_port = 179\nhonor_graceful_shutdown = true\nhonor_blackhole = true",
        );
        let new = load_config_from_toml("diff-json-new", &new_toml);
        let diff = config::diff_config(&old, &new);
        let value = config::config_diff_json_value(&diff);

        assert_eq!(
            value["reload_applied"]["honor_graceful_shutdown_changed"],
            true
        );
        assert_eq!(value["reload_applied"]["honor_blackhole_changed"], true);
        assert_eq!(value["restart_required"]["global_changed"], false);
        assert_eq!(value["has_actionable_changes"], true);
    }

    #[test]
    fn config_diff_human_bucket_lists_hot_applied_global_flags() {
        let old = load_config_from_toml("diff-human-old", baseline_toml());
        let new_toml = baseline_toml().replace(
            "listen_port = 179",
            "listen_port = 179\nhonor_graceful_shutdown = true\nhonor_blackhole = true",
        );
        let new = load_config_from_toml("diff-human-new", &new_toml);
        let diff = config::diff_config(&old, &new);

        assert!(
            diff.has_reload_applied_changes(),
            "hot-applied global flags must keep the diff in the reload-applied bucket"
        );
        let rendered = config::format_config_diff(&diff);
        assert!(
            rendered.contains("Global hot-applied flags:"),
            "rendered diff should include the hot-applied flags bucket: {rendered}"
        );
        assert!(rendered.contains("honor_graceful_shutdown"), "{rendered}");
        assert!(rendered.contains("honor_blackhole"), "{rendered}");
    }

    #[tokio::test]
    async fn reload_updates_dynamic_neighbor_limit() {
        let desired = baseline_toml().replace(
            "listen_port = 179",
            "listen_port = 179\ndynamic_neighbor_limit = 17",
        );

        let (returned, tags) = drive_reload(baseline_toml(), &desired).await;
        let returned = returned.expect("limit-only reload should return a config");

        assert!(
            tags.is_empty(),
            "limit edit alone requires no peer-manager actor commands: {tags:?}"
        );
        assert_eq!(
            returned.global.dynamic_neighbor_limit,
            Some(17),
            "runtime snapshot must adopt the edited dynamic neighbor limit"
        );
        assert_eq!(
            returned.effective_dynamic_neighbor_limit(),
            17,
            "effective limit must reflect the edited value"
        );
        assert_eq!(
            returned.desired.global.dynamic_neighbor_limit,
            Some(17),
            "desired snapshot must match the edited value"
        );
    }

    #[tokio::test]
    async fn sequential_plan_includes_snapshot_limit_and_dialout_finalizer_effects() {
        let path = unique_temp_path("reload-finalizer-effects");
        let initial = format!(
            "{}\n[peer_groups.ranges]\nhold_time = 30\n",
            baseline_toml()
        );
        write_tier_test_config(&path, &initial);
        let current = load_tier_test_config(&path);
        let desired = format!(
            "{}\n[[dynamic_neighbors]]\nprefix = \"192.0.2.0/24\"\npeer_group = \"ranges\"\nremote_asn = 65100\n[gnmi_dialout]\n[[gnmi_dialout.targets]]\nname = \"collector\"\naddress = \"192.0.2.10:57400\"\npaths = [\"network-instances/network-instance[name=DEFAULT]/protocols/protocol[identifier=BGP][name=BGP]/bgp/neighbors/neighbor[neighbor-address=*]/state/session-state\"]\n",
            initial.replace(
                "listen_port = 179",
                "listen_port = 179\ndynamic_neighbor_limit = 17"
            )
        );
        write_tier_test_config(&path, &desired);
        let (peer_mgr_tx, mut peer_mgr_rx) = mpsc::channel(1);
        let trace: SighupReloadTraceHandle = Arc::new(Mutex::new(SighupReloadTrace::default()));
        let authority = reload_config_recorded(
            path.to_str().unwrap(),
            &current,
            current.global.telemetry.grpc_tcp.as_ref(),
            current.global.telemetry.grpc_uds.as_ref(),
            &peer_mgr_tx,
            None,
            None,
            Some(Arc::clone(&trace)),
        )
        .await
        .expect("validated finalizer-only candidate should stage");
        assert!(peer_mgr_rx.try_recv().is_err());
        assert_eq!(authority.runtime.global.dynamic_neighbor_limit, Some(17));
        assert_eq!(authority.runtime.dynamic_neighbors.len(), 1);
        assert_eq!(
            authority.runtime.gnmi_dialout,
            authority.desired.config().gnmi_dialout
        );
        assert_eq!(authority.dialout_targets.len(), 1);
        let trace = trace.lock().unwrap();
        assert_eq!(trace.route, Some("sequential"));
        assert!(trace.dynamic_limit_snapshot_pending);
        assert!(trace.dialout_targets_pending);
        for effect in [
            SighupEffect {
                bucket: "dynamic_neighbor_limit.apply",
                target: "[global]".to_string(),
            },
            SighupEffect {
                bucket: "gnmi_dialout.apply",
                target: "[gnmi_dialout]".to_string(),
            },
        ] {
            assert!(trace.planned.contains(&effect));
            assert!(!trace.applied.contains(&effect));
        }
        std::fs::remove_file(path).unwrap();
    }

    /// The sequential route owns the listener replacement, so its group step
    /// must not reach the RPC guard that refuses `md5_password` changes.
    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "one ordered sequential group MD5 scenario"
    )]
    async fn reload_sequential_group_md5_change_is_applied() {
        let initial = baseline_toml()
            .replace("hold_time = 90", "peer_group = \"edge\"\nhold_time = 90")
            .replace(
                "[[neighbors]]",
                "[peer_groups.edge]\nmd5_password = \"old-secret\"\n\n[[neighbors]]",
            );
        let desired = initial.replace(
            "md5_password = \"old-secret\"",
            "md5_password = \"new-secret\"",
        );
        let current = load_config_from_toml("group-md5-prior", &initial);
        let candidate = load_config_from_toml("group-md5-desired", &desired);
        let (peer_tx, mut peer_rx) = mpsc::channel(8);
        let peer_task = tokio::spawn(async move {
            let mut tags = Vec::new();
            while let Some(command) = peer_rx.recv().await {
                tags.push(cmd_tag(&command));
                match command {
                    PeerManagerCommand::SequentialSetPeerGroup { reply, .. } => {
                        let _ = reply.send(OwnedCatalogMutationOutcome::Success);
                    }
                    // The RPC guard: a sequential group step must not use it.
                    PeerManagerCommand::OwnedCatalogMutation { reply, .. } => {
                        let _ = reply.send(OwnedCatalogMutationOutcome::RejectedNoEffect(
                            CatalogMutationError::RestartRequired(
                                "peer group changes md5_password or ttl_security".to_string(),
                            ),
                        ));
                    }
                    PeerManagerCommand::ReconcilePeers { changed, reply, .. } => {
                        let effects = changed
                            .into_iter()
                            .map(|config| {
                                PeerReconcileEffect::Replaced(
                                    rustbgpd_api::peer_types::PeerKey::new(
                                        config.address,
                                        config.interface,
                                        None,
                                    ),
                                )
                            })
                            .collect();
                        let _ = reply.send(rustbgpd_api::peer_types::PeerReconcileOutcome {
                            effects,
                            ..Default::default()
                        });
                    }
                    PeerManagerCommand::BounceDynamicRangePeers { ranges, reply, .. } => {
                        assert!(ranges.is_empty(), "a reload resets no member");
                        let _ = reply
                            .send(rustbgpd_api::peer_types::DynamicPeerBounceOutcome::default());
                    }
                    other => panic!("unexpected sequential command: {}", cmd_tag(&other)),
                }
            }
            tags
        });
        let (accept_tx, _accept_rx) = mpsc::channel(1);
        let listener =
            rustbgpd_transport::BgpListener::bind("127.0.0.1:0".parse().unwrap(), accept_tx)
                .await
                .unwrap();
        let handle = listener.tcp_ao_rotation_handle();
        let listener_task = tokio::spawn(listener.run());
        let trace: SighupReloadTraceHandle = Arc::new(Mutex::new(SighupReloadTrace::default()));
        let outcome = reload_config_with_tcp_ao_recorded(
            SighupReloadPlan {
                running_cluster_id: None,
                baseline_runtime: current,
                desired: AcceptedConfigSnapshot::from_config_for_test(candidate),
                honor_redrive: HonorRedrive::default(),
            },
            None,
            None,
            &peer_tx,
            None,
            None,
            None,
            None,
            Some(&handle),
            None,
            Some(Arc::clone(&trace)),
        )
        .await;
        listener_task.abort();
        drop(peer_tx);
        let tags = peer_task.await.unwrap();
        outcome.expect("the group md5 change must settle with the listener converged");
        assert!(
            tags.contains(&"SequentialSetPeerGroup(edge)".to_string()),
            "{tags:?}"
        );
        let trace = trace.lock().unwrap();
        assert_eq!(trace.route, Some("sequential"));
        assert!(
            trace
                .applied
                .iter()
                .any(|e| e.bucket == "peer_group.change"),
            "the group step must be applied"
        );
        assert!(
            trace
                .applied
                .iter()
                .any(|e| e.bucket == "listener_auth.apply"),
            "the listener replacement must be applied"
        );
    }

    /// Refuse one outbound prefix-limit edit at `bucket`: its preflight, or
    /// its activation after an accepted preflight (admission drift).
    async fn refuse_prefix_limits(
        mut rib_rx: mpsc::Receiver<rustbgpd_rib::RibUpdate>,
        bucket: &'static str,
        generation: bool,
    ) {
        use rustbgpd_rib::RibUpdate::{ApplyOutboundPrefixLimits, StageOutboundPrefixLimits};

        let Some(rustbgpd_rib::RibUpdate::PrepareOutboundPrefixLimits { reply, .. }) =
            rib_rx.recv().await
        else {
            panic!("expected prefix-limit preparation");
        };
        if bucket == "prefix_limit.prepare" {
            reply.send(Err(Vec::new())).unwrap();
            return;
        }
        reply.send(Ok(())).unwrap();
        let ((true, Some(StageOutboundPrefixLimits { reply, .. }))
        | (
            false,
            Some(ApplyOutboundPrefixLimits {
                activate: true,
                reply,
                ..
            }),
        )) = (generation, rib_rx.recv().await)
        else {
            panic!("expected generation staging or sequential activation");
        };
        reply.send(Err("admission drift".to_string())).unwrap();
        assert!(
            rib_rx.recv().await.is_none(),
            "a refused activation leaves nothing to restore"
        );
    }

    #[tokio::test]
    async fn reload_sequential_failure_after_listener_auth_restores_inventory() {
        sequential_prefix_limit_refusal_restores_inventory("prefix_limit.prepare").await;
    }

    #[tokio::test]
    async fn reload_sequential_activation_drift_restores_inventory() {
        sequential_prefix_limit_refusal_restores_inventory("prefix_limit.activate").await;
    }

    /// A failure after `listener_auth.apply` on the sequential route restores
    /// the prior inventory before settling known-partial.
    #[expect(
        clippy::too_many_lines,
        reason = "the sequential reload harness keeps fixture, mock and assertions together"
    )]
    async fn sequential_prefix_limit_refusal_restores_inventory(bucket: &'static str) {
        let initial = baseline_toml().replace(
            "hold_time = 90",
            "hold_time = 90\nmd5_password = \"old-secret\"\nmax_prefixes_out_ipv4_unicast = 1000",
        );
        let desired = initial
            .replace(
                "md5_password = \"old-secret\"",
                "md5_password = \"new-secret\"",
            )
            .replace(
                "max_prefixes_out_ipv4_unicast = 1000",
                "max_prefixes_out_ipv4_unicast = 10",
            );
        let current = load_config_from_toml("restore-prior", &initial);
        let candidate = load_config_from_toml("restore-desired", &desired);
        let (peer_tx, mut peer_rx) = mpsc::channel(8);
        let peer_task = tokio::spawn(async move {
            while let Some(command) = peer_rx.recv().await {
                match command {
                    PeerManagerCommand::SequentialSetPeerGroup { reply, .. } => {
                        let _ = reply.send(OwnedCatalogMutationOutcome::Success);
                    }
                    other => panic!("unexpected sequential command: {}", cmd_tag(&other)),
                }
            }
        });
        let (rib_tx, rib_rx) = mpsc::channel(1);
        let rib_task = tokio::spawn(refuse_prefix_limits(rib_rx, bucket, false));
        let (accept_tx, _accept_rx) = mpsc::channel(1);
        let listener =
            rustbgpd_transport::BgpListener::bind("127.0.0.1:0".parse().unwrap(), accept_tx)
                .await
                .unwrap();
        let handle = listener.tcp_ao_rotation_handle();
        let listener_task = tokio::spawn(listener.run());
        let trace: SighupReloadTraceHandle = Arc::new(Mutex::new(SighupReloadTrace::default()));
        let outcome = reload_config_with_tcp_ao_recorded(
            SighupReloadPlan {
                running_cluster_id: None,
                baseline_runtime: current.clone(),
                desired: AcceptedConfigSnapshot::from_config_for_test(candidate.clone()),
                honor_redrive: HonorRedrive::default(),
            },
            None,
            None,
            &peer_tx,
            None,
            Some(&rib_tx),
            None,
            None,
            Some(&handle),
            None,
            Some(Arc::clone(&trace)),
        )
        .await;
        drop(rib_tx);
        drop(peer_tx);
        peer_task.await.unwrap();
        rib_task.await.unwrap();
        let SighupReloadOutcome::Acknowledged(authority) = outcome else {
            panic!("the failed sequential step must settle known-partial");
        };
        let SighupCompletion::KnownPartial { failures } = &authority.completion else {
            panic!("expected known-partial authority");
        };
        assert_eq!(
            authority.runtime.outbound_prefix_limits(),
            current.outbound_prefix_limits(),
            "a refused edit keeps the prior maxima in the partial authority"
        );
        assert!(
            failures.iter().any(|failure| failure.bucket == bucket),
            "{failures:?}"
        );
        {
            let trace = trace.lock().unwrap();
            assert_eq!(trace.route, Some("sequential"));
            assert!(
                trace
                    .planned
                    .iter()
                    .any(|e| e.bucket == "listener_auth.apply"),
                "the listener step was planned"
            );
            assert!(
                !trace
                    .applied
                    .iter()
                    .any(|e| e.bucket == "listener_auth.apply"),
                "the restore must unapply the listener step"
            );
        }
        // The restore really reached the listener, with the partial
        // authority's inventory (here the pre-reload set, because the group
        // step never ran).
        let prior_inventory = config::listener_inbound_auth_inventory(&current).unwrap();
        let candidate_inventory = config::listener_inbound_auth_inventory(&candidate).unwrap();
        assert_ne!(prior_inventory, candidate_inventory);
        assert_eq!(
            handle.last_inbound_auth_request(),
            Some(prior_inventory.clone()),
            "the restore must send the partial authority's inventory"
        );

        // The ticket's revert: SIGHUP the original file from the partial
        // authority and the listener converges (no replacement is planned).
        let (revert_tx, mut revert_rx) = mpsc::channel(8);
        let revert_task = tokio::spawn(async move {
            while let Some(command) = revert_rx.recv().await {
                match command {
                    PeerManagerCommand::SequentialSetPeerGroup { reply, .. }
                    | PeerManagerCommand::OwnedCatalogMutation { reply, .. } => {
                        let _ = reply.send(OwnedCatalogMutationOutcome::Success);
                    }
                    PeerManagerCommand::ReconcilePeers { reply, .. } => {
                        let _ = reply.send(rustbgpd_api::peer_types::PeerReconcileOutcome {
                            ..Default::default()
                        });
                    }
                    other => panic!("unexpected revert command: {}", cmd_tag(&other)),
                }
            }
        });
        let revert_trace: SighupReloadTraceHandle =
            Arc::new(Mutex::new(SighupReloadTrace::default()));
        let revert = reload_config_with_tcp_ao_recorded(
            SighupReloadPlan {
                running_cluster_id: None,
                baseline_runtime: authority.runtime.clone(),
                desired: AcceptedConfigSnapshot::from_config_for_test(current),
                honor_redrive: HonorRedrive::default(),
            },
            None,
            None,
            &revert_tx,
            None,
            None,
            None,
            None,
            Some(&handle),
            None,
            Some(Arc::clone(&revert_trace)),
        )
        .await;
        listener_task.abort();
        drop(revert_tx);
        revert_task.await.unwrap();
        revert.expect("reverting the file must settle");
        assert!(
            !revert_trace
                .lock()
                .unwrap()
                .planned
                .iter()
                .any(|e| e.bucket == "listener_auth.apply"),
            "the restored listener already matches the reverted file"
        );
        assert_eq!(
            handle.last_inbound_auth_request(),
            Some(prior_inventory),
            "the revert must not replace the listener again"
        );
    }

    /// A sequential reload activates the whole file's outbound maxima before
    /// it adds neighbors. When the peer manager refuses an added neighbor, its
    /// maximum must leave the RIB with it: the partial authority does not
    /// have the neighbor, so taking it out of the file changes nothing that a
    /// later reload could send, and a dynamic member at that address would
    /// keep a maximum that no configuration has.
    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "one scenario: refused add, corrected file, and the member's return"
    )]
    async fn a_refused_neighbor_add_leaves_no_outbound_maximum_in_the_rib() {
        use rustbgpd_api::peer_types::{
            PeerKey, PeerReconcileOutcome, ReconcileFailure, ReconcileFailureKind,
        };
        use rustbgpd_rib::PeerId;

        let keyed = |key: &str| {
            baseline_toml().replace(
                "hold_time = 90",
                &format!("hold_time = 90\nmd5_password = \"{key}\""),
            )
        };
        let initial = load_config_from_toml("refused-add-prior", &keyed("old-secret"));
        let candidate = load_config_from_toml(
            "refused-add-candidate",
            &format!(
                "{}\n[[neighbors]]\naddress = \"10.0.0.9\"\nremote_asn = 65001\n\
                 families = [\"ipv6_unicast\"]\nmax_prefixes_out_ipv6_unicast = 2\n",
                keyed("new-secret")
            ),
        );
        let corrected = load_config_from_toml("refused-add-corrected", &keyed("new-secret"));

        let (rib_tx, rib_rx) = mpsc::channel(64);
        let (_query_tx, query_rx) = mpsc::channel(1);
        let rib = tokio::spawn(
            rustbgpd_rib::RibManager::new(rib_rx, query_rx, None, None, BgpMetrics::new()).run(),
        );
        let (peer_tx, mut peer_rx) = mpsc::channel(8);
        let peer_task = tokio::spawn(async move {
            while let Some(command) = peer_rx.recv().await {
                let PeerManagerCommand::ReconcilePeers {
                    added,
                    removed,
                    changed,
                    reply,
                } = command
                else {
                    panic!("unexpected sequential command: {}", cmd_tag(&command));
                };
                assert_eq!((added.len(), removed.len(), changed.len()), (1, 0, 1));
                let _ = reply.send(PeerReconcileOutcome {
                    effects: vec![PeerReconcileEffect::Replaced(PeerKey::new(
                        changed[0].address,
                        None,
                        None,
                    ))],
                    failures: vec![ReconcileFailure {
                        kind: ReconcileFailureKind::Add,
                        peer: PeerKey::new(added[0].address, None, None),
                        error: "a dynamic peer that an operator disabled".to_string(),
                    }],
                    ..Default::default()
                });
            }
        });
        let (accept_tx, _accept_rx) = mpsc::channel(1);
        let listener =
            rustbgpd_transport::BgpListener::bind("127.0.0.1:0".parse().unwrap(), accept_tx)
                .await
                .unwrap();
        let handle = listener.tcp_ao_rotation_handle();
        let listener_task = tokio::spawn(listener.run());
        let reload = |baseline_runtime: Config, desired: Config| {
            reload_config_with_tcp_ao_recorded(
                SighupReloadPlan {
                    running_cluster_id: None,
                    baseline_runtime,
                    desired: AcceptedConfigSnapshot::from_config_for_test(desired),
                    honor_redrive: HonorRedrive::default(),
                },
                None,
                None,
                &peer_tx,
                None,
                Some(&rib_tx),
                None,
                None,
                Some(&handle),
                None,
                None,
            )
        };

        let SighupReloadOutcome::Acknowledged(partial) = reload(initial, candidate).await else {
            panic!("the refused add must settle known-partial");
        };
        assert!(matches!(
            partial.completion,
            SighupCompletion::KnownPartial { .. }
        ));
        assert_eq!(partial.runtime.neighbors.len(), 1, "the add did not apply");
        reload(partial.runtime.clone(), corrected)
            .await
            .expect("the corrected file settles");

        // The operator enables the dynamic member again.
        let source = PeerId::from_addr("10.0.0.2".parse().unwrap());
        let member = PeerId::from_addr("10.0.0.9".parse().unwrap());
        let _outbound = [
            register_ipv6_rib_peer(&rib_tx, source, 65002, true).await,
            register_ipv6_rib_peer(&rib_tx, member, 65001, false).await,
        ];
        announce_ipv6_blocks(&rib_tx, "10.0.0.2", 1..=3).await;
        let (reply, state) = oneshot::channel();
        rib_tx
            .send(rustbgpd_rib::RibUpdate::QueryPeerOutboundState {
                peer: member,
                reply,
            })
            .await
            .unwrap();
        let limits: Vec<_> = state
            .await
            .unwrap()
            .outbound_prefix_limits
            .into_iter()
            .map(|row| (row.family, row.limit))
            .collect();
        assert!(
            limits.iter().all(|(_, limit)| limit.is_none()),
            "no configuration gives the member a maximum: {limits:?}"
        );
        ipv6_outbound_row(&rib_tx, member, 3).await;

        listener_task.abort();
        drop(rib_tx);
        drop(peer_tx);
        peer_task.await.unwrap();
        rib.await.unwrap();
    }

    /// A dynamic member advertises up to the maximum of a neighbor that the
    /// reload then cannot add at its address. That is more than its group
    /// allows, and the group's maximum must return all the same, for it and
    /// for every other session. The member keeps its routes and gets no more.
    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "one scenario: raise, refused add, and the member above its maximum"
    )]
    async fn a_refused_neighbor_add_returns_the_maximum_a_live_member_is_above() {
        use rustbgpd_api::peer_types::{
            PeerKey, PeerReconcileOutcome, ReconcileFailure, ReconcileFailureKind,
        };
        use rustbgpd_rib::PeerId;

        let keyed = |key: &str| {
            format!(
                "{}\n[peer_groups.edge]\nmax_prefixes_out_ipv6_unicast = 1\n",
                baseline_toml().replace(
                    "hold_time = 90",
                    &format!("hold_time = 90\nmd5_password = \"{key}\""),
                )
            )
        };
        let initial = load_config_from_toml("member-above-prior", &keyed("old-secret"));
        let candidate = load_config_from_toml(
            "member-above-candidate",
            &format!(
                "{}\n[[neighbors]]\naddress = \"10.0.0.9\"\nremote_asn = 65001\n\
                 families = [\"ipv6_unicast\"]\nmax_prefixes_out_ipv6_unicast = 3\n",
                keyed("new-secret")
            ),
        );

        let (rib_tx, rib_rx) = mpsc::channel(64);
        let (_query_tx, query_rx) = mpsc::channel(1);
        let rib = tokio::spawn(
            rustbgpd_rib::RibManager::new(rib_rx, query_rx, None, None, BgpMetrics::new()).run(),
        );
        apply_outbound_prefix_limits(&rib_tx, &initial)
            .await
            .unwrap();
        let source = PeerId::from_addr("10.0.0.2".parse().unwrap());
        let [member, sibling] =
            ["10.0.0.9", "10.0.0.10"].map(|address| PeerId::from_addr(address.parse().unwrap()));
        let mut outbound = vec![register_ipv6_rib_peer(&rib_tx, source, 65002, true).await];
        for peer in [member, sibling] {
            rib_tx
                .send(rustbgpd_rib::RibUpdate::SetPeerPolicyContext {
                    peer,
                    session_id: 0,
                    peer_group: Some("edge".to_string()),
                })
                .await
                .unwrap();
            outbound.push(register_ipv6_rib_peer(&rib_tx, peer, 65001, false).await);
        }
        announce_ipv6_blocks(&rib_tx, "10.0.0.2", 1..=3).await;
        for peer in [member, sibling] {
            assert!(ipv6_outbound_row(&rib_tx, peer, 1).await.blocking);
        }

        let (peer_tx, mut peer_rx) = mpsc::channel(8);
        let rib_view = rib_tx.clone();
        let peer_task = tokio::spawn(async move {
            let Some(PeerManagerCommand::ReconcilePeers {
                added,
                changed,
                reply,
                ..
            }) = peer_rx.recv().await
            else {
                panic!("expected the neighbor reconcile");
            };
            // The member takes the new neighbor's room before the add fails.
            assert_eq!(ipv6_outbound_row(&rib_view, member, 3).await.limit, Some(3));
            let _ = reply.send(PeerReconcileOutcome {
                effects: vec![PeerReconcileEffect::Replaced(PeerKey::new(
                    changed[0].address,
                    None,
                    None,
                ))],
                failures: vec![ReconcileFailure {
                    kind: ReconcileFailureKind::Add,
                    peer: PeerKey::new(added[0].address, None, None),
                    error: "a dynamic peer that an operator disabled".to_string(),
                }],
                ..Default::default()
            });
        });
        let (accept_tx, _accept_rx) = mpsc::channel(1);
        let listener =
            rustbgpd_transport::BgpListener::bind("127.0.0.1:0".parse().unwrap(), accept_tx)
                .await
                .unwrap();
        let handle = listener.tcp_ao_rotation_handle();
        let listener_task = tokio::spawn(listener.run());
        let outcome = reload_config_with_tcp_ao_recorded(
            SighupReloadPlan {
                running_cluster_id: None,
                baseline_runtime: initial,
                desired: AcceptedConfigSnapshot::from_config_for_test(candidate),
                honor_redrive: HonorRedrive::default(),
            },
            None,
            None,
            &peer_tx,
            None,
            Some(&rib_tx),
            None,
            None,
            Some(&handle),
            None,
            None,
        )
        .await;
        listener_task.abort();
        peer_task.await.unwrap();
        let SighupReloadOutcome::Acknowledged(partial) = outcome else {
            panic!("the refused add must settle known-partial: {outcome:?}");
        };
        let SighupCompletion::KnownPartial { failures } = partial.completion else {
            panic!("expected known-partial authority");
        };
        let buckets: Vec<_> = failures.iter().map(|failure| failure.bucket).collect();
        assert_eq!(buckets, ["neighbors.reconcile"]);

        announce_ipv6_blocks(&rib_tx, "10.0.0.2", 4..=4).await;
        for (peer, usage) in [(member, 3), (sibling, 1)] {
            let row = ipv6_outbound_row(&rib_tx, peer, usage).await;
            assert_eq!((row.limit, row.blocking), (Some(1), true), "{row:?}");
        }
        drop((rib_tx, outbound));
        rib.await.unwrap();
    }

    /// The replacement of a neighbor fails after its removal, in a reload that
    /// changes no maximum. The partial authority does not have the neighbor,
    /// so its maximum must leave the RIB as well.
    #[tokio::test]
    async fn a_failed_replacement_takes_the_outbound_maximum_out_of_the_rib() {
        use rustbgpd_api::peer_types::{
            PeerKey, PeerReconcileOutcome, ReconcileFailure, ReconcileFailureKind,
        };
        use rustbgpd_rib::RibUpdate::RestoreOutboundPrefixLimits;

        let keyed = |key: &str| {
            let limited = format!(
                "hold_time = 90\nmd5_password = \"{key}\"\nmax_prefixes_out_ipv4_unicast = 6"
            );
            load_config_from_toml(
                "failed-replacement",
                &baseline_toml().replace("hold_time = 90", &limited),
            )
        };
        let (rib_tx, mut rib_rx) = mpsc::channel(4);
        let rib = tokio::spawn(async move {
            let mut maxima = None;
            while let Some(update) = rib_rx.recv().await {
                let RestoreOutboundPrefixLimits { config, reply, .. } = update else {
                    panic!("unexpected RIB update");
                };
                maxima = Some(config);
                reply.send(Ok(())).unwrap();
            }
            maxima
        });
        let (peer_tx, mut peer_rx) = mpsc::channel(4);
        let peers = tokio::spawn(async move {
            let Some(PeerManagerCommand::ReconcilePeers { changed, reply, .. }) =
                peer_rx.recv().await
            else {
                panic!("expected the replacement");
            };
            let peer = PeerKey::new(changed[0].address, None, None);
            let _ = reply.send(PeerReconcileOutcome {
                effects: vec![PeerReconcileEffect::RemovedForFailedReplacement(
                    peer.clone(),
                )],
                failures: vec![ReconcileFailure {
                    kind: ReconcileFailureKind::ChangeAdd,
                    peer,
                    error: "injected".to_string(),
                }],
                ..Default::default()
            });
        });
        let (accept_tx, _accept_rx) = mpsc::channel(1);
        let listener =
            rustbgpd_transport::BgpListener::bind("127.0.0.1:0".parse().unwrap(), accept_tx)
                .await
                .unwrap();
        let handle = listener.tcp_ao_rotation_handle();
        let listener_task = tokio::spawn(listener.run());
        let outcome = reload_config_with_tcp_ao_recorded(
            SighupReloadPlan {
                running_cluster_id: None,
                baseline_runtime: keyed("old-secret"),
                desired: AcceptedConfigSnapshot::from_config_for_test(keyed("new-secret")),
                honor_redrive: HonorRedrive::default(),
            },
            None,
            None,
            &peer_tx,
            None,
            Some(&rib_tx),
            None,
            None,
            Some(&handle),
            None,
            None,
        )
        .await;
        listener_task.abort();
        drop(rib_tx);
        peers.await.unwrap();
        let SighupReloadOutcome::Acknowledged(partial) = outcome else {
            panic!("the failed replacement must settle known-partial: {outcome:?}");
        };
        assert!(partial.runtime.neighbors.is_empty());
        assert_eq!(
            rib.await.unwrap(),
            Some(partial.runtime.outbound_prefix_limits())
        );
    }

    /// Going back to the partial authority's maxima undoes the reload's
    /// activation if these are the pre-reload maxima. A RIB that does not
    /// confirm them fences.
    #[tokio::test]
    async fn partial_settlement_gives_the_rib_the_partial_maxima() {
        use rustbgpd_rib::RibUpdate::RestoreOutboundPrefixLimits;

        #[derive(Clone, Copy, Debug, PartialEq)]
        enum Rib {
            Accepts,
            /// As well, but these are not the pre-reload maxima either.
            AcceptsPartly,
            LosesReply,
            Gone,
        }

        let current = load_config_from_toml("limits-settlement", baseline_toml());
        let applied = load_config_from_toml(
            "limits-settlement-applied",
            &format!(
                "{}\n[[neighbors]]\naddress = \"10.0.0.9\"\nremote_asn = 65001\n\
                 max_prefixes_out_ipv4_unicast = 2\n\
                 [peer_groups.edge]\nmax_prefixes_out_ipv4_unicast = 4\n",
                baseline_toml()
            ),
        )
        .outbound_prefix_limits();
        for rib in [Rib::Accepts, Rib::AcceptsPartly, Rib::LosesReply, Rib::Gone] {
            let (rib_tx, mut rib_rx) = mpsc::channel(4);
            let expected = current.outbound_prefix_limits();
            if rib == Rib::Gone {
                rib_rx.close();
            }
            let task = tokio::spawn(async move {
                if rib == Rib::Gone {
                    return;
                }
                let Some(RestoreOutboundPrefixLimits { config, reply, .. }) = rib_rx.recv().await
                else {
                    panic!("expected the partial maxima");
                };
                assert_eq!(config, expected);
                if rib != Rib::LosesReply {
                    reply.send(Ok(())).unwrap();
                }
            });
            let mut progress = SighupMutationProgress::new(None, true);
            let trace: SighupReloadTraceHandle = Arc::new(Mutex::new(SighupReloadTrace::default()));
            progress.trace = Some(Arc::clone(&trace));
            progress.record_applied("prefix_limit.activate", "[neighbors]");
            let prior = if rib == Rib::AcceptsPartly {
                rustbgpd_rib::OutboundPrefixLimitConfig {
                    groups: applied.groups.clone(),
                    ..Default::default()
                }
            } else {
                current.outbound_prefix_limits()
            };
            progress.outbound_limits_applied = Some((rib_tx, applied.clone(), prior));
            let outcome = acknowledge_partial(
                &progress,
                current.clone(),
                &AcceptedConfigSnapshot::from_config_for_test(current.clone()),
                ReloadStepFailure {
                    bucket: "neighbors.reconcile",
                    target: "10.0.0.9".to_string(),
                    error: ReloadStepError::Rejected("injected".to_string()),
                },
            )
            .await;
            drop(progress);
            task.await.unwrap();
            assert_eq!(
                trace.lock().unwrap().applied.is_empty(),
                rib == Rib::Accepts,
                "{rib:?}"
            );
            let authority = match (rib, outcome) {
                (Rib::LosesReply, SighupReloadOutcome::RecoveryFenced { reason, .. }) => {
                    assert_eq!(reason, RuntimeConfigFenceReason::AcknowledgementLost);
                    continue;
                }
                (Rib::Gone, SighupReloadOutcome::RecoveryFenced { reason, .. }) => {
                    assert_eq!(reason, RuntimeConfigFenceReason::KnownDivergence);
                    continue;
                }
                (
                    Rib::Accepts | Rib::AcceptsPartly,
                    SighupReloadOutcome::Acknowledged(authority),
                ) => authority,
                (_, outcome) => panic!("{rib:?}: {outcome:?}"),
            };
            let SighupCompletion::KnownPartial { failures } = authority.completion else {
                panic!("expected known-partial authority");
            };
            let buckets: Vec<_> = failures.iter().map(|failure| failure.bucket).collect();
            assert_eq!(buckets, ["neighbors.reconcile"]);
        }
    }

    /// The RIB has no maximum for a neighbor or peer group that the file
    /// removes. If the reload stops before the removal, the partial authority
    /// says so, and restoring the old file sends the old maxima again.
    #[test]
    fn activated_outbound_maxima_leave_with_a_removed_neighbor_or_group() {
        let mut working = load_config_from_toml(
            "limits-removed-prior",
            &format!(
                "{}\n[peer_groups.edge]\nmax_prefixes_out_ipv6_unicast = 20\n",
                baseline_toml().replace(
                    "hold_time = 90",
                    "hold_time = 90\nmax_prefixes_out_ipv4_unicast = 10"
                )
            ),
        );
        let desired = load_config_from_toml(
            "limits-removed-desired",
            &baseline_toml().replace("10.0.0.2", "10.0.0.3"),
        );
        assert_ne!(
            working.outbound_prefix_limits(),
            desired.outbound_prefix_limits()
        );
        copy_outbound_prefix_limit_fields(&mut working, &desired);
        assert_eq!(
            working.outbound_prefix_limits(),
            desired.outbound_prefix_limits()
        );
    }

    /// A restore whose reply is lost is an unknown outcome, not a proven
    /// failure: the reload fences known-divergence instead of claiming a
    /// clean rejection.
    #[tokio::test]
    async fn listener_restore_that_cannot_settle_fences_known_divergence() {
        let (accept_tx, _accept_rx) = mpsc::channel(1);
        let listener =
            rustbgpd_transport::BgpListener::bind("127.0.0.1:0".parse().unwrap(), accept_tx)
                .await
                .unwrap();
        let handle = listener.tcp_ao_rotation_handle();
        let listener_task = tokio::spawn(listener.run());
        listener_task.abort();
        let _ = listener_task.await;
        let current = load_config_from_toml("restore-fence", baseline_toml());
        let desired = AcceptedConfigSnapshot::from_config_for_test(current.clone());
        let mut progress = SighupMutationProgress::new(None, true);
        progress.listener_applied =
            Some((handle, (Vec::new(), Vec::new()), (Vec::new(), Vec::new())));
        let outcome = acknowledge_partial(
            &progress,
            current,
            &desired,
            ReloadStepFailure {
                bucket: "prefix_limit.prepare",
                target: String::new(),
                error: ReloadStepError::Rejected("injected".to_string()),
            },
        )
        .await;
        assert!(
            matches!(
                outcome,
                SighupReloadOutcome::RecoveryFenced {
                    reason: RuntimeConfigFenceReason::KnownDivergence,
                    ..
                }
            ),
            "a restore that cannot settle must fence"
        );
    }

    /// After a step that moves the group key into the partial authority, the
    /// listener must keep that inventory: restoring the pre-reload set would
    /// leave the socket and the adopted runtime disagreeing, and a retry of
    /// the fixed file would never converge.
    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "the sequential reload harness keeps fixture, mock and assertions together"
    )]
    async fn reload_sequential_restore_matches_the_partial_authority() {
        let initial = baseline_toml()
            .replace("hold_time = 90", "peer_group = \"edge\"\nhold_time = 90")
            .replace(
                "[[neighbors]]",
                "[peer_groups.edge]\nmd5_password = \"old-secret\"\n\n[[neighbors]]",
            );
        let desired = format!(
            "{}\n[[neighbors]]\naddress = \"10.0.0.3\"\nremote_asn = 65003\n",
            initial.replace(
                "md5_password = \"old-secret\"",
                "md5_password = \"new-secret\"",
            )
        );
        let current = load_config_from_toml("partial-prior", &initial);
        let candidate = load_config_from_toml("partial-candidate", &desired);
        let fixed = load_config_from_toml(
            "partial-fixed",
            &initial.replace(
                "md5_password = \"old-secret\"",
                "md5_password = \"new-secret\"",
            ),
        );
        let prior_inventory = config::listener_inbound_auth_inventory(&current).unwrap();
        let candidate_inventory = config::listener_inbound_auth_inventory(&candidate).unwrap();
        // The partial authority keeps the new group key but never adopts the
        // neighbor that failed to reconcile.
        let partial_inventory = config::listener_inbound_auth_inventory(&fixed).unwrap();
        assert_ne!(prior_inventory, partial_inventory);
        assert_ne!(partial_inventory, candidate_inventory);
        let (peer_tx, mut peer_rx) = mpsc::channel(8);
        let peer_task = tokio::spawn(async move {
            while let Some(command) = peer_rx.recv().await {
                match command {
                    PeerManagerCommand::SequentialSetPeerGroup { reply, .. }
                    | PeerManagerCommand::OwnedCatalogMutation { reply, .. } => {
                        let _ = reply.send(OwnedCatalogMutationOutcome::Success);
                    }
                    PeerManagerCommand::ReconcilePeers {
                        added,
                        changed,
                        reply,
                        ..
                    } => {
                        // The new neighbor fails; the group step already
                        // applied, so the partial authority carries the new
                        // key while the neighbor never joins.
                        let failures = added
                            .into_iter()
                            .chain(changed)
                            .map(|config| rustbgpd_api::peer_types::ReconcileFailure {
                                kind: rustbgpd_api::peer_types::ReconcileFailureKind::ChangeAdd,
                                peer: rustbgpd_api::peer_types::PeerKey::new(
                                    config.address,
                                    config.interface,
                                    None,
                                ),
                                error: "injected".to_string(),
                            })
                            .collect();
                        let _ = reply.send(rustbgpd_api::peer_types::PeerReconcileOutcome {
                            failures,
                            ..Default::default()
                        });
                    }
                    PeerManagerCommand::BounceDynamicRangePeers { ranges, reply, .. } => {
                        assert!(ranges.is_empty(), "a reload resets no member");
                        let _ = reply
                            .send(rustbgpd_api::peer_types::DynamicPeerBounceOutcome::default());
                    }
                    other => panic!("unexpected sequential command: {}", cmd_tag(&other)),
                }
            }
        });
        let (accept_tx, _accept_rx) = mpsc::channel(1);
        let listener =
            rustbgpd_transport::BgpListener::bind("127.0.0.1:0".parse().unwrap(), accept_tx)
                .await
                .unwrap();
        let handle = listener.tcp_ao_rotation_handle();
        let listener_task = tokio::spawn(listener.run());
        let trace: SighupReloadTraceHandle = Arc::new(Mutex::new(SighupReloadTrace::default()));
        let outcome = reload_config_with_tcp_ao_recorded(
            SighupReloadPlan {
                running_cluster_id: None,
                baseline_runtime: current.clone(),
                desired: AcceptedConfigSnapshot::from_config_for_test(candidate.clone()),
                honor_redrive: HonorRedrive::default(),
            },
            None,
            None,
            &peer_tx,
            None,
            None,
            None,
            None,
            Some(&handle),
            None,
            Some(Arc::clone(&trace)),
        )
        .await;
        let SighupReloadOutcome::Acknowledged(authority) = outcome else {
            panic!("the failed reconcile must settle known-partial");
        };
        assert!(matches!(
            authority.completion,
            SighupCompletion::KnownPartial { .. }
        ));
        assert_eq!(
            config::listener_inbound_auth_inventory(&authority.runtime).unwrap(),
            partial_inventory,
            "the partial authority keeps the applied group key without the failed neighbor"
        );
        assert_eq!(
            handle.last_inbound_auth_request(),
            Some(partial_inventory),
            "the listener is reconciled to the partial authority, not the pre-reload set"
        );
        // The reconciled set differs from the pre-reload one, so the new key
        // is still live and the record must keep the effect applied.
        assert!(
            trace
                .lock()
                .unwrap()
                .applied
                .iter()
                .any(|e| e.bucket == "listener_auth.apply"),
            "a live group key keeps listener_auth.apply applied in the record"
        );

        // The documented recovery: fix the failing neighbor, keep the key.
        let retry_trace: SighupReloadTraceHandle =
            Arc::new(Mutex::new(SighupReloadTrace::default()));
        let retry = reload_config_with_tcp_ao_recorded(
            SighupReloadPlan {
                running_cluster_id: None,
                baseline_runtime: authority.runtime.clone(),
                desired: AcceptedConfigSnapshot::from_config_for_test(fixed),
                honor_redrive: HonorRedrive::default(),
            },
            None,
            None,
            &peer_tx,
            None,
            None,
            None,
            None,
            Some(&handle),
            None,
            Some(Arc::clone(&retry_trace)),
        )
        .await;
        retry.expect("the fixed file must settle");
        assert!(
            !retry_trace
                .lock()
                .unwrap()
                .planned
                .iter()
                .any(|e| e.bucket == "listener_auth.apply"),
            "the retry must not need another listener replacement"
        );

        // The revert converges back to the original key.
        let revert_trace: SighupReloadTraceHandle =
            Arc::new(Mutex::new(SighupReloadTrace::default()));
        let revert = reload_config_with_tcp_ao_recorded(
            SighupReloadPlan {
                running_cluster_id: None,
                baseline_runtime: authority.runtime.clone(),
                desired: AcceptedConfigSnapshot::from_config_for_test(current),
                honor_redrive: HonorRedrive::default(),
            },
            None,
            None,
            &peer_tx,
            None,
            None,
            None,
            None,
            Some(&handle),
            None,
            Some(Arc::clone(&revert_trace)),
        )
        .await;
        listener_task.abort();
        drop(peer_tx);
        peer_task.await.unwrap();
        revert.expect("reverting the file must settle");
        assert!(
            revert_trace
                .lock()
                .unwrap()
                .planned
                .iter()
                .any(|e| e.bucket == "listener_auth.apply"),
            "reverting to the old key replaces the listener"
        );
        assert_eq!(
            handle.last_inbound_auth_request(),
            Some(prior_inventory),
            "the revert installs the original inventory"
        );
    }

    /// A restore whose command is accepted but never answered (the listener's
    /// control deadline expires) is an unknown outcome and fences.
    #[tokio::test(start_paused = true)]
    async fn listener_restore_timeout_fences_known_divergence() {
        let (accept_tx, _accept_rx) = mpsc::channel(1);
        // Bound but never run: the command queues and no reply arrives.
        let listener =
            rustbgpd_transport::BgpListener::bind("127.0.0.1:0".parse().unwrap(), accept_tx)
                .await
                .unwrap();
        let handle = listener.tcp_ao_rotation_handle();
        let current = load_config_from_toml("restore-timeout", baseline_toml());
        let desired = AcceptedConfigSnapshot::from_config_for_test(current.clone());
        let mut progress = SighupMutationProgress::new(None, true);
        progress.listener_applied =
            Some((handle, (Vec::new(), Vec::new()), (Vec::new(), Vec::new())));
        let outcome = acknowledge_partial(
            &progress,
            current,
            &desired,
            ReloadStepFailure {
                bucket: "prefix_limit.prepare",
                target: String::new(),
                error: ReloadStepError::Rejected("injected".to_string()),
            },
        )
        .await;
        drop(listener);
        assert!(
            matches!(
                outcome,
                SighupReloadOutcome::RecoveryFenced {
                    reason: RuntimeConfigFenceReason::KnownDivergence,
                    ..
                }
            ),
            "a timed-out restore must fence"
        );
    }

    /// The inventory comparison ignores order: a reconciled set equal to the
    /// applied set in a different order must not trigger a listener call, and
    /// the record keeps the effect because it is still on the listener.
    #[tokio::test]
    async fn reordered_listener_inventory_does_not_restore() {
        let toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
md5_password = "k2"

[[neighbors]]
address = "10.0.0.3"
remote_asn = 65003
md5_password = "k3"
"#;
        let config = load_config_from_toml("inventory-order", toml);
        let inventory = config::listener_inbound_auth_inventory(&config).unwrap();
        let mut applied = inventory.clone();
        applied.0.reverse();
        applied.1.reverse();
        assert_ne!(applied, inventory, "raw vectors differ by order");
        assert!(listener_inventory_matches(&applied, &inventory));
        // A different key set is not equal.
        let mut changed = inventory.clone();
        changed.0[0].prefix_len = 31;
        assert!(!listener_inventory_matches(&changed, &inventory));

        let (accept_tx, _accept_rx) = mpsc::channel(1);
        let listener =
            rustbgpd_transport::BgpListener::bind("127.0.0.1:0".parse().unwrap(), accept_tx)
                .await
                .unwrap();
        let handle = listener.tcp_ao_rotation_handle();
        let trace: SighupReloadTraceHandle = Arc::new(Mutex::new(SighupReloadTrace::default()));
        let mut progress = SighupMutationProgress::new(None, true);
        progress.trace = Some(Arc::clone(&trace));
        progress.record_applied("listener_auth.apply", "[neighbors]");
        progress.listener_applied = Some((handle.clone(), applied, inventory.clone()));
        let desired = AcceptedConfigSnapshot::from_config_for_test(config.clone());
        let log = CapturedLog::default();
        let _guard = log.capture();
        let outcome = acknowledge_partial(
            &progress,
            config,
            &desired,
            ReloadStepFailure {
                bucket: "policy.rpol.sync",
                target: String::new(),
                error: ReloadStepError::Rejected("injected".to_string()),
            },
        )
        .await;
        drop(listener);
        let text = log.text();
        assert!(
            text.contains(
                "config reload stopped at this step; settling the acknowledged partial runtime authority before another reload may begin"
            ),
            "{text}"
        );
        assert!(text.contains("bucket=\"policy.rpol.sync\""), "{text}");
        assert!(text.contains("target= "), "{text}");
        assert!(text.contains("error=injected"), "{text}");
        assert!(
            matches!(outcome, SighupReloadOutcome::Acknowledged(_)),
            "the step failure still settles as known-partial"
        );
        assert_eq!(
            handle.last_inbound_auth_request(),
            None,
            "an equal set in a different order must not replace the listener"
        );
        assert!(
            trace
                .lock()
                .unwrap()
                .applied
                .iter()
                .any(|e| e.bucket == "listener_auth.apply"),
            "the reload's listener effect is still live and must stay applied"
        );
    }

    #[tokio::test]
    async fn prefix_limit_rejection_leaves_planned_finalizer_effects_unstaged() {
        prefix_limit_refusal_is_clean("prefix_limit.prepare").await;
    }

    #[tokio::test]
    async fn prefix_limit_activation_drift_leaves_planned_finalizer_effects_unstaged() {
        prefix_limit_refusal_is_clean("prefix_limit.activate").await;
    }

    async fn prefix_limit_refusal_is_clean(bucket: &'static str) {
        let path = unique_temp_path("reload-prefix-limit-finalizer-plan");
        write_tier_test_config(&path, baseline_toml());
        let current = load_tier_test_config(&path);
        let candidate = format!(
            "{}\n[gnmi_dialout]\n[[gnmi_dialout.targets]]\nname = \"collector\"\naddress = \"192.0.2.10:57400\"\npaths = [\"network-instances/network-instance[name=DEFAULT]/protocols/protocol[identifier=BGP][name=BGP]/bgp/neighbors/neighbor[neighbor-address=*]/state/session-state\"]\n",
            baseline_toml()
                .replace(
                    "listen_port = 179",
                    "listen_port = 179\ndynamic_neighbor_limit = 17"
                )
                .replace(
                    "hold_time = 90",
                    "hold_time = 45\nmax_prefixes_out_ipv4_unicast = 100"
                )
        );
        write_tier_test_config(&path, &candidate);
        let desired = Arc::new(
            AcceptedConfigSnapshot::load_for_reload(
                &path,
                &AcceptedConfigSnapshot::from_config_for_test(current.clone()),
                &current.policy.dataset_bindings,
            )
            .unwrap(),
        );
        let (peer_mgr_tx, mut peer_mgr_rx) = mpsc::channel(1);
        let (internal_tx, mut internal_rx) = mpsc::channel(1);
        let (rib_tx, rib_rx) = mpsc::channel(1);
        let rib = tokio::spawn(refuse_prefix_limits(rib_rx, bucket, true));
        let trace: SighupReloadTraceHandle = Arc::new(Mutex::new(SighupReloadTrace::default()));
        let outcome = reload_config_with_tcp_ao_recorded(
            SighupReloadPlan {
                running_cluster_id: None,
                baseline_runtime: current.clone(),
                desired,
                honor_redrive: HonorRedrive::default(),
            },
            current.global.telemetry.grpc_tcp.as_ref(),
            current.global.telemetry.grpc_uds.as_ref(),
            &peer_mgr_tx,
            Some(&internal_tx),
            Some(&rib_tx),
            None,
            None,
            None,
            None,
            Some(Arc::clone(&trace)),
        )
        .await;
        drop(rib_tx);
        rib.await.unwrap();
        assert!(peer_mgr_rx.try_recv().is_err());
        assert!(internal_rx.try_recv().is_err());
        let SighupReloadOutcome::CleanNoEffect(SighupReloadError::Failed(failure)) = &outcome
        else {
            panic!("the refused edit must settle clean: {outcome:?}");
        };
        assert_eq!(failure.bucket, bucket);
        let trace = trace.lock().unwrap();
        assert_eq!(trace.route, Some("generation"));
        assert!(!trace.dynamic_limit_snapshot_pending);
        assert!(!trace.dialout_targets_pending);
        assert!(trace.applied.is_empty());
        for effect in [
            SighupEffect {
                bucket: "dynamic_neighbor_limit.apply",
                target: "[global]".to_string(),
            },
            SighupEffect {
                bucket: "gnmi_dialout.apply",
                target: "[gnmi_dialout]".to_string(),
            },
        ] {
            assert!(trace.planned.contains(&effect));
        }
        std::fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn mixed_reload_applies_neighbor_edit_and_updates_dynamic_neighbor_limit() {
        let initial = baseline_toml().replace(
            "listen_port = 179",
            "listen_port = 179\ndynamic_neighbor_limit = 100",
        );
        let desired = initial
            .replace(
                "dynamic_neighbor_limit = 100",
                "dynamic_neighbor_limit = 17",
            )
            .replace("hold_time = 90", "hold_time = 45");

        let (returned, tags) = drive_reloads(&initial, &desired, 2).await;

        assert_eq!(
            tags,
            vec!["ApplyReloadGeneration(hot=0,replace=1,add=0,remove=0)"],
            "the independently reloadable neighbor edit replaces the session once"
        );
        for returned in returned {
            let returned = returned.expect("mixed reload should return a config");
            assert_eq!(returned.neighbors[0].hold_time, Some(45));
            assert_eq!(
                returned.global.dynamic_neighbor_limit,
                Some(17),
                "mixed reload must advance the admission limit"
            );
            assert_eq!(
                returned.desired.global.dynamic_neighbor_limit,
                Some(17),
                "mixed reload must retain the edited limit as desired state"
            );
        }
    }

    #[tokio::test]
    async fn repeated_identical_reload_retains_updated_dynamic_neighbor_limit() {
        let initial = baseline_toml().replace(
            "listen_port = 179",
            "listen_port = 179\ndynamic_neighbor_limit = 100",
        );
        let desired = initial.replace(
            "dynamic_neighbor_limit = 100",
            "dynamic_neighbor_limit = 17",
        );
        let (returned, tags) = drive_reloads(&initial, &desired, 2).await;

        assert!(tags.is_empty(), "limit-only reloads must have no live work");
        for returned in returned {
            let returned = returned.expect("limit-only reload should return a config");
            assert_eq!(
                returned.global.dynamic_neighbor_limit,
                Some(17),
                "each runtime snapshot must retain the adopted admission limit"
            );
            assert_eq!(
                returned.desired.global.dynamic_neighbor_limit,
                Some(17),
                "desired snapshot must match"
            );
        }
    }

    /// Adding the first route-reflector client through SIGHUP derives a new
    /// `cluster_id`, but the RIB cannot start reflecting until a restart. The
    /// report uses the daemon's startup mode, not the TOML-rebuilt baseline,
    /// so every SIGHUP reports the restart entry until one happens.
    #[tokio::test]
    async fn reload_keeps_the_running_cluster_id_and_reports_every_sighup() {
        let initial = baseline_toml();
        let desired = initial
            .replace("remote_asn = 65002", "remote_asn = 65001")
            .replace(
                "hold_time = 90",
                "hold_time = 90\nroute_reflector_client = true",
            );
        let first_trace: SighupReloadTraceHandle =
            Arc::new(Mutex::new(SighupReloadTrace::default()));
        let (mut outcomes, _tags) =
            drive_reloads_traced(initial, &desired, 1, Some(Arc::clone(&first_trace))).await;
        let first = outcomes
            .pop()
            .expect("one reload")
            .expect("the RR client applies while the reported restart stays pending")
            .runtime;
        assert!(
            first.neighbors.iter().any(|neighbor| {
                neighbor.address == "10.0.0.2" && neighbor.route_reflector_client == Some(true)
            }),
            "the client flag applies"
        );
        assert_eq!(
            first_trace
                .lock()
                .unwrap()
                .pending_restart_required_fields
                .clone(),
            BTreeSet::from(["[global].cluster_id (derived)".to_string()])
        );

        // Production rebuilds the SIGHUP baseline from the peer manager's
        // runtime TOML. A fresh trace per reload proves the second SIGHUP
        // reports as well: with one shared insert-only trace the assertion
        // would pass even if only the first reload reported.
        let rebuilt = toml::to_string_pretty(&first).unwrap();
        let second_trace: SighupReloadTraceHandle =
            Arc::new(Mutex::new(SighupReloadTrace::default()));
        let (mut outcomes, _tags) =
            drive_reloads_traced(&rebuilt, &desired, 1, Some(Arc::clone(&second_trace))).await;
        let second = outcomes
            .pop()
            .expect("one reload")
            .expect("the identical SIGHUP applies")
            .runtime;
        assert!(second.neighbors.iter().any(|neighbor| {
            neighbor.address == "10.0.0.2" && neighbor.route_reflector_client == Some(true)
        }));
        assert_eq!(
            second_trace
                .lock()
                .unwrap()
                .pending_restart_required_fields
                .clone(),
            BTreeSet::from(["[global].cluster_id (derived)".to_string()]),
            "the second SIGHUP must report against the startup mode, not the rebuilt baseline"
        );
    }

    /// A daemon that started in RR mode already runs the candidate's mode; the
    /// enabling file is not a pending restart.
    #[tokio::test]
    async fn reload_with_a_running_cluster_id_does_not_report_a_derived_change() {
        let initial = baseline_toml();
        let desired = initial
            .replace("remote_asn = 65002", "remote_asn = 65001")
            .replace(
                "hold_time = 90",
                "hold_time = 90\nroute_reflector_client = true",
            );
        let trace: SighupReloadTraceHandle = Arc::new(Mutex::new(SighupReloadTrace::default()));
        let (mut outcomes, _tags) = drive_reloads_traced_with_running(
            initial,
            &desired,
            1,
            Some(Arc::clone(&trace)),
            Some(std::net::Ipv4Addr::new(10, 0, 0, 1)),
        )
        .await;
        let runtime = outcomes
            .pop()
            .expect("one reload")
            .expect("the client applies")
            .runtime;
        assert!(
            runtime
                .neighbors
                .iter()
                .any(|neighbor| neighbor.route_reflector_client == Some(true))
        );
        assert!(
            !trace
                .lock()
                .unwrap()
                .pending_restart_required_fields
                .contains("[global].cluster_id (derived)"),
            "the running mode already reflects"
        );
    }

    /// Daemon-wide identity and subsystem owners are created once at startup.
    /// A reload must retain that runtime identity while preserving the edited
    /// desired snapshot, including on a repeated identical SIGHUP. The
    /// runtime-added-neighbor assertion exercises the later consumer that made
    /// an unpinned ASN/router ID a live split-brain rather than mere metadata.
    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "one desired config and one assertion per pinned daemon-wide field"
    )]
    async fn reload_pins_daemon_wide_inventory_but_hot_applies_honor_knobs() {
        let desired = r#"
[global]
asn = 65100
router_id = "10.0.0.9"
listen_port = 1179
listen_addresses = ["127.0.0.2"]
cluster_id = "10.0.0.8"
worker_threads = 2
honor_graceful_shutdown = true
honor_blackhole = true
multipath_relax = true
link_bandwidth_weighted = true
fast_external_failover = false
warm_cache_checkpoint_on_shutdown = true
max_as_path_length = 901
gr_eor_replay_owners = ["gobgp-bridge"]
runtime_state_dir = "/tmp/rustbgpd-reload-edited"

[global.telemetry]
prometheus_addr = "127.0.0.1:19179"
log_format = "text"

[rpki]
[[rpki.cache_servers]]
address = "127.0.0.1:3323"

[bmp]
sys_name = "reload-edited"
[[bmp.collectors]]
address = "127.0.0.1:5000"

[mrt]
output_dir = "/tmp/rustbgpd-reload-mrt"
dump_interval = 60
compress = true
file_prefix = "edited"

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
hold_time = 90
"#;
        let startup = load_config_from_toml("daemon-pin-startup", baseline_toml());
        let declared = load_config_from_toml("daemon-pin-desired", desired);
        let (outcomes, tags) = drive_reloads(baseline_toml(), desired, 2).await;

        assert_eq!(
            tags,
            vec!["SetHonorGracefulShutdown(true)", "SetHonorBlackhole(true)"],
            "the two explicitly hot-applied global knobs must remain live while startup-owned \
             fields are pinned"
        );

        for outcome in outcomes {
            let reloaded = outcome.expect("daemon-wide restart-only reload must return snapshots");
            let runtime = &reloaded.runtime;
            assert_eq!(runtime.global.asn, startup.global.asn);
            assert_eq!(runtime.global.router_id, startup.global.router_id);
            assert_eq!(runtime.global.listen_port, startup.global.listen_port);
            assert_eq!(runtime.global.cluster_id, startup.global.cluster_id);
            assert_eq!(runtime.global.worker_threads, startup.global.worker_threads);
            assert_eq!(
                runtime.global.multipath_relax,
                startup.global.multipath_relax
            );
            assert_eq!(
                runtime.global.link_bandwidth_weighted,
                startup.global.link_bandwidth_weighted
            );
            assert_eq!(
                runtime.global.fast_external_failover,
                startup.global.fast_external_failover
            );
            assert_eq!(
                runtime.global.warm_cache_checkpoint_on_shutdown,
                startup.global.warm_cache_checkpoint_on_shutdown
            );
            assert_eq!(runtime.global.max_as_path_length, 750);
            assert_eq!(
                runtime.global.gr_eor_replay_owners,
                startup.global.gr_eor_replay_owners
            );
            assert_eq!(
                runtime.global.runtime_state_dir,
                startup.global.runtime_state_dir
            );
            let (live, boot) = (&runtime.global.telemetry, &startup.global.telemetry);
            assert_eq!(live.prometheus_addr, boot.prometheus_addr);
            assert_eq!(live.log_format, boot.log_format);
            assert_eq!(runtime.rpki, startup.rpki);
            assert_eq!(runtime.bmp, declared.bmp);
            assert_eq!(runtime.mrt, startup.mrt);
            assert!(runtime.global.honor_graceful_shutdown);
            assert!(runtime.global.honor_blackhole);

            assert_eq!(reloaded.desired.global, declared.global);
            assert_eq!(reloaded.desired.rpki, declared.rpki);
            assert_eq!(reloaded.desired.bmp, declared.bmp);
            assert_eq!(reloaded.desired.mrt, declared.mrt);

            let mut runtime_added = runtime.neighbors[0].clone();
            runtime_added.address = "10.0.0.3".to_string();
            runtime_added.remote_asn = 65003.into();
            let resolved = runtime
                .resolve_neighbor(&runtime_added)
                .expect("runtime-added peer must resolve from the pinned snapshot");
            assert_eq!(resolved.transport_config.peer.local_asn, startup.global.asn);
            assert_eq!(
                resolved.transport_config.peer.local_router_id,
                startup
                    .global
                    .router_id
                    .parse::<std::net::Ipv4Addr>()
                    .unwrap()
            );
        }
    }

    /// The reload matrix documents a restart-required section as an
    /// `ERROR`-level log line. Capture the reload's structured log output and
    /// pin the level, names and redaction for each subsystem.
    #[tokio::test]
    async fn reload_logs_restart_required_section_at_error_level() {
        use std::io::Write;
        use std::sync::{Arc, Mutex};

        #[derive(Clone)]
        struct Sink(Arc<Mutex<Vec<u8>>>);
        impl Write for Sink {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let sink = Sink(Arc::new(Mutex::new(Vec::new())));
        let writer_sink = sink.clone();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_writer(move || writer_sink.clone())
            .finish();
        // A thread-local default is enough: the reload runs on this thread
        // under the current-thread test runtime.
        let _guard = tracing::subscriber::set_default(subscriber);

        let initial = format!(
            "{}\n[[rpki.cache_servers]]\naddress = \"127.0.0.1:3323\"\nmd5_password = \"old-secret\"\n\
             [[bmp.collectors]]\naddress = \"127.0.0.1:5000\"\nreconnect_interval = 30\n\
             [mrt]\noutput_dir = \"/tmp/rustbgpd-mrt\"\ndump_interval = 60\n",
            baseline_toml()
        );
        let desired = initial
            .replace("old-secret", "new-secret")
            .replace("reconnect_interval = 30", "reconnect_interval = 45")
            .replace("dump_interval = 60", "dump_interval = 90");
        // Sibling tests may register the `[rpki]` restart-required callsite
        // without a subscriber. Warm it inside this scope, then refresh its
        // cached interest before measuring the real reload.
        let _ = drive_reload(&initial, &desired).await;
        tracing::callsite::rebuild_interest_cache();
        sink.0.lock().unwrap().clear();

        let (returned, tags) = drive_reload(&initial, &desired).await;
        returned.expect("restart-only reload must return the pinned runtime config");
        assert!(
            tags.is_empty(),
            "restart-only edits must not reconcile peers: {tags:?}"
        );

        let output = String::from_utf8(sink.0.lock().unwrap().clone()).expect("utf8 log output");
        assert!(!output.contains("old-secret"));
        assert!(!output.contains("new-secret"));
        assert!(!output.contains("[bmp] changed"));
        for (section, field) in [
            ("[rpki]", "cache_servers[0].md5_password"),
            ("[mrt]", "dump_interval"),
        ] {
            let message = format!("{section} changed — requires full restart to take effect");
            let line = output
                .lines()
                .find(|line| line.contains(&message))
                .unwrap_or_else(|| panic!("missing {section} restart error: {output}"));
            let json: serde_json::Value = serde_json::from_str(line).expect("structured log line");
            assert_eq!(json["level"], "ERROR");
            assert!(json["fields"]["fields"].as_str().unwrap().contains(field));
        }
        assert!(!output.contains("[global] changed"));
    }

    /// The `[global]` restart-required ERROR names each changed field with
    /// its old and new value, from the comparator `--diff` also uses.
    #[tokio::test]
    async fn reload_logs_restart_required_global_fields_by_name() {
        use std::io::Write;
        use std::sync::{Arc, Mutex};

        #[derive(Clone)]
        struct Sink(Arc<Mutex<Vec<u8>>>);
        impl Write for Sink {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let sink = Sink(Arc::new(Mutex::new(Vec::new())));
        let writer_sink = sink.clone();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_writer(move || writer_sink.clone())
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);

        let desired = baseline_toml()
            .replace(
                "router_id = \"10.0.0.1\"",
                "router_id = \"10.0.0.9\"\ncluster_id = \"10.255.0.1\"",
            )
            .replace("log_format = \"json\"", "log_format = \"text\"");
        assert_ne!(
            desired,
            baseline_toml(),
            "the edit must apply to the fixture"
        );
        // Warm the callsite inside this scope (see the `[rpki]` sibling).
        let _ = drive_reload(baseline_toml(), &desired).await;
        tracing::callsite::rebuild_interest_cache();
        sink.0.lock().unwrap().clear();

        let _ = drive_reload(baseline_toml(), &desired).await;

        let output = String::from_utf8(sink.0.lock().unwrap().clone()).expect("utf8 log output");
        let line = output
            .lines()
            .find(|line| line.contains("[global] changed — requires full restart to take effect"))
            .unwrap_or_else(|| {
                panic!("reload must emit the global restart-required line; captured: {output}")
            });
        let json: serde_json::Value = serde_json::from_str(line).expect("structured log line");
        assert_eq!(json["level"], "ERROR", "{line}");
        assert_eq!(
            json["fields"]["fields"],
            "cluster_id: (unset) → 10.255.0.1, router_id: 10.0.0.1 → 10.0.0.9, \
             telemetry.log_format: json → text",
            "{line}"
        );
    }

    #[tokio::test]
    async fn reload_rejects_peer_in_desired_only_listen_family_before_runtime_mutation() {
        let initial = baseline_toml().replace(
            "listen_port = 179",
            "listen_port = 179\nlisten_addresses = [\"127.0.0.2\"]",
        );
        let desired = initial.replace(
            "listen_addresses = [\"127.0.0.2\"]",
            "listen_addresses = [\"127.0.0.2\", \"::1\"]",
        ) + "\n[[neighbors]]\naddress = \"2001:db8::2\"\nremote_asn = 65003\n";
        let (returned, tags) = drive_reloads(&initial, &desired, 2).await;

        assert!(
            returned
                .iter()
                .all(|outcome| matches!(outcome, SighupReloadOutcome::CleanNoEffect(_))),
            "pinned runtime candidate omits IPv6"
        );
        assert!(
            tags.is_empty(),
            "invalid post-pin candidate must fail before actor mutation: {tags:?}"
        );
    }

    /// A SIGHUP that adds export `set_next_hop` to a policy bound to a VPN
    /// peer fails the candidate load (the `parse.preflight` clean no-effect
    /// rejection), before any runtime actor is asked to change; the running
    /// snapshot is untouched.
    #[test]
    fn reload_refuses_vpn_export_set_next_hop_at_candidate_load() {
        let initial = baseline_toml().replace(
            "hold_time = 90",
            "hold_time = 90\nfamilies = [\"ipv4_unicast\", \"l3vpn_ipv4_unicast\"]\n\
             export_policy_chain = [\"shared\"]",
        ) + "\n[policy.definitions.shared]\ndefault_action = \"permit\"\n";
        let current = load_config_from_toml("reload-vpn-nh-live", &initial);
        let path = unique_temp_path("reload-vpn-nh-desired");
        write_tier_test_config(
            &path,
            &format!(
                "{initial}\n[[policy.definitions.shared.statements]]\naction = \"permit\"\n\
                 match_as_path_length_ge = 0\nset_next_hop = \"self\"\n"
            ),
        );
        let accepted = AcceptedConfigSnapshot::from_config_for_test(current.clone());
        let Err(error) = AcceptedConfigSnapshot::load_for_reload(
            &path,
            &accepted,
            &current.policy.dataset_bindings,
        ) else {
            panic!("labeled/VPN export set_next_hop must be refused");
        };
        std::fs::remove_file(&path).ok();
        assert!(error.contains("l3vpn_ipv4_unicast"), "{error}");
        assert!(error.contains("export policy \"shared\""), "{error}");
        assert!(error.contains("neighbor 10.0.0.2"), "{error}");
        assert!(
            accepted.config_ref().policy.definitions["shared"]
                .statements
                .is_empty(),
            "the running snapshot keeps its policy"
        );
    }

    /// SIGHUP also refuses EVPN `set_next_hop` (`self` or IP) and RTC/BGP-LS
    /// `set_next_hop = "self"` at candidate load, leaving the running snapshot
    /// untouched.
    #[test]
    fn reload_refuses_evpn_and_rtc_export_set_next_hop_at_candidate_load() {
        for (family, next_hop) in [
            ("l2vpn_evpn", "self"),
            ("l2vpn_evpn", "192.0.2.9"),
            ("rtc", "self"),
            ("linkstate", "self"),
        ] {
            let initial = baseline_toml().replace(
                "hold_time = 90",
                &format!(
                    "hold_time = 90\nfamilies = [\"ipv4_unicast\", \"{family}\"]\n\
                     export_policy_chain = [\"shared\"]"
                ),
            ) + "\n[policy.definitions.shared]\ndefault_action = \"permit\"\n";
            let current = load_config_from_toml(&format!("reload-{family}-nh-live"), &initial);
            let path = unique_temp_path(&format!("reload-{family}-nh-desired"));
            write_tier_test_config(
                &path,
                &format!(
                    "{initial}\n[[policy.definitions.shared.statements]]\naction = \"permit\"\n\
                     match_as_path_length_ge = 0\nset_next_hop = \"{next_hop}\"\n"
                ),
            );
            let accepted = AcceptedConfigSnapshot::from_config_for_test(current.clone());
            let Err(error) = AcceptedConfigSnapshot::load_for_reload(
                &path,
                &accepted,
                &current.policy.dataset_bindings,
            ) else {
                panic!("{family} export set_next_hop = {next_hop} must be refused");
            };
            std::fs::remove_file(&path).ok();
            assert!(error.contains(family), "{family} {next_hop}: {error}");
            assert!(
                error.contains("export policy \"shared\""),
                "{family} {next_hop}: {error}"
            );
            assert!(
                accepted.config_ref().policy.definitions["shared"]
                    .statements
                    .is_empty(),
                "the running snapshot keeps its policy"
            );
        }
    }

    /// A SIGHUP that sets an unspecified next hop fails the candidate load and
    /// names the value; the running snapshot keeps its policy.
    #[test]
    fn reload_refuses_unspecified_set_next_hop_at_candidate_load() {
        let initial = baseline_toml().replace(
            "hold_time = 90",
            "hold_time = 90\nimport_policy_chain = [\"nh\"]",
        ) + "\n[policy.definitions.nh]\ndefault_action = \"permit\"\n";
        let current = load_config_from_toml("reload-unspecified-nh-live", &initial);
        let accepted = AcceptedConfigSnapshot::from_config_for_test(current.clone());
        for next_hop in ["0.0.0.0", "::"] {
            let path = unique_temp_path("reload-unspecified-nh-desired");
            write_tier_test_config(
                &path,
                &format!(
                    "{initial}\n[[policy.definitions.nh.statements]]\naction = \"permit\"\n\
                     match_as_path_length_ge = 0\nset_next_hop = \"{next_hop}\"\n"
                ),
            );
            let Err(error) = AcceptedConfigSnapshot::load_for_reload(
                &path,
                &accepted,
                &current.policy.dataset_bindings,
            ) else {
                panic!("set_next_hop = {next_hop:?} must be refused");
            };
            std::fs::remove_file(&path).ok();
            assert!(
                error.contains(&format!("invalid set_next_hop \"{next_hop}\"")),
                "{error}"
            );
        }
        assert!(
            accepted.config_ref().policy.definitions["nh"]
                .statements
                .is_empty(),
            "the running snapshot keeps its policy"
        );
    }

    #[tokio::test]
    async fn reload_bfd_attachment_uses_generation_without_bgp_replacement() {
        let initial = format!("{}\n[[bfd_profiles]]\nname = \"fast\"\n", baseline_toml());
        let desired = initial.replace(
            "hold_time = 90",
            "hold_time = 90\nbfd = { profile = \"fast\", strict = true }",
        );
        let (returned, tags) = drive_reload(&initial, &desired).await;
        let returned = returned.expect("existing-profile BFD attachment must reload");
        assert!(returned.neighbors[0].bfd.as_ref().unwrap().strict);
        assert_eq!(
            tags,
            vec!["ApplyReloadGeneration(hot=0,replace=0,add=0,remove=0)"]
        );
    }

    #[tokio::test]
    async fn reload_rejects_bfd_with_existing_neighbor_auth_before_any_command() {
        let initial = format!("{}\n[[bfd_profiles]]\nname = \"fast\"\n", baseline_toml());
        for auth in ["md5_password = \"secret\"", "ttl_security = true"] {
            let desired = initial.replace(
                "hold_time = 90",
                &format!("hold_time = 90\nbfd = {{ profile = \"fast\" }}\n{auth}"),
            );
            let (outcome, tags, calls) =
                drive_generation(&initial, &desired, GenerationReply::Applied).await;
            let SighupReloadOutcome::CleanNoEffect(SighupReloadError::Failed(failure)) = outcome
            else {
                panic!("BFD and existing-neighbor authentication must be rejected");
            };
            assert!(
                failure
                    .error
                    .to_string()
                    .contains("BFD member changes with listener MD5/GTSM changes")
            );
            assert!(tags.is_empty(), "no sequential mutation: {tags:?}");
            assert!(calls.is_empty(), "no generation mutation");
        }
    }

    /// SIGHUP still applies BFD add, edit, and remove on an interface-only
    /// neighbor through `ApplyReloadGeneration`, and now also rejects a
    /// compound interface-only BFD + listener-auth reload before any effect.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn reload_applies_interface_only_bfd_edits_through_generation() {
        let base = format!(
            "{}\n[[bfd_profiles]]\nname = \"fast\"\n\
             [[bfd_profiles]]\nname = \"slow\"\nmultiplier = 5\n",
            baseline_toml()
        );
        let with_swp1 = |bfd: &str| {
            format!("{base}\n[[neighbors]]\ninterface = \"swp1\"\nremote_asn = \"external\"\n{bfd}")
        };
        let none = with_swp1("");
        let fast = with_swp1("bfd = { profile = \"fast\" }\n");
        let slow = with_swp1("bfd = { profile = \"slow\" }\n");
        for (label, initial, desired, expected_profile) in [
            ("add", &none, &fast, Some("fast")),
            ("edit", &fast, &slow, Some("slow")),
            ("remove", &slow, &none, None),
        ] {
            let (returned, tags) = drive_reload(initial, desired).await;
            let returned = returned.expect("interface-only BFD edit must reload");
            let actual = returned
                .neighbors
                .interface_only_on("swp1")
                .and_then(|n| n.bfd.as_ref())
                .map(|b| b.profile.as_str());
            assert_eq!(actual, expected_profile, "{label}");
            assert_eq!(
                tags,
                vec!["ApplyReloadGeneration(hot=0,replace=0,add=0,remove=0)"],
                "{label}"
            );
        }

        // Compound with an existing-neighbor listener auth edit is rejected
        // cleanly before any actor mutation, matching addressed neighbors.
        for auth in ["md5_password = \"secret\"", "ttl_security = true"] {
            let auth_and_bfd = fast.replace("hold_time = 90", &format!("hold_time = 90\n{auth}"));
            let (outcome, tags, calls) =
                drive_generation(&none, &auth_and_bfd, GenerationReply::Applied).await;
            let SighupReloadOutcome::CleanNoEffect(SighupReloadError::Failed(failure)) = outcome
            else {
                panic!("interface-only BFD + {auth} must be rejected");
            };
            assert!(
                failure
                    .error
                    .to_string()
                    .contains("BFD member changes with listener MD5/GTSM changes"),
                "{auth}: {}",
                failure.error
            );
            assert!(tags.is_empty(), "{auth}: no sequential mutation: {tags:?}");
            assert!(calls.is_empty(), "{auth}: no generation mutation");
        }
    }

    /// ADR-0142: interface-only neighbors are reloaded, not pinned. Adding,
    /// editing and deleting one each reach the peer manager as one owned
    /// generation carrying the candidate set, and a refusal there is a
    /// clean, effect-free reload failure.
    #[tokio::test]
    async fn reload_applies_interface_only_neighbors_through_the_generation() {
        let swp1 = "\n[[neighbors]]\ninterface = \"swp1\"\nremote_asn = \"external\"\n";
        let swp2 = "\n[[neighbors]]\ninterface = \"swp2\"\nremote_asn = 65009\n";
        let base = baseline_toml();
        let cases = [
            (
                "add",
                base.to_string(),
                format!("{base}{swp1}"),
                vec!["swp1"],
            ),
            (
                "modify",
                format!("{base}{swp1}"),
                format!("{base}{}", swp1.replace("\"external\"", "65010")),
                vec!["swp1"],
            ),
            (
                "add and delete",
                format!("{base}{swp1}"),
                format!("{base}{swp2}"),
                vec!["swp2"],
            ),
            ("delete", format!("{base}{swp1}"), base.to_string(), vec![]),
        ];
        for (case, initial, desired, interfaces) in cases {
            // Mutation-red: pinning the running set sends the old one.
            let (outcome, tags, calls) =
                drive_generation(&initial, &desired, GenerationReply::Applied).await;
            let SighupReloadOutcome::Acknowledged(authority) = outcome else {
                panic!("{case}: the reload must apply");
            };
            assert!(
                matches!(authority.completion, SighupCompletion::Complete),
                "{case}: {:?}",
                authority.completion
            );
            assert_eq!(
                tags,
                ["ApplyReloadGeneration(hot=0,replace=0,add=0,remove=0)"],
                "{case}: no sequential step, no static session action"
            );
            let [call] = calls.as_slice() else {
                panic!("{case}: exactly one generation, got {}", calls.len());
            };
            let sent: Vec<&str> = call
                .candidate
                .neighbors
                .interface_only()
                .iter()
                .filter_map(|neighbor| neighbor.interface.as_deref())
                .collect();
            assert_eq!(sent, interfaces, "{case}");
            assert!(call.actions.is_empty(), "{case}: static sessions untouched");
        }

        // The peer manager's preflight refusal (CAP_NET_RAW, a duplicate
        // address) leaves nothing applied.
        let (outcome, tags, _) = drive_generation(
            base,
            &format!("{base}{swp1}"),
            GenerationReply::RejectedNoEffect(
                "interface-only neighbor discovery needs CAP_NET_RAW",
            ),
        )
        .await;
        let SighupReloadOutcome::CleanNoEffect(SighupReloadError::Failed(failure)) = outcome else {
            panic!("the refused generation must be a clean failure");
        };
        assert!(
            failure.error.to_string().contains("CAP_NET_RAW"),
            "{}",
            failure.error
        );
        assert!(
            tags.iter()
                .all(|tag| tag.starts_with("ApplyReloadGeneration")),
            "only the refused generation: {tags:?}"
        );
    }

    #[test]
    fn unnumbered_settings_stay_restart_required_and_interface_only_neighbors_reload() {
        let current: Config = toml::from_str(
            r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"

[[neighbors]]
interface = "swp1"
remote_asn = "external"

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
"#,
        )
        .unwrap();
        let mut candidate = current.clone();
        candidate.global.unnumbered = Some(config::UnnumberedConfig {
            router_advertisements: Some(false),
            ra_interval_secs: None,
        });
        let diff = config::diff_config(&current, &candidate);
        assert!(diff.unnumbered_changed);
        assert!(!diff.interface_only_neighbors_changed);
        assert!(diff.has_restart_required_changes());
        // Mutation-red: leaving [global.unnumbered] unpinned advances it.
        pin_unreconciled_daemon_runtime_fields(&mut candidate, &current);
        assert_eq!(candidate.global.unnumbered, None);

        // An interface-only edit is reload-applied and survives the pins.
        let mut candidate: Config = toml::from_str(
            &toml::to_string(&current)
                .unwrap()
                .replace("remote_asn = \"external\"", "remote_asn = 65009"),
        )
        .unwrap();
        let diff = config::diff_config(&current, &candidate);
        assert!(diff.interface_only_neighbors_changed);
        assert!(!diff.has_restart_required_changes());
        assert!(diff.has_reload_applied_changes());
        pin_unreconciled_daemon_runtime_fields(&mut candidate, &current);
        assert_eq!(
            candidate
                .neighbors
                .interface_only_on("swp1")
                .unwrap()
                .remote_asn,
            config::RemoteAsn::from(65009)
        );
    }

    /// A clamp lives on sockets created at startup, so an interface-only
    /// neighbor whose effective `tcp_mss` would change keeps its running
    /// record while the rest of the reload applies.
    #[test]
    fn an_interface_only_tcp_mss_change_keeps_the_running_neighbor() {
        let load = |extra: &str| -> Config {
            toml::from_str(&format!(
                "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n\
                 [global.telemetry]\nlog_format = \"json\"\n{extra}"
            ))
            .unwrap()
        };
        let swp1 = "[[neighbors]]\ninterface = \"swp1\"\nremote_asn = \"external\"\n";
        let current = load(swp1);
        let mut candidate = load(&format!(
            "{}[[neighbors]]\ninterface = \"swp2\"\nremote_asn = 65002\ntcp_mss = 1200\n",
            swp1.replace("\"external\"\n", "\"external\"\ntcp_mss = 1300\n")
        ));
        // Mutation-red: without the pin both clamps reach the running set.
        let (_, pinned) = config::pin_reload_tcp_mss(&mut candidate, &current);
        assert_eq!(pinned, ["swp1", "swp2"]);
        assert_eq!(
            candidate.neighbors.interface_only(),
            current.neighbors.interface_only()
        );
    }

    fn unnumbered_load(extra: &str) -> Config {
        toml::from_str(&format!(
            "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n\
             [global.telemetry]\nlog_format = \"json\"\n{extra}"
        ))
        .unwrap()
    }

    /// A new peer group's clamp reaches its first interface-only member: the
    /// member is held until restart, as a direct clamp is, even though the
    /// group's own clamp is pinned away.
    #[test]
    fn a_new_groups_clamp_holds_its_first_interface_only_member() {
        let swp1 = "[[neighbors]]\ninterface = \"swp1\"\nremote_asn = \"external\"\n";
        let current = unnumbered_load(swp1);
        let mut candidate = unnumbered_load(&format!(
            "[peer_groups.clamped]\ntcp_mss = 1300\n{swp1}\
             [[neighbors]]\ninterface = \"swp9\"\nremote_asn = \"external\"\n\
             peer_group = \"clamped\"\n"
        ));
        // Mutation-red: reading the differences after the static pin, which
        // clears the new group's clamp, admits swp9 unclamped.
        let (static_pinned, pinned) = config::pin_reload_tcp_mss(&mut candidate, &current);
        assert!(static_pinned, "the new group's clamp is pinned");
        assert_eq!(pinned, ["swp9"]);
        assert!(candidate.neighbors.interface_only_on("swp9").is_none());
        assert_eq!(candidate.peer_groups["clamped"].tcp_mss, None);
        candidate.validate().unwrap();
    }

    #[test]
    fn same_clamp_static_move_rechecks_the_restored_group() {
        let make = |group: &str, extra: &str, desc: &str| {
            baseline_toml().replace(
                "hold_time = 90",
                &format!("hold_time = 90\npeer_group = \"{group}\""),
            ) + &format!(
                "\n[peer_groups.a]\ntcp_mss = 1300\n{extra}\n[[neighbors]]\naddress = \"10.0.0.3\"\nremote_asn = 65003\ndescription = \"{desc}\"\n"
            )
        };
        let current = load_config_from_toml("mss-a", &make("a", "", "old"));
        let mut next = load_config_from_toml(
            "mss-b",
            &make("b", "[peer_groups.b]\ntcp_mss = 1300", "new"),
        );
        assert!(config::pin_reload_tcp_mss(&mut next, &current).0);
        next.validate().unwrap();
        assert_eq!(next.peer_groups["b"].tcp_mss, None);
        let member = next
            .neighbors
            .iter()
            .find(|n| n.address == "10.0.0.2")
            .unwrap();
        assert_eq!(member.peer_group.as_deref(), Some("a"));
        assert_eq!(
            next.resolve_neighbor(member)
                .unwrap()
                .transport_config
                .tcp_mss,
            Some(1300)
        );
        let actions = config::plan_reload_peer_actions(&current, &next).unwrap();
        assert_eq!(actions.len(), 1);
        assert_eq!(actions[0].key.address.to_string(), "10.0.0.3");
        assert_eq!(actions[0].kind, config::ReloadPeerActionKind::HotUpdate);
    }

    /// A move to a new group with the same clamp differs only after the
    /// static pin clears that group's clamp: the neighbor keeps its running
    /// record (and its clamp) until restart instead of rebinding unclamped.
    #[test]
    fn a_move_to_a_new_group_with_the_same_clamp_keeps_the_running_neighbor() {
        let member = |group: &str| {
            format!(
                "[[neighbors]]\ninterface = \"swp1\"\nremote_asn = \"external\"\n\
                 peer_group = \"{group}\"\n"
            )
        };
        let current = unnumbered_load(&format!("[peer_groups.a]\ntcp_mss = 1300\n{}", member("a")));
        let mut candidate = unnumbered_load(&format!(
            "[peer_groups.a]\ntcp_mss = 1300\n[peer_groups.b]\ntcp_mss = 1300\n{}",
            member("b")
        ));
        // Mutation-red: comparing only before the static pin pins nothing,
        // and swp1 moves to `b`, whose clamp the static pin cleared.
        let (static_pinned, pinned) = config::pin_reload_tcp_mss(&mut candidate, &current);
        assert!(static_pinned, "the new group's clamp is pinned");
        assert_eq!(pinned, ["swp1"]);
        assert_eq!(
            candidate.neighbors.interface_only_on("swp1"),
            current.neighbors.interface_only_on("swp1"),
            "running record kept"
        );
        candidate.validate().unwrap();
    }

    /// A clamped interface-only neighbor kept for restart keeps its peer
    /// group even when the candidate removes that unclamped group, so the
    /// rest of the reload still validates and applies.
    #[test]
    fn a_kept_interface_only_neighbor_keeps_its_removed_group() {
        let current = unnumbered_load(
            "[peer_groups.fabric]\nhold_time = 30\n\
             [[neighbors]]\ninterface = \"swp1\"\nremote_asn = \"external\"\n\
             peer_group = \"fabric\"\ntcp_mss = 1400\n",
        );
        let mut candidate =
            unnumbered_load("[[neighbors]]\ninterface = \"swp2\"\nremote_asn = \"external\"\n");
        let (static_pinned, pinned) = config::pin_reload_tcp_mss(&mut candidate, &current);
        assert!(!static_pinned, "no group clamp changed");
        assert_eq!(pinned, ["swp1"]);
        // Mutation-red: without restoring the group the candidate fails to
        // validate and the whole reload is rejected.
        assert_eq!(
            candidate.peer_groups["fabric"],
            current.peer_groups["fabric"]
        );
        candidate.validate().unwrap();
        assert!(candidate.neighbors.interface_only_on("swp1").is_some());
        assert!(candidate.neighbors.interface_only_on("swp2").is_some());
    }

    /// BMP identity rules stay fail-closed for static same-address neighbors:
    /// adding the pair under a refusing collector, or enabling a refusing
    /// collector over the pair, is refused at load. Dropping the collectors or
    /// switching every collector to `exclude` in the same reload as the pair
    /// is live and takes the generation route.
    #[tokio::test]
    async fn reload_applies_bmp_identity_relaxation_with_same_address_neighbors() {
        let refuse = "\n[bmp]\n[[bmp.collectors]]\naddress = \"127.0.0.1:11019\"\n";
        let exclude = "\n[bmp]\n[[bmp.collectors]]\naddress = \"127.0.0.1:11019\"\non_identity_conflict = \"exclude\"\n";
        let neighbor = |interface: &str| {
            format!(
                "\n[[neighbors]]\naddress = \"fe80::1\"\ninterface = \"{interface}\"\nremote_asn = 65009\n"
            )
        };
        let (eth0, loopback) = (neighbor("eth0"), neighbor("lo"));
        let base = baseline_toml();
        let names_both_and_bmp = |error: &str| {
            assert!(error.contains("fe80::1%eth0 and fe80::1%lo"), "{error}");
            assert!(error.contains("BMP"), "{error}");
        };
        // A second neighbor under a refusing collector, and a refusing collector
        // over an existing pair, are refused at load before any effect.
        for (initial, desired) in [
            (
                format!("{base}{eth0}{refuse}"),
                format!("{base}{eth0}{loopback}{refuse}"),
            ),
            (
                format!("{base}{eth0}{loopback}"),
                format!("{base}{eth0}{loopback}{refuse}"),
            ),
        ] {
            let path = unique_temp_path("same-address-bmp");
            write_tier_test_config(&path, &initial);
            let current = Config::load_with_diagnostics(path.to_str().unwrap()).unwrap();
            write_tier_test_config(&path, &desired);
            let prior = AcceptedConfigSnapshot::from_config_for_test(current.clone());
            let Err(error) = AcceptedConfigSnapshot::load_for_reload(
                &path,
                &prior,
                &current.policy.dataset_bindings,
            ) else {
                panic!("the reload file must be refused");
            };
            names_both_and_bmp(&error);
        }
        // Dropping the refusing collector in the same reload as the pair is
        // live and runs on the generation route.
        let diff = config::diff_config(
            &load_config_from_toml("same-address-old", &format!("{base}{eth0}{refuse}")),
            &load_config_from_toml("same-address-new", &format!("{base}{eth0}{loopback}")),
        );
        assert_eq!(diff.sighup_route, config::SighupReloadRoute::Generation);
        let (outcome, _tags, _calls) = drive_generation(
            &format!("{base}{eth0}{refuse}"),
            &format!("{base}{eth0}{loopback}"),
            GenerationReply::Applied,
        )
        .await;
        let authority = outcome.expect("relaxing BMP identity with the pair must apply");
        assert!(authority.runtime.bmp.is_none());
        assert_eq!(authority.runtime.neighbors.len(), 3);

        // Refuse -> exclude over a new pair is the same live generation edit.
        let diff = config::diff_config(
            &load_config_from_toml("same-address-exclude-old", &format!("{base}{eth0}{refuse}")),
            &load_config_from_toml(
                "same-address-exclude-new",
                &format!("{base}{eth0}{loopback}{exclude}"),
            ),
        );
        assert_eq!(diff.sighup_route, config::SighupReloadRoute::Generation);
        let (outcome, _tags, _calls) = drive_generation(
            &format!("{base}{eth0}{refuse}"),
            &format!("{base}{eth0}{loopback}{exclude}"),
            GenerationReply::Applied,
        )
        .await;
        let authority = outcome.expect("refuse to exclude with the pair must apply");
        assert_eq!(
            authority.runtime.bmp_identity_conflict(),
            Some(config::BmpIdentityConflict::Exclude)
        );
    }

    /// With every collector excluding identity conflicts, a same-address
    /// pair runs. A reload file that switches a collector to `refuse` is
    /// refused before any effect; one that drops `[bmp]` applies live and
    /// leaves both neighbors in place.
    #[tokio::test]
    async fn reload_keeps_an_excluded_same_address_pair_running() {
        let collectors = |second: &str| {
            format!(
                "\n[bmp]\n[[bmp.collectors]]\naddress = \"127.0.0.1:11019\"\n\
                 on_identity_conflict = \"exclude\"\n\
                 [[bmp.collectors]]\naddress = \"127.0.0.1:11020\"\n{second}"
            )
        };
        let excluding = collectors("on_identity_conflict = \"exclude\"\n");
        let neighbor = |interface: &str| {
            format!(
                "\n[[neighbors]]\naddress = \"fe80::1\"\ninterface = \"{interface}\"\nremote_asn = 65009\n"
            )
        };
        let pair = format!("{}{}", neighbor("eth0"), neighbor("eth1"));
        let base = baseline_toml();

        let path = unique_temp_path("same-address-bmp-exclude");
        write_tier_test_config(&path, &format!("{base}{pair}{excluding}"));
        let current = Config::load_with_diagnostics(path.to_str().unwrap()).unwrap();
        write_tier_test_config(&path, &format!("{base}{pair}{}", collectors("")));
        let prior = AcceptedConfigSnapshot::from_config_for_test(current.clone());
        let Err(error) = AcceptedConfigSnapshot::load_for_reload(
            &path,
            &prior,
            &current.policy.dataset_bindings,
        ) else {
            panic!("a refusing collector beside the pair must be refused");
        };
        assert!(error.contains("on_identity_conflict"), "{error}");

        let (outcome, _tags, calls) = drive_generation(
            &format!("{base}{pair}{excluding}"),
            &format!("{base}{pair}"),
            GenerationReply::Applied,
        )
        .await;
        let authority = outcome.expect("dropping BMP keeps the excluded pair running");
        assert!(authority.runtime.bmp.is_none());
        assert_eq!(authority.runtime.neighbors, current.neighbors);
        assert!(
            calls
                .iter()
                .flat_map(|call| &call.actions)
                .all(|action| action.kind != config::ReloadPeerActionKind::Remove),
            "no neighbor is removed"
        );
    }

    #[tokio::test]
    async fn pinned_bfd_member_does_not_change_the_preview_route() {
        let initial = format!("{}\n[[bfd_profiles]]\nname = \"fast\"\n", baseline_toml());
        let desired = initial.replace(
            "listen_port = 179",
            "listen_port = 179\nhonor_graceful_shutdown = true",
        ) + "\n[[neighbors]]\naddress = \"10.0.0.3\"\nremote_asn = 65003\ntcp_mss = 1200\nbfd = { profile = \"fast\" }\n";
        let old = load_config_from_toml("bfd-mss-old", &initial);
        let new = load_config_from_toml("bfd-mss-new", &desired);
        let diff = config::diff_config_with(&old, &new, tcp_ao_live_rotation_candidate);
        let (outcome, tags) = drive_reload(&initial, &desired).await;
        let settled = outcome.expect("honor applies");
        assert_eq!(tags, ["SetHonorGracefulShutdown(true)"]);
        assert!(settled.runtime.global.honor_graceful_shutdown);
        assert_eq!(settled.runtime.neighbors.len(), 1);
        assert_eq!(settled.desired.neighbors.len(), 2);
        assert!(matches!(
            diff.sighup_route,
            config::SighupReloadRoute::Sequential { .. }
        ));
        assert!(
            config::classify_config_transaction_v1(&diff)
                .unsupported_sections
                .iter()
                .any(|s| s.contains("BFD"))
        );
        let text = config::format_config_diff(&diff);
        assert!(
            text.contains("Global hot-applied flags:") && text.contains("honor_graceful_shutdown")
        );
        assert!(text.contains("[peer_groups.*].tcp_mss"));
        let json = config::config_diff_json_value(&diff);
        assert_eq!(
            json["reload_applied"]["honor_graceful_shutdown_changed"],
            true
        );
        assert_eq!(json["restart_required"]["tcp_mss_changed"], true);
        assert_eq!(
            json["reload_applied"]["neighbors"]["added"],
            serde_json::json!([])
        );
    }

    #[tokio::test]
    async fn reload_adds_authenticated_bfd_member_through_owned_generation() {
        let initial = format!("{}\n[[bfd_profiles]]\nname = \"fast\"\n", baseline_toml());
        let desired = format!(
            "{initial}\n[[neighbors]]\naddress = \"10.0.0.3\"\nremote_asn = 65003\nmd5_password = \"secret\"\nttl_security = true\nbfd = {{ profile = \"fast\" }}\n"
        );
        let (outcome, tags, calls) =
            drive_generation(&initial, &desired, GenerationReply::Applied).await;
        outcome.expect("new authenticated BFD neighbor remains supported");
        assert_eq!(
            tags,
            ["ApplyReloadGeneration(hot=0,replace=0,add=1,remove=0)"]
        );
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].actions.len(), 1);
        assert_eq!(calls[0].actions[0].kind, config::ReloadPeerActionKind::Add);
    }

    #[tokio::test]
    async fn bfd_catalog_pins_only_used_profiles_and_repeats_without_effect() {
        let initial = format!(
            "{}\n[[bfd_profiles]]\nname = \"fast\"\n[[bfd_profiles]]\nname = \"idle\"\n[[neighbors]]\naddress = \"10.0.0.3\"\nremote_asn = 65003\nbfd = {{profile = \"fast\"}}\n",
            baseline_toml()
        );
        let desired = initial
            .replace("hold_time = 90", "hold_time = 45")
            .replace("name = \"fast\"", "name = \"fast\"\nmultiplier = 5")
            .replace(
                "name = \"idle\"",
                "name = \"idle\"\nmultiplier = 6\n[[bfd_profiles]]\nname = \"new\"",
            );
        let mut baseline = initial;
        for first in [true, false] {
            let trace: SighupReloadTraceHandle = Arc::new(Mutex::new(SighupReloadTrace::default()));
            let (mut outcomes, tags) =
                drive_reloads_traced(&baseline, &desired, 1, Some(trace.clone())).await;
            let receipt = outcomes
                .pop()
                .unwrap()
                .expect("independent edits must apply");
            assert_eq!(receipt.neighbors[0].hold_time, Some(45));
            assert_eq!(
                receipt
                    .bfd_profiles
                    .iter()
                    .map(|p| (p.name.as_str(), p.multiplier))
                    .collect::<Vec<_>>(),
                [("fast", 3), ("idle", 6), ("new", 3)]
            );
            assert_eq!(receipt.desired.bfd_profiles[0].multiplier, 5);
            assert_eq!(
                trace.lock().unwrap().pending_restart_required_fields,
                BTreeSet::from(["[[bfd_profiles]]".to_string()])
            );
            if first {
                assert_eq!(
                    tags,
                    ["ApplyReloadGeneration(hot=0,replace=1,add=0,remove=0)"]
                );
            } else {
                assert_eq!(tags, Vec::<String>::new());
            }
            baseline = toml::to_string_pretty(&receipt.runtime).unwrap();
        }
    }

    #[tokio::test]
    async fn bfd_catalog_detach_keeps_removed_definition_for_one_reload() {
        let initial = format!(
            "{}\n[[bfd_profiles]]\nname = \"fast\"\n[peer_groups.edge]\nbfd = {{ profile = \"fast\" }}\n",
            baseline_toml()
        );
        let desired = format!("{}\n[peer_groups.edge]\n", baseline_toml());
        let mut baseline = initial;
        for (kept, advised) in [(1, true), (0, false)] {
            let trace: SighupReloadTraceHandle = Arc::new(Mutex::new(SighupReloadTrace::default()));
            let (mut outcomes, _) =
                drive_reloads_traced(&baseline, &desired, 1, Some(trace.clone())).await;
            let receipt = outcomes.pop().unwrap().expect("reload applies");
            assert!(receipt.peer_groups["edge"].bfd.is_none());
            assert_eq!(receipt.bfd_profiles.len(), kept);
            let log = CapturedLog::default();
            let _guard = log.capture();
            assert!(
                trace
                    .lock()
                    .unwrap()
                    .pending_restart_required_fields
                    .is_empty()
            );
            settle_bfd_reload_again(&trace, &receipt);
            baseline = toml::to_string_pretty(&receipt.runtime).unwrap();
            let record = crate::last_sighup_record(
                std::time::SystemTime::now(),
                &Ok(Ok(receipt)),
                &trace.lock().unwrap(),
            );
            assert_eq!(
                record
                    .pending_restart_required_fields
                    .iter()
                    .any(|field| field == config::BFD_PROFILES_RELOAD_AGAIN),
                advised
            );
            assert_eq!(
                log.text().contains("Reload again to apply their edits"),
                advised
            );
        }
    }

    #[tokio::test]
    async fn bfd_catalog_detach_refused_or_undone_does_not_advise_again() {
        let initial = format!(
            "{}\n[[bfd_profiles]]\nname = \"fast\"\n[peer_groups.edge]\nbfd = {{ profile = \"fast\" }}\n",
            baseline_toml()
        );
        let desired = format!("{}\n[peer_groups.edge]\n", baseline_toml());
        for (label, reply) in [
            (
                "rejected",
                GenerationReply::RejectedNoEffect("bfd detach refused"),
            ),
            (
                "undone",
                GenerationReply::FullyCompensated("bfd detach undone"),
            ),
        ] {
            let log = CapturedLog::default();
            let _guard = log.capture();
            let trace: SighupReloadTraceHandle = Arc::default();
            let (outcome, _, calls) =
                drive_generation_with_trace(&initial, &desired, reply, Some(trace.clone())).await;
            assert_eq!(calls.len(), 1);
            let SighupReloadOutcome::CleanNoEffect(error) = outcome else {
                panic!("{label}: the reload must have no effect");
            };
            let record = crate::last_sighup_record(
                std::time::SystemTime::now(),
                &Ok(Err(error)),
                &trace.lock().unwrap(),
            );
            assert!(
                !record
                    .pending_restart_required_fields
                    .iter()
                    .any(|field| field == config::BFD_PROFILES_RELOAD_AGAIN),
                "{label}: {record:?}"
            );
            let text = log.text();
            assert!(
                !text.contains("Reload again to apply their edits"),
                "{label}: {text}"
            );
        }
    }

    #[tokio::test]
    async fn bfd_catalog_detach_partial_authority_advises_only_without_runtime_user() {
        let initial = format!(
            "{}\n[[bfd_profiles]]\nname = \"fast\"\n[peer_groups.edge]\nbfd = {{ profile = \"fast\" }}\n",
            baseline_toml()
        );
        let desired = format!("{}\n[peer_groups.edge]\n", baseline_toml());
        for retains_user in [true, false] {
            let trace: SighupReloadTraceHandle = Arc::default();
            let (mut outcomes, _) =
                drive_reloads_traced(&initial, &desired, 1, Some(trace.clone())).await;
            let mut authority = outcomes.pop().unwrap().expect("detach projected");
            authority.completion = SighupCompletion::KnownPartial {
                failures: vec![ReloadStepFailure {
                    bucket: "peer_group.set",
                    target: "edge".to_string(),
                    error: ReloadStepError::Rejected("injected".to_string()),
                }],
            };
            if retains_user {
                authority.runtime = load_config_from_toml("bfd-partial-old", &initial);
            }
            let log = CapturedLog::default();
            let _guard = log.capture();
            settle_bfd_reload_again(&trace, &authority);
            let record = crate::last_sighup_record(
                std::time::SystemTime::now(),
                &Ok(Ok(authority)),
                &trace.lock().unwrap(),
            );
            assert_eq!(
                record
                    .pending_restart_required_fields
                    .iter()
                    .any(|field| field == config::BFD_PROFILES_RELOAD_AGAIN),
                !retains_user,
                "retains_user={retains_user}: {record:?}"
            );
            let text = log.text();
            assert_eq!(
                text.contains("Reload again to apply their edits"),
                !retains_user,
                "retains_user={retains_user}: {text}"
            );
        }
    }

    #[tokio::test]
    async fn bfd_catalog_first_profile_can_attach_now_or_later() {
        let first = format!("{}\n[[bfd_profiles]]\nname = \"fast\"\n", baseline_toml());
        let attached = first.replace(
            "hold_time = 90",
            "hold_time = 90\nbfd = { profile = \"fast\" }",
        );
        for (initial, desired) in [
            (baseline_toml(), &first),
            (baseline_toml(), &attached),
            (first.as_str(), &attached),
        ] {
            let (returned, tags) = drive_reload(initial, desired).await;
            let config = returned.expect("BFD catalog reload");
            assert_eq!(config.bfd_profiles[0].name, "fast");
            assert_eq!(config.neighbors[0].bfd.is_some(), desired == &attached);
            assert_eq!(
                tags,
                ["ApplyReloadGeneration(hot=0,replace=0,add=0,remove=0)"]
            );
        }
    }

    #[tokio::test]
    async fn reload_pins_security_grpc_edits_to_startup_snapshot() {
        // LAN-286: [security.grpc] is resolved once at startup when the
        // gRPC listeners are built. A SIGHUP must pin the runtime
        // snapshot back to the startup authorization config — but keep
        // the operator's edit in the desired TOML for the next restart.
        let initial = baseline_toml();
        let new_toml = baseline_toml().replace(
            "\"rustbgpd://operator/test-only\" = \"operator\"",
            "\"rustbgpd://operator/test-only\" = \"operator\"\n\"observer-readonly\" = \"observer\"",
        );

        let (returned, tags) = drive_reload(initial, &new_toml).await;
        let returned = returned.expect("reload should return pinned runtime config");

        assert!(
            tags.is_empty(),
            "security-only edits are restart-required and must not reconcile peers: {tags:?}"
        );
        assert!(
            returned.security.grpc.roles.len() == 1,
            "runtime snapshot must keep the startup gRPC authorization config"
        );
        assert_eq!(
            returned.desired.security.grpc.roles.len(),
            2,
            "desired TOML must preserve the operator's edit for restart"
        );
    }

    #[tokio::test]
    async fn reload_pins_flowspec_validation_and_preserves_desired_mode() {
        for (running, desired) in [("off", "rfc9117"), ("rfc9117", "off")] {
            let initial = format!(
                "{}\n[flowspec]\nvalidation = \"{running}\"\n",
                baseline_toml()
            );
            let candidate = format!(
                "{}\n[flowspec]\nvalidation = \"{desired}\"\n",
                baseline_toml()
            );
            let (outcomes, tags) = drive_reloads(&initial, &candidate, 2).await;
            assert!(
                tags.is_empty(),
                "validation-only edit must not reconcile peers: {tags:?}"
            );
            let expected_running = if running == "off" {
                config::FlowSpecValidationMode::Off
            } else {
                config::FlowSpecValidationMode::Rfc9117
            };
            let expected_desired = if desired == "off" {
                config::FlowSpecValidationMode::Off
            } else {
                config::FlowSpecValidationMode::Rfc9117
            };
            assert_eq!(outcomes.len(), 2);
            for returned in outcomes {
                let returned = returned.expect("reload retains a pinned runtime snapshot");
                assert_eq!(returned.flowspec.validation, expected_running);
                assert_eq!(returned.desired.flowspec.validation, expected_desired);
                assert_eq!(
                    returned.effective_redacted().flowspec.validation,
                    expected_running
                );
                let remaining = config::diff_config(&returned, &returned.desired);
                assert!(
                    remaining.flowspec_changed,
                    "the restart requirement must remain visible"
                );
                assert!(remaining.has_restart_required_changes());
                assert!(!config::classify_config_transaction_v1(&remaining).is_committable());
            }
        }
    }

    #[tokio::test]
    async fn reload_pins_inbound_admission_edits_to_startup_snapshot() {
        // ADR-0120: every [inbound_admission] field is restart-required
        // (the accept-path limiter is built once at startup). A SIGHUP
        // must pin the runtime snapshot back to the startup admission
        // config — but keep the operator's edit in the desired TOML.
        let initial = baseline_toml();
        let new_toml = format!(
            "{}\n[inbound_admission]\nenabled = true\nrate_per_minute = 6\n",
            baseline_toml()
        );

        let (returned, tags) = drive_reload(initial, &new_toml).await;
        let returned = returned.expect("reload should return pinned runtime config");

        assert!(
            tags.is_empty(),
            "inbound-admission-only edits are restart-required and must not reconcile peers: {tags:?}"
        );
        assert!(
            !returned.inbound_admission.enabled,
            "runtime snapshot must keep the startup (disabled) admission config"
        );
        assert!(
            returned.desired.inbound_admission.enabled,
            "desired TOML must preserve the operator's edit for restart"
        );
        assert_eq!(
            returned.desired.inbound_admission.rate_per_minute, 6,
            "desired TOML must carry the edited rate"
        );
    }

    /// Alone and next to a neighbor edit, which takes another reload route.
    #[tokio::test]
    async fn reload_applies_networks_without_sessions() {
        let own = |neighbors: &str, entry: &str| {
            format!("{}\n{neighbors}\n[[networks]]\n{entry}\n", baseline_toml())
        };
        let peer = "[[neighbors]]\naddress = \"10.0.0.77\"\nremote_asn = 65077\n";
        let one = own("", "prefixes = [\"192.0.2.0/24\"]");
        let changed = own(
            "",
            "prefixes = [\"192.0.2.0/24\", \"2001:db8::/32\"]\nmed = 5",
        );
        let with_peer = own(peer, "prefixes = [\"198.51.100.0/24\"]");
        for (from, to, touches_peers) in [
            (baseline_toml(), one.as_str(), false),
            (&one, &changed, false),
            (&changed, baseline_toml(), false),
            (&one, &with_peer, true),
        ] {
            let trace: SighupReloadTraceHandle = Arc::default();
            let (mut outcomes, tags) = drive_reloads_traced(from, to, 1, Some(trace.clone())).await;
            let returned = outcomes.pop().unwrap().expect("reload applies");
            assert_eq!(!tags.is_empty(), touches_peers, "{tags:?}");
            assert_eq!(returned.networks, returned.desired.networks);
            assert!(!config::diff_config(&returned, &returned.desired).has_any_changes());
            let trace = trace.lock().unwrap();
            assert!(trace.networks_snapshot_pending);
            assert!(
                (trace.planned.iter()).any(|effect| effect.bucket == "networks.apply"),
                "{:?}",
                trace.planned
            );
            assert!(trace.pending_restart_required_fields.is_empty());
        }
    }

    #[tokio::test]
    #[cfg(target_os = "linux")]
    async fn reload_applies_srv6_enable_and_disable_without_sessions() {
        let initial = baseline_toml();
        let with_srv6 = format!(
            "{}\n[srv6]\nsource_address = \"fd00:111::1\"\nunderlay_device = \"lo\"\n\
             encapsulation = \"reduced\"\n\n[[srv6_locators]]\nname = \"loc1\"\n\
             prefix = \"fd00:1:1::/48\"\n\n[[vrfs]]\nname = \"red\"\n\
             device = \"vrf-red\"\ntable_id = 4200\nrd = \"65001:4200\"\n\
             export_route_targets = [\"65001:4200\"]\nlocator = \"loc1\"\n",
            baseline_toml()
        );
        for (from, to, expected_vrfs) in [
            (initial, with_srv6.as_str(), 1usize),
            (with_srv6.as_str(), initial, 0usize),
        ] {
            let trace: SighupReloadTraceHandle = Arc::default();
            let (mut outcomes, tags) = drive_reloads_traced(from, to, 1, Some(trace.clone())).await;
            let returned = outcomes
                .pop()
                .unwrap()
                .expect("live SRv6 reload should acknowledge");
            assert!(
                tags.is_empty(),
                "SRv6 edit must not touch sessions: {tags:?}"
            );
            assert_eq!(returned.vrfs.len(), expected_vrfs);
            assert_eq!(returned.srv6.is_some(), expected_vrfs == 1);
            assert_eq!(returned.srv6_locators.len(), expected_vrfs);
            assert!(
                trace
                    .lock()
                    .unwrap()
                    .pending_restart_required_fields
                    .is_empty()
            );
            let trace = trace.lock().unwrap();
            let pending = trace.srv6_effects_pending.clone();
            let planned = trace.planned.clone();
            let has = |bucket: &str, target: &str| {
                pending
                    .iter()
                    .any(|effect| effect.bucket == bucket && effect.target == target)
                    && planned
                        .iter()
                        .any(|effect| effect.bucket == bucket && effect.target == target)
            };
            if expected_vrfs == 1 {
                assert!(has("vrf.add", "red"), "{pending:?}");
                assert!(has("srv6_locator.add", "loc1"), "{pending:?}");
            } else {
                assert!(has("vrf.delete", "red"), "{pending:?}");
                assert!(has("srv6_locator.delete", "loc1"), "{pending:?}");
            }
            assert!(has("srv6.change", "[srv6]"), "{pending:?}");
            assert!(
                !config::diff_config(&returned, &returned.desired).has_any_changes(),
                "the live runtime snapshot adopts the whole first-enable/disable file"
            );
        }
    }

    #[tokio::test]
    #[cfg(target_os = "linux")]
    async fn reload_applies_srv6_live_bindings_without_restart() {
        let srv6 = |device: &str, rd: &str, prefix: &str, source: &str, underlay: &str| {
            format!(
                "{}\n[srv6]\nsource_address = \"{source}\"\nunderlay_device = \"{underlay}\"\n\
                 encapsulation = \"reduced\"\n\n[[srv6_locators]]\nname = \"loc1\"\n\
                 prefix = \"{prefix}\"\n\n[[vrfs]]\nname = \"red\"\n\
                 device = \"{device}\"\ntable_id = 4200\nrd = \"{rd}\"\n\
                 export_route_targets = [\"{rd}\"]\nlocator = \"loc1\"\n",
                baseline_toml()
            )
        };
        let initial = srv6(
            "vrf-red",
            "65001:4200",
            "fd00:1:1::/48",
            "fd00:111::1",
            "lo",
        );
        let new_toml = srv6(
            "vrf-blue",
            "65001:4300",
            "fd00:2:2::/48",
            "fd00:222::2",
            "lo",
        );
        let trace: SighupReloadTraceHandle = Arc::default();
        let (mut outcomes, tags) =
            drive_reloads_traced(&initial, &new_toml, 1, Some(trace.clone())).await;
        assert!(
            tags.is_empty(),
            "SRv6 edit must not touch sessions: {tags:?}"
        );
        let returned = outcomes
            .pop()
            .unwrap()
            .expect("live SRv6 device, locator and source reload should acknowledge");
        assert_eq!(returned.vrfs.len(), 1);
        assert_eq!(returned.vrfs[0].device, "vrf-blue");
        let srv6 = returned.srv6.as_ref().expect("srv6 global section");
        assert_eq!(srv6.source_address, "fd00:222::2");
        assert_eq!(returned.srv6_locators[0].prefix, "fd00:2:2::/48");
        assert!(
            !config::diff_config(&returned, &returned.desired).has_any_changes(),
            "the live runtime snapshot adopts device, locator, SID and source edits"
        );
        let trace = trace.lock().unwrap();
        assert!(trace.pending_restart_required_fields.is_empty());
        let applied = &trace.srv6_effects_pending;
        for (bucket, target) in [
            ("vrf.change", "red"),
            ("srv6_locator.change", "loc1"),
            ("srv6.change", "[srv6]"),
        ] {
            assert!(
                applied
                    .iter()
                    .any(|effect| effect.bucket == bucket && effect.target == target),
                "{bucket} must name {target}: {applied:?}"
            );
        }
    }

    #[tokio::test]
    #[cfg(target_os = "linux")]
    async fn reload_pins_srv6_underlay_device_and_reports_it_on_a_second_reload() {
        let srv6 = |underlay: &str| {
            format!(
                "{}\n[srv6]\nsource_address = \"fd00:111::1\"\nunderlay_device = \"{underlay}\"\n\
                 encapsulation = \"reduced\"\n\n[[srv6_locators]]\nname = \"loc1\"\n\
                 prefix = \"fd00:1:1::/48\"\n\n[[vrfs]]\nname = \"red\"\n\
                 device = \"vrf-red\"\ntable_id = 4200\nrd = \"65001:4200\"\n\
                 export_route_targets = [\"65001:4200\"]\nlocator = \"loc1\"\n",
                baseline_toml()
            )
        };
        let initial = srv6("lo");
        let new_toml = srv6("uplink0");
        let trace: SighupReloadTraceHandle = Arc::default();
        let (outcomes, tags) =
            drive_reloads_traced(&initial, &new_toml, 2, Some(trace.clone())).await;
        assert!(
            tags.is_empty(),
            "SRv6 edit must not touch sessions: {tags:?}"
        );
        assert_eq!(outcomes.len(), 2);
        for outcome in &outcomes {
            let returned = outcome
                .as_ref()
                .expect("pinned SRv6 underlay reload should acknowledge");
            assert_eq!(returned.vrfs.len(), 1);
            assert_eq!(
                returned
                    .srv6
                    .as_ref()
                    .expect("srv6 global section")
                    .underlay_device,
                "lo",
                "the retained table keeps its running underlay device"
            );
            assert_eq!(
                returned
                    .desired
                    .srv6
                    .as_ref()
                    .expect("desired srv6 section")
                    .underlay_device,
                "uplink0"
            );
            let remaining = config::diff_config(returned, &returned.desired);
            assert!(remaining.srv6_changed);
            assert!(!remaining.has_reload_applied_changes());
            assert!(remaining.has_restart_required_changes());
            assert!(remaining.srv6_runtime_change.srv6.is_restart_required());
            assert!(!remaining.srv6_runtime_change.srv6.is_live());
            let class = config::classify_config_transaction_v1(&remaining);
            assert_eq!(class.supported_sections, Vec::<String>::new());
            assert_eq!(class.restart_required_sections, ["[srv6]"]);
        }
        let trace = trace.lock().unwrap();
        let pending = &trace.pending_restart_required_fields;
        assert!(
            pending.iter().any(|field| field == "[srv6]"),
            "missing [srv6] in {pending:?}"
        );
        let applied = &trace.srv6_effects_pending;
        assert!(applied.is_empty(), "nothing was applied: {applied:?}");
    }

    #[tokio::test]
    async fn reload_pins_managed_netdevs_edits_to_startup_snapshot() {
        // LAN-286: [managed_netdevs] is read once at startup by the
        // ADR-0091 lifecycle. A SIGHUP must pin the runtime snapshot
        // back to the startup netdev table — but keep the operator's
        // edit in the desired TOML for the next restart.
        let initial = baseline_toml();
        let new_toml = format!(
            "{}\n[managed_netdevs]\nowner_token = \"leaf-1\"\n",
            baseline_toml()
        );

        let (returned, tags) = drive_reload(initial, &new_toml).await;
        let returned = returned.expect("reload should return pinned runtime config");

        assert!(
            tags.is_empty(),
            "managed-netdev-only edits are restart-required and must not reconcile peers: {tags:?}"
        );
        assert!(
            returned.managed_netdevs.owner_token.is_empty(),
            "runtime snapshot must keep the startup managed-netdev table"
        );
        assert_eq!(
            returned.desired.managed_netdevs.owner_token, "leaf-1",
            "desired TOML must preserve the operator's edit for restart"
        );
    }

    #[tokio::test]
    async fn reload_pins_tcp_ao_key_edits_to_startup_snapshot() {
        let initial = baseline_toml().replace(
            "hold_time = 90",
            "hold_time = 90\ntcp_ao = { key = \"old-secret\", send_id = 1, recv_id = 1, algorithm = \"hmac(sha256)\" }",
        );
        let new_toml = baseline_toml().replace(
            "hold_time = 90",
            "hold_time = 90\ntcp_ao = { key = \"new-secret\", send_id = 1, recv_id = 1, algorithm = \"hmac(sha256)\" }",
        );

        let (returned, tags) = drive_reload(&initial, &new_toml).await;
        let returned = returned.expect("reload should return pinned runtime config");

        assert!(
            tags.is_empty(),
            "tcp_ao-only edits are restart-required and must not reconcile peers: {tags:?}"
        );
        assert_eq!(
            returned.neighbors[0].tcp_ao.as_ref().unwrap().0[0].key,
            "old-secret",
            "runtime snapshot must keep the startup listener/session key"
        );
        assert_eq!(
            returned.desired.neighbors[0].tcp_ao.as_ref().unwrap().0[0].key,
            "new-secret",
            "desired TOML must preserve the operator's edit for restart"
        );
    }

    #[tokio::test]
    async fn static_tcp_ao_pin_keeps_declared_posture_and_discard_diagnostics() {
        let initial = baseline_toml().replace(
            "hold_time = 90",
            "hold_time = 90\ntcp_ao = { key = \"prior-key\", send_id = 1, recv_id = 1, algorithm = \"hmac(sha256)\" }",
        );
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("daemon.toml");
        write_tier_test_config(&path, &initial);
        let current = load_tier_test_config(&path);
        let changed = initial.replace("prior-key", "edited-key").replace(
            "listen_port = 179",
            "listen_port = 179\nblackhole_discard_max_active = 15\nblackhole_discard_install_rate_per_minute = 60\nblackhole_discard_install_burst = 10",
        );
        let (peer_mgr_tx, mut peer_mgr_rx) = mpsc::channel(1);
        for (candidate, policy_changed) in [
            (
                changed.replace(
                    "listen_port = 179",
                    "listen_port = 179\nebgp_requires_policy = true",
                ),
                true,
            ),
            (
                format!(
                    "config_epoch = 1\n{}",
                    changed.replace(
                        "listen_port = 179",
                        "listen_port = 179\nebgp_requires_policy = false"
                    )
                ),
                false,
            ),
        ] {
            write_tier_test_config(&path, &candidate);
            let trace = Arc::new(Mutex::new(SighupReloadTrace::default()));
            let settled = reload_config_recorded(
                path.to_str().unwrap(),
                &current,
                current.global.telemetry.grpc_tcp.as_ref(),
                current.global.telemetry.grpc_uds.as_ref(),
                &peer_mgr_tx,
                None,
                None,
                Some(Arc::clone(&trace)),
            )
            .await
            .expect("the startup pins retain the running configuration");
            assert_eq!(settled.runtime.global, current.global);
            assert_eq!(settled.runtime.config_epoch, current.config_epoch);
            assert_eq!(settled.runtime.neighbors, current.neighbors);
            assert!(peer_mgr_rx.try_recv().is_err());
            let mut expected = BTreeSet::from([
                "[[neighbors]].tcp_ao".to_owned(),
                "[global].blackhole_discard_install_burst".to_owned(),
                "[global].blackhole_discard_install_rate_per_minute".to_owned(),
                "[global].blackhole_discard_max_active".to_owned(),
            ]);
            if policy_changed {
                expected.insert("[global].ebgp_requires_policy".to_owned());
            }
            assert_eq!(
                trace.lock().unwrap().pending_restart_required_fields,
                expected
            );
        }
    }

    /// A pinned TCP-AO edit must not hide unrelated hot-applied `[global]`
    /// intent: the dynamic admission cap still applies on the same SIGHUP.
    #[tokio::test]
    async fn tcp_ao_pin_keeps_hot_global_changes_applied() {
        let initial = baseline_toml().replace(
            "hold_time = 90",
            "hold_time = 90\ntcp_ao = { key = \"prior-key\", send_id = 1, recv_id = 1, algorithm = \"hmac(sha256)\" }",
        );
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("daemon.toml");
        write_tier_test_config(&path, &initial);
        let current = load_tier_test_config(&path);
        let changed = initial.replace("prior-key", "edited-key").replace(
            "listen_port = 179",
            "listen_port = 179\ndynamic_neighbor_limit = 7",
        );
        write_tier_test_config(&path, &changed);
        let (peer_mgr_tx, mut peer_mgr_rx) = mpsc::channel(1);
        let trace: SighupReloadTraceHandle = Arc::new(Mutex::new(SighupReloadTrace::default()));
        let settled = reload_config_recorded(
            path.to_str().unwrap(),
            &current,
            current.global.telemetry.grpc_tcp.as_ref(),
            current.global.telemetry.grpc_uds.as_ref(),
            &peer_mgr_tx,
            None,
            None,
            Some(Arc::clone(&trace)),
        )
        .await
        .expect("the pinned TCP-AO edit still applies hot globals");
        assert_eq!(
            settled.runtime.global.dynamic_neighbor_limit,
            Some(7),
            "the TCP-AO dependency pin must not revert the hot limit change"
        );
        assert_eq!(settled.runtime.effective_dynamic_neighbor_limit(), 7);
        assert!(peer_mgr_rx.try_recv().is_err());
        assert!(
            trace
                .lock()
                .unwrap()
                .pending_restart_required_fields
                .contains("[[neighbors]].tcp_ao")
        );
    }

    /// The same pin keeps every hot co-edited neighbor field and restores only
    /// the startup-owned authentication boundary.
    #[tokio::test]
    async fn tcp_ao_pin_keeps_hot_coedited_neighbor_fields() {
        let initial = baseline_toml().replace(
            "hold_time = 90",
            "hold_time = 90\ntcp_ao = { key = \"prior-key\", send_id = 1, recv_id = 1, algorithm = \"hmac(sha256)\" }",
        );
        let changed = initial.replace("prior-key", "edited-key").replace(
            "hold_time = 90",
            "hold_time = 90\nadmin_down = true\ndescription = \"edited\"\nmax_prefixes = 5",
        );
        let (outcome, tags) = drive_reload(&initial, &changed).await;
        let runtime = outcome
            .expect("hot co-edits apply with the pinned keys")
            .runtime;
        let neighbor = runtime
            .neighbors
            .iter()
            .find(|neighbor| neighbor.address == "10.0.0.2")
            .expect("the pinned neighbor stays live");
        assert_eq!(
            neighbor.tcp_ao.as_ref().unwrap().0[0].key,
            "prior-key",
            "the startup keyring stays pinned"
        );
        assert_eq!(neighbor.admin_down, Some(true));
        assert_eq!(neighbor.description.as_deref(), Some("edited"));
        assert_eq!(neighbor.max_prefixes, Some(5));
        assert!(
            tags.iter()
                .any(|tag| tag.starts_with("ApplyReloadGeneration")),
            "the hot co-edits reach live reconciliation: {tags:?}"
        );
    }

    #[tokio::test]
    async fn reload_pins_tcp_ao_keyring_reordering_and_preserves_desired_order() {
        let old_ring = r#"tcp_ao = [
  { key = "old", send_id = 1, recv_id = 11, algorithm = "hmac(sha256)" },
  { key = "next", send_id = 2, recv_id = 12, algorithm = "hmac(sha256)", preferred = true }
]"#;
        let new_ring = r#"tcp_ao = [
  { key = "next", send_id = 2, recv_id = 12, algorithm = "hmac(sha256)", preferred = true },
  { key = "old", send_id = 1, recv_id = 11, algorithm = "hmac(sha256)" }
]"#;
        let initial =
            baseline_toml().replace("hold_time = 90", &format!("hold_time = 90\n{old_ring}"));
        let new_toml =
            baseline_toml().replace("hold_time = 90", &format!("hold_time = 90\n{new_ring}"));

        let (returned, tags) = drive_reload(&initial, &new_toml).await;
        let returned = returned.expect("reload should pin reordered startup keyring");
        assert!(
            tags.is_empty(),
            "reordering must not reach live reconciliation"
        );
        let runtime = returned.neighbors[0].tcp_ao.as_ref().unwrap();
        let desired = returned.desired.neighbors[0].tcp_ao.as_ref().unwrap();
        assert_eq!(
            runtime.0.iter().map(|key| key.send_id).collect::<Vec<_>>(),
            [1, 2]
        );
        assert_eq!(
            desired.0.iter().map(|key| key.send_id).collect::<Vec<_>>(),
            [2, 1]
        );
    }

    #[test]
    fn listener_inbound_auth_inventory_covers_ipv6_neighbors() {
        let config = load_tier_test_toml(
            r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"
[[neighbors]]
address = "2001:db8::2"
remote_asn = 65002
md5_password = "v6-secret"
ttl_security = true
"#,
            "inbound-auth-v6-probe",
        );
        let (md5_keys, ttl_security) = config::listener_inbound_auth_inventory(&config).unwrap();
        assert!(
            md5_keys
                .iter()
                .any(|key| key.peer.to_string() == "2001:db8::2"),
            "IPv6 md5_password must appear in the reload listener inventory"
        );
        assert!(
            ttl_security
                .iter()
                .any(|policy| policy.peer.to_string() == "2001:db8::2" && policy.hops.is_some()),
            "IPv6 ttl_security must appear in the reload listener inventory"
        );
    }

    #[test]
    fn listener_inbound_auth_inventory_tracks_md5_and_gtsm_changes() {
        let base = |group_auth: &str| {
            format!(
                r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"
[peer_groups.members]
{group_auth}
[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
md5_password = "static-secret"
[[dynamic_neighbors]]
prefix = "192.0.2.0/24"
peer_group = "members"
"#
            )
        };
        let current = load_tier_test_toml(&base("md5_password = \"old\""), "inbound-auth-old");
        let desired = load_tier_test_toml(
            &base("md5_password = \"new\"\nttl_security = true"),
            "inbound-auth-new",
        );

        let current_inventory = config::listener_inbound_auth_inventory(&current).unwrap();
        // Identical config → identical inventory: no spurious replacement.
        assert_eq!(
            current_inventory,
            config::listener_inbound_auth_inventory(&current).unwrap()
        );
        let desired_inventory = config::listener_inbound_auth_inventory(&desired).unwrap();
        assert_ne!(current_inventory, desired_inventory);

        // The desired inventory carries the static host key, the group's
        // range prefix key, and the enforcing range GTSM selector.
        let (md5_keys, ttl_security) = desired_inventory;
        let selectors: Vec<(String, u8)> = md5_keys
            .iter()
            .map(|key| (key.peer.to_string(), key.prefix_len))
            .collect();
        assert!(selectors.contains(&("10.0.0.2".to_string(), 32)));
        assert!(selectors.contains(&("192.0.2.0".to_string(), 24)));
        assert!(
            ttl_security
                .iter()
                .any(|policy| policy.hops.is_some() && policy.prefix_len == 24)
        );
    }

    #[test]
    fn reload_pins_dynamic_tcp_ao_range_and_allows_disjoint_unprotected_edit() {
        let base = |key: &str, extra: &str| {
            format!(
                r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"
[peer_groups.dynamic]
hold_time = 90
[[dynamic_neighbors]]
prefix = "10.0.0.0/24"
peer_group = "dynamic"
tcp_ao = {{ key = "{key}", send_id = 1, recv_id = 1, algorithm = "hmac(sha256)" }}
{extra}
"#
            )
        };
        let current = load_tier_test_toml(&base("old", ""), "old");
        let mut candidate = load_tier_test_toml(
            &base(
                "new",
                "[[dynamic_neighbors]]\nprefix = \"192.0.2.0/24\"\npeer_group = \"dynamic\"",
            ),
            "new",
        );

        assert_eq!(
            config::pin_dynamic_tcp_ao_startup_only(&mut candidate, &current),
            Ok(1)
        );
        assert_eq!(candidate.dynamic_neighbors.len(), 2);
        let protected = candidate
            .dynamic_neighbors
            .iter()
            .find(|range| range.tcp_ao.is_some())
            .unwrap();
        assert_eq!(protected.tcp_ao.as_ref().unwrap().0[0].key, "old");
        assert!(
            candidate
                .dynamic_neighbors
                .iter()
                .any(|range| range.prefix == "192.0.2.0/24")
        );
    }

    #[test]
    fn reload_pins_dynamic_tcp_ao_range_without_reordering_unchanged_ranges() {
        let config = |key: &str| {
            format!(
                r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"
[peer_groups.dynamic]
hold_time = 90
[[dynamic_neighbors]]
prefix = "192.0.2.0/24"
peer_group = "dynamic"
[[dynamic_neighbors]]
prefix = "10.0.0.0/24"
peer_group = "dynamic"
tcp_ao = {{ key = "{key}", send_id = 1, recv_id = 1, algorithm = "hmac(sha256)" }}
[[dynamic_neighbors]]
prefix = "198.51.100.0/24"
peer_group = "dynamic"
"#
            )
        };
        let current = load_tier_test_toml(&config("old"), "old");
        let mut candidate = load_tier_test_toml(&config("new"), "new");

        assert_eq!(
            config::pin_dynamic_tcp_ao_startup_only(&mut candidate, &current),
            Ok(1)
        );
        assert_eq!(candidate.dynamic_neighbors, current.dynamic_neighbors);
    }

    #[tokio::test]
    async fn reload_rejects_unprotected_static_peer_inside_restored_dynamic_tcp_ao_boundary() {
        let initial = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"
[peer_groups.dynamic]
hold_time = 90
[[dynamic_neighbors]]
prefix = "10.0.0.0/8"
peer_group = "dynamic"
tcp_ao = { key = "startup", send_id = 1, recv_id = 2, algorithm = "hmac(sha256)" }
"#;

        for (label, authentication) in [("plaintext", ""), ("MD5", "md5_password = \"new-md5\"")] {
            let desired = format!(
                r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"
[peer_groups.dynamic]
hold_time = 90
[[neighbors]]
address = "10.1.1.1"
remote_asn = 65002
{authentication}
"#
            );
            let (returned, tags) = drive_reload(initial, &desired).await;
            assert!(
                returned.is_none(),
                "{label} peer must not cross the restored TCP-AO boundary"
            );
            assert!(
                tags.is_empty(),
                "{label} boundary rejection must precede peer-manager mutation: {tags:?}"
            );
        }
    }

    #[tokio::test]
    async fn reload_pins_new_static_tcp_ao_peer_inside_restored_dynamic_boundary() {
        let initial = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"
[peer_groups.dynamic]
hold_time = 90
[[dynamic_neighbors]]
prefix = "10.0.0.0/8"
peer_group = "dynamic"
tcp_ao = { key = "dynamic-startup", send_id = 1, recv_id = 2, algorithm = "hmac(sha256)" }
"#;
        let desired = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"
[peer_groups.dynamic]
hold_time = 90
[[neighbors]]
address = "10.1.1.1"
remote_asn = 65002
tcp_ao = { key = "static-next-start", send_id = 3, recv_id = 4, algorithm = "hmac(sha256)" }
"#;

        let (returned, tags) = drive_reload(initial, desired).await;
        let returned = returned.expect("valid startup-only AO edits are pinned");
        assert!(tags.is_empty(), "pinned AO addition must not mutate peers");
        assert_eq!(returned.neighbors.len(), 0);
        assert_eq!(returned.dynamic_neighbors.len(), 1);
        assert_eq!(
            returned.dynamic_neighbors[0].tcp_ao.as_ref().unwrap().0[0].key,
            "dynamic-startup"
        );
        assert_eq!(returned.desired.neighbors.len(), 1);
        assert_eq!(returned.desired.dynamic_neighbors.len(), 0);
    }

    #[tokio::test]
    async fn reload_rejects_tcp_ao_pin_conflict_before_evpn_runtime_apply() {
        let initial_toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"
[peer_groups.dynamic]
hold_time = 90
[[dynamic_neighbors]]
prefix = "10.0.0.0/8"
peer_group = "dynamic"
tcp_ao = { key = "startup", send_id = 1, recv_id = 2, algorithm = "hmac(sha256)" }
"#;
        let desired_toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"
[peer_groups.dynamic]
hold_time = 90
[[neighbors]]
address = "10.1.1.1"
remote_asn = 65002
[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.1"
"#;
        let path = unique_temp_path("reload-ao-conflict-before-evpn");
        write_tier_test_config(&path, initial_toml);
        let initial = Config::load_with_diagnostics(path.to_str().unwrap()).unwrap();
        assert_tier_authorized_test_config(&initial);
        let live_grpc_tcp = initial.global.telemetry.grpc_tcp.clone();
        let live_grpc_uds = initial.global.telemetry.grpc_uds.clone();
        let (apply, coordinator) = evpn_reload_apply(&initial, Ok(()));
        write_tier_test_config(&path, desired_toml);
        let (peer_mgr_tx, _peer_mgr_rx) = mpsc::channel(8);

        let returned = reload_config(
            path.to_str().unwrap(),
            &initial,
            live_grpc_tcp.as_ref(),
            live_grpc_uds.as_ref(),
            &peer_mgr_tx,
            None,
            Some(&apply),
        )
        .await;

        assert!(returned.is_none());
        let guard = coordinator.lock().unwrap();
        assert!(
            guard.model().instances().is_empty(),
            "AO boundary rejection must precede EVPN coordinator mutation"
        );
        std::fs::remove_file(&path).ok();
    }

    #[tokio::test]
    async fn reload_content_only_dataset_swap_dispatches_owned_generation() {
        let config_toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"
[policy]
rpol_files = ["policies/core.rpol"]
[policy.datasets.customers]
path = "datasets/customers.list"
[[neighbors]]
address = "192.0.2.1"
remote_asn = 65002
import_policy_chain = ["origin-guard"]
"#;
        let dir = dataset_reload_dir(config_toml, "64500\n");
        let config_path = dir.path().join("config.toml");
        let initial = Config::load_with_diagnostics(config_path.to_str().unwrap()).unwrap();
        let live = std::sync::Arc::clone(initial.policy.dataset_bindings.get("customers").unwrap());
        std::fs::write(dir.path().join("datasets/customers.list"), "64500\n64999\n").unwrap();
        let (peer_mgr_tx, _peer_mgr_rx) = mpsc::channel(4);
        let (internal_tx, generation) = spawn_generation_mock(Vec::new(), None);

        let returned = reload_config_generation(
            config_path.to_str().unwrap(),
            &initial,
            initial.global.telemetry.grpc_tcp.as_ref(),
            initial.global.telemetry.grpc_uds.as_ref(),
            &peer_mgr_tx,
            &internal_tx,
            None,
            None,
        )
        .await
        .expect("content-only dataset reload succeeds");
        assert_tier_authorized_test_config(&returned);
        assert_tier_authorized_test_config(&returned.desired);
        drop(internal_tx);
        let calls = generation.await.unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].actions.len(), 0);

        assert_eq!(live.pin().generation, 2);
        assert_eq!(live.pin().data.records(), 2);
        assert!(std::sync::Arc::ptr_eq(
            &live,
            returned.policy.dataset_bindings.get("customers").unwrap()
        ));

        // A generation that binds the contents in a new handle leaves the
        // old one alone, and the runtime config adopts the one it runs.
        std::fs::write(dir.path().join("datasets/customers.list"), "64501\n").unwrap();
        let script = vec![GenerationReply::AppliedWithNewHandles];
        let (internal_tx, generation) = spawn_generation_mock(script, None);
        let returned = reload_config_generation(
            config_path.to_str().unwrap(),
            &returned,
            initial.global.telemetry.grpc_tcp.as_ref(),
            initial.global.telemetry.grpc_uds.as_ref(),
            &peer_mgr_tx,
            &internal_tx,
            None,
            None,
        )
        .await
        .expect("a dataset reload with a new handle succeeds");
        drop(internal_tx);
        let calls = generation.await.unwrap();
        assert_eq!(live.pin().generation, 2);
        let adopted = returned.policy.dataset_bindings.get("customers").unwrap();
        assert_eq!(adopted.pin().generation, 3);
        assert_eq!(adopted.pin().data.records(), 1);
        let ran = &calls[0].candidate.policy.dataset_bindings;
        assert!(Arc::ptr_eq(adopted, ran.get("customers").unwrap()));
    }

    #[tokio::test]
    async fn reload_broken_dataset_records_reason_and_good_reload_clears_it() {
        let config_toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"
[policy]
rpol_files = ["policies/core.rpol"]
[policy.datasets.customers]
path = "datasets/customers.list"
[[neighbors]]
address = "192.0.2.1"
remote_asn = 65002
import_policy_chain = ["origin-guard"]
"#;
        let dir = dataset_reload_dir(config_toml, "64500\n");
        let config_path = dir.path().join("config.toml");
        let prior = AcceptedConfigSnapshot::load(&config_path, None).unwrap();
        let initial = prior.config_ref().clone();
        let live = std::sync::Arc::clone(initial.policy.dataset_bindings.get("customers").unwrap());
        let dataset_path = dir.path().join("datasets/customers.list");
        let (peer_mgr_tx, _peer_mgr_rx) = mpsc::channel(4);
        let (internal_tx, generation) = spawn_generation_mock(Vec::new(), None);
        let run_reload = |desired: Arc<AcceptedConfigSnapshot>| {
            reload_config_with_tcp_ao(
                SighupReloadPlan {
                    running_cluster_id: None,
                    baseline_runtime: initial.clone(),
                    desired,
                    honor_redrive: HonorRedrive::default(),
                },
                initial.global.telemetry.grpc_tcp.as_ref(),
                initial.global.telemetry.grpc_uds.as_ref(),
                &peer_mgr_tx,
                Some(&internal_tx),
                None,
                None,
                None,
                None,
                None,
            )
        };
        std::fs::write(&dataset_path, "not-an-asn\n").unwrap();
        let outcome = run_reload(Arc::new(
            AcceptedConfigSnapshot::load_for_reload(
                &config_path,
                &prior,
                &initial.policy.dataset_bindings,
            )
            .expect("broken dataset stages a failed refresh"),
        ))
        .await;
        let SighupReloadOutcome::CleanNoEffect(error) = outcome else {
            panic!("broken dataset reload must reject cleanly");
        };
        assert!(
            error
                .to_string()
                .contains("dataset customers failed to load"),
            "{error}"
        );
        assert_eq!(live.pin().generation, 1);
        assert_eq!(live.pin().data.records(), 1);
        let status = live.status();
        assert!(
            status
                .last_error
                .as_deref()
                .is_some_and(|reason| reason.contains("ASN") || reason.contains("asn")),
            "status must show the rejected refresh reason: {status:?}"
        );

        std::fs::write(&dataset_path, "64500\n").unwrap();
        run_reload(Arc::new(
            AcceptedConfigSnapshot::load_for_reload(
                &config_path,
                &prior,
                &initial.policy.dataset_bindings,
            )
            .expect("good reload loads the restored content"),
        ))
        .await
        .expect("good reload with unchanged content succeeds");
        assert_eq!(live.pin().generation, 1);
        assert_eq!(live.pin().data.records(), 1);
        assert_eq!(live.status().last_error, None);
        drop(internal_tx);
        let calls = generation.await.unwrap();
        assert!(
            calls.is_empty(),
            "unchanged dataset status must not use the generation route"
        );
    }

    #[tokio::test]
    async fn restored_dataset_with_dynamic_range_change_is_accepted() {
        let config_toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"
[policy]
rpol_files = ["policies/core.rpol"]
[policy.datasets.customers]
path = "datasets/customers.list"
[peer_groups.dynamic]
families = ["ipv4_unicast"]
[[neighbors]]
address = "192.0.2.1"
remote_asn = 65002
import_policy_chain = ["origin-guard"]
"#;
        let dir = dataset_reload_dir(config_toml, "64500\n");
        let config_path = dir.path().join("config.toml");
        let dataset_path = dir.path().join("datasets/customers.list");
        let prior = AcceptedConfigSnapshot::load(&config_path, None).unwrap();
        let initial = prior.config_ref().clone();
        let live = std::sync::Arc::clone(initial.policy.dataset_bindings.get("customers").unwrap());
        let (peer_mgr_tx, _peer_mgr_rx) = mpsc::channel(8);
        let (internal_tx, generation) = spawn_generation_mock(Vec::new(), None);
        let run_reload = |desired: Arc<AcceptedConfigSnapshot>| {
            reload_config_with_tcp_ao(
                SighupReloadPlan {
                    running_cluster_id: None,
                    baseline_runtime: initial.clone(),
                    desired,
                    honor_redrive: HonorRedrive::default(),
                },
                initial.global.telemetry.grpc_tcp.as_ref(),
                initial.global.telemetry.grpc_uds.as_ref(),
                &peer_mgr_tx,
                Some(&internal_tx),
                None,
                None,
                None,
                None,
                None,
            )
        };

        std::fs::write(&dataset_path, "not-an-asn\n").unwrap();
        let outcome = run_reload(Arc::new(
            AcceptedConfigSnapshot::load_for_reload(
                &config_path,
                &prior,
                &initial.policy.dataset_bindings,
            )
            .expect("broken dataset stages a failed refresh"),
        ))
        .await;
        assert!(matches!(outcome, SighupReloadOutcome::CleanNoEffect(_)));
        assert!(
            live.status().last_error.is_some(),
            "refused broken dataset must record the reason"
        );

        std::fs::write(&dataset_path, "64500\n").unwrap();
        let authorized = std::fs::read_to_string(&config_path).unwrap();
        std::fs::write(
            &config_path,
            format!(
                "{authorized}\n[[dynamic_neighbors]]\nprefix = \"10.0.0.0/8\"\npeer_group = \"dynamic\"\n"
            ),
        )
        .unwrap();
        let outcome = run_reload(Arc::new(
            AcceptedConfigSnapshot::load_for_reload(
                &config_path,
                &prior,
                &initial.policy.dataset_bindings,
            )
            .expect("restored dataset with a dynamic range change loads"),
        ))
        .await;
        let authority =
            outcome.expect("restored dataset plus dynamic range change must be accepted");
        assert_eq!(authority.runtime.dynamic_neighbors.len(), 1);
        assert_eq!(live.pin().generation, 1);
        assert_eq!(live.pin().data.records(), 1);
        assert_eq!(live.status().last_error, None);
        drop(internal_tx);
        assert!(
            generation.await.unwrap().is_empty(),
            "clearing a dataset error must not use the generation route"
        );
    }

    #[tokio::test]
    async fn restored_dataset_refused_for_another_reason_keeps_error() {
        let config_toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"
[policy]
rpol_files = ["policies/core.rpol"]
[policy.datasets.customers]
path = "datasets/customers.list"
[peer_groups.dynamic]
families = ["ipv4_unicast"]
[[neighbors]]
address = "192.0.2.1"
remote_asn = 65002
import_policy_chain = ["origin-guard"]
"#;
        let dir = dataset_reload_dir(config_toml, "64500\n");
        let config_path = dir.path().join("config.toml");
        let dataset_path = dir.path().join("datasets/customers.list");
        let prior = AcceptedConfigSnapshot::load(&config_path, None).unwrap();
        let initial = prior.config_ref().clone();
        let live = std::sync::Arc::clone(initial.policy.dataset_bindings.get("customers").unwrap());
        let (peer_mgr_tx, _peer_mgr_rx) = mpsc::channel(8);
        let (internal_tx, generation) = spawn_generation_mock(Vec::new(), None);
        let run_reload = |desired: Arc<AcceptedConfigSnapshot>| {
            reload_config_with_tcp_ao(
                SighupReloadPlan {
                    running_cluster_id: None,
                    baseline_runtime: initial.clone(),
                    desired,
                    honor_redrive: HonorRedrive::default(),
                },
                initial.global.telemetry.grpc_tcp.as_ref(),
                initial.global.telemetry.grpc_uds.as_ref(),
                &peer_mgr_tx,
                Some(&internal_tx),
                None,
                None,
                None,
                None,
                None,
            )
        };

        std::fs::write(&dataset_path, "not-an-asn\n").unwrap();
        let outcome = run_reload(Arc::new(
            AcceptedConfigSnapshot::load_for_reload(
                &config_path,
                &prior,
                &initial.policy.dataset_bindings,
            )
            .expect("broken dataset stages a failed refresh"),
        ))
        .await;
        assert!(matches!(outcome, SighupReloadOutcome::CleanNoEffect(_)));
        let recorded = live
            .status()
            .last_error
            .clone()
            .expect("broken dataset records the reason");

        std::fs::write(&dataset_path, "64500\n").unwrap();
        let authorized = std::fs::read_to_string(&config_path).unwrap();
        std::fs::write(
            &config_path,
            format!(
                "{}\n[[dynamic_neighbors]]\nprefix = \"10.0.0.0/8\"\npeer_group = \"dynamic\"\n",
                authorized.replace(
                    "remote_asn = 65002",
                    "remote_asn = 65002\ndescription = \"changed\""
                )
            ),
        )
        .unwrap();
        let outcome = run_reload(Arc::new(
            AcceptedConfigSnapshot::load_for_reload(
                &config_path,
                &prior,
                &initial.policy.dataset_bindings,
            )
            .expect("restored dataset with a rejected route loads"),
        ))
        .await;
        let SighupReloadOutcome::CleanNoEffect(error) = outcome else {
            panic!("combined dynamic range and static neighbor change must reject cleanly");
        };
        assert!(error.to_string().contains("dynamic_neighbors"), "{error}");
        assert_eq!(live.pin().generation, 1);
        assert_eq!(live.pin().data.records(), 1);
        assert_eq!(live.status().last_error.as_deref(), Some(recorded.as_str()));
        drop(internal_tx);
        assert!(generation.await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn reload_refused_for_another_reason_keeps_dataset_error_clear() {
        let config_toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"
[policy]
rpol_files = ["policies/core.rpol"]
[policy.datasets.customers]
path = "datasets/customers.list"
[peer_groups.dynamic]
families = ["ipv4_unicast"]
[[neighbors]]
address = "192.0.2.1"
remote_asn = 65002
import_policy_chain = ["origin-guard"]
"#;
        let dir = dataset_reload_dir(config_toml, "64500\n");
        let config_path = dir.path().join("config.toml");
        let prior = AcceptedConfigSnapshot::load(&config_path, None).unwrap();
        let initial = prior.config_ref().clone();
        let live = std::sync::Arc::clone(initial.policy.dataset_bindings.get("customers").unwrap());
        std::fs::write(dir.path().join("datasets/customers.list"), "not-an-asn\n").unwrap();
        let authorized = std::fs::read_to_string(&config_path).unwrap();
        std::fs::write(
            &config_path,
            format!(
                "{authorized}\n[[dynamic_neighbors]]\nprefix = \"10.0.0.0/8\"\npeer_group = \"dynamic\"\n"
            ),
        )
        .unwrap();
        let (peer_mgr_tx, _peer_mgr_rx) = mpsc::channel(4);
        let (internal_tx, generation) = spawn_generation_mock(Vec::new(), None);
        let desired = Arc::new(
            AcceptedConfigSnapshot::load_for_reload(
                &config_path,
                &prior,
                &initial.policy.dataset_bindings,
            )
            .expect("combined rejection stages a failed dataset refresh"),
        );
        let outcome = reload_config_with_tcp_ao(
            SighupReloadPlan {
                running_cluster_id: None,
                baseline_runtime: initial.clone(),
                desired,
                honor_redrive: HonorRedrive::default(),
            },
            initial.global.telemetry.grpc_tcp.as_ref(),
            initial.global.telemetry.grpc_uds.as_ref(),
            &peer_mgr_tx,
            Some(&internal_tx),
            None,
            None,
            None,
            None,
            None,
        )
        .await;
        let SighupReloadOutcome::CleanNoEffect(error) = outcome else {
            panic!("combined dynamic-neighbor and dataset reload must reject cleanly");
        };
        assert!(error.to_string().contains("dynamic_neighbors"), "{error}");
        assert_eq!(live.pin().generation, 1);
        assert_eq!(live.pin().data.records(), 1);
        assert_eq!(live.status().last_error, None);
        drop(internal_tx);
        assert!(generation.await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn reload_dataset_changed_mid_read_records_reason_without_mutating_snapshot() {
        use std::io::Write as _;

        let config_toml = "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n\
            [global.telemetry]\nlog_format = \"json\"\n\
            [policy]\nrpol_files = [\"policies/core.rpol\"]\n\
            [policy.datasets.customers]\npath = \"datasets/customers.list\"\n\
            [[neighbors]]\naddress = \"192.0.2.1\"\nremote_asn = 65002\n\
            import_policy_chain = [\"origin-guard\"]\n";
        let dir = dataset_reload_dir(config_toml, "64500\n");
        let config_path = dir.path().join("config.toml");
        let dataset_path = dir.path().join("datasets/customers.list");
        let prior = AcceptedConfigSnapshot::load(&config_path, None).unwrap();
        let initial = prior.config_ref().clone();
        let live = std::sync::Arc::clone(initial.policy.dataset_bindings.get("customers").unwrap());
        let (peer_mgr_tx, _peer_mgr_rx) = mpsc::channel(4);
        let (internal_tx, generation) = spawn_generation_mock(Vec::new(), None);
        let run_reload = |desired: Arc<AcceptedConfigSnapshot>| {
            let plan = SighupReloadPlan {
                running_cluster_id: None,
                baseline_runtime: initial.clone(),
                desired,
                honor_redrive: HonorRedrive::default(),
            };
            reload_config_with_tcp_ao(
                plan,
                initial.global.telemetry.grpc_tcp.as_ref(),
                initial.global.telemetry.grpc_uds.as_ref(),
                &peer_mgr_tx,
                Some(&internal_tx),
                None,
                None,
                None,
                None,
                None,
            )
        };

        let dataset_canon = dataset_path.canonicalize().unwrap();
        let edit_dataset = dataset_path.clone();
        let desired = {
            let _guard =
                rustbgpd_policy::datasets::set_after_read_hook(Some(dataset_canon), move |_| {
                    let mut file = std::fs::OpenOptions::new()
                        .append(true)
                        .open(&edit_dataset)
                        .unwrap();
                    writeln!(file, "64999").unwrap();
                });
            Arc::new(
                AcceptedConfigSnapshot::load_for_reload(
                    &config_path,
                    &prior,
                    &initial.policy.dataset_bindings,
                )
                .expect("reload stages failed dataset refresh for generation rejection"),
            )
        };
        let SighupReloadOutcome::CleanNoEffect(error) = run_reload(desired).await else {
            panic!("mid-read dataset edit must reject the reload cleanly");
        };
        assert!(
            error
                .to_string()
                .contains("changed while reading; retry after the save finishes"),
            "{error}"
        );
        assert_eq!(live.pin().generation, 1);
        assert_eq!(live.pin().data.records(), 1);
        assert!(
            live.status().last_error.as_deref().is_some_and(|reason| {
                reason.contains("changed while reading; retry after the save finishes")
            }),
            "{:?}",
            live.status()
        );

        // Once the save finishes, the next reload starts from `prior` and
        // publishes the complete file.
        let desired = Arc::new(
            AcceptedConfigSnapshot::load_for_reload(
                &config_path,
                &prior,
                &initial.policy.dataset_bindings,
            )
            .expect("clean reload loads complete dataset"),
        );
        let returned = run_reload(desired)
            .await
            .expect("next clean reload succeeds");
        drop(internal_tx);
        let calls = generation.await.unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(live.pin().generation, 2);
        assert_eq!(live.pin().data.records(), 2);
        assert_eq!(live.status().last_error, None);
        assert!(std::sync::Arc::ptr_eq(
            &live,
            returned.policy.dataset_bindings.get("customers").unwrap()
        ));
    }

    #[tokio::test]
    async fn reload_halt_before_dataset_step_leaves_live_snapshot_unmodified() {
        let config_toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"
[policy]
rpol_files = ["policies/core.rpol"]
[policy.datasets.customers]
path = "datasets/customers.list"
[[neighbors]]
address = "192.0.2.1"
remote_asn = 65002
import_policy_chain = ["origin-guard"]
"#;
        let dir = dataset_reload_dir(config_toml, "64500\n");
        let config_path = dir.path().join("config.toml");
        let initial = Config::load_with_diagnostics(config_path.to_str().unwrap()).unwrap();
        let live = std::sync::Arc::clone(initial.policy.dataset_bindings.get("customers").unwrap());
        std::fs::write(dir.path().join("datasets/customers.list"), "64500\n64999\n").unwrap();
        // Explain is opt-in, so `enabled = true` is the value that
        // differs from the live snapshot and forces the explain-sync
        // step this test halts at.
        write_tier_test_config(
            &config_path,
            &format!("{config_toml}\n[policy.explain]\nenabled = true\n"),
        );
        let (peer_mgr_tx, peer_mgr_rx) = mpsc::channel(1);
        drop(peer_mgr_rx);

        let outcome = reload_config(
            config_path.to_str().unwrap(),
            &initial,
            initial.global.telemetry.grpc_tcp.as_ref(),
            initial.global.telemetry.grpc_uds.as_ref(),
            &peer_mgr_tx,
            None,
            None,
        )
        .await;
        assert!(matches!(outcome, SighupReloadOutcome::CleanNoEffect(_)));

        assert_eq!(live.pin().generation, 1);
        assert_eq!(live.pin().data.records(), 1);
        assert!(std::sync::Arc::ptr_eq(
            &live,
            initial.policy.dataset_bindings.get("customers").unwrap()
        ));
    }

    #[tokio::test]
    async fn reload_rejects_tcp_ao_pin_conflict_without_committing_staged_datasets() {
        let initial_toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"
[policy]
rpol_files = ["policies/core.rpol"]
[policy.datasets.customers]
path = "datasets/customers.list"
[peer_groups.dynamic]
hold_time = 90
[[dynamic_neighbors]]
prefix = "10.0.0.0/8"
peer_group = "dynamic"
tcp_ao = { key = "startup", send_id = 1, recv_id = 2, algorithm = "hmac(sha256)" }
"#;
        let desired_toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"
[policy]
rpol_files = ["policies/core.rpol"]
[policy.datasets.customers]
path = "datasets/customers.list"
[peer_groups.dynamic]
hold_time = 90
[[neighbors]]
address = "10.1.1.1"
remote_asn = 65002
"#;
        let dir = dataset_reload_dir(initial_toml, "64500\n");
        let config_path = dir.path().join("config.toml");
        let initial = Config::load_with_diagnostics(config_path.to_str().unwrap()).unwrap();
        let live = std::sync::Arc::clone(initial.policy.dataset_bindings.get("customers").unwrap());
        std::fs::write(dir.path().join("datasets/customers.list"), "64500\n64999\n").unwrap();
        write_tier_test_config(&config_path, desired_toml);
        let (peer_mgr_tx, _peer_mgr_rx) = mpsc::channel(8);

        let returned = reload_config(
            config_path.to_str().unwrap(),
            &initial,
            initial.global.telemetry.grpc_tcp.as_ref(),
            initial.global.telemetry.grpc_uds.as_ref(),
            &peer_mgr_tx,
            None,
            None,
        )
        .await;

        assert!(returned.is_none());
        assert_eq!(live.pin().generation, 1);
        assert_eq!(live.pin().data.records(), 1);
        assert!(live.status().last_error.is_none());
    }

    /// A first keyring stays pending on every reload of the same file while the
    /// range keeps its live authentication; a switch from TCP MD5 is refused
    /// without effect. Both receipts name the setting that waits.
    #[tokio::test]
    async fn first_dynamic_keyring_reloads_report_the_pending_key() {
        let toml = |group: &str, extra: &str| {
            format!(
                "{}\n[peer_groups.dynamic]\nhold_time = 90\n[peer_groups.md5]\n\
                 md5_password = \"prior\"\n[[dynamic_neighbors]]\n\
                 prefix = \"192.0.2.0/24\"\npeer_group = \"{group}\"\n{extra}",
                baseline_toml()
            )
        };
        let desired = toml(
            "dynamic",
            "description = \"edited\"\ntcp_ao = { key = \"first\", send_id = 1, recv_id = 1, \
             algorithm = \"hmac(sha256)\" }\n",
        );
        for (group, accepted) in [("dynamic", true), ("md5", false)] {
            let trace = Arc::new(Mutex::new(SighupReloadTrace::default()));
            let (outcomes, tags) =
                drive_reloads_traced(&toml(group, ""), &desired, 2, Some(trace.clone())).await;
            for outcome in outcomes {
                let Some(settled) = outcome.as_ref() else {
                    assert!(outcome.is_none() && !accepted);
                    continue;
                };
                assert!(accepted);
                let range = &settled.runtime.dynamic_neighbors[0];
                assert!(range.tcp_ao.is_none());
                assert_eq!(range.description.as_deref(), Some("edited"));
                assert!(settled.desired.dynamic_neighbors[0].tcp_ao.is_some());
            }
            assert!(tags.is_empty(), "{tags:?}");
            assert_eq!(
                trace.lock().unwrap().pending_restart_required_fields,
                BTreeSet::from(["[[dynamic_neighbors]].tcp_ao".to_owned()])
            );
        }
    }

    #[test]
    fn dynamic_tcp_ao_pin_count_reports_only_affected_ranges() {
        let config = |ranges: &[(&str, &str)]| {
            let ranges = ranges.iter().fold(String::new(), |mut output, (prefix, key)| {
                write!(
                    output,
                    "[[dynamic_neighbors]]\nprefix = \"{prefix}\"\npeer_group = \"dynamic\"\ntcp_ao = {{ key = \"{key}\", send_id = 1, recv_id = 2, algorithm = \"hmac(sha256)\" }}\n"
                )
                .expect("writing to a String cannot fail");
                output
            });
            format!(
                "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n[global.telemetry]\nlog_format = \"json\"\n[peer_groups.dynamic]\nhold_time = 90\n{ranges}"
            )
        };
        let load = |ranges: &[(&str, &str)]| load_tier_test_toml(&config(ranges), "test");
        let current = load(&[
            ("192.0.2.0/24", "one"),
            ("198.51.100.0/24", "two"),
            ("203.0.113.0/24", "three"),
        ]);

        for (label, ranges, expected) in [
            (
                "equivalent host bits",
                vec![
                    ("192.0.2.1/24", "one"),
                    ("198.51.100.0/24", "two"),
                    ("203.0.113.0/24", "three"),
                ],
                0,
            ),
            (
                "reorder",
                vec![
                    ("203.0.113.0/24", "three"),
                    ("192.0.2.0/24", "one"),
                    ("198.51.100.0/24", "two"),
                ],
                0,
            ),
            (
                "rotate subset",
                vec![
                    ("192.0.2.0/24", "one"),
                    ("198.51.100.0/24", "changed"),
                    ("203.0.113.0/24", "three"),
                ],
                1,
            ),
            (
                "remove",
                vec![("192.0.2.0/24", "one"), ("198.51.100.0/24", "two")],
                1,
            ),
            (
                "add",
                vec![
                    ("192.0.2.0/24", "one"),
                    ("198.51.100.0/24", "two"),
                    ("203.0.113.0/24", "three"),
                    ("10.0.0.0/24", "four"),
                ],
                1,
            ),
        ] {
            let mut candidate = load(&ranges);
            assert_eq!(
                config::pin_dynamic_tcp_ao_startup_only(&mut candidate, &current),
                Ok(expected),
                "{label}"
            );
            if expected > 0 {
                assert_eq!(
                    candidate.dynamic_neighbors, current.dynamic_neighbors,
                    "{label}"
                );
            } else if label == "equivalent host bits" {
                assert_eq!(candidate.dynamic_neighbors[0].prefix, "192.0.2.1/24");
            }
        }
    }

    #[tokio::test]
    async fn tcp_ao_pin_applies_new_chain_with_its_edited_definition() {
        let live = baseline_toml().replace(
            "hold_time = 90",
            r#"tcp_ao = { key = "prior-key", send_id = 1, recv_id = 1, algorithm = "hmac(sha256)" }
import_policy_chain = ["former"]
export_policy_chain = ["shared"]

[[neighbors]]
address = "10.0.0.3"
remote_asn = 65003
import_policy_chain = ["X"]

[policy.definitions.former]
default_action = "permit"
[policy.definitions.X]
default_action = "deny"
[policy.definitions.shared]
default_action = "deny""#,
        );
        let changed = live
            .replace("prior-key", "edited-key")
            .replace("[\"former\"]", "[\"X\"]")
            .replace("\"deny\"", "\"permit\"");
        let (outcome, _) = drive_reload(&live, &changed).await;
        let settled = outcome.expect("co-edited policy applies");
        let runtime = &settled.runtime;
        let neighbor = &runtime.neighbors[0];
        assert_eq!(neighbor.tcp_ao.as_ref().unwrap().0[0].key, "prior-key");
        assert_eq!(neighbor.import_policy_chain, ["X"]);
        assert_eq!(runtime.policy.definitions["shared"].default_action, "deny");
        assert_eq!(runtime.policy.definitions["X"].default_action, "permit");
        let diff = config::diff_config(&load_tier_test_toml(&live, "live"), &settled.desired);
        assert_eq!(
            diff.neighbor_tcp_ao_held,
            ["[[neighbors]].tcp_ao", "[policy.definitions.shared]"]
        );
    }

    #[tokio::test]
    async fn tcp_ao_pin_applies_newly_inherited_global_chains() {
        let live = baseline_toml().replace(
            "hold_time = 90",
            r#"tcp_ao = { key = "prior-key", send_id = 1, recv_id = 1, algorithm = "hmac(sha256)" }
import_policy_chain = ["local"]
export_policy_chain = ["local"]

[policy]
import_chain = ["former"]
export_chain = ["former"]

[policy.definitions.local]
default_action = "permit"
[policy.definitions.former]
default_action = "deny"
[policy.definitions.next]
default_action = "permit""#,
        );
        let changed = live
            .replace("prior-key", "edited-key")
            .replace("[\"local\"]", "[]")
            .replace("[\"former\"]", "[\"next\"]");
        let (outcome, _) = drive_reload(&live, &changed).await;
        let settled = outcome.expect("co-edited policy applies");
        assert_eq!(settled.runtime.policy.import_chain, ["next"]);
        assert_eq!(settled.runtime.policy.export_chain, ["next"]);
        let diff = config::diff_config(&load_tier_test_toml(&live, "live"), &settled.desired);
        assert_eq!(diff.neighbor_tcp_ao_held, ["[[neighbors]].tcp_ao"]);
    }

    #[tokio::test]
    async fn tcp_ao_pin_releases_a_policy_dropped_by_the_retained_neighbor() {
        let live = baseline_toml().replace(
            "hold_time = 90",
            r#"hold_time = 90
tcp_ao = { key = "prior-key", send_id = 1, recv_id = 1, algorithm = "hmac(sha256)" }
import_policy_chain = ["former"]

[policy.definitions.former]
default_action = "permit""#,
        );
        let changed = live
            .replace("prior-key", "edited-key")
            .replace("former", "replacement");
        let (outcome, _) = drive_reload(&live, &changed).await;
        let runtime = outcome.expect("co-edited import chain applies").runtime;
        let neighbor = &runtime.neighbors[0];
        assert_eq!(neighbor.tcp_ao.as_ref().unwrap().0[0].key, "prior-key");
        assert_eq!(neighbor.import_policy_chain, ["replacement"]);
        assert!(!runtime.policy.definitions.contains_key("former"));
        assert!(runtime.validate().is_ok());
    }

    #[tokio::test]
    async fn reload_pins_tcp_ao_dependency_edits_to_startup_snapshot() {
        let initial = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[peer_groups.secure]
hold_time = 90
import_policy_chain = ["keep"]

[policy.definitions.keep]
default_action = "permit"

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
peer_group = "secure"
tcp_ao = { key = "old-secret", send_id = 1, recv_id = 1, algorithm = "hmac(sha256)" }
"#;
        let new_toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[peer_groups.secure]
hold_time = 90
md5_password = "md5-secret"
import_policy_chain = ["keep"]

[policy.definitions.keep]
default_action = "deny"

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
peer_group = "secure"
"#;

        let (returned, tags) = drive_reload(initial, new_toml).await;
        let returned = returned.expect("reload should return pinned runtime config");

        assert!(
            tags.is_empty(),
            "tcp_ao dependency edits must be restart-required and must not hot-apply: {tags:?}"
        );
        assert!(
            returned.peer_groups["secure"].md5_password.is_none(),
            "runtime peer-group dependency snapshot must stay compatible with the live TCP-AO neighbor"
        );
        assert!(
            returned.policy.definitions["keep"].default_action == "permit",
            "runtime policy dependencies must be pinned with the live TCP-AO neighbor"
        );
        assert_eq!(
            returned.desired.peer_groups["secure"]
                .md5_password
                .as_deref(),
            Some("md5-secret"),
            "desired TOML must keep the operator's peer-group edit for restart"
        );
        assert!(
            returned
                .desired
                .policy
                .definitions
                .get("keep")
                .is_some_and(|definition| definition.default_action == "deny"),
            "desired TOML must keep the operator's policy edit for restart"
        );
    }

    /// Adding a named policy definition on reload must surface as a
    /// `SetPolicy` command to the peer manager — proving the reload
    /// path no longer silently ignores `[policy.definitions.*]` edits.
    #[tokio::test]
    async fn reload_applies_named_policy_addition() {
        let new_toml = format!(
            "{}\n[policy.definitions.block-private]\ndefault_action = \"deny\"\n",
            baseline_toml()
        );
        let (returned, tags) = drive_reload(baseline_toml(), &new_toml).await;
        let returned = returned.expect("reload must succeed");
        assert_eq!(
            tags,
            vec!["ApplyReloadGeneration(hot=0,replace=0,add=0,remove=0)".to_string()],
            "a policy addition is one generation with no session action"
        );
        assert!(returned.policy.definitions.contains_key("block-private"));
    }

    #[tokio::test]
    async fn reload_adopts_disabled_dampening_parameters_without_session_actions() {
        let new_toml = format!(
            "{}\n[policy.route_flap_dampening]\nmode = \"observe\"\nsuppress = 7000\n",
            baseline_toml()
        );
        let (returned, tags) = drive_reload(baseline_toml(), &new_toml).await;
        assert_eq!(
            tags,
            ["ApplyReloadGeneration(hot=0,replace=0,add=0,remove=0)"]
        );
        let returned = returned.expect("disabled schema reload succeeds");
        let parameters = returned.policy.route_flap_dampening.as_ref().unwrap();
        assert_eq!(parameters.suppress, 7000);
        assert_eq!(parameters.mode, config::DampeningMode::Observe);
    }

    /// ADR-0073: an explain-only reload must adopt the new
    /// `[policy.explain]` into the returned snapshot (so sessions
    /// established after the reload honour it) even though it takes the
    /// "no neighbor/policy/peer-group changes" early-return path.
    #[tokio::test]
    async fn reload_explain_only_adopts_new_snapshot() {
        let new_toml = format!(
            "{}\n[policy.explain]\nenabled = false\ncache_size = 512\n",
            baseline_toml()
        );
        let (returned, _tags) = drive_reload(baseline_toml(), &new_toml).await;
        let reloaded = returned.expect("reload must succeed");
        assert!(!reloaded.policy.explain.enabled);
        assert_eq!(reloaded.policy.explain.cache_size, 512);
    }

    /// An explain-only reload plans only `[policy.explain]` and needs no
    /// restart; the finalizer records its applied target.
    #[tokio::test]
    async fn reload_explain_only_names_only_its_section() {
        let new_toml = format!(
            "{}\n[policy.explain]\nenabled = false\ncache_size = 512\n",
            baseline_toml()
        );
        let trace: SighupReloadTraceHandle = Arc::new(Mutex::new(SighupReloadTrace::default()));
        let (mut outcomes, _tags) =
            drive_reloads_traced(baseline_toml(), &new_toml, 1, Some(Arc::clone(&trace))).await;
        let reloaded = outcomes.pop().unwrap().expect("reload must succeed");
        assert!(!reloaded.policy.explain.enabled);
        assert_eq!(reloaded.policy.explain.cache_size, 512);
        let trace = trace.lock().unwrap();
        assert!(trace.planned.contains(&SighupEffect {
            bucket: "policy.explain.sync",
            target: "[policy.explain]".to_string(),
        }));
        assert!(
            !trace
                .planned
                .iter()
                .any(|effect| effect.bucket == "policy.explain.sync"
                    && effect.target == "[policy.reject_retention]")
        );
        assert!(trace.pending_restart_required_fields.is_empty());
    }

    /// Writing out default values changes nothing: no restart is pending and
    /// no step is planned.
    #[tokio::test]
    async fn reload_of_written_default_values_is_no_change() {
        let old = format!(
            "{}\n[rpki]\n[[rpki.cache_servers]]\naddress = \"127.0.0.1:3323\"\n\
             [bmp]\n[[bmp.collectors]]\naddress = \"127.0.0.1:5000\"\n",
            baseline_toml()
        );
        let new = old
            .replace(
                "[global]\n",
                "[global]\nfast_external_failover = true\ndynamic_neighbor_limit = 100\n",
            )
            .replace(
                "[rpki]\n",
                "[rpki]\nmax_records_per_cache = 4000000\nmax_records_total = 10000000\n",
            )
            .replace("[bmp]\n", "[bmp]\nsys_name = \"rustbgpd\"\n");
        let absent = baseline_toml();
        let empty = format!("{absent}\n[bmp]\n[rpki]\n[gnmi_dialout]\n");
        for (from, to) in [
            (old.as_str(), new.as_str()),
            (&new, &old),
            (absent, &empty),
            (&empty, absent),
        ] {
            let trace: SighupReloadTraceHandle = Arc::new(Mutex::new(SighupReloadTrace::default()));
            let (mut outcomes, _tags) =
                drive_reloads_traced(from, to, 1, Some(Arc::clone(&trace))).await;
            outcomes.pop().unwrap().expect("reload must succeed");
            let trace = trace.lock().unwrap();
            assert!(trace.pending_restart_required_fields.is_empty());
            assert!(trace.planned.is_empty(), "{:?}", trace.planned);
            assert!(!trace.dialout_targets_pending);
        }
    }

    /// A retention-only reload names `[policy.reject_retention]`, not
    /// `[policy.explain]`, and needs no restart.
    #[tokio::test]
    async fn reload_reject_retention_only_names_its_section() {
        let new_toml = format!(
            "{}\n[policy.reject_retention]\nenabled = false\ncapacity = 512\n",
            baseline_toml()
        );
        let trace: SighupReloadTraceHandle = Arc::new(Mutex::new(SighupReloadTrace::default()));
        let (mut outcomes, _tags) =
            drive_reloads_traced(baseline_toml(), &new_toml, 1, Some(Arc::clone(&trace))).await;
        let reloaded = outcomes.pop().unwrap().expect("reload must succeed");
        assert!(!reloaded.policy.reject_retention.enabled);
        assert_eq!(reloaded.policy.reject_retention.capacity, 512);
        let trace = trace.lock().unwrap();
        assert!(trace.planned.contains(&SighupEffect {
            bucket: "policy.explain.sync",
            target: "[policy.reject_retention]".to_string(),
        }));
        assert!(
            !trace
                .planned
                .iter()
                .any(|effect| effect.bucket == "policy.explain.sync"
                    && effect.target == "[policy.explain]")
        );
        assert!(trace.pending_restart_required_fields.is_empty());
    }

    /// A reload that changes both policy-session sections plans each once.
    #[tokio::test]
    async fn reload_explain_and_reject_retention_name_both_sections() {
        let new_toml = format!(
            "{}\n[policy.explain]\nenabled = false\ncache_size = 512\n\
             [policy.reject_retention]\nenabled = false\ncapacity = 512\n",
            baseline_toml()
        );
        let trace: SighupReloadTraceHandle = Arc::new(Mutex::new(SighupReloadTrace::default()));
        let (mut outcomes, _tags) =
            drive_reloads_traced(baseline_toml(), &new_toml, 1, Some(Arc::clone(&trace))).await;
        outcomes.pop().unwrap().expect("reload must succeed");
        let trace = trace.lock().unwrap();
        for target in ["[policy.explain]", "[policy.reject_retention]"] {
            assert_eq!(
                trace
                    .planned
                    .iter()
                    .filter(
                        |effect| effect.bucket == "policy.explain.sync" && effect.target == target
                    )
                    .count(),
                1,
                "{target} must appear once in the plan"
            );
        }
        assert!(trace.pending_restart_required_fields.is_empty());
    }

    /// Reloading the same file again lists neither policy section: the
    /// first reload adopted the new values for sessions established later.
    #[tokio::test]
    async fn reload_same_policy_sections_second_time_lists_nothing() {
        let new_toml = format!(
            "{}\n[policy.explain]\nenabled = false\ncache_size = 512\n\
             [policy.reject_retention]\nenabled = false\ncapacity = 512\n",
            baseline_toml()
        );
        let first_trace: SighupReloadTraceHandle =
            Arc::new(Mutex::new(SighupReloadTrace::default()));
        let (mut outcomes, _tags) = drive_reloads_traced(
            baseline_toml(),
            &new_toml,
            1,
            Some(Arc::clone(&first_trace)),
        )
        .await;
        let first = outcomes.pop().unwrap().expect("first reload must succeed");
        assert_eq!(first_trace.lock().unwrap().planned.len(), 2);
        let rebuilt = toml::to_string_pretty(&first.runtime).unwrap();
        let second_trace: SighupReloadTraceHandle =
            Arc::new(Mutex::new(SighupReloadTrace::default()));
        let (mut outcomes, _tags) =
            drive_reloads_traced(&rebuilt, &new_toml, 1, Some(Arc::clone(&second_trace))).await;
        outcomes.pop().unwrap().expect("second reload must succeed");
        let trace = second_trace.lock().unwrap();
        assert!(trace.planned.is_empty(), "{:?}", trace.planned);
        assert!(trace.pending_restart_required_fields.is_empty());
    }

    /// With a neighbor edit in the same file, the generation carries both
    /// sections, and the record still names them.
    #[tokio::test]
    async fn generation_reload_names_the_changed_diagnostic_sections() {
        let new_toml = format!(
            "{}\n[policy.explain]\ncache_size = 512\n[policy.reject_retention]\nenabled = false\n",
            baseline_toml().replace("hold_time = 90", "hold_time = 60")
        );
        let trace: SighupReloadTraceHandle = Arc::default();
        let (mut outcomes, _tags) =
            drive_reloads_traced(baseline_toml(), &new_toml, 1, Some(Arc::clone(&trace))).await;
        outcomes.pop().unwrap().expect("reload must succeed");
        let trace = trace.lock().unwrap();
        assert_eq!(trace.route, Some("generation"));
        for target in ["[policy.explain]", "[policy.reject_retention]"] {
            assert!(trace.planned.contains(&SighupEffect {
                bucket: "policy.explain.sync",
                target: target.to_string(),
            }));
        }
        assert!(trace.explain_snapshot_pending && trace.reject_retention_snapshot_pending);
        assert!(trace.pending_restart_required_fields.is_empty());
    }

    /// On a mixed reload (a policy edit alongside the section change) the
    /// applied target is recorded for the section that changed, and not for
    /// the other one.
    #[tokio::test]
    async fn reload_mixed_retention_change_records_only_retention() {
        let new_toml = format!(
            "{}\n[policy.reject_retention]\nenabled = false\ncapacity = 512\n",
            baseline_toml().replace(
                "listen_port = 179",
                "listen_port = 179\nhonor_graceful_shutdown = true"
            )
        );
        let trace: SighupReloadTraceHandle = Arc::new(Mutex::new(SighupReloadTrace::default()));
        let (mut outcomes, _tags) =
            drive_reloads_traced(baseline_toml(), &new_toml, 1, Some(Arc::clone(&trace))).await;
        outcomes.pop().unwrap().expect("reload must succeed");
        let trace = trace.lock().unwrap();
        assert!(trace.applied.contains(&SighupEffect {
            bucket: "policy.explain.sync",
            target: "[policy.reject_retention]".to_string(),
        }));
        assert!(
            !trace
                .applied
                .iter()
                .any(|effect| effect.bucket == "policy.explain.sync"
                    && effect.target == "[policy.explain]")
        );
        assert!(trace.pending_restart_required_fields.is_empty());
    }

    /// A mixed reload that changes both sections records each applied target
    /// exactly once.
    #[tokio::test]
    async fn reload_mixed_both_policy_sections_record_each_once() {
        let new_toml = format!(
            "{}\n[policy.explain]\nenabled = false\ncache_size = 512\n\
             [policy.reject_retention]\nenabled = false\ncapacity = 512\n",
            baseline_toml().replace(
                "listen_port = 179",
                "listen_port = 179\nhonor_graceful_shutdown = true"
            )
        );
        let trace: SighupReloadTraceHandle = Arc::new(Mutex::new(SighupReloadTrace::default()));
        let (mut outcomes, _tags) =
            drive_reloads_traced(baseline_toml(), &new_toml, 1, Some(Arc::clone(&trace))).await;
        outcomes.pop().unwrap().expect("reload must succeed");
        let trace = trace.lock().unwrap();
        for target in ["[policy.explain]", "[policy.reject_retention]"] {
            assert_eq!(
                trace
                    .applied
                    .iter()
                    .filter(
                        |effect| effect.bucket == "policy.explain.sync" && effect.target == target
                    )
                    .count(),
                1,
                "{target} must appear once in the applied set"
            );
        }
    }

    /// A failed policy-session snapshot sync names the section the reload
    /// actually changed.
    #[tokio::test]
    async fn reload_failed_policy_sync_names_the_changed_section() {
        let new_toml = format!(
            "{}\n[policy.reject_retention]\nenabled = false\ncapacity = 512\n",
            baseline_toml().replace(
                "listen_port = 179",
                "listen_port = 179\nhonor_graceful_shutdown = true"
            )
        );
        let (mut outcomes, _tags) = drive_reloads_with_policy_sync(
            baseline_toml(),
            &new_toml,
            1,
            None,
            None,
            Some(SyncFault::LoseExplainAck),
        )
        .await;
        // A failed first mutation reports a clean rejection; a failure after
        // an earlier applied step reports a known-partial authority. Both
        // carry the same bucket/target.
        let failures: Vec<ReloadStepFailure> = match outcomes.pop().unwrap() {
            SighupReloadOutcome::Acknowledged(authority) => match authority.completion {
                SighupCompletion::KnownPartial { failures } => failures,
                SighupCompletion::Complete => panic!("the failed sync must not report complete"),
            },
            SighupReloadOutcome::CleanNoEffect(SighupReloadError::Failed(failure))
            | SighupReloadOutcome::RecoveryFenced {
                error: SighupReloadError::Failed(failure),
                ..
            } => vec![failure],
            other => panic!("unexpected outcome for a failed sync step: {other:?}"),
        };
        assert!(
            failures
                .iter()
                .any(|failure| failure.bucket == "policy.explain.sync"
                    && failure.target == "[policy.reject_retention]"),
            "{failures:?}"
        );
        assert!(
            !failures
                .iter()
                .any(|failure| failure.target == "[policy.explain]"),
            "{failures:?}"
        );
    }

    /// ADR-0073 (mixed reload): when `[policy.explain]` changes alongside
    /// a hot-applied edit, the returned snapshot must still carry the new
    /// explain block. The reconcile path builds `working_config` from
    /// `current`, so without the explicit copy the new explain would be
    /// lost despite the warning promising new sessions honour it.
    #[tokio::test]
    async fn reload_mixed_change_preserves_new_explain() {
        let new_toml = format!(
            "{}\n[policy.definitions.block-private]\ndefault_action = \"deny\"\n\n[policy.explain]\nenabled = false\ncache_size = 333\n",
            baseline_toml()
        );
        let (returned, tags) = drive_reload(baseline_toml(), &new_toml).await;
        let reloaded = returned.expect("reload must succeed");
        // The policy addition rode the generation...
        assert_eq!(
            tags,
            vec!["ApplyReloadGeneration(hot=0,replace=0,add=0,remove=0)".to_string()]
        );
        assert!(reloaded.policy.definitions.contains_key("block-private"));
        // ...and the restart-required explain block is in the snapshot.
        assert!(
            !reloaded.policy.explain.enabled,
            "mixed reload must adopt the new explain.enabled"
        );
        assert_eq!(
            reloaded.policy.explain.cache_size, 333,
            "mixed reload must adopt the new explain.cache_size"
        );
    }

    /// ADR-0073 (mid-reload race): when explain changes alongside a
    /// neighbor edit that rebuilds the peer, the peer manager must see the
    /// new explain before it constructs the session. On the generation
    /// route the single candidate carries the explain block and the
    /// executor swaps its snapshot before any replacement, so the proof is
    /// that one command carries both the replacement and the new explain.
    #[tokio::test]
    async fn reload_generation_carries_explain_with_the_session_replacement() {
        let new_toml = format!(
            "{}\n[policy.explain]\nenabled = true\n",
            baseline_toml().replace("hold_time = 90", "hold_time = 120")
        );
        let (outcome, tags, calls) =
            drive_generation(baseline_toml(), &new_toml, GenerationReply::Applied).await;
        let returned = outcome.expect("reload must succeed");
        assert_eq!(
            tags,
            vec!["ApplyReloadGeneration(hot=0,replace=1,add=0,remove=0)".to_string()]
        );
        assert!(calls[0].candidate.policy.explain.enabled);
        assert_eq!(
            calls[0].actions[0].kind,
            config::ReloadPeerActionKind::Replace
        );
        assert!(returned.policy.explain.enabled);
    }

    /// Load-bearing peer-group reload proof: adding a definition must surface
    /// as `SetPeerGroup`, and the timed max-prefix policy must survive the
    /// config -> API -> config round trip. Dropping the field from either
    /// policy-admin conversion makes the final value assertion red.
    #[tokio::test]
    async fn reload_applies_peer_group_addition_with_max_prefix_restart() {
        let new_toml = format!(
            "{}\n[peer_groups.external]\nhold_time = 60\nmax_prefix_restart_seconds = 300\n",
            baseline_toml()
        );
        let (returned, tags) = drive_reload(baseline_toml(), &new_toml).await;
        let returned = returned.expect("reload must succeed");
        assert_eq!(
            tags,
            vec!["ApplyReloadGeneration(hot=0,replace=0,add=0,remove=0)".to_string()]
        );
        assert_eq!(
            returned.peer_groups["external"]
                .max_prefix_restart_seconds
                .map(std::num::NonZeroU32::get),
            Some(300),
            "SIGHUP must preserve the peer-group timed-restart policy"
        );
    }

    /// Changing the global `import_chain` on reload must surface as
    /// `SetGlobalImportChain` (or `ClearGlobalImportChain` when empty).
    #[tokio::test]
    async fn reload_applies_global_import_chain_change() {
        let initial = format!(
            "{}\n[policy.definitions.foo]\ndefault_action = \"permit\"\n",
            baseline_toml()
        );
        let new_toml = format!(
            "{}\n[policy.definitions.foo]\ndefault_action = \"permit\"\n[policy]\nimport_chain = [\"foo\"]\n",
            baseline_toml()
        );
        let (returned, tags) = drive_reload(&initial, &new_toml).await;
        let returned = returned.expect("reload must succeed");
        assert_eq!(
            tags,
            vec!["ApplyReloadGeneration(hot=0,replace=0,add=0,remove=0)".to_string()]
        );
        assert_eq!(returned.policy.import_chain, vec!["foo".to_string()]);
    }

    /// Removing a policy definition is part of the single candidate the
    /// generation adopts; there is no separate delete step that could fire a
    /// transient still-referenced rejection.
    #[tokio::test]
    async fn reload_applies_policy_removal_within_the_generation() {
        let initial = format!(
            "{}\n[policy.definitions.old]\ndefault_action = \"permit\"\n",
            baseline_toml()
        );
        let (returned, tags) = drive_reload(&initial, baseline_toml()).await;
        let returned = returned.expect("reload must succeed");
        assert_eq!(
            tags,
            vec!["ApplyReloadGeneration(hot=0,replace=0,add=0,remove=0)".to_string()]
        );
        assert!(!returned.policy.definitions.contains_key("old"));
    }

    /// A generation-class candidate whose executor restored the prior
    /// generation is a clean rejection: nothing partial is adopted, the
    /// returned authority is absent, and no catalog step fired separately.
    #[tokio::test]
    async fn reload_generation_failure_is_clean_not_partial() {
        let new_toml = format!(
            "{baseline}\n[policy.definitions.block-private]\ndefault_action = \"deny\"\n\n[[neighbors]]\naddress = \"10.0.0.99\"\nremote_asn = 65099\nhold_time = 90\n",
            baseline = baseline_toml()
        );
        let log = CapturedLog::default();
        let _guard = log.capture();
        let (outcome, tags, calls) = drive_generation(
            baseline_toml(),
            &new_toml,
            GenerationReply::FullyCompensated("add 10.0.0.99: simulated failure"),
        )
        .await;
        let text = log.text();
        assert!(
            text.contains(
                "reload generation failed; the peer manager restored the prior generation and the candidate file is left for correction"
            ),
            "{text}"
        );
        assert!(
            text.contains("error=add 10.0.0.99: simulated failure"),
            "{text}"
        );
        assert!(
            matches!(
                &outcome,
                SighupReloadOutcome::CleanNoEffect(SighupReloadError::Failed(failure))
                    if failure.bucket == "generation.apply"
            ),
            "{outcome:?}"
        );
        assert_eq!(
            tags,
            vec!["ApplyReloadGeneration(hot=0,replace=0,add=1,remove=0)".to_string()],
            "the policy addition and the neighbor addition are one command"
        );
        assert!(
            calls[0]
                .candidate
                .policy
                .definitions
                .contains_key("block-private")
        );
    }

    /// Regression test for the bridge stale-snapshot bug. The bridge
    /// owns the pre-persist snapshot used by gRPC mutations. A
    /// SIGHUP-driven refresh must update that snapshot without writing
    /// the reloaded file back out, otherwise restart-required pinning
    /// would destroy an operator's edit-then-restart TOML.
    /// This test drives the bridge directly: send a snapshot
    /// replacement, then a `ConfigEvent` that adds a named policy,
    /// and assert the resulting persisted `ReplaceConfigAck` was computed
    /// against the *replacement* base — i.e. the bridge's internal
    /// snapshot was successfully swapped.
    #[tokio::test]
    async fn config_bridge_replacement_makes_subsequent_events_apply_to_new_snapshot() {
        use rustbgpd_api::peer_types::{ConfigEvent, NamedPolicyDefinition};
        use tokio::time::{Duration, timeout};

        let stale_path = unique_temp_path("bridge-replace-stale");
        std::fs::write(&stale_path, baseline_toml()).unwrap();
        let stale = Config::load_with_diagnostics(stale_path.to_str().unwrap()).unwrap();
        std::fs::remove_file(&stale_path).ok();

        let new_toml = format!(
            "{baseline}\n[peer_groups.upstream]\nhold_time = 90\n",
            baseline = baseline_toml()
        );
        let new_path = unique_temp_path("bridge-replace-new");
        std::fs::write(&new_path, &new_toml).unwrap();
        let reloaded = Config::load_with_diagnostics(new_path.to_str().unwrap()).unwrap();
        std::fs::remove_file(&new_path).ok();

        assert!(
            stale.peer_groups.is_empty(),
            "stale baseline must not have peer groups (preconditions)"
        );
        assert!(
            reloaded.peer_groups.contains_key("upstream"),
            "reloaded baseline must have the new peer_groups.upstream (preconditions)"
        );

        let (event_tx, event_rx) = mpsc::channel::<ConfigEvent>(8);
        let (replace_tx, replace_rx) = mpsc::channel(1);
        let (mutation_tx, mut mutation_rx) = mpsc::channel::<ConfigMutation>(8);
        let initial = AcceptedConfigSnapshot::from_config_for_test(stale);
        let (accepted_tx, _accepted_rx) = watch::channel(initial);

        let bridge = tokio::spawn(run_config_bridge_accepted(
            event_rx,
            replace_rx,
            mutation_tx,
            accepted_tx,
        ));

        // Push the SIGHUP-style replacement first.
        let (adopted, adopted_rx) = oneshot::channel();
        replace_tx
            .send(AcceptedBridgeReplacement {
                snapshot: AcceptedConfigSnapshot::from_config_for_test(reloaded.clone()),
                adopted,
            })
            .await
            .unwrap();
        let replace_msg = mutation_rx.recv().await.expect("replacement forwarded");
        let ConfigMutation::AdoptReloadSnapshot {
            snapshot: received_replace,
            adopted: persister_ack,
        } = replace_msg
        else {
            panic!("bridge must forward replacement as AdoptReloadSnapshot");
        };
        assert!(received_replace.peer_groups.contains_key("upstream"));
        persister_ack.send(()).unwrap();
        assert!(matches!(
            adopted_rx.await.unwrap(),
            ReloadDispatch::Replied(())
        ));
        // Then a gRPC mutation that adds a policy definition. If the
        // bridge missed the swap, this would compute against `stale`
        // and the resulting ReplaceConfigAck wouldn't carry the new
        // peer_groups.upstream entry.
        let (ack_tx, ack_rx) = oneshot::channel();
        event_tx
            .send(ConfigEvent::SetPolicy {
                name: "block-private".to_string(),
                definition: NamedPolicyDefinition {
                    default_action: "deny".to_string(),
                    statements: Vec::new(),
                },
                ack: Some(ConfigPersistAck::immediate(ack_tx)),
            })
            .await
            .unwrap();

        // Second persister message is the post-event snapshot — must
        // contain BOTH the replacement-supplied peer_groups.upstream
        // AND the event-applied policy. If the bridge had missed the
        // swap, peer_groups.upstream would be absent (proving the
        // event applied to stale).
        let event_msg = timeout(Duration::from_secs(1), mutation_rx.recv())
            .await
            .expect("bridge should forward event to persister")
            .expect("event forwarded");
        let ConfigMutation::ReplaceConfigAck(received_event, persist_ack) = event_msg else {
            panic!("bridge must forward event-derived snapshot as ReplaceConfigAck");
        };
        assert!(
            received_event.peer_groups.contains_key("upstream"),
            "post-event snapshot must still carry the replacement-supplied peer group — \
             absence here would mean the bridge applied the event to a stale snapshot"
        );
        assert!(
            received_event
                .policy
                .definitions
                .contains_key("block-private"),
            "post-event snapshot must carry the event-applied policy"
        );
        let _ = persist_ack.send(ConfigPersistCommitOutcome::PublishedDurable);
        assert_eq!(
            ack_rx.await.unwrap(),
            ConfigPersistCommitOutcome::PublishedDurable
        );

        drop(replace_tx);
        drop(event_tx);
        timeout(Duration::from_secs(1), bridge)
            .await
            .expect("bridge should exit after both inputs close")
            .unwrap();
    }

    #[tokio::test]
    async fn config_bridge_drops_event_without_persistence_ack() {
        use rustbgpd_api::peer_types::{ConfigEvent, NamedPolicyDefinition};
        use tokio::time::{Duration, timeout};

        let path = unique_temp_path("bridge-unacked-event");
        std::fs::write(&path, baseline_toml()).unwrap();
        let initial_config = Config::load_with_diagnostics(path.to_str().unwrap()).unwrap();
        std::fs::remove_file(&path).ok();
        let initial = AcceptedConfigSnapshot::from_config_for_test(initial_config);
        let (event_tx, event_rx) = mpsc::channel(2);
        let (replace_tx, replace_rx) = mpsc::channel(1);
        let (mutation_tx, mut mutation_rx) = mpsc::channel(2);
        let (accepted_tx, accepted_rx) = watch::channel(Arc::clone(&initial));
        let bridge = tokio::spawn(run_config_bridge_accepted(
            event_rx,
            replace_rx,
            mutation_tx,
            accepted_tx,
        ));
        let definition = NamedPolicyDefinition {
            default_action: "deny".to_string(),
            statements: Vec::new(),
        };
        event_tx
            .send(ConfigEvent::SetPolicy {
                name: "unacknowledged".to_string(),
                definition: definition.clone(),
                ack: None,
            })
            .await
            .unwrap();
        let (ack_tx, ack_rx) = oneshot::channel();
        event_tx
            .send(ConfigEvent::SetPolicy {
                name: "acknowledged".to_string(),
                definition,
                ack: Some(ConfigPersistAck::immediate(ack_tx)),
            })
            .await
            .unwrap();

        let mutation = timeout(Duration::from_secs(1), mutation_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let ConfigMutation::ReplaceConfigAck(candidate, persist_ack) = mutation else {
            panic!("only the acknowledged event may reach the persister");
        };
        assert!(candidate.policy.definitions.contains_key("acknowledged"));
        assert!(!candidate.policy.definitions.contains_key("unacknowledged"));
        assert!(Arc::ptr_eq(&accepted_rx.borrow(), &initial));
        let _ = persist_ack.send(ConfigPersistCommitOutcome::PublishedDurable);
        assert_eq!(
            ack_rx.await.unwrap(),
            ConfigPersistCommitOutcome::PublishedDurable
        );
        assert!(Arc::ptr_eq(&accepted_rx.borrow(), &candidate));

        drop(event_tx);
        drop(replace_tx);
        timeout(Duration::from_secs(1), bridge)
            .await
            .unwrap()
            .unwrap();
        assert!(mutation_rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn config_bridge_acks_fib_table_event_after_persister_ack() {
        use rustbgpd_api::peer_types::{ConfigEvent, FibTableSnapshot};
        use tokio::sync::oneshot::error::TryRecvError;
        use tokio::time::{Duration, timeout};

        let stale_path = unique_temp_path("bridge-fib-ack-stale");
        std::fs::write(&stale_path, baseline_toml()).unwrap();
        let stale = Config::load_with_diagnostics(stale_path.to_str().unwrap()).unwrap();
        std::fs::remove_file(&stale_path).ok();

        let (event_tx, event_rx) = mpsc::channel::<ConfigEvent>(8);
        let (replace_tx, replace_rx) = mpsc::unbounded_channel::<Box<Config>>();
        let (mutation_tx, mut mutation_rx) = mpsc::channel::<ConfigMutation>(8);
        let bridge = tokio::spawn(run_config_bridge(event_rx, replace_rx, mutation_tx, stale));

        let (ack_tx, mut ack_rx) = oneshot::channel();
        event_tx
            .send(ConfigEvent::FibTablesReplaced {
                tables: vec![FibTableSnapshot {
                    name: "edge".to_string(),
                    table_id: 100,
                    metric: 200,
                    protocol: crate::config::DEFAULT_FIB_PROTOCOL,
                    resolve_via_table: None,
                    families: vec!["ipv4_unicast".to_string()],
                    allowed_peer_groups: Vec::new(),
                    policy: None,
                    allow_default_route: false,
                    preferred_sources: Vec::new(),
                    allowed_neighbors: Vec::new(),
                    max_routes: None,
                    maximum_paths: None,
                    maximum_paths_ebgp: None,
                    maximum_paths_ibgp: None,
                }],
                ack: Some(ConfigPersistAck::immediate(ack_tx)),
            })
            .await
            .unwrap();

        let event_msg = timeout(Duration::from_secs(1), mutation_rx.recv())
            .await
            .expect("bridge should forward FIB event to persister")
            .expect("event forwarded");
        let ConfigMutation::ReplaceConfigAck(received_event, persist_ack) = event_msg else {
            panic!("fib-table events with an ack must request an acknowledged persist");
        };
        assert_eq!(received_event.fib_tables.len(), 1);
        assert!(
            matches!(ack_rx.try_recv(), Err(TryRecvError::Empty),),
            "bridge must not acknowledge the FIB event before the persister replies"
        );
        let _ = persist_ack.send(ConfigPersistCommitOutcome::PublishedDurable);
        assert!(
            timeout(Duration::from_secs(1), ack_rx)
                .await
                .unwrap()
                .unwrap()
                == ConfigPersistCommitOutcome::PublishedDurable,
            "FIB event ack should reflect the persister result"
        );

        let (closed_tx, closed_rx) = mpsc::channel(1);
        drop(closed_rx);
        assert_not_published!(
            persist_acknowledged(
                &closed_tx,
                Arc::clone(&received_event),
                ConfigPersistAck::immediate(oneshot::channel().0),
            )
            .await,
        );

        let (staged_tx, mut staged_rx) = mpsc::channel(1);
        let (commit, commit_rx) = oneshot::channel();
        let task = tokio::spawn(async move {
            persist_acknowledged(
                &staged_tx,
                received_event,
                ConfigPersistAck::Staged {
                    staged: oneshot::channel().0,
                    commit: commit_rx,
                    principal: None,
                },
            )
            .await
        });
        let ConfigMutation::StageConfigAck(_, stage_reply) = staged_rx.recv().await.unwrap() else {
            panic!("staged persistence must stage first")
        };
        stage_reply.send(Ok(())).unwrap();
        drop(staged_rx);
        commit.send(oneshot::channel().0).unwrap();
        assert_not_published!(task.await.unwrap());

        drop(replace_tx);
        drop(event_tx);
        timeout(Duration::from_secs(1), bridge)
            .await
            .expect("bridge should exit after both inputs close")
            .unwrap();
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one authority-adoption sequence covers durable, not-published, and ambiguous"
    )]
    #[tokio::test]
    async fn config_bridge_watch_publishes_only_the_successfully_persisted_arc() {
        use rustbgpd_api::peer_types::{ConfigEvent, FibTableSnapshot};
        use tokio::time::{Duration, timeout};

        let path = unique_temp_path("bridge-accepted-watch");
        std::fs::write(&path, baseline_toml()).unwrap();
        let initial = Arc::new(AcceptedConfigSnapshot::load(&path, None).unwrap());
        std::fs::remove_file(&path).ok();
        let (event_tx, event_rx) = mpsc::channel(4);
        let (replace_tx, replace_rx) = mpsc::channel(1);
        let (mutation_tx, mut mutation_rx) = mpsc::channel(4);
        let (accepted_tx, mut accepted_rx) = watch::channel(Arc::clone(&initial));
        let bridge = tokio::spawn(run_config_bridge_accepted(
            event_rx,
            replace_rx,
            mutation_tx,
            accepted_tx,
        ));

        let event = |name: &str, ack| ConfigEvent::FibTablesReplaced {
            tables: vec![FibTableSnapshot {
                name: name.to_string(),
                table_id: 100,
                metric: 200,
                protocol: crate::config::DEFAULT_FIB_PROTOCOL,
                resolve_via_table: None,
                families: vec!["ipv4_unicast".to_string()],
                allowed_peer_groups: Vec::new(),
                policy: None,
                allow_default_route: false,
                preferred_sources: Vec::new(),
                allowed_neighbors: Vec::new(),
                max_routes: None,
                maximum_paths: None,
                maximum_paths_ebgp: None,
                maximum_paths_ibgp: None,
            }],
            ack: Some(ConfigPersistAck::immediate(ack)),
        };

        let (ack_tx, ack_rx) = oneshot::channel();
        event_tx.send(event("accepted", ack_tx)).await.unwrap();
        let ConfigMutation::ReplaceConfigAck(candidate, persist_ack) =
            mutation_rx.recv().await.unwrap()
        else {
            panic!("acknowledged event must carry its accepted Arc");
        };
        assert!(Arc::ptr_eq(&accepted_rx.borrow(), &initial));
        persist_ack
            .send(ConfigPersistCommitOutcome::PublishedDurable)
            .unwrap();
        assert_eq!(
            ack_rx.await.unwrap(),
            ConfigPersistCommitOutcome::PublishedDurable
        );
        timeout(Duration::from_secs(1), accepted_rx.changed())
            .await
            .unwrap()
            .unwrap();
        assert!(Arc::ptr_eq(&accepted_rx.borrow(), &candidate));

        let (failed_ack_tx, failed_ack_rx) = oneshot::channel();
        event_tx
            .send(event("rejected", failed_ack_tx))
            .await
            .unwrap();
        let ConfigMutation::ReplaceConfigAck(rejected, failed_persist_ack) =
            mutation_rx.recv().await.unwrap()
        else {
            panic!("second acknowledged event must carry its accepted Arc");
        };
        assert!(!Arc::ptr_eq(&candidate, &rejected));
        failed_persist_ack
            .send(ConfigPersistCommitOutcome::NotPublished(
                "injected".to_string(),
            ))
            .unwrap();
        assert!(matches!(
            failed_ack_rx.await.unwrap(),
            ConfigPersistCommitOutcome::NotPublished(_)
        ));
        assert!(Arc::ptr_eq(&accepted_rx.borrow(), &candidate));
        assert!(!accepted_rx.has_changed().unwrap());

        let (ambiguous_ack_tx, ambiguous_ack_rx) = oneshot::channel();
        event_tx
            .send(event("visible-candidate", ambiguous_ack_tx))
            .await
            .unwrap();
        let ConfigMutation::ReplaceConfigAck(ambiguous, ambiguous_persist_ack) =
            mutation_rx.recv().await.unwrap()
        else {
            panic!("ambiguous event must carry its candidate Arc");
        };
        ambiguous_persist_ack
            .send(ConfigPersistCommitOutcome::PublicationAmbiguous(
                "directory sync failed".to_string(),
            ))
            .unwrap();
        assert!(matches!(
            ambiguous_ack_rx.await.unwrap(),
            ConfigPersistCommitOutcome::PublicationAmbiguous(_)
        ));
        timeout(Duration::from_secs(1), accepted_rx.changed())
            .await
            .unwrap()
            .unwrap();
        assert!(Arc::ptr_eq(&accepted_rx.borrow(), &ambiguous));

        drop(replace_tx);
        drop(event_tx);
        timeout(Duration::from_secs(1), bridge)
            .await
            .unwrap()
            .unwrap();
    }

    const ORR_ADVISORY: &str = "orr_vantage is configured but no neighbor negotiates";

    /// Baseline plus an iBGP reflector client with an ORR vantage and no
    /// `linkstate` neighbor, so it raises the ORR advisory the baseline does not.
    fn orr_advisory_toml() -> String {
        baseline_toml().replacen(
            "hold_time = 90",
            "hold_time = 90\n\n[[neighbors]]\naddress = \"10.0.0.3\"\nremote_asn = 65001\n\
             route_reflector_client = true\norr_vantage = \"192.0.2.7\"",
            1,
        )
    }

    #[derive(Clone)]
    struct AdvisoryLogSink(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for AdvisoryLogSink {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl AdvisoryLogSink {
        /// Capture this thread's JSON log output with the advisory callsite
        /// warmed: tracing caches callsite interest process-wide, so reach it
        /// under this subscriber and rebuild before measuring.
        fn install(warm: &Config) -> (Self, tracing::subscriber::DefaultGuard) {
            let sink = Self(Arc::new(Mutex::new(Vec::new())));
            let writer = sink.clone();
            let guard = tracing::subscriber::set_default(
                tracing_subscriber::fmt()
                    .json()
                    .with_writer(move || writer.clone())
                    .finish(),
            );
            crate::log_config_advisories(warm, None);
            tracing::callsite::rebuild_interest_cache();
            sink.0.lock().unwrap().clear();
            (sink, guard)
        }

        /// ORR advisory records so far, each checked against the startup
        /// event's shape: WARN, crate-root target, one-line message.
        fn orr_advisories(&self) -> usize {
            let output = String::from_utf8(self.0.lock().unwrap().clone()).unwrap();
            output
                .lines()
                .filter(|line| line.contains(ORR_ADVISORY))
                .inspect(|line| {
                    let json: serde_json::Value = serde_json::from_str(line).unwrap();
                    assert_eq!(json["level"], "WARN", "{line}");
                    assert_eq!(json["target"], "rustbgpd", "{line}");
                })
                .count()
        }
    }

    #[tokio::test]
    async fn config_bridge_logs_new_advisories_once_per_adopted_reload() {
        use tokio::time::{Duration, timeout};

        let stale = load_tier_test_toml(baseline_toml(), "advisory-reload-stale");
        let reloaded = load_tier_test_toml(&orr_advisory_toml(), "advisory-reload-new");
        assert!(
            stale
                .advisories()
                .iter()
                .all(|a| !a.headline.contains("orr_vantage"))
        );
        let (sink, _guard) = AdvisoryLogSink::install(&reloaded);

        let (event_tx, event_rx) = mpsc::channel::<ConfigEvent>(1);
        let (replace_tx, replace_rx) = mpsc::channel(1);
        let (mutation_tx, mut mutation_rx) = mpsc::channel::<ConfigMutation>(4);
        let (accepted_tx, _accepted_rx) =
            watch::channel(AcceptedConfigSnapshot::from_config_for_test(stale));
        let bridge = tokio::spawn(run_config_bridge_accepted(
            event_rx,
            replace_rx,
            mutation_tx,
            accepted_tx,
        ));

        // Two SIGHUPs of the same file: the advisory is new only on the first.
        for (before, after) in [(0, 1), (1, 1)] {
            let (adopted, adopted_rx) = oneshot::channel();
            replace_tx
                .send(AcceptedBridgeReplacement {
                    snapshot: AcceptedConfigSnapshot::from_config_for_test(reloaded.clone()),
                    adopted,
                })
                .await
                .unwrap();
            let Some(ConfigMutation::AdoptReloadSnapshot { adopted: ack, .. }) =
                mutation_rx.recv().await
            else {
                panic!("bridge must forward the reload as AdoptReloadSnapshot");
            };
            assert_eq!(sink.orr_advisories(), before, "logged before adoption");
            ack.send(()).unwrap();
            assert!(matches!(adopted_rx.await, Ok(ReloadDispatch::Replied(()))));
            assert_eq!(sink.orr_advisories(), after);
        }

        drop(replace_tx);
        drop(event_tx);
        timeout(Duration::from_secs(1), bridge)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn config_bridge_logs_transaction_advisories_only_when_published() {
        use tokio::time::{Duration, timeout};

        let stale = load_tier_test_toml(baseline_toml(), "advisory-txn-stale");
        let candidate_toml = orr_advisory_toml();
        let (sink, _guard) =
            AdvisoryLogSink::install(&load_tier_test_toml(&candidate_toml, "advisory-txn-warm"));

        let (event_tx, event_rx) = mpsc::channel::<ConfigEvent>(1);
        let (replace_tx, replace_rx) = mpsc::channel(1);
        let (mutation_tx, mut mutation_rx) = mpsc::channel::<ConfigMutation>(4);
        let (accepted_tx, _accepted_rx) =
            watch::channel(AcceptedConfigSnapshot::from_config_for_test(stale));
        let bridge = tokio::spawn(run_config_bridge_accepted(
            event_rx,
            replace_rx,
            mutation_tx,
            accepted_tx,
        ));
        let staged_event = |candidate_toml: String| {
            let (staged, staged_rx) = oneshot::channel();
            let (commit, commit_rx) = oneshot::channel();
            let event = ConfigEvent::ConfigTransactionCommitted {
                candidate_toml,
                ack: Some(ConfigPersistAck::Staged {
                    staged,
                    commit: commit_rx,
                    principal: None,
                }),
            };
            (event, staged_rx, commit)
        };

        // A candidate the bridge cannot derive is refused before persistence.
        let (event, staged_rx, _commit) = staged_event("not = [valid".to_string());
        event_tx.send(event).await.unwrap();
        assert!(matches!(staged_rx.await, Ok(Err(_))));

        // The runtime apply failed: its owner drops the commit channel.
        let (event, staged_rx, commit) = staged_event(candidate_toml.clone());
        event_tx.send(event).await.unwrap();
        let Some(ConfigMutation::StageConfigAck(_, stage_reply)) = mutation_rx.recv().await else {
            panic!("transaction must stage first");
        };
        stage_reply.send(Ok(())).unwrap();
        assert!(matches!(staged_rx.await, Ok(Ok(()))));
        drop(commit);
        assert!(matches!(
            mutation_rx.recv().await,
            Some(ConfigMutation::DiscardStagedConfig)
        ));

        // Publication failed before the rename: the candidate is not adopted.
        let (ack_tx, ack_rx) = oneshot::channel();
        event_tx
            .send(ConfigEvent::ConfigTransactionCommitted {
                candidate_toml: candidate_toml.clone(),
                ack: Some(ConfigPersistAck::immediate(ack_tx)),
            })
            .await
            .unwrap();
        let Some(ConfigMutation::ReplaceConfigAck(_, persist_ack)) = mutation_rx.recv().await
        else {
            panic!("immediate transaction must request one acknowledged write");
        };
        let _ = persist_ack.send(ConfigPersistCommitOutcome::NotPublished("disk full".into()));
        assert!(matches!(
            ack_rx.await,
            Ok(ConfigPersistCommitOutcome::NotPublished(_))
        ));
        assert_eq!(
            sink.orr_advisories(),
            0,
            "no advisory for a refused candidate"
        );

        // The published commit logs the new advisory once.
        let (event, staged_rx, commit) = staged_event(candidate_toml);
        event_tx.send(event).await.unwrap();
        let Some(ConfigMutation::StageConfigAck(_, stage_reply)) = mutation_rx.recv().await else {
            panic!("transaction must stage first");
        };
        stage_reply.send(Ok(())).unwrap();
        assert!(matches!(staged_rx.await, Ok(Ok(()))));
        let (reply_tx, reply_rx) = oneshot::channel();
        commit.send(reply_tx).unwrap();
        let Some(ConfigMutation::CommitStagedConfig(commit_ack, _)) = mutation_rx.recv().await
        else {
            panic!("committed stage must be published");
        };
        assert_eq!(sink.orr_advisories(), 0, "logged before publication");
        let _ = commit_ack.send(ConfigPersistCommitOutcome::PublishedDurable);
        assert!(matches!(
            reply_rx.await,
            Ok(ConfigPersistCommitOutcome::PublishedDurable)
        ));
        assert_eq!(sink.orr_advisories(), 1);

        drop(event_tx);
        drop(replace_tx);
        timeout(Duration::from_secs(1), bridge)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn config_bridge_acks_config_transaction_after_persister_ack() {
        use rustbgpd_api::peer_types::ConfigEvent;
        use tokio::sync::oneshot::error::TryRecvError;
        use tokio::time::{Duration, timeout};

        let stale_path = unique_temp_path("bridge-transaction-ack-stale");
        std::fs::write(&stale_path, baseline_toml()).unwrap();
        let stale = Config::load_with_diagnostics(stale_path.to_str().unwrap()).unwrap();
        std::fs::remove_file(&stale_path).ok();

        let candidate_toml = format!(
            r#"{}

[peer_groups.fabric]
hold_time = 90

[[dynamic_neighbors]]
prefix = "192.0.2.0/24"
peer_group = "fabric"
remote_asn = 65002
"#,
            baseline_toml()
        );

        let (event_tx, event_rx) = mpsc::channel::<ConfigEvent>(8);
        let (replace_tx, replace_rx) = mpsc::unbounded_channel::<Box<Config>>();
        let (mutation_tx, mut mutation_rx) = mpsc::channel::<ConfigMutation>(8);
        let bridge = tokio::spawn(run_config_bridge(event_rx, replace_rx, mutation_tx, stale));

        let (ack_tx, mut ack_rx) = oneshot::channel();
        event_tx
            .send(ConfigEvent::ConfigTransactionCommitted {
                candidate_toml,
                ack: Some(ConfigPersistAck::immediate(ack_tx)),
            })
            .await
            .unwrap();

        let event_msg = timeout(Duration::from_secs(1), mutation_rx.recv())
            .await
            .expect("bridge should forward config transaction to persister")
            .expect("event forwarded");
        let ConfigMutation::ReplaceConfigAck(received_event, persist_ack) = event_msg else {
            panic!("config transaction events with an ack must request acknowledged persist");
        };
        assert!(received_event.peer_groups.contains_key("fabric"));
        assert_eq!(received_event.dynamic_neighbors.len(), 1);
        assert!(
            matches!(ack_rx.try_recv(), Err(TryRecvError::Empty),),
            "bridge must not acknowledge the config transaction before the persister replies"
        );
        let _ = persist_ack.send(ConfigPersistCommitOutcome::PublishedDurable);
        assert!(
            timeout(Duration::from_secs(1), ack_rx)
                .await
                .unwrap()
                .unwrap()
                == ConfigPersistCommitOutcome::PublishedDurable,
            "config transaction ack should reflect the persister result"
        );

        drop(replace_tx);
        drop(event_tx);
        timeout(Duration::from_secs(1), bridge)
            .await
            .expect("bridge should exit after both inputs close")
            .unwrap();
    }

    /// A revert that drops an edit writes a config whose credential file the
    /// accepted config does not name. The bridge must stage it without a lookup
    /// of that file, which can wait for a file system that does not answer.
    #[test]
    fn config_bridge_stages_a_revert_without_looking_up_credential_files() {
        use rustbgpd_api::peer_types::ConfigEvent;

        let token = "/dead-mount/token";
        let table = "[global.telemetry.grpc_uds]\n";
        let running = baseline_toml().replace(table, &format!("{table}token_file = \"{token}\"\n"));
        assert_ne!(running, baseline_toml());
        let (events, observed) = std::sync::mpsc::channel();
        let (release, held) = std::sync::mpsc::channel();
        let bridge = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let accepted = Config::load_toml_with_diagnostics(baseline_toml(), "accepted");
                let accepted = AcceptedConfigSnapshot::from_config_for_test(accepted.unwrap());
                let (event_tx, event_rx) = mpsc::channel(1);
                let (replace_tx, replace_rx) = mpsc::channel(1);
                let (mutation_tx, mut mutation_rx) = mpsc::channel(1);
                let (accepted_tx, _accepted_rx) = watch::channel(accepted);
                let bridge = tokio::spawn(run_config_bridge_accepted(
                    event_rx,
                    replace_rx,
                    mutation_tx,
                    accepted_tx,
                ));
                crate::config::credential_read_probe::arm(token.into(), events.clone(), held);
                let (ack, _outcome) = oneshot::channel();
                event_tx
                    .send(ConfigEvent::ConfigTransactionCommitted {
                        candidate_toml: running,
                        ack: Some(ConfigPersistAck::immediate(ack)),
                    })
                    .await
                    .unwrap();
                let staged =
                    tokio::time::timeout(std::time::Duration::from_secs(10), mutation_rx.recv());
                let ConfigMutation::ReplaceConfigAck(document, _) = staged.await.unwrap().unwrap()
                else {
                    panic!("the bridge must stage the document");
                };
                assert!(document.normalized_toml().contains(token));
                events.send("staged").unwrap();
                drop((mutation_rx, event_tx, replace_tx));
                bridge.await.unwrap();
            });
        });
        let first = observed.recv_timeout(std::time::Duration::from_secs(20));
        let _ = release.send(());
        bridge.join().unwrap();
        assert_eq!(first, Ok("staged"));
    }

    #[tokio::test]
    async fn config_bridge_acks_static_neighbor_event_after_persister_ack() {
        use rustbgpd_api::peer_types::{ConfigEvent, PresenceAwareNeighborCreate, RemoteAsnMode};
        use rustbgpd_wire::{Afi, Safi};
        use tokio::sync::oneshot::error::TryRecvError;
        use tokio::time::{Duration, timeout};
        let stale = load_config_from_toml("bridge-static-ack-stale", baseline_toml());

        let (event_tx, event_rx) = mpsc::channel::<ConfigEvent>(8);
        let (replace_tx, replace_rx) = mpsc::unbounded_channel::<Box<Config>>();
        let (mutation_tx, mut mutation_rx) = mpsc::channel::<ConfigMutation>(8);
        let bridge = tokio::spawn(run_config_bridge(event_rx, replace_rx, mutation_tx, stale));

        let (ack_tx, mut ack_rx) = oneshot::channel();
        event_tx
            .send(ConfigEvent::PresenceAwareNeighborAdded {
                spec: Box::new(PresenceAwareNeighborCreate {
                    address: Some("10.0.0.9".parse().unwrap()),
                    interface: None,
                    remote_asn: 65009,
                    remote_asn_mode: RemoteAsnMode::Numeric,
                    description: Some("runtime peer".to_string()),
                    peer_group: None,
                    local_address: None,
                    local_asn: None,
                    local_asn_mode: None,
                    session_options: rustbgpd_transport::SessionOptions::default(),
                    hold_time: Some(90),
                    min_hold_time: None,
                    send_hold_time: None,
                    max_prefixes: None,
                    max_prefix_restart_seconds: None,
                    remove_private_as: None,
                    discard_path_attributes: None,
                    local_role: None,
                    families: Some(vec![(Afi::Ipv4, Safi::Unicast)]),
                    required_families: None,
                    route_server_client: None,
                    per_client_best: None,
                    strict_role: None,
                    add_path: None,
                }),
                ack: Some(ConfigPersistAck::immediate(ack_tx)),
            })
            .await
            .unwrap();

        let event_msg = timeout(Duration::from_secs(1), mutation_rx.recv())
            .await
            .expect("bridge should forward static-neighbor event to persister")
            .expect("event forwarded");
        let ConfigMutation::ReplaceConfigAck(received_event, persist_ack) = event_msg else {
            panic!("static-neighbor events with an ack must request an acknowledged persist");
        };
        assert!(
            received_event
                .neighbors
                .iter()
                .any(|neighbor| neighbor.address == "10.0.0.9")
        );
        assert!(
            matches!(ack_rx.try_recv(), Err(TryRecvError::Empty),),
            "bridge must not acknowledge the static-neighbor event before the persister replies"
        );
        let _ = persist_ack.send(ConfigPersistCommitOutcome::PublishedDurable);
        assert!(
            timeout(Duration::from_secs(1), ack_rx)
                .await
                .unwrap()
                .unwrap()
                == ConfigPersistCommitOutcome::PublishedDurable,
            "static-neighbor event ack should reflect the persister result"
        );

        drop(replace_tx);
        drop(event_tx);
        timeout(Duration::from_secs(1), bridge)
            .await
            .expect("bridge should exit after both inputs close")
            .unwrap();
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "end-to-end config bridge ack-failure regression keeps setup and assertions together"
    )]
    async fn config_bridge_does_not_advance_snapshot_on_acked_static_neighbor_persist_failure() {
        use rustbgpd_api::peer_types::{ConfigEvent, PresenceAwareNeighborCreate, RemoteAsnMode};
        use rustbgpd_wire::{Afi, Safi};
        use tokio::time::{Duration, timeout};

        let stale_path = unique_temp_path("bridge-static-ack-failure");
        std::fs::write(&stale_path, baseline_toml()).unwrap();
        let stale = Config::load_with_diagnostics(stale_path.to_str().unwrap()).unwrap();
        std::fs::remove_file(&stale_path).ok();

        let (event_tx, event_rx) = mpsc::channel::<ConfigEvent>(8);
        let (replace_tx, replace_rx) = mpsc::unbounded_channel::<Box<Config>>();
        let (mutation_tx, mut mutation_rx) = mpsc::channel::<ConfigMutation>(8);
        let bridge = tokio::spawn(run_config_bridge(event_rx, replace_rx, mutation_tx, stale));

        let (ack_tx, ack_rx) = oneshot::channel();
        event_tx
            .send(ConfigEvent::PresenceAwareNeighborAdded {
                spec: Box::new(PresenceAwareNeighborCreate {
                    address: Some("10.0.0.9".parse().unwrap()),
                    interface: None,
                    remote_asn: 65009,
                    remote_asn_mode: RemoteAsnMode::Numeric,
                    description: Some("runtime peer".to_string()),
                    peer_group: None,
                    local_address: None,
                    local_asn: None,
                    local_asn_mode: None,
                    session_options: rustbgpd_transport::SessionOptions::default(),
                    hold_time: Some(90),
                    min_hold_time: None,
                    send_hold_time: None,
                    max_prefixes: None,
                    max_prefix_restart_seconds: None,
                    remove_private_as: None,
                    discard_path_attributes: None,
                    local_role: None,
                    families: Some(vec![(Afi::Ipv4, Safi::Unicast)]),
                    required_families: None,
                    route_server_client: None,
                    per_client_best: None,
                    strict_role: None,
                    add_path: None,
                }),
                ack: Some(ConfigPersistAck::immediate(ack_tx)),
            })
            .await
            .unwrap();
        let first_msg = timeout(Duration::from_secs(1), mutation_rx.recv())
            .await
            .expect("bridge should forward acked event")
            .expect("event forwarded");
        let ConfigMutation::ReplaceConfigAck(first_candidate, persist_ack) = first_msg else {
            panic!("acked event must request acknowledged persist");
        };
        assert!(
            first_candidate
                .neighbors
                .iter()
                .any(|neighbor| neighbor.address == "10.0.0.9")
        );
        let _ = persist_ack.send(ConfigPersistCommitOutcome::NotPublished(
            "disk full".to_string(),
        ));
        assert!(matches!(
            timeout(Duration::from_secs(1), ack_rx)
                .await
                .unwrap()
                .unwrap(),
            ConfigPersistCommitOutcome::NotPublished(ref error) if error == "disk full"
        ));

        let (second_ack_tx, second_ack_rx) = oneshot::channel();
        event_tx
            .send(ConfigEvent::NeighborDeleted {
                peer: rustbgpd_api::peer_types::PeerKey {
                    address: "10.0.0.2".parse().unwrap(),
                    interface: None,
                    vrf: None,
                },
                ack: Some(ConfigPersistAck::immediate(second_ack_tx)),
            })
            .await
            .unwrap();
        let second_msg = timeout(Duration::from_secs(1), mutation_rx.recv())
            .await
            .expect("bridge should forward second event")
            .expect("event forwarded");
        let ConfigMutation::ReplaceConfigAck(second_candidate, second_persist_ack) = second_msg
        else {
            panic!("second event should request acknowledged persist");
        };
        assert!(
            second_candidate
                .neighbors
                .iter()
                .all(|neighbor| neighbor.address != "10.0.0.9"),
            "failed acked event must not remain in bridge snapshot"
        );
        let _ = second_persist_ack.send(ConfigPersistCommitOutcome::PublishedDurable);
        assert_eq!(
            second_ack_rx.await.unwrap(),
            ConfigPersistCommitOutcome::PublishedDurable
        );

        drop(replace_tx);
        drop(event_tx);
        timeout(Duration::from_secs(1), bridge)
            .await
            .expect("bridge should exit after both inputs close")
            .unwrap();
    }

    #[tokio::test]
    async fn config_bridge_acks_dynamic_neighbor_event_after_persister_ack() {
        use rustbgpd_api::peer_types::ConfigEvent;
        use tokio::sync::oneshot::error::TryRecvError;
        use tokio::time::{Duration, timeout};

        let stale_path = unique_temp_path("bridge-dynamic-ack-stale");
        let stale_toml = format!(
            r"
{}

[peer_groups.fabric]
",
            baseline_toml()
        );
        std::fs::write(&stale_path, stale_toml).unwrap();
        let stale = Config::load_with_diagnostics(stale_path.to_str().unwrap()).unwrap();
        std::fs::remove_file(&stale_path).ok();

        let (event_tx, event_rx) = mpsc::channel::<ConfigEvent>(8);
        let (replace_tx, replace_rx) = mpsc::unbounded_channel::<Box<Config>>();
        let (mutation_tx, mut mutation_rx) = mpsc::channel::<ConfigMutation>(8);
        let bridge = tokio::spawn(run_config_bridge(event_rx, replace_rx, mutation_tx, stale));

        let (ack_tx, mut ack_rx) = oneshot::channel();
        event_tx
            .send(ConfigEvent::DynamicNeighborAdded {
                prefix: "192.0.2.0/24".to_string(),
                peer_group: "fabric".to_string(),
                remote_asn: 65002,
                description: Some("lab range".to_string()),
                ack: Some(ConfigPersistAck::immediate(ack_tx)),
            })
            .await
            .unwrap();

        let event_msg = timeout(Duration::from_secs(1), mutation_rx.recv())
            .await
            .expect("bridge should forward dynamic-neighbor event to persister")
            .expect("event forwarded");
        let ConfigMutation::ReplaceConfigAck(received_event, persist_ack) = event_msg else {
            panic!("dynamic-neighbor events with an ack must request an acknowledged persist");
        };
        assert_eq!(received_event.dynamic_neighbors.len(), 1);
        assert!(
            matches!(ack_rx.try_recv(), Err(TryRecvError::Empty),),
            "bridge must not acknowledge the dynamic-neighbor event before the persister replies"
        );
        let _ = persist_ack.send(ConfigPersistCommitOutcome::PublishedDurable);
        assert!(
            timeout(Duration::from_secs(1), ack_rx)
                .await
                .unwrap()
                .unwrap()
                == ConfigPersistCommitOutcome::PublishedDurable,
            "dynamic-neighbor event ack should reflect the persister result"
        );

        drop(replace_tx);
        drop(event_tx);
        timeout(Duration::from_secs(1), bridge)
            .await
            .expect("bridge should exit after both inputs close")
            .unwrap();
    }

    #[tokio::test]
    async fn config_bridge_does_not_advance_snapshot_on_acked_persist_failure() {
        use rustbgpd_api::peer_types::ConfigEvent;
        use tokio::time::{Duration, timeout};

        let stale_path = unique_temp_path("bridge-dynamic-ack-failure");
        let stale_toml = format!(
            r"
{}

[peer_groups.fabric]
",
            baseline_toml()
        );
        std::fs::write(&stale_path, stale_toml).unwrap();
        let stale = Config::load_with_diagnostics(stale_path.to_str().unwrap()).unwrap();
        std::fs::remove_file(&stale_path).ok();

        let (event_tx, event_rx) = mpsc::channel::<ConfigEvent>(8);
        let (replace_tx, replace_rx) = mpsc::unbounded_channel::<Box<Config>>();
        let (mutation_tx, mut mutation_rx) = mpsc::channel::<ConfigMutation>(8);
        let bridge = tokio::spawn(run_config_bridge(event_rx, replace_rx, mutation_tx, stale));

        let (ack_tx, ack_rx) = oneshot::channel();
        event_tx
            .send(ConfigEvent::DynamicNeighborAdded {
                prefix: "192.0.2.0/24".to_string(),
                peer_group: "fabric".to_string(),
                remote_asn: 65002,
                description: None,
                ack: Some(ConfigPersistAck::immediate(ack_tx)),
            })
            .await
            .unwrap();
        let first_msg = timeout(Duration::from_secs(1), mutation_rx.recv())
            .await
            .expect("bridge should forward acked event")
            .expect("event forwarded");
        let ConfigMutation::ReplaceConfigAck(first_candidate, persist_ack) = first_msg else {
            panic!("acked event must request acknowledged persist");
        };
        assert_eq!(first_candidate.dynamic_neighbors.len(), 1);
        let _ = persist_ack.send(ConfigPersistCommitOutcome::NotPublished(
            "disk full".to_string(),
        ));
        assert!(matches!(
            timeout(Duration::from_secs(1), ack_rx)
                .await
                .unwrap()
                .unwrap(),
            ConfigPersistCommitOutcome::NotPublished(ref error) if error == "disk full"
        ));

        let (second_ack_tx, second_ack_rx) = oneshot::channel();
        event_tx
            .send(ConfigEvent::DynamicNeighborAdded {
                prefix: "192.0.3.0/24".to_string(),
                peer_group: "fabric".to_string(),
                remote_asn: 65003,
                description: None,
                ack: Some(ConfigPersistAck::immediate(second_ack_tx)),
            })
            .await
            .unwrap();
        let second_msg = timeout(Duration::from_secs(1), mutation_rx.recv())
            .await
            .expect("bridge should forward second event")
            .expect("event forwarded");
        let ConfigMutation::ReplaceConfigAck(second_candidate, second_persist_ack) = second_msg
        else {
            panic!("second event should request acknowledged persist");
        };
        assert_eq!(
            second_candidate.dynamic_neighbors.len(),
            1,
            "failed acked event must not remain in bridge snapshot"
        );
        assert_eq!(second_candidate.dynamic_neighbors[0].prefix, "192.0.3.0/24");
        let _ = second_persist_ack.send(ConfigPersistCommitOutcome::PublishedDurable);
        assert_eq!(
            second_ack_rx.await.unwrap(),
            ConfigPersistCommitOutcome::PublishedDurable
        );

        drop(replace_tx);
        drop(event_tx);
        timeout(Duration::from_secs(1), bridge)
            .await
            .expect("bridge should exit after both inputs close")
            .unwrap();
    }

    async fn reload_then_persist_policy_after_desired_refresh(new_toml: &str) -> (Config, Config) {
        reload_then_persist_policy_after_desired_refresh_from(baseline_toml(), new_toml).await
    }

    async fn reload_then_persist_policy_after_desired_refresh_from(
        initial_toml: &str,
        new_toml: &str,
    ) -> (Config, Config) {
        use rustbgpd_api::peer_types::{ConfigEvent, NamedPolicyDefinition};

        let path = unique_temp_path("reload-desired-refresh");
        std::fs::write(&path, initial_toml).unwrap();
        let initial = Config::load_with_diagnostics(path.to_str().unwrap()).unwrap();
        let live_grpc_tcp = initial.global.telemetry.grpc_tcp.clone();
        let live_grpc_uds = initial.global.telemetry.grpc_uds.clone();
        let initial_accepted = AcceptedConfigSnapshot::from_config_for_test(initial.clone());

        let (event_tx, event_rx) = mpsc::channel::<ConfigEvent>(8);
        let (replace_tx, replace_rx) = mpsc::channel(1);
        let (mutation_tx, mutation_rx) = mpsc::channel::<ConfigMutation>(8);
        let persister = tokio::spawn(
            ConfigPersister::new_accepted(
                mutation_rx,
                path.clone(),
                Arc::clone(&initial_accepted),
                None,
            )
            .run(RuntimeConfigCoordinator::new().try_acquire().unwrap()),
        );
        let (accepted_tx, _accepted_rx) = watch::channel(initial_accepted);
        let bridge = tokio::spawn(run_config_bridge_accepted(
            event_rx,
            replace_rx,
            mutation_tx,
            accepted_tx,
        ));

        std::fs::write(&path, new_toml).unwrap();
        let (peer_mgr_tx, _peer_mgr_rx) = mpsc::channel(8);
        let reloaded = reload_config(
            path.to_str().unwrap(),
            &initial,
            live_grpc_tcp.as_ref(),
            live_grpc_uds.as_ref(),
            &peer_mgr_tx,
            None,
            None,
        )
        .await
        .expect("reload should return pinned runtime plus desired config");

        let runtime = reloaded.runtime.clone();
        let (adopted, adopted_rx) = oneshot::channel();
        replace_tx
            .send(AcceptedBridgeReplacement {
                snapshot: Arc::clone(&reloaded.desired),
                adopted,
            })
            .await
            .unwrap();
        assert!(matches!(
            adopted_rx.await.unwrap(),
            ReloadDispatch::Replied(())
        ));

        let (ack_tx, _ack_rx) = oneshot::channel();
        event_tx
            .send(ConfigEvent::SetPolicy {
                name: "after-reload".to_string(),
                definition: NamedPolicyDefinition {
                    default_action: "deny".to_string(),
                    statements: Vec::new(),
                },
                ack: Some(ConfigPersistAck::immediate(ack_tx)),
            })
            .await
            .unwrap();

        drop(event_tx);
        drop(replace_tx);
        bridge.await.unwrap();
        persister.await.unwrap();

        let disk = Config::load_with_diagnostics(path.to_str().unwrap()).unwrap();
        std::fs::remove_file(&path).ok();
        assert!(
            disk.policy.definitions.contains_key("after-reload"),
            "gRPC-style mutation after SIGHUP must persist on top of refreshed desired base"
        );
        assert_tier_authorized_test_config(&runtime);
        assert_eq!(
            disk.security.grpc.enforcement,
            crate::config::GrpcEnforcementConfig::Tier
        );
        let disk_uds = disk
            .global
            .telemetry
            .grpc_uds
            .as_ref()
            .expect("persisted Tier config must keep its UDS listener");
        assert!(
            disk_uds.path.is_some(),
            "persisted UDS path must remain set"
        );
        let disk_principal = disk_uds
            .principal
            .as_deref()
            .expect("persisted UDS principal must remain set");
        assert_eq!(
            disk.security.grpc.roles.get(disk_principal),
            Some(&crate::config::GrpcRoleConfig::Operator)
        );
        (runtime, disk)
    }

    #[tokio::test]
    async fn reload_pin_grpc_uds_preserves_desired_toml_for_later_persistence() {
        let new_toml =
            baseline_toml().replace("/tmp/rustbgpd-test.sock", "/tmp/rustbgpd-edited.sock");
        let (runtime, disk) = reload_then_persist_policy_after_desired_refresh(&new_toml).await;

        assert_ne!(
            runtime.global.telemetry.grpc_uds, disk.global.telemetry.grpc_uds,
            "runtime must stay pinned to the live listener while disk keeps the operator edit"
        );
        assert_eq!(
            disk.global
                .telemetry
                .grpc_uds
                .as_ref()
                .unwrap()
                .path
                .as_deref(),
            Some("/tmp/rustbgpd-edited.sock")
        );
    }

    #[tokio::test]
    async fn reload_pin_apply_bum_preserves_desired_toml_for_later_persistence() {
        // Default is now true (v0.23.0 production-default flip); drive
        // the diff by opting out on the new side instead.
        let new_toml = format!("apply_bum_enforcement = false\n{}", baseline_toml());
        let (runtime, disk) = reload_then_persist_policy_after_desired_refresh(&new_toml).await;

        assert!(
            runtime.apply_bum_enforcement,
            "runtime must stay pinned to the live startup value (default true)"
        );
        assert!(
            !disk.apply_bum_enforcement,
            "desired/disk snapshot must reflect the new explicit opt-out"
        );
    }

    #[tokio::test]
    async fn reload_pin_evpn_instances_preserves_desired_toml_for_later_persistence() {
        let new_toml = format!(
            "{}\n[[evpn_instances]]\nvni = 100\nrd = \"65000:100\"\nroute_targets = [\"65000:100\"]\nlocal_vtep_ip = \"10.0.0.1\"\n",
            baseline_toml()
        );
        let (runtime, disk) = reload_then_persist_policy_after_desired_refresh(&new_toml).await;

        assert_eq!(runtime.evpn_instances.len(), 0);
        assert_eq!(disk.evpn_instances.len(), 1);
    }

    #[tokio::test]
    async fn reload_pin_blackhole_fib_preserves_desired_toml_for_later_persistence() {
        let new_toml = baseline_toml().replace(
            "listen_port = 179",
            "listen_port = 179\nhonor_blackhole = true\ninstall_blackhole_discard = true",
        );
        let (runtime, disk) = reload_then_persist_policy_after_desired_refresh(&new_toml).await;

        assert!(!runtime.global.honor_blackhole);
        assert!(!runtime.global.install_blackhole_discard);
        assert!(disk.global.honor_blackhole);
        assert!(disk.global.install_blackhole_discard);
    }

    /// ADR-0112: the RFC 8212 enforcement mode is restart-required. A SIGHUP
    /// must keep the running snapshot on the startup value while the desired /
    /// on-disk snapshot carries the operator's edit forward for persistence.
    /// Hot-applying it would flip import and export on every EBGP session at
    /// once, inside a reload.
    #[tokio::test]
    async fn reload_pin_ebgp_requires_policy_preserves_desired_toml_for_later_persistence() {
        let new_toml = baseline_toml().replace(
            "listen_port = 179",
            "listen_port = 179\nebgp_requires_policy = true",
        );
        let (runtime, disk) = reload_then_persist_policy_after_desired_refresh(&new_toml).await;

        assert!(
            !runtime.rfc8212_posture().policy_effective,
            "runtime must stay pinned to the live startup value"
        );
        assert!(
            disk.rfc8212_posture().policy_effective,
            "desired/disk snapshot must reflect the operator's opt-in"
        );
    }

    /// ADR-0119 activated cell through the SIGHUP seam: a daemon running on
    /// `config_epoch = 2` with the boolean omitted (effective `true`, source
    /// `epoch_2_default`) must stay pinned on that startup posture when the
    /// on-disk file drifts to explicit `false`. Hot-applying the drift would
    /// silently disable enforcement on every EBGP session inside a reload.
    /// Reverting the reload-time posture pin makes the runtime assertion red.
    #[tokio::test]
    async fn reload_pin_epoch_two_omission_keeps_runtime_secure_default() {
        let initial_toml = format!("config_epoch = 2\n{}", baseline_toml());
        let new_toml = format!(
            "config_epoch = 2\n{}",
            baseline_toml().replace(
                "listen_port = 179",
                "listen_port = 179\nebgp_requires_policy = false",
            )
        );
        let (runtime, disk) =
            reload_then_persist_policy_after_desired_refresh_from(&initial_toml, &new_toml).await;

        let runtime_posture = runtime.rfc8212_posture();
        assert!(
            runtime_posture.policy_effective,
            "runtime must stay pinned to the activated secure default"
        );
        assert_eq!(
            runtime_posture.policy_source,
            crate::config::Rfc8212PolicySource::Epoch2Default,
            "the pin must retain the complete startup tuple, not just the value"
        );
        assert!(
            !disk.rfc8212_posture().policy_effective,
            "desired/disk snapshot must carry the operator's explicit opt-out \
             forward for a restart to adopt"
        );
    }

    /// ADR-0119 activated cell through the runtime CRUD persistence seam: a
    /// gRPC-style mutation on an epoch-2/omitted daemon rewrites the main
    /// file canonically — explicit `config_epoch = 2` plus explicit
    /// `ebgp_requires_policy = true` — never dropping the activated cell back
    /// to omission or to a legacy epoch. Bypassing the canonical writer for
    /// the durable sink makes the raw-presence assertions red.
    #[tokio::test]
    async fn crud_persist_on_epoch_two_omission_materializes_secure_default() {
        let cell_toml = format!("config_epoch = 2\n{}", baseline_toml());
        let (runtime, disk) =
            reload_then_persist_policy_after_desired_refresh_from(&cell_toml, &cell_toml).await;

        let runtime_posture = runtime.rfc8212_posture();
        assert!(runtime_posture.policy_effective);
        assert_eq!(
            runtime_posture.policy_source,
            crate::config::Rfc8212PolicySource::Epoch2Default
        );
        assert_eq!(disk.config_epoch, Some(crate::config::ConfigEpoch::V2));
        assert_eq!(disk.global.ebgp_requires_policy, Some(true));
        assert_eq!(
            disk.rfc8212_posture().policy_source,
            crate::config::Rfc8212PolicySource::ExplicitTrue
        );
    }

    /// A runtime mutation rewrites the main file canonically, making an
    /// omitted epoch or boolean explicit. An unedited SIGHUP of that file
    /// must not report a restart-required posture or `[global]` change: the
    /// effective posture never moved. A real posture edit on top of it still
    /// pins and reports. Comparing the raw tuple in the pin makes the first
    /// assertion red for every cell; comparing the raw boolean in the broad
    /// `[global]` check makes the omitted-boolean cells red.
    #[tokio::test]
    async fn sighup_after_crud_canonical_rewrite_reports_no_posture_pin() {
        let cells = [
            // The `--init-config` lab shape: epoch omitted, boolean explicit.
            baseline_toml().replace(
                "listen_port = 179",
                "listen_port = 179\nebgp_requires_policy = true",
            ),
            // Legacy omission of both.
            baseline_toml().to_string(),
            // ADR-0119 activated cell: epoch 2, boolean omitted.
            format!("config_epoch = 2\n{}", baseline_toml()),
        ];
        for cell in &cells {
            let (runtime, disk) =
                reload_then_persist_policy_after_desired_refresh_from(cell, cell).await;
            let live = runtime.rfc8212_posture();
            assert_ne!(
                (disk.config_epoch, disk.global.ebgp_requires_policy),
                (runtime.config_epoch, runtime.global.ebgp_requires_policy),
                "the canonical rewrite must change the raw tuple, or this cell proves nothing: {cell}"
            );

            let mut unedited = disk.clone();
            assert!(
                !config::pin_rfc8212_posture_startup_only(&mut unedited, &runtime),
                "an unedited SIGHUP after a runtime mutation must not report a pin: {cell}"
            );
            assert_eq!(unedited.rfc8212_posture(), live, "{cell}");
            // The broad `[global] changed` ERROR runs before the pin, on the
            // unpinned candidate, and must not fire on the materialized boolean.
            assert!(
                config::global_restart_required_changes(&runtime.global, &disk.global).is_empty(),
                "an unedited SIGHUP after a runtime mutation must not report [global] changed: {cell}"
            );
            let mut other = disk.global.clone();
            other.listen_port += 1;
            assert!(
                !config::global_restart_required_changes(&runtime.global, &other).is_empty(),
                "{cell}"
            );

            let mut flipped = disk.clone();
            flipped.global.ebgp_requires_policy = Some(!live.policy_effective);
            assert!(
                config::pin_rfc8212_posture_startup_only(&mut flipped, &runtime),
                "a real ebgp_requires_policy change must still pin: {cell}"
            );
            assert_eq!(flipped.rfc8212_posture(), live, "{cell}");
        }

        // Epoch 1 -> 2 with the boolean omitted flips the effective value.
        let (runtime, disk) =
            reload_then_persist_policy_after_desired_refresh_from(&cells[1], &cells[1]).await;
        let mut upgraded = disk;
        upgraded.config_epoch = Some(crate::config::ConfigEpoch::V2);
        upgraded.global.ebgp_requires_policy = None;
        assert!(config::pin_rfc8212_posture_startup_only(
            &mut upgraded,
            &runtime
        ));
        assert_eq!(upgraded.rfc8212_posture(), runtime.rfc8212_posture());
    }

    // SoftResetIn-on-import-policy-change coverage is now PM-side:
    // `update_runtime_policies` fires `soft_reset_in` automatically
    // when import policy materially changes, for any peer in
    // `self.peers` (which includes dynamic peers — the original
    // motivation for moving this out of the binary's reload loop).
    // Asserting that behavior at this layer would require a real
    // `PeerManager` task with established peers; that level of
    // integration coverage belongs in `peer_manager::tests`. The
    // reload tests above already prove the SetPolicy / SetPeerGroup
    // / chain commands fire on the right edits — that's the seam
    // this layer can exercise without a real peer.

    /// Effective-impact must catch a *changed policy definition*
    /// referenced via the global `import_chain`, even when the chain
    /// list itself is unchanged. Regression for the reviewer's
    /// transitive-reference finding: prior heuristic only flagged
    /// changes when the chain list moved, missing the common edit
    /// shape where operators tweak a definition in place.
    #[test]
    fn effective_impact_flags_global_chain_policy_definition_change() {
        let old_toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"

[policy.definitions.block-private]
default_action = "permit"

[policy]
import_chain = ["block-private"]

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
"#;
        let new_toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"

[policy.definitions.block-private]
default_action = "deny"

[policy]
import_chain = ["block-private"]

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
"#;
        let path_a = unique_temp_path("eff-impact-global-old");
        let path_b = unique_temp_path("eff-impact-global-new");
        std::fs::write(&path_a, old_toml).unwrap();
        std::fs::write(&path_b, new_toml).unwrap();
        let old = load_tier_test_config(&path_a);
        let new = load_tier_test_config(&path_b);
        let diff = config::diff_config(&old, &new);
        let impacted: Vec<_> = diff
            .effective_neighbor_impact
            .iter()
            .map(|i| i.address.as_str())
            .collect();
        assert!(
            impacted.contains(&"10.0.0.2"),
            "neighbor must be flagged when a definition referenced via the unchanged global \
             import_chain changes — got {impacted:?}"
        );
        std::fs::remove_file(&path_a).ok();
        std::fs::remove_file(&path_b).ok();
    }

    /// Same shape but for a peer-group chain reference: a definition
    /// changes; the peer-group's chain list is unchanged; the
    /// peer-group record is unchanged. Members must still be flagged.
    #[test]
    fn effective_impact_flags_peer_group_chain_policy_definition_change() {
        let old_toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"

[policy.definitions.block-private]
default_action = "permit"

[peer_groups.ix]
hold_time = 90
import_policy_chain = ["block-private"]

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
peer_group = "ix"
"#;
        let new_toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"

[policy.definitions.block-private]
default_action = "deny"

[peer_groups.ix]
hold_time = 90
import_policy_chain = ["block-private"]

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
peer_group = "ix"
"#;
        let path_a = unique_temp_path("eff-impact-pg-chain-old");
        let path_b = unique_temp_path("eff-impact-pg-chain-new");
        std::fs::write(&path_a, old_toml).unwrap();
        std::fs::write(&path_b, new_toml).unwrap();
        let old = load_tier_test_config(&path_a);
        let new = load_tier_test_config(&path_b);
        let diff = config::diff_config(&old, &new);
        let impacted: Vec<_> = diff
            .effective_neighbor_impact
            .iter()
            .map(|i| i.address.as_str())
            .collect();
        assert!(
            impacted.contains(&"10.0.0.2"),
            "neighbor must be flagged when a definition referenced via its peer-group's \
             import_policy_chain changes — got {impacted:?}"
        );
        std::fs::remove_file(&path_a).ok();
        std::fs::remove_file(&path_b).ok();
    }

    /// Effective neighbor impact view: when only a peer-group field
    /// changes, the diff must flag every member neighbor as
    /// effectively impacted (cascade via inheritance) even though
    /// their direct neighbor records are unchanged.
    #[test]
    fn effective_impact_flags_peer_group_members() {
        let old_toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"

[peer_groups.ix]
hold_time = 90

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
peer_group = "ix"

[[neighbors]]
address = "10.0.0.3"
remote_asn = 65003
peer_group = "ix"
"#;
        let new_toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"

[peer_groups.ix]
hold_time = 60

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
peer_group = "ix"

[[neighbors]]
address = "10.0.0.3"
remote_asn = 65003
peer_group = "ix"
"#;
        let path_a = unique_temp_path("eff-impact-old");
        let path_b = unique_temp_path("eff-impact-new");
        std::fs::write(&path_a, old_toml).unwrap();
        std::fs::write(&path_b, new_toml).unwrap();
        let old = load_tier_test_config(&path_a);
        let new = load_tier_test_config(&path_b);
        let diff = config::diff_config(&old, &new);
        let impacted: Vec<_> = diff
            .effective_neighbor_impact
            .iter()
            .map(|i| i.address.as_str())
            .collect();
        assert!(
            impacted.contains(&"10.0.0.2") && impacted.contains(&"10.0.0.3"),
            "both ix members must be flagged as effectively impacted — got {impacted:?}"
        );
        std::fs::remove_file(&path_a).ok();
        std::fs::remove_file(&path_b).ok();
    }

    #[tokio::test]
    async fn reload_refuses_pinned_honor_blackhole_with_discard_communities() {
        let initial_toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
install_blackhole_discard = true
honor_blackhole = true

[global.telemetry]
log_format = "json"

[[neighbors]]
address = "192.0.2.2"
remote_asn = 65002
route_server_client = true
"#;
        let initial =
            Config::load_toml_with_diagnostics(initial_toml, "blackhole-pinned-start").unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");

        for (label, install_discard) in
            [("keep-install-true", true), ("clear-install-false", false)]
        {
            let desired_toml = format!(
                r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
install_blackhole_discard = {install_discard}
honor_blackhole = false

[global.telemetry]
log_format = "json"

[[neighbors]]
address = "192.0.2.2"
remote_asn = 65002
route_server_client = true
discard_path_attributes = [8]
"#
            );
            // Raw candidate must validate cleanly on its own.
            let _ = Config::load_toml_with_diagnostics(&desired_toml, "blackhole-pinned-candidate")
                .unwrap();
            std::fs::write(&path, &desired_toml).unwrap();

            let (tx, mut rx) = mpsc::channel(4);
            let trace: SighupReloadTraceHandle = Arc::default();
            let outcome = tokio::select! {
                outcome = reload_config_recorded(
                    path.to_str().unwrap(),
                    &initial,
                    initial.global.telemetry.grpc_tcp.as_ref(),
                    initial.global.telemetry.grpc_uds.as_ref(),
                    &tx,
                    None,
                    None,
                    Some(trace.clone()),
                ) => outcome,
                _ = rx.recv() => {
                    panic!("{label}: peer manager received a live edit that conflicts with pinned honor_blackhole")
                }
            };
            let SighupReloadOutcome::CleanNoEffect(error) = outcome else {
                panic!("{label}: expected clean refusal before actor mutation, got {outcome:?}");
            };
            let message = error.to_string();
            for detail in [
                "reload.validate",
                "honor_blackhole",
                "restart",
                "Communities (8)",
                "change both with a restart",
            ] {
                assert!(
                    message.contains(detail),
                    "{label}: expected {detail:?} in {message:?}"
                );
            }
            assert!(
                trace
                    .lock()
                    .unwrap()
                    .pending_restart_required_fields
                    .contains("[global].honor_blackhole"),
                "{label}: {:?}",
                trace.lock().unwrap().pending_restart_required_fields
            );
        }
    }

    #[tokio::test]
    async fn reload_accepts_coedited_grpc_listener_and_security_roles() {
        let dir = tempfile::tempdir().unwrap();
        let token = dir.path().join("grpc.token");
        std::fs::write(&token, "test-bearer-token\n").unwrap();
        let path = dir.path().join("config.toml");

        let make_toml = |principal: &str| {
            format!(
                r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[global.telemetry.grpc_tcp]
address = "127.0.0.1:50051"
token_file = {token:?}
principal = {principal:?}

[security.grpc]
enforcement = "tier"

[security.grpc.roles]
{principal:?} = "operator"
"#,
                token = token.to_str().unwrap(),
            )
        };

        let initial_toml = make_toml("ops");
        std::fs::write(&path, &initial_toml).unwrap();
        let initial =
            Config::load_toml_with_diagnostics(&initial_toml, "grpc-coedit-start").unwrap();
        let live_grpc_tcp = initial.global.telemetry.grpc_tcp.clone();
        let live_grpc_uds = initial.global.telemetry.grpc_uds.clone();

        // Rename principal in both grpc_tcp and [security.grpc.roles]. Both
        // sections wait for a restart, so pinning both together keeps the
        // running config valid instead of falsely rejecting the reload.
        std::fs::write(&path, make_toml("ops2")).unwrap();
        let (tx, _rx) = mpsc::channel(4);
        let trace: SighupReloadTraceHandle = Arc::default();
        let authority = reload_config_recorded(
            path.to_str().unwrap(),
            &initial,
            live_grpc_tcp.as_ref(),
            live_grpc_uds.as_ref(),
            &tx,
            None,
            None,
            Some(trace.clone()),
        )
        .await
        .expect("co-edited listener and security roles must pin together cleanly");
        assert_eq!(
            authority.runtime.global.telemetry.grpc_tcp, live_grpc_tcp,
            "listener must stay pinned"
        );
        assert_eq!(
            authority.runtime.security, initial.security,
            "[security.grpc] must stay pinned"
        );
        assert!(
            trace
                .lock()
                .unwrap()
                .pending_restart_required_fields
                .contains("[security.grpc]")
        );
    }

    /// A moved `range` changes the listener's MD5 keys.
    fn evpn_fib_file(blue: &str, green_vni: u32, fib_table: u32, range: &str) -> String {
        let green = BLUE_IP_VRF
            .replace("blue", "green")
            .replace("vni = 5000", &format!("vni = {green_vni}"))
            .replace("5000", "5001")
            .replace("00:01", "00:02");
        format!(
            "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n\
             [global.telemetry]\nlog_format = \"json\"\n{blue}{green}\n\
             [[fib_tables]]\nname = \"edge\"\ntable_id = {fib_table}\nmetric = 200\n\
             [peer_groups.edge]\nmd5_password = \"secret\"\n\
             [[dynamic_neighbors]]\nprefix = \"{range}\"\npeer_group = \"edge\"\n\
             remote_asn = 65002\n"
        )
    }

    /// Reload `desired` over `initial`, which must be refused before the
    /// listener, the FIB or the peer manager sees a change.
    async fn refused_evpn_fib_reload(
        initial: &Config,
        desired: &str,
        apply: Option<&EvpnRuntimeReloadApply>,
        trace: &SighupReloadTraceHandle,
    ) -> String {
        let outcome = evpn_fib_reload(initial, desired, apply, trace, false).await;
        let SighupReloadOutcome::CleanNoEffect(error) = outcome else {
            panic!("{outcome:?}");
        };
        error.to_string()
    }

    async fn evpn_fib_reload(
        initial: &Config,
        desired: &str,
        apply: Option<&EvpnRuntimeReloadApply>,
        trace: &SighupReloadTraceHandle,
        expect_restore: bool,
    ) -> SighupReloadOutcome {
        let (peer_tx, mut peer_rx) = mpsc::channel(4);
        let (fib_tx, mut fib_rx) = mpsc::channel(4);
        let (accept_tx, _accept_rx) = mpsc::channel(1);
        let listener =
            rustbgpd_transport::BgpListener::bind("127.0.0.1:0".parse().unwrap(), accept_tx)
                .await
                .unwrap();
        let handle = listener.tcp_ao_rotation_handle();
        let listener_task = tokio::spawn(listener.run());
        let plan = SighupReloadPlan {
            running_cluster_id: None,
            baseline_runtime: initial.clone(),
            desired: AcceptedConfigSnapshot::from_config_for_test(load_config_from_toml(
                "evpn-fib-desired",
                desired,
            )),
            honor_redrive: HonorRedrive::default(),
        };
        let grpc = &initial.global.telemetry;
        let outcome = tokio::select! {
            outcome = reload_config_with_tcp_ao_recorded(
                plan, grpc.grpc_tcp.as_ref(), grpc.grpc_uds.as_ref(), &peer_tx, None,
                None, Some(&fib_tx), apply, Some(&handle), None, Some(Arc::clone(trace)),
            ) => outcome,
            _ = fib_rx.recv() => panic!("the FIB got the new tables"),
            _ = peer_rx.recv() => panic!("the rest of the reload went on"),
        };
        listener_task.abort();
        assert_eq!(
            handle.last_inbound_auth_request(),
            expect_restore.then(|| config::listener_inbound_auth_inventory(initial).unwrap())
        );
        outcome
    }

    /// The EVPN edit is refused, and `[[fib_tables]]` asks for the kernel table
    /// of an IP-VRF that therefore stays: nothing of the file may apply, not
    /// even for a moment.
    #[tokio::test]
    async fn a_held_evpn_vrf_keeps_its_table_from_the_fib() {
        let initial = load_config_from_toml(
            "evpn-fib-start",
            &evpn_fib_file(BLUE_IP_VRF, 5001, 6000, "192.0.2.0/25"),
        );
        // The new VNI of tenant-green needs a restart, so tenant-blue is not
        // removed either.
        let desired = evpn_fib_file("", 5002, 5000, "192.0.2.128/25");
        for coordinator in [true, false] {
            let apply = coordinator.then(|| evpn_reload_apply(&initial, Ok(())).0);
            let trace = SighupReloadTraceHandle::default();
            let message = refused_evpn_fib_reload(&initial, &desired, apply.as_ref(), &trace).await;
            for detail in ["reload.validate", "5000", "change both with a restart"] {
                assert!(message.contains(detail), "{detail:?} in {message:?}");
            }
            assert!(
                (trace.lock().unwrap().pending_restart_required_fields)
                    .contains("[[evpn_ip_vrfs]]")
            );
        }
    }

    /// Only the coordinator knows that it cannot remove tenant-blue now. The
    /// refusal must name the table, not only the coordinator's error.
    #[tokio::test]
    async fn a_refused_evpn_change_names_the_table_that_the_fib_cannot_have() {
        let initial = load_config_from_toml(
            "evpn-fib-start",
            &evpn_fib_file(BLUE_IP_VRF, 5001, 6000, "192.0.2.0/25"),
        );
        let desired = evpn_fib_file("", 5001, 5000, "192.0.2.0/25");
        let refusal = crate::evpn_runtime_converger::DaemonEvpnRuntimeConvergeError::Failed(
            rustbgpd_evpn::EvpnRuntimeConvergeError::new("rollback acknowledged"),
        );
        let (apply, _) = evpn_reload_apply(&initial, Err(refusal));
        let trace = SighupReloadTraceHandle::default();
        let message = refused_evpn_fib_reload(&initial, &desired, Some(&apply), &trace).await;
        for detail in ["reload.validate", "tenant-blue", "table_id 5000"] {
            assert!(message.contains(detail), "{detail:?} in {message:?}");
        }
    }

    #[tokio::test]
    async fn refused_vrf_removal_after_listener_change_restores_the_listener_and_stops_the_fib() {
        let initial = load_config_from_toml(
            "evpn-fib-start",
            &evpn_fib_file(BLUE_IP_VRF, 5001, 6000, "192.0.2.0/25"),
        );
        // Moving the range changes the listener before the coordinator
        // refuses to free tenant-blue's table. The file alone is valid.
        let desired = evpn_fib_file("", 5001, 5000, "192.0.2.128/25");
        let (apply, _) = evpn_reload_apply(&initial, Err(decomposed_second_step_failure()));
        let trace = SighupReloadTraceHandle::default();
        let outcome = evpn_fib_reload(&initial, &desired, Some(&apply), &trace, true).await;
        let SighupReloadOutcome::Acknowledged(authority) = outcome else {
            panic!("{outcome:?}");
        };
        let SighupCompletion::KnownPartial { failures } = &authority.completion else {
            panic!("the listener already accepted a change");
        };
        let [refusal, conflict] = failures.as_slice() else {
            panic!("{failures:?}");
        };
        assert_eq!(refusal.bucket, "evpn_runtime.apply");
        assert_eq!(conflict.bucket, "reload.validate");
        let reason = conflict.error.to_string();
        for detail in ["tenant-blue", "table_id 5000", "change both with a restart"] {
            assert!(reason.contains(detail), "{reason}");
        }
        assert_eq!(authority.runtime.evpn_ip_vrfs, initial.evpn_ip_vrfs);
        assert_eq!(authority.runtime.fib_tables, initial.fib_tables);
        assert_eq!(
            authority.runtime.dynamic_neighbors,
            initial.dynamic_neighbors
        );
        assert!(trace.lock().unwrap().applied.is_empty());
    }

    fn evpn_rpc_fib_file(vrf: &str, table: u32) -> String {
        format!(
            "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n\
             [global.telemetry]\nlog_format = \"json\"\n{vrf}\n\
             [[fib_tables]]\nname = \"edge\"\ntable_id = {table}\nmetric = 200\n"
        )
    }

    /// `ApplyEvpnRuntime` already added the IP-VRF from the same valid file, and
    /// the runtime snapshot does not follow that RPC. The reload that takes the
    /// FIB off the table must still go through, also if the coordinator refuses
    /// another EVPN edit of the file.
    #[tokio::test]
    async fn reload_takes_the_fib_off_the_table_of_an_ip_vrf_that_already_runs() {
        let initial = load_config_from_toml("evpn-rpc-start", &evpn_rpc_fib_file("", 5000));
        let desired = evpn_rpc_fib_file(BLUE_IP_VRF, 6000);
        let more = "\n[[evpn_instances]]\nvni = 100\nrd = \"65000:100\"\n\
                    route_targets = [\"65000:100\"]\nlocal_vtep_ip = \"10.0.0.1\"\n";
        // The RPC can add a VRF and the reload can try a new L2VNI only if
        // their actors started. Remove the startup rows before the RPC.
        let startup = load_config_from_toml("evpn-rpc-actors", &(desired.clone() + more));
        let with_vrf = load_config_from_toml("evpn-rpc-vrf", &desired);
        for (refused, reloaded) in [(false, desired.clone()), (true, desired.clone() + more)] {
            let refusal = crate::evpn_runtime_converger::DaemonEvpnRuntimeConvergeError::Failed(
                rustbgpd_evpn::EvpnRuntimeConvergeError::new("rollback acknowledged"),
            );
            let (apply, coordinator) =
                evpn_reload_apply_sequence(&startup, vec![Ok(()), Ok(()), Ok(()), Err(refusal)]);
            apply.apply_config(&with_vrf).await.unwrap();
            apply.apply_config(&initial).await.unwrap();
            assert!(coordinator.lock().unwrap().model().ip_vrfs().is_empty());
            apply
                .apply_request(
                    &rustbgpd_api::proto::ApplyEvpnRuntimeRequest {
                        candidate_toml: desired.clone(),
                        ..Default::default()
                    },
                    None,
                )
                .await
                .expect("the RPC takes the whole file");
            let running = coordinator.lock().unwrap().model().ip_vrfs().len();
            assert_eq!(running, 1, "tenant-blue runs");

            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("config.toml");
            std::fs::write(&path, &reloaded).unwrap();
            // A missing file of a listener that the edit removes is no reason
            // to stop, before or after the coordinator answers.
            let uds = initial.global.telemetry.grpc_uds.as_ref();
            let listener: config::GrpcTcpListenerConfig = toml::from_str(&format!(
                "address = \"127.0.0.1:0\"\ntoken_file = {:?}\nprincipal = {:?}\n",
                dir.path().join("gone"),
                uds.unwrap().principal.as_ref().unwrap(),
            ))
            .unwrap();
            let (peer_tx, _peer_rx) = mpsc::channel(4);
            let (fib_tx, mut fib_rx) = mpsc::channel(4);
            tokio::select! {
                outcome = reload_config_recorded(
                    path.to_str().unwrap(), &initial, Some(&listener), uds, &peer_tx,
                    Some(&fib_tx), Some(&apply), None,
                ) => panic!("refused {refused}: the FIB keeps table 5000: {outcome:?}"),
                command = fib_rx.recv() => assert!(command.is_some()),
            }
        }
    }

    #[tokio::test]
    async fn only_a_live_ip_vrf_add_competes_with_the_fib_on_reload() {
        let initial = load_config_from_toml("evpn-fib-start", &evpn_rpc_fib_file("", 5000));
        let desired = evpn_rpc_fib_file(BLUE_IP_VRF, 6000);
        let with_vrf = load_config_from_toml("evpn-fib-vrf", &desired);
        // Without the RPC, a live add would race the FIB. With no actor,
        // the VRF waits for restart and only the FIB moves.
        let live = config::diff_config_running(
            &initial,
            &with_vrf,
            config::EvpnActors::of(&with_vrf),
            |_, _| false,
        );
        let refusal = live
            .reload_validation_error
            .expect("the FIB still uses the table");
        assert!(refusal.contains("table_id 5000"), "{refusal}");
        assert!(!refusal.contains("restart"), "{refusal}");
        let staged = config::diff_config(&initial, &with_vrf);
        assert!(staged.evpn_actor_missing);
        assert_eq!(
            staged.evpn_runtime_change_class,
            config::EvpnRuntimeChangeClass::RestartRequired
        );
        assert!(staged.fib_tables_changed);
        assert_eq!(staged.reload_validation_error, None);

        let (apply, coordinator) = evpn_reload_apply(&initial, Ok(()));
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, desired).unwrap();
        let (peer_tx, _peer_rx) = mpsc::channel(4);
        let (fib_tx, mut fib_rx) = mpsc::channel(4);
        let trace = SighupReloadTraceHandle::default();
        tokio::select! {
            outcome = reload_config_recorded(
                path.to_str().unwrap(), &initial, None, initial.global.telemetry.grpc_uds.as_ref(),
                &peer_tx, Some(&fib_tx), Some(&apply), Some(trace.clone()),
            ) => panic!("the FIB should move: {outcome:?}"),
            command = fib_rx.recv() => assert!(command.is_some()),
        }
        assert!(coordinator.lock().unwrap().model().ip_vrfs().is_empty());
        assert!(
            trace
                .lock()
                .unwrap()
                .pending_restart_required_fields
                .contains("[[evpn_ip_vrfs]]")
        );
    }

    /// `ApplyEvpnRuntime` added another IP-VRF on the FIB's table. The file
    /// gives that table to a new IP-VRF, which does not run on it yet, so the
    /// FIB still has to leave first.
    #[tokio::test]
    async fn an_ip_vrf_cannot_take_the_fib_table_that_another_ip_vrf_runs_on() {
        let initial = load_config_from_toml("evpn-rpc-start", &evpn_rpc_fib_file("", 5000));
        let green = evpn_rpc_fib_file(&BLUE_IP_VRF.replace("blue", "green"), 6000);
        let startup = load_config_from_toml("evpn-rpc-actors", &green);
        let (apply, coordinator) = evpn_reload_apply(&startup, Ok(()));
        apply.apply_config(&initial).await.unwrap();
        assert!(coordinator.lock().unwrap().model().ip_vrfs().is_empty());
        apply
            .apply_request(
                &rustbgpd_api::proto::ApplyEvpnRuntimeRequest {
                    candidate_toml: green,
                    ..Default::default()
                },
                None,
            )
            .await
            .expect("the RPC takes the whole file");
        let generation = coordinator.lock().unwrap().model().generation();

        let desired = evpn_rpc_fib_file(BLUE_IP_VRF, 6000);
        let trace = SighupReloadTraceHandle::default();
        let message = refused_evpn_fib_reload(&initial, &desired, Some(&apply), &trace).await;
        for detail in ["tenant-blue", "\"edge\"", "table_id 5000", "in one reload"] {
            assert!(message.contains(detail), "{detail:?} in {message:?}");
        }
        assert_eq!(coordinator.lock().unwrap().model().generation(), generation);
    }

    /// EVPN changes before the FIB. A new IP-VRF must not write to a kernel
    /// table that the FIB still uses, so the FIB has to leave it first.
    #[tokio::test]
    async fn an_ip_vrf_cannot_take_a_fib_table_in_the_same_reload() {
        let start = evpn_fib_file("", 5001, 5000, "192.0.2.0/25");
        let moved = evpn_fib_file("", 5001, 6000, "192.0.2.0/25");
        let end = evpn_fib_file(BLUE_IP_VRF, 5001, 6000, "192.0.2.0/25");
        let initial = load_config_from_toml("evpn-fib-start", &start);
        let (apply, coordinator) = evpn_reload_apply(&initial, Ok(()));
        let generation = coordinator.lock().unwrap().model().generation();
        let desired = end.replace("192.0.2.0/25", "192.0.2.128/25");
        let trace = SighupReloadTraceHandle::default();
        let message = refused_evpn_fib_reload(&initial, &desired, Some(&apply), &trace).await;
        for detail in ["tenant-blue", "\"edge\"", "table_id 5000", "in one reload"] {
            assert!(message.contains(detail), "{detail:?} in {message:?}");
        }
        assert_eq!(coordinator.lock().unwrap().model().generation(), generation);

        let refusal = |from: &str, to: &str| {
            let (from, to) = (
                load_config_from_toml("from", from),
                load_config_from_toml("to", to),
            );
            config::diff_config(&from, &to).reload_validation_error
        };
        let shown = refusal(&start, &desired).expect("the diff shows the conflict");
        assert!(message.contains(&shown), "{shown:?} in {message:?}");
        // One step at a time, and the other way around, where EVPN leaves first.
        for (from, to) in [(&start, &moved), (&moved, &end), (&end, &start)] {
            assert_eq!(refusal(from, to), None);
        }
    }

    #[tokio::test]
    async fn a_generation_fences_when_an_outbound_limit_is_not_settled() {
        use rustbgpd_rib::RibUpdate::{
            ApplyOutboundPrefixLimits, PrepareOutboundPrefixLimits, StageOutboundPrefixLimits,
        };

        let candidate = baseline_toml().replace(
            "hold_time = 90",
            "hold_time = 45\nmax_prefixes_out_ipv4_unicast = 100",
        );
        let current = load_config_from_toml("gen-limit-fault-current", baseline_toml());
        let desired = load_config_from_toml("gen-limit-fault-desired", &candidate);
        for (finish_rejects, reason) in [
            (false, RuntimeConfigFenceReason::AcknowledgementLost),
            (true, RuntimeConfigFenceReason::KnownDivergence),
        ] {
            let (rib_tx, mut rib_rx) = mpsc::channel(4);
            let rib_task = tokio::spawn(async move {
                let Some(PrepareOutboundPrefixLimits { reply, .. }) = rib_rx.recv().await else {
                    panic!("expected the maxima preparation");
                };
                reply.send(Ok(())).unwrap();
                let Some(StageOutboundPrefixLimits { reply, .. }) = rib_rx.recv().await else {
                    panic!("expected the maxima stage");
                };
                if !finish_rejects {
                    drop(reply);
                    return;
                }
                reply.send(Ok(())).unwrap();
                let Some(ApplyOutboundPrefixLimits {
                    activate, reply, ..
                }) = rib_rx.recv().await
                else {
                    panic!("expected the maxima activation");
                };
                assert!(activate);
                reply
                    .send(Err("current usage exceeds prior maximum".to_string()))
                    .unwrap();
            });
            let (peer_mgr_tx, _peer_mgr_rx) = mpsc::channel(4);
            let (internal_tx, generation) =
                spawn_generation_mock(vec![GenerationReply::Applied], None);
            let outcome = reload_config_with_tcp_ao_recorded(
                SighupReloadPlan {
                    running_cluster_id: None,
                    baseline_runtime: current.clone(),
                    desired: AcceptedConfigSnapshot::from_config_for_test(desired.clone()),
                    honor_redrive: HonorRedrive::default(),
                },
                current.global.telemetry.grpc_tcp.as_ref(),
                current.global.telemetry.grpc_uds.as_ref(),
                &peer_mgr_tx,
                Some(&internal_tx),
                Some(&rib_tx),
                None,
                None,
                None,
                None,
                None,
            )
            .await;
            drop(rib_tx);
            drop(internal_tx);
            rib_task.await.unwrap();
            let calls = generation.await.unwrap();
            if finish_rejects {
                assert_eq!(calls.len(), 1, "the generation applied first");
            } else {
                assert!(calls.is_empty(), "stage loss precedes dispatch");
            }
            let SighupReloadOutcome::RecoveryFenced {
                error: SighupReloadError::Failed(failure),
                reason: fenced,
            } = outcome
            else {
                panic!("expected a fenced failure: {outcome:?}");
            };
            assert_eq!(failure.bucket, "prefix_limit.activate");
            assert_eq!(fenced, reason);
            if finish_rejects {
                assert!(
                    failure
                        .error
                        .to_string()
                        .contains("current usage exceeds prior maximum"),
                    "{}",
                    failure.error
                );
            }
        }
    }

    #[tokio::test]
    async fn a_failed_listener_change_fences_before_the_generation_is_sent() {
        let desired = load_config_from_toml(
            "gen-listener-auth-desired",
            &format!(
                "{}\n[[neighbors]]\naddress = \"10.0.0.3\"\nremote_asn = 65003\nttl_security = true\n",
                baseline_toml()
            ),
        );
        let current = load_config_from_toml("gen-listener-auth-current", baseline_toml());
        let current_inventory = config::listener_inbound_auth_inventory(&current).unwrap();
        let desired_inventory = config::listener_inbound_auth_inventory(&desired).unwrap();
        assert!(
            !config::listener_inbound_auth_edited(&current_inventory, &desired_inventory),
            "a whole-neighbor authentication addition stays on the generation route"
        );
        let (accept_tx, _accept_rx) = mpsc::channel(1);
        let listener =
            rustbgpd_transport::BgpListener::bind("127.0.0.1:0".parse().unwrap(), accept_tx)
                .await
                .unwrap();
        let handle = listener.tcp_ao_rotation_handle();
        drop(listener);
        // Closed channels: a generation that is sent fails at its own step.
        let peer_mgr_tx = mpsc::channel(4).0;
        let internal_tx = mpsc::channel(4).0;
        let outcome = reload_config_with_tcp_ao_recorded(
            SighupReloadPlan {
                running_cluster_id: None,
                baseline_runtime: current.clone(),
                desired: AcceptedConfigSnapshot::from_config_for_test(desired),
                honor_redrive: HonorRedrive::default(),
            },
            current.global.telemetry.grpc_tcp.as_ref(),
            current.global.telemetry.grpc_uds.as_ref(),
            &peer_mgr_tx,
            Some(&internal_tx),
            None,
            None,
            None,
            Some(&handle),
            None,
            None,
        )
        .await;
        let SighupReloadOutcome::RecoveryFenced {
            error: SighupReloadError::Failed(failure),
            reason: RuntimeConfigFenceReason::KnownDivergence,
        } = outcome
        else {
            panic!("a listener inventory failure must fence before dispatch: {outcome:?}");
        };
        assert_eq!(failure.bucket, "listener_auth.apply");
        assert!(
            failure
                .error
                .to_string()
                .contains("listener task exited before accepting command"),
            "{}",
            failure.error
        );
    }

    fn dynamic_ao_config(name: &str, ranges: &str) -> Config {
        let toml = format!(
            r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"
[peer_groups.dynamic]
hold_time = 90
{ranges}
"#
        );
        load_config_from_toml(name, &toml)
    }

    fn dynamic_ao_range(prefix: &str, ring: &str) -> String {
        format!("[[dynamic_neighbors]]\nprefix = \"{prefix}\"\npeer_group = \"dynamic\"\n{ring}\n")
    }

    /// A protected range follows the same steps as a protected neighbor: one
    /// kind of key change per reload, and never a new key under old numbers.
    #[test]
    fn a_protected_range_rotates_its_keys_one_step_at_a_time() {
        let key = |secret: &str, id: u8, state: &str| {
            format!(
                "{{ key = \"{secret}\", send_id = {id}, recv_id = {id}, \
                 algorithm = \"hmac(sha256)\"{state} }}"
            )
        };
        let range = |prefix: &str, keys: &[String]| {
            dynamic_ao_range(prefix, &format!("tcp_ao = [{}]", keys.join(", ")))
        };
        let first = "10.0.0.0/24";
        let second = "10.0.1.0/24";
        let old = range(first, &[key("old", 1, "")]);
        let added = range(first, &[key("old", 1, ""), key("new", 2, "")]);
        let selected = range(
            first,
            &[
                key("old", 1, ", deprecated = true"),
                key("new", 2, ", preferred = true"),
            ],
        );
        let deleted = range(first, &[key("new", 2, ", preferred = true")]);
        let changed = range(first, &[key("other", 1, "")]);
        let idle_second = range(second, &[key("old", 3, ""), key("new", 4, "")]);
        let selected_second = range(
            second,
            &[
                key("old", 3, ", deprecated = true"),
                key("new", 4, ", preferred = true"),
            ],
        );
        for (from, to, expected) in [
            (&old, &added, Ok(TcpAoRotationOperation::AddOnly)),
            (&added, &selected, Ok(TcpAoRotationOperation::Selection)),
            (&selected, &deleted, Ok(TcpAoRotationOperation::Delete)),
            (&old, &changed, Err("changes an existing key")),
            (
                &old,
                &format!("{old}{idle_second}"),
                Err("may not add, remove, or move a protected dynamic owner"),
            ),
            (
                &format!("{old}{idle_second}"),
                &format!("{added}{selected_second}"),
                Err("only one of add, select, or delete"),
            ),
        ] {
            let plan = prepare_tcp_ao_rotation_plan(
                &dynamic_ao_config("ao-range-from", from),
                &dynamic_ao_config("ao-range-to", to),
                &TcpAoRotationStatus::default(),
            )
            .unwrap();
            match (plan, expected) {
                (TcpAoReloadPlan::Rotation(plan), Ok(operation)) => {
                    assert_eq!(plan.operation, operation);
                    assert_eq!(plan.listener_keys.len(), 1);
                    assert_eq!(plan.listener_keys[0].owner, TcpAoListenerOwnerKind::Dynamic);
                    assert_eq!(plan.listener_keys[0].prefix_len, 24);
                }
                (TcpAoReloadPlan::Unsupported(reason), Err(part)) => {
                    assert!(reason.contains(part), "{reason}");
                }
                (_, expected) => panic!("expected {expected:?} for {to}"),
            }
        }
    }

    /// The running config must hold the rotated keys, or the next reload
    /// would plan the same rotation again.
    #[test]
    fn a_finished_rotation_is_copied_into_the_running_config() {
        let keyed = |secret: &str| {
            let ring = format!(
                "tcp_ao = {{ key = \"{secret}\", send_id = 1, recv_id = 1, \
                 algorithm = \"hmac(sha256)\" }}"
            );
            load_config_from_toml(
                "ao-copy",
                &format!(
                    "{}\n[peer_groups.dynamic]\nhold_time = 90\n{}",
                    baseline_toml().replace("hold_time = 90", &format!("hold_time = 90\n{ring}")),
                    dynamic_ao_range("198.51.100.0/24", &ring),
                ),
            )
        };
        let mut running = keyed("old");
        copy_tcp_ao_runtime_fields(&mut running, &keyed("new"));
        for keyring in [
            &running.neighbors[0].tcp_ao,
            &running.dynamic_neighbors[0].tcp_ao,
        ] {
            assert_eq!(keyring.as_ref().unwrap().0[0].key, "new");
        }
    }

    #[tokio::test]
    async fn a_generation_restore_that_is_refused_twice_reports_both_and_fences() {
        use rustbgpd_rib::RibUpdate::ApplyOutboundPrefixLimits;

        let (accept_tx, _accept_rx) = mpsc::channel(1);
        let listener =
            rustbgpd_transport::BgpListener::bind("127.0.0.1:0".parse().unwrap(), accept_tx)
                .await
                .unwrap();
        let handle = listener.tcp_ao_rotation_handle();
        drop(listener);
        let (rib_tx, mut rib_rx) = mpsc::channel(1);
        let rib_task = tokio::spawn(async move {
            let Some(ApplyOutboundPrefixLimits {
                activate, reply, ..
            }) = rib_rx.recv().await
            else {
                panic!("expected the prior maxima to be discarded");
            };
            assert!(!activate);
            reply
                .send(Err("current usage exceeds prior maximum".to_string()))
                .unwrap();
        });
        let progress = SighupMutationProgress::new(None, false);
        let effects = GenerationSideEffects {
            limits: Some((&rib_tx, next_outbound_prefix_limit_txn())),
            listener_prior: Some((&handle, (Vec::new(), Vec::new()))),
        };
        let outcome = effects
            .restore_then_reject(
                &progress,
                "generation.dispatch",
                "manager rejected".to_string(),
            )
            .await;
        rib_task.await.unwrap();
        let SighupReloadOutcome::RecoveryFenced {
            error: SighupReloadError::Failed(failure),
            reason: RuntimeConfigFenceReason::KnownDivergence,
        } = outcome
        else {
            panic!("both restore failures must fence: {outcome:?}");
        };
        assert_eq!(failure.bucket, "generation.restore");
        let message = failure.error.to_string();
        for detail in [
            "manager rejected",
            "listener inbound inventory",
            "current usage exceeds prior maximum",
        ] {
            assert!(message.contains(detail), "{detail:?} in {message:?}");
        }
    }

    #[tokio::test]
    async fn a_restored_listener_leaves_no_applied_effect_in_the_reload_record() {
        let config = load_config_from_toml("generation-restore", baseline_toml());
        let inventory = config::listener_inbound_auth_inventory(&config).unwrap();
        let (accept_tx, _accept_rx) = mpsc::channel(1);
        let listener =
            rustbgpd_transport::BgpListener::bind("127.0.0.1:0".parse().unwrap(), accept_tx)
                .await
                .unwrap();
        let handle = listener.tcp_ao_rotation_handle();
        let listener_task = tokio::spawn(listener.run());
        let trace: SighupReloadTraceHandle = Arc::new(Mutex::new(SighupReloadTrace::default()));
        trace
            .lock()
            .unwrap()
            .applied("listener_auth.apply", "[neighbors]");
        let mut progress = SighupMutationProgress::new(None, false);
        progress.trace = Some(Arc::clone(&trace));
        let effects = GenerationSideEffects {
            limits: None,
            listener_prior: Some((&handle, inventory)),
        };
        let outcome = effects
            .restore_then_reject(
                &progress,
                "generation.dispatch",
                "manager rejected".to_string(),
            )
            .await;
        assert!(matches!(
            &outcome,
            SighupReloadOutcome::CleanNoEffect(SighupReloadError::Failed(failure))
                if failure.bucket == "generation.dispatch"
                    && failure.error.to_string() == "manager rejected"
        ));
        assert!(
            trace.lock().unwrap().applied.is_empty(),
            "restoring the prior inventory must unapply the listener effect"
        );
        listener_task.abort();
        let _ = listener_task.await;
    }

    /// Once a reload has failed, a planned stop counts as applied when the
    /// peer manager no longer waits for it. Without an answer it stays open.
    #[tokio::test]
    async fn a_failed_reload_reports_a_stop_as_open_only_while_it_is() {
        for answered in [true, false] {
            let trace: SighupReloadTraceHandle = Arc::new(Mutex::new(SighupReloadTrace::default()));
            {
                let mut trace = trace.lock().unwrap();
                trace.route = Some("sequential");
                trace.plan("neighbors.stop", "10.0.0.2");
                trace.plan("neighbors.stop", "10.0.0.3");
                trace.plan("neighbors.reconcile", "peer");
            }
            let (tx, mut rx) = mpsc::channel(1);
            let task = tokio::spawn(async move {
                let Some(InternalCommand::PendingStops { reply }) = rx.recv().await else {
                    panic!("expected pending stops");
                };
                if answered {
                    reply
                        .send(vec![rustbgpd_api::peer_types::PeerKey::new(
                            "10.0.0.2".parse::<std::net::IpAddr>().unwrap(),
                            None,
                            None,
                        )])
                        .unwrap();
                }
            });
            recheck_pending_stops(&trace, &tx).await;
            task.await.unwrap();
            let trace = trace.lock().unwrap();
            let planned = |bucket: &str, target: &str| {
                trace
                    .planned
                    .iter()
                    .any(|effect| effect.bucket == bucket && effect.target == target)
            };
            assert!(planned("neighbors.stop", "10.0.0.2"));
            assert_eq!(planned("neighbors.stop", "10.0.0.3"), !answered);
            assert!(planned("neighbors.reconcile", "peer"));
        }
    }

    /// A lost stage changed nothing on disk. A lost commit may have replaced
    /// the file, so the bridge must stop using its snapshot.
    #[tokio::test]
    async fn a_lost_persister_answer_is_a_rejection_only_before_the_commit() {
        let candidate = AcceptedConfigSnapshot::from_config_for_test(load_config_from_toml(
            "persist-staged",
            baseline_toml(),
        ));
        for commits in [false, true] {
            let (mutation_tx, mut mutation_rx) = mpsc::channel(1);
            let persister = tokio::spawn(async move {
                let Some(ConfigMutation::StageConfigAck(_, reply)) = mutation_rx.recv().await
                else {
                    panic!("expected staging command");
                };
                if !commits {
                    return;
                }
                reply.send(Ok(())).unwrap();
                let Some(ConfigMutation::CommitStagedConfig(commit_ack, _)) =
                    mutation_rx.recv().await
                else {
                    panic!("expected staged commit command");
                };
                drop(commit_ack);
            });
            let (staged_tx, staged_rx) = oneshot::channel();
            let (commit_tx, commit_rx) = oneshot::channel();
            commit_tx.send(oneshot::channel().0).unwrap();
            let outcome = persist_acknowledged(
                &mutation_tx,
                Arc::clone(&candidate),
                ConfigPersistAck::Staged {
                    staged: staged_tx,
                    commit: commit_rx,
                    principal: None,
                },
            )
            .await;
            persister.await.unwrap();
            let staged = staged_rx.await.unwrap();
            if commits {
                assert!(staged.is_ok());
                assert!(matches!(outcome, AckedPersistOutcome::PersisterLost));
            } else {
                assert!(matches!(&staged, Err(ConfigPersistError::Write(message))
                        if message.contains("dropped staging acknowledgement")));
                assert!(matches!(outcome, AckedPersistOutcome::Rejected));
            }
        }
    }

    /// The config bridge ends with its persister and keeps the old snapshot.
    /// The reload learns whether the new one may have been adopted.
    #[tokio::test]
    async fn a_reload_learns_that_the_persister_is_gone() {
        let snapshot = |hold_time: &str| {
            AcceptedConfigSnapshot::from_config_for_test(load_config_from_toml(
                "bridge-closed",
                &baseline_toml().replace("hold_time = 90", hold_time),
            ))
        };
        let initial = snapshot("hold_time = 90");
        for accepted in [false, true] {
            let (_event_tx, event_rx) = mpsc::channel(1);
            let (replace_tx, replace_rx) = mpsc::channel(1);
            let (mutation_tx, mut mutation_rx) = mpsc::channel(1);
            if !accepted {
                mutation_rx.close();
            }
            let persister = tokio::spawn(async move { drop(mutation_rx.recv().await) });
            let (accepted_tx, accepted_rx) = watch::channel(Arc::clone(&initial));
            let bridge = tokio::spawn(run_config_bridge_accepted(
                event_rx,
                replace_rx,
                mutation_tx,
                accepted_tx,
            ));
            let (adopted_tx, adopted_rx) = oneshot::channel();
            replace_tx
                .send(AcceptedBridgeReplacement::for_test(
                    snapshot("hold_time = 45"),
                    adopted_tx,
                ))
                .await
                .unwrap();
            let dispatch = adopted_rx.await.unwrap();
            if accepted {
                assert!(matches!(dispatch, ReloadDispatch::AcknowledgementLost));
            } else {
                assert!(matches!(dispatch, ReloadDispatch::NotAccepted(_)));
            }
            bridge.await.unwrap();
            persister.await.unwrap();
            assert!(Arc::ptr_eq(&accepted_rx.borrow(), &initial));
        }
    }

    async fn run_finalize_for_test(
        peer_tx: &mpsc::Sender<PeerManagerCommand>,
        internal_tx: &mpsc::Sender<InternalCommand>,
        bridge_tx: &mpsc::Sender<AcceptedBridgeReplacement>,
        dialout: &Arc<tokio::sync::Mutex<rustbgpd_api::gnmi_dialout::DialoutManager>>,
        authority: SighupAuthority,
    ) -> OwnedRuntimeConfigOutcome<SighupAuthority, SighupReloadError> {
        let runtime_lock = RuntimeConfigCoordinator::new();
        let watchdog = crate::RuntimeConfigSettlementWatchdog::new();
        let (operation, guard) = watchdog.register_owned(
            crate::RuntimeConfigOperationKind::Sighup,
            runtime_lock.clone(),
            runtime_lock.acquire().await.unwrap(),
            crate::DaemonGate::new(),
            None,
            None,
            Arc::new(std::sync::atomic::AtomicBool::new(true)),
        );
        let outcome = finalize_sighup_authority(
            &operation,
            peer_tx,
            ConfiguredOwnerPublicationReceipt(7),
            authority,
            internal_tx,
            bridge_tx,
            dialout,
            None,
        )
        .await;
        // A recorded fence would end this process after its grace period.
        assert!(operation.try_settle());
        drop(guard);
        outcome
    }

    /// What the peer manager and the config bridge answer when a reload
    /// finishes. A closed one has dropped its receiver, a lost one its reply.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Consumer {
        Taken,
        Closed,
        Rejected,
        Lost,
    }

    async fn finalize_owners(
        snapshot: Consumer,
        bridge: Consumer,
        mut internal_rx: mpsc::Receiver<InternalCommand>,
        mut bridge_rx: mpsc::Receiver<AcceptedBridgeReplacement>,
    ) {
        if let Some(InternalCommand::ReplaceConfigSnapshot { ack: Some(ack), .. }) =
            internal_rx.recv().await
        {
            match snapshot {
                Consumer::Taken => ack.send(Ok(())).unwrap(),
                Consumer::Rejected => ack.send(Err("rejected".to_string())).unwrap(),
                Consumer::Closed | Consumer::Lost => drop(ack),
            }
        }
        if let Some(replacement) = bridge_rx.recv().await {
            let adopted = replacement.adopted;
            match bridge {
                Consumer::Taken => drop(adopted.send(ReloadDispatch::Replied(()))),
                Consumer::Rejected => {
                    drop(adopted.send(ReloadDispatch::NotAccepted("gone".to_string())));
                }
                Consumer::Closed | Consumer::Lost => drop(adopted),
            }
        }
    }

    /// A reload whose result was not taken by every owner must not report
    /// success, whichever owner failed.
    #[tokio::test]
    async fn a_reload_fences_when_an_owner_does_not_take_its_result() {
        use Consumer::{Closed, Lost, Rejected, Taken};
        use RuntimeConfigFenceReason::{AcknowledgementLost, KnownDivergence};
        use rustbgpd_api::authz::AuthTier;
        use rustbgpd_api::gnmi_dialout::{DialoutManager, GnmiService};

        let config = load_config_from_toml("finalize-base", baseline_toml());
        let mut bad_level = config.clone();
        bad_level.neighbors[0].log_level = Some("bogus".to_string());
        let (dialout_peer_tx, _dialout_peer_rx) = mpsc::channel(1);
        let dialout = Arc::new(tokio::sync::Mutex::new(DialoutManager::new(
            GnmiService::new(
                65001,
                "10.0.0.1".to_string(),
                AuthTier::OperatorOnly,
                dialout_peer_tx,
            ),
            BgpMetrics::new(),
        )));
        let (peer_tx, _peer_rx) = mpsc::channel(1);
        for (snapshot, bridge, desired, bucket, reason) in [
            (Closed, Taken, &config, "peer_mgr_snapshot", KnownDivergence),
            (
                Rejected,
                Taken,
                &config,
                "peer_mgr_snapshot",
                KnownDivergence,
            ),
            (
                Lost,
                Taken,
                &config,
                "peer_mgr_snapshot",
                AcknowledgementLost,
            ),
            (Taken, Closed, &config, "config_bridge", KnownDivergence),
            (
                Taken,
                Rejected,
                &config,
                "config_persister",
                KnownDivergence,
            ),
            (Taken, Lost, &config, "config_bridge", AcknowledgementLost),
            (Taken, Taken, &bad_level, "peer_tracing", KnownDivergence),
        ] {
            let (internal_tx, mut internal_rx) = mpsc::channel(1);
            let (bridge_tx, mut bridge_rx) = mpsc::channel::<AcceptedBridgeReplacement>(1);
            if snapshot == Consumer::Closed {
                internal_rx.close();
            }
            if bridge == Consumer::Closed {
                bridge_rx.close();
            }
            let owners = tokio::spawn(finalize_owners(snapshot, bridge, internal_rx, bridge_rx));
            let outcome = run_finalize_for_test(
                &peer_tx,
                &internal_tx,
                &bridge_tx,
                &dialout,
                SighupAuthority {
                    admission_hold: Arc::default(),
                    runtime: config.clone(),
                    desired: AcceptedConfigSnapshot::from_config_for_test(desired.clone()),
                    dialout_targets: Vec::new(),
                    completion: SighupCompletion::Complete,
                    deletions: Vec::new(),
                },
            )
            .await;
            drop((internal_tx, bridge_tx));
            owners.await.unwrap();
            let OwnedRuntimeConfigOutcome::Fenced {
                error: SighupReloadError::Failed(failure),
                reason: fenced,
            } = outcome
            else {
                panic!("snapshot {snapshot:?}, bridge {bridge:?} must fence");
            };
            assert_eq!(failure.bucket, bucket);
            assert_eq!(fenced, reason, "{bucket}");
        }
    }

    #[tokio::test]
    async fn a_range_bfd_edit_combined_with_another_is_refused_without_effect() {
        let initial = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"
[[bfd_profiles]]
name = "fast"
[peer_groups.ranges]
hold_time = 90
[[dynamic_neighbors]]
prefix = "10.0.0.0/24"
peer_group = "ranges"
"#;
        let desired = format!(
            "{initial}bfd = {{ profile = \"fast\" }}\ndescription = \"changed with bfd\"\n"
        );
        let path = unique_temp_path("reload-dynamic-range-bfd-compound");
        write_tier_test_config(&path, initial);
        let current = load_tier_test_config(&path);
        write_tier_test_config(&path, &desired);
        // Closed channels: a step that is taken fails under its own name.
        let peer_tx = mpsc::channel::<PeerManagerCommand>(8).0;
        let internal_tx = mpsc::channel::<InternalCommand>(8).0;
        let fib_tx = mpsc::channel::<FibRuntimeCommand>(8).0;
        let trace: SighupReloadTraceHandle = Arc::new(Mutex::new(SighupReloadTrace::default()));
        let outcome = reload_config_recorded_with_internal(
            path.to_str().unwrap(),
            &current,
            current.global.telemetry.grpc_tcp.as_ref(),
            current.global.telemetry.grpc_uds.as_ref(),
            &peer_tx,
            Some(&internal_tx),
            Some(&fib_tx),
            None,
            Some(Arc::clone(&trace)),
            None,
        )
        .await;
        let SighupReloadOutcome::CleanNoEffect(SighupReloadError::Failed(failure)) = outcome else {
            panic!("a range BFD compound edit must reject with no effect: {outcome:?}");
        };
        assert_eq!(failure.bucket, "reload.preflight");
        assert!(
            failure
                .error
                .to_string()
                .contains(config::DYNAMIC_RANGE_BFD_REJECTION),
            "{}",
            failure.error
        );
        assert_eq!(
            trace.lock().unwrap().rejection_target.as_deref(),
            Some("[[dynamic_neighbors]]")
        );
        std::fs::remove_file(&path).ok();
    }
}

#[cfg(test)]
#[path = "reload/tests/scoped_honor.rs"]
pub(crate) mod scoped_honor;

#[cfg(test)]
pub(crate) fn scoped_honor_rows_for_test(config: &Config) -> HonorPolicyRows {
    honor_policy_rows(config)
}
