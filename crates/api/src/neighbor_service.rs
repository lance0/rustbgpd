//! gRPC neighbor service — add, remove, enable, disable, and list BGP peers.

use rustbgpd_rib::{PeerId, PeerScope};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::time::Duration;

use rustbgpd_transport::RemovePrivateAs;
use rustbgpd_wire::{Afi, BgpRole, CONFIGURED_FAMILIES, Safi, family_label, parse_family};
use tokio::sync::mpsc;
use tonic::{Request, Response, Status};

use crate::actor_read::{peer_manager_operator_read, peer_manager_read, rib_summary_read};
use crate::audit::set_request_target;
use crate::authz::{AuthTier, ResolvedPrincipal};
use crate::health_probe::DaemonGate;
use crate::owner_publication::dispatch_configured_owner_publication;
use crate::peer_types::{
    AdminDownReason, ConfigEvent, ConfigEventPermit, ConfiguredOwnerPublicationOperation,
    DynamicRangeError, EnqueuedOperatorQuery, NeighborCreateAddPath, NeighborDiscoveryState,
    OutboundRefreshError, OwnedNeighborMutation, OwnedNeighborMutationError,
    OwnedNeighborMutationOutcome, PeerInfo, PeerKey, PeerLifecycleError, PeerManagerCommand,
    PeerManagerOperatorQuery, PresenceAwareNeighborCreate, RemoteAsnMode, Rfc8212PolicyStatus,
};
use crate::proto;
use crate::runtime_config_settlement::{
    OwnedRuntimeConfigOperation, OwnedRuntimeConfigOutcome, OwnedRuntimeConfigRequestContext,
    RuntimeConfigOperationKind, RuntimeConfigSettlementPhase, RuntimeConfigSettlementWatchdog,
};
use crate::server::{
    ConfigMutationGateFn, RuntimeConfigCoordinator, check_config_mutation_gate,
    fully_compensated_status, peer_manager_request, read_only_rejection, reserve_config_event_slot,
    stage_runtime_config_event_typed,
};
use rustbgpd_rib::{
    EffectiveDistributionMode, NeighborRibSnapshot, NeighborRibSnapshotResponse, RetainedRows,
    RibSummaryQuery, RibUpdate, UpdateGroupComparisonDifference, UpdateGroupComparisonMembership,
    UpdateGroupComparisonVerdict, UpdateGroupPeerComparison,
};

const OWNED_NEIGHBOR_ACTOR_TIMEOUT: Duration = Duration::from_mins(10);
use crate::neighbor_observation::RIB_SNAPSHOT_TIMEOUT;

fn is_ipv6_link_local(address: IpAddr) -> bool {
    match address {
        IpAddr::V6(v6) => v6.segments()[0] & 0xffc0 == 0xfe80,
        IpAddr::V4(_) => false,
    }
}

fn validate_update_group_comparison_scope(
    primary: IpAddr,
    comparison: IpAddr,
) -> Result<(), Status> {
    if is_ipv6_link_local(primary) || is_ipv6_link_local(comparison) {
        Err(Status::invalid_argument(
            "update-group comparison does not support IPv6 link-local neighbors",
        ))
    } else {
        Ok(())
    }
}

/// Parse a list of family strings from the gRPC proto into `(Afi, Safi)` pairs.
pub(crate) fn parse_families_proto(families: &[String]) -> Result<Vec<(Afi, Safi)>, Status> {
    if families.is_empty() {
        return Ok(vec![(Afi::Ipv4, Safi::Unicast)]);
    }
    let mut result = Vec::with_capacity(families.len());
    for f in families {
        let family = parse_family(f).ok_or_else(|| {
            Status::invalid_argument(format!(
                "unknown address family {f:?}, expected one of: {}",
                CONFIGURED_FAMILIES
                    .iter()
                    .map(|(label, _, _)| format!("{label:?}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ))
        })?;
        if !result.contains(&family) {
            result.push(family);
        }
    }
    Ok(result)
}

/// gRPC service for adding, removing, enabling, and disabling BGP neighbors.
#[allow(
    clippy::struct_field_names,
    reason = "service fields intentionally keep neighbor/control-plane nouns explicit"
)]
pub struct NeighborService {
    max_tier: AuthTier,
    peer_mgr_tx: mpsc::Sender<PeerManagerCommand>,
    operator_tx: Option<mpsc::Sender<EnqueuedOperatorQuery>>,
    rib_tx: mpsc::Sender<RibUpdate>,
    rib_summary_tx: Option<mpsc::Sender<RibSummaryQuery>>,
    config_tx: Option<mpsc::Sender<ConfigEvent>>,
    runtime_config_lock: RuntimeConfigCoordinator,
    config_mutation_gate: Option<ConfigMutationGateFn>,
    settlement: Option<(RuntimeConfigSettlementWatchdog, DaemonGate)>,
    owned_actor_timeout: Duration,
    /// The RIBs of the VRFs, for the neighbors in them.
    vrf_ribs: crate::rib_service::VrfRibs,
    /// Published managed-peer roster, for the scoped candidates a bare
    /// link-local selector's error names.
    roster: Option<crate::import_roster::ImportRosterReader>,
}

impl NeighborService {
    /// Create a new neighbor service with the given channels.
    #[cfg(test)]
    #[must_use]
    pub fn new(
        local_asn: u32,
        max_tier: AuthTier,
        peer_mgr_tx: mpsc::Sender<PeerManagerCommand>,
        rib_tx: mpsc::Sender<RibUpdate>,
        config_tx: Option<mpsc::Sender<ConfigEvent>>,
    ) -> Self {
        Self::with_runtime_config_coordinator(
            local_asn,
            max_tier,
            peer_mgr_tx,
            rib_tx,
            config_tx,
            RuntimeConfigCoordinator::new(),
            None,
        )
    }

    /// Create a new neighbor service using the shared runtime config coordinator.
    ///
    /// The daemon wires the same lock into SIGHUP reload and FIB-table CRUD so
    /// persisted runtime mutations cannot interleave with a TOML reload.
    #[must_use]
    pub fn with_runtime_config_coordinator(
        _local_asn: u32,
        max_tier: AuthTier,
        peer_mgr_tx: mpsc::Sender<PeerManagerCommand>,
        rib_tx: mpsc::Sender<RibUpdate>,
        config_tx: Option<mpsc::Sender<ConfigEvent>>,
        runtime_config_lock: RuntimeConfigCoordinator,
        config_mutation_gate: Option<ConfigMutationGateFn>,
    ) -> Self {
        Self {
            max_tier,
            peer_mgr_tx,
            operator_tx: None,
            rib_tx,
            rib_summary_tx: None,
            config_tx,
            runtime_config_lock,
            config_mutation_gate,
            settlement: None,
            owned_actor_timeout: OWNED_NEIGHBOR_ACTOR_TIMEOUT,
            vrf_ribs: crate::rib_service::VrfRibs::default(),
            roster: None,
        }
    }

    /// Name configured scoped candidates in selector errors.
    #[must_use]
    /// The RIB identity of the managed neighbor `info` describes.
    fn rib_peer(&self, info: &PeerInfo) -> PeerId {
        let (interface, vrf) = (info.interface.clone(), info.vrf.clone());
        self.rib_peer_for(&PeerKey::new(info.address, interface, vrf))
    }

    /// The RIB identity of the managed neighbor `key`.
    fn rib_peer_for(&self, key: &PeerKey) -> PeerId {
        crate::peer_selector::rib_peer(self.roster.as_ref(), key)
    }

    /// Whether startup has yet to install the configured neighbors.
    fn initial_roster_pending(&self) -> bool {
        self.settlement
            .as_ref()
            .is_some_and(|(_, gate)| gate.initial_roster_pending())
    }

    /// Parse a neighbor selector under the startup roster gate snapshot.
    fn roster_neighbor(
        &self,
        pending: bool,
        address: &str,
        interface: &str,
    ) -> Result<PeerKey, Status> {
        let selector = peer_key(address, interface, self.roster.as_ref());
        crate::peer_selector::map_selector_not_found(pending, selector)
    }

    pub(crate) fn with_peer_roster(
        mut self,
        roster: crate::import_roster::ImportRosterReader,
    ) -> Self {
        self.roster = Some(roster);
        self
    }

    /// Attach the operator query lane served at explicit actor admission points.
    #[must_use]
    pub fn with_operator_queries(mut self, tx: mpsc::Sender<EnqueuedOperatorQuery>) -> Self {
        self.operator_tx = Some(tx);
        self
    }

    /// Report the neighbors in VRFs from their own RIBs.
    #[must_use]
    pub fn with_vrf_ribs(mut self, vrf_ribs: crate::rib_service::VrfRibs) -> Self {
        self.vrf_ribs = vrf_ribs;
        self
    }

    /// [`Self::vrf_neighbor_states`] with each row's place in the list: after a
    /// global neighbor at the same address, by VRF name.
    async fn vrf_neighbor_rows(
        &self,
        infos: &[PeerInfo],
    ) -> Result<Vec<(NeighborPageKey, proto::NeighborState)>, Status> {
        let states = self.vrf_neighbor_states(infos).await?;
        let rows = infos.iter().zip(states).map(|(info, state)| {
            let interface = info.interface.clone().unwrap_or_default();
            let vrf = info.vrf.as_deref().unwrap_or_default().to_string();
            ((0, Some(info.address), interface, vrf), state)
        });
        Ok(rows.collect())
    }

    /// The rows of `infos`, neighbors in VRFs. Each VRF's RIB answers for its
    /// own; one that does not answer leaves its rows without route counts.
    async fn vrf_neighbor_states(
        &self,
        infos: &[PeerInfo],
    ) -> Result<Vec<proto::NeighborState>, Status> {
        let mut states: Vec<_> = infos.iter().map(peer_info_to_proto).collect();
        let mut members: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
        for (index, info) in infos.iter().enumerate() {
            members
                .entry(info.vrf.as_deref().unwrap_or_default())
                .or_default()
                .push(index);
        }
        let reads = members.iter().map(|(vrf, members)| async {
            let (_, lanes) = self
                .vrf_ribs
                .get(vrf)
                .ok_or_else(crate::actor_read::roster_pending)?;
            let peers = members.iter().map(|index| self.rib_peer(&infos[*index]));
            let (rib, summaries) = (&lanes.queries, Some(&lanes.summaries));
            let peers: Vec<_> = peers.collect();
            query_neighbor_rib_snapshots(rib, summaries, peers, None, RetainedRows::None).await
        });
        let replies = futures::future::join_all(reads).await;
        for (members, reply) in members.values().zip(replies) {
            match reply {
                Ok(reply) if reply.snapshots.len() == members.len() => {
                    for (index, snapshot) in members.iter().zip(&reply.snapshots) {
                        apply_rib_snapshot(&mut states[*index], snapshot);
                    }
                }
                Ok(_) => {
                    return Err(Status::internal(
                        "RIB snapshot did not include every requested neighbor",
                    ));
                }
                Err(error) => {
                    let missing = missing_summary(error)?;
                    for index in members {
                        states[*index].rib_status = missing.into();
                        states[*index].gr_retention_available = Some(false);
                    }
                }
            }
        }
        Ok(states)
    }

    /// [`proto::neighbor_service_server::NeighborService::get_neighbor_state`]
    /// for the neighbor of `vrf` at the request's address.
    async fn get_vrf_neighbor_state(
        &self,
        req: &proto::GetNeighborStateRequest,
        vrf: &str,
    ) -> Result<proto::NeighborState, Status> {
        if !req.compare_address.is_empty() {
            return Err(Status::invalid_argument(
                "compare_address is not available for a neighbor in a VRF",
            ));
        }
        let pending = self.initial_roster_pending();
        let peer =
            crate::peer_selector::neighbor_in_vrf("address", &req.address, &req.interface, vrf)?;
        let info =
            peer_manager_operator_read(&self.peer_mgr_tx, self.operator_tx.as_ref(), |reply| {
                PeerManagerOperatorQuery::GetPeerState {
                    peer: peer.clone(),
                    reply,
                }
            })
            .await?;
        let Some(info) = info else {
            return Err(if pending {
                crate::actor_read::roster_pending()
            } else {
                Status::not_found(format!("peer {peer} not found"))
            });
        };
        let mut states = self.vrf_neighbor_states(&[info]).await?;
        Ok(states.remove(0))
    }

    /// Attach the lane that serves neighbor reads during RIB replacement.
    /// The command's affected peers retain entry values and other rows are live.
    #[must_use]
    pub fn with_rib_summary_queries(mut self, tx: mpsc::Sender<RibSummaryQuery>) -> Self {
        self.rib_summary_tx = Some(tx);
        self
    }

    /// Arm Neighbor4 CRUD with the process-wide fail-stop settlement owner.
    #[must_use]
    pub fn with_runtime_config_settlement(
        mut self,
        watchdog: RuntimeConfigSettlementWatchdog,
        daemon_gate: DaemonGate,
    ) -> Self {
        self.settlement = Some((watchdog, daemon_gate));
        self
    }

    async fn add_presence_aware_neighbor(
        &self,
        intent: proto::NeighborCreateIntent,
        principal: Option<std::sync::Arc<str>>,
    ) -> Result<Response<proto::AddNeighborResponse>, Status> {
        let spec = parse_presence_aware_create(intent)?;
        let persist_permit = reserve_config_event_slot(self.config_tx.clone(), principal).await?;
        let persisted_spec = spec.clone();
        self.execute_owned_neighbor_mutation(
            RuntimeConfigOperationKind::NeighborAdd,
            "NeighborService.AddNeighbor",
            OwnedNeighborMutation::Add(spec),
            persist_permit,
            |ack| ConfigEvent::PresenceAwareNeighborAdded {
                spec: persisted_spec,
                ack: Some(ack),
            },
        )
        .await?;
        Ok(Response::new(proto::AddNeighborResponse {}))
    }

    async fn execute_owned_neighbor_mutation<B>(
        &self,
        kind: RuntimeConfigOperationKind,
        operation_name: &'static str,
        mutation: OwnedNeighborMutation,
        persist_permit: Option<ConfigEventPermit>,
        build_event: B,
    ) -> Result<(), Status>
    where
        B: FnOnce(crate::peer_types::ConfigPersistAck) -> ConfigEvent + Send + 'static,
    {
        let peer_mgr_tx = self.peer_mgr_tx.clone();
        let config_mutation_gate = self.config_mutation_gate.clone();
        let actor_timeout = self.owned_actor_timeout;
        let settlement = self.settlement.clone();
        let daemon_gate = settlement.as_ref().map(|(_, gate)| gate.clone());
        let body = move |owned: Option<OwnedRuntimeConfigOperation>| async move {
            owned_neighbor_mutation_body(
                owned,
                daemon_gate,
                config_mutation_gate,
                operation_name,
                peer_mgr_tx,
                actor_timeout,
                mutation,
                persist_permit,
                build_event,
            )
            .await
        };
        let (context, attachment) = OwnedRuntimeConfigRequestContext::unary();
        let result = if let Some((watchdog, daemon_gate)) = settlement {
            watchdog
                .execute_owned(
                    kind,
                    self.runtime_config_lock.clone(),
                    daemon_gate,
                    context.response_attached(),
                    move |operation| body(Some(operation)),
                )
                .await
        } else {
            let coordinator = self.runtime_config_lock.clone();
            let join = tokio::spawn(async move {
                let _permit = coordinator.acquire().await?;
                match body(None).await {
                    OwnedRuntimeConfigOutcome::CleanNoEffect(result) => result,
                    OwnedRuntimeConfigOutcome::PublishedDurable(())
                    | OwnedRuntimeConfigOutcome::AcknowledgedAuthority(()) => Ok(()),
                    OwnedRuntimeConfigOutcome::Fenced { error, .. } => {
                        let _ = error;
                        std::future::pending().await
                    }
                }
            });
            join.await
                .map_err(|_| Status::internal("owned neighbor mutation task did not complete"))?
        };
        drop(attachment);
        result
    }

    #[cfg(test)]
    fn with_owned_actor_timeout(mut self, timeout: Duration) -> Self {
        self.owned_actor_timeout = timeout;
        self
    }
}

enum OwnedNeighborDispatch {
    NotAccepted(Status),
    Replied(OwnedNeighborMutationOutcome),
    AcceptedReplyLost(Status),
}

/// Only the send half is capped at the owner's pre-effect deadline: an
/// unaccepted command has no effect, while an accepted one may, so its reply
/// keeps `timeout` alone.
async fn dispatch_owned_neighbor_mutation(
    peer_mgr_tx: mpsc::Sender<PeerManagerCommand>,
    timeout: Duration,
    pre_effect_deadline: Option<tokio::time::Instant>,
    mutation: OwnedNeighborMutation,
) -> OwnedNeighborDispatch {
    let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
    let command = PeerManagerCommand::OwnedNeighborMutation {
        mutation,
        reply: reply_tx,
    };
    let send_deadline = tokio::time::Instant::now() + timeout;
    let send_deadline = pre_effect_deadline.map_or(send_deadline, |cap| cap.min(send_deadline));
    match tokio::time::timeout_at(send_deadline, peer_mgr_tx.send(command)).await {
        Err(_) => OwnedNeighborDispatch::NotAccepted(Status::unavailable(
            "peer manager mutation queue timed out before accepting command",
        )),
        Ok(Err(_)) => OwnedNeighborDispatch::NotAccepted(Status::unavailable(
            "peer manager unavailable before accepting command",
        )),
        Ok(Ok(())) => match tokio::time::timeout(timeout, reply_rx).await {
            Err(_) => OwnedNeighborDispatch::AcceptedReplyLost(Status::deadline_exceeded(
                "peer manager accepted owned neighbor mutation but reply timed out",
            )),
            Ok(Err(_)) => OwnedNeighborDispatch::AcceptedReplyLost(Status::internal(
                "peer manager accepted owned neighbor mutation but dropped its reply",
            )),
            Ok(Ok(outcome)) => OwnedNeighborDispatch::Replied(outcome),
        },
    }
}

#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "the closed owner body keeps persistence, mutation, publication and compensation under one retained owner"
)]
async fn owned_neighbor_mutation_body<B>(
    owned: Option<OwnedRuntimeConfigOperation>,
    daemon_gate: Option<DaemonGate>,
    config_mutation_gate: Option<ConfigMutationGateFn>,
    operation_name: &'static str,
    peer_mgr_tx: mpsc::Sender<PeerManagerCommand>,
    actor_timeout: Duration,
    mutation: OwnedNeighborMutation,
    persist_permit: Option<ConfigEventPermit>,
    build_event: B,
) -> OwnedRuntimeConfigOutcome<(), Status>
where
    B: FnOnce(crate::peer_types::ConfigPersistAck) -> ConfigEvent,
{
    let pre_effect_deadline = owned
        .as_ref()
        .map(OwnedRuntimeConfigOperation::pre_effect_deadline);
    if daemon_gate.is_some_and(|gate| gate.is_shutting_down()) {
        return OwnedRuntimeConfigOutcome::CleanNoEffect(Err(Status::unavailable(format!(
            "{operation_name} rejected: daemon is shutting down"
        ))));
    }
    if let Err(error) = check_config_mutation_gate(&config_mutation_gate, operation_name).await {
        return OwnedRuntimeConfigOutcome::CleanNoEffect(Err(error));
    }
    if let Some(operation) = &owned {
        operation.advance_phase(RuntimeConfigSettlementPhase::Mutating);
    }
    let staged = if let Some(permit) = persist_permit {
        match stage_runtime_config_event_typed(permit, pre_effect_deadline, build_event).await {
            Ok(staged) => Some(staged),
            Err(error) => {
                return OwnedRuntimeConfigOutcome::CleanNoEffect(Err(error.into_status()));
            }
        }
    } else {
        None
    };

    let receipt = match dispatch_configured_owner_publication(
        &peer_mgr_tx,
        actor_timeout,
        pre_effect_deadline,
        ConfiguredOwnerPublicationOperation::Begin,
    )
    .await
    .begin_result()
    {
        Ok(receipt) => receipt,
        Err((error, None)) => return OwnedRuntimeConfigOutcome::CleanNoEffect(Err(error)),
        Err((error, Some(reason))) => {
            return OwnedRuntimeConfigOutcome::Fenced { error, reason };
        }
    };
    let outcome = dispatch_owned_neighbor_mutation(
        peer_mgr_tx.clone(),
        actor_timeout,
        pre_effect_deadline,
        mutation,
    )
    .await;
    let outcome = match outcome {
        OwnedNeighborDispatch::NotAccepted(error) => {
            drop(staged);
            OwnedRuntimeConfigOutcome::CleanNoEffect(Err(error))
        }
        OwnedNeighborDispatch::AcceptedReplyLost(error) => OwnedRuntimeConfigOutcome::Fenced {
            error,
            reason: crate::runtime_config_settlement::RuntimeConfigFenceReason::AcknowledgementLost,
        },
        OwnedNeighborDispatch::Replied(OwnedNeighborMutationOutcome::RejectedNoEffect(error)) => {
            drop(staged);
            OwnedRuntimeConfigOutcome::CleanNoEffect(Err(owned_neighbor_error_status(error)))
        }
        OwnedNeighborDispatch::Replied(OwnedNeighborMutationOutcome::FullyCompensated(error)) => {
            drop(staged);
            OwnedRuntimeConfigOutcome::CleanNoEffect(Err(fully_compensated_status(
                &owned_neighbor_error_status(error),
            )))
        }
        OwnedNeighborDispatch::Replied(OwnedNeighborMutationOutcome::CompensationAmbiguous(
            error,
        )) => OwnedRuntimeConfigOutcome::Fenced {
            error: owned_neighbor_error_status(error),
            reason: crate::runtime_config_settlement::RuntimeConfigFenceReason::KnownDivergence,
        },
        OwnedNeighborDispatch::Replied(OwnedNeighborMutationOutcome::Success) => {
            if let Some(staged) = staged {
                if let Some(operation) = &owned {
                    operation.advance_phase(RuntimeConfigSettlementPhase::SettlingRollback);
                }
                if let Err(error) = staged.commit_typed().await {
                    return OwnedRuntimeConfigOutcome::Fenced {
                        reason: error.fence_reason(),
                        error: error.into_status(),
                    };
                }
            }
            OwnedRuntimeConfigOutcome::PublishedDurable(())
        }
    };
    let publication = match &outcome {
        OwnedRuntimeConfigOutcome::CleanNoEffect(_) => {
            ConfiguredOwnerPublicationOperation::Discard(receipt)
        }
        OwnedRuntimeConfigOutcome::PublishedDurable(()) => {
            ConfiguredOwnerPublicationOperation::Publish(receipt)
        }
        _ => return outcome,
    };
    // Begin has been admitted. Finishing or discarding that stage is owned
    // settlement, never another pre-effect wait or a speculative rollback.
    match dispatch_configured_owner_publication(&peer_mgr_tx, actor_timeout, None, publication)
        .await
        .settlement_result()
    {
        Ok(_) => outcome,
        Err((error, reason)) => OwnedRuntimeConfigOutcome::Fenced { error, reason },
    }
}

async fn query_neighbor_rib_snapshots(
    rib_tx: &mpsc::Sender<RibUpdate>,
    summary_tx: Option<&mpsc::Sender<RibSummaryQuery>>,
    peers: Vec<PeerId>,
    comparison: Option<(PeerId, PeerId)>,
    include_retained: RetainedRows,
) -> Result<NeighborRibSnapshotResponse, Status> {
    tokio::time::timeout(
        RIB_SNAPSHOT_TIMEOUT,
        rib_summary_read(rib_tx, summary_tx, |reply| {
            RibSummaryQuery::NeighborRibSnapshots {
                peers,
                comparison,
                include_retained,
                reply,
            }
        }),
    )
    .await
    .map_err(|_| Status::deadline_exceeded("RIB snapshot query timed out"))?
}

fn missing_summary(error: Status) -> Result<proto::NeighborRibStatus, Status> {
    match error.code() {
        tonic::Code::DeadlineExceeded => Ok(proto::NeighborRibStatus::Timeout),
        tonic::Code::Unavailable => Ok(proto::NeighborRibStatus::Unavailable),
        _ => Err(error),
    }
}

fn apply_rib_snapshot(state: &mut proto::NeighborState, snapshot: &NeighborRibSnapshot) {
    state.rib_status = proto::NeighborRibStatus::Available.into();
    state.prefixes_sent = Some(u64::try_from(snapshot.advertised_count).unwrap_or(u64::MAX));
    let mut families = snapshot.advertised_families.clone();
    families.sort_unstable_by_key(|((afi, safi), _)| (*afi as u16, *safi as u8));
    state.prefixes_sent_by_family = families
        .into_iter()
        .map(|((afi, safi), count)| proto::FamilyRouteCount {
            family: family_to_string(afi, safi),
            count,
        })
        .collect();
    state.rtc_memberships_received = snapshot
        .outbound
        .rtc_memberships
        .map(|count| u64::try_from(count).unwrap_or(u64::MAX));
    state
        .update_group
        .clone_from(&snapshot.outbound.update_group);
    state.effective_distribution_mode =
        effective_distribution_mode_to_proto(snapshot.outbound.effective_distribution_mode).into();
    state.selection_deferral = selection_deferral_to_proto(&snapshot.outbound.selection_deferral);
    state.outbound_prefix_limits =
        outbound_prefix_limits_to_proto(&snapshot.outbound.outbound_prefix_limits);
    state.gr_retention = snapshot
        .gr_retention
        .iter()
        .map(|row| proto::GracefulRestartRetentionState {
            family: family_to_string(row.afi, row.safi),
            phase: row.phase.as_str().to_string(),
            remaining_seconds: row.remaining_secs,
            stale_routes: Some(row.stale_routes),
        })
        .collect();
    state.gr_retention_available = Some(true);
    let resync = &snapshot.outbound_resync;
    state.outbound_resync_pending = Some(resync.pending);
    state.outbound_dirty_seconds = resync.dirty_secs;
    state.update_group_recovery_fallback = resync.recovery_fallback.unwrap_or_default().to_string();
    state.prefixes_sent_pending = Some(resync.advertised_count_pending);
}

/// Move a listed neighbor's kept routes from `retained` to its own row in
/// `rows`. A dynamic neighbor that has reconnected but not sent its OPEN is
/// listed without a RIB identity. `infos` is sorted by address and interface.
/// Keys resolve through the reply's captured peer table.
fn fold_retained_into_listed(
    infos: &[PeerInfo],
    rows: &mut [NeighborRibSnapshot],
    retained: &mut Vec<NeighborRibSnapshot>,
    peer_scope: &PeerScope,
) {
    retained.retain(|snapshot| {
        let endpoint = peer_scope.endpoint(snapshot.peer);
        let key = (
            peer_scope.addr(snapshot.peer),
            endpoint
                .as_ref()
                .and_then(|endpoint| endpoint.interface.as_deref()),
        );
        let listed =
            infos.binary_search_by(|info| (info.address, info.interface.as_deref()).cmp(&key));
        if let Ok(index) = listed
            && rows[index].peer == PeerId::UNASSIGNED
        {
            rows[index] = snapshot.clone();
        }
        listed.is_err()
    });
}

/// A row for an address with no neighbor-inventory entry whose GR/LLGR stale
/// routes the RIB still retains (a dynamic neighbor whose session went idle).
/// Only the address, the ASN the RIB last recorded, and the RIB-owned fields
/// are known; everything else stays at its default. The address and interface
/// resolve through the reply's captured peer table.
fn retention_only_neighbor(
    snapshot: &NeighborRibSnapshot,
    peer_scope: &PeerScope,
) -> proto::NeighborState {
    let endpoint = peer_scope.endpoint(snapshot.peer);
    let mut state = proto::NeighborState {
        config: Some(proto::NeighborConfig {
            address: peer_scope.display(snapshot.peer),
            interface: endpoint
                .and_then(|endpoint| endpoint.interface)
                .map(|interface| interface.to_string())
                .unwrap_or_default(),
            remote_asn: snapshot.remote_asn.unwrap_or(0),
            ..Default::default()
        }),
        state: proto::SessionState::Idle as i32,
        retention_only: Some(true),
        ..Default::default()
    };
    apply_rib_snapshot(&mut state, snapshot);
    state
}

fn update_group_comparison_to_proto(
    comparison: &UpdateGroupPeerComparison,
) -> proto::UpdateGroupComparison {
    let verdict = match comparison.verdict {
        UpdateGroupComparisonVerdict::Unknown => proto::UpdateGroupComparisonVerdict::Unknown,
        UpdateGroupComparisonVerdict::Private => proto::UpdateGroupComparisonVerdict::Private,
        UpdateGroupComparisonVerdict::Shared => proto::UpdateGroupComparisonVerdict::Shared,
        UpdateGroupComparisonVerdict::Separate => proto::UpdateGroupComparisonVerdict::Separate,
    };
    let membership = |value| match value {
        UpdateGroupComparisonMembership::Unknown => proto::UpdateGroupComparisonMembership::Unknown,
        UpdateGroupComparisonMembership::Grouped => proto::UpdateGroupComparisonMembership::Grouped,
        UpdateGroupComparisonMembership::PolicyPeerContext => {
            proto::UpdateGroupComparisonMembership::PolicyPeerContext
        }
        UpdateGroupComparisonMembership::AddPathSend => {
            proto::UpdateGroupComparisonMembership::AddPathSend
        }
        UpdateGroupComparisonMembership::PerClientBest => {
            proto::UpdateGroupComparisonMembership::PerClientBest
        }
        UpdateGroupComparisonMembership::OrrVantage => {
            proto::UpdateGroupComparisonMembership::OrrVantage
        }
        UpdateGroupComparisonMembership::OrfInstalled => {
            proto::UpdateGroupComparisonMembership::OrfInstalled
        }
        UpdateGroupComparisonMembership::SoleNeighbor => {
            proto::UpdateGroupComparisonMembership::SoleNeighbor
        }
        UpdateGroupComparisonMembership::SlowPeer => {
            proto::UpdateGroupComparisonMembership::SlowPeer
        }
        UpdateGroupComparisonMembership::ConditionalAdvertisement => {
            proto::UpdateGroupComparisonMembership::ConditionalAdvertisement
        }
    };
    let differences = comparison
        .differences
        .iter()
        .map(|difference| match difference {
            UpdateGroupComparisonDifference::ExportPolicy => {
                proto::UpdateGroupComparisonDifference::ExportPolicy
            }
            UpdateGroupComparisonDifference::SessionKind => {
                proto::UpdateGroupComparisonDifference::SessionKind
            }
            UpdateGroupComparisonDifference::RouteReflectorClient => {
                proto::UpdateGroupComparisonDifference::RouteReflectorClient
            }
            UpdateGroupComparisonDifference::LocalRole => {
                proto::UpdateGroupComparisonDifference::LocalRole
            }
            UpdateGroupComparisonDifference::Rfc1997Mode => {
                proto::UpdateGroupComparisonDifference::Rfc1997Mode
            }
            UpdateGroupComparisonDifference::NegotiatedFamilies => {
                proto::UpdateGroupComparisonDifference::NegotiatedFamilies
            }
            UpdateGroupComparisonDifference::PerClientBest => {
                proto::UpdateGroupComparisonDifference::PerClientBest
            }
            UpdateGroupComparisonDifference::LlgrFamilies => {
                proto::UpdateGroupComparisonDifference::LlgrFamilies
            }
        })
        .map(Into::into)
        .collect();
    proto::UpdateGroupComparison {
        verdict: verdict.into(),
        primary_membership: membership(comparison.primary_membership).into(),
        comparison_membership: membership(comparison.comparison_membership).into(),
        differences,
    }
}

fn dynamic_range_error_status(error: DynamicRangeError) -> Status {
    match error {
        DynamicRangeError::AlreadyExists(message) => Status::already_exists(message),
        DynamicRangeError::NotFound(message) => Status::not_found(message),
        DynamicRangeError::Invalid(message) => Status::invalid_argument(message),
        DynamicRangeError::Precondition(message) | DynamicRangeError::RestartRequired(message) => {
            Status::failed_precondition(message)
        }
    }
}

fn owned_neighbor_error_status(error: OwnedNeighborMutationError) -> Status {
    match error {
        OwnedNeighborMutationError::Peer(error) => peer_lifecycle_error_status(error),
        OwnedNeighborMutationError::Dynamic(error) => dynamic_range_error_status(error),
    }
}

pub(crate) fn peer_lifecycle_error_status(error: PeerLifecycleError) -> Status {
    match error {
        PeerLifecycleError::AlreadyExists(peer) => {
            Status::already_exists(format!("peer {peer} already exists"))
        }
        PeerLifecycleError::NotFound(peer) => Status::not_found(format!("peer {peer} not found")),
        PeerLifecycleError::Invalid(message) => Status::invalid_argument(message),
        PeerLifecycleError::RestartRequired(message)
        | PeerLifecycleError::Precondition(message) => Status::failed_precondition(message),
        PeerLifecycleError::Unavailable(message) => Status::unavailable(message),
        PeerLifecycleError::DeadlineExceeded(message) => Status::deadline_exceeded(message),
        error @ PeerLifecycleError::InterfaceOnlyExists(_) => {
            Status::already_exists(error.to_string())
        }
        error @ PeerLifecycleError::InterfaceOnlyNotFound(_) => {
            Status::not_found(error.to_string())
        }
        PeerLifecycleError::Internal(message) => Status::internal(message),
    }
}

/// Pre-encode an operator-supplied RFC 9003 shutdown communication; an empty
/// string means no communication at all.
fn shutdown_communication(reason: &str) -> Option<bytes::Bytes> {
    (!reason.is_empty()).then(|| rustbgpd_wire::notification::encode_shutdown_communication(reason))
}

fn outbound_refresh_error_status(error: OutboundRefreshError) -> Status {
    match error {
        OutboundRefreshError::PeerNotFound(peer) => {
            Status::not_found(format!("peer {peer} not found"))
        }
        OutboundRefreshError::PeerUnavailable(peer) => {
            Status::failed_precondition(format!("peer {peer} has no active outbound session"))
        }
        OutboundRefreshError::ReplayUnsupported(message) => Status::failed_precondition(message),
        OutboundRefreshError::Unavailable(message) => Status::unavailable(message),
        OutboundRefreshError::Internal(message) => Status::internal(message),
    }
}

pub(crate) fn family_to_string(afi: Afi, safi: Safi) -> String {
    family_label(afi, safi).map_or_else(
        || format!("afi_{}_safi_{}", afi as u16, safi as u8),
        str::to_string,
    )
}

pub(crate) fn parse_remove_private_as_proto(mode: &str) -> Result<RemovePrivateAs, Status> {
    match mode {
        "" => Ok(RemovePrivateAs::Disabled),
        "remove" => Ok(RemovePrivateAs::Remove),
        "all" => Ok(RemovePrivateAs::All),
        "replace" => Ok(RemovePrivateAs::Replace),
        other => Err(Status::invalid_argument(format!(
            "unknown remove_private_as mode {other:?}, expected \"remove\", \"all\", \"replace\", or empty string"
        ))),
    }
}

fn remove_private_as_to_string(mode: RemovePrivateAs) -> String {
    match mode {
        RemovePrivateAs::Disabled => String::new(),
        RemovePrivateAs::Remove => "remove".to_string(),
        RemovePrivateAs::All => "all".to_string(),
        RemovePrivateAs::Replace => "replace".to_string(),
    }
}

fn bgp_role_to_string(role: Option<BgpRole>) -> String {
    match role {
        Some(BgpRole::Provider) => "provider".to_string(),
        Some(BgpRole::RouteServer) => "route_server".to_string(),
        Some(BgpRole::RouteServerClient) => "route_server_client".to_string(),
        Some(BgpRole::Customer) => "customer".to_string(),
        Some(BgpRole::Peer) => "peer".to_string(),
        // Non-exhaustive registry enum: label future roles honestly.
        Some(_) => "unrecognized".to_string(),
        None => String::new(),
    }
}

fn parse_bgp_role_proto(role: &str) -> Result<Option<BgpRole>, Status> {
    let role = role.trim();
    if role.is_empty() {
        return Ok(None);
    }
    match role {
        "provider" => Ok(Some(BgpRole::Provider)),
        // `rs` and `rs-client` are input aliases, as in config.
        "route_server" | "rs" => Ok(Some(BgpRole::RouteServer)),
        "route_server_client" | "rs-client" => Ok(Some(BgpRole::RouteServerClient)),
        "customer" => Ok(Some(BgpRole::Customer)),
        "peer" => Ok(Some(BgpRole::Peer)),
        other => Err(Status::invalid_argument(format!(
            "unknown BGP role {other:?}, expected provider, route_server, route_server_client, customer, or peer"
        ))),
    }
}

const CREATE_OVERRIDE_PATHS: [&str; 10] = [
    "families",
    "required_families",
    "route_server_client",
    "per_client_best",
    "strict_role",
    "discard_path_attributes",
    "add_path_receive",
    "add_path_send",
    "add_path_send_max",
    "paths_limit_receive_max",
];
const CREATE_ADD_PATH_PATHS: [&str; 4] = [
    "add_path_receive",
    "add_path_send",
    "add_path_send_max",
    "paths_limit_receive_max",
];

#[expect(
    clippy::too_many_lines,
    reason = "the closed mask parser keeps all presence checks in one auditable gate"
)]
pub(crate) fn parse_presence_aware_create(
    intent: proto::NeighborCreateIntent,
) -> Result<Box<PresenceAwareNeighborCreate>, Status> {
    let config = intent
        .config
        .ok_or_else(|| Status::invalid_argument("intent.config is required"))?;
    if config.vrf.is_some() {
        return Err(Status::invalid_argument(
            "a neighbor in a VRF is added in the configuration file, not with AddNeighbor",
        ));
    }
    let mask = intent
        .override_mask
        .ok_or_else(|| Status::invalid_argument("intent.override_mask is required"))?;
    let mut selected = BTreeSet::new();
    for path in &mask.paths {
        if path == "*" || path.contains('.') {
            return Err(Status::invalid_argument(format!(
                "override_mask path {path:?} must be a top-level field"
            )));
        }
        if !CREATE_OVERRIDE_PATHS.contains(&path.as_str()) {
            return Err(Status::invalid_argument(format!(
                "override_mask path {path:?} is not supported"
            )));
        }
        if !selected.insert(path.as_str()) {
            return Err(Status::invalid_argument(format!(
                "override_mask path {path:?} appears more than once"
            )));
        }
    }

    let contradictory = [
        ("families", !config.families.is_empty()),
        ("required_families", !config.required_families.is_empty()),
        ("route_server_client", config.route_server_client),
        ("per_client_best", config.per_client_best),
        ("strict_role", config.strict_role),
        (
            "discard_path_attributes",
            !config.discard_path_attributes.is_empty(),
        ),
        ("add_path_receive", config.add_path_receive),
        ("add_path_send", config.add_path_send),
        ("add_path_send_max", config.add_path_send_max != 0),
        (
            "paths_limit_receive_max",
            config.paths_limit_receive_max != 0,
        ),
    ];
    for (path, non_default) in contradictory {
        if non_default && !selected.contains(path) {
            return Err(Status::invalid_argument(format!(
                "{path} has a value but is absent from override_mask"
            )));
        }
    }
    let add_path_count = CREATE_ADD_PATH_PATHS
        .iter()
        .filter(|path| selected.contains(**path))
        .count();
    if add_path_count != 0 && add_path_count != CREATE_ADD_PATH_PATHS.len() {
        return Err(Status::invalid_argument(
            "Add-Path override requires all four Add-Path mask paths",
        ));
    }
    if selected.contains("families") && config.families.is_empty() {
        return Err(Status::invalid_argument(
            "masked families must contain at least one family",
        ));
    }
    if selected.contains("required_families") && config.required_families.is_empty() {
        return Err(Status::invalid_argument(
            "masked required_families must contain at least one family",
        ));
    }

    // Trimmed as the delete and membership selectors trim it, so all three
    // name the same neighbor.
    let interface = Some(config.interface.trim().to_owned()).filter(|name| !name.is_empty());
    // ADR-0142: an empty address with an interface is an interface-only
    // neighbor; discovery learns its address.
    let address: Option<IpAddr> = if config.address.is_empty() && interface.is_some() {
        None
    } else {
        Some(
            config
                .address
                .parse()
                .map_err(|error| Status::invalid_argument(format!("invalid address: {error}")))?,
        )
    };
    let remote_asn_mode = remote_asn_mode_from_proto(config.remote_asn_mode)?;
    match (remote_asn_mode, config.remote_asn) {
        (RemoteAsnMode::Numeric, 0) => {
            return Err(Status::invalid_argument("remote_asn must be > 0"));
        }
        (RemoteAsnMode::External | RemoteAsnMode::Internal, asn) if asn != 0 => {
            return Err(Status::invalid_argument(format!(
                "remote_asn must be 0 with remote_asn_mode {}, got {asn}",
                remote_asn_mode_name(remote_asn_mode)
            )));
        }
        _ => {}
    }
    match (address.map(is_ipv6_link_local), interface.as_ref()) {
        (Some(true), None) => {
            return Err(Status::invalid_argument(
                "interface is required for IPv6 link-local neighbors",
            ));
        }
        (Some(false), Some(_)) => {
            return Err(Status::invalid_argument(
                "interface is only valid for IPv6 link-local neighbors, or with an empty \
                 address for an interface-only neighbor",
            ));
        }
        _ => {}
    }
    let local_address = config
        .local_address
        .as_deref()
        .map(|raw| {
            raw.parse::<IpAddr>().map_err(|error| {
                Status::invalid_argument(format!("invalid local_address {raw:?}: {error}"))
            })
        })
        .transpose()?;
    let local_asn = match config.local_asn {
        Some(0) => {
            return Err(Status::invalid_argument("local_asn must be greater than 0"));
        }
        other => other,
    };
    let local_asn_mode = config
        .local_asn_mode
        .as_deref()
        .map(|raw| {
            rustbgpd_fsm::LocalAsnMode::parse_str(raw)
                .map(|mode| mode.as_str().to_string())
                .ok_or_else(|| {
                    Status::invalid_argument(format!(
                        "invalid local_asn_mode {raw:?}; expected \"replace\", \"keep-global\", or \"prepend-both\""
                    ))
                })
        })
        .transpose()?;
    let session_options = session_options_from_proto(
        config.allow_own_as,
        config.as_override,
        config.remote_port,
        config.passive,
        config.connect_retry_time,
    )?;
    if config.hold_time > 0 && config.hold_time < 3 {
        return Err(Status::invalid_argument("hold_time must be 0 or >= 3"));
    }
    let hold_time = (config.hold_time > 0)
        .then(|| u16::try_from(config.hold_time))
        .transpose()
        .map_err(|_| Status::invalid_argument("hold_time exceeds u16 range"))?;
    let min_hold_time = config
        .min_hold_time
        .map(u16::try_from)
        .transpose()
        .map_err(|_| Status::invalid_argument("min_hold_time exceeds u16 range"))?;
    if min_hold_time.is_some_and(|minimum| minimum < 3) {
        return Err(Status::invalid_argument(
            "min_hold_time must be between 3 and 65535",
        ));
    }
    if config.max_prefix_restart_seconds == Some(0) {
        return Err(Status::invalid_argument(
            "max_prefix_restart_seconds must be greater than zero when set",
        ));
    }
    let remove_private_as = if config.remove_private_as.is_empty() {
        None
    } else {
        parse_remove_private_as_proto(&config.remove_private_as)?;
        Some(config.remove_private_as)
    };
    let local_role = parse_bgp_role_proto(&config.role)?;
    let families = selected
        .contains("families")
        .then(|| parse_families_proto(&config.families))
        .transpose()?;
    let required_families = selected
        .contains("required_families")
        .then(|| parse_families_proto(&config.required_families))
        .transpose()?;
    let add_path = if add_path_count == 0 {
        None
    } else {
        Some(NeighborCreateAddPath {
            receive: config.add_path_receive,
            send: config.add_path_send,
            send_max: (config.add_path_send_max > 0).then_some(config.add_path_send_max),
            receive_max: (config.paths_limit_receive_max > 0)
                .then(|| u16::try_from(config.paths_limit_receive_max))
                .transpose()
                .map_err(|_| {
                    Status::invalid_argument("paths_limit_receive_max must be <= 65535")
                })?,
        })
    };
    let discard_path_attributes = selected
        .contains("discard_path_attributes")
        .then(|| {
            config
                .discard_path_attributes
                .iter()
                .copied()
                .map(|code| {
                    u8::try_from(code).map_err(|_| {
                        Status::invalid_argument("discard_path_attributes values must be <= 255")
                    })
                })
                .collect::<Result<BTreeSet<_>, _>>()
                .map(|codes| codes.into_iter().collect())
        })
        .transpose()?;

    Ok(Box::new(PresenceAwareNeighborCreate {
        address,
        interface,
        remote_asn: config.remote_asn,
        remote_asn_mode,
        description: (!config.description.trim().is_empty()).then_some(config.description),
        peer_group: (!config.peer_group.trim().is_empty()).then_some(config.peer_group),
        local_address,
        local_asn,
        local_asn_mode,
        session_options,
        hold_time,
        min_hold_time,
        send_hold_time: config.send_hold_time,
        max_prefixes: config.max_prefixes.filter(|&limit| limit != 0),
        max_prefix_restart_seconds: config.max_prefix_restart_seconds,
        remove_private_as,
        discard_path_attributes,
        local_role,
        families,
        required_families,
        route_server_client: selected
            .contains("route_server_client")
            .then_some(config.route_server_client),
        per_client_best: selected
            .contains("per_client_best")
            .then_some(config.per_client_best),
        strict_role: selected
            .contains("strict_role")
            .then_some(config.strict_role),
        add_path,
    }))
}

fn u16_within(
    field: &str,
    value: Option<u32>,
    range: std::ops::RangeInclusive<u16>,
) -> Result<Option<u16>, Status> {
    let Some(value) = value else { return Ok(None) };
    match u16::try_from(value) {
        Ok(value) if range.contains(&value) => Ok(Some(value)),
        _ => Err(Status::invalid_argument(format!(
            "{field} must be between {} and {}",
            range.start(),
            range.end()
        ))),
    }
}

/// Session options of a neighbor or peer-group request. The config layer
/// checks the values; only ones its types cannot hold are refused here.
pub(crate) fn session_options_from_proto(
    allow_own_as: Option<u32>,
    as_override: Option<bool>,
    remote_port: Option<u32>,
    passive: Option<bool>,
    connect_retry_time: Option<u32>,
) -> Result<rustbgpd_transport::SessionOptions, Status> {
    Ok(rustbgpd_transport::SessionOptions {
        allow_own_as: allow_own_as
            .map(u8::try_from)
            .transpose()
            .map_err(|_| Status::invalid_argument("allow_own_as must be between 0 and 10"))?,
        as_override,
        remote_port: u16_within("remote_port", remote_port, 1..=65535)?,
        passive,
        connect_retry_time: u16_within("connect_retry_time", connect_retry_time, 1..=300)?,
    })
}

/// `remote_asn_mode` on a create request: UNSPECIFIED is NUMERIC, and an
/// unknown value is refused.
fn remote_asn_mode_from_proto(value: i32) -> Result<RemoteAsnMode, Status> {
    match proto::RemoteAsnMode::try_from(value) {
        Ok(proto::RemoteAsnMode::Unspecified | proto::RemoteAsnMode::Numeric) => {
            Ok(RemoteAsnMode::Numeric)
        }
        Ok(proto::RemoteAsnMode::External) => Ok(RemoteAsnMode::External),
        Ok(proto::RemoteAsnMode::Internal) => Ok(RemoteAsnMode::Internal),
        Err(_) => Err(Status::invalid_argument(format!(
            "unknown remote_asn_mode {value}"
        ))),
    }
}

fn remote_asn_mode_to_proto(mode: RemoteAsnMode) -> proto::RemoteAsnMode {
    match mode {
        RemoteAsnMode::Numeric => proto::RemoteAsnMode::Numeric,
        RemoteAsnMode::External => proto::RemoteAsnMode::External,
        RemoteAsnMode::Internal => proto::RemoteAsnMode::Internal,
    }
}

fn remote_asn_mode_name(mode: RemoteAsnMode) -> &'static str {
    match mode {
        RemoteAsnMode::Numeric => "NUMERIC",
        RemoteAsnMode::External => "EXTERNAL",
        RemoteAsnMode::Internal => "INTERNAL",
    }
}

fn discovery_state_to_proto(state: NeighborDiscoveryState) -> proto::NeighborDiscoveryState {
    match state {
        NeighborDiscoveryState::InterfaceMissing => proto::NeighborDiscoveryState::InterfaceMissing,
        NeighborDiscoveryState::LinkDown => proto::NeighborDiscoveryState::LinkDown,
        NeighborDiscoveryState::AwaitingDiscovery => {
            proto::NeighborDiscoveryState::AwaitingDiscovery
        }
        NeighborDiscoveryState::Bound => proto::NeighborDiscoveryState::Bound,
    }
}

/// A disabled peer reports its owner; a disabled row without one (never
/// built by the peer manager) reads as an operator disable.
fn admin_state_to_proto(info: &PeerInfo) -> proto::NeighborAdminState {
    if info.enabled {
        return proto::NeighborAdminState::Enabled;
    }
    match info.admin_down_reason.unwrap_or(AdminDownReason::Operator) {
        AdminDownReason::Operator => proto::NeighborAdminState::OperatorDisabled,
        AdminDownReason::ConfigAdminDown => proto::NeighborAdminState::ConfigAdminDown,
        AdminDownReason::MaxPrefixLatched => proto::NeighborAdminState::MaxPrefixLatched,
        AdminDownReason::SessionCrashLatched => proto::NeighborAdminState::SessionCrashLatched,
    }
}

#[expect(
    clippy::too_many_lines,
    clippy::items_after_statements,
    reason = "neighbor conversion keeps config, session state, and family-local capability visibility in one audit-friendly mapping"
)]
fn peer_info_to_proto(info: &PeerInfo) -> proto::NeighborState {
    let families = info
        .families
        .iter()
        .map(|(afi, safi)| family_to_string(*afi, *safi))
        .collect();

    let config = proto::NeighborConfig {
        // An interface-only neighbor is identified by its interface; its
        // learned address is reported in learned_peer_address.
        address: if info.interface_only.is_some() {
            String::new()
        } else {
            info.address.to_string()
        },
        interface: info.interface.clone().unwrap_or_default(),
        vrf: info.vrf.as_deref().map(str::to_owned),
        // The configured intent round-trips: a non-numeric mode reports 0,
        // never the resolved or negotiated number.
        remote_asn: match info.remote_asn_mode {
            RemoteAsnMode::Numeric => info.remote_asn,
            RemoteAsnMode::External | RemoteAsnMode::Internal => 0,
        },
        remote_asn_mode: remote_asn_mode_to_proto(info.remote_asn_mode).into(),
        local_address: info.local_address.map(|addr| addr.to_string()),
        local_asn: info.local_asn,
        local_asn_mode: info.local_asn_mode.map(|mode| mode.as_str().to_string()),
        allow_own_as: info.session_options.allow_own_as.map(u32::from),
        as_override: info.session_options.as_override,
        remote_port: info.session_options.remote_port.map(u32::from),
        passive: info.session_options.passive,
        connect_retry_time: info.session_options.connect_retry_time.map(u32::from),
        description: info.description.clone(),
        hold_time: info.hold_time.map_or(0, u32::from),
        min_hold_time: info.min_hold_time.map(u32::from),
        // Effective value (configured or the RFC 9687 §6 derived
        // default); 0 = disabled.
        send_hold_time: Some(info.send_hold_time),
        max_prefixes: info.max_prefixes,
        max_prefix_restart_seconds: info.max_prefix_restart_seconds,
        families,
        required_families: info
            .required_families
            .iter()
            .map(|(afi, safi)| family_to_string(*afi, *safi))
            .collect(),
        remove_private_as: remove_private_as_to_string(info.remove_private_as),
        discard_path_attributes: info
            .discard_path_attributes
            .iter()
            .copied()
            .map(u32::from)
            .collect(),
        peer_group: info.peer_group.clone().unwrap_or_default(),
        route_server_client: info.route_server_client,
        per_client_best: info.per_client_best,
        role: bgp_role_to_string(info.local_role),
        strict_role: info.strict_role,
        add_path_receive: info.add_path_receive,
        add_path_send: info.add_path_send,
        add_path_send_max: info.add_path_send_max,
        paths_limit_receive_max: u32::from(info.paths_limit_receive_max),
    };

    let paths_limits = paths_limit_state_to_proto(info);

    fn paths_limit_state_to_proto(info: &PeerInfo) -> Vec<proto::PathsLimitState> {
        let mut paths_limit_families = info.families.clone();
        for family in info
            .peer_paths_limits
            .iter()
            .map(|(family, _)| family)
            .chain(
                info.effective_add_path_send_limits
                    .iter()
                    .map(|(family, _)| family),
            )
        {
            if !paths_limit_families.contains(family) {
                paths_limit_families.push(*family);
            }
        }
        paths_limit_families.sort_by_key(|(afi, safi)| (*afi as u16, *safi as u8));
        paths_limit_families
            .iter()
            .filter_map(|family| {
                let locally_configured = info.families.contains(family);
                let received = info
                    .peer_paths_limits
                    .iter()
                    .find_map(|(candidate, value)| {
                        (candidate == family).then_some(u32::from(*value))
                    })
                    .unwrap_or(0);
                let effective = info
                    .effective_add_path_send_limits
                    .iter()
                    .find_map(|(candidate, value)| (candidate == family).then_some(*value));
                let effective_send_limit =
                    effective.map(|value| if value == u32::MAX { 0 } else { value });
                let configured_receive_max = if locally_configured {
                    u32::from(info.paths_limit_receive_max)
                } else {
                    0
                };
                let advertised = if locally_configured
                    && info.add_path_receive
                    && matches!(
                        family.1,
                        Safi::Unicast | Safi::MplsVpn | Safi::LabeledUnicast
                    ) {
                    u32::from(info.paths_limit_receive_max)
                } else {
                    0
                };
                (advertised != 0 || received != 0 || effective.is_some()).then(|| {
                    proto::PathsLimitState {
                        family: family_to_string(family.0, family.1),
                        configured_receive_max,
                        advertised_receive_max: advertised,
                        received_receive_max: received,
                        effective_send_limit,
                    }
                })
            })
            .collect()
    }

    let state = match info.state {
        rustbgpd_fsm::SessionState::Idle => proto::SessionState::Idle,
        rustbgpd_fsm::SessionState::Connect => proto::SessionState::Connect,
        rustbgpd_fsm::SessionState::Active => proto::SessionState::Active,
        rustbgpd_fsm::SessionState::OpenSent => proto::SessionState::OpenSent,
        rustbgpd_fsm::SessionState::OpenConfirm => proto::SessionState::OpenConfirm,
        rustbgpd_fsm::SessionState::Established => proto::SessionState::Established,
    };

    let negotiated_session =
        info.negotiated_session
            .as_ref()
            .map(|negotiated| proto::NegotiatedSessionState {
                remote_asn: info.negotiated_remote_asn,
                ipv6_unicast_withheld: Some(negotiated.ipv6_unicast_withheld),
                local_address: negotiated.local_address.map(|address| address.to_string()),
                hold_time_seconds: Some(u32::from(negotiated.hold_time)),
                keepalive_interval_seconds: Some(u32::from(negotiated.keepalive_interval)),
                remote_router_id: Some(negotiated.remote_router_id.to_string()),
                four_octet_as: Some(negotiated.four_octet_as),
                families: negotiated
                    .families
                    .iter()
                    .map(|(afi, safi)| family_to_string(*afi, *safi))
                    .collect(),
                graceful_restart: negotiated.graceful_restart.as_ref().map(|gr| {
                    proto::NegotiatedGracefulRestartState {
                        peer_families: gr
                            .peer_families
                            .iter()
                            .map(|(afi, safi)| family_to_string(*afi, *safi))
                            .collect(),
                        peer_restart_time_seconds: Some(u32::from(gr.peer_restart_time)),
                        effective_retention_time_seconds: gr
                            .effective_retention_time
                            .map(u32::from),
                    }
                }),
                peer_route_refresh: Some(negotiated.peer_route_refresh),
                peer_enhanced_route_refresh: Some(negotiated.peer_enhanced_route_refresh),
                peer_extended_message: Some(negotiated.peer_extended_message),
                outbound_max_message_bytes: Some(u32::from(negotiated.outbound_max_message_bytes)),
                notification_graceful_restart: Some(negotiated.notification_graceful_restart),
            });

    let tcp_ao_health = if info.authentication != "tcp_ao" {
        proto::TcpAoHealth::NotApplicable
    } else if let Some(ao) = info.tcp_ao_info.as_ref() {
        if !ao.has_current_key
            || !ao.has_rnext_key
            || ao.pkt_bad > 0
            || ao.pkt_key_not_found > 0
            || ao.pkt_ao_required > 0
            || ao.pkt_dropped_icmp > 0
            || ao.keys.is_empty()
            || ao
                .keys
                .iter()
                .any(|key| key.pkt_bad > 0 || key.deprecated && (key.is_current || key.is_rnext))
            || !ao
                .keys
                .iter()
                .any(|key| key.is_current && key.send_id == ao.current_key)
            || !ao
                .keys
                .iter()
                .any(|key| key.is_rnext && key.recv_id == ao.rnext_key)
        {
            proto::TcpAoHealth::Degraded
        } else {
            proto::TcpAoHealth::Healthy
        }
    } else {
        proto::TcpAoHealth::Unavailable
    };

    let (learned_peer_address, discovery_state) = info.interface_only.as_ref().map_or(
        (String::new(), proto::NeighborDiscoveryState::Unspecified),
        |row| {
            (
                row.learned_address
                    .map(|address| address.to_string())
                    .unwrap_or_default(),
                discovery_state_to_proto(row.discovery),
            )
        },
    );

    proto::NeighborState {
        learned_peer_address,
        discovery_state: discovery_state.into(),
        config: Some(config),
        state: state.into(),
        uptime_seconds: info.uptime_secs,
        reconnect_in_seconds: Some(info.reconnect_in_secs),
        prefixes_received: info.prefix_count as u64,
        rejected_routes_retained: info.rejected_routes_retained.map(|count| count as u64),
        prefixes_sent: None,
        rib_status: proto::NeighborRibStatus::Unbound.into(),
        updates_received: info.updates_received,
        updates_sent: info.updates_sent,
        notifications_received: info.notifications_received,
        notifications_sent: info.notifications_sent,
        messages_received: info.messages_received,
        messages_sent: info.messages_sent,
        route_reflector_client: info.route_reflector_client,
        paths_limits,
        flap_count: info.flap_count,
        last_error: info.last_error.clone(),
        last_error_unix_ms: info.last_error_unix_ms,
        is_dynamic: info.is_dynamic,
        accepted_dynamic_range: info.accepted_dynamic_range.as_ref().map(|range| {
            proto::AcceptedDynamicNeighborRange {
                prefix: format!("{}/{}", range.addr, range.prefix_len),
                peer_group: range.peer_group.clone(),
            }
        }),
        stale: info.stale,
        local_role: bgp_role_to_string(info.local_role),
        remote_role: bgp_role_to_string(info.remote_role),
        role_negotiated: info.role_negotiated,
        otc_routes_blocked: info.otc_routes_blocked,
        import_policy_routes_permitted: info.import_policy_routes_permitted,
        import_policy_routes_denied: info.import_policy_routes_denied,
        export_policy_routes_permitted: info.export_policy_routes_permitted,
        export_policy_routes_denied: info.export_policy_routes_denied,
        update_group: String::new(),
        authentication: match info.authentication.as_str() {
            "tcp_ao" => proto::AuthenticationMode::TcpAo.into(),
            "md5" => proto::AuthenticationMode::Md5.into(),
            "plaintext" => proto::AuthenticationMode::Plaintext.into(),
            _ => proto::AuthenticationMode::Unspecified.into(),
        },
        tcp_ao: info.tcp_ao_info.as_ref().map(|ao| proto::TcpAoState {
            current_key_id: ao.has_current_key.then_some(u32::from(ao.current_key)),
            rnext_key_id: ao.has_rnext_key.then_some(u32::from(ao.rnext_key)),
            ao_required: ao.ao_required,
            accept_icmps: ao.accept_icmps,
            packets_good: ao.pkt_good,
            packets_bad: ao.pkt_bad,
            packets_key_not_found: ao.pkt_key_not_found,
            packets_ao_required: ao.pkt_ao_required,
            packets_dropped_icmp: ao.pkt_dropped_icmp,
            keys: ao
                .keys
                .iter()
                .map(|key| proto::TcpAoKeyState {
                    peer_address: key.peer.to_string(),
                    prefix_length: u32::from(key.prefix_len),
                    send_id: u32::from(key.send_id),
                    recv_id: u32::from(key.recv_id),
                    algorithm: key.algorithm.linux_name().to_string(),
                    is_current: key.is_current,
                    is_rnext: key.is_rnext,
                    preferred: key.preferred,
                    deprecated: key.deprecated,
                    packets_good: key.pkt_good,
                    packets_bad: key.pkt_bad,
                    vrf_ifindex: key.vrf_ifindex,
                    // The key sits on this neighbor's socket, so a
                    // link-local key address has the neighbor's scope.
                    peer_interface: if is_ipv6_link_local(key.peer) {
                        info.interface.clone().unwrap_or_default()
                    } else {
                        String::new()
                    },
                })
                .collect(),
        }),
        tcp_ao_health: tcp_ao_health.into(),
        effective_distribution_mode: proto::EffectiveDistributionMode::Unknown.into(),
        selection_deferral: Vec::new(),
        tcp_ao_desired_generation: info.tcp_ao_rotation.desired.as_u64(),
        tcp_ao_applied_generation: info.tcp_ao_rotation.applied.as_u64(),
        tcp_ao_rotation_phase: info.tcp_ao_rotation.phase.as_str().to_string(),
        tcp_ao_rotation_error: info.tcp_ao_rotation.last_error.clone().unwrap_or_default(),
        slow_peer: info.slow_peer,
        bmp_identity_excluded: info.bmp_identity_excluded,
        admin_state: admin_state_to_proto(info).into(),
        graceful_shutdown_advertise_intent: Some(info.graceful_shutdown_advertise_intent),
        max_prefix_action: info.max_prefix_action.clone(),
        max_prefix_restart_remaining_millis: info.max_prefix_restart_remaining_millis,
        update_group_comparison: None,
        prefixes_received_ipv4: info.prefix_count_ipv4 as u64,
        prefixes_received_ipv6: info.prefix_count_ipv6 as u64,
        inbound_prefix_limits: info
            .inbound_prefix_limits
            .iter()
            .map(|row| proto::InboundPrefixLimitState {
                family: row.family.clone(),
                stage: row.stage.clone(),
                usage: row.usage,
                limit: row.limit,
                headroom: row.headroom,
                blocking: row.blocking,
                reason: row
                    .blocking
                    .then(|| crate::peer_types::INBOUND_PREFIX_LIMIT_REACHED.to_string()),
            })
            .collect(),
        negotiation_available: Some(negotiated_session.is_some()),
        negotiated_session,
        rfc8212_import_policy: rfc8212_status_to_proto(info.rfc8212_import_policy).into(),
        rfc8212_export_policy: rfc8212_status_to_proto(info.rfc8212_export_policy).into(),
        // RIB-owned (ADR-0113); the outbound query fills it in for callers
        // that issue one.
        outbound_prefix_limits: Vec::new(),
        // RIB-owned; the snapshot query fills both in. Absent availability
        // means the retention state was not observed.
        gr_retention: Vec::new(),
        gr_retention_available: None,
        retention_only: None,
        // RIB-owned; the snapshot query fills these in.
        outbound_resync_pending: None,
        outbound_dirty_seconds: None,
        update_group_recovery_fallback: String::new(),
        prefixes_sent_pending: None,
        prefixes_sent_by_family: Vec::new(),
        rtc_memberships_received: None,
        effective_posture: Some(proto::EffectiveNeighborPosture {
            next_hop_ownership: if info.next_hop_ownership_strict_peer {
                proto::NextHopOwnershipMode::StrictPeer
            } else {
                proto::NextHopOwnershipMode::Disabled
            }
            .into(),
            interpret_rfc1997: info.interpret_rfc1997,
            accept_origin_validation_state: Some(info.accept_origin_validation_state),
            rs_control_communities: info.rs_control_communities,
            orr_vantage: info.orr_vantage.map(|vantage| vantage.to_string()),
        }),
    }
}

/// ADR-0112 directional status onto the wire enum. `UNSPECIFIED` is never
/// emitted: it is reserved for the field an older daemon does not send, so a
/// client that sees it may conclude the daemon predates the feature.
fn rfc8212_status_to_proto(status: Rfc8212PolicyStatus) -> proto::Rfc8212PolicyStatus {
    match status {
        Rfc8212PolicyStatus::Unknown => proto::Rfc8212PolicyStatus::Unknown,
        Rfc8212PolicyStatus::NotRequired => proto::Rfc8212PolicyStatus::NotRequired,
        Rfc8212PolicyStatus::Present => proto::Rfc8212PolicyStatus::Present,
        Rfc8212PolicyStatus::Missing => proto::Rfc8212PolicyStatus::Missing,
    }
}

fn effective_distribution_mode_to_proto(
    mode: EffectiveDistributionMode,
) -> proto::EffectiveDistributionMode {
    match mode {
        EffectiveDistributionMode::Unknown => proto::EffectiveDistributionMode::Unknown,
        EffectiveDistributionMode::SingleBest => proto::EffectiveDistributionMode::SingleBest,
        EffectiveDistributionMode::AddPath => proto::EffectiveDistributionMode::AddPath,
        EffectiveDistributionMode::Orr => proto::EffectiveDistributionMode::Orr,
        EffectiveDistributionMode::PerClientBest => proto::EffectiveDistributionMode::PerClientBest,
    }
}

fn outbound_prefix_limits_to_proto(
    rows: &[rustbgpd_rib::OutboundPrefixLimitFamilyState],
) -> Vec<proto::OutboundPrefixLimitState> {
    rows.iter()
        .map(|row| proto::OutboundPrefixLimitState {
            family: row.family.clone(),
            usage: row.usage,
            limit: row.limit,
            headroom: row.headroom,
            blocking: row.blocking,
            reason: row
                .blocking
                .then(|| rustbgpd_rib::OUTBOUND_PREFIX_LIMIT_REACHED.to_string()),
        })
        .collect()
}

fn selection_deferral_to_proto(
    rows: &[rustbgpd_rib::SelectionDeferralPeerFamilyState],
) -> Vec<proto::SelectionDeferralFamilyState> {
    rows.iter()
        .map(|row| proto::SelectionDeferralFamilyState {
            afi: row.afi as u32,
            safi: row.safi as u32,
            active: row.active,
            waiter_state: row.waiter_state.clone(),
            waiter_session_id: row.waiter_session_id,
            blocking_waiters: row.blocking_waiters,
            remaining_millis: row.remaining_millis,
            release_reason: row.release_reason.clone(),
            family: family_to_string(row.afi, row.safi),
        })
        .collect()
}

impl NeighborService {
    /// The row of the interface-only neighbor on `interface`, bound or not.
    async fn interface_only_row(&self, interface: &str) -> Result<PeerInfo, Status> {
        self.find_interface_only_row(interface)
            .await?
            .ok_or_else(|| Status::not_found(format!("no interface-only neighbor on {interface}")))
    }

    /// [`Self::interface_only_row`], `None` when `interface` has none.
    async fn find_interface_only_row(&self, interface: &str) -> Result<Option<PeerInfo>, Status> {
        let infos =
            peer_manager_operator_read(&self.peer_mgr_tx, self.operator_tx.as_ref(), |reply| {
                PeerManagerOperatorQuery::ListPeers { reply }
            })
            .await?;
        Ok(infos.into_iter().find(|info| {
            info.interface_only.is_some() && info.interface.as_deref() == Some(interface)
        }))
    }

    /// ADR-0142: `fe80::x%IF` selects the interface-only neighbor on `IF`
    /// for any `x`, because the interface owns at most one neighbor. Only a
    /// scoped selector that no managed neighbor has exactly consults the
    /// interface-only inventory, so a static neighbor's exact key keeps
    /// selecting it and an ordinary read pays no extra round trip. `None`
    /// when the selector is not scoped link-local, a neighbor has exactly
    /// that key, or `IF` has no interface-only neighbor.
    async fn scoped_interface_only_row(
        &self,
        address: &str,
        interface: &str,
    ) -> Result<Option<PeerInfo>, Status> {
        let Some(key) = crate::peer_selector::scoped_link_local(address, interface) else {
            return Ok(None);
        };
        // A standalone service has no inventory to consult.
        let Some(roster) = &self.roster else {
            return Ok(None);
        };
        if roster.load().peers().iter().any(|peer| peer.key == key) {
            return Ok(None);
        }
        let scope = key.interface.as_deref().unwrap_or_default();
        self.find_interface_only_row(scope).await
    }

    /// ADR-0142 `GetNeighborState` selector: an empty address with an
    /// interface, or a scoped `fe80::x%IF` that no neighbor has exactly,
    /// selects that interface's interface-only neighbor. Bound, the
    /// request is rewritten to its learned address and read like any other
    /// neighbor (`None`); unbound, its configured row is the answer.
    async fn read_interface_only_selector(
        &self,
        req: &mut proto::GetNeighborStateRequest,
    ) -> Result<Option<proto::NeighborState>, Status> {
        let interface = req.interface.trim().to_owned();
        let row = if req.address.is_empty() {
            if interface.is_empty() {
                return Ok(None);
            }
            self.interface_only_row(&interface).await?
        } else {
            match self
                .scoped_interface_only_row(&req.address, &interface)
                .await?
            {
                Some(row) => row,
                None => return Ok(None),
            }
        };
        let interface = row.interface.clone().unwrap_or(interface);
        if let Some(learned) = row
            .interface_only
            .as_ref()
            .and_then(|state| state.learned_address)
        {
            req.address = learned.to_string();
            req.interface = interface;
            return Ok(None);
        }
        if !req.compare_address.is_empty() {
            return Err(Status::failed_precondition(format!(
                "the interface-only neighbor on {interface} has no bound address to compare"
            )));
        }
        Ok(Some(peer_info_to_proto(&row)))
    }

    async fn list_rib_snapshots(
        &self,
        infos: &[PeerInfo],
    ) -> Result<NeighborRibSnapshotResponse, Status> {
        // Resolve once: the roster may be republished during the read.
        // Include retained dynamic peers even if the managed list is empty.
        let peers: Vec<_> = infos.iter().map(|info| self.rib_peer(info)).collect();
        let snapshots = query_neighbor_rib_snapshots(
            &self.rib_tx,
            self.rib_summary_tx.as_ref(),
            peers.clone(),
            None,
            RetainedRows::All,
        )
        .await?;
        if snapshots.snapshots.len() != peers.len() {
            return Err(Status::internal(
                "RIB snapshot did not include every requested neighbor",
            ));
        }
        if snapshots.snapshots.iter().map(|s| s.peer).ne(peers) {
            return Err(Status::internal(
                "RIB snapshot did not preserve requested neighbor order",
            ));
        }
        Ok(snapshots)
    }

    /// A neighbor selector as [`peer_key`] reads it, plus the ADR-0142
    /// forms: an empty address with an interface, or a scoped `fe80::x%IF`
    /// that no neighbor has exactly, selects that interface's interface-only
    /// neighbor through its bound address.
    ///
    /// With `vrf`, the neighbor of that VRF at the address.
    async fn select_neighbor(
        &self,
        address: &str,
        interface: &str,
        vrf: Option<&String>,
    ) -> Result<PeerKey, Status> {
        if let Some(vrf) = crate::peer_selector::vrf_of_request(vrf)? {
            return crate::peer_selector::neighbor_in_vrf("address", address, interface, vrf);
        }
        let interface = interface.trim();
        let row = if address.is_empty() {
            if interface.is_empty() {
                return peer_key(address, interface, self.roster.as_ref());
            }
            self.interface_only_row(interface).await?
        } else {
            match self.scoped_interface_only_row(address, interface).await? {
                Some(row) => row,
                None => return peer_key(address, interface, self.roster.as_ref()),
            }
        };
        let interface = row
            .interface
            .clone()
            .unwrap_or_else(|| interface.to_owned());
        let interface = interface.as_str();
        let learned = row
            .interface_only
            .and_then(|state| state.learned_address)
            .ok_or_else(|| {
                Status::failed_precondition(format!(
                    "the interface-only neighbor on {interface} has no bound address yet"
                ))
            })?;
        Ok(PeerKey::new(
            IpAddr::V6(learned),
            Some(interface.to_owned()),
            None,
        ))
    }
}

/// A neighbor selector: `address` plus the structured `interface`, or a
/// scoped `fe80::1%eth0` address (see [`crate::peer_selector`]).
fn peer_key(
    address: &str,
    interface: &str,
    roster: Option<&crate::import_roster::ImportRosterReader>,
) -> Result<PeerKey, Status> {
    crate::peer_selector::require_neighbor("address", address, interface, roster)
}

fn encode_neighbor_page_key(key: &NeighborPageKey) -> String {
    let addr = key.1.map_or_else(String::new, |ip| ip.to_string());
    let hex = |text: &str| crate::list_page::hex_encode(text.as_bytes());
    let mut encoded = format!("{}~{addr}~{}", key.0, hex(&key.2));
    if !key.3.is_empty() {
        encoded = format!("{encoded}~{}", hex(&key.3));
    }
    encoded
}

fn decode_neighbor_page_key(value: &str) -> Result<NeighborPageKey, Status> {
    let invalid = || Status::invalid_argument("invalid page_token");
    let mut parts = value.split('~');
    let (Some(kind), Some(addr), Some(iface_hex), vrf_hex, None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return Err(invalid());
    };
    let kind: u8 = kind.parse().map_err(|_| invalid())?;
    let addr = match kind {
        0 => Some(addr.parse::<IpAddr>().map_err(|_| invalid())?),
        1 if addr.is_empty() => None,
        _ => return Err(invalid()),
    };
    let iface = crate::list_page::decode_string_key(iface_hex)?;
    let vrf = match vrf_hex {
        None => String::new(),
        Some("") => return Err(invalid()),
        Some(hex) => crate::list_page::decode_string_key(hex)?,
    };
    Ok((kind, addr, iface, vrf))
}

/// Kind, address, interface and VRF (empty for the global table).
type NeighborPageKey = (u8, Option<IpAddr>, String, String);

fn finalize_neighbor_list_page(
    keyed: Vec<(NeighborPageKey, proto::NeighborState)>,
    paging: Option<(usize, Option<NeighborPageKey>)>,
    rib_status: proto::NeighborRibStatus,
) -> proto::ListNeighborsResponse {
    let (neighbors, next_page_token, total_count) = match paging {
        None => (
            keyed.into_iter().map(|(_, state)| state).collect(),
            String::new(),
            0,
        ),
        Some((limit, after)) => {
            let (page, next, total) = crate::list_page::paginate_sorted(
                keyed,
                limit,
                after.as_ref(),
                |(key, _)| key.clone(),
                |key| {
                    let encoded = encode_neighbor_page_key(key);
                    match rib_status {
                        proto::NeighborRibStatus::Timeout => format!("t:{encoded}"),
                        proto::NeighborRibStatus::Unavailable => format!("u:{encoded}"),
                        _ => encoded,
                    }
                },
                |(_, state)| crate::list_page::repeated_message_encoded_len(state),
                "neighbors",
                "",
            );
            (
                page.into_iter().map(|(_, state)| state).collect(),
                next,
                total,
            )
        }
    };
    proto::ListNeighborsResponse {
        neighbors,
        next_page_token,
        total_count,
        rib_status: rib_status.into(),
    }
}

#[tonic::async_trait]
impl proto::neighbor_service_server::NeighborService for NeighborService {
    async fn add_neighbor(
        &self,
        request: Request<proto::AddNeighborRequest>,
    ) -> Result<Response<proto::AddNeighborResponse>, Status> {
        if let Some(status) = read_only_rejection(self.max_tier) {
            return Err(status);
        }
        let config = request.get_ref().intent.as_ref();
        let config = config.and_then(|intent| intent.config.as_ref());
        set_request_target(
            &request,
            &[
                ("peer", &config.map_or("", |config| &config.address)),
                ("interface", &config.map_or("", |config| &config.interface)),
                ("remote_asn", &config.map_or(0, |config| config.remote_asn)),
                (
                    "peer_group",
                    &config.map_or("", |config| &config.peer_group),
                ),
            ],
        );
        let principal = ResolvedPrincipal::from_extensions(request.extensions());
        let req = request.into_inner();
        let intent = req.intent.ok_or_else(|| {
            Status::invalid_argument(
                "intent is required; populate intent.config and intent.override_mask",
            )
        })?;
        self.add_presence_aware_neighbor(intent, principal).await
    }

    async fn delete_neighbor(
        &self,
        request: Request<proto::DeleteNeighborRequest>,
    ) -> Result<Response<proto::DeleteNeighborResponse>, Status> {
        if let Some(status) = read_only_rejection(self.max_tier) {
            return Err(status);
        }
        let req = request.get_ref();
        set_request_target(
            &request,
            &[("peer", &req.address), ("interface", &req.interface)],
        );
        let principal = ResolvedPrincipal::from_extensions(request.extensions());
        let req = request.into_inner();
        // ADR-0142: an empty address with an interface deletes that
        // interface's interface-only neighbor, bound or not.
        let interface = req.interface.trim();
        let (mutation, persisted) = if req.address.is_empty() && !interface.is_empty() {
            let interface = interface.to_owned();
            (
                OwnedNeighborMutation::DeleteInterfaceOnly(interface.clone()),
                Err(interface),
            )
        } else {
            let peer = self
                .select_neighbor(&req.address, &req.interface, None)
                .await?;
            (OwnedNeighborMutation::Delete(peer.clone()), Ok(peer))
        };

        // Reserve config persistence capacity before mutating runtime state.
        // This makes DeleteNeighbor fail-fast when persistence is unavailable.
        let persist_permit = reserve_config_event_slot(self.config_tx.clone(), principal).await?;

        self.execute_owned_neighbor_mutation(
            RuntimeConfigOperationKind::NeighborDelete,
            "NeighborService.DeleteNeighbor",
            mutation,
            persist_permit,
            |ack| match persisted {
                Ok(peer) => ConfigEvent::NeighborDeleted {
                    peer,
                    ack: Some(ack),
                },
                Err(interface) => ConfigEvent::InterfaceOnlyNeighborDeleted {
                    interface,
                    ack: Some(ack),
                },
            },
        )
        .await?;

        Ok(Response::new(proto::DeleteNeighborResponse {}))
    }

    async fn list_neighbors(
        &self,
        request: Request<proto::ListNeighborsRequest>,
    ) -> Result<Response<proto::ListNeighborsResponse>, Status> {
        use proto::NeighborRibStatus as RibStatus;
        let req = request.into_inner();
        // Only a signed continuation can skip the read. A fresh list always
        // tries the RIB again, even if the previous walk timed out.
        let mut status = RibStatus::Available;
        let paging = crate::list_page::parse_list_page_params(
            req.page_size,
            &req.page_token,
            "neighbors",
            "",
            |key| {
                let key = if let Some(rest) = key.strip_prefix("t:") {
                    status = RibStatus::Timeout;
                    rest
                } else if let Some(rest) = key.strip_prefix("u:") {
                    status = RibStatus::Unavailable;
                    rest
                } else {
                    key
                };
                decode_neighbor_page_key(key)
            },
        )?;
        let infos =
            peer_manager_operator_read(&self.peer_mgr_tx, self.operator_tx.as_ref(), |reply| {
                PeerManagerOperatorQuery::ListPeers { reply }
            })
            .await?;
        let (in_vrf, infos): (Vec<_>, Vec<_>) =
            infos.into_iter().partition(|info| info.vrf.is_some());
        // Interface-only neighbors with no bound address have no RIB
        // identity: they follow the addressed rows, by interface.
        let (mut unbound, mut infos): (Vec<PeerInfo>, Vec<PeerInfo>) =
            infos.into_iter().partition(|info| {
                info.interface_only
                    .as_ref()
                    .is_some_and(|state| state.discovery != NeighborDiscoveryState::Bound)
            });
        unbound.sort_by(|left, right| left.interface.cmp(&right.interface));
        infos.sort_by(|left, right| {
            left.address
                .cmp(&right.address)
                .then_with(|| left.interface.cmp(&right.interface))
        });

        let mut rows = Vec::new();
        let mut retained = Vec::new();
        let mut peer_scope = PeerScope::default();
        if status == RibStatus::Available {
            match self.list_rib_snapshots(&infos).await {
                Ok(reply) => {
                    peer_scope = reply.peer_scope;
                    (rows, retained) = (reply.snapshots, reply.retained);
                }
                Err(error) => status = missing_summary(error)?,
            }
        }
        fold_retained_into_listed(&infos, &mut rows, &mut retained, &peer_scope);
        let mut keyed: Vec<(NeighborPageKey, proto::NeighborState)> =
            Vec::with_capacity(infos.len() + retained.len() + unbound.len());
        for (index, info) in infos.iter().enumerate() {
            let mut state = peer_info_to_proto(info);
            if status == RibStatus::Available {
                apply_rib_snapshot(&mut state, &rows[index]);
            } else {
                state.rib_status = status.into();
                state.gr_retention_available = Some(false);
            }
            keyed.push((
                (
                    0,
                    Some(info.address),
                    info.interface.clone().unwrap_or_default(),
                    String::new(),
                ),
                state,
            ));
        }
        // The listed neighbors' own retained rows are gone, so no (address,
        // interface) pair appears twice in a table.
        for snapshot in &retained {
            keyed.push((
                (
                    0,
                    Some(peer_scope.addr(snapshot.peer)),
                    peer_scope
                        .endpoint(snapshot.peer)
                        .and_then(|endpoint| endpoint.interface)
                        .map(|interface| interface.to_string())
                        .unwrap_or_default(),
                    String::new(),
                ),
                retention_only_neighbor(snapshot, &peer_scope),
            ));
        }
        if !in_vrf.is_empty() {
            keyed.extend(self.vrf_neighbor_rows(&in_vrf).await?);
        }
        keyed.sort_by(|(left, _), (right, _)| left.cmp(right));
        for info in &unbound {
            let state = peer_info_to_proto(info);
            let interface = info.interface.clone().unwrap_or_default();
            keyed.push(((1, None, interface, String::new()), state));
        }

        Ok(Response::new(finalize_neighbor_list_page(
            keyed, paging, status,
        )))
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one read keeps selection, comparison, the retained-route fallback and the RIB snapshot in order"
    )]
    async fn get_neighbor_state(
        &self,
        request: Request<proto::GetNeighborStateRequest>,
    ) -> Result<Response<proto::NeighborState>, Status> {
        let mut req = request.into_inner();
        if req.compare_address.is_empty() && !req.compare_interface.trim().is_empty() {
            return Err(Status::invalid_argument(
                "compare_interface requires compare_address",
            ));
        }
        if let Some(vrf) = crate::peer_selector::vrf_of_request(req.vrf.as_ref())? {
            let state = self.get_vrf_neighbor_state(&req, vrf).await?;
            return Ok(Response::new(state));
        }
        // Interface selection can await ListPeers while startup completes.
        let initial_roster_pending = self.initial_roster_pending();
        let selected = self.read_interface_only_selector(&mut req).await;
        if let Some(unbound) =
            crate::peer_selector::map_selector_not_found(initial_roster_pending, selected)?
        {
            return Ok(Response::new(unbound));
        }
        let peer = self.roster_neighbor(initial_roster_pending, &req.address, &req.interface)?;
        let compare_peer = if req.compare_address.is_empty() {
            None
        } else {
            let compare_peer = self.roster_neighbor(
                initial_roster_pending,
                &req.compare_address,
                &req.compare_interface,
            )?;
            validate_update_group_comparison_scope(peer.address, compare_peer.address)?;
            Some(compare_peer)
        };
        let missing_peer = |peer: &PeerKey| {
            if initial_roster_pending {
                Status::unavailable("initial configured-peer roster not installed")
            } else {
                Status::not_found(format!("peer {peer} not found"))
            }
        };

        let Some(info) =
            peer_manager_operator_read(&self.peer_mgr_tx, self.operator_tx.as_ref(), |reply| {
                PeerManagerOperatorQuery::GetPeerState {
                    peer: peer.clone(),
                    reply,
                }
            })
            .await?
        else {
            // A down dynamic neighbor has left the inventory while the RIB
            // may still retain its routes. RIB identity is address-only, so
            // an interface-scoped or comparison read never falls back.
            if initial_roster_pending || peer.interface.is_some() || compare_peer.is_some() {
                return Err(missing_peer(&peer));
            }
            // It has left the roster too, so find it among the RIB's
            // retained neighbors by address.
            let reply = query_neighbor_rib_snapshots(
                &self.rib_tx,
                self.rib_summary_tx.as_ref(),
                Vec::new(),
                None,
                RetainedRows::At(peer.address),
            )
            .await?;
            let peer_scope = reply.peer_scope;
            let snapshot = reply
                .retained
                .into_iter()
                .next()
                .ok_or_else(|| missing_peer(&peer))?;
            return Ok(Response::new(retention_only_neighbor(
                &snapshot,
                &peer_scope,
            )));
        };

        if let Some(compare_peer) = &compare_peer {
            peer_manager_operator_read(&self.peer_mgr_tx, self.operator_tx.as_ref(), |reply| {
                PeerManagerOperatorQuery::GetPeerState {
                    peer: compare_peer.clone(),
                    reply,
                }
            })
            .await?
            .ok_or_else(|| missing_peer(compare_peer))?;
        }

        // Resolved once, as in `list_neighbors`.
        let rib_peer = self.rib_peer(&info);
        let comparison_pair = compare_peer
            .as_ref()
            .map(|compare_peer| (rib_peer, self.rib_peer_for(compare_peer)));
        let mut state = peer_info_to_proto(&info);
        let snapshots = match query_neighbor_rib_snapshots(
            &self.rib_tx,
            self.rib_summary_tx.as_ref(),
            vec![rib_peer],
            comparison_pair,
            if rib_peer == PeerId::UNASSIGNED {
                RetainedRows::At(info.address)
            } else {
                RetainedRows::None
            },
        )
        .await
        {
            Ok(reply) => reply,
            Err(error) => {
                state.rib_status = missing_summary(error)?.into();
                state.gr_retention_available = Some(false);
                return Ok(Response::new(state));
            }
        };
        if snapshots.snapshots.len() != 1 {
            return Err(Status::internal(
                "RIB snapshot did not include exactly the requested neighbor",
            ));
        }
        let snapshot = snapshots
            .snapshots
            .into_iter()
            .next()
            .filter(|snapshot| snapshot.peer == rib_peer)
            .ok_or_else(|| Status::internal("RIB snapshot did not include requested neighbor"))?;
        // Asked for only before the neighbor's OPEN, as in `list_neighbors`.
        let kept = snapshots.retained.iter().find(|kept| {
            snapshots
                .peer_scope
                .endpoint(kept.peer)
                .and_then(|endpoint| endpoint.interface)
                .as_deref()
                == info.interface.as_deref()
        });
        apply_rib_snapshot(&mut state, kept.unwrap_or(&snapshot));
        if compare_peer.is_some() {
            let comparison = snapshots.comparison.ok_or_else(|| {
                Status::internal("RIB snapshot did not include requested update-group comparison")
            })?;
            state.update_group_comparison = Some(update_group_comparison_to_proto(&comparison));
        }
        Ok(Response::new(state))
    }

    async fn enable_neighbor(
        &self,
        request: Request<proto::EnableNeighborRequest>,
    ) -> Result<Response<proto::EnableNeighborResponse>, Status> {
        if let Some(status) = read_only_rejection(self.max_tier) {
            return Err(status);
        }
        let req = request.get_ref();
        set_request_target(
            &request,
            &[
                ("peer", &req.address),
                ("interface", &req.interface),
                ("vrf", &req.vrf.as_deref().unwrap_or_default()),
            ],
        );
        let req = request.into_inner();
        let peer = self
            .select_neighbor(&req.address, &req.interface, req.vrf.as_ref())
            .await?;

        crate::dampening_control::enable_peer_owned(
            self.peer_mgr_tx.clone(),
            peer,
            self.runtime_config_lock.clone(),
            self.config_mutation_gate.clone(),
            self.settlement.clone(),
            self.owned_actor_timeout,
        )
        .await?;

        Ok(Response::new(proto::EnableNeighborResponse {}))
    }

    async fn soft_reset_in(
        &self,
        request: Request<proto::SoftResetInRequest>,
    ) -> Result<Response<proto::SoftResetInResponse>, Status> {
        if let Some(status) = read_only_rejection(self.max_tier) {
            return Err(status);
        }
        let req = request.get_ref();
        set_request_target(
            &request,
            &[
                ("peer", &req.address),
                ("interface", &req.interface),
                ("vrf", &req.vrf.as_deref().unwrap_or_default()),
            ],
        );
        let req = request.into_inner();
        let peer = self
            .select_neighbor(&req.address, &req.interface, req.vrf.as_ref())
            .await?;

        // Empty means "all configured families" — pass empty vec through.
        // Transport filters to negotiated families before sending.
        let families = if req.families.is_empty() {
            vec![]
        } else {
            parse_families_proto(&req.families)?
        };

        peer_manager_request(&self.peer_mgr_tx, |reply| PeerManagerCommand::SoftResetIn {
            peer,
            families,
            reply,
        })
        .await?
        .map_err(peer_lifecycle_error_status)?;

        Ok(Response::new(proto::SoftResetInResponse {}))
    }

    async fn refresh_outbound(
        &self,
        request: Request<proto::RefreshOutboundRequest>,
    ) -> Result<Response<proto::RefreshOutboundResponse>, Status> {
        if let Some(status) = read_only_rejection(self.max_tier) {
            return Err(status);
        }
        let req = request.get_ref();
        set_request_target(
            &request,
            &[
                ("peer", &req.address),
                ("interface", &req.interface),
                ("vrf", &req.vrf.as_deref().unwrap_or_default()),
            ],
        );
        let req = request.into_inner();
        let peer = self
            .select_neighbor(&req.address, &req.interface, req.vrf.as_ref())
            .await?;

        peer_manager_request(&self.peer_mgr_tx, |reply| {
            PeerManagerCommand::RefreshOutbound { peer, reply }
        })
        .await?
        .map_err(outbound_refresh_error_status)?;

        Ok(Response::new(proto::RefreshOutboundResponse {
            scheduled: true,
        }))
    }

    async fn replay_outbound(
        &self,
        request: Request<proto::ReplayOutboundRequest>,
    ) -> Result<Response<proto::ReplayOutboundResponse>, Status> {
        if let Some(status) = read_only_rejection(self.max_tier) {
            return Err(status);
        }
        let req = request.get_ref();
        set_request_target(
            &request,
            &[("peer", &req.address), ("interface", &req.interface)],
        );
        let req = request.into_inner();
        let peer = self
            .select_neighbor(&req.address, &req.interface, None)
            .await?;

        peer_manager_request(&self.peer_mgr_tx, |reply| {
            PeerManagerCommand::ReplayOutbound { peer, reply }
        })
        .await?
        .map_err(outbound_refresh_error_status)?;

        Ok(Response::new(proto::ReplayOutboundResponse {
            scheduled: true,
        }))
    }

    async fn disable_neighbor(
        &self,
        request: Request<proto::DisableNeighborRequest>,
    ) -> Result<Response<proto::DisableNeighborResponse>, Status> {
        if let Some(status) = read_only_rejection(self.max_tier) {
            return Err(status);
        }
        let req = request.get_ref();
        set_request_target(
            &request,
            &[
                ("peer", &req.address),
                ("interface", &req.interface),
                ("vrf", &req.vrf.as_deref().unwrap_or_default()),
            ],
        );
        let req = request.into_inner();
        let peer = self
            .select_neighbor(&req.address, &req.interface, req.vrf.as_ref())
            .await?;
        let reason = shutdown_communication(&req.reason);

        peer_manager_request(&self.peer_mgr_tx, |reply| PeerManagerCommand::DisablePeer {
            peer,
            reason,
            reply,
        })
        .await?
        .map_err(|error| {
            // Only the actor's deadline confirms the disable. A timeout
            // waiting for the actor's reply above has no known outcome.
            let mut status = peer_lifecycle_error_status(error);
            if status.code() == tonic::Code::DeadlineExceeded {
                status.metadata_mut().insert(
                    "rustbgpd-neighbor-outcome",
                    tonic::metadata::MetadataValue::from_static("disabled"),
                );
            }
            status
        })?;

        Ok(Response::new(proto::DisableNeighborResponse {}))
    }

    async fn reset_neighbor(
        &self,
        request: Request<proto::ResetNeighborRequest>,
    ) -> Result<Response<proto::ResetNeighborResponse>, Status> {
        if let Some(status) = read_only_rejection(self.max_tier) {
            return Err(status);
        }
        let req = request.get_ref();
        set_request_target(
            &request,
            &[
                ("peer", &req.address),
                ("interface", &req.interface),
                ("vrf", &req.vrf.as_deref().unwrap_or_default()),
            ],
        );
        let req = request.into_inner();
        let peer = self
            .select_neighbor(&req.address, &req.interface, req.vrf.as_ref())
            .await?;
        let reason = shutdown_communication(&req.reason);

        peer_manager_request(&self.peer_mgr_tx, |reply| PeerManagerCommand::ResetPeer {
            peer,
            reason,
            reply,
        })
        .await?
        .map_err(peer_lifecycle_error_status)?;

        Ok(Response::new(proto::ResetNeighborResponse {}))
    }

    async fn list_dynamic_neighbors(
        &self,
        request: Request<proto::ListDynamicNeighborsRequest>,
    ) -> Result<Response<proto::ListDynamicNeighborsResponse>, Status> {
        let req = request.into_inner();
        let paging = crate::list_page::parse_list_page_params(
            req.page_size,
            &req.page_token,
            "dynamic_neighbors",
            "",
            crate::list_page::decode_string_cursor,
        )?;
        // Query the current dynamic neighbor ranges from PeerManager.
        // Return the ranges configured in the running config.
        let ranges = peer_manager_read(&self.peer_mgr_tx, |reply| {
            PeerManagerCommand::ListDynamicRanges { reply }
        })
        .await?;

        let mut proto_ranges: Vec<proto::DynamicNeighborRange> = ranges
            .into_iter()
            .map(|r| proto::DynamicNeighborRange {
                prefix: r.prefix,
                peer_group: r.peer_group,
                remote_asn: r.remote_asn,
                description: r.description,
            })
            .collect();
        proto_ranges.sort_by(|left, right| left.prefix.cmp(&right.prefix));

        let (ranges, next_page_token, total_count) = match paging {
            None => (proto_ranges, String::new(), 0),
            Some((limit, after)) => crate::list_page::paginate_sorted_strings(
                proto_ranges,
                limit,
                after.as_deref(),
                |range| range.prefix.as_str(),
                "dynamic_neighbors",
                "",
            ),
        };

        Ok(Response::new(proto::ListDynamicNeighborsResponse {
            ranges,
            next_page_token,
            total_count,
        }))
    }

    async fn add_dynamic_neighbor(
        &self,
        request: Request<proto::AddDynamicNeighborRequest>,
    ) -> Result<Response<proto::AddDynamicNeighborResponse>, Status> {
        if let Some(status) = read_only_rejection(self.max_tier) {
            return Err(status);
        }
        let range = request.get_ref().range.as_ref();
        let prefix = range.map_or_else(String::new, |range| {
            crate::injection_service::cidr_text(&range.prefix)
        });
        set_request_target(
            &request,
            &[
                ("prefix", &prefix),
                ("remote_asn", &range.map_or(0, |range| range.remote_asn)),
                ("peer_group", &range.map_or("", |range| &range.peer_group)),
            ],
        );
        let principal = ResolvedPrincipal::from_extensions(request.extensions());
        let range = request
            .into_inner()
            .range
            .ok_or_else(|| Status::invalid_argument("range is required"))?;
        if range.prefix.trim().is_empty() {
            return Err(Status::invalid_argument("range.prefix is required"));
        }
        if range.peer_group.trim().is_empty() {
            return Err(Status::invalid_argument("range.peer_group is required"));
        }
        let description = if range.description.is_empty() {
            None
        } else {
            Some(range.description.clone())
        };

        // Reserve config persistence capacity before mutating runtime state
        // (fail-fast when persistence is unavailable), mirroring AddNeighbor.
        let persist_permit = reserve_config_event_slot(self.config_tx.clone(), principal).await?;

        let prefix = range.prefix;
        let peer_group = range.peer_group;
        let remote_asn = range.remote_asn;
        let persisted_prefix = prefix.clone();
        let persisted_peer_group = peer_group.clone();
        let persisted_description = description.clone();
        self.execute_owned_neighbor_mutation(
            RuntimeConfigOperationKind::DynamicNeighborAdd,
            "NeighborService.AddDynamicNeighbor",
            OwnedNeighborMutation::DynamicAdd {
                prefix,
                peer_group,
                remote_asn,
                description,
            },
            persist_permit,
            move |ack| ConfigEvent::DynamicNeighborAdded {
                prefix: persisted_prefix,
                peer_group: persisted_peer_group,
                remote_asn,
                description: persisted_description,
                ack: Some(ack),
            },
        )
        .await?;

        Ok(Response::new(proto::AddDynamicNeighborResponse {}))
    }

    async fn delete_dynamic_neighbor(
        &self,
        request: Request<proto::DeleteDynamicNeighborRequest>,
    ) -> Result<Response<proto::DeleteDynamicNeighborResponse>, Status> {
        if let Some(status) = read_only_rejection(self.max_tier) {
            return Err(status);
        }
        let prefix = crate::injection_service::cidr_text(&request.get_ref().prefix);
        set_request_target(&request, &[("prefix", &prefix)]);
        let principal = ResolvedPrincipal::from_extensions(request.extensions());
        let prefix = request.into_inner().prefix;
        if prefix.trim().is_empty() {
            return Err(Status::invalid_argument("prefix is required"));
        }

        let persist_permit = reserve_config_event_slot(self.config_tx.clone(), principal).await?;

        let persisted_prefix = prefix.clone();
        self.execute_owned_neighbor_mutation(
            RuntimeConfigOperationKind::DynamicNeighborDelete,
            "NeighborService.DeleteDynamicNeighbor",
            OwnedNeighborMutation::DynamicDelete { prefix },
            persist_permit,
            |ack| ConfigEvent::DynamicNeighborDeleted {
                prefix: persisted_prefix,
                ack: Some(ack),
            },
        )
        .await?;

        Ok(Response::new(proto::DeleteDynamicNeighborResponse {}))
    }

    async fn set_graceful_shutdown(
        &self,
        request: Request<proto::SetGracefulShutdownRequest>,
    ) -> Result<Response<proto::SetGracefulShutdownResponse>, Status> {
        if let Some(status) = read_only_rejection(self.max_tier) {
            return Err(status);
        }
        let req = request.get_ref();
        // Without a selector the call acts on every neighbor.
        let every = req.address.is_empty() && req.interface.trim().is_empty() && req.vrf.is_none();
        set_request_target(
            &request,
            &[
                ("peer", if every { &"all" } else { &req.address }),
                ("interface", &req.interface),
                ("vrf", &req.vrf.as_deref().unwrap_or_default()),
                ("enabled", &req.enabled),
            ],
        );
        let req = request.into_inner();
        // An empty address and interface means every currently-managed peer
        // (planned maintenance on the whole router). Any other selector names
        // one neighbor, including an interface-only one by its interface.
        let peer = if req.address.is_empty() && req.interface.trim().is_empty() && req.vrf.is_none()
        {
            None
        } else {
            Some(
                self.select_neighbor(&req.address, &req.interface, req.vrf.as_ref())
                    .await?,
            )
        };

        peer_manager_request(&self.peer_mgr_tx, |reply| {
            PeerManagerCommand::SetGracefulShutdown {
                peer,
                enabled: req.enabled,
                reply,
            }
        })
        .await?
        .map_err(|e| match e {
            // PeerNotFound is the operator-typo case — distinguish
            // from session/RIB dispatch failures so clients can
            // react appropriately.
            crate::peer_types::SetGshutError::PeerNotFound(peer) => {
                Status::not_found(format!("peer {peer} not found"))
            }
            crate::peer_types::SetGshutError::Unavailable(msg) => Status::unavailable(msg),
        })?;

        Ok(Response::new(proto::SetGracefulShutdownResponse {}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::peer_info;
    use prost::Message;
    use proto::neighbor_service_server::NeighborService as _;
    use rustbgpd_rib::PeerId;
    use std::sync::Arc;
    use tokio::sync::mpsc::error::TryRecvError;
    use tokio::sync::oneshot;

    #[derive(Clone, Copy)]
    enum ReadRpc {
        ListNeighbors,
        GetNeighborState,
        ListDynamicNeighbors,
    }

    async fn invoke_read(svc: &NeighborService, rpc: ReadRpc) -> Result<(), Status> {
        match rpc {
            ReadRpc::ListNeighbors => svc
                .list_neighbors(Request::new(proto::ListNeighborsRequest::default()))
                .await
                .map(|_| ()),
            ReadRpc::GetNeighborState => svc
                .get_neighbor_state(Request::new(proto::GetNeighborStateRequest {
                    address: "192.0.2.1".into(),
                    ..Default::default()
                }))
                .await
                .map(|_| ()),
            ReadRpc::ListDynamicNeighbors => svc
                .list_dynamic_neighbors(Request::new(proto::ListDynamicNeighborsRequest::default()))
                .await
                .map(|_| ()),
        }
    }

    fn read_service(
        peer_tx: mpsc::Sender<PeerManagerCommand>,
    ) -> (NeighborService, mpsc::Receiver<RibUpdate>) {
        let (rib_tx, rib_rx) = mpsc::channel(1);
        (
            NeighborService::new(65001, AuthTier::OperatorOnly, peer_tx, rib_tx, None),
            rib_rx,
        )
    }

    #[tokio::test]
    async fn neighbor_reads_use_operator_lane_including_comparison() {
        let (peer_tx, mut peer_rx) = mpsc::channel(1);
        let (operator_tx, mut operator_rx) = mpsc::channel(1);
        let (svc, mut rib_rx) = read_service(peer_tx);
        let svc = svc.with_operator_queries(operator_tx);
        let actor = tokio::spawn(async move {
            let PeerManagerOperatorQuery::ListPeers { reply } =
                operator_rx.recv().await.unwrap().query
            else {
                panic!("expected operator peer list");
            };
            reply.send(Vec::new()).unwrap();
            for address in ["192.0.2.1", "192.0.2.2"] {
                let PeerManagerOperatorQuery::GetPeerState { peer, reply } =
                    operator_rx.recv().await.unwrap().query
                else {
                    panic!("expected operator peer state");
                };
                assert_eq!(peer.address, address.parse::<IpAddr>().unwrap());
                // A missing comparison peer ends the RPC before its RIB query.
                reply
                    .send((address == "192.0.2.1").then(|| peer_info(peer.address)))
                    .unwrap();
            }
        });
        let rib = tokio::spawn(async move {
            let RibUpdate::QueryNeighborRibSnapshots { reply, .. } = rib_rx.recv().await.unwrap()
            else {
                panic!("expected RIB snapshots");
            };
            reply
                .send(NeighborRibSnapshotResponse {
                    snapshots: Vec::new(),
                    retained: Vec::new(),
                    comparison: None,
                    peer_scope: PeerScope::capture(),
                })
                .unwrap();
        });
        assert_eq!(
            svc.list_neighbors(Request::new(proto::ListNeighborsRequest::default()))
                .await
                .unwrap()
                .into_inner()
                .neighbors
                .len(),
            0
        );
        let error = svc
            .get_neighbor_state(Request::new(proto::GetNeighborStateRequest {
                address: "192.0.2.1".into(),
                compare_address: "192.0.2.2".into(),
                ..Default::default()
            }))
            .await
            .unwrap_err();
        assert_eq!(error.code(), tonic::Code::NotFound);
        actor.await.unwrap();
        rib.await.unwrap();
        assert!(matches!(
            peer_rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
    }

    fn empty_outbound_state() -> rustbgpd_rib::PeerOutboundState {
        rustbgpd_rib::PeerOutboundState {
            rtc_memberships: None,
            update_group: String::new(),
            effective_distribution_mode: EffectiveDistributionMode::Unknown,
            selection_deferral: Vec::new(),
            outbound_prefix_limits: Vec::new(),
        }
    }

    fn persisting_service(
        config_tx: mpsc::Sender<ConfigEvent>,
    ) -> (NeighborService, mpsc::Receiver<PeerManagerCommand>) {
        let (peer_tx, peer_rx) = mpsc::channel(1);
        let (rib_tx, _rib_rx) = mpsc::channel(1);
        (
            NeighborService::new(
                65001,
                AuthTier::OperatorOnly,
                peer_tx,
                rib_tx,
                Some(config_tx),
            ),
            peer_rx,
        )
    }

    async fn delete_dynamic_neighbor_error(svc: &NeighborService) -> Status {
        svc.delete_dynamic_neighbor(Request::new(proto::DeleteDynamicNeighborRequest {
            prefix: "192.0.2.0/24".into(),
        }))
        .await
        .unwrap_err()
    }

    /// Load-bearing: a closed or back-pressured persistence queue must reject
    /// the mutation as `UNAVAILABLE` before anything reaches the peer manager.
    #[tokio::test(start_paused = true)]
    async fn config_persistence_admission_failures_are_unavailable() {
        let (config_tx, config_rx) = mpsc::channel(1);
        drop(config_rx);
        let (svc, mut peer_rx) = persisting_service(config_tx);
        let error = delete_dynamic_neighbor_error(&svc).await;
        assert_eq!(error.code(), tonic::Code::Unavailable);
        assert_eq!(error.message(), "config persistence unavailable");
        assert!(matches!(peer_rx.try_recv(), Err(TryRecvError::Empty)));

        let (config_tx, _config_rx) = mpsc::channel(1);
        let _permit = config_tx.clone().reserve_owned().await.unwrap();
        let (svc, mut peer_rx) = persisting_service(config_tx);
        let error = delete_dynamic_neighbor_error(&svc).await;
        assert_eq!(error.code(), tonic::Code::Unavailable);
        assert_eq!(
            error.message(),
            "config persistence queue busy — refusing mutation to avoid drift"
        );
        assert!(matches!(peer_rx.try_recv(), Err(TryRecvError::Empty)));
    }

    /// Load-bearing: mapping read-command admission loss to `INTERNAL` makes
    /// every matrix row red; attempting a RIB query also trips the queue check.
    #[tokio::test]
    async fn peer_manager_read_send_failures_are_unavailable() {
        for rpc in [
            ReadRpc::ListNeighbors,
            ReadRpc::GetNeighborState,
            ReadRpc::ListDynamicNeighbors,
        ] {
            let (peer_tx, peer_rx) = mpsc::channel(1);
            drop(peer_rx);
            let (svc, mut rib_rx) = read_service(peer_tx);
            let error = invoke_read(&svc, rpc).await.unwrap_err();
            assert_eq!(error.code(), tonic::Code::Unavailable);
            assert_eq!(error.message(), "peer manager unavailable");
            assert!(matches!(rib_rx.try_recv(), Err(TryRecvError::Empty)));
        }
    }

    /// Load-bearing: mapping a dropped read reply to `INTERNAL` makes every
    /// matrix row red; attempting a RIB query also trips the queue check.
    #[tokio::test]
    async fn peer_manager_read_reply_drops_are_unavailable() {
        for rpc in [
            ReadRpc::ListNeighbors,
            ReadRpc::GetNeighborState,
            ReadRpc::ListDynamicNeighbors,
        ] {
            let (peer_tx, mut peer_rx) = mpsc::channel(1);
            let (svc, mut rib_rx) = read_service(peer_tx);
            let responder = tokio::spawn(async move {
                drop(peer_rx.recv().await.expect("read command"));
            });
            let error = invoke_read(&svc, rpc).await.unwrap_err();
            responder.await.unwrap();
            assert_eq!(error.code(), tonic::Code::Unavailable);
            assert_eq!(error.message(), "peer manager dropped reply");
            assert!(matches!(rib_rx.try_recv(), Err(TryRecvError::Empty)));
        }
    }

    /// Load-bearing: bypassing the shared read mapping for the comparison
    /// lookup reports `INTERNAL`; continuing to the RIB trips the queue check.
    #[tokio::test]
    async fn comparison_peer_send_failure_is_unavailable() {
        let (peer_tx, mut peer_rx) = mpsc::channel(1);
        let (svc, mut rib_rx) = read_service(peer_tx);
        let responder = tokio::spawn(async move {
            let PeerManagerCommand::GetPeerState { peer, reply } =
                peer_rx.recv().await.expect("primary lookup")
            else {
                panic!("expected primary lookup");
            };
            reply.send(Some(peer_info(peer.address))).unwrap();
            drop(peer_rx);
        });
        let error = svc
            .get_neighbor_state(Request::new(proto::GetNeighborStateRequest {
                address: "192.0.2.1".into(),
                compare_address: "192.0.2.2".into(),
                ..Default::default()
            }))
            .await
            .unwrap_err();
        responder.await.unwrap();
        assert_eq!(error.code(), tonic::Code::Unavailable);
        assert_eq!(error.message(), "peer manager unavailable");
        assert!(matches!(rib_rx.try_recv(), Err(TryRecvError::Empty)));
    }

    /// Load-bearing: bypassing the shared read mapping for the comparison
    /// reply reports `INTERNAL`; continuing to the RIB trips the queue check.
    #[tokio::test]
    async fn comparison_peer_reply_drop_is_unavailable() {
        let (peer_tx, mut peer_rx) = mpsc::channel(1);
        let (svc, mut rib_rx) = read_service(peer_tx);
        let responder = tokio::spawn(async move {
            let PeerManagerCommand::GetPeerState { peer, reply } =
                peer_rx.recv().await.expect("primary lookup")
            else {
                panic!("expected primary lookup");
            };
            reply.send(Some(peer_info(peer.address))).unwrap();
            drop(peer_rx.recv().await.expect("comparison lookup"));
        });
        let error = svc
            .get_neighbor_state(Request::new(proto::GetNeighborStateRequest {
                address: "192.0.2.1".into(),
                compare_address: "192.0.2.2".into(),
                ..Default::default()
            }))
            .await
            .unwrap_err();
        responder.await.unwrap();
        assert_eq!(error.code(), tonic::Code::Unavailable);
        assert_eq!(error.message(), "peer manager dropped reply");
        assert!(matches!(rib_rx.try_recv(), Err(TryRecvError::Empty)));
    }

    #[derive(Clone, Copy)]
    enum NeighborRibReadRpc {
        ListNeighbors,
        GetNeighborState,
    }

    async fn invoke_neighbor_rib_read(
        svc: &NeighborService,
        rpc: NeighborRibReadRpc,
    ) -> proto::NeighborState {
        match rpc {
            NeighborRibReadRpc::ListNeighbors => svc
                .list_neighbors(Request::new(proto::ListNeighborsRequest::default()))
                .await
                .unwrap()
                .into_inner()
                .neighbors
                .pop()
                .unwrap(),
            NeighborRibReadRpc::GetNeighborState => svc
                .get_neighbor_state(Request::new(proto::GetNeighborStateRequest {
                    address: "192.0.2.1".into(),
                    ..Default::default()
                }))
                .await
                .unwrap()
                .into_inner(),
        }
    }

    fn neighbor_rib_read_service(
        rpc: NeighborRibReadRpc,
        rib_tx: mpsc::Sender<RibUpdate>,
    ) -> (NeighborService, tokio::task::JoinHandle<()>) {
        let (peer_tx, mut peer_rx) = mpsc::channel(1);
        let actor = tokio::spawn(async move {
            match (rpc, peer_rx.recv().await.expect("peer read command")) {
                (NeighborRibReadRpc::ListNeighbors, PeerManagerCommand::ListPeers { reply }) => {
                    reply
                        .send(vec![peer_info("192.0.2.1".parse().unwrap())])
                        .unwrap();
                }
                (
                    NeighborRibReadRpc::GetNeighborState,
                    PeerManagerCommand::GetPeerState { reply, .. },
                ) => {
                    reply
                        .send(Some(peer_info("192.0.2.1".parse().unwrap())))
                        .unwrap();
                }
                _ => panic!("unexpected peer read command"),
            }
        });
        (
            NeighborService::new(65001, AuthTier::OperatorOnly, peer_tx, rib_tx, None),
            actor,
        )
    }

    #[tokio::test]
    async fn neighbor_summary_reads_bypass_blocked_general_lane() {
        for rpc in [
            NeighborRibReadRpc::ListNeighbors,
            NeighborRibReadRpc::GetNeighborState,
        ] {
            let (rib_tx, mut rib_rx) = mpsc::channel(1);
            let (summary_tx, mut summary_rx) = mpsc::channel(1);
            let (svc, peer) = neighbor_rib_read_service(rpc, rib_tx);
            let svc = svc.with_rib_summary_queries(summary_tx);
            let rib = tokio::spawn(async move {
                let RibSummaryQuery::NeighborRibSnapshots {
                    peers,
                    comparison,
                    reply,
                    include_retained: _,
                } = summary_rx.recv().await.unwrap();
                assert_eq!(peers, [PeerId::from_addr("192.0.2.1".parse().unwrap())]);
                assert!(comparison.is_none());
                reply
                    .send(NeighborRibSnapshotResponse {
                        snapshots: vec![NeighborRibSnapshot {
                            peer: peers[0],
                            advertised_count: 7,
                            advertised_families: Vec::new(),
                            policy_stats: rustbgpd_rib::NeighborPolicyStats::default(),
                            outbound: rustbgpd_rib::PeerOutboundState {
                                rtc_memberships: None,
                                update_group: String::new(),
                                effective_distribution_mode: EffectiveDistributionMode::SingleBest,
                                selection_deferral: Vec::new(),
                                outbound_prefix_limits: Vec::new(),
                            },
                            remote_asn: None,
                            gr_retention: Vec::new(),
                            outbound_resync: rustbgpd_rib::OutboundResyncState::default(),
                        }],
                        retained: Vec::new(),
                        comparison: None,
                        peer_scope: PeerScope::capture(),
                    })
                    .unwrap();
            });
            let state = match rpc {
                NeighborRibReadRpc::ListNeighbors => svc
                    .list_neighbors(Request::new(proto::ListNeighborsRequest::default()))
                    .await
                    .unwrap()
                    .into_inner()
                    .neighbors
                    .remove(0),
                NeighborRibReadRpc::GetNeighborState => svc
                    .get_neighbor_state(Request::new(proto::GetNeighborStateRequest {
                        address: "192.0.2.1".into(),
                        ..Default::default()
                    }))
                    .await
                    .unwrap()
                    .into_inner(),
            };
            assert_eq!(state.prefixes_sent, Some(7));
            peer.await.unwrap();
            rib.await.unwrap();
            assert!(matches!(rib_rx.try_recv(), Err(TryRecvError::Empty)));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn neighbor_list_keeps_every_session_when_the_rib_times_out() {
        for full in [false, true] {
            let (peer_tx, mut peer_rx) = mpsc::channel(1);
            let (rib_tx, mut rib_rx) = mpsc::channel(1);
            let (tx, mut rx) = mpsc::channel(1);
            let (reply, _held) = oneshot::channel();
            if full {
                tx.send(RibSummaryQuery::NeighborRibSnapshots {
                    peers: Vec::new(),
                    comparison: None,
                    include_retained: RetainedRows::None,
                    reply,
                })
                .await
                .unwrap();
            }
            let svc = NeighborService::new(65001, AuthTier::OperatorOnly, peer_tx, rib_tx, None)
                .with_rib_summary_queries(tx);
            let actor = tokio::spawn(async move {
                while let Some(PeerManagerCommand::ListPeers { reply }) = peer_rx.recv().await {
                    let mut established = peer_info("192.0.2.1".parse().unwrap());
                    established.prefix_count = 17;
                    established.stale = false;
                    let mut stale = peer_info("192.0.2.2".parse().unwrap());
                    stale.stale = true;
                    reply
                        .send(vec![unbound_swp1(), stale, established])
                        .unwrap();
                }
            });

            let mut token = String::new();
            for first in [true, false] {
                let start = tokio::time::Instant::now();
                let page = svc
                    .list_neighbors(Request::new(proto::ListNeighborsRequest {
                        page_size: 2,
                        page_token: token,
                    }))
                    .await
                    .unwrap()
                    .into_inner();
                assert_eq!(page.rib_status(), proto::NeighborRibStatus::Timeout);
                assert_eq!(page.total_count, 3);
                token = page.next_page_token;
                if first {
                    assert_eq!(start.elapsed(), RIB_SNAPSHOT_TIMEOUT);
                    let [a, b] = &page.neighbors[..] else {
                        panic!("expected both addressed peers");
                    };
                    assert_eq!(a.config.as_ref().unwrap().address, "192.0.2.1");
                    assert_eq!(a.prefixes_received, 17);
                    assert!(!a.stale);
                    assert_eq!(b.config.as_ref().unwrap().address, "192.0.2.2");
                    assert!(b.stale);
                    assert_eq!(a.rib_status(), proto::NeighborRibStatus::Timeout);
                    assert_eq!(a.prefixes_sent, None);
                    assert_eq!(a.gr_retention_available, Some(false));
                    assert_eq!(a.prefixes_sent_pending, None);
                    assert_ne!(token, "");
                    let RibSummaryQuery::NeighborRibSnapshots { reply, .. } =
                        rx.try_recv().unwrap();
                    assert_eq!(reply.is_closed(), !full);
                } else {
                    assert!(start.elapsed().is_zero());
                    assert_eq!(token, "");
                    assert_eq!(page.neighbors.len(), 1);
                    assert_eq!(
                        page.neighbors[0].rib_status(),
                        proto::NeighborRibStatus::Unbound
                    );
                    assert_eq!(page.neighbors[0].config.as_ref().unwrap().interface, "swp1");
                }
            }
            assert!(matches!(rx.try_recv(), Err(TryRecvError::Empty)));
            assert!(matches!(rib_rx.try_recv(), Err(TryRecvError::Empty)));
            drop(svc);
            actor.await.unwrap();
        }
    }

    /// Both reads distinguish a stale unavailable observation from a fresh
    /// down session even though both report the placeholder Idle state.
    /// Break-to-red: dropping the stale flag or mapping a stale row to a
    /// different state collapses the two observations.
    #[tokio::test]
    async fn neighbor_reads_keep_stale_idle_distinct_from_fresh_down_idle() {
        let (peer_tx, mut peer_rx) = mpsc::channel(1);
        let (rib_tx, mut rib_rx) = mpsc::channel(1);
        let svc = NeighborService::new(65001, AuthTier::OperatorOnly, peer_tx, rib_tx, None);
        let fresh_addr: IpAddr = "192.0.2.1".parse().unwrap();
        let stale_addr: IpAddr = "192.0.2.2".parse().unwrap();
        let mut fresh = peer_info(fresh_addr);
        fresh.state = rustbgpd_fsm::SessionState::Idle;
        fresh.stale = false;
        let mut stale = peer_info(stale_addr);
        stale.state = rustbgpd_fsm::SessionState::Idle;
        stale.stale = true;
        let actor = tokio::spawn(async move {
            while let Some(command) = peer_rx.recv().await {
                match command {
                    PeerManagerCommand::ListPeers { reply } => {
                        reply.send(vec![fresh.clone(), stale.clone()]).unwrap();
                    }
                    PeerManagerCommand::GetPeerState { peer, reply } => {
                        let row = if peer.address == fresh_addr {
                            Some(fresh.clone())
                        } else if peer.address == stale_addr {
                            Some(stale.clone())
                        } else {
                            None
                        };
                        reply.send(row).unwrap();
                    }
                    _ => panic!("unexpected peer manager command"),
                }
            }
        });
        let rib = tokio::spawn(async move {
            while let Some(RibUpdate::QueryNeighborRibSnapshots { peers, reply, .. }) =
                rib_rx.recv().await
            {
                let snapshots = peers
                    .into_iter()
                    .map(crate::test_support::neighbor_rib_snapshot)
                    .collect();
                reply
                    .send(NeighborRibSnapshotResponse {
                        snapshots,
                        retained: Vec::new(),
                        comparison: None,
                        peer_scope: PeerScope::capture(),
                    })
                    .unwrap();
            }
        });

        let listed = svc
            .list_neighbors(Request::new(proto::ListNeighborsRequest::default()))
            .await
            .unwrap()
            .into_inner();
        let [fresh_row, stale_row] = &listed.neighbors[..] else {
            panic!("expected both addressed peers");
        };
        assert_eq!(fresh_row.state(), proto::SessionState::Idle);
        assert!(!fresh_row.stale);
        assert_eq!(stale_row.state(), proto::SessionState::Idle);
        assert!(stale_row.stale);

        for (address, expected_stale) in [(fresh_addr, false), (stale_addr, true)] {
            let single = svc
                .get_neighbor_state(Request::new(proto::GetNeighborStateRequest {
                    address: address.to_string(),
                    ..Default::default()
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(single.state(), proto::SessionState::Idle);
            assert_eq!(single.stale, expected_stale);
        }

        drop(svc);
        actor.await.unwrap();
        rib.await.unwrap();
    }

    /// A partial page excludes retention-only neighbors from its rows and
    /// total even after the RIB reported them on a complete earlier page.
    /// Break-to-red: reusing the first page's total or merging retained rows
    /// into a timeout page leaves the extra row or count.
    #[tokio::test(start_paused = true)]
    async fn neighbor_list_partial_page_excludes_retention_only_neighbors() {
        let (peer_tx, mut peer_rx) = mpsc::channel(1);
        let (rib_tx, mut rib_rx) = mpsc::channel(1);
        let svc = NeighborService::new(65001, AuthTier::OperatorOnly, peer_tx, rib_tx, None);
        let ordinary: IpAddr = "192.0.2.1".parse().unwrap();
        let ordinary_peer = PeerId::from_addr(ordinary);
        let retained_only = PeerId::from_addr("192.0.2.50".parse().unwrap());
        let actor = tokio::spawn(async move {
            while let Some(PeerManagerCommand::ListPeers { reply }) = peer_rx.recv().await {
                let mut row = peer_info(ordinary);
                row.prefix_count = 17;
                row.stale = false;
                reply.send(vec![row]).unwrap();
            }
        });
        let rib = tokio::spawn(async move {
            let Some(RibUpdate::QueryNeighborRibSnapshots {
                reply,
                include_retained,
                ..
            }) = rib_rx.recv().await
            else {
                panic!("expected RIB snapshots");
            };
            assert_eq!(include_retained, RetainedRows::All);
            let mut snapshot = crate::test_support::neighbor_rib_snapshot(ordinary_peer);
            snapshot.advertised_count = 7;
            let retained = crate::test_support::neighbor_rib_snapshot(retained_only);
            reply
                .send(NeighborRibSnapshotResponse {
                    snapshots: vec![snapshot],
                    retained: vec![retained],
                    comparison: None,
                    peer_scope: PeerScope::capture(),
                })
                .unwrap();
            // Hold the continuation's query past the snapshot deadline.
            let _late = rib_rx.recv().await;
            std::future::pending::<()>().await;
        });

        let first = svc
            .list_neighbors(Request::new(proto::ListNeighborsRequest {
                page_size: 1,
                page_token: String::new(),
            }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(first.rib_status(), proto::NeighborRibStatus::Available);
        assert_eq!(first.total_count, 2);
        assert_eq!(first.neighbors.len(), 1);
        assert_eq!(
            first.neighbors[0].config.as_ref().unwrap().address,
            "192.0.2.1"
        );
        assert_ne!(first.next_page_token, "");

        let started = tokio::time::Instant::now();
        let partial = svc
            .list_neighbors(Request::new(proto::ListNeighborsRequest {
                page_size: 1,
                page_token: first.next_page_token,
            }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(partial.rib_status(), proto::NeighborRibStatus::Timeout);
        assert_eq!(started.elapsed(), RIB_SNAPSHOT_TIMEOUT);
        assert!(
            partial.neighbors.is_empty(),
            "partial page kept a retention-only row: {:?}",
            partial.neighbors
        );
        assert_eq!(
            partial.total_count, 1,
            "partial total must exclude retention-only neighbors"
        );

        drop(svc);
        rib.abort();
        actor.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn neighbor_list_distinguishes_missing_retained_rows_from_an_empty_rib() {
        let (peer_tx, mut peer_rx) = mpsc::channel(1);
        let (rib_tx, mut rib_rx) = mpsc::channel(1);
        let svc = NeighborService::new(65001, AuthTier::OperatorOnly, peer_tx, rib_tx, None);
        let actor = tokio::spawn(async move {
            while let Some(PeerManagerCommand::ListPeers { reply }) = peer_rx.recv().await {
                reply.send(Vec::new()).unwrap();
            }
        });
        let req = || Request::new(proto::ListNeighborsRequest::default());
        let partial = svc.list_neighbors(req()).await.unwrap().into_inner();
        assert_eq!(partial.neighbors.len(), 0);
        assert_eq!(partial.rib_status(), proto::NeighborRibStatus::Timeout);
        let _expired = rib_rx.recv().await.unwrap();
        let response = async {
            let Some(RibUpdate::QueryNeighborRibSnapshots {
                reply,
                include_retained: RetainedRows::All,
                ..
            }) = rib_rx.recv().await
            else {
                panic!("expected retained peers")
            };
            reply
                .send(NeighborRibSnapshotResponse {
                    snapshots: Vec::new(),
                    retained: Vec::new(),
                    comparison: None,
                    peer_scope: PeerScope::capture(),
                })
                .unwrap();
        };
        let (complete, ()) = tokio::join!(svc.list_neighbors(req()), response);
        assert_eq!(
            complete.unwrap().into_inner().rib_status(),
            proto::NeighborRibStatus::Available
        );
        drop(rib_rx);
        let page = svc.list_neighbors(req()).await.unwrap().into_inner();
        assert_eq!(page.rib_status(), proto::NeighborRibStatus::Unavailable);
        drop(svc);
        actor.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn neighbor_summary_reads_keep_admission_and_reply_deadline() {
        for rpc in [
            NeighborRibReadRpc::ListNeighbors,
            NeighborRibReadRpc::GetNeighborState,
        ] {
            for full in [false, true] {
                let (rib_tx, mut rib_rx) = mpsc::channel(1);
                let (summary_tx, mut summary_rx) = mpsc::channel(1);
                let (reply, _response) = oneshot::channel();
                if full {
                    summary_tx
                        .send(RibSummaryQuery::NeighborRibSnapshots {
                            peers: Vec::new(),
                            comparison: None,
                            reply,
                            include_retained: RetainedRows::None,
                        })
                        .await
                        .unwrap();
                }
                let (svc, peer) = neighbor_rib_read_service(rpc, rib_tx);
                let svc = svc.with_rib_summary_queries(summary_tx);
                let started = tokio::time::Instant::now();
                let row = invoke_neighbor_rib_read(&svc, rpc).await;
                assert_eq!(row.rib_status(), proto::NeighborRibStatus::Timeout);
                assert_eq!(row.prefixes_sent, None);
                assert_eq!(started.elapsed(), RIB_SNAPSHOT_TIMEOUT);
                peer.await.unwrap();
                let RibSummaryQuery::NeighborRibSnapshots { reply, .. } =
                    summary_rx.try_recv().unwrap();
                assert_eq!(reply.is_closed(), !full);
                assert!(summary_rx.try_recv().is_err());
                assert!(matches!(rib_rx.try_recv(), Err(TryRecvError::Empty)));
            }
        }
    }

    /// Load-bearing: restoring either RIB send mapping to `INTERNAL` makes
    /// both rows red after their peer-manager stage succeeds.
    #[tokio::test]
    async fn neighbor_rib_read_send_failures_are_unavailable() {
        for rpc in [
            NeighborRibReadRpc::ListNeighbors,
            NeighborRibReadRpc::GetNeighborState,
        ] {
            let (rib_tx, rib_rx) = mpsc::channel(1);
            drop(rib_rx);
            let (svc, peer) = neighbor_rib_read_service(rpc, rib_tx);
            let row = invoke_neighbor_rib_read(&svc, rpc).await;
            peer.await.unwrap();
            assert_eq!(row.rib_status(), proto::NeighborRibStatus::Unavailable);
            assert_eq!(row.prefixes_sent, None);
        }
    }

    /// Load-bearing: restoring either RIB reply-await mapping to `INTERNAL`
    /// makes both accepted-then-dropped rows red.
    #[tokio::test]
    async fn neighbor_rib_read_reply_drops_are_unavailable() {
        for rpc in [
            NeighborRibReadRpc::ListNeighbors,
            NeighborRibReadRpc::GetNeighborState,
        ] {
            let (rib_tx, mut rib_rx) = mpsc::channel(1);
            let (svc, peer) = neighbor_rib_read_service(rpc, rib_tx);
            let rib = tokio::spawn(async move {
                drop(rib_rx.recv().await.expect("RIB read command"));
            });
            let row = invoke_neighbor_rib_read(&svc, rpc).await;
            peer.await.unwrap();
            rib.await.unwrap();
            assert_eq!(row.rib_status(), proto::NeighborRibStatus::Unavailable);
            assert_eq!(row.prefixes_sent, None);
        }
    }

    fn intent_request(
        config: Option<proto::NeighborConfig>,
        paths: Option<Vec<&str>>,
    ) -> proto::AddNeighborRequest {
        proto::AddNeighborRequest {
            intent: Some(proto::NeighborCreateIntent {
                config,
                override_mask: paths.map(|paths| prost_types::FieldMask {
                    paths: paths.into_iter().map(str::to_string).collect(),
                }),
            }),
        }
    }

    #[tokio::test]
    async fn closed_coordinator_rejects_neighbor_before_actor_or_persistence() {
        let (peer_tx, mut peer_rx) = mpsc::channel(1);
        let (rib_tx, _rib_rx) = mpsc::channel(1);
        let (config_tx, mut config_rx) = mpsc::channel(1);
        let coordinator = RuntimeConfigCoordinator::new();
        coordinator.close();
        let service = NeighborService::with_runtime_config_coordinator(
            65001,
            AuthTier::OperatorOnly,
            peer_tx,
            rib_tx,
            Some(config_tx),
            coordinator,
            None,
        );
        let request = intent_request(
            Some(proto::NeighborConfig {
                address: "192.0.2.1".to_string(),
                remote_asn: 65002,
                ..Default::default()
            }),
            Some(Vec::new()),
        );

        let error = service
            .add_neighbor(Request::new(request))
            .await
            .unwrap_err();
        assert_eq!(error.code(), tonic::Code::Unavailable);
        assert!(matches!(peer_rx.try_recv(), Err(TryRecvError::Empty)));
        assert!(matches!(config_rx.try_recv(), Err(TryRecvError::Empty)));
    }

    #[derive(Clone, PartialEq, Message)]
    struct FrozenV064AddNeighborRequest {
        #[prost(message, optional, tag = "2")]
        intent: Option<FrozenV064NeighborCreateIntent>,
    }

    #[derive(Clone, PartialEq, Message)]
    struct FrozenV064NeighborCreateIntent {
        #[prost(message, optional, tag = "1")]
        config: Option<FrozenNeighborConfig>,
        #[prost(message, optional, tag = "2")]
        override_mask: Option<prost_types::FieldMask>,
    }

    #[derive(Clone, PartialEq, Message)]
    struct FrozenNeighborConfig {
        #[prost(string, tag = "1")]
        address: String,
        #[prost(uint32, tag = "2")]
        remote_asn: u32,
    }

    #[derive(Clone, PartialEq, Message)]
    struct FrozenPreIntentAddNeighborRequest {
        #[prost(message, optional, tag = "1")]
        config: Option<FrozenNeighborConfig>,
    }

    async fn acknowledge_owner_publication(
        rx: &mut mpsc::Receiver<PeerManagerCommand>,
        expected: ConfiguredOwnerPublicationOperation,
    ) {
        let PeerManagerCommand::ConfiguredOwnerPublication { operation, reply } =
            rx.recv().await.expect("publication command")
        else {
            panic!("expected configured-owner publication");
        };
        assert_eq!(operation, expected);
        reply
            .send(Ok(crate::peer_types::ConfiguredOwnerPublicationReceipt(1)))
            .unwrap();
    }

    #[tokio::test]
    async fn frozen_v064_intent_wire_is_accepted_unchanged() {
        let frozen = FrozenV064AddNeighborRequest {
            intent: Some(FrozenV064NeighborCreateIntent {
                config: Some(FrozenNeighborConfig {
                    address: "10.0.0.9".into(),
                    remote_asn: 65009,
                }),
                override_mask: Some(prost_types::FieldMask::default()),
            }),
        };
        let bytes = frozen.encode_to_vec();
        let request = proto::AddNeighborRequest::decode(bytes.as_slice()).unwrap();
        assert_eq!(request.encode_to_vec(), bytes);

        let (peer_tx, mut peer_rx) = mpsc::channel(1);
        let (rib_tx, _rib_rx) = mpsc::channel(1);
        let svc = NeighborService::new(65001, AuthTier::OperatorOnly, peer_tx, rib_tx, None);
        let call = tokio::spawn(async move { svc.add_neighbor(Request::new(request)).await });
        acknowledge_owner_publication(&mut peer_rx, ConfiguredOwnerPublicationOperation::Begin)
            .await;
        match peer_rx.recv().await.unwrap() {
            PeerManagerCommand::OwnedNeighborMutation {
                mutation: OwnedNeighborMutation::Add(spec),
                reply,
            } => {
                assert_eq!(spec.address.unwrap().to_string(), "10.0.0.9");
                assert_eq!(spec.remote_asn, 65009);
                reply.send(OwnedNeighborMutationOutcome::Success).unwrap();
            }
            _ => panic!("expected owned neighbor add"),
        }
        acknowledge_owner_publication(
            &mut peer_rx,
            ConfiguredOwnerPublicationOperation::Publish(
                crate::peer_types::ConfiguredOwnerPublicationReceipt(1),
            ),
        )
        .await;
        call.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn pre_intent_wire_is_refused_after_authorization_and_before_mutation() {
        let bytes = FrozenPreIntentAddNeighborRequest {
            config: Some(FrozenNeighborConfig {
                address: "10.0.0.9".into(),
                remote_asn: 65009,
            }),
        }
        .encode_to_vec();
        let request = proto::AddNeighborRequest::decode(bytes.as_slice()).unwrap();
        assert!(request.intent.is_none());

        let (peer_tx, mut peer_rx) = mpsc::channel(1);
        let (rib_tx, _rib_rx) = mpsc::channel(1);
        let (config_tx, mut config_rx) = mpsc::channel(1);
        let svc = NeighborService::new(
            65001,
            AuthTier::SensitiveRead,
            peer_tx,
            rib_tx,
            Some(config_tx),
        );
        let error = svc
            .add_neighbor(Request::new(request.clone()))
            .await
            .unwrap_err();
        assert_eq!(error.code(), tonic::Code::PermissionDenied);
        assert!(matches!(peer_rx.try_recv(), Err(TryRecvError::Empty)));
        assert!(matches!(config_rx.try_recv(), Err(TryRecvError::Empty)));

        let (peer_tx, mut peer_rx) = mpsc::channel(1);
        let (rib_tx, _rib_rx) = mpsc::channel(1);
        let (config_tx, mut config_rx) = mpsc::channel(1);
        let svc = NeighborService::new(
            65001,
            AuthTier::OperatorOnly,
            peer_tx,
            rib_tx,
            Some(config_tx),
        );
        let error = svc.add_neighbor(Request::new(request)).await.unwrap_err();
        assert_eq!(error.code(), tonic::Code::InvalidArgument);
        assert!(
            error
                .message()
                .contains("intent is required; populate intent.config")
        );
        assert!(matches!(peer_rx.try_recv(), Err(TryRecvError::Empty)));
        assert!(matches!(config_rx.try_recv(), Err(TryRecvError::Empty)));
    }

    #[tokio::test]
    async fn invalid_intent_fails_before_mutation() {
        let (peer_tx, mut peer_rx) = mpsc::channel(4);
        let (rib_tx, _rib_rx) = mpsc::channel(1);
        let (config_tx, mut config_rx) = mpsc::channel(4);
        let svc = NeighborService::new(
            65001,
            AuthTier::OperatorOnly,
            peer_tx,
            rib_tx,
            Some(config_tx),
        );
        let config = proto::NeighborConfig {
            address: "10.0.0.9".into(),
            remote_asn: 65009,
            ..Default::default()
        };
        let mut invalid_asn = config.clone();
        invalid_asn.remote_asn = 0;
        let mut invalid_hold_time = config.clone();
        invalid_hold_time.hold_time = 2;
        let requests = [
            proto::AddNeighborRequest::default(),
            intent_request(None, Some(Vec::new())),
            intent_request(Some(config), None),
            intent_request(Some(invalid_asn), Some(Vec::new())),
            intent_request(Some(invalid_hold_time), Some(Vec::new())),
        ];
        for (request, expected) in requests.into_iter().zip([
            "intent is required",
            "intent.config is required",
            "intent.override_mask is required",
            "remote_asn must be > 0",
            "hold_time must be 0 or >= 3",
        ]) {
            let error = tokio::time::timeout(
                Duration::from_millis(100),
                svc.add_neighbor(Request::new(request)),
            )
            .await
            .expect("malformed request must fail before actor dispatch")
            .unwrap_err();
            assert_eq!(error.code(), tonic::Code::InvalidArgument);
            assert!(error.message().contains(expected), "{error}");
            assert!(matches!(peer_rx.try_recv(), Err(TryRecvError::Empty)));
            assert!(matches!(config_rx.try_recv(), Err(TryRecvError::Empty)));
        }
    }

    /// `remote_asn_mode` on create: EXTERNAL and INTERNAL require a zero
    /// `remote_asn`, the zero rejection applies only to NUMERIC/UNSPECIFIED,
    /// and an unknown mode is refused, all before any mutation.
    #[tokio::test]
    async fn create_validates_remote_asn_mode_before_mutation() {
        let config = |remote_asn: u32, mode: i32| proto::NeighborConfig {
            address: "10.0.0.9".into(),
            remote_asn,
            remote_asn_mode: mode,
            ..Default::default()
        };
        let external = proto::RemoteAsnMode::External as i32;
        let internal = proto::RemoteAsnMode::Internal as i32;
        let numeric = proto::RemoteAsnMode::Numeric as i32;
        for (config, expected) in [
            (
                config(65009, external),
                "remote_asn must be 0 with remote_asn_mode EXTERNAL",
            ),
            (
                config(65009, internal),
                "remote_asn must be 0 with remote_asn_mode INTERNAL",
            ),
            (config(0, numeric), "remote_asn must be > 0"),
            (config(0, 0), "remote_asn must be > 0"),
            (config(0, 9), "unknown remote_asn_mode 9"),
        ] {
            // Mutation-red: dropping the mode check sends the spec on.
            let error = parse_presence_aware_create(proto::NeighborCreateIntent {
                config: Some(config),
                override_mask: Some(prost_types::FieldMask::default()),
            })
            .unwrap_err();
            assert_eq!(error.code(), tonic::Code::InvalidArgument);
            assert!(error.message().contains(expected), "{error}");
        }
        for (mode, expected) in [
            (external, RemoteAsnMode::External),
            (internal, RemoteAsnMode::Internal),
        ] {
            let spec = parse_presence_aware_create(proto::NeighborCreateIntent {
                config: Some(config(0, mode)),
                override_mask: Some(prost_types::FieldMask::default()),
            })
            .unwrap();
            assert_eq!(spec.remote_asn_mode, expected);
            assert_eq!(spec.remote_asn, 0);
        }
        let spec = parse_presence_aware_create(proto::NeighborCreateIntent {
            config: Some(config(65009, 0)),
            override_mask: Some(prost_types::FieldMask::default()),
        })
        .unwrap();
        assert_eq!(spec.remote_asn_mode, RemoteAsnMode::Numeric);
    }

    /// ADR-0142: an empty address with an interface creates an
    /// interface-only neighbor, carrying its `remote_asn_mode`; an empty
    /// address without one is still refused.
    #[test]
    fn an_empty_address_with_an_interface_creates_an_interface_only_neighbor() {
        let config = |address: &str, interface: &str| proto::NeighborConfig {
            address: address.into(),
            interface: interface.into(),
            remote_asn_mode: proto::RemoteAsnMode::External as i32,
            ..Default::default()
        };
        // Mutation-red: parsing the address unconditionally refuses it.
        let spec = parse_presence_aware_create(proto::NeighborCreateIntent {
            config: Some(config("", "swp1")),
            override_mask: Some(prost_types::FieldMask::default()),
        })
        .unwrap();
        assert_eq!(spec.address, None);
        assert_eq!(spec.interface.as_deref(), Some("swp1"));
        assert_eq!(spec.remote_asn_mode, RemoteAsnMode::External);
        let error = parse_presence_aware_create(proto::NeighborCreateIntent {
            config: Some(config("", "")),
            override_mask: Some(prost_types::FieldMask::default()),
        })
        .unwrap_err();
        assert_eq!(error.code(), tonic::Code::InvalidArgument);
        let error = parse_presence_aware_create(proto::NeighborCreateIntent {
            config: Some(config("10.0.0.9", "swp1")),
            override_mask: Some(prost_types::FieldMask::default()),
        })
        .unwrap_err();
        assert!(error.message().contains("interface-only"), "{error}");
    }

    /// A create's interface is trimmed, as the delete and membership
    /// selectors trim theirs, so all three name the same neighbor.
    #[test]
    fn a_create_trims_its_interface_like_the_selectors() {
        let spec = parse_presence_aware_create(proto::NeighborCreateIntent {
            config: Some(proto::NeighborConfig {
                interface: " swp1 ".into(),
                remote_asn_mode: proto::RemoteAsnMode::External as i32,
                ..Default::default()
            }),
            override_mask: Some(prost_types::FieldMask::default()),
        })
        .unwrap();
        // Mutation-red: storing the raw value keeps the padding.
        assert_eq!(spec.interface.as_deref(), Some("swp1"));
        assert_eq!(spec.address, None);
    }

    /// `DeleteNeighbor` with an empty address and an interface deletes that
    /// interface's interface-only neighbor, bound or not: the stanza removal
    /// is staged first, then the owned mutation names the interface. No
    /// bound address is looked up.
    #[tokio::test]
    async fn delete_neighbor_by_interface_deletes_the_interface_only_neighbor() {
        let (peer_mgr_tx, mut peer_mgr_rx) = mpsc::channel(16);
        let (rib_tx, _rib_rx) = mpsc::channel(16);
        let (config_tx, mut config_rx) = mpsc::channel(16);
        let svc = NeighborService::new(
            65001,
            AuthTier::OperatorOnly,
            peer_mgr_tx,
            rib_tx,
            Some(config_tx),
        );
        let call = tokio::spawn(async move {
            svc.delete_neighbor(Request::new(proto::DeleteNeighborRequest {
                address: String::new(),
                interface: "swp1".into(),
            }))
            .await
        });
        // Mutation-red: selecting the bound address first asks for the
        // neighbor rows instead of staging the stanza removal.
        let staged = match config_rx.recv().await.unwrap() {
            ConfigEvent::InterfaceOnlyNeighborDeleted { interface, ack } => {
                assert_eq!(interface, "swp1");
                ack.unwrap()
            }
            _ => panic!("expected InterfaceOnlyNeighborDeleted"),
        };
        let staged = tokio::spawn(staged.accept());
        acknowledge_owner_publication(&mut peer_mgr_rx, ConfiguredOwnerPublicationOperation::Begin)
            .await;
        match peer_mgr_rx.recv().await.unwrap() {
            PeerManagerCommand::OwnedNeighborMutation {
                mutation: OwnedNeighborMutation::DeleteInterfaceOnly(interface),
                reply,
            } => {
                assert_eq!(interface, "swp1");
                assert!(reply.send(OwnedNeighborMutationOutcome::Success).is_ok());
            }
            _ => panic!("expected the interface-only delete"),
        }
        assert!(staged.await.unwrap(), "the staged write must be committed");
        acknowledge_owner_publication(
            &mut peer_mgr_rx,
            ConfiguredOwnerPublicationOperation::Publish(
                crate::peer_types::ConfiguredOwnerPublicationReceipt(1),
            ),
        )
        .await;
        call.await.unwrap().unwrap();
    }

    /// The interface-only lifecycle refusals keep their status codes.
    #[test]
    fn interface_only_lifecycle_errors_map_to_their_status_codes() {
        for (error, code) in [
            (
                PeerLifecycleError::Precondition("needs CAP_NET_RAW".into()),
                tonic::Code::FailedPrecondition,
            ),
            (
                PeerLifecycleError::InterfaceOnlyExists("swp1".into()),
                tonic::Code::AlreadyExists,
            ),
            (
                PeerLifecycleError::InterfaceOnlyNotFound("swp1".into()),
                tonic::Code::NotFound,
            ),
        ] {
            assert_eq!(peer_lifecycle_error_status(error).code(), code);
        }
    }

    /// Reads round-trip the configured intent: a non-numeric mode reports
    /// `remote_asn` 0, never the session's number, which is reported as the
    /// negotiated session's `remote_asn`.
    #[test]
    fn reads_report_the_configured_mode_and_the_negotiated_asn() {
        let mut info = peer_info("10.0.0.9".parse().unwrap());
        info.remote_asn = 65009; // learned from OPEN
        info.negotiated_session = Some(crate::test_support::negotiated_session("127.0.0.1", None));
        info.negotiated_remote_asn = Some(65009);
        for (mode, proto_mode, asn) in [
            (RemoteAsnMode::Numeric, proto::RemoteAsnMode::Numeric, 65009),
            (RemoteAsnMode::External, proto::RemoteAsnMode::External, 0),
            (RemoteAsnMode::Internal, proto::RemoteAsnMode::Internal, 0),
        ] {
            info.remote_asn_mode = mode;
            let state = peer_info_to_proto(&info);
            let config = state.config.unwrap();
            // Mutation-red: reporting info.remote_asn for every mode leaks
            // the session number into the configured intent.
            assert_eq!(config.remote_asn, asn, "{mode:?}");
            assert_eq!(config.remote_asn_mode, proto_mode as i32);
            assert_eq!(state.negotiated_session.unwrap().remote_asn, Some(65009));
        }
    }

    #[test]
    fn neighbor_local_address_parses_on_create_and_round_trips_on_read() {
        let mut cfg = proto::NeighborConfig {
            address: "10.255.0.3".into(),
            remote_asn: 65001,
            local_address: Some("10.255.0.1".into()),
            ..Default::default()
        };
        let intent = proto::NeighborCreateIntent {
            config: Some(cfg.clone()),
            override_mask: Some(prost_types::FieldMask::default()),
        };
        let parsed = parse_presence_aware_create(intent).unwrap();
        assert_eq!(parsed.local_address, Some("10.255.0.1".parse().unwrap()));

        // Invalid syntax is rejected before peer-manager mutation.
        cfg.local_address = Some("not-an-ip".into());
        let err = parse_presence_aware_create(proto::NeighborCreateIntent {
            config: Some(cfg),
            override_mask: Some(prost_types::FieldMask::default()),
        })
        .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("local_address"));

        // Read response preserves configured local_address and omits when absent.
        let mut info = peer_info("10.255.0.3".parse().unwrap());
        assert_eq!(
            peer_info_to_proto(&info).config.unwrap().local_address,
            None
        );
        info.local_address = Some("10.255.0.1".parse().unwrap());
        assert_eq!(
            peer_info_to_proto(&info)
                .config
                .unwrap()
                .local_address
                .as_deref(),
            Some("10.255.0.1")
        );
    }

    #[test]
    fn interface_only_rows_report_identity_learned_address_and_discovery() {
        use crate::peer_types::InterfaceOnlyState;
        let mut bound = peer_info("fe80::2".parse().unwrap());
        bound.interface = Some("swp1".into());
        bound.interface_only = Some(InterfaceOnlyState {
            discovery: NeighborDiscoveryState::Bound,
            learned_address: Some("fe80::2".parse().unwrap()),
        });
        let state = peer_info_to_proto(&bound);
        let config = state.config.unwrap();
        assert_eq!(
            (config.address.as_str(), config.interface.as_str()),
            ("", "swp1")
        );
        assert_eq!(state.learned_peer_address, "fe80::2");
        assert_eq!(
            state.discovery_state,
            proto::NeighborDiscoveryState::Bound as i32
        );

        for (discovery, expected) in [
            (
                NeighborDiscoveryState::InterfaceMissing,
                proto::NeighborDiscoveryState::InterfaceMissing,
            ),
            (
                NeighborDiscoveryState::LinkDown,
                proto::NeighborDiscoveryState::LinkDown,
            ),
            (
                NeighborDiscoveryState::AwaitingDiscovery,
                proto::NeighborDiscoveryState::AwaitingDiscovery,
            ),
        ] {
            let mut unbound = bound.clone();
            unbound.interface_only = Some(InterfaceOnlyState {
                discovery,
                learned_address: None,
            });
            let state = peer_info_to_proto(&unbound);
            assert_eq!(state.config.unwrap().address, "");
            assert_eq!(state.learned_peer_address, "");
            assert_eq!(state.discovery_state, expected as i32);
        }
        // Every other neighbor keeps its address and reports no discovery.
        let state = peer_info_to_proto(&peer_info("10.0.0.9".parse().unwrap()));
        assert_eq!(state.config.unwrap().address, "10.0.0.9");
        assert_eq!(
            state.discovery_state,
            proto::NeighborDiscoveryState::Unspecified as i32
        );
    }

    fn unbound_swp1() -> PeerInfo {
        let mut info = peer_info(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED));
        info.interface = Some("swp1".into());
        info.interface_only = Some(crate::peer_types::InterfaceOnlyState {
            discovery: NeighborDiscoveryState::AwaitingDiscovery,
            learned_address: None,
        });
        info
    }

    /// An unbound interface-only neighbor has no RIB identity: it is listed
    /// after the addressed rows and never sent to the RIB.
    #[tokio::test]
    async fn list_neighbors_lists_an_unbound_interface_only_neighbor_last() {
        let (peer_tx, mut peer_rx) = mpsc::channel(16);
        let (rib_tx, mut rib_rx) = mpsc::channel(16);
        let svc = NeighborService::new(65001, AuthTier::OperatorOnly, peer_tx, rib_tx, None);
        let numbered = PeerId::from_addr("10.0.0.2".parse().unwrap());
        let peer_task = tokio::spawn(async move {
            let Some(PeerManagerCommand::ListPeers { reply }) = peer_rx.recv().await else {
                panic!("expected one peer snapshot");
            };
            reply
                .send(vec![unbound_swp1(), peer_info(numbered.addr())])
                .unwrap();
        });
        let rib_task = tokio::spawn(async move {
            let Some(RibUpdate::QueryNeighborRibSnapshots { peers, reply, .. }) =
                rib_rx.recv().await
            else {
                panic!("expected one RIB snapshot");
            };
            // Mutation-red: querying every row sends the unbound one too.
            assert_eq!(peers, vec![numbered]);
            reply
                .send(NeighborRibSnapshotResponse {
                    snapshots: vec![NeighborRibSnapshot {
                        peer: numbered,
                        advertised_count: 3,
                        advertised_families: Vec::new(),
                        policy_stats: rustbgpd_rib::NeighborPolicyStats::default(),
                        outbound: rustbgpd_rib::PeerOutboundState {
                            rtc_memberships: None,
                            update_group: String::new(),
                            effective_distribution_mode: EffectiveDistributionMode::AddPath,
                            selection_deferral: vec![],
                            outbound_prefix_limits: vec![],
                        },
                        remote_asn: None,
                        gr_retention: Vec::new(),
                        outbound_resync: rustbgpd_rib::OutboundResyncState::default(),
                    }],
                    retained: Vec::new(),
                    comparison: None,
                    peer_scope: PeerScope::capture(),
                })
                .unwrap();
        });
        let neighbors = svc
            .list_neighbors(Request::new(proto::ListNeighborsRequest::default()))
            .await
            .unwrap()
            .into_inner()
            .neighbors;
        peer_task.await.unwrap();
        rib_task.await.unwrap();
        let rows: Vec<(&str, &str)> = neighbors
            .iter()
            .map(|n| {
                let c = n.config.as_ref().unwrap();
                (c.address.as_str(), c.interface.as_str())
            })
            .collect();
        assert_eq!(rows, [("10.0.0.2", ""), ("", "swp1")]);
        assert_eq!(
            neighbors[1].discovery_state,
            proto::NeighborDiscoveryState::AwaitingDiscovery as i32
        );
    }

    /// An empty address with an interface selects that interface's
    /// interface-only neighbor: unbound, its row is the answer and actions
    /// need a bound address; bound, it reads through its learned address.
    #[tokio::test]
    async fn an_interface_selector_selects_the_interface_only_neighbor() {
        let (peer_tx, mut peer_rx) = mpsc::channel(4);
        let (svc, _rib_rx) = read_service(peer_tx);
        let responder = tokio::spawn(async move {
            let Some(PeerManagerCommand::ListPeers { reply }) = peer_rx.recv().await else {
                panic!("expected a peer snapshot");
            };
            reply.send(vec![unbound_swp1()]).unwrap();
            let Some(PeerManagerCommand::ListPeers { reply }) = peer_rx.recv().await else {
                panic!("expected a peer snapshot");
            };
            let mut bound = peer_info("fe80::2".parse().unwrap());
            bound.interface = Some("swp1".into());
            bound.interface_only = Some(crate::peer_types::InterfaceOnlyState {
                discovery: NeighborDiscoveryState::Bound,
                learned_address: Some("fe80::2".parse().unwrap()),
            });
            reply.send(vec![bound]).unwrap();
            let Some(PeerManagerCommand::GetPeerState { peer, .. }) = peer_rx.recv().await else {
                panic!("expected a lookup of the bound peer");
            };
            peer
        });
        // Mutation-red: the pre-ADR-0142 parser refuses an empty address.
        let unbound = svc
            .get_neighbor_state(Request::new(proto::GetNeighborStateRequest {
                interface: "swp1".into(),
                ..Default::default()
            }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            unbound.discovery_state,
            proto::NeighborDiscoveryState::AwaitingDiscovery as i32
        );
        let _ = svc
            .get_neighbor_state(Request::new(proto::GetNeighborStateRequest {
                interface: "swp1".into(),
                ..Default::default()
            }))
            .await;
        let looked_up = responder.await.unwrap();
        assert_eq!(
            looked_up,
            PeerKey::new("fe80::2".parse().unwrap(), Some("swp1".into()), None)
        );
    }

    /// An interface selector never reaches the every-peer form: an unbound
    /// interface-only neighbor is a failed precondition, an unknown interface
    /// is not found, and neither sends a command.
    #[tokio::test]
    async fn graceful_shutdown_with_an_interface_selector_never_broadcasts() {
        let (peer_tx, mut peer_rx) = mpsc::channel(4);
        let (rib_tx, _rib_rx) = mpsc::channel(1);
        let svc = NeighborService::new(65001, AuthTier::OperatorOnly, peer_tx, rib_tx, None);
        let responder = tokio::spawn(async move {
            let mut other_commands = 0;
            while let Some(command) = peer_rx.recv().await {
                if let PeerManagerCommand::ListPeers { reply } = command {
                    let _ = reply.send(vec![unbound_swp1()]);
                } else {
                    other_commands += 1;
                }
            }
            other_commands
        });
        for (interface, code) in [
            ("swp1", tonic::Code::FailedPrecondition),
            ("swp9", tonic::Code::NotFound),
        ] {
            // Mutation-red: treating an empty address as every peer sends
            // SetGracefulShutdown { peer: None }.
            let error = svc
                .set_graceful_shutdown(Request::new(proto::SetGracefulShutdownRequest {
                    vrf: None,
                    address: String::new(),
                    interface: interface.into(),
                    enabled: true,
                }))
                .await
                .unwrap_err();
            assert_eq!(error.code(), code, "{interface}: {error}");
        }
        drop(svc);
        assert_eq!(
            responder.await.unwrap(),
            0,
            "no command reaches the manager"
        );
    }

    #[tokio::test]
    async fn graceful_shutdown_maps_manager_refusals_to_their_status_codes() {
        for (reply_error, expected_code, expected_message) in [
            (
                crate::peer_types::SetGshutError::PeerNotFound(PeerKey::new(
                    "10.0.0.2".parse().unwrap(),
                    None,
                    None,
                )),
                tonic::Code::NotFound,
                "peer 10.0.0.2 not found",
            ),
            (
                crate::peer_types::SetGshutError::Unavailable(
                    "graceful-shutdown dispatch failed".to_owned(),
                ),
                tonic::Code::Unavailable,
                "graceful-shutdown dispatch failed",
            ),
        ] {
            let (peer_tx, mut peer_rx) = mpsc::channel(4);
            let (rib_tx, _rib_rx) = mpsc::channel(1);
            let svc = NeighborService::new(65001, AuthTier::OperatorOnly, peer_tx, rib_tx, None);
            let responder = tokio::spawn(async move {
                let Some(PeerManagerCommand::SetGracefulShutdown {
                    peer,
                    enabled,
                    reply,
                }) = peer_rx.recv().await
                else {
                    panic!("expected SetGracefulShutdown");
                };
                assert_eq!(
                    peer,
                    Some(PeerKey::new("10.0.0.2".parse().unwrap(), None, None))
                );
                assert!(enabled);
                let _ = reply.send(Err(reply_error));
            });
            let error = svc
                .set_graceful_shutdown(Request::new(proto::SetGracefulShutdownRequest {
                    vrf: None,
                    address: "10.0.0.2".into(),
                    interface: String::new(),
                    enabled: true,
                }))
                .await
                .unwrap_err();
            responder.await.unwrap();
            assert_eq!(error.code(), expected_code, "{error}");
            assert_eq!(error.message(), expected_message);
        }
    }

    #[tokio::test]
    async fn compare_address_on_an_unbound_interface_only_neighbor_is_refused() {
        let (svc, _roster, responder) = scoped_selector_service(&[], vec![unbound_swp1()]);
        let error = svc
            .get_neighbor_state(Request::new(proto::GetNeighborStateRequest {
                interface: "swp1".into(),
                compare_interface: "swp2".into(),
                ..Default::default()
            }))
            .await
            .unwrap_err();
        assert_eq!(error.code(), tonic::Code::InvalidArgument, "{error}");
        assert_eq!(
            error.message(),
            "compare_interface requires compare_address"
        );
        for request in [
            proto::GetNeighborStateRequest {
                interface: "swp1".into(),
                compare_address: "192.0.2.2".into(),
                ..Default::default()
            },
            proto::GetNeighborStateRequest {
                address: "fe80::3%swp1".into(),
                compare_address: "192.0.2.2".into(),
                ..Default::default()
            },
        ] {
            let error = svc
                .get_neighbor_state(Request::new(request))
                .await
                .unwrap_err();
            assert_eq!(error.code(), tonic::Code::FailedPrecondition, "{error}");
            assert_eq!(
                error.message(),
                "the interface-only neighbor on swp1 has no bound address to compare"
            );
        }
        drop(svc);
        assert_eq!(responder.await.unwrap(), (2, Vec::new()));
    }

    /// A service whose roster holds `keys`, and a peer manager that answers
    /// every `ListPeers` with `rows` and reports each other command's
    /// selected neighbor.
    fn scoped_selector_service(
        keys: &[(&str, &str)],
        rows: Vec<PeerInfo>,
    ) -> (
        NeighborService,
        crate::import_roster::ImportRosterPublisher,
        tokio::task::JoinHandle<(usize, Vec<PeerKey>)>,
    ) {
        let (peer_tx, mut peer_rx) = mpsc::channel(8);
        let (rib_tx, _rib_rx) = mpsc::channel(1);
        let publisher = crate::import_roster::test_support::publisher(
            keys.iter()
                .map(
                    |(address, interface)| crate::import_roster::ImportRosterPeer {
                        key: PeerKey::new(
                            address.parse().unwrap(),
                            Some((*interface).into()),
                            None,
                        ),
                        session_id: 1,
                        publication: tokio::sync::watch::channel(None).1,
                        rib_peer: rustbgpd_transport::RibPeerSlot::default(),
                    },
                )
                .collect(),
            Vec::new(),
        );
        let svc = NeighborService::new(65001, AuthTier::OperatorOnly, peer_tx, rib_tx, None)
            .with_peer_roster(publisher.reader());
        let responder = tokio::spawn(async move {
            let (mut snapshots, mut selected) = (0, Vec::new());
            while let Some(command) = peer_rx.recv().await {
                match command {
                    PeerManagerCommand::ListPeers { reply } => {
                        snapshots += 1;
                        let _ = reply.send(rows.clone());
                    }
                    PeerManagerCommand::DisablePeer { peer, reply, .. } => {
                        selected.push(peer);
                        let _ = reply.send(Ok(()));
                    }
                    PeerManagerCommand::GetPeerState { peer, reply } => {
                        selected.push(peer);
                        let _ = reply.send(None);
                    }
                    _ => panic!("unexpected peer-manager command"),
                }
            }
            (snapshots, selected)
        });
        (svc, publisher, responder)
    }

    fn bound_swp1(learned: &str) -> PeerInfo {
        let mut info = peer_info(learned.parse().unwrap());
        info.interface = Some("swp1".into());
        info.interface_only = Some(crate::peer_types::InterfaceOnlyState {
            discovery: NeighborDiscoveryState::Bound,
            learned_address: Some(learned.parse().unwrap()),
        });
        info
    }

    fn disable(address: &str, interface: &str) -> Request<proto::DisableNeighborRequest> {
        Request::new(proto::DisableNeighborRequest {
            address: address.into(),
            interface: interface.into(),
            ..Default::default()
        })
    }

    /// ADR-0142: `fe80::x%swp1` selects swp1's interface-only neighbor for
    /// any `x`, bound to another address or not bound at all, in both the
    /// address and the structured interface forms. A selector that a
    /// neighbor has exactly never consults the interface-only inventory.
    #[tokio::test]
    async fn a_scoped_selector_selects_the_interface_only_neighbor_for_any_address() {
        let bound = PeerKey::new("fe80::2".parse().unwrap(), Some("swp1".into()), None);
        let (svc, _roster, responder) =
            scoped_selector_service(&[("fe80::2", "swp1")], vec![bound_swp1("fe80::2")]);
        // Mutation-red: building the key exactly targets fe80::3%swp1.
        svc.disable_neighbor(disable("fe80::3%swp1", ""))
            .await
            .unwrap();
        svc.disable_neighbor(disable("fe80::3", "swp1"))
            .await
            .unwrap();
        let _ = svc
            .get_neighbor_state(Request::new(proto::GetNeighborStateRequest {
                address: "fe80::3%swp1".into(),
                ..Default::default()
            }))
            .await;
        // The learned address itself is an exact key: no inventory lookup.
        svc.disable_neighbor(disable("fe80::2%swp1", ""))
            .await
            .unwrap();
        drop(svc);
        let (snapshots, selected) = responder.await.unwrap();
        assert_eq!(selected, vec![bound.clone(); 4]);
        assert_eq!(snapshots, 3, "only the three missed selectors consult it");
    }

    #[tokio::test]
    async fn a_scoped_selector_reads_an_unbound_interface_only_neighbor() {
        let (svc, _roster, responder) = scoped_selector_service(&[], vec![unbound_swp1()]);
        let state = svc
            .get_neighbor_state(Request::new(proto::GetNeighborStateRequest {
                address: "fe80::3%swp1".into(),
                ..Default::default()
            }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            state.discovery_state,
            proto::NeighborDiscoveryState::AwaitingDiscovery as i32
        );
        let error = svc
            .disable_neighbor(disable("fe80::3%swp1", ""))
            .await
            .unwrap_err();
        assert_eq!(error.code(), tonic::Code::FailedPrecondition);
        drop(svc);
        assert_eq!(responder.await.unwrap(), (2, Vec::new()));
    }

    /// A static link-local neighbor keeps its exact selector, even when the
    /// inventory names an interface-only neighbor on the same interface;
    /// one on an interface without an interface-only neighbor is unchanged;
    /// and a bare link-local selector is still refused.
    #[tokio::test]
    async fn a_scoped_selector_prefers_an_exact_static_neighbor() {
        let exact = PeerKey::new("fe80::7".parse().unwrap(), Some("swp1".into()), None);
        let other = PeerKey::new("fe80::5".parse().unwrap(), Some("eth9".into()), None);
        let missing = PeerKey::new("fe80::6".parse().unwrap(), Some("eth9".into()), None);
        let (svc, _roster, responder) = scoped_selector_service(
            &[("fe80::7", "swp1"), ("fe80::5", "eth9")],
            vec![bound_swp1("fe80::2")],
        );
        // Mutation-red: consulting the inventory first selects fe80::2%swp1.
        svc.disable_neighbor(disable("fe80::7%swp1", ""))
            .await
            .unwrap();
        svc.disable_neighbor(disable("fe80::5%eth9", ""))
            .await
            .unwrap();
        // eth9 has no interface-only neighbor: the exact key is used.
        svc.disable_neighbor(disable("fe80::6%eth9", ""))
            .await
            .unwrap();
        let error = svc
            .disable_neighbor(disable("fe80::7", ""))
            .await
            .unwrap_err();
        assert_eq!(error.code(), tonic::Code::InvalidArgument);
        drop(svc);
        let (snapshots, selected) = responder.await.unwrap();
        assert_eq!(selected, vec![exact, other, missing]);
        assert_eq!(snapshots, 1, "only the missed fe80::6%eth9 consults it");
    }

    #[tokio::test]
    async fn an_action_on_an_unbound_interface_only_neighbor_is_a_failed_precondition() {
        let (peer_tx, mut peer_rx) = mpsc::channel(4);
        let (rib_tx, _rib_rx) = mpsc::channel(1);
        let svc = NeighborService::new(65001, AuthTier::OperatorOnly, peer_tx, rib_tx, None);
        let responder = tokio::spawn(async move {
            let Some(PeerManagerCommand::ListPeers { reply }) = peer_rx.recv().await else {
                panic!("expected a peer snapshot");
            };
            reply.send(vec![unbound_swp1()]).unwrap();
            assert!(
                peer_rx.recv().await.is_none(),
                "no action reaches the manager"
            );
        });
        let error = svc
            .disable_neighbor(Request::new(proto::DisableNeighborRequest {
                interface: "swp1".into(),
                ..Default::default()
            }))
            .await
            .unwrap_err();
        drop(svc);
        responder.await.unwrap();
        assert_eq!(error.code(), tonic::Code::FailedPrecondition);
        assert!(error.message().contains("no bound address"), "{error}");
    }

    #[derive(Clone, Copy, Debug)]
    enum SelectorAction {
        Enable,
        Disable,
        Reset,
        SoftResetIn,
        RefreshOutbound,
        ReplayOutbound,
        SetGracefulShutdown,
    }

    async fn invoke_selector_action(
        svc: &NeighborService,
        action: SelectorAction,
    ) -> Result<(), Status> {
        let interface = "swp1".to_string();
        match action {
            SelectorAction::Enable => svc
                .enable_neighbor(Request::new(proto::EnableNeighborRequest {
                    vrf: None,
                    address: String::new(),
                    interface,
                }))
                .await
                .map(|_| ()),
            SelectorAction::Disable => svc
                .disable_neighbor(Request::new(proto::DisableNeighborRequest {
                    vrf: None,
                    address: String::new(),
                    reason: String::new(),
                    interface,
                }))
                .await
                .map(|_| ()),
            SelectorAction::Reset => svc
                .reset_neighbor(Request::new(proto::ResetNeighborRequest {
                    vrf: None,
                    address: String::new(),
                    reason: String::new(),
                    interface,
                }))
                .await
                .map(|_| ()),
            SelectorAction::SoftResetIn => svc
                .soft_reset_in(Request::new(proto::SoftResetInRequest {
                    vrf: None,
                    address: String::new(),
                    families: Vec::new(),
                    interface,
                }))
                .await
                .map(|_| ()),
            SelectorAction::RefreshOutbound => svc
                .refresh_outbound(Request::new(proto::RefreshOutboundRequest {
                    vrf: None,
                    address: String::new(),
                    interface,
                }))
                .await
                .map(|_| ()),
            SelectorAction::ReplayOutbound => svc
                .replay_outbound(Request::new(proto::ReplayOutboundRequest {
                    address: String::new(),
                    interface,
                }))
                .await
                .map(|_| ()),
            SelectorAction::SetGracefulShutdown => svc
                .set_graceful_shutdown(Request::new(proto::SetGracefulShutdownRequest {
                    vrf: None,
                    address: String::new(),
                    enabled: true,
                    interface,
                }))
                .await
                .map(|_| ()),
        }
    }

    /// Every action RPC selects the interface-only neighbor by its empty
    /// address plus interface and refuses an unbound one before any action
    /// reaches the manager.
    #[tokio::test]
    async fn every_action_rpc_refuses_an_unbound_interface_only_neighbor() {
        for action in [
            SelectorAction::Enable,
            SelectorAction::Disable,
            SelectorAction::Reset,
            SelectorAction::SoftResetIn,
            SelectorAction::RefreshOutbound,
            SelectorAction::ReplayOutbound,
            SelectorAction::SetGracefulShutdown,
        ] {
            let (peer_tx, mut peer_rx) = mpsc::channel(4);
            let (rib_tx, _rib_rx) = mpsc::channel(1);
            let svc = NeighborService::new(65001, AuthTier::OperatorOnly, peer_tx, rib_tx, None);
            let responder = tokio::spawn(async move {
                let Some(PeerManagerCommand::ListPeers { reply }) = peer_rx.recv().await else {
                    panic!("expected a peer snapshot");
                };
                reply.send(vec![unbound_swp1()]).unwrap();
                assert!(
                    peer_rx.recv().await.is_none(),
                    "no action may reach the manager"
                );
            });
            let error = invoke_selector_action(&svc, action).await.unwrap_err();
            drop(svc);
            responder.await.unwrap();
            assert_eq!(
                error.code(),
                tonic::Code::FailedPrecondition,
                "{action:?}: {error}"
            );
            assert!(
                error.message().contains("no bound address"),
                "{action:?}: {error}"
            );
        }
    }

    #[test]
    fn create_mask_is_closed_atomic_and_authoritative() {
        assert_eq!(
            CREATE_OVERRIDE_PATHS,
            [
                "families",
                "required_families",
                "route_server_client",
                "per_client_best",
                "strict_role",
                "discard_path_attributes",
                "add_path_receive",
                "add_path_send",
                "add_path_send_max",
                "paths_limit_receive_max",
            ]
        );
        let base = proto::NeighborConfig {
            address: "10.0.0.9".into(),
            remote_asn: 65009,
            ..Default::default()
        };
        for paths in [
            vec!["unknown"],
            vec!["*"],
            vec!["families.child"],
            vec!["families", "families"],
            vec!["add_path_receive"],
        ] {
            let intent = intent_request(Some(base.clone()), Some(paths))
                .intent
                .unwrap();
            assert!(parse_presence_aware_create(intent).is_err());
        }
        for path in ["families", "required_families"] {
            let intent = intent_request(Some(base.clone()), Some(vec![path]))
                .intent
                .unwrap();
            assert!(parse_presence_aware_create(intent).is_err());
        }
        for (families, required_families) in [
            (vec!["ipv4_unicast".into()], Vec::new()),
            (Vec::new(), vec!["ipv4_unicast".into()]),
        ] {
            let config = proto::NeighborConfig {
                families,
                required_families,
                ..base.clone()
            };
            let intent = intent_request(Some(config), Some(Vec::new()))
                .intent
                .unwrap();
            assert!(parse_presence_aware_create(intent).is_err());
        }
        let mut contradictory = base;
        contradictory.route_server_client = true;
        let intent = intent_request(Some(contradictory), Some(Vec::new()))
            .intent
            .unwrap();
        assert!(parse_presence_aware_create(intent).is_err());
    }

    #[test]
    fn aggregate_zero_survives_wire_read_but_inherits_on_create() {
        use prost::Message as _;

        let mut info = peer_info("10.0.0.2".parse().unwrap());
        info.max_prefixes = None;
        let unlimited = peer_info_to_proto(&info).config.unwrap();
        info.max_prefixes = Some(0);
        let zero = peer_info_to_proto(&info).config.unwrap();
        assert_ne!(zero.encode_to_vec(), unlimited.encode_to_vec());
        assert_eq!(unlimited.max_prefixes, None);
        assert_eq!(zero.max_prefixes, Some(0));
        for (limit, expected) in [(None, None), (Some(0), None), (Some(5), Some(5))] {
            let config = proto::NeighborConfig {
                address: "10.0.0.2".into(),
                remote_asn: 65002,
                max_prefixes: limit,
                ..Default::default()
            };
            let intent = intent_request(Some(config), Some(Vec::new()))
                .intent
                .unwrap();
            let create = parse_presence_aware_create(intent).unwrap();
            assert_eq!(create.max_prefixes, expected);
        }
    }

    #[test]
    fn create_discard_attributes_preserves_presence_and_canonicalizes_values() {
        let base = proto::NeighborConfig {
            address: "10.0.0.9".into(),
            remote_asn: 65009,
            ..Default::default()
        };

        let omitted = parse_presence_aware_create(
            intent_request(Some(base.clone()), Some(Vec::new()))
                .intent
                .unwrap(),
        )
        .unwrap();
        assert_eq!(omitted.discard_path_attributes, None);

        let masked_empty = parse_presence_aware_create(
            intent_request(Some(base.clone()), Some(vec!["discard_path_attributes"]))
                .intent
                .unwrap(),
        )
        .unwrap();
        assert_eq!(masked_empty.discard_path_attributes, Some(Vec::new()));

        let canonical = parse_presence_aware_create(
            intent_request(
                Some(proto::NeighborConfig {
                    discard_path_attributes: vec![8, 4, 8],
                    ..base.clone()
                }),
                Some(vec!["discard_path_attributes"]),
            )
            .intent
            .unwrap(),
        )
        .unwrap();
        assert_eq!(canonical.discard_path_attributes, Some(vec![4, 8]));

        let unmasked = intent_request(
            Some(proto::NeighborConfig {
                discard_path_attributes: vec![4],
                ..base.clone()
            }),
            Some(Vec::new()),
        )
        .intent
        .unwrap();
        assert!(parse_presence_aware_create(unmasked).is_err());

        let overflow = intent_request(
            Some(proto::NeighborConfig {
                discard_path_attributes: vec![256],
                ..base
            }),
            Some(vec!["discard_path_attributes"]),
        )
        .intent
        .unwrap();
        let error = parse_presence_aware_create(overflow).unwrap_err();
        assert_eq!(error.code(), tonic::Code::InvalidArgument);
    }

    #[test]
    fn neighbor_read_projects_effective_discard_attributes() {
        let mut info = peer_info("192.0.2.1".parse().unwrap());
        info.discard_path_attributes = Arc::from([4, 8]);
        let output = peer_info_to_proto(&info);
        assert_eq!(output.config.unwrap().discard_path_attributes, vec![4, 8]);
    }

    #[test]
    fn create_mask_preserves_false_replacements_and_atomic_add_path_disable() {
        let config = proto::NeighborConfig {
            address: "10.0.0.9".into(),
            remote_asn: 65009,
            families: vec!["ipv6_unicast".into()],
            required_families: vec!["ipv6_unicast".into()],
            ..Default::default()
        };
        let intent = intent_request(
            Some(config),
            Some(vec![
                "families",
                "required_families",
                "route_server_client",
                "per_client_best",
                "strict_role",
                "add_path_receive",
                "add_path_send",
                "add_path_send_max",
                "paths_limit_receive_max",
            ]),
        )
        .intent
        .unwrap();
        let raw = parse_presence_aware_create(intent).unwrap();
        assert_eq!(raw.families, Some(vec![(Afi::Ipv6, Safi::Unicast)]));
        assert_eq!(
            raw.required_families,
            Some(vec![(Afi::Ipv6, Safi::Unicast)])
        );
        assert_eq!(raw.route_server_client, Some(false));
        assert_eq!(raw.per_client_best, Some(false));
        assert_eq!(raw.strict_role, Some(false));
        assert_eq!(
            raw.add_path,
            Some(NeighborCreateAddPath {
                receive: false,
                send: false,
                send_max: None,
                receive_max: None,
            })
        );
    }

    #[test]
    fn adr_index_reports_fully_shipped_boundary() {
        let index = include_str!("../../../docs/adr/README.md");
        assert!(index.contains(
            "| [0118](0118-presence-preserving-runtime-neighbor-create.md) | \
             Presence-preserving runtime neighbor creation | \
             Accepted — fully shipped | 2026-07-29 |"
        ));
        let adr =
            include_str!("../../../docs/adr/0118-presence-preserving-runtime-neighbor-create.md");
        assert!(
            adr.lines()
                .any(|line| line == "**Status:** Accepted — fully shipped")
        );
    }

    #[tokio::test]
    async fn update_group_comparison_rejects_link_local_before_actor_queries() {
        for (address, interface, compare_address, compare_interface) in [
            ("fe80::1", "eth0", "2001:db8::1", ""),
            ("2001:db8::1", "", "fe80::1", "eth0"),
            ("2001:db8::1", "", "", "eth0"),
        ] {
            let (peer_tx, mut peer_rx) = mpsc::channel(1);
            let (rib_tx, mut rib_rx) = mpsc::channel(1);
            let svc = NeighborService::new(65001, AuthTier::OperatorOnly, peer_tx, rib_tx, None);
            let request = Request::new(proto::GetNeighborStateRequest {
                vrf: None,
                address: address.into(),
                interface: interface.into(),
                compare_address: compare_address.into(),
                compare_interface: compare_interface.into(),
            });
            let error = tokio::select! {
                result = svc.get_neighbor_state(request) => result.unwrap_err(),
                _ = peer_rx.recv() => panic!("invalid request reached peer actor"),
            };
            assert_eq!(error.code(), tonic::Code::InvalidArgument);
            assert!(matches!(rib_rx.try_recv(), Err(TryRecvError::Empty)));
        }
    }

    /// Load-bearing: renumbering any additive negotiated-capability field
    /// breaks the exact source assertion below and the v1 message-graph gate.
    #[test]
    fn neighbor_observability_proto_fields_are_append_only() {
        let source = include_str!("../../../proto/rustbgpd.proto");
        assert!(source.contains("AuthenticationMode authentication = 27;"));
        assert!(source.contains("TcpAoState tcp_ao = 28;"));
        assert!(source.contains("TcpAoHealth tcp_ao_health = 29;"));
        assert!(source.contains("repeated TcpAoKeyState keys = 10;"));
        assert!(source.contains("message TcpAoKeyState {"));
        assert!(source.contains("EffectiveDistributionMode effective_distribution_mode = 30;"));
        assert!(source.contains("repeated SelectionDeferralFamilyState selection_deferral = 31;"));
        assert!(source.contains("message SelectionDeferralFamilyState {"));
        let paths_limit = source
            .split_once("message PathsLimitState {")
            .unwrap()
            .1
            .split_once("\n}")
            .unwrap()
            .0;
        assert!(paths_limit.contains("optional uint32 effective_send_limit = 6;"));
        assert!(source.contains("optional uint32 max_prefix_restart_seconds = 19;"));
        assert!(source.contains("string max_prefix_action = 38;"));
        assert!(source.contains("optional uint64 max_prefix_restart_remaining_millis = 39;"));
        assert!(source.contains("uint64 prefixes_received_ipv4 = 41;"));
        assert!(source.contains("uint64 prefixes_received_ipv6 = 42;"));
        // The legacy per-scope limit/headroom scalars were removed in favour
        // of inbound_prefix_limits; their numbers and names stay reserved.
        assert!(source.contains("reserved 43 to 48;"));
        for name in [
            "effective_max_prefixes",
            "effective_max_prefixes_ipv4",
            "effective_max_prefixes_ipv6",
            "max_prefix_headroom",
            "max_prefix_headroom_ipv4",
            "max_prefix_headroom_ipv6",
        ] {
            assert!(
                source.contains(&format!("\"{name}\"")),
                "{name} not reserved"
            );
        }
        assert!(source.contains("optional bool peer_route_refresh = 6;"));
        assert!(source.contains("optional bool peer_enhanced_route_refresh = 7;"));
        assert!(source.contains("optional bool peer_extended_message = 8;"));
        assert!(source.contains("optional uint32 outbound_max_message_bytes = 9;"));
        assert!(source.contains("Rfc8212PolicyStatus rfc8212_import_policy = 51;"));
        assert!(source.contains("Rfc8212PolicyStatus rfc8212_export_policy = 52;"));
        assert!(source.contains("EffectiveNeighborPosture effective_posture = 54;"));
        assert!(source.contains("AcceptedDynamicNeighborRange accepted_dynamic_range = 55;"));
        assert!(source.contains("message AcceptedDynamicNeighborRange {"));
        assert!(source.contains("string prefix = 1;"));
        assert!(source.contains("string peer_group = 2;"));
        assert!(source.contains("NEXT_HOP_OWNERSHIP_MODE_UNSPECIFIED = 0;"));
        assert!(source.contains("NEXT_HOP_OWNERSHIP_MODE_DISABLED = 1;"));
        assert!(source.contains("NEXT_HOP_OWNERSHIP_MODE_STRICT_PEER = 2;"));
    }

    /// Load-bearing proof for the ADR-0112 rolling-version contract:
    /// renumbering `UNSPECIFIED` off zero, or reordering the directional
    /// verdicts, silently reinterprets an older daemon's absent field as a
    /// real state. Both make this red before generated clients drift.
    #[test]
    fn rfc8212_policy_status_enum_reserves_zero_for_absent() {
        let source = include_str!("../../../proto/rustbgpd.proto");
        assert!(source.contains("RFC8212_POLICY_STATUS_UNSPECIFIED = 0;"));
        assert!(source.contains("RFC8212_POLICY_STATUS_UNKNOWN = 1;"));
        assert!(source.contains("RFC8212_POLICY_STATUS_NOT_REQUIRED = 2;"));
        assert!(source.contains("RFC8212_POLICY_STATUS_PRESENT = 3;"));
        assert!(source.contains("RFC8212_POLICY_STATUS_MISSING = 4;"));
        assert_eq!(proto::Rfc8212PolicyStatus::Unspecified as i32, 0);
    }

    /// A current daemon must never emit `UNSPECIFIED`: a client that sees it
    /// is entitled to conclude the serving daemon predates the field. Folding
    /// any determinate verdict onto zero makes this red.
    #[test]
    fn rfc8212_status_to_proto_never_emits_unspecified() {
        for status in [
            Rfc8212PolicyStatus::Unknown,
            Rfc8212PolicyStatus::NotRequired,
            Rfc8212PolicyStatus::Present,
            Rfc8212PolicyStatus::Missing,
        ] {
            let wire = rfc8212_status_to_proto(status);
            assert!(
                !matches!(wire, proto::Rfc8212PolicyStatus::Unspecified),
                "{status:?} mapped to {wire:?}"
            );
        }
        assert_eq!(
            rfc8212_status_to_proto(Rfc8212PolicyStatus::Missing),
            proto::Rfc8212PolicyStatus::Missing
        );
        assert_eq!(
            rfc8212_status_to_proto(Rfc8212PolicyStatus::Present),
            proto::Rfc8212PolicyStatus::Present
        );
        assert_eq!(
            rfc8212_status_to_proto(Rfc8212PolicyStatus::NotRequired),
            proto::Rfc8212PolicyStatus::NotRequired
        );
    }

    #[test]
    fn peer_lifecycle_errors_map_by_variant() {
        let peer = PeerKey::new("10.0.0.2".parse().unwrap(), None, None);
        let cases = [
            (
                PeerLifecycleError::AlreadyExists(peer.clone()),
                tonic::Code::AlreadyExists,
            ),
            (PeerLifecycleError::NotFound(peer), tonic::Code::NotFound),
            (
                PeerLifecycleError::Invalid("bad input".to_string()),
                tonic::Code::InvalidArgument,
            ),
            (
                PeerLifecycleError::RestartRequired("restart required".to_string()),
                tonic::Code::FailedPrecondition,
            ),
            (
                PeerLifecycleError::Internal("session failed".to_string()),
                tonic::Code::Internal,
            ),
            (
                PeerLifecycleError::DeadlineExceeded("reply lost".to_string()),
                tonic::Code::DeadlineExceeded,
            ),
            (
                PeerLifecycleError::Unavailable("session busy".to_string()),
                tonic::Code::Unavailable,
            ),
        ];

        for (error, code) in cases {
            assert_eq!(peer_lifecycle_error_status(error).code(), code);
        }
    }

    #[test]
    fn peer_key_rejects_link_local_without_interface() {
        let err = peer_key("fe80::1", "", None).unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("interface"));
    }

    #[test]
    fn peer_key_accepts_scoped_link_local() {
        // Structured and in-address scope select the same neighbor.
        for (address, interface) in [("fe80::1", "eth0"), ("fe80::1%eth0", "")] {
            let key = peer_key(address, interface, None).unwrap();
            assert_eq!(key.address, "fe80::1".parse::<IpAddr>().unwrap());
            assert_eq!(key.interface.as_deref(), Some("eth0"));
        }
    }

    #[test]
    fn peer_key_rejects_numbered_with_interface() {
        let err = peer_key("192.0.2.1", "eth0", None).unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("only valid"));
    }

    #[tokio::test]
    async fn dynamic_neighbor_placeholders_rejected_on_read_only_listener() {
        let (tx, mut rx) = mpsc::channel(16);
        let (rib_tx, _rib_rx) = mpsc::channel(16);
        let svc = NeighborService::new(65001, AuthTier::SensitiveRead, tx, rib_tx, None);

        let err = svc
            .add_dynamic_neighbor(Request::new(proto::AddDynamicNeighborRequest {
                range: None,
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);

        let err = svc
            .delete_dynamic_neighbor(Request::new(proto::DeleteDynamicNeighborRequest {
                prefix: "192.0.2.0/24".into(),
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);
        assert!(matches!(rx.try_recv(), Err(TryRecvError::Empty)));
    }

    #[tokio::test]
    async fn add_dynamic_neighbor_persists_after_runtime_success() {
        let (peer_mgr_tx, mut peer_mgr_rx) = mpsc::channel(16);
        let (rib_tx, _rib_rx) = mpsc::channel(16);
        let (config_tx, mut config_rx) = mpsc::channel(16);
        let svc = NeighborService::new(
            65001,
            AuthTier::OperatorOnly,
            peer_mgr_tx,
            rib_tx,
            Some(config_tx),
        );

        let mut call = tokio::spawn(async move {
            svc.add_dynamic_neighbor(Request::new(proto::AddDynamicNeighborRequest {
                range: Some(proto::DynamicNeighborRange {
                    prefix: "192.0.2.0/24".to_string(),
                    peer_group: "fabric".to_string(),
                    remote_asn: 65002,
                    description: "lab range".to_string(),
                }),
            }))
            .await
            .unwrap();
        });

        let staged = match config_rx.recv().await.unwrap() {
            ConfigEvent::DynamicNeighborAdded {
                prefix,
                peer_group,
                remote_asn,
                description,
                ack,
            } => {
                assert_eq!(prefix, "192.0.2.0/24");
                assert_eq!(peer_group, "fabric");
                assert_eq!(remote_asn, 65002);
                assert_eq!(description.as_deref(), Some("lab range"));
                assert!(
                    matches!(peer_mgr_rx.try_recv(), Err(TryRecvError::Empty)),
                    "the matcher must not change before the write is staged"
                );
                ack.unwrap()
            }
            _ => panic!("expected DynamicNeighborAdded"),
        };
        let staged = tokio::spawn(staged.accept());

        acknowledge_owner_publication(&mut peer_mgr_rx, ConfiguredOwnerPublicationOperation::Begin)
            .await;
        match peer_mgr_rx.recv().await.unwrap() {
            PeerManagerCommand::OwnedNeighborMutation {
                mutation:
                    OwnedNeighborMutation::DynamicAdd {
                        prefix,
                        peer_group,
                        remote_asn,
                        description,
                    },
                reply,
            } => {
                assert_eq!(prefix, "192.0.2.0/24");
                assert_eq!(peer_group, "fabric");
                assert_eq!(remote_asn, 65002);
                assert_eq!(description.as_deref(), Some("lab range"));
                assert!(
                    tokio::time::timeout(Duration::from_millis(20), &mut call)
                        .await
                        .is_err(),
                    "call must wait for the staged write to be committed"
                );
                reply.send(OwnedNeighborMutationOutcome::Success).unwrap();
            }
            _ => panic!("expected owned dynamic add"),
        }
        assert!(staged.await.unwrap(), "the staged write must be committed");
        acknowledge_owner_publication(
            &mut peer_mgr_rx,
            ConfiguredOwnerPublicationOperation::Publish(
                crate::peer_types::ConfiguredOwnerPublicationReceipt(1),
            ),
        )
        .await;
        call.await.unwrap();
    }

    #[tokio::test]
    async fn add_dynamic_neighbor_persist_failure_adds_no_range() {
        let (peer_mgr_tx, mut peer_mgr_rx) = mpsc::channel(16);
        let (rib_tx, _rib_rx) = mpsc::channel(16);
        let (config_tx, mut config_rx) = mpsc::channel(16);
        let svc = NeighborService::new(
            65001,
            AuthTier::OperatorOnly,
            peer_mgr_tx,
            rib_tx,
            Some(config_tx),
        );

        let call = tokio::spawn(async move {
            svc.add_dynamic_neighbor(Request::new(proto::AddDynamicNeighborRequest {
                range: Some(proto::DynamicNeighborRange {
                    prefix: "192.0.2.0/24".to_string(),
                    peer_group: "fabric".to_string(),
                    remote_asn: 65002,
                    description: "lab range".to_string(),
                }),
            }))
            .await
        });

        match config_rx.recv().await.unwrap() {
            ConfigEvent::DynamicNeighborAdded { ack, .. } => {
                ack.unwrap().fail_write("disk full");
            }
            _ => panic!("expected DynamicNeighborAdded"),
        }

        let err = call.await.unwrap().unwrap_err();
        assert_eq!(err.code(), tonic::Code::FailedPrecondition);
        assert!(err.message().contains("config persistence failed"));
        assert!(
            matches!(
                peer_mgr_rx.try_recv(),
                Err(TryRecvError::Empty | TryRecvError::Disconnected)
            ),
            "a rejected dynamic-range add must not touch the matcher"
        );
    }

    #[tokio::test]
    async fn add_dynamic_neighbor_unknown_peer_group_maps_not_found() {
        let (peer_mgr_tx, mut peer_mgr_rx) = mpsc::channel(16);
        let (rib_tx, _rib_rx) = mpsc::channel(16);
        let svc = NeighborService::new(65001, AuthTier::OperatorOnly, peer_mgr_tx, rib_tx, None);

        let call = tokio::spawn(async move {
            svc.add_dynamic_neighbor(Request::new(proto::AddDynamicNeighborRequest {
                range: Some(proto::DynamicNeighborRange {
                    prefix: "192.0.2.0/24".to_string(),
                    peer_group: "missing".to_string(),
                    remote_asn: 65002,
                    description: String::new(),
                }),
            }))
            .await
        });

        acknowledge_owner_publication(&mut peer_mgr_rx, ConfiguredOwnerPublicationOperation::Begin)
            .await;
        match peer_mgr_rx.recv().await.unwrap() {
            PeerManagerCommand::OwnedNeighborMutation {
                mutation: OwnedNeighborMutation::DynamicAdd { .. },
                reply,
            } => {
                reply
                    .send(OwnedNeighborMutationOutcome::RejectedNoEffect(
                        OwnedNeighborMutationError::Dynamic(DynamicRangeError::NotFound(
                            "peer_group \"missing\" not defined".to_string(),
                        )),
                    ))
                    .unwrap();
            }
            _ => panic!("expected owned dynamic add"),
        }

        acknowledge_owner_publication(
            &mut peer_mgr_rx,
            ConfiguredOwnerPublicationOperation::Discard(
                crate::peer_types::ConfiguredOwnerPublicationReceipt(1),
            ),
        )
        .await;
        let err = call.await.unwrap().unwrap_err();
        assert_eq!(err.code(), tonic::Code::NotFound);
    }

    #[test]
    fn dynamic_precondition_maps_failed_precondition_and_bad_input_stays_invalid() {
        assert_eq!(
            dynamic_range_error_status(DynamicRangeError::Precondition("pinned".to_string()))
                .code(),
            tonic::Code::FailedPrecondition
        );
        assert_eq!(
            dynamic_range_error_status(DynamicRangeError::Invalid("bad prefix".to_string())).code(),
            tonic::Code::InvalidArgument
        );
    }

    #[tokio::test]
    async fn add_dynamic_neighbor_restart_required_maps_failed_precondition() {
        let (peer_mgr_tx, mut peer_mgr_rx) = mpsc::channel(16);
        let (rib_tx, _rib_rx) = mpsc::channel(16);
        let svc = NeighborService::new(65001, AuthTier::OperatorOnly, peer_mgr_tx, rib_tx, None);

        let call = tokio::spawn(async move {
            svc.add_dynamic_neighbor(Request::new(proto::AddDynamicNeighborRequest {
                range: Some(proto::DynamicNeighborRange {
                    prefix: "192.0.2.0/24".to_string(),
                    peer_group: "rrdyn".to_string(),
                    remote_asn: 65001,
                    description: String::new(),
                }),
            }))
            .await
        });

        acknowledge_owner_publication(&mut peer_mgr_rx, ConfiguredOwnerPublicationOperation::Begin)
            .await;
        match peer_mgr_rx.recv().await.unwrap() {
            PeerManagerCommand::OwnedNeighborMutation {
                mutation: OwnedNeighborMutation::DynamicAdd { .. },
                reply,
            } => {
                reply
                    .send(OwnedNeighborMutationOutcome::RejectedNoEffect(
                        OwnedNeighborMutationError::Dynamic(DynamicRangeError::RestartRequired(
                            "this edit would enable RFC 4456 route reflection; restart".into(),
                        )),
                    ))
                    .unwrap();
            }
            _ => panic!("expected owned dynamic add"),
        }

        acknowledge_owner_publication(
            &mut peer_mgr_rx,
            ConfiguredOwnerPublicationOperation::Discard(
                crate::peer_types::ConfiguredOwnerPublicationReceipt(1),
            ),
        )
        .await;
        let err = call.await.unwrap().unwrap_err();
        assert_eq!(err.code(), tonic::Code::FailedPrecondition);
        assert!(err.message().contains("route reflection"), "{err:?}");
    }

    #[tokio::test]
    async fn owned_neighbor_gate_rejection_is_clean_and_precedes_actor_dispatch() {
        let (peer_mgr_tx, mut peer_mgr_rx) = mpsc::channel(1);
        let (rib_tx, _rib_rx) = mpsc::channel(1);
        let coordinator = RuntimeConfigCoordinator::new();
        let gate: ConfigMutationGateFn = std::sync::Arc::new(|operation| {
            Box::pin(async move {
                Err(crate::server::ConfigErrorReason::OutcomeUnknown
                    .refusal(format!("{operation} rejected by test gate")))
            })
        });
        let svc = NeighborService::with_runtime_config_coordinator(
            65001,
            AuthTier::OperatorOnly,
            peer_mgr_tx,
            rib_tx,
            None,
            coordinator.clone(),
            Some(gate),
        );
        let error = svc
            .delete_dynamic_neighbor(Request::new(proto::DeleteDynamicNeighborRequest {
                prefix: "192.0.2.0/24".to_string(),
            }))
            .await
            .unwrap_err();
        assert_eq!(
            crate::injection_service::error_info_reason(&error, tonic::Code::FailedPrecondition),
            "CONFIG_OUTCOME_UNKNOWN"
        );
        assert!(matches!(peer_mgr_rx.try_recv(), Err(TryRecvError::Empty)));
        assert!(coordinator.acquire().await.is_ok());
    }

    #[tokio::test]
    async fn fully_acknowledged_actor_compensation_is_clean() {
        let (peer_mgr_tx, mut peer_mgr_rx) = mpsc::channel(1);
        let (rib_tx, _rib_rx) = mpsc::channel(1);
        let coordinator = RuntimeConfigCoordinator::new();
        let svc = NeighborService::with_runtime_config_coordinator(
            65001,
            AuthTier::OperatorOnly,
            peer_mgr_tx,
            rib_tx,
            None,
            coordinator.clone(),
            None,
        );
        let call = tokio::spawn(async move {
            svc.delete_dynamic_neighbor(Request::new(proto::DeleteDynamicNeighborRequest {
                prefix: "192.0.2.0/24".to_string(),
            }))
            .await
        });
        acknowledge_owner_publication(&mut peer_mgr_rx, ConfiguredOwnerPublicationOperation::Begin)
            .await;
        let PeerManagerCommand::OwnedNeighborMutation { reply, .. } =
            peer_mgr_rx.recv().await.unwrap()
        else {
            panic!("expected owned neighbor mutation");
        };
        reply
            .send(OwnedNeighborMutationOutcome::FullyCompensated(
                OwnedNeighborMutationError::Dynamic(DynamicRangeError::NotFound(
                    "range disappeared before mutation".to_string(),
                )),
            ))
            .unwrap();
        acknowledge_owner_publication(
            &mut peer_mgr_rx,
            ConfiguredOwnerPublicationOperation::Discard(
                crate::peer_types::ConfiguredOwnerPublicationReceipt(1),
            ),
        )
        .await;
        let error = call.await.unwrap().unwrap_err();
        assert_eq!(error.code(), tonic::Code::NotFound);
        assert_eq!(
            error
                .metadata()
                .get("rustbgpd-runtime-config-outcome")
                .unwrap(),
            "fully-compensated"
        );
        assert_eq!(
            error.message(),
            "runtime effects were fully compensated; retry may repeat transient runtime changes: range disappeared before mutation"
        );
        let _released = tokio::time::timeout(Duration::from_secs(1), coordinator.acquire())
            .await
            .expect("compensated neighbor mutation must release the coordinator")
            .expect("coordinator must remain open");
    }

    #[tokio::test]
    async fn accepted_reply_loss_and_timeout_never_release_or_return() {
        for drop_reply in [true, false] {
            let (peer_mgr_tx, mut peer_mgr_rx) = mpsc::channel(1);
            let (rib_tx, _rib_rx) = mpsc::channel(1);
            let coordinator = RuntimeConfigCoordinator::new();
            let svc = NeighborService::with_runtime_config_coordinator(
                65001,
                AuthTier::OperatorOnly,
                peer_mgr_tx,
                rib_tx,
                None,
                coordinator.clone(),
                None,
            )
            .with_owned_actor_timeout(Duration::from_millis(20));
            let mut call = tokio::spawn(async move {
                svc.delete_dynamic_neighbor(Request::new(proto::DeleteDynamicNeighborRequest {
                    prefix: "192.0.2.0/24".to_string(),
                }))
                .await
            });
            acknowledge_owner_publication(
                &mut peer_mgr_rx,
                ConfiguredOwnerPublicationOperation::Begin,
            )
            .await;
            let PeerManagerCommand::OwnedNeighborMutation { reply, .. } =
                peer_mgr_rx.recv().await.unwrap()
            else {
                panic!("expected owned neighbor mutation");
            };
            if drop_reply {
                drop(reply);
            } else {
                tokio::spawn(async move {
                    std::future::pending::<()>().await;
                    drop(reply);
                });
            }
            assert!(
                tokio::time::timeout(Duration::from_millis(60), &mut call)
                    .await
                    .is_err(),
                "accepted actor ambiguity must never return an RPC result"
            );
            assert!(
                tokio::time::timeout(Duration::from_millis(20), coordinator.acquire())
                    .await
                    .is_err(),
                "accepted actor ambiguity must retain coordinator ownership"
            );
            call.abort();
        }
    }

    #[tokio::test(start_paused = true)]
    async fn publication_and_discard_reply_loss_keep_the_coordinator() {
        for clean_rejection in [false, true] {
            let (peer_mgr_tx, mut peer_mgr_rx) = mpsc::channel(1);
            let (rib_tx, _rib_rx) = mpsc::channel(1);
            let coordinator = RuntimeConfigCoordinator::new();
            let svc = NeighborService::with_runtime_config_coordinator(
                65001,
                AuthTier::OperatorOnly,
                peer_mgr_tx,
                rib_tx,
                None,
                coordinator.clone(),
                None,
            );
            let mut call = tokio::spawn(async move {
                svc.delete_dynamic_neighbor(Request::new(proto::DeleteDynamicNeighborRequest {
                    prefix: "192.0.2.0/24".into(),
                }))
                .await
            });
            acknowledge_owner_publication(
                &mut peer_mgr_rx,
                ConfiguredOwnerPublicationOperation::Begin,
            )
            .await;
            let PeerManagerCommand::OwnedNeighborMutation { reply, .. } =
                peer_mgr_rx.recv().await.unwrap()
            else {
                panic!("expected mutation");
            };
            reply
                .send(if clean_rejection {
                    OwnedNeighborMutationOutcome::RejectedNoEffect(
                        OwnedNeighborMutationError::Dynamic(DynamicRangeError::NotFound(
                            "missing".into(),
                        )),
                    )
                } else {
                    OwnedNeighborMutationOutcome::Success
                })
                .unwrap();
            let PeerManagerCommand::ConfiguredOwnerPublication { operation, reply } =
                peer_mgr_rx.recv().await.unwrap()
            else {
                panic!("expected final publication or clean discard");
            };
            let receipt = crate::peer_types::ConfiguredOwnerPublicationReceipt(1);
            assert_eq!(
                operation,
                if clean_rejection {
                    ConfiguredOwnerPublicationOperation::Discard(receipt)
                } else {
                    ConfiguredOwnerPublicationOperation::Publish(receipt)
                }
            );
            drop(reply);
            assert!(
                tokio::time::timeout(Duration::from_secs(1), &mut call)
                    .await
                    .is_err()
            );
            assert!(
                tokio::time::timeout(Duration::from_secs(1), coordinator.acquire())
                    .await
                    .is_err()
            );
            assert!(
                peer_mgr_rx.try_recv().is_err(),
                "lost publication must not trigger compensation"
            );
            call.abort();
        }
    }

    #[tokio::test(start_paused = true)]
    async fn canceled_neighbor_caller_keeps_publication_until_acknowledged() {
        let (peer_mgr_tx, mut peer_mgr_rx) = mpsc::channel(1);
        let (rib_tx, _rib_rx) = mpsc::channel(1);
        let coordinator = RuntimeConfigCoordinator::new();
        let svc = NeighborService::with_runtime_config_coordinator(
            65001,
            AuthTier::OperatorOnly,
            peer_mgr_tx,
            rib_tx,
            None,
            coordinator.clone(),
            None,
        );
        let call = tokio::spawn(async move {
            svc.delete_dynamic_neighbor(Request::new(proto::DeleteDynamicNeighborRequest {
                prefix: "192.0.2.0/24".into(),
            }))
            .await
        });
        acknowledge_owner_publication(&mut peer_mgr_rx, ConfiguredOwnerPublicationOperation::Begin)
            .await;
        let PeerManagerCommand::OwnedNeighborMutation { reply, .. } =
            peer_mgr_rx.recv().await.unwrap()
        else {
            panic!("expected mutation");
        };
        reply.send(OwnedNeighborMutationOutcome::Success).unwrap();
        let PeerManagerCommand::ConfiguredOwnerPublication { operation, reply } =
            peer_mgr_rx.recv().await.unwrap()
        else {
            panic!("expected final publication");
        };
        let receipt = crate::peer_types::ConfiguredOwnerPublicationReceipt(1);
        assert_eq!(
            operation,
            ConfiguredOwnerPublicationOperation::Publish(receipt)
        );
        call.abort();
        assert!(call.await.unwrap_err().is_cancelled());
        assert!(
            tokio::time::timeout(Duration::from_secs(1), coordinator.acquire())
                .await
                .is_err()
        );
        reply.send(Ok(receipt)).unwrap();
        let _released = tokio::time::timeout(Duration::from_secs(1), coordinator.acquire())
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn delete_dynamic_neighbor_persists_after_runtime_success() {
        let (peer_mgr_tx, mut peer_mgr_rx) = mpsc::channel(16);
        let (rib_tx, _rib_rx) = mpsc::channel(16);
        let (config_tx, mut config_rx) = mpsc::channel(16);
        let svc = NeighborService::new(
            65001,
            AuthTier::OperatorOnly,
            peer_mgr_tx,
            rib_tx,
            Some(config_tx),
        );

        let mut call = tokio::spawn(async move {
            svc.delete_dynamic_neighbor(Request::new(proto::DeleteDynamicNeighborRequest {
                prefix: "192.0.2.0/24".to_string(),
            }))
            .await
            .unwrap();
        });

        let staged = match config_rx.recv().await.unwrap() {
            ConfigEvent::DynamicNeighborDeleted { prefix, ack } => {
                assert_eq!(prefix, "192.0.2.0/24");
                assert!(
                    matches!(peer_mgr_rx.try_recv(), Err(TryRecvError::Empty)),
                    "the matcher must not change before the write is staged"
                );
                ack.unwrap()
            }
            _ => panic!("expected DynamicNeighborDeleted"),
        };
        let staged = tokio::spawn(staged.accept());

        acknowledge_owner_publication(&mut peer_mgr_rx, ConfiguredOwnerPublicationOperation::Begin)
            .await;
        match peer_mgr_rx.recv().await.unwrap() {
            PeerManagerCommand::OwnedNeighborMutation {
                mutation: OwnedNeighborMutation::DynamicDelete { prefix },
                reply,
            } => {
                assert_eq!(prefix, "192.0.2.0/24");
                assert!(
                    tokio::time::timeout(Duration::from_millis(20), &mut call)
                        .await
                        .is_err(),
                    "call must wait for the staged write to be committed"
                );
                reply.send(OwnedNeighborMutationOutcome::Success).unwrap();
            }
            _ => panic!("expected owned dynamic delete"),
        }
        assert!(staged.await.unwrap(), "the staged write must be committed");
        acknowledge_owner_publication(
            &mut peer_mgr_rx,
            ConfiguredOwnerPublicationOperation::Publish(
                crate::peer_types::ConfiguredOwnerPublicationReceipt(1),
            ),
        )
        .await;
        call.await.unwrap();
    }

    #[tokio::test]
    async fn delete_dynamic_neighbor_persist_failure_keeps_the_range() {
        let (peer_mgr_tx, mut peer_mgr_rx) = mpsc::channel(16);
        let (rib_tx, _rib_rx) = mpsc::channel(16);
        let (config_tx, mut config_rx) = mpsc::channel(16);
        let svc = NeighborService::new(
            65001,
            AuthTier::OperatorOnly,
            peer_mgr_tx,
            rib_tx,
            Some(config_tx),
        );

        let call = tokio::spawn(async move {
            svc.delete_dynamic_neighbor(Request::new(proto::DeleteDynamicNeighborRequest {
                prefix: "192.0.2.0/24".to_string(),
            }))
            .await
        });

        match config_rx.recv().await.unwrap() {
            ConfigEvent::DynamicNeighborDeleted { ack, .. } => {
                ack.unwrap().fail_write("disk full");
            }
            _ => panic!("expected DynamicNeighborDeleted"),
        }

        let err = call.await.unwrap().unwrap_err();
        assert_eq!(err.code(), tonic::Code::FailedPrecondition);
        assert!(err.message().contains("config persistence failed"));
        assert!(
            matches!(
                peer_mgr_rx.try_recv(),
                Err(TryRecvError::Empty | TryRecvError::Disconnected)
            ),
            "a rejected dynamic-range delete must not touch the matcher"
        );
    }

    #[tokio::test]
    async fn lifecycle_mutations_rejected_on_read_only_listener() {
        let (tx, mut rx) = mpsc::channel(16);
        let (rib_tx, _rib_rx) = mpsc::channel(16);
        let svc = NeighborService::new(65001, AuthTier::SensitiveRead, tx, rib_tx, None);

        let err = svc
            .delete_neighbor(Request::new(proto::DeleteNeighborRequest {
                address: "10.0.0.2".into(),
                interface: String::new(),
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);

        let err = svc
            .enable_neighbor(Request::new(proto::EnableNeighborRequest {
                vrf: None,
                address: "10.0.0.2".into(),
                interface: String::new(),
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);

        let err = svc
            .disable_neighbor(Request::new(proto::DisableNeighborRequest {
                vrf: None,
                address: "10.0.0.2".into(),
                interface: String::new(),
                reason: "maintenance".into(),
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);

        let err = svc
            .reset_neighbor(Request::new(proto::ResetNeighborRequest {
                vrf: None,
                address: "10.0.0.2".into(),
                interface: String::new(),
                reason: "maintenance".into(),
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);

        let err = svc
            .soft_reset_in(Request::new(proto::SoftResetInRequest {
                vrf: None,
                address: "10.0.0.2".into(),
                interface: String::new(),
                families: Vec::new(),
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);

        let err = svc
            .refresh_outbound(Request::new(proto::RefreshOutboundRequest {
                vrf: None,
                address: "10.0.0.2".into(),
                interface: String::new(),
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);

        let err = svc
            .replay_outbound(Request::new(proto::ReplayOutboundRequest {
                address: "10.0.0.2".into(),
                interface: String::new(),
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);

        let err = svc
            .set_graceful_shutdown(Request::new(proto::SetGracefulShutdownRequest {
                vrf: None,
                address: "10.0.0.2".into(),
                interface: String::new(),
                enabled: true,
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);

        assert!(matches!(rx.try_recv(), Err(TryRecvError::Empty)));
    }

    #[test]
    fn parse_families_proto_deduplicates() {
        let families = vec![
            "ipv4_unicast".to_string(),
            "ipv4_unicast".to_string(),
            "ipv6_unicast".to_string(),
            "ipv6_unicast".to_string(),
        ];
        let parsed = parse_families_proto(&families).unwrap();
        assert_eq!(
            parsed,
            vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)]
        );
    }

    #[test]
    fn parse_families_proto_accepts_and_emits_the_configured_vocabulary() {
        let labels = CONFIGURED_FAMILIES
            .iter()
            .map(|(label, _, _)| (*label).to_string())
            .collect::<Vec<_>>();
        let parsed = parse_families_proto(&labels).unwrap();
        let expected = CONFIGURED_FAMILIES
            .iter()
            .map(|(_, afi, safi)| (*afi, *safi))
            .collect::<Vec<_>>();

        assert_eq!(parsed, expected);
        assert_eq!(
            parsed
                .iter()
                .map(|(afi, safi)| family_to_string(*afi, *safi))
                .collect::<Vec<_>>(),
            labels
        );
    }

    #[test]
    fn parse_families_proto_rejects_noncanonical_metric_labels() {
        for label in ["bgpls", "bgpls_vpn"] {
            let error = parse_families_proto(&[label.to_string()]).unwrap_err();
            assert_eq!(error.code(), tonic::Code::InvalidArgument);
            assert!(error.message().contains("linkstate"));
        }
    }

    #[test]
    fn family_projection_preserves_out_of_vocabulary_pair_identity() {
        let evpn_on_ipv4 = family_to_string(Afi::Ipv4, Safi::Evpn);
        let multicast_on_ipv4 = family_to_string(Afi::Ipv4, Safi::Multicast);

        assert_eq!(evpn_on_ipv4, "afi_1_safi_70");
        assert_eq!(multicast_on_ipv4, "afi_1_safi_2");
        assert_ne!(evpn_on_ipv4, multicast_on_ipv4);
        assert_eq!(
            parse_families_proto(&[evpn_on_ipv4]).unwrap_err().code(),
            tonic::Code::InvalidArgument
        );
    }

    #[tokio::test]
    async fn soft_reset_in_deduplicates_requested_families() {
        let (peer_tx, mut peer_rx) = mpsc::channel(16);
        let (rib_tx, _rib_rx) = mpsc::channel(16);
        let svc = NeighborService::new(65001, AuthTier::OperatorOnly, peer_tx, rib_tx, None);

        tokio::spawn(async move {
            if let Some(PeerManagerCommand::SoftResetIn {
                families, reply, ..
            }) = peer_rx.recv().await
            {
                assert_eq!(
                    families,
                    vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)]
                );
                let _ = reply.send(Ok(()));
            }
        });

        let req = Request::new(proto::SoftResetInRequest {
            vrf: None,
            address: "10.0.0.2".into(),
            interface: String::new(),
            families: vec![
                "ipv4_unicast".into(),
                "ipv4_unicast".into(),
                "ipv6_unicast".into(),
                "ipv6_unicast".into(),
            ],
        });
        let resp = svc.soft_reset_in(req).await.unwrap();
        let _ = resp.into_inner();
    }

    /// Load-bearing API seam proof: dropping the interface-aware `PeerKey`,
    /// the RFC 9003 encoding, the empty-reason elision, or the lifecycle
    /// error mapping makes this test red.
    #[tokio::test]
    async fn reset_neighbor_dispatches_scoped_peer_with_encoded_reason() {
        let (peer_tx, mut peer_rx) = mpsc::channel(16);
        let (rib_tx, _rib_rx) = mpsc::channel(16);
        let svc = NeighborService::new(65001, AuthTier::OperatorOnly, peer_tx, rib_tx, None);

        tokio::spawn(async move {
            let Some(PeerManagerCommand::ResetPeer {
                peer,
                reason,
                reply,
            }) = peer_rx.recv().await
            else {
                panic!("expected ResetPeer");
            };
            assert_eq!(peer.address, "fe80::2".parse::<IpAddr>().unwrap());
            assert_eq!(peer.interface.as_deref(), Some("eth1"));
            let reason = reason.expect("non-empty reason is encoded");
            assert_eq!(
                rustbgpd_wire::notification::decode_shutdown_communication(&reason).unwrap(),
                "maintenance window"
            );
            let _ = reply.send(Ok(()));

            let Some(PeerManagerCommand::ResetPeer { reason, reply, .. }) = peer_rx.recv().await
            else {
                panic!("expected second ResetPeer");
            };
            assert!(reason.is_none(), "empty reason must send no communication");
            let _ = reply.send(Err(PeerLifecycleError::RestartRequired(
                "peer is administratively disabled".into(),
            )));

            let Some(PeerManagerCommand::ResetPeer { peer, reply, .. }) = peer_rx.recv().await
            else {
                panic!("expected third ResetPeer");
            };
            let _ = reply.send(Err(PeerLifecycleError::NotFound(peer)));
        });

        svc.reset_neighbor(Request::new(proto::ResetNeighborRequest {
            vrf: None,
            address: "fe80::2".into(),
            interface: "eth1".into(),
            reason: "maintenance window".into(),
        }))
        .await
        .unwrap();

        let err = svc
            .reset_neighbor(Request::new(proto::ResetNeighborRequest {
                vrf: None,
                address: "10.0.0.2".into(),
                interface: String::new(),
                reason: String::new(),
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::FailedPrecondition);

        let err = svc
            .reset_neighbor(Request::new(proto::ResetNeighborRequest {
                vrf: None,
                address: "10.0.0.3".into(),
                interface: String::new(),
                reason: String::new(),
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::NotFound);
    }

    /// Load-bearing API seam proof: removing the handler's interface-aware
    /// `PeerKey` dispatch or returning the protobuf default makes this test
    /// red before any CLI can falsely report success.
    #[tokio::test]
    async fn refresh_outbound_dispatches_scoped_peer_and_confirms_scheduling() {
        let (peer_tx, mut peer_rx) = mpsc::channel(16);
        let (rib_tx, _rib_rx) = mpsc::channel(16);
        let svc = NeighborService::new(65001, AuthTier::OperatorOnly, peer_tx, rib_tx, None);

        tokio::spawn(async move {
            let Some(PeerManagerCommand::RefreshOutbound { peer, reply }) = peer_rx.recv().await
            else {
                panic!("expected outbound refresh command");
            };
            assert_eq!(peer.address, "fe80::2".parse::<IpAddr>().unwrap());
            assert_eq!(peer.interface.as_deref(), Some("eth1"));
            let _ = reply.send(Ok(()));
        });

        let response = svc
            .refresh_outbound(Request::new(proto::RefreshOutboundRequest {
                vrf: None,
                address: "fe80::2".into(),
                interface: "eth1".into(),
            }))
            .await
            .unwrap()
            .into_inner();
        assert!(response.scheduled);
    }

    #[tokio::test]
    async fn replay_outbound_dispatches_scoped_peer_and_confirms_scheduling() {
        let (peer_tx, mut peer_rx) = mpsc::channel(16);
        let (rib_tx, _rib_rx) = mpsc::channel(16);
        let svc = NeighborService::new(65001, AuthTier::OperatorOnly, peer_tx, rib_tx, None);

        tokio::spawn(async move {
            let Some(PeerManagerCommand::ReplayOutbound { peer, reply }) = peer_rx.recv().await
            else {
                panic!("expected outbound replay command");
            };
            assert_eq!(peer.address, "fe80::2".parse::<IpAddr>().unwrap());
            assert_eq!(peer.interface.as_deref(), Some("eth1"));
            let _ = reply.send(Ok(()));
        });

        let response = svc
            .replay_outbound(Request::new(proto::ReplayOutboundRequest {
                address: "fe80::2".into(),
                interface: "eth1".into(),
            }))
            .await
            .unwrap()
            .into_inner();
        assert!(response.scheduled);
    }

    #[tokio::test]
    async fn replay_outbound_rejects_invalid_peer_without_dispatch() {
        let (peer_tx, mut peer_rx) = mpsc::channel(16);
        let (rib_tx, _rib_rx) = mpsc::channel(16);
        let svc = NeighborService::new(65001, AuthTier::OperatorOnly, peer_tx, rib_tx, None);
        let error = svc
            .replay_outbound(Request::new(proto::ReplayOutboundRequest {
                address: String::new(),
                interface: String::new(),
            }))
            .await
            .unwrap_err();
        assert_eq!(error.code(), tonic::Code::InvalidArgument);
        assert!(matches!(peer_rx.try_recv(), Err(TryRecvError::Empty)));
    }

    #[tokio::test]
    async fn replay_outbound_preserves_refusal_status_and_reason() {
        let (peer_tx, mut peer_rx) = mpsc::channel(16);
        let (rib_tx, _rib_rx) = mpsc::channel(16);
        let svc = NeighborService::new(65001, AuthTier::OperatorOnly, peer_tx, rib_tx, None);
        tokio::spawn(async move {
            let Some(PeerManagerCommand::ReplayOutbound { reply, .. }) = peer_rx.recv().await
            else {
                panic!("expected outbound replay command");
            };
            let _ = reply.send(Err(OutboundRefreshError::Unavailable(
                "outbound replay already running".into(),
            )));
        });
        let error = svc
            .replay_outbound(Request::new(proto::ReplayOutboundRequest {
                address: "192.0.2.1".into(),
                interface: String::new(),
            }))
            .await
            .unwrap_err();
        assert_eq!(error.code(), tonic::Code::Unavailable);
        assert_eq!(error.message(), "outbound replay already running");
    }

    #[test]
    fn outbound_refresh_errors_have_stable_status_codes() {
        let peer = PeerKey::new("192.0.2.1".parse().unwrap(), None, None);
        assert_eq!(
            outbound_refresh_error_status(OutboundRefreshError::PeerNotFound(peer.clone())).code(),
            tonic::Code::NotFound
        );
        assert_eq!(
            outbound_refresh_error_status(OutboundRefreshError::PeerUnavailable(peer)).code(),
            tonic::Code::FailedPrecondition
        );
        assert_eq!(
            outbound_refresh_error_status(OutboundRefreshError::ReplayUnsupported("no".into()))
                .code(),
            tonic::Code::FailedPrecondition
        );
        assert_eq!(
            outbound_refresh_error_status(OutboundRefreshError::Internal("boom".into())).code(),
            tonic::Code::Internal
        );
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "one responder fixture covers every RIB-owned snapshot field"
    )]
    async fn prefixes_sent_populated() {
        let (peer_tx, mut peer_rx) = mpsc::channel(16);
        let (rib_tx, mut rib_rx) = mpsc::channel(16);
        let svc = NeighborService::new(65001, AuthTier::OperatorOnly, peer_tx, rib_tx, None);

        let addr: std::net::IpAddr = "10.0.0.1".parse().unwrap();

        // Spawn responders
        tokio::spawn(async move {
            if let Some(PeerManagerCommand::GetPeerState { reply, .. }) = peer_rx.recv().await {
                let mut info = peer_info(addr);
                info.remote_asn = 65001;
                info.prefix_count = 5;
                info.families = vec![(Afi::Ipv4, Safi::Unicast)];
                info.export_policy_routes_permitted = 13;
                info.export_policy_routes_denied = 14;
                let _ = reply.send(Some(info));
            }
        });

        tokio::spawn(async move {
            while let Some(cmd) = rib_rx.recv().await {
                match cmd {
                    RibUpdate::QueryNeighborRibSnapshots {
                        peers,
                        comparison,
                        reply,
                        include_retained: _,
                    } => {
                        assert_eq!(peers, vec![PeerId::from_addr(addr)]);
                        assert!(comparison.is_none());
                        let _ = reply.send(NeighborRibSnapshotResponse {
                            snapshots: vec![NeighborRibSnapshot {
                                peer: PeerId::from_addr(addr),
                                advertised_count: 7,
                                advertised_families: Vec::new(),
                                policy_stats: rustbgpd_rib::NeighborPolicyStats {
                                    export_policy_routes_permitted: 3,
                                    export_policy_routes_denied: 4,
                                    ..Default::default()
                                },
                                outbound: rustbgpd_rib::PeerOutboundState {
                                    rtc_memberships: None,
                                    update_group: "group:0".to_string(),
                                    effective_distribution_mode: EffectiveDistributionMode::AddPath,
                                    selection_deferral: vec![
                                        rustbgpd_rib::SelectionDeferralPeerFamilyState {
                                            afi: Afi::Ipv4,
                                            safi: Safi::Unicast,
                                            active: true,
                                            waiter_state: "awaiting_eor".to_string(),
                                            waiter_session_id: Some(42),
                                            blocking_waiters: 2,
                                            remaining_millis: 1_500,
                                            release_reason: String::new(),
                                        },
                                    ],
                                    outbound_prefix_limits: vec![
                                        rustbgpd_rib::OutboundPrefixLimitFamilyState {
                                            family: "ipv4_unicast".to_string(),
                                            usage: 3,
                                            limit: Some(4),
                                            headroom: Some(1),
                                            blocking: false,
                                        },
                                    ],
                                },
                                remote_asn: None,
                                gr_retention: vec![rustbgpd_rib::GrRetentionFamilyState {
                                    afi: Afi::Ipv6,
                                    safi: Safi::Unicast,
                                    phase: rustbgpd_rib::GrRetentionPhase::Llgr,
                                    remaining_secs: Some(86_400),
                                    stale_routes: 12,
                                }],
                                outbound_resync: rustbgpd_rib::OutboundResyncState::default(),
                            }],
                            retained: Vec::new(),
                            comparison: None,
                            peer_scope: PeerScope::capture(),
                        });
                    }
                    _ => panic!("expected one aggregate RIB snapshot"),
                }
            }
        });

        let resp = svc
            .get_neighbor_state(Request::new(proto::GetNeighborStateRequest {
                address: "10.0.0.1".into(),
                interface: String::new(),
                ..Default::default()
            }))
            .await
            .unwrap()
            .into_inner();

        assert_eq!(resp.prefixes_sent, Some(7));
        // Export totals come from the neighbor row, keyed by full neighbor
        // identity, not from the RIB's address-keyed snapshot.
        assert_eq!(
            (
                resp.export_policy_routes_permitted,
                resp.export_policy_routes_denied
            ),
            (13, 14)
        );
        assert_eq!(resp.update_group, "group:0");
        assert_eq!(
            resp.effective_distribution_mode,
            proto::EffectiveDistributionMode::AddPath as i32
        );
        assert_eq!(resp.selection_deferral.len(), 1);
        assert_eq!(resp.selection_deferral[0].afi, Afi::Ipv4 as u32);
        assert_eq!(resp.selection_deferral[0].safi, Safi::Unicast as u32);
        assert!(resp.selection_deferral[0].active);
        assert_eq!(resp.selection_deferral[0].waiter_state, "awaiting_eor");
        assert_eq!(resp.selection_deferral[0].waiter_session_id, Some(42));
        assert_eq!(resp.selection_deferral[0].blocking_waiters, 2);
        assert_eq!(resp.selection_deferral[0].remaining_millis, 1_500);
        assert_eq!(resp.gr_retention_available, Some(true));
        assert_eq!(
            resp.gr_retention,
            vec![proto::GracefulRestartRetentionState {
                family: "ipv6_unicast".to_string(),
                phase: "llgr".to_string(),
                remaining_seconds: Some(86_400),
                stale_routes: Some(12),
            }]
        );
    }

    /// Load-bearing: restoring the former per-peer triple-query loop sends a
    /// second RIB command here, while this responder accepts exactly one
    /// aggregate request for both rows and fails it immediately.
    #[expect(clippy::too_many_lines, reason = "one aggregate multi-peer receipt")]
    #[tokio::test]
    async fn list_neighbors_uses_one_aggregate_rib_snapshot_for_all_peers() {
        let (peer_tx, mut peer_rx) = mpsc::channel(16);
        let (rib_tx, mut rib_rx) = mpsc::channel(16);
        let svc = NeighborService::new(65001, AuthTier::OperatorOnly, peer_tx, rib_tx, None);
        let second = PeerId::from_addr("10.0.0.2".parse().unwrap());
        let tenth = PeerId::from_addr("10.0.0.10".parse().unwrap());
        let link_local = PeerId::from_addr("fe80::1".parse().unwrap());

        let peer_task = tokio::spawn(async move {
            let Some(PeerManagerCommand::ListPeers { reply }) = peer_rx.recv().await else {
                panic!("ListNeighbors must request one peer-manager snapshot");
            };
            let mut eth1 = peer_info(link_local.addr());
            eth1.interface = Some("eth1".into());
            let mut eth0 = peer_info(link_local.addr());
            eth0.interface = Some("eth0".into());
            reply
                .send(vec![
                    peer_info(tenth.addr()),
                    peer_info(second.addr()),
                    eth1,
                    eth0,
                ])
                .unwrap();
        });
        let rib_task = tokio::spawn(async move {
            let Some(RibUpdate::QueryNeighborRibSnapshots {
                peers,
                comparison,
                reply,
                include_retained,
            }) = rib_rx.recv().await
            else {
                panic!("ListNeighbors must issue one aggregate RIB snapshot");
            };
            assert_eq!(peers, vec![second, tenth, link_local, link_local]);
            assert!(comparison.is_none());
            assert_eq!(
                include_retained,
                RetainedRows::All,
                "a neighbor list asks for retained peers"
            );
            let link_local_snapshot = NeighborRibSnapshot {
                peer: link_local,
                advertised_count: 11,
                advertised_families: Vec::new(),
                policy_stats: rustbgpd_rib::NeighborPolicyStats::default(),
                outbound: rustbgpd_rib::PeerOutboundState {
                    rtc_memberships: None,
                    update_group: "group:link-local".into(),
                    effective_distribution_mode: EffectiveDistributionMode::AddPath,
                    selection_deferral: vec![],
                    outbound_prefix_limits: vec![],
                },
                remote_asn: None,
                gr_retention: Vec::new(),
                outbound_resync: rustbgpd_rib::OutboundResyncState::default(),
            };
            reply
                .send(NeighborRibSnapshotResponse {
                    snapshots: vec![
                        NeighborRibSnapshot {
                            peer: second,
                            advertised_count: 7,
                            advertised_families: Vec::new(),
                            policy_stats: rustbgpd_rib::NeighborPolicyStats {
                                export_policy_routes_permitted: 3,
                                export_policy_routes_denied: 4,
                                ..Default::default()
                            },
                            outbound: rustbgpd_rib::PeerOutboundState {
                                rtc_memberships: None,
                                update_group: "group:7".into(),
                                effective_distribution_mode: EffectiveDistributionMode::AddPath,
                                selection_deferral: vec![],
                                outbound_prefix_limits: vec![],
                            },
                            remote_asn: None,
                            gr_retention: Vec::new(),
                            outbound_resync: rustbgpd_rib::OutboundResyncState::default(),
                        },
                        NeighborRibSnapshot {
                            peer: tenth,
                            advertised_count: 9,
                            advertised_families: Vec::new(),
                            policy_stats: rustbgpd_rib::NeighborPolicyStats {
                                export_policy_routes_permitted: 5,
                                export_policy_routes_denied: 6,
                                ..Default::default()
                            },
                            outbound: rustbgpd_rib::PeerOutboundState {
                                rtc_memberships: None,
                                update_group: "private:policy_peer_context".into(),
                                effective_distribution_mode:
                                    EffectiveDistributionMode::PerClientBest,
                                selection_deferral: vec![],
                                outbound_prefix_limits: vec![],
                            },
                            remote_asn: None,
                            gr_retention: Vec::new(),
                            outbound_resync: rustbgpd_rib::OutboundResyncState::default(),
                        },
                        // RIB identity is address-only and forbids this duplicate
                        // live topology; identical clones isolate comparator order.
                        link_local_snapshot.clone(),
                        link_local_snapshot,
                    ],
                    retained: Vec::new(),
                    comparison: None,
                    peer_scope: PeerScope::capture(),
                })
                .unwrap();
            assert!(matches!(rib_rx.try_recv(), Err(TryRecvError::Empty)));
        });

        let neighbors = svc
            .list_neighbors(Request::new(proto::ListNeighborsRequest::default()))
            .await
            .unwrap()
            .into_inner()
            .neighbors;
        peer_task.await.unwrap();
        rib_task.await.unwrap();
        assert_eq!(neighbors.len(), 4);
        let scoped = neighbors
            .iter()
            .map(|neighbor| {
                let config = neighbor.config.as_ref().unwrap();
                (config.address.as_str(), config.interface.as_str())
            })
            .collect::<Vec<_>>();
        assert_eq!(
            scoped,
            vec![
                ("10.0.0.2", ""),
                ("10.0.0.10", ""),
                ("fe80::1", "eth0"),
                ("fe80::1", "eth1"),
            ]
        );
        assert_eq!(neighbors[0].prefixes_sent, Some(7));
        // The RIB's address-keyed export stats are not projected (they would
        // merge fe80::1%eth0 and %eth1); the rows carry the neighbor's own.
        assert_eq!(neighbors[0].export_policy_routes_permitted, 0);
        assert_eq!(neighbors[0].update_group, "group:7");
        assert_eq!(neighbors[1].prefixes_sent, Some(9));
        assert_eq!(neighbors[1].export_policy_routes_denied, 0);
        assert_eq!(neighbors[1].update_group, "private:policy_peer_context");
        assert_eq!(
            neighbors[1].effective_distribution_mode,
            proto::EffectiveDistributionMode::PerClientBest as i32
        );
    }

    /// Inventory may arrive before a policy transition while its following
    /// RIB snapshot waits for settlement. Each stage retains its own budget.
    #[tokio::test(start_paused = true)]
    async fn list_neighbors_completes_after_staged_operator_and_rib_replies() {
        let (peer_tx, _peer_rx) = mpsc::channel(1);
        let (operator_tx, mut operator_rx) = mpsc::channel(1);
        let (svc, mut rib_rx) = read_service(peer_tx);
        let svc = svc.with_operator_queries(operator_tx);
        let first = PeerId::from_addr("10.0.0.1".parse().unwrap());
        let second = PeerId::from_addr("10.0.0.2".parse().unwrap());
        let started = tokio::time::Instant::now();
        let read = tokio::spawn(async move {
            svc.list_neighbors(Request::new(proto::ListNeighborsRequest::default()))
                .await
        });
        let Some(PeerManagerOperatorQuery::ListPeers { reply }) =
            tokio::time::timeout(Duration::from_secs(3), operator_rx.recv())
                .await
                .expect("neighbor inventory must use the operator lane")
                .map(|enqueued| enqueued.query)
        else {
            panic!("expected peer inventory");
        };
        assert!(rib_rx.try_recv().is_err());
        tokio::time::advance(Duration::from_millis(800)).await;
        reply
            .send(vec![peer_info(second.addr()), peer_info(first.addr())])
            .unwrap();
        let Some(RibUpdate::QueryNeighborRibSnapshots {
            peers,
            comparison,
            reply,
            include_retained: _,
        }) = tokio::time::timeout(Duration::from_secs(3), rib_rx.recv())
            .await
            .expect("RIB lookup must follow the inventory reply")
        else {
            panic!("expected aggregate neighbor snapshots");
        };
        assert_eq!(peers, vec![first, second]);
        assert!(comparison.is_none());
        assert_eq!(started.elapsed(), Duration::from_millis(800));
        // Model the atomic transition holding the second reply. This is
        // within the RIB stage's own 2 s budget, not a shared RPC deadline.
        tokio::time::advance(Duration::from_millis(1_100)).await;
        assert!(!read.is_finished());
        reply
            .send(NeighborRibSnapshotResponse {
                snapshots: vec![
                    NeighborRibSnapshot {
                        peer: first,
                        advertised_count: 7,
                        advertised_families: Vec::new(),
                        policy_stats: rustbgpd_rib::NeighborPolicyStats::default(),
                        outbound: empty_outbound_state(),
                        remote_asn: None,
                        gr_retention: Vec::new(),
                        outbound_resync: rustbgpd_rib::OutboundResyncState::default(),
                    },
                    NeighborRibSnapshot {
                        peer: second,
                        advertised_count: 9,
                        advertised_families: Vec::new(),
                        policy_stats: rustbgpd_rib::NeighborPolicyStats::default(),
                        outbound: empty_outbound_state(),
                        remote_asn: None,
                        gr_retention: Vec::new(),
                        outbound_resync: rustbgpd_rib::OutboundResyncState::default(),
                    },
                ],
                retained: Vec::new(),
                comparison: None,
                peer_scope: PeerScope::capture(),
            })
            .unwrap();
        let neighbors = read.await.unwrap().unwrap().into_inner().neighbors;
        assert_eq!(started.elapsed(), Duration::from_millis(1_900));
        assert_eq!(neighbors.len(), 2);
        assert_eq!(neighbors[0].config.as_ref().unwrap().address, "10.0.0.1");
        assert_eq!(neighbors[1].config.as_ref().unwrap().address, "10.0.0.2");
        assert_eq!(neighbors[0].prefixes_sent, Some(7));
        assert_eq!(neighbors[1].prefixes_sent, Some(9));
    }

    /// Load-bearing: broadly reclassifying RIB snapshot contract failures as
    /// actor unavailability changes this status away from `INTERNAL`.
    #[tokio::test]
    async fn list_neighbors_malformed_rib_snapshot_remains_internal() {
        let (peer_tx, mut peer_rx) = mpsc::channel(1);
        let (rib_tx, mut rib_rx) = mpsc::channel(1);
        let svc = NeighborService::new(65001, AuthTier::OperatorOnly, peer_tx, rib_tx, None);
        for reordered in [false, true] {
            let request = Request::new(proto::ListNeighborsRequest::default());
            let (result, ()) = tokio::join!(svc.list_neighbors(request), async {
                let PeerManagerCommand::ListPeers { reply } = peer_rx.recv().await.unwrap() else {
                    panic!("expected peer snapshot");
                };
                reply
                    .send(
                        ["192.0.2.1", "192.0.2.2"]
                            .map(|ip| peer_info(ip.parse().unwrap()))
                            .into(),
                    )
                    .unwrap();
                let RibUpdate::QueryNeighborRibSnapshots { peers, reply, .. } =
                    rib_rx.recv().await.unwrap()
                else {
                    panic!("expected RIB snapshot");
                };
                let snapshots = peers
                    .into_iter()
                    .rev()
                    .take(if reordered { 2 } else { 0 })
                    .map(|peer| NeighborRibSnapshot {
                        peer,
                        advertised_count: 7,
                        advertised_families: Vec::new(),
                        policy_stats: rustbgpd_rib::NeighborPolicyStats::default(),
                        outbound: empty_outbound_state(),
                        remote_asn: None,
                        gr_retention: Vec::new(),
                        outbound_resync: rustbgpd_rib::OutboundResyncState::default(),
                    })
                    .collect();
                reply
                    .send(NeighborRibSnapshotResponse {
                        snapshots,
                        retained: Vec::new(),
                        comparison: None,
                        peer_scope: PeerScope::capture(),
                    })
                    .unwrap();
            });
            let error = result.unwrap_err();
            assert_eq!(error.code(), tonic::Code::Internal);
            assert_eq!(
                error.message(),
                if reordered {
                    "RIB snapshot did not preserve requested neighbor order"
                } else {
                    "RIB snapshot did not include every requested neighbor"
                }
            );
        }
    }

    /// Load-bearing: broadly reclassifying a missing primary RIB row as actor
    /// unavailability changes this status away from `INTERNAL`.
    #[tokio::test]
    async fn get_neighbor_malformed_rib_snapshot_remains_internal() {
        let (peer_tx, mut peer_rx) = mpsc::channel(1);
        let (rib_tx, mut rib_rx) = mpsc::channel(1);
        let svc = NeighborService::new(65001, AuthTier::OperatorOnly, peer_tx, rib_tx, None);
        let addr: IpAddr = "192.0.2.1".parse().unwrap();
        let wrong = PeerId::from_addr("192.0.2.2".parse().unwrap());
        let peer = tokio::spawn(async move {
            let PeerManagerCommand::GetPeerState { reply, .. } = peer_rx.recv().await.unwrap()
            else {
                panic!("expected peer lookup");
            };
            reply.send(Some(peer_info(addr))).unwrap();
        });
        let rib = tokio::spawn(async move {
            let RibUpdate::QueryNeighborRibSnapshots { reply, .. } = rib_rx.recv().await.unwrap()
            else {
                panic!("expected RIB snapshot");
            };
            reply
                .send(NeighborRibSnapshotResponse {
                    snapshots: vec![NeighborRibSnapshot {
                        peer: wrong,
                        advertised_count: 0,
                        advertised_families: Vec::new(),
                        policy_stats: rustbgpd_rib::NeighborPolicyStats::default(),
                        outbound: empty_outbound_state(),
                        remote_asn: None,
                        gr_retention: Vec::new(),
                        outbound_resync: rustbgpd_rib::OutboundResyncState::default(),
                    }],
                    retained: Vec::new(),
                    comparison: None,
                    peer_scope: PeerScope::capture(),
                })
                .unwrap();
        });

        let error = svc
            .get_neighbor_state(Request::new(proto::GetNeighborStateRequest {
                address: addr.to_string(),
                ..Default::default()
            }))
            .await
            .unwrap_err();
        peer.await.unwrap();
        rib.await.unwrap();
        assert_eq!(error.code(), tonic::Code::Internal);
        assert_eq!(
            error.message(),
            "RIB snapshot did not include requested neighbor"
        );
    }

    /// Load-bearing: broadly reclassifying a missing comparison result as
    /// actor unavailability changes this status away from `INTERNAL`.
    #[tokio::test]
    async fn get_neighbor_missing_comparison_snapshot_remains_internal() {
        let (peer_tx, mut peer_rx) = mpsc::channel(1);
        let (rib_tx, mut rib_rx) = mpsc::channel(1);
        let svc = NeighborService::new(65001, AuthTier::OperatorOnly, peer_tx, rib_tx, None);
        let primary = PeerId::from_addr("192.0.2.1".parse().unwrap());
        let comparison = PeerId::from_addr("192.0.2.2".parse().unwrap());
        let peer = tokio::spawn(async move {
            for expected in [primary, comparison] {
                let PeerManagerCommand::GetPeerState { peer, reply } =
                    peer_rx.recv().await.expect("peer lookup")
                else {
                    panic!("expected peer lookup");
                };
                assert_eq!(peer.address, expected.addr());
                reply.send(Some(peer_info(expected.addr()))).unwrap();
            }
        });
        let rib = tokio::spawn(async move {
            let RibUpdate::QueryNeighborRibSnapshots {
                peers,
                comparison: comparison_pair,
                reply,
                include_retained: _,
            } = rib_rx.recv().await.expect("RIB snapshot")
            else {
                panic!("expected aggregate RIB snapshot");
            };
            assert_eq!(peers, vec![primary]);
            assert_eq!(comparison_pair, Some((primary, comparison)));
            reply
                .send(NeighborRibSnapshotResponse {
                    snapshots: vec![NeighborRibSnapshot {
                        peer: primary,
                        advertised_count: 0,
                        advertised_families: Vec::new(),
                        policy_stats: rustbgpd_rib::NeighborPolicyStats::default(),
                        outbound: empty_outbound_state(),
                        remote_asn: None,
                        gr_retention: Vec::new(),
                        outbound_resync: rustbgpd_rib::OutboundResyncState::default(),
                    }],
                    retained: Vec::new(),
                    comparison: None,
                    peer_scope: PeerScope::capture(),
                })
                .unwrap();
        });

        let error = svc
            .get_neighbor_state(Request::new(proto::GetNeighborStateRequest {
                address: primary.to_string(),
                compare_address: comparison.to_string(),
                ..Default::default()
            }))
            .await
            .unwrap_err();
        peer.await.unwrap();
        rib.await.unwrap();
        assert_eq!(error.code(), tonic::Code::Internal);
        assert_eq!(
            error.message(),
            "RIB snapshot did not include requested update-group comparison"
        );
    }

    /// A comparison read whose primary is absent reports `NotFound` and never
    /// falls back to a retention-only RIB row by address.
    /// Break-to-red: letting the comparison path reach the retained-row
    /// fallback returns that row instead of `NotFound`.
    #[tokio::test]
    async fn get_neighbor_primary_absent_with_comparison_does_not_fallback_to_retained_row() {
        let (peer_tx, mut peer_rx) = mpsc::channel(1);
        let (rib_tx, mut rib_rx) = mpsc::channel(1);
        let svc = NeighborService::new(65001, AuthTier::OperatorOnly, peer_tx, rib_tx, None);
        let primary_addr: IpAddr = "192.0.2.1".parse().unwrap();
        let primary = PeerId::from_addr(primary_addr);
        let peer = tokio::spawn(async move {
            let PeerManagerCommand::GetPeerState { peer, reply } =
                peer_rx.recv().await.expect("primary lookup")
            else {
                panic!("expected primary lookup");
            };
            assert_eq!(peer.address, primary_addr);
            reply.send(None).unwrap();
            assert!(matches!(peer_rx.try_recv(), Err(TryRecvError::Empty)));
        });
        let rib = tokio::spawn(async move {
            while let Some(RibUpdate::QueryNeighborRibSnapshots {
                reply,
                include_retained,
                ..
            }) = rib_rx.recv().await
            {
                assert_eq!(include_retained, RetainedRows::At(primary_addr));
                reply
                    .send(NeighborRibSnapshotResponse {
                        snapshots: Vec::new(),
                        retained: vec![crate::test_support::neighbor_rib_snapshot(primary)],
                        comparison: None,
                        peer_scope: PeerScope::capture(),
                    })
                    .unwrap();
            }
        });

        let error = svc
            .get_neighbor_state(Request::new(proto::GetNeighborStateRequest {
                address: primary_addr.to_string(),
                compare_address: "192.0.2.2".into(),
                ..Default::default()
            }))
            .await
            .unwrap_err();
        assert_eq!(error.code(), tonic::Code::NotFound);
        assert_eq!(error.message(), format!("peer {primary_addr} not found"));
        peer.await.unwrap();
        drop(svc);
        rib.await.unwrap();
    }

    /// Load-bearing: removing `RIB_SNAPSHOT_TIMEOUT` leaves the request
    /// pending, so the outer three-second guard expires instead of observing
    /// the production timeout status on the session row.
    #[tokio::test]
    async fn stalled_rib_snapshot_keeps_the_session() {
        let (peer_tx, mut peer_rx) = mpsc::channel(16);
        let (rib_tx, mut rib_rx) = mpsc::channel(16);
        let svc = NeighborService::new(65001, AuthTier::OperatorOnly, peer_tx, rib_tx, None);
        let addr: IpAddr = "10.0.0.1".parse().unwrap();
        tokio::spawn(async move {
            let Some(PeerManagerCommand::GetPeerState { reply, .. }) = peer_rx.recv().await else {
                panic!("expected peer lookup");
            };
            reply.send(Some(peer_info(addr))).unwrap();
        });
        tokio::spawn(async move {
            let Some(RibUpdate::QueryNeighborRibSnapshots { reply: _reply, .. }) =
                rib_rx.recv().await
            else {
                panic!("expected aggregate RIB snapshot");
            };
            std::future::pending::<()>().await;
        });

        let result = tokio::time::timeout(
            Duration::from_secs(3),
            svc.get_neighbor_state(Request::new(proto::GetNeighborStateRequest {
                address: addr.to_string(),
                ..Default::default()
            })),
        )
        .await
        .expect("production RIB timeout must finish before the test guard")
        .unwrap()
        .into_inner();
        assert_eq!(result.prefixes_sent, None);
        assert_eq!(result.rib_status(), proto::NeighborRibStatus::Timeout);
    }

    /// Load-bearing: the timeout includes mpsc admission, not only a reply
    /// after admission. Removing or moving it below `send` leaves this full
    /// capacity-one channel stuck until the outer three-second test guard.
    #[tokio::test]
    async fn saturated_rib_snapshot_channel_keeps_the_session() {
        let (peer_tx, mut peer_rx) = mpsc::channel(16);
        let (rib_tx, _rib_rx) = mpsc::channel(1);
        let (queued_reply, _queued_response) = oneshot::channel();
        rib_tx
            .send(RibUpdate::QueryLocRibCount {
                reply: queued_reply,
            })
            .await
            .unwrap();
        let svc = NeighborService::new(65001, AuthTier::OperatorOnly, peer_tx, rib_tx, None);
        let addr: IpAddr = "10.0.0.1".parse().unwrap();
        tokio::spawn(async move {
            let Some(PeerManagerCommand::GetPeerState { reply, .. }) = peer_rx.recv().await else {
                panic!("expected peer lookup");
            };
            reply.send(Some(peer_info(addr))).unwrap();
        });

        let result = tokio::time::timeout(
            Duration::from_secs(3),
            svc.get_neighbor_state(Request::new(proto::GetNeighborStateRequest {
                address: addr.to_string(),
                ..Default::default()
            })),
        )
        .await
        .expect("production RIB timeout must include channel admission")
        .unwrap()
        .into_inner();
        assert_eq!(result.prefixes_sent, None);
        assert_eq!(result.rib_status(), proto::NeighborRibStatus::Timeout);
    }

    #[tokio::test]
    #[rustfmt::skip]
    async fn comparison_validates_both_peers_then_uses_one_aggregate_rib_snapshot() {
        let (peer_tx, mut peer_rx) = mpsc::channel(16);
        let (rib_tx, mut rib_rx) = mpsc::channel(16);
        let svc = NeighborService::new(65001, AuthTier::OperatorOnly, peer_tx, rib_tx, None);
        let primary = PeerId::from_addr("10.0.0.1".parse().unwrap());
        let comparison = PeerId::from_addr("10.0.0.2".parse().unwrap());
        let peer_task = tokio::spawn(async move {
            for expected in [primary, comparison] {
                let Some(PeerManagerCommand::GetPeerState { peer, reply }) = peer_rx.recv().await else {
                    panic!("expected configured-peer validation");
                };
                assert_eq!(peer.address, expected.addr());
                reply.send(Some(peer_info(expected.addr()))).unwrap();
            }
        });
        let rib_task = tokio::spawn(async move {
            let Some(RibUpdate::QueryNeighborRibSnapshots { peers, comparison: comparison_pair, include_retained: _, reply })
                = rib_rx.recv().await else {
                panic!("comparison must use the aggregate RIB snapshot query");
            };
            assert_eq!(peers, vec![primary]);
            assert_eq!(comparison_pair, Some((primary, comparison)));
            reply.send(NeighborRibSnapshotResponse {
                snapshots: vec![NeighborRibSnapshot {
                    peer: primary,
                    advertised_count: 7,
                    advertised_families: Vec::new(),
                    policy_stats: rustbgpd_rib::NeighborPolicyStats {
                        export_policy_routes_permitted: 3,
                        export_policy_routes_denied: 4,
                        ..Default::default()
                    },
                    outbound: rustbgpd_rib::PeerOutboundState {
                        rtc_memberships: None,
                        update_group: "group:7".into(),
                        effective_distribution_mode: EffectiveDistributionMode::AddPath,
                        selection_deferral: vec![rustbgpd_rib::SelectionDeferralPeerFamilyState {
                            afi: Afi::Ipv4, safi: Safi::Unicast, active: true,
                            waiter_state: "awaiting_eor".into(), waiter_session_id: Some(42),
                            blocking_waiters: 2, remaining_millis: 1_500, release_reason: String::new(),
                        }],
                        outbound_prefix_limits: vec![rustbgpd_rib::OutboundPrefixLimitFamilyState {
                            family: "ipv4_unicast".into(), usage: 3, limit: Some(4),
                            headroom: Some(1), blocking: false,
                        }],
                    },
                    remote_asn: None,
                    gr_retention: Vec::new(),
                    outbound_resync: rustbgpd_rib::OutboundResyncState::default(),
                }],
                retained: Vec::new(),
                peer_scope: PeerScope::capture(),
                comparison: Some(UpdateGroupPeerComparison {
                    primary_update_group: "group:7".into(), verdict: UpdateGroupComparisonVerdict::Separate,
                    primary_membership: UpdateGroupComparisonMembership::Grouped,
                    comparison_membership: UpdateGroupComparisonMembership::SlowPeer,
                    differences: vec![
                        UpdateGroupComparisonDifference::SessionKind,
                        UpdateGroupComparisonDifference::PerClientBest,
                    ],
                }),
            }).unwrap();
        });
        let request = proto::GetNeighborStateRequest { address: primary.to_string(),
            compare_address: comparison.to_string(), ..Default::default() };
        let state = svc.get_neighbor_state(Request::new(request)).await.unwrap().into_inner();
        let result = state.update_group_comparison.unwrap();
        peer_task.await.unwrap();
        rib_task.await.unwrap();
        assert_eq!(state.update_group, "group:7");
        assert_eq!(state.prefixes_sent, Some(7));
        assert_eq!((state.export_policy_routes_permitted, state.export_policy_routes_denied), (0, 0));
        assert_eq!(state.effective_distribution_mode, proto::EffectiveDistributionMode::AddPath as i32);
        assert_eq!(state.selection_deferral.len(), 1);
        assert_eq!(state.selection_deferral[0].family, "ipv4_unicast");
        assert_eq!(state.outbound_prefix_limits.len(), 1);
        assert_eq!(result.verdict, proto::UpdateGroupComparisonVerdict::Separate as i32);
        assert_eq!(result.primary_membership, proto::UpdateGroupComparisonMembership::Grouped as i32);
        assert_eq!(result.comparison_membership, proto::UpdateGroupComparisonMembership::SlowPeer as i32);
        assert_eq!(
            result.differences,
            vec![
                proto::UpdateGroupComparisonDifference::SessionKind as i32,
                proto::UpdateGroupComparisonDifference::PerClientBest as i32,
            ]
        );
    }

    /// Each outbound-resync field maps from the RIB snapshot, and a current
    /// daemon reports explicit false presence rather than an older daemon's
    /// absence.
    #[test]
    fn rib_snapshot_maps_outbound_resync_state() {
        let mut snapshot = NeighborRibSnapshot {
            peer: PeerId::from_addr("10.0.0.1".parse().unwrap()),
            advertised_count: 7,
            advertised_families: vec![
                ((Afi::L2Vpn, Safi::Evpn), 5),
                ((Afi::Ipv4, Safi::MplsVpn), 3),
                ((Afi::Ipv4, Safi::Unicast), 7),
            ],
            policy_stats: rustbgpd_rib::NeighborPolicyStats::default(),
            outbound: rustbgpd_rib::PeerOutboundState {
                rtc_memberships: Some(0),
                update_group: "group:1".into(),
                effective_distribution_mode: EffectiveDistributionMode::Unknown,
                selection_deferral: Vec::new(),
                outbound_prefix_limits: Vec::new(),
            },
            remote_asn: None,
            gr_retention: Vec::new(),
            outbound_resync: rustbgpd_rib::OutboundResyncState {
                pending: true,
                dirty_secs: Some(42),
                advertised_count_pending: false,
                recovery_fallback: Some("daemon_limit"),
            },
        };
        let mut state = proto::NeighborState::default();
        apply_rib_snapshot(&mut state, &snapshot);
        assert_eq!(state.prefixes_sent, Some(7));
        let by_family = state.prefixes_sent_by_family.iter();
        assert_eq!(
            by_family
                .map(|row| (row.family.as_str(), row.count))
                .collect::<Vec<_>>(),
            [
                ("ipv4_unicast", 7),
                ("l3vpn_ipv4_unicast", 3),
                ("l2vpn_evpn", 5)
            ]
        );
        assert_eq!(state.rtc_memberships_received, Some(0));
        assert_eq!(state.outbound_resync_pending, Some(true));
        assert_eq!(state.outbound_dirty_seconds, Some(42));
        assert_eq!(state.update_group_recovery_fallback, "daemon_limit");
        assert_eq!(state.prefixes_sent_pending, Some(false));

        // A grouped member whose channel closed is unsettled without a retry.
        snapshot.outbound_resync = rustbgpd_rib::OutboundResyncState {
            advertised_count_pending: true,
            ..Default::default()
        };
        let mut state = proto::NeighborState::default();
        apply_rib_snapshot(&mut state, &snapshot);
        assert_eq!(state.outbound_resync_pending, Some(false));
        assert_eq!(state.outbound_dirty_seconds, None);
        assert_eq!(state.update_group_recovery_fallback, "");
        assert_eq!(state.prefixes_sent_pending, Some(true));
    }

    /// Load-bearing: the comparison is optional response detail, not a
    /// shortcut around the primary peer's RIB-owned fields. Restoring the
    /// former comparison early-return makes the two response projections
    /// differ because the compared response falls back to proto defaults.
    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "the two end-to-end request/response traces are intentionally adjacent"
    )]
    async fn comparison_preserves_the_primary_neighbor_snapshot() {
        let (peer_tx, mut peer_rx) = mpsc::channel(16);
        let (rib_tx, mut rib_rx) = mpsc::channel(16);
        let svc = NeighborService::new(65001, AuthTier::OperatorOnly, peer_tx, rib_tx, None);
        let primary = PeerId::from_addr("10.0.0.1".parse().unwrap());
        let secondary = PeerId::from_addr("10.0.0.2".parse().unwrap());
        let snapshot = NeighborRibSnapshot {
            peer: primary,
            advertised_count: 7,
            advertised_families: Vec::new(),
            policy_stats: rustbgpd_rib::NeighborPolicyStats {
                export_policy_routes_permitted: 3,
                export_policy_routes_denied: 4,
                ..Default::default()
            },
            outbound: rustbgpd_rib::PeerOutboundState {
                rtc_memberships: None,
                update_group: "group:7".into(),
                effective_distribution_mode: EffectiveDistributionMode::AddPath,
                selection_deferral: vec![rustbgpd_rib::SelectionDeferralPeerFamilyState {
                    afi: Afi::Ipv4,
                    safi: Safi::Unicast,
                    active: true,
                    waiter_state: "awaiting_eor".into(),
                    waiter_session_id: Some(42),
                    blocking_waiters: 2,
                    remaining_millis: 1_500,
                    release_reason: String::new(),
                }],
                outbound_prefix_limits: vec![rustbgpd_rib::OutboundPrefixLimitFamilyState {
                    family: "ipv4_unicast".into(),
                    usage: 3,
                    limit: Some(4),
                    headroom: Some(1),
                    blocking: false,
                }],
            },
            remote_asn: None,
            gr_retention: Vec::new(),
            outbound_resync: rustbgpd_rib::OutboundResyncState::default(),
        };
        let peer_task = tokio::spawn(async move {
            for expected in [primary, primary, secondary] {
                let Some(PeerManagerCommand::GetPeerState { peer, reply }) = peer_rx.recv().await
                else {
                    panic!("expected configured-peer validation");
                };
                assert_eq!(peer.address, expected.addr());
                reply.send(Some(peer_info(expected.addr()))).unwrap();
            }
        });
        let rib_task = tokio::spawn(async move {
            for comparison in [None, Some((primary, secondary))] {
                let Some(RibUpdate::QueryNeighborRibSnapshots {
                    peers,
                    comparison: actual,
                    reply,
                    include_retained: _,
                }) = rib_rx.recv().await
                else {
                    panic!("expected aggregate RIB snapshot");
                };
                assert_eq!(peers, vec![primary]);
                assert_eq!(actual, comparison);
                reply
                    .send(NeighborRibSnapshotResponse {
                        snapshots: vec![snapshot.clone()],
                        retained: Vec::new(),
                        peer_scope: PeerScope::capture(),
                        comparison: comparison.map(|_| UpdateGroupPeerComparison {
                            primary_update_group: "group:7".into(),
                            verdict: UpdateGroupComparisonVerdict::Separate,
                            primary_membership: UpdateGroupComparisonMembership::Grouped,
                            comparison_membership: UpdateGroupComparisonMembership::Grouped,
                            differences: vec![UpdateGroupComparisonDifference::SessionKind],
                        }),
                    })
                    .unwrap();
            }
        });
        let plain = svc
            .get_neighbor_state(Request::new(proto::GetNeighborStateRequest {
                address: primary.to_string(),
                ..Default::default()
            }))
            .await
            .unwrap()
            .into_inner();
        let compared = svc
            .get_neighbor_state(Request::new(proto::GetNeighborStateRequest {
                address: primary.to_string(),
                compare_address: secondary.to_string(),
                ..Default::default()
            }))
            .await
            .unwrap()
            .into_inner();
        peer_task.await.unwrap();
        rib_task.await.unwrap();
        assert_eq!(plain.prefixes_sent, Some(7));
        assert_eq!(
            (
                compared.prefixes_sent,
                compared.export_policy_routes_permitted,
                compared.export_policy_routes_denied,
                compared.update_group,
                compared.effective_distribution_mode,
                compared.selection_deferral,
                compared.outbound_prefix_limits
            ),
            (
                plain.prefixes_sent,
                plain.export_policy_routes_permitted,
                plain.export_policy_routes_denied,
                plain.update_group,
                plain.effective_distribution_mode,
                plain.selection_deferral,
                plain.outbound_prefix_limits
            ),
        );
        assert!(compared.update_group_comparison.is_some());
    }

    #[test]
    fn bgp_role_output_is_canonical_and_old_spellings_stay_input_aliases() {
        for (canonical, alias, role) in [
            ("route_server", "rs", BgpRole::RouteServer),
            (
                "route_server_client",
                "rs-client",
                BgpRole::RouteServerClient,
            ),
        ] {
            for input in [canonical, alias] {
                let parsed = parse_bgp_role_proto(input).unwrap();
                assert_eq!(parsed, Some(role), "{input}");
                assert_eq!(bgp_role_to_string(parsed), canonical, "{input}");
            }
        }
        // Absent is empty, as an omitted config key is.
        assert_eq!(parse_bgp_role_proto("").unwrap(), None);
        assert_eq!(bgp_role_to_string(None), "");
    }

    #[test]
    fn peer_info_to_proto_includes_families() {
        // Mutation-red for min_hold_time: deleting proto projection yields
        // None instead of the configured 30.
        let mut info = peer_info("10.0.0.1".parse().unwrap());
        info.remote_asn = 65001;
        info.min_hold_time = Some(30);
        info.families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
        info.required_families = vec![(Afi::Ipv6, Safi::Unicast)];
        info.remove_private_as = RemovePrivateAs::All;
        info.session_options.allow_own_as = Some(3);
        info.session_options.as_override = Some(true);
        info.session_options.remote_port = Some(1179);
        info.session_options.passive = Some(true);
        info.session_options.connect_retry_time = Some(20);
        info.local_role = Some(BgpRole::RouteServer);
        info.strict_role = true;
        info.remote_role = Some(BgpRole::RouteServerClient);
        info.role_negotiated = true;
        info.otc_routes_blocked = 3;
        info.import_policy_routes_permitted = 11;
        info.import_policy_routes_denied = 12;
        info.export_policy_routes_permitted = 13;
        info.export_policy_routes_denied = 14;
        let state = peer_info_to_proto(&info);
        let config = state.config.unwrap();
        assert_eq!(config.families, vec!["ipv4_unicast", "ipv6_unicast"]);
        assert_eq!(config.min_hold_time, Some(30));
        assert_eq!(config.required_families, vec!["ipv6_unicast"]);
        assert_eq!(config.remove_private_as, "all");
        assert_eq!(config.allow_own_as, Some(3));
        assert_eq!(config.as_override, Some(true));
        assert_eq!(config.remote_port, Some(1179));
        assert_eq!(config.passive, Some(true));
        assert_eq!(config.connect_retry_time, Some(20));
        assert_eq!(config.role, "route_server");
        assert!(config.strict_role);
        assert_eq!(state.local_role, "route_server");
        assert_eq!(state.remote_role, "route_server_client");
        assert!(state.role_negotiated);
        assert_eq!(state.otc_routes_blocked, 3);
        assert_eq!(state.import_policy_routes_permitted, 11);
        assert_eq!(state.import_policy_routes_denied, 12);
        assert_eq!(state.export_policy_routes_permitted, 13);
        assert_eq!(state.export_policy_routes_denied, 14);
    }

    /// LAN-322: total message counters and the RR-client flag cross the
    /// `PeerInfo` → proto boundary intact.
    #[test]
    fn peer_info_to_proto_carries_message_totals_and_rr_client() {
        let mut info = peer_info("10.0.0.1".parse().unwrap());
        info.messages_received = 4321;
        info.messages_sent = 1234;
        info.route_reflector_client = true;
        let state = peer_info_to_proto(&info);
        assert_eq!(state.messages_received, 4321);
        assert_eq!(state.messages_sent, 1234);
        assert!(state.route_reflector_client);
    }

    #[test]
    fn peer_info_to_proto_carries_last_error_time() {
        let mut info = peer_info("10.0.0.1".parse().unwrap());
        info.last_error = "received NOTIFICATION 6/4 (Administrative Reset)".to_string();
        info.last_error_unix_ms = 1_700_000_000_123;
        let state = peer_info_to_proto(&info);
        assert_eq!(state.last_error, info.last_error);
        assert_eq!(state.last_error_unix_ms, 1_700_000_000_123);
    }

    /// Load-bearing provenance proof: removing the converter projection makes
    /// the dynamic half lose its exact prefix/group, while inventing
    /// provenance for static peers makes the static half fail.
    #[test]
    fn peer_info_to_proto_preserves_captured_dynamic_provenance_only() {
        let mut dynamic = peer_info("10.0.0.42".parse().unwrap());
        dynamic.is_dynamic = true;
        dynamic.accepted_dynamic_range = Some(crate::peer_types::DynamicRangeTarget {
            addr: "10.0.0.0".parse().unwrap(),
            prefix_len: 24,
            peer_group: "narrow-members".to_string(),
        });
        let state = peer_info_to_proto(&dynamic);
        assert!(state.is_dynamic);
        assert_eq!(
            state.accepted_dynamic_range,
            Some(proto::AcceptedDynamicNeighborRange {
                prefix: "10.0.0.0/24".to_string(),
                peer_group: "narrow-members".to_string(),
            })
        );

        let static_peer = peer_info("192.0.2.1".parse().unwrap());
        assert!(!peer_info_to_proto(&static_peer).is_dynamic);
        assert!(
            peer_info_to_proto(&static_peer)
                .accepted_dynamic_range
                .is_none()
        );
    }

    /// Load-bearing: collapsing proto presence or hard-coding either value
    /// makes one half of this local-intent mapping fail.
    #[test]
    fn peer_info_to_proto_preserves_graceful_shutdown_advertise_intent() {
        let mut info = peer_info("10.0.0.1".parse().unwrap());
        assert_eq!(
            peer_info_to_proto(&info).graceful_shutdown_advertise_intent,
            Some(false)
        );
        info.graceful_shutdown_advertise_intent = true;
        assert_eq!(
            peer_info_to_proto(&info).graceful_shutdown_advertise_intent,
            Some(true)
        );
    }

    /// Load-bearing: omitting the nested assignment loses all four resolved
    /// values, while flattening the booleans would lose the current-false vs
    /// older-daemon-absence distinction.
    #[test]
    fn peer_info_to_proto_preserves_effective_neighbor_posture() {
        let mut disabled = peer_info("10.0.0.1".parse().unwrap());
        disabled.interpret_rfc1997 = false;
        let posture = peer_info_to_proto(&disabled)
            .effective_posture
            .expect("current daemon reports an all-false posture");
        assert_eq!(
            posture.next_hop_ownership,
            proto::NextHopOwnershipMode::Disabled as i32
        );
        assert_ne!(posture.next_hop_ownership, 0);
        assert!(!posture.interpret_rfc1997);
        assert_eq!(posture.accept_origin_validation_state, Some(false));
        assert!(!posture.rs_control_communities);
        assert!(posture.orr_vantage.is_none());

        let mut enabled = peer_info("10.0.0.2".parse().unwrap());
        enabled.next_hop_ownership_strict_peer = true;
        enabled.interpret_rfc1997 = true;
        enabled.accept_origin_validation_state = true;
        enabled.rs_control_communities = true;
        enabled.orr_vantage = Some("192.0.2.7".parse().unwrap());
        let posture = peer_info_to_proto(&enabled)
            .effective_posture
            .expect("current daemon always reports resolved posture");
        assert_eq!(
            proto::NextHopOwnershipMode::try_from(posture.next_hop_ownership).unwrap(),
            proto::NextHopOwnershipMode::StrictPeer
        );
        assert!(posture.interpret_rfc1997);
        assert_eq!(posture.accept_origin_validation_state, Some(true));
        assert!(posture.rs_control_communities);
        assert_eq!(posture.orr_vantage.as_deref(), Some("192.0.2.7"));
    }

    /// Load-bearing: omitting any mapping at the API boundary leaves the
    /// protobuf defaults (`None`, empty, `None`) despite truthful manager state.
    #[test]
    fn peer_info_to_proto_preserves_max_prefix_restart_state() {
        let mut info = peer_info("10.0.0.2".parse().unwrap());
        info.max_prefix_action = "restart".to_string();
        info.max_prefix_restart_seconds = Some(30);
        info.max_prefix_restart_remaining_millis = Some(12_345);
        let state = peer_info_to_proto(&info);
        assert_eq!(state.config.unwrap().max_prefix_restart_seconds, Some(30));
        assert_eq!(state.max_prefix_action, "restart");
        assert_eq!(state.max_prefix_restart_remaining_millis, Some(12_345));
    }

    /// Load-bearing: each hold-down owner maps to its own value, and an
    /// enabled peer reports ENABLED, never the UNSPECIFIED an older daemon
    /// sends.
    #[test]
    fn peer_info_to_proto_reports_admin_state_owner() {
        use crate::peer_types::AdminDownReason;
        use proto::NeighborAdminState as Admin;
        let mut info = peer_info("10.0.0.2".parse().unwrap());
        assert_eq!(peer_info_to_proto(&info).admin_state(), Admin::Enabled);
        info.enabled = false;
        info.state = rustbgpd_fsm::SessionState::Idle;
        for (reason, expected) in [
            (Some(AdminDownReason::Operator), Admin::OperatorDisabled),
            (None, Admin::OperatorDisabled),
            (
                Some(AdminDownReason::ConfigAdminDown),
                Admin::ConfigAdminDown,
            ),
            (
                Some(AdminDownReason::MaxPrefixLatched),
                Admin::MaxPrefixLatched,
            ),
            (
                Some(AdminDownReason::SessionCrashLatched),
                Admin::SessionCrashLatched,
            ),
        ] {
            info.admin_down_reason = reason;
            let state = peer_info_to_proto(&info);
            assert_eq!(state.admin_state(), expected, "{reason:?}");
            assert_eq!(state.state(), proto::SessionState::Idle);
        }
    }

    /// Load-bearing: removing any max-prefix field from the API conversion
    /// yields a protobuf zero/absence instead of one of these exact values.
    #[test]
    fn peer_info_to_proto_preserves_max_prefix_observability() {
        let mut info = peer_info("10.0.0.2".parse().unwrap());
        info.prefix_count = 11;
        info.rejected_routes_retained = Some(6);
        info.prefix_count_ipv4 = 7;
        info.prefix_count_ipv6 = 3;
        info.inbound_prefix_limits = vec![
            crate::peer_types::InboundPrefixLimitState {
                family: "aggregate".to_string(),
                stage: "accepted".to_string(),
                usage: 11,
                limit: 20,
                headroom: 9,
                blocking: false,
            },
            crate::peer_types::InboundPrefixLimitState {
                family: "ipv4_unicast".to_string(),
                stage: "received".to_string(),
                usage: 7,
                limit: 10,
                headroom: 3,
                blocking: true,
            },
        ];
        info.reconnect_in_secs = 7;

        let state = peer_info_to_proto(&info);
        assert_eq!(state.prefixes_received, 11);
        assert_eq!(state.rejected_routes_retained, Some(6));
        assert_eq!(state.prefixes_received_ipv4, 7);
        assert_eq!(state.prefixes_received_ipv6, 3);
        let rows: Vec<_> = state
            .inbound_prefix_limits
            .iter()
            .map(|row| {
                (
                    row.family.as_str(),
                    row.stage.as_str(),
                    row.usage,
                    row.limit,
                    row.headroom,
                    row.blocking,
                    row.reason.as_deref(),
                )
            })
            .collect();
        // An unlimited ipv6_unicast bound has no row.
        assert_eq!(
            rows,
            [
                ("aggregate", "accepted", 11, 20, 9, false, None),
                (
                    "ipv4_unicast",
                    "received",
                    7,
                    10,
                    3,
                    true,
                    Some(crate::peer_types::INBOUND_PREFIX_LIMIT_REACHED)
                ),
            ]
        );
        assert_eq!(state.reconnect_in_seconds, Some(7));
        info.rejected_routes_retained = None;
        assert_eq!(peer_info_to_proto(&info).rejected_routes_retained, None);
    }

    /// Load-bearing proof: replacing the actor snapshot with defaults, losing
    /// optional scalar presence, omitting a negotiated capability or its
    /// directional send limit, or omitting the nested GR mapping makes the
    /// exact non-default/false/zero assertions below fail.
    #[test]
    fn peer_info_to_proto_preserves_negotiated_session_presence_and_values() {
        let mut info = peer_info("10.0.0.2".parse().unwrap());
        info.negotiated_session = Some(rustbgpd_transport::NegotiatedSessionState {
            prepared_restart: rustbgpd_transport::PreparedRestartClose::default(),
            restart_negotiated: false,
            bmp_peer_up_pending: false,
            ipv6_unicast_withheld: true,
            local_address: Some("127.0.0.1".parse().unwrap()),
            import_next_hop_self: rustbgpd_transport::PrePolicyNextHopSelf {
                ipv4: Some("127.0.0.1".parse().unwrap()),
                ipv6: None,
            },
            hold_time: 0,
            keepalive_interval: 0,
            remote_router_id: "192.0.2.7".parse().unwrap(),
            four_octet_as: false,
            families: vec![(Afi::Ipv6, Safi::Unicast)],
            add_path_receive_families: Vec::new(),
            peer_route_refresh: false,
            import_replay_available: false,
            import_replay_awaits_end_of_rib: false,
            import_data_replay_available: false,
            peer_enhanced_route_refresh: false,
            peer_extended_message: false,
            outbound_max_message_bytes: rustbgpd_wire::MAX_MESSAGE_LEN,
            notification_graceful_restart: true,
            graceful_restart: Some(rustbgpd_transport::NegotiatedGracefulRestartState {
                peer_families: vec![(Afi::Ipv6, Safi::Unicast)],
                peer_restart_time: 0,
                effective_retention_time: Some(300),
            }),
        });

        let state = peer_info_to_proto(&info);
        assert_eq!(state.negotiation_available, Some(true));
        let negotiated = state.negotiated_session.unwrap();
        assert_eq!(negotiated.local_address.as_deref(), Some("127.0.0.1"));
        assert_eq!(negotiated.hold_time_seconds, Some(0));
        assert_eq!(negotiated.keepalive_interval_seconds, Some(0));
        assert_eq!(negotiated.remote_router_id.as_deref(), Some("192.0.2.7"));
        assert_eq!(negotiated.four_octet_as, Some(false));
        assert_eq!(negotiated.families, vec!["ipv6_unicast"]);
        assert_eq!(negotiated.ipv6_unicast_withheld, Some(true));
        assert_eq!(negotiated.peer_route_refresh, Some(false));
        assert_eq!(negotiated.peer_enhanced_route_refresh, Some(false));
        assert_eq!(negotiated.peer_extended_message, Some(false));
        assert_eq!(negotiated.outbound_max_message_bytes, Some(4096));
        assert_eq!(negotiated.notification_graceful_restart, Some(true));
        let gr = negotiated.graceful_restart.unwrap();
        assert_eq!(gr.peer_families, vec!["ipv6_unicast"]);
        assert_eq!(gr.peer_restart_time_seconds, Some(0));
        assert_eq!(gr.effective_retention_time_seconds, Some(300));

        let live = info.negotiated_session.as_mut().unwrap();
        live.peer_route_refresh = true;
        live.peer_enhanced_route_refresh = true;
        live.peer_extended_message = true;
        live.outbound_max_message_bytes = rustbgpd_wire::EXTENDED_MAX_MESSAGE_LEN;
        live.notification_graceful_restart = false;
        let negotiated = peer_info_to_proto(&info).negotiated_session.unwrap();
        assert_eq!(negotiated.peer_route_refresh, Some(true));
        assert_eq!(negotiated.peer_enhanced_route_refresh, Some(true));
        assert_eq!(negotiated.peer_extended_message, Some(true));
        assert_eq!(negotiated.outbound_max_message_bytes, Some(65_535));
        assert_eq!(negotiated.notification_graceful_restart, Some(false));

        info.negotiated_session = None;
        let unavailable = peer_info_to_proto(&info);
        assert_eq!(unavailable.negotiation_available, Some(false));
        assert!(unavailable.negotiated_session.is_none());
    }

    #[test]
    fn paths_limit_output_is_numeric_ordered_and_presence_aware() {
        let mut info = peer_info("10.0.0.1".parse().unwrap());
        info.families = vec![(Afi::Ipv6, Safi::Unicast), (Afi::Ipv4, Safi::Unicast)];
        info.paths_limit_receive_max = 3;
        info.peer_paths_limits = vec![
            ((Afi::L2Vpn, Safi::Evpn), 9),
            ((Afi::Ipv6, Safi::Unicast), 4),
        ];
        info.effective_add_path_send_limits = vec![
            ((Afi::Ipv6, Safi::Unicast), 2),
            ((Afi::Ipv4, Safi::Unicast), u32::MAX),
        ];

        let paths = peer_info_to_proto(&info).paths_limits;

        assert_eq!(
            paths
                .iter()
                .map(|row| row.family.as_str())
                .collect::<Vec<_>>(),
            vec!["ipv4_unicast", "ipv6_unicast", "l2vpn_evpn"]
        );
        // Load-bearing: changing the projection's inactive/unlimited/finite
        // mapping makes one of these three presence-aware assertions red.
        assert_eq!(paths[0].effective_send_limit, Some(0));
        assert_eq!(paths[1].effective_send_limit, Some(2));
        assert_eq!(paths[2].effective_send_limit, None);
        assert_eq!(paths[2].configured_receive_max, 0);
        assert_eq!(paths[2].advertised_receive_max, 0);
    }

    #[test]
    fn peer_info_to_proto_carries_tcp_ao_health_without_inventing_key_ids() {
        let mut info = peer_info("10.0.0.1".parse().unwrap());
        info.authentication = "tcp_ao".to_string();
        info.tcp_ao_info = Some(rustbgpd_transport::TcpAoInfoSnapshot {
            has_current_key: true,
            has_rnext_key: false,
            ao_required: true,
            accept_icmps: false,
            current_key: 7,
            rnext_key: 0,
            pkt_good: 21,
            pkt_bad: 1,
            pkt_key_not_found: 2,
            pkt_ao_required: 3,
            pkt_dropped_icmp: 4,
            keys: vec![rustbgpd_transport::TcpAoKeyState {
                peer: "10.0.0.1".parse().unwrap(),
                prefix_len: 32,
                send_id: 7,
                recv_id: 9,
                algorithm: rustbgpd_transport::TcpAoAlgorithm::HmacSha256,
                is_current: true,
                is_rnext: false,
                preferred: true,
                deprecated: false,
                vrf_ifindex: None,
                pkt_good: 21,
                pkt_bad: 1,
            }],
        });
        let state = peer_info_to_proto(&info);
        assert_eq!(
            state.authentication,
            proto::AuthenticationMode::TcpAo as i32
        );
        let ao = state.tcp_ao.unwrap();
        assert_eq!(ao.current_key_id, Some(7));
        assert_eq!(ao.rnext_key_id, None);
        assert_eq!(ao.packets_good, 21);
        assert_eq!(ao.packets_bad, 1);
        assert_eq!(ao.packets_key_not_found, 2);
        assert_eq!(ao.packets_ao_required, 3);
        assert_eq!(ao.packets_dropped_icmp, 4);
        assert_eq!(ao.keys.len(), 1);
        assert_eq!(ao.keys[0].peer_address, "10.0.0.1");
        assert_eq!(ao.keys[0].peer_interface, "");
        assert_eq!(ao.keys[0].algorithm, "hmac(sha256)");
        assert!(ao.keys[0].preferred);
        assert_eq!(ao.keys[0].vrf_ifindex, None);
        assert_eq!(state.tcp_ao_health, proto::TcpAoHealth::Degraded as i32);
    }

    /// A link-local TCP-AO key reports the scope of the neighbor whose
    /// socket holds it, beside a bare `peer_address`.
    #[test]
    fn peer_info_to_proto_scopes_a_link_local_tcp_ao_key() {
        let mut info = peer_info("fe80::1".parse().unwrap());
        info.interface = Some("eth0".to_string());
        info.authentication = "tcp_ao".to_string();
        info.tcp_ao_info = Some(rustbgpd_transport::TcpAoInfoSnapshot {
            has_current_key: true,
            has_rnext_key: false,
            ao_required: true,
            accept_icmps: false,
            current_key: 7,
            rnext_key: 0,
            pkt_good: 0,
            pkt_bad: 0,
            pkt_key_not_found: 0,
            pkt_ao_required: 0,
            pkt_dropped_icmp: 0,
            keys: vec![rustbgpd_transport::TcpAoKeyState {
                peer: "fe80::1".parse().unwrap(),
                prefix_len: 128,
                send_id: 7,
                recv_id: 7,
                algorithm: rustbgpd_transport::TcpAoAlgorithm::HmacSha256,
                is_current: true,
                is_rnext: false,
                preferred: true,
                deprecated: false,
                vrf_ifindex: None,
                pkt_good: 0,
                pkt_bad: 0,
            }],
        });
        let key = &peer_info_to_proto(&info).tcp_ao.unwrap().keys[0];
        assert_eq!(
            (key.peer_address.as_str(), key.peer_interface.as_str()),
            ("fe80::1", "eth0")
        );
    }

    #[test]
    fn peer_info_to_proto_reports_tcp_ao_unavailable_without_socket_snapshot() {
        let mut info = peer_info("10.0.0.1".parse().unwrap());
        info.authentication = "tcp_ao".to_string();
        info.tcp_ao_info = None;

        let state = peer_info_to_proto(&info);

        assert_eq!(
            state.authentication,
            proto::AuthenticationMode::TcpAo as i32
        );
        assert_eq!(state.tcp_ao_health, proto::TcpAoHealth::Unavailable as i32);
        assert!(state.tcp_ao.is_none());
    }

    #[test]
    fn tcp_ao_missing_current_key_degrades_clean_counters() {
        let mut info = peer_info("10.0.0.1".parse().unwrap());
        info.authentication = "tcp_ao".to_string();
        info.tcp_ao_info = Some(rustbgpd_transport::TcpAoInfoSnapshot {
            has_current_key: false,
            has_rnext_key: true,
            ao_required: false,
            accept_icmps: false,
            current_key: 0,
            rnext_key: 9,
            pkt_good: 20,
            pkt_bad: 0,
            pkt_key_not_found: 0,
            pkt_ao_required: 0,
            pkt_dropped_icmp: 0,
            keys: Vec::new(),
        });
        assert_eq!(
            peer_info_to_proto(&info).tcp_ao_health,
            proto::TcpAoHealth::Degraded as i32
        );
    }

    #[test]
    fn tcp_ao_missing_rnext_key_degrades_clean_counters() {
        let mut info = peer_info("10.0.0.1".parse().unwrap());
        info.authentication = "tcp_ao".to_string();
        info.tcp_ao_info = Some(rustbgpd_transport::TcpAoInfoSnapshot {
            has_current_key: true,
            has_rnext_key: false,
            ao_required: false,
            accept_icmps: false,
            current_key: 7,
            rnext_key: 0,
            pkt_good: 20,
            pkt_bad: 0,
            pkt_key_not_found: 0,
            pkt_ao_required: 0,
            pkt_dropped_icmp: 0,
            keys: Vec::new(),
        });
        assert_eq!(
            peer_info_to_proto(&info).tcp_ao_health,
            proto::TcpAoHealth::Degraded as i32
        );
    }

    #[test]
    fn peer_info_to_proto_reports_tcp_ao_health_not_applicable_for_plaintext() {
        let info = peer_info("10.0.0.1".parse().unwrap());

        let state = peer_info_to_proto(&info);

        assert_eq!(
            state.tcp_ao_health,
            proto::TcpAoHealth::NotApplicable as i32
        );
    }

    #[test]
    fn peer_info_to_proto_does_not_misreport_unknown_authentication_as_plaintext() {
        let mut info = peer_info("10.0.0.1".parse().unwrap());
        info.authentication = "future_auth_mode".to_string();

        let state = peer_info_to_proto(&info);

        assert_eq!(
            state.authentication,
            proto::AuthenticationMode::Unspecified as i32
        );
    }

    #[test]
    fn peer_info_to_proto_reports_clean_tcp_ao_snapshot_as_healthy() {
        let mut info = peer_info("10.0.0.1".parse().unwrap());
        info.authentication = "tcp_ao".to_string();
        info.tcp_ao_info = Some(rustbgpd_transport::TcpAoInfoSnapshot {
            has_current_key: true,
            has_rnext_key: true,
            ao_required: true,
            accept_icmps: false,
            current_key: 7,
            rnext_key: 9,
            pkt_good: 20,
            pkt_bad: 0,
            pkt_key_not_found: 0,
            pkt_ao_required: 0,
            pkt_dropped_icmp: 0,
            keys: vec![rustbgpd_transport::TcpAoKeyState {
                peer: "10.0.0.1".parse().unwrap(),
                prefix_len: 32,
                send_id: 7,
                recv_id: 9,
                algorithm: rustbgpd_transport::TcpAoAlgorithm::HmacSha256,
                is_current: true,
                is_rnext: true,
                preferred: true,
                deprecated: false,
                vrf_ifindex: None,
                pkt_good: 20,
                pkt_bad: 0,
            }],
        });

        let state = peer_info_to_proto(&info);

        assert_eq!(state.tcp_ao_health, proto::TcpAoHealth::Healthy as i32);
    }

    #[test]
    fn active_deprecated_tcp_ao_key_is_degraded() {
        let mut info = peer_info("10.0.0.1".parse().unwrap());
        info.authentication = "tcp_ao".to_string();
        let mut snapshot = rustbgpd_transport::TcpAoInfoSnapshot {
            has_current_key: true,
            has_rnext_key: true,
            ao_required: true,
            accept_icmps: false,
            current_key: 7,
            rnext_key: 9,
            pkt_good: 20,
            pkt_bad: 0,
            pkt_key_not_found: 0,
            pkt_ao_required: 0,
            pkt_dropped_icmp: 0,
            keys: vec![rustbgpd_transport::TcpAoKeyState {
                peer: "10.0.0.1".parse().unwrap(),
                prefix_len: 32,
                send_id: 7,
                recv_id: 9,
                algorithm: rustbgpd_transport::TcpAoAlgorithm::HmacSha256,
                is_current: true,
                is_rnext: true,
                preferred: false,
                deprecated: true,
                vrf_ifindex: None,
                pkt_good: 20,
                pkt_bad: 0,
            }],
        };
        info.tcp_ao_info = Some(snapshot.clone());
        assert_eq!(
            peer_info_to_proto(&info).tcp_ao_health,
            proto::TcpAoHealth::Degraded as i32
        );
        snapshot.keys[0].deprecated = false;
        snapshot.pkt_dropped_icmp = 1;
        info.tcp_ao_info = Some(snapshot);
        assert_eq!(
            peer_info_to_proto(&info).tcp_ao_health,
            proto::TcpAoHealth::Degraded as i32
        );
    }

    #[test]
    fn established_tcp_ao_peer_with_failed_inspection_is_unavailable() {
        let mut info = peer_info("10.0.0.1".parse().unwrap());
        info.authentication = "tcp_ao".to_string();
        info.tcp_ao_info = None;

        let state = peer_info_to_proto(&info);

        assert_eq!(state.state, proto::SessionState::Established as i32);
        assert_eq!(state.tcp_ao_health, proto::TcpAoHealth::Unavailable as i32);
        assert!(state.tcp_ao.is_none());
    }

    #[tokio::test]
    async fn presence_create_stages_identical_raw_spec_before_actor_apply_and_commit() {
        let (peer_mgr_tx, mut peer_mgr_rx) = mpsc::channel(4);
        let (rib_tx, _rib_rx) = mpsc::channel(1);
        let (config_tx, mut config_rx) = mpsc::channel(4);
        let svc = NeighborService::new(
            65001,
            AuthTier::OperatorOnly,
            peer_mgr_tx,
            rib_tx,
            Some(config_tx),
        );
        let request = intent_request(
            Some(proto::NeighborConfig {
                address: "10.0.0.9".into(),
                remote_asn: 65009,
                peer_group: "ix-members".into(),
                ..Default::default()
            }),
            Some(Vec::new()),
        );
        let mut call = tokio::spawn(async move { svc.add_neighbor(Request::new(request)).await });

        let (persisted, ack) = match config_rx.recv().await.unwrap() {
            ConfigEvent::PresenceAwareNeighborAdded { spec, ack } => (spec, ack.unwrap()),
            _ => panic!("expected PresenceAwareNeighborAdded"),
        };
        assert_eq!(persisted.peer_group.as_deref(), Some("ix-members"));
        assert_eq!(persisted.description, None);
        assert_eq!(persisted.hold_time, None);
        assert_eq!(persisted.families, None);
        assert_eq!(persisted.route_server_client, None);
        assert_eq!(persisted.add_path, None);
        assert!(
            matches!(peer_mgr_rx.try_recv(), Err(TryRecvError::Empty)),
            "the actor command must wait for the persistence stage acknowledgement"
        );
        let staged = tokio::spawn(ack.accept());

        acknowledge_owner_publication(&mut peer_mgr_rx, ConfiguredOwnerPublicationOperation::Begin)
            .await;
        match peer_mgr_rx.recv().await.unwrap() {
            PeerManagerCommand::OwnedNeighborMutation {
                mutation: OwnedNeighborMutation::Add(spec),
                reply,
            } => {
                assert_eq!(spec, persisted);
                assert!(
                    tokio::time::timeout(Duration::from_millis(20), &mut call)
                        .await
                        .is_err(),
                    "the RPC must wait for actor apply and persistence commit"
                );
                reply.send(OwnedNeighborMutationOutcome::Success).unwrap();
            }
            _ => panic!("expected owned neighbor add"),
        }
        assert!(staged.await.unwrap());
        acknowledge_owner_publication(
            &mut peer_mgr_rx,
            ConfiguredOwnerPublicationOperation::Publish(
                crate::peer_types::ConfiguredOwnerPublicationReceipt(1),
            ),
        )
        .await;
        call.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn delete_neighbor_persists_after_runtime_success() {
        let (peer_mgr_tx, mut peer_mgr_rx) = mpsc::channel(16);
        let (rib_tx, _rib_rx) = mpsc::channel(16);
        let (config_tx, mut config_rx) = mpsc::channel(16);
        let svc = NeighborService::new(
            65001,
            AuthTier::OperatorOnly,
            peer_mgr_tx,
            rib_tx,
            Some(config_tx),
        );

        let mut call = tokio::spawn(async move {
            svc.delete_neighbor(Request::new(proto::DeleteNeighborRequest {
                address: "10.0.0.2".into(),
                interface: String::new(),
            }))
            .await
        });

        // The write is staged while the session is still up.
        let staged = match config_rx.recv().await.unwrap() {
            ConfigEvent::NeighborDeleted { peer, ack } => {
                assert_eq!(peer.address.to_string(), "10.0.0.2");
                assert!(
                    matches!(peer_mgr_rx.try_recv(), Err(TryRecvError::Empty)),
                    "the session must not be torn down before the write is staged"
                );
                ack.unwrap()
            }
            _ => panic!("expected NeighborDeleted"),
        };
        let staged = tokio::spawn(staged.accept());

        acknowledge_owner_publication(&mut peer_mgr_rx, ConfiguredOwnerPublicationOperation::Begin)
            .await;
        match peer_mgr_rx.recv().await.unwrap() {
            PeerManagerCommand::OwnedNeighborMutation {
                mutation: OwnedNeighborMutation::Delete(peer),
                reply,
            } => {
                assert_eq!(peer.address.to_string(), "10.0.0.2");
                assert!(
                    tokio::time::timeout(Duration::from_millis(20), &mut call)
                        .await
                        .is_err(),
                    "call must wait for the staged write to be committed"
                );
                assert!(reply.send(OwnedNeighborMutationOutcome::Success).is_ok());
            }
            _ => panic!("expected owned neighbor delete"),
        }
        assert!(staged.await.unwrap(), "the staged write must be committed");
        acknowledge_owner_publication(
            &mut peer_mgr_rx,
            ConfiguredOwnerPublicationOperation::Publish(
                crate::peer_types::ConfiguredOwnerPublicationReceipt(1),
            ),
        )
        .await;
        call.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn delete_neighbor_persist_failure_leaves_the_session_alone() {
        let (peer_mgr_tx, mut peer_mgr_rx) = mpsc::channel(16);
        let (rib_tx, _rib_rx) = mpsc::channel(16);
        let (config_tx, mut config_rx) = mpsc::channel(16);
        let svc = NeighborService::new(
            65001,
            AuthTier::OperatorOnly,
            peer_mgr_tx,
            rib_tx,
            Some(config_tx),
        );

        let call = tokio::spawn(async move {
            svc.delete_neighbor(Request::new(proto::DeleteNeighborRequest {
                address: "10.0.0.2".into(),
                interface: String::new(),
            }))
            .await
        });

        match config_rx.recv().await.unwrap() {
            ConfigEvent::NeighborDeleted { ack, .. } => {
                ack.unwrap().fail_write("disk full");
            }
            _ => panic!("expected NeighborDeleted"),
        }

        let err = call.await.unwrap().unwrap_err();
        assert_eq!(err.code(), tonic::Code::FailedPrecondition);
        assert!(err.message().contains("config persistence failed"));
        // The old ordering tore the session down and then re-added the peer,
        // which the operator sees as a brand-new session with zeroed counters
        // and no flap recorded. Nothing reaches the peer manager now.
        assert!(
            matches!(
                peer_mgr_rx.try_recv(),
                Err(TryRecvError::Empty | TryRecvError::Disconnected)
            ),
            "a rejected delete must not touch the live session"
        );
    }

    #[tokio::test]
    async fn add_neighbor_fails_when_config_persistence_unavailable() {
        let (peer_tx, mut peer_rx) = mpsc::channel(16);
        let (rib_tx, _rib_rx) = mpsc::channel(16);
        let (config_tx, config_rx) = mpsc::channel(1);
        drop(config_rx);
        let svc = NeighborService::new(
            65001,
            AuthTier::OperatorOnly,
            peer_tx,
            rib_tx,
            Some(config_tx),
        );

        let req = Request::new(intent_request(
            Some(proto::NeighborConfig {
                address: "10.0.0.2".into(),
                interface: String::new(),
                remote_asn: 65002,
                description: String::new(),
                hold_time: 90,
                max_prefixes: None,
                families: Vec::new(),
                peer_group: String::new(),
                remove_private_as: String::new(),
                ..Default::default()
            }),
            Some(Vec::new()),
        ));
        let err = svc.add_neighbor(req).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unavailable);
        assert!(matches!(peer_rx.try_recv(), Err(TryRecvError::Empty)));
    }

    #[tokio::test]
    async fn delete_neighbor_fails_when_config_persistence_unavailable() {
        let (peer_tx, mut peer_rx) = mpsc::channel(16);
        let (rib_tx, _rib_rx) = mpsc::channel(16);
        let (config_tx, config_rx) = mpsc::channel(1);
        drop(config_rx);
        let svc = NeighborService::new(
            65001,
            AuthTier::OperatorOnly,
            peer_tx,
            rib_tx,
            Some(config_tx),
        );

        let req = Request::new(proto::DeleteNeighborRequest {
            address: "10.0.0.2".into(),
            interface: String::new(),
        });
        let err = svc.delete_neighbor(req).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unavailable);
        assert!(matches!(peer_rx.try_recv(), Err(TryRecvError::Empty)));
    }

    #[tokio::test(start_paused = true)]
    async fn owned_neighbor_blocked_actor_send_ends_clean_at_the_pre_effect_deadline() {
        use crate::test_support::{full_peer_manager_queue, settle_exactly_at, spawn_owned_body};
        let (peer_tx, mut peer_rx) = full_peer_manager_queue();
        let fill_tx = peer_tx.clone();
        let (config_tx, mut config_rx) = mpsc::channel(1);
        let permit = config_tx.reserve_owned().await.unwrap();
        let (join, operation, _watchdog, terminal) = spawn_owned_body(
            RuntimeConfigOperationKind::DynamicNeighborDelete,
            move |operation| {
                owned_neighbor_mutation_body(
                    Some(operation),
                    None,
                    None,
                    "test dynamic neighbor delete",
                    peer_tx,
                    OWNED_NEIGHBOR_ACTOR_TIMEOUT,
                    OwnedNeighborMutation::DynamicDelete {
                        prefix: "10.0.0.0/24".to_string(),
                    },
                    Some(ConfigEventPermit::new(permit, None)),
                    |ack| ConfigEvent::DynamicNeighborDeleted {
                        prefix: "10.0.0.0/24".to_string(),
                        ack: Some(ack),
                    },
                )
            },
        )
        .await;
        // Acknowledge persistence and Begin, then fill the queue before the
        // actual mutation can be sent. Only that mutation hits the deadline.
        let Some(ConfigEvent::DynamicNeighborDeleted {
            ack: Some(crate::peer_types::ConfigPersistAck::Staged { staged, commit, .. }),
            ..
        }) = config_rx.recv().await
        else {
            panic!("expected a staged dynamic-neighbor delete")
        };
        staged.send(Ok(())).unwrap();
        let filler = peer_rx.recv().await.unwrap();
        let PeerManagerCommand::ConfiguredOwnerPublication {
            operation: begin,
            reply,
        } = peer_rx.recv().await.unwrap()
        else {
            panic!("expected Begin");
        };
        assert_eq!(begin, ConfiguredOwnerPublicationOperation::Begin);
        fill_tx.try_send(filler).unwrap();
        let receipt = crate::peer_types::ConfiguredOwnerPublicationReceipt(1);
        reply.send(Ok(receipt)).unwrap();
        let discard = tokio::spawn(async move {
            assert!(
                commit.await.is_err(),
                "the persistence stage must be discarded"
            );
            assert!(
                matches!(peer_rx.recv().await, Some(PeerManagerCommand::GetPeerGroup { name, .. }) if name == "filler")
            );
            acknowledge_owner_publication(
                &mut peer_rx,
                ConfiguredOwnerPublicationOperation::Discard(receipt),
            )
            .await;
            assert!(
                peer_rx.try_recv().is_err(),
                "the runtime mutation was never admitted"
            );
        });

        let error = settle_exactly_at(join, operation.pre_effect_deadline())
            .await
            .unwrap_err();
        assert_eq!(error.code(), tonic::Code::Unavailable);
        assert_eq!(
            error.message(),
            "peer manager mutation queue timed out before accepting command"
        );
        discard.await.unwrap();
        assert!(terminal.try_recv().is_err(), "a clean owner never fences");
    }

    fn roster_peer(address: IpAddr, peer: PeerId) -> crate::import_roster::ImportRosterPeer {
        crate::import_roster::ImportRosterPeer {
            key: PeerKey::new(address, None, None),
            session_id: 1,
            publication: tokio::sync::watch::channel(None).1,
            rib_peer: rustbgpd_transport::RibPeerSlot::assigned(peer),
        }
    }

    /// A roster republished while the RIB read is in flight (the neighbor
    /// deleted and re-added) does not turn a correctly ordered reply into
    /// `INTERNAL`: each reply is checked against the handles its request
    /// sent, not a fresh roster lookup.
    #[tokio::test]
    async fn snapshots_are_checked_against_the_handles_the_request_sent() {
        let address: IpAddr = "10.0.0.1".parse().unwrap();
        let allocate =
            move || PeerId::allocate(rustbgpd_rib::PeerEndpoint::new(address, None, None));
        let before = allocate();
        let mut publisher = crate::import_roster::test_support::publisher(
            vec![roster_peer(address, before)],
            Vec::new(),
        );
        let (peer_tx, mut peer_rx) = mpsc::channel(16);
        let (rib_tx, mut rib_rx) = mpsc::channel(16);
        let svc = NeighborService::new(65001, AuthTier::OperatorOnly, peer_tx, rib_tx, None)
            .with_peer_roster(publisher.reader());
        tokio::spawn(async move {
            while let Some(command) = peer_rx.recv().await {
                match command {
                    PeerManagerCommand::ListPeers { reply } => {
                        reply.send(vec![peer_info(address)]).unwrap();
                    }
                    PeerManagerCommand::GetPeerState { reply, .. } => {
                        reply.send(Some(peer_info(address))).unwrap();
                    }
                    _ => panic!("unexpected peer-manager command"),
                }
            }
        });
        let rib_task = tokio::spawn(async move {
            for _ in 0..2 {
                let Some(RibUpdate::QueryNeighborRibSnapshots { peers, reply, .. }) =
                    rib_rx.recv().await
                else {
                    panic!("expected an aggregate RIB snapshot");
                };
                assert_eq!(peers.len(), 1);
                assert_ne!(peers[0], PeerId::UNASSIGNED);
                // The neighbor is replaced before the reply arrives.
                publisher.publish(vec![roster_peer(address, allocate())], Vec::new().into());
                let snapshots = peers
                    .into_iter()
                    .map(|peer| NeighborRibSnapshot {
                        peer,
                        advertised_count: 0,
                        advertised_families: Vec::new(),
                        policy_stats: rustbgpd_rib::NeighborPolicyStats::default(),
                        outbound: rustbgpd_rib::PeerOutboundState {
                            rtc_memberships: None,
                            update_group: String::new(),
                            effective_distribution_mode: EffectiveDistributionMode::AddPath,
                            selection_deferral: vec![],
                            outbound_prefix_limits: vec![],
                        },
                        remote_asn: None,
                        gr_retention: Vec::new(),
                        outbound_resync: rustbgpd_rib::OutboundResyncState::default(),
                    })
                    .collect();
                reply
                    .send(NeighborRibSnapshotResponse {
                        snapshots,
                        retained: Vec::new(),
                        comparison: None,
                        peer_scope: PeerScope::capture(),
                    })
                    .unwrap();
            }
            publisher
        });

        let listed = svc
            .list_neighbors(Request::new(proto::ListNeighborsRequest::default()))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(listed.neighbors.len(), 1);
        svc.get_neighbor_state(Request::new(proto::GetNeighborStateRequest {
            address: address.to_string(),
            ..Default::default()
        }))
        .await
        .unwrap();
        drop(rib_task.await.unwrap());
    }

    fn spawn_paged_neighbor_service() -> NeighborService {
        let (peer_tx, mut peer_rx) = mpsc::channel(32);
        let (rib_tx, mut rib_rx) = mpsc::channel(32);
        let peers_fixture = vec![
            peer_info("198.51.100.3".parse().unwrap()),
            peer_info("198.51.100.1".parse().unwrap()),
            peer_info("2001:db8::1".parse().unwrap()),
            peer_info("198.51.100.2".parse().unwrap()),
            peer_info("2001:db8::2".parse().unwrap()),
        ];
        let ranges_fixture = vec![
            crate::peer_types::DynamicNeighborInfo {
                prefix: "10.3.0.0/16".to_string(),
                peer_group: "g".to_string(),
                remote_asn: 65003,
                description: String::new(),
            },
            crate::peer_types::DynamicNeighborInfo {
                prefix: "10.1.0.0/16".to_string(),
                peer_group: "g".to_string(),
                remote_asn: 65001,
                description: String::new(),
            },
            crate::peer_types::DynamicNeighborInfo {
                prefix: "10.2.0.0/16".to_string(),
                peer_group: "g".to_string(),
                remote_asn: 65002,
                description: String::new(),
            },
        ];
        tokio::spawn(async move {
            while let Some(cmd) = peer_rx.recv().await {
                match cmd {
                    PeerManagerCommand::ListPeers { reply } => {
                        let _ = reply.send(peers_fixture.clone());
                    }
                    PeerManagerCommand::ListDynamicRanges { reply } => {
                        let _ = reply.send(ranges_fixture.clone());
                    }
                    _ => {}
                }
            }
        });
        tokio::spawn(async move {
            while let Some(update) = rib_rx.recv().await {
                if let RibUpdate::QueryNeighborRibSnapshots { peers, reply, .. } = update {
                    let snapshots = peers
                        .into_iter()
                        .map(|peer| NeighborRibSnapshot {
                            peer,
                            advertised_count: 0,
                            advertised_families: Vec::new(),
                            policy_stats: rustbgpd_rib::NeighborPolicyStats::default(),
                            outbound: rustbgpd_rib::PeerOutboundState {
                                rtc_memberships: None,
                                update_group: String::new(),
                                effective_distribution_mode: EffectiveDistributionMode::SingleBest,
                                selection_deferral: vec![],
                                outbound_prefix_limits: vec![],
                            },
                            remote_asn: None,
                            gr_retention: Vec::new(),
                            outbound_resync: rustbgpd_rib::OutboundResyncState::default(),
                        })
                        .collect();
                    let _ = reply.send(NeighborRibSnapshotResponse {
                        snapshots,
                        retained: Vec::new(),
                        comparison: None,
                        peer_scope: PeerScope::capture(),
                    });
                }
            }
        });
        NeighborService::new(65000, AuthTier::SensitiveRead, peer_tx, rib_tx, None)
    }

    #[tokio::test]
    async fn list_neighbors_and_dynamic_neighbors_page_and_reject_bad_tokens() {
        let svc = spawn_paged_neighbor_service();
        let (mut addrs, mut token, mut neighbor_token, mut pages) =
            (Vec::new(), String::new(), String::new(), 0);
        loop {
            let resp = svc
                .list_neighbors(Request::new(proto::ListNeighborsRequest {
                    page_size: 2,
                    page_token: token,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(resp.total_count, 5);
            addrs.extend(
                resp.neighbors
                    .into_iter()
                    .map(|n| n.config.unwrap().address),
            );
            pages += 1;
            if pages == 1 {
                neighbor_token = resp.next_page_token.clone();
            }
            if resp.next_page_token.is_empty() {
                break;
            }
            token = resp.next_page_token;
        }
        assert_eq!(pages, 3);
        assert_eq!(
            addrs,
            [
                "198.51.100.1",
                "198.51.100.2",
                "198.51.100.3",
                "2001:db8::1",
                "2001:db8::2",
            ]
        );

        let (mut prefixes, mut token, mut dyn_pages) = (Vec::new(), String::new(), 0);
        loop {
            let resp = svc
                .list_dynamic_neighbors(Request::new(proto::ListDynamicNeighborsRequest {
                    page_size: 2,
                    page_token: token,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(resp.total_count, 3);
            prefixes.extend(resp.ranges.into_iter().map(|r| r.prefix));
            dyn_pages += 1;
            if resp.next_page_token.is_empty() {
                break;
            }
            token = resp.next_page_token;
        }
        assert_eq!(dyn_pages, 2);
        assert_eq!(prefixes, ["10.1.0.0/16", "10.2.0.0/16", "10.3.0.0/16"]);

        for err in [
            svc.list_neighbors(Request::new(proto::ListNeighborsRequest {
                page_size: 2,
                page_token: "bad-token".to_string(),
            }))
            .await
            .unwrap_err(),
            svc.list_neighbors(Request::new(proto::ListNeighborsRequest {
                page_size: 0,
                page_token: "anything".to_string(),
            }))
            .await
            .unwrap_err(),
            svc.list_dynamic_neighbors(Request::new(proto::ListDynamicNeighborsRequest {
                page_size: 2,
                page_token: neighbor_token,
            }))
            .await
            .unwrap_err(),
        ] {
            assert_eq!(err.code(), tonic::Code::InvalidArgument);
        }
    }

    /// Three neighbors at one address: each has its own row, route counts of
    /// its own table and a place in the pages. A VRF whose RIB is stuck costs
    /// only its own rows their counts.
    #[tokio::test(start_paused = true)]
    #[expect(
        clippy::too_many_lines,
        reason = "one peer manager and three RIBs serve the list and the single reads"
    )]
    async fn neighbors_at_one_address_are_listed_by_vrf() {
        let address: IpAddr = "192.0.2.1".parse().unwrap();
        let tables = [None, Some("blue"), Some("red")];
        let peers =
            tables.map(|vrf| PeerId::allocate(rustbgpd_rib::PeerEndpoint::new(address, None, vrf)));
        let rows = tables.iter().zip(peers).map(|(vrf, peer)| {
            let mut row = roster_peer(address, peer);
            row.key.vrf = vrf.map(Into::into);
            row
        });
        let publisher = crate::import_roster::test_support::publisher(rows.collect(), vec![]);

        let (peer_tx, mut peer_rx) = mpsc::channel(16);
        tokio::spawn(async move {
            let info = |vrf: Option<std::sync::Arc<str>>| PeerInfo {
                vrf,
                ..peer_info(address)
            };
            while let Some(command) = peer_rx.recv().await {
                match command {
                    PeerManagerCommand::ListPeers { reply } => {
                        let rows = tables.iter().rev();
                        let rows = rows.map(|vrf| info(vrf.map(Into::into)));
                        let _ = reply.send(rows.collect());
                    }
                    PeerManagerCommand::GetPeerState { peer, reply } => {
                        let known = tables.contains(&peer.vrf.as_deref());
                        let _ = reply.send(known.then(|| info(peer.vrf.clone())));
                    }
                    _ => panic!("only reads are sent"),
                }
            }
        });
        let answer = |peers: &[PeerId], own: PeerId, count: usize| {
            assert_eq!(peers, [own], "each RIB is asked for its own neighbor");
            let mut snapshot = crate::test_support::neighbor_rib_snapshot(own);
            snapshot.advertised_count = count;
            NeighborRibSnapshotResponse {
                snapshots: vec![snapshot],
                retained: Vec::new(),
                comparison: None,
                peer_scope: PeerScope::capture(),
            }
        };
        let (rib_tx, mut rib_rx) = mpsc::channel(16);
        tokio::spawn(async move {
            while let Some(update) = rib_rx.recv().await {
                let RibUpdate::QueryNeighborRibSnapshots {
                    peers: asked,
                    reply,
                    ..
                } = update
                else {
                    panic!("only snapshots are read");
                };
                let _ = reply.send(answer(&asked, peers[0], 10));
            }
        });
        let (blue_tx, mut blue_rx) = mpsc::channel(16);
        tokio::spawn(async move {
            while let Some(query) = blue_rx.recv().await {
                let RibSummaryQuery::NeighborRibSnapshots {
                    peers: asked,
                    reply,
                    ..
                } = query;
                let _ = reply.send(answer(&asked, peers[1], 20));
            }
        });
        let (red_tx, _red_rx) = mpsc::channel(16);
        let vrf_ribs = crate::rib_service::VrfRibs::default();
        for (name, summaries) in [("blue", blue_tx), ("red", red_tx)] {
            let lanes = crate::rib_service::VrfRibLanes {
                fib: std::sync::Arc::default(),
                queries: mpsc::channel(1).0,
                summaries,
                readiness: mpsc::channel(1).0,
            };
            vrf_ribs.insert(name.into(), lanes);
        }
        let svc = NeighborService::new(65001, AuthTier::OperatorOnly, peer_tx, rib_tx, None)
            .with_peer_roster(publisher.reader())
            .with_vrf_ribs(vrf_ribs);

        let mut listed = Vec::new();
        let mut page_token = String::new();
        loop {
            let request = proto::ListNeighborsRequest {
                page_size: 1,
                page_token,
            };
            let page = svc.list_neighbors(Request::new(request)).await;
            let page = page.unwrap().into_inner();
            assert_eq!((page.total_count, page.neighbors.len()), (3, 1));
            listed.extend(page.neighbors);
            page_token = page.next_page_token;
            if page_token.is_empty() {
                break;
            }
        }
        let seen: Vec<_> = (listed.iter())
            .map(|row| (row.vrf(), row.observed_prefixes_sent()))
            .collect();
        assert_eq!(
            seen,
            [
                (None, Some(10)),
                (Some("blue"), Some(20)),
                (Some("red"), None)
            ]
        );

        let get = async |vrf: Option<&str>| {
            let request = proto::GetNeighborStateRequest {
                address: address.to_string(),
                vrf: vrf.map(Into::into),
                ..Default::default()
            };
            let state = svc.get_neighbor_state(Request::new(request)).await;
            state.map(tonic::Response::into_inner)
        };
        assert_eq!(get(None).await.unwrap(), listed[0]);
        assert_eq!(get(Some("blue")).await.unwrap(), listed[1]);
        let unknown = get(Some("green")).await.unwrap_err();
        assert_eq!(unknown.code(), tonic::Code::NotFound);
    }

    #[tokio::test]
    async fn list_neighbors_pages_retained_scoped_neighbors_without_skipping() {
        let (peer_tx, mut peer_rx) = mpsc::channel(16);
        let (rib_tx, mut rib_rx) = mpsc::channel(16);
        let addr: IpAddr = "fe80::1".parse().unwrap();
        let peer_swp1 = PeerId::allocate(rustbgpd_rib::PeerEndpoint::new(addr, Some("swp1"), None));
        let peer_swp2 = PeerId::allocate(rustbgpd_rib::PeerEndpoint::new(addr, Some("swp2"), None));
        let retained = [(peer_swp2, 65002_u32), (peer_swp1, 65001_u32)];

        tokio::spawn(async move {
            while let Some(cmd) = peer_rx.recv().await {
                if let PeerManagerCommand::ListPeers { reply } = cmd {
                    let _ = reply.send(Vec::new());
                }
            }
        });
        tokio::spawn(async move {
            while let Some(update) = rib_rx.recv().await {
                if let RibUpdate::QueryNeighborRibSnapshots { reply, .. } = update {
                    let retained_rows = retained
                        .iter()
                        .copied()
                        .map(|(peer, asn)| NeighborRibSnapshot {
                            peer,
                            advertised_count: 0,
                            advertised_families: Vec::new(),
                            policy_stats: rustbgpd_rib::NeighborPolicyStats::default(),
                            outbound: rustbgpd_rib::PeerOutboundState {
                                rtc_memberships: None,
                                update_group: String::new(),
                                effective_distribution_mode: EffectiveDistributionMode::SingleBest,
                                selection_deferral: vec![],
                                outbound_prefix_limits: vec![],
                            },
                            remote_asn: Some(asn),
                            gr_retention: Vec::new(),
                            outbound_resync: rustbgpd_rib::OutboundResyncState::default(),
                        })
                        .collect();
                    let _ = reply.send(NeighborRibSnapshotResponse {
                        snapshots: Vec::new(),
                        retained: retained_rows,
                        comparison: None,
                        peer_scope: PeerScope::capture(),
                    });
                }
            }
        });

        let svc = NeighborService::new(65000, AuthTier::SensitiveRead, peer_tx, rib_tx, None);
        let (mut seen, mut token, mut pages) = (Vec::new(), String::new(), 0);
        loop {
            let resp = svc
                .list_neighbors(Request::new(proto::ListNeighborsRequest {
                    page_size: 1,
                    page_token: token,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(resp.total_count, 2);
            seen.extend(resp.neighbors.into_iter().map(|n| {
                let cfg = n.config.unwrap();
                (cfg.address, cfg.interface, cfg.remote_asn)
            }));
            pages += 1;
            if resp.next_page_token.is_empty() {
                break;
            }
            token = resp.next_page_token;
        }
        assert_eq!(pages, 2);
        assert_eq!(
            seen,
            [
                ("fe80::1".to_string(), "swp1".to_string(), 65001),
                ("fe80::1".to_string(), "swp2".to_string(), 65002),
            ]
        );
    }

    /// A retained neighbor row keeps the endpoint captured with the RIB
    /// summary even if its identity rebinds before the API renders the reply.
    /// Break-to-red: resolving the handle after the await reports the rebound
    /// address on a row that still holds the old endpoint's retained routes.
    #[tokio::test]
    async fn list_neighbors_renders_retained_row_at_capture_time_endpoint_after_rebind() {
        let (peer_tx, mut peer_rx) = mpsc::channel(1);
        let (rib_tx, mut rib_rx) = mpsc::channel(1);
        let old_addr: IpAddr = "fe80::1".parse().unwrap();
        let new_addr: IpAddr = "fe80::2".parse().unwrap();
        let peer = PeerId::allocate(rustbgpd_rib::PeerEndpoint::new(
            old_addr,
            Some("swp1"),
            None,
        ));
        tokio::spawn(async move {
            while let Some(cmd) = peer_rx.recv().await {
                if let PeerManagerCommand::ListPeers { reply } = cmd {
                    let _ = reply.send(Vec::new());
                }
            }
        });
        let rib = tokio::spawn(async move {
            let Some(RibUpdate::QueryNeighborRibSnapshots { reply, .. }) = rib_rx.recv().await
            else {
                panic!("expected RIB snapshots");
            };
            let peer_scope = PeerScope::capture();
            assert!(peer.rebind(rustbgpd_rib::PeerEndpoint::new(
                new_addr,
                Some("swp1"),
                None
            )));
            let mut row = crate::test_support::neighbor_rib_snapshot(peer);
            row.remote_asn = Some(65001);
            row.gr_retention = vec![rustbgpd_rib::GrRetentionFamilyState {
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
                phase: rustbgpd_rib::GrRetentionPhase::GrRestart,
                remaining_secs: Some(30),
                stale_routes: 1,
            }];
            let _ = reply.send(NeighborRibSnapshotResponse {
                snapshots: Vec::new(),
                retained: vec![row],
                comparison: None,
                peer_scope,
            });
            peer
        });
        let svc = NeighborService::new(65000, AuthTier::SensitiveRead, peer_tx, rib_tx, None);
        let response = svc
            .list_neighbors(Request::new(proto::ListNeighborsRequest::default()))
            .await
            .unwrap()
            .into_inner();
        let [row] = &response.neighbors[..] else {
            panic!("expected the retained neighbor");
        };
        let config = row.config.as_ref().unwrap();
        assert_eq!(config.address, old_addr.to_string());
        assert_eq!(config.interface, "swp1");
        assert_eq!(row.retention_only, Some(true));
        let peer = rib.await.unwrap();
        assert!(peer.release());
    }

    /// A retention-only `GetNeighborState` row keeps the address captured with
    /// the RIB summary after its identity rebinds. Break-to-red: reading the
    /// handle after the await renders the rebound address.
    #[tokio::test]
    async fn get_neighbor_state_renders_retained_row_at_capture_time_endpoint_after_rebind() {
        let (peer_tx, mut peer_rx) = mpsc::channel(1);
        let (rib_tx, mut rib_rx) = mpsc::channel(1);
        let old_addr: IpAddr = "192.0.2.50".parse().unwrap();
        let new_addr: IpAddr = "192.0.2.51".parse().unwrap();
        let peer = PeerId::allocate(rustbgpd_rib::PeerEndpoint::new(old_addr, None, None));
        let peer_actor = tokio::spawn(async move {
            let PeerManagerCommand::GetPeerState { peer, reply } =
                peer_rx.recv().await.expect("peer lookup")
            else {
                panic!("expected peer lookup");
            };
            assert_eq!(peer.address, old_addr);
            reply.send(None).unwrap();
        });
        let rib = tokio::spawn(async move {
            let Some(RibUpdate::QueryNeighborRibSnapshots {
                reply,
                include_retained,
                ..
            }) = rib_rx.recv().await
            else {
                panic!("expected RIB snapshots");
            };
            assert_eq!(include_retained, RetainedRows::At(old_addr));
            let peer_scope = PeerScope::capture();
            assert!(peer.rebind(rustbgpd_rib::PeerEndpoint::new(new_addr, None, None)));
            let _ = reply.send(NeighborRibSnapshotResponse {
                snapshots: Vec::new(),
                retained: vec![crate::test_support::neighbor_rib_snapshot(peer)],
                comparison: None,
                peer_scope,
            });
            peer
        });
        let svc = NeighborService::new(65000, AuthTier::SensitiveRead, peer_tx, rib_tx, None);
        let state = svc
            .get_neighbor_state(Request::new(proto::GetNeighborStateRequest {
                address: old_addr.to_string(),
                ..Default::default()
            }))
            .await
            .unwrap()
            .into_inner();
        let config = state.config.as_ref().unwrap();
        assert_eq!(config.address, old_addr.to_string());
        assert_eq!(state.retention_only, Some(true));
        peer_actor.await.unwrap();
        let peer = rib.await.unwrap();
        assert!(peer.release());
    }

    /// Retained rows match listed neighbors by the endpoint captured with the
    /// RIB reply, not a later rebind. Break-to-red: matching the rebound
    /// endpoint folds the old retained routes into the row now listed there.
    #[test]
    fn fold_retained_into_listed_keeps_capture_time_endpoint_after_rebind() {
        let old_addr: IpAddr = "fe80::1".parse().unwrap();
        let new_addr: IpAddr = "fe80::2".parse().unwrap();
        let peer = PeerId::allocate(rustbgpd_rib::PeerEndpoint::new(
            old_addr,
            Some("swp1"),
            None,
        ));
        let peer_scope = PeerScope::capture();
        assert!(peer.rebind(rustbgpd_rib::PeerEndpoint::new(
            new_addr,
            Some("swp1"),
            None
        )));
        let retained_row = crate::test_support::neighbor_rib_snapshot(peer);
        let mut infos = vec![peer_info(new_addr)];
        infos[0].interface = Some("swp1".into());
        let mut rows = vec![crate::test_support::neighbor_rib_snapshot(
            PeerId::UNASSIGNED,
        )];
        let mut retained = vec![retained_row];
        fold_retained_into_listed(&infos, &mut rows, &mut retained, &peer_scope);
        assert_eq!(rows[0].peer, PeerId::UNASSIGNED);
        assert_eq!(retained.len(), 1);
        assert!(peer.release());
    }

    /// A neighbor that a graceful restart keeps, with a route or without one,
    /// over a real RIB: it is down, then connected with its OPEN still to
    /// come. In both, the neighbor list has it once, on each page, the route
    /// reads know it and show its kept route, and a policy dry run on its
    /// input evaluates that route.
    #[tokio::test]
    async fn neighbor_and_route_reads_agree_on_a_returning_neighbor() {
        for kept in [1, 0] {
            check_reads_of_a_returning_neighbor(kept).await;
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one retained neighbor is read through every service in both states"
    )]
    async fn check_reads_of_a_returning_neighbor(kept: usize) {
        use proto::rib_service_server::RibService as RibServiceRpc;

        const FAMILY: (rustbgpd_wire::Afi, rustbgpd_wire::Safi) =
            (rustbgpd_wire::Afi::Ipv4, rustbgpd_wire::Safi::Unicast);
        let addr: IpAddr = "192.0.2.10".parse().unwrap();
        let other: IpAddr = "192.0.2.20".parse().unwrap();
        let peer = PeerId::allocate(rustbgpd_rib::PeerEndpoint::new(addr, None, None));
        let (rib_tx, rib_rx) = mpsc::channel(64);
        let rib = rustbgpd_rib::RibManager::new(
            rib_rx,
            mpsc::channel(1).1,
            None,
            None,
            rustbgpd_telemetry::BgpMetrics::new(),
        );
        tokio::spawn(rib.run());
        let prefix = rustbgpd_wire::Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(
            std::net::Ipv4Addr::new(198, 51, 100, 0),
            24,
        ));
        let mut route = crate::test_support::unicast_route(prefix, addr);
        route.peer = peer;
        let (outbound_tx, _outbound_rx) = mpsc::channel(16);
        for update in [
            RibUpdate::PeerUp {
                supersedes: None,
                per_client_best: false,
                interpret_rfc1997: true,
                session_id: 1,
                peer,
                peer_asn: 65002,
                peer_router_id: std::net::Ipv4Addr::new(10, 0, 0, 2),
                outbound_tx,
                export_policy: None,
                sendable_families: vec![FAMILY],
                is_ebgp: true,
                route_reflector_client: false,
                sole_neighbor: false,
                orr_vantage: None,
                add_path_send_families: vec![],
                negotiated_orf_recv: vec![],
                negotiated_llgr_families: vec![],
            },
            RibUpdate::RoutesReceived {
                peer,
                session_id: 1,
                announced: std::iter::repeat_n(route, kept).collect(),
                withdrawn: vec![],
                flowspec_announced: vec![],
                flowspec_withdrawn: vec![],
                evpn_announced: vec![],
                evpn_withdrawn: vec![],
                validated_with: None,
            },
            RibUpdate::PeerGracefulRestart {
                peer,
                session_id: 1,
                restart_time: 120,
                stale_routes_time: 360,
                gr_families: vec![FAMILY],
                peer_notification_gr: false,
                peer_llgr_capable: false,
                peer_llgr_families: vec![],
                llgr_stale_time: 0,
            },
        ] {
            rib_tx.send(update).await.unwrap();
        }

        for connected in [false, true] {
            // As the peer manager publishes it: gone while down, and without
            // an identity until its OPEN is validated.
            let mut publisher = crate::import_roster::ImportRosterPublisher::new();
            let row = |address, rib_peer| crate::import_roster::ImportRosterPeer {
                key: PeerKey::new(address, None, None),
                session_id: 2,
                publication: tokio::sync::watch::channel(None).1,
                rib_peer,
            };
            let mut rows = vec![row(
                other,
                rustbgpd_transport::RibPeerSlot::assigned(PeerId::from_addr(other)),
            )];
            if connected {
                let slot = rustbgpd_transport::RibPeerSlot::resume_after_open(peer, 65002, false);
                rows.insert(0, row(addr, slot));
            }
            publisher.publish(rows, std::sync::Arc::new([]));

            let (peer_tx, mut peer_rx) = mpsc::channel(16);
            tokio::spawn(async move {
                while let Some(cmd) = peer_rx.recv().await {
                    let info = |address| {
                        let mut info = peer_info(address);
                        info.state = rustbgpd_fsm::SessionState::OpenSent;
                        info
                    };
                    let listed = |address| address == other || (connected && address == addr);
                    match cmd {
                        PeerManagerCommand::ListPeers { reply } => {
                            let peers = [addr, other].into_iter().filter(|a| listed(*a));
                            let _ = reply.send(peers.map(info).collect());
                        }
                        PeerManagerCommand::GetPeerState { peer, reply } => {
                            let _ = reply.send(listed(peer.address).then(|| info(peer.address)));
                        }
                        PeerManagerCommand::HasPeerAddress { address, reply } => {
                            let _ = reply.send(listed(address));
                        }
                        _ => panic!("unexpected peer read command"),
                    }
                }
            });
            let known = crate::actor_read::KnownPeerQueries {
                peer_manager: peer_tx.clone(),
                operator_lane: None,
                rib: rib_tx.clone(),
                daemon_gate: DaemonGate::new(),
                roster: Some(publisher.reader()),
            };
            known
                .require_known(&PeerKey::new(addr, None, None))
                .await
                .unwrap();
            let routes =
                crate::rib_service::RibService::new(rib_tx.clone()).with_known_peer_queries(known);
            let policies = crate::policy_service::PolicyService::new(
                AuthTier::SensitiveRead,
                peer_tx.clone(),
                None,
                None,
            )
            .with_rib_query(rib_tx.clone())
            .with_import_roster(publisher.reader());
            let neighbors = NeighborService::new(
                65000,
                AuthTier::SensitiveRead,
                peer_tx,
                rib_tx.clone(),
                None,
            )
            .with_peer_roster(publisher.reader());

            let (mut listed, mut token) = (Vec::new(), String::new());
            loop {
                let page = neighbors
                    .list_neighbors(Request::new(proto::ListNeighborsRequest {
                        page_size: 1,
                        page_token: token,
                    }))
                    .await
                    .unwrap()
                    .into_inner();
                assert_eq!(page.total_count, 2, "connected: {connected}");
                listed.extend(page.neighbors.into_iter().map(|row| {
                    let stale = row.gr_retention.first().and_then(|kept| kept.stale_routes);
                    (row.config.unwrap().address, stale)
                }));
                if page.next_page_token.is_empty() {
                    break;
                }
                token = page.next_page_token;
            }
            assert_eq!(
                listed,
                [
                    (addr.to_string(), Some(kept as u64)),
                    (other.to_string(), None)
                ],
                "connected: {connected}"
            );
            let state = neighbors
                .get_neighbor_state(Request::new(proto::GetNeighborStateRequest {
                    address: addr.to_string(),
                    ..Default::default()
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(state.gr_retention.len(), 1, "connected: {connected}");

            let received = |address: IpAddr| {
                RibServiceRpc::list_received_routes(
                    &routes,
                    Request::new(proto::ListRoutesRequest {
                        neighbor_address: address.to_string(),
                        ..Default::default()
                    }),
                )
            };
            let page = received(addr).await.unwrap().into_inner();
            assert_eq!(page.routes.len(), kept, "connected: {connected}");
            let dry_run = proto::policy_service_server::PolicyService::test_policy(
                &policies,
                Request::new(proto::TestPolicyRequest {
                    rpol_source: "policy all { term all { accept } }".into(),
                    policy: "all".into(),
                    direction: "import".into(),
                    peer: addr.to_string(),
                    ..Default::default()
                }),
            );
            let dry_run = dry_run.await.unwrap().into_inner();
            assert!(dry_run.compiled, "{}", dry_run.diagnostics);
            assert_eq!(dry_run.routes_evaluated, kept as u64, "{connected}");
            let unknown = received("192.0.2.30".parse().unwrap()).await;
            assert_eq!(unknown.unwrap_err().code(), tonic::Code::NotFound);
        }
    }

    #[tokio::test]
    async fn get_neighbor_state_reports_pending_initial_roster_as_unavailable() {
        let (watchdog, _terminal) =
            crate::runtime_config_settlement::RuntimeConfigSettlementWatchdog::for_crate_test(
                Duration::from_secs(60),
            );
        let gate = DaemonGate::new();
        gate.arm_initial_roster();
        let (peer_tx, mut peer_rx) = mpsc::channel(4);
        let (rib_tx, _rib_rx) = mpsc::channel(1);
        let svc = NeighborService::new(65001, AuthTier::OperatorOnly, peer_tx, rib_tx, None)
            .with_runtime_config_settlement((*watchdog).clone(), gate);
        let responder = tokio::spawn(async move {
            let Some(PeerManagerCommand::GetPeerState { reply, .. }) = peer_rx.recv().await else {
                panic!("expected one peer state query");
            };
            reply.send(None).unwrap();
        });
        let error = svc
            .get_neighbor_state(Request::new(proto::GetNeighborStateRequest {
                address: "192.0.2.9".into(),
                ..Default::default()
            }))
            .await
            .unwrap_err();
        responder.await.unwrap();
        assert_eq!(error.code(), tonic::Code::Unavailable);
        assert_eq!(
            error.message(),
            "initial configured-peer roster not installed"
        );
    }

    #[tokio::test]
    async fn get_neighbor_state_maps_interface_misses_across_roster_completion() {
        let (watchdog, _terminal) =
            crate::runtime_config_settlement::RuntimeConfigSettlementWatchdog::for_crate_test(
                Duration::from_secs(60),
            );
        let gate = DaemonGate::new();
        let mut peer = crate::import_roster::test_support::peer(
            "fe80::1",
            tokio::sync::watch::channel(None).1,
        );
        peer.key = PeerKey::new("fe80::1".parse().unwrap(), Some("eth0".to_string()), None);
        let roster = crate::import_roster::test_support::publisher(vec![peer], vec![]);
        let (peer_tx, mut peer_rx) = mpsc::channel(4);
        let (rib_tx, _rib_rx) = mpsc::channel(1);
        let svc = NeighborService::new(65001, AuthTier::OperatorOnly, peer_tx, rib_tx, None)
            .with_runtime_config_settlement((*watchdog).clone(), gate.clone())
            .with_peer_roster(roster.reader());
        let completing = gate.clone();
        let responder = tokio::spawn(async move {
            while let Some(command) = peer_rx.recv().await {
                let PeerManagerCommand::ListPeers { reply } = command else {
                    panic!("unexpected peer-manager command");
                };
                completing.complete_initial_roster();
                reply.send(Vec::new()).unwrap();
            }
        });
        for (address, interface) in [("fe80::1%eth1", ""), ("", "eth1")] {
            gate.arm_initial_roster();
            for code in [tonic::Code::Unavailable, tonic::Code::NotFound] {
                let error = svc
                    .get_neighbor_state(Request::new(proto::GetNeighborStateRequest {
                        address: address.into(),
                        interface: interface.into(),
                        ..Default::default()
                    }))
                    .await
                    .unwrap_err();
                assert_eq!(error.code(), code, "{error:?}");
            }
        }
        drop(svc);
        responder.await.unwrap();
    }

    #[tokio::test]
    async fn owned_neighbor_begin_rejection_is_clean_and_fence_is_retained() {
        for (error, fenced) in [
            (
                crate::peer_types::ConfiguredOwnerPublicationError::RibNotAccepted(
                    "rib down".into(),
                ),
                false,
            ),
            (
                crate::peer_types::ConfiguredOwnerPublicationError::RibAcknowledgementLost,
                true,
            ),
        ] {
            let (peer_tx, mut peer_rx) = mpsc::channel(1);
            let call = tokio::spawn(owned_neighbor_mutation_body(
                None,
                None,
                None,
                "test neighbor delete",
                peer_tx,
                Duration::from_secs(10),
                OwnedNeighborMutation::DynamicDelete {
                    prefix: "10.0.0.0/24".into(),
                },
                None,
                |ack| ConfigEvent::DynamicNeighborDeleted {
                    prefix: "10.0.0.0/24".into(),
                    ack: Some(ack),
                },
            ));
            let Some(PeerManagerCommand::ConfiguredOwnerPublication { operation, reply }) =
                peer_rx.recv().await
            else {
                panic!("expected Begin");
            };
            assert_eq!(operation, ConfiguredOwnerPublicationOperation::Begin);
            reply.send(Err(error)).unwrap();
            let outcome = call.await.unwrap();
            if fenced {
                match outcome {
                    OwnedRuntimeConfigOutcome::Fenced { error, reason } => {
                        assert_eq!(
                            reason,
                            crate::runtime_config_settlement::RuntimeConfigFenceReason::AcknowledgementLost
                        );
                        assert!(
                            error
                                .message()
                                .contains("configured-owner publication failed"),
                            "{}",
                            error.message()
                        );
                    }
                    _ => panic!("expected fenced Begin"),
                }
            } else {
                match outcome {
                    OwnedRuntimeConfigOutcome::CleanNoEffect(Err(error)) => {
                        assert_eq!(error.code(), tonic::Code::Internal);
                        assert!(
                            error
                                .message()
                                .contains("configured-owner publication failed"),
                            "{}",
                            error.message()
                        );
                    }
                    _ => panic!("expected clean Begin rejection"),
                }
            }
            assert!(peer_rx.try_recv().is_err());
        }
    }

    #[tokio::test]
    async fn owned_neighbor_ambiguous_compensation_fences_without_publication() {
        let (peer_tx, mut peer_rx) = mpsc::channel(1);
        let call = tokio::spawn(owned_neighbor_mutation_body(
            None,
            None,
            None,
            "test neighbor delete",
            peer_tx,
            Duration::from_secs(10),
            OwnedNeighborMutation::DynamicDelete {
                prefix: "10.0.0.0/24".into(),
            },
            None,
            |ack| ConfigEvent::DynamicNeighborDeleted {
                prefix: "10.0.0.0/24".into(),
                ack: Some(ack),
            },
        ));
        let Some(PeerManagerCommand::ConfiguredOwnerPublication { operation, reply }) =
            peer_rx.recv().await
        else {
            panic!("expected Begin");
        };
        assert_eq!(operation, ConfiguredOwnerPublicationOperation::Begin);
        reply
            .send(Ok(crate::peer_types::ConfiguredOwnerPublicationReceipt(1)))
            .unwrap();
        let Some(PeerManagerCommand::OwnedNeighborMutation { reply, .. }) = peer_rx.recv().await
        else {
            panic!("expected owned neighbor mutation");
        };
        reply
            .send(OwnedNeighborMutationOutcome::CompensationAmbiguous(
                OwnedNeighborMutationError::Dynamic(DynamicRangeError::Invalid("partial".into())),
            ))
            .unwrap();
        match call.await.unwrap() {
            OwnedRuntimeConfigOutcome::Fenced { error, reason } => {
                assert_eq!(
                    reason,
                    crate::runtime_config_settlement::RuntimeConfigFenceReason::KnownDivergence
                );
                assert_eq!(error.code(), tonic::Code::InvalidArgument);
                assert_eq!(error.message(), "partial");
            }
            _ => panic!("expected fenced ambiguous compensation"),
        }
        assert!(peer_rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn owned_neighbor_commit_failure_after_success_fences() {
        let (config_tx, mut config_rx) = mpsc::channel(1);
        let permit = config_tx.reserve_owned().await.unwrap();
        let (peer_tx, mut peer_rx) = mpsc::channel(4);
        let call = tokio::spawn(owned_neighbor_mutation_body(
            None,
            None,
            None,
            "test neighbor delete",
            peer_tx,
            Duration::from_secs(10),
            OwnedNeighborMutation::DynamicDelete {
                prefix: "10.0.0.0/24".into(),
            },
            Some(ConfigEventPermit::new(permit, None)),
            |ack| ConfigEvent::DynamicNeighborDeleted {
                prefix: "10.0.0.0/24".into(),
                ack: Some(ack),
            },
        ));
        let Some(ConfigEvent::DynamicNeighborDeleted {
            ack: Some(crate::peer_types::ConfigPersistAck::Staged { staged, commit, .. }),
            ..
        }) = config_rx.recv().await
        else {
            panic!("expected a staged dynamic-neighbor delete");
        };
        staged.send(Ok(())).unwrap();
        let Some(PeerManagerCommand::ConfiguredOwnerPublication { operation, reply }) =
            peer_rx.recv().await
        else {
            panic!("expected Begin");
        };
        assert_eq!(operation, ConfiguredOwnerPublicationOperation::Begin);
        reply
            .send(Ok(crate::peer_types::ConfiguredOwnerPublicationReceipt(1)))
            .unwrap();
        let Some(PeerManagerCommand::OwnedNeighborMutation { reply, .. }) = peer_rx.recv().await
        else {
            panic!("expected owned neighbor mutation");
        };
        reply.send(OwnedNeighborMutationOutcome::Success).unwrap();
        let commit_reply = commit.await.expect("runtime success must request commit");
        commit_reply
            .send(crate::peer_types::ConfigPersistCommitOutcome::NotPublished(
                "disk full".into(),
            ))
            .unwrap();
        match call.await.unwrap() {
            OwnedRuntimeConfigOutcome::Fenced { error, reason } => {
                assert_eq!(
                    reason,
                    crate::runtime_config_settlement::RuntimeConfigFenceReason::KnownDivergence
                );
                assert_eq!(error.code(), tonic::Code::Internal);
                assert!(error.message().contains("disk full"), "{}", error.message());
            }
            _ => panic!("expected fenced commit failure"),
        }
        assert!(peer_rx.try_recv().is_err());
    }

    #[test]
    fn neighbor_create_refusals_name_field_and_fix() {
        let base = || proto::NeighborConfig {
            address: "10.0.0.9".into(),
            remote_asn: 65009,
            ..Default::default()
        };
        let intent = |config: proto::NeighborConfig, paths: &[&str]| proto::NeighborCreateIntent {
            config: Some(config),
            override_mask: Some(prost_types::FieldMask {
                paths: paths.iter().map(|path| (*path).to_string()).collect(),
            }),
        };
        for (config, expected) in [
            (
                proto::NeighborConfig {
                    remove_private_as: "bogus".into(),
                    ..base()
                },
                "unknown remove_private_as mode \"bogus\"",
            ),
            (
                proto::NeighborConfig {
                    role: "bogus".into(),
                    ..base()
                },
                "unknown BGP role \"bogus\"",
            ),
            (
                proto::NeighborConfig {
                    address: "fe80::1".into(),
                    ..base()
                },
                "interface is required for IPv6 link-local neighbors",
            ),
            (
                proto::NeighborConfig {
                    hold_time: 70_000,
                    ..base()
                },
                "hold_time exceeds u16 range",
            ),
            (
                proto::NeighborConfig {
                    min_hold_time: Some(70_000),
                    ..base()
                },
                "min_hold_time exceeds u16 range",
            ),
            (
                proto::NeighborConfig {
                    min_hold_time: Some(2),
                    ..base()
                },
                "min_hold_time must be between 3 and 65535",
            ),
            (
                proto::NeighborConfig {
                    max_prefix_restart_seconds: Some(0),
                    ..base()
                },
                "max_prefix_restart_seconds must be greater than zero when set",
            ),
        ] {
            let error = parse_presence_aware_create(intent(config, &[])).unwrap_err();
            assert_eq!(error.code(), tonic::Code::InvalidArgument);
            assert!(error.message().contains(expected), "{error}");
        }
        let overflow = proto::NeighborConfig {
            paths_limit_receive_max: 70_000,
            ..base()
        };
        let error = parse_presence_aware_create(intent(
            overflow,
            &[
                "add_path_receive",
                "add_path_send",
                "add_path_send_max",
                "paths_limit_receive_max",
            ],
        ))
        .unwrap_err();
        assert_eq!(error.code(), tonic::Code::InvalidArgument);
        assert!(
            error
                .message()
                .contains("paths_limit_receive_max must be <= 65535"),
            "{error}"
        );
    }

    #[test]
    fn neighbor_page_tokens_and_dynamic_range_status_refuse_bad_input() {
        for token in ["bad", "2~10.0.0.1~"] {
            let error = decode_neighbor_page_key(token).unwrap_err();
            assert_eq!(error.code(), tonic::Code::InvalidArgument);
            assert_eq!(error.message(), "invalid page_token");
        }
        let status = dynamic_range_error_status(DynamicRangeError::AlreadyExists(
            "range 192.0.2.0/24 already exists".into(),
        ));
        assert_eq!(status.code(), tonic::Code::AlreadyExists);
        assert_eq!(status.message(), "range 192.0.2.0/24 already exists");
    }

    #[tokio::test]
    async fn add_dynamic_neighbor_requires_range() {
        let (peer_tx, _peer_rx) = mpsc::channel(1);
        let (rib_tx, _rib_rx) = mpsc::channel(1);
        let svc = NeighborService::new(65001, AuthTier::OperatorOnly, peer_tx, rib_tx, None);
        let error = svc
            .add_dynamic_neighbor(Request::new(proto::AddDynamicNeighborRequest::default()))
            .await
            .unwrap_err();
        assert_eq!(error.code(), tonic::Code::InvalidArgument);
        assert_eq!(error.message(), "range is required");
    }
}
