//! gRPC peer-group service — reusable neighbor defaults and membership.

use std::time::Duration;

use tokio::sync::mpsc;
use tonic::{Request, Response, Status};

use crate::actor_read::peer_manager_read;
use crate::audit::{set_peer_group_summary, set_request_summary, set_request_target};
use crate::authz::{AuthTier, ResolvedPrincipal};
use crate::health_probe::DaemonGate;
use crate::neighbor_service::{
    family_to_string, parse_families_proto, parse_remove_private_as_proto,
};
use crate::owner_publication::dispatch_configured_owner_publication;
use crate::peer_types::{
    AddPathDefinition, ConfigEvent, ConfigEventPermit, ConfiguredOwnerPublicationOperation,
    OwnedCatalogMutation, OwnedCatalogMutationOutcome, PeerGroupDefinition, PeerManagerCommand,
    PolicyStatementDefinition,
};
use crate::policy_helpers::proto_statement_to_input;
use crate::proto;
use crate::runtime_config_settlement::{
    OwnedRuntimeConfigOperation, OwnedRuntimeConfigOutcome, OwnedRuntimeConfigRequestContext,
    RuntimeConfigOperationKind, RuntimeConfigSettlementPhase, RuntimeConfigSettlementWatchdog,
    before_pre_effect_deadline,
};
use crate::server::{
    ConfigMutationGateFn, OwnedCatalogDispatch, RuntimeConfigCoordinator,
    catalog_mutation_error_to_status, check_config_mutation_gate, dispatch_owned_catalog_mutation,
    fully_compensated_status, read_only_rejection, reserve_config_event_slot,
    stage_runtime_config_event_typed, with_catalog_persist_ack,
};

const OWNED_PEER_GROUP_ACTOR_TIMEOUT: Duration = Duration::from_mins(10);

fn input_statement_to_proto(statement: &PolicyStatementDefinition) -> proto::PolicyStatement {
    proto::PolicyStatement {
        action: statement.action.clone(),
        prefix: statement.prefix.clone(),
        ge: statement.ge.map(u32::from),
        le: statement.le.map(u32::from),
        match_community: statement.match_community.clone(),
        match_as_path: statement.match_as_path.clone(),
        match_neighbor_set: statement.match_neighbor_set.clone(),
        match_route_type: statement.match_route_type.clone(),
        match_evpn_route_type: statement.match_evpn_route_type.map(u32::from),
        match_as_path_length_ge: statement.match_as_path_length_ge,
        match_as_path_length_le: statement.match_as_path_length_le,
        match_local_pref_ge: statement.match_local_pref_ge,
        match_local_pref_le: statement.match_local_pref_le,
        match_med_ge: statement.match_med_ge,
        match_med_le: statement.match_med_le,
        match_next_hop: statement.match_next_hop.clone(),
        match_rpki_validation: statement.match_rpki_validation.clone(),
        match_aspa_validation: statement.match_aspa_validation.clone(),
        set_local_pref: statement.set_local_pref,
        set_med: statement.set_med,
        set_next_hop: statement.set_next_hop.clone(),
        set_community_add: statement.set_community_add.clone(),
        set_community_remove: statement.set_community_remove.clone(),
        set_as_path_prepend: statement.set_as_path_prepend.as_ref().map(|prepend| {
            proto::AsPathPrepend {
                asn: prepend.asn,
                count: u32::from(prepend.count),
            }
        }),
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "peer-group conversion mirrors the complete protobuf definition"
)]
fn proto_definition_to_input(
    definition: proto::PeerGroupDefinition,
) -> Result<PeerGroupDefinition, Status> {
    if definition.max_prefix_restart_seconds == Some(0) {
        return Err(Status::invalid_argument(
            "max_prefix_restart_seconds must be greater than zero when set",
        ));
    }
    let hold_time = definition
        .hold_time
        .map(u16::try_from)
        .transpose()
        .map_err(|_| Status::invalid_argument("hold_time exceeds u16 range"))?;
    let min_hold_time = definition
        .min_hold_time
        .map(u16::try_from)
        .transpose()
        .map_err(|_| Status::invalid_argument("min_hold_time exceeds u16 range"))?;
    if min_hold_time.is_some_and(|minimum| minimum < 3) {
        return Err(Status::invalid_argument(
            "min_hold_time must be between 3 and 65535",
        ));
    }
    let gr_restart_time = definition
        .gr_restart_time
        .map(u16::try_from)
        .transpose()
        .map_err(|_| Status::invalid_argument("gr_restart_time exceeds u16 range"))?;
    let gr_peer_restart_time_max = definition
        .gr_peer_restart_time_max
        .map(u16::try_from)
        .transpose()
        .map_err(|_| Status::invalid_argument("gr_peer_restart_time_max exceeds u16 range"))?;
    let import_policy = definition
        .import_policy
        .into_iter()
        .map(proto_statement_to_input)
        .collect::<Result<Vec<_>, _>>()?;
    let export_policy = definition
        .export_policy
        .into_iter()
        .map(proto_statement_to_input)
        .collect::<Result<Vec<_>, _>>()?;
    let group_families = |labels: &[String]| -> Result<Vec<String>, Status> {
        if labels.is_empty() {
            return Ok(Vec::new());
        }
        Ok(parse_families_proto(labels)?
            .into_iter()
            .map(|(afi, safi)| family_to_string(afi, safi))
            .collect())
    };
    let families = group_families(&definition.families)?;
    let required_families = group_families(&definition.required_families)?;
    let remove_private_as = definition
        .remove_private_as
        .as_deref()
        .map(parse_remove_private_as_proto)
        .transpose()?
        .map_or_else(String::new, |mode| match mode {
            rustbgpd_transport::RemovePrivateAs::Disabled => String::new(),
            rustbgpd_transport::RemovePrivateAs::Remove => "remove".to_string(),
            rustbgpd_transport::RemovePrivateAs::All => "all".to_string(),
            rustbgpd_transport::RemovePrivateAs::Replace => "replace".to_string(),
        });

    // Unresolved passthrough: `orr_vantage` accepts an IP address or the
    // literal "peer_address", and the config layer owns both the syntax
    // rejection (`ConfigError::InvalidOrrVantage`) and the per-peer collapse.
    let orr_vantage = definition.orr_vantage.clone();
    let session_options = crate::neighbor_service::session_options_from_proto(
        definition.allow_own_as,
        definition.as_override,
        definition.remote_port,
        definition.passive,
        definition.connect_retry_time,
    )?;
    let paths_limit_receive_max = definition
        .paths_limit_receive_max
        .map(|value| {
            u16::try_from(value)
                .map_err(|_| Status::invalid_argument("paths_limit_receive_max must be <= 65535"))
        })
        .transpose()?;
    let ttl_security_hops = definition
        .ttl_security_hops
        .map(|value| {
            u8::try_from(value)
                .ok()
                .and_then(std::num::NonZeroU8::new)
                .ok_or_else(|| {
                    Status::invalid_argument("ttl_security_hops must be between 1 and 255")
                })
        })
        .transpose()?;
    let discard_path_attributes = definition
        .discard_path_attributes
        .into_iter()
        .map(|code| {
            u8::try_from(code).map_err(|_| {
                Status::invalid_argument("discard_path_attributes values must be <= 255")
            })
        })
        .collect::<Result<std::collections::BTreeSet<_>, _>>()?
        .into_iter()
        .collect();

    Ok(PeerGroupDefinition {
        hold_time,
        min_hold_time,
        send_hold_time: definition.send_hold_time,
        max_prefixes: definition.max_prefixes,
        max_prefix_restart_seconds: definition.max_prefix_restart_seconds,
        md5_password: definition.md5_password.map(Into::into),
        ttl_security: definition.ttl_security,
        ttl_security_hops,
        families,
        required_families,
        graceful_restart: definition.graceful_restart,
        gr_restart_time,
        gr_peer_restart_time_max,
        gr_stale_routes_time: definition.gr_stale_routes_time,
        llgr_stale_time: definition.llgr_stale_time,
        local_address: definition.local_address,
        local_asn: definition.local_asn,
        local_asn_mode: definition.local_asn_mode,
        session_options,
        local_ipv6_nexthop: definition.local_ipv6_nexthop,
        route_reflector_client: definition.route_reflector_client,
        orr_vantage,
        route_server_client: definition.route_server_client,
        per_client_best: definition.per_client_best,
        remove_private_as: if remove_private_as.is_empty() {
            None
        } else {
            Some(remove_private_as)
        },
        discard_path_attributes,
        add_path: definition
            .add_path_receive
            .map(|receive| AddPathDefinition {
                receive_max: paths_limit_receive_max,
                receive,
                send: definition.add_path_send.unwrap_or(false),
                send_max: definition.add_path_send_max,
            })
            .or_else(|| {
                definition.add_path_send.map(|send| AddPathDefinition {
                    receive_max: paths_limit_receive_max,
                    receive: false,
                    send,
                    send_max: definition.add_path_send_max,
                })
            })
            .or_else(|| {
                paths_limit_receive_max.map(|receive_max| AddPathDefinition {
                    receive_max: Some(receive_max),
                    receive: false,
                    send: false,
                    send_max: definition.add_path_send_max,
                })
            }),
        import_policy,
        export_policy,
        import_policy_chain: definition.import_policy_chain,
        export_policy_chain: definition.export_policy_chain,
    })
}

fn input_definition_to_proto(definition: &PeerGroupDefinition) -> proto::PeerGroupDefinition {
    proto::PeerGroupDefinition {
        hold_time: definition.hold_time.map(u32::from),
        min_hold_time: definition.min_hold_time.map(u32::from),
        send_hold_time: definition.send_hold_time,
        max_prefixes: definition.max_prefixes,
        max_prefix_restart_seconds: definition.max_prefix_restart_seconds,
        // Read RPCs expose the group shape, not credential material.
        md5_password: None,
        md5_password_set: Some(definition.md5_password.is_some()),
        ttl_security: definition.ttl_security,
        ttl_security_hops: definition
            .ttl_security_hops
            .map(std::num::NonZeroU8::get)
            .map(u32::from),
        families: definition.families.clone(),
        required_families: definition.required_families.clone(),
        graceful_restart: definition.graceful_restart,
        gr_restart_time: definition.gr_restart_time.map(u32::from),
        gr_peer_restart_time_max: definition.gr_peer_restart_time_max.map(u32::from),
        gr_stale_routes_time: definition.gr_stale_routes_time,
        llgr_stale_time: definition.llgr_stale_time,
        local_address: definition.local_address.clone(),
        local_asn: definition.local_asn,
        local_asn_mode: definition.local_asn_mode.clone(),
        allow_own_as: definition.session_options.allow_own_as.map(u32::from),
        as_override: definition.session_options.as_override,
        remote_port: definition.session_options.remote_port.map(u32::from),
        passive: definition.session_options.passive,
        connect_retry_time: definition.session_options.connect_retry_time.map(u32::from),
        local_ipv6_nexthop: definition.local_ipv6_nexthop.clone(),
        route_reflector_client: definition.route_reflector_client,
        orr_vantage: definition.orr_vantage.clone(),
        route_server_client: definition.route_server_client,
        per_client_best: definition.per_client_best,
        remove_private_as: definition.remove_private_as.clone(),
        discard_path_attributes: definition
            .discard_path_attributes
            .iter()
            .copied()
            .map(u32::from)
            .collect(),
        add_path_receive: definition
            .add_path
            .as_ref()
            .map(|add_path| add_path.receive),
        add_path_send: definition.add_path.as_ref().map(|add_path| add_path.send),
        add_path_send_max: definition
            .add_path
            .as_ref()
            .and_then(|add_path| add_path.send_max),
        paths_limit_receive_max: definition
            .add_path
            .as_ref()
            .and_then(|add_path| add_path.receive_max)
            .map(u32::from),
        import_policy: definition
            .import_policy
            .iter()
            .map(input_statement_to_proto)
            .collect(),
        export_policy: definition
            .export_policy
            .iter()
            .map(input_statement_to_proto)
            .collect(),
        import_policy_chain: definition.import_policy_chain.clone(),
        export_policy_chain: definition.export_policy_chain.clone(),
    }
}

/// gRPC service for peer-group CRUD and neighbor membership assignment.
pub struct PeerGroupService {
    max_tier: AuthTier,
    peer_mgr_tx: mpsc::Sender<PeerManagerCommand>,
    config_tx: Option<mpsc::Sender<ConfigEvent>>,
    runtime_config_lock: RuntimeConfigCoordinator,
    config_mutation_gate: Option<ConfigMutationGateFn>,
    settlement: Option<(RuntimeConfigSettlementWatchdog, DaemonGate)>,
    owned_actor_timeout: Duration,
    /// Published managed-peer roster for scoped neighbor selectors.
    roster: Option<crate::import_roster::ImportRosterReader>,
}

impl PeerGroupService {
    /// Create a new peer-group service with the given channels and a
    /// private runtime-config lock (tests / embedded use).
    #[cfg(test)]
    #[must_use]
    pub fn new(
        max_tier: AuthTier,
        peer_mgr_tx: mpsc::Sender<PeerManagerCommand>,
        config_tx: Option<mpsc::Sender<ConfigEvent>>,
        config_mutation_gate: Option<ConfigMutationGateFn>,
    ) -> Self {
        Self::with_runtime_config_coordinator(
            max_tier,
            peer_mgr_tx,
            config_tx,
            config_mutation_gate,
            RuntimeConfigCoordinator::new(),
        )
    }

    /// Create a peer-group service sharing the daemon-wide runtime-config
    /// coordinator lock, so catalog mutations serialize with SIGHUP
    /// reload, neighbor / FIB-table CRUD, and config transactions.
    #[must_use]
    pub fn with_runtime_config_coordinator(
        max_tier: AuthTier,
        peer_mgr_tx: mpsc::Sender<PeerManagerCommand>,
        config_tx: Option<mpsc::Sender<ConfigEvent>>,
        config_mutation_gate: Option<ConfigMutationGateFn>,
        runtime_config_lock: RuntimeConfigCoordinator,
    ) -> Self {
        Self {
            max_tier,
            peer_mgr_tx,
            config_tx,
            runtime_config_lock,
            config_mutation_gate,
            settlement: None,
            owned_actor_timeout: OWNED_PEER_GROUP_ACTOR_TIMEOUT,
            roster: None,
        }
    }

    /// Resolve scoped neighbor selectors against the managed-peer roster.
    #[must_use]
    pub(crate) fn with_peer_roster(
        mut self,
        roster: crate::import_roster::ImportRosterReader,
    ) -> Self {
        self.roster = Some(roster);
        self
    }

    /// Arm peer-group CRUD with the process-wide fail-stop settlement owner.
    #[must_use]
    pub fn with_runtime_config_settlement(
        mut self,
        watchdog: RuntimeConfigSettlementWatchdog,
        daemon_gate: DaemonGate,
    ) -> Self {
        self.settlement = Some((watchdog, daemon_gate));
        self
    }

    async fn execute_owned_peer_group_mutation(
        &self,
        kind: RuntimeConfigOperationKind,
        operation_name: &'static str,
        intent: PeerGroupMutationIntent,
        persist_permit: Option<ConfigEventPermit>,
    ) -> Result<(), Status> {
        let peer_mgr_tx = self.peer_mgr_tx.clone();
        let config_mutation_gate = self.config_mutation_gate.clone();
        let actor_timeout = self.owned_actor_timeout;
        let settlement = self.settlement.clone();
        let daemon_gate = settlement.as_ref().map(|(_, gate)| gate.clone());
        let body = move |owned: Option<OwnedRuntimeConfigOperation>| async move {
            owned_peer_group_mutation_body(
                owned,
                daemon_gate,
                config_mutation_gate,
                operation_name,
                peer_mgr_tx,
                actor_timeout,
                intent,
                persist_permit,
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
                .map_err(|_| Status::internal("owned peer-group mutation task did not complete"))?
        };
        drop(attachment);
        result
    }
}

enum PeerGroupMutationIntent {
    Set {
        name: String,
        definition: Box<PeerGroupDefinition>,
        preserve_md5_password: bool,
        allow_passwordless_create: bool,
    },
    Delete {
        name: String,
    },
    SetNeighbor {
        address: std::net::IpAddr,
        interface: Option<String>,
        peer_group: String,
    },
    ClearNeighbor {
        address: std::net::IpAddr,
        interface: Option<String>,
    },
}

#[expect(
    clippy::too_many_arguments,
    reason = "the closed owner body lists each retained mutation and settlement dependency explicitly"
)]
#[expect(
    clippy::too_many_lines,
    reason = "the closed four-operation state machine remains linear so phase and ambiguity transitions stay auditable"
)]
async fn owned_peer_group_mutation_body(
    owned: Option<OwnedRuntimeConfigOperation>,
    daemon_gate: Option<DaemonGate>,
    config_mutation_gate: Option<ConfigMutationGateFn>,
    operation_name: &'static str,
    peer_mgr_tx: mpsc::Sender<PeerManagerCommand>,
    actor_timeout: Duration,
    intent: PeerGroupMutationIntent,
    persist_permit: Option<ConfigEventPermit>,
) -> OwnedRuntimeConfigOutcome<(), Status> {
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

    let (mutation, event) = match intent {
        PeerGroupMutationIntent::Set {
            name,
            mut definition,
            preserve_md5_password,
            allow_passwordless_create,
        } => {
            if preserve_md5_password {
                // A read with no effect takes the ordinary read bound, and
                // the pre-effect deadline caps it too, so a stalled actor
                // releases the coordinator quickly and cleanly.
                let read =
                    peer_manager_read(&peer_mgr_tx, |reply| PeerManagerCommand::GetPeerGroup {
                        name: name.clone(),
                        reply,
                    });
                let prior = match before_pre_effect_deadline(pre_effect_deadline, read).await {
                    Some(Ok(prior)) => prior,
                    Some(Err(error)) => {
                        return OwnedRuntimeConfigOutcome::CleanNoEffect(Err(error));
                    }
                    None => {
                        return OwnedRuntimeConfigOutcome::CleanNoEffect(Err(Status::unavailable(
                            "peer manager did not answer the peer-group read in time",
                        )));
                    }
                };
                match prior {
                    Some(prior) => definition.md5_password = prior.md5_password,
                    None if allow_passwordless_create => {}
                    None => {
                        return OwnedRuntimeConfigOutcome::CleanNoEffect(Err(Status::not_found(
                            format!("peer group {name} not found"),
                        )));
                    }
                }
            }
            (
                OwnedCatalogMutation::SetPeerGroup {
                    name: name.clone(),
                    definition: definition.clone(),
                },
                ConfigEvent::SetPeerGroup {
                    name,
                    definition: *definition,
                    ack: None,
                },
            )
        }
        PeerGroupMutationIntent::Delete { name } => (
            OwnedCatalogMutation::DeletePeerGroup { name: name.clone() },
            ConfigEvent::DeletePeerGroup { name, ack: None },
        ),
        PeerGroupMutationIntent::SetNeighbor {
            address,
            interface,
            peer_group,
        } => (
            OwnedCatalogMutation::SetNeighborPeerGroup {
                address,
                interface: interface.clone(),
                peer_group: peer_group.clone(),
            },
            ConfigEvent::SetNeighborPeerGroup {
                address,
                interface,
                peer_group,
                ack: None,
            },
        ),
        PeerGroupMutationIntent::ClearNeighbor { address, interface } => (
            OwnedCatalogMutation::ClearNeighborPeerGroup {
                address,
                interface: interface.clone(),
            },
            ConfigEvent::ClearNeighborPeerGroup {
                address,
                interface,
                ack: None,
            },
        ),
    };

    if let Some(operation) = &owned {
        operation.advance_phase(RuntimeConfigSettlementPhase::Mutating);
    }
    let staged = if let Some(permit) = persist_permit {
        match stage_runtime_config_event_typed(permit, pre_effect_deadline, |ack| {
            with_catalog_persist_ack(event, ack)
        })
        .await
        {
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
    let dispatch = dispatch_owned_catalog_mutation(
        peer_mgr_tx.clone(),
        actor_timeout,
        pre_effect_deadline,
        mutation,
    )
    .await;
    let outcome = match dispatch {
        OwnedCatalogDispatch::NotAccepted(error) => {
            drop(staged);
            OwnedRuntimeConfigOutcome::CleanNoEffect(Err(error))
        }
        OwnedCatalogDispatch::AcceptedReplyLost(error) => OwnedRuntimeConfigOutcome::Fenced {
            error,
            reason: crate::runtime_config_settlement::RuntimeConfigFenceReason::AcknowledgementLost,
        },
        OwnedCatalogDispatch::Replied(OwnedCatalogMutationOutcome::RejectedNoEffect(error)) => {
            drop(staged);
            OwnedRuntimeConfigOutcome::CleanNoEffect(Err(catalog_mutation_error_to_status(&error)))
        }
        OwnedCatalogDispatch::Replied(OwnedCatalogMutationOutcome::FullyCompensated(error)) => {
            drop(staged);
            OwnedRuntimeConfigOutcome::CleanNoEffect(Err(fully_compensated_status(
                &catalog_mutation_error_to_status(&error),
            )))
        }
        OwnedCatalogDispatch::Replied(OwnedCatalogMutationOutcome::CompensationAmbiguous(
            error,
        )) => OwnedRuntimeConfigOutcome::Fenced {
            error: catalog_mutation_error_to_status(&error),
            reason: crate::runtime_config_settlement::RuntimeConfigFenceReason::KnownDivergence,
        },
        OwnedCatalogDispatch::Replied(OwnedCatalogMutationOutcome::Success) => {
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
    // Begin was acknowledged before any reshape. Its final publication or
    // discard remains owned settlement, even after the admission deadline.
    match dispatch_configured_owner_publication(&peer_mgr_tx, actor_timeout, None, publication)
        .await
        .settlement_result()
    {
        Ok(_) => outcome,
        Err((error, reason)) => OwnedRuntimeConfigOutcome::Fenced { error, reason },
    }
}

#[tonic::async_trait]
impl proto::peer_group_service_server::PeerGroupService for PeerGroupService {
    async fn list_peer_groups(
        &self,
        request: Request<proto::ListPeerGroupsRequest>,
    ) -> Result<Response<proto::ListPeerGroupsResponse>, Status> {
        let req = request.into_inner();
        let paging = crate::list_page::parse_list_page_params(
            req.page_size,
            &req.page_token,
            "peer_groups",
            "",
            crate::list_page::decode_string_cursor,
        )?;
        let peer_groups = peer_manager_read(&self.peer_mgr_tx, |reply| {
            PeerManagerCommand::ListPeerGroups { reply }
        })
        .await?;
        let mut proto_groups: Vec<proto::NamedPeerGroup> = peer_groups
            .into_iter()
            .map(|peer_group| proto::NamedPeerGroup {
                name: peer_group.name,
                definition: Some(input_definition_to_proto(&peer_group.definition)),
            })
            .collect();
        proto_groups.sort_by(|left, right| left.name.cmp(&right.name));
        let (peer_groups, next_page_token, total_count) = match paging {
            None => (proto_groups, String::new(), 0),
            Some((limit, after)) => crate::list_page::paginate_sorted_strings(
                proto_groups,
                limit,
                after.as_deref(),
                |pg| pg.name.as_str(),
                "peer_groups",
                "",
            ),
        };
        Ok(Response::new(proto::ListPeerGroupsResponse {
            peer_groups,
            next_page_token,
            total_count,
        }))
    }

    async fn get_peer_group(
        &self,
        request: Request<proto::GetPeerGroupRequest>,
    ) -> Result<Response<proto::GetPeerGroupResponse>, Status> {
        let req = request.into_inner();
        if req.name.trim().is_empty() {
            return Err(Status::invalid_argument("name is required"));
        }
        let definition = peer_manager_read(&self.peer_mgr_tx, |reply| {
            PeerManagerCommand::GetPeerGroup {
                name: req.name.clone(),
                reply,
            }
        })
        .await?
        .ok_or_else(|| Status::not_found("peer group not found"))?;
        Ok(Response::new(proto::GetPeerGroupResponse {
            name: req.name,
            definition: Some(input_definition_to_proto(&definition)),
        }))
    }

    async fn set_peer_group(
        &self,
        request: Request<proto::SetPeerGroupRequest>,
    ) -> Result<Response<proto::SetPeerGroupResponse>, Status> {
        if let Some(status) = read_only_rejection(self.max_tier) {
            return Err(status);
        }
        let principal = ResolvedPrincipal::from_extensions(request.extensions());
        let summary = {
            let req = request.get_ref();
            let definition = req.definition.as_ref();
            set_peer_group_summary(
                &req.name,
                definition
                    .and_then(|definition| definition.md5_password.as_ref())
                    .is_some(),
                definition.and_then(|definition| definition.md5_password_set),
            )
        };
        set_request_summary(&request, summary);
        let req = request.into_inner();
        if req.name.trim().is_empty() {
            return Err(Status::invalid_argument("name is required"));
        }
        if req.name.len() > crate::MAX_PEER_GROUP_NAME_BYTES {
            return Err(Status::invalid_argument(format!(
                "peer-group name exceeds {}-byte limit",
                crate::MAX_PEER_GROUP_NAME_BYTES
            )));
        }
        let definition = req
            .definition
            .ok_or_else(|| Status::invalid_argument("definition is required"))?;
        let preserve_md5_password =
            definition.md5_password.is_none() && definition.md5_password_set.unwrap_or(true);
        let allow_passwordless_create =
            definition.md5_password.is_none() && definition.md5_password_set.is_none();
        let definition = proto_definition_to_input(definition)?;
        let persist_permit = reserve_config_event_slot(self.config_tx.clone(), principal).await?;

        self.execute_owned_peer_group_mutation(
            RuntimeConfigOperationKind::PeerGroupSet,
            "PeerGroupService.SetPeerGroup",
            PeerGroupMutationIntent::Set {
                name: req.name,
                definition: Box::new(definition),
                preserve_md5_password,
                allow_passwordless_create,
            },
            persist_permit,
        )
        .await?;

        Ok(Response::new(proto::SetPeerGroupResponse {}))
    }

    async fn delete_peer_group(
        &self,
        request: Request<proto::DeletePeerGroupRequest>,
    ) -> Result<Response<proto::DeletePeerGroupResponse>, Status> {
        if let Some(status) = read_only_rejection(self.max_tier) {
            return Err(status);
        }
        set_request_target(&request, &[("name", &request.get_ref().name)]);
        let principal = ResolvedPrincipal::from_extensions(request.extensions());
        let req = request.into_inner();
        if req.name.trim().is_empty() {
            return Err(Status::invalid_argument("name is required"));
        }

        let persist_permit = reserve_config_event_slot(self.config_tx.clone(), principal).await?;
        self.execute_owned_peer_group_mutation(
            RuntimeConfigOperationKind::PeerGroupDelete,
            "PeerGroupService.DeletePeerGroup",
            PeerGroupMutationIntent::Delete { name: req.name },
            persist_permit,
        )
        .await?;

        Ok(Response::new(proto::DeletePeerGroupResponse {}))
    }

    async fn set_neighbor_peer_group(
        &self,
        request: Request<proto::SetNeighborPeerGroupRequest>,
    ) -> Result<Response<proto::SetNeighborPeerGroupResponse>, Status> {
        if let Some(status) = read_only_rejection(self.max_tier) {
            return Err(status);
        }
        let req = request.get_ref();
        set_request_target(
            &request,
            &[
                ("peer", &req.address),
                ("interface", &req.interface),
                ("peer_group", &req.peer_group),
            ],
        );
        let principal = ResolvedPrincipal::from_extensions(request.extensions());
        let req = request.into_inner();
        let (address, interface) =
            membership_selector(&req.address, &req.interface, self.roster.as_ref())?;
        if req.peer_group.trim().is_empty() {
            return Err(Status::invalid_argument("peer_group is required"));
        }

        let persist_permit = reserve_config_event_slot(self.config_tx.clone(), principal).await?;
        self.execute_owned_peer_group_mutation(
            RuntimeConfigOperationKind::NeighborPeerGroupSet,
            "PeerGroupService.SetNeighborPeerGroup",
            PeerGroupMutationIntent::SetNeighbor {
                address,
                interface,
                peer_group: req.peer_group,
            },
            persist_permit,
        )
        .await?;

        Ok(Response::new(proto::SetNeighborPeerGroupResponse {}))
    }

    async fn clear_neighbor_peer_group(
        &self,
        request: Request<proto::ClearNeighborPeerGroupRequest>,
    ) -> Result<Response<proto::ClearNeighborPeerGroupResponse>, Status> {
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
        let (address, interface) =
            membership_selector(&req.address, &req.interface, self.roster.as_ref())?;

        let persist_permit = reserve_config_event_slot(self.config_tx.clone(), principal).await?;
        self.execute_owned_peer_group_mutation(
            RuntimeConfigOperationKind::NeighborPeerGroupClear,
            "PeerGroupService.ClearNeighborPeerGroup",
            PeerGroupMutationIntent::ClearNeighbor { address, interface },
            persist_permit,
        )
        .await?;

        Ok(Response::new(proto::ClearNeighborPeerGroupResponse {}))
    }
}

/// The neighbor a membership request selects. ADR-0142: an empty address
/// with an interface selects that interface's interface-only neighbor,
/// carried as the unspecified address with the interface, as live-policy
/// targets name it; otherwise the address, scoped by the interface when
/// link-local.
fn membership_selector(
    address: &str,
    interface: &str,
    roster: Option<&crate::import_roster::ImportRosterReader>,
) -> Result<(std::net::IpAddr, Option<String>), Status> {
    let interface = interface.trim();
    if address.is_empty() && !interface.is_empty() {
        return Ok((
            std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
            Some(interface.to_owned()),
        ));
    }
    let key = crate::peer_selector::require_neighbor("address", address, interface, roster)?;
    Ok((key.address, key.interface))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::GrpcAuditHandle;
    use crate::peer_types::{ConfiguredOwnerPublicationReceipt, NamedPeerGroupSnapshot};
    use crate::proto::peer_group_service_server::PeerGroupService as PeerGroupServiceRpc;
    use std::future::Future as _;
    use std::task::Poll;
    use tokio::sync::mpsc::error::TryRecvError;

    const PUBLICATION: ConfiguredOwnerPublicationReceipt = ConfiguredOwnerPublicationReceipt(7);

    async fn publication_reply(
        peer_rx: &mut mpsc::Receiver<PeerManagerCommand>,
        expected: ConfiguredOwnerPublicationOperation,
    ) -> tokio::sync::oneshot::Sender<
        Result<
            ConfiguredOwnerPublicationReceipt,
            crate::peer_types::ConfiguredOwnerPublicationError,
        >,
    > {
        let Some(PeerManagerCommand::ConfiguredOwnerPublication { operation, reply }) =
            peer_rx.recv().await
        else {
            panic!("expected owner publication {expected:?}");
        };
        assert_eq!(operation, expected);
        reply
    }

    async fn acknowledge_publication(
        peer_rx: &mut mpsc::Receiver<PeerManagerCommand>,
        operation: ConfiguredOwnerPublicationOperation,
    ) {
        publication_reply(peer_rx, operation)
            .await
            .send(Ok(PUBLICATION))
            .unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn config_persistence_admission_failures_are_unavailable() {
        let (tx, rx) = mpsc::channel(1);
        drop(rx);
        let error = reserve_config_event_slot(Some(tx), None).await.unwrap_err();
        assert_eq!(error.code(), tonic::Code::Unavailable);
        assert_eq!(error.message(), "config persistence unavailable");

        let (tx, _rx) = mpsc::channel(1);
        let _permit = tx.clone().reserve_owned().await.unwrap();
        let error = reserve_config_event_slot(Some(tx), None).await.unwrap_err();
        assert_eq!(error.code(), tonic::Code::Unavailable);
        assert_eq!(
            error.message(),
            "config persistence queue busy — refusing mutation to avoid drift"
        );
    }
    fn sample_definition() -> proto::PeerGroupDefinition {
        proto::PeerGroupDefinition {
            families: vec!["ipv4_unicast".into()],
            required_families: vec!["ipv4_unicast".into()],
            md5_password: Some("secret".into()),
            route_server_client: Some(true),
            ..Default::default()
        }
    }

    #[derive(Clone, Copy, Debug)]
    enum PeerGroupRead {
        List,
        Get,
    }

    const PEER_GROUP_READS: [PeerGroupRead; 2] = [PeerGroupRead::List, PeerGroupRead::Get];

    async fn invoke_peer_group_read(
        service: &PeerGroupService,
        rpc: PeerGroupRead,
    ) -> Result<(), Status> {
        match rpc {
            PeerGroupRead::List => PeerGroupServiceRpc::list_peer_groups(
                service,
                Request::new(proto::ListPeerGroupsRequest::default()),
            )
            .await
            .map(|_| ()),
            PeerGroupRead::Get => PeerGroupServiceRpc::get_peer_group(
                service,
                Request::new(proto::GetPeerGroupRequest {
                    name: "rs-clients".into(),
                }),
            )
            .await
            .map(|_| ()),
        }
    }

    /// Load-bearing: restoring either unary peer-group send mapping to
    /// `INTERNAL` makes its row red.
    #[tokio::test]
    async fn peer_group_read_send_failures_are_unavailable() {
        for rpc in PEER_GROUP_READS {
            let (peer_tx, peer_rx) = mpsc::channel(1);
            drop(peer_rx);
            let service = PeerGroupService::new(AuthTier::SensitiveRead, peer_tx, None, None);
            let error = invoke_peer_group_read(&service, rpc).await.unwrap_err();
            assert_eq!(error.code(), tonic::Code::Unavailable, "{rpc:?}");
            assert_eq!(error.message(), "peer manager unavailable", "{rpc:?}");
        }
    }

    /// Load-bearing: restoring either unary peer-group reply-await mapping to
    /// `INTERNAL` makes its accepted-then-dropped row red.
    #[tokio::test]
    async fn peer_group_read_reply_drops_are_unavailable() {
        for rpc in PEER_GROUP_READS {
            let (peer_tx, mut peer_rx) = mpsc::channel(1);
            let actor = tokio::spawn(async move {
                drop(peer_rx.recv().await.expect("peer-group read command"));
            });
            let service = PeerGroupService::new(AuthTier::SensitiveRead, peer_tx, None, None);
            let error = invoke_peer_group_read(&service, rpc).await.unwrap_err();
            actor.await.unwrap();
            assert_eq!(error.code(), tonic::Code::Unavailable, "{rpc:?}");
            assert_eq!(error.message(), "peer manager dropped reply", "{rpc:?}");
        }
    }

    /// Negative controls: validation happens before actor admission, while an
    /// accepted missing-resource reply remains `NOT_FOUND` rather than actor
    /// unavailability.
    #[tokio::test]
    async fn peer_group_read_preserves_invalid_and_not_found() {
        let (peer_tx, mut peer_rx) = mpsc::channel(1);
        let service = PeerGroupService::new(AuthTier::SensitiveRead, peer_tx, None, None);
        let invalid = PeerGroupServiceRpc::get_peer_group(
            &service,
            Request::new(proto::GetPeerGroupRequest { name: " ".into() }),
        )
        .await
        .unwrap_err();
        assert_eq!(invalid.code(), tonic::Code::InvalidArgument);
        assert!(matches!(peer_rx.try_recv(), Err(TryRecvError::Empty)));

        let call = tokio::spawn(async move {
            PeerGroupServiceRpc::get_peer_group(
                &service,
                Request::new(proto::GetPeerGroupRequest {
                    name: "missing".into(),
                }),
            )
            .await
        });
        let PeerManagerCommand::GetPeerGroup { reply, .. } =
            peer_rx.recv().await.expect("missing peer-group lookup")
        else {
            panic!("expected peer-group lookup");
        };
        reply.send(None).unwrap();
        let missing = call.await.unwrap().unwrap_err();
        assert_eq!(missing.code(), tonic::Code::NotFound);
    }

    #[test]
    fn required_families_round_trip_without_defaulting_empty_to_ipv4() {
        // Load-bearing: parsing required families through the ordinary
        // defaulting helper turns an empty list into IPv4 and fails the first
        // assertion; dropping either conversion loses the non-empty value.
        let empty = proto_definition_to_input(proto::PeerGroupDefinition::default()).unwrap();
        assert_eq!(empty.required_families.len(), 0);

        let input = proto_definition_to_input(sample_definition()).unwrap();
        assert_eq!(input.required_families, vec!["ipv4_unicast"]);
        assert_eq!(
            input_definition_to_proto(&input).required_families,
            vec!["ipv4_unicast"]
        );
    }

    #[test]
    fn ttl_security_hops_round_trip_and_reject_invalid_proto_values() {
        let input = proto_definition_to_input(proto::PeerGroupDefinition {
            ttl_security: Some(true),
            ttl_security_hops: Some(9),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(input.ttl_security_hops, std::num::NonZeroU8::new(9));
        assert_eq!(input_definition_to_proto(&input).ttl_security_hops, Some(9));

        for invalid in [0, 256] {
            let error = proto_definition_to_input(proto::PeerGroupDefinition {
                ttl_security_hops: Some(invalid),
                ..Default::default()
            })
            .unwrap_err();
            assert_eq!(error.code(), tonic::Code::InvalidArgument);
            assert!(error.message().contains("between 1 and 255"));
        }
    }

    #[test]
    fn discard_attributes_round_trip_canonicalize_clear_and_reject_overflow() {
        let populated = proto_definition_to_input(proto::PeerGroupDefinition {
            discard_path_attributes: vec![8, 4, 8],
            ..Default::default()
        })
        .unwrap();
        assert_eq!(populated.discard_path_attributes, vec![4, 8]);
        assert_eq!(
            input_definition_to_proto(&populated).discard_path_attributes,
            vec![4, 8]
        );

        let cleared = proto_definition_to_input(proto::PeerGroupDefinition::default()).unwrap();
        assert_eq!(cleared.discard_path_attributes.len(), 0);
        assert_eq!(
            input_definition_to_proto(&cleared)
                .discard_path_attributes
                .len(),
            0
        );

        let error = proto_definition_to_input(proto::PeerGroupDefinition {
            discard_path_attributes: vec![256],
            ..Default::default()
        })
        .unwrap_err();
        assert_eq!(error.code(), tonic::Code::InvalidArgument);
    }

    /// `orr_vantage` round-trips proto string → definition → proto string
    /// unchanged, for both the literal-address form and the
    /// `"peer_address"` sentinel.
    ///
    /// This layer deliberately does NOT validate the value. The sentinel has
    /// no `IpAddr` parse, and `parse_orr_vantage` lives in the binary's config
    /// module, which `crates/api` cannot reach — so an `IpAddr` parse here
    /// would reject the very value the feature exists to accept. Syntax
    /// rejection is the config layer's job (`ConfigError::InvalidOrrVantage`),
    /// which the `SetPeerGroup` apply path re-runs, matching how
    /// `send_hold_time` and `remove_private_as` are already handled.
    #[test]
    fn orr_vantage_round_trips_both_forms_unvalidated() {
        for raw in ["192.0.2.7", "2001:db8::7", "peer_address", "peer-address"] {
            let mut definition = sample_definition();
            definition.orr_vantage = Some(raw.into());
            let input = proto_definition_to_input(definition).unwrap();
            assert_eq!(
                input.orr_vantage.as_deref(),
                Some(raw),
                "{raw} survives proto -> definition unchanged"
            );
            let back = input_definition_to_proto(&input);
            assert_eq!(
                back.orr_vantage.as_deref(),
                Some(raw),
                "{raw} survives definition -> proto unchanged"
            );
        }

        // Garbage passes this boundary untouched rather than being rejected
        // here; the config layer classifies it on apply. Pinning it keeps the
        // moved validation boundary explicit instead of looking like an
        // accidentally dropped check.
        let mut invalid = sample_definition();
        invalid.orr_vantage = Some("not-an-ip".into());
        let input = proto_definition_to_input(invalid).unwrap();
        assert_eq!(input.orr_vantage.as_deref(), Some("not-an-ip"));
    }

    /// Load-bearing: dropping either conversion assignment loses the cap on
    /// one side of the peer-group CRUD round trip.
    #[test]
    fn gr_peer_restart_time_max_round_trips() {
        let mut definition = sample_definition();
        definition.gr_peer_restart_time_max = Some(300);
        let input = proto_definition_to_input(definition).unwrap();
        assert_eq!(input.gr_peer_restart_time_max, Some(300));
        let back = input_definition_to_proto(&input);
        assert_eq!(back.gr_peer_restart_time_max, Some(300));
    }

    /// RFC 9687 `send_hold_time` round-trips proto -> input -> proto.
    /// (The `>hold_time` / 0=disabled rule is enforced by the config
    /// validation the `SetPeerGroup` apply path re-runs.)
    #[test]
    fn send_hold_time_round_trips() {
        let mut definition = sample_definition();
        definition.send_hold_time = Some(500);
        let input = proto_definition_to_input(definition).unwrap();
        assert_eq!(input.send_hold_time, Some(500));
        let back = input_definition_to_proto(&input);
        assert_eq!(back.send_hold_time, Some(500));
    }

    /// A written default stays, because a group has to show it.
    #[test]
    fn session_options_round_trip_with_their_presence() {
        for (times, on) in [(None, None), (Some(0), Some(false)), (Some(3), Some(true))] {
            let mut definition = sample_definition();
            definition.allow_own_as = times;
            definition.as_override = on;
            let input = proto_definition_to_input(definition).unwrap();
            let back = input_definition_to_proto(&input);
            assert_eq!((back.allow_own_as, back.as_override), (times, on));
        }
        for value in [None, Some(179), Some(1179)] {
            let mut definition = sample_definition();
            definition.remote_port = value;
            let input = proto_definition_to_input(definition).unwrap();
            assert_eq!(input_definition_to_proto(&input).remote_port, value);
        }
        for value in [None, Some(false), Some(true)] {
            let mut definition = sample_definition();
            definition.passive = value;
            let input = proto_definition_to_input(definition).unwrap();
            assert_eq!(input_definition_to_proto(&input).passive, value);
        }
        for value in [None, Some(5), Some(20)] {
            let mut definition = sample_definition();
            definition.connect_retry_time = value;
            let input = proto_definition_to_input(definition).unwrap();
            assert_eq!(input_definition_to_proto(&input).connect_retry_time, value);
        }
        // 257 must not wrap around to 1.
        let mut invalid = sample_definition();
        invalid.allow_own_as = Some(257);
        let err = proto_definition_to_input(invalid).unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("allow_own_as"));
        // Nor 66715 to 1179.
        let mut invalid = sample_definition();
        invalid.remote_port = Some(66715);
        let err = proto_definition_to_input(invalid).unwrap_err();
        assert!(err.message().contains("remote_port"));
        // Nor 65556 to 20.
        let mut invalid = sample_definition();
        invalid.connect_retry_time = Some(65556);
        let err = proto_definition_to_input(invalid).unwrap_err();
        assert!(err.message().contains("connect_retry_time"));
    }

    #[test]
    fn minimum_hold_time_round_trips_and_rejects_invalid_range() {
        // Mutation-red: dropping either conversion loses 30 on one leg;
        // dropping range validation accepts 2.
        let mut definition = sample_definition();
        definition.min_hold_time = Some(30);
        let input = proto_definition_to_input(definition).unwrap();
        assert_eq!(input.min_hold_time, Some(30));
        assert_eq!(input_definition_to_proto(&input).min_hold_time, Some(30));

        let mut invalid = sample_definition();
        invalid.min_hold_time = Some(2);
        let err = proto_definition_to_input(invalid).unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("min_hold_time"));
    }

    /// The timed max-prefix policy survives both peer-group API conversion
    /// directions, while zero is rejected rather than silently becoming the
    /// fail-closed default.
    #[test]
    fn max_prefix_restart_round_trips_and_rejects_zero() {
        let mut definition = sample_definition();
        definition.max_prefix_restart_seconds = Some(300);
        let input = proto_definition_to_input(definition).unwrap();
        assert_eq!(input.max_prefix_restart_seconds, Some(300));
        let back = input_definition_to_proto(&input);
        assert_eq!(back.max_prefix_restart_seconds, Some(300));

        let mut invalid = sample_definition();
        invalid.max_prefix_restart_seconds = Some(0);
        let err = proto_definition_to_input(invalid).unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("max_prefix_restart_seconds"));
    }

    /// `per_client_best` round-trips proto -> input -> proto.
    #[test]
    fn per_client_best_round_trips() {
        let mut definition = sample_definition();
        definition.per_client_best = Some(true);
        let input = proto_definition_to_input(definition).unwrap();
        assert_eq!(input.per_client_best, Some(true));
        let back = input_definition_to_proto(&input);
        assert_eq!(back.per_client_best, Some(true));
    }

    #[test]
    fn paths_limit_receive_max_round_trips_and_rejects_overflow() {
        let mut definition = sample_definition();
        definition.add_path_receive = Some(true);
        definition.paths_limit_receive_max = Some(7);
        let input = proto_definition_to_input(definition).unwrap();
        assert_eq!(input.add_path.as_ref().and_then(|a| a.receive_max), Some(7));
        let back = input_definition_to_proto(&input);
        assert_eq!(back.paths_limit_receive_max, Some(7));

        let mut invalid = sample_definition();
        invalid.paths_limit_receive_max = Some(65_536);
        let err = proto_definition_to_input(invalid).unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("paths_limit_receive_max"));
    }

    #[tokio::test]
    async fn read_peer_group_responses_redact_md5_password() {
        let definition = proto_definition_to_input(sample_definition()).unwrap();
        assert_eq!(
            definition
                .md5_password
                .as_ref()
                .map(std::convert::AsRef::as_ref),
            Some("secret")
        );

        let output = input_definition_to_proto(&definition);
        assert_eq!(output.md5_password, None);
        assert_eq!(output.md5_password_set, Some(true));

        let debug = format!("{definition:?}");
        assert!(debug.contains("<redacted>"));
        assert!(!debug.contains("secret"));

        let (peer_tx, mut peer_rx) = mpsc::channel(4);
        let svc = PeerGroupService::new(AuthTier::SensitiveRead, peer_tx, None, None);

        let task = tokio::spawn(async move {
            PeerGroupServiceRpc::list_peer_groups(
                &svc,
                Request::new(proto::ListPeerGroupsRequest::default()),
            )
            .await
        });

        let command = peer_rx
            .recv()
            .await
            .expect("expected ListPeerGroups command");
        match command {
            PeerManagerCommand::ListPeerGroups { reply } => {
                reply
                    .send(vec![NamedPeerGroupSnapshot {
                        name: "rs-clients".into(),
                        definition,
                    }])
                    .expect("service dropped ListPeerGroups reply");
            }
            _ => panic!("unexpected command"),
        }

        let response = task
            .await
            .expect("ListPeerGroups task panicked")
            .expect("ListPeerGroups failed")
            .into_inner();
        let definition = response.peer_groups[0]
            .definition
            .as_ref()
            .expect("peer-group definition missing");
        assert_eq!(definition.md5_password, None);
        assert_eq!(definition.md5_password_set, Some(true));
    }

    #[tokio::test]
    async fn set_peer_group_preserves_redacted_md5_when_presence_flag_is_set() {
        let (peer_tx, mut peer_rx) = mpsc::channel(8);
        let (config_tx, mut config_rx) = mpsc::channel(4);
        let svc = PeerGroupService::new(AuthTier::OperatorOnly, peer_tx, Some(config_tx), None);

        tokio::spawn(async move {
            while let Some(cmd) = peer_rx.recv().await {
                match cmd {
                    PeerManagerCommand::GetPeerGroup { reply, .. } => {
                        let mut stored =
                            proto_definition_to_input(proto::PeerGroupDefinition::default())
                                .expect("stored peer group");
                        stored.md5_password = Some("secret".into());
                        let _ = reply.send(Some(stored));
                    }
                    PeerManagerCommand::OwnedCatalogMutation {
                        mutation: OwnedCatalogMutation::SetPeerGroup { name, definition },
                        reply,
                    } => {
                        assert_eq!(name, "rs-clients");
                        assert_eq!(
                            definition
                                .md5_password
                                .as_ref()
                                .map(std::convert::AsRef::as_ref),
                            Some("secret")
                        );
                        assert_eq!(definition.families, vec!["ipv6_unicast"]);
                        let _ = reply.send(OwnedCatalogMutationOutcome::Success);
                    }
                    PeerManagerCommand::ConfiguredOwnerPublication { operation, reply } => {
                        assert!(matches!(
                            operation,
                            ConfiguredOwnerPublicationOperation::Begin
                                | ConfiguredOwnerPublicationOperation::Publish(PUBLICATION)
                        ));
                        reply.send(Ok(PUBLICATION)).unwrap();
                    }
                    _ => panic!("unexpected peer-manager command"),
                }
            }
        });

        let task = tokio::spawn(async move {
            PeerGroupServiceRpc::set_peer_group(
                &svc,
                Request::new(proto::SetPeerGroupRequest {
                    name: "rs-clients".into(),
                    definition: Some(proto::PeerGroupDefinition {
                        md5_password_set: Some(true),
                        md5_password: None,
                        families: vec!["ipv6_unicast".into()],
                        ..Default::default()
                    }),
                }),
            )
            .await
        });

        match config_rx.recv().await {
            Some(ConfigEvent::SetPeerGroup {
                name,
                definition,
                ack,
            }) => {
                assert_eq!(name, "rs-clients");
                assert_eq!(
                    definition
                        .md5_password
                        .as_ref()
                        .map(std::convert::AsRef::as_ref),
                    Some("secret")
                );
                assert_eq!(definition.families, vec!["ipv6_unicast"]);
                ack.expect("persisted mutation must carry an ack")
                    .accept()
                    .await;
            }
            Some(_) => panic!("unexpected config event"),
            None => panic!("missing config event"),
        }

        task.await
            .expect("SetPeerGroup task panicked")
            .expect("SetPeerGroup failed");
    }

    #[tokio::test]
    async fn set_peer_group_audit_summary_redacts_md5_password() {
        let (peer_tx, mut peer_rx) = mpsc::channel(4);
        let svc = PeerGroupService::new(AuthTier::OperatorOnly, peer_tx, None, None);
        let audit_handle = GrpcAuditHandle::default();
        let mut request = Request::new(proto::SetPeerGroupRequest {
            name: "rs-clients".into(),
            definition: Some(proto::PeerGroupDefinition {
                md5_password: Some("super-secret".into()),
                families: vec!["ipv6_unicast".into()],
                ..Default::default()
            }),
        });
        request.extensions_mut().insert(audit_handle.clone());

        let task =
            tokio::spawn(async move { PeerGroupServiceRpc::set_peer_group(&svc, request).await });

        tokio::spawn(async move {
            while let Some(cmd) = peer_rx.recv().await {
                match cmd {
                    PeerManagerCommand::GetPeerGroup { reply, .. } => {
                        let _ = reply.send(None);
                    }
                    PeerManagerCommand::OwnedCatalogMutation {
                        mutation: OwnedCatalogMutation::SetPeerGroup { definition, .. },
                        reply,
                    } => {
                        assert_eq!(
                            definition
                                .md5_password
                                .as_ref()
                                .map(std::convert::AsRef::as_ref),
                            Some("super-secret")
                        );
                        let _ = reply.send(OwnedCatalogMutationOutcome::Success);
                    }
                    PeerManagerCommand::ConfiguredOwnerPublication { operation, reply } => {
                        assert!(matches!(
                            operation,
                            ConfiguredOwnerPublicationOperation::Begin
                                | ConfiguredOwnerPublicationOperation::Publish(PUBLICATION)
                        ));
                        reply.send(Ok(PUBLICATION)).unwrap();
                    }
                    _ => panic!("unexpected peer-manager command"),
                }
            }
        });

        task.await
            .expect("SetPeerGroup task panicked")
            .expect("SetPeerGroup failed");

        let summary = audit_handle.summary().expect("audit summary missing");
        assert_eq!(
            summary.as_str(),
            "name=rs-clients md5_password=set_redacted"
        );
        assert!(!summary.as_str().contains("super-secret"));
    }

    #[tokio::test]
    async fn set_peer_group_omitted_md5_presence_preserves_by_default() {
        let (peer_tx, mut peer_rx) = mpsc::channel(4);
        let svc = PeerGroupService::new(AuthTier::OperatorOnly, peer_tx, None, None);

        let task = tokio::spawn(async move {
            PeerGroupServiceRpc::set_peer_group(
                &svc,
                Request::new(proto::SetPeerGroupRequest {
                    name: "rs-clients".into(),
                    definition: Some(proto::PeerGroupDefinition {
                        md5_password: None,
                        families: vec!["ipv6_unicast".into()],
                        ..Default::default()
                    }),
                }),
            )
            .await
        });

        tokio::spawn(async move {
            while let Some(cmd) = peer_rx.recv().await {
                match cmd {
                    PeerManagerCommand::GetPeerGroup { reply, .. } => {
                        let mut stored =
                            proto_definition_to_input(proto::PeerGroupDefinition::default())
                                .expect("stored peer group");
                        stored.md5_password = Some("secret".into());
                        let _ = reply.send(Some(stored));
                    }
                    PeerManagerCommand::OwnedCatalogMutation {
                        mutation: OwnedCatalogMutation::SetPeerGroup { name, definition },
                        reply,
                    } => {
                        assert_eq!(name, "rs-clients");
                        assert_eq!(
                            definition
                                .md5_password
                                .as_ref()
                                .map(std::convert::AsRef::as_ref),
                            Some("secret")
                        );
                        let _ = reply.send(OwnedCatalogMutationOutcome::Success);
                    }
                    PeerManagerCommand::ConfiguredOwnerPublication { operation, reply } => {
                        assert!(matches!(
                            operation,
                            ConfiguredOwnerPublicationOperation::Begin
                                | ConfiguredOwnerPublicationOperation::Publish(PUBLICATION)
                        ));
                        reply.send(Ok(PUBLICATION)).unwrap();
                    }
                    _ => panic!("unexpected peer-manager command"),
                }
            }
        });

        task.await
            .expect("SetPeerGroup task panicked")
            .expect("SetPeerGroup failed");
    }

    #[tokio::test]
    async fn set_peer_group_omitted_md5_presence_creates_passwordless_group() {
        let (peer_tx, mut peer_rx) = mpsc::channel(4);
        let (config_tx, mut config_rx) = mpsc::channel(4);
        let svc = PeerGroupService::new(AuthTier::OperatorOnly, peer_tx, Some(config_tx), None);

        let task = tokio::spawn(async move {
            PeerGroupServiceRpc::set_peer_group(
                &svc,
                Request::new(proto::SetPeerGroupRequest {
                    name: "ix-members".into(),
                    definition: Some(proto::PeerGroupDefinition {
                        route_server_client: Some(true),
                        ..Default::default()
                    }),
                }),
            )
            .await
        });

        match peer_rx.recv().await.expect("expected prior group read") {
            PeerManagerCommand::GetPeerGroup { name, reply } => {
                assert_eq!(name, "ix-members");
                reply.send(None).expect("service dropped prior read");
            }
            _ => panic!("unexpected peer-manager command"),
        }
        let staged = match config_rx
            .recv()
            .await
            .expect("expected passwordless persist")
        {
            ConfigEvent::SetPeerGroup {
                name,
                definition,
                ack,
            } => {
                assert_eq!(name, "ix-members");
                assert_eq!(definition.md5_password, None);
                assert_eq!(definition.families, Vec::<String>::new());
                assert!(
                    matches!(peer_rx.try_recv(), Err(TryRecvError::Empty)),
                    "the peer group must not change before the write is staged"
                );
                ack.expect("persisted mutation must carry an ack")
            }
            _ => panic!("unexpected config event"),
        };
        let staged = tokio::spawn(staged.accept());
        acknowledge_publication(&mut peer_rx, ConfiguredOwnerPublicationOperation::Begin).await;
        match peer_rx.recv().await.expect("expected passwordless create") {
            PeerManagerCommand::OwnedCatalogMutation {
                mutation: OwnedCatalogMutation::SetPeerGroup { name, definition },
                reply,
            } => {
                assert_eq!(name, "ix-members");
                assert_eq!(definition.md5_password, None);
                assert_eq!(definition.families, Vec::<String>::new());
                assert_eq!(definition.route_server_client, Some(true));
                reply
                    .send(OwnedCatalogMutationOutcome::Success)
                    .expect("service dropped create reply");
            }
            _ => panic!("unexpected peer-manager command"),
        }
        assert!(staged.await.expect("persist ack task panicked"));
        acknowledge_publication(
            &mut peer_rx,
            ConfiguredOwnerPublicationOperation::Publish(PUBLICATION),
        )
        .await;

        task.await
            .expect("SetPeerGroup task panicked")
            .expect("passwordless create failed");
    }

    #[tokio::test]
    async fn set_peer_group_explicit_md5_presence_still_requires_existing_group() {
        let (peer_tx, mut peer_rx) = mpsc::channel(4);
        let (config_tx, mut config_rx) = mpsc::channel(4);
        let svc = PeerGroupService::new(AuthTier::OperatorOnly, peer_tx, Some(config_tx), None);

        let task = tokio::spawn(async move {
            PeerGroupServiceRpc::set_peer_group(
                &svc,
                Request::new(proto::SetPeerGroupRequest {
                    name: "missing".into(),
                    definition: Some(proto::PeerGroupDefinition {
                        md5_password_set: Some(true),
                        md5_password: None,
                        ..Default::default()
                    }),
                }),
            )
            .await
        });

        match peer_rx.recv().await.expect("expected prior group read") {
            PeerManagerCommand::GetPeerGroup { name, reply } => {
                assert_eq!(name, "missing");
                reply.send(None).expect("service dropped prior read");
            }
            _ => panic!("unexpected peer-manager command"),
        }

        let error = task
            .await
            .expect("SetPeerGroup task panicked")
            .expect_err("explicit preserve of a missing group must fail");
        assert_eq!(error.code(), tonic::Code::NotFound);
        assert!(peer_rx.try_recv().is_err(), "missing group must not apply");
        assert!(
            config_rx.try_recv().is_err(),
            "missing group must not persist"
        );
    }

    #[tokio::test]
    async fn set_peer_group_explicit_false_clears_redacted_md5() {
        let (peer_tx, mut peer_rx) = mpsc::channel(4);
        let svc = PeerGroupService::new(AuthTier::OperatorOnly, peer_tx, None, None);

        let task = tokio::spawn(async move {
            PeerGroupServiceRpc::set_peer_group(
                &svc,
                Request::new(proto::SetPeerGroupRequest {
                    name: "rs-clients".into(),
                    definition: Some(proto::PeerGroupDefinition {
                        md5_password_set: Some(false),
                        md5_password: None,
                        families: vec!["ipv6_unicast".into()],
                        ..Default::default()
                    }),
                }),
            )
            .await
        });

        tokio::spawn(async move {
            while let Some(cmd) = peer_rx.recv().await {
                match cmd {
                    PeerManagerCommand::GetPeerGroup { reply, .. } => {
                        let _ = reply.send(None);
                    }
                    PeerManagerCommand::OwnedCatalogMutation {
                        mutation: OwnedCatalogMutation::SetPeerGroup { name, definition },
                        reply,
                    } => {
                        assert_eq!(name, "rs-clients");
                        assert_eq!(definition.md5_password, None);
                        let _ = reply.send(OwnedCatalogMutationOutcome::Success);
                    }
                    PeerManagerCommand::ConfiguredOwnerPublication { operation, reply } => {
                        assert!(matches!(
                            operation,
                            ConfiguredOwnerPublicationOperation::Begin
                                | ConfiguredOwnerPublicationOperation::Publish(PUBLICATION)
                        ));
                        reply.send(Ok(PUBLICATION)).unwrap();
                    }
                    _ => panic!("unexpected peer-manager command"),
                }
            }
        });

        task.await
            .expect("SetPeerGroup task panicked")
            .expect("SetPeerGroup failed");
    }

    #[tokio::test]
    async fn set_peer_group_rejected_on_read_only_listener() {
        let (peer_tx, mut peer_rx) = mpsc::channel(4);
        let (config_tx, mut config_rx) = mpsc::channel(4);
        let svc = PeerGroupService::new(AuthTier::SensitiveRead, peer_tx, Some(config_tx), None);

        let err = PeerGroupServiceRpc::set_peer_group(
            &svc,
            Request::new(proto::SetPeerGroupRequest {
                name: "rs-clients".into(),
                definition: Some(sample_definition()),
            }),
        )
        .await
        .unwrap_err();

        assert_eq!(err.code(), tonic::Code::PermissionDenied);
        assert!(matches!(peer_rx.try_recv(), Err(TryRecvError::Empty)));
        assert!(matches!(config_rx.try_recv(), Err(TryRecvError::Empty)));
    }

    #[tokio::test]
    async fn remaining_mutations_rejected_on_read_only_listener() {
        let (peer_tx, mut peer_rx) = mpsc::channel(4);
        let (config_tx, mut config_rx) = mpsc::channel(4);
        let svc = PeerGroupService::new(AuthTier::SensitiveRead, peer_tx, Some(config_tx), None);

        let err = PeerGroupServiceRpc::delete_peer_group(
            &svc,
            Request::new(proto::DeletePeerGroupRequest {
                name: "rs-clients".into(),
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);

        let err = PeerGroupServiceRpc::set_neighbor_peer_group(
            &svc,
            Request::new(proto::SetNeighborPeerGroupRequest {
                address: "10.0.0.2".into(),
                peer_group: "rs-clients".into(),
                interface: String::new(),
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);

        let err = PeerGroupServiceRpc::clear_neighbor_peer_group(
            &svc,
            Request::new(proto::ClearNeighborPeerGroupRequest {
                address: "10.0.0.2".into(),
                interface: String::new(),
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);

        assert!(matches!(peer_rx.try_recv(), Err(TryRecvError::Empty)));
        assert!(matches!(config_rx.try_recv(), Err(TryRecvError::Empty)));
    }

    /// ADR-0076 contract: a `NACKed` persist restores the captured prior
    /// definition — including the stored MD5 secret, which read RPCs
    /// redact but the rollback must not lose.
    #[tokio::test]
    async fn set_peer_group_persist_failure_leaves_the_group_alone() {
        let (peer_tx, mut peer_rx) = mpsc::channel(8);
        let (config_tx, mut config_rx) = mpsc::channel(4);
        let svc = PeerGroupService::new(AuthTier::OperatorOnly, peer_tx, Some(config_tx), None);

        let mut prior = proto_definition_to_input(sample_definition()).unwrap();
        prior.md5_password = Some("old-secret".into());
        let prior_for_pm = prior.clone();
        let set_definitions = std::sync::Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let set_definitions_pm = set_definitions.clone();
        tokio::spawn(async move {
            while let Some(cmd) = peer_rx.recv().await {
                match cmd {
                    PeerManagerCommand::GetPeerGroup { reply, .. } => {
                        let _ = reply.send(Some(prior_for_pm.clone()));
                    }
                    PeerManagerCommand::OwnedCatalogMutation { mutation, reply } => {
                        set_definitions_pm.lock().await.push(mutation);
                        let _ = reply.send(OwnedCatalogMutationOutcome::Success);
                    }
                    _ => panic!("unexpected peer-manager command"),
                }
            }
        });

        let call = tokio::spawn(async move {
            PeerGroupServiceRpc::set_peer_group(
                &svc,
                Request::new(proto::SetPeerGroupRequest {
                    name: "rs-clients".into(),
                    definition: Some(proto::PeerGroupDefinition {
                        md5_password: Some("new-secret".into()),
                        families: vec!["ipv6_unicast".into()],
                        ..Default::default()
                    }),
                }),
            )
            .await
        });

        match config_rx.recv().await {
            Some(ConfigEvent::SetPeerGroup { ack, .. }) => {
                ack.expect("persisted mutation must carry an ack")
                    .fail_write("disk full");
            }
            Some(_) => panic!("unexpected config event"),
            None => panic!("missing config event"),
        }

        let error = call
            .await
            .expect("call task must not panic")
            .expect_err("set_peer_group must fail when persistence fails");
        assert_eq!(error.code(), tonic::Code::FailedPrecondition);
        assert!(error.message().contains("config persistence failed"));

        // A non-policy-only group edit rebuilds every inheriting member's
        // session. The old ordering bounced them on the way out and again on
        // the way back for a request that was rejected; the candidate is
        // never applied now, so the stored secret is never at risk either.
        assert!(
            set_definitions.lock().await.is_empty(),
            "a rejected peer-group set must not reshape any member session"
        );
        drop(prior);
    }

    #[tokio::test]
    async fn delete_peer_group_persist_failure_leaves_the_group_alone() {
        let (peer_tx, mut peer_rx) = mpsc::channel(8);
        let (config_tx, mut config_rx) = mpsc::channel(4);
        let svc = PeerGroupService::new(AuthTier::OperatorOnly, peer_tx, Some(config_tx), None);

        let prior = proto_definition_to_input(sample_definition()).unwrap();
        let prior_for_pm = prior.clone();
        let set_definitions = std::sync::Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let set_definitions_pm = set_definitions.clone();
        tokio::spawn(async move {
            while let Some(cmd) = peer_rx.recv().await {
                match cmd {
                    PeerManagerCommand::GetPeerGroup { reply, .. } => {
                        let _ = reply.send(Some(prior_for_pm.clone()));
                    }
                    PeerManagerCommand::OwnedCatalogMutation { mutation, reply } => {
                        set_definitions_pm.lock().await.push(mutation);
                        let _ = reply.send(OwnedCatalogMutationOutcome::Success);
                    }
                    _ => panic!("unexpected peer-manager command"),
                }
            }
        });

        let call = tokio::spawn(async move {
            PeerGroupServiceRpc::delete_peer_group(
                &svc,
                Request::new(proto::DeletePeerGroupRequest {
                    name: "rs-clients".into(),
                }),
            )
            .await
        });

        match config_rx.recv().await {
            Some(ConfigEvent::DeletePeerGroup { ack, .. }) => {
                ack.expect("persisted mutation must carry an ack")
                    .fail_write("disk full");
            }
            Some(_) => panic!("unexpected config event"),
            None => panic!("missing config event"),
        }

        let error = call
            .await
            .expect("call task must not panic")
            .expect_err("delete_peer_group must fail when persistence fails");
        assert_eq!(error.code(), tonic::Code::FailedPrecondition);

        assert!(
            set_definitions.lock().await.is_empty(),
            "a rejected peer-group delete must not re-create anything, because \
             it never deleted anything"
        );
        drop(prior);
    }

    #[tokio::test]
    async fn set_neighbor_peer_group_persist_failure_leaves_membership_alone() {
        let (peer_tx, mut peer_rx) = mpsc::channel(8);
        let (config_tx, mut config_rx) = mpsc::channel(4);
        let svc = PeerGroupService::new(AuthTier::OperatorOnly, peer_tx, Some(config_tx), None);

        let memberships = std::sync::Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let memberships_pm = memberships.clone();
        tokio::spawn(async move {
            while let Some(cmd) = peer_rx.recv().await {
                match cmd {
                    PeerManagerCommand::OwnedCatalogMutation { mutation, reply } => {
                        memberships_pm.lock().await.push(mutation);
                        let _ = reply.send(OwnedCatalogMutationOutcome::Success);
                    }
                    _ => panic!("unexpected peer-manager command"),
                }
            }
        });

        let call = tokio::spawn(async move {
            PeerGroupServiceRpc::set_neighbor_peer_group(
                &svc,
                Request::new(proto::SetNeighborPeerGroupRequest {
                    address: "10.0.0.2".into(),
                    peer_group: "rs-clients".into(),
                    interface: String::new(),
                }),
            )
            .await
        });

        match config_rx.recv().await {
            Some(ConfigEvent::SetNeighborPeerGroup {
                address,
                interface,
                peer_group,
                ack,
            }) => {
                assert_eq!(address.to_string(), "10.0.0.2");
                assert_eq!(interface, None);
                assert_eq!(peer_group, "rs-clients");
                ack.expect("persisted mutation must carry an ack")
                    .fail_write("disk full");
            }
            Some(_) => panic!("unexpected config event"),
            None => panic!("missing config event"),
        }

        let error = call
            .await
            .expect("call task must not panic")
            .expect_err("set_neighbor_peer_group must fail when persistence fails");
        assert_eq!(error.code(), tonic::Code::FailedPrecondition);

        assert!(
            memberships.lock().await.is_empty(),
            "a rejected membership change must not bounce the session"
        );
    }

    /// ADR-0142: an empty address with an interface selects that
    /// interface's interface-only neighbor for a membership change, carried
    /// as the unspecified address with the interface.
    #[test]
    fn a_membership_selector_names_an_interface_only_neighbor_by_interface() {
        // Mutation-red: requiring an address refuses the interface selector.
        assert_eq!(
            membership_selector("", "swp1", None).unwrap(),
            (
                std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
                Some("swp1".to_string())
            )
        );
        assert_eq!(
            membership_selector("10.0.0.2", "", None).unwrap(),
            ("10.0.0.2".parse().unwrap(), None)
        );
        assert_eq!(
            membership_selector("", "", None).unwrap_err().code(),
            tonic::Code::InvalidArgument
        );
    }

    /// The interface selector reaches the persisted membership change.
    #[tokio::test]
    async fn clear_neighbor_peer_group_by_interface_stages_the_interface_only_change() {
        let (peer_tx, _peer_rx) = mpsc::channel(8);
        let (config_tx, mut config_rx) = mpsc::channel(4);
        let svc = PeerGroupService::new(AuthTier::OperatorOnly, peer_tx, Some(config_tx), None);
        let call = tokio::spawn(async move {
            PeerGroupServiceRpc::clear_neighbor_peer_group(
                &svc,
                Request::new(proto::ClearNeighborPeerGroupRequest {
                    address: String::new(),
                    interface: "swp1".into(),
                }),
            )
            .await
        });
        match config_rx.recv().await {
            Some(ConfigEvent::ClearNeighborPeerGroup {
                address,
                interface,
                ack,
            }) => {
                assert!(address.is_unspecified(), "{address}");
                assert_eq!(interface.as_deref(), Some("swp1"));
                ack.expect("persisted mutation must carry an ack")
                    .fail_write("disk full");
            }
            Some(_) => panic!("unexpected config event"),
            None => panic!("missing config event"),
        }
        let error = call.await.unwrap().expect_err("the write failed");
        assert_eq!(error.code(), tonic::Code::FailedPrecondition);
    }

    /// The interface selector reaches the persisted membership assignment too.
    #[tokio::test]
    async fn set_neighbor_peer_group_by_interface_stages_the_interface_only_change() {
        let (peer_tx, _peer_rx) = mpsc::channel(8);
        let (config_tx, mut config_rx) = mpsc::channel(4);
        let svc = PeerGroupService::new(AuthTier::OperatorOnly, peer_tx, Some(config_tx), None);
        let call = tokio::spawn(async move {
            PeerGroupServiceRpc::set_neighbor_peer_group(
                &svc,
                Request::new(proto::SetNeighborPeerGroupRequest {
                    address: String::new(),
                    interface: "swp1".into(),
                    peer_group: "edge".into(),
                }),
            )
            .await
        });
        match config_rx.recv().await {
            Some(ConfigEvent::SetNeighborPeerGroup {
                address,
                interface,
                peer_group,
                ack,
            }) => {
                assert!(address.is_unspecified(), "{address}");
                assert_eq!(interface.as_deref(), Some("swp1"));
                assert_eq!(peer_group, "edge");
                ack.expect("persisted mutation must carry an ack")
                    .fail_write("disk full");
            }
            Some(_) => panic!("unexpected config event"),
            None => panic!("missing config event"),
        }
        let error = call.await.unwrap().expect_err("the write failed");
        assert_eq!(error.code(), tonic::Code::FailedPrecondition);
    }

    async fn staged_delete_call(
        svc: PeerGroupService,
        config_rx: &mut mpsc::Receiver<ConfigEvent>,
    ) -> (
        tokio::task::JoinHandle<Result<Response<proto::DeletePeerGroupResponse>, Status>>,
        crate::peer_types::ConfigPersistAck,
    ) {
        let call = tokio::spawn(async move {
            PeerGroupServiceRpc::delete_peer_group(
                &svc,
                Request::new(proto::DeletePeerGroupRequest {
                    name: "edge".into(),
                }),
            )
            .await
        });
        let ack = match config_rx.recv().await.expect("expected staged delete") {
            ConfigEvent::DeletePeerGroup { name, ack } => {
                assert_eq!(name, "edge");
                ack.expect("owned delete must use two-phase persistence")
            }
            _ => panic!("expected DeletePeerGroup"),
        };
        (call, ack)
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "all four group intents share one explicit persistence and publication handshake"
    )]
    async fn all_peer_group_mutations_publish_only_after_commit_and_retain_the_coordinator() {
        let address = "192.0.2.1".parse().unwrap();
        let intents = [
            (
                RuntimeConfigOperationKind::PeerGroupSet,
                PeerGroupMutationIntent::Set {
                    name: "edge".into(),
                    definition: Box::new(proto_definition_to_input(sample_definition()).unwrap()),
                    preserve_md5_password: false,
                    allow_passwordless_create: false,
                },
            ),
            (
                RuntimeConfigOperationKind::PeerGroupDelete,
                PeerGroupMutationIntent::Delete {
                    name: "edge".into(),
                },
            ),
            (
                RuntimeConfigOperationKind::NeighborPeerGroupSet,
                PeerGroupMutationIntent::SetNeighbor {
                    address,
                    interface: None,
                    peer_group: "edge".into(),
                },
            ),
            (
                RuntimeConfigOperationKind::NeighborPeerGroupClear,
                PeerGroupMutationIntent::ClearNeighbor {
                    address,
                    interface: None,
                },
            ),
        ];
        for (kind, intent) in intents {
            let (peer_tx, mut peer_rx) = mpsc::channel(4);
            let (config_tx, mut config_rx) = mpsc::channel(1);
            let permit = config_tx.reserve_owned().await.unwrap();
            let coordinator = RuntimeConfigCoordinator::new();
            let svc = PeerGroupService::with_runtime_config_coordinator(
                AuthTier::OperatorOnly,
                peer_tx,
                None,
                None,
                coordinator.clone(),
            );
            let mut call = tokio::spawn(async move {
                svc.execute_owned_peer_group_mutation(
                    kind,
                    "test group mutation",
                    intent,
                    Some(ConfigEventPermit::new(permit, None)),
                )
                .await
            });
            let ack = match config_rx.recv().await.unwrap() {
                ConfigEvent::SetPeerGroup { ack, .. }
                | ConfigEvent::DeletePeerGroup { ack, .. }
                | ConfigEvent::SetNeighborPeerGroup { ack, .. }
                | ConfigEvent::ClearNeighborPeerGroup { ack, .. } => ack.unwrap(),
                _ => panic!("expected group persistence"),
            };
            let crate::peer_types::ConfigPersistAck::Staged { staged, commit, .. } = ack else {
                panic!("expected two-phase persistence");
            };
            assert!(matches!(peer_rx.try_recv(), Err(TryRecvError::Empty)));
            staged.send(Ok(())).unwrap();
            let begin =
                publication_reply(&mut peer_rx, ConfiguredOwnerPublicationOperation::Begin).await;
            assert!(matches!(peer_rx.try_recv(), Err(TryRecvError::Empty)));
            begin.send(Ok(PUBLICATION)).unwrap();
            let Some(PeerManagerCommand::OwnedCatalogMutation { mutation, reply }) =
                peer_rx.recv().await
            else {
                panic!("expected mutation only after Begin");
            };
            assert!(matches!(
                (kind, mutation),
                (
                    RuntimeConfigOperationKind::PeerGroupSet,
                    OwnedCatalogMutation::SetPeerGroup { .. }
                ) | (
                    RuntimeConfigOperationKind::PeerGroupDelete,
                    OwnedCatalogMutation::DeletePeerGroup { .. }
                ) | (
                    RuntimeConfigOperationKind::NeighborPeerGroupSet,
                    OwnedCatalogMutation::SetNeighborPeerGroup { .. }
                ) | (
                    RuntimeConfigOperationKind::NeighborPeerGroupClear,
                    OwnedCatalogMutation::ClearNeighborPeerGroup { .. }
                )
            ));
            reply.send(OwnedCatalogMutationOutcome::Success).unwrap();
            let committed = commit.await.unwrap();
            assert!(
                matches!(peer_rx.try_recv(), Err(TryRecvError::Empty)),
                "publication must wait for durable commit"
            );
            committed
                .send(crate::peer_types::ConfigPersistCommitOutcome::PublishedDurable)
                .unwrap();
            let publication = publication_reply(
                &mut peer_rx,
                ConfiguredOwnerPublicationOperation::Publish(PUBLICATION),
            )
            .await;
            let acquire = coordinator.acquire();
            tokio::pin!(acquire);
            std::future::poll_fn(|cx| {
                assert!(
                    std::pin::Pin::new(&mut call).poll(cx).is_pending(),
                    "response waits for publication ACK"
                );
                assert!(
                    acquire.as_mut().poll(cx).is_pending(),
                    "coordinator remains owned until publication ACK"
                );
                Poll::Ready(())
            })
            .await;
            publication.send(Ok(PUBLICATION)).unwrap();
            call.await.unwrap().unwrap();
            let _released = acquire.await.unwrap();
        }
    }

    #[tokio::test]
    async fn lost_final_peer_group_publication_or_discard_ack_is_fenced() {
        use crate::runtime_config_settlement::RuntimeConfigFenceReason;

        for applied in [false, true] {
            let (peer_tx, mut peer_rx) = mpsc::channel(4);
            let call = tokio::spawn(owned_peer_group_mutation_body(
                None,
                None,
                None,
                "test group mutation",
                peer_tx,
                OWNED_PEER_GROUP_ACTOR_TIMEOUT,
                PeerGroupMutationIntent::Delete {
                    name: "edge".into(),
                },
                None,
            ));
            acknowledge_publication(&mut peer_rx, ConfiguredOwnerPublicationOperation::Begin).await;
            let Some(PeerManagerCommand::OwnedCatalogMutation { reply, .. }) = peer_rx.recv().await
            else {
                panic!("expected owned group mutation");
            };
            reply
                .send(if applied {
                    OwnedCatalogMutationOutcome::Success
                } else {
                    OwnedCatalogMutationOutcome::RejectedNoEffect(
                        crate::peer_types::CatalogMutationError::not_found("missing"),
                    )
                })
                .unwrap();
            let operation = if applied {
                ConfiguredOwnerPublicationOperation::Publish(PUBLICATION)
            } else {
                ConfiguredOwnerPublicationOperation::Discard(PUBLICATION)
            };
            drop(publication_reply(&mut peer_rx, operation).await);
            assert!(matches!(
                call.await.unwrap(),
                OwnedRuntimeConfigOutcome::Fenced {
                    reason: RuntimeConfigFenceReason::AcknowledgementLost,
                    ..
                }
            ));
            assert!(
                peer_rx.try_recv().is_err(),
                "lost acknowledgement cannot trigger a compensating publication"
            );
        }
    }

    #[tokio::test]
    async fn owned_rejected_no_effect_discards_stage_and_returns() {
        let (peer_tx, mut peer_rx) = mpsc::channel(4);
        let (config_tx, mut config_rx) = mpsc::channel(4);
        let coordinator = RuntimeConfigCoordinator::new();
        let svc = PeerGroupService::with_runtime_config_coordinator(
            AuthTier::OperatorOnly,
            peer_tx,
            Some(config_tx),
            None,
            coordinator.clone(),
        );
        let (call, ack) = staged_delete_call(svc, &mut config_rx).await;
        let staged = tokio::spawn(ack.accept());
        acknowledge_publication(&mut peer_rx, ConfiguredOwnerPublicationOperation::Begin).await;
        match peer_rx.recv().await.expect("expected owned delete") {
            PeerManagerCommand::OwnedCatalogMutation {
                mutation: OwnedCatalogMutation::DeletePeerGroup { name },
                reply,
            } => {
                assert_eq!(name, "edge");
                reply
                    .send(OwnedCatalogMutationOutcome::RejectedNoEffect(
                        crate::peer_types::CatalogMutationError::not_found("missing group"),
                    ))
                    .unwrap();
            }
            _ => panic!("expected owned peer-group delete"),
        }
        assert!(
            !staged.await.unwrap(),
            "rejected mutation must discard stage"
        );
        acknowledge_publication(
            &mut peer_rx,
            ConfiguredOwnerPublicationOperation::Discard(PUBLICATION),
        )
        .await;
        let error = call.await.unwrap().unwrap_err();
        let expected = catalog_mutation_error_to_status(
            &crate::peer_types::CatalogMutationError::not_found("missing group"),
        );
        assert_eq!(error.code(), expected.code());
        assert_eq!(error.message(), expected.message());
        assert_eq!(error.details(), expected.details());
        assert_eq!(error.metadata().len(), expected.metadata().len());
        assert!(
            !error
                .message()
                .starts_with("runtime effects were fully compensated")
        );
        assert!(
            error
                .metadata()
                .get("rustbgpd-runtime-config-outcome")
                .is_none()
        );
        let _released = tokio::time::timeout(Duration::from_secs(1), coordinator.acquire())
            .await
            .expect("rejected peer-group mutation must release the coordinator")
            .expect("coordinator must remain open");
    }

    #[tokio::test]
    async fn owned_fully_compensated_discards_stage_and_returns() {
        let (peer_tx, mut peer_rx) = mpsc::channel(4);
        let (config_tx, mut config_rx) = mpsc::channel(4);
        let coordinator = RuntimeConfigCoordinator::new();
        let svc = PeerGroupService::with_runtime_config_coordinator(
            AuthTier::OperatorOnly,
            peer_tx,
            Some(config_tx),
            None,
            coordinator.clone(),
        );
        let (call, ack) = staged_delete_call(svc, &mut config_rx).await;
        let staged = tokio::spawn(ack.accept());
        acknowledge_publication(&mut peer_rx, ConfiguredOwnerPublicationOperation::Begin).await;
        match peer_rx.recv().await.expect("expected owned delete") {
            PeerManagerCommand::OwnedCatalogMutation { reply, .. } => {
                reply
                    .send(OwnedCatalogMutationOutcome::FullyCompensated(
                        crate::peer_types::CatalogMutationError::internal(
                            "apply failed; prior runtime restored",
                        ),
                    ))
                    .unwrap();
            }
            _ => panic!("expected owned peer-group delete"),
        }
        assert!(
            !staged.await.unwrap(),
            "compensated mutation must discard stage"
        );
        acknowledge_publication(
            &mut peer_rx,
            ConfiguredOwnerPublicationOperation::Discard(PUBLICATION),
        )
        .await;
        let error = call.await.unwrap().unwrap_err();
        assert_eq!(error.code(), tonic::Code::Internal);
        assert_eq!(
            error
                .metadata()
                .get("rustbgpd-runtime-config-outcome")
                .unwrap(),
            "fully-compensated"
        );
        assert_eq!(
            error.message(),
            "runtime effects were fully compensated; retry may repeat transient runtime changes: apply failed; prior runtime restored"
        );
        let _released = tokio::time::timeout(Duration::from_secs(1), coordinator.acquire())
            .await
            .expect("compensated peer-group mutation must release the coordinator")
            .expect("coordinator must remain open");
    }

    #[tokio::test]
    async fn accepted_reply_loss_parks_without_response() {
        let (peer_tx, mut peer_rx) = mpsc::channel(4);
        let (config_tx, mut config_rx) = mpsc::channel(4);
        let svc = PeerGroupService::new(AuthTier::OperatorOnly, peer_tx, Some(config_tx), None);
        let (mut call, ack) = staged_delete_call(svc, &mut config_rx).await;
        let staged = tokio::spawn(ack.accept());
        acknowledge_publication(&mut peer_rx, ConfiguredOwnerPublicationOperation::Begin).await;
        match peer_rx.recv().await.expect("expected owned delete") {
            PeerManagerCommand::OwnedCatalogMutation { reply, .. } => drop(reply),
            _ => panic!("expected owned peer-group delete"),
        }
        assert!(
            !staged.await.unwrap(),
            "reply loss must discard the unpublished stage"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(20), &mut call)
                .await
                .is_err(),
            "accepted reply loss must never produce an RPC response"
        );
        assert!(
            peer_rx.try_recv().is_err(),
            "ambiguous work cannot settle publication"
        );
        call.abort();
    }

    #[tokio::test]
    async fn commit_ack_loss_parks_without_response() {
        let (peer_tx, mut peer_rx) = mpsc::channel(4);
        let (config_tx, mut config_rx) = mpsc::channel(4);
        let svc = PeerGroupService::new(AuthTier::OperatorOnly, peer_tx, Some(config_tx), None);
        let (mut call, ack) = staged_delete_call(svc, &mut config_rx).await;
        let crate::peer_types::ConfigPersistAck::Staged { staged, commit, .. } = ack else {
            panic!("expected staged persistence")
        };
        staged.send(Ok(())).unwrap();
        acknowledge_publication(&mut peer_rx, ConfiguredOwnerPublicationOperation::Begin).await;
        match peer_rx.recv().await.expect("expected owned delete") {
            PeerManagerCommand::OwnedCatalogMutation { reply, .. } => {
                reply.send(OwnedCatalogMutationOutcome::Success).unwrap();
            }
            _ => panic!("expected owned peer-group delete"),
        }
        let reply = commit
            .await
            .expect("runtime owner must hand off commit acknowledgement");
        drop(reply);
        assert!(
            tokio::time::timeout(Duration::from_millis(20), &mut call)
                .await
                .is_err(),
            "lost commit acknowledgement must never produce an RPC response"
        );
        assert!(
            peer_rx.try_recv().is_err(),
            "ambiguous work cannot settle publication"
        );
        call.abort();
    }

    #[tokio::test]
    async fn caller_cancellation_detaches_owned_mutation_until_commit() {
        let (peer_tx, mut peer_rx) = mpsc::channel(4);
        let (config_tx, mut config_rx) = mpsc::channel(4);
        let coordinator = RuntimeConfigCoordinator::new();
        let svc = PeerGroupService::with_runtime_config_coordinator(
            AuthTier::OperatorOnly,
            peer_tx,
            Some(config_tx),
            None,
            coordinator.clone(),
        );
        let (call, ack) = staged_delete_call(svc, &mut config_rx).await;
        let crate::peer_types::ConfigPersistAck::Staged { staged, commit, .. } = ack else {
            panic!("expected staged persistence")
        };
        staged.send(Ok(())).unwrap();
        acknowledge_publication(&mut peer_rx, ConfiguredOwnerPublicationOperation::Begin).await;
        let PeerManagerCommand::OwnedCatalogMutation { reply, .. } =
            peer_rx.recv().await.expect("expected owned delete")
        else {
            panic!("expected owned peer-group delete");
        };
        call.abort();
        let _ = call.await;
        assert!(
            tokio::time::timeout(Duration::from_millis(20), coordinator.acquire())
                .await
                .is_err(),
            "caller cancellation must not release mutation ownership"
        );
        reply.send(OwnedCatalogMutationOutcome::Success).unwrap();
        let commit_reply = commit.await.expect("detached executor must request commit");
        commit_reply
            .send(crate::peer_types::ConfigPersistCommitOutcome::PublishedDurable)
            .unwrap();
        let publication = publication_reply(
            &mut peer_rx,
            ConfiguredOwnerPublicationOperation::Publish(PUBLICATION),
        )
        .await;
        let acquire = coordinator.acquire();
        tokio::pin!(acquire);
        std::future::poll_fn(|cx| {
            assert!(acquire.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        publication.send(Ok(PUBLICATION)).unwrap();
        assert!(
            tokio::time::timeout(Duration::from_secs(1), acquire)
                .await
                .unwrap()
                .is_ok(),
            "ownership releases only after detached publication settles"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn owned_peer_group_blocked_actor_send_ends_clean_at_the_pre_effect_deadline() {
        use crate::test_support::{
            assert_only_filler_delivered, full_peer_manager_queue, settle_exactly_at,
            spawn_owned_body,
        };
        let (peer_tx, mut peer_rx) = full_peer_manager_queue();
        let (config_tx, mut config_rx) = mpsc::channel(1);
        let permit = config_tx.reserve_owned().await.unwrap();
        let (join, operation, _watchdog, terminal) = spawn_owned_body(
            RuntimeConfigOperationKind::PeerGroupDelete,
            move |operation| {
                owned_peer_group_mutation_body(
                    Some(operation),
                    None,
                    None,
                    "test peer-group delete",
                    peer_tx,
                    OWNED_PEER_GROUP_ACTOR_TIMEOUT,
                    PeerGroupMutationIntent::Delete {
                        name: "rr-clients".to_string(),
                    },
                    Some(ConfigEventPermit::new(permit, None)),
                )
            },
        )
        .await;
        // Handshake: the stage is acknowledged, so the owner's remaining
        // pre-effect wait is the send into the full peer-manager queue.
        let Some(ConfigEvent::DeletePeerGroup {
            ack: Some(crate::peer_types::ConfigPersistAck::Staged { staged, commit, .. }),
            ..
        }) = config_rx.recv().await
        else {
            panic!("expected a staged peer-group delete")
        };
        staged.send(Ok(())).unwrap();

        let error = settle_exactly_at(join, operation.pre_effect_deadline())
            .await
            .unwrap_err();
        assert_eq!(error.code(), tonic::Code::Unavailable);
        assert_eq!(
            error.message(),
            "peer manager publication queue timed out before accepting command"
        );
        assert!(commit.await.is_err(), "the stage must be discarded");
        assert_only_filler_delivered(&mut peer_rx);
        assert!(terminal.try_recv().is_err(), "a clean owner never fences");
    }

    /// Red proof: routing the owned pre-read back through the mutation
    /// request bound leaves the owner waiting until the pre-effect deadline
    /// instead of ending at the read bound.
    #[tokio::test(start_paused = true)]
    async fn owned_peer_group_pre_read_ends_clean_at_the_read_bound() {
        use crate::test_support::{settle_exactly_at, spawn_owned_body};
        let (peer_tx, mut peer_rx) = mpsc::channel(1);
        let (join, operation, _watchdog, terminal) =
            spawn_owned_body(RuntimeConfigOperationKind::PeerGroupSet, move |operation| {
                owned_peer_group_mutation_body(
                    Some(operation),
                    None,
                    None,
                    "test peer-group set",
                    peer_tx,
                    OWNED_PEER_GROUP_ACTOR_TIMEOUT,
                    PeerGroupMutationIntent::Set {
                        name: "rr-clients".to_string(),
                        definition: Box::new(
                            proto_definition_to_input(sample_definition()).unwrap(),
                        ),
                        preserve_md5_password: true,
                        allow_passwordless_create: true,
                    },
                    None,
                )
            })
            .await;
        // Handshake: the actor accepted the pre-read and holds its reply.
        let Some(PeerManagerCommand::GetPeerGroup { reply: _held, .. }) = peer_rx.recv().await
        else {
            panic!("expected the owned peer-group pre-read")
        };
        let deadline = tokio::time::Instant::now() + crate::actor_read::PEER_MANAGER_READ_TIMEOUT;
        assert!(deadline < operation.pre_effect_deadline());

        let error = settle_exactly_at(join, deadline).await.unwrap_err();
        assert_eq!(error.code(), tonic::Code::DeadlineExceeded);
        assert_eq!(error.message(), "peer manager read timed out");
        assert!(
            peer_rx.try_recv().is_err(),
            "no mutation after a failed read"
        );
        assert!(terminal.try_recv().is_err(), "a clean owner never fences");
    }

    #[tokio::test]
    async fn list_peer_groups_pages_deterministically_and_rejects_bad_tokens() {
        let (peer_tx, mut peer_rx) = mpsc::channel(16);
        let svc = PeerGroupService::new(AuthTier::SensitiveRead, peer_tx, None, None);
        tokio::spawn(async move {
            while let Some(cmd) = peer_rx.recv().await {
                if let PeerManagerCommand::ListPeerGroups { reply } = cmd {
                    let def = proto_definition_to_input(sample_definition()).unwrap();
                    let groups = ["delta", "alpha", "echo", "bravo", "charlie"]
                        .into_iter()
                        .map(|name| NamedPeerGroupSnapshot {
                            name: name.to_string(),
                            definition: def.clone(),
                        })
                        .collect();
                    let _ = reply.send(groups);
                }
            }
        });

        let mut names = Vec::new();
        let mut token = String::new();
        let mut pages = 0;
        loop {
            let resp = PeerGroupServiceRpc::list_peer_groups(
                &svc,
                Request::new(proto::ListPeerGroupsRequest {
                    page_size: 2,
                    page_token: token,
                }),
            )
            .await
            .unwrap()
            .into_inner();
            assert_eq!(resp.total_count, 5);
            names.extend(resp.peer_groups.into_iter().map(|pg| pg.name));
            pages += 1;
            if resp.next_page_token.is_empty() {
                break;
            }
            token = resp.next_page_token;
        }
        assert_eq!(pages, 3);
        assert_eq!(names, ["alpha", "bravo", "charlie", "delta", "echo"]);

        // page_size = 0 with token is rejected; bad token with page_size > 0 is rejected.
        let err = PeerGroupServiceRpc::list_peer_groups(
            &svc,
            Request::new(proto::ListPeerGroupsRequest {
                page_size: 0,
                page_token: "anything".to_string(),
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        let bad = PeerGroupServiceRpc::list_peer_groups(
            &svc,
            Request::new(proto::ListPeerGroupsRequest {
                page_size: 2,
                page_token: "bad-token".to_string(),
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(bad.code(), tonic::Code::InvalidArgument);
    }

    #[tokio::test]
    async fn list_peer_groups_splits_wide_inline_policies_by_byte_budget() {
        use prost::Message;

        let mut wide_proto = sample_definition();
        // ~1.1 MiB of inline import_policy statements per peer group so 4
        // groups exceed tonic's 4 MiB default limit even at page_size = 100.
        wide_proto.import_policy = (0..18_000_u32)
            .map(|i| proto::PolicyStatement {
                action: "permit".to_string(),
                prefix: Some(format!("10.{}.{}.0/24", (i >> 8) & 0xff, i & 0xff)),
                match_as_path: Some(format!("^65001_65002_{i}$")),
                ..Default::default()
            })
            .collect();
        let wide_def = proto_definition_to_input(wide_proto).unwrap();
        let groups: Vec<NamedPeerGroupSnapshot> = ["g1", "g2", "g3", "g4"]
            .into_iter()
            .map(|name| NamedPeerGroupSnapshot {
                name: name.to_string(),
                definition: wide_def.clone(),
            })
            .collect();

        let (peer_tx, mut peer_rx) = mpsc::channel(16);
        let svc = PeerGroupService::new(AuthTier::SensitiveRead, peer_tx, None, None);
        tokio::spawn(async move {
            while let Some(cmd) = peer_rx.recv().await {
                if let PeerManagerCommand::ListPeerGroups { reply } = cmd {
                    let _ = reply.send(groups.clone());
                }
            }
        });

        let (mut names, mut token, mut pages) = (Vec::new(), String::new(), 0);
        loop {
            let resp = PeerGroupServiceRpc::list_peer_groups(
                &svc,
                Request::new(proto::ListPeerGroupsRequest {
                    page_size: 100,
                    page_token: token,
                }),
            )
            .await
            .unwrap()
            .into_inner();
            assert_eq!(resp.total_count, 4);
            assert!(
                resp.encoded_len() <= crate::list_page::LIST_PAGE_MAX_BYTES + 256,
                "wide page exceeded byte budget: {} bytes",
                resp.encoded_len()
            );
            assert_ne!(resp.peer_groups.len(), 0);
            names.extend(resp.peer_groups.into_iter().map(|pg| pg.name));
            pages += 1;
            if resp.next_page_token.is_empty() {
                break;
            }
            token = resp.next_page_token;
        }
        assert!(pages >= 2, "wide peer groups must split by byte budget");
        assert_eq!(names, ["g1", "g2", "g3", "g4"]);
    }

    #[tokio::test]
    async fn set_peer_group_rejects_name_over_1024_bytes_and_accepts_1024_bytes() {
        let (peer_tx, mut peer_rx) = mpsc::channel(16);
        let (config_tx, mut config_rx) = mpsc::channel(16);
        let svc = PeerGroupService::new(AuthTier::OperatorOnly, peer_tx, Some(config_tx), None);

        let too_long = "g".repeat(crate::MAX_PEER_GROUP_NAME_BYTES + 1);
        let err = PeerGroupServiceRpc::set_peer_group(
            &svc,
            Request::new(proto::SetPeerGroupRequest {
                name: too_long,
                definition: Some(sample_definition()),
            }),
        )
        .await
        .expect_err("1,025-byte peer-group name must be rejected");
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(
            err.message().contains("1024"),
            "error should name the limit: {}",
            err.message()
        );

        let max_len = "g".repeat(crate::MAX_PEER_GROUP_NAME_BYTES);
        let max_len_expected = max_len.clone();
        let max_len_config = max_len.clone();
        let responder = tokio::spawn(async move {
            while let Some(cmd) = peer_rx.recv().await {
                match cmd {
                    PeerManagerCommand::GetPeerGroup { reply, .. } => {
                        let _ = reply.send(None);
                    }
                    PeerManagerCommand::OwnedCatalogMutation {
                        mutation: OwnedCatalogMutation::SetPeerGroup { name, .. },
                        reply,
                    } => {
                        assert_eq!(name, max_len_expected);
                        let _ = reply.send(OwnedCatalogMutationOutcome::Success);
                    }
                    PeerManagerCommand::ConfiguredOwnerPublication { operation, reply } => {
                        assert!(matches!(
                            operation,
                            ConfiguredOwnerPublicationOperation::Begin
                                | ConfiguredOwnerPublicationOperation::Publish(PUBLICATION)
                        ));
                        reply.send(Ok(PUBLICATION)).unwrap();
                    }
                    _ => panic!("unexpected peer-manager command"),
                }
            }
        });
        let config_responder = tokio::spawn(async move {
            match config_rx.recv().await {
                Some(ConfigEvent::SetPeerGroup { name, ack, .. }) => {
                    assert_eq!(name, max_len_config);
                    ack.expect("persisted mutation must carry an ack")
                        .accept()
                        .await;
                }
                Some(_) => panic!("unexpected config event"),
                None => panic!("missing config event"),
            }
        });
        PeerGroupServiceRpc::set_peer_group(
            &svc,
            Request::new(proto::SetPeerGroupRequest {
                name: max_len,
                definition: Some(sample_definition()),
            }),
        )
        .await
        .expect("1,024-byte peer-group name must be accepted");
        drop(svc);
        responder.await.unwrap();
        config_responder.await.unwrap();
    }

    #[tokio::test]
    async fn list_peer_groups_pages_max_length_names_across_cursor_deletion() {
        fn names(resp: &proto::ListPeerGroupsResponse) -> Vec<&str> {
            resp.peer_groups.iter().map(|g| g.name.as_str()).collect()
        }

        let def = proto_definition_to_input(sample_definition()).unwrap();
        let make = |name: &String| NamedPeerGroupSnapshot {
            name: name.clone(),
            definition: def.clone(),
        };
        let shared = "g".repeat(crate::MAX_PEER_GROUP_NAME_BYTES - 2);
        let (long_a, long_b, long_c) = (
            format!("{shared}-a"),
            format!("{shared}-b"),
            format!("{shared}-c"),
        );
        assert_eq!(long_a.len(), crate::MAX_PEER_GROUP_NAME_BYTES);
        let initial = vec![make(&long_c), make(&long_a), make(&long_b)];
        let after_delete = vec![make(&long_b), make(&long_c)];

        let (peer_tx, mut peer_rx) = mpsc::channel(16);
        let svc = PeerGroupService::new(AuthTier::SensitiveRead, peer_tx, None, None);
        tokio::spawn(async move {
            let mut call = 0usize;
            while let Some(PeerManagerCommand::ListPeerGroups { reply }) = peer_rx.recv().await {
                call += 1;
                let _ = reply.send(if call == 1 {
                    initial.clone()
                } else {
                    after_delete.clone()
                });
            }
        });

        let fetch = |token: String| {
            PeerGroupServiceRpc::list_peer_groups(
                &svc,
                Request::new(proto::ListPeerGroupsRequest {
                    page_size: 1,
                    page_token: token,
                }),
            )
        };
        let p1 = fetch(String::new()).await.unwrap().into_inner();
        assert_eq!(p1.total_count, 3);
        assert!(p1.next_page_token.len() <= crate::list_page::LIST_PAGE_TOKEN_MAX_LEN);
        assert_eq!(names(&p1), vec![long_a.as_str()]);
        assert_ne!(p1.next_page_token, "");

        // `long_a` is deleted before page 2; exact keyset resume returns `long_b`.
        let p2 = fetch(p1.next_page_token).await.unwrap().into_inner();
        assert_eq!(names(&p2), vec![long_b.as_str()]);
        assert_ne!(p2.next_page_token, "");

        let p3 = fetch(p2.next_page_token).await.unwrap().into_inner();
        assert_eq!(names(&p3), vec![long_c.as_str()]);
        assert_eq!(p3.next_page_token, "");
    }

    #[tokio::test]
    async fn list_peer_groups_refuses_legacy_hashed_cursor_token() {
        let (peer_tx, _peer_rx) = mpsc::channel(4);
        let svc = PeerGroupService::new(AuthTier::SensitiveRead, peer_tx, None, None);
        let legacy_token =
            crate::list_page::encode_list_page_token("peer_groups", "", "h:deadbeef");
        let err = PeerGroupServiceRpc::list_peer_groups(
            &svc,
            Request::new(proto::ListPeerGroupsRequest {
                page_size: 1,
                page_token: legacy_token,
            }),
        )
        .await
        .expect_err("legacy h: page_token must be refused");
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert_eq!(err.message(), "invalid page_token");
    }

    #[tokio::test]
    async fn owned_peer_group_body_rejects_shutdown_and_gate_before_dispatch() {
        let (peer_tx, mut peer_rx) = mpsc::channel(1);
        let gate = DaemonGate::new();
        gate.begin_shutdown();
        let outcome = owned_peer_group_mutation_body(
            None,
            Some(gate),
            None,
            "test peer-group delete",
            peer_tx.clone(),
            Duration::from_secs(10),
            PeerGroupMutationIntent::Delete {
                name: "edge".into(),
            },
            None,
        )
        .await;
        match outcome {
            OwnedRuntimeConfigOutcome::CleanNoEffect(Err(error)) => {
                assert_eq!(error.code(), tonic::Code::Unavailable);
                assert_eq!(
                    error.message(),
                    "test peer-group delete rejected: daemon is shutting down"
                );
            }
            _ => panic!("expected clean shutdown rejection"),
        }

        let mutation_gate: ConfigMutationGateFn = std::sync::Arc::new(|operation| {
            Box::pin(async move {
                Err(crate::server::ConfigErrorReason::Pending
                    .refusal(format!("{operation} blocked")))
            })
        });
        let outcome = owned_peer_group_mutation_body(
            None,
            None,
            Some(mutation_gate),
            "test peer-group delete",
            peer_tx,
            Duration::from_secs(10),
            PeerGroupMutationIntent::Delete {
                name: "edge".into(),
            },
            None,
        )
        .await;
        match outcome {
            OwnedRuntimeConfigOutcome::CleanNoEffect(Err(error)) => {
                assert_eq!(
                    crate::injection_service::error_info_reason(
                        &error,
                        tonic::Code::FailedPrecondition
                    ),
                    "CONFIG_TRANSACTION_PENDING"
                );
                assert_eq!(error.message(), "test peer-group delete blocked");
            }
            _ => panic!("expected clean gate rejection"),
        }
        assert!(matches!(
            peer_rx.try_recv(),
            Err(TryRecvError::Empty | TryRecvError::Disconnected)
        ));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn owned_peer_group_begin_fence_retains_owner_without_mutation() {
        let (peer_tx, mut peer_rx) = mpsc::channel(1);
        let call = tokio::spawn(owned_peer_group_mutation_body(
            None,
            None,
            None,
            "test group mutation",
            peer_tx,
            Duration::from_secs(10),
            PeerGroupMutationIntent::Delete {
                name: "edge".into(),
            },
            None,
        ));
        let Some(PeerManagerCommand::ConfiguredOwnerPublication { operation, reply }) =
            peer_rx.recv().await
        else {
            panic!("expected Begin");
        };
        assert_eq!(operation, ConfiguredOwnerPublicationOperation::Begin);
        reply
            .send(Err(
                crate::peer_types::ConfiguredOwnerPublicationError::RibAcknowledgementLost,
            ))
            .unwrap();
        assert!(matches!(
            call.await.unwrap(),
            OwnedRuntimeConfigOutcome::Fenced {
                reason:
                    crate::runtime_config_settlement::RuntimeConfigFenceReason::AcknowledgementLost,
                ..
            }
        ));
        assert!(peer_rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn owned_peer_group_compensation_ambiguous_fences_without_publication() {
        let (peer_tx, mut peer_rx) = mpsc::channel(1);
        let call = tokio::spawn(owned_peer_group_mutation_body(
            None,
            None,
            None,
            "test group mutation",
            peer_tx,
            Duration::from_secs(10),
            PeerGroupMutationIntent::Delete {
                name: "edge".into(),
            },
            None,
        ));
        acknowledge_publication(&mut peer_rx, ConfiguredOwnerPublicationOperation::Begin).await;
        let Some(PeerManagerCommand::OwnedCatalogMutation { reply, .. }) = peer_rx.recv().await
        else {
            panic!("expected owned catalog mutation");
        };
        reply
            .send(OwnedCatalogMutationOutcome::CompensationAmbiguous(
                crate::peer_types::CatalogMutationError::internal("apply failed"),
            ))
            .unwrap();
        match call.await.unwrap() {
            OwnedRuntimeConfigOutcome::Fenced { error, reason } => {
                assert_eq!(
                    reason,
                    crate::runtime_config_settlement::RuntimeConfigFenceReason::KnownDivergence
                );
                assert_eq!(error.code(), tonic::Code::Internal);
                assert_eq!(error.message(), "apply failed");
            }
            _ => panic!("expected fenced ambiguous compensation"),
        }
        assert!(peer_rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn peer_group_mutation_panicking_gate_reports_internal_and_releases_lock() {
        let (peer_tx, mut peer_rx) = mpsc::channel(1);
        let gate: ConfigMutationGateFn = std::sync::Arc::new(|_operation| {
            Box::pin(async { panic!("config mutation gate panicked") })
        });
        let coordinator = RuntimeConfigCoordinator::new();
        let service = PeerGroupService::with_runtime_config_coordinator(
            AuthTier::OperatorOnly,
            peer_tx,
            None,
            Some(gate),
            coordinator.clone(),
        );
        let error = service
            .execute_owned_peer_group_mutation(
                RuntimeConfigOperationKind::PeerGroupDelete,
                "test peer-group delete",
                PeerGroupMutationIntent::Delete {
                    name: "edge".into(),
                },
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(error.code(), tonic::Code::Internal);
        assert_eq!(
            error.message(),
            "owned peer-group mutation task did not complete"
        );
        let _permit = coordinator.acquire().await.unwrap();
        assert!(matches!(
            peer_rx.try_recv(),
            Err(TryRecvError::Empty | TryRecvError::Disconnected)
        ));
    }

    #[test]
    fn proto_definition_overflow_fields_are_refused() {
        for (definition, expected) in [
            (
                proto::PeerGroupDefinition {
                    hold_time: Some(70_000),
                    ..Default::default()
                },
                "hold_time exceeds u16 range",
            ),
            (
                proto::PeerGroupDefinition {
                    min_hold_time: Some(70_000),
                    ..Default::default()
                },
                "min_hold_time exceeds u16 range",
            ),
            (
                proto::PeerGroupDefinition {
                    gr_restart_time: Some(70_000),
                    ..Default::default()
                },
                "gr_restart_time exceeds u16 range",
            ),
            (
                proto::PeerGroupDefinition {
                    gr_peer_restart_time_max: Some(70_000),
                    ..Default::default()
                },
                "gr_peer_restart_time_max exceeds u16 range",
            ),
        ] {
            let error = proto_definition_to_input(definition).unwrap_err();
            assert_eq!(error.code(), tonic::Code::InvalidArgument);
            assert_eq!(error.message(), expected);
        }
    }

    #[tokio::test]
    async fn set_peer_group_requires_definition() {
        let (peer_tx, _peer_rx) = mpsc::channel(1);
        let service = PeerGroupService::new(AuthTier::OperatorOnly, peer_tx, None, None);
        let error = PeerGroupServiceRpc::set_peer_group(
            &service,
            Request::new(proto::SetPeerGroupRequest {
                name: "edge".into(),
                definition: None,
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(error.code(), tonic::Code::InvalidArgument);
        assert_eq!(error.message(), "definition is required");
    }
}
