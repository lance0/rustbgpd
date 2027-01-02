use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use rustbgpd_api::peer_types::PeerKey;
use rustbgpd_policy::PolicyChain;
use rustbgpd_rib::{
    PeerEndpoint, PlannedGroupability, RibUpdate, UpdateGroupClassification,
    UpdateGroupClassifierInput, UpdateGroupFamilyImpact, UpdateGroupImpactPlan,
    UpdateGroupImpactRollup, UpdateGroupPeerSnapshot, UpdateGroupSnapshot, classify_update_group,
};
use rustbgpd_transport::TransportConfig;
use tokio::sync::oneshot;

use super::{OperatorReadAdmission, PeerManager, RIB_REPLY_TIMEOUT};
use crate::config::{Config, ResolvedNeighbor};

#[derive(Debug)]
pub(super) enum UpdateGroupImpactPlanError {
    InvalidCandidate(String),
    Internal(String),
}

fn by_peer(config: &Config) -> Result<BTreeMap<PeerEndpoint, ResolvedNeighbor>, String> {
    config
        .resolved_neighbors_for_comparison()
        .map_err(|error| error.to_string())
        .map(|rows| {
            rows.into_iter()
                .map(|row| {
                    let transport = &row.transport_config;
                    let peer = PeerEndpoint::new(
                        transport.remote_addr.ip(),
                        transport.peer_interface.as_deref(),
                        transport.vrf.as_deref(),
                    );
                    (peer, row)
                })
                .collect()
        })
}

fn preserves_negotiation(current: &TransportConfig, candidate: &TransportConfig) -> bool {
    let left = current;
    let right = candidate;
    left.peer.local_asn == right.peer.local_asn
        && left.peer.local_asn_mode == right.peer.local_asn_mode
        && left.peer.remote_asn == right.peer.remote_asn
        && same_families(&left.peer.families, &right.peer.families)
        && left.peer.add_path_send == right.peer.add_path_send
        && left.peer.add_path_receive == right.peer.add_path_receive
        && left.peer.graceful_restart == right.peer.graceful_restart
        && left.peer.gr_restart_time == right.peer.gr_restart_time
        && left.peer.prefix_orf_receive == right.peer.prefix_orf_receive
        && left.peer.disable_ipv4_unicast == right.peer.disable_ipv4_unicast
        && left.peer.link_local_next_hop == right.peer.link_local_next_hop
        && left.llgr_stale_time == right.llgr_stale_time
}

fn same_families<T: Eq>(left: &[T], right: &[T]) -> bool {
    left.iter().all(|family| right.contains(family))
        && right.iter().all(|family| left.contains(family))
}

enum MemberEdit {
    Keep,
    Rebuild,
    Remove,
    Policy(Option<PolicyChain>),
}

fn apply_export_policy(input: &mut UpdateGroupClassifierInput, policy: Option<&PolicyChain>) {
    // Use the same planning identity as the RIB's running snapshot.
    input.policy_fingerprint = policy.map(|chain| chain.groupability_fingerprint().to_string());
    input.policy_provenance = policy.map(|chain| chain.groupability_provenance().to_string());
    input.policy_requires_peer_context = policy.is_some_and(PolicyChain::requires_peer_context);
}

fn projected_state(input: UpdateGroupClassifierInput) -> PlannedGroupability {
    let fingerprint = format!("{input:?}");
    raw_state(&classify_update_group(input), &fingerprint)
}

fn candidate_input(
    live: &UpdateGroupPeerSnapshot,
    candidate: &ResolvedNeighbor,
    conditional_advertisement: bool,
) -> UpdateGroupClassifierInput {
    let mut input = UpdateGroupClassifierInput {
        sole_neighbor: live.input.sole_neighbor,
        policy_fingerprint: None,
        policy_provenance: None,
        policy_requires_peer_context: false,
        target_is_ebgp: candidate.transport_config.peer.remote_asn
            != candidate.transport_config.peer.local_asn,
        target_is_rr_client: candidate.transport_config.route_reflector_client,
        target_local_role: candidate
            .transport_config
            .peer
            .local_role
            .map(rustbgpd_wire::BgpRole::to_u8),
        sendable_families: live.input.sendable_families.clone(),
        llgr_families: live.input.llgr_families.clone(),
        add_path_send: live.input.add_path_send,
        per_client_best: candidate.transport_config.per_client_best,
        interpret_rfc1997: rustbgpd_rib::Rfc1997Export::new(
            candidate.transport_config.interpret_rfc1997,
            candidate.transport_config.route_server_client,
        ),
        orr_vantage: candidate.transport_config.orr_vantage,
        orf_installed: live.input.orf_installed,
        conditional_advertisement,
    };
    apply_export_policy(&mut input, candidate.export_policy.as_ref());
    input
}

fn raw_state(
    classification: &UpdateGroupClassification,
    private_fingerprint: &str,
) -> PlannedGroupability {
    match classification {
        UpdateGroupClassification::Groupable(input) => PlannedGroupability::Group {
            id: format!("raw:{input:?}"),
        },
        other => PlannedGroupability::Private {
            reason: other.reason().expect("fallback has a reason").to_string(),
            fingerprint: private_fingerprint.to_string(),
        },
    }
}

fn canonicalize_group(
    state: PlannedGroupability,
    ids: &BTreeMap<String, String>,
) -> PlannedGroupability {
    match state {
        PlannedGroupability::Group { id } => PlannedGroupability::Group {
            id: ids.get(&id).expect("collected group fingerprint").clone(),
        },
        other => other,
    }
}

fn plan_local_ids(raw_groups: impl IntoIterator<Item = String>) -> BTreeMap<String, String> {
    raw_groups
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .enumerate()
        .map(|(index, raw)| (raw, format!("plan-group-{:03}", index + 1)))
        .collect()
}

fn transition(current: &PlannedGroupability, candidate: &PlannedGroupability) -> &'static str {
    use PlannedGroupability::{Absent, Group, Indeterminate, Private};
    match (current, candidate) {
        (Group { id: a }, Group { id: b }) if a == b => "no_op",
        (
            Private {
                reason: ar,
                fingerprint: af,
            },
            Private {
                reason: br,
                fingerprint: bf,
            },
        ) if ar == br && af == bf => "no_op",
        (Absent, Absent) => "no_op",
        // Deleting a never-established peer (Indeterminate -> Absent) is not a
        // regroup; the indeterminate arm below must win for that case.
        (Group { .. } | Private { .. }, Absent) | (Group { .. } | Absent, Group { .. }) => {
            "regroup"
        }
        (Private { .. }, Group { .. }) => "shared_migration",
        (_, Private { .. }) => "private_resync",
        (_, Indeterminate { .. }) | (Indeterminate { .. }, _) => "indeterminate",
    }
}

fn requires_local_resync(candidate: &PlannedGroupability, changed: bool) -> bool {
    changed
        && !matches!(
            candidate,
            PlannedGroupability::Indeterminate { .. } | PlannedGroupability::Absent
        )
}

fn projected_peer_count(entries: &[UpdateGroupFamilyImpact]) -> usize {
    entries
        .iter()
        .filter(|row| !matches!(row.candidate, PlannedGroupability::Absent))
        .map(|row| &row.peer)
        .collect::<BTreeSet<_>>()
        .len()
}

fn capacity_class(
    projected_peers: usize,
    shared_groups: usize,
    private_views: usize,
    indeterminate: u32,
) -> (&'static str, &'static str) {
    if indeterminate > 0 {
        ("unknown", "future session negotiation is not projected")
    } else if projected_peers == 1_000 && private_views == 0 && shared_groups == 1 {
        (
            "within_uniform",
            "exact measured 1000-peer uniform topology",
        )
    } else if private_views == 0 && shared_groups == 1 {
        (
            "fully_shared",
            "structurally one shared group; no measured capacity claim",
        )
    } else if projected_peers == 1_000 && private_views == 100 && shared_groups == 1 {
        (
            "within_mixed",
            "inside the measured 900-shared/100-private envelope",
        )
    } else {
        (
            "outside_measured",
            "outside published update-group receipt envelopes",
        )
    }
}

impl PeerManager {
    /// The query queues behind the RIB's primary-lane work, so the wait serves
    /// readiness. Planning mutates nothing, so operator reads are served too.
    pub(super) async fn query_update_group_snapshot(
        &mut self,
    ) -> Result<UpdateGroupSnapshot, String> {
        // Behind every deferred deletion, so the snapshot never shows a
        // neighbor the actor has already removed. Planning can be cancelled
        // (its caller can go away), so the query is not queued itself: a
        // dropped flush leaves the queue as it was, and a dropped send
        // leaves nothing behind.
        self.flush_deferred_rib_updates(OperatorReadAdmission::Served)
            .await
            .map_err(|()| "RIB unavailable while planning update-group impact".to_string())?;
        let (reply, recv) = oneshot::channel();
        let rib_tx = self.rib_tx.clone();
        let round_trip = async move {
            rib_tx
                .send(RibUpdate::QueryUpdateGroupSnapshot { reply })
                .await
                .map_err(|_| "RIB unavailable while planning update-group impact".to_string())?;
            tokio::time::timeout(RIB_REPLY_TIMEOUT, recv)
                .await
                .map_err(|_| "RIB update-group snapshot timed out".to_string())?
                .map_err(|_| "RIB dropped update-group snapshot reply".to_string())
        };
        self.await_with_readiness(round_trip, OperatorReadAdmission::Served)
            .await
    }

    /// Current negotiation state for every configured addressed neighbor.
    ///
    /// A managed peer's resolved transport is already in the peer table;
    /// resolving `self.current_config` again would compile every policy chain
    /// a second time in the same actor turn. If any configured neighbor is
    /// absent (for example before startup registration or in planning
    /// fixtures), fall back to resolving the current config once.
    fn current_comparison_transports(
        &self,
    ) -> Result<BTreeMap<PeerEndpoint, Cow<'_, TransportConfig>>, String> {
        let mut current = BTreeMap::new();
        for neighbor in &self.current_config.neighbors {
            let Ok(address) = neighbor.address.parse::<IpAddr>() else {
                return Self::resolved_current_transports(&self.current_config);
            };
            let key = PeerKey::new(address, neighbor.interface.clone(), neighbor.vrf());
            let Some(managed) = self.peers.get(&key) else {
                return Self::resolved_current_transports(&self.current_config);
            };
            let transport = &managed.transport_config;
            let endpoint = PeerEndpoint::new(
                transport.remote_addr.ip(),
                transport.peer_interface.as_deref(),
                transport.vrf.as_deref(),
            );
            current.insert(endpoint, Cow::Borrowed(transport));
        }
        Ok(current)
    }

    fn resolved_current_transports(
        config: &Config,
    ) -> Result<BTreeMap<PeerEndpoint, Cow<'_, TransportConfig>>, String> {
        by_peer(config).map(|peers| {
            peers
                .into_iter()
                .map(|(peer, resolved)| (peer, Cow::Owned(resolved.transport_config)))
                .collect()
        })
    }

    /// Project sessions without an addressed config record. They keep the
    /// negotiated classifier unless the transaction actually replaces them.
    fn live_member_edits(
        &self,
        candidate: &Config,
        live: &BTreeMap<PeerEndpoint, UpdateGroupPeerSnapshot>,
        impacts: &[crate::config::EffectiveNeighborImpact],
    ) -> Result<BTreeMap<PeerEndpoint, MemberEdit>, UpdateGroupImpactPlanError> {
        let mut groups = BTreeSet::new();
        let mut resets = BTreeSet::new();
        let mut ports = BTreeSet::new();
        let ranges: BTreeMap<_, _> = candidate
            .dynamic_neighbors
            .iter()
            .filter_map(|range| {
                Some((
                    crate::config::effective_prefix_str(&range.prefix)?,
                    range.peer_group.as_str(),
                ))
            })
            .collect();
        for impact in impacts {
            if impact.is_dynamic_range {
                let Some(key) = crate::config::effective_prefix_str(&impact.address) else {
                    continue;
                };
                let Some(&group) = ranges.get(&key) else {
                    continue;
                };
                if impact.kind.is_policy_chain() {
                    groups.insert(group);
                } else {
                    resets.insert((key.0, key.1, group));
                }
            } else if impact.kind.is_policy_chain()
                && let Some(name) = impact.interface_only.as_deref()
            {
                ports.insert(name);
            }
        }
        // Policy applies by the group that admitted the member. Reconnects
        // instead require a range that would admit it after the change.
        let candidate_ranges = (!resets.is_empty()).then(|| Self::parse_dynamic_ranges(candidate));
        let mut edits = BTreeMap::new();
        if !groups.is_empty() {
            for target in self
                .dynamic_policy_deltas(candidate, |name| groups.contains(name))
                .map_err(|error| UpdateGroupImpactPlanError::InvalidCandidate(error.message))?
            {
                let endpoint = PeerEndpoint::new(
                    target.address,
                    target.interface.as_deref(),
                    target.vrf.as_deref(),
                );
                if live.contains_key(&endpoint) {
                    edits.insert(endpoint, MemberEdit::Policy(target.export_policy));
                }
            }
        }
        for (key, managed) in &self.peers {
            if !managed.is_dynamic && key.interface.is_none() {
                continue;
            }
            let endpoint =
                PeerEndpoint::new(key.address, key.interface.as_deref(), key.vrf.as_deref());
            if !live.contains_key(&endpoint) {
                continue;
            }
            if managed.is_dynamic {
                if managed.enabled
                    && let Some(ranges) = &candidate_ranges
                    && Self::readmitting_range_in(candidate, ranges, key, managed).is_some_and(
                        |range| {
                            resets.contains(&(
                                range.addr,
                                range.prefix_len,
                                range.peer_group.as_str(),
                            ))
                        },
                    )
                {
                    edits.insert(endpoint, MemberEdit::Rebuild);
                } else {
                    edits.entry(endpoint).or_insert(MemberEdit::Keep);
                }
            } else if let Some(name) = key.interface.as_deref()
                && self.unnumbered_bound_peer(name).as_ref() == Some(key)
            {
                let edit = match candidate.neighbors.interface_only_on(name) {
                    None => MemberEdit::Remove,
                    Some(_) if self.binding_needs_replacement(name, candidate) => {
                        MemberEdit::Rebuild
                    }
                    Some(record) if ports.contains(name) => {
                        let (_, export) = candidate
                            .interface_only_policy_chains(record)
                            .ok_or_else(|| {
                                UpdateGroupImpactPlanError::InvalidCandidate(format!(
                                    "cannot resolve policy on {name}"
                                ))
                            })?;
                        MemberEdit::Policy(export)
                    }
                    Some(_) => MemberEdit::Keep,
                };
                edits.insert(endpoint, edit);
            }
        }
        Ok(edits)
    }

    pub(super) fn plan_update_group_impact(
        &self,
        candidate: &Config,
        snapshot: UpdateGroupSnapshot,
        rebuild: &BTreeSet<PeerEndpoint>,
        impacts: &[crate::config::EffectiveNeighborImpact],
    ) -> Result<UpdateGroupImpactPlan, UpdateGroupImpactPlanError> {
        let current = self
            .current_comparison_transports()
            .map_err(UpdateGroupImpactPlanError::Internal)?;
        self.plan_update_group_impact_with_current(candidate, snapshot, &current, rebuild, impacts)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "keeps snapshot classification, canonical IDs, and rollup in one auditable pure planning pass"
    )]
    fn plan_update_group_impact_with_current(
        &self,
        candidate: &Config,
        snapshot: UpdateGroupSnapshot,
        current: &BTreeMap<PeerEndpoint, Cow<'_, TransportConfig>>,
        rebuild: &BTreeSet<PeerEndpoint>,
        impacts: &[crate::config::EffectiveNeighborImpact],
    ) -> Result<UpdateGroupImpactPlan, UpdateGroupImpactPlanError> {
        // ADR-0137: attached static neighbors take the per-peer path.
        let conditional_peers: BTreeSet<PeerEndpoint> = candidate
            .neighbors
            .all()
            .filter(|neighbor| {
                !candidate
                    .effective_conditional_advertisements(neighbor)
                    .is_empty()
            })
            .filter_map(|neighbor| {
                if neighbor.is_interface_only() {
                    return Some(
                        self.unnumbered_bound_peer(neighbor.interface.as_deref()?)?
                            .rib_endpoint(),
                    );
                }
                Some(PeerEndpoint::new(
                    neighbor.address.parse().ok()?,
                    neighbor.interface.as_deref(),
                    neighbor.vrf().as_deref(),
                ))
            })
            .collect();
        let addressed = by_peer(candidate).map_err(UpdateGroupImpactPlanError::InvalidCandidate)?;
        let live = snapshot
            .peers
            .into_iter()
            .filter_map(|row| Some((row.peer.endpoint()?, row)))
            .collect::<BTreeMap<_, _>>();
        let edits = self.live_member_edits(candidate, &live, impacts)?;
        let peers = current
            .keys()
            .chain(addressed.keys())
            .chain(edits.keys())
            .cloned()
            .collect::<BTreeSet<_>>();

        let mut rows = Vec::new();
        let mut raw_groups = BTreeSet::new();
        for peer in peers {
            let current_cfg = current.get(&peer);
            let candidate_cfg = addressed.get(&peer);
            let member = edits.get(&peer);
            let live = live.get(&peer);
            let current_state = if current_cfg.is_none() && member.is_none() {
                PlannedGroupability::Absent
            } else {
                live.map_or_else(
                    || PlannedGroupability::Indeterminate {
                        reason: "indeterminate_session_negotiation".to_string(),
                    },
                    |row| raw_state(&row.classification, &format!("{:?}", row.input)),
                )
            };
            let candidate_state = match (live, current_cfg, candidate_cfg, member) {
                (_, _, None, None | Some(MemberEdit::Remove)) => PlannedGroupability::Absent,
                (Some(live), _, None, Some(edit @ (MemberEdit::Keep | MemberEdit::Policy(_)))) => {
                    let attached = conditional_peers.contains(&peer);
                    if matches!(edit, MemberEdit::Keep)
                        && attached == live.input.conditional_advertisement
                    {
                        current_state.clone()
                    } else {
                        let mut input = live.input.clone();
                        input.conditional_advertisement = attached;
                        if let MemberEdit::Policy(export) = edit {
                            apply_export_policy(&mut input, export.as_ref());
                        }
                        projected_state(input)
                    }
                }
                (Some(live), Some(current), Some(candidate), _)
                    if !rebuild.contains(&peer)
                        && preserves_negotiation(current.as_ref(), &candidate.transport_config) =>
                {
                    projected_state(candidate_input(
                        live,
                        candidate,
                        conditional_peers.contains(&peer),
                    ))
                }
                _ => PlannedGroupability::Indeterminate {
                    reason: "indeterminate_session_negotiation".to_string(),
                },
            };
            let provenance = match (&candidate_state, candidate_cfg, member) {
                (PlannedGroupability::Indeterminate { .. }, _, _) => "session_negotiation",
                (_, Some(candidate), _) => candidate
                    .export_policy
                    .as_ref()
                    .map_or("no_export_policy", PolicyChain::groupability_provenance),
                (_, None, Some(MemberEdit::Policy(policy))) => policy
                    .as_ref()
                    .map_or("no_export_policy", PolicyChain::groupability_provenance),
                (_, None, Some(MemberEdit::Keep)) => live
                    .and_then(|row| row.input.policy_provenance.as_deref())
                    .unwrap_or("no_export_policy"),
                _ => "session_negotiation",
            }
            .to_string();
            for state in [&current_state, &candidate_state] {
                if let PlannedGroupability::Group { id } = state {
                    raw_groups.insert(id.clone());
                }
            }
            let families = live.map_or_else(BTreeSet::new, |row| {
                row.input.sendable_families.iter().copied().collect()
            });
            for (afi, safi) in families {
                rows.push((
                    peer.clone(),
                    afi,
                    safi,
                    current_state.clone(),
                    candidate_state.clone(),
                    provenance.clone(),
                ));
            }
            if live.is_none() || rows.last().is_none_or(|row| row.0 != peer) {
                rows.push((peer, 0, 0, current_state, candidate_state, provenance));
            }
        }

        let ids = plan_local_ids(raw_groups);
        let mut entries = Vec::with_capacity(rows.len());
        let mut rollup = UpdateGroupImpactRollup::default();
        let mut affected = BTreeSet::new();
        for (peer, afi, safi, current, candidate, provenance) in rows {
            let current = canonicalize_group(current, &ids);
            let candidate = canonicalize_group(candidate, &ids);
            let class = transition(&current, &candidate).to_string();
            let changed = class != "no_op";
            if changed {
                affected.insert(peer.clone());
                rollup.affected_families += 1;
            }
            match class.as_str() {
                "no_op" => rollup.no_op += 1,
                "regroup" => rollup.regroup += 1,
                "shared_migration" => rollup.shared_migration += 1,
                "private_resync" => rollup.private_resync += 1,
                _ => rollup.indeterminate += 1,
            }
            let local_resync = requires_local_resync(&candidate, changed);
            if local_resync {
                rollup.local_resyncs += 1;
            }
            let reason = match &candidate {
                PlannedGroupability::Group { .. } => "groupable".to_string(),
                other => other.label(),
            };
            entries.push(UpdateGroupFamilyImpact {
                peer,
                afi,
                safi,
                current,
                candidate,
                transition: class,
                reason,
                provenance,
                local_resync,
                remote_route_refresh: false,
            });
        }
        rollup.affected_peers = u32::try_from(affected.len()).unwrap_or(u32::MAX);
        let candidate_groups = entries
            .iter()
            .filter_map(|row| match &row.candidate {
                PlannedGroupability::Group { id } => Some(id),
                _ => None,
            })
            .collect::<BTreeSet<_>>();
        let candidate_private = entries
            .iter()
            .filter_map(|row| {
                matches!(row.candidate, PlannedGroupability::Private { .. }).then_some(&row.peer)
            })
            .collect::<BTreeSet<_>>();
        rollup.projected_shared_groups = u32::try_from(candidate_groups.len()).unwrap_or(u32::MAX);
        rollup.projected_private_views = u32::try_from(candidate_private.len()).unwrap_or(u32::MAX);
        let projected_peers = projected_peer_count(&entries);
        let (capacity_class, capacity_basis) = capacity_class(
            projected_peers,
            candidate_groups.len(),
            candidate_private.len(),
            rollup.indeterminate,
        );
        Ok(UpdateGroupImpactPlan {
            schema_version: 1,
            entries,
            rollup,
            capacity_class: capacity_class.to_string(),
            capacity_basis: capacity_basis.to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustbgpd_rib::PeerId;
    use std::fmt::Write as _;

    fn fleet_config(extra: &str) -> Config {
        let mut toml = String::from(
            "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n\
             [global.telemetry]\nlog_format = \"json\"\n",
        );
        for last in 1..=8_u8 {
            writeln!(
                toml,
                "[[neighbors]]\naddress = \"192.0.2.{last}\"\nremote_asn = 65002\n{extra}\n"
            )
            .unwrap();
        }
        toml::from_str(&toml).unwrap()
    }

    #[tokio::test]
    async fn plan_resolves_only_the_candidate_from_the_peer_table() {
        let current = fleet_config("");
        let candidate = fleet_config("hold_time = 90");
        let resolved = current.resolved_neighbors_for_comparison().unwrap();
        assert_eq!(resolved.len(), 8);
        let mut mgr = crate::peer_manager::tests::test_peer_manager();
        mgr.current_config = current;
        for (index, neighbor) in resolved.into_iter().enumerate() {
            mgr.install_established_policy_test_peer(neighbor, index as u64 + 1);
        }
        let before = crate::config::POLICY_RESOLUTIONS.with(std::cell::Cell::get);
        let plan = mgr
            .plan_update_group_impact(
                &candidate,
                UpdateGroupSnapshot::default(),
                &BTreeSet::new(),
                &[],
            )
            .unwrap();
        let resolved_during_plan =
            crate::config::POLICY_RESOLUTIONS.with(std::cell::Cell::get) - before;
        assert_eq!(plan.entries.len(), 8);
        assert_eq!(
            resolved_during_plan, 8,
            "current negotiation comes from the peer table; only candidate neighbors resolve"
        );
    }

    fn negotiation_fixture(changed_group_gr: bool) -> Config {
        let graceful_restart = if changed_group_gr { "false" } else { "true" };
        toml::from_str(&format!(
            r#"[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[peer_groups.changing]
hold_time = 90
graceful_restart = {graceful_restart}

[peer_groups.stable]
hold_time = 90
graceful_restart = true

[[neighbors]]
address = "192.0.2.1"
remote_asn = 65002
peer_group = "changing"

[[neighbors]]
address = "192.0.2.2"
remote_asn = 65002
peer_group = "stable"
"#
        ))
        .unwrap()
    }

    /// A populated peer table must produce the same complete plan as resolving
    /// the current config, including an inherited negotiation change and an
    /// unchanged peer that exercises `preserves_negotiation` and candidate input.
    #[tokio::test]
    async fn populated_peer_table_plan_matches_current_resolution() {
        let current = negotiation_fixture(false);
        let candidate = negotiation_fixture(true);
        let resolved = current.resolved_neighbors_for_comparison().unwrap();
        let input = UpdateGroupClassifierInput {
            sole_neighbor: false,
            policy_fingerprint: None,
            policy_provenance: None,
            policy_requires_peer_context: false,
            target_is_ebgp: true,
            target_is_rr_client: false,
            target_local_role: None,
            interpret_rfc1997: rustbgpd_rib::Rfc1997Export::Enforce,
            sendable_families: vec![(1, 1)],
            llgr_families: Vec::new(),
            add_path_send: false,
            per_client_best: false,
            orr_vantage: None,
            orf_installed: false,
            conditional_advertisement: false,
        };
        let snapshot = UpdateGroupSnapshot {
            peers: resolved
                .iter()
                .map(|resolved| UpdateGroupPeerSnapshot {
                    peer: PeerId::from_addr(resolved.transport_config.remote_addr.ip()),
                    input: input.clone(),
                    classification: classify_update_group(input.clone()),
                    runtime_membership: "group:0".to_string(),
                })
                .collect(),
        };
        let mut mgr = crate::peer_manager::tests::test_peer_manager();
        mgr.current_config = current;
        for (index, resolved) in resolved.into_iter().enumerate() {
            mgr.install_established_policy_test_peer(resolved, index as u64 + 1);
        }
        let old_current = PeerManager::resolved_current_transports(&mgr.current_config).unwrap();
        let old_plan = mgr
            .plan_update_group_impact_with_current(
                &candidate,
                snapshot.clone(),
                &old_current,
                &BTreeSet::new(),
                &[],
            )
            .unwrap();
        let table_plan = mgr
            .plan_update_group_impact(&candidate, snapshot, &BTreeSet::new(), &[])
            .unwrap();
        assert_eq!(table_plan, old_plan);
        let transitions = table_plan
            .entries
            .iter()
            .map(|row| (row.peer.to_string(), row.transition.as_str()))
            .collect::<BTreeMap<_, _>>();
        assert_eq!(
            transitions.get("192.0.2.1"),
            Some(&"indeterminate"),
            "an inherited peer-group negotiation change must not reuse current state"
        );
        assert_eq!(
            transitions.get("192.0.2.2"),
            Some(&"no_op"),
            "an unchanged peer keeps its planned group through candidate input"
        );
    }

    fn snapshot_fixture() -> UpdateGroupSnapshot {
        let input = UpdateGroupClassifierInput {
            sole_neighbor: false,
            policy_fingerprint: Some("policy-a".to_string()),
            policy_provenance: Some("toml_compiled_ir".to_string()),
            policy_requires_peer_context: false,
            target_is_ebgp: true,
            target_is_rr_client: false,
            target_local_role: None,
            interpret_rfc1997: rustbgpd_rib::Rfc1997Export::Enforce,
            sendable_families: vec![(1, 1)],
            llgr_families: vec![],
            add_path_send: false,
            per_client_best: false,
            orr_vantage: None,
            orf_installed: false,
            conditional_advertisement: false,
        };
        UpdateGroupSnapshot {
            peers: vec![UpdateGroupPeerSnapshot {
                peer: PeerId::from_addr("192.0.2.1".parse().unwrap()),
                classification: classify_update_group(input.clone()),
                input,
                runtime_membership: "group:1".to_string(),
            }],
        }
    }

    #[test]
    fn snapshot_identity_is_fixed_width_deterministic_and_state_sensitive() {
        let key = crate::config::RuntimeSnapshotKey::random();
        let snapshot = snapshot_fixture();
        assert_eq!(key.digest_context(&snapshot).len(), 8);
        assert_eq!(key.digest_context(&snapshot), key.digest_context(&snapshot));

        let mut changed = snapshot;
        changed.peers[0].runtime_membership = "private:orf_installed".to_string();
        assert_ne!(
            key.digest_context(&changed),
            key.digest_context(&snapshot_fixture())
        );
    }

    #[test]
    fn transitions_keep_resync_and_indeterminate_distinct() {
        let shared_a = PlannedGroupability::Group {
            id: "plan-group-001".to_string(),
        };
        let shared_b = PlannedGroupability::Group {
            id: "plan-group-002".to_string(),
        };
        let private = PlannedGroupability::Private {
            reason: "policy_peer_context".to_string(),
            fingerprint: "policy-a".to_string(),
        };
        let unknown = PlannedGroupability::Indeterminate {
            reason: "indeterminate_session_negotiation".to_string(),
        };
        assert_eq!(transition(&shared_a, &shared_a), "no_op");
        assert_eq!(transition(&shared_a, &shared_b), "regroup");
        assert_eq!(transition(&private, &shared_a), "shared_migration");
        assert_eq!(transition(&shared_a, &private), "private_resync");
        assert_eq!(transition(&shared_a, &unknown), "indeterminate");
        let changed_private = PlannedGroupability::Private {
            reason: "policy_peer_context".to_string(),
            fingerprint: "policy-b".to_string(),
        };
        assert_eq!(transition(&private, &changed_private), "private_resync");
        assert_eq!(
            transition(&shared_a, &PlannedGroupability::Absent),
            "regroup"
        );
        assert_eq!(
            transition(&PlannedGroupability::Absent, &unknown),
            "indeterminate"
        );
        // Deleting a never-established peer must not count as a regroup.
        assert_eq!(
            transition(&unknown, &PlannedGroupability::Absent),
            "indeterminate"
        );
    }

    #[test]
    fn negotiation_family_comparison_is_order_and_duplicate_independent() {
        assert!(same_families(&[(1, 1), (2, 1), (1, 1)], &[(2, 1), (1, 1)]));
        assert!(!same_families(&[(1, 1)], &[(1, 1), (2, 1)]));
    }

    #[test]
    fn deletion_is_not_a_projected_peer_or_local_resync() {
        let deleted = PlannedGroupability::Absent;
        assert_eq!(
            transition(
                &PlannedGroupability::Group {
                    id: "plan-group-001".to_string()
                },
                &deleted
            ),
            "regroup"
        );
        assert!(!requires_local_resync(&deleted, true));

        let entries = [UpdateGroupFamilyImpact {
            peer: std::net::IpAddr::from([192, 0, 2, 1]).into(),
            afi: 1,
            safi: 1,
            current: PlannedGroupability::Group {
                id: "plan-group-001".to_string(),
            },
            candidate: deleted,
            transition: "regroup".to_string(),
            reason: "absent".to_string(),
            provenance: "session_negotiation".to_string(),
            local_resync: false,
            remote_route_refresh: false,
        }];
        assert_eq!(projected_peer_count(&entries), 0);
    }

    #[test]
    fn plan_local_group_ids_are_not_runtime_ids() {
        let raw = PlannedGroupability::Group {
            id: "raw:fingerprint".to_string(),
        };
        let ids = BTreeMap::from([("raw:fingerprint".to_string(), "plan-group-001".to_string())]);
        assert_eq!(
            canonicalize_group(raw, &ids),
            PlannedGroupability::Group {
                id: "plan-group-001".to_string()
            }
        );
    }

    #[test]
    fn plan_local_ids_are_insertion_order_independent() {
        let forward = plan_local_ids([
            "raw:c".to_string(),
            "raw:a".to_string(),
            "raw:b".to_string(),
        ]);
        let reverse = plan_local_ids([
            "raw:b".to_string(),
            "raw:a".to_string(),
            "raw:c".to_string(),
        ]);
        assert_eq!(forward, reverse);
        assert_eq!(forward["raw:a"], "plan-group-001");
    }

    #[test]
    fn uniform_and_mixed_fleet_capacity_goldens() {
        assert_eq!(capacity_class(1_000, 1, 0, 0).0, "within_uniform");
        assert_eq!(capacity_class(1_000, 2, 0, 0).0, "outside_measured");
        assert_eq!(capacity_class(1_000, 1, 100, 0).0, "within_mixed");
        assert_eq!(capacity_class(1_000, 1, 101, 0).0, "outside_measured");
        assert_eq!(capacity_class(10, 1, 0, 0).0, "fully_shared");
        assert_eq!(capacity_class(10, 1, 0, 1).0, "unknown");
    }

    #[test]
    fn classifier_transition_matrix_covers_planner_states() {
        fn fixture(policy: &str) -> UpdateGroupClassifierInput {
            UpdateGroupClassifierInput {
                sole_neighbor: false,
                policy_fingerprint: Some(policy.to_string()),
                policy_provenance: Some("toml_compiled_ir".to_string()),
                policy_requires_peer_context: false,
                target_is_ebgp: false,
                target_is_rr_client: true,
                target_local_role: None,
                interpret_rfc1997: rustbgpd_rib::Rfc1997Export::Enforce,
                sendable_families: vec![(1, 1)],
                llgr_families: vec![],
                add_path_send: false,
                per_client_best: false,
                orr_vantage: None,
                orf_installed: false,
                conditional_advertisement: false,
            }
        }
        let shared_a = fixture("a");
        let shared_b = fixture("b");
        let mut private_peer = fixture("peer");
        private_peer.policy_requires_peer_context = true;
        let mut private_orf = fixture("orf");
        private_orf.orf_installed = true;
        let mut orr_a = fixture("orr");
        orr_a.orr_vantage = Some("192.0.2.10".parse().unwrap());
        let mut orr_b = orr_a.clone();
        orr_b.orr_vantage = Some("192.0.2.11".parse().unwrap());
        let mut rtc = fixture("rtc");
        rtc.sendable_families = vec![(1, 128), (1, 132)];
        let cases = [
            (
                "shared_to_shared",
                shared_a.clone(),
                shared_b.clone(),
                "regroup",
            ),
            (
                "shared_to_private",
                shared_a.clone(),
                private_peer.clone(),
                "private_resync",
            ),
            (
                "private_to_shared",
                private_peer.clone(),
                shared_a.clone(),
                "shared_migration",
            ),
            (
                "private_to_private",
                private_peer.clone(),
                private_orf,
                "private_resync",
            ),
            (
                "same_reason_orr_vantage_change",
                orr_a,
                orr_b,
                "private_resync",
            ),
            (
                "content_identical_reinstall",
                shared_a.clone(),
                shared_a.clone(),
                "no_op",
            ),
            ("rtc_membership_stable", rtc.clone(), rtc, "no_op"),
        ];
        for (name, current_input, candidate_input, expected) in cases {
            let current_fingerprint = format!("{current_input:?}");
            let candidate_fingerprint = format!("{candidate_input:?}");
            let current = raw_state(&classify_update_group(current_input), &current_fingerprint);
            let planned = raw_state(
                &classify_update_group(candidate_input),
                &candidate_fingerprint,
            );
            assert_eq!(transition(&current, &planned), expected, "plan {name}");
        }
    }
}
