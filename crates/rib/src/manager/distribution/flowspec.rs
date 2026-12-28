use super::{
    AdjRibIn, AdjRibOut, Afi, BgpMetrics, HashMap, HashSet, Ipv4Addr, LOCAL_PEER, LocRib,
    NeighborPolicyStats, OutboundCommitBatch, PolicyChain, RibCommandError, RibManager,
    RouteContext, RouteFamily, Safi, debug, record_export_policy_eval, route_type,
    should_suppress_ibgp_inner, warn,
};
use crate::PeerId;
use crate::injection_lease::{GuardedFence, InjectedKey, LeaseGeneration};
use crate::manager::lease_expiry::GuardedAdmission;
use crate::route::{FlowSpecKey, FlowSpecRouteKey};
use crate::update::Rfc1997Export;
use crate::update::{ExactExportKey, InjectOutcome};

/// The first advertised key proves that admission needs a writer and credit.
pub(in crate::manager) struct DepartureWithdrawals<'a> {
    pub(super) first: &'a FlowSpecKey,
    pub(super) rest: std::collections::hash_set::Iter<'a, FlowSpecKey>,
}

impl RibManager {
    pub(super) fn process_flowspec_withdraw_chunk(
        &mut self,
        peer: PeerId,
        flowspec_withdrawn: Vec<FlowSpecKey>,
    ) {
        let active_refresh = self
            .refresh_in_progress
            .get(&peer)
            .cloned()
            .unwrap_or_default();
        let mut fs_affected: HashSet<FlowSpecKey> = HashSet::new();
        let mut removed_stale_counts: HashMap<(Afi, Safi), usize> = HashMap::new();

        let (rib_len, flowspec_len) = {
            let rib = self
                .ribs
                .get_mut(&peer)
                .expect("peer rib must exist before chunk processing");

            for key in flowspec_withdrawn {
                let route_key = FlowSpecRouteKey {
                    afi: key.afi,
                    rd: key.rd,
                    rule: key.rule.clone(),
                    path_id: 0,
                };
                if rib.withdraw_flowspec(&route_key) {
                    debug!(%peer, afi = ?key.afi, safi = ?key.family().1, rd = ?key.rd, rule = %key.rule, "flowspec withdrawn");
                    fs_affected.insert(key.clone());
                }
                if active_refresh.contains(&key.family())
                    && let Some(stale) = self.refresh_stale_flowspec.get_mut(&peer)
                    && stale.remove(&route_key)
                {
                    *removed_stale_counts.entry(key.family()).or_default() += 1;
                }
            }

            debug!(%peer, routes = rib.len(), "rib updated");
            (rib.unicast_lens(), rib.flowspec_lens())
        };

        let series = self.peer_series(peer);
        crate::manager::helpers::set_bound_rib_prefixes(
            &series,
            crate::manager::helpers::UNICAST_FAMILIES,
            rib_len,
        );
        crate::manager::helpers::set_bound_rib_prefixes(
            &series,
            crate::manager::helpers::FLOWSPEC_FAMILIES,
            flowspec_len,
        );
        for ((afi, safi), count) in removed_stale_counts {
            self.decrement_refresh_stale_count(peer, afi, safi, count);
        }
        self.update_peer_refresh_metrics(peer);
        if !fs_affected.is_empty() {
            self.recompute_and_distribute_flowspec(&fs_affected);
            self.defer_attr_gc(fs_affected.len());
            self.sync_attr_intern_gauge();
        }
    }

    pub(super) fn process_flowspec_announce_chunk(
        &mut self,
        peer: PeerId,
        flowspec_announced: Vec<crate::route::FlowSpecRoute>,
    ) {
        let active_refresh = self
            .refresh_in_progress
            .get(&peer)
            .cloned()
            .unwrap_or_default();
        let mut fs_affected: HashSet<FlowSpecKey> = HashSet::new();
        let mut removed_stale_counts: HashMap<(Afi, Safi), usize> = HashMap::new();
        let replay = self.may_refresh_gr(peer);
        let mut refreshed = false;
        let mut replaced = 0usize;

        let (rib_len, flowspec_len) = {
            let rib = self
                .ribs
                .get_mut(&peer)
                .expect("peer rib must exist before chunk processing");

            for mut route in flowspec_announced {
                debug!(%peer, afi = ?route.afi, safi = ?route.family().1, rd = ?route.rd, rule = %route.rule, "flowspec announced");
                let stale_key = route.key();
                if replay
                    && rib
                        .get_flowspec(&stale_key)
                        .is_some_and(|old| old.gr_refreshed_by(&route))
                {
                    self.loc_rib.copy_flowspec_staleness(&route);
                    refreshed = true;
                } else {
                    fs_affected.insert(route.selection_key());
                }
                self.attr_intern.intern(&mut route.attributes);
                replaced += usize::from(rib.insert_flowspec(route));
                if active_refresh.contains(&stale_key.family())
                    && let Some(stale) = self.refresh_stale_flowspec.get_mut(&peer)
                    && stale.resent(stale_key.family(), &stale_key)
                {
                    *removed_stale_counts.entry(stale_key.family()).or_default() += 1;
                }
            }

            debug!(%peer, routes = rib.len(), "rib updated");
            (rib.unicast_lens(), rib.flowspec_lens())
        };

        let series = self.peer_series(peer);
        crate::manager::helpers::set_bound_rib_prefixes(
            &series,
            crate::manager::helpers::UNICAST_FAMILIES,
            rib_len,
        );
        crate::manager::helpers::set_bound_rib_prefixes(
            &series,
            crate::manager::helpers::FLOWSPEC_FAMILIES,
            flowspec_len,
        );
        for ((afi, safi), count) in removed_stale_counts {
            self.decrement_refresh_stale_count(peer, afi, safi, count);
        }
        self.update_peer_refresh_metrics(peer);
        if !fs_affected.is_empty() {
            self.recompute_and_distribute_flowspec(&fs_affected);
        } else if refreshed {
            self.advance_flowspec_table_pages();
        }
        if replaced != 0 || !fs_affected.is_empty() {
            self.defer_attr_gc(replaced);
            self.sync_attr_intern_gauge();
        }
    }

    pub(in crate::manager) fn handle_inject_flowspec(
        &mut self,
        route: crate::route::FlowSpecRoute,
        reply: tokio::sync::oneshot::Sender<Result<InjectOutcome, RibCommandError>>,
    ) {
        let result = self
            .inject_local_flowspec(route, None)
            .map(|(outcome, _)| outcome);
        let _ = reply.send(result);
    }

    pub(in crate::manager) fn handle_inject_leased_flowspec(
        &mut self,
        route: crate::route::FlowSpecRoute,
        owner: &str,
        lease_seconds: u32,
        reply: tokio::sync::oneshot::Sender<
            Result<(InjectOutcome, LeaseGeneration), RibCommandError>,
        >,
    ) {
        let result = self.inject_leased_flowspec(route, owner, lease_seconds, None);
        let _ = reply.send(result);
    }

    /// A guarded add (ADR-0144): a leased add under `owner`'s guarded name,
    /// fenced by a mutation window and an admission revision.
    pub(in crate::manager) fn handle_inject_guarded_flowspec(
        &mut self,
        route: crate::route::FlowSpecRoute,
        owner: &str,
        lease_seconds: u32,
        fence: GuardedFence,
        reply: tokio::sync::oneshot::Sender<
            Result<(InjectOutcome, LeaseGeneration), RibCommandError>,
        >,
    ) {
        // Local rules are keyed with path ID 0, which the ownership index and
        // the withdraw path assume; any other is refused before admission.
        if route.path_id != 0 {
            let _ = reply.send(Err(RibCommandError::internal(format!(
                "guarded FlowSpec add with path_id {}; local rules use 0",
                route.path_id
            ))));
            return;
        }
        let owner = crate::injection_lease::guarded_owner(owner);
        let result = self.inject_leased_flowspec(route, &owner, lease_seconds, Some(fence));
        let _ = reply.send(result);
    }

    fn inject_leased_flowspec(
        &mut self,
        route: crate::route::FlowSpecRoute,
        owner: &str,
        lease_seconds: u32,
        fence: Option<GuardedFence>,
    ) -> Result<(InjectOutcome, LeaseGeneration), RibCommandError> {
        self.inject_local_flowspec(route, Some((owner, lease_seconds, fence)))
            .map(|(outcome, generation)| {
                (
                    outcome,
                    generation.expect("a leased add returns its generation"),
                )
            })
    }

    /// Insert a local `FlowSpec` rule, unowned or under `lease`, guarded when
    /// the lease carries a fence; see `inject_local_route` for the ownership
    /// contract (ADR-0141) and ADR-0144 for the guarded one.
    fn inject_local_flowspec(
        &mut self,
        route: crate::route::FlowSpecRoute,
        lease: Option<(&str, u32, Option<GuardedFence>)>,
    ) -> Result<(InjectOutcome, Option<LeaseGeneration>), RibCommandError> {
        if let Some(rd) = route.rd
            && !matches!(route.afi, Afi::Ipv4 | Afi::Ipv6)
        {
            return Err(RibCommandError::internal(format!(
                "FlowSpec {:?}/{:?} RD 0x{:016x} requires IPv4 or IPv6",
                route.afi,
                Safi::FlowSpecVpn,
                u64::from_be_bytes(rd.octets())
            )));
        }
        let key = route.selection_key();
        let owned_key = InjectedKey::FlowSpec(key.clone());
        // Decide from the local Adj-RIB-In, not Loc-RIB: a received rule
        // that out-selects the local one leaves Loc-RIB unchanged even when
        // the local payload really was replaced. `received_at` is excluded,
        // matching the Loc-RIB change test, so an identical re-add distributes
        // nothing. Decided before admission, which a guarded add's revision
        // check needs.
        let outcome = match self
            .ribs
            .get(&LOCAL_PEER)
            .and_then(|rib| rib.get_flowspec(&route.key()))
        {
            None => InjectOutcome::Created,
            Some(old)
                if old.attributes == route.attributes
                    && old.origin_type == route.origin_type
                    && old.peer_router_id == route.peer_router_id
                    && old.is_stale == route.is_stale
                    && old.is_llgr_stale == route.is_llgr_stale =>
            {
                InjectOutcome::Unchanged
            }
            Some(_) => InjectOutcome::Replaced,
        };
        let present = outcome != InjectOutcome::Created;
        let (generation, started) = if let Some((owner, lease_seconds, fence)) = lease {
            let guarded = fence.map(|fence| GuardedAdmission {
                fence,
                same_payload: outcome == InjectOutcome::Unchanged,
            });
            let (tag, started) =
                self.admit_injected_lease(&owned_key, present, owner, lease_seconds, guarded)?;
            (
                Some(tag.generation),
                started.then_some((tag, lease_seconds)),
            )
        } else {
            self.check_injected_owner(&owned_key, "")?;
            (None, None)
        };
        // An identical re-add has already joined or extended the lease and
        // retagged the key; as for unicast, it returns before touching the
        // stored rule, because a recompute would change nothing.
        if outcome == InjectOutcome::Unchanged {
            debug!(afi = ?key.afi, safi = ?key.family().1, rd = ?key.rd, rule = %key.rule, ?outcome, "injected local FlowSpec route");
            if let Some((tag, lease_seconds)) = &started {
                crate::injection_lease::log_generation_started(tag, *lease_seconds);
            }
            return Ok((outcome, generation));
        }
        let rib = self
            .ribs
            .entry(LOCAL_PEER)
            .or_insert_with(|| AdjRibIn::new(LOCAL_PEER));
        rib.insert_flowspec(route);
        crate::manager::helpers::set_local_flowspec_prefixes(&self.metrics, rib);
        debug!(afi = ?key.afi, safi = ?key.family().1, rd = ?key.rd, rule = %key.rule, ?outcome, "injected local FlowSpec route");
        let mut fs_affected = HashSet::new();
        fs_affected.insert(key);
        self.recompute_and_distribute_flowspec(&fs_affected);
        // Logged once the add has committed and distributed.
        if let Some((tag, lease_seconds)) = &started {
            crate::injection_lease::log_generation_started(tag, *lease_seconds);
        }
        Ok((outcome, generation))
    }

    /// Withdraw a local `FlowSpec` rule and reply; returns whether a rule was
    /// removed.
    pub(in crate::manager) fn handle_withdraw_flowspec(
        &mut self,
        key: FlowSpecKey,
        allow_missing: bool,
        owner: &str,
        override_owner: bool,
        revision: Option<std::num::NonZeroU64>,
        reply: tokio::sync::oneshot::Sender<
            Result<crate::update::InjectedRemoval, RibCommandError>,
        >,
    ) -> bool {
        let owned_key = InjectedKey::FlowSpec(key.clone());
        let route_key = FlowSpecRouteKey {
            afi: key.afi,
            rd: key.rd,
            rule: key.rule.clone(),
            path_id: 0,
        };
        let present = self
            .ribs
            .get(&LOCAL_PEER)
            .is_some_and(|rib| rib.get_flowspec(&route_key).is_some());
        // A guarded delete (`revision` set) also needs the key's admission
        // revision to match, so a late delete cannot remove a newer admission
        // of the same key (ADR-0144 §3).
        if !override_owner
            && present
            && let Err(rejection) = self.check_injected_owner(&owned_key, owner).and_then(|()| {
                revision.map_or(Ok(()), |revision| {
                    self.check_injected_revision(&owned_key, revision)
                })
            })
        {
            let _ = reply.send(Err(rejection));
            return false;
        }
        if present {
            let rib = self
                .ribs
                .get_mut(&LOCAL_PEER)
                .expect("a present local rule has a local Adj-RIB-In");
            let removed = rib.withdraw_flowspec(&route_key);
            if removed {
                crate::manager::helpers::set_local_flowspec_prefixes(&self.metrics, rib);
                let tag = self.forget_injected(&owned_key);
                debug!(afi = ?key.afi, safi = ?key.family().1, rd = ?key.rd, rule = %key.rule, "withdrawn injected FlowSpec route");
                let mut fs_affected = HashSet::new();
                fs_affected.insert(key);
                self.recompute_and_distribute_flowspec(&fs_affected);
                self.recheck_helper_stale_flowspec(&fs_affected);
                let _ = reply.send(Ok(crate::update::InjectedRemoval { removed: true, tag }));
                return true;
            }
        }
        if allow_missing {
            let _ = reply.send(Ok(crate::update::InjectedRemoval {
                removed: false,
                tag: None,
            }));
        } else {
            let message = match key.rd {
                Some(rd) => format!(
                    "FlowSpec {:?}/{:?} RD 0x{:016x} rule {} not found",
                    key.afi,
                    key.family().1,
                    u64::from_be_bytes(rd.octets()),
                    key.rule
                ),
                None => format!("FlowSpec {:?} rule {} not found", key.afi, key.rule),
            };
            let _ = reply.send(Err(RibCommandError::not_found(message)));
        }
        false
    }

    /// Stage `FlowSpec` announces and withdrawals for a set of rules.
    ///
    /// Uses `loc_rib` as the current best-route source and diffs against the
    /// provided outbound view. Every permitted rule is announced again, also
    /// one the view already holds, which ROUTE-REFRESH responses rely on.
    /// Returns the `refused` keys of the rules that are no longer offered.
    #[expect(
        clippy::too_many_arguments,
        reason = "FlowSpec staging keeps the family-local export ladder together"
    )]
    pub(in crate::manager) fn stage_flowspec_rules_with_checkpoint(
        loc_rib: &LocRib,
        rib_out: &AdjRibOut,
        peer_is_rr_client: &HashMap<PeerId, bool>,
        keys: &HashSet<FlowSpecKey>,
        target_peer: PeerId,
        target_peer_asn: Option<u32>,
        target_peer_group: Option<&str>,
        target_is_ebgp: bool,
        interpret_rfc1997: Rfc1997Export,
        target_is_rr_client: bool,
        cluster_id: Option<Ipv4Addr>,
        sendable: Option<&Vec<(Afi, Safi)>>,
        llgr: Option<&Vec<(Afi, Safi)>>,
        export_pol: Option<&PolicyChain>,
        metrics: &BgpMetrics,
        policy_stats: &mut NeighborPolicyStats,
        target_peer_label: &str,
        fs_announce: &mut Vec<crate::route::FlowSpecRoute>,
        fs_withdraw: &mut Vec<FlowSpecKey>,
        memo: &mut super::ExportMemo,
        refused: Option<&HashSet<ExactExportKey>>,
        checkpoint: &mut impl FnMut(),
    ) -> Vec<ExactExportKey> {
        let offered_before = fs_announce.len();
        let needs_as_path_string = export_pol.is_some_and(PolicyChain::requires_as_path_string);
        for key in keys {
            #[cfg(test)]
            crate::manager::source_departure::inspect_receiver_row();
            checkpoint();
            let Some(best) = loc_rib.get_flowspec(key) else {
                #[cfg(test)]
                crate::manager::source_departure::count_flowspec_withdrawal(0, 1, 0);
                if rib_out.get_flowspec(key).is_some() {
                    #[cfg(test)]
                    crate::manager::source_departure::count_flowspec_withdrawal(1, 0, 0);
                    fs_withdraw.push(key.clone());
                }
                continue;
            };
            if Self::flowspec_pre_policy_stop(
                best,
                target_peer,
                peer_is_rr_client,
                target_is_ebgp,
                interpret_rfc1997,
                target_is_rr_client,
                cluster_id,
                sendable,
                llgr,
            )
            .is_some()
            {
                if rib_out.get_flowspec(key).is_some() {
                    fs_withdraw.push(key.clone());
                }
                continue;
            }
            let aspath_str = flowspec_as_path_string(best, needs_as_path_string);
            let ctx = flowspec_export_context(
                best,
                &aspath_str,
                target_peer,
                target_peer_asn,
                target_peer_group,
            );
            checkpoint();
            let (result, evaluation) =
                rustbgpd_policy::evaluate_chain_with_attribution(export_pol, &ctx);
            checkpoint();
            record_export_policy_eval(metrics, policy_stats, target_peer_label, &evaluation);
            if result.action == rustbgpd_policy::PolicyAction::Permit {
                let modified = flowspec_export_modified(best, &result, memo, checkpoint);
                if super::no_advertise_export_suppressed(&modified.attributes, interpret_rfc1997) {
                    if rib_out.get_flowspec(key).is_some() {
                        fs_withdraw.push(key.clone());
                    }
                    continue;
                }
                checkpoint();
                fs_announce.push(modified);
                checkpoint();
            } else if rib_out.get_flowspec(key).is_some() {
                fs_withdraw.push(key.clone());
            }
        }
        super::stale_refusals(
            refused.map(|refused| (refused, 0)),
            None,
            keys.iter().map(|key| {
                let key_at = move |_| ExactExportKey::FlowSpec(key.clone());
                (key.family(), key_at)
            }),
            |key| matches!(key, ExactExportKey::FlowSpec(key) if keys.contains(key)),
            (fs_announce[offered_before..].iter())
                .map(|route| ExactExportKey::FlowSpec(route.selection_key())),
            checkpoint,
        )
    }

    /// The live export ladder for the Loc-RIB rule `best` toward the
    /// registered `peer`, without counting policy metrics: the rule as
    /// export would announce it, or the gate that stops it.
    pub(in crate::manager) fn explain_flowspec_export(
        &self,
        peer: PeerId,
        best: &crate::route::FlowSpecRoute,
    ) -> Result<crate::route::FlowSpecRoute, FlowSpecExportStop> {
        let stop = |code, detail: String| FlowSpecExportStop {
            code,
            detail,
            deny_validation: Vec::new(),
        };
        let interpret_rfc1997 = self.rfc1997_export(peer);
        if let Some(code) = Self::flowspec_pre_policy_stop(
            best,
            peer,
            &self.peer_is_rr_client,
            self.peer_is_ebgp.get(&peer).copied().unwrap_or(true),
            interpret_rfc1997,
            self.peer_is_rr_client.get(&peer).copied().unwrap_or(false),
            self.cluster_id,
            self.peer_sendable_families.get(&peer),
            self.peer_advertised_llgr_families.get(&peer),
        ) {
            return Err(stop(code, format!("export gate {code} stops this rule")));
        }
        let export_pol = self.export_policy_for(peer);
        let aspath_str = flowspec_as_path_string(
            best,
            export_pol.is_some_and(PolicyChain::requires_as_path_string),
        );
        let ctx = flowspec_export_context(
            best,
            &aspath_str,
            peer,
            self.peer_asn.get(&peer).copied(),
            self.peer_group.get(&peer).map(String::as_str),
        );
        let super::ExportPolicyExplain {
            result,
            evaluation,
            label: policy_label,
            deny_validation,
            ..
        } = super::explain_export_evaluation(export_pol, &ctx, None);
        if result.action != rustbgpd_policy::PolicyAction::Permit {
            let (code, detail) = super::unicast::export_deny_attribution(
                evaluation.matched_policy.as_deref(),
                &policy_label,
            );
            return Err(FlowSpecExportStop {
                deny_validation: if code == "policy_denied" {
                    deny_validation
                } else {
                    Vec::new()
                },
                ..stop(code, detail)
            });
        }
        let modified =
            flowspec_export_modified(best, &result, &mut super::ExportMemo::default(), &mut || {});
        if super::no_advertise_export_suppressed(&modified.attributes, interpret_rfc1997) {
            return Err(stop(
                "no_advertise_policy_suppressed",
                "export policy added NO_ADVERTISE".to_string(),
            ));
        }
        Ok(modified)
    }

    /// The pre-policy export gate that stops the Loc-RIB rule `best` toward
    /// a peer, as its `ExplainAdvertisedRoute` stop code; `None` when the
    /// rule reaches export policy. Live staging and the export-disposition
    /// query both read this ladder.
    #[expect(
        clippy::too_many_arguments,
        reason = "the FlowSpec export ladder reads the target peer's session facts directly"
    )]
    pub(in crate::manager) fn flowspec_pre_policy_stop(
        best: &crate::route::FlowSpecRoute,
        target_peer: PeerId,
        peer_is_rr_client: &HashMap<PeerId, bool>,
        target_is_ebgp: bool,
        interpret_rfc1997: Rfc1997Export,
        target_is_rr_client: bool,
        cluster_id: Option<Ipv4Addr>,
        sendable: Option<&Vec<(Afi, Safi)>>,
        llgr: Option<&Vec<(Afi, Safi)>>,
    ) -> Option<&'static str> {
        if best.peer == target_peer {
            return Some("split_horizon");
        }
        let fs_family = best.family();
        if !sendable.is_some_and(|f| f.contains(&fs_family)) {
            return Some("family_not_sendable");
        }
        // RFC 1997: NO_ADVERTISE is a pre-policy export restriction.
        // A permit policy cannot remove it to make the rule eligible.
        if super::no_advertise_export_suppressed(&best.attributes, interpret_rfc1997) {
            return Some("no_advertise_suppressed");
        }
        // RFC 1997: source-route NO_EXPORT / NO_EXPORT_SUBCONFED is an eBGP
        // export restriction when this neighbor honors the well-known
        // communities. Evaluate before policy so a removal cannot bypass
        // it; policy-added communities remain deliverable.
        if super::no_export_export_suppressed(best.communities(), target_is_ebgp, interpret_rfc1997)
        {
            return Some("no_export_suppressed");
        }
        // RFC 9494 §4.3: LLGR-stale toward a non-LLGR eBGP peer is
        // suppressed. See `llgr_stale_export_suppressed`.
        if super::llgr_stale_export_suppressed(
            best.is_llgr_stale,
            best.communities(),
            fs_family,
            target_is_ebgp,
            llgr,
        ) {
            return Some("llgr_stale_suppressed");
        }
        // Reuse the existing iBGP split-horizon / RR check with the rule's
        // source and origin type.
        should_suppress_ibgp_inner(
            best.peer,
            best.origin_type,
            target_is_ebgp,
            target_is_rr_client,
            cluster_id,
            peer_is_rr_client,
        )
        .then_some("ibgp_split_horizon")
    }

    /// Recompute `FlowSpec` Loc-RIB best routes for affected rules and
    /// distribute changes to all outbound peers.
    pub(in crate::manager) fn recompute_and_distribute_flowspec(
        &mut self,
        affected: &HashSet<FlowSpecKey>,
    ) {
        self.with_selection_readiness(|manager| {
            manager.sync_flowspec_validation(affected);
            manager.recompute_validated_flowspec_inner(affected);
        });
    }

    pub(in crate::manager) fn recompute_validated_flowspec(
        &mut self,
        affected: &HashSet<FlowSpecKey>,
    ) {
        self.with_selection_readiness(|manager| {
            manager.recompute_validated_flowspec_inner(affected);
        });
    }

    fn recompute_validated_flowspec_inner(&mut self, affected: &HashSet<FlowSpecKey>) {
        let mut changed = self.select_validated_flowspec_keys(affected);
        if !changed.is_empty() {
            let peers: Vec<_> = self
                .outbound_peers
                .keys()
                .inspect(|_| self.replacement_checkpoint_at("selection_flowspec", false))
                .copied()
                .collect();
            self.distribute_flowspec_to_peers(&changed, &peers, false, false);
        }
        // A receiver joining during the hold may lack even an unchanged
        // winner. Release enrolled its cursor before selecting these keys.
        if self.selection_release_staging.is_some() {
            self.log_owed_flowspec_rows(affected);
        } else if !changed.is_empty() {
            self.log_owed_flowspec_rows(&changed);
        }
        super::super::retire_hash_set(&mut changed, &mut || {
            self.replacement_checkpoint_at("selection_flowspec", false);
        });
    }

    /// Select the departure's complete rule set before paging delivery.
    /// Validation inventories surviving candidates once for the whole set.
    pub(in crate::manager) fn select_flowspec_departure_keys(
        &mut self,
        affected: &HashSet<FlowSpecKey>,
    ) -> HashSet<FlowSpecKey> {
        self.with_selection_readiness(|manager| {
            manager.sync_flowspec_validation(affected);
            manager.select_validated_flowspec_keys(affected)
        })
    }

    /// The winner's current row at its source, if it is still eligible. A
    /// held family selects it again, so a source that sends its table again
    /// or restarts keeps its rule. Every receiver's export check reads this
    /// row: one that may no longer have it gets a withdrawal at once, and
    /// other changes wait for the release (`hold_learned_flowspec`).
    fn held_flowspec_winner<'a>(
        key: &FlowSpecKey,
        ribs: &'a HashMap<PeerId, AdjRibIn>,
        loc_rib: &LocRib,
        validation: &crate::manager::flowspec_validation::ValidationState,
    ) -> Option<&'a crate::route::FlowSpecRoute> {
        let winner = loc_rib.get_flowspec(key)?;
        ribs.get(&winner.peer)?
            .get_flowspec(&winner.key())
            .filter(|row| validation.eligible(row, loc_rib))
    }

    /// Drop staged learned rules of a held family: they wait for the
    /// release, which sends each receiver what it lacks. Withdrawals stay.
    pub(super) fn hold_learned_flowspec(
        selection_deferral: Option<&crate::manager::selection_deferral::SelectionDeferral>,
        rib_out: &AdjRibOut,
        fs_announce: &mut Vec<crate::route::FlowSpecRoute>,
        fs_withdraw: &mut Vec<FlowSpecKey>,
        checkpoint: &mut impl FnMut(),
    ) {
        let Some(selection) = selection_deferral else {
            return;
        };
        fs_announce.retain(|route| {
            checkpoint();
            if route.peer == LOCAL_PEER || !selection.selection_deferred(route.family()) {
                return true;
            }
            // A held learned rule cannot replace the injected rule this
            // peer still has: withdraw that one now.
            let key = route.selection_key();
            if rib_out
                .get_flowspec(&key)
                .is_some_and(|old| old.peer == LOCAL_PEER)
            {
                fs_withdraw.push(key);
            }
            false
        });
    }

    fn select_validated_flowspec_keys(
        &mut self,
        affected: &HashSet<FlowSpecKey>,
    ) -> HashSet<FlowSpecKey> {
        use crate::route::FlowSpecRoute;

        let readiness = self.replacement_readiness.clone();
        let checkpoint = || {
            super::super::replacement_readiness_checkpoint_at(
                &readiness,
                "selection_flowspec",
                false,
            );
        };
        checkpoint();
        if !affected.is_empty() {
            self.advance_flowspec_table_pages();
        }
        self.record_deferred_flowspec(affected);
        if affected.is_empty() {
            return HashSet::new();
        }

        // Changed keys are a subset of the selected inputs: an owner
        // reserves them so inserts never rehash between checkpoints.
        let mut changed_keys: HashSet<FlowSpecKey> =
            HashSet::with_capacity(if readiness.is_some() {
                affected.len()
            } else {
                0
            });
        #[cfg(test)]
        let reserved = changed_keys.capacity();
        let mut flowspec_ribs = None;

        for key in affected {
            checkpoint();
            // ADR-0141 amendment (2026-10-26): while RFC 4724 deferral holds
            // the family, only API-injected rules are candidates. They do not
            // depend on routes peers are re-sending, so they are selected and
            // exported at once; received rules wait for the release sweep,
            // which reselects every key from the full candidate set. The
            // local rule is looked up directly (injection always uses path
            // id 0, and local rules are always eligible), so replaying a
            // received table during deferral costs O(1) per key, not a scan.
            // A received rule selected before the hold stays selected until
            // its source drops it.
            let held = self.selection_deferred(key.family());
            let candidates: Vec<&FlowSpecRoute> = if held {
                let local = FlowSpecRouteKey {
                    afi: key.afi,
                    rd: key.rd,
                    rule: key.rule.clone(),
                    path_id: 0,
                };
                self.ribs
                    .get(&LOCAL_PEER)
                    .and_then(|rib| rib.get_flowspec(&local))
                    .or_else(|| {
                        Self::held_flowspec_winner(
                            key,
                            &self.ribs,
                            &self.loc_rib,
                            &self.flowspec_validation,
                        )
                    })
                    .into_iter()
                    .collect()
            } else {
                self.flowspec_validation.selection_candidates(
                    key,
                    &self.ribs,
                    &mut flowspec_ribs,
                    &self.loc_rib,
                    &checkpoint,
                )
            };
            let did_change = self
                .loc_rib
                .recompute_flowspec(key.clone(), candidates.into_iter());
            if did_change {
                self.selection_readiness_checkpoint();
                changed_keys.insert(key.clone());
            }
        }

        #[cfg(feature = "bench-internals")]
        if let Some(probe) = &self.departure_probe {
            probe.selection_finished(true);
        }
        #[cfg(test)]
        crate::orr::rebuild_growth::record_owned_set(
            "changed_keys_flowspec",
            readiness.is_some(),
            reserved,
            &changed_keys,
        );
        if changed_keys.is_empty() {
            return changed_keys;
        }

        self.recheck_helper_stale_flowspec(&changed_keys);
        let lens = self.loc_rib.family_lens();
        crate::manager::helpers::set_loc_rib_prefixes(
            &self.metrics,
            crate::manager::helpers::FLOWSPEC_FAMILIES,
            lens.flowspec,
        );
        crate::manager::helpers::set_loc_rib_prefixes(
            &self.metrics,
            crate::manager::helpers::VPN_FLOWSPEC_FAMILIES,
            lens.flowspec_vpn,
        );

        changed_keys
    }

    /// Deliver only this departure page, using current best and admitted
    /// routes and the same per-receiver credit and recovery as live changes.
    /// Returns how many of `peers` it served within its time budget.
    pub(in crate::manager) fn distribute_flowspec_departure_page(
        &mut self,
        changed_keys: &HashSet<FlowSpecKey>,
        peers: &[PeerId],
        last_members: bool,
    ) -> usize {
        // A bounded page: it takes the readiness lane but keeps its worker.
        self.limit_quiet_run();
        self.with_readiness_owner(std::time::Duration::ZERO, true, |manager| {
            let withdrawals_only = manager.loc_rib.flowspec_len() == 0;
            let visited =
                manager.distribute_flowspec_to_peers(changed_keys, peers, withdrawals_only, true);
            // The departure owns the actor until every member page has
            // run. Publish the keys once, after the last possible refusal.
            if last_members && visited == peers.len() {
                manager.log_owed_flowspec_rows(changed_keys);
            }
            visited
        })
    }

    /// Stage the same selected rules as a dirty resync. The cohort shares
    /// the current keys; each member alone knows its old-only withdrawals.
    pub(super) fn reload_flowspec_batch(
        &mut self,
        peer: PeerId,
        selected: &HashSet<FlowSpecKey>,
        memo: &mut super::ExportMemo,
    ) -> Option<OutboundCommitBatch<'static>> {
        let readiness = self.replacement_readiness.clone();
        let mut checkpoint = || super::super::replacement_readiness_checkpoint(&readiness, false);
        let mut batch = self.stage_flowspec_batch(peer, selected, memo, &mut checkpoint);
        for row in self.adj_ribs_out[&peer].iter_flowspec() {
            checkpoint();
            let key = row.selection_key();
            if !selected.contains(&key) {
                batch.flowspec_withdraw.push(key);
            }
        }
        (!batch.flowspec_announce.is_empty() || !batch.flowspec_withdraw.is_empty())
            .then_some(batch)
    }

    fn stage_flowspec_batch(
        &mut self,
        peer: PeerId,
        keys: &HashSet<FlowSpecKey>,
        memo: &mut super::ExportMemo,
        checkpoint: &mut impl FnMut(),
    ) -> OutboundCommitBatch<'static> {
        let policy = self.export_policy_for(peer).map(PolicyChain::share);
        let interpret_rfc1997 = self.rfc1997_export(peer);
        let rib_out = self
            .adj_ribs_out
            .entry(peer)
            .or_insert_with(|| AdjRibOut::with_hint(peer, self.loc_rib.len()));
        let mut tally = NeighborPolicyStats::default();
        let mut batch = OutboundCommitBatch::default();
        let stale = Self::stage_flowspec_rules_with_checkpoint(
            &self.loc_rib,
            rib_out,
            &self.peer_is_rr_client,
            keys,
            peer,
            self.peer_asn.get(&peer).copied(),
            self.peer_group.get(&peer).map(String::as_str),
            self.peer_is_ebgp.get(&peer).copied().unwrap_or(true),
            interpret_rfc1997,
            self.peer_is_rr_client.get(&peer).copied().unwrap_or(false),
            self.cluster_id,
            self.peer_sendable_families.get(&peer),
            self.peer_advertised_llgr_families.get(&peer),
            policy.as_ref(),
            &self.metrics,
            &mut tally,
            &peer.label(),
            &mut batch.flowspec_announce,
            &mut batch.flowspec_withdraw,
            memo,
            self.peer_unexportable.get(&peer),
            checkpoint,
        );
        Self::hold_learned_flowspec(
            self.selection_deferral.as_ref(),
            rib_out,
            &mut batch.flowspec_announce,
            &mut batch.flowspec_withdraw,
            checkpoint,
        );
        crate::manager::add_export_tally(&mut self.export_policy_counters, peer, tally);
        self.clear_exact_export_rejections(peer, stale);
        batch
    }

    #[expect(
        clippy::too_many_lines,
        reason = "FlowSpec family gating, checkpointed staging, and commit share the same receiver pass"
    )]
    /// `departure` marks a paced source-departure page, which counts a
    /// member it hands to the dirty resync and may stop before the last peer.
    /// Returns the number of peers served.
    pub(in crate::manager) fn distribute_flowspec_to_peers(
        &mut self,
        changed_keys: &HashSet<FlowSpecKey>,
        peers: &[PeerId],
        withdrawals_only: bool,
        departure: bool,
    ) -> usize {
        let started = super::super::source_departure::quiet_clock();
        let readiness = self.replacement_readiness.clone();
        let mut checkpoint = || {
            super::super::replacement_readiness_checkpoint_at(
                &readiness,
                "selection_flowspec",
                false,
            );
        };
        // The FlowSpec families this pass carries, read once: a receiver's
        // gate below then costs the same however many rules changed.
        let mut changed_families: Vec<(Afi, Safi)> = Vec::new();
        for key in changed_keys {
            checkpoint();
            let family = key.family();
            if !changed_families.contains(&family) {
                changed_families.push(family);
            }
        }
        let carried: Vec<_> = crate::manager::outbound_owing::OwedFamily::ALL
            .into_iter()
            .filter(|owed| owed.is_flowspec() && changed_families.contains(&owed.afi_safis()[0]))
            .collect();

        // Shares each modified attribute set across the rules and peers
        // of this pass, as unicast and EVPN export do.
        let mut export_memo = super::ExportMemo::default();
        let mut visited = 0;
        for &peer in peers {
            if departure
                && visited > 0
                && super::super::source_departure::delivery_unit_spent(started)
            {
                break;
            }
            visited += 1;
            checkpoint();
            if self.outbound_channel_gone(peer) {
                self.drop_gone_dirty_peer(peer);
                continue;
            }
            let sendable = self.peer_sendable_families.get(&peer);
            // Only a change in a FlowSpec family the peer negotiated can
            // reach it.
            let carried_to_peer: Vec<_> = carried
                .iter()
                .copied()
                .filter(|owed| {
                    sendable.is_some_and(|families| families.contains(&owed.afi_safis()[0]))
                })
                .collect();
            if carried_to_peer.is_empty() {
                continue;
            }

            let whole_pass = self.owing_whole_pass(peer, &carried_to_peer);
            match whole_pass {
                crate::manager::outbound_owing::WholePass::Preflight => {
                    if self.outbound_preflight_refused(peer) {
                        continue;
                    }
                }
                crate::manager::outbound_owing::WholePass::Stage => {}
                crate::manager::outbound_owing::WholePass::Skip => continue,
            }
            self.note_outbound_staging(peer);
            let page;
            let batch = if withdrawals_only
                && self.owing_peer_in_scope(peer)
                && self.owing(peer).is_none()
                && !self.outbound_operation_live(peer)
                && !self.peer_unexportable.contains_key(&peer)
            {
                let Some(rib_out) = self.adj_ribs_out.get(&peer) else {
                    continue;
                };
                let mut rest = changed_keys.iter();
                let Some(first) = rest.find(|key| {
                    checkpoint();
                    #[cfg(test)]
                    {
                        crate::manager::source_departure::inspect_receiver_row();
                        crate::manager::source_departure::count_flowspec_withdrawal(0, 1, 0);
                    }
                    rib_out.get_flowspec(key).is_some()
                }) else {
                    continue;
                };
                page = DepartureWithdrawals { first, rest };
                OutboundCommitBatch {
                    departure_withdrawals: Some(&page),
                    ..OutboundCommitBatch::default()
                }
            } else {
                let batch = self.stage_flowspec_batch(
                    peer,
                    changed_keys,
                    &mut export_memo,
                    &mut checkpoint,
                );
                if batch.flowspec_announce.is_empty() && batch.flowspec_withdraw.is_empty() {
                    continue;
                }
                batch
            };

            // A refusal can mark the member dirty before it returns, so read
            // the handover state first.
            let handed_over = departure
                && (self.dirty_peers.contains(&peer) || self.force_outbound_peers.contains(&peer));
            if let Err(failure) = self.try_send_and_commit_outbound_update(peer, batch) {
                let bounded = whole_pass == crate::manager::outbound_owing::WholePass::Stage;
                if self.owing_send_failed(peer, bounded, failure) {
                    warn!(%peer, "outbound channel full — FlowSpec update deferred");
                }
                // A bounded credit refusal already counted as owed rows.
                if departure
                    && !handed_over
                    && !crate::manager::outbound_owing::owes_refused_rows(bounded, failure)
                    && self.dirty_peers.contains(&peer)
                {
                    self.note_paced_fallback(
                        super::super::initial_member_replay::PacedJob::SourceDeparture,
                        failure.paced_fallback_cause(),
                        peer,
                    );
                }
            }
        }
        export_memo.retire_with(&mut checkpoint);
        visited
    }
}

/// `best`'s `AS_PATH` as a policy regex subject, or empty when the chain
/// never reads one.
pub(in crate::manager) fn flowspec_as_path_string(
    best: &crate::route::FlowSpecRoute,
    needed: bool,
) -> String {
    if needed {
        best.as_path()
            .map_or_else(String::new, rustbgpd_wire::AsPath::to_aspath_string)
    } else {
        String::new()
    }
}

/// The export-policy context of the Loc-RIB rule `best` toward
/// `target_peer`. A rule without a destination-prefix component has no
/// prefix: fabricating `0.0.0.0/0` would spuriously match prefix-based
/// policy terms (same class as the BGP-LS fix).
pub(in crate::manager) fn flowspec_export_context<'a>(
    best: &'a crate::route::FlowSpecRoute,
    as_path_str: &'a str,
    target_peer: PeerId,
    target_peer_asn: Option<u32>,
    target_peer_group: Option<&'a str>,
) -> RouteContext<'a> {
    let (afi, safi) = best.family();
    RouteContext {
        prefix: best.rule.destination_prefix(),
        next_hop: None,
        extended_communities: best.extended_communities(),
        communities: best.communities(),
        large_communities: best.large_communities(),
        as_path_str,
        as_path: best.as_path(),
        as_path_len: best.as_path().map_or(0, rustbgpd_wire::AsPath::len),
        origin_asn: best.as_path().and_then(rustbgpd_wire::AsPath::origin_asn),
        validation_state: rustbgpd_wire::RpkiValidation::NotFound,
        aspa_state: rustbgpd_wire::AspaValidation::Unknown,
        peer_address: Some(target_peer.addr()),
        peer_asn: target_peer_asn,
        peer_group: target_peer_group,
        route_type: Some(route_type(best.origin_type)),
        family: RouteFamily::from_afi_safi(afi, safi),
        evpn_route_type: None,
        local_pref: best.local_pref_attr(),
        med: best.med_attr(),
    }
}

/// `best` as export policy's permit `result` modifies it for one peer.
/// Rules that share a source attribute set and receive equal modifications
/// share one modified set for the life of `memo`.
pub(in crate::manager) fn flowspec_export_modified(
    best: &crate::route::FlowSpecRoute,
    result: &rustbgpd_policy::PolicyResult,
    memo: &mut super::ExportMemo,
    checkpoint: &mut impl FnMut(),
) -> crate::route::FlowSpecRoute {
    let mut modified = best.clone();
    modified.is_llgr_stale |= best.attributes.summary().llgr_stale;
    if !result.modifications.is_empty() {
        let mut modifications = result.modifications.clone();
        // RFC 8955/8956 FlowSpec MP_REACH carries NH-Len 0. The shared
        // helper's IPv4 next-hop support would otherwise insert a legacy
        // NEXT_HOP path attribute.
        modifications.set_next_hop = None;
        if !modifications.is_empty() {
            checkpoint();
            let (attributes, next_hop) = memo.apply_attrs(&best.attributes, &modifications);
            modified.attributes = attributes;
            checkpoint();
            debug_assert!(next_hop.is_none());
        }
    }
    modified
}

/// The export gate that stops a `FlowSpec` rule toward one peer.
#[derive(Debug)]
pub(in crate::manager) struct FlowSpecExportStop {
    /// Stop code in the `ExplainAdvertisedRoute` gate vocabulary.
    pub(in crate::manager) code: &'static str,
    /// Human-readable detail.
    pub(in crate::manager) detail: String,
    /// The deciding statement's validation codes for a `policy_denied` stop.
    pub(in crate::manager) deny_validation: Vec<String>,
}
