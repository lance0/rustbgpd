use super::export_memo::TypedExport;
use super::{
    AdjRibOut, Afi, BgpMetrics, HashMap, HashSet, Ipv4Addr, LocRib, NeighborPolicyStats,
    OutboundCommitBatch, PolicyChain, RibManager, RouteContext, Safi, bgpls_route_family,
    bgpls_routes_equal, record_export_policy_eval, route_type, should_suppress_ibgp_inner, warn,
};
use crate::PeerId;
use crate::update::{ExactExportKey, Rfc1997Export};

impl RibManager {
    /// Stage BGP-LS announces and withdrawals for a set of affected opaque keys.
    ///
    /// BGP-LS remains opaque to the RIB: selection and reflection use the
    /// BGP attributes and the route key, not semantic TLV parsing. Policy gets
    /// the same placeholder-prefix treatment as non-Type-5 EVPN; operators can
    /// match communities, large communities, `AS_PATH`, peer, and route type, but
    /// BGP-LS-specific predicates are intentionally deferred.
    #[expect(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        reason = "BGP-LS staging mirrors EVPN distribution context for RR/export parity"
    )]
    pub(in crate::manager) fn stage_bgpls_routes_with_checkpoint(
        loc_rib: &LocRib,
        rib_out: &AdjRibOut,
        peer_is_rr_client: &HashMap<PeerId, bool>,
        keys: &HashSet<crate::route::BgpLsRouteKey>,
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
        bgpls_announce: &mut Vec<crate::route::BgpLsRibRoute>,
        bgpls_withdraw: &mut Vec<crate::route::BgpLsRouteKey>,
        force: bool,
        partition: &mut super::ExportIntern,
        refused: Option<&HashSet<ExactExportKey>>,
        checkpoint: &mut impl FnMut(),
    ) -> Vec<ExactExportKey> {
        let offered_before = bgpls_announce.len();
        let mut export = None;
        let mut partition = Some(partition);
        let needs_as_path_string = export_pol.is_some_and(PolicyChain::requires_as_path_string);
        for key in keys {
            checkpoint();
            let family = key.family.to_afi_safi();
            if !sendable.is_some_and(|f| f.contains(&family)) {
                if rib_out.get_bgpls(key).is_some() {
                    bgpls_withdraw.push(key.clone());
                }
                continue;
            }

            let Some(best) = loc_rib.get_bgpls(key) else {
                if rib_out.get_bgpls(key).is_some() {
                    bgpls_withdraw.push(key.clone());
                }
                continue;
            };

            // RFC 1997: NO_ADVERTISE is a pre-policy export restriction.
            // Policy cannot remove it to make the source route exportable.
            if super::no_advertise_export_suppressed(&best.attributes, interpret_rfc1997) {
                if rib_out.get_bgpls(key).is_some() {
                    bgpls_withdraw.push(key.clone());
                }
                continue;
            }

            // RFC 1997: NO_EXPORT/NO_EXPORT_SUBCONFED source-route
            // suppression toward an eBGP target in honor mode (see
            // `no_export_export_suppressed`; pre-policy only).
            if super::no_export_export_suppressed(
                best.communities(),
                target_is_ebgp,
                interpret_rfc1997,
            ) {
                if rib_out.get_bgpls(key).is_some() {
                    bgpls_withdraw.push(key.clone());
                }
                continue;
            }

            // RFC 9494 §4.3: LLGR-stale toward a non-LLGR eBGP peer is
            // suppressed. See `llgr_stale_export_suppressed`.
            if super::llgr_stale_export_suppressed(
                best.is_llgr_stale,
                best.communities(),
                family,
                target_is_ebgp,
                llgr,
            ) {
                if rib_out.get_bgpls(key).is_some() {
                    bgpls_withdraw.push(key.clone());
                }
                continue;
            }

            if best.peer == target_peer {
                if rib_out.get_bgpls(key).is_some() {
                    bgpls_withdraw.push(key.clone());
                }
                continue;
            }
            if should_suppress_ibgp_inner(
                best.peer,
                best.origin_type,
                target_is_ebgp,
                target_is_rr_client,
                cluster_id,
                peer_is_rr_client,
            ) {
                if rib_out.get_bgpls(key).is_some() {
                    bgpls_withdraw.push(key.clone());
                }
                continue;
            }

            let aspath_str = if needs_as_path_string {
                best.as_path()
                    .map_or_else(String::new, rustbgpd_wire::AsPath::to_aspath_string)
            } else {
                String::new()
            };
            let aspath_len = best.as_path().map_or(0, rustbgpd_wire::AsPath::len);
            let origin_asn = best.as_path().and_then(rustbgpd_wire::AsPath::origin_asn);
            let ctx = RouteContext {
                prefix: None,
                next_hop: Some(best.next_hop),
                extended_communities: best.extended_communities(),
                communities: best.communities(),
                large_communities: best.large_communities(),
                as_path_str: &aspath_str,
                as_path: best.as_path(),
                as_path_len: aspath_len,
                origin_asn,
                validation_state: rustbgpd_wire::RpkiValidation::NotFound,
                aspa_state: rustbgpd_wire::AspaValidation::Unknown,
                peer_address: Some(target_peer.addr()),
                peer_asn: target_peer_asn,
                peer_group: target_peer_group,
                route_type: Some(route_type(best.origin_type)),
                family: Some(bgpls_route_family(key.family)),
                evpn_route_type: None,
                local_pref: best.local_pref_attr(),
                med: best.med_attr(),
            };
            checkpoint();
            let (result, evaluation) =
                rustbgpd_policy::evaluate_chain_with_attribution(export_pol, &ctx);
            checkpoint();
            record_export_policy_eval(metrics, policy_stats, target_peer_label, &evaluation);
            if result.action != rustbgpd_policy::PolicyAction::Permit {
                if rib_out.get_bgpls(key).is_some() {
                    bgpls_withdraw.push(key.clone());
                }
                continue;
            }

            let mut modified = best.clone();
            modified.is_llgr_stale |= best.attributes.summary().llgr_stale();
            if !result.modifications.is_empty() {
                checkpoint();
                let nh = export
                    .get_or_insert_with(|| TypedExport::new(partition.take(), keys.len()))
                    .apply(&mut modified.attributes, &result.modifications, checkpoint);
                checkpoint();
                debug_assert!(
                    !matches!(nh, Some(rustbgpd_policy::NextHopAction::Self_)),
                    "next-hop self reached a BGP-LS export"
                );
                if let Some(rustbgpd_policy::NextHopAction::Specific(addr)) = nh {
                    modified.next_hop = addr;
                }
            }
            modified.path_id = 0;

            // Export policy may scope an otherwise eligible route by adding
            // NO_ADVERTISE. Stop it before the Adj-RIB-Out commit.
            if super::no_advertise_export_suppressed(&modified.attributes, interpret_rfc1997) {
                if rib_out.get_bgpls(key).is_some() {
                    bgpls_withdraw.push(key.clone());
                }
                continue;
            }

            if !force
                && rib_out
                    .get_bgpls(key)
                    .is_some_and(|existing| bgpls_routes_equal(existing, &modified, target_is_ebgp))
            {
                continue;
            }
            checkpoint();
            bgpls_announce.push(modified);
            checkpoint();
        }
        if let Some(export) = export {
            export.retire(checkpoint);
        }
        super::stale_refusals(
            refused.map(|refused| (refused, 0)),
            None,
            keys.iter().map(|key| {
                let key_at = move |_| ExactExportKey::BgpLs(key.clone());
                (key.family.to_afi_safi(), key_at)
            }),
            |key| matches!(key, ExactExportKey::BgpLs(key) if keys.contains(key)),
            bgpls_announce[offered_before..]
                .iter()
                .map(|route| ExactExportKey::BgpLs(route.key())),
            checkpoint,
        )
    }

    /// Recompute Loc-RIB best path and distribute changes for BGP-LS routes.
    ///
    /// BGP-LS remains opaque: the selected route is reflected as received with
    /// ordinary BGP attribute handling, and no LSDB/TLV semantics are parsed.
    #[expect(
        clippy::too_many_lines,
        reason = "family selection, checkpointed staging, and commit retain their shared mutation order"
    )]
    pub(in crate::manager) fn recompute_and_distribute_bgpls(
        &mut self,
        affected: &HashSet<crate::route::BgpLsRouteKey>,
    ) {
        let readiness = self.replacement_readiness.clone();
        let mut checkpoint = || {
            super::super::replacement_readiness_checkpoint_at(&readiness, "selection_bgpls", false);
        };
        checkpoint();
        if !affected.is_empty() {
            self.advance_table_pages_except_flowspec();
        }
        self.record_deferred_bgpls(affected);
        // A filtered subset of `affected`, reserved under an owner.
        let input = affected;
        let mut affected: HashSet<crate::route::BgpLsRouteKey> =
            HashSet::with_capacity(if readiness.is_some() { input.len() } else { 0 });
        #[cfg(test)]
        let reserved_input = affected.capacity();
        affected.extend(
            input
                .iter()
                .inspect(|_| checkpoint())
                .filter(|key| !self.selection_deferred(key.family.to_afi_safi()))
                .cloned(),
        );
        #[cfg(test)]
        crate::orr::rebuild_growth::record_owned_set(
            "selected_bgpls",
            readiness.is_some(),
            reserved_input,
            &affected,
        );
        if affected.is_empty() {
            return;
        }

        // Changed keys are a subset of the selected inputs: an owner
        // reserves them so inserts never rehash between checkpoints.
        let mut changed_keys: HashSet<crate::route::BgpLsRouteKey> =
            HashSet::with_capacity(if readiness.is_some() {
                affected.len()
            } else {
                0
            });
        #[cfg(test)]
        let reserved = changed_keys.capacity();
        for key in &affected {
            checkpoint();
            let candidates = self
                .ribs
                .values()
                .inspect(|_| checkpoint())
                .filter_map(|rib| rib.get_bgpls(key));
            if self.loc_rib.recompute_bgpls(key.clone(), candidates) {
                self.selection_readiness_checkpoint();
                changed_keys.insert(key.clone());
            }
        }

        #[cfg(test)]
        crate::orr::rebuild_growth::record_owned_set(
            "changed_keys_bgpls",
            readiness.is_some(),
            reserved,
            &changed_keys,
        );
        // A receiver that joined during selection deferral may lack even
        // unchanged winners. Release enrolled its cursor before selection.
        let release = self.selection_release_staging.is_some();
        if changed_keys.is_empty() {
            if release {
                self.log_owed_bgpls_rows(&affected);
            }
            super::super::retire_hash_set(&mut affected, &mut checkpoint);
            return;
        }

        crate::manager::helpers::set_loc_rib_prefixes(
            &self.metrics,
            crate::manager::helpers::LINKSTATE_FAMILIES,
            self.loc_rib.family_lens().bgpls,
        );

        let peers: Vec<PeerId> = self
            .outbound_peers
            .keys()
            .inspect(|_| checkpoint())
            .copied()
            .collect();
        for peer in peers {
            checkpoint();
            if self.outbound_channel_gone(peer) {
                self.drop_gone_dirty_peer(peer);
                continue;
            }
            let sendable = self.peer_sendable_families.get(&peer).cloned();
            let llgr = self.peer_advertised_llgr_families.get(&peer).cloned();
            if !changed_keys.iter().any(|key| {
                checkpoint();
                sendable
                    .as_ref()
                    .is_some_and(|families| families.contains(&key.family.to_afi_safi()))
            }) {
                continue;
            }

            let whole_pass = self.owing_whole_pass(
                peer,
                &[(Afi::BgpLs, Safi::BgpLs), (Afi::BgpLs, Safi::BgpLsVpn)]
                    .into_iter()
                    .filter(|family| {
                        sendable
                            .as_ref()
                            .is_some_and(|families| families.contains(family))
                            && changed_keys.iter().any(|key| {
                                checkpoint();
                                key.family.to_afi_safi() == *family
                            })
                    })
                    .filter_map(crate::manager::outbound_owing::OwedFamily::of)
                    .collect::<Vec<_>>(),
            );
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
            let target_is_ebgp = self.peer_is_ebgp.get(&peer).copied().unwrap_or(true);
            let interpret_rfc1997 = self.rfc1997_export(peer);
            let target_is_rr_client = self.peer_is_rr_client.get(&peer).copied().unwrap_or(false);
            let target_peer_asn = self.peer_asn.get(&peer).copied();
            let target_peer_group = self.peer_group.get(&peer).map(String::as_str);
            let export_pol = self
                .export_policy_for(peer)
                .map(rustbgpd_policy::PolicyChain::share);
            let target_peer_label = peer.label();
            let metrics = self.metrics.clone();

            let loc_rib_len = self.loc_rib.len();
            let rib_out = self
                .adj_ribs_out
                .entry(peer)
                .or_insert_with(|| crate::adj_rib_out::AdjRibOut::with_hint(peer, loc_rib_len));
            let mut export_tally = crate::update::NeighborPolicyStats::default();
            let policy_stats = &mut export_tally;

            let mut bgpls_announce = Vec::new();
            let mut bgpls_withdraw = Vec::new();
            let stale = Self::stage_bgpls_routes_with_checkpoint(
                &self.loc_rib,
                rib_out,
                &self.peer_is_rr_client,
                &changed_keys,
                peer,
                target_peer_asn,
                target_peer_group,
                target_is_ebgp,
                interpret_rfc1997,
                target_is_rr_client,
                self.cluster_id,
                sendable.as_ref(),
                llgr.as_ref(),
                export_pol.as_ref(),
                &metrics,
                policy_stats,
                &target_peer_label,
                &mut bgpls_announce,
                &mut bgpls_withdraw,
                false,
                &mut self.export_intern,
                self.peer_unexportable.get(&peer),
                &mut checkpoint,
            );
            crate::manager::add_export_tally(&mut self.export_policy_counters, peer, export_tally);

            if (!bgpls_announce.is_empty() || !bgpls_withdraw.is_empty())
                && let Err(failure) = self.try_send_and_commit_outbound_update(
                    peer,
                    OutboundCommitBatch {
                        bgpls_announce,
                        bgpls_withdraw,
                        ..OutboundCommitBatch::default()
                    },
                )
            {
                if self.owing_send_failed(
                    peer,
                    whole_pass == crate::manager::outbound_owing::WholePass::Stage,
                    failure,
                ) {
                    warn!(%peer, "outbound channel full — BGP-LS update deferred");
                }
            } else {
                self.clear_exact_export_rejections(peer, stale);
            }
        }
        self.log_owed_bgpls_rows(if release { &affected } else { &changed_keys });
        super::super::retire_hash_set(&mut changed_keys, &mut checkpoint);
        super::super::retire_hash_set(&mut affected, &mut checkpoint);
    }
}
