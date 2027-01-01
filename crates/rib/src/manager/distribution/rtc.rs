use super::export_memo::TypedExport;
use super::{
    AdjRibOut, Afi, BgpMetrics, HashMap, HashSet, Ipv4Addr, LocRib, NeighborPolicyStats,
    OutboundCommitBatch, PolicyChain, RibManager, RouteContext, RouteFamily, Safi, gauge_val,
    record_export_policy_eval, route_type, rtc_routes_equal, should_suppress_ibgp_inner, warn,
};
use crate::PeerId;
use crate::update::{ExactExportKey, Rfc1997Export};

impl RibManager {
    /// Resolve the RFC 4684 outbound filter for `peer`, shared by VPN and
    /// EVPN (RFC 7432 §7.10) export: `Some` iff the
    /// peer negotiated `(IPv4, RtConstrain)`; a somehow-absent membership
    /// entry resolves to the strict empty filter (advertise nothing) rather
    /// than fail-open. Borrows the stored membership so read-only paths can
    /// filter without copying its lookup tables.
    pub(in crate::manager) fn rtc_export_filter_ref(
        &self,
        peer: PeerId,
        sendable: Option<&Vec<(Afi, Safi)>>,
    ) -> Option<&crate::manager::RtcMembership> {
        if sendable.is_some_and(|f| f.contains(&crate::route::RtcRibRouteKey::afi_safi())) {
            Some(
                self.peer_rt_membership
                    .get(&peer)
                    .unwrap_or_else(|| crate::manager::RtcMembership::empty()),
            )
        } else {
            None
        }
    }

    /// Owned handle form for callers that hold a `&mut` borrow through
    /// staging; cloning shares the immutable lookup tables.
    pub(in crate::manager) fn rtc_export_filter(
        &self,
        peer: PeerId,
        sendable: Option<&Vec<(Afi, Safi)>>,
    ) -> Option<crate::manager::RtcMembership> {
        self.rtc_export_filter_ref(peer, sendable).cloned()
    }

    /// Stage RT-Constrain announces and withdrawals for a set of affected
    /// keys. Mirrors [`Self::stage_vpn_routes`] minus labels; like BGP-LS,
    /// the export-policy context carries no prefix (`prefix: None`) — an RT
    /// membership NLRI has no IP prefix to match on.
    #[expect(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        reason = "RTC staging mirrors VPN/BGP-LS distribution context for RR/export parity"
    )]
    pub(in crate::manager) fn stage_rtc_routes_with_checkpoint(
        loc_rib: &LocRib,
        rib_out: &AdjRibOut,
        peer_is_rr_client: &HashMap<PeerId, bool>,
        keys: &HashSet<crate::route::RtcRibRouteKey>,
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
        rtc_announce: &mut Vec<crate::route::RtcRibRoute>,
        rtc_withdraw: &mut Vec<crate::route::RtcRibRouteKey>,
        force: bool,
        partition: &mut super::ExportIntern,
        refused: Option<&HashSet<ExactExportKey>>,
        checkpoint: &mut impl FnMut(),
    ) -> Vec<ExactExportKey> {
        let offered_before = rtc_announce.len();
        let mut export = None;
        let mut partition = Some(partition);
        let needs_as_path_string = export_pol.is_some_and(PolicyChain::requires_as_path_string);
        let family = crate::route::RtcRibRouteKey::afi_safi();
        let family_sendable = sendable.is_some_and(|f| f.contains(&family));
        for key in keys {
            checkpoint();
            if !family_sendable {
                if rib_out.get_rtc(key).is_some() {
                    rtc_withdraw.push(key.clone());
                }
                continue;
            }

            let Some(best) = loc_rib.get_rtc(key) else {
                if rib_out.get_rtc(key).is_some() {
                    rtc_withdraw.push(key.clone());
                }
                continue;
            };

            // RFC 1997: NO_ADVERTISE is a pre-policy export restriction.
            // Policy cannot remove it to make the source route exportable.
            if super::no_advertise_export_suppressed(&best.attributes, interpret_rfc1997) {
                if rib_out.get_rtc(key).is_some() {
                    rtc_withdraw.push(key.clone());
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
                if rib_out.get_rtc(key).is_some() {
                    rtc_withdraw.push(key.clone());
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
                if rib_out.get_rtc(key).is_some() {
                    rtc_withdraw.push(key.clone());
                }
                continue;
            }

            if best.peer == target_peer {
                if rib_out.get_rtc(key).is_some() {
                    rtc_withdraw.push(key.clone());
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
                if rib_out.get_rtc(key).is_some() {
                    rtc_withdraw.push(key.clone());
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
                family: Some(RouteFamily::RtConstrain),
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
                if rib_out.get_rtc(key).is_some() {
                    rtc_withdraw.push(key.clone());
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
                    "next-hop self reached an RTC export"
                );
                if let Some(rustbgpd_policy::NextHopAction::Specific(addr)) = nh {
                    modified.next_hop = addr;
                }
            }
            modified.path_id = 0;

            // Export policy may scope an otherwise eligible route by adding
            // NO_ADVERTISE. Stop it before the Adj-RIB-Out commit.
            if super::no_advertise_export_suppressed(&modified.attributes, interpret_rfc1997) {
                if rib_out.get_rtc(key).is_some() {
                    rtc_withdraw.push(key.clone());
                }
                continue;
            }

            if !force
                && rib_out
                    .get_rtc(key)
                    .is_some_and(|existing| rtc_routes_equal(existing, &modified, target_is_ebgp))
            {
                continue;
            }
            checkpoint();
            rtc_announce.push(modified);
            checkpoint();
        }
        if let Some(export) = export {
            export.retire(checkpoint);
        }
        super::stale_refusals(
            refused.map(|refused| (refused, 0)),
            None,
            keys.iter().map(|key| {
                let key_at = move |_| ExactExportKey::Rtc(key.clone());
                (family, key_at)
            }),
            |key| matches!(key, ExactExportKey::Rtc(key) if keys.contains(key)),
            rtc_announce[offered_before..]
                .iter()
                .map(|route| ExactExportKey::Rtc(route.key())),
            checkpoint,
        )
    }

    /// Recompute Loc-RIB best path and distribute changes for RT-Constrain
    /// routes (RFC 4684 §3.2). Reflection semantics mirror VPN: the NLRI and
    /// stored next-hop pass through unchanged.
    #[expect(
        clippy::too_many_lines,
        reason = "family selection, checkpointed staging, and commit retain their shared mutation order"
    )]
    pub(in crate::manager) fn recompute_and_distribute_rtc(
        &mut self,
        affected: &HashSet<crate::route::RtcRibRouteKey>,
    ) {
        let readiness = self.replacement_readiness.clone();
        let mut checkpoint = || {
            super::super::replacement_readiness_checkpoint_at(&readiness, "selection_rtc", false);
        };
        checkpoint();
        if !affected.is_empty() {
            self.advance_table_pages_except_flowspec();
        }
        self.record_deferred_rtc(affected);
        if self.selection_deferred(crate::route::RtcRibRouteKey::afi_safi()) {
            return;
        }

        // Changed keys are a subset of the selected inputs: an owner
        // reserves them so inserts never rehash between checkpoints.
        let mut changed_keys: HashSet<crate::route::RtcRibRouteKey> =
            HashSet::with_capacity(if readiness.is_some() {
                affected.len()
            } else {
                0
            });
        #[cfg(test)]
        let reserved = changed_keys.capacity();
        for key in affected {
            checkpoint();
            let candidates = self
                .ribs
                .values()
                .inspect(|_| checkpoint())
                .filter_map(|rib| rib.get_rtc(key));
            if self.loc_rib.recompute_rtc(key.clone(), candidates) {
                self.selection_readiness_checkpoint();
                changed_keys.insert(key.clone());
            }
        }

        #[cfg(test)]
        crate::orr::rebuild_growth::record_owned_set(
            "changed_keys_rtc",
            readiness.is_some(),
            reserved,
            &changed_keys,
        );
        if changed_keys.is_empty() {
            return;
        }

        self.metrics
            .set_loc_rib_prefixes("rtc", gauge_val(self.loc_rib.rtc_len()));

        let rtc_family = crate::route::RtcRibRouteKey::afi_safi();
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
            if !sendable
                .as_ref()
                .is_some_and(|families| families.contains(&rtc_family))
                || self.owes_first_table(peer, rtc_family)
            {
                continue;
            }

            let whole_pass =
                self.owing_whole_pass(peer, &[crate::manager::outbound_owing::OwedFamily::RTC]);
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

            let mut rtc_announce = Vec::new();
            let mut rtc_withdraw = Vec::new();
            let stale = Self::stage_rtc_routes_with_checkpoint(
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
                &mut rtc_announce,
                &mut rtc_withdraw,
                false,
                &mut self.export_intern,
                self.peer_unexportable.get(&peer),
                &mut checkpoint,
            );
            crate::manager::add_export_tally(&mut self.export_policy_counters, peer, export_tally);

            if (!rtc_announce.is_empty() || !rtc_withdraw.is_empty())
                && let Err(failure) = self.try_send_and_commit_outbound_update(
                    peer,
                    OutboundCommitBatch {
                        rtc_announce,
                        rtc_withdraw,
                        ..OutboundCommitBatch::default()
                    },
                )
            {
                if self.owing_send_failed(
                    peer,
                    whole_pass == crate::manager::outbound_owing::WholePass::Stage,
                    failure,
                ) {
                    warn!(%peer, "outbound channel full — RTC update deferred");
                }
            } else {
                self.clear_exact_export_rejections(peer, stale);
            }
        }
        super::super::retire_hash_set(&mut changed_keys, &mut checkpoint);
    }
}
