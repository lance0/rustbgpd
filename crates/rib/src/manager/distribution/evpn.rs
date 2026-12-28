use super::{
    AdjRibIn, AdjRibOut, Afi, HashMap, HashSet, Ipv4Addr, LOCAL_PEER, LocRib, OutboundCommitBatch,
    PolicyChain, Prefix, RibCommandError, RibManager, RouteContext, RouteFamily, Safi, debug,
    evpn_routes_equal, gauge_val, route_type, should_suppress_ibgp_inner, warn,
};
use crate::PeerId;
use crate::attr_set::AttrSet;
use crate::manager::LocalEvpnOwner;
use crate::manager::helpers::evpn_routes_equal_for_target;
use crate::manager::source_departure::{DELIVERY_UNIT_BUDGET, quiet_clock};
use crate::update::Rfc1997Export;
use crate::update::{ExactExportKey, LocalEvpnOrigin};

impl RibManager {
    /// Unpaced, for tests that apply one chunk directly.
    #[cfg(test)]
    pub(in crate::manager) fn process_evpn_withdraw_chunk(
        &mut self,
        peer: PeerId,
        evpn_withdrawn: Vec<rustbgpd_wire::EvpnRouteKey>,
    ) {
        self.ingest_evpn_withdraw_chunk(peer, evpn_withdrawn, false);
    }

    /// Apply one withdrawn EVPN chunk; `paced` parks the private fanout as
    /// in [`Self::recompute_and_distribute_evpn_paced`].
    pub(in crate::manager) fn ingest_evpn_withdraw_chunk(
        &mut self,
        peer: PeerId,
        evpn_withdrawn: Vec<rustbgpd_wire::EvpnRouteKey>,
        paced: bool,
    ) {
        let active_refresh = self
            .refresh_in_progress
            .get(&peer)
            .cloned()
            .unwrap_or_default();
        let evpn_refresh_active = active_refresh.contains(&(Afi::L2Vpn, Safi::Evpn));
        let mut affected: HashSet<rustbgpd_wire::EvpnRouteKey> = HashSet::new();
        let mut removed_stale_count = 0usize;
        let evpn_len = {
            let rib = self
                .ribs
                .get_mut(&peer)
                .expect("peer rib must exist before chunk processing");
            for key in evpn_withdrawn {
                if rib.withdraw_evpn(&key) {
                    debug!(%peer, route_type = key.route_type(), "evpn withdrawn");
                    affected.insert(key);
                    if evpn_refresh_active
                        && let Some(stale) = self.refresh_stale_evpn.get_mut(&peer)
                        && stale.remove(&key)
                    {
                        removed_stale_count += 1;
                    }
                }
            }
            rib.evpn_len()
        };
        self.peer_series(peer)
            .set_rib_prefixes("l2vpn_evpn", gauge_val(evpn_len));
        self.decrement_refresh_stale_count(peer, Afi::L2Vpn, Safi::Evpn, removed_stale_count);
        self.update_peer_refresh_metrics(peer);
        if !affected.is_empty() {
            if paced {
                self.recompute_and_distribute_evpn_paced(&affected);
            } else {
                self.recompute_and_distribute_evpn(&affected);
            }
            self.defer_attr_gc(affected.len());
            self.sync_attr_intern_gauge();
        }
    }

    /// Unpaced, for tests that apply one chunk directly.
    #[cfg(test)]
    pub(in crate::manager) fn process_evpn_announce_chunk(
        &mut self,
        peer: PeerId,
        evpn_announced: Vec<crate::route::EvpnRibRoute>,
    ) {
        self.ingest_evpn_announce_chunk(peer, evpn_announced, false);
    }

    /// Apply one announced EVPN chunk; `paced` parks the private fanout as
    /// in [`Self::recompute_and_distribute_evpn_paced`].
    pub(in crate::manager) fn ingest_evpn_announce_chunk(
        &mut self,
        peer: PeerId,
        evpn_announced: Vec<crate::route::EvpnRibRoute>,
        paced: bool,
    ) {
        let active_refresh = self
            .refresh_in_progress
            .get(&peer)
            .cloned()
            .unwrap_or_default();
        let evpn_refresh_active = active_refresh.contains(&(Afi::L2Vpn, Safi::Evpn));
        let mut affected: HashSet<rustbgpd_wire::EvpnRouteKey> = HashSet::new();
        let mut removed_stale_count = 0usize;
        let replay = self.may_refresh_gr(peer);
        let mut refreshed = Vec::new();
        let mut replaced = 0usize;
        let evpn_len = {
            let rib = self
                .ribs
                .get_mut(&peer)
                .expect("peer rib must exist before chunk processing");
            for mut route in evpn_announced {
                debug!(%peer, route_type = route.route_type(), "evpn announced");
                let key = route.key();
                if replay
                    && rib
                        .get_evpn(&key)
                        .is_some_and(|old| old.gr_refreshed_by(&route))
                {
                    refreshed.push(key);
                } else {
                    affected.insert(key);
                }
                self.attr_intern.intern(&mut route.attributes);
                replaced += usize::from(rib.insert_evpn(route));
                // Enhanced Route Refresh: re-advertised key removes from
                // the stale set so EoRR's sweep doesn't withdraw it.
                if evpn_refresh_active
                    && let Some(stale) = self.refresh_stale_evpn.get_mut(&peer)
                    && stale.resent((Afi::L2Vpn, Safi::Evpn), &key)
                {
                    removed_stale_count += 1;
                }
            }
            rib.evpn_len()
        };
        self.peer_series(peer)
            .set_rib_prefixes("l2vpn_evpn", gauge_val(evpn_len));
        self.decrement_refresh_stale_count(peer, Afi::L2Vpn, Safi::Evpn, removed_stale_count);
        self.update_peer_refresh_metrics(peer);
        if !refreshed.is_empty() && affected.is_empty() {
            self.advance_table_pages_except_flowspec();
        }
        for key in refreshed {
            if !affected.contains(&key) {
                self.update_evpn_gr(&key, peer, false);
            }
        }
        if !affected.is_empty() {
            if paced {
                self.recompute_and_distribute_evpn_paced(&affected);
            } else {
                self.recompute_and_distribute_evpn(&affected);
            }
        }
        if replaced != 0 || !affected.is_empty() {
            self.defer_attr_gc(replaced);
            self.sync_attr_intern_gauge();
        }
    }

    /// Owner of an existing local EVPN route; no entry means `Native`.
    fn local_evpn_owner(&self, key: &rustbgpd_wire::EvpnRouteKey) -> LocalEvpnOrigin {
        self.local_evpn_owners
            .get(key)
            .map_or(LocalEvpnOrigin::Native, |entry| entry.origin)
    }

    /// A remote winner always passes. A local MAC counts as another site
    /// only while the API claims it: during selection deferral the Loc-RIB
    /// can still show a withdrawn injection, which must no longer steer the
    /// remote FDB or cause a mobility increment.
    pub(in crate::manager) fn native_mac(&self, route: &crate::route::EvpnRibRoute) -> bool {
        route.peer == LOCAL_PEER
            && matches!(route.route, rustbgpd_wire::EvpnRoute::MacIp(_))
            && self.local_evpn_owner(&route.key()).is_native()
    }

    /// Record the owner, keeping an entry only when it says more than
    /// "`Native`, nothing displaced".
    fn set_local_evpn_owner(&mut self, key: rustbgpd_wire::EvpnRouteKey, entry: LocalEvpnOwner) {
        if entry.origin == LocalEvpnOrigin::Native && entry.displaced.is_none() {
            self.local_evpn_owners.remove(&key);
        } else {
            self.local_evpn_owners.insert(key, entry);
        }
    }

    fn recompute_local_evpn(&mut self, key: rustbgpd_wire::EvpnRouteKey, owner_changed: bool) {
        let generation = self.evpn_dataplane_generation;
        self.recompute_and_distribute_evpn(&HashSet::from([key]));
        // Ownership can change the remote MAC projection even if selection
        // is deferred or the new owner's BGP attributes are identical.
        if owner_changed
            && matches!(key, rustbgpd_wire::EvpnRouteKey::MacIp { .. })
            && self.evpn_dataplane_generation == generation
        {
            self.evpn_dataplane_generation = generation.wrapping_add(1);
        }
    }

    pub(in crate::manager) fn handle_inject_evpn(
        &mut self,
        route: crate::route::EvpnRibRoute,
        origin: LocalEvpnOrigin,
        reply: tokio::sync::oneshot::Sender<Result<(), RibCommandError>>,
    ) {
        let key = route.key();
        let existing = self.ribs.get(&LOCAL_PEER).and_then(|r| r.get_evpn(&key));
        let owner = existing.map(|_| self.local_evpn_owner(&key));

        if origin == LocalEvpnOrigin::Api && owner.is_some_and(LocalEvpnOrigin::is_native) {
            let formatted = crate::event::format_evpn_route_key(&key);
            let _ = reply.send(Err(RibCommandError::precondition_failed(format!(
                "EVPN route {formatted} is originated by the daemon and cannot be overwritten via the API"
            ))));
            return;
        }

        // An owner that advertises again keeps the other role's saved route.
        let mut displaced = self
            .local_evpn_owners
            .remove(&key)
            .and_then(|entry| entry.displaced);
        if let (Some(old), Some(owner)) = (existing, owner)
            && owner != origin
        {
            if owner == LocalEvpnOrigin::Api {
                let formatted = crate::event::format_evpn_route_key(&key);
                tracing::warn!(
                    route = %formatted,
                    "daemon EVPN origination replaced API-injected route at the same key"
                );
            } else {
                // The other daemon role still claims this key. Keep its
                // route so the new owner's withdraw can restore it.
                displaced = Some(Box::new((owner, old.clone())));
            }
        }
        self.set_local_evpn_owner(key, LocalEvpnOwner { origin, displaced });

        let mut route = route;
        self.attr_intern.intern(&mut route.attributes);
        let rib = self
            .ribs
            .entry(LOCAL_PEER)
            .or_insert_with(|| AdjRibIn::new(LOCAL_PEER));
        let replaced = rib.insert_evpn(route);
        debug!(?key, ?origin, "injected local EVPN route");
        self.recompute_local_evpn(
            key,
            owner.map(LocalEvpnOrigin::is_native) != Some(origin.is_native()),
        );
        self.defer_attr_gc(usize::from(replaced));
        self.sync_attr_intern_gauge();
        let _ = reply.send(Ok(()));
    }

    pub(in crate::manager) fn handle_withdraw_evpn(
        &mut self,
        key: rustbgpd_wire::EvpnRouteKey,
        origin: LocalEvpnOrigin,
        reply: tokio::sync::oneshot::Sender<Result<(), RibCommandError>>,
    ) {
        let existing = self
            .ribs
            .get(&LOCAL_PEER)
            .is_some_and(|rib| rib.get_evpn(&key).is_some());

        if !existing {
            let formatted = crate::event::format_evpn_route_key(&key);
            let _ = reply.send(Err(RibCommandError::not_found(format!(
                "EVPN route {formatted} not found"
            ))));
            return;
        }

        let owner = self.local_evpn_owner(&key);

        if origin == LocalEvpnOrigin::Api && owner.is_native() {
            let formatted = crate::event::format_evpn_route_key(&key);
            let _ = reply.send(Err(RibCommandError::precondition_failed(format!(
                "EVPN route {formatted} is originated by the daemon and cannot be deleted via the API"
            ))));
            return;
        }

        // Only a daemon role can be displaced, and only by the other one, so
        // a saved route at this key is always the non-owner's.
        let displaced = self
            .local_evpn_owners
            .remove(&key)
            .and_then(|entry| entry.displaced);

        if origin != owner {
            self.set_local_evpn_owner(key, LocalEvpnOwner::sole(owner));
            let _ = reply.send(if let Some(saved) = displaced {
                debug!(?key, ?origin, "dropped displaced local EVPN route");
                // Release the attributes first, so a sweep here can free them.
                drop(saved);
                self.defer_attr_gc(1);
                Ok(())
            } else {
                let formatted = crate::event::format_evpn_route_key(&key);
                Err(RibCommandError::not_found(format!(
                    "EVPN route {formatted} not found for origin {origin:?}"
                )))
            });
            return;
        }

        let rib = self
            .ribs
            .entry(LOCAL_PEER)
            .or_insert_with(|| AdjRibIn::new(LOCAL_PEER));
        // Restoring the other daemon role keeps the MAC native.
        let removed_key = displaced.is_none();
        if let Some((restored, route)) = displaced.map(|saved| *saved) {
            // Replace in place: peers get one announcement and no withdraw.
            rib.insert_evpn(route);
            self.set_local_evpn_owner(key, LocalEvpnOwner::sole(restored));
            debug!(
                ?key,
                ?origin,
                ?restored,
                "restored displaced local EVPN route"
            );
        } else {
            let removed = rib.withdraw_evpn(&key);
            debug_assert!(removed, "existing local EVPN key must withdraw");
            debug!(?key, ?origin, "withdrawn local EVPN route");
        }
        self.recompute_local_evpn(key, removed_key);
        self.defer_attr_gc(1);
        self.sync_attr_intern_gauge();
        let _ = reply.send(Ok(()));
    }

    /// Stage EVPN announces and withdrawals for a set of affected keys.
    ///
    /// Selection semantics match `stage_flowspec_rules`: for each key, if the
    /// `LocRib` has a best route, decide whether to advertise it to this peer
    /// based on RFC 4456 iBGP split-horizon and export policy. Reflection
    /// uses the same `should_suppress_ibgp_inner` helper with the EVPN
    /// route's peer and origin type.
    ///
    /// Policy sees the actual IP prefix for Type 5 and `None` for Types 1–4;
    /// RT / community matching uses the existing `RouteContext` fields.
    #[expect(
        clippy::too_many_arguments,
        reason = "EVPN staging mirrors unicast distribution context for policy parity"
    )]
    pub(in crate::manager) fn stage_evpn_routes(
        loc_rib: &LocRib,
        rib_out: &AdjRibOut,
        peer_is_rr_client: &HashMap<PeerId, bool>,
        keys: &HashSet<rustbgpd_wire::EvpnRouteKey>,
        target: &mut super::ExportTarget<'_>,
        target_is_ebgp: bool,
        interpret_rfc1997: Rfc1997Export,
        target_is_rr_client: bool,
        cluster_id: Option<Ipv4Addr>,
        sendable: Option<&Vec<(Afi, Safi)>>,
        llgr: Option<&Vec<(Afi, Safi)>>,
        export_pol: Option<&PolicyChain>,
        rtc_filter: Option<&crate::manager::RtcMembership>,
        evpn_announce: &mut Vec<crate::route::EvpnRibRoute>,
        evpn_withdraw: &mut Vec<rustbgpd_wire::EvpnRouteKey>,
        force: bool,
    ) {
        Self::stage_evpn_routes_with_checkpoint(
            loc_rib,
            rib_out,
            peer_is_rr_client,
            keys,
            target,
            target_is_ebgp,
            interpret_rfc1997,
            target_is_rr_client,
            cluster_id,
            sendable,
            llgr,
            export_pol,
            rtc_filter,
            evpn_announce,
            evpn_withdraw,
            force,
            None,
            &mut || {},
        );
    }

    #[expect(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        reason = "EVPN staging mirrors unicast distribution context for policy parity"
    )]
    pub(in crate::manager) fn stage_evpn_routes_with_checkpoint(
        loc_rib: &LocRib,
        rib_out: &AdjRibOut,
        peer_is_rr_client: &HashMap<PeerId, bool>,
        keys: &HashSet<rustbgpd_wire::EvpnRouteKey>,
        target: &mut super::ExportTarget<'_>,
        target_is_ebgp: bool,
        interpret_rfc1997: Rfc1997Export,
        target_is_rr_client: bool,
        cluster_id: Option<Ipv4Addr>,
        sendable: Option<&Vec<(Afi, Safi)>>,
        llgr: Option<&Vec<(Afi, Safi)>>,
        export_pol: Option<&PolicyChain>,
        rtc_filter: Option<&crate::manager::RtcMembership>,
        evpn_announce: &mut Vec<crate::route::EvpnRibRoute>,
        evpn_withdraw: &mut Vec<rustbgpd_wire::EvpnRouteKey>,
        force: bool,
        export_interning: Option<(
            &mut crate::attr_intern::AttrInternTable,
            &mut super::ExportAdmission,
        )>,
        checkpoint: &mut impl FnMut(),
    ) {
        let (target_peer, target_peer_asn, target_peer_group) = target.ctx_peer();
        // Routes that share a source attribute set and policy outcome share
        // one modified set, computed once in this call; `produced` indexes
        // the announced routes carrying one.
        let mut memo = super::ExportMemo::default();
        let mut produced = Vec::new();
        let needs_as_path_string = export_pol.is_some_and(PolicyChain::requires_as_path_string);
        let evpn_family = (Afi::L2Vpn, Safi::Evpn);
        let peer_supports_evpn = sendable.is_some_and(|f| f.contains(&evpn_family));

        for key in keys {
            checkpoint();
            #[cfg(test)]
            crate::manager::source_departure::inspect_receiver_row();
            if !peer_supports_evpn {
                target.gate(
                    "family",
                    "family_not_sendable",
                    crate::update::ExportGateVerdict::Stop,
                    || "peer did not negotiate EVPN".to_string(),
                );
                if rib_out.get_evpn(key).is_some() {
                    evpn_withdraw.push(*key);
                }
                continue;
            }
            target.gate(
                "family",
                "family",
                crate::update::ExportGateVerdict::Pass,
                || "peer negotiated EVPN".to_string(),
            );

            let Some(best) = loc_rib.get_evpn(key) else {
                target.gate(
                    "best_route",
                    "no_best_route",
                    crate::update::ExportGateVerdict::Stop,
                    || "no installed EVPN best route".to_string(),
                );
                if rib_out.get_evpn(key).is_some() {
                    evpn_withdraw.push(*key);
                }
                continue;
            };

            if let Some(trace) = target.trace() {
                trace.best_peer = Some(best.peer);
                trace.best_route_type = Some(route_type(best.origin_type));
            }
            target.gate(
                "best_route",
                "best_route",
                crate::update::ExportGateVerdict::Pass,
                || format!("installed EVPN best from {}", best.peer),
            );

            // RFC 1997: NO_ADVERTISE is a pre-policy export restriction.
            // A permit policy cannot remove it to make the route eligible.
            if super::no_advertise_export_suppressed(&best.attributes, interpret_rfc1997) {
                target.gate(
                    "no_advertise",
                    "no_advertise_suppressed",
                    crate::update::ExportGateVerdict::Stop,
                    || {
                        super::no_advertise_stop_detail(
                            interpret_rfc1997,
                            "source route carries NO_ADVERTISE",
                        )
                        .to_string()
                    },
                );
                if rib_out.get_evpn(key).is_some() {
                    evpn_withdraw.push(*key);
                }
                continue;
            }
            target.gate(
                "no_advertise",
                "no_advertise",
                crate::update::ExportGateVerdict::Pass,
                || "NO_ADVERTISE does not stop the source route".to_string(),
            );

            // RFC 1997: source-route NO_EXPORT / NO_EXPORT_SUBCONFED is an
            // eBGP export restriction when this neighbor honors the
            // well-known communities. Evaluate before policy so a removal
            // cannot bypass it; policy-added communities remain deliverable.
            if super::no_export_export_suppressed(
                best.communities(),
                target_is_ebgp,
                interpret_rfc1997,
            ) {
                target.gate(
                    "no_export",
                    "no_export_suppressed",
                    crate::update::ExportGateVerdict::Stop,
                    || {
                        "source route carries an honored NO_EXPORT restriction toward eBGP"
                            .to_string()
                    },
                );
                if rib_out.get_evpn(key).is_some() {
                    evpn_withdraw.push(*key);
                }
                continue;
            }
            target.gate(
                "no_export",
                "no_export",
                crate::update::ExportGateVerdict::Pass,
                || "no source-route NO_EXPORT restriction applies".to_string(),
            );

            // RFC 9494 §4.3: LLGR-stale toward a non-LLGR eBGP peer is
            // suppressed. See `llgr_stale_export_suppressed`.
            //
            // GR-stale (`is_stale`) EVPN routes are deliberately NOT gated
            // here: RFC 4724 permits advertising stale paths during the
            // restart window, and withdrawing them would tear down remote
            // VXLAN forwarding state (MAC/IP bindings, flood lists) for a
            // peer expected back within the restart time — flood-and-relearn
            // churn that usually costs more than briefly forwarding toward a
            // stale VTEP. Operators who cannot tolerate stale MAC/IP
            // forwarding should shorten `stale_routes_time`. Pinned by
            // `evpn_gr_stale_routes_keep_exporting_during_gr_window`.
            if super::llgr_stale_export_suppressed(
                best.is_llgr_stale,
                best.communities(),
                evpn_family,
                target_is_ebgp,
                llgr,
            ) {
                target.gate(
                    "llgr",
                    "llgr_stale_suppressed",
                    crate::update::ExportGateVerdict::Stop,
                    || "LLGR-stale route cannot be sent to this non-LLGR eBGP peer".to_string(),
                );
                if rib_out.get_evpn(key).is_some() {
                    evpn_withdraw.push(*key);
                }
                continue;
            }
            target.gate(
                "llgr",
                "llgr",
                crate::update::ExportGateVerdict::Pass,
                || {
                    super::llgr_stale_pass_detail(
                        best.is_llgr_stale,
                        best.communities(),
                        evpn_family,
                        target_is_ebgp,
                        llgr,
                    )
                },
            );

            // RFC 4684 §6 outbound gate, applied to EVPN per RFC 7432 §7.10:
            // a peer that negotiated RT-Constrain only receives EVPN routes
            // carrying a Route Target inside its advertised membership
            // (`None` = SAFI 132 not negotiated ⇒ unfiltered). Type 4 ES
            // routes match on their ES-Import RT (RFC 7432 §7.6). Same
            // membership and matcher as the VPN gate.
            if let Some(membership) = rtc_filter {
                if !membership.matches_any(best.extended_communities()) {
                    target.gate(
                        "rt_membership",
                        "rt_membership_miss",
                        crate::update::ExportGateVerdict::Stop,
                        || {
                            "no Route Target of this route falls inside the peer's \
                             advertised RT-Constrain membership (RFC 4684)"
                                .to_string()
                        },
                    );
                    if rib_out.get_evpn(key).is_some() {
                        evpn_withdraw.push(*key);
                    }
                    continue;
                }
                target.gate(
                    "rt_membership",
                    "rt_membership",
                    crate::update::ExportGateVerdict::Pass,
                    || {
                        "a Route Target of this route falls inside the peer's advertised \
                         RT-Constrain membership (RFC 4684)"
                            .to_string()
                    },
                );
            } else {
                target.gate(
                    "rt_membership",
                    "rt_membership",
                    crate::update::ExportGateVerdict::NotApplicable,
                    || {
                        "peer did not negotiate RT-Constrain — EVPN export is unfiltered"
                            .to_string()
                    },
                );
            }

            // Split horizon: don't send an EVPN route back to its source peer.
            // Parallel to the unicast guard earlier in this module. Without
            // this, an RR client could receive its own Type 2/3/4/etc. route
            // back with ORIGINATOR_ID set to its own router-id — FRR and
            // others drop such reflections, but RFC 4456 hygiene says we
            // shouldn't emit them in the first place.
            if Some(best.peer) == target.split_horizon_peer() {
                target.gate(
                    "split_horizon",
                    "source_peer",
                    crate::update::ExportGateVerdict::Stop,
                    || "route would be sent back to its source peer".to_string(),
                );
                if rib_out.get_evpn(key).is_some() {
                    evpn_withdraw.push(*key);
                }
                continue;
            }
            target.gate(
                "split_horizon",
                "split_horizon",
                crate::update::ExportGateVerdict::Pass,
                || "destination differs from route source".to_string(),
            );

            // Split-horizon / RR suppression reads only the route's source
            // and origin type.
            if should_suppress_ibgp_inner(
                best.peer,
                best.origin_type,
                target_is_ebgp,
                target_is_rr_client,
                cluster_id,
                peer_is_rr_client,
            ) {
                target.gate(
                    "ibgp_split_horizon",
                    "ibgp_split_horizon",
                    crate::update::ExportGateVerdict::Stop,
                    || {
                        "iBGP split horizon / route-reflection rules suppress this route"
                            .to_string()
                    },
                );
                if rib_out.get_evpn(key).is_some() {
                    evpn_withdraw.push(*key);
                }
                continue;
            }
            target.gate(
                "ibgp_split_horizon",
                "ibgp_split_horizon",
                crate::update::ExportGateVerdict::Pass,
                || "iBGP split horizon / route-reflection rules permit this route".to_string(),
            );

            // Export policy evaluation. Type 5 EVPN (IP Prefix per RFC 9136)
            // carries a real IP prefix in its NLRI, so prefix-based policy
            // clauses can match against it directly. Types 1-4 don't carry
            // a prefix in any meaningful sense (they identify Ethernet
            // Segments, MAC addresses, or multicast tags), so prefix-based
            // predicates do not match them. Operators who need to filter
            // Types 1-4 should use RT- or community-based clauses.
            let policy_prefix = match &best.route {
                rustbgpd_wire::EvpnRoute::IpPrefix(t5) => match t5.prefix {
                    rustbgpd_wire::EvpnIpPrefixValue::V4(p) => Some(Prefix::V4(p)),
                    rustbgpd_wire::EvpnIpPrefixValue::V6(p) => Some(Prefix::V6(p)),
                },
                _ => None,
            };
            let aspath_str = if needs_as_path_string {
                best.as_path()
                    .map_or_else(String::new, rustbgpd_wire::AsPath::to_aspath_string)
            } else {
                String::new()
            };
            let ctx = || RouteContext {
                prefix: policy_prefix,
                next_hop: Some(best.next_hop),
                extended_communities: best.extended_communities(),
                communities: best.communities(),
                large_communities: best.large_communities(),
                as_path_str: &aspath_str,
                as_path: best.as_path(),
                as_path_len: best.as_path().map_or(0, rustbgpd_wire::AsPath::len),
                origin_asn: best.as_path().and_then(rustbgpd_wire::AsPath::origin_asn),
                validation_state: rustbgpd_wire::RpkiValidation::NotFound,
                aspa_state: rustbgpd_wire::AspaValidation::Unknown,
                peer_address: target_peer,
                peer_asn: target_peer_asn,
                peer_group: target_peer_group,
                route_type: Some(route_type(best.origin_type)),
                family: Some(RouteFamily::Evpn),
                evpn_route_type: Some(best.route_type()),
                local_pref: best.local_pref_attr(),
                med: best.med_attr(),
            };
            checkpoint();
            let (result, evaluation) = target.evaluate_export_chain(export_pol, ctx);
            checkpoint();
            target.record_eval(&evaluation, best.peer);
            if let Some(trace) = target.trace() {
                trace.policy_label = trace.evaluated_label.take();
            }
            if result.action != rustbgpd_policy::PolicyAction::Permit {
                if let Some(trace) = target.trace() {
                    trace.push(
                        "export_policy",
                        "policy_denied",
                        crate::update::ExportGateVerdict::Stop,
                        format!(
                            "export policy {:?} denied this route",
                            trace.policy_label.as_deref().unwrap_or_default()
                        ),
                    );
                }
                if rib_out.get_evpn(key).is_some() {
                    evpn_withdraw.push(*key);
                }
                continue;
            }

            if let Some(trace) = target.trace() {
                trace.modifications = super::effective_explain_modifications(
                    result.modifications.clone(),
                    &mut trace.gates,
                    best.is_llgr_stale,
                    best.communities(),
                    evpn_family,
                    target_is_ebgp,
                    llgr,
                );
                let (code, verdict, detail) = match &trace.policy_label {
                    Some(label) => (
                        "policy_permitted",
                        crate::update::ExportGateVerdict::Pass,
                        format!("export policy {label:?} permitted this route"),
                    ),
                    None => (
                        "export_policy",
                        crate::update::ExportGateVerdict::NotApplicable,
                        "no export policy configured (default permit)".to_string(),
                    ),
                };
                trace.push("export_policy", code, verdict, detail);
            }

            // Apply export modifications (community add/remove, RT add/remove).
            // Skip the deep attribute clone when nothing changes.
            // Interning the result lets every receiver's row share it.
            let mut modified = best.clone();
            modified.is_llgr_stale |= best.attributes.summary().llgr_stale;
            if !result.modifications.is_empty() {
                checkpoint();
                let (attrs, nh) = memo.apply_attrs(&best.attributes, &result.modifications);
                // Evaluation applies no next-hop action to an EVPN route: its
                // VNI/label is bound at the advertising PE/VTEP (RFC 7432 §7,
                // RFC 8365 §5.1.3), which is therefore kept.
                debug_assert!(nh.is_none(), "next-hop action reached an EVPN export");
                checkpoint();
                modified.attributes = attrs;
            }

            // Export policy may scope an otherwise eligible route by adding
            // NO_ADVERTISE. Stop it before the Adj-RIB-Out commit.
            if super::no_advertise_export_suppressed(&modified.attributes, interpret_rfc1997) {
                target.gate(
                    "post_policy_no_advertise",
                    "no_advertise_policy_suppressed",
                    crate::update::ExportGateVerdict::Stop,
                    || "export policy produced NO_ADVERTISE".to_string(),
                );
                if rib_out.get_evpn(key).is_some() {
                    evpn_withdraw.push(*key);
                }
                continue;
            }
            target.gate(
                "post_policy_no_advertise",
                "post_policy_no_advertise",
                crate::update::ExportGateVerdict::Pass,
                || "NO_ADVERTISE does not stop the post-policy route".to_string(),
            );

            // Skip the announce if rib_out already holds the same route —
            // the dirty-resync path in particular re-evaluates every
            // advertised key and would otherwise re-emit no-op announces
            // every cycle on a large fabric.
            //
            // `force` mode bypasses this so currently-advertised EVPN
            // routes re-emit even when the RIB-level attribute set is
            // unchanged — used for outbound-attribute toggles like the
            // RFC 8326 GShut community attach where the wire change is
            // applied later in transport.
            let identical = !force
                && rib_out.get_evpn(key).is_some_and(|existing| {
                    evpn_routes_equal_for_target(existing, &modified, target_is_ebgp)
                });
            if let Some(trace) = target.trace() {
                trace.staged_evpn = Some(modified.clone());
                trace.suppressed_identical = identical;
                trace.push("adj_rib_out", if identical { "already_advertised" } else { "staged_announce" }, crate::update::ExportGateVerdict::Pass,
                    if identical { "identical route already in committed Adj-RIB-Out; remote acceptance is not observable" } else { "route would be announced to this peer" }.to_string());
            }
            if identical {
                continue;
            }
            checkpoint();
            if !result.modifications.is_empty() {
                produced.push(evpn_announce.len());
            }
            evpn_announce.push(modified);
            checkpoint();
        }
        if let Some((table, admission)) = export_interning {
            let admission = target
                .split_horizon_peer()
                .map(|receiver| (admission, receiver));
            Self::share_recurring_export_attrs(
                evpn_announce,
                &produced,
                table,
                admission,
                checkpoint,
            );
        }
        memo.retire_with(checkpoint);
    }

    /// The refused routes among the `keys` that a staging pass did not offer.
    pub(in crate::manager) fn stale_evpn_refusals(
        refused: Option<&HashSet<ExactExportKey>>,
        keys: &HashSet<rustbgpd_wire::EvpnRouteKey>,
        offered: &[crate::route::EvpnRibRoute],
        checkpoint: &mut impl FnMut(),
    ) -> Vec<ExactExportKey> {
        super::stale_refusals(
            refused.map(|refused| (refused, 0)),
            None,
            keys.iter().map(|&key| {
                let key_at = move |_| ExactExportKey::Evpn(key);
                ((Afi::L2Vpn, Safi::Evpn), key_at)
            }),
            |key| matches!(key, ExactExportKey::Evpn(key) if keys.contains(key)),
            (offered.iter()).map(|route| ExactExportKey::Evpn(route.key())),
            checkpoint,
        )
    }

    /// Intern the policy outcomes `produced` routes carry that recur in this
    /// call, that the table already holds, or that `admission` has seen from
    /// another receiver, so receivers and routes with an equal outcome share
    /// one allocation. A receiver-unique outcome stays a plain allocation:
    /// interning every receiver's distinct set would multiply the global
    /// table, and every sweep of it, by the receiver count.
    fn share_recurring_export_attrs(
        routes: &mut [crate::route::EvpnRibRoute],
        produced: &[usize],
        table: &mut crate::attr_intern::AttrInternTable,
        mut admission: Option<(&mut super::ExportAdmission, PeerId)>,
        checkpoint: &mut impl FnMut(),
    ) {
        // The memo gives each (source, outcome) one allocation per call, so
        // its pointer counts the outcome's uses here.
        let mut uses = crate::fast_hash::FastMap::<usize, usize>::default();
        for &index in produced {
            checkpoint();
            *uses
                .entry(std::sync::Arc::as_ptr(&routes[index].attributes) as usize)
                .or_default() += 1;
        }
        let mut shared =
            crate::fast_hash::FastMap::<usize, Option<std::sync::Arc<AttrSet>>>::default();
        for &index in produced {
            checkpoint();
            let attrs = &mut routes[index].attributes;
            let key = std::sync::Arc::as_ptr(attrs) as usize;
            let canonical = shared.entry(key).or_insert_with(|| {
                if uses[&key] > 1 {
                    let mut canonical = std::sync::Arc::clone(attrs);
                    table.intern(&mut canonical);
                    Some(canonical)
                } else if let Some(canonical) = table.get(attrs) {
                    Some(canonical)
                } else {
                    let (admission, receiver) = admission.as_mut()?;
                    let mut first = admission.observe(attrs, *receiver)?;
                    table.intern(&mut first);
                    Some(first)
                }
            });
            if let Some(canonical) = canonical {
                *attrs = std::sync::Arc::clone(canonical);
            }
        }
    }

    /// Status changes belong in EVPN history and dataplane snapshots, but
    /// have no wire representation and do not change Type 2 ordering.
    pub(in crate::manager) fn update_evpn_gr(
        &mut self,
        key: &rustbgpd_wire::EvpnRouteKey,
        peer: PeerId,
        stale: bool,
    ) {
        if let Some(previous) = self.loc_rib.set_evpn_gr(key, peer, stale) {
            self.publish_evpn_winner_change(key, Some(previous));
            if rustbgpd_wire::is_dataplane_route_type(key.route_type()) {
                self.evpn_dataplane_generation = self.evpn_dataplane_generation.wrapping_add(1);
            }
        }
    }

    fn publish_evpn_winner_change(
        &mut self,
        key: &rustbgpd_wire::EvpnRouteKey,
        previous_best: Option<crate::route::EvpnRibRoute>,
    ) {
        let new_best = self.loc_rib.get_evpn(key).cloned();
        let event_type = match (&previous_best, &new_best) {
            (None, Some(_)) => crate::event::RouteEventType::Added,
            (Some(_), None) => crate::event::RouteEventType::Withdrawn,
            (Some(_), Some(_)) => crate::event::RouteEventType::BestChanged,
            // recompute returned `did_change=true` so at least
            // one side is `Some`. (None, None) shouldn't fire
            // — guard with debug_assert and skip silently.
            (None, None) => {
                debug_assert!(false, "recompute_evpn returned changed but both sides None");
                return;
            }
        };
        let previous_peer = previous_best.as_ref().map(|r| r.peer.addr());
        let peer = new_best.as_ref().map(|r| r.peer.addr());
        let peer_interface = new_best
            .as_ref()
            .and_then(|route| route.peer.endpoint())
            .and_then(|endpoint| endpoint.interface);
        let previous_peer_interface = previous_best
            .as_ref()
            .and_then(|route| route.peer.endpoint())
            .and_then(|endpoint| endpoint.interface);
        if rustbgpd_wire::is_dataplane_route_type(key.route_type()) {
            match (previous_best.is_some(), new_best.is_some()) {
                (false, true) => {
                    self.evpn_dataplane_route_count = self
                        .evpn_dataplane_route_count
                        .checked_add(1)
                        .expect("EVPN dataplane route count overflow");
                }
                (true, false) => {
                    self.evpn_dataplane_route_count = self
                        .evpn_dataplane_route_count
                        .checked_sub(1)
                        .expect("EVPN dataplane route count underflow");
                }
                _ => {}
            }
        }
        self.publish_evpn_route_event(crate::event::EvpnRouteEvent {
            event_type,
            key: *key,
            best: new_best,
            previous_best,
            peer,
            previous_peer,
            peer_interface,
            previous_peer_interface,
            timestamp_unix_ms: crate::event::unix_time_ms_now(),
        });
    }

    /// Choose the best route of each `affected` key among `ribs`, publish the
    /// changes and add their keys to `changed_keys`. The caller holds the
    /// received tables: `self.ribs` is empty in here.
    fn select_evpn(
        &mut self,
        affected: &HashSet<rustbgpd_wire::EvpnRouteKey>,
        ribs: &[&AdjRibIn],
        changed_keys: &mut HashSet<rustbgpd_wire::EvpnRouteKey>,
        checkpoint: &impl Fn(),
    ) {
        for key in affected {
            checkpoint();
            let candidates: Vec<_> = ribs
                .iter()
                .inspect(|_| checkpoint())
                .filter_map(|rib| rib.get_evpn(key))
                .collect();
            // Capture old state BEFORE recompute_evpn so the event-type
            // derivation below distinguishes Added / Withdrawn /
            // BestChanged precisely. Inferring from the `did_change`
            // bool alone collapses Added and BestChanged into one
            // signal — Gate 7c subscribers (the daemon originator)
            // need to know the difference to update their `last_seen
            // _remote_seq` ratchets correctly.
            let previous_best = self.loc_rib.get_evpn(key).cloned();
            if self.loc_rib.recompute_evpn(*key, candidates.into_iter()) {
                self.publish_evpn_winner_change(key, previous_best);
                changed_keys.insert(*key);
                self.selection_readiness_checkpoint();
            }
        }
    }

    /// Mirrors `recompute_and_distribute_flowspec`. For each affected key,
    /// gather candidates from all peer Adj-RIB-Ins, run best-path, and if
    /// the selection changed, stage announces/withdraws for each outbound
    /// peer that negotiated the L2VPN/EVPN family.
    pub(in crate::manager) fn recompute_and_distribute_evpn(
        &mut self,
        affected: &HashSet<rustbgpd_wire::EvpnRouteKey>,
    ) {
        self.recompute_and_distribute_evpn_inner(affected, false, false);
    }

    /// [`Self::recompute_and_distribute_evpn`] for a selection release's
    /// whole inventory: receivers that owe EVPN whole read every key of it
    /// through their cursors, an unchanged winner included.
    pub(in crate::manager) fn recompute_and_distribute_released_evpn(
        &mut self,
        inventory: &HashSet<rustbgpd_wire::EvpnRouteKey>,
    ) {
        self.recompute_and_distribute_evpn_inner(inventory, false, true);
    }

    /// [`Self::recompute_and_distribute_evpn`] for one inbound route chunk:
    /// the private fanout parks at a receiver boundary once it has used the
    /// flush budget, in [`RibManager::pending_evpn_fanout`], and the route
    /// chunk queue finishes it before any later chunk or message.
    pub(in crate::manager) fn recompute_and_distribute_evpn_paced(
        &mut self,
        affected: &HashSet<rustbgpd_wire::EvpnRouteKey>,
    ) {
        self.recompute_and_distribute_evpn_inner(affected, true, false);
    }

    fn recompute_and_distribute_evpn_inner(
        &mut self,
        affected: &HashSet<rustbgpd_wire::EvpnRouteKey>,
        paced: bool,
        release: bool,
    ) {
        let readiness = self.replacement_readiness.clone();
        let mut checkpoint = || {
            super::super::replacement_readiness_checkpoint_at(&readiness, "selection_evpn", false);
        };
        checkpoint();
        // Every accepted EVPN mutation, including non-best attributes and
        // Types 3/4, invalidates received pages even while selection is deferred.
        if !affected.is_empty() {
            self.advance_table_pages_except_flowspec();
        }
        self.record_deferred_evpn(affected);
        if self.selection_deferred((Afi::L2Vpn, Safi::Evpn)) {
            return;
        }

        // Changed keys are a subset of the selected inputs: an owner
        // reserves them so inserts never rehash between checkpoints.
        let mut changed_keys: HashSet<rustbgpd_wire::EvpnRouteKey> =
            HashSet::with_capacity(if readiness.is_some() {
                affected.len()
            } else {
                0
            });
        #[cfg(test)]
        let reserved = changed_keys.capacity();
        // Publishing a winner needs `&mut self` but never reads the received
        // tables, so they are out of `self` for this one call and the pass
        // keeps plain references: one more lookup of each neighbor for each
        // key costs more than an empty table does.
        let ribs = std::mem::take(&mut self.ribs);
        let with_routes: Vec<_> = ribs.values().filter(|rib| rib.evpn_len() > 0).collect();
        self.select_evpn(affected, &with_routes, &mut changed_keys, &checkpoint);
        self.ribs = ribs;

        #[cfg(test)]
        crate::orr::rebuild_growth::record_owned_set(
            "changed_keys_evpn",
            readiness.is_some(),
            reserved,
            &changed_keys,
        );
        // This token covers exactly the projection input consumed by the
        // daemon dataplane.  Type 4 changes remain visible through the
        // public EVPN query and event stream, but cannot change that
        // projection and therefore do not invalidate its snapshot.
        if changed_keys
            .iter()
            .inspect(|_| checkpoint())
            .any(|key| rustbgpd_wire::is_dataplane_route_type(key.route_type()))
        {
            self.evpn_dataplane_generation = self.evpn_dataplane_generation.wrapping_add(1);
        }

        debug_assert_eq!(
            self.evpn_dataplane_route_count,
            self.loc_rib
                .iter_evpn()
                .filter(|route| rustbgpd_wire::is_dataplane_route_type(route.route_type()))
                .count(),
            "EVPN dataplane relevant-row cardinality drifted from the Loc-RIB"
        );

        // Receivers that owe EVPN whole stage and mark nothing in the
        // fanout below: the mutation logs its keys for their cursors once,
        // here, never per receiver or paced slice. A cursor that starts
        // while the fanout is parked takes the keys into its own set
        // (`owe_parked_evpn_fanout`). A release logs its whole inventory
        // before the unchanged winners are left out: a receiver that joined
        // during the hold has none of them.
        self.log_owed_evpn_rows(if release { affected } else { &changed_keys });

        if changed_keys.is_empty() {
            self.cap_owed_evpn_rows();
            return;
        }

        self.metrics
            .set_loc_rib_prefixes("l2vpn_evpn", gauge_val(self.loc_rib.evpn_len()));

        let peers: Vec<PeerId> = self
            .outbound_peers
            .keys()
            .inspect(|_| checkpoint())
            .copied()
            .collect();
        let mut owned_groups: Vec<_> = peers
            .iter()
            .filter_map(|&peer| self.evpn_grouped_member_of(peer))
            .collect();
        owned_groups.sort_unstable();
        owned_groups.dedup();
        let owned_pass = !owned_groups.is_empty();
        let mut retries = Vec::new();
        for gid in owned_groups {
            self.distribute_owned_evpn_group(
                gid,
                &changed_keys,
                Some(&mut retries),
                &mut checkpoint,
            );
        }
        let mut fanout = PendingEvpnFanout {
            keys: changed_keys,
            peers: peers.into(),
        };
        // Owned groups keep their single-turn recovery pass below.
        if paced && !owned_pass {
            assert!(
                self.pending_evpn_fanout.is_none(),
                "a parked EVPN fanout must drain before another chunk parks"
            );
            self.pending_evpn_fanout = Some(fanout);
            self.advance_evpn_fanout();
            return;
        }
        self.evpn_fanout_step(&mut fanout, None);
        if !retries.is_empty() {
            self.distribute_scoped_resync(retries, HashMap::new(), false);
        }
    }

    /// Continue the parked inbound EVPN fanout for one flush budget.
    /// Returns whether receivers remain parked.
    pub(in crate::manager) fn advance_evpn_fanout(&mut self) -> bool {
        let Some(mut fanout) = self.pending_evpn_fanout.take() else {
            return false;
        };
        let mut budget = self.remaining_poll_budget();
        if self.source_departure.is_some() {
            budget = budget.min(DELIVERY_UNIT_BUDGET);
        }
        let parked = self.evpn_fanout_step(&mut fanout, Some(budget));
        if parked {
            self.pending_evpn_fanout = Some(fanout);
        }
        parked
    }

    /// `peer`'s EVPN cursor has just started, at the head of the shared
    /// list. A fanout parked across turns logged its keys before that head
    /// (or logged nothing, with no cursor to read them), and its later
    /// slices skip a receiver that owes EVPN whole: the keys it has not yet
    /// brought to `peer` join `peer`'s own set, which drains ahead of the
    /// cursor. At most the keys of one inbound chunk, once per cursor
    /// start, after one scan of the receivers the fanout still has to
    /// reach; nothing while no fanout is parked.
    pub(in crate::manager) fn owe_parked_evpn_fanout(&mut self, peer: PeerId) {
        // Taken while it is marked: a slice in progress holds the fanout
        // itself, and its own gate marks the receiver it is serving.
        let Some(fanout) = self.pending_evpn_fanout.take() else {
            return;
        };
        if fanout.peers.contains(&peer) {
            self.mark_owed_unlogged(
                peer,
                fanout
                    .keys
                    .iter()
                    .copied()
                    .map(super::super::outbound_owing::OwedKey::Evpn),
            );
        }
        self.pending_evpn_fanout = Some(fanout);
    }

    /// Send `fanout.keys` to its remaining private receivers. With a budget,
    /// stop at the first receiver boundary after it elapses and return
    /// `true`; staging reads the current Loc-RIB, so a later step still
    /// sends each receiver its current best.
    fn evpn_fanout_step(
        &mut self,
        fanout: &mut PendingEvpnFanout,
        budget: Option<std::time::Duration>,
    ) -> bool {
        let readiness = self.replacement_readiness.clone();
        let mut checkpoint = || {
            super::super::replacement_readiness_checkpoint_at(&readiness, "selection_evpn", false);
        };
        let started = quiet_clock();
        while let Some(peer) = fanout.peers.pop_front() {
            checkpoint();
            // Without a readiness owner, one receiver's Adj-RIB-Out commit
            // is the unit of this loop. Service the dedicated read-only lane
            // at each receiver boundary, as VPN and unicast cold ingest do;
            // while an owner holds the lane this is a no-op and its
            // checkpoints serve.
            let transition_elapsed = self
                .pending_clean_policy_transition
                .as_ref()
                .map(super::PendingCleanPolicyTransition::elapsed);
            self.drain_readiness_queries(transition_elapsed);
            if self.outbound_peers.contains_key(&peer)
                && self.evpn_grouped_member_of(peer).is_none()
            {
                self.distribute_evpn_keys(peer, &fanout.keys, true, &mut checkpoint);
            }
            if !fanout.peers.is_empty()
                && budget.is_some_and(|budget| quiet_clock() - started >= budget)
            {
                return true;
            }
        }
        super::super::retire_hash_set(&mut fanout.keys, &mut checkpoint);
        // After the receiver loop, as for unicast: an evicted receiver's
        // resync is a unit of the dirty ring, never part of this pass.
        self.cap_owed_evpn_rows();
        false
    }

    /// Stage `keys` toward one outbound peer and send/commit the delta,
    /// marking the peer dirty when its channel is full. A no-op for a peer
    /// that did not negotiate EVPN. Shared by best-path distribution and
    /// the RT-Constrain membership-change restage. This targeted form
    /// changed no winner, so no pass logged `keys` for the receivers that
    /// owe EVPN whole: under a cursor they join `peer`'s own owed set.
    pub(in crate::manager) fn distribute_evpn_keys_to_peer(
        &mut self,
        peer: PeerId,
        keys: &HashSet<rustbgpd_wire::EvpnRouteKey>,
        checkpoint: &mut impl FnMut(),
    ) {
        self.distribute_evpn_keys(peer, keys, false, checkpoint);
    }

    /// [`Self::distribute_evpn_keys_to_peer`]; `logged`: the caller's pass
    /// logged `keys` for the cursors ([`RibManager::log_owed_evpn_rows`]).
    fn distribute_evpn_keys(
        &mut self,
        peer: PeerId,
        keys: &HashSet<rustbgpd_wire::EvpnRouteKey>,
        logged: bool,
        checkpoint: &mut impl FnMut(),
    ) {
        if self.outbound_channel_gone(peer) {
            self.drop_gone_dirty_peer(peer);
            return;
        }
        if let Some(gid) = self.evpn_grouped_member_of(peer) {
            // A targeted caller must not advance a shared table while its
            // other members still need the displaced actual OLD values.
            self.distribute_owned_evpn_group(gid, keys, None, checkpoint);
            if self.dirty_peers.contains(&peer) {
                self.distribute_scoped_resync([peer], HashMap::new(), false);
            }
            return;
        }
        let sendable = self.peer_sendable_families.get(&peer).cloned();
        let llgr = self.peer_advertised_llgr_families.get(&peer).cloned();
        if !sendable
            .as_ref()
            .is_some_and(|f| f.contains(&(rustbgpd_wire::Afi::L2Vpn, rustbgpd_wire::Safi::Evpn)))
        {
            return;
        }
        // The owed-key gate: an owing peer marks the keys; a streaming one
        // stages as many as its remaining credit holds (at most two rows a
        // key) and owes the rest. Outside its scope, a peer without credit
        // stages nothing (its resync covers these keys).
        let Some((keys, bounded)) = self.owing_evpn_pass(peer, keys, logged) else {
            return;
        };
        let keys = keys.as_ref();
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
        let rtc_filter = self.rtc_export_filter(peer, sendable.as_ref());

        let loc_rib_len = self.loc_rib.len();
        let rib_out = self
            .adj_ribs_out
            .entry(peer)
            .or_insert_with(|| crate::adj_rib_out::AdjRibOut::with_hint(peer, loc_rib_len));
        let mut export_tally = crate::update::NeighborPolicyStats::default();
        let policy_stats = &mut export_tally;

        let mut evpn_announce = Vec::new();
        let mut evpn_withdraw = Vec::new();
        Self::stage_evpn_routes_with_checkpoint(
            &self.loc_rib,
            rib_out,
            &self.peer_is_rr_client,
            keys,
            &mut crate::manager::distribution::ExportTarget::Peer {
                peer,
                peer_asn: target_peer_asn,
                peer_group: target_peer_group,
                metrics: &metrics,
                policy_stats,
                peer_label: &target_peer_label,
            },
            target_is_ebgp,
            interpret_rfc1997,
            target_is_rr_client,
            self.cluster_id,
            sendable.as_ref(),
            llgr.as_ref(),
            export_pol.as_ref(),
            rtc_filter.as_ref(),
            &mut evpn_announce,
            &mut evpn_withdraw,
            false, // EVPN delta path — equality check is correct
            Some((&mut self.attr_intern, &mut self.export_admission)),
            checkpoint,
        );
        let refused = self.peer_unexportable.get(&peer);
        let stale = Self::stale_evpn_refusals(refused, keys, &evpn_announce, checkpoint);
        crate::manager::add_export_tally(&mut self.export_policy_counters, peer, export_tally);

        if (!evpn_announce.is_empty() || !evpn_withdraw.is_empty())
            && let Err(failure) = self.try_send_and_commit_outbound_update(
                peer,
                OutboundCommitBatch {
                    evpn_announce: evpn_announce.into(),
                    evpn_withdraw,
                    ..OutboundCommitBatch::default()
                },
            )
        {
            if self.owing_send_failed(peer, bounded, failure) {
                warn!(%peer, "outbound channel full — EVPN update deferred");
            }
            return;
        }
        self.clear_exact_export_rejections(peer, stale);
    }
}

/// An inbound EVPN chunk's private fanout, parked at a receiver boundary.
pub(in crate::manager) struct PendingEvpnFanout {
    keys: HashSet<rustbgpd_wire::EvpnRouteKey>,
    peers: std::collections::VecDeque<PeerId>,
}

impl RibManager {
    /// One shared stage retains displaced OLD until every member's existing
    /// transaction has either admitted its sparse payload or captured retry.
    fn distribute_owned_evpn_group(
        &mut self,
        gid: usize,
        keys: &HashSet<rustbgpd_wire::EvpnRouteKey>,
        retries: Option<&mut Vec<PeerId>>,
        checkpoint: &mut impl FnMut(),
    ) {
        // A member that is refused, or that retains a recovery proof, costs
        // a table-sized capture or complete-feed build and commit. Such a
        // pass takes the readiness lane for its whole turn; a pass of clean
        // deltas serves it at each member boundary below.
        let table_sized = self.group_ribs.get(&gid).is_some_and(|group| {
            group.members.iter().any(|&peer| {
                self.dirty_peers.contains(&peer)
                    || self.force_outbound_peers.contains(&peer)
                    || self.outbound_channel_full(peer)
                    || self
                        .evpn_recovery_handle(peer)
                        .is_some_and(|handle| !self.evpn_recovery.is_dormant(handle))
            })
        });
        if table_sized {
            self.with_ingest_readiness(|manager| {
                manager.owned_evpn_group_pass(gid, keys, retries, checkpoint);
            });
        } else {
            self.owned_evpn_group_pass(gid, keys, retries, checkpoint);
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "keeps shared-inventory eligibility, complete-feed fallback and admitted-state commit in one transaction"
    )]
    fn owned_evpn_group_pass(
        &mut self,
        gid: usize,
        keys: &HashSet<rustbgpd_wire::EvpnRouteKey>,
        mut retries: Option<&mut Vec<PeerId>>,
        checkpoint: &mut impl FnMut(),
    ) {
        // A member whose complete feed is current at the stamp this staging
        // replaces renews it from its sparse delta payload alone.
        let stamp_before = self
            .group_ribs
            .get(&gid)
            .map_or(0, |group| group.evpn_table_stamp);
        let mut stage = self.stage_group_evpn_keys(gid, keys);
        let stamps = (
            stamp_before,
            self.group_ribs
                .get(&gid)
                .map_or(0, |group| group.evpn_table_stamp),
        );
        let staged_keys: std::sync::Arc<[rustbgpd_wire::EvpnRouteKey]> = stage
            .deltas
            .iter()
            .inspect(|_| checkpoint())
            .map(|delta| delta.key)
            .collect();
        let members: Vec<_> = self
            .group_ribs
            .get(&gid)
            .into_iter()
            .flat_map(|group| group.members.iter().copied())
            .collect();
        // Whether the staged table is complete: the member loop changes none.
        let mut table_complete = None;
        for peer in members {
            checkpoint();
            // One member's commit is the unit of this loop, as one receiver's
            // is in `evpn_fanout_step`: serve the read-only lane at each
            // member boundary. The drain is a no-op while an owner holds the
            // lane, and `checkpoint` was bound before this pass took its
            // owner, so a member skipped without a commit is served by the
            // live checkpoint.
            self.replacement_checkpoint_at("selection_evpn", false);
            let transition_elapsed = self
                .pending_clean_policy_transition
                .as_ref()
                .map(super::PendingCleanPolicyTransition::elapsed);
            self.drain_readiness_queries(transition_elapsed);
            if self.outbound_channel_gone(peer) {
                self.drop_gone_dirty_peer(peer);
                continue;
            }
            if self.evpn_recovery_reset_pending(peer) {
                self.retry_evpn_recovery_reset(peer);
                continue;
            }
            if self.dirty_peers.contains(&peer) || self.force_outbound_peers.contains(&peer) {
                // Keep actual OLD for every dirty member. Only a change to its
                // own export needs a full retry in this fanout's turn.
                if let Some(retries) = retries.as_deref_mut() {
                    let filter = self.member_rt_filter(peer);
                    if stage.deltas.iter().any(|delta| {
                        checkpoint();
                        delta
                            .for_member(
                                &self.group_ribs[&gid],
                                peer,
                                self.cluster_id,
                                filter.as_ref(),
                                self.peer_unexportable.get(&peer),
                            )
                            .is_some()
                    }) {
                        retries.push(peer);
                    }
                }
                self.capture_shared_evpn_before_deltas(peer, &stage.deltas);
                self.mark_outbound_dirty_inner(peer, false);
                continue;
            }
            self.apply_group_policy_counters(peer, &stage.evals);
            let filter = self.member_rt_filter(peer);
            let retained = self
                .evpn_recovery_handle(peer)
                .is_some_and(|handle| !self.evpn_recovery.is_dormant(handle));
            let group = &self.group_ribs[&gid];
            // Share the canonical changed inventory only when every new
            // entry is eligible and unchanged entries remain suppressed.
            // Retained recovery and narrower member views stay private.
            let shared_announce = (!retained
                && stage.deltas.iter().all(|delta| {
                    checkpoint();
                    delta.new.as_ref().is_none_or(|new| {
                        new.input.eligible(
                            &new.route,
                            peer,
                            group,
                            self.cluster_id,
                            filter.as_ref(),
                            None,
                        ) && (delta.changed_announce(group.is_ebgp).is_some()
                            || delta.old.as_ref().is_some_and(|old| {
                                old.input.eligible(
                                    &old.route,
                                    peer,
                                    group,
                                    self.cluster_id,
                                    filter.as_ref(),
                                    self.peer_unexportable.get(&peer),
                                )
                            }))
                    })
                }))
            .then(|| {
                std::sync::Arc::clone(stage.shared_announce.get_or_init(|| {
                    let mut routes = stage
                        .deltas
                        .iter()
                        .inspect(|_| checkpoint())
                        .filter_map(|delta| delta.changed_announce(group.is_ebgp))
                        .cloned()
                        .collect::<Vec<_>>();
                    routes.sort_unstable_by_key(crate::route::EvpnRibRoute::key);
                    routes.into()
                }))
            });
            let shared_group_encode = shared_announce
                .as_ref()
                .filter(|routes| !routes.is_empty())
                .map(|_| std::sync::Arc::clone(&stage.shared_encode));
            let mut announce = Vec::new();
            let mut withdraw = Vec::new();
            crate::manager::update_groups::emit_evpn_group_deltas_for_member_with_checkpoint(
                &self.group_ribs[&gid],
                &stage.deltas,
                peer,
                self.cluster_id,
                filter.as_ref(),
                self.peer_unexportable.get(&peer),
                &mut |route| {
                    if shared_announce.is_none() {
                        announce.push(route.clone());
                    }
                },
                &mut withdraw,
                checkpoint,
            );
            let sparse = retained
                .then(|| self.sparse_evpn_feed_seal(peer, gid, stamps, &staged_keys))
                .flatten();
            let complete = if let Some(seal) = sparse {
                // Current complete coverage plus this member's delta payload
                // stays complete. No inventory is walked; the admission is
                // still charged to the member's provenance ledger.
                Some(seal)
            } else if retained && self.outbound_operation_live(peer) {
                // A live whole-table operation: build no second feed. The
                // operation still owns actual OLD; the resync builds the feed.
                self.capture_shared_evpn_before_deltas(peer, &stage.deltas);
                self.complete_feed_deferred(peer);
                continue;
            } else if retained
                && (!announce.is_empty() || !withdraw.is_empty())
                && self.refuse_unwritable_complete_evpn_feed(peer, gid, &mut table_complete)
            {
                // The commit would refuse the feed for want of a writer
                // slot: build none, and leave the member as that refusal does.
                self.capture_shared_evpn_before_deltas(peer, &stage.deltas);
                self.mark_outbound_dirty_inner(peer, false);
                continue;
            } else if retained {
                // Full borrowed OLD proves coverage for successful clean
                // updates too, without replaying unchanged keys during debt.
                let Some(feed) = self.prepare_complete_evpn_feed_before_deltas(
                    peer,
                    gid,
                    Some(gid),
                    true,
                    &stage.deltas,
                ) else {
                    if let Some(handle) = self.evpn_recovery_handle(peer) {
                        self.evpn_recovery.fail_admission(handle);
                    }
                    self.mark_outbound_dirty_inner(peer, false);
                    self.retry_evpn_recovery_reset(peer);
                    continue;
                };
                announce = feed.announce;
                withdraw = feed.withdraw;
                Some(feed.seal)
            } else {
                if announce.is_empty()
                    && shared_announce
                        .as_ref()
                        .is_none_or(|routes| routes.is_empty())
                    && withdraw.is_empty()
                {
                    continue;
                }
                None
            };
            let announce = shared_announce.unwrap_or_else(|| announce.into());
            if self
                .try_send_and_commit_outbound_update_with_group_prior_and_otc_scope(
                    peer,
                    OutboundCommitBatch {
                        shared_group_encode,
                        evpn_announce: announce,
                        evpn_withdraw: withdraw,
                        evpn_complete_feed: complete,
                        ..OutboundCommitBatch::default()
                    },
                    crate::fast_hash::FastSet::default(),
                    None,
                    None,
                    None,
                    Some(&stage),
                )
                .is_err()
            {
                // Queue capacity can disappear after the opportunistic
                // pre-stage probe. The operation still owns actual OLD here.
                self.capture_shared_evpn_before_deltas(peer, &stage.deltas);
                self.mark_outbound_dirty_inner(peer, false);
            }
        }
        let readiness = self.replacement_readiness.clone();
        stage.retire_with(&mut |force| {
            super::super::replacement_readiness_checkpoint(&readiness, force);
        });
    }

    /// Storage preparation only. G2b must capture a late failed admission from
    /// these displaced entries; this pre-stage full-channel probe is merely
    /// opportunistic (another family can consume credit before EVPN fanout).
    #[expect(
        clippy::too_many_lines,
        reason = "shared staging retains displaced input and commits its matching route metadata together"
    )]
    pub(in crate::manager) fn stage_group_evpn_keys(
        &mut self,
        gid: usize,
        keys: &HashSet<rustbgpd_wire::EvpnRouteKey>,
    ) -> crate::manager::update_groups::EvpnGroupStageOutput {
        use crate::manager::update_groups::{
            EvpnGroupDelta, EvpnGroupEntry, EvpnGroupInput, EvpnGroupStageOutput,
        };
        let mut out = EvpnGroupStageOutput::default();
        let Some(group) = self
            .group_ribs
            .get(&gid)
            .filter(|group| group.owns_evpn_routes())
        else {
            return out;
        };
        // Production owns_evpn is false. Activation additionally needs the
        // sendable_evpn key bit, mixed-PCB exclusion, and the EVPN exclusion
        // in GroupKey::is_unicast_only for clean transitions, plus qualified
        // non-RTC admission, ownership transfer, views and counts.
        let begins: Vec<_> = group
            .members
            .iter()
            .copied()
            .filter(|member| {
                self.dirty_peers.contains(member)
                    || self.force_outbound_peers.contains(member)
                    || self.outbound_channel_full(*member)
            })
            .collect();
        self.capture_evpn_before_stage(gid, &begins);
        let readiness = self.replacement_readiness.clone();
        let mut checkpoint =
            || super::super::replacement_readiness_checkpoint_at(&readiness, "staging_evpn", false);
        let group = &self.group_ribs[&gid];
        let chain = group.export_chain.as_ref().map(PolicyChain::share);
        let mut singleton = HashSet::with_capacity(1);
        let mut ignored_otc = Vec::new();
        let mut denials = Vec::new();
        for key in keys {
            checkpoint();
            singleton.clear();
            singleton.insert(*key);
            let old = group.evpn_entry(key);
            let mut announce = Vec::new();
            let mut withdraw = Vec::new();
            Self::stage_evpn_routes_with_checkpoint(
                &self.loc_rib,
                &group.table,
                &self.peer_is_rr_client,
                &singleton,
                &mut super::ExportTarget::Group {
                    evals: &mut out.evals,
                    local_role: group.local_role,
                    otc_blocked: &mut ignored_otc,
                },
                group.is_ebgp,
                group.interpret_rfc1997,
                group.is_rr_client,
                self.cluster_id,
                Some(&group.sendable),
                Some(&group.llgr),
                chain.as_ref(),
                None,
                &mut announce,
                &mut withdraw,
                true, // Obtain the candidate even when policy hides an input change.
                Some((&mut self.attr_intern, &mut self.export_admission)),
                &mut checkpoint,
            );
            if let Some((label, rustbgpd_policy::PolicyAction::Deny, source)) =
                out.evals.take_last()
                && let Some(received) = self.loc_rib.get_evpn(key)
            {
                denials.push((
                    *key,
                    (source, label, received.extended_communities().to_vec()),
                ));
            }
            let new = announce.pop().map(|route| {
                let received = self
                    .loc_rib
                    .get_evpn(key)
                    .expect("staged EVPN source remains installed");
                EvpnGroupEntry {
                    route,
                    input: EvpnGroupInput {
                        attributes: std::sync::Arc::clone(&received.attributes),
                        source_is_rr_client: self
                            .peer_is_rr_client
                            .get(&received.peer)
                            .copied()
                            .unwrap_or(false),
                    },
                }
            });
            let unchanged = match (&old, &new) {
                (None, None) => true,
                (Some(old), Some(new)) => {
                    // Storage must refresh replay/reflection metadata even
                    // when ordinary private-path emission remains identical.
                    evpn_routes_equal(&old.route, &new.route)
                        && old.input == new.input
                        && old.route.origin_type == new.route.origin_type
                        && old.route.peer_router_id == new.route.peer_router_id
                        && old.route.link_local_next_hop == new.route.link_local_next_hop
                        && old.route.is_stale == new.route.is_stale
                        && old.route.is_llgr_stale == new.route.is_llgr_stale
                }
                _ => false,
            };
            if !unchanged {
                out.deltas.push(EvpnGroupDelta {
                    key: *key,
                    old,
                    new,
                });
            }
        }
        let table_stamp = if out.deltas.is_empty() {
            None
        } else {
            Some(self.next_evpn_table_stamp().unwrap_or(0))
        };
        let group = self
            .group_ribs
            .get_mut(&gid)
            .expect("staged group remains installed");
        out.deltas.sort_unstable_by_key(|delta| delta.key);
        for delta in &out.deltas {
            checkpoint();
            group.apply_evpn_delta(delta);
        }
        if let Some(stamp) = table_stamp {
            group.evpn_table_stamp = stamp;
        }
        group.replace_evpn_denials_with_checkpoint(keys, denials, &mut checkpoint);
        out
    }
}
