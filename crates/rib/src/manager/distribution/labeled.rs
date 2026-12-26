use super::export_memo::TypedExport;
use super::{
    Afi, HashSet, OutboundCommitBatch, PolicyChain, RibManager, RouteContext, Safi,
    labeled_route_family, labeled_routes_equal, route_type, should_suppress_ibgp_inner, warn,
};
use crate::PeerId;
use crate::loc_rib::labeled_tiebreak_orr;
use crate::route::{LabeledRibRoute, LabeledRibRouteKey};
use rustbgpd_wire::Prefix;

/// The wire AFI/SAFI pair for a labeled prefix identity.
fn labeled_afi_safi(key: &Prefix) -> (Afi, Safi) {
    let afi = match key {
        Prefix::V4(_) => Afi::Ipv4,
        Prefix::V6(_) => Afi::Ipv6,
    };
    (afi, Safi::LabeledUnicast)
}

impl RibManager {
    /// Whether Add-Path send is negotiated with `peer` for any
    /// labeled-unicast family (SAFI 4) with a non-zero configured `send_max`.
    pub(in crate::manager) fn peer_labeled_add_path_send(&self, peer: PeerId) -> bool {
        self.peer_add_path_send_families
            .get(&peer)
            .is_some_and(|families| {
                families.iter().any(|&family| {
                    family.1 == Safi::LabeledUnicast
                        && self.add_path_send_max_for_family(peer, family) > 0
                })
            })
    }

    /// Stage labeled-unicast announces and withdrawals for a set of
    /// affected prefix identities.
    ///
    /// ADR-0077 §4/§6 guardrail: the next-hop and MPLS label stack pass
    /// through reflection unchanged — the staged route carries the original
    /// `LabeledNlri` verbatim and transport never rewrites the labeled
    /// next-hop. Export policy matches on the IP prefix (honest — a labeled
    /// route IS an IP prefix) plus communities, large communities,
    /// `AS_PATH`, peer, and route type.
    ///
    /// `target` selects the consumer (the unicast `ExportTarget` pattern —
    /// ONE body, never copied): a concrete peer for live staging, or the
    /// explain dry run that records the gate ladder and counts nothing.
    /// Labeled-unicast has no update-group staging, so a `Group` target is
    /// never constructed for this body.
    ///
    /// When the target negotiated Add-Path send for the key's family (RFC
    /// 7911), up to `add_path_send_max` candidates per key are ranked — with
    /// the ORR vantage comparator when a vantage is resolved — and staged
    /// with outbound path IDs `1..=N`. Otherwise the single best is staged
    /// with `path_id = 0`.
    pub(in crate::manager) fn stage_labeled_routes(
        context: &crate::manager::VpnLabeledStagingContext<'_>,
        keys: &HashSet<Prefix>,
        target: &mut super::ExportTarget<'_>,
        labeled_announce: &mut Vec<LabeledRibRoute>,
        labeled_withdraw: &mut Vec<LabeledRibRouteKey>,
    ) {
        Self::stage_labeled_routes_with_checkpoint(
            context,
            keys,
            target,
            labeled_announce,
            labeled_withdraw,
            None,
            None,
            &mut || {},
        );
    }

    #[expect(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        reason = "labeled staging mirrors the VPN multipath/single-best distribution context for RR/export parity"
    )]
    pub(in crate::manager) fn stage_labeled_routes_with_checkpoint<S: std::hash::BuildHasher>(
        context: &crate::manager::VpnLabeledStagingContext<'_>,
        keys: &HashSet<Prefix, S>,
        target: &mut super::ExportTarget<'_>,
        labeled_announce: &mut Vec<LabeledRibRoute>,
        labeled_withdraw: &mut Vec<LabeledRibRouteKey>,
        mut retired_rejections: Option<&mut Vec<crate::update::ExactExportKey>>,
        mut partition: Option<&mut super::ExportIntern>,
        checkpoint: &mut impl FnMut(),
    ) {
        let mut export = None;
        let mut start_export = || TypedExport::new(partition.take(), keys.len());
        let checkpoint = std::cell::RefCell::new(checkpoint);
        let &crate::manager::VpnLabeledStagingContext {
            loc_rib,
            ref ribs,
            rib_out,
            peer_is_rr_client,
            target_is_ebgp,
            interpret_rfc1997,
            target_is_rr_client,
            cluster_id,
            sendable,
            llgr,
            orr_ctx,
            add_path_send_limits,
            add_path_send_families,
            export_pol,
            rejected,
            refused_path_id_max,
            force,
        } = context;
        let needs_as_path_string = export_pol.is_some_and(PolicyChain::requires_as_path_string);
        let split_horizon_peer = target.split_horizon_peer();
        let mut retire_refused = |key: &Prefix, min_path_id: u32, max_path_id: u32| {
            let (Some(rejected), Some(retired)) = (rejected, retired_rejections.as_deref_mut())
            else {
                return;
            };
            if min_path_id == 0 {
                let candidate = crate::update::ExactExportKey::Labeled(LabeledRibRouteKey {
                    prefix: *key,
                    path_id: 0,
                });
                if rejected.contains(&candidate) {
                    retired.push(candidate);
                }
            }
            for path_id in min_path_id.max(1)..=max_path_id {
                let candidate = crate::update::ExactExportKey::Labeled(LabeledRibRouteKey {
                    prefix: *key,
                    path_id,
                });
                if rejected.contains(&candidate) {
                    retired.push(candidate);
                }
            }
        };
        for key in keys {
            checkpoint.borrow_mut()();
            let family = labeled_afi_safi(key);
            let key_send_max = if add_path_send_families.contains(&family) {
                add_path_send_limits
                    .and_then(|limits| limits.get(&family).copied())
                    .unwrap_or(0)
            } else {
                0
            };
            let max_refused_path_id = if key_send_max > 0 {
                refused_path_id_max.min(key_send_max)
            } else {
                0
            };
            // Path IDs currently advertised for this identity — the diff
            // baseline for every withdraw decision below.
            let existing_path_ids = rib_out.labeled_path_ids_for_key(key);
            let mut withdraw_existing = |labeled_withdraw: &mut Vec<LabeledRibRouteKey>,
                                         existing: &[u32]| {
                for &path_id in existing {
                    checkpoint.borrow_mut()();
                    labeled_withdraw.push(LabeledRibRouteKey {
                        prefix: *key,
                        path_id,
                    });
                }
                retire_refused(key, 0, max_refused_path_id);
            };

            if !sendable.is_some_and(|f| f.contains(&family)) {
                target.gate(
                    "family",
                    "family_not_sendable",
                    crate::update::ExportGateVerdict::Stop,
                    || format!("peer cannot receive {} routes", super::family_label(family)),
                );
                withdraw_existing(labeled_withdraw, existing_path_ids);
                continue;
            }
            target.gate(
                "family",
                "family",
                crate::update::ExportGateVerdict::Pass,
                || format!("peer negotiated {}", super::family_label(family)),
            );

            if key_send_max > 0 {
                // The multipath arm stages a ranked top-N and is
                // not gate-traced per candidate — an explain dry run gets
                // this summary note instead of a per-rank ladder (same
                // carve-out as the VPN sibling).
                target.gate(
                    "add_path",
                    "add_path_send",
                    crate::update::ExportGateVerdict::NotApplicable,
                    || {
                        format!(
                            "peer negotiated Add-Path send for this family (up to \
                             {key_send_max} paths); the gate ladder explains single-best \
                             export only"
                        )
                    },
                );
                // Multi-path: collect the per-target candidate set (every
                // Adj-RIB-In entry for the identity, any received path ID,
                // that survives split horizon and RFC 4456 reflection),
                // rank it, and stage the top N with path IDs 1..=N.
                let mut candidates: Vec<&LabeledRibRoute> = ribs
                    .with_labeled()
                    .iter()
                    .copied()
                    .flat_map(|rib| {
                        checkpoint.borrow_mut()();
                        rib.iter_labeled_for_prefix(key)
                    })
                    .filter(|candidate| {
                        checkpoint.borrow_mut()();
                        split_horizon_peer != Some(candidate.peer)
                            && !should_suppress_ibgp_inner(
                                candidate.peer,
                                candidate.origin_type,
                                target_is_ebgp,
                                target_is_rr_client,
                                cluster_id,
                                peer_is_rr_client,
                            )
                    })
                    .collect();
                // Rank by the labeled best-path chain; an RFC 9107 ORR peer
                // with a resolved vantage ranks by the vantage's interior
                // cost to each candidate's next-hop (comparator swap only).
                match orr_ctx {
                    Some((orr_topology, orr_spf)) => candidates.sort_by(|a, b| {
                        checkpoint.borrow_mut()();
                        labeled_tiebreak_orr(
                            a,
                            b,
                            orr_spf.cost_to(orr_topology, a.next_hop),
                            orr_spf.cost_to(orr_topology, b.next_hop),
                        )
                    }),
                    None => candidates.sort_by(|a, b| {
                        checkpoint.borrow_mut()();
                        crate::loc_rib::labeled_tiebreak(a, b)
                    }),
                }

                let mut next_rank: u32 = 1;
                let limit = if key_send_max == u32::MAX {
                    usize::MAX
                } else {
                    key_send_max as usize
                };
                for candidate in &candidates {
                    checkpoint.borrow_mut()();
                    if (next_rank as usize) > limit {
                        break;
                    }

                    // RFC 9494 §4.3, per candidate — an LLGR-stale path
                    // must not occupy an Add-Path rank toward a non-LLGR
                    // eBGP peer. See `llgr_stale_export_suppressed`.
                    if super::llgr_stale_export_suppressed(
                        candidate.is_llgr_stale,
                        candidate.communities(),
                        family,
                        target_is_ebgp,
                        llgr,
                    ) {
                        continue;
                    }

                    if super::no_advertise_export_suppressed(candidate.communities()) {
                        continue;
                    }
                    // RFC 1997: NO_EXPORT/NO_EXPORT_SUBCONFED source-route
                    // suppression toward an eBGP target in honor mode (see
                    // `no_export_export_suppressed`; pre-policy only).
                    if super::no_export_export_suppressed(
                        candidate.communities(),
                        target_is_ebgp,
                        interpret_rfc1997,
                    ) {
                        continue;
                    }

                    let aspath_str = if needs_as_path_string {
                        candidate
                            .as_path()
                            .map_or_else(String::new, rustbgpd_wire::AsPath::to_aspath_string)
                    } else {
                        String::new()
                    };
                    let (peer_address, peer_asn, peer_group) = target.ctx_peer();
                    let ctx = || RouteContext {
                        prefix: Some(candidate.nlri.prefix),
                        next_hop: Some(candidate.next_hop),
                        extended_communities: candidate.extended_communities(),
                        communities: candidate.communities(),
                        large_communities: candidate.large_communities(),
                        as_path_str: &aspath_str,
                        as_path: candidate.as_path(),
                        as_path_len: candidate.as_path().map_or(0, rustbgpd_wire::AsPath::len),
                        origin_asn: candidate
                            .as_path()
                            .and_then(rustbgpd_wire::AsPath::origin_asn),
                        validation_state: rustbgpd_wire::RpkiValidation::NotFound,
                        aspa_state: rustbgpd_wire::AspaValidation::Unknown,
                        peer_address,
                        peer_asn,
                        peer_group,
                        route_type: Some(route_type(candidate.origin_type)),
                        family: Some(labeled_route_family(&candidate.nlri.prefix)),
                        evpn_route_type: None,
                        local_pref: candidate.local_pref_attr(),
                        med: candidate.med_attr(),
                    };
                    checkpoint.borrow_mut()();
                    let (result, evaluation) = target.evaluate_export_chain(export_pol, ctx);
                    checkpoint.borrow_mut()();
                    target.record_eval(&evaluation, candidate.peer);
                    if result.action != rustbgpd_policy::PolicyAction::Permit {
                        continue;
                    }

                    let mut modified = (*candidate).clone();
                    modified.is_llgr_stale |= candidate.attributes.summary().llgr_stale;
                    if !result.modifications.is_empty() {
                        checkpoint.borrow_mut()();
                        let nh = export.get_or_insert_with(&mut start_export).apply(
                            &mut modified.attributes,
                            &result.modifications,
                            &mut || checkpoint.borrow_mut()(),
                        );
                        // Evaluation applies no next-hop action to a labeled or VPN
                        // route: its labels are bound at the received next hop
                        // (RFC 8277 §3.2.2), which is therefore kept.
                        debug_assert!(nh.is_none(), "next-hop action reached a labeled/VPN export");
                        checkpoint.borrow_mut()();
                    }
                    if super::no_advertise_export_suppressed(modified.communities()) {
                        continue;
                    }
                    modified.path_id = next_rank;

                    let out_key = LabeledRibRouteKey {
                        prefix: *key,
                        path_id: next_rank,
                    };
                    if force
                        || rib_out.get_labeled(&out_key).is_none_or(|existing| {
                            !labeled_routes_equal(existing, &modified, target_is_ebgp)
                        })
                    {
                        checkpoint.borrow_mut()();
                        labeled_announce.push(modified);
                    }
                    next_rank += 1;
                }

                // Withdraw previously advertised path IDs outside the new
                // 1..next_rank set (including a stale single-best 0 entry).
                for &path_id in existing_path_ids {
                    checkpoint.borrow_mut()();
                    if path_id == 0 || path_id >= next_rank {
                        labeled_withdraw.push(LabeledRibRouteKey {
                            prefix: *key,
                            path_id,
                        });
                    }
                }
                drop(withdraw_existing);
                retire_refused(key, 0, 0);
                if next_rank <= max_refused_path_id {
                    retire_refused(key, next_rank, max_refused_path_id);
                }
                continue;
            }

            // Single-best. An RFC 9107 ORR peer with a resolved vantage
            // does NOT take the Loc-RIB best: the per-target candidate
            // set (every Adj-RIB-In entry for the key that survives split
            // horizon and RFC 4456 reflection) is ranked with the
            // vantage's interior cost to each candidate's next-hop. A
            // plain peer keeps the Loc-RIB best, unchanged.
            let best = if let Some((orr_topology, orr_spf)) = orr_ctx {
                let winner = ribs
                    .with_labeled()
                    .iter()
                    .copied()
                    .flat_map(|rib| {
                        checkpoint.borrow_mut()();
                        rib.iter_labeled_for_prefix(key)
                    })
                    .filter(|candidate| {
                        checkpoint.borrow_mut()();
                        split_horizon_peer != Some(candidate.peer)
                            && !should_suppress_ibgp_inner(
                                candidate.peer,
                                candidate.origin_type,
                                target_is_ebgp,
                                target_is_rr_client,
                                cluster_id,
                                peer_is_rr_client,
                            )
                    })
                    .min_by(|a, b| {
                        checkpoint.borrow_mut()();
                        labeled_tiebreak_orr(
                            a,
                            b,
                            orr_spf.cost_to(orr_topology, a.next_hop),
                            orr_spf.cost_to(orr_topology, b.next_hop),
                        )
                    });
                let Some(winner) = winner else {
                    target.gate(
                        "best_route",
                        "no_orr_candidate",
                        crate::update::ExportGateVerdict::Stop,
                        || {
                            "no candidate for this identity survives split-horizon / \
                             reflection filtering for this ORR peer"
                                .to_string()
                        },
                    );
                    withdraw_existing(labeled_withdraw, existing_path_ids);
                    continue;
                };
                target.gate(
                    "best_route",
                    "orr_vantage_best",
                    crate::update::ExportGateVerdict::Pass,
                    || format!("per-vantage best from {}", winner.peer),
                );
                winner
            } else {
                let Some(best) = loc_rib.get_labeled(key) else {
                    target.gate(
                        "best_route",
                        "no_best_route",
                        crate::update::ExportGateVerdict::Stop,
                        || "no best route exists for this labeled prefix identity".to_string(),
                    );
                    withdraw_existing(labeled_withdraw, existing_path_ids);
                    continue;
                };
                best
            };
            if let (Some(trace), None) = (target.trace(), orr_ctx) {
                trace.push(
                    "best_route",
                    super::route_type_label(route_type(best.origin_type)),
                    crate::update::ExportGateVerdict::Pass,
                    format!(
                        "{} (Loc-RIB best from {})",
                        super::route_type_message(route_type(best.origin_type)),
                        best.peer
                    ),
                );
            }
            if let Some(trace) = target.trace() {
                trace.best_peer = Some(best.peer);
                trace.best_route_type = Some(route_type(best.origin_type));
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
                target.gate(
                    "llgr",
                    "llgr_stale_suppressed",
                    crate::update::ExportGateVerdict::Stop,
                    || {
                        "LLGR-stale route suppressed toward an eBGP peer that did not \
                         advertise the Long-Lived Graceful Restart capability for this \
                         family (RFC 9494 §4.4)"
                            .to_string()
                    },
                );
                withdraw_existing(labeled_withdraw, existing_path_ids);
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
                        family,
                        target_is_ebgp,
                        llgr,
                    )
                },
            );

            // The two suppression checks below are no-ops for an ORR
            // winner (its candidate set is pre-filtered above); they
            // decide only for the Loc-RIB best of a plain peer.
            if split_horizon_peer == Some(best.peer) {
                target.gate(
                    "split_horizon",
                    "ibgp_split_horizon",
                    crate::update::ExportGateVerdict::Stop,
                    || {
                        "route is suppressed by split horizon because it originated from \
                         the target peer"
                            .to_string()
                    },
                );
                withdraw_existing(labeled_withdraw, existing_path_ids);
                continue;
            }
            target.gate(
                "split_horizon",
                "split_horizon",
                crate::update::ExportGateVerdict::Pass,
                || "route did not originate from the target peer".to_string(),
            );

            if should_suppress_ibgp_inner(
                best.peer,
                best.origin_type,
                target_is_ebgp,
                target_is_rr_client,
                cluster_id,
                peer_is_rr_client,
            ) {
                if let Some(trace) = target.trace() {
                    let (code, detail) = super::rr_suppression_reason(
                        best.peer,
                        best.origin_type,
                        target_is_ebgp,
                        target_is_rr_client,
                        cluster_id,
                        peer_is_rr_client,
                    );
                    trace.push(
                        "rr_reflection",
                        code,
                        crate::update::ExportGateVerdict::Stop,
                        detail.to_string(),
                    );
                }
                withdraw_existing(labeled_withdraw, existing_path_ids);
                continue;
            }
            target.gate(
                "rr_reflection",
                "rr_reflection",
                crate::update::ExportGateVerdict::Pass,
                || "iBGP split-horizon / RFC 4456 reflection rules permit this route".to_string(),
            );

            if super::no_advertise_export_suppressed(best.communities()) {
                target.gate(
                    "no_advertise",
                    "no_advertise_suppressed",
                    crate::update::ExportGateVerdict::Stop,
                    || {
                        "source route carries NO_ADVERTISE; RFC 1997 forbids advertising it"
                            .to_string()
                    },
                );
                withdraw_existing(labeled_withdraw, existing_path_ids);
                continue;
            }
            // RFC 1997: NO_EXPORT/NO_EXPORT_SUBCONFED — same pre-policy
            // source-route placement; no post-policy twin (policy-added
            // NO_EXPORT is delivered). See `no_export_export_suppressed`.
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
                        "source route carries NO_EXPORT (or NO_EXPORT_SUBCONFED); RFC 1997 \
                         forbids advertising it to an eBGP peer"
                            .to_string()
                    },
                );
                withdraw_existing(labeled_withdraw, existing_path_ids);
                continue;
            }

            let aspath_str = if needs_as_path_string {
                best.as_path()
                    .map_or_else(String::new, rustbgpd_wire::AsPath::to_aspath_string)
            } else {
                String::new()
            };
            let (peer_address, peer_asn, peer_group) = target.ctx_peer();
            let ctx = || RouteContext {
                prefix: Some(best.nlri.prefix),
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
                peer_address,
                peer_asn,
                peer_group,
                route_type: Some(route_type(best.origin_type)),
                family: Some(labeled_route_family(&best.nlri.prefix)),
                evpn_route_type: None,
                local_pref: best.local_pref_attr(),
                med: best.med_attr(),
            };
            checkpoint.borrow_mut()();
            let (result, evaluation) = target.evaluate_export_chain(export_pol, ctx);
            checkpoint.borrow_mut()();
            target.record_eval(&evaluation, best.peer);
            if let Some(trace) = target.trace() {
                trace.policy_label = trace.evaluated_label.take();
            }
            if result.action != rustbgpd_policy::PolicyAction::Permit {
                if let Some(trace) = target.trace() {
                    let label = trace.policy_label.clone().unwrap_or_default();
                    trace.push(
                        "export_policy",
                        "policy_denied",
                        crate::update::ExportGateVerdict::Stop,
                        format!("export policy {label:?} denied this route"),
                    );
                }
                withdraw_existing(labeled_withdraw, existing_path_ids);
                continue;
            }
            if let Some(trace) = target.trace() {
                // Record staged modifications only after the Permit above — a
                // denied route carries none (mirrors the unicast/VPN arms).
                trace.modifications = super::effective_explain_modifications(
                    result.modifications.clone(),
                    &mut trace.gates,
                    best.is_llgr_stale,
                    best.communities(),
                    family,
                    target_is_ebgp,
                    llgr,
                );
                match trace.policy_label.clone() {
                    Some(label) => trace.push(
                        "export_policy",
                        "policy_permitted",
                        crate::update::ExportGateVerdict::Pass,
                        format!("export policy {label:?} permitted this route"),
                    ),
                    None => trace.push(
                        "export_policy",
                        "export_policy",
                        crate::update::ExportGateVerdict::NotApplicable,
                        "no export policy configured (default permit)".to_string(),
                    ),
                }
            }

            let mut modified = best.clone();
            modified.is_llgr_stale |= best.attributes.summary().llgr_stale;
            if !result.modifications.is_empty() {
                checkpoint.borrow_mut()();
                let nh = export.get_or_insert_with(&mut start_export).apply(
                    &mut modified.attributes,
                    &result.modifications,
                    &mut || checkpoint.borrow_mut()(),
                );
                // Evaluation applies no next-hop action to a labeled or VPN
                // route: its labels are bound at the received next hop
                // (RFC 8277 §3.2.2), which is therefore kept.
                debug_assert!(nh.is_none(), "next-hop action reached a labeled/VPN export");
                checkpoint.borrow_mut()();
            }
            if super::no_advertise_export_suppressed(modified.communities()) {
                target.gate(
                    "no_advertise",
                    "no_advertise_policy_suppressed",
                    crate::update::ExportGateVerdict::Stop,
                    || {
                        "export policy produced NO_ADVERTISE; RFC 1997 forbids advertising it"
                            .to_string()
                    },
                );
                withdraw_existing(labeled_withdraw, existing_path_ids);
                continue;
            }
            modified.path_id = 0;

            let out_key = LabeledRibRouteKey {
                prefix: *key,
                path_id: 0,
            };
            if force
                || rib_out.get_labeled(&out_key).is_none_or(|existing| {
                    !labeled_routes_equal(existing, &modified, target_is_ebgp)
                })
            {
                if let Some(trace) = target.trace() {
                    trace.staged_next_hop = Some(modified.next_hop);
                    trace.staged_path_id = modified.path_id;
                    trace.suppressed_identical = false;
                    trace.push(
                        "adj_rib_out",
                        "staged_announce",
                        crate::update::ExportGateVerdict::Pass,
                        if rib_out.get_labeled(&out_key).is_some() {
                            "staged route differs from the advertised state — would re-announce"
                                .to_string()
                        } else {
                            "identity not yet advertised to this peer — would announce".to_string()
                        },
                    );
                }
                checkpoint.borrow_mut()();
                labeled_announce.push(modified);
            } else if let Some(trace) = target.trace() {
                trace.staged_next_hop = Some(modified.next_hop);
                trace.staged_path_id = modified.path_id;
                trace.suppressed_identical = true;
                trace.push(
                    "adj_rib_out",
                    "already_advertised",
                    crate::update::ExportGateVerdict::Pass,
                    "identical route already advertised — Adj-RIB-Out in sync, no \
                     re-announcement; remote acceptance is not observable"
                        .to_string(),
                );
            }

            // Clean up stale multi-path entries if this identity was
            // previously advertised via Add-Path and is now single-best.
            for &path_id in existing_path_ids {
                checkpoint.borrow_mut()();
                if path_id != 0 {
                    labeled_withdraw.push(LabeledRibRouteKey {
                        prefix: *key,
                        path_id,
                    });
                }
            }
        }
        if let Some(export) = export {
            export.retire(checkpoint.into_inner());
        }
    }

    /// Recompute Loc-RIB best path and distribute changes for
    /// labeled-unicast routes.
    ///
    /// The selected route is reflected as received: MPLS label stack and
    /// next-hop pass through unchanged (ADR-0077 §4/§6), with ordinary BGP
    /// attribute handling applied by transport. Selection and staging
    /// operate per prefix identity — received Add-Path path IDs are
    /// distinct Adj-RIB-In entries but collapse into one candidate set per
    /// identity.
    ///
    /// `source` names the peer whose received UPDATE produced `affected`,
    /// and only that caller passes it: nothing but that peer's entries for
    /// the affected path IDs changed. A key whose stored best is not among
    /// them is then selected from those entries and the stored best alone;
    /// no untouched path can win, since the stored best was the minimum of
    /// them. A challenger that ties the stored best leaves it selected; two
    /// live handles on one endpoint are ordered by the immutable peer handle
    /// after the endpoint and path identifier, matching a full rescan. Every
    /// other caller passes `None` and each key is selected from all of its
    /// stored paths.
    #[expect(
        clippy::too_many_lines,
        reason = "labeled recompute keeps loc-rib selection and per-peer ORR/Add-Path staging together"
    )]
    pub(in crate::manager) fn recompute_and_distribute_labeled(
        &mut self,
        affected: &HashSet<LabeledRibRouteKey>,
        source: Option<super::ReceiveSource>,
    ) {
        let readiness = self.replacement_readiness.clone();
        let mut checkpoint = || {
            super::super::replacement_readiness_checkpoint_at(
                &readiness,
                "selection_labeled",
                false,
            );
        };
        checkpoint();
        if !affected.is_empty() {
            self.advance_table_pages_except_flowspec();
        }
        self.record_deferred_labeled(affected);
        // A filtered subset of `affected`, reserved under an owner.
        let mut affected_nlri: HashSet<Prefix> = HashSet::with_capacity(if readiness.is_some() {
            affected.len()
        } else {
            0
        });
        #[cfg(test)]
        let reserved_input = affected_nlri.capacity();
        affected_nlri.extend(
            affected
                .iter()
                .inspect(|_| checkpoint())
                .filter(|key| !self.selection_deferred(key.afi_safi()))
                .map(|key| key.prefix),
        );
        #[cfg(test)]
        crate::orr::rebuild_growth::record_owned_set(
            "selected_labeled",
            readiness.is_some(),
            reserved_input,
            &affected_nlri,
        );

        // The source's changed path IDs, grouped by key. Filled when the
        // first key needs it; a few IDs stay off the heap.
        let mut touched: smallvec::SmallVec<[(Prefix, u32); 4]> = smallvec::SmallVec::new();
        // The one changed path of a single-route UPDATE, the common case.
        let only = (affected.len() == 1)
            .then(|| affected.iter().next())
            .flatten();

        // Changed keys are a subset of the selected inputs: an owner
        // reserves them so inserts never rehash between checkpoints.
        let mut changed_keys: HashSet<Prefix> = HashSet::with_capacity(if readiness.is_some() {
            affected_nlri.len()
        } else {
            0
        });
        #[cfg(test)]
        let reserved = changed_keys.capacity();
        let mut labeled_ribs = None;
        for key in &affected_nlri {
            checkpoint();
            let path = |path_id| LabeledRibRouteKey {
                prefix: *key,
                path_id,
            };
            // The source's rib, when this UPDATE left the stored best alone.
            let source_rib = source.and_then(|super::ReceiveSource { peer, .. }| {
                let best = self.loc_rib.get_labeled(key)?;
                if best.peer == peer
                    && only.map_or_else(
                        || affected.contains(&path(best.path_id)),
                        |only| only.path_id == best.path_id,
                    )
                {
                    return None;
                }
                self.ribs.get(&peer)
            });
            let changed = if let Some(rib) = source_rib {
                // A withdraw-only UPDATE removed every path it changed:
                // none of them is left to read.
                let changed_paths: &[(Prefix, u32)] =
                    if source.is_some_and(|source| source.withdraw_only) {
                        &[]
                    } else {
                        if touched.is_empty() {
                            touched.extend(
                                affected
                                    .iter()
                                    .inspect(|_| checkpoint())
                                    .map(|key| (key.prefix, key.path_id)),
                            );
                            touched.sort_unstable();
                        }
                        let first = touched.partition_point(|(touched_key, _)| touched_key < key);
                        &touched[first..]
                    };
                let challengers = changed_paths
                    .iter()
                    .take_while(|(touched_key, _)| touched_key == key)
                    .filter_map(|&(_, path_id)| rib.get_labeled(&path(path_id)))
                    .inspect(|_| checkpoint());
                self.loc_rib.challenge_labeled(*key, challengers)
            } else {
                let labeled_ribs = labeled_ribs.get_or_insert_with(|| {
                    self.ribs
                        .values()
                        .filter(|rib| rib.labeled_len() > 0)
                        .collect::<Vec<_>>()
                });
                // Collected first: selecting straight from the nested
                // iterator measured slower for a key with one stored path.
                let candidates: Vec<&LabeledRibRoute> = labeled_ribs
                    .iter()
                    .copied()
                    .inspect(|_| checkpoint())
                    .flat_map(|rib| rib.iter_labeled_for_prefix(key))
                    .inspect(|_| checkpoint())
                    .collect();
                self.loc_rib.recompute_labeled(*key, candidates.into_iter())
            };
            if changed {
                changed_keys.insert(*key);
            }
        }

        #[cfg(test)]
        crate::orr::rebuild_growth::record_owned_set(
            "changed_keys_labeled",
            readiness.is_some(),
            reserved,
            &changed_keys,
        );
        // An RFC 9107 ORR peer selects from the per-target candidate set,
        // not the Loc-RIB best — a candidate change that leaves the
        // Loc-RIB best untouched can still flip a vantage best, so
        // ORR-bound peers stage every affected key (the labeled parallel
        // of the unicast `all_affected` inclusion in `distribute_changes`).
        // Add-Path-send peers need the same widening: a non-best candidate
        // change can alter the staged top-N set.
        let any_widened_peer = self.outbound_peers.keys().any(|peer| {
            checkpoint();
            self.peer_orr_vantage
                .get(peer)
                .is_some_and(|vantage| self.orr.spf.contains_key(vantage))
                || self.peer_labeled_add_path_send(*peer)
        });
        // Receivers that owe a labeled family whole stage and mark nothing
        // in the loop below: the pass logs its prefixes for their cursors
        // once, here, before the unchanged winners are left out.
        self.log_owed_labeled_rows(&affected_nlri);
        if changed_keys.is_empty() && !any_widened_peer {
            self.cap_owed_labeled_rows();
            super::super::retire_hash_set(&mut affected_nlri, &mut checkpoint);
            return;
        }

        if !changed_keys.is_empty() {
            crate::manager::helpers::set_loc_rib_prefixes(
                &self.metrics,
                crate::manager::helpers::LABELED_FAMILIES,
                self.loc_rib.family_lens().labeled,
            );
        }

        let peers: Vec<PeerId> = self
            .outbound_peers
            .keys()
            .inspect(|_| checkpoint())
            .copied()
            .collect();
        // Per key set a peer may stage: the AFIs it carries.
        let mut carried_afis = [None, None];
        for peer in peers {
            checkpoint();
            if self.outbound_channel_gone(peer) {
                self.drop_gone_dirty_peer(peer);
                continue;
            }
            // A peer bound to a vantage that resolved this pass takes the
            // per-vantage best; an unresolved vantage silently falls back
            // to the standard Loc-RIB best (same shape as unicast).
            let orr_resolved = self
                .peer_orr_vantage
                .get(&peer)
                .is_some_and(|vantage| self.orr.spf.contains_key(vantage));
            let peer_add_path = self.peer_labeled_add_path_send(peer);
            let staged_keys = if orr_resolved || peer_add_path {
                &affected_nlri
            } else {
                &changed_keys
            };
            let sendable = self.peer_sendable_families.get(&peer).cloned();
            let llgr = self.peer_advertised_llgr_families.get(&peer).cloned();
            if !staged_keys.iter().any(|key| {
                sendable
                    .as_ref()
                    .is_some_and(|families| families.contains(&labeled_afi_safi(key)))
            }) {
                continue;
            }
            // The owed-key gate: an owing AFI marks its keys; a streaming
            // one stages within the peer's remaining credit and owes the
            // rest. Outside its scope, a peer without credit stages nothing
            // (its resync covers this pass); unrelated churn leaves it clean.
            let (staged_keys, budget) = match self.owing_keyed_pass(
                peer,
                staged_keys,
                [
                    crate::manager::outbound_owing::OwedFamily::IPV4_LABELED,
                    crate::manager::outbound_owing::OwedFamily::IPV6_LABELED,
                ],
                |key| usize::from(matches!(key, Prefix::V6(_))),
                |key| crate::manager::outbound_owing::OwedKey::Labeled(*key),
                &mut carried_afis[usize::from(orr_resolved || peer_add_path)],
            ) {
                crate::manager::outbound_owing::KeyedPass::Preflight => {
                    if self.outbound_preflight_refused(peer) {
                        continue;
                    }
                    (std::borrow::Cow::Borrowed(staged_keys), usize::MAX)
                }
                crate::manager::outbound_owing::KeyedPass::Stage { keys, budget } => (keys, budget),
                crate::manager::outbound_owing::KeyedPass::Skip => continue,
            };
            let bounded = budget != usize::MAX;
            // A key holds at most a withdrawal and an announcement per path.
            let rows_per_key = self.owing_rows_per_key(
                peer,
                peer_add_path,
                &[
                    (Afi::Ipv4, Safi::LabeledUnicast),
                    (Afi::Ipv6, Safi::LabeledUnicast),
                ],
            );
            let budget = crate::manager::outbound_owing::pass_budget(
                staged_keys.len(),
                rows_per_key,
                budget,
            );
            let staged_keys = staged_keys.as_ref();
            self.note_outbound_staging(peer);
            let orr_ctx = self
                .peer_orr_vantage
                .get(&peer)
                .and_then(|vantage| self.orr.spf.get(vantage))
                .map(|spf| (&self.orr.topology, spf));

            let target_is_ebgp = self.peer_is_ebgp.get(&peer).copied().unwrap_or(true);
            let interpret_rfc1997 = self.peer_interpret_rfc1997.contains(&peer);
            let target_is_rr_client = self.peer_is_rr_client.get(&peer).copied().unwrap_or(false);
            let target_peer_asn = self.peer_asn.get(&peer).copied();
            let target_peer_group = self.peer_group.get(&peer).map(String::as_str);
            let export_pol = self
                .export_policy_for(peer)
                .map(rustbgpd_policy::PolicyChain::share);
            let add_path_send_families = self
                .peer_add_path_send_families
                .get(&peer)
                .cloned()
                .unwrap_or_default();
            let target_peer_label = peer.label();
            let metrics = self.metrics.clone();

            let loc_rib_len = self.loc_rib.len();
            let rib_out = self
                .adj_ribs_out
                .entry(peer)
                .or_insert_with(|| crate::adj_rib_out::AdjRibOut::with_hint(peer, loc_rib_len));
            let mut export_tally = crate::update::NeighborPolicyStats::default();
            let policy_stats = &mut export_tally;

            let context = crate::manager::VpnLabeledStagingContext {
                loc_rib: &self.loc_rib,
                ribs: crate::manager::StagingRibs::new(&self.ribs),
                rib_out,
                peer_is_rr_client: &self.peer_is_rr_client,
                target_is_ebgp,
                interpret_rfc1997,
                target_is_rr_client,
                cluster_id: self.cluster_id,
                sendable: sendable.as_ref(),
                llgr: llgr.as_ref(),
                orr_ctx,
                add_path_send_limits: self.peer_add_path_send_limits.get(&peer),
                add_path_send_families: &add_path_send_families,
                export_pol: export_pol.as_ref(),
                rejected: self.peer_unexportable.get(&peer),
                refused_path_id_max: self.refused_path_id_max,
                force: false,
            };

            let mut labeled_announce = Vec::new();
            let mut labeled_withdraw = Vec::new();
            let mut retired_rejections = Vec::new();
            let mut target = super::ExportTarget::Peer {
                peer,
                peer_asn: target_peer_asn,
                peer_group: target_peer_group,
                metrics: &metrics,
                policy_stats: &mut *policy_stats,
                peer_label: &target_peer_label,
            };
            let unstaged =
                crate::manager::outbound_owing::stage_within_budget(staged_keys, budget, |keys| {
                    let before = labeled_announce.len() + labeled_withdraw.len();
                    Self::stage_labeled_routes_with_checkpoint(
                        &context,
                        keys,
                        &mut target,
                        &mut labeled_announce,
                        &mut labeled_withdraw,
                        Some(&mut retired_rejections),
                        Some(&mut self.export_intern),
                        &mut checkpoint,
                    );
                    labeled_announce.len() + labeled_withdraw.len() - before
                });
            crate::manager::add_export_tally(&mut self.export_policy_counters, peer, export_tally);
            self.mark_owed(
                peer,
                unstaged
                    .iter()
                    .map(|key| crate::manager::outbound_owing::OwedKey::Labeled(*key)),
            );

            let committed = if !labeled_announce.is_empty() || !labeled_withdraw.is_empty() {
                match self.try_send_and_commit_outbound_update(
                    peer,
                    OutboundCommitBatch {
                        labeled_announce,
                        labeled_withdraw,
                        ..OutboundCommitBatch::default()
                    },
                ) {
                    Ok(()) => true,
                    Err(failure) => {
                        if self.owing_send_failed(peer, bounded, failure) {
                            warn!(%peer, "outbound channel full — labeled update deferred");
                        }
                        false
                    }
                }
            } else {
                true
            };
            if committed && !retired_rejections.is_empty() {
                self.clear_exact_export_rejections(peer, retired_rejections);
            }
        }
        // After the receiver loop, as for unicast: an evicted receiver's
        // resync is a unit of the dirty ring, never part of this pass.
        self.cap_owed_labeled_rows();
        super::super::retire_hash_set(&mut changed_keys, &mut checkpoint);
        super::super::retire_hash_set(&mut affected_nlri, &mut checkpoint);
    }
}
