use super::export_memo::TypedExport;
use super::{AdjRibIn, LOCAL_PEER, RibCommandError};
use super::{
    Afi, HashSet, OutboundCommitBatch, PolicyChain, RibManager, RouteContext, Safi, route_type,
    should_suppress_ibgp_inner, vpn_route_family, vpn_routes_equal_for_target, warn,
};
use crate::PeerId;
use crate::adj_rib_out::AdjRibOut;
use crate::fast_hash::{AddrMap, FastMap};
use crate::loc_rib::vpn_cmp_chain;
use crate::manager::is_constrained_target;
use crate::manager::update_groups::{GroupEvalAccumulator, GroupRibOut, rt_passes};
use crate::route::{VpnRibRoute, VpnRibRouteKey};
use crate::update::{ExactExportKey, OutboundRouteUpdate, SharedGroupEncode};
use rustbgpd_policy::PolicyAction;
use rustbgpd_wire::{ExtendedCommunity, VpnAddressFamily, VpnRouteKey};
use std::sync::Arc;

impl RibManager {
    pub(in crate::manager) fn inject_vpn(
        &mut self,
        local: crate::route::LocalVpnRoute,
    ) -> Result<(), RibCommandError> {
        let mut route = VpnRibRoute::try_from(local)?;
        let key = route.key();
        self.attr_intern.intern(&mut route.attributes);
        let replaced = self
            .ribs
            .entry(LOCAL_PEER)
            .or_insert_with(|| AdjRibIn::new(LOCAL_PEER))
            .insert_vpn(route);
        self.recompute_vpn_keys(&HashSet::from([key]));
        self.defer_attr_gc(usize::from(replaced));
        self.sync_attr_intern_gauge();
        Ok(())
    }

    pub(in crate::manager) fn withdraw_vpn(
        &mut self,
        nlri_key: VpnRouteKey,
    ) -> Result<(), RibCommandError> {
        let key = VpnRibRouteKey {
            nlri_key,
            path_id: 0,
        };
        if !self
            .ribs
            .get_mut(&LOCAL_PEER)
            .is_some_and(|rib| rib.withdraw_vpn(&key))
        {
            return Err(RibCommandError::not_found(format!(
                "local VPN route {nlri_key:?} not found"
            )));
        }
        self.recompute_and_distribute_vpn_inner(&HashSet::from([key.clone()]), None, None, true);
        self.retire_exact_export_rejections([ExactExportKey::Vpn(key)]);
        self.defer_attr_gc(1);
        self.sync_attr_intern_gauge();
        Ok(())
    }
}

impl RibManager {
    /// Whether an outbound VPN withdrawal must wait for an armed selection hold.
    /// That of a local route does not: its SID goes away. The peer's own row
    /// says whose route it has. A member of an update group has no such row,
    /// but it only has best routes, and a local one that was removed during
    /// the hold has left the Loc-RIB.
    pub(in crate::manager) fn vpn_withdrawal_held(
        &self,
        peer: PeerId,
        key: &VpnRibRouteKey,
    ) -> bool {
        if !self.selection_deferred(key.afi_safi()) {
            return false;
        }
        match self
            .adj_ribs_out
            .get(&peer)
            .and_then(|rib| rib.get_vpn(key))
        {
            Some(old) => old.peer != LOCAL_PEER,
            None => self.loc_rib.get_vpn(&key.nlri_key).is_some(),
        }
    }

    /// A local route that is withdrawn during the hold can have a received one
    /// behind it, and a peer with its own ranking then gets that one under the
    /// same path ID. The hold keeps the announcement back. Withdraw the local
    /// path instead, and leave the other paths as they are: the release
    /// selects the key again for every peer.
    pub(super) fn withdraw_replaced_local_vpn_rows(
        &self,
        peer: PeerId,
        batch: &mut super::OutboundCommitBatch<'_>,
    ) {
        if batch.vpn_announce.is_empty() || !self.selection_deferred_any() {
            return;
        }
        let gone = |key: &VpnRibRouteKey| {
            let local = VpnRibRouteKey {
                nlri_key: key.nlri_key,
                path_id: 0,
            };
            let old = self
                .adj_ribs_out
                .get(&peer)
                .and_then(|rib| rib.get_vpn(key));
            old.is_some_and(|old| old.peer == LOCAL_PEER)
                && (self.ribs.get(&LOCAL_PEER)).is_none_or(|rib| rib.get_vpn(&local).is_none())
        };
        let replaced: Vec<_> = (batch.vpn_announce.iter())
            .inspect(|_| self.replacement_checkpoint(false))
            .filter(|route| self.selection_deferred(route.afi_safi()))
            .map(VpnRibRoute::key)
            .filter(gone)
            .collect();
        if replaced.is_empty() {
            return;
        }
        let kept: Vec<_> = (batch.vpn_announce.iter())
            .filter(|route| !self.selection_deferred(route.afi_safi()))
            .cloned()
            .collect();
        batch.vpn_announce = kept.into();
        batch.vpn_withdraw.extend(replaced);
        batch
            .vpn_withdraw
            .retain(|key| !self.vpn_withdrawal_held(peer, key));
    }
}

/// The wire AFI/SAFI pair for a VPN RD+prefix identity.
fn vpn_afi_safi(key: &VpnRouteKey) -> (Afi, Safi) {
    let afi = match key.prefix.family() {
        VpnAddressFamily::V4 => Afi::Ipv4,
        VpnAddressFamily::V6 => Afi::Ipv6,
    };
    (afi, Safi::MplsVpn)
}

/// The rows of a move that have the same route targets.
#[derive(Default)]
struct Targets {
    /// Sorted, each once, without the communities that no interest matches.
    rts: Vec<ExtendedCommunity>,
    /// Rows of the new table per source and family, and its denials.
    permits: AddrMap<PeerId, [i64; 2]>,
    denials: GroupEvalAccumulator,
    announce: Vec<VpnRibRouteKey>,
    withdraw: Vec<(VpnRibRouteKey, PeerId)>,
}

/// What clients that want the same rows are sent.
#[derive(Default)]
struct View {
    /// Its targets with a row to announce or withdraw.
    changed: Vec<usize>,
    total: [i64; 2],
    own: AddrMap<PeerId, [i64; 2]>,
    evals: GroupEvalAccumulator,
    /// Filled for the first client that has room for it.
    announce: Arc<Vec<VpnRibRoute>>,
    encode: Arc<SharedGroupEncode>,
}

#[derive(Default)]
pub(super) struct Reload {
    /// Both tables, read once for all clients.
    targets: Vec<Targets>,
    views: Vec<View>,
    /// The view of each list of targets.
    by_targets: FastMap<Vec<usize>, usize>,
    /// The view of each received interest.
    interests: Vec<(Option<crate::manager::RtcMembership>, usize)>,
    /// The view of each client.
    members: AddrMap<PeerId, usize>,
    /// One per encoding and limit.
    lengths: Vec<Lengths>,
    /// Memory of the lists of rows, and of the keys of the clients that move.
    queued_bytes: usize,
    /// Route target sets that the interests were compared with.
    compared: usize,
}

impl Reload {
    /// Count the withdrawals of a client that moves. A refused one holds none.
    pub(super) fn count_withdrawals<'a>(
        &mut self,
        updates: impl Iterator<Item = &'a OutboundRouteUpdate>,
    ) {
        self.queued_bytes += updates
            .map(|update| std::mem::size_of_val(update.vpn_withdraw.as_slice()))
            .sum::<usize>();
    }

    fn view(&self, peer: PeerId) -> Option<&View> {
        Some(&self.views[*self.members.get(&peer)?])
    }

    fn changed(&self, peer: PeerId) -> impl Iterator<Item = &Targets> {
        let view = self.view(peer).into_iter();
        view.flat_map(|view| view.changed.iter().map(|&i| &self.targets[i]))
    }

    /// Advertised rows per family, for a client with a route target filter.
    /// Either all clients of a group have one or none.
    pub(super) fn counts(&self, peer: PeerId) -> Option<[i64; 2]> {
        self.interests.first()?.0.as_ref()?;
        let view = self.view(peer)?;
        let [v4, v6] = view.own.get(&peer).copied().unwrap_or_default();
        Some([view.total[0] - v4, view.total[1] - v6])
    }

    pub(super) fn evals(&self, peer: PeerId) -> Option<&GroupEvalAccumulator> {
        Some(&self.view(peer)?.evals)
    }

    pub(super) fn announces(&self, peer: PeerId) -> bool {
        self.changed(peer).any(|t| !t.announce.is_empty())
    }

    /// Whether the staged comparison has something for `peer`. Its own
    /// withdrawals are not sent.
    pub(super) fn sends(&self, peer: PeerId) -> bool {
        self.announces(peer) || self.withdrawn(peer).next().is_some()
    }

    fn withdrawn(&self, peer: PeerId) -> impl Iterator<Item = &VpnRibRouteKey> {
        let rows = self.changed(peer).flat_map(|t| &t.withdraw);
        rows.filter(move |(_, source)| *source != peer)
            .map(|(key, _)| key)
    }
}

/// The message lengths of a VPN table in one encoding.
struct Lengths {
    encoder: Arc<dyn crate::update::ExactExportSnapshot>,
    /// Of the rows that `encoder` accepts.
    longest: Option<usize>,
    /// Another client may not want these rows, or may have a higher limit.
    refused: Vec<VpnRibRoute>,
}

impl Lengths {
    fn measure(
        peer: PeerId,
        table: &AdjRibOut,
        encoder: &Arc<dyn crate::update::ExactExportSnapshot>,
        checkpoint: &mut dyn FnMut(),
    ) -> Self {
        let candidates: Vec<_> = table
            .iter_vpn()
            .inspect(|_| checkpoint())
            .map(crate::update::ExactExportCandidate::Vpn)
            .collect();
        let (results, _) = super::probe_exact_export_announcements(
            peer,
            encoder.as_ref(),
            &candidates,
            checkpoint,
        );
        let mut lengths = Self {
            encoder: Arc::clone(encoder),
            longest: None,
            refused: Vec::new(),
        };
        for (row, result) in table.iter_vpn().zip(results) {
            checkpoint();
            match result {
                Ok(fits) => lengths.longest = lengths.longest.max(Some(fits.encoded_len)),
                Err(_) => lengths.refused.push(row.clone()),
            }
        }
        lengths
    }
}

/// Whether the clients of `old` that want `row` have it as it is. The route
/// targets are those that the source sent, so a policy does not change them.
fn holds_vpn(old: &GroupRibOut, row: &VpnRibRoute) -> bool {
    old.table
        .get_vpn(&row.key())
        .is_some_and(|prior| vpn_routes_equal_for_target(prior, row, false))
}

/// The most route target sets that one step compares with interests. With
/// one set per VPN route, 100,000 routes leave room for 64 interests. Those
/// of clients that then stay out of the step for want of room count too.
const MAX_COMPARED_TARGETS: usize = 6_400_000;

#[cfg(test)]
thread_local! {
    /// Lets a test reach the limit with small tables.
    pub(in crate::manager) static TEST_MAX_COMPARED_TARGETS: std::cell::Cell<usize> =
        const { std::cell::Cell::new(MAX_COMPARED_TARGETS) };
}

fn max_compared_targets() -> usize {
    #[cfg(test)]
    return TEST_MAX_COMPARED_TARGETS.get();
    #[cfg(not(test))]
    MAX_COMPARED_TARGETS
}

impl RibManager {
    /// Read both tables once, and sort their rows by route targets. The policy
    /// can change attributes or deny a winner, not replace its source.
    fn compare_reload_vpn(&self, old: &GroupRibOut, new: &GroupRibOut) -> Vec<Targets> {
        let mut all: Vec<Targets> = Vec::new();
        let mut index = FastMap::<Vec<ExtendedCommunity>, usize>::default();
        let mut rts = Vec::new();
        let mut at = |all: &mut Vec<Targets>, communities: &[ExtendedCommunity]| {
            self.replacement_checkpoint(false);
            rts.clear();
            if new.rtc_negotiated() {
                let communities = communities.iter().copied();
                rts.extend(communities.filter(|&c| is_constrained_target(c)));
                rts.sort_unstable_by_key(|rt| rt.as_u64());
                rts.dedup();
            }
            index.get(&rts).copied().unwrap_or_else(|| {
                index.insert(rts.clone(), all.len());
                all.push(Targets {
                    rts: rts.clone(),
                    ..Targets::default()
                });
                all.len() - 1
            })
        };
        for row in new.table.iter_vpn() {
            let i = at(&mut all, new.vpn_rt_ecs(row));
            let slot = usize::from(vpn_afi_safi(&row.nlri.key()).0 == Afi::Ipv6);
            all[i].permits.entry(row.peer).or_default()[slot] += 1;
            if !holds_vpn(old, row) {
                all[i].announce.push(row.key());
            }
        }
        for row in old.table.iter_vpn() {
            let i = at(&mut all, old.vpn_rt_ecs(row));
            if new.table.get_vpn(&row.key()).is_none() {
                all[i].withdraw.push((row.key(), row.peer));
            }
        }
        for (source, label, rts) in new.vpn_denials() {
            let i = at(&mut all, rts);
            let denials = &mut all[i].denials;
            denials.add(label.as_ref(), PolicyAction::Deny, *source, 1);
        }
        all
    }

    /// Compare each received interest with the route targets of the move, and
    /// find or make the view of the rows it wants. The session skips own rows.
    ///
    /// `false` once the step has compared [`MAX_COMPARED_TARGETS`].
    pub(super) fn stage_reload_vpn(
        &self,
        peer: PeerId,
        source: usize,
        destination: usize,
        shared: &mut Reload,
    ) -> bool {
        let new = &self.group_ribs[&destination];
        if shared.interests.is_empty() {
            shared.targets = self.compare_reload_vpn(&self.group_ribs[&source], new);
        }
        let filter = self.member_rt_filter(peer);
        let known = shared.interests.iter().find(|(f, _)| *f == filter);
        let index = if let Some(&(_, index)) = known {
            index
        } else {
            shared.compared += shared.targets.len();
            if shared.compared > max_compared_targets() && !shared.interests.is_empty() {
                return false;
            }
            let wanted = |&(i, t): &(usize, &Targets)| {
                // Reading the clock takes longer than a comparison.
                if i % 64 == 0 {
                    self.replacement_checkpoint(false);
                }
                rt_passes(filter.as_ref(), &t.rts)
            };
            let targets = shared.targets.iter().enumerate().filter(wanted);
            let targets: Vec<_> = targets.map(|(i, _)| i).collect();
            let known = shared.by_targets.get(&targets).copied();
            let index = known.unwrap_or_else(|| {
                let mut view = View::default();
                for &i in &targets {
                    let t = &shared.targets[i];
                    self.replacement_checkpoint(false);
                    if !(t.announce.is_empty() && t.withdraw.is_empty()) {
                        view.changed.push(i);
                    }
                    for (&source, rows) in &t.permits {
                        let own = view.own.entry(source).or_default();
                        for slot in 0..2 {
                            own[slot] += rows[slot];
                            view.total[slot] += rows[slot];
                        }
                    }
                    view.evals.absorb(t.denials.clone());
                }
                for (&source, rows) in &view.own {
                    let rows = rows.iter().sum::<i64>().unsigned_abs();
                    let label = new.vpn_permit_label();
                    view.evals.add(label, PolicyAction::Permit, source, rows);
                }
                shared.by_targets.insert(targets, shared.views.len());
                shared.views.push(view);
                shared.views.len() - 1
            });
            shared.interests.push((filter, index));
            index
        };
        shared.members.insert(peer, index);
        true
    }

    /// The VPN message of `peer`, which has room for it.
    ///
    /// `None` once the messages of the step hold as many rows as the tables
    /// of the move: clients that want ever new rows would queue one list each.
    /// The last list can pass that limit.
    pub(super) fn queue_reload_vpn(
        &self,
        peer: PeerId,
        source: usize,
        destination: usize,
        shared: &mut Reload,
    ) -> Option<OutboundRouteUpdate> {
        let groups = [source, destination].map(|gid| &self.group_ribs[&gid]);
        let rows = groups.map(|group| group.table.len() + group.table.vpn_len());
        let limit = rows.iter().sum::<usize>() * std::mem::size_of::<VpnRibRoute>();
        let full = shared.queued_bytes >= limit;
        let index = shared.members[&peer];
        let build = shared.views[index].announce.is_empty() && shared.announces(peer);
        if full && (build || shared.withdrawn(peer).next().is_some()) {
            return None;
        }
        if build {
            let keys = shared.changed(peer).flat_map(|t| &t.announce);
            let rows = keys.map(|key| {
                self.replacement_checkpoint(false);
                let row = groups[1].table.get_vpn(key);
                row.expect("compared in this step").clone()
            });
            let rows: Vec<_> = rows.collect();
            shared.queued_bytes += std::mem::size_of_val(rows.as_slice());
            shared.views[index].announce = Arc::new(rows);
        }
        let withdrawn = shared.withdrawn(peer);
        let view = &shared.views[index];
        Some(OutboundRouteUpdate {
            announce_source_exclusion: Some(peer),
            vpn_announce: Arc::clone(&view.announce),
            vpn_withdraw: withdrawn
                .inspect(|_| self.replacement_checkpoint(false))
                .cloned()
                .collect(),
            shared_group_encode: Some(Arc::clone(&view.encode)),
            ..OutboundRouteUpdate::default()
        })
    }

    /// Whether `snapshot` accepts the VPN rows that `peer` is sent. The first
    /// session of an encoding measures the whole table for all others,
    /// whatever their interest. One with another limit measures it again.
    pub(super) fn reload_vpn_fits(
        &self,
        peer: PeerId,
        source: usize,
        destination: usize,
        shared: &mut Reload,
        snapshot: &Arc<dyn crate::update::ExactExportSnapshot>,
    ) -> bool {
        let old = &self.group_ribs[&source];
        let new = &self.group_ribs[&destination];
        let filter = self.member_rt_filter(peer);
        let filter = filter.as_ref();
        let checkpoint = &mut || self.replacement_checkpoint(false);
        // A row that the client does not want or already has is not sent.
        let wanted = |row: &&VpnRibRoute| {
            row.peer != peer && rt_passes(filter, new.vpn_rt_ecs(row)) && !holds_vpn(old, row)
        };
        let reusable = |lengths: &&Lengths| {
            snapshot
                .reuse_successful_probes(lengths.encoder.as_ref(), lengths.longest.as_slice())
                .is_some_and(|fits| fits.iter().all(Result::is_ok))
        };
        // The highest limit so far that this session reaches.
        let best = shared.lengths.iter().filter(reusable);
        if let Some(best) = best.min_by_key(|lengths| lengths.refused.len()) {
            let Some(row) = best.refused.iter().inspect(|_| checkpoint()).find(wanted) else {
                return true;
            };
            let probe = [crate::update::ExactExportCandidate::Vpn(row)];
            let (results, _) =
                super::probe_exact_export_announcements(peer, &**snapshot, &probe, checkpoint);
            if results.iter().any(Result::is_err) {
                return false;
            }
        }
        let lengths = Lengths::measure(peer, &new.table, snapshot, checkpoint);
        let fits = !lengths
            .refused
            .iter()
            .inspect(|_| checkpoint())
            .any(|row| wanted(&row));
        shared.lengths.push(lengths);
        fits
    }

    /// Whether Add-Path send is negotiated with `peer` for any VPN family
    /// (SAFI 128) with a non-zero configured `send_max`.
    pub(in crate::manager) fn peer_vpn_add_path_send(&self, peer: PeerId) -> bool {
        self.peer_add_path_send_families
            .get(&peer)
            .is_some_and(|families| {
                families.iter().any(|&family| {
                    family.1 == Safi::MplsVpn && self.add_path_send_max_for_family(peer, family) > 0
                })
            })
    }

    /// Stage VPNv4/VPNv6 announces and withdrawals for a set of affected
    /// RD+prefix identities.
    ///
    /// ADR-0077 §6 guardrail: the next-hop, MPLS label stack, and Route
    /// Distinguisher pass through reflection unchanged — the staged route
    /// carries the original `VpnNlri` verbatim and transport never rewrites
    /// the VPN next-hop. Export policy matches on the RD-scoped inner prefix
    /// (honest, unlike the prefixless BGP-LS placeholder) plus communities,
    /// large communities, `AS_PATH`, peer, and route type.
    ///
    /// `target` selects the consumer (the unicast `ExportTarget` pattern —
    /// ONE body, never copied; the per-peer path stays the group path's
    /// correctness oracle): a concrete peer, or a whole update group with
    /// the group table as `rib_out`, split horizon lifted to member emit,
    /// peer-context `RouteContext` fields `None`, and evaluations
    /// accumulated for per-member counter replay. Group targets never
    /// carry `rtc_filter` (the RFC 4684 filter `Φ_m` is per-member and
    /// applied at emit by the RT-pass matrix), `orr_ctx`, or Add-Path —
    /// the latter two disqualify from grouping.
    ///
    /// When the target negotiated Add-Path send for the key's family (RFC
    /// 7911; RFC 9107 requires it between RRs), up to `add_path_send_max`
    /// candidates per key are ranked — with the ORR vantage comparator when
    /// a vantage is resolved — and staged with outbound path IDs `1..=N`.
    /// Otherwise the single best is staged with `path_id = 0`.
    pub(in crate::manager) fn stage_vpn_routes(
        context: &crate::manager::VpnLabeledStagingContext<'_>,
        keys: &HashSet<VpnRouteKey>,
        target: &mut super::ExportTarget<'_>,
        rtc_filter: Option<&crate::manager::RtcMembership>,
        vpn_announce: &mut Vec<VpnRibRoute>,
        vpn_withdraw: &mut Vec<VpnRibRouteKey>,
        partition: Option<&mut super::ExportIntern>,
    ) {
        Self::stage_vpn_routes_with_checkpoint(
            context,
            keys,
            target,
            rtc_filter,
            vpn_announce,
            vpn_withdraw,
            None,
            partition,
            &mut || {},
        );
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "VPN staging mirrors unicast multipath/single-best distribution context for RR/export parity"
    )]
    pub(in crate::manager) fn stage_vpn_routes_with_checkpoint<S: std::hash::BuildHasher>(
        context: &crate::manager::VpnLabeledStagingContext<'_>,
        keys: &HashSet<VpnRouteKey, S>,
        target: &mut super::ExportTarget<'_>,
        rtc_filter: Option<&crate::manager::RtcMembership>,
        vpn_announce: &mut Vec<VpnRibRoute>,
        vpn_withdraw: &mut Vec<VpnRibRouteKey>,
        refused: Option<super::RefusedKeys<'_>>,
        mut partition: Option<&mut super::ExportIntern>,
        checkpoint: &mut impl FnMut(),
    ) -> Vec<ExactExportKey> {
        let offered_before = vpn_announce.len();
        let mut export = None;
        let mut start_export = || TypedExport::new(partition.take(), keys.len());
        Self::stage_vpn_routes_with_export(
            context,
            keys.iter(),
            target,
            rtc_filter,
            vpn_announce,
            vpn_withdraw,
            &mut export,
            &mut start_export,
            checkpoint,
        );
        if let Some(export) = export {
            export.retire(checkpoint);
        }
        super::stale_refusals(
            refused,
            context.add_path_send_limits,
            keys.iter().map(|&nlri_key| {
                let key_at =
                    move |path_id| ExactExportKey::Vpn(VpnRibRouteKey { nlri_key, path_id });
                (vpn_afi_safi(&nlri_key), key_at)
            }),
            |key| matches!(key, ExactExportKey::Vpn(key) if keys.contains(&key.nlri_key)),
            (vpn_announce[offered_before..].iter()).map(|row| ExactExportKey::Vpn(row.key())),
            checkpoint,
        )
    }

    #[expect(
        clippy::too_many_lines,
        clippy::too_many_arguments,
        reason = "VPN staging mirrors unicast multipath/single-best distribution context for RR/export parity"
    )]
    pub(in crate::manager) fn stage_vpn_routes_with_export<'a, 'e, I>(
        context: &crate::manager::VpnLabeledStagingContext<'_>,
        keys: I,
        target: &mut super::ExportTarget<'_>,
        rtc_filter: Option<&crate::manager::RtcMembership>,
        vpn_announce: &mut Vec<VpnRibRoute>,
        vpn_withdraw: &mut Vec<VpnRibRouteKey>,
        export: &mut Option<TypedExport<'e>>,
        start_export: &mut impl FnMut() -> TypedExport<'e>,
        checkpoint: &mut impl FnMut(),
    ) where
        I: IntoIterator<Item = &'a VpnRouteKey>,
    {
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
            force,
        } = context;

        let needs_as_path_string = export_pol.is_some_and(PolicyChain::requires_as_path_string);
        // `None` for group staging: split horizon is applied per member
        // at emit time by the VPN source-flip matrix.
        let split_horizon_peer = target.split_horizon_peer();
        for key in keys {
            checkpoint.borrow_mut()();
            let family = vpn_afi_safi(key);
            // Path IDs currently advertised for this identity — the diff
            // baseline for every withdraw decision below.
            let existing_path_ids = rib_out.vpn_path_ids_for_key(key);
            let withdraw_existing = |vpn_withdraw: &mut Vec<VpnRibRouteKey>, existing: &[u32]| {
                for &path_id in existing {
                    checkpoint.borrow_mut()();
                    vpn_withdraw.push(VpnRibRouteKey {
                        nlri_key: *key,
                        path_id,
                    });
                }
            };

            if !sendable.is_some_and(|f| f.contains(&family)) {
                target.gate(
                    "family",
                    "family_not_sendable",
                    crate::update::ExportGateVerdict::Stop,
                    || format!("peer cannot receive {} routes", super::family_label(family)),
                );
                withdraw_existing(vpn_withdraw, existing_path_ids);
                continue;
            }
            target.gate(
                "family",
                "family",
                crate::update::ExportGateVerdict::Pass,
                || format!("peer negotiated {}", super::family_label(family)),
            );

            let key_send_max = if add_path_send_families.contains(&family) {
                add_path_send_limits
                    .and_then(|limits| limits.get(&family).copied())
                    .unwrap_or(0)
            } else {
                0
            };

            if key_send_max > 0 {
                // The multipath arm stages a ranked top-N and is
                // not gate-traced per candidate — an explain dry run gets
                // this summary note instead of a per-rank ladder.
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
                // that survives SRv6 eligibility, split horizon and RFC 4456 reflection),
                // rank it, and stage the top N with path IDs 1..=N.
                let mut candidates: Vec<&VpnRibRoute> = ribs
                    .with_vpn()
                    .iter()
                    .copied()
                    .flat_map(|rib| {
                        checkpoint.borrow_mut()();
                        rib.iter_vpn_for_nlri(key)
                    })
                    .filter(|route| {
                        checkpoint.borrow_mut()();
                        crate::srv6::vpn_eligible(route)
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
                // Rank by the VPN best-path chain; an RFC 9107 ORR peer with
                // a resolved vantage ranks by the vantage's interior cost to
                // each candidate's next-hop (comparator swap only).
                match orr_ctx {
                    Some((orr_topology, orr_spf)) => candidates.sort_by(|a, b| {
                        checkpoint.borrow_mut()();
                        vpn_cmp_chain(
                            a,
                            b,
                            Some((
                                orr_spf.cost_to(orr_topology, a.next_hop),
                                orr_spf.cost_to(orr_topology, b.next_hop),
                            )),
                        )
                    }),
                    None => candidates.sort_by(|a, b| {
                        checkpoint.borrow_mut()();
                        vpn_cmp_chain(a, b, None)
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
                        candidate.status.is_llgr_stale(),
                        candidate.communities(),
                        family,
                        target_is_ebgp,
                        llgr,
                    ) {
                        continue;
                    }

                    // RFC 4684 outbound gate, per candidate — the route
                    // actually being advertised must fall inside the peer's
                    // RT membership (consistent with the single-best gate).
                    if let Some(membership) = rtc_filter
                        && !membership.matches_any(candidate.extended_communities())
                    {
                        continue;
                    }

                    if super::no_advertise_export_suppressed(
                        &candidate.attributes,
                        interpret_rfc1997,
                    ) {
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

                    let aspath_str = needs_as_path_string.then(|| {
                        export.get_or_insert_with(&mut *start_export).aspath_str(
                            &candidate.attributes,
                            candidate.as_path(),
                            &mut || checkpoint.borrow_mut()(),
                        )
                    });
                    let (peer_address, peer_asn, peer_group) = target.ctx_peer();
                    let ctx = || RouteContext {
                        prefix: Some(candidate.inner_prefix()),
                        next_hop: Some(candidate.next_hop),
                        extended_communities: candidate.extended_communities(),
                        communities: candidate.communities(),
                        large_communities: candidate.large_communities(),
                        as_path_str: aspath_str.as_deref().unwrap_or(""),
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
                        family: Some(vpn_route_family(key)),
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
                    modified.status.set_llgr_stale(
                        modified.status.is_llgr_stale()
                            || candidate.attributes.summary().llgr_stale(),
                    );
                    if !result.modifications.is_empty() {
                        checkpoint.borrow_mut()();
                        let nh = export.get_or_insert_with(&mut *start_export).apply(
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
                    if super::no_advertise_export_suppressed(
                        &modified.attributes,
                        interpret_rfc1997,
                    ) {
                        continue;
                    }
                    modified.path_id = next_rank;

                    let out_key = VpnRibRouteKey {
                        nlri_key: *key,
                        path_id: next_rank,
                    };
                    if force
                        || rib_out.get_vpn(&out_key).is_none_or(|existing| {
                            !vpn_routes_equal_for_target(existing, &modified, target_is_ebgp)
                        })
                    {
                        checkpoint.borrow_mut()();
                        vpn_announce.push(modified);
                    }
                    next_rank += 1;
                }

                // Withdraw previously advertised path IDs outside the new
                // 1..next_rank set (including a stale single-best 0 entry).
                for &path_id in existing_path_ids {
                    checkpoint.borrow_mut()();
                    if path_id == 0 || path_id >= next_rank {
                        vpn_withdraw.push(VpnRibRouteKey {
                            nlri_key: *key,
                            path_id,
                        });
                    }
                }
                continue;
            }

            // Single-best. An RFC 9107 ORR peer with a resolved vantage
            // does NOT take the Loc-RIB best: the per-target candidate
            // set (every eligible Adj-RIB-In entry for the key that survives split
            // horizon and RFC 4456 reflection — the unicast
            // `orr_candidates` filter adapted to `VpnRibRoute`) is ranked
            // with the vantage's interior cost to each candidate's
            // next-hop. A plain peer keeps the Loc-RIB best, unchanged.
            let best = if let Some((orr_topology, orr_spf)) = orr_ctx {
                let winner = ribs
                    .with_vpn()
                    .iter()
                    .copied()
                    .flat_map(|rib| {
                        checkpoint.borrow_mut()();
                        rib.iter_vpn_for_nlri(key)
                    })
                    .filter(|route| {
                        checkpoint.borrow_mut()();
                        crate::srv6::vpn_eligible(route)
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
                        vpn_cmp_chain(
                            a,
                            b,
                            Some((
                                orr_spf.cost_to(orr_topology, a.next_hop),
                                orr_spf.cost_to(orr_topology, b.next_hop),
                            )),
                        )
                    });
                let Some(winner) = winner else {
                    target.gate(
                        "best_route",
                        "no_orr_candidate",
                        crate::update::ExportGateVerdict::Stop,
                        || {
                            "no candidate for this identity survives SRv6 eligibility / split-horizon / \
                             reflection filtering for this ORR peer"
                                .to_string()
                        },
                    );
                    withdraw_existing(vpn_withdraw, existing_path_ids);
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
                let Some(best) = loc_rib.get_vpn(key) else {
                    target.gate(
                        "best_route",
                        "no_best_route",
                        crate::update::ExportGateVerdict::Stop,
                        || "no best route exists for this RD+prefix identity".to_string(),
                    );
                    withdraw_existing(vpn_withdraw, existing_path_ids);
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
                best.status.is_llgr_stale(),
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
                withdraw_existing(vpn_withdraw, existing_path_ids);
                continue;
            }
            target.gate(
                "llgr",
                "llgr",
                crate::update::ExportGateVerdict::Pass,
                || {
                    super::llgr_stale_pass_detail(
                        best.status.is_llgr_stale(),
                        best.communities(),
                        family,
                        target_is_ebgp,
                        llgr,
                    )
                },
            );

            // RFC 4684 outbound gate: a peer that negotiated RT-Constrain
            // only receives VPN routes whose Route Targets fall inside its
            // advertised membership (`None` = SAFI 132 not negotiated ⇒
            // unfiltered). Membership is per-peer, so the one gate covers
            // both VPNv4 and VPNv6 keys. Miss ⇒ withdraw-if-present,
            // exactly the sendable-family gate shape above. For an ORR
            // peer the gate applies to the vantage WINNER's extended
            // communities — the route actually being advertised — not the
            // Loc-RIB best's.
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
                    withdraw_existing(vpn_withdraw, existing_path_ids);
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
                    || "peer did not negotiate RT-Constrain — VPN export is unfiltered".to_string(),
                );
            }

            // The two suppression checks below are no-ops for an ORR
            // winner (its candidate set is pre-filtered above); they
            // decide only for the Loc-RIB best of a plain peer. Group
            // staging has no single target — the VPN source-flip matrix
            // applies split horizon per member at emit time.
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
                withdraw_existing(vpn_withdraw, existing_path_ids);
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
                withdraw_existing(vpn_withdraw, existing_path_ids);
                continue;
            }
            target.gate(
                "rr_reflection",
                "rr_reflection",
                crate::update::ExportGateVerdict::Pass,
                || "iBGP split-horizon / RFC 4456 reflection rules permit this route".to_string(),
            );

            if super::no_advertise_export_suppressed(&best.attributes, interpret_rfc1997) {
                target.gate(
                    "no_advertise",
                    "no_advertise_suppressed",
                    crate::update::ExportGateVerdict::Stop,
                    || {
                        super::no_advertise_stop_detail(
                            interpret_rfc1997,
                            "source route carries NO_ADVERTISE; RFC 1997 forbids advertising it",
                        )
                        .to_string()
                    },
                );
                withdraw_existing(vpn_withdraw, existing_path_ids);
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
                withdraw_existing(vpn_withdraw, existing_path_ids);
                continue;
            }

            let aspath_str = needs_as_path_string.then(|| {
                export.get_or_insert_with(&mut *start_export).aspath_str(
                    &best.attributes,
                    best.as_path(),
                    &mut || checkpoint.borrow_mut()(),
                )
            });
            // Group staging passes no peer-context fields: a chain that
            // reads them disqualifies its peers from grouping, so the
            // verdict is target-independent by construction.
            let (peer_address, peer_asn, peer_group) = target.ctx_peer();
            let ctx = || RouteContext {
                prefix: Some(best.inner_prefix()),
                next_hop: Some(best.next_hop),
                extended_communities: best.extended_communities(),
                communities: best.communities(),
                large_communities: best.large_communities(),
                as_path_str: aspath_str.as_deref().unwrap_or(""),
                as_path: best.as_path(),
                as_path_len: best.as_path().map_or(0, rustbgpd_wire::AsPath::len),
                origin_asn: best.as_path().and_then(rustbgpd_wire::AsPath::origin_asn),
                validation_state: rustbgpd_wire::RpkiValidation::NotFound,
                aspa_state: rustbgpd_wire::AspaValidation::Unknown,
                peer_address,
                peer_asn,
                peer_group,
                route_type: Some(route_type(best.origin_type)),
                family: Some(vpn_route_family(key)),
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
                    trace.stop_policy_deny(&evaluation);
                }
                withdraw_existing(vpn_withdraw, existing_path_ids);
                continue;
            }
            if let Some(trace) = target.trace() {
                // Record staged modifications only after the Permit above — a
                // denied route carries none (mirrors the unicast arm; #722).
                trace.modifications = super::effective_explain_modifications(
                    result.modifications.clone(),
                    &mut trace.gates,
                    best.status.is_llgr_stale(),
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
            modified.status.set_llgr_stale(
                modified.status.is_llgr_stale() || best.attributes.summary().llgr_stale(),
            );
            if !result.modifications.is_empty() {
                checkpoint.borrow_mut()();
                let nh = export.get_or_insert_with(&mut *start_export).apply(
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
            if super::no_advertise_export_suppressed(&modified.attributes, interpret_rfc1997) {
                target.gate(
                    "no_advertise",
                    "no_advertise_policy_suppressed",
                    crate::update::ExportGateVerdict::Stop,
                    || {
                        "export policy produced NO_ADVERTISE; RFC 1997 forbids advertising it"
                            .to_string()
                    },
                );
                withdraw_existing(vpn_withdraw, existing_path_ids);
                continue;
            }
            modified.path_id = 0;

            let out_key = VpnRibRouteKey {
                nlri_key: *key,
                path_id: 0,
            };
            if force
                || rib_out.get_vpn(&out_key).is_none_or(|existing| {
                    !vpn_routes_equal_for_target(existing, &modified, target_is_ebgp)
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
                        if rib_out.get_vpn(&out_key).is_some() {
                            "staged route differs from the advertised state — would re-announce"
                                .to_string()
                        } else {
                            "identity not yet advertised to this peer — would announce".to_string()
                        },
                    );
                }
                checkpoint.borrow_mut()();
                vpn_announce.push(modified);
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
                    vpn_withdraw.push(VpnRibRouteKey {
                        nlri_key: *key,
                        path_id,
                    });
                }
            }
        }
    }

    /// Recompute Loc-RIB best path and distribute changes for VPNv4/VPNv6
    /// routes.
    ///
    /// The selected route is reflected as received: Route Distinguisher,
    /// MPLS label stack, and next-hop pass through unchanged (ADR-0077 §6),
    /// with ordinary BGP attribute handling applied by transport. Selection
    /// and staging operate per RD+prefix identity — received Add-Path path
    /// IDs are distinct Adj-RIB-In entries but collapse into one candidate
    /// set per identity.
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
    ///
    /// `restage` names affected keys to stage into the update groups even if
    /// their winner did not change. Only a selection release passes it.
    pub(in crate::manager) fn recompute_and_distribute_vpn(
        &mut self,
        affected: &HashSet<VpnRibRouteKey>,
        source: Option<super::ReceiveSource>,
        restage: Option<&HashSet<VpnRouteKey>>,
    ) {
        self.recompute_and_distribute_vpn_inner(affected, source, restage, false);
    }

    #[expect(
        clippy::too_many_lines,
        reason = "VPN recompute keeps the candidate choice, loc-rib selection and the Loc-RIB tap together"
    )]
    fn recompute_and_distribute_vpn_inner(
        &mut self,
        affected: &HashSet<VpnRibRouteKey>,
        source: Option<super::ReceiveSource>,
        restage: Option<&HashSet<VpnRouteKey>>,
        local_withdrawal: bool,
    ) {
        let readiness = self.replacement_readiness.clone();
        let mut checkpoint = || {
            super::super::replacement_readiness_checkpoint_at(&readiness, "selection_vpn", false);
        };
        checkpoint();
        if !affected.is_empty() {
            self.advance_table_pages_except_flowspec();
        }
        self.record_deferred_vpn(affected);
        // A filtered subset of `affected`, reserved under an owner.
        let mut affected_nlri: HashSet<VpnRouteKey> =
            HashSet::with_capacity(if readiness.is_some() {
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
                .filter(|key| local_withdrawal || !self.selection_deferred(key.afi_safi()))
                .map(|key| key.nlri_key),
        );
        #[cfg(test)]
        crate::orr::rebuild_growth::record_owned_set(
            "selected_vpn",
            readiness.is_some(),
            reserved_input,
            &affected_nlri,
        );

        // A first touch ahead of the sweep can change several sources at
        // once. Refresh all siblings before using any stored minimum.
        let source = if self.refreshing_next_hops() {
            for key in &affected_nlri {
                self.refresh_vpn_hops(key);
            }
            None
        } else {
            source
        };

        // The source's changed path IDs, grouped by key. Filled when the
        // first key needs it; a few IDs stay off the heap.
        let mut touched: smallvec::SmallVec<[(VpnRouteKey, u32); 4]> = smallvec::SmallVec::new();
        // The one changed path of a single-route UPDATE, the common case.
        let only = (affected.len() == 1)
            .then(|| affected.iter().next())
            .flatten();

        // Changed keys are a subset of the selected inputs: an owner
        // reserves them so inserts never rehash between checkpoints.
        let mut changed_keys: HashSet<VpnRouteKey> =
            HashSet::with_capacity(if readiness.is_some() {
                affected_nlri.len()
            } else {
                0
            });
        #[cfg(test)]
        let reserved = changed_keys.capacity();
        let mut vpn_ribs = None;
        // A rank-only change of the winner leaves its payload, age and BMP
        // event alone, but importers still have to re-read the key.
        for key in &affected_nlri {
            checkpoint();
            let old_next_hop_down =
                if self.vpn_best_changes_tx.is_some() && self.down_next_hops.is_some() {
                    self.loc_rib
                        .get_vpn(key)
                        .map(|best| best.status.next_hop_down())
                } else {
                    None
                };
            // RFC 9069 Loc-RIB tap: keep the previous best's NLRI so a
            // disappeared best can be withdrawn with its full RD +
            // prefix identity. Cloned only when the tap is installed.
            let bmp_prev_nlri = self
                .bmp_tx
                .as_ref()
                .and_then(|_| self.loc_rib.get_vpn(key).map(|route| route.nlri.clone()));
            let path = |path_id| VpnRibRouteKey {
                nlri_key: *key,
                path_id,
            };
            // The source's rib, when this UPDATE left the stored best alone.
            let source_rib = source.and_then(|super::ReceiveSource { peer, .. }| {
                let best = self.loc_rib.get_vpn(key)?;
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
                let changed_paths: &[(VpnRouteKey, u32)] =
                    if source.is_some_and(|source| source.withdraw_only) {
                        &[]
                    } else {
                        if touched.is_empty() {
                            touched.extend(
                                affected
                                    .iter()
                                    .inspect(|_| checkpoint())
                                    .map(|key| (key.nlri_key, key.path_id)),
                            );
                            touched.sort_unstable();
                        }
                        let first = touched.partition_point(|(touched_key, _)| touched_key < key);
                        &touched[first..]
                    };
                let challengers = changed_paths
                    .iter()
                    .take_while(|(touched_key, _)| touched_key == key)
                    .filter_map(|&(_, path_id)| rib.get_vpn(&path(path_id)))
                    .inspect(|_| checkpoint());
                self.loc_rib.challenge_vpn(*key, challengers)
            } else if local_withdrawal && self.selection_deferred(vpn_afi_safi(key)) {
                // A local winner leaves during the hold; a frozen remote
                // winner is left untouched, never reread from Adj-RIB-In.
                self.loc_rib
                    .get_vpn(key)
                    .is_some_and(|best| best.peer == LOCAL_PEER)
                    && self.loc_rib.recompute_vpn(*key, std::iter::empty())
            } else {
                let vpn_ribs = vpn_ribs.get_or_insert_with(|| {
                    self.ribs
                        .values()
                        .filter(|rib| rib.vpn_len() > 0)
                        .collect::<Vec<_>>()
                });
                // Collected first: selecting straight from the nested
                // iterator measured slower for a key with one stored path.
                let candidates: Vec<&VpnRibRoute> = vpn_ribs
                    .iter()
                    .copied()
                    .inspect(|_| checkpoint())
                    .flat_map(|rib| rib.iter_vpn_for_nlri(key))
                    .inspect(|_| checkpoint())
                    .collect();
                self.loc_rib.recompute_vpn(*key, candidates.into_iter())
            };
            if changed {
                self.selection_readiness_checkpoint();
                changed_keys.insert(*key);
                if self.bmp_tx.is_some() {
                    let (pdu, path_status) = match self.loc_rib.get_vpn(key) {
                        Some(best) => crate::bmp_sync::vpn_best(best, &self.metrics),
                        None => (
                            bmp_prev_nlri
                                .as_ref()
                                .and_then(crate::bmp_sync::synthesize_vpn_withdraw),
                            None,
                        ),
                    };
                    // Announce timestamp = the Loc-RIB install instant
                    // projected to current wall time, matching the dump's
                    // real-time projection. Withdraws have no stored entry —
                    // event time is the honest stamp.
                    let clocks = crate::loc_rib::read_clocks();
                    let timestamp = self
                        .loc_rib
                        .vpn_install_time(key)
                        .map_or(clocks.1, |installed_at| {
                            crate::loc_rib::install_wall_time(installed_at, clocks)
                        });
                    self.emit_bmp_loc_rib(pdu, path_status, timestamp);
                }
            } else if old_next_hop_down.is_some_and(|old| {
                self.loc_rib
                    .get_vpn(key)
                    .is_some_and(|best| best.status.next_hop_down() != old)
            }) {
                Self::publish_vpn_best_key(&mut self.vpn_best_changes_tx, *key);
            }
        }

        if !changed_keys.is_empty() {
            crate::manager::helpers::set_loc_rib_prefixes(
                &self.metrics,
                crate::manager::helpers::L3VPN_FAMILIES,
                self.loc_rib.family_lens().vpn,
            );
            Self::publish_vpn_best_keys(&mut self.vpn_best_changes_tx, &changed_keys);
        }
        changed_keys.extend(
            restage
                .into_iter()
                .flatten()
                .inspect(|_| self.replacement_checkpoint_at("selection_vpn", false)),
        );
        #[cfg(test)]
        crate::orr::rebuild_growth::record_owned_set(
            "changed_keys_vpn",
            readiness.is_some(),
            reserved,
            &changed_keys,
        );
        self.log_owed_vpn_rows(&affected_nlri);
        self.distribute_vpn_changes(&changed_keys, &affected_nlri, None);
        super::super::retire_hash_set(&mut changed_keys, &mut checkpoint);
        super::super::retire_hash_set(&mut affected_nlri, &mut checkpoint);
    }

    /// Distribute VPN export changes: `changed_keys` to every VPN
    /// receiver, and `affected_nlri` as well to receivers that read
    /// non-best candidates (ORR, Add-Path send). The Loc-RIB is not
    /// touched. With `targets`, other peers and groups without a target
    /// member are neither evaluated nor staged — exact only when no other
    /// peer's export verdict can have changed.
    ///
    /// Receivers that owe a VPN family whole stage and mark nothing here:
    /// the caller logs its keys for their cursors first
    /// ([`Self::log_owed_vpn_rows`]). Every affected key, not only the
    /// changed winners: a release of unchanged winners, a non-best change
    /// and a dataset re-evaluation change what such a receiver may be sent.
    #[expect(
        clippy::too_many_lines,
        reason = "VPN distribution keeps group staging, member emission and per-peer ORR/Add-Path staging together"
    )]
    pub(in crate::manager) fn distribute_vpn_changes(
        &mut self,
        changed_keys: &HashSet<VpnRouteKey>,
        affected_nlri: &HashSet<VpnRouteKey>,
        targets: Option<&HashSet<PeerId>>,
    ) {
        let readiness = self.replacement_readiness.clone();
        #[cfg(test)]
        let retirement_observer = self.replacement_readiness_test_hook.clone();
        // Group tombstones are recorded under a mutable group borrow.
        let readiness_checkpoint = || {
            super::super::replacement_readiness_checkpoint_at(&readiness, "selection_vpn", false);
        };
        let targeted = |peer: &PeerId| targets.is_none_or(|targets| targets.contains(peer));
        // An RFC 9107 ORR peer selects from the per-target candidate set,
        // not the Loc-RIB best — a candidate change that leaves the
        // Loc-RIB best untouched can still flip a vantage best, so
        // ORR-bound peers stage every affected key (the VPN parallel of
        // the unicast `all_affected` inclusion in `distribute_changes`).
        // Add-Path-send peers need the same widening: a non-best candidate
        // change can alter the staged top-N set.
        let any_widened_peer = self
            .outbound_peers
            .keys()
            .filter(|peer| targeted(peer))
            .any(|peer| {
                self.replacement_checkpoint_at("selection_vpn", false);
                self.peer_orr_vantage
                    .get(peer)
                    .is_some_and(|vantage| self.orr.spf.contains_key(vantage))
                    || self.peer_vpn_add_path_send(*peer)
            });
        if changed_keys.is_empty() && !any_widened_peer {
            self.cap_owed_vpn_rows();
            return;
        }

        // Partition targeted receivers into grouped VPN members (by group ID)
        // and private receivers so each VPN group can be staged, emitted to
        // its members, and retired before the next group is allocated.
        let mut grouped_members: super::HashMap<usize, Vec<PeerId>> = super::HashMap::new();
        let mut private_peers: Vec<PeerId> = Vec::new();
        let peers: Vec<PeerId> = self
            .outbound_peers
            .keys()
            .inspect(|_| self.replacement_checkpoint_at("selection_vpn", false))
            .filter(|peer| targeted(peer))
            .copied()
            .collect();
        for peer in peers {
            if let Some(gid) = self.vpn_grouped_member_of(peer) {
                grouped_members.entry(gid).or_default().push(peer);
            } else {
                private_peers.push(peer);
            }
        }

        // Update-group shared VPN staging: ONE export-tail pass per
        // (VPN-staging group, changed identity), committed to the group
        // table, emitted to that group's members via the RT-pass source-flip
        // matrix (Φ applied at emit for RTC groups), and immediately retired
        // so at most one group's stage output is live at once.
        let gids = self.vpn_staging_group_ids(changed_keys, targets);
        let mut speculative_group_admitted = Vec::new();
        for gid in gids {
            self.replacement_checkpoint_at("selection_vpn", false);
            let members = grouped_members.remove(&gid).unwrap_or_default();
            for &peer in &members {
                if self.selection_release_resync_pending(peer) {
                    // Preserve OLD and enable tombstones before the shared table moves.
                    self.mark_outbound_dirty(peer);
                } else if self.outbound_channel_full(peer)
                    && self.vpn_change_reaches_member(peer, gid, changed_keys)
                    && self.capture_group_admitted_keys(peer)
                {
                    speculative_group_admitted.push(peer);
                }
            }
            let mut stage = self.stage_group_vpn_keys(gid, changed_keys);
            for peer in members {
                self.replacement_checkpoint_at("selection_vpn", false);
                // VPN ingest applies each UPDATE here without a readiness owner,
                // and one member's work can be large (a dirty member's recovery
                // bookkeeping). Service the dedicated read-only lane at each peer
                // boundary, as unicast cold ingest does; while an owner holds the
                // lane this is a no-op and its checkpoints serve instead.
                let transition_elapsed = self
                    .pending_clean_policy_transition
                    .as_ref()
                    .map(super::PendingCleanPolicyTransition::elapsed);
                self.drain_readiness_queries(transition_elapsed);
                if self.outbound_channel_gone(peer) {
                    self.drop_gone_dirty_peer(peer);
                    continue;
                }
                self.emit_vpn_group_member(peer, gid, &stage, &readiness_checkpoint);
            }
            if !speculative_group_admitted.is_empty() {
                self.release_speculative_group_admitted_keys(&speculative_group_admitted);
                speculative_group_admitted.clear();
            }
            #[cfg(feature = "bench-internals")]
            let retirement =
                super::super::bench_support::retirement_begin(|| (stage.deltas.len(), 1));
            #[cfg(test)]
            if let Some(observer) = &retirement_observer {
                observer("vpn_group_stage_retirement_before");
            }
            stage.retire_with(&mut |force| {
                self.replacement_checkpoint_at("vpn_group_stage_retirement", force);
            });
            #[cfg(test)]
            if let Some(observer) = &retirement_observer {
                observer("vpn_group_stage_retirement_after");
            }
            drop(stage);
            #[cfg(feature = "bench-internals")]
            super::super::bench_support::retirement_end(0, retirement);
        }

        // Per key set a private peer may stage: the AFIs it carries.
        let mut carried_afis = [None, None];
        for peer in private_peers {
            self.replacement_checkpoint_at("selection_vpn", false);
            let transition_elapsed = self
                .pending_clean_policy_transition
                .as_ref()
                .map(super::PendingCleanPolicyTransition::elapsed);
            self.drain_readiness_queries(transition_elapsed);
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
            let peer_add_path = self.peer_vpn_add_path_send(peer);
            let staged_keys = if orr_resolved || peer_add_path {
                affected_nlri
            } else {
                changed_keys
            };
            let sendable = self.peer_sendable_families.get(&peer).cloned();
            let llgr = self.peer_advertised_llgr_families.get(&peer).cloned();
            if !staged_keys.iter().any(|key| {
                sendable
                    .as_ref()
                    .is_some_and(|families| families.contains(&vpn_afi_safi(key)))
            }) {
                continue;
            }
            #[cfg(test)]
            self.assert_vpn_rows_logged(peer, staged_keys);
            // The owed-key gate: an owing AFI marks its keys; a streaming
            // one stages within the peer's remaining credit and owes the
            // rest. Outside its scope, a peer without credit stages nothing
            // (its resync covers this pass); unrelated churn leaves it clean.
            let (staged_keys, budget) = match self.owing_keyed_pass(
                peer,
                staged_keys,
                [
                    crate::manager::outbound_owing::OwedFamily::VPNV4,
                    crate::manager::outbound_owing::OwedFamily::VPNV6,
                ],
                |key| {
                    usize::from(
                        crate::manager::outbound_owing::OwedFamily::vpn_of(key)
                            == crate::manager::outbound_owing::OwedFamily::VPNV6,
                    )
                },
                |key| crate::manager::outbound_owing::OwedKey::Vpn(*key),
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
                &[(Afi::Ipv4, Safi::MplsVpn), (Afi::Ipv6, Safi::MplsVpn)],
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
            let interpret_rfc1997 = self.rfc1997_export(peer);
            let target_is_rr_client = self.peer_is_rr_client.get(&peer).copied().unwrap_or(false);
            let target_peer_asn = self.peer_asn.get(&peer).copied();
            let target_peer_group = self.peer_group.get(&peer).map(String::as_str);
            let export_pol = self
                .export_policy_for(peer)
                .map(rustbgpd_policy::PolicyChain::share);
            let rtc_filter = self.rtc_export_filter(peer, sendable.as_ref());
            let add_path_send_families = self
                .peer_add_path_send_families
                .get(&peer)
                .cloned()
                .unwrap_or_default();
            let target_peer_label = peer.label();
            let metrics = self.metrics.clone();

            let loc_rib_len = self.loc_rib.len();
            self.adj_ribs_out
                .entry(peer)
                .or_insert_with(|| crate::adj_rib_out::AdjRibOut::with_hint(peer, loc_rib_len));
            // Staging only reads this table, so checkpoints can serve other
            // peers' current rows between keys.
            let rib_out = self
                .adj_ribs_out
                .get(&peer)
                .expect("the staged Adj-RIB-Out exists");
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
                force: false,
            };

            let mut vpn_announce = Vec::new();
            let mut vpn_withdraw = Vec::new();
            let mut stale_refusals = Vec::new();
            let mut target = super::ExportTarget::Peer {
                peer,
                peer_asn: target_peer_asn,
                peer_group: target_peer_group,
                metrics: &metrics,
                policy_stats: &mut *policy_stats,
                peer_label: &target_peer_label,
            };
            // Checkpoints need the live manager as a summary reader.
            let mut partition = export_pol
                .as_ref()
                .map(|_| std::mem::take(&mut self.export_intern));
            let refused = (self.peer_unexportable.get(&peer))
                .map(|keys| (keys, self.refused_labeled_path_id_max));
            let unstaged =
                crate::manager::outbound_owing::stage_within_budget(staged_keys, budget, |keys| {
                    let before = vpn_announce.len() + vpn_withdraw.len();
                    stale_refusals.extend(Self::stage_vpn_routes_with_checkpoint(
                        &context,
                        keys,
                        &mut target,
                        rtc_filter.as_ref(),
                        &mut vpn_announce,
                        &mut vpn_withdraw,
                        refused,
                        partition.as_mut(),
                        &mut || {
                            #[cfg(test)]
                            self.replacement_checkpoint_at(super::VPN_STAGE_KEY, false);
                            #[cfg(not(test))]
                            self.replacement_checkpoint(false);
                        },
                    ));
                    vpn_announce.len() + vpn_withdraw.len() - before
                });
            if let Some(partition) = partition {
                self.export_intern = partition;
            }
            crate::manager::add_export_tally(&mut self.export_policy_counters, peer, export_tally);
            self.mark_owed(
                peer,
                unstaged
                    .iter()
                    .map(|key| crate::manager::outbound_owing::OwedKey::Vpn(*key)),
            );

            let sent = if vpn_announce.is_empty() && vpn_withdraw.is_empty() {
                Ok(())
            } else {
                self.try_send_and_commit_outbound_update(
                    peer,
                    OutboundCommitBatch {
                        vpn_announce: vpn_announce.into(),
                        vpn_withdraw,
                        ..OutboundCommitBatch::default()
                    },
                )
            };
            match sent {
                Ok(()) => self.clear_exact_export_rejections(peer, stale_refusals),
                Err(failure) => {
                    if self.owing_send_failed(peer, bounded, failure) {
                        warn!(%peer, "outbound channel full — VPN update deferred");
                    }
                }
            }
        }
        // After the receiver loop, as for unicast: an evicted receiver's
        // resync is a unit of the dirty ring, never part of this pass.
        self.cap_owed_vpn_rows();
    }

    /// Whether a change of `keys` can give or take a route of `peer`, a
    /// member of `gid`: it has the old row or wants the new one. Read before
    /// the group's table takes the change.
    fn vpn_change_reaches_member(
        &self,
        peer: PeerId,
        gid: usize,
        keys: &HashSet<VpnRouteKey>,
    ) -> bool {
        let filter = self.member_rt_filter(peer);
        let wants = |route: &VpnRibRoute, targets| {
            route.peer != peer && crate::manager::update_groups::rt_passes(filter.as_ref(), targets)
        };
        let group = &self.group_ribs[&gid];
        keys.iter().any(|&nlri_key| {
            self.replacement_checkpoint_at("selection_vpn", false);
            let key = VpnRibRouteKey {
                nlri_key,
                path_id: 0,
            };
            (group.table.get_vpn(&key)).is_some_and(|old| wants(old, group.vpn_rt_ecs(old)))
                || (self.loc_rib.get_vpn(&nlri_key))
                    .is_some_and(|new| wants(new, new.extended_communities()))
        })
    }

    #[expect(
        clippy::too_many_lines,
        reason = "grouped VPN member emission keeps dirty-skip, shared payload, RT filter, and deferral fallback together"
    )]
    fn emit_vpn_group_member(
        &mut self,
        peer: PeerId,
        gid: usize,
        stage: &crate::manager::update_groups::VpnGroupStageOutput,
        readiness_checkpoint: &impl Fn(),
    ) {
        // Per-member export-policy counters from the group
        // verdict — integer adds, `totals − own-sourced`. RTC
        // note: the per-peer path's RT gate precedes its policy
        // eval, but group staging defers the gate to emit, so
        // the accumulator holds one eval per key regardless of
        // Φ — the per-key deviation for Φ-failing keys is the
        // documented ADR carve-out (counters are aggregates,
        // never compared by the oracle).
        self.apply_group_policy_counters(peer, &stage.evals);
        // The first VPN turn reads the current table. Until then the writer
        // has no prior, even when another member just lost a route.
        let member_filter = self.member_rt_filter(peer);
        let preparing = self.preparing_initial_replay(peer);
        if preparing && member_filter.is_none() {
            return;
        }
        // A dirty member with a full channel or a pending release
        // resync skips this delta. Keep its recovery bookkeeping
        // without building a send: no emission, count delta or
        // prior-key set, and no drop counted.
        // Staging already recorded this pass's withdrawals as VPN
        // tombstones (`dirty_members` was non-empty), so only the
        // member-scoped withdraws, which keep the key IN the
        // table, need a record. Outside release, a dirty member
        // with room takes the incremental send below, widening its
        // admitted-key proof with what it actually received.
        if (self.outbound_channel_full(peer) || self.selection_release_resync_pending(peer))
            && self
                .group_ribs
                .get(&gid)
                .is_some_and(|group| group.dirty_members.contains(&peer))
        {
            let member_emits = stage.deltas.iter().any(|delta| {
                self.replacement_checkpoint_at("selection_vpn", false);
                let had = delta.old.as_ref().is_some_and(|old| {
                    old.peer != peer
                        && crate::manager::update_groups::rt_passes(
                            member_filter.as_ref(),
                            delta.old_rt_ecs(),
                        )
                });
                let gets = delta.new.as_ref().is_some_and(|new| {
                    new.peer != peer
                        && crate::manager::update_groups::rt_passes(
                            member_filter.as_ref(),
                            delta.new_rt_ecs(),
                        )
                });
                if delta.post_policy_unchanged {
                    had != gets
                } else {
                    had || gets
                }
            });
            if !member_emits {
                return;
            }
            if !self.pending_group_admitted.contains_key(&peer) {
                self.set_group_recovery_fallback(
                    peer,
                    super::super::update_groups::RecoveryFallbackCause::MissingProof,
                );
            }
            self.mark_outbound_dirty_inner(peer, false);
            let lost: Vec<VpnRouteKey> = stage
                .member_scoped_withdraws(peer, member_filter.as_ref(), || {
                    self.replacement_checkpoint(false);
                })
                .collect();
            if !lost.is_empty() {
                self.pending_extra_withdraws
                    .entry(peer)
                    .or_default()
                    .vpn
                    .extend(lost);
                self.refresh_group_residue_gauge();
            }
            return;
        }
        #[cfg(test)]
        {
            self.vpn_group_member_emits += 1;
        }
        // Share only the complete announce view. Source exclusions,
        // RTC filtering and recovery keep their per-member payloads.
        let shared_announce = (!preparing
            && !self.dirty_peers.contains(&peer)
            && !self.outbound_channel_full(peer)
            && stage.deltas.iter().all(|delta| {
                self.replacement_checkpoint_at("selection_vpn", false);
                !delta.post_policy_unchanged
                    && delta.new.as_ref().is_none_or(|route| {
                        route.peer != peer
                            && crate::manager::update_groups::rt_passes(
                                member_filter.as_ref(),
                                delta.new_rt_ecs(),
                            )
                    })
            }))
        .then(|| {
            std::sync::Arc::clone(stage.shared_announce.get_or_init(|| {
                stage
                    .deltas
                    .iter()
                    .inspect(|_| self.replacement_checkpoint_at("selection_vpn", false))
                    .filter_map(|delta| delta.new.clone())
                    .collect::<Vec<_>>()
                    .into()
            }))
        });
        let shared_group_encode = shared_announce
            .as_ref()
            .filter(|announce| !announce.is_empty())
            .map(|_| std::sync::Arc::clone(&stage.shared_encode));
        let mut vpn_announce = Vec::new();
        let mut vpn_withdraw = Vec::new();
        let count_delta =
            crate::manager::update_groups::emit_vpn_group_deltas_for_member_with_checkpoint(
                &stage.deltas,
                peer,
                member_filter.as_ref(),
                &mut |route| {
                    if !preparing && shared_announce.is_none() {
                        vpn_announce.push(route.clone());
                    }
                },
                &mut |key| {
                    if !preparing {
                        vpn_withdraw.push(key);
                    }
                },
                &mut || self.replacement_checkpoint(false),
            );
        let vpn_announce = shared_announce.unwrap_or_else(|| vpn_announce.into());
        if !preparing && vpn_announce.is_empty() && vpn_withdraw.is_empty() {
            return;
        }
        // Optimistic per-member count maintenance (RTC groups
        // only): a failed send below marks the member dirty and
        // the resync recompute restores exactness.
        if let Some(group) = self.group_ribs.get_mut(&gid) {
            group.apply_vpn_member_count_delta(peer, count_delta);
        }
        if preparing {
            return;
        }
        if self
            .try_send_and_commit_outbound_update(
                peer,
                OutboundCommitBatch {
                    shared_group_encode,
                    vpn_announce,
                    vpn_withdraw,
                    clean_sibling_delta: !self.resync_pending(peer),
                    vpn_member_stage: Some(crate::manager::update_groups::VpnMemberStage {
                        stage,
                        filter: member_filter.as_ref(),
                    }),
                    ..OutboundCommitBatch::default()
                },
            )
            .is_err()
        {
            if !self.pending_group_admitted.contains_key(&peer) {
                self.set_group_recovery_fallback(
                    peer,
                    super::super::update_groups::RecoveryFallbackCause::MissingProof,
                );
            }
            // Warn on the clean→dirty transition only: a member
            // that stays blocked would otherwise warn every pass.
            let newly_dirty = !self.dirty_peers.contains(&peer);
            if self.mark_outbound_dirty_inner(peer, false) && newly_dirty {
                #[cfg(test)]
                {
                    self.vpn_member_deferral_warnings += 1;
                }
                warn!(%peer, "outbound VPN update deferred without admission");
            }
            // The member missed this pass's withdrawals: record
            // them as VPN tombstones so its resync can
            // heal only actually admitted identities.
            if let Some(group) = self.group_ribs.get_mut(&gid) {
                group.vpn_tombstones.extend(
                    stage
                        .deltas
                        .iter()
                        .inspect(|_| readiness_checkpoint())
                        .filter(|d| d.new.is_none())
                        .map(|d| d.key),
                );
            }
            // Member-scoped withdraws (source flip onto this
            // member / RT mutation out of its Φ) keep the key
            // IN the table — invisible to tombstones. Ride the
            // member's extra-withdraw residue instead.
            let lost: Vec<VpnRouteKey> = stage
                .member_scoped_withdraws(peer, member_filter.as_ref(), || {
                    self.replacement_checkpoint(false);
                })
                .collect();
            if !lost.is_empty() {
                self.pending_extra_withdraws
                    .entry(peer)
                    .or_default()
                    .vpn
                    .extend(lost);
            }
            self.refresh_group_residue_gauge();
        }
    }
}
