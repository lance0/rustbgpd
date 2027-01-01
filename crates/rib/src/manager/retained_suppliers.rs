//! Which session supplied each route a peer retains.
//!
//! A route becomes stale only when the session that supplied it ends with
//! retention: at its restart end, or at the `PeerUp` of a replacement that
//! retires it. A later session that reconnects without End-of-RIB can leave
//! some of those routes stale beside its own, and when it ends with
//! retention too, the stale flags and the retention owner no longer tell the
//! generations apart. Each such mark opens a generation bounded by the
//! previous mark's session; the mark walk files every route still stale and
//! not yet filed under it ([`crate::adj_rib_in::AdjRibIn`] keeps the keys).
//! A replacement, withdrawal or removal drops the key when it happens, so a
//! filed route is one no later session supplied, whatever its session id.

use super::RibManager;
use super::initial_member_replay::{PacedFallbackCause, PacedJob};
use crate::PeerId;
use crate::update::{RetainedEnd, RetainedRedial};
use rustbgpd_wire::Safi;
use std::collections::HashSet;
use std::sync::{Arc, Weak};
use tracing::info;

/// Retained-route provenance for one peer.
#[derive(Debug, Default)]
pub(super) struct StaleSuppliers {
    /// The session whose routes the latest mark made stale. Every stale
    /// route not filed in an older generation was supplied by it or by an
    /// earlier incarnation under the same id.
    newest: u64,
    /// The newest session that can have supplied each generation's routes,
    /// indexed by generation.
    bounds: Vec<u64>,
    /// The transaction owns the boundary. Rollback drops it without a RIB walk.
    redial: Weak<RetainedRedial>,
    /// A route was already stale at a mark without a tracked supplier: a
    /// family other than unicast, or one retained before any recorded mark.
    untracked_older: bool,
}

impl RibManager {
    pub(super) fn capture_retained_redial(
        &mut self,
        peer: PeerId,
        session_id: u64,
        boundary: &Arc<RetainedRedial>,
    ) {
        if self.retained_stale_count(peer) == 0 {
            // No supplier can match this boundary, even after a later drop.
            let _ = boundary.0.set(0);
        } else if let Some(suppliers) = self.stale_suppliers.get_mut(&peer)
            && suppliers.newest == session_id
            && suppliers.redial.strong_count() == 0
            && boundary.0.set(suppliers.bounds.len()).is_ok()
        {
            suppliers.redial = Arc::downgrade(boundary);
        }
    }

    /// Record, before its routes are marked stale, that session `retiring`
    /// is the newest supplier of `peer`'s retained routes. Returns the
    /// generation the mark walk files already-stale unicast routes under,
    /// if it opens one.
    pub(super) fn record_retiring_supplier(&mut self, peer: PeerId, retiring: u64) -> Option<u32> {
        let previous = self.stale_suppliers.remove(&peer);
        let rib = self.ribs.get_mut(&peer)?;
        let stale = rib.retained_stale_count();
        let fresh = |untracked_older| StaleSuppliers {
            newest: retiring,
            bounds: Vec::new(),
            redial: Weak::new(),
            untracked_older,
        };
        // Split once, at the first mark across a live import boundary.
        let split = previous.as_ref().is_some_and(|p| {
            p.redial
                .upgrade()
                .is_some_and(|cut| cut.0.get() == Some(&p.bounds.len()))
        });
        let (record, generation) = match previous {
            _ if stale == 0 => {
                rib.clear_inherited();
                (fresh(retiring == 0), None)
            }
            Some(p) if p.newest == retiring && retiring != 0 && !split => (p, None),
            Some(mut previous) if previous.newest != 0 && retiring != 0 => {
                let unicast: u64 = rib
                    .stale_route_counts()
                    .filter(|((_, safi), _)| *safi == Safi::Unicast)
                    .map(|(_, counts)| counts.total())
                    .sum();
                previous.untracked_older |= stale != unicast;
                let generation = u32::try_from(previous.bounds.len()).ok();
                if generation.is_some() {
                    previous.bounds.push(previous.newest);
                } else {
                    previous.untracked_older = true;
                }
                previous.newest = retiring;
                (previous, generation)
            }
            _ => {
                rib.clear_inherited();
                (fresh(true), None)
            }
        };
        self.stale_suppliers.insert(peer, record);
        generation
    }

    /// Forget the record once nothing `peer` retains is stale. Filed keys
    /// leave as their routes do, so this reads only maintained counts.
    pub(super) fn prune_stale_suppliers(&mut self, peer: PeerId) {
        if self.stale_suppliers.contains_key(&peer) && self.retained_stale_count(peer) == 0 {
            self.forget_stale_suppliers(peer);
        }
    }

    /// Drop the record and every filed key.
    pub(super) fn forget_stale_suppliers(&mut self, peer: PeerId) {
        self.stale_suppliers.remove(&peer);
        if let Some(rib) = self.ribs.get_mut(&peer) {
            rib.clear_inherited();
        }
    }

    /// [`crate::RibUpdate::EndRetainedThrough`]: end the routes `peer`
    /// retains from session `through` or an earlier one.
    pub(super) fn end_retained_through(
        &mut self,
        peer: PeerId,
        through: u64,
        before_redial: Option<&Arc<RetainedRedial>>,
    ) -> RetainedEnd {
        let stale = self.retained_stale_count(peer);
        if stale == 0 {
            self.forget_stale_suppliers(peer);
            return RetainedEnd::Nothing;
        }
        let Some(suppliers) = self.stale_suppliers.get(&peer) else {
            return RetainedEnd::Unproven;
        };
        let newest = suppliers.newest;
        if through == 0 || newest == 0 {
            return RetainedEnd::Unproven;
        }
        let last = match before_redial {
            None => usize::MAX,
            Some(cut) => match cut.0.get() {
                None => return RetainedEnd::Unproven,
                Some(&generation) if suppliers.redial.as_ptr() == Arc::as_ptr(cut) => generation,
                // The original record expired with its last stale route.
                Some(_) => return RetainedEnd::Nothing,
            },
        };
        let all = through >= newest && suppliers.bounds.len() <= last;
        if all && self.current_session_id(peer).is_none() {
            // Every route the peer holds is retained and old enough: end it
            // exactly as the owner's own late `PeerDown` would.
            if self.retention_owner.get(&peer) != Some(&newest) || !self.in_graceful_restart(peer) {
                return RetainedEnd::Unproven;
            }
            info!(%peer, through, routes = stale, "ending the retained routes of a retired session");
            self.dispatch_peer_down(peer, newest);
            return RetainedEnd::Ended {
                routes: usize::try_from(stale).unwrap_or(usize::MAX),
            };
        }
        if !all && suppliers.untracked_older {
            return RetainedEnd::Unproven;
        }
        let ends: Vec<bool> = suppliers
            .bounds
            .iter()
            .enumerate()
            .map(|(index, &bound)| index <= last && bound <= through)
            .collect();
        self.advance_all_route_pages();
        let ended = self.with_selection_readiness(|manager| {
            manager.end_retained_with_readiness(peer, all, stale, &ends)
        });
        self.prune_stale_suppliers(peer);
        self.publish_gr_stale_routes(peer);
        self.prune_exact_export_rejections();
        ended
    }

    /// Collect and remove the routes to end under the readiness owner the
    /// caller holds, then re-select and distribute them as a stale sweep
    /// does. With `all`, a registered successor holds no stale route, so
    /// every stale unicast route ends; otherwise the generations `ends`
    /// accepts. Every visited route, removal and cleanup checkpoints.
    fn end_retained_with_readiness(
        &mut self,
        peer: PeerId,
        all: bool,
        stale: u64,
        ends: &[bool],
    ) -> RetainedEnd {
        let readiness = self.replacement_readiness.clone();
        let mut inventory = || {
            super::replacement_readiness_checkpoint_at(&readiness, "retained_end_inventory", false);
        };
        let purge =
            || super::replacement_readiness_checkpoint_at(&readiness, "retained_end_purge", false);
        let mut cleanup =
            || super::replacement_readiness_checkpoint_at(&readiness, "gr_intern_cleanup", false);
        let bmp_in_post = self.bmp_in_post_wanted();
        let Some(rib) = self.ribs.get_mut(&peer) else {
            return RetainedEnd::Nothing;
        };
        let keys = if all {
            let mut keys = Vec::new();
            for route in rib.iter_slots().inspect(|_| inventory()).flatten() {
                if route.is_stale || route.status.is_llgr_stale() {
                    keys.push((route.prefix, route.path_id));
                }
            }
            if u64::try_from(keys.len()).unwrap_or(u64::MAX) != stale {
                // A live successor's other families: no precise end here.
                return RetainedEnd::Unproven;
            }
            keys
        } else {
            rib.inherited_keys_with_checkpoint(
                |generation| {
                    usize::try_from(generation)
                        .ok()
                        .and_then(|index| ends.get(index))
                        .copied()
                        .unwrap_or(false)
                },
                &mut inventory,
            )
        };
        if keys.is_empty() {
            return RetainedEnd::Nothing;
        }
        let bmp_in_post_keys = if bmp_in_post {
            keys.clone()
        } else {
            Vec::new()
        };
        info!(%peer, routes = keys.len(), "ending the retained routes of a retired session");
        let routes = keys.len();
        let mut affected = HashSet::with_capacity(routes);
        for (prefix, path_id) in keys {
            purge();
            if rib.take_route(&prefix, path_id).is_some() {
                affected.insert(prefix);
            }
        }
        let lens = rib.unicast_lens();
        self.emit_bmp_in_post_changes(peer, &bmp_in_post_keys, &[]);
        self.stamp_received_write(peer);
        if let Some(label) = Self::owned_label(peer) {
            super::helpers::set_rib_prefixes(
                &self.metrics,
                &label,
                super::helpers::UNICAST_FAMILIES,
                lens,
            );
        }
        let mut changed = self.recompute_best(&affected);
        self.distribute_changes(&changed, &affected);
        super::retire_hash_set(&mut changed, &mut inventory);
        super::retire_hash_set(&mut affected, &mut inventory);
        self.note_paced_fallback(
            PacedJob::SourceDeparture,
            PacedFallbackCause::IneligibleShape,
            peer,
        );
        self.gc_attr_intern_with_checkpoint(&mut cleanup);
        RetainedEnd::Ended { routes }
    }
}
