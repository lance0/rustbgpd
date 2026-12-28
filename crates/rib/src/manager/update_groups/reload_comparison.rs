//! The shared old-to-new move of a paged policy reload, kept row by row
//! while its private table is built.
//!
//! Every page compares the rows it staged with the old table. A log on the
//! old table names the rows that input changed there since; a page of it is
//! compared again each turn. The old table is also read once, for rows whose
//! prefix the Loc-RIB no longer has, which no page would name. A page also
//! encodes what its rows send, so that the longest message is known. The
//! commit then takes the move as it stands and compares nothing.

use super::optional_retirement::retire_supplements;
use super::policy_transition::{
    BatchedRowRule, InventoryLog, OwnSlot, retire_inventory_vec, retire_plain_shards,
};
use super::{
    AddrMap, BatchedMemberSupplement, BatchedTransitionCounters, BatchedTransitionInventory,
    GroupRibOut, NextHopAction, PagedEncodings, RejectedBatchedInventory, RuleClasses, SlotChange,
};
use crate::PeerId;
use crate::adj_rib_in::AdjRibIn;
use crate::adj_rib_out::BucketCursor;
use crate::fast_hash::{FastSet, ShardedMap};
use crate::loc_rib::registration_page_rows;
use crate::manager::RibManager;
use crate::manager::distribution::probe_exact_export_announcements;
use crate::manager::initial_member_replay::{PacedFallbackCause, PacedJob};
use crate::route::Route;
use crate::update::ExactExportCandidate;
use rustbgpd_wire::Prefix;

/// The list that holds the private correction for a row's own source.
#[derive(Clone, Copy, Default)]
enum OwnRow {
    #[default]
    None,
    Announce,
    Withdraw,
}

/// The entries that one slab slot of the private table contributed.
#[derive(Clone, Copy, Default)]
struct SlotRows {
    /// Position in the shared announcements, counted from one.
    announce: u32,
    /// Position in the list that `own` names.
    own_index: u32,
    own: OwnRow,
    /// The old table has a row at this key too.
    matched: bool,
}

/// Rows that may refuse the shared move before the comparison gives up.
const REFUSED_ROWS: usize = crate::loc_rib::REGISTRATION_PAGE_SIZE;

#[derive(Clone, Copy)]
enum Validity {
    Current,
    /// Too many rows refused the move. The commit looks at one again.
    Refused,
    Unusable(PacedFallbackCause),
}

pub(in crate::manager) struct ReloadComparison {
    source: usize,
    /// The moving clients and the control context their rows were read with.
    clients: AddrMap<PeerId, Option<(u32, u32)>>,
    rs_asns: Vec<u32>,
    announce: Vec<Route>,
    next_hop_override: Vec<Option<NextHopAction>>,
    /// The control rule of each `announce` row, aligned with it.
    rules: Vec<u32>,
    classes: RuleClasses,
    /// Rows to expect in the new table. The first control rule reserves
    /// room for as many: growing would hash every rule again in one page.
    most_rows: usize,
    supplements: AddrMap<PeerId, BatchedMemberSupplement>,
    withdraw: ShardedMap<Prefix, ()>,
    /// Whether the new table denied a path that the old one does not, by
    /// family. Never reset: a stale `true` only costs a scan.
    new_denials: [bool; 2],
    /// Rows that both tables have.
    matched: usize,
    /// Never reset: a stale `true` only makes clients look for corrections.
    fallback_changed: bool,
    slots: Vec<SlotRows>,
    /// Rows of the old table that changed since they were compared.
    changed: InventoryLog,
    cursor: BucketCursor,
    /// Next slab slot of the old table to look up in the new one.
    old_slot: usize,
    old_finished: bool,
    /// Rows that refused the shared move when last compared. Input reaches
    /// the old table first, so a row can refuse until its page repairs it.
    refused: FastSet<Prefix>,
    /// `None` once a row did not encode. The commit then checks every row.
    encoded: Option<PagedEncodings>,
    validity: Validity,
}

/// Why a group's shared move is refused, and what it had built.
type RefusedMove = (PacedFallbackCause, Option<Box<RejectedBatchedInventory>>);

#[cfg(test)]
thread_local! {
    /// Encode nothing in the pages, so that the commit checks every row.
    pub(in crate::manager) static ENCODE_AT_COMMIT: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

/// Count the rows that one more would move to a larger allocation.
#[cfg(test)]
fn count_growth<T>(rows: &Vec<T>) {
    if rows.len() == rows.capacity() {
        crate::manager::slice_timing::record_work("reload_rows_moved", rows.len());
    }
}

/// Room for what `rows` can grow to in one build. Input can add more than a
/// quarter, but then the lists move once and have twice the room. The pages of
/// a reservation that no row reaches use no memory.
fn with_room(rows: usize) -> usize {
    rows + rows / 4 + rows.min(registration_page_rows())
}

fn position(len: usize) -> u32 {
    u32::try_from(len).expect("one entry per slab slot at most")
}

impl ReloadComparison {
    fn is_current(&self) -> bool {
        matches!(self.validity, Validity::Current)
    }

    /// Whether the old table has been read to its end. Until then the job
    /// needs more turns, however quiet the input is.
    pub(in crate::manager) fn walked(&self) -> bool {
        self.old_finished || !self.is_current()
    }

    /// Drop what `prefix` contributed. Call this before its row in `new`
    /// changes: the row leads to the entries.
    fn forget(&mut self, new: &GroupRibOut, prefix: &Prefix) {
        if !self.is_current() {
            return;
        }
        self.withdraw.remove(prefix);
        self.refused.remove(prefix);
        let slot_of = |prefix: &Prefix| new.table.handle(prefix, 0).map(|slot| slot as usize);
        let Some(slot) = slot_of(prefix) else {
            return;
        };
        let Some(rows) = self.slots.get_mut(slot).map(std::mem::take) else {
            return;
        };
        self.matched -= usize::from(rows.matched);
        // Every entry belongs to a staged row, so the one that fills a hole
        // is found the same way.
        if let Some(index) = (rows.announce as usize).checked_sub(1) {
            self.announce.swap_remove(index);
            self.next_hop_override.swap_remove(index);
            self.rules.swap_remove(index);
            if let Some(moved) = self.announce.get(index) {
                let slot = slot_of(&moved.prefix).expect("staged entry");
                self.slots[slot].announce = rows.announce;
            }
        }
        let own = |supplements: &'_ mut AddrMap<PeerId, BatchedMemberSupplement>| {
            let source = new.table.unicast_slot(slot).expect("staged row").peer;
            let supplement = supplements.get_mut(&source).expect("own entry");
            let index = rows.own_index as usize;
            match rows.own {
                OwnRow::None => None,
                OwnRow::Announce => {
                    supplement.announce.swap_remove(index);
                    supplement.next_hop_override.swap_remove(index);
                    let moved = supplement.announce.get(index);
                    moved.map(|route| route.prefix)
                }
                OwnRow::Withdraw => {
                    supplement.withdraw.swap_remove(index);
                    let moved = supplement.withdraw.get(index);
                    moved.map(|&(prefix, _)| prefix)
                }
            }
        };
        if !matches!(rows.own, OwnRow::None)
            && let Some(moved) = own(&mut self.supplements)
        {
            let slot = slot_of(&moved).expect("staged entry");
            self.slots[slot].own_index = rows.own_index;
        }
    }

    /// Compare `prefix` in both tables, replacing what it contributed.
    /// A path that both deny gets its number from the old one. `paths` counts
    /// those of a source.
    fn compare(
        &mut self,
        old: &GroupRibOut,
        new: &mut GroupRibOut,
        prefix: &Prefix,
        paths: impl Fn(PeerId) -> usize,
        checkpoint: impl Fn(),
    ) {
        checkpoint();
        self.forget(new, prefix);
        if !self.is_current() {
            return;
        }
        #[cfg(test)]
        crate::manager::slice_timing::record_work("reload_compared_rows", 1);
        if let Some(denials) = new.policy_filtered.get_mut(prefix) {
            for (path, denial) in denials.iter_mut() {
                checkpoint();
                let number = old.path_number(prefix, path);
                self.new_denials[usize::from(matches!(prefix, Prefix::V6(_)))] |= number.is_none();
                denial.number = number.unwrap_or(0);
            }
        }
        let new = &*new;
        let Some(slot) = new.table.handle(prefix, 0) else {
            if old.table.get(prefix, 0).is_some() {
                self.withdraw.insert(*prefix, ());
            }
            return;
        };
        let route = new.table.unicast_slot(slot as usize).expect("staged row");
        let clients = &self.clients;
        let rs_control = |peer: PeerId| clients.get(&peer).copied().flatten();
        let rule = BatchedRowRule {
            source: old,
            destination: new,
            rs_asns: &self.rs_asns,
            rs_control: &rs_control,
        };
        let Ok(row) = rule.row(route, self.fallback_changed) else {
            self.refused.insert(*prefix);
            if self.refused.len() > REFUSED_ROWS {
                self.validity = Validity::Refused;
            }
            return;
        };
        self.fallback_changed |= row.fallback_changed;
        let mut rows = SlotRows {
            matched: row.matched,
            ..SlotRows::default()
        };
        self.matched += usize::from(row.matched);
        if row.changed {
            let class = if self.rs_asns.is_empty() {
                0
            } else {
                rule.class(route, &mut self.classes, self.most_rows)
            };
            #[cfg(test)]
            count_growth(&self.announce);
            self.rules.push(class);
            self.next_hop_override.push(row.next_hop);
            self.announce.push(route.clone());
            rows.announce = position(self.announce.len());
        }
        let announced = match row.own {
            OwnSlot::Controlled(SlotChange::Same) | OwnSlot::Same => None,
            OwnSlot::Controlled(SlotChange::Announce(row)) => Some(Some(*row)),
            OwnSlot::Announce(entry) => Some(Some((entry.route.clone(), entry.nh.clone()))),
            OwnSlot::Controlled(SlotChange::Withdraw) | OwnSlot::Withdraw => Some(None),
        };
        if let Some(announced) = announced {
            let supplement = self.supplements.entry(route.peer).or_default();
            if let Some(announced) = announced {
                rows.own = OwnRow::Announce;
                rows.own_index = position(supplement.announce.len());
                if supplement.announce.capacity() == 0 {
                    // Any of its paths can be the best one now. Only the old
                    // table counts those of a source that is leaving.
                    let held = old.source_counts.get(&route.peer);
                    let held = held.map_or(0, |counts| counts[0] + counts[1]);
                    let most = with_room(paths(route.peer).max(held));
                    supplement.reserve_exact(most.min(self.most_rows));
                }
                #[cfg(test)]
                count_growth(&supplement.announce);
                supplement.push(announced);
            } else {
                rows.own = OwnRow::Withdraw;
                rows.own_index = position(supplement.withdraw.len());
                supplement.withdraw.push((*prefix, 0));
            }
        }
        // Input that keeps changing control communities leaves unused rules.
        if self.classes.len() > new.table.len() + registration_page_rows() {
            self.validity = Validity::Unusable(PacedFallbackCause::InventoryIncomplete);
        }
        let slot = slot as usize;
        if self.slots.len() <= slot {
            self.slots.resize(slot + 1, SlotRows::default());
        }
        self.slots[slot] = rows;
    }

    /// Encode what each of `prefixes` contributed. Call this after comparing
    /// them: an entry without it would make `encoded` wrong for the move.
    fn encode<'a>(
        &mut self,
        new: &GroupRibOut,
        prefixes: impl IntoIterator<Item = &'a Prefix>,
        checkpoint: &mut impl FnMut(),
    ) {
        if !self.is_current() {
            return;
        }
        let Some(mut encoded) = self.encoded.take() else {
            return;
        };
        let mut candidates = Vec::new();
        for prefix in prefixes {
            let slot = new.table.handle(prefix, 0).map(|slot| slot as usize);
            let Some((slot, rows)) = slot.and_then(|slot| Some((slot, self.slots.get(slot)?)))
            else {
                continue;
            };
            if let Some(index) = (rows.announce as usize).checked_sub(1) {
                candidates.push(ExactExportCandidate::Unicast {
                    route: &self.announce[index],
                    next_hop_override: self.next_hop_override[index].as_ref(),
                });
            }
            if matches!(rows.own, OwnRow::Announce) {
                let source = new.table.unicast_slot(slot).expect("staged row").peer;
                let own = &self.supplements[&source];
                let index = rows.own_index as usize;
                candidates.push(ExactExportCandidate::Unicast {
                    route: &own.announce[index],
                    next_hop_override: own.next_hop_override[index].as_ref(),
                });
            }
        }
        let (results, complete) = probe_exact_export_announcements(
            encoded.peer,
            encoded.encoder.as_ref(),
            &candidates,
            checkpoint,
        );
        for result in &results {
            let Ok(result) = result else { return };
            encoded.longest = encoded.longest.max(result.encoded_len);
        }
        self.encoded = complete.then_some(encoded);
    }

    /// Release under a shared retirement budget. `false` leaves the rest.
    pub(in crate::manager) fn retire_page(&mut self, budget: &mut usize) -> bool {
        retire_supplements(&mut self.supplements, budget)
            && retire_inventory_vec(&mut self.announce, budget)
            && retire_inventory_vec(&mut self.next_hop_override, budget)
            && self.classes.retire_page(budget)
            && retire_plain_shards(&mut self.changed, budget)
    }

    /// The partial move, in the form that the paged retirement of the private
    /// table releases row by row.
    pub(in crate::manager) fn into_rejected(self: Box<Self>) -> Box<RejectedBatchedInventory> {
        Box::new(RejectedBatchedInventory::new(
            self.announce,
            self.next_hop_override,
            self.classes,
            self.supplements,
            BatchedTransitionCounters::default(),
        ))
    }
}

impl RibManager {
    /// Compare a paged reload of `clients` with their old table from its
    /// first page on.
    pub(in crate::manager) fn begin_reload_comparison(
        &mut self,
        source: usize,
        clients: impl Iterator<Item = PeerId> + Clone,
    ) -> Option<Box<ReloadComparison>> {
        // A client with a refused route would refuse it here too, and the
        // commit would have to encode the whole table for the others.
        let mut ready = clients.clone().filter(|&p| !self.vpn_client_behind(p));
        let encoded = ready.find_map(|peer| {
            Some(PagedEncodings {
                peer,
                encoder: self.peer_export_encoders.get(&peer)?.snapshot(),
                longest: 0,
            })
        });
        #[cfg(test)]
        let encoded = encoded.filter(|_| !ENCODE_AT_COMMIT.get());
        let clients: AddrMap<_, _> = clients
            .map(|peer| (peer, self.rs_control_context(peer)))
            .collect();
        let mut rs_asns: Vec<u32> = clients
            .keys()
            .filter_map(|peer| self.peer_rs_control.get(peer).copied())
            .collect();
        rs_asns.sort_unstable();
        rs_asns.dedup();
        let old = self.group_ribs.get_mut(&source)?;
        if old.inventory_log.is_some() {
            return None;
        }
        old.inventory_log = Some(ShardedMap::default());
        old.logs_denials = true;
        // Growing would move every row collected so far in one page.
        let most_rows = with_room(self.loc_rib.len()).max(registration_page_rows());
        Some(Box::new(ReloadComparison {
            source,
            clients,
            rs_asns,
            announce: Vec::with_capacity(most_rows),
            next_hop_override: Vec::with_capacity(most_rows),
            rules: Vec::with_capacity(most_rows),
            classes: RuleClasses::default(),
            most_rows,
            supplements: AddrMap::default(),
            withdraw: ShardedMap::default(),
            new_denials: [false; 2],
            matched: 0,
            fallback_changed: false,
            slots: Vec::with_capacity(most_rows),
            changed: ShardedMap::default(),
            cursor: BucketCursor::default(),
            old_slot: 0,
            old_finished: false,
            refused: FastSet::default(),
            encoded,
            validity: Validity::Current,
        }))
    }

    /// Before a page stages `prefixes` into the private table.
    pub(in crate::manager) fn forget_reload_rows<'a>(
        &self,
        comparison: &mut ReloadComparison,
        new: &GroupRibOut,
        prefixes: impl IntoIterator<Item = &'a Prefix>,
    ) {
        for prefix in prefixes {
            self.replacement_checkpoint_at("shared_inventory", false);
            comparison.forget(new, prefix);
        }
    }

    /// After a page staged `prefixes`.
    pub(in crate::manager) fn compare_reload_rows<'a>(
        &self,
        comparison: &mut ReloadComparison,
        new: &mut GroupRibOut,
        prefixes: impl IntoIterator<Item = &'a Prefix> + Clone,
    ) {
        let Some(old) = self.group_ribs.get(&comparison.source) else {
            comparison.validity = Validity::Unusable(PacedFallbackCause::GroupChanged);
            return;
        };
        let paths = |peer| self.ribs.get(&peer).map_or(0, AdjRibIn::len);
        for prefix in prefixes.clone() {
            comparison.compare(old, new, prefix, paths, || {
                self.replacement_checkpoint_at("shared_inventory", false);
            });
        }
        comparison.encode(new, prefixes, &mut || self.replacement_checkpoint(false));
    }

    /// Compare one page of what changed in the old table again, and look for
    /// rows of departed prefixes in one page of it.
    pub(in crate::manager) fn advance_reload_comparison(
        &mut self,
        comparison: &mut ReloadComparison,
        new: &mut GroupRibOut,
    ) {
        if !comparison.is_current() {
            // Nothing reads the log any more.
            self.stop_reload_comparison(comparison);
            return;
        }
        let Some(log) = self
            .group_ribs
            .get_mut(&comparison.source)
            .and_then(|old| old.inventory_log.as_mut())
        else {
            comparison.validity = Validity::Unusable(PacedFallbackCause::GroupChanged);
            return;
        };
        if comparison.changed.is_empty() && !log.is_empty() {
            comparison.changed = std::mem::take(log);
            comparison.cursor = BucketCursor::default();
        }
        let old = &self.group_ribs[&comparison.source];
        // No limit of paths, as for the repairs of the build: input adds keys,
        // however many paths they have.
        let mut budget = registration_page_rows();
        let mut compared = Vec::new();
        let paths = |peer| self.ribs.get(&peer).map_or(0, AdjRibIn::len);
        while let Some((key, _)) = comparison.cursor.next(&mut comparison.changed, &mut budget) {
            debug_assert_eq!(key.1, 0, "a shared table has one path per prefix");
            comparison.compare(old, new, &key.0, paths, || {
                self.replacement_checkpoint_at("shared_inventory", false);
            });
            compared.push(key.0);
        }
        comparison.encode(new, &compared, &mut || self.replacement_checkpoint(false));
        if comparison.old_finished || !comparison.is_current() {
            return;
        }
        // A page of the build compares every prefix that the Loc-RIB has, and
        // the log names a row that input adds behind this cursor.
        let slots = old.table.unicast_slot_count();
        let end = slots.min(comparison.old_slot + registration_page_rows());
        for slot in comparison.old_slot..end {
            self.replacement_checkpoint_at("shared_inventory", false);
            #[cfg(test)]
            crate::manager::slice_timing::record_work("reload_old_slots", 1);
            if let Some(row) = old.table.unicast_slot(slot)
                && self.loc_rib.get(&row.prefix).is_none()
                && new.table.get(&row.prefix, 0).is_none()
            {
                comparison.withdraw.insert(row.prefix, ());
            }
        }
        comparison.old_slot = end;
        comparison.old_finished = end == slots;
    }

    /// Whether the comparison describes both tables as they are now.
    pub(in crate::manager) fn reload_comparison_settled(
        &self,
        comparison: &ReloadComparison,
    ) -> bool {
        !comparison.is_current()
            || (comparison.changed.is_empty()
                && self
                    .group_ribs
                    .get(&comparison.source)
                    .and_then(|old| old.inventory_log.as_ref())
                    .is_none_or(ShardedMap::is_empty))
    }

    /// Detach the old table's log in the turn that ends the comparison, or
    /// it would grow for as long as the group lives.
    pub(in crate::manager) fn stop_reload_comparison(&mut self, comparison: &mut ReloadComparison) {
        let old = self.group_ribs.get_mut(&comparison.source);
        let log = old.and_then(|old| {
            old.logs_denials = false;
            old.inventory_log.take()
        });
        if comparison.is_current() && log.is_none_or(|log| !log.is_empty()) {
            comparison.validity = Validity::Unusable(PacedFallbackCause::GroupChanged);
        }
    }

    /// The shared move of `members`, or its refusal, without reading a row.
    /// `None` when the comparison cannot vouch for the tables, so that the
    /// commit must walk them. `rs_asns` becomes the set that the rows' control
    /// rules cover.
    pub(in crate::manager) fn finish_reload_comparison(
        &self,
        mut comparison: Box<ReloadComparison>,
        (source, destination): (usize, usize),
        members: &[PeerId],
        rs_asns: &mut Vec<u32>,
    ) -> Option<Result<BatchedTransitionInventory, RefusedMove>> {
        let (old, new) = (
            self.group_ribs.get(&source)?,
            &self.group_ribs[&destination],
        );
        // A role that can block a route rules out the paged build.
        debug_assert!(old.otc_blocked.is_empty() && new.otc_blocked.is_empty());
        let same_clients = comparison.source == source
            && members.iter().all(|&peer| {
                self.replacement_checkpoint(false);
                comparison.clients.get(&peer) == Some(&self.rs_control_context(peer))
            });
        // Each row of the old table is either in the new one or withdrawn.
        let complete = comparison.matched + comparison.withdraw.len() == old.table.len();
        let unusable = match comparison.validity {
            _ if !same_clients => PacedFallbackCause::SourceChanged,
            Validity::Current if comparison.refused.is_empty() && !complete => {
                PacedFallbackCause::InventoryIncomplete
            }
            Validity::Current if comparison.refused.is_empty() => {
                *rs_asns = std::mem::take(&mut comparison.rs_asns);
                let inventory = self.compared_move(*comparison, new);
                if inventory.encoded.is_none() {
                    let cause = PacedFallbackCause::ProofState;
                    self.note_paced_fallback(PacedJob::ReloadBuild, cause, members[0]);
                }
                #[cfg(test)]
                self.assert_compared_move((old, new), members, rs_asns, &inventory);
                return Some(Ok(inventory));
            }
            Validity::Unusable(cause) => cause,
            Validity::Current | Validity::Refused => {
                let clients = &comparison.clients;
                let rule = BatchedRowRule {
                    source: old,
                    destination: new,
                    rs_asns: &comparison.rs_asns,
                    rs_control: &|peer| clients.get(&peer).copied().flatten(),
                };
                let refusal = comparison.refused.iter().find_map(|prefix| {
                    self.replacement_checkpoint(false);
                    let route = new.table.get(prefix, 0)?;
                    rule.row(route, false).err()
                });
                if let Some(cause) = refusal {
                    return Some(Err((cause, Some(comparison.into_rejected()))));
                }
                PacedFallbackCause::InventoryIncomplete
            }
        };
        self.note_paced_fallback(PacedJob::ReloadBuild, unusable, members[0]);
        while !comparison.retire_page(&mut registration_page_rows()) {
            self.replacement_checkpoint(true);
        }
        None
    }

    fn compared_move(
        &self,
        mut done: ReloadComparison,
        new: &GroupRibOut,
    ) -> BatchedTransitionInventory {
        // Neither is needed any more, and the commit is the peak.
        done.classes.finish();
        if done.classes.is_empty() {
            done.rules = Vec::new();
        }
        let mut withdraw = Vec::with_capacity(done.withdraw.len());
        for prefix in done.withdraw.keys() {
            self.replacement_checkpoint(false);
            withdraw.push((*prefix, 0));
        }
        done.supplements
            .retain(|_, rows| !rows.announce.is_empty() || !rows.withdraw.is_empty());
        if done.encoded.is_some() {
            for rows in done.supplements.values_mut() {
                rows.encoded = rows.announce.len();
            }
        }
        BatchedTransitionInventory {
            announce: done.announce.into(),
            next_hop_override: done.next_hop_override.into(),
            rules: done.rules.into(),
            classes: done.classes,
            variants: super::RuleVariants::default(),
            fallback_changed: done.fallback_changed,
            withdraw,
            supplements: done.supplements,
            encoded: done.encoded,
            new_denials: Some(done.new_denials),
            counters: new.batched_transition_counters(),
        }
    }

    /// Every reload that a test commits in pages must bring the move that
    /// the one-turn walk of the same tables finds.
    #[cfg(test)]
    fn assert_compared_move(
        &self,
        (old, new): (&GroupRibOut, &GroupRibOut),
        members: &[PeerId],
        rs_asns: &[u32],
        paged: &BatchedTransitionInventory,
    ) {
        use std::collections::{BTreeMap, HashMap};
        type Row = (PeerId, std::sync::Arc<crate::attr_set::AttrSet>);
        let visits = crate::manager::WITHDRAW_SCAN_VISITS.get();
        let walked = Self::batched_transition_inventory(
            old,
            new,
            rs_asns,
            &|peer| self.rs_control_context(peer),
            false,
            |_| {},
            &mut |_| {},
        );
        crate::manager::WITHDRAW_SCAN_VISITS.set(visits);
        let walked = walked.unwrap_or_else(|_| panic!("the walk refuses a paged move"));
        let row = |route: &Route| -> Row { (route.peer, std::sync::Arc::clone(&route.attributes)) };
        let shared = |inventory: &BatchedTransitionInventory| -> HashMap<Prefix, _> {
            let rows = inventory.announce.iter().zip(&*inventory.next_hop_override);
            rows.enumerate()
                .map(|(i, (route, nh))| {
                    let rule = inventory.rules.get(i).copied().unwrap_or(0);
                    let control = (rule != 0).then(|| {
                        let (standard, large) = inventory.classes.control(rule);
                        (standard.to_vec(), large.to_vec())
                    });
                    (route.prefix, (row(route), nh.clone(), control))
                })
                .collect()
        };
        assert_eq!(shared(paged), shared(&walked), "shared announcements");
        assert_eq!(paged.announce.len(), walked.announce.len());
        let withdrawn = |inventory: &BatchedTransitionInventory| {
            let mut keys = inventory.withdraw.clone();
            keys.sort_unstable();
            keys
        };
        assert_eq!(withdrawn(paged), withdrawn(&walked), "withdrawals");
        let new_denials = paged.new_denials.expect("compared");
        for (prefix, denials) in &new.policy_filtered {
            for (path, denial) in denials.iter() {
                let number = old.path_number(prefix, path);
                assert_eq!(denial.number, number.unwrap_or(0), "number of {prefix}");
                let family = usize::from(matches!(prefix, Prefix::V6(_)));
                assert!(number.is_some() || new_denials[family]);
            }
        }
        let private = |inventory: &BatchedTransitionInventory| -> BTreeMap<PeerId, _> {
            let rows = inventory.supplements.iter();
            let rows = rows.filter(|(peer, _)| members.contains(peer));
            rows.map(|(&peer, own)| {
                let announce: HashMap<Prefix, _> = own
                    .rows()
                    .map(|(route, nh)| (route.prefix, (row(route), nh.cloned())))
                    .collect();
                let mut withdraw = own.withdraw.clone();
                withdraw.sort_unstable();
                (peer, (announce, own.announce.len(), withdraw))
            })
            .collect()
        };
        assert_eq!(private(paged), private(&walked), "private corrections");
        assert!(paged.fallback_changed || !walked.fallback_changed);
        if let Some(encoded) = &paged.encoded {
            let own = paged.supplements.values().flat_map(|own| {
                assert_eq!(own.encoded, own.announce.len());
                own.rows()
            });
            let next_hops = paged.next_hop_override.iter().map(Option::as_ref);
            let rows = paged.announce.iter().zip(next_hops);
            for (route, next_hop_override) in rows.chain(own) {
                let candidate = ExactExportCandidate::Unicast {
                    route,
                    next_hop_override,
                };
                let result = encoded.encoder.probe_announcement(candidate);
                let len = result.expect("the pages encoded this row").encoded_len;
                assert!(len <= encoded.longest, "{}: {len} bytes", route.prefix);
            }
        }
        let peers = self.outbound_peers.keys().chain(new.source_counts.keys());
        for &peer in peers {
            let rows = |inventory: &BatchedTransitionInventory| {
                let mut rows = inventory.counters.rows_for(peer, &mut || {});
                rows.sort_by_key(|(label, action, _)| (label.clone(), format!("{action:?}")));
                rows
            };
            assert_eq!(rows(paged), rows(&walked), "counters of {peer}");
        }
    }
}
