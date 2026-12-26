//! Which denied paths each client of an update group was told of.
//!
//! `PolicyFiltered` events follow the group's policy decision, not the
//! client's writer. The group's table holds the denied paths once, each with
//! the number of its denial from one counter. A client has a number per
//! family: it was told of every denied path of its table up to that number.
//! The rest is read from the table in pages. A client's number rises only
//! where its events are sent, so a missed step can repeat an event but not
//! lose one. A client that joins another group starts from zero there, and its
//! pass skips what it was told in the old table.
//!
//! A client without a group has its own record, `policy_filtered_routes`.

use std::collections::{BTreeMap, HashMap, HashSet, btree_map};
use std::ops::Bound;

use rustbgpd_wire::{Ipv6Prefix, Prefix};

use super::update_groups::{GroupDenials, GroupRibOut, NumberedDenials};
use super::{PolicyFilteredBucket, PolicyFilteredRouteKey, RibManager};
use crate::PeerId;
use crate::loc_rib::{page_candidate_budget, registration_page_rows};

fn family_index(prefix: &Prefix) -> usize {
    usize::from(matches!(prefix, Prefix::V6(_)))
}

/// One pass over a family of the client's table, in prefix order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Scan {
    /// The pass tells of denials up to this number.
    until: u64,
    /// The client was told live of every denial after `until` up to this one.
    live: u64,
    /// The last prefix that the pass has read. It stays valid when the table
    /// changes and when the client moves to another table.
    after: Option<Prefix>,
    /// The last denied prefix when the pass began. No denial up to `until` is
    /// behind it, so input that denies higher prefixes cannot prolong the pass.
    end: Option<Prefix>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Told {
    /// The client was told of every denied path up to this number.
    number: u64,
    scan: Option<Scan>,
}

impl Told {
    /// Every denial up to this number is told, or an open scan tells it.
    fn covered(&self) -> u64 {
        self.scan.map_or(self.number, |scan| scan.live)
    }

    fn was_told(&self, prefix: &Prefix, number: u64) -> bool {
        number <= self.number
            || self.scan.is_some_and(|scan| {
                if number > scan.until {
                    number <= scan.live
                } else {
                    scan.after.is_some_and(|after| *prefix <= after)
                }
            })
    }
}

/// What a client was told before it joined its group. A pass over the group's
/// table skips those paths. The old table may go on changing: a path that it no
/// longer denies under the old number is only told again.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Before {
    gid: usize,
    /// `GroupRibOut::installed_denials` of the old table, which names it, or
    /// the number that the client's own record took.
    table: u64,
    told: [Told; 2],
    /// The newest number of any group when the client moved. A path that the
    /// new table denied later was permitted in between.
    moved: u64,
    /// The same for the table before that one, if the client left while its
    /// pass went on. There is no third one.
    earlier: Option<Box<Before>>,
}

impl Before {
    fn tables(&self) -> impl Iterator<Item = u64> {
        [Some(self.table), self.earlier.as_ref().map(|e| e.table)]
            .into_iter()
            .flatten()
    }
}

/// The denied paths of a table that is gone.
enum LeftTable {
    Group(NumberedDenials),
    /// The record of a client that had no group.
    Own(BTreeMap<Prefix, PolicyFilteredBucket>),
}

impl LeftTable {
    #[cfg(test)]
    fn len(&self) -> usize {
        match self {
            Self::Group(table) => table.len(),
            Self::Own(record) => record.len(),
        }
    }

    /// Free one page of rows. `true` if none is left.
    fn release_page(&mut self) -> bool {
        match self {
            Self::Group(table) => table.release_page(),
            Self::Own(record) => {
                for _ in 0..registration_page_rows() {
                    record.pop_first();
                }
                record.is_empty()
            }
        }
    }
}

#[derive(Default)]
pub(super) struct DenialsTold {
    /// The number of the last denial of any group.
    last: u64,
    clients: HashMap<PeerId, [Told; 2]>,
    /// Clients with an open or a held pass that had another table before.
    before: HashMap<PeerId, Before>,
    /// Those tables that are gone, by `Before::table`.
    left: HashMap<u64, LeftTable>,
    /// A client may need one of `left` no more since a page looked at them.
    check_left: bool,
    /// Tables that no client needs any more, to be freed in pages.
    unused: Vec<LeftTable>,
    /// Clients with an open scan, each with the number of its pass.
    scanning: BTreeMap<PeerId, u64>,
    /// The number of the last pass.
    passes: u64,
    /// The group whose scans had the last page.
    turn: usize,
    /// Whether the groups' pages go to the oldest pass this time round, and
    /// not to the scans at the lowest prefix.
    oldest: bool,
    /// The last table that took its numbers from another one.
    inherited: Option<Inherited>,
    /// Whether a selection hold kept back what a client is owed, by family.
    held: [bool; 2],
}

/// Clients that read a page of their group's table together.
struct Readers {
    gid: usize,
    /// The family.
    index: usize,
    after: Option<Prefix>,
    /// The next prefix where other clients of the group stand.
    meet: Option<Prefix>,
    /// Where all of them came from.
    before: Option<Before>,
    /// In the order of their passes.
    cohort: Vec<PeerId>,
}

/// `new` has its numbers from `old`. A client of `old` that moves to `new`
/// keeps its own numbers until either denies another path, or `old` ends a
/// denial.
struct Inherited {
    old: usize,
    new: usize,
    /// `GroupRibOut::denials_ended` of `old`.
    ended: u64,
}

/// What a client was told in the group that it leaves for another one.
pub(super) struct CarriedDenials {
    before: Before,
    /// The new table has its numbers from the old one.
    inherited: bool,
    /// The denied paths of the old table, if its last client leaves and still
    /// needs them.
    table: Option<NumberedDenials>,
}

impl DenialsTold {
    pub(super) fn next_number(&self) -> u64 {
        self.last + 1
    }

    /// `gid` denied other paths under `number`.
    fn new_denials(&mut self, gid: usize, number: u64) {
        self.last = self.last.max(number);
        self.new_table(gid);
    }

    /// Give out the next number.
    pub(super) fn take_number(&mut self) -> u64 {
        self.last += 1;
        self.last
    }

    /// The table of `gid` is not the one that gave or took numbers.
    pub(super) fn new_table(&mut self, gid: usize) {
        self.inherited
            .take_if(|pair| pair.old == gid || pair.new == gid);
    }

    pub(super) fn remove(&mut self, peer: PeerId) {
        self.clients.remove(&peer);
        self.scanning.remove(&peer);
        self.check_left |= self.before.remove(&peer).is_some();
    }

    /// Whether a client that left the table `installed` still needs its denied
    /// paths.
    pub(super) fn needs_table(&self, installed: u64) -> bool {
        let mut needed = self.before.values().flat_map(Before::tables).inspect(|_| {
            #[cfg(test)]
            super::slice_timing::record_work("left_table_checks", 1);
        });
        needed.any(|table| table == installed)
    }

    pub(super) fn keep_table(&mut self, table: NumberedDenials) {
        if !table.is_empty() {
            self.left.insert(table.installed, LeftTable::Group(table));
        }
    }

    /// Every page does this, once for all clients that moved, ended their pass
    /// or left since the last one.
    fn release_left_tables(&mut self) {
        if !std::mem::take(&mut self.check_left) || self.left.is_empty() {
            return;
        }
        #[cfg(test)]
        super::slice_timing::record_work("left_table_checks", self.before.len() + self.left.len());
        let needed: HashSet<_> = self.before.values().flat_map(Before::tables).collect();
        let unused = self.left.extract_if(|table, _| !needed.contains(table));
        self.unused.extend(unused.map(|(_, table)| table));
    }

    /// `peer` has an open scan.
    fn start_pass(&mut self, peer: PeerId) {
        if let btree_map::Entry::Vacant(entry) = self.scanning.entry(peer) {
            self.passes += 1;
            entry.insert(self.passes);
        }
    }

    /// Forget where those clients came from that have read their new table.
    fn end_passes(&mut self, peers: impl IntoIterator<Item = PeerId>) {
        let held = self.held != [false; 2];
        for peer in peers {
            if !held && !self.scanning.contains_key(&peer) {
                self.check_left |= self.before.remove(&peer).is_some();
            }
        }
    }
}

impl RibManager {
    /// `peer` joins `gid` and was told nothing there yet, but it can have its
    /// own record.
    pub(super) fn start_denials_told(&mut self, peer: PeerId, gid: usize) {
        let numbers = &mut self.denials_told;
        let told = <[Told; 2]>::default();
        numbers.clients.insert(peer, told);
        let record = self.policy_filtered_routes.remove(&peer);
        let Some(record) = record.filter(|record| !record.is_empty()) else {
            self.scan_owed_denials(peer, gid);
            return;
        };
        let table = numbers.take_number();
        let before = Before {
            gid,
            table,
            told,
            moved: table,
            earlier: None,
        };
        numbers.left.insert(table, LeftTable::Own(record));
        numbers.before.insert(peer, before);
        self.scan_owed_denials(peer, gid);
        self.denials_told.end_passes([peer]);
    }

    /// Before `peer` leaves group `old` for group `new`.
    pub(super) fn carry_denials_told(
        &mut self,
        peer: PeerId,
        old: usize,
        new: usize,
    ) -> Option<CarriedDenials> {
        let told = *self.denials_told.clients.get(&peer)?;
        let inherited = self.numbers_inherited(old, new);
        let group = self.group_ribs.get_mut(&old)?;
        let before = Before {
            gid: old,
            table: group.installed_denials(),
            told,
            moved: 0,
            // Out of `before`, or leaving the group would release its table.
            earlier: self.denials_told.before.remove(&peer).map(Box::new),
        };
        let table = (!inherited && group.members.len() == 1).then(|| group.take_numbered_denials());
        Some(CarriedDenials {
            before,
            inherited,
            table,
        })
    }

    /// Install `peer` in `gid`. It keeps what it was told in another group if
    /// the table of `gid` has its numbers from there. Else a pass tells it
    /// what it was not told there.
    pub(super) fn install_moved_member(
        &mut self,
        gid: usize,
        peer: PeerId,
        carried: Option<CarriedDenials>,
    ) {
        self.install_group_member(gid, peer);
        let Some(carried) = carried else {
            return;
        };
        let told = &mut self.denials_told;
        // Unless the table with the numbers was thrown away since.
        let pair = told.inherited.as_ref();
        let inherited = carried.inherited
            && pair.is_some_and(|pair| (pair.old, pair.new) == (carried.before.gid, gid));
        if inherited {
            told.clients.insert(peer, carried.before.told);
            told.scanning.remove(&peer);
            if carried.before.told.iter().any(|told| told.scan.is_some()) {
                told.start_pass(peer);
            }
            let earlier = carried.before.earlier;
            told.before.extend(earlier.map(|before| (peer, *before)));
            self.scan_owed_denials(peer, gid);
        } else {
            let mut before = carried.before;
            before.moved = told.last;
            // A third table would keep one more set of denied paths.
            if let Some(earlier) = &mut before.earlier {
                earlier.earlier = None;
            }
            told.check_left = true;
            told.before.insert(peer, before);
        }
        let told = &mut self.denials_told;
        if let Some(table) = carried.table {
            told.keep_table(table);
        }
        told.end_passes([peer]);
    }

    /// Whether `new` still has the numbers of `old`.
    fn numbers_inherited(&self, old: usize, new: usize) -> bool {
        let pair = self.denials_told.inherited.as_ref();
        let ended = self.group_ribs.get(&old).map(GroupRibOut::denials_ended);
        pair.is_some_and(|pair| (pair.old, pair.new, Some(pair.ended)) == (old, new, ended))
    }

    /// Whether `peer` was told of this path before it joined its group and it
    /// was denied ever since. `number` is the one of its new table.
    fn told_before(
        &self,
        peer: PeerId,
        before: &Before,
        prefix: &Prefix,
        path: &(PeerId, u32),
        number: u64,
    ) -> bool {
        let old = match self.denials_told.left.get(&before.table) {
            Some(LeftTable::Group(table)) => table.number(prefix, path),
            // `Before::told` is all zero then.
            Some(LeftTable::Own(record)) => record.get(prefix).and_then(|bucket| {
                let key = PolicyFilteredRouteKey {
                    target_peer: peer,
                    source_peer: path.0,
                    prefix: *prefix,
                    path_id: path.1,
                };
                let told = match bucket {
                    PolicyFilteredBucket::One(told) => *told == key,
                    PolicyFilteredBucket::Many(told) => told.contains(&key),
                };
                told.then_some(0)
            }),
            None => {
                let group = self.group_ribs.get(&before.gid);
                group
                    .filter(|group| group.installed_denials() == before.table)
                    .and_then(|group| group.path_number(prefix, path))
            }
        };
        number <= before.moved
            && old.is_some_and(|old| {
                let earlier = before.earlier.as_ref();
                before.told[family_index(prefix)].was_told(prefix, old)
                    || earlier
                        .is_some_and(|earlier| self.told_before(peer, earlier, prefix, path, old))
            })
    }

    /// The pages of a reload gave the new table its numbers. `new_denials`
    /// tells for which families it denies more than the old one.
    pub(super) fn denials_compared(&mut self, old: usize, new: usize, new_denials: [bool; 2]) {
        let source = &self.group_ribs[&old];
        let (newest, ended) = (source.newest_denial(), source.denials_ended());
        let group = self.group_ribs.get_mut(&new).expect("reload destination");
        group.denials_inherited(newest, new_denials);
        self.denials_told.inherited = Some(Inherited { old, new, ended });
    }

    /// Start a pass over each family that `peer` is owed denials of, unless
    /// one goes on: what is new waits for its end, so that no family holds back
    /// the other. A family that a selection hold keeps back waits for its
    /// release.
    fn scan_owed_denials(&mut self, peer: PeerId, gid: usize) {
        let held = self.held_unicast();
        let Some(group) = self.group_ribs.get(&gid) else {
            return;
        };
        let newest = group.newest_denial();
        let Some(told) = self.denials_told.clients.get_mut(&peer) else {
            return;
        };
        if told.iter().any(|told| told.scan.is_some()) {
            return;
        }
        let mut owed = false;
        for index in 0..2 {
            let told = &mut told[index];
            if told.number >= newest[index] {
                continue;
            }
            if held[index] {
                self.denials_told.held[index] = true;
            } else {
                told.scan = Some(Scan {
                    until: newest[index],
                    live: newest[index],
                    after: None,
                    end: group.last_denied(index),
                });
                owed = true;
            }
        }
        if owed {
            self.denials_told.start_pass(peer);
        }
    }

    /// The selection hold of a family with owed denials ended.
    fn denials_released(&self) -> bool {
        let held = self.held_unicast();
        (0..2).any(|index| self.denials_told.held[index] && !held[index])
    }

    fn scan_released_denials(&mut self) {
        self.denials_told.held = [false; 2];
        let clients: Vec<_> = self.denials_told.clients.keys().copied().collect();
        for peer in clients {
            self.replacement_checkpoint(false);
            if let Some(gid) = self.grouped_member_of(peer) {
                self.scan_owed_denials(peer, gid);
            }
        }
        let moved: Vec<_> = self.denials_told.before.keys().copied().collect();
        self.denials_told.end_passes(moved);
    }

    /// A pass on `gid` denied `keys` under `number`. `before` is the newest
    /// denial of the table until then, by family. Tell the clients at once if
    /// one page can carry the events, else leave them to a scan.
    pub(super) fn tell_new_denials(
        &mut self,
        gid: usize,
        keys: &[PolicyFilteredRouteKey],
        number: u64,
        before: [u64; 2],
    ) {
        let Some(group) = self.group_ribs.get(&gid) else {
            return;
        };
        if keys.is_empty() || group.members.is_empty() {
            return;
        }
        self.denials_told.new_denials(gid, number);
        let mut members: Vec<_> = group.members.iter().copied().collect();
        members.sort_unstable();
        let one_page = keys.len().saturating_mul(members.len()) <= registration_page_rows();
        let held = self.held_unicast();
        let mut denied = [false; 2];
        for key in keys {
            self.replacement_checkpoint(false);
            denied[family_index(&key.prefix)] = true;
        }
        let rows: Vec<_> = if one_page {
            keys.iter()
                .map(|key| (*key, self.denial_source_scope(key)))
                .collect()
        } else {
            Vec::new()
        };
        for peer in members {
            self.replacement_checkpoint(false);
            let Some(told) = self.denials_told.clients.get_mut(&peer) else {
                continue;
            };
            let mut live = [false; 2];
            for index in 0..2 {
                let told = &mut told[index];
                // A client that is behind must not pass over what it is owed.
                live[index] =
                    denied[index] && one_page && !held[index] && told.covered() >= before[index];
                if live[index] {
                    match &mut told.scan {
                        Some(scan) => scan.live = number,
                        None => told.number = number,
                    }
                }
            }
            let scope = self.session_peer_scope(peer);
            for &(key, peer_scope) in &rows {
                if live[family_index(&key.prefix)] && key.source_peer != peer {
                    self.replacement_checkpoint(false);
                    let key = PolicyFilteredRouteKey {
                        target_peer: peer,
                        ..key
                    };
                    self.publish_policy_filtered_key(key, peer_scope, scope);
                }
            }
            self.scan_owed_denials(peer, gid);
        }
    }

    /// Pages wait for the end of an open distribution window. Route input
    /// denies nothing before that, and a page after each of its messages would
    /// read the same rows again and again. The bounds of the window let the
    /// pages go on while the input never stops.
    pub(super) fn denial_scans_runnable(&self) -> bool {
        !self.distribution_window_open()
            && (!self.denials_told.scanning.is_empty()
                || !self.denials_told.unused.is_empty()
                || self.denials_told.check_left
                || self.denials_released())
    }

    pub(super) fn advance_denial_scans(&mut self) -> bool {
        self.denial_scans_runnable() && self.with_ingest_readiness(Self::write_denial_page)
    }

    /// One page for clients that read together. It charges each row, and each
    /// owed path for each of those clients, and it has the usual bound of paths
    /// to look at. Only the paths of one prefix, for one client, can take more
    /// than a page. It also frees a page of a table that no client needs, so
    /// that neither waits for the other.
    fn write_denial_page(&mut self) -> bool {
        if self.denials_released() {
            self.scan_released_denials();
        }
        self.denials_told.release_left_tables();
        let unused = self.denials_told.unused.last_mut();
        let freed = unused.map(LeftTable::release_page);
        if freed == Some(true) {
            self.denials_told.unused.pop();
        }
        let Some(readers) = self.next_readers() else {
            self.denials_told.scanning.clear();
            return freed.is_some();
        };
        self.tell_readers(readers);
        true
    }

    /// The clients of the next page: those of a group whose scans stand at the
    /// same prefix. That is in turn the lowest one, where the most clients come
    /// to read together, and the one of the oldest pass, which new passes at
    /// the start of the table must not hold back.
    fn next_readers(&mut self) -> Option<Readers> {
        let clients = &self.denials_told.clients;
        let position = |peer: &PeerId| {
            let told = clients.get(peer)?;
            let index = usize::from(told[0].scan.is_none());
            Some((index, told[index].scan?.after))
        };
        let mut groups: BTreeMap<usize, Vec<_>> = BTreeMap::new();
        for &peer in self.denials_told.scanning.keys() {
            if let (Some(gid), Some(at)) = (self.grouped_member_of(peer), position(&peer)) {
                groups.entry(gid).or_default().push((peer, at));
            }
        }
        let turn = self.denials_told.turn;
        let next = groups
            .range(turn + 1..)
            .next()
            .or_else(|| groups.iter().next());
        let (&gid, peers) = next?;
        self.denials_told.oldest ^= gid <= turn;
        self.denials_told.turn = gid;
        let oldest = self.denials_told.oldest;
        let passes = &self.denials_told.scanning;
        let first = peers
            .iter()
            .min_by_key(|(peer, at)| ((!oldest).then_some(*at), passes[peer]));
        let &(_, (index, after)) = first?;
        // Where the page meets other clients, they read on together.
        let meet = peers
            .iter()
            .filter_map(|(_, at)| (at.0 == index).then_some(at.1?))
            .filter(|&prefix| after.is_none_or(|after| prefix > after))
            .min();
        let mut cohort: Vec<_> = peers
            .iter()
            .filter_map(|&(peer, at)| (at == (index, after)).then_some(peer))
            .collect();
        cohort.sort_by_key(|peer| passes[peer]);
        // Clients that moved here from other groups read on their own.
        let before = self.denials_told.before.get(&cohort[0]).cloned();
        cohort.retain(|peer| self.denials_told.before.get(peer) == before.as_ref());
        Some(Readers {
            gid,
            index,
            after,
            meet,
            before,
            cohort,
        })
    }

    fn tell_readers(&mut self, readers: Readers) {
        let Readers {
            gid,
            index,
            after,
            meet,
            before,
            mut cohort,
        } = readers;
        let clients = &self.denials_told.clients;
        let (mut lowest, mut until, mut end) = (u64::MAX, 0, None);
        for peer in &cohort {
            let told = clients[peer][index];
            let scan = told.scan.expect("open scan");
            lowest = lowest.min(told.number);
            until = until.max(scan.until);
            end = end.max(scan.end);
        }

        let group = &self.group_ribs[&gid];
        let page = registration_page_rows();
        let (mut spent, mut looked_at) = (0, 0);
        let mut rows = Vec::new();
        let (mut last, mut finished) = (after, true);
        for (&prefix, paths) in group.denials_after(index, after) {
            self.replacement_checkpoint(false);
            if Some(prefix) > end {
                break;
            }
            if meet.is_some_and(|meet| prefix > meet) {
                (last, finished) = (meet, false);
                break;
            }
            looked_at += paths.len();
            if spent != 0 && looked_at > page_candidate_budget() {
                finished = false;
                break;
            }
            #[cfg(test)]
            super::slice_timing::record_work("denial_paths_looked_at", paths.len());
            let first = rows.len();
            for (path @ &(source_peer, path_id), denial) in paths.iter() {
                self.replacement_checkpoint(false);
                let number = group.denial_number(denial);
                if number > lowest
                    && number <= until
                    && !before
                        .as_ref()
                        .is_some_and(|b| self.told_before(cohort[0], b, &prefix, path, number))
                {
                    let key = PolicyFilteredRouteKey {
                        target_peer: source_peer,
                        source_peer,
                        prefix,
                        path_id,
                    };
                    rows.push((key, self.denial_source_scope(&key), number));
                }
            }
            let owed = rows.len() - first;
            if first == 0 && owed != 0 {
                // The others read this prefix in a later page and then meet
                // these clients again.
                cohort.truncate((page.saturating_sub(spent + 1) / owed).max(1));
            }
            let charge = 1 + owed * cohort.len();
            if spent != 0 && spent + charge > page {
                rows.truncate(first);
                finished = false;
                break;
            }
            spent += charge;
            #[cfg(test)]
            super::slice_timing::record_work("denial_scan_rows", 1);
            last = Some(prefix);
        }
        self.tell_denied_rows((gid, index), &cohort, &rows, last, finished);
        self.denials_told.end_passes(cohort);
    }

    /// Send the events of a page to its clients, and move their scans of
    /// family `index` to `last`, or end them if that is their end or nothing
    /// is left.
    fn tell_denied_rows(
        &mut self,
        (gid, index): (usize, usize),
        cohort: &[PeerId],
        rows: &[(PolicyFilteredRouteKey, crate::route::AspaContextId, u64)],
        last: Option<Prefix>,
        finished: bool,
    ) {
        for &peer in cohort {
            self.replacement_checkpoint(false);
            let told = self.denials_told.clients[&peer][index];
            let scope = self.session_peer_scope(peer);
            for &(key, peer_scope, number) in rows {
                self.replacement_checkpoint(false);
                let owed =
                    number > told.number && told.scan.is_some_and(|scan| number <= scan.until);
                if key.source_peer != peer && owed {
                    #[cfg(test)]
                    super::slice_timing::record_work("denial_event_entries", 1);
                    let key = PolicyFilteredRouteKey {
                        target_peer: peer,
                        ..key
                    };
                    self.publish_policy_filtered_key(key, peer_scope, scope);
                }
            }
            let told = self.denials_told.clients.get_mut(&peer);
            let told = told.expect("scanning client");
            let scan = told[index].scan.as_mut().expect("open scan");
            scan.after = last;
            if finished || last >= scan.end {
                told[index].number = scan.live;
                told[index].scan = None;
                if told.iter().all(|told| told.scan.is_none()) {
                    self.denials_told.scanning.remove(&peer);
                }
                self.scan_owed_denials(peer, gid);
            }
        }
    }

    /// `peer` leaves `gid` and will have its own table. Write its own record
    /// of the denied paths that it was told of.
    pub(super) fn record_told_denials(&mut self, peer: PeerId, gid: usize) {
        let record = self.told_denials(peer, gid);
        if !record.is_empty() {
            self.policy_filtered_routes.insert(peer, record);
        }
    }

    fn told_denials(&self, peer: PeerId, gid: usize) -> BTreeMap<Prefix, PolicyFilteredBucket> {
        let mut record = BTreeMap::new();
        let (Some(group), Some(told)) = (
            self.group_ribs.get(&gid),
            self.denials_told.clients.get(&peer),
        ) else {
            return record;
        };
        let before = self.denials_told.before.get(&peer);
        for (index, told) in told.iter().enumerate() {
            for (&prefix, paths) in group.denials_after(index, None) {
                self.replacement_checkpoint(false);
                let keys: HashSet<_> = paths
                    .iter()
                    .filter(|&(path, denial)| {
                        self.replacement_checkpoint(false);
                        let number = group.denial_number(denial);
                        path.0 != peer
                            && (told.was_told(&prefix, number)
                                || before.is_some_and(|b| {
                                    self.told_before(peer, b, &prefix, path, number)
                                }))
                    })
                    .map(|(&(source_peer, path_id), _)| PolicyFilteredRouteKey {
                        target_peer: peer,
                        source_peer,
                        prefix,
                        path_id,
                    })
                    .collect();
                if let Some(&key) = keys.iter().next() {
                    let bucket = if keys.len() == 1 {
                        PolicyFilteredBucket::One(key)
                    } else {
                        PolicyFilteredBucket::Many(keys)
                    };
                    record.insert(prefix, bucket);
                }
            }
        }
        record
    }

    /// Whether a page still has to tell `peer` of denied paths.
    #[cfg(test)]
    pub(super) fn owes_denials(&self, peer: PeerId) -> bool {
        self.denials_told.scanning.contains_key(&peer)
    }

    /// How many denied prefixes of tables that are gone are still there.
    #[cfg(test)]
    pub(super) fn left_denials(&self) -> usize {
        let unused = self.denials_told.unused.iter();
        self.needed_left_denials() + unused.map(LeftTable::len).sum::<usize>()
    }

    /// The part of them that a client still needs.
    #[cfg(test)]
    pub(super) fn needed_left_denials(&self) -> usize {
        self.denials_told.left.values().map(LeftTable::len).sum()
    }

    /// The denied paths that `peer` was told of, with or without a group.
    #[cfg(test)]
    pub(super) fn recorded_denials(&self, peer: PeerId) -> BTreeMap<Prefix, PolicyFilteredBucket> {
        match self.grouped_member_of(peer) {
            Some(gid) => {
                assert!(!self.policy_filtered_routes.contains_key(&peer));
                self.told_denials(peer, gid)
            }
            None => self
                .policy_filtered_routes
                .get(&peer)
                .cloned()
                .unwrap_or_default(),
        }
    }
}

fn first_ipv6() -> Prefix {
    Prefix::V6(Ipv6Prefix::new(std::net::Ipv6Addr::UNSPECIFIED, 0))
}

/// The last denied prefix of one family.
pub(super) fn last_denied(denied: &BTreeMap<Prefix, GroupDenials>, index: usize) -> Option<Prefix> {
    let last = if index == 0 {
        denied.range(..first_ipv6()).next_back()
    } else {
        denied.range(first_ipv6()..).next_back()
    };
    last.map(|(prefix, _)| *prefix)
}

/// The denied paths of one family behind `after`.
pub(super) fn denials_after(
    denied: &BTreeMap<Prefix, GroupDenials>,
    index: usize,
    after: Option<Prefix>,
) -> impl Iterator<Item = (&Prefix, &GroupDenials)> {
    let first = match (after, index) {
        (Some(after), _) => Bound::Excluded(after),
        (None, 0) => Bound::Unbounded,
        (None, _) => Bound::Included(first_ipv6()),
    };
    denied
        .range((first, Bound::Unbounded))
        .take_while(move |(prefix, _)| family_index(prefix) == index)
}
