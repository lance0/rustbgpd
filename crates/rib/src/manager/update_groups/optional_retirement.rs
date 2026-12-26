//! Retire a discarded destination or a table whose last member left.

use crate::adj_rib_out::BucketCursor;

use super::policy_transition::retire_inventory_vec;
use super::{
    AddrMap, BatchedMemberSupplement, BatchedTransitionCounters, FastMap, GroupRibOut,
    NextHopAction, PeerId, PolicyLabel, PolicyRows, Prefix, Route, RuleClasses, ShardedMap,
};

/// An optional preparation can be discarded before ever gaining a member.
/// For a blocking role its OTC denials need a bucket-addressable store, as
/// they have no advertised row to find them by during retirement. The map
/// remains the group's only OTC store if the destination is adopted.
#[derive(Debug)]
pub(super) enum OtcBlocked {
    Ordinary(FastMap<Prefix, Route>),
    Optional(ShardedMap<Prefix, Route>),
}

impl OtcBlocked {
    pub(super) fn is_empty(&self) -> bool {
        match self {
            Self::Ordinary(map) => map.is_empty(),
            Self::Optional(map) => map.is_empty(),
        }
    }

    pub(super) fn storage_shape(&self) -> (usize, usize) {
        match self {
            Self::Ordinary(map) => (map.len(), map.capacity()),
            Self::Optional(map) => (map.len(), map.capacity()),
        }
    }

    pub(super) fn values(&self) -> impl Iterator<Item = &Route> {
        let (ordinary, optional) = match self {
            Self::Ordinary(map) => (Some(map.values()), None),
            Self::Optional(map) => (None, Some(map.values())),
        };
        ordinary
            .into_iter()
            .flatten()
            .chain(optional.into_iter().flatten())
    }

    pub(super) fn retire_with(&mut self, checkpoint: &mut impl FnMut()) {
        match self {
            Self::Ordinary(map) => crate::adj_rib_out::release_hash_map(map, checkpoint),
            Self::Optional(map) => crate::adj_rib_out::release_sharded_map(map, checkpoint),
        }
    }

    pub(super) fn get(&self, prefix: &Prefix) -> Option<&Route> {
        match self {
            Self::Ordinary(map) => map.get(prefix),
            Self::Optional(map) => map.get(prefix),
        }
    }

    pub(super) fn capacity(&self) -> usize {
        match self {
            Self::Ordinary(map) => map.capacity(),
            Self::Optional(map) => map.capacity(),
        }
    }
}

impl GroupRibOut {
    // Published groups can use a flat map. Detach its iterator before
    // handing the rest to the same cursor as an abandoned preparation.
    pub(in crate::manager) fn take_ordinary_otc(
        &mut self,
    ) -> Option<std::collections::hash_map::IntoIter<Prefix, Route>> {
        match &mut self.otc_blocked {
            OtcBlocked::Ordinary(map) if map.capacity() != 0 => {
                Some(std::mem::take(map).into_iter())
            }
            _ => None,
        }
    }

    /// Called only when an optional preparation creates a fresh table.
    pub(in crate::manager) fn prepare_optional_retirement(&mut self) {
        debug_assert!(self.members.is_empty() && self.otc_blocked.is_empty());
        if crate::manager::distribution::otc_role_blocks(self.local_role) {
            debug_assert!(!self.per_client_best);
            self.otc_blocked = OtcBlocked::Optional(ShardedMap::default());
        }
    }
}

/// A rejected inventory stops during the destination walk. Lane and denial
/// counters are folded later. Each supplement (including a PCB runner-up)
/// is keyed by the source of a destination slot.
pub(in crate::manager) struct RejectedBatchedInventory {
    announce: Vec<Route>,
    next_hop: Vec<Option<NextHopAction>>,
    classes: RuleClasses,
    supplements: Option<AddrMap<PeerId, BatchedMemberSupplement>>,
    permit_totals: Option<FastMap<Option<PolicyLabel>, u64>>,
    permit_by_source: Option<AddrMap<PeerId, FastMap<Option<PolicyLabel>, u64>>>,
    pub(super) pending_source: Option<PeerId>,
}

#[expect(
    clippy::ref_option,
    reason = "the whole Option is the borrowed hash key, including the unlabelled row"
)]
impl RejectedBatchedInventory {
    pub(super) fn new(
        announce: Vec<Route>,
        next_hop: Vec<Option<NextHopAction>>,
        classes: RuleClasses,
        supplements: AddrMap<PeerId, BatchedMemberSupplement>,
        counters: BatchedTransitionCounters,
    ) -> Self {
        debug_assert!(counters.permit_totals.len() <= 1);
        debug_assert!(counters.deny_totals.is_empty() && counters.deny_by_source.is_empty());
        debug_assert!(counters.lane_by_winner_source.is_empty());
        Self {
            announce,
            next_hop,
            classes,
            // These fresh maps have only inserted rows. Keep their allocation
            // ownership explicitly until release; logical capacity can shrink
            // as removals leave tombstones.
            supplements: (!supplements.is_empty()).then_some(supplements),
            permit_totals: (!counters.permit_totals.is_empty()).then_some(counters.permit_totals),
            permit_by_source: (!counters.permit_by_source.is_empty())
                .then_some(counters.permit_by_source),
            pending_source: None,
        }
    }

    pub(in crate::manager) fn has_work(&self) -> bool {
        !self.announce.is_empty()
            || !self.next_hop.is_empty()
            || !self.classes.is_empty()
            || self.supplements.is_some()
            || self.permit_totals.is_some()
            || self.permit_by_source.is_some()
    }

    fn retire_vectors(&mut self, budget: &mut usize) -> bool {
        retire_inventory_vec(&mut self.announce, budget)
            && retire_inventory_vec(&mut self.next_hop, budget)
            && self.classes.retire_page(budget)
    }

    // The retiring table supplies the keys. Avoid a hash iterator that could
    // walk arbitrary holes between live sources or cost a second route walk.
    pub(super) fn retire_source(
        &mut self,
        label: &Option<PolicyLabel>,
        budget: &mut usize,
    ) -> bool {
        let Some(source) = self.pending_source else {
            return true;
        };
        if let Some(permits) = &mut self.permit_by_source
            && let Some(labels) = permits.get_mut(&source)
        {
            if !Self::release_permit(labels, label, budget) || *budget == 0 {
                return false;
            }
            // Release the source's empty label-map allocation.
            *budget -= 1;
            permits.remove(&source);
        }
        if let Some(supplements) = &mut self.supplements
            && let Some(supplement) = supplements.get_mut(&source)
        {
            if !retire_inventory_vec(&mut supplement.announce, budget) || *budget == 0 {
                return false;
            }
            // The other rows own nothing; only their allocations remain.
            *budget -= 1;
            supplements.remove(&source);
        }
        self.pending_source = None;
        true
    }

    fn finish(&mut self, label: &Option<PolicyLabel>, budget: &mut usize) -> bool {
        if let Some(totals) = &mut self.permit_totals
            && !Self::release_permit(totals, label, budget)
        {
            return false;
        }
        debug_assert!(self.permit_by_source.as_ref().is_none_or(AddrMap::is_empty));
        // A stopped comparison keeps the corrections of a source that left,
        // so the table has no row that leads to them.
        if let Some(supplements) = &mut self.supplements
            && !retire_supplements(supplements, budget)
        {
            return false;
        }
        release_empty_map(&mut self.permit_totals, budget)
            && release_empty_map(&mut self.permit_by_source, budget)
            && release_empty_map(&mut self.supplements, budget)
    }

    // Both maps receiving permit labels are fresh and group-uniform. Remove the
    // only label by key, even if the allocation has mostly empty buckets.
    fn release_permit(
        rows: &mut FastMap<Option<PolicyLabel>, u64>,
        label: &Option<PolicyLabel>,
        budget: &mut usize,
    ) -> bool {
        if !rows.is_empty() {
            if *budget == 0 {
                return false;
            }
            *budget -= 1;
            rows.remove(label).expect("one group permit label");
            debug_assert!(rows.is_empty());
        }
        true
    }
}

/// Release private corrections under a shared budget, whatever source they
/// belong to. `false` leaves the rest.
pub(super) fn retire_supplements(
    supplements: &mut AddrMap<PeerId, BatchedMemberSupplement>,
    budget: &mut usize,
) -> bool {
    while let Some(&source) = supplements.keys().next() {
        let supplement = supplements.get_mut(&source).expect("just read");
        if !retire_inventory_vec(&mut supplement.announce, budget) || *budget == 0 {
            return false;
        }
        // The other rows own nothing; only their allocations remain.
        *budget -= 1;
        supplements.remove(&source);
    }
    true
}

fn release_empty_map<T>(map: &mut Option<T>, budget: &mut usize) -> bool {
    if map.is_some() {
        if *budget == 0 {
            return false;
        }
        *budget -= 1;
        *map = None;
    }
    true
}

pub(in crate::manager) struct OptionalGroupRetirement {
    group: GroupRibOut,
    rejected: Option<Box<RejectedBatchedInventory>>,
    denials: BucketCursor,
    otc: BucketCursor,
    rs_index: BucketCursor,
    pending_tag: Option<((Prefix, u32), super::RsTargets)>,
    pcb: Option<Box<PcbRetirement>>,
}

#[derive(Default)]
struct PcbRetirement {
    commit: super::FirstPcbCommit,
    paths: Option<super::RetiringDenials>,
}

impl OptionalGroupRetirement {
    #[cfg(test)]
    pub(in crate::manager) fn new(group: GroupRibOut) -> Self {
        Self::with_refusal(group, None)
    }

    pub(in crate::manager) fn with_refusal(
        group: GroupRibOut,
        rejected: Option<Box<RejectedBatchedInventory>>,
    ) -> Self {
        debug_assert!(group.members.is_empty());
        debug_assert!(!group.owns_evpn_routes());
        debug_assert!(!group.per_client_best || group.otc_blocked.is_empty());
        Self {
            pcb: group.per_client_best.then(Box::default),
            group,
            rejected,
            denials: BucketCursor::default(),
            otc: BucketCursor::default(),
            rs_index: BucketCursor::default(),
            pending_tag: None,
        }
    }

    #[cfg(test)]
    pub(in crate::manager) fn refused_inventory_rows_remaining(&self) -> Option<usize> {
        self.rejected.as_ref().map(|scratch| scratch.announce.len())
    }

    #[cfg(test)]
    pub(in crate::manager) fn refused_rules_remaining(&self) -> usize {
        let scratch = self.rejected.as_ref();
        scratch.map_or(0, |scratch| scratch.classes.len())
    }

    pub(in crate::manager) fn export_policy(&self) -> Option<&rustbgpd_policy::PolicyChain> {
        self.group.export_chain.as_ref()
    }

    pub(in crate::manager) fn visible_entries(&self) -> usize {
        self.group.table.len()
            + self.group.table.vpn_len()
            + self.group.vpn_policy_denied.len()
            + self.group.policy_filtered.len()
            + match &self.group.otc_blocked {
                OtcBlocked::Ordinary(map) => map.len(),
                OtcBlocked::Optional(map) => map.len(),
            }
    }

    fn retire_vpn(&mut self, budget: &mut usize, checkpoint: &mut impl FnMut()) -> bool {
        let group = &mut self.group;
        // Finish each map before reusing the cursor for unicast denials.
        let cursor = &mut self.denials;
        if group.table.vpn_len() != 0 {
            while let Some((key, peer)) = group.table.retire_group_vpn_row(cursor, budget) {
                group.dec_source_slot(peer, GroupRibOut::vpn_count_slot(&key));
                group.vpn_source_attrs.remove(&key);
                checkpoint();
            }
            if group.table.vpn_len() != 0 {
                return false;
            }
            *cursor = BucketCursor::default();
        }
        if !group.vpn_policy_denied.is_empty() {
            if !cursor.drain(&mut group.vpn_policy_denied, budget, |_| checkpoint()) {
                return false;
            }
            *cursor = BucketCursor::default();
        }
        group.table.retire_group_vpn_log(budget)
    }

    /// Share the caller's budget with detached inventory and its change logs.
    /// A slab slot (including a hole or spare segment) retires the associated
    /// route, prefix index, next-hop, local provenance and source count together.
    pub(in crate::manager) fn retire_page(&mut self, budget: &mut usize) -> bool {
        self.retire_page_with(budget, &mut || {})
    }

    pub(in crate::manager) fn retire_page_with(
        &mut self,
        budget: &mut usize,
        checkpoint: &mut impl FnMut(),
    ) -> bool {
        if self.group.stages_vpn() && !self.retire_vpn(budget, checkpoint) {
            return false;
        }
        if let Some(scratch) = &mut self.rejected
            && !scratch.retire_vectors(budget)
        {
            return false;
        }
        if self.pcb.is_some() && !self.retire_control_index(budget, checkpoint) {
            return false;
        }
        if let Some(pcb) = &mut self.pcb {
            // OTC diagnostics can own fallback lists with no winning slot.
            if crate::manager::distribution::otc_role_blocks(self.group.local_role)
                && let PolicyRows::Sharded(map) = &mut self.group.rs_fallback
            {
                while pcb.commit.retire(budget)
                    && let Some((_, list)) = self.otc.next(map, budget)
                {
                    pcb.commit.displaced = Some(list);
                    checkpoint();
                }
                if !map.is_empty() {
                    return false;
                }
            }
            if !self.group.retire_first_pcb_page(
                &mut pcb.commit,
                budget,
                self.rejected.as_deref_mut(),
            ) {
                return false;
            }
            if !self.finish_rejected(budget) {
                return false;
            }
            let pcb = self.pcb.as_mut().expect("retiring per-client best");
            debug_assert!(
                self.group.source_counts.is_empty() && self.group.source_attrs.is_empty()
            );
            // Unlike a single-best denial, one denied prefix can have
            // many paths. Charge those against the same page as winners.
            let PolicyRows::Sharded(map) = &mut self.group.policy_filtered else {
                unreachable!("per-client-best uses ordinary denial storage");
            };
            loop {
                if !crate::adj_rib_out::retire_owned_iter(&mut pcb.paths, budget, &mut || {}) {
                    return false;
                }
                let Some((_, paths)) = self.denials.next(map, budget) else {
                    return map.is_empty();
                };
                pcb.paths = Some(paths.into_iter());
            }
        }
        self.retire_single_best(budget, checkpoint)
    }

    fn retire_single_best(&mut self, budget: &mut usize, checkpoint: &mut impl FnMut()) -> bool {
        loop {
            if let Some(scratch) = &mut self.rejected
                && !scratch.retire_source(&self.group.permit_policy_label, budget)
            {
                return false;
            }
            if self.group.table.first_group_retirement_finished() {
                break;
            }
            if *budget == 0 {
                return false;
            }
            *budget -= 1;
            let source = self.group.retire_first_group_slot();
            checkpoint();
            if let Some(scratch) = &mut self.rejected {
                scratch.pending_source = source;
            }
        }
        if !self.finish_rejected(budget) {
            return false;
        }
        debug_assert!(self.group.source_counts.is_empty() && self.group.source_attrs.is_empty());
        // The single-best stager replaces each prefix's entire denial map
        // with at most one (source, path ID) and its Arc<str> policy label.
        let retire = |denials: super::policy_rows::GroupDenials| denials.release(checkpoint);
        let denials_retired = match &mut self.group.policy_filtered {
            PolicyRows::Sharded(map) => self.denials.drain(map, budget, retire),
            PolicyRows::Ordered(map) => PolicyRows::retire_ordered(map, budget, retire),
        };
        if !denials_retired {
            return false;
        }
        self.group.denial_counts.labels.clear();
        let otc_retired = match &mut self.group.otc_blocked {
            OtcBlocked::Optional(map) => self.otc.drain(map, budget, |_| checkpoint()),
            OtcBlocked::Ordinary(map) => {
                debug_assert!(
                    map.is_empty(),
                    "a blocking optional group must own its paged OTC map"
                );
                true
            }
        };
        if !otc_retired {
            return false;
        }
        self.retire_control_index(budget, checkpoint)
    }

    fn finish_rejected(&mut self, budget: &mut usize) -> bool {
        if let Some(scratch) = &mut self.rejected {
            if !scratch.finish(&self.group.permit_policy_label, budget) || *budget == 0 {
                return false;
            }
            *budget -= 1;
            self.rejected = None;
        }
        true
    }

    fn retire_control_index(&mut self, budget: &mut usize, checkpoint: &mut impl FnMut()) -> bool {
        // A discarded prestage can still index keys whose table slots are gone.
        loop {
            if let Some((key, targets)) = &mut self.pending_tag {
                while *budget > 0
                    && let Some(asn) = targets.asns.pop()
                {
                    self.group.remove_rs_named_target(*key, asn);
                    *budget -= 1;
                    checkpoint();
                }
                if !targets.asns.is_empty() {
                    return false;
                }
                self.pending_tag = None;
            }
            let index = &mut self.group.rs_tagged;
            let entry = match index {
                PolicyRows::Sharded(map) => self.rs_index.next(map, budget),
                PolicyRows::Ordered(map) if *budget > 0 => {
                    map.pop_first().inspect(|_| *budget -= 1)
                }
                PolicyRows::Ordered(_) => None,
            };
            let Some((key, targets)) = entry else {
                return index.is_empty();
            };
            if targets.all {
                self.group.rs_all.remove(&key);
            }
            checkpoint();
            #[cfg(test)]
            crate::manager::slice_timing::record_work("retired_rs_index_key", 1);
            self.pending_tag = Some((key, targets));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::sync::Arc;

    use super::*;
    use crate::loc_rib::REGISTRATION_PAGE_SIZE;
    use crate::manager::RibManager;
    use crate::test_support::{make_route_with_path_id, peer_v4};
    use rustbgpd_wire::{Afi, Ipv4Prefix, Safi};

    fn empty_group() -> GroupRibOut {
        GroupRibOut::new(
            None,
            true,
            true,
            false,
            None,
            vec![(Afi::Ipv4, Safi::Unicast)],
            vec![],
            false,
            0,
        )
    }

    #[test]
    fn a_discarded_control_index_retires_even_if_its_table_slots_are_gone() {
        let mut group = empty_group();
        let per_page = 4;
        let tagged = 64;
        for i in 0..tagged {
            let key = (Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from(i + 10), 32)), 0);
            group.set_rs_targets(
                key,
                Some(super::super::RsTargets {
                    asns: (64_512..64_524).collect(),
                    all: true,
                }),
            );
        }
        let mut owner = OptionalGroupRetirement::new(group);
        let mut remaining = owner.group.rs_tagged.len();
        let postings =
            |group: &GroupRibOut| group.rs_named.values().map(PolicyRows::len).sum::<usize>();
        let mut remaining_names = postings(&owner.group);
        assert_eq!(remaining, usize::try_from(tagged).unwrap());
        assert_eq!(remaining_names, 12 * remaining);
        let mut partial_tag = false;
        loop {
            let mut budget = per_page;
            let done = owner.retire_page(&mut budget);
            let left = owner.group.rs_tagged.len();
            let names_left = postings(&owner.group);
            assert!(remaining - left + (remaining_names - names_left) <= per_page - budget);
            partial_tag |= names_left > left * 12 && names_left < (left + 1) * 12;
            assert_eq!(owner.group.rs_all.len(), left);
            // A tag's named-AS entries can span pages in their own right.
            assert!(owner.group.rs_named.values().all(|keys| keys.len() >= left));
            if done {
                assert_eq!(left, 0);
                assert!(owner.group.rs_named.is_empty());
                assert!(partial_tag);
                break;
            }
            assert_eq!(budget, 0);
            remaining = left;
            remaining_names = names_left;
        }
    }

    fn groups_with_late_action_change(
        winners: [PeerId; 2],
        rows: usize,
    ) -> (GroupRibOut, GroupRibOut) {
        let (mut old, mut new) = (empty_group(), empty_group());
        new.permit_policy_label = Some(Arc::from("permit"));
        for index in 0..=rows {
            let prefix = Prefix::V4(Ipv4Prefix::new(
                Ipv4Addr::from(u32::try_from(index).unwrap()),
                32,
            ));
            let mut route = make_route_with_path_id(prefix, 0);
            let mut prior = route.clone();
            let action = if index == rows {
                Some(NextHopAction::Self_)
            } else {
                route.peer = winners[index % winners.len()];
                if index % 4 >= 2 {
                    prior.peer = route.peer;
                    prior.next_hop = Ipv4Addr::new(192, 0, 2, 123).into();
                }
                None
            };
            old.table.insert_with_next_hop(prior, None, &mut || {});
            new.inc_source(route.peer, &prefix);
            new.table.insert_with_next_hop(route, action, &mut || {});
        }
        (old, new)
    }

    #[test]
    fn a_late_pcb_refusal_retires_each_supplement_under_the_slot_budget() {
        let source = peer_v4(Ipv4Addr::new(192, 0, 2, 10));
        let rows = REGISTRATION_PAGE_SIZE * 2;
        let (mut old, mut new) = groups_with_late_action_change([source; 2], rows);
        old.per_client_best = true;
        new.per_client_best = true;
        for i in 0..rows {
            let prefix = Prefix::V4(Ipv4Prefix::new(
                Ipv4Addr::from(u32::try_from(i).unwrap()),
                32,
            ));
            new.apply_lane(
                prefix,
                Some(super::super::RunnerUp {
                    route: make_route_with_path_id(prefix, 0),
                    nh: None,
                    local_source: None,
                    source_attrs: None,
                    policy_label: None,
                    winner_source: source,
                }),
            );
        }
        let scratch = RibManager::batched_transition_inventory(
            &old,
            &new,
            &[64512],
            &|_| None,
            true,
            |_| {},
            &mut |_| {},
        )
        .err()
        .and_then(|(_, scratch)| scratch)
        .expect("last action-only change refuses");
        let mut owner = OptionalGroupRetirement::with_refusal(new, Some(scratch));
        let remaining = |owner: &OptionalGroupRetirement| {
            owner
                .rejected
                .as_ref()
                .and_then(|s| s.supplements.as_ref())
                .and_then(|s| s.get(&source))
                .map_or(0, |s| s.announce.len())
        };
        let mut before = remaining(&owner);
        assert_eq!(before, rows);
        for _ in 0..32 {
            let mut budget = REGISTRATION_PAGE_SIZE;
            let done = owner.retire_page(&mut budget);
            let after = remaining(&owner);
            assert!(before - after <= REGISTRATION_PAGE_SIZE - budget);
            before = after;
            if done {
                assert!(owner.rejected.is_none() && owner.group.lane_counts.is_empty());
                return;
            }
        }
        panic!("rejected PCB destination did not retire");
    }

    #[test]
    fn late_source_flip_inventory_retires_by_slot_and_holds_its_last_references() {
        let winners = [
            peer_v4(Ipv4Addr::new(192, 0, 2, 10)),
            peer_v4(Ipv4Addr::new(192, 0, 2, 11)),
        ];
        let rows = REGISTRATION_PAGE_SIZE * 2;
        let (old, new) = groups_with_late_action_change(winners, rows);
        let label = Arc::downgrade(new.permit_policy_label.as_ref().unwrap());
        let mut scratch = RibManager::batched_transition_inventory(
            &old,
            &new,
            &[],
            &|_| None,
            true,
            |_| {},
            &mut |_| {},
        )
        .err()
        .and_then(|(_, scratch)| scratch)
        .expect("the last action-only row refuses");
        drop(old);
        assert_eq!(scratch.announce.len(), rows);
        assert_eq!(
            scratch.permit_totals.as_ref().unwrap()[&new.permit_policy_label],
            u64::try_from(rows).unwrap()
        );
        for source in winners {
            let supplement = &mut scratch
                .supplements
                .as_mut()
                .unwrap()
                .get_mut(&source)
                .unwrap()
                .withdraw;
            assert_eq!(
                supplement.len(),
                rows / 4,
                "only half this source's winners flipped"
            );
            assert!(
                supplement.capacity() >= rows / winners.len(),
                "actual full-source reserve"
            );
            scratch
                .permit_by_source
                .as_mut()
                .unwrap()
                .get_mut(&source)
                .unwrap()
                .reserve(8 * rows);
        }
        // Even deliberately oversized reserves have no holes to traverse
        // when a source's actual row identifies the entry.
        scratch.supplements.as_mut().unwrap().reserve(8 * rows);
        scratch.permit_by_source.as_mut().unwrap().reserve(8 * rows);
        scratch.permit_totals.as_mut().unwrap().reserve(8 * rows);
        let attrs = Arc::downgrade(&scratch.announce.last().unwrap().attributes);
        assert_eq!(attrs.strong_count(), 2);
        assert_eq!(label.strong_count(), 1 + 1 + winners.len());
        let mut owner = OptionalGroupRetirement::with_refusal(new, Some(scratch));
        assert!(!owner.retire_page(&mut 0));
        assert_eq!(attrs.strong_count(), 2);
        let mut one = 1;
        assert!(!owner.retire_page(&mut one));
        assert_eq!(one, 0);
        assert_eq!(attrs.strong_count(), 1, "slab retains the announced route");
        let mut charged = 1;
        loop {
            // A one-unit remainder can always make progress, including when
            // the last slot left a singleton map and its allocation to release.
            let mut one = 1;
            let finished = owner.retire_page(&mut one);
            charged += 1 - one;
            if finished {
                break;
            }
            assert_eq!(one, 0);
        }
        // Announce rows and two vector allocations; every raw destination
        // slot; each source's label, label map and withdrawal vector;
        // one total label, three empty hash allocations and the scratch box.
        assert_eq!(
            charged,
            rows + 2 + (rows + 1) + 3 * winners.len() + 1 + 3 + 1
        );
        assert_eq!(attrs.strong_count(), 0);
        assert_eq!(
            label.strong_count(),
            1,
            "only the group owns the last label"
        );
        drop(owner);
        assert_eq!(label.strong_count(), 0);
    }
}
