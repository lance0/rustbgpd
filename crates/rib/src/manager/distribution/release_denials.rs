//! Group-wide PCB denials of one prefix that a release or a first build
//! stages, over several turns.
//! The table keeps the old view until the new one is complete.

use super::super::update_groups::{
    Denial, GroupDenials, GroupEvalAccumulator, GroupRibOut, PolicyLabel, RetiringDenials,
};
use super::{PeerId, PolicyFilteredRouteKey, Prefix, RibManager};
use std::collections::VecDeque;

pub(in crate::manager) const DENIALS_PER_POLL: usize = 128;

type LabelledKey = (PolicyFilteredRouteKey, Option<PolicyLabel>);

#[derive(Default, Clone, Copy)]
pub(super) struct MemberVerdicts {
    pub(super) counters: bool,
}

pub(in crate::manager) struct ReleaseDenials {
    prefix: Prefix,
    labelled: std::vec::IntoIter<LabelledKey>,
    /// The number for the paths that the table did not deny before. Zero in
    /// a private table, which gets its numbers when the first client joins.
    number: u64,
    /// Those paths.
    new: Vec<PolicyFilteredRouteKey>,
    new_group: GroupDenials,
    /// The old view, once the new one replaced it.
    retiring: Option<RetiringDenials>,
    evals: VecDeque<GroupEvalAccumulator>,
    next_eval: usize,
}

impl ReleaseDenials {
    pub(in crate::manager) fn new(prefix: Prefix, rows: Vec<LabelledKey>, number: u64) -> Self {
        Self {
            prefix,
            labelled: rows.into_iter(),
            number,
            new: Vec::new(),
            new_group: GroupDenials::default(),
            retiring: None,
            evals: VecDeque::new(),
            next_eval: 0,
        }
    }

    pub(super) fn take_evals(&mut self, evals: &mut VecDeque<GroupEvalAccumulator>) {
        self.evals = std::mem::take(evals);
    }

    pub(super) fn retire_eval_page(&mut self) -> bool {
        self.evals.pop_front();
        self.evals.is_empty()
    }

    pub(super) fn poll_verdicts(
        &mut self,
        manager: &mut RibManager,
        peer: PeerId,
        receipt: MemberVerdicts,
    ) -> bool {
        if receipt.counters
            && let Some(page) = self.evals.get(self.next_eval)
        {
            manager.apply_group_policy_counters(peer, page);
            self.next_eval += 1;
            if self.next_eval < self.evals.len() {
                return false;
            }
        }
        self.next_eval = 0;
        true
    }

    pub(super) fn number(&self) -> u64 {
        self.number
    }

    /// The paths that the table denies from now on, after the last
    /// [`Self::poll_group`].
    pub(in crate::manager) fn take_new(&mut self) -> Vec<PolicyFilteredRouteKey> {
        std::mem::take(&mut self.new)
    }

    /// Spend one unit of `budget` per path added or removed.
    pub(in crate::manager) fn poll_group(
        &mut self,
        group: &mut GroupRibOut,
        budget: &mut usize,
    ) -> bool {
        if self.retiring.is_none() {
            for (key, label) in self.labelled.by_ref().take(*budget) {
                let path = (key.source_peer, key.path_id);
                let kept = group.kept_denial_number(&self.prefix, &path);
                if kept.is_none() && self.new_group.get(&path).is_none() {
                    self.new.push(key);
                }
                let number = kept.unwrap_or(self.number);
                group.count_denial(&self.prefix, key.source_peer, label.clone());
                let twice = self.new_group.insert(path, Denial { label, number });
                debug_assert!(twice.is_none(), "a walk denies each path once");
                *budget -= 1;
                #[cfg(test)]
                super::super::slice_timing::record_work("group_denials_written", 1);
            }
            if self.labelled.len() != 0 {
                return false;
            }
        }
        let retiring = self.retiring.get_or_insert_with(|| {
            let newest = (!self.new.is_empty()).then_some(self.number);
            let new_group = std::mem::take(&mut self.new_group);
            group
                .set_release_denials(self.prefix, new_group, newest)
                .into_iter()
        });
        for ((source, _), denial) in retiring.by_ref().take(*budget) {
            group.uncount_denial(&self.prefix, source, denial.label);
            *budget -= 1;
            #[cfg(test)]
            super::super::slice_timing::record_work("group_denials_removed", 1);
        }
        retiring.len() == 0
    }
}
