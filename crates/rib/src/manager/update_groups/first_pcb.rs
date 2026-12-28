//! Install one ranked prefix into a private PCB group. The
//! founder's RS count is maintained alongside the staged rows so publishing
//! the finished table does not seed it in a second pass.
use std::collections::BTreeMap;

use super::policy_rows::RetiringDenials;
use super::release_fallback::Preparation;
use super::{GroupDelta, GroupRibOut, PeerId, PolicyRows, Prefix, RsFallback, RsIndexProof};
use crate::manager::distribution::release_denials::ReleaseDenials;
use crate::manager::distribution::release_pcb::PreparedPcb;

#[derive(Default)]
pub(in crate::manager) struct FirstPcbCommit {
    old: Preparation,
    new: Preparation,
    pub(super) displaced: Option<RsFallback>,
    /// The denied paths of the prefix. Once started they reach the table
    /// even if input discards the rank: its repair replaces them.
    denials: Option<ReleaseDenials>,
    /// The denied paths of a prefix that leaves a retiring table.
    retiring: Option<RetiringDenials>,
}

impl FirstPcbCommit {
    /// Take over the denied paths of a finished rank.
    pub(in crate::manager) fn start(
        &mut self,
        group: &GroupRibOut,
        prefix: Prefix,
        prepared: &mut PreparedPcb,
    ) {
        debug_assert!(self.denials.is_none());
        let denied = std::mem::take(&mut prepared.rows.policy_filtered);
        if !denied.is_empty() || group.denied_paths(&prefix) != 0 {
            self.denials = Some(ReleaseDenials::new(prefix, denied, 0));
        }
    }

    pub(in crate::manager) fn write_denials(
        &mut self,
        group: &mut GroupRibOut,
        budget: &mut usize,
    ) -> bool {
        if let Some(denials) = &mut self.denials {
            if !denials.poll_group(group, budget) {
                return false;
            }
            self.denials = None;
        }
        true
    }

    /// Write the denied paths, then prepare the two founder projections used
    /// to subtract the previous count and add its replacement. Each list can
    /// span many actor turns.
    pub(in crate::manager) fn prepare(
        &mut self,
        group: &mut GroupRibOut,
        prefix: Prefix,
        prepared: &mut PreparedPcb,
        budget: &mut usize,
    ) -> bool {
        if !self.write_denials(group, budget) {
            return false;
        }
        // The commit can inspect a singleton inline. Longer lists share the
        // producer's candidate budget even when a poll commits many prefixes.
        if let Some((&peer, &rs)) = group.rs_members.iter().next()
            && (!self.old.install(
                group.rs_fallback.get_mut(&prefix),
                1,
                &[peer],
                |_| Some(rs),
                budget,
            ) || !self.new.install(
                prepared.stage.rs_fallback.as_mut(),
                1,
                &[peer],
                |_| Some(rs),
                budget,
            ))
        {
            return false;
        }
        if *budget == 0 {
            return false;
        }
        *budget -= 1;
        true
    }

    pub(in crate::manager) fn commit(
        &mut self,
        group: &mut GroupRibOut,
        prefix: Prefix,
        mut prepared: PreparedPcb,
    ) {
        #[cfg(test)]
        crate::manager::slice_timing::record_work("pcb_committed_prefixes", 1);
        debug_assert!(prepared.evals.is_empty() && prepared.otc_blocked.is_empty());
        debug_assert!(prepared.rows.policy_filtered.is_empty() && self.denials.is_none());
        let key = (prefix, 0);
        let founder_index = group.rs_index_proof == Some(RsIndexProof::Founder);
        group.rs_adjust_before_commit(&[key], &mut || {});
        let new = prepared.rows.announce.pop().map(|route| {
            let nh = prepared
                .rows
                .next_hop_override
                .pop()
                .expect("winner next-hop slot");
            (route, nh)
        });
        let tagged =
            prepared.stage.winner_source_attrs.is_some() || prepared.stage.rs_fallback.is_some();
        if new.is_some() || !prepared.rows.withdraw.is_empty() {
            let local_source = prepared.rows.local_sources.remove(&key);
            if new.is_some() && group.table.get(&prefix, 0).is_none() {
                group.table.prepare_first_group_insert();
            }
            if local_source.is_some() {
                group.table.prepare_first_group_local_sources();
            }
            group.apply_delta(&GroupDelta {
                prefix,
                path_id: 0,
                local_source,
                new,
                lane: None,
                old_source: None,
                prior_source_attrs: None,
                prior: None,
                policy_label: prepared.stage.winner_label,
                source_attrs: prepared.stage.winner_source_attrs,
            });
        }
        group.apply_lane(prefix, prepared.stage.runner_up);
        debug_assert!(self.displaced.is_none());
        self.displaced = group.rs_fallback.remove(&prefix);
        group.apply_rs_fallback(prefix, prepared.stage.rs_fallback);
        if group.has_rs_members() {
            group.rs_adjust_after_commit(&[key], &mut || {});
        } else if founder_index {
            // A transparent founder doesn't need a count. Use the ranker's
            // source capture to avoid looking up a bare winner again.
            if tagged {
                group.reindex_rs_keys(&[key], &mut || {});
            } else if !group.rs_tagged.is_empty() {
                group.set_rs_targets(key, None);
            }
            group.rs_index_proof = Some(RsIndexProof::Founder);
        }
        // A fenced release prepares projections for every member by ASN pair.
        // The founder-only result has served its single count adjustment.
        if let Some(list) = group.rs_fallback.get_mut(&prefix) {
            list.clear_founder_projection();
        }
        self.old = Preparation::default();
        self.new = Preparation::default();
    }

    pub(in crate::manager) fn discard(&mut self, prepared: PreparedPcb) {
        debug_assert!(self.displaced.is_none());
        self.displaced = prepared.stage.rs_fallback;
        self.old = Preparation::default();
        self.new = Preparation::default();
    }

    pub(in crate::manager) fn retire(&mut self, budget: &mut usize) -> bool {
        if let Some(list) = &mut self.displaced {
            if !list.retire_first_pcb_rows(budget) {
                return false;
            }
            self.displaced = None;
        }
        true
    }
}

impl GroupRibOut {
    #[expect(
        clippy::zero_sized_map_values,
        reason = "the ordered announce-to-none key set keeps the PolicyRows representation"
    )]
    pub(in crate::manager) fn prepare_first_founder(
        &mut self,
        peer: PeerId,
        rs: Option<(u32, u32)>,
        control_in_use: bool,
    ) {
        debug_assert!(self.table.is_empty() && self.members.is_empty());
        if self.per_client_best {
            self.runner_up = PolicyRows::Ordered(BTreeMap::default());
            self.rs_fallback = PolicyRows::Ordered(BTreeMap::default());
            // Do not charge a transparent-only deployment for a control
            // index. Its first later control member takes the usual scan.
            self.rs_index_proof = (control_in_use && rs.is_none()).then_some(RsIndexProof::Founder);
        }
        if let Some(rs) = rs {
            self.rs_members.insert(peer, rs);
        }
        if self.rs_index_proof.is_some() || rs.is_some() {
            self.rs_tagged = PolicyRows::Ordered(BTreeMap::default());
            self.rs_named = PolicyRows::Ordered(BTreeMap::default());
            self.rs_all = PolicyRows::Ordered(BTreeMap::default());
        }
    }

    /// The index describes the table, but the count belongs only to the
    /// original registration. A writer or another joiner can get there first.
    pub(in crate::manager) fn release_founder_count(&mut self, peer: PeerId) {
        if self.rs_members.remove(&peer).is_some() {
            self.rs_count_adjust.remove(&peer);
            self.rs_index_proof = Some(RsIndexProof::Founder);
        }
    }

    pub(in crate::manager) fn first_founder_matches(
        &self,
        peer: PeerId,
        rs: Option<(u32, u32)>,
    ) -> bool {
        self.rs_members.get(&peer).copied() == rs
            && self.rs_members.len() == usize::from(rs.is_some())
    }

    pub(in crate::manager) fn retire_first_pcb_page(
        &mut self,
        pending: &mut FirstPcbCommit,
        budget: &mut usize,
        mut rejected: Option<&mut super::RejectedBatchedInventory>,
    ) -> bool {
        debug_assert!(self.members.is_empty() && self.per_client_best);
        loop {
            if let Some(scratch) = &mut rejected
                && !scratch.retire_source(&self.permit_policy_label, budget)
            {
                return false;
            }
            if !pending.retire(budget) {
                return false;
            }
            if self.table.first_group_retirement_finished() {
                debug_assert!(self.runner_up.is_empty() && self.rs_fallback.is_empty());
                debug_assert!(
                    self.rs_tagged.is_empty() && self.rs_named.is_empty() && self.rs_all.is_empty()
                );
                return self.retire_denied_paths(&mut pending.retiring, budget);
            }
            if *budget == 0 {
                return false;
            }
            *budget -= 1;
            if let Some((source, prefix)) = self.table.retire_first_group_slot() {
                self.dec_source(source, &prefix);
                if let Some(scratch) = &mut rejected {
                    scratch.pending_source = Some(source);
                }
                // Unlike a policy-free founder, an unclaimed reload
                // destination can retain the original control attributes.
                if !self.source_control_passthrough {
                    self.source_attrs.remove(&(prefix, 0));
                }
                self.apply_lane(prefix, None);
                self.set_rs_targets((prefix, 0), None);
                pending.displaced = self.rs_fallback.remove(&prefix);
            }
        }
    }

    /// Unlike a single-best denial, one denied prefix can have many paths.
    /// Charge those against the same page as winners.
    fn retire_denied_paths(
        &mut self,
        paths: &mut Option<RetiringDenials>,
        budget: &mut usize,
    ) -> bool {
        debug_assert!(self.source_counts.is_empty() && self.source_attrs.is_empty());
        loop {
            if !crate::adj_rib_out::retire_owned_iter(paths, budget, &mut || {}) {
                return false;
            }
            if self.policy_filtered.is_empty() {
                self.denial_counts.labels.clear();
                return true;
            }
            if *budget == 0 {
                return false;
            }
            *budget -= 1;
            let (_, denied) = self.policy_filtered.pop_first().expect("denied prefix");
            *paths = Some(denied.into_iter());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manager::slice_timing::group_work;
    use crate::manager::update_groups::release_fallback::FallbackRows;
    use crate::manager::update_groups::{PerClientBestPrefixStage, RunnerUp};
    use crate::test_support::make_route_with_path_id;
    use rustbgpd_wire::Ipv4Prefix;

    #[test]
    fn retiring_an_aborted_crowded_result_and_installed_prefix_shares_one_budget() {
        let prefix = Prefix::V4(Ipv4Prefix::new([203, 0, 113, 0].into(), 24));
        let winner = make_route_with_path_id(prefix, 0);
        let peer = winner.peer;
        let prepare = |count| {
            let mut rows = FallbackRows::default();
            let runner = RunnerUp {
                route: winner.clone(),
                nh: None,
                local_source: None,
                source_attrs: None,
                policy_label: None,
                winner_source: peer,
            };
            for _ in 0..count {
                rows.push(runner.clone());
            }
            let mut prepared = PreparedPcb {
                stage: PerClientBestPrefixStage {
                    rs_fallback: Some(RsFallback::new(rows)),
                    runner_up: Some(runner),
                    ..Default::default()
                },
                rows: crate::manager::distribution::UnicastDistributionResult::default(),
                otc_blocked: Vec::new(),
                evals: std::collections::VecDeque::default(),
            };
            prepared.rows.announce.push(winner.clone());
            prepared.rows.next_hop_override.push(None);
            prepared
        };

        let mut group = GroupRibOut::new(
            None,
            true,
            crate::Rfc1997Export::RelayNoExport,
            false,
            None,
            vec![],
            vec![],
            true,
            0,
        );
        group.prepare_first_founder(peer, None, false);
        let mut pending = FirstPcbCommit::default();
        let mut first = prepare(194);
        assert!(pending.prepare(&mut group, prefix, &mut first, &mut 128));
        pending.commit(&mut group, prefix, first);
        pending.discard(prepare(193));
        let retired = || {
            group_work()
                .get("pcb_fallback_retired_rows")
                .copied()
                .unwrap_or(0)
        };
        for (expected, finished) in [(128, false), (127, false), (128, false), (4, true)] {
            let before = retired();
            assert_eq!(
                group.retire_first_pcb_page(&mut pending, &mut 128, None),
                finished
            );
            assert_eq!(retired() - before, expected);
        }
        assert!(group.source_counts.is_empty() && group.lane_counts.is_empty());
        assert!(group.runner_up.is_empty() && group.rs_fallback.is_empty());
    }

    // One prefix can have more denied paths than a turn may handle, both
    // while they are stored and when the client leaves before the end.
    #[test]
    fn denied_paths_of_one_prefix_share_the_budget_of_a_turn() {
        use crate::manager::PolicyFilteredRouteKey;

        let prefix = Prefix::V4(Ipv4Prefix::new([203, 0, 113, 0].into(), 24));
        let source_peer = make_route_with_path_id(prefix, 0).peer;
        let mut group = GroupRibOut::new(
            None,
            true,
            crate::Rfc1997Export::RelayNoExport,
            false,
            None,
            vec![],
            vec![],
            true,
            0,
        );
        group.prepare_first_founder(source_peer, None, false);
        let mut pending = FirstPcbCommit::default();
        let mut prepared = PreparedPcb {
            stage: PerClientBestPrefixStage::default(),
            rows: crate::manager::distribution::UnicastDistributionResult::default(),
            otc_blocked: Vec::new(),
            evals: std::collections::VecDeque::default(),
        };
        prepared.rows.policy_filtered = (0..300)
            .map(|path_id| {
                let key = PolicyFilteredRouteKey {
                    target_peer: source_peer,
                    source_peer,
                    prefix,
                    path_id,
                };
                (key, None)
            })
            .collect();
        pending.start(&group, prefix, &mut prepared);
        for (used, finished) in [(128, false), (128, false), (44, true)] {
            let mut budget = 128;
            assert_eq!(pending.write_denials(&mut group, &mut budget), finished);
            assert_eq!(128 - budget, used);
        }
        assert_eq!(group.denied_paths(&prefix), 300);
        group.assert_denial_counts();
        // The prefix and the empty route table cost one unit each.
        for (used, finished) in [(128, false), (128, false), (46, true)] {
            let mut budget = 128;
            assert_eq!(
                group.retire_first_pcb_page(&mut pending, &mut budget, None),
                finished
            );
            assert_eq!(128 - budget, used);
        }
        assert!(group.denial_counts.labels.is_empty());
    }
}
