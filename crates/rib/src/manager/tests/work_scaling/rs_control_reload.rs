//! An export-policy reload of a grouped `rs_control_communities` cohort,
//! driven the peer manager's way: offer the clean cohort transition, and on
//! a fallback apply the cohort authoritatively, then walk any members the
//! batch hands back with paced commands. The changed rows carry RFC 7947
//! control communities in several shares and forms.
use super::super::update_groups::{community_chain, start_clean_transition};
use super::*;
use crate::manager::distribution::rs_control::{apply_rs_control_egress, rs_control_verdict};
use crate::manager::distribution::{CleanPolicyTransitionAdvance, PendingCleanPolicyTransition};
use crate::update::{ExportPolicyCohortOutcome, PeerExportPolicyReplacement};
use rustbgpd_wire::LargeCommunity;

const OLD: u32 = 0xFC00_0001;
const NEW: u32 = 0xFC00_0011;
/// Members whose ASNs the control communities name; present at both sizes.
const NAMED: usize = 8;

/// Which changed rows carry a control community.
#[derive(Clone, Copy, Debug)]
pub(super) enum Tags {
    None,
    /// Row 0 only: `RS:0:<member 0>`.
    One,
    /// `percent` of the rows, cycling through the control forms.
    Share(usize),
    /// Fixed global and named postings, independent of the cohort size.
    Global,
    /// Every row its own control set, naming an ASN no member has.
    Distinct,
    /// Every row prepended once to everyone and three times to member 0,
    /// whose private envelope then holds the whole table.
    Prepend,
    /// Every row its own control set, each not announced to member 0, so
    /// every rule names member 0.
    NamesOne,
}

pub(super) fn large(local_data1: u32, local_data2: u32) -> LargeCommunity {
    LargeCommunity {
        global_admin: RS_AS,
        local_data1,
        local_data2,
    }
}

/// Row `row`'s control communities: `0:X`, `RS:0:X`, `RS:0:0` with
/// `RS:1:X`, a generic and a target prepend, and the bare `RS:X` form, with
/// `X` one of the first [`NAMED`] members.
pub(super) fn control(tags: Tags, row: usize) -> (Vec<u32>, Vec<LargeCommunity>) {
    let target = 65_100 + u32::try_from(row % NAMED).unwrap();
    match tags {
        Tags::One if row == 0 => (vec![], vec![large(0, 65_100)]),
        Tags::Global => match row % 200 {
            0..=3 => (vec![], vec![large(0, 0), large(1, target)]),
            4..=6 => (vec![RS_AS, (RS_AS << 16) | target], vec![]),
            7..=139 => (vec![target], vec![]),
            _ => (vec![], vec![]),
        },
        Tags::Share(percent) if row % 100 < percent => match row % 6 {
            0 => (vec![target], vec![]),
            1 => (vec![], vec![large(0, target)]),
            2 => (vec![], vec![large(0, 0), large(1, target)]),
            3 => (vec![], vec![large(101, 0)]),
            4 => (vec![], vec![large(101, 0), large(103, target)]),
            _ => (vec![(RS_AS << 16) | target], vec![]),
        },
        Tags::Distinct => (
            vec![],
            vec![large(0, 1_000_000 + u32::try_from(row).unwrap())],
        ),
        Tags::Prepend => (vec![], vec![large(101, 0), large(103, 65_100)]),
        Tags::NamesOne => (
            vec![],
            vec![
                large(0, 65_100),
                large(0, 1_000_000 + u32::try_from(row).unwrap()),
            ],
        ),
        Tags::None | Tags::One | Tags::Share(_) => (vec![], vec![]),
    }
}

/// Totals across every turn of the reload.
#[derive(Debug, Default)]
struct Reload {
    clean: Option<ExportPolicyCohortOutcome>,
    shared_members: usize,
    residual_members: usize,
    paced_commands: usize,
    longest: usize,
    /// The longest clean-transition turn by the phase it started in.
    longest_by_phase: BTreeMap<&'static str, usize>,
    /// The most of each work unit any one turn did.
    longest_unit: Work,
    total: Work,
    /// Each member's export-policy permit and deny counters after the reload.
    counters: Vec<(u64, u64)>,
    /// Keys the rs-control member installs visited (`add_rs_member`).
    install: usize,
    /// Members sent and destination keys indexed in the first commit turn.
    first_commit: Option<(usize, usize)>,
    /// Longest commit turn after the first member's possible index build.
    later_commit: usize,
}

fn rs_member_install() -> usize {
    slice_timing::group_work()
        .get("rs_member_install")
        .copied()
        .unwrap_or(0)
}

impl Reload {
    fn turn(&mut self, work: Work) {
        self.longest = self.longest.max(work[ALL]);
        for (unit, count) in work {
            let longest = self.longest_unit.entry(unit).or_default();
            *longest = (*longest).max(count);
            *self.total.entry(unit).or_default() += count;
        }
    }
}

/// Per member, the routes it would put on the wire tagged `tag`: the
/// transport's source and rule filters applied, the last copy of a key wins.
fn wire_per_member(
    receivers: &mut [mpsc::Receiver<OutboundRouteUpdate>],
    tag: u32,
) -> Vec<HashMap<Prefix, Route>> {
    receivers
        .iter_mut()
        .map(|receiver| {
            let mut routes = HashMap::new();
            while let Ok(update) = receiver.try_recv() {
                for (index, route) in update.announce.iter().enumerate() {
                    if update.announces(index) && route.communities().contains(&tag) {
                        routes.insert(route.prefix, route.clone());
                    }
                }
            }
            routes
        })
        .collect()
}

fn rs_control_reload(size: usize, rows: usize, tags: Tags) -> Reload {
    reload_cohort(size, rows, tags, Path::Clean, false)
}

/// [`rs_control_reload`] with a zero poll budget, so every turn of the
/// clean transition is exactly one stride and its longest turn is the
/// largest unit of work the job does without yielding.
fn paged_reload(size: usize, rows: usize, tags: Tags) -> Reload {
    reload_cohort(size, rows, tags, Path::Clean, true)
}

/// How [`reload_cohort`] applies the new policy.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Path {
    /// The clean cohort offer, then the peer manager's fallback if refused.
    Clean,
    /// The peer manager's fallback alone: the authoritative batch, then the
    /// paced walk for the members it hands back.
    Batch,
    /// The paced per-member walk for every member, skipping the batch.
    PerMember,
}

/// [`rs_control_reload`] over `path`.
#[expect(
    clippy::too_many_lines,
    reason = "one fixture drives the clean offer, the authoritative batch and the paced walk the peer manager's way, pinning the wire"
)]
fn reload_cohort(
    size: usize,
    rows: usize,
    tags: Tags,
    path: Path,
    one_stride_turns: bool,
) -> Reload {
    let (_tx, mut manager) = manager();
    manager.paced_elapsed_for_test = Some(Duration::ZERO);
    let old = super::super::update_groups::community_chain(OLD);
    let new = super::super::update_groups::community_chain(NEW);
    let mut receivers = members(&mut manager, size, true, Some(&old));
    // One member with control off rides the same group untouched.
    let control_off = size;
    let (off_rx, _) = join(&mut manager, control_off, false, Some(old.clone()));
    receivers.push(off_rx);
    let group = manager.grouped_member_of(member(0));
    assert!(
        group.is_some()
            && (0..=size).all(|index| manager.grouped_member_of(member(index)) == group),
        "size {size}: one update group"
    );
    let mut update = routes_from(external(), 0, 1, rows);
    let RibUpdate::RoutesReceived { announced, .. } = &mut update else {
        unreachable!()
    };
    let mut controls = HashMap::new();
    for (row, route) in announced.iter_mut().enumerate() {
        let (communities, large_communities) = control(tags, row);
        AttrSet::edit(&mut route.attributes, |attrs| {
            if !communities.is_empty() {
                attrs.push(PathAttribute::Communities(communities.clone()));
            }
            if !large_communities.is_empty() {
                attrs.push(PathAttribute::LargeCommunities(large_communities.clone()));
            }
        });
        controls.insert(route.prefix, (communities, large_communities));
    }
    manager.handle_update(update);
    drain_route_chunks(&mut manager);
    // Every member is owed the rows its control verdict does not suppress.
    let expected: Vec<usize> = (0..=size)
        .map(|index| {
            controls
                .values()
                .filter(|(communities, large_communities)| {
                    index == control_off
                        || !rs_control_verdict(
                            communities,
                            large_communities,
                            RS_AS,
                            65_100 + u32::try_from(index).unwrap(),
                        )
                        .0
                })
                .count()
        })
        .collect();
    assert_eq!(
        tagged_per_member(&mut receivers, |_| OLD),
        expected,
        "size {size} {tags:?}: initial tables"
    );

    let all: Vec<PeerId> = (0..=size).map(member).collect();
    let replacements = |peers: &[PeerId]| {
        peers
            .iter()
            .map(|&peer| PeerExportPolicyReplacement {
                original_registration: None,
                peer,
                export_policy: Some(new.clone()),
            })
            .collect::<Vec<_>>()
    };
    let shared_before = manager
        .policy_transition_stats
        .batched_authoritative_shared_members;
    let mut reload = Reload::default();
    let install_before = rs_member_install();
    if one_stride_turns {
        manager.flush_poll_budget = Duration::ZERO;
    }

    // The clean cohort transition, one poll per turn as the run loop drives it.
    let (reply, mut response) = oneshot::channel();
    if path == Path::Clean {
        reload.turn(checkpoints_in(|| {
            manager.handle_update(RibUpdate::ReplacePeerExportPolicies {
                preparation: None,
                replacements: replacements(&all),
                reply,
            });
        }));
    } else {
        let _ = reply.send(Ok(
            ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply,
        ));
    }
    while let Some(pending) = manager.pending_clean_policy_transition.take() {
        let phase = pending.phase_name();
        let indexed = || {
            slice_timing::group_work()
                .get("pcb_rs_index_keys")
                .copied()
                .unwrap_or(0)
        };
        let before = (pending.commit_cursor() == Some(0)).then(indexed);
        let work = checkpoints_in(|| match manager.advance_clean_policy_transition(pending) {
            CleanPolicyTransitionAdvance::Continue(next) => {
                manager.pending_clean_policy_transition = Some(next);
            }
            CleanPolicyTransitionAdvance::Committed(mut done) => {
                manager.with_replacement_readiness_age(done.elapsed(), |manager| {
                    done.retire_inputs(manager);
                });
                if let Some(reply) = done.take_reply() {
                    let _ = reply.send(Ok(ExportPolicyCohortOutcome::Committed));
                }
            }
            CleanPolicyTransitionAdvance::Fallback(mut failed, _) => {
                failed
                    .discard_uncommitted_transition(&mut manager)
                    .expect("fallback cleanup succeeds");
                if let Some(reply) = failed.take_reply() {
                    let _ = reply.send(Ok(
                        ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply,
                    ));
                }
            }
        });
        if let Some(before) = before {
            let sent = manager
                .pending_clean_policy_transition
                .as_ref()
                .and_then(PendingCleanPolicyTransition::commit_cursor)
                .unwrap_or(all.len());
            reload.first_commit = Some((sent, indexed() - before));
        } else if phase == "commit" {
            reload.later_commit = reload.later_commit.max(work[ALL]);
        }
        let longest = reload.longest_by_phase.entry(phase).or_default();
        *longest = (*longest).max(work[ALL]);
        reload.turn(work);
    }
    let clean = response.try_recv().unwrap().unwrap();
    let fell_back = clean == ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply;
    reload.clean = Some(clean);

    if fell_back {
        let mut pending = all.clone();
        if path != Path::PerMember {
            reload.turn(checkpoints_in(|| {
                let (reply, mut response) = oneshot::channel();
                manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                    replacements: replacements(&all),
                    reply,
                });
                pending = response.try_recv().unwrap().unwrap();
            }));
        }
        reload.residual_members = pending.len();
        while !pending.is_empty() {
            let mut outcome = None;
            reload.turn(checkpoints_in(|| {
                let (reply, mut response) = oneshot::channel();
                manager.handle_update(RibUpdate::ApplyPacedExportPolicies {
                    replacements: replacements(&pending),
                    cost: Some(TWO_PER_COMMAND),
                    reply,
                });
                outcome = Some(response.try_recv().unwrap().unwrap());
            }));
            reload.paced_commands += 1;
            pending = outcome.unwrap().pending;
        }
    }
    reload.shared_members = manager
        .policy_transition_stats
        .batched_authoritative_shared_members
        - shared_before;
    reload.install = rs_member_install() - install_before;
    assert!(
        manager.dirty_peers.is_empty(),
        "size {size} {tags:?}: members left dirty"
    );
    // Pin the wire: every member ends with exactly its eligible rows under
    // NEW, each the post-policy route rewritten for that member: control
    // communities scrubbed and its own prepend count applied. The member
    // with control off gets the post-policy route unchanged.
    reload.counters = all
        .iter()
        .map(|peer| {
            let stats = manager.export_policy_counters[peer].snapshot();
            (
                stats.export_policy_routes_permitted,
                stats.export_policy_routes_denied,
            )
        })
        .collect();
    let wire = wire_per_member(&mut receivers, NEW);
    let destination = &manager.group_ribs[&manager.grouped_member_of(member(0)).unwrap()];
    for (index, routes) in wire.iter().enumerate() {
        assert_eq!(
            manager.grouped_advertised_unicast_lens(member(index)),
            Some([expected[index], 0]),
            "advertised count, size {size} {tags:?} member {index}"
        );
        assert_eq!(
            routes.len(),
            expected[index],
            "size {size} {tags:?} member {index}"
        );
        let asn = 65_100 + u32::try_from(index).unwrap();
        for (prefix, route) in routes {
            let (communities, large_communities) = &controls[prefix];
            let mut want = destination.table.get(prefix, 0).unwrap().clone();
            if index != control_off {
                let (suppressed, prepend) =
                    rs_control_verdict(communities, large_communities, RS_AS, asn);
                assert!(!suppressed, "member {index} got suppressed {prefix:?}");
                apply_rs_control_egress(&mut want, RS_AS, prepend);
            }
            assert_eq!(
                route.attributes, want.attributes,
                "size {size} {tags:?} member {index} {prefix:?}"
            );
        }
    }
    reload
}

#[test]
fn clean_reload_shares_global_count_work_across_members() {
    let work = [8, 16, 32].map(|size| {
        let reload = paged_reload(size, 4_000, Tags::Global);
        assert_eq!(reload.clean, Some(ExportPolicyCohortOutcome::Committed));
        reload.install
    });
    eprintln!("global and named posting visits + resolutions, K=8/16/32: {work:?}");
    // One posting visit and one resolution for each of 2,800 tagged rows.
    assert_eq!(work, [5_600; 3], "only unnamed clients were added");
}

fn summary(reload: &Reload) -> String {
    format!(
        "clean={:?} shared={} residual={} paced_commands={} total={} longest={} \
         fallback_baseline={}",
        reload.clean,
        reload.shared_members,
        reload.residual_members,
        reload.paced_commands,
        reload.total[ALL],
        reload.longest,
        reload.total.get("fallback_baseline").copied().unwrap_or(0),
    )
}

/// A changed row's RFC 7947 control set no longer sends the cohort to the
/// per-member walk: the clean transition commits under rule classes, and
/// the reload's work stays flat in members (within 1.10x from 8 to 32) at
/// every tagged share, while each member's wire matches its own verdict.
#[test]
fn rs_control_reload_tagged_rows_ride_the_clean_transition() {
    let mut runs = Vec::new();
    for rows in [1_024, 4_096] {
        for tags in [Tags::None, Tags::One, Tags::Share(10), Tags::Share(70)] {
            let small = rs_control_reload(SMALL, rows, tags);
            let large = rs_control_reload(LARGE, rows, tags);
            eprintln!("rows={rows} {tags:?} K={SMALL}: {}", summary(&small));
            eprintln!("rows={rows} {tags:?} K={LARGE}: {}", summary(&large));
            runs.push((rows, tags, small, large));
        }
    }
    for (rows, tags, small, large) in &runs {
        for (size, reload) in [(SMALL, small), (LARGE, large)] {
            assert_eq!(
                reload.clean,
                Some(ExportPolicyCohortOutcome::Committed),
                "rows={rows} {tags:?} K={size}: {}",
                summary(reload)
            );
            assert_eq!(reload.residual_members, 0);
            assert!(!reload.total.contains_key("fallback_baseline"));
        }
        assert!(
            large.total[ALL] * 10 < small.total[ALL] * 11,
            "rows={rows} {tags:?}: the reload's work grew with the members: {} -> {}",
            small.total[ALL],
            large.total[ALL]
        );
    }
}

/// Every row its own control set: 32,768 rule classes, each verdict taken
/// once for the RS ASN, still flat in members.
#[test]
fn rs_control_reload_distinct_control_sets_stay_flat() {
    const ROWS: usize = 32_768;
    let small = rs_control_reload(SMALL, ROWS, Tags::Distinct);
    let large = rs_control_reload(LARGE, ROWS, Tags::Distinct);
    eprintln!("distinct K={SMALL}: {}", summary(&small));
    eprintln!("distinct K={LARGE}: {}", summary(&large));
    for reload in [&small, &large] {
        assert_eq!(reload.clean, Some(ExportPolicyCohortOutcome::Committed));
    }
    assert!(
        large.total[ALL] * 10 < small.total[ALL] * 11,
        "distinct: {} -> {}",
        small.total[ALL],
        large.total[ALL]
    );
}

/// The clean transition and the authoritative batch count each member's
/// export-policy permits as the per-member walk does: policy permits a
/// control-suppressed row before RFC 7947 suppresses it, so the counts stay
/// uniform. Each run pins its own wire.
#[test]
fn rs_control_reload_counts_match_the_authoritative_apply() {
    for tags in [Tags::One, Tags::Share(70)] {
        let clean = reload_cohort(SMALL, 1_024, tags, Path::Clean, false);
        let batch = reload_cohort(SMALL, 1_024, tags, Path::Batch, false);
        let per_member = reload_cohort(SMALL, 1_024, tags, Path::PerMember, false);
        assert_eq!(clean.clean, Some(ExportPolicyCohortOutcome::Committed));
        assert_eq!(
            (batch.shared_members, batch.residual_members),
            (SMALL + 1, 0)
        );
        assert_eq!(per_member.shared_members, 0);
        assert!(
            per_member
                .counters
                .iter()
                .all(|&(permitted, _)| permitted >= 2_048)
        );
        assert_eq!(clean.counters, per_member.counters, "clean {tags:?}");
        assert_eq!(batch.counters, per_member.counters, "batch {tags:?}");
    }
}

/// The verdict pass over every rule class is paged like the inventory walk:
/// with 32,768 distinct control sets, each phase between staging and commit
/// keeps its longest turn within 1.2x the untagged clean path's, and the variant
/// phase within 1.2x the untagged inventory turn it follows. Staging retires its
/// export memo, one entry per distinct attribute set, in one turn; that cost
/// is the same with or without rule classes and is not bounded here.
#[test]
fn rs_control_reload_pages_the_rule_verdicts() {
    const ROWS: usize = 32_768;
    let untagged = paged_reload(SMALL, ROWS, Tags::None);
    let distinct = paged_reload(SMALL, ROWS, Tags::Distinct);
    eprintln!(
        "untagged: {} {:?}",
        summary(&untagged),
        untagged.longest_by_phase
    );
    eprintln!(
        "distinct: {} {:?}",
        summary(&distinct),
        distinct.longest_by_phase
    );
    for reload in [&untagged, &distinct] {
        assert_eq!(reload.clean, Some(ExportPolicyCohortOutcome::Committed));
    }
    for (phase, &work) in &distinct.longest_by_phase {
        if matches!(*phase, "classify" | "stage" | "commit") {
            continue;
        }
        let bar = untagged
            .longest_by_phase
            .get(if *phase == "variants" {
                "inventory"
            } else {
                phase
            })
            .copied()
            .unwrap();
        if *phase == "probe" {
            // Folding the maximum into each probe slice leaves the longest probe
            // turn O(1) rather than O(ROWS); distinct adds only the O(1) cache
            // entry retirement for its variant payload.
            assert!(
                bar <= 64 && work <= bar + 8,
                "distinct sets: longest {phase} turn {work} against {bar} untagged"
            );
        } else {
            assert!(
                work * 10 <= bar * 12,
                "distinct sets: longest {phase} turn {work} against {bar} untagged"
            );
        }
    }
    assert!(
        distinct.total.get("rs_rule_verdicts").copied().unwrap_or(0) >= ROWS,
        "every rule's verdict taken"
    );
    // The first member collects and indexes the keys. A different turn
    // drains the named and rule_rows maps once each. Allow one production
    // slice beyond either pair of walks, not another walk per member.
    let large = paged_reload(LARGE, ROWS, Tags::Distinct);
    let turns = [distinct, large].map(|reload| {
        assert_eq!(reload.clean, Some(ExportPolicyCohortOutcome::Committed));
        assert_eq!(reload.first_commit, Some((1, ROWS)));
        reload.longest_by_phase["commit"]
    });
    let ceiling = 2 * ROWS + super::super::POLICY_TRANSITION_PRODUCTION_ROUTE_SLICE;
    assert!(turns.iter().all(|&work| work <= ceiling), "{turns:?}");
    assert!(turns[1] * 10 <= turns[0] * 11, "{turns:?}");
}

/// Even without Prepare, an empty set of source communities lets the
/// first writer start alongside its peers without indexing the table.
#[test]
fn cold_untagged_reload_commits_a_full_first_stride() {
    let first = [SMALL, LARGE].map(|size| {
        let reload = paged_reload(size, 4_096, Tags::None);
        assert_eq!(reload.clean, Some(ExportPolicyCohortOutcome::Committed));
        reload.first_commit.unwrap()
    });
    assert_eq!(first, [(super::super::COMMIT_MEMBERS_PER_POLL, 0); 2]);
}

/// One charged member per test stride, including after index creation. For
/// every 100 rows at most 70 carry controls: at most every sixth one
/// names all members, and at most every eighth names this member.
/// Count both collecting and adjusting a key. Round that upper bound
/// up to a power of two to allow for per-envelope and terminal work.
#[test]
fn rs_control_reload_commit_strides_charge_member_installs() {
    const ROWS: usize = 4_096;
    const TAGGED: usize = 70;
    let keys = ROWS.div_ceil(100) * (TAGGED.div_ceil(6) + TAGGED.div_ceil(NAMED));
    let ceiling = (2 * keys).next_power_of_two();
    let commits = [SMALL, LARGE].map(|size| {
        let tagged = paged_reload(size, ROWS, Tags::Share(TAGGED));
        assert_eq!(tagged.clean, Some(ExportPolicyCohortOutcome::Committed));
        (
            tagged.longest_by_phase["commit"],
            tagged.later_commit,
            tagged.first_commit,
        )
    });
    eprintln!("K=8/32: {commits:?}, correction ceiling {ceiling}");
    for (work, later, first) in commits {
        // Only the first turn can also collect and index all table keys.
        assert!(later <= ceiling, "{later} > {ceiling}");
        assert!(work <= 2 * ROWS + ceiling, "{work}");
        assert_eq!(first, Some((1, ROWS)));
    }
    assert!(commits[1].0 * 10 <= commits[0].0 * 11, "{commits:?}");
    assert!(commits[1].1 * 10 <= commits[0].1 * 11, "{commits:?}");
}

/// A member's private rows are rewritten a route slice per probe stride: a
/// prepend rule naming member 0 over every row never rewrites more than one
/// slice in a turn.
#[test]
fn rs_control_reload_slices_private_rows() {
    const ROWS: usize = 4_096;
    let reload = paged_reload(SMALL, ROWS, Tags::Prepend);
    assert_eq!(reload.clean, Some(ExportPolicyCohortOutcome::Committed));
    assert_eq!(reload.total["rs_private_rows"], ROWS);
    assert!(
        reload.longest_unit["rs_private_rows"] <= super::super::POLICY_TRANSITION_ROUTE_SLICE,
        "{:?}",
        reload.longest_unit
    );
}

/// Interning reserves its bound before the walk, and the verdict pass
/// reserves each RS ASN's target index from the rules' control communities:
/// 4,096 distinct control sets naming 4,096 distinct targets never grow and
/// rehash either index inside a stride.
#[test]
fn rs_control_reload_rule_index_never_rehashes() {
    let before = slice_timing::group_work();
    let reload = rs_control_reload(SMALL, 4_096, Tags::Distinct);
    let after = slice_timing::group_work();
    assert_eq!(reload.clean, Some(ExportPolicyCohortOutcome::Committed));
    let rehashed =
        |work: &BTreeMap<&str, usize>| work.get("rule_index_rehash").copied().unwrap_or(0);
    assert_eq!(rehashed(&after) - rehashed(&before), 0);
}

/// A member's rules are planned a route slice per probe stride: with 4,096
/// distinct rules all naming member 0, no turn plans more than one slice.
#[test]
fn rs_control_reload_plans_member_rules_in_slices() {
    const ROWS: usize = 4_096;
    let reload = paged_reload(SMALL, ROWS, Tags::NamesOne);
    assert_eq!(reload.clean, Some(ExportPolicyCohortOutcome::Committed));
    assert!(reload.total.get("rs_member_rules").copied().unwrap_or(0) >= ROWS);
    assert!(
        reload
            .longest_unit
            .get("rs_member_rules")
            .copied()
            .unwrap_or(usize::MAX)
            <= super::super::POLICY_TRANSITION_ROUTE_SLICE,
        "{:?}",
        reload.longest_unit
    );
}

fn prepend_reload_fixture(rows: usize) -> (RibManager, Vec<mpsc::Receiver<OutboundRouteUpdate>>) {
    let (_tx, mut manager) = manager();
    manager.paced_elapsed_for_test = Some(Duration::ZERO);
    let old = community_chain(OLD);
    let mut receivers = members(&mut manager, 2, true, Some(&old));
    let mut update = routes_from(external(), 0, 1, rows);
    let RibUpdate::RoutesReceived { announced, .. } = &mut update else {
        unreachable!()
    };
    for (row, route) in announced.iter_mut().enumerate() {
        let (_, large_communities) = control(Tags::Prepend, row);
        AttrSet::edit(&mut route.attributes, |attrs| {
            attrs.push(PathAttribute::LargeCommunities(large_communities));
        });
    }
    manager.handle_update(update);
    drain_route_chunks(&mut manager);
    drain(&mut receivers);
    manager.flush_poll_budget = Duration::ZERO;

    (manager, receivers)
}

/// Member 0 needs raw, variant and private envelopes. Its writer can accept
/// the raw and variant, but not the private envelope at the end of planning.
#[test]
fn rs_control_plan_finish_refuses_a_partial_writer_reservation() {
    use rustbgpd_telemetry::reason_labels::PacedFallbackCause;

    let (mut manager, receivers) = prepend_reload_fixture(1);
    let peers = [member(0), member(1)];
    let source = manager.grouped_member_of(peers[0]).unwrap();
    let writer = manager.outbound_peers[&peers[0]].clone();
    let _occupied = writer.try_reserve_many(writer.capacity() - 2).unwrap();
    let _response = start_clean_transition(&mut manager, &peers, &community_chain(NEW));
    loop {
        let pending = manager.pending_clean_policy_transition.take().unwrap();
        match manager.advance_clean_policy_transition(pending) {
            CleanPolicyTransitionAdvance::Continue(next) => {
                manager.pending_clean_policy_transition = Some(next);
            }
            CleanPolicyTransitionAdvance::Committed(_) => panic!("no slot for the private rows"),
            CleanPolicyTransitionAdvance::Fallback(mut failed, cause) => {
                assert_eq!(cause, PacedFallbackCause::WriterUnavailable);
                assert_eq!(writer.capacity(), 1, "the raw permit is still held");
                failed.discard_uncommitted_transition(&mut manager).unwrap();
                break;
            }
        }
    }
    assert_eq!(writer.capacity(), 2, "handoff releases all reservations");
    for (peer, receiver) in peers.into_iter().zip(receivers) {
        assert_eq!(manager.grouped_member_of(peer), Some(source));
        assert!(receiver.is_empty(), "no partial policy update for {peer}");
    }
}

/// A writer failure after member 0's private rows and its RS ASN's variant
/// are built releases both a route at a time: the fallback turn passes a
/// rule-row retirement checkpoint per rewritten route, never dropping a
/// table whole.
#[test]
fn rs_control_fallback_retires_rule_rows_a_route_at_a_time() {
    use rustbgpd_telemetry::reason_labels::PacedFallbackCause;
    const ROWS: usize = 4_096;
    let (mut manager, mut receivers) = prepend_reload_fixture(ROWS);
    drop(receivers.pop());
    let _response =
        start_clean_transition(&mut manager, &[member(0), member(1)], &community_chain(NEW));
    let mut fallback = None;
    while let Some(pending) = manager.pending_clean_policy_transition.take() {
        let mut cause = None;
        let work = checkpoints_in(|| match manager.advance_clean_policy_transition(pending) {
            CleanPolicyTransitionAdvance::Continue(next) => {
                manager.pending_clean_policy_transition = Some(next);
            }
            CleanPolicyTransitionAdvance::Committed(_) => panic!("member 1 has no writer"),
            CleanPolicyTransitionAdvance::Fallback(mut failed, fell_back) => {
                cause = Some(fell_back);
                failed
                    .discard_uncommitted_transition(&mut manager)
                    .expect("fallback cleanup succeeds");
            }
        });
        if cause.is_some() {
            fallback = Some((cause, work));
        }
    }
    let (cause, work) = fallback.expect("the transition fell back");
    assert_eq!(cause, Some(PacedFallbackCause::WriterUnavailable));
    let retired = work.get("rs_rule_retirement").copied().unwrap_or(0);
    eprintln!("fallback turn: {retired} rule-row retirement checkpoints");
    assert!(
        retired >= 2 * ROWS,
        "{retired} checkpoints for {ROWS} variant and {ROWS} private rows: {work:?}"
    );
}

/// The authoritative batch, which the peer manager runs after a clean
/// fallback and for every cohort the clean offer did not select, carries
/// tagged rows under the clean transition's rule classes: every member moves
/// with the shared cohort, none takes the per-member walk, and each member's
/// wire matches its own verdict. The batch's work stays flat from 8 to 32
/// members (within 1.10x) apart from each rs-control member's control-index
/// install, which the clean transition shares. That install walk is not yet
/// flat: with it, the raw total at 70% tagged rows reads 1.19-1.21x, over the
/// 1.10x bar, and is held under a 1.25x ceiling so the install cannot grow
/// unnoticed.
#[test]
fn rs_control_authoritative_batch_carries_tagged_rows() {
    for rows in [1_024, 4_096] {
        for tags in [Tags::None, Tags::One, Tags::Share(10), Tags::Share(70)] {
            let small = reload_cohort(SMALL, rows, tags, Path::Batch, false);
            let large = reload_cohort(LARGE, rows, tags, Path::Batch, false);
            eprintln!(
                "rows={rows} {tags:?} K={SMALL}: {} install={}",
                summary(&small),
                small.install
            );
            eprintln!(
                "rows={rows} {tags:?} K={LARGE}: {} install={}",
                summary(&large),
                large.install
            );
            for (size, reload) in [(SMALL, &small), (LARGE, &large)] {
                assert_eq!(
                    (reload.shared_members, reload.residual_members),
                    (size + 1, 0),
                    "rows={rows} {tags:?} K={size}: {}",
                    summary(reload)
                );
                assert!(!reload.total.contains_key("fallback_baseline"));
            }
            let batch = |reload: &Reload| reload.total[ALL] - reload.install;
            assert!(
                batch(&large) * 10 < batch(&small) * 11,
                "rows={rows} {tags:?}: the batch's work grew with the members: {} -> {}",
                batch(&small),
                batch(&large)
            );
            assert!(
                large.total[ALL] * 100 < small.total[ALL] * 125,
                "rows={rows} {tags:?}: the raw work, install included, grew past 1.25x: {} -> {}",
                small.total[ALL],
                large.total[ALL]
            );
        }
    }
}
