//! An export-policy reload of a grouped `rs_control_communities` cohort,
//! driven the peer manager's way: offer the clean cohort transition, and on
//! a fallback apply the cohort authoritatively, then walk any members the
//! batch hands back with paced commands. One variant has no RFC 7947 control
//! community in the table; the other tags ONE changed route
//! `RS:0:<member 0's ASN>`.
use super::*;
use crate::manager::distribution::CleanPolicyTransitionAdvance;
use crate::update::{ExportPolicyCohortOutcome, PeerExportPolicyReplacement};

const OLD: u32 = 0xFC00_0001;
const NEW: u32 = 0xFC00_0011;
const ROWS: usize = 1_024;

/// Totals across every turn of the reload.
#[derive(Debug, Default)]
struct Reload {
    clean: Option<ExportPolicyCohortOutcome>,
    shared_members: usize,
    residual_members: usize,
    paced_commands: usize,
    longest: usize,
    total: Work,
}

impl Reload {
    fn turn(&mut self, work: Work) {
        self.longest = self.longest.max(work[ALL]);
        for (unit, count) in work {
            *self.total.entry(unit).or_default() += count;
        }
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "one fixture drives the clean offer, the authoritative batch and the paced walk the peer manager's way, pinning the wire"
)]
fn rs_control_reload(size: usize, tagged: bool) -> Reload {
    let (_tx, mut manager) = manager();
    manager.paced_elapsed_for_test = Some(Duration::ZERO);
    let old = super::super::update_groups::community_chain(OLD);
    let new = super::super::update_groups::community_chain(NEW);
    let mut receivers = members(&mut manager, size, true, Some(&old));
    let group = manager.grouped_member_of(member(0));
    assert!(
        group.is_some() && (0..size).all(|index| manager.grouped_member_of(member(index)) == group),
        "size {size}: one update group"
    );
    let mut update = routes_from(external(), 0, 1, ROWS);
    if tagged {
        let RibUpdate::RoutesReceived { announced, .. } = &mut update else {
            unreachable!()
        };
        // "Do not announce to member 0" (RFC 7947 large-community form).
        AttrSet::edit(&mut announced[0].attributes, |attrs| {
            attrs.push(PathAttribute::LargeCommunities(vec![
                rustbgpd_wire::LargeCommunity {
                    global_admin: RS_AS,
                    local_data1: 0,
                    local_data2: 65_100,
                },
            ]));
        });
    }
    manager.handle_update(update);
    drain_route_chunks(&mut manager);
    let expected: Vec<usize> = (0..size)
        .map(|index| ROWS - usize::from(tagged && index == 0))
        .collect();
    assert_eq!(
        tagged_per_member(&mut receivers, |_| OLD),
        expected,
        "size {size} tagged {tagged}: initial tables"
    );

    let all: Vec<PeerId> = (0..size).map(member).collect();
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

    // The clean cohort transition, one poll per turn as the run loop drives it.
    let (reply, mut response) = oneshot::channel();
    reload.turn(checkpoints_in(|| {
        manager.handle_update(RibUpdate::ReplacePeerExportPolicies {
            preparation: None,
            replacements: replacements(&all),
            reply,
        });
    }));
    while let Some(pending) = manager.pending_clean_policy_transition.take() {
        reload.turn(checkpoints_in(|| {
            match manager.advance_clean_policy_transition(pending) {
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
            }
        }));
    }
    let clean = response.try_recv().unwrap().unwrap();
    let fell_back = clean == ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply;
    reload.clean = Some(clean);

    if fell_back {
        let mut pending = Vec::new();
        reload.turn(checkpoints_in(|| {
            let (reply, mut response) = oneshot::channel();
            manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                replacements: replacements(&all),
                reply,
            });
            pending = response.try_recv().unwrap().unwrap();
        }));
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
    assert!(
        manager.dirty_peers.is_empty(),
        "size {size} tagged {tagged}: members left dirty"
    );
    // Pin the wire: every member ends with its eligible rows under NEW.
    assert_eq!(
        tagged_per_member(&mut receivers, |_| NEW),
        expected,
        "size {size} tagged {tagged}: re-exported tables"
    );
    reload
}

/// Pins current behavior, not the goal. Untagged, the cohort commits on the
/// clean transition and the reload's work is flat in members. One changed
/// route tagged for one member makes the clean inventory degrade and the
/// authoritative batch refuse its shared cohort, so EVERY member takes the
/// paced per-member walk and resyncs the whole table: the walk's baseline
/// counts members x rows, and the reload's total grows with the members.
/// When the shared paths carry tagged keys (per-member eligibility already
/// comes from the export kernel), flip the tagged assertions to match the
/// untagged ones.
#[test]
fn rs_control_reload_one_tagged_route_walks_every_member() {
    let run = |tagged| {
        (
            rs_control_reload(SMALL, tagged),
            rs_control_reload(LARGE, tagged),
        )
    };
    let summary = |reload: &Reload| {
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
    };
    let untagged = run(false);
    let tagged = run(true);
    for (name, (small, large)) in [("untagged", &untagged), ("tagged", &tagged)] {
        eprintln!("{name} K={SMALL}: {}", summary(small));
        eprintln!("{name} K={LARGE}: {}", summary(large));
    }

    for (size, reload) in [(SMALL, &untagged.0), (LARGE, &untagged.1)] {
        assert_eq!(
            reload.clean,
            Some(ExportPolicyCohortOutcome::Committed),
            "untagged K={size}: {}",
            summary(reload)
        );
        assert_eq!(reload.residual_members, 0);
        assert!(!reload.total.contains_key("fallback_baseline"));
    }
    assert!(
        untagged.1.total[ALL] < untagged.0.total[ALL] * 11 / 10,
        "untagged: the reload's work grew with the members"
    );

    for (size, reload) in [(SMALL, &tagged.0), (LARGE, &tagged.1)] {
        assert_eq!(
            reload.clean,
            Some(ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply),
            "tagged K={size}: {}",
            summary(reload)
        );
        assert_eq!(reload.shared_members, 0, "tagged K={size}: shared cohort");
        assert_eq!(
            reload.residual_members, size,
            "tagged K={size}: walked members"
        );
        assert_eq!(
            reload.total["fallback_baseline"],
            size * ROWS,
            "tagged K={size}: each walked member baselines the whole table"
        );
    }
    assert!(
        tagged.1.total[ALL] > tagged.0.total[ALL] * 3,
        "tagged: the per-member walk no longer scales with the members"
    );
}
