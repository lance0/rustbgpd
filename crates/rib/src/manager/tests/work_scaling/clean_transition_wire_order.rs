//! The wire order each receiver sees when UPDATEs arrive while a clean
//! shared export-policy transition is pending.
//!
//! Today the run loop receives nothing from the primary channel while the
//! transition is pending: between polls only the readiness lane and a
//! bounded query budget get in. An UPDATE queued in any phase is therefore
//! received after the terminal commit, or after the fallback handoff and
//! ahead of the peer manager's authoritative apply. These tests drive the
//! transition one poll at a time, as the run loop does, queue the UPDATEs
//! on the manager's real primary channel, and then receive them through
//! the run loop's synchronous intake (receive, route chunks, and the
//! distribution window's lookahead), pinning each receiver's sequence.
//!
//! The distribution window coalesces UPDATEs already queued behind one
//! another: a change and the withdrawal of the same key, queued together,
//! distribute in one pass, so the change never reaches the wire. Apart,
//! with the withdrawal arriving after the change's window has settled,
//! each goes out in its own envelope. Both orders are pinned.
//!
//! What a later change may alter. Deferred pair delivery admits these
//! UPDATEs mid-transition, in place of the queue wait here. It may change
//! only the receiver outside both transition groups: that receiver may get
//! the same envelopes earlier, marked `pending:`, with the same content and
//! order. Every other receiver must keep its pinned sequence exactly: the
//! mover already sent, the movers still pending, the sender, the member
//! without control, and the old group's member outside the cohort. A cohort
//! member gets the UPDATE when the transition commits, or before the reply
//! when it falls back, never while it is pending. Seam admission must keep
//! the same coalescing for those receivers: UPDATEs that would share one
//! window behind the fence must reach them as one pass, or their wire
//! gains the intermediate announcement.
use super::rs_control_reload::{Tags, control, large};
use super::*;
use crate::manager::distribution::CleanPolicyTransitionAdvance;
use crate::update::{ExportPolicyCohortOutcome, PeerExportPolicyReplacement};
use rustbgpd_telemetry::reason_labels::PacedFallbackCause;
use rustbgpd_wire::{AsPath, AsPathSegment};

const OLD: u32 = 0xFC00_0001;
const NEW: u32 = 0xFC00_0011;
const OTHER: u32 = 0xFC00_0021;
/// Inventory rows from the external source; the first [`TAGGED`] carry
/// RFC 7947 control communities, the 70% tagged shape.
const ROWS: usize = 10;
const TAGGED: usize = 7;
/// The sender's prefix block.
const SENT: usize = 9;
/// The sender, a cohort member.
const SENDER: usize = 1;

/// Where the UPDATEs are enqueued.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Seam {
    /// While the transition builds its rule variants.
    Variants,
    /// While it probes and prepares members.
    Probe,
    /// After the first member's commit envelopes are sent, before the last
    /// member's.
    Commit,
}

/// One receiver's envelopes in arrival order, and the Adj-RIB-Out folded
/// from every envelope it got.
#[derive(Debug, Default)]
struct Wire {
    sequence: Vec<String>,
    held: BTreeMap<String, String>,
}

fn community(value: u32) -> String {
    match value {
        OLD => "old".into(),
        NEW => "new".into(),
        OTHER => "other".into(),
        _ => format!("{}:{}", value >> 16, value & 0xFFFF),
    }
}

fn attrs(route: &Route, next_hop: Option<&rustbgpd_policy::NextHopAction>) -> String {
    let mut out = Vec::new();
    for attr in route.attributes_except_next_hop() {
        match attr {
            PathAttribute::Communities(values) => {
                out.extend(values.iter().map(|&value| community(value)));
            }
            PathAttribute::LargeCommunities(values) => out.extend(
                values
                    .iter()
                    .map(|lc| format!("L{}:{}", lc.local_data1, lc.local_data2)),
            ),
            PathAttribute::AsPath(path) => out.extend(path.segments.iter().map(|segment| {
                let (kind, asns) = match segment {
                    AsPathSegment::AsSequence(asns) => ("as", asns),
                    AsPathSegment::AsSet(asns) => ("set", asns),
                };
                let asns: Vec<String> = asns.iter().map(u32::to_string).collect();
                format!("{kind}{}", asns.join("_"))
            })),
            PathAttribute::Med(med) => out.push(format!("med{med}")),
            other => out.push(format!("{other:?}")),
        }
    }
    if let Some(next_hop) = next_hop {
        out.push(format!("nh{next_hop:?}"));
    }
    out.join(",")
}

impl Wire {
    /// Render `update` as transport sends it: withdrawals, announcements,
    /// End-of-RIB. Rows within one envelope are sorted; their order there
    /// follows hash iteration and is not stable across runs.
    fn record(&mut self, pending: bool, update: &OutboundRouteUpdate) {
        let mut withdrawn: Vec<String> = update
            .unicast_withdrawals()
            .map(|(prefix, _)| {
                self.held.remove(&prefix.to_string());
                format!("-{prefix}")
            })
            .collect();
        withdrawn.sort();
        let mut announced: Vec<String> = update
            .announce
            .iter()
            .enumerate()
            .filter(|&(index, _)| update.announces(index))
            .map(|(index, route)| {
                let attrs = attrs(
                    route,
                    update.next_hop_override.get(index).and_then(Option::as_ref),
                );
                self.held.insert(route.prefix.to_string(), attrs.clone());
                format!("+{}{{{attrs}}}", route.prefix)
            })
            .collect();
        announced.sort();
        let mut events = withdrawn;
        events.extend(announced);
        events.extend(
            update
                .end_of_rib
                .iter()
                .map(|(afi, safi)| format!("eor({afi:?}/{safi:?})")),
        );
        if !events.is_empty() {
            let mark = if pending { "pending: " } else { "" };
            self.sequence.push(format!("{mark}{}", events.join(" ")));
        }
    }
}

fn record_all(
    wires: &mut [Wire],
    receivers: &mut [mpsc::Receiver<OutboundRouteUpdate>],
    pending: bool,
) {
    for (wire, receiver) in wires.iter_mut().zip(receivers.iter_mut()) {
        while let Ok(update) = receiver.try_recv() {
            wire.record(pending, &update);
        }
    }
}

fn as_path(asn: u32) -> PathAttribute {
    PathAttribute::AsPath(AsPath {
        segments: vec![AsPathSegment::AsSequence(vec![asn])],
    })
}

/// An UPDATE from the sender: `announced` keys of its block with their
/// attributes, then `withdrawn` keys.
fn from_sender(announced: Vec<(usize, Vec<PathAttribute>)>, withdrawn: &[usize]) -> RibUpdate {
    let sender = member(SENDER);
    let IpAddr::V4(next_hop) = sender.addr() else {
        unreachable!("test peers are IPv4")
    };
    let announced = announced
        .into_iter()
        .map(|(index, mut attrs)| {
            let mut route = make_route(prefix(SENT, index), next_hop);
            attrs.push(as_path(65_100 + u32::try_from(SENDER).unwrap()));
            route.attributes = AttrSet::new(attrs);
            route
        })
        .collect();
    let mut update = super::super::lifecycle::test_session_routes_received(sender, 1, announced);
    if let RibUpdate::RoutesReceived { withdrawn: w, .. } = &mut update {
        *w = withdrawn
            .iter()
            .map(|&index| (Prefix::V4(prefix(SENT, index)), 0))
            .collect();
    }
    update
}

/// The held UPDATEs: the sender changes its tagged key from "not to member
/// 2" to "not to member 3" with a new MED, announces a new key and withdraws
/// another; then it withdraws the changed key.
fn held_updates() -> Vec<RibUpdate> {
    vec![
        from_sender(
            vec![
                (
                    1,
                    vec![
                        PathAttribute::LargeCommunities(vec![large(0, 65_103)]),
                        PathAttribute::Med(50),
                    ],
                ),
                (2, vec![]),
            ],
            &[0],
        ),
        from_sender(vec![], &[1]),
    ]
}

/// Receivers by index: movers `0..size` take RFC 7947 control, mover
/// `size` does not, `size + 1` stays in the old group outside the cohort,
/// and `size + 2` is in a third group.
fn control_off(size: usize) -> usize {
    size
}
fn non_mover(size: usize) -> usize {
    size + 1
}
fn outside(size: usize) -> usize {
    size + 2
}

/// How the held UPDATEs reach the RIB's primary channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Arrival {
    /// Both queue at the seam, so one distribution window takes both.
    Together,
    /// The withdrawal arrives only after the change's window has settled.
    Apart,
}

struct Run {
    outcome: ExportPolicyCohortOutcome,
    fallback: Option<PacedFallbackCause>,
    /// The phases the transition passed through, in order.
    phases: Vec<&'static str>,
    wires: Vec<Wire>,
    /// Receivers holding envelopes when the commit seam enqueued.
    sent_before_seam: Vec<usize>,
}

/// Reload the cohort's export policy from OLD to NEW through the clean
/// transition, queueing [`held_updates`] on the primary channel at `seam`.
/// With `fallback` the transition then exceeds its pre-commit ownership
/// budget and hands the cohort to the peer manager's authoritative apply
/// and paced walk.
#[expect(
    clippy::too_many_lines,
    reason = "one fixture drives setup, the transition's polls, primary intake and the fallback walk in run-loop order"
)]
async fn run(size: usize, seam: Seam, fallback: bool, arrival: Arrival) -> Run {
    let (tx, mut manager) = manager();
    manager.paced_elapsed_for_test = Some(Duration::ZERO);
    let old = super::super::update_groups::community_chain(OLD);
    let new = super::super::update_groups::community_chain(NEW);
    let mut receivers = members(&mut manager, size, true, Some(&old));
    receivers.push(join(&mut manager, control_off(size), false, Some(old.clone())).0);
    receivers.push(join(&mut manager, non_mover(size), true, Some(old.clone())).0);
    let other = super::super::update_groups::community_chain(OTHER);
    receivers.push(join(&mut manager, outside(size), true, Some(other)).0);

    let mut inventory = routes_from(external(), 0, 1, ROWS);
    let RibUpdate::RoutesReceived { announced, .. } = &mut inventory else {
        unreachable!()
    };
    for (row, route) in announced.iter_mut().enumerate() {
        let (communities, large_communities) = if row < TAGGED {
            control(Tags::Share(70), row)
        } else {
            (vec![], vec![])
        };
        AttrSet::edit(&mut route.attributes, |attrs| {
            attrs.push(as_path(64_500));
            if !communities.is_empty() {
                attrs.push(PathAttribute::Communities(communities));
            }
            if !large_communities.is_empty() {
                attrs.push(PathAttribute::LargeCommunities(large_communities));
            }
        });
    }
    manager.handle_update(inventory);
    drain_route_chunks(&mut manager);
    // The sender's keys: one it withdraws, one tagged "not to member 2".
    manager.handle_update(from_sender(
        vec![
            (0, vec![]),
            (
                1,
                vec![PathAttribute::LargeCommunities(vec![large(0, 65_102)])],
            ),
        ],
        &[],
    ));
    drain_route_chunks(&mut manager);
    let mut wires: Vec<Wire> = (0..receivers.len()).map(|_| Wire::default()).collect();
    record_all(&mut wires, &mut receivers, false);
    for wire in &mut wires {
        wire.sequence.clear();
    }
    let groups: Vec<_> = (0..receivers.len())
        .map(|index| manager.grouped_member_of(member(index)))
        .collect();
    assert!(
        groups[..=non_mover(size)]
            .iter()
            .all(|group| group.is_some() && *group == groups[0])
            && groups[outside(size)].is_some()
            && groups[outside(size)] != groups[0],
        "size {size}: one old group and one outside group: {groups:?}"
    );

    manager.flush_poll_budget = Duration::ZERO;
    let cohort: Vec<PeerId> = (0..=control_off(size)).map(member).collect();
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
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPolicies {
        preparation: None,
        replacements: replacements(&cohort),
        reply,
    });
    // The run loop receives nothing from the primary channel while the
    // transition is pending; the UPDATEs wait there.
    let mut queued = 0;
    let mut late = None;
    let mut phases = Vec::new();
    let mut commit_polls = 0;
    let mut sent_before_seam = Vec::new();
    let mut fallback_cause = None;
    while let Some(pending) = manager.pending_clean_policy_transition.take() {
        let phase = pending.phase_name();
        if phases.last() != Some(&phase) {
            phases.push(phase);
        }
        let at_seam = match seam {
            Seam::Variants => phase == "variants",
            Seam::Probe => phase == "probe",
            Seam::Commit => phase == "commit" && commit_polls == 1,
        };
        if at_seam && queued == 0 {
            for update in held_updates() {
                if arrival == Arrival::Apart && queued == 1 {
                    late = Some(update);
                } else {
                    tx.try_send(update).expect("the primary channel has room");
                    queued += 1;
                }
            }
            sent_before_seam = (0..wires.len())
                .filter(|&index| !wires[index].sequence.is_empty())
                .collect();
            if fallback {
                tokio::time::advance(
                    super::super::super::MAX_PRECOMMIT_POLICY_TRANSITION_OWNERSHIP,
                )
                .await;
            }
        }
        commit_polls += usize::from(phase == "commit");
        let still_pending = match manager.advance_clean_policy_transition(pending) {
            CleanPolicyTransitionAdvance::Continue(next) => {
                manager.pending_clean_policy_transition = Some(next);
                true
            }
            CleanPolicyTransitionAdvance::Committed(mut done) => {
                manager.with_replacement_readiness_age(done.elapsed(), |manager| {
                    done.retire_inputs(manager);
                });
                if let Some(reply) = done.take_reply() {
                    let _ = reply.send(Ok(ExportPolicyCohortOutcome::Committed));
                }
                false
            }
            CleanPolicyTransitionAdvance::Fallback(mut failed, cause) => {
                fallback_cause = Some(cause);
                failed
                    .discard_uncommitted_transition(&mut manager)
                    .expect("fallback cleanup succeeds");
                if let Some(reply) = failed.take_reply() {
                    let _ = reply.send(Ok(
                        ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply,
                    ));
                }
                false
            }
        };
        record_all(&mut wires, &mut receivers, still_pending);
    }
    assert!(
        phases.contains(&"variants") && queued > 0,
        "size {size} {seam:?}: the UPDATEs were enqueued; phases {phases:?}"
    );
    assert_eq!(
        manager.primary_backlog(),
        queued,
        "size {size} {seam:?}: the UPDATEs waited out the transition"
    );
    let outcome = response.try_recv().unwrap().unwrap();
    // The fence lifts: the run loop's primary intake receives the queued
    // UPDATEs ahead of anything the peer manager sends after the reply.
    super::super::distribution_window::drain_primary(&mut manager);
    record_all(&mut wires, &mut receivers, false);
    if let Some(update) = late {
        tx.try_send(update).expect("the primary channel has room");
        super::super::distribution_window::drain_primary(&mut manager);
        record_all(&mut wires, &mut receivers, false);
    }
    if outcome == ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply {
        let (reply, mut response) = oneshot::channel();
        manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements: replacements(&cohort),
            reply,
        });
        let mut pending = response.try_recv().unwrap().unwrap();
        while !pending.is_empty() {
            let (reply, mut response) = oneshot::channel();
            manager.handle_update(RibUpdate::ApplyPacedExportPolicies {
                replacements: replacements(&pending),
                cost: Some(TWO_PER_COMMAND),
                reply,
            });
            pending = response.try_recv().unwrap().unwrap().pending;
        }
    }
    drain_resync_ticks(&mut manager);
    record_all(&mut wires, &mut receivers, false);
    assert!(
        manager.dirty_peers.is_empty(),
        "size {size}: members left dirty"
    );
    Run {
        outcome,
        fallback: fallback_cause,
        phases,
        wires,
        sent_before_seam,
    }
}

/// A pinned receiver.
#[derive(Clone, Copy, Debug)]
enum Role {
    /// Member 0: at the commit seam, the mover already sent.
    AlreadySent,
    /// The sender, a mover.
    Sender,
    /// Member 2, a pending mover that never held the tagged key.
    NewlyAllowed,
    /// Member 3, a pending mover the changed key now excludes.
    NewlySuppressed,
    /// Member 4, a pending mover with a private envelope.
    PrivateRows,
    /// The pending mover without control; it commits last.
    ControlOff,
    /// The old group's member outside the cohort.
    NonMover,
    /// The third group's member.
    Outside,
}

const ROLES: [Role; 8] = [
    Role::AlreadySent,
    Role::Sender,
    Role::NewlyAllowed,
    Role::NewlySuppressed,
    Role::PrivateRows,
    Role::ControlOff,
    Role::NonMover,
    Role::Outside,
];

impl Role {
    fn index(self, size: usize) -> usize {
        match self {
            Self::AlreadySent => 0,
            Self::Sender => SENDER,
            Self::NewlyAllowed => 2,
            Self::NewlySuppressed => 3,
            Self::PrivateRows => 4,
            Self::ControlOff => control_off(size),
            Self::NonMover => non_mover(size),
            Self::Outside => outside(size),
        }
    }

    /// The tag the receiver's chain adds once the transition settles.
    fn chain(self, fell_back: bool) -> &'static str {
        match self {
            Self::NonMover => "old",
            Self::Outside => "other",
            _ if fell_back => "old",
            _ => "new",
        }
    }

    /// The receiver's commit envelopes, unmarked: which commit poll sends
    /// them depends on the commit page's charges, so [`unmark_commits`]
    /// drops their `pending:` mark before comparing.
    fn commit(self) -> Vec<String> {
        const SHARED: &str = "+10.1.0.7/32{as64500,new} +10.1.0.8/32{as64500,new} \
                              +10.1.0.9/32{as64500,new} +10.9.0.0/32{as65101,new}";
        let rows: &[&str] = match self {
            Self::AlreadySent => &[
                SHARED,
                "+10.1.0.1/32{as64500,new} +10.1.0.3/32{as64500_64500,new} \
                 +10.1.0.4/32{as64500_64500,new} +10.1.0.5/32{as64500,new} \
                 +10.1.0.6/32{as64500,new} +10.9.0.1/32{as65101,new}",
            ],
            Self::Sender => &[
                "+10.1.0.7/32{as64500,new} +10.1.0.8/32{as64500,new} \
                 +10.1.0.9/32{as64500,new}",
                "+10.1.0.0/32{as64500,new} +10.1.0.3/32{as64500_64500,new} \
                 +10.1.0.4/32{as64500_64500,new} +10.1.0.5/32{as64500,new} \
                 +10.1.0.6/32{as64500,new}",
            ],
            Self::NewlyAllowed => &[
                SHARED,
                "+10.1.0.0/32{as64500,new} +10.1.0.1/32{as64500,new} \
                 +10.1.0.2/32{as64500,new} +10.1.0.3/32{as64500_64500,new} \
                 +10.1.0.4/32{as64500_64500,new} +10.1.0.5/32{as64500,new} \
                 +10.1.0.6/32{as64500,new}",
            ],
            Self::NewlySuppressed => &[
                SHARED,
                "+10.1.0.0/32{as64500,new} +10.1.0.1/32{as64500,new} \
                 +10.1.0.3/32{as64500_64500,new} +10.1.0.4/32{as64500_64500,new} \
                 +10.1.0.5/32{as64500,new} +10.1.0.6/32{as64500,new} \
                 +10.9.0.1/32{as65101,new}",
            ],
            Self::PrivateRows => &[
                SHARED,
                "+10.1.0.0/32{as64500,new} +10.1.0.1/32{as64500,new} \
                 +10.1.0.3/32{as64500_64500,new} +10.1.0.5/32{as64500,new} \
                 +10.1.0.6/32{as64500,new} +10.9.0.1/32{as65101,new}",
                "+10.1.0.4/32{as64500_64500_64500_64500,new}",
            ],
            // Every row with its control communities.
            Self::ControlOff => &[
                "+10.1.0.0/32{as64500,0:65100,new} +10.1.0.1/32{as64500,L0:65101,new} \
                 +10.1.0.2/32{as64500,L0:0,L1:65102,new} +10.1.0.3/32{as64500,L101:0,new} \
                 +10.1.0.4/32{as64500,L101:0,L103:65104,new} \
                 +10.1.0.5/32{as64500,65000:65105,new} +10.1.0.6/32{as64500,0:65106,new} \
                 +10.1.0.7/32{as64500,new} +10.1.0.8/32{as64500,new} \
                 +10.1.0.9/32{as64500,new} +10.9.0.0/32{as65101,new} \
                 +10.9.0.1/32{L0:65102,as65101,new}",
            ],
            Self::NonMover | Self::Outside => &[],
        };
        rows.iter().map(ToString::to_string).collect()
    }

    /// The held UPDATEs as the receiver gets them under `chain`. Queued
    /// together, one distribution window takes both, so the changed key's
    /// intermediate announcement never reaches the wire. Apart, the change
    /// goes out first and the withdrawal follows in its own envelope.
    fn held(self, arrival: Arrival, chain: &str) -> Vec<String> {
        let tagged = match self {
            Self::ControlOff => "L0:65103,",
            _ => "",
        };
        match (self, arrival) {
            (Self::Sender, _) => vec![],
            (Self::NewlyAllowed, Arrival::Together) => {
                vec![format!("-10.9.0.0/32 +10.9.0.2/32{{as65101,{chain}}}")]
            }
            (_, Arrival::Together) | (Self::NewlySuppressed, Arrival::Apart) => vec![format!(
                "-10.9.0.0/32 -10.9.0.1/32 +10.9.0.2/32{{as65101,{chain}}}"
            )],
            (_, Arrival::Apart) => vec![
                format!(
                    "-10.9.0.0/32 +10.9.0.1/32{{{tagged}med50,as65101,{chain}}} \
                     +10.9.0.2/32{{as65101,{chain}}}"
                ),
                "-10.9.0.1/32".to_string(),
            ],
        }
    }

    /// The peer manager's paced walk after a fallback: one envelope with
    /// the receiver's whole table under NEW.
    fn walk(self) -> Vec<String> {
        let row: &str = match self {
            Self::AlreadySent => {
                "+10.1.0.1/32{as64500,new} +10.1.0.3/32{as64500_64500,new} \
                 +10.1.0.4/32{as64500_64500,new} +10.1.0.5/32{as64500,new} \
                 +10.1.0.6/32{as64500,new} +10.1.0.7/32{as64500,new} \
                 +10.1.0.8/32{as64500,new} +10.1.0.9/32{as64500,new} \
                 +10.9.0.2/32{as65101,new}"
            }
            Self::Sender => {
                "+10.1.0.0/32{as64500,new} +10.1.0.3/32{as64500_64500,new} \
                 +10.1.0.4/32{as64500_64500,new} +10.1.0.5/32{as64500,new} \
                 +10.1.0.6/32{as64500,new} +10.1.0.7/32{as64500,new} \
                 +10.1.0.8/32{as64500,new} +10.1.0.9/32{as64500,new}"
            }
            Self::NewlyAllowed => {
                "+10.1.0.0/32{as64500,new} +10.1.0.1/32{as64500,new} \
                 +10.1.0.2/32{as64500,new} +10.1.0.3/32{as64500_64500,new} \
                 +10.1.0.4/32{as64500_64500,new} +10.1.0.5/32{as64500,new} \
                 +10.1.0.6/32{as64500,new} +10.1.0.7/32{as64500,new} \
                 +10.1.0.8/32{as64500,new} +10.1.0.9/32{as64500,new} \
                 +10.9.0.2/32{as65101,new}"
            }
            Self::NewlySuppressed => {
                "+10.1.0.0/32{as64500,new} +10.1.0.1/32{as64500,new} \
                 +10.1.0.3/32{as64500_64500,new} +10.1.0.4/32{as64500_64500,new} \
                 +10.1.0.5/32{as64500,new} +10.1.0.6/32{as64500,new} \
                 +10.1.0.7/32{as64500,new} +10.1.0.8/32{as64500,new} \
                 +10.1.0.9/32{as64500,new} +10.9.0.2/32{as65101,new}"
            }
            Self::PrivateRows => {
                "+10.1.0.0/32{as64500,new} +10.1.0.1/32{as64500,new} \
                 +10.1.0.3/32{as64500_64500,new} \
                 +10.1.0.4/32{as64500_64500_64500_64500,new} +10.1.0.5/32{as64500,new} \
                 +10.1.0.6/32{as64500,new} +10.1.0.7/32{as64500,new} \
                 +10.1.0.8/32{as64500,new} +10.1.0.9/32{as64500,new} \
                 +10.9.0.2/32{as65101,new}"
            }
            Self::ControlOff => {
                "+10.1.0.0/32{as64500,0:65100,new} +10.1.0.1/32{as64500,L0:65101,new} \
                 +10.1.0.2/32{as64500,L0:0,L1:65102,new} +10.1.0.3/32{as64500,L101:0,new} \
                 +10.1.0.4/32{as64500,L101:0,L103:65104,new} \
                 +10.1.0.5/32{as64500,65000:65105,new} +10.1.0.6/32{as64500,0:65106,new} \
                 +10.1.0.7/32{as64500,new} +10.1.0.8/32{as64500,new} \
                 +10.1.0.9/32{as64500,new} +10.9.0.2/32{as65101,new}"
            }
            Self::NonMover | Self::Outside => return vec![],
        };
        vec![row.to_string()]
    }

    /// The receiver's whole pinned sequence for one run shape.
    fn sequence(self, arrival: Arrival, fell_back: bool) -> Vec<String> {
        let held = self.held(arrival, self.chain(fell_back));
        if fell_back {
            [held, self.walk()].concat()
        } else {
            [self.commit(), held].concat()
        }
    }
}

/// `sequence` with the `pending:` mark dropped from the receiver's own
/// commit envelopes only. A mover may commit in any commit poll; what is
/// pinned is that its commit envelopes come first, then the held UPDATEs,
/// each exactly once and never marked `pending:`.
fn unmark_commits(role: Role, fell_back: bool, sequence: &[String]) -> Vec<String> {
    let commits = if fell_back { 0 } else { role.commit().len() };
    sequence
        .iter()
        .enumerate()
        .map(
            |(index, envelope)| match envelope.strip_prefix("pending: ") {
                Some(unmarked) if index < commits => unmarked.to_string(),
                _ => envelope.clone(),
            },
        )
        .collect()
}

/// Every pinned receiver's sequence, and every receiver's sequence equal
/// across the runs.
fn assert_sequences(size: usize, arrival: Arrival, fell_back: bool, runs: &[(Seam, Run)]) {
    let (_, first) = &runs[0];
    for (seam, run) in runs {
        for (index, wire) in run.wires.iter().enumerate() {
            assert_eq!(
                wire.sequence, first.wires[index].sequence,
                "size {size} {arrival:?} {seam:?} receiver {index}: the seam changed it"
            );
        }
        for role in ROLES {
            assert_eq!(
                unmark_commits(role, fell_back, &run.wires[role.index(size)].sequence),
                role.sequence(arrival, fell_back),
                "size {size} {arrival:?} {seam:?} fell_back={fell_back}: {role:?}"
            );
        }
    }
}

/// UPDATEs queued while a clean transition is pending reach every receiver
/// only after it commits, whether they arrive while the rule variants are
/// built, while members are probed, or between member commit batches. Each
/// mover gets its commit envelopes, then the held UPDATEs under NEW; the old
/// group's member outside the cohort and the third group get them under
/// their own chains, also after commit. Queued together, the change and the
/// withdrawal share one distribution window; apart, each has its own.
///
/// Rows within an envelope are sorted; everything else is wire order.
/// `pending:` marks an envelope sent while the transition was still
/// pending. Member 0 commits in the first commit poll, so at the commit
/// seam it is the mover already sent and every other mover is still
/// pending. How the remaining members spread over the later commit polls
/// follows the commit page's charges and is not pinned; a held UPDATE is
/// never marked `pending:` and always follows the receiver's own commit.
///
/// Under deferred pair delivery only the outside receiver's sequence may
/// change, and only by gaining `pending:` on the same envelopes.
#[tokio::test(start_paused = true)]
async fn an_update_during_a_clean_transition_reaches_the_cohort_after_commit() {
    for size in [SMALL, LARGE] {
        for arrival in [Arrival::Together, Arrival::Apart] {
            let mut runs = Vec::new();
            for seam in [Seam::Variants, Seam::Probe, Seam::Commit] {
                let run = Box::pin(run(size, seam, false, arrival)).await;
                assert_eq!(run.outcome, ExportPolicyCohortOutcome::Committed);
                assert_eq!(run.fallback, None);
                assert_eq!(
                    run.phases,
                    [
                        "classify",
                        "stage",
                        "inventory",
                        "variants",
                        "probe",
                        "validate",
                        "commit"
                    ],
                    "size {size} {seam:?}: the tagged rows take the variants phase"
                );
                let sent = if seam == Seam::Commit {
                    vec![0]
                } else {
                    vec![]
                };
                assert_eq!(
                    run.sent_before_seam, sent,
                    "size {size} {seam:?}: receivers sent before the UPDATEs"
                );
                runs.push((seam, run));
            }
            assert_sequences(size, arrival, false, &runs);
        }
    }
}

/// UPDATEs queued before a clean transition falls back mid-prepare (its
/// pre-commit ownership budget runs out in the variants or the probe phase)
/// reach the old group under OLD before the peer manager's authoritative
/// apply, which then moves every member to NEW. Each receiver ends holding
/// exactly what it holds after a clean commit.
#[tokio::test(start_paused = true)]
async fn an_update_before_a_clean_transition_falls_back_reaches_the_old_group_first() {
    for size in [SMALL, LARGE] {
        for arrival in [Arrival::Together, Arrival::Apart] {
            let committed = Box::pin(run(size, Seam::Variants, false, arrival)).await;
            let mut runs = Vec::new();
            for (seam, phase) in [(Seam::Variants, "variants"), (Seam::Probe, "probe")] {
                let run = Box::pin(run(size, seam, true, arrival)).await;
                assert_eq!(
                    run.outcome,
                    ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply
                );
                assert_eq!(run.fallback, Some(PacedFallbackCause::Lag));
                assert_eq!(
                    run.phases.last(),
                    Some(&phase),
                    "size {size}: fell back in {phase}"
                );
                for (index, wire) in run.wires.iter().enumerate() {
                    assert_eq!(
                        wire.held, committed.wires[index].held,
                        "size {size} {arrival:?} {seam:?} receiver {index}: final Adj-RIB-Out"
                    );
                }
                runs.push((seam, run));
            }
            assert_sequences(size, arrival, true, &runs);
        }
    }
}
