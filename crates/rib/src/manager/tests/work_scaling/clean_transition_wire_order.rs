//! The wire order each receiver sees when UPDATEs arrive while a clean
//! shared export-policy transition is pending.
//!
//! Once the transition's inventory is sealed (the rule-variants, probe,
//! validate and commit phases), the seam after each poll that continues
//! admits the primary FIFO head when it is a unicast route batch that fits
//! the owed log (`admit_clean_transition_seam`). Its distribution window
//! reaches Loc-RIB and every receiver outside the transition's two groups
//! at once. The pair's members get one pass over the owed keys: when the
//! transition commits, after their commit envelopes, or before the reply
//! when it falls back. Any other head is a barrier: it and everything
//! behind it wait out the transition.
//!
//! These tests drive the transition one poll at a time, as the run loop
//! does, queue the UPDATEs on the manager's real primary channel, run the
//! seam between polls, and receive what is left after the reply through
//! the run loop's synchronous intake (receive, route chunks, and the
//! distribution window's lookahead), pinning each receiver's sequence. The
//! control runs skip the seams, the order before seam admission: everything
//! waits out the transition.
//!
//! The distribution window coalesces UPDATEs already queued behind one
//! another: a change and the withdrawal of the same key, queued together,
//! distribute in one pass, so the change never reaches the wire. Apart,
//! with the withdrawal arriving after the change's window has settled,
//! each goes out in its own envelope. Both orders are pinned, with and
//! without seams.
//!
//! What seam admission changes: only the receiver outside both transition
//! groups, which gets the same envelopes earlier, marked `pending:`, with
//! the same content and order. Every other receiver keeps its control
//! sequence exactly: the mover already sent, the movers still pending, the
//! sender, the member without control, and the old group's member outside
//! the cohort. UPDATEs queued together share one window at the seam too, so
//! no receiver gains the intermediate announcement.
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
    /// Transition polls from the enqueue until the outside receiver held an
    /// envelope; `None` when it got none before the reply.
    polls_to_outside: Option<usize>,
    /// Whether Loc-RIB held the added key right after the enqueue's seam.
    installed_at_seam: bool,
    /// Each receiver's envelope count when the reply was sent.
    at_reply: Vec<usize>,
    /// Queued primary messages when the reply was sent.
    backlog: usize,
    /// The owed log's prefixes and closure before the last poll.
    owed: (usize, bool),
    metrics: BgpMetrics,
    /// With [`Extra::memberless`], whether its table holds each of the
    /// sender's three keys at the end.
    memberless: Vec<bool>,
    /// Whether the old group's table was still in `group_ribs` at the end.
    source_kept: bool,
}

/// Optional variations of [`run`].
#[derive(Default)]
struct Extra {
    /// Applied at the enqueue, once the inventory is sealed, to a pending
    /// mover.
    guard: Option<Guard>,
    /// The cohort is every member of the old group, so at commit the old
    /// group's table leaves `group_ribs`.
    whole_group: bool,
    /// Before the transition, publish a memberless copy of the outside
    /// group's table under [`MEMBERLESS`], as a founder that waits for a
    /// replay slot leaves its published table.
    memberless: bool,
    /// Applied to a pending mover just before each seam, and undone just
    /// after it, for a guard whose state the commit must not see.
    around_seam: Option<(Guard, Guard)>,
    /// More UPDATEs, queued at a later seam than the first ones. With
    /// `fallback`, the ownership budget runs out at this enqueue instead.
    second: Option<(Seam, Vec<RibUpdate>)>,
    /// A real registered peer's session end is queued at the seam. After
    /// the reply its departure job is drained so its withdrawals settle.
    real_departure: bool,
}

/// A state change that keeps seam intake closed, applied to a pending mover.
type Guard = fn(&mut RibManager, PeerId);

/// Give `peer` an outbound prefix limit entry, as a configured limit does.
fn limit_outbound(manager: &mut RibManager, peer: PeerId) {
    manager.outbound_prefix_limits.insert(
        peer,
        crate::manager::outbound_prefix_limits::OutboundPrefixLimits::default(),
    );
}

/// Undo [`limit_outbound`].
fn unlimit_outbound(manager: &mut RibManager, peer: PeerId) {
    manager.outbound_prefix_limits.remove(&peer);
}

/// The memberless table's group id, far above any the fixture allocates.
const MEMBERLESS: usize = 1 << 20;

/// A barrier: a primary message seam admission never takes, for an
/// unregistered peer so that applying it after the transition changes no
/// receiver's wire.
#[derive(Clone, Copy, Debug)]
enum Barrier {
    Departure,
    Flap,
    Refresh,
    SecondReload,
    PrefixLimit,
    EndOfRib,
}

impl Barrier {
    const ALL: [Self; 6] = [
        Self::Departure,
        Self::Flap,
        Self::Refresh,
        Self::SecondReload,
        Self::PrefixLimit,
        Self::EndOfRib,
    ];

    fn message(self) -> RibUpdate {
        let peer = crate::test_support::peer_v4(Ipv4Addr::new(203, 0, 113, 9));
        match self {
            Self::Departure => RibUpdate::PeerDown {
                peer,
                session_id: 1,
            },
            Self::Flap => super::super::lifecycle::test_peer_up(peer, 1, mpsc::channel(64).0),
            Self::Refresh => RibUpdate::RouteRefreshRequest {
                peer,
                session_id: 1,
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
                queued: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            },
            Self::SecondReload => RibUpdate::ReplacePeerExportPolicies {
                preparation: None,
                replacements: vec![PeerExportPolicyReplacement {
                    original_registration: None,
                    peer,
                    export_policy: None,
                }],
                reply: oneshot::channel().0,
            },
            Self::PrefixLimit => RibUpdate::ApplyOutboundPrefixLimits {
                txn: 1,
                activate: false,
                reply: oneshot::channel().0,
            },
            Self::EndOfRib => RibUpdate::EndOfRib {
                peer,
                session_id: 1,
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
            },
        }
    }
}

/// The one paced fallback of every run here: with no prestaged inventory,
/// the transition walks the destination table itself.
const INVENTORY_WALK: (&str, &str, f64) = ("policy_inventory", "inventory_missing", 1.0);

/// `count` routes from the external source in its own prefix block: with
/// the held change's three keys, one more than the owed log takes.
fn wide(count: usize) -> RibUpdate {
    routes_from(external(), 0, 20, count)
}

/// Reload the cohort's export policy from OLD to NEW through the clean
/// transition, queueing `queue` on the primary channel at `seam`; with
/// [`Arrival::Apart`] its last message arrives only after the reply. With
/// `admit` the run loop's seam runs ahead of every poll after the first.
/// With `fallback` the transition then exceeds its pre-commit ownership
/// budget and hands the cohort to the peer manager's authoritative apply
/// and paced walk.
async fn run(
    size: usize,
    seam: Seam,
    fallback: bool,
    arrival: Arrival,
    admit: bool,
    queue: Vec<RibUpdate>,
) -> Run {
    Box::pin(run_with(
        size,
        seam,
        fallback,
        arrival,
        admit,
        queue,
        Extra::default(),
    ))
    .await
}

/// [`run`] with [`Extra`] variations.
#[expect(
    clippy::too_many_lines,
    reason = "one fixture drives setup, the transition's polls and seams, primary intake and the fallback walk in run-loop order"
)]
async fn run_with(
    size: usize,
    seam: Seam,
    fallback: bool,
    arrival: Arrival,
    admit: bool,
    queue: Vec<RibUpdate>,
    extra: Extra,
) -> Run {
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

    if extra.memberless {
        manager.ensure_group_table(MEMBERLESS, member(outside(size)));
    }
    let source = groups[0].expect("checked above");
    manager.flush_poll_budget = Duration::ZERO;
    let last = if extra.whole_group {
        non_mover(size)
    } else {
        control_off(size)
    };
    let cohort: Vec<PeerId> = (0..=last).map(member).collect();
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
    let mut queue = Some(queue);
    let mut second = extra.second;
    let mut late = None;
    let mut phases = Vec::new();
    let mut commit_polls = 0;
    let mut sent_before_seam = Vec::new();
    let mut fallback_cause = None;
    let mut polls_since_enqueue = None;
    let mut polls_to_outside = None;
    let mut installed_at_seam = false;
    let mut at_reply = Vec::new();
    let mut owed = (0, false);
    let added = Prefix::V4(prefix(SENT, 2));
    while let Some(phase) = manager
        .pending_clean_policy_transition
        .as_ref()
        .map(crate::manager::distribution::PendingCleanPolicyTransition::phase_name)
    {
        if phases.last() != Some(&phase) {
            phases.push(phase);
        }
        let at = |seam: Seam| match seam {
            Seam::Variants => phase == "variants",
            Seam::Probe => phase == "probe",
            Seam::Commit => phase == "commit" && commit_polls == 1,
        };
        let enqueue = at(seam) && queue.is_some();
        let enqueue_second =
            !enqueue && queue.is_none() && second.as_ref().is_some_and(|(seam, _)| at(*seam));
        let advance = fallback
            && if second.is_some() {
                enqueue_second
            } else {
                enqueue
            };
        if enqueue {
            let mut queue = queue.take().expect("checked above");
            if arrival == Arrival::Apart {
                late = queue.pop();
            }
            for update in queue {
                tx.try_send(update).expect("the primary channel has room");
            }
            sent_before_seam = (0..wires.len())
                .filter(|&index| !wires[index].sequence.is_empty())
                .collect();
            polls_since_enqueue = Some(0);
            if let Some(guard) = extra.guard {
                guard(&mut manager, member(2));
            }
        }
        if enqueue_second {
            let (_, updates) = second.take().expect("checked above");
            for update in updates {
                tx.try_send(update).expect("the primary channel has room");
            }
        }
        // The seam after the previous poll: a no-op before the inventory
        // is sealed.
        if admit {
            if let Some((set, _)) = extra.around_seam {
                set(&mut manager, member(2));
            }
            manager.admit_clean_transition_seam();
            if let Some((_, clear)) = extra.around_seam {
                clear(&mut manager, member(2));
            }
            record_all(&mut wires, &mut receivers, true);
        }
        if enqueue {
            installed_at_seam = manager.loc_rib.get(&added).is_some();
        }
        if advance {
            tokio::time::advance(super::super::super::MAX_PRECOMMIT_POLICY_TRANSITION_OWNERSHIP)
                .await;
        }
        if polls_to_outside.is_none() && !wires[outside(size)].sequence.is_empty() {
            polls_to_outside = polls_since_enqueue;
        }
        let pending = manager
            .pending_clean_policy_transition
            .take()
            .expect("checked above");
        owed = pending.owed_pair_keys();
        commit_polls += usize::from(phase == "commit");
        if let Some(polls) = &mut polls_since_enqueue {
            *polls += 1;
        }
        let still_pending = match manager.advance_clean_policy_transition(pending) {
            CleanPolicyTransitionAdvance::Continue(next) => {
                manager.pending_clean_policy_transition = Some(next);
                true
            }
            CleanPolicyTransitionAdvance::Committed(mut done) => {
                manager.with_replacement_readiness_age(done.elapsed(), |manager| {
                    done.retire_inputs(manager);
                });
                record_all(&mut wires, &mut receivers, false);
                at_reply = wires.iter().map(|wire| wire.sequence.len()).collect();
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
                record_all(&mut wires, &mut receivers, false);
                at_reply = wires.iter().map(|wire| wire.sequence.len()).collect();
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
        phases.contains(&"variants") && queue.is_none() && second.is_none(),
        "size {size} {seam:?}: the UPDATEs were enqueued; phases {phases:?}"
    );
    let backlog = manager.primary_backlog();
    let outcome = response.try_recv().unwrap().unwrap();
    // The fence lifts: the run loop's primary intake receives the queued
    // UPDATEs ahead of anything the peer manager sends after the reply.
    super::super::distribution_window::drain_primary(&mut manager);
    record_all(&mut wires, &mut receivers, false);
    if extra.real_departure {
        // The queued session end started a departure: its stale follower
        // was already discarded, and the withdrawals are owed to receivers
        // that moved before the seam or commit after it. Drain it before
        // anything behind it can run.
        while manager.source_departure.is_some() {
            manager.advance_source_departure();
        }
        super::super::distribution_window::drain_primary(&mut manager);
        record_all(&mut wires, &mut receivers, false);
    }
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
    let memberless = manager
        .group_ribs
        .get(&MEMBERLESS)
        .map(|group| {
            (0..3)
                .map(|index| {
                    group
                        .table
                        .get(&Prefix::V4(prefix(SENT, index)), 0)
                        .is_some()
                })
                .collect()
        })
        .unwrap_or_default();
    Run {
        source_kept: manager.group_ribs.contains_key(&source),
        memberless,
        outcome,
        fallback: fallback_cause,
        phases,
        wires,
        sent_before_seam,
        polls_to_outside,
        installed_at_seam,
        at_reply,
        backlog,
        owed,
        metrics: manager.metrics.clone(),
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

/// The receiver index that opens the terminal commit poll. The first poll
/// commits the unsealed destination control-index build alone (its
/// `rs_member_visits` charge is the table); every later poll takes a full
/// [`COMMIT_MEMBERS_PER_POLL`] of carried members until the terminal one.
/// Only the terminal poll's envelopes are recorded outside the pending
/// window.
fn terminal_commit_poll_start(size: usize) -> usize {
    let per_poll = super::super::COMMIT_MEMBERS_PER_POLL;
    1 + size.saturating_sub(1) / per_poll * per_poll
}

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

    /// The receiver's commit envelopes without the `pending:` mark, which
    /// [`Self::commit_is_pending`] adds for the poll that sent them.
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
            // Every row with its control communities, in the terminal poll.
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

    /// The authoritative batch after a fallback, which moves the cohort
    /// together under rule classes: the untagged rows, then the RS ASN's
    /// rewritten tagged rows minus the rules the receiver excludes, then its
    /// private rows. The member without control takes every row as is.
    fn walk(self) -> Vec<String> {
        const RAW: &str = "+10.1.0.7/32{as64500,new} +10.1.0.8/32{as64500,new} \
                           +10.1.0.9/32{as64500,new} +10.9.0.2/32{as65101,new}";
        let rows: &[&str] = match self {
            Self::AlreadySent => &[
                RAW,
                "+10.1.0.1/32{as64500,new} +10.1.0.3/32{as64500_64500,new} \
                 +10.1.0.4/32{as64500_64500,new} +10.1.0.5/32{as64500,new} \
                 +10.1.0.6/32{as64500,new}",
            ],
            Self::Sender => &[
                "+10.1.0.7/32{as64500,new} +10.1.0.8/32{as64500,new} \
                 +10.1.0.9/32{as64500,new}",
                "+10.1.0.0/32{as64500,new} +10.1.0.3/32{as64500_64500,new} \
                 +10.1.0.4/32{as64500_64500,new} +10.1.0.5/32{as64500,new} \
                 +10.1.0.6/32{as64500,new}",
            ],
            Self::NewlyAllowed => &[
                RAW,
                "+10.1.0.0/32{as64500,new} +10.1.0.1/32{as64500,new} \
                 +10.1.0.2/32{as64500,new} +10.1.0.3/32{as64500_64500,new} \
                 +10.1.0.4/32{as64500_64500,new} +10.1.0.5/32{as64500,new} \
                 +10.1.0.6/32{as64500,new}",
            ],
            Self::NewlySuppressed => &[
                RAW,
                "+10.1.0.0/32{as64500,new} +10.1.0.1/32{as64500,new} \
                 +10.1.0.3/32{as64500_64500,new} +10.1.0.4/32{as64500_64500,new} \
                 +10.1.0.5/32{as64500,new} +10.1.0.6/32{as64500,new}",
            ],
            Self::PrivateRows => &[
                RAW,
                "+10.1.0.0/32{as64500,new} +10.1.0.1/32{as64500,new} \
                 +10.1.0.3/32{as64500_64500,new} +10.1.0.5/32{as64500,new} \
                 +10.1.0.6/32{as64500,new}",
                "+10.1.0.4/32{as64500_64500_64500_64500,new}",
            ],
            Self::ControlOff => &[
                "+10.1.0.0/32{as64500,0:65100,new} +10.1.0.1/32{as64500,L0:65101,new} \
                 +10.1.0.2/32{as64500,L0:0,L1:65102,new} +10.1.0.3/32{as64500,L101:0,new} \
                 +10.1.0.4/32{as64500,L101:0,L103:65104,new} \
                 +10.1.0.5/32{as64500,65000:65105,new} +10.1.0.6/32{as64500,0:65106,new} \
                 +10.1.0.7/32{as64500,new} +10.1.0.8/32{as64500,new} \
                 +10.1.0.9/32{as64500,new} +10.9.0.2/32{as65101,new}",
            ],
            Self::NonMover | Self::Outside => &[],
        };
        rows.iter().map(ToString::to_string).collect()
    }

    /// Whether the commit poll that sent this receiver's envelopes was
    /// before the terminal one.
    fn commit_is_pending(self, size: usize) -> bool {
        self.index(size) < terminal_commit_poll_start(size)
    }

    /// The receiver's whole pinned sequence for one run shape. A pre-terminal
    /// commit poll's envelopes carry `pending:`; with `admitted` seams, the
    /// outside receiver's first held envelope does too. Nothing else changes.
    fn sequence(
        self,
        size: usize,
        arrival: Arrival,
        fell_back: bool,
        admitted: bool,
    ) -> Vec<String> {
        let mut commit = self.commit();
        if !fell_back && self.commit_is_pending(size) {
            for envelope in &mut commit {
                envelope.insert_str(0, "pending: ");
            }
        }
        let mut held = self.held(arrival, self.chain(fell_back));
        if admitted && matches!(self, Self::Outside) {
            held[0] = format!("pending: {}", held[0]);
        }
        if fell_back {
            [held, self.walk()].concat()
        } else {
            [commit, held].concat()
        }
    }
}

/// Every pinned receiver's sequence, and every receiver's sequence equal
/// across the runs. With `admitted` seams, each receiver also already held,
/// when the reply was sent, everything up to and including its first held
/// envelope: the owed keys reach the pair before the reply.
fn assert_sequences(
    size: usize,
    arrival: Arrival,
    fell_back: bool,
    admitted: bool,
    runs: &[(Seam, Run)],
) {
    let (_, first) = &runs[0];
    for (seam, run) in runs {
        for (index, wire) in run.wires.iter().enumerate() {
            assert_eq!(
                wire.sequence, first.wires[index].sequence,
                "size {size} {arrival:?} {seam:?} receiver {index}: the seam changed it"
            );
        }
        for role in ROLES {
            let expected = role.sequence(size, arrival, fell_back, admitted);
            let index = role.index(size);
            assert_eq!(
                run.wires[index].sequence, expected,
                "size {size} {arrival:?} {seam:?} fell_back={fell_back} admitted={admitted}: \
                 {role:?}"
            );
            let before = if fell_back { 0 } else { role.commit().len() };
            let owed = if !admitted || matches!(role, Role::Sender) {
                before
            } else {
                before + 1
            };
            assert_eq!(
                run.at_reply[index], owed,
                "size {size} {arrival:?} {seam:?} fell_back={fell_back} admitted={admitted}: \
                 {role:?} envelopes at the reply"
            );
        }
        let queued = match arrival {
            Arrival::Together => 2,
            Arrival::Apart => 1,
        };
        assert_eq!(
            run.backlog,
            if admitted { 0 } else { queued },
            "size {size} {arrival:?} {seam:?}: UPDATEs still queued at the reply"
        );
    }
}

/// Every receiver but the outside one has the control run's sequence; the
/// outside one has the same envelopes, some of them while the transition
/// was pending.
fn assert_only_outside_earlier(size: usize, label: &str, control: &Run, run: &Run) {
    for (index, (wire, expected)) in run.wires.iter().zip(&control.wires).enumerate() {
        let sequence: Vec<&str> = if index == outside(size) {
            wire.sequence
                .iter()
                .map(|envelope| envelope.strip_prefix("pending: ").unwrap_or(envelope))
                .collect()
        } else {
            wire.sequence.iter().map(String::as_str).collect()
        };
        assert_eq!(
            sequence, expected.sequence,
            "size {size} {label} receiver {index}"
        );
    }
}

/// UPDATEs queued while a clean transition is pending reach every receiver
/// in the transition's two groups only after it commits, whether they
/// arrive while the rule variants are built, while members are probed, or
/// between member commit batches. Each mover gets its commit envelopes,
/// then the held UPDATEs under NEW; the old group's member outside the
/// cohort gets them under OLD, also after the last commit envelope. Queued
/// together, the change and the withdrawal share one distribution window;
/// apart, each has its own.
///
/// Rows within an envelope are sorted; everything else is wire order.
/// `pending:` marks an envelope sent while the transition was still
/// pending. Member 0 commits in the first commit poll alone (its unsealed
/// control-index build is the charged stride), so at the commit seam it is
/// the mover already sent and every other mover is still pending; carried
/// strides then take up to `COMMIT_MEMBERS_PER_POLL` members, and only the
/// terminal poll's envelopes lose the mark. The member without control is
/// in that terminal poll.
///
/// With seams (the run loop's order), the third group's member gets the
/// UPDATEs at the seam, marked `pending:`, and every member of the two
/// groups gets the owed keys before the reply; without them (the control),
/// everything waits out the transition. The control's sequences are those
/// pinned before seam admission.
#[tokio::test(start_paused = true)]
async fn an_update_during_a_clean_transition_reaches_the_cohort_after_commit() {
    for size in [SMALL, LARGE] {
        for arrival in [Arrival::Together, Arrival::Apart] {
            for admit in [false, true] {
                let mut runs = Vec::new();
                for seam in [Seam::Variants, Seam::Probe, Seam::Commit] {
                    let run =
                        Box::pin(run(size, seam, false, arrival, admit, held_updates())).await;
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
                    crate::manager::tests::assert_paced_fallbacks(&run.metrics, &[INVENTORY_WALK]);
                    runs.push((seam, run));
                }
                assert_sequences(size, arrival, false, admit, &runs);
            }
        }
    }
}

/// UPDATEs queued before a clean transition falls back mid-prepare (its
/// pre-commit ownership budget runs out in the variants or the probe phase)
/// reach the old group under OLD before the peer manager's authoritative
/// apply, which then moves every member to NEW. Each receiver ends holding
/// exactly what it holds after a clean commit. With seams the old group
/// gets the owed keys in the fallback's cleanup, before the reply; without
/// them, from the queue right after it.
#[tokio::test(start_paused = true)]
async fn an_update_before_a_clean_transition_falls_back_reaches_the_old_group_first() {
    for size in [SMALL, LARGE] {
        for arrival in [Arrival::Together, Arrival::Apart] {
            for admit in [false, true] {
                let committed = Box::pin(run(
                    size,
                    Seam::Variants,
                    false,
                    arrival,
                    admit,
                    held_updates(),
                ))
                .await;
                let mut runs = Vec::new();
                for (seam, phase) in [(Seam::Variants, "variants"), (Seam::Probe, "probe")] {
                    let run = Box::pin(run(size, seam, true, arrival, admit, held_updates())).await;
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
                assert_sequences(size, arrival, true, admit, &runs);
            }
        }
    }
}

/// Work count: an UPDATE queued while the transition builds its variants,
/// probes members or commits them installs in Loc-RIB and reaches the
/// receiver outside both groups at the next seam, before the transition
/// polls again: zero polls at 8 and at 32 members, where the control waits
/// for the reply. Every other receiver's sequence equals the control's.
#[tokio::test(start_paused = true)]
async fn an_update_at_a_sealed_seam_reaches_the_outside_receiver_before_the_next_poll() {
    let mut polls = Vec::new();
    for size in [SMALL, LARGE] {
        for seam in [Seam::Variants, Seam::Probe, Seam::Commit] {
            let control = Box::pin(run(
                size,
                seam,
                false,
                Arrival::Together,
                false,
                held_updates(),
            ))
            .await;
            assert_eq!(
                control.polls_to_outside, None,
                "size {size} {seam:?}: control"
            );
            assert!(!control.installed_at_seam, "size {size} {seam:?}: control");
            let run = Box::pin(run(
                size,
                seam,
                false,
                Arrival::Together,
                true,
                held_updates(),
            ))
            .await;
            assert!(
                run.installed_at_seam,
                "size {size} {seam:?}: Loc-RIB at the seam"
            );
            assert_eq!(run.owed, (3, false), "size {size} {seam:?}: owed keys");
            polls.push(run.polls_to_outside);
            assert_only_outside_earlier(size, &format!("{seam:?}"), &control, &run);
        }
    }
    assert_eq!(
        polls,
        [Some(0); 6],
        "polls to the outside receiver, 8 then 32 members"
    );
}

/// A barrier at the FIFO head, or behind an admitted UPDATE, stops seam
/// admission there for the rest of the transition: a departure, a flap, a
/// route refresh, a second reload, a prefix-limit change and End-of-RIB.
/// What waits behind it reaches every receiver after the reply, in FIFO
/// order, and the transition still commits; every receiver but the outside
/// one keeps the control's sequence.
#[tokio::test(start_paused = true)]
async fn a_barrier_stops_seam_admission_until_the_transition_ends() {
    for size in [SMALL, LARGE] {
        for barrier in Barrier::ALL {
            for ahead in [true, false] {
                let queue = || {
                    let [change, withdrawal] = <[RibUpdate; 2]>::try_from(held_updates())
                        .unwrap_or_else(|_| unreachable!());
                    if ahead {
                        vec![barrier.message(), change, withdrawal]
                    } else {
                        vec![change, barrier.message(), withdrawal]
                    }
                };
                let label = format!("{barrier:?} ahead={ahead}");
                let control = Box::pin(run(
                    size,
                    Seam::Probe,
                    false,
                    Arrival::Together,
                    false,
                    queue(),
                ))
                .await;
                let run = Box::pin(run(
                    size,
                    Seam::Probe,
                    false,
                    Arrival::Together,
                    true,
                    queue(),
                ))
                .await;
                assert_eq!(run.outcome, ExportPolicyCohortOutcome::Committed, "{label}");
                assert_eq!(run.fallback, None, "{label}");
                assert_eq!(
                    run.backlog,
                    if ahead { 3 } else { 2 },
                    "size {size} {label}"
                );
                assert_eq!(
                    run.polls_to_outside,
                    (!ahead).then_some(0),
                    "size {size} {label}"
                );
                assert_eq!(
                    run.owed,
                    (if ahead { 0 } else { 3 }, false),
                    "size {size} {label}"
                );
                crate::manager::tests::assert_paced_fallbacks(&run.metrics, &[INVENTORY_WALK]);
                assert_only_outside_earlier(size, &label, &control, &run);
            }
        }
    }
}

/// A real registered mover's session ends while the cohort commits. Its
/// queued end is a barrier, so the UPDATEs behind it wait for the reply; the
/// UPDATE from its ended session is then discarded, never replayed. The
/// mover already sent (member 0, in the first commit poll) and every other
/// mover still pending, including the control-off member that commits last,
/// end with the departed sender's routes withdrawn, and nothing re-announces
/// them after the withdrawal.
#[tokio::test(start_paused = true)]
async fn a_real_departure_mid_commit_withdraws_from_moved_and_pending_movers() {
    for size in [SMALL, LARGE] {
        // The sender is a route source and a mover that has not committed
        // at this seam; the UPDATEs behind its end are from its session.
        let mut queue = vec![RibUpdate::PeerDown {
            peer: member(SENDER),
            session_id: 1,
        }];
        queue.extend(held_updates());
        let run = Box::pin(run_with(
            size,
            Seam::Commit,
            false,
            Arrival::Together,
            true,
            queue,
            Extra {
                real_departure: true,
                ..Extra::default()
            },
        ))
        .await;
        assert_eq!(run.outcome, ExportPolicyCohortOutcome::Committed);
        assert_eq!(run.fallback, None);
        assert_eq!(
            run.backlog, 3,
            "size {size}: the departure and both UPDATEs waited"
        );
        assert_eq!(
            run.owed,
            (0, false),
            "size {size}: the departure was the barrier"
        );
        assert_eq!(
            run.sent_before_seam,
            [0],
            "size {size}: only the unsealed first index stride had sent before the seam"
        );
        assert_eq!(
            run.at_reply[Role::AlreadySent.index(size)],
            Role::AlreadySent.commit().len(),
            "size {size}: the early mover's commit envelopes"
        );
        assert_eq!(
            run.at_reply[Role::ControlOff.index(size)],
            Role::ControlOff.commit().len(),
            "size {size}: the late mover's commit envelopes"
        );
        for (index, wire) in run.wires.iter().enumerate() {
            assert_departure_wire(size, &run, index, wire);
        }
        // The sentinel: both the mover already sent and the one that commits
        // in the terminal poll held key 0 and got its withdrawal after the
        // reply.
        for index in [Role::AlreadySent.index(size), Role::ControlOff.index(size)] {
            let row = Prefix::V4(prefix(SENT, 0)).to_string();
            assert!(
                withdrawn_in(&run.wires[index], &row).is_some_and(|at| at >= run.at_reply[index]),
                "size {size} receiver {index}: sentinel {row} not withdrawn after the reply: {:?}",
                run.wires[index].sequence
            );
        }
    }
}

/// The first envelope that withdraws `row`, in wire order.
fn withdrawn_in(wire: &Wire, row: &str) -> Option<usize> {
    let withdrawn = format!("-{row}");
    wire.sequence
        .iter()
        .position(|envelope| envelope.split_whitespace().any(|token| token == withdrawn))
}

/// One receiver's wire after the sender's mid-commit departure. Key 0 is
/// the sender's untagged live route, held by every other receiver; key 1
/// carries `L0:65102`, which names member 2, so that receiver (and the
/// sender, by split horizon) never held it. Each present key is withdrawn
/// only after the reply and gone from the Adj-RIB-Out, no withdrawal is
/// followed by an announce, and the stale UPDATE's key 2 reaches nobody
/// after the reply.
fn assert_departure_wire(size: usize, run: &Run, index: usize, wire: &Wire) {
    let after_reply = &wire.sequence[run.at_reply[index]..];
    for key in 0..3 {
        let row = Prefix::V4(prefix(SENT, key)).to_string();
        let first = withdrawn_in(wire, &row);
        if let Some(first) = first {
            assert!(
                !wire.sequence[first..]
                    .iter()
                    .any(|envelope| announces(envelope, key)),
                "size {size} receiver {index}: {row} re-announced after its withdrawal: {:?}",
                wire.sequence
            );
        }
        let present = index != SENDER && (key == 0 || (key == 1 && index != 2));
        if !present {
            continue;
        }
        assert!(
            !wire.held.contains_key(&row),
            "size {size} receiver {index}: departed {row} still held: {:?}",
            wire.held
        );
        assert!(
            first.is_some_and(|first| first >= run.at_reply[index]),
            "size {size} receiver {index}: {row} not withdrawn after the reply: {:?}",
            wire.sequence
        );
    }
    // The stale UPDATE would have announced key 2 and changed key 1.
    for key in 0..3 {
        assert!(
            !after_reply.iter().any(|envelope| announces(envelope, key)),
            "size {size} receiver {index}: key {key} resurrected after the reply: {:?}",
            wire.sequence
        );
    }
}

/// The owed log holds one window's affected prefixes. A head that does not
/// fit closes intake for the rest of the transition, counted once as
/// `clean_transition/scan_repair_limit` however many seams follow, with no
/// per-member repair: the closing head and everything behind it wait for
/// the reply, the transition still commits, and every receiver ends with
/// the control's Adj-RIB-Out. The window that admitted the first UPDATE also
/// stopped at the head that would not fit, without counting it.
#[tokio::test(start_paused = true)]
async fn an_update_past_the_owed_log_closes_seam_intake_once() {
    let limit = super::super::super::ROUTES_RECEIVED_CHUNK_SIZE;
    for size in [SMALL, LARGE] {
        for (first, wide_rows) in [(false, limit + 1), (true, limit - 2)] {
            let queue = || {
                let [change, withdrawal] =
                    <[RibUpdate; 2]>::try_from(held_updates()).unwrap_or_else(|_| unreachable!());
                if first {
                    vec![change, wide(wide_rows), withdrawal]
                } else {
                    vec![wide(wide_rows), change, withdrawal]
                }
            };
            let label = format!("change first={first}, {wide_rows} wide rows");
            let control = Box::pin(run(
                size,
                Seam::Variants,
                false,
                Arrival::Together,
                false,
                queue(),
            ))
            .await;
            let run = Box::pin(run(
                size,
                Seam::Variants,
                false,
                Arrival::Together,
                true,
                queue(),
            ))
            .await;
            assert_eq!(run.outcome, ExportPolicyCohortOutcome::Committed, "{label}");
            assert_eq!(run.fallback, None, "{label}");
            assert_eq!(
                run.backlog,
                if first { 2 } else { 3 },
                "size {size} {label}"
            );
            assert_eq!(
                run.owed,
                (if first { 3 } else { 0 }, true),
                "size {size} {label}"
            );
            crate::manager::tests::assert_paced_fallbacks(
                &run.metrics,
                &[
                    INVENTORY_WALK,
                    ("clean_transition", "scan_repair_limit", 1.0),
                ],
            );
            for (index, wire) in run.wires.iter().enumerate() {
                assert_eq!(
                    wire.held, control.wires[index].held,
                    "size {size} {label} receiver {index}: final Adj-RIB-Out"
                );
            }
        }
    }
}

/// A table with no member outside the pair stays current through a seam: a
/// founder's published table that waits for a replay slot, or any kept
/// memberless table, ends with the sender's keys exactly as without seams,
/// so the founder's later replay walks the change.
#[tokio::test(start_paused = true)]
async fn a_memberless_table_takes_the_seam_change() {
    for size in [SMALL, LARGE] {
        for seam in [Seam::Variants, Seam::Probe, Seam::Commit] {
            let extra = || Extra {
                memberless: true,
                ..Extra::default()
            };
            let control = Box::pin(run_with(
                size,
                seam,
                false,
                Arrival::Together,
                false,
                held_updates(),
                extra(),
            ))
            .await;
            let run = Box::pin(run_with(
                size,
                seam,
                false,
                Arrival::Together,
                true,
                held_updates(),
                extra(),
            ))
            .await;
            assert_eq!(
                control.memberless,
                [false, false, true],
                "size {size} {seam:?}"
            );
            assert_eq!(run.polls_to_outside, Some(0), "size {size} {seam:?}");
            assert_eq!(
                run.memberless, control.memberless,
                "size {size} {seam:?}: the memberless table"
            );
            assert_only_outside_earlier(size, &format!("{seam:?}"), &control, &run);
        }
    }
}

/// When the cohort is the whole old group, its table leaves `group_ribs`
/// at commit; the owed pass still reaches every mover after its commit
/// envelopes, from membership, and each receiver ends with the control's
/// Adj-RIB-Out.
#[tokio::test(start_paused = true)]
async fn owed_keys_reach_the_movers_when_the_old_table_leaves() {
    for size in [SMALL, LARGE] {
        for seam in [Seam::Variants, Seam::Commit] {
            let extra = || Extra {
                whole_group: true,
                ..Extra::default()
            };
            let control = Box::pin(run_with(
                size,
                seam,
                false,
                Arrival::Together,
                false,
                held_updates(),
                extra(),
            ))
            .await;
            let run = Box::pin(run_with(
                size,
                seam,
                false,
                Arrival::Together,
                true,
                held_updates(),
                extra(),
            ))
            .await;
            assert_eq!(run.outcome, ExportPolicyCohortOutcome::Committed);
            assert!(
                !run.source_kept,
                "size {size} {seam:?}: the old table stayed"
            );
            assert_eq!(run.polls_to_outside, Some(0), "size {size} {seam:?}");
            assert_eq!(run.owed, (3, false), "size {size} {seam:?}");
            for (index, wire) in run.wires.iter().enumerate() {
                assert_eq!(
                    wire.held, control.wires[index].held,
                    "size {size} {seam:?} receiver {index}: final Adj-RIB-Out"
                );
            }
            assert_only_outside_earlier(size, &format!("{seam:?}"), &control, &run);
        }
    }
}

/// Seam intake stays closed while a guard holds, whatever the head: a
/// pending mover with dirty or exact-export-refusal state or an outbound
/// prefix limit, a defined conditional advertisement, `FlowSpec`
/// validation, or a selection deferral that may hold. Nothing is owed,
/// nothing reaches the outside receiver before the reply, and the UPDATEs
/// stay queued.
#[tokio::test(start_paused = true)]
async fn a_guard_keeps_seam_intake_closed() {
    let guards: [(&str, Guard); 5] = [
        ("dirty", |manager, peer| {
            manager.dirty_peers.insert(peer);
        }),
        ("unexportable", |manager, peer| {
            manager.peer_unexportable.entry(peer).or_default();
        }),
        ("conditional", |manager, _| {
            let mut donor = manager_with_conditional_advertisement();
            manager.conditional_advertisements =
                std::mem::take(&mut donor.conditional_advertisements);
            assert!(manager.conditional_advertisements.any_defined());
        }),
        ("flowspec", |manager, _| {
            let mut donor = super::manager().1.with_flowspec_validation(65_000);
            manager.flowspec_validation = std::mem::take(&mut donor.flowspec_validation);
            assert!(manager.flowspec_validation_enabled());
        }),
        ("deferral", |manager, _| {
            manager.selection_deferral = deferred_unicast_manager().1.selection_deferral.take();
            assert!(
                manager
                    .selection_deferral
                    .as_ref()
                    .is_some_and(crate::manager::selection_deferral::SelectionDeferral::may_hold)
            );
        }),
    ];
    let cases = guards
        .into_iter()
        .map(|(name, guard)| {
            (
                name,
                Extra {
                    guard: Some(guard),
                    ..Extra::default()
                },
            )
        })
        .chain([(
            "outbound limit",
            Extra {
                around_seam: Some((limit_outbound as Guard, unlimit_outbound as Guard)),
                ..Extra::default()
            },
        )]);
    for (name, extra) in cases {
        let run = Box::pin(run_with(
            SMALL,
            Seam::Variants,
            false,
            Arrival::Together,
            true,
            held_updates(),
            extra,
        ))
        .await;
        assert_eq!(run.owed, (0, false), "{name}: owed");
        assert_eq!(run.backlog, 2, "{name}: queued at the reply");
        assert_eq!(
            run.polls_to_outside, None,
            "{name}: outside before the reply"
        );
    }
}

/// A manager with one conditional advertisement defined and attached to a
/// neighbor the fixture never registers.
fn manager_with_conditional_advertisement() -> RibManager {
    let name: Arc<str> = Arc::from("guard");
    let definition = crate::ConditionalAdvertisement {
        name: name.clone(),
        advertise_policy: super::super::update_groups::community_chain(OTHER),
        advertise_if: crate::ConditionalAdvertiseIf::Present,
        condition_prefixes: vec![rustbgpd_policy::sets::PrefixSetEntry::exact(Prefix::V4(
            Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24),
        ))],
        condition_policy: None,
        settle_time: Duration::from_secs(5),
        retiring: false,
    };
    let peer: std::net::IpAddr = Ipv4Addr::new(203, 0, 113, 77).into();
    super::manager()
        .1
        .with_conditional_advertisements(crate::ConditionalAdvertisementSet {
            definitions: vec![definition],
            attachments: [(peer.into(), vec![name])].into_iter().collect(),
        })
}

/// Two UPDATEs for keys A and B, admitted at two different seams.
#[derive(Clone, Copy, Debug)]
enum TwoSeams {
    /// A is announced at the first seam and withdrawn at the second.
    AnnounceThenWithdraw,
    /// A is announced at the first seam and B at the second.
    AnnounceTwo,
}

/// The sender's block index of key A, and of key B.
const KEY_A: usize = 5;
const KEY_B: usize = 6;

/// Whether an envelope announces `key` of the sender's block.
fn announces(envelope: &str, key: usize) -> bool {
    let row = format!("+{}{{", Prefix::V4(prefix(SENT, key)));
    envelope.contains(&row)
}

/// UPDATEs admitted at two seams merge in the pair's owed pass, while the
/// outside receiver gets one envelope per seam, in order, before the reply.
/// An announcement withdrawn at a later seam nets out: no pair member is
/// ever sent it, and the owed log holds the one key. Two announcements
/// reach each pair member exactly once before the reply. Both on commit,
/// and on fallback before the old group's reply.
#[tokio::test(start_paused = true)]
async fn updates_from_two_seams_merge_in_the_owed_pass() {
    for size in [SMALL, LARGE] {
        for shape in [TwoSeams::AnnounceThenWithdraw, TwoSeams::AnnounceTwo] {
            for (first, later, fallback) in [
                (Seam::Variants, Seam::Probe, false),
                (Seam::Probe, Seam::Commit, false),
                (Seam::Variants, Seam::Probe, true),
            ] {
                let second = match shape {
                    TwoSeams::AnnounceThenWithdraw => from_sender(vec![], &[KEY_A]),
                    TwoSeams::AnnounceTwo => from_sender(vec![(KEY_B, vec![])], &[]),
                };
                let label =
                    format!("size {size} {shape:?} {first:?}+{later:?} fallback={fallback}");
                let run = Box::pin(run_with(
                    size,
                    first,
                    fallback,
                    Arrival::Together,
                    true,
                    vec![from_sender(vec![(KEY_A, vec![])], &[])],
                    Extra {
                        second: Some((later, vec![second])),
                        ..Extra::default()
                    },
                ))
                .await;
                assert_eq!(
                    run.owed,
                    (
                        1 + usize::from(matches!(shape, TwoSeams::AnnounceTwo)),
                        false
                    ),
                    "{label}: owed"
                );
                assert_eq!(run.backlog, 0, "{label}: queued at the reply");
                let seen = &run.wires[outside(size)].sequence;
                let at_reply = run.at_reply[outside(size)];
                let a_row = Prefix::V4(prefix(SENT, KEY_A)).to_string();
                let expected = match shape {
                    TwoSeams::AnnounceThenWithdraw => {
                        vec![format!("pending: +{a_row}"), format!("pending: -{a_row}")]
                    }
                    TwoSeams::AnnounceTwo => vec![
                        format!("pending: +{a_row}"),
                        format!("pending: +{}", Prefix::V4(prefix(SENT, KEY_B))),
                    ],
                };
                assert_eq!(seen.len(), 2, "{label}: outside {seen:?}");
                assert_eq!(at_reply, 2, "{label}: outside before the reply");
                for (envelope, start) in seen.iter().zip(&expected) {
                    assert!(
                        envelope.starts_with(start.as_str()),
                        "{label}: outside {seen:?}"
                    );
                }
                for role in ROLES {
                    if matches!(role, Role::Sender | Role::Outside) {
                        continue;
                    }
                    let index = role.index(size);
                    let sequence = &run.wires[index].sequence;
                    let before = &sequence[..run.at_reply[index]];
                    let count = |key: usize, envelopes: &[String]| {
                        envelopes
                            .iter()
                            .filter(|envelope| announces(envelope, key))
                            .count()
                    };
                    match shape {
                        TwoSeams::AnnounceThenWithdraw => {
                            assert_eq!(count(KEY_A, sequence), 0, "{label} {role:?}: {sequence:?}");
                            assert!(
                                !run.wires[index].held.contains_key(&a_row),
                                "{label} {role:?}: A held"
                            );
                        }
                        TwoSeams::AnnounceTwo => {
                            for key in [KEY_A, KEY_B] {
                                assert_eq!(
                                    count(key, before),
                                    1,
                                    "{label} {role:?} key {key}: {sequence:?}"
                                );
                                if !fallback {
                                    assert_eq!(
                                        count(key, sequence),
                                        1,
                                        "{label} {role:?} key {key}: {sequence:?}"
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
